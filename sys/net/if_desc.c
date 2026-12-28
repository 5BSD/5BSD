/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * 5BSD: network interface descriptors, DTYPE_IFNET (ifnet(2)).
 *
 * A descriptor holds its struct ifnet by if_ref and carries IFNR_* rights
 * that only shrink.  Privilege is checked once, at mint, against the
 * minter (fp->f_cred), for every privilege each granted right's requests
 * need on the name path; afterwards holding the right is enough and the
 * holder's privilege is never consulted.  The handlers run under the
 * minter's credential so their own checks pass for granted rights.
 *
 * A descriptor works only while its interface is in the minter's network
 * stack, CRED_TO_VNET(fp->f_cred), which f_cred's prison reference keeps
 * allocated: every request looks the interface up there by index, as the
 * name path's lookup from that stack would, and is ENXIO when that lookup
 * does not give the descriptor's own interface (moved away, dying, or the
 * index reused).  The descriptor works again when the interface returns.
 *
 * Requests are the existing SIOC* requests with an empty name field,
 * routed by a literal table (ifdesc_route) into ifhwioctl,
 * in_control_ioctl and in6_control_ioctl; anything not in the table is
 * ENOTTY unless IFNR_DRIVER is held.
 *
 * ifnet_create(2) mints a descriptor for an interface it clones; with
 * IFNET_F_OWNING the file's last close destroys the interface wherever it
 * is.  IFNIOC_VMOVE, IFNIOC_VRECLAIM and IFNIOC_DESTROY move and destroy
 * the interface by descriptor.
 *
 * Locking: ifdesc_mtx protects every if_descs list and each descriptor's
 * hang-up state and knote list; it is a leaf, held across no call that
 * sleeps.  The departure handler, which runs under ifnet_detach_sxlock
 * when an interface is destroyed, marks the hang-up.  Ordinary requests
 * hold ifnet_detach_sxlock in no mode (SIOCSIFRDOMAIN takes it inside
 * ifhwioctl); the owning release, IFNIOC_DESTROY, the moves and the peer
 * lookup take it exclusive with no other lock held, outside the network
 * epoch, and never together with allprison_lock.
 */

#include "opt_ifdesc.h"
#include "opt_inet.h"
#include "opt_inet6.h"
#include "opt_mac.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/cap_authority.h>
#include <sys/capsicum.h>
#include <sys/eventhandler.h>
#include <sys/event.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/filio.h>
#include <sys/jail.h>
#include <sys/jaildesc.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/poll.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/selinfo.h>
#include <sys/sockio.h>
#include <sys/stat.h>
#include <sys/sdt.h>
#include <sys/sx.h>
#include <sys/sysctl.h>
#include <sys/syslog.h>
#include <sys/sysproto.h>
#include <sys/ucred.h>
#include <sys/user.h>

#ifdef IFDESC_TEST_HOOKS
#include <sys/mbuf.h>
#include <sys/socket.h>
#include <sys/socketvar.h>
#endif

#include <net/if.h>
#include <net/if_var.h>
#include <net/if_clone.h>
#include <net/if_private.h>
#include <net/if_desc.h>
#ifdef IFDESC_TEST_HOOKS
#include <net/bpf.h>
#include <net/ethernet.h>
#include <net/if_types.h>
#endif
#include <net/vnet.h>

#include <netinet/in.h>
#ifdef INET
#include <netinet/in_var.h>
#endif
#ifdef INET6
#include <netinet6/in6_var.h>
#include <netinet6/nd6.h>
#endif

#include <security/audit/audit.h>

struct ifnetdesc {
	struct ifnet	*ifd_ifp;	/* if_ref held */
	uint64_t	ifd_rights;	/* IFNR_*; only shrinks (atomic) */
	bool		ifd_owning;	/* last close destroys (const) */
	uint32_t	ifd_flags;	/* IFDF_* (const) */
	bool		ifd_hup;	/* destroyed (ifdesc_mtx) */
	LIST_ENTRY(ifnetdesc) ifd_link;	/* on ifp->if_descs (ifdesc_mtx) */
	struct selinfo	ifd_sel;	/* hang-up; knotes under ifdesc_mtx */
};

/*
 * ifd_flags.  IFDF_DRIVERMINT: the credential comes from a mint with
 * IFNR_DRIVER, so it was never marked CRED_FLAG_DESCMINT
 * (network-stacks-and-broker.md 2.2 rule 6).  A derived descriptor shares
 * its source's credential and so this flag.  Nothing reads it yet: it is
 * there for the assertion of the capability protection work (CP1, C3) that
 * no operation runs on a marked credential of such a mint.
 */
#define	IFDF_DRIVERMINT	0x00000001

/*
 * ifdesc:mint:check fires where a mint makes its first privilege check:
 * arg0 is the credential the checks run on (the mint copy), arg1 the
 * calling thread's td_ucred (pin NS1-16: they differ).
 */
SDT_PROVIDER_DEFINE(ifdesc);
SDT_PROBE_DEFINE2(ifdesc, , mint, check, "struct ucred *", "struct ucred *");

FEATURE(ifnet_desc, "Network interface descriptors (ifnet_open(2))");

static MALLOC_DEFINE(M_IFNETDESC, "ifnetdesc", "network interface descriptors");

CTASSERT(IFNET_NAMESIZE == IFNAMSIZ);
CTASSERT(sizeof(((struct ifnet_info *)0)->ifni_name) == IFNAMSIZ);

static struct mtx ifdesc_mtx;
MTX_SYSINIT(ifdesc_mtx, &ifdesc_mtx, "ifdesc", MTX_DEF);

static fo_ioctl_t	ifdesc_ioctl;
static fo_poll_t	ifdesc_poll;
static fo_kqfilter_t	ifdesc_kqfilter;
static fo_stat_t	ifdesc_stat;
static fo_close_t	ifdesc_close;
static fo_fill_kinfo_t	ifdesc_fill_kinfo;
static fo_cmp_t		ifdesc_cmp;

static const struct fileops ifdesc_ops = {
	.fo_read = invfo_rdwr,
	.fo_write = invfo_rdwr,
	.fo_truncate = invfo_truncate,
	.fo_ioctl = ifdesc_ioctl,
	.fo_poll = ifdesc_poll,
	.fo_kqfilter = ifdesc_kqfilter,
	.fo_stat = ifdesc_stat,
	.fo_close = ifdesc_close,
	.fo_chmod = invfo_chmod,
	.fo_chown = invfo_chown,
	.fo_sendfile = invfo_sendfile,
	.fo_fill_kinfo = ifdesc_fill_kinfo,
	.fo_cmp = ifdesc_cmp,
	.fo_flags = DFLAG_PASSABLE,
};

/*
 * Mint privileges, per right: every privilege the right's requests check
 * on the name path (network-interface-descriptors.md 2.1).  IFNR_DRIVER
 * needs PRIV_DRIVER and every privilege of this table.
 */
static const struct {
	uint64_t	right;
	int		privs[6];	/* 0-terminated */
} ifdesc_privs[] = {
	{ IFNR_FLAGS,	{ PRIV_NET_SETIFFLAGS } },
	{ IFNR_MTU,	{ PRIV_NET_SETIFMTU } },
	{ IFNR_ADDR,	{ PRIV_NET_ADDIFADDR, PRIV_NET_DELIFADDR } },
	{ IFNR_ND6,	{ PRIV_NETINET_ND6 } },
	{ IFNR_CONFIG,	{ PRIV_NETINET_SCOPE6, PRIV_NET_SETIFDESCR,
			  PRIV_NET_SETIFMETRIC, PRIV_NET_SETIFCAP,
			  PRIV_NET_ADDMULTI, PRIV_NET_DELMULTI } },
	{ IFNR_GROUP,	{ PRIV_NET_ADDIFGROUP, PRIV_NET_DELIFGROUP } },
	{ IFNR_HW,	{ PRIV_NET_HWIOCTL, PRIV_NET_SETIFPHYS,
			  PRIV_NET_SETLLADDR } },
	{ IFNR_NAME,	{ PRIV_NET_SETIFNAME } },
	{ IFNR_LABEL,	{ PRIV_NET_SETIFMAC } },
	{ IFNR_VMOVE,	{ PRIV_NET_SETIFVNET } },
	{ IFNR_DESTROY,	{ PRIV_NET_IFDESTROY } },
};

/*
 * Each row's privileges as td_descop_privs bits, filled at boot from the
 * same table the mint checks, so the set a request may use on its marked
 * credential cannot drift from the set that was checked at mint.
 */
static uint64_t ifdesc_priv_bits[nitems(ifdesc_privs)];

#define	IFNR_KNOWN	(IFNR_ALL | IFNR_DRIVER)

static int
ifdesc_mint_check(struct ucred *cred, uint64_t rights)
{
	size_t i, j;
	int error;

	if ((rights & IFNR_DRIVER) != 0) {
		error = priv_check_cred(cred, PRIV_DRIVER);
		if (error != 0)
			return (error);
		rights |= IFNR_ALL;
	}
	for (i = 0; i < nitems(ifdesc_privs); i++) {
		if ((rights & ifdesc_privs[i].right) == 0)
			continue;
		for (j = 0; j < nitems(ifdesc_privs[i].privs) &&
		    ifdesc_privs[i].privs[j] != 0; j++) {
			error = priv_check_cred(cred, ifdesc_privs[i].privs[j]);
			if (error != 0)
				return (error);
		}
	}
	return (0);
}

/*
 * Request routing (2.1, fail-closed).  Every command a descriptor answers
 * is listed with its right and handler; the global requests act on the
 * stack, not on one interface, and are never routed.
 */
enum ifdesc_route {
	IFDR_GLOBAL,		/* ENOTTY, with or without IFNR_DRIVER */
	IFDR_HW,		/* ifhwioctl under the minter's credential */
	IFDR_INET,		/* in_control_ioctl with fp->f_cred */
	IFDR_INET6,		/* in6_control_ioctl with fp->f_cred */
	IFDR_DRIVER,		/* the driver's if_ioctl (IFNR_DRIVER only) */
	IFDR_INFO,		/* IFNIOC_INFO */
	IFDR_VMOVE,		/* IFNIOC_VMOVE */
	IFDR_VRECLAIM,		/* IFNIOC_VRECLAIM */
	IFDR_DESTROY,		/* IFNIOC_DESTROY */
	IFDR_UNKNOWN,		/* not in the table */
};

static enum ifdesc_route
ifdesc_route(u_long cmd, uint64_t *rightp)
{

	switch (cmd) {
	/* Global: never on a descriptor. */
	case SIOCGIFCONF:
	case SIOCIFGCLONERS:
	case SIOCGIFGMEMB:
	case SIOCIFCREATE:
	case SIOCIFCREATE2:
	case SIOCIFDESTROY:
	case SIOCSIFVNET:
	case SIOCSIFRVNET:
	case SIOCSIFFIB:
	case SIOCSIFRDOMAIN:
#ifdef INET6
	case SIOCAADDRCTL_POLICY:
	case SIOCDADDRCTL_POLICY:
	case SIOCSDEFIFACE_IN6:
	case SIOCGDEFIFACE_IN6:
	case SIOCSNDFLUSH_IN6:
	case SIOCSPFXFLUSH_IN6:
	case SIOCSRTRFLUSH_IN6:
	case SIOCSIFPREFIX_IN6:
	case SIOCGIFPREFIX_IN6:
	case SIOCDIFPREFIX_IN6:
	case SIOCAIFPREFIX_IN6:
	case SIOCCIFPREFIX_IN6:
	case SIOCSGIFPREFIX_IN6:
#endif
		return (IFDR_GLOBAL);

	/* IFNR_INFO, handled by ifhwioctl. */
	case SIOCGIFINDEX:
	case SIOCGIFFLAGS:
	case SIOCGIFCAP:
	case SIOCGIFCAPNV:
	case SIOCGIFDATA:
	case SIOCGIFMETRIC:
	case SIOCGIFMTU:
	case SIOCGIFPHYS:
	case SIOCGIFDESCR:
	case SIOCGIFFIB:
	case SIOCGIFRDOMAIN:
	case SIOCGHWADDR:
	case SIOCGIFGROUP:
	case SIOCGIFMAC:
	/* IFNR_INFO, standard reads ifhwioctl passes to the driver. */
	case SIOCGIFSTATUS:
	case SIOCGIFPSRCADDR:
	case SIOCGIFPDSTADDR:
	case SIOCGIFMEDIA:
	case SIOCGIFXMEDIA:
	case SIOCGIFRSSKEY:
	case SIOCGIFRSSHASH:
	case SIOCGIFDOWNREASON:
		*rightp = IFNR_INFO;
		return (IFDR_HW);
	case SIOCSIFFLAGS:
		*rightp = IFNR_FLAGS;
		return (IFDR_HW);
	case SIOCSIFMTU:
		*rightp = IFNR_MTU;
		return (IFDR_HW);
	case SIOCSIFDESCR:
	case SIOCSIFMETRIC:
	case SIOCSIFCAP:
	case SIOCSIFCAPNV:
	case SIOCADDMULTI:
	case SIOCDELMULTI:
		*rightp = IFNR_CONFIG;
		return (IFDR_HW);
	case SIOCAIFGROUP:
	case SIOCDIFGROUP:
		*rightp = IFNR_GROUP;
		return (IFDR_HW);
	case SIOCSIFMEDIA:
	case SIOCSIFPHYADDR:
	case SIOCDIFPHYADDR:
#ifdef INET6
	case SIOCSIFPHYADDR_IN6:
#endif
	case SIOCSIFPHYS:
	case SIOCSIFLLADDR:
		*rightp = IFNR_HW;
		return (IFDR_HW);
	case SIOCSIFNAME:
		*rightp = IFNR_NAME;
		return (IFDR_HW);
	case SIOCSIFMAC:
		*rightp = IFNR_LABEL;
		return (IFDR_HW);
	/*
	 * Driver-private set and get: their meaning is the driver's, and a
	 * driver may resolve another interface by a name in the request
	 * (SIOCSETVLAN, SIOCGETVLAN), so only IFNR_DRIVER reaches them.
	 */
	case SIOCSIFGENERIC:
	case SIOCGIFGENERIC:
		*rightp = IFNR_DRIVER;
		return (IFDR_HW);

#ifdef INET
	case SIOCGIFADDR:
	case SIOCGIFBRDADDR:
	case SIOCGIFDSTADDR:
	case SIOCGIFNETMASK:
	case SIOCGIFALIAS:
		*rightp = IFNR_INFO;
		return (IFDR_INET);
	case SIOCAIFADDR:
	case SIOCDIFADDR:
	case SIOCSIFADDR:
	case SIOCSIFBRDADDR:
	case SIOCSIFNETMASK:
	case SIOCSIFDSTADDR:
		*rightp = IFNR_ADDR;
		return (IFDR_INET);
#endif

#ifdef INET6
	case SIOCGIFADDR_IN6:
	case SIOCGIFDSTADDR_IN6:
	case SIOCGIFNETMASK_IN6:
	case SIOCGIFAFLAG_IN6:
	case SIOCGIFALIFETIME_IN6:
	case SIOCGIFSTAT_IN6:
	case SIOCGIFSTAT_ICMP6:
	case SIOCGIFPSRCADDR_IN6:
	case SIOCGIFPDSTADDR_IN6:
	case SIOCGIFINFO_IN6:
	case SIOCGNBRINFO_IN6:
	case SIOCGSCOPE6:
	case SIOCGSCOPE6DEF:
		*rightp = IFNR_INFO;
		return (IFDR_INET6);
	case SIOCAIFADDR_IN6:
	case SIOCDIFADDR_IN6:
	case SIOCSIFADDR_IN6:
	case SIOCSIFDSTADDR_IN6:
	case SIOCSIFNETMASK_IN6:
		*rightp = IFNR_ADDR;
		return (IFDR_INET6);
	case SIOCSIFINFO_FLAGS:
	case SIOCSIFINFO_IN6:
		*rightp = IFNR_ND6;
		return (IFDR_INET6);
	case SIOCSSCOPE6:
		*rightp = IFNR_CONFIG;
		return (IFDR_INET6);
#endif

	default:
		/*
		 * Anything else reaches the driver with IFNR_DRIVER, and only
		 * an interface request: the 'i' group (what ifioctl serves),
		 * with room for the name field.
		 */
		if (IOCGROUP(cmd) == 'i' && IOCPARM_LEN(cmd) >= IFNAMSIZ) {
			*rightp = IFNR_DRIVER;
			return (IFDR_DRIVER);
		}
		return (IFDR_UNKNOWN);
	}
}

static bool
ifdesc_name_empty(const void *data)
{
	const char *p = data;
	size_t i;

	for (i = 0; i < IFNAMSIZ; i++)
		if (p[i] != '\0')
			return (false);
	return (true);
}

/*
 * Hang-up.  The departure handler runs on every destroy and vmove, under
 * ifnet_detach_sxlock; IFF_DYING (set by if_unlink_ifnet before the event)
 * tells a destroy from a move.  An interface with no descriptor costs one
 * load of its list head.  ifdesc_link() and this handler each store first
 * (the list head; IFF_DYING) and then load what the other stores, with a
 * full fence between, so a descriptor linked while the interface is being
 * destroyed is marked by one of them.
 */
static void
ifdesc_hup_locked(struct ifnetdesc *ifd)
{

	mtx_assert(&ifdesc_mtx, MA_OWNED);
	if (ifd->ifd_hup)
		return;
	ifd->ifd_hup = true;
	selwakeup(&ifd->ifd_sel);
	KNOTE_LOCKED(&ifd->ifd_sel.si_note, 0);
}

static void
ifdesc_departure(void *arg __unused, struct ifnet *ifp)
{
	struct ifnetdesc *ifd;

	if ((ifp->if_flags & IFF_DYING) == 0)
		return;
	atomic_thread_fence_seq_cst();
	if (atomic_load_ptr(&LIST_FIRST(&ifp->if_descs)) == NULL)
		return;
	mtx_lock(&ifdesc_mtx);
	LIST_FOREACH(ifd, &ifp->if_descs, ifd_link)
		ifdesc_hup_locked(ifd);
	mtx_unlock(&ifdesc_mtx);
}

static void
ifdesc_init(void *arg __unused)
{
	uint64_t bit;
	u_int i, j;

	for (i = 0; i < nitems(ifdesc_privs); i++) {
		for (j = 0; j < nitems(ifdesc_privs[i].privs) &&
		    ifdesc_privs[i].privs[j] != 0; j++) {
			bit = capprotect_descmint_bit(ifdesc_privs[i].privs[j]);
			KASSERT(bit != 0, ("%s: privilege %d of right %#jx is "
			    "not a mint privilege", __func__,
			    ifdesc_privs[i].privs[j],
			    (uintmax_t)ifdesc_privs[i].right));
			ifdesc_priv_bits[i] |= bit;
		}
	}
	EVENTHANDLER_REGISTER(ifnet_departure_event, ifdesc_departure, NULL,
	    EVENTHANDLER_PRI_ANY);
}
SYSINIT(ifdesc, SI_SUB_INIT_IF, SI_ORDER_ANY, ifdesc_init, NULL);

static void
ifdesc_link(struct ifnetdesc *ifd)
{
	struct ifnet *ifp = ifd->ifd_ifp;

	mtx_lock(&ifdesc_mtx);
	LIST_INSERT_HEAD(&ifp->if_descs, ifd, ifd_link);
	atomic_thread_fence_seq_cst();
	if ((ifp->if_flags & IFF_DYING) != 0)
		ifdesc_hup_locked(ifd);
	mtx_unlock(&ifdesc_mtx);
}

/*
 * A new descriptor's state for ifp, whose reference the caller passes in,
 * linked on ifp's list.
 */
static struct ifnetdesc *
ifdesc_alloc(struct ifnet *ifp, uint64_t rights, bool owning, uint32_t flags)
{
	struct ifnetdesc *ifd;

	ifd = malloc(sizeof(*ifd), M_IFNETDESC, M_WAITOK | M_ZERO);
	ifd->ifd_ifp = ifp;
	ifd->ifd_rights = rights;
	ifd->ifd_owning = owning;
	ifd->ifd_flags = flags;
	knlist_init_mtx(&ifd->ifd_sel.si_note, &ifdesc_mtx);
	ifdesc_link(ifd);
	return (ifd);
}

/*
 * The file's last close.  An owning descriptor's destroys its interface
 * wherever it is now (2.3), as the kernel: the closer's privilege does not
 * matter.  The descriptor is unlinked first, so the destroy's departure
 * handler does not mark the one being closed.  ENXIO from the destroy
 * means the interface was already dying (destroyed through IFNIOC_DESTROY
 * or by name, or its stack or driver is going, if_clone_destroy_ifp()):
 * nothing is left to do.  Any other error is the cloner's refusal: it is
 * returned to close(2) and logged, since the last close may be an exit or
 * the descriptor collector with nobody to see it, and the interface stays.
 */
static int
ifdesc_close(struct file *fp, struct thread *td __unused)
{
	struct ifnetdesc *ifd = fp->f_data;
	int error;

	if (ifd->ifd_owning)
		WITNESS_WARN(WARN_SLEEPOK | WARN_GIANTOK, NULL,
		    "ifnet owning release");
	fp->f_ops = &badfileops;
	fp->f_data = NULL;
	mtx_lock(&ifdesc_mtx);
	LIST_REMOVE(ifd, ifd_link);
	knlist_clear(&ifd->ifd_sel.si_note, 1);
	mtx_unlock(&ifdesc_mtx);
	seldrain(&ifd->ifd_sel);
	knlist_destroy(&ifd->ifd_sel.si_note);
	error = 0;
	if (ifd->ifd_owning) {
		error = if_clone_destroy_ifp(ifd->ifd_ifp, NULL);
		if (error == ENXIO)
			error = 0;
		else if (error != 0)
			log(LOG_WARNING, "ifnet: %s stays after its owning "
			    "descriptor's close: destroy error %d\n",
			    ifd->ifd_ifp->if_xname, error);
	}
	if_rele(ifd->ifd_ifp);
	free(ifd, M_IFNETDESC);
	return (error);
}

static int
ifdesc_poll(struct file *fp, int events __unused, struct ucred *active_cred
    __unused, struct thread *td)
{
	struct ifnetdesc *ifd = fp->f_data;
	int revents;

	revents = 0;
	mtx_lock(&ifdesc_mtx);
	if (ifd->ifd_hup)
		revents |= POLLHUP;
	else
		selrecord(td, &ifd->ifd_sel);
	mtx_unlock(&ifdesc_mtx);
	return (revents);
}

static void
ifdesc_kqops_detach(struct knote *kn)
{
	struct ifnetdesc *ifd = kn->kn_fp->f_data;

	knlist_remove(&ifd->ifd_sel.si_note, kn, 0);
}

static int
ifdesc_kqops_event(struct knote *kn, long hint __unused)
{
	struct ifnetdesc *ifd = kn->kn_fp->f_data;

	mtx_assert(&ifdesc_mtx, MA_OWNED);
	if (!ifd->ifd_hup)
		return (0);
	kn->kn_flags |= EV_EOF;
	kn->kn_data = 0;
	return (1);
}

static const struct filterops ifdesc_kqops = {
	.f_isfd = 1,
	.f_detach = ifdesc_kqops_detach,
	.f_event = ifdesc_kqops_event,
	.f_copy = knote_triv_copy,
};

/* EVFILT_READ: EV_EOF once the interface is destroyed; a move is not. */
static int
ifdesc_kqfilter(struct file *fp, struct knote *kn)
{
	struct ifnetdesc *ifd = fp->f_data;

	switch (kn->kn_filter) {
	case EVFILT_READ:
		kn->kn_fop = &ifdesc_kqops;
		knlist_add(&ifd->ifd_sel.si_note, kn, 0);
		return (0);
	default:
		return (EINVAL);
	}
}

/* st_ino and st_gen are the index and its generation: hints only. */
static int
ifdesc_stat(struct file *fp, struct stat *sb, struct ucred *active_cred
    __unused)
{
	struct ifnetdesc *ifd = fp->f_data;

	bzero(sb, sizeof(*sb));
	sb->st_mode = S_IFREG;
	sb->st_nlink = 1;
	sb->st_ino = ifd->ifd_ifp->if_index;
	sb->st_gen = ifd->ifd_ifp->if_idxgen;
	sb->st_uid = fp->f_cred->cr_uid;
	sb->st_gid = fp->f_cred->cr_gid;
	return (0);
}

/*
 * The current name (if_xname, never if_dname, which points into the
 * driver module), index, generation, minter's jail and rights.
 */
static int
ifdesc_fill_kinfo(struct file *fp, struct kinfo_file *kif,
    struct filedesc *fdp __unused)
{
	struct ifnetdesc *ifd = fp->f_data;
	struct ifnet *ifp = ifd->ifd_ifp;

	kif->kf_type = KF_TYPE_IFNET;
	IF_ADDR_WLOCK(ifp);
	strlcpy(kif->kf_path, ifp->if_xname, sizeof(kif->kf_path));
	IF_ADDR_WUNLOCK(ifp);
	kif->kf_un.kf_ifnet.kf_ifnet_rights =
	    atomic_load_acq_64(&ifd->ifd_rights);
	kif->kf_un.kf_ifnet.kf_ifnet_index = ifp->if_index;
	kif->kf_un.kf_ifnet.kf_ifnet_gen = ifp->if_idxgen;
	kif->kf_un.kf_ifnet.kf_ifnet_jid = fp->f_cred->cr_prison->pr_id;
	mtx_lock(&ifdesc_mtx);
	kif->kf_un.kf_ifnet.kf_ifnet_flags = ifd->ifd_hup ?
	    KF_IFNET_HUP : 0;
	mtx_unlock(&ifdesc_mtx);
	return (0);
}

static int
ifdesc_cmp(struct file *fp1, struct file *fp2, struct thread *td __unused)
{
	struct ifnetdesc *ifd1 = fp1->f_data, *ifd2;

	if (fp2->f_type != DTYPE_IFNET)
		return (3);
	ifd2 = fp2->f_data;
	return (kcmp_cmp((uintptr_t)ifd1->ifd_ifp, (uintptr_t)ifd2->ifd_ifp));
}

/* IFNIOC_LIMIT: the descriptor's rights become a subset of themselves. */
static int
ifdesc_limit(struct ifnetdesc *ifd, uint64_t rights)
{
	uint64_t old;

	old = atomic_load_acq_64(&ifd->ifd_rights);
	do {
		if ((rights & ~old) != 0)
			return (ENOTCAPABLE);
	} while (!atomic_fcmpset_64(&ifd->ifd_rights, &old, rights));
	return (0);
}

static void
ifdesc_info(struct file *fp, struct ifnet *ifp, struct ifnet_info *ii)
{
	struct ifnetdesc *ifd = fp->f_data;

	memset(ii, 0, sizeof(*ii));
	IF_ADDR_WLOCK(ifp);
	strlcpy(ii->ifni_name, ifp->if_xname, sizeof(ii->ifni_name));
	IF_ADDR_WUNLOCK(ifp);
	ii->ifni_index = ifp->if_index;
	ii->ifni_gen = ifp->if_idxgen;
	ii->ifni_rights = atomic_load_acq_64(&ifd->ifd_rights);
	if (ifd->ifd_owning)
		ii->ifni_flags |= IFNI_F_OWNING;
#ifdef VIMAGE
	if (ifp->if_home_vnet != ifp->if_vnet)
		ii->ifni_flags |= IFNI_F_LOANED;
#endif
#ifdef IFDESC_TEST_HOOKS
	if ((fp->f_cred->cr_flags & CRED_FLAG_DESCMINT) != 0)
		ii->ifni_flags |= IFNI_F_MARKED;
#endif
}

#ifdef VIMAGE
/*
 * The jail of IFNIOC_VMOVE and IFNIOC_VRECLAIM (2.5): jfd is a jail
 * descriptor with CAP_JAIL_IFMOVE whose minter holds PRIV_NET_SETIFVNET
 * (as jail_attach_jd(2) checks its minter); the jail must be a strict
 * descendant of this descriptor's minter's jail (EPERM), have its own
 * network stack (EINVAL) and be alive (ENOENT).  Returned held.
 */
static int
ifdesc_vjail(struct thread *td, struct file *fp, int jfd, struct prison **prp)
{
	struct prison *pr;
	struct ucred *jdcred;
	int error;

	error = jaildesc_find(td, jfd, &cap_jail_ifmove_rights, &pr, &jdcred);
	if (error != 0)
		return (error);
	error = priv_check_cred(jdcred, PRIV_NET_SETIFVNET);
	crfree(jdcred);
	if (error == 0) {
		sx_slock(&allprison_lock);
		if (!prison_ischild(fp->f_cred->cr_prison, pr))
			error = EPERM;
		else if ((pr->pr_flags & PR_VNET) == 0)
			error = EINVAL;
		else if (!prison_isalive(pr))
			error = ENOENT;
		sx_sunlock(&allprison_lock);
	}
	if (error != 0) {
		prison_free(pr);
		return (error);
	}
	*prp = pr;
	return (0);
}

/*
 * IFNIOC_VMOVE: into jfd's jail, from the minter's stack (curvnet, set by
 * step 4).  As if_vmove_loan(): EEXIST for the same stack or a name taken
 * in the target; the move itself re-checks, under ifnet_detach_sxlock,
 * that the interface is still here and not dying (ENXIO).
 */
static int
ifdesc_vmove(struct thread *td, struct file *fp, struct ifnet *ifp, int jfd)
{
	char name[IFNAMSIZ];
	struct prison *pr;
	struct ifnet *difp;
	int error;

	error = ifdesc_vjail(td, fp, jfd, &pr);
	if (error != 0)
		return (error);
	/*
	 * Not reachable while ifdesc_vjail() admits only a strict descendant
	 * with a stack of its own; kept as if_vmove_loan()'s check, so a move
	 * can never be from a stack into itself.
	 */
	if (pr->pr_vnet == curvnet) {
		error = EEXIST;
		goto out;
	}
	IF_ADDR_WLOCK(ifp);
	strlcpy(name, ifp->if_xname, sizeof(name));
	IF_ADDR_WUNLOCK(ifp);
	CURVNET_SET_QUIET(pr->pr_vnet);
	difp = ifunit(name);
	CURVNET_RESTORE();
	if (difp != NULL) {
		error = EEXIST;
		goto out;
	}
	error = if_vmove_ifp(ifp, pr->pr_vnet);
out:
	prison_free(pr);
	return (error);
}

/*
 * IFNIOC_VRECLAIM: from jfd's jail back into the minter's stack, the rule
 * of SIOCSIFRVNET.  It acts on an interface that is not in the minter's
 * stack, so it takes no step 4: the move checks, under
 * ifnet_detach_sxlock and in the jail's stack, that the interface is in
 * that stack and not dying (ENXIO).
 */
static int
ifdesc_vreclaim(struct thread *td, struct file *fp, struct ifnet *ifp,
    int jfd)
{
	struct prison *pr;
	int error;

	error = ifdesc_vjail(td, fp, jfd, &pr);
	if (error != 0)
		return (error);
#ifdef IFDESC_TEST_HOOKS
	ifdesc_test_park(IFDESC_TEST_PARK_VRECLAIM);
#endif
	CURVNET_SET(pr->pr_vnet);
	error = if_vmove_ifp(ifp, CRED_TO_VNET(fp->f_cred));
	CURVNET_RESTORE();
	prison_free(pr);
	return (error);
}
#endif /* VIMAGE */

/*
 * Enter the handler of a descriptor request (network-stacks-and-broker.md
 * 13, CP1): until curthread_descop_exit(), a holder without privilege may
 * still use, on the descriptor's own marked credential, the privileges that
 * the rights the request was admitted with were minted under.
 */
static void
ifdesc_descop_enter(struct descop_save *ds, struct file *fp, uint64_t rights)
{
	uint64_t privs;
	u_int i;

	KASSERT((fp->f_cred->cr_flags & CRED_FLAG_DESCMINT) == 0 ||
	    (((struct ifnetdesc *)fp->f_data)->ifd_flags &
	    IFDF_DRIVERMINT) == 0,
	    ("%s: driver mint %p has a marked credential", __func__, fp));
	privs = 0;
	for (i = 0; i < nitems(ifdesc_privs); i++)
		if ((rights & ifdesc_privs[i].right) != 0)
			privs |= ifdesc_priv_bits[i];
	curthread_descop_enter(ds, fp->f_cred, privs);
}

/*
 * ioctl(2) on an interface descriptor, in this order (2.4):
 * 1. Capsicum: CAP_IOCTL and cap_ioctls_limit, checked by kern_ioctl.
 * 2. Table and right: global or unknown commands ENOTTY, a missing right
 *    ENOTCAPABLE, IFNR_DRIVER requests ECAPMODE in capability mode.
 * 3. Name field: the first IFNAMSIZ bytes must be zero (EINVAL); a request
 *    can never name another interface.  The 'O' requests have none.
 * 4. Stack: in the minter's vnet, the index must still give this
 *    interface (ENXIO); EBUSY if that vnet is shutting down.
 * 5. Handler, under the minter's credential.
 * IFNIOC_LIMIT changes only the descriptor and takes neither 3 nor 4;
 * IFNIOC_VRECLAIM acts on an interface outside the minter's stack and takes
 * its own check instead of 4.
 */
static int
ifdesc_ioctl(struct file *fp, u_long cmd, void *data,
    struct ucred *active_cred __unused, struct thread *td)
{
	struct epoch_tracker et;
	struct descop_save ds;
	struct ifnetdesc *ifd = fp->f_data;
	struct ifnet *ifp;
	struct ucred *oldcred;
	enum ifdesc_route route;
	uint64_t need, rights;
	int error, oif_flags;

	/*
	 * fcntl(F_SETFL) and FIONBIO toggle O_NONBLOCK: nothing on a
	 * descriptor blocks, so the flag is only recorded (as eventfd).
	 * FIOASYNC stays ENOTTY: no SIGIO is ever sent.
	 */
	if (cmd == FIONBIO)
		return (0);

	/* Step 2. */
	rights = atomic_load_acq_64(&ifd->ifd_rights);
	need = 0;
	if (IOCGROUP(cmd) == IFNIOC_GROUP) {
		switch (cmd) {
		case IFNIOC_LIMIT:
			return (ifdesc_limit(ifd, *(uint64_t *)data));
		case IFNIOC_INFO:
			need = IFNR_INFO;
			route = IFDR_INFO;
			break;
#ifdef VIMAGE
		case IFNIOC_VMOVE:
			need = IFNR_VMOVE;
			route = IFDR_VMOVE;
			break;
		case IFNIOC_VRECLAIM:
			need = IFNR_VMOVE;
			route = IFDR_VRECLAIM;
			break;
#endif
		case IFNIOC_DESTROY:
			need = IFNR_DESTROY;
			route = IFDR_DESTROY;
			break;
		default:
			return (ENOTTY);
		}
	} else {
		route = ifdesc_route(cmd, &need);
		if (route == IFDR_GLOBAL)
			return (ENOTTY);
		if (route == IFDR_UNKNOWN)
			return (ENOTTY);
		/* Not a known request: it exists only for IFNR_DRIVER. */
		if (route == IFDR_DRIVER && (rights & IFNR_DRIVER) == 0)
			return (ENOTTY);
	}
	if ((rights & need) != need)
		return (ENOTCAPABLE);
	if (need == IFNR_DRIVER && IN_CAPABILITY_MODE(td))
		return (ECAPMODE);

	/* Step 3. */
	if (IOCGROUP(cmd) != IFNIOC_GROUP && !ifdesc_name_empty(data))
		return (EINVAL);

#ifdef VIMAGE
	if (route == IFDR_VRECLAIM) {
		oldcred = td->td_ucred;
		td->td_ucred = fp->f_cred;
		ifdesc_descop_enter(&ds, fp, rights);
		error = ifdesc_vreclaim(td, fp, ifd->ifd_ifp, *(int *)data);
		curthread_descop_exit(&ds);
		td->td_ucred = oldcred;
		return (error);
	}
#endif

	/* Step 4. */
	CURVNET_SET(CRED_TO_VNET(fp->f_cred));
#ifdef VIMAGE
	if (VNET_IS_SHUTTING_DOWN(curvnet)) {
		CURVNET_RESTORE();
		return (EBUSY);
	}
#endif
	NET_EPOCH_ENTER(et);
	ifp = ifnet_byindex_ref(ifd->ifd_ifp->if_index);
	NET_EPOCH_EXIT(et);
	if (ifp != ifd->ifd_ifp) {
		if (ifp != NULL)
			if_rele(ifp);
		CURVNET_RESTORE();
		return (ENXIO);
	}

	/*
	 * Step 5, under the minter's credential on every route: the
	 * address handlers also take it explicitly, and everything they
	 * pass on (in6_control_ioctl's driver default, the drivers'
	 * SIOCSIFADDR) and every driver reads curthread's, so one rule
	 * holds whatever the route (invariant 3).
	 */
	oif_flags = ifp->if_flags;
	oldcred = td->td_ucred;
	td->td_ucred = fp->f_cred;
	ifdesc_descop_enter(&ds, fp, rights);
	switch (route) {
	case IFDR_HW:
		error = ifhwioctl(cmd, ifp, data, td);
		/* A table row ifhwioctl lacks (options MAC absent). */
		if (error == ENOIOCTL)
			error = ENOTTY;
		break;
#ifdef INET
	case IFDR_INET:
		error = in_control_ioctl(cmd, data, ifp, fp->f_cred);
		break;
#endif
#ifdef INET6
	case IFDR_INET6:
		error = in6_control_ioctl(cmd, data, ifp, fp->f_cred);
		break;
#endif
	case IFDR_DRIVER:
		if (ifp->if_ioctl == NULL) {
			error = EOPNOTSUPP;
			break;
		}
		error = (*ifp->if_ioctl)(ifp, cmd, data);
		break;
#ifdef VIMAGE
	case IFDR_VMOVE:
		error = ifdesc_vmove(td, fp, ifp, *(int *)data);
		break;
#endif
	case IFDR_DESTROY:
#ifdef IFDESC_TEST_HOOKS
		ifdesc_test_park(IFDESC_TEST_PARK_DESTROY);
#endif
		/* Re-checked under ifnet_detach_sxlock: still here (2.5). */
		error = if_clone_destroy_ifp(ifp, curvnet);
		break;
	default:
		MPASS(route == IFDR_INFO);
		ifdesc_info(fp, ifp, data);
		error = 0;
		break;
	}
	/*
	 * As ifioctl after the protocol or driver request: an address that
	 * brought the interface up completes if_up (SIOCSIFFLAGS does its
	 * own in ifhwioctl).
	 */
	if ((route == IFDR_INET || route == IFDR_INET6 ||
	    route == IFDR_DRIVER) && !(oif_flags & IFF_UP) &&
	    (ifp->if_flags & IFF_UP))
		if_up(ifp);
	curthread_descop_exit(&ds);
	td->td_ucred = oldcred;
	if_rele(ifp);
	CURVNET_RESTORE();
	return (error);
}

/*
 * Mark a mint's private credential once every check of the mint passed
 * (network-stacks-and-broker.md 2.2 rule 1), and return the ifd_flags the
 * new descriptor records.  A mint with IFNR_DRIVER is never marked (rule
 * 6): driver requests check device-wide privileges of the driver's choice,
 * not network-object ones.  ifnet_derive(2) shares its source's credential
 * and flags and marks nothing.  A process without privilege never mints a
 * marked credential (rule 2): what it may mint needed none, and its
 * descriptors give it nothing back.  "Without privilege" is
 * capprotect_noprivs(): CRED_FLAG_NOPRIVS on the thread's real credential
 * (td_ucred, which the mint copies, is that credential at a system call),
 * or a NOPRIVS shield entry.  Which mints are marked is decided here alone.
 */
static uint32_t
ifdesc_mark_mint(struct thread *td, struct ucred *cred, uint64_t rights)
{

	if ((rights & IFNR_DRIVER) != 0)
		return (IFDF_DRIVERMINT);
	if (capprotect_noprivs(td))
		return (0);
	cred->cr_flags |= CRED_FLAG_DESCMINT;
	return (0);
}

/*
 * Install a descriptor for ifp (its reference passed in) with the given
 * file credential and IFDF_* flags; prop and the caps may be NULL
 * (defaults).
 */
static int
ifdesc_install(struct thread *td, struct ifnet *ifp, uint64_t rights,
    bool owning, uint32_t ifdflags, struct ucred *cred, int oflags,
    struct filecaps *caps,
    const struct fdinstall_prop *prop, struct filecaps *xcaps, int *fdp)
{
	struct ifnetdesc *ifd;
	struct file *fp;
	int error;

	error = falloc_noinstall(td, &fp);
	if (error != 0) {
		if_rele(ifp);
		return (error);
	}
	if (cred != fp->f_cred) {
		crfree(fp->f_cred);
		fp->f_cred = crhold(cred);
	}
	ifd = ifdesc_alloc(ifp, rights, owning, ifdflags);
	finit(fp, FREAD | FWRITE, DTYPE_IFNET, ifd, &ifdesc_ops);
	error = finstall_refed_gate_xcaps(td, fp, fdp, oflags, caps, prop,
	    xcaps, NULL);
	if (error != 0)
		fdrop(fp, td);
	return (error);
}

static int
ifdesc_oflags(int flags)
{
	int oflags;

	oflags = 0;
	if ((flags & IFNET_F_CLOEXEC) != 0)
		oflags |= O_CLOEXEC;
	if ((flags & IFNET_F_CLOFORK) != 0)
		oflags |= O_CLOFORK;
	return (oflags);
}

/*
 * ifnet_open(2): mint a descriptor for an interface of the caller's
 * stack, by name (index 0) or by index (name NULL).  Not in capability
 * mode (the system call is not CAPENABLED): it is the one name-based step.
 */
int
sys_ifnet_open(struct thread *td, struct ifnet_open_args *uap)
{
	struct epoch_tracker et;
	char name[IFNAMSIZ];
	struct ifnet *ifp;
	struct ucred *cred;
	uint32_t ifdflags;
	int error, fd;

	AUDIT_ARG_CMD(uap->index);
	AUDIT_ARG_VALUE((long)uap->rights);
	AUDIT_ARG_FFLAGS(uap->flags);
	if ((uap->flags & ~(IFNET_F_CLOEXEC | IFNET_F_CLOFORK)) != 0 ||
	    (uap->rights & ~IFNR_KNOWN) != 0 ||
	    (uap->name == NULL) == (uap->index == 0))
		return (EINVAL);
	if (uap->name != NULL) {
		error = copyinstr(uap->name, name, sizeof(name), NULL);
		if (error != 0)
			return (error);
		AUDIT_ARG_TEXT(name);
	}

	CURVNET_SET(TD_TO_VNET(td));
	if (uap->name != NULL)
		ifp = ifunit_ref(name);
	else {
		NET_EPOCH_ENTER(et);
		ifp = uap->index <= USHRT_MAX ?
		    ifnet_byindex_ref(uap->index) : NULL;
		NET_EPOCH_EXIT(et);
	}
	CURVNET_RESTORE();
	if (ifp == NULL)
		return (ENXIO);

	/* The mint's own copy, marked once its checks pass (2.2). */
	cred = crdup(td->td_ucred);
	SDT_PROBE2(ifdesc, , mint, check, cred, td->td_ucred);
	error = ifdesc_mint_check(cred, uap->rights);
	if (error != 0) {
		crfree(cred);
		if_rele(ifp);
		return (error);
	}
	ifdflags = ifdesc_mark_mint(td, cred, uap->rights);
	error = ifdesc_install(td, ifp, uap->rights, false, ifdflags, cred,
	    ifdesc_oflags(uap->flags), NULL, NULL, NULL, &fd);
	crfree(cred);
	if (error == 0)
		td->td_retval[0] = fd;
	return (error);
}

/*
 * ifnet_create(2): clone a new interface in the caller's stack, as
 * SIOCIFCREATE2 would, and mint a descriptor for it.  cloner is a cloner's
 * name (the unit is the cloner's choice) and params its SIOCIFCREATE2
 * parameters in the caller's memory, read by the cloner.  Not in
 * capability mode (not CAPENABLED): cloner parameters may name other
 * interfaces.  Order: arguments (EINVAL), the name's copyin,
 * PRIV_NET_IFCREATE as SIOCIFCREATE2, PRIV_NET_IFDESTROY for an owning
 * descriptor, each right's privileges (EPERM), then the cloner (EINVAL
 * for none of that name) and its own errors.  The interface is returned
 * referenced before the cloner links it (IFC_F_RETREF), so nothing can
 * destroy it under the install; if the install fails it is destroyed.
 */
int
sys_ifnet_create(struct thread *td, struct ifnet_create_args *uap)
{
	char cloner[IFNAMSIZ];
	struct ifc_data ifcd;
	struct ifnet *ifp;
	struct ucred *cred;
	uint32_t ifdflags;
	bool owning;
	int error, fd;

	AUDIT_ARG_VALUE((long)uap->rights);
	AUDIT_ARG_FFLAGS(uap->flags);
	if ((uap->flags & ~(IFNET_F_CLOEXEC | IFNET_F_CLOFORK |
	    IFNET_F_OWNING)) != 0 ||
	    (uap->rights & ~IFNR_KNOWN) != 0 ||
	    (uap->params == NULL) != (uap->len == 0))
		return (EINVAL);
	owning = (uap->flags & IFNET_F_OWNING) != 0;
	error = copyinstr(uap->cloner, cloner, sizeof(cloner), NULL);
	if (error != 0)
		return (error);
	AUDIT_ARG_TEXT(cloner);
	/* The mint's own copy, marked once its checks pass (2.2). */
	cred = crdup(td->td_ucred);
	SDT_PROBE2(ifdesc, , mint, check, cred, td->td_ucred);
	error = priv_check_cred(cred, PRIV_NET_IFCREATE);
	if (error == 0 && owning)
		error = priv_check_cred(cred, PRIV_NET_IFDESTROY);
	if (error == 0)
		error = ifdesc_mint_check(cred, uap->rights);
	if (error != 0) {
		crfree(cred);
		return (error);
	}
	ifdflags = ifdesc_mark_mint(td, cred, uap->rights);

	memset(&ifcd, 0, sizeof(ifcd));
	ifcd.flags = IFC_F_RETREF;
	ifcd.params = __DECONST(void *, uap->params);
	CURVNET_SET(TD_TO_VNET(td));
	error = ifc_create_ifp_cloner(cloner, &ifcd, &ifp);
	CURVNET_RESTORE();
	if (error != 0) {
		crfree(cred);
		return (error);
	}

	/*
	 * A second reference outlives a failed install, to undo the create.
	 * ENXIO from the undo means the interface is already dying (an
	 * owning file's close destroyed it, or a destroy by name won).  A
	 * cloner refusing to destroy a clone it has just made is not
	 * expected; if one does, the interface stays and is reported.
	 */
	if_ref(ifp);
	error = ifdesc_install(td, ifp, uap->rights, owning, ifdflags, cred,
	    ifdesc_oflags(uap->flags), NULL, NULL, NULL, &fd);
	crfree(cred);
	if (error == 0)
		td->td_retval[0] = fd;
	else {
		int undo;

		undo = if_clone_destroy_ifp(ifp, NULL);
		if (undo != 0 && undo != ENXIO)
			log(LOG_WARNING, "ifnet_create: %s stays after a failed "
			    "install: destroy error %d\n", ifp->if_xname, undo);
	}
	if_rele(ifp);
	return (error);
}

/*
 * ifnet_derive(2): a new, never owning descriptor for the same interface
 * (or, with IFNET_DERIVE_PEER, the other interface of its pair, from the
 * cloner's peer method: EOPNOTSUPP for a cloner without one) with a subset
 * of the source's rights.  The derived-descriptor rule: the new entry is
 * no looser than the source entry fd names (its Capsicum rights and
 * limits, Boundary states and transfer ceiling, read together from that
 * entry), and the new file keeps the source file's credential, so the
 * minter, its stack and its mint-time privilege carry over whoever
 * derives.  A peer is referenced under ifnet_detach_sxlock, so it cannot
 * be destroyed between the lookup and the install; it may be in another
 * stack, where the new descriptor answers ENXIO until it is back.
 */
int
sys_ifnet_derive(struct thread *td, struct ifnet_derive_args *uap)
{
	struct fdinstall_prop prop = { 0 };
	struct filecaps caps = { 0 }, xcaps = { 0 };
	struct ifnetdesc *src;
	struct file *srcfp;
	struct ifnet *ifp;
	cap_rights_t needed;
	uint64_t held;
	uint8_t fdflags;
	int error, fd;

	AUDIT_ARG_FD(uap->fd);
	AUDIT_ARG_VALUE((long)uap->rights);
	AUDIT_ARG_FFLAGS(uap->flags);
	cap_rights_init_one(&needed, CAP_IOCTL);
	error = fget(td, uap->fd, &needed, &srcfp);
	if (error != 0)
		return (error);
	if (srcfp->f_ops != &ifdesc_ops) {
		error = EINVAL;
		goto out;
	}
	src = srcfp->f_data;
	held = atomic_load_acq_64(&src->ifd_rights);
	if ((held & IFNR_DERIVE) == 0 || (uap->rights & ~held) != 0) {
		error = ENOTCAPABLE;
		goto out;
	}
	if ((uap->flags & ~(IFNET_F_CLOEXEC | IFNET_F_CLOFORK |
	    IFNET_DERIVE_PEER)) != 0) {
		error = EINVAL;
		goto out;
	}
	error = fdprop_reopen_snapshot(td->td_proc->p_fd, uap->fd, srcfp,
	    &needed, &prop, &caps, &xcaps, &fdflags);
	if (error != 0)
		goto out;
	/* The entry flags carry no lookup constraint for an interface. */
	(void)fdflags;
	ifp = src->ifd_ifp;
	if ((uap->flags & IFNET_DERIVE_PEER) != 0) {
		error = if_clone_peer_ifp(ifp, &ifp);
		if (error != 0)
			goto out;
#ifdef IFDESC_TEST_HOOKS
		ifdesc_test_park(IFDESC_TEST_PARK_PEER);
#endif
	} else
		if_ref(ifp);
	error = ifdesc_install(td, ifp, uap->rights, false, src->ifd_flags,
	    srcfp->f_cred, ifdesc_oflags(uap->flags), &caps, &prop, &xcaps, &fd);
	if (error == 0)
		td->td_retval[0] = fd;
out:
	filecaps_free(&caps);
	filecaps_free(&xcaps);
	fdrop(srcfp, td);
	return (error);
}

#ifdef IFDESC_TEST_HOOKS
/*
 * Park points (options IFDESC_TEST_HOOKS, a test kernel only: a row of the
 * test-kernel option ledger, sys/conf/test-options, which names this
 * marker and the ifdesc_test_ symbol prefix).
 *
 * Writing a pid to debug.ifdesc.test_park_create (test_park_peer,
 * test_park_vreclaim, test_park_destroy, test_park_vnet_create) arms
 * that point for that process, one point at a time (EBUSY while one is
 * armed or parked; ESRCH for no such process).  The next thread of the
 * process to reach the point parks there, holding no lock, until
 * debug.ifdesc.test_park_release is written or a signal reaches it; the
 * point is then disarmed.  The points: IFDESC_TEST_PARK_CREATE in
 * if_clone_createif_nl(), after the driver created the interface and before
 * the cloner links it (an epair's b half is linked, its a half not);
 * IFDESC_TEST_PARK_PEER in ifnet_derive(2), after the peer is referenced
 * and before the descriptor is installed; IFDESC_TEST_PARK_VRECLAIM in
 * IFNIOC_VRECLAIM, after its jail is checked and held and before the move;
 * IFDESC_TEST_PARK_DESTROY in IFNIOC_DESTROY, after step 4 and before the
 * destroy re-checks the stack under ifnet_detach_sxlock;
 * IFDESC_TEST_PARK_VNET_CREATE in vnet_create(2), after its parent is
 * checked and held and before the prison is created.  A write of
 * debug.ifdesc.test_park_wait sleeps until a thread is parked; it fails
 * with ESRCH if nothing is armed or the armed process exits first (the
 * process_exit handler ends the wait).  Writing test_park_release with
 * nothing parked disarms.  An unarmed point reads one word.
 */
static const char ifdesc_test_marker[] __used =
    "@(#)5BSD IFDESC_TEST_HOOKS test kernel: not for publication";

enum ifdesc_test_state {
	IFDESC_TEST_IDLE,
	IFDESC_TEST_ARMED,
	IFDESC_TEST_PARKED,
	IFDESC_TEST_RELEASED,
};

static struct mtx ifdesc_test_mtx;
MTX_SYSINIT(ifdesc_test, &ifdesc_test_mtx, "ifdesc test park", MTX_DEF);
static int ifdesc_test_point;			/* (atomic, mtx) armed point */
static pid_t ifdesc_test_pid;			/* (mtx) armed process */
static enum ifdesc_test_state ifdesc_test_state; /* (mtx) */

void
ifdesc_test_park(int point)
{

	if (atomic_load_int(&ifdesc_test_point) != point)
		return;
	mtx_lock(&ifdesc_test_mtx);
	if (ifdesc_test_point != point ||
	    ifdesc_test_state != IFDESC_TEST_ARMED ||
	    ifdesc_test_pid != curproc->p_pid) {
		mtx_unlock(&ifdesc_test_mtx);
		return;
	}
	atomic_store_int(&ifdesc_test_point, 0);
	ifdesc_test_state = IFDESC_TEST_PARKED;
	wakeup(&ifdesc_test_state);
	while (ifdesc_test_state == IFDESC_TEST_PARKED &&
	    mtx_sleep(&ifdesc_test_state, &ifdesc_test_mtx, PCATCH,
	    "ifdpark", 0) == 0)
		;
	ifdesc_test_state = IFDESC_TEST_IDLE;
	ifdesc_test_pid = 0;
	wakeup(&ifdesc_test_state);
	mtx_unlock(&ifdesc_test_mtx);
}

static void
ifdesc_test_exit(void *arg __unused, struct proc *p)
{

	if (atomic_load_int(&ifdesc_test_point) == 0)
		return;
	mtx_lock(&ifdesc_test_mtx);
	if (ifdesc_test_state == IFDESC_TEST_ARMED &&
	    ifdesc_test_pid == p->p_pid) {
		atomic_store_int(&ifdesc_test_point, 0);
		ifdesc_test_state = IFDESC_TEST_IDLE;
		ifdesc_test_pid = 0;
		wakeup(&ifdesc_test_state);
	}
	mtx_unlock(&ifdesc_test_mtx);
}

static void
ifdesc_test_init(void *arg __unused)
{

	EVENTHANDLER_REGISTER(process_exit, ifdesc_test_exit, NULL,
	    EVENTHANDLER_PRI_ANY);
}
SYSINIT(ifdesc_test, SI_SUB_INIT_IF, SI_ORDER_ANY, ifdesc_test_init, NULL);

static SYSCTL_NODE(_debug, OID_AUTO, ifdesc, CTLFLAG_RD | CTLFLAG_MPSAFE, 0,
    "Interface descriptor test hooks (IFDESC_TEST_HOOKS)");

/* Arm point arg2 for the process whose pid is written. */
static int
ifdesc_test_arm_sysctl(SYSCTL_HANDLER_ARGS)
{
	struct proc *p;
	int error, pid;

	pid = 0;
	error = sysctl_handle_int(oidp, &pid, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	if (pid <= 0)
		return (EINVAL);
	p = pfind(pid);
	if (p == NULL)
		return (ESRCH);
	/*
	 * Under the process lock: an exit that has not set P_WEXIT yet runs
	 * the process_exit handler after this, which then sees the arming.
	 */
	mtx_lock(&ifdesc_test_mtx);
	if ((p->p_flag & P_WEXIT) != 0)
		error = ESRCH;
	else if (ifdesc_test_state != IFDESC_TEST_IDLE)
		error = EBUSY;
	else {
		ifdesc_test_pid = pid;
		ifdesc_test_state = IFDESC_TEST_ARMED;
		atomic_store_int(&ifdesc_test_point, (int)arg2);
	}
	mtx_unlock(&ifdesc_test_mtx);
	PROC_UNLOCK(p);
	return (error);
}
SYSCTL_PROC(_debug_ifdesc, OID_AUTO, test_park_create,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL,
    IFDESC_TEST_PARK_CREATE, ifdesc_test_arm_sysctl, "I",
    "Park the given process's next clone create before the cloner links it");
SYSCTL_PROC(_debug_ifdesc, OID_AUTO, test_park_peer,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL,
    IFDESC_TEST_PARK_PEER, ifdesc_test_arm_sysctl, "I",
    "Park the given process's next peer derive before the install");
SYSCTL_PROC(_debug_ifdesc, OID_AUTO, test_park_vreclaim,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL,
    IFDESC_TEST_PARK_VRECLAIM, ifdesc_test_arm_sysctl, "I",
    "Park the given process's next IFNIOC_VRECLAIM with its jail held");
SYSCTL_PROC(_debug_ifdesc, OID_AUTO, test_park_destroy,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL,
    IFDESC_TEST_PARK_DESTROY, ifdesc_test_arm_sysctl, "I",
    "Park the given process's next IFNIOC_DESTROY after its stack check");
SYSCTL_PROC(_debug_ifdesc, OID_AUTO, test_park_vnet_create,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL,
    IFDESC_TEST_PARK_VNET_CREATE, ifdesc_test_arm_sysctl, "I",
    "Park the given process's next vnet_create(2) with its parent checked");

static int
ifdesc_test_wait_sysctl(SYSCTL_HANDLER_ARGS)
{
	int error, v;

	v = 0;
	error = sysctl_handle_int(oidp, &v, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	mtx_lock(&ifdesc_test_mtx);
	while (ifdesc_test_state == IFDESC_TEST_ARMED) {
		error = mtx_sleep(&ifdesc_test_state, &ifdesc_test_mtx,
		    PCATCH, "ifdpwait", 0);
		if (error != 0)
			break;
	}
	if (error == 0 && ifdesc_test_state != IFDESC_TEST_PARKED)
		error = ESRCH;
	mtx_unlock(&ifdesc_test_mtx);
	return (error);
}
SYSCTL_PROC(_debug_ifdesc, OID_AUTO, test_park_wait,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    ifdesc_test_wait_sysctl, "I",
    "Sleep until a thread is parked (ESRCH: nothing armed, or it exited)");

static int
ifdesc_test_release_sysctl(SYSCTL_HANDLER_ARGS)
{
	int error, v;

	v = 0;
	error = sysctl_handle_int(oidp, &v, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	mtx_lock(&ifdesc_test_mtx);
	if (ifdesc_test_state == IFDESC_TEST_PARKED)
		ifdesc_test_state = IFDESC_TEST_RELEASED;
	else if (ifdesc_test_state == IFDESC_TEST_ARMED) {
		atomic_store_int(&ifdesc_test_point, 0);
		ifdesc_test_state = IFDESC_TEST_IDLE;
		ifdesc_test_pid = 0;
	}
	wakeup(&ifdesc_test_state);
	mtx_unlock(&ifdesc_test_mtx);
	return (0);
}
SYSCTL_PROC(_debug_ifdesc, OID_AUTO, test_park_release,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    ifdesc_test_release_sysctl, "I",
    "Release the parked thread, or disarm");

/*
 * debug.ifdesc.test_fd_descmint: write a descriptor number of the calling
 * process; read back struct ifdesc_test_descmint for that descriptor's file
 * credential: whether it carries CRED_FLAG_DESCMINT, and whether a crdup()
 * of it does (network-stacks-and-broker.md pin NS1-16).  Any descriptor
 * type; EBADF for none.  The read must come with the write.
 */
static int
ifdesc_test_descmint_sysctl(SYSCTL_HANDLER_ARGS)
{
	struct ifdesc_test_descmint out;
	struct file *fp;
	struct ucred *copy;
	int error, fd;

	if (req->newptr == NULL || req->oldptr == NULL)
		return (EINVAL);
	error = SYSCTL_IN(req, &fd, sizeof(fd));
	if (error != 0)
		return (error);
	error = fget(req->td, fd, &cap_no_rights, &fp);
	if (error != 0)
		return (error);
	memset(&out, 0, sizeof(out));
	out.itd_marked = (fp->f_cred->cr_flags & CRED_FLAG_DESCMINT) != 0;
	copy = crdup(fp->f_cred);
	out.itd_copy_marked = (copy->cr_flags & CRED_FLAG_DESCMINT) != 0;
	crfree(copy);
	fdrop(fp, req->td);
	return (SYSCTL_OUT(req, &out, sizeof(out)));
}
SYSCTL_PROC(_debug_ifdesc, OID_AUTO, test_fd_descmint,
    CTLTYPE_OPAQUE | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    ifdesc_test_descmint_sysctl, "S,ifdesc_test_descmint",
    "Write a descriptor number, read whether its credential is a mint's");

/*
 * ifdtest: a cloned interface whose driver checks the privilege it is asked
 * to (pins CP1-G1 to G6, network-stacks-and-broker.md 13).
 * - SIOCSIFMEDIA (a request of the IFNR_HW right) names it in ifr_media,
 *   IFDTEST_PRIV(p); with IFDTEST_F_CAPTURED the check is made on the
 *   captured credential below instead of the calling thread's.
 * - SIOCSDRVSPEC (a request of the IFNR_DRIVER right) names it in ifd_cmd.
 * - Coming up in the host's stack, it creates a UDP socket with the calling
 *   thread's credential and keeps it until it is destroyed: a driver that
 *   captures the credential of a request.  In a jail's stack it does not,
 *   because that socket's credential would keep the jail, and so the
 *   interface, for ever.
 */
struct ifdesc_test_softc {
	struct ifnet	*its_ifp;
	struct socket	*its_so;	/* (ifdesc_test_mtx) */
	LIST_ENTRY(ifdesc_test_softc) its_link; /* (ifdesc_test_mtx) */
};

static const char ifdesc_test_ifname[] = "ifdtest";
static MALLOC_DEFINE(M_IFDTEST, "ifdtest", "Interface descriptor test cloner");
static LIST_HEAD(, ifdesc_test_softc) ifdesc_test_softcs =
    LIST_HEAD_INITIALIZER(ifdesc_test_softcs);

VNET_DEFINE_STATIC(struct if_clone *, ifdesc_test_cloner);
#define	V_ifdesc_test_cloner	VNET(ifdesc_test_cloner)

static int
ifdesc_test_output(struct ifnet *ifp __unused, struct mbuf *m,
    const struct sockaddr *dst __unused, struct route *ro __unused)
{

	m_freem(m);
	return (0);
}

static void
ifdesc_test_capture(struct ifdesc_test_softc *sc)
{
	struct socket *so;
	struct thread *td;

	td = curthread;
	if (!IS_DEFAULT_VNET(curvnet))
		return;
	/* dq-ledger: kernel (IFDESC_TEST_HOOKS credential capture; I7) */
	if (socreate(PF_INET, &so, SOCK_DGRAM, IPPROTO_UDP, td->td_ucred,
	    td) != 0)
		return;
	mtx_lock(&ifdesc_test_mtx);
	if (sc->its_so == NULL) {
		sc->its_so = so;
		so = NULL;
	}
	mtx_unlock(&ifdesc_test_mtx);
	if (so != NULL)
		soclose(so);
}

/* The captured credential of sc, or of the newest capture if sc is NULL. */
static struct ucred *
ifdesc_test_captured(struct ifdesc_test_softc *sc)
{
	struct ucred *cred;

	cred = NULL;
	mtx_lock(&ifdesc_test_mtx);
	if (sc == NULL)
		LIST_FOREACH(sc, &ifdesc_test_softcs, its_link)
			if (sc->its_so != NULL)
				break;
	if (sc != NULL && sc->its_so != NULL)
		cred = crhold(sc->its_so->so_cred);
	mtx_unlock(&ifdesc_test_mtx);
	return (cred);
}

static int
ifdesc_test_ioctl(struct ifnet *ifp, u_long cmd, caddr_t data)
{
	struct ifdesc_test_softc *sc = ifp->if_softc;
	struct ifreq *ifr = (struct ifreq *)data;
	struct ucred *cred;
	int error;

	switch (cmd) {
	case SIOCSIFMEDIA:
		if ((ifr->ifr_media & IFDTEST_F_CAPTURED) == 0)
			return (priv_check(curthread, ifr->ifr_media));
		cred = ifdesc_test_captured(sc);
		if (cred == NULL)
			return (ENXIO);
		error = priv_check_cred(cred,
		    ifr->ifr_media & ~IFDTEST_F_CAPTURED);
		crfree(cred);
		return (error);
	case SIOCSDRVSPEC:
		return (priv_check(curthread, ((struct ifdrv *)data)->ifd_cmd));
	case SIOCSIFFLAGS:
		if ((ifp->if_flags & IFF_UP) != 0)
			ifdesc_test_capture(sc);
		return (0);
	case SIOCSIFMTU:
		ifp->if_mtu = ifr->ifr_mtu;
		return (0);
	default:
		return (EINVAL);
	}
}

static int
ifdesc_test_clone_create(struct if_clone *ifc __unused, int unit,
    caddr_t params __unused)
{
	struct ifdesc_test_softc *sc;
	struct ifnet *ifp;

	sc = malloc(sizeof(*sc), M_IFDTEST, M_WAITOK | M_ZERO);
	ifp = sc->its_ifp = if_alloc(IFT_OTHER);
	ifp->if_softc = sc;
	if_initname(ifp, ifdesc_test_ifname, unit);
	ifp->if_mtu = ETHERMTU;
	ifp->if_drv_flags = IFF_DRV_RUNNING;
	ifp->if_ioctl = ifdesc_test_ioctl;
	ifp->if_output = ifdesc_test_output;
	mtx_lock(&ifdesc_test_mtx);
	LIST_INSERT_HEAD(&ifdesc_test_softcs, sc, its_link);
	mtx_unlock(&ifdesc_test_mtx);
	if_attach(ifp);
	bpfattach(ifp, DLT_NULL, sizeof(uint32_t));
	return (0);
}

static void
ifdesc_test_clone_destroy(struct ifnet *ifp)
{
	struct ifdesc_test_softc *sc = ifp->if_softc;

	bpfdetach(ifp);
	if_detach(ifp);
	mtx_lock(&ifdesc_test_mtx);
	LIST_REMOVE(sc, its_link);
	mtx_unlock(&ifdesc_test_mtx);
	if_free(ifp);
	if (sc->its_so != NULL)
		soclose(sc->its_so);
	free(sc, M_IFDTEST);
}

static void
ifdesc_test_vnet_init(const void *unused __unused)
{

	V_ifdesc_test_cloner = if_clone_simple(ifdesc_test_ifname,
	    ifdesc_test_clone_create, ifdesc_test_clone_destroy, 0);
}
VNET_SYSINIT(ifdesc_test_vnet_init, SI_SUB_PSEUDO, SI_ORDER_ANY,
    ifdesc_test_vnet_init, NULL);

static void
ifdesc_test_vnet_uninit(const void *unused __unused)
{

	if_clone_detach(V_ifdesc_test_cloner);
}
VNET_SYSUNINIT(ifdesc_test_vnet_uninit, SI_SUB_INIT_IF, SI_ORDER_ANY,
    ifdesc_test_vnet_uninit, NULL);

static SYSCTL_NODE(_debug, OID_AUTO, ifdtest, CTLFLAG_RD | CTLFLAG_MPSAFE, 0,
    "The ifdtest interface (IFDESC_TEST_HOOKS)");

/*
 * What a check of PRIV_NET_SETIFMTU on the newest captured credential
 * answers in the reading thread, outside any descriptor operation
 * (CP1-G3); the read itself fails with ENXIO if nothing is captured.
 */
static int
ifdesc_test_captured_sysctl(SYSCTL_HANDLER_ARGS)
{
	struct ucred *cred;
	int v;

	cred = ifdesc_test_captured(NULL);
	if (cred == NULL)
		return (ENXIO);
	v = priv_check_cred(cred, PRIV_NET_SETIFMTU);
	crfree(cred);
	return (sysctl_handle_int(oidp, &v, 0, req));
}
SYSCTL_PROC(_debug_ifdtest, OID_AUTO, captured_check,
    CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0,
    ifdesc_test_captured_sysctl, "I",
    "Errno of a privilege check on the credential ifdtest captured");
#endif /* IFDESC_TEST_HOOKS */
