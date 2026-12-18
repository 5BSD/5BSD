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
 * Locking: ifdesc_mtx protects every if_descs list and each descriptor's
 * hang-up state and knote list; it is held across no call that sleeps.
 * The departure handler, which runs under ifnet_detach_sxlock when an
 * interface is destroyed, marks the hang-up.  Ordinary requests hold
 * ifnet_detach_sxlock in no mode.
 */

#include "opt_inet.h"
#include "opt_inet6.h"
#include "opt_mac.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/eventhandler.h>
#include <sys/event.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/filio.h>
#include <sys/jail.h>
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
#include <sys/sysproto.h>
#include <sys/ucred.h>
#include <sys/user.h>

#include <net/if.h>
#include <net/if_var.h>
#include <net/if_private.h>
#include <net/if_desc.h>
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
	bool		ifd_hup;	/* destroyed (ifdesc_mtx) */
	LIST_ENTRY(ifnetdesc) ifd_link;	/* on ifp->if_descs (ifdesc_mtx) */
	struct selinfo	ifd_sel;	/* hang-up; knotes under ifdesc_mtx */
};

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
ifdesc_alloc(struct ifnet *ifp, uint64_t rights)
{
	struct ifnetdesc *ifd;

	ifd = malloc(sizeof(*ifd), M_IFNETDESC, M_WAITOK | M_ZERO);
	ifd->ifd_ifp = ifp;
	ifd->ifd_rights = rights;
	knlist_init_mtx(&ifd->ifd_sel.si_note, &ifdesc_mtx);
	ifdesc_link(ifd);
	return (ifd);
}

static int
ifdesc_close(struct file *fp, struct thread *td __unused)
{
	struct ifnetdesc *ifd = fp->f_data;

	fp->f_ops = &badfileops;
	fp->f_data = NULL;
	mtx_lock(&ifdesc_mtx);
	LIST_REMOVE(ifd, ifd_link);
	knlist_clear(&ifd->ifd_sel.si_note, 1);
	mtx_unlock(&ifdesc_mtx);
	seldrain(&ifd->ifd_sel);
	knlist_destroy(&ifd->ifd_sel.si_note);
	if_rele(ifd->ifd_ifp);
	free(ifd, M_IFNETDESC);
	return (0);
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
ifdesc_info(struct ifnetdesc *ifd, struct ifnet *ifp, struct ifnet_info *ii)
{

	memset(ii, 0, sizeof(*ii));
	IF_ADDR_WLOCK(ifp);
	strlcpy(ii->ifni_name, ifp->if_xname, sizeof(ii->ifni_name));
	IF_ADDR_WUNLOCK(ifp);
	ii->ifni_index = ifp->if_index;
	ii->ifni_gen = ifp->if_idxgen;
	ii->ifni_rights = atomic_load_acq_64(&ifd->ifd_rights);
#ifdef VIMAGE
	if (ifp->if_home_vnet != ifp->if_vnet)
		ii->ifni_flags |= IFNI_F_LOANED;
#endif
}

/*
 * ioctl(2) on an interface descriptor, in this order (2.4):
 * 1. Capsicum: CAP_IOCTL and cap_ioctls_limit, checked by kern_ioctl.
 * 2. Table and right: global or unknown commands ENOTTY, a missing right
 *    ENOTCAPABLE, IFNR_DRIVER requests ECAPMODE in capability mode.
 * 3. Name field: the first IFNAMSIZ bytes must be zero (EINVAL); a request
 *    can never name another interface.
 * 4. Stack: in the minter's vnet, the index must still give this
 *    interface (ENXIO); EBUSY if that vnet is shutting down.
 * 5. Handler, under the minter's credential.
 * IFNIOC_LIMIT changes only the descriptor and takes neither 3 nor 4.
 */
static int
ifdesc_ioctl(struct file *fp, u_long cmd, void *data,
    struct ucred *active_cred __unused, struct thread *td)
{
	struct epoch_tracker et;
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
			route = IFDR_UNKNOWN;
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
	if (cmd != IFNIOC_INFO && !ifdesc_name_empty(data))
		return (EINVAL);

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
	default:
		MPASS(cmd == IFNIOC_INFO);
		ifdesc_info(ifd, ifp, data);
		error = 0;
		break;
	}
	/*
	 * As ifioctl after the protocol or driver request: an address that
	 * brought the interface up completes if_up (SIOCSIFFLAGS does its
	 * own in ifhwioctl).
	 */
	if (route != IFDR_HW && !(oif_flags & IFF_UP) &&
	    (ifp->if_flags & IFF_UP))
		if_up(ifp);
	td->td_ucred = oldcred;
	if_rele(ifp);
	CURVNET_RESTORE();
	return (error);
}

/*
 * Install a descriptor for ifp (its reference passed in) with the given
 * file credential; prop and the caps may be NULL (defaults).
 */
static int
ifdesc_install(struct thread *td, struct ifnet *ifp, uint64_t rights,
    struct ucred *cred, int oflags, struct filecaps *caps,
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
	ifd = ifdesc_alloc(ifp, rights);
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

	error = ifdesc_mint_check(td->td_ucred, uap->rights);
	if (error != 0) {
		if_rele(ifp);
		return (error);
	}
	error = ifdesc_install(td, ifp, uap->rights, td->td_ucred,
	    ifdesc_oflags(uap->flags), NULL, NULL, NULL, &fd);
	if (error == 0)
		td->td_retval[0] = fd;
	return (error);
}

/*
 * ifnet_derive(2): a new, never owning descriptor for the same interface
 * (or, with IFNET_DERIVE_PEER, its peer: EOPNOTSUPP until a cloner
 * provides one) with a subset of the source's rights.  The derived-
 * descriptor rule: the new entry is no looser than the source entry fd
 * names (its Capsicum rights and limits, Boundary states and transfer
 * ceiling, read together from that entry), and the new file keeps the
 * source file's credential, so the minter, its stack and its mint-time
 * privilege carry over whoever derives.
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
	if ((uap->flags & IFNET_DERIVE_PEER) != 0) {
		error = EOPNOTSUPP;
		goto out;
	}
	error = fdprop_reopen_snapshot(td->td_proc->p_fd, uap->fd, srcfp,
	    &needed, &prop, &caps, &xcaps, &fdflags);
	if (error != 0)
		goto out;
	/* The entry flags carry no lookup constraint for an interface. */
	(void)fdflags;
	ifp = src->ifd_ifp;
	if_ref(ifp);
	error = ifdesc_install(td, ifp, uap->rights, srcfp->f_cred,
	    ifdesc_oflags(uap->flags), &caps, &prop, &xcaps, &fd);
	if (error == 0)
		td->td_retval[0] = fd;
out:
	filecaps_free(&caps);
	filecaps_free(&xcaps);
	fdrop(srcfp, td);
	return (error);
}
