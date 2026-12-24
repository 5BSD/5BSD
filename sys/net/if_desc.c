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
#include <sys/sx.h>
#include <sys/sysctl.h>
#include <sys/syslog.h>
#include <sys/sysproto.h>
#include <sys/ucred.h>
#include <sys/user.h>

#include <net/if.h>
#include <net/if_types.h>
#include <net/if_var.h>
#include <net/if_clone.h>
#include <net/if_private.h>
#include <net/if_desc.h>
#include <net/if_data.h>
#include <net/vnet.h>
#include <net/vnet_desc.h>

extern int (*lagg_port_member_p)(struct ifnet *, struct ifnet *, bool);
#include <net/if_vlan_var.h>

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
	const struct ifnet_data_ops *ifd_data_ops; /* provider reference */
	void		*ifd_data;	/* provider-owned data handle */
	struct ifnet	*ifd_ifp;	/* if_ref held */
	uint64_t	ifd_rights;	/* IFNR_*; only shrinks (atomic) */
	uint32_t	ifd_vlan_range;	/* packed lo/hi; only narrows */
	bool		ifd_owning;	/* last close destroys (const) */
	bool		ifd_hup;	/* destroyed (ifdesc_mtx) */
	LIST_ENTRY(ifnetdesc) ifd_link;	/* on ifp->if_descs (ifdesc_mtx) */
	struct selinfo	ifd_sel;	/* hang-up; knotes under ifdesc_mtx */
};

static MALLOC_DEFINE(M_IFNETDESC, "ifnetdesc", "network interface descriptors");

CTASSERT(IFNET_NAMESIZE == IFNAMSIZ);
CTASSERT(sizeof(((struct ifnet_info *)0)->ifni_name) == IFNAMSIZ);

static struct mtx ifdesc_mtx;
MTX_SYSINIT(ifdesc_mtx, &ifdesc_mtx, "ifdesc", MTX_DEF);

/*
 * The registry lives in the core, not in an optional driver module. A final
 * release happens only after its close callback has returned into the core,
 * so successful unregister cannot race the callback's return instructions.
 */
static struct mtx ifdata_mtx;
MTX_SYSINIT(ifdata_mtx, &ifdata_mtx, "ifdata provider", MTX_DEF);
static const struct ifnet_data_ops *ifdata_provider;
static u_int ifdata_refs;

int
ifnet_data_register(const struct ifnet_data_ops *ops)
{
	int error;

	if (ops == NULL || ops->open == NULL || ops->close == NULL ||
	    ops->read == NULL || ops->write == NULL || ops->ioctl == NULL ||
	    ops->poll == NULL || ops->kqfilter == NULL)
		return (EINVAL);
	mtx_lock(&ifdata_mtx);
	error = ifdata_provider != NULL ? EBUSY : 0;
	if (error == 0)
		ifdata_provider = ops;
	mtx_unlock(&ifdata_mtx);
	return (error);
}

int
ifnet_data_unregister(const struct ifnet_data_ops *ops)
{
	int error;

	mtx_lock(&ifdata_mtx);
	if (ops == NULL || ifdata_provider != ops)
		error = EINVAL;
	else if (ifdata_refs != 0)
		error = EBUSY;
	else {
		ifdata_provider = NULL;
		error = 0;
	}
	mtx_unlock(&ifdata_mtx);
	return (error);
}

const struct ifnet_data_ops *
ifnet_data_acquire(void)
{
	const struct ifnet_data_ops *ops;

	mtx_lock(&ifdata_mtx);
	ops = ifdata_provider;
	if (ops != NULL) {
		if (ifdata_refs == UINT_MAX)
			ops = NULL;
		else
			ifdata_refs++;
	}
	mtx_unlock(&ifdata_mtx);
	return (ops);
}

void
ifnet_data_release(const struct ifnet_data_ops *ops)
{

	mtx_lock(&ifdata_mtx);
	KASSERT(ops != NULL && ops == ifdata_provider && ifdata_refs > 0,
	    ("unbalanced interface data provider reference"));
	ifdata_refs--;
	mtx_unlock(&ifdata_mtx);
}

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

/* Data operations do not re-enter the minter's network stack. */
static int
ifdata_read(struct file *fp, struct uio *uio,
    struct ucred *active_cred __unused, int flags,
    struct thread *td __unused)
{
	struct ifnetdesc *ifd = fp->f_data;
	int ioflag;

	ioflag = fp->f_flag;
	if ((flags & FOF_NBIO) != 0)
		ioflag |= O_NONBLOCK;
	return (ifd->ifd_data_ops->read(ifd->ifd_data, uio, ioflag));
}

static int
ifdata_write(struct file *fp, struct uio *uio,
    struct ucred *active_cred __unused, int flags,
    struct thread *td __unused)
{
	struct ifnetdesc *ifd = fp->f_data;
	int ioflag;

	ioflag = fp->f_flag;
	if ((flags & FOF_NBIO) != 0)
		ioflag |= O_NONBLOCK;
	return (ifd->ifd_data_ops->write(ifd->ifd_data, uio, ioflag));
}

static int
ifdata_ioctl(struct file *fp, u_long cmd, void *data,
    struct ucred *active_cred __unused, struct thread *td)
{
	struct ifnetdesc *ifd = fp->f_data;

	return (ifd->ifd_data_ops->ioctl(ifd->ifd_data, cmd, data,
	    fp->f_flag, td));
}

static int
ifdata_poll(struct file *fp, int events,
    struct ucred *active_cred __unused, struct thread *td)
{
	struct ifnetdesc *ifd = fp->f_data;

	return (ifd->ifd_data_ops->poll(ifd->ifd_data, events, td));
}

static int
ifdata_kqfilter(struct file *fp, struct knote *kn)
{
	struct ifnetdesc *ifd = fp->f_data;

	return (ifd->ifd_data_ops->kqfilter(ifd->ifd_data, kn));
}

static const struct fileops ifdata_ops = {
	.fo_read = ifdata_read,
	.fo_write = ifdata_write,
	.fo_truncate = invfo_truncate,
	.fo_ioctl = ifdata_ioctl,
	.fo_poll = ifdata_poll,
	.fo_kqfilter = ifdata_kqfilter,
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
	{ IFNR_MEMBERS,	{ PRIV_NET_BRIDGE, PRIV_NET_HWIOCTL, PRIV_NET_LAGG } },
	{ IFNR_HW,	{ PRIV_NET_HWIOCTL, PRIV_NET_SETIFPHYS,
			  PRIV_NET_SETLLADDR } },
	{ IFNR_NAME,	{ PRIV_NET_SETIFNAME } },
	{ IFNR_LABEL,	{ PRIV_NET_SETIFMAC } },
	{ IFNR_VMOVE,	{ PRIV_NET_SETIFVNET } },
	{ IFNR_DESTROY,	{ PRIV_NET_IFDESTROY } },
	{ IFNR_SPAWN,	{ PRIV_NET_IFCREATE, PRIV_NET_HWIOCTL,
			  PRIV_NET_BRIDGE } },
	{ IFNR_JOIN,	{ PRIV_NET_SETIFFLAGS, PRIV_NET_SETIFMTU,
			  PRIV_NET_SETIFCAP } },
};

#define	IFNR_KNOWN	(IFNR_ALL | IFNR_DRIVER)
#define	IFD_VLAN_RANGE(lo, hi)	((uint32_t)(lo) | ((uint32_t)(hi) << 16))
#define	IFD_VLAN_LO(range)	((uint16_t)(range))
#define	IFD_VLAN_HI(range)	((uint16_t)((range) >> 16))
#define	IFD_VLAN_RANGE_DEFAULT	IFD_VLAN_RANGE(1, 4094)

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
	IFDR_VLAN_SET,
	IFDR_VLAN_CLEAR,
	IFDR_LAGG_ADD,
	IFDR_LAGG_DEL,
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
ifdesc_alloc(struct ifnet *ifp, uint64_t rights, bool owning,
    uint32_t vlan_range)
{
	struct ifnetdesc *ifd;

	ifd = malloc(sizeof(*ifd), M_IFNETDESC, M_WAITOK | M_ZERO);
	ifd->ifd_ifp = ifp;
	ifd->ifd_rights = rights;
	ifd->ifd_vlan_range = vlan_range;
	ifd->ifd_owning = owning;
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
	if (ifd->ifd_data_ops != NULL) {
		ifd->ifd_data_ops->close(ifd->ifd_data);
		ifnet_data_release(ifd->ifd_data_ops);
	}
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
	if (ifd->ifd_data_ops != NULL)
		kif->kf_un.kf_ifnet.kf_ifnet_flags |= KF_IFNET_DATA;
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

/* A VLAN range is descriptor-local and can only be narrowed. */
static int
ifdesc_limit_vlan(struct ifnetdesc *ifd,
    const struct ifnet_vlan_range *requested)
{
	uint32_t old, next;

	if (requested->ivr_lo == 0 || requested->ivr_lo > requested->ivr_hi ||
	    requested->ivr_hi > 4094)
		return (EINVAL);
	next = IFD_VLAN_RANGE(requested->ivr_lo, requested->ivr_hi);
	old = atomic_load_acq_32(&ifd->ifd_vlan_range);
	do {
		if (requested->ivr_lo < IFD_VLAN_LO(old) ||
		    requested->ivr_hi > IFD_VLAN_HI(old))
			return (EPERM);
	} while (!atomic_fcmpset_32(&ifd->ifd_vlan_range, &old, next));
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
	if (ifd->ifd_owning)
		ii->ifni_flags |= IFNI_F_OWNING;
#ifdef VIMAGE
	if (ifp->if_home_vnet != ifp->if_vnet)
		ii->ifni_flags |= IFNI_F_LOANED;
#endif
}

#ifdef VIMAGE
/*
 * The target of IFNIOC_VMOVE and IFNIOC_VRECLAIM (2.5) may be a jail
 * descriptor or a VNET descriptor.  The target must have its own stack and
 * be a strict descendant of the owner of this interface descriptor's
 * minter's prison; network-only prisons are transparent to that ancestry.
 * Returned held.
 */
static int
ifdesc_vjail(struct thread *td, struct file *fp, int jfd, struct prison **prp)
{
	cap_rights_t caprights;
	struct prison *pr;
	struct prison *owner;
	struct file *jfp;
	struct ucred *jdcred;
	int error;

	/* First identify the object without consuming either object's authority. */
	cap_rights_init(&caprights);
	error = fget(td, jfd, &caprights, &jfp);
	if (error != 0)
		return (error);
	if (jfp->f_type == DTYPE_VNET) {
		fdrop(jfp, td);
		cap_rights_init_one(&caprights, CAP_IOCTL);
		error = fget(td, jfd, &caprights, &jfp);
		if (error != 0)
			return (error);
		error = vnetdesc_get_prison(jfp, VNR_IFMOVE, &pr);
		fdrop(jfp, td);
		if (error != 0)
			return (error);
	} else {
		fdrop(jfp, td);
		error = jaildesc_find(td, jfd, &cap_jail_ifmove_rights, &pr,
		    &jdcred);
		if (error != 0)
			return (error);
		error = priv_check_cred(jdcred, PRIV_NET_SETIFVNET);
		crfree(jdcred);
		if (error != 0) {
			prison_free(pr);
			return (error);
		}
	}
	owner = prison_owner(fp->f_cred->cr_prison);
	sx_slock(&allprison_lock);
	if (pr == owner || !prison_ischild(owner, pr))
		error = EPERM;
	else if ((pr->pr_flags & PR_VNET) == 0)
		error = EINVAL;
	else if (!prison_isalive(pr))
		error = ENOENT;
	else
		error = 0;
	sx_sunlock(&allprison_lock);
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
		case IFNIOC_LIMIT_VLAN:
			return (ifdesc_limit_vlan(ifd, data));
		case IFNIOC_VLAN_SET:
			need = IFNR_MEMBERS;
			route = IFDR_VLAN_SET;
			break;
		case IFNIOC_VLAN_CLEAR:
			need = IFNR_MEMBERS;
			route = IFDR_VLAN_CLEAR;
			break;
		case IFNIOC_LAGG_ADD:
			need = IFNR_MEMBERS;
			route = IFDR_LAGG_ADD;
			break;
		case IFNIOC_LAGG_DEL:
			need = IFNR_MEMBERS;
			route = IFDR_LAGG_DEL;
			break;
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
		error = ifdesc_vreclaim(td, fp, ifd->ifd_ifp, *(int *)data);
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
	case IFDR_VLAN_SET:
	case IFDR_VLAN_CLEAR:
		if (ifp->if_type != IFT_L2VLAN)
			error = ENOTTY;
		else if (route == IFDR_VLAN_CLEAR) {
			sx_slock(&ifnet_detach_sxlock);
			error = vlan_parent_p == NULL ? ENXIO :
			    (*vlan_parent_p)(ifp, NULL, 0, 0);
			sx_sunlock(&ifnet_detach_sxlock);
		} else {
			struct ifnet_member_req *req;
			struct file *mfp;
			struct ifnetdesc *mifd;
			cap_rights_t caprights;
			struct ifnet *parent;
			int i;

			req = data;
			if (req->imr_flags != 0 || req->imr_tag == 0 ||
			    req->imr_tag > 4094) {
				error = EINVAL;
				break;
			}
			for (i = 0; i < nitems(req->imr_spare); i++)
				if (req->imr_spare[i] != 0)
					break;
			if (i != nitems(req->imr_spare)) {
				error = EINVAL;
				break;
			}
			cap_rights_init_one(&caprights, CAP_IOCTL);
			error = fget(td, req->imr_fd, &caprights, &mfp);
			if (error != 0)
				break;
			if (mfp->f_type != DTYPE_IFNET) {
				error = EINVAL;
				goto vlan_member_out;
			}
			mifd = mfp->f_data;
			if ((atomic_load_acq_64(&mifd->ifd_rights) & IFNR_JOIN) == 0) {
				error = ENOTCAPABLE;
				goto vlan_member_out;
			}
			parent = mifd->ifd_ifp;
			if (CRED_TO_VNET(mfp->f_cred) != curvnet ||
			    parent->if_vnet != curvnet) {
				error = EXDEV;
				goto vlan_member_out;
			}
			sx_slock(&ifnet_detach_sxlock);
			if ((parent->if_flags & IFF_DYING) != 0)
				error = ENXIO;
			else if (req->imr_tag < IFD_VLAN_LO(atomic_load_acq_32(
			    &mifd->ifd_vlan_range)) || req->imr_tag >
			    IFD_VLAN_HI(atomic_load_acq_32(&mifd->ifd_vlan_range)))
				error = EPERM;
			else
				error = vlan_parent_p == NULL ? ENXIO :
				    (*vlan_parent_p)(ifp, parent, req->imr_tag,
				    req->imr_proto);
			sx_sunlock(&ifnet_detach_sxlock);
vlan_member_out:
			fdrop(mfp, td);
		}
		break;
	case IFDR_LAGG_ADD:
	case IFDR_LAGG_DEL: {
		struct ifnet_member_req *req;
		struct file *mfp;
		struct ifnetdesc *mifd;
		cap_rights_t caprights;
		struct ifnet *member;
		int i;

		req = data;
		if (req->imr_flags != 0 || req->imr_tag != 0 ||
		    req->imr_proto != 0) {
			error = EINVAL;
			break;
		}
		for (i = 0; i < nitems(req->imr_spare); i++)
			if (req->imr_spare[i] != 0)
				break;
		if (i != nitems(req->imr_spare)) {
			error = EINVAL;
			break;
		}
		cap_rights_init_one(&caprights, CAP_IOCTL);
		error = fget(td, req->imr_fd, &caprights, &mfp);
		if (error != 0)
			break;
		if (mfp->f_type != DTYPE_IFNET) {
			error = EINVAL;
			goto lagg_member_out;
		}
		mifd = mfp->f_data;
		if ((atomic_load_acq_64(&mifd->ifd_rights) & IFNR_JOIN) == 0) {
			error = ENOTCAPABLE;
			goto lagg_member_out;
		}
		member = mifd->ifd_ifp;
		if (CRED_TO_VNET(mfp->f_cred) != curvnet ||
		    member->if_vnet != curvnet) {
			error = EXDEV;
			goto lagg_member_out;
		}
		sx_slock(&ifnet_detach_sxlock);
		if ((member->if_flags & IFF_DYING) != 0)
			error = ENXIO;
		else if (lagg_port_member_p == NULL)
			error = ENXIO;
		else
			error = (*lagg_port_member_p)(ifp, member,
			    route == IFDR_LAGG_ADD);
		sx_sunlock(&ifnet_detach_sxlock);
lagg_member_out:
		fdrop(mfp, td);
		break;
	}
	default:
		MPASS(route == IFDR_INFO);
		ifdesc_info(ifd, ifp, data);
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
    bool owning, struct ucred *cred, int oflags, struct filecaps *caps,
    const struct fdinstall_prop *prop, struct filecaps *xcaps,
    uint32_t vlan_range, int *fdp)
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
	ifd = ifdesc_alloc(ifp, rights, owning, vlan_range);
	finit(fp, FREAD | FWRITE, DTYPE_IFNET, ifd, &ifdesc_ops);
	error = finstall_refed_gate_xcaps(td, fp, fdp, oflags, caps, prop,
	    xcaps, NULL);
	if (error != 0)
		fdrop(fp, td);
	return (error);
}

/*
 * Open under the detach interlock, but install and unwind outside it: a
 * provider close may destroy a transient interface and take it exclusively.
 * The source file remains referenced throughout, preserving ifp and cred.
 */
static int
ifdata_install(struct thread *td, struct ifnet *ifp, struct ucred *cred,
    int oflags, struct filecaps *caps, const struct fdinstall_prop *prop,
    struct filecaps *xcaps, int *fdp)
{
	const struct ifnet_data_ops *ops;
	struct ifnetdesc *ifd;
	struct file *fp;
	void *handle;
	int error;

	ops = ifnet_data_acquire();
	if (ops == NULL)
		return (EOPNOTSUPP);
	error = falloc_noinstall(td, &fp);
	if (error != 0) {
		ifnet_data_release(ops);
		return (error);
	}
	sx_slock(&ifnet_detach_sxlock);
	if ((ifp->if_flags & IFF_DYING) != 0 ||
	    ifp->if_vnet != CRED_TO_VNET(cred))
		error = ENXIO;
#ifdef VIMAGE
	else if (VNET_IS_SHUTTING_DOWN(ifp->if_vnet))
		error = EBUSY;
#endif
	else
		error = ops->open(ifp, td, &handle);
	sx_sunlock(&ifnet_detach_sxlock);
	if (error != 0) {
		fdrop(fp, td);
		ifnet_data_release(ops);
		return (error);
	}
	if (cred != fp->f_cred) {
		crfree(fp->f_cred);
		fp->f_cred = crhold(cred);
	}
	if_ref(ifp);
	ifd = ifdesc_alloc(ifp, 0, false, IFD_VLAN_RANGE_DEFAULT);
	ifd->ifd_data_ops = ops;
	ifd->ifd_data = handle;
	finit(fp, FREAD | FWRITE, DTYPE_IFNET, ifd, &ifdata_ops);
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
	error = ifdesc_install(td, ifp, uap->rights, false, td->td_ucred,
	    ifdesc_oflags(uap->flags), NULL, NULL, NULL,
	    IFD_VLAN_RANGE_DEFAULT, &fd);
	if (error == 0)
		td->td_retval[0] = fd;
	return (error);
}

static struct ucred *
ifdesc_cred_stack(struct ucred *src, struct prison *pr)
{
	struct ucred *cred;

	cred = crdup(src);
	prison_hold(pr);
	prison_free(cred->cr_prison);
	cred->cr_prison = pr;
	return (cred);
}

static int
ifdesc_target_check(struct file *fp, struct prison *pr)
{
	struct prison *owner;
	int error;

	owner = prison_owner(fp->f_cred->cr_prison);
	sx_slock(&allprison_lock);
	if (!prison_isalive(pr))
		error = ENOENT;
	else if (owner != pr && !prison_ischild(owner, pr))
		error = EXDEV;
	else
		error = 0;
	sx_sunlock(&allprison_lock);
	return (error);
}

int
sys_ifnet_open_at(struct thread *td, struct ifnet_open_at_args *uap)
{
	struct epoch_tracker et;
	cap_rights_t caprights;
	struct fdinstall_prop prop = { 0 };
	struct filecaps caps = { 0 }, xcaps = { 0 };
	uint8_t fdflags;
	char name[IFNAMSIZ];
	struct file *fp;
	struct ifnet *ifp;
	struct prison *pr;
	struct ucred *cred;
	int error, fd;

	if ((uap->flags & ~(IFNET_F_CLOEXEC | IFNET_F_CLOFORK)) != 0 ||
	    (uap->rights & ~IFNR_ALL) != 0 ||
	    (uap->name == NULL) == (uap->index == 0))
		return (EINVAL);
	if (uap->name != NULL) {
		error = copyinstr(uap->name, name, sizeof(name), NULL);
		if (error != 0)
			return (error);
		AUDIT_ARG_TEXT(name);
	}
	AUDIT_ARG_FD(uap->vfd);
	AUDIT_ARG_CMD(uap->index);
	AUDIT_ARG_VALUE((long)uap->rights);
	AUDIT_ARG_FFLAGS(uap->flags);

	cap_rights_init_one(&caprights, CAP_IOCTL);
	error = fget(td, uap->vfd, &caprights, &fp);
	if (error != 0)
		return (error);
	error = vnetdesc_get_prison(fp, VNR_IFOPEN, &pr);
	if (error != 0)
		goto out_fp;
	error = ifdesc_target_check(fp, pr);
	if (error != 0)
		goto out_pr;
	error = fdprop_reopen_snapshot(td->td_proc->p_fd, uap->vfd, fp,
	    &caprights, &prop, &caps, &xcaps, &fdflags);
	if (error != 0)
		goto out_pr;
	/* The VNET ceiling is not a ceiling for an interface descriptor. */
	if (!filecaps_full(&xcaps))
		prop.fip_xfer_state = CAP_XFER_NONE;
	cred = ifdesc_cred_stack(fp->f_cred, pr);
	CURVNET_SET(pr->pr_vnet);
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
		error = ENXIO;
	else {
		error = ifdesc_mint_check(cred, uap->rights);
		if (error == 0)
			error = ifdesc_install(td, ifp, uap->rights, false, cred,
			    ifdesc_oflags(uap->flags), NULL, &prop, NULL,
			    IFD_VLAN_RANGE_DEFAULT, &fd);
		else
			if_rele(ifp);
		if (error == 0)
			td->td_retval[0] = fd;
	}
	crfree(cred);
out_pr:
	prison_free(pr);
out_fp:
	filecaps_free(&caps);
	filecaps_free(&xcaps);
	fdrop(fp, td);
	return (error);
}

int
sys_ifnet_derive_at(struct thread *td, struct ifnet_derive_at_args *uap)
{
	struct fdinstall_prop prop, vprop;
	struct filecaps caps, xcaps, vcaps, vxcaps;
	struct ifnetdesc *ifd;
	struct file *fp, *vfp;
	struct ifnet *ifp;
	struct prison *pr;
	struct ucred *cred;
	cap_rights_t needed;
	uint64_t held;
	uint8_t fdflags, vfdflags;
	int error, fd;

	if ((uap->rights & ~IFNR_ALL) != 0 ||
	    (uap->flags & ~(IFNET_F_CLOEXEC | IFNET_F_CLOFORK)) != 0)
		return (EINVAL);
	AUDIT_ARG_FD(uap->fd);
	AUDIT_ARG_CMD(uap->vfd);
	AUDIT_ARG_VALUE((long)uap->rights);
	AUDIT_ARG_FFLAGS(uap->flags);

	cap_rights_init_one(&needed, CAP_IOCTL);
	error = fget(td, uap->vfd, &needed, &vfp);
	if (error != 0)
		return (error);
	error = vnetdesc_get_prison(vfp, VNR_IFMINT, &pr);
	if (error != 0)
		goto out_vfp;
	error = fget(td, uap->fd, &needed, &fp);
	if (error != 0)
		goto out_pr;
	if (fp->f_ops != &ifdesc_ops) {
		error = EINVAL;
		goto out_fp;
	}
	error = ifdesc_target_check(fp, pr);
	if (error != 0)
		goto out_fp;
	ifd = fp->f_data;
	held = atomic_load_acq_64(&ifd->ifd_rights);
	if ((held & IFNR_DERIVE) == 0 || (uap->rights & ~held) != 0) {
		error = ENOTCAPABLE;
		goto out_fp;
	}

	filecaps_init(&caps);
	filecaps_init(&xcaps);
	filecaps_init(&vcaps);
	filecaps_init(&vxcaps);
	bzero(&prop, sizeof(prop));
	bzero(&vprop, sizeof(vprop));
	error = fdprop_reopen_snapshot(td->td_proc->p_fd, uap->fd, fp,
	    &needed, &prop, &caps, &xcaps, &fdflags);
	if (error != 0)
		goto out_caps;
	error = fdprop_reopen_snapshot(td->td_proc->p_fd, uap->vfd, vfp,
	    &needed, &vprop, &vcaps, &vxcaps, &vfdflags);
	if (error != 0)
		goto out_caps;
	fdinstall_prop_tighten(&prop, &vprop);
	/* The VNET source has a different type.  Its non-default ceiling
	 * forbids transfer; the interface's own ceiling remains applicable. */
	filecaps_free(&vcaps);
	if (!filecaps_full(&vxcaps))
		prop.fip_xfer_state = CAP_XFER_NONE;
	(void)fdflags;
	(void)vfdflags;

	cred = ifdesc_cred_stack(fp->f_cred, pr);
	error = ifdesc_mint_check(cred, uap->rights);
	if (error != 0) {
		crfree(cred);
		goto out_caps;
	}
	ifp = ifd->ifd_ifp;
	sx_slock(&ifnet_detach_sxlock);
	if ((ifp->if_flags & IFF_DYING) != 0 || ifp->if_vnet != pr->pr_vnet) {
		error = ENXIO;
		sx_sunlock(&ifnet_detach_sxlock);
		crfree(cred);
		goto out_caps;
	}
	if_ref(ifp);
	error = ifdesc_install(td, ifp, uap->rights, false, cred,
	    ifdesc_oflags(uap->flags), &caps, &prop, &xcaps,
	    atomic_load_acq_32(&ifd->ifd_vlan_range), &fd);
	sx_sunlock(&ifnet_detach_sxlock);
	crfree(cred);
	if (error == 0)
		td->td_retval[0] = fd;
out_caps:
	filecaps_free(&caps);
	filecaps_free(&xcaps);
	filecaps_free(&vcaps);
	filecaps_free(&vxcaps);
out_fp:
	fdrop(fp, td);
out_pr:
	prison_free(pr);
out_vfp:
	fdrop(vfp, td);
	return (error);
}

int
sys_ifnet_create_child(struct thread *td,
	struct ifnet_create_child_args *uap)
{
	const uint64_t child_rights = IFNR_INFO | IFNR_FLAGS | IFNR_MTU |
	    IFNR_JOIN | IFNR_DERIVE | IFNR_VMOVE | IFNR_DESTROY;
	cap_rights_t caprights;
	struct fdinstall_prop prop = { 0 };
	struct filecaps caps = { 0 }, xcaps = { 0 };
	uint8_t fdflags;
	char cloner[IFNAMSIZ];
	struct ifc_data ifcd;
	struct ifnet_vlan_child params;
	struct ifnetdesc *parent_desc;
	struct file *fp;
	struct ucred *cred;
	struct ifnet *parent, *ifp;
	struct prison *owner;
	uint32_t vlan_range;
	int error, fd, undo;
	bool created;

	if ((uap->flags & ~(IFNET_F_CLOEXEC | IFNET_F_CLOFORK)) != 0 ||
	    (uap->params == NULL) != (uap->len == 0))
		return (EINVAL);
	error = copyinstr(uap->cloner, cloner, sizeof(cloner), NULL);
	if (error != 0)
		return (error);
	AUDIT_ARG_TEXT(cloner);
	AUDIT_ARG_FD(uap->pfd);
	AUDIT_ARG_VALUE((long)uap->rights);
	AUDIT_ARG_FFLAGS(uap->flags);
	cap_rights_init_one(&caprights, CAP_IOCTL);
	error = fget(td, uap->pfd, &caprights, &fp);
	if (error != 0)
		return (error);
	if (fp->f_ops != &ifdesc_ops) {
		error = EINVAL;
		goto out_fp;
	}
	parent_desc = fp->f_data;
	if ((atomic_load_acq_64(&parent_desc->ifd_rights) & IFNR_SPAWN) == 0) {
		error = ENOTCAPABLE;
		goto out_fp;
	}
	parent = parent_desc->ifd_ifp;
	sx_slock(&ifnet_detach_sxlock);
	if ((parent->if_flags & IFF_DYING) != 0 ||
	    parent->if_vnet != CRED_TO_VNET(fp->f_cred))
		error = ENXIO;
	else
		error = 0;
	sx_sunlock(&ifnet_detach_sxlock);
	if (error != 0)
		goto out_fp;
	owner = prison_owner(td->td_ucred->cr_prison);
	sx_slock(&allprison_lock);
	if (owner != fp->f_cred->cr_prison &&
	    !prison_ischild(owner, fp->f_cred->cr_prison)) {
		error = EXDEV;
	} else
		error = 0;
	sx_sunlock(&allprison_lock);
	if (error != 0)
		goto out_fp;
	if (strcmp(cloner, "vlan") != 0 ||
	    (parent->if_type != IFT_ETHER && parent->if_type != IFT_L2VLAN &&
	    parent->if_type != IFT_IEEE8023ADLAG)) {
		error = EINVAL;
		goto out_fp;
	}
	if ((uap->rights & ~child_rights) != 0) {
		error = EINVAL;
		goto out_fp;
	}
	if (uap->params == NULL || uap->len != sizeof(params)) {
		error = EINVAL;
		goto out_fp;
	}
	error = copyin(uap->params, &params, sizeof(params));
	if (error != 0)
		goto out_fp;
	if (params.ivc_tag == 0 || params.ivc_tag >= 4095) {
		error = EINVAL;
		goto out_fp;
	}
	vlan_range = atomic_load_acq_32(&parent_desc->ifd_vlan_range);
	if (params.ivc_tag < IFD_VLAN_LO(vlan_range) ||
	    params.ivc_tag > IFD_VLAN_HI(vlan_range)) {
		error = EPERM;
		goto out_fp;
	}
	/* Keep the caller's authority but bind it to the parent's VNET. */
	cred = ifdesc_cred_stack(td->td_ucred, fp->f_cred->cr_prison);
	error = ifdesc_mint_check(cred, uap->rights);
	if (error != 0)
		goto out_cred;

	error = fdprop_reopen_snapshot(td->td_proc->p_fd, uap->pfd, fp,
	    &caprights, &prop, &caps, &xcaps, &fdflags);
	if (error != 0)
		goto out_cred;

	created = false;
	ifp = NULL;
	sx_slock(&ifnet_detach_sxlock);
	if ((parent->if_flags & IFF_DYING) != 0 ||
	    parent->if_vnet != CRED_TO_VNET(fp->f_cred)) {
		error = ENXIO;
		goto out_sx;
	}
	memset(&ifcd, 0, sizeof(ifcd));
	ifcd.flags = IFC_F_RETREF;
	/* Clone lookup and creation use the current VNET's cloner registry. */
	CURVNET_SET(parent->if_vnet);
	error = ifc_create_ifp_cloner("vlan", &ifcd, &ifp);
	CURVNET_RESTORE();
	if (error != 0)
		goto out_sx;
	created = true;
	error = vlan_parent_p == NULL ? ENXIO :
	    (*vlan_parent_p)(ifp, parent, params.ivc_tag, params.ivc_proto);
	out_sx:
	sx_sunlock(&ifnet_detach_sxlock);
	if (error == 0) {
		if_ref(ifp);
		error = ifdesc_install(td, ifp, uap->rights, true, cred,
		    ifdesc_oflags(uap->flags), &caps, &prop, &xcaps, vlan_range,
		    &fd);
	}
	if (error == 0)
		td->td_retval[0] = fd;
	else if (created) {
		undo = if_clone_destroy_ifp(ifp, parent->if_vnet);
		if (undo != 0 && undo != ENXIO)
			log(LOG_WARNING, "ifnet_create_child: %s stays after "
			    "failed configuration: destroy error %d\n",
			    ifp->if_xname, undo);
	}
	/* Keep the caller's reference until a failed install is undone. */
	if (created)
		if_rele(ifp);
	crfree(cred);
out_fp:
	filecaps_free(&caps);
	filecaps_free(&xcaps);
	fdrop(fp, td);
	return (error);
out_cred:
	crfree(cred);
	goto out_fp;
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
	bool owning;
	int error, fd;

	AUDIT_ARG_VALUE((long)uap->rights);
	AUDIT_ARG_FFLAGS(uap->flags);
	if ((uap->flags & ~(IFNET_F_CLOEXEC | IFNET_F_CLOFORK |
	    IFNET_F_OWNING | IFNET_F_NOPATHOPEN)) != 0 ||
	    (uap->rights & ~IFNR_KNOWN) != 0 ||
	    (uap->params == NULL) != (uap->len == 0))
		return (EINVAL);
	owning = (uap->flags & IFNET_F_OWNING) != 0;
	error = copyinstr(uap->cloner, cloner, sizeof(cloner), NULL);
	if (error != 0)
		return (error);
	if ((uap->flags & IFNET_F_NOPATHOPEN) != 0 &&
	    strcmp(cloner, "tun") != 0 && strcmp(cloner, "tap") != 0 &&
	    strcmp(cloner, "vmnet") != 0)
		return (EOPNOTSUPP);
	AUDIT_ARG_TEXT(cloner);
	error = priv_check(td, PRIV_NET_IFCREATE);
	if (error == 0 && owning)
		error = priv_check(td, PRIV_NET_IFDESTROY);
	if (error == 0)
		error = ifdesc_mint_check(td->td_ucred, uap->rights);
	if (error != 0)
		return (error);

	memset(&ifcd, 0, sizeof(ifcd));
	ifcd.flags = IFC_F_RETREF;
	if ((uap->flags & IFNET_F_NOPATHOPEN) != 0)
		ifcd.flags |= IFC_F_NOPATHOPEN;
	ifcd.params = __DECONST(void *, uap->params);
	CURVNET_SET(TD_TO_VNET(td));
	error = ifc_create_ifp_cloner(cloner, &ifcd, &ifp);
	CURVNET_RESTORE();
	if (error != 0)
		return (error);

	/*
	 * A second reference outlives a failed install, to undo the create.
	 * ENXIO from the undo means the interface is already dying (an
	 * owning file's close destroyed it, or a destroy by name won).  A
	 * cloner refusing to destroy a clone it has just made is not
	 * expected; if one does, the interface stays and is reported.
	 */
	if_ref(ifp);
	error = ifdesc_install(td, ifp, uap->rights, owning, td->td_ucred,
	    ifdesc_oflags(uap->flags), NULL, NULL, NULL,
	    IFD_VLAN_RANGE_DEFAULT, &fd);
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
 * ifnet_create_at(2): create and mint in the stack named by a VNET
 * descriptor.  The descriptor's credential is re-homed into that stack;
 * both clone and per-right privilege checks use this credential.
 */
int
sys_ifnet_create_at(struct thread *td, struct ifnet_create_at_args *uap)
{
	static const char *const basic_cloners[] = { "bridge", "epair", "lo" };
	cap_rights_t caprights;
	struct fdinstall_prop prop = { 0 };
	struct filecaps caps = { 0 }, xcaps = { 0 };
	uint8_t fdflags;
	char cloner[IFNAMSIZ];
	struct ifc_data ifcd;
	struct file *fp;
	struct ifnet *ifp;
	struct prison *pr, *owner;
	struct ucred *cred;
	bool basic, owning;
	int error, fd, i, undo;

	if ((uap->flags & ~(IFNET_F_CLOEXEC | IFNET_F_CLOFORK |
	    IFNET_F_OWNING | IFNET_F_NOPATHOPEN)) != 0 || (uap->rights & ~IFNR_ALL) != 0 ||
	    (uap->params == NULL) != (uap->len == 0))
		return (EINVAL);
	if (uap->rights & IFNR_DRIVER)
		return (EINVAL);
	owning = (uap->flags & IFNET_F_OWNING) != 0;
	error = copyinstr(uap->cloner, cloner, sizeof(cloner), NULL);
	if (error != 0)
		return (error);
	if ((uap->flags & IFNET_F_NOPATHOPEN) != 0 &&
	    strcmp(cloner, "tun") != 0 && strcmp(cloner, "tap") != 0 &&
	    strcmp(cloner, "vmnet") != 0)
		return (EOPNOTSUPP);
	AUDIT_ARG_TEXT(cloner);
	AUDIT_ARG_FD(uap->vfd);
	AUDIT_ARG_VALUE((long)uap->rights);
	AUDIT_ARG_FFLAGS(uap->flags);

	cap_rights_init_one(&caprights, CAP_IOCTL);
	error = fget(td, uap->vfd, &caprights, &fp);
	if (error != 0)
		return (error);
	basic = false;
	for (i = 0; i < nitems(basic_cloners); i++)
		if (strcmp(cloner, basic_cloners[i]) == 0) {
			basic = true;
			break;
		}
	pr = NULL;
	error = vnetdesc_get_prison(fp, VNR_IFCREATE, &pr);
	if (error == ENOTCAPABLE && basic)
		error = vnetdesc_get_prison(fp, VNR_IFCREATE_BASIC, &pr);
	if (error != 0)
		goto out_fp;
	owner = prison_owner(fp->f_cred->cr_prison);
	sx_slock(&allprison_lock);
	if (!prison_isalive(pr))
		error = ENOENT;
	else if (owner != pr && !prison_ischild(owner, pr))
		error = EXDEV;
	sx_sunlock(&allprison_lock);
	if (error != 0)
		goto out_pr;

	error = fdprop_reopen_snapshot(td->td_proc->p_fd, uap->vfd, fp,
	    &caprights, &prop, &caps, &xcaps, &fdflags);
	if (error != 0)
		goto out_pr;
	/* The VNET ceiling is not a ceiling for an interface descriptor. */
	if (!filecaps_full(&xcaps))
		prop.fip_xfer_state = CAP_XFER_NONE;
	cred = crdup(fp->f_cred);
	prison_hold(pr);
	prison_free(cred->cr_prison);
	cred->cr_prison = pr;
	error = priv_check_cred(cred, PRIV_NET_IFCREATE);
	if (error == 0 && owning)
		error = priv_check_cred(cred, PRIV_NET_IFDESTROY);
	if (error == 0)
		error = ifdesc_mint_check(cred, uap->rights);
	if (error != 0) {
		crfree(cred);
		goto out_pr;
	}

	memset(&ifcd, 0, sizeof(ifcd));
	ifcd.flags = IFC_F_RETREF;
	if ((uap->flags & IFNET_F_NOPATHOPEN) != 0)
		ifcd.flags |= IFC_F_NOPATHOPEN;
	ifcd.params = __DECONST(void *, uap->params);
	CURVNET_SET(pr->pr_vnet);
	error = ifc_create_ifp_cloner(cloner, &ifcd, &ifp);
	CURVNET_RESTORE();
	if (error == 0) {
		if_ref(ifp);
		error = ifdesc_install(td, ifp, uap->rights, owning, cred,
		    ifdesc_oflags(uap->flags), NULL, &prop, NULL,
		    IFD_VLAN_RANGE_DEFAULT, &fd);
		if (error == 0)
			td->td_retval[0] = fd;
		else {
			undo = if_clone_destroy_ifp(ifp, pr->pr_vnet);
			if (undo != 0 && undo != ENXIO)
				log(LOG_WARNING, "ifnet_create_at: %s stays after "
				    "failed install: destroy error %d\n",
				    ifp->if_xname, undo);
		}
		if_rele(ifp);
	}
	crfree(cred);
out_pr:
	prison_free(pr);
out_fp:
	filecaps_free(&caps);
	filecaps_free(&xcaps);
	fdrop(fp, td);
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
	if ((held & ((uap->flags & IFNET_DERIVE_DATA) != 0 ?
	    IFNR_DATA : IFNR_DERIVE)) == 0 || (uap->rights & ~held) != 0) {
		error = ENOTCAPABLE;
		goto out;
	}
	if ((uap->flags & ~(IFNET_F_CLOEXEC | IFNET_F_CLOFORK |
	    IFNET_DERIVE_PEER | IFNET_DERIVE_DATA)) != 0 ||
	    ((uap->flags & IFNET_DERIVE_DATA) != 0 &&
	    (uap->rights != 0 || (uap->flags & IFNET_DERIVE_PEER) != 0))) {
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
	if ((uap->flags & IFNET_DERIVE_DATA) != 0) {
		error = ifdata_install(td, ifp, srcfp->f_cred,
		    ifdesc_oflags(uap->flags), &caps, &prop, &xcaps, &fd);
		if (error == 0)
			td->td_retval[0] = fd;
		goto out;
	}
	if ((uap->flags & IFNET_DERIVE_PEER) != 0) {
		error = if_clone_peer_ifp(ifp, &ifp);
		if (error != 0)
			goto out;
#ifdef IFDESC_TEST_HOOKS
		ifdesc_test_park(IFDESC_TEST_PARK_PEER);
#endif
	} else
		if_ref(ifp);
	error = ifdesc_install(td, ifp, uap->rights, false, srcfp->f_cred,
	    ifdesc_oflags(uap->flags), &caps, &prop, &xcaps,
	    atomic_load_acq_32(&src->ifd_vlan_range), &fd);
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
 * test_park_vreclaim, test_park_destroy) arms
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
 * destroy re-checks the stack under ifnet_detach_sxlock.
 * A write of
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
#endif /* IFDESC_TEST_HOOKS */
