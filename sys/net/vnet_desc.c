/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

#include "opt_ifdesc.h"

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/malloc.h>
#include <sys/event.h>
#include <sys/fcntl.h>
#include <sys/poll.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/jail.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/selinfo.h>
#include <sys/stat.h>
#include <sys/systm.h>
#include <sys/ucred.h>
#include <sys/user.h>
#include <sys/sysproto.h>
#include <sys/syscallsubr.h>
#include <sys/jaildesc.h>
#include <sys/dqres.h>

#include <sys/sysctl.h>

#include <net/if.h>
#ifdef IFDESC_TEST_HOOKS
#include <net/if_var.h>
#include <net/if_private.h>
#endif
#include <net/vnet_desc.h>
#include <security/audit/audit.h>

#ifdef MAC
#include <security/mac/mac_framework.h>
#endif

#ifdef VIMAGE
_Static_assert(VNET_SYSCTL_NAME_MAX == CTL_MAXNAME,
    "VNIOC_SYSCTL names are sysctl(2) names");

/*
 * Red kernel for the NS1 pins, never merged: debug.ns1_red, set in the
 * loader, selects one reverted fix.  0 is the fixed kernel.
 *
 *   1	H1, 89fc8ff3cb8: vnet_create(2) looks jfd up again after its checks
 *   2	M1, eb6e248eaad: vnet_create(2) and vnet_open(2) record no arguments
 *   3	M2, 870dd4f3579: VNR_IFCREATE needs PRIV_NET_IFCREATE only
 */
static int ns1_red;
SYSCTL_INT(_debug, OID_AUTO, ns1_red, CTLFLAG_RDTUN, &ns1_red, 0,
    "The NS1 fix this red kernel reverts");

static MALLOC_DEFINE(M_VNETDESC, "vnetdesc", "VNET descriptors");

static fo_ioctl_t vnetdesc_ioctl;
static fo_poll_t vnetdesc_poll;
static fo_kqfilter_t vnetdesc_kqfilter;
static fo_stat_t vnetdesc_stat;
static fo_close_t vnetdesc_close;
static fo_fill_kinfo_t vnetdesc_fill_kinfo;
static fo_cmp_t vnetdesc_cmp;
static int vnetdesc_install(struct thread *, struct prison *, struct ucred *,
    uint64_t, int, int, struct filecaps *, const struct fdinstall_prop *,
    struct filecaps *, int *);


static const struct fileops vnetdesc_ops = {
	.fo_read = invfo_rdwr,
	.fo_write = invfo_rdwr,
	.fo_truncate = invfo_truncate,
	.fo_ioctl = vnetdesc_ioctl,
	.fo_poll = vnetdesc_poll,
	.fo_kqfilter = vnetdesc_kqfilter,
	.fo_stat = vnetdesc_stat,
	.fo_close = vnetdesc_close,
	.fo_chmod = invfo_chmod,
	.fo_chown = invfo_chown,
	.fo_sendfile = invfo_sendfile,
	.fo_fill_kinfo = vnetdesc_fill_kinfo,
	.fo_cmp = vnetdesc_cmp,
	.fo_flags = DFLAG_PASSABLE,
};

/*
 * cred_stack() of the design (2.2): a private copy of src homed in pr.  The
 * copy never carries CRED_FLAG_DESCMINT (crcopy() clears it), so the mint
 * checks that follow run with the minter's restrictions in force; the mint
 * sets the flag on it only once they have all passed.
 */
static void
vnetdesc_rehome(struct ucred *cred, struct prison *pr)
{
	struct prison *oldpr;

	oldpr = cred->cr_prison;
	prison_hold(pr);
	cred->cr_prison = pr;
	prison_free(oldpr);
}

static struct ucred *
vnetdesc_cred_stack(struct ucred *src, struct prison *pr)
{
	struct ucred *cred;

	cred = crdup(src);
	vnetdesc_rehome(cred, pr);
	return (cred);
}

/*
 * Mark a mint's private credential once every check of the mint passed
 * (network-stacks-and-broker.md 2.2 rule 1).  Which mints are marked is
 * decided here alone.
 */
static void
vnetdesc_mark_mint(struct ucred *cred, uint64_t rights __unused)
{

	cred->cr_flags |= CRED_FLAG_DESCMINT;
}

static void
vnetdesc_remove_prison(struct prison *pr)
{

	sx_xlock(&allprison_lock);
	prison_lock(pr);
	if (prison_isalive(pr)) {
		/* prison_remove() consumes the caller's held reference. */
		prison_remove(pr);
	} else {
		prison_unlock(pr);
		sx_xunlock(&allprison_lock);
		prison_free(pr);
	}
}

/*
 * The privileges the rights of a mint stand for (network-stacks-and-broker.md
 * 2.4).  A right to create interfaces is also the right to destroy and
 * configure those it created, so it takes the privileges of all of that.
 */
static int
vnetdesc_check_rights(struct ucred *cred, uint64_t rights)
{
	static const int ifcreate_privs[] = {
		PRIV_NET_IFCREATE,
		PRIV_NET_IFDESTROY,
		PRIV_NET_SETIFFLAGS,
		PRIV_NET_SETIFMTU,
		PRIV_NET_SETIFCAP,
	};
	u_int i;
	int error;

	if ((rights & (VNR_IFCREATE | VNR_IFCREATE_BASIC)) != 0) {
		for (i = 0; i < (ns1_red == 3 ? 1 : nitems(ifcreate_privs));
		    i++) {
			error = priv_check_cred(cred, ifcreate_privs[i]);
			if (error != 0)
				return (error);
		}
	}
	if ((rights & VNR_IFMOVE) != 0) {
		error = priv_check_cred(cred, PRIV_NET_SETIFVNET);
		if (error != 0)
			return (error);
	}
	if ((rights & (VNR_PF | VNR_SYSCTL)) != 0) {
		error = priv_check_cred(cred, PRIV_NET_VNET);
		if (error != 0)
			return (error);
	}
	return (0);
}

int
vnetdesc_get_prison(struct file *fp, uint64_t rights, struct prison **prp)
{
	struct vnetdesc *vd;
	int error;

	if (fp == NULL || prp == NULL || (rights & ~VNR_ALL) != 0)
		return (EINVAL);
	*prp = NULL;
	if (fp->f_type != DTYPE_VNET)
		return (EINVAL);
	vd = fp->f_data;
	VNETDESC_LOCK(vd);
	if (vd->vd_pr == NULL || (vd->vd_flags & VDF_HUP) != 0)
		error = ENOENT;
	else if ((vd->vd_rights & rights) != rights)
		error = ENOTCAPABLE;
	else {
		prison_hold(vd->vd_pr);
		*prp = vd->vd_pr;
		error = 0;
	}
	VNETDESC_UNLOCK(vd);
	return (error);
}

int
sys_vnet_create(struct thread *td,
	struct vnet_create_args *uap)
{
	static char name[] = "";
	static char param_name[] = JAIL_PARAM_NAME;
	static char param_vnet[] = JAIL_PARAM_VNET;
	static char param_childmax[] = JAIL_PARAM_CHILDREN_MAX;
	static char param_persist[] = JAIL_PARAM_PERSIST;
	struct cap_rights caprights;
	struct fdinstall_prop prop = { 0 };
	struct filecaps caps = { 0 }, xcaps = { 0 };
	uint8_t fdflags;
	struct iovec iov[8];
	struct uio opt;
	struct file *jfp;
	struct prison *parent, *pr;
	struct ucred *cred;
	int childmax, error, fd, i, persist, vnet;

	if (ns1_red != 2) {
		AUDIT_ARG_FD(uap->jfd);
		AUDIT_ARG_VALUE((long)uap->rights);
		AUDIT_ARG_FFLAGS(uap->flags);
	}
	if ((uap->rights & ~VNR_ALL) != 0 ||
	    (uap->flags & ~(VNET_F_CLOEXEC | VNET_F_CLOFORK)) != 0)
		return (EINVAL);
	/*
	 * The mint copy (2.2 rule 1): every privilege check of this call runs
	 * on it, at the position the check had on td, and it becomes the
	 * descriptor's credential, re-homed into the new prison.
	 */
	cred = crdup(td->td_ucred);
	parent = td->td_ucred->cr_prison;
	prison_hold(parent);
	jfp = NULL;
	if ((parent->pr_flags & PR_NETONLY) != 0) {
		error = EINVAL;
		goto out_parent;
	}
	if (uap->jfd != -1) {
		cap_rights_init(&caprights, CAP_JAIL_SET);
		error = fget(td, uap->jfd, &caprights, &jfp);
		if (error != 0)
			goto out_parent;
		error = jaildesc_get_prison(jfp, &pr);
		if (error != 0)
			goto out_jfp;
		if ((pr->pr_flags & PR_NETONLY) != 0) {
			prison_free(pr);
			error = EINVAL;
			goto out_jfp;
		}
		if (priv_check_cred(jfp->f_cred, PRIV_JAIL_SET) != 0 ||
		    (parent != pr && !prison_ischild(parent, pr))) {
			prison_free(pr);
			error = EPERM;
			goto out_jfp;
		}
		sx_slock(&allprison_lock);
		if (!prison_isalive(pr))
			error = ENOENT;
		else
			error = 0;
		sx_sunlock(&allprison_lock);
		if (error != 0) {
			prison_free(pr);
			goto out_jfp;
		}
		prison_free(parent);
		parent = pr;
	}
	error = priv_check_cred(cred, PRIV_NET_VNET);
	if (error != 0)
		goto out_jfp;

	if (jfp != NULL) {
		error = fdprop_reopen_snapshot(td->td_proc->p_fd, uap->jfd,
		    jfp, &caprights, &prop, &caps, &xcaps, &fdflags);
		if (error != 0)
			goto out_jfp;
		/* A jail ceiling cannot describe rights on a VNET descriptor. */
		if (!filecaps_full(&xcaps))
			prop.fip_xfer_state = CAP_XFER_NONE;
	}

	childmax = 0;
	persist = 1;
	vnet = 1;
	i = 0;
	iov[i++] = (struct iovec){ param_name, sizeof(param_name) };
	iov[i++] = (struct iovec){ name, sizeof(name) };
	iov[i++] = (struct iovec){ param_vnet, sizeof(param_vnet) };
	iov[i++] = (struct iovec){ &vnet, sizeof(vnet) };
	iov[i++] = (struct iovec){ param_childmax, sizeof(param_childmax) };
	iov[i++] = (struct iovec){ &childmax, sizeof(childmax) };
	iov[i++] = (struct iovec){ param_persist, sizeof(param_persist) };
	iov[i++] = (struct iovec){ &persist, sizeof(persist) };
	bzero(&opt, sizeof(opt));
	opt.uio_iov = iov;
	opt.uio_iovcnt = i;
	opt.uio_offset = -1;
	opt.uio_resid = -1;
	opt.uio_segflg = UIO_SYSSPACE;
	opt.uio_rw = UIO_READ;
	opt.uio_td = td;
#ifdef IFDESC_TEST_HOOKS
	ifdesc_test_park(IFDESC_TEST_PARK_VNET_CREATE);
#endif
	if (ns1_red == 1 && uap->jfd != -1) {
		struct file *nfp;

		error = fget(td, uap->jfd, &caprights, &nfp);
		if (error != 0)
			goto out_jfp;
		error = jaildesc_get_prison(nfp, &pr);
		fdrop(nfp, td);
		if (error != 0)
			goto out_jfp;
		prison_free(parent);
		parent = pr;
	}
	/*
	 * The checks above were made on the held parent, not on uap->jfd,
	 * which another thread may have replaced since.
	 */
	error = kern_jail_create_netonly(td, parent, &opt, &pr);
	if (error != 0)
		goto out_jfp;
	vnetdesc_rehome(cred, pr);
	error = vnetdesc_check_rights(cred, uap->rights);
	if (error == 0) {
		vnetdesc_mark_mint(cred, uap->rights);
		error = vnetdesc_install(td, pr, cred, uap->rights, uap->flags,
		    1, NULL, jfp == NULL ? NULL : &prop, NULL, &fd);
	}
	if (error != 0)
		vnetdesc_remove_prison(pr);
	else {
		/*
		 * The new prison, which the arguments cannot name.  A failed
		 * call leaves none, so its record names none.
		 */
		if (ns1_red != 2)
			AUDIT_ARG_CMD(pr->pr_id);
		prison_free(pr);
		td->td_retval[0] = fd;
	}
out_jfp:
	if (jfp != NULL)
		fdrop(jfp, td);
out_parent:
	filecaps_free(&caps);
	filecaps_free(&xcaps);
	prison_free(parent);
	crfree(cred);
	return (error);
}

int
sys_vnet_open(struct thread *td,
	struct vnet_open_args *uap)
{
	cap_rights_t rights;
	struct fdinstall_prop prop = { 0 };
	struct filecaps caps = { 0 }, havecaps = { 0 }, xcaps = { 0 };
	uint8_t fdflags;
	struct file *fp;
	struct prison *pr;
	struct ucred *cred;
	int error, fd;

	if (ns1_red != 2) {
		AUDIT_ARG_FD(uap->fd);
		AUDIT_ARG_VALUE((long)uap->rights);
		AUDIT_ARG_FFLAGS(uap->flags);
	}
	if ((uap->rights & ~VNR_ALL) != 0 ||
	    (uap->flags & ~(VNET_F_CLOEXEC | VNET_F_CLOFORK)) != 0)
		return (EINVAL);
	pr = NULL;
	cred = NULL;
	/* Which right the descriptor needs depends on what it is. */
	error = fget_cap(td, uap->fd, &cap_no_rights, NULL, &fp, &havecaps);
	if (error != 0)
		return (error);
	if (fp->f_type == DTYPE_VNET)
		cap_rights_init(&rights, CAP_IOCTL);
	else
		cap_rights_init(&rights, CAP_JAIL_VNET);
	error = cap_check(&havecaps.fc_rights, &rights);
	filecaps_free(&havecaps);
	if (error != 0) {
		fdrop(fp, td);
		return (error);
	}
	if (fp->f_type == DTYPE_VNET) {
		struct vnetdesc *vd;

		vd = fp->f_data;
		VNETDESC_LOCK(vd);
		if (vd->vd_pr == NULL || (vd->vd_flags & VDF_HUP) != 0)
			error = ENOENT;
		else if ((vd->vd_rights & VNR_DERIVE) == 0 ||
		    (uap->rights & ~vd->vd_rights) != 0)
			error = ENOTCAPABLE;
		else {
			pr = vd->vd_pr;
			prison_hold(pr);
			cred = crhold(fp->f_cred);
			error = 0;
		}
		VNETDESC_UNLOCK(vd);
		if (error == 0) {
			struct ucred *source;

			/* The mint's own unmarked copy (crdup may sleep). */
			source = cred;
			cred = crdup(source);
			crfree(source);
		}
		if (error == 0 && td->td_ucred->cr_prison != pr &&
		    !prison_ischild(td->td_ucred->cr_prison, pr))
			error = EPERM;
		if (error == 0)
			error = vnetdesc_check_rights(cred, uap->rights);
		if (error == 0)
			error = fdprop_reopen_snapshot(td->td_proc->p_fd, uap->fd,
			    fp, &rights, &prop, &caps, &xcaps, &fdflags);
		if (error == 0) {
			vnetdesc_mark_mint(cred, uap->rights);
			error = vnetdesc_install(td, pr, cred, uap->rights,
			    uap->flags, 0, &caps, &prop, &xcaps, &fd);
		}
	} else {
		error = jaildesc_get_prison(fp, &pr);
		if (error == 0) {
			sx_slock(&allprison_lock);
			if (!prison_isalive(pr))
				error = ENOENT;
			else
				error = 0;
			sx_sunlock(&allprison_lock);
			if (error == 0 && ((pr->pr_flags & PR_VNET) == 0 ||
			    (pr->pr_flags & PR_NETONLY) != 0))
				error = EINVAL;
			else if (error == 0 && pr != td->td_ucred->cr_prison &&
			    !prison_ischild(td->td_ucred->cr_prison, pr))
				error = EPERM;
			else if (error == 0)
				error = priv_check_cred(fp->f_cred,
				    PRIV_JAIL_ATTACH);
#ifdef MAC
			if (error == 0)
				error = mac_prison_check_attach(td->td_ucred, pr);
#endif
			if (error == 0) {
				sx_slock(&allprison_lock);
				error = dqres_jail_socket_check(pr, td);
				sx_sunlock(&allprison_lock);
			}
		}
		if (error == 0) {
			cred = vnetdesc_cred_stack(td->td_ucred, pr);
			error = vnetdesc_check_rights(cred, uap->rights);
			if (error == 0)
				error = fdprop_reopen_snapshot(td->td_proc->p_fd,
				    uap->fd, fp, &rights, &prop, &caps, &xcaps,
				    &fdflags);
			if (error == 0) {
				if (!filecaps_full(&xcaps))
					prop.fip_xfer_state = CAP_XFER_NONE;
				vnetdesc_mark_mint(cred, uap->rights);
				error = vnetdesc_install(td, pr, cred, uap->rights,
				    uap->flags, 0, NULL, &prop, NULL, &fd);
			}
			crfree(cred);
			cred = NULL;
		}
	}
	filecaps_free(&caps);
	filecaps_free(&xcaps);
	if (cred != NULL)
		crfree(cred);
	if (pr != NULL)
		prison_free(pr);
	fdrop(fp, td);
	if (error == 0)
		td->td_retval[0] = fd;
	return (error);
}

static int
vnetdesc_ioctl(struct file *fp, u_long cmd, void *data,
	struct ucred *active __unused,
	struct thread *td)
{
	struct vnetdesc *vd;
	struct vnet_info info;
	struct vnet_sysctl *req;
	struct prison *pr;
	size_t oldlen, result;
	uint64_t rights;
	u_int i;
	int error;

	vd = fp->f_data;
	switch (cmd) {
	case VNIOC_INFO:
		VNETDESC_LOCK(vd);
		if ((vd->vd_rights & VNR_INFO) == 0) {
			VNETDESC_UNLOCK(vd);
			return (ENOTCAPABLE);
		}
		bzero(&info, sizeof(info));
		if (vd->vd_pr != NULL &&
		    (vd->vd_pr->pr_flags & PR_NETONLY) != 0)
			info.vni_flags |= VNI_F_NETONLY;
		if (vd->vd_flags & VDF_OWNING)
			info.vni_flags |= VNI_F_OWNING;
		if (vd->vd_flags & VDF_HUP)
			info.vni_flags |= VNI_F_DYING;
		info.vni_jid = vd->vd_pr == NULL ? -1 : vd->vd_pr->pr_id;
		info.vni_rights = vd->vd_rights;
		VNETDESC_UNLOCK(vd);
		*(struct vnet_info *)data = info;
		return (0);
	case VNIOC_LIMIT:
		rights = *(uint64_t *)data;
		if ((rights & ~VNR_ALL) != 0)
			return (EINVAL);
		VNETDESC_LOCK(vd);
		if ((rights & ~vd->vd_rights) != 0)
			error = EPERM;
		else {
			vd->vd_rights = rights;
			error = 0;
		}
		VNETDESC_UNLOCK(vd);
		return (error);
	case VNIOC_SYSCTL:
		/*
		 * A sysctl(2) request on the descriptor's stack: VNR_INFO to
		 * read or to ask for a size, VNR_SYSCTL to write.  The buffers
		 * are the caller's memory, handled as sysctl(2) handles them.
		 */
		req = (struct vnet_sysctl *)data;
		if (req->vs_namelen == 0 ||
		    req->vs_namelen > VNET_SYSCTL_NAME_MAX)
			return (EINVAL);
		for (i = 0; i < req->vs_namelen; i++)
			if (req->vs_name[i] < 0)
				return (EINVAL);
		pr = NULL;
		VNETDESC_LOCK(vd);
		if (vd->vd_pr == NULL || (vd->vd_flags & VDF_HUP) != 0)
			error = ENOENT;
		else if ((req->vs_new != NULL &&
		    (vd->vd_rights & VNR_SYSCTL) == 0) ||
		    ((req->vs_old != NULL || req->vs_new == NULL) &&
		    (vd->vd_rights & VNR_INFO) == 0))
			error = ENOTCAPABLE;
		else {
			/* vd holds pr, and pr its vnet, until the file closes. */
			pr = vd->vd_pr;
			error = 0;
		}
		VNETDESC_UNLOCK(vd);
		if (error != 0)
			return (error);
		oldlen = req->vs_oldlen;
		result = 0;
		/* The descriptor's credential goes with a write only. */
		error = userland_sysctl_vnetdesc(td,
		    req->vs_new != NULL ? fp->f_cred : NULL, pr->pr_vnet,
		    req->vs_name, req->vs_namelen, req->vs_old, &oldlen,
		    req->vs_new, req->vs_newlen, &result);
		/* An ioctl(2) that fails returns nothing, ENOMEM included. */
		if (error == 0)
			req->vs_oldlen = result;
		return (error);
	default:
		return (ENOTTY);
	}
}

/* Called with allprison_lock exclusive and pr_mtx held. */
void
vnetdesc_prison_cleanup(struct prison *pr)
{
	struct vnetdesc *vd;

	mtx_assert(&pr->pr_mtx, MA_OWNED);
	LIST_FOREACH(vd, &pr->pr_vnetdescs, vd_link) {
		VNETDESC_LOCK(vd);
		if ((vd->vd_flags & VDF_HUP) == 0) {
			vd->vd_flags |= VDF_HUP;
			selwakeup(&vd->vd_selinfo);
			KNOTE_LOCKED(&vd->vd_selinfo.si_note, 0);
		}
		VNETDESC_UNLOCK(vd);
	}
}

static int
vnetdesc_poll(struct file *fp, int events __unused,
	struct ucred *active __unused,
	struct thread *td)
{
	struct vnetdesc *vd;
	int revents;

	vd = fp->f_data;
	VNETDESC_LOCK(vd);
	if (vd->vd_flags & VDF_HUP)
		revents = POLLHUP;
	else {
		selrecord(td, &vd->vd_selinfo);
		revents = 0;
	}
	VNETDESC_UNLOCK(vd);
	return (revents);
}

static void
vnetdesc_kqdetach(struct knote *kn)
{
	struct vnetdesc *vd;

	vd = kn->kn_fp->f_data;
	knlist_remove(&vd->vd_selinfo.si_note, kn, 0);
}

static int
vnetdesc_kqevent(struct knote *kn, long hint __unused)
{
	struct vnetdesc *vd;
	bool hup;

	vd = kn->kn_fp->f_data;
	/* knlist invokes the filter with vd_lock held. */
	mtx_assert(&vd->vd_lock, MA_OWNED);
	hup = (vd->vd_flags & VDF_HUP) != 0;
	if (hup)
		kn->kn_flags |= EV_EOF;
	return (hup);
}

static const struct filterops vnetdesc_kqops = {
	.f_isfd = 1,
	.f_detach = vnetdesc_kqdetach,
	.f_event = vnetdesc_kqevent,
	.f_copy = knote_triv_copy,
};

static int
vnetdesc_kqfilter(struct file *fp, struct knote *kn)
{
	struct vnetdesc *vd;

	vd = fp->f_data;
	if (kn->kn_filter != EVFILT_READ)
		return (EINVAL);
	kn->kn_fop = &vnetdesc_kqops;
	kn->kn_flags |= EV_CLEAR;
	knlist_add(&vd->vd_selinfo.si_note, kn, 0);
	return (0);
}

static int
vnetdesc_stat(struct file *fp, struct stat *sb,
	struct ucred *active __unused)
{
	struct vnetdesc *vd;

	vd = fp->f_data;
	bzero(sb, sizeof(*sb));
	VNETDESC_LOCK(vd);
	if (vd->vd_pr != NULL) {
		sb->st_ino = vd->vd_pr->pr_id;
		sb->st_mode = S_IFREG | S_IRUSR | S_IWUSR;
	} else
		sb->st_mode = S_IFREG;
	VNETDESC_UNLOCK(vd);
	return (0);
}

static int
vnetdesc_fill_kinfo(struct file *fp, struct kinfo_file *kif,
	struct filedesc *fdp __unused)
{
	struct vnetdesc *vd;
	struct prison *reader;

	vd = fp->f_data;
	reader = curthread->td_ucred->cr_prison;
	kif->kf_type = KF_TYPE_VNET;
	VNETDESC_LOCK(vd);
	if (vd->vd_pr == NULL)
		kif->kf_un.kf_vnet.kf_vnet_jid = -1;
	else if (vd->vd_pr == reader || prison_ischild(reader, vd->vd_pr))
		kif->kf_un.kf_vnet.kf_vnet_jid = vd->vd_pr->pr_id;
	else
		kif->kf_un.kf_vnet.kf_vnet_jid = 0;
	kif->kf_un.kf_vnet.kf_vnet_flags = 0;
	if (vd->vd_pr != NULL && (vd->vd_pr->pr_flags & PR_NETONLY) != 0)
		kif->kf_un.kf_vnet.kf_vnet_flags |= KF_VNET_NETONLY;
	if (vd->vd_flags & VDF_OWNING)
		kif->kf_un.kf_vnet.kf_vnet_flags |= KF_VNET_OWNING;
	if (vd->vd_flags & VDF_HUP)
		kif->kf_un.kf_vnet.kf_vnet_flags |= KF_VNET_HUP;
	kif->kf_un.kf_vnet.kf_vnet_rights = vd->vd_rights;
	VNETDESC_UNLOCK(vd);
	return (0);
}

static int
vnetdesc_cmp(struct file *fp1, struct file *fp2, struct thread *td __unused)
{
	struct vnetdesc *vd1, *vd2;
	uintptr_t pr1, pr2;

	if (fp2->f_type != DTYPE_VNET)
		return (3);
	vd1 = fp1->f_data;
	vd2 = fp2->f_data;
	VNETDESC_LOCK(vd1);
	pr1 = (uintptr_t)vd1->vd_pr;
	VNETDESC_UNLOCK(vd1);
	VNETDESC_LOCK(vd2);
	pr2 = (uintptr_t)vd2->vd_pr;
	VNETDESC_UNLOCK(vd2);
	return (kcmp_cmp(pr1, pr2));
}

static int
vnetdesc_close(struct file *fp, struct thread *td __unused)
{
	struct vnetdesc *vd;
	struct prison *pr;
	bool owning;

	vd = fp->f_data;
	fp->f_data = NULL;
	pr = vd->vd_pr;
	owning = (vd->vd_flags & VDF_OWNING) != 0;
	if (pr != NULL) {
		/* Only removing the prison needs the tree's lock. */
		if (owning)
			sx_xlock(&allprison_lock);
		prison_lock(pr);
		LIST_REMOVE(vd, vd_link);
		vd->vd_pr = NULL;
		if (owning && prison_isalive(pr)) {
			/* Drops both locks and this descriptor's reference. */
			prison_remove(pr);
		} else {
			prison_free_locked(pr);
			if (owning)
				sx_xunlock(&allprison_lock);
		}
	}
	seldrain(&vd->vd_selinfo);
	knlist_destroy(&vd->vd_selinfo.si_note);
	VNETDESC_LOCK_DESTROY(vd);
	free(vd, M_VNETDESC);
	return (0);
}

static int
vnetdesc_install(struct thread *td, struct prison *pr, struct ucred *cred,
    uint64_t rights, int flags, int owning, struct filecaps *caps,
    const struct fdinstall_prop *prop, struct filecaps *xcaps, int *fdp)
{
	struct vnetdesc *vd;
	struct file *fp;
	int error, oflags;

	if (pr == NULL || cred == NULL || fdp == NULL || owning < 0 ||
	    owning > 1 || cred->cr_prison != pr ||
	    (pr->pr_flags & PR_VNET) == 0 || pr->pr_vnet == NULL ||
	    (rights & ~VNR_ALL) != 0 ||
	    (flags & ~(VNET_F_CLOEXEC | VNET_F_CLOFORK)) != 0)
		return (EINVAL);
	oflags = 0;
	if (flags & VNET_F_CLOEXEC)
		oflags |= O_CLOEXEC;
	if (flags & VNET_F_CLOFORK)
		oflags |= O_CLOFORK;
	error = falloc_noinstall(td, &fp);
	if (error != 0)
		return (error);
	vd = malloc(sizeof(*vd), M_VNETDESC, M_WAITOK | M_ZERO);
	VNETDESC_LOCK_INIT(vd);
	knlist_init_mtx(&vd->vd_selinfo.si_note, &vd->vd_lock);
	vd->vd_rights = rights;
	if (owning)
		vd->vd_flags |= VDF_OWNING;
	crfree(fp->f_cred);
	fp->f_cred = crhold(cred);
	finit(fp, FREAD | FWRITE, DTYPE_VNET, vd, &vnetdesc_ops);

	sx_slock(&allprison_lock);
	prison_lock(pr);
	if (!prison_isalive(pr)) {
		error = ENOENT;
		prison_unlock(pr);
		sx_sunlock(&allprison_lock);
	} else {
		prison_hold(pr);
		vd->vd_pr = pr;
		LIST_INSERT_HEAD(&pr->pr_vnetdescs, vd, vd_link);
		prison_unlock(pr);
		sx_sunlock(&allprison_lock);
		error = 0;
	}
	/* Publish only the fully initialized file and its inherited limits. */
	if (error == 0)
		error = finstall_refed_gate_xcaps(td, fp, fdp, oflags, caps,
		    prop, xcaps, NULL);
	if (error != 0)
		fdrop(fp, td);
	return (error);
}
#else
int
sys_vnet_create(struct thread *td __unused,
	struct vnet_create_args *uap __unused)
{

	return (EOPNOTSUPP);
}

int
sys_vnet_open(struct thread *td __unused,
	struct vnet_open_args *uap __unused)
{

	return (EOPNOTSUPP);
}
#endif
