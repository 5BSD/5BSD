/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Self-owned process discovery and independent responsible-process identity.
 * A held channel survives descriptor cleanup and exec. Installing it never
 * creates authority: the caller must already hold the channel. Working fds
 * preserve its rights and cannot be transferred. No PID-based or root bypass.
 *
 * Routes (channel-ipc-promotion.md 5.6.1).  p_cap_context, shared across
 * fork and kept across exec, holds the route: a connector (SET), the
 * explicit "no route" (SET_NONE: a context with no file), or, for the
 * transition (S2, removed in S4b), a channel end or a mac_capability
 * "channel" instance shared by every process given it.  With nothing
 * installed, a process in prison0 other than PID 1 uses the system route
 * (channel(4)); any other has none.  GET on a connector or the system
 * route returns the process's own line (p_chanend, channel(4)), connected
 * on first use; every route change closes it.
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/cap_process.h>
#include <sys/cap_authority.h>
#include <sys/capsicum.h>
#include <sys/channelvar.h>
#include <sys/eventhandler.h>
#include <sys/fcntl.h>
#include <sys/jail.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/module.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/refcount.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/sysent.h>
#include <sys/sysproto.h>
#include <sys/ucred.h>
#include <sys/user.h>

#include <bsm/audit_kevents.h>

#include "mac_capability_internal.h"

FEATURE(cap_process, "Process-held capability discovery and attribution");

MALLOC_DEFINE(M_CAP_PROCESS, "cap_process", "capability process context");
struct mac_cap_process_context {
	u_int refs;
	struct file *fp; /* NULL: the explicit "no route" (SET_NONE). */
	struct filecaps caps;
	struct ucred *cred; /* Pins the originating prison. */
	uid_t uid; /* Legacy route-installation metadata, never an authority. */
};
struct origin_token {
	struct mac_cap_process_info info;
	struct ucred *cred;
};
static void
context_drop(struct mac_cap_process_context *c)
{
	if (c == NULL || !refcount_release(&c->refs))
		return;
	/* File close may sleep. No process or fd-table locks may be held here.
	 */
	if (c->fp != NULL)
		fdrop(c->fp, curthread);
	filecaps_free(&c->caps);
	crfree(c->cred);
	free(c, M_CAP_PROCESS);
}
void
mac_capability_process_info(struct proc *p, struct mac_cap_process_info *info)
{
	PROC_LOCK_ASSERT(p, MA_OWNED);
	bzero(info, sizeof(*info));
	info->uniqueid = p->p_uniqueid;
	info->pid = p->p_pid;
	info->responsible_uniqueid = p->p_cap_responsible;
	info->responsible_pid = p->p_cap_responsible_pid;
	info->generation = p->p_cap_generation;
	/* SET_NONE installs no route: present stays 0. */
	if (p->p_cap_context != NULL && p->p_cap_context->fp != NULL) {
		info->present = 1;
		info->uid = p->p_cap_context->uid;
	}
}
static void
context_fork(void *arg __unused, struct proc *parent, struct proc *child,
    int flags __unused)
{
	PROC_LOCK(parent);
	cap_authority_fork(parent, child);
	child->p_cap_context = parent->p_cap_context;
	if (child->p_cap_context != NULL)
		refcount_acquire(&child->p_cap_context->refs);
	child->p_cap_generation = parent->p_cap_generation;
	child->p_cap_responsible = parent->p_cap_responsible;
	child->p_cap_responsible_pid = parent->p_cap_responsible_pid;
	PROC_UNLOCK(parent);
}
static void
context_exit(void *arg __unused, struct proc *p)
{
	struct mac_cap_process_context *c;
	PROC_LOCK(p);
	c = p->p_cap_context;
	p->p_cap_context = NULL;
	PROC_UNLOCK(p);
	context_drop(c);
	/* Single-threaded: no connect is in progress.  Its peer sees EOF. */
	chan_line_close(curthread, p);
	cap_authority_exit(p);
}
static void
context_ctor(void *arg __unused, struct proc *p)
{
	p->p_cap_authority = NULL;
	p->p_cap_authority_generation = 0;
	p->p_noambient = false;
	p->p_cap_authority_invalid = false;
	p->p_cap_authority_pending_exec = false;
	p->p_cap_authority_stripped = false;
	p->p_cap_context = NULL;
	p->p_cap_responsible = 0;
	p->p_cap_generation = 0;
	p->p_cap_responsible_pid = 0;
}
static void
context_init(void *arg __unused)
{
	EVENTHANDLER_REGISTER(process_ctor, context_ctor, NULL,
	    EVENTHANDLER_PRI_ANY);
	EVENTHANDLER_REGISTER(process_fork, context_fork, NULL,
	    EVENTHANDLER_PRI_ANY);
	EVENTHANDLER_REGISTER(process_exit, context_exit, NULL,
	    EVENTHANDLER_PRI_ANY);
}
SYSINIT(cap_process, SI_SUB_EVENTHANDLER, SI_ORDER_ANY, context_init, NULL);

/*
 * Replace the process's route with c (NULL: nothing installed, the
 * default), and close its own line: the next GET connects through the new
 * route.  A connect in progress sees the generation change and keeps
 * nothing (chan_line_get()).
 */
static void
context_replace(struct thread *td, struct mac_cap_process_context *c)
{
	struct mac_cap_process_context *old;
	struct proc *p = td->td_proc;

	PROC_LOCK(p);
	old = p->p_cap_context;
	p->p_cap_context = c;
	p->p_cap_generation++;
	PROC_UNLOCK(p);
	context_drop(old);
	chan_line_close(td, p);
}
static int
context_set(struct thread *td, int fd, uid_t uid)
{
	struct mac_cap_process_context *c;
	struct mac_capability_instance *ci;
	struct filedescent *fde;
	struct filedesc *fdp = td->td_proc->p_fd;
	int error;
	c = malloc(sizeof(*c), M_CAP_PROCESS, M_WAITOK | M_ZERO);
	refcount_init(&c->refs, 1);
	FILEDESC_SLOCK(fdp);
	error = fget_cap_noref(fdp, fd, &cap_no_rights, &c->fp, NULL);
	if (error == 0) {
		fde = &fdp->fd_ofiles[fd];
		/* A slot must not launder enforced fork/exec attenuation. */
		if (fde->fde_clofork_state != CAP_CLOFORK_UNLOCKED ||
		    fde->fde_cloexec_state != CAP_CLOEXEC_UNLOCKED)
			error = ENOTCAPABLE;
		/* A connector routes only with the right to connect (5.6.1). */
		else if (chan_file_is_connector(c->fp))
			error = cap_check(&fde->fde_caps.fc_rights,
			    &cap_connect_rights);
		/*
		 * A channel(4) end, with today's shared-route semantics,
		 * for the transition (S2, removed in S4b); or a
		 * mac_capability "channel" instance.
		 */
		else if (chan_file_end(c->fp) != NULL)
			error = 0;
		else if (c->fp->f_ops != &mac_capability_instance_ops)
			error = EINVAL;
		else {
			ci = c->fp->f_data;
			if (strcmp(ci->ci_service->csvc_name, "channel") != 0)
				error = EINVAL;
		}
		if (error == 0) {
			if (!fhold(c->fp))
				error = EBADF;
			else
				(void)filecaps_copy(&fde->fde_caps, &c->caps,
				    true);
		}
	}
	FILEDESC_SUNLOCK(fdp);
	if (error != 0) {
		free(c, M_CAP_PROCESS);
		return (error);
	}
	c->cred = crhold(td->td_ucred);
	c->uid = uid;
	context_replace(td, c);
	return (0);
}
/* SET_NONE: the explicit, inherited "no route" (5.6.1). */
static int
context_set_none(struct thread *td, uid_t uid)
{
	struct mac_cap_process_context *c;

	c = malloc(sizeof(*c), M_CAP_PROCESS, M_WAITOK | M_ZERO);
	refcount_init(&c->refs, 1);
	c->cred = crhold(td->td_ucred);
	c->uid = uid;
	context_replace(td, c);
	return (0);
}
/*
 * GET.  The route is read first: none (SET_NONE; nothing installed in a
 * jail or for PID 1) is ENOENT, one installed in another prison EPERM.
 * A transition route (a shared end or instance) gives another descriptor
 * for it, as dev did.  A connector or the system route gives the
 * process's own line, connected on first use: the descriptor can be
 * neither transferred nor kept across fork or exec (5.6.1).
 */
static int
context_get(struct thread *td)
{
	struct mac_cap_process_context *c;
	struct filecaps caps;
	struct proc *p = td->td_proc;
	struct file *fp;
	const struct fdinstall_prop shared = {
		.fip_xfer_state = CAP_XFER_NONE,
		.fip_cloexec_state = CAP_CLOEXEC_UNLOCKED,
		.fip_clofork_state = CAP_CLOFORK_UNLOCKED,
	};
	const struct fdinstall_prop own = {
		.fip_xfer_state = CAP_XFER_NONE,
		.fip_cloexec_state = CAP_CLOEXEC_LOCKED,
		.fip_clofork_state = CAP_CLOFORK_LOCKED,
	};
	uint64_t gen;
	int error, fd;
	bool sysroute;
	PROC_LOCK(p);
	c = p->p_cap_context;
	if (c != NULL)
		refcount_acquire(&c->refs);
	gen = p->p_cap_generation;
	/* Only on a boot whose PID 1 created an issuer (design 15). */
	sysroute = c == NULL && p != initproc && chan_sysroute_is_armed();
	PROC_UNLOCK(p);
	if (c == NULL) {
		/*
		 * The default: the system route, in prison0 only, once PID 1
		 * created an issuer; else no route, as for PID 1.
		 */
		if (!sysroute || td->td_ucred->cr_prison != &prison0)
			return (ENOENT);
		error = chan_line_get(td, NULL, gen, &fp);
	} else if (c->fp == NULL) {
		/* SET_NONE: no route, wherever the process is now. */
		context_drop(c);
		return (ENOENT);
	} else if (c->cred->cr_prison != td->td_ucred->cr_prison) {
		context_drop(c);
		return (EPERM);
	} else if (!chan_file_is_connector(c->fp)) {
		(void)filecaps_copy(&c->caps, &caps, true);
		error = finstall_prop(td, c->fp, &fd, O_CLOEXEC, &caps,
		    &shared);
		if (error != 0)
			filecaps_free(&caps);
		context_drop(c);
		if (error == 0)
			td->td_retval[0] = fd;
		return (error);
	} else {
		/* The context's reference keeps the connector. */
		error = chan_line_get(td, c->fp, gen, &fp);
		context_drop(c);
	}
	if (error != 0)
		return (error);
	error = finstall_prop(td, fp, &fd, O_CLOEXEC | O_CLOFORK, NULL, &own);
	fdrop(fp, td);
	if (error == 0)
		td->td_retval[0] = fd;
	return (error);
}
static int
origin_close(struct file *fp, struct thread *td __unused)
{
	struct origin_token *t = fp->f_data;
	crfree(t->cred);
	free(t, M_CAP_PROCESS);
	return (0);
}
static int
origin_stat(struct file *fp __unused, struct stat *sb,
    struct ucred *cred __unused)
{
	bzero(sb, sizeof(*sb));
	sb->st_mode = S_IFREG | 0400;
	return (0);
}
static int
origin_fill_kinfo(struct file *fp, struct kinfo_file *kif,
    struct filedesc *fdp __unused)
{
	struct origin_token *t = fp->f_data;
	kif->kf_type = KF_TYPE_UNKNOWN;
	snprintf(kif->kf_path, sizeof(kif->kf_path), "process-origin:%ju/%d",
	    (uintmax_t)t->info.uniqueid, t->info.pid);
	return (0);
}
static const struct fileops origin_ops = {
	.fo_read = invfo_rdwr,
	.fo_write = invfo_rdwr,
	.fo_truncate = invfo_truncate,
	.fo_ioctl = invfo_ioctl,
	.fo_poll = invfo_poll,
	.fo_kqfilter = invfo_kqfilter,
	.fo_stat = origin_stat,
	.fo_close = origin_close,
	.fo_chmod = invfo_chmod,
	.fo_chown = invfo_chown,
	.fo_sendfile = invfo_sendfile,
	.fo_fill_kinfo = origin_fill_kinfo,
	.fo_cmp = file_kcmp_generic,
	.fo_flags = DFLAG_PASSABLE,
};
int
sys_cap_process(struct thread *td, struct cap_process_args *a)
{
	struct mac_cap_process_info info;
	struct origin_token *t;
	struct file *fp;
	int error, fd;
	if (a->op == CAP_AUTH_BIND || a->op == CAP_AUTH_BIND_INVOCATION) {
		if (a->uid != 0)
			return (EINVAL);
		return (cap_authority_bind_call(td, a->op, a->fd, a->data));
	}
	if (a->data != NULL && a->op != MAC_CAP_PROCESS_INFO)
		return (EINVAL);
	switch (a->op) {
	case MAC_CAP_PROCESS_SET:
		return (context_set(td, a->fd, a->uid));
	case MAC_CAP_PROCESS_GET:
		return (context_get(td));
	case MAC_CAP_PROCESS_CLEAR:
		/* Back to the default route (5.6.1). */
		context_replace(td, NULL);
		return (0);
	case MAC_CAP_PROCESS_SET_NONE:
		return (context_set_none(td, a->uid));
	case MAC_CAP_PROCESS_INFO:
		PROC_LOCK(td->td_proc);
		/* As GET: SET_NONE installs no route, in any prison. */
		if (td->td_proc->p_cap_context != NULL &&
		    td->td_proc->p_cap_context->fp != NULL &&
		    (td->td_proc->p_cap_context->cred->cr_prison !=
			    td->td_ucred->cr_prison)) {
			PROC_UNLOCK(td->td_proc);
			return (EPERM);
		}
		mac_capability_process_info(td->td_proc, &info);
		PROC_UNLOCK(td->td_proc);
		return (copyout(&info, a->data, sizeof(info)));
	case MAC_CAP_PROCESS_ORIGIN_EXPORT:
		t = malloc(sizeof(*t), M_CAP_PROCESS, M_WAITOK | M_ZERO);
		t->cred = crhold(td->td_ucred);
		PROC_LOCK(td->td_proc);
		mac_capability_process_info(td->td_proc, &t->info);
		PROC_UNLOCK(td->td_proc);
		error = falloc_noinstall(td, &fp);
		if (error != 0) {
			crfree(t->cred);
			free(t, M_CAP_PROCESS);
			return (error);
		}
		finit(fp, FREAD, DTYPE_DEV, t, &origin_ops);
		error = finstall(td, fp, &fd, O_CLOEXEC, NULL);
		fdrop(fp, td);
		if (error == 0)
			td->td_retval[0] = fd;
		return (error);
	case MAC_CAP_PROCESS_ORIGIN_SET:
		error = fget(td, a->fd, &cap_no_rights, &fp);
		if (error != 0)
			return (error);
		if (fp->f_ops != &origin_ops) {
			fdrop(fp, td);
			return (EINVAL);
		}
		t = fp->f_data;
		if (t->cred->cr_prison != td->td_ucred->cr_prison)
			error = EPERM;
		else {
			PROC_LOCK(td->td_proc);
			td->td_proc->p_cap_responsible = t->info.uniqueid;
			td->td_proc->p_cap_responsible_pid = t->info.pid;
			PROC_UNLOCK(td->td_proc);
		}
		fdrop(fp, td);
		return (error);
	default:
		return (EINVAL);
	}
}
