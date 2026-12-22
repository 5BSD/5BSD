/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Self-owned process discovery.  A held route survives descriptor cleanup
 * and exec. Installing it never creates authority: the caller must already
 * hold the connector. Lines cannot be transferred. No PID-based or root
 * bypass.  The responsible process that INFO and the channel stamps report
 * is the kernel's (audit_token_responsible(), responsibility_set(2)); the
 * origin calls that once set a separate one are gone
 * (kernel-identity-and-coalitions.md 3.4).
 *
 * Routes (channel-ipc-promotion.md 5.6.1).  p_cap_context, shared across
 * fork and kept across exec, holds the route: a connector (SET) or the
 * explicit "no route" (SET_NONE: a context with no file).  With nothing
 * installed, a process in prison0 other than PID 1 uses the system route
 * (channel(4)) once PID 1 has created an issuer; any other has none.  GET
 * returns the process's own line (p_chanend, channel(4)), connected on
 * first use; every route change closes it.
 */
#include "opt_mac_capability.h"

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
#include <bsm/audit_token.h>

#include "mac_capability_internal.h"

FEATURE(cap_process, "Process-held capability discovery and attribution");

MALLOC_DEFINE(M_CAP_PROCESS, "cap_process", "capability process context");
struct mac_cap_process_context {
	u_int refs;
	struct file *fp; /* NULL: the explicit "no route" (SET_NONE). */
	struct ucred *cred; /* Pins the originating prison. */
	uid_t uid; /* Legacy route-installation metadata, never an authority. */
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
	crfree(c->cred);
	free(c, M_CAP_PROCESS);
}
/*
 * p's process stamp: its uniqueid and pid, those of its responsible process
 * (audit_token_responsible(): p itself when it is responsible for itself, so
 * never 0) and its discovery state.  p is locked.
 */
void
mac_capability_process_info(struct proc *p, struct mac_cap_process_info *info)
{
	audit_token_t rtok;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	bzero(info, sizeof(*info));
	info->uniqueid = p->p_uniqueid;
	info->pid = p->p_pid;
	audit_token_responsible(p, &rtok);
	info->responsible_uniqueid = audit_token_to_uniqueid(&rtok);
	info->responsible_pid = audit_token_to_pid(&rtok);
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
#ifdef MAC_CAPABILITY_TEST_PERMISSIVE
	/* The window a racing dq(4) attach can use (review 1 H1). */
	mac_capability_test_issuer_fork_park(parent);
#endif
	PROC_LOCK(parent);
	cap_authority_fork(parent, child);
	child->p_cap_context = parent->p_cap_context;
	if (child->p_cap_context != NULL)
		refcount_acquire(&child->p_cap_context->refs);
	child->p_cap_generation = parent->p_cap_generation;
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
	p->p_cap_authority_libdirs = false;
	p->p_cap_context = NULL;
	p->p_cap_generation = 0;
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
		/*
		 * Only a connector routes, with the right to connect (5.6.1).
		 * Since channel S4b neither a channel end nor a mac_capability
		 * instance does: a shared route is gone.
		 */
		else if (!chan_file_is_connector(c->fp))
			error = EINVAL;
		else
			error = cap_check(&fde->fde_caps.fc_rights,
			    &cap_connect_rights);
		if (error == 0 && !fhold(c->fp))
			error = EBADF;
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
 * A connector or the system route gives the process's own line,
 * connected on first use: the descriptor can be neither transferred nor
 * kept across fork or exec (5.6.1).
 */
static int
context_get(struct thread *td)
{
	struct mac_cap_process_context *c;
	struct proc *p = td->td_proc;
	struct file *fp;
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
int
sys_cap_process(struct thread *td, struct cap_process_args *a)
{
	struct mac_cap_process_info info;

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
	/*
	 * 5 and 6 were the origin calls (ORIGIN_EXPORT, ORIGIN_SET), retired
	 * by responsibility_set(2): EINVAL, as any unknown operation.
	 */
	default:
		return (EINVAL);
	}
}
