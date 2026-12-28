/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * DescriptorQueue: /dev/dq, tunables, tracing and module glue.
 *
 * One open is one queue, owned by the process that opened it and pinned
 * to that process's descriptor table (FPINNED) and working-directory
 * state: the descriptor is not inherited by fork, is gone at exec and
 * cannot be sent, only the opening process operates the queue, and the
 * queue dies when that process exits, execs or leaves a table or a
 * working-directory state it shares.
 *
 * The node is 0600 root:wheel and every open runs
 * priv_check(PRIV_DRIVER), exactly as /dev/oes does (D85): in stage 1a
 * the device permission is the authority; the plane delivery through a
 * provider endpoint is stage 4.  Like OES the device exists only when
 * compiled in or loaded at boot, and never unloads while a queue exists.
 */

#include "opt_dq.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/conf.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/filio.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/module.h>
#include <sys/mutex.h>
#include <sys/poll.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/sdt.h>
#include <sys/sysctl.h>
#include <sys/sysent.h>
#include <sys/taskqueue.h>
#include <sys/uio.h>

#include <security/mac/mac_framework.h>
#include <security/mac/mac_policy.h>	/* MAC_VERSION */

#include <dev/dq/dq.h>
#include <dev/dq/dq_var.h>

MALLOC_DEFINE(M_DQ, "dq", "DescriptorQueue");

SDT_PROVIDER_DEFINE(dq);
SDT_PROBE_DEFINE1(dq, , , queue__open, "struct dq_queue *");
SDT_PROBE_DEFINE1(dq, , , queue__close, "struct dq_queue *");
SDT_PROBE_DEFINE2(dq, , , mint, "struct dq_queue *", "struct dq_object *");
SDT_PROBE_DEFINE3(dq, , , revoke, "struct dq_queue *", "struct dq_object *",
    "int");
SDT_PROBE_DEFINE2(dq, , , object__close, "struct dq_queue *",
    "struct dq_object *");
SDT_PROBE_DEFINE2(dq, , , event__post, "struct dq_queue *",
    "struct dq_event_k *");
SDT_PROBE_DEFINE2(dq, , , event__deliver, "struct dq_queue *",
    "struct dq_event_k *");
SDT_PROBE_DEFINE4(dq, , , event__reply, "struct dq_queue *",
    "struct dq_event_k *", "int", "size_t");
SDT_PROBE_DEFINE2(dq, , , event__drop, "struct dq_queue *", "int");
SDT_PROBE_DEFINE2(dq, , , event__interrupt, "struct dq_queue *",
    "struct dq_event_k *");
SDT_PROBE_DEFINE2(dq, , , event__deadline, "struct dq_queue *",
    "struct dq_event_k *");
SDT_PROBE_DEFINE2(dq, , , reply__late, "struct dq_queue *", "uint64_t");
SDT_PROBE_DEFINE3(dq, , , swap__refused, "struct dq_queue *", "uint64_t",
    "int");
SDT_PROBE_DEFINE2(dq, , , attach, "struct dq_queue *", "pid_t");
SDT_PROBE_DEFINE2(dq, , , resolve__post, "struct dq_queue *",
    "struct dq_event_k *");
SDT_PROBE_DEFINE3(dq, , , resolve__reply, "struct dq_queue *", "uint32_t",
    "int");
SDT_PROBE_DEFINE2(dq, , , resolve__failclosed, "struct dq_queue *", "int");
SDT_PROBE_DEFINE1(dq, , , resolve__unmarked, "struct dq_queue *");
SDT_PROBE_DEFINE2(dq, , , resolve__locked, "struct dq_queue *", "uint32_t");
SDT_PROBE_DEFINE3(dq, , , resolve__served, "struct dq_queue *", "uint32_t",
    "uint32_t");
SDT_PROBE_DEFINE2(dq, , , resolve__retire, "struct dq_queue *",
    "struct dq_object *");
SDT_PROBE_DEFINE3(dq, , , resolve__real, "struct dq_queue *", "uint32_t",
    "char *");
SDT_PROBE_DEFINE3(dq, , , resolve__symlink, "struct dq_queue *", "uint32_t",
    "uint32_t");
SDT_PROBE_DEFINE3(dq, , , fop__local, "struct file *", "int", "int");
SDT_PROBE_DEFINE3(dq, , , room__sleep__start, "struct dq_queue *",
    "struct dq_event_k *", "int");
SDT_PROBE_DEFINE4(dq, , , room__sleep__done, "struct dq_queue *",
    "struct dq_event_k *", "int", "int");
SDT_PROBE_DEFINE4(dq, , , quota__wait, "struct dq_queue *",
    "struct dq_event_k *", "int", "int");
/* A waited post's wait for a slot of a full queue ended (D205). */
SDT_PROBE_DEFINE3(dq, , , wait__full, "struct dq_queue *",
    "struct dq_event_k *", "int");
/* A wait stopped where it waits by stop_all_proc() (R2-3), then resumed. */
SDT_PROBE_DEFINE2(dq, , , wait__allproc, "struct dq_queue *",
    "struct dq_event_k *");
/* A wait that catches no signal ended because the process is dying. */
SDT_PROBE_DEFINE2(dq, , , wait__abandon, "struct dq_queue *",
    "struct dq_event_k *");
SDT_PROBE_DEFINE4(dq, , , postop__attr, "struct dq_object *", "uint32_t",
    "uint32_t", "int");
SDT_PROBE_DEFINE3(dq, , , ident__unkey, "struct dq_queue *",
    "struct dq_object *", "uint64_t");
SDT_PROBE_DEFINE2(dq, , , ident__apply__start, "struct dq_object *",
    "uint64_t");
SDT_PROBE_DEFINE4(dq, , , ident__apply, "struct dq_object *", "uint64_t",
    "int", "u_int");
SDT_PROBE_DEFINE3(dq, , , knote__identity, "struct dq_object *", "long",
    "u_int");
SDT_PROBE_DEFINE4(dq, , , abi__violation, "struct dq_queue *", "uint32_t",
    "int", "int");
SDT_PROBE_DEFINE3(dq, , , implied__setattr, "struct dq_queue *",
    "struct dq_object *", "int");
SDT_PROBE_DEFINE4(dq, , , standing__match, "struct dq_queue *", "uint32_t",
    "uint64_t", "int32_t");
SDT_PROBE_DEFINE3(dq, , , standing__miss, "struct dq_queue *", "uint32_t",
    "uint32_t");
SDT_PROBE_DEFINE4(dq, , , standing__change, "struct dq_queue *", "uint32_t",
    "uint64_t", "uint32_t");

/*
 * Tunables (design 8.6).  Bounded setters: a controller can lower its own
 * queue's depth below kern.dq.queue_depth but never raise it above.
 */
SYSCTL_NODE(_kern, OID_AUTO, dq, CTLFLAG_RW | CTLFLAG_MPSAFE, 0,
    "DescriptorQueue");

/*
 * Replies may carry post-operation attributes (DQ_REPLY_F_POSTOP, T-A02):
 * libdq offers a block only when this feature is present, and reports a
 * refused one as the error it is.
 */
FEATURE(dq_postop, "DescriptorQueue post-operation attributes in replies");

/*
 * Post-operation attribute blocks ignored, system-wide (counter(9): the
 * reply path does not contend on one line).  Per-queue attribution is the
 * dq:::postop-attr probe's; struct dq_stats2 has no word for it (its three
 * reserved words are allocated by Unix-illusion plan rev 8 0.3).
 */
COUNTER_U64_DEFINE_EARLY(dq_postop_ignored);
SYSCTL_COUNTER_U64(_kern_dq, OID_AUTO, postop_ignored, CTLFLAG_RD,
    &dq_postop_ignored,
    "Post-operation attribute blocks ignored (DQ_REPLY_F_POSTOP), all "
    "queues");

u_int dq_max_io = 131072;
u_int dq_queue_depth = 1024;
u_int dq_max_inflight_per_object = 64;
u_int dq_max_inflight_per_requester = 256;
u_int dq_max_objects = 65536;
int dq_default_deadline_ms = 30000;
u_int dq_max_inflight_bytes = 64 * 1024 * 1024;
int dq_kernel_deadline_ms = 5000;
struct taskqueue *dq_taskq;

/* A zero would make every read empty, every post a drop or an endless wait. */
static int
dq_sysctl_uint_min(SYSCTL_HANDLER_ARGS)
{
	u_int value;
	int error;

	value = *(u_int *)arg1;
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	if (value < (u_int)arg2)
		return (EINVAL);
	*(u_int *)arg1 = value;
	return (0);
}

static int
dq_sysctl_deadline(SYSCTL_HANDLER_ARGS)
{
	int value, error;

	value = dq_default_deadline_ms;
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	if (value < 0)
		return (EINVAL);
	dq_default_deadline_ms = value;
	return (0);
}

SYSCTL_PROC(_kern_dq, OID_AUTO, max_io,
    CTLTYPE_UINT | CTLFLAG_RWTUN | CTLFLAG_MPSAFE | CTLFLAG_CAPRD,
    &dq_max_io, PAGE_SIZE, dq_sysctl_uint_min, "IU",
    "Largest I/O in one event; larger transfers are chunked in order");
SYSCTL_PROC(_kern_dq, OID_AUTO, queue_depth,
    CTLTYPE_UINT | CTLFLAG_RWTUN | CTLFLAG_MPSAFE, &dq_queue_depth, 1,
    dq_sysctl_uint_min, "IU",
    "Events a queue holds before dropping with EIO and a sequence gap");
SYSCTL_PROC(_kern_dq, OID_AUTO, max_inflight_per_object,
    CTLTYPE_UINT | CTLFLAG_RWTUN | CTLFLAG_MPSAFE,
    &dq_max_inflight_per_object, 1, dq_sysctl_uint_min, "IU",
    "Unanswered events per object before requesters wait for a slot");
SYSCTL_PROC(_kern_dq, OID_AUTO, max_inflight_per_requester,
    CTLTYPE_UINT | CTLFLAG_RWTUN | CTLFLAG_MPSAFE,
    &dq_max_inflight_per_requester, 1, dq_sysctl_uint_min, "IU",
    "Unanswered events per requester before it waits for a slot");
SYSCTL_PROC(_kern_dq, OID_AUTO, max_objects,
    CTLTYPE_UINT | CTLFLAG_RWTUN | CTLFLAG_MPSAFE, &dq_max_objects, 1,
    dq_sysctl_uint_min, "IU", "Live objects per queue");
SYSCTL_PROC(_kern_dq, OID_AUTO, default_deadline_ms,
    CTLTYPE_INT | CTLFLAG_RWTUN | CTLFLAG_MPSAFE, NULL, 0,
    dq_sysctl_deadline, "I",
    "Deadline for an unanswered event when the policy says default; 0 = none");
/* 0c item 1: a kernel-side wait is always bounded; the floor is 1 ms. */
static int
dq_sysctl_kernel_deadline(SYSCTL_HANDLER_ARGS)
{
	int value, error;

	value = dq_kernel_deadline_ms;
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	if (value < 1)
		return (EINVAL);
	dq_kernel_deadline_ms = value;
	return (0);
}
SYSCTL_PROC(_kern_dq, OID_AUTO, kernel_deadline_ms,
    CTLTYPE_INT | CTLFLAG_RWTUN | CTLFLAG_MPSAFE, NULL, 0,
    dq_sysctl_kernel_deadline, "I",
    "Deadline for a RESOLVE a kernel consumer, a kernel lookup or a "
    "lock-holding caller waits for (never 0)");
SYSCTL_PROC(_kern_dq, OID_AUTO, max_inflight_bytes,
    CTLTYPE_UINT | CTLFLAG_RWTUN | CTLFLAG_MPSAFE, &dq_max_inflight_bytes,
    PAGE_SIZE, dq_sysctl_uint_min, "IU",
    "Bytes of READ_ASYNC/WRITE_ASYNC page I/O a queue may have pending; "
    "past it writeback answers VM_PAGER_AGAIN");
u_int dq_nqueues;
SYSCTL_UINT(_kern_dq, OID_AUTO, queues, CTLFLAG_RD, &dq_nqueues, 0,
    "Open queues");

struct mtx dq_mtx;
struct dq_queue_list dq_queues = LIST_HEAD_INITIALIZER(dq_queues);
uint64_t dq_next_gid;
static uint64_t dq_owner_token_next;

static struct cdev *dq_cdev;
static bool dq_active;

static bool
dq_thread_is_ilp32(struct thread *td)
{

	return (td != NULL && td->td_proc != NULL &&
	    (td->td_proc->p_sysent->sv_flags & SV_ILP32) != 0);
}

static void
dq_cdevpriv_dtor(void *data)
{

	dq_queue_close(data);
}

static int
dq_open(struct cdev *dev __unused, int oflags __unused, int devtype __unused,
    struct thread *td)
{
	struct pwddesc *pdp;
	struct dq_queue *q;
	struct proc *p;
	int error;

	if (dq_thread_is_ilp32(td))
		return (EOPNOTSUPP);
	error = priv_check(td, PRIV_DRIVER);
	if (error != 0)
		return (error);
	if (!dq_active)
		return (ENXIO);
	/*
	 * td_fpop is the struct file being opened (devfs_vnops.c
	 * devfs_open); the queue keeps it as the identity the EDEADLK rule
	 * compares against, never as a reference.
	 */
	if (td->td_fpop == NULL)
		return (ENOENT);
#ifdef DQ_TEST_OPEN
	/*
	 * Test kernels only (dq_testopen.c).  Every check above has passed;
	 * this adds none and removes none.
	 */
	dq_testopen_bind(td);
#endif
	/*
	 * Every refusal is behind us.  Pin the file before it has a table
	 * entry: the install that follows the open forces the pinned states
	 * (_finstall_prop).  The flag is outside FMASK and FCNTLFLAGS, so
	 * nothing sets or clears it afterwards.  Then mark the process, so
	 * that it tells us when it goes (DQRES_OWNER_GONE), before the queue
	 * names it as owner; the mark stays if the open fails below.
	 */
	atomic_set_int(&td->td_fpop->f_flag, FPINNED);
	p = td->td_proc;
	PROC_LOCK(p);
	p->p_flag2 |= P2_DQOWNER;
	/*
	 * The exec guard's owner token (capability-broker-rules.md 6.2):
	 * once per process, never reused; fork hands it to the children of
	 * a process with P2_DQOWNER, which is set in the same section.
	 */
	if (p->p_dqowner_token == 0)
		p->p_dqowner_token = atomic_fetchadd_64(&dq_owner_token_next,
		    1) + 1;
	/*
	 * The queue holds the owner's pwddesc until it dies, so that another
	 * thread can read the owner's root (dq_queue_owner_pwd).  The owner
	 * changes that pwddesc in place, and a replacement kills the queue
	 * (pdunshare), so the held one stays the owner's.
	 */
	pdp = pdhold(p);
	PROC_UNLOCK(p);
	MPASS(pdp != NULL);
	q = dq_queue_create(td, td->td_fpop, pdp);
	error = devfs_set_cdevpriv(q, dq_cdevpriv_dtor);
	if (error != 0)
		dq_queue_close(q);
	return (error);
}

static int
dq_read(struct cdev *dev __unused, struct uio *uio, int ioflag)
{
	struct dq_queue *q;
	int error;

	error = devfs_get_cdevpriv((void **)&q);
	if (error != 0)
		return (error);
	error = dq_queue_enter(q, curthread);
	if (error != 0)
		return (error);
	return (dq_queue_read(q, uio, ioflag));
}

static int
dq_ioctl(struct cdev *dev __unused, u_long cmd, caddr_t data, int fflag __unused,
    struct thread *td)
{
	struct dq_queue *q;
	struct dq_stats *st;
	int error;

	error = devfs_get_cdevpriv((void **)&q);
	if (error != 0)
		return (error);
	error = dq_queue_enter(q, td);
	if (error != 0)
		return (error);
#ifdef INVARIANTS
	/*
	 * I17's oracle: whoever operates a queue is its owner, and stays so
	 * for the call, since the owner goes single-threaded before it
	 * disowns (dq_queue_owner_gone).
	 */
	DQ_LOCK(q);
	KASSERT(q->q_owner == td->td_proc,
	    ("dq: queue %p operated by %p, owned by %p", q, td->td_proc,
	    q->q_owner));
	DQ_UNLOCK(q);
#endif
	switch (cmd) {
	case DQ_IOC_MINT:
		return (dq_queue_mint(q, (struct dq_mint_args *)data, td));
	case DQ_IOC_MINT_OBSERVER:
		return (dq_queue_mint_observer(q,
		    (struct dq_observer_args *)data, td));
	case DQ_IOC_REPLY:
		return (dq_queue_reply(q, (const struct dq_reply *)data, td));
	case DQ_IOC_REVOKE: {
		struct dq_object_args *oa = (struct dq_object_args *)data;

		if (oa->doa_version != DQ_API_VERSION || oa->doa_pad0 != 0)
			return (EINVAL);
		return (dq_queue_revoke(q, oa->doa_object));
	}
	case DQ_IOC_SETIDENT:
		return (dq_queue_setident(q, (struct dq_setident_args *)data));
	case DQ_IOC_SETPOLICY:
		return (dq_queue_setpolicy(q, (struct dq_setpolicy_args *)data));
	case DQ_IOC_GET_STATS:
		st = (struct dq_stats *)data;
		dq_queue_stats(q, st);
		return (0);
	case DQ_IOC_ATTACH:
		return (dq_queue_attach(q, (const struct dq_attach_args *)data,
		    td));
	case DQ_IOC_JAIL_BIND:
		return (dq_queue_jail_bind(q, (struct dq_jail_bind *)data, td));
	case DQ_IOC_GET_STATS2:
		dq_queue_stats2(q, (struct dq_stats2 *)data);
		return (0);
	case DQ_IOC_SET_QUEUE_DEPTH:
		return (dq_queue_set_depth(q, *(uint32_t *)data));
	case DQ_IOC_QUEUE_FLAGS:
		return (dq_queue_flags(q, (struct dq_queue_flags *)data));
	case DQ_IOC_PUSH:
		return (dq_queue_push(q, (const struct dq_push_args *)data));
	case DQ_IOC_PUSH_V1: {
		/* The stage 1b-i layout: no range, so no INVALIDATE. */
		const struct dq_push_args_v1 *v1 =
		    (const struct dq_push_args_v1 *)data;
		struct dq_push_args pa;

		if (v1->dp_op != DQ_PUSH_NOTIFY_VNODE)
			return (EINVAL);
		bzero(&pa, sizeof(pa));
		pa.dp_version = v1->dp_version;
		pa.dp_op = v1->dp_op;
		pa.dp_object = v1->dp_object;
		pa.dp_note = v1->dp_note;
		pa.dp_pad0 = v1->dp_pad0;
		return (dq_queue_push(q, &pa));
	}
	case DQ_IOC_STANDING_ADD:
		return (dq_standing_add(q, (struct dq_standing_rule *)data,
		    td));
	case DQ_IOC_STANDING_ADD_V1: {
		/* The layout before the answer block: a rule without one. */
		struct dq_standing_rule_v1 *v1 =
		    (struct dq_standing_rule_v1 *)data;
		struct dq_standing_rule *r;
		int error;

		r = malloc(sizeof(*r), M_TEMP, M_WAITOK | M_ZERO);
		memcpy(r, v1, sizeof(*v1));
		if ((r->dqs_flags & DQ_STANDING_F_LIMITS) != 0)
			error = EINVAL;
		else
			error = dq_standing_add(q, r, td);
		v1->dqs_id = r->dqs_id;
		free(r, M_TEMP);
		return (error);
	}
	case DQ_IOC_STANDING_DEL:
		return (dq_standing_del(q, *(uint64_t *)data));
	case DQ_IOC_STANDING_FLUSH:
		dq_standing_flush(q, DQ_STANDING_CHANGE_FLUSH);
		return (0);
	/* The exec guard (dq_exec.c). */
	case DQ_IOC_EXECGUARD_BIND:
		return (dq_execguard_bind(q,
		    (const struct dq_execguard_bind *)data, td));
	case DQ_IOC_EXECGUARD_ARM:
		return (dq_execguard_arm(q, td));
	case DQ_IOC_EXECGUARD_WATCH:
		return (dq_execguard_set_watch(q,
		    (const struct dq_execguard_watch *)data, td));
	case DQ_IOC_EXEC_ATTACH_TOKEN:
		return (dq_exec_token_mint(q, (struct dq_attach_token *)data,
		    td));
	case DQ_IOC_EXEC_TOKEN_INFO:
		return (dq_exec_token_info(q,
		    (struct dq_attach_token_info *)data, td));
	case DQ_IOC_EXEC_FD:
		return (dq_exec_fd(q, (struct dq_exec_fd *)data, td));
	case DQ_IOC_EXEC_OFFER_CHECK:
		return (dq_exec_offer_check(q,
		    (struct dq_exec_offer_check *)data, td));
	case FIONBIO:
	case FIOASYNC:
		return (0);
	default:
		return (ENOTTY);
	}
}

static int
dq_poll(struct cdev *dev __unused, int events, struct thread *td)
{
	struct dq_queue *q;
	int error;

	error = devfs_get_cdevpriv((void **)&q);
	if (error != 0)
		return (POLLERR);
	if (dq_queue_enter(q, td) != 0)
		return (POLLNVAL);
	return (dq_queue_poll(q, events, td));
}

static int
dq_kqfilter(struct cdev *dev __unused, struct knote *kn)
{
	struct dq_queue *q;
	int error;

	error = devfs_get_cdevpriv((void **)&q);
	if (error != 0)
		return (error);
	error = dq_queue_enter(q, curthread);
	if (error != 0)
		return (error);
	return (dq_queue_kqfilter(q, kn));
}

static struct cdevsw dq_cdevsw = {
	.d_version = D_VERSION,
	.d_open = dq_open,
	.d_read = dq_read,
	.d_ioctl = dq_ioctl,
	.d_poll = dq_poll,
	.d_kqfilter = dq_kqfilter,
	.d_name = "dq",
};

/*
 * Everything the device needs, in an order that can be undone: the
 * resolution vector (dqres_ops) is registered last, once nothing can fail,
 * so a failed MOD_LOAD of a preloaded module never leaves the kernel core
 * calling into a module the linker drops.
 */
static int
dq_init(void)
{
	struct make_dev_args args;
	int error;

	/*
	 * The pager type (D102): a dynamic type gets no pgo_init, so it is
	 * registered here, before any queue can mint.  Without one there is
	 * no object to serve pages from and no device.
	 */
	error = dq_pager_register();
	if (error != 0) {
		printf("dq: no dynamic pager type available\n");
		return (error);
	}
	/* Async page completions (B1): never under a dq lock. */
	/*
	 * The name is the witness class of the queue's own mutex: it must not
	 * be "dq", which is dq_mtx's (WITNESS keys locks by name).
	 */
	dq_taskq = taskqueue_create("dq_taskq", M_WAITOK,
	    taskqueue_thread_enqueue, &dq_taskq);
	taskqueue_start_threads(&dq_taskq, 2, PVM, "dq taskq");
	mtx_init(&dq_mtx, "dq", NULL, MTX_DEF);
	dq_file_init();		/* the lock-owner hash key */
	make_dev_args_init(&args);
	args.mda_devsw = &dq_cdevsw;
	args.mda_uid = UID_ROOT;
	args.mda_gid = GID_WHEEL;
	args.mda_mode = 0600;
	args.mda_flags = MAKEDEV_WAITOK | MAKEDEV_CHECKNAME;
	error = make_dev_s(&args, &dq_cdev, "dq");
	if (error != 0) {
		printf("dq: cannot create /dev/dq: %d\n", error);
		mtx_destroy(&dq_mtx);
		taskqueue_free(dq_taskq);
		dq_taskq = NULL;
		dq_pager_unregister();
		return (error);
	}
	dq_mutwait_init();	/* the dying-process wakeup (owner 11-20) */
	dq_exec_init();		/* the exec guard */
	dq_resolve_init();	/* the resolution vector (D125), last */
	dq_active = true;
	return (0);
}

/*
 * The dq.observe service needs the capability framework, which initialises
 * at SI_SUB_PSEUDO, SI_ORDER_FIRST; the device itself comes up with the
 * drivers, while `cold` still holds, so a late kldload is refused as OES
 * refuses it.  A failed registration leaves the device without observation
 * rather than without existence, and says so.
 */
static void
dq_observe_sysinit(void *arg __unused)
{
	int error;

	if (!dq_active)
		return;
	error = dq_observe_init();
	if (error != 0)
		printf("dq: dq.observe service not registered: %d\n", error);
}
SYSINIT(dq_observe, SI_SUB_PSEUDO, SI_ORDER_ANY, dq_observe_sysinit, NULL);

static int
dq_modevent(module_t mod __unused, int type, void *data __unused)
{

	switch (type) {
	case MOD_LOAD:
		if (!cold) {
			printf("dq: cannot be loaded after boot\n");
			return (EBUSY);
		}
		return (dq_init());
	case MOD_UNLOAD:
		/* Queues hold objects and observers; none may be orphaned. */
		return (EBUSY);
	default:
		return (EOPNOTSUPP);
	}
}

static moduledata_t dq_mod = {
	"dq",
	dq_modevent,
	NULL
};

DECLARE_MODULE(dq, dq_mod, SI_SUB_DRIVERS, SI_ORDER_MIDDLE);
MODULE_VERSION(dq, 1);
MODULE_DEPEND(dq, mac_capability, 1, 1, 1);
MODULE_DEPEND(dq, kernel_mac_support, MAC_VERSION, MAC_VERSION, MAC_VERSION);
