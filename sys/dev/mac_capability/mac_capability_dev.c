/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * mac_capability — message-passing capability framework.
 * Instance file descriptor operations.
 *
 * ioctl(MAC_CAPABILITY_SENDMSG)  enqueue on RX, EAGAIN if full
 * ioctl(MAC_CAPABILITY_RECVMSG)  dequeue from TX (blocks if empty)
 * ioctl(MAC_CAPABILITY_GETINFO)  query service name, badge, limits
 *
 * read()/write() are disabled.  All messaging goes through the
 * structured ioctl API, which carries fds, reply tokens, and
 * credential metadata.  Capsicum cap_ioctls_limit() restricts
 * which operations a given fd can perform.
 */

#include "opt_capsicum.h"

#include <sys/param.h>
#include <sys/cap_process.h>
#include <sys/systm.h>
#include <sys/sdt.h>
#include <sys/capsicum.h>
#include <sys/channelvar.h>
#include <sys/event.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/filio.h>
#include <sys/jail.h>
#include <sys/kernel.h>
#include <sys/limits.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/poll.h>
#include <sys/proc.h>
#include <sys/stat.h>
#include <sys/syscallsubr.h>
#include <sys/sysctl.h>
#include <sys/sysent.h>
#include <sys/taskqueue.h>
#include <sys/ucred.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <vm/uma.h>

#include <security/mac/mac_framework.h>

#include "mac_capability_internal.h"
#include "mac_capability_label.h"

SDT_PROVIDER_DECLARE(mac_capability);
SDT_PROBE_DEFINE4(mac_capability, , , direct__accept, "void *", "uint64_t",
    "int", "uint64_t");
SDT_PROBE_DEFINE3(mac_capability, , , direct__fallback, "void *", "uint64_t",
    "int");
SDT_PROBE_DEFINE2(mac_capability, , , message__receive, "void *", "uint64_t");
SDT_PROBE_DEFINE4(mac_capability, , , channel__call, "const char *",
    "uint64_t", "uint64_t", "uint32_t");
SDT_PROBE_DEFINE6(mac_capability, , , channel__call__done, "const char *",
    "uint64_t", "uint64_t", "uint32_t", "int", "sbintime_t");
/* A native channel(4) end or listener offered to the device (channel 5.8b). */
SDT_PROBE_DEFINE2(mac_capability, , , native__refuse, "struct file *",
    "int");

MALLOC_DECLARE(M_MAC_CAPABILITY);

SDT_PROVIDER_DECLARE(mac_capability);
SDT_PROBE_DECLARE(mac_capability, , , send);
SDT_PROBE_DECLARE(mac_capability, , , send__done);
SDT_PROBE_DECLARE(mac_capability, , , recv);
SDT_PROBE_DECLARE(mac_capability, , , recv__done);
SDT_PROBE_DECLARE(mac_capability, , , call);
SDT_PROBE_DECLARE(mac_capability, , , call__done);
SDT_PROBE_DECLARE(mac_capability, , , close);
SDT_PROBE_DECLARE(mac_capability, , , fd__close);
SDT_PROBE_DECLARE(mac_capability, , , fd__receive);
SDT_PROBE_DECLARE(mac_capability, , , control);
SDT_PROBE_DECLARE(mac_capability, , , error);
SDT_PROBE_DECLARE(mac_capability, , , instance__finalize);
SDT_PROBE_DECLARE(mac_capability, , , instance__lastclose);
SDT_PROBE_DECLARE(mac_capability, , , rights__change);
SDT_PROBE_DECLARE(mac_capability, , , state);
SDT_PROBE_DECLARE(mac_capability, , , queue__pressure);

static fo_ioctl_t	mac_capability_instance_ioctl;
static fo_poll_t	mac_capability_instance_poll;
static fo_kqfilter_t	mac_capability_instance_kqfilter;
static fo_stat_t	mac_capability_instance_stat;
static fo_close_t	mac_capability_instance_close;
static fo_fdclose_t	mac_capability_instance_fdclose;
static fo_fill_kinfo_t	mac_capability_instance_fill_kinfo;
static fo_cmp_t		mac_capability_instance_cmp;

const struct fileops mac_capability_instance_ops = {
	.fo_read = invfo_rdwr,
	.fo_write = invfo_rdwr,
	.fo_truncate = invfo_truncate,
	.fo_ioctl = mac_capability_instance_ioctl,
	.fo_poll = mac_capability_instance_poll,
	.fo_kqfilter = mac_capability_instance_kqfilter,
	.fo_stat = mac_capability_instance_stat,
	.fo_close = mac_capability_instance_close,
	.fo_fdclose = mac_capability_instance_fdclose,
	.fo_chmod = invfo_chmod,
	.fo_chown = invfo_chown,
	.fo_sendfile = invfo_sendfile,
	.fo_fill_kinfo = mac_capability_instance_fill_kinfo,
	.fo_cmp = mac_capability_instance_cmp,
	.fo_flags = DFLAG_PASSABLE,
};

#ifdef MAC
/*
 * The receiver's policy admits one descriptor arriving over a held
 * capability channel: a message attachment or a CALL reply (I6).  The thread
 * is marked for the duration of the check so that a policy can tell this
 * receipt from ambient SCM_RIGHTS receipt; capprotect's CP_SF_NOFDRECV
 * removes only the latter (mac_capability_capprotect(4)).  Nothing may wait
 * for a supervisor, substitute a descriptor or receive another one while
 * the flag is set: whatever ran here would inherit the exemption.
 * fdswap_receive() and syscall return assert that it never leaks.
 */
static int
mac_capability_check_receive(struct thread *td, struct file *fp)
{
	int error;

	MPASS(td == curthread);
	MPASS((td->td_pflags2 & TDP2_CAPCHAN_RECV) == 0);
	td->td_pflags2 |= TDP2_CAPCHAN_RECV;
	error = mac_file_check_receive(td->td_ucred, fp);
	td->td_pflags2 &= ~TDP2_CAPCHAN_RECV;
	return (error);
}
#endif

static void
mac_capability_probe_fd_receive(struct file *fp, int fd, struct thread *td)
{
	struct mac_capability_instance *rs;
	struct mac_capability_service *rsvc;

	if (fp->f_type != DTYPE_MAC_CAPABILITY || fp->f_data == NULL)
		return;

	rs = fp->f_data;
	rsvc = rs->ci_service;
	if (rsvc == NULL)
		return;

	SDT_PROBE6(mac_capability, , , fd__receive, rsvc->csvc_name,
	    rs->ci_badge, fd, td->td_proc->p_pid, td->td_ucred,
	    mac_capability_proc_nonce(td->td_ucred));
}

static void
mac_capability_probe_control(struct mac_capability_instance *s, u_long cmd, struct thread *td)
{
	struct mac_capability_service *svc;

	svc = s->ci_service;
	if (svc == NULL)
		return;

	SDT_PROBE6(mac_capability, , , control, svc->csvc_name, s->ci_badge,
	    cmd, td->td_proc->p_pid, td->td_ucred,
	    mac_capability_proc_nonce(td->td_ucred));
}

static void
mac_capability_probe_error(struct mac_capability_instance *s, u_long op, int error,
    struct thread *td)
{
	struct mac_capability_service *svc;
	const char *svc_name __sdt_used;

	if (error == 0)
		return;
	svc = s->ci_service;
	svc_name = svc != NULL ? svc->csvc_name : "<none>";
	SDT_PROBE6(mac_capability, , , error, svc_name, s->ci_badge, op,
	    td->td_proc->p_pid, mac_capability_proc_nonce(td->td_ucred), error);
}

static void
mac_capability_probe_rights_change(struct mac_capability_instance *s, u_long cmd,
    struct thread *td)
{
	struct mac_capability_service *svc;
	int flags __sdt_used, restricted __sdt_used;

	svc = s->ci_service;
	if (svc == NULL)
		return;
	mtx_lock(&s->ci_mtx);
	flags = s->ci_flags;
	restricted = s->ci_restricted;
	mtx_unlock(&s->ci_mtx);
	SDT_PROBE6(mac_capability, , , rights__change, svc->csvc_name,
	    s->ci_badge, cmd, td->td_proc->p_pid, td->td_ucred,
	    mac_capability_proc_nonce(td->td_ucred));
	SDT_PROBE6(mac_capability, , , state, svc->csvc_name, s->ci_badge,
	    flags, restricted, td->td_proc->p_pid,
	    mac_capability_proc_nonce(td->td_ucred));
}

/*
 * An absolute CLOCK_MONOTONIC deadline in nanoseconds (RECV_F_DEADLINE,
 * SEND_F_DEADLINE) as an sbinuptime() deadline: both count from boot.  Zero
 * (or a time already past) still makes a sleep end at once.  A time beyond
 * what sbintime_t can hold is the latest one it can (tstosbt() would wrap,
 * from 2^31 s on, to a deadline in the past).
 */
static sbintime_t
mac_capability_abs_deadline(uint32_t low, uint32_t high)
{
	uint64_t ns;
	struct timespec ts;

	ns = (uint64_t)high << 32 | low;
	ts.tv_sec = (time_t)(ns / 1000000000);
	ts.tv_nsec = (long)(ns % 1000000000);
	/* An absolute deadline of 0 would mean "none" to msleep_sbt(). */
	return (ns == 0 ? 1 : tstosbt_sat(ts));
}

static int
mac_capability_instance_rx_ready(struct mac_capability_instance *s)
{
	struct mac_capability_service *svc;

	mtx_assert(&s->ci_mtx, MA_OWNED);
	if (s->ci_flags & MAC_CAPABILITY_SF_DEAD) {
		return (ECONNRESET);
	}
	if (s->ci_rxqlen + s->ci_rxheld >= s->ci_rxqlimit) {
		svc = s->ci_service;
		if (svc != NULL) {
			SDT_PROBE5(mac_capability, , , queue__pressure,
			    svc->csvc_name, s->ci_badge, "rx",
			    s->ci_rxqlen, s->ci_rxqlimit);
		}
		return (EAGAIN);
	}
	return (0);
}

static void
mac_capability_instance_enqueue_rx_committed(
    struct mac_capability_instance *s, struct mac_capability_msg *msg)
{
	struct mac_capability_service *svc;

	mtx_assert(&s->ci_mtx, MA_OWNED);
	KASSERT(mac_capability_instance_rx_ready(s) == 0,
	    ("%s: RX queue no longer has room", __func__));
	STAILQ_INSERT_TAIL(&s->ci_rxq, msg, cm_link);
	s->ci_rxqlen++;

	svc = s->ci_service;
	/*
	 * A multi-threaded taskqueue may run the same struct task concurrently
	 * when it is enqueued again after a worker has cleared ta_pending but
	 * before that worker returns.  Keep one task responsible for draining an
	 * instance so request and reply ordering stays FIFO.  Other instances
	 * still use the service's remaining taskqueue threads in parallel.
	 */
	if (svc != NULL && svc->csvc_taskq != NULL && !s->ci_dispatching) {
		s->ci_dispatching = true;
		taskqueue_enqueue(svc->csvc_taskq, &s->ci_task);
	}
}

static int
mac_capability_instance_enqueue_rx(struct mac_capability_instance *s,
    struct mac_capability_msg *msg)
{
	int error;

	mtx_assert(&s->ci_mtx, MA_OWNED);
	error = mac_capability_instance_rx_ready(s);
	if (error != 0) {
		/* Freed under ci_mtx: it must not carry descriptors. */
		KASSERT(msg->cm_nfds == 0,
		    ("%s: refused message carries %d descriptors", __func__,
		    msg->cm_nfds));
		mac_capability_msg_free(msg);
		return (error);
	}
	mac_capability_instance_enqueue_rx_committed(s, msg);
	return (0);
}

/*
 * Whether fds[n] already appears earlier in fds[].  A CAP_XFER_ONCE
 * descriptor named twice in one message would pass validation for each copy
 * and be transferred twice, so the transfer paths refuse it.
 */
static bool
mac_capability_fd_repeated(const int *fds, int n)
{
	int i;

	for (i = 0; i < n; i++) {
		if (fds[i] == fds[n])
			return (true);
	}
	return (false);
}

/*
 * Direct delivery.  A service such as the channel bearer, whose handler only
 * forwards each message unchanged to a peer, may name that peer so a send
 * lands on the peer's TX queue in the sender's context: no taskqueue wakeup,
 * no second message, payload copy or descriptor re-hold.  Anything unusual
 * (earlier messages queued or in flight, peer dead or at its TX limit) uses
 * the normal RX path, which keeps its ordering, retry and revoke semantics.
 * Only one instance mutex is held at a time.
 */
SYSCTL_DECL(_kern_mac_capability);
static int mac_capability_direct_delivery = 1;
SYSCTL_INT(_kern_mac_capability, OID_AUTO, direct_delivery, CTLFLAG_RWTUN,
    &mac_capability_direct_delivery, 0,
    "Deliver forwarding-service messages directly to the peer queue");

/*
 * Bracket a service op called from a user thread.  co_revoke may free the
 * op's private state, and revocation waits for in-flight work before firing
 * it, so an op that runs only while counted in flight, and only before any
 * revocation began, never sees freed state.
 */
static void
mac_capability_op_exit(struct mac_capability_instance *s)
{

	mtx_lock(&s->ci_mtx);
	if (--s->ci_inflight == 0)
		wakeup(&s->ci_inflight);
	mtx_unlock(&s->ci_mtx);
}

static bool
mac_capability_op_enter_locked(struct mac_capability_instance *s)
{

	mtx_assert(&s->ci_mtx, MA_OWNED);
	if (s->ci_flags & (MAC_CAPABILITY_SF_DEAD | MAC_CAPABILITY_SF_FINALIZED))
		return (false);
	s->ci_inflight++;
	return (true);
}

static struct mac_capability_instance *
mac_capability_direct_peer(struct mac_capability_instance *s)
{
	struct mac_capability_instance *peer;
	struct mac_capability_service *svc;
	bool idle;

	svc = s->ci_service;
	if (svc == NULL || !svc->csvc_has_direct_peer ||
	    atomic_load_int(&mac_capability_direct_delivery) == 0)
		return (NULL);
	mtx_lock(&s->ci_mtx);
	idle = STAILQ_EMPTY(&s->ci_rxq) && !s->ci_dispatching &&
	    s->ci_inflight == 0 && mac_capability_op_enter_locked(s);
	mtx_unlock(&s->ci_mtx);
	if (!idle)
		return (NULL);
	peer = svc->csvc_ops->co_direct_peer(s, svc->csvc_arg);
	mac_capability_op_exit(s);
	return (peer);
}

/* The same acceptance test mac_capability_forward() applies (soft limit). */
static bool
mac_capability_direct_room(struct mac_capability_instance *peer)
{

	mtx_assert(&peer->ci_mtx, MA_OWNED);
	return ((peer->ci_flags & MAC_CAPABILITY_SF_DEAD) == 0 &&
	    peer->ci_service != NULL &&
	    peer->ci_txqlen < (int)peer->ci_service->csvc_tx_limit);
}

static void
mac_capability_direct_insert(struct mac_capability_instance *peer,
    struct mac_capability_msg *msg)
{

	mtx_assert(&peer->ci_mtx, MA_OWNED);
	STAILQ_INSERT_TAIL(&peer->ci_txq, msg, cm_link);
	peer->ci_txqlen++;
	SDT_PROBE4(mac_capability, , , direct__accept, msg, peer->ci_badge,
	    peer->ci_txqlen, msg->cm_reply_token);
	KNOTE_LOCKED(&peer->ci_rknotes, 0);
	wakeup(&peer->ci_txq);
}

/*
 * A directly delivered message may be the reply a CHANNEL_CALL caller on the
 * peer sleeps for, or the late reply to one that timed out; either is
 * accepted without touching the peer's queue (see
 * mac_capability_call_intercept_locked()).  A dead peer takes the normal
 * path, whose revoke semantics apply.
 */
static int
mac_capability_direct_intercept(struct mac_capability_instance *peer,
    struct mac_capability_msg *msg)
{

	mtx_assert(&peer->ci_mtx, MA_OWNED);
	if ((peer->ci_flags & MAC_CAPABILITY_SF_DEAD) != 0 ||
	    peer->ci_service == NULL)
		return (MAC_CAPABILITY_TX_QUEUE);
	return (mac_capability_call_intercept_locked(peer, msg));
}

/*
 * Record per-descriptor transfer state and consume one-hop transfer
 * authority.  Caller holds FILEDESC_XLOCK and the lock of the queue that is
 * accepting the message, so authority is consumed only on acceptance.
 */
/* Classify a descriptor for SENDMSG_V2 expectations and RECVMSG_V4 info. */
static uint32_t
mac_capability_fd_type(struct file *fp)
{
	struct mac_capability_instance *other;

	/* A channel(4) end is a channel too (S2). */
	if (chan_file_end(fp) != NULL)
		return (MAC_CAPABILITY_FD_TYPE_CHANNEL);
	if (fp->f_type == DTYPE_SOCKET)
		return (MAC_CAPABILITY_FD_TYPE_SOCKET);
	if (fp->f_type == DTYPE_MAC_CAPABILITY &&
	    fp->f_ops == &mac_capability_instance_ops &&
	    (other = fp->f_data) != NULL && other->ci_service != NULL &&
	    strcmp(other->ci_service->csvc_name, "channel") == 0)
		return (MAC_CAPABILITY_FD_TYPE_CHANNEL);
	return (MAC_CAPABILITY_FD_TYPE_OTHER);
}

/*
 * Check one descriptor against its expectation and narrow the copy that
 * will be delivered (never the sender's descriptor), with the same effect
 * on ioctl and fcntl limits as cap_rights_limit(2).  The rights mapping
 * matches libfidl: READ and WRITE, plus FSTAT for sockets.
 */
static int
mac_capability_fd_expect(struct file *fp, struct filecaps *fc,
    const struct mac_capability_fd_spec *spec)
{
	cap_rights_t needed;

	if (spec->type > MAC_CAPABILITY_FD_TYPE_CHANNEL ||
	    (spec->rights & ~(MAC_CAPABILITY_FD_RIGHT_READ |
	    MAC_CAPABILITY_FD_RIGHT_WRITE)) != 0 ||
	    (spec->flags & ~MAC_CAPABILITY_FD_SPEC_LOCK_INHERIT) != 0 ||
	    spec->_reserved != 0 ||
	    (spec->type == MAC_CAPABILITY_FD_TYPE_CHANNEL && spec->rights != 0))
		return (EOPNOTSUPP);
	if (spec->type != MAC_CAPABILITY_FD_TYPE_ANY &&
	    mac_capability_fd_type(fp) != spec->type)
		return (EFTYPE);
	if (spec->rights == 0)
		return (0);
	cap_rights_init(&needed);
	if (spec->type == MAC_CAPABILITY_FD_TYPE_SOCKET)
		cap_rights_set(&needed, CAP_FSTAT);
	if (spec->rights & MAC_CAPABILITY_FD_RIGHT_READ)
		cap_rights_set(&needed, CAP_READ);
	if (spec->rights & MAC_CAPABILITY_FD_RIGHT_WRITE)
		cap_rights_set(&needed, CAP_WRITE);
	if (!cap_rights_contains(&fc->fc_rights, &needed))
		return (ENOTCAPABLE);
	/*
	 * needed never includes CAP_IOCTL or CAP_FCNTL, so, as for
	 * cap_rights_limit(2), the ioctl list and fcntl mask are dropped.
	 */
	filecaps_free(fc);
	fc->fc_rights = needed;
	return (0);
}

/* Type and rights of a descriptor about to be delivered (RECVMSG_V4). */
static void
mac_capability_fd_describe(struct file *fp, const struct filecaps *fc,
    struct mac_capability_fd_info *info)
{
	cap_rights_t reported;

	info->type = mac_capability_fd_type(fp);
	if (fc->fc_rights.cr_rights[0] == 0 && fc->fc_rights.cr_rights[1] == 0) {
		info->rights = MAC_CAPABILITY_FD_RIGHT_READ |
		    MAC_CAPABILITY_FD_RIGHT_WRITE |
		    MAC_CAPABILITY_FD_RIGHT_FSTAT | MAC_CAPABILITY_FD_RIGHTS_ALL;
		return;
	}
	info->rights = 0;
	cap_rights_init(&reported);
	if (cap_rights_is_set(&fc->fc_rights, CAP_READ)) {
		info->rights |= MAC_CAPABILITY_FD_RIGHT_READ;
		cap_rights_set(&reported, CAP_READ);
	}
	if (cap_rights_is_set(&fc->fc_rights, CAP_WRITE)) {
		info->rights |= MAC_CAPABILITY_FD_RIGHT_WRITE;
		cap_rights_set(&reported, CAP_WRITE);
	}
	if (cap_rights_is_set(&fc->fc_rights, CAP_FSTAT)) {
		info->rights |= MAC_CAPABILITY_FD_RIGHT_FSTAT;
		cap_rights_set(&reported, CAP_FSTAT);
	}
	if (cap_rights_contains(&reported, &fc->fc_rights))
		info->rights |= MAC_CAPABILITY_FD_RIGHTS_EXACT;
}

static void
mac_capability_commit_fds(struct filedesc *fdesc, const int *fdbuf, int nfds,
    struct mac_capability_service *svc, struct mac_capability_msg *msg,
    uint32_t send_flags, const struct mac_capability_fd_spec *specs)
{
	struct filedescent *fde;
	int i;

	for (i = 0; i < nfds; i++) {
		fde = &fdesc->fd_ofiles[fdbuf[i]];
		if (fde->fde_xfer_state == CAP_XFER_ONCE &&
		    (svc->csvc_svc_flags & MAC_CAPABILITY_SVC_REFATTACH) == 0) {
			fde->fde_xfer_state = CAP_XFER_NONE;
			msg->cm_fdset->xfer_state[i] = CAP_XFER_NONE;
		} else {
			msg->cm_fdset->xfer_state[i] = fde->fde_xfer_state;
		}
		if ((send_flags & MAC_CAPABILITY_SEND_F_LOCK_INHERIT) ||
		    (specs != NULL &&
		    (specs[i].flags & MAC_CAPABILITY_FD_SPEC_LOCK_INHERIT))) {
			msg->cm_fdset->cloexec_state[i] = CAP_CLOEXEC_LOCKED;
			msg->cm_fdset->clofork_state[i] = CAP_CLOFORK_LOCKED;
		} else {
			msg->cm_fdset->cloexec_state[i] = fde->fde_cloexec_state;
			msg->cm_fdset->clofork_state[i] = fde->fde_clofork_state;
		}
		msg->cm_fdset->fde_flags[i] = fde->fde_flags &
		    (UF_MMAP_CAPMODE | UF_LOOKUP_CAPMODE);
	}
}

static int
mac_capability_instance_do_sendmsg(struct mac_capability_instance *s,
    struct mac_capability_sendmsg_args *args, struct thread *td,
    const struct mac_capability_fd_spec *uspecs, uint32_t send_flags)
{
	struct mac_capability_fd_spec specs[MAC_CAPABILITY_MAX_FDS];
	struct file *moved[MAC_CAPABILITY_MAX_FDS];
	struct mac_capability_service *svc;
	struct mac_capability_instance *peer;
	struct mac_capability_msg *msg;
	sbintime_t start __unused;
	const char *svc_name __unused;
	int fdbuf[MAC_CAPABILITY_MAX_FDS];
	int error, how, i;

	start = getsbinuptime();
	svc_name = "<none>";
	if (args->flags != 0 || (args->_reserved[0] | args->_reserved[1] |
	    args->_reserved[2] | args->_reserved[3]) != 0) {
		error = EINVAL;
		goto out;
	}

	/* A dead instance's service may be gone: look at nothing of it. */
	if (atomic_load_acq_int(&s->ci_flags) & MAC_CAPABILITY_SF_DEAD) {
		error = EPIPE;
		goto out;
	}

	svc = s->ci_service;
	if (svc != NULL)
		svc_name = svc->csvc_name;
	if (svc == NULL || !svc->csvc_has_handler) {
		error = EOPNOTSUPP;
		goto out;
	}

	if (args->payload_len > MAC_CAPABILITY_MSG_PAYLOAD_SIZE) {
		error = EMSGSIZE;
		goto out;
	}
	if (args->nfds > MAC_CAPABILITY_MAX_FDS) {
		error = EINVAL;
		goto out;
	}

	msg = mac_capability_msg_get(args->payload_len, (int)args->nfds);
	/* Snapshot before taking fd-table or channel locks. */
	{
		struct mac_cap_process_info info;
		struct cap_authority_binding bound;

		mtx_lock(&s->ci_mtx);
		bound = s->ci_binding;
		mtx_unlock(&s->ci_mtx);
		PROC_LOCK(td->td_proc);
		error = cap_authority_binding_check_locked(td->td_proc, &bound);
		if (error == 0) {
			mac_capability_process_info(td->td_proc, &info);
			cap_authority_stamp_locked(td->td_proc, &msg->cm_auth_stamp);
			msg->cm_authority = cap_authority_hold_locked(td->td_proc);
		}
		PROC_UNLOCK(td->td_proc);
		if (error != 0) {
			mac_capability_msg_free(msg);
			goto out;
		}
		msg->cm_process.identity = info.identity;
		msg->cm_process.responsible_identity = info.responsible_identity;
		msg->cm_process.pid = info.pid;
		msg->cm_process.responsible_pid = info.responsible_pid;
	}

	/* Copyin payload directly into inline buffer. */
	if (args->payload_len > 0) {
		error = copyin(args->payload, msg->cm_data,
		    args->payload_len);
		if (error != 0) {
			mac_capability_msg_free(msg);
			goto out;
		}
	}
	msg->cm_datalen = args->payload_len;

	if (args->nfds > 0) {
		error = copyin(args->fds, fdbuf, args->nfds * sizeof(int));
		if (error == 0 && uspecs != NULL)
			error = copyin(uspecs, specs,
			    args->nfds * sizeof(specs[0]));
		if (error != 0) {
			mac_capability_msg_free(msg);
			goto out;
		}
		for (i = 0; i < (int)args->nfds; i++) {
			error = fget_cap(td, fdbuf[i], &cap_no_rights,
			    NULL, &msg->cm_fdset->fds[i], &msg->cm_fdset->fcaps[i]);
			if (error != 0)
				goto sendmsg_fd_err;
			msg->cm_nfds++;
			if (!(msg->cm_fdset->fds[i]->f_ops->fo_flags &
			    DFLAG_PASSABLE)) {
				error = EINVAL;
				goto sendmsg_fd_err;
			}
			/*
			 * Native channel ends and listeners never enter a
			 * device queue: no collector counts these (channel
			 * 5.8b step 9).
			 */
			if (msg->cm_fdset->fds[i]->f_type == DTYPE_CHANNEL) {
				SDT_PROBE2(mac_capability, , , native__refuse,
				    msg->cm_fdset->fds[i], fdbuf[i]);
				error = EOPNOTSUPP;
				goto sendmsg_fd_err;
			}
		}

		/*
		 * Validate transfer state and reserve RX capacity under one
		 * critical section.  Transfer authority is consumed only after
		 * the message is known to be accepted, so EAGAIN is retryable.
		 */
		{
			struct filedesc *fdesc = td->td_proc->p_fd;
			struct filedescent *fde;

			FILEDESC_XLOCK(fdesc);
			for (i = 0; i < (int)args->nfds; i++) {
				fde = &fdesc->fd_ofiles[fdbuf[i]];
				if (fde->fde_file != msg->cm_fdset->fds[i]) {
					FILEDESC_XUNLOCK(fdesc);
					error = EBADF;
					goto sendmsg_fd_err;
				}
				/* A pinned file goes to no service at all. */
				if ((fde->fde_file->f_flag & FPINNED) != 0) {
					FILEDESC_XUNLOCK(fdesc);
					error = ENOTCAPABLE;
					goto sendmsg_fd_err;
				}
				if (fde->fde_xfer_state == CAP_XFER_NONE &&
				    (svc->csvc_svc_flags &
				    MAC_CAPABILITY_SVC_REFATTACH) == 0) {
					FILEDESC_XUNLOCK(fdesc);
					error = ENOTCAPABLE;
					goto sendmsg_fd_err;
				}
				if (fde->fde_xfer_state == CAP_XFER_ONCE &&
				    (svc->csvc_svc_flags &
				    MAC_CAPABILITY_SVC_REFATTACH) == 0 &&
				    mac_capability_fd_repeated(fdbuf, i)) {
					/* A one-shot fd can be sent once. */
					FILEDESC_XUNLOCK(fdesc);
					error = ENOTCAPABLE;
					goto sendmsg_fd_err;
				}
			}

			/*
			 * Populate the per-fd rights into the (not yet
			 * enqueued) message while holding only FILEDESC_XLOCK.
			 * filecaps_copy() may malloc(M_WAITOK) when an fd
			 * carries an ioctl allowlist; doing it here keeps that
			 * sleepable allocation out from under the non-sleepable
			 * ci_mtx.  fde stays stable because FILEDESC_XLOCK is
			 * held continuously through the reservation below, and
			 * on failure the message (with these caps) is freed
			 * without any transfer authority having been consumed.
			 */
			for (i = 0; i < (int)args->nfds; i++) {
				fde = &fdesc->fd_ofiles[fdbuf[i]];
				filecaps_free(&msg->cm_fdset->fcaps[i]);
				filecaps_copy(&fde->fde_caps,
				    &msg->cm_fdset->fcaps[i], true);
				filecaps_restrict(&msg->cm_fdset->fcaps[i],
				    &fde->fde_xfer_caps);
			}
			/* Expectations are checked before anything commits. */
			for (i = 0; uspecs != NULL && i < (int)args->nfds; i++) {
				error = mac_capability_fd_expect(
				    msg->cm_fdset->fds[i],
				    &msg->cm_fdset->fcaps[i], &specs[i]);
				if (error != 0) {
					FILEDESC_XUNLOCK(fdesc);
					goto sendmsg_fd_err;
				}
			}
			for (i = 0; i < (int)args->nfds; i++)
				moved[i] = msg->cm_fdset->fds[i];

			msg->cm_badge = s->ci_badge;
			msg->cm_reply_token = args->reply_token;
			msg->cm_cred = crhold(td->td_ucred);
			msg->cm_abi = SV_PROC_ABI(td->td_proc);

			peer = mac_capability_direct_peer(s);
			if (peer != NULL) {
				mtx_lock(&peer->ci_mtx);
				how = mac_capability_direct_intercept(peer, msg);
				if (how != MAC_CAPABILITY_TX_QUEUE ||
				    mac_capability_direct_room(peer)) {
					mac_capability_commit_fds(fdesc, fdbuf,
					    (int)args->nfds, svc, msg, send_flags,
					    uspecs != NULL ? specs : NULL);
					if (how == MAC_CAPABILITY_TX_QUEUE)
						mac_capability_direct_insert(peer,
						    msg);
					mtx_unlock(&peer->ci_mtx);
					FILEDESC_XUNLOCK(fdesc);
					mac_capability_instance_rele(peer);
					if (how == MAC_CAPABILITY_TX_DISCARD)
						mac_capability_msg_free(msg);
					goto fd_sent;
				}
				SDT_PROBE3(mac_capability, , , direct__fallback,
				    msg, peer->ci_badge,
				    (peer->ci_flags & MAC_CAPABILITY_SF_DEAD) !=
					    0 ?
					1 :
					(peer->ci_service == NULL ? 2 : 3));
				mtx_unlock(&peer->ci_mtx);
				mac_capability_instance_rele(peer);
			}

			mtx_lock(&s->ci_mtx);
			error = mac_capability_instance_rx_ready(s);
			if (error != 0) {
				mtx_unlock(&s->ci_mtx);
				FILEDESC_XUNLOCK(fdesc);
				goto sendmsg_fd_err;
			}
			mac_capability_commit_fds(fdesc, fdbuf, (int)args->nfds,
			    svc, msg, send_flags, uspecs != NULL ? specs : NULL);
			mac_capability_instance_enqueue_rx_committed(s, msg);
			mtx_unlock(&s->ci_mtx);
			FILEDESC_XUNLOCK(fdesc);
fd_sent:
			/*
			 * Accepted.  With SEND_F_MOVE, close the sender's
			 * descriptors (only if each index still names the file
			 * that was sent); the message holds its own references.
			 */
			if (send_flags & MAC_CAPABILITY_SEND_F_MOVE)
				for (i = 0; i < (int)args->nfds; i++)
					fdclose(td, moved[i], fdbuf[i]);
			SDT_PROBE3(mac_capability, , , send,
			    svc->csvc_name, s->ci_badge, args->payload_len);
			error = 0;
			goto out;
		}

sendmsg_fd_err:
		mac_capability_msg_free(msg);
		goto out;
	}

	/* No fds — build and enqueue directly. */
	msg->cm_badge = s->ci_badge;
	msg->cm_reply_token = args->reply_token;
	msg->cm_cred = crhold(td->td_ucred);
	msg->cm_abi = SV_PROC_ABI(td->td_proc);

	peer = mac_capability_direct_peer(s);
	if (peer != NULL) {
		mtx_lock(&peer->ci_mtx);
		how = mac_capability_direct_intercept(peer, msg);
		if (how != MAC_CAPABILITY_TX_QUEUE ||
		    mac_capability_direct_room(peer)) {
			if (how == MAC_CAPABILITY_TX_QUEUE)
				mac_capability_direct_insert(peer, msg);
			mtx_unlock(&peer->ci_mtx);
			mac_capability_instance_rele(peer);
			if (how == MAC_CAPABILITY_TX_DISCARD)
				mac_capability_msg_free(msg);
			SDT_PROBE3(mac_capability, , , send,
			    svc->csvc_name, s->ci_badge, args->payload_len);
			error = 0;
			goto out;
		}
		SDT_PROBE3(mac_capability, , , direct__fallback, msg,
		    peer->ci_badge,
		    (peer->ci_flags & MAC_CAPABILITY_SF_DEAD) != 0 ?
			1 :
			(peer->ci_service == NULL ? 2 : 3));
		mtx_unlock(&peer->ci_mtx);
		mac_capability_instance_rele(peer);
	}

	mtx_lock(&s->ci_mtx);
	error = mac_capability_instance_enqueue_rx(s, msg);
	mtx_unlock(&s->ci_mtx);

	if (error == 0)
		SDT_PROBE3(mac_capability, , , send,
		    svc->csvc_name, s->ci_badge, args->payload_len);

out:
	SDT_PROBE6(mac_capability, , , send__done, svc_name, s->ci_badge,
	    args->payload_len, args->nfds, error, getsbinuptime() - start);
	mac_capability_probe_error(s, MAC_CAPABILITY_SENDMSG, error, td);
	return (error);
}

/*
 * Whether a message fits the caller's receive buffers.  If not, the
 * required sizes are reported in args, as every receive path does, and the
 * message must stay (or go back) at the head of the queue for a retry.
 */
static bool
mac_capability_msg_fits(const struct mac_capability_msg *msg,
    struct mac_capability_recvmsg_args *args)
{

	if (msg->cm_datalen > args->payload_len) {
		args->payload_len = msg->cm_datalen;
		return (false);
	}
	if (msg->cm_nfds > 0 && (args->fds == NULL ||
	    msg->cm_nfds > (int)args->nfds)) {
		args->nfds = msg->cm_nfds;
		return (false);
	}
	return (true);
}

/*
 * Deliver a dequeued message to the caller: payload, metadata and installed
 * descriptors.  Consumes msg.  Shared by the receive and channel-call paths;
 * the caller fills args->flags.
 */
static int
mac_capability_msg_deliver(struct mac_capability_instance *s,
    struct mac_capability_msg *msg, struct mac_capability_recvmsg_args *args,
    struct thread *td, struct mac_capability_process_stamp *process,
    struct cap_authority_stamp *authority,
    struct mac_capability_fd_info *uinfo)
{
	struct mac_capability_fd_info info[MAC_CAPABILITY_MAX_FDS];
	int fdbuf[MAC_CAPABILITY_MAX_FDS];
	int error, i, nfds_out;

	error = 0;
	nfds_out = msg->cm_nfds;
	/* Copyout payload. */
	if (msg->cm_datalen > 0)
		error = copyout(msg->cm_data, args->payload, msg->cm_datalen);
	if (error != 0) {
		mac_capability_msg_free(msg);
		return (error);
	}
	args->payload_len = msg->cm_datalen;

	/* Fill metadata. */
	if (process != NULL)
		*process = msg->cm_process;
	if (authority != NULL)
		*authority = msg->cm_auth_stamp;
	args->badge = msg->cm_badge;
	args->reply_token = msg->cm_reply_token;
	if (msg->cm_cred != NULL) {
		args->trailer.uid = msg->cm_cred->cr_uid;
		args->trailer.gid = msg->cm_cred->cr_gid;
		args->trailer.prison_id =
		    msg->cm_cred->cr_prison->pr_id;
		args->trailer.nonce =
		    mac_capability_proc_nonce(msg->cm_cred);
		args->trailer.abi = msg->cm_abi;
	} else {
		memset(&args->trailer, 0, sizeof(args->trailer));
	}
	{
		struct filedesc *fdesc = td->td_proc->p_fd;
		int installed;

		for (i = 0; i < nfds_out; i++) {
			if (!fhold(msg->cm_fdset->fds[i])) {
				/* Drop refs already taken. */
				while (--i >= 0)
					fdrop(msg->cm_fdset->fds[i], td);
				mac_capability_msg_free(msg);
				args->nfds = 0;
				return (EBADF);
			}
		}
#ifdef MAC
		/*
		 * The receiver's policy admits every descriptor before any
		 * is installed (I6); a refusal fails the receive, as a
		 * descriptor that could not be held does.
		 */
		for (i = 0; i < nfds_out; i++) {
			error = mac_capability_check_receive(td,
			    msg->cm_fdset->fds[i]);
			if (error != 0) {
				for (i = 0; i < nfds_out; i++)
					fdrop(msg->cm_fdset->fds[i], td);
				mac_capability_msg_free(msg);
				args->nfds = 0;
				return (error);
			}
		}
#endif
		for (i = 0; uinfo != NULL && i < nfds_out; i++)
			mac_capability_fd_describe(msg->cm_fdset->fds[i],
			    &msg->cm_fdset->fcaps[i], &info[i]);
		FILEDESC_XLOCK(fdesc);
		for (installed = 0; installed < nfds_out; installed++) {
			struct filecaps *fc = &msg->cm_fdset->fcaps[installed];
			struct fdinstall_prop prop;

			error = fdalloc(td, 0, &fdbuf[installed]);
			if (error != 0)
				break;
			if (fc->fc_rights.cr_rights[0] == 0 &&
			    fc->fc_rights.cr_rights[1] == 0)
				fc = NULL;
			/*
			 * Publish the sender's transfer, exec/fork and
			 * capability-mode state with the file, so no
			 * lockless lookup sees the entry without them.
			 */
			prop.fip_xfer_state = msg->cm_fdset->xfer_state[installed];
			prop.fip_cloexec_state =
			    msg->cm_fdset->cloexec_state[installed];
			prop.fip_clofork_state =
			    msg->cm_fdset->clofork_state[installed];
			prop.fip_fde_flags = msg->cm_fdset->fde_flags[installed] &
			    (UF_MMAP_CAPMODE | UF_LOOKUP_CAPMODE);
			_finstall_prop(fdesc, msg->cm_fdset->fds[installed],
			    fdbuf[installed], 0, fc, &prop);
		}
		FILEDESC_XUNLOCK(fdesc);
		if (installed < nfds_out) {
			/* fdrop refs for fds not installed. */
			for (i = installed; i < nfds_out; i++)
				fdrop(msg->cm_fdset->fds[i], td);
			/* Close fds that were installed. */
			for (i = 0; i < installed; i++)
				kern_close(td, fdbuf[i]);
			mac_capability_msg_free(msg);
			args->nfds = 0;
			return (error);
		}
		for (i = 0; i < nfds_out; i++)
			mac_capability_probe_fd_receive(msg->cm_fdset->fds[i], fdbuf[i], td);
	}
	if (nfds_out > 0 && args->fds != NULL) {
		error = copyout(fdbuf, args->fds, nfds_out * sizeof(int));
		if (error == 0 && uinfo != NULL)
			error = copyout(info, uinfo, nfds_out * sizeof(info[0]));
		if (error != 0) {
			for (i = 0; i < nfds_out; i++)
				kern_close(td, fdbuf[i]);
			mac_capability_msg_free(msg);
			args->nfds = 0;
			return (error);
		}
	}
	args->nfds = nfds_out;

	if (s->ci_service != NULL)
		SDT_PROBE3(mac_capability, , , recv,
		    s->ci_service->csvc_name, s->ci_badge, args->payload_len);
	mac_capability_msg_free(msg);
	return (0);
}

static int
mac_capability_instance_do_recvmsg(struct mac_capability_instance *s, struct file *fp,
    struct mac_capability_recvmsg_args *args, struct thread *td,
    struct mac_capability_process_stamp *process,
    struct cap_authority_stamp *authority,
    struct mac_capability_fd_info *uinfo)
{
	struct mac_capability_msg *msg;
	sbintime_t start __unused, deadline;
	const char *svc_name __unused;
	bool absolute, drained, txdrain, wait;
	uint32_t wait_ms;
	int error;

	start = getsbinuptime();
	svc_name = (s->ci_service != NULL) ? s->ci_service->csvc_name : "<none>";
	error = 0;
	wait = (args->flags & MAC_CAPABILITY_RECV_F_WAIT) != 0;
	absolute = (args->flags & MAC_CAPABILITY_RECV_F_DEADLINE) != 0;
	wait_ms = args->_reserved[0];
	if ((args->flags & ~(MAC_CAPABILITY_RECV_F_WAIT |
	    MAC_CAPABILITY_RECV_F_DEADLINE)) != 0 || (absolute && !wait) ||
	    (!wait && wait_ms != 0) ||
	    ((absolute ? 0 : args->_reserved[1]) | args->_reserved[2] |
	    args->_reserved[3]) != 0) {
		error = EINVAL;
		goto out;
	}
	if (absolute) {
		/* One deadline that a restarted receive keeps. */
		deadline = mac_capability_abs_deadline(args->_reserved[0],
		    args->_reserved[1]);
	} else
		deadline = wait && wait_ms != 0 &&
		    wait_ms != MAC_CAPABILITY_RECV_WAIT_FOREVER ?
		    sbinuptime() + (sbintime_t)wait_ms * SBT_1MS : 0;

	mtx_lock(&s->ci_mtx);
	for (;;) {
		if (!STAILQ_EMPTY(&s->ci_txq))
			break;
		if (s->ci_flags & MAC_CAPABILITY_SF_REVOKED) {
			mtx_unlock(&s->ci_mtx);
			error = ECONNRESET;
			goto out;
		}
		if (s->ci_flags & MAC_CAPABILITY_SF_CLOSED) {
			mtx_unlock(&s->ci_mtx);
			args->payload_len = 0;
			args->nfds = 0;
			args->badge = 0;
			args->reply_token = 0;
			memset(&args->trailer, 0, sizeof(args->trailer));
			error = 0;
			goto out;
		}
		if (((fp->f_flag & FNONBLOCK) && !wait) ||
		    (wait && !absolute && wait_ms == 0)) {
			mtx_unlock(&s->ci_mtx);
			error = EAGAIN;
			goto out;
		}
		/* Repeated wakeups cannot restart a finite receive budget. */
		error = msleep_sbt(&s->ci_txq, &s->ci_mtx, PCATCH,
		    "mac_capabilityrv", deadline, 0, C_ABSOLUTE);
		if (error != 0) {
			mtx_unlock(&s->ci_mtx);
			if (error == EWOULDBLOCK)
				error = ETIMEDOUT;
			goto out;
		}
	}

	/*
	 * Peek at the head message and verify that the caller's
	 * buffers are large enough BEFORE dequeuing.  If either
	 * payload or fd buffer is too small, return EMSGSIZE and
	 * leave the message queued so the caller can retry with a
	 * larger buffer.
	 */
	msg = STAILQ_FIRST(&s->ci_txq);
	if (!mac_capability_msg_fits(msg, args)) {
		mtx_unlock(&s->ci_mtx);
		error = EMSGSIZE;
		goto out;
	}

	SDT_PROBE2(mac_capability, , , message__receive, msg, s->ci_badge);
	STAILQ_REMOVE_HEAD(&s->ci_txq, cm_link);
	s->ci_txqlen--;
	drained = STAILQ_EMPTY(&s->ci_txq);
	/*
	 * Notify a bearer after capacity is genuinely released.  The callback
	 * may schedule a peer whose accepted RX head is waiting to forward.
	 * A revoked instance may already have lost its bearer state.
	 */
	txdrain = s->ci_service != NULL &&
	    s->ci_service->csvc_has_txdrain &&
	    mac_capability_op_enter_locked(s);
	mtx_unlock(&s->ci_mtx);

	if (txdrain) {
		s->ci_service->csvc_ops->co_txdrain(s,
		    s->ci_service->csvc_arg);
		mac_capability_op_exit(s);
	}

	error = mac_capability_msg_deliver(s, msg, args, td, process,
	    authority, uinfo);
	if (error != 0)
		goto out;
	args->flags = MAC_CAPABILITY_RECV_F_STATUS |
	    (drained ? MAC_CAPABILITY_RECV_F_EMPTY : 0);
out:
	SDT_PROBE6(mac_capability, , , recv__done, svc_name, s->ci_badge,
	    args->payload_len, args->nfds, error, getsbinuptime() - start);
	mac_capability_probe_error(s, MAC_CAPABILITY_RECVMSG, error, td);
	return (error);
}

/*
 * MAC_CAPABILITY_CHANNEL_CALL: SENDMSG_V2 of the request, then sleep for the
 * message carrying its token and deliver it as RECVMSG_V4 would.  The waiter
 * is registered before the send so a reply that arrives in the sender's
 * context (direct delivery) cannot slip past it.  The request's acceptance
 * rules are exactly those of the send path, which is reused as is.
 */
static int
mac_capability_instance_do_channel_call(struct mac_capability_instance *s,
    struct mac_capability_channel_call_args *args, struct thread *td)
{
	struct mac_capability_call_waiter cw;
	struct mac_capability_sendmsg_args message;
	struct mac_capability_recvmsg_args *reply;
	struct mac_capability_msg *msg;
	sbintime_t start __unused, deadline;
	const char *svc_name __unused;
	uint32_t send_flags;
	int error;
	bool drained;

	start = getsbinuptime();
	svc_name = (s->ci_service != NULL) ? s->ci_service->csvc_name : "<none>";
	reply = &args->reply.v3.message;
	bzero(&args->reply.v3.process, sizeof(args->reply.v3.process));
	bzero(&args->reply.v3.authority, sizeof(args->reply.v3.authority));
	msg = NULL;
	if (s->ci_restricted & (MAC_CAPABILITY_RF_NO_SEND |
	    MAC_CAPABILITY_RF_NO_RECV)) {
		error = EACCES;
		goto out;
	}
	send_flags = args->request.message.flags;
	if (args->flags != 0 || (args->_reserved[0] | args->_reserved[1] |
	    args->_reserved[2] | args->_reserved[3]) != 0 ||
	    (send_flags & ~(MAC_CAPABILITY_SEND_F_MOVE |
	    MAC_CAPABILITY_SEND_F_LOCK_INHERIT)) != 0 ||
	    (args->request._reserved2[0] | args->request._reserved2[1]) != 0 ||
	    (args->reply._reserved2[0] | args->reply._reserved2[1]) != 0 ||
	    reply->flags != 0 || (reply->_reserved[0] | reply->_reserved[1] |
	    reply->_reserved[2] | reply->_reserved[3]) != 0 ||
	    args->request.message.reply_token == 0) {
		error = EINVAL;
		goto out;
	}
	if (s->ci_service == NULL || !s->ci_service->csvc_has_handler) {
		error = EOPNOTSUPP;
		goto out;
	}
	message = args->request.message;
	message.flags = 0;
	deadline = args->timeout_ms != MAC_CAPABILITY_RECV_WAIT_FOREVER ?
	    sbinuptime() + (sbintime_t)args->timeout_ms * SBT_1MS : 0;
	SDT_PROBE4(mac_capability, , , channel__call, svc_name, s->ci_badge,
	    message.reply_token, message.payload_len);

	cw.cw_token = message.reply_token;
	cw.cw_msg = NULL;
	mtx_lock(&s->ci_mtx);
	if (s->ci_flags & MAC_CAPABILITY_SF_DEAD) {
		mtx_unlock(&s->ci_mtx);
		error = EPIPE;
		goto out;
	}
	LIST_INSERT_HEAD(&s->ci_callers, &cw, cw_link);
	mtx_unlock(&s->ci_mtx);

	error = mac_capability_instance_do_sendmsg(s, &message, td,
	    args->request.fd_specs, send_flags);
	mtx_lock(&s->ci_mtx);
	if (error != 0) {
		/* Nothing was sent; a token collision with queued traffic
		 * cannot be told from a reply, so release what was taken. */
		if (cw.cw_msg == NULL)
			LIST_REMOVE(&cw, cw_link);
		else
			msg = cw.cw_msg;
		mtx_unlock(&s->ci_mtx);
		if (msg != NULL)
			mac_capability_msg_free(msg);
		goto out;
	}
	for (;;) {
		if (cw.cw_msg != NULL) {
			error = 0;
			break;
		}
		if (s->ci_flags & MAC_CAPABILITY_SF_DEAD) {
			error = ECONNRESET;
			break;
		}
		if (args->timeout_ms == 0) {
			error = ETIMEDOUT;
			break;
		}
		/* One absolute deadline: wakeups do not restart the budget. */
		error = msleep_sbt(&s->ci_txq, &s->ci_mtx, PCATCH,
		    "mac_capabilitycl", deadline, 0, C_ABSOLUTE);
		if (error != 0) {
			if (cw.cw_msg != NULL) {
				error = 0;	/* The reply raced the wakeup. */
				break;
			}
			if (error == EWOULDBLOCK)
				error = ETIMEDOUT;
			else if (error == ERESTART)
				error = EINTR;	/* Never resend the request. */
			break;
		}
	}
	if (cw.cw_msg == NULL) {
		LIST_REMOVE(&cw, cw_link);
		/*
		 * The request stays outstanding.  A timed-out call's late
		 * reply is discarded (the token is remembered); after a
		 * signal, or once the descriptor is dead, it is left to the
		 * receive path so the caller can still match it.
		 */
		if (error == ETIMEDOUT)
			mac_capability_call_cancel_locked(s, cw.cw_token);
		mtx_unlock(&s->ci_mtx);
		goto out;
	}
	msg = cw.cw_msg;
	if (!mac_capability_msg_fits(msg, reply)) {
		/*
		 * As for a receive, the reply must not be lost: it becomes
		 * the next message of the receive path.
		 */
		STAILQ_INSERT_HEAD(&s->ci_txq, msg, cm_link);
		s->ci_txqlen++;
		KNOTE_LOCKED(&s->ci_rknotes, 0);
		wakeup(&s->ci_txq);
		mtx_unlock(&s->ci_mtx);
		error = EMSGSIZE;
		goto out;
	}
	drained = STAILQ_EMPTY(&s->ci_txq);
	mtx_unlock(&s->ci_mtx);
	SDT_PROBE2(mac_capability, , , message__receive, msg, s->ci_badge);
	error = mac_capability_msg_deliver(s, msg, reply, td,
	    &args->reply.v3.process, &args->reply.v3.authority,
	    args->reply.fd_info);
	if (error == 0)
		reply->flags = MAC_CAPABILITY_RECV_F_STATUS |
		    (drained ? MAC_CAPABILITY_RECV_F_EMPTY : 0);
out:
	SDT_PROBE6(mac_capability, , , channel__call__done, svc_name,
	    s->ci_badge, args->request.message.reply_token, reply->payload_len,
	    error, getsbinuptime() - start);
	mac_capability_probe_error(s, MAC_CAPABILITY_CHANNEL_CALL, error, td);
	return (error);
}

/*
 * MAC_CAPABILITY_SEND_F_WAIT: sleep until the send queue has room.  The
 * condition is mac_capability_instance_rx_ready()'s, checked under ci_mtx;
 * every path that frees room or kills the instance wakes &ci_wknotes under
 * the same mutex (next to the EVFILT_WRITE note), so no wakeup is lost.  A
 * dead instance ends the wait with EPIPE, as the send would, without a retry
 * that would look at its service (which a destroy may have unloaded);
 * `deadline` (sbinuptime, 0: none) ends it with ETIMEDOUT.
 */
static int
mac_capability_instance_wait_room(struct mac_capability_instance *s,
    sbintime_t deadline)
{
	int error;

	error = 0;
	mtx_lock(&s->ci_mtx);
	while (s->ci_rxqlen + s->ci_rxheld >= s->ci_rxqlimit) {
		if (s->ci_flags & MAC_CAPABILITY_SF_DEAD) {
			error = EPIPE;
			break;
		}
		error = msleep_sbt(&s->ci_wknotes, &s->ci_mtx, PCATCH,
		    "mcapsnd", deadline, 0, C_ABSOLUTE);
		if (error == EWOULDBLOCK)
			error = ETIMEDOUT;
		if (error != 0)
			break;
	}
	/* Woken by a death that also drained the queue. */
	if (error == 0 && (s->ci_flags & MAC_CAPABILITY_SF_DEAD) != 0)
		error = EPIPE;
	mtx_unlock(&s->ci_mtx);
	return (error);
}

/*
 * SENDMSG/SENDMSG_V2 with optional SEND_F_WAIT: a send refused for a full
 * queue (EAGAIN) consumed nothing, so it is repeated once there is room.  A
 * signal ends the sleep with ERESTART (SA_RESTART: the ioctl is restarted
 * whole) or EINTR, as for write(2).  With SEND_F_DEADLINE the arguments'
 * _reserved[0..1] hold an absolute deadline (a restart keeps it); they are
 * cleared before the send, which requires them zero.
 */
static int
mac_capability_instance_sendmsg_wait(struct mac_capability_instance *s,
    struct mac_capability_sendmsg_args *args, struct thread *td,
    const struct mac_capability_fd_spec *uspecs, uint32_t flags)
{
	sbintime_t deadline;
	int error;

	deadline = 0;
	if ((flags & MAC_CAPABILITY_SEND_F_DEADLINE) != 0) {
		if ((flags & MAC_CAPABILITY_SEND_F_WAIT) == 0)
			return (EINVAL);
		deadline = mac_capability_abs_deadline(args->_reserved[0],
		    args->_reserved[1]);
		args->_reserved[0] = args->_reserved[1] = 0;
	}
	for (;;) {
		error = mac_capability_instance_do_sendmsg(s, args, td, uspecs,
		    flags & ~(MAC_CAPABILITY_SEND_F_WAIT |
		    MAC_CAPABILITY_SEND_F_DEADLINE));
		if (error != EAGAIN || (flags & MAC_CAPABILITY_SEND_F_WAIT) == 0)
			return (error);
		error = mac_capability_instance_wait_room(s, deadline);
		if (error != 0)
			return (error);
	}
}

static int
mac_capability_instance_ioctl(struct file *fp, u_long cmd, void *data,
    struct ucred *active_cred __unused, struct thread *td)
{
	struct mac_capability_instance *s;
	struct cap_authority_binding bound;
	int error;

	s = fp->f_data;
	mtx_lock(&s->ci_mtx);
	bound = s->ci_binding;
	mtx_unlock(&s->ci_mtx);
	/* Bindings are immutable and live at least as long as this instance. */
	PROC_LOCK(td->td_proc);
	error = cap_authority_binding_check_locked(td->td_proc, &bound);
	PROC_UNLOCK(td->td_proc);
	if (error != 0)
		return (error);

	switch (cmd) {
	case FIONBIO:
	case FIOASYNC:
		/*
		 * Generic fcntl(F_SETFL) translates O_NONBLOCK/O_ASYNC into
		 * these ioctls.  mac_capability has no device-specific state to toggle;
		 * successful return lets the generic layer update f_flag.
		 */
		return (0);
	case MAC_CAPABILITY_SENDMSG: {
		struct mac_capability_sendmsg_args message;
		uint32_t flags;

		if (s->ci_restricted & MAC_CAPABILITY_RF_NO_SEND) {
			mac_capability_probe_error(s, cmd, EACCES, td);
			return (EACCES);
		}
		message = *(struct mac_capability_sendmsg_args *)data;
		if ((message.flags & ~(MAC_CAPABILITY_SEND_F_WAIT |
		    MAC_CAPABILITY_SEND_F_DEADLINE)) != 0)
			return (EINVAL);
		flags = message.flags;
		message.flags = 0;
		return (mac_capability_instance_sendmsg_wait(s, &message, td,
		    NULL, flags));
	}
	case MAC_CAPABILITY_SENDMSG_V2: {
		struct mac_capability_sendmsg_v2_args *args = data;
		struct mac_capability_sendmsg_args message;
		uint32_t flags;

		if (s->ci_restricted & MAC_CAPABILITY_RF_NO_SEND) {
			mac_capability_probe_error(s, cmd, EACCES, td);
			return (EACCES);
		}
		flags = args->message.flags;
		if ((flags & ~(MAC_CAPABILITY_SEND_F_MOVE |
		    MAC_CAPABILITY_SEND_F_LOCK_INHERIT |
		    MAC_CAPABILITY_SEND_F_WAIT |
		    MAC_CAPABILITY_SEND_F_DEADLINE)) != 0 ||
		    (args->_reserved2[0] | args->_reserved2[1]) != 0)
			return (EINVAL);
		message = args->message;
		message.flags = 0;
		return (mac_capability_instance_sendmsg_wait(s, &message, td,
		    args->fd_specs, flags));
	}
	case MAC_CAPABILITY_RECVMSG:
		if (s->ci_restricted & MAC_CAPABILITY_RF_NO_RECV) {
			mac_capability_probe_error(s, cmd, EACCES, td);
			return (EACCES);
		}
		return (mac_capability_instance_do_recvmsg(s, fp,
		    (struct mac_capability_recvmsg_args *)data, td, NULL, NULL,
		    NULL));
	case MAC_CAPABILITY_RECVMSG_V4: {
		struct mac_capability_recvmsg_v4_args *args = data;

		bzero(&args->v3.process, sizeof(args->v3.process));
		bzero(&args->v3.authority, sizeof(args->v3.authority));
		if (s->ci_restricted & MAC_CAPABILITY_RF_NO_RECV)
			return (EACCES);
		if ((args->_reserved2[0] | args->_reserved2[1]) != 0)
			return (EINVAL);
		return (mac_capability_instance_do_recvmsg(s, fp,
		    &args->v3.message, td, &args->v3.process,
		    &args->v3.authority, args->fd_info));
	}
	case MAC_CAPABILITY_CHANNEL_CALL:
		return (mac_capability_instance_do_channel_call(s, data, td));
	case MAC_CAPABILITY_RECVMSG_V3: {
		struct mac_capability_recvmsg_v3_args *args = data;

		bzero(&args->process, sizeof(args->process));
		bzero(&args->authority, sizeof(args->authority));
		if (s->ci_restricted & MAC_CAPABILITY_RF_NO_RECV)
			return (EACCES);
		return (mac_capability_instance_do_recvmsg(s, fp,
		    &args->message, td, &args->process, &args->authority,
		    NULL));
	}
	case MAC_CAPABILITY_RECVMSG_V2: {
		struct mac_capability_recvmsg_v2_args *args =
		    (struct mac_capability_recvmsg_v2_args *)data;

		bzero(&args->process, sizeof(args->process));
		if (s->ci_restricted & MAC_CAPABILITY_RF_NO_RECV)
			return (EACCES);
		return (mac_capability_instance_do_recvmsg(s, fp,
		    &args->message, td, &args->process, NULL, NULL));
	}
	case MAC_CAPABILITY_CALL: {
		struct mac_capability_call_args *ca = (struct mac_capability_call_args *)data;
		struct mac_capability_service *svc = s->ci_service;
		sbintime_t start __unused;
		bool held;
		const char *svc_name __unused;
		struct file **files;
		struct filecaps *call_fcaps;
		uint8_t call_xfer_state[MAC_CAPABILITY_MAX_FDS];
		uint8_t call_cloexec_state[MAC_CAPABILITY_MAX_FDS];
		uint8_t call_clofork_state[MAC_CAPABILITY_MAX_FDS];
		uint8_t call_fde_flags[MAC_CAPABILITY_MAX_FDS];
		struct file *out_fds[MAC_CAPABILITY_MAX_FDS];
		void *req_buf, *reply_buf;
		int fdbuf[MAC_CAPABILITY_MAX_FDS];
		size_t rlen;
		int out_nfds;
		int error, i;

		start = getsbinuptime();
		held = false;
		svc_name = (svc != NULL) ? svc->csvc_name : "<none>";
		if (s->ci_restricted & MAC_CAPABILITY_RF_NO_CALL) {
			error = EACCES;
			goto call_done;
		}
		if ((ca->flags & ~(MAC_CAPABILITY_CALL_F_CLOEXEC |
		    MAC_CAPABILITY_CALL_F_CLOFORK)) != 0 || (ca->_reserved[0] |
		    ca->_reserved[1]) != 0) {
			error = EINVAL;
			goto call_done;
		}
		if (svc == NULL || !svc->csvc_has_call) {
			error = EOPNOTSUPP;
			goto call_done;
		}
		if (ca->req_nfds > MAC_CAPABILITY_MAX_FDS ||
		    ca->reply_nfds > MAC_CAPABILITY_MAX_FDS) {
			error = EINVAL;
			goto call_done;
		}

		mtx_lock(&s->ci_mtx);
		if (s->ci_flags & MAC_CAPABILITY_SF_DEAD) {
			mtx_unlock(&s->ci_mtx);
			error = ECONNRESET;
			goto call_done;
		}
		/*
		 * Hold instance alive and track as inflight so revoke
		 * waits for us.  Do NOT set ci_handler_td — CALL does
		 * not support self-revoke.  Multiple CALLs can run
		 * concurrently; the service serializes if needed.
		 */
		mac_capability_instance_hold(s);
		held = true;
		s->ci_inflight++;
		mtx_unlock(&s->ci_mtx);

		/* Initialize for goto cleanup. */
		req_buf = NULL;
		files = NULL;
		call_fcaps = NULL;
		reply_buf = NULL;
		out_nfds = 0;
		memset(out_fds, 0, sizeof(out_fds));
		error = 0;

		if (ca->req_len > MAC_CAPABILITY_MSG_PAYLOAD_SIZE) {
			error = EMSGSIZE;
			goto call_out;
		}
		/* Cap reply buffer at msg_size. */
		if (ca->reply_len > MAC_CAPABILITY_MSG_PAYLOAD_SIZE)
			ca->reply_len = MAC_CAPABILITY_MSG_PAYLOAD_SIZE;

		if (ca->req_len > 0) {
			req_buf = malloc(ca->req_len, M_MAC_CAPABILITY, M_WAITOK);
			error = copyin(ca->req, req_buf, ca->req_len);
			if (error != 0)
				goto call_out;
		}

		/* Resolve attached fds with Capsicum rights. */
		if (ca->req_nfds > 0) {
			error = copyin(ca->req_fds, fdbuf,
			    ca->req_nfds * sizeof(int));
			if (error != 0)
				goto call_out;
			files = malloc(ca->req_nfds * sizeof(struct file *),
			    M_MAC_CAPABILITY, M_WAITOK | M_ZERO);
			call_fcaps = malloc(ca->req_nfds *
			    sizeof(struct filecaps), M_MAC_CAPABILITY,
			    M_WAITOK | M_ZERO);
			for (i = 0; i < (int)ca->req_nfds; i++) {
				error = fget_cap(td, fdbuf[i], &cap_no_rights,
				    NULL, &files[i], &call_fcaps[i]);
				/* As in sendmsg: no native channel (5.8b). */
				if (error == 0 &&
				    files[i]->f_type == DTYPE_CHANNEL) {
					SDT_PROBE2(mac_capability, , ,
					    native__refuse, files[i],
					    fdbuf[i]);
					fdrop(files[i], td);
					files[i] = NULL;
					error = EOPNOTSUPP;
				}
				if (error != 0) {
					while (--i >= 0) {
						fdrop(files[i], td);
						files[i] = NULL;
					}
					goto call_out;
				}
			}

			/* Check and consume transfer state. */
			error = 0;
			{
				struct filedesc *fdesc = td->td_proc->p_fd;
				struct filedescent *fde;

				FILEDESC_XLOCK(fdesc);
				for (i = 0; i < (int)ca->req_nfds; i++) {
					fde = &fdesc->fd_ofiles[fdbuf[i]];
					if (fde->fde_file != files[i]) {
						error = EBADF;
						break;
					}
					/* As in sendmsg: never a pinned file. */
					if ((fde->fde_file->f_flag &
					    FPINNED) != 0) {
						error = ENOTCAPABLE;
						break;
					}
					if (fde->fde_xfer_state ==
					    CAP_XFER_NONE &&
					    (svc->csvc_svc_flags &
					    MAC_CAPABILITY_SVC_REFATTACH) == 0) {
						error = ENOTCAPABLE;
						break;
					}
					if (fde->fde_xfer_state ==
					    CAP_XFER_ONCE &&
					    (svc->csvc_svc_flags &
					    MAC_CAPABILITY_SVC_REFATTACH) == 0 &&
					    mac_capability_fd_repeated(fdbuf,
					    i)) {
						/* One-shot: send it once. */
						error = ENOTCAPABLE;
						break;
					}
				}
				if (error == 0) {
					for (i = 0; i < (int)ca->req_nfds;
					    i++) {
						fde = &fdesc->fd_ofiles[
						    fdbuf[i]];
						filecaps_free(
						    &call_fcaps[i]);
						filecaps_copy(
						    &fde->fde_caps,
						    &call_fcaps[i], true);
						filecaps_restrict(
						    &call_fcaps[i],
						    &fde->fde_xfer_caps);
						if (fde->fde_xfer_state ==
						    CAP_XFER_ONCE &&
						    (svc->csvc_svc_flags &
						    MAC_CAPABILITY_SVC_REFATTACH) == 0) {
							fde->fde_xfer_state =
							    CAP_XFER_NONE;
							call_xfer_state[i] =
							    CAP_XFER_NONE;
						} else {
							call_xfer_state[i] =
							    fde->fde_xfer_state;
						}
						call_cloexec_state[i] =
						    fde->fde_cloexec_state;
						call_clofork_state[i] =
						    fde->fde_clofork_state;
						call_fde_flags[i] =
						    fde->fde_flags &
						    (UF_MMAP_CAPMODE |
						    UF_LOOKUP_CAPMODE);
					}
				}
				FILEDESC_XUNLOCK(fdesc);
			}
			if (error != 0) {
				for (i = 0; i < (int)ca->req_nfds; i++) {
					fdrop(files[i], td);
					files[i] = NULL;
				}
				goto call_out;
			}
		}

		/* Allocate reply buffer. */
		rlen = ca->reply_len;
		if (rlen > 0)
			reply_buf = malloc(rlen, M_MAC_CAPABILITY, M_WAITOK | M_ZERO);

		out_nfds = ca->reply_nfds;

		/* Stamp caller credentials — same contract as RECVMSG. */
		ca->trailer.uid = td->td_ucred->cr_uid;
		ca->trailer.gid = td->td_ucred->cr_gid;
		ca->trailer.prison_id =
		    td->td_ucred->cr_prison->pr_id;
		ca->trailer.nonce = mac_capability_proc_nonce(td->td_ucred);
		ca->trailer.abi = SV_PROC_ABI(td->td_proc);

		SDT_PROBE3(mac_capability, , , call,
		    svc->csvc_name, s->ci_badge, ca->req_len);
		error = svc->csvc_ops->co_call(s, req_buf, ca->req_len,
		    files, call_fcaps, ca->req_nfds,
		    reply_buf, &rlen,
		    out_fds, &out_nfds,
		    svc->csvc_arg);

		/* Clamp and trim out_nfds to actual fds set by handler. */
		if (out_nfds > MAC_CAPABILITY_MAX_FDS)
			out_nfds = MAC_CAPABILITY_MAX_FDS;
		/*
		 * The handler must not exceed the caller's declared reply fd
		 * capacity: the copyout below writes out_nfds slots into the
		 * caller's reply_fds array, so an oversized count would
		 * corrupt caller memory.  Drop any excess fds.
		 */
		while (out_nfds > (int)ca->reply_nfds) {
			out_nfds--;
			if (out_fds[out_nfds] != NULL) {
				fdrop(out_fds[out_nfds], td);
				out_fds[out_nfds] = NULL;
			}
		}
		while (out_nfds > 0 && out_fds[out_nfds - 1] == NULL)
			out_nfds--;

		if (error == 0 && rlen > 0 && reply_buf != NULL) {
			if (rlen > ca->reply_len) {
				/*
				 * Reply too large for caller's buffer.
				 * Report the required size so they can
				 * retry.  Matches RECVMSG EMSGSIZE.
				 */
				ca->reply_len = rlen;
				error = EMSGSIZE;
			} else {
				error = copyout(reply_buf, ca->reply, rlen);
				ca->reply_len = rlen;
			}
		} else if (error == 0) {
			ca->reply_len = rlen;
		}

		/* Install reply fds into caller's fd table.
		 * If handler returned fds but caller has no buffer,
		 * drop them to avoid leaking. */
		if (error == 0 && out_nfds > 0 && ca->reply_fds == NULL) {
			for (i = 0; i < out_nfds; i++) {
				if (out_fds[i] != NULL) {
					fdrop(out_fds[i], td);
					out_fds[i] = NULL;
				}
			}
			out_nfds = 0;
		}
		if (error == 0 && out_nfds > 0 && ca->reply_fds != NULL) {
			for (i = 0; i < out_nfds; i++) {
				struct filecaps *install_fcaps;
				int j, k;

				install_fcaps = NULL;
				j = -1;
				for (k = 0; k < (int)ca->req_nfds; k++) {
					if (out_fds[i] == files[k]) {
						install_fcaps = &call_fcaps[k];
						j = k;
						break;
					}
				}
				error = 0;
#ifdef MAC
				/* The caller's policy admits the reply (I6). */
				error = mac_capability_check_receive(td,
				    out_fds[i]);
#endif
				if (error != 0) {
					/* Refused; the handler's reference is
					 * dropped below like any other. */
				} else if (!fhold(out_fds[i])) {
					error = EBADF;
				} else {
					struct filedesc *fdesc;

					fdesc = td->td_proc->p_fd;
					FILEDESC_XLOCK(fdesc);
					error = fdalloc(td, 0, &fdbuf[i]);
					if (error == 0) {
						struct fdinstall_prop prop;

						/*
						 * A request fd echoed back
						 * keeps its transfer, exec,
						 * fork and capability-mode
						 * state, published with the
						 * file.
						 */
						if (j >= 0) {
							prop.fip_xfer_state =
							    call_xfer_state[j];
							prop.fip_cloexec_state =
							    call_cloexec_state[j];
							prop.fip_clofork_state =
							    call_clofork_state[j];
							prop.fip_fde_flags =
							    call_fde_flags[j];
						}
						_finstall_prop(fdesc,
						    out_fds[i], fdbuf[i],
						    ((ca->flags & MAC_CAPABILITY_CALL_F_CLOEXEC) ?
						    O_CLOEXEC : 0) |
						    ((ca->flags & MAC_CAPABILITY_CALL_F_CLOFORK) ?
						    O_CLOFORK : 0),
						    install_fcaps,
						    j >= 0 ? &prop : NULL);
					}
					FILEDESC_XUNLOCK(fdesc);
					if (error != 0)
						fdrop(out_fds[i], td);
				}
				if (error == 0) {
					mac_capability_probe_fd_receive(out_fds[i],
					    fdbuf[i], td);
				}
				/* Drop handler's ref (finstall took its own). */
				fdrop(out_fds[i], td);
				out_fds[i] = NULL;
				if (error != 0) {
					while (--i >= 0)
						kern_close(td, fdbuf[i]);
					out_nfds = 0;
					break;
				}
			}
			if (error == 0) {
				error = copyout(fdbuf, ca->reply_fds,
				    out_nfds * sizeof(int));
				if (error != 0) {
					for (i = 0; i < out_nfds; i++)
						kern_close(td, fdbuf[i]);
					out_nfds = 0;
				}
			}
		}
		ca->reply_nfds = (error == 0) ? out_nfds : 0;

call_out:
		/* Drop reply fds not installed (error path). */
		if (error != 0) {
			for (i = 0; i < out_nfds; i++) {
				if (out_fds[i] != NULL)
					fdrop(out_fds[i], td);
			}
		}
		if (files != NULL) {
			for (i = 0; i < (int)ca->req_nfds; i++) {
				if (files[i] != NULL)
					fdrop(files[i], td);
			}
			free(files, M_MAC_CAPABILITY);
		}
		if (call_fcaps != NULL) {
			for (i = 0; i < (int)ca->req_nfds; i++)
				filecaps_free(&call_fcaps[i]);
			free(call_fcaps, M_MAC_CAPABILITY);
		}
		free(req_buf, M_MAC_CAPABILITY);
		free(reply_buf, M_MAC_CAPABILITY);

		mtx_lock(&s->ci_mtx);
		s->ci_inflight--;
		if (s->ci_inflight == 0 && (s->ci_flags & MAC_CAPABILITY_SF_DEAD))
			wakeup(&s->ci_inflight);
		mtx_unlock(&s->ci_mtx);

		if (held)
			mac_capability_instance_rele(s);
call_done:
		SDT_PROBE6(mac_capability, , , call__done, svc_name, s->ci_badge,
		    ca->req_len, ca->reply_len, error, getsbinuptime() - start);
		mac_capability_probe_error(s, MAC_CAPABILITY_CALL, error, td);
		return (error);
	}
	case MAC_CAPABILITY_GETINFO: {
		struct mac_capability_info_args *info = (struct mac_capability_info_args *)data;
		struct mac_capability_service *svc = s->ci_service;

		memset(info, 0, sizeof(*info));
		if (svc != NULL) {
			strlcpy(info->name, svc->csvc_name,
			    sizeof(info->name));
			info->msg_limit = MAC_CAPABILITY_MSG_PAYLOAD_SIZE;
			info->queue_depth = svc->csvc_queue_depth;
			info->tx_limit = svc->csvc_tx_limit;
			if (svc->csvc_has_handler) {
				info->features |= MAC_CAPABILITY_INFO_F_SENDMSG;
				info->features |= MAC_CAPABILITY_INFO_F_RECVMSG;
				info->features |= MAC_CAPABILITY_INFO_F_KQUEUE;
				info->features |=
				    MAC_CAPABILITY_INFO_F_CHANNEL_CALL;
			}
			if ((svc->csvc_svc_flags & MAC_CAPABILITY_SVC_NOTIFY) != 0) {
				info->features |= MAC_CAPABILITY_INFO_F_RECVMSG;
				info->features |= MAC_CAPABILITY_INFO_F_KQUEUE;
			}
			if (svc->csvc_has_call)
				info->features |= MAC_CAPABILITY_INFO_F_CALL;
		}
		info->max_fds = MAC_CAPABILITY_MAX_FDS;
		info->badge = s->ci_badge;
		return (0);
	}
	case MAC_CAPABILITY_REVOKE_SEND:
		atomic_set_int(&s->ci_restricted, MAC_CAPABILITY_RF_NO_SEND);
		mac_capability_probe_control(s, cmd, td);
		mac_capability_probe_rights_change(s, cmd, td);
		return (0);
	case MAC_CAPABILITY_REVOKE_RECV:
		atomic_set_int(&s->ci_restricted, MAC_CAPABILITY_RF_NO_RECV);
		mac_capability_probe_control(s, cmd, td);
		mac_capability_probe_rights_change(s, cmd, td);
		return (0);
	case MAC_CAPABILITY_REVOKE_CALL:
		atomic_set_int(&s->ci_restricted, MAC_CAPABILITY_RF_NO_CALL);
		mac_capability_probe_control(s, cmd, td);
		mac_capability_probe_rights_change(s, cmd, td);
		return (0);
	case MAC_CAPABILITY_REVOKE_MINT:
		atomic_set_int(&s->ci_restricted, MAC_CAPABILITY_RF_NO_MINT);
		mac_capability_probe_control(s, cmd, td);
		mac_capability_probe_rights_change(s, cmd, td);
		return (0);
	case MAC_CAPABILITY_TERMINATE:
		mac_capability_probe_control(s, cmd, td);
		mac_capability_instance_revoke(s);
		return (0);
	case MAC_CAPABILITY_MINT_INSTANCE: {
		struct mac_capability_mint_instance_args *ma;
		struct mac_capability_service *svc;
		uint64_t badge;
		int error, newfd;

		ma = (struct mac_capability_mint_instance_args *)data;
		if (ma->flags != 0 ||
		    (ma->_reserved[0] | ma->_reserved[1]) != 0) {
			mac_capability_probe_error(s, cmd, EINVAL, td);
			return (EINVAL);
		}

		if (s->ci_restricted & MAC_CAPABILITY_RF_NO_MINT) {
			mac_capability_probe_error(s, cmd, EACCES, td);
			return (EACCES);
		}
		svc = s->ci_service;
		if (svc == NULL) {
			mac_capability_probe_error(s, cmd, ENXIO, td);
			return (ENXIO);
		}
		if (!(svc->csvc_svc_flags & MAC_CAPABILITY_SVC_MINTABLE)) {
			mac_capability_probe_error(s, cmd, EOPNOTSUPP, td);
			return (EOPNOTSUPP);
		}

		error = mac_capability_service_enter(svc);
		if (error != 0)
			return (error);

		/* Run co_connect for authorization. */
		badge = 0;
		if (svc->csvc_ops->co_connect != NULL) {
			error = svc->csvc_ops->co_connect(td->td_ucred,
			    svc->csvc_arg, &badge);
			if (error != 0) {
				mac_capability_service_exit(svc);
				mac_capability_probe_error(s, cmd, error, td);
				return (error);
			}
		}

		error = mac_capability_instance_create(svc, td, badge, &newfd);
		mac_capability_service_exit(svc);
		if (error != 0) {
			mac_capability_probe_error(s, cmd, error, td);
			return (error);
		}

		ma->fd = newfd;
		mac_capability_probe_control(s, cmd, td);
		return (0);
	}
	default:
		return (ENOTTY);
	}
}

/*
 * Capability channels are kqueue-only.  poll(2)/select(2) are deliberately
 * unsupported: readiness is level state that only the EVFILT_READ/EVFILT_WRITE
 * kqfilters report correctly.  Return POLLNVAL so a poll/select caller fails
 * loudly (it must switch to kqueue) rather than receiving invfo_poll's
 * unconditional "readable/writable", which busy-spins a poll loop against a
 * channel that has no pending message.
 */
static int
mac_capability_instance_poll(struct file *fp __unused, int events __unused,
    struct ucred *active_cred __unused, struct thread *td __unused)
{

	return (POLLNVAL);
}

/* EVFILT_READ */
static void
mac_capability_rkqops_detach(struct knote *kn)
{
	struct mac_capability_instance *s;

	s = kn->kn_fp->f_data;
	knlist_remove(&s->ci_rknotes, kn, 0);
}

static int
mac_capability_rkqops_event(struct knote *kn, long hint __unused)
{
	struct mac_capability_instance *s;

	s = kn->kn_fp->f_data;
	mtx_assert(&s->ci_mtx, MA_OWNED);

	if ((s->ci_flags & MAC_CAPABILITY_SF_DEAD) != 0) {
		kn->kn_flags |= EV_EOF;
		return (1);
	}
	kn->kn_data = s->ci_txqlen;
	return (s->ci_txqlen > 0);
}

static const struct filterops mac_capability_rfiltops = {
	.f_isfd = 1,
	.f_detach = mac_capability_rkqops_detach,
	.f_event = mac_capability_rkqops_event,
	.f_copy = knote_triv_copy,
};

/* kqueue EVFILT_WRITE */
static void
mac_capability_wkqops_detach(struct knote *kn)
{
	struct mac_capability_instance *s;

	s = kn->kn_fp->f_data;
	knlist_remove(&s->ci_wknotes, kn, 0);
}

static int
mac_capability_wkqops_event(struct knote *kn, long hint __unused)
{
	struct mac_capability_instance *s;

	s = kn->kn_fp->f_data;
	mtx_assert(&s->ci_mtx, MA_OWNED);

	if ((s->ci_flags & MAC_CAPABILITY_SF_DEAD) != 0) {
		kn->kn_flags |= EV_EOF;
		return (1);
	}
	kn->kn_data = s->ci_rxqlimit - s->ci_rxqlen - s->ci_rxheld;
	return (kn->kn_data > 0);
}

static const struct filterops mac_capability_wfiltops = {
	.f_isfd = 1,
	.f_detach = mac_capability_wkqops_detach,
	.f_event = mac_capability_wkqops_event,
	.f_copy = knote_triv_copy,
};

static int
mac_capability_instance_kqfilter(struct file *fp, struct knote *kn)
{
	struct mac_capability_instance *s;
	struct mac_capability_service *svc;
	bool can_recv, can_send;

	s = fp->f_data;
	svc = s->ci_service;
	if (svc == NULL)
		return (EOPNOTSUPP);

	can_send = svc->csvc_has_handler;
	can_recv = can_send ||
	    (svc->csvc_svc_flags & MAC_CAPABILITY_SVC_NOTIFY) != 0;

	switch (kn->kn_filter) {
	case EVFILT_READ:
		if (!can_recv)
			return (EOPNOTSUPP);
		kn->kn_fop = &mac_capability_rfiltops;
		knlist_add(&s->ci_rknotes, kn, 0);
		return (0);
	case EVFILT_WRITE:
		if (!can_send)
			return (EOPNOTSUPP);
		kn->kn_fop = &mac_capability_wfiltops;
		knlist_add(&s->ci_wknotes, kn, 0);
		return (0);
	default:
		return (EINVAL);
	}
}

static void
mac_capability_instance_fdclose(struct file *fp, int fd, struct thread *td)
{
	struct mac_capability_instance *s;
	struct mac_capability_service *svc;

	s = fp->f_data;

	/*
	 * Bracket the callback as in-flight work: revoke and unload must
	 * not free service state or code between this check and invocation.
	 */
	mtx_lock(&s->ci_mtx);
	if (!mac_capability_op_enter_locked(s)) {
		mtx_unlock(&s->ci_mtx);
		return;
	}
	mtx_unlock(&s->ci_mtx);

	svc = s->ci_service;
	if (svc != NULL)
		SDT_PROBE6(mac_capability, , , fd__close, svc->csvc_name,
		    s->ci_badge, fd, td->td_proc->p_pid, td->td_ucred,
		    mac_capability_proc_nonce(td->td_ucred));
	if (svc != NULL && svc->csvc_ops->co_fdclose != NULL)
		svc->csvc_ops->co_fdclose(s, fd, td, svc->csvc_arg);
	mac_capability_op_exit(s);
}

static int
mac_capability_instance_stat(struct file *fp, struct stat *sb,
    struct ucred *active_cred __unused)
{
	struct mac_capability_instance *s;

	bzero(sb, sizeof(*sb));
	s = fp->f_data;
	sb->st_mode = S_IFREG | S_IRWXU;
	sb->st_size = atomic_load_acq_int(&s->ci_txqlen);
	return (0);
}

static int
mac_capability_instance_close(struct file *fp, struct thread *td __unused)
{
	struct mac_capability_instance *s;
	struct mac_capability_service *svc;

	s = fp->f_data;
	fp->f_data = NULL;
	svc = s->ci_service;

	/*
	 * Hold an explicit service ref for the duration of close.
	 * This keeps svc alive even if mac_capability_service_destroy
	 * force-finalizes our instance and releases the reservation
	 * ref before we finish.  The last close frees the service.
	 */
	if (svc != NULL)
		refcount_acquire(&svc->csvc_refcnt);

	if (svc != NULL)
		SDT_PROBE2(mac_capability, , , close, svc->csvc_name, s->ci_badge);

	/*
	 * Pre-drain: let any already-scheduled async task complete so
	 * messages in the RX queue are dispatched to their handler
	 * before we discard them.  Without this, a close that wins
	 * the mutex race against the taskqueue destroys messages the
	 * handler would have forwarded (e.g., mac_capability_channel).
	 */
	if (svc != NULL && svc->csvc_taskq != NULL)
		taskqueue_drain(svc->csvc_taskq, &s->ci_task);

	struct mac_capability_msgq deadrx, deadtx;

	STAILQ_INIT(&deadrx);
	STAILQ_INIT(&deadtx);

	/* Mark closed and detach RX to prevent new dispatches.  Freeing is
	 * deferred until after ci_mtx is dropped: a queued message may carry an
	 * attached capability fd whose fdrop re-enters this close path and
	 * drains a taskqueue (sleepable), which must not happen under ci_mtx. */
	mtx_lock(&s->ci_mtx);
	mac_capability_instance_mark_dead_locked(s, MAC_CAPABILITY_SF_CLOSED);

	STAILQ_CONCAT(&deadrx, &s->ci_rxq);
	s->ci_rxqlen = 0;

	/* Wait for in-flight handlers and calls to complete. */
	while (s->ci_inflight > 0)
		msleep(&s->ci_inflight, &s->ci_mtx, 0, "mac_capabilityterm", 0);

	STAILQ_CONCAT(&deadtx, &s->ci_txq);
	s->ci_txqlen = 0;

	wakeup(&s->ci_txq);
	KNOTE_LOCKED(&s->ci_rknotes, 0);
	KNOTE_LOCKED(&s->ci_wknotes, 0);
	wakeup(&s->ci_wknotes);	/* SEND_F_WAIT */

	mtx_unlock(&s->ci_mtx);

	/*
	 * Through the reaper: a message holding the last reference to another
	 * endpoint would otherwise nest that endpoint's close here, and a
	 * chain of them one close per link.
	 */
	mac_capability_free_msgq_deferred(&deadrx);
	mac_capability_free_msgq_deferred(&deadtx);

	/* Post-drain: catch any task re-scheduled between the
	 * pre-drain and the CLOSED flag.  Harmless if nothing ran. */
	if (svc != NULL && svc->csvc_taskq != NULL)
		taskqueue_drain(svc->csvc_taskq, &s->ci_task);

	/*
	 * Wait for deferred work to release BEFORE firing co_revoke.
	 * Deferred tasks may still reference ci_priv; co_revoke may
	 * free it.
	 */
	/* Atomically exclude registry/peer tryhold before claiming final close. */
	while (!refcount_release_if_last(&s->ci_refcnt))
		mac_capability_instance_wait_refs(s, 1, "mac_capabilityfr");

	/* Fire co_revoke exactly once, after all work is done. */
	mtx_lock(&s->ci_mtx);
	if (!(s->ci_flags & MAC_CAPABILITY_SF_FINALIZED)) {
		enum mac_capability_revoke_reason reason;

		s->ci_flags |= MAC_CAPABILITY_SF_FINALIZED;
		if (s->ci_flags & MAC_CAPABILITY_SF_REVOKED)
			reason = (svc != NULL &&
			    (svc->csvc_flags & MAC_CAPABILITY_SVCF_DESTROYING)) ?
			    MAC_CAPABILITY_REVOKE_UNLOAD :
			    MAC_CAPABILITY_REVOKE_BY_SERVICE;
		else
			reason = MAC_CAPABILITY_REVOKE_PEER_CLOSED;
		mtx_unlock(&s->ci_mtx);

		if (svc != NULL) {
			SDT_PROBE6(mac_capability, , , instance__finalize,
			    svc->csvc_name, s->ci_badge, reason,
			    td->td_proc->p_pid, td->td_ucred,
			    mac_capability_proc_nonce(td->td_ucred));
			SDT_PROBE6(mac_capability, , , state, svc->csvc_name,
			    s->ci_badge, s->ci_flags, s->ci_restricted,
			    td->td_proc->p_pid,
			    mac_capability_proc_nonce(td->td_ucred));
		}
		mac_capability_revoke_callback(s, reason);
	} else {
		while (!(s->ci_flags & MAC_CAPABILITY_SF_REVOKE_DONE))
			msleep(&s->ci_flags, &s->ci_mtx, 0, "caprevokedone", 0);
		mtx_unlock(&s->ci_mtx);
	}

	/*
	 * Unlink from service under xlock.  LINKED is checked
	 * under xlock because mac_capability_service_destroy's force-finalize
	 * pass may clear it concurrently.
	 */
	if (svc != NULL) {
		bool was_linked;

		sx_xlock(&mac_capability_registry_lock);
		was_linked = (s->ci_flags & MAC_CAPABILITY_SF_LINKED) != 0;
		if (was_linked) {
			LIST_REMOVE(s, ci_svc_link);
			svc->csvc_ninstances--;
			s->ci_flags &= ~MAC_CAPABILITY_SF_LINKED;
		}
		sx_xunlock(&mac_capability_registry_lock);
		/* Release the reservation ref (from mac_capability_service_reserve). */
		if (was_linked)
			refcount_release(&svc->csvc_refcnt);
	}

	if (svc != NULL) {
		SDT_PROBE6(mac_capability, , , instance__lastclose, svc->csvc_name,
		    s->ci_badge, 0, td->td_proc->p_pid, td->td_ucred,
		    mac_capability_proc_nonce(td->td_ucred));
		SDT_PROBE6(mac_capability, , , state, svc->csvc_name, s->ci_badge,
		    s->ci_flags, s->ci_restricted, td->td_proc->p_pid,
		    mac_capability_proc_nonce(td->td_ucred));
	}
	mac_capability_instance_free(s);

	/* Release close's own ref.  May be the last — frees svc. */
	if (svc != NULL && refcount_release(&svc->csvc_refcnt))
		mac_capability_service_free(svc);

	return (0);
}

static int
mac_capability_instance_fill_kinfo(struct file *fp, struct kinfo_file *kif,
    struct filedesc *fdp __unused)
{
	struct mac_capability_instance *s;
	struct mac_capability_service *svc;
	int flags, restricted;

	kif->kf_type = KF_TYPE_MAC_CAPABILITY;
	s = fp->f_data;
	svc = s->ci_service;
	if (svc != NULL) {
		mtx_lock(&s->ci_mtx);
		flags = s->ci_flags;
		restricted = s->ci_restricted;
		mtx_unlock(&s->ci_mtx);
		snprintf(kif->kf_path, sizeof(kif->kf_path),
		    "mac_capability:%s[%ju]%s%s%s%s%s%s",
		    svc->csvc_name, (uintmax_t)s->ci_badge,
		    (restricted & MAC_CAPABILITY_RF_NO_SEND) != 0 ? ":no-send" : "",
		    (restricted & MAC_CAPABILITY_RF_NO_RECV) != 0 ? ":no-recv" : "",
		    (restricted & MAC_CAPABILITY_RF_NO_CALL) != 0 ? ":no-call" : "",
		    (restricted & MAC_CAPABILITY_RF_NO_MINT) != 0 ? ":no-mint" : "",
		    (flags & MAC_CAPABILITY_SF_REVOKED) != 0 ? ":revoked" : "",
		    (flags & MAC_CAPABILITY_SF_CLOSED) != 0 ? ":closed" : "");
	}
	return (0);
}

static int
mac_capability_instance_cmp(struct file *fp1, struct file *fp2,
    struct thread *td __unused)
{

	if (fp2->f_type != DTYPE_MAC_CAPABILITY)
		return (3);
	return (file_kcmp_generic(fp1, fp2, NULL));
}
