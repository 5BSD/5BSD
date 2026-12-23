/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Channels (channel(4); channel-ipc-promotion.md 5.1-5.5, 5.8): pairs of
 * message ends, listeners and connectors, all DTYPE_CHANNEL descriptors.
 *
 * An end's queue holds the messages its peer sent: events, requests and
 * the replies to asynchronous calls.  A send inserts into the peer's queue
 * under the pair's mutex, so one lock and one queue per direction keep
 * FIFO order.  Replies to chan_call(2) never enter a queue: they go to the
 * call record of the thread that waits for them (5.4).  Each end's queue
 * is bounded by kern.ipc.chan.recvspace bytes of charge, reserved with
 * chgsbsize() against the RLIMIT_SBSIZE of the credential that created the
 * end, as soreserve() does; an empty queue always takes one message.  The
 * same bound holds the end's call records (each from its commit) and the
 * replies kept for its parked calls, so what one end can pin is bounded
 * by it however its calls are used (5.3, 5.4 rule 8).
 *
 * Locks: a pair's cp_mtx covers both ends; a listener's cl_mtx covers its
 * pending connections; neither is ever held with the other, nor with any
 * other pair's, except by the collector's scan of a listener, which takes
 * each pending connection's cp_mtx under the listener's cl_mtx (5.8b).  A send takes the sender's descriptor table lock and then
 * cp_mtx (FILEDESC_XLOCK -> cp_mtx), never the reverse.  MAC Framework hooks
 * run with neither held; a policy that revokes an end from under its own
 * locks calls chan_end_revoke(), which takes cp_mtx only (policy -> cp_mtx).
 *
 * Wakeups go only to sleepers: a receiver sets CE_RCVWAIT on its own end
 * and a sender CE_SNDWAIT on the peer before sleeping; the side that makes
 * the change calls wakeup() only when the flag is set.  selwakeup() and
 * knotes are cheap with no waiters and are always posted.
 *
 * Messages are freed by the thread that detaches them, with no lock held.
 * A carried descriptor whose last close frees another end's queue hands
 * that queue to the outermost free on the same thread (td_chan_defer), so
 * a chain of ends sent over each other is freed iteratively.
 */

#include "opt_channel.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/cap_authority.h>
#include <sys/channel.h>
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
#include <sys/refcount.h>
#include <sys/resourcevar.h>
#include <sys/sdt.h>
#include <sys/selinfo.h>
#include <sys/socket.h>
#include <sys/socketvar.h>
#include <sys/stat.h>
#include <sys/sx.h>
#include <sys/sysctl.h>
#include <sys/sysent.h>
#include <sys/syscallsubr.h>
#include <sys/sysproto.h>
#include <sys/taskqueue.h>
#include <sys/ucred.h>
#include <sys/user.h>

#include <net/vnet.h>

#include <bsm/audit_token.h>
#include <kern/sys_channel_compat.h>
#include <security/audit/audit.h>
#include <security/mac/mac_framework.h>

static MALLOC_DEFINE(M_CHANNEL, "channel", "channel ends and messages");

SDT_PROVIDER_DEFINE(chan);
/* An end was made: end id, peer id, cookie (0 for a pair). */
SDT_PROBE_DEFINE3(chan, , , create, "uint64_t", "uint64_t", "uint64_t");
/* A connection was queued on a listener: listener id, client end id. */
SDT_PROBE_DEFINE2(chan, , , connect, "uint64_t", "uint64_t");
/* A connection was accepted: listener id, server end id. */
SDT_PROBE_DEFINE2(chan, , , accept, "uint64_t", "uint64_t");
/* A message entered a queue: sending end, kind, length, descriptors. */
SDT_PROBE_DEFINE4(chan, , , send, "uint64_t", "u_int", "size_t", "u_int");
/* A message left a queue to its receiver: end, kind, length, descriptors. */
SDT_PROBE_DEFINE4(chan, , , recv, "uint64_t", "u_int", "size_t", "u_int");
/* A chan_call(2) committed its request: end, token. */
SDT_PROBE_DEFINE2(chan, , , call__start, "uint64_t", "uint64_t");
/* A chan_call(2) resumed a parked record: end, token. */
SDT_PROBE_DEFINE2(chan, , , call__resume, "uint64_t", "uint64_t");
/* A chan_call(2) left the kernel: end, token, errno. */
SDT_PROBE_DEFINE3(chan, , , call__done, "uint64_t", "uint64_t", "int");
/* A reply found no record to take it: end it was sent to, token. */
SDT_PROBE_DEFINE2(chan, , , reply__discard, "uint64_t", "uint64_t");
/*
 * A thread goes to sleep, and is back: end (a listener's id for accept
 * and connect), kind: 'r' receive, 's' send room, 'c' call reply,
 * 'a' accept, 'n' connect room, 'b' another receiver delivering the head.
 */
SDT_PROBE_DEFINE2(chan, , , wait__start, "uint64_t", "int");
SDT_PROBE_DEFINE3(chan, , , wait__done, "uint64_t", "int", "int");
/* An end's peer went away: the end that sees it. */
SDT_PROBE_DEFINE1(chan, , , peer__close, "uint64_t");
SDT_PROBE_DEFINE1(chan, , , shutdown, "uint64_t");
SDT_PROBE_DEFINE1(chan, , , revoke, "uint64_t");
/* A queue was handed to the outermost free on this thread: messages. */
SDT_PROBE_DEFINE1(chan, , , free__defer, "u_int");
/* An end's last reference is gone: end id. */
SDT_PROBE_DEFINE1(chan, , , end__free, "uint64_t");
/* A pair's memory is freed: its two end ids. */
SDT_PROBE_DEFINE2(chan, , , pair__free, "uint64_t", "uint64_t");
/* A call record is freed: its end, its token (0 before its commit). */
SDT_PROBE_DEFINE2(chan, , , call__free, "uint64_t", "uint64_t");
/* A collector pass (5.8b): channel nodes in flight it holds, candidates. */
SDT_PROBE_DEFINE2(chan, , , gc__pass, "u_int", "u_int");
/* The collector frees what it found unreachable: an end's or listener's id. */
SDT_PROBE_DEFINE1(chan, , , gc__free, "uint64_t");
/* A collector pass is over (what it found freed): channel nodes collected. */
SDT_PROBE_DEFINE1(chan, , , gc__done, "u_int");
/*
 * The system route (5.6.3) was bound: listener id, connections made before
 * the bind and moved to it.  Its bound listener is gone: listener id.
 */
SDT_PROBE_DEFINE2(chan, , , bind, "uint64_t", "u_int");
/* The system route became the default (PID 1's first issuer). */
SDT_PROBE_DEFINE0(chan, , , arm);
SDT_PROBE_DEFINE1(chan, , , unbind, "uint64_t");
/*
 * A process's own line (5.6.1) was connected: client end id, the
 * listener's id (the rendezvous's before the bind), errno.
 */
SDT_PROBE_DEFINE3(chan, , , line__connect, "uint64_t", "uint64_t", "int");

/*
 * The charge of a message: what it pins, header and descriptor slots,
 * payload and each carried file (5.3).
 */
#define	CHAN_KMSG_SIZE(len, nfds)					\
	(sizeof(struct chan_kmsg) + (nfds) * sizeof(struct chan_kfd) + (len))
#define	CHAN_KMSG_CHARGE(len, nfds)					\
	(CHAN_KMSG_SIZE(len, nfds) + (nfds) * sizeof(struct file))
#define	CHAN_MAX_CHARGE	CHAN_KMSG_CHARGE(CHAN_MAX_MSG, CHAN_MAX_FDS)

/*
 * Each end's bound, in bytes of charge.  The default is unix(4)'s
 * SOCK_SEQPACKET receive space (net.local.seqpacket.recvspace); the
 * smallest accepted value holds one message of the largest charge, the
 * largest is a socket buffer's (kern.ipc.maxsockbuf, sb_max; at most half
 * of u_int), so that the u_int sums of the bound checks cannot wrap.
 */
static u_int chan_recvspace = 64 * 1024;

static int
sysctl_chan_recvspace(SYSCTL_HANDLER_ARGS)
{
	u_int val;
	int error;

	val = chan_recvspace;
	error = sysctl_handle_int(oidp, &val, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	if (val < CHAN_MAX_CHARGE || val > MIN(atomic_load_long(&sb_max),
	    UINT_MAX / 2))
		return (EINVAL);
	chan_recvspace = val;
	return (0);
}

SYSCTL_DECL(_kern_ipc);
static SYSCTL_NODE(_kern_ipc, OID_AUTO, chan, CTLFLAG_RW | CTLFLAG_MPSAFE, 0,
    "channel(4)");
SYSCTL_PROC(_kern_ipc_chan, OID_AUTO, recvspace,
    CTLTYPE_UINT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    sysctl_chan_recvspace, "IU",
    "Bound of each channel end's queue, in bytes of charge");
SYSCTL_UINT(_kern_ipc_chan, OID_AUTO, max_charge, CTLFLAG_RD,
    SYSCTL_NULL_UINT_PTR, CHAN_MAX_CHARGE,
    "Charge of the largest message (kern.ipc.chan.recvspace minimum)");

/* End and listener ids, never reused. */
static uint64_t chan_next_id;

static fo_rdwr_t	chan_read;
static fo_rdwr_t	chan_write;
static fo_ioctl_t	chan_ioctl;
static fo_poll_t	chan_end_poll;
static fo_poll_t	chan_listener_poll;
static fo_poll_t	chan_connector_poll;
static fo_kqfilter_t	chan_end_kqfilter;
static fo_kqfilter_t	chan_listener_kqfilter;
static fo_kqfilter_t	chan_connector_kqfilter;
static fo_stat_t	chan_stat;
static fo_close_t	chan_end_fo_close;
static fo_close_t	chan_listener_fo_close;
static fo_close_t	chan_connector_fo_close;
static fo_fill_kinfo_t	chan_fill_kinfo;

#define	CHAN_FILEOPS(poll, kqfilter, close) {				\
	.fo_read = chan_read,						\
	.fo_write = chan_write,						\
	.fo_truncate = invfo_truncate,					\
	.fo_ioctl = chan_ioctl,						\
	.fo_poll = (poll),						\
	.fo_kqfilter = (kqfilter),					\
	.fo_stat = chan_stat,						\
	.fo_close = (close),						\
	.fo_chmod = invfo_chmod,					\
	.fo_chown = invfo_chown,					\
	.fo_sendfile = invfo_sendfile,					\
	.fo_fill_kinfo = chan_fill_kinfo,				\
	.fo_cmp = file_kcmp_generic,					\
	.fo_flags = DFLAG_PASSABLE,					\
}

/* Three kinds of DTYPE_CHANNEL file, told apart by their operations. */
static const struct fileops chan_end_ops =
    CHAN_FILEOPS(chan_end_poll, chan_end_kqfilter, chan_end_fo_close);
static const struct fileops chan_listener_ops =
    CHAN_FILEOPS(chan_listener_poll, chan_listener_kqfilter,
    chan_listener_fo_close);
static const struct fileops chan_connector_ops =
    CHAN_FILEOPS(chan_connector_poll, chan_connector_kqfilter,
    chan_connector_fo_close);

static void	chan_msgq_free(struct thread *td, struct chan_msgq *q);
static void	chan_end_release(struct thread *td, struct chan_end *ce);
static void	chan_pending_drop(struct thread *td, struct chanpair *cp);
static void	chan_listener_rele(struct chanlistener *cl);
static int	chan_ctl_shutdown(struct chan_end *ce, struct thread *td);
static void	chan_call_free(struct chan_call *cc);
static void	chan_gc_inflight_sub(struct file *fp);
static void	chan_gc_maybe(void);

/*
 * Stamps.
 */

/* What the kernel records of the sender of a message, or of a creator. */
static void
chan_stamp_fill(struct thread *td, uint64_t end, struct chan_stamp *st)
{
	struct proc *p;

	p = td->td_proc;
	memset(st, 0, sizeof(*st));
	st->cs_end = end;
	audit_token_fill(td, &st->cs_token);
	PROC_LOCK(p);
	audit_token_responsible(p, &st->cs_responsible);
	cap_authority_stamp_locked(p, &st->cs_authority);
	PROC_UNLOCK(p);
	st->cs_abi = SV_PROC_ABI(p);
}

/*
 * Deadlines (5.2).  An absolute CLOCK_MONOTONIC time; both it and
 * sbinuptime() count from boot.  A time already past still makes a wait
 * end at once; one beyond what sbintime_t holds is the latest it can.
 */
static int
chan_deadline(const struct timespec *uts, int flags, struct file *fp,
    bool *waitp, sbintime_t *sbtp)
{
	struct timespec ts;
	int error;

	*waitp = (flags & CHAN_WAIT) != 0 || (fp->f_flag & FNONBLOCK) == 0;
	*sbtp = 0;
	if (uts == NULL)
		return (0);
	/* A deadline with no wait is malformed (today's rule). */
	if (!*waitp)
		return (EINVAL);
	error = copyin(uts, &ts, sizeof(ts));
	if (error != 0)
		return (error);
	if (ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000)
		return (EINVAL);
	if (ts.tv_sec < 0)
		*sbtp = 1;
	else {
		*sbtp = tstosbt_sat(ts);
		if (*sbtp == 0)
			*sbtp = 1;	/* 0 would mean "none" to msleep_sbt() */
	}
	return (0);
}

/*
 * Whether a wait bounded by sbt would end at once: then the caller fails
 * with ETIMEDOUT without marking anyone asleep (CE_SNDWAIT, CE_RCVWAIT),
 * so the end that later makes room or queues a message calls no wakeup()
 * for a sleeper that never was (P0.5).
 */
static bool
chan_deadline_passed(sbintime_t sbt)
{

	return (sbt != 0 && sbt <= sbinuptime());
}

/*
 * One sleep under cp_mtx (or cl_mtx) for a change on chan, bounded by the
 * absolute deadline sbt (0: none).  Signals interrupt it: ERESTART for an
 * SA_RESTART handler, which re-runs the call with the same arguments and
 * so the same deadline.  The timeout is ETIMEDOUT.
 */
static int
chan_sleep(void *chan, struct mtx *mtx, const char *wmesg, sbintime_t sbt,
    uint64_t id, int kind)
{
	int error;

	if (chan_deadline_passed(sbt))
		return (ETIMEDOUT);
	SDT_PROBE2(chan, , , wait__start, id, kind);
	error = msleep_sbt(chan, mtx, PSOCK | PCATCH, wmesg, sbt, 0,
	    sbt != 0 ? C_ABSOLUTE : 0);
	SDT_PROBE3(chan, , , wait__done, id, kind, error);
	if (error == EWOULDBLOCK)
		error = ETIMEDOUT;
	return (error);
}

/*
 * Messages.
 */

/*
 * A shim message (S2-S5) carries its compat stamp between the descriptor
 * slots and the payload, in the same allocation, and is charged nothing
 * against the byte bound: the shim's depth is its bound, as dev's (13.3).
 */
CTASSERT(sizeof(struct chan_compat_stamp) % sizeof(void *) == 0);

static struct chan_kmsg *
chan_kmsg_alloc(size_t len, u_int nfds, bool compat)
{
	struct chan_kmsg *km;
	size_t extra;

	extra = compat ? sizeof(struct chan_compat_stamp) : 0;
	km = malloc(CHAN_KMSG_SIZE(len, nfds) + extra, M_CHANNEL,
	    M_WAITOK | M_ZERO);
	km->km_len = len;
	if (compat) {
		km->km_compat = (struct chan_compat_stamp *)&km->km_fds[nfds];
		km->km_data = (char *)(km->km_compat + 1);
		km->km_charge = 0;
	} else {
		km->km_data = (char *)&km->km_fds[nfds];
		km->km_charge = CHAN_KMSG_CHARGE(len, nfds);
	}
	return (km);
}

/*
 * Free one message: drop the files it still carries.  A carried end whose
 * last reference goes here frees its own queue through chan_msgq_free(),
 * which appends it to this thread's outermost free.
 */
static void
chan_kmsg_free(struct thread *td, struct chan_kmsg *km)
{
	struct chan_kfd *kf;
	u_int i;

	for (i = 0; i < km->km_nfds; i++) {
		kf = &km->km_fds[i];
		filecaps_free(&kf->kf_caps);
		if (kf->kf_fp != NULL) {
			/* Counted down before the reference goes (5.8). */
			if (km->km_inflight)
				chan_gc_inflight_sub(kf->kf_fp);
			if (km->km_unpcounted)
				(void)unp_gc_carry(kf->kf_fp, -1);
			fdrop(kf->kf_fp, td);
		}
	}
	free(km, M_CHANNEL);
}

static void
chan_msgq_free(struct thread *td, struct chan_msgq *q)
{
	struct chan_msgq local;
	struct chan_kmsg *km;
	u_int n __sdt_used;

	if (STAILQ_EMPTY(q))
		return;
	if (td->td_chan_defer != NULL) {
		if (SDT_PROBES_ENABLED()) {
			n = 0;
			STAILQ_FOREACH(km, q, km_link)
				n++;
			SDT_PROBE1(chan, , , free__defer, n);
		}
		STAILQ_CONCAT(td->td_chan_defer, q);
		return;
	}
	STAILQ_INIT(&local);
	STAILQ_CONCAT(&local, q);
	td->td_chan_defer = &local;
	while ((km = STAILQ_FIRST(&local)) != NULL) {
		STAILQ_REMOVE_HEAD(&local, km_link);
		chan_kmsg_free(td, km);
	}
	td->td_chan_defer = NULL;
}

static void
chan_kmsg_free1(struct thread *td, struct chan_kmsg *km)
{
	struct chan_msgq q;

	if (km == NULL)
		return;
	STAILQ_INIT(&q);
	STAILQ_INSERT_TAIL(&q, km, km_link);
	chan_msgq_free(td, &q);
}

/*
 * Pairs and ends.
 */

static void
chan_pair_rele(struct chanpair *cp)
{
	struct chanlistener *cl;
	int i;

	if (!refcount_release(&cp->cp_refs))
		return;
	for (i = 0; i < 2; i++) {
		KASSERT(STAILQ_EMPTY(&cp->cp_end[i].ce_rcvq),
		    ("chan_pair_rele: end %d queue not empty", i));
		KASSERT(LIST_EMPTY(&cp->cp_end[i].ce_calls),
		    ("chan_pair_rele: end %d has call records", i));
		knlist_destroy(&cp->cp_end[i].ce_sel.si_note);
	}
	SDT_PROBE2(chan, , , pair__free, cp->cp_end[0].ce_id,
	    cp->cp_end[1].ce_id);
	mtx_destroy(&cp->cp_mtx);
	cl = cp->cp_listener;
	free(cp, M_CHANNEL);
	if (cl != NULL)
		chan_listener_rele(cl);
}

/*
 * Make a pair whose ends are charged to cred, with its RLIMIT_SBSIZE rlim:
 * each end's bound is reserved with chgsbsize(), as soreserve() does
 * (ENOBUFS over the limit, as socketpair(2)).  Both ends' creator stamp
 * is the calling thread's.
 */
static int
chan_pair_alloc(struct thread *td, struct ucred *cred, rlim_t rlim,
    struct chanlistener *cl, struct chanpair **cpp)
{
	struct chanpair *cp;
	struct chan_end *ce;
	u_int hiwat;
	int error, i;

	hiwat = atomic_load_int(&chan_recvspace);
	cp = malloc(sizeof(*cp), M_CHANNEL, M_WAITOK | M_ZERO);
	mtx_init(&cp->cp_mtx, "chanpair", NULL, MTX_DEF);
	refcount_init(&cp->cp_refs, 2);
	for (i = 0; i < 2; i++) {
		ce = &cp->cp_end[i];
		ce->ce_pair = cp;
		ce->ce_peer = &cp->cp_end[1 - i];
		STAILQ_INIT(&ce->ce_rcvq);
		LIST_INIT(&ce->ce_calls);
		LIST_INIT(&ce->ce_compat.cce_waiters);
		ce->ce_rcv_hiwat = hiwat;
		ce->ce_id = atomic_fetchadd_64(&chan_next_id, 1) + 1;
		knlist_init_mtx(&ce->ce_sel.si_note, &cp->cp_mtx);
		ce->ce_gc.gn_kind = CHAN_GC_END;
	}
	for (i = 0; i < 2; i++) {
		ce = &cp->cp_end[i];
		if (!chgsbsize(cred->cr_uidinfo, &ce->ce_sbsize, hiwat, rlim)) {
			error = ENOBUFS;
			goto fail;
		}
		ce->ce_charge = crhold(cred);
		ce->ce_rlim = rlim;
		chan_stamp_fill(td, ce->ce_id, &ce->ce_creator);
#ifdef MAC
		mac_chan_init(ce);
#endif
	}
	if (cl != NULL) {
		refcount_acquire(&cl->cl_refs);
		cp->cp_listener = cl;
		cp->cp_end[0].ce_cookie = cp->cp_end[1].ce_cookie =
		    cl->cl_cookie;
	}
	*cpp = cp;
	SDT_PROBE3(chan, , , create, cp->cp_end[0].ce_id, cp->cp_end[1].ce_id,
	    cp->cp_end[0].ce_cookie);
	return (0);

fail:
	for (i = 0; i < 2; i++) {
		ce = &cp->cp_end[i];
		if (ce->ce_sbsize != 0)
			(void)chgsbsize(cred->cr_uidinfo, &ce->ce_sbsize, 0,
			    RLIM_INFINITY);
		if (ce->ce_charge != NULL)
			crfree(ce->ce_charge);
#ifdef MAC
		if (ce->ce_charge != NULL)
			mac_chan_destroy(ce);
#endif
		knlist_destroy(&ce->ce_sel.si_note);
	}
	mtx_destroy(&cp->cp_mtx);
	free(cp, M_CHANNEL);
	return (error);
}

/*
 * SIGIO to the owner of ce (FIOASYNC, fsetown(9)), as a socket's or a
 * pipe's: on a message arriving, room made in its peer, and its peer's or
 * its own end.  Called with cp_mtx held, as pipeselwakeup() calls
 * pgsigio() with the pipe mutex.
 */
static void
chan_sigio_locked(struct chan_end *ce)
{
	mtx_assert(&ce->ce_pair->cp_mtx, MA_OWNED);
	if ((ce->ce_flags & CE_ASYNC) != 0 && ce->ce_sigio != NULL)
		pgsigio(&ce->ce_sigio, SIGIO, 0);
}

/*
 * Wake every thread of ce's holders that waits on the pair: receivers of
 * ce, its own sends waiting for room in its peer (CE_SNDWAIT on the peer)
 * and its async requests waiting for room in ce, and its callers.  Called
 * when ce or its peer dies, is shut down or revoked.
 */
static void
chan_end_wake_locked(struct chan_end *ce)
{
	struct chan_end *peer = ce->ce_peer;
	struct chan_compat_waiter *cw;
	struct chan_call *cc;

	mtx_assert(&ce->ce_pair->cp_mtx, MA_OWNED);
	if ((ce->ce_flags & (CE_RCVWAIT | CE_SNDWAIT)) != 0) {
		ce->ce_flags &= ~(CE_RCVWAIT | CE_SNDWAIT);
		wakeup(&ce->ce_rcvq);
		wakeup(&ce->ce_rcv_hiwat);
	}
	if ((peer->ce_flags & CE_SNDWAIT) != 0) {
		peer->ce_flags &= ~CE_SNDWAIT;
		wakeup(&peer->ce_rcv_hiwat);
	}
	/* Callers waiting on ce's records for replies from its peer. */
	LIST_FOREACH(cc, &ce->ce_calls, cc_elink)
		if (cc->cc_state == CC_WAITING)
			wakeup(cc);
	/* And the shim's callers (S2-S5). */
	LIST_FOREACH(cw, &ce->ce_compat.cce_waiters, cw_link)
		wakeup(cw);
	selwakeuppri(&ce->ce_sel, PSOCK);
	KNOTE_LOCKED(&ce->ce_sel.si_note, 0);
	chan_sigio_locked(ce);
}

/*
 * The end can carry nothing more: refused with ECONNRESET (EPERM when
 * revoked) for send and call, and for receive once its queue is empty.
 */
static int
chan_end_dead_error(const struct chan_end *ce)
{
	if ((ce->ce_flags & CE_REVOKED) != 0)
		return (EPERM);
	if ((ce->ce_flags & (CE_PEER_CLOSED | CE_SHUTDOWN)) != 0)
		return (ECONNRESET);
	return (0);
}

/*
 * Detach ce's state for freeing: its queue and the replies of its call
 * records.  Records owned by a thread are left on that thread's list,
 * marked CC_DEAD, holding the pair; async records are freed here.
 */
static void
chan_end_detach_locked(struct chan_end *ce, struct chan_msgq *freeq,
    struct chan_calls *freecalls)
{
	struct chan_call *cc, *tcc;

	mtx_assert(&ce->ce_pair->cp_mtx, MA_OWNED);
	STAILQ_CONCAT(freeq, &ce->ce_rcvq);
	ce->ce_rcv_msgs = 0;
	ce->ce_compat.cce_msgs = 0;
	ce->ce_rcv_bytes = 0;
	/* The records' replies go too. */
	LIST_FOREACH_SAFE(cc, &ce->ce_calls, cc_elink, tcc) {
		LIST_REMOVE(cc, cc_elink);
		if (cc->cc_reply != NULL) {
			STAILQ_INSERT_TAIL(freeq, cc->cc_reply, km_link);
			cc->cc_reply = NULL;
		}
		/* The end's bound goes with it (ce_rcv_bytes is zeroed). */
		cc->cc_charged = 0;
		cc->cc_flags &= ~CC_REPLYCHG;
		if (cc->cc_td != NULL) {
			cc->cc_state = CC_DEAD;
			/* A WAITING owner wakes and finds it dead. */
			wakeup(cc);
		} else {
			/* Freed by the caller, with no lock held. */
			LIST_INSERT_HEAD(freecalls, cc, cc_elink);
		}
	}
}

/*
 * The end is gone: its file's last close, or a pending server end freed
 * by its listener or its client.  Messages it held are freed in this
 * thread; its peer sees ECONNRESET once its own queue is drained.
 */
static void
chan_end_release(struct thread *td, struct chan_end *ce)
{
	struct chanpair *cp;
	struct chan_end *peer;
	struct chan_msgq freeq;
	struct chan_calls freecalls;
	struct chan_call *cc;

	cp = ce->ce_pair;
	peer = ce->ce_peer;
	STAILQ_INIT(&freeq);
	LIST_INIT(&freecalls);
	mtx_lock(&cp->cp_mtx);
	KASSERT((ce->ce_flags & CE_CLOSED) == 0,
	    ("chan_end_release: end %ju closed twice", (uintmax_t)ce->ce_id));
	KASSERT((ce->ce_flags & CE_RCVBUSY) == 0,
	    ("chan_end_release: end %ju has a receiver", (uintmax_t)ce->ce_id));
	ce->ce_flags |= CE_CLOSED;
	chan_end_detach_locked(ce, &freeq, &freecalls);
	KASSERT(atomic_load_int(&ce->ce_gc.gn_inflight) == 0,
	    ("chan_end_release: end %ju still counted by the collector",
	    (uintmax_t)ce->ce_id));
	if ((peer->ce_flags & CE_CLOSED) == 0) {
		peer->ce_flags |= CE_PEER_CLOSED;
		SDT_PROBE1(chan, , , peer__close, peer->ce_id);
		chan_end_wake_locked(peer);
	}
	seldrain(&ce->ce_sel);
	mtx_unlock(&cp->cp_mtx);

	funsetown(&ce->ce_sigio);
	(void)chgsbsize(ce->ce_charge->cr_uidinfo, &ce->ce_sbsize, 0,
	    RLIM_INFINITY);
#ifdef MAC
	/* The label leaves any policy list before the pair can go (5.9). */
	mac_chan_destroy(ce);
#endif
	crfree(ce->ce_charge);
	ce->ce_charge = NULL;
	SDT_PROBE1(chan, , , end__free, ce->ce_id);
	chan_msgq_free(td, &freeq);
	while ((cc = LIST_FIRST(&freecalls)) != NULL) {
		LIST_REMOVE(cc, cc_elink);
		chan_call_free(cc);
	}
	chan_pair_rele(cp);
	/* Its queue may have been all that held a cycle's last link. */
	chan_gc_maybe();
}

void
chan_end_revoke(struct chan_end *ce)
{
	struct chanpair *cp;

	cp = ce->ce_pair;
	mtx_lock(&cp->cp_mtx);
	if ((ce->ce_flags & (CE_CLOSED | CE_REVOKED)) == 0) {
		ce->ce_flags |= CE_REVOKED;
		SDT_PROBE1(chan, , , revoke, ce->ce_id);
		chan_end_wake_locked(ce);
		/*
		 * The peer sees the end gone: its sends and calls give
		 * ECONNRESET, what it holds stays readable, and its filters
		 * report EV_EOF (5.9: nothing is delivered after it).
		 */
		if ((ce->ce_peer->ce_flags & CE_CLOSED) == 0) {
			ce->ce_peer->ce_flags |= CE_PEER_CLOSED;
			SDT_PROBE1(chan, , , peer__close, ce->ce_peer->ce_id);
			chan_end_wake_locked(ce->ce_peer);
		}
	}
	mtx_unlock(&cp->cp_mtx);
}

/*
 * Files.
 */

struct chan_end *
chan_file_end(struct file *fp)
{
	if (fp->f_type != DTYPE_CHANNEL || fp->f_ops != &chan_end_ops)
		return (NULL);
	return (fp->f_data);
}

bool
chan_file_is_connector(struct file *fp)
{
	return (fp->f_type == DTYPE_CHANNEL && fp->f_ops == &chan_connector_ops);
}

static int
chan_fget(struct thread *td, int fd, const cap_rights_t *rights,
    const struct fileops *ops, struct file **fpp)
{
	struct file *fp;
	int error;

	error = fget(td, fd, rights, &fp);
	if (error != 0)
		return (error);
	if (fp->f_type != DTYPE_CHANNEL || fp->f_ops != ops) {
		fdrop(fp, td);
		return (EINVAL);
	}
	*fpp = fp;
	return (0);
}

#ifdef CHAN_TEST_HOOKS
/*
 * Test hooks (options CHAN_TEST_HOOKS, a test kernel only: a row of the
 * test-kernel option ledger, sys/conf/test-options, which names this
 * marker and the chan_test_ symbol prefix).  Writing a descriptor number
 * of the writing process to debug.chan.test_revoke revokes that end, as a
 * policy would (chan_end_revoke()); a nonzero debug.chan.test_refuse_recv
 * makes every receive check of a carried descriptor refuse with EACCES, at
 * the place of mac_file_check_receive().  Neither costs an unhooked kernel
 * anything: neither exists there.
 */
static const char chan_test_marker[] __used =
    "@(#)5BSD CHAN_TEST_HOOKS test kernel: not for publication";

static int chan_test_refuse_recv;

static int
chan_test_revoke_sysctl(SYSCTL_HANDLER_ARGS)
{
	struct file *fp;
	int error, fd;

	fd = -1;
	error = sysctl_handle_int(oidp, &fd, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	error = chan_fget(curthread, fd, &cap_no_rights, &chan_end_ops, &fp);
	if (error != 0)
		return (error);
	chan_end_revoke(fp->f_data);
	fdrop(fp, curthread);
	return (0);
}

static SYSCTL_NODE(_debug, OID_AUTO, chan, CTLFLAG_RW | CTLFLAG_MPSAFE, 0,
    "channel(4) test hooks: never on a published kernel");
SYSCTL_PROC(_debug_chan, OID_AUTO, test_revoke,
    CTLTYPE_INT | CTLFLAG_WR | CTLFLAG_MPSAFE, NULL, 0,
    chan_test_revoke_sysctl, "I",
    "Revoke the channel end of this descriptor of the writing process");
SYSCTL_INT(_debug_chan, OID_AUTO, test_refuse_recv, CTLFLAG_RW,
    &chan_test_refuse_recv, 0,
    "Refuse every receive check of a carried descriptor (EACCES)");

/*
 * Holds (S6, 5.8b).  Writing 1 to debug.chan.test_hold_recv arms the
 * receive hold: the next receive of a message carrying ends or listeners
 * stops after it has taken the message off its queue and before it
 * installs the descriptors (the collector held off), until
 * debug.chan.test_hold_release is written.  Writing 1 to
 * debug.chan.test_gc_hold arms the pass hold: the next collector pass with
 * channel candidates left after its restore rounds stops between restore
 * and re-check (UNP_LINK dropped, chan_gc_lock exclusive), until
 * debug.chan.test_gc_release is written.  A write of
 * debug.chan.test_hold_wait or debug.chan.test_gc_wait sleeps
 * (interruptibly) until its hold has stopped something.  An unarmed hold
 * point reads one word.
 */
struct chan_test_hold {
	int		th_armed;	/* (atomic) */
	bool		th_held;	/* (chan_test_hold_mtx) */
	const char	*th_wmesg;
};
static struct mtx chan_test_hold_mtx;
MTX_SYSINIT(chan_test_hold, &chan_test_hold_mtx, "chan test hold", MTX_DEF);
static struct chan_test_hold chan_test_recv_hold = { .th_wmesg = "chanhold" };
static struct chan_test_hold chan_test_gc_hold = { .th_wmesg = "changchd" };

static void
chan_test_hold(struct chan_test_hold *th)
{
	if (atomic_load_int(&th->th_armed) == 0)
		return;
	mtx_lock(&chan_test_hold_mtx);
	if (atomic_load_int(&th->th_armed) == 0) {
		mtx_unlock(&chan_test_hold_mtx);
		return;
	}
	atomic_store_int(&th->th_armed, 0);
	th->th_held = true;
	wakeup(&th->th_held);
	while (th->th_held)
		mtx_sleep(&th->th_held, &chan_test_hold_mtx, 0, th->th_wmesg,
		    0);
	mtx_unlock(&chan_test_hold_mtx);
}

static void
chan_test_hold_recv(void)
{
	chan_test_hold(&chan_test_recv_hold);
}

static int
chan_test_hold_sysctl(SYSCTL_HANDLER_ARGS)
{
	struct chan_test_hold *th = arg1;
	int error, v;

	v = 0;
	error = sysctl_handle_int(oidp, &v, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	mtx_lock(&chan_test_hold_mtx);
	switch (arg2) {
	case 0:		/* arm */
		atomic_store_int(&th->th_armed, v != 0);
		break;
	case 1:		/* wait until it holds */
		while (!th->th_held && error == 0)
			error = mtx_sleep(&th->th_held, &chan_test_hold_mtx,
			    PCATCH, "chanhwt", 0);
		break;
	case 2:		/* release */
		th->th_held = false;
		wakeup(&th->th_held);
		break;
	}
	mtx_unlock(&chan_test_hold_mtx);
	return (error);
}
SYSCTL_PROC(_debug_chan, OID_AUTO, test_hold_recv,
    CTLTYPE_INT | CTLFLAG_WR | CTLFLAG_MPSAFE, &chan_test_recv_hold, 0,
    chan_test_hold_sysctl, "I",
    "Arm the hold of the next receive carrying ends");
SYSCTL_PROC(_debug_chan, OID_AUTO, test_hold_wait,
    CTLTYPE_INT | CTLFLAG_WR | CTLFLAG_MPSAFE, &chan_test_recv_hold, 1,
    chan_test_hold_sysctl, "I",
    "Wait until a receive is held");
SYSCTL_PROC(_debug_chan, OID_AUTO, test_hold_release,
    CTLTYPE_INT | CTLFLAG_WR | CTLFLAG_MPSAFE, &chan_test_recv_hold, 2,
    chan_test_hold_sysctl, "I",
    "Release the held receive");
SYSCTL_PROC(_debug_chan, OID_AUTO, test_gc_hold,
    CTLTYPE_INT | CTLFLAG_WR | CTLFLAG_MPSAFE, &chan_test_gc_hold, 0,
    chan_test_hold_sysctl, "I",
    "Arm the hold of the next collector pass with channel candidates");
SYSCTL_PROC(_debug_chan, OID_AUTO, test_gc_wait,
    CTLTYPE_INT | CTLFLAG_WR | CTLFLAG_MPSAFE, &chan_test_gc_hold, 1,
    chan_test_hold_sysctl, "I",
    "Wait until a collector pass is held");
SYSCTL_PROC(_debug_chan, OID_AUTO, test_gc_release,
    CTLTYPE_INT | CTLFLAG_WR | CTLFLAG_MPSAFE, &chan_test_gc_hold, 2,
    chan_test_hold_sysctl, "I",
    "Release the held collector pass");
#endif

/*
 * The channel side of the cycle collector (5.8, 5.8b).  An end can be
 * carried in a message, so ends can be referenced only from each other's
 * queues (A sent over A, B over B, both descriptors closed): nothing else
 * can reach them, nothing frees them.  Channels can also travel in unix(4)
 * messages and carry unix sockets, so a cycle can cross kinds.  One
 * collector judges both: unp_gc() (uipc_usrreq.c), upstream's count
 * algorithm with channel ends and listeners as a second kind of node.
 *
 * Counts: every end and listener has a node (chan_gcnode).  gn_inflight
 * counts the queued messages of either kind that carry its file; a node
 * whose count is nonzero is on chan_gc_inflight.  A channel send raises
 * the counts of what it carries with chan_gc_lock held shared, in its
 * commit (chan_gc_inflight_add()); a unix(4) send raises them with UNP_LINK
 * held for write (chan_gc_carry()).  A channel receive of a message that
 * carries ends or listeners holds chan_gc_lock shared from its reservation
 * of descriptor slots until the files are installed, so a pass, which
 * holds it exclusive, never sees a channel message between its queue and
 * the receiver's table (S6 F2).  A count falls with no lock, just before
 * its reference goes: a file then only looks held for a moment.  The
 * counts of unix sockets that channel messages carry are unp_msgcount's,
 * raised by chan_send_build() and lowered at install or free
 * (km_unpcounted).
 *
 * A pass (unp_gc()): with chan_gc_lock exclusive and UNP_LINK read held,
 * every node on the in-flight list is held with a file reference for the
 * whole pass, so a concurrent free (a pending connection dropped by its
 * client, a parked record freed at thread exit) never frees a node the
 * pass looks at.  A held node is a candidate when the pass's reference
 * and the messages are all it has (f_count read first, then gn_inflight:
 * a count falling between the reads can only make it look more held).
 * Candidates' queues are scanned (an end's queue and its records' replies,
 * a listener's pending connections' queues) to subtract the references
 * found in them; a candidate left with references is reachable and adds
 * them back, until nothing changes.  What is left is re-checked, detached
 * with chan_gc_lock still exclusive and freed with no lock held, which
 * closes the files it carries.
 *
 * Lock order: chan_gc_lock, the descriptor table lock, UNP_LINK, then
 * chan_sysroute_mtx, a listener's cl_mtx, a pair's cp_mtx (the pass, and the
 * system route's bind as it moves lines, take a pending connection's cp_mtx
 * under its listener's cl_mtx), chan_gc_list_mtx.
 *
 * Triggers, no timer (unp_gc_schedule(), coalesced): a close(2) of a
 * channel descriptor after closef() has dropped its reference
 * (chan_gc_closed()), an end's last close, and a process's exit after its
 * descriptor table is gone (chan_gc_exit()), each only while channel nodes
 * are in flight; and unix(4)'s own.
 */
static struct sx chan_gc_lock;
SX_SYSINIT(chan_gc_lock, &chan_gc_lock, "chan gc");
static struct mtx chan_gc_list_mtx;
MTX_SYSINIT(chan_gc_list, &chan_gc_list_mtx, "chan gc list", MTX_DEF);
static TAILQ_HEAD(, chan_gcnode) chan_gc_inflight =
    TAILQ_HEAD_INITIALIZER(chan_gc_inflight);
static u_int chan_gc_inflight_total;	/* (atomic) */

SYSCTL_UINT(_kern_ipc_chan, OID_AUTO, inflight, CTLFLAG_RD,
    &chan_gc_inflight_total, 0,
    "Ends and listeners carried in queued messages of either kind");

/* The node of a file that can travel and own a queue, or NULL. */
static struct chan_gcnode *
chan_gc_node(struct file *fp)
{
	if (fp->f_type != DTYPE_CHANNEL)
		return (NULL);
	if (fp->f_ops == &chan_end_ops)
		return (&((struct chan_end *)fp->f_data)->ce_gc);
	if (fp->f_ops == &chan_listener_ops)
		return (&((struct chanlistener *)fp->f_data)->cl_gc);
	return (NULL);
}

static struct chan_end *
chan_gc_end(struct chan_gcnode *gn)
{
	MPASS(gn->gn_kind == CHAN_GC_END);
	return (__containerof(gn, struct chan_end, ce_gc));
}

static struct chanlistener *
chan_gc_listener(struct chan_gcnode *gn)
{
	MPASS(gn->gn_kind == CHAN_GC_LISTENER);
	return (__containerof(gn, struct chanlistener, cl_gc));
}

bool
chan_gc_due(void)
{
	return (atomic_load_int(&chan_gc_inflight_total) != 0);
}

/* Ask for a pass if channel nodes are in flight (coalesced). */
static void
chan_gc_maybe(void)
{
	if (chan_gc_due())
		unp_gc_schedule();
}

void
chan_gc_exit(void)
{
	chan_gc_maybe();
}

void
chan_gc_closed(void)
{
	chan_gc_maybe();
}

/* One more queued message carries gn's file. */
static void
chan_gc_node_add(struct chan_gcnode *gn)
{
	atomic_add_int(&chan_gc_inflight_total, 1);
	if (atomic_fetchadd_int(&gn->gn_inflight, 1) == 0) {
		mtx_lock(&chan_gc_list_mtx);
		if (!gn->gn_listed) {
			TAILQ_INSERT_TAIL(&chan_gc_inflight, gn, gn_link);
			gn->gn_listed = true;
		}
		mtx_unlock(&chan_gc_list_mtx);
	}
}

/* One queued message fewer carries gn's file (before its reference goes). */
static void
chan_gc_node_sub(struct chan_gcnode *gn)
{
	MPASS(atomic_load_int(&gn->gn_inflight) > 0);
	if (atomic_fetchadd_int(&gn->gn_inflight, -1) == 1) {
		mtx_lock(&chan_gc_list_mtx);
		if (gn->gn_listed && atomic_load_int(&gn->gn_inflight) == 0) {
			TAILQ_REMOVE(&chan_gc_inflight, gn, gn_link);
			gn->gn_listed = false;
		}
		mtx_unlock(&chan_gc_list_mtx);
	}
	atomic_subtract_int(&chan_gc_inflight_total, 1);
}

/* The message's carried ends and listeners are queued: chan_gc_lock shared. */
static void
chan_gc_inflight_add(struct chan_kmsg *km)
{
	struct chan_gcnode *gn;
	u_int i;

	if (km->km_nchan == 0)
		return;
	sx_assert(&chan_gc_lock, SA_SLOCKED);
	km->km_inflight = true;
	for (i = 0; i < km->km_nfds; i++)
		if (km->km_fds[i].kf_fp != NULL &&
		    (gn = chan_gc_node(km->km_fds[i].kf_fp)) != NULL)
			chan_gc_node_add(gn);
}

/* One carried file leaves a channel message (installed or to be dropped). */
static void
chan_gc_inflight_sub(struct file *fp)
{
	struct chan_gcnode *gn;

	if ((gn = chan_gc_node(fp)) != NULL)
		chan_gc_node_sub(gn);
}

/*
 * A unix(4) message carries fp (internalized, +1) or no longer
 * (externalized or discarded, -1), with UNP_LINK held for write.
 */
bool
chan_gc_carry(struct file *fp, int delta)
{
	struct chan_gcnode *gn;

	if ((gn = chan_gc_node(fp)) == NULL)
		return (false);
	if (delta > 0)
		chan_gc_node_add(gn);
	else
		chan_gc_node_sub(gn);
	return (true);
}

/* Raise (+1) or lower (-1) the unp_msgcount of the sockets km carries. */
static void
chan_kmsg_unpcount(struct chan_kmsg *km, int delta)
{
	u_int i;
	bool any;

	any = false;
	for (i = 0; i < km->km_nfds; i++)
		if (km->km_fds[i].kf_fp != NULL &&
		    unp_gc_carry(km->km_fds[i].kf_fp, delta))
			any = true;
	km->km_unpcounted = delta > 0 && any;
}

/* A pass: the nodes it holds, and what it detaches to free. */
struct chan_gcpass {
	u_int		cg_cap;		/* room in cg_nodes */
	u_int		cg_n;		/* held */
	u_int		cg_ndead;	/* candidates not found reachable */
	u_int		cg_ndispose;	/* passed the re-check */
	struct chan_msgq cg_freeq;
	struct chan_calls cg_freecalls;
	TAILQ_HEAD(, chan_end) cg_pendq;
	struct chan_gcnode *cg_nodes[];
};

struct chan_gcpass *
chan_gc_pass_alloc(void)
{
	struct chan_gcpass *cg;
	struct chan_gcnode *gn;
	u_int n;

	n = 0;
	mtx_lock(&chan_gc_list_mtx);
	TAILQ_FOREACH(gn, &chan_gc_inflight, gn_link)
		n++;
	mtx_unlock(&chan_gc_list_mtx);
	cg = malloc(sizeof(*cg) + n * sizeof(cg->cg_nodes[0]), M_TEMP,
	    M_WAITOK | M_ZERO);
	cg->cg_cap = n;
	STAILQ_INIT(&cg->cg_freeq);
	LIST_INIT(&cg->cg_freecalls);
	TAILQ_INIT(&cg->cg_pendq);
	return (cg);
}

void
chan_gc_pass_free(struct chan_gcpass *cg)
{
	MPASS(cg->cg_n == 0);
	free(cg, M_TEMP);
}

void
chan_gc_pass_lock(void)
{
	sx_xlock(&chan_gc_lock);
}

void
chan_gc_pass_unlock(void)
{
	sx_xunlock(&chan_gc_lock);
}

/* Whether a held node has nothing but the pass and messages. */
static bool
chan_gc_unheld(struct chan_gcnode *gn)
{
	u_int f;

	/* f_count first: a count falling in between only adds a holder. */
	f = atomic_load_acq_int(&gn->gn_file->f_count);
	return (f - 1 == atomic_load_int(&gn->gn_inflight));
}

/*
 * With chan_gc_lock exclusive and UNP_LINK read held, so that no count of
 * either kind can rise: hold every node in flight for the whole pass and
 * choose the candidates.  EAGAIN if the list outgrew the allocation.
 */
int
chan_gc_pass_hold(struct chan_gcpass *cg)
{
	struct chan_gcnode *gn;
	u_int i, n;

	sx_assert(&chan_gc_lock, SA_XLOCKED);
	mtx_lock(&chan_gc_list_mtx);
	n = 0;
	TAILQ_FOREACH(gn, &chan_gc_inflight, gn_link)
		n++;
	if (n > cg->cg_cap) {
		mtx_unlock(&chan_gc_list_mtx);
		return (EAGAIN);
	}
	TAILQ_FOREACH(gn, &chan_gc_inflight, gn_link) {
		/* A file whose count is zero is being closed: not held. */
		if (gn->gn_file != NULL &&
		    refcount_acquire_if_not_zero(&gn->gn_file->f_count))
			cg->cg_nodes[cg->cg_n++] = gn;
	}
	mtx_unlock(&chan_gc_list_mtx);
	for (i = 0; i < cg->cg_n; i++) {
		gn = cg->cg_nodes[i];
		MPASS(!gn->gn_dead && !gn->gn_dispose);
		if (chan_gc_unheld(gn)) {
			gn->gn_dead = true;
			gn->gn_gcrefs = atomic_load_int(&gn->gn_inflight);
			cg->cg_ndead++;
		}
	}
	SDT_PROBE2(chan, , , gc__pass, cg->cg_n, cg->cg_ndead);
	return (0);
}

/* The op of a scan on a carried file: a dead channel node's gcrefs. */
bool
chan_gc_ref(struct file *fp, int delta)
{
	struct chan_gcnode *gn;

	/* Only a held node can be dead; other nodes' flags stay clear. */
	if ((gn = chan_gc_node(fp)) == NULL || !gn->gn_dead)
		return (false);
	gn->gn_gcrefs += delta;
	return (true);
}

/* Apply op to each file that ce's queue and its records' replies carry. */
static void
chan_gc_scan_end(struct chan_end *ce, void (*op)(struct file *))
{
	struct chan_kmsg *km;
	struct chan_call *cc;
	u_int i;

	mtx_lock(&ce->ce_pair->cp_mtx);
	STAILQ_FOREACH(km, &ce->ce_rcvq, km_link)
		for (i = 0; i < km->km_nfds; i++)
			if (km->km_fds[i].kf_fp != NULL)
				op(km->km_fds[i].kf_fp);
	LIST_FOREACH(cc, &ce->ce_calls, cc_elink) {
		if ((km = cc->cc_reply) == NULL)
			continue;
		for (i = 0; i < km->km_nfds; i++)
			if (km->km_fds[i].kf_fp != NULL)
				op(km->km_fds[i].kf_fp);
	}
	mtx_unlock(&ce->ce_pair->cp_mtx);
}

/* Scan what a node's queues carry; a listener's are its pending ends'. */
static void
chan_gc_scan_node(struct chan_gcnode *gn, void (*op)(struct file *))
{
	struct chanlistener *cl;
	struct chan_end *ce;

	if (gn->gn_kind == CHAN_GC_END) {
		chan_gc_scan_end(chan_gc_end(gn), op);
		return;
	}
	/* The pending list cannot change under cl_mtx (step 5a). */
	cl = chan_gc_listener(gn);
	mtx_lock(&cl->cl_mtx);
	TAILQ_FOREACH(ce, &cl->cl_pending, ce_plink)
		chan_gc_scan_end(ce, op);
	mtx_unlock(&cl->cl_mtx);
}

/* Remove the references the candidates' queues hold. */
void
chan_gc_pass_scan(struct chan_gcpass *cg, void (*op)(struct file *))
{
	u_int i;

	for (i = 0; i < cg->cg_n; i++)
		if (cg->cg_nodes[i]->gn_dead)
			chan_gc_scan_node(cg->cg_nodes[i], op);
}

/* One round: a candidate with references left is reachable. */
void
chan_gc_pass_restore(struct chan_gcpass *cg, void (*op)(struct file *))
{
	struct chan_gcnode *gn;
	u_int i;

	for (i = 0; i < cg->cg_n; i++) {
		gn = cg->cg_nodes[i];
		if (!gn->gn_dead || gn->gn_gcrefs <= 0)
			continue;
		gn->gn_dead = false;
		MPASS(cg->cg_ndead > 0);
		cg->cg_ndead--;
		chan_gc_scan_node(gn, op);
	}
}

u_int
chan_gc_pass_ndead(const struct chan_gcpass *cg)
{
	return (cg->cg_ndead);
}

/*
 * With UNP_LINK read held again: a candidate left is collected only if
 * still nothing but the pass and messages hold it.  Every flag is cleared.
 */
void
chan_gc_pass_recheck(struct chan_gcpass *cg)
{
	struct chan_gcnode *gn;
	u_int i;

	sx_assert(&chan_gc_lock, SA_XLOCKED);
	for (i = 0; i < cg->cg_n; i++) {
		gn = cg->cg_nodes[i];
		if (gn->gn_dead && chan_gc_unheld(gn)) {
			gn->gn_dispose = true;
			cg->cg_ndispose++;
		}
		gn->gn_dead = false;
	}
	cg->cg_ndead = 0;
}

/* With chan_gc_lock still exclusive: detach what is collected. */
void
chan_gc_pass_detach(struct chan_gcpass *cg)
{
	struct chan_gcnode *gn;
	struct chanlistener *cl;
	struct chan_end *ce;
	u_int i;

	sx_assert(&chan_gc_lock, SA_XLOCKED);
	for (i = 0; i < cg->cg_n; i++) {
		gn = cg->cg_nodes[i];
		if (!gn->gn_dispose)
			continue;
		if (gn->gn_kind == CHAN_GC_LISTENER) {
			cl = chan_gc_listener(gn);
			SDT_PROBE1(chan, , , gc__free, cl->cl_id);
			/* No accept can come: its connections go. */
			mtx_lock(&cl->cl_mtx);
			TAILQ_FOREACH(ce, &cl->cl_pending, ce_plink)
				ce->ce_listener = NULL;
			TAILQ_CONCAT(&cg->cg_pendq, &cl->cl_pending, ce_plink);
			cl->cl_npending = 0;
			cl->cl_nboot = 0;
			if ((cl->cl_flags & CL_CONWAIT) != 0) {
				cl->cl_flags &= ~CL_CONWAIT;
				wakeup(&cl->cl_npending);
			}
			mtx_unlock(&cl->cl_mtx);
			continue;
		}
		ce = chan_gc_end(gn);
		SDT_PROBE1(chan, , , gc__free, ce->ce_id);
		mtx_lock(&ce->ce_pair->cp_mtx);
		if ((ce->ce_flags & CE_CLOSED) == 0) {
			chan_end_detach_locked(ce, &cg->cg_freeq,
			    &cg->cg_freecalls);
			if ((ce->ce_peer->ce_flags & CE_CLOSED) == 0) {
				ce->ce_peer->ce_flags |= CE_PEER_CLOSED;
				SDT_PROBE1(chan, , , peer__close,
				    ce->ce_peer->ce_id);
				chan_end_wake_locked(ce->ce_peer);
			}
		}
		mtx_unlock(&ce->ce_pair->cp_mtx);
	}
}

/* With no lock held: free what was detached, then drop the holds. */
void
chan_gc_pass_done(struct thread *td, struct chan_gcpass *cg)
{
	struct chan_gcnode *gn;
	struct chan_end *ce;
	struct chan_call *cc;
	u_int i;

	while ((ce = TAILQ_FIRST(&cg->cg_pendq)) != NULL) {
		TAILQ_REMOVE(&cg->cg_pendq, ce, ce_plink);
		chan_end_release(td, ce);
	}
	chan_msgq_free(td, &cg->cg_freeq);
	while ((cc = LIST_FIRST(&cg->cg_freecalls)) != NULL) {
		LIST_REMOVE(cc, cc_elink);
		chan_call_free(cc);
	}
	for (i = 0; i < cg->cg_n; i++) {
		gn = cg->cg_nodes[i];
		gn->gn_dead = false;
		gn->gn_dispose = false;
		fdrop(gn->gn_file, td);
	}
	SDT_PROBE1(chan, , , gc__done, cg->cg_ndispose);
	cg->cg_n = 0;
	chan_gc_pass_free(cg);
}

/*
 * Between restore and re-check, with UNP_LINK dropped and chan_gc_lock
 * exclusive: the test kernel's pass hold stops here (a pass with channel
 * candidates left only).
 */
void
chan_gc_pass_gap(struct chan_gcpass *cg __unused)
{
#ifdef CHAN_TEST_HOOKS
	if (cg->cg_ndead > 0)
		chan_test_hold(&chan_test_gc_hold);
#endif
}

/*
 * O_* falloc_caps() flags and FNONBLOCK of the CHAN_* descriptor flags;
 * extra names the operation flags the call also takes (CHAN_WAIT for
 * chan_connect(2) and chan_accept(2)).  Any other bit is EINVAL.
 */
static int
chan_fdflags(int flags, int extra, int *oflagsp, int *fflagsp)
{
	if ((flags & ~(CHAN_CLOEXEC | CHAN_CLOFORK | CHAN_NONBLOCK | extra)) !=
	    0)
		return (EINVAL);
	*oflagsp = ((flags & CHAN_CLOEXEC) != 0 ? O_CLOEXEC : 0) |
	    ((flags & CHAN_CLOFORK) != 0 ? O_CLOFORK : 0);
	*fflagsp = FREAD | FWRITE |
	    ((flags & CHAN_NONBLOCK) != 0 ? FNONBLOCK : 0);
	return (0);
}

static int
chan_read(struct file *fp __unused, struct uio *uio __unused,
    struct ucred *cred __unused, int flags __unused,
    struct thread *td __unused)
{
	return (EOPNOTSUPP);
}

static int
chan_write(struct file *fp __unused, struct uio *uio __unused,
    struct ucred *cred __unused, int flags __unused,
    struct thread *td __unused)
{
	return (EOPNOTSUPP);
}

/*
 * FIONBIO is what fcntl(F_SETFL) asks of every file and is kept in f_flag.
 * On an end, FIOASYNC with FIOSETOWN and FIOGETOWN (fcntl(F_SETOWN),
 * O_ASYNC) send SIGIO as a socket does (chan_sigio_locked()); a listener
 * or connector refuses FIOASYNC (ENOTTY), so fcntl(2) leaves O_ASYNC
 * clear, as for a device without it.  FIONREAD is the payload length of
 * the message at the head of an end's queue.
 */
static int
chan_ioctl(struct file *fp, u_long com, void *data,
    struct ucred *active_cred __unused, struct thread *td)
{
	struct chan_end *ce;
	struct chan_kmsg *km;
#ifdef MAC
	int error;
#endif

	ce = chan_file_end(fp);
	/*
	 * The mac_capability(4) channel commands (S2-S5), only on the ends
	 * of a pair kern_chan_pair_compat() made: any other end keeps
	 * dev's ENOTTY, so its holders' CAP_SEND, CAP_RECV and
	 * CAP_SHUTDOWN limits and its charge stand (13.1).
	 */
	if (ce != NULL && chan_compat_ioctl_cmd(com)) {
		if (!ce->ce_pair->cp_compat)
			return (ENOTTY);
		return (chan_compat_ioctl(fp, ce, com, data, td));
	}
#ifdef MAC
	/* Every other command of an end, as chan_ctl(2) (13, D-S2.1). */
	if (ce != NULL) {
		error = mac_chan_check_ctl(td->td_ucred, ce);
		if (error != 0)
			return (error);
	}
#endif
	switch (com) {
	case FIONBIO:
		return (0);
	case FIOASYNC:
		if (ce == NULL)
			return (*(int *)data != 0 ? ENOTTY : 0);
		mtx_lock(&ce->ce_pair->cp_mtx);
		if (*(int *)data != 0)
			ce->ce_flags |= CE_ASYNC;
		else
			ce->ce_flags &= ~CE_ASYNC;
		mtx_unlock(&ce->ce_pair->cp_mtx);
		return (0);
	case FIOSETOWN:
		if (ce == NULL)
			return (ENOTTY);
		return (fsetown(*(int *)data, &ce->ce_sigio));
	case FIOGETOWN:
		if (ce == NULL)
			return (ENOTTY);
		*(int *)data = fgetown(&ce->ce_sigio);
		return (0);
	case FIONREAD:
		if (ce == NULL)
			return (ENOTTY);
		mtx_lock(&ce->ce_pair->cp_mtx);
		km = STAILQ_FIRST(&ce->ce_rcvq);
		*(int *)data = km != NULL ? (int)km->km_len : 0;
		mtx_unlock(&ce->ce_pair->cp_mtx);
		return (0);
	}
	return (ENOTTY);
}

/*
 * Whether x's queue takes a message of this charge now; an empty queue
 * always takes one.  Writability (poll, EVFILT_WRITE) asks for room for the
 * largest message, so that any send then succeeds.
 */
static bool
chan_room(const struct chan_end *x, u_int charge)
{
	/* A revoked end takes nothing more; its peer sees it gone. */
	if ((x->ce_flags & CE_REVOKED) != 0)
		return (false);
	return (STAILQ_EMPTY(&x->ce_rcvq) ||
	    x->ce_rcv_bytes + charge <= x->ce_rcv_hiwat);
}

/*
 * The shim (S2-S5): the ops mac_capability(4) registers, and the depth a
 * shim send meets, the channel service's queue_depth + tx_limit (13.3).
 * Written once, at that module's load, before any shim end exists.
 */
static const struct chan_compat_ops *chan_compat_ops;

static bool
chan_compat_room(const struct chan_end *x)
{
	return ((x->ce_flags & CE_REVOKED) == 0 &&
	    (chan_compat_ops == NULL ||
	    x->ce_compat.cce_msgs < chan_compat_ops->cco_queue_depth +
	    chan_compat_ops->cco_tx_limit));
}

/*
 * Writability (poll, EVFILT_WRITE) asks for room for the largest native
 * message; on a compat pair also for the shim's depth, so a shim send
 * refused with EAGAIN is never followed by a writable event before one
 * drains.
 */
static bool
chan_writable(const struct chan_end *x)
{
	return (chan_room(x, CHAN_MAX_CHARGE) &&
	    (!x->ce_pair->cp_compat || chan_compat_room(x)));
}

static bool
chan_end_dead(const struct chan_end *ce)
{
	return ((ce->ce_flags &
	    (CE_PEER_CLOSED | CE_SHUTDOWN | CE_REVOKED)) != 0);
}

static int
chan_end_poll(struct file *fp, int events, struct ucred *active_cred __unused,
    struct thread *td)
{
	struct chan_end *ce;
	int revents;

	ce = fp->f_data;
	revents = 0;
	mtx_lock(&ce->ce_pair->cp_mtx);
	if ((events & (POLLIN | POLLRDNORM)) != 0 &&
	    !STAILQ_EMPTY(&ce->ce_rcvq) && (ce->ce_flags & CE_REVOKED) == 0)
		revents |= events & (POLLIN | POLLRDNORM);
	if (chan_end_dead(ce))
		revents |= POLLHUP;
	else if ((events & (POLLOUT | POLLWRNORM)) != 0 &&
	    chan_writable(ce->ce_peer))
		revents |= events & (POLLOUT | POLLWRNORM);
	if (revents == 0 && (events &
	    (POLLIN | POLLRDNORM | POLLOUT | POLLWRNORM)) != 0)
		selrecord(td, &ce->ce_sel);
	mtx_unlock(&ce->ce_pair->cp_mtx);
	return (revents);
}

static void
filt_chandetach(struct knote *kn)
{
	struct chan_end *ce = kn->kn_hook;

	knlist_remove(&ce->ce_sel.si_note, kn, 0);
}

/*
 * EV_EOF with the errno a call would give: ECONNRESET once the peer is
 * gone or the end shut down, EPERM once revoked.
 */
static void
filt_chaneof(struct knote *kn, const struct chan_end *ce)
{
	kn->kn_flags |= EV_EOF;
	kn->kn_fflags = (ce->ce_flags & CE_REVOKED) != 0 ? EPERM : ECONNRESET;
}

static int
filt_chanread(struct knote *kn, long hint __unused)
{
	struct chan_end *ce = kn->kn_hook;

	mtx_assert(&ce->ce_pair->cp_mtx, MA_OWNED);
	kn->kn_data = (ce->ce_flags & CE_REVOKED) != 0 ? 0 : ce->ce_rcv_msgs;
	if (chan_end_dead(ce)) {
		filt_chaneof(kn, ce);
		return (1);
	}
	return (kn->kn_data > 0);
}

static int
filt_chanwrite(struct knote *kn, long hint __unused)
{
	struct chan_end *ce = kn->kn_hook;
	const struct chan_end *peer = ce->ce_peer;

	mtx_assert(&ce->ce_pair->cp_mtx, MA_OWNED);
	if (chan_end_dead(ce)) {
		kn->kn_data = 0;
		filt_chaneof(kn, ce);
		return (1);
	}
	kn->kn_data = peer->ce_rcv_bytes < peer->ce_rcv_hiwat ?
	    peer->ce_rcv_hiwat - peer->ce_rcv_bytes : 0;
	return (chan_writable(peer));
}

static const struct filterops chan_rfiltops = {
	.f_isfd = 1,
	.f_detach = filt_chandetach,
	.f_event = filt_chanread,
};

static const struct filterops chan_wfiltops = {
	.f_isfd = 1,
	.f_detach = filt_chandetach,
	.f_event = filt_chanwrite,
};

static int
chan_end_kqfilter(struct file *fp, struct knote *kn)
{
	struct chan_end *ce;

	ce = fp->f_data;
	switch (kn->kn_filter) {
	case EVFILT_READ:
		kn->kn_fop = &chan_rfiltops;
		break;
	case EVFILT_WRITE:
		kn->kn_fop = &chan_wfiltops;
		break;
	default:
		return (EINVAL);
	}
	kn->kn_hook = ce;
	knlist_add(&ce->ce_sel.si_note, kn, 0);
	return (0);
}

/*
 * As a mac_capability(4) channel instance: a regular file whose size is
 * the number of messages queued (a listener's: connections pending).
 */
static int
chan_stat(struct file *fp, struct stat *sb, struct ucred *active_cred __unused)
{
	struct chan_end *ce;
	struct chanlistener *cl;

	memset(sb, 0, sizeof(*sb));
	sb->st_mode = S_IFREG | S_IRWXU;
	if ((ce = chan_file_end(fp)) != NULL)
		sb->st_size = atomic_load_int(&ce->ce_rcv_msgs);
	else {
		cl = fp->f_data;
		sb->st_size = fp->f_ops == &chan_listener_ops ?
		    atomic_load_int(&cl->cl_npending) : 0;
	}
	return (0);
}

static int
chan_end_fo_close(struct file *fp, struct thread *td)
{
	struct chan_end *ce;

	/* closef_nothread() (unix(4) discards) passes no thread. */
	if (td == NULL)
		td = curthread;
	ce = fp->f_data;
	fp->f_ops = &badfileops;
	fp->f_data = NULL;
	/*
	 * A client end whose connection was not accepted takes the server
	 * end off its listener first.
	 */
	if ((ce->ce_pair->cp_listener != NULL || ce->ce_pair->cp_sysroute) &&
	    ce == &ce->ce_pair->cp_end[0])
		chan_pending_drop(td, ce->ce_pair);
	chan_end_release(td, ce);
	return (0);
}

static void
chan_info_fill_end(struct chan_end *ce, struct chan_info *ci)
{
	struct chan_end *peer;

	mtx_assert(&ce->ce_pair->cp_mtx, MA_OWNED);
	peer = ce->ce_peer;
	memset(ci, 0, sizeof(*ci));
	ci->ci_end = ce->ce_id;
	ci->ci_peer_end = peer->ce_id;
	ci->ci_cookie = ce->ce_cookie;
	ci->ci_kind = CHAN_END;
	if ((ce->ce_flags & CE_REVOKED) != 0)
		ci->ci_state = CHAN_S_REVOKED;
	else if ((ce->ce_flags & CE_SHUTDOWN) != 0)
		ci->ci_state = CHAN_S_SHUTDOWN;
	else if ((ce->ce_flags & CE_PEER_CLOSED) != 0)
		ci->ci_state = CHAN_S_PEER_CLOSED;
	else
		ci->ci_state = CHAN_S_CONNECTED;
	if ((ce->ce_flags & CE_BOOTSTRAP) != 0)
		ci->ci_flags |= CHAN_IF_BOOTSTRAP;
	ci->ci_rcv_msgs = ce->ce_rcv_msgs;
	ci->ci_rcv_bytes = ce->ce_rcv_bytes;
	ci->ci_rcv_hiwat = ce->ce_rcv_hiwat;
	ci->ci_peer_space = peer->ce_rcv_bytes < peer->ce_rcv_hiwat ?
	    peer->ce_rcv_hiwat - peer->ce_rcv_bytes : 0;
	ci->ci_peer = peer->ce_creator;
}

static void
chan_info_fill_listener(struct file *fp, struct chanlistener *cl,
    struct chan_info *ci)
{
	mtx_assert(&cl->cl_mtx, MA_OWNED);
	memset(ci, 0, sizeof(*ci));
	ci->ci_end = cl->cl_id;
	ci->ci_cookie = cl->cl_cookie;
	ci->ci_kind = fp->f_ops == &chan_listener_ops ? CHAN_LISTENER :
	    CHAN_CONNECTOR;
	ci->ci_state = (cl->cl_flags & CL_DEAD) != 0 ? CHAN_S_DEAD :
	    (cl->cl_flags & CL_SHUTDOWN) != 0 ? CHAN_S_SHUTDOWN :
	    CHAN_S_LISTENING;
	ci->ci_pending = cl->cl_npending;
	ci->ci_peer = cl->cl_creator;
}

static int
chan_fill_kinfo(struct file *fp, struct kinfo_file *kif,
    struct filedesc *fdp __unused)
{
	struct chan_info ci;
	struct chan_end *ce;
	struct chanlistener *cl;

	kif->kf_type = KF_TYPE_CHANNEL;
	if ((ce = chan_file_end(fp)) != NULL) {
		mtx_lock(&ce->ce_pair->cp_mtx);
		chan_info_fill_end(ce, &ci);
		mtx_unlock(&ce->ce_pair->cp_mtx);
	} else {
		cl = fp->f_data;
		mtx_lock(&cl->cl_mtx);
		chan_info_fill_listener(fp, cl, &ci);
		mtx_unlock(&cl->cl_mtx);
	}
	kif->kf_un.kf_channel.kf_chan_end = ci.ci_end;
	kif->kf_un.kf_channel.kf_chan_peer_end = ci.ci_peer_end;
	kif->kf_un.kf_channel.kf_chan_cookie = ci.ci_cookie;
	kif->kf_un.kf_channel.kf_chan_kind = ci.ci_kind;
	kif->kf_un.kf_channel.kf_chan_state = ci.ci_state;
	kif->kf_un.kf_channel.kf_chan_peer_pid =
	    audit_token_to_pid(&ci.ci_peer.cs_token);
	kif->kf_un.kf_channel.kf_chan_rcv_msgs = ci.ci_rcv_msgs;
	kif->kf_un.kf_channel.kf_chan_rcv_bytes = ci.ci_rcv_bytes;
	kif->kf_un.kf_channel.kf_chan_rcv_hiwat = ci.ci_rcv_hiwat;
	kif->kf_un.kf_channel.kf_chan_pending = ci.ci_pending;
	return (0);
}

/*
 * chan_pair(2).
 */

/*
 * The credential and RLIMIT_SBSIZE a new pair is charged to (5.3): the
 * caller's; or, with a charge descriptor, that of the client whose route
 * connection the descriptor is: the server side of a bootstrap connection
 * the caller accepted (CHAN_IF_BOOTSTRAP), anything else EPERM.
 */
static int
chan_pair_charge(struct thread *td, int charge_fd, struct ucred **credp,
    rlim_t *rlimp)
{
	struct file *fp;
	struct chan_end *ce, *client;
	int error;

	if (charge_fd == -1) {
		*credp = crhold(td->td_ucred);
		*rlimp = lim_cur(td, RLIMIT_SBSIZE);
		return (0);
	}
	error = chan_fget(td, charge_fd, &cap_no_rights, &chan_end_ops, &fp);
	if (error != 0)
		return (error == EINVAL ? EPERM : error);
	ce = fp->f_data;
	client = ce->ce_peer;
	mtx_lock(&ce->ce_pair->cp_mtx);
	if ((ce->ce_flags & CE_BOOTSTRAP) == 0)
		error = EPERM;
	else if ((client->ce_flags & CE_CLOSED) != 0)
		error = ECONNRESET;
	else {
		*credp = crhold(client->ce_charge);
		*rlimp = client->ce_rlim;
	}
	mtx_unlock(&ce->ce_pair->cp_mtx);
	fdrop(fp, td);
	return (error);
}

static int
kern_chan_pair_common(struct thread *td, int *fds, int flags, int charge_fd,
    bool compat)
{
	struct chanpair *cp;
	struct file *fp1, *fp2;
	struct ucred *cred;
	rlim_t rlim;
	int error, fflags, oflags;

	error = chan_fdflags(flags, 0, &oflags, &fflags);
	if (error != 0)
		return (error);
#ifdef MAC
	error = mac_chan_check_create(td->td_ucred);
	if (error != 0)
		return (error);
#endif
	/*
	 * mac_capability_channel_create(2) (S2-S5): dev never refused a
	 * pair for RLIMIT_SBSIZE; the reservation is counted, never refused
	 * (13.3).
	 */
	if (compat) {
		cred = crhold(td->td_ucred);
		rlim = RLIM_INFINITY;
	} else {
		error = chan_pair_charge(td, charge_fd, &cred, &rlim);
		if (error != 0)
			return (error);
	}
	error = chan_pair_alloc(td, cred, rlim, NULL, &cp);
	crfree(cred);
	if (error != 0)
		return (error);
	/* Set before either file is published, never changed. */
	cp->cp_compat = compat;
	/*
	 * Both descriptors first, as kern_socketpair(): the first file is
	 * held until the second is allocated, so a failure closes it by
	 * its file (fdclose()), never by a number another thread may reuse.
	 */
	error = falloc_caps(td, &fp1, &fds[0], oflags, NULL);
	if (error != 0)
		goto free;
	error = falloc_caps(td, &fp2, &fds[1], oflags, NULL);
	if (error != 0) {
		fdclose(td, fp1, fds[0]);
		fdrop(fp1, td);
		goto free;
	}
	cp->cp_end[0].ce_gc.gn_file = fp1;
	cp->cp_end[1].ce_gc.gn_file = fp2;
	finit(fp1, fflags, DTYPE_CHANNEL, &cp->cp_end[0], &chan_end_ops);
	finit(fp2, fflags, DTYPE_CHANNEL, &cp->cp_end[1], &chan_end_ops);
	fdrop(fp1, td);
	fdrop(fp2, td);
	return (0);
free:
	chan_end_release(td, &cp->cp_end[0]);
	chan_end_release(td, &cp->cp_end[1]);
	return (error);
}

int
kern_chan_pair_compat(struct thread *td, int *fds)
{
	return (kern_chan_pair_common(td, fds, 0, -1, true));
}

int
sys_chan_pair(struct thread *td, struct chan_pair_args *uap)
{
	int error, fds[2];

	AUDIT_ARG_FFLAGS(uap->flags);
	error = kern_chan_pair_common(td, fds, uap->flags, uap->charge_fd,
	    false);
	if (error != 0)
		return (error);
	error = copyout(fds, uap->fds, sizeof(fds));
	if (error != 0) {
		(void)kern_close(td, fds[0]);
		(void)kern_close(td, fds[1]);
	}
	return (error);
}

/*
 * Listeners and connectors.
 */

/*
 * The system route (5.6.3): the default route of every process in prison0
 * other than PID 1 that has no route installed (cap_process(2)).  The
 * rendezvous, chan_sysroute_cl, is a listener with no file, made at boot:
 * before the first bind, lines connected through the route wait on it.
 * CHAN_CTL_BIND_SYSTEM moves them to the bound listener, where later lines
 * go directly.  Once that listener's file is closed (CL_DEAD), lines get
 * ECONNRESET until another bind.  chan_sysroute_mtx comes before any
 * listener's cl_mtx; it covers chan_sysroute_bound and every move of a
 * pending line from one listener to another.
 */
static struct mtx chan_sysroute_mtx;
MTX_SYSINIT(chan_sysroute, &chan_sysroute_mtx, "chan sysroute", MTX_DEF);
static struct chanlistener chan_sysroute_cl;
static struct chanlistener *chan_sysroute_bound;	/* referenced */
/*
 * Whether the system route is the default of this boot (coordinator
 * decision, design 15): set once, by PID 1's first non-test issuer
 * (cap_authority), which Capsule creates before it starts SwitchBoard, and
 * never cleared.  Before it, a boot can never bind the route (stock init,
 * a test-local SwitchBoard), and a process with nothing installed has no
 * route, as on dev.
 */
static int chan_sysroute_armed;		/* (a) */
SYSCTL_INT(_kern_ipc_chan, OID_AUTO, sysroute_armed, CTLFLAG_RD,
    &chan_sysroute_armed, 0,
    "The system route is the default route (PID 1 created an issuer)");

void
chan_sysroute_arm(void)
{
	if (atomic_cmpset_rel_int(&chan_sysroute_armed, 0, 1))
		SDT_PROBE0(chan, , , arm);
}

bool
chan_sysroute_is_armed(void)
{
	return (atomic_load_acq_int(&chan_sysroute_armed) != 0);
}

static void
chan_sysroute_init(void *arg __unused)
{
	struct chanlistener *cl = &chan_sysroute_cl;

	mtx_init(&cl->cl_mtx, "chan rendezvous", NULL, MTX_DEF);
	refcount_init(&cl->cl_refs, 1);		/* never released */
	TAILQ_INIT(&cl->cl_pending);
	cl->cl_backlog = 1;	/* route connections are outside it */
	cl->cl_id = atomic_fetchadd_64(&chan_next_id, 1) + 1;
	knlist_init_mtx(&cl->cl_sel.si_note, &cl->cl_mtx);
	knlist_init_mtx(&cl->cl_csel.si_note, &cl->cl_mtx);
	cl->cl_gc.gn_kind = CHAN_GC_LISTENER;
}
SYSINIT(chan_sysroute, SI_SUB_LOCK, SI_ORDER_ANY, chan_sysroute_init, NULL);

static int
sysctl_chan_sysroute_queued(SYSCTL_HANDLER_ARGS)
{
	u_int n;

	mtx_lock(&chan_sysroute_cl.cl_mtx);
	n = chan_sysroute_cl.cl_npending;
	mtx_unlock(&chan_sysroute_cl.cl_mtx);
	return (sysctl_handle_int(oidp, &n, 0, req));
}
SYSCTL_PROC(_kern_ipc_chan, OID_AUTO, sysroute_queued,
    CTLTYPE_UINT | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0,
    sysctl_chan_sysroute_queued, "IU",
    "Lines connected through the system route before its first bind");

static int
sysctl_chan_sysroute_bound(SYSCTL_HANDLER_ARGS)
{
	struct chanlistener *cl;
	uint64_t id;

	id = 0;
	mtx_lock(&chan_sysroute_mtx);
	if ((cl = chan_sysroute_bound) != NULL) {
		mtx_lock(&cl->cl_mtx);
		if ((cl->cl_flags & (CL_DEAD | CL_SHUTDOWN)) == 0)
			id = cl->cl_id;
		mtx_unlock(&cl->cl_mtx);
	}
	mtx_unlock(&chan_sysroute_mtx);
	return (sysctl_handle_64(oidp, &id, 0, req));
}
SYSCTL_PROC(_kern_ipc_chan, OID_AUTO, sysroute_bound,
    CTLTYPE_U64 | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0,
    sysctl_chan_sysroute_bound, "QU",
    "Id of the listener bound as the system route, 0 for none");

/* Connections waiting on cl that count against its backlog (5.3). */
static u_int
chan_backlog_used(const struct chanlistener *cl)
{
	mtx_assert(&cl->cl_mtx, MA_OWNED);
	return (cl->cl_npending - cl->cl_nboot);
}

/*
 * Queue a connection's server end on a live listener.  A process's own
 * line is outside the backlog: there is at most one per process and route
 * (5.3).
 */
static void
chan_pending_insert_locked(struct chanlistener *cl, struct chan_end *server)
{
	mtx_assert(&cl->cl_mtx, MA_OWNED);
	server->ce_listener = cl;
	TAILQ_INSERT_TAIL(&cl->cl_pending, server, ce_plink);
	cl->cl_npending++;
	if (server->ce_pair->cp_bootstrap)
		cl->cl_nboot++;
	if ((cl->cl_flags & CL_ACCWAIT) != 0) {
		cl->cl_flags &= ~CL_ACCWAIT;
		wakeup(&cl->cl_pending);
	}
	selwakeuppri(&cl->cl_sel, PSOCK);
	KNOTE_LOCKED(&cl->cl_sel.si_note, 0);
	KNOTE_LOCKED(&cl->cl_csel.si_note, 0);
}

/* Take a pending server end off its listener: accepted, or its client gone. */
static void
chan_pending_remove_locked(struct chanlistener *cl, struct chan_end *server)
{
	mtx_assert(&cl->cl_mtx, MA_OWNED);
	MPASS(server->ce_listener == cl);
	TAILQ_REMOVE(&cl->cl_pending, server, ce_plink);
	server->ce_listener = NULL;
	cl->cl_npending--;
	if (server->ce_pair->cp_bootstrap)
		cl->cl_nboot--;
	if ((cl->cl_flags & CL_CONWAIT) != 0) {
		cl->cl_flags &= ~CL_CONWAIT;
		wakeup(&cl->cl_npending);
	}
	KNOTE_LOCKED(&cl->cl_csel.si_note, 0);
}

static void
chan_listener_rele(struct chanlistener *cl)
{
	if (!refcount_release(&cl->cl_refs))
		return;
	KASSERT(TAILQ_EMPTY(&cl->cl_pending),
	    ("chan_listener_rele: pending connections"));
	KASSERT(atomic_load_int(&cl->cl_gc.gn_inflight) == 0 &&
	    !cl->cl_gc.gn_listed,
	    ("chan_listener_rele: listener still in flight"));
	knlist_destroy(&cl->cl_sel.si_note);
	knlist_destroy(&cl->cl_csel.si_note);
	mtx_destroy(&cl->cl_mtx);
	free(cl, M_CHANNEL);
}

int
sys_chan_listen(struct thread *td, struct chan_listen_args *uap)
{
	struct chanlistener *cl;
	struct file *lfp, *cfp;
	u_int maxconn;
	int backlog, error, fds[2], fflags, oflags;

	AUDIT_ARG_FFLAGS(uap->flags);
	error = chan_fdflags(uap->flags, 0, &oflags, &fflags);
	if (error != 0)
		return (error);
#ifdef MAC
	error = mac_chan_check_create(td->td_ucred);
	if (error != 0)
		return (error);
#endif
	/* As listen(2): kern.ipc.somaxconn bounds the backlog. */
	CURVNET_SET(TD_TO_VNET(td));
	maxconn = somaxconn_get();
	CURVNET_RESTORE();
	backlog = uap->backlog;
	if (backlog < 0 || (u_int)backlog > maxconn)
		backlog = maxconn;
	cl = malloc(sizeof(*cl), M_CHANNEL, M_WAITOK | M_ZERO);
	mtx_init(&cl->cl_mtx, "chanlistener", NULL, MTX_DEF);
	refcount_init(&cl->cl_refs, 2);
	TAILQ_INIT(&cl->cl_pending);
	/* A backlog of 0 still admits one connection, as listen(2). */
	cl->cl_backlog = MAX(backlog, 1);
	cl->cl_cookie = uap->cookie;
	cl->cl_id = atomic_fetchadd_64(&chan_next_id, 1) + 1;
	chan_stamp_fill(td, cl->cl_id, &cl->cl_creator);
	knlist_init_mtx(&cl->cl_sel.si_note, &cl->cl_mtx);
	knlist_init_mtx(&cl->cl_csel.si_note, &cl->cl_mtx);
	cl->cl_gc.gn_kind = CHAN_GC_LISTENER;

	error = falloc_caps(td, &lfp, &fds[0], oflags, NULL);
	if (error != 0) {
		refcount_release(&cl->cl_refs);
		chan_listener_rele(cl);
		return (error);
	}
	cl->cl_gc.gn_file = lfp;
	finit(lfp, fflags, DTYPE_CHANNEL, cl, &chan_listener_ops);
	error = falloc_caps(td, &cfp, &fds[1], oflags, NULL);
	if (error != 0) {
		chan_listener_rele(cl);	/* the connector's reference */
		fdclose(td, lfp, fds[0]);
		fdrop(lfp, td);
		return (error);
	}
	finit(cfp, fflags, DTYPE_CHANNEL, cl, &chan_connector_ops);
	SDT_PROBE3(chan, , , create, cl->cl_id, 0, cl->cl_cookie);
	error = copyout(fds, uap->fds, sizeof(fds));
	if (error != 0) {
		fdclose(td, lfp, fds[0]);
		fdclose(td, cfp, fds[1]);
	}
	fdrop(cfp, td);
	fdrop(lfp, td);
	return (error);
}

/*
 * The listener's file is closed: connectors and new connections see
 * ECONNRESET, and connections it had not accepted are freed (their
 * clients see ECONNRESET).
 */
static int
chan_listener_fo_close(struct file *fp, struct thread *td)
{
	struct chanlistener *cl;
	struct chan_end *ce;
	TAILQ_HEAD(, chan_end) pending;

	/* closef_nothread() (unix(4) discards) passes no thread. */
	if (td == NULL)
		td = curthread;
	cl = fp->f_data;
	fp->f_ops = &badfileops;
	fp->f_data = NULL;
	TAILQ_INIT(&pending);
	mtx_lock(&cl->cl_mtx);
	cl->cl_flags |= CL_DEAD;
	TAILQ_CONCAT(&pending, &cl->cl_pending, ce_plink);
	TAILQ_FOREACH(ce, &pending, ce_plink)
		ce->ce_listener = NULL;
	cl->cl_npending = 0;
	cl->cl_nboot = 0;
	/* The system route has no listener now (5.6.3): its lines go. */
	if ((cl->cl_flags & CL_SYSROUTE) != 0)
		SDT_PROBE1(chan, , , unbind, cl->cl_id);
	if ((cl->cl_flags & (CL_ACCWAIT | CL_CONWAIT)) != 0) {
		cl->cl_flags &= ~(CL_ACCWAIT | CL_CONWAIT);
		wakeup(&cl->cl_pending);
		wakeup(&cl->cl_npending);
	}
	seldrain(&cl->cl_sel);
	selwakeuppri(&cl->cl_csel, PSOCK);
	KNOTE_LOCKED(&cl->cl_csel.si_note, 0);
	mtx_unlock(&cl->cl_mtx);
	while ((ce = TAILQ_FIRST(&pending)) != NULL) {
		TAILQ_REMOVE(&pending, ce, ce_plink);
		chan_end_release(td, ce);
	}
	chan_listener_rele(cl);
	return (0);
}

static int
chan_connector_fo_close(struct file *fp, struct thread *td __unused)
{
	struct chanlistener *cl;

	cl = fp->f_data;
	fp->f_ops = &badfileops;
	fp->f_data = NULL;
	chan_listener_rele(cl);
	return (0);
}

static int
chan_listener_poll(struct file *fp, int events,
    struct ucred *active_cred __unused, struct thread *td)
{
	struct chanlistener *cl;
	int revents;

	cl = fp->f_data;
	revents = 0;
	mtx_lock(&cl->cl_mtx);
	if ((events & (POLLIN | POLLRDNORM)) != 0 &&
	    (cl->cl_npending > 0 || (cl->cl_flags & CL_SHUTDOWN) != 0))
		revents |= events & (POLLIN | POLLRDNORM);
	if (revents == 0 && (events & (POLLIN | POLLRDNORM)) != 0)
		selrecord(td, &cl->cl_sel);
	mtx_unlock(&cl->cl_mtx);
	return (revents);
}

static int
chan_connector_poll(struct file *fp, int events,
    struct ucred *active_cred __unused, struct thread *td)
{
	struct chanlistener *cl;
	int revents;

	cl = fp->f_data;
	revents = 0;
	mtx_lock(&cl->cl_mtx);
	if ((cl->cl_flags & (CL_DEAD | CL_SHUTDOWN)) != 0)
		revents |= POLLHUP;
	else if ((events & (POLLOUT | POLLWRNORM)) != 0 &&
	    chan_backlog_used(cl) < cl->cl_backlog)
		revents |= events & (POLLOUT | POLLWRNORM);
	else if ((events & (POLLOUT | POLLWRNORM)) != 0)
		selrecord(td, &cl->cl_csel);
	mtx_unlock(&cl->cl_mtx);
	return (revents);
}

static void
filt_chanldetach(struct knote *kn)
{
	struct chanlistener *cl = kn->kn_hook;

	knlist_remove(&cl->cl_sel.si_note, kn, 0);
}

static int
filt_chanlread(struct knote *kn, long hint __unused)
{
	struct chanlistener *cl = kn->kn_hook;

	mtx_assert(&cl->cl_mtx, MA_OWNED);
	kn->kn_data = cl->cl_npending;
	if ((cl->cl_flags & CL_SHUTDOWN) != 0) {
		kn->kn_flags |= EV_EOF;
		kn->kn_fflags = ECONNABORTED;
		return (1);
	}
	return (kn->kn_data > 0);
}

static void
filt_chancdetach(struct knote *kn)
{
	struct chanlistener *cl = kn->kn_hook;

	knlist_remove(&cl->cl_csel.si_note, kn, 0);
}

/* A connector is writable while its listener has room for a connection. */
static int
filt_chancwrite(struct knote *kn, long hint __unused)
{
	struct chanlistener *cl = kn->kn_hook;

	mtx_assert(&cl->cl_mtx, MA_OWNED);
	if ((cl->cl_flags & (CL_DEAD | CL_SHUTDOWN)) != 0) {
		kn->kn_flags |= EV_EOF;
		kn->kn_fflags = ECONNRESET;
		kn->kn_data = 0;
		return (1);
	}
	kn->kn_data = cl->cl_backlog - chan_backlog_used(cl);
	return (kn->kn_data > 0);
}

static const struct filterops chan_lfiltops = {
	.f_isfd = 1,
	.f_detach = filt_chanldetach,
	.f_event = filt_chanlread,
};

static const struct filterops chan_cfiltops = {
	.f_isfd = 1,
	.f_detach = filt_chancdetach,
	.f_event = filt_chancwrite,
};

static int
chan_listener_kqfilter(struct file *fp, struct knote *kn)
{
	struct chanlistener *cl;

	cl = fp->f_data;
	if (kn->kn_filter != EVFILT_READ)
		return (EINVAL);
	kn->kn_fop = &chan_lfiltops;
	kn->kn_hook = cl;
	knlist_add(&cl->cl_sel.si_note, kn, 0);
	return (0);
}

static int
chan_connector_kqfilter(struct file *fp, struct knote *kn)
{
	struct chanlistener *cl;

	cl = fp->f_data;
	if (kn->kn_filter != EVFILT_WRITE)
		return (EINVAL);
	kn->kn_fop = &chan_cfiltops;
	kn->kn_hook = cl;
	knlist_add(&cl->cl_csel.si_note, kn, 0);
	return (0);
}

/*
 * chan_connect(2): a new pair, both ends charged to the caller (5.3); the
 * client end is returned, the server end waits on the listener for
 * chan_accept(2).  A full listener (backlog pending) gives EAGAIN, or is
 * waited for with CHAN_WAIT (5.3); a dead listener gives ECONNRESET.
 */
int
sys_chan_connect(struct thread *td, struct chan_connect_args *uap)
{
	struct chanlistener *cl;
	struct chanpair *cp;
	struct chan_end *server;
	struct file *cfp, *fp;
	int error, fd, fflags, oflags;

	AUDIT_ARG_FD(uap->connector);
	AUDIT_ARG_FFLAGS(uap->flags);
	error = chan_fdflags(uap->flags, CHAN_WAIT, &oflags, &fflags);
	if (error != 0)
		return (error);
	error = chan_fget(td, uap->connector, &cap_connect_rights,
	    &chan_connector_ops, &cfp);
	if (error != 0)
		return (error);
	cl = cfp->f_data;
#ifdef MAC
	error = mac_chan_check_connect(td->td_ucred, cl);
	if (error != 0)
		goto out;
#endif
	error = chan_pair_alloc(td, td->td_ucred, lim_cur(td, RLIMIT_SBSIZE),
	    cl, &cp);
	if (error != 0)
		goto out;
	server = &cp->cp_end[1];
	error = falloc_caps(td, &fp, &fd, oflags, NULL);
	if (error != 0) {
		chan_end_release(td, &cp->cp_end[0]);
		chan_end_release(td, server);
		goto out;
	}
	mtx_lock(&cl->cl_mtx);
	for (;;) {
		if ((cl->cl_flags & (CL_DEAD | CL_SHUTDOWN)) != 0) {
			error = ECONNRESET;
			break;
		}
		if (chan_backlog_used(cl) < cl->cl_backlog)
			break;
		if ((uap->flags & CHAN_WAIT) == 0) {
			error = EAGAIN;
			break;
		}
		cl->cl_flags |= CL_CONWAIT;
		error = chan_sleep(&cl->cl_npending, &cl->cl_mtx, "chancon", 0,
		    cl->cl_id, 'n');
		if (error != 0)
			break;
	}
	if (error == 0)
		chan_pending_insert_locked(cl, server);
	mtx_unlock(&cl->cl_mtx);
	if (error != 0) {
		fdclose(td, fp, fd);
		fdrop(fp, td);
		chan_end_release(td, &cp->cp_end[0]);
		chan_end_release(td, server);
		goto out;
	}
	SDT_PROBE2(chan, , , connect, cl->cl_id, cp->cp_end[0].ce_id);
	cp->cp_end[0].ce_gc.gn_file = fp;
	finit(fp, fflags, DTYPE_CHANNEL, &cp->cp_end[0], &chan_end_ops);
	fdrop(fp, td);
	td->td_retval[0] = fd;
out:
	fdrop(cfp, td);
	return (error);
}

/*
 * The client end of a connection its listener has not accepted goes away:
 * the server end is taken off the listener and freed with it.  The caller
 * has released the client end; cl_mtx decides who frees the server end.
 */
static void
chan_pending_drop(struct thread *td, struct chanpair *cp)
{
	struct chanlistener *cl;
	struct chan_end *server;
	bool mine;

	server = &cp->cp_end[1];
	mine = false;
	if (!cp->cp_sysroute) {
		cl = cp->cp_listener;
		mtx_lock(&cl->cl_mtx);
		if (server->ce_listener != NULL) {
			chan_pending_remove_locked(cl, server);
			mine = true;
		}
		mtx_unlock(&cl->cl_mtx);
	} else {
		/*
		 * A system-route line (5.6.3) waits only on the rendezvous or
		 * on the bound listener: it moves from one to the other, and
		 * a bind that replaces the bound listener drops the lines
		 * still pending on it, only under chan_sysroute_mtx.  So
		 * either stays allocated while that is held (the bound one is
		 * referenced until the next bind).  Otherwise only an accept,
		 * its listener's close or the collector clears the pointer,
		 * under the listener's lock.
		 */
		mtx_lock(&chan_sysroute_mtx);
		cl = atomic_load_ptr(&server->ce_listener);
		KASSERT(cl == NULL || cl == &chan_sysroute_cl ||
		    cl == chan_sysroute_bound,
		    ("chan_pending_drop: system-route line %ju on listener %p, "
		    "neither the rendezvous nor the bound one",
		    (uintmax_t)server->ce_id, cl));
		if (cl != NULL) {
			mtx_lock(&cl->cl_mtx);
			if (server->ce_listener == cl) {
				chan_pending_remove_locked(cl, server);
				mine = true;
			}
			mtx_unlock(&cl->cl_mtx);
		}
		mtx_unlock(&chan_sysroute_mtx);
	}
	if (mine)
		chan_end_release(td, server);
}

int
sys_chan_accept(struct thread *td, struct chan_accept_args *uap)
{
	struct chanlistener *cl;
	struct chan_end *server;
	struct chan_info ci;
	struct file *fp, *lfp;
	int error, fd, fflags, oflags;

	AUDIT_ARG_FD(uap->listener);
	AUDIT_ARG_FFLAGS(uap->flags);
	error = chan_fdflags(uap->flags, CHAN_WAIT, &oflags, &fflags);
	if (error != 0)
		return (error);
	error = chan_fget(td, uap->listener, &cap_accept_rights,
	    &chan_listener_ops, &lfp);
	if (error != 0)
		return (error);
	cl = lfp->f_data;
#ifdef MAC
	error = mac_chan_check_accept(td->td_ucred, cl);
	if (error != 0)
		goto out;
#endif
	error = falloc_caps(td, &fp, &fd, oflags, NULL);
	if (error != 0)
		goto out;
	server = NULL;
	mtx_lock(&cl->cl_mtx);
	for (;;) {
		server = TAILQ_FIRST(&cl->cl_pending);
		if (server != NULL)
			break;
		/* As accept(2) after shutdown(2) on a listening socket. */
		if ((cl->cl_flags & CL_SHUTDOWN) != 0) {
			error = ECONNABORTED;
			break;
		}
		if ((lfp->f_flag & FNONBLOCK) != 0 &&
		    (uap->flags & CHAN_WAIT) == 0) {
			error = EAGAIN;
			break;
		}
		cl->cl_flags |= CL_ACCWAIT;
		error = chan_sleep(&cl->cl_pending, &cl->cl_mtx, "chanacc", 0,
		    cl->cl_id, 'a');
		if (error != 0)
			break;
	}
	if (server != NULL)
		chan_pending_remove_locked(cl, server);
	mtx_unlock(&cl->cl_mtx);
	if (error != 0) {
		fdclose(td, fp, fd);
		fdrop(fp, td);
		goto out;
	}
	mtx_lock(&server->ce_pair->cp_mtx);
	chan_info_fill_end(server, &ci);
	mtx_unlock(&server->ce_pair->cp_mtx);
	server->ce_gc.gn_file = fp;
	finit(fp, fflags, DTYPE_CHANNEL, server, &chan_end_ops);
	SDT_PROBE2(chan, , , accept, cl->cl_id, server->ce_id);
	if (uap->peer != NULL) {
		error = copyout(&ci, uap->peer, sizeof(ci));
		if (error != 0) {
			fdclose(td, fp, fd);
			fdrop(fp, td);
			goto out;
		}
	}
	fdrop(fp, td);
	td->td_retval[0] = fd;
out:
	fdrop(lfp, td);
	return (error);
}

/*
 * A process's own line and the system route (5.6.1, 5.6.3).
 */

/*
 * Connect a line for td's process: through the connector cfp (a route
 * installed with cap_process(2) SET) or, cfp NULL, through the system
 * route.  Both ends are charged to the process (5.3); the server end,
 * CE_BOOTSTRAP, waits outside the backlog for an accept.  The client end's
 * file is returned with one reference, installed nowhere.
 */
static int
chan_line_connect(struct thread *td, struct file *cfp, struct file **fpp)
{
	struct chanlistener *cl;
	struct chanpair *cp;
	struct chan_end *server;
	struct file *fp;
	int error;

	cl = cfp != NULL ? cfp->f_data : NULL;
#ifdef MAC
	/*
	 * A policy sees the listener the line would reach now: the bound
	 * one, else the rendezvous (held, so that it stays allocated while
	 * the hook runs with no lock).  A bind between the hook and the
	 * insertion below moves the line to the listener it binds.
	 */
	if (cl == NULL) {
		struct chanlistener *target;

		mtx_lock(&chan_sysroute_mtx);
		target = chan_sysroute_bound != NULL ? chan_sysroute_bound :
		    &chan_sysroute_cl;
		refcount_acquire(&target->cl_refs);
		mtx_unlock(&chan_sysroute_mtx);
		error = mac_chan_check_connect(td->td_ucred, target);
		chan_listener_rele(target);
	} else
		error = mac_chan_check_connect(td->td_ucred, cl);
	if (error != 0)
		return (error);
#endif
	error = chan_pair_alloc(td, td->td_ucred, lim_cur(td, RLIMIT_SBSIZE),
	    cl, &cp);
	if (error != 0)
		return (error);
	/* Neither end is visible yet. */
	cp->cp_bootstrap = true;
	cp->cp_sysroute = cfp == NULL;
	server = &cp->cp_end[1];
	server->ce_flags |= CE_BOOTSTRAP;
	error = falloc_noinstall(td, &fp);
	if (error != 0) {
		chan_end_release(td, &cp->cp_end[0]);
		chan_end_release(td, server);
		return (error);
	}
	if (cfp != NULL) {
		mtx_lock(&cl->cl_mtx);
		if ((cl->cl_flags & (CL_DEAD | CL_SHUTDOWN)) != 0)
			error = ECONNRESET;
		else
			chan_pending_insert_locked(cl, server);
		mtx_unlock(&cl->cl_mtx);
	} else {
		mtx_lock(&chan_sysroute_mtx);
		cl = chan_sysroute_bound != NULL ? chan_sysroute_bound :
		    &chan_sysroute_cl;
		mtx_lock(&cl->cl_mtx);
		if ((cl->cl_flags & (CL_DEAD | CL_SHUTDOWN)) != 0)
			error = ECONNRESET;
		else {
			/* Its cookie is the bound listener's, once it has one. */
			cp->cp_end[0].ce_cookie = server->ce_cookie =
			    cl->cl_cookie;
			chan_pending_insert_locked(cl, server);
		}
		mtx_unlock(&cl->cl_mtx);
		mtx_unlock(&chan_sysroute_mtx);
	}
	SDT_PROBE3(chan, , , line__connect, cp->cp_end[0].ce_id, cl->cl_id,
	    error);
	if (error != 0) {
		falloc_abort(td, fp);
		chan_end_release(td, &cp->cp_end[0]);
		chan_end_release(td, server);
		return (error);
	}
	cp->cp_end[0].ce_gc.gn_file = fp;
	finit(fp, FREAD | FWRITE, DTYPE_CHANNEL, &cp->cp_end[0], &chan_end_ops);
	*fpp = fp;
	return (0);
}

/* ECONNRESET (EPERM when revoked) once a line can carry nothing more. */
static int
chan_line_dead(struct file *fp)
{
	struct chan_end *ce;
	int error;

	ce = fp->f_data;
	mtx_lock(&ce->ce_pair->cp_mtx);
	error = chan_end_dead_error(ce);
	mtx_unlock(&ce->ce_pair->cp_mtx);
	return (error);
}

#ifdef CHAN_TEST_HOOKS
/*
 * The line connect hold (debug.chan.test_hold_line*, as the receive hold)
 * stops a connect after its line is marked connecting.  Each thread that
 * then waits for that connect raises debug.chan.test_line_waiters, under
 * its process lock, so it is asleep before the connect can finish; a
 * write of N to debug.chan.test_line_waiter_wait sleeps (interruptibly)
 * until the count reaches N.
 */
static u_int chan_test_line_waiters;	/* (chan_test_hold_mtx) */

static void
chan_test_line_waiter(void)
{
	mtx_lock(&chan_test_hold_mtx);
	chan_test_line_waiters++;
	wakeup(&chan_test_line_waiters);
	mtx_unlock(&chan_test_hold_mtx);
}

static int
chan_test_line_waiter_sysctl(SYSCTL_HANDLER_ARGS)
{
	u_int v;
	int error;

	mtx_lock(&chan_test_hold_mtx);
	v = chan_test_line_waiters;
	mtx_unlock(&chan_test_hold_mtx);
	error = sysctl_handle_int(oidp, &v, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	mtx_lock(&chan_test_hold_mtx);
	while (chan_test_line_waiters < v && error == 0)
		error = mtx_sleep(&chan_test_line_waiters, &chan_test_hold_mtx,
		    PCATCH, "chanlwt", 0);
	mtx_unlock(&chan_test_hold_mtx);
	return (error);
}
SYSCTL_PROC(_debug_chan, OID_AUTO, test_line_waiters,
    CTLTYPE_UINT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    chan_test_line_waiter_sysctl, "IU",
    "Threads that waited for another's line connect; a write of N waits "
    "until N have");

static struct chan_test_hold chan_test_line_hold = { .th_wmesg = "chanlhld" };
/*
 * The live line hold (debug.chan.test_hold_live*): stops a GET that found
 * the process's line, after it dropped the process lock and before it
 * checks the line for death, so that a route change by another thread
 * lands in that window.
 */
static struct chan_test_hold chan_test_live_hold = { .th_wmesg = "chanlive" };
SYSCTL_PROC(_debug_chan, OID_AUTO, test_hold_live,
    CTLTYPE_INT | CTLFLAG_WR | CTLFLAG_MPSAFE, &chan_test_live_hold, 0,
    chan_test_hold_sysctl, "I",
    "Arm the hold of the next GET that finds its line, before its check");
SYSCTL_PROC(_debug_chan, OID_AUTO, test_hold_live_wait,
    CTLTYPE_INT | CTLFLAG_WR | CTLFLAG_MPSAFE, &chan_test_live_hold, 1,
    chan_test_hold_sysctl, "I",
    "Wait until a GET is held after finding its line");
SYSCTL_PROC(_debug_chan, OID_AUTO, test_hold_live_release,
    CTLTYPE_INT | CTLFLAG_WR | CTLFLAG_MPSAFE, &chan_test_live_hold, 2,
    chan_test_hold_sysctl, "I",
    "Release the held GET");
SYSCTL_PROC(_debug_chan, OID_AUTO, test_hold_line,
    CTLTYPE_INT | CTLFLAG_WR | CTLFLAG_MPSAFE, &chan_test_line_hold, 0,
    chan_test_hold_sysctl, "I",
    "Arm the hold of the next line connect, after it is marked connecting");
SYSCTL_PROC(_debug_chan, OID_AUTO, test_hold_line_wait,
    CTLTYPE_INT | CTLFLAG_WR | CTLFLAG_MPSAFE, &chan_test_line_hold, 1,
    chan_test_hold_sysctl, "I",
    "Wait until a line connect is held");
SYSCTL_PROC(_debug_chan, OID_AUTO, test_hold_line_release,
    CTLTYPE_INT | CTLFLAG_WR | CTLFLAG_MPSAFE, &chan_test_line_hold, 2,
    chan_test_hold_sysctl, "I",
    "Release the held line connect");
#endif

int
chan_line_get(struct thread *td, struct file *cfp, uint64_t gen,
    struct file **fpp)
{
	struct proc *p;
	struct file *fp, *stale;
	int error;

	p = td->td_proc;
	PROC_LOCK(p);
	for (;;) {
		/* The route this call read was replaced: read it again. */
		if (p->p_cap_generation != gen) {
			PROC_UNLOCK(p);
			return (ERESTART);
		}
		fp = p->p_chanend;
		if (fp == NULL)
			break;
		if (fp != CHAN_LINE_CONNECTING) {
			if (!fhold(fp)) {
				PROC_UNLOCK(p);
				return (EBADF);
			}
			PROC_UNLOCK(p);
#ifdef CHAN_TEST_HOOKS
			chan_test_hold(&chan_test_live_hold);
#endif
			error = chan_line_dead(fp);
			if (error != 0) {
				fdrop(fp, td);
				/*
				 * A route change by another thread since the
				 * read above ended this line (chan_line_close()):
				 * the call is made again on the new route, as
				 * for a route change during a connect.  Only a
				 * line its server ended on this route stays
				 * ECONNRESET until exec.
				 */
				PROC_LOCK(p);
				if (p->p_cap_generation != gen)
					error = ERESTART;
				PROC_UNLOCK(p);
				return (error);
			}
			*fpp = fp;
			return (0);
		}
		/* Another thread connects it: wait for its outcome. */
#ifdef CHAN_TEST_HOOKS
		chan_test_line_waiter();
#endif
		SDT_PROBE2(chan, , , wait__start, 0, 'g');
		error = msleep(&p->p_chanend, &p->p_mtx, PSOCK | PCATCH,
		    "chanline", 0);
		SDT_PROBE3(chan, , , wait__done, 0, 'g', error);
		if (error != 0) {
			PROC_UNLOCK(p);
			return (error);
		}
	}
	p->p_chanend = CHAN_LINE_CONNECTING;
	PROC_UNLOCK(p);
#ifdef CHAN_TEST_HOOKS
	chan_test_hold(&chan_test_line_hold);
#endif
	error = chan_line_connect(td, cfp, &fp);
	stale = NULL;
	PROC_LOCK(p);
	KASSERT(p->p_chanend == CHAN_LINE_CONNECTING,
	    ("chan_line_get: line of %d changed while connecting", p->p_pid));
	if (p->p_cap_generation != gen) {
		/*
		 * The route changed: whatever this connect gave, the call is
		 * made again on the new route, and a line made on the old one
		 * is not kept.
		 */
		if (error == 0)
			stale = fp;
		error = ERESTART;
	} else if (error == 0 && !fhold(fp)) {
		stale = fp;
		error = EBADF;
	}
	/* p_chanend keeps the reference chan_line_connect() returned. */
	p->p_chanend = error == 0 ? fp : NULL;
	wakeup(&p->p_chanend);
	PROC_UNLOCK(p);
	if (stale != NULL)
		fdrop(stale, td);
	if (error == 0)
		*fpp = fp;
	return (error);
}

/*
 * End p's line (exec, exit, a route change): the line belongs to one
 * program image and one route.  It is shut down for every holder (the
 * descriptors GET installed, a process sharing the table) as
 * CHAN_CTL_SHUTDOWN does, so their sends, receives and calls give
 * ECONNRESET and its server end sees the peer gone; an unaccepted server
 * end is taken off its listener and freed.  So at most one line per
 * process waits outside a listener's backlog (5.3).
 */
void
chan_line_close(struct thread *td, struct proc *p)
{
	struct chan_end *ce;
	struct file *fp;

	PROC_LOCK(p);
	fp = p->p_chanend;
	/* A connect in progress sees the route change and keeps nothing. */
	if (fp == CHAN_LINE_CONNECTING)
		fp = NULL;
	else
		p->p_chanend = NULL;
	PROC_UNLOCK(p);
	if (fp == NULL)
		return;
	ce = fp->f_data;
	(void)chan_ctl_shutdown(ce, td);
	chan_pending_drop(td, ce->ce_pair);
	fdrop(fp, td);
}

/*
 * CHAN_CTL_BIND_SYSTEM: bind the listener lfp as the system route.  The
 * issuer must be one PID 1 created, live, in the caller's prison (else
 * EPERM); while another listener is bound, EBUSY.  Lines connected before
 * the first bind move to it.
 */
static int
chan_sysroute_bind(struct thread *td, struct file *lfp, int issuer_fd)
{
	TAILQ_HEAD(, chan_end) moved;
	struct chanlistener *cl, *old;
	struct chan_end *ce, *tce;
	struct file *ifp;
	u_int n, nboot;
	int error;
	bool ok;

	error = fget(td, issuer_fd, &cap_write_rights, &ifp);
	if (error != 0)
		return (error);
	ok = cap_authority_issuer_binds_system(td, ifp);
	fdrop(ifp, td);
	if (!ok)
		return (EPERM);
	cl = lfp->f_data;
	TAILQ_INIT(&moved);
	mtx_lock(&chan_sysroute_mtx);
	if ((old = chan_sysroute_bound) != NULL) {
		/* A listener closed or shut down no longer serves the route. */
		mtx_lock(&old->cl_mtx);
		error = (old->cl_flags & (CL_DEAD | CL_SHUTDOWN)) == 0 ?
		    EBUSY : 0;
		mtx_unlock(&old->cl_mtx);
		if (error != 0) {
			mtx_unlock(&chan_sysroute_mtx);
			return (error);
		}
	}
	/* The lines made before the bind (none after a first bind). */
	mtx_lock(&chan_sysroute_cl.cl_mtx);
	TAILQ_CONCAT(&moved, &chan_sysroute_cl.cl_pending, ce_plink);
	n = chan_sysroute_cl.cl_npending;
	nboot = chan_sysroute_cl.cl_nboot;
	chan_sysroute_cl.cl_npending = chan_sysroute_cl.cl_nboot = 0;
	mtx_unlock(&chan_sysroute_cl.cl_mtx);
	mtx_lock(&cl->cl_mtx);
	if ((cl->cl_flags & CL_SHUTDOWN) != 0) {
		/* Shut down: it takes no connection.  They wait on. */
		mtx_unlock(&cl->cl_mtx);
		mtx_lock(&chan_sysroute_cl.cl_mtx);
		TAILQ_CONCAT(&chan_sysroute_cl.cl_pending, &moved, ce_plink);
		chan_sysroute_cl.cl_npending = n;
		chan_sysroute_cl.cl_nboot = nboot;
		mtx_unlock(&chan_sysroute_cl.cl_mtx);
		mtx_unlock(&chan_sysroute_mtx);
		return (EINVAL);
	}
	/* Its file is held by this call: it cannot be CL_DEAD. */
	MPASS((cl->cl_flags & CL_DEAD) == 0);
	while ((ce = TAILQ_FIRST(&moved)) != NULL) {
		TAILQ_REMOVE(&moved, ce, ce_plink);
		mtx_lock(&ce->ce_pair->cp_mtx);
		ce->ce_cookie = ce->ce_peer->ce_cookie = cl->cl_cookie;
		mtx_unlock(&ce->ce_pair->cp_mtx);
		chan_pending_insert_locked(cl, ce);
	}
	cl->cl_flags |= CL_SYSROUTE;
	refcount_acquire(&cl->cl_refs);
	chan_sysroute_bound = cl;
	mtx_unlock(&cl->cl_mtx);
	/*
	 * The listener replaced was closed (its pending list is empty) or
	 * shut down, which keeps pending connections for its holder to
	 * accept.  Its system-route lines are dropped, not moved: a line
	 * belongs to the service manager it reached, there is no hand-over
	 * (5.6.3), and their clients get ECONNRESET.  This keeps the
	 * invariant chan_pending_drop() relies on: a system-route line is
	 * pending only on the rendezvous or on chan_sysroute_bound.
	 */
	if (old != NULL) {
		mtx_lock(&old->cl_mtx);
		TAILQ_FOREACH_SAFE(ce, &old->cl_pending, ce_plink, tce)
			if (ce->ce_pair->cp_sysroute) {
				chan_pending_remove_locked(old, ce);
				TAILQ_INSERT_TAIL(&moved, ce, ce_plink);
			}
		old->cl_flags &= ~CL_SYSROUTE;
		mtx_unlock(&old->cl_mtx);
	}
	mtx_unlock(&chan_sysroute_mtx);
	SDT_PROBE2(chan, , , bind, cl->cl_id, n);
	while ((ce = TAILQ_FIRST(&moved)) != NULL) {
		TAILQ_REMOVE(&moved, ce, ce_plink);
		chan_end_release(td, ce);
	}
	if (old != NULL)
		chan_listener_rele(old);
	return (0);
}

/*
 * Sending (5.8): validate the whole message, then wait for room, then
 * commit.  Nothing of the sender's is consumed before the commit.
 */

/* The type a descriptor is described and checked as. */
static uint32_t
chan_fd_type(struct file *fp, bool compat)
{
	if (fp->f_type == DTYPE_SOCKET)
		return (CHAN_FD_TYPE_SOCKET);
	if (chan_file_end(fp) != NULL)
		return (CHAN_FD_TYPE_CHANNEL);
	/* A mac_capability(4) channel instance, to the shim (S2-S5). */
	if (compat && chan_compat_ops != NULL &&
	    chan_compat_ops->cco_is_channel(fp))
		return (CHAN_FD_TYPE_CHANNEL);
	return (CHAN_FD_TYPE_OTHER);
}

/*
 * Check one descriptor against its expectation and narrow the copy that is
 * delivered, never the sender's descriptor, as cap_rights_limit(2) would:
 * READ and WRITE, and FSTAT for sockets; the ioctl and fcntl limits go.
 */
static int
chan_fd_expect(struct file *fp, struct filecaps *fc, bool compat,
    const struct chan_fdspec *spec)
{
	cap_rights_t needed;

	if (spec->type > CHAN_FD_TYPE_CHANNEL ||
	    (spec->rights & ~(CHAN_FD_RIGHT_READ | CHAN_FD_RIGHT_WRITE)) != 0 ||
	    (spec->flags & ~CHAN_FD_LOCK_INHERIT) != 0 ||
	    spec->_reserved != 0 ||
	    (spec->type == CHAN_FD_TYPE_CHANNEL && spec->rights != 0))
		return (EOPNOTSUPP);
	if (spec->type != CHAN_FD_TYPE_ANY &&
	    chan_fd_type(fp, compat) != spec->type)
		return (EFTYPE);
	if (spec->rights == 0)
		return (0);
	cap_rights_init(&needed);
	if (spec->type == CHAN_FD_TYPE_SOCKET)
		cap_rights_set(&needed, CAP_FSTAT);
	if ((spec->rights & CHAN_FD_RIGHT_READ) != 0)
		cap_rights_set(&needed, CAP_READ);
	if ((spec->rights & CHAN_FD_RIGHT_WRITE) != 0)
		cap_rights_set(&needed, CAP_WRITE);
	if (!cap_rights_contains(&fc->fc_rights, &needed))
		return (ENOTCAPABLE);
	filecaps_free(fc);
	fc->fc_rights = needed;
	return (0);
}

static void
chan_fd_describe(const struct chan_kfd *kf, struct chan_fdinfo *info,
    bool compat)
{
	const struct filecaps *fc = &kf->kf_caps;
	cap_rights_t reported;

	info->type = chan_fd_type(kf->kf_fp, compat);
	if (kf->kf_allrights) {
		info->rights = CHAN_FD_RIGHT_READ | CHAN_FD_RIGHT_WRITE |
		    CHAN_FD_RIGHT_FSTAT | CHAN_FD_RIGHTS_ALL;
		return;
	}
	info->rights = 0;
	cap_rights_init(&reported);
	if (cap_rights_is_set(&fc->fc_rights, CAP_READ)) {
		info->rights |= CHAN_FD_RIGHT_READ;
		cap_rights_set(&reported, CAP_READ);
	}
	if (cap_rights_is_set(&fc->fc_rights, CAP_WRITE)) {
		info->rights |= CHAN_FD_RIGHT_WRITE;
		cap_rights_set(&reported, CAP_WRITE);
	}
	if (cap_rights_is_set(&fc->fc_rights, CAP_FSTAT)) {
		info->rights |= CHAN_FD_RIGHT_FSTAT;
		cap_rights_set(&reported, CAP_FSTAT);
	}
	if (cap_rights_contains(&reported, &fc->fc_rights))
		info->rights |= CHAN_FD_RIGHTS_EXACT;
}

/*
 * Whether a descriptor's capabilities are those of a descriptor with no
 * limit (filecaps_fill()): delivered unrestricted, described as
 * CHAN_FD_RIGHTS_ALL.  An explicit answer, never an all-zero rights set
 * taken to mean it.
 */
static bool
chan_caps_unlimited(const struct filecaps *fc)
{
	cap_rights_t all;

	CAP_ALL(&all);
	return (cap_rights_contains(&fc->fc_rights, &all) &&
	    fc->fc_nioctls == -1 && fc->fc_fcntls == CAP_FCNTL_ALL);
}

/* A send being built: the message and what the sender named. */
struct chan_sendctx {
	struct chan_kmsg *sc_km;
	int		sc_fds[CHAN_MAX_FDS];
	struct chan_fdspec sc_specs[CHAN_MAX_FDS];
	bool		sc_have_specs;
	bool		sc_compat;	/* a shim send (S2-S5) */
	int		sc_flags;
};

/*
 * Build a message from the user's description: payload, descriptors held
 * (each passable), expectations.  Transfer rules are checked at commit.
 */
static int
chan_send_build(struct thread *td, struct chan_end *ce,
    const struct chan_msg *m, int flags, struct chan_sendctx *sc)
{
	struct chan_kmsg *km;
	struct chan_kfd *kf;
	u_int i;
	int error;

	if (m->cm_len > CHAN_MAX_MSG)
		return (EMSGSIZE);
	if (m->cm_nfds > CHAN_MAX_FDS)
		return (EINVAL);
	km = chan_kmsg_alloc(m->cm_len, m->cm_nfds, sc->sc_compat);
	sc->sc_km = km;
	sc->sc_flags = flags;
	if (m->cm_len > 0) {
		error = copyin(m->cm_data, km->km_data, m->cm_len);
		if (error != 0)
			return (error);
	}
	if (m->cm_nfds > 0) {
		error = copyin(m->cm_fds, sc->sc_fds,
		    m->cm_nfds * sizeof(int));
		if (error != 0)
			return (error);
		sc->sc_have_specs = m->cm_fdspec != NULL;
		if (sc->sc_have_specs) {
			error = copyin(m->cm_fdspec, sc->sc_specs,
			    m->cm_nfds * sizeof(sc->sc_specs[0]));
			if (error != 0)
				return (error);
		}
		for (i = 0; i < m->cm_nfds; i++) {
			kf = &km->km_fds[i];
			error = fget_cap(td, sc->sc_fds[i], &cap_no_rights,
			    NULL, &kf->kf_fp, &kf->kf_caps);
			if (error != 0)
				return (error);
			km->km_nfds++;
			if (chan_gc_node(kf->kf_fp) != NULL)
				km->km_nchan++;
			if ((kf->kf_fp->f_ops->fo_flags & DFLAG_PASSABLE) == 0)
				return (EINVAL);
		}
		/*
		 * The unix sockets it carries count it from now on, once,
		 * whether or not it is ever queued: its install or its free
		 * lowers them (5.8b).
		 */
		chan_kmsg_unpcount(km, 1);
	}
	chan_stamp_fill(td, ce->ce_id, &km->km_stamp);
	if (sc->sc_compat) {
		km->km_compat->ccs_token = m->cm_token;
		km->km_compat->ccs_abi = km->km_stamp.cs_abi;
		chan_compat_ops->cco_stamp(td, km->km_compat);
	}
	return (0);
}

/* Whether sc_fds[n] already appears earlier: CAP_XFER_ONCE sends once. */
static bool
chan_fd_repeated(const int *fds, u_int n)
{
	u_int i;

	for (i = 0; i < n; i++)
		if (fds[i] == fds[n])
			return (true);
	return (false);
}

/*
 * Validate every descriptor of the message under the sender's table lock
 * (shape of unp_internalize()): still the file that was held, not pinned,
 * transferable, a CAP_XFER_ONCE one named once; then the rights delivered
 * (the sender's, within its transfer ceiling, narrowed by the expectation).
 * Consumes nothing.
 */
static int
chan_send_validate(struct filedesc *fdp, struct chan_sendctx *sc)
{
	struct chan_kmsg *km = sc->sc_km;
	struct filedescent *fde;
	struct chan_kfd *kf;
	u_int i;
	int error;

	FILEDESC_XLOCK_ASSERT(fdp);
	for (i = 0; i < km->km_nfds; i++) {
		kf = &km->km_fds[i];
		if ((u_int)sc->sc_fds[i] >= (u_int)fdp->fd_nfiles)
			return (EBADF);
		fde = &fdp->fd_ofiles[sc->sc_fds[i]];
		if (fde->fde_file != kf->kf_fp)
			return (EBADF);
		/* A pinned file goes nowhere. */
		if ((kf->kf_fp->f_flag & FPINNED) != 0)
			return (ENOTCAPABLE);
		if (fde->fde_xfer_state == CAP_XFER_NONE)
			return (ENOTCAPABLE);
		if (fde->fde_xfer_state == CAP_XFER_ONCE &&
		    chan_fd_repeated(sc->sc_fds, i))
			return (ENOTCAPABLE);
	}
	for (i = 0; i < km->km_nfds; i++) {
		kf = &km->km_fds[i];
		fde = &fdp->fd_ofiles[sc->sc_fds[i]];
		filecaps_free(&kf->kf_caps);
		filecaps_copy(&fde->fde_caps, &kf->kf_caps, true);
		filecaps_restrict(&kf->kf_caps, &fde->fde_xfer_caps);
		if (sc->sc_have_specs) {
			error = chan_fd_expect(kf->kf_fp, &kf->kf_caps,
			    sc->sc_compat, &sc->sc_specs[i]);
			if (error != 0)
				return (error);
		}
		kf->kf_allrights = chan_caps_unlimited(&kf->kf_caps);
	}
	return (0);
}

/*
 * Commit: consume each CAP_XFER_ONCE and record the states the receiver
 * gets.  The sender's table lock and cp_mtx are held, so it is consumed
 * only once the message is accepted.
 */
static void
chan_send_commit_fds(struct filedesc *fdp, struct chan_sendctx *sc)
{
	struct chan_kmsg *km = sc->sc_km;
	struct filedescent *fde;
	struct chan_kfd *kf;
	bool lock;
	u_int i;

	for (i = 0; i < km->km_nfds; i++) {
		kf = &km->km_fds[i];
		fde = &fdp->fd_ofiles[sc->sc_fds[i]];
		if (fde->fde_xfer_state == CAP_XFER_ONCE) {
			fde->fde_xfer_state = CAP_XFER_NONE;
			kf->kf_xfer = CAP_XFER_NONE;
		} else
			kf->kf_xfer = fde->fde_xfer_state;
		lock = (sc->sc_flags & CHAN_LOCK_INHERIT) != 0 ||
		    (sc->sc_have_specs &&
		    (sc->sc_specs[i].flags & CHAN_FD_LOCK_INHERIT) != 0);
		kf->kf_cloexec = lock ? CAP_CLOEXEC_LOCKED :
		    fde->fde_cloexec_state;
		kf->kf_clofork = lock ? CAP_CLOFORK_LOCKED :
		    fde->fde_clofork_state;
		kf->kf_fde_flags = fde->fde_flags &
		    (UF_MMAP_CAPMODE | UF_LOOKUP_CAPMODE);
	}
}


/* Put km on x's queue; x's receivers and knotes learn of it. */
static void
chan_enqueue_locked(struct chan_end *x, struct chan_kmsg *km)
{
	mtx_assert(&x->ce_pair->cp_mtx, MA_OWNED);
	STAILQ_INSERT_TAIL(&x->ce_rcvq, km, km_link);
	x->ce_rcv_msgs++;
	x->ce_rcv_bytes += km->km_charge;
	if (km->km_compat != NULL)
		x->ce_compat.cce_msgs++;
	if ((x->ce_flags & CE_RCVWAIT) != 0) {
		x->ce_flags &= ~CE_RCVWAIT;
		wakeup(&x->ce_rcvq);
	}
	selwakeuppri(&x->ce_sel, PSOCK);
	KNOTE_LOCKED(&x->ce_sel.si_note, 0);
	chan_sigio_locked(x);
}

/*
 * Room was made in x's queue: wake the senders waiting for it (CE_SNDWAIT)
 * and tell the writers of x's peer (poll, EVFILT_WRITE).
 */
static void
chan_room_made_locked(struct chan_end *x)
{
	mtx_assert(&x->ce_pair->cp_mtx, MA_OWNED);
	if ((x->ce_flags & CE_SNDWAIT) != 0) {
		x->ce_flags &= ~CE_SNDWAIT;
		wakeup(&x->ce_rcv_hiwat);
	}
	selwakeuppri(&x->ce_peer->ce_sel, PSOCK);
	KNOTE_LOCKED(&x->ce_peer->ce_sel.si_note, 0);
	chan_sigio_locked(x->ce_peer);
}

/* The record on x waiting for the reply token, or NULL. */
static struct chan_call *
chan_call_find_locked(struct chan_end *x, uint64_t token)
{
	struct chan_call *cc;

	LIST_FOREACH(cc, &x->ce_calls, cc_elink)
		if (cc->cc_token == token)
			return (cc);
	return (NULL);
}

/*
 * Charge amount more of a record to its end's own bound (5.3, 5.4 rule 8):
 * the bound its queued messages and async reservations share, which the
 * end's creator reserved with chgsbsize().  No empty-queue exception: a
 * record never needs the room a first message is given.  An end that is
 * shut down receives nothing more and keeps no account (its ce_rcv_bytes
 * was zeroed); a record there is charged nothing.
 */
static bool
chan_call_charge_locked(struct chan_call *cc, u_int amount)
{
	struct chan_end *ce = cc->cc_end;

	mtx_assert(&ce->ce_pair->cp_mtx, MA_OWNED);
	if ((ce->ce_flags & (CE_SHUTDOWN | CE_CLOSED)) != 0)
		return (true);
	if (ce->ce_rcv_bytes + amount > ce->ce_rcv_hiwat)
		return (false);
	ce->ce_rcv_bytes += amount;
	cc->cc_charged += amount;
	return (true);
}

/* Give back what a record holds of its end's bound. */
static void
chan_call_uncharge_locked(struct chan_call *cc)
{
	struct chan_end *ce = cc->cc_end;

	mtx_assert(&ce->ce_pair->cp_mtx, MA_OWNED);
	cc->cc_flags &= ~CC_REPLYCHG;
	if (cc->cc_charged == 0)
		return;
	MPASS(ce->ce_rcv_bytes >= cc->cc_charged);
	ce->ce_rcv_bytes -= cc->cc_charged;
	cc->cc_charged = 0;
	chan_room_made_locked(ce);
}

/*
 * A parked record keeps its reply charged (rule 8): charge a reply that
 * came while its owner waited.  False if the end's bound cannot take it;
 * the caller then discards the reply and the call ends with ENOBUFS.
 */
static bool
chan_call_charge_reply_locked(struct chan_call *cc)
{
	if (cc->cc_reply == NULL || (cc->cc_flags & CC_REPLYCHG) != 0)
		return (true);
	if (!chan_call_charge_locked(cc, cc->cc_reply->km_charge))
		return (false);
	cc->cc_flags |= CC_REPLYCHG;
	return (true);
}

/*
 * Route a reply (CHAN_REPLY) on the caller's end x (5.4 rule 2): to the
 * record of a waiting or parked chan_call(2), kept there; to x's queue for
 * an async record, ending the record and its reservation; or nowhere (no
 * record, or a dead one).  A reply kept for a parked record is charged to
 * x's bound at once; one for a waiting record when its owner parks (its
 * owner is asleep for it, so at most one per thread is uncharged).  If x's
 * bound cannot take it the reply is refused and the call ends with
 * ENOBUFS: the replier never waits (rule 8).  Returns whether km was
 * taken; otherwise the reply is discarded by the replier.
 */
static bool
chan_reply_route_locked(struct chan_end *x, struct chan_kmsg *km,
    struct chan_call **donep)
{
	struct chan_call *cc;

	*donep = NULL;
	cc = chan_call_find_locked(x, km->km_token);
	if (cc == NULL)
		return (false);
	switch (cc->cc_state) {
	case CC_ASYNC:
		LIST_REMOVE(cc, cc_elink);
		/* The reply takes the place of the record's reservation. */
		MPASS(x->ce_rcv_bytes >= cc->cc_charged);
		x->ce_rcv_bytes -= cc->cc_charged;
		cc->cc_charged = 0;
		km->km_kind = CHAN_K_REPLY;
		chan_enqueue_locked(x, km);
		/* The record is freed by the caller, with no lock held. */
		*donep = cc;
		return (true);
	case CC_WAITING:
	case CC_PARKED:
		if (cc->cc_reply != NULL || (cc->cc_flags & CC_NOBUFS) != 0)
			return (false);
		cc->cc_reply = km;
		if (cc->cc_state == CC_PARKED &&
		    !chan_call_charge_reply_locked(cc)) {
			cc->cc_reply = NULL;
			cc->cc_flags |= CC_NOBUFS;
			return (false);
		}
		if (cc->cc_state == CC_WAITING)
			wakeup(cc);
		return (true);
	default:
		return (false);
	}
}

/*
 * The end whose room a message waits for, or NULL if it can go now: the
 * peer's queue for anything but a reply to a call (which never waits,
 * rule 8), whose async reply takes the place of the record's reservation;
 * and, for a request with a record, our own bound for its reservation
 * (N5, rule 8).
 */
/*
 * The shim (S2-S5), as dev's mac_capability_call_intercept_locked(): a
 * shim message with a token that a thread asleep in the shim's
 * CHANNEL_CALL on x waits for is handed to it, past x's queue and its
 * depth; one whose call timed out (the token in x's ring) is discarded.
 * A message without a token always queues.  With take false, only says
 * which; with it, does it (cp_mtx held throughout).
 */
#define	CHAN_COMPAT_QUEUE	0
#define	CHAN_COMPAT_TAKEN	1
#define	CHAN_COMPAT_DISCARD	2

static int
chan_compat_intercept_locked(struct chan_end *x, struct chan_kmsg *km,
    bool take)
{
	struct chan_compat_end *cce = &x->ce_compat;
	struct chan_compat_waiter *cw;
	uint64_t token;
	u_int i;

	mtx_assert(&x->ce_pair->cp_mtx, MA_OWNED);
	if (km->km_compat == NULL || (token = km->km_compat->ccs_token) == 0)
		return (CHAN_COMPAT_QUEUE);
	LIST_FOREACH(cw, &cce->cce_waiters, cw_link) {
		if (cw->cw_token != token)
			continue;
		if (take) {
			LIST_REMOVE(cw, cw_link);
			cw->cw_msg = km;
			wakeup(cw);
		}
		return (CHAN_COMPAT_TAKEN);
	}
	if (cce->cce_ncancelled == 0)
		return (CHAN_COMPAT_QUEUE);
	for (i = 0; i < CHAN_COMPAT_CANCELLED; i++) {
		if (cce->cce_cancelled[i] != token)
			continue;
		if (take) {
			cce->cce_cancelled[i] = 0;
			cce->cce_ncancelled--;
		}
		return (CHAN_COMPAT_DISCARD);
	}
	return (CHAN_COMPAT_QUEUE);
}

static struct chan_end *
chan_send_blocked_locked(struct chan_end *ce, struct chan_kmsg *km,
    u_int reserve)
{
	struct chan_end *peer = ce->ce_peer;
	struct chan_call *cc;
	u_int charge;

	/*
	 * A shim message (S2-S5) meets the shim's depth only, unless a
	 * caller takes it or it is a timed-out call's late reply (13.3).
	 */
	if (km->km_compat != NULL) {
		if (chan_compat_intercept_locked(peer, km, false) !=
		    CHAN_COMPAT_QUEUE)
			return (NULL);
		return (chan_compat_room(peer) ? NULL : peer);
	}
	charge = km->km_charge;
	if (km->km_kind == CHAN_K_REPLY) {
		cc = chan_call_find_locked(peer, km->km_token);
		if (cc == NULL || cc->cc_state != CC_ASYNC)
			return (NULL);
		charge = charge > cc->cc_charged ? charge - cc->cc_charged : 0;
	}
	if (!chan_room(peer, charge))
		return (peer);
	if (reserve != 0 && ce->ce_rcv_bytes + reserve > ce->ce_rcv_hiwat)
		return (ce);
	return (NULL);
}

/*
 * The send common to chan_send(2) and chan_call(2): with the sender's
 * table locked and cp_mtx, validate, check the room, and commit; else
 * wait for room (or EAGAIN) and start again.  With a record (chan_call(2)
 * or CHAN_ASYNC_CALL) the token is assigned and the record entered at the
 * commit.  On success sc_km has been consumed.
 */
static int
chan_send_commit(struct thread *td, struct chan_end *ce,
    struct chan_sendctx *sc, bool wait, sbintime_t sbt, struct chan_call *cc,
    uint64_t *tokenp)
{
	struct filedesc *fdp;
	struct chanpair *cp;
	struct chan_end *peer, *blocked;
	struct chan_kmsg *km, *discard;
	struct chan_call *done;
	u_int kind, nfds, reserve;
	u_int len __sdt_used;
	bool gclock;
	int error;

	fdp = td->td_proc->p_fd;
	cp = ce->ce_pair;
	peer = ce->ce_peer;
	km = sc->sc_km;
	kind = km->km_kind;
	len = km->km_len;
	nfds = km->km_nfds;
	/*
	 * Every record reserves its size in our own bound from the commit
	 * (rule 8, N5).  A send that finds our bound full fails at once with
	 * EAGAIN and sends nothing, a chan_call(2) or a CHAN_ASYNC_CALL
	 * request alike, CHAN_WAIT or not: only its own end's receives,
	 * replies and cancels make that room, and the sender may be the only
	 * thread that receives, so it never waits for it.  A wait is for the
	 * peer's room only, as on a pipe.
	 */
	reserve = cc != NULL ? sizeof(*cc) : 0;
	discard = NULL;
	done = NULL;
	gclock = km->km_nchan > 0;
	for (;;) {
		/*
		 * A message carrying ends or listeners holds the collector
		 * off from before its validation until it is queued (5.8).
		 */
		if (gclock)
			sx_slock(&chan_gc_lock);
		if (nfds > 0) {
			FILEDESC_XLOCK(fdp);
			error = chan_send_validate(fdp, sc);
			if (error != 0) {
				FILEDESC_XUNLOCK(fdp);
				if (gclock)
					sx_sunlock(&chan_gc_lock);
				return (error);
			}
		}
		mtx_lock(&cp->cp_mtx);
		error = chan_end_dead_error(ce);
		if (error != 0)
			break;
		blocked = chan_send_blocked_locked(ce, km, reserve);
		if (blocked == NULL)
			break;
		if (nfds > 0)
			FILEDESC_XUNLOCK(fdp);
		if (gclock)
			sx_sunlock(&chan_gc_lock);
		if (!wait || blocked == ce) {
			mtx_unlock(&cp->cp_mtx);
			return (EAGAIN);
		}
		if (chan_deadline_passed(sbt)) {
			mtx_unlock(&cp->cp_mtx);
			return (ETIMEDOUT);
		}
		blocked->ce_flags |= CE_SNDWAIT;
		error = chan_sleep(&blocked->ce_rcv_hiwat, &cp->cp_mtx,
		    sc->sc_compat ? "mcapsnd" : "chansnd", sbt, ce->ce_id, 's');
		mtx_unlock(&cp->cp_mtx);
		if (error != 0)
			return (error);
	}
	if (error == 0) {
		if (nfds > 0)
			chan_send_commit_fds(fdp, sc);
		if (kind == CHAN_K_REPLY) {
			if (!chan_reply_route_locked(peer, km, &done)) {
				SDT_PROBE2(chan, , , reply__discard,
				    peer->ce_id, km->km_token);
				discard = km;
			}
			if (discard == NULL)
				chan_gc_inflight_add(km);
		} else if (km->km_compat != NULL &&
		    chan_compat_intercept_locked(peer, km, false) !=
		    CHAN_COMPAT_QUEUE) {
			/* The shim (S2-S5): a caller takes it, or discarded. */
			if (chan_compat_intercept_locked(peer, km, true) ==
			    CHAN_COMPAT_DISCARD)
				discard = km;
			else
				chan_gc_inflight_add(km);
		} else {
			if (cc != NULL) {
				km->km_token = ++ce->ce_next_token;
				cc->cc_token = km->km_token;
				*tokenp = km->km_token;
				LIST_INSERT_HEAD(&ce->ce_calls, cc, cc_elink);
				ce->ce_rcv_bytes += reserve;
				cc->cc_charged = reserve;
			}
			chan_gc_inflight_add(km);
			chan_enqueue_locked(peer, km);
		}
		SDT_PROBE4(chan, , , send, ce->ce_id, kind, len, nfds);
		sc->sc_km = NULL;
	}
	mtx_unlock(&cp->cp_mtx);
	if (nfds > 0)
		FILEDESC_XUNLOCK(fdp);
	if (gclock)
		sx_sunlock(&chan_gc_lock);
	if (done != NULL)
		chan_call_free(done);
	/* A discarded reply's descriptors are closed here (rule 2). */
	chan_kmsg_free1(td, discard);
	return (error);
}

/*
 * CHAN_MOVE: before the commit, a reference of the sender's own on each
 * file the message carries, so that no file the move compares against can
 * be freed and its address reused once the message (and its references)
 * may have been received.
 */
static int
chan_move_hold(struct thread *td, const struct chan_sendctx *sc, int flags,
    struct file **moved, u_int *np)
{
	u_int i, n;

	*np = 0;
	if ((flags & CHAN_MOVE) == 0)
		return (0);
	n = sc->sc_km->km_nfds;
	for (i = 0; i < n; i++) {
		moved[i] = sc->sc_km->km_fds[i].kf_fp;
		/* A reference count at its limit: as fget(9), EBADF. */
		if (__predict_false(!fhold(moved[i]))) {
			while (i-- > 0)
				fdrop(moved[i], td);
			return (EBADF);
		}
	}
	*np = n;
	return (0);
}

/*
 * Close the descriptors a CHAN_MOVE send handed over (committed), as
 * close(2) closes them: fdclose_taken() runs closefp(), so knotes,
 * fo_fdclose (mqueue notifications, sockets), the process's POSIX locks
 * and the MAC and audit notices go as for close(2).  A number that no
 * longer holds the file that was sent (another thread closed it, or the
 * message named it twice) is left alone.  Then the references
 * chan_move_hold() took are dropped.
 */
static void
chan_send_move(struct thread *td, int endfd, const int *fds,
    struct file **moved, u_int n, bool committed)
{
	struct filedesc *fdp;
	u_int i;

	fdp = td->td_proc->p_fd;
	for (i = 0; i < n && committed; i++) {
		FILEDESC_XLOCK(fdp);
		if (fget_noref(fdp, fds[i]) == moved[i])
			fdclose_taken(td, fdp, fds[i], moved[i]);
		else
			FILEDESC_XUNLOCK(fdp);
	}
	for (i = 0; i < n; i++)
		fdrop(moved[i], td);
	/* close(2)'s audit named a moved fd; the record names the end. */
	if (committed && n > 0 && endfd >= 0)
		AUDIT_ARG_FD(endfd);
}

#define	CHAN_SEND_FLAGS							\
	(CHAN_WAIT | CHAN_MOVE | CHAN_LOCK_INHERIT | CHAN_REPLY | CHAN_ASYNC_CALL)

static struct chan_call *
chan_call_alloc(struct chan_end *ce, struct thread *owner, const void *ureq)
{
	struct chan_call *cc;

	cc = malloc(sizeof(*cc), M_CHANNEL, M_WAITOK | M_ZERO);
	cc->cc_pair = ce->ce_pair;
	cc->cc_end = ce;
	cc->cc_td = owner;
	cc->cc_ureq = ureq;
	cc->cc_state = owner != NULL ? CC_WAITING : CC_ASYNC;
	return (cc);
}

static void
chan_call_free(struct chan_call *cc)
{
	KASSERT(cc->cc_charged == 0 && cc->cc_reply == NULL,
	    ("chan_call_free: record %p still charged", cc));
	SDT_PROBE2(chan, , , call__free, cc->cc_end->ce_id, cc->cc_token);
	free(cc, M_CHANNEL);
}

int
sys_chan_send(struct thread *td, struct chan_send_args *uap)
{
	struct file *moved[CHAN_MAX_FDS];
	struct chan_sendctx *sc;
	struct chan_call *cc;
	struct chan_end *ce;
	struct chan_msg m;
	struct file *fp;
	sbintime_t sbt;
	uint64_t token;
	u_int nmoved;
	bool wait;
	int error;

	AUDIT_ARG_FD(uap->fd);
	AUDIT_ARG_FFLAGS(uap->flags);
	if ((uap->flags & ~CHAN_SEND_FLAGS) != 0 ||
	    (uap->flags & (CHAN_REPLY | CHAN_ASYNC_CALL)) ==
	    (CHAN_REPLY | CHAN_ASYNC_CALL))
		return (EINVAL);
	error = copyin(uap->msg, &m, sizeof(m));
	if (error != 0)
		return (error);
	error = chan_fget(td, uap->fd, &cap_send_rights, &chan_end_ops, &fp);
	if (error != 0)
		return (error);
	ce = fp->f_data;
	error = chan_deadline(uap->deadline, uap->flags, fp, &wait, &sbt);
	if (error != 0)
		goto out;
#ifdef MAC
	error = mac_chan_check_send(td->td_ucred, ce, m.cm_nfds);
	if (error != 0)
		goto out;
#endif
	/*
	 * An asynchronous call learns its token in cm_token: a struct that
	 * cannot take it is EFAULT before anything is sent, as for
	 * chan_call(2) (the probe writes back the value read).
	 */
	if ((uap->flags & CHAN_ASYNC_CALL) != 0) {
		error = copyout(&m.cm_token, &uap->msg->cm_token,
		    sizeof(m.cm_token));
		if (error != 0)
			goto out;
	}
	sc = malloc(sizeof(*sc), M_TEMP, M_WAITOK | M_ZERO);
	error = chan_send_build(td, ce, &m, uap->flags, sc);
	if (error != 0)
		goto free;
	cc = NULL;
	if ((uap->flags & CHAN_REPLY) != 0) {
		sc->sc_km->km_kind = CHAN_K_REPLY;
		sc->sc_km->km_token = m.cm_token;
	} else if ((uap->flags & CHAN_ASYNC_CALL) != 0) {
		sc->sc_km->km_kind = CHAN_K_REQUEST;
		cc = chan_call_alloc(ce, NULL, NULL);
	} else
		sc->sc_km->km_kind = CHAN_K_EVENT;
	error = chan_move_hold(td, sc, uap->flags, moved, &nmoved);
	if (error != 0) {
		if (cc != NULL)
			chan_call_free(cc);
		goto free;
	}
	error = chan_send_commit(td, ce, sc, wait, sbt, cc, &token);
	if (error != 0) {
		chan_send_move(td, uap->fd, sc->sc_fds, moved, nmoved, false);
		if (cc != NULL)
			chan_call_free(cc);
		goto free;
	}
	if (cc != NULL) {
		/*
		 * The caller learns its token in cm_token of its message, as
		 * chan_call(2) does: the reply comes as CHAN_RF_REPLY with it.
		 * (The record may be gone already: its reply may have come.)
		 * The probe above proved the field writable; only another
		 * thread unmapping it since can make this fail, and the
		 * request is sent by then.
		 */
		(void)copyout(&token, &uap->msg->cm_token, sizeof(token));
	}
	chan_send_move(td, uap->fd, sc->sc_fds, moved, nmoved, true);
free:
	chan_kmsg_free1(td, sc->sc_km);
	free(sc, M_TEMP);
out:
	fdrop(fp, td);
	return (error);
}

/*
 * Receiving.
 */

#ifdef MAC
/*
 * The receiver's policy admits a descriptor arriving over a channel, with
 * the thread marked so that capprotect's CP_SF_NOFDRECV can tell it from
 * SCM_RIGHTS (owner N4; mac_capability_capprotect(4)).
 */
static int
chan_check_receive(struct thread *td, struct file *fp)
{
	int error;

	MPASS(td == curthread);
	MPASS((td->td_pflags2 & TDP2_CAPCHAN_RECV) == 0);
	td->td_pflags2 |= TDP2_CAPCHAN_RECV;
	error = mac_file_check_receive(td->td_ucred, fp);
	td->td_pflags2 &= ~TDP2_CAPCHAN_RECV;
#ifdef CHAN_TEST_HOOKS
	if (error == 0 && atomic_load_int(&chan_test_refuse_recv) != 0)
		error = EACCES;
#endif
	return (error);
}
#endif

/*
 * Whether km fits the receive buffers of m; if not, m reports the sizes
 * the message needs (EMSGSIZE).
 */
static bool
chan_kmsg_fits(const struct chan_kmsg *km, struct chan_msg *m)
{
	bool fits;

	fits = km->km_len <= m->cm_len && (km->km_nfds == 0 ||
	    (m->cm_fds != NULL && km->km_nfds <= m->cm_nfds));
	if (!fits) {
		m->cm_len = km->km_len;
		m->cm_nfds = km->km_nfds;
	}
	return (fits);
}

/*
 * Delivering a message is in two steps, so that nothing is consumed before
 * the receive commits (5.2), as a message too large for the buffers stays
 * queued (EMSGSIZE).  chan_deliver_prep() does everything that can fail
 * while the message is still where it was (the head of its queue, held
 * there by CE_RCVBUSY, or the reply in this thread's own call record): it
 * copies out the payload and the stamp, has the receiver's policy admit
 * each descriptor, writes the descriptor arrays once to prove them
 * writable; then chan_deliver_reserve() reserves every slot with
 * fdallocn(), the table then staying locked.  A failure (EFAULT, a policy's
 * refusal, EMFILE) leaves the message where it was, to be received again.
 * The caller then takes the message, and chan_deliver_commit() installs all
 * its descriptors under that one hold of the table lock.  A message that
 * carries ends or listeners holds the collector's lock shared (5.8) from
 * the reservation to the install only: no user memory and no policy check
 * under it, so a slow page-in cannot hold every carrying send and receive
 * behind a waiting pass.
 */
struct chan_rcvctx {
	int		rc_fds[CHAN_MAX_FDS];
	struct chan_fdinfo rc_info[CHAN_MAX_FDS];
	u_int		rc_nfds;	/* slots reserved; the table locked */
	int		rc_oflags;	/* the receive's O_CLOEXEC, O_CLOFORK */
	bool		rc_compat;	/* a shim receive (S2-S5) */
};

/* The O_* install flags of CHAN_CLOEXEC and CHAN_CLOFORK on a receive. */
static int
chan_recv_oflags(int flags)
{
	return (((flags & CHAN_CLOEXEC) != 0 ? O_CLOEXEC : 0) |
	    ((flags & CHAN_CLOFORK) != 0 ? O_CLOFORK : 0));
}

static int
chan_deliver_prep(struct thread *td, struct chan_kmsg *km, struct chan_msg *m,
    struct chan_rcvctx *rc)
{
	u_int i, nfds;
	int error;

	nfds = km->km_nfds;
	rc->rc_nfds = 0;
	if (km->km_len > 0) {
		error = copyout(km->km_data, m->cm_data, km->km_len);
		if (error != 0)
			return (error);
	}
	if (m->cm_stamp != NULL) {
		error = copyout(&km->km_stamp, m->cm_stamp,
		    sizeof(km->km_stamp));
		if (error != 0)
			return (error);
	}
	if (nfds == 0)
		return (0);
#ifdef MAC
	/* The receiver's policy admits each before any is installed. */
	for (i = 0; i < nfds; i++) {
		error = chan_check_receive(td, km->km_fds[i].kf_fp);
		if (error != 0)
			return (error);
	}
#endif
	for (i = 0; i < nfds; i++) {
		chan_fd_describe(&km->km_fds[i], &rc->rc_info[i],
		    rc->rc_compat);
		rc->rc_fds[i] = -1;
	}
	/* The arrays the results go to; cm_fds is written again below. */
	error = copyout(rc->rc_fds, m->cm_fds, nfds * sizeof(int));
	if (error == 0 && m->cm_fdinfo != NULL)
		error = copyout(rc->rc_info, m->cm_fdinfo,
		    nfds * sizeof(rc->rc_info[0]));
	if (error != 0)
		return (error);
	return (0);
}

/*
 * Reserve the message's descriptor slots (fdallocn()); with slots the
 * table stays locked until chan_deliver_commit() or chan_deliver_abort().
 * Kernel work only: the collector's shared lock (5.8) may be held here,
 * and is held across nothing that touches user memory or a policy.
 */
static int
chan_deliver_reserve(struct thread *td, struct chan_kmsg *km,
    struct chan_rcvctx *rc)
{
	struct filedesc *fdp;
	int error;

	rc->rc_nfds = 0;
	if (km->km_nfds == 0)
		return (0);
	fdp = td->td_proc->p_fd;
	FILEDESC_XLOCK(fdp);
	error = fdallocn(td, 0, rc->rc_fds, km->km_nfds);
	if (error != 0) {
		FILEDESC_XUNLOCK(fdp);
		return (error);
	}
	rc->rc_nfds = km->km_nfds;
	return (0);
}

/* The message is not taken after all: the reserved slots go back. */
static void
chan_deliver_abort(struct thread *td, struct chan_rcvctx *rc)
{
	if (rc->rc_nfds == 0)
		return;
	fdunallocn(td, rc->rc_fds, rc->rc_nfds);
	FILEDESC_XUNLOCK(td->td_proc->p_fd);
	rc->rc_nfds = 0;
}

/*
 * The message is taken: install its descriptors, with the sender's states,
 * in the slots chan_deliver_prep() reserved, unlock the table, report them,
 * set the receive fields of m (cm_len, cm_nfds, cm_token; the caller sets
 * cm_flags) and free km.  It is delivered from here on: a copyout of the
 * descriptor numbers that fails (the array unmapped by another thread since
 * it was proved writable) is reported, and the descriptors stay installed.
 */
static int
chan_deliver_commit(struct thread *td, struct chan_kmsg *km,
    struct chan_msg *m, struct chan_rcvctx *rc, bool *gcheldp)
{
	struct fdinstall_prop prop;
	struct filedesc *fdp;
	struct chan_kfd *kf;
	u_int i, nfds;
	int error;

	nfds = km->km_nfds;
	MPASS(rc->rc_nfds == nfds);
#ifdef CHAN_TEST_HOOKS
	if (km->km_nchan > 0)
		chan_test_hold_recv();
#endif
	fdp = td->td_proc->p_fd;
	error = 0;
	for (i = 0; i < nfds; i++) {
		kf = &km->km_fds[i];
		prop.fip_xfer_state = kf->kf_xfer;
		prop.fip_cloexec_state = kf->kf_cloexec;
		prop.fip_clofork_state = kf->kf_clofork;
		prop.fip_fde_flags = kf->kf_fde_flags;
		/* The message's reference goes to the table. */
		_finstall_prop(fdp, kf->kf_fp, rc->rc_fds[i], rc->rc_oflags,
		    kf->kf_allrights ? NULL : &kf->kf_caps, &prop);
		/* Held by the table now, not in flight (5.8). */
		if (km->km_inflight)
			chan_gc_inflight_sub(kf->kf_fp);
		/*
		 * A socket's too, under the table lock that keeps the file
		 * alive, as unp_externalize_fp() (5.8b D1).
		 */
		if (km->km_unpcounted)
			(void)unp_gc_carry(kf->kf_fp, -1);
		kf->kf_fp = NULL;
		if (!kf->kf_allrights)
			memset(&kf->kf_caps, 0, sizeof(kf->kf_caps));
	}
	km->km_unpcounted = false;
	if (nfds > 0)
		FILEDESC_XUNLOCK(fdp);
	/* Installed: the collector may run; user memory comes after. */
	if (*gcheldp) {
		sx_sunlock(&chan_gc_lock);
		*gcheldp = false;
	}
	if (nfds > 0)
		error = copyout(rc->rc_fds, m->cm_fds, nfds * sizeof(int));
	rc->rc_nfds = 0;
	m->cm_len = km->km_len;
	m->cm_nfds = nfds;
	m->cm_token = km->km_kind == CHAN_K_EVENT ? 0 : km->km_token;
	chan_kmsg_free1(td, km);
	return (error);
}

/* The head of ce's queue is no longer being delivered. */
static void
chan_rcvbusy_clear_locked(struct chan_end *ce)
{
	mtx_assert(&ce->ce_pair->cp_mtx, MA_OWNED);
	ce->ce_flags &= ~CE_RCVBUSY;
	if ((ce->ce_flags & CE_RCVBUSYWAIT) != 0) {
		ce->ce_flags &= ~CE_RCVBUSYWAIT;
		wakeup(&ce->ce_rcv_msgs);
	}
}

/*
 * Receive the head of ce's queue into m (its buffers the caller's), as
 * chan_recv(2) and the shim's RECVMSG: wait for one if wait (to the
 * deadline sbt), else EAGAIN; EMSGSIZE leaves it queued with the sizes it
 * needs in m.  With ro (the shim), its stamps are reported there and
 * m->cm_stamp is not written.
 */
static int
chan_recv_common(struct thread *td, struct chan_end *ce, struct chan_msg *m,
    struct chan_rcvctx *rc, bool wait, sbintime_t sbt,
    struct chan_recv_out *ro)
{
	struct chanpair *cp;
	struct chan_kmsg *km;
	bool drop, empty, gcheld;
	int error;

	cp = ce->ce_pair;
	km = NULL;
	drop = false;
	empty = false;
	gcheld = false;
	mtx_lock(&cp->cp_mtx);
	for (;;) {
		if ((ce->ce_flags & CE_REVOKED) != 0) {
			error = EPERM;
			break;
		}
		/*
		 * A shut-down end delivers nothing more: its queue is being
		 * discarded, and a shutdown waiting for CE_RCVBUSY must not be
		 * starved by receivers that keep taking the head.
		 */
		if ((ce->ce_flags & CE_SHUTDOWN) != 0) {
			error = ECONNRESET;
			break;
		}
		km = STAILQ_FIRST(&ce->ce_rcvq);
		if (km != NULL && (ce->ce_flags & CE_RCVBUSY) == 0) {
			if (!chan_kmsg_fits(km, m)) {
				km = NULL;
				error = EMSGSIZE;
			}
			break;
		}
		if (km == NULL) {
			error = chan_end_dead_error(ce);
			if (error != 0)
				break;
		}
		if (!wait) {
			km = NULL;
			error = EAGAIN;
			break;
		}
		if (chan_deadline_passed(sbt)) {
			km = NULL;
			error = ETIMEDOUT;
			break;
		}
		if (km == NULL) {
			ce->ce_flags |= CE_RCVWAIT;
			error = chan_sleep(&ce->ce_rcvq, &cp->cp_mtx,
			    rc->rc_compat ? "mac_capabilityrv" : "chanrcv",
			    sbt, ce->ce_id, 'r');
		} else {
			/* Another receiver is delivering the head. */
			km = NULL;
			ce->ce_flags |= CE_RCVBUSYWAIT;
			error = chan_sleep(&ce->ce_rcv_msgs, &cp->cp_mtx,
			    "chanrbsy", sbt, ce->ce_id, 'b');
		}
		if (error != 0)
			break;
	}
	if (km != NULL) {
		/*
		 * The head stays queued, and is the head, while CE_RCVBUSY is
		 * set: other receivers wait, a shutdown waits, and the end
		 * cannot close under this file reference.
		 */
		ce->ce_flags |= CE_RCVBUSY;
		mtx_unlock(&cp->cp_mtx);
		error = chan_deliver_prep(td, km, m, rc);
		/*
		 * Ends or listeners it carries: the collector waits from the
		 * slot reservation until they are installed (5.8), so it sees
		 * them queued or held.  User memory and the policy checks are
		 * done above, outside that lock.
		 */
		if (error == 0) {
			gcheld = km->km_nchan > 0;
			if (gcheld)
				sx_slock(&chan_gc_lock);
			error = chan_deliver_reserve(td, km, rc);
		}
		/* Slots reserved, the table is locked: FILEDESC -> cp_mtx. */
		mtx_lock(&cp->cp_mtx);
		KASSERT(STAILQ_FIRST(&ce->ce_rcvq) == km,
		    ("chan_recv_common: end %ju head moved",
		    (uintmax_t)ce->ce_id));
		if (error == 0 && (ce->ce_flags & CE_REVOKED) != 0)
			error = EPERM;
		/*
		 * The shim (S2-S5) consumes a message it could not deliver
		 * (a copyout, a receive policy, no descriptor slot), as dev's
		 * device receive did (13.2); chan_recv(2) keeps it queued.
		 */
		else if (error != 0 && rc->rc_compat)
			drop = true;
		if (error == 0 || drop) {
			STAILQ_REMOVE_HEAD(&ce->ce_rcvq, km_link);
			ce->ce_rcv_msgs--;
			ce->ce_rcv_bytes -= km->km_charge;
			if (km->km_compat != NULL)
				ce->ce_compat.cce_msgs--;
			empty = STAILQ_EMPTY(&ce->ce_rcvq);
			chan_room_made_locked(ce);
			if (!drop)
				SDT_PROBE4(chan, , , recv, ce->ce_id,
				    km->km_kind, km->km_len, km->km_nfds);
		}
		chan_rcvbusy_clear_locked(ce);
	}
	mtx_unlock(&cp->cp_mtx);
	if (km != NULL && error != 0)
		chan_deliver_abort(td, rc);
	else if (km != NULL) {
		m->cm_flags = (empty ? CHAN_RF_EMPTY : 0) |
		    (km->km_kind == CHAN_K_REQUEST ? CHAN_RF_REQUEST : 0) |
		    (km->km_kind == CHAN_K_REPLY ? CHAN_RF_REPLY : 0);
		if (ro != NULL) {
			ro->cro_stamp = km->km_stamp;
			ro->cro_have_compat = km->km_compat != NULL;
			if (ro->cro_have_compat)
				ro->cro_compat = *km->km_compat;
			ro->cro_empty = empty;
		}
		error = chan_deliver_commit(td, km, m, rc, &gcheld);
	}
	if (gcheld)
		sx_sunlock(&chan_gc_lock);
	/* No lock held: the files it carries may be the last references. */
	if (drop)
		chan_kmsg_free1(td, km);
	return (error);
}

#define	CHAN_RECV_FLAGS	(CHAN_WAIT | CHAN_CLOEXEC | CHAN_CLOFORK)

int
sys_chan_recv(struct thread *td, struct chan_recv_args *uap)
{
	struct chan_rcvctx rc;
	struct chan_end *ce;
	struct chan_msg m;
	struct file *fp;
	sbintime_t sbt;
	bool wait;
	int error;

	AUDIT_ARG_FD(uap->fd);
	AUDIT_ARG_FFLAGS(uap->flags);
	if ((uap->flags & ~CHAN_RECV_FLAGS) != 0)
		return (EINVAL);
	error = copyin(uap->msg, &m, sizeof(m));
	if (error != 0)
		return (error);
	error = chan_fget(td, uap->fd, &cap_recv_rights, &chan_end_ops, &fp);
	if (error != 0)
		return (error);
	ce = fp->f_data;
	rc.rc_oflags = chan_recv_oflags(uap->flags);
	rc.rc_compat = false;
	error = chan_deadline(uap->deadline, uap->flags, fp, &wait, &sbt);
	if (error != 0)
		goto out;
#ifdef MAC
	error = mac_chan_check_recv(td->td_ucred, ce);
	if (error != 0)
		goto out;
#endif
	error = chan_recv_common(td, ce, &m, &rc, wait, sbt, NULL);
	if (error == 0 || error == EMSGSIZE) {
		int error2;

		/* EMSGSIZE reports the sizes the message needs (R6). */
		error2 = copyout(&m, uap->msg, sizeof(m));
		if (error == 0)
			error = error2;
	}
out:
	fdrop(fp, td);
	return (error);
}

/*
 * Calls (5.4).
 */

/*
 * This thread's parked record with this token for this request struct, or
 * NULL.
 */
static struct chan_call *
chan_parked_find(struct thread *td, uint64_t token, const void *ureq)
{
	struct chan_call *cc;

	LIST_FOREACH(cc, &td->td_chan_parked, cc_tlink)
		if (cc->cc_token == token && cc->cc_ureq == ureq)
			return (cc);
	return (NULL);
}

/*
 * Take this thread's record off its lists and free it, with its reply and
 * what it held of its end's bound.  The record's own pair mutex only
 * (rule 10): never another's.
 */
static void
chan_call_abandon(struct thread *td, struct chan_call *cc)
{
	struct chanpair *cp;
	struct chan_kmsg *reply;

	MPASS(cc->cc_td == td);
	cp = cc->cc_pair;
	LIST_REMOVE(cc, cc_tlink);
	mtx_lock(&cp->cp_mtx);
	if (cc->cc_state != CC_DEAD) {
		LIST_REMOVE(cc, cc_elink);
		chan_call_uncharge_locked(cc);
	}
	reply = cc->cc_reply;
	cc->cc_reply = NULL;
	mtx_unlock(&cp->cp_mtx);
	chan_call_free(cc);
	chan_kmsg_free1(td, reply);
	chan_pair_rele(cp);
}

/* Free this thread's dead records (rule 10). */
static void
chan_parked_reap(struct thread *td)
{
	struct chan_call *cc, *tcc;

	LIST_FOREACH_SAFE(cc, &td->td_chan_parked, cc_tlink, tcc)
		if (atomic_load_int(&cc->cc_state) == CC_DEAD)
			chan_call_abandon(td, cc);
}

void
chan_thread_exit(struct thread *td)
{
	struct chan_call *cc;

	while ((cc = LIST_FIRST(&td->td_chan_parked)) != NULL)
		chan_call_abandon(td, cc);
}

/* The caller's request struct: cm_flags and cm_token as it left them. */
static int
chan_call_write_req(struct chan_msg *ureq, uint32_t flags, uint64_t token)
{
	int error;

	error = copyout(&flags, &ureq->cm_flags, sizeof(flags));
	if (error == 0)
		error = copyout(&token, &ureq->cm_token, sizeof(token));
	return (error);
}

#define	CHAN_CALL_FLAGS	(CHAN_WAIT | CHAN_MOVE | CHAN_LOCK_INHERIT |	\
	CHAN_CALL_RESUME | CHAN_CLOEXEC | CHAN_CLOFORK)

/*
 * Wait for, and take, the reply of cc, which is this thread's and on its
 * end's list (CC_WAITING).  Returns with cc either finished (freed; on
 * success the reply delivered into *rep) or parked on this thread's list
 * (*parkedp): on ERESTART, EINTR and EMSGSIZE, and when the reply cannot
 * be delivered (EFAULT, a policy's refusal, EMFILE), the reply then kept
 * (rule 3, rule 7).  Parked, the record keeps its reply charged to its
 * end's bound (rule 8); if the bound cannot take the reply, the reply is
 * discarded and the call ends with ENOBUFS instead.  A revoked end gives
 * EPERM and delivers nothing (5.9).
 */
static int
chan_call_wait(struct thread *td, struct chan_call *cc, struct chan_msg *rep,
    sbintime_t sbt, int oflags, bool *parkedp)
{
	struct chan_rcvctx rc;
	struct chanpair *cp;
	struct chan_end *ce;
	struct chan_kmsg *km, *discard;
	bool gcheld, park;
	int error;

	cp = cc->cc_pair;
	ce = cc->cc_end;
	km = discard = NULL;
	gcheld = park = false;
	*parkedp = false;
	rc.rc_oflags = oflags;
	rc.rc_compat = false;
	rc.rc_nfds = 0;
	mtx_lock(&cp->cp_mtx);
	for (;;) {
		if (cc->cc_state == CC_DEAD) {
			error = ECANCELED;
			break;
		}
		if ((ce->ce_flags & CE_REVOKED) != 0) {
			error = EPERM;
			break;
		}
		if ((cc->cc_flags & CC_NOBUFS) != 0) {
			error = ENOBUFS;
			break;
		}
		if (cc->cc_reply != NULL) {
			if (!chan_kmsg_fits(cc->cc_reply, rep)) {
				error = EMSGSIZE;
				park = true;
				break;
			}
			km = cc->cc_reply;
			error = 0;
			break;
		}
		error = chan_end_dead_error(ce);
		if (error != 0)
			break;
		error = chan_sleep(cc, &cp->cp_mtx, "chancall", sbt, ce->ce_id,
		    'c');
		/* A reply that came with the signal is the answer. */
		if ((error == ERESTART || error == EINTR) &&
		    cc->cc_reply != NULL)
			continue;
		if (error == ERESTART || error == EINTR)
			park = true;
		if (error != 0)
			break;
	}
	if (km != NULL) {
		/*
		 * The reply stays in the record while it is prepared: only
		 * this thread takes it, its end cannot close under the
		 * caller's file reference, and a shutdown or a revocation
		 * leaves a record's reply alone.
		 */
		mtx_unlock(&cp->cp_mtx);
		error = chan_deliver_prep(td, km, rep, &rc);
		/* Ends or listeners it carries: the collector waits (5.8). */
		if (error == 0) {
			gcheld = km->km_nchan > 0;
			if (gcheld)
				sx_slock(&chan_gc_lock);
			error = chan_deliver_reserve(td, km, &rc);
		}
		mtx_lock(&cp->cp_mtx);
		if (error != 0)
			park = true;
		else if ((ce->ce_flags & CE_REVOKED) != 0)
			error = EPERM;
		if (error == 0)
			cc->cc_reply = NULL;
		else
			km = NULL;
	}
	if (park) {
		/* Parked: its reply, kept or still to come, is charged. */
		cc->cc_state = CC_PARKED;
		if (!chan_call_charge_reply_locked(cc)) {
			discard = cc->cc_reply;
			cc->cc_reply = NULL;
			error = ENOBUFS;
			park = false;
		}
	}
	if (park) {
		mtx_unlock(&cp->cp_mtx);
		LIST_INSERT_HEAD(&td->td_chan_parked, cc, cc_tlink);
		*parkedp = true;
		chan_deliver_abort(td, &rc);
		if (gcheld)
			sx_sunlock(&chan_gc_lock);
		return (error);
	}
	if (cc->cc_state != CC_DEAD) {
		LIST_REMOVE(cc, cc_elink);
		chan_call_uncharge_locked(cc);
	}
	if (cc->cc_reply != NULL) {
		/* Over: a reply already here is discarded. */
		discard = cc->cc_reply;
		cc->cc_reply = NULL;
	}
	mtx_unlock(&cp->cp_mtx);
	/*
	 * The table lock (held with reserved slots) goes before any message
	 * is freed: closing a carried file can take it (closef()).
	 */
	if (km != NULL) {
		MPASS(discard == NULL);
		error = chan_deliver_commit(td, km, rep, &rc, &gcheld);
	} else
		chan_deliver_abort(td, &rc);
	if (gcheld)
		sx_sunlock(&chan_gc_lock);
	chan_kmsg_free1(td, discard);
	chan_call_free(cc);
	chan_pair_rele(cp);
	return (error);
}

int
sys_chan_call(struct thread *td, struct chan_call_args *uap)
{
	cap_rights_t rights;
	struct file *moved[CHAN_MAX_FDS];
	struct chan_sendctx *sc;
	struct chan_call *cc;
	struct chan_end *ce;
	struct chan_msg req, rep;
	struct file *fp;
	sbintime_t sbt;
	uint64_t token;
	bool parked, resume, set, wait;
	u_int nmoved;
	int error, error2;

	AUDIT_ARG_FD(uap->fd);
	AUDIT_ARG_FFLAGS(uap->flags);
	if ((uap->flags & ~CHAN_CALL_FLAGS) != 0)
		return (EINVAL);
	error = copyin(uap->request, &req, sizeof(req));
	if (error == 0)
		error = copyin(uap->reply, &rep, sizeof(rep));
	if (error != 0)
		return (error);
	/* This thread's dead records go first (rule 10). */
	chan_parked_reap(td);
	resume = (uap->flags & CHAN_CALL_RESUME) != 0;
	set = (req.cm_flags & CHAN_RF_REQUEST) != 0;
	if (resume && !set)
		return (EINVAL);
	cc = chan_parked_find(td, req.cm_token, uap->request);
	if (!set && cc != NULL) {
		/* The caller reused the struct: the old call is abandoned. */
		chan_call_abandon(td, cc);
		cc = NULL;
	}
	if (set && cc == NULL) {
		/* Cancelled, timed out another way, or its end closed. */
		(void)chan_call_write_req(uap->request,
		    req.cm_flags & ~CHAN_RF_REQUEST, req.cm_token);
		return (ECANCELED);
	}

	/* A call sends and receives. */
	cap_rights_init(&rights, CAP_SEND, CAP_RECV);
	error = chan_fget(td, uap->fd, &rights, &chan_end_ops, &fp);
	if (error != 0) {
		fp = NULL;
		goto drop;
	}
	ce = fp->f_data;
	/*
	 * A call may always wait for its reply, whatever O_NONBLOCK: what it
	 * returns is the answer, so a deadline is never malformed here.  The
	 * wait for room to send the request follows chan_send(2): EAGAIN on
	 * a non-blocking descriptor without CHAN_WAIT.
	 */
	error = chan_deadline(uap->deadline, uap->flags | CHAN_WAIT, fp, &wait,
	    &sbt);
	wait = (uap->flags & CHAN_WAIT) != 0 || (fp->f_flag & FNONBLOCK) == 0;
	if (error == 0 && cc != NULL && cc->cc_end != ce)
		error = EINVAL;	/* a resume names the record's end */
	if (error != 0)
		goto drop;
	if (cc != NULL) {
		/* Resume (rule 4): no send; the reply is a receive. */
#ifdef MAC
		error = mac_chan_check_recv(td->td_ucred, ce);
		if (error != 0)
			goto drop;
#endif
		LIST_REMOVE(cc, cc_tlink);
		mtx_lock(&cc->cc_pair->cp_mtx);
		if (cc->cc_state == CC_PARKED)
			cc->cc_state = CC_WAITING;
		mtx_unlock(&cc->cc_pair->cp_mtx);
		SDT_PROBE2(chan, , , call__resume, ce->ce_id, cc->cc_token);
	} else {
#ifdef MAC
		error = mac_chan_check_send(td->td_ucred, ce, req.cm_nfds);
		if (error == 0)
			error = mac_chan_check_recv(td->td_ucred, ce);
		if (error != 0)
			goto drop;
#endif
		/*
		 * The token and CHAN_RF_REQUEST go back into the request
		 * struct once the request is sent: a struct that cannot take
		 * them is EFAULT before anything is sent (the probe writes
		 * back the values read).
		 */
		error = chan_call_write_req(uap->request, req.cm_flags,
		    req.cm_token);
		if (error != 0)
			goto drop;
		sc = malloc(sizeof(*sc), M_TEMP, M_WAITOK | M_ZERO);
		error = chan_send_build(td, ce, &req, uap->flags, sc);
		if (error != 0) {
			chan_kmsg_free1(td, sc->sc_km);
			free(sc, M_TEMP);
			goto drop;
		}
		sc->sc_km->km_kind = CHAN_K_REQUEST;
		error = chan_move_hold(td, sc, uap->flags, moved, &nmoved);
		if (error != 0) {
			chan_kmsg_free1(td, sc->sc_km);
			free(sc, M_TEMP);
			goto drop;
		}
		cc = chan_call_alloc(ce, td, uap->request);
		refcount_acquire(&ce->ce_pair->cp_refs);
		error = chan_send_commit(td, ce, sc, wait, sbt, cc, &token);
		chan_kmsg_free1(td, sc->sc_km);
		chan_send_move(td, uap->fd, sc->sc_fds, moved, nmoved,
		    error == 0);
		free(sc, M_TEMP);
		if (error != 0) {
			chan_call_free(cc);
			chan_pair_rele(ce->ce_pair);
			cc = NULL;
			goto drop;
		}
		SDT_PROBE2(chan, , , call__start, ce->ce_id, cc->cc_token);
		/*
		 * Committed: the token and CHAN_RF_REQUEST reach the caller's
		 * struct before any sleep (rule 1).  A failure abandons the
		 * record; the request stays sent.
		 */
		error = chan_call_write_req(uap->request,
		    req.cm_flags | CHAN_RF_REQUEST, cc->cc_token);
		if (error != 0) {
			LIST_INSERT_HEAD(&td->td_chan_parked, cc, cc_tlink);
			/* Abandoned at drop. */
			goto drop;
		}
		req.cm_token = cc->cc_token;
	}
	req.cm_flags |= CHAN_RF_REQUEST;
	error = chan_call_wait(td, cc, &rep, sbt, chan_recv_oflags(uap->flags),
	    &parked);
	SDT_PROBE3(chan, , , call__done, ce->ce_id, req.cm_token, error);
	if (error == 0 || error == EMSGSIZE) {
		/* A call's reply carries no receive flags (CHAN_RF_*). */
		rep.cm_flags = 0;
		error2 = copyout(&rep, uap->reply, sizeof(rep));
		if (error == 0)
			error = error2;
	}
	fdrop(fp, td);
	if (parked)
		return (error);
	goto clear;
drop:
	/* A resume that fails before its wait ends the record (rule 3). */
	if (cc != NULL)
		chan_call_abandon(td, cc);
	if (fp != NULL)
		fdrop(fp, td);
clear:
	/* Every other return clears CHAN_RF_REQUEST (rule 3). */
	if (set || (req.cm_flags & CHAN_RF_REQUEST) != 0)
		(void)chan_call_write_req(uap->request,
		    req.cm_flags & ~CHAN_RF_REQUEST, req.cm_token);
	return (error);
}

/*
 * chan_ctl(2).
 */

static int
chan_ctl_shutdown(struct chan_end *ce, struct thread *td)
{
	struct chanpair *cp;
	struct chan_msgq freeq;
	struct chan_call *cc;

	cp = ce->ce_pair;
	STAILQ_INIT(&freeq);
	mtx_lock(&cp->cp_mtx);
	if ((ce->ce_flags & CE_SHUTDOWN) == 0) {
		ce->ce_flags |= CE_SHUTDOWN;
		SDT_PROBE1(chan, , , shutdown, ce->ce_id);
		chan_end_wake_locked(ce);
		/* A receive delivering the head finishes first. */
		while ((ce->ce_flags & CE_RCVBUSY) != 0) {
			ce->ce_flags |= CE_RCVBUSYWAIT;
			mtx_sleep(&ce->ce_rcv_msgs, &cp->cp_mtx, PSOCK,
			    "chanshut", 0);
		}
		/*
		 * What it held cannot be received any more; its account
		 * goes, the reservations of its records with it.
		 */
		STAILQ_CONCAT(&freeq, &ce->ce_rcvq);
		ce->ce_rcv_msgs = 0;
		ce->ce_compat.cce_msgs = 0;
		ce->ce_rcv_bytes = 0;
		LIST_FOREACH(cc, &ce->ce_calls, cc_elink) {
			cc->cc_charged = 0;
			cc->cc_flags &= ~CC_REPLYCHG;
		}
		if ((ce->ce_peer->ce_flags & CE_CLOSED) == 0) {
			ce->ce_peer->ce_flags |= CE_PEER_CLOSED;
			SDT_PROBE1(chan, , , peer__close, ce->ce_peer->ce_id);
			chan_end_wake_locked(ce->ce_peer);
		}
	}
	mtx_unlock(&cp->cp_mtx);
	chan_msgq_free(td, &freeq);
	return (0);
}

/*
 * Shut a listener down (CHAN_CTL_SHUTDOWN), as shutdown(2) on a listening
 * socket: its accepts, sleeping or later, give ECONNABORTED once no
 * connection is pending (the pending ones can still be accepted); its
 * connectors and new connections see ECONNRESET.
 */
static void
chan_listener_shutdown(struct chanlistener *cl)
{
	mtx_lock(&cl->cl_mtx);
	if ((cl->cl_flags & CL_SHUTDOWN) == 0) {
		cl->cl_flags |= CL_SHUTDOWN;
		if ((cl->cl_flags & (CL_ACCWAIT | CL_CONWAIT)) != 0) {
			cl->cl_flags &= ~(CL_ACCWAIT | CL_CONWAIT);
			wakeup(&cl->cl_pending);
			wakeup(&cl->cl_npending);
		}
		selwakeuppri(&cl->cl_sel, PSOCK);
		KNOTE_LOCKED(&cl->cl_sel.si_note, 0);
		selwakeuppri(&cl->cl_csel, PSOCK);
		KNOTE_LOCKED(&cl->cl_csel.si_note, 0);
	}
	mtx_unlock(&cl->cl_mtx);
}

/*
 * Cancel a call record by token (rule 6): this thread's parked record on
 * this end, else this end's async record.
 */
static int
chan_ctl_cancel(struct chan_end *ce, struct thread *td, uint64_t token)
{
	struct chanpair *cp;
	struct chan_call *cc;

	LIST_FOREACH(cc, &td->td_chan_parked, cc_tlink)
		if (cc->cc_end == ce && cc->cc_token == token)
			break;
	if (cc != NULL) {
		chan_call_abandon(td, cc);
		return (0);
	}
	cp = ce->ce_pair;
	mtx_lock(&cp->cp_mtx);
	cc = chan_call_find_locked(ce, token);
	if (cc == NULL || cc->cc_state != CC_ASYNC) {
		mtx_unlock(&cp->cp_mtx);
		return (ENOENT);
	}
	LIST_REMOVE(cc, cc_elink);
	chan_call_uncharge_locked(cc);
	mtx_unlock(&cp->cp_mtx);
	chan_call_free(cc);
	return (0);
}

int
sys_chan_ctl(struct thread *td, struct chan_ctl_args *uap)
{
	struct chan_info ci;
	struct chan_end *ce;
	struct chanlistener *cl;
	struct file *fp;
	uint64_t token;
	const cap_rights_t *rights;
	int error, ifd;

	AUDIT_ARG_FD(uap->fd);
	AUDIT_ARG_CMD(uap->op);
	switch (uap->op) {
	case CHAN_CTL_INFO:
		rights = &cap_fstat_rights;
		break;
	case CHAN_CTL_SHUTDOWN:
	case CHAN_CTL_CANCEL:
		rights = &cap_shutdown_rights;
		break;
	case CHAN_CTL_BIND_SYSTEM:
		rights = &cap_listen_rights;
		break;
	default:
		return (EINVAL);
	}
	error = fget(td, uap->fd, rights, &fp);
	if (error != 0)
		return (error);
	if (fp->f_type != DTYPE_CHANNEL) {
		error = EINVAL;
		goto out;
	}
	ce = chan_file_end(fp);
#ifdef MAC
	/* An end's policy (a binding, 13 D-S2.1); listeners have none. */
	if (ce != NULL) {
		error = mac_chan_check_ctl(td->td_ucred, ce);
		if (error != 0)
			goto out;
	}
#endif
	switch (uap->op) {
	case CHAN_CTL_INFO:
		if (ce != NULL) {
			mtx_lock(&ce->ce_pair->cp_mtx);
			chan_info_fill_end(ce, &ci);
			mtx_unlock(&ce->ce_pair->cp_mtx);
		} else {
			cl = fp->f_data;
			mtx_lock(&cl->cl_mtx);
			chan_info_fill_listener(fp, cl, &ci);
			mtx_unlock(&cl->cl_mtx);
		}
		error = copyout(&ci, uap->arg, sizeof(ci));
		break;
	case CHAN_CTL_SHUTDOWN:
		if (ce != NULL)
			error = chan_ctl_shutdown(ce, td);
		else if (fp->f_ops == &chan_listener_ops)
			chan_listener_shutdown(fp->f_data);
		else
			error = EINVAL;
		break;
	case CHAN_CTL_CANCEL:
		if (ce == NULL) {
			error = EINVAL;
			break;
		}
		error = copyin(uap->arg, &token, sizeof(token));
		if (error == 0)
			error = chan_ctl_cancel(ce, td, token);
		break;
	case CHAN_CTL_BIND_SYSTEM:
		if (fp->f_ops != &chan_listener_ops) {
			error = EINVAL;
			break;
		}
		error = copyin(uap->arg, &ifd, sizeof(ifd));
		if (error != 0)
			break;
		/* Which issuer took over the default route of the host. */
		AUDIT_ARG_VALUE(ifd);
		error = chan_sysroute_bind(td, fp, ifd);
		break;
	}
out:
	fdrop(fp, td);
	return (error);
}

/*
 * The transition shim's core (S2-S5; channel-ipc-promotion.md 6 S2, 13).
 * sys_channel_compat.c answers the mac_capability(4) channel ioctls with
 * these, on the channel(4) internals.  Deleted in S5.
 */

void
chan_compat_register(const struct chan_compat_ops *ops)
{
	KASSERT(chan_compat_ops == NULL,
	    ("chan_compat_register: registered twice"));
	chan_compat_ops = ops;
}

const struct chan_compat_ops *
chan_compat_get_ops(void)
{
	return (chan_compat_ops);
}

/* As dev's SF_DEAD: the end or its peer is gone, shut down or revoked. */
bool
chan_compat_dead(struct chan_end *ce)
{
	bool dead;

	mtx_lock(&ce->ce_pair->cp_mtx);
	dead = chan_end_dead(ce);
	mtx_unlock(&ce->ce_pair->cp_mtx);
	return (dead);
}

/*
 * A shim send: an event to native receivers that carries the sender's
 * token and compat stamp, bounded by the shim's depth (13.3).  The pair
 * going away while it waits for room is EPIPE, as dev's wait gives.
 */
int
chan_compat_send(struct thread *td, struct chan_end *ce, int fd,
    const struct chan_compat_send *cs)
{
	struct file *moved[CHAN_MAX_FDS];
	struct chan_sendctx *sc;
	uint64_t token;
	u_int nmoved;
	int error;

	if (chan_compat_ops == NULL)
		return (ENXIO);
	sc = malloc(sizeof(*sc), M_TEMP, M_WAITOK | M_ZERO);
	sc->sc_compat = true;
	error = chan_send_build(td, ce, &cs->ccsd_msg, cs->ccsd_flags, sc);
	if (error != 0)
		goto free;
	sc->sc_km->km_kind = CHAN_K_EVENT;
	error = chan_move_hold(td, sc, cs->ccsd_flags, moved, &nmoved);
	if (error != 0)
		goto free;
	error = chan_send_commit(td, ce, sc, cs->ccsd_wait, cs->ccsd_sbt,
	    NULL, &token);
	chan_send_move(td, fd, sc->sc_fds, moved, nmoved, error == 0);
	if (error == ECONNRESET)
		error = EPIPE;
free:
	chan_kmsg_free1(td, sc->sc_km);
	free(sc, M_TEMP);
	return (error);
}

/*
 * A shim receive: as chan_recv(2), with the shim's wait and the stamps
 * reported in ro.
 */
int
chan_compat_recv(struct thread *td, struct chan_end *ce, struct chan_msg *m,
    bool wait, sbintime_t sbt, struct chan_recv_out *ro)
{
	struct chan_rcvctx rc;

	rc.rc_oflags = 0;
	rc.rc_compat = true;
	return (chan_recv_common(td, ce, m, &rc, wait, sbt, ro));
}

/* Remember a timed-out shim call's token; the oldest entry makes room. */
static void
chan_compat_cancel_locked(struct chan_end *ce, uint64_t token)
{
	struct chan_compat_end *cce = &ce->ce_compat;
	u_int slot;

	mtx_assert(&ce->ce_pair->cp_mtx, MA_OWNED);
	slot = cce->cce_cancel_next;
	cce->cce_cancel_next = (slot + 1) % CHAN_COMPAT_CANCELLED;
	if (cce->cce_cancelled[slot] == 0)
		cce->cce_ncancelled++;
	cce->cce_cancelled[slot] = token;
}

/*
 * The shim's CHANNEL_CALL, as dev's: the caller is entered as a waiter for
 * its token before the request is sent, so a reply that comes at once is
 * not missed; the reply is handed to it past the queue and its depth.  A
 * signal ends the wait with EINTR, never a restart (the request is never
 * sent again), and its late reply then queues for RECVMSG; a timeout
 * remembers the token, and its late reply is discarded; the pair going
 * away is ECONNRESET.  A reply too large for the buffers becomes the head
 * of the queue (EMSGSIZE).  As on dev, a reply that cannot be delivered
 * once taken (EFAULT, EMFILE, a policy's refusal) is lost.
 */
int
chan_compat_call(struct thread *td, struct chan_end *ce, int fd,
    const struct chan_compat_send *cs, struct chan_msg *rep, bool nowait,
    sbintime_t sbt, struct chan_recv_out *ro)
{
	struct chan_compat_waiter cw;
	struct chan_rcvctx rc;
	struct chanpair *cp;
	struct chan_kmsg *km;
	bool empty, gcheld;
	int error;

	cp = ce->ce_pair;
	cw.cw_token = cs->ccsd_msg.cm_token;
	cw.cw_msg = NULL;
	mtx_lock(&cp->cp_mtx);
	if (chan_end_dead(ce)) {
		mtx_unlock(&cp->cp_mtx);
		return (EPIPE);
	}
	LIST_INSERT_HEAD(&ce->ce_compat.cce_waiters, &cw, cw_link);
	mtx_unlock(&cp->cp_mtx);

	error = chan_compat_send(td, ce, fd, cs);
	mtx_lock(&cp->cp_mtx);
	if (error != 0) {
		/*
		 * Nothing was sent; a message with the token that came
		 * meanwhile cannot be told from a reply, and goes.
		 */
		km = cw.cw_msg;
		if (km == NULL)
			LIST_REMOVE(&cw, cw_link);
		mtx_unlock(&cp->cp_mtx);
		chan_kmsg_free1(td, km);
		return (error);
	}
	for (;;) {
		if (cw.cw_msg != NULL) {
			error = 0;
			break;
		}
		if (chan_end_dead(ce)) {
			error = ECONNRESET;
			break;
		}
		if (nowait) {
			error = ETIMEDOUT;
			break;
		}
		error = chan_sleep(&cw, &cp->cp_mtx, "mac_capabilitycl", sbt,
		    ce->ce_id, 'c');
		if (error != 0) {
			if (cw.cw_msg != NULL) {
				error = 0;	/* The reply raced the wakeup. */
				break;
			}
			if (error == ERESTART)
				error = EINTR;	/* Never send it again. */
			break;
		}
	}
	km = cw.cw_msg;
	if (km == NULL) {
		LIST_REMOVE(&cw, cw_link);
		if (error == ETIMEDOUT)
			chan_compat_cancel_locked(ce, cw.cw_token);
		mtx_unlock(&cp->cp_mtx);
		return (error);
	}
	if (!chan_kmsg_fits(km, rep)) {
		/*
		 * As a receive, it is not lost: the next message to take.  A
		 * head another receiver is delivering (CE_RCVBUSY) stays the
		 * head until that receive ends; this one follows it.
		 */
		if ((ce->ce_flags & CE_RCVBUSY) != 0)
			STAILQ_INSERT_AFTER(&ce->ce_rcvq,
			    STAILQ_FIRST(&ce->ce_rcvq), km, km_link);
		else
			STAILQ_INSERT_HEAD(&ce->ce_rcvq, km, km_link);
		ce->ce_rcv_msgs++;
		ce->ce_rcv_bytes += km->km_charge;
		if (km->km_compat != NULL)
			ce->ce_compat.cce_msgs++;
		if ((ce->ce_flags & CE_RCVWAIT) != 0) {
			ce->ce_flags &= ~CE_RCVWAIT;
			wakeup(&ce->ce_rcvq);
		}
		selwakeuppri(&ce->ce_sel, PSOCK);
		KNOTE_LOCKED(&ce->ce_sel.si_note, 0);
		chan_sigio_locked(ce);
		mtx_unlock(&cp->cp_mtx);
		return (EMSGSIZE);
	}
	empty = STAILQ_EMPTY(&ce->ce_rcvq);
	mtx_unlock(&cp->cp_mtx);

	rc.rc_oflags = 0;
	rc.rc_compat = true;
	gcheld = false;
	error = chan_deliver_prep(td, km, rep, &rc);
	if (error == 0) {
		gcheld = km->km_nchan > 0;
		if (gcheld)
			sx_slock(&chan_gc_lock);
		error = chan_deliver_reserve(td, km, &rc);
	}
	if (error != 0) {
		chan_deliver_abort(td, &rc);
		if (gcheld)
			sx_sunlock(&chan_gc_lock);
		chan_kmsg_free1(td, km);
		return (error);
	}
	rep->cm_flags = empty ? CHAN_RF_EMPTY : 0;
	ro->cro_stamp = km->km_stamp;
	ro->cro_have_compat = km->km_compat != NULL;
	if (ro->cro_have_compat)
		ro->cro_compat = *km->km_compat;
	ro->cro_empty = empty;
	error = chan_deliver_commit(td, km, rep, &rc, &gcheld);
	if (gcheld)
		sx_sunlock(&chan_gc_lock);
	return (error);
}

/*
 * The shim's TERMINATE, as dev's (13.2): the pair is dead for both ends.
 * Each keeps what is queued for it, then sees ECONNRESET; sends give EPIPE.
 * Not a revocation: nothing is refused with EPERM.  What dev held back in
 * the terminating instance's own queue goes: the shim messages ce sent
 * beyond the first tx_limit still queued at its peer (dev forwarded
 * tx_limit to the peer and kept the rest, up to queue_depth, in the
 * sender's queue, which its revoke drains).
 */
void
chan_compat_terminate(struct thread *td, struct chan_end *ce)
{
	struct chan_msgq freeq;
	struct chan_kmsg *km, *prev, *next;
	struct chanpair *cp;
	struct chan_end *x;
	u_int kept, limit;
	int i;

	cp = ce->ce_pair;
	STAILQ_INIT(&freeq);
	limit = chan_compat_ops != NULL ? chan_compat_ops->cco_tx_limit :
	    UINT_MAX;
	mtx_lock(&cp->cp_mtx);
	x = ce->ce_peer;
	if ((x->ce_flags & CE_CLOSED) == 0) {
		/* The head a receive is delivering is the first kept. */
		kept = 0;
		prev = NULL;
		for (km = STAILQ_FIRST(&x->ce_rcvq); km != NULL; km = next) {
			next = STAILQ_NEXT(km, km_link);
			if (km->km_compat == NULL || kept < limit) {
				if (km->km_compat != NULL)
					kept++;
				prev = km;
				continue;
			}
			if (prev == NULL)
				STAILQ_REMOVE_HEAD(&x->ce_rcvq, km_link);
			else
				STAILQ_REMOVE_AFTER(&x->ce_rcvq, prev, km_link);
			x->ce_rcv_msgs--;
			x->ce_rcv_bytes -= km->km_charge;
			x->ce_compat.cce_msgs--;
			STAILQ_INSERT_TAIL(&freeq, km, km_link);
		}
	}
	for (i = 0; i < 2; i++) {
		x = i == 0 ? ce : ce->ce_peer;
		if ((x->ce_flags & (CE_CLOSED | CE_PEER_CLOSED)) != 0)
			continue;
		x->ce_flags |= CE_PEER_CLOSED;
		SDT_PROBE1(chan, , , peer__close, x->ce_id);
		chan_end_wake_locked(x);
	}
	mtx_unlock(&cp->cp_mtx);
	/* No lock held: a carried file may be the last reference. */
	chan_msgq_free(td, &freeq);
}
