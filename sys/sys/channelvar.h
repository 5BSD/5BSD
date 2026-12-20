/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Kernel objects of channel(4) (sys/kern/sys_channel.c).
 *
 * A pair holds both ends of a connection and one mutex, cp_mtx, for both
 * ends' queues, flags, call records and knotes, as a pipe pair does: no
 * lock order exists between ends.  A listener has its own mutex, cl_mtx,
 * which is never held with a pair's.  Messages are freed by the thread
 * that drops the last reference to their queue, with no lock held; files
 * whose close frees a further queue are collected on that thread's
 * td_chan_defer list, so a chain of ends never recurses.
 *
 * Locking key: (c) constant after creation, (p) cp_mtx, (l) cl_mtx,
 * (t) only the owning thread, (a) atomic.
 */

#ifndef _SYS_CHANNELVAR_H_
#define	_SYS_CHANNELVAR_H_

#ifndef _KERNEL
#error "<sys/channelvar.h> is for the kernel"
#endif

#include <sys/_lock.h>
#include <sys/_mutex.h>
#include <sys/queue.h>
#include <sys/selinfo.h>
#include <sys/channel.h>
#include <sys/filedesc.h>

struct chanlistener;
struct chanpair;
struct file;
struct label;
struct proc;
struct sigio;
struct thread;
struct ucred;

/* One descriptor a message carries, with the state it is delivered with. */
struct chan_kfd {
	struct file	*kf_fp;		/* referenced; NULL once installed */
	struct filecaps	kf_caps;	/* rights the receiver gets */
	uint8_t		kf_xfer;	/* CAP_XFER_* */
	uint8_t		kf_cloexec;	/* CAP_CLOEXEC_* */
	uint8_t		kf_clofork;	/* CAP_CLOFORK_* */
	uint8_t		kf_allrights;	/* the sender's had no limit: installed
					   unrestricted (kf_caps unused) */
	int		kf_fde_flags;	/* UF_MMAP_CAPMODE, UF_LOOKUP_CAPMODE */
};

/*
 * The transition shim (sys_channel_compat.c; channel-ipc-promotion.md 6 S2
 * and 13; deleted in S5).  Ends made by mac_capability_channel_create(2)
 * are channel(4) ends that also answer the mac_capability(4) channel
 * ioctls with dev's results (cp_compat); every other end answers them
 * ENOTTY, as on dev.  What dev's receive reports and the audit
 * token does not hold is recorded at a shim send in a compat stamp that
 * only the shim reads; a native chan_recv(2) never sees it, nor the user
 * token it carries (a shim message is an event to it).  The sender's
 * image id and uniqueid are the audit token's (cs_token).
 */
struct chan_compat_stamp {
	uint64_t	ccs_token;	/* the sender's reply_token */
	uint64_t	ccs_responsible_uniqueid; /* cap_process(2) origin */
	int32_t		ccs_pid;
	int32_t		ccs_responsible_pid;
	uint32_t	ccs_uid;	/* cr_uid */
	uint32_t	ccs_gid;	/* cr_gid */
	int32_t		ccs_prison_id;
	uint8_t		ccs_abi;	/* SV_ABI_* */
	uint8_t		_pad[3];
};

/* A thread asleep in the shim's CHANNEL_CALL for the message with a token. */
struct chan_compat_waiter {
	LIST_ENTRY(chan_compat_waiter) cw_link;	/* (p) on cce_waiters */
	uint64_t	cw_token;		/* (c) */
	struct chan_kmsg *cw_msg;		/* (p) handed over */
};

/* Timed-out shim call tokens an end remembers (dev's per-instance ring). */
#define	CHAN_COMPAT_CANCELLED	16

/* The shim's state of an end (p, except cce_restrict). */
struct chan_compat_end {
	u_int		cce_msgs;	/* shim messages queued here */
	u_int		cce_restrict;	/* (a) CHAN_COMPAT_RF_*, one way */
	LIST_HEAD(, chan_compat_waiter) cce_waiters;
	uint64_t	cce_cancelled[CHAN_COMPAT_CANCELLED];
	u_int		cce_ncancelled;
	u_int		cce_cancel_next;
};
#define	CHAN_COMPAT_RF_NO_SEND	0x0001
#define	CHAN_COMPAT_RF_NO_RECV	0x0002
#define	CHAN_COMPAT_RF_NO_CALL	0x0004
#define	CHAN_COMPAT_RF_NO_MINT	0x0008

/* Message kinds, set by the kernel from the send flags. */
#define	CHAN_K_EVENT	1	/* no token */
#define	CHAN_K_REQUEST	2	/* token of the sender's end, a reply expected */
#define	CHAN_K_REPLY	3	/* the reply to an async request (queued) */

/* A queued message: one allocation, header, descriptors, payload. */
struct chan_kmsg {
	STAILQ_ENTRY(chan_kmsg) km_link;
	u_int		km_kind;	/* CHAN_K_* */
	u_int		km_nfds;
	size_t		km_len;
	u_int		km_charge;	/* against the receiving bound */
	u_int		km_nchan;	/* carried ends and listeners (5.8) */
	bool		km_inflight;	/* counted in flight (queued once) */
	bool		km_unpcounted;	/* raised its unix sockets' unp_msgcount
					   (5.8b); lowered once, at install
					   or at free */
	uint64_t	km_token;
	struct chan_stamp km_stamp;
	struct chan_compat_stamp *km_compat; /* shim sends only (S2-S5), in
					   this allocation; else NULL */
	char		*km_data;	/* after km_fds[km_nfds] */
	struct chan_kfd	km_fds[];
};
STAILQ_HEAD(chan_msgq, chan_kmsg);

/* Call record states (channel(4), CALLS). */
#define	CC_WAITING	1	/* owner asleep in chan_call(2) */
#define	CC_PARKED	2	/* owner left with ERESTART, EINTR or EMSGSIZE */
#define	CC_ASYNC	3	/* CHAN_ASYNC_CALL: the reply is queued */
#define	CC_DEAD		4	/* its end closed; freed by its owner */

/* cc_flags */
#define	CC_NOBUFS	0x0001	/* a reply found no room: the call ends ENOBUFS */
#define	CC_REPLYCHG	0x0002	/* cc_reply is in cc_charged */

/*
 * A record and the reply it keeps are charged to its end's own bound
 * (ce_rcv_bytes), as queued messages are (5.3, 5.4 rule 8): the record from
 * its commit, a reply kept while the record is parked from then on.
 * cc_charged is what the record holds of ce_rcv_bytes now.
 */
/*
 * The collector's view (5.8, 5.8b) of a file that can travel in a message
 * and own a queue, directly or through its pending connections: an end's
 * or a listener's.  The collector is unp_gc() (uipc_usrreq.c), which
 * judges these nodes together with unix(4) sockets.  Locking key: (g)
 * chan_gc_list_mtx, (G) the pass (one at a time, on taskqueue_thread),
 * (s) atomic, raised only with chan_gc_lock held shared (a channel
 * message) or with UNP_LINK held for write (a unix(4) message), lowered
 * without either.
 */
struct chan_gcnode {
	TAILQ_ENTRY(chan_gcnode) gn_link;	/* (g) on the in-flight list */
	struct file	*gn_file;	/* its file; NULL for a pending end */
	u_int		gn_inflight;	/* (s) queued messages carrying gn_file,
					   of either kind */
	int		gn_gcrefs;	/* (G) gn_inflight less the references
					   found in dead queues */
	uint8_t		gn_kind;	/* CHAN_GC_END, CHAN_GC_LISTENER */
	bool		gn_listed;	/* (g) on the in-flight list */
	bool		gn_dead;	/* (G) a candidate not yet found reachable */
	bool		gn_dispose;	/* (G) passed the re-check: detach */
};
#define	CHAN_GC_END		1
#define	CHAN_GC_LISTENER	2

struct chan_call {
	LIST_ENTRY(chan_call) cc_elink;	/* (p) on cc_end->ce_calls */
	LIST_ENTRY(chan_call) cc_tlink;	/* (t) on cc_td->td_chan_parked */
	struct chanpair	*cc_pair;	/* (c) a reference */
	struct chan_end	*cc_end;	/* (c) the caller's end */
	struct thread	*cc_td;		/* (c) owner; NULL when async */
	const void	*cc_ureq;	/* (c) owner's request struct */
	uint64_t	cc_token;	/* (c) */
	u_int		cc_state;	/* (p) CC_* */
	u_int		cc_flags;	/* (p) */
	struct chan_kmsg *cc_reply;	/* (p) the reply, once it came */
	u_int		cc_charged;	/* (p) held of cc_end->ce_rcv_bytes */
};
LIST_HEAD(chan_calls, chan_call);

/* ce_flags */
#define	CE_CLOSED	0x0001	/* this end is gone */
#define	CE_PEER_CLOSED	0x0002	/* the peer is gone */
#define	CE_SHUTDOWN	0x0004	/* CHAN_CTL_SHUTDOWN, on either end */
#define	CE_REVOKED	0x0008	/* chan_end_revoke() */
#define	CE_RCVWAIT	0x0010	/* a receiver sleeps for a message */
#define	CE_SNDWAIT	0x0020	/* a sender sleeps for room here */
#define	CE_BOOTSTRAP	0x0040	/* server end of a route connection */
#define	CE_RCVBUSY	0x0080	/* a receiver is delivering the head */
#define	CE_RCVBUSYWAIT	0x0100	/* a thread waits for CE_RCVBUSY to clear */
#define	CE_ASYNC	0x0200	/* FIOASYNC: SIGIO to ce_sigio */

struct chan_end {
	struct chanpair	*ce_pair;	/* (c) */
	struct chan_end	*ce_peer;	/* (c) */
	struct chan_msgq ce_rcvq;	/* (p) requests, events, async replies */
	u_int		ce_rcv_msgs;	/* (p) */
	u_int		ce_rcv_bytes;	/* (p) charge queued and reserved */
	u_int		ce_rcv_hiwat;	/* (c) bound (kern.ipc.chan.recvspace) */
	u_int		ce_flags;	/* (p) CE_* */
	struct chan_calls ce_calls;	/* (p) this end's call records */
	uint64_t	ce_id;		/* (c) end id */
	uint64_t	ce_next_token;	/* (p) never reused */
	uint64_t	ce_cookie;	/* (c) listener cookie, 0 for a pair */
	struct chan_stamp ce_creator;	/* (c) who created or connected it */
	struct ucred	*ce_charge;	/* (c) credential charged (sbsize) */
	rlim_t		ce_rlim;	/* (c) its RLIMIT_SBSIZE */
	u_int		ce_sbsize;	/* (c) charged: ce_rcv_hiwat */
	struct label	*ce_label;	/* (c) MAC label, if a policy wants one */
	struct selinfo	ce_sel;		/* (p) */
	struct sigio	*ce_sigio;	/* fsetown(9) */
	struct chanlistener *ce_listener; /* (l) set while not yet accepted */
	TAILQ_ENTRY(chan_end) ce_plink;	/* (l) on cl_pending */
	struct chan_gcnode ce_gc;	/* the collector's view of its file */
	struct chan_compat_end ce_compat; /* the shim's (S2-S5) */
};

struct chanpair {
	struct mtx	cp_mtx;
	struct chan_end	cp_end[2];
	u_int		cp_refs;	/* (a) open ends and call records */
	struct chanlistener *cp_listener; /* (c) referenced; NULL for a pair */
	bool		cp_compat;	/* (c) kern_chan_pair_compat(): the shim
					   answers on its ends (S2-S5) */
	bool		cp_bootstrap;	/* (c) a process's own line (5.6.1):
					   its server end is CE_BOOTSTRAP and
					   not counted in a backlog */
	bool		cp_sysroute;	/* (c) a line through the system route
					   (5.6.3): cp_listener is NULL, its
					   pending server end's listener is
					   the rendezvous or the bound one
					   (chan_sysroute_mtx) */
};

/* cl_flags */
#define	CL_DEAD		0x0001	/* the listener's file is closed */
#define	CL_ACCWAIT	0x0002	/* an accept sleeps */
#define	CL_CONWAIT	0x0004	/* a connect sleeps for room */
#define	CL_SHUTDOWN	0x0008	/* CHAN_CTL_SHUTDOWN: no new connections */
#define	CL_SYSROUTE	0x0010	/* bound as the system route (5.6.3) */

struct chanlistener {
	struct mtx	cl_mtx;
	u_int		cl_refs;	/* (a) listener, connectors, pairs */
	u_int		cl_flags;	/* (l) */
	TAILQ_HEAD(, chan_end) cl_pending; /* (l) unaccepted server ends */
	u_int		cl_npending;	/* (l) */
	u_int		cl_nboot;	/* (l) of them, route connections:
					   outside the backlog (5.3) */
	u_int		cl_backlog;	/* (c) */
	uint64_t	cl_id;		/* (c) */
	uint64_t	cl_cookie;	/* (c) */
	struct chan_stamp cl_creator;	/* (c) */
	struct selinfo	cl_sel;		/* (l) the listener's knotes */
	struct selinfo	cl_csel;	/* (l) the connectors' knotes */
	struct chan_gcnode cl_gc;	/* the collector's view of its file */
};

/*
 * Revoke an end for all holders: its send, receive and calls give EPERM
 * (a reply kept for a call is not delivered) and both its filters report
 * EV_EOF with EPERM.  Its peer sees it as gone: the peer's sends and calls
 * give ECONNRESET, its queued messages stay readable, and its filters
 * report EV_EOF with ECONNRESET.  Never sleeps and frees nothing: callable
 * with a policy's locks held (they come before cp_mtx).
 */
void	chan_end_revoke(struct chan_end *ce);
/* The end a DTYPE_CHANNEL file holds, or NULL for a listener or connector. */
struct chan_end *chan_file_end(struct file *fp);
/* A process's descriptor table is gone (exit1()): a collector pass, if due. */
void	chan_gc_exit(void);
/* A channel descriptor was closed, its reference dropped: a pass, if due. */
void	chan_gc_closed(void);
/* Free a thread's parked call records (thread exit). */
void	chan_thread_exit(struct thread *td);

/*
 * The channel side of the one collector for unix(4) and channels (5.8b),
 * called by uipc_usrreq.c.  A pass: chan_gc_pass_alloc(), then with
 * chan_gc_pass_lock() and UNP_LINK held for read chan_gc_pass_hold() (EAGAIN:
 * the in-flight list outgrew the allocation; unlock, free, retry), the
 * removal scan and restore rounds with the unix ops, then with UNP_LINK
 * dropped chan_gc_pass_gap(); with UNP_LINK read chan_gc_pass_recheck();
 * with it dropped chan_gc_pass_detach(); chan_gc_pass_unlock(); last, with
 * no lock held, chan_gc_pass_done().
 */
struct chan_gcpass;
struct chan_gcpass *chan_gc_pass_alloc(void);
void	chan_gc_pass_free(struct chan_gcpass *cg);
void	chan_gc_pass_lock(void);
void	chan_gc_pass_unlock(void);
int	chan_gc_pass_hold(struct chan_gcpass *cg);
void	chan_gc_pass_scan(struct chan_gcpass *cg, void (*op)(struct file *));
void	chan_gc_pass_restore(struct chan_gcpass *cg,
	    void (*op)(struct file *));
u_int	chan_gc_pass_ndead(const struct chan_gcpass *cg);
void	chan_gc_pass_gap(struct chan_gcpass *cg);
void	chan_gc_pass_recheck(struct chan_gcpass *cg);
void	chan_gc_pass_detach(struct chan_gcpass *cg);
void	chan_gc_pass_done(struct thread *td, struct chan_gcpass *cg);
/* fp is a dead candidate channel node: its gcrefs += delta, true. */
bool	chan_gc_ref(struct file *fp, int delta);
/* A unix(4) message carries fp (+1) or no longer (-1): UNP_LINK write held. */
bool	chan_gc_carry(struct file *fp, int delta);
/* Channel nodes are carried in messages of either kind. */
bool	chan_gc_due(void);

/* Whether a DTYPE_CHANNEL file is a connector (chan_listen(2)). */
bool	chan_file_is_connector(struct file *fp);

/*
 * A process's own line (channel-ipc-promotion.md 5.6.1): p_chanend holds
 * the client end's file (one reference), CHAN_LINE_CONNECTING while one of
 * its threads connects it, or NULL.  Under the process lock.
 *
 * chan_line_get(): the line of td's process, made on first use through the
 * connector (a route installed with cap_process(2) SET) or, connector
 * NULL, through the system route; returned referenced.  A dead line gives
 * ECONNRESET (EPERM when revoked) until the image execs or exits.  gen is
 * the p_cap_generation the caller read its route at: a route change while
 * connecting gives ERESTART (the call is made again on the new route).
 * chan_line_close(): end p's line for every holder (exec, exit, a route
 * change): its users get ECONNRESET, its server sees EOF, an unaccepted
 * server end is dropped.
 */
#define	CHAN_LINE_CONNECTING	((struct file *)(uintptr_t)1)
int	chan_line_get(struct thread *td, struct file *connector, uint64_t gen,
	    struct file **fpp);
void	chan_line_close(struct thread *td, struct proc *p);
/*
 * The system route becomes the default route of the boot (once, at PID 1's
 * first non-test issuer), and whether it has.
 */
void	chan_sysroute_arm(void);
bool	chan_sysroute_is_armed(void);

/*
 * The transition shim (S2-S5).  mac_capability(4) registers what only it
 * knows: the stamp fields of dev's receive, the mint of an unconnected
 * channel instance, whether a file is one of its channel instances, and
 * the channel service's depth, its queue_depth + tx_limit (13.3).
 */
struct chan_compat_ops {
	void	(*cco_stamp)(struct thread *td, struct chan_compat_stamp *ccs);
	int	(*cco_mint)(struct thread *td, int *fdp);
	bool	(*cco_is_channel)(struct file *fp);
	u_int	cco_queue_depth;	/* the channel service's */
	u_int	cco_tx_limit;
};
void	chan_compat_register(const struct chan_compat_ops *ops);
/* chan_pair(2) for mac_capability_channel_create(2): never ENOBUFS. */
int	kern_chan_pair_compat(struct thread *td, int *fds);

/* The unix(4) side (uipc_usrreq.c). */
/* A channel message carries fp (+1) or no longer (-1): whether a socket. */
bool	unp_gc_carry(struct file *fp, int delta);
/* Ask for a collector pass if anything of either kind is in flight. */
void	unp_gc_schedule(void);

#endif /* !_SYS_CHANNELVAR_H_ */
