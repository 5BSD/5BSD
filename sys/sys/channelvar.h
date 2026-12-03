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
	uint64_t	km_token;
	struct chan_stamp km_stamp;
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
 * The cycle collector's view (5.8) of a file that can travel in a
 * message and own a queue, directly or through its pending connections: an
 * end's or a listener's.  Locking key: (g) chan_gc_list_mtx, (G) the pass
 * (chan_gc_lock held exclusive), (s) atomic with chan_gc_lock held shared
 * to raise it (lowering never needs it).
 */
struct chan_gcnode {
	TAILQ_ENTRY(chan_gcnode) gn_link;	/* (g) on the in-flight list */
	struct file	*gn_file;	/* its file; NULL for a pending end */
	u_int		gn_inflight;	/* (s) queued messages carrying gn_file */
	uint8_t		gn_kind;	/* CHAN_GC_END, CHAN_GC_LISTENER */
	bool		gn_listed;	/* (g) on the in-flight list */
	bool		gn_mark;	/* (G) reachable in this pass */
	bool		gn_held;	/* (G) the pass holds gn_file */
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
	u_int		ce_carrying;	/* (p) ends and listeners carried in its
					   queue and its records' replies */
	bool		ce_carrier;	/* (g) on the carrier list */
	TAILQ_ENTRY(chan_end) ce_clink;	/* (g) on the carrier list */
};

struct chanpair {
	struct mtx	cp_mtx;
	struct chan_end	cp_end[2];
	u_int		cp_refs;	/* (a) open ends and call records */
	struct chanlistener *cp_listener; /* (c) referenced; NULL for a pair */
};

/* cl_flags */
#define	CL_DEAD		0x0001	/* the listener's file is closed */
#define	CL_ACCWAIT	0x0002	/* an accept sleeps */
#define	CL_CONWAIT	0x0004	/* a connect sleeps for room */
#define	CL_SHUTDOWN	0x0008	/* CHAN_CTL_SHUTDOWN: no new connections */

struct chanlistener {
	struct mtx	cl_mtx;
	u_int		cl_refs;	/* (a) listener, connectors, pairs */
	u_int		cl_flags;	/* (l) */
	TAILQ_HEAD(, chan_end) cl_pending; /* (l) unaccepted server ends */
	u_int		cl_npending;	/* (l) */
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

#endif /* !_SYS_CHANNELVAR_H_ */
