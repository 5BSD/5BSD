/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Channels (channel(4)): connected pairs of message ends that carry bytes,
 * descriptors and a kernel stamp of the sender, with calls the kernel
 * matches to their replies; listeners and connectors that make such pairs
 * on demand.  Every one is a DTYPE_CHANNEL descriptor.
 */

#ifndef _SYS_CHANNEL_H_
#define	_SYS_CHANNEL_H_

#include <sys/types.h>
#include <sys/cap_authority.h>
#include <bsm/audit.h>

/*
 * The sizes of one message, the same as a mac_capability(4) message's
 * (MAC_CAPABILITY_MAX_MSG, MAC_CAPABILITY_MAX_FDS), to which every base
 * protocol is sized.
 */
#define	CHAN_MAX_MSG		14336	/* payload bytes of one message */
#define	CHAN_MAX_FDS		32	/* descriptors of one message */

/*
 * Descriptor flags: chan_pair(2), chan_listen(2), chan_connect(2),
 * chan_accept(2); CHAN_CLOEXEC and CHAN_CLOFORK also for chan_recv(2) and
 * chan_call(2), for the descriptors a message delivers (as recvmsg(2)'s
 * MSG_CMSG_CLOEXEC).
 */
#define	CHAN_CLOEXEC		0x00000001
#define	CHAN_CLOFORK		0x00000002
#define	CHAN_NONBLOCK		0x00000004

/*
 * Operation flags: chan_send(2), chan_recv(2), chan_call(2); CHAN_WAIT also
 * for chan_connect(2) and chan_accept(2).  No value is shared with the
 * descriptor flags above, so a call taking both refuses nothing by accident.
 */
#define	CHAN_WAIT		0x00000100	/* wait even on O_NONBLOCK */
#define	CHAN_MOVE		0x00000200	/* send: close sent fds once accepted */
#define	CHAN_LOCK_INHERIT	0x00000400	/* send: deliver CLOEXEC and
						   CLOFORK locked */
#define	CHAN_REPLY		0x00000800	/* send: the reply to cm_token */
#define	CHAN_ASYNC_CALL		0x00001000	/* send: a request whose reply is
						   queued (CHAN_RF_REPLY) */
#define	CHAN_CALL_RESUME	0x00002000	/* chan_call: wait again for
						   cm_token */

/* chan_recv(2) and chan_call(2) output, cm_flags. */
#define	CHAN_RF_EMPTY		0x00000001	/* queue empty after this message */
#define	CHAN_RF_REQUEST		0x00000002	/* expects a reply (cm_token) */
#define	CHAN_RF_REPLY		0x00000004	/* reply to an async call */

/* chan_fdspec and chan_fdinfo type. */
#define	CHAN_FD_TYPE_ANY	0	/* spec: no requirement */
#define	CHAN_FD_TYPE_SOCKET	1
#define	CHAN_FD_TYPE_CHANNEL	2	/* a channel end */
#define	CHAN_FD_TYPE_OTHER	3	/* info only */

/* chan_fdspec and chan_fdinfo rights. */
#define	CHAN_FD_RIGHT_READ	0x00000001
#define	CHAN_FD_RIGHT_WRITE	0x00000002
#define	CHAN_FD_RIGHT_FSTAT	0x00000004	/* info only */
#define	CHAN_FD_RIGHTS_ALL	0x40000000	/* info: no limit */
#define	CHAN_FD_RIGHTS_EXACT	0x80000000	/* info: no other rights */

/* chan_fdspec flags. */
#define	CHAN_FD_LOCK_INHERIT	0x00000001	/* this one CLOEXEC/CLOFORK locked */

struct chan_fdspec {
	uint32_t	type;		/* CHAN_FD_TYPE_* */
	uint32_t	rights;		/* CHAN_FD_RIGHT_READ, _WRITE */
	uint32_t	flags;		/* CHAN_FD_* */
	uint32_t	_reserved;
};

struct chan_fdinfo {
	uint32_t	type;		/* CHAN_FD_TYPE_* */
	uint32_t	rights;		/* CHAN_FD_RIGHT*, CHAN_FD_RIGHTS_* */
};

/*
 * Recorded by the kernel when a message is sent, never from its contents:
 * the sending end, the sender's audit token and its responsible process
 * (audit_token(3), responsibility_set(2)), the sender's ABI and the stamp
 * of its launch grant.
 */
struct chan_stamp {
	uint64_t	cs_end;		/* the sending end's id */
	audit_token_t	cs_token;	/* the sender */
	audit_token_t	cs_responsible;	/* its responsible process */
	uint8_t		cs_abi;		/* SV_ABI_* of the sender */
	uint8_t		_pad[7];
	struct cap_authority_stamp cs_authority;
};

struct chan_msg {
	void		*cm_data;
	size_t		cm_len;		/* send: length; recv: IN capacity,
					   OUT length */
	int		*cm_fds;
	uint32_t	cm_nfds;	/* send: count; recv: IN capacity,
					   OUT count */
	uint32_t	cm_flags;	/* recv OUT: CHAN_RF_* */
	uint64_t	cm_token;
	const struct chan_fdspec *cm_fdspec;	/* send: NULL or cm_nfds */
	struct chan_fdinfo *cm_fdinfo;		/* recv: NULL or cm_nfds */
	struct chan_stamp *cm_stamp;		/* recv: NULL or the sender */
};

/* chan_info ci_kind. */
#define	CHAN_END		1
#define	CHAN_LISTENER		2
#define	CHAN_CONNECTOR		3

/* chan_info ci_state. */
#define	CHAN_S_CONNECTED	1
#define	CHAN_S_PEER_CLOSED	2
#define	CHAN_S_SHUTDOWN		3
#define	CHAN_S_REVOKED		4
#define	CHAN_S_LISTENING	5
#define	CHAN_S_DEAD		6

/* chan_info ci_flags. */
#define	CHAN_IF_BOOTSTRAP	0x00000001	/* the server side of a connection
						   the kernel made from a
						   process's route */

struct chan_info {
	uint64_t	ci_end;		/* this end's id; a listener's id */
	uint64_t	ci_peer_end;	/* the peer's id */
	uint64_t	ci_cookie;	/* the listener's cookie, 0 for a pair */
	uint32_t	ci_kind;	/* CHAN_END, _LISTENER, _CONNECTOR */
	uint32_t	ci_state;	/* CHAN_S_* */
	uint32_t	ci_flags;	/* CHAN_IF_* */
	uint32_t	ci_rcv_msgs;	/* queued messages */
	uint32_t	ci_rcv_bytes;	/* their charge */
	uint32_t	ci_rcv_hiwat;	/* this end's bound */
	uint32_t	ci_peer_space;	/* free charge on the peer */
	uint32_t	ci_pending;	/* listener: unaccepted connections */
	struct chan_stamp ci_peer;	/* who created or connected the peer */
};

/* chan_ctl(2) operations. */
#define	CHAN_CTL_INFO		1	/* arg: struct chan_info * */
#define	CHAN_CTL_SHUTDOWN	2	/* arg: NULL */
#define	CHAN_CTL_CANCEL		3	/* arg: const uint64_t *token */
#define	CHAN_CTL_BIND_SYSTEM	4	/* listener; arg: const int *issuer_fd */

#ifndef _KERNEL
struct timespec;

__BEGIN_DECLS
int	chan_pair(int *, int, int);
int	chan_listen(int *, int, uint64_t, int);
int	chan_connect(int, int);
int	chan_accept(int, int, struct chan_info *);
int	chan_send(int, struct chan_msg *, int, const struct timespec *);
int	chan_recv(int, struct chan_msg *, int, const struct timespec *);
int	chan_call(int, struct chan_msg *, struct chan_msg *, int,
	    const struct timespec *);
int	chan_ctl(int, int, void *);
__END_DECLS
#endif /* !_KERNEL */

#endif /* !_SYS_CHANNEL_H_ */
