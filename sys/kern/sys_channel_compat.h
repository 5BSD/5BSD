/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * The transition shim between sys_channel.c, which owns the channel(4)
 * internals, and sys_channel_compat.c, which answers the mac_capability(4)
 * channel ioctls on channel(4) ends with dev's results
 * (channel-ipc-promotion.md 6 S2 and 13).  Kernel-private; deleted with
 * the shim in S5.
 */

#ifndef _KERN_SYS_CHANNEL_COMPAT_H_
#define	_KERN_SYS_CHANNEL_COMPAT_H_

#ifndef _KERNEL
#error "kern/sys_channel_compat.h is for the kernel"
#endif

#include <sys/channelvar.h>

/* A shim send: the message, as chan_send(2) takes it, and how it waits. */
struct chan_compat_send {
	struct chan_msg	ccsd_msg;	/* cm_data, cm_len, cm_fds, cm_nfds,
					   cm_fdspec (user), cm_token */
	int		ccsd_flags;	/* CHAN_MOVE, CHAN_LOCK_INHERIT */
	bool		ccsd_wait;	/* SEND_F_WAIT: wait for room */
	sbintime_t	ccsd_sbt;	/* its absolute deadline, 0: none */
};

/* What a shim receive reports besides its struct chan_msg. */
struct chan_recv_out {
	struct chan_stamp cro_stamp;
	struct chan_compat_stamp cro_compat;
	bool		cro_have_compat; /* sent by the shim */
	bool		cro_empty;	/* the queue was left empty */
};

/* sys_channel.c */
const struct chan_compat_ops *chan_compat_get_ops(void);
bool	chan_compat_dead(struct chan_end *ce);
int	chan_compat_send(struct thread *td, struct chan_end *ce, int fd,
	    const struct chan_compat_send *cs);
int	chan_compat_recv(struct thread *td, struct chan_end *ce,
	    struct chan_msg *m, bool wait, sbintime_t sbt,
	    struct chan_recv_out *ro);
int	chan_compat_call(struct thread *td, struct chan_end *ce, int fd,
	    const struct chan_compat_send *cs, struct chan_msg *rep,
	    bool nowait, sbintime_t sbt, struct chan_recv_out *ro);
void	chan_compat_terminate(struct thread *td, struct chan_end *ce);

/* sys_channel_compat.c */
bool	chan_compat_ioctl_cmd(u_long com);
int	chan_compat_ioctl(struct file *fp, struct chan_end *ce, u_long com,
	    void *data, struct thread *td);

#endif /* !_KERN_SYS_CHANNEL_COMPAT_H_ */
