/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Private interface between channel.c, which owns the channel and message
 * layouts, and channel_call.c, which implements the synchronous call on top
 * of chan_call(2).  Not installed.
 */

#ifndef _CHANNEL_INTERNAL_H_
#define	_CHANNEL_INTERNAL_H_

#include <sys/types.h>
#include <sys/channel.h>

#include <stdbool.h>
#include <stdint.h>

#include "channel.h"

/*
 * channel->call_version: whether channel_call_request() uses chan_call(2),
 * or the ordinary path (LIBCHANNEL_NO_CHANNEL_CALL).
 */
#define	CHANNEL_CALL_UNKNOWN	0
#define	CHANNEL_CALL_ABSENT	1	/* use the ordinary path */
#define	CHANNEL_CALL_PRESENT	2

/*
 * What channel_call.c needs to make the call: the end, the validated
 * outgoing options, and a receive block detached from the channel with the
 * buffers the kernel fills.
 */
struct channel_call_fast {
	int			 fd;
	const struct channel_fd_spec *specs;
	uint32_t		 flags;		/* CHANNEL_SEND_* */
	struct channel_message	*block;		/* NULL: no fast path */
	void			*data;
	size_t			 capacity;
	int			*fds;		/* CHAN_MAX_FDS slots */
	struct channel_fd_info	*fd_info;	/* CHAN_MAX_FDS slots */
};

/*
 * Validate the call as channel_send_request() would and register the request.
 * Returns 1 when the kernel call may be attempted (fast filled), 0 when the
 * ordinary send path must be used (request registered, no block), or -1 with
 * errno (nothing registered).
 */
int	channel_call_prepare(struct channel *, const struct channel_outgoing *,
	    channel_reply_handler, void *, struct channel_request **,
	    struct channel_call_fast *);
int	channel_call_version(const struct channel *);
void	channel_call_set_version(struct channel *, int);
/* Give an unused receive block back to the channel. */
void	channel_call_block_return(struct channel *, struct channel_message *);
/* The kernel accepted the request from the caller's memory (statistics). */
void	channel_call_sent(struct channel *);
/* Send or queue the registered request the ordinary way; aborts it on failure. */
int	channel_call_fallback(struct channel *, struct channel_request *,
	    const struct channel_outgoing *, const struct channel_fd_spec *,
	    uint32_t);
/* Nothing was sent: forget the request (terminal errors end the channel). */
void	channel_call_abort(struct channel *, struct channel_request *, int);
/*
 * Complete the request inline, as channel_dispatch() would: with the reply
 * chan_call(2) wrote into block and its stamp (error 0), or with error and
 * no reply; token is the request's (0: not sent).  A terminal error ends
 * the channel and completes every pending request.
 */
void	channel_call_complete(struct channel *, struct channel_request *,
	    struct channel_message *, const struct chan_msg *,
	    const struct chan_stamp *, uint64_t, int);
/* Room for a reply of the given length (EMSGSIZE); the old block is freed. */
int	channel_call_block_grow(struct channel_call_fast *, size_t);

#endif /* _CHANNEL_INTERNAL_H_ */
