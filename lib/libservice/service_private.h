/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * libservice implementation-test hooks.  This header is not installed.
 */

#ifndef _LIBSERVICE_PRIVATE_H_
#define	_LIBSERVICE_PRIVATE_H_

#include <sys/cdefs.h>
#include <sys/types.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct service_context;

int	service_private_control_fd(struct service_context *);

/*
 * Channel helpers shared by the ambient registration and the ambient lookup
 * (service_ambient.c).  No time limit: see service_runtime(3) on EINTR.
 * service_fd_native(): a channel(4) end of its own (the native calls), not
 * a mac_capability(4) instance or transition end.  service_channel_send_wait():
 * a send on a mac_capability(4) channel.  service_wait_call(): chan_call(2)
 * as a cancellation point.
 */
struct mac_capability_sendmsg_args;
struct chan_msg;
__hidden bool	service_fd_native(int fd);
__hidden int	service_channel_send_wait(int fd,
		    struct mac_capability_sendmsg_args *send);
__hidden int	service_wait_call(int fd, struct chan_msg *request,
		    struct chan_msg *reply);

#endif
