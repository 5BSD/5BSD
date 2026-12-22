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
 * Channel helpers of the ambient lookup (service_ambient.c).  No time
 * limit: see service_runtime(3) on EINTR.  service_wait_call(): chan_call(2)
 * as a cancellation point.
 */
struct chan_msg;
__hidden int	service_wait_call(int fd, struct chan_msg *request,
		    struct chan_msg *reply);

#endif
