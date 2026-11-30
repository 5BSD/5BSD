/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * PID 1's record of service manager losses after READY, and the service
 * manager cores it keeps (capsule(8), capsule.conf(5)).  Both live in the
 * crash directory, where the service manager's core lands and savecore(8)
 * keeps its own state.  Every function takes a descriptor for that
 * directory and works with *at() calls, which never follow a symbolic link
 * in the last component, so tests run them on a directory of their own.
 */
#ifndef LOSS_GUARD_H
#define LOSS_GUARD_H

#include <stdbool.h>
#include <stddef.h>

/* The directory SwitchBoard works in after READY (switchboard.c). */
#define	LOSS_GUARD_DIR		"/var/crash"
/* Losses after READY with no orderly stop between them. */
#define	LOSS_GUARD_FILE		"service_manager.losses"

/*
 * Parse the count stored in buf (len bytes, as read from the file): decimal
 * digits, optionally followed by one newline, and no more than UINT_MAX.
 */
bool	loss_guard_parse(const char *buf, size_t len, unsigned *countp);

/*
 * Read the stored count: 0 with *countp set, or -1 with errno set.  An
 * absent file is a count of 0.  A file that is not a count, or a symbolic
 * link, is EFTYPE.
 */
int	loss_guard_read(int dirfd, unsigned *countp);

/*
 * Store count, replacing the file whole (a temporary file renamed over it,
 * both synced), so a power cut leaves the old count or the new one.
 */
int	loss_guard_write(int dirfd, unsigned count);

/*
 * Remove the stored count, and a temporary file a write left.  An absent
 * file is success.
 */
int	loss_guard_clear(int dirfd);

/*
 * Keep the newest cores as core.0 (newest) .. core.<keep - 1>: shift the
 * existing contiguous core.N up by one, removing those that would reach
 * keep, then rename core to core.0.  Returns 1 when core was renamed, 0 when
 * there was no core (nothing is shifted), or -1 with errno set.
 */
int	loss_guard_rotate(int dirfd, const char *core, unsigned keep);

#endif /* LOSS_GUARD_H */
