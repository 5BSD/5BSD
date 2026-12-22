/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Descriptor hygiene for the system connector a test or daemon personality
 * Capsule keeps for CTL_OP_LOOKUP (CAPSULE_OP_SET_SYSTEM_CONNECTOR).
 *
 * Capsule keeps the descriptor for itself and hands it out only through its
 * control socket, so it must not reach any child: it closes on fork(2) and
 * on execve(2), and installing a replacement must not leak the previously
 * kept descriptor.  Until channel S7 the descriptor was also carried into
 * each getty child and so survived fork; nothing installs it in a child
 * since.  The helper works on a caller-owned slot rather than capsule.c's
 * file-static, so it can be exercised with ordinary descriptors under ATF
 * without linking the init state machine.
 */
#ifndef CAPSULE_AMBIENT_H
#define CAPSULE_AMBIENT_H

#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

/*
 * Keep fd in *slot:
 *
 *  - fd < 0 is rejected with EBADF (nothing is touched);
 *  - FD_CLOEXEC and FD_CLOFORK are set, so no child of Capsule inherits it;
 *  - any descriptor already in *slot is closed before the new one is stored.
 *
 * On failure fd is closed, errno is that of the failed call, and *slot is
 * left unchanged.  Returns 0 on success, -1 (with errno set) on failure.
 */
static inline int
capsule_ambient_pin(int *slot, int fd)
{
	int saved;

	if (fd < 0) {
		errno = EBADF;
		return (-1);
	}
	if (fcntl(fd, F_SETFD, FD_CLOEXEC | FD_CLOFORK) == -1) {
		saved = errno;
		(void)close(fd);
		errno = saved;
		return (-1);
	}
	if (*slot >= 0)
		(void)close(*slot);
	*slot = fd;
	return (0);
}

#endif /* CAPSULE_AMBIENT_H */
