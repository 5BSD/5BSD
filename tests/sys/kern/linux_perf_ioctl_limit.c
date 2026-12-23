/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * The native half of linux_perf_event_test:perf_ioctl_limit.  Linux
 * programs cannot limit a descriptor's ioctl commands themselves, so the
 * Linux test program runs this one with a perf event descriptor open; it
 * limits that descriptor to the RESET and ID commands and executes the
 * Linux program again:
 *
 *	linux_perf_ioctl_limit fd program mode
 *
 * runs "program mode fd".
 */

#include <sys/types.h>
#include <sys/capsicum.h>

#include <err.h>
#include <limits.h>
#include <stdlib.h>
#include <unistd.h>

/* Linux's numbers: what a Linux program passes to ioctl(2). */
#define	LINUX_PERF_EVENT_IOC_RESET	0x2403UL
#define	LINUX_PERF_EVENT_IOC_ID		0x80082407UL

int
main(int argc, char **argv)
{
	static const cap_ioctl_t cmds[] = {
		LINUX_PERF_EVENT_IOC_RESET,
		LINUX_PERF_EVENT_IOC_ID,
	};
	const char *errstr;
	int fd;

	if (argc != 4)
		errx(70, "usage: linux_perf_ioctl_limit fd program mode");
	fd = (int)strtonum(argv[1], 0, INT_MAX, &errstr);
	if (errstr != NULL)
		errx(70, "descriptor %s: %s", argv[1], errstr);
	if (cap_ioctls_limit(fd, cmds, sizeof(cmds) / sizeof(cmds[0])) != 0)
		err(71, "cap_ioctls_limit(%d)", fd);
	(void)execl(argv[2], argv[2], argv[3], argv[1], (char *)NULL);
	err(72, "%s", argv[2]);
}
