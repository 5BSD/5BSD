/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * The image channel_inject_test execs (channel-ipc-promotion.md S4a):
 *
 *   channel_inject_helper get    MAC_CAP_PROCESS_GET, then prints
 *                                "<errno> <end id>" (end id 0 on error);
 *   channel_inject_helper getwait  the same, then waits for EOF on its
 *                                standard input, so its line stays until
 *                                the test has accepted it;
 *   channel_inject_helper wait   prints "up" and waits for EOF on its
 *                                standard input, without a GET.
 */

#include <sys/types.h>
#include <sys/cap_process.h>
#include <sys/channel.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int
main(int argc, char *argv[])
{
	struct chan_info ci;
	char c;
	int fd;

	if (argc == 2 && (strcmp(argv[1], "get") == 0 ||
	    strcmp(argv[1], "getwait") == 0)) {
		memset(&ci, 0, sizeof(ci));
		fd = cap_process(MAC_CAP_PROCESS_GET, -1, 0, NULL);
		if (fd >= 0 && chan_ctl(fd, CHAN_CTL_INFO, &ci) == -1)
			fd = -1;
		printf("%d %ju\n", fd >= 0 ? 0 : errno, (uintmax_t)ci.ci_end);
		fflush(stdout);
		/* An exit would end the line before the test accepts it. */
		if (strcmp(argv[1], "getwait") == 0)
			while (read(STDIN_FILENO, &c, 1) > 0)
				;
		return (0);
	}
	if (argc == 2 && strcmp(argv[1], "wait") == 0) {
		printf("up\n");
		fflush(stdout);
		while (read(STDIN_FILENO, &c, 1) > 0)
			;
		return (0);
	}
	fprintf(stderr, "usage: channel_inject_helper get | getwait | wait\n");
	return (2);
}
