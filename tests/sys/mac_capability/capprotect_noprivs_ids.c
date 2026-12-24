/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Installed set-user-ID root (BINMODE 4555) for capprotect_noprivs_test
 * (GP2-10): prints the real, effective and saved user IDs it runs with.
 * With an argument (GP2-17, GP2-18) it then stays until its standard input
 * is closed.
 */

#include <sys/cdefs.h>

#include <stdio.h>
#include <unistd.h>

int
main(int argc, char *argv[] __unused)
{
	uid_t r, e, s;
	char c;

	if (getresuid(&r, &e, &s) != 0)
		return (1);
	printf("%u %u %u\n", (unsigned)r, (unsigned)e, (unsigned)s);
	if (argc > 1) {
		if (fflush(stdout) != 0)
			return (2);
		while (read(STDIN_FILENO, &c, 1) > 0)
			;
	}
	return (0);
}
