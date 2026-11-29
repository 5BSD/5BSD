/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * execve_thread_test's image.  "threads": print the number of threads the
 * process has.  "read": read one byte from stdin and exit 0 (a process
 * that was sent SIGKILL first never gets that far).
 */

#include <sys/param.h>
#include <sys/sysctl.h>
#include <sys/user.h>

#include <stdio.h>
#include <string.h>
#include <unistd.h>

int
main(int argc, char **argv)
{
	struct kinfo_proc kp;
	size_t len;
	int mib[4];
	char c;

	if (argc != 2)
		return (2);
	if (strcmp(argv[1], "read") == 0)
		return (read(STDIN_FILENO, &c, 1) == 1 ? 0 : 3);
	if (strcmp(argv[1], "threads") != 0)
		return (2);
	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_PID;
	mib[3] = getpid();
	len = sizeof(kp);
	if (sysctl(mib, nitems(mib), &kp, &len, NULL, 0) != 0)
		return (4);
	printf("threads=%d\n", kp.ki_numthreads);
	return (0);
}
