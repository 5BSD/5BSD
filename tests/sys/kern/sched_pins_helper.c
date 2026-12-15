/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 */

/*
 * The target of sched_pins_dtrace_test: pins itself to a CPU, then
 *
 *   sleep CPU   twenty short sleeps (each is a sleep, a wake-up and a run)
 *               and some nice changes;
 *   spin CPU    spins for 300 ms and sleeps never.
 *
 * usage: sched_pins_helper sleep|spin CPU
 */

#include <sys/param.h>
#include <sys/cpuset.h>
#include <sys/resource.h>

#include <err.h>
#include <sched.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

int
main(int argc, char **argv)
{
	struct timespec req = { 0, 5 * 1000 * 1000 }, a, b;
	cpuset_t set;
	int i;

	if (argc != 3)
		errx(2, "usage: sched_pins_helper sleep|spin CPU");
	CPU_ZERO(&set);
	CPU_SET(atoi(argv[2]), &set);
	if (cpuset_setaffinity(CPU_LEVEL_WHICH, CPU_WHICH_PID, -1,
	    sizeof(set), &set) != 0)
		err(1, "cpuset_setaffinity");
	if (strcmp(argv[1], "sleep") == 0) {
		for (i = 0; i < 20; i++) {
			if (setpriority(PRIO_PROCESS, 0, (i & 1) ? 0 : 3) != 0)
				err(1, "setpriority");
			nanosleep(&req, NULL);
			sched_yield();
		}
	} else {
		clock_gettime(CLOCK_MONOTONIC, &a);
		do
			clock_gettime(CLOCK_MONOTONIC, &b);
		while ((b.tv_sec - a.tv_sec) * 1000 +
		    (b.tv_nsec - a.tv_nsec) / 1000000 < 300);
	}
	return (0);
}
