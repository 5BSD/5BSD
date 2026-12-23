/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * fsb_dqstatus: a process's dq(4) supervision, for the FSB pins
 * (dq-supervision-follows-responsibility.md F-6, G-6).
 *
 *   fsb_dqstatus pid	print "flags=0x<flags> qgid=<id>" from procctl(2)
 *			PROC_DQ_STATUS
 *   fsb_dqstatus -w pid	wait until pid exits (pdopenpid(2) with
 *			PD_DAEMON, EVFILT_PROCDESC NOTE_EXIT); exit 0 when it
 *			did or was already gone
 */

#include <sys/types.h>
#include <sys/event.h>
#include <sys/procctl.h>
#include <sys/procdesc.h>

#include <err.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static pid_t
parse_pid(const char *s)
{
	char *end;
	long v;

	errno = 0;
	v = strtol(s, &end, 10);
	if (errno != 0 || *end != '\0' || v <= 1)
		errx(2, "invalid pid '%s'", s);
	return ((pid_t)v);
}

int
main(int argc, char **argv)
{
	struct procctl_dq_status st;
	struct kevent kev;
	pid_t pid;
	int kq, pd;

	if (argc == 3 && strcmp(argv[1], "-w") == 0) {
		pid = parse_pid(argv[2]);
		pd = pdopenpid(pid, PD_DAEMON | PD_CLOEXEC);
		if (pd == -1) {
			if (errno == ESRCH)
				return (0);
			err(1, "pdopenpid %d", (int)pid);
		}
		kq = kqueue();
		if (kq == -1)
			err(1, "kqueue");
		EV_SET(&kev, pd, EVFILT_PROCDESC, EV_ADD, NOTE_EXIT, 0, NULL);
		if (kevent(kq, &kev, 1, NULL, 0, NULL) == -1)
			err(1, "kevent");
		while (kevent(kq, NULL, 0, &kev, 1, NULL) != 1)
			if (errno != EINTR)
				err(1, "kevent wait");
		return (0);
	}
	if (argc != 2) {
		fprintf(stderr, "usage: fsb_dqstatus [-w] pid\n");
		return (2);
	}
	pid = parse_pid(argv[1]);
	memset(&st, 0, sizeof(st));
	if (procctl(P_PID, pid, PROC_DQ_STATUS, &st) != 0)
		err(1, "PROC_DQ_STATUS %d", (int)pid);
	printf("flags=0x%x qgid=%ju\n", st.flags, (uintmax_t)st.qgid);
	return (0);
}
