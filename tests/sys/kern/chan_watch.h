/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Wait, in a channel(4) test, for one of its own threads to go to sleep in
 * a channel wait, and count channel events, through the chan SDT provider
 * and dtrace(1), without polling.  chan:::wait-start fires as a thread is
 * about to sleep, with the end and the kind of wait ('r' receive, 's' room
 * to send, 'c' a call's reply, 'a' accept, 'n' room to connect); a line
 *
 *	W tid end kind
 *
 * is printed for each wait of this process.  Events of one thread come in
 * the order they happened.  dtraceall must be preloaded (the plane refuses
 * a late kldload): vm-provider.sh LOADER_EXTRA='dtraceall_load="YES"'.
 *
 * A counting script prints "COUNT n" on the marker call getpgid(2) of a
 * process ID above PID_MAX (chan_watch_count()).
 */

#ifndef _CHAN_WATCH_H_
#define	_CHAN_WATCH_H_

#include <sys/types.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define	CHAN_WATCH_PROG	"/usr/sbin/dtrace"
#define	CHAN_WATCH_MARK	0x7ffffff0

struct chan_watch {
	pid_t	pid;
	FILE	*out;
};

/*
 * Start dtrace(1) on `script', whose BEGIN clause prints READY; $1 is this
 * process's ID.  Returns once every probe is enabled.
 */
static inline void
chan_watch_dtrace(struct chan_watch *w, const char *script)
{
	char self[32], line[128];
	int p[2];

	snprintf(self, sizeof(self), "%d", (int)getpid());
	ATF_REQUIRE_EQ(0, pipe(p));
	w->pid = fork();
	ATF_REQUIRE(w->pid >= 0);
	if (w->pid == 0) {
		if (dup2(p[1], STDOUT_FILENO) < 0)
			_exit(126);
		closefrom(3);
		execl(CHAN_WATCH_PROG, "dtrace", "-q", "-x", "switchrate=100hz",
		    "-n", script, self, (char *)NULL);
		_exit(127);
	}
	close(p[1]);
	w->out = fdopen(p[0], "r");
	ATF_REQUIRE(w->out != NULL);
	while (fgets(line, sizeof(line), w->out) != NULL)
		if (strcmp(line, "READY\n") == 0)
			return;
	atf_tc_fail("dtrace exited before its probes were enabled "
	    "(dtraceall preloaded?)");
}

/* Watch this process's channel waits. */
static inline void
chan_watch_start(struct chan_watch *w)
{
	chan_watch_dtrace(w,
	    "BEGIN { printf(\"READY\\n\"); }\n"
	    "chan:::wait-start /pid == $1/ {\n"
	    "	printf(\"W %d %d %d\\n\", tid, arg0, arg1); }\n");
}

/*
 * The next wait of kind `kind' by thread `tid'.  False once dtrace has
 * exited without one.
 */
static inline bool
chan_watch_next(struct chan_watch *w, long tid, int kind)
{
	char line[128];
	long t;
	long long end;
	int k;

	while (fgets(line, sizeof(line), w->out) != NULL)
		if (sscanf(line, "W %ld %lld %d", &t, &end, &k) == 3 &&
		    t == tid && k == kind)
			return (true);
	return (false);
}

static inline void
chan_watch_wait(struct chan_watch *w, long tid, int kind)
{
	ATF_REQUIRE_MSG(chan_watch_next(w, tid, kind),
	    "dtrace exited before thread %ld waited ('%c')", tid, kind);
}

/* Make dtrace exit, so that a reader of the watch reads end of file. */
static inline void
chan_watch_end(struct chan_watch *w)
{
	if (w->out != NULL)
		(void)kill(w->pid, SIGINT);
}

static inline void
chan_watch_stop(struct chan_watch *w)
{
	int status;

	if (w->out == NULL)
		return;
	(void)kill(w->pid, SIGINT);
	fclose(w->out);
	w->out = NULL;
	(void)waitpid(w->pid, &status, 0);
}

/*
 * For a script with the clause
 *	syscall::getpgid:entry /pid == $1 && arg0 == 0x7ffffff0/
 *	    { printf("COUNT %d\n", n); exit(0); }
 * make the marker call and return the count.  dtrace acts on exit() after
 * every record made before the marker.
 */
static inline long
chan_watch_count(struct chan_watch *w)
{
	char line[128];
	long n;
	int status;

	(void)getpgid(CHAN_WATCH_MARK);
	n = -1;
	while (fgets(line, sizeof(line), w->out) != NULL)
		if (sscanf(line, "COUNT %ld", &n) == 1)
			break;
	fclose(w->out);
	w->out = NULL;
	(void)waitpid(w->pid, &status, 0);
	ATF_REQUIRE_MSG(n >= 0, "dtrace exited without a count");
	return (n);
}

#endif /* !_CHAN_WATCH_H_ */
