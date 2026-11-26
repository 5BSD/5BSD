/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Sleeps of the test's processes, as events: dtrace(1)'s sched:::sleep
 * probe fires as a thread goes to sleep, and a sleep on one wait channel
 * message by the test process or a descendant is reported with the
 * sleeper's pid.  A test that must act while another process sleeps
 * somewhere reads the sleep instead of sampling ki_wmesg (dqt_wait_wmesg,
 * which polls).  The model is tests/sys/mac_capability/sleep_watch.h.
 *
 * A thread reads dtrace's output and writes each sleeper's pid_t to a
 * pipe, so a test can poll(2) the watch together with its own
 * descriptors; the pipe reaches end of file when dtrace exits.
 *
 * dtraceall must be preloaded (vm-provider.sh does it for sys/dq): the
 * capability plane refuses a late kldload.
 */

#include <sys/types.h>
#include <sys/wait.h>

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dqt.h"

#define	DQT_DTRACE	"/usr/sbin/dtrace"
/*
 * The principal buffer, per CPU.  libdtrace allocates (and a debug malloc
 * fills) bufsize bytes per CPU on every consume pass, at the switch rate
 * below: the default 4 MB costs 16 MB a pass on a 4-CPU guest, 100 times a
 * second.  A record here is a printf of one pid, a few dozen bytes; 64 KB
 * holds every sleep a test's processes can make on one wait channel within
 * a pass.
 */
#define	DQT_DTRACE_BUFSIZE	"64k"

static void *
dqt_sleepwatch_main(void *arg)
{
	struct dqt_sleepwatch *w = arg;
	char line[64];
	pid_t pid;
	int n;

	while (fgets(line, sizeof(line), w->out) != NULL) {
		if (sscanf(line, "S %d", &n) != 1)
			continue;
		pid = (pid_t)n;
		if (write(w->wfd, &pid, sizeof(pid)) != sizeof(pid))
			break;
	}
	(void)close(w->wfd);
	w->wfd = -1;
	return (NULL);
}

int
dqt_sleepwatch_start(struct dqt_sleepwatch *w, const char *wmesg)
{
	char self[32], line[64];
	const char *script;
	int p[2], q[2], e;

	memset(w, 0, sizeof(*w));
	w->pid = -1;
	w->fd = w->wfd = -1;
	/*
	 * BEGIN fires once every probe is enabled.  progenyof() also
	 * matches a process the test reaps as its reaper.
	 */
	script =
	    "BEGIN { printf(\"READY\\n\"); }\n"
	    "sched:::sleep /progenyof($1) &&\n"
	    "    stringof(curthread->td_wmesg) == $$2/ {\n"
	    "	printf(\"S %d\\n\", pid); }\n";
	snprintf(self, sizeof(self), "%d", (int)getpid());
	if (pipe2(p, O_CLOEXEC) != 0)
		return (errno);
	w->pid = fork();
	if (w->pid == -1) {
		e = errno;
		(void)close(p[0]);
		(void)close(p[1]);
		return (e);
	}
	if (w->pid == 0) {
		sigset_t set;

		/*
		 * dqt_sleepwatch_stop() ends dtrace with SIGINT, which dtrace
		 * takes with sigwait(2): a SIGINT ignored here (a test started
		 * in the background by sh(1)) would be discarded and stop
		 * would wait for ever.
		 */
		if (signal(SIGINT, SIG_DFL) == SIG_ERR)
			_exit(126);
		(void)sigemptyset(&set);
		(void)sigaddset(&set, SIGINT);
		(void)sigprocmask(SIG_UNBLOCK, &set, NULL);
		if (dup2(p[1], STDOUT_FILENO) < 0)
			_exit(126);
		closefrom(3);
		execl(DQT_DTRACE, "dtrace", "-q", "-b", DQT_DTRACE_BUFSIZE,
		    "-x", "switchrate=100hz", "-n", script, self, wmesg,
		    (char *)NULL);
		_exit(127);
	}
	(void)close(p[1]);
	w->out = fdopen(p[0], "r");
	if (w->out == NULL) {
		e = errno;
		(void)close(p[0]);
		dqt_sleepwatch_stop(w);
		return (e);
	}
	for (;;) {
		if (fgets(line, sizeof(line), w->out) == NULL) {
			dqt_sleepwatch_stop(w);
			return (ENXIO);
		}
		if (strcmp(line, "READY\n") == 0)
			break;
	}
	if (pipe2(q, O_CLOEXEC) != 0) {
		e = errno;
		dqt_sleepwatch_stop(w);
		return (e);
	}
	w->fd = q[0];
	w->wfd = q[1];
	e = pthread_create(&w->thr, NULL, dqt_sleepwatch_main, w);
	if (e != 0) {
		(void)close(w->wfd);
		w->wfd = -1;
		dqt_sleepwatch_stop(w);
		return (e);
	}
	w->running = true;
	return (0);
}

bool
dqt_sleepwatch_any(struct dqt_sleepwatch *w, pid_t *pidp)
{

	return (w->fd != -1 &&
	    read(w->fd, pidp, sizeof(*pidp)) == sizeof(*pidp));
}

void
dqt_sleepwatch_drain(struct dqt_sleepwatch *w)
{
	struct pollfd pfd;
	pid_t pid;

	pfd.fd = w->fd;
	pfd.events = POLLIN;
	while (w->fd != -1 && poll(&pfd, 1, 0) == 1 &&
	    (pfd.revents & POLLIN) != 0 &&
	    read(w->fd, &pid, sizeof(pid)) == sizeof(pid))
		continue;
}

bool
dqt_sleepwatch_next(struct dqt_sleepwatch *w, pid_t pid)
{
	pid_t got;

	while (dqt_sleepwatch_any(w, &got))
		if (got == pid)
			return (true);
	return (false);
}

bool
dqt_sleepwatch_next_before(struct dqt_sleepwatch *w, pid_t pid, int until)
{
	struct pollfd pfd[2];
	pid_t got;

	for (;;) {
		pfd[0].fd = w->fd;
		pfd[0].events = POLLIN;
		pfd[1].fd = until;
		pfd[1].events = POLLIN;
		if (poll(pfd, 2, INFTIM) < 0) {
			if (errno == EINTR)
				continue;
			return (false);
		}
		/* A sleep reported before the end counts. */
		if (pfd[0].revents != 0) {
			if (!dqt_sleepwatch_any(w, &got))
				return (false);
			if (got == pid)
				return (true);
			continue;
		}
		if (pfd[1].revents != 0)
			return (false);
	}
}

void
dqt_sleepwatch_stop(struct dqt_sleepwatch *w)
{
	int status;

	/* dtrace exits on SIGINT; the reader then sees end of file. */
	if (w->pid > 0)
		(void)kill(w->pid, SIGINT);
	if (w->running) {
		(void)pthread_join(w->thr, NULL);
		w->running = false;
	}
	if (w->out != NULL)
		(void)fclose(w->out);
	w->out = NULL;
	if (w->pid > 0)
		(void)waitpid(w->pid, &status, 0);
	w->pid = -1;
	if (w->wfd != -1)
		(void)close(w->wfd);
	w->wfd = -1;
	if (w->fd != -1)
		(void)close(w->fd);
	w->fd = -1;
}
