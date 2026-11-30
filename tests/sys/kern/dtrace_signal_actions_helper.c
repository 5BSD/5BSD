/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * The target of dtrace_signal_actions_test.
 *
 * usage: dtrace_signal_actions_helper MODE PIDFIFO
 *
 * Opens the FIFO PIDFIFO, forks a child that blocks SIGUSR1, writes the
 * child's pid to the FIFO and waits for the child with WUNTRACED.  The child
 * waits for SIGUSR1, which the D script sends from its BEGIN clause once
 * every probe is enabled, and then, by MODE:
 *
 *	getpid	calls getpid(2) in a loop;
 *	read	blocks in read(2) on a pipe that nobody writes;
 *	spin	spins in user mode without system calls;
 *	thread	calls getpid(2) in a loop on a second thread while the main
 *		thread waits in pthread_join(3);
 *	exit	calls _exit(0);
 *	threxit	blocks SIGUSR2 and starts a second thread that unblocks it
 *		and calls pthread_exit(3); the main thread joins it, waits
 *		for a second SIGUSR1, unblocks SIGUSR2 and calls _exit(74);
 *	copy	copies a file of twice kern.maxphys bytes (more than one
 *		transfer) with copy_file_range(2), again and again;
 *	cont	calls getpid(2) in a loop until a SIGCONT handler has run,
 *		then calls _exit(0);
 *	contread	blocks in read(2) as in mode read;
 *	recycle	calls _exit(0); the parent, bound to one CPU so that UMA
 *		hands it the freed process back, then forks a second child
 *		that sends itself SIGUSR1 (a signal check) and calls _exit(0).
 *
 * The parent prints how each wait ended, "stopped N", "signaled N" or
 * "exited N".  It kills a stopped child with SIGKILL, except in modes cont and
 * contread, where it first sends SIGCONT and waits again.  It exits 0.
 */

#include <sys/param.h>
#include <sys/cpuset.h>
#include <sys/sysctl.h>
#include <sys/wait.h>

#include <err.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static volatile sig_atomic_t continued;

static void *
getpid_loop(void *arg __unused)
{
	for (;;)
		(void)getpid();
}

static void *
thread_exit(void *arg)
{
	/*
	 * The only thread that does not block SIGUSR2, so sigtd() picks it
	 * for the request it sends at thr_exit(2); tdsigcleanup() then
	 * leaves the signal to the process.
	 */
	if (pthread_sigmask(SIG_UNBLOCK, arg, NULL) != 0)
		_exit(78);
	pthread_exit(NULL);
}

static void
on_signal(int sig __unused)
{
	continued = 1;
}

static void
copy_loop(void)
{
	static char buf[65536];
	off_t inoff, outoff;
	size_t done, size;
	u_long maxphys;
	int in, out;

	size = sizeof(maxphys);
	if (sysctlbyname("kern.maxphys", &maxphys, &size, NULL, 0) != 0)
		_exit(80);
	size = 2 * maxphys;
	memset(buf, 0xa5, sizeof(buf));
	in = open("copy.in", O_RDWR | O_CREAT | O_TRUNC, 0600);
	out = open("copy.out", O_RDWR | O_CREAT | O_TRUNC, 0600);
	if (in == -1 || out == -1)
		_exit(81);
	for (done = 0; done < size; done += sizeof(buf))
		if (write(in, buf, sizeof(buf)) != (ssize_t)sizeof(buf))
			_exit(82);
	for (;;) {
		inoff = outoff = 0;
		if (copy_file_range(in, &inoff, out, &outoff, size, 0) == -1)
			_exit(83);
	}
}

static void
child(const char *mode, const sigset_t *usr1)
{
	struct sigaction sa;
	volatile unsigned long spins;
	sigset_t usr2;
	pthread_t thr;
	char c;
	int fds[2], sig;

	if (strcmp(mode, "cont") == 0) {
		memset(&sa, 0, sizeof(sa));
		sa.sa_handler = on_signal;
		if (sigaction(SIGCONT, &sa, NULL) != 0)
			_exit(76);
	}
	if (sigwait(usr1, &sig) != 0)
		_exit(70);
	if (strcmp(mode, "getpid") == 0) {
		getpid_loop(NULL);
	} else if (strcmp(mode, "read") == 0 ||
	    strcmp(mode, "contread") == 0) {
		if (pipe(fds) != 0)
			_exit(71);
		/* Both ends stay open: the read never ends by itself. */
		(void)read(fds[0], &c, 1);
		_exit(72);
	} else if (strcmp(mode, "spin") == 0) {
		for (spins = 0;; spins++)
			;
	} else if (strcmp(mode, "thread") == 0) {
		if (pthread_create(&thr, NULL, getpid_loop, NULL) != 0)
			_exit(73);
		(void)pthread_join(thr, NULL);
		_exit(74);
	} else if (strcmp(mode, "exit") == 0 ||
	    strcmp(mode, "recycle") == 0) {
		_exit(0);
	} else if (strcmp(mode, "threxit") == 0) {
		/*
		 * The join returns at the thread's thr_exit(2) wakeup, before
		 * the thread's last signal check, and a signal pending at
		 * _exit(2) is not delivered.  SIGUSR2 stays blocked here until
		 * the second SIGUSR1, which the test sends once the thread is
		 * gone; a SIGUSR2 left to the process is then delivered as the
		 * unblock returns.
		 */
		sigemptyset(&usr2);
		sigaddset(&usr2, SIGUSR2);
		if (sigprocmask(SIG_BLOCK, &usr2, NULL) != 0)
			_exit(79);
		if (pthread_create(&thr, NULL, thread_exit, &usr2) != 0)
			_exit(73);
		(void)pthread_join(thr, NULL);
		if (sigwait(usr1, &sig) != 0)
			_exit(70);
		if (sigprocmask(SIG_UNBLOCK, &usr2, NULL) != 0)
			_exit(79);
		_exit(74);
	} else if (strcmp(mode, "copy") == 0) {
		copy_loop();
	} else if (strcmp(mode, "cont") == 0) {
		while (!continued)
			(void)getpid();
		_exit(0);
	}
	_exit(75);
}

/* Wait for pid and print how the wait ended; returns the status. */
static int
report(pid_t pid)
{
	int status;

	if (waitpid(pid, &status, WUNTRACED) != pid)
		err(1, "waitpid");
	if (WIFSTOPPED(status))
		printf("stopped %d\n", WSTOPSIG(status));
	else if (WIFSIGNALED(status))
		printf("signaled %d\n", WTERMSIG(status));
	else
		printf("exited %d\n", WEXITSTATUS(status));
	fflush(stdout);
	return (status);
}

/* A second child that takes a signal check, after the first one exited. */
static void
recycle(void)
{
	struct sigaction sa;
	sigset_t usr1;
	pid_t pid;

	pid = fork();
	if (pid == -1)
		err(1, "fork");
	if (pid == 0) {
		memset(&sa, 0, sizeof(sa));
		sa.sa_handler = on_signal;
		sigemptyset(&usr1);
		sigaddset(&usr1, SIGUSR1);
		if (sigaction(SIGUSR1, &sa, NULL) != 0 ||
		    sigprocmask(SIG_UNBLOCK, &usr1, NULL) != 0)
			_exit(77);
		(void)kill(getpid(), SIGUSR1);
		_exit(0);
	}
	if (WIFSTOPPED(report(pid))) {
		if (kill(pid, SIGKILL) != 0)
			err(1, "kill");
		if (waitpid(pid, NULL, 0) != pid)
			err(1, "waitpid");
	}
}

int
main(int argc, char **argv)
{
	static const char *modes[] = { "getpid", "read", "spin", "thread",
	    "exit", "threxit", "copy", "cont", "contread", "recycle" };
	cpuset_t mask;
	sigset_t usr1;
	FILE *fp;
	pid_t pid;
	size_t i;
	int cpu, status;

	if (argc != 3)
		errx(64, "usage: dtrace_signal_actions_helper MODE PIDFIFO");
	for (i = 0; i < nitems(modes); i++)
		if (strcmp(argv[1], modes[i]) == 0)
			break;
	if (i == nitems(modes))
		errx(64, "unknown mode %s", argv[1]);

	/* The test holds the FIFO open for reading: this does not block. */
	fp = fopen(argv[2], "w");
	if (fp == NULL)
		err(1, "%s", argv[2]);

	if (strcmp(argv[1], "recycle") == 0) {
		cpu = sched_getcpu();
		CPU_SETOF(cpu, &mask);
		if (cpuset_setaffinity(CPU_LEVEL_WHICH, CPU_WHICH_PID, -1,
		    sizeof(mask), &mask) != 0)
			err(1, "cpuset_setaffinity");
	}

	sigemptyset(&usr1);
	sigaddset(&usr1, SIGUSR1);
	if (sigprocmask(SIG_BLOCK, &usr1, NULL) != 0)
		err(1, "sigprocmask");

	pid = fork();
	if (pid == -1)
		err(1, "fork");
	if (pid == 0)
		child(argv[1], &usr1);

	if (fprintf(fp, "%d\n", (int)pid) < 0 || fclose(fp) != 0)
		err(1, "%s", argv[2]);

	status = report(pid);
	if (WIFSTOPPED(status)) {
		if (strcmp(argv[1], "cont") == 0 ||
		    strcmp(argv[1], "contread") == 0) {
			if (kill(pid, SIGCONT) != 0)
				err(1, "kill");
			status = report(pid);
		}
		if (WIFSTOPPED(status)) {
			if (kill(pid, SIGKILL) != 0)
				err(1, "kill");
			if (waitpid(pid, &status, 0) != pid)
				err(1, "waitpid");
		}
	}
	if (strcmp(argv[1], "recycle") == 0)
		recycle();
	return (0);
}
