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
 * Forks a child that blocks SIGUSR1, writes the child's pid to the FIFO
 * PIDFIFO and waits for the child with WUNTRACED.  The child waits for
 * SIGUSR1 (which the D script sends from its BEGIN clause, once every probe
 * is enabled) and then, by MODE:
 *
 *	getpid	calls getpid(2) in a loop: the action runs in a system call
 *		that returns to user mode at once;
 *	read	blocks in read(2) on a pipe that nobody writes: the action
 *		runs on the way into an interruptible sleep that never ends
 *		by itself;
 *	spin	spins in user mode without system calls: the action runs in
 *		a profile probe, from the clock interrupt;
 *	thread	calls getpid(2) in a loop on a second thread while the main
 *		thread waits in pthread_join(3).
 *
 * The parent prints what ended the wait, "stopped N", "signaled N" or
 * "exited N", kills a stopped child with SIGKILL and reaps it, and exits 0.
 */

#include <sys/types.h>
#include <sys/wait.h>

#include <err.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void *
getpid_loop(void *arg __unused)
{
	for (;;)
		(void)getpid();
}

static void
child(const char *mode, const sigset_t *usr1)
{
	volatile unsigned long spins;
	pthread_t thr;
	char c;
	int error, fds[2], sig;

	if (sigwait(usr1, &sig) != 0)
		_exit(70);
	if (strcmp(mode, "getpid") == 0) {
		getpid_loop(NULL);
	} else if (strcmp(mode, "read") == 0) {
		if (pipe(fds) != 0)
			_exit(71);
		/* Both ends stay open: the read never ends by itself. */
		(void)read(fds[0], &c, 1);
		_exit(72);
	} else if (strcmp(mode, "spin") == 0) {
		for (spins = 0;; spins++)
			;
	} else if (strcmp(mode, "thread") == 0) {
		error = pthread_create(&thr, NULL, getpid_loop, NULL);
		if (error != 0)
			_exit(73);
		(void)pthread_join(thr, NULL);
		_exit(74);
	}
	_exit(75);
}

int
main(int argc, char **argv)
{
	sigset_t usr1;
	FILE *fp;
	pid_t pid;
	int status;

	if (argc != 3)
		errx(64, "usage: dtrace_signal_actions_helper MODE PIDFIFO");
	if (strcmp(argv[1], "getpid") != 0 && strcmp(argv[1], "read") != 0 &&
	    strcmp(argv[1], "spin") != 0 && strcmp(argv[1], "thread") != 0)
		errx(64, "unknown mode %s", argv[1]);

	sigemptyset(&usr1);
	sigaddset(&usr1, SIGUSR1);
	if (sigprocmask(SIG_BLOCK, &usr1, NULL) != 0)
		err(1, "sigprocmask");

	pid = fork();
	if (pid == -1)
		err(1, "fork");
	if (pid == 0)
		child(argv[1], &usr1);

	/* Opening the FIFO waits for the test to read it. */
	fp = fopen(argv[2], "w");
	if (fp == NULL)
		err(1, "%s", argv[2]);
	if (fprintf(fp, "%d\n", (int)pid) < 0 || fclose(fp) != 0)
		err(1, "%s", argv[2]);

	if (waitpid(pid, &status, WUNTRACED) != pid)
		err(1, "waitpid");
	if (WIFSTOPPED(status)) {
		printf("stopped %d\n", WSTOPSIG(status));
		if (kill(pid, SIGKILL) != 0)
			err(1, "kill");
		if (waitpid(pid, &status, 0) != pid)
			err(1, "waitpid");
	} else if (WIFSIGNALED(status)) {
		printf("signaled %d\n", WTERMSIG(status));
	} else {
		printf("exited %d\n", WEXITSTATUS(status));
	}
	return (0);
}
