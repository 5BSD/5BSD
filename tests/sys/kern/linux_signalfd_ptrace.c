/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
/*
 * The debugger of the ptrace_requeue case in linux_signalfd_wake_test: a
 * signal that the kernel puts back in the pending set after a ptrace stop,
 * because the tracee blocked it during the stop, must wake a Linux signalfd
 * waiter as a new signal does.
 *
 * usage: linux_signalfd_ptrace ./signalfd_wake
 *
 * The tracee (signalfd_wake ptrace_tracee READYFD CTLFD) has a signalfd for
 * SIGUSR1 in an epoll registration and reports the addresses used below.
 * This program then:
 *   1. sends SIGUSR1; the tracee stops for it, and the kernel takes the
 *      signal out of the pending set for the stop (the hook already
 *      activated the registration when the signal was sent);
 *   2. runs rt_sigprocmask(SIG_BLOCK, {SIGUSR1}) in the tracee (PT_SC_REMOTE);
 *   3. runs epoll_wait(ep, ev, 1, 0) in the tracee: the signal is out of the
 *      pending set, so it answers 0 and the registration is no longer active;
 *   4. detaches, handing SIGUSR1 back: the signal is now blocked, so the
 *      kernel puts it back in the pending set (issignal()'s "became masked"
 *      case, which it tests before the one for a detach), and the tracee is
 *      told by a byte to look.  Detaching keeps the tracee's later
 *      signalfd read from stopping for the signal again.
 * The tracee's epoll_wait(..., 0) then answers 1 only if putting the signal
 * back activated the registration.  Nothing waits for a guessed time: each
 * wait ends on a stop, an exit or a byte, and a tracee that dies early ends
 * this program's read with end of file.
 *
 * Exit status: the tracee's (its failed check), or 1 for a failure here.
 */
#include <sys/types.h>
#include <sys/ptrace.h>
#include <sys/wait.h>

#include <err.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

/* Linux x86_64 system call numbers: the tracee's system call table. */
#define	LINUX_SYS_rt_sigprocmask	14
#define	LINUX_SYS_epoll_wait		232
#define	LINUX_SIG_BLOCK			0

/* Written by linux_signalfd_wake.c's ptrace_tracee(); same layout. */
struct tracee_report {
	uint64_t	block_addr;
	uint64_t	ev_addr;
	uint64_t	ep;
};

static pid_t tracee = -1;

/* A failure here: do not leave the tracee stopped behind. */
static void
fail(const char *what)
{
	int status;

	fprintf(stderr, "linux_signalfd_ptrace: %s\n", what);
	if (tracee > 0) {
		(void)kill(tracee, SIGKILL);
		(void)waitpid(tracee, &status, 0);
	}
	exit(1);
}

static long
remote(int sc, syscallarg_t *args, u_int nargs)
{
	struct ptrace_sc_remote r;

	r.pscr_syscall = sc;
	r.pscr_nargs = nargs;
	r.pscr_args = args;
	if (ptrace(PT_SC_REMOTE, tracee, (caddr_t)&r, sizeof(r)) != 0)
		fail("PT_SC_REMOTE failed");
	if (r.pscr_ret.sr_error != 0) {
		errno = r.pscr_ret.sr_error;
		fail("a remote call failed in the tracee");
	}
	return ((long)r.pscr_ret.sr_retval[0]);
}

int
main(int argc, char **argv)
{
	struct tracee_report rep;
	syscallarg_t args[4];
	char rfd[16], cfd[16];
	int ready[2], ctl[2], status;
	ssize_t n;
	char c;

	if (argc != 2)
		errx(1, "usage: linux_signalfd_ptrace ./signalfd_wake");
	if (pipe(ready) != 0 || pipe(ctl) != 0)
		err(1, "pipe");
	tracee = fork();
	if (tracee < 0)
		err(1, "fork");
	if (tracee == 0) {
		(void)close(ready[0]);
		(void)close(ctl[1]);
		snprintf(rfd, sizeof(rfd), "%d", ready[1]);
		snprintf(cfd, sizeof(cfd), "%d", ctl[0]);
		if (ptrace(PT_TRACE_ME, 0, NULL, 0) != 0)
			_exit(126);
		execl(argv[1], argv[1], "ptrace_tracee", rfd, cfd, (char *)NULL);
		_exit(127);
	}
	(void)close(ready[1]);
	(void)close(ctl[0]);

	/* The exec stop. */
	if (waitpid(tracee, &status, 0) != tracee)
		fail("waitpid (exec stop)");
	if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP)
		fail("the tracee did not stop at its exec");
	if (ptrace(PT_CONTINUE, tracee, (caddr_t)1, 0) != 0)
		fail("PT_CONTINUE after exec");
	/* The report, or end of file if the tracee died first. */
	n = read(ready[0], &rep, sizeof(rep));
	if (n != (ssize_t)sizeof(rep))
		fail("no report from the tracee");

	/* 1. */
	if (kill(tracee, SIGUSR1) != 0)
		fail("kill");
	if (waitpid(tracee, &status, 0) != tracee)
		fail("waitpid (signal stop)");
	if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGUSR1)
		fail("the tracee did not stop for SIGUSR1");
	/* 2. */
	args[0] = LINUX_SIG_BLOCK;
	args[1] = (syscallarg_t)rep.block_addr;
	args[2] = 0;
	args[3] = 8;
	if (remote(LINUX_SYS_rt_sigprocmask, args, 4) != 0)
		fail("remote rt_sigprocmask did not return 0");
	/* 3. */
	args[0] = (syscallarg_t)rep.ep;
	args[1] = (syscallarg_t)rep.ev_addr;
	args[2] = 1;
	args[3] = 0;
	if (remote(LINUX_SYS_epoll_wait, args, 4) != 0)
		fail("setup: the stopped tracee's epoll_wait reported the signal");
	/* 4. */
	if (ptrace(PT_DETACH, tracee, (caddr_t)1, SIGUSR1) != 0)
		fail("PT_DETACH with SIGUSR1");
	c = 'g';
	if (write(ctl[1], &c, 1) != 1)
		fail("write to the tracee");
	if (waitpid(tracee, &status, 0) != tracee)
		fail("waitpid (exit)");
	if (WIFSTOPPED(status))
		fail("the tracee stopped again");
	if (WIFSIGNALED(status))
		fail("the tracee was killed by a signal");
	return (WEXITSTATUS(status));
}
