/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
/*
 * signalfd(2) wakeups across the kernel's signal hook.  The hook that wakes
 * signalfd waiters returns early while no signalfd exists, so these cases
 * pin the two orders around that test:
 *
 * ready_after_create: a signal sent right after signalfd4() returns is
 *   reported by poll, by an epoll registration made after it, and by read.
 *   Nothing waits here; each call tests the pending set itself.
 * wake_epoll: an epoll registration made before the signal is activated by
 *   it.  The sender is a thread of the same process; the case joins it, so
 *   the signal is queued, and only then asks epoll without waiting.  An
 *   activation that did not happen is an empty answer at that check.
 * wake_epoll_after_close: the same, after another signalfd was created and
 *   closed: closing one signalfd must not stop the wakeups of the rest.
 * wake_poll: a child sleeps in poll(2) on the signalfd and on a pipe.  The
 *   parent sends the signal and then writes one byte to the pipe.  A woken
 *   poller reports the signalfd; one the signal did not wake is woken by the
 *   byte and reports the pipe only, which fails the check.  No outcome of
 *   the race between the two fails on a kernel that keeps the wakeup, but
 *   no event says that the child is asleep in poll, so a kernel that loses
 *   it fails only when the signal arrives after the child's first scan.
 *   The wrapper's poll_record_order case checks the order behind it on every
 *   run.
 *
 * Every wait ends on an event of the case itself: the sender thread's exit,
 * the parent's byte or its end of the pipe closing, the child's exit status.
 * Exit status = failed check number.
 */
#include "linux_test.h"

#define	SYS_signalfd4		289
#define	SFD_NONBLOCK		O_NONBLOCK
#define	POLLIN			1
#define	EPOLLIN			1
#define	EPOLL_CTL_ADD		1

struct signalfd_siginfo {
	u32 signo; int err, code; u32 pid, uid; int fd; u32 tid, band, overrun,
	    trapno; int status, sint; u64 ptr, utime, stime, addr; u16 addr_lsb,
	    pad2; int syscall_; u64 call_addr; u32 arch; u8 pad[28];
};
_Static_assert(sizeof(struct signalfd_siginfo) == 128, "signalfd record size");
struct pollfd { int fd; short events, revents; };
struct epoll_event { unsigned int events; unsigned long data; } __attribute__((packed));

#define	M(sig)	(1UL << ((sig) - 1))

static long
signalfd4(long fd, unsigned long mask, long size, long flags)
{

	return (sys4(SYS_signalfd4, fd, &mask, size, flags));
}

static long
blocked(unsigned long m)
{

	return (sys4(SYS_rt_sigprocmask, SIG_BLOCK, &m, 0, 8));
}

/* Exactly one SIGUSR1 record is readable from a non-blocking signalfd. */
static int
one_record(long sfd)
{
	struct signalfd_siginfo si;

	if (sys3(SYS_read, sfd, &si, sizeof(si)) != (long)sizeof(si) ||
	    si.signo != SIGUSR1)
		return (-1);
	if (sys3(SYS_read, sfd, &si, sizeof(si)) != -EAGAIN)
		return (-1);
	return (0);
}

/* run_child() answers -1 (fork), -2 (wait) or -3 (killed) for its own errors. */
static int
child_verdict(int rc)
{

	return (rc < 0 ? 100 - rc : rc);
}

static int
ready_after_create_child(void *arg)
{
	struct pollfd pf;
	struct epoll_event ev;
	long sfd, ep;

	(void)arg;
	if (blocked(M(SIGUSR1)) != 0)
		return (1);
	sfd = signalfd4(-1, M(SIGUSR1), 8, SFD_NONBLOCK);
	if (sfd < 0)
		return (2);
	pf.fd = (int)sfd; pf.events = POLLIN; pf.revents = 0;
	if (sys3(SYS_poll, &pf, 1, 0) != 0) {
		msg("ready_after_create: poll reports a signal not sent\n");
		return (9);
	}
	if (sys2(SYS_kill, sys0(SYS_getpid), SIGUSR1) != 0)
		return (3);
	pf.revents = 0;
	if (sys3(SYS_poll, &pf, 1, 0) != 1 || (pf.revents & POLLIN) == 0) {
		msg("ready_after_create: poll does not report the signal\n");
		return (4);
	}
	ep = sys1(SYS_epoll_create1, 0);
	if (ep < 0)
		return (5);
	ev.events = EPOLLIN; ev.data = 1;
	if (sys4(SYS_epoll_ctl, ep, EPOLL_CTL_ADD, sfd, &ev) != 0)
		return (6);
	if (sys4(SYS_epoll_wait, ep, &ev, 1, 0) != 1) {
		msg("ready_after_create: epoll does not report the signal\n");
		return (7);
	}
	if (one_record(sfd) != 0) {
		msg("ready_after_create: read does not return the record\n");
		return (8);
	}
	return (0);
}

static int
ready_after_create(void)
{

	return (child_verdict(run_child(ready_after_create_child, 0)));
}

static int send_rc;

/* Send the signal to the whole process, as a second process would. */
static int
send_self(void *arg)
{
	long r;

	(void)arg;
	r = sys2(SYS_kill, sys0(SYS_getpid), SIGUSR1);
	__atomic_store_n(&send_rc, (int)r, __ATOMIC_RELEASE);
	return (0);
}

/* arg != NULL: create and close another signalfd before registering. */
static int
wake_epoll_child(void *arg)
{
	struct epoll_event ev;
	struct thread th;
	long sfd, other, ep;

	if (blocked(M(SIGUSR1)) != 0)
		return (1);
	other = -1;
	if (arg != 0) {
		other = signalfd4(-1, M(SIGUSR1), 8, SFD_NONBLOCK);
		if (other < 0)
			return (2);
	}
	sfd = signalfd4(-1, M(SIGUSR1), 8, SFD_NONBLOCK);
	if (sfd < 0)
		return (3);
	if (arg != 0 && sys1(SYS_close, other) != 0)
		return (4);
	ep = sys1(SYS_epoll_create1, 0);
	if (ep < 0)
		return (5);
	ev.events = EPOLLIN; ev.data = 1;
	if (sys4(SYS_epoll_ctl, ep, EPOLL_CTL_ADD, sfd, &ev) != 0)
		return (6);
	/* Registered, and nothing to report yet. */
	if (sys4(SYS_epoll_wait, ep, &ev, 1, 0) != 0) {
		msg("wake_epoll: an event before the signal\n");
		return (7);
	}
	__atomic_store_n(&send_rc, 1, __ATOMIC_RELEASE);
	if (thread_create(&th, send_self, 0) != 0)
		return (8);
	/* The sender has exited: kill(2) returned and the signal is queued. */
	if (thread_join(&th) != 0)
		return (9);
	if (__atomic_load_n(&send_rc, __ATOMIC_ACQUIRE) != 0)
		return (10);
	/*
	 * Do not wait: the registration either was activated when the signal
	 * was sent or never will be.
	 */
	if (sys4(SYS_epoll_wait, ep, &ev, 1, 0) != 1) {
		msg("wake_epoll: the signal did not activate the registration\n");
		return (11);
	}
	if ((ev.events & EPOLLIN) == 0)
		return (12);
	if (one_record(sfd) != 0) {
		msg("wake_epoll: read does not return the record\n");
		return (13);
	}
	/* Level-triggered: nothing left once the record is read. */
	if (sys4(SYS_epoll_wait, ep, &ev, 1, 0) != 0)
		return (14);
	return (0);
}

static int
wake_epoll(void)
{

	return (child_verdict(run_child(wake_epoll_child, 0)));
}

static int
wake_epoll_after_close(void)
{
	static char close_other;

	return (child_verdict(run_child(wake_epoll_child, &close_other)));
}

static int
wake_poll_child(int readyfd, int verdictfd)
{
	struct pollfd pf[2];
	long sfd, n;
	char c;

	if (blocked(M(SIGUSR1)) != 0)
		return (10);
	sfd = signalfd4(-1, M(SIGUSR1), 8, SFD_NONBLOCK);
	if (sfd < 0)
		return (11);
	c = 'r';
	if (sys3(SYS_write, readyfd, &c, 1) != 1)
		return (12);
	pf[0].fd = verdictfd; pf[0].events = POLLIN; pf[0].revents = 0;
	pf[1].fd = (int)sfd; pf[1].events = POLLIN; pf[1].revents = 0;
	/*
	 * Ends with the signal's wakeup, with the parent's byte, or with the
	 * parent's end of the pipe closing.  The pipe comes first: poll looks
	 * at the descriptors in order, and the byte is written after the
	 * signal, so a poll that sees the byte also tests the signalfd after
	 * the signal.
	 */
	n = sys3(SYS_poll, pf, 2, -1);
	if (n < 1) {
		msgnum("wake_poll: poll returned ", n);
		return (13);
	}
	if ((pf[1].revents & POLLIN) == 0) {
		msg("wake_poll: the signal did not wake the poller\n");
		return (14);
	}
	if (one_record(sfd) != 0) {
		msg("wake_poll: read does not return the record\n");
		return (15);
	}
	return (0);
}

static int
wake_poll(void)
{
	int ready[2], verdict[2], status;
	long pid, kr, wr;
	char c;

	if (sys2(SYS_pipe2, ready, 0) != 0 || sys2(SYS_pipe2, verdict, 0) != 0)
		return (1);
	pid = fork_process();
	if (pid < 0)
		return (2);
	if (pid == 0) {
		(void)sys1(SYS_close, ready[0]);
		(void)sys1(SYS_close, verdict[1]);
		(void)sys1(SYS_exit_group,
		    wake_poll_child(ready[1], verdict[0]));
	}
	(void)sys1(SYS_close, ready[1]);
	(void)sys1(SYS_close, verdict[0]);
	/* A child that left early is reported by its status, not by SIGPIPE. */
	if (blocked(M(SIGPIPE)) != 0)
		return (3);
	kr = 0;
	wr = 1;
	/* One byte once the child has its signalfd; end of file if it died. */
	if (sys3(SYS_read, ready[0], &c, 1) == 1) {
		kr = sys2(SYS_kill, pid, SIGUSR1);
		/* The signal is queued; this byte ends a sleep it did not. */
		wr = sys3(SYS_write, verdict[1], &c, 1);
	}
	(void)sys1(SYS_close, ready[0]);
	(void)sys1(SYS_close, verdict[1]);
	status = 0;
	if (sys4(SYS_wait4, pid, &status, 0, 0) != pid)
		return (4);
	if (kr != 0) {
		msgnum("wake_poll: kill returned ", kr);
		return (5);
	}
	if ((status & 0x7f) != 0) {
		msgnum("wake_poll: child killed by signal ", status & 0x7f);
		return (6);
	}
	if (((status >> 8) & 0xff) != 0)
		return ((status >> 8) & 0xff);
	if (wr != 1) {
		msgnum("wake_poll: verdict write returned ", wr);
		return (7);
	}
	return (0);
}

static const struct subtest tests[] = {
	{ "ready_after_create", ready_after_create },
	{ "wake_epoll", wake_epoll },
	{ "wake_epoll_after_close", wake_epoll_after_close },
	{ "wake_poll", wake_poll },
};

static int
test(int argc, char **argv, char **envp)
{

	(void)envp;
	return (run_subtests(argc, argv, tests,
	    sizeof(tests) / sizeof(tests[0])));
}
