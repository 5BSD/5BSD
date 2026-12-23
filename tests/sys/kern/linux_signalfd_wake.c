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
 *
 * Every wait ends on an event of the case itself: the sender thread's exit or
 * the child's exit status.  Exit status = failed check number.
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
	if (sys2(SYS_kill, sys0(SYS_getpid), SIGUSR1) != 0)
		return (3);
	pf.fd = (int)sfd; pf.events = POLLIN; pf.revents = 0;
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

static const struct subtest tests[] = {
	{ "ready_after_create", ready_after_create },
	{ "wake_epoll", wake_epoll },
	{ "wake_epoll_after_close", wake_epoll_after_close },
};

static int
test(int argc, char **argv, char **envp)
{

	(void)envp;
	return (run_subtests(argc, argv, tests,
	    sizeof(tests) / sizeof(tests[0])));
}
