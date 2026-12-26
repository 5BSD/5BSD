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
 * mask_epoll, mask_poll, mask_read: replacing the mask of a signalfd so that
 *   it takes in a signal already pending wakes its epoll registrations,
 *   pollers and readers (see each case).
 *
 * The ptrace_tracee mode is the tracee of linux_signalfd_ptrace.c.
 *
 * Every wait ends on an event of the case itself: the sender thread's exit,
 * the parent's byte or its end of the pipe closing, the child's exit status,
 * a waiting thread's ready word or exit, the debugger's byte.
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

/*
 * mask_epoll: SIGUSR1 is pending and blocked while the signalfd's mask holds
 * only SIGUSR2, so an epoll registration made before is not active.  The
 * mask is then replaced by one that holds SIGUSR1: that must activate the
 * registration (Linux wakes the signalfd wait queue after it stores a new
 * mask; from memory of fs/signalfd.c, not checked against its source).
 * Nothing waits: the replacement either activated it or never will.
 */
static int
mask_epoll_child(void *arg)
{
	struct epoll_event ev;
	long sfd, ep;

	(void)arg;
	if (blocked(M(SIGUSR1) | M(SIGUSR2)) != 0)
		return (1);
	sfd = signalfd4(-1, M(SIGUSR2), 8, SFD_NONBLOCK);
	if (sfd < 0)
		return (2);
	ep = sys1(SYS_epoll_create1, 0);
	if (ep < 0)
		return (3);
	ev.events = EPOLLIN; ev.data = 1;
	if (sys4(SYS_epoll_ctl, ep, EPOLL_CTL_ADD, sfd, &ev) != 0)
		return (4);
	if (sys2(SYS_kill, sys0(SYS_getpid), SIGUSR1) != 0)
		return (5);
	if (sys4(SYS_epoll_wait, ep, &ev, 1, 0) != 0) {
		msg("mask_epoll: an event for a signal outside the mask\n");
		return (6);
	}
	if (signalfd4(sfd, M(SIGUSR1) | M(SIGUSR2), 8, 0) != sfd)
		return (7);
	if (sys4(SYS_epoll_wait, ep, &ev, 1, 0) != 1) {
		msg("mask_epoll: the new mask did not activate the registration\n");
		return (8);
	}
	if (one_record(sfd) != 0) {
		msg("mask_epoll: read does not return the record\n");
		return (9);
	}
	if (sys4(SYS_epoll_wait, ep, &ev, 1, 0) != 0)
		return (10);
	return (0);
}

static int
mask_epoll(void)
{

	return (child_verdict(run_child(mask_epoll_child, 0)));
}

/* Shared by a mask case's waiting thread and the thread that replaces. */
struct mask_wait {
	long	sfd;
	int	pipe_r;		/* mask_poll: the byte written after */
	int	ready;		/* futex word: the waiter is about to wait */
	int	verdict;
};

static void
mask_wait_ready(struct mask_wait *mw)
{

	__atomic_store_n(&mw->ready, 1, __ATOMIC_RELEASE);
	(void)futex_wake(&mw->ready, 1);
}

/* Ends on the waiter's store; it makes it before anything that can fail. */
static void
mask_wait_for_ready(struct mask_wait *mw)
{

	while (__atomic_load_n(&mw->ready, __ATOMIC_ACQUIRE) == 0)
		(void)futex_wait(&mw->ready, 0, 0);
}

/*
 * mask_poll: a thread sleeps in poll(2) on a pipe and on the signalfd; the
 * mask is replaced to take in the pending SIGUSR1 and then a byte is written
 * to the pipe, as in wake_poll.  A poller that the replacement woke reports
 * the signalfd; one that only the byte woke reports the pipe only (poll
 * rescans the woken descriptors only).  A replacement before the thread's
 * first scan passes on any kernel: nothing says that the thread is asleep.
 */
static int
mask_poll_waiter(void *arg)
{
	struct mask_wait *mw = arg;
	struct pollfd pf[2];
	long n;

	pf[0].fd = mw->pipe_r; pf[0].events = POLLIN; pf[0].revents = 0;
	pf[1].fd = (int)mw->sfd; pf[1].events = POLLIN; pf[1].revents = 0;
	mask_wait_ready(mw);
	n = sys3(SYS_poll, pf, 2, -1);
	if (n < 1)
		mw->verdict = 20;
	else if ((pf[1].revents & POLLIN) == 0)
		mw->verdict = 21;
	else
		mw->verdict = 0;
	return (0);
}

static int
mask_poll_child(void *arg)
{
	struct mask_wait mw;
	struct thread th;
	int p[2];
	char c;

	(void)arg;
	if (blocked(M(SIGUSR1) | M(SIGUSR2)) != 0)
		return (1);
	if (sys2(SYS_kill, sys0(SYS_getpid), SIGUSR1) != 0)
		return (2);
	if (sys2(SYS_pipe2, p, 0) != 0)
		return (3);
	xmemset(&mw, 0, sizeof(mw));
	mw.sfd = signalfd4(-1, M(SIGUSR2), 8, SFD_NONBLOCK);
	if (mw.sfd < 0)
		return (4);
	mw.pipe_r = p[0];
	mw.verdict = 99;
	if (thread_create(&th, mask_poll_waiter, &mw) != 0)
		return (5);
	mask_wait_for_ready(&mw);
	if (signalfd4(mw.sfd, M(SIGUSR1) | M(SIGUSR2), 8, 0) != mw.sfd)
		return (6);
	/* Ends a sleep that the replacement did not. */
	c = 'b';
	if (sys3(SYS_write, p[1], &c, 1) != 1)
		return (7);
	if (thread_join(&th) != 0)
		return (8);
	if (mw.verdict == 21)
		msg("mask_poll: the new mask did not wake the poller\n");
	if (mw.verdict != 0)
		return (mw.verdict);
	if (one_record(mw.sfd) != 0) {
		msg("mask_poll: read does not return the record\n");
		return (9);
	}
	return (0);
}

static int
mask_poll(void)
{

	return (child_verdict(run_child(mask_poll_child, 0)));
}

/*
 * mask_read: a thread blocks in read(2) on a blocking signalfd whose mask
 * holds only SIGUSR2, with SIGUSR1 pending.  The mask is replaced by one
 * that holds both, and then SIGUSR2 is sent, which ends the read on any
 * kernel.  A reader that follows the new mask returns SIGUSR1, the lower
 * signal number of the two pending ones; one that kept the old mask returns
 * SIGUSR2.  On Linux the read reads the mask under siglock as it dequeues,
 * so SIGUSR2, sent after the replacement returned, is never taken with the
 * old mask.  Red on a read that waits with a fixed wait set: in
 * kern_sigtimedwait() (the kernel before the branch), or in its zero-timeout
 * form, which always sleeps once, with an expired absolute deadline, until
 * the callout runs, with the old mask (the first version of the branch; red
 * in every observed run, not guaranteed: a replacement made before the
 * waiter's first take passes there).  A kernel without the replacement's
 * wakeup passes: SIGUSR2 wakes the read, which then reads the new mask, so
 * this case does not pin that wakeup (mask_epoll does).
 */
static int
mask_read_waiter(void *arg)
{
	struct mask_wait *mw = arg;
	struct signalfd_siginfo si;
	long r;

	mask_wait_ready(mw);
	r = sys3(SYS_read, mw->sfd, &si, sizeof(si));
	if (r != (long)sizeof(si))
		mw->verdict = 20;
	else if (si.signo != SIGUSR1)
		mw->verdict = 21;
	else
		mw->verdict = 0;
	return (0);
}

static int
mask_read_child(void *arg)
{
	struct mask_wait mw;
	struct thread th;

	(void)arg;
	if (blocked(M(SIGUSR1) | M(SIGUSR2)) != 0)
		return (1);
	if (sys2(SYS_kill, sys0(SYS_getpid), SIGUSR1) != 0)
		return (2);
	xmemset(&mw, 0, sizeof(mw));
	mw.sfd = signalfd4(-1, M(SIGUSR2), 8, 0);
	if (mw.sfd < 0)
		return (3);
	mw.verdict = 99;
	if (thread_create(&th, mask_read_waiter, &mw) != 0)
		return (4);
	mask_wait_for_ready(&mw);
	if (signalfd4(mw.sfd, M(SIGUSR1) | M(SIGUSR2), 8, 0) != mw.sfd)
		return (5);
	/* Ends a read that kept the old mask. */
	if (sys2(SYS_kill, sys0(SYS_getpid), SIGUSR2) != 0)
		return (6);
	if (thread_join(&th) != 0)
		return (7);
	if (mw.verdict == 21)
		msg("mask_read: the blocked read kept the old mask\n");
	return (mw.verdict);
}

static int
mask_read(void)
{

	return (child_verdict(run_child(mask_read_child, 0)));
}

/*
 * read_unblocked: a thread with SIGUSR1 unblocked and a handler blocks in
 * read(2) on a blocking signalfd whose mask holds SIGUSR1.  The wrapper's D
 * clause raises SIGUSR1 in that thread once it is asleep in the read
 * ("lsfread").  On a kernel whose read sleeps in "sigwait" first
 * (kern_sigtimedwait(), the kernel before the branch or its zero-timeout
 * take) the clause fires there, kern_sigtimedwait() takes the signal
 * whatever the read does next, and the case fails its order line: a
 * precondition (the retake is not reached), not a lost signal.
 * Linux takes a pending signal of the mask before it looks for an
 * interruption, so the read returns the record and the handler does not
 * run.  A read that gave up the signal on the interruption returns EINTR and
 * the handler runs.  Without the wrapper nothing sends the signal: run it
 * only through read_unblocked_order.
 */
struct sigaction_ {
	void		(*handler)(int);
	unsigned long	flags;
	void		(*restorer)(void);
	unsigned long	mask;
};
#define	SA_RESTORER_	0x04000000
static volatile int unblocked_hits;
static void
unblocked_handler(int sig)
{

	if (sig == SIGUSR1)
		unblocked_hits++;
}
void unblocked_restorer(void);
__asm__(".globl unblocked_restorer\nunblocked_restorer:\n"
    " mov $15,%eax\n syscall\n hlt\n");

static int
read_unblocked_waiter(void *arg)
{
	struct mask_wait *mw = arg;
	struct signalfd_siginfo si;
	unsigned long m;
	long r;

	m = M(SIGUSR1);
	if (sys4(SYS_rt_sigprocmask, SIG_UNBLOCK, &m, 0, 8) != 0) {
		mw->verdict = 22;
		return (0);
	}
	mask_wait_ready(mw);
	r = sys3(SYS_read, mw->sfd, &si, sizeof(si));
	if (r != (long)sizeof(si))
		mw->verdict = 20;
	else if (si.signo != SIGUSR1)
		mw->verdict = 21;
	else if (unblocked_hits != 0)
		mw->verdict = 23;
	else
		mw->verdict = 0;
	return (0);
}

static int
read_unblocked_child(void *arg)
{
	struct sigaction_ sa;
	struct mask_wait mw;
	struct thread th;

	(void)arg;
	sa.handler = unblocked_handler;
	sa.flags = SA_RESTORER_;
	sa.restorer = unblocked_restorer;
	sa.mask = 0;
	if (sys4(SYS_rt_sigaction, SIGUSR1, &sa, 0, 8) != 0)
		return (1);
	if (blocked(M(SIGUSR1)) != 0)
		return (2);
	xmemset(&mw, 0, sizeof(mw));
	mw.sfd = signalfd4(-1, M(SIGUSR1), 8, 0);
	if (mw.sfd < 0)
		return (3);
	mw.verdict = 99;
	if (thread_create(&th, read_unblocked_waiter, &mw) != 0)
		return (4);
	if (thread_join(&th) != 0)
		return (5);
	if (mw.verdict == 20)
		msg("read_unblocked: the read gave up the signal (EINTR)\n");
	if (mw.verdict == 23)
		msg("read_unblocked: the handler ran\n");
	return (mw.verdict);
}

static int
read_unblocked(void)
{

	return (child_verdict(run_child(read_unblocked_child, 0)));
}

/*
 * The tracee of linux_signalfd_ptrace.c (the wrapper's ptrace_requeue case);
 * not a subtest, since it needs its debugger.  It reports the addresses that
 * the debugger's remote calls use, sends itself SIGUSR1, and then waits for
 * the debugger's byte.  By then it has stopped for SIGUSR1, and during the
 * stop, while the signal was out of the pending set, the debugger blocked
 * SIGUSR1 and drained the epoll registration by remote calls, then
 * detached, handing SIGUSR1 back.  The kernel put the signal back in the
 * pending set, blocked (issignal()'s "became masked" case); that must
 * activate the registration again.
 */
static unsigned long tracee_block = M(SIGUSR1);
static struct epoll_event tracee_ev;

/* Read by linux_signalfd_ptrace.c, which has the same layout. */
struct tracee_report {
	u64	block_addr;
	u64	ev_addr;
	u64	ep;
};

static long
xatol(const char *s)
{
	long v;

	for (v = 0; *s >= '0' && *s <= '9'; s++)
		v = v * 10 + (*s - '0');
	return (v);
}

static int
ptrace_tracee(long readyfd, long ctlfd)
{
	struct tracee_report rep;
	struct signalfd_siginfo si;
	struct epoll_event ev;
	unsigned long cur;
	long sfd, ep, r;
	char c;

	sfd = signalfd4(-1, M(SIGUSR1), 8, SFD_NONBLOCK);
	if (sfd < 0)
		return (20);
	ep = sys1(SYS_epoll_create1, 0);
	if (ep < 0)
		return (21);
	ev.events = EPOLLIN; ev.data = 1;
	if (sys4(SYS_epoll_ctl, ep, EPOLL_CTL_ADD, sfd, &ev) != 0)
		return (22);
	rep.block_addr = (u64)(unsigned long)&tracee_block;
	rep.ev_addr = (u64)(unsigned long)&tracee_ev;
	rep.ep = (u64)ep;
	if (sys3(SYS_write, readyfd, &rep, sizeof(rep)) != (long)sizeof(rep))
		return (23);
	/*
	 * The stop comes on the way back from kill(2), at the user boundary,
	 * where PT_SC_REMOTE is accepted (see linux_signalfd_ptrace.c).
	 */
	if (sys2(SYS_kill, sys0(SYS_getpid), SIGUSR1) != 0)
		return (28);
	/* The debugger's byte, or end of file if it died. */
	do
		r = sys3(SYS_read, ctlfd, &c, 1);
	while (r == -EINTR);
	if (r != 1)
		return (24);
	cur = 0;
	if (sys4(SYS_rt_sigprocmask, SIG_BLOCK, 0, &cur, 8) != 0 ||
	    (cur & M(SIGUSR1)) == 0) {
		msg("ptrace_tracee: the remote call did not block SIGUSR1\n");
		return (25);
	}
	if (sys4(SYS_epoll_wait, ep, &ev, 1, 0) != 1) {
		msg("ptrace_tracee: the requeued signal did not activate the registration\n");
		return (26);
	}
	/*
	 * The first record only: the kernel puts the signal back in the
	 * thread's queue (ptracestop()) as well as in the process's
	 * (issignal()), so a second SIGUSR1 record is pending too.  That is
	 * recorded in the issue of this case, not pinned here.
	 */
	if (sys3(SYS_read, sfd, &si, sizeof(si)) != (long)sizeof(si) ||
	    si.signo != SIGUSR1) {
		msg("ptrace_tracee: read does not return the record\n");
		return (27);
	}
	return (0);
}

static const struct subtest tests[] = {
	{ "ready_after_create", ready_after_create },
	{ "wake_epoll", wake_epoll },
	{ "wake_epoll_after_close", wake_epoll_after_close },
	{ "wake_poll", wake_poll },
	{ "mask_epoll", mask_epoll },
	{ "mask_poll", mask_poll },
	{ "mask_read", mask_read },
	{ "read_unblocked", read_unblocked },
};

static int
test(int argc, char **argv, char **envp)
{

	(void)envp;
	if (argc == 4 && xstreq(argv[1], "ptrace_tracee"))
		return (ptrace_tracee(xatol(argv[2]), xatol(argv[3])));
	return (run_subtests(argc, argv, tests,
	    sizeof(tests) / sizeof(tests[0])));
}
