/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 */

/*
 * Shared helpers of the scheduler pins (slice S0 of the new-scheduler
 * program; design /home/koryheard/5bsd-designs/sched-s0-pins.md).
 *
 * The pins fix what ULE does today, so that a second scheduler instance can
 * be shown equivalent where the behaviour is a contract ("must-keep") and be
 * allowed to differ where it is ULE's tuning ("may-differ").  Every case
 * states its class, what regression it catches and its control in its
 * description.
 *
 * Method, shared by all cases:
 *
 * - The measured processes are pinned to one CPU (the test CPU) with
 *   cpuset(2); the controller runs on another CPU (the control CPU), so the
 *   measurement never depends on where the controller is scheduled.
 * - Order is observed as a sequence number taken by the children themselves
 *   from a shared counter, never as a time.  Shares are observed as CPU time
 *   from the children's rusage, never as a wall-clock rate; the wall clock
 *   only sets the length of a window.
 * - A guest on a loaded host is stopped now and then, for longer than any
 *   latency of the kernel (a virtual CPU the host does not run).  A probe on
 *   the control CPU records the longest gap between two reads of the clock
 *   and is printed with every share, so a noisy window can be told from a
 *   scheduler difference.
 * - No case waits by polling where an event exists: children report through
 *   pipes, and a wait ends at a read.
 *
 * WARNING: RUN THESE ONLY IN A DISPOSABLE VM GUEST, NEVER ON A HOST.  Cases
 * start realtime and FIFO spinners pinned to one CPU, and some write
 * kern.sched.* knobs (restored by the case).
 */

#ifndef	_SCHED_PINS_H_
#define	_SCHED_PINS_H_

#include <sys/param.h>
#include <sys/types.h>
#include <sys/cpuset.h>
#include <sys/mman.h>
#include <sys/procctl.h>
#include <sys/resource.h>
#include <sys/rtprio.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <sys/user.h>

#include <ctype.h>

#define	MS	1000000ULL
#define	SEC	1000000000ULL

#define	NSHM	512
#define	MAXKIDS	64
#define	SLOT_PROBE	480	/* shm[480]: stall probe */

static int ncpu;
static int test_cpu;		/* the CPU the measured processes share */
static int ctl_cpu;		/* the CPU of the controller and its probe */
static volatile _Atomic uint64_t *shm;	/* counters shared with the children */

struct kid {
	pid_t pid;
	bool reaped;
	uint64_t cpu_ns;	/* user + system time, from wait4's rusage */
	long nvcsw;
	long nivcsw;
};
static struct kid kids[MAXKIDS];
static int nkids;
static pid_t controller_pid;

static uint64_t
now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ((uint64_t)ts.tv_sec * SEC + (uint64_t)ts.tv_nsec);
}

static void
nsleep_ms(unsigned ms)
{
	struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };

	while (nanosleep(&ts, &ts) != 0 && errno == EINTR)
		;
}

/* Pin the calling process (all its threads) to one CPU. */
static int
pin_self(int cpu)
{
	cpuset_t set;

	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	return (cpuset_setaffinity(CPU_LEVEL_WHICH, CPU_WHICH_PID, -1,
	    sizeof(set), &set));
}

/*
 * The CPUs the process may use now: the test CPU is the highest, the control
 * CPU the lowest, so a guest with two CPUs still has two distinct ones.
 */
/*
 * These programs start realtime and FIFO spinners, write scheduler knobs and
 * switch balancing off.  They run in a guest only: on a machine kern.vm_guest
 * is "none" and every case skips (a plain skip, no tier token: this is not a
 * deferral, the case is never meant to run there).
 */
static void
require_guest(void)
{
	char g[32];
	size_t glen = sizeof(g);

	if (sysctlbyname("kern.vm_guest", g, &glen, NULL, 0) != 0 ||
	    strcmp(g, "none") == 0)
		atf_tc_skip("the scheduler pins run only in a disposable VM "
		    "guest (kern.vm_guest is \"none\" or unreadable)");
}

static void
pins_init(int need_cpus)
{
	cpuset_t set;
	size_t len = sizeof(ncpu);
	int c, lo, hi;

	require_guest();
	/* a case that aborts must not lose what it printed */
	(void)setvbuf(stdout, NULL, _IOLBF, 0);
	ATF_REQUIRE_EQ(0, sysctlbyname("hw.ncpu", &ncpu, &len, NULL, 0));
	ATF_REQUIRE_EQ(0, cpuset_getaffinity(CPU_LEVEL_WHICH, CPU_WHICH_PID,
	    -1, sizeof(set), &set));
	lo = hi = -1;
	for (c = 0; c < CPU_SETSIZE; c++) {
		if (!CPU_ISSET(c, &set))
			continue;
		if (lo < 0)
			lo = c;
		hi = c;
	}
	if (lo < 0 || lo == hi || ncpu < need_cpus)
		atf_tc_skip("DEFERRED_GUEST_SETUP: the case needs %d CPUs "
		    "(have %d)", need_cpus, ncpu);
	ctl_cpu = lo;
	test_cpu = hi;
	if (shm == NULL) {
		shm = mmap(NULL, NSHM * sizeof(uint64_t),
		    PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON, -1, 0);
		ATF_REQUIRE(shm != MAP_FAILED);
	}
	controller_pid = getpid();
}

static void
set_class(int type, int prio)
{
	struct rtprio rtp;

	rtp.type = type;
	rtp.prio = prio;
	if (rtprio(RTP_SET, 0, &rtp) != 0)
		_exit(70);
}

/* The scheduling class and priority of a process, from the kernel. */
static void
get_class(pid_t pid, int *type, int *prio)
{
	struct rtprio rtp;

	ATF_REQUIRE_EQ(0, rtprio(RTP_LOOKUP, pid, &rtp));
	*type = rtp.type;
	*prio = rtp.prio;
}

static void
reap_kid(struct kid *k, int sig)
{
	struct rusage ru;
	int st;

	if (k->reaped)
		return;
	if (sig != 0)
		kill(k->pid, sig);
	if (wait4(k->pid, &st, 0, &ru) == k->pid) {
		k->cpu_ns = ((uint64_t)ru.ru_utime.tv_sec +
		    (uint64_t)ru.ru_stime.tv_sec) * SEC +
		    ((uint64_t)ru.ru_utime.tv_usec +
		    (uint64_t)ru.ru_stime.tv_usec) * 1000;
		k->nvcsw = ru.ru_nvcsw;
		k->nivcsw = ru.ru_nivcsw;
	}
	k->reaped = true;
}

/* Kill and wait for every child; their rusage is left in kids[]. */
static void
reap_all(void)
{
	int i;

	for (i = 0; i < nkids; i++)
		if (!kids[i].reaped)
			kill(kids[i].pid, SIGKILL);
	for (i = 0; i < nkids; i++)
		reap_kid(&kids[i], 0);
}

/* A failed case must not leave a realtime spinner behind. */
static void
reap_atexit(void)
{
	int i;

	if (getpid() != controller_pid)
		return;
	for (i = 0; i < nkids; i++)
		if (!kids[i].reaped) {
			kill(kids[i].pid, SIGKILL);
			(void)waitpid(kids[i].pid, NULL, 0);
		}
}

static void
kids_forget(void)
{

	nkids = 0;
}

/*
 * Start a child running body(arg), then _exit.  It dies with its parent
 * (PROC_PDEATHSIG_CTL) and, as a last resort, from SIGALRM after 10 minutes,
 * so no case can leave a spinner behind.  Returns the index in kids[].
 */
static int
spawn(void (*body)(int), int arg)
{
	pid_t pid;
	int sig = SIGKILL;
	static bool hooked;

	if (!hooked) {
		atexit(reap_atexit);
		hooked = true;
	}
	ATF_REQUIRE(nkids < MAXKIDS);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		(void)procctl(P_PID, 0, PROC_PDEATHSIG_CTL, &sig);
		alarm(600);
		body(arg);
		_exit(0);
	}
	kids[nkids].pid = pid;
	kids[nkids].reaped = false;
	return (nkids++);
}

/*
 * The sysctl node of the running instance: kern.sched.<name>, with the name
 * of kern.sched.name in lower case ("ULE" -> kern.sched.ule).  An instance
 * that is a copy of ULE publishes the same knob names under its own node, so
 * the controls that write a knob run on it unchanged.
 */
static void
sched_node(char *buf, size_t len)
{
	char name[32];
	size_t nlen = sizeof(name), i;

	ATF_REQUIRE_EQ(0, sysctlbyname("kern.sched.name", name, &nlen, NULL,
	    0));
	for (i = 0; name[i] != '\0'; i++)
		name[i] = (char)tolower((unsigned char)name[i]);
	snprintf(buf, len, "kern.sched.%s", name);
}

static bool
sched_is_ule(void)
{
	char name[32];
	size_t nlen = sizeof(name);

	return (sysctlbyname("kern.sched.name", name, &nlen, NULL, 0) == 0 &&
	    strcmp(name, "ULE") == 0);
}

/* ROLE, ULE's copy in scheduler slice S1 (sched_role(4)). */
static bool
sched_is_role(void)
{
	char name[32];
	size_t nlen = sizeof(name);

	return (sysctlbyname("kern.sched.name", name, &nlen, NULL, 0) == 0 &&
	    strcmp(name, "ROLE") == 0);
}

/*
 * Name of the knob `leaf' of the running instance in buf.  A case that needs
 * the knob is deferred, with the tier token, when the instance does not
 * publish it: that is not a pass, and the message says which knob.
 */
static void
knob_path_require(char *buf, size_t len, const char *leaf)
{
	char node[64];
	int mib[CTL_MAXNAME];
	size_t mlen = CTL_MAXNAME;

	sched_node(node, sizeof(node));
	snprintf(buf, len, "%s.%s", node, leaf);
	if (sysctlnametomib(buf, mib, &mlen) != 0)
		atf_tc_skip("DEFERRED_GUEST_SETUP: the instance has no knob "
		    "%s", buf);
}

/*
 * The scheduling slice (the round-robin interval) of the running instance,
 * in ns, from sched_rr_get_interval(2): the same call on every instance, so
 * a bound written in slices means the same on all of them.
 */
static uint64_t
slice_ns(void)
{
	struct timespec ts;

	ATF_REQUIRE_EQ(0, sched_rr_get_interval(0, &ts));
	return ((uint64_t)ts.tv_sec * SEC + (uint64_t)ts.tv_nsec);
}

/* The owner of a sysctl knob restores it at the end of the case. */
struct knob {
	const char *name;
	int old;
	bool saved;
};

static int
sysctl_get_int(const char *name)
{
	int v;
	size_t len = sizeof(v);

	ATF_REQUIRE_MSG(sysctlbyname(name, &v, &len, NULL, 0) == 0,
	    "sysctl %s: %s", name, strerror(errno));
	return (v);
}

static void
knob_set(struct knob *k, const char *name, int v)
{
	size_t len = sizeof(int);

	if (!k->saved) {
		k->name = name;
		k->old = sysctl_get_int(name);
		k->saved = true;
		/* For the cleanup routine: a failed case still restores it. */
		FILE *sf = fopen("knobs.save", "a");

		if (sf != NULL) {
			fprintf(sf, "%s %d\n", name, k->old);
			fclose(sf);
		}
	}
	ATF_REQUIRE_MSG(sysctlbyname(name, NULL, NULL, &v, len) == 0,
	    "set %s=%d: %s", name, v, strerror(errno));
}

static void
knob_restore(struct knob *k)
{

	if (k->saved) {
		(void)sysctlbyname(k->name, NULL, NULL, &k->old, sizeof(int));
		k->saved = false;
	}
}

/* The cleanup of a case that sets knobs: put back what knobs.save holds. */
static void
knobs_cleanup(void)
{
	char n[96];
	int v;
	FILE *sf = fopen("knobs.save", "r");

	if (sf == NULL)
		return;
	while (fscanf(sf, "%95s %d", n, &v) == 2)
		(void)sysctlbyname(n, NULL, NULL, &v, sizeof(v));
	fclose(sf);
}

/*
 * Stall probe.  An idle-class process on the control CPU reads the clock in
 * a loop and keeps the longest gap between two reads.  It runs only when the
 * controller is not running, so a gap is time the controller was running
 * (microseconds: it only reads and writes pipes) or time the host did not
 * run the guest's virtual CPU.
 */
static int probe_kid = -1;

static void
gap_probe(int idx)
{
	uint64_t a, b, g, m = 0;

	set_class(RTP_PRIO_IDLE, 30);
	a = now_ns();
	for (;;) {
		b = now_ns();
		g = b - a;
		if (g > m) {
			m = g;
			shm[idx] = m;
		}
		a = b;
	}
}

static void
probe_start(void)
{

	shm[SLOT_PROBE] = 0;
	probe_kid = spawn(gap_probe, SLOT_PROBE);
}

/* The longest stall seen since probe_start(), in ns; the probe goes away. */
static uint64_t
probe_stop(void)
{
	uint64_t g;

	g = shm[SLOT_PROBE];
	if (probe_kid >= 0) {
		reap_kid(&kids[probe_kid], SIGKILL);
		probe_kid = -1;
	}
	return (g);
}

/* The kinfo_proc of one process, as ps(1) reads it; false if it is gone. */
static bool
kinfo_try(pid_t pid, struct kinfo_proc *kp)
{
	int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, (int)pid };
	size_t len = sizeof(*kp);

	memset(kp, 0, sizeof(*kp));
	return (sysctl(mib, 4, kp, &len, NULL, 0) == 0 && len == sizeof(*kp));
}

static void
kinfo_of(pid_t pid, struct kinfo_proc *kp)
{

	ATF_REQUIRE_MSG(kinfo_try(pid, kp), "kern.proc.pid.%d: %s", (int)pid,
	    strerror(errno));
}

#endif	/* !_SCHED_PINS_H_ */
