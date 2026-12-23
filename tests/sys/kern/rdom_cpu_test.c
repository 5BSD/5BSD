/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 */

/*
 * CPU bandwidth of resource domains, slice E2 (rdom(4); design
 * rdom-e2-cpu-quota.md, section 9: cases C1-C13).  The quota is enforced on
 * every kernel, so c0 runs on any; the other cases drive and observe the
 * enforcement through the test kernel's hooks (options RDOM_FAULT_INJECTION:
 * force a period boundary, hold the credit timer, count the scheduler hooks,
 * wait for a park) and skip with DEFERRED_TEST_KERNEL_TIER elsewhere.
 *
 * CPU-time assertions use the kernel's own counters (the period count, the
 * charged time) and the processes' rusage, never a wall-clock rate; wall
 * time is a liveness bound only.  Every red case turns off one check with
 * debug.rdom.cpu_mutate and must fail at the condition it names.
 *
 * WARNING: RUN THESE ONLY IN A DISPOSABLE VM GUEST, NEVER ON A HOST.  The
 * cleanup of every case retires every child of the root domain.
 */

#include <sys/param.h>
#include <sys/cpuset.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/mman.h>
#include <sys/procctl.h>
#include <sys/ptrace.h>
#include <sys/rdom.h>
#include <sys/rdom_faultinj.h>
#include <sys/resource.h>
#include <sys/rtprio.h>
#include <sys/sysctl.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <pthread.h>
#include <pthread_np.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define	UNLIM	RDOM_CPU_UNLIMITED
#define	MS	1000000ULL

static int ctl = -1;
static uint64_t boot[2];
static int ncpu;
static volatile uint64_t *shm;		/* counters shared with the children */
#define	NSHM	64

#define	MAXKIDS	64
static pid_t kids[MAXKIDS];
static int nkids;

/* h1's CPU hogs: not in kids[], which every repair_all() reaps */
static pid_t hogs[16];
static int nhogs;
/* clean attempts of c17t that proved the early wake */
static int c17t_proofs;

static void
reap_hogs(void)
{
	int i;

	for (i = 0; i < nhogs; i++) {
		kill(hogs[i], SIGKILL);
		(void)waitpid(hogs[i], NULL, 0);
	}
	nhogs = 0;
}

static int
rjoin(int fd)
{

	return (syscall(SYS_rdom_join, fd));
}

static void
ctl_open(void)
{
	size_t len = sizeof(ncpu);

	ctl = open("/dev/rdom", O_RDWR | O_CLOEXEC);
	if (ctl < 0 && errno == ENOENT)
		atf_tc_skip("/dev/rdom is absent: kernel without rdom");
	ATF_REQUIRE_MSG(ctl >= 0, "open /dev/rdom: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, sysctlbyname("hw.ncpu", &ncpu, &len, NULL, 0));
	if (ncpu < 2)
		atf_tc_skip("DEFERRED_GUEST_SETUP: the cases need two CPUs");
	if (shm == NULL) {
		shm = mmap(NULL, NSHM * sizeof(uint64_t),
		    PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON, -1, 0);
		ATF_REQUIRE(shm != MAP_FAILED);
	}
}

static int
root_fd(void)
{
	struct rdom_root r;

	memset(&r, 0, sizeof(r));
	r.version = RDOM_VERSION;
	r.size = sizeof(r);
	if (ioctl(ctl, RDOM_ROOT, &r) != 0)
		return (-1);
	memcpy(boot, r.boot, sizeof(boot));
	return (r.fd);
}

static int
open_key(int pfd, const char *key, uint32_t flags, uint64_t *idp)
{
	struct rdom_open o;

	memset(&o, 0, sizeof(o));
	o.version = RDOM_VERSION;
	o.size = sizeof(o);
	o.parent_fd = pfd;
	o.flags = flags;
	o.key_len = strlen(key);
	memcpy(o.boot, boot, sizeof(boot));
	memcpy(o.key, key, o.key_len);
	if (ioctl(ctl, RDOM_OPEN, &o) != 0)
		return (-1);
	if (idp != NULL)
		*idp = o.id;
	return (o.fd);
}

static int
mkdom(int pfd, const char *key, uint64_t *idp)
{
	int fd;

	fd = open_key(pfd, key, RDOM_CREATE, idp);
	ATF_REQUIRE_MSG(fd >= 0, "create %s: %s", key, strerror(errno));
	return (fd);
}

static int
info(int fd, struct rdom_state *st)
{
	struct rdom_info i;

	memset(&i, 0, sizeof(i));
	i.version = RDOM_VERSION;
	i.size = sizeof(i);
	i.fd = fd;
	if (ioctl(ctl, RDOM_INFO, &i) != 0)
		return (-1);
	*st = i.state;
	return (0);
}

static struct rdom_state
st_of(int fd)
{
	struct rdom_state st;

	ATF_REQUIRE_EQ_MSG(0, info(fd, &st), "RDOM_INFO: %s", strerror(errno));
	return (st);
}

static int
retire(int fd, uint64_t id)
{
	struct rdom_retire r;

	memset(&r, 0, sizeof(r));
	r.version = RDOM_VERSION;
	r.size = sizeof(r);
	r.fd = fd;
	memcpy(r.boot, boot, sizeof(boot));
	r.id = id;
	return (ioctl(ctl, RDOM_RETIRE, &r));
}

/* The policy call: 0 or the errno. */
static int
cpu_set(int fd, uint64_t quota, uint64_t period)
{
	struct rdom_policy p;

	memset(&p, 0, sizeof(p));
	p.version = RDOM_VERSION;
	p.size = sizeof(p);
	p.fd = fd;
	p.knob = RDOM_KNOB_CPU_BANDWIDTH;
	p.value = quota;
	p.value2 = period;
	if (ioctl(ctl, RDOM_POLICY, &p) != 0)
		return (errno);
	return (0);
}

static int
set_uint(const char *name, u_int v)
{

	return (sysctlbyname(name, NULL, NULL, &v, sizeof(v)));
}

static uint64_t
parks_now(void)
{
	uint64_t v;
	size_t len = sizeof(v);

	ATF_REQUIRE_EQ(0, sysctlbyname("debug.rdom.cpu_parks", &v, &len, NULL,
	    0));
	return (v);
}

/* Sleep in the kernel until count threads have parked since boot. */
static int
parks_wait(uint64_t count, uint32_t ms)
{
	struct {
		uint64_t c;
		uint32_t ms;
		uint32_t pad;
	} wa = { count, ms, 0 };

	if (sysctlbyname("debug.rdom.cpu_parks_wait", NULL, NULL, &wa,
	    sizeof(wa)) != 0)
		return (errno);
	return (0);
}

#define	PARK_BOUND_MS	60000	/* liveness bound of a wait for a park */

static int
tc_op(int fd, u_int op, struct rdom_test_cpu *out)
{
	struct rdom_test_cpu r;

	memset(&r, 0, sizeof(r));
	r.op = op;
	r.fd = fd;
	if (ioctl(ctl, RDOM_TEST_CPU, &r) != 0)
		return (errno);
	if (out != NULL)
		*out = r;
	return (0);
}

static int
rollover(int fd)
{

	return (tc_op(fd, RDOM_TEST_CPU_ROLLOVER, NULL));
}

static int
tstate(int fd, struct rdom_test_cpu *out)
{

	return (tc_op(fd, RDOM_TEST_CPU_STATE, out));
}

/* Skip unless the kernel has the test driver (and set up ctl). */
static void
need_driver(void)
{
	struct rdom_test_cpu r;

	ctl_open();
	memset(&r, 0, sizeof(r));
	r.op = RDOM_TEST_CPU_STATE;
	r.fd = -1;
	if (ioctl(ctl, RDOM_TEST_CPU, &r) != 0 && errno == ENOTTY)
		atf_tc_skip("DEFERRED_TEST_KERNEL_TIER: the kernel has no rdom "
		    "test driver (options RDOM_FAULT_INJECTION, GENERIC-TEST): "
		    "run with KERNEL_TIER=test");
}

/*
 * Numbers the run reports: to stdout and to the console, so they reach the
 * serial log of a guest whatever the verdict of the case.
 */
static void
note(const char *fmt, ...)
{
	char buf[512];
	va_list ap;
	int fd, n;

	va_start(ap, fmt);
	n = vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (n < 0)
		return;
	if (n >= (int)sizeof(buf))
		n = sizeof(buf) - 1;
	(void)write(STDOUT_FILENO, buf, n);
	fd = open("/dev/console", O_WRONLY | O_NOCTTY);
	if (fd >= 0) {
		(void)write(fd, buf, n);
		close(fd);
	}
}

static void
nsleep_ms(unsigned ms)
{
	struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };

	while (nanosleep(&ts, &ts) != 0 && errno == EINTR)
		;
}

/* ---------------------------------------------------------- children --- */

static void
spin_forever(int idx)
{

	for (;;)
		shm[idx]++;
}

/*
 * Start a child that joins domain dfd (if not negative), tells the parent it
 * is in, and runs body(arg).  Returns the pid and, in *wfd, the read end of
 * a pipe the child writes one byte to when it is ready; the caller reads it.
 */
static pid_t
spawn(int dfd, void (*body)(int), int arg)
{
	int p[2];
	pid_t pid;
	char c = 1;

	ATF_REQUIRE_EQ(0, pipe(p));
	ATF_REQUIRE(nkids < MAXKIDS);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(p[0]);
		if (dfd >= 0 && rjoin(dfd) != 0)
			_exit(10);
		(void)write(p[1], &c, 1);
		close(p[1]);
		body(arg);
		_exit(0);
	}
	close(p[1]);
	ATF_REQUIRE_EQ(1, read(p[0], &c, 1));
	close(p[0]);
	kids[nkids++] = pid;
	return (pid);
}

/*
 * As spawn(), without waiting for the child to say it is in: a child whose
 * group is out of budget parks before it can (the caller waits for the park).
 */
static pid_t
spawn_async(int dfd, void (*body)(int), int arg)
{
	pid_t pid;

	ATF_REQUIRE(nkids < MAXKIDS);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (dfd >= 0 && rjoin(dfd) != 0)
			_exit(10);
		body(arg);
		_exit(0);
	}
	kids[nkids++] = pid;
	return (pid);
}

/* Kill and wait for every child; their rusage in ns summed into *cpu_ns. */
static void
reap_all(uint64_t *cpu_ns)
{
	struct rusage ru;
	int i, status;
	uint64_t t;

	t = 0;
	for (i = 0; i < nkids; i++)
		kill(kids[i], SIGKILL);
	for (i = 0; i < nkids; i++) {
		if (wait4(kids[i], &status, 0, &ru) == kids[i])
			t += ((uint64_t)ru.ru_utime.tv_sec +
			    (uint64_t)ru.ru_stime.tv_sec) * 1000000000ULL +
			    ((uint64_t)ru.ru_utime.tv_usec +
			    (uint64_t)ru.ru_stime.tv_usec) * 1000ULL;
	}
	nkids = 0;
	if (cpu_ns != NULL)
		*cpu_ns = t;
}

/* Bounded: a process that never stops is a failed case, not a hung one. */
static int
wait_stopped(pid_t pid)
{
	int status, i;
	pid_t r;

	for (i = 0; i < 12000; i++) {
		r = waitpid(pid, &status, WUNTRACED | WNOHANG);
		if (r == pid)
			return (WIFSTOPPED(status) ? 0 : -1);
		if (r < 0)
			return (-1);
		nsleep_ms(5);
	}
	return (-1);
}

/*
 * Has the child blocked in read(2) (its ready byte written, or never due)?
 * A child that joined a group with no budget is parked before it can write,
 * so a parent that waits for the byte can wait for ever with the boundary
 * held: it asks the kernel instead, for at most ms (there is no event to wait
 * on from here).
 */
static int
wait_in_read(pid_t pid, unsigned ms)
{
	struct kinfo_proc kp;
	int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, pid };
	size_t len;
	unsigned i;

	for (i = 0; i < ms / 5; i++) {
		len = sizeof(kp);
		if (sysctl(mib, 4, &kp, &len, NULL, 0) == 0 &&
		    len == sizeof(kp) && kp.ki_stat == SSLEEP &&
		    strcmp(kp.ki_wmesg, "piperd") == 0)
			return (0);
		nsleep_ms(5);
	}
	return (-1);
}

/* ------------------------------------------------------------ cleanup --- */

/* Retire every child of the root, so each case starts from nothing. */
static void
scrub_root_mode(bool clear_only)
{
	struct rdom_next n;
	struct rdom_state st[64];
	struct rdom_open o;
	int c, rfd, fd, i, cnt;

	c = open("/dev/rdom", O_RDWR);
	if (c < 0)
		return;
	ctl = c;
	rfd = root_fd();
	if (rfd < 0)
		return;
	for (;;) {
		memset(&n, 0, sizeof(n));
		n.version = RDOM_VERSION;
		n.size = sizeof(n);
		n.fd = rfd;
		cnt = 0;
		while (cnt < 64 && ioctl(ctl, RDOM_NEXT, &n) == 0) {
			st[cnt++] = n.state;
			memset(&n.state, 0, sizeof(n.state));
		}
		for (i = 0; i < cnt; i++) {
			if (st[i].state != RDOM_STATE_ALIVE)
				continue;
			memset(&o, 0, sizeof(o));
			o.version = RDOM_VERSION;
			o.size = sizeof(o);
			o.parent_fd = rfd;
			o.key_len = st[i].key_len;
			memcpy(o.boot, boot, sizeof(boot));
			memcpy(o.key, st[i].key, st[i].key_len);
			if (ioctl(ctl, RDOM_OPEN, &o) != 0)
				continue;
			fd = o.fd;
			(void)cpu_set(fd, UNLIM, 0);
			if (!clear_only)
				(void)retire(fd, st[i].id);
			(void)close(fd);
		}
		if (cnt < 64)
			break;
	}
}

static void
scrub_root(void)
{

	scrub_root_mode(false);
}

/*
 * Take every quota off first: it wakes what is parked in the park, whatever
 * the park was made of, so that a process a red case left asleep can die.
 */
static void
clear_quotas(void)
{

	(void)set_uint("debug.rdom.cpu_period_hold", 0);
	scrub_root_mode(true);
}

static void
cleanup_common(void)
{

	(void)set_uint("debug.rdom.cpu_mutate", 0);
	(void)set_uint("debug.rdom.cpu_expiry_hold", 0);
	(void)set_uint("debug.rdom.cpu_park_gate", 0);
	clear_quotas();
	reap_all(NULL);
	reap_hogs();
	scrub_root();
}

#define	CPU_TC(n)							\
	ATF_TC_WITH_CLEANUP(n);						\
	ATF_TC_HEAD(n, tc)						\
	{								\
		atf_tc_set_md_var(tc, "require.user", "root");		\
		atf_tc_set_md_var(tc, "timeout", "600");		\
	}								\
	ATF_TC_CLEANUP(n, tc)						\
	{								\
		cleanup_common();					\
	}

/*
 * The checks return 0 or the line of the first failed condition, so a case
 * can run one on a correct kernel (green) and, with one check turned off
 * (debug.rdom.cpu_mutate), show that the check is what the case tests (red).
 */
static const char *ck_failed;

#define	CK(cond) do {							\
	if (!(cond)) {							\
		ck_failed = #cond;					\
		dprintf(STDERR_FILENO, "check failed, line %d: %s (errno "\
		    "%d)\n", __LINE__, #cond, errno);			\
		return (__LINE__);					\
	}								\
} while (0)

static int
mutate_knob(u_int v)
{

	return (set_uint("debug.rdom.cpu_mutate", v));
}

static void
repair_all(void)
{

	(void)mutate_knob(0);
	(void)set_uint("debug.rdom.cpu_expiry_hold", 0);
	(void)set_uint("debug.rdom.cpu_park_gate", 0);
	clear_quotas();
	reap_all(NULL);
}

static void
red_case(u_int mask, int (*fn)(int), int arg, const char *expect)
{
	int r;

	need_driver();
	ck_failed = "";
	ATF_REQUIRE_EQ(0, mutate_knob(mask));
	r = fn(arg);
	repair_all();
	ATF_REQUIRE_MSG(r != 0, "the check passed with mutation %#x on: it "
	    "does not test what it says", mask);
	ATF_REQUIRE_MSG(strstr(ck_failed, expect) != NULL, "mutation %#x "
	    "failed the check at '%s', not at '%s'", mask, ck_failed, expect);
}

#define	GREEN(fn, arg) do {						\
	int r_;								\
									\
	need_driver();							\
	r_ = fn(arg);							\
	ATF_REQUIRE_MSG(r_ == 0, #fn " failed at line %d", r_);		\
} while (0)

/* A case that needs no test driver: it runs on the production kernel too. */
#define	ANYK(fn) do {							\
	int r_;								\
									\
	ctl_open();							\
	r_ = fn(0);							\
	ATF_REQUIRE_MSG(r_ == 0, #fn " failed at line %d", r_);		\
} while (0)

/*
 * A guest on a loaded host is stopped now and then, for longer than any
 * latency of the kernel (a virtual CPU the host does not run).  That time is
 * charged as run time, so a period can overdraw by it.  Probes outside every
 * domain spin and record the longest gap between two reads of the clock; the
 * bound a case allows includes twice the longest gap they saw while the case
 * ran.
 */
#define	PROBE_SLOT	40	/* shm slots 40 .. 47 */
#define	PROBE_MAX	8

static uint64_t stall_ns;
static pid_t probes[PROBE_MAX];
static int nprobes;

static void
gap_probe(int idx)
{
	struct timespec a, b;
	uint64_t g, m;

	m = 0;
	clock_gettime(CLOCK_MONOTONIC, &a);
	for (;;) {
		clock_gettime(CLOCK_MONOTONIC, &b);
		g = (uint64_t)(b.tv_sec - a.tv_sec) * 1000000000ULL +
		    (uint64_t)(b.tv_nsec - a.tv_nsec);
		if (g > m) {
			m = g;
			shm[idx] = m;
		}
		a = b;
	}
}

/* One probe for each CPU the measured threads do not need. */
static void
probes_start(int spare)
{
	int i;

	nprobes = 0;
	stall_ns = 0;
	for (i = 0; i < spare && i < PROBE_MAX; i++) {
		shm[PROBE_SLOT + i] = 0;
		probes[nprobes++] = spawn(-1, gap_probe, PROBE_SLOT + i);
	}
}

static void
probes_stop(void)
{
	int i;

	for (i = 0; i < nprobes; i++) {
		kill(probes[i], SIGKILL);
		(void)waitpid(probes[i], NULL, 0);
		if (shm[PROBE_SLOT + i] > stall_ns)
			stall_ns = shm[PROBE_SLOT + i];
	}
	nprobes = 0;
}

/* The overshoot the cases tolerate: see rdom(4) and the design, section 7. */
static uint64_t
declared_b(uint64_t chunk)
{

	/*
	 * Credit held by the other CPUs, the longest stop the host gave the
	 * guest in the case, twice, and timer and kernel latency.
	 */
	return ((uint64_t)(ncpu - 1) * chunk + 2 * stall_ns + 20 * MS);
}

/* ------------------------------------------------------------------ C0 --- */

/*
 * The quota is enforced, on any kernel: one spinner under a quota of 20 ms
 * per 100 ms is held to it, parks, and the numbers move.
 */
CPU_TC(c0_enforced_on_any_kernel);
ATF_TC_BODY(c0_enforced_on_any_kernel, tc)
{
	struct rdom_state s0, s1;
	uint64_t feat, q, p, n;
	size_t len = sizeof(feat);
	int rfd, d;

	ctl_open();
	ATF_REQUIRE_EQ(0, sysctlbyname("kern.rdom.features", &feat, &len, NULL,
	    0));
	ATF_CHECK((feat & RDOM_CAP_CPU_BANDWIDTH) != 0);
	rfd = root_fd();
	d = mkdom(rfd, "c0", NULL);
	s0 = st_of(d);
	ATF_CHECK_EQ(UNLIM, s0.cpu_quota);
	ATF_CHECK_EQ(0, (long)s0.cpu_period);
	ATF_CHECK((s0.capabilities & RDOM_CAP_CPU_BANDWIDTH) != 0);
	q = 20 * MS;
	p = 100 * MS;
	ATF_REQUIRE_EQ(0, cpu_set(d, q, p));
	s0 = st_of(d);
	ATF_CHECK_EQ(q, s0.cpu_quota);
	ATF_CHECK_EQ(p, s0.cpu_period);
	probes_start(ncpu - 1);
	(void)spawn(d, spin_forever, 0);
	nsleep_ms(3000);
	s1 = st_of(d);
	probes_stop();
	n = s1.cpu_nr_periods - s0.cpu_nr_periods;
	ATF_CHECK_MSG(n >= 5, "only %ju periods in 3 s", (uintmax_t)n);
	ATF_CHECK_MSG(s1.cpu_usage_ns <= (n + 1) * q +
	    declared_b(q / (2 * ncpu)),
	    "usage %ju over %ju periods of %ju", (uintmax_t)s1.cpu_usage_ns,
	    (uintmax_t)n, (uintmax_t)q);
	ATF_CHECK_MSG(s1.cpu_usage_ns >= n * q / 2, "usage %ju is below half "
	    "of %ju periods", (uintmax_t)s1.cpu_usage_ns, (uintmax_t)n);
	ATF_CHECK(s1.cpu_nr_throttled > 0);
	ATF_CHECK(s1.cpu_throttled_ns > 0);
	note("c0: %ju periods, usage %ju ns, throttled %ju periods, "
	    "overdraw max %ju ns\n", (uintmax_t)n, (uintmax_t)s1.cpu_usage_ns,
	    (uintmax_t)s1.cpu_nr_throttled,
	    (uintmax_t)s1.cpu_overdraw_max_ns);
}

/* ------------------------------------------------------------------ C1 --- */

static int
chk_c1(int unused __unused)
{
	struct rdom_state s0, s1;
	struct rdom_test_cpu t;
	uint64_t q, p, n, usage, bound;
	int rfd, d, i;

	rfd = root_fd();
	d = mkdom(rfd, "c1", NULL);
	/* four spinners, a quarter of the CPUs worth of quota (one half CPU) */
	p = 100 * MS;
	q = 50 * MS;
	CK(cpu_set(d, q, p) == 0);
	for (i = 0; i < 4; i++)
		(void)spawn(d, spin_forever, i);
	CK(tstate(d, &t) == 0);
	s0 = st_of(d);
	nsleep_ms(5000);
	s1 = st_of(d);
	n = s1.cpu_nr_periods - s0.cpu_nr_periods;
	usage = s1.cpu_usage_ns - s0.cpu_usage_ns;
	/*
	 * The bound is the quota of every period, one more for the period the
	 * window starts in, the credit the other CPUs may hold, and the debt
	 * the kernel says it carried: time a virtual CPU spends descheduled
	 * by the host is charged as run time, and what it overdraws is debt,
	 * repaid at the next boundaries, so a window can end with it
	 * outstanding.
	 */
	bound = (n + 1) * q + (uint64_t)(ncpu - 1) * t.chunk +
	    s1.cpu_overdraw_max_ns + 20 * MS;
	note("c1: %ju periods, usage %ju of at most %ju ns, overdraw max "
	    "%ju\n", (uintmax_t)n, (uintmax_t)usage, (uintmax_t)bound,
	    (uintmax_t)s1.cpu_overdraw_max_ns);
	/* the window is held to the quota */
	CK(n >= 40);
	CK(usage <= bound);
	CK(usage >= n * q / 2);
	return (0);
}

CPU_TC(c1_two_cpu_conservation);
ATF_TC_BODY(c1_two_cpu_conservation, tc)
{

	GREEN(chk_c1, 0);
}

/*
 * What is charged is the time the thread ran, by the clock the guest keeps:
 * one thread, pinned, never throttled, charged for about as long as it ran.
 * (rusage is not the reference: it is kept in cpu ticks, whose rate the guest
 * estimates, and under emulation on a loaded host it was seen to differ from
 * the clock by 40%.)
 */
static void
pinned_spin(int idx)
{
	cpuset_t set;

	CPU_ZERO(&set);
	CPU_SET(ncpu - 1, &set);
	(void)cpuset_setaffinity(CPU_LEVEL_WHICH, CPU_WHICH_PID, -1,
	    sizeof(set), &set);
	spin_forever(idx);
}

static int
chk_c1w(int unused __unused)
{
	struct timespec t0, t1;
	struct rdom_state s;
	uint64_t wall, charged;
	int rfd, d;
	pid_t pid;

	rfd = root_fd();
	d = mkdom(rfd, "c1w", NULL);
	CK(cpu_set(d, RDOM_CPU_QUOTA_MAX, 1000 * MS) == 0);
	pid = spawn(d, pinned_spin, 0);
	clock_gettime(CLOCK_MONOTONIC, &t0);
	nsleep_ms(1500);
	CK(kill(pid, SIGSTOP) == 0);
	CK(wait_stopped(pid) == 0);
	clock_gettime(CLOCK_MONOTONIC, &t1);
	wall = (uint64_t)(t1.tv_sec - t0.tv_sec) * 1000000000ULL +
	    (uint64_t)(t1.tv_nsec - t0.tv_nsec);
	CK(info(d, &s) == 0);
	charged = s.cpu_usage_ns;
	note("c1w: ran %ju ns by the clock, charged %ju ns\n", (uintmax_t)wall,
	    (uintmax_t)charged);
	CK(charged <= wall + wall / 20 + 50 * MS);
	CK(charged + wall / 5 + 50 * MS >= wall);
	return (0);
}

CPU_TC(c1w_charge_is_the_time_run);
ATF_TC_BODY(c1w_charge_is_the_time_run, tc)
{

	GREEN(chk_c1w, 0);
}

CPU_TC(r1_double_charge);
ATF_TC_BODY(r1_double_charge, tc)
{

	red_case(RDOM_CMUT_DOUBLE_CHARGE, chk_c1w, 0, "charged <=");
}

/*
 * A stopped thread has returned every credit: in one epoch what is used is
 * exactly what was charged.
 */
static int
chk_c1b(int unused __unused)
{
	struct rdom_state s;
	struct rdom_test_cpu t;
	int rfd, d;
	pid_t pid;

	rfd = root_fd();
	d = mkdom(rfd, "c1b", NULL);
	CK(cpu_set(d, 800 * MS, 1000 * MS) == 0);
	pid = spawn(d, spin_forever, 0);
	nsleep_ms(40);
	CK(kill(pid, SIGSTOP) == 0);
	CK(wait_stopped(pid) == 0);
	/* its last switch out charges after the parent sees it */
	nsleep_ms(100);
	s = st_of(d);
	CK(tstate(d, &t) == 0);
	CK(s.cpu_usage_ns > 10 * MS);
	CK(t.used == s.cpu_usage_ns);	/* credit conservation */
	return (0);
}

CPU_TC(c1b_credit_returned_at_switch_out);
ATF_TC_BODY(c1b_credit_returned_at_switch_out, tc)
{

	GREEN(chk_c1b, 0);
}

/* ------------------------------------------------------------------ C13 --- */

static void
pinned_spin(int idx);

static void
migrator(int idx)
{
	cpuset_t set;
	int cpu, n;

	n = ncpu;
	/* start on different CPUs: in step they stay on different CPUs */
	for (cpu = (idx / 8) % n;; cpu = (cpu + 1) % n) {
		CPU_ZERO(&set);
		CPU_SET(cpu, &set);
		(void)cpuset_setaffinity(CPU_LEVEL_WHICH, CPU_WHICH_TID, -1,
		    sizeof(set), &set);
		for (int i = 0; i < 200000; i++)
			shm[idx]++;
		/* and loose again, so the thread is placed by the scheduler */
		CPU_ZERO(&set);
		for (int c = 0; c < n; c++)
			CPU_SET(c, &set);
		(void)cpuset_setaffinity(CPU_LEVEL_WHICH, CPU_WHICH_TID, -1,
		    sizeof(set), &set);
		sched_yield();
	}
}

static int
chk_c13(int unused __unused)
{
	struct timespec t0, t1;
	struct rdom_state s;
	uint64_t wall, charged, loops, rate, expect, cal;
	int rfd, d, i;

	rfd = root_fd();
	d = mkdom(rfd, "c13", NULL);
	/*
	 * The reference is the loop the threads run, by the guest clock: a
	 * pinned thread of the same loop, never throttled, says how many loops
	 * a nanosecond of running is.  (How many CPUs the migrating threads
	 * get out of a busy host is not known; how much they ran is, by the
	 * loops they made.)  A thread charged for a nanosecond once, not
	 * twice, makes charged about loops / rate.
	 */
	CK(cpu_set(d, RDOM_CPU_QUOTA_MAX, 1000 * MS) == 0);
	shm[1] = 0;
	(void)spawn(d, pinned_spin, 1);
	clock_gettime(CLOCK_MONOTONIC, &t0);
	nsleep_ms(1500);
	loops = shm[1];
	clock_gettime(CLOCK_MONOTONIC, &t1);
	wall = (uint64_t)(t1.tv_sec - t0.tv_sec) * 1000000000ULL +
	    (uint64_t)(t1.tv_nsec - t0.tv_nsec);
	reap_all(NULL);
	cal = st_of(d).cpu_usage_ns;
	CK(loops > 0);
	rate = loops * 1000000 / wall;		/* loops per millisecond */
	CK(rate > 0);
	/* one cache line a thread: shared, the loop would be five times slower */
	for (i = 1; i <= 4; i++) {
		shm[i * 8] = 0;
		(void)spawn(d, migrator, i * 8);
	}
	nsleep_ms(4000);
	reap_all(NULL);
	s = st_of(d);
	loops = shm[8] + shm[16] + shm[24] + shm[32];
	charged = s.cpu_usage_ns - cal;
	expect = loops * 1000000 / rate;
	note("c13: four migrating threads made %ju loops, %ju loops a ms "
	    "pinned, so %ju ns of running; charged %ju ns\n", (uintmax_t)loops,
	    (uintmax_t)rate / 1000, (uintmax_t)expect, (uintmax_t)charged);
	/*
	 * Once, not twice.  The migrating loop makes fewer loops a nanosecond
	 * than the pinned one (it migrates and yields): seen 1.5 charged to
	 * the loops, 2.9 with the double charge.
	 */
	CK(charged <= expect * 2 + 100 * MS);
	CK(charged * 10 >= expect * 6);
	return (0);
}

CPU_TC(c13_migration);
ATF_TC_BODY(c13_migration, tc)
{

	GREEN(chk_c13, 0);
}

CPU_TC(r13_migration_double_charge);
ATF_TC_BODY(r13_migration_double_charge, tc)
{

	red_case(RDOM_CMUT_DOUBLE_CHARGE, chk_c13, 0, "charged <=");
}

/* ------------------------------------------------------------------ C2 --- */

static int
chk_c2(int unused __unused)
{
	struct rdom_state s;
	uint64_t base, parks;
	int rfd, d;

	rfd = root_fd();
	d = mkdom(rfd, "c2", NULL);
	CK(cpu_set(d, 10 * MS, 100 * MS) == 0);
	base = parks_now();
	(void)spawn(d, spin_forever, 0);
	/* the spinner parks once per period: four parks, no sooner */
	CK(parks_wait(base + 4, PARK_BOUND_MS) == 0);	/* parks_wait */
	parks = parks_now() - base;
	s = st_of(d);
	CK(s.cpu_nr_periods + 1 >= parks);	/* no early resume */
	CK(s.cpu_nr_throttled >= 3);
	CK(s.cpu_throttled_ns > 0);
	CK(s.cpu_usage_ns >= 3 * 10 * MS);
	return (0);
}

CPU_TC(c2_period_boundaries);
ATF_TC_BODY(c2_period_boundaries, tc)
{

	GREEN(chk_c2, 0);
}

CPU_TC(r2_no_wake_at_rollover);
ATF_TC_BODY(r2_no_wake_at_rollover, tc)
{

	red_case(RDOM_CMUT_NO_ROLLOVER_WAKE, chk_c2, 0, "parks_wait");
}

/* ------------------------------------------------------------------ C3 --- */

/*
 * A credit drawn in an epoch that has ended is void: the time the thread ran
 * since the boundary is charged to the new epoch.  The credit timer is held
 * so the thread keeps its credit across the boundary the case forces.
 */
static int
chk_c3(int unused __unused)
{
	struct rdom_test_cpu t0, t1, t2;
	int rfd, d;
	pid_t pid;

	rfd = root_fd();
	d = mkdom(rfd, "c3", NULL);
	/* the credit is a quota over two CPUs' worth: well above what runs */
	CK(cpu_set(d, 800 * MS, 1000 * MS) == 0);
	CK(set_uint("debug.rdom.cpu_expiry_hold", 1) == 0);
	pid = spawn(d, spin_forever, 0);
	nsleep_ms(30);
	CK(tstate(d, &t0) == 0);
	CK(rollover(d) == 0);
	CK(tstate(d, &t1) == 0);
	CK(t1.epoch == ((t0.epoch + 1) & 0xffffff));
	nsleep_ms(30);
	CK(kill(pid, SIGSTOP) == 0);
	CK(wait_stopped(pid) == 0);
	CK(tstate(d, &t2) == 0);
	CK(t2.epoch == t1.epoch);
	note("c3: used %ju ns after the boundary\n", (uintmax_t)t2.used);
	CK(t2.used >= 15 * MS);		/* the time since the boundary */
	CK(t2.used <= 200 * MS);
	return (0);
}

CPU_TC(c3_stale_credit);
ATF_TC_BODY(c3_stale_credit, tc)
{

	GREEN(chk_c3, 0);
}

CPU_TC(r3_honor_stale_credit);
ATF_TC_BODY(r3_honor_stale_credit, tc)
{

	red_case(RDOM_CMUT_HONOR_STALE, chk_c3, 0, "used >=");
}

/* ------------------------------------------------------------------ C4 --- */

/*
 * Debt carries.  A thread that runs well past its credit (the timer held)
 * overdraws; each boundary takes one quota of the debt, and nothing is
 * forgiven.
 */
static int
chk_c4(int unused __unused)
{
	struct rdom_test_cpu t;
	uint64_t q, prev, base;
	int rfd, d, i;
	pid_t pid;


	q = 100 * MS;
	rfd = root_fd();
	d = mkdom(rfd, "c4", NULL);
	/*
	 * A thread runs under a quota four times q, then the quota is lowered
	 * to q: what it used is debt, as time run past a credit is.  (A thread
	 * that is allowed to overrun is parked at its next switch in; this
	 * makes the debt without waiting for a switch.)
	 */
	CK(cpu_set(d, 4 * q, 1000 * MS) == 0);
	base = parks_now();
	pid = spawn(d, spin_forever, 0);
	nsleep_ms(300);
	CK(cpu_set(d, q, 1000 * MS) == 0);
	CK(parks_wait(base + 1, PARK_BOUND_MS) == 0);
	CK(kill(pid, SIGSTOP) == 0);
	CK(wait_stopped(pid) == 0);
	CK(tstate(d, &t) == 0);
	CK(t.used >= 2 * q);			/* the debt is real */
	/* each boundary takes one quota of it, and no more, until it is gone */
	for (i = 0; i < 64 && t.used != 0; i++) {
		prev = t.used;
		CK(rollover(d) == 0);
		CK(tstate(d, &t) == 0);
		CK(t.used == (prev > q ? prev - q : 0));	/* carry */
	}
	CK(t.used == 0);			/* and the debt is repaid */
	return (0);
}

CPU_TC(c4_debt_carry);
ATF_TC_BODY(c4_debt_carry, tc)
{

	GREEN(chk_c4, 0);
}

CPU_TC(r4_forgive_debt);
ATF_TC_BODY(r4_forgive_debt, tc)
{

	red_case(RDOM_CMUT_FORGIVE_DEBT, chk_c4, 0, "prev - q");
}

/* ------------------------------------------------------------------ C5 --- */

/*
 * A domain with a 1 ms quota and a 1 s period, one spinner parked with the
 * boundary a full period away: parked twice, the second time right after a
 * forced boundary.  Returns the period count then.
 */
static int
park_one(int d, pid_t *pidp, uint64_t *nperiods, void (*body)(int))
{
	struct rdom_state s;
	uint64_t base;

	/* the boundary comes only when the case forces it: no natural one */
	CK(set_uint("debug.rdom.cpu_period_hold", 1) == 0);
	CK(cpu_set(d, 1 * MS, 1000 * MS) == 0);
	base = parks_now();
	/* not spawn(): a child out of budget parks before it says it is in */
	*pidp = spawn_async(d, body, 0);
	CK(parks_wait(base + 1, PARK_BOUND_MS) == 0);
	CK(rollover(d) == 0);
	CK(parks_wait(base + 2, PARK_BOUND_MS) == 0);
	CK(info(d, &s) == 0);
	*nperiods = s.cpu_nr_periods;
	return (0);
}

static int
chk_c5_kill(int unused __unused)
{
	struct rdom_state s;
	uint64_t n0;
	int rfd, d, i, status;
	pid_t pid, r = 0;

	rfd = root_fd();
	d = mkdom(rfd, "c5k", NULL);
	if (park_one(d, &pid, &n0, spin_forever) != 0)
		return (-1);
	CK(kill(pid, SIGKILL) == 0);
	/*
	 * With the boundary held nothing but the signal can end the park: the
	 * process goes, or it does not (ten seconds are a liveness bound).
	 */
	for (i = 0; i < 100; i++) {
		r = waitpid(pid, &status, WNOHANG);
		if (r == pid)
			break;
		nsleep_ms(100);
	}
	CK(r == pid);	/* r == pid: it went without a boundary */
	nkids = 0;
	CK(info(d, &s) == 0);
	CK(s.cpu_nr_periods == n0);	/* and none came */
	return (0);
}

CPU_TC(c5_kill_of_parked);
ATF_TC_BODY(c5_kill_of_parked, tc)
{

	GREEN(chk_c5_kill, 0);
}

CPU_TC(r5_deaf_park);
ATF_TC_BODY(r5_deaf_park, tc)
{

	red_case(RDOM_CMUT_NO_INTR_PARK, chk_c5_kill, 0, "r == pid");
}

static int
chk_c5_stop_cont(int unused __unused)
{
	struct rdom_state s;
	uint64_t n0, base;
	int rfd, d;
	pid_t pid;

	rfd = root_fd();
	d = mkdom(rfd, "c5s", NULL);
	if (park_one(d, &pid, &n0, spin_forever) != 0)
		return (-1);
	base = parks_now();
	CK(kill(pid, SIGSTOP) == 0);
	CK(wait_stopped(pid) == 0);
	CK(info(d, &s) == 0);
	CK(s.cpu_nr_periods == n0);	/* stopped before a boundary */
	/* it goes on asleep: a stop does not end the park, a boundary does */
	CK(kill(pid, SIGCONT) == 0);
	CK(rollover(d) == 0);
	CK(parks_wait(base + 1, PARK_BOUND_MS) == 0);
	CK(info(d, &s) == 0);
	CK(s.cpu_nr_periods == n0 + 1);	/* the forced boundary only */
	return (0);
}

CPU_TC(c5_stop_and_continue_of_parked);
ATF_TC_BODY(c5_stop_and_continue_of_parked, tc)
{

	GREEN(chk_c5_stop_cont, 0);
}

static int
chk_c5_ptrace(int unused __unused)
{
	struct rdom_state s;
	uint64_t n0;
	int rfd, d, status;
	pid_t pid;

	rfd = root_fd();
	d = mkdom(rfd, "c5p", NULL);
	if (park_one(d, &pid, &n0, spin_forever) != 0)
		return (-1);
	CK(ptrace(PT_ATTACH, pid, 0, 0) == 0);
	CK(waitpid(pid, &status, 0) == pid);
	CK(WIFSTOPPED(status));
	CK(info(d, &s) == 0);
	CK(s.cpu_nr_periods == n0);	/* attached before a boundary */
	CK(ptrace(PT_DETACH, pid, (caddr_t)1, 0) == 0);
	return (0);
}

CPU_TC(c5_ptrace_attach_of_parked);
ATF_TC_BODY(c5_ptrace_attach_of_parked, tc)
{

	GREEN(chk_c5_ptrace, 0);
}

/*
 * A process of two threads, one parked and one asleep in a read: a SIGKILL
 * ends the sleep of the one and wakes the other into the AST pass, where it
 * is throttled too.  Both must go, not wait for the boundary.  (The park
 * leaves the pass for a signal that the pass was started with instead of
 * sleeping on it, as a sleep does not see those; exit1() aborts every
 * interruptible sleep too, so this case does not tell the two apart and has
 * no red twin.)
 */
static int mt_fds[2];

static void *
mt_reader(void *arg __unused)
{
	char c;

	(void)read(mt_fds[0], &c, 1);
	return (NULL);
}

static void
mt_main(int arg __unused)
{
	pthread_t th;

	pthread_create(&th, NULL, mt_reader, NULL);
	spin_forever(0);
}

static int
chk_c5_mtkill(int unused __unused)
{
	struct rdom_state s;
	uint64_t n0;
	int rfd, d, status;
	pid_t pid;

	rfd = root_fd();
	d = mkdom(rfd, "c5m", NULL);
	CK(pipe(mt_fds) == 0);
	if (park_one(d, &pid, &n0, mt_main) != 0)
		return (-1);
	CK(kill(pid, SIGKILL) == 0);
	CK(waitpid(pid, &status, 0) == pid);
	nkids = 0;
	CK(info(d, &s) == 0);
	CK(s.cpu_nr_periods == n0);	/* the kill did not wait the period */
	return (0);
}

CPU_TC(c5_kill_of_two_thread_parked_process);
ATF_TC_BODY(c5_kill_of_two_thread_parked_process, tc)
{

	GREEN(chk_c5_mtkill, 0);
}

/* ------------------------------------------------------------------ C6 --- */

static void
counter_spin(int idx)
{

	for (;;)
		shm[idx]++;
}

static int
chk_c6_clear(int unused __unused)
{
	struct rdom_state s;
	uint64_t base, c0, c1;
	int rfd, d;

	rfd = root_fd();
	d = mkdom(rfd, "c6c", NULL);
	CK(cpu_set(d, 1 * MS, 1000 * MS) == 0);
	base = parks_now();
	shm[0] = 0;
	(void)spawn(d, counter_spin, 0);
	CK(parks_wait(base + 1, PARK_BOUND_MS) == 0);
	c0 = shm[0];
	CK(cpu_set(d, UNLIM, 0) == 0);
	nsleep_ms(300);
	c1 = shm[0];
	CK(c1 > c0 + 100000);		/* the thread ran: counter moved */
	CK(info(d, &s) == 0);
	CK(s.cpu_quota == UNLIM);
	return (0);
}

CPU_TC(c6_clear_wakes_parked);
ATF_TC_BODY(c6_clear_wakes_parked, tc)
{

	GREEN(chk_c6_clear, 0);
}

CPU_TC(r6_clear_wakes_nobody);
ATF_TC_BODY(r6_clear_wakes_nobody, tc)
{

	red_case(RDOM_CMUT_CLEAR_NO_WAKE, chk_c6_clear, 0, "c1 > c0");
}

/* Two processes bounce a byte: about two context switches per round trip. */
static int
pingpong(int rounds)
{
	int a[2], b[2], i;
	pid_t pid;
	char c = 'x';

	if (pipe(a) != 0 || pipe(b) != 0)
		return (-1);
	pid = fork();
	if (pid < 0)
		return (-1);
	if (pid == 0) {
		for (i = 0; i < rounds; i++) {
			if (read(a[0], &c, 1) != 1 || write(b[1], &c, 1) != 1)
				_exit(1);
		}
		_exit(0);
	}
	for (i = 0; i < rounds; i++) {
		if (write(a[1], &c, 1) != 1 || read(b[0], &c, 1) != 1)
			break;
	}
	(void)waitpid(pid, NULL, 0);
	close(a[0]); close(a[1]); close(b[0]); close(b[1]);
	return (i == rounds ? 0 : -1);
}

static int
chk_c6_retire(int unused __unused)
{
	struct rdom_test_cpu t0, t1;
	struct rdom_state s;
	uint64_t base, id;
	int rfd, d, status;
	pid_t pid;

	rfd = root_fd();
	d = mkdom(rfd, "c6r", &id);
	CK(cpu_set(d, 1 * MS, 1000 * MS) == 0);
	base = parks_now();
	pid = spawn(d, spin_forever, 0);
	CK(parks_wait(base + 1, PARK_BOUND_MS) == 0);
	CK(retire(d, id) == 0);
	CK(info(d, &s) == 0);
	CK(s.state == RDOM_STATE_RETIRED);
	CK(kill(pid, SIGKILL) == 0);
	CK(waitpid(pid, &status, 0) == pid);
	nkids = 0;
	CK(close(d) == 0);
	/* the domain is reclaimed with its quota: no hook runs any more */
	CK(tstate(rfd, &t0) == 0);
	CK(pingpong(2000) == 0);
	CK(tstate(rfd, &t1) == 0);
	CK(t1.hooks == t0.hooks);	/* hooks did not run */
	return (0);
}

CPU_TC(c6_retire_and_reap_with_parked_member);
ATF_TC_BODY(c6_retire_and_reap_with_parked_member, tc)
{

	GREEN(chk_c6_retire, 0);
}

/* ------------------------------------------------------------------ C7 --- */

static int
cmp_u64(const void *a, const void *b)
{
	uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;

	return (x < y ? -1 : x > y);
}

/*
 * A neighbour outside the domain, spinning on a shared counter, beside four
 * spinners the quota holds to 5 ms of every 100.  Phases alternate: the four
 * stopped (the neighbour alone), then running and throttled, each over the
 * same time, so the host's speed changes little between a pair; the ratio of
 * a pair is the neighbour's progress beside the spinners over its progress
 * alone.  The median of the ratios must not fall below 0.85 (the design asks
 * for 0.9 on a quiet host; an emulated guest on a loaded host moves a pair by
 * more than that).
 */
#define	C7_PAIRS	7

static int
chk_c7(int unused __unused)
{
	uint64_t ratio[C7_PAIRS], c0, c1, alone, loaded;
	pid_t sp[4];
	int rfd, d, i, k;

	rfd = root_fd();
	d = mkdom(rfd, "c7", NULL);
	CK(cpu_set(d, 5 * MS, 100 * MS) == 0);
	for (i = 0; i < 4; i++)
		sp[i] = spawn(d, spin_forever, i);
	(void)spawn(-1, spin_forever, NSHM - 1);
	for (k = 0; k < C7_PAIRS; k++) {
		for (i = 0; i < 4; i++) {
			CK(kill(sp[i], SIGSTOP) == 0);
			CK(wait_stopped(sp[i]) == 0);
		}
		c0 = shm[NSHM - 1];
		nsleep_ms(300);
		c1 = shm[NSHM - 1];
		alone = c1 - c0;
		for (i = 0; i < 4; i++)
			CK(kill(sp[i], SIGCONT) == 0);
		nsleep_ms(100);
		c0 = shm[NSHM - 1];
		nsleep_ms(300);
		c1 = shm[NSHM - 1];
		loaded = c1 - c0;
		CK(alone > 0);
		ratio[k] = loaded * 1000 / alone;
		note("c7: pair %d: neighbour %ju loops alone, %ju beside the "
		    "throttled spinners (%ju per mille)\n", k, (uintmax_t)alone,
		    (uintmax_t)loaded, (uintmax_t)ratio[k]);
	}
	qsort(ratio, C7_PAIRS, sizeof(ratio[0]), cmp_u64);
	note("c7: median %ju per mille\n", (uintmax_t)ratio[C7_PAIRS / 2]);
	CK(ratio[C7_PAIRS / 2] >= 850);		/* ratio >= 0.85 */
	return (0);
}

CPU_TC(c7_unconstrained_neighbour);
ATF_TC_BODY(c7_unconstrained_neighbour, tc)
{

	GREEN(chk_c7, 0);
}

/* ------------------------------------------------------------------ C8 --- */

/*
 * Round trips for about twenty seconds of switching, a million switches where
 * the guest is fast enough (a debug kernel under emulation is not).
 */
static int
c8_rounds(void)
{
	struct timespec a, b;
	uint64_t ns;
	int r;

	clock_gettime(CLOCK_MONOTONIC, &a);
	if (pingpong(5000) != 0)
		return (5000);
	clock_gettime(CLOCK_MONOTONIC, &b);
	ns = (uint64_t)(b.tv_sec - a.tv_sec) * 1000000000ULL +
	    (uint64_t)(b.tv_nsec - a.tv_nsec);
	r = (int)(20000000000ULL / (ns / 5000 + 1));
	return (r < 20000 ? 20000 : r > 500000 ? 500000 : r);
}

static int
chk_c8(int unused __unused)
{
	struct rdom_test_cpu t0, t1, t2, t3;
	struct rdom_state s;
	int rfd, d;
	int rounds;

	rfd = root_fd();
	d = mkdom(rfd, "c8", NULL);
	/* no policy anywhere: the switches run no hook */
	rounds = c8_rounds();
	note("c8: %d round trips (%d context switches) with no policy\n",
	    rounds, 2 * rounds);
	CK(tstate(rfd, &t0) == 0);
	CK(pingpong(rounds) == 0);
	CK(tstate(rfd, &t1) == 0);
	CK(t1.hooks == t0.hooks);	/* hooks did not run */
	/* a quota elsewhere: the hook runs but charges nobody outside it */
	CK(cpu_set(d, 100 * MS, 100 * MS) == 0);
	CK(tstate(rfd, &t2) == 0);
	CK(pingpong(rounds / 10 + 1) == 0);
	CK(tstate(rfd, &t3) == 0);
	CK(t3.hooks > t2.hooks);
	CK(t3.hook_charges == t2.hook_charges);	/* charges */
	CK(info(d, &s) == 0);
	CK(s.cpu_usage_ns == 0);
	/* and with the quota gone the hooks stop again */
	CK(cpu_set(d, UNLIM, 0) == 0);
	CK(tstate(rfd, &t2) == 0);
	CK(pingpong(20000) == 0);
	CK(tstate(rfd, &t3) == 0);
	CK(t3.hooks == t2.hooks);	/* hooks stopped */
	return (0);
}

CPU_TC(c8_no_policy_pin);
ATF_TC_BODY(c8_no_policy_pin, tc)
{

	GREEN(chk_c8, 0);
}

/* ------------------------------------------------------------------ C9 --- */

static int
chk_c9(int unused __unused)
{
	struct rdom_state s0, s1, s2;
	struct rdom_test_cpu t;
	uint64_t base, q1, q2;
	int rfd, d;

	q1 = 300 * MS;
	q2 = 400 * MS;
	rfd = root_fd();
	d = mkdom(rfd, "c9", NULL);
	CK(cpu_set(d, q1, 1000 * MS) == 0);
	base = parks_now();
	(void)spawn(d, spin_forever, 0);
	CK(parks_wait(base + 1, PARK_BOUND_MS) == 0);
	s0 = st_of(d);
	/* below what is used: allowed, and nothing is released */
	CK(cpu_set(d, 50 * MS, 1000 * MS) == 0);
	CK(st_of(d).cpu_quota == 50 * MS);
	/* raised in the same period: the parked thread runs on */
	CK(cpu_set(d, q2, 1000 * MS) == 0);
	CK(tstate(d, &t) == 0);
	CK(parks_wait(base + 2, PARK_BOUND_MS) == 0);
	s1 = st_of(d);
	note("c9: usage %ju ns of quota %ju (credit %ju), first park at %ju, "
	    "periods %ju -> %ju\n", (uintmax_t)s1.cpu_usage_ns, (uintmax_t)q2,
	    (uintmax_t)t.chunk, (uintmax_t)s0.cpu_usage_ns,
	    (uintmax_t)s0.cpu_nr_periods, (uintmax_t)s1.cpu_nr_periods);
	CK(s1.cpu_nr_periods == s0.cpu_nr_periods);	/* same period */
	/* one budget, not two: what was used stays used */
	CK(s1.cpu_usage_ns <= q2 + declared_b(t.chunk));
	CK(s1.cpu_usage_ns + 2 * t.chunk >= q2);
	CK(s1.cpu_usage_ns < q2 + q1 / 2);
	/* a shorter period moves the boundary: periods follow quickly */
	CK(cpu_set(d, 50 * MS, 100 * MS) == 0);
	CK(parks_wait(base + 4, PARK_BOUND_MS) == 0);
	s2 = st_of(d);
	CK(s2.cpu_nr_periods > s1.cpu_nr_periods);
	CK(s2.cpu_period == 100 * MS);
	/* the same pair again is a no-op */
	CK(cpu_set(d, 50 * MS, 100 * MS) == 0);
	return (0);
}

CPU_TC(c9_mid_period_update);
ATF_TC_BODY(c9_mid_period_update, tc)
{

	GREEN(chk_c9, 0);
}

/* ----------------------------------------------------------------- C10 --- */

/* The probes report their errno over this pipe: a read, no polling. */
static int probe_pipe[2];

static void
class_probe(int arg)
{
	struct rtprio rtp;
	struct sched_param sp;
	int e = 0;

	/* arg: 1 realtime, 2 idle, 3 sched_setscheduler FIFO; reports errno */
	memset(&sp, 0, sizeof(sp));
	if (arg == 3) {
		sp.sched_priority = 1;
		if (sched_setscheduler(0, SCHED_FIFO, &sp) != 0)
			e = errno;
	} else {
		rtp.type = arg == 1 ? RTP_PRIO_REALTIME : RTP_PRIO_IDLE;
		rtp.prio = 1;
		if (rtprio(RTP_SET, 0, &rtp) != 0)
			e = errno;
	}
	(void)write(probe_pipe[1], &e, sizeof(e));
	for (;;)
		pause();
}

static int
probe_errno(int dfd, void (*body)(int), int arg)
{
	pid_t pid;
	int e;

	if (pipe(probe_pipe) != 0)
		return (-1);
	pid = spawn(dfd, body, arg);
	if (read(probe_pipe[0], &e, sizeof(e)) != sizeof(e))
		e = -1;
	kill(pid, SIGKILL);
	(void)waitpid(pid, NULL, 0);
	nkids--;
	close(probe_pipe[0]);
	close(probe_pipe[1]);
	return (e);
}

static int
class_errno(int d, int arg)
{

	return (probe_errno(d, class_probe, arg));
}

static int
chk_c10_gate(int unused __unused)
{
	int rfd, d;

	rfd = root_fd();
	d = mkdom(rfd, "c10g", NULL);
	CK(cpu_set(d, 100 * MS, 100 * MS) == 0);
	CK(class_errno(d, 1) == EPERM);		/* class gate: realtime */
	CK(class_errno(d, 2) == EPERM);		/* class gate: idle */
	CK(class_errno(d, 3) == EPERM);		/* class gate: FIFO */
	/* without the quota the same calls are allowed */
	CK(cpu_set(d, UNLIM, 0) == 0);
	CK(class_errno(d, 1) == 0);
	return (0);
}

CPU_TC(c10_class_gate);
ATF_TC_BODY(c10_class_gate, tc)
{
	int r;

	ctl_open();
	r = chk_c10_gate(0);
	ATF_REQUIRE_MSG(r == 0, "chk_c10_gate failed at line %d", r);
}

CPU_TC(r10_no_class_gate);
ATF_TC_BODY(r10_no_class_gate, tc)
{

	red_case(RDOM_CMUT_NO_CLASS_GATE, chk_c10_gate, 0, "class_errno(d, 1)");
}

static int
chk_c10_policy(int unused __unused)
{
	struct rdom_state s;
	struct rdom_policy p;
	int rfd, d, a, e;
	pid_t pid;

	rfd = root_fd();
	d = mkdom(rfd, "c10a", NULL);
	a = mkdom(d, "c10b", NULL);
	/* ranges */
	CK(cpu_set(d, 0, 100 * MS) == EINVAL);
	CK(cpu_set(d, 100 * MS, 0) == EINVAL);
	CK(cpu_set(d, RDOM_CPU_QUOTA_MIN - 1, 100 * MS) == EINVAL);
	CK(cpu_set(d, RDOM_CPU_QUOTA_MAX + 1, 100 * MS) == EINVAL);
	CK(cpu_set(d, 100 * MS, RDOM_CPU_PERIOD_MIN - 1) == EINVAL);
	CK(cpu_set(d, 100 * MS, RDOM_CPU_PERIOD_MAX + 1) == EINVAL);
	CK(cpu_set(d, UNLIM, 100 * MS) == EINVAL);
	CK(cpu_set(rfd, 100 * MS, 100 * MS) == EINVAL);
	/* burst and the other knobs */
	memset(&p, 0, sizeof(p));
	p.version = RDOM_VERSION;
	p.size = sizeof(p);
	p.fd = d;
	p.knob = RDOM_KNOB_CPU_BANDWIDTH;
	p.value = 100 * MS;
	p.value2 = 100 * MS;
	p.reserved[0] = 1;		/* burst */
	CK(ioctl(ctl, RDOM_POLICY, &p) == -1 && errno == EINVAL);
	p.reserved[0] = 0;
	p.knob = RDOM_KNOB_CPU_WEIGHT;
	p.value2 = 0;
	CK(ioctl(ctl, RDOM_POLICY, &p) == -1 && errno == EOPNOTSUPP);
	p.knob = RDOM_KNOB_MEMORY;
	CK(ioctl(ctl, RDOM_POLICY, &p) == -1 && errno == EOPNOTSUPP);
	p.value2 = 1;
	CK(ioctl(ctl, RDOM_POLICY, &p) == -1 && errno == EINVAL);
	/* nesting: a quota under one, over one, either order */
	CK(cpu_set(a, 50 * MS, 100 * MS) == 0);
	/* over a limited child */
	CK(cpu_set(d, 100 * MS, 100 * MS) == 0);
	CK(cpu_set(a, UNLIM, 0) == 0);
	CK(cpu_set(d, 100 * MS, 100 * MS) == 0);	/* the same: a no-op */
	CK(cpu_set(a, 50 * MS, 100 * MS) == 0);	/* under a limited parent */
	CK(cpu_set(a, UNLIM, 0) == 0);
	CK(cpu_set(d, 100 * MS, 100 * MS) == 0);	/* the same: a no-op */
	CK(cpu_set(d, UNLIM, 0) == 0);
	CK(cpu_set(d, UNLIM, 0) == 0);			/* and again */
	CK(info(d, &s) == 0);
	CK(s.cpu_quota == UNLIM && s.cpu_period == 0);
	/* a member thread outside the timeshare class: it stays while we try */
	CK(pipe(probe_pipe) == 0);
	pid = spawn(d, class_probe, 1);
	CK(read(probe_pipe[0], &e, sizeof(e)) == sizeof(e));
	CK(e == 0);
	CK(cpu_set(d, 100 * MS, 100 * MS) == EBUSY);	/* RT member */
	CK(info(d, &s) == 0);
	CK(s.cpu_quota == UNLIM);
	kill(pid, SIGKILL);
	(void)waitpid(pid, NULL, 0);
	nkids--;
	close(probe_pipe[0]);
	close(probe_pipe[1]);
	CK(cpu_set(d, 100 * MS, 100 * MS) == 0);
	return (0);
}

CPU_TC(c10_policy_errors);
ATF_TC_BODY(c10_policy_errors, tc)
{

	int r;

	ctl_open();
	r = chk_c10_policy(0);
	ATF_REQUIRE_MSG(r == 0, "chk_c10_policy failed at line %d", r);
}

/* An RT process outside the domain: rdom_join into a limited chain is EPERM. */
static void
join_probe(int arg)
{
	struct rtprio rtp;
	int e;

	rtp.type = RTP_PRIO_REALTIME;
	rtp.prio = 1;
	if (rtprio(RTP_SET, 0, &rtp) != 0)
		e = -2;
	else
		e = rjoin(arg) == 0 ? 0 : errno;
	(void)write(probe_pipe[1], &e, sizeof(e));
	for (;;)
		pause();
}

static int
chk_c10_join(int unused __unused)
{
	int rfd, d, e;

	rfd = root_fd();
	d = mkdom(rfd, "c10j", NULL);
	CK(cpu_set(d, 100 * MS, 100 * MS) == 0);
	e = probe_errno(-1, join_probe, d);
	CK(e == EPERM);		/* join of a realtime process */
	return (0);
}

CPU_TC(c10_realtime_process_does_not_join);
ATF_TC_BODY(c10_realtime_process_does_not_join, tc)
{
	int r;

	ctl_open();
	r = chk_c10_join(0);
	ATF_REQUIRE_MSG(r == 0, "chk_c10_join failed at line %d", r);
}

CPU_TC(c10_not_ule);
ATF_TC_BODY(c10_not_ule, tc)
{
	int rfd, d;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "c10u", NULL);
	ATF_REQUIRE_EQ(0, mutate_knob(RDOM_CMUT_PRETEND_4BSD));
	ATF_CHECK_EQ(EOPNOTSUPP, cpu_set(d, 100 * MS, 100 * MS));
	ATF_CHECK_EQ(UNLIM, st_of(d).cpu_quota);
	ATF_REQUIRE_EQ(0, mutate_knob(0));
	ATF_CHECK_EQ(0, cpu_set(d, 100 * MS, 100 * MS));
}

/* ----------------------------------------------------------------- C11 --- */

#define	NDOM	4

static int refusal_probe(int p, int c);
static int sdom[NDOM];
static int ssub[NDOM];

static void
stress_worker(int arg)
{
	struct timespec ts;
	unsigned r, k;
	int i;

	srandom(arg * 7919 + getpid());
	for (i = 0; i < 4000; i++) {
		r = random();
		k = r % 5;
		if (k == 0) {
			for (int j = 0; j < 20000 + (int)(r % 50000); j++)
				shm[arg % 16]++;
		} else if (k == 1) {
			ts.tv_sec = 0;
			ts.tv_nsec = (r % 2000) * 1000L;
			nanosleep(&ts, NULL);
		} else if (k == 2) {
			sched_yield();
		} else if (k == 3) {
			pid_t p = fork();

			if (p == 0) {
				for (int j = 0; j < 5000; j++)
					shm[16]++;
				_exit(0);
			}
			if (p > 0)
				(void)waitpid(p, NULL, 0);
		} else if (i % 997 == 0 && ssub[arg % NDOM] >= 0) {
			(void)rjoin(ssub[arg % NDOM]);
		}
	}
	_exit(0);
}

/*
 * The caller is a reaper (PROC_REAP_ACQUIRE): kill every descendant and wait
 * for each of them.  SIGKILL ends a thread parked in a group (the park
 * sleeps interruptibly), so the waits end; a parked thread leaves the park
 * before its process exits, and a process is counted out of its domain when
 * it is reaped.  0, or -1 if the kill or a wait failed.
 */
static int
reap_descendants(void)
{
	struct procctl_reaper_kill rk;
	pid_t w;

	memset(&rk, 0, sizeof(rk));
	rk.rk_sig = SIGKILL;
	if (procctl(P_PID, getpid(), PROC_REAP_KILL, &rk) != 0 &&
	    errno != ESRCH)
		return (-1);
	while ((w = waitpid(-1, NULL, 0)) > 0 || (w == -1 && errno == EINTR))
		;
	return (errno == ECHILD ? 0 : -1);
}

static int
chk_c11(int nested)
{
	static const uint64_t qs[] = { 5, 20, 50, 400 };
	static const uint64_t ps[] = { 20, 50, 100, 200 };
	struct rdom_test_cpu t;
	struct rdom_state s, s2;
	char key[8];
	int rfd, i, round, nw;

	rfd = root_fd();
	for (i = 0; i < NDOM; i++) {
		snprintf(key, sizeof(key), "s%d", i);
		sdom[i] = mkdom(rfd, key, NULL);
		snprintf(key, sizeof(key), "t%d", i);
		ssub[i] = mkdom(sdom[i], key, NULL);
		CK(cpu_set(sdom[i], qs[i] * MS, ps[i] * MS) == 0);
		/* nested: the child carries a tighter quota of its own */
		if (nested)
			CK(cpu_set(ssub[i], qs[i] * MS / 2, ps[i] * MS) == 0);
	}
	/* the workers' children are reparented to us, not to init */
	CK(procctl(P_PID, getpid(), PROC_REAP_ACQUIRE, NULL) == 0);
	nw = 12;
	for (i = 0; i < nw; i++)
		(void)spawn(sdom[i % NDOM], stress_worker, i);
	/* meanwhile: quotas flip, boundaries are forced */
	for (round = 0; round < 300; round++) {
		i = round % NDOM;
		switch (round % 4) {
		case 0:
			CK(cpu_set(sdom[i], qs[i] * MS, ps[i] * MS) == 0);
			break;
		case 1:
			CK(cpu_set(sdom[i], UNLIM, 0) == 0);
			if (nested)
				CK(cpu_set(ssub[i], qs[i] * MS / 2,
				    ps[i] * MS) == 0);
			break;
		case 2:
			CK(cpu_set(sdom[i], qs[i] * 2 * MS, ps[i] * MS) == 0);
			break;
		case 3:
			(void)rollover(sdom[i]);
			if (nested) {
				(void)rollover(ssub[i]);
				CK(cpu_set(ssub[i], UNLIM, 0) == 0);
			}
			break;
		}
		nsleep_ms(5);
	}
	for (i = 0; i < NDOM; i++) {
		CK(cpu_set(sdom[i], qs[i] * MS, ps[i] * MS) == 0);
		if (nested)
			CK(cpu_set(ssub[i], qs[i] * MS / 2, ps[i] * MS) == 0);
	}
	/*
	 * Kill every worker and every child a worker forked, and reap them
	 * all.  A worker's child outlives the worker's kill; it is ours to
	 * reap (we are their reaper), not init's, so the members are gone
	 * when the last wait returns.  Waiting for that is the event: no
	 * retry and no bound of our own (the case's timeout is the bound).
	 * Before this the case gave init's reaping ten seconds, which a child
	 * parked behind the carried debt of a throttled group overran under
	 * host load.
	 */
	CK(reap_descendants() == 0);
	nkids = 0;
	for (i = 0; i < NDOM; i++) {
		/* Reaped, so counted out, and their threads left every park. */
		CK(info(sdom[i], &s) == 0);
		CK(info(ssub[i], &s2) == 0);
		CK(tstate(sdom[i], &t) == 0);
		CK(s.members == 0);
		CK(s2.members == 0);
		CK(t.parked == 0);	/* nobody is left parked */
		/* every boundary the debt is repaid: it ends at zero */
		for (round = 0; round < 4096 && t.used != 0; round++) {
			CK(rollover(sdom[i]) == 0);
			CK(tstate(sdom[i], &t) == 0);
		}
		CK(t.used == 0);
		if (nested) {
			CK(tstate(ssub[i], &t) == 0);
			CK(t.parked == 0);
			for (round = 0; round < 4096 && t.used != 0; round++) {
				CK(rollover(ssub[i]) == 0);
				CK(tstate(ssub[i], &t) == 0);
			}
			CK(t.used == 0);
			/* nothing used, nobody in: a refusal leaks nothing */
			CK(refusal_probe(sdom[i], ssub[i]) == 0);
			reap_all(NULL);
		}
	}
	return (0);
}

CPU_TC(c11_stress);
ATF_TC_BODY(c11_stress, tc)
{

	GREEN(chk_c11, 0);
}

CPU_TC(n11_nested_stress);
ATF_TC_BODY(n11_nested_stress, tc)
{

	GREEN(chk_c11, 1);
}

/* ----------------------------------------------------------------- C12 --- */

static int
chk_c12(int unused __unused)
{
	static const uint64_t qs[] = { 1, 10, 50 };
	struct rdom_state s;
	struct rdom_test_cpu t;
	char key[8];
	int rfd, d, i;

	rfd = root_fd();
	for (i = 0; i < 3; i++) {
		snprintf(key, sizeof(key), "q%ju", (uintmax_t)qs[i]);
		d = mkdom(rfd, key, NULL);
		CK(cpu_set(d, qs[i] * MS, 100 * MS) == 0);
		probes_start(ncpu - 1);
		(void)spawn(d, spin_forever, i);
		/* 100 periods of 100 ms */
		nsleep_ms(10500);
		s = st_of(d);
		probes_stop();
		CK(tstate(d, &t) == 0);
		note("c12: quota %ju ms: %ju periods, usage %ju ns (mean "
		    "%ju per period), throttled %ju, overdraw max %ju ns "
		    "(declared bound %ju)\n", (uintmax_t)qs[i],
		    (uintmax_t)s.cpu_nr_periods, (uintmax_t)s.cpu_usage_ns,
		    (uintmax_t)(s.cpu_nr_periods != 0 ?
		    s.cpu_usage_ns / s.cpu_nr_periods : 0),
		    (uintmax_t)s.cpu_nr_throttled,
		    (uintmax_t)s.cpu_overdraw_max_ns,
		    (uintmax_t)declared_b(t.chunk));
		CK(s.cpu_nr_periods >= 80);
		CK(s.cpu_overdraw_max_ns <= declared_b(t.chunk));
		CK(s.cpu_usage_ns <= (s.cpu_nr_periods + 1) * qs[i] * MS +
		    declared_b(t.chunk));
		reap_all(NULL);
	}
	return (0);
}

CPU_TC(c12_measured_overshoot);
ATF_TC_BODY(c12_measured_overshoot, tc)
{

	GREEN(chk_c12, 0);
}

/* ----------------------------------------------------------------- C15 --- */

/*
 * What a context switch costs (informational, no bound): two processes bounce
 * a byte on one CPU, so every round trip is two switches.  Run on a kernel
 * with no quota, with a quota that does not cover them, and with them inside
 * a quota that never throttles.  Under QEMU TCG the numbers are for comparing
 * kernels run the same way, not a performance claim.
 */
static int
pp_bench(int dfd, int rounds, uint64_t *nsp)
{
	struct timespec t0, t1;
	cpuset_t set;
	int ab[2], ba[2], res[2], i;
	pid_t a, b;
	uint64_t ns;
	char c = 'x';

	if (pipe(ab) != 0 || pipe(ba) != 0 || pipe(res) != 0)
		return (-1);
	CPU_ZERO(&set);
	CPU_SET(ncpu - 1, &set);
	b = fork();
	if (b == 0) {
		if ((dfd >= 0 && rjoin(dfd) != 0) ||
		    cpuset_setaffinity(CPU_LEVEL_WHICH, CPU_WHICH_PID, -1,
		    sizeof(set), &set) != 0)
			_exit(1);
		for (i = 0; i < rounds; i++)
			if (read(ab[0], &c, 1) != 1 || write(ba[1], &c, 1) != 1)
				_exit(1);
		_exit(0);
	}
	a = fork();
	if (a == 0) {
		if ((dfd >= 0 && rjoin(dfd) != 0) ||
		    cpuset_setaffinity(CPU_LEVEL_WHICH, CPU_WHICH_PID, -1,
		    sizeof(set), &set) != 0)
			_exit(1);
		clock_gettime(CLOCK_MONOTONIC, &t0);
		for (i = 0; i < rounds; i++)
			if (write(ab[1], &c, 1) != 1 || read(ba[0], &c, 1) != 1)
				_exit(1);
		clock_gettime(CLOCK_MONOTONIC, &t1);
		ns = (uint64_t)(t1.tv_sec - t0.tv_sec) * 1000000000ULL +
		    (uint64_t)(t1.tv_nsec - t0.tv_nsec);
		(void)write(res[1], &ns, sizeof(ns));
		_exit(0);
	}
	i = read(res[0], &ns, sizeof(ns)) == sizeof(ns) ? 0 : -1;
	(void)waitpid(a, NULL, 0);
	(void)waitpid(b, NULL, 0);
	close(ab[0]); close(ab[1]); close(ba[0]); close(ba[1]);
	close(res[0]); close(res[1]);
	*nsp = ns / rounds;
	return (i);
}

/* About a second per run, whatever the kernel: a trial run sizes it. */
static int
c15_rounds(void)
{
	uint64_t ns;
	int rounds;

	ATF_REQUIRE_EQ(0, pp_bench(-1, 2000, &ns));
	rounds = (int)(1000000000ULL / (ns != 0 ? ns : 1));
	return (rounds < 2000 ? 2000 : rounds > 200000 ? 200000 : rounds);
}

static void
c15_report(const char *what, int dfd, int rounds)
{
	uint64_t v[9];
	int i;

	for (i = 0; i < 9; i++)
		ATF_REQUIRE_EQ(0, pp_bench(dfd, rounds, &v[i]));
	qsort(v, 9, sizeof(v[0]), cmp_u64);
	note("c15: %s: %ju ns per round trip, median of 9 runs of %d (min "
	    "%ju, max %ju)\n", what, (uintmax_t)v[4], rounds,
	    (uintmax_t)v[0], (uintmax_t)v[8]);
}

CPU_TC(c15_switch_cost);
ATF_TC_BODY(c15_switch_cost, tc)
{
	int rfd, d, e, rounds;

	ctl_open();
	rfd = root_fd();
	rounds = c15_rounds();
	c15_report("no quota anywhere", -1, rounds);
	d = mkdom(rfd, "c15a", NULL);
	e = cpu_set(d, RDOM_CPU_QUOTA_MAX, 1000 * MS);
	if (e != 0) {
		note("c15: this kernel has no CPU quota (%s)\n", strerror(e));
		return;
	}
	c15_report("a quota elsewhere, the pair outside it", -1, rounds);
	c15_report("the pair inside a quota that never throttles", d, rounds);
}

/* ----------------------------------------------------------------- C16 --- */

/*
 * Policy events elsewhere must not unmeter a thread (review 1, H1) and must
 * not burn its credit (M1).  The churn: another domain gets a quota and loses
 * it, and a process joins it, every few milliseconds, which is faster than a
 * ULE slice, so a thread alone on its CPU meets no scheduler hook between two
 * events.
 */
static void
churn(int y, int rounds)
{
	pid_t p;
	int i, status;

	for (i = 0; i < rounds; i++) {
		(void)cpu_set(y, 30 * MS, 100 * MS);
		(void)cpu_set(y, UNLIM, 0);
		if (i % 5 == 0) {
			p = fork();
			if (p == 0) {
				_exit(rjoin(y) == 0 ? 0 : 1);
			}
			if (p > 0)
				(void)waitpid(p, &status, 0);
		}
		nsleep_ms(10);
	}
}

/* Pinned and alone: counts the time between clock reads that are close. */
static void
metered_spin(int idx)
{
	struct timespec a, b;
	cpuset_t set;
	uint64_t d;

	CPU_ZERO(&set);
	CPU_SET(ncpu - 1, &set);
	(void)cpuset_setaffinity(CPU_LEVEL_WHICH, CPU_WHICH_PID, -1,
	    sizeof(set), &set);
	clock_gettime(CLOCK_MONOTONIC, &a);
	for (;;) {
		clock_gettime(CLOCK_MONOTONIC, &b);
		d = (uint64_t)(b.tv_sec - a.tv_sec) * 1000000000ULL +
		    (uint64_t)(b.tv_nsec - a.tv_nsec);
		if (d < 2 * MS)
			shm[idx] += d;
		a = b;
	}
}

static int
chk_c16(int unused __unused)
{
	struct rdom_state s0, s1;
	uint64_t q, n, ran;
	int rfd, d, y;

	q = 20 * MS;
	rfd = root_fd();
	d = mkdom(rfd, "c16", NULL);
	y = mkdom(rfd, "c16y", NULL);
	CK(cpu_set(d, q, 100 * MS) == 0);
	shm[0] = 0;
	(void)spawn(d, metered_spin, 0);
	s0 = st_of(d);
	churn(y, 300);
	s1 = st_of(d);
	n = s1.cpu_nr_periods - s0.cpu_nr_periods;
	ran = shm[0];
	note("c16: %ju periods, the thread ran %ju ns of its own count (quota "
	    "%ju per period), charged %ju\n", (uintmax_t)n, (uintmax_t)ran,
	    (uintmax_t)q, (uintmax_t)(s1.cpu_usage_ns - s0.cpu_usage_ns));
	CK(n >= 20);
	CK(ran <= (n + 1) * q + 150 * MS);	/* ran <= */
	/* not starved: by the kernel's charge (the count misses what the host stops) */
	CK(s1.cpu_usage_ns - s0.cpu_usage_ns >= n * q / 2);
	return (0);
}

CPU_TC(c16_metered_through_policy_churn);
ATF_TC_BODY(c16_metered_through_policy_churn, tc)
{

	GREEN(chk_c16, 0);
}

static int
chk_c1c(int unused __unused)
{
	struct rdom_state s;
	struct rdom_test_cpu t;
	int rfd, d, y;
	pid_t pid;

	rfd = root_fd();
	d = mkdom(rfd, "c1c", NULL);
	y = mkdom(rfd, "c1c-y", NULL);
	CK(cpu_set(d, 800 * MS, 1000 * MS) == 0);
	pid = spawn(d, spin_forever, 0);
	nsleep_ms(60);
	churn(y, 10);
	CK(kill(pid, SIGSTOP) == 0);
	CK(wait_stopped(pid) == 0);
	/* its last switch out charges after the parent sees it */
	nsleep_ms(100);
	CK(info(d, &s) == 0);
	CK(tstate(d, &t) == 0);
	CK(s.cpu_usage_ns > 100 * MS);
	CK(t.used == s.cpu_usage_ns);	/* credit returned, not burnt */
	return (0);
}

CPU_TC(c1c_credit_returned_across_policy_events);
ATF_TC_BODY(c1c_credit_returned_across_policy_events, tc)
{

	GREEN(chk_c1c, 0);
}

/* ----------------------------------------------------------------- C17 --- */

/*
 * Credit returned while a thread is parked wakes it before the boundary.  The
 * boundary is held; a draw with no thread behind it fills the pool, the
 * spinner parks, the draw is returned, and the spinner must run again.
 */
static int
chk_c17(int unused __unused)
{
	uint64_t base;
	int rfd, d;

	rfd = root_fd();
	d = mkdom(rfd, "c17", NULL);
	CK(set_uint("debug.rdom.cpu_period_hold", 1) == 0);
	CK(cpu_set(d, 1 * MS, 1000 * MS) == 0);
	CK(tc_op(d, RDOM_TEST_CPU_RESERVE, NULL) == 0);
	base = parks_now();
	(void)spawn_async(d, spin_forever, 0);
	CK(parks_wait(base + 1, PARK_BOUND_MS) == 0);
	CK(tc_op(d, RDOM_TEST_CPU_RETURN, NULL) == 0);
	/* it runs on the returned credit and parks again, no boundary came */
	CK(parks_wait(base + 2, 10000) == 0);	/* parks_wait */
	return (0);
}

CPU_TC(c17_early_wake_on_credit_return);
ATF_TC_BODY(c17_early_wake_on_credit_return, tc)
{

	GREEN(chk_c17, 0);
}

CPU_TC(r17_returned_credit_wakes_nobody);
ATF_TC_BODY(r17_returned_credit_wakes_nobody, tc)
{

	red_case(RDOM_CMUT_NO_RETURN_WAKE, chk_c17, 0, "base + 2");
}

/* ----------------------------------------------------------------- C18 --- */

/*
 * A jail bound to a limited domain, its process attached and parked; the jail
 * is removed: the process dies out of the park, the domain is reclaimed with
 * nothing parked in it and the hooks stop.
 */
static int c18_jid;

static void
jail_spin(int idx)
{

	if (jail_attach(c18_jid) != 0)
		_exit(10);
	spin_forever(idx);
}

static int
chk_c18(int unused __unused)
{
	struct rdom_test_cpu t0, t1;
	struct rdom_state s;
	char fdstr[16];
	uint64_t base, id;
	int rfd, d, i, status;
	pid_t pid;

	rfd = root_fd();
	d = mkdom(rfd, "c18", &id);
	CK(set_uint("debug.rdom.cpu_period_hold", 1) == 0);
	CK(cpu_set(d, 1 * MS, 1000 * MS) == 0);
	snprintf(fdstr, sizeof(fdstr), "%d", d);
	c18_jid = jail_setv(JAIL_CREATE, "name", "rdomcpu18", "path", "/",
	    "persist", NULL, "rdom_fd", fdstr, NULL);
	CK(c18_jid > 0);
	base = parks_now();
	pid = spawn(-1, jail_spin, 0);
	CK(parks_wait(base + 1, PARK_BOUND_MS) == 0);
	CK(info(d, &s) == 0);
	CK(s.members == 1);
	CK(jail_remove(c18_jid) == 0);
	CK(waitpid(pid, &status, 0) == pid);
	nkids = 0;
	CK(WIFSIGNALED(status));
	/* nothing is left in the park; retire and let go: the domain is freed */
	CK(tstate(d, &t0) == 0);
	CK(t0.parked == 0);
	CK(retire(d, id) == 0);
	CK(close(d) == 0);
	/*
	 * The jail goes when its last reference does, a little after the
	 * process is reaped: until then the domain, and with it the hooks,
	 * stay.  A bounded retry (there is no event to wait on from here).
	 */
	for (i = 0; i < 100; i++) {
		CK(tstate(rfd, &t0) == 0);
		CK(pingpong(200) == 0);
		CK(tstate(rfd, &t1) == 0);
		if (t1.hooks == t0.hooks)
			break;
		nsleep_ms(100);
	}
	CK(t1.hooks == t0.hooks);	/* hooks stopped with the domain */
	return (0);
}

CPU_TC(c18_jail_removal_with_a_parked_member);
ATF_TC_BODY(c18_jail_removal_with_a_parked_member, tc)
{

	GREEN(chk_c18, 0);
}

/* ----------------------------------------------------------------- C19 --- */

/*
 * Who gets the budget: four spinners of one group on a quota of one CPU.  The
 * counts each makes are reported; none may be starved.  (Linux hands runtime
 * out in order of asking; here the thread that is woken or draws first wins
 * each period, so shares are not promised equal.  This only finds a thread
 * that never runs.)
 */
static int
chk_c19(int unused __unused)
{
	uint64_t c[4], sum, min;
	int rfd, d, i;

	rfd = root_fd();
	d = mkdom(rfd, "c19", NULL);
	CK(cpu_set(d, 100 * MS, 100 * MS) == 0);
	for (i = 0; i < 4; i++) {
		shm[i] = 0;
		(void)spawn(d, spin_forever, i);
	}
	nsleep_ms(5000);
	sum = 0;
	min = UINT64_MAX;
	for (i = 0; i < 4; i++) {
		c[i] = shm[i];
		sum += c[i];
		if (c[i] < min)
			min = c[i];
	}
	note("c19: loops of four spinners on one CPU of quota: %ju %ju %ju %ju "
	    "(min %ju of mean %ju)\n", (uintmax_t)c[0], (uintmax_t)c[1],
	    (uintmax_t)c[2], (uintmax_t)c[3], (uintmax_t)min,
	    (uintmax_t)(sum / 4));
	CK(sum > 0);
	CK(min * 20 >= sum / 4);	/* none is starved */
	return (0);
}

CPU_TC(c19_no_spinner_is_starved);
ATF_TC_BODY(c19_no_spinner_is_starved, tc)
{

	GREEN(chk_c19, 0);
}

/* ------------------------------------------------- E2N: nested quotas --- */

/*
 * The effective quota of a limited domain is the minimum over itself and its
 * ancestors (design rev 4, section 000).  A thread draws credit at every
 * limited level of its chain, all or nothing, and parks on the level that
 * refused.  The cases name the level that binds and check its window with
 * held_to(); the others check conservation (what is charged is what ran, at
 * every level), the depth bound, the park and its release, set and clear at
 * either level, a move between levels, fairness among siblings, and the
 * capability bit a consumer needs to tell this kernel from a one-level one.
 */

/*
 * The group that binds is held to its quota over a window: charged at most
 * the quota of each period seen, one period more, and the slack of
 * declared_b() and the overdraw the kernel reports; and it is not starved.
 * Call after probes_stop().
 */
static int
held_to(const struct rdom_state *a, const struct rdom_state *b, uint64_t q,
    uint64_t minper, const char *what)
{
	uint64_t n, usage, bound;

	n = b->cpu_nr_periods - a->cpu_nr_periods;
	usage = b->cpu_usage_ns - a->cpu_usage_ns;
	bound = (n + 1) * q + declared_b(q / (2 * (uint64_t)ncpu)) +
	    b->cpu_overdraw_max_ns;
	note("%s: %ju periods, usage %ju of at most %ju ns (quota %ju)\n",
	    what, (uintmax_t)n, (uintmax_t)usage, (uintmax_t)bound,
	    (uintmax_t)q);
	CK(n >= minper);
	CK(usage <= bound);
	CK(usage >= n * q / 2);
	return (0);
}

static uint64_t
absdiff(uint64_t a, uint64_t b)
{

	return (a > b ? a - b : b - a);
}

/* n1: the child is tighter: its quota binds, the parent is charged the same. */
static int
chk_n1(int unused __unused)
{
	struct rdom_state p0, p1, c0, c1;
	int rfd, p, c;

	rfd = root_fd();
	p = mkdom(rfd, "n1p", NULL);
	c = mkdom(p, "n1c", NULL);
	CK(cpu_set(p, 80 * MS, 100 * MS) == 0);
	CK(cpu_set(c, 20 * MS, 100 * MS) == 0);
	probes_start(ncpu - 2);
	(void)spawn(c, spin_forever, 0);
	(void)spawn(c, spin_forever, 1);
	p0 = st_of(p);
	c0 = st_of(c);
	nsleep_ms(3000);
	p1 = st_of(p);
	c1 = st_of(c);
	probes_stop();
	CK(held_to(&c0, &c1, 20 * MS, 15, "n1 child") == 0);
	/* the parent is charged what the child ran, and parks nobody */
	CK(absdiff(p1.cpu_usage_ns - p0.cpu_usage_ns, c1.cpu_usage_ns -
	    c0.cpu_usage_ns) <= 30 * MS + stall_ns);
	CK(p1.cpu_throttled_ns == p0.cpu_throttled_ns);
	return (0);
}

CPU_TC(n1_child_tighter_than_parent);
ATF_TC_BODY(n1_child_tighter_than_parent, tc)
{

	ANYK(chk_n1);
}

/* n2: the parent is tighter: its quota binds and it, not the child, parks. */
static int
chk_n2(int unused __unused)
{
	struct rdom_state p0, p1, c0, c1;
	int rfd, p, c;

	rfd = root_fd();
	p = mkdom(rfd, "n2p", NULL);
	c = mkdom(p, "n2c", NULL);
	CK(cpu_set(p, 20 * MS, 100 * MS) == 0);
	CK(cpu_set(c, 80 * MS, 100 * MS) == 0);
	probes_start(ncpu - 2);
	(void)spawn(c, spin_forever, 0);
	(void)spawn(c, spin_forever, 1);
	p0 = st_of(p);
	c0 = st_of(c);
	nsleep_ms(3000);
	p1 = st_of(p);
	c1 = st_of(c);
	probes_stop();
	CK(held_to(&p0, &p1, 20 * MS, 15, "n2 parent") == 0);
	/* the child is charged the same and never parks a thread itself */
	CK(absdiff(p1.cpu_usage_ns - p0.cpu_usage_ns, c1.cpu_usage_ns -
	    c0.cpu_usage_ns) <= 30 * MS + stall_ns);
	note("n2: parked ns, parent %ju, child %ju\n",
	    (uintmax_t)(p1.cpu_throttled_ns - p0.cpu_throttled_ns),
	    (uintmax_t)(c1.cpu_throttled_ns - c0.cpu_throttled_ns));
	CK(p1.cpu_throttled_ns > p0.cpu_throttled_ns);
	/*
	 * The child parks nobody but for debt a stopped virtual CPU left in it,
	 * which the parent, with a quota a quarter the size, carries for four
	 * times as many periods.
	 */
	CK((c1.cpu_throttled_ns - c0.cpu_throttled_ns) * 2 <=
	    p1.cpu_throttled_ns - p0.cpu_throttled_ns);
	return (0);
}

CPU_TC(n2_parent_tighter_than_child);
ATF_TC_BODY(n2_parent_tighter_than_child, tc)
{

	ANYK(chk_n2);
}

/*
 * n3: a parent out of budget parks the threads of every child on the parent
 * (not on a child), and the parent's boundary lets them all go.
 */
static int
chk_n3(int unused __unused)
{
	struct rdom_test_cpu tp, t1, t2;
	struct rdom_state s1, s2;
	uint64_t base;
	int rfd, p, c1, c2;

	rfd = root_fd();
	p = mkdom(rfd, "n3p", NULL);
	c1 = mkdom(p, "n3a", NULL);
	c2 = mkdom(p, "n3b", NULL);
	CK(set_uint("debug.rdom.cpu_period_hold", 1) == 0);
	CK(cpu_set(p, 1 * MS, 1000 * MS) == 0);
	CK(cpu_set(c1, 500 * MS, 1000 * MS) == 0);
	CK(cpu_set(c2, 500 * MS, 1000 * MS) == 0);
	CK(tc_op(p, RDOM_TEST_CPU_RESERVE, NULL) == 0);
	base = parks_now();
	(void)spawn_async(c1, spin_forever, 0);
	(void)spawn_async(c2, spin_forever, 1);
	CK(parks_wait(base + 2, PARK_BOUND_MS) == 0);
	nsleep_ms(100);
	CK(tstate(p, &tp) == 0);
	CK(tstate(c1, &t1) == 0);
	CK(tstate(c2, &t2) == 0);
	CK(tp.parked == 2);		/* both wait on the parent's budget */
	CK(t1.parked == 0 && t2.parked == 0);
	/*
	 * Refused at the parent, each thread returned what it drew at its
	 * child:
	 * what the child holds is what was charged to it, no reservation.
	 */
	s1 = st_of(c1);
	s2 = st_of(c2);
	CK(t1.used == s1.cpu_usage_ns);	/* t1.used == */
	CK(t2.used == s2.cpu_usage_ns);
	CK(rollover(p) == 0);		/* the parent's boundary */
	/* both are woken, draw again and park again: two more parks */
	CK(parks_wait(base + 4, PARK_BOUND_MS) == 0);
	return (0);
}

CPU_TC(n3_parent_throttle_parks_every_child);
ATF_TC_BODY(n3_parent_throttle_parks_every_child, tc)
{

	GREEN(chk_n3, 0);
}

/*
 * A refusal at an outer level leaves nothing reserved at the inner one, and
 * what ran is charged once at each level (the rollback of rdc_acquire()).  The
 * parent has a quota of one credit (7 ms is below a tick, so a credit is the
 * whole quota) and the boundary is held; a thread-less draw fills it; the
 * spinner of the child is refused at the parent and parks.  A kernel that
 * kept what it drew at the child would show it in the child's used.  Then the
 * draw is returned, the thread runs on the parent's budget until it parks
 * again, and it is stopped: each level holds exactly what it was charged.
 * The domains are new (or drained): nothing used.
 */
static int
refusal_probe(int p, int c)
{
	struct rdom_state p0, c0, p1, c1;
	struct rdom_test_cpu tp, tc_;
	uint64_t base;
	pid_t pid;

	CK(set_uint("debug.rdom.cpu_period_hold", 1) == 0);
	CK(cpu_set(p, 7 * MS, 1000 * MS) == 0);
	CK(cpu_set(c, 2000 * MS, 1000 * MS) == 0);
	CK(tc_op(p, RDOM_TEST_CPU_RESERVE, NULL) == 0);
	p0 = st_of(p);
	c0 = st_of(c);
	base = parks_now();
	pid = spawn_async(c, spin_forever, 0);
	CK(parks_wait(base + 1, PARK_BOUND_MS) == 0);
	nsleep_ms(100);
	CK(tstate(p, &tp) == 0);
	CK(tstate(c, &tc_) == 0);
	c1 = st_of(c);
	CK(tp.parked == 1);
	CK(tc_.parked == 0);
	/* the refused thread holds nothing at the child */
	/* tc_.used == */
	CK(tc_.used == c1.cpu_usage_ns - c0.cpu_usage_ns);
	CK(tc_op(p, RDOM_TEST_CPU_RETURN, NULL) == 0);
	CK(tstate(p, &tp) == 0);
	/*
	 * Back in budget it runs and parks again; debt a stopped virtual CPU
	 * left in the parent keeps it parked, which is right, and then there
	 * is nothing to wait for.
	 */
	if (tp.used < tp.quota)
		CK(parks_wait(base + 2, PARK_BOUND_MS) == 0);
	CK(kill(pid, SIGSTOP) == 0);
	CK(wait_stopped(pid) == 0);
	nsleep_ms(100);
	p1 = st_of(p);
	c1 = st_of(c);
	CK(tstate(p, &tp) == 0);
	CK(tstate(c, &tc_) == 0);
	CK(tc_.used == c1.cpu_usage_ns - c0.cpu_usage_ns);
	CK(tp.used == p1.cpu_usage_ns - p0.cpu_usage_ns);
	CK(c1.cpu_usage_ns - c0.cpu_usage_ns == p1.cpu_usage_ns -
	    p0.cpu_usage_ns);
	return (0);
}

/* Rollovers until nothing is used: debt a case left is repaid. */
static int
drain_debt(int d)
{
	struct rdom_test_cpu t;
	int j;

	for (j = 0; j < 4096; j++) {
		if (rollover(d) != 0 || tstate(d, &t) != 0)
			return (-1);
		if (t.used == 0)
			return (0);
	}
	return (-1);
}

static int
chk_n3b(int unused __unused)
{
	int rfd, p, c;

	rfd = root_fd();
	p = mkdom(rfd, "n3bp", NULL);
	c = mkdom(p, "n3bc", NULL);
	return (refusal_probe(p, c));
}

CPU_TC(n3b_refusal_leaves_nothing_at_the_inner_level);
ATF_TC_BODY(n3b_refusal_leaves_nothing_at_the_inner_level, tc)
{

	GREEN(chk_n3b, 0);
}

CPU_TC(r3b_refused_draw_keeps_the_inner_levels);
ATF_TC_BODY(r3b_refused_draw_keeps_the_inner_levels, tc)
{

	red_case(RDOM_CMUT_NO_ROLLBACK, chk_n3b, 0, "tc_.used ==");
}

/* n4: set and clear at either level while the threads run. */
static int
chk_n4(int unused __unused)
{
	struct rdom_state pa[5], pb[5], ca[5], cb[5];
	int rfd, p, c, i;

	rfd = root_fd();
	p = mkdom(rfd, "n4p", NULL);
	c = mkdom(p, "n4c", NULL);
	CK(cpu_set(p, 30 * MS, 100 * MS) == 0);
	CK(cpu_set(c, 60 * MS, 100 * MS) == 0);
	probes_start(ncpu - 2);
	(void)spawn(c, spin_forever, 0);
	(void)spawn(c, spin_forever, 1);
	for (i = 0; i < 5; i++) {
		switch (i) {
		case 1:
			CK(cpu_set(p, UNLIM, 0) == 0);	/* the child binds */
			break;
		case 2:
			CK(cpu_set(p, 30 * MS, 100 * MS) == 0);	/* the parent */
			break;
		case 3:
			CK(cpu_set(c, UNLIM, 0) == 0);	/* the parent still */
			break;
		case 4:
			CK(cpu_set(c, 10 * MS, 100 * MS) == 0);	/* the child */
			break;
		}
		nsleep_ms(300);
		pa[i] = st_of(p);
		ca[i] = st_of(c);
		nsleep_ms(1300);
		pb[i] = st_of(p);
		cb[i] = st_of(c);
		note("n4 phase %d: parent usage %ju throttled %ju ns, "
		    "child usage %ju throttled %ju ns\n", i,
		    (uintmax_t)(pb[i].cpu_usage_ns - pa[i].cpu_usage_ns),
		    (uintmax_t)(pb[i].cpu_throttled_ns -
		    pa[i].cpu_throttled_ns),
		    (uintmax_t)(cb[i].cpu_usage_ns - ca[i].cpu_usage_ns),
		    (uintmax_t)(cb[i].cpu_throttled_ns -
		    ca[i].cpu_throttled_ns));
	}
	probes_stop();
	CK(held_to(&pa[0], &pb[0], 30 * MS, 8, "n4 both set, parent binds") ==
	    0);
	CK(held_to(&ca[1], &cb[1], 60 * MS, 8,
	    "n4 parent cleared, child binds") == 0);
	/* the cleared parent meters nothing any more */
	CK(pb[1].cpu_usage_ns - pa[1].cpu_usage_ns <= 50 * MS);
	CK(held_to(&pa[2], &pb[2], 30 * MS, 8, "n4 parent set again") == 0);
	CK(held_to(&pa[3], &pb[3], 30 * MS, 8,
	    "n4 child cleared, parent binds") == 0);
	CK(cb[3].cpu_usage_ns - ca[3].cpu_usage_ns <= 50 * MS);
	CK(held_to(&ca[4], &cb[4], 10 * MS, 8, "n4 child set tighter") == 0);
	return (0);
}

CPU_TC(n4_set_and_clear_at_either_level);
ATF_TC_BODY(n4_set_and_clear_at_either_level, tc)
{

	ANYK(chk_n4);
}

/*
 * n5: a process moves between levels.  It starts in the parent (quota two
 * CPUs, never binding), joins the tighter child (deeper: allowed, and the
 * child's quota binds from then on); joining the parent again is a no-op and
 * an unrelated domain is refused.
 */
static int mv_c, mv_u, mv_p;

static void
mover(int idx)
{

	while (shm[idx + 1] == 0)
		shm[idx]++;
	shm[idx + 2] = rjoin(mv_c) == 0 ? 1 : 100 + errno;
	shm[idx + 3] = rjoin(mv_u) == 0 ? 1 : 100 + errno;
	shm[idx + 4] = rjoin(mv_p) == 0 ? 1 : 100 + errno;
	spin_forever(idx);
}

static int
chk_n5(int unused __unused)
{
	struct rdom_state sp, sc, c0, c1;
	int rfd, p, c, u, i;

	rfd = root_fd();
	p = mkdom(rfd, "n5p", NULL);
	c = mkdom(p, "n5c", NULL);
	u = mkdom(rfd, "n5u", NULL);
	CK(cpu_set(p, 200 * MS, 100 * MS) == 0);
	CK(cpu_set(c, 20 * MS, 100 * MS) == 0);
	mv_c = c;
	mv_u = u;
	mv_p = p;
	for (i = 20; i < 25; i++)
		shm[i] = 0;
	probes_start(ncpu - 1);
	(void)spawn(p, mover, 20);
	nsleep_ms(500);
	sp = st_of(p);
	sc = st_of(c);
	CK(sp.cpu_usage_ns > 100 * MS);		/* charged to the parent */
	CK(sc.cpu_usage_ns == 0);
	shm[21] = 1;
	for (i = 0; i < 2000 && shm[24] == 0; i++)
		nsleep_ms(10);
	CK(shm[22] == 1);			/* deeper */
	CK(shm[23] == 100 + EPERM);		/* sideways */
	CK(shm[24] == 1);			/* outwards: nothing to do */
	CK(st_of(c).members == 1);
	nsleep_ms(300);
	c0 = st_of(c);
	nsleep_ms(1800);
	c1 = st_of(c);
	probes_stop();
	CK(held_to(&c0, &c1, 20 * MS, 12, "n5 after the move") == 0);
	return (0);
}

CPU_TC(n5_move_between_levels);
ATF_TC_BODY(n5_move_between_levels, tc)
{

	ANYK(chk_n5);
}

/*
 * n6: accounting through a chain of three.  A stopped thread has returned
 * every credit: at each level what is used is what was charged, and the
 * levels were charged the same run.
 */
static int
chk_n6a(int unused __unused)
{
	struct rdom_state sp, sc, sg;
	struct rdom_test_cpu tp, tc_, tg;
	int rfd, p, c, g;
	pid_t pid;

	rfd = root_fd();
	p = mkdom(rfd, "n6p", NULL);
	c = mkdom(p, "n6c", NULL);
	g = mkdom(c, "n6g", NULL);
	CK(cpu_set(p, 800 * MS, 1000 * MS) == 0);
	CK(cpu_set(c, 800 * MS, 1000 * MS) == 0);
	CK(cpu_set(g, 800 * MS, 1000 * MS) == 0);
	pid = spawn(g, spin_forever, 0);
	nsleep_ms(60);
	CK(kill(pid, SIGSTOP) == 0);
	CK(wait_stopped(pid) == 0);
	/* its last switch out charges after the parent sees it */
	nsleep_ms(100);
	sp = st_of(p);
	sc = st_of(c);
	sg = st_of(g);
	CK(tstate(p, &tp) == 0);
	CK(tstate(c, &tc_) == 0);
	CK(tstate(g, &tg) == 0);
	CK(sg.cpu_usage_ns > 10 * MS);
	CK(tg.used == sg.cpu_usage_ns);		/* credit conservation, inner */
	CK(tc_.used == sc.cpu_usage_ns);	/* middle */
	CK(tp.used == sp.cpu_usage_ns);		/* outer */
	CK(sp.cpu_usage_ns == sc.cpu_usage_ns);	/* one run, charged once each */
	CK(sc.cpu_usage_ns == sg.cpu_usage_ns);
	return (0);
}

CPU_TC(n6_conservation_through_three_levels);
ATF_TC_BODY(n6_conservation_through_three_levels, tc)
{

	GREEN(chk_n6a, 0);
}

/* A pinned thread under two quotas that never throttle: charged as it ran. */
static int
chk_n6b(int unused __unused)
{
	struct timespec t0, t1;
	struct rdom_state sp, sc;
	uint64_t wall, rus;
	int rfd, p, c;
	pid_t pid;

	rfd = root_fd();
	p = mkdom(rfd, "n6bp", NULL);
	c = mkdom(p, "n6bc", NULL);
	CK(cpu_set(p, RDOM_CPU_QUOTA_MAX, 1000 * MS) == 0);
	CK(cpu_set(c, RDOM_CPU_QUOTA_MAX, 1000 * MS) == 0);
	pid = spawn(c, pinned_spin, 0);
	clock_gettime(CLOCK_MONOTONIC, &t0);
	nsleep_ms(1500);
	CK(kill(pid, SIGSTOP) == 0);
	CK(wait_stopped(pid) == 0);
	clock_gettime(CLOCK_MONOTONIC, &t1);
	wall = (uint64_t)(t1.tv_sec - t0.tv_sec) * 1000000000ULL +
	    (uint64_t)(t1.tv_nsec - t0.tv_nsec);
	/* its last switch out charges after the parent sees it */
	nsleep_ms(100);
	sp = st_of(p);
	sc = st_of(c);
	reap_all(&rus);		/* what the kernel says the thread ran */
	note("n6b: ran %ju ns by the clock, rusage %ju, charged parent %ju "
	    "child %ju\n", (uintmax_t)wall, (uintmax_t)rus,
	    (uintmax_t)sp.cpu_usage_ns, (uintmax_t)sc.cpu_usage_ns);
	/* charged_c <= */
	CK(sc.cpu_usage_ns <= wall + wall / 20 + 50 * MS);
	/* charged_p <= */
	CK(sp.cpu_usage_ns <= wall + wall / 20 + 50 * MS);
	/*
	 * Against the thread's own run time, not the wall clock (the thread may
	 * have waited for its CPU).  rusage is kept in ticks of a rate the
	 * guest estimates, so the bound is a ratio that a kernel charging half
	 * of what ran does not meet.
	 */
	CK(sc.cpu_usage_ns * 10 >= rus * 6);	/* charged_rus */
	CK(sp.cpu_usage_ns == sc.cpu_usage_ns);
	return (0);
}

CPU_TC(n6b_charged_the_time_run_at_every_level);
ATF_TC_BODY(n6b_charged_the_time_run_at_every_level, tc)
{

	ANYK(chk_n6b);
}

CPU_TC(r6c_half_charge_nested);
ATF_TC_BODY(r6c_half_charge_nested, tc)
{

	red_case(RDOM_CMUT_HALF_CHARGE, chk_n6b, 0, "rus * 6");
}

CPU_TC(r6b_double_charge_nested);
ATF_TC_BODY(r6b_double_charge_nested, tc)
{

	red_case(RDOM_CMUT_DOUBLE_CHARGE, chk_n6b, 0,
	    "sc.cpu_usage_ns <= wall");
}

/*
 * n7: siblings under one parent that binds.  The parent allows one CPU, two
 * children each allow one CPU, two spinners in each: no child and no thread
 * is starved (the kernel promises no equal shares: whoever draws first wins a
 * period; this finds a sibling that never runs).
 */
static int
chk_n7(int unused __unused)
{
	struct rdom_state p0, p1, a0, a1, b0, b1;
	uint64_t c[4], sum, min, ua, ub;
	int rfd, p, a, b, i;

	rfd = root_fd();
	p = mkdom(rfd, "n7p", NULL);
	a = mkdom(p, "n7a", NULL);
	b = mkdom(p, "n7b", NULL);
	CK(cpu_set(p, 100 * MS, 100 * MS) == 0);
	CK(cpu_set(a, 100 * MS, 100 * MS) == 0);
	CK(cpu_set(b, 100 * MS, 100 * MS) == 0);
	for (i = 0; i < 4; i++)
		shm[i] = 0;
	probes_start(ncpu - 4);
	(void)spawn(a, spin_forever, 0);
	(void)spawn(a, spin_forever, 1);
	(void)spawn(b, spin_forever, 2);
	(void)spawn(b, spin_forever, 3);
	p0 = st_of(p);
	a0 = st_of(a);
	b0 = st_of(b);
	nsleep_ms(5000);
	p1 = st_of(p);
	a1 = st_of(a);
	b1 = st_of(b);
	probes_stop();
	sum = 0;
	min = UINT64_MAX;
	for (i = 0; i < 4; i++) {
		c[i] = shm[i];
		sum += c[i];
		if (c[i] < min)
			min = c[i];
	}
	ua = a1.cpu_usage_ns - a0.cpu_usage_ns;
	ub = b1.cpu_usage_ns - b0.cpu_usage_ns;
	note("n7: loops %ju %ju %ju %ju; usage a %ju b %ju\n", (uintmax_t)c[0],
	    (uintmax_t)c[1], (uintmax_t)c[2], (uintmax_t)c[3], (uintmax_t)ua,
	    (uintmax_t)ub);
	CK(held_to(&p0, &p1, 100 * MS, 30, "n7 parent") == 0);
	CK(sum > 0);
	/*
	 * The kernel promises no equal shares; on the guests the slowest thread
	 * made 0.75 to 0.9 of the mean and a child 0.45 of the whole.  A leak
	 * of
	 * credit at every refusal would cost more than the margins here.
	 */
	CK(min * 2 >= sum / 4);		/* no thread under half the mean */
	CK(ua * 10 >= 3 * (ua + ub) && ub * 10 >= 3 * (ua + ub));
	CK((p1.cpu_usage_ns - p0.cpu_usage_ns) * 10 >=
	    (p1.cpu_nr_periods - p0.cpu_nr_periods) * 100 * MS * 8);
	return (0);
}

CPU_TC(n7_siblings_under_a_shared_parent);
ATF_TC_BODY(n7_siblings_under_a_shared_parent, tc)
{

	ANYK(chk_n7);
}

/* n8: the depth bound, from either end. */
/*
 * The bound is the longest run of limited domains below a domain, not their
 * number: r has x -> x1 -> x2 and y below it, all limited (three in a run,
 * four in all), and r may still be limited; a fourth in a run is refused.
 */
static int
chk_n8_branching(void)
{
	int rfd, r, x, x1, x2, x3, y, y1;

	rfd = root_fd();
	r = mkdom(rfd, "n8r", NULL);
	x = mkdom(r, "n8x", NULL);
	x1 = mkdom(x, "n8x1", NULL);
	x2 = mkdom(x1, "n8x2", NULL);
	x3 = mkdom(x2, "n8x3", NULL);
	y = mkdom(r, "n8y", NULL);
	y1 = mkdom(y, "n8y1", NULL);
	CK(cpu_set(x, 50 * MS, 100 * MS) == 0);
	CK(cpu_set(x1, 50 * MS, 100 * MS) == 0);
	CK(cpu_set(x2, 50 * MS, 100 * MS) == 0);
	CK(cpu_set(y, 50 * MS, 100 * MS) == 0);
	/* a run of 4, 5 in all */
	CK(cpu_set(r, 50 * MS, 100 * MS) == 0);
	CK(cpu_set(y1, 50 * MS, 100 * MS) == 0);	/* r, y, y1 */
	CK(cpu_set(x3, 50 * MS, 100 * MS) == EBUSY);	/* r, x, x1, x2, x3 */
	return (0);
}

static int
chk_n8(int unused __unused)
{
	int rfd, d[6], e[6], i;
	char key[8];

	rfd = root_fd();
	/* quotas set outermost first: the fifth limited level is refused */
	d[0] = mkdom(rfd, "n8d0", NULL);
	for (i = 1; i < 6; i++) {
		snprintf(key, sizeof(key), "n8d%d", i);
		d[i] = mkdom(d[i - 1], key, NULL);
	}
	for (i = 0; i < RDOM_CPU_NEST_MAX; i++)
		CK(cpu_set(d[i], 50 * MS, 100 * MS) == 0);
	CK(cpu_set(d[4], 50 * MS, 100 * MS) == EBUSY);
	/* an unlimited level between does not count against the bound */
	CK(cpu_set(d[1], UNLIM, 0) == 0);
	CK(cpu_set(d[4], 50 * MS, 100 * MS) == 0);
	CK(cpu_set(d[5], 50 * MS, 100 * MS) == EBUSY);
	/* quotas set innermost first: the outermost is refused */
	e[0] = mkdom(rfd, "n8e0", NULL);
	for (i = 1; i < 6; i++) {
		snprintf(key, sizeof(key), "n8e%d", i);
		e[i] = mkdom(e[i - 1], key, NULL);
	}
	for (i = RDOM_CPU_NEST_MAX; i > 0; i--)
		CK(cpu_set(e[i], 50 * MS, 100 * MS) == 0);
	CK(cpu_set(e[0], 50 * MS, 100 * MS) == EBUSY);
	CK(cpu_set(e[5], 50 * MS, 100 * MS) == EBUSY);
	CK(cpu_set(e[RDOM_CPU_NEST_MAX], UNLIM, 0) == 0);
	CK(cpu_set(e[0], 50 * MS, 100 * MS) == 0);
	/* a change of a quota in force is not a new level */
	CK(cpu_set(e[0], 60 * MS, 100 * MS) == 0);
	CK(cpu_set(e[1], 60 * MS, 100 * MS) == 0);
	return (chk_n8_branching());
}

CPU_TC(n8_depth_bound);
ATF_TC_BODY(n8_depth_bound, tc)
{

	int r;

	ctl_open();
	r = chk_n8(0);
	ATF_REQUIRE_MSG(r == 0, "chk_n8 failed at line %d", r);
}

/* n9: the capability bit and the nesting that goes with it. */
static int
chk_n9(int unused __unused)
{
	struct rdom_state s;
	uint64_t feat;
	size_t len = sizeof(feat);
	int rfd, d;

	rfd = root_fd();
	d = mkdom(rfd, "n9", NULL);
	CK(sysctlbyname("kern.rdom.features", &feat, &len, NULL, 0) == 0);
	CK((feat & RDOM_CAP_CPU_BANDWIDTH) != 0);
	CK((feat & RDOM_CAP_CPU_NESTED) != 0);
	CK(info(d, &s) == 0);
	CK((s.capabilities & RDOM_CAP_CPU_NESTED) != 0);
	return (0);
}

CPU_TC(n9_nested_capability_bit);
ATF_TC_BODY(n9_nested_capability_bit, tc)
{

	int r;

	ctl_open();
	r = chk_n9(0);
	ATF_REQUIRE_MSG(r == 0, "chk_n9 failed at line %d", r);
}

/*
 * c20: a cleared quota is let go of (review 2, M3).  The threads of a domain
 * whose quota is cleared drop the group at their next return to user mode, so
 * with another quota still in force nothing charges them any more.  A yielder
 * switches out all the time: while the quota is there every switch charges.
 */
static void
yield_forever(int idx)
{

	for (;;) {
		shm[idx]++;
		sched_yield();
	}
}

static int
chk_c20(int unused __unused)
{
	struct rdom_test_cpu t0, t1, t2, t3;
	struct rdom_state s0, s1;
	int rfd, x, y;

	rfd = root_fd();
	x = mkdom(rfd, "c20x", NULL);
	y = mkdom(rfd, "c20y", NULL);
	CK(cpu_set(y, 100 * MS, 100 * MS) == 0);	/* keeps the hooks on */
	CK(cpu_set(x, 2000 * MS, 1000 * MS) == 0);
	(void)spawn(x, yield_forever, 0);
	nsleep_ms(200);
	CK(tstate(rfd, &t0) == 0);
	nsleep_ms(100);
	CK(tstate(rfd, &t1) == 0);
	/* metered while limited */
	CK(t1.hook_charges > t0.hook_charges);
	CK(cpu_set(x, UNLIM, 0) == 0);
	/* its next return to user */
	nsleep_ms(100);
	CK(tstate(rfd, &t2) == 0);
	s0 = st_of(x);
	nsleep_ms(300);
	CK(tstate(rfd, &t3) == 0);
	s1 = st_of(x);
	CK(t3.hook_charges == t2.hook_charges);		/* nothing charges it */
	CK(s1.cpu_usage_ns == s0.cpu_usage_ns);
	return (0);
}

CPU_TC(c20_cleared_group_is_let_go);
ATF_TC_BODY(c20_cleared_group_is_let_go, tc)
{

	GREEN(chk_c20, 0);
}

/*
 * c20n: the quota cleared is the outer one of a chain of two.  The thread
 * keeps the inner group, so it is still charged, and the cleared group is
 * charged nothing more.
 */
static int
chk_c20n(int unused __unused)
{
	struct rdom_state x0, x1, cx0, cx1;
	int rfd, x, cx, y;

	rfd = root_fd();
	x = mkdom(rfd, "c20nx", NULL);
	cx = mkdom(x, "c20nc", NULL);
	y = mkdom(rfd, "c20ny", NULL);
	CK(cpu_set(y, 100 * MS, 100 * MS) == 0);
	CK(cpu_set(x, 2000 * MS, 1000 * MS) == 0);
	CK(cpu_set(cx, 2000 * MS, 1000 * MS) == 0);
	(void)spawn(cx, yield_forever, 0);
	nsleep_ms(300);
	CK(cpu_set(x, UNLIM, 0) == 0);
	nsleep_ms(200);				/* its next return to user */
	x0 = st_of(x);
	cx0 = st_of(cx);
	nsleep_ms(500);
	x1 = st_of(x);
	cx1 = st_of(cx);
	/* the cleared: nothing */
	CK(x1.cpu_usage_ns == x0.cpu_usage_ns);
	/* the inner: yes */
	CK(cx1.cpu_usage_ns > cx0.cpu_usage_ns + 50 * MS);
	return (0);
}

CPU_TC(c20n_outer_cleared_inner_kept);
ATF_TC_BODY(c20n_outer_cleared_inner_kept, tc)
{

	ANYK(chk_c20n);
}

/*
 * c17g: the order of the park (review 2, M1).  A returner publishes the budget
 * and then looks at the park; the parker publishes the park and then looks at
 * the budget.  The mutation restores the order before M2 (look, then publish)
 * and the gate holds the parker between the two steps until the credit has
 * been returned: the old order loses the wake, the shipped order cannot.
 */
static uint64_t
u64_sysctl(const char *name)
{
	uint64_t v;
	size_t len = sizeof(v);

	if (sysctlbyname(name, &v, &len, NULL, 0) != 0)
		return (0);
	return (v);
}

static int
chk_c17g(int unused __unused)
{
	uint64_t base, seen0;
	int rfd, d, i;

	rfd = root_fd();
	d = mkdom(rfd, "c17g", NULL);
	CK(set_uint("debug.rdom.cpu_period_hold", 1) == 0);
	CK(set_uint("debug.rdom.cpu_park_gate", 1) == 0);
	CK(cpu_set(d, 1 * MS, 1000 * MS) == 0);
	CK(tc_op(d, RDOM_TEST_CPU_RESERVE, NULL) == 0);
	base = parks_now();
	seen0 = u64_sysctl("debug.rdom.cpu_park_seen");
	(void)spawn_async(d, spin_forever, 0);
	/* the parker has seen the budget exhausted (no event to wait on) */
	for (i = 0; u64_sysctl("debug.rdom.cpu_park_seen") < seen0 + 1; i++) {
		CK(i < 6000);
		nsleep_ms(10);
	}
	CK(tc_op(d, RDOM_TEST_CPU_RETURN, NULL) == 0);
	CK(set_uint("debug.rdom.cpu_park_gate", 0) == 0);
	/*
	 * It runs on the returned credit and parks again, no boundary came.
	 * (The state a lost wake leaves, a thread parked with budget back,
	 * cannot be read here: the time it spent at the gate is debt that
	 * fills the budget.)
	 */
	CK(parks_wait(base + 2, 10000) == 0);	/* base + 2, the second park */
	return (0);
}

CPU_TC(c17g_park_publishes_before_it_looks);
ATF_TC_BODY(c17g_park_publishes_before_it_looks, tc)
{

	GREEN(chk_c17g, 0);
}

CPU_TC(r17g_park_looks_before_it_publishes);
ATF_TC_BODY(r17g_park_looks_before_it_publishes, tc)
{

	red_case(RDOM_CMUT_PARK_CHECK_FIRST, chk_c17g, 0, "base + 2");
}

/*
 * c17t: the early wake through a real switch-out.  Two processes of one group
 * whose quota is a single credit.  A, told to go, draws it, spins until B has
 * parked and then blocks: the credit it did not use is returned at its
 * switch-out and the next switch in on that CPU must wake B, long before the
 * boundary (held).  An attempt in which A overran its credit (a stopped
 * virtual CPU) leaves no budget and proves nothing: it is repeated; an
 * attempt that ends with budget back and B still parked is the lost wake.
 */
static int c17t_pa[2], c17t_pb[2];

static void
c17t_holder(int idx)
{
	struct timespec a, b;
	uint64_t v;
	size_t len;
	char c;

	for (;;) {
		if (read(c17t_pa[0], &c, 1) != 1)
			_exit(0);
		clock_gettime(CLOCK_MONOTONIC, &a);
		do {
			len = sizeof(v);
			(void)sysctlbyname("debug.rdom.cpu_parks", &v, &len,
			    NULL, 0);
			clock_gettime(CLOCK_MONOTONIC, &b);
		} while (v < shm[idx] && b.tv_sec - a.tv_sec < 2);
		/* blocking in the next read returns the rest of the credit */
	}
}

static void
c17t_waiter(int idx)
{
	char c;

	(void)idx;
	if (read(c17t_pb[0], &c, 1) != 1)
		_exit(0);
	spin_forever(idx);
}

static int
chk_c17t(int lenient)
{
	struct rdom_test_cpu t;
	uint64_t base;
	int rfd, d, i, j, k, proved;
	pid_t a, b;
	char c = 1;

	rfd = root_fd();
	d = mkdom(rfd, "c17t", NULL);
	CK(set_uint("debug.rdom.cpu_period_hold", 1) == 0);
	CK(cpu_set(d, 5 * MS, 1000 * MS) == 0);
	CK(pipe(c17t_pa) == 0);
	/*
	 * Not spawn(): a child that joins a group out of budget parks before
	 * it can say it is in, with the boundary held.  Ask for it to be
	 * blocked in read(), and repay the debt that keeps it out if it is not.
	 */
	a = spawn_async(d, c17t_holder, 30);
	for (k = 0; k < 50 && wait_in_read(a, 200) != 0; k++)
		CK(drain_debt(d) == 0);
	CK(k < 50);
	proved = 0;
	for (i = 0; i < 30 && !proved; i++) {
		CK(pipe(c17t_pb) == 0);
		b = spawn_async(d, c17t_waiter, 31);
		for (k = 0; k < 50 && wait_in_read(b, 200) != 0; k++)
			CK(drain_debt(d) == 0);
		CK(k < 50);
		/* a fresh epoch, nothing used */
		CK(drain_debt(d) == 0);
		base = parks_now();
		shm[30] = base + 1;
		shm[31] = 0;
		CK(write(c17t_pa[1], &c, 1) == 1);	/* A draws the credit */
		CK(write(c17t_pb[1], &c, 1) == 1);	/* B cannot */
		/* B runs (it counts in shm[31]) only if it was woken early */
		for (j = 0; j < 300 && shm[31] == 0; j++)
			nsleep_ms(10);
		if (shm[31] != 0) {
			proved = 1;
		} else {
			CK(tstate(d, &t) == 0);
			/* budget back and B still parked: the wake was lost */
			CK(!(t.used < t.quota && t.parked >= 1));
		}
		kill(b, SIGKILL);
		(void)waitpid(b, NULL, 0);
		nkids--;
		close(c17t_pb[0]);
		close(c17t_pb[1]);
		/* A is back in read(), or its credit ran out: say it is */
		for (k = 0; k < 50 && wait_in_read(a, 200) != 0; k++)
			CK(drain_debt(d) == 0);
		CK(k < 50);
	}
	/*
	 * No attempt was clean: the host stopped the guest.  Under the hogs
	 * of h1 (lenient) that is not a failure: h1 looks for a hang, and the
	 * early wake is proved by the case alone.
	 */
	if (proved)
		c17t_proofs++;
	if (!proved && lenient)
		note("c17t: no clean attempt under load\n");
	else
		CK(proved);
	return (0);
}

CPU_TC(c17t_early_wake_from_a_real_switch_out);
ATF_TC_BODY(c17t_early_wake_from_a_real_switch_out, tc)
{

	GREEN(chk_c17t, 0);
}

CPU_TC(r17t_switch_out_wakes_nobody);
ATF_TC_BODY(r17t_switch_out_wakes_nobody, tc)
{

	red_case(RDOM_CMUT_NO_RETURN_WAKE, chk_c17t, 0, "t.parked >= 1");
}

/* ----------------------------------------------------------------- C14 --- */

/* A kernel without the test option has none of the test hooks. */
CPU_TC(c14_production_kernel);
ATF_TC_BODY(c14_production_kernel, tc)
{
	struct rdom_test_cpu r;
	size_t len;
	u_int v;

	ctl_open();
	len = sizeof(v);
	if (sysctlbyname("debug.rdom.cpu_mutate", &v, &len, NULL, 0) == 0)
		atf_tc_skip("DEFERRED_PRODUCTION_KERNEL_TIER: a test kernel; "
		    "the case for a kernel without RDOM_FAULT_INJECTION runs "
		    "on GENERIC");
	memset(&r, 0, sizeof(r));
	r.op = RDOM_TEST_CPU_STATE;
	r.fd = -1;
	ATF_CHECK_EQ(-1, ioctl(ctl, RDOM_TEST_CPU, &r));
	ATF_CHECK_EQ(ENOTTY, errno);
	ATF_CHECK_EQ(-1, sysctlbyname("debug.rdom.cpu_expiry_hold", &v, &len,
	    NULL, 0));
	ATF_CHECK_EQ(-1, sysctlbyname("debug.rdom.cpu_parks", &v, &len, NULL,
	    0));
}

/*
 * h1: the two cases that once deadlocked in their own start-up (a child
 * parked before it could say it was in, review of E2N, H1), repeated under
 * a CPU hog twice the number of CPUs, each pass from a clean root.
 */
static int
chk_h1(int blind)
{
	int i, r;

	/*
	 * blind: the red check of the proof below, one pass that does not run
	 * c17t, as if no attempt of it had been clean.
	 */
	c17t_proofs = 0;
	nhogs = 0;
	for (i = 0; i < 2 * ncpu && i < 16; i++) {
		hogs[nhogs] = fork();
		CK(hogs[nhogs] >= 0);
		if (hogs[nhogs] == 0)
			for (;;)
				;
		nhogs++;
	}
	r = 0;
	for (i = 0; i < (blind ? 1 : 20) && r == 0; i++) {
		r = chk_c5_stop_cont(0);
		repair_all();
		scrub_root();
		if (r == 0 && !blind) {
			r = chk_c17t(1);
			repair_all();
			scrub_root();
		}
		note("h1: pass %d, result %d\n", i, r);
	}
	reap_hogs();
	if (r != 0)
		return (r);
	/*
	 * c17t is lenient under the hogs (a stopped guest has no clean
	 * attempt), but a run in which none of the 20 proved the early wake
	 * has not looked at the case it is for.
	 */
	note("h1: %d of 20 passes proved the early wake\n", c17t_proofs);
	CK(c17t_proofs > 0);
	return (0);
}

ATF_TC_WITH_CLEANUP(h1_start_up_handshakes_under_load);
ATF_TC_HEAD(h1_start_up_handshakes_under_load, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "3600");
}
ATF_TC_CLEANUP(h1_start_up_handshakes_under_load, tc)
{
	cleanup_common();
}
ATF_TC_BODY(h1_start_up_handshakes_under_load, tc)
{

	GREEN(chk_h1, 0);
}

/* h1 fails when no pass proved the early wake (it can be red). */
ATF_TC_WITH_CLEANUP(r_h1_no_proof_fails);
ATF_TC_HEAD(r_h1_no_proof_fails, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_CLEANUP(r_h1_no_proof_fails, tc)
{
	cleanup_common();
}
ATF_TC_BODY(r_h1_no_proof_fails, tc)
{
	int r;

	need_driver();
	ck_failed = "";
	r = chk_h1(1);
	ATF_REQUIRE_MSG(r != 0, "h1 passed with no proof");
	ATF_REQUIRE_MSG(strstr(ck_failed, "c17t_proofs > 0") != NULL,
	    "h1 failed at '%s'", ck_failed);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, c0_enforced_on_any_kernel);
	ATF_TP_ADD_TC(tp, c1_two_cpu_conservation);
	ATF_TP_ADD_TC(tp, c1w_charge_is_the_time_run);
	ATF_TP_ADD_TC(tp, r1_double_charge);
	ATF_TP_ADD_TC(tp, c1b_credit_returned_at_switch_out);
	ATF_TP_ADD_TC(tp, c2_period_boundaries);
	ATF_TP_ADD_TC(tp, r2_no_wake_at_rollover);
	ATF_TP_ADD_TC(tp, c3_stale_credit);
	ATF_TP_ADD_TC(tp, r3_honor_stale_credit);
	ATF_TP_ADD_TC(tp, c4_debt_carry);
	ATF_TP_ADD_TC(tp, r4_forgive_debt);
	ATF_TP_ADD_TC(tp, c5_kill_of_parked);
	ATF_TP_ADD_TC(tp, r5_deaf_park);
	ATF_TP_ADD_TC(tp, c5_stop_and_continue_of_parked);
	ATF_TP_ADD_TC(tp, c5_ptrace_attach_of_parked);
	ATF_TP_ADD_TC(tp, c5_kill_of_two_thread_parked_process);
	ATF_TP_ADD_TC(tp, c6_clear_wakes_parked);
	ATF_TP_ADD_TC(tp, r6_clear_wakes_nobody);
	ATF_TP_ADD_TC(tp, c6_retire_and_reap_with_parked_member);
	ATF_TP_ADD_TC(tp, c7_unconstrained_neighbour);
	ATF_TP_ADD_TC(tp, c8_no_policy_pin);
	ATF_TP_ADD_TC(tp, c9_mid_period_update);
	ATF_TP_ADD_TC(tp, c10_class_gate);
	ATF_TP_ADD_TC(tp, r10_no_class_gate);
	ATF_TP_ADD_TC(tp, c10_policy_errors);
	ATF_TP_ADD_TC(tp, c10_realtime_process_does_not_join);
	ATF_TP_ADD_TC(tp, c10_not_ule);
	ATF_TP_ADD_TC(tp, c11_stress);
	ATF_TP_ADD_TC(tp, n11_nested_stress);
	ATF_TP_ADD_TC(tp, c12_measured_overshoot);
	ATF_TP_ADD_TC(tp, c13_migration);
	ATF_TP_ADD_TC(tp, r13_migration_double_charge);
	ATF_TP_ADD_TC(tp, c15_switch_cost);
	ATF_TP_ADD_TC(tp, c16_metered_through_policy_churn);
	ATF_TP_ADD_TC(tp, c1c_credit_returned_across_policy_events);
	ATF_TP_ADD_TC(tp, c17_early_wake_on_credit_return);
	ATF_TP_ADD_TC(tp, r17_returned_credit_wakes_nobody);
	ATF_TP_ADD_TC(tp, c18_jail_removal_with_a_parked_member);
	ATF_TP_ADD_TC(tp, c19_no_spinner_is_starved);
	ATF_TP_ADD_TC(tp, n1_child_tighter_than_parent);
	ATF_TP_ADD_TC(tp, n2_parent_tighter_than_child);
	ATF_TP_ADD_TC(tp, n3_parent_throttle_parks_every_child);
	ATF_TP_ADD_TC(tp, n4_set_and_clear_at_either_level);
	ATF_TP_ADD_TC(tp, n5_move_between_levels);
	ATF_TP_ADD_TC(tp, n6_conservation_through_three_levels);
	ATF_TP_ADD_TC(tp, n6b_charged_the_time_run_at_every_level);
	ATF_TP_ADD_TC(tp, r6b_double_charge_nested);
	ATF_TP_ADD_TC(tp, n7_siblings_under_a_shared_parent);
	ATF_TP_ADD_TC(tp, n8_depth_bound);
	ATF_TP_ADD_TC(tp, n9_nested_capability_bit);
	ATF_TP_ADD_TC(tp, c20_cleared_group_is_let_go);
	ATF_TP_ADD_TC(tp, c17g_park_publishes_before_it_looks);
	ATF_TP_ADD_TC(tp, r17g_park_looks_before_it_publishes);
	ATF_TP_ADD_TC(tp, c17t_early_wake_from_a_real_switch_out);
	ATF_TP_ADD_TC(tp, h1_start_up_handshakes_under_load);
	ATF_TP_ADD_TC(tp, r_h1_no_proof_fails);
	ATF_TP_ADD_TC(tp, n3b_refusal_leaves_nothing_at_the_inner_level);
	ATF_TP_ADD_TC(tp, r3b_refused_draw_keeps_the_inner_levels);
	ATF_TP_ADD_TC(tp, r6c_half_charge_nested);
	ATF_TP_ADD_TC(tp, c20n_outer_cleared_inner_kept);
	ATF_TP_ADD_TC(tp, r17t_switch_out_wakes_nobody);
	ATF_TP_ADD_TC(tp, c14_production_kernel);
	return (atf_no_error());
}
