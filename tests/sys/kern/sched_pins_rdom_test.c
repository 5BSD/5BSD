/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 */

/*
 * Scheduler pins, slice S0: the rdom(4) CPU quota (slice E2) is a consumer
 * of the scheduler's hooks (sched_ule_switch, fork, exit), and a second
 * scheduler instance has to keep it working.  This is the smoke pin of that
 * contract: a quota is enforced against a spinner on any kernel, and the
 * charged time follows the quota.  The full contract is rdom_cpu_test; this
 * case is what an instance must pass first.
 *
 * class: must-keep (E2 is instance-neutral by design: sched-instance-scope
 * section 8).  catches: an instance that does not call the credit hooks, so
 * a quota is never enforced.  control: the same spinner in a domain with no
 * quota is never throttled, and a domain with twice the quota is charged
 * about twice the time.
 *
 * rdom_cpu_capability (slice S1) pins the gate in front of that contract: on
 * an instance that declares SCHED_CAP_RDOM_CPU (ULE, and ROLE, its copy) a
 * quota can be set at all.
 */

#include "sched_pins.h"

#include <sys/ioctl.h>
#include <sys/rdom.h>
#include <sys/syscall.h>

static int ctl = -1;
static uint64_t boot[2];

static int
rjoin(int fd)
{

	return (syscall(SYS_rdom_join, fd));
}

static void
ctl_open(void)
{

	ctl = open("/dev/rdom", O_RDWR | O_CLOEXEC);
	if (ctl < 0 && errno == ENOENT)
		atf_tc_skip("DEFERRED_GUEST_SETUP: /dev/rdom is absent: a kernel "
		    "without rdom (the E2 credit hooks cannot be pinned)");
	ATF_REQUIRE_MSG(ctl >= 0, "open /dev/rdom: %s", strerror(errno));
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

static struct rdom_state
st_of(int fd)
{
	struct rdom_info i;

	memset(&i, 0, sizeof(i));
	i.version = RDOM_VERSION;
	i.size = sizeof(i);
	i.fd = fd;
	ATF_REQUIRE_MSG(ioctl(ctl, RDOM_INFO, &i) == 0, "RDOM_INFO: %s",
	    strerror(errno));
	return (i.state);
}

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
retire_key(int rfd, const char *key)
{
	struct rdom_retire r;
	uint64_t id;
	int fd;

	fd = open_key(rfd, key, 0, &id);
	if (fd < 0)
		return (-1);
	(void)cpu_set(fd, RDOM_CPU_UNLIMITED, 0);
	memset(&r, 0, sizeof(r));
	r.version = RDOM_VERSION;
	r.size = sizeof(r);
	r.fd = fd;
	memcpy(r.boot, boot, sizeof(boot));
	r.id = id;
	(void)ioctl(ctl, RDOM_RETIRE, &r);
	close(fd);
	return (0);
}

static int dom_fd;

static void
dom_spinner(int idx)
{

	if (rjoin(dom_fd) != 0)
		_exit(10);
	pin_self(test_cpu);
	for (;;)
		atomic_fetch_add_explicit(&shm[idx], 1, memory_order_relaxed);
}

/*
 * A spinner in a fresh domain for window_ms; returns the domain's state
 * change, the wall time the controller measured between its two readings and
 * the stall of the control CPU (printed for the reader; no bound uses it).
 */
static struct rdom_state
run_domain(const char *key, uint64_t quota, uint64_t period,
    unsigned window_ms, uint64_t *wallp, uint64_t *stallp)
{
	struct rdom_state s0, s1;
	uint64_t t0;
	int rfd, k;

	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	dom_fd = open_key(rfd, key, RDOM_CREATE, NULL);
	ATF_REQUIRE_MSG(dom_fd >= 0, "create %s: %s", key, strerror(errno));
	if (quota != RDOM_CPU_UNLIMITED)
		ATF_REQUIRE_EQ(0, cpu_set(dom_fd, quota, period));
	ATF_REQUIRE_EQ(0, pin_self(ctl_cpu));
	kids_forget();
	probe_start();
	k = spawn(dom_spinner, 8);
	s0 = st_of(dom_fd);
	t0 = now_ns();
	nsleep_ms(window_ms);
	s1 = st_of(dom_fd);
	*wallp = now_ns() - t0;
	*stallp = probe_stop();
	reap_kid(&kids[k], SIGKILL);
	s1.cpu_nr_periods -= s0.cpu_nr_periods;
	s1.cpu_nr_throttled -= s0.cpu_nr_throttled;
	s1.cpu_usage_ns -= s0.cpu_usage_ns;
	close(dom_fd);
	close(rfd);
	return (s1);
}

/*
 * The bounds, and why none of them involves a stall.
 *
 * A window is usable if the period timer ran as often as the wall clock says
 * it should: nr_periods x period is within RDOM_PERIODS_LO and
 * RDOM_PERIODS_HI of the wall time between the controller's two readings.  In
 * the runs without a stall that is 29-30 periods in 3 s (0.97-1.0); in the
 * runs R1-R3 on a loaded host the period timer lagged (15-25 periods in 3 s,
 * 0.5-0.83) and the charge per period was noise (a ratio of 1.03 passed
 * "greater than one" in R2).  In an unusable window the quota logic is not
 * being exercised at all, so the window is repeated with fresh domains (up to
 * RDOM_TRIES, keys s0_q20_N / s0_q40_N), and if none is usable the case is
 * deferred with DEFERRED_GUEST_SETUP (not a pass).
 *
 * In a usable window: the charge per period is the quota (T7 and T9:
 * 600 ms and 1200 ms in 29-30 periods, exactly), so
 * q40's charge per period over q20's is 2.0, required between RDOM_RATIO_LO
 * and RDOM_RATIO_HI; the usage does not exceed the quota by more than one
 * period plus RDOM_SLACK_MS (a timer tick and a switch); at least half the
 * quota is charged each period; both throttled.
 */
#define	RDOM_TRIES		6
#define	RDOM_PERIODS_LO		0.9
#define	RDOM_PERIODS_HI		1.1
#define	RDOM_RATIO_LO		1.4
#define	RDOM_RATIO_HI		2.8
#define	RDOM_SLACK_MS		40
#define	RDOM_WINDOW_MS		3000
#define	RDOM_PERIOD		(100 * MS)

static bool
rdom_usable(const struct rdom_state *s, uint64_t wall)
{
	double r = (double)(s->cpu_nr_periods * RDOM_PERIOD) / (double)wall;

	return (wall != 0 && r >= RDOM_PERIODS_LO && r <= RDOM_PERIODS_HI);
}

static void
rdom_key(char *buf, size_t len, const char *base, int t)
{

	snprintf(buf, len, "%s_%d", base, t);
}

ATF_TC_WITH_CLEANUP(rdom_quota_smoke);
ATF_TC_HEAD(rdom_quota_smoke, tc)
{
	atf_tc_set_md_var(tc, "descr", "class: must-keep.  A spinner in a "
	    "domain with a CPU quota of 20 ms per 100 ms is throttled and "
	    "charged the quota each period; in a domain with 40 ms per "
	    "100 ms it is charged twice that per period (ratio 1.4 to 2.8); "
	    "in a domain with no quota it is never throttled (its usage is "
	    "printed, not asserted: it is charged only at a switch or exit).  "
	    "The checks run on a usable window (the period timer ran as "
	    "often as the wall clock says), repeated with fresh domains "
	    "otherwise, and deferred if none is usable.  catches: a "
	    "scheduler instance that does not run the E2 credit hooks.  "
	    "control: the unlimited domain and the doubled quota are the "
	    "other configurations.");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "600");
}
ATF_TC_BODY(rdom_quota_smoke, tc)
{
	struct rdom_state a, b, u;
	uint64_t sa, sb, su, wa, wb, wu, slack;
	char ka[32], kb[32];
	double ca, cb, ratio;
	int t;

	pins_init(2);
	ctl_open();
	for (t = 0; t < RDOM_TRIES; t++) {
		rdom_key(ka, sizeof(ka), "s0_q20", t);
		rdom_key(kb, sizeof(kb), "s0_q40", t);
		a = run_domain(ka, 20 * MS, RDOM_PERIOD, RDOM_WINDOW_MS, &wa,
		    &sa);
		b = run_domain(kb, 40 * MS, RDOM_PERIOD, RDOM_WINDOW_MS, &wb,
		    &sb);
		printf("rdom_quota_smoke: try %d: q20: %ju periods, usage %ju "
		    "ms, throttled %ju in %ju ms (stall %ju ms); q40: %ju "
		    "periods, usage %ju ms, throttled %ju in %ju ms (stall "
		    "%ju ms)\n", t, (uintmax_t)a.cpu_nr_periods,
		    (uintmax_t)(a.cpu_usage_ns / MS),
		    (uintmax_t)a.cpu_nr_throttled, (uintmax_t)(wa / MS),
		    (uintmax_t)(sa / MS), (uintmax_t)b.cpu_nr_periods,
		    (uintmax_t)(b.cpu_usage_ns / MS),
		    (uintmax_t)b.cpu_nr_throttled, (uintmax_t)(wb / MS),
		    (uintmax_t)(sb / MS));
		if (rdom_usable(&a, wa) && rdom_usable(&b, wb))
			break;
	}
	if (t == RDOM_TRIES)
		atf_tc_skip("DEFERRED_GUEST_SETUP: no usable rdom window in %d "
		    "tries (the period timer lagged the wall clock: host too "
		    "loaded)", RDOM_TRIES);
	u = run_domain("s0_unl", RDOM_CPU_UNLIMITED, 0, RDOM_WINDOW_MS / 2,
	    &wu, &su);
	printf("rdom_quota_smoke: unlimited: usage %ju ms, throttled %ju "
	    "(stall %ju ms)\n", (uintmax_t)(u.cpu_usage_ns / MS),
	    (uintmax_t)u.cpu_nr_throttled, (uintmax_t)(su / MS));

	/* Over the quota by at most one period plus one tick and a switch. */
	slack = RDOM_SLACK_MS * MS;
	ATF_CHECK_MSG(a.cpu_usage_ns <= (a.cpu_nr_periods + 1) * 20 * MS +
	    slack, "q20 usage %ju ms over %ju periods", (uintmax_t)(
	    a.cpu_usage_ns / MS), (uintmax_t)a.cpu_nr_periods);
	ATF_CHECK_MSG(a.cpu_usage_ns >= a.cpu_nr_periods * 20 * MS / 2,
	    "q20 usage %ju ms is below half of its quota",
	    (uintmax_t)(a.cpu_usage_ns / MS));
	ATF_CHECK(a.cpu_nr_throttled > 0);
	ATF_CHECK(b.cpu_nr_throttled > 0);
	ca = (double)a.cpu_usage_ns / (double)a.cpu_nr_periods;
	cb = (double)b.cpu_usage_ns / (double)b.cpu_nr_periods;
	ratio = cb / ca;
	printf("rdom_quota_smoke: charge per period q20 %.1f ms, q40 %.1f ms, "
	    "ratio %.2f\n", ca / MS, cb / MS, ratio);
	ATF_CHECK_MSG(ratio > RDOM_RATIO_LO && ratio < RDOM_RATIO_HI,
	    "q40 charged %.2f times q20 per period", ratio);
	ATF_CHECK_EQ(0, (int)u.cpu_nr_throttled);
	/*
	 * The usage of an unlimited domain is not asserted: with no quota the
	 * thread draws no credit and arms no expiry, so a spinner alone on its
	 * CPU is charged only when it is switched out or leaves (0 ms here).
	 * It is printed above.
	 */
}
ATF_TC_CLEANUP(rdom_quota_smoke, tc)
{
	char k[32];
	int rfd, t;

	ctl = open("/dev/rdom", O_RDWR | O_CLOEXEC);
	if (ctl < 0)
		return;
	rfd = root_fd();
	if (rfd < 0)
		return;
	for (t = 0; t < RDOM_TRIES; t++) {
		rdom_key(k, sizeof(k), "s0_q20", t);
		(void)retire_key(rfd, k);
		rdom_key(k, sizeof(k), "s0_q40", t);
		(void)retire_key(rfd, k);
	}
	(void)retire_key(rfd, "s0_unl");
}

/*
 * The instances whose selector declares SCHED_CAP_RDOM_CPU (sys/sched.h):
 * ULE and ROLE, which is ULE's copy in slice S1.
 */
static bool
instance_has_rdom_cpu(const char *name)
{

	return (strcmp(name, "ULE") == 0 || strcmp(name, "ROLE") == 0);
}

#define	CAP_KEY		"s1_cap"
#define	CAP_MUTATE	"debug.rdom.cpu_mutate"
#define	CAP_PRETEND	0x80	/* RDOM_CMUT_PRETEND_4BSD, sys/rdom_faultinj.h */

ATF_TC_WITH_CLEANUP(rdom_cpu_capability);
ATF_TC_HEAD(rdom_cpu_capability, tc)
{
	atf_tc_set_md_var(tc, "descr", "class: must-keep (slice S1).  On an "
	    "instance that declares SCHED_CAP_RDOM_CPU (ULE, ROLE) a CPU "
	    "quota can be set on a domain: RDOM_POLICY with "
	    "RDOM_KNOB_CPU_BANDWIDTH returns 0, not EOPNOTSUPP.  rdom(4) "
	    "asks the active instance's capability bits, not its name "
	    "(sched_capabilities()).  catches: an instance selector without "
	    "the bit, or a gate that tests the name.  control: on a test "
	    "kernel the knob debug.rdom.cpu_mutate=0x80 makes the gate "
	    "refuse, and the same call must then fail with EOPNOTSUPP "
	    "(printed as not run without the knob).  Red: "
	    "red/sched-s1-nocaps.");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(rdom_cpu_capability, tc)
{
	char name[32];
	size_t nlen = sizeof(name);
	u_int off = 0, on = CAP_PRETEND;
	int rfd, fd, e;

	require_guest();
	ctl_open();
	ATF_REQUIRE_EQ(0, sysctlbyname("kern.sched.name", name, &nlen, NULL,
	    0));
	if (!instance_has_rdom_cpu(name))
		atf_tc_skip("instance %s is not one that declares "
		    "SCHED_CAP_RDOM_CPU", name);
	rfd = root_fd();
	ATF_REQUIRE_MSG(rfd >= 0, "RDOM_ROOT: %s", strerror(errno));
	fd = open_key(rfd, CAP_KEY, RDOM_CREATE, NULL);
	ATF_REQUIRE_MSG(fd >= 0, "create %s: %s", CAP_KEY, strerror(errno));
	e = cpu_set(fd, 20 * MS, RDOM_PERIOD);
	ATF_CHECK_MSG(e == 0, "instance %s: CPU quota refused: %s", name,
	    strerror(e));
	ATF_CHECK_EQ(0, cpu_set(fd, RDOM_CPU_UNLIMITED, 0));

	if (sysctlbyname(CAP_MUTATE, NULL, NULL, &on, sizeof(on)) == 0) {
		e = cpu_set(fd, 20 * MS, RDOM_PERIOD);
		ATF_REQUIRE_EQ(0, sysctlbyname(CAP_MUTATE, NULL, NULL, &off,
		    sizeof(off)));
		ATF_CHECK_MSG(e == EOPNOTSUPP, "control: the refusing gate "
		    "gave %s, not EOPNOTSUPP", strerror(e));
	} else {
		printf("rdom_cpu_capability: control not run: no %s (not a "
		    "test kernel)\n", CAP_MUTATE);
	}
	close(fd);
	close(rfd);
}
ATF_TC_CLEANUP(rdom_cpu_capability, tc)
{
	u_int off = 0;
	int rfd;

	(void)sysctlbyname(CAP_MUTATE, NULL, NULL, &off, sizeof(off));
	ctl = open("/dev/rdom", O_RDWR | O_CLOEXEC);
	if (ctl < 0)
		return;
	rfd = root_fd();
	if (rfd >= 0)
		(void)retire_key(rfd, CAP_KEY);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, rdom_quota_smoke);
	ATF_TP_ADD_TC(tp, rdom_cpu_capability);
	return (atf_no_error());
}
