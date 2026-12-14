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

/* A spinner in a fresh domain for window_ms; returns the domain's state. */
static struct rdom_state
run_domain(const char *key, uint64_t quota, uint64_t period,
    unsigned window_ms, uint64_t *stallp)
{
	struct rdom_state s0, s1;
	int rfd, k;

	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	dom_fd = open_key(rfd, key, RDOM_CREATE, NULL);
	ATF_REQUIRE_MSG(dom_fd >= 0, "create %s: %s", key, strerror(errno));
	if (quota != RDOM_CPU_UNLIMITED)
		ATF_REQUIRE_EQ(0, cpu_set(dom_fd, quota, period));
	s0 = st_of(dom_fd);
	ATF_REQUIRE_EQ(0, pin_self(ctl_cpu));
	kids_forget();
	probe_start();
	k = spawn(dom_spinner, 8);
	nsleep_ms(window_ms);
	s1 = st_of(dom_fd);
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
 * The bounds: the quotas and period are the case's own; a window of 3 s holds
 * 30 periods, so at least RDOM_MIN_PERIODS prove the period timer ran; the
 * doubled quota is charged 2.0 times (exactly, in the runs without a stall),
 * checked between RDOM_RATIO_LO and RDOM_RATIO_HI only when neither window
 * lost RDOM_STALL_MAX_MS or more to a stopped virtual CPU (a 220 ms stall
 * gave 1.28); the usage may exceed the quota by one period plus twice the
 * stall plus RDOM_SLACK_MS (one timer tick and a switch).
 */
#define	RDOM_MIN_PERIODS	5
#define	RDOM_RATIO_LO		1.4
#define	RDOM_RATIO_HI		2.8
#define	RDOM_STALL_MAX_MS	100
#define	RDOM_SLACK_MS		40

ATF_TC_WITH_CLEANUP(rdom_quota_smoke);
ATF_TC_HEAD(rdom_quota_smoke, tc)
{
	atf_tc_set_md_var(tc, "descr", "class: must-keep.  A spinner in a "
	    "domain with a CPU quota of 20 ms per 100 ms is throttled and "
	    "charged about the quota; in a domain with 40 ms per 100 ms it "
	    "is charged about twice that; in a domain with no quota it is "
	    "never throttled (its usage is printed, not asserted: it is charged "
	    "only at a switch or exit).  catches: a scheduler instance that "
	    "does not run the E2 credit hooks.  control: the unlimited domain and "
	    "the doubled quota are the other configurations.");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_BODY(rdom_quota_smoke, tc)
{
	struct rdom_state a, b, u;
	uint64_t sa, sb, su, slack;
	double ratio;

	pins_init(2);
	ctl_open();
	a = run_domain("s0_q20", 20 * MS, 100 * MS, 3000, &sa);
	b = run_domain("s0_q40", 40 * MS, 100 * MS, 3000, &sb);
	u = run_domain("s0_unl", RDOM_CPU_UNLIMITED, 0, 1500, &su);
	printf("rdom_quota_smoke: q20: %ju periods, usage %ju ms, throttled "
	    "%ju (stall %ju ms); q40: %ju periods, usage %ju ms, throttled "
	    "%ju (stall %ju ms); unlimited: usage %ju ms, throttled %ju\n",
	    (uintmax_t)a.cpu_nr_periods, (uintmax_t)(a.cpu_usage_ns / MS),
	    (uintmax_t)a.cpu_nr_throttled, (uintmax_t)(sa / MS),
	    (uintmax_t)b.cpu_nr_periods, (uintmax_t)(b.cpu_usage_ns / MS),
	    (uintmax_t)b.cpu_nr_throttled, (uintmax_t)(sb / MS),
	    (uintmax_t)(u.cpu_usage_ns / MS), (uintmax_t)u.cpu_nr_throttled);
	ATF_CHECK_MSG(a.cpu_nr_periods >= RDOM_MIN_PERIODS, "only %ju periods in 3 s",
	    (uintmax_t)a.cpu_nr_periods);
	/* Over the quota by at most one period plus the stalls of the window. */
	slack = 2 * sa + RDOM_SLACK_MS * MS;
	ATF_CHECK_MSG(a.cpu_usage_ns <= (a.cpu_nr_periods + 1) * 20 * MS +
	    slack, "q20 usage %ju ms over %ju periods", (uintmax_t)(
	    a.cpu_usage_ns / MS), (uintmax_t)a.cpu_nr_periods);
	ATF_CHECK_MSG(a.cpu_usage_ns >= a.cpu_nr_periods * 20 * MS / 2,
	    "q20 usage %ju ms is below half of its quota",
	    (uintmax_t)(a.cpu_usage_ns / MS));
	ATF_CHECK(a.cpu_nr_throttled > 0);
	ATF_CHECK(b.cpu_nr_throttled > 0);
	ratio = (double)b.cpu_usage_ns / (double)(a.cpu_usage_ns + 1);
	/*
	 * A virtual CPU that stood still during a window takes quota from it
	 * (a 220 ms stall gave 1.28 here): the ratio is checked only for
	 * windows without a stall of 100 ms or more, the direction always.
	 */
	ATF_CHECK_MSG(ratio > 1.0, "q40 charged %.2f times q20", ratio);
	if (sa < RDOM_STALL_MAX_MS * MS && sb < RDOM_STALL_MAX_MS * MS)
		ATF_CHECK_MSG(ratio > RDOM_RATIO_LO && ratio < RDOM_RATIO_HI, "q40 charged %.2f "
		    "times q20", ratio);
	ATF_CHECK_EQ(0, (int)u.cpu_nr_throttled);
	/*
	 * The usage of an unlimited domain is not asserted: with no quota the
	 * thread draws no credit and arms no expiry, so a spinner alone on its
	 * CPU is charged only when it is switched out or leaves (0 ms here).
	 * It is printed above.
	 */
	(void)sb;
	(void)su;
}
ATF_TC_CLEANUP(rdom_quota_smoke, tc)
{
	int rfd;

	ctl = open("/dev/rdom", O_RDWR | O_CLOEXEC);
	if (ctl < 0)
		return;
	rfd = root_fd();
	if (rfd < 0)
		return;
	(void)retire_key(rfd, "s0_q20");
	(void)retire_key(rfd, "s0_q40");
	(void)retire_key(rfd, "s0_unl");
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, rdom_quota_smoke);
	return (atf_no_error());
}
