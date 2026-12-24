/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 */

/*
 * The memory counter of resource domains, slice E1 (rdom(4); design
 * rdom-e1-memory-counter.md, section 7: cases M1-M12).  The counter has no
 * production caller before the VM integration, so the cases drive it through
 * the test kernel's RDOM_TEST_MEM ioctl (options RDOM_FAULT_INJECTION) and
 * skip with DEFERRED_TEST_KERNEL_TIER on any other kernel; M10 and M11 run on
 * every kernel and pin that the counter is not wired to anything yet.
 *
 * WARNING: RUN THESE ONLY IN A DISPOSABLE VM GUEST, NEVER ON A HOST.  The
 * cleanup of every case retires every child of the root domain.
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/rdom.h>
#include <sys/rdom_faultinj.h>
#include <sys/sysctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* The feature bits a kernel with nested CPU quotas reports (rdom.h). */
#define	RDOM_CAPS_NOW	(RDOM_CAP_CPU_BANDWIDTH | RDOM_CAP_CPU_NESTED)

static int ctl = -1;
static uint64_t boot[2];
static int doms[64];		/* every domain this case made, for repair */
static int ndoms;

#define	UNLIM	RDOM_MEM_UNLIMITED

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
		atf_tc_skip("/dev/rdom is absent: kernel without rdom");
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

static int
mkdom(int pfd, const char *key, uint64_t *idp)
{
	int fd;

	fd = open_key(pfd, key, RDOM_CREATE, idp);
	ATF_REQUIRE_MSG(fd >= 0, "create %s: %s", key, strerror(errno));
	ATF_REQUIRE(ndoms < 64);
	doms[ndoms++] = fd;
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

/* The listed direct child of fd with this id; false if it is not listed. */
static bool
child_listed(int fd, uint64_t id, struct rdom_state *st)
{
	struct rdom_next n;

	memset(&n, 0, sizeof(n));
	n.version = RDOM_VERSION;
	n.size = sizeof(n);
	n.fd = fd;
	while (ioctl(ctl, RDOM_NEXT, &n) == 0) {
		if (n.state.id == id) {
			*st = n.state;
			return (true);
		}
		memset(&n.state, 0, sizeof(n.state));
	}
	return (false);
}

/* The test driver.  Returns the ioctl's errno or 0. */
static int
tm(struct rdom_test_mem *r)
{

	if (ioctl(ctl, RDOM_TEST_MEM, r) != 0)
		return (errno);
	return (0);
}

static int
tm_reserve(int fd, u_int slot, uint64_t bytes, struct rdom_test_mem *out)
{
	struct rdom_test_mem r;
	int e;

	memset(&r, 0, sizeof(r));
	r.op = RDOM_TEST_MEM_RESERVE;
	r.fd = fd;
	r.slot = slot;
	r.bytes = bytes;
	e = tm(&r);
	if (out != NULL)
		*out = r;
	return (e);
}

static int
tm_op(u_int op, u_int slot)
{
	struct rdom_test_mem r;

	memset(&r, 0, sizeof(r));
	r.op = op;
	r.slot = slot;
	return (tm(&r));
}

static int
tm_limit(int fd, uint64_t v)
{
	struct rdom_test_mem r;

	memset(&r, 0, sizeof(r));
	r.op = RDOM_TEST_MEM_SET_LIMIT;
	r.fd = fd;
	r.bytes = v;
	return (tm(&r));
}

static u_int
tm_state(u_int slot)
{
	struct rdom_test_mem r;

	memset(&r, 0, sizeof(r));
	r.op = RDOM_TEST_MEM_STATE;
	r.slot = slot;
	ATF_REQUIRE_EQ(0, tm(&r));
	return (r.state);
}

static u_long
misuse_count(void)
{
	u_long v;
	size_t len = sizeof(v);

	ATF_REQUIRE_MSG(sysctlbyname("kern.rdom.mem_misuse", &v, &len, NULL, 0) ==
	    0, "kern.rdom.mem_misuse: %s", strerror(errno));
	return (v);
}

static int
set_uint(const char *name, u_int v)
{

	return (sysctlbyname(name, NULL, NULL, &v, sizeof(v)));
}

static int
sysctl_wait(const char *name, uint64_t count)
{
	struct {
		uint64_t c;
		uint32_t ms;
		uint32_t pad;
	} wa = { count, 0, 0 };

	/* No bound of ours: kyua's timeout for the case is the bound. */
	return (sysctlbyname(name, NULL, NULL, &wa, sizeof(wa)));
}

/* Skip unless the kernel has the test driver (and set up ctl). */
static void
need_driver(void)
{
	struct rdom_test_mem r;

	ctl_open();
	memset(&r, 0, sizeof(r));
	r.op = RDOM_TEST_MEM_STATE;
	if (ioctl(ctl, RDOM_TEST_MEM, &r) != 0 && errno == ENOTTY)
		atf_tc_skip("DEFERRED_TEST_KERNEL_TIER: the kernel has no rdom "
		    "test driver (options RDOM_FAULT_INJECTION, GENERIC-TEST): "
		    "run with KERNEL_TIER=test");
}

static const char *const pause_points[] = {
	"mem_before_cas", "mem_after_cas", "mem_rmw", NULL
};

/* Retire every child of the root, so each case starts from nothing. */
static void
scrub_root(void)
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
			(void)retire(fd, st[i].id);
			(void)close(fd);
		}
		if (cnt < 64)
			break;
	}
}

static void
cleanup_common(void)
{
	struct rdom_test_mem r;
	char name[96];
	int i;

	/* Never leave a thread parked or a point armed for a later case. */
	for (i = 0; pause_points[i] != NULL; i++) {
		snprintf(name, sizeof(name), "debug.rdom.%s_pause",
		    pause_points[i]);
		(void)set_uint(name, 0);
		snprintf(name, sizeof(name), "debug.rdom.%s_pause_release",
		    pause_points[i]);
		(void)set_uint(name, 1);
	}
	(void)set_uint("debug.rdom.mem_mutate", 0);
	/*
	 * Held tokens and owners pin their domains: drain, then retire.  An
	 * owner whose books a failed case left wrong may subtract more than
	 * its domain counts: that is counted, not a panic.
	 */
	(void)set_uint("debug.rdom.mem_misuse_survive", 1);
	ctl = open("/dev/rdom", O_RDWR);
	if (ctl >= 0) {
		memset(&r, 0, sizeof(r));
		r.op = RDOM_TEST_MEM_DRAIN;
		(void)ioctl(ctl, RDOM_TEST_MEM, &r);
	}
	(void)set_uint("debug.rdom.mem_misuse_survive", 0);
	scrub_root();
}

#define	MEM_TC(n)							\
	ATF_TC_WITH_CLEANUP(n);						\
	ATF_TC_HEAD(n, tc)						\
	{								\
		atf_tc_set_md_var(tc, "require.user", "root");		\
		atf_tc_set_md_var(tc, "timeout", "300");		\
	}								\
	ATF_TC_CLEANUP(n, tc)						\
	{								\
		cleanup_common();					\
	}

#define	CHECK_MEM(st, lim, com, res, fail, chg) do {			\
	struct rdom_state s_ = (st);					\
	ATF_CHECK_EQ_MSG((uint64_t)(lim), s_.mem_limit, "limit %ju",	\
	    (uintmax_t)s_.mem_limit);					\
	ATF_CHECK_EQ_MSG((uint64_t)(com), s_.mem_committed,		\
	    "committed %ju", (uintmax_t)s_.mem_committed);		\
	ATF_CHECK_EQ_MSG((uint64_t)(res), s_.mem_reserved,		\
	    "reserved %ju", (uintmax_t)s_.mem_reserved);		\
	ATF_CHECK_EQ_MSG((uint64_t)(fail), s_.mem_failcnt,		\
	    "failcnt %ju", (uintmax_t)s_.mem_failcnt);			\
	ATF_CHECK_EQ_MSG((uint64_t)(chg), s_.charges, "charges %ju",	\
	    (uintmax_t)s_.charges);					\
} while (0)

/* ------------------------------------------------------------------ M1 --- */

MEM_TC(m1_arithmetic);
ATF_TC_BODY(m1_arithmetic, tc)
{
	struct rdom_test_mem r;
	int rfd, d;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "m1", NULL);
	CHECK_MEM(st_of(d), UNLIM, 0, 0, 0, 0);
	ATF_REQUIRE_EQ(0, tm_reserve(d, 0, 100, &r));
	ATF_CHECK_EQ(100, (long)r.after);
	ATF_CHECK_EQ(UNLIM, r.limit);
	CHECK_MEM(st_of(d), UNLIM, 0, 100, 0, 1);
	ATF_CHECK_EQ(RDOM_CH_RESERVED, tm_state(0));
	ATF_REQUIRE_EQ(0, tm_reserve(d, 1, 50, NULL));
	CHECK_MEM(st_of(d), UNLIM, 0, 150, 0, 2);
	tm_op(RDOM_TEST_MEM_COMMIT, 0);
	CHECK_MEM(st_of(d), UNLIM, 100, 50, 0, 2);
	ATF_CHECK_EQ(RDOM_CH_COMMITTED, tm_state(0));
	tm_op(RDOM_TEST_MEM_CANCEL, 1);
	CHECK_MEM(st_of(d), UNLIM, 100, 0, 0, 1);
	ATF_CHECK_EQ(RDOM_CH_FREE, tm_state(1));
	tm_op(RDOM_TEST_MEM_RELEASE, 0);
	CHECK_MEM(st_of(d), UNLIM, 0, 0, 0, 0);
	ATF_CHECK_EQ(RDOM_CH_FREE, tm_state(0));
	/* the root domain is never charged: no-op tokens */
	ATF_REQUIRE_EQ(0, tm_reserve(rfd, 2, 4096, NULL));
	ATF_CHECK_EQ(RDOM_CH_RESERVED, tm_state(2));
	CHECK_MEM(st_of(rfd), UNLIM, 0, 0, 0, 0);
	tm_op(RDOM_TEST_MEM_COMMIT, 2);
	tm_op(RDOM_TEST_MEM_RELEASE, 2);
	ATF_CHECK_EQ(RDOM_CH_FREE, tm_state(2));
	CHECK_MEM(st_of(rfd), UNLIM, 0, 0, 0, 0);
}

/* ------------------------------------------------------------------ M2 --- */

MEM_TC(m2_limit_boundary);
ATF_TC_BODY(m2_limit_boundary, tc)
{
	struct rdom_test_mem r;
	int rfd, d, e;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "m2", NULL);
	ATF_REQUIRE_EQ(0, tm_limit(d, 1000));
	ATF_REQUIRE_EQ(0, tm_reserve(d, 0, 1000, &r));
	ATF_CHECK_EQ(1000, (long)r.after);
	ATF_CHECK_EQ(1000, (long)r.limit);
	ATF_CHECK_EQ(ENOMEM, tm_reserve(d, 1, 1, NULL));
	/* a refusal leaves no charge, no pin, and counts once */
	CHECK_MEM(st_of(d), 1000, 0, 1000, 1, 1);
	ATF_CHECK_EQ(RDOM_CH_FREE, tm_state(1));
	tm_op(RDOM_TEST_MEM_CANCEL, 0);
	/* zero and oversized are EINVAL and are not a refusal */
	ATF_CHECK_EQ(EINVAL, tm_reserve(d, 1, 0, NULL));
	ATF_CHECK_EQ(EINVAL, tm_reserve(d, 1, RDOM_MEM_MAX + 1, NULL));
	CHECK_MEM(st_of(d), 1000, 0, 0, 1, 0);
	/* the largest request on a domain with usage cannot wrap */
	ATF_REQUIRE_EQ(0, tm_limit(d, UNLIM));
	ATF_REQUIRE_EQ(0, tm_reserve(d, 0, 10, NULL));
	e = tm_reserve(d, 1, RDOM_MEM_MAX, NULL);
	ATF_CHECK_EQ(ENOMEM, e);
	CHECK_MEM(st_of(d), UNLIM, 0, 10, 2, 1);
	ATF_REQUIRE_EQ(0, tm_reserve(d, 1, RDOM_MEM_MAX - 10, NULL));
	CHECK_MEM(st_of(d), UNLIM, 0, RDOM_MEM_MAX, 2, 2);
}

struct rsv {
	int		fd;
	u_int		slot;
	uint64_t	bytes;
	int		rc;
};

static void *
rsv_thread(void *arg)
{
	struct rsv *a = arg;

	a->rc = tm_reserve(a->fd, a->slot, a->bytes, NULL);
	return (NULL);
}

/*
 * M3-M7 are written as checks that return 0 or the line of the first failed
 * condition, so a case can run them on a correct kernel (green) and, with one
 * counter check turned off (debug.rdom.mem_mutate), show that the check is
 * what the case tests (red): "R" cases below.
 */
/* The text of the first condition that failed, for the red cases. */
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
st_chk(int fd, uint64_t lim, uint64_t com, uint64_t res, uint64_t fail,
    uint64_t chg, int line)
{
	struct rdom_state s;

	if (info(fd, &s) != 0)
		return (line);
	if (s.mem_limit != lim || s.mem_committed != com ||
	    s.mem_reserved != res || s.mem_failcnt != fail ||
	    s.charges != chg) {
		dprintf(STDERR_FILENO, "state, line %d: limit %ju com %ju res "
		    "%ju fail %ju chg %ju; wanted %ju %ju %ju %ju %ju\n", line,
		    (uintmax_t)s.mem_limit, (uintmax_t)s.mem_committed,
		    (uintmax_t)s.mem_reserved, (uintmax_t)s.mem_failcnt,
		    (uintmax_t)s.charges, (uintmax_t)lim, (uintmax_t)com,
		    (uintmax_t)res, (uintmax_t)fail, (uintmax_t)chg);
		return (line);
	}
	return (0);
}
#define	ST(fd, l, c, r, f, g) do {					\
	int e_ = st_chk((fd), (l), (c), (r), (f), (g), __LINE__);	\
	if (e_ != 0) {							\
		ck_failed = "ST(" #fd ")";				\
		return (e_);						\
	}								\
} while (0)

static int
mutate_knob(u_int v)
{

	return (set_uint("debug.rdom.mem_mutate", v));
}

/* After a mutation case: forget what a broken counter left, drop tokens. */
static void
repair_all(void)
{
	struct rdom_test_mem r;
	char name[96];
	int i;

	/* A check that failed early can leave a reserver parked: let it go. */
	for (i = 0; pause_points[i] != NULL; i++) {
		snprintf(name, sizeof(name), "debug.rdom.%s_pause", pause_points[i]);
		(void)set_uint(name, 0);
		snprintf(name, sizeof(name), "debug.rdom.%s_pause_release",
		    pause_points[i]);
		(void)set_uint(name, 1);
	}
	(void)mutate_knob(0);
	memset(&r, 0, sizeof(r));
	r.op = RDOM_TEST_MEM_DRAIN;
	r.flags = RDOM_TEST_F_NO_OWNERS;
	(void)tm(&r);
	for (i = 0; i < ndoms; i++) {
		memset(&r, 0, sizeof(r));
		r.op = RDOM_TEST_MEM_REPAIR;
		r.fd = doms[i];
		(void)tm(&r);
	}
	/* The owners' bytes went with the repair: drop the pins only. */
	memset(&r, 0, sizeof(r));
	r.op = RDOM_TEST_MEM_OWN_ABANDON;
	(void)tm(&r);
}

/*
 * Run check fn(arg) with the mutation on; it must fail, and at the condition
 * the case names (a substring of its text), so an unrelated early failure is
 * not taken for the proof.
 */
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

/* ------------------------------------------------------------------ M3 --- */

static int
chk_m3(int unused __unused)
{
	cap_rights_t rights;
	int rfd, d, ro;

	rfd = root_fd();
	d = mkdom(rfd, "m3", NULL);
	CK(tm_reserve(d, 0, 600, NULL) == 0);
	tm_op(RDOM_TEST_MEM_COMMIT, 0);
	CK(tm_reserve(d, 1, 200, NULL) == 0);
	/* usage is committed + reserved */
	CK(tm_limit(d, 799) == EBUSY);
	ST(d, UNLIM, 600, 200, 0, 2);
	CK(tm_limit(d, 0) == EBUSY);
	CK(tm_limit(d, 800) == 0);
	ST(d, 800, 600, 200, 0, 2);
	/* the limit now binds */
	CK(tm_reserve(d, 2, 1, NULL) == ENOMEM);
	CK(tm_limit(d, 799) == EBUSY);
	ST(d, 800, 600, 200, 1, 2);
	CK(tm_limit(d, UNLIM) == 0);
	CK(tm_limit(d, RDOM_MEM_MAX + 1) == EINVAL);
	CK(tm_limit(d, RDOM_MEM_MAX) == 0);
	/* the root domain has no limit; a descriptor needs CONFIGURE */
	CK(tm_limit(rfd, 1) == EPERM);
	ro = dup(d);
	CK(ro >= 0);
	cap_rights_init(&rights, CAP_RDOM_OBSERVE);
	CK(cap_rights_limit(ro, &rights) == 0);
	CK(tm_limit(ro, 1) == ENOTCAPABLE);
	tm_op(RDOM_TEST_MEM_CANCEL, 1);
	tm_op(RDOM_TEST_MEM_RELEASE, 0);
	/* zero is a limit, with no usage */
	CK(tm_limit(d, 0) == 0);
	CK(tm_reserve(d, 0, 1, NULL) == ENOMEM);
	return (0);
}

MEM_TC(m3_set_limit);
ATF_TC_BODY(m3_set_limit, tc)
{
	int r;

	need_driver();
	r = chk_m3(0);
	ATF_REQUIRE_EQ_MSG(0, r, "chk_m3 failed at line %d", r);
}

MEM_TC(r3_setter_without_usage_check);
ATF_TC_BODY(r3_setter_without_usage_check, tc)
{

	red_case(RDOM_MUT_SETLIMIT_NOCHECK, chk_m3, 0,
	    "tm_limit(d, 799) == EBUSY");
}

/* ------------------------------------------------------------------ M4 --- */

static int
chk_m4(int undo)
{
	int rfd, pod, c1, c2, one = 1;
	struct rsv a;
	pthread_t t;

	rfd = root_fd();
	/* one domain per call: a key that exists is opened, with its counters */
	pod = mkdom(rfd, undo ? "m4u" : "m4", NULL);
	c1 = mkdom(pod, "c1", NULL);
	c2 = mkdom(pod, "c2", NULL);
	CK(tm_limit(pod, 1000) == 0);
	CK(tm_limit(c1, 800) == 0);
	CK(tm_reserve(c1, 0, 700, NULL) == 0);
	tm_op(RDOM_TEST_MEM_COMMIT, 0);
	/* inclusive usage */
	ST(pod, 1000, 700, 0, 0, 0);
	ST(c1, 800, 700, 0, 0, 1);
	if (!undo) {
		/* the pod refuses; nothing is left at either level */
		CK(tm_reserve(c2, 1, 400, NULL) == ENOMEM);
		ST(pod, 1000, 700, 0, 1, 0);
		ST(c2, UNLIM, 0, 0, 0, 0);
		/* the child refuses first; the pod is not touched */
		CK(tm_reserve(c1, 1, 200, NULL) == ENOMEM);
		ST(pod, 1000, 700, 0, 1, 0);
		ST(c1, 800, 700, 0, 1, 1);
		/* a reservation that fits both, split across children */
		CK(tm_reserve(c2, 1, 300, NULL) == 0);
		ST(pod, 1000, 700, 300, 1, 0);
		/* the pod cannot be lowered below its children's sum */
		CK(tm_limit(pod, 999) == EBUSY);
		tm_op(RDOM_TEST_MEM_RELEASE, 0);
		tm_op(RDOM_TEST_MEM_CANCEL, 1);
		ST(pod, 1000, 0, 0, 1, 0);
		ST(c1, 800, 0, 0, 1, 0);
		ST(c2, UNLIM, 0, 0, 0, 0);
		return (0);
	}
	/*
	 * The undo of the lower levels: the reservation passes the read-only
	 * pass (700 + 250 <= 1000), is parked before it charges the child, the
	 * pod's limit is lowered to 900 (usage 700: allowed), and then the child
	 * is charged and the pod refuses (700 + 250 > 900): the child's charge
	 * must go back.
	 */
	a = (struct rsv){ c2, 1, 250, -1 };
	CK(sysctlbyname("debug.rdom.mem_before_cas_pause", NULL, NULL, &one,
	    sizeof(one)) == 0);
	CK(pthread_create(&t, NULL, rsv_thread, &a) == 0);
	CK(sysctl_wait("debug.rdom.mem_before_cas_pause_wait", 1) == 0);
	CK(tm_limit(pod, 900) == 0);
	CK(sysctlbyname("debug.rdom.mem_before_cas_pause_release", NULL, NULL,
	    &one, sizeof(one)) == 0);
	CK(pthread_join(t, NULL) == 0);
	CK(a.rc == ENOMEM);
	ST(c2, UNLIM, 0, 0, 0, 0);
	ST(pod, 900, 700, 0, 1, 0);
	CK(tm_state(1) == RDOM_CH_FREE);
	return (0);
}

MEM_TC(m4_hierarchy);
ATF_TC_BODY(m4_hierarchy, tc)
{
	int r;

	need_driver();
	r = chk_m4(0);
	ATF_REQUIRE_EQ_MSG(0, r, "chk_m4 failed at line %d", r);
	r = chk_m4(1);
	ATF_REQUIRE_EQ_MSG(0, r, "chk_m4 (undo) failed at line %d", r);
}

MEM_TC(r4_no_undo_of_lower_levels);
ATF_TC_BODY(r4_no_undo_of_lower_levels, tc)
{

	red_case(RDOM_MUT_NO_UNDO, chk_m4, 1, "ST(c2)");
}

/* ------------------------------------------------------------------ M5 --- */

/* full: also the edges the mutated kernel cannot survive (release of a reserve) */
static int
chk_m5(int full)
{
	u_long m0, dbl;
	int rfd, d;

	CK(set_uint("debug.rdom.mem_misuse_survive", 1) == 0);
	rfd = root_fd();
	d = mkdom(rfd, "m5", NULL);
	m0 = misuse_count();
	CK(tm_reserve(d, 0, 100, NULL) == 0);
	tm_op(RDOM_TEST_MEM_COMMIT, 0);
	tm_op(RDOM_TEST_MEM_RELEASE, 0);
	tm_op(RDOM_TEST_MEM_RELEASE, 0);	/* double release */
	dbl = misuse_count();
	CK(dbl == m0 + 1);
	ST(d, UNLIM, 0, 0, 0, 0);
	tm_op(RDOM_TEST_MEM_CANCEL, 0);		/* cancel after release */
	tm_op(RDOM_TEST_MEM_COMMIT, 0);		/* commit of a free token */
	CK(misuse_count() == m0 + 3);
	ST(d, UNLIM, 0, 0, 0, 0);
	if (!full)
		return (0);
	CK(tm_reserve(d, 0, 100, NULL) == 0);
	tm_op(RDOM_TEST_MEM_COMMIT, 0);
	tm_op(RDOM_TEST_MEM_COMMIT, 0);		/* double commit */
	CK(misuse_count() == m0 + 4);
	ST(d, UNLIM, 100, 0, 0, 1);
	tm_op(RDOM_TEST_MEM_CANCEL, 0);		/* cancel of a committed token */
	CK(misuse_count() == m0 + 5);
	ST(d, UNLIM, 100, 0, 0, 1);
	/* a second owner of the same state: reserve on a held token */
	CK(tm_reserve(d, 0, 7, NULL) == EINVAL);
	CK(misuse_count() == m0 + 6);
	ST(d, UNLIM, 100, 0, 0, 1);
	tm_op(RDOM_TEST_MEM_RELEASE, 0);
	ST(d, UNLIM, 0, 0, 0, 0);
	CK(tm_reserve(d, 1, 5, NULL) == 0);
	tm_op(RDOM_TEST_MEM_RELEASE, 1);	/* release of a reserved token */
	CK(misuse_count() == m0 + 7);
	ST(d, UNLIM, 0, 5, 0, 1);
	tm_op(RDOM_TEST_MEM_CANCEL, 1);
	tm_op(RDOM_TEST_MEM_CANCEL, 1);		/* double cancel */
	CK(misuse_count() == m0 + 8);
	ST(d, UNLIM, 0, 0, 0, 0);
	return (0);
}

MEM_TC(m5_misuse);
ATF_TC_BODY(m5_misuse, tc)
{
	int r;

	need_driver();
	r = chk_m5(1);
	ATF_REQUIRE_EQ_MSG(0, r, "chk_m5 failed at line %d", r);
}

MEM_TC(r5_token_edges_unchecked);
ATF_TC_BODY(r5_token_edges_unchecked, tc)
{

	need_driver();
	ATF_REQUIRE_EQ(0, set_uint("debug.rdom.mem_misuse_survive", 1));
	red_case(RDOM_MUT_NO_STATE_CHECK, chk_m5, 0,
	    "dbl == m0 + 1");
}

/* Whether the running kernel was configured with options INVARIANTS. */
static bool
kernel_has_invariants(void)
{
	char *txt, *p;
	size_t len = 0;
	bool found = false;

	if (sysctlbyname("kern.conftxt", NULL, &len, NULL, 0) != 0 || len == 0)
		return (true);		/* cannot tell: assume it has them */
	txt = calloc(1, len + 1);
	ATF_REQUIRE(txt != NULL);
	if (sysctlbyname("kern.conftxt", txt, &len, NULL, 0) == 0)
		for (p = txt; (p = strstr(p, "INVARIANTS")) != NULL; p++)
			if ((p == txt || p[-1] == '\t') &&
			    (p[10] == '\n' || p[10] == '\0')) {
				found = true;
				break;
			}
	free(txt);
	return (found);
}

/*
 * The production misuse path: a kernel without INVARIANTS that carries the
 * test driver (kern.ident ends in NODEBUG).  With the survive knob off, a
 * double release is counted, logged (rate limited) and ignored: no panic, no
 * charge.  On a kernel with INVARIANTS it would panic (case m12), so skip.
 */
MEM_TC(m5c_production_misuse_path);
ATF_TC_BODY(m5c_production_misuse_path, tc)
{
	u_long m0;
	int rfd, d;

	need_driver();
	if (kernel_has_invariants())
		atf_tc_skip("DEFERRED_PRODUCTION_KERNEL_TIER: the misuse path "
		    "without a panic needs a kernel without INVARIANTS and with "
		    "the test driver (a GENERIC-TEST without std.debug)");
	ATF_REQUIRE_EQ(0, set_uint("debug.rdom.mem_misuse_survive", 0));
	rfd = root_fd();
	d = mkdom(rfd, "m5c", NULL);
	m0 = misuse_count();
	ATF_REQUIRE_EQ(0, tm_reserve(d, 0, 100, NULL));
	tm_op(RDOM_TEST_MEM_COMMIT, 0);
	tm_op(RDOM_TEST_MEM_RELEASE, 0);
	tm_op(RDOM_TEST_MEM_RELEASE, 0);	/* double release */
	tm_op(RDOM_TEST_MEM_COMMIT, 0);		/* commit of a free token */
	ATF_CHECK_EQ(m0 + 2, misuse_count());
	CHECK_MEM(st_of(d), UNLIM, 0, 0, 0, 0);
}

/* ------------------------------------------------------------------ M6 --- */

static int
chk_m6(int nested)
{
	struct rdom_state st, pst;
	uint64_t pid_, cid;
	int rfd, p, c;

	rfd = root_fd();
	if (nested) {
		p = mkdom(rfd, "m6", &pid_);
		c = mkdom(p, "child", &cid);
		CK(tm_reserve(c, 0, 4096, NULL) == 0);
		tm_op(RDOM_TEST_MEM_COMMIT, 0);
		CK(retire(p, pid_) == 0);
		CK(close(c) == 0);
		CK(close(p) == 0);
		/* no handle, member or jail: only the token holds the pair */
		CK(child_listed(rfd, pid_, &pst));
		CK(pst.state == RDOM_STATE_RETIRED);
		CK(pst.children == 1);
		CK(pst.mem_committed == 4096);
		CK(pst.handles == 0 && pst.members == 0 && pst.charges == 0);
		tm_op(RDOM_TEST_MEM_RELEASE, 0);
		CK(!child_listed(rfd, pid_, &st));
	}
	/* a token pins its own domain, too, with every handle closed */
	p = mkdom(rfd, "m6b", &pid_);
	CK(tm_reserve(p, 1, 8, NULL) == 0);
	ST(p, UNLIM, 0, 8, 0, 1);
	CK(retire(p, pid_) == 0);
	CK(close(p) == 0);
	CK(child_listed(rfd, pid_, &pst));
	CK(pst.charges == 1 && pst.mem_reserved == 8);
	tm_op(RDOM_TEST_MEM_CANCEL, 1);
	CK(!child_listed(rfd, pid_, &st));
	return (0);
}

MEM_TC(m6_teardown);
ATF_TC_BODY(m6_teardown, tc)
{
	int r;

	need_driver();
	r = chk_m6(1);
	ATF_REQUIRE_EQ_MSG(0, r, "chk_m6 failed at line %d", r);
}

MEM_TC(r6_token_does_not_pin_domain);
ATF_TC_BODY(r6_token_does_not_pin_domain, tc)
{

	/* the kernel leaks the unpinned domain, so the late release is safe */
	red_case(RDOM_MUT_CHARGES_NOT_REFS, chk_m6, 0,
	    "child_listed(rfd, pid_, &pst)");
}

/* ----------------------------------------------------------- M7 / M8 --- */

/*
 * The reserver has read the limit and not yet charged; the limit is lowered
 * (it succeeds: nothing is charged); the reserver must see the new limit.
 */
static int
chk_m7(int unused __unused)
{
	struct rsv a;
	pthread_t t;
	int rfd, d, one = 1;

	rfd = root_fd();
	d = mkdom(rfd, "m7", NULL);
	CK(tm_limit(d, 1000) == 0);
	a = (struct rsv){ d, 0, 600, -1 };
	CK(sysctlbyname("debug.rdom.mem_before_cas_pause", NULL, NULL, &one,
	    sizeof(one)) == 0);
	CK(pthread_create(&t, NULL, rsv_thread, &a) == 0);
	CK(sysctl_wait("debug.rdom.mem_before_cas_pause_wait", 1) == 0);
	CK(tm_limit(d, 500) == 0);
	CK(sysctlbyname("debug.rdom.mem_before_cas_pause_release", NULL, NULL,
	    &one, sizeof(one)) == 0);
	CK(pthread_join(t, NULL) == 0);
	CK(a.rc == ENOMEM);
	ST(d, 500, 0, 0, 1, 0);
	CK(tm_state(0) == RDOM_CH_FREE);
	return (0);
}

MEM_TC(m7_limit_lowered_after_read);
ATF_TC_BODY(m7_limit_lowered_after_read, tc)
{
	int r;

	need_driver();
	r = chk_m7(0);
	ATF_REQUIRE_EQ_MSG(0, r, "chk_m7 failed at line %d", r);
}

MEM_TC(r7_no_validation_after_charge);
ATF_TC_BODY(r7_no_validation_after_charge, tc)
{

	red_case(RDOM_MUT_NO_VALIDATE, chk_m7, 0, "a.rc == ENOMEM");
}


/*
 * The reserver has charged and not yet validated: lowering the limit below
 * its charge is EBUSY (the setter sees the charge), and the reservation then
 * succeeds against the unchanged limit.
 */
static int
chk_m8(int unused __unused)
{
	struct rsv a;
	pthread_t t;
	int rfd, d, e500, e600, one = 1;

	rfd = root_fd();
	d = mkdom(rfd, "m8", NULL);
	CK(tm_limit(d, 1000) == 0);
	a = (struct rsv){ d, 0, 600, -1 };
	CK(sysctlbyname("debug.rdom.mem_after_cas_pause", NULL, NULL, &one,
	    sizeof(one)) == 0);
	CK(pthread_create(&t, NULL, rsv_thread, &a) == 0);
	CK(sysctl_wait("debug.rdom.mem_after_cas_pause_wait", 1) == 0);
	/*
	 * Both lowerings are made while the reserver is parked, and the reserver
	 * is let go and joined before anything is judged: a failed check must not
	 * leave it running into the repair.
	 */
	e500 = tm_limit(d, 500);
	e600 = tm_limit(d, 600);
	CK(sysctlbyname("debug.rdom.mem_after_cas_pause_release", NULL, NULL,
	    &one, sizeof(one)) == 0);
	CK(pthread_join(t, NULL) == 0);
	CK(e500 == EBUSY);
	CK(e600 == 0);
	CK(a.rc == 0);
	ST(d, 600, 0, 600, 0, 1);
	return (0);
}

MEM_TC(m8_limit_lowered_after_charge);
ATF_TC_BODY(m8_limit_lowered_after_charge, tc)
{
	int r;

	need_driver();
	r = chk_m8(0);
	ATF_REQUIRE_EQ_MSG(0, r, "chk_m8 failed at line %d", r);
}

MEM_TC(r8_setter_does_not_see_the_charge);
ATF_TC_BODY(r8_setter_does_not_see_the_charge, tc)
{

	red_case(RDOM_MUT_SETLIMIT_NOCHECK, chk_m8, 0, "e500 == EBUSY");
}

/*
 * Two reservations of one token at once: the second is refused as misuse at
 * the claim (it does not charge), the first charges exactly once.  The first
 * is parked between its limit read and its charge, so the claim has been made.
 */
static int
chk_m5b(int unused __unused)
{
	struct rsv a;
	pthread_t t;
	u_long m0, m1;
	int rfd, d, e2, one = 1;

	CK(set_uint("debug.rdom.mem_misuse_survive", 1) == 0);
	rfd = root_fd();
	d = mkdom(rfd, "m5b", NULL);
	m0 = misuse_count();
	a = (struct rsv){ d, 0, 300, -1 };
	CK(sysctlbyname("debug.rdom.mem_before_cas_pause", NULL, NULL, &one,
	    sizeof(one)) == 0);
	CK(pthread_create(&t, NULL, rsv_thread, &a) == 0);
	CK(sysctl_wait("debug.rdom.mem_before_cas_pause_wait", 1) == 0);
	e2 = tm_reserve(d, 0, 300, NULL);
	m1 = misuse_count();
	CK(sysctlbyname("debug.rdom.mem_before_cas_pause_release", NULL, NULL,
	    &one, sizeof(one)) == 0);
	CK(pthread_join(t, NULL) == 0);
	CK(e2 == EINVAL);
	CK(m1 == m0 + 1);
	CK(a.rc == 0);
	ST(d, UNLIM, 0, 300, 0, 1);
	tm_op(RDOM_TEST_MEM_CANCEL, 0);
	ST(d, UNLIM, 0, 0, 0, 0);
	return (0);
}

MEM_TC(m5b_racing_reserve_of_one_token);
ATF_TC_BODY(m5b_racing_reserve_of_one_token, tc)
{
	int r;

	need_driver();
	r = chk_m5b(0);
	/* a failed check can leave the reserver parked: let it go */
	repair_all();
	ATF_REQUIRE_EQ_MSG(0, r, "chk_m5b failed at line %d (%s)", r, ck_failed);
}
/* ----------------------------------------------------------------- M9b --- */

static void *
rel_thread(void *arg)
{
	struct rsv *a = arg;

	tm_op(RDOM_TEST_MEM_RELEASE, a->slot);
	return (NULL);
}

/*
 * Two releases of different tokens at once.  With the mutated subtract, the
 * first is parked inside its read-modify-write while the second completes, so
 * the first overwrites the second's subtract: a lost update.  Without the
 * mutation the point is never reached and the check just runs both.
 */
static int
chk_m9b(int mut)
{
	struct rsv a;
	pthread_t t;
	int rfd, d, one = 1;

	rfd = root_fd();
	d = mkdom(rfd, "m9b", NULL);
	CK(tm_reserve(d, 0, 100, NULL) == 0);
	CK(tm_reserve(d, 1, 50, NULL) == 0);
	tm_op(RDOM_TEST_MEM_COMMIT, 0);
	tm_op(RDOM_TEST_MEM_COMMIT, 1);
	a = (struct rsv){ d, 0, 0, 0 };
	if (mut)
		CK(sysctlbyname("debug.rdom.mem_rmw_pause", NULL, NULL, &one,
		    sizeof(one)) == 0);
	CK(pthread_create(&t, NULL, rel_thread, &a) == 0);
	if (mut)
		CK(sysctl_wait("debug.rdom.mem_rmw_pause_wait", 1) == 0);
	else
		CK(pthread_join(t, NULL) == 0);
	tm_op(RDOM_TEST_MEM_RELEASE, 1);
	if (mut) {
		CK(sysctlbyname("debug.rdom.mem_rmw_pause_release", NULL, NULL,
		    &one, sizeof(one)) == 0);
		CK(pthread_join(t, NULL) == 0);
	}
	ST(d, UNLIM, 0, 0, 0, 0);
	return (0);
}

MEM_TC(m9b_concurrent_release);
ATF_TC_BODY(m9b_concurrent_release, tc)
{
	int r;

	need_driver();
	r = chk_m9b(0);
	ATF_REQUIRE_EQ_MSG(0, r, "chk_m9b failed at line %d", r);
}

MEM_TC(r9_nonatomic_subtract);
ATF_TC_BODY(r9_nonatomic_subtract, tc)
{

	red_case(RDOM_MUT_NONATOMIC_SUB, chk_m9b, 1, "ST(d)");
}

/* ------------------------------------------------------------------ M9 --- */

#define	NT		8
#define	SLOTS_PER	64
#define	ITERS		20000
#define	NDOMS		3

static int stress_fd[NDOMS];		/* pod, c1, c2 */
static atomic_int stress_stop;
static atomic_int stress_bad;
static atomic_int stress_lowered, stress_refused;	/* flipper's lowerings */

struct worker {
	pthread_t	thr;
	u_int		id;
	/* what this thread holds: state, domain, bytes, per slot */
	u_int		state[SLOTS_PER];
	int		dom[SLOTS_PER];
	uint64_t	bytes[SLOTS_PER];
	uint64_t	seed;
};

static uint32_t
rnd(struct worker *w)
{

	w->seed = w->seed * 6364136223846793005ULL + 1442695040888963407ULL;
	return (w->seed >> 33);
}

static void *
stress_worker(void *arg)
{
	struct worker *w = arg;
	struct rdom_test_mem r;
	u_int i, s;
	int e;

	for (i = 0; i < ITERS; i++) {
		s = rnd(w) % SLOTS_PER;
		switch (w->state[s]) {
		case RDOM_CH_FREE:
			w->dom[s] = rnd(w) % NDOMS;
			w->bytes[s] = 1 + rnd(w) % 65536;
			e = tm_reserve(stress_fd[w->dom[s]],
			    w->id * SLOTS_PER + s, w->bytes[s], &r);
			if (e == 0) {
				w->state[s] = RDOM_CH_RESERVED;
				/* a success never exceeded the limit it saw */
				if (r.after > r.limit)
					atomic_fetch_add(&stress_bad, 1);
			} else if (e != ENOMEM)
				atomic_fetch_add(&stress_bad, 1);
			break;
		case RDOM_CH_RESERVED:
			if ((rnd(w) & 3) == 0) {
				tm_op(RDOM_TEST_MEM_CANCEL, w->id * SLOTS_PER + s);
				w->state[s] = RDOM_CH_FREE;
			} else {
				tm_op(RDOM_TEST_MEM_COMMIT, w->id * SLOTS_PER + s);
				w->state[s] = RDOM_CH_COMMITTED;
			}
			break;
		default:
			tm_op(RDOM_TEST_MEM_RELEASE, w->id * SLOTS_PER + s);
			w->state[s] = RDOM_CH_FREE;
			break;
		}
	}
	return (NULL);
}

/* Flip the pod's limit between two values while the workers run. */
static void *
stress_flipper(void *arg)
{
	uint64_t hi = (uint64_t)(uintptr_t)arg, lo = hi / 2;
	u_int n = 0;

	int e;

	while (atomic_load(&stress_stop) == 0) {
		e = tm_limit(stress_fd[0], (n++ & 1) ? lo : hi);
		atomic_fetch_add(e == 0 ? &stress_lowered : &stress_refused, 1);
		e = tm_limit(stress_fd[1], (n & 1) ? hi / 4 : hi / 3);
		atomic_fetch_add(e == 0 ? &stress_lowered : &stress_refused, 1);
	}
	return (NULL);
}

MEM_TC(m9_stress);
ATF_TC_BODY(m9_stress, tc)
{
	static struct worker w[NT];
	pthread_t flip;
	struct rdom_state st[NDOMS];
	uint64_t sum[NDOMS], held;
	uint64_t hi = 3 * 1024 * 1024;
	u_int i, s;
	int rfd;

	need_driver();
	rfd = root_fd();
	stress_fd[0] = mkdom(rfd, "m9", NULL);
	stress_fd[1] = mkdom(stress_fd[0], "c1", NULL);
	stress_fd[2] = mkdom(stress_fd[0], "c2", NULL);
	ATF_REQUIRE_EQ(0, tm_limit(stress_fd[0], hi));
	atomic_store(&stress_stop, 0);
	atomic_store(&stress_bad, 0);
	atomic_store(&stress_lowered, 0);
	atomic_store(&stress_refused, 0);
	ATF_REQUIRE_EQ(0, pthread_create(&flip, NULL, stress_flipper,
	    (void *)(uintptr_t)hi));
	for (i = 0; i < NT; i++) {
		w[i].id = i;
		w[i].seed = 0x9e3779b97f4a7c15ULL * (i + 1);
		ATF_REQUIRE_EQ(0, pthread_create(&w[i].thr, NULL, stress_worker,
		    &w[i]));
	}
	for (i = 0; i < NT; i++)
		ATF_REQUIRE_EQ(0, pthread_join(w[i].thr, NULL));
	atomic_store(&stress_stop, 1);
	ATF_REQUIRE_EQ(0, pthread_join(flip, NULL));
	ATF_CHECK_EQ(0, atomic_load(&stress_bad));
	/*
	 * Report how often the guarded window was entered: limit changes that
	 * took, limit changes refused with EBUSY (usage above the new limit, or
	 * a transient charge of a reserver that was about to back out), and the
	 * reservations the limits refused.
	 */
	dprintf(STDERR_FILENO, "m9: %d limit changes took, %d refused (EBUSY); "
	    "failcnt pod %ju c1 %ju c2 %ju\n", atomic_load(&stress_lowered),
	    atomic_load(&stress_refused), (uintmax_t)st_of(stress_fd[0]).mem_failcnt,
	    (uintmax_t)st_of(stress_fd[1]).mem_failcnt,
	    (uintmax_t)st_of(stress_fd[2]).mem_failcnt);
	ATF_CHECK_MSG(atomic_load(&stress_lowered) > 0, "no limit change took");
	/* conservation: the counters are the sum of what the threads hold */
	memset(sum, 0, sizeof(sum));
	for (i = 0; i < NT; i++)
		for (s = 0; s < SLOTS_PER; s++) {
			if (w[i].state[s] == RDOM_CH_FREE)
				continue;
			sum[w[i].dom[s]] += w[i].bytes[s];
		}
	for (i = 0; i < NDOMS; i++)
		st[i] = st_of(stress_fd[i]);
	held = sum[0] + sum[1] + sum[2];
	ATF_CHECK_EQ_MSG(held, st[0].mem_committed + st[0].mem_reserved,
	    "pod %ju+%ju vs held %ju", (uintmax_t)st[0].mem_committed,
	    (uintmax_t)st[0].mem_reserved, (uintmax_t)held);
	for (i = 1; i < NDOMS; i++)
		ATF_CHECK_EQ_MSG(sum[i], st[i].mem_committed + st[i].mem_reserved,
		    "child %u %ju+%ju vs held %ju", i,
		    (uintmax_t)st[i].mem_committed,
		    (uintmax_t)st[i].mem_reserved, (uintmax_t)sum[i]);
	/*
	 * Every limit that is in force was set by a lowering that saw the usage
	 * under it, and a reservation validates against the limit after it
	 * charges: at quiescence no domain, parent or child, holds more than its
	 * limit.
	 */
	for (i = 0; i < NDOMS; i++)
		ATF_CHECK_MSG(st[i].mem_committed + st[i].mem_reserved <=
		    st[i].mem_limit, "domain %u holds %ju+%ju over its limit "
		    "%ju", i, (uintmax_t)st[i].mem_committed,
		    (uintmax_t)st[i].mem_reserved, (uintmax_t)st[i].mem_limit);
	/* and a drain leaves nothing, anywhere */
	{
		struct rdom_test_mem r;

		memset(&r, 0, sizeof(r));
		r.op = RDOM_TEST_MEM_DRAIN;
		ATF_REQUIRE_EQ(0, tm(&r));
	}
	for (i = 0; i < NDOMS; i++) {
		st[i] = st_of(stress_fd[i]);
		ATF_CHECK_EQ(0, (long)st[i].mem_committed);
		ATF_CHECK_EQ(0, (long)st[i].mem_reserved);
		ATF_CHECK_EQ(0, (long)st[i].charges);
	}
}

/* ----------------------------------------------------------- M10 / M11 --- */

/* Every counter is untouched by a member's memory, fork and exec. */
static void
no_policy_checks(int d)
{
	struct rdom_policy p;
	struct rdom_state st;
	size_t len;
	uint64_t feat;
	char *m;
	pid_t pid;
	int status;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (rjoin(d) != 0)
			_exit(1);
		m = mmap(NULL, 32 << 20, PROT_READ | PROT_WRITE,
		    MAP_ANON | MAP_PRIVATE, -1, 0);
		if (m == MAP_FAILED)
			_exit(2);
		memset(m, 0xa5, 32 << 20);
		if (fork() == 0) {
			execl("/usr/bin/true", "true", (char *)NULL);
			_exit(3);
		}
		(void)wait(&status);
		/* hold the domain while the parent looks */
		(void)raise(SIGSTOP);
		_exit(0);
	}
	(void)waitpid(pid, &status, WUNTRACED);
	ATF_REQUIRE(WIFSTOPPED(status));
	st = st_of(d);
	ATF_CHECK_EQ(1, (long)st.members);
	/*
	 * Slice E4a-1a changed this pin (it read 0 before the VM charged
	 * anything): the pages of the 32 MiB the member made after it joined
	 * are charged to its domain, and the objects pin it.  It now pins that
	 * the counters count without a limit (none set, none refused); that a
	 * limit is enforced is pinned by rdom_mem_vm_test (p1, rp1), not here.
	 */
	ATF_CHECK_EQ(UNLIM, st.mem_limit);
	ATF_CHECK_MSG(st.mem_committed >= (32 << 20),
	    "committed %ju: the member's pages are not charged",
	    (uintmax_t)st.mem_committed);
	ATF_CHECK_EQ(st.mem_committed, st.mem_counted);
	ATF_CHECK_EQ(0, (long)st.mem_failcnt);
	ATF_CHECK_EQ(0, (long)st.mem_reserved);
	ATF_CHECK(st.charges > 0);
	(void)kill(pid, SIGCONT);
	(void)waitpid(pid, &status, 0);
	/* Everything is given back when the member is gone. */
	CHECK_MEM(st_of(d), UNLIM, 0, 0, 0, 0);
	/* the production knob is still refused, and says no enforcement */
	memset(&p, 0, sizeof(p));
	p.version = RDOM_VERSION;
	p.size = sizeof(p);
	p.fd = d;
	p.knob = RDOM_KNOB_MEMORY;
	p.value = 1 << 20;
	ATF_CHECK_EQ(-1, ioctl(ctl, RDOM_POLICY, &p));
	ATF_CHECK_EQ(EOPNOTSUPP, errno);
	/* only the CPU quota is enforced (E2): the memory bit stays clear */
	ATF_CHECK_EQ(RDOM_CAPS_NOW, (long)st_of(d).capabilities);
	len = sizeof(feat);
	ATF_REQUIRE_EQ(0, sysctlbyname("kern.rdom.features", &feat, &len, NULL,
	    0));
	ATF_CHECK_EQ(RDOM_CAPS_NOW, (long)feat);
	CHECK_MEM(st_of(d), UNLIM, 0, 0, 0, 0);
	/* nothing uses the counted interface (E4-0): its numbers stay 0 */
	ATF_CHECK_EQ(0, (long)st_of(d).mem_counted);
	ATF_CHECK_EQ(0, (long)st_of(d).mem_overcommit);
}

MEM_TC(m10_no_policy_pin);
ATF_TC_BODY(m10_no_policy_pin, tc)
{
	int rfd, d;

	ctl_open();
	rfd = root_fd();
	d = mkdom(rfd, "m10", NULL);
	no_policy_checks(d);
	/* the root domain reads the same */
	CHECK_MEM(st_of(rfd), UNLIM, 0, 0, 0, 0);
}

MEM_TC(m11_production_kernel);
ATF_TC_BODY(m11_production_kernel, tc)
{
	struct rdom_test_mem r;
	size_t len;
	u_long oc;
	u_int v;
	int rfd, d;

	ctl_open();
	len = sizeof(v);
	if (sysctlbyname("debug.rdom.mem_misuse_survive", &v, &len, NULL, 0) == 0)
		atf_tc_skip("DEFERRED_PRODUCTION_KERNEL_TIER: a test kernel; the cases "
		    "for a kernel without RDOM_FAULT_INJECTION run on GENERIC");
	rfd = root_fd();
	d = mkdom(rfd, "m11", NULL);
	memset(&r, 0, sizeof(r));
	r.op = RDOM_TEST_MEM_STATE;
	ATF_CHECK_EQ(-1, ioctl(ctl, RDOM_TEST_MEM, &r));
	ATF_CHECK_EQ(ENOTTY, errno);
	no_policy_checks(d);
	len = sizeof(v);
	ATF_CHECK_EQ(-1, sysctlbyname("debug.rdom.mem_before_cas_pause", &v,
	    &len, NULL, 0));
	/* the misuse counter is production-visible; so is the overcommit one */
	ATF_CHECK_EQ(0, (long)misuse_count());
	len = sizeof(oc);
	ATF_REQUIRE_EQ(0, sysctlbyname("kern.rdom.mem_overcommit", &oc, &len,
	    NULL, 0));
	ATF_CHECK_EQ(0, (long)oc);
}

/* ----------------------------------------------------------------- M12 --- */

/*
 * The debug-kernel gate: a double release panics an INVARIANTS kernel.  This
 * case ends the guest, so it runs only when asked
 * (KYUA_VARS test_suites.FreeBSD.rdom_mem_panic=1) in a stage of its own and
 * the verdict is the panic text in the serial log.
 */
MEM_TC(m12_double_release_panics);
ATF_TC_BODY(m12_double_release_panics, tc)
{
	int rfd, d;

	if (!atf_tc_has_config_var(tc, "rdom_mem_panic"))
		atf_tc_skip("DEFERRED_PANIC_RUN: ends the guest; run with "
		    "KYUA_VARS=test_suites.FreeBSD.rdom_mem_panic=1");
	need_driver();
	ATF_REQUIRE_EQ(0, set_uint("debug.rdom.mem_misuse_survive", 0));
	rfd = root_fd();
	d = mkdom(rfd, "m12", NULL);
	ATF_REQUIRE_EQ(0, tm_reserve(d, 0, 100, NULL));
	tm_op(RDOM_TEST_MEM_COMMIT, 0);
	tm_op(RDOM_TEST_MEM_RELEASE, 0);
	tm_op(RDOM_TEST_MEM_RELEASE, 0);
	atf_tc_fail("the double release did not panic (not an INVARIANTS "
	    "kernel, or the check is missing)");
}

/* ------------------------------------------------------- E4-0: counted --- */

/*
 * Counted charges (slice E4-0; design rdom-e1-memory-counter.md section 11).
 * The driver's owners are pins with a tally of the bytes each holds (the books
 * a vm_object would keep); the cases pin the arithmetic, the exact limit, the
 * hierarchy, conservation (committed = counted + committed tokens + the
 * children's committed), misuse, the forced charge, the Dekker order with a
 * limit change, and the pin's hold on a retired domain.  The "rc" cases are the
 * red twins: the same check with one counter check turned off must fail.
 */
static int
own(u_int op, u_int slot, int fd, uint64_t bytes, uint64_t flags,
    struct rdom_test_mem *out)
{
	struct rdom_test_mem r;
	int e;

	memset(&r, 0, sizeof(r));
	r.op = op;
	r.slot = slot;
	r.fd = fd;
	r.bytes = bytes;
	r.flags = flags;
	e = tm(&r);
	if (out != NULL)
		*out = r;
	return (e);
}

#define	OWN_PIN(slot, fd)	own(RDOM_TEST_MEM_OWN_PIN, (slot), (fd), 0, 0, NULL)
#define	OWN_UNPIN(slot)		own(RDOM_TEST_MEM_OWN_UNPIN, (slot), -1, 0, 0, NULL)
#define	OWN_ADD(slot, n, out)	own(RDOM_TEST_MEM_OWN_ADD, (slot), -1, (n), 0, (out))
#define	OWN_FORCE(slot, n)	own(RDOM_TEST_MEM_OWN_FORCE, (slot), -1, (n), 0, NULL)
#define	OWN_SUB(slot, n)	own(RDOM_TEST_MEM_OWN_SUB, (slot), -1, (n), 0, NULL)
#define	OWN_SUB_ALL(slot)	own(RDOM_TEST_MEM_OWN_SUB_ALL, (slot), -1, 0, 0, NULL)
#define	OWN_FORGET(slot)	own(RDOM_TEST_MEM_OWN_FORGET, (slot), -1, 0, 0, NULL)

static uint64_t
own_held(u_int slot)
{
	struct rdom_test_mem r;

	ATF_REQUIRE_EQ(0, own(RDOM_TEST_MEM_OWN_STATE, slot, -1, 0, 0, &r));
	return (r.bytes);
}

static u_long
overcommit_count(void)
{
	u_long v;
	size_t len = sizeof(v);

	ATF_REQUIRE_MSG(sysctlbyname("kern.rdom.mem_overcommit", &v, &len, NULL,
	    0) == 0, "kern.rdom.mem_overcommit: %s", strerror(errno));
	return (v);
}

/* The counted total and the overcommit count of one domain. */
static int
stc_chk(int fd, uint64_t counted, uint64_t over, int line)
{
	struct rdom_state s;

	if (info(fd, &s) != 0)
		return (line);
	if (s.mem_counted != counted || s.mem_overcommit != over) {
		dprintf(STDERR_FILENO, "counted, line %d: counted %ju overcommit "
		    "%ju; wanted %ju %ju\n", line, (uintmax_t)s.mem_counted,
		    (uintmax_t)s.mem_overcommit, (uintmax_t)counted,
		    (uintmax_t)over);
		return (line);
	}
	return (0);
}
#define	STC(fd, c, o) do {						\
	int e_ = stc_chk((fd), (c), (o), __LINE__);			\
	if (e_ != 0) {							\
		ck_failed = "STC(" #fd ")";				\
		return (e_);						\
	}								\
} while (0)

/*
 * Conservation of one parent and its two children: committed(d) = counted(d)
 * + the committed tokens on d + the children's committed, nothing reserved.
 * tp, t1, t2 are the committed token bytes the case holds on the three.
 */
static int
cons_chk(int pod, int c1, int c2, uint64_t tp, uint64_t t1, uint64_t t2,
    int line)
{
	struct rdom_state p, a, b;

	if (info(pod, &p) != 0 || info(c1, &a) != 0 || info(c2, &b) != 0)
		return (line);
	if (a.mem_committed != a.mem_counted + t1 ||
	    b.mem_committed != b.mem_counted + t2 ||
	    p.mem_committed != p.mem_counted + tp + a.mem_committed +
	    b.mem_committed || p.mem_reserved != 0 || a.mem_reserved != 0 ||
	    b.mem_reserved != 0) {
		dprintf(STDERR_FILENO, "conservation, line %d: pod %ju/%ju c1 "
		    "%ju/%ju c2 %ju/%ju (committed/counted), tokens %ju %ju %ju\n",
		    line, (uintmax_t)p.mem_committed, (uintmax_t)p.mem_counted,
		    (uintmax_t)a.mem_committed, (uintmax_t)a.mem_counted,
		    (uintmax_t)b.mem_committed, (uintmax_t)b.mem_counted,
		    (uintmax_t)tp, (uintmax_t)t1, (uintmax_t)t2);
		return (line);
	}
	return (0);
}
#define	CONS(p, a, b, tp, t1, t2) do {					\
	int e_ = cons_chk((p), (a), (b), (tp), (t1), (t2), __LINE__);	\
	if (e_ != 0) {							\
		ck_failed = "CONS(" #p ")";				\
		return (e_);						\
	}								\
} while (0)

/* ----------------------------------------------------------------- C1 --- */

static int
chk_c1(int unused __unused)
{
	struct rdom_test_mem r;
	int rfd, d;

	rfd = root_fd();
	d = mkdom(rfd, "c1", NULL);
	CK(OWN_PIN(0, d) == 0);
	/* the pin counts as a pin on the domain and nothing else */
	ST(d, UNLIM, 0, 0, 0, 1);
	STC(d, 0, 0);
	CK(OWN_ADD(0, 100, &r) == 0);
	CK(r.after == 100 && r.limit == UNLIM);
	ST(d, UNLIM, 100, 0, 0, 1);
	STC(d, 100, 0);
	CK(OWN_ADD(0, 50, NULL) == 0);
	ST(d, UNLIM, 150, 0, 0, 1);
	/* a token and a counted charge are one usage */
	CK(tm_reserve(d, 0, 25, NULL) == 0);
	ST(d, UNLIM, 150, 25, 0, 2);
	tm_op(RDOM_TEST_MEM_COMMIT, 0);
	ST(d, UNLIM, 175, 0, 0, 2);
	STC(d, 150, 0);
	CK(OWN_SUB(0, 100) == 0);
	ST(d, UNLIM, 75, 0, 0, 2);
	STC(d, 50, 0);
	CK(own_held(0) == 50);
	/* an owner that still holds bytes cannot drop its pin (driver rule) */
	CK(OWN_UNPIN(0) == EBUSY);
	CK(OWN_SUB_ALL(0) == 0);
	STC(d, 0, 0);
	ST(d, UNLIM, 25, 0, 0, 2);
	CK(OWN_UNPIN(0) == 0);
	ST(d, UNLIM, 25, 0, 0, 1);
	tm_op(RDOM_TEST_MEM_RELEASE, 0);
	ST(d, UNLIM, 0, 0, 0, 0);
	/* the root domain is not charged: it takes no pin */
	CK(OWN_PIN(1, rfd) == ENXIO);
	CK(OWN_ADD(1, 4096, NULL) == ENXIO);
	ST(rfd, UNLIM, 0, 0, 0, 0);
	return (0);
}

MEM_TC(c1_counted_arithmetic);
ATF_TC_BODY(c1_counted_arithmetic, tc)
{
	int r;

	need_driver();
	r = chk_c1(0);
	ATF_REQUIRE_EQ_MSG(0, r, "chk_c1 failed at line %d (%s)", r, ck_failed);
}

/* ----------------------------------------------------------------- C2 --- */

static int
chk_c2(int unused __unused)
{
	struct rdom_test_mem r;
	uint64_t i;
	int rfd, d;

	rfd = root_fd();
	d = mkdom(rfd, "c2", NULL);
	CK(tm_limit(d, 1000) == 0);
	CK(OWN_PIN(0, d) == 0);
	CK(OWN_ADD(0, 600, NULL) == 0);
	CK(tm_reserve(d, 0, 400, NULL) == 0);
	/* the limit is shared: exactly full, so one byte more is refused */
	CK(OWN_ADD(0, 1, NULL) == ENOMEM);
	CK(tm_reserve(d, 1, 1, NULL) == ENOMEM);
	ST(d, 1000, 600, 400, 2, 2);
	STC(d, 600, 0);
	CK(own_held(0) == 600);
	/* zero and oversized are EINVAL, not a refusal */
	CK(OWN_ADD(0, 0, NULL) == EINVAL);
	CK(OWN_ADD(0, RDOM_MEM_MAX + 1, NULL) == EINVAL);
	ST(d, 1000, 600, 400, 2, 2);
	tm_op(RDOM_TEST_MEM_CANCEL, 0);
	CK(OWN_ADD(0, 400, &r) == 0);
	CK(r.after == 1000);
	CK(OWN_ADD(0, 1, NULL) == ENOMEM);
	ST(d, 1000, 1000, 0, 3, 1);
	CK(OWN_SUB(0, 1) == 0);
	CK(OWN_ADD(0, 1, NULL) == 0);
	CK(OWN_ADD(0, 1, NULL) == ENOMEM);
	CK(OWN_SUB_ALL(0) == 0);
	ST(d, 1000, 0, 0, 4, 1);
	/* page units: the limit of ten pages takes ten, and not an eleventh */
	CK(tm_limit(d, 10 * 4096) == 0);
	for (i = 0; i < 10; i++)
		CK(OWN_ADD(0, 4096, NULL) == 0);
	CK(OWN_ADD(0, 4096, NULL) == ENOMEM);
	STC(d, 10 * 4096, 0);
	CK(OWN_SUB_ALL(0) == 0);
	/* a request that would wrap the sum is refused, not accepted */
	CK(tm_limit(d, UNLIM) == 0);
	CK(OWN_ADD(0, 10, NULL) == 0);
	CK(OWN_ADD(0, RDOM_MEM_MAX, NULL) == ENOMEM);
	CK(OWN_ADD(0, RDOM_MEM_MAX - 10, NULL) == 0);
	STC(d, RDOM_MEM_MAX, 0);
	CK(OWN_SUB_ALL(0) == 0);
	STC(d, 0, 0);
	return (0);
}

MEM_TC(c2_counted_limit_exact);
ATF_TC_BODY(c2_counted_limit_exact, tc)
{
	int r;

	need_driver();
	r = chk_c2(0);
	ATF_REQUIRE_EQ_MSG(0, r, "chk_c2 failed at line %d (%s)", r, ck_failed);
}

MEM_TC(rc2_counted_add_ignores_limit);
ATF_TC_BODY(rc2_counted_add_ignores_limit, tc)
{

	red_case(RDOM_MUT_ADD_NO_LIMIT, chk_c2, 0, "OWN_ADD(0, 1, NULL) == ENOMEM");
}

/* ----------------------------------------------------------------- C3 --- */

/*
 * A tree: the counted charge of a child is in its parents too, a refusal at
 * any level leaves nothing at any level, and conservation holds throughout.
 */
static int
chk_c3(int unused __unused)
{
	int rfd, pod, c1, c2;

	rfd = root_fd();
	pod = mkdom(rfd, "c3", NULL);
	c1 = mkdom(pod, "c1", NULL);
	c2 = mkdom(pod, "c2", NULL);
	CK(OWN_PIN(0, pod) == 0);
	CK(OWN_PIN(1, c1) == 0);
	CK(OWN_PIN(2, c2) == 0);
	CK(OWN_ADD(0, 100, NULL) == 0);
	CK(OWN_ADD(1, 200, NULL) == 0);
	CK(OWN_ADD(2, 300, NULL) == 0);
	CK(tm_reserve(c1, 0, 64, NULL) == 0);
	tm_op(RDOM_TEST_MEM_COMMIT, 0);
	CONS(pod, c1, c2, 0, 64, 0);
	STC(pod, 100, 0);
	STC(c1, 200, 0);
	STC(c2, 300, 0);
	ST(pod, UNLIM, 664, 0, 0, 1);
	/* the pod refuses a child's charge; nothing is left anywhere */
	CK(tm_limit(pod, 700) == 0);
	CK(OWN_ADD(2, 37, NULL) == ENOMEM);
	ST(pod, 700, 664, 0, 1, 1);
	ST(c2, UNLIM, 300, 0, 0, 1);
	CONS(pod, c1, c2, 0, 64, 0);
	CK(OWN_ADD(2, 36, NULL) == 0);
	ST(pod, 700, 700, 0, 1, 1);
	CONS(pod, c1, c2, 0, 64, 0);
	/* the child refuses first; the pod's count of it is untouched */
	CK(OWN_SUB(2, 36) == 0);
	CK(tm_limit(c1, 300) == 0);
	CK(OWN_ADD(1, 37, NULL) == ENOMEM);
	ST(c1, 300, 264, 0, 1, 2);
	ST(pod, 700, 664, 0, 1, 1);
	CONS(pod, c1, c2, 0, 64, 0);
	/* subtract propagates up the same chain */
	CK(OWN_SUB(1, 100) == 0);
	ST(pod, 700, 564, 0, 1, 1);
	CONS(pod, c1, c2, 0, 64, 0);
	CK(own_held(0) + own_held(1) + own_held(2) == 100 + 100 + 300);
	/* the pod cannot be lowered below what its children hold */
	CK(tm_limit(pod, 563) == EBUSY);
	tm_op(RDOM_TEST_MEM_RELEASE, 0);
	CK(OWN_SUB_ALL(0) == 0);
	CK(OWN_SUB_ALL(1) == 0);
	CK(OWN_SUB_ALL(2) == 0);
	CONS(pod, c1, c2, 0, 0, 0);
	ST(pod, 700, 0, 0, 1, 1);
	ST(c1, 300, 0, 0, 1, 1);
	return (0);
}

MEM_TC(c3_counted_hierarchy);
ATF_TC_BODY(c3_counted_hierarchy, tc)
{
	int r;

	need_driver();
	r = chk_c3(0);
	ATF_REQUIRE_EQ_MSG(0, r, "chk_c3 failed at line %d (%s)", r, ck_failed);
}

MEM_TC(rc3_counted_stops_at_the_domain);
ATF_TC_BODY(rc3_counted_stops_at_the_domain, tc)
{

	red_case(RDOM_MUT_COUNTED_NO_ANCESTORS, chk_c3, 0, "CONS(pod)");
}

/* ----------------------------------------------------------------- C4 --- */

/*
 * Misuse.  A subtract of 0, or of more than the domain's own counted total, is
 * counted and changes nothing, at any level.  The domain cannot tell owners
 * apart: one that subtracts more than it holds is caught only when the sum of
 * every owner's charges is under it.
 */
static int
chk_c4(int unused __unused)
{
	struct rdom_state st;
	u_long m0;
	int rfd, pod, c1;

	CK(set_uint("debug.rdom.mem_misuse_survive", 1) == 0);
	rfd = root_fd();
	pod = mkdom(rfd, "c4", NULL);
	c1 = mkdom(pod, "c1", NULL);
	CK(OWN_PIN(0, c1) == 0);
	CK(OWN_PIN(1, c1) == 0);
	CK(OWN_ADD(0, 100, NULL) == 0);
	m0 = misuse_count();
	CK(OWN_SUB(0, 101) == EINVAL);
	CK(misuse_count() == m0 + 1);
	CK(OWN_SUB(0, 0) == EINVAL);
	CK(misuse_count() == m0 + 2);
	/* nothing moved, at the domain or above it */
	ST(c1, UNLIM, 100, 0, 0, 2);
	ST(pod, UNLIM, 100, 0, 0, 0);
	STC(c1, 100, 0);
	CK(own_held(0) == 100);
	CK(OWN_SUB(0, 100) == 0);
	CK(misuse_count() == m0 + 2);
	ST(pod, UNLIM, 0, 0, 0, 0);
	/*
	 * Two owners on one domain: A holds 100 and B 50.  A subtracts 120, more
	 * than it holds: the domain has 150 counted and cannot know.  Then B's
	 * own subtract of 50 is more than the 30 left: that one is caught.
	 */
	CK(OWN_ADD(0, 100, NULL) == 0);
	CK(OWN_ADD(1, 50, NULL) == 0);
	CK(OWN_SUB(0, 120) == 0);
	STC(c1, 30, 0);
	CK(OWN_SUB(1, 50) == EINVAL);
	CK(misuse_count() == m0 + 3);
	STC(c1, 30, 0);
	CK(OWN_SUB(1, 30) == 0);
	STC(c1, 0, 0);
	ST(pod, UNLIM, 0, 0, 0, 0);
	/* the books of both owners are wrong now: that is the test's doing */
	CK(OWN_FORGET(0) == 0);
	CK(OWN_FORGET(1) == 0);
	CK(info(c1, &st) == 0 && st.mem_counted == 0);
	return (0);
}

MEM_TC(c4_counted_misuse);
ATF_TC_BODY(c4_counted_misuse, tc)
{
	int r;

	need_driver();
	r = chk_c4(0);
	ATF_REQUIRE_EQ_MSG(0, r, "chk_c4 failed at line %d (%s)", r, ck_failed);
}

MEM_TC(rc4_over_subtract_goes_through);
ATF_TC_BODY(rc4_over_subtract_goes_through, tc)
{

	red_case(RDOM_MUT_SUB_NO_UNDERFLOW, chk_c4, 0, "OWN_SUB(0, 101) == EINVAL");
}

/*
 * The debug-kernel gate for the counted interface: an over-subtract panics an
 * INVARIANTS kernel.  Ends the guest, so it runs only when asked, like M12.
 */
MEM_TC(c4b_over_subtract_panics);
ATF_TC_BODY(c4b_over_subtract_panics, tc)
{
	int rfd, d;

	if (!atf_tc_has_config_var(tc, "rdom_mem_panic"))
		atf_tc_skip("DEFERRED_PANIC_RUN: ends the guest; run with "
		    "KYUA_VARS=test_suites.FreeBSD.rdom_mem_panic=1");
	need_driver();
	ATF_REQUIRE_EQ(0, set_uint("debug.rdom.mem_misuse_survive", 0));
	rfd = root_fd();
	d = mkdom(rfd, "c4b", NULL);
	ATF_REQUIRE_EQ(0, OWN_PIN(0, d));
	ATF_REQUIRE_EQ(0, OWN_ADD(0, 100, NULL));
	(void)OWN_SUB(0, 101);
	atf_tc_fail("the over-subtract did not panic (not an INVARIANTS "
	    "kernel, or the check is missing)");
}

/*
 * The production path of the counted misuse: no INVARIANTS and no survive
 * knob, so the over-subtract and the subtract of nothing are counted, logged
 * and ignored, and nothing at any level moves.
 */
MEM_TC(c4c_production_counted_misuse);
ATF_TC_BODY(c4c_production_counted_misuse, tc)
{
	u_long m0;
	int rfd, pod, c1;

	need_driver();
	if (kernel_has_invariants())
		atf_tc_skip("DEFERRED_PRODUCTION_KERNEL_TIER: the misuse path "
		    "without a panic needs a kernel without INVARIANTS and with "
		    "the test driver (a GENERIC-TEST without std.debug)");
	ATF_REQUIRE_EQ(0, set_uint("debug.rdom.mem_misuse_survive", 0));
	rfd = root_fd();
	pod = mkdom(rfd, "c4c", NULL);
	c1 = mkdom(pod, "c1", NULL);
	ATF_REQUIRE_EQ(0, OWN_PIN(0, c1));
	ATF_REQUIRE_EQ(0, OWN_ADD(0, 100, NULL));
	m0 = misuse_count();
	ATF_CHECK_EQ(EINVAL, OWN_SUB(0, 101));
	ATF_CHECK_EQ(EINVAL, OWN_SUB(0, 0));
	ATF_CHECK_EQ(m0 + 2, misuse_count());
	CHECK_MEM(st_of(c1), UNLIM, 100, 0, 0, 1);
	CHECK_MEM(st_of(pod), UNLIM, 100, 0, 0, 0);
	ATF_CHECK_EQ(100, (long)own_held(0));
	ATF_CHECK_EQ(0, OWN_SUB(0, 100));
	CHECK_MEM(st_of(pod), UNLIM, 0, 0, 0, 0);
}

/*
 * An owner that unpins with bytes still held (its own bug) leaves them
 * charged in every ancestor.  The reclaim of the domain returns them, counts
 * a misuse and logs; with INVARIANTS the reclaim assertion fires first, so
 * only a kernel without it runs this.
 */
MEM_TC(c4d_unpin_with_bytes_returns_them_to_the_ancestors);
ATF_TC_BODY(c4d_unpin_with_bytes_returns_them_to_the_ancestors, tc)
{
	struct rdom_state st;
	uint64_t cid;
	u_long m0;
	int rfd, pod, c1;

	need_driver();
	if (kernel_has_invariants())
		atf_tc_skip("DEFERRED_PRODUCTION_KERNEL_TIER: the reclaim of a "
		    "domain with bytes held panics a kernel with INVARIANTS");
	ATF_REQUIRE_EQ(0, set_uint("debug.rdom.mem_misuse_survive", 0));
	rfd = root_fd();
	pod = mkdom(rfd, "c4d", NULL);
	c1 = mkdom(pod, "c1", &cid);
	ATF_REQUIRE_EQ(0, OWN_PIN(0, c1));
	ATF_REQUIRE_EQ(0, OWN_ADD(0, 4096, NULL));
	CHECK_MEM(st_of(pod), UNLIM, 4096, 0, 0, 0);
	ATF_REQUIRE_EQ(0, retire(c1, cid));
	ATF_REQUIRE_EQ(0, close(c1));
	ATF_REQUIRE(child_listed(pod, cid, &st));
	m0 = misuse_count();
	ATF_REQUIRE_EQ(0, own(RDOM_TEST_MEM_OWN_UNPIN, 0, -1, 0,
	    RDOM_TEST_F_LEAK, NULL));
	ATF_CHECK(!child_listed(pod, cid, &st));
	ATF_CHECK_EQ(m0 + 1, misuse_count());
	CHECK_MEM(st_of(pod), UNLIM, 0, 0, 0, 0);
}


/* ----------------------------------------------------------------- C5 --- */

/*
 * A forced charge cannot be refused and is counted where it ends above a
 * limit.  It is not a refusal (failcnt stays), a lowering below it is EBUSY, a
 * raise that stays under the usage is accepted, and every new charge is
 * refused until the usage is back under the limit.
 */
static int
chk_c5(int unused __unused)
{
	u_long oc0;
	int rfd, d, pod, ch, free_;

	rfd = root_fd();
	d = mkdom(rfd, "c5", NULL);
	CK(tm_limit(d, 1000) == 0);
	CK(OWN_PIN(0, d) == 0);
	CK(OWN_ADD(0, 900, NULL) == 0);
	oc0 = overcommit_count();
	/* under the limit a forced charge is an ordinary one */
	CK(OWN_FORCE(0, 50) == 0);
	STC(d, 950, 0);
	CK(overcommit_count() == oc0);
	CK(OWN_FORCE(0, 300) == 0);
	STC(d, 1250, 1);
	CK(overcommit_count() == oc0 + 1);
	ST(d, 1000, 1250, 0, 0, 1);
	CK(own_held(0) == 1250);
	/* new charges are refused (and are refusals) while it is over */
	CK(OWN_ADD(0, 1, NULL) == ENOMEM);
	CK(tm_reserve(d, 0, 1, NULL) == ENOMEM);
	ST(d, 1000, 1250, 0, 2, 1);
	/* a lowering under the usage is refused; a raise is not */
	CK(tm_limit(d, 999) == EBUSY);
	ST(d, 1000, 1250, 0, 2, 1);
	CK(tm_limit(d, 1100) == 0);
	ST(d, 1100, 1250, 0, 2, 1);
	CK(tm_limit(d, 1100) == 0);
	CK(tm_limit(d, 1099) == EBUSY);
	CK(OWN_ADD(0, 1, NULL) == ENOMEM);
	CK(OWN_SUB(0, 250) == 0);
	CK(OWN_ADD(0, 100, NULL) == 0);
	CK(OWN_ADD(0, 1, NULL) == ENOMEM);
	STC(d, 1100, 1);
	CK(OWN_SUB_ALL(0) == 0);
	/* each level is judged against its own limit; one call counts once */
	pod = mkdom(rfd, "c5p", NULL);
	ch = mkdom(pod, "c5c", NULL);
	free_ = mkdom(rfd, "c5f", NULL);
	CK(tm_limit(pod, 550) == 0);
	CK(tm_limit(ch, 500) == 0);
	CK(OWN_PIN(1, ch) == 0);
	CK(OWN_PIN(2, free_) == 0);
	oc0 = overcommit_count();
	CK(OWN_FORCE(1, 600) == 0);
	STC(ch, 600, 1);
	STC(pod, 0, 1);
	CK(overcommit_count() == oc0 + 1);
	ST(pod, 550, 600, 0, 0, 0);
	/* a level with no limit is never over */
	CK(OWN_FORCE(2, 1 << 30) == 0);
	STC(free_, 1 << 30, 0);
	CK(overcommit_count() == oc0 + 1);
	CK(OWN_SUB_ALL(1) == 0);
	CK(OWN_SUB_ALL(2) == 0);
	ST(pod, 550, 0, 0, 0, 0);
	/* zero is not a charge */
	CK(OWN_FORCE(1, 0) == EINVAL);
	return (0);
}

MEM_TC(c5_forced_charge);
ATF_TC_BODY(c5_forced_charge, tc)
{
	int r;

	need_driver();
	r = chk_c5(0);
	ATF_REQUIRE_EQ_MSG(0, r, "chk_c5 failed at line %d (%s)", r, ck_failed);
}

MEM_TC(rc5_forced_charge_not_counted);
ATF_TC_BODY(rc5_forced_charge_not_counted, tc)
{

	red_case(RDOM_MUT_FORCE_NOT_COUNTED, chk_c5, 0, "STC(d)");
}

MEM_TC(rc5b_old_limit_rule);
ATF_TC_BODY(rc5b_old_limit_rule, tc)
{

	/* the rule before E4-0: a raise is checked against the usage, too */
	red_case(RDOM_MUT_SETLIMIT_ALWAYS, chk_c5, 0, "tm_limit(d, 1100) == 0");
}

/* ----------------------------------------------------------------- C6 --- */

struct own_arg {
	u_int		slot;
	uint64_t	bytes;
	int		rc;
};

static void *
force_thread(void *arg)
{
	struct own_arg *a = arg;

	a->rc = OWN_FORCE(a->slot, a->bytes);
	return (NULL);
}

static void *
add_thread(void *arg)
{
	struct own_arg *a = arg;

	a->rc = OWN_ADD(a->slot, a->bytes, NULL);
	return (NULL);
}

/*
 * The Dekker order of a forced charge and a limit change.  `after`: the forcer
 * has charged and not yet looked at the limit, so a lowering below its charge
 * is EBUSY (the setter sees the charge).  `before`: the limit is lowered under
 * the forcer before it charges, the lowering takes (nothing is charged yet),
 * and the forcer, which reads the limit after its charge, counts the
 * overcommit.
 */
static int
chk_c6(int before)
{
	struct own_arg a;
	pthread_t t;
	const char *pt = before ? "debug.rdom.mem_before_cas_pause" :
	    "debug.rdom.mem_after_cas_pause";
	int rfd, d, e, one = 1;

	rfd = root_fd();
	d = mkdom(rfd, "c6", NULL);
	CK(tm_limit(d, 1000) == 0);
	CK(OWN_PIN(0, d) == 0);
	CK(OWN_PIN(1, d) == 0);
	CK(OWN_ADD(0, 500, NULL) == 0);
	a = (struct own_arg){ 1, 400, -1 };
	CK(sysctlbyname(pt, NULL, NULL, &one, sizeof(one)) == 0);
	CK(pthread_create(&t, NULL, force_thread, &a) == 0);
	CK(sysctl_wait(before ? "debug.rdom.mem_before_cas_pause_wait" :
	    "debug.rdom.mem_after_cas_pause_wait", 1) == 0);
	e = tm_limit(d, 600);
	CK(sysctlbyname(before ? "debug.rdom.mem_before_cas_pause_release" :
	    "debug.rdom.mem_after_cas_pause_release", NULL, NULL, &one,
	    sizeof(one)) == 0);
	CK(pthread_join(t, NULL) == 0);
	CK(a.rc == 0);
	if (before) {
		CK(e == 0);
		STC(d, 900, 1);
		ST(d, 600, 900, 0, 0, 2);
	} else {
		CK(e == EBUSY);
		STC(d, 900, 0);
		ST(d, 1000, 900, 0, 0, 2);
	}
	return (0);
}

MEM_TC(c6a_force_then_limit_change);
ATF_TC_BODY(c6a_force_then_limit_change, tc)
{
	int r;

	need_driver();
	r = chk_c6(0);
	repair_all();
	ATF_REQUIRE_EQ_MSG(0, r, "chk_c6 failed at line %d (%s)", r, ck_failed);
}

MEM_TC(c6b_limit_change_then_force);
ATF_TC_BODY(c6b_limit_change_then_force, tc)
{
	int r;

	need_driver();
	r = chk_c6(1);
	repair_all();
	ATF_REQUIRE_EQ_MSG(0, r, "chk_c6 failed at line %d (%s)", r, ck_failed);
}

MEM_TC(rc6a_setter_does_not_see_the_forced_charge);
ATF_TC_BODY(rc6a_setter_does_not_see_the_forced_charge, tc)
{

	red_case(RDOM_MUT_SETLIMIT_NOCHECK, chk_c6, 0, "e == EBUSY");
}

MEM_TC(rc6b_forcer_does_not_count);
ATF_TC_BODY(rc6b_forcer_does_not_count, tc)
{

	red_case(RDOM_MUT_FORCE_NOT_COUNTED, chk_c6, 1, "STC(d)");
}

/* ----------------------------------------------------------------- C7 --- */

/*
 * The same two orders for a counted add, which shares the reservation's
 * compare-and-set and validation.  `before`: the adder has read the limit and
 * not charged; a lowering that takes makes it fail.  `after`: it has charged;
 * a lowering below its charge is EBUSY and the add succeeds.
 */
static int
chk_c7(int before)
{
	struct own_arg a;
	pthread_t t;
	int rfd, d, e, one = 1;

	rfd = root_fd();
	d = mkdom(rfd, "c7", NULL);
	CK(tm_limit(d, 1000) == 0);
	CK(OWN_PIN(0, d) == 0);
	a = (struct own_arg){ 0, 600, -1 };
	CK(sysctlbyname(before ? "debug.rdom.mem_before_cas_pause" :
	    "debug.rdom.mem_after_cas_pause", NULL, NULL, &one,
	    sizeof(one)) == 0);
	CK(pthread_create(&t, NULL, add_thread, &a) == 0);
	CK(sysctl_wait(before ? "debug.rdom.mem_before_cas_pause_wait" :
	    "debug.rdom.mem_after_cas_pause_wait", 1) == 0);
	e = tm_limit(d, 500);
	CK(sysctlbyname(before ? "debug.rdom.mem_before_cas_pause_release" :
	    "debug.rdom.mem_after_cas_pause_release", NULL, NULL, &one,
	    sizeof(one)) == 0);
	CK(pthread_join(t, NULL) == 0);
	if (before) {
		CK(e == 0);
		CK(a.rc == ENOMEM);
		ST(d, 500, 0, 0, 1, 1);
		STC(d, 0, 0);
		CK(own_held(0) == 0);
	} else {
		CK(e == EBUSY);
		CK(a.rc == 0);
		ST(d, 1000, 600, 0, 0, 1);
		STC(d, 600, 0);
	}
	return (0);
}

MEM_TC(c7a_counted_add_limit_lowered_after_read);
ATF_TC_BODY(c7a_counted_add_limit_lowered_after_read, tc)
{
	int r;

	need_driver();
	r = chk_c7(1);
	repair_all();
	ATF_REQUIRE_EQ_MSG(0, r, "chk_c7 failed at line %d (%s)", r, ck_failed);
}

MEM_TC(c7b_counted_add_limit_lowered_after_charge);
ATF_TC_BODY(c7b_counted_add_limit_lowered_after_charge, tc)
{
	int r;

	need_driver();
	r = chk_c7(0);
	repair_all();
	ATF_REQUIRE_EQ_MSG(0, r, "chk_c7 failed at line %d (%s)", r, ck_failed);
}

MEM_TC(rc7a_counted_add_without_validation);
ATF_TC_BODY(rc7a_counted_add_without_validation, tc)
{

	red_case(RDOM_MUT_NO_VALIDATE, chk_c7, 1, "a.rc == ENOMEM");
}

MEM_TC(rc7b_setter_does_not_see_the_counted_charge);
ATF_TC_BODY(rc7b_setter_does_not_see_the_counted_charge, tc)
{

	red_case(RDOM_MUT_SETLIMIT_NOCHECK, chk_c7, 0, "e == EBUSY");
}

/* ----------------------------------------------------------------- C8 --- */

/*
 * A domain with counted charges and a pin outlives its handles and its
 * retirement, and its parents with it; the last subtract and the last unpin
 * free them.  A pin alone (no bytes) holds the domain too.
 */
static int
chk_c8(int unused __unused)
{
	struct rdom_state st, pst;
	uint64_t pid_, cid;
	int rfd, p, c;

	rfd = root_fd();
	p = mkdom(rfd, "c8", &pid_);
	c = mkdom(p, "child", &cid);
	CK(OWN_PIN(0, c) == 0);
	CK(OWN_ADD(0, 4096, NULL) == 0);
	CK(retire(p, pid_) == 0);
	CK(close(c) == 0);
	CK(close(p) == 0);
	/* no handle, member or jail: only the pin holds the pair */
	CK(child_listed(rfd, pid_, &pst));
	CK(pst.state == RDOM_STATE_RETIRED);
	CK(pst.children == 1);
	CK(pst.mem_committed == 4096);
	CK(pst.handles == 0 && pst.members == 0 && pst.charges == 0);
	CK(OWN_SUB(0, 1024) == 0);
	CK(child_listed(rfd, pid_, &pst));
	CK(pst.mem_committed == 3072);
	CK(OWN_SUB_ALL(0) == 0);
	CK(child_listed(rfd, pid_, &pst));
	CK(pst.mem_committed == 0);
	CK(OWN_UNPIN(0) == 0);
	CK(!child_listed(rfd, pid_, &st));
	/* a pin on the retired domain itself, with every handle closed */
	p = mkdom(rfd, "c8b", &pid_);
	CK(OWN_PIN(1, p) == 0);
	CK(OWN_ADD(1, 8, NULL) == 0);
	ST(p, UNLIM, 8, 0, 0, 1);
	CK(retire(p, pid_) == 0);
	CK(close(p) == 0);
	CK(child_listed(rfd, pid_, &pst));
	CK(pst.charges == 1 && pst.mem_counted == 8);
	CK(OWN_SUB_ALL(1) == 0);
	CK(OWN_UNPIN(1) == 0);
	CK(!child_listed(rfd, pid_, &st));
	return (0);
}

MEM_TC(c8_counted_pin_outlives_retirement);
ATF_TC_BODY(c8_counted_pin_outlives_retirement, tc)
{
	int r;

	need_driver();
	r = chk_c8(0);
	ATF_REQUIRE_EQ_MSG(0, r, "chk_c8 failed at line %d (%s)", r, ck_failed);
}

MEM_TC(rc8_pin_does_not_pin_domain);
ATF_TC_BODY(rc8_pin_does_not_pin_domain, tc)
{

	/* the kernel leaks the unpinned domain, so the late unpin is safe */
	red_case(RDOM_MUT_CHARGES_NOT_REFS, chk_c8, 0,
	    "child_listed(rfd, pid_, &pst)");
}

/* ----------------------------------------------------------------- C9 --- */

/*
 * The pin and the counted calls with a lock held that WITNESS knows as the VM
 * object lock (an rwlock: nothing may sleep under it), the order E4a uses:
 * object lock, then the charge, the subtract, and the unpin that frees a
 * retired domain (the last count takes rdom_lock).  A reversal against
 * rdom_lock would be a WITNESS report on the console of a kernel with it.  The
 * driver also marks the thread as not allowed to sleep for the call, and the
 * case checks the result of that: with a CPU policy the domain owns a group
 * whose destroy drains a callout and may sleep, which must not happen in the
 * unpin (kern_rdom_faultinj counts the destroys made by such a thread).
 */
static u_long
cpu_nosleep_count(void)
{
	u_long v;
	size_t len = sizeof(v);

	ATF_REQUIRE_MSG(sysctlbyname("debug.rdom.cpu_destroy_nosleep", &v, &len,
	    NULL, 0) == 0, "debug.rdom.cpu_destroy_nosleep: %s", strerror(errno));
	return (v);
}

/* CPU groups destroyed since boot (test kernel). */
static u_long
cpu_destroyed_count(void)
{
	u_long v;
	size_t len = sizeof(v);

	ATF_REQUIRE_MSG(sysctlbyname("debug.rdom.cpu_destroyed", &v, &len,
	    NULL, 0) == 0, "debug.rdom.cpu_destroyed: %s", strerror(errno));
	return (v);
}

/* Wait until the destroys of domains with a CPU group made so far ran. */
static int
dead_drain(void)
{
	struct rdom_test_mem r;

	memset(&r, 0, sizeof(r));
	r.op = RDOM_TEST_MEM_DEAD_DRAIN;
	return (tm(&r));
}

/* A CPU quota on the domain, so that it owns a group.  0 or the errno. */
static int
cpu_policy(int fd)
{
	struct rdom_policy pol;

	memset(&pol, 0, sizeof(pol));
	pol.version = RDOM_VERSION;
	pol.size = sizeof(pol);
	pol.fd = fd;
	pol.knob = RDOM_KNOB_CPU_BANDWIDTH;
	pol.value = 50 * 1000000ULL;
	pol.value2 = 100 * 1000000ULL;
	return (ioctl(ctl, RDOM_POLICY, &pol) == 0 ? 0 : errno);
}

static int
chk_c9(int with_cpu)
{
	struct rdom_state st;
	uint64_t pid_;
	u_long n0, d0;
	int rfd, p, i;

	rfd = root_fd();
	p = mkdom(rfd, with_cpu ? "c9c" : "c9", &pid_);
	if (with_cpu) {
		i = cpu_policy(p);
		if (i == EOPNOTSUPP)
			return (-1);
		CK(i == 0);
	}
	n0 = cpu_nosleep_count();
	CK(dead_drain() == 0);		/* nothing queued from before */
	d0 = cpu_destroyed_count();
	CK(OWN_PIN(0, p) == 0);
	for (i = 0; i < 16; i++)
		CK(own(RDOM_TEST_MEM_OWN_ADD, 0, -1, 4096,
		    RDOM_TEST_F_UNDER_OBJLOCK, NULL) == 0);
	STC(p, 16 * 4096, 0);
	CK(own(RDOM_TEST_MEM_OWN_FORCE, 0, -1, 4096, RDOM_TEST_F_UNDER_OBJLOCK,
	    NULL) == 0);
	CK(own(RDOM_TEST_MEM_OWN_SUB, 0, -1, 4096, RDOM_TEST_F_UNDER_OBJLOCK,
	    NULL) == 0);
	CK(own(RDOM_TEST_MEM_OWN_SUB_ALL, 0, -1, 0, RDOM_TEST_F_UNDER_OBJLOCK,
	    NULL) == 0);
	STC(p, 0, 0);
	/* the last count of a retired domain dropped under the lock frees it */
	CK(retire(p, pid_) == 0);
	CK(close(p) == 0);
	CK(child_listed(rfd, pid_, &st));
	CK(own(RDOM_TEST_MEM_OWN_UNPIN, 0, -1, 0, RDOM_TEST_F_UNDER_OBJLOCK,
	    NULL) == 0);
	CK(!child_listed(rfd, pid_, &st));
	CK(cpu_nosleep_count() == n0);
	/*
	 * E4-0 review 2 F2: the destroy did happen, later, on the task (a
	 * thread that may sleep), not never.  The drain starts and waits for
	 * the task; no poll.  The case is exclusive, so nothing else destroys
	 * a group meanwhile, and a drain before d0 empties the list of
	 * anything an earlier case left.
	 */
	CK(dead_drain() == 0);
	CK(cpu_destroyed_count() == d0 + (with_cpu ? 1 : 0));	/* destroyed */
	return (0);
}

MEM_TC(c9_counted_under_a_vm_object_lock);
ATF_TC_BODY(c9_counted_under_a_vm_object_lock, tc)
{
	int r;

	need_driver();
	r = chk_c9(0);
	ATF_REQUIRE_EQ_MSG(0, r, "chk_c9 failed at line %d (%s)", r, ck_failed);
}

MEM_TC(c9b_counted_unpin_frees_a_domain_with_a_cpu_group);
ATF_TC_BODY(c9b_counted_unpin_frees_a_domain_with_a_cpu_group, tc)
{
	int r;

	need_driver();
	r = chk_c9(1);
	if (r == -1)
		atf_tc_skip("DEFERRED_SCHED_TIER: no CPU bandwidth policy "
		    "without the ULE scheduler");
	ATF_REQUIRE_EQ_MSG(0, r, "chk_c9 failed at line %d (%s)", r, ck_failed);
}

/*
 * The red twin of the positive proof: with the task never started, the unpin
 * still frees nothing under the lock (cpu_destroy_nosleep stays), and the
 * destroy count does not move.  The stranded domain is freed by a drain right
 * after repair_all turns the mutation off.
 */
MEM_TC(r9b_deferred_destroy_never_runs);
ATF_TC_BODY(r9b_deferred_destroy_never_runs, tc)
{
	int r;

	need_driver();
	ck_failed = "";
	ATF_REQUIRE_EQ(0, mutate_knob(RDOM_MUT_DEFER_NO_TASK));
	r = chk_c9(1);
	repair_all();
	/* free the domain the mutation left queued, now, not at a later
	 * case's destroy (which would then count two) */
	ATF_REQUIRE_EQ(0, dead_drain());
	if (r == -1)
		atf_tc_skip("DEFERRED_SCHED_TIER: no CPU bandwidth policy "
		    "without the ULE scheduler");
	ATF_REQUIRE_MSG(r != 0, "chk_c9 passed with the destroy task never "
	    "started: the count does not prove the destroy");
	ATF_REQUIRE_MSG(strstr(ck_failed, "destroyed") != NULL, "chk_c9 failed "
	    "at '%s', not at the destroy count", ck_failed);
}

/* ---------------------------------------------------------------- C10 --- */

/*
 * Two subtracts at once on one domain.  With the mutated subtract, the first
 * is parked inside its read-modify-write of the charge total while the second
 * completes, so the first overwrites the second's subtract: a lost update.
 * Without the mutation the point is never reached and the check runs both.
 */
static void *
sub_thread(void *arg)
{
	struct own_arg *a = arg;

	a->rc = OWN_SUB(a->slot, a->bytes);
	return (NULL);
}

static int
chk_c10(int mut)
{
	struct own_arg a;
	pthread_t t;
	int rfd, d, one = 1;

	rfd = root_fd();
	d = mkdom(rfd, "c10", NULL);
	CK(OWN_PIN(0, d) == 0);
	CK(OWN_PIN(1, d) == 0);
	CK(OWN_ADD(0, 100, NULL) == 0);
	CK(OWN_ADD(1, 50, NULL) == 0);
	STC(d, 150, 0);
	a = (struct own_arg){ 0, 100, -1 };
	if (mut)
		CK(sysctlbyname("debug.rdom.mem_rmw_pause", NULL, NULL, &one,
		    sizeof(one)) == 0);
	CK(pthread_create(&t, NULL, sub_thread, &a) == 0);
	if (mut)
		CK(sysctl_wait("debug.rdom.mem_rmw_pause_wait", 1) == 0);
	else
		CK(pthread_join(t, NULL) == 0);
	CK(OWN_SUB(1, 50) == 0);
	if (mut) {
		CK(sysctlbyname("debug.rdom.mem_rmw_pause_release", NULL, NULL,
		    &one, sizeof(one)) == 0);
		CK(pthread_join(t, NULL) == 0);
	}
	ST(d, UNLIM, 0, 0, 0, 2);
	STC(d, 0, 0);
	return (0);
}

MEM_TC(c10_concurrent_subtract);
ATF_TC_BODY(c10_concurrent_subtract, tc)
{
	int r;

	need_driver();
	r = chk_c10(0);
	ATF_REQUIRE_EQ_MSG(0, r, "chk_c10 failed at line %d (%s)", r, ck_failed);
}

MEM_TC(rc10_nonatomic_counted_subtract);
ATF_TC_BODY(rc10_nonatomic_counted_subtract, tc)
{

	red_case(RDOM_MUT_NONATOMIC_SUB, chk_c10, 1, "ST(d)");
}

/* ---------------------------------------------------------------- C11 --- */

/*
 * Stress.  Eight threads, each one owner on one of four domains in a tree
 * (pod; c1 and c2 below it; g below c1), add, subtract, and with `force`
 * force charges at random.  Phase one has limits that a flipper lowers and
 * raises: every success saw itself under the limit it was validated against,
 * and at the end no domain holds more than its limit.  Phase two forces on
 * small limits and holds nothing back.  Either way, at quiescence the
 * counters are exactly what the owners hold and conserve through the tree.
 */
#define	C11_THREADS	8
#define	C11_ITERS	20000
#define	C11_DOMS	4

static int c11_fd[C11_DOMS];		/* pod, c1, c2, g */
static atomic_int c11_stop, c11_bad, c11_took, c11_refused;

struct c11_worker {
	pthread_t	thr;
	u_int		id;
	u_int		dom;
	bool		force;
	uint64_t	held;
	uint64_t	seed;
};

static uint32_t
c11_rnd(struct c11_worker *w)
{

	w->seed = w->seed * 6364136223846793005ULL + 1442695040888963407ULL;
	return (w->seed >> 33);
}

static void *
c11_run(void *arg)
{
	struct c11_worker *w = arg;
	struct rdom_test_mem r;
	uint64_t n;
	u_int i, k;
	int e;

	for (i = 0; i < C11_ITERS; i++) {
		k = c11_rnd(w) % 8;
		n = 1 + c11_rnd(w) % 262144;
		if (k < 4) {
			e = OWN_ADD(w->id, n, &r);
			if (e == 0) {
				w->held += n;
				if (r.after > r.limit)
					atomic_fetch_add(&c11_bad, 1);
			} else if (e != ENOMEM)
				atomic_fetch_add(&c11_bad, 1);
		} else if (k == 4 && w->force) {
			if (OWN_FORCE(w->id, n) == 0)
				w->held += n;
			else
				atomic_fetch_add(&c11_bad, 1);
		} else if (k == 7 && (n & 1) != 0) {
			if (OWN_SUB_ALL(w->id) != 0)
				atomic_fetch_add(&c11_bad, 1);
			w->held = 0;
		} else if (w->held != 0) {
			n = 1 + n % w->held;
			if (OWN_SUB(w->id, n) != 0)
				atomic_fetch_add(&c11_bad, 1);
			else
				w->held -= n;
		}
	}
	return (NULL);
}

static void *
c11_flipper(void *arg)
{
	uint64_t hi = (uint64_t)(uintptr_t)arg, lo = hi / 2;
	u_int n = 0;
	int e;

	while (atomic_load(&c11_stop) == 0) {
		e = tm_limit(c11_fd[0], (n++ & 1) ? lo : hi);
		atomic_fetch_add(e == 0 ? &c11_took : &c11_refused, 1);
		e = tm_limit(c11_fd[1], (n & 1) ? hi / 4 : hi / 3);
		atomic_fetch_add(e == 0 ? &c11_took : &c11_refused, 1);
		e = tm_limit(c11_fd[3], (n & 1) ? hi / 8 : hi / 6);
		atomic_fetch_add(e == 0 ? &c11_took : &c11_refused, 1);
	}
	return (NULL);
}

static void
c11_run_case(bool force)
{
	static struct c11_worker w[C11_THREADS];
	struct rdom_state st[C11_DOMS];
	pthread_t flip;
	uint64_t sum[C11_DOMS], hi = 3 * 1024 * 1024;
	u_long m0, oc0;
	u_int i;
	int rfd;

	need_driver();
	rfd = root_fd();
	c11_fd[0] = mkdom(rfd, force ? "c11f" : "c11", NULL);
	c11_fd[1] = mkdom(c11_fd[0], "c1", NULL);
	c11_fd[2] = mkdom(c11_fd[0], "c2", NULL);
	c11_fd[3] = mkdom(c11_fd[1], "g", NULL);
	/* phase two: limits well under what the threads hold, never moved */
	if (force) {
		hi = 1024 * 1024;
		ATF_REQUIRE_EQ(0, tm_limit(c11_fd[0], hi));
		ATF_REQUIRE_EQ(0, tm_limit(c11_fd[3], hi / 8));
	} else
		ATF_REQUIRE_EQ(0, tm_limit(c11_fd[0], hi));
	atomic_store(&c11_stop, 0);
	atomic_store(&c11_bad, 0);
	atomic_store(&c11_took, 0);
	atomic_store(&c11_refused, 0);
	m0 = misuse_count();
	oc0 = overcommit_count();
	for (i = 0; i < C11_THREADS; i++) {
		w[i] = (struct c11_worker){ .id = i, .dom = i % C11_DOMS,
		    .force = force, .seed = 0x9e3779b97f4a7c15ULL * (i + 1) };
		ATF_REQUIRE_EQ(0, OWN_PIN(i, c11_fd[w[i].dom]));
	}
	if (!force)
		ATF_REQUIRE_EQ(0, pthread_create(&flip, NULL, c11_flipper,
		    (void *)(uintptr_t)hi));
	for (i = 0; i < C11_THREADS; i++)
		ATF_REQUIRE_EQ(0, pthread_create(&w[i].thr, NULL, c11_run, &w[i]));
	for (i = 0; i < C11_THREADS; i++)
		ATF_REQUIRE_EQ(0, pthread_join(w[i].thr, NULL));
	atomic_store(&c11_stop, 1);
	if (!force)
		ATF_REQUIRE_EQ(0, pthread_join(flip, NULL));
	ATF_CHECK_EQ(0, atomic_load(&c11_bad));
	ATF_CHECK_EQ(m0, misuse_count());
	dprintf(STDERR_FILENO, "c11 %s: %d limit changes took, %d refused; "
	    "overcommit %lu\n", force ? "force" : "limits",
	    atomic_load(&c11_took), atomic_load(&c11_refused),
	    overcommit_count() - oc0);
	if (!force)
		ATF_CHECK_MSG(atomic_load(&c11_took) > 0, "no limit change took");
	else
		ATF_CHECK_MSG(overcommit_count() > oc0, "no charge went over");
	/* the books of every owner agree with its thread's own */
	memset(sum, 0, sizeof(sum));
	for (i = 0; i < C11_THREADS; i++) {
		ATF_CHECK_EQ_MSG(w[i].held, own_held(i), "owner %u", i);
		sum[w[i].dom] += w[i].held;
	}
	for (i = 0; i < C11_DOMS; i++)
		st[i] = st_of(c11_fd[i]);
	/* counted is what the owners of that domain hold, exactly */
	for (i = 0; i < C11_DOMS; i++)
		ATF_CHECK_EQ_MSG(sum[i], st[i].mem_counted, "domain %u counted "
		    "%ju vs held %ju", i, (uintmax_t)st[i].mem_counted,
		    (uintmax_t)sum[i]);
	/* and committed is conserved up the tree, with nothing reserved */
	ATF_CHECK_EQ((uintmax_t)st[3].mem_counted, (uintmax_t)st[3].mem_committed);
	ATF_CHECK_EQ((uintmax_t)st[2].mem_counted, (uintmax_t)st[2].mem_committed);
	ATF_CHECK_EQ((uintmax_t)(st[1].mem_counted + st[3].mem_committed),
	    (uintmax_t)st[1].mem_committed);
	ATF_CHECK_EQ((uintmax_t)(st[0].mem_counted + st[1].mem_committed +
	    st[2].mem_committed), (uintmax_t)st[0].mem_committed);
	for (i = 0; i < C11_DOMS; i++) {
		ATF_CHECK_EQ(0, (long)st[i].mem_reserved);
		if (!force)
			ATF_CHECK_MSG(st[i].mem_committed <= st[i].mem_limit,
			    "domain %u holds %ju over its limit %ju", i,
			    (uintmax_t)st[i].mem_committed,
			    (uintmax_t)st[i].mem_limit);
	}
	/* a drain of the owners leaves nothing anywhere */
	for (i = 0; i < C11_THREADS; i++) {
		ATF_REQUIRE_EQ(0, OWN_SUB_ALL(i));
		ATF_REQUIRE_EQ(0, OWN_UNPIN(i));
	}
	for (i = 0; i < C11_DOMS; i++) {
		st[i] = st_of(c11_fd[i]);
		ATF_CHECK_EQ(0, (long)st[i].mem_committed);
		ATF_CHECK_EQ(0, (long)st[i].mem_counted);
		ATF_CHECK_EQ(0, (long)st[i].charges);
	}
	ATF_CHECK_EQ(m0, misuse_count());
}

MEM_TC(c11_stress_add_sub_under_limit_changes);
ATF_TC_BODY(c11_stress_add_sub_under_limit_changes, tc)
{

	c11_run_case(false);
}

MEM_TC(c12_stress_forced_charges);
ATF_TC_BODY(c12_stress_forced_charges, tc)
{

	c11_run_case(true);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, m1_arithmetic);
	ATF_TP_ADD_TC(tp, m2_limit_boundary);
	ATF_TP_ADD_TC(tp, m3_set_limit);
	ATF_TP_ADD_TC(tp, r3_setter_without_usage_check);
	ATF_TP_ADD_TC(tp, m4_hierarchy);
	ATF_TP_ADD_TC(tp, r4_no_undo_of_lower_levels);
	ATF_TP_ADD_TC(tp, m5_misuse);
	ATF_TP_ADD_TC(tp, r5_token_edges_unchecked);
	ATF_TP_ADD_TC(tp, m6_teardown);
	ATF_TP_ADD_TC(tp, r6_token_does_not_pin_domain);
	ATF_TP_ADD_TC(tp, m7_limit_lowered_after_read);
	ATF_TP_ADD_TC(tp, r7_no_validation_after_charge);
	ATF_TP_ADD_TC(tp, m5b_racing_reserve_of_one_token);
	ATF_TP_ADD_TC(tp, m5c_production_misuse_path);
	ATF_TP_ADD_TC(tp, m8_limit_lowered_after_charge);
	ATF_TP_ADD_TC(tp, r8_setter_does_not_see_the_charge);
	ATF_TP_ADD_TC(tp, m9_stress);
	ATF_TP_ADD_TC(tp, m9b_concurrent_release);
	ATF_TP_ADD_TC(tp, r9_nonatomic_subtract);
	ATF_TP_ADD_TC(tp, m10_no_policy_pin);
	ATF_TP_ADD_TC(tp, m11_production_kernel);
	ATF_TP_ADD_TC(tp, m12_double_release_panics);
	ATF_TP_ADD_TC(tp, c1_counted_arithmetic);
	ATF_TP_ADD_TC(tp, c2_counted_limit_exact);
	ATF_TP_ADD_TC(tp, rc2_counted_add_ignores_limit);
	ATF_TP_ADD_TC(tp, c3_counted_hierarchy);
	ATF_TP_ADD_TC(tp, rc3_counted_stops_at_the_domain);
	ATF_TP_ADD_TC(tp, c4_counted_misuse);
	ATF_TP_ADD_TC(tp, rc4_over_subtract_goes_through);
	ATF_TP_ADD_TC(tp, c4b_over_subtract_panics);
	ATF_TP_ADD_TC(tp, c4c_production_counted_misuse);
	ATF_TP_ADD_TC(tp, c4d_unpin_with_bytes_returns_them_to_the_ancestors);
	ATF_TP_ADD_TC(tp, c5_forced_charge);
	ATF_TP_ADD_TC(tp, rc5_forced_charge_not_counted);
	ATF_TP_ADD_TC(tp, rc5b_old_limit_rule);
	ATF_TP_ADD_TC(tp, c6a_force_then_limit_change);
	ATF_TP_ADD_TC(tp, c6b_limit_change_then_force);
	ATF_TP_ADD_TC(tp, rc6a_setter_does_not_see_the_forced_charge);
	ATF_TP_ADD_TC(tp, rc6b_forcer_does_not_count);
	ATF_TP_ADD_TC(tp, c7a_counted_add_limit_lowered_after_read);
	ATF_TP_ADD_TC(tp, c7b_counted_add_limit_lowered_after_charge);
	ATF_TP_ADD_TC(tp, rc7a_counted_add_without_validation);
	ATF_TP_ADD_TC(tp, rc7b_setter_does_not_see_the_counted_charge);
	ATF_TP_ADD_TC(tp, c8_counted_pin_outlives_retirement);
	ATF_TP_ADD_TC(tp, rc8_pin_does_not_pin_domain);
	ATF_TP_ADD_TC(tp, c9_counted_under_a_vm_object_lock);
	ATF_TP_ADD_TC(tp, c9b_counted_unpin_frees_a_domain_with_a_cpu_group);
	ATF_TP_ADD_TC(tp, r9b_deferred_destroy_never_runs);
	ATF_TP_ADD_TC(tp, c10_concurrent_subtract);
	ATF_TP_ADD_TC(tp, rc10_nonatomic_counted_subtract);
	ATF_TP_ADD_TC(tp, c11_stress_add_sub_under_limit_changes);
	ATF_TP_ADD_TC(tp, c12_stress_forced_charges);
	return (atf_no_error());
}
