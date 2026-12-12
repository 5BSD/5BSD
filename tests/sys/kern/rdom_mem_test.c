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
#ifndef RDOM_CAP_CPU_NESTED
#define	RDOM_CAP_CPU_NESTED	0x8ULL
#endif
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
	(void)set_uint("debug.rdom.mem_misuse_survive", 0);
	(void)set_uint("debug.rdom.mem_mutate", 0);
	/* Held tokens pin their domains: drain, then retire. */
	ctl = open("/dev/rdom", O_RDWR);
	if (ctl >= 0) {
		memset(&r, 0, sizeof(r));
		r.op = RDOM_TEST_MEM_DRAIN;
		(void)ioctl(ctl, RDOM_TEST_MEM, &r);
	}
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
	(void)tm(&r);
	for (i = 0; i < ndoms; i++) {
		memset(&r, 0, sizeof(r));
		r.op = RDOM_TEST_MEM_REPAIR;
		r.fd = doms[i];
		(void)tm(&r);
	}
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
	CHECK_MEM(st, UNLIM, 0, 0, 0, 0);
	(void)kill(pid, SIGCONT);
	(void)waitpid(pid, &status, 0);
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
	/* the misuse counter is production-visible */
	(void)misuse_count();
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
	return (atf_no_error());
}
