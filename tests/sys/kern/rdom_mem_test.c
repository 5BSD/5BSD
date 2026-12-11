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

static int ctl = -1;
static uint64_t boot[2];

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
	"mem_before_cas", "mem_after_cas", NULL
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

/* ------------------------------------------------------------------ M3 --- */

MEM_TC(m3_set_limit);
ATF_TC_BODY(m3_set_limit, tc)
{
	cap_rights_t rights;
	int rfd, d, ro;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "m3", NULL);
	ATF_REQUIRE_EQ(0, tm_reserve(d, 0, 600, NULL));
	tm_op(RDOM_TEST_MEM_COMMIT, 0);
	ATF_REQUIRE_EQ(0, tm_reserve(d, 1, 200, NULL));
	/* usage is committed + reserved */
	ATF_CHECK_EQ(EBUSY, tm_limit(d, 799));
	CHECK_MEM(st_of(d), UNLIM, 600, 200, 0, 2);
	ATF_CHECK_EQ(EBUSY, tm_limit(d, 0));
	ATF_CHECK_EQ(0, tm_limit(d, 800));
	CHECK_MEM(st_of(d), 800, 600, 200, 0, 2);
	/* the limit now binds */
	ATF_CHECK_EQ(ENOMEM, tm_reserve(d, 2, 1, NULL));
	ATF_CHECK_EQ(EBUSY, tm_limit(d, 799));
	CHECK_MEM(st_of(d), 800, 600, 200, 1, 2);
	ATF_CHECK_EQ(0, tm_limit(d, UNLIM));
	ATF_CHECK_EQ(EINVAL, tm_limit(d, RDOM_MEM_MAX + 1));
	ATF_CHECK_EQ(0, tm_limit(d, RDOM_MEM_MAX));
	/* the root domain has no limit; a descriptor needs CONFIGURE */
	ATF_CHECK_EQ(EPERM, tm_limit(rfd, 1));
	ro = dup(d);
	ATF_REQUIRE(ro >= 0);
	cap_rights_init(&rights, CAP_RDOM_OBSERVE);
	ATF_REQUIRE_EQ(0, cap_rights_limit(ro, &rights));
	ATF_CHECK_EQ(ENOTCAPABLE, tm_limit(ro, 1));
	tm_op(RDOM_TEST_MEM_CANCEL, 1);
	tm_op(RDOM_TEST_MEM_RELEASE, 0);
	/* zero is a limit, with no usage */
	ATF_CHECK_EQ(0, tm_limit(d, 0));
	ATF_CHECK_EQ(ENOMEM, tm_reserve(d, 0, 1, NULL));
}

/* ------------------------------------------------------------------ M4 --- */

MEM_TC(m4_hierarchy);
ATF_TC_BODY(m4_hierarchy, tc)
{
	int rfd, pod, c1, c2;
	struct rdom_state st;

	need_driver();
	rfd = root_fd();
	pod = mkdom(rfd, "m4", NULL);
	c1 = mkdom(pod, "c1", NULL);
	c2 = mkdom(pod, "c2", NULL);
	ATF_REQUIRE_EQ(0, tm_limit(pod, 1000));
	ATF_REQUIRE_EQ(0, tm_limit(c1, 800));
	ATF_REQUIRE_EQ(0, tm_reserve(c1, 0, 700, NULL));
	tm_op(RDOM_TEST_MEM_COMMIT, 0);
	/* inclusive usage */
	CHECK_MEM(st_of(pod), 1000, 700, 0, 0, 0);
	CHECK_MEM(st_of(c1), 800, 700, 0, 0, 1);
	/* the pod refuses; nothing is left at either level */
	ATF_CHECK_EQ(ENOMEM, tm_reserve(c2, 1, 400, NULL));
	CHECK_MEM(st_of(pod), 1000, 700, 0, 1, 0);
	CHECK_MEM(st_of(c2), UNLIM, 0, 0, 0, 0);
	/* the child refuses first; the pod is not touched */
	ATF_CHECK_EQ(ENOMEM, tm_reserve(c1, 1, 200, NULL));
	CHECK_MEM(st_of(pod), 1000, 700, 0, 1, 0);
	CHECK_MEM(st_of(c1), 800, 700, 0, 1, 1);
	/* a reservation that fits both, split across children */
	ATF_REQUIRE_EQ(0, tm_reserve(c2, 1, 300, NULL));
	CHECK_MEM(st_of(pod), 1000, 700, 300, 1, 0);
	/* the pod cannot be lowered below the sum of its children */
	ATF_CHECK_EQ(EBUSY, tm_limit(pod, 999));
	tm_op(RDOM_TEST_MEM_RELEASE, 0);
	tm_op(RDOM_TEST_MEM_CANCEL, 1);
	CHECK_MEM(st_of(pod), 1000, 0, 0, 1, 0);
	CHECK_MEM(st_of(c1), 800, 0, 0, 1, 0);
	CHECK_MEM(st_of(c2), UNLIM, 0, 0, 0, 0);
	/* depth: charges are on the owning domain, not the ancestors */
	st = st_of(pod);
	ATF_CHECK_EQ(0, (long)st.charges);
}

/* ------------------------------------------------------------------ M5 --- */

MEM_TC(m5_misuse);
ATF_TC_BODY(m5_misuse, tc)
{
	u_long m0;
	int rfd, d;

	need_driver();
	if (set_uint("debug.rdom.mem_misuse_survive", 1) != 0)
		atf_tc_fail("debug.rdom.mem_misuse_survive: %s", strerror(errno));
	rfd = root_fd();
	d = mkdom(rfd, "m5", NULL);
	m0 = misuse_count();
	ATF_REQUIRE_EQ(0, tm_reserve(d, 0, 100, NULL));
	tm_op(RDOM_TEST_MEM_COMMIT, 0);
	tm_op(RDOM_TEST_MEM_COMMIT, 0);		/* double commit */
	ATF_CHECK_EQ(m0 + 1, misuse_count());
	CHECK_MEM(st_of(d), UNLIM, 100, 0, 0, 1);
	tm_op(RDOM_TEST_MEM_CANCEL, 0);		/* cancel of a committed token */
	ATF_CHECK_EQ(m0 + 2, misuse_count());
	CHECK_MEM(st_of(d), UNLIM, 100, 0, 0, 1);
	/* a second owner of the same state: reserve on a held token */
	ATF_CHECK_EQ(EINVAL, tm_reserve(d, 0, 7, NULL));
	ATF_CHECK_EQ(m0 + 3, misuse_count());
	CHECK_MEM(st_of(d), UNLIM, 100, 0, 0, 1);
	tm_op(RDOM_TEST_MEM_RELEASE, 0);
	CHECK_MEM(st_of(d), UNLIM, 0, 0, 0, 0);
	tm_op(RDOM_TEST_MEM_RELEASE, 0);	/* double release */
	ATF_CHECK_EQ(m0 + 4, misuse_count());
	tm_op(RDOM_TEST_MEM_CANCEL, 0);		/* cancel after release */
	tm_op(RDOM_TEST_MEM_COMMIT, 0);		/* commit of a free token */
	ATF_CHECK_EQ(m0 + 6, misuse_count());
	CHECK_MEM(st_of(d), UNLIM, 0, 0, 0, 0);
	ATF_REQUIRE_EQ(0, tm_reserve(d, 1, 5, NULL));
	tm_op(RDOM_TEST_MEM_RELEASE, 1);	/* release of a reserved token */
	ATF_CHECK_EQ(m0 + 7, misuse_count());
	CHECK_MEM(st_of(d), UNLIM, 0, 5, 0, 1);
	tm_op(RDOM_TEST_MEM_CANCEL, 1);
	tm_op(RDOM_TEST_MEM_CANCEL, 1);		/* double cancel */
	ATF_CHECK_EQ(m0 + 8, misuse_count());
	CHECK_MEM(st_of(d), UNLIM, 0, 0, 0, 0);
}

/* ------------------------------------------------------------------ M6 --- */

MEM_TC(m6_teardown);
ATF_TC_BODY(m6_teardown, tc)
{
	struct rdom_state st, pst;
	uint64_t pid_, cid;
	int rfd, p, c;

	need_driver();
	rfd = root_fd();
	p = mkdom(rfd, "m6", &pid_);
	c = mkdom(p, "child", &cid);
	ATF_REQUIRE_EQ(0, tm_reserve(c, 0, 4096, NULL));
	tm_op(RDOM_TEST_MEM_COMMIT, 0);
	ATF_REQUIRE_EQ(0, retire(p, pid_));
	ATF_REQUIRE_EQ(0, close(c));
	ATF_REQUIRE_EQ(0, close(p));
	/* no handle, no member, no jail: only the token holds the pair */
	ATF_REQUIRE_MSG(child_listed(rfd, pid_, &pst), "retired parent gone");
	ATF_CHECK_EQ(RDOM_STATE_RETIRED, (int)pst.state);
	ATF_CHECK_EQ(1, (long)pst.children);
	ATF_CHECK_EQ(4096, (long)pst.mem_committed);
	ATF_CHECK_EQ(0, (long)pst.handles);
	ATF_CHECK_EQ(0, (long)pst.members);
	ATF_CHECK_EQ(0, (long)pst.charges);
	tm_op(RDOM_TEST_MEM_RELEASE, 0);
	ATF_CHECK_MSG(!child_listed(rfd, pid_, &st),
	    "the pair outlived its last token");
	/* the token's own domain shows the pin while the handle is open */
	p = mkdom(rfd, "m6b", &pid_);
	ATF_REQUIRE_EQ(0, tm_reserve(p, 1, 8, NULL));
	CHECK_MEM(st_of(p), UNLIM, 0, 8, 0, 1);
	ATF_REQUIRE_EQ(0, retire(p, pid_));
	ATF_REQUIRE_EQ(0, close(p));
	ATF_REQUIRE_MSG(child_listed(rfd, pid_, &pst), "retired domain gone");
	ATF_CHECK_EQ(1, (long)pst.charges);
	ATF_CHECK_EQ(8, (long)pst.mem_reserved);
	tm_op(RDOM_TEST_MEM_CANCEL, 1);
	ATF_CHECK_MSG(!child_listed(rfd, pid_, &st),
	    "the domain outlived its last token");
}

/* ----------------------------------------------------------- M7 / M8 --- */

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
 * The reserver has read the limit and not yet charged; the limit is lowered
 * (it succeeds: nothing is charged); the reserver must see the new limit.
 */
MEM_TC(m7_limit_lowered_after_read);
ATF_TC_BODY(m7_limit_lowered_after_read, tc)
{
	struct rsv a;
	pthread_t t;
	int rfd, d, one = 1;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "m7", NULL);
	ATF_REQUIRE_EQ(0, tm_limit(d, 1000));
	a = (struct rsv){ d, 0, 600, -1 };
	ATF_REQUIRE_EQ(0, sysctlbyname("debug.rdom.mem_before_cas_pause", NULL,
	    NULL, &one, sizeof(one)));
	ATF_REQUIRE_EQ(0, pthread_create(&t, NULL, rsv_thread, &a));
	ATF_REQUIRE_EQ(0, sysctl_wait("debug.rdom.mem_before_cas_pause_wait", 1));
	ATF_REQUIRE_EQ(0, tm_limit(d, 500));
	ATF_REQUIRE_EQ(0, sysctlbyname("debug.rdom.mem_before_cas_pause_release",
	    NULL, NULL, &one, sizeof(one)));
	ATF_REQUIRE_EQ(0, pthread_join(t, NULL));
	ATF_CHECK_EQ(ENOMEM, a.rc);
	CHECK_MEM(st_of(d), 500, 0, 0, 1, 0);
	ATF_CHECK_EQ(RDOM_CH_FREE, tm_state(0));
}

/*
 * The reserver has charged and not yet validated: lowering the limit below
 * its charge is EBUSY (the setter sees the charge), and the reservation then
 * succeeds against the unchanged limit.
 */
MEM_TC(m8_limit_lowered_after_charge);
ATF_TC_BODY(m8_limit_lowered_after_charge, tc)
{
	struct rsv a;
	pthread_t t;
	int rfd, d, one = 1;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "m8", NULL);
	ATF_REQUIRE_EQ(0, tm_limit(d, 1000));
	a = (struct rsv){ d, 0, 600, -1 };
	ATF_REQUIRE_EQ(0, sysctlbyname("debug.rdom.mem_after_cas_pause", NULL,
	    NULL, &one, sizeof(one)));
	ATF_REQUIRE_EQ(0, pthread_create(&t, NULL, rsv_thread, &a));
	ATF_REQUIRE_EQ(0, sysctl_wait("debug.rdom.mem_after_cas_pause_wait", 1));
	ATF_CHECK_EQ(EBUSY, tm_limit(d, 500));
	ATF_CHECK_EQ(0, tm_limit(d, 600));
	ATF_REQUIRE_EQ(0, sysctlbyname("debug.rdom.mem_after_cas_pause_release",
	    NULL, NULL, &one, sizeof(one)));
	ATF_REQUIRE_EQ(0, pthread_join(t, NULL));
	ATF_CHECK_EQ(0, a.rc);
	CHECK_MEM(st_of(d), 600, 0, 600, 0, 1);
}

/* ------------------------------------------------------------------ M9 --- */

#define	NT		8
#define	SLOTS_PER	64
#define	ITERS		20000
#define	NDOMS		3

static int stress_fd[NDOMS];		/* pod, c1, c2 */
static atomic_int stress_stop;
static atomic_int stress_bad;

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

	while (atomic_load(&stress_stop) == 0) {
		(void)tm_limit(stress_fd[0], (n++ & 1) ? lo : hi);
		(void)tm_limit(stress_fd[1], (n & 1) ? hi / 4 : hi / 3);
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
	ATF_CHECK_EQ(0, (long)st_of(d).capabilities);
	len = sizeof(feat);
	ATF_REQUIRE_EQ(0, sysctlbyname("kern.rdom.features", &feat, &len, NULL,
	    0));
	ATF_CHECK_EQ(0, (long)feat);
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
		atf_tc_skip("DEFERRED_NODEBUG_TIER: a test kernel; the cases "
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
		atf_tc_skip("DEFERRED_TO_PANIC_RUN=1: ends the guest; run with "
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
	ATF_TP_ADD_TC(tp, m4_hierarchy);
	ATF_TP_ADD_TC(tp, m5_misuse);
	ATF_TP_ADD_TC(tp, m6_teardown);
	ATF_TP_ADD_TC(tp, m7_limit_lowered_after_read);
	ATF_TP_ADD_TC(tp, m8_limit_lowered_after_charge);
	ATF_TP_ADD_TC(tp, m9_stress);
	ATF_TP_ADD_TC(tp, m10_no_policy_pin);
	ATF_TP_ADD_TC(tp, m11_production_kernel);
	ATF_TP_ADD_TC(tp, m12_double_release_panics);
	return (atf_no_error());
}
