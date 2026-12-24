/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 */

/*
 * Memory limits of resource domains in the VM system, slices E4a-1a/1b
 * (rdom(4); design rdom-e4-memory-vm-integration.md): pages are charged to
 * the domain that owns their object, at the place they are kept, and given
 * back where they leave.  The knob that sets a limit from
 * outside the kernel is not wired yet (E4a-1b and the flip), so the cases set
 * limits through the test driver of a test kernel (options
 * RDOM_FAULT_INJECTION) and skip with DEFERRED_TEST_KERNEL_TIER on any other.
 * The tests need the capability plane on (the owner of every limit decision
 * is the kernel, but the guests run with the plane on).
 *
 * Two kinds of case.  The `u*` cases drive the page and object primitives
 * through RDOM_TEST_VM, with no process in the way; the others run real
 * processes (a child joins a domain, maps memory, touches it) and read the
 * counters of the domain.  Every case that proves a check has a twin, named
 * r*, that turns the check off through a mutation switch
 * (debug.rdom.vm_mutate) and passes only if the check noticed.
 *
 * WARNING: RUN THESE ONLY IN A DISPOSABLE VM GUEST, NEVER ON A HOST.  The
 * cleanup of every case retires every child of the root domain.
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/ioctl.h>
#include <sys/ipc.h>
#include <sys/linker.h>
#include <sys/mman.h>
#include <sys/module.h>
#include <sys/mount.h>
#include <sys/procctl.h>
#include <sys/rdom.h>
#include <sys/rdom_faultinj.h>
#include <sys/shm.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/umtx.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define	UNLIM	RDOM_MEM_UNLIMITED

/* The ATF timeout of every case (VM_TC). */
#define	VM_TC_TIMEOUT_S		300
/*
 * The bound on a call that a regression would make spin in the kernel (a
 * refused page retried without end): a quarter of the case timeout, so the
 * case can lift the cause, let the call finish and fail before ATF kills it.
 * A working kernel answers at once; the answer, or the child's exit, ends the
 * wait, not this bound.
 */
#define	SPIN_BOUND_MS		(VM_TC_TIMEOUT_S * 1000 / 4)
/* The tmpfs mount of the 1b cases, at a fixed name the cleanup unmounts. */
#define	TMPFS_MNT		"/tmp/rdom-mem-vm-tmpfs"

/* Mutation switches (rdom_faultinj.h), local names. */
#define	M_NO_LIMIT_CHECK	RDOM_MUT_VM_NO_LIMIT_CHECK
#define	M_HOOK_REFUSES		RDOM_MUT_VM_HOOK_REFUSES_PLACEHOLDER
#define	M_OWNER_CURPROC		RDOM_MUT_VM_OWNER_FROM_CURPROC
#define	M_FOREIGN_AS_OWN	RDOM_MUT_VM_FOREIGN_AS_OWN
#define	M_RENAME_UNCHARGES	RDOM_MUT_VM_RENAME_UNCHARGES
#define	M_RENAME_NO_CREDIT	RDOM_MUT_VM_RENAME_NO_CREDIT
#define	M_SUB_SKIPPED		RDOM_MUT_VM_SUB_SKIPPED
#define	M_PREFLIGHT_OFF		RDOM_MUT_VM_PREFLIGHT_OFF
#define	M_NO_PENDING		RDOM_MUT_VM_NO_PENDING
#define	M_STORE_BYPASS		RDOM_MUT_VM_STORE_BYPASS
#define	M_NO_UNWIND		RDOM_MUT_VM_NO_UNWIND
#define	M_DETECT_OFF		RDOM_MUT_VM_DETECT_OFF
#define	M_TRANSFER		RDOM_MUT_VM_TRANSFER_ATTEMPT
#define	M_WALK_UP		RDOM_MUT_VM_WALK_UP_CHAIN
#define	M_COUNT_IN_TRAP		RDOM_MUT_VM_COUNT_IN_TRAP
#define	M_DEFER_REFUSES		RDOM_MUT_VM_DEFER_REFUSES
#define	M_COALESCE_ANY		RDOM_MUT_VM_COALESCE_ANY

/* The VM_ALLOC_* bits the driver passes on (sys/vm/vm_page.h). */
#define	A_DEFER			0x0004
#define	A_FORCE			0x0800

static int ctl = -1;
static uint64_t boot[2];
static int doms[64];
static int ndoms;

static long pgsz;

/* ------------------------------------------------------------ plumbing --- */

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
	pgsz = getpagesize();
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
mkdom(int pfd, const char *key)
{
	int fd;

	fd = open_key(pfd, key, RDOM_CREATE, NULL);
	ATF_REQUIRE_MSG(fd >= 0, "create %s: %s", key, strerror(errno));
	ATF_REQUIRE(ndoms < 64);
	doms[ndoms++] = fd;
	return (fd);
}

static struct rdom_state
st_of(int fd)
{
	struct rdom_info i;

	memset(&i, 0, sizeof(i));
	i.version = RDOM_VERSION;
	i.size = sizeof(i);
	i.fd = fd;
	ATF_REQUIRE_EQ_MSG(0, ioctl(ctl, RDOM_INFO, &i), "RDOM_INFO: %s",
	    strerror(errno));
	return (i.state);
}

static uint64_t
counted(int fd)
{

	return (st_of(fd).mem_counted);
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

static int
tm(struct rdom_test_mem *r)
{

	if (ioctl(ctl, RDOM_TEST_MEM, r) != 0)
		return (errno);
	return (0);
}

static int
set_limit(int fd, uint64_t v)
{
	struct rdom_test_mem r;

	memset(&r, 0, sizeof(r));
	r.op = RDOM_TEST_MEM_SET_LIMIT;
	r.fd = fd;
	r.bytes = v;
	return (tm(&r));
}

static void
set_limit_ok(int fd, uint64_t v)
{

	ATF_REQUIRE_EQ_MSG(0, set_limit(fd, v), "set limit %ju: %s",
	    (uintmax_t)v, strerror(errno));
}

static int
set_uint(const char *name, u_int v)
{

	return (sysctlbyname(name, NULL, NULL, &v, sizeof(v)));
}

static u_long
get_ulong(const char *name)
{
	u_long v;
	size_t len = sizeof(v);

	ATF_REQUIRE_MSG(sysctlbyname(name, &v, &len, NULL, 0) == 0, "%s: %s",
	    name, strerror(errno));
	return (v);
}

static u_int
get_uint(const char *name)
{
	u_int v;
	size_t len = sizeof(v);

	ATF_REQUIRE_MSG(sysctlbyname(name, &v, &len, NULL, 0) == 0, "%s: %s",
	    name, strerror(errno));
	return (v);
}

static void
mutate(u_int bits)
{

	ATF_REQUIRE_EQ_MSG(0, set_uint("debug.rdom.vm_mutate", bits),
	    "debug.rdom.vm_mutate: %s", strerror(errno));
}

/* Skip unless the kernel has the test driver (and set up ctl). */
static void
need_driver(void)
{
	struct rdom_test_vm r;

	ctl_open();
	memset(&r, 0, sizeof(r));
	r.op = RDOM_TEST_VM_HAS_ROOM;
	r.fd = -1;
	r.count = 1;
	if (ioctl(ctl, RDOM_TEST_VM, &r) != 0 && errno == ENOTTY)
		atf_tc_skip("DEFERRED_TEST_KERNEL_TIER: the kernel has no rdom "
		    "test driver (options RDOM_FAULT_INJECTION, GENERIC-TEST): "
		    "run with KERNEL_TIER=test");
}

/* A red twin (ru*, rp*, rs*) leaves skewed books on purpose. */
static bool
is_twin(const char *name)
{

	return (name[0] == 'r' && (name[1] == 'u' || name[1] == 'p' ||
	    name[1] == 's'));
}

static void
cleanup_common(bool twin)
{
	struct rdom_test_vm r;
	u_int i;

	(void)set_uint("debug.rdom.vm_mutate", 0);
	(void)set_uint("debug.rdom.vm_alloc_fail_hits", 0);
	(void)set_uint("debug.rdom.vm_defer_fail_hits", 0);
	(void)set_uint("debug.rdom.vm_contig_fail_hits", 0);
	(void)unmount(TMPFS_MNT, MNT_FORCE);
	(void)rmdir(TMPFS_MNT);
	(void)set_uint("vm.pfault_oom_wait", 10);
	/* A failed swap case leaves its md swap device on: take it off. */
	(void)system("swapoff -a >/dev/null 2>&1; "
	    "for u in $(mdconfig -l); do mdconfig -d -u $u -o force; done "
	    ">/dev/null 2>&1");
	(void)set_uint("debug.rdom.swapon_after_pending_pause", 0);
	(void)set_uint("debug.rdom.swapon_after_pending_pause_release", 1);
	(void)set_uint("debug.rdom.setter_after_nlimited_pause", 0);
	(void)set_uint("debug.rdom.setter_after_nlimited_pause_release", 1);

	/*
	 * Only a red twin may leave wrong books: for it, misuse is counted, not
	 * fatal, and a counter mutation (SUB_NO_UNDERFLOW, which changes nothing
	 * else) turns off the reclaim-with-bytes assertion of the domain it
	 * skewed.  A green case runs its cleanup with every assertion armed: a
	 * leak of the code under test panics the guest here.
	 */
	if (twin) {
		(void)set_uint("debug.rdom.mem_misuse_survive", 1);
		(void)set_uint("debug.rdom.mem_mutate",
		    RDOM_MUT_SUB_NO_UNDERFLOW);
	}
	ctl = open("/dev/rdom", O_RDWR);
	if (ctl >= 0) {
		for (i = 0; i < RDOM_TEST_VM_SLOTS; i++) {
			memset(&r, 0, sizeof(r));
			r.op = RDOM_TEST_VM_SURVIVOR_FREE;
			r.slot = i;
			(void)ioctl(ctl, RDOM_TEST_VM, &r);
			memset(&r, 0, sizeof(r));
			r.op = RDOM_TEST_VM_DESTROY;
			r.slot = i;
			(void)ioctl(ctl, RDOM_TEST_VM, &r);
		}
	}
	scrub_root();
	(void)set_uint("debug.rdom.mem_mutate", 0);
	(void)set_uint("debug.rdom.mem_misuse_survive", 0);
}

#define	VM_TC(n)							\
	ATF_TC_WITH_CLEANUP(n);						\
	ATF_TC_HEAD(n, tc)						\
	{								\
		atf_tc_set_md_var(tc, "require.user", "root");		\
		atf_tc_set_md_var(tc, "timeout",			\
		    __XSTRING(VM_TC_TIMEOUT_S));			\
	}								\
	ATF_TC_CLEANUP(n, tc)						\
	{								\
		cleanup_common(is_twin(#n));				\
	}

/* The page and object driver. */
static int
vmop(struct rdom_test_vm *r)
{

	if (ioctl(ctl, RDOM_TEST_VM, r) != 0)
		return (errno);
	return (0);
}

static int
vm(u_int op, u_int slot, u_int slot2, uint64_t pindex, uint64_t count,
    uint64_t flags, int fd)
{
	struct rdom_test_vm r;

	memset(&r, 0, sizeof(r));
	r.op = op;
	r.slot = slot;
	r.slot2 = slot2;
	r.pindex = pindex;
	r.count = count;
	r.flags = flags;
	r.fd = fd;
	return (vmop(&r));
}

#define	VM_OK(...)	ATF_REQUIRE_EQ_MSG(0, vm(__VA_ARGS__), "%s", \
			    strerror(errno))

struct vmstate {
	uint64_t tally, resident, marked, unmarked, backing, owner;
};

static struct vmstate
vm_state(u_int slot)
{
	struct rdom_test_vm r;
	struct vmstate s;

	memset(&r, 0, sizeof(r));
	r.op = RDOM_TEST_VM_STATE;
	r.slot = slot;
	ATF_REQUIRE_EQ_MSG(0, vmop(&r), "STATE: %s", strerror(errno));
	s.tally = r.out[0];
	s.resident = r.out[1];
	s.marked = r.out[2];
	s.unmarked = r.out[3];
	s.backing = r.out[4];
	s.owner = r.out[5];
	return (s);
}

static void
vm_create(u_int slot, int fd, uint64_t npages)
{

	VM_OK(RDOM_TEST_VM_CREATE, slot, 0, 0, npages, 0, fd);
}

/* The books of every owned object agree with their pages (invariant I1). */
static void
walk_clean(void)
{
	struct rdom_test_vm r;

	memset(&r, 0, sizeof(r));
	r.op = RDOM_TEST_VM_WALK;
	ATF_REQUIRE_EQ_MSG(0, vmop(&r), "WALK: %s", strerror(errno));
	ATF_CHECK_EQ_MSG(0, r.walk[1], "%ju object(s) with a wrong tally",
	    (uintmax_t)r.walk[1]);
	ATF_CHECK_EQ_MSG(0, r.walk[2], "%ju resident unmarked page(s) in owned "
	    "objects", (uintmax_t)r.walk[2]);
}

/* The owner of a process's address space and its domain, to stderr. */
static void
vmowner_report(const char *where, pid_t pid)
{
	struct rdom_test_vm r;

	memset(&r, 0, sizeof(r));
	r.op = RDOM_TEST_VM_VMOWNER;
	r.count = pid;
	if (vmop(&r) != 0)
		return;
	fprintf(stderr, "vmowner[%s]: pid %d vmspace owner %ju domain %ju\n",
	    where, (int)pid, (uintmax_t)r.out[0], (uintmax_t)r.out[1]);
}

/* Print what the walk sees: owned objects, bad tallies, unmarked, marked. */
static void
walk_report(const char *where)
{
	struct rdom_test_vm r;
	u_int i;

	memset(&r, 0, sizeof(r));
	r.op = RDOM_TEST_VM_WALK;
	if (vmop(&r) != 0)
		return;
	fprintf(stderr, "walk[%s]: objects %ju bad %ju unmarked %ju marked %ju",
	    where, (uintmax_t)r.walk[0], (uintmax_t)r.walk[1],
	    (uintmax_t)r.walk[2], (uintmax_t)r.walk[3]);
	for (i = 0; i < r.ndom; i++)
		fprintf(stderr, " dom%ju=%ju", (uintmax_t)r.dom[i][0],
		    (uintmax_t)r.dom[i][1]);
	fprintf(stderr, "\n");
}

static uint64_t
walk_bad_objects(void)
{
	struct rdom_test_vm r;

	memset(&r, 0, sizeof(r));
	r.op = RDOM_TEST_VM_WALK;
	ATF_REQUIRE_EQ_MSG(0, vmop(&r), "WALK: %s", strerror(errno));
	return (r.walk[1]);
}

/* A gate of every case: nothing was charged by a site the table lacks. */
static void
gate_counters(u_long unclassified0, u_long overcommit0, u_long misuse0)
{

	ATF_CHECK_EQ_MSG(unclassified0, get_ulong("kern.rdom.mem_unclassified"),
	    "kern.rdom.mem_unclassified moved");
	ATF_CHECK_EQ_MSG(overcommit0, get_ulong("kern.rdom.mem_overcommit"),
	    "kern.rdom.mem_overcommit moved");
	ATF_CHECK_EQ_MSG(misuse0, get_ulong("kern.rdom.mem_misuse"),
	    "kern.rdom.mem_misuse moved");
}

/* ----------------------------------------------------- child processes --- */

struct child {
	pid_t	pid;
	int	to;	/* parent writes, child reads */
	int	from;	/* child writes, parent reads */
};

struct result {
	int	ok;		/* pages touched or calls that succeeded */
	int	sig;		/* the signal that ended the sequence */
	int	code;		/* its si_code */
	int	err;		/* an errno */
	int	extra[4];
};

static sigjmp_buf jb;
static volatile sig_atomic_t gotsig, gotcode;

static void
on_sig(int sig, siginfo_t *si, void *uc __unused)
{

	gotsig = sig;
	gotcode = si->si_code;
	siglongjmp(jb, 1);
}

static void
catch_signals(void)
{
	struct sigaction sa;

	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = on_sig;
	sa.sa_flags = SA_SIGINFO | SA_NODEFER;
	sigemptyset(&sa.sa_mask);
	(void)sigaction(SIGBUS, &sa, NULL);
	(void)sigaction(SIGSEGV, &sa, NULL);
}

/* Touch (write) n pages from p; fill in how far it got. */
static void
touch(volatile char *p, int n, int first, struct result *res)
{
	int i;

	gotsig = 0;
	for (i = first; i < first + n; i++) {
		if (sigsetjmp(jb, 1) != 0) {
			res->sig = gotsig;
			res->code = gotcode;
			return;
		}
		p[(size_t)i * pgsz] = 1;
		res->ok++;
	}
}

/* Read n pages from p. */
static void
readpages(volatile char *p, int n, int first, struct result *res)
{
	volatile char c __unused;
	int i;

	gotsig = 0;
	for (i = first; i < first + n; i++) {
		if (sigsetjmp(jb, 1) != 0) {
			res->sig = gotsig;
			res->code = gotcode;
			return;
		}
		c = p[(size_t)i * pgsz];
		res->ok++;
	}
}

static void
say(int fd, char c)
{

	(void)write(fd, &c, 1);
}

static char
hear(int fd)
{
	char c;

	if (read(fd, &c, 1) != 1)
		_exit(90);
	return (c);
}

typedef void (*childfn)(int rd, int wr, void *arg);

/* A child that joins domain `fd` (if >= 0), then runs fn. */
static struct child
spawn_internal(int joinfd, childfn fn, void *arg, bool close_ctl)
{
	struct child c;
	int p1[2], p2[2];

	ATF_REQUIRE_EQ(0, pipe(p1));
	ATF_REQUIRE_EQ(0, pipe(p2));
	c.pid = fork();
	ATF_REQUIRE(c.pid >= 0);
	if (c.pid == 0) {
		close(p1[1]);
		close(p2[0]);
		if (close_ctl && ctl >= 0)
			close(ctl);
		catch_signals();
		if (joinfd >= 0 && rjoin(joinfd) != 0) {
			(void)dprintf(STDERR_FILENO, "rdom child join failed: %s\n",
			    strerror(errno));
			_exit(91);
		}
		fn(p1[0], p2[1], arg);
		_exit(0);
	}
	close(p1[0]);
	close(p2[1]);
	c.to = p1[1];
	c.from = p2[0];
	return (c);
}

static struct child
spawn(int joinfd, childfn fn, void *arg)
{

	return (spawn_internal(joinfd, fn, arg, true));
}

static struct child
spawn_with_ctl(int joinfd, childfn fn, void *arg)
{

	return (spawn_internal(joinfd, fn, arg, false));
}

static char
child_hear(struct child *c)
{
	char ch;
	int status;

	if (read(c->from, &ch, 1) != 1) {
		(void)waitpid(c->pid, &status, 0);
		ATF_REQUIRE_MSG(false, "child %d ended status %#x: %s",
		    (int)c->pid, status, strerror(errno));
	}
	return (ch);
}

static void
child_say(struct child *c, char ch)
{

	ATF_REQUIRE_EQ(1, write(c->to, &ch, 1));
}

static struct result
child_result(struct child *c)
{
	struct result r;

	struct pollfd pfd;
	char cmd[64];
	int n;

	pfd.fd = c->from;
	pfd.events = POLLIN;
	n = poll(&pfd, 1, 30000);
	if (n == 0) {
		fprintf(stderr, "child %d silent for 30 s:\n", (int)c->pid);
		snprintf(cmd, sizeof(cmd), "procstat -kk %d >&2", (int)c->pid);
		(void)system(cmd);
		(void)kill(c->pid, SIGKILL);
		atf_tc_fail("child %d did not answer", (int)c->pid);
	}
	if (read(c->from, &r, sizeof(r)) != (ssize_t)sizeof(r)) {
		int status = 0;

		(void)waitpid(c->pid, &status, 0);
		atf_tc_fail("child %d ended without a result, status %#x",
		    (int)c->pid, status);
	}
	return (r);
}

static void
child_wait(struct child *c, int expect)
{
	int status;

	ATF_REQUIRE_EQ(c->pid, waitpid(c->pid, &status, 0));
	close(c->to);
	close(c->from);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == expect,
	    "child status %#x, wanted exit %d", status, expect);
}

static void
send_result(int wr, struct result *r)
{

	(void)write(wr, r, sizeof(*r));
}

/* ------------------------------------------------- the child programs --- */

struct touch_arg {
	int	map;	/* pages to map */
	int	n;	/* pages to touch */
};

/*
 * Map pages after the join, say ready, wait for the go, touch n of them,
 * report.
 */
static void
child_touch(int rd, int wr, void *argv)
{
	struct touch_arg *a = argv;
	struct result res;
	char *p;

	memset(&res, 0, sizeof(res));
	p = mmap(NULL, (size_t)a->map * pgsz, PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_PRIVATE, -1, 0);
	if (p == MAP_FAILED)
		_exit(92);
	say(wr, 'R');
	(void)hear(rd);
	touch(p, a->n, 0, &res);
	send_result(wr, &res);
	(void)hear(rd);
	/* The next step of a case: unmap, or leave. */
	if (munmap(p, (size_t)a->map * pgsz) != 0)
		_exit(93);
	say(wr, 'U');
	(void)hear(rd);
}

/* ===========================================================  u cases --- */

/* u1: a page is charged when it is allocated and given back when freed. */
VM_TC(u1_charge_and_free);
ATF_TC_BODY(u1_charge_and_free, tc)
{
	struct rdom_state st;
	u_long u0, o0, m0;
	int rfd, d;

	need_driver();
	u0 = get_ulong("kern.rdom.mem_unclassified");
	o0 = get_ulong("kern.rdom.mem_overcommit");
	m0 = get_ulong("kern.rdom.mem_misuse");
	rfd = root_fd();
	d = mkdom(rfd, "u1");
	vm_create(0, d, 16);
	VM_OK(RDOM_TEST_VM_ALLOC, 0, 0, 0, 0, 0, -1);
	VM_OK(RDOM_TEST_VM_ALLOC, 0, 0, 1, 0, 0, -1);
	ATF_CHECK_EQ_MSG(2 * pgsz, (long)counted(d), "counted %ju", (uintmax_t)counted(d));
	ATF_CHECK_EQ(2U, vm_state(0).tally);
	ATF_CHECK_EQ(2U, vm_state(0).marked);
	walk_clean();
	VM_OK(RDOM_TEST_VM_FREE, 0, 0, 0, 0, 0, -1);
	ATF_CHECK_EQ_MSG(pgsz, (long)counted(d), "counted %ju", (uintmax_t)counted(d));
	ATF_CHECK_EQ(1U, vm_state(0).tally);
	VM_OK(RDOM_TEST_VM_DESTROY, 0, 0, 0, 0, 0, -1);
	st = st_of(d);
	ATF_CHECK_EQ(0U, st.mem_counted);
	ATF_CHECK_EQ(0U, st.mem_committed);
	walk_clean();
	gate_counters(u0, o0, m0);
}

VM_TC(ru1_removal_does_not_uncharge);
ATF_TC_BODY(ru1_removal_does_not_uncharge, tc)
{
	int rfd, d;

	need_driver();
	(void)set_uint("debug.rdom.mem_misuse_survive", 1);
	rfd = root_fd();
	d = mkdom(rfd, "ru1");
	vm_create(0, d, 16);
	VM_OK(RDOM_TEST_VM_ALLOC, 0, 0, 0, 0, 0, -1);
	mutate(M_SUB_SKIPPED);
	VM_OK(RDOM_TEST_VM_FREE, 0, 0, 0, 0, 0, -1);
	mutate(0);
	/* The charge outlived the page: what the check is there to prevent. */
	ATF_CHECK_EQ_MSG(pgsz, (long)counted(d), "counted %ju", (uintmax_t)counted(d));
	(void)set_uint("debug.rdom.mem_misuse_survive", 1);
}

/* u2: a limit refuses the page; nothing is charged by a refusal. */
VM_TC(u2_limit_refuses);
ATF_TC_BODY(u2_limit_refuses, tc)
{
	struct rdom_state st;
	int rfd, d;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "u2");
	set_limit_ok(d, 2 * pgsz);
	vm_create(0, d, 16);
	VM_OK(RDOM_TEST_VM_ALLOC, 0, 0, 0, 0, 0, -1);
	VM_OK(RDOM_TEST_VM_ALLOC, 0, 0, 1, 0, 0, -1);
	ATF_CHECK_EQ(ENOMEM, vm(RDOM_TEST_VM_ALLOC, 0, 0, 2, 0, 0, -1));
	st = st_of(d);
	ATF_CHECK_EQ(2 * pgsz, (long)st.mem_counted);
	ATF_CHECK_EQ(1U, st.mem_failcnt);
	ATF_CHECK_EQ(2U, vm_state(0).resident);
	/* A page freed makes room again. */
	VM_OK(RDOM_TEST_VM_FREE, 0, 0, 0, 0, 0, -1);
	VM_OK(RDOM_TEST_VM_ALLOC, 0, 0, 2, 0, 0, -1);
	walk_clean();
}

VM_TC(ru2_no_limit_check);
ATF_TC_BODY(ru2_no_limit_check, tc)
{
	int rfd, d;

	need_driver();
	(void)set_uint("debug.rdom.mem_misuse_survive", 1);
	rfd = root_fd();
	d = mkdom(rfd, "ru2");
	set_limit_ok(d, pgsz);
	vm_create(0, d, 16);
	mutate(M_NO_LIMIT_CHECK);
	VM_OK(RDOM_TEST_VM_ALLOC, 0, 0, 0, 0, 0, -1);
	VM_OK(RDOM_TEST_VM_ALLOC, 0, 0, 1, 0, 0, -1);
	mutate(0);
	/* The twin: the second page went in over the limit. */
	ATF_CHECK_EQ_MSG(2 * pgsz, (long)counted(d), "counted %ju", (uintmax_t)counted(d));
}

/* u3: a deferred page is not charged; it is when it is marked, or refused. */
VM_TC(u3_defer_then_mark);
ATF_TC_BODY(u3_defer_then_mark, tc)
{
	struct rdom_state st;
	int rfd, d;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "u3");
	set_limit_ok(d, pgsz);
	vm_create(0, d, 16);
	/* Two placeholders: neither charged, so neither is refused. */
	VM_OK(RDOM_TEST_VM_ALLOC, 0, 0, 0, 0, A_DEFER, -1);
	VM_OK(RDOM_TEST_VM_ALLOC, 0, 0, 1, 0, A_DEFER, -1);
	st = st_of(d);
	ATF_CHECK_EQ(0U, st.mem_counted);
	ATF_CHECK_EQ(0U, st.mem_failcnt);
	ATF_CHECK_EQ(2U, vm_state(0).unmarked);
	VM_OK(RDOM_TEST_VM_MARK, 0, 0, 0, 0, 0, -1);
	ATF_CHECK_EQ_MSG(pgsz, (long)counted(d), "counted %ju", (uintmax_t)counted(d));
	/* The second is refused where it is kept; the page stays, unmarked. */
	ATF_CHECK_EQ(ENOMEM, vm(RDOM_TEST_VM_MARK, 0, 0, 1, 0, 0, -1));
	ATF_CHECK_EQ_MSG(pgsz, (long)counted(d), "counted %ju", (uintmax_t)counted(d));
	ATF_CHECK_EQ(1U, st_of(d).mem_failcnt);
	VM_OK(RDOM_TEST_VM_FREE, 0, 0, 1, 0, 0, -1);
	/* Freeing an unmarked page gives nothing back. */
	ATF_CHECK_EQ_MSG(pgsz, (long)counted(d), "counted %ju", (uintmax_t)counted(d));
	walk_clean();
}

/* u4: a forced page is charged over the limit and counted as an overcommit. */
VM_TC(u4_force);
ATF_TC_BODY(u4_force, tc)
{
	struct rdom_state st;
	u_long o0;
	int rfd, d;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "u4");
	set_limit_ok(d, pgsz);
	vm_create(0, d, 16);
	o0 = get_ulong("kern.rdom.mem_overcommit");
	VM_OK(RDOM_TEST_VM_ALLOC, 0, 0, 0, 0, 0, -1);
	VM_OK(RDOM_TEST_VM_ALLOC, 0, 0, 1, 0, A_FORCE, -1);
	st = st_of(d);
	ATF_CHECK_EQ(2 * pgsz, (long)st.mem_counted);
	ATF_CHECK_EQ(1U, st.mem_overcommit);
	ATF_CHECK_EQ(o0 + 1, get_ulong("kern.rdom.mem_overcommit"));
	walk_clean();
	/* An exact limit below the usage cannot be set while it is there. */
	ATF_CHECK_EQ(EBUSY, set_limit(d, 0));
}

/* u5: a charge is given back when the allocation fails after it. */
VM_TC(u5_unwind);
ATF_TC_BODY(u5_unwind, tc)
{
	int rfd, d;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "u5");
	vm_create(0, d, 16);
	ATF_REQUIRE_EQ(0, set_uint("debug.rdom.vm_alloc_fail_hits", 2));
	ATF_CHECK_EQ(ENOMEM, vm(RDOM_TEST_VM_ALLOC, 0, 0, 0, 0, 0, -1));
	ATF_CHECK_EQ(ENOMEM, vm(RDOM_TEST_VM_ALLOC, 0, 0, 0, 0, 0, -1));
	ATF_CHECK_EQ(0U, counted(d));
	ATF_CHECK_EQ(0U, vm_state(0).resident);
	VM_OK(RDOM_TEST_VM_ALLOC, 0, 0, 0, 0, 0, -1);
	ATF_CHECK_EQ_MSG(pgsz, (long)counted(d), "counted %ju", (uintmax_t)counted(d));
	walk_clean();
}

VM_TC(ru5_no_unwind);
ATF_TC_BODY(ru5_no_unwind, tc)
{
	int rfd, d;

	need_driver();
	(void)set_uint("debug.rdom.mem_misuse_survive", 1);
	rfd = root_fd();
	d = mkdom(rfd, "ru5");
	vm_create(0, d, 16);
	mutate(M_NO_UNWIND);
	ATF_REQUIRE_EQ(0, set_uint("debug.rdom.vm_alloc_fail_hits", 1));
	ATF_CHECK_EQ(ENOMEM, vm(RDOM_TEST_VM_ALLOC, 0, 0, 0, 0, 0, -1));
	mutate(0);
	/* The twin: the charge of the failed allocation stayed. */
	ATF_CHECK_EQ_MSG(pgsz, (long)counted(d), "counted %ju", (uintmax_t)counted(d));
	ATF_CHECK_EQ(0U, vm_state(0).resident);
}

/* u6: the end of an object gives every charge back at once. */
VM_TC(u6_terminate);
ATF_TC_BODY(u6_terminate, tc)
{
	int rfd, d, i;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "u6");
	vm_create(0, d, 64);
	for (i = 0; i < 40; i++)
		VM_OK(RDOM_TEST_VM_ALLOC, 0, 0, i, 0, 0, -1);
	ATF_CHECK_EQ_MSG(40 * pgsz, (long)counted(d), "counted %ju", (uintmax_t)counted(d));
	VM_OK(RDOM_TEST_VM_DESTROY, 0, 0, 0, 0, 0, -1);
	ATF_CHECK_EQ(0U, counted(d));
	ATF_CHECK_EQ(0U, st_of(d).mem_committed);
	walk_clean();
}

/* A page of the object that something else still holds leaves uncharged. */
VM_TC(u6b_survivor);
ATF_TC_BODY(u6b_survivor, tc)
{
	int rfd, d;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "u6b");
	vm_create(0, d, 16);
	VM_OK(RDOM_TEST_VM_ALLOC, 0, 0, 0, 0, 0, -1);
	VM_OK(RDOM_TEST_VM_ALLOC, 0, 0, 1, 0, 0, -1);
	VM_OK(RDOM_TEST_VM_WIRE, 0, 0, 1, 0, 0, -1);
	VM_OK(RDOM_TEST_VM_DESTROY, 0, 0, 0, 0, 0, -1);
	/* Both pages are uncharged, though one stays in memory (documented). */
	ATF_CHECK_EQ(0U, counted(d));
	walk_clean();
	VM_OK(RDOM_TEST_VM_SURVIVOR_FREE, 0, 0, 0, 0, 0, -1);
	ATF_CHECK_EQ(0U, counted(d));
}

/* u7: a tally that does not match the pages is noticed when the object ends. */
VM_TC(u7_imbalance_detected);
ATF_TC_BODY(u7_imbalance_detected, tc)
{
	u_long m0;
	int rfd, d;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "u7");
	vm_create(0, d, 16);
	VM_OK(RDOM_TEST_VM_ALLOC, 0, 0, 0, 0, 0, -1);
	VM_OK(RDOM_TEST_VM_SKEW, 0, 0, 0, 0, 0, -1);
	ATF_CHECK_EQ(1U, walk_bad_objects());
	ATF_REQUIRE_EQ(0, set_uint("debug.rdom.mem_misuse_survive", 1));
	m0 = get_ulong("kern.rdom.mem_misuse");
	VM_OK(RDOM_TEST_VM_DESTROY, 0, 0, 0, 0, 0, -1);
	/*
	 * Two: the tally that does not match the pages, and the give-back of
	 * a charge the domain never had (the skew was never charged).
	 */
	ATF_CHECK_EQ_MSG(m0 + 2, get_ulong("kern.rdom.mem_misuse"),
	    "misuse %lu was %lu", get_ulong("kern.rdom.mem_misuse"), m0);
	/* What the object still said it held is given back: the books are right. */
	ATF_CHECK_EQ(0U, st_of(d).mem_counted);
	ATF_CHECK_EQ(0U, walk_bad_objects());
}

VM_TC(ru7_detect_off);
ATF_TC_BODY(ru7_detect_off, tc)
{
	u_long m0;
	int rfd, d;

	need_driver();
	(void)set_uint("debug.rdom.mem_misuse_survive", 1);
	rfd = root_fd();
	d = mkdom(rfd, "ru7");
	vm_create(0, d, 16);
	VM_OK(RDOM_TEST_VM_ALLOC, 0, 0, 0, 0, 0, -1);
	VM_OK(RDOM_TEST_VM_SKEW, 0, 0, 0, 0, 0, -1);
	ATF_REQUIRE_EQ(0, set_uint("debug.rdom.mem_misuse_survive", 1));
	m0 = get_ulong("kern.rdom.mem_misuse");
	mutate(M_DETECT_OFF);
	VM_OK(RDOM_TEST_VM_DESTROY, 0, 0, 0, 0, 0, -1);
	mutate(0);
	/* The twin: nothing was counted. */
	ATF_CHECK_EQ(m0, get_ulong("kern.rdom.mem_misuse"));
}

/* u8: a skew in the books fails the walk (the walk itself is a check). */
VM_TC(u8_walk_sees_a_skew);
ATF_TC_BODY(u8_walk_sees_a_skew, tc)
{
	struct rdom_test_vm r;
	int rfd, d;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "u8");
	vm_create(0, d, 16);
	VM_OK(RDOM_TEST_VM_ALLOC, 0, 0, 0, 0, 0, -1);
	VM_OK(RDOM_TEST_VM_ALLOC, 0, 0, 1, 0, A_DEFER, -1);
	memset(&r, 0, sizeof(r));
	r.op = RDOM_TEST_VM_WALK;
	ATF_REQUIRE_EQ(0, vmop(&r));
	/* The deferred page is resident and unmarked: the walk reports it. */
	ATF_CHECK_EQ(1U, r.walk[2]);
	ATF_CHECK_EQ(1U, r.walk[3]);
	ATF_CHECK_EQ(1U, r.ndom);
	ATF_CHECK_EQ(1U, r.dom[0][1]);
}

/* u9: collapse of two objects of one owner moves the charge with the pages. */
VM_TC(u9_collapse_same_owner);
ATF_TC_BODY(u9_collapse_same_owner, tc)
{
	struct vmstate s;
	int rfd, d, i;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "u9");
	vm_create(0, d, 16);
	for (i = 0; i < 6; i++)
		VM_OK(RDOM_TEST_VM_ALLOC, 0, 0, i, 0, 0, -1);
	VM_OK(RDOM_TEST_VM_SHADOW, 0, 1, 0, 0, 0, -1);
	/* The shadow of the same owner took over the pages of its backing. */
	s = vm_state(1);
	ATF_CHECK_EQ(0U, s.backing);
	ATF_CHECK_EQ(6U, s.resident);
	ATF_CHECK_EQ(6U, s.tally);
	ATF_CHECK_EQ_MSG(6 * pgsz, (long)counted(d), "counted %ju", (uintmax_t)counted(d));
	walk_clean();
	VM_OK(RDOM_TEST_VM_DESTROY, 1, 0, 0, 0, 0, -1);
	ATF_CHECK_EQ(0U, counted(d));
}

/* u10: objects of different owners are not collapsed; each keeps its pages. */
VM_TC(u10_collapse_other_owner);
ATF_TC_BODY(u10_collapse_other_owner, tc)
{
	struct vmstate s;
	int rfd, a, b, i;

	need_driver();
	rfd = root_fd();
	a = mkdom(rfd, "u10a");
	b = mkdom(rfd, "u10b");
	vm_create(0, a, 16);
	for (i = 0; i < 4; i++)
		VM_OK(RDOM_TEST_VM_ALLOC, 0, 0, i, 0, 0, -1);
	VM_OK(RDOM_TEST_VM_SHADOW, 0, 1, 0, 0, 0, b);
	s = vm_state(1);
	ATF_CHECK_EQ(1U, s.backing);
	ATF_CHECK_EQ(0U, s.resident);
	ATF_CHECK_EQ_MSG(4 * pgsz, (long)counted(a), "counted %ju", (uintmax_t)counted(a));
	ATF_CHECK_EQ(0U, counted(b));
	VM_OK(RDOM_TEST_VM_COLLAPSE, 1, 0, 0, 0, 0, -1);
	ATF_CHECK_EQ(1U, vm_state(1).backing);
	ATF_CHECK_EQ_MSG(4 * pgsz, (long)counted(a), "counted %ju", (uintmax_t)counted(a));
	walk_clean();
	VM_OK(RDOM_TEST_VM_DESTROY, 1, 0, 0, 0, 0, -1);
	ATF_CHECK_EQ(0U, counted(a));
}

VM_TC(ru10_collapse_across_owners);
ATF_TC_BODY(ru10_collapse_across_owners, tc)
{
	int rfd, a, b, i;

	need_driver();
	(void)set_uint("debug.rdom.mem_misuse_survive", 1);
	rfd = root_fd();
	a = mkdom(rfd, "ru10a");
	b = mkdom(rfd, "ru10b");
	vm_create(0, a, 16);
	for (i = 0; i < 4; i++)
		VM_OK(RDOM_TEST_VM_ALLOC, 0, 0, i, 0, 0, -1);
	(void)set_uint("debug.rdom.mem_misuse_survive", 1);
	mutate(M_TRANSFER);
	VM_OK(RDOM_TEST_VM_SHADOW, 0, 1, 0, 0, 0, b);
	mutate(0);
	/*
	 * The twin: the pages moved to the shadow of another owner and kept
	 * the charge of the first: the books no longer agree with the pages.
	 */
	ATF_CHECK_EQ(0U, vm_state(1).backing);
	ATF_CHECK_MSG(walk_bad_objects() != 0 || counted(b) != 4 * (uint64_t)pgsz,
	    "the books still agree after a transfer between owners");
}

/* u11: the page frame of a charged page is moved: the charge stays. */
VM_TC(u11_reclaim_moves_the_mark);
ATF_TC_BODY(u11_reclaim_moves_the_mark, tc)
{
	int rfd, d, e;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "u11");
	vm_create(0, d, 16);
	VM_OK(RDOM_TEST_VM_ALLOC, 0, 0, 0, 0, 0, -1);
	e = vm(RDOM_TEST_VM_RECLAIM, 0, 0, 0, 0, 0, -1);
	if (e != 0)
		atf_tc_skip("the page frame cannot be reclaimed here: %s",
		    strerror(e));
	ATF_CHECK_EQ_MSG(pgsz, (long)counted(d), "counted %ju", (uintmax_t)counted(d));
	ATF_CHECK_EQ(1U, vm_state(0).marked);
	ATF_CHECK_EQ(1U, vm_state(0).tally);
	walk_clean();
	VM_OK(RDOM_TEST_VM_FREE, 0, 0, 0, 0, 0, -1);
	ATF_CHECK_EQ(0U, counted(d));
}

/* u12: the advisory room test: exact at the boundary, a parent's limit too. */
VM_TC(u12_has_room);
ATF_TC_BODY(u12_has_room, tc)
{
	struct rdom_test_vm r;
	struct rdom_state st;
	int rfd, p, c;

	need_driver();
	rfd = root_fd();
	p = mkdom(rfd, "u12p");
	c = open_key(p, "c", RDOM_CREATE, NULL);
	ATF_REQUIRE(c >= 0);
	doms[ndoms++] = c;
	set_limit_ok(p, 3 * pgsz);
	set_limit_ok(c, 5 * pgsz);
	memset(&r, 0, sizeof(r));
	r.op = RDOM_TEST_VM_HAS_ROOM;
	r.fd = c;
	r.count = 3 * pgsz;
	ATF_REQUIRE_EQ(0, vmop(&r));
	ATF_CHECK_EQ(1U, r.out[0]);
	r.count = 3 * pgsz + 1;
	ATF_REQUIRE_EQ(0, vmop(&r));
	ATF_CHECK_EQ(0U, r.out[0]);	/* the parent's limit, not the child's */
	st = st_of(p);
	ATF_CHECK_EQ(0U, st.mem_failcnt);
	st = st_of(c);
	ATF_CHECK_EQ(0U, st.mem_failcnt);	/* a test counts nothing */
	/* Usage moves the boundary. */
	vm_create(0, c, 16);
	VM_OK(RDOM_TEST_VM_ALLOC, 0, 0, 0, 0, 0, -1);
	r.count = 2 * pgsz;
	ATF_REQUIRE_EQ(0, vmop(&r));
	ATF_CHECK_EQ(1U, r.out[0]);
	r.count = 2 * pgsz + 1;
	ATF_REQUIRE_EQ(0, vmop(&r));
	ATF_CHECK_EQ(0U, r.out[0]);
	ATF_CHECK_EQ(0U, st_of(p).mem_failcnt);
	/* No domain: always room. */
	r.fd = -1;
	r.count = (uint64_t)1 << 40;
	ATF_REQUIRE_EQ(0, vmop(&r));
	ATF_CHECK_EQ(1U, r.out[0]);
}

/* u13: a page renamed between objects of one owner keeps its charge. */
VM_TC(u13_rename_same_owner);
ATF_TC_BODY(u13_rename_same_owner, tc)
{
	int rfd, d;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "u13");
	vm_create(0, d, 16);
	vm_create(1, d, 16);
	VM_OK(RDOM_TEST_VM_ALLOC, 0, 0, 3, 0, 0, -1);
	VM_OK(RDOM_TEST_VM_RENAME, 0, 1, 3, 0, 0, -1);
	ATF_CHECK_EQ_MSG(pgsz, (long)counted(d), "counted %ju", (uintmax_t)counted(d));
	ATF_CHECK_EQ(0U, vm_state(0).tally);
	ATF_CHECK_EQ(1U, vm_state(1).tally);
	ATF_CHECK_EQ(1U, vm_state(1).marked);
	walk_clean();
	VM_OK(RDOM_TEST_VM_DESTROY, 1, 0, 0, 0, 0, -1);
	ATF_CHECK_EQ(0U, counted(d));
}

/* u14: the count of domains with a limit is exact through every change. */
VM_TC(u14_nlimited);
ATF_TC_BODY(u14_nlimited, tc)
{
	u_int n0;
	int rfd, a, b, c;

	need_driver();
	rfd = root_fd();
	n0 = get_uint("kern.rdom.nlimited");
	ATF_CHECK_EQ(n0, get_uint("debug.rdom.nlimited_recount"));
	a = mkdom(rfd, "u14a");
	b = mkdom(rfd, "u14b");
	c = open_key(b, "c", RDOM_CREATE, NULL);
	ATF_REQUIRE(c >= 0);
	doms[ndoms++] = c;
	ATF_CHECK_EQ(n0, get_uint("kern.rdom.nlimited"));
	set_limit_ok(a, 10 * pgsz);
	ATF_CHECK_EQ(n0 + 1, get_uint("kern.rdom.nlimited"));
	set_limit_ok(a, 20 * pgsz);	/* limited to limited: no change */
	ATF_CHECK_EQ(n0 + 1, get_uint("kern.rdom.nlimited"));
	set_limit_ok(c, 5 * pgsz);
	ATF_CHECK_EQ(n0 + 2, get_uint("kern.rdom.nlimited"));
	/* A refused lowering does not leave it counted. */
	vm_create(0, a, 16);
	VM_OK(RDOM_TEST_VM_ALLOC, 0, 0, 0, 0, 0, -1);
	VM_OK(RDOM_TEST_VM_ALLOC, 0, 0, 1, 0, 0, -1);
	ATF_CHECK_EQ(EBUSY, set_limit(a, pgsz));
	ATF_CHECK_EQ(n0 + 2, get_uint("kern.rdom.nlimited"));
	set_limit_ok(a, UNLIM);
	ATF_CHECK_EQ(n0 + 1, get_uint("kern.rdom.nlimited"));
	ATF_CHECK_EQ(n0 + 1, get_uint("debug.rdom.nlimited_recount"));
	VM_OK(RDOM_TEST_VM_DESTROY, 0, 0, 0, 0, 0, -1);
	/* A retired domain with a limit stays counted until it is reclaimed. */
	ATF_CHECK_EQ(0, retire(c, st_of(c).id));
	ATF_CHECK_EQ(n0 + 1, get_uint("kern.rdom.nlimited"));
	close(c);
	doms[ndoms - 1] = -1;
	ATF_CHECK_EQ(n0, get_uint("kern.rdom.nlimited"));
	ATF_CHECK_EQ(n0, get_uint("debug.rdom.nlimited_recount"));
}

VM_TC(ru14_store_bypass);
ATF_TC_BODY(ru14_store_bypass, tc)
{
	u_int n0;
	int rfd, a;

	need_driver();
	(void)set_uint("debug.rdom.mem_misuse_survive", 1);
	rfd = root_fd();
	n0 = get_uint("kern.rdom.nlimited");
	a = mkdom(rfd, "ru14");
	mutate(M_STORE_BYPASS);
	set_limit_ok(a, 10 * pgsz);
	mutate(0);
	/* The twin: the limit is set and the count does not say so. */
	ATF_CHECK_EQ(n0, get_uint("kern.rdom.nlimited"));
	ATF_CHECK_EQ(n0 + 1, get_uint("debug.rdom.nlimited_recount"));
	/* Undo it by the same bypass, so the domain's reclaim stays balanced. */
	mutate(M_STORE_BYPASS);
	set_limit_ok(a, UNLIM);
	mutate(0);
	ATF_CHECK_EQ(n0, get_uint("kern.rdom.nlimited"));
}

/* ======================================================  process cases --- */

/* V1: exactly the pages under the limit are kept, the next is refused. */
VM_TC(p1_limit_boundary);
ATF_TC_BODY(p1_limit_boundary, tc)
{
	struct touch_arg a = { 32, 32 };
	struct rdom_state st;
	struct child c;
	struct result r;
	u_long u0, o0, m0;
	uint64_t base;
	int rfd, d;

	need_driver();
	u0 = get_ulong("kern.rdom.mem_unclassified");
	o0 = get_ulong("kern.rdom.mem_overcommit");
	m0 = get_ulong("kern.rdom.mem_misuse");
	rfd = root_fd();
	d = mkdom(rfd, "p1");
	c = spawn(d, child_touch, &a);
	ATF_REQUIRE_EQ('R', child_hear(&c));
	base = counted(d);
	set_limit_ok(d, base + 10 * pgsz);
	child_say(&c, 'G');
	r = child_result(&c);
	ATF_CHECK_EQ(10, r.ok);
	walk_report("p1");
	ATF_CHECK_EQ(SIGBUS, r.sig);
	ATF_CHECK_EQ(BUS_OOMERR, r.code);
	st = st_of(d);
	ATF_CHECK_EQ_MSG(base + 10 * pgsz, st.mem_counted, "base %ju counted %ju ok %d",
	    (uintmax_t)base, (uintmax_t)st.mem_counted, r.ok);
	ATF_CHECK_EQ(1U, st.mem_failcnt);
	ATF_CHECK_EQ(1U, st.mem_oomerr);
	ATF_CHECK_EQ(0U, st.mem_oomerr_foreign);
	child_say(&c, 'U');
	ATF_REQUIRE_EQ('U', child_hear(&c));
	/* munmap gave the pages back. */
	ATF_CHECK_EQ(base, counted(d));
	child_say(&c, 'X');
	child_wait(&c, 0);
	ATF_CHECK_EQ(0U, counted(d));
	gate_counters(u0, o0, m0);
}

VM_TC(rp1_no_limit_check);
ATF_TC_BODY(rp1_no_limit_check, tc)
{
	struct touch_arg a = { 32, 32 };
	struct child c;
	struct result r;
	uint64_t base;
	int rfd, d;

	need_driver();
	(void)set_uint("debug.rdom.mem_misuse_survive", 1);
	rfd = root_fd();
	d = mkdom(rfd, "rp1");
	c = spawn(d, child_touch, &a);
	ATF_REQUIRE_EQ('R', child_hear(&c));
	base = counted(d);
	set_limit_ok(d, base + 10 * pgsz);
	mutate(M_NO_LIMIT_CHECK);
	child_say(&c, 'G');
	r = child_result(&c);
	mutate(0);
	/* The twin: every page was kept, over the limit. */
	ATF_CHECK_EQ(32, r.ok);
	ATF_CHECK_EQ(0, r.sig);
	child_say(&c, 'U');
	(void)child_hear(&c);
	child_say(&c, 'X');
	child_wait(&c, 0);
	(void)set_uint("debug.rdom.mem_misuse_survive", 1);
}

/* V2: limit zero: the first new page is refused, mapping memory is not. */
VM_TC(p2_limit_zero);
ATF_TC_BODY(p2_limit_zero, tc)
{
	struct touch_arg a = { 8, 8 };
	struct child c;
	struct result r;
	uint64_t base;
	int rfd, d;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "p2");
	c = spawn(d, child_touch, &a);
	ATF_REQUIRE_EQ('R', child_hear(&c));	/* the mmap succeeded */
	base = counted(d);
	set_limit_ok(d, base);
	child_say(&c, 'G');
	r = child_result(&c);
	ATF_CHECK_EQ(0, r.ok);
	ATF_CHECK_EQ(SIGBUS, r.sig);
	ATF_CHECK_EQ(BUS_OOMERR, r.code);
	ATF_CHECK_EQ(base, counted(d));
	child_say(&c, 'U');
	(void)child_hear(&c);
	child_say(&c, 'X');
	child_wait(&c, 0);
}

/* The mem_oomerr count is on the process's domain, once, and only there. */
VM_TC(p3_oomerr_own_domain_only);
ATF_TC_BODY(p3_oomerr_own_domain_only, tc)
{
	struct touch_arg a = { 8, 8 };
	struct child c;
	struct result r;
	uint64_t base;
	int rfd, pod, ctr;

	need_driver();
	rfd = root_fd();
	pod = mkdom(rfd, "p3pod");
	ctr = open_key(pod, "ctr", RDOM_CREATE, NULL);
	ATF_REQUIRE(ctr >= 0);
	doms[ndoms++] = ctr;
	c = spawn(ctr, child_touch, &a);
	ATF_REQUIRE_EQ('R', child_hear(&c));
	base = counted(ctr);
	set_limit_ok(ctr, base + 2 * pgsz);
	child_say(&c, 'G');
	r = child_result(&c);
	ATF_CHECK_EQ(2, r.ok);
	ATF_CHECK_EQ(BUS_OOMERR, r.code);
	ATF_CHECK_EQ(1U, st_of(ctr).mem_oomerr);
	ATF_CHECK_EQ(0U, st_of(pod).mem_oomerr);
	ATF_CHECK_EQ(0U, st_of(pod).mem_oomerr_foreign);
	child_say(&c, 'U');
	(void)child_hear(&c);
	child_say(&c, 'X');
	child_wait(&c, 0);
}

VM_TC(rp3_oomerr_walks_up);
ATF_TC_BODY(rp3_oomerr_walks_up, tc)
{
	struct touch_arg a = { 8, 8 };
	struct child c;
	uint64_t base;
	int rfd, pod, ctr;

	need_driver();
	(void)set_uint("debug.rdom.mem_misuse_survive", 1);
	rfd = root_fd();
	pod = mkdom(rfd, "rp3pod");
	ctr = open_key(pod, "ctr", RDOM_CREATE, NULL);
	ATF_REQUIRE(ctr >= 0);
	doms[ndoms++] = ctr;
	c = spawn(ctr, child_touch, &a);
	ATF_REQUIRE_EQ('R', child_hear(&c));
	base = counted(ctr);
	set_limit_ok(ctr, base + 2 * pgsz);
	mutate(M_WALK_UP);
	child_say(&c, 'G');
	(void)child_result(&c);
	mutate(0);
	/* The twin: the parent pod's counter moved too. */
	ATF_CHECK_EQ(1U, st_of(pod).mem_oomerr);
	child_say(&c, 'U');
	(void)child_hear(&c);
	child_say(&c, 'X');
	child_wait(&c, 0);
}

/* A pod limit refuses a container's fault: the container's counter moves. */
VM_TC(p4_pod_limit_refuses_container);
ATF_TC_BODY(p4_pod_limit_refuses_container, tc)
{
	struct touch_arg a = { 8, 8 };
	struct child c;
	struct result r;
	uint64_t base;
	int rfd, pod, ctr, sib;

	need_driver();
	rfd = root_fd();
	pod = mkdom(rfd, "p4pod");
	ctr = open_key(pod, "ctr", RDOM_CREATE, NULL);
	ATF_REQUIRE(ctr >= 0);
	doms[ndoms++] = ctr;
	sib = open_key(pod, "sib", RDOM_CREATE, NULL);
	ATF_REQUIRE(sib >= 0);
	doms[ndoms++] = sib;
	c = spawn(ctr, child_touch, &a);
	ATF_REQUIRE_EQ('R', child_hear(&c));
	base = st_of(pod).mem_committed;
	set_limit_ok(pod, base + 3 * pgsz);
	child_say(&c, 'G');
	r = child_result(&c);
	ATF_CHECK_EQ(3, r.ok);
	ATF_CHECK_EQ(BUS_OOMERR, r.code);
	ATF_CHECK_EQ(1U, st_of(ctr).mem_oomerr);
	ATF_CHECK_EQ(0U, st_of(sib).mem_oomerr);
	ATF_CHECK_EQ(0U, st_of(pod).mem_oomerr);
	child_say(&c, 'U');
	(void)child_hear(&c);
	child_say(&c, 'X');
	child_wait(&c, 0);
}

/* Signals that are not a refused fault count nothing. */
struct sigs_arg {
	int	dom;
};

static void
child_signals(int rd, int wr, void *argv __unused)
{
	struct result res;
	char *p;

	memset(&res, 0, sizeof(res));
	say(wr, 'R');
	(void)hear(rd);
	/* A plain signal, and a raise, of the kind a refusal sends. */
	if (sigsetjmp(jb, 1) == 0)
		(void)kill(getpid(), SIGBUS);
	res.ok += gotsig == SIGBUS;
	if (sigsetjmp(jb, 1) == 0)
		raise(SIGBUS);
	res.ok += gotsig == SIGBUS;
	/* A fault with an object error: a mapping beyond the end of a file. */
	{
		char path[] = "/tmp/rdom_vm_sigbus.XXXXXX";
		int fd = mkstemp(path);

		if (fd < 0)
			_exit(94);
		unlink(path);
		p = mmap(NULL, pgsz, PROT_READ, MAP_SHARED, fd, 0);
		if (p == MAP_FAILED)
			_exit(95);
		if (sigsetjmp(jb, 1) == 0)
			res.ok += *(volatile char *)p;
		res.code = gotcode;
		res.sig = gotsig;
	}
	/* A kernel-mode fault: a bad pointer to read(2) gives EFAULT. */
	res.err = read(open("/dev/zero", O_RDONLY), (void *)(uintptr_t)8,
	    16) < 0 ? errno : 0;
	send_result(wr, &res);
	(void)hear(rd);
}

VM_TC(p5_signals_that_are_not_a_refusal);
ATF_TC_BODY(p5_signals_that_are_not_a_refusal, tc)
{
	struct rdom_state st;
	struct child c;
	struct result r;
	int rfd, d;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "p5");
	c = spawn(d, child_signals, NULL);
	ATF_REQUIRE_EQ('R', child_hear(&c));
	/*
	 * No limit is set: the child's own library may fault in new pages after
	 * the join, and a refusal there would be caught by the handlers of the
	 * case.  The case shows that none of these signals is counted.
	 */
	child_say(&c, 'G');
	r = child_result(&c);
	ATF_CHECK_EQ(2, r.ok);
	ATF_CHECK_EQ(SIGBUS, r.sig);
	ATF_CHECK_EQ(BUS_OBJERR, r.code);
	ATF_CHECK_EQ(EFAULT, r.err);
	st = st_of(d);
	ATF_CHECK_EQ(0U, st.mem_oomerr);
	ATF_CHECK_EQ(0U, st.mem_oomerr_foreign);
	child_say(&c, 'X');
	child_wait(&c, 0);
}

VM_TC(rp5_count_in_trap);
ATF_TC_BODY(rp5_count_in_trap, tc)
{
	struct child c;
	int rfd, d;

	need_driver();
	(void)set_uint("debug.rdom.mem_misuse_survive", 1);
	rfd = root_fd();
	d = mkdom(rfd, "rp5");
	c = spawn(d, child_signals, NULL);
	ATF_REQUIRE_EQ('R', child_hear(&c));
	mutate(M_COUNT_IN_TRAP);
	child_say(&c, 'G');
	(void)child_result(&c);
	mutate(0);
	/* The twin: the object error of the mapping was counted as a refusal. */
	ATF_CHECK_MSG(st_of(d).mem_oomerr != 0, "the twin counted nothing");
	child_say(&c, 'X');
	child_wait(&c, 0);
}

/* ---- shadows: reads at the limit, COW charged to the writer. */

struct region {
	char	*p;
	int	n;
};

static struct region region;

static void
child_cow(int rd, int wr, void *argv __unused)
{
	struct result res;
	pid_t gpid;
	char c;
	int i, status;

	memset(&res, 0, sizeof(res));
	/*
	 * The memory of the case is made after the join, so it is the domain's;
	 * a process that sleeps and shares it makes every later write a
	 * copy-on-write copy, charged to the writer.
	 */
	region.n = 8;
	region.p = mmap(NULL, 8 * pgsz, PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_PRIVATE, -1, 0);
	if (region.p == MAP_FAILED)
		_exit(92);
	for (i = 0; i < 8; i++)
		region.p[(size_t)i * pgsz] = (char)(i + 1);
	gpid = fork();
	if (gpid == 0) {
		/*
		 * The handler of the case jumps into the child's own jump
		 * buffer: it must never run in this process.
		 */
		(void)signal(SIGBUS, SIG_DFL);
		(void)signal(SIGSEGV, SIG_DFL);
		pause();
		_exit(0);
	}
	if (gpid < 0)
		_exit(93);
	/*
	 * The fork left every page mapped read-only: a read would not fault at
	 * all.  Drop the mappings (the entry merges back into one) so that a
	 * read of a page the shadow lacks takes the fault the cases are about.
	 */
	if (mprotect(region.p, 8 * pgsz, PROT_NONE) != 0 ||
	    mprotect(region.p, 8 * pgsz, PROT_READ | PROT_WRITE) != 0)
		_exit(94);
	say(wr, 'R');
	/* Commands: 'w<i>' write page i; 'r<i>' read page i; 'q' quit. */
	for (;;) {
		c = hear(rd);
		if (c == 'q') {
			(void)kill(gpid, SIGKILL);
			(void)waitpid(gpid, &status, 0);
			break;
		}
		if (c == 'x') {
			/*
			 * Warm the signal path: its frames are pages of the
			 * child's own stack, copied (and charged) the first time.
			 * A case that sets a limit at the usage runs this first.
			 */
			memset(&res, 0, sizeof(res));
			gotsig = 0;
			if (sigsetjmp(jb, 1) == 0)
				(void)kill(getpid(), SIGBUS);
			res.ok = gotsig == SIGBUS;
			send_result(wr, &res);
			continue;
		}
		if (c == 'w' || c == 'r') {
			int i = hear(rd);

			memset(&res, 0, sizeof(res));
			if (c == 'w')
				touch(region.p, 1, i, &res);
			else
				readpages(region.p, 1, i, &res);
			if (c == 'r' && res.ok == 1)
				res.extra[0] = region.p[(size_t)i * pgsz];
			send_result(wr, &res);
		}
	}
}

static struct result
cow_step(struct child *c, char op, int page)
{

	child_say(c, op);
	child_say(c, (char)page);
	return (child_result(c));
}

static void
region_make(int n)
{
	int i;

	region.n = n;
	region.p = mmap(NULL, (size_t)n * pgsz, PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_PRIVATE, -1, 0);
	ATF_REQUIRE(region.p != MAP_FAILED);
	for (i = 0; i < n; i++)
		region.p[(size_t)i * pgsz] = (char)(i + 1);
}

/* V2b: a read at the limit gets its data; the write that needs a page fails. */
VM_TC(p6_read_through_a_shadow_at_the_limit);
ATF_TC_BODY(p6_read_through_a_shadow_at_the_limit, tc)
{
	struct rdom_state st;
	struct child c;
	struct result r;
	uint64_t base, c0;
	u_long f0;
	int rfd, d;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "p6");
	c = spawn(d, child_cow, NULL);
	ATF_REQUIRE_EQ('R', child_hear(&c));
	c0 = counted(d);
	/*
	 * The first write makes the shadow and copies one page.  (The child
	 * also copies a few pages of its own stack and data after its fork,
	 * which are the domain's too, so the numbers are relative.)
	 */
	r = cow_step(&c, 'w', 0);
	ATF_REQUIRE_EQ(1, r.ok);
	child_say(&c, 'x');
	r = child_result(&c);
	ATF_REQUIRE_EQ(1, r.ok);
	base = counted(d);
	ATF_CHECK_MSG(base > c0, "the copy was not charged: %ju then %ju",
	    (uintmax_t)c0, (uintmax_t)base);
	set_limit_ok(d, base);
	f0 = st_of(d).mem_failcnt;
	/* A read of another page: its data, no signal, nothing charged. */
	r = cow_step(&c, 'r', 6);
	ATF_CHECK_EQ(1, r.ok);
	ATF_CHECK_EQ(0, r.sig);
	ATF_CHECK_EQ(7, r.extra[0]);
	st = st_of(d);
	ATF_CHECK_EQ(base, st.mem_counted);
	ATF_CHECK_EQ(f0, st.mem_failcnt);
	ATF_CHECK_EQ(0U, st.mem_oomerr);
	/* The write that needs a copy is refused: SIGBUS, never SIGSEGV. */
	r = cow_step(&c, 'w', 6);
	ATF_CHECK_EQ(0, r.ok);
	walk_report("p6");
	ATF_CHECK_EQ_MSG(0, r.ok, "ok %d sig %d code %d", r.ok, r.sig, r.code);
	ATF_CHECK_EQ(SIGBUS, r.sig);
	ATF_CHECK_EQ(BUS_OOMERR, r.code);
	ATF_CHECK_EQ(base, counted(d));
	ATF_CHECK_EQ(1U, st_of(d).mem_oomerr);
	child_say(&c, 'q');
	child_wait(&c, 0);
}

VM_TC(rp6_hook_refuses_the_placeholder);
ATF_TC_BODY(rp6_hook_refuses_the_placeholder, tc)
{
	struct child c;
	struct result r;
	int rfd, d;

	need_driver();
	(void)set_uint("debug.rdom.mem_misuse_survive", 1);
	rfd = root_fd();
	d = mkdom(rfd, "rp6");
	c = spawn(d, child_cow, NULL);
	ATF_REQUIRE_EQ('R', child_hear(&c));
	r = cow_step(&c, 'w', 0);
	ATF_REQUIRE_EQ(1, r.ok);
	child_say(&c, 'x');
	r = child_result(&c);
	ATF_REQUIRE_EQ(1, r.ok);
	set_limit_ok(d, counted(d));
	mutate(M_HOOK_REFUSES);
	r = cow_step(&c, 'r', 6);
	mutate(0);
	/* The twin: the read was refused as a failure of the fault. */
	ATF_CHECK_EQ(0, r.ok);
	ATF_CHECK_EQ(SIGSEGV, r.sig);
	child_say(&c, 'q');
	child_wait(&c, 0);
}

/* V4: a copy-on-write page is charged to the writer's domain, not the parent's. */
VM_TC(p7_cow_charges_the_writer);
ATF_TC_BODY(p7_cow_charges_the_writer, tc)
{
	struct child c;
	struct result r;
	uint64_t c0, c1;
	int rfd, d, i;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "p7");
	c = spawn(d, child_cow, NULL);
	ATF_REQUIRE_EQ('R', child_hear(&c));
	c0 = counted(d);
	r = cow_step(&c, 'w', 0);
	ATF_CHECK_EQ(1, r.ok);
	c1 = counted(d);
	ATF_CHECK_MSG(c1 > c0, "the first copy was not charged");
	/* The child's own stack and data copies are in c1: four more writes,
	   four more pages exactly. */
	for (i = 1; i < 5; i++) {
		r = cow_step(&c, 'w', i);
		ATF_CHECK_EQ(1, r.ok);
	}
	walk_report("p7");
	ATF_CHECK_EQ_MSG(c1 + 4 * pgsz, counted(d), "counted %ju after %ju",
	    (uintmax_t)counted(d), (uintmax_t)c1);
	child_say(&c, 'q');
	child_wait(&c, 0);
	ATF_CHECK_EQ(0U, counted(d));
}

/* ---- rename-COW: the page of a backing object only the shadow references. */

/*
 * The recipe (design 10, V4c): the parent, in domain `pdom` (or in none), maps
 * and writes pages and forks a child; the child, after joining `cdom` (or
 * not), writes page 0 (which makes its shadow over the parent's object); the
 * parent exits, so the object has the shadow as its one reference; the child
 * writes page 1, which is in that object: the rename branch of the fault.
 * The test process is the reaper of the orphan, so it learns when the child
 * and its memory are gone.
 */
struct rn_out {
	uint64_t	a0, a1, b0, b1;	/* counted of the two domains around w1 */
	u_long		optim0, optim1;	/* vm.stats.vm.v_cow_optim around w1 */
	struct result	w0, w1;
	pid_t		cpid;
};

static void
rn_child(int rd, int wr, int cdom)
{
	struct result res;
	pid_t me;
	char ch;

	catch_signals();
	if (cdom >= 0 && rjoin(cdom) != 0)
		_exit(93);
	me = getpid();
	(void)write(wr, &me, sizeof(me));
	for (;;) {
		if (read(rd, &ch, 1) != 1 || ch == 'q')
			_exit(0);
		memset(&res, 0, sizeof(res));
		touch(region.p, 1, ch - '0', &res);
		(void)write(wr, &res, sizeof(res));
	}
}

static void
rn_run(int pdom, int cdom, int afd, int bfd, uint64_t blimit_over,
    struct rn_out *o)
{
	int pc[2], cr[2], pp[2];
	pid_t pid, c;
	char ch;
	int status;

	memset(o, 0, sizeof(*o));
	ATF_REQUIRE_EQ(0, procctl(P_PID, getpid(), PROC_REAP_ACQUIRE, NULL));
	ATF_REQUIRE_EQ(0, pipe(pc));
	ATF_REQUIRE_EQ(0, pipe(cr));
	ATF_REQUIRE_EQ(0, pipe(pp));
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(pc[1]); close(cr[0]); close(pp[1]);
		if (ctl >= 0)
			close(ctl);
		if (pdom >= 0 && rjoin(pdom) != 0)
			_exit(91);
		region_make(8);
		c = fork();
		if (c < 0)
			_exit(92);
		if (c == 0) {
			close(pp[0]);
			rn_child(pc[0], cr[1], cdom);
		}
		(void)read(pp[0], &ch, 1);
		_exit(0);
	}
	close(pc[0]); close(cr[1]); close(pp[0]);
	ATF_REQUIRE_EQ((ssize_t)sizeof(o->cpid),
	    read(cr[0], &o->cpid, sizeof(o->cpid)));
	ATF_REQUIRE_EQ(1, write(pc[1], "0", 1));
	ATF_REQUIRE_EQ((ssize_t)sizeof(o->w0), read(cr[0], &o->w0, sizeof(o->w0)));
	/* The parent leaves: the first object has the shadow as its only user. */
	ATF_REQUIRE_EQ(1, write(pp[1], "x", 1));
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	if (blimit_over != UINT64_MAX && bfd >= 0)
		set_limit_ok(bfd, st_of(bfd).mem_counted + blimit_over);
	o->a0 = afd >= 0 ? counted(afd) : 0;
	o->b0 = bfd >= 0 ? counted(bfd) : 0;
	o->optim0 = get_ulong("vm.stats.vm.v_cow_optim");
	ATF_REQUIRE_EQ(1, write(pc[1], "1", 1));
	ATF_REQUIRE_EQ((ssize_t)sizeof(o->w1), read(cr[0], &o->w1, sizeof(o->w1)));
	o->a1 = afd >= 0 ? counted(afd) : 0;
	o->b1 = bfd >= 0 ? counted(bfd) : 0;
	o->optim1 = get_ulong("vm.stats.vm.v_cow_optim");
	ATF_REQUIRE_EQ(1, write(pc[1], "q", 1));
	ATF_REQUIRE_EQ(o->cpid, waitpid(o->cpid, &status, 0));
	close(pc[1]); close(cr[0]); close(pp[1]);
}

/*
 * Equal owners: the death of the parent collapses the shadow with its backing
 * object (same owner), the pages move with their charge, so the write that
 * would have been a rename finds its page in the shadow: no domain moves.
 */
VM_TC(p8_equal_owner_collapses);
ATF_TC_BODY(p8_equal_owner_collapses, tc)
{
	struct rn_out o;
	int rfd, a;

	need_driver();
	rfd = root_fd();
	a = mkdom(rfd, "p8");
	rn_run(a, -1, a, -1, UINT64_MAX, &o);
	ATF_CHECK_EQ(1, o.w0.ok);
	ATF_CHECK_EQ(1, o.w1.ok);
	ATF_CHECK_EQ(o.optim0, o.optim1);		/* no rename: collapsed */
	ATF_CHECK_EQ_MSG(o.a0, o.a1, "a0 %ju a1 %ju", (uintmax_t)o.a0, (uintmax_t)o.a1);			/* nothing moved */
	ATF_CHECK_EQ(0U, counted(a));
	walk_clean();
}

/* Different owners: the new owner pays, the old one is relieved. */
VM_TC(p9_rename_other_owner);
ATF_TC_BODY(p9_rename_other_owner, tc)
{
	struct rn_out o;
	int rfd, a, b;

	need_driver();
	rfd = root_fd();
	a = mkdom(rfd, "p9a");
	b = open_key(a, "b", RDOM_CREATE, NULL);
	ATF_REQUIRE(b >= 0);
	doms[ndoms++] = b;
	rn_run(a, b, a, b, UINT64_MAX, &o);
	ATF_CHECK_EQ(1, o.w1.ok);
	ATF_CHECK_EQ(o.optim0 + 1, o.optim1);
	/* The page that moved from A's object to B's: A one page less. */
	ATF_CHECK_EQ(o.a0 - pgsz, o.a1);
	ATF_CHECK_EQ(o.b0 + pgsz, o.b1);
	walk_clean();
}

VM_TC(rp9_rename_without_credit);
ATF_TC_BODY(rp9_rename_without_credit, tc)
{
	struct rn_out o;
	int rfd, a, b;

	need_driver();
	(void)set_uint("debug.rdom.mem_misuse_survive", 1);
	rfd = root_fd();
	a = mkdom(rfd, "rp9a");
	b = open_key(a, "b", RDOM_CREATE, NULL);
	ATF_REQUIRE(b >= 0);
	doms[ndoms++] = b;
	mutate(M_RENAME_NO_CREDIT);
	(void)set_uint("debug.rdom.mem_misuse_survive", 1);
	rn_run(a, b, a, b, UINT64_MAX, &o);
	mutate(0);
	/* The twin: the new owner was never charged for the page it holds. */
	ATF_CHECK_EQ(o.b0, o.b1);
}

/* Unowned backing, owned first object: the owner pays, nobody is relieved. */
VM_TC(p10_rename_from_unowned);
ATF_TC_BODY(p10_rename_from_unowned, tc)
{
	struct rn_out o;
	int rfd, b;

	need_driver();
	rfd = root_fd();
	b = mkdom(rfd, "p10");
	rn_run(-1, b, -1, b, UINT64_MAX, &o);
	ATF_CHECK_EQ(1, o.w1.ok);
	ATF_CHECK_EQ(o.optim0 + 1, o.optim1);
	ATF_CHECK_EQ(o.b0 + pgsz, o.b1);
	walk_clean();
}

/* A refused new owner: the copy branch is taken and refuses the fault. */
VM_TC(p11_rename_refused);
ATF_TC_BODY(p11_rename_refused, tc)
{
	struct rn_out o;
	int rfd, a, b;

	need_driver();
	rfd = root_fd();
	a = mkdom(rfd, "p11a");
	b = open_key(a, "b", RDOM_CREATE, NULL);
	ATF_REQUIRE(b >= 0);
	doms[ndoms++] = b;
	rn_run(a, b, a, b, 0, &o);
	ATF_CHECK_EQ(1, o.w0.ok);
	ATF_CHECK_EQ(0, o.w1.ok);
	ATF_CHECK_EQ(SIGBUS, o.w1.sig);
	ATF_CHECK_EQ(BUS_OOMERR, o.w1.code);
	ATF_CHECK_EQ(o.optim0, o.optim1);		/* no rename */
	/*
	 * A kept its page: it was not relieved.  (It may have grown by a page
	 * of the child's own stack: memory made before the join is A's.)
	 */
	ATF_CHECK_MSG(o.a1 >= o.a0 && o.a1 - o.a0 <= 2 * (uint64_t)pgsz,
	    "a0 %ju a1 %ju", (uintmax_t)o.a0, (uintmax_t)o.a1);
	ATF_CHECK_EQ(o.b0, o.b1);
	ATF_CHECK_EQ(1U, st_of(b).mem_oomerr);
	walk_clean();
}


/*
 * V10c, the zygote: the parent (in domain A) makes memory and forks a child,
 * the child joins the deeper domain B and writes every page, the parent
 * leaves.  The copies are charged to B; the originals stay in the object
 * that A owns, which cannot be collapsed with B's (different owners), so A
 * keeps paying for them as long as the child lives: the dead-page bound of
 * the design (5.2), then both are given back when the child exits.
 */
static void
zy_child(int rd, int wr, int bdom)
{
	struct result res;
	pid_t me;
	char ch;

	catch_signals();
	if (rjoin(bdom) != 0)
		_exit(93);
	me = getpid();
	(void)write(wr, &me, sizeof(me));
	for (;;) {
		if (read(rd, &ch, 1) != 1 || ch == 'q')
			_exit(0);
		memset(&res, 0, sizeof(res));
		touch(region.p, 8, 0, &res);
		(void)write(wr, &res, sizeof(res));
	}
}

VM_TC(p20_zygote_dead_pages);
ATF_TC_BODY(p20_zygote_dead_pages, tc)
{
	struct result res;
	int pc[2], cr[2], pp[2];
	pid_t pid, cpid;
	int rfd, a, b, status;
	uint64_t a0;

	need_driver();
	rfd = root_fd();
	a = mkdom(rfd, "p20a");
	b = open_key(a, "b", RDOM_CREATE, NULL);
	ATF_REQUIRE(b >= 0);
	doms[ndoms++] = b;
	ATF_REQUIRE_EQ(0, procctl(P_PID, getpid(), PROC_REAP_ACQUIRE, NULL));
	ATF_REQUIRE_EQ(0, pipe(pc));
	ATF_REQUIRE_EQ(0, pipe(cr));
	ATF_REQUIRE_EQ(0, pipe(pp));
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		char ch;
		pid_t c;

		close(pc[1]); close(cr[0]); close(pp[1]);
		if (ctl >= 0)
			close(ctl);
		if (rjoin(a) != 0)
			_exit(91);
		region_make(8);
		c = fork();
		if (c < 0)
			_exit(92);
		if (c == 0) {
			close(pp[0]);
			zy_child(pc[0], cr[1], b);
		}
		(void)read(pp[0], &ch, 1);
		_exit(0);
	}
	close(pc[0]); close(cr[1]); close(pp[0]);
	ATF_REQUIRE_EQ((ssize_t)sizeof(cpid), read(cr[0], &cpid, sizeof(cpid)));
	ATF_REQUIRE_EQ(1, write(pc[1], "a", 1));
	ATF_REQUIRE_EQ((ssize_t)sizeof(res), read(cr[0], &res, sizeof(res)));
	ATF_CHECK_EQ(8, res.ok);
	/* The parent leaves. */
	ATF_REQUIRE_EQ(1, write(pp[1], "x", 1));
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	a0 = counted(a);
	ATF_CHECK_MSG(a0 >= 8 * (uint64_t)pgsz,
	    "A paid for %ju bytes: the dead originals are gone", (uintmax_t)a0);
	ATF_CHECK_MSG(counted(b) >= 8 * (uint64_t)pgsz,
	    "B was charged %ju bytes for its 8 copies", (uintmax_t)counted(b));
	walk_clean();
	ATF_REQUIRE_EQ(1, write(pc[1], "q", 1));
	ATF_REQUIRE_EQ(cpid, waitpid(cpid, &status, 0));
	ATF_CHECK_EQ(0U, counted(a));
	ATF_CHECK_EQ(0U, counted(b));
	close(pc[1]); close(cr[0]); close(pp[1]);
}

/* ---- wired memory: forks and protection changes are charged ahead. */

struct wired_arg {
	int	n;		/* pages */
	int	action;		/* 0 fork, 1 mprotect, 2 mlock */
};

static void
child_wired(int rd, int wr, void *argv)
{
	struct wired_arg *a = argv;
	struct result res;
	char *p;
	pid_t pid, gpid, fpid;
	int status;

	fpid = -1;
	memset(&res, 0, sizeof(res));
	if (a->action == 1) {
		p = mmap(NULL, (size_t)a->n * pgsz, PROT_READ,
		    MAP_ANON | MAP_PRIVATE, -1, 0);
	} else {
		p = mmap(NULL, (size_t)a->n * pgsz, PROT_READ | PROT_WRITE,
		    MAP_ANON | MAP_PRIVATE, -1, 0);
	}
	if (p == MAP_FAILED)
		_exit(92);
	if (a->action != 2) {
		if (mlock(p, (size_t)a->n * pgsz) != 0)
			_exit(93);
		if (a->action == 0)
			touch(p, a->n, 0, &res);
		res.ok = 0;
	}
	/*
	 * A mapping that is shared copy-on-write with a live process needs a
	 * copy when it gains write access: keep a sleeping process that shares
	 * the (read-only, wired) mapping.
	 */
	gpid = -1;
	if (a->action == 1) {
		gpid = fork();
		if (gpid == 0) {
			pause();
			_exit(0);
		}
		if (gpid < 0)
			_exit(94);
	}
	say(wr, 'R');
	(void)hear(rd);
	switch (a->action) {
	case 0:
		/* The forked process stays, so its copy can be counted. */
		pid = fork();
		if (pid == 0) {
			(void)signal(SIGBUS, SIG_DFL);
			(void)signal(SIGSEGV, SIG_DFL);
			pause();
			_exit(0);
		}
		res.ok = pid > 0;
		res.err = pid > 0 ? 0 : errno;
		fpid = pid;
		break;
	case 1:
		res.ok = mprotect(p, (size_t)a->n * pgsz,
		    PROT_READ | PROT_WRITE) == 0;
		res.err = res.ok ? 0 : errno;
		if (res.ok) {
			struct result t;

			memset(&t, 0, sizeof(t));
			touch(p, a->n, 0, &t);
			res.extra[0] = t.ok;
		}
		break;
	case 2:
		res.ok = mlock(p, (size_t)a->n * pgsz) == 0;
		res.err = res.ok ? 0 : errno;
		break;
	}
	send_result(wr, &res);
	(void)hear(rd);
	if (gpid > 0) {
		(void)kill(gpid, SIGKILL);
		(void)waitpid(gpid, &status, 0);
	}
	if (fpid > 0) {
		(void)kill(fpid, SIGKILL);
		(void)waitpid(fpid, &status, 0);
	}
}

/* A wired page that fork copies is charged before the fork starts. */
VM_TC(p12_wired_fork);
ATF_TC_BODY(p12_wired_fork, tc)
{
	struct wired_arg a = { 16, 0 };
	struct rdom_state st;
	struct child c;
	struct result r;
	uint64_t base;
	int rfd, d;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "p12");
	c = spawn(d, child_wired, &a);
	ATF_REQUIRE_EQ('R', child_hear(&c));
	base = counted(d);
	ATF_CHECK_MSG(base >= 16 * (uint64_t)pgsz, "wired pages are charged");
	/* Room for half of the copy: the fork is refused, ENOMEM exactly. */
	set_limit_ok(d, base + 8 * pgsz);
	child_say(&c, 'G');
	r = child_result(&c);
	ATF_CHECK_EQ(0, r.ok);
	ATF_CHECK_EQ(ENOMEM, r.err);
	st = st_of(d);
	ATF_CHECK_EQ(base, st.mem_counted);
	ATF_CHECK_EQ(0U, st.mem_oomerr);	/* a system call, not a fault */
	child_say(&c, 'X');
	child_wait(&c, 0);
	walk_clean();
}

VM_TC(p12b_wired_fork_with_room);
ATF_TC_BODY(p12b_wired_fork_with_room, tc)
{
	struct wired_arg a = { 16, 0 };
	struct child c;
	struct result r;
	uint64_t base;
	int rfd, d;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "p12b");
	c = spawn(d, child_wired, &a);
	ATF_REQUIRE_EQ('R', child_hear(&c));
	base = counted(d);
	/* Room for the copy and for the pages the parent copies on write
	   (a post-fork process copies a few dozen pages of its own). */
	set_limit_ok(d, base + 80 * pgsz);
	child_say(&c, 'G');
	r = child_result(&c);
	ATF_CHECK_EQ(1, r.ok);
	/*
	 * While the forked process lives, its 16 copied pages are charged
	 * (a build that did not charge the wired copy fails here); nothing
	 * was refused and nothing was forced.
	 */
	ATF_CHECK_MSG(counted(d) >= base + 16 * pgsz,
	    "counted %ju base %ju: the copy was not charged",
	    (uintmax_t)counted(d), (uintmax_t)base);
	ATF_CHECK_EQ(0U, st_of(d).mem_failcnt);
	ATF_CHECK_EQ(0U, st_of(d).mem_overcommit);
	child_say(&c, 'X');
	child_wait(&c, 0);
	ATF_CHECK_EQ(0U, counted(d));
	walk_clean();
}

/*
 * Without the pre-flight the copy loop spins at a refusing limit: the fork
 * does not return until the limit is raised.
 */
VM_TC(rp12_no_preflight_spins);
ATF_TC_BODY(rp12_no_preflight_spins, tc)
{
	struct wired_arg a = { 16, 0 };
	struct pollfd pfd;
	struct child c;
	struct result r;
	uint64_t base;
	int rfd, d;

	need_driver();
	(void)set_uint("debug.rdom.mem_misuse_survive", 1);
	rfd = root_fd();
	d = mkdom(rfd, "rp12");
	c = spawn(d, child_wired, &a);
	ATF_REQUIRE_EQ('R', child_hear(&c));
	base = counted(d);
	set_limit_ok(d, base + 8 * pgsz);
	mutate(M_PREFLIGHT_OFF);
	child_say(&c, 'G');
	pfd.fd = c.from;
	pfd.events = POLLIN;
	/* The twin: still in the fork after two seconds. */
	ATF_CHECK_EQ(0, poll(&pfd, 1, 2000));
	mutate(0);
	set_limit_ok(d, UNLIM);
	r = child_result(&c);
	ATF_CHECK_EQ(1, r.ok);
	child_say(&c, 'X');
	child_wait(&c, 0);
	(void)set_uint("debug.rdom.mem_misuse_survive", 1);
}

/* mprotect of wired private memory that needs a copy is charged ahead. */
VM_TC(p13_wired_mprotect);
ATF_TC_BODY(p13_wired_mprotect, tc)
{
	struct wired_arg a = { 16, 1 };
	struct child c;
	struct result r;
	uint64_t base;
	int rfd, d;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "p13");
	c = spawn(d, child_wired, &a);
	ATF_REQUIRE_EQ('R', child_hear(&c));
	base = counted(d);
	set_limit_ok(d, base + 8 * pgsz);
	child_say(&c, 'G');
	r = child_result(&c);
	ATF_CHECK_EQ(0, r.ok);
	ATF_CHECK_EQ(ENOMEM, r.err);
	/* Nothing was charged on the refusal path: the sleeping process
	   changes no page of its own, so the count is exactly the base. */
	ATF_CHECK_EQ_MSG(base, counted(d), "counted %ju base %ju",
	    (uintmax_t)counted(d), (uintmax_t)base);
	child_say(&c, 'X');
	child_wait(&c, 0);
	ATF_CHECK_EQ(0U, counted(d));
}

VM_TC(p13b_wired_mprotect_with_room);
ATF_TC_BODY(p13b_wired_mprotect_with_room, tc)
{
	struct wired_arg a = { 16, 1 };
	struct child c;
	struct result r;
	uint64_t base;
	int rfd, d;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "p13b");
	c = spawn(d, child_wired, &a);
	ATF_REQUIRE_EQ('R', child_hear(&c));
	base = counted(d);
	set_limit_ok(d, base + 24 * pgsz);
	child_say(&c, 'G');
	r = child_result(&c);
	ATF_CHECK_EQ(1, r.ok);
	ATF_CHECK_EQ(16, r.extra[0]);	/* all the pages are writable */
	/* The old pages stay with the sleeping process: both are charged. */
	ATF_CHECK_MSG(counted(d) >= base + 16 * pgsz, "counted %ju base %ju",
	    (uintmax_t)counted(d), (uintmax_t)base);
	ATF_CHECK_EQ(0U, st_of(d).mem_failcnt);
	ATF_CHECK_EQ(0U, st_of(d).mem_overcommit);
	child_say(&c, 'X');
	child_wait(&c, 0);
	ATF_CHECK_EQ(0U, counted(d));
	walk_clean();
}

/* mlock of untouched memory at the limit: ENOMEM, not EAGAIN. */
VM_TC(p14_mlock_at_the_limit);
ATF_TC_BODY(p14_mlock_at_the_limit, tc)
{
	struct wired_arg a = { 16, 2 };
	struct child c;
	struct result r;
	uint64_t base;
	int rfd, d;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "p14");
	c = spawn(d, child_wired, &a);
	ATF_REQUIRE_EQ('R', child_hear(&c));
	base = counted(d);
	set_limit_ok(d, base + 4 * pgsz);
	child_say(&c, 'G');
	r = child_result(&c);
	ATF_CHECK_EQ(0, r.ok);
	ATF_CHECK_EQ(ENOMEM, r.err);
	ATF_CHECK_EQ(0U, st_of(d).mem_oomerr);
	child_say(&c, 'X');
	child_wait(&c, 0);
	ATF_CHECK_EQ(0U, counted(d));
}

/* ---- joining: what is charged to whom. */

/*
 * Memory made before the join belongs to nobody (the process was in no
 * domain) and stays so, even for pages touched later; new mappings are
 * charged to the domain (documented: join without exec).
 */
/* A child that joins when told. */
struct joinarg {
	int	fd;
};

static void
child_prejoin2(int rd, int wr, void *argv)
{
	struct joinarg *j = argv;
	struct result res;
	char *old, *new;

	memset(&res, 0, sizeof(res));
	old = mmap(NULL, 8 * pgsz, PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_PRIVATE, -1, 0);
	if (old == MAP_FAILED)
		_exit(92);
	old[0] = 1;			/* the object is made, in no domain */
	say(wr, 'R');
	(void)hear(rd);
	if (rjoin(j->fd) != 0)
		_exit(93);
	/*
	 * Adjacent to the old mapping and compatible with it: the new memory
	 * still gets an object of its own, owned by the domain, because a
	 * mapping does not extend an object another owner has (M2, p15b).
	 */
	new = mmap(NULL, 8 * pgsz, PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_PRIVATE, -1, 0);
	if (new == MAP_FAILED)
		_exit(94);
	touch(old, 4, 1, &res);
	send_result(wr, &res);
	(void)hear(rd);
	memset(&res, 0, sizeof(res));
	touch(new, 4, 0, &res);
	send_result(wr, &res);
	(void)hear(rd);
}

VM_TC(p15_join_charges_new_mappings_only);
ATF_TC_BODY(p15_join_charges_new_mappings_only, tc)
{
	struct joinarg j;
	struct child c;
	struct result r;
	int rfd, d;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "p15");
	j.fd = d;
	c = spawn(-1, child_prejoin2, &j);
	ATF_REQUIRE_EQ('R', child_hear(&c));
	child_say(&c, 'G');
	r = child_result(&c);
	ATF_CHECK_EQ(4, r.ok);
	walk_report("p15-old");
	ATF_CHECK_EQ_MSG(0U, counted(d), "counted %ju", (uintmax_t)counted(d));
	child_say(&c, 'N');
	r = child_result(&c);
	ATF_CHECK_EQ(4, r.ok);
	walk_report("p15-new");
	vmowner_report("p15", c.pid);
	ATF_CHECK_EQ_MSG(4 * pgsz, (long)counted(d), "counted %ju", (uintmax_t)counted(d));
	child_say(&c, 'X');
	child_wait(&c, 0);
	ATF_CHECK_EQ(0U, counted(d));
}

/* An exec after the join runs in the domain: its memory is charged to it. */
VM_TC(p16_exec_after_join);
ATF_TC_BODY(p16_exec_after_join, tc)
{
	struct rdom_state st;
	int rfd, d, p[2], status;
	pid_t pid;
	char ch;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "p16");
	ATF_REQUIRE_EQ(0, pipe2(p, O_CLOEXEC));
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (rjoin(d) != 0)
			_exit(91);
		execl("/bin/sleep", "sleep", "30", (char *)NULL);
		_exit(92);
	}
	close(p[1]);
	/* The pipe closes at the exec: the image is running. */
	ATF_REQUIRE_EQ(0, read(p[0], &ch, 1));
	/* The image's own pages are charged to the domain it runs in. */
	st = st_of(d);
	ATF_CHECK_MSG(st.mem_counted > 0, "an exec in a domain charges it");
	ATF_REQUIRE_EQ(0, kill(pid, SIGKILL));
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_CHECK_EQ(0U, counted(d));
	walk_clean();
}

/* V7b: a vfork child that joins does not move the parent's address space. */
VM_TC(p17_vfork_child_joins);
ATF_TC_BODY(p17_vfork_child_joins, tc)
{
	int rfd, d, status;
	pid_t pid;
	char *p;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "p17");
	p = mmap(NULL, 4 * pgsz, PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_PRIVATE, -1, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	pid = vfork();
	if (pid == 0) {
		/* Shares the parent's memory: the join does not follow. */
		if (rjoin(d) != 0)
			_exit(91);
		p[0] = 1;
		p[pgsz] = 1;
		_exit(0);
	}
	ATF_REQUIRE(pid > 0);
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	/* The memory made in the shared address space is not the child's. */
	ATF_CHECK_EQ(0U, counted(d));
	/* The parent's new memory is still the parent's, in no domain. */
	p[2 * pgsz] = 1;
	ATF_CHECK_EQ(0U, counted(d));
}

/* V3b: a refusal is "own" for a process in the owner's domain or below. */
static void
child_within(int rd, int wr, void *argv)
{
	struct result res;
	struct rdom_test_vm r;
	int *fd = argv;

	memset(&res, 0, sizeof(res));
	ctl = open("/dev/rdom", O_RDWR);
	memset(&r, 0, sizeof(r));
	r.op = RDOM_TEST_VM_WITHIN;
	r.fd = *fd;
	res.err = ioctl(ctl, RDOM_TEST_VM, &r) != 0 ? errno : 0;
	res.ok = (int)r.out[0];
	say(wr, 'R');
	(void)hear(rd);
	send_result(wr, &res);
}

VM_TC(p18_foreign_predicate);
ATF_TC_BODY(p18_foreign_predicate, tc)
{
	struct rdom_test_vm r;
	struct child c;
	struct result res;
	int rfd, a, b;

	need_driver();
	rfd = root_fd();
	a = mkdom(rfd, "p18a");
	b = open_key(a, "b", RDOM_CREATE, NULL);
	ATF_REQUIRE(b >= 0);
	doms[ndoms++] = b;
	/* The root domain is not within an owner: its faults are foreign. */
	memset(&r, 0, sizeof(r));
	r.op = RDOM_TEST_VM_WITHIN;
	r.fd = a;
	ATF_REQUIRE_EQ(0, vmop(&r));
	ATF_CHECK_EQ(0U, r.out[0]);
	/* A process of a descendant of the owner is own. */
	c = spawn(b, child_within, &a);
	ATF_REQUIRE_EQ('R', child_hear(&c));
	child_say(&c, 'G');
	res = child_result(&c);
	ATF_CHECK_EQ(0, res.err);
	ATF_CHECK_EQ(1, res.ok);
	child_wait(&c, 0);
}

/* Upgrade-only mprotect of wired memory that needs no copy charges nothing. */
static void
child_upgrade(int rd, int wr, void *argv __unused)
{
	struct result res;
	char *p;

	memset(&res, 0, sizeof(res));
	p = mmap(NULL, 8 * pgsz, PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_PRIVATE, -1, 0);
	if (p == MAP_FAILED || mlock(p, 8 * pgsz) != 0)
		_exit(92);
	if (mprotect(p, 8 * pgsz, PROT_READ) != 0)
		_exit(93);
	say(wr, 'R');
	(void)hear(rd);
	res.ok = mprotect(p, 8 * pgsz, PROT_READ | PROT_WRITE) == 0;
	res.err = res.ok ? 0 : errno;
	send_result(wr, &res);
	(void)hear(rd);
}

VM_TC(p19_upgrade_only_mprotect);
ATF_TC_BODY(p19_upgrade_only_mprotect, tc)
{
	struct child c;
	struct result r;
	uint64_t base;
	int rfd, d;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "p19");
	c = spawn(d, child_upgrade, NULL);
	ATF_REQUIRE_EQ('R', child_hear(&c));
	base = counted(d);
	set_limit_ok(d, base);		/* no room at all */
	child_say(&c, 'G');
	r = child_result(&c);
	ATF_CHECK_EQ(1, r.ok);
	ATF_CHECK_EQ(base, counted(d));
	child_say(&c, 'X');
	child_wait(&c, 0);
}

/*
 * M1 of review 1: a deferred (uncharged) placeholder that fails to allocate
 * for want of physical memory is a shortage, not a refusal by the limit: the
 * fault waits and restarts, the read gets its data, nothing is sent and
 * mem_oomerr does not move.  The twin restores the old test (the refusal
 * branch for any owned object that has no room).
 */
static void
defer_fail_case(bool twin)
{
	struct rdom_state st;
	struct child c;
	struct result r;
	int rfd, d;

	need_driver();
	(void)set_uint("debug.rdom.mem_misuse_survive", twin ? 1 : 0);
	ATF_REQUIRE_EQ(0, set_uint("vm.pfault_oom_wait", 1));
	rfd = root_fd();
	d = mkdom(rfd, twin ? "rp21" : "p21");
	c = spawn(d, child_cow, NULL);
	ATF_REQUIRE_EQ('R', child_hear(&c));
	r = cow_step(&c, 'w', 0);
	ATF_REQUIRE_EQ(1, r.ok);
	child_say(&c, 'x');
	r = child_result(&c);
	ATF_REQUIRE_EQ(1, r.ok);
	set_limit_ok(d, counted(d));
	ATF_REQUIRE_EQ(0, set_uint("debug.rdom.vm_defer_fail_hits", 1));
	if (twin)
		mutate(M_DEFER_REFUSES);
	r = cow_step(&c, 'r', 6);
	mutate(0);
	st = st_of(d);
	if (twin) {
		/* The old code: a limit refusal that no charge made. */
		ATF_CHECK_EQ(0, r.ok);
		ATF_CHECK_EQ(SIGBUS, r.sig);
		ATF_CHECK_EQ(1U, st.mem_oomerr);
	} else {
		ATF_CHECK_EQ(1, r.ok);
		ATF_CHECK_EQ(0, r.sig);
		ATF_CHECK_EQ(7, r.extra[0]);
		ATF_CHECK_EQ(0U, st.mem_oomerr);
	}
	ATF_CHECK_EQ(0U, get_uint("debug.rdom.vm_defer_fail_hits"));
	child_say(&c, 'q');
	child_wait(&c, 0);
	(void)set_uint("vm.pfault_oom_wait", 10);
}

VM_TC(p21_deferred_failure_is_not_a_refusal);
ATF_TC_BODY(p21_deferred_failure_is_not_a_refusal, tc)
{

	defer_fail_case(false);
}

VM_TC(rp21_deferred_failure_refuses);
ATF_TC_BODY(rp21_deferred_failure_refuses, tc)
{

	defer_fail_case(true);
}

/*
 * M2 of review 1 (owner's decision: refuse coalescing across owners): after a
 * join without exec a new mapping adjacent to an old one does not extend the
 * old object, whose owner is nobody; it gets an object of the domain's own and
 * is charged.  The twin turns the rule off (RDOM_MUT_VM_COALESCE_ANY): the new
 * pages then go into the old object and are not charged.
 */
static void
child_coalesce(int rd, int wr, void *argv)
{
	struct joinarg *j = argv;
	struct result res;
	char *old, *new;

	memset(&res, 0, sizeof(res));
	old = mmap(NULL, 8 * pgsz, PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_PRIVATE, -1, 0);
	if (old == MAP_FAILED)
		_exit(92);
	old[0] = 1;
	say(wr, 'R');
	(void)hear(rd);
	if (rjoin(j->fd) != 0)
		_exit(93);
	/* Adjacent, compatible: the kernel extends the old entry. */
	new = mmap(NULL, 8 * pgsz, PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_PRIVATE, -1, 0);
	if (new == MAP_FAILED)
		_exit(94);
	touch(new, 4, 0, &res);
	send_result(wr, &res);
	(void)hear(rd);
}

static void
coalesce_case(bool twin)
{
	struct joinarg j;
	struct child c;
	struct result r;
	int rfd, d;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, twin ? "rp15b" : "p15b");
	j.fd = d;
	c = spawn(-1, child_coalesce, &j);
	ATF_REQUIRE_EQ('R', child_hear(&c));
	if (twin)
		mutate(M_COALESCE_ANY);
	child_say(&c, 'G');
	r = child_result(&c);
	mutate(0);
	ATF_CHECK_EQ(4, r.ok);
	if (twin)
		ATF_CHECK_EQ_MSG(0, (long)counted(d), "counted %ju: charged "
		    "although the old rule is on", (uintmax_t)counted(d));
	else
		ATF_CHECK_EQ_MSG(4 * pgsz, (long)counted(d), "counted %ju",
		    (uintmax_t)counted(d));
	child_say(&c, 'X');
	child_wait(&c, 0);
}

VM_TC(p15b_coalesced_mapping_is_charged);
ATF_TC_BODY(p15b_coalesced_mapping_is_charged, tc)
{

	coalesce_case(false);
}

VM_TC(rp15b_coalescing_across_owners);
ATF_TC_BODY(rp15b_coalescing_across_owners, tc)
{

	coalesce_case(true);
}

/*
 * M3 of review 1 (owner's decision: a documented v1 difference, no kernel
 * change): MADV_FREE and MADV_DONTNEED of dirty pages leave them resident and
 * charged until the page daemon frees them, which it does not without
 * pressure, and a limit exists only without swap (no reclaim before E4b).  The
 * case pins that behaviour: the charge stays.  A reclaim or a purge would flip
 * it on purpose.
 */
static void
child_madv(int rd, int wr, void *argv __unused)
{
	struct result res;
	char *p;

	memset(&res, 0, sizeof(res));
	p = mmap(NULL, 16 * pgsz, PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_PRIVATE, -1, 0);
	if (p == MAP_FAILED)
		_exit(92);
	touch(p, 16, 0, &res);
	say(wr, 'R');
	(void)hear(rd);
	res.ok = madvise(p, 16 * pgsz, MADV_FREE) == 0;
	send_result(wr, &res);
	(void)hear(rd);
	/* Dirty them again, then MADV_DONTNEED. */
	memset(&res, 0, sizeof(res));
	touch(p, 16, 0, &res);
	res.ok = madvise(p, 16 * pgsz, MADV_DONTNEED) == 0;
	send_result(wr, &res);
	(void)hear(rd);
}

VM_TC(p22_madv_free_keeps_the_charge);
ATF_TC_BODY(p22_madv_free_keeps_the_charge, tc)
{
	/*
	 * This pins the v1 behaviour.  The expected count is meant to change
	 * when reclaim lands (E4b): MADV_FREE pages may then be uncharged.
	 */
	struct child c;
	struct result r;
	uint64_t before;
	int rfd, d;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "p22");
	c = spawn(d, child_madv, NULL);
	ATF_REQUIRE_EQ('R', child_hear(&c));
	before = counted(d);
	ATF_CHECK_MSG(before >= 16 * (uint64_t)pgsz, "counted %ju",
	    (uintmax_t)before);
	child_say(&c, 'G');
	r = child_result(&c);
	ATF_CHECK_EQ(1, r.ok);
	ATF_CHECK_EQ_MSG(before, counted(d), "MADV_FREE: counted %ju before %ju",
	    (uintmax_t)counted(d), (uintmax_t)before);
	child_say(&c, 'G');
	r = child_result(&c);
	ATF_CHECK_EQ(1, r.ok);
	ATF_CHECK_EQ_MSG(before, counted(d), "dirty MADV_DONTNEED: counted %ju "
	    "before %ju", (uintmax_t)counted(d), (uintmax_t)before);
	child_say(&c, 'X');
	child_wait(&c, 0);
}

/* ------------------------------------------------- slice E4a-1b cases --- */

static bool md_swap_up(char *dev, size_t len);
static void md_swap_down(const char *dev);
static int swap_on(const char *dev);
static int swap_off(const char *dev);

/* Mount the tmpfs of the 1b cases at TMPFS_MNT; size NULL: no size limit. */
static void
tmpfs_mount(const char *size)
{
	struct iovec iov[6];
	u_int n;

	(void)unmount(TMPFS_MNT, MNT_FORCE);
	ATF_REQUIRE_MSG(mkdir(TMPFS_MNT, 0755) == 0 || errno == EEXIST,
	    "mkdir %s: %s", TMPFS_MNT, strerror(errno));
	ATF_REQUIRE_MSG(modfind("tmpfs") >= 0 || kldload("tmpfs") >= 0,
	    "load tmpfs module: %s", strerror(errno));
	n = 0;
	iov[n++] = (struct iovec){ __DECONST(char *, "fstype"),
	    sizeof("fstype") };
	iov[n++] = (struct iovec){ __DECONST(char *, "tmpfs"),
	    sizeof("tmpfs") };
	iov[n++] = (struct iovec){ __DECONST(char *, "fspath"),
	    sizeof("fspath") };
	iov[n++] = (struct iovec){ __DECONST(char *, TMPFS_MNT),
	    sizeof(TMPFS_MNT) };
	if (size != NULL) {
		iov[n++] = (struct iovec){ __DECONST(char *, "size"),
		    sizeof("size") };
		iov[n++] = (struct iovec){ __DECONST(char *, size),
		    strlen(size) + 1 };
	}
	ATF_REQUIRE_MSG(nmount(iov, n, 0) == 0, "mount tmpfs: %s",
	    strerror(errno));
}

static uint64_t
failcnt(int fd)
{

	return (st_of(fd).mem_failcnt);
}

/*
 * Wait for the child's next byte, for a call that a regression would make
 * spin in the kernel.  The child's answer or its exit ends the wait;
 * SPIN_BOUND_MS only bounds the regression.  False at the bound, after the
 * child's kernel stack is printed.
 */
static bool
child_answers(struct child *c)
{
	struct pollfd pfd;
	char cmd[64];
	int n;

	pfd.fd = c->from;
	pfd.events = POLLIN;
	do
		n = poll(&pfd, 1, SPIN_BOUND_MS);
	while (n < 0 && errno == EINTR);
	ATF_REQUIRE_MSG(n >= 0, "poll: %s", strerror(errno));
	if (n == 0) {
		snprintf(cmd, sizeof(cmd), "procstat -kk %d >&2", (int)c->pid);
		(void)system(cmd);
	}
	return (n > 0);
}

/* A per-object result of a child: `why` is empty when the object passed. */
struct objres {
	char	what[24];
	char	why[104];
};

static void
objres_send(int wr, const char *what, const char *why)
{
	struct objres o;

	memset(&o, 0, sizeof(o));
	strlcpy(o.what, what, sizeof(o.what));
	strlcpy(o.why, why, sizeof(o.why));
	(void)write(wr, &o, sizeof(o));
}

static void
objres_check(struct child *c)
{
	struct objres o;

	ATF_REQUIRE_EQ_MSG((ssize_t)sizeof(o), read(c->from, &o, sizeof(o)),
	    "child %d sent no per-object result", (int)c->pid);
	o.what[sizeof(o.what) - 1] = '\0';
	o.why[sizeof(o.why) - 1] = '\0';
	ATF_CHECK_MSG(o.why[0] == '\0', "%s: %s", o.what, o.why);
}

/* Settle a child's stack charge before the parent reads the count. */
static void
warm_stack(void)
{
	volatile char warm[8192];
	size_t i;

	for (i = 0; i < sizeof(warm); i += pgsz)
		warm[i] = 0;
}

/*
 * A child that writes one byte of TMPFS_MNT/file at the offsets the parent
 * sends ('w' and an off_t), and reports the result and, when it has the
 * descriptor of its own domain, how many pages that domain was charged by
 * the write.
 */
struct pw_arg {
	int	create;
	int	ctlfd;		/* the child's domain, -1: not measured */
};

static void
child_pwriter(int rd, int wr, void *argv)
{
	struct pw_arg *a = argv;
	struct result r;
	uint64_t before;
	off_t off;
	int fd;

	warm_stack();
	fd = open(TMPFS_MNT "/file", a->create ? O_CREAT | O_EXCL | O_RDWR :
	    O_RDWR, 0666);
	if (fd < 0) {
		say(wr, 'E');
		return;
	}
	say(wr, 'R');
	while (hear(rd) == 'w') {
		if (read(rd, &off, sizeof(off)) != sizeof(off))
			_exit(93);
		memset(&r, 0, sizeof(r));
		before = a->ctlfd >= 0 ? counted(a->ctlfd) : 0;
		errno = 0;
		r.ok = pwrite(fd, "x", 1, off) == 1;
		r.err = r.ok ? 0 : errno;
		if (a->ctlfd >= 0)
			r.extra[0] = (int)((int64_t)(counted(a->ctlfd) - before) /
			    pgsz);
		send_result(wr, &r);
	}
	close(fd);
}

static struct result
pw_write(struct child *c, off_t off)
{

	child_say(c, 'w');
	ATF_REQUIRE_EQ((ssize_t)sizeof(off), write(c->to, &off, sizeof(off)));
	return (child_result(c));
}

/*
 * V3 (1b): a tmpfs file's creator owns its pages.  A write from another
 * domain with room charges the creator and not the writer (review 1 L7); at
 * the creator's limit that write is refused with ENOSPC; the creator's own
 * write is refused there too; removing the file returns every page.
 */
VM_TC(p23_tmpfs_creator_owns_pages);
ATF_TC_BODY(p23_tmpfs_creator_owns_pages, tc)
{
	struct pw_arg ca = { 1, -1 }, wa = { 0, -1 };
	struct child c, w;
	struct result r;
	uint64_t base;
	int rfd, d, other;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "p23-tmpfs");
	other = mkdom(rfd, "p23-other");
	tmpfs_mount(NULL);
	c = spawn(d, child_pwriter, &ca);
	ATF_REQUIRE_EQ('R', child_hear(&c));
	wa.ctlfd = other;
	w = spawn_with_ctl(other, child_pwriter, &wa);
	ATF_REQUIRE_EQ('R', child_hear(&w));
	base = counted(d);

	r = pw_write(&w, 0);
	ATF_CHECK_MSG(r.ok == 1, "other-domain write with room: %s",
	    strerror(r.err));
	ATF_CHECK_EQ_MSG(0, r.extra[0], "the writer's domain was charged %d "
	    "page(s) for the creator's file", r.extra[0]);
	ATF_CHECK_EQ_MSG(base + pgsz, counted(d), "creator count %ju, "
	    "expected %ju", (uintmax_t)counted(d), (uintmax_t)(base + pgsz));

	set_limit_ok(d, base + pgsz);
	r = pw_write(&w, pgsz);
	ATF_CHECK_MSG(r.ok == 0 && r.err == ENOSPC, "other-domain write at the "
	    "creator's limit: ok %d, %s", r.ok, strerror(r.err));

	set_limit_ok(d, base + 2 * pgsz);
	r = pw_write(&c, pgsz);
	ATF_CHECK_MSG(r.ok == 1, "creator write with room: %s",
	    strerror(r.err));
	r = pw_write(&c, 2 * pgsz);
	ATF_CHECK_MSG(r.ok == 0 && r.err == ENOSPC, "creator write at its "
	    "limit: ok %d, %s", r.ok, strerror(r.err));
	ATF_CHECK_EQ_MSG(base + 2 * pgsz, counted(d), "creator count %ju, "
	    "expected %ju", (uintmax_t)counted(d),
	    (uintmax_t)(base + 2 * pgsz));
	set_limit_ok(d, UNLIM);
	child_say(&w, 'X');
	child_wait(&w, 0);
	child_say(&c, 'X');
	child_wait(&c, 0);
	ATF_CHECK_MSG(unlink(TMPFS_MNT "/file") == 0, "unlink: %s",
	    strerror(errno));
	ATF_CHECK_EQ_MSG(base, counted(d), "creator count after removal %ju, "
	    "expected %ju", (uintmax_t)counted(d), (uintmax_t)base);
	walk_clean();
}

/*
 * One shared-memory object of the creator's (p24): a written page is charged
 * to the creator; when `grow`, a page past the limit is refused with ENOSPC;
 * the end of the object returns the charge.  `ukey`: an UMTX_SHM_CREAT key,
 * whose registration is destroyed before the close.
 */
static void
shmfd_owner_case(int d, int fd, uint64_t base, bool grow, void *ukey,
    char *why, size_t len)
{
	ssize_t n;

	why[0] = '\0';
	if (grow && ftruncate(fd, 2 * pgsz) != 0) {
		snprintf(why, len, "ftruncate: %s", strerror(errno));
		goto out;
	}
	if (pwrite(fd, "a", 1, 0) != 1) {
		snprintf(why, len, "write of the first page: %s",
		    strerror(errno));
		goto out;
	}
	if (counted(d) != base + pgsz) {
		snprintf(why, len, "first page: count %ju, expected %ju",
		    (uintmax_t)counted(d), (uintmax_t)(base + pgsz));
		goto out;
	}
	if (grow) {
		errno = 0;
		n = pwrite(fd, "a", 1, pgsz);
		if (n != -1 || errno != ENOSPC) {
			snprintf(why, len, "page past the limit: returned %zd, "
			    "%s", n, strerror(errno));
			goto out;
		}
	}
out:
	if (ukey != NULL &&
	    _umtx_op(NULL, UMTX_OP_SHM, UMTX_SHM_DESTROY, ukey, NULL) != 0 &&
	    why[0] == '\0')
		snprintf(why, len, "UMTX_SHM_DESTROY: %s", strerror(errno));
	close(fd);
	if (why[0] == '\0' && counted(d) != base)
		snprintf(why, len, "after the end of the object: count %ju, "
		    "expected %ju", (uintmax_t)counted(d), (uintmax_t)base);
}

struct shm_owner_arg {
	int fd;
};

static void
child_shared_memory_owners(int rd, int wr, void *v)
{
	struct shm_owner_arg *a;
	char why[104];
	void *addr;
	uint64_t base;
	size_t len;
	int fd, phys, shmid;
	u_long ukey;

	a = v;
	ukey = 0;
	warm_stack();
	len = sizeof(phys);
	if (sysctlbyname("kern.ipc.shm_use_phys", &phys, &len, NULL, 0) != 0)
		phys = -1;
	base = counted(a->fd);
	say(wr, 'R');
	if (write(wr, &base, sizeof(base)) != sizeof(base))
		_exit(93);
	if (hear(rd) != 'G')
		_exit(92);

	fd = shm_open(SHM_ANON, O_CREAT | O_EXCL | O_RDWR, 0600);
	if (fd < 0)
		snprintf(why, sizeof(why), "shm_open: %s", strerror(errno));
	else
		shmfd_owner_case(a->fd, fd, base, true, NULL, why, sizeof(why));
	objres_send(wr, "shm_open(SHM_ANON)", why);

	fd = memfd_create("rdom-owner", 0);
	if (fd < 0)
		snprintf(why, sizeof(why), "memfd_create: %s", strerror(errno));
	else
		shmfd_owner_case(a->fd, fd, base, true, NULL, why, sizeof(why));
	objres_send(wr, "memfd_create", why);

	/* An UMTX_SHM_CREAT object is one page; it does not grow here. */
	fd = _umtx_op(NULL, UMTX_OP_SHM, UMTX_SHM_CREAT,
	    &ukey, NULL);
	if (fd < 0)
		snprintf(why, sizeof(why), "UMTX_SHM_CREAT: %s",
		    strerror(errno));
	else
		shmfd_owner_case(a->fd, fd, base, false,
		    &ukey, why, sizeof(why));
	objres_send(wr, "UMTX_SHM_CREAT", why);

	/*
	 * A System V segment: owned, unless it is created while
	 * kern.ipc.shm_use_phys is set, which makes it physical and uncharged
	 * (rdom(4)).
	 */
	why[0] = '\0';
	shmid = shmget(IPC_PRIVATE, 2 * pgsz, IPC_CREAT | 0600);
	if (shmid < 0) {
		snprintf(why, sizeof(why), "shmget: %s", strerror(errno));
	} else if ((addr = shmat(shmid, NULL, 0)) == (void *)-1) {
		snprintf(why, sizeof(why), "shmat: %s", strerror(errno));
		(void)shmctl(shmid, IPC_RMID, NULL);
	} else {
		((volatile char *)addr)[0] = 'a';
		if (phys < 0)
			snprintf(why, sizeof(why), "kern.ipc.shm_use_phys "
			    "unreadable");
		else if (counted(a->fd) != base + (phys ? 0 : pgsz))
			snprintf(why, sizeof(why), "touched page (shm_use_phys "
			    "%d): count %ju, expected %ju", phys,
			    (uintmax_t)counted(a->fd),
			    (uintmax_t)(base + (phys ? 0 : pgsz)));
		if (shmdt(addr) != 0 || shmctl(shmid, IPC_RMID, NULL) != 0) {
			if (why[0] == '\0')
				snprintf(why, sizeof(why), "shmdt/IPC_RMID: %s",
				    strerror(errno));
		} else if (why[0] == '\0' && counted(a->fd) != base)
			snprintf(why, sizeof(why), "after IPC_RMID: count %ju, "
			    "expected %ju", (uintmax_t)counted(a->fd),
			    (uintmax_t)base);
	}
	objres_send(wr, "shmget", why);
	(void)set_limit(a->fd, UNLIM);
	(void)hear(rd);
}

/*
 * V3 (1b): every shared-memory object kind is owned by its creator's domain:
 * POSIX anonymous, memfd, UMTX_SHM_CREAT and System V.  One result per
 * object (review 1 L5).
 */
VM_TC(p24_shared_memory_object_owners);
ATF_TC_BODY(p24_shared_memory_object_owners, tc)
{
	struct shm_owner_arg a;
	struct child c;
	uint64_t base;
	int rfd, d, i;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "p24-shm");
	a.fd = d;
	c = spawn_with_ctl(d, child_shared_memory_owners, &a);
	ATF_REQUIRE_EQ('R', child_hear(&c));
	ATF_REQUIRE_EQ((ssize_t)sizeof(base), read(c.from, &base,
	    sizeof(base)));
	ATF_CHECK_EQ(base, counted(d));
	set_limit_ok(d, base + pgsz);
	child_say(&c, 'G');
	for (i = 0; i < 4; i++)
		objres_check(&c);
	ATF_CHECK_EQ(base, counted(d));
	child_say(&c, 'X');
	child_wait(&c, 0);
	walk_clean();
}

/* A largepage charge follows its VM object after the last shmfd closes. */
static void
child_largepage_lifetime(int rd, int wr, void *arg __unused)
{
	size_t sizes[MAXPAGESIZES];
	void *map;
	int fd;

	if (getpagesizes(sizes, MAXPAGESIZES) < 2) {
		say(wr, 'S');
		return;
	}
	fd = shm_create_largepage(SHM_ANON, O_CREAT | O_RDWR, 1,
	    SHM_LARGEPAGE_ALLOC_NOWAIT, 0);
	if (fd < 0) {
		say(wr, 'E');
		return;
	}
	say(wr, 'R');
	if (hear(rd) != 'G')
		_exit(92);
	if (ftruncate(fd, sizes[1]) != 0) {
		int error;

		error = errno;
		close(fd);
		say(wr, error == ENOMEM ? 'N' : 'E');
		return;
	}
	map = mmap(NULL, sizes[1], PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (map == MAP_FAILED || close(fd) != 0) {
		if (map != MAP_FAILED)
			munmap(map, sizes[1]);
		else
			close(fd);
		say(wr, 'E');
		return;
	}
	say(wr, 'M');
	if (hear(rd) != 'U')
		_exit(93);
	if (munmap(map, sizes[1]) != 0) {
		say(wr, 'E');
		return;
	}
	say(wr, 'D');
	(void)hear(rd);
}

/*
 * The second page size, which amd64, arm64 and riscv64 always have: a
 * missing one is a failure, not a tier (review 1 M3).
 */
static size_t
large_page_size(void)
{
	size_t sizes[MAXPAGESIZES];
	int n;

	n = getpagesizes(sizes, MAXPAGESIZES);
	if (n < 2)
		atf_tc_fail("getpagesizes reports %d size(s); amd64, arm64 and "
		    "riscv64 have large pages", n);
	return (sizes[1]);
}

/*
 * An ENOMEM from a largepage growth at a limit with room for it: a refusal
 * (the domain's mem_failcnt moved) is an over-charge and fails the case;
 * otherwise the guest had no free contiguous run, a setup gap
 * (DEFERRED_GUEST_SETUP), never a pass.
 */
static void
largepage_enomem(int d, uint64_t fc0)
{

	if (failcnt(d) != fc0)
		atf_tc_fail("largepage growth refused at a limit with room for "
		    "it: mem_failcnt %ju, was %ju", (uintmax_t)failcnt(d),
		    (uintmax_t)fc0);
	atf_tc_skip("DEFERRED_GUEST_SETUP: the guest has no free contiguous "
	    "run of one large page (SHM_LARGEPAGE_ALLOC_NOWAIT)");
}

VM_TC(p25_largepage_charge_follows_mapping);
ATF_TC_BODY(p25_largepage_charge_follows_mapping, tc)
{
	struct child c;
	uint64_t base, fc0;
	size_t lp;
	char status;
	int rfd, d;

	need_driver();
	lp = large_page_size();
	rfd = root_fd();
	d = mkdom(rfd, "p25-largepage");
	c = spawn(d, child_largepage_lifetime, NULL);
	status = child_hear(&c);
	ATF_REQUIRE_MSG(status == 'R', "largepage child setup: '%c' (S: no "
	    "large page size, E: shm_create_largepage failed)", status);
	base = counted(d);
	fc0 = failcnt(d);
	set_limit_ok(d, base + lp);
	child_say(&c, 'G');
	status = child_hear(&c);
	if (status == 'N') {
		(void)set_limit(d, UNLIM);
		child_say(&c, 'X');
		child_wait(&c, 0);
		largepage_enomem(d, fc0);
	}
	ATF_REQUIRE_EQ_MSG('M', status, "largepage child: '%c'", status);
	ATF_CHECK_EQ(base + lp, counted(d));
	child_say(&c, 'U');
	ATF_REQUIRE_EQ('D', child_hear(&c));
	ATF_CHECK_EQ(base, counted(d));
	(void)set_limit(d, UNLIM);
	child_say(&c, 'X');
	child_wait(&c, 0);
	walk_clean();
}

/* Grow a largepage object by one large page on 'G'; report the errno. */
static void
child_largepage_grow(int rd, int wr, void *arg __unused)
{
	struct result r;
	size_t sizes[MAXPAGESIZES];
	int fd;

	memset(&r, 0, sizeof(r));
	warm_stack();
	if (getpagesizes(sizes, MAXPAGESIZES) < 2) {
		say(wr, 'S');
		return;
	}
	fd = shm_create_largepage(SHM_ANON, O_CREAT | O_RDWR, 1,
	    SHM_LARGEPAGE_ALLOC_NOWAIT, 0);
	if (fd < 0) {
		say(wr, 'E');
		return;
	}
	say(wr, 'R');
	if (hear(rd) != 'G')
		_exit(92);
	r.err = ftruncate(fd, sizes[1]) == 0 ? 0 : errno;
	send_result(wr, &r);
	(void)hear(rd);
	close(fd);
}

static struct child
largepage_grow_child(int d)
{
	struct child c;
	char status;

	c = spawn(d, child_largepage_grow, NULL);
	status = child_hear(&c);
	ATF_REQUIRE_MSG(status == 'R', "largepage child setup: '%c'", status);
	return (c);
}

/*
 * The largepage refusal (C7, review 1 M2): a growth at a limit below one
 * large page fails with ENOMEM, charges nothing and counts one refusal.
 */
VM_TC(p25b_largepage_refused_at_limit);
ATF_TC_BODY(p25b_largepage_refused_at_limit, tc)
{
	struct child c;
	struct result r;
	uint64_t base, fc0;
	size_t lp;
	int rfd, d;

	need_driver();
	lp = large_page_size();
	rfd = root_fd();
	d = mkdom(rfd, "p25b");
	c = largepage_grow_child(d);
	base = counted(d);
	fc0 = failcnt(d);
	set_limit_ok(d, base + lp - pgsz);
	child_say(&c, 'G');
	r = child_result(&c);
	ATF_CHECK_MSG(r.err == ENOMEM, "growth below one large page of room: "
	    "%s", r.err == 0 ? "succeeded" : strerror(r.err));
	ATF_CHECK_EQ_MSG(base, counted(d), "count %ju, expected %ju",
	    (uintmax_t)counted(d), (uintmax_t)base);
	ATF_CHECK_EQ_MSG(fc0 + 1, failcnt(d), "mem_failcnt %ju, expected %ju",
	    (uintmax_t)failcnt(d), (uintmax_t)(fc0 + 1));
	(void)set_limit(d, UNLIM);
	child_say(&c, 'X');
	child_wait(&c, 0);
	walk_clean();
}

/*
 * A physical failure after the charge (debug.rdom.vm_contig_fail_hits): the
 * growth fails with ENOMEM, the charge is given back, and it is not a
 * refusal.  The twin (rp25c, NO_UNWIND) keeps the charge.
 */
static void
largepage_physfail(const char *key, bool twin)
{
	struct child c;
	struct result r;
	uint64_t base, fc0;
	size_t lp;
	int rfd, d;

	need_driver();
	if (twin)
		(void)set_uint("debug.rdom.mem_misuse_survive", 1);
	lp = large_page_size();
	rfd = root_fd();
	d = mkdom(rfd, key);
	c = largepage_grow_child(d);
	base = counted(d);
	fc0 = failcnt(d);
	if (twin)
		mutate(M_NO_UNWIND);
	ATF_REQUIRE_EQ_MSG(0, set_uint("debug.rdom.vm_contig_fail_hits", 1),
	    "debug.rdom.vm_contig_fail_hits: %s", strerror(errno));
	child_say(&c, 'G');
	r = child_result(&c);
	mutate(0);
	ATF_CHECK_EQ_MSG(0U, get_uint("debug.rdom.vm_contig_fail_hits"),
	    "the injected failure was not reached");
	ATF_CHECK_MSG(r.err == ENOMEM, "growth with a failed allocation: %s",
	    r.err == 0 ? "succeeded" : strerror(r.err));
	ATF_CHECK_EQ_MSG(fc0, failcnt(d), "a physical failure counted as a "
	    "refusal: mem_failcnt %ju, was %ju", (uintmax_t)failcnt(d),
	    (uintmax_t)fc0);
	if (twin)
		ATF_CHECK_EQ_MSG(base + lp, counted(d), "the twin gave the "
		    "charge back: count %ju", (uintmax_t)counted(d));
	else
		ATF_CHECK_EQ_MSG(base, counted(d), "the charge stayed after the "
		    "failed allocation: count %ju, expected %ju",
		    (uintmax_t)counted(d), (uintmax_t)base);
	child_say(&c, 'X');
	child_wait(&c, 0);
	if (!twin)
		walk_clean();
}

VM_TC(p25c_largepage_physical_failure_undoes_charge);
ATF_TC_BODY(p25c_largepage_physical_failure_undoes_charge, tc)
{

	largepage_physfail("p25c", false);
}

VM_TC(rp25c_largepage_failure_keeps_charge);
ATF_TC_BODY(rp25c_largepage_failure_keeps_charge, tc)
{

	largepage_physfail("rp25c", true);
}

/* A unix stream pair with room for the whole of a test's sendfile. */
static void
sendfile_pair(int sv[2])
{
	int sz;

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
		_exit(95);
	sz = 16 * pgsz;
	(void)setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz));
	(void)setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
	if (fcntl(sv[1], F_SETFL, O_NONBLOCK) != 0)
		_exit(96);
}

static void
sendfile_drain(int s)
{
	char buf[4096];

	while (read(s, buf, sizeof(buf)) > 0)
		;
}

struct sfres {
	int	ret;
	int	err;
	off_t	sbytes;
};

static struct sfres
sendfile_one(int src, int sv[2], size_t len, int flags)
{
	struct sfres s;

	s.sbytes = 0;
	errno = 0;
	s.ret = sendfile(src, sv[0], 0, len, NULL, &s.sbytes, flags);
	s.err = s.ret == 0 ? 0 : errno;
	sendfile_drain(sv[1]);
	return (s);
}

static void
sendfile_check(const char *what, struct sfres s, off_t sbytes)
{

	ATF_CHECK_MSG(s.ret == -1 && s.err == ENOSPC && s.sbytes == sbytes,
	    "%s: returned %d (%s), sbytes %jd, expected -1 ENOSPC sbytes %jd",
	    what, s.ret, strerror(s.err), (intmax_t)s.sbytes,
	    (intmax_t)sbytes);
}

/*
 * The sendfile(2) sources of p26: a POSIX shm object and a tmpfs file of
 * the child's, each two pages long with the first page written and the
 * second a hole.  At the limit the hole's page is refused: sendfile sends
 * the first page and answers ENOSPC (SENDFILE_NOPAGE_ERROR).
 */
static void
child_sendfile_holes(int rd, int wr, void *arg __unused)
{
	struct sfres res[3];
	int shm, tf, sv[2];

	warm_stack();
	shm = shm_open(SHM_ANON, O_CREAT | O_RDWR, 0600);
	tf = open(TMPFS_MNT "/hole", O_CREAT | O_RDWR, 0600);
	if (shm < 0 || tf < 0 || ftruncate(shm, 2 * pgsz) != 0 ||
	    ftruncate(tf, 2 * pgsz) != 0 || pwrite(shm, "a", 1, 0) != 1 ||
	    pwrite(tf, "a", 1, 0) != 1) {
		say(wr, 'E');
		return;
	}
	sendfile_pair(sv);
	say(wr, 'R');
	if (hear(rd) != 'G')
		_exit(92);
	res[0] = sendfile_one(shm, sv, 2 * pgsz, 0);
	res[1] = sendfile_one(shm, sv, 2 * pgsz, SF_NODISKIO);
	res[2] = sendfile_one(tf, sv, 2 * pgsz, 0);
	say(wr, 'S');
	(void)write(wr, res, sizeof(res));
	if (hear(rd) != 'U')
		_exit(93);
	res[0] = sendfile_one(shm, sv, 2 * pgsz, 0);
	(void)write(wr, res, sizeof(res[0]));
	(void)hear(rd);
}

/*
 * X-sendfile (C7, review 1 H1): a sendfile of a hole of an owned object at
 * the limit returns ENOSPC after the first page, in bounded time, and
 * charges nothing.  Before the fix vm_page_grab_pages() retried the refused
 * page without end; the case then lifts the limit, which ends the spin, and
 * fails.
 */
VM_TC(p26_sendfile_hole_at_limit);
ATF_TC_BODY(p26_sendfile_hole_at_limit, tc)
{
	struct sfres res[3];
	struct child c;
	uint64_t base, fc0;
	int rfd, d;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "p26");
	tmpfs_mount(NULL);
	c = spawn(d, child_sendfile_holes, NULL);
	ATF_REQUIRE_EQ_MSG('R', child_hear(&c), "sendfile child setup failed");
	base = counted(d);
	fc0 = failcnt(d);
	set_limit_ok(d, base);
	child_say(&c, 'G');
	if (!child_answers(&c)) {
		(void)set_limit(d, UNLIM);
		(void)kill(c.pid, SIGKILL);
		atf_tc_fail("sendfile of a refused hole did not return in %d ms",
		    SPIN_BOUND_MS);
	}
	ATF_REQUIRE_EQ('S', child_hear(&c));
	ATF_REQUIRE_EQ((ssize_t)sizeof(res), read(c.from, res, sizeof(res)));
	sendfile_check("shm", res[0], pgsz);
	sendfile_check("shm SF_NODISKIO", res[1], pgsz);
	sendfile_check("tmpfs", res[2], pgsz);
	ATF_CHECK_EQ_MSG(base, counted(d), "count %ju after the refused "
	    "holes, expected %ju", (uintmax_t)counted(d), (uintmax_t)base);
	ATF_CHECK_MSG(failcnt(d) >= fc0 + 3, "mem_failcnt %ju, expected at "
	    "least %ju", (uintmax_t)failcnt(d), (uintmax_t)(fc0 + 3));
	set_limit_ok(d, UNLIM);
	child_say(&c, 'U');
	ATF_REQUIRE_EQ((ssize_t)sizeof(res[0]), read(c.from, res,
	    sizeof(res[0])));
	ATF_CHECK_MSG(res[0].ret == 0 && res[0].sbytes == 2 * pgsz,
	    "sendfile with room: returned %d (%s), sbytes %jd", res[0].ret,
	    strerror(res[0].err), (intmax_t)res[0].sbytes);
	child_say(&c, 'X');
	child_wait(&c, 0);
	walk_clean();
}

/* p27's child: a one-page hole of a full tmpfs, with and without NODISKIO. */
static void
child_sendfile_full(int rd, int wr, void *arg __unused)
{
	struct sfres res[2];
	int fd, sv[2];

	fd = open(TMPFS_MNT "/hole", O_RDWR);
	if (fd < 0) {
		say(wr, 'E');
		return;
	}
	sendfile_pair(sv);
	say(wr, 'R');
	if (hear(rd) != 'G')
		_exit(92);
	res[0] = sendfile_one(fd, sv, pgsz, 0);
	res[1] = sendfile_one(fd, sv, pgsz, SF_NODISKIO);
	say(wr, 'S');
	(void)write(wr, res, sizeof(res));
	(void)hear(rd);
}

/*
 * The same exit without resource domains: a hole of a tmpfs(4) at its size
 * limit cannot have a page (tmpfs_can_alloc_page()), which is refused at once
 * as well.  FreeBSD's vm_page_grab_pages() retried it without end, so a
 * sendfile of such a hole spun until another file was removed; it answers
 * ENOSPC now.  Needs no test driver.
 */
VM_TC(p27_sendfile_hole_of_full_tmpfs);
ATF_TC_BODY(p27_sendfile_hole_of_full_tmpfs, tc)
{
	struct sfres res[2];
	struct child c;
	ssize_t n;
	long i, max;
	int fd, hole;
	char *page;

	pgsz = getpagesize();
	tmpfs_mount("1m");
	hole = open(TMPFS_MNT "/hole", O_CREAT | O_RDWR, 0600);
	ATF_REQUIRE_MSG(hole >= 0 && ftruncate(hole, pgsz) == 0,
	    "the hole file: %s", strerror(errno));
	close(hole);
	fd = open(TMPFS_MNT "/filler", O_CREAT | O_RDWR, 0600);
	ATF_REQUIRE_MSG(fd >= 0, "the filler: %s", strerror(errno));
	page = calloc(1, pgsz);
	ATF_REQUIRE(page != NULL);
	/* The mount's page count bounds the fill (size=1m). */
	max = 1024 * 1024 / pgsz + 1;
	for (i = 0, n = pgsz; i < max && n == pgsz; i++)
		n = write(fd, page, pgsz);
	ATF_REQUIRE_MSG(n == -1 && errno == ENOSPC, "the filler did not fill "
	    "the mount: write returned %zd after %ld pages (%s)", n, i,
	    strerror(errno));
	close(fd);
	free(page);
	c = spawn(-1, child_sendfile_full, NULL);
	ATF_REQUIRE_EQ_MSG('R', child_hear(&c), "sendfile child setup failed");
	child_say(&c, 'G');
	if (!child_answers(&c)) {
		(void)unlink(TMPFS_MNT "/filler");
		(void)kill(c.pid, SIGKILL);
		atf_tc_fail("sendfile of a hole of a full tmpfs did not return "
		    "in %d ms", SPIN_BOUND_MS);
	}
	ATF_REQUIRE_EQ('S', child_hear(&c));
	ATF_REQUIRE_EQ((ssize_t)sizeof(res), read(c.from, res, sizeof(res)));
	sendfile_check("full tmpfs", res[0], 0);
	sendfile_check("full tmpfs SF_NODISKIO", res[1], 0);
	child_say(&c, 'X');
	child_wait(&c, 0);
}

/*
 * p28's child: an exec of a hole-only tmpfs file, first as a probe with room
 * (the first page is allocated, zero, not an image: ENOEXEC), then of a
 * second such file at the limit (EIO), then again with room (ENOEXEC).
 */
extern char **environ;

static int
exec_errno(const char *path)
{
	char *argv[2];

	argv[0] = __DECONST(char *, path);
	argv[1] = NULL;
	(void)execve(path, argv, environ);
	return (errno);
}

static void
child_exec_hole(int rd, int wr, void *arg __unused)
{
	struct result r;
	int fd0, fd1;

	memset(&r, 0, sizeof(r));
	warm_stack();
	fd0 = open(TMPFS_MNT "/exe0", O_CREAT | O_RDWR, 0700);
	fd1 = open(TMPFS_MNT "/exe1", O_CREAT | O_RDWR, 0700);
	if (fd0 < 0 || fd1 < 0 || ftruncate(fd0, pgsz) != 0 ||
	    ftruncate(fd1, pgsz) != 0) {
		say(wr, 'E');
		return;
	}
	close(fd0);
	close(fd1);
	r.extra[0] = exec_errno(TMPFS_MNT "/exe0");
	say(wr, 'R');
	if (hear(rd) != 'G')
		_exit(92);
	r.err = exec_errno(TMPFS_MNT "/exe1");
	say(wr, 'L');
	if (hear(rd) != 'U')
		_exit(93);
	r.extra[1] = exec_errno(TMPFS_MNT "/exe1");
	send_result(wr, &r);
	(void)hear(rd);
}

/*
 * X-exec (C7): an exec of a sparse tmpfs file whose first page is a hole at
 * the limit fails with EIO (exec_map_first_page(): VM_PAGER_AGAIN), and with
 * room reaches the image activators.
 */
VM_TC(p28_exec_hole_at_limit);
ATF_TC_BODY(p28_exec_hole_at_limit, tc)
{
	struct child c;
	struct result r;
	uint64_t base, fc0;
	int rfd, d;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "p28");
	tmpfs_mount(NULL);
	c = spawn(d, child_exec_hole, NULL);
	ATF_REQUIRE_EQ_MSG('R', child_hear(&c), "exec child setup failed");
	base = counted(d);
	fc0 = failcnt(d);
	set_limit_ok(d, base);
	child_say(&c, 'G');
	ATF_REQUIRE_EQ('L', child_hear(&c));
	ATF_CHECK_EQ_MSG(base, counted(d), "count %ju after the refused exec, "
	    "expected %ju", (uintmax_t)counted(d), (uintmax_t)base);
	set_limit_ok(d, UNLIM);
	child_say(&c, 'U');
	r = child_result(&c);
	child_say(&c, 'X');
	child_wait(&c, 0);
	if (r.extra[0] != ENOEXEC)
		atf_tc_skip("DEFERRED_GUEST_SETUP: an exec of a hole-only tmpfs "
		    "file stops before its first page in this guest (%s)",
		    strerror(r.extra[0]));
	ATF_CHECK_MSG(r.err == EIO, "exec of a hole at the limit: %s, "
	    "expected EIO", strerror(r.err));
	ATF_CHECK_MSG(r.extra[1] == ENOEXEC, "exec of the same file with "
	    "room: %s, expected ENOEXEC", strerror(r.extra[1]));
	ATF_CHECK_MSG(failcnt(d) > fc0, "no refusal counted: mem_failcnt %ju",
	    (uintmax_t)failcnt(d));
}

/*
 * p29's child: a named POSIX shm object, mapped, closed and unlinked; the
 * mapping keeps the object and its owner.
 */
static void
child_named_shm_lifetime(int rd, int wr, void *arg __unused)
{
	struct result r;
	char name[64];
	char *p;
	int fd;

	memset(&r, 0, sizeof(r));
	warm_stack();
	say(wr, 'R');
	if (hear(rd) != 'G')
		_exit(92);
	snprintf(name, sizeof(name), "/rdom-p29-%d", (int)getpid());
	fd = shm_open(name, O_CREAT | O_EXCL | O_RDWR, 0600);
	if (fd < 0 || ftruncate(fd, 4 * pgsz) != 0) {
		say(wr, 'E');
		return;
	}
	p = mmap(NULL, 4 * pgsz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED) {
		say(wr, 'E');
		return;
	}
	p[0] = 1;
	p[pgsz] = 1;
	if (close(fd) != 0 || shm_unlink(name) != 0) {
		say(wr, 'E');
		return;
	}
	say(wr, 'C');
	if (hear(rd) != 'T')
		_exit(93);
	touch(p, 2, 2, &r);
	send_result(wr, &r);
	if (hear(rd) != 'U')
		_exit(94);
	say(wr, munmap(p, 4 * pgsz) == 0 ? 'D' : 'E');
	(void)hear(rd);
}

/*
 * C7 "owner survives shmfd close until mapping release", with a named
 * shm_open(2) object (the route that takes PROC_LOCK under shm_dict_lock):
 * after close and unlink the mapping keeps the object charged to its creator,
 * a page past the limit is refused with SIGBUS BUS_OOMERR, and the munmap
 * returns every page.
 */
VM_TC(p29_named_shm_outlives_close_and_unlink);
ATF_TC_BODY(p29_named_shm_outlives_close_and_unlink, tc)
{
	struct child c;
	struct result r;
	uint64_t base;
	int rfd, d;

	need_driver();
	rfd = root_fd();
	d = mkdom(rfd, "p29");
	c = spawn(d, child_named_shm_lifetime, NULL);
	ATF_REQUIRE_EQ('R', child_hear(&c));
	base = counted(d);
	child_say(&c, 'G');
	ATF_REQUIRE_EQ_MSG('C', child_hear(&c), "named shm setup failed");
	ATF_CHECK_EQ_MSG(base + 2 * pgsz, counted(d), "after close and unlink: "
	    "count %ju, expected %ju", (uintmax_t)counted(d),
	    (uintmax_t)(base + 2 * pgsz));
	set_limit_ok(d, base + 3 * pgsz);
	child_say(&c, 'T');
	r = child_result(&c);
	ATF_CHECK_EQ_MSG(1, r.ok, "pages touched after the unlink: %d", r.ok);
	ATF_CHECK_EQ(SIGBUS, r.sig);
	ATF_CHECK_EQ(BUS_OOMERR, r.code);
	ATF_CHECK_EQ(base + 3 * pgsz, counted(d));
	set_limit_ok(d, UNLIM);
	child_say(&c, 'U');
	ATF_REQUIRE_EQ('D', child_hear(&c));
	ATF_CHECK_EQ_MSG(base, counted(d), "after munmap: count %ju, expected "
	    "%ju", (uintmax_t)counted(d), (uintmax_t)base);
	child_say(&c, 'X');
	child_wait(&c, 0);
	walk_clean();
}

/*
 * V6 1b (review 1 H2): vm_page_grab_zero_partial() of a swapped page of an
 * owned object (the truncation of tmpfs and POSIX shm inside a page) charges
 * it by force under the swap interlock, not through the unclassified valve,
 * which panics an INVARIANTS kernel and counts kern.rdom.mem_unclassified on
 * the others.
 */
VM_TC(p30_zero_partial_of_swapped_page);
ATF_TC_BODY(p30_zero_partial_of_swapped_page, tc)
{
	struct vmstate s;
	char dev[64];
	u_long unc0, over0;
	int rfd, d, e;

	need_driver();
	if (!md_swap_up(dev, sizeof(dev)))
		atf_tc_skip("DEFERRED_GUEST_SETUP: no swap-backed md(4) device");
	rfd = root_fd();
	d = mkdom(rfd, "p30");
	e = swap_on(dev);
	ATF_REQUIRE_EQ_MSG(0, e, "swapon: %s", strerror(e));
	vm_create(0, d, 4);
	VM_OK(RDOM_TEST_VM_ALLOC, 0, 0, 0, 0, 0, -1);
	ATF_CHECK_EQ(pgsz, (long)counted(d));
	unc0 = get_ulong("kern.rdom.mem_unclassified");
	over0 = get_ulong("kern.rdom.mem_overcommit");
	e = vm(RDOM_TEST_VM_SWAPOUT, 0, 0, 0, 0, 0, -1);
	ATF_REQUIRE_EQ_MSG(0, e, "swap the page out: %s", strerror(e));
	ATF_CHECK_EQ(0U, vm_state(0).resident);
	ATF_CHECK_EQ_MSG(0U, counted(d), "count %ju after the pageout",
	    (uintmax_t)counted(d));
	e = vm(RDOM_TEST_VM_ZERO_PARTIAL, 0, 0, 0, 0, 0, -1);
	ATF_REQUIRE_EQ_MSG(0, e, "zero partial: %s", strerror(e));
	s = vm_state(0);
	ATF_CHECK_EQ(1U, s.resident);
	ATF_CHECK_EQ(1U, s.marked);
	ATF_CHECK_EQ(1U, s.tally);
	ATF_CHECK_EQ(pgsz, (long)counted(d));
	ATF_CHECK_EQ_MSG(unc0, get_ulong("kern.rdom.mem_unclassified"),
	    "the swapped page went through the unclassified valve");
	ATF_CHECK_EQ_MSG(over0, get_ulong("kern.rdom.mem_overcommit"),
	    "the forced charge passed a limit");
	walk_clean();
	VM_OK(RDOM_TEST_VM_DESTROY, 0, 0, 0, 0, 0, -1);
	ATF_CHECK_EQ(0U, counted(d));
	e = swap_off(dev);
	ATF_CHECK_EQ_MSG(0, e, "swapoff: %s", strerror(e));
	md_swap_down(dev);
}

/* ---- swap and limits exclude each other. */

static bool
md_swap_up(char *dev, size_t len)
{
	FILE *f;
	char buf[64];
	int n;

	f = popen("mdconfig -a -t swap -s 32m 2>/dev/null", "r");
	if (f == NULL)
		return (false);
	n = fgets(buf, sizeof(buf), f) != NULL;
	(void)pclose(f);
	if (!n)
		return (false);
	buf[strcspn(buf, "\n")] = '\0';
	snprintf(dev, len, "/dev/%s", buf);
	return (true);
}

static void
md_swap_down(const char *dev)
{
	char cmd[128];

	snprintf(cmd, sizeof(cmd), "mdconfig -d -u %s -o force 2>/dev/null",
	    dev + 8);
	(void)system(cmd);
}

static int
swap_on(const char *dev)
{

	return (swapon(dev) == 0 ? 0 : errno);
}

static int
swap_off(const char *dev)
{

	return (swapoff(dev, 0) == 0 ? 0 : errno);
}

VM_TC(s1_swap_and_limits_exclude);
ATF_TC_BODY(s1_swap_and_limits_exclude, tc)
{
	char dev[64];
	int rfd, d, e;

	need_driver();
	if (!md_swap_up(dev, sizeof(dev)))
		atf_tc_skip("DEFERRED_GUEST_SETUP: no swap-backed md(4) device");
	rfd = root_fd();
	d = mkdom(rfd, "s1");
	/* A limit exists: swapon is refused. */
	set_limit_ok(d, 64 * pgsz);
	e = swap_on(dev);
	ATF_CHECK_EQ(EBUSY, e);
	if (e == 0)
		(void)swap_off(dev);
	/* No limit: swapon works, and then no limit can be set. */
	set_limit_ok(d, UNLIM);
	ATF_REQUIRE_EQ_MSG(0, swap_on(dev), "swapon: %s", strerror(errno));
	ATF_CHECK_EQ(EBUSY, set_limit(d, 64 * pgsz));
	ATF_CHECK_EQ(UNLIM, st_of(d).mem_limit);
	ATF_CHECK_EQ(0U, get_uint("kern.rdom.nlimited") -
	    get_uint("debug.rdom.nlimited_recount"));
	/* The limit of a domain that already had one can still be changed. */
	ATF_REQUIRE_EQ(0, swap_off(dev));
	set_limit_ok(d, 64 * pgsz);
	set_limit_ok(d, 32 * pgsz);
	md_swap_down(dev);
}

/* V8b: both interleavings of a swapon and a limit setter; never both. */
struct race_arg {
	const char	*dev;
	int		domfd;
	int		swap_err;
	int		set_err;
};

static void *
swapon_thread(void *argv)
{
	struct race_arg *a = argv;

	a->swap_err = swap_on(a->dev);
	return (NULL);
}

static void *
setter_thread(void *argv)
{
	struct race_arg *a = argv;

	a->set_err = set_limit(a->domfd, 64 * pgsz);
	return (NULL);
}

static void
wait_parked(const char *point)
{
	char name[96];
	struct {
		uint64_t c;
		uint32_t ms;
		uint32_t pad;
	} wa = { 1, 0, 0 };

	snprintf(name, sizeof(name), "debug.rdom.%s_pause_wait", point);
	ATF_REQUIRE_EQ_MSG(0, sysctlbyname(name, NULL, NULL, &wa, sizeof(wa)),
	    "%s: %s", name, strerror(errno));
}

static void
race_swapon_first(struct race_arg *a, int expect_set)
{
	pthread_t t;

	ATF_REQUIRE_EQ(0, set_uint("debug.rdom.swapon_after_pending_pause", 1));
	ATF_REQUIRE_EQ(0, pthread_create(&t, NULL, swapon_thread, a));
	wait_parked("swapon_after_pending");
	/* swapon passed its check and parks: the setter must see it. */
	a->set_err = set_limit(a->domfd, 64 * pgsz);
	ATF_REQUIRE_EQ(0, set_uint("debug.rdom.swapon_after_pending_pause_release", 1));
	ATF_REQUIRE_EQ(0, pthread_join(t, NULL));
	(void)expect_set;
}

VM_TC(s2_swapon_first_then_setter);
ATF_TC_BODY(s2_swapon_first_then_setter, tc)
{
	struct race_arg a;
	char dev[64];
	int rfd;

	need_driver();
	if (!md_swap_up(dev, sizeof(dev)))
		atf_tc_skip("DEFERRED_GUEST_SETUP: no swap-backed md(4) device");
	rfd = root_fd();
	a.dev = dev;
	a.domfd = mkdom(rfd, "s2");
	a.swap_err = a.set_err = -1;
	race_swapon_first(&a, 0);
	ATF_CHECK_EQ(0, a.swap_err);
	ATF_CHECK_EQ(EBUSY, a.set_err);
	(void)swap_off(dev);
	md_swap_down(dev);
}

VM_TC(rs2_no_pending);
ATF_TC_BODY(rs2_no_pending, tc)
{
	struct race_arg a;
	char dev[64];
	int rfd;

	need_driver();
	(void)set_uint("debug.rdom.mem_misuse_survive", 1);
	if (!md_swap_up(dev, sizeof(dev)))
		atf_tc_skip("DEFERRED_GUEST_SETUP: no swap-backed md(4) device");
	rfd = root_fd();
	a.dev = dev;
	a.domfd = mkdom(rfd, "rs2");
	a.swap_err = a.set_err = -1;
	mutate(M_NO_PENDING);
	race_swapon_first(&a, 1);
	mutate(0);
	/* The twin: both succeeded, a limit with swap behind it. */
	ATF_CHECK_EQ_MSG(0, a.swap_err, "swapon: %s", strerror(a.swap_err));
	ATF_CHECK_EQ_MSG(0, a.set_err, "setter: %s", strerror(a.set_err));
	(void)swap_off(dev);
	md_swap_down(dev);
	(void)set_uint("debug.rdom.mem_misuse_survive", 1);
}

VM_TC(s3_setter_first_then_swapon);
ATF_TC_BODY(s3_setter_first_then_swapon, tc)
{
	struct race_arg a;
	pthread_t t;
	char dev[64];
	int rfd;

	need_driver();
	if (!md_swap_up(dev, sizeof(dev)))
		atf_tc_skip("DEFERRED_GUEST_SETUP: no swap-backed md(4) device");
	rfd = root_fd();
	a.dev = dev;
	a.domfd = mkdom(rfd, "s3");
	a.swap_err = a.set_err = -1;
	ATF_REQUIRE_EQ(0, set_uint("debug.rdom.setter_after_nlimited_pause", 1));
	ATF_REQUIRE_EQ(0, pthread_create(&t, NULL, setter_thread, &a));
	wait_parked("setter_after_nlimited");
	/* The setter counted its domain and parks: swapon must see it. */
	a.swap_err = swap_on(dev);
	ATF_REQUIRE_EQ(0, set_uint("debug.rdom.setter_after_nlimited_pause_release", 1));
	ATF_REQUIRE_EQ(0, pthread_join(t, NULL));
	ATF_CHECK_EQ(EBUSY, a.swap_err);
	ATF_CHECK_EQ(0, a.set_err);
	md_swap_down(dev);
}

/*
 * The gate of the whole boot: no page was charged by a caller the site table
 * does not know.  Meaningful when this program runs last of a run (its name
 * sorts last; the counter is a system total since boot).
 */
VM_TC(zz_gate_mem_unclassified);
ATF_TC_BODY(zz_gate_mem_unclassified, tc)
{

	need_driver();
	ATF_CHECK_EQ_MSG(0UL, get_ulong("kern.rdom.mem_unclassified"),
	    "kern.rdom.mem_unclassified is %lu",
	    get_ulong("kern.rdom.mem_unclassified"));
}

/* ------------------------------------------------------------- tp list --- */

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, u1_charge_and_free);
	ATF_TP_ADD_TC(tp, ru1_removal_does_not_uncharge);
	ATF_TP_ADD_TC(tp, u2_limit_refuses);
	ATF_TP_ADD_TC(tp, ru2_no_limit_check);
	ATF_TP_ADD_TC(tp, u3_defer_then_mark);
	ATF_TP_ADD_TC(tp, u4_force);
	ATF_TP_ADD_TC(tp, u5_unwind);
	ATF_TP_ADD_TC(tp, ru5_no_unwind);
	ATF_TP_ADD_TC(tp, u6_terminate);
	ATF_TP_ADD_TC(tp, u6b_survivor);
	ATF_TP_ADD_TC(tp, u7_imbalance_detected);
	ATF_TP_ADD_TC(tp, ru7_detect_off);
	ATF_TP_ADD_TC(tp, u8_walk_sees_a_skew);
	ATF_TP_ADD_TC(tp, u9_collapse_same_owner);
	ATF_TP_ADD_TC(tp, u10_collapse_other_owner);
	ATF_TP_ADD_TC(tp, ru10_collapse_across_owners);
	ATF_TP_ADD_TC(tp, u11_reclaim_moves_the_mark);
	ATF_TP_ADD_TC(tp, u12_has_room);
	ATF_TP_ADD_TC(tp, u13_rename_same_owner);
	ATF_TP_ADD_TC(tp, u14_nlimited);
	ATF_TP_ADD_TC(tp, ru14_store_bypass);
	ATF_TP_ADD_TC(tp, p1_limit_boundary);
	ATF_TP_ADD_TC(tp, rp1_no_limit_check);
	ATF_TP_ADD_TC(tp, p2_limit_zero);
	ATF_TP_ADD_TC(tp, p3_oomerr_own_domain_only);
	ATF_TP_ADD_TC(tp, rp3_oomerr_walks_up);
	ATF_TP_ADD_TC(tp, p4_pod_limit_refuses_container);
	ATF_TP_ADD_TC(tp, p5_signals_that_are_not_a_refusal);
	ATF_TP_ADD_TC(tp, rp5_count_in_trap);
	ATF_TP_ADD_TC(tp, p6_read_through_a_shadow_at_the_limit);
	ATF_TP_ADD_TC(tp, rp6_hook_refuses_the_placeholder);
	ATF_TP_ADD_TC(tp, p7_cow_charges_the_writer);
	ATF_TP_ADD_TC(tp, p8_equal_owner_collapses);
	ATF_TP_ADD_TC(tp, p9_rename_other_owner);
	ATF_TP_ADD_TC(tp, rp9_rename_without_credit);
	ATF_TP_ADD_TC(tp, p10_rename_from_unowned);
	ATF_TP_ADD_TC(tp, p11_rename_refused);
	ATF_TP_ADD_TC(tp, p20_zygote_dead_pages);
	ATF_TP_ADD_TC(tp, p12_wired_fork);
	ATF_TP_ADD_TC(tp, p12b_wired_fork_with_room);
	ATF_TP_ADD_TC(tp, rp12_no_preflight_spins);
	ATF_TP_ADD_TC(tp, p13_wired_mprotect);
	ATF_TP_ADD_TC(tp, p13b_wired_mprotect_with_room);
	ATF_TP_ADD_TC(tp, p14_mlock_at_the_limit);
	ATF_TP_ADD_TC(tp, p15_join_charges_new_mappings_only);
	ATF_TP_ADD_TC(tp, p16_exec_after_join);
	ATF_TP_ADD_TC(tp, p17_vfork_child_joins);
	ATF_TP_ADD_TC(tp, p18_foreign_predicate);
	ATF_TP_ADD_TC(tp, p21_deferred_failure_is_not_a_refusal);
	ATF_TP_ADD_TC(tp, rp21_deferred_failure_refuses);
	ATF_TP_ADD_TC(tp, p15b_coalesced_mapping_is_charged);
	ATF_TP_ADD_TC(tp, rp15b_coalescing_across_owners);
	ATF_TP_ADD_TC(tp, p22_madv_free_keeps_the_charge);
	ATF_TP_ADD_TC(tp, p23_tmpfs_creator_owns_pages);
	ATF_TP_ADD_TC(tp, p24_shared_memory_object_owners);
	ATF_TP_ADD_TC(tp, p25_largepage_charge_follows_mapping);
	ATF_TP_ADD_TC(tp, p25b_largepage_refused_at_limit);
	ATF_TP_ADD_TC(tp, p25c_largepage_physical_failure_undoes_charge);
	ATF_TP_ADD_TC(tp, rp25c_largepage_failure_keeps_charge);
	ATF_TP_ADD_TC(tp, p26_sendfile_hole_at_limit);
	ATF_TP_ADD_TC(tp, p27_sendfile_hole_of_full_tmpfs);
	ATF_TP_ADD_TC(tp, p28_exec_hole_at_limit);
	ATF_TP_ADD_TC(tp, p29_named_shm_outlives_close_and_unlink);
	ATF_TP_ADD_TC(tp, p30_zero_partial_of_swapped_page);
	ATF_TP_ADD_TC(tp, p19_upgrade_only_mprotect);
	ATF_TP_ADD_TC(tp, s1_swap_and_limits_exclude);
	ATF_TP_ADD_TC(tp, s2_swapon_first_then_setter);
	ATF_TP_ADD_TC(tp, rs2_no_pending);
	ATF_TP_ADD_TC(tp, s3_setter_first_then_swapon);
	ATF_TP_ADD_TC(tp, zz_gate_mem_unclassified);
	return (atf_no_error());
}
