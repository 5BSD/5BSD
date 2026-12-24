/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 */

/*
 * Process membership in resource domains, slice E0b (rdom(4), rdom_join(2)):
 * the post-change cases X1-X21 of the E0b design (rdom-e0b-membership.md,
 * section 9.2).  They need the new interface, so they exist only on the
 * branch and are red (SIGSYS from the missing system call) on an unmodified
 * kernel.  The pre-change pins (rdom_paths_test, rdom_linux_pins_test,
 * kinfo_proc_layout_test) are green before and after.
 *
 * WARNING: RUN THESE ONLY IN A DISPOSABLE VM GUEST, NEVER ON A HOST.  They
 * create jails and domains, fork thousands of processes, and the cleanup of
 * every case retires EVERY child of the root domain.
 *
 * Cases that need the test kernel's pause points and failure knobs (options
 * RDOM_FAULT_INJECTION: debug.rdom.*) skip with DEFERRED_TEST_KERNEL_TIER
 * when the knob is absent: a counted deferral, never a pass.  The MAC case
 * needs mac_test_hooks preloaded (LOADER_EXTRA='mac_test_hooks_load="YES"').
 * Every attach case closes all directory descriptors first: with one open,
 * jail_attach(2) fails with EPERM at pwd_chroot_chdir, which would look like
 * a domain refusal.
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/mount.h>
#include <sys/procctl.h>
#include <sys/procdesc.h>
#include <sys/ptrace.h>
#include <sys/rdom.h>
#include <sys/rdom_faultinj.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <bsm/audit.h>
#include <bsm/libbsm.h>
#include <bsm/audit_kevents.h>
#include <security/audit/audit_ioctl.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <pthread.h>
#include <pthread_np.h>
#include <sched.h>
#include <signal.h>
#include <poll.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern char **environ;

/* ------------------------------------------------------------ helpers --- */

static int ctl = -1;
static uint64_t boot[2];

#define	CK(cond) do {							\
	if (!(cond)) {							\
		dprintf(STDERR_FILENO, "FAIL line %d: %s (errno %d)\n",	\
		    __LINE__, #cond, errno);				\
		return (__LINE__ % 255 + 1);				\
	}								\
} while (0)

/* An equality check that says both values. */
#define	CKEQ(a, b) do {							\
	long a_ = (long)(a), b_ = (long)(b);				\
	if (a_ != b_) {							\
		dprintf(STDERR_FILENO, "FAIL line %d: %s == %s: %ld vs "\
		    "%ld (errno %d)\n", __LINE__, #a, #b, a_, b_, errno);	\
		return (__LINE__ % 255 + 1);				\
	}								\
} while (0)

/* The same for a check that cannot return a value (a thread, a void). */
#define	CKX(cond) do {							\
	if (!(cond)) {							\
		dprintf(STDERR_FILENO, "FAIL line %d: %s (errno %d)\n",	\
		    __LINE__, #cond, errno);				\
		_exit(__LINE__ % 255 + 1);				\
	}								\
} while (0)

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
create_key(int pfd, const char *key, uint64_t *idp)
{

	return (open_key(pfd, key, RDOM_CREATE, idp));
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

/* Members of the domain fd names; -1 on error. */
static long
members(int fd)
{
	struct rdom_state st;

	if (info(fd, &st) != 0)
		return (-1);
	return ((long)st.members);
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
limit_rights(int fd, uint64_t r0, uint64_t r1)
{
	cap_rights_t rights;

	cap_rights_init(&rights);
	if (r0 != 0)
		cap_rights_set(&rights, r0);
	if (r1 != 0)
		cap_rights_set(&rights, r1);
	ATF_REQUIRE_EQ_MSG(0, cap_rights_limit(fd, &rights),
	    "cap_rights_limit: %s", strerror(errno));
}

static int
dup_limited(int fd, uint64_t r0, uint64_t r1)
{
	cap_rights_t rights;
	int nfd;

	nfd = dup(fd);
	if (nfd < 0)
		return (-1);
	cap_rights_init(&rights);
	if (r0 != 0)
		cap_rights_set(&rights, r0);
	if (r1 != 0)
		cap_rights_set(&rights, r1);
	if (cap_rights_limit(nfd, &rights) != 0) {
		(void)close(nfd);
		return (-1);
	}
	return (nfd);
}

static u_int
sysctl_uint(const char *name)
{
	u_int v;
	size_t len = sizeof(v);

	ATF_REQUIRE_MSG(sysctlbyname(name, &v, &len, NULL, 0) == 0, "%s: %s",
	    name, strerror(errno));
	return (v);
}

static int
set_uint(const char *name, u_int v)
{

	return (sysctlbyname(name, NULL, NULL, &v, sizeof(v)));
}

/* The domain id of a process as the caller sees it; 0 on error. */
static uint64_t
ki_rdom_of(pid_t pid)
{
	struct kinfo_proc kp;
	size_t len;
	int mib[4];

	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_PID;
	mib[3] = pid;
	len = sizeof(kp);
	if (sysctl(mib, 4, &kp, &len, NULL, 0) != 0 || len != sizeof(kp))
		return (0);
	return (kp.ki_rdom);
}

/* The jail id of a process seen from outside; -1 on error. */
static int
jid_of(pid_t pid)
{
	struct kinfo_proc kp;
	size_t len;
	int mib[4];

	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_PID;
	mib[3] = pid;
	len = sizeof(kp);
	if (sysctl(mib, 4, &kp, &len, NULL, 0) != 0)
		return (-1);
	return (kp.ki_jid);
}

static int
waitexit(pid_t pid)
{
	pid_t w;
	int st;

	do {
		w = waitpid(pid, &st, 0);
	} while (w == -1 && errno == EINTR);
	if (w != pid)
		return (-1);
	if (WIFEXITED(st))
		return (WEXITSTATUS(st));
	if (WIFSIGNALED(st))
		return (1000 + WTERMSIG(st));
	return (-2);
}

#define	CHECK_EXIT(want, pid) do {					\
	int status_ = waitexit(pid);					\
	ATF_CHECK_EQ_MSG((want), status_,				\
	    "%s: exit status %d (wanted %d)", #pid, status_, (want));	\
} while (0)

static void
read_full(int fd, void *buf, size_t len)
{
	ssize_t n;
	char *p;

	p = buf;
	while (len > 0) {
		n = read(fd, p, len);
		ATF_REQUIRE_MSG(n > 0, "read: %s",
		    n < 0 ? strerror(errno) : "eof");
		p += n;
		len -= n;
	}
}

/* Close every directory descriptor above stderr; 0 if none is left. */
static int
no_dir_fds(void)
{
	struct stat sb;
	int fd, max;

	max = getdtablesize();
	for (fd = 0; fd < max; fd++) {
		if (fstat(fd, &sb) != 0 || !S_ISDIR(sb.st_mode))
			continue;
		if (fd < 3 || close(fd) != 0)
			return (-1);
	}
	return (0);
}

static int
jailed_sysctl(void)
{
	size_t len;
	int v;

	len = sizeof(v);
	if (sysctlbyname("security.jail.jailed", &v, &len, NULL, 0) != 0)
		return (-1);
	return (v);
}

/* A persistent jail, bound to the domain rdom_fd names if it is >= 0. */
static int
make_jail(const char *name, int rdom_fd)
{
	char fdstr[16];

	if (rdom_fd < 0)
		return (jail_setv(JAIL_CREATE, "name", name, "path", "/",
		    "persist", NULL, NULL));
	snprintf(fdstr, sizeof(fdstr), "%d", rdom_fd);
	return (jail_setv(JAIL_CREATE, "name", name, "path", "/", "persist",
	    NULL, "rdom_fd", fdstr, NULL));
}

static void
drop_jail(const char *name)
{
	int jid;

	jid = jail_getid(name);
	if (jid > 0)
		(void)jail_remove(jid);
}

static int
njails(void)
{
	int jid, last, n;

	n = 0;
	last = 0;
	while ((jid = jail_getv(0, "lastjid", &last, "jid", &last, NULL)) >= 0) {
		n++;
		if (n > 10000)
			break;
	}
	return (n);
}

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

static const char *const jail_names[] = {
	"rm_a", "rm_b", "rm_c", "rm_d", "rm_e", "rm_f", "rm_g", "rm_h", NULL
};

static const char *const pause_points[] = {
	"attach_after_acquire", "attach_before_commit", "attach_after_commit",
	"join_after_acquire", "join_before_store", "release_before_lock",
	"reap_before_release", NULL
};

static void x17_restore(void);

static void
cleanup_common(void)
{
	int i;

	/*
	 * A case that failed between arming a pause and releasing it must not
	 * leave a thread parked (it would hold allprison_lock shared and wedge
	 * the jail removals below) or a point armed for a later case: disarm
	 * every point, then release it (a release with nothing parked is a
	 * no-op).  The knobs exist on a test kernel only.
	 */
	for (i = 0; pause_points[i] != NULL; i++) {
		char name[96];

		snprintf(name, sizeof(name), "debug.rdom.%s_pause",
		    pause_points[i]);
		(void)set_uint(name, 0);
		snprintf(name, sizeof(name), "debug.rdom.%s_pause_release",
		    pause_points[i]);
		(void)set_uint(name, 1);
	}
	for (i = 0; jail_names[i] != NULL; i++)
		drop_jail(jail_names[i]);
	/* the test kernel's knobs, if any, back to off */
	(void)set_uint("debug.rdom.fail_attach_at", 0);
	(void)set_uint("debug.rdom.fail_attach_hits", 0);
	(void)set_uint("debug.rdom.commit_mismatch_hits", 0);
	(void)set_uint("debug.rdom.member_mutate", 0);
	/* the audit configuration x17 changed, if a case left it */
	x17_restore();
	/* the mac_test_hooks toggles, when that policy is loaded */
	(void)set_uint("security.mac.test_hooks.deny.rdom_check_join", 0);
	(void)set_uint("security.mac.test_hooks.deny.vnode_check_chroot", 0);
	scrub_root();
}

#define	MEMBER_TC(n)							\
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

/* Skip unless the test kernel's fault knobs exist. */
static void
need_knobs(void)
{
	u_int v;
	size_t len = sizeof(v);

	if (sysctlbyname("debug.rdom.fail_attach_at", &v, &len, NULL, 0) != 0) {
		if (errno == ENOENT)
			atf_tc_skip("DEFERRED_TEST_KERNEL_TIER: the kernel has "
			    "no rdom fault knobs (options RDOM_FAULT_INJECTION, "
			    "GENERIC-TEST): run with KERNEL_TIER=test");
		atf_tc_fail("debug.rdom.fail_attach_at: %s", strerror(errno));
	}
}

/* Skip unless the test kernel has the membership mutations (red twins). */
static void
need_mutate(void)
{
	u_int v;
	size_t len = sizeof(v);

	if (sysctlbyname("debug.rdom.member_mutate", &v, &len, NULL, 0) != 0) {
		if (errno == ENOENT)
			atf_tc_skip("DEFERRED_TEST_KERNEL_TIER: the kernel has "
			    "no debug.rdom.member_mutate (a GENERIC-TEST built "
			    "from this tree): run with KERNEL_TIER=test");
		atf_tc_fail("debug.rdom.member_mutate: %s", strerror(errno));
	}
}

/* Give back one member count a mutation leaked; 0 or the errno. */
static int
member_drop(int fd)
{
	struct rdom_test_mem r;

	memset(&r, 0, sizeof(r));
	r.op = RDOM_TEST_MEM_MEMBER_DROP;
	r.fd = fd;
	return (ioctl(ctl, RDOM_TEST_MEM, &r) == 0 ? 0 : errno);
}

/*
 * A new domain below the root named key, with a descriptor of every right;
 * the case's setup.
 */
struct dom {
	int		fd;
	uint64_t	id;
};

static struct dom
mkdom(int parent, const char *key)
{
	struct dom d;

	d.fd = create_key(parent, key, &d.id);
	ATF_REQUIRE_MSG(d.fd >= 0, "create %s: %s", key, strerror(errno));
	return (d);
}

typedef int (*child_fn)(void *);

/* Run fn in a child that is not in any domain; the parent checks it. */
static void
run_child(child_fn fn, void *arg)
{
	pid_t pid;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0)
		_exit(fn(arg));
	CHECK_EXIT(0, pid);
}

/* ------------------------------------------------------------------ X1 --- */

struct x1 {
	struct dom	d;
};

/* The form that makes the child; a zombie child's id is readable. */
enum form { F_FORK, F_VFORK, F_RFORK, F_PDFORK, F_SPAWN, NFORMS };

static int
x1_child_check(struct x1 *x, enum form f)
{
	char *args[] = { __DECONST(char *, "true"), NULL };
	pid_t pid;
	long before, during;
	int pd, st;

	before = members(x->d.fd);
	CK(before >= 1);
	pd = -1;
	switch (f) {
	case F_FORK:
		pid = fork();
		if (pid == 0)
			_exit(0);
		break;
	case F_VFORK:
		pid = vfork();
		if (pid == 0)
			_exit(0);
		break;
	case F_RFORK:
		pid = rfork(RFPROC);
		if (pid == 0)
			_exit(0);
		break;
	case F_PDFORK:
		pid = pdfork(&pd, 0);
		if (pid == 0)
			_exit(0);
		break;
	case F_SPAWN:
		CK(posix_spawn(&pid, "/usr/bin/true", NULL, NULL, args,
		    environ) == 0);
		break;
	default:
		return (1);
	}
	CK(pid > 0);
	/*
	 * The child has exited or soon does; its zombie keeps its count until
	 * it is waited for, and a zombie's id is readable.
	 */
	{
		siginfo_t si;

		if (f == F_PDFORK) {
			CK(pdwait(pd, NULL, WEXITED | WNOWAIT, NULL, &si) == 0);
		} else {
			CK(waitid(P_PID, pid, &si, WEXITED | WNOWAIT) == 0);
		}
	}
	CK(ki_rdom_of(pid) == x->d.id);
	during = members(x->d.fd);
	CK(during == before + 1);
	if (f == F_PDFORK) {
		/*
		 * The open process descriptor keeps the zombie and its count;
		 * a pdfork child is also the parent's to wait for.
		 */
		CKEQ(members(x->d.fd), before + 1);
		CK(close(pd) == 0);
	}
	CK(waitpid(pid, &st, 0) == pid);
	CKEQ(members(x->d.fd), before);
	return (0);
}

static int
x1_member(void *arg)
{
	struct x1 *x = arg;
	int f, r;

	CK(rdom_join(x->d.fd) == 0);
	CK(ki_rdom_of(getpid()) == x->d.id);
	for (f = 0; f < NFORMS; f++) {
		r = x1_child_check(x, f);
		if (r != 0)
			return (r);
	}
	return (0);
}

MEMBER_TC(x1_fork_forms);
ATF_TC_BODY(x1_fork_forms, tc)
{
	struct x1 x;
	int rfd;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	x.d = mkdom(rfd, "x1");
	run_child(x1_member, &x);
	/* the member and every child are reaped: nothing holds the domain */
	ATF_CHECK_EQ(0, members(x.d.fd));
}

/*
 * A smoke test, not a pin: an RLIMIT_NPROC refusal is made in fork1() before
 * a process exists, so no change to the inherit code could leak a count
 * here.  (The inherit is the last step before publication: no fork fails
 * after it.)
 */
static int
x1_nproc(void *arg)
{
	struct x1 *x = arg;
	struct rlimit rl, old;
	long before;
	pid_t pid;

	CK(rdom_join(x->d.fd) == 0);
	before = members(x->d.fd);
	CK(getrlimit(RLIMIT_NPROC, &old) == 0);
	rl.rlim_cur = rl.rlim_max = 0;
	/* root is not bound by NPROC: drop to nobody first */
	CK(setgid(65534) == 0);
	CK(setuid(65534) == 0);
	CK(setrlimit(RLIMIT_NPROC, &rl) == 0);
	pid = fork();
	CK(pid == -1);
	(void)old;
	CK(members(x->d.fd) == before);
	return (0);
}

MEMBER_TC(x1_failed_fork_leaves_count);
ATF_TC_BODY(x1_failed_fork_leaves_count, tc)
{
	struct x1 x;
	int rfd;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	x.d = mkdom(rfd, "x1n");
	run_child(x1_nproc, &x);
	ATF_CHECK_EQ(0, members(x.d.fd));
}

/* ------------------------------------------------------------------ X2 --- */

static int
x2_member(void *arg)
{
	struct x1 *x = arg;
	char cmd[256];
	long before;

	CK(rdom_join(x->d.fd) == 0);
	before = members(x->d.fd);
	/* exec keeps the domain: a shell reads its own ki_rdom through ps */
	snprintf(cmd, sizeof(cmd),
	    "test \"$(ps -o rdom= -p $$ | tr -d ' ')\" = %ju",
	    (uintmax_t)x->d.id);
	CK(system(cmd) == 0);
	CK(members(x->d.fd) == before);
	return (0);
}

MEMBER_TC(x2_exec_keeps_domain);
ATF_TC_BODY(x2_exec_keeps_domain, tc)
{
	struct x1 x;
	int rfd;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	x.d = mkdom(rfd, "x2");
	run_child(x2_member, &x);
}

/* A multi-threaded exec. */
static void *
x2_thread(void *arg __unused)
{

	for (;;)
		sched_yield();
	return (NULL);
}

static int
x2_setid_mt(void *arg)
{
	struct x1 *x = arg;
	pthread_t th;
	char idstr[32];

	CK(rdom_join(x->d.fd) == 0);
	CK(pthread_create(&th, NULL, x2_thread, NULL) == 0);
	snprintf(idstr, sizeof(idstr), "%ju", (uintmax_t)x->d.id);
	/* the multi-threaded exec: the image checks its own ki_rdom */
	execl("/bin/sh", "sh", "-c",
	    "test \"$(ps -o rdom= -p $$ | tr -d ' ')\" = \"$0\"", idstr,
	    (char *)NULL);
	return (99);
}

MEMBER_TC(x2_multithreaded_exec);
ATF_TC_BODY(x2_multithreaded_exec, tc)
{
	struct x1 x;
	int rfd;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	x.d = mkdom(rfd, "x2m");
	run_child(x2_setid_mt, &x);
	ATF_CHECK_EQ(0, members(x.d.fd));
}

/*
 * A script through its interpreter and fexecve(2): each image checks its own
 * ki_rdom (exit 0 when it is the domain), and the count is unchanged.
 */
static int
x2_forms_child(void *arg)
{
	struct x1 *x = arg;
	char idstr[32];
	pid_t pid;
	long before;
	int fd;

	CK(rdom_join(x->d.fd) == 0);
	before = members(x->d.fd);
	snprintf(idstr, sizeof(idstr), "%ju", (uintmax_t)x->d.id);
	CK(setenv("X2_ID", idstr, 1) == 0);
	/* the script: #! line, run by /bin/sh */
	pid = fork();
	CK(pid >= 0);
	if (pid == 0) {
		char *a[] = { __DECONST(char *, "./x2scr"), NULL };

		execve("./x2scr", a, environ);
		_exit(99);
	}
	CKEQ(waitexit(pid), 0);
	CKEQ(members(x->d.fd), before);
	/* fexecve of the shell */
	fd = open("/bin/sh", O_RDONLY | O_EXEC | O_CLOEXEC);
	CK(fd >= 0);
	pid = fork();
	CK(pid >= 0);
	if (pid == 0) {
		char *a[] = { __DECONST(char *, "sh"), __DECONST(char *, "-c"),
		    __DECONST(char *, "test \"$(ps -o rdom= -p $$ | "
		    "tr -d ' ')\" = \"$X2_ID\""), NULL };

		fexecve(fd, a, environ);
		_exit(99);
	}
	CKEQ(waitexit(pid), 0);
	(void)close(fd);
	CKEQ(members(x->d.fd), before);
	return (0);
}

MEMBER_TC(x2_exec_script_and_fexecve);
ATF_TC_BODY(x2_exec_script_and_fexecve, tc)
{
	struct x1 x;
	int rfd;

	{
		FILE *f;

		f = fopen("x2scr", "w");
		ATF_REQUIRE(f != NULL);
		fprintf(f, "#!/bin/sh\n"
		    "test \"$(ps -o rdom= -p $$ | tr -d ' ')\" = \"$X2_ID\"\n");
		ATF_REQUIRE_EQ(0, fclose(f));
		ATF_REQUIRE_EQ(0, chmod("x2scr", 0755));
	}
	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	x.d = mkdom(rfd, "x2f");
	run_child(x2_forms_child, &x);
	ATF_CHECK_EQ(0, members(x.d.fd));
}

/*
 * A set-user-ID exec (design X2): a member drops to uid 1 and execs a copy of
 * cat(1) owned by nobody with S_ISUID.  The new image runs with the effective
 * uid of the file and P_SUGID (the set-id path of do_execve ran), and it is
 * still in the domain, counted once.  The image is known to run when it
 * echoes a byte back; it ends when its input closes.
 */
#define	X2_NOBODY	65534

MEMBER_TC(x2_setid_exec);
ATF_TC_BODY(x2_setid_exec, tc)
{
	struct statfs sf;
	struct kinfo_proc kp;
	struct x1 x;
	char dir[] = "/tmp/rdomx2XXXXXX";
	char path[128], cmd[256], c;
	size_t len;
	pid_t pid;
	ssize_t got;
	int in[2], out[2], ex[2], rfd, mib[4], xerr;

	ATF_REQUIRE(mkdtemp(dir) != NULL);
	ATF_REQUIRE_EQ(0, chmod(dir, 0755));
	ATF_REQUIRE_EQ(0, statfs(dir, &sf));
	if ((sf.f_flags & (MNT_NOSUID | MNT_NOEXEC)) != 0) {
		(void)rmdir(dir);
		atf_tc_skip("DEFERRED_GUEST_SETUP: /tmp is mounted nosuid or "
		    "noexec, so no set-id exec can be made there");
	}
	snprintf(path, sizeof(path), "%s/cat", dir);
	snprintf(cmd, sizeof(cmd), "cp /bin/cat %s", path);
	ATF_REQUIRE_EQ(0, system(cmd));
	ATF_REQUIRE_EQ(0, chown(path, X2_NOBODY, X2_NOBODY));
	ATF_REQUIRE_EQ(0, chmod(path, 04755));
	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	x.d = mkdom(rfd, "x2s");
	ATF_REQUIRE_EQ(0, pipe(in));
	ATF_REQUIRE_EQ(0, pipe(out));
	/* closed by a successful exec; carries execve's errno otherwise */
	ATF_REQUIRE_EQ(0, pipe2(ex, O_CLOEXEC));
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		char *a[] = { path, NULL };
		int e;

		if (rdom_join(x.d.fd) != 0)
			_exit(201);
		if (dup2(in[0], 0) != 0 || dup2(out[1], 1) != 1)
			_exit(202);
		/* only the copies on 0 and 1: cat must see its input end */
		(void)close(in[0]);
		(void)close(in[1]);
		(void)close(out[0]);
		(void)close(out[1]);
		if (setresgid(1, 1, 1) != 0 || setresuid(1, 1, 1) != 0)
			_exit(203);
		execve(path, a, environ);
		e = errno;
		(void)write(ex[1], &e, sizeof(e));
		_exit(204);
	}
	(void)close(in[0]);
	(void)close(out[1]);
	(void)close(ex[1]);
	/* end of file: the exec happened; an errno: it was refused */
	got = read(ex[0], &xerr, sizeof(xerr));
	(void)close(ex[0]);
	if (got == (ssize_t)sizeof(xerr)) {
		CHECK_EXIT(204, pid);
		(void)unlink(path);
		(void)rmdir(dir);
		/*
		 * Review 1 L8: an exec policy of the tier (veriexec capimage,
		 * the exec guard) may refuse an unregistered set-id image;
		 * that is the guest's setup, not the domain.  Anything else
		 * is a failure.
		 */
		if (xerr == EPERM || xerr == EACCES)
			atf_tc_skip("DEFERRED_GUEST_SETUP: the exec policy "
			    "refused the unregistered set-id copy (%s)",
			    strerror(xerr));
		atf_tc_fail("execve of the set-id copy: %s", strerror(xerr));
	}
	ATF_REQUIRE_EQ(0, got);
	ATF_REQUIRE_EQ(1, write(in[1], "x", 1));
	read_full(out[0], &c, 1);
	ATF_CHECK_EQ('x', c);
	/* the set-id image runs: read it from outside */
	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_PID;
	mib[3] = pid;
	len = sizeof(kp);
	ATF_REQUIRE_EQ(0, sysctl(mib, 4, &kp, &len, NULL, 0));
	ATF_CHECK_MSG((kp.ki_flag & P_SUGID) != 0, "no P_SUGID: the exec was "
	    "not a set-id exec");
	ATF_CHECK_EQ((uid_t)X2_NOBODY, kp.ki_uid);
	ATF_CHECK_EQ(x.d.id, kp.ki_rdom);
	ATF_CHECK_EQ(1, members(x.d.fd));
	(void)close(in[1]);
	CHECK_EXIT(0, pid);
	(void)close(out[0]);
	ATF_CHECK_EQ(0, members(x.d.fd));
	(void)unlink(path);
	(void)rmdir(dir);
}

/* ------------------------------------------------------------------ X3 --- */

/* A member that holds still until its pipe closes, then exits. */
static pid_t
spawn_holder(struct dom *d, int *wrfd, bool join)
{
	pid_t pid;
	int p[2], q[2];
	char c;

	ATF_REQUIRE_EQ(0, pipe(p));
	ATF_REQUIRE_EQ(0, pipe(q));
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		(void)close(p[1]);
		(void)close(q[0]);
		if (join && rdom_join(d->fd) != 0)
			_exit(2);
		/* tell the parent we are in, then wait for the pipe to close */
		(void)write(q[1], "x", 1);
		(void)read(p[0], &c, 1);
		_exit(0);
	}
	(void)close(p[0]);
	(void)close(q[1]);
	read_full(q[0], &c, 1);
	(void)close(q[0]);
	*wrfd = p[1];
	return (pid);
}

MEMBER_TC(x3_zombie_holds_until_reaped);
ATF_TC_BODY(x3_zombie_holds_until_reaped, tc)
{
	struct dom d;
	siginfo_t si;
	pid_t pid;
	int rfd, w;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	d = mkdom(rfd, "x3");
	pid = spawn_holder(&d, &w, true);
	ATF_CHECK_EQ(1, members(d.fd));
	ATF_CHECK_EQ(d.id, ki_rdom_of(pid));
	(void)close(w);			/* it exits: a zombie */
	ATF_REQUIRE_EQ(0, waitid(P_PID, pid, &si, WEXITED | WNOWAIT));
	/* the zombie still holds the domain, also after WNOWAIT */
	ATF_CHECK_EQ(1, members(d.fd));
	ATF_CHECK_EQ(d.id, ki_rdom_of(pid));
	CHECK_EXIT(0, pid);
	ATF_CHECK_EQ(0, members(d.fd));
}

/*
 * An orphan stays a member, and the process that reaps it releases it.  The
 * test process is made the reaper of its descendants, so the orphan comes to
 * it and its reaping is an event the test waits for (init's reaping is not).
 */
MEMBER_TC(x3_orphan_reaped_by_reaper);
ATF_TC_BODY(x3_orphan_reaped_by_reaper, tc)
{
	struct dom d;
	pid_t pid, g;
	int rfd, p[2], q[2], st;
	char c;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	d = mkdom(rfd, "x3o");
	ATF_REQUIRE_EQ(0, pipe(p));
	ATF_REQUIRE_EQ(0, pipe(q));
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		/* become the reaper of our descendants, so we can wait */
		CKX(procctl(P_PID, getpid(), PROC_REAP_ACQUIRE, NULL) == 0);
		pid = fork();
		CKX(pid >= 0);
		if (pid == 0) {
			/* middle: join, make the orphan, exit */
			CKX(rdom_join(d.fd) == 0);
			g = fork();
			CKX(g >= 0);
			if (g == 0) {
				(void)close(p[1]);
				(void)write(q[1], "x", 1);
				(void)read(p[0], &c, 1);
				_exit(0);
			}
			_exit(0);
		}
		/* the middle exits; its child is reparented to us */
		CKX(waitpid(pid, &st, 0) == pid);
		(void)close(p[0]);
		(void)close(q[1]);
		CKX(read(q[0], &c, 1) == 1);
		/* the orphan is still a member */
		CKX(members(d.fd) == 1);
		(void)close(p[1]);
		/* it exits, we reap it: the count goes */
		CKX(wait(&st) > 0);
		CKX(members(d.fd) == 0);
		_exit(0);
	}
	(void)close(p[0]);
	(void)close(p[1]);
	(void)close(q[0]);
	(void)close(q[1]);
	CHECK_EXIT(0, pid);
}

static int
x3_pdfork_member(void *arg)
{
	struct dom *d = arg;
	siginfo_t si;
	pid_t pid;
	int pd;

	CK(rdom_join(d->fd) == 0);
	pid = pdfork(&pd, 0);
	CK(pid >= 0);
	if (pid == 0)
		_exit(0);
	CK(pdwait(pd, NULL, WEXITED | WNOWAIT, NULL, &si) == 0);
	/* self + the zombie held by the descriptor */
	CKEQ(members(d->fd), 2);
	CK(close(pd) == 0);
	/* the child is still the parent's to wait for */
	CKEQ(members(d->fd), 2);
	CK(waitpid(pid, NULL, 0) == pid);
	CKEQ(members(d->fd), 1);
	return (0);
}

MEMBER_TC(x3_pdfork_holds_until_close);
ATF_TC_BODY(x3_pdfork_holds_until_close, tc)
{
	struct dom d;
	int rfd;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	d = mkdom(rfd, "x3p");
	run_child(x3_pdfork_member, &d);
	ATF_CHECK_EQ(0, members(d.fd));
}

/* ------------------------------------------------------------------ X4 --- */

struct x4 {
	struct dom	a;	/* a */
	struct dom	b;	/* a/b */
	struct dom	c;	/* a/b/c */
	struct dom	s;	/* a/s: sibling of b */
};

static int
x4_matrix(void *arg)
{
	struct x4 *x = arg;
	long ma, mb, mc;

	/* NULL to a: deepens */
	CK(ki_rdom_of(getpid()) == 1);
	CK(rdom_join(x->a.fd) == 0);
	CK(ki_rdom_of(getpid()) == x->a.id);
	CK(members(x->a.fd) == 1);
	/* a to a: a no-op */
	CK(rdom_join(x->a.fd) == 0);
	CK(members(x->a.fd) == 1);
	/* a to b (descendant): deepens, a's count drops, b's rises */
	CK(rdom_join(x->b.fd) == 0);
	CK(ki_rdom_of(getpid()) == x->b.id);
	CK(members(x->a.fd) == 0 && members(x->b.fd) == 1);
	/* b to a (ancestor): no-op */
	CK(rdom_join(x->a.fd) == 0);
	CK(ki_rdom_of(getpid()) == x->b.id);
	/* b to its sibling s: EPERM, nothing changes */
	CK(rdom_join(x->s.fd) == -1 && errno == EPERM);
	CK(ki_rdom_of(getpid()) == x->b.id);
	CK(members(x->s.fd) == 0 && members(x->b.fd) == 1);
	/* the root: a no-op */
	{
		int rfd = root_fd();

		CK(rfd >= 0);
		CK(rdom_join(rfd) == 0);
		CK(ki_rdom_of(getpid()) == x->b.id);
	}
	/* a child inherits the deeper domain */
	{
		pid_t pid;
		int p[2];
		char c;

		CK(pipe(p) == 0);
		pid = fork();
		CK(pid >= 0);
		if (pid == 0) {
			(void)close(p[1]);
			(void)read(p[0], &c, 1);
			_exit(0);
		}
		CK(ki_rdom_of(pid) == x->b.id);
		CK(members(x->b.fd) == 2);
		(void)close(p[1]);
		CK(waitpid(pid, NULL, 0) == pid);
	}
	ma = members(x->a.fd);
	mb = members(x->b.fd);
	mc = members(x->c.fd);
	CK(ma == 0 && mb == 1 && mc == 0);
	return (0);
}

static void
mk4(struct x4 *x)
{
	int rfd;

	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	x->a = mkdom(rfd, "x4a");
	x->b = mkdom(x->a.fd, "b");
	x->c = mkdom(x->b.fd, "c");
	x->s = mkdom(x->a.fd, "s");
}

MEMBER_TC(x4_join_matrix);
ATF_TC_BODY(x4_join_matrix, tc)
{
	struct x4 x;

	ctl_open();
	mk4(&x);
	run_child(x4_matrix, &x);
	ATF_CHECK_EQ(0, members(x.b.fd));
}

static int
x4_retired(void *arg)
{
	struct x4 *x = arg;

	/* NULL to a retired domain: ESTALE, no member added */
	CK(rdom_join(x->s.fd) == -1 && errno == ESTALE);
	CK(ki_rdom_of(getpid()) == 1);
	/* join c while a retired: c is retired recursively (all descendants) */
	CK(rdom_join(x->c.fd) == -1 && errno == ESTALE);
	CK(members(x->c.fd) == 0);
	return (0);
}

MEMBER_TC(x4_retired_estale);
ATF_TC_BODY(x4_retired_estale, tc)
{
	struct x4 x;

	ctl_open();
	mk4(&x);
	ATF_REQUIRE_EQ(0, retire(x.s.fd, x.s.id));
	ATF_REQUIRE_EQ(0, retire(x.b.fd, x.b.id));
	run_child(x4_retired, &x);
}

MEMBER_TC(x4_retired_noop_succeeds);
ATF_TC_BODY(x4_retired_noop_succeeds, tc)
{
	struct x4 x;
	pid_t pid;
	int p[2], q[2];
	char c;

	ctl_open();
	mk4(&x);
	ATF_REQUIRE_EQ(0, pipe(p));
	ATF_REQUIRE_EQ(0, pipe(q));
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		(void)close(p[1]);
		(void)close(q[0]);
		CKX(rdom_join(x.b.fd) == 0);
		(void)write(q[1], "x", 1);	/* joined: retire now */
		(void)read(p[0], &c, 1);	/* retired by the parent now */
		CKX(rdom_join(x.b.fd) == 0);	/* itself: silent success */
		CKX(rdom_join(x.a.fd) == 0);	/* an ancestor */
		CKX(rdom_join(x.c.fd) == -1 && errno == ESTALE);
		_exit(0);
	}
	(void)close(p[0]);
	(void)close(q[1]);
	read_full(q[0], &c, 1);
	ATF_REQUIRE_EQ(0, retire(x.b.fd, x.b.id));
	(void)close(p[1]);
	CHECK_EXIT(0, pid);
}

/* ------------------------------------------------------------------ X5 --- */

static int
x5_errors(void *arg)
{
	struct x4 *x = arg;
	int obs, att, nonrdom, closed;

	/* EBADF, EINVAL */
	closed = 500;
	CK(rdom_join(closed) == -1 && errno == EBADF);
	nonrdom = open("/dev/null", O_RDWR);
	CK(nonrdom >= 0);
	CK(rdom_join(nonrdom) == -1 && errno == EINVAL);
	/* observe-only: ENOTCAPABLE; attach-only: works */
	obs = dup_limited(x->a.fd, CAP_RDOM_OBSERVE, 0);
	CK(obs >= 0);
	CK(rdom_join(obs) == -1 && errno == ENOTCAPABLE);
	CK(ki_rdom_of(getpid()) == 1);
	att = dup_limited(x->a.fd, CAP_RDOM_ATTACH, 0);
	CK(att >= 0);
	CK(rdom_join(att) == 0);
	CK(ki_rdom_of(getpid()) == x->a.id);
	/* a descriptor narrowed to ATTACH works after fork and exec too */
	return (0);
}

MEMBER_TC(x5_errno_order);
ATF_TC_BODY(x5_errno_order, tc)
{
	struct x4 x;

	ctl_open();
	mk4(&x);
	run_child(x5_errors, &x);
}

/* Capability mode, a jailed caller, and a descriptor passed over a socket. */
static int
x5_capmode(void *arg)
{
	struct x4 *x = arg;
	int att;

	att = dup_limited(x->a.fd, CAP_RDOM_ATTACH, 0);
	CK(att >= 0);
	CK(cap_enter() == 0);
	/* CAPENABLED: allowed in capability mode with a held descriptor */
	CK(rdom_join(att) == 0);
	/* the sysctl that shows the domain is not: the parent reads it */
	return (0);
}

MEMBER_TC(x5_capability_mode);
ATF_TC_BODY(x5_capability_mode, tc)
{
	struct x4 x;

	ctl_open();
	mk4(&x);
	{
		siginfo_t si;
		pid_t pid;

		pid = fork();
		ATF_REQUIRE(pid >= 0);
		if (pid == 0)
			_exit(x5_capmode(&x));
		ATF_REQUIRE_EQ(0, waitid(P_PID, pid, &si, WEXITED | WNOWAIT));
		ATF_CHECK_EQ(x.a.id, ki_rdom_of(pid));
		CHECK_EXIT(0, pid);
	}
}

static int
x5_jailed(void *arg)
{
	struct x4 *x = arg;
	int att, jid;

	CK(no_dir_fds() == 0);
	att = dup_limited(x->a.fd, CAP_RDOM_ATTACH, 0);
	CK(att >= 0);
	jid = make_jail("rm_a", -1);
	CK(jid > 0);
	CK(jail_attach(jid) == 0);
	CK(jailed_sysctl() == 1);
	/* a jailed caller is not refused for being jailed: authority is the fd */
	CK(rdom_join(att) == 0);
	CK(ki_rdom_of(getpid()) == x->a.id);
	return (0);
}

MEMBER_TC(x5_jailed_caller);
ATF_TC_BODY(x5_jailed_caller, tc)
{
	struct x4 x;

	ctl_open();
	mk4(&x);
	run_child(x5_jailed, &x);
}

MEMBER_TC(x5_descriptor_passed_over_socket);
ATF_TC_BODY(x5_descriptor_passed_over_socket, tc)
{
	struct x4 x;
	struct msghdr msg;
	struct cmsghdr *cm;
	struct iovec iov;
	char buf[CMSG_SPACE(sizeof(int))], c;
	pid_t pid;
	int sv[2], att;

	ctl_open();
	mk4(&x);
	ATF_REQUIRE_EQ(0, socketpair(AF_UNIX, SOCK_STREAM, 0, sv));
	att = dup_limited(x.a.fd, CAP_RDOM_ATTACH, 0);
	ATF_REQUIRE(att >= 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		int got;

		(void)close(sv[0]);
		memset(&msg, 0, sizeof(msg));
		iov.iov_base = &c;
		iov.iov_len = 1;
		msg.msg_iov = &iov;
		msg.msg_iovlen = 1;
		msg.msg_control = buf;
		msg.msg_controllen = sizeof(buf);
		CKX(recvmsg(sv[1], &msg, 0) == 1);
		cm = CMSG_FIRSTHDR(&msg);
		CKX(cm != NULL && cm->cmsg_type == SCM_RIGHTS);
		memcpy(&got, CMSG_DATA(cm), sizeof(got));
		/* the receiver holds exactly the rights that were left */
		CKX(rdom_join(got) == 0);
		CKX(ki_rdom_of(getpid()) == x.a.id);
		_exit(0);
	}
	(void)close(sv[1]);
	memset(&msg, 0, sizeof(msg));
	c = 'x';
	iov.iov_base = &c;
	iov.iov_len = 1;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = buf;
	msg.msg_controllen = sizeof(buf);
	cm = CMSG_FIRSTHDR(&msg);
	cm->cmsg_level = SOL_SOCKET;
	cm->cmsg_type = SCM_RIGHTS;
	cm->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cm), &att, sizeof(att));
	ATF_REQUIRE_EQ(1, sendmsg(sv[0], &msg, 0));
	CHECK_EXIT(0, pid);
}

/* ----------------------------------------------------------------- X14 --- */

MEMBER_TC(x14_kinfo_and_ps);
ATF_TC_BODY(x14_kinfo_and_ps, tc)
{
	struct x4 x;
	char cmd[256];
	pid_t pid;
	int p[2], q[2];
	char c;

	ctl_open();
	mk4(&x);
	ATF_REQUIRE_EQ(0, pipe(p));
	ATF_REQUIRE_EQ(0, pipe(q));
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		(void)close(p[1]);
		(void)close(q[0]);
		CKX(rdom_join(x.b.fd) == 0);
		(void)write(q[1], "x", 1);
		(void)read(p[0], &c, 1);
		_exit(0);
	}
	(void)close(p[0]);
	(void)close(q[1]);
	/* the root's process id, joined, deepened, then a zombie */
	ATF_CHECK_EQ(1, ki_rdom_of(getpid()));
	read_full(q[0], &c, 1);
	ATF_CHECK_EQ(x.b.id, ki_rdom_of(pid));
	snprintf(cmd, sizeof(cmd),
	    "test \"$(ps -o rdom= -p %d | tr -d ' ')\" = %ju", pid,
	    (uintmax_t)x.b.id);
	ATF_CHECK_EQ(0, system(cmd));
	snprintf(cmd, sizeof(cmd),
	    "test \"$(ps -o rdom= -p %d | tr -d ' ')\" = 1", getpid());
	ATF_CHECK_EQ(0, system(cmd));
	(void)close(p[1]);
	{
		siginfo_t si;

		ATF_REQUIRE_EQ(0, waitid(P_PID, pid, &si, WEXITED | WNOWAIT));
		/* a zombie, still readable through the pid hash */
		ATF_CHECK_EQ(x.b.id, ki_rdom_of(pid));
	}
	CHECK_EXIT(0, pid);
}

/* ----------------------------------------------------------------- X15 --- */

MEMBER_TC(x15_no_domain_baseline);
ATF_TC_BODY(x15_no_domain_baseline, tc)
{
	u_int count0;
	pid_t pid;
	int i, st;

	ctl_open();
	count0 = sysctl_uint("kern.rdom.count");
	/* with no domain used, nothing is created or held by a fork loop */
	for (i = 0; i < 2000; i++) {
		pid = fork();
		ATF_REQUIRE(pid >= 0);
		if (pid == 0) {
			if (ki_rdom_of(getpid()) != 1)
				_exit(1);
			_exit(0);
		}
		ATF_REQUIRE_EQ(pid, waitpid(pid, &st, 0));
		ATF_REQUIRE(WIFEXITED(st) && WEXITSTATUS(st) == 0);
	}
	ATF_CHECK_EQ(count0, sysctl_uint("kern.rdom.count"));
	ATF_CHECK_EQ(1, ki_rdom_of(getpid()));
}

/* ------------------------------------------------------- attach (X7-X9) --- */

/*
 * The attach cases build: a (a/b, a/s) and a/b/c, jail rm_a bound to b,
 * jail rm_b bound to s, jail rm_c unbound.  A child does its steps and
 * exits; its zombie keeps its domain, readable from outside, until waited.
 */
struct att {
	struct dom	a, b, c, s;
	int		jid_b;		/* rm_a: bound to b */
	int		jid_s;		/* rm_b: bound to s */
	int		jid_u;		/* rm_c: unbound */
};

static void
mk_att(struct att *t)
{
	int rfd;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	t->a = mkdom(rfd, "att");
	t->b = mkdom(t->a.fd, "b");
	t->c = mkdom(t->b.fd, "c");
	t->s = mkdom(t->a.fd, "s");
	t->jid_b = make_jail("rm_a", t->b.fd);
	ATF_REQUIRE_MSG(t->jid_b > 0, "rm_a: %s", jail_errmsg);
	t->jid_s = make_jail("rm_b", t->s.fd);
	ATF_REQUIRE_MSG(t->jid_s > 0, "rm_b: %s", jail_errmsg);
	t->jid_u = make_jail("rm_c", -1);
	ATF_REQUIRE_MSG(t->jid_u > 0, "rm_c: %s", jail_errmsg);
}

/* Counts of one domain; a failed attach must leave them as they were. */
struct dstate {
	uint64_t members, prisons, handles, children;
};

static void
dstate_take(int fd, struct dstate *ds)
{
	struct rdom_state st;

	ATF_REQUIRE_EQ(0, info(fd, &st));
	ds->members = st.members;
	ds->prisons = st.prisons;
	ds->handles = st.handles;
	ds->children = st.children;
}

#define	DSTATE_SAME(a, b) ((a).members == (b).members &&		\
	(a).prisons == (b).prisons && (a).handles == (b).handles &&	\
	(a).children == (b).children)

/*
 * A child that first joins pre (a descriptor, or -1 for none) and then
 * attaches to jid.  Its exit status is the attach errno (0: attached),
 * or 200 for a failure of the setup.  Its zombie is left unwaited for the
 * caller to read, with *pidp.
 */
static pid_t
attach_child(int pre, int jid)
{
	pid_t pid;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (no_dir_fds() != 0)
			_exit(200);
		if (pre >= 0 && rdom_join(pre) != 0)
			_exit(201);
		if (jail_attach(jid) != 0)
			_exit(errno);
		_exit(jailed_sysctl() == 1 ? 0 : 202);
	}
	return (pid);
}

static void
wait_zombie(pid_t pid)
{
	siginfo_t si;

	ATF_REQUIRE_EQ(0, waitid(P_PID, pid, &si, WEXITED | WNOWAIT));
}

MEMBER_TC(x7_attach_matrix);
ATF_TC_BODY(x7_attach_matrix, tc)
{
	struct att t;
	pid_t pid;

	mk_att(&t);

	/* from the root: becomes b */
	pid = attach_child(-1, t.jid_b);
	wait_zombie(pid);
	ATF_CHECK_EQ(t.b.id, ki_rdom_of(pid));
	ATF_CHECK_EQ(t.jid_b, jid_of(pid));
	ATF_CHECK_EQ(1, members(t.b.fd));
	CHECK_EXIT(0, pid);
	ATF_CHECK_EQ(0, members(t.b.fd));

	/* from an ancestor (a): deepens to b, a's count is released */
	pid = attach_child(t.a.fd, t.jid_b);
	wait_zombie(pid);
	ATF_CHECK_EQ(t.b.id, ki_rdom_of(pid));
	ATF_CHECK_EQ(0, members(t.a.fd));
	ATF_CHECK_EQ(1, members(t.b.fd));
	CHECK_EXIT(0, pid);

	/* from b itself and from c below it: unchanged */
	pid = attach_child(t.b.fd, t.jid_b);
	wait_zombie(pid);
	ATF_CHECK_EQ(t.b.id, ki_rdom_of(pid));
	CHECK_EXIT(0, pid);
	pid = attach_child(t.c.fd, t.jid_b);
	wait_zombie(pid);
	ATF_CHECK_EQ(t.c.id, ki_rdom_of(pid));
	ATF_CHECK_EQ(1, members(t.c.fd));
	CHECK_EXIT(0, pid);

	/* into an unbound jail: the domain does not change */
	pid = attach_child(t.a.fd, t.jid_u);
	wait_zombie(pid);
	ATF_CHECK_EQ(t.a.id, ki_rdom_of(pid));
	ATF_CHECK_EQ(t.jid_u, jid_of(pid));
	CHECK_EXIT(0, pid);
	ATF_CHECK_EQ(0, members(t.a.fd));
}

/* From an incomparable domain: EPERM, and no half attach. */
MEMBER_TC(x7_attach_incomparable_eperm);
ATF_TC_BODY(x7_attach_incomparable_eperm, tc)
{
	struct att t;
	struct dstate b0, b1, s0, s1;
	pid_t pid;

	mk_att(&t);
	dstate_take(t.b.fd, &b0);
	dstate_take(t.s.fd, &s0);
	/* in s, into the jail bound to b */
	pid = attach_child(t.s.fd, t.jid_b);
	wait_zombie(pid);
	ATF_CHECK_EQ(t.s.id, ki_rdom_of(pid));
	ATF_CHECK_EQ(0, jid_of(pid));
	CHECK_EXIT(EPERM, pid);
	dstate_take(t.b.fd, &b1);
	dstate_take(t.s.fd, &s1);
	ATF_CHECK(DSTATE_SAME(b0, b1));
	ATF_CHECK(DSTATE_SAME(s0, s1));
}

/* A jail bound to a retired domain: ESTALE, and no half attach. */
MEMBER_TC(x7_attach_retired_estale);
ATF_TC_BODY(x7_attach_retired_estale, tc)
{
	struct att t;
	struct dstate b0, b1;
	pid_t pid;

	mk_att(&t);
	ATF_REQUIRE_EQ(0, retire(t.b.fd, t.b.id));
	dstate_take(t.b.fd, &b0);
	pid = attach_child(-1, t.jid_b);
	wait_zombie(pid);
	ATF_CHECK_EQ(1, ki_rdom_of(pid));
	ATF_CHECK_EQ(0, jid_of(pid));
	CHECK_EXIT(ESTALE, pid);
	dstate_take(t.b.fd, &b1);
	ATF_CHECK(DSTATE_SAME(b0, b1));
}

/* ----------------------------------------------------------------- X8 --- */

/*
 * Every exit of do_jail_attach after the decision unwinds the count it took:
 * the three injection points, the MAC chroot check and the open directory.
 * x8_run makes the failing attach and records the bound domain's counts and
 * the dq jail gauge before and after; x8_exit checks they are unchanged,
 * x8_red that the attach leaked exactly one member count (the red twin).
 */
struct x8res {
	struct dstate	b0, b1;
	u_int		dq0, dq1;
	bool		have_dq;
};

static void
x8_run(struct att *t, int knob_at, int expect_errno, bool dirfd,
    struct x8res *r)
{
	pid_t pid;
	size_t len;

	len = sizeof(r->dq0);
	r->have_dq = sysctlbyname("kern.dq.jail.records", &r->dq0, &len, NULL,
	    0) == 0;
	dstate_take(t->b.fd, &r->b0);
	if (knob_at != 0) {
		ATF_REQUIRE_EQ(0, set_uint("debug.rdom.fail_attach_at", knob_at));
		ATF_REQUIRE_EQ(0, set_uint("debug.rdom.fail_attach_hits", 1));
	}
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		int fd = -1;

		if (no_dir_fds() != 0)
			_exit(200);
		if (dirfd) {
			fd = open(".", O_RDONLY);
			if (fd < 3)
				_exit(203);
		}
		if (jail_attach(t->jid_b) == 0)
			_exit(0);
		(void)fd;
		/* not attached, not a member, not jailed */
		if (jailed_sysctl() != 0 || ki_rdom_of(getpid()) != 1)
			_exit(204);
		_exit(errno);
	}
	CHECK_EXIT(expect_errno, pid);
	if (knob_at != 0) {
		ATF_REQUIRE_EQ(0, set_uint("debug.rdom.fail_attach_at", 0));
		ATF_REQUIRE_EQ(0, set_uint("debug.rdom.fail_attach_hits", 0));
	}
	dstate_take(t->b.fd, &r->b1);
	if (r->have_dq) {
		len = sizeof(r->dq1);
		ATF_REQUIRE_EQ(0, sysctlbyname("kern.dq.jail.records", &r->dq1,
		    &len, NULL, 0));
	}
}

static void
x8_exit(struct att *t, int knob_at, int expect_errno, bool dirfd)
{
	struct x8res r;

	x8_run(t, knob_at, expect_errno, dirfd, &r);
	ATF_CHECK_MSG(DSTATE_SAME(r.b0, r.b1), "counts changed: members "
	    "%ju->%ju prisons %ju->%ju handles %ju->%ju",
	    (uintmax_t)r.b0.members, (uintmax_t)r.b1.members,
	    (uintmax_t)r.b0.prisons, (uintmax_t)r.b1.prisons,
	    (uintmax_t)r.b0.handles, (uintmax_t)r.b1.handles);
	if (r.have_dq)
		ATF_CHECK_EQ(r.dq0, r.dq1);
}

/*
 * The red twin (design X8 variant): with RDOM_MMUT_ATTACH_NO_ABORT the
 * unwinding at e_revert_osd, which all five exits reach, does not return the
 * count.  The same members check x8_exit makes must see one more member and
 * nothing else changed; the leaked count is then given back, so the domain
 * is left as it was.
 */
static void
x8_red(struct att *t, int knob_at, int expect_errno, bool dirfd)
{
	struct x8res r;
	int err;

	need_mutate();
	ATF_REQUIRE_EQ(0, set_uint("debug.rdom.member_mutate",
	    RDOM_MMUT_ATTACH_NO_ABORT));
	x8_run(t, knob_at, expect_errno, dirfd, &r);
	ATF_REQUIRE_EQ(0, set_uint("debug.rdom.member_mutate", 0));
	err = r.b1.members == r.b0.members + 1 ? member_drop(t->b.fd) : 0;
	ATF_CHECK_EQ_MSG(r.b0.members + 1, r.b1.members, "members %ju->%ju: "
	    "the leak is not seen by the members check",
	    (uintmax_t)r.b0.members, (uintmax_t)r.b1.members);
	ATF_CHECK_EQ_MSG(0, err, "member_drop: %s", strerror(err));
	ATF_CHECK_EQ(r.b0.prisons, r.b1.prisons);
	ATF_CHECK_EQ(r.b0.handles, r.b1.handles);
	ATF_CHECK_EQ((long)r.b0.members, members(t->b.fd));
}

MEMBER_TC(x8_fail_osd);
ATF_TC_BODY(x8_fail_osd, tc)
{
	struct att t;

	need_knobs();
	mk_att(&t);
	x8_exit(&t, 1, EIO, false);
}

MEMBER_TC(x8_fail_cpuset);
ATF_TC_BODY(x8_fail_cpuset, tc)
{
	struct att t;

	need_knobs();
	mk_att(&t);
	x8_exit(&t, 2, EIO, false);
}

MEMBER_TC(x8_fail_change_dir);
ATF_TC_BODY(x8_fail_change_dir, tc)
{
	struct att t;

	need_knobs();
	mk_att(&t);
	x8_exit(&t, 3, EIO, false);
}

/* pwd_chroot_chdir: one open directory descriptor, no injection needed. */
MEMBER_TC(x8_open_directory_descriptor);
ATF_TC_BODY(x8_open_directory_descriptor, tc)
{
	struct att t;

	mk_att(&t);
	x8_exit(&t, 0, EPERM, true);
}

/* mac_vnode_check_chroot: the mac_test_hooks toggle. */
MEMBER_TC(x8_mac_chroot_denied);
ATF_TC_BODY(x8_mac_chroot_denied, tc)
{
	struct att t;
	int v;

	mk_att(&t);
	v = 0;
	if (sysctlbyname("security.mac.test_hooks.deny.vnode_check_chroot", NULL,
	    NULL, &v, sizeof(v)) != 0)
		atf_tc_skip("KMOD_SKIPPED: mac_test_hooks is not loaded "
		    "(LOADER_EXTRA='mac_test_hooks_load=\"YES\"')");
	v = EPERM;
	ATF_REQUIRE_EQ(0, sysctlbyname(
	    "security.mac.test_hooks.deny.vnode_check_chroot", NULL, NULL, &v,
	    sizeof(v)));
	x8_exit(&t, 0, EPERM, false);
	v = 0;
	ATF_REQUIRE_EQ(0, sysctlbyname(
	    "security.mac.test_hooks.deny.vnode_check_chroot", NULL, NULL, &v,
	    sizeof(v)));
}

/* The red twins: the same five exits with the abort removed. */
MEMBER_TC(x8r_fail_osd_leaks);
ATF_TC_BODY(x8r_fail_osd_leaks, tc)
{
	struct att t;

	need_knobs();
	mk_att(&t);
	x8_red(&t, 1, EIO, false);
}

MEMBER_TC(x8r_fail_cpuset_leaks);
ATF_TC_BODY(x8r_fail_cpuset_leaks, tc)
{
	struct att t;

	need_knobs();
	mk_att(&t);
	x8_red(&t, 2, EIO, false);
}

MEMBER_TC(x8r_fail_change_dir_leaks);
ATF_TC_BODY(x8r_fail_change_dir_leaks, tc)
{
	struct att t;

	need_knobs();
	mk_att(&t);
	x8_red(&t, 3, EIO, false);
}

MEMBER_TC(x8r_open_directory_descriptor_leaks);
ATF_TC_BODY(x8r_open_directory_descriptor_leaks, tc)
{
	struct att t;

	mk_att(&t);
	x8_red(&t, 0, EPERM, true);
}

MEMBER_TC(x8r_mac_chroot_denied_leaks);
ATF_TC_BODY(x8r_mac_chroot_denied_leaks, tc)
{
	struct att t;
	int v;

	mk_att(&t);
	v = 0;
	if (sysctlbyname("security.mac.test_hooks.deny.vnode_check_chroot", NULL,
	    NULL, &v, sizeof(v)) != 0)
		atf_tc_skip("KMOD_SKIPPED: mac_test_hooks is not loaded "
		    "(LOADER_EXTRA='mac_test_hooks_load=\"YES\"')");
	v = EPERM;
	ATF_REQUIRE_EQ(0, sysctlbyname(
	    "security.mac.test_hooks.deny.vnode_check_chroot", NULL, NULL, &v,
	    sizeof(v)));
	x8_red(&t, 0, EPERM, false);
	v = 0;
	ATF_REQUIRE_EQ(0, sysctlbyname(
	    "security.mac.test_hooks.deny.vnode_check_chroot", NULL, NULL, &v,
	    sizeof(v)));
}

/* ----------------------------------------------------------------- X9 --- */

static int
find_jail(const char *name)
{

	return (jail_getid(name));
}

/* Attach through jail_set(2): an existing jail, and creation with attach. */
MEMBER_TC(x9_entry_paths);
ATF_TC_BODY(x9_entry_paths, tc)
{
	struct att t;
	pid_t pid;
	int before;
	char fdstr[16];

	mk_att(&t);

	/* jail_set(JAIL_ATTACH) on the existing jail rm_a (bound to b) */
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (no_dir_fds() != 0)
			_exit(200);
		if (jail_setv(JAIL_UPDATE | JAIL_ATTACH, "name", "rm_a", NULL) <
		    0)
			_exit(errno != 0 ? errno : 205);
		_exit(0);
	}
	wait_zombie(pid);
	ATF_CHECK_EQ(t.b.id, ki_rdom_of(pid));
	CHECK_EXIT(0, pid);

	/*
	 * Creation with attach from an incomparable creator: refused before
	 * the jail exists.  The creator is in s; the new jail would inherit
	 * the parent's binding (the root: a no-op) or take b, an explicit one.
	 */
	snprintf(fdstr, sizeof(fdstr), "%d", t.b.fd);
	before = njails();
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (no_dir_fds() != 0)
			_exit(200);
		if (rdom_join(t.s.fd) != 0)
			_exit(201);
		if (jail_setv(JAIL_CREATE | JAIL_ATTACH, "name", "rm_d", "path",
		    "/", "persist", NULL, "rdom_fd", fdstr, NULL) < 0)
			_exit(errno != 0 ? errno : 205);
		_exit(0);
	}
	CHECK_EXIT(EPERM, pid);
	ATF_CHECK_EQ(-1, find_jail("rm_d"));
	ATF_CHECK_EQ(before, njails());

	/* the same creation from a comparable creator (a) works and attaches */
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (no_dir_fds() != 0)
			_exit(200);
		if (rdom_join(t.a.fd) != 0)
			_exit(201);
		if (jail_setv(JAIL_CREATE | JAIL_ATTACH, "name", "rm_d", "path",
		    "/", "persist", NULL, "rdom_fd", fdstr, NULL) < 0)
			_exit(errno != 0 ? errno : 205);
		_exit(0);
	}
	wait_zombie(pid);
	ATF_CHECK_EQ(t.b.id, ki_rdom_of(pid));
	CHECK_EXIT(0, pid);
	drop_jail("rm_d");
}

/* ---------------------------------------------------------- X10 / X11 --- */

static int
sysctl_wait(const char *name, uint64_t count, uint32_t ms __unused)
{
	/* ms 0: no bound of ours; kyua's timeout for the case is the bound */
	struct {
		uint64_t c;
		uint32_t ms;
		uint32_t pad;
	} wa = { count, 0, 0 };

	return (sysctlbyname(name, NULL, NULL, &wa, sizeof(wa)));
}

/*
 * Attach paused after its count is taken: a bind is refused (EBUSY, which
 * E0a's user-reference test gives in either order, so this half does not pin
 * where the attach reads the binding) and a retire works (the pin: the
 * process ends a member of the retired domain, counts consistent).
 */
MEMBER_TC(x10_attach_pause_bind_and_retire);
ATF_TC_BODY(x10_attach_pause_bind_and_retire, tc)
{
	struct att t;
	pid_t pid, binder;
	int rfd, one = 1;
	char fdstr[16];
	struct rdom_state st;

	need_knobs();
	mk_att(&t);
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	/* the attach into the unbound jail rm_c, paused after prepare */
	ATF_REQUIRE_EQ(0, sysctlbyname("debug.rdom.attach_after_acquire_pause",
	    NULL, NULL, &one, sizeof(one)));
	pid = attach_child(t.a.fd, t.jid_u);
	ATF_REQUIRE_EQ(0, sysctl_wait("debug.rdom.attach_after_acquire_pause_wait",
	    1, 60000));
	/*
	 * The attach holds a user reference: a bind of that jail is refused
	 * with EBUSY whichever order the bind and the release come in.  The
	 * bind needs allprison_lock exclusive, so it may wait for the release.
	 */
	snprintf(fdstr, sizeof(fdstr), "%d", t.c.fd);
	binder = fork();
	ATF_REQUIRE(binder >= 0);
	if (binder == 0) {
		if (jail_setv(JAIL_UPDATE, "name", "rm_c", "rdom_fd", fdstr,
		    NULL) < 0)
			_exit(errno);
		_exit(0);
	}
	ATF_REQUIRE_EQ(0, sysctlbyname(
	    "debug.rdom.attach_after_acquire_pause_release", NULL, NULL, &one,
	    sizeof(one)));
	CHECK_EXIT(0, pid);
	CHECK_EXIT(EBUSY, binder);

	/* attach to the jail bound to b, paused, while b is retired */
	ATF_REQUIRE_EQ(0, sysctlbyname("debug.rdom.attach_after_acquire_pause",
	    NULL, NULL, &one, sizeof(one)));
	pid = attach_child(-1, t.jid_b);
	ATF_REQUIRE_EQ(0, sysctl_wait("debug.rdom.attach_after_acquire_pause_wait",
	    1, 60000));
	ATF_REQUIRE_EQ(0, retire(t.b.fd, t.b.id));
	ATF_REQUIRE_EQ(0, sysctlbyname(
	    "debug.rdom.attach_after_acquire_pause_release", NULL, NULL, &one,
	    sizeof(one)));
	/* it had the count: it ends a member of the (now retired) domain */
	wait_zombie(pid);
	ATF_CHECK_EQ(t.b.id, ki_rdom_of(pid));
	ATF_REQUIRE_EQ(0, info(t.b.fd, &st));
	ATF_CHECK_EQ(RDOM_STATE_RETIRED, st.state);
	ATF_CHECK_EQ(1, st.members);
	CHECK_EXIT(0, pid);
	ATF_CHECK_EQ(0, members(t.b.fd));
}

/* The commit's run-time check: a mismatch is EAGAIN, nothing changes. */
MEMBER_TC(x11_commit_mismatch_eagain);
ATF_TC_BODY(x11_commit_mismatch_eagain, tc)
{
	struct att t;
	pid_t pid;
	int p[2], q[2], jid_c;
	char c;

	need_knobs();
	mk_att(&t);
	jid_c = make_jail("rm_d", t.c.fd);
	ATF_REQUIRE_MSG(jid_c > 0, "rm_d: %s", jail_errmsg);
	ATF_REQUIRE_EQ(0, pipe(p));
	ATF_REQUIRE_EQ(0, pipe(q));
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		(void)close(p[1]);
		(void)close(q[0]);
		CKX(no_dir_fds() == 0);
		CKX(rdom_join(t.a.fd) == 0);
		(void)write(q[1], "x", 1);
		(void)read(p[0], &c, 1);	/* the knob is armed now */
		/* the deepening join fails once, with EAGAIN, and nothing moved */
		CKX(rdom_join(t.b.fd) == -1 && errno == EAGAIN);
		CKX(ki_rdom_of(getpid()) == t.a.id);
		CKX(members(t.b.fd) == 0);
		/* a retry succeeds */
		CKX(rdom_join(t.b.fd) == 0);
		CKX(ki_rdom_of(getpid()) == t.b.id);
		(void)write(q[1], "x", 1);
		(void)read(p[0], &c, 1);	/* armed again, for an attach */
		/* a deepening attach never consults the knob and commits */
		CKX(jail_attach(jid_c) == 0);
		CKX(ki_rdom_of(getpid()) == t.c.id);
		_exit(0);
	}
	(void)close(p[0]);
	(void)close(q[1]);
	read_full(q[0], &c, 1);
	ATF_REQUIRE_EQ(0, set_uint("debug.rdom.commit_mismatch_hits", 1));
	ATF_REQUIRE_EQ(1, write(p[1], "x", 1));
	read_full(q[0], &c, 1);
	ATF_REQUIRE_EQ(0, set_uint("debug.rdom.commit_mismatch_hits", 1));
	ATF_REQUIRE_EQ(1, write(p[1], "x", 1));
	CHECK_EXIT(0, pid);
	/* the join consumed its hit; the attach left the second one alone */
	ATF_CHECK_EQ(1, sysctl_uint("debug.rdom.commit_mismatch_hits"));
}


/*
 * X11, join against attach in one process (design 9.2): a child in a has
 * two threads; A attaches to rm_a (bound to b), B (the main thread) joins
 * jfd.  The parent orders them with the pause points.  On the real kernel
 * the attach and the join each single-thread the process, so the other
 * thread is suspended at its boundary until the first is done: the outcome
 * is that of the two calls in order, the process is in one domain, and the
 * counts equal the live holders.  The red twin removes the single-threading
 * on both sides and the commit's check, and constructs the interleaving the
 * real kernel forbids.
 */
enum x11_order { X11_ATTACH_FIRST, X11_JOIN_FIRST, X11_BOTH_DECIDED };

struct x11 {
	int		pa[2], pb[2];	/* go: to A, to B */
	int		ra[2], rb[2];	/* results: from A, from B */
	int		jid;
	int		jfd;
};

static void *
x11_attacher(void *arg)
{
	struct x11 *x = arg;
	char c;
	int err;

	CKX(read(x->pa[0], &c, 1) == 1);
	err = jail_attach(x->jid) == 0 ? 0 : errno;
	CKX(write(x->ra[1], &err, sizeof(err)) == sizeof(err));
	return (NULL);
}

static pid_t
x11_child(struct att *t, struct x11 *x, int jfd)
{
	pid_t pid;

	ATF_REQUIRE_EQ(0, pipe(x->pa));
	ATF_REQUIRE_EQ(0, pipe(x->pb));
	ATF_REQUIRE_EQ(0, pipe(x->ra));
	ATF_REQUIRE_EQ(0, pipe(x->rb));
	x->jid = t->jid_b;
	x->jfd = jfd;
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		pthread_t th;
		char c;
		int err;

		CKX(no_dir_fds() == 0);
		CKX(rdom_join(t->a.fd) == 0);
		CKX(pthread_create(&th, NULL, x11_attacher, x) == 0);
		CKX(read(x->pb[0], &c, 1) == 1);
		err = rdom_join(x->jfd) == 0 ? 0 : errno;
		CKX(write(x->rb[1], &err, sizeof(err)) == sizeof(err));
		CKX(pthread_join(th, NULL) == 0);
		_exit(0);
	}
	return (pid);
}

static int
x11_result(int fd)
{
	int err;

	read_full(fd, &err, sizeof(err));
	return (err);
}

static void
x11_pause(const char *point, int what)
{
	char name[96];

	snprintf(name, sizeof(name), "debug.rdom.%s_pause%s", point,
	    what == 0 ? "" : "_release");
	ATF_REQUIRE_EQ(0, set_uint(name, 1));
}

static void
x11_wait(const char *point)
{
	char name[96];

	snprintf(name, sizeof(name), "debug.rdom.%s_pause_wait", point);
	ATF_REQUIRE_EQ(0, sysctl_wait(name, 1, 0));
}

/* Run one order; the two errnos come back, the child is left a zombie. */
static pid_t
x11_run(struct att *t, int jfd, enum x11_order order, int *aerr, int *jerr)
{
	struct x11 x;
	pid_t pid;

	pid = x11_child(t, &x, jfd);
	switch (order) {
	case X11_ATTACH_FIRST:
		/* A parks after its count; B is told to go while it holds
		 * the process single-threaded, and runs after it */
		x11_pause("attach_after_acquire", 0);
		ATF_REQUIRE_EQ(1, write(x.pa[1], "x", 1));
		x11_wait("attach_after_acquire");
		ATF_REQUIRE_EQ(1, write(x.pb[1], "x", 1));
		x11_pause("attach_after_acquire", 1);
		*aerr = x11_result(x.ra[0]);
		*jerr = x11_result(x.rb[0]);
		break;
	case X11_JOIN_FIRST:
		x11_pause("join_after_acquire", 0);
		ATF_REQUIRE_EQ(1, write(x.pb[1], "x", 1));
		x11_wait("join_after_acquire");
		ATF_REQUIRE_EQ(1, write(x.pa[1], "x", 1));
		x11_pause("join_after_acquire", 1);
		*jerr = x11_result(x.rb[0]);
		*aerr = x11_result(x.ra[0]);
		break;
	case X11_BOTH_DECIDED:
		/*
		 * Only without the single-threading: both decide against a
		 * and take their counts; the join commits first, the attach
		 * after it.  On the real kernel the second wait never ends.
		 */
		x11_pause("attach_after_acquire", 0);
		x11_pause("join_after_acquire", 0);
		ATF_REQUIRE_EQ(1, write(x.pa[1], "x", 1));
		x11_wait("attach_after_acquire");
		ATF_REQUIRE_EQ(1, write(x.pb[1], "x", 1));
		x11_wait("join_after_acquire");
		x11_pause("join_after_acquire", 1);
		*jerr = x11_result(x.rb[0]);
		x11_pause("attach_after_acquire", 1);
		*aerr = x11_result(x.ra[0]);
		break;
	}
	wait_zombie(pid);
	(void)close(x.pa[1]);
	(void)close(x.pb[1]);
	(void)close(x.pa[0]);
	(void)close(x.pb[0]);
	(void)close(x.ra[0]);
	(void)close(x.ra[1]);
	(void)close(x.rb[0]);
	(void)close(x.rb[1]);
	return (pid);
}

/* The process is in one domain, and the counts are its one membership. */
static void
x11_counts(struct att *t, pid_t pid, uint64_t want)
{
	long ma, mb, mc, ms;

	ATF_CHECK_EQ_MSG(want, ki_rdom_of(pid), "domain %ju, wanted %ju",
	    (uintmax_t)ki_rdom_of(pid), (uintmax_t)want);
	ma = members(t->a.fd);
	mb = members(t->b.fd);
	mc = members(t->c.fd);
	ms = members(t->s.fd);
	ATF_CHECK_EQ_MSG(1, ma + mb + mc + ms, "members a %ld b %ld c %ld "
	    "s %ld: not one membership", ma, mb, mc, ms);
	ATF_CHECK_EQ(want == t->b.id ? 1 : 0, mb);
	ATF_CHECK_EQ(want == t->c.id ? 1 : 0, mc);
	ATF_CHECK_EQ(want == t->s.id ? 1 : 0, ms);
	ATF_CHECK_EQ(t->jid_b, jid_of(pid));
}

MEMBER_TC(x11_attach_then_join);
ATF_TC_BODY(x11_attach_then_join, tc)
{
	struct att t;
	pid_t pid;
	int aerr, jerr;

	need_knobs();
	mk_att(&t);
	/* attach to b, then the join deepens to c */
	pid = x11_run(&t, t.c.fd, X11_ATTACH_FIRST, &aerr, &jerr);
	ATF_CHECK_EQ_MSG(0, aerr, "attach: %s", strerror(aerr));
	ATF_CHECK_EQ_MSG(0, jerr, "join: %s", strerror(jerr));
	x11_counts(&t, pid, t.c.id);
	CHECK_EXIT(0, pid);
	/* attach to b, then a join of s (not below b) is refused */
	pid = x11_run(&t, t.s.fd, X11_ATTACH_FIRST, &aerr, &jerr);
	ATF_CHECK_EQ_MSG(0, aerr, "attach: %s", strerror(aerr));
	ATF_CHECK_EQ_MSG(EPERM, jerr, "join of s: %s", strerror(jerr));
	x11_counts(&t, pid, t.b.id);
	CHECK_EXIT(0, pid);
}

MEMBER_TC(x11_join_then_attach);
ATF_TC_BODY(x11_join_then_attach, tc)
{
	struct att t;
	pid_t pid;
	int aerr, jerr;

	need_knobs();
	mk_att(&t);
	/* join c, then the attach to b (an ancestor) changes no domain */
	pid = x11_run(&t, t.c.fd, X11_JOIN_FIRST, &aerr, &jerr);
	ATF_CHECK_EQ_MSG(0, jerr, "join: %s", strerror(jerr));
	ATF_CHECK_EQ_MSG(0, aerr, "attach: %s", strerror(aerr));
	x11_counts(&t, pid, t.c.id);
	CHECK_EXIT(0, pid);
	/* join s, then the attach to b (incomparable) is refused */
	pid = x11_run(&t, t.s.fd, X11_JOIN_FIRST, &aerr, &jerr);
	ATF_CHECK_EQ_MSG(0, jerr, "join of s: %s", strerror(jerr));
	ATF_CHECK_EQ_MSG(EPERM, aerr, "attach: %s", strerror(aerr));
	ATF_CHECK_EQ_MSG(t.s.id, ki_rdom_of(pid), "domain");
	ATF_CHECK_EQ(0, jid_of(pid));
	ATF_CHECK_EQ(1, members(t.s.fd));
	ATF_CHECK_EQ(0, members(t.b.fd));
	CHECK_EXIT(0, pid);
}

/*
 * The red twin (design X11 variant, three edits together): without the
 * single-threading on both sides and the commit's check, both threads decide
 * against a, the join commits c, and the attach then publishes b over it:
 * a process that joined c with success ends in b, its ancestor, which the
 * deepen-only rule forbids and x11_counts (domain c) would catch.  The
 * commit releases what it replaced, so no count leaks; what breaks is the
 * order, not the counting (the design expected a leak; with the commit
 * releasing the domain it found, there is none).
 */
MEMBER_TC(x11r_unserialized_moves_up);
ATF_TC_BODY(x11r_unserialized_moves_up, tc)
{
	struct att t;
	pid_t pid;
	int aerr, jerr;

	need_knobs();
	need_mutate();
	mk_att(&t);
	ATF_REQUIRE_EQ(0, set_uint("debug.rdom.member_mutate",
	    RDOM_MMUT_JOIN_NO_SINGLE | RDOM_MMUT_ATTACH_NO_SINGLE |
	    RDOM_MMUT_COMMIT_NO_CHECK));
	pid = x11_run(&t, t.c.fd, X11_BOTH_DECIDED, &aerr, &jerr);
	ATF_REQUIRE_EQ(0, set_uint("debug.rdom.member_mutate", 0));
	ATF_CHECK_EQ_MSG(0, jerr, "join: %s", strerror(jerr));
	ATF_CHECK_EQ_MSG(0, aerr, "attach: %s", strerror(aerr));
	/* the green check would want c; the forbidden interleaving gives b */
	ATF_CHECK_EQ_MSG(t.b.id, ki_rdom_of(pid), "domain %ju: the red twin "
	    "did not move the process up", (uintmax_t)ki_rdom_of(pid));
	ATF_CHECK_EQ(1, members(t.b.fd));
	ATF_CHECK_EQ(0, members(t.c.fd));
	ATF_CHECK_EQ(0, members(t.a.fd));
	CHECK_EXIT(0, pid);
}

/* ------------------------------------------------------------------ X6 --- */

/*
 * A multi-threaded join with siblings that fork at the same time: every
 * child is in the old domain (the root) or the new one, never anything
 * else, and the counts end exact.  Also the successful, non-injected join
 * with live siblings: one blocked in read(2) (woken and restarted across the
 * single-threading) and one running.
 */
#define	X6_SIBLINGS	3
#define	X6_FORKS	150

static struct x6 {
	struct dom		d;
	pthread_barrier_t	barrier;
	int			pipefd[2];
	atomic_int		spins;
	atomic_int		stop;
	atomic_int		bad;
	atomic_int		readok;
} x6;

static void *
x6_forker(void *arg __unused)
{
	pid_t pid;
	int i, st;

	pthread_barrier_wait(&x6.barrier);
	for (i = 0; i < X6_FORKS; i++) {
		pid = fork();
		if (pid < 0) {
			atomic_store(&x6.bad, 1);
			break;
		}
		if (pid == 0) {
			uint64_t id = ki_rdom_of(getpid());

			_exit(id == 1 || id == x6.d.id ? 0 : 1);
		}
		if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) ||
		    WEXITSTATUS(st) != 0)
			atomic_store(&x6.bad, 1);
	}
	return (NULL);
}

static int
x6_body(void *arg __unused)
{
	pthread_t th[X6_SIBLINGS];
	int i;

	pthread_barrier_init(&x6.barrier, NULL, X6_SIBLINGS + 1);
	for (i = 0; i < X6_SIBLINGS; i++)
		CK(pthread_create(&th[i], NULL, x6_forker, NULL) == 0);
	pthread_barrier_wait(&x6.barrier);
	CK(rdom_join(x6.d.fd) == 0);
	for (i = 0; i < X6_SIBLINGS; i++)
		CK(pthread_join(th[i], NULL) == 0);
	CK(atomic_load(&x6.bad) == 0);
	CK(ki_rdom_of(getpid()) == x6.d.id);
	/* every child was reaped: only this process holds the domain */
	CKEQ(members(x6.d.fd), 1);
	return (0);
}

MEMBER_TC(x6_join_with_forking_siblings);
ATF_TC_BODY(x6_join_with_forking_siblings, tc)
{
	int rfd;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	x6.d = mkdom(rfd, "x6");
	run_child(x6_body, NULL);
	ATF_CHECK_EQ(0, members(x6.d.fd));
}

static void *
x6_reader(void *arg __unused)
{
	char c;

	if (read(x6.pipefd[0], &c, 1) == 1)
		atomic_store(&x6.readok, 1);
	return (NULL);
}

static void *
x6_spinner(void *arg __unused)
{

	while (atomic_load(&x6.stop) == 0) {
		atomic_fetch_add(&x6.spins, 1);
		sched_yield();
	}
	return (NULL);
}

/*
 * Whether the caller's process is still single-threaded, read at once from
 * its own kinfo (no wait): after a join returns, it must not be, or the
 * siblings stay suspended for good and the checks below would hang instead
 * of failing.
 */
#define	X6_STILL_SINGLE	250	/* exit status: a join left it single */

static bool
x6_single_now(void)
{
	struct kinfo_proc kp;
	size_t len;
	int mib[4];

	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_PID;
	mib[3] = getpid();
	len = sizeof(kp);
	if (sysctl(mib, 4, &kp, &len, NULL, 0) != 0)
		return (true);
	return ((kp.ki_flag & (P_STOPPED_SINGLE | P_SINGLE_BOUNDARY)) != 0);
}

static int
x6_live_body(void *arg __unused)
{
	pthread_t rd, sp;
	int before;

	CK(pipe(x6.pipefd) == 0);
	CK(pthread_create(&rd, NULL, x6_reader, NULL) == 0);
	CK(pthread_create(&sp, NULL, x6_spinner, NULL) == 0);
	CK(rdom_join(x6.d.fd) == 0);
	if (x6_single_now()) {
		dprintf(STDERR_FILENO, "FAIL: the join left the process "
		    "single-threaded\n");
		return (X6_STILL_SINGLE);
	}
	CK(ki_rdom_of(getpid()) == x6.d.id);
	/* the siblings run again: the spinner makes progress... */
	before = atomic_load(&x6.spins);
	while (atomic_load(&x6.spins) == before)
		sched_yield();
	/* ... and the reader is still in its read, which the join restarted */
	CK(write(x6.pipefd[1], "x", 1) == 1);
	CK(pthread_join(rd, NULL) == 0);
	CK(atomic_load(&x6.readok) == 1);
	atomic_store(&x6.stop, 1);
	CK(pthread_join(sp, NULL) == 0);
	CKEQ(members(x6.d.fd), 1);
	return (0);
}

MEMBER_TC(x6_join_with_live_siblings);
ATF_TC_BODY(x6_join_with_live_siblings, tc)
{
	int rfd;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	x6.d = mkdom(rfd, "x6l");
	run_child(x6_live_body, NULL);
	ATF_CHECK_EQ(0, members(x6.d.fd));
}

/*
 * The red twin of the single-threading's end (design X16 table, "drop
 * thread_single_end on the non-injected path"): with
 * RDOM_MMUT_JOIN_NO_SINGLE_END the join returns with the siblings still
 * suspended, and x6_live_body must stop at its check (exit 250) instead of
 * hanging in the progress wait.  The child's exit ends the single-threading
 * (the exit's own single-threading is made by the same thread).
 */
MEMBER_TC(x6r_join_leaves_process_single);
ATF_TC_BODY(x6r_join_leaves_process_single, tc)
{
	pid_t pid;
	int rfd;

	need_mutate();
	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	x6.d = mkdom(rfd, "x6r");
	ATF_REQUIRE_EQ(0, set_uint("debug.rdom.member_mutate",
	    RDOM_MMUT_JOIN_NO_SINGLE_END));
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0)
		_exit(x6_live_body(NULL));
	CHECK_EXIT(X6_STILL_SINGLE, pid);
	ATF_REQUIRE_EQ(0, set_uint("debug.rdom.member_mutate", 0));
	ATF_CHECK_EQ(0, members(x6.d.fd));
}

/* ----------------------------------------------------------------- X12 --- */

MEMBER_TC(x12_last_reap_frees_retired);
ATF_TC_BODY(x12_last_reap_frees_retired, tc)
{
	struct dom d;
	struct rdom_state st;
	pid_t pid;
	u_int count0;
	int rfd, w;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	count0 = sysctl_uint("kern.rdom.count");
	d = mkdom(rfd, "x12");
	ATF_CHECK_EQ(count0 + 1, sysctl_uint("kern.rdom.count"));
	pid = spawn_holder(&d, &w, true);
	ATF_REQUIRE_EQ(0, retire(d.fd, d.id));
	ATF_REQUIRE_EQ(0, info(d.fd, &st));
	ATF_CHECK_EQ(RDOM_STATE_RETIRED, st.state);
	ATF_CHECK_EQ(1, st.members);
	/* a new join is fenced; the member keeps the domain */
	(void)close(w);
	CHECK_EXIT(0, pid);
	ATF_REQUIRE_EQ(0, info(d.fd, &st));
	ATF_CHECK_EQ(0, st.members);
	ATF_CHECK_EQ(RDOM_STATE_RETIRED, st.state);
	/* the handle is the last reference */
	ATF_CHECK_EQ(count0 + 1, sysctl_uint("kern.rdom.count"));
	ATF_REQUIRE_EQ(0, close(d.fd));
	ATF_CHECK_EQ(count0, sysctl_uint("kern.rdom.count"));
}

static void *
x12_reaper(void *arg)
{
	pid_t pid = *(pid_t *)arg;
	int st;

	(void)waitpid(pid, &st, 0);
	return (NULL);
}

/* The last member's release is paused before its lock; retire and close race it. */
MEMBER_TC(x12_last_member_paused_before_lock);
ATF_TC_BODY(x12_last_member_paused_before_lock, tc)
{
	struct dom d;
	pthread_t th;
	pid_t pid;
	u_int count0;
	int rfd, w, one = 1;

	need_knobs();
	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	count0 = sysctl_uint("kern.rdom.count");
	d = mkdom(rfd, "x12p");
	pid = spawn_holder(&d, &w, true);
	ATF_REQUIRE_EQ(0, sysctlbyname("debug.rdom.release_before_lock_pause",
	    NULL, NULL, &one, sizeof(one)));
	(void)close(w);
	/* a thread of ours reaps the member; its release parks before the lock */
	ATF_REQUIRE_EQ(0, pthread_create(&th, NULL, x12_reaper, &pid));
	ATF_REQUIRE_EQ(0, sysctl_wait(
	    "debug.rdom.release_before_lock_pause_wait", 1, 60000));
	/* the retire and the last handle close come in the window */
	ATF_REQUIRE_EQ(0, retire(d.fd, d.id));
	ATF_REQUIRE_EQ(0, close(d.fd));
	ATF_REQUIRE_EQ(0, sysctlbyname(
	    "debug.rdom.release_before_lock_pause_release", NULL, NULL, &one,
	    sizeof(one)));
	ATF_REQUIRE_EQ(0, pthread_join(th, NULL));
	/* the release freed the retired domain: it is gone */
	ATF_CHECK_EQ(count0, sysctl_uint("kern.rdom.count"));
}

/*
 * The red twin of x12_last_member_paused_before_lock (design X12 variant):
 * with RDOM_MMUT_RELEASE_UNLOCKED the last member's release decrements
 * before rdom_lock and parks after the decrement; the retire and the last
 * handle's close in the window free the domain, and the release then reads
 * it.  Without memguard that read of freed memory is silent (INVARIANTS
 * reports only writes, at the next allocation), so the case runs only on a
 * kernel with options DEBUG_MEMGUARD booted with vm.memguard.desc="rdom",
 * where the read faults, and only when asked (it ends the guest):
 * KYUA_VARS=test_suites.FreeBSD.rdom_member_panic=1.  The verdict is the
 * page fault in rdom_member_release_unlocked() / rdom_reap_locked() in the
 * serial log.
 */
MEMBER_TC(x12r_release_unlocked_use_after_free);
ATF_TC_BODY(x12r_release_unlocked_use_after_free, tc)
{
	struct dom d;
	pthread_t th;
	char desc[128];
	size_t len;
	pid_t pid;
	int rfd, w, one = 1;

	if (!atf_tc_has_config_var(tc, "rdom_member_panic"))
		atf_tc_skip("DEFERRED_PANIC_RUN: ends the guest; run alone "
		    "with KYUA_VARS=test_suites.FreeBSD.rdom_member_panic=1");
	len = sizeof(desc);
	if (sysctlbyname("vm.memguard.desc", desc, &len, NULL, 0) != 0 ||
	    strcmp(desc, "rdom") != 0)
		atf_tc_skip("DEFERRED_PANIC_RUN: needs a DEBUG_MEMGUARD kernel "
		    "booted with vm.memguard.desc=\"rdom\"");
	need_knobs();
	need_mutate();
	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	d = mkdom(rfd, "x12r");
	pid = spawn_holder(&d, &w, true);
	ATF_REQUIRE_EQ(0, set_uint("debug.rdom.member_mutate",
	    RDOM_MMUT_RELEASE_UNLOCKED));
	ATF_REQUIRE_EQ(0, sysctlbyname("debug.rdom.release_before_lock_pause",
	    NULL, NULL, &one, sizeof(one)));
	(void)close(w);
	ATF_REQUIRE_EQ(0, pthread_create(&th, NULL, x12_reaper, &pid));
	ATF_REQUIRE_EQ(0, sysctl_wait(
	    "debug.rdom.release_before_lock_pause_wait", 1, 0));
	ATF_REQUIRE_EQ(0, retire(d.fd, d.id));
	ATF_REQUIRE_EQ(0, close(d.fd));
	ATF_REQUIRE_EQ(0, sysctlbyname(
	    "debug.rdom.release_before_lock_pause_release", NULL, NULL, &one,
	    sizeof(one)));
	ATF_REQUIRE_EQ(0, pthread_join(th, NULL));
	(void)set_uint("debug.rdom.member_mutate", 0);
	atf_tc_fail("the unlocked release read the freed domain without a "
	    "fault (memguard does not guard rdom, or the window was missed)");
}

/* ----------------------------------------------------------------- X13 --- */

struct x13 {
	struct att	t;
	int		iters;
};

static int
x13_worker(void *arg)
{
	struct x13 *x = arg;
	pid_t pid;
	int i, st;

	if (no_dir_fds() != 0)
		return (200);
	for (i = 0; i < x->iters; i++) {
		pid = fork();
		CK(pid >= 0);
		if (pid == 0) {
			switch (i % 4) {
			case 0:
				if (rdom_join(x->t.a.fd) != 0)
					_exit(1);
				if (rdom_join(x->t.b.fd) != 0)
					_exit(2);
				break;
			case 1:
				if (rdom_join(x->t.b.fd) != 0)
					_exit(3);
				if (rdom_join(x->t.c.fd) != 0)
					_exit(4);
				break;
			case 2:
				/* may fail when an attach failure is injected */
				if (jail_attach(x->t.jid_b) != 0 &&
				    errno != EIO)
					_exit(5);
				break;
			default:
				if (rdom_join(x->t.s.fd) != 0)
					_exit(6);
				if (rdom_join(x->t.b.fd) == 0 ||
				    errno != EPERM)
					_exit(7);
				break;
			}
			/* a grandchild inherits whatever the child became */
			if (fork() == 0)
				_exit(0);
			(void)wait(&st);
			_exit(0);
		}
		CK(waitpid(pid, &st, 0) == pid);
		CK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
	}
	return (0);
}

MEMBER_TC(x13_stress);
ATF_TC_BODY(x13_stress, tc)
{
	struct x13 x;
	pid_t pids[8];
	u_int count0;
	int i;

	mk_att(&x.t);
	x.iters = 150;
	count0 = sysctl_uint("kern.rdom.count");
	/* the attach failure knob at a low rate, when the test kernel has it */
	if (sysctlbyname("debug.rdom.fail_attach_at", NULL, NULL, NULL, 0) == 0) {
		ATF_REQUIRE_EQ(0, set_uint("debug.rdom.fail_attach_at", 1));
		ATF_REQUIRE_EQ(0, set_uint("debug.rdom.fail_attach_hits", 20));
	}
	for (i = 0; i < 8; i++) {
		pids[i] = fork();
		ATF_REQUIRE(pids[i] >= 0);
		if (pids[i] == 0)
			_exit(x13_worker(&x));
	}
	for (i = 0; i < 8; i++)
		CHECK_EXIT(0, pids[i]);
	(void)set_uint("debug.rdom.fail_attach_at", 0);
	(void)set_uint("debug.rdom.fail_attach_hits", 0);
	/* the baseline: no member left anywhere, the same domains */
	ATF_CHECK_EQ(0, members(x.t.a.fd));
	ATF_CHECK_EQ(0, members(x.t.b.fd));
	ATF_CHECK_EQ(0, members(x.t.c.fd));
	ATF_CHECK_EQ(0, members(x.t.s.fd));
	ATF_CHECK_EQ(count0, sysctl_uint("kern.rdom.count"));
}

/* ----------------------------------------------------------------- X20 --- */

/*
 * A process in a retired domain keeps inheriting it: retire fences joins, it
 * does not bound growth.  The domain is freed when the last member is reaped.
 */
MEMBER_TC(x20_retired_domain_growth);
ATF_TC_BODY(x20_retired_domain_growth, tc)
{
	struct dom d;
	pid_t pid;
	u_int count0;
	int rfd, p[2], q[2];
	char c;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	count0 = sysctl_uint("kern.rdom.count");
	d = mkdom(rfd, "x20");
	ATF_REQUIRE_EQ(0, pipe(p));
	ATF_REQUIRE_EQ(0, pipe(q));
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		pid_t g;
		int st;

		(void)close(p[1]);
		(void)close(q[0]);
		CKX(rdom_join(d.fd) == 0);
		(void)write(q[1], "x", 1);
		(void)read(p[0], &c, 1);	/* retired meanwhile */
		g = fork();
		CKX(g >= 0);
		if (g == 0)
			_exit(ki_rdom_of(getpid()) == d.id ? 0 : 1);
		CKX(waitpid(g, &st, 0) == g);
		CKX(WIFEXITED(st) && WEXITSTATUS(st) == 0);
		_exit(0);
	}
	(void)close(p[0]);
	(void)close(q[1]);
	read_full(q[0], &c, 1);
	ATF_REQUIRE_EQ(0, retire(d.fd, d.id));
	(void)close(p[1]);
	CHECK_EXIT(0, pid);
	ATF_CHECK_EQ(0, members(d.fd));
	ATF_REQUIRE_EQ(0, close(d.fd));
	ATF_CHECK_EQ(count0, sysctl_uint("kern.rdom.count"));
}

/* ----------------------------------------------- PT_SC_REMOTE (X16, X21) --- */

static void *
x16_yield(void *arg __unused)
{

	for (;;)
		sched_yield();
	return (NULL);
}

static int x16_pipe[2];
static int x16_start[2];
static pid_t x16_last_pid;	/* the last tracee of remote_call() */

static void *
x16_block(void *arg __unused)
{
	char c;

	/* announce, then sleep in the read until the process ends */
	(void)write(x16_start[1], "s", 1);
	(void)read(x16_pipe[0], &c, 1);
	return (NULL);
}

/*
 * How many threads of pid are asleep in read(2) of a pipe (wmesg "piperd"),
 * read once from the kernel; -1 on error.
 */
static int
x16_pipe_sleepers(pid_t pid)
{
	struct kinfo_proc *kp;
	size_t i, len;
	int mib[4], n;

	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_PID | KERN_PROC_INC_THREAD;
	mib[3] = pid;
	len = 0;
	if (sysctl(mib, 4, NULL, &len, NULL, 0) != 0)
		return (-1);
	len += 8 * sizeof(*kp);
	kp = malloc(len);
	if (kp == NULL)
		return (-1);
	if (sysctl(mib, 4, kp, &len, NULL, 0) != 0) {
		free(kp);
		return (-1);
	}
	n = 0;
	for (i = 0; i < len / sizeof(*kp); i++)
		if (strcmp(kp[i].ki_wmesg, "piperd") == 0)
			n++;
	free(kp);
	return (n);
}

/*
 * A tracee with nthreads sibling threads (spinning in user mode, so a stop
 * parks them at the boundary, or blocked in read(2) of an empty pipe, so the
 * stop suspends them from the sleep), stopped by its own SIGSTOP in the main
 * thread (the thread that reports the stop is the one PT_SC_REMOTE needs).
 * The tracer makes it call sysno(arg); fn checks the tracee while it is
 * stopped.  The tracee holds no directory descriptor.
 *
 * Before the call the tracer proves the state the case claims (design X16,
 * review 4 N7): PT_LWPINFO names the main thread as the reporter, and the
 * siblings are asleep in the pipe read (asleep) or none is (boundary).  A
 * sibling that announced itself but had not yet slept when the main thread
 * stopped would be parked at the boundary instead: the tracer then lets the
 * tracee go and it stops itself again (each round waits for a stop, no
 * timer); the siblings have nothing left to do but sleep, so a round finds
 * them asleep.
 */
static int
remote_call(int nthreads, bool asleep, int sysno, long arg, bool *callok,
    int *err, void (*fn)(pid_t, void *), void *fnarg)
{
	struct ptrace_sc_remote pscr;
	struct ptrace_lwpinfo pl;
	syscallarg_t a;
	lwpid_t tid;
	pid_t pid;
	int st, i, n, idp[2], verdict[2];

	ATF_REQUIRE_EQ(0, pipe(x16_pipe));
	ATF_REQUIRE_EQ(0, pipe(x16_start));
	ATF_REQUIRE_EQ(0, pipe(idp));
	ATF_REQUIRE_EQ(0, pipe(verdict));
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		pthread_t th;
		char c;

		if (no_dir_fds() != 0)
			_exit(200);
		for (i = 0; i < nthreads; i++)
			if (pthread_create(&th, NULL,
			    asleep ? x16_block : x16_yield, NULL) != 0)
				_exit(201);
		/* the sleepers' announcements: they are about to read */
		for (i = 0; asleep && i < nthreads; i++)
			if (read(x16_start[0], &c, 1) != 1)
				_exit(203);
		tid = pthread_getthreadid_np();
		if (write(idp[1], &tid, sizeof(tid)) != sizeof(tid))
			_exit(204);
		if (ptrace(PT_TRACE_ME, 0, NULL, 0) != 0)
			_exit(202);
		/* stop until the tracer says the state held ('d', done) */
		do {
			raise(SIGSTOP);
			if (read(verdict[0], &c, 1) != 1)
				_exit(205);
		} while (c == 'r');
		_exit(0);
	}
	x16_last_pid = pid;
	read_full(idp[0], &tid, sizeof(tid));
	for (;;) {
		ATF_REQUIRE_EQ(pid, waitpid(pid, &st, 0));
		ATF_REQUIRE(WIFSTOPPED(st) && WSTOPSIG(st) == SIGSTOP);
		memset(&pl, 0, sizeof(pl));
		ATF_REQUIRE_EQ(0, ptrace(PT_LWPINFO, pid, (caddr_t)&pl,
		    sizeof(pl)));
		ATF_REQUIRE_EQ_MSG(tid, pl.pl_lwpid, "the stop was reported by "
		    "lwp %d, not the main thread %d", pl.pl_lwpid, tid);
		n = x16_pipe_sleepers(pid);
		ATF_REQUIRE(n >= 0);
		if (!asleep) {
			ATF_REQUIRE_EQ_MSG(0, n, "%d siblings asleep in a pipe "
			    "read in the boundary case", n);
			break;
		}
		if (n == nthreads)
			break;
		/* one has not slept yet: let it, and stop again */
		ATF_REQUIRE_EQ(1, write(verdict[1], "r", 1));
		ATF_REQUIRE_EQ(0, ptrace(PT_CONTINUE, pid, (caddr_t)1, 0));
	}
	a = arg;
	memset(&pscr, 0, sizeof(pscr));
	pscr.pscr_syscall = sysno;
	pscr.pscr_nargs = 1;
	pscr.pscr_args = &a;
	*callok = ptrace(PT_SC_REMOTE, pid, (caddr_t)&pscr, sizeof(pscr)) == 0;
	*err = pscr.pscr_ret.sr_error;
	if (*callok) {
		ATF_REQUIRE_EQ(pid, waitpid(pid, &st, 0));
		ATF_REQUIRE(WIFSTOPPED(st));
		if (fn != NULL)
			fn(pid, fnarg);
	}
	ATF_REQUIRE_EQ(1, write(verdict[1], "d", 1));
	ATF_REQUIRE_EQ(0, ptrace(PT_DETACH, pid, (caddr_t)1, 0));
	(void)close(x16_pipe[1]);
	(void)close(x16_pipe[0]);
	(void)close(x16_start[0]);
	(void)close(x16_start[1]);
	(void)close(idp[0]);
	(void)close(idp[1]);
	(void)close(verdict[0]);
	(void)close(verdict[1]);
	return (waitexit(pid));
}

struct x16 {
	struct att	t;
	uint64_t	want;
};

static void
x16_check(pid_t pid, void *arg)
{
	struct x16 *x = arg;

	ATF_CHECK_EQ_MSG(x->want, ki_rdom_of(pid), "tracee's domain");
}

static void
x16_one(int nthreads, bool asleep)
{
	struct x16 x;
	bool ok;
	int err, rc, ro;

	mk_att(&x.t);
	ok = false;
	/* the tracee holds the descriptors it inherited: join a (deepens) */
	x.want = x.t.a.id;
	rc = remote_call(nthreads, asleep, SYS_rdom_join, x.t.a.fd, &ok, &err,
	    x16_check, &x);
	ATF_CHECK(ok);
	ATF_CHECK_EQ_MSG(0, err, "remote join: %s", strerror(err));
	ATF_CHECK_EQ(0, rc);
	/* a sibling domain of nothing it holds: EPERM only when comparable */
	ro = dup_limited(x.t.a.fd, CAP_RDOM_OBSERVE, 0);
	ATF_REQUIRE(ro >= 0);
	x.want = 1;
	rc = remote_call(nthreads, asleep, SYS_rdom_join, ro, &ok, &err,
	    x16_check, &x);
	ATF_CHECK(ok);
	ATF_CHECK_EQ_MSG(ENOTCAPABLE, err, "narrowed: %s", strerror(err));
	ATF_CHECK_EQ(0, rc);
	/* a descriptor the tracee does not hold */
	rc = remote_call(nthreads, asleep, SYS_rdom_join, 900, &ok, &err, NULL,
	    NULL);
	ATF_CHECK(ok);
	ATF_CHECK_EQ(EBADF, err);
	ATF_CHECK_EQ(0, rc);
}

MEMBER_TC(x16_remote_join_single);
ATF_TC_BODY(x16_remote_join_single, tc)
{

	x16_one(0, false);
}

MEMBER_TC(x16_remote_join_siblings_boundary);
ATF_TC_BODY(x16_remote_join_siblings_boundary, tc)
{

	x16_one(2, false);
}

/*
 * Siblings suspended directly from an interruptible sleep: the join must not
 * deadlock the debugger (it does not call thread_single).  This is the case
 * that a thread_single call would turn into a hang.
 */
MEMBER_TC(x16_remote_join_siblings_asleep);
ATF_TC_BODY(x16_remote_join_siblings_asleep, tc)
{

	x16_one(2, true);
}

/* PT_SC_REMOTE jail_attach into a bound jail: single, boundary siblings. */
static void
x21_one(int nthreads)
{
	struct x16 x;
	bool ok;
	int err, rc;

	mk_att(&x.t);
	x.want = x.t.b.id;
	rc = remote_call(nthreads, false, SYS_jail_attach, x.t.jid_b, &ok, &err,
	    x16_check, &x);
	ATF_CHECK(ok);
	ATF_CHECK_EQ_MSG(0, err, "remote jail_attach: %s", strerror(err));
	ATF_CHECK_EQ(0, rc);
	ATF_CHECK_EQ(0, members(x.t.b.fd));
	/* a failing remote attach (incomparable: it is not in s, so use a
	 * retired binding) does not leak the count */
	ATF_REQUIRE_EQ(0, retire(x.t.b.fd, x.t.b.id));
	x.want = 1;
	rc = remote_call(nthreads, false, SYS_jail_attach, x.t.jid_b, &ok, &err,
	    x16_check, &x);
	ATF_CHECK(ok);
	ATF_CHECK_EQ(ESTALE, err);
	ATF_CHECK_EQ(0, rc);
	ATF_CHECK_EQ(0, members(x.t.b.fd));
}

MEMBER_TC(x21_remote_attach_single);
ATF_TC_BODY(x21_remote_attach_single, tc)
{

	x21_one(0);
}

MEMBER_TC(x21_remote_attach_siblings_boundary);
ATF_TC_BODY(x21_remote_attach_siblings_boundary, tc)
{

	x21_one(2);
}

/* ----------------------------------------------------------------- X18 --- */

#define	RDOMEXEC	"/usr/sbin/rdomexec"

static int
sh(const char *fmt, ...)
{
	char cmd[1024];
	va_list ap;
	int r;

	char line[256], full[1100];
	FILE *f;

	va_start(ap, fmt);
	vsnprintf(cmd, sizeof(cmd), fmt, ap);
	va_end(ap);
	snprintf(full, sizeof(full), "(%s) 2>&1", cmd);
	f = popen(full, "r");
	if (f == NULL)
		return (-1);
	while (fgets(line, sizeof(line), f) != NULL)
		fprintf(stderr, "sh[%s]: %s", cmd, line);
	r = pclose(f);
	if (r == -1 || !WIFEXITED(r))
		return (-1);
	return (WEXITSTATUS(r));
}

#define	IS_DOMAIN_CMD "test $(ps -o rdom= -p $$ | tr -d \" \") = %ju"

MEMBER_TC(x18_rdomexec);
ATF_TC_BODY(x18_rdomexec, tc)
{
	struct dom a, b, slash, sib;
	int rfd, w;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	a = mkdom(rfd, "x18a");
	b = mkdom(a.fd, "b");
	sib = mkdom(a.fd, "sib");
	slash = mkdom(rfd, "x18/slash");
	/* -k, repeated: the command is a member */
	ATF_CHECK_EQ(0, sh(RDOMEXEC " -k x18a -k b /bin/sh -c '" IS_DOMAIN_CMD
	    "'", (uintmax_t)b.id));
	/* a key with a slash is one level */
	ATF_CHECK_EQ(0, sh(RDOMEXEC " -k x18/slash /bin/sh -c '" IS_DOMAIN_CMD
	    "'", (uintmax_t)slash.id));
	/* -f: the descriptor is held by the caller, closed before the exec */
	w = dup(b.fd);
	ATF_REQUIRE(w >= 0);
	ATF_REQUIRE(w < 100);
	ATF_CHECK_EQ(0, sh(RDOMEXEC " -f %d /bin/sh -c '" IS_DOMAIN_CMD
	    " && ! procstat -f $$ | grep -q rdom: '", w,
	    (uintmax_t)b.id));
	/* the command's own status; not found 127; not executable 126 */
	ATF_CHECK_EQ(7, sh(RDOMEXEC " -k x18a /bin/sh -c 'exit 7'"));
	ATF_CHECK_EQ(127, sh(RDOMEXEC " -k x18a /nonexistent/command"));
	ATF_CHECK_EQ(126, sh(RDOMEXEC " -k x18a /etc"));
	/* a join failure is 1: a sibling of the process's own domain */
	ATF_CHECK_EQ(1, sh(RDOMEXEC " -k x18a -k b " RDOMEXEC
	    " -k x18a -k sib true"));
	/* usage errors */
	ATF_CHECK_EQ(1, sh(RDOMEXEC " /bin/true"));
	ATF_CHECK_EQ(1, sh(RDOMEXEC " -k x18a -f 3 /bin/true"));
	/* an unknown key */
	ATF_CHECK_EQ(1, sh(RDOMEXEC " -k nonexistent /bin/true"));
	/* retired: ESTALE */
	ATF_REQUIRE_EQ(0, retire(sib.fd, sib.id));
	ATF_CHECK_EQ(1, sh(RDOMEXEC " -k x18a -k sib /bin/true"));
	/* sticky: a shell started this way cannot leave by joining another */
	ATF_CHECK_EQ(0, sh(RDOMEXEC " -k x18a -k b /bin/sh -c '"
	    RDOMEXEC " -k x18a /bin/true; " IS_DOMAIN_CMD "'",
	    (uintmax_t)b.id));
}

/* A jailed caller: -k is refused, -f works. */
MEMBER_TC(x18_rdomexec_jailed);
ATF_TC_BODY(x18_rdomexec_jailed, tc)
{
	struct dom a;
	pid_t pid;
	int rfd, jid;
	char cmd[256];

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	a = mkdom(rfd, "x18j");
	jid = make_jail("rm_a", -1);
	ATF_REQUIRE(jid > 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		int fd;

		if (no_dir_fds() != 0)
			_exit(200);
		fd = dup_limited(a.fd, CAP_RDOM_ATTACH, 0);
		if (fd < 0 || fd == 9 || dup2(fd, 9) != 9)
			_exit(201);
		if (jail_attach(jid) != 0)
			_exit(202);
		/* -k: RDOM_ROOT is refused to a jailed caller */
		snprintf(cmd, sizeof(cmd), "%s -k x18j /bin/true 2>/dev/null",
		    RDOMEXEC);
		if (system(cmd) == 0)
			_exit(203);
		snprintf(cmd, sizeof(cmd), "%s -f 9 /rescue/sh -c \'exit 0\' 1>&2", RDOMEXEC);
		if (system(cmd) != 0)
			_exit(204);
		_exit(0);
	}
	CHECK_EXIT(0, pid);
}

/* ----------------------------------------------------------------- X19 --- */

static int
hook_value(const char *kind, const char *hook)
{
	char name[128];
	int v;
	size_t len = sizeof(v);

	snprintf(name, sizeof(name), "security.mac.test_hooks.%s.%s", kind, hook);
	if (sysctlbyname(name, &v, &len, NULL, 0) != 0)
		return (-1);
	return (v);
}

static int
hook_set_deny(const char *hook, int v)
{
	char name[128];

	snprintf(name, sizeof(name), "security.mac.test_hooks.deny.%s", hook);
	return (sysctlbyname(name, NULL, NULL, &v, sizeof(v)));
}

static void *
x19_sibling(void *arg)
{
	int fd = *(int *)arg;
	char c;

	(void)read(fd, &c, 1);
	return (NULL);
}

MEMBER_TC(x19_mac_hook);
ATF_TC_BODY(x19_mac_hook, tc)
{
	struct att t;
	pid_t pid;
	int p[2], q[2], before, after;
	char c;

	mk_att(&t);
	if (hook_set_deny("rdom_check_join", 0) != 0)
		atf_tc_skip("KMOD_SKIPPED: mac_test_hooks is not loaded "
		    "(LOADER_EXTRA='mac_test_hooks_load=\"YES\"')");
	ATF_REQUIRE_EQ(0, pipe(p));
	ATF_REQUIRE_EQ(0, pipe(q));
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		pthread_t th;
		int sp[2];

		(void)close(p[1]);
		(void)close(q[0]);
		CKX(no_dir_fds() == 0);
		CKX(pipe(sp) == 0);
		/* multi-threaded: a denial must not leave it single-threaded */
		CKX(pthread_create(&th, NULL, x19_sibling, &sp[0]) == 0);
		(void)write(q[1], "x", 1);
		(void)read(p[0], &c, 1);	/* the parent denies now */
		before = hook_value("counter", "rdom_check_join");
		CKX(rdom_join(t.a.fd) == -1 && errno == EACCES);
		after = hook_value("counter", "rdom_check_join");
		CKX(after > before);
		CKX(ki_rdom_of(getpid()) == 1);
		CKX(members(t.a.fd) == 0);
		/* the sibling still runs: it can be woken and joined */
		CKX(write(sp[1], "x", 1) == 1);
		CKX(pthread_join(th, NULL) == 0);
		(void)write(q[1], "x", 1);	/* the denial was seen */
		(void)read(p[0], &c, 1);	/* the parent allows now */
		before = hook_value("counter", "rdom_check_join");
		CKX(rdom_join(t.a.fd) == 0);
		after = hook_value("counter", "rdom_check_join");
		CKX(after > before);
		/* a join that changes nothing does not consult the hook */
		before = hook_value("counter", "rdom_check_join");
		CKX(rdom_join(t.a.fd) == 0);
		CKX(hook_value("counter", "rdom_check_join") == before);
		/* nor does the deepening of a jail attach */
		CKX(jail_attach(t.jid_b) == 0);
		CKX(hook_value("counter", "rdom_check_join") == before);
		CKX(ki_rdom_of(getpid()) == t.b.id);
		_exit(0);
	}
	(void)close(p[0]);
	(void)close(q[1]);
	read_full(q[0], &c, 1);
	ATF_REQUIRE_EQ(0, hook_set_deny("rdom_check_join", EACCES));
	ATF_REQUIRE_EQ(1, write(p[1], "x", 1));
	/* the child says when its denied join is done */
	read_full(q[0], &c, 1);
	ATF_REQUIRE_EQ(0, hook_set_deny("rdom_check_join", 0));
	ATF_REQUIRE_EQ(1, write(p[1], "x", 1));
	CHECK_EXIT(0, pid);
	ATF_REQUIRE_EQ(0, hook_set_deny("rdom_check_join", 0));
}

/* ----------------------------------------------------------------- X17 --- */

/*
 * X17 (design 8, 9.2): every rdom_join(2) leaves a BSM record (AUE 43992)
 * with its descriptor argument, its errno, and on success the text
 * "rdom=<id>"; an injected PT_SC_REMOTE join is audited on the tracee's
 * thread, so its record carries the tracee's pid, not the debugger's
 * (review 3 F13).  The records come from the audit worker in commit order:
 * the case ends its read at a sentinel, a failed join of its own made after
 * the others, so a missing record fails the case instead of hanging it.
 */
#define	X17_MAX	16

struct x17rec {
	pid_t	pid;		/* subject */
	int	err;		/* errno from the return token, -1 none */
	bool	has_fd;
	u_int	fd;
	bool	has_text;
	char	text[64];
};

/*
 * Parse the whole 43992 records of buf[0..n) into r[]; stop at the
 * sentinel's.  A record cut by the end of the buffer (the audit pipe returns
 * partial records when the reader's buffer fills) is left for the next read:
 * the bytes consumed are returned.
 */
static size_t
x17_parse(u_char *buf, size_t n, struct x17rec *r, int *nr, pid_t sentinel,
    bool *done)
{
	tokenstr_t tok;
	struct x17rec cur;
	size_t off, end;
	int ev;
	bool ours;

	for (off = 0; off < n && !*done;) {
		/* the header's first five bytes hold the record's size */
		if (n - off < 5)
			return (off);
		end = off + (((size_t)buf[off + 1] << 24) |
		    ((size_t)buf[off + 2] << 16) | ((size_t)buf[off + 3] << 8) |
		    buf[off + 4]);
		if (end > n)
			return (off);
		if (au_fetch_tok(&tok, buf + off, n - off) != 0)
			return (n);	/* not a record: give up the bytes */
		switch (tok.id) {
		case AUT_HEADER32:
			ev = tok.tt.hdr32.e_type;
			end = off + tok.tt.hdr32.size;
			break;
		case AUT_HEADER32_EX:
			ev = tok.tt.hdr32_ex.e_type;
			end = off + tok.tt.hdr32_ex.size;
			break;
		case AUT_HEADER64:
			ev = tok.tt.hdr64.e_type;
			end = off + tok.tt.hdr64.size;
			break;
		case AUT_HEADER64_EX:
			ev = tok.tt.hdr64_ex.e_type;
			end = off + tok.tt.hdr64_ex.size;
			break;
		default:
			return (n);	/* not at a record boundary */
		}
		if (end > n || end <= off)
			return (n);
		ours = ev == AUE_RDOM_JOIN;
		memset(&cur, 0, sizeof(cur));
		cur.err = -1;
		for (off += tok.len; ours && off < end; off += tok.len) {
			if (au_fetch_tok(&tok, buf + off, end - off) != 0)
				break;
			switch (tok.id) {
			case AUT_SUBJECT32:
				cur.pid = tok.tt.subj32.pid;
				break;
			case AUT_SUBJECT64:
				cur.pid = tok.tt.subj64.pid;
				break;
			case AUT_SUBJECT32_EX:
				cur.pid = tok.tt.subj32_ex.pid;
				break;
			case AUT_SUBJECT64_EX:
				cur.pid = tok.tt.subj64_ex.pid;
				break;
			case AUT_ARG32:
				if (tok.tt.arg32.no == 1) {
					cur.has_fd = true;
					cur.fd = tok.tt.arg32.val;
				}
				break;
			case AUT_TEXT:
				cur.has_text = true;
				strlcpy(cur.text, tok.tt.text.text,
				    MIN(sizeof(cur.text),
				    (size_t)tok.tt.text.len + 1));
				break;
			case AUT_RETURN32:
				if (au_bsm_to_errno(tok.tt.ret32.status,
				    &cur.err) != 0)
					cur.err = -2;
				break;
			}
		}
		off = end;
		if (!ours)
			continue;
		if (cur.pid == sentinel) {
			*done = true;
			return (off);
		}
		if (*nr < X17_MAX)
			r[(*nr)++] = cur;
	}
	return (off);
}

/*
 * What x17_collect changes in the audit configuration is saved in the work
 * directory first, and put back at its end and by every case's cleanup, so a
 * case that fails half way leaves neither auditing on nor the class mapping.
 */
#define	X17_SAVED	"x17.saved"

struct x17saved {
	int		cond;
	au_class_t	class;
};

static void
x17_restore(void)
{
	struct au_evclass_map ec;
	struct x17saved sv;
	int fd;

	fd = open(X17_SAVED, O_RDONLY);
	if (fd < 0)
		return;
	if (read(fd, &sv, sizeof(sv)) == (ssize_t)sizeof(sv)) {
		ec.ec_number = AUE_RDOM_JOIN;
		ec.ec_class = sv.class;
		(void)auditon(A_SETCLASS, &ec, sizeof(ec));
		(void)auditon(A_SETCOND, &sv.cond, sizeof(sv.cond));
	}
	(void)close(fd);
	(void)unlink(X17_SAVED);
}

/*
 * Arm the audit pipe for AUE 43992 only, make the direct and the injected
 * joins, then the sentinel, and collect the records.  The direct child's pid
 * and the tracee's come back.
 */
static void
x17_collect(struct dom *d, struct x17rec *r, int *nr, pid_t *direct,
    pid_t *tracee)
{
	struct au_mask am = { 0x40000000, 0x40000000 };
	struct au_evclass_map ec;
	struct x17saved sv;
	static u_char buf[65536];
	u_int mode = AUDITPIPE_PRESELECT_MODE_LOCAL;
	int ap, cond, err, rc, sfd;
	size_t fill, used;
	ssize_t n;
	bool ok, done;

	ap = open("/dev/auditpipe", O_RDONLY);
	if (ap < 0)
		atf_tc_skip("DEFERRED_GUEST_SETUP: /dev/auditpipe is absent");
	/* no auditd in the guest: auditing is off until the trail is on, and
	 * the event has no class until one is set; both are saved first and
	 * restored at the end and by the cleanup (x17_restore) */
	ATF_REQUIRE_MSG(auditon(A_GETCOND, &sv.cond, sizeof(sv.cond)) == 0,
	    "A_GETCOND: %s", strerror(errno));
	ec.ec_number = AUE_RDOM_JOIN;
	ATF_REQUIRE_MSG(auditon(A_GETCLASS, &ec, sizeof(ec)) == 0,
	    "A_GETCLASS: %s", strerror(errno));
	sv.class = ec.ec_class;
	sfd = open(X17_SAVED, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	ATF_REQUIRE(sfd >= 0);
	ATF_REQUIRE_EQ((ssize_t)sizeof(sv), write(sfd, &sv, sizeof(sv)));
	ATF_REQUIRE_EQ(0, close(sfd));
	cond = AUC_AUDITING;
	ATF_REQUIRE_MSG(auditon(A_SETCOND, &cond, sizeof(cond)) == 0,
	    "A_SETCOND: %s", strerror(errno));
	ec.ec_number = AUE_RDOM_JOIN;
	ec.ec_class = 0x40000000;	/* a class nothing else has */
	ATF_REQUIRE_MSG(auditon(A_SETCLASS, &ec, sizeof(ec)) == 0,
	    "A_SETCLASS: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, ioctl(ap, AUDITPIPE_SET_PRESELECT_MODE, &mode));
	ATF_REQUIRE_EQ(0, ioctl(ap, AUDITPIPE_SET_PRESELECT_FLAGS, &am));
	ATF_REQUIRE_EQ(0, ioctl(ap, AUDITPIPE_SET_PRESELECT_NAFLAGS, &am));
	/* direct: a descriptor that is not a domain (EINVAL), then success */
	*direct = fork();
	ATF_REQUIRE(*direct >= 0);
	if (*direct == 0) {
		if (rdom_join(open("/dev/null", O_RDWR)) != -1 ||
		    errno != EINVAL)
			_exit(1);
		if (rdom_join(d->fd) != 0)
			_exit(2);
		_exit(0);
	}
	CHECK_EXIT(0, *direct);
	/* injected: success, then a descriptor the tracee does not hold */
	rc = remote_call(0, false, SYS_rdom_join, d->fd, &ok, &err, NULL, NULL);
	ATF_CHECK(ok);
	ATF_CHECK_EQ_MSG(0, err, "remote join: %s", strerror(err));
	ATF_CHECK_EQ(0, rc);
	*tracee = x16_last_pid;
	rc = remote_call(0, false, SYS_rdom_join, 900, &ok, &err, NULL, NULL);
	ATF_CHECK(ok);
	ATF_CHECK_EQ(EBADF, err);
	ATF_CHECK_EQ(0, rc);
	/* the sentinel: committed after every record above */
	ATF_REQUIRE(rdom_join(-1) == -1 && errno == EBADF);
	*nr = 0;
	done = false;
	fill = 0;
	while (!done) {
		ATF_REQUIRE_MSG(fill < sizeof(buf), "an audit record larger "
		    "than %zu bytes", sizeof(buf));
		/* a blocking read: the case's timeout is the only bound */
		n = read(ap, buf + fill, sizeof(buf) - fill);
		ATF_REQUIRE_MSG(n > 0, "audit pipe read: %s",
		    n < 0 ? strerror(errno) : "eof");
		fill += (size_t)n;
		used = x17_parse(buf, fill, r, nr, getpid(), &done);
		memmove(buf, buf + used, fill - used);
		fill -= used;
	}
	x17_restore();
	(void)close(ap);
}

/* The record of pid with errno err; NULL if none. */
static struct x17rec *
x17_find(struct x17rec *r, int nr, pid_t pid, int err)
{
	int i;

	for (i = 0; i < nr; i++)
		if (r[i].pid == pid && r[i].err == err)
			return (&r[i]);
	return (NULL);
}

static void
x17_check_one(struct x17rec *r, int nr, pid_t pid, int err, int fd,
    const char *want, const char *what)
{
	struct x17rec *x;

	x = x17_find(r, nr, pid, err);
	ATF_REQUIRE_MSG(x != NULL, "%s: no record for pid %d with errno %d",
	    what, pid, err);
	ATF_CHECK_MSG(x->has_fd, "%s: no fd argument", what);
	if (x->has_fd && fd >= 0)
		ATF_CHECK_EQ_MSG((u_int)fd, x->fd, "%s: fd argument", what);
	if (want != NULL)
		ATF_CHECK_MSG(x->has_text && strcmp(x->text, want) == 0,
		    "%s: text '%s', wanted '%s'", what,
		    x->has_text ? x->text : "(none)", want);
}

MEMBER_TC(x17_audit_record);
ATF_TC_BODY(x17_audit_record, tc)
{
	struct x17rec r[X17_MAX];
	struct dom d;
	char want[64];
	pid_t direct, tracee;
	int rfd, nr;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	d = mkdom(rfd, "x17");
	x17_collect(&d, r, &nr, &direct, &tracee);
	snprintf(want, sizeof(want), "rdom=%ju", (uintmax_t)d.id);
	x17_check_one(r, nr, direct, 0, d.fd, want, "direct join");
	x17_check_one(r, nr, direct, EINVAL, -1, NULL, "failed direct join");
	x17_check_one(r, nr, tracee, 0, d.fd, want, "injected join");
	x17_check_one(r, nr, tracee, EBADF, 900, NULL, "failed injected join");
}

/*
 * The red twin ("missing conversion"): RDOM_MMUT_JOIN_NO_AUDIT_ARGS drops the
 * descriptor and the text from every join's record.  The records still
 * arrive (and the sentinel ends the read), but the green checks' fd
 * argument and text are gone from all four.  The pid half (records under the
 * tracee's pid) has no red here: it is ptrace_syscallreq()'s audit on the
 * tracee's thread, upstream code outside the rdom files.
 */
MEMBER_TC(x17r_join_records_lack_arguments);
ATF_TC_BODY(x17r_join_records_lack_arguments, tc)
{
	struct x17rec r[X17_MAX];
	struct dom d;
	pid_t direct, tracee;
	int rfd, nr, i, found;

	need_mutate();
	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	d = mkdom(rfd, "x17r");
	ATF_REQUIRE_EQ(0, set_uint("debug.rdom.member_mutate",
	    RDOM_MMUT_JOIN_NO_AUDIT_ARGS));
	x17_collect(&d, r, &nr, &direct, &tracee);
	ATF_REQUIRE_EQ(0, set_uint("debug.rdom.member_mutate", 0));
	found = 0;
	for (i = 0; i < nr; i++) {
		if (r[i].pid != direct && r[i].pid != tracee)
			continue;
		found++;
		ATF_CHECK_MSG(!r[i].has_fd && !r[i].has_text, "pid %d errno "
		    "%d: the record still carries its arguments", r[i].pid,
		    r[i].err);
	}
	ATF_CHECK_EQ_MSG(4, found, "%d records of the four joins", found);
}

/* ----------------------------------------------------------------- list --- */

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, x1_fork_forms);
	ATF_TP_ADD_TC(tp, x1_failed_fork_leaves_count);
	ATF_TP_ADD_TC(tp, x2_exec_keeps_domain);
	ATF_TP_ADD_TC(tp, x2_multithreaded_exec);
	ATF_TP_ADD_TC(tp, x2_exec_script_and_fexecve);
	ATF_TP_ADD_TC(tp, x2_setid_exec);
	ATF_TP_ADD_TC(tp, x3_zombie_holds_until_reaped);
	ATF_TP_ADD_TC(tp, x3_orphan_reaped_by_reaper);
	ATF_TP_ADD_TC(tp, x3_pdfork_holds_until_close);
	ATF_TP_ADD_TC(tp, x4_join_matrix);
	ATF_TP_ADD_TC(tp, x6_join_with_forking_siblings);
	ATF_TP_ADD_TC(tp, x6_join_with_live_siblings);
	ATF_TP_ADD_TC(tp, x6r_join_leaves_process_single);
	ATF_TP_ADD_TC(tp, x4_retired_estale);
	ATF_TP_ADD_TC(tp, x4_retired_noop_succeeds);
	ATF_TP_ADD_TC(tp, x5_errno_order);
	ATF_TP_ADD_TC(tp, x5_capability_mode);
	ATF_TP_ADD_TC(tp, x5_jailed_caller);
	ATF_TP_ADD_TC(tp, x5_descriptor_passed_over_socket);
	ATF_TP_ADD_TC(tp, x7_attach_matrix);
	ATF_TP_ADD_TC(tp, x7_attach_incomparable_eperm);
	ATF_TP_ADD_TC(tp, x7_attach_retired_estale);
	ATF_TP_ADD_TC(tp, x8_fail_osd);
	ATF_TP_ADD_TC(tp, x8_fail_cpuset);
	ATF_TP_ADD_TC(tp, x8_fail_change_dir);
	ATF_TP_ADD_TC(tp, x8_open_directory_descriptor);
	ATF_TP_ADD_TC(tp, x8_mac_chroot_denied);
	ATF_TP_ADD_TC(tp, x8r_fail_osd_leaks);
	ATF_TP_ADD_TC(tp, x8r_fail_cpuset_leaks);
	ATF_TP_ADD_TC(tp, x8r_fail_change_dir_leaks);
	ATF_TP_ADD_TC(tp, x8r_open_directory_descriptor_leaks);
	ATF_TP_ADD_TC(tp, x8r_mac_chroot_denied_leaks);
	ATF_TP_ADD_TC(tp, x9_entry_paths);
	ATF_TP_ADD_TC(tp, x10_attach_pause_bind_and_retire);
	ATF_TP_ADD_TC(tp, x11_commit_mismatch_eagain);
	ATF_TP_ADD_TC(tp, x11_attach_then_join);
	ATF_TP_ADD_TC(tp, x11_join_then_attach);
	ATF_TP_ADD_TC(tp, x11r_unserialized_moves_up);
	ATF_TP_ADD_TC(tp, x12_last_reap_frees_retired);
	ATF_TP_ADD_TC(tp, x12_last_member_paused_before_lock);
	ATF_TP_ADD_TC(tp, x12r_release_unlocked_use_after_free);
	ATF_TP_ADD_TC(tp, x13_stress);
	ATF_TP_ADD_TC(tp, x14_kinfo_and_ps);
	ATF_TP_ADD_TC(tp, x15_no_domain_baseline);
	ATF_TP_ADD_TC(tp, x16_remote_join_single);
	ATF_TP_ADD_TC(tp, x16_remote_join_siblings_boundary);
	ATF_TP_ADD_TC(tp, x16_remote_join_siblings_asleep);
	ATF_TP_ADD_TC(tp, x17_audit_record);
	ATF_TP_ADD_TC(tp, x17r_join_records_lack_arguments);
	ATF_TP_ADD_TC(tp, x18_rdomexec);
	ATF_TP_ADD_TC(tp, x18_rdomexec_jailed);
	ATF_TP_ADD_TC(tp, x19_mac_hook);
	ATF_TP_ADD_TC(tp, x20_retired_domain_growth);
	ATF_TP_ADD_TC(tp, x21_remote_attach_single);
	ATF_TP_ADD_TC(tp, x21_remote_attach_siblings_boundary);

	return (atf_no_error());
}
