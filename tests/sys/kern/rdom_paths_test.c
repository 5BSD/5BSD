/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 */

/*
 * Pre-change pins for the paths slice E0b of rdom(4) edits (design
 * rdom-e0b-membership.md, section 9.1, P1-P4 and P7): fork, vfork, rfork,
 * posix_spawn and pdfork; reaping; exec; jail_attach(2) and its relatives;
 * and PT_SC_REMOTE jail_attach into a tracee.
 *
 * They use NO new interface, so they build and must be green on an
 * unmodified dev kernel (the "red before" proof for unchanged paths) and stay
 * green, byte for byte, on the branch after E0b.  P5 is the existing
 * kinfo_proc_layout_test, P6 is rdom_linux_pins_test.sh.  The case that is
 * expected to HANG on dev (siblings suspended directly from an interruptible
 * sleep) is NOT here: it is rdom_scremote_test.c, an explicit-run program.
 *
 * WARNING: RUN THESE ONLY IN A DISPOSABLE VM GUEST, NEVER ON A HOST.  They
 * create jails, restrict a jail's cpuset, fork thousands of processes, and
 * bind a dq(4) exec guard queue.  No jail or other state survives a case.
 *
 * Every attach case closes all directory descriptors first: with a directory
 * descriptor open, jail_attach(2) fails with EPERM at pwd_chroot_chdir
 * (chroot_refuse_vdir_fds), which hides the stimulus.
 *
 * Run recipe (vm-provider.sh; the stage's kernel is GENERIC-TEST, plane on):
 *
 *	LOADER_EXTRA='mac_test_hooks_load="YES"
 *	linux64_load="YES"
 *	debug.dq.unverified_open="1"'
 *
 * with KERNEL_TIER=test.  The plane refuses a late kldload, so the modules
 * are preloaded; linux64 is for rdom_linux_pins_test.sh (P6) and
 * debug.dq.unverified_open=1 is the dq(4) test access that
 * jail_attach_osd_eperm needs to bind an exec guard as root.  Without that
 * line the case skips with DEFERRED_KNOB_TIER (counted, not a pass), and
 * sys/dq/dq_jail_test fails.  Use the SAME LOADER_EXTRA on both sides of a
 * pair.
 *
 * Not claimed, by the rule that a pin that cannot be made to hit its
 * stimulus on an unmodified dev kernel is listed and not pinned:
 *
 *  - EPERM from the dq checks of do_jail_attach (dqres_jail_entry_check):
 *    they need a dq supervision binding on the process, a setup of dq(4)'s
 *    own; sys/dq/dq_jail_test (jte2_refusals and the jte cases) pins them and
 *    runs in the same PRE and POST suite list.
 *  - The queue-owner OSD method (dq_queue_owner_jail_attach): it records
 *    the owner's jail and always returns 0, so it never refuses an attach;
 *    its effect is pinned by dq_jail_test (jtd and jte cases).
 *  - The change_dir and cpuset_setproc_update_set exits of do_jail_attach
 *    (root changes cannot provoke them, section 9.1 of the E0b design).
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/cpuset.h>
#include <sys/event.h>
#include <sys/jail.h>
#include <sys/mount.h>
#include <sys/procdesc.h>
#include <sys/procctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <dev/dq/dq.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <pthread.h>
#include <pthread_np.h>
#include <sched.h>
#include <signal.h>
#include <spawn.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern char **environ;

#define	NOBODY	65534

/* ------------------------------------------------------------ helpers --- */

/* Wait for pid; the exit status, or 1000 + signal number, or -1. */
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

/* A check on a child's exit status that says what the status was. */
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

/*
 * The jail id of a process as the CALLER sees it (ki_jid): 0 outside a jail;
 * -1 on error.  The id is relative to the viewer, so a process inside a jail
 * sees its own jail as 0 (dev's behaviour, found by this test); the value is
 * meaningful when read from outside.
 */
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
my_jid(void)
{

	return (jid_of(getpid()));
}

static int jailed_sysctl(void);

/* Inside a jail: security.jail.jailed is 1 (the id itself is read outside). */
static int
check_in_jail(int jid __unused, const char *what)
{
	int v;

	v = jailed_sysctl();
	if (v != 1) {
		fprintf(stderr, "%s: security.jail.jailed %d (wanted 1), "
		    "errno %s\n", what, v, strerror(errno));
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

/* A persistent jail with path=/ and the caller's cpuset left alone. */
static int
make_jail(const char *name)
{
	int jid;

	jid = jail_setv(JAIL_CREATE, "name", name, "path", "/", "persist",
	    NULL, NULL);
	ATF_REQUIRE_MSG(jid > 0, "jail_setv(%s): %s", name, jail_errmsg);
	return (jid);
}

static void
drop_jail(const char *name)
{
	int jid;

	jid = jail_getid(name);
	if (jid > 0)
		(void)jail_remove(jid);
}

/*
 * Close every directory descriptor above stderr and check that none is
 * left (a directory descriptor at 0-2 cannot be closed here: -1)
 * (chroot_refuse_vdir_fds counts every VDIR descriptor).  Other descriptors,
 * such as a pipe the case reports through, stay open.  Returns 0 if the
 * process now holds no directory descriptor.
 */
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
cpuset_ncpus(void)
{
	cpuset_t m;
	int i, n;

	if (cpuset_getaffinity(CPU_LEVEL_CPUSET, CPU_WHICH_PID, -1,
	    sizeof(m), &m) != 0)
		return (-1);
	n = 0;
	for (i = 0; i < CPU_SETSIZE; i++)
		if (CPU_ISSET(i, &m))
			n++;
	return (n);
}

static bool
cpuset_equal(const cpuset_t *a, const cpuset_t *b)
{

	return (memcmp(a, b, sizeof(*a)) == 0);
}

/*
 * What a failed attach must leave alone: the root directory, the working
 * directory and the credential (the cpuset is the one thing dev changes, and
 * is checked by the cases that pin that).
 */
struct pstate {
	char	cwd[PATH_MAX];
	dev_t	rdev;
	ino_t	rino;
	uid_t	uid, euid;
	gid_t	gid, egid;
	int	ngroups;
	gid_t	groups[NGROUPS_MAX + 1];
};

static int
pstate_take(struct pstate *ps)
{
	struct stat sb;

	memset(ps, 0, sizeof(*ps));
	if (getcwd(ps->cwd, sizeof(ps->cwd)) == NULL)
		return (-1);
	if (stat("/", &sb) != 0)
		return (-1);
	ps->rdev = sb.st_dev;
	ps->rino = sb.st_ino;
	ps->uid = getuid();
	ps->euid = geteuid();
	ps->gid = getgid();
	ps->egid = getegid();
	ps->ngroups = getgroups(NGROUPS_MAX + 1, ps->groups);
	return (ps->ngroups < 0 ? -1 : 0);
}

static bool
pstate_same(const struct pstate *a, const struct pstate *b)
{

	return (strcmp(a->cwd, b->cwd) == 0 && a->rdev == b->rdev &&
	    a->rino == b->rino && a->uid == b->uid && a->euid == b->euid &&
	    a->gid == b->gid && a->egid == b->egid &&
	    a->ngroups == b->ngroups && a->ngroups >= 0 &&
	    memcmp(a->groups, b->groups,
	    a->ngroups * sizeof(a->groups[0])) == 0);
}

/* A jail descriptor (not owning) for the named jail, for jail_attach_jd(2). */
static int
get_jaildesc(const char *name)
{
	struct iovec iov[4];
	char namebuf[MAXHOSTNAMELEN];
	int desc, jid, n;

	strlcpy(namebuf, name, sizeof(namebuf));
	desc = -1;
	n = 0;
	iov[n].iov_base = __DECONST(void *, "name");
	iov[n++].iov_len = strlen("name") + 1;
	iov[n].iov_base = namebuf;
	iov[n++].iov_len = sizeof(namebuf);
	iov[n].iov_base = __DECONST(void *, "desc");
	iov[n++].iov_len = strlen("desc") + 1;
	iov[n].iov_base = &desc;
	iov[n++].iov_len = sizeof(desc);
	jid = jail_get(iov, n, JAIL_GET_DESC);
	ATF_REQUIRE_MSG(jid >= 0, "jail_get(JAIL_GET_DESC): %s",
	    strerror(errno));
	return (desc);
}

/* ------------------------------------------------------- P1 fork family --- */

static volatile int shared_flag;

static int
rfork_thread_fn(void *arg __unused)
{

	shared_flag = 31;
	return (17);
}

ATF_TC_WITHOUT_HEAD(fork_plain);
ATF_TC_BODY(fork_plain, tc)
{
	pid_t pid, ppid, pgrp;

	ppid = getpid();
	pgrp = getpgrp();
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0)
		_exit(getppid() == ppid && getpgrp() == pgrp ? 11 : 12);
	CHECK_EXIT(11, pid);
}

ATF_TC_WITHOUT_HEAD(vfork_shares_memory);
ATF_TC_BODY(vfork_shares_memory, tc)
{
	pid_t pid;

	/* the parent resumes after the child exits, memory shared */
	shared_flag = 0;
	pid = vfork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		shared_flag = 21;
		_exit(13);
	}
	ATF_CHECK_EQ(21, shared_flag);
	CHECK_EXIT(13, pid);
}

ATF_TC_WITHOUT_HEAD(rfork_fdg_and_cfdg);
ATF_TC_BODY(rfork_fdg_and_cfdg, tc)
{
	pid_t pid, ppid;

	ppid = getpid();
	/* rfork(RFPROC|RFFDG) is fork */
	pid = rfork(RFPROC | RFFDG);
	ATF_REQUIRE(pid != -1);
	if (pid == 0)
		_exit(getppid() == ppid ? 11 : 12);
	CHECK_EXIT(11, pid);

	/* RFCFDG: the child starts with an empty descriptor table */
	ATF_REQUIRE(fcntl(0, F_GETFD) != -1);
	pid = rfork(RFPROC | RFCFDG);
	ATF_REQUIRE(pid != -1);
	if (pid == 0)
		_exit(fcntl(0, F_GETFD) == -1 && errno == EBADF ? 14 : 15);
	CHECK_EXIT(14, pid);
}

ATF_TC_WITHOUT_HEAD(rfork_nowait);
ATF_TC_BODY(rfork_nowait, tc)
{
	pid_t pid;
	int p[2], st;

	/* RFNOWAIT: the child is not ours to wait for, even while it lives */
	ATF_REQUIRE_EQ(0, pipe(p));
	pid = rfork(RFPROC | RFFDG | RFNOWAIT);
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		char c;

		(void)read(p[0], &c, 1);
		_exit(0);
	}
	ATF_CHECK_EQ(-1, waitpid(pid, &st, WNOHANG));
	ATF_CHECK_EQ(ECHILD, errno);
	ATF_CHECK_EQ(0, kill(pid, 0));
	ATF_REQUIRE_EQ(1, write(p[1], "x", 1));
	(void)close(p[0]);
	(void)close(p[1]);
}

ATF_TC_WITHOUT_HEAD(rfork_flags_refused);
ATF_TC_BODY(rfork_flags_refused, tc)
{
	pid_t pid;

	/* RFSTOPPED is kernel-only: EINVAL, no child */
	pid = rfork(RFPROC | RFFDG | RFSTOPPED);
	ATF_CHECK_EQ(-1, pid);
	ATF_CHECK_EQ(EINVAL, errno);
	if (pid == 0)
		_exit(15);

	/*
	 * RFPPWAIT is the bit RFSPAWN: combined with other flags rfork refuses
	 * it ("RFSPAWN must be the only flag", EINVAL, no child).
	 */
	pid = rfork(RFPROC | RFFDG | RFPPWAIT);
	ATF_CHECK_EQ(-1, pid);
	ATF_CHECK_EQ(EINVAL, errno);
	if (pid == 0)
		_exit(16);
}

static int
rfork_spawn_fn(void *arg __unused)
{

	shared_flag = 41;
	return (16);
}

ATF_TC_WITHOUT_HEAD(rfork_spawn_is_vfork);
ATF_TC_BODY(rfork_spawn_is_vfork, tc)
{
	char *stack;
	pid_t pid;
	int st;
	const size_t stacksz = 256 * 1024;

	/*
	 * RFSPAWN alone is vfork semantics: the child shares memory and the
	 * parent resumes when the child exits.  The child runs on a stack of
	 * its own (rfork_thread): a raw rfork(RFSPAWN) shares the parent's
	 * stack, where the child's call to _exit overwrites the return address
	 * the parent returns through.
	 */
	stack = malloc(stacksz);
	ATF_REQUIRE(stack != NULL);
	shared_flag = 0;
	pid = rfork_thread(RFSPAWN, stack + stacksz, rfork_spawn_fn, NULL);
	ATF_REQUIRE_MSG(pid != -1, "rfork(RFSPAWN): %s", strerror(errno));
	ATF_CHECK_EQ(41, shared_flag);
	ATF_CHECK_EQ(pid, waitpid(pid, &st, WNOHANG));
	ATF_CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 16);
	free(stack);
}

ATF_TC_WITHOUT_HEAD(rfork_thread_shares_memory);
ATF_TC_BODY(rfork_thread_shares_memory, tc)
{
	char *stack;
	pid_t pid;
	const size_t stacksz = 256 * 1024;

	/* RFMEM through rfork_thread: the child shares memory */
	stack = malloc(stacksz);
	ATF_REQUIRE(stack != NULL);
	shared_flag = 0;
	pid = rfork_thread(RFPROC | RFMEM | RFFDG, stack + stacksz,
	    rfork_thread_fn, NULL);
	ATF_REQUIRE(pid != -1);
	CHECK_EXIT(17, pid);
	ATF_CHECK_EQ(31, shared_flag);
	free(stack);
}

ATF_TC_WITHOUT_HEAD(posix_spawn_basic);
ATF_TC_BODY(posix_spawn_basic, tc)
{
	char *argv[] = { __DECONST(char *, "sh"), __DECONST(char *, "-c"),
	    __DECONST(char *, "exit 17"), NULL };
	pid_t pid;

	/* posix_spawn (RFSPAWN underneath) */
	ATF_REQUIRE_EQ(0, posix_spawn(&pid, "/bin/sh", NULL, NULL, argv,
	    environ));
	CHECK_EXIT(17, pid);
}

ATF_TC(fork_eagain_leaves_nothing);
ATF_TC_HEAD(fork_eagain_leaves_nothing, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(fork_eagain_leaves_nothing, tc)
{
	struct rlimit rl;
	pid_t pid;
	int p[2], st;

	ATF_REQUIRE_EQ(0, pipe(p));
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		int r;

		/* RLIMIT_NPROC does not apply to root: become nobody */
		rl.rlim_cur = rl.rlim_max = 1;
		if (setrlimit(RLIMIT_NPROC, &rl) != 0)
			_exit(2);
		if (setgid(NOBODY) != 0 || setuid(NOBODY) != 0)
			_exit(3);
		r = fork();
		if (r == 0)
			_exit(0);
		if (r > 0) {
			(void)waitpid(r, &st, 0);
			_exit(4);
		}
		/* No child exists: waiting finds none. */
		if (errno != EAGAIN)
			_exit(5);
		if (waitpid(-1, &st, WNOHANG) != -1 || errno != ECHILD)
			_exit(6);
		(void)write(p[1], "k", 1);
		_exit(0);
	}
	CHECK_EXIT(0, pid);
	(void)close(p[1]);
	{
		char c;

		ATF_CHECK_EQ(1, read(p[0], &c, 1));
	}
	(void)close(p[0]);
}

/* ------------------------------------------------------------- pdfork --- */

static int
wait_procdesc_exit(int fd)
{
	struct kevent kev;
	int kq;

	kq = kqueue();
	ATF_REQUIRE(kq != -1);
	EV_SET(&kev, fd, EVFILT_PROCDESC, EV_ADD | EV_ONESHOT, NOTE_EXIT, 0,
	    NULL);
	ATF_REQUIRE_EQ(1, kevent(kq, &kev, 1, &kev, 1, NULL));
	(void)close(kq);
	return (0);
}

ATF_TC_WITHOUT_HEAD(pdfork_default_reaps_by_waitpid);
ATF_TC_BODY(pdfork_default_reaps_by_waitpid, tc)
{
	siginfo_t si;
	pid_t pid, got;
	int fd, st;

	pid = pdfork(&fd, 0);
	ATF_REQUIRE(pid != -1);
	if (pid == 0)
		_exit(5);
	ATF_REQUIRE_EQ(0, pdgetpid(fd, &got));
	ATF_CHECK_EQ(pid, got);
	wait_procdesc_exit(fd);
	/* pdwait does not reap and answers the same every time */
	for (int i = 0; i < 2; i++) {
		st = 0;
		memset(&si, 0, sizeof(si));
		ATF_REQUIRE_EQ_MSG(0, pdwait(fd, &st, WEXITED, NULL, &si),
		    "pdwait: %s", strerror(errno));
		ATF_CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 5);
	}
	/* The zombie is still there for waitpid, then gone. */
	CHECK_EXIT(5, pid);
	ATF_CHECK_EQ(-1, waitpid(pid, &st, WNOHANG));
	ATF_CHECK_EQ(ECHILD, errno);
	(void)close(fd);
}

ATF_TC_WITHOUT_HEAD(pdfork_nowaitpid_reaps_at_close);
ATF_TC_BODY(pdfork_nowaitpid_reaps_at_close, tc)
{
	pid_t pid;
	int fd, st;

	pid = pdfork(&fd, PD_NOWAITPID);
	ATF_REQUIRE(pid != -1);
	if (pid == 0)
		_exit(6);
	wait_procdesc_exit(fd);
	st = 0;
	ATF_REQUIRE_EQ(0, pdwait(fd, &st, WEXITED, NULL, NULL));
	ATF_CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 6);
	/* waitpid cannot obtain the status ... */
	ATF_CHECK_EQ(-1, waitpid(pid, &st, WNOHANG));
	ATF_CHECK_EQ(ECHILD, errno);
	/* ... and the last close reaps the zombie. */
	ATF_REQUIRE_EQ(0, close(fd));
	ATF_CHECK_EQ(-1, kill(pid, 0));
	ATF_CHECK_EQ(ESRCH, errno);
}

ATF_TC_WITHOUT_HEAD(pdfork_close_kills_unless_daemon);
ATF_TC_BODY(pdfork_close_kills_unless_daemon, tc)
{
	pid_t pid;
	int fd, p[2], st;
	char c;

	/* default: closing the descriptor kills the child */
	ATF_REQUIRE_EQ(0, pipe(p));
	pid = pdfork(&fd, 0);
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		(void)read(p[0], &c, 1);
		_exit(0);
	}
	ATF_REQUIRE_EQ(0, close(fd));
	ATF_REQUIRE_EQ(pid, waitpid(pid, &st, 0));
	ATF_CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL);

	/* PD_DAEMON: the child survives the close */
	pid = pdfork(&fd, PD_DAEMON);
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		(void)read(p[0], &c, 1);
		_exit(7);
	}
	ATF_REQUIRE_EQ(0, close(fd));
	ATF_CHECK_EQ(0, kill(pid, 0));
	ATF_REQUIRE_EQ(1, write(p[1], "x", 1));
	CHECK_EXIT(7, pid);
	(void)close(p[0]);
	(void)close(p[1]);
}

/* ------------------------------------------------------------ P2 reap --- */

ATF_TC_WITHOUT_HEAD(reap_wait_forms);
ATF_TC_BODY(reap_wait_forms, tc)
{
	siginfo_t si;
	pid_t pid;
	int st;

	/* ordinary */
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0)
		_exit(3);
	CHECK_EXIT(3, pid);
	ATF_CHECK_EQ(-1, waitpid(pid, &st, WNOHANG));
	ATF_CHECK_EQ(ECHILD, errno);

	/* WNOWAIT leaves the zombie; a later wait reaps it */
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0)
		_exit(4);
	for (int i = 0; i < 2; i++) {
		memset(&si, 0, sizeof(si));
		ATF_REQUIRE_EQ(0, waitid(P_PID, pid, &si, WEXITED | WNOWAIT));
		ATF_CHECK_EQ(pid, si.si_pid);
		ATF_CHECK_EQ(CLD_EXITED, si.si_code);
		ATF_CHECK_EQ(4, si.si_status);
	}
	CHECK_EXIT(4, pid);
	ATF_CHECK_EQ(-1, waitpid(pid, &st, WNOHANG));
	ATF_CHECK_EQ(ECHILD, errno);
}

ATF_TC_WITHOUT_HEAD(reap_nocldwait);
ATF_TC_BODY(reap_nocldwait, tc)
{
	struct sigaction sa, old;
	pid_t pid;
	int p[2], st;
	char c;

	/* a child of a child, so that the test's own wait state is clean */
	ATF_REQUIRE_EQ(0, pipe(p));
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		memset(&sa, 0, sizeof(sa));
		sa.sa_handler = SIG_IGN;
		if (sigaction(SIGCHLD, &sa, &old) != 0)
			_exit(2);
		pid = fork();
		if (pid == -1)
			_exit(3);
		if (pid == 0)
			_exit(0);
		/* the child is reaped by exit: wait finds none */
		if (waitpid(-1, &st, 0) != -1 || errno != ECHILD)
			_exit(4);
		(void)write(p[1], "k", 1);
		_exit(0);
	}
	CHECK_EXIT(0, pid);
	ATF_CHECK_EQ(1, read(p[0], &c, 1));
	(void)close(p[0]);
	(void)close(p[1]);
}

ATF_TC_WITHOUT_HEAD(reap_orphan_to_reaper);
ATF_TC_BODY(reap_orphan_to_reaper, tc)
{
	struct kinfo_proc kp;
	size_t len;
	pid_t c, g, pid;
	int mib[4], p[2], q[2];
	char ch;

	/* Do it in a child so the reaper status is not left on the test. */
	ATF_REQUIRE_EQ(0, pipe(p));
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		int r;

		if (procctl(P_PID, getpid(), PROC_REAP_ACQUIRE, NULL) != 0)
			_exit(2);
		if (pipe(q) != 0)
			_exit(3);
		c = fork();
		if (c == -1)
			_exit(4);
		if (c == 0) {
			g = fork();
			if (g == -1)
				_exit(5);
			if (g == 0) {
				(void)read(q[0], &ch, 1);
				_exit(9);
			}
			(void)write(p[1], &g, sizeof(g));
			_exit(0);
		}
		if (waitpid(c, &r, 0) != c)
			_exit(6);
		read_full(p[0], &g, sizeof(g));
		/* the orphan is ours now: its parent is the reaper */
		mib[0] = CTL_KERN;
		mib[1] = KERN_PROC;
		mib[2] = KERN_PROC_PID;
		mib[3] = g;
		len = sizeof(kp);
		if (sysctl(mib, 4, &kp, &len, NULL, 0) != 0)
			_exit(7);
		if (kp.ki_ppid != getpid())
			_exit(8);
		(void)write(q[1], "x", 1);
		if (waitpid(g, &r, 0) != g || !WIFEXITED(r) ||
		    WEXITSTATUS(r) != 9)
			_exit(10);
		_exit(0);
	}
	CHECK_EXIT(0, pid);
	(void)close(p[0]);
	(void)close(p[1]);
}

/*
 * ptrace hand-back: a tracer that is not the parent reaps the exit first; the
 * real parent still gets the exit afterwards.
 */
ATF_TC_WITHOUT_HEAD(reap_ptrace_handback);
ATF_TC_BODY(reap_ptrace_handback, tc)
{
	pid_t c, t;
	int cp[2], tp[2], st;
	char ch;

	ATF_REQUIRE_EQ(0, pipe(cp));
	ATF_REQUIRE_EQ(0, pipe(tp));
	c = fork();
	ATF_REQUIRE(c != -1);
	if (c == 0) {
		(void)read(cp[0], &ch, 1);
		_exit(0);
	}
	t = fork();
	ATF_REQUIRE(t != -1);
	if (t == 0) {
		int s;

		if (ptrace(PT_ATTACH, c, NULL, 0) != 0)
			_exit(2);
		if (waitpid(c, &s, 0) != c || !WIFSTOPPED(s))
			_exit(3);
		if (ptrace(PT_CONTINUE, c, (caddr_t)1, 0) != 0)
			_exit(4);
		(void)write(tp[1], "r", 1);
		/* the tracer reaps the exit first */
		if (waitpid(c, &s, 0) != c || !WIFEXITED(s) ||
		    WEXITSTATUS(s) != 0)
			_exit(5);
		_exit(0);
	}
	ATF_REQUIRE_EQ(1, read(tp[0], &ch, 1));
	ATF_REQUIRE_EQ(1, write(cp[1], "x", 1));
	CHECK_EXIT(0, t);
	/* handed back to the real parent */
	ATF_REQUIRE_EQ(c, waitpid(c, &st, 0));
	ATF_CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
	(void)close(cp[0]);
	(void)close(cp[1]);
	(void)close(tp[0]);
	(void)close(tp[1]);
}

/* ------------------------------------------------------------ P3 exec --- */

ATF_TC_WITHOUT_HEAD(exec_script_and_fexecve);
ATF_TC_BODY(exec_script_and_fexecve, tc)
{
	char *argv[] = { __DECONST(char *, "sh"), __DECONST(char *, "-c"),
	    __DECONST(char *, "exit 24"), NULL };
	pid_t pid;
	int fd;

	/* a script keeps the pid and runs through its interpreter */
	ATF_REQUIRE_EQ(0, system("printf '#!/bin/sh\\nexit 23\\n' > scr && "
	    "chmod 755 scr"));
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		char *a[] = { __DECONST(char *, "./scr"), NULL };

		execve("./scr", a, environ);
		_exit(99);
	}
	CHECK_EXIT(23, pid);

	/* fexecve */
	fd = open("/bin/sh", O_RDONLY | O_EXEC);
	if (fd == -1)
		fd = open("/bin/sh", O_RDONLY);
	ATF_REQUIRE(fd != -1);
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		fexecve(fd, argv, environ);
		_exit(99);
	}
	CHECK_EXIT(24, pid);
	(void)close(fd);
}

ATF_TC(exec_setid);
ATF_TC_HEAD(exec_setid, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(exec_setid, tc)
{
	struct statfs sf;
	char dir[] = "/tmp/rdompathsXXXXXX";
	char buf[64], path[128], cmd[256];
	pid_t pid;
	int p[2], status;
	ssize_t n;

	ATF_REQUIRE(mkdtemp(dir) != NULL);
	ATF_REQUIRE_EQ(0, chmod(dir, 0755));
	ATF_REQUIRE_EQ(0, statfs(dir, &sf));
	if (sf.f_flags & MNT_NOSUID)
		atf_tc_skip("/tmp is mounted nosuid");
	snprintf(path, sizeof(path), "%s/id", dir);
	snprintf(cmd, sizeof(cmd), "cp /usr/bin/id %s", path);
	ATF_REQUIRE_EQ(0, system(cmd));
	ATF_REQUIRE_EQ(0, chown(path, NOBODY, NOBODY));
	ATF_REQUIRE_EQ(0, chmod(path, 04755));

	ATF_REQUIRE_EQ(0, pipe(p));
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		char *a1[] = { path, __DECONST(char *, "-u"), NULL };

		(void)dup2(p[1], 1);
		(void)close(p[0]);
		(void)close(p[1]);
		if (setresgid(1, 1, 1) != 0 || setresuid(1, 1, 1) != 0)
			_exit(2);
		execve(path, a1, environ);
		_exit(99);
	}
	(void)close(p[1]);
	memset(buf, 0, sizeof(buf));
	n = read(p[0], buf, sizeof(buf) - 1);
	(void)close(p[0]);
	status = waitexit(pid);
	(void)unlink(path);
	(void)rmdir(dir);
	ATF_CHECK_EQ(0, status);
	ATF_REQUIRE(n > 0);
	/* the set-id exec made the effective uid the file owner's */
	ATF_CHECK_STREQ("65534\n", buf);
}

ATF_TC(exec_capmode);
ATF_TC_HEAD(exec_capmode, tc)
{
	/* a static shell: rtld cannot open libraries in capability mode */
	atf_tc_set_md_var(tc, "require.files", "/rescue/sh");
}
ATF_TC_BODY(exec_capmode, tc)
{
	char *argv[] = { __DECONST(char *, "sh"), __DECONST(char *, "-c"),
	    __DECONST(char *, "exit 25"), NULL };
	cap_rights_t rights;
	pid_t pid;
	int fd;

	/* a static shell: rtld cannot open libraries in capability mode */
	fd = open("/rescue/sh", O_RDONLY);
	ATF_REQUIRE_MSG(fd != -1, "/rescue/sh: %s", strerror(errno));
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		cap_rights_init(&rights, CAP_FEXECVE, CAP_READ, CAP_SEEK,
		    CAP_MMAP_RX);
		if (cap_rights_limit(fd, &rights) != 0)
			_exit(2);
		if (cap_enter() != 0)
			_exit(3);
		fexecve(fd, argv, environ);
		_exit(99);
	}
	CHECK_EXIT(25, pid);
	(void)close(fd);
}

static atomic_int mt_exec_started;

static void *
mt_exec_forker(void *arg __unused)
{
	pid_t pid;
	int st;

	atomic_store(&mt_exec_started, 1);
	for (;;) {
		pid = fork();
		if (pid == 0)
			_exit(0);
		if (pid > 0)
			(void)waitpid(pid, &st, 0);
	}
	return (NULL);
}

ATF_TC_WITHOUT_HEAD(exec_multithreaded);
ATF_TC_BODY(exec_multithreaded, tc)
{
	pid_t pid;

	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		pthread_t th;
		char *argv[] = { __DECONST(char *, "sh"),
		    __DECONST(char *, "-c"), __DECONST(char *, "exit 26"),
		    NULL };

		if (pthread_create(&th, NULL, mt_exec_forker, NULL) != 0)
			_exit(2);
		while (atomic_load(&mt_exec_started) == 0)
			sched_yield();
		/* exec's thread_single wins against the sibling's fork */
		execve("/bin/sh", argv, environ);
		_exit(99);
	}
	CHECK_EXIT(26, pid);
}

/* ------------------------------------------------------ P4 jail attach --- */

#define	J4	"rdom_p4"

ATF_TC_WITH_CLEANUP(jail_attach_errors);
ATF_TC_HEAD(jail_attach_errors, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(jail_attach_errors, tc)
{
	pid_t pid;
	int jid;

	jid = make_jail(J4);

	/* an unprivileged caller: EPERM */
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		if (no_dir_fds() != 0)
			_exit(2);
		if (setgid(NOBODY) != 0 || setuid(NOBODY) != 0)
			_exit(3);
		if (jail_attach(jid) != -1)
			_exit(4);
		_exit(errno == EPERM ? 0 : 5);
	}
	CHECK_EXIT(0, pid);

	/* a jail that never existed */
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		if (no_dir_fds() != 0)
			_exit(2);
		if (jail_attach(999999) != -1)
			_exit(4);
		_exit(errno == EINVAL ? 0 : 5);
	}
	CHECK_EXIT(0, pid);

	/* a jail that has been removed */
	ATF_REQUIRE_EQ(0, jail_remove(jid));
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		if (no_dir_fds() != 0)
			_exit(2);
		if (jail_attach(jid) != -1)
			_exit(4);
		_exit(errno == EINVAL ? 0 : 5);
	}
	CHECK_EXIT(0, pid);
}
ATF_TC_CLEANUP(jail_attach_errors, tc)
{

	drop_jail(J4);
}

/*
 * One attach form in a child.  The child attaches, checks security.jail.jailed
 * from inside, tells the parent which jail it believes it joined and waits;
 * the parent reads ki_jid from outside (the viewer-relative id is the jail's
 * own id there) and releases the child.  Returns the child's exit status.
 */
static int
attach_form(int form, int jid, const char *sjid, int jd, int *seen,
    int *want)
{
	pid_t pid;
	int dn[2], r, up[2];
	char c;

	ATF_REQUIRE_EQ(0, pipe(up));
	ATF_REQUIRE_EQ(0, pipe(dn));
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		if (no_dir_fds() != 0)
			_exit(2);
		if (my_jid() != 0 || jailed_sysctl() != 0)
			_exit(3);
		switch (form) {
		case 0:
			if (jail_attach(jid) != 0)
				_exit(4);
			r = jid;
			break;
		case 3:
			/* jail_attach_jd(2): its own prelude, then the same */
			if (jail_attach_jd(jd) != 0)
				_exit(4);
			r = jid;
			break;
		case 1:
			r = jail_setv(JAIL_UPDATE | JAIL_ATTACH, "jid", sjid,
			    NULL);
			if (r != jid)
				_exit(4);
			break;
		default:
			r = jail_setv(JAIL_CREATE | JAIL_ATTACH, "name",
			    "rdom_p4c", "path", "/", NULL);
			if (r <= 0)
				_exit(4);
			break;
		}
		if (check_in_jail(r, "attach form") != 0)
			_exit(5);
		(void)write(up[1], &r, sizeof(r));
		(void)read(dn[0], &c, 1);
		_exit(0);
	}
	read_full(up[0], want, sizeof(*want));
	*seen = jid_of(pid);
	(void)write(dn[1], "g", 1);
	(void)close(up[0]);
	(void)close(up[1]);
	(void)close(dn[0]);
	(void)close(dn[1]);
	return (waitexit(pid));
}

ATF_TC_WITH_CLEANUP(jail_attach_forms);
ATF_TC_HEAD(jail_attach_forms, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(jail_attach_forms, tc)
{
	static const char *names[] = { "jail_attach(2)",
	    "jail_set(JAIL_UPDATE|JAIL_ATTACH)",
	    "jail_set(JAIL_CREATE|JAIL_ATTACH)", "jail_attach_jd(2)" };
	char sjid[16];
	int form, jd, jid, seen, st, want;

	jid = make_jail(J4);
	jd = get_jaildesc(J4);
	snprintf(sjid, sizeof(sjid), "%d", jid);
	for (form = 0; form < 4; form++) {
		seen = want = -2;
		st = attach_form(form, jid, sjid, jd, &seen, &want);
		ATF_CHECK_EQ_MSG(0, st, "%s: exit status %d", names[form], st);
		ATF_CHECK_EQ_MSG(want, seen, "%s: the jail id seen from "
		    "outside is %d, the process joined %d", names[form], seen,
		    want);
		if (form == 2)
			ATF_CHECK_MSG(want != jid, "a new jail was created");
	}
	(void)close(jd);
}
ATF_TC_CLEANUP(jail_attach_forms, tc)
{

	drop_jail(J4);
	drop_jail("rdom_p4c");
}

static atomic_int mt_attach_state;
static atomic_int mt_attach_jailed;

static void *
mt_attach_sibling(void *arg __unused)
{

	atomic_store(&mt_attach_state, 1);
	while (atomic_load(&mt_attach_state) != 2)
		sched_yield();
	atomic_store(&mt_attach_jailed, jailed_sysctl());
	return (NULL);
}

ATF_TC_WITH_CLEANUP(jail_attach_multithreaded);
ATF_TC_HEAD(jail_attach_multithreaded, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(jail_attach_multithreaded, tc)
{
	pid_t pid;
	int dn[2], jid, seen, up[2];
	char c;

	jid = make_jail(J4);
	ATF_REQUIRE_EQ(0, pipe(up));
	ATF_REQUIRE_EQ(0, pipe(dn));
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		pthread_t th;

		if (no_dir_fds() != 0)
			_exit(2);
		if (pthread_create(&th, NULL, mt_attach_sibling, NULL) != 0)
			_exit(3);
		while (atomic_load(&mt_attach_state) != 1)
			sched_yield();
		/* the whole process moves: the sibling is in the jail too */
		if (jail_attach(jid) != 0)
			_exit(4);
		atomic_store(&mt_attach_state, 2);
		if (pthread_join(th, NULL) != 0)
			_exit(5);
		if (atomic_load(&mt_attach_jailed) != 1)
			fprintf(stderr, "sibling thread saw jailed=%d\n",
			    atomic_load(&mt_attach_jailed));
		if (atomic_load(&mt_attach_jailed) != 1 ||
		    check_in_jail(jid, "multithreaded attach") != 0)
			_exit(6);
		(void)write(up[1], &jid, sizeof(jid));
		(void)read(dn[0], &c, 1);
		_exit(0);
	}
	read_full(up[0], &seen, sizeof(seen));
	ATF_CHECK_EQ(jid, seen);
	seen = jid_of(pid);
	ATF_CHECK_EQ_MSG(jid, seen, "the jail id seen from outside is %d",
	    seen);
	(void)write(dn[1], "g", 1);
	CHECK_EXIT(0, pid);
	(void)close(up[0]);
	(void)close(up[1]);
	(void)close(dn[0]);
	(void)close(dn[1]);
}
ATF_TC_CLEANUP(jail_attach_multithreaded, tc)
{

	drop_jail(J4);
}

/*
 * The pwd_chroot_chdir exit, which dev can be made to take: a caller holding
 * one open directory descriptor gets EPERM after cpuset_setproc_update_set
 * has already run, and e_revert_osd does not revert the cpuset.  Dev's
 * behaviour, pinned (the branch must not change it): the process stays out of
 * the jail, keeps its credential, and HAS THE JAIL'S CPUSET.
 */
ATF_TC_WITH_CLEANUP(jail_attach_dirfd_eperm);
ATF_TC_HEAD(jail_attach_dirfd_eperm, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(jail_attach_dirfd_eperm, tc)
{
	cpuset_t one;
	pid_t pid;
	int cloexec, jid;

	if (cpuset_ncpus() < 2)
		atf_tc_skip("needs at least two CPUs");
	jid = make_jail(J4);
	CPU_ZERO(&one);
	CPU_SET(0, &one);
	ATF_REQUIRE_EQ_MSG(0, cpuset_setaffinity(CPU_LEVEL_CPUSET,
	    CPU_WHICH_JAIL, jid, sizeof(one), &one),
	    "cpuset_setaffinity(jail): %s", strerror(errno));

	for (cloexec = 0; cloexec <= 1; cloexec++) {
		pid = fork();
		ATF_REQUIRE(pid != -1);
		if (pid == 0) {
			struct pstate ps0, ps1;
			cpuset_t before, after;
			int fd;

			if (no_dir_fds() != 0)
				_exit(2);
			if (pstate_take(&ps0) != 0)
				_exit(10);
			if (cpuset_getaffinity(CPU_LEVEL_CPUSET, CPU_WHICH_PID,
			    -1, sizeof(before), &before) != 0)
				_exit(3);
			if (cpuset_equal(&before, &one))
				_exit(4);
			fd = open(".", O_RDONLY | O_DIRECTORY |
			    (cloexec ? O_CLOEXEC : 0));
			if (fd == -1)
				_exit(5);
			if (jail_attach(jid) != -1 || errno != EPERM)
				_exit(6);
			/* out of the jail, same root, cwd and credential ... */
			if (my_jid() != 0 || jailed_sysctl() != 0 ||
			    pstate_take(&ps1) != 0 || !pstate_same(&ps0, &ps1))
				_exit(7);
			/* ... but with the jail's cpuset (not reverted) */
			if (cpuset_getaffinity(CPU_LEVEL_CPUSET, CPU_WHICH_PID,
			    -1, sizeof(after), &after) != 0)
				_exit(8);
			if (!cpuset_equal(&after, &one))
				_exit(9);
			_exit(0);
		}
		{
			int status_ = waitexit(pid);

			ATF_CHECK_EQ_MSG(0, status_,
			    "O_CLOEXEC=%d: exit status %d", cloexec, status_);
		}
	}
}
ATF_TC_CLEANUP(jail_attach_dirfd_eperm, tc)
{

	drop_jail(J4);
}

/*
 * The OSD ATTACH method's errno: a bound dq(4) exec guard may not enter a
 * jail (dq_execguard_jail_attach, EPERM, called before the process changes),
 * which is the stimulus for the OSD-failure exit of do_jail_attach.  The
 * cpuset is untouched (the OSD call precedes the cpuset update).  Needs
 * root's test access to dq(4) (the knob tier); skips without it.
 */
ATF_TC_WITH_CLEANUP(jail_attach_osd_eperm);
ATF_TC_HEAD(jail_attach_osd_eperm, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(jail_attach_osd_eperm, tc)
{
	size_t len;
	pid_t pid;
	int jid, v;

	len = sizeof(v);
	if (sysctlbyname("debug.dq.unverified_open", &v, &len, NULL, 0) != 0) {
		if (errno == ENOENT)
			atf_tc_skip("DEFERRED_KNOB_TIER: the kernel has no dq "
			    "test access (options DQ_TEST_OPEN, GENERIC-TEST): "
			    "run with KERNEL_TIER=test");
		atf_tc_fail("debug.dq.unverified_open: %s", strerror(errno));
	}
	if (v != 1)
		atf_tc_skip("DEFERRED_KNOB_TIER: debug.dq.unverified_open is "
		    "0: set debug.dq.unverified_open=\"1\" in loader.conf "
		    "(LOADER_EXTRA)");
	jid = make_jail(J4);
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		struct dq_execguard_bind b;
		struct pstate ps0, ps1;
		cpuset_t before, after;
		int q;

		if (pstate_take(&ps0) != 0)
			_exit(9);
		q = open("/dev/dq", O_RDWR | O_CLOEXEC);
		if (q == -1)
			_exit(2);
		memset(&b, 0, sizeof(b));
		b.dgb_version = DQ_API_VERSION;
		if (ioctl(q, DQ_IOC_EXECGUARD_BIND, &b) != 0)
			_exit(3);
		/* /dev/dq is not a directory */
		if (cpuset_getaffinity(CPU_LEVEL_CPUSET, CPU_WHICH_PID, -1,
		    sizeof(before), &before) != 0)
			_exit(5);
		if (jail_attach(jid) != -1 || errno != EPERM)
			_exit(6);
		if (my_jid() != 0 || jailed_sysctl() != 0)
			_exit(7);
		/* root, cwd and credential are as they were */
		if (pstate_take(&ps1) != 0 || !pstate_same(&ps0, &ps1))
			_exit(10);
		if (cpuset_getaffinity(CPU_LEVEL_CPUSET, CPU_WHICH_PID, -1,
		    sizeof(after), &after) != 0 || !cpuset_equal(&before,
		    &after))
			_exit(8);
		_exit(0);
	}
	CHECK_EXIT(0, pid);
}
ATF_TC_CLEANUP(jail_attach_osd_eperm, tc)
{

	drop_jail(J4);
}

/*
 * P4b-A and P4b-C: jail_attach injected with PT_SC_REMOTE into a tracee.
 *
 * The tracee creates its sibling threads FIRST (A: two threads that loop in
 * sched_yield, so a stop parks them at the user boundary; C: none), then
 * in its MAIN thread does PT_TRACE_ME and raise(SIGSTOP): the thread that
 * raises the stop is the thread that reports it, which PT_SC_REMOTE needs.
 * The tracee holds no directory descriptor.
 */
static void *
yield_forever(void *arg __unused)
{

	for (;;)
		sched_yield();
	return (NULL);
}

static void
scremote_attach(int nthreads, bool boundary_proof)
{
	struct ptrace_sc_remote pscr;
	struct ptrace_lwpinfo pl;
	syscallarg_t arg;
	lwpid_t tid;
	long info[2];
	pid_t pid;
	int jid, p[2], st;
	char cmd[64];

	jid = make_jail(J4);
	ATF_REQUIRE_EQ(0, pipe(p));
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		pthread_t th;
		long info[2];
		int i;

		/* tell the tracer why we cannot continue, then stop */
#define	TELL_AND_EXIT(code) do {					\
	info[0] = 0;							\
	info[1] = (code);						\
	(void)write(p[1], info, sizeof(info));				\
	_exit(2);							\
} while (0)
		if (no_dir_fds() != 0)
			TELL_AND_EXIT(1);
		for (i = 0; i < nthreads; i++)
			if (pthread_create(&th, NULL, yield_forever, NULL) != 0)
				TELL_AND_EXIT(2);
		info[0] = pthread_getthreadid_np();
		info[1] = 0;
		(void)write(p[1], info, sizeof(info));
		if (ptrace(PT_TRACE_ME, 0, NULL, 0) != 0)
			_exit(4);
		raise(SIGSTOP);
		/* resumed after the tracer's PT_DETACH */
		_exit(jailed_sysctl() == 1 ? 0 : 5);
	}
	(void)close(p[1]);
	read_full(p[0], info, sizeof(info));
	(void)close(p[0]);
	ATF_REQUIRE_MSG(info[0] != 0, "the tracee failed before the stop: "
	    "step %ld", info[1]);
	tid = info[0];
	ATF_REQUIRE_EQ(pid, waitpid(pid, &st, 0));
	ATF_REQUIRE_MSG(WIFSTOPPED(st) && WSTOPSIG(st) == SIGSTOP,
	    "status %#x", st);
	memset(&pl, 0, sizeof(pl));
	ATF_REQUIRE_EQ(0, ptrace(PT_LWPINFO, pid, (caddr_t)&pl, sizeof(pl)));
	ATF_CHECK_EQ_MSG((lwpid_t)tid, pl.pl_lwpid,
	    "the stop reporter must be the main thread");
	if (boundary_proof) {
		/*
		 * Kept as evidence of what the siblings are doing when the
		 * call is made (frames of a thread parked at the user
		 * boundary, not of one asleep in a pipe read).
		 */
		snprintf(cmd, sizeof(cmd), "procstat -kk %d 1>&2", pid);
		(void)system(cmd);
	}
	arg = jid;
	memset(&pscr, 0, sizeof(pscr));
	pscr.pscr_syscall = SYS_jail_attach;
	pscr.pscr_nargs = 1;
	pscr.pscr_args = &arg;
	ATF_REQUIRE_MSG(ptrace(PT_SC_REMOTE, pid, (caddr_t)&pscr,
	    sizeof(pscr)) == 0, "PT_SC_REMOTE: %s", strerror(errno));
	ATF_CHECK_EQ_MSG(0, pscr.pscr_ret.sr_error, "jail_attach: %s",
	    strerror(pscr.pscr_ret.sr_error));
	ATF_REQUIRE_EQ(pid, waitpid(pid, &st, 0));
	ATF_REQUIRE(WIFSTOPPED(st) && WSTOPSIG(st) == SIGSTOP);
	/* the tracee is in the jail, as seen from outside */
	ATF_CHECK_EQ_MSG(jid, jid_of(pid), "jail id seen from outside");
	ATF_REQUIRE_EQ(0, ptrace(PT_DETACH, pid, (caddr_t)1, 0));
	CHECK_EXIT(0, pid);
}

ATF_TC_WITH_CLEANUP(p4b_scremote_siblings_boundary);
ATF_TC_HEAD(p4b_scremote_siblings_boundary, tc)
{
	atf_tc_set_md_var(tc, "descr", "P4b-A: PT_SC_REMOTE jail_attach into a "
	    "tracee whose two sibling threads are parked at the user boundary");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_BODY(p4b_scremote_siblings_boundary, tc)
{

	scremote_attach(2, true);
}
ATF_TC_CLEANUP(p4b_scremote_siblings_boundary, tc)
{

	drop_jail(J4);
}

ATF_TC_WITH_CLEANUP(p4b_scremote_single_threaded);
ATF_TC_HEAD(p4b_scremote_single_threaded, tc)
{
	atf_tc_set_md_var(tc, "descr", "P4b-C: PT_SC_REMOTE jail_attach into a "
	    "single-threaded tracee (the baseline)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_BODY(p4b_scremote_single_threaded, tc)
{

	scremote_attach(0, false);
}
ATF_TC_CLEANUP(p4b_scremote_single_threaded, tc)
{

	drop_jail(J4);
}

/* ------------------------------------------------------------------- P7 --- */

static void
proc_counts(long *nproc, long *nzomb)
{
	struct kinfo_proc *kp;
	size_t len, i;
	int mib[3];

	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_ALL;
	for (;;) {
		len = 0;
		ATF_REQUIRE_EQ(0, sysctl(mib, 3, NULL, &len, NULL, 0));
		len += len / 4 + 16 * sizeof(*kp);
		kp = malloc(len);
		ATF_REQUIRE(kp != NULL);
		if (sysctl(mib, 3, kp, &len, NULL, 0) == 0)
			break;
		free(kp);
		ATF_REQUIRE_EQ(ENOMEM, errno);
	}
	*nproc = len / sizeof(*kp);
	*nzomb = 0;
	for (i = 0; i < len / sizeof(*kp); i++)
		if (kp[i].ki_stat == SZOMB)
			(*nzomb)++;
	free(kp);
}

/*
 * P7: the paths E0b edits (do_fork, proc_reap) leak no process.
 *
 * 20000 iterations: a leak of one process per fork shows as 20000 against a
 * tolerance of 32, and the count is large enough to cycle every per-CPU
 * cache of the process zone many times, while the loop stays at about two
 * minutes under emulation (100000 took 490-510 s of every default sys/kern
 * run).  The check is one-sided for both the process and the zombie count:
 * other activity in the guest (the run's own helpers ending, an orphan the
 * earlier cases left being reaped) moves either count down or up by a few,
 * and only growth is a leak.
 */
#define	P7_FORKS	20000
#define	P7_SLACK	32

ATF_TC(fork_exit_wait_loop_leaks_nothing);
ATF_TC_HEAD(fork_exit_wait_loop_leaks_nothing, tc)
{
	atf_tc_set_md_var(tc, "descr", "P7: 20000 fork/exit/wait iterations "
	    "leave the process and zombie counts where they started");
	atf_tc_set_md_var(tc, "timeout", "1800");
}
ATF_TC_BODY(fork_exit_wait_loop_leaks_nothing, tc)
{
	long nproc0, nzomb0, nproc1, nzomb1;
	pid_t pid;
	int i, st;

	proc_counts(&nproc0, &nzomb0);
	for (i = 0; i < P7_FORKS; i++) {
		pid = rfork(RFPROC | RFFDG);
		ATF_REQUIRE(pid != -1);
		if (pid == 0)
			_exit(0);
		ATF_REQUIRE_EQ(pid, waitpid(pid, &st, 0));
	}
	proc_counts(&nproc1, &nzomb1);
	ATF_CHECK_MSG(nzomb1 <= nzomb0 + P7_SLACK,
	    "zombies %ld before, %ld after", nzomb0, nzomb1);
	ATF_CHECK_MSG(nproc1 <= nproc0 + P7_SLACK,
	    "processes %ld before, %ld after", nproc0, nproc1);
}

/*
 * P7b: the reap paths the plain loop does not repeat (proc_reap's early
 * returns): a pdfork child reaped by the last close (PD_NOWAITPID), and an
 * exit status read with WNOWAIT before the reaping wait.
 */
#define	P7B_ROUNDS	1000

ATF_TC(reap_forms_loop_leaks_nothing);
ATF_TC_HEAD(reap_forms_loop_leaks_nothing, tc)
{
	atf_tc_set_md_var(tc, "descr", "P7b: 1000 rounds of the pdfork "
	    "reap-at-close and the WNOWAIT-then-wait forms leave the counts "
	    "where they started");
	atf_tc_set_md_var(tc, "timeout", "1800");
}
ATF_TC_BODY(reap_forms_loop_leaks_nothing, tc)
{
	long nproc0, nzomb0, nproc1, nzomb1;
	siginfo_t si;
	pid_t pid;
	int fd, i, st;

	proc_counts(&nproc0, &nzomb0);
	for (i = 0; i < P7B_ROUNDS; i++) {
		pid = pdfork(&fd, PD_NOWAITPID);
		ATF_REQUIRE(pid != -1);
		if (pid == 0)
			_exit(0);
		ATF_REQUIRE_EQ(0, pdwait(fd, &st, WEXITED, NULL, NULL));
		ATF_REQUIRE_EQ(0, close(fd));

		pid = fork();
		ATF_REQUIRE(pid != -1);
		if (pid == 0)
			_exit(0);
		memset(&si, 0, sizeof(si));
		ATF_REQUIRE_EQ(0, waitid(P_PID, pid, &si, WEXITED | WNOWAIT));
		ATF_REQUIRE_EQ(pid, waitpid(pid, &st, 0));
	}
	proc_counts(&nproc1, &nzomb1);
	ATF_CHECK_MSG(nzomb1 <= nzomb0 + P7_SLACK,
	    "zombies %ld before, %ld after", nzomb0, nzomb1);
	ATF_CHECK_MSG(nproc1 <= nproc0 + P7_SLACK,
	    "processes %ld before, %ld after", nproc0, nproc1);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, fork_plain);
	ATF_TP_ADD_TC(tp, vfork_shares_memory);
	ATF_TP_ADD_TC(tp, rfork_fdg_and_cfdg);
	ATF_TP_ADD_TC(tp, rfork_nowait);
	ATF_TP_ADD_TC(tp, rfork_flags_refused);
	ATF_TP_ADD_TC(tp, rfork_spawn_is_vfork);
	ATF_TP_ADD_TC(tp, rfork_thread_shares_memory);
	ATF_TP_ADD_TC(tp, posix_spawn_basic);
	ATF_TP_ADD_TC(tp, fork_eagain_leaves_nothing);
	ATF_TP_ADD_TC(tp, pdfork_default_reaps_by_waitpid);
	ATF_TP_ADD_TC(tp, pdfork_nowaitpid_reaps_at_close);
	ATF_TP_ADD_TC(tp, pdfork_close_kills_unless_daemon);
	ATF_TP_ADD_TC(tp, reap_wait_forms);
	ATF_TP_ADD_TC(tp, reap_nocldwait);
	ATF_TP_ADD_TC(tp, reap_orphan_to_reaper);
	ATF_TP_ADD_TC(tp, reap_ptrace_handback);
	ATF_TP_ADD_TC(tp, exec_script_and_fexecve);
	ATF_TP_ADD_TC(tp, exec_setid);
	ATF_TP_ADD_TC(tp, exec_capmode);
	ATF_TP_ADD_TC(tp, exec_multithreaded);
	ATF_TP_ADD_TC(tp, jail_attach_errors);
	ATF_TP_ADD_TC(tp, jail_attach_forms);
	ATF_TP_ADD_TC(tp, jail_attach_multithreaded);
	ATF_TP_ADD_TC(tp, jail_attach_dirfd_eperm);
	ATF_TP_ADD_TC(tp, jail_attach_osd_eperm);
	ATF_TP_ADD_TC(tp, p4b_scremote_siblings_boundary);
	ATF_TP_ADD_TC(tp, p4b_scremote_single_threaded);
	ATF_TP_ADD_TC(tp, fork_exit_wait_loop_leaks_nothing);
	ATF_TP_ADD_TC(tp, reap_forms_loop_leaks_nothing);
	return (atf_no_error());
}
