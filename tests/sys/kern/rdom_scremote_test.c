/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 */

/*
 * The hang contract of rdom(4) slice E0b (design rdom-e0b-membership.md,
 * section 9.1 and section 14 step 1b; review 2 N3): PT_SC_REMOTE
 * jail_attach(2) into a tracee whose sibling threads are SUSPENDED DIRECTLY
 * FROM AN INTERRUPTIBLE SLEEP (blocked in read(2) of an empty pipe), so that
 * sig_suspend_threads() suspends them and they are NOT counted in
 * p_boundary_count.
 *
 * EXPECTED ON DEV AND ON THE BRANCH ALIKE: THIS CASE HANGS.  The debugger
 * sleeps in the non-PCATCH "pscrx" wait of PT_SC_REMOTE and the tracee stays
 * suspended, both unkillable, so kyua never finishes and never writes a
 * verdict for any case of the run: the guest bounds the kyua step by the run
 * deadline, saves the archive, prints PHASE_STEP_EXPIRED step=kyua and the
 * procstat -kk stacks to the console, and the run is VM_NOT_CLEAN with no
 * result for this program.  The evidence is
 * grep -a 'PHASE_STEP_EXPIRED\|PHASE_DUMP_BEGIN' $WORK/serial.log.
 * A PASS means the reading of the kernel is wrong (the design's section 1.4)
 * and is written up as such.
 *
 * It is never in a default run: the case needs the configuration property
 * rdom_scremote_hang, passed as KYUA_VARS=test_suites.FreeBSD.
 * rdom_scremote_hang=1 with a short TIMEOUT_S and this program as the only
 * suite (the way authority_test_issuer_anchor_test.c needs its anchor).  In
 * every other run kyua skips it, and vm-provider.sh counts the skip as
 * DEFERRED_TO_SCREMOTE_RUN, not as a pass.
 *
 * x16r_injected_join_single_threads is the red twin of
 * rdom_member_test:x16_remote_join_siblings_asleep (design X16 variant, "call
 * thread_single on the injected path"): on a test kernel with
 * debug.rdom.member_mutate = RDOM_MMUT_JOIN_SINGLE_INJECTED, an injected
 * rdom_join(2) into a tracee whose siblings are asleep in a pipe read
 * single-threads and suspends itself against the debugger's wait, the same
 * self-suspension (review 2 N3).  EXPECTED TO HANG, with the same evidence as
 * above; the green case passes in the default run.  Run it alone
 * (sys/kern/rdom_scremote_test:x16r_injected_join_single_threads), since
 * the first hanging case ends the run.
 *
 * WARNING: RUN THIS ONLY IN A DISPOSABLE VM GUEST, NEVER ON A HOST.  The cases
 * are meant to wedge a debugger and its tracee until the guest is stopped.
 */

#include <sys/param.h>
#include <sys/jail.h>
#include <sys/ioctl.h>
#include <sys/ptrace.h>
#include <sys/rdom.h>
#include <sys/rdom_faultinj.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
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
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define	JB	"rdom_p4b_b"

static void *
block_in_read(void *arg)
{
	char c;
	int fd;

	fd = *(int *)arg;
	for (;;)
		(void)read(fd, &c, 1);
	return (NULL);
}

/*
 * How many threads of pid are asleep in read(2) of a pipe (ki_wmesg "piperd").
 * This is the state the case needs its siblings in; it is read, not waited
 * for by a guessed time.  -1 on error.
 */
static int
count_pipe_sleepers(pid_t pid)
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

static int
jailed_now(void)
{
	size_t len;
	int v;

	len = sizeof(v);
	if (sysctlbyname("security.jail.jailed", &v, &len, NULL, 0) != 0)
		return (-1);
	return (v);
}

ATF_TC_WITH_CLEANUP(jail_attach_siblings_asleep);
ATF_TC_HEAD(jail_attach_siblings_asleep, tc)
{
	atf_tc_set_md_var(tc, "descr", "P4b-B / X21 multi-threaded: "
	    "PT_SC_REMOTE jail_attach into a tracee whose siblings are "
	    "suspended from an interruptible sleep; EXPECTED TO HANG (see the "
	    "file comment)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.config", "rdom_scremote_hang");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(jail_attach_siblings_asleep, tc)
{
	struct ptrace_sc_remote pscr;
	struct ptrace_lwpinfo pl;
	syscallarg_t arg;
	lwpid_t tid;
	pid_t pid;
	int jid, p[2], pp[2], st;

	jid = jail_setv(JAIL_CREATE, "name", JB, "path", "/", "persist", NULL,
	    NULL);
	ATF_REQUIRE_MSG(jid > 0, "jail_setv: %s", jail_errmsg);
	ATF_REQUIRE_EQ(0, pipe(p));
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		pthread_t th;
		int i;

		/* the sleepers' pipe; no directory descriptor is held */
		if (pipe(pp) != 0)
			_exit(2);
		for (i = 0; i < 2; i++)
			if (pthread_create(&th, NULL, block_in_read, &pp[0]) !=
			    0)
				_exit(3);
		/*
		 * Wait until both siblings are asleep in the pipe read (a
		 * state, read from the kernel: no guessed time; the case's
		 * timeout bounds it).
		 */
		while (count_pipe_sleepers(getpid()) < 2)
			sched_yield();
		tid = pthread_getthreadid_np();
		(void)write(p[1], &tid, sizeof(tid));
		if (ptrace(PT_TRACE_ME, 0, NULL, 0) != 0)
			_exit(4);
		raise(SIGSTOP);
		_exit(jailed_now() == 1 ? 0 : 5);
	}
	(void)close(p[1]);
	ATF_REQUIRE_EQ((ssize_t)sizeof(tid), read(p[0], &tid, sizeof(tid)));
	(void)close(p[0]);
	ATF_REQUIRE_EQ(pid, waitpid(pid, &st, 0));
	ATF_REQUIRE(WIFSTOPPED(st) && WSTOPSIG(st) == SIGSTOP);
	memset(&pl, 0, sizeof(pl));
	ATF_REQUIRE_EQ(0, ptrace(PT_LWPINFO, pid, (caddr_t)&pl, sizeof(pl)));
	ATF_CHECK_EQ((lwpid_t)tid, pl.pl_lwpid);
	/* The case means nothing unless both siblings sleep in the pipe. */
	ATF_REQUIRE_MSG(count_pipe_sleepers(pid) >= 2, "the siblings are not "
	    "asleep in the pipe read: this run does not exercise the hang");
	/* Frames of the sleepers, for the evidence. */
	{
		char cmd[64];

		snprintf(cmd, sizeof(cmd), "procstat -kk %d 1>&2", pid);
		(void)system(cmd);
	}
	arg = jid;
	memset(&pscr, 0, sizeof(pscr));
	pscr.pscr_syscall = SYS_jail_attach;
	pscr.pscr_nargs = 1;
	pscr.pscr_args = &arg;
	/* EXPECTED TO HANG HERE on dev and on the branch. */
	ATF_REQUIRE_MSG(ptrace(PT_SC_REMOTE, pid, (caddr_t)&pscr,
	    sizeof(pscr)) == 0, "PT_SC_REMOTE: %s", strerror(errno));
	ATF_CHECK_EQ_MSG(0, pscr.pscr_ret.sr_error, "jail_attach: %s",
	    strerror(pscr.pscr_ret.sr_error));
	ATF_REQUIRE_EQ(pid, waitpid(pid, &st, 0));
	ATF_REQUIRE(WIFSTOPPED(st) && WSTOPSIG(st) == SIGSTOP);
	ATF_REQUIRE_EQ(0, ptrace(PT_DETACH, pid, (caddr_t)1, 0));
	ATF_REQUIRE_EQ(pid, waitpid(pid, &st, 0));
	ATF_CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
}
ATF_TC_CLEANUP(jail_attach_siblings_asleep, tc)
{
	int jid;

	jid = jail_getid(JB);
	if (jid > 0)
		(void)jail_remove(jid);
}

/* ------------------------------------------------- X16 red twin (hang) --- */

static int x16r_sleep[2], x16r_start[2];

static void *
x16r_block(void *arg __unused)
{
	char c;

	(void)write(x16r_start[1], "s", 1);
	(void)read(x16r_sleep[0], &c, 1);
	return (NULL);
}

/* A new domain below the root; its descriptor. */
static int
x16r_domain(void)
{
	struct rdom_root r;
	struct rdom_open o;
	int ctl;

	ctl = open("/dev/rdom", O_RDWR | O_CLOEXEC);
	ATF_REQUIRE_MSG(ctl >= 0, "/dev/rdom: %s", strerror(errno));
	memset(&r, 0, sizeof(r));
	r.version = RDOM_VERSION;
	r.size = sizeof(r);
	ATF_REQUIRE_EQ(0, ioctl(ctl, RDOM_ROOT, &r));
	memset(&o, 0, sizeof(o));
	o.version = RDOM_VERSION;
	o.size = sizeof(o);
	o.parent_fd = r.fd;
	o.flags = RDOM_CREATE;
	o.key_len = strlen("x16r");
	memcpy(o.boot, r.boot, sizeof(o.boot));
	memcpy(o.key, "x16r", o.key_len);
	ATF_REQUIRE_MSG(ioctl(ctl, RDOM_OPEN, &o) == 0, "RDOM_OPEN: %s",
	    strerror(errno));
	return (o.fd);
}

ATF_TC_WITH_CLEANUP(x16r_injected_join_single_threads);
ATF_TC_HEAD(x16r_injected_join_single_threads, tc)
{
	atf_tc_set_md_var(tc, "descr", "X16 red twin: an injected "
	    "rdom_join that single-threads a tracee whose siblings sleep in a "
	    "pipe read; EXPECTED TO HANG (see the file comment)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.config", "rdom_scremote_hang");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(x16r_injected_join_single_threads, tc)
{
	struct ptrace_sc_remote pscr;
	struct ptrace_lwpinfo pl;
	syscallarg_t arg;
	lwpid_t tid;
	pid_t pid;
	u_int mut;
	int dfd, idp[2], verdict[2], st, n;

	dfd = x16r_domain();
	ATF_REQUIRE_EQ(0, pipe(x16r_sleep));
	ATF_REQUIRE_EQ(0, pipe(x16r_start));
	ATF_REQUIRE_EQ(0, pipe(idp));
	ATF_REQUIRE_EQ(0, pipe(verdict));
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		pthread_t th;
		char c;
		int i;

		for (i = 0; i < 2; i++)
			if (pthread_create(&th, NULL, x16r_block, NULL) != 0)
				_exit(3);
		for (i = 0; i < 2; i++)
			if (read(x16r_start[0], &c, 1) != 1)
				_exit(6);
		tid = pthread_getthreadid_np();
		(void)write(idp[1], &tid, sizeof(tid));
		if (ptrace(PT_TRACE_ME, 0, NULL, 0) != 0)
			_exit(4);
		do {
			raise(SIGSTOP);
			if (read(verdict[0], &c, 1) != 1)
				_exit(7);
		} while (c == 'r');
		_exit(0);
	}
	ATF_REQUIRE_EQ((ssize_t)sizeof(tid), read(idp[0], &tid, sizeof(tid)));
	/*
	 * The state the case needs: the main thread reported the stop and both
	 * siblings sleep in the pipe read.  A sibling not yet asleep is let go
	 * and the tracee stops itself again (each round waits for a stop).
	 */
	for (;;) {
		ATF_REQUIRE_EQ(pid, waitpid(pid, &st, 0));
		ATF_REQUIRE(WIFSTOPPED(st) && WSTOPSIG(st) == SIGSTOP);
		memset(&pl, 0, sizeof(pl));
		ATF_REQUIRE_EQ(0, ptrace(PT_LWPINFO, pid, (caddr_t)&pl,
		    sizeof(pl)));
		ATF_REQUIRE_EQ((lwpid_t)tid, pl.pl_lwpid);
		n = count_pipe_sleepers(pid);
		ATF_REQUIRE(n >= 0);
		if (n >= 2)
			break;
		ATF_REQUIRE_EQ(1, write(verdict[1], "r", 1));
		ATF_REQUIRE_EQ(0, ptrace(PT_CONTINUE, pid, (caddr_t)1, 0));
	}
	{
		char cmd[64];

		snprintf(cmd, sizeof(cmd), "procstat -kk %d 1>&2", pid);
		(void)system(cmd);
	}
	mut = RDOM_MMUT_JOIN_SINGLE_INJECTED;
	ATF_REQUIRE_MSG(sysctlbyname("debug.rdom.member_mutate", NULL, NULL,
	    &mut, sizeof(mut)) == 0, "debug.rdom.member_mutate: %s (a "
	    "GENERIC-TEST built from this tree is needed)", strerror(errno));
	arg = dfd;
	memset(&pscr, 0, sizeof(pscr));
	pscr.pscr_syscall = SYS_rdom_join;
	pscr.pscr_nargs = 1;
	pscr.pscr_args = &arg;
	/* EXPECTED TO HANG HERE with the mutation. */
	(void)ptrace(PT_SC_REMOTE, pid, (caddr_t)&pscr, sizeof(pscr));
	mut = 0;
	(void)sysctlbyname("debug.rdom.member_mutate", NULL, NULL, &mut,
	    sizeof(mut));
	atf_tc_fail("the injected join returned (error %d): with the "
	    "single-threading on the injected path it should hang",
	    pscr.pscr_ret.sr_error);
}
ATF_TC_CLEANUP(x16r_injected_join_single_threads, tc)
{
	u_int mut = 0;

	(void)sysctlbyname("debug.rdom.member_mutate", NULL, NULL, &mut,
	    sizeof(mut));
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, jail_attach_siblings_asleep);
	ATF_TP_ADD_TC(tp, x16r_injected_join_single_threads);
	return (atf_no_error());
}
