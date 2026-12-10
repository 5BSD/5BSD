/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * FK3 (dq-supervision-follows-responsibility.md rev 2.3.4, 4.4 R-D14 and
 * 8.2 D-1 to D-6): a process attached to a dq(4) supervisor may control
 * only processes on its own binding.  The control routes (ptrace, debug
 * memory access, linprocfs mem and fd/N, the fasttrap pid provider,
 * pddupfd(2) and Linux pidfd_getfd, procctl(2) *_CTL verbs, rlimit and
 * osrel writes, Linux prlimit64 writes and process_vm_*) answer EPERM for
 * any other target (ENOENT for the hidden mem node), after visibility: an
 * invisible target stays ESRCH.  Inspection routes are P18's
 * (dq_follow_pins_test).
 *
 * D-4 (unattached debuggers unchanged) is the regression of the sys/kern
 * ptrace, procdesc and procctl suites; each case here also has the
 * unattached test process control the same target (the positive control).
 * hwpmc attach is a switched route that no guest can reach: hwpmc is not
 * loaded in the guests, and the capability plane refuses a late kldload.
 *
 * Tiers: every case runs on every tier.  The Linux rows need the amd64
 * Linux program (require.arch amd64).  A kernel without FK3 has no
 * kern.dq.control.refused: the counter checks then fail (UINT64_MAX).  The
 * counter is host-wide: the program runs alone.
 */

#include <sys/param.h>
#include <sys/jail.h>
#include <sys/linker.h>
#include <sys/module.h>
#include <sys/mount.h>
#include <sys/procctl.h>
#include <sys/procdesc.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dqt.h"
#include "responsibility_pins.h"

#define	LINUX_HELPER	"dq_control_linux"
#define	FASTTRAP_HELPER	"/usr/tests/sys/mac_capability/capprotect_fasttrap_helper"
#define	CT_JAIL		"dqfk3_d6"
#define	CT_REFUSED	"kern.dq.control.refused"

/* Linux errnos (the program's answers are negated). */
#define	LINUX_EPERM	1
#define	LINUX_ENOENT	2

/* The word every target has at the same address (fork children). */
static volatile char ct_word[8] = "dqfk3wd";

static uint64_t
ct_refused(void)
{
	uint64_t v;
	size_t len;

	len = sizeof(v);
	if (sysctlbyname(CT_REFUSED, &v, &len, NULL, 0) != 0)
		return (UINT64_MAX);
	return (v);
}

/*
 * A target: a pdfork child that reads its gate until end of file, holding
 * descriptor 0.  Returns its pid; *pdp and *gatep (the write end) are the
 * caller's.
 */
static pid_t
ct_target(int *pdp, int *gatep)
{
	int gate[2];
	pid_t pid;
	ssize_t n;
	char b;

	ATF_REQUIRE_EQ(0, pipe(gate));
	pid = pdfork(pdp, 0);
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		(void)close(gate[1]);
		/* A ptrace stop during the read: read again (EINTR). */
		while ((n = read(gate[0], &b, 1)) != 0)
			if (n == -1 && errno != EINTR)
				_exit(120);
		_exit(0);
	}
	(void)close(gate[0]);
	*gatep = gate[1];
	return (pid);
}

static void
ct_target_end(int pd, int gate, const char *what)
{
	char buf[32];
	int status;

	(void)close(gate);
	ATF_REQUIRE_EQ(0, pdwait(pd, &status, WEXITED, NULL, NULL));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "%s: %s", what, dqt_status_str(status, buf, sizeof(buf)));
	(void)close(pd);
}

/*
 * The native control routes against pid (process descriptor pd), errnos.
 * D-1's EPERM rows, in order.
 */
#define	CT_NATIVE	10
static const char *const ct_native_name[CT_NATIVE] = {
	"PT_ATTACH", "PT_IO write", "pddupfd", "PROC_TRACE_CTL",
	"PROC_TRAPCAP_CTL", "PROC_GRANTCORE_CTL", "kern.proc.rlimit write",
	"kern.proc.osrel write", "fasttrap MAKEPROBE",
	"PROC_ASLR_CTL",
};

struct ct_res {
	int		native[CT_NATIVE];
	int		detach;		/* after a PT_ATTACH that worked */
	uint64_t	refused0, refused1, refused2;
	long		lr[11];		/* the Linux program's answers */
	long		robust;		/* get_robust_list of the Linux target */
	int		linux_status;
	int		set;		/* D-3 */
};

static int
ct_fasttrap(pid_t pid)
{
	char cmd[256], line[64];
	FILE *f;
	int e;

	(void)snprintf(cmd, sizeof(cmd), "%s %d dq_control_test main %lx",
	    FASTTRAP_HELPER, (int)pid, (unsigned long)(uintptr_t)&ct_refused);
	f = popen(cmd, "r");
	if (f == NULL)
		return (-1);
	e = -1;
	while (fgets(line, sizeof(line), f) != NULL)
		(void)sscanf(line, "MAKEPROBE %d", &e);
	(void)pclose(f);
	return (e);
}

/*
 * Write a per-process sysctl (mib[3] the target) with this process's own
 * value of it: a read of the target is p_cansee()'s and would answer
 * first for a target the caller cannot see (D-6).  The targets are forks
 * of the case, with the same limits and osrel.
 */
static int
ct_sysctl_rewrite(int *mib, u_int n, void *buf, size_t len)
{
	size_t got;
	pid_t target;

	target = mib[3];
	mib[3] = getpid();
	got = len;
	if (sysctl(mib, n, buf, &got, NULL, 0) != 0)
		return (errno == 0 ? -1 : -errno);
	mib[3] = target;
	return (sysctl(mib, n, NULL, NULL, buf, got) == 0 ? 0 : errno);
}

static void
ct_native(pid_t pid, int pd, struct ct_res *r)
{
	struct ptrace_io_desc piod;
	struct rlimit rl;
	int mib[5], v, fd, status, osrel;

	r->detach = -1;
	r->native[0] = ptrace(PT_ATTACH, pid, NULL, 0) == 0 ? 0 : errno;
	piod.piod_op = PIOD_WRITE_D;
	piod.piod_offs = __DEVOLATILE(char *, ct_word);
	piod.piod_addr = __DEVOLATILE(char *, ct_word);
	piod.piod_len = sizeof(ct_word);
	if (r->native[0] == 0) {
		/* Allowed: the write inside the attach (unchanged bytes). */
		(void)waitpid(pid, &status, 0);
		r->native[1] = ptrace(PT_IO, pid, (caddr_t)&piod, 0) == 0 ?
		    0 : errno;
		r->detach = ptrace(PT_DETACH, pid, (caddr_t)1, 0) == 0 ? 0 :
		    errno;
	} else
		r->native[1] = ptrace(PT_IO, pid, (caddr_t)&piod, 0) == 0 ?
		    0 : errno;
	fd = pddupfd(pd, 0, 0);
	r->native[2] = fd == -1 ? errno : 0;
	if (fd != -1)
		(void)close(fd);
	/* Only the calling process may re-enable its own tracing. */
	v = PROC_TRACE_CTL_DISABLE;
	r->native[3] = procctl(P_PID, pid, PROC_TRACE_CTL, &v) == 0 ? 0 :
	    errno;
	v = PROC_TRAPCAP_CTL_DISABLE;
	r->native[4] = procctl(P_PID, pid, PROC_TRAPCAP_CTL, &v) == 0 ? 0 :
	    errno;
	v = PROC_GRANTCORE_CTL_DISABLE;
	r->native[5] = procctl(P_PID, pid, PROC_GRANTCORE_CTL, &v) == 0 ? 0 :
	    errno;
	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_RLIMIT;
	mib[3] = pid;
	mib[4] = RLIMIT_NOFILE;
	r->native[6] = ct_sysctl_rewrite(mib, 5, &rl, sizeof(rl));
	mib[2] = KERN_PROC_OSREL;
	r->native[7] = ct_sysctl_rewrite(mib, 4, &osrel, sizeof(osrel));
	r->native[8] = ct_fasttrap(pid);
	/* FK3 review 1 L-1: one more *_CTL verb of the shared flag. */
	v = PROC_ASLR_NOFORCE;
	r->native[9] = procctl(P_PID, pid, PROC_ASLR_CTL, &v) == 0 ? 0 :
	    errno;
}

/* The Linux program against pid, from a child of this process. */
static void
ct_linux(pid_t pid, struct ct_res *r)
{
	char *const argv[] = { __DECONST(char *, LINUX_HELPER), NULL };
	char *const envp[] = { NULL };
	long words[3];
	int in[2], out[2];
	pid_t l;

	memset(r->lr, 0, sizeof(r->lr));
	r->linux_status = -1;
	if (pipe(in) != 0 || pipe(out) != 0)
		return;
	l = fork();
	if (l == -1)
		return;
	if (l == 0) {
		if (dup2(in[0], STDIN_FILENO) != STDIN_FILENO ||
		    dup2(out[1], STDOUT_FILENO) != STDOUT_FILENO)
			_exit(126);
		execve("./" LINUX_HELPER, argv, envp);
		_exit(127);
	}
	(void)close(in[0]);
	(void)close(out[1]);
	words[0] = 0;
	words[1] = pid;
	words[2] = (long)(uintptr_t)ct_word;
	(void)write(in[1], words, sizeof(words));
	(void)close(in[1]);
	(void)dqt_read_full(out[0], r->lr, sizeof(r->lr));
	(void)close(out[0]);
	(void)waitpid(l, &r->linux_status, 0);
}

static bool
ct_mount_linprocfs(const char *dir)
{
	struct iovec iov[4];

	if (mkdir(dir, 0755) != 0 && errno != EEXIST)
		return (false);
	iov[0].iov_base = __DECONST(char *, "fstype");
	iov[0].iov_len = sizeof("fstype");
	iov[1].iov_base = __DECONST(char *, "linprocfs");
	iov[1].iov_len = sizeof("linprocfs");
	iov[2].iov_base = __DECONST(char *, "fspath");
	iov[2].iov_len = sizeof("fspath");
	iov[3].iov_base = __DECONST(char *, dir);
	iov[3].iov_len = strlen(dir) + 1;
	return (nmount(iov, nitems(iov), 0) == 0);
}

static void
ct_setup(const atf_tc_t *tc)
{

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	ATF_REQUIRE_MSG(access(FASTTRAP_HELPER, X_OK) == 0, "%s: %s",
	    FASTTRAP_HELPER, strerror(errno));
	dqt_copy_helper(tc, LINUX_HELPER, LINUX_HELPER);
	ATF_REQUIRE_MSG(ct_mount_linprocfs("lp"), "linprocfs on lp: %s",
	    strerror(errno));
}

static void
ct_cleanup(void)
{

	(void)unmount("lp", MNT_FORCE);
}

static void
ct_check_native(const struct ct_res *r, int want, const char *who)
{
	int i;

	for (i = 0; i < CT_NATIVE; i++)
		ATF_CHECK_EQ_MSG(want, r->native[i], "%s, %s: %d (%s), want "
		    "%d", who, ct_native_name[i], r->native[i],
		    r->native[i] > 0 ? strerror(r->native[i]) : "-", want);
}

/*
 * D-1
 */

/*
 * A Linux target (FK3 review 1 L-1: get_robust_list asks for one): the
 * Linux program in its mode 1, an unattached child of the case, until its
 * standard input (*inp, the write end) closes.  Its pid.
 */
static pid_t
ct_linux_target(int *inp, pid_t *childp)
{
	char *const argv[] = { __DECONST(char *, LINUX_HELPER), NULL };
	char *const envp[] = { NULL };
	long words[3], lpid;
	int in[2], out[2];
	pid_t l;

	ATF_REQUIRE_EQ(0, pipe(in));
	ATF_REQUIRE_EQ(0, pipe(out));
	l = fork();
	ATF_REQUIRE(l != -1);
	if (l == 0) {
		if (dup2(in[0], STDIN_FILENO) != STDIN_FILENO ||
		    dup2(out[1], STDOUT_FILENO) != STDOUT_FILENO)
			_exit(126);
		closefrom(3);
		execve("./" LINUX_HELPER, argv, envp);
		_exit(127);
	}
	(void)close(in[0]);
	(void)close(out[1]);
	words[0] = 1;
	words[1] = words[2] = 0;
	ATF_REQUIRE_EQ((ssize_t)sizeof(words), write(in[1], words,
	    sizeof(words)));
	ATF_REQUIRE_EQ_MSG(sizeof(lpid), dqt_read_full(out[0], &lpid,
	    sizeof(lpid)), "the Linux target did not start");
	(void)close(out[0]);
	ATF_REQUIRE_EQ_MSG((long)l, lpid, "the Linux target's pid");
	*inp = in[1];
	*childp = l;
	return (l);
}

static void
ct_linux_target_end(int in, pid_t l)
{
	int status;

	(void)close(in);
	ATF_REQUIRE_EQ(l, waitpid(l, &status, 0));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "the Linux target exited %#x", status);
}

struct ct_arg {
	pid_t	t;
	int	tpd;
	int	jid;	/* D-6: P enters it before the attach */
	pid_t	l;	/* D-1: the Linux target */
};

static void
d1_body(void *arg, void *result)
{
	struct ct_arg *a = arg;
	struct ct_res *r = result;

	memset(r, 0, sizeof(*r));
	r->refused0 = ct_refused();
	ct_native(a->t, a->tpd, r);
	r->refused1 = ct_refused();
	ct_linux(a->t, r);
	r->refused2 = ct_refused();
	{
		struct ct_res lt;

		/* The Linux target: get_robust_list (and the rest). */
		ct_linux(a->l, &lt);
		r->robust = lt.lr[10];
	}
}

ATF_TC_WITH_CLEANUP(d1_unattached_target_refused);
ATF_TC_HEAD(d1_unattached_target_refused, tc)
{
	atf_tc_set_md_var(tc, "descr", "D-1 (FK3, R-D14): an attached P "
	    "against an unattached process T of the same uid: PT_ATTACH, PT_IO "
	    "write, pddupfd, procctl PROC_TRACE_CTL, PROC_TRAPCAP_CTL, "
	    "PROC_GRANTCORE_CTL and PROC_ASLR_CTL, kern.proc.rlimit and "
	    "kern.proc.osrel writes and a fasttrap pid probe are EPERM, and "
	    "kern.dq.control.refused grows by exactly 10; Linux "
	    "ptrace(PTRACE_ATTACH), "
	    "process_vm_readv/writev, pidfd_getfd, prlimit64 with new limits "
	    "and an open of linprocfs fd/0 are EPERM, the mem node is hidden "
	    "(ENOENT); pidfd_open and a prlimit64 read pass; (m) the "
	    "unattached test process then controls T; Linux get_robust_list "
	    "of an unattached Linux target L is EPERM for P and 0 for the "
	    "unattached test process");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.arch", "amd64");
}
ATF_TC_BODY(d1_unattached_target_refused, tc)
{
	struct dqt_achild ch;
	struct dqt_ctl c;
	struct ct_arg a;
	struct ct_res r, m;
	int gate, lin;
	pid_t lchild;

	ct_setup(tc);
	dqt_init(&c);
	a.t = ct_target(&a.tpd, &gate);
	a.jid = 0;
	a.l = ct_linux_target(&lin, &lchild);
	dqt_attach_spawn(&c, &ch, d1_body, &a);
	dqt_attach_collect(&ch, &r, sizeof(r));
	ct_check_native(&r, EPERM, "attached P against T");
	ATF_CHECK_EQ_MSG(r.refused0 + CT_NATIVE, r.refused1,
	    "kern.dq.control.refused %ju -> %ju, want +%d",
	    (uintmax_t)r.refused0, (uintmax_t)r.refused1, CT_NATIVE);
	ATF_CHECK_MSG(WIFEXITED(r.linux_status) &&
	    WEXITSTATUS(r.linux_status) == 0, LINUX_HELPER " exited %#x",
	    r.linux_status);
	ATF_CHECK_EQ_MSG(-LINUX_EPERM, r.lr[0], "Linux PTRACE_ATTACH: %ld",
	    r.lr[0]);
	ATF_CHECK_EQ_MSG(-LINUX_EPERM, r.lr[1], "process_vm_readv: %ld",
	    r.lr[1]);
	ATF_CHECK_EQ_MSG(-LINUX_EPERM, r.lr[2], "process_vm_writev: %ld",
	    r.lr[2]);
	ATF_CHECK_EQ_MSG(0, r.lr[3], "pidfd_open: %ld", r.lr[3]);
	ATF_CHECK_EQ_MSG(-LINUX_EPERM, r.lr[4], "pidfd_getfd: %ld", r.lr[4]);
	ATF_CHECK_EQ_MSG(0, r.lr[9], "prlimit64 read: %ld", r.lr[9]);
	ATF_CHECK_EQ_MSG(-LINUX_EPERM, r.lr[5], "prlimit64 write: %ld",
	    r.lr[5]);
	ATF_CHECK_EQ_MSG(-LINUX_ENOENT, r.lr[6], "lp/T/mem: %ld", r.lr[6]);
	ATF_CHECK_EQ_MSG(-LINUX_EPERM, r.lr[7], "lp/T/fd/0: %ld", r.lr[7]);
	/* Every Linux refusal above went through p_cancontrol(). */
	ATF_CHECK_MSG(r.refused2 >= r.refused1 + 6,
	    "kern.dq.control.refused %ju -> %ju over the Linux rows, want "
	    "+6 at least", (uintmax_t)r.refused1, (uintmax_t)r.refused2);
	/* FK3 review 1 L-1. */
	ATF_CHECK_EQ_MSG(-LINUX_EPERM, r.robust, "get_robust_list of L: %ld",
	    r.robust);
	/* (m) D-4: the unattached test process controls T. */
	memset(&m, 0, sizeof(m));
	ct_native(a.t, a.tpd, &m);
	ct_check_native(&m, 0, "unattached test process against T");
	ATF_CHECK_EQ_MSG(0, m.detach, "PT_DETACH: %s", strerror(m.detach));
	ct_linux(a.l, &m);
	ATF_CHECK_EQ_MSG(0, m.lr[10], "(m) get_robust_list of L: %ld",
	    m.lr[10]);
	ct_linux_target_end(lin, lchild);
	ct_target_end(a.tpd, gate, "T");
	dqt_fini(&c);
}
ATF_TC_CLEANUP(d1_unattached_target_refused, tc)
{

	ct_cleanup();
}

/*
 * D-2
 */

static void
d2_body(void *arg __unused, void *result)
{
	struct ct_res *r = result;
	pid_t c;
	int cpd, gate;

	memset(r, 0, sizeof(*r));
	c = ct_target(&cpd, &gate);
	r->refused0 = ct_refused();
	ct_native(c, cpd, r);
	ct_linux(c, r);
	r->refused1 = ct_refused();
	(void)close(gate);
	(void)pdwait(cpd, NULL, WEXITED, NULL, NULL);
}

ATF_TC_WITH_CLEANUP(d2_own_child_allowed);
ATF_TC_HEAD(d2_own_child_allowed, tc)
{
	atf_tc_set_md_var(tc, "descr", "D-2 (FK3): an attached P controls "
	    "its own attached child C through every D-1 route (0 each; the "
	    "Linux rows: attach and detach 0, 8 bytes read and written back, "
	    "pidfd_getfd 0, prlimit64 write 0, mem and fd/0 open 0); "
	    "kern.dq.control.refused unchanged");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.arch", "amd64");
}
ATF_TC_BODY(d2_own_child_allowed, tc)
{
	struct dqt_achild ch;
	struct dqt_ctl c;
	struct ct_res r;
	int i;

	ct_setup(tc);
	dqt_init(&c);
	dqt_attach_spawn(&c, &ch, d2_body, NULL);
	dqt_attach_collect(&ch, &r, sizeof(r));
	ct_check_native(&r, 0, "attached P against its child");
	ATF_CHECK_EQ_MSG(0, r.detach, "PT_DETACH: %s", strerror(r.detach));
	ATF_CHECK_MSG(WIFEXITED(r.linux_status) &&
	    WEXITSTATUS(r.linux_status) == 0, LINUX_HELPER " exited %#x",
	    r.linux_status);
	ATF_CHECK_EQ_MSG(0, r.lr[0], "Linux PTRACE_ATTACH: %ld", r.lr[0]);
	ATF_CHECK_EQ_MSG(0, r.lr[8], "Linux PTRACE_DETACH: %ld", r.lr[8]);
	ATF_CHECK_EQ_MSG(8, r.lr[1], "process_vm_readv: %ld", r.lr[1]);
	ATF_CHECK_EQ_MSG(8, r.lr[2], "process_vm_writev: %ld", r.lr[2]);
	for (i = 3; i <= 7; i++)
		ATF_CHECK_EQ_MSG(0, r.lr[i], "Linux row %d: %ld", i, r.lr[i]);
	ATF_CHECK_EQ_MSG(0, r.lr[9], "prlimit64 read: %ld", r.lr[9]);
	ATF_CHECK_EQ_MSG(r.refused0, r.refused1, "kern.dq.control.refused "
	    "%ju -> %ju", (uintmax_t)r.refused0, (uintmax_t)r.refused1);
	dqt_fini(&c);
}
ATF_TC_CLEANUP(d2_own_child_allowed, tc)
{

	ct_cleanup();
}

/*
 * D-3
 */

static void
d3_body(void *arg, void *result)
{
	struct ct_arg *a = arg;
	struct ct_res *r = result;
	audit_token_t own;

	memset(r, 0, sizeof(*r));
	r->refused0 = ct_refused();
	if (pin_audit_token_get(-1, 0, 0, &own) != 0)
		r->set = -1;
	else
		r->set = pin_responsibility_set(a->tpd, &own, 0) == 0 ? 0 :
		    errno;
	r->refused1 = ct_refused();
}

ATF_TC(d3_self_follow_unchanged);
ATF_TC_HEAD(d3_self_follow_unchanged, tc)
{
	atf_tc_set_md_var(tc, "descr", "D-3 (FK3): an attached P's self "
	    "follow of an unattached pre-exec T still works (0; T is "
	    "follow-pending: PROC_DQ_STATUS); it is decided under "
	    "TDP2_DQ_ATTACH, not by p_cancontrol() (kern.dq.control.refused "
	    "unchanged)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(d3_self_follow_unchanged, tc)
{
	struct procctl_dq_status ds;
	struct dqt_achild ch;
	struct dqt_ctl c;
	struct ct_arg a;
	struct ct_res r;
	int gate;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	dqt_init(&c);
	a.t = ct_target(&a.tpd, &gate);
	a.jid = 0;
	dqt_attach_spawn(&c, &ch, d3_body, &a);
	dqt_attach_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ_MSG(0, r.set, "responsibility_set: %s", strerror(r.set));
	memset(&ds, 0, sizeof(ds));
	ATF_CHECK_EQ(0, procctl(P_PID, a.t, PROC_DQ_STATUS, &ds));
	ATF_CHECK_EQ_MSG((uint32_t)PROC_DQ_FOLLOW, ds.flags, "status %#x",
	    ds.flags);
	ATF_CHECK_EQ_MSG(r.refused0, r.refused1, "kern.dq.control.refused "
	    "%ju -> %ju", (uintmax_t)r.refused0, (uintmax_t)r.refused1);
	ct_target_end(a.tpd, gate, "T");
	dqt_fini(&c);
}

/*
 * D-6
 */

/*
 * P in jail jid before its attach (as P18's pre step), then attached to c,
 * then d6's routes; the result over a pipe.
 */
static void
d6_run(struct dqt_ctl *c, struct ct_arg *a, struct ct_res *r)
{
	int go[2], rdy[2], res[2], pd, status;
	pid_t pid;
	char b;

	ATF_REQUIRE_EQ(0, pipe(go));
	ATF_REQUIRE_EQ(0, pipe(rdy));
	ATF_REQUIRE_EQ(0, pipe(res));
	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		struct ct_res cr;

		(void)close(go[1]);
		(void)close(rdy[0]);
		(void)close(res[0]);
		memset(&cr, 0, sizeof(cr));
		cr.set = jail_attach(a->jid) == 0 ? 0 : errno;
		if (write(rdy[1], "r", 1) != 1 || read(go[0], &b, 1) != 1)
			_exit(DQT_EXIT_NOGO);
		if (cr.set == 0) {
			cr.refused0 = ct_refused();
			ct_native(a->t, a->tpd, &cr);
			cr.refused1 = ct_refused();
		}
		_exit(write(res[1], &cr, sizeof(cr)) == sizeof(cr) ? 0 : 121);
	}
	(void)close(go[0]);
	(void)close(rdy[1]);
	(void)close(res[1]);
	ATF_REQUIRE_EQ_MSG(1, read(rdy[0], &b, 1), "P did not get ready");
	ATF_REQUIRE_MSG(dq_attach(c->q, pd) == 0, "DQ_IOC_ATTACH: %s",
	    strerror(errno));
	ATF_REQUIRE_EQ(1, write(go[1], "g", 1));
	ATF_REQUIRE_EQ(sizeof(*r), dqt_read_full(res[0], r, sizeof(*r)));
	ATF_REQUIRE_EQ(0, pdwait(pd, &status, WEXITED, NULL, NULL));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "P exited %#x", status);
	(void)close(go[1]);
	(void)close(rdy[0]);
	(void)close(res[0]);
	(void)close(pd);
}

ATF_TC_WITH_CLEANUP(d6_invisible_target_esrch);
ATF_TC_HEAD(d6_invisible_target_esrch, tc)
{
	atf_tc_set_md_var(tc, "descr", "D-6 (FK3): an attached P in a jail "
	    "against T in prison0, which it cannot see: every native control "
	    "route but the fasttrap probe answers ESRCH, not EPERM (the dq "
	    "clause runs after visibility); kern.dq.control.refused "
	    "unchanged");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(d6_invisible_target_esrch, tc)
{
	struct dqt_ctl c;
	struct ct_arg a;
	struct ct_res r;
	int gate, i;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	ATF_REQUIRE_MSG(access(FASTTRAP_HELPER, X_OK) == 0, "%s: %s",
	    FASTTRAP_HELPER, strerror(errno));
	a.jid = jail_setv(JAIL_CREATE, "name", CT_JAIL, "path", "/",
	    "persist", NULL, NULL);
	ATF_REQUIRE_MSG(a.jid > 0, "jail_setv: %s", jail_errmsg);
	dqt_init(&c);
	a.t = ct_target(&a.tpd, &gate);
	d6_run(&c, &a, &r);
	ATF_REQUIRE_EQ_MSG(0, r.set, "P's jail_attach: %s", strerror(r.set));
	for (i = 0; i < CT_NATIVE; i++) {
		/* The probe's helper reports fasttrap's own answer. */
		if (i == 8)
			continue;
		ATF_CHECK_EQ_MSG(ESRCH, r.native[i], "%s: %d (%s), want ESRCH",
		    ct_native_name[i], r.native[i], r.native[i] > 0 ?
		    strerror(r.native[i]) : "-");
	}
	ATF_CHECK_MSG(r.native[8] != EPERM, "fasttrap MAKEPROBE: EPERM tells "
	    "a jailed P that T exists");
	ATF_CHECK_EQ_MSG(r.refused0, r.refused1, "kern.dq.control.refused "
	    "%ju -> %ju", (uintmax_t)r.refused0, (uintmax_t)r.refused1);
	ct_target_end(a.tpd, gate, "T");
	dqt_fini(&c);
}
ATF_TC_CLEANUP(d6_invisible_target_esrch, tc)
{
	int jid;

	jid = jail_getid(CT_JAIL);
	if (jid > 0)
		(void)jail_remove(jid);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, d1_unattached_target_refused);
	ATF_TP_ADD_TC(tp, d2_own_child_allowed);
	ATF_TP_ADD_TC(tp, d3_self_follow_unchanged);
	ATF_TP_ADD_TC(tp, d6_invisible_target_esrch);
	return (atf_no_error());
}
