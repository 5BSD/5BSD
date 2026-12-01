/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * DescriptorQueue stage 1c-iii-c: exec under a served root (D167, D175).
 * A tree holds a dynamic program, its libraries and its own copy of the
 * run-time linker.  The image is answered REAL; the ELF interpreter is
 * consulted at the served root and answered REAL of the tree's copy (the
 * test finds that copy among the process's mappings); #! interpreters
 * likewise.  AT_EXECPATH is the name in the served namespace: an absolute
 * name verbatim, a relative one joined lexically to the served cwd's
 * presented path.  An errno for the interpreter kills the new image.
 */

#include <sys/param.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/sysctl.h>
#include <sys/user.h>

#include <libutil.h>
#include <poll.h>
#include <signal.h>

#include "dqt_tree.h"

#define	HELPER	"dq_exec_helper"

/* Copy src to dir/dst (dst absolute), creating its directories. */
static void
copy_into(const char *dir, const char *src, const char *dst, mode_t mode)
{
	char path[PATH_MAX], buf[65536], *p;
	ssize_t n;
	int in, out;

	snprintf(path, sizeof(path), "%s%s", dir, dst);
	for (p = path + strlen(dir) + 1; (p = strchr(p, '/')) != NULL; p++) {
		*p = '\0';
		(void)mkdir(path, 0755);
		*p = '/';
	}
	in = open(src, O_RDONLY);
	ATF_REQUIRE_MSG(in >= 0, "%s: %s", src, strerror(errno));
	out = open(path, O_CREAT | O_TRUNC | O_WRONLY, mode);
	ATF_REQUIRE_MSG(out >= 0, "%s: %s", path, strerror(errno));
	while ((n = read(in, buf, sizeof(buf))) > 0)
		ATF_REQUIRE(write(out, buf, n) == n);
	close(in);
	close(out);
}

/* The tree: /bin/helper, its libraries, /libexec/ld-elf.so.1, scripts. */
static void
make_exec_tree(const atf_tc_t *tc, const char *dir)
{
	char helper[PATH_MAX], cmd[PATH_MAX + 64], line[PATH_MAX];
	FILE *f;

	ATF_REQUIRE(mkdir(dir, 0755) == 0);
	snprintf(helper, sizeof(helper), "%s/%s",
	    atf_tc_get_config_var(tc, "srcdir"), HELPER);
	copy_into(dir, helper, "/bin/helper", 0755);
	copy_into(dir, "/libexec/ld-elf.so.1", "/libexec/ld-elf.so.1", 0555);
	snprintf(cmd, sizeof(cmd), "ldd -f '%%p\\n' %s", helper);
	f = popen(cmd, "r");
	ATF_REQUIRE(f != NULL);
	while (fgets(line, sizeof(line), f) != NULL) {
		line[strcspn(line, "\n")] = '\0';
		if (line[0] == '/')
			copy_into(dir, line, line, 0444);
	}
	pclose(f);
	dqt_tree_symlink(dir, "lnk", "bin");
	dqt_tree_file(dir, "s.sh", "#!/bin/helper\n");
	dqt_tree_file(dir, "rel.sh", "#!bin/helper\n");
	{
		char p[PATH_MAX];

		snprintf(p, sizeof(p), "%s/s.sh", dir);
		ATF_REQUIRE(chmod(p, 0755) == 0);
		snprintf(p, sizeof(p), "%s/rel.sh", dir);
		ATF_REQUIRE(chmod(p, 0755) == 0);
	}
}

struct xrun {
	char	out[4096];
	int	status;
	pid_t	pid;
};

/*
 * Exec path in a child attached with the served root and cwd, after
 * chdir(cwd) when cwd is not NULL; the image's standard output comes
 * back.  With waitfn, it is called with the child's pid while the image
 * waits on its standard input.
 */
static void
xrun(struct dqt_tree *s, const char *cwd, const char *path, bool wait,
    void (*waitfn)(struct dqt_tree *, pid_t, void *), void *arg, struct xrun *x)
{
	char *argv[3];
	int ready[2], go[2], outp[2], inp[2], pd;
	ssize_t n;
	size_t len;
	pid_t pid;
	char c;

	memset(x, 0, sizeof(*x));
	ATF_REQUIRE(pipe(ready) == 0 && pipe(go) == 0 && pipe(outp) == 0 &&
	    pipe(inp) == 0);
	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(s->q);
		close(s->bfd);
		(void)write(ready[1], "r", 1);
		if (read(go[0], &c, 1) != 1)
			_exit(1);
		if (cwd != NULL && chdir(cwd) != 0) {
			dprintf(outp[1], "chdir %d\n", errno);
			_exit(126);
		}
		dup2(outp[1], STDOUT_FILENO);
		dup2(inp[0], STDIN_FILENO);
		/*
		 * The image must not hold the write end of its own standard
		 * input, or it never sees end-of-file.
		 */
		close(inp[1]);
		close(outp[0]);
		argv[0] = __DECONST(char *, path);
		argv[1] = __DECONST(char *, wait ? "wait" : NULL);
		argv[2] = NULL;
		execve(path, argv, NULL);
		dprintf(outp[1], "execve %d\n", errno);
		_exit(127);
	}
	close(outp[1]);
	close(inp[0]);
	ATF_REQUIRE(read(ready[0], &c, 1) == 1);
	ATF_REQUIRE(dq_attach_starts(s->q, pd, s->sroot, s->sroot) == 0);
	ATF_REQUIRE(write(go[1], "g", 1) == 1);
	x->pid = pid;
	if (waitfn != NULL) {
		/* The image printed its lines before it waits. */
		len = 0;
		while (len < sizeof(x->out) - 1 && strstr(x->out, "argv") ==
		    NULL && (n = read(outp[0], x->out + len,
		    sizeof(x->out) - 1 - len)) > 0)
			len += n;
		waitfn(s, pid, arg);
	} else
		len = 0;
	close(inp[1]);
	while (len < sizeof(x->out) - 1 &&
	    (n = read(outp[0], x->out + len, sizeof(x->out) - 1 - len)) > 0)
		len += n;
	x->out[len] = '\0';
	ATF_REQUIRE(waitpid(pid, &x->status, 0) == pid);
	close(outp[0]);
	close(ready[0]); close(ready[1]);
	close(go[0]); close(go[1]);
	close(pd);
}

static void
check_line(const struct xrun *x, const char *want)
{

	ATF_CHECK_MSG(strstr(x->out, want) != NULL,
	    "\"%s\" not in output:\n%s", want, x->out);
}

DQT_TREE_TC(exec_default_eacces);
ATF_TC_BODY(exec_default_eacces, tc)
{
	struct dqt_tree s;
	struct xrun x;

	make_exec_tree(tc, "t");
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT);
	xrun(&s, NULL, "/bin/helper", false, NULL, NULL, &x);
	check_line(&x, "execve 13\n");
	dqt_tree_stop(&s);
}

DQT_TREE_TC(exec_real_execpath);
ATF_TC_BODY(exec_real_execpath, tc)
{
	struct dqt_tree s;
	struct xrun x;

	make_exec_tree(tc, "t");
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT | DQ_TREE_F_EXEC_REAL);
	/* An absolute name: verbatim. */
	xrun(&s, NULL, "/bin/helper", false, NULL, NULL, &x);
	ATF_CHECK(WIFEXITED(x.status) && WEXITSTATUS(x.status) == 0);
	check_line(&x, "execpath=/bin/helper\n");
	check_line(&x, "cwd=/\n");
	/* A relative name: joined to the served cwd. */
	xrun(&s, "/bin", "./helper", false, NULL, NULL, &x);
	ATF_CHECK(WIFEXITED(x.status) && WEXITSTATUS(x.status) == 0);
	check_line(&x, "execpath=/bin/helper\n");
	check_line(&x, "cwd=/bin\n");
	/*
	 * Through a symlinked served directory: the lexical join keeps the
	 * link (documented; IS_PATH would give the resolved name).
	 */
	xrun(&s, "/", "lnk/helper", false, NULL, NULL, &x);
	ATF_CHECK(WIFEXITED(x.status) && WEXITSTATUS(x.status) == 0);
	check_line(&x, "execpath=/lnk/helper\n");
	dqt_tree_stop(&s);
}

struct interp_arg {
	char	want[PATH_MAX];
	bool	found;
};

static void
find_interp(struct dqt_tree *s __unused, pid_t pid, void *arg)
{
	struct interp_arg *a = arg;
	struct kinfo_vmentry *kve;
	int cnt, i;

	kve = kinfo_getvmmap(pid, &cnt);
	if (kve == NULL)
		return;
	for (i = 0; i < cnt; i++)
		if (strcmp(kve[i].kve_path, a->want) == 0)
			a->found = true;
	free(kve);
}

DQT_TREE_TC(interp_from_tree);
ATF_TC_BODY(interp_from_tree, tc)
{
	struct dqt_tree s;
	struct xrun x;
	struct interp_arg a;
	struct dqt_tree_ev *e;
	int i, n;

	make_exec_tree(tc, "t");
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT | DQ_TREE_F_EXEC_REAL);
	memset(&a, 0, sizeof(a));
	snprintf(a.want, sizeof(a.want), "%s/libexec/ld-elf.so.1", s.backing);
	xrun(&s, NULL, "/bin/helper", true, find_interp, &a, &x);
	ATF_CHECK(WIFEXITED(x.status) && WEXITSTATUS(x.status) == 0);
	ATF_CHECK_MSG(a.found, "%s is not mapped: the interpreter did not "
	    "come from the tree", a.want);
	/* The interpreter was consulted at the served root (class 3). */
	n = 0;
	pthread_mutex_lock(&s.mtx);
	for (i = 0; i < s.nev; i++) {
		e = &s.ev[i];
		if (e->op != DQ_ROP_EXEC_INTERP)
			continue;
		n++;
		ATF_CHECK_EQ(DQ_START_SERVED, e->start_kind);
		ATF_CHECK_EQ(s.rootid, e->start);
		ATF_CHECK_EQ(DQ_RCLASS_KERNEL, e->rclass);
		ATF_CHECK_EQ(DQ_RACCEPT(DQ_RESOLVE_REAL), e->accept);
	}
	pthread_mutex_unlock(&s.mtx);
	ATF_CHECK(n >= 1);
	dqt_tree_stop(&s);
}

DQT_TREE_TC(shell_interp);
ATF_TC_BODY(shell_interp, tc)
{
	struct dqt_tree s;
	struct xrun x;

	make_exec_tree(tc, "t");
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT | DQ_TREE_F_EXEC_REAL);
	/* #! from the tree: the interpreter runs with the script. */
	xrun(&s, NULL, "/s.sh", false, NULL, NULL, &x);
	ATF_CHECK(WIFEXITED(x.status) && WEXITSTATUS(x.status) == 0);
	check_line(&x, "argv0=/bin/helper\n");
	check_line(&x, "argv1=/s.sh\n");
	check_line(&x, "execpath=/bin/helper\n");
	/* A relative #! interpreter under a served cwd: EXDEV (D175). */
	xrun(&s, NULL, "/rel.sh", false, NULL, NULL, &x);
	check_line(&x, "execve 18\n");
	dqt_tree_stop(&s);
}

static int
interp_enoent(struct dqt_tree *s, const struct dq_event *ev,
    const struct dq_resolve_body *rb, const char *path __unused)
{

	if (rb->drs_op != DQ_ROP_EXEC_INTERP)
		return (0);
	(void)dq_reply_resolve_errno(s->q, ev->de_id, ENOENT);
	return (1);
}

/*
 * The interpreter is consulted after exec_new_vmspace: an errno kills
 * the new image (the old one is gone), as 1c-i's class-3 lookups do.
 */
DQT_TREE_TC(interp_errno_kills);
ATF_TC_BODY(interp_errno_kills, tc)
{
	struct dqt_tree s;
	struct xrun x;

	make_exec_tree(tc, "t");
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT | DQ_TREE_F_EXEC_REAL);
	s.hook = interp_enoent;
	xrun(&s, NULL, "/bin/helper", false, NULL, NULL, &x);
	ATF_CHECK_MSG(WIFSIGNALED(x.status), "status %#x, output:\n%s",
	    x.status, x.out);
	ATF_CHECK(strstr(x.out, "execve") == NULL);
	dqt_tree_stop(&s);
}

/*
 * An exec held inside its commit (exec guard BX-0): the ELF interpreter
 * is consulted after exec_new_vmspace, with P_INEXEC set, so withholding
 * its answer holds the exec there.  The hook keeps a copy of the event
 * and wakes the test; the release answers it as the tree would.
 */
struct hold {
	pthread_mutex_t	 mtx;
	pthread_cond_t	 cv;
	bool		 held;
	pid_t		 pid;		/* the exec'ing process */
	struct dq_event	*ev;		/* a copy, de_size bytes */
};

static int
hold_interp(struct dqt_tree *s, const struct dq_event *ev,
    const struct dq_resolve_body *rb, const char *path __unused)
{
	struct hold *h = s->hookarg;

	if (rb->drs_op != DQ_ROP_EXEC_INTERP)
		return (0);
	pthread_mutex_lock(&h->mtx);
	if (h->held) {
		pthread_mutex_unlock(&h->mtx);
		return (0);
	}
	h->ev = malloc(ev->de_size);
	if (h->ev == NULL) {
		pthread_mutex_unlock(&h->mtx);
		return (0);
	}
	memcpy(h->ev, ev, ev->de_size);
	h->pid = ev->de_caller.dc_pid;
	h->held = true;
	pthread_cond_broadcast(&h->cv);
	pthread_mutex_unlock(&h->mtx);
	return (1);
}

/* Wait (no deadline: the test case's timeout bounds it) for the hold. */
static pid_t
hold_wait(struct hold *h)
{
	pid_t pid;

	pthread_mutex_lock(&h->mtx);
	while (!h->held)
		pthread_cond_wait(&h->cv, &h->mtx);
	pid = h->pid;
	pthread_mutex_unlock(&h->mtx);
	return (pid);
}

/* Answer the held event as the tree would; the next one may be held. */
static void
hold_release(struct dqt_tree *s, struct hold *h)
{
	struct dq_event *ev;

	pthread_mutex_lock(&h->mtx);
	ATF_REQUIRE(h->held);
	ev = h->ev;
	ATF_REQUIRE_EQ(0, dq_serve_tree(s->tree, ev, ev + 1,
	    ev->de_size - sizeof(*ev)));
	free(ev);
	h->ev = NULL;
	h->held = false;
	pthread_mutex_unlock(&h->mtx);
}

/* Nothing to read yet on a pipe (O_NONBLOCK read: EAGAIN). */
static bool
pipe_empty(int fd)
{
	char c;
	int fl;
	bool empty;

	fl = fcntl(fd, F_GETFL);
	(void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
	empty = read(fd, &c, 1) == -1 && errno == EAGAIN;
	(void)fcntl(fd, F_SETFL, fl);
	return (empty);
}

/*
 * A pdfork'ed child attached with the served root: it waits for go, then
 * runs fn.  Returns its pid; *pdp is its process descriptor.
 */
static pid_t
held_child(struct dqt_tree *s, void (*fn)(void *), void *arg, int *pdp)
{
	int ready[2], go[2];
	pid_t pid;
	char c;

	ATF_REQUIRE(pipe(ready) == 0 && pipe(go) == 0);
	pid = pdfork(pdp, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(s->q);
		close(s->bfd);
		(void)write(ready[1], "r", 1);
		if (read(go[0], &c, 1) != 1)
			_exit(1);
		fn(arg);
		_exit(127);
	}
	ATF_REQUIRE(read(ready[0], &c, 1) == 1);
	ATF_REQUIRE(dq_attach_starts(s->q, *pdp, s->sroot, s->sroot) == 0);
	ATF_REQUIRE(write(go[1], "g", 1) == 1);
	close(ready[0]); close(ready[1]);
	close(go[0]); close(go[1]);
	return (pid);
}

struct held_arg {
	int	out;		/* the image's standard output */
	int	resumed;	/* the vfork parent writes here once back */
};

static void
held_exec(void *argp)
{
	struct held_arg *a = argp;
	char *argv[] = { __DECONST(char *, "/bin/helper"), NULL };

	dup2(a->out, STDOUT_FILENO);
	execve("/bin/helper", argv, NULL);
}

static void
held_vfork(void *argp)
{
	struct held_arg *a = argp;
	char *argv[] = { __DECONST(char *, "/bin/helper"), NULL };
	int status;
	pid_t pid;

	pid = vfork();
	if (pid == -1)
		_exit(125);
	if (pid == 0) {
		dup2(a->out, STDOUT_FILENO);
		execve("/bin/helper", argv, NULL);
		_exit(127);
	}
	(void)write(a->resumed, "r", 1);
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
		_exit(126);
	_exit(WEXITSTATUS(status));
}

/*
 * The held interpreter lookup is a kernel lookup: kern.dq.kernel_deadline_ms
 * (and kern.dq.default_deadline_ms above it) bound it, 5 s by default.  A
 * loaded guest can take longer than that between the hold and the waits
 * this case watches for, and the lookup then fails closed, so this case
 * bounds the hold by its own timeout instead.  Those two knobs are the
 * whole guest's: while the case runs, any other dq lookup waits as long,
 * so nothing may run beside it (is.exclusive; review 2 S8).
 */
#define	KERNEL_DEADLINE		"kern.dq.kernel_deadline_ms"
#define	DEFAULT_DEADLINE	"kern.dq.default_deadline_ms"

ATF_TC_WITH_CLEANUP(exec_held_at_interp);
ATF_TC_HEAD(exec_held_at_interp, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "180");
	atf_tc_set_md_var(tc, "is.exclusive", "true");
}
ATF_TC_BODY(exec_held_at_interp, tc)
{
	struct dqt_sleepwatch w;
	struct pollfd pfd[2];
	struct dqt_tree s;
	int sleeps;
	struct hold h;
	struct held_arg a;
	struct rlimit rl;
	int mib[5], outp[2], resp[2], rlp[2], pd, kpd, status, ms;
	size_t len;
	pid_t pid, held, k;

	ms = atoi(atf_tc_get_md_var(tc, "timeout")) * 1000;
	ATF_REQUIRE(ms > 0);
	dqt_sysctl_save_set_int(DEFAULT_DEADLINE, ms);
	dqt_sysctl_save_set_int(KERNEL_DEADLINE, ms);
	make_exec_tree(tc, "t");
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT | DQ_TREE_F_EXEC_REAL);
	memset(&h, 0, sizeof(h));
	ATF_REQUIRE_EQ(0, pthread_mutex_init(&h.mtx, NULL));
	ATF_REQUIRE_EQ(0, pthread_cond_init(&h.cv, NULL));
	s.hookarg = &h;
	s.hook = hold_interp;
	ATF_REQUIRE(pipe(outp) == 0 && pipe(resp) == 0 && pipe(rlp) == 0);
	a.out = outp[1];
	a.resumed = resp[1];

	/*
	 * The sleep watch for the "inexec" wait below, started first: it is
	 * up before the exec is held, and its start does not run into the
	 * lookup's deadline.
	 */
	ATF_REQUIRE_EQ_MSG(0, dqt_sleepwatch_start(&w, "inexec"),
	    "dtrace on sched:::sleep (dtraceall preloaded?)");
	/* An attached child's exec, held at its interpreter. */
	pid = held_child(&s, held_exec, &a, &pd);
	held = hold_wait(&h);
	ATF_CHECK_EQ(pid, held);
	/* p_candebug: a process in exec cannot be traced. */
	errno = 0;
	ATF_CHECK_EQ(-1, ptrace(PT_ATTACH, held, NULL, 0));
	ATF_CHECK_EQ(EBUSY, errno);
	/*
	 * (DQ_IOC_ATTACH's refusal of a process in exec is pinned by
	 * dq_execguard_test:exec_held_attach_ebusy: this process is
	 * attached already, which ATTACH refuses the same way.)
	 *
	 * kern.proc.rlimit waits in execve_block_wait ("inexec"): the
	 * sleep is the event (dtrace's sched:::sleep, watched from above).
	 */
	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_RLIMIT;
	mib[3] = held;
	mib[4] = RLIMIT_NOFILE;
	k = pdfork(&kpd, 0);
	ATF_REQUIRE(k >= 0);
	if (k == 0) {
		len = sizeof(rl);
		if (sysctl(mib, nitems(mib), &rl, &len, NULL, 0) != 0)
			_exit(1);
		(void)write(rlp[1], &rl, sizeof(rl));
		_exit(0);
	}
	ATF_CHECK_MSG(dqt_sleepwatch_next_before(&w, k, kpd),
	    "kern.proc.rlimit does not wait for the exec");
	dqt_sleepwatch_stop(&w);
	ATF_CHECK(pipe_empty(rlp[0]));
	hold_release(&s, &h);
	ATF_REQUIRE_EQ((ssize_t)sizeof(rl), read(rlp[0], &rl, sizeof(rl)));
	ATF_CHECK(rl.rlim_cur > 0);
	ATF_REQUIRE_EQ(k, waitpid(k, &status, 0));
	ATF_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	close(kpd);
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "held exec: status %#x", status);
	close(pd);

	/*
	 * A vfork parent waits through the held exec of its child; the watch
	 * is started before the exec is held, as above.
	 */
	ATF_REQUIRE_EQ_MSG(0, dqt_sleepwatch_start(&w, "ppwait"),
	    "dtrace on sched:::sleep (dtraceall preloaded?)");
	pid = held_child(&s, held_vfork, &a, &pd);
	held = hold_wait(&h);
	ATF_CHECK(held != pid);
	/*
	 * The parent writes only once vfork returns, which needs the
	 * child's exec to finish.  After the hold (sleeps reported before
	 * it drained) it sleeps in its vfork wait twice more, as it does
	 * every second while it waits, without writing: a parent released
	 * early writes instead.
	 */
	dqt_sleepwatch_drain(&w);
	for (sleeps = 0; sleeps < 2;) {
		pfd[0].fd = w.fd;
		pfd[0].events = POLLIN;
		pfd[1].fd = resp[0];
		pfd[1].events = POLLIN;
		ATF_REQUIRE(poll(pfd, 2, INFTIM) > 0);
		ATF_REQUIRE_MSG(pfd[1].revents == 0,
		    "the vfork parent did not wait");
		ATF_REQUIRE_MSG(dqt_sleepwatch_any(&w, &k), "dtrace exited");
		if (k == pid)
			sleeps++;
	}
	dqt_sleepwatch_stop(&w);
	ATF_CHECK_MSG(pipe_empty(resp[0]), "the vfork parent did not wait");
	hold_release(&s, &h);
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "vfork parent: status %#x", status);
	ATF_CHECK(!pipe_empty(resp[0]));
	close(pd);
	dqt_tree_stop(&s);
}

ATF_TC_CLEANUP(exec_held_at_interp, tc)
{

	(void)dqt_sysctl_restore(KERNEL_DEADLINE);
	(void)dqt_sysctl_restore(DEFAULT_DEADLINE);
}

/*
 * A SIGKILL that ends an exec past its point of no return: the attached
 * child's exec is held at its served interpreter lookup, after the old
 * address space is gone (exec_new_vmspace() comes before load_interp()),
 * and the kill ends that lookup.  The process dies of the SIGKILL, as it
 * does when the kill lands anywhere else; do_execve()'s "no more process"
 * exit gave SIGABRT (2026-11-30-sigkill-during-threaded-exec-sigabrt-
 * under-dqpass.md).  The held event is dropped unanswered: its waiter is
 * gone.
 */
ATF_TC_WITH_CLEANUP(held_interp_sigkill);
ATF_TC_HEAD(held_interp_sigkill, tc)
{
	atf_tc_set_md_var(tc, "descr", "a SIGKILL that ends an exec at its "
	    "served interpreter lookup, past the point of no return, kills "
	    "the process with SIGKILL, not SIGABRT");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "180");
	/* The case raises the whole guest's dq lookup deadlines, as below. */
	atf_tc_set_md_var(tc, "is.exclusive", "true");
}
ATF_TC_BODY(held_interp_sigkill, tc)
{
	struct dqt_tree s;
	struct hold h;
	struct held_arg a;
	int outp[2], resp[2], pd, status, ms;
	pid_t pid, held;

	ms = atoi(atf_tc_get_md_var(tc, "timeout")) * 1000;
	dqt_sysctl_save_set_int(DEFAULT_DEADLINE, ms);
	dqt_sysctl_save_set_int(KERNEL_DEADLINE, ms);
	make_exec_tree(tc, "t");
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT | DQ_TREE_F_EXEC_REAL);
	memset(&h, 0, sizeof(h));
	ATF_REQUIRE_EQ(0, pthread_mutex_init(&h.mtx, NULL));
	ATF_REQUIRE_EQ(0, pthread_cond_init(&h.cv, NULL));
	s.hookarg = &h;
	s.hook = hold_interp;
	ATF_REQUIRE(pipe(outp) == 0 && pipe(resp) == 0);
	a.out = outp[1];
	a.resumed = resp[1];
	pid = held_child(&s, held_exec, &a, &pd);
	held = hold_wait(&h);
	ATF_CHECK_EQ(pid, held);
	ATF_REQUIRE_EQ(0, kill(pid, SIGKILL));
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_CHECK_MSG(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
	    "status %#x", status);
	pthread_mutex_lock(&h.mtx);
	free(h.ev);
	h.ev = NULL;
	h.held = false;
	pthread_mutex_unlock(&h.mtx);
	close(pd);
	dqt_tree_stop(&s);
}
ATF_TC_CLEANUP(held_interp_sigkill, tc)
{

	(void)dqt_sysctl_restore(KERNEL_DEADLINE);
	(void)dqt_sysctl_restore(DEFAULT_DEADLINE);
}

/*
 * R1 pin (kernel-identity-and-coalitions.md 3.3,
 * responsibility_test:in_exec_ebusy, kept here beside the means to hold an
 * exec): responsibility_set(2) refuses a process in exec (P_INEXEC) with
 * EBUSY, as it does a process that has executed, and the refusal leaves
 * the exec to finish.  The call is made through syscall(2) at the number
 * syscalls.master reserves for it, so the case fails with ENOSYS on a tree
 * that only reserves it.
 */
#define	PIN_SYS_responsibility_set	1023

ATF_TC_WITH_CLEANUP(responsibility_in_exec_ebusy);
ATF_TC_HEAD(responsibility_in_exec_ebusy, tc)
{
	atf_tc_set_md_var(tc, "descr", "responsibility_set(2) on a process "
	    "whose exec is held inside its commit is EBUSY");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "180");
	/* The case raises the whole guest's dq lookup deadlines, as above. */
	atf_tc_set_md_var(tc, "is.exclusive", "true");
}
ATF_TC_BODY(responsibility_in_exec_ebusy, tc)
{
	struct dqt_tree s;
	struct hold h;
	struct held_arg a;
	int outp[2], resp[2], pd, status, ms, rv, error;
	pid_t pid, held;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	ms = atoi(atf_tc_get_md_var(tc, "timeout")) * 1000;
	dqt_sysctl_save_set_int(DEFAULT_DEADLINE, ms);
	dqt_sysctl_save_set_int(KERNEL_DEADLINE, ms);
	make_exec_tree(tc, "t");
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT | DQ_TREE_F_EXEC_REAL);
	memset(&h, 0, sizeof(h));
	ATF_REQUIRE_EQ(0, pthread_mutex_init(&h.mtx, NULL));
	ATF_REQUIRE_EQ(0, pthread_cond_init(&h.cv, NULL));
	s.hookarg = &h;
	s.hook = hold_interp;
	ATF_REQUIRE(pipe(outp) == 0 && pipe(resp) == 0);
	a.out = outp[1];
	a.resumed = resp[1];
	pid = held_child(&s, held_exec, &a, &pd);
	held = hold_wait(&h);
	ATF_CHECK_EQ(pid, held);
	rv = syscall(PIN_SYS_responsibility_set, pd, NULL, 0);
	error = rv == -1 ? errno : 0;
	ATF_CHECK_EQ_MSG(EBUSY, error, "in exec: %s", strerror(error));
	hold_release(&s, &h);
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "held exec: status %#x", status);
	close(pd);
	dqt_tree_stop(&s);
}
ATF_TC_CLEANUP(responsibility_in_exec_ebusy, tc)
{

	(void)dqt_sysctl_restore(KERNEL_DEADLINE);
	(void)dqt_sysctl_restore(DEFAULT_DEADLINE);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, exec_default_eacces);
	ATF_TP_ADD_TC(tp, exec_real_execpath);
	ATF_TP_ADD_TC(tp, interp_from_tree);
	ATF_TP_ADD_TC(tp, shell_interp);
	ATF_TP_ADD_TC(tp, interp_errno_kills);
	ATF_TP_ADD_TC(tp, exec_held_at_interp);
	ATF_TP_ADD_TC(tp, held_interp_sigkill);
	ATF_TP_ADD_TC(tp, responsibility_in_exec_ebusy);
	return (atf_no_error());
}
