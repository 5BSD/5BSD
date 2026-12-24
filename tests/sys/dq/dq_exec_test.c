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
 * name verbatim, a relative one FreeBSD's resolved name presented by the
 * one rule (C13; the lexical join with the served cwd's presented path
 * only when that has no presented form).  kern.proc.pathname follows the
 * one rule for an attached viewer with a served root (owner Q1 = (b),
 * C13): the image's path relative to the root, ENOENT outside it; every
 * other viewer sees the real path.  An errno for the interpreter kills the
 * new image.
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

/*
 * Copy prog's shared libraries from the system's /lib and /usr/lib into
 * dir at the same names (ldd(1)); a library found elsewhere (a run path)
 * is the caller's to place.
 */
static void
copy_libs(const char *dir, const char *prog)
{
	char cmd[PATH_MAX + 64], line[PATH_MAX];
	FILE *f;

	snprintf(cmd, sizeof(cmd), "ldd -f '%%p\\n' %s", prog);
	f = popen(cmd, "r");
	ATF_REQUIRE(f != NULL);
	while (fgets(line, sizeof(line), f) != NULL) {
		line[strcspn(line, "\n")] = '\0';
		if (strncmp(line, "/lib/", 5) == 0 ||
		    strncmp(line, "/usr/lib/", 9) == 0)
			copy_into(dir, line, line, 0444);
	}
	pclose(f);
}

/* The tree: /bin/helper, its libraries, /libexec/ld-elf.so.1, scripts. */
static void
make_exec_tree(const atf_tc_t *tc, const char *dir)
{
	char helper[PATH_MAX];

	ATF_REQUIRE(mkdir(dir, 0755) == 0);
	snprintf(helper, sizeof(helper), "%s/%s",
	    atf_tc_get_config_var(tc, "srcdir"), HELPER);
	copy_into(dir, helper, "/bin/helper", 0755);
	copy_into(dir, "/libexec/ld-elf.so.1", "/libexec/ld-elf.so.1", 0555);
	copy_libs(dir, helper);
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
 * Exec path (argument arg1, or none) in a child attached with the served
 * root and cwd, after chdir(cwd) when cwd is not NULL; the image's
 * standard output comes back.  With waitfn (arg1 "wait"), it is called
 * with the child's pid while the image waits on its standard input.
 */
static void
xrun(struct dqt_tree *s, const char *cwd, const char *path, const char *arg1,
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
		argv[1] = __DECONST(char *, arg1);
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
	xrun(&s, NULL, "/bin/helper", NULL, NULL, NULL, &x);
	check_line(&x, "execve 13\n");
	dqt_tree_stop(&s);
}

/*
 * The chroot(8) oracle: path run unattached with its root at the backing
 * tree (dir) and its cwd at cwd (NULL: the root), as a chroot gives
 * FreeBSD's answers.  The image's standard output comes back.
 */
static void
crun(const char *dir, const char *cwd, const char *path, const char *arg1,
    struct xrun *x)
{
	char *argv[3];
	int outp[2];
	ssize_t n;
	size_t len;
	pid_t pid;

	memset(x, 0, sizeof(*x));
	ATF_REQUIRE(pipe(outp) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(outp[0]);
		if (chroot(dir) != 0 || chdir(cwd != NULL ? cwd : "/") != 0) {
			dprintf(outp[1], "chroot %d\n", errno);
			_exit(126);
		}
		dup2(outp[1], STDOUT_FILENO);
		argv[0] = __DECONST(char *, path);
		argv[1] = __DECONST(char *, arg1);
		argv[2] = NULL;
		execve(path, argv, NULL);
		dprintf(outp[1], "execve %d\n", errno);
		_exit(127);
	}
	close(outp[1]);
	len = 0;
	while (len < sizeof(x->out) - 1 &&
	    (n = read(outp[0], x->out + len, sizeof(x->out) - 1 - len)) > 0)
		len += n;
	x->out[len] = '\0';
	ATF_REQUIRE(waitpid(pid, &x->status, 0) == pid);
	close(outp[0]);
	x->pid = pid;
}

/* The value of the "key=" line of out, "<none>" without one. */
static void
line_of(const char *out, const char *key, char *val, size_t len)
{
	const char *p;
	size_t klen, n;

	klen = strlen(key);
	for (p = out; p != NULL && *p != '\0'; p = strchr(p, '\n'),
	    p = p != NULL ? p + 1 : NULL) {
		if (strncmp(p, key, klen) != 0)
			continue;
		n = strcspn(p + klen, "\n");
		snprintf(val, len, "%.*s", (int)n, p + klen);
		return;
	}
	strlcpy(val, "<none>", len);
}

/* The served run's "key=" line equals the chroot(8) oracle's. */
static void
check_oracle(const struct xrun *x, const struct xrun *o, const char *key)
{
	char a[PATH_MAX], b[PATH_MAX];

	line_of(x->out, key, a, sizeof(a));
	line_of(o->out, key, b, sizeof(b));
	ATF_CHECK_MSG(strcmp(a, b) == 0, "%s: served \"%s\", chroot \"%s\"",
	    key, a, b);
}

/*
 * One exec form, served and under the chroot(8) oracle: the image's
 * AT_EXECPATH and kern.proc.pathname as the program sees them.
 */
static void
execpath_row(struct dqt_tree *s, const char *cwd, const char *path,
    const char *execpath, const char *pathname)
{
	struct xrun x, o;
	char want[PATH_MAX + 16];

	xrun(s, cwd, path, NULL, NULL, NULL, &x);
	ATF_CHECK_MSG(WIFEXITED(x.status) && WEXITSTATUS(x.status) == 0,
	    "%s from %s: status %#x", path, cwd != NULL ? cwd : "/",
	    x.status);
	snprintf(want, sizeof(want), "execpath=%s\n", execpath);
	check_line(&x, want);
	snprintf(want, sizeof(want), "pathname=%s\n", pathname);
	check_line(&x, want);
	crun(s->backing, cwd, path, NULL, &o);
	ATF_CHECK_MSG(WIFEXITED(o.status) && WEXITSTATUS(o.status) == 0,
	    "oracle %s from %s: status %#x", path, cwd != NULL ? cwd : "/",
	    o.status);
	check_oracle(&x, &o, "execpath=");
	check_oracle(&x, &o, "pathname=");
}

/*
 * AT_EXECPATH and the program's own kern.proc.pathname under a served
 * root (C13): FreeBSD's rules seen from the root, compared with chroot(8)
 * of the backing tree.  An absolute name is AT_EXECPATH verbatim; a
 * relative one is the resolved name (before C13 the lexical join with
 * the served cwd: "/bin/../bin/helper", "/lnk/helper"); kern.proc.pathname
 * is the resolved name relative to the root (before C13 the backing
 * path).
 */
DQT_TREE_TC(exec_real_execpath);
ATF_TC_BODY(exec_real_execpath, tc)
{
	struct dqt_tree s;

	make_exec_tree(tc, "t");
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT | DQ_TREE_F_EXEC_REAL);
	execpath_row(&s, NULL, "/bin/helper", "/bin/helper", "/bin/helper");
	execpath_row(&s, "/bin", "./helper", "/bin/helper", "/bin/helper");
	execpath_row(&s, "/bin", "../bin/helper", "/bin/helper",
	    "/bin/helper");
	/* Through a symbolic link to a directory: the resolved name. */
	execpath_row(&s, "/", "lnk/helper", "/bin/helper", "/bin/helper");
	execpath_row(&s, NULL, "/lnk/helper", "/lnk/helper", "/bin/helper");
	dqt_tree_stop(&s);
}

/*
 * The viewers of an image under a served root (C13, D197 as revised by
 * Q1 = (b)): the unattached test sees the real (backing) path, as before;
 * a viewer attached to the same queue with the same served root sees it
 * relative to the root, and its own image (the test program, outside the
 * root) and the unattached test's as ENOENT.  A forked child of the image
 * sees what its parent sees, and the image can run itself again by that
 * path (self_reexec).
 */
#define	BV_N	3

struct bv_res {
	int	err[BV_N];
	char	path[BV_N][PATH_MAX];
};

struct bv_arg {
	pid_t	image;
	int	rawerr;
	char	raw[PATH_MAX];
	int	status;
	struct bv_res r;
};

static int
pathname_of(pid_t pid, char *buf, size_t len)
{
	int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PATHNAME, pid };

	if (sysctl(mib, nitems(mib), buf, &len, NULL, 0) != 0) {
		buf[0] = '\0';
		return (errno);
	}
	return (0);
}

static void
bv_viewer(void *arg, void *out)
{
	struct bv_arg *a = arg;
	struct bv_res *r = out;

	r->err[0] = pathname_of(a->image, r->path[0], PATH_MAX);
	r->err[1] = pathname_of(-1, r->path[1], PATH_MAX);
	r->err[2] = pathname_of(getppid(), r->path[2], PATH_MAX);
}

static void
bv_view(struct dqt_tree *s, pid_t pid, void *arg)
{
	struct bv_arg *a = arg;

	a->image = pid;
	a->rawerr = pathname_of(pid, a->raw, sizeof(a->raw));
	a->status = dqt_tree_child(s, s->sroot, s->sroot, bv_viewer, a, &a->r,
	    sizeof(a->r));
}

DQT_TREE_TC(binpath_under_served_root);
ATF_TC_BODY(binpath_under_served_root, tc)
{
	struct dqt_tree s;
	struct xrun x;
	struct bv_arg *a;
	char want[PATH_MAX];

	make_exec_tree(tc, "t");
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT | DQ_TREE_F_EXEC_REAL);
	xrun(&s, NULL, "/bin/helper", "fork", NULL, NULL, &x);
	ATF_CHECK(WIFEXITED(x.status) && WEXITSTATUS(x.status) == 0);
	check_line(&x, "pathname=/bin/helper\n");
	check_line(&x, "childpath=/bin/helper\n");
	/* Re-running its own path runs it again (only then is argv1 gone). */
	xrun(&s, NULL, "/bin/helper", "reexec", NULL, NULL, &x);
	ATF_CHECK(WIFEXITED(x.status) && WEXITSTATUS(x.status) == 0);
	ATF_CHECK_MSG(strstr(x.out, "reexec=") == NULL &&
	    strstr(x.out, "argv1=") == NULL, "re-exec of its own path "
	    "failed: reexec=%s", (line_of(x.out, "reexec=", want,
	    sizeof(want)), want));
	check_line(&x, "argv0=/bin/helper\n");
	a = calloc(1, sizeof(*a));
	ATF_REQUIRE(a != NULL);
	xrun(&s, NULL, "/bin/helper", "wait", bv_view, a, &x);
	ATF_CHECK(WIFEXITED(x.status) && WEXITSTATUS(x.status) == 0);
	snprintf(want, sizeof(want), "%s/bin/helper", s.backing);
	DQT_CHECK_ERRNO(0, a->rawerr, "unattached viewer");
	ATF_CHECK_STREQ(want, a->raw);
	dqt_require_exit0(a->status, "attached viewer");
	DQT_CHECK_ERRNO(0, a->r.err[0], "attached viewer, the image");
	ATF_CHECK_STREQ("/bin/helper", a->r.path[0]);
	DQT_CHECK_ERRNO(ENOENT, a->r.err[1], "attached viewer, its own image");
	DQT_CHECK_ERRNO(ENOENT, a->r.err[2], "attached viewer, the test");
	free(a);
	dqt_tree_stop(&s);
}

/*
 * ux-3's acceptance test (rev 8 §4, jdk_launcher_selfpath): a launcher
 * that finds its home from kern.proc.pathname, as the OpenJDK 21 launcher
 * does (SetExecname, GetApplicationHome), then opens
 * <home>/lib/server/libfakejvm.so.  Under a served root the home must be
 * the one in the program's namespace (before C13 it was the backing path,
 * which does not exist there: the open failed).  Exec forms: absolute,
 * relative from <home>, and through /usr/bin/fakejava -> /jdk/bin/fakejava
 * (the /usr/local/bin/java layout), where kern.proc.pathname is the
 * link's target.  Each form equals the chroot(8) oracle.  The library is a
 * plain file opened with open(2): the lookup under test is the same one
 * dlopen(3) makes, without needing a test shared object.
 */
static void
jdk_row(struct dqt_tree *s, const char *cwd, const char *path)
{
	struct xrun x, o;

	xrun(s, cwd, path, "jdk", NULL, NULL, &x);
	ATF_CHECK_MSG(WIFEXITED(x.status) && WEXITSTATUS(x.status) == 0,
	    "%s: status %#x", path, x.status);
	check_line(&x, "pathname=/jdk/bin/fakejava\n");
	check_line(&x, "jvm=ok\n");
	check_line(&x, "jvmreal=/jdk/lib/server/libfakejvm.so\n");
	check_line(&x, "execreal=/jdk/bin/fakejava\n");
	crun(s->backing, cwd, path, "jdk", &o);
	check_oracle(&x, &o, "pathname=");
	check_oracle(&x, &o, "jvm=");
	check_oracle(&x, &o, "jvmreal=");
	check_oracle(&x, &o, "execreal=");
	check_oracle(&x, &o, "execpath=");
}

DQT_TREE_TC(jdk_launcher_selfpath);
ATF_TC_BODY(jdk_launcher_selfpath, tc)
{
	struct dqt_tree s;
	char helper[PATH_MAX];

	make_exec_tree(tc, "t");
	snprintf(helper, sizeof(helper), "%s/%s",
	    atf_tc_get_config_var(tc, "srcdir"), HELPER);
	copy_into("t", helper, "/jdk/bin/fakejava", 0755);
	dqt_tree_mkdir("t", "jdk/lib");
	dqt_tree_mkdir("t", "jdk/lib/server");
	dqt_tree_file("t", "jdk/lib/server/libfakejvm.so", "fakejvm\n");
	(void)mkdir("t/usr", 0755);
	(void)mkdir("t/usr/bin", 0755);
	dqt_tree_symlink("t", "usr/bin/fakejava", "/jdk/bin/fakejava");
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT | DQ_TREE_F_EXEC_REAL);
	jdk_row(&s, NULL, "/jdk/bin/fakejava");
	jdk_row(&s, "/jdk", "./bin/fakejava");
	jdk_row(&s, NULL, "/usr/bin/fakejava");
	dqt_tree_stop(&s);
}

/*
 * One exec form served and under the chroot(8) oracle: the exit status
 * and every "key=" line of keys (NULL-terminated) agree, and each key
 * whose want is not NULL has that value served.
 */
static void
oracle_row(struct dqt_tree *s, const char *cwd, const char *path,
    const char *arg1, const char *const *keys, const char *const *wants)
{
	struct xrun x, o;
	char got[PATH_MAX];
	int i;

	xrun(s, cwd, path, arg1, NULL, NULL, &x);
	crun(s->backing, cwd, path, arg1, &o);
	ATF_CHECK_MSG(x.status == o.status, "%s from %s: status %#x, chroot "
	    "%#x", path, cwd != NULL ? cwd : "/", x.status, o.status);
	for (i = 0; keys[i] != NULL; i++) {
		check_oracle(&x, &o, keys[i]);
		if (wants[i] == NULL)
			continue;
		line_of(x.out, keys[i], got, sizeof(got));
		ATF_CHECK_MSG(strcmp(got, wants[i]) == 0, "%s from %s: %s\"%s\", "
		    "want \"%s\"", path, cwd != NULL ? cwd : "/", keys[i], got,
		    wants[i]);
	}
}

/*
 * origin_dlopen (rev 8 4; C13 review 1 M1): rtld finds a program's
 * $ORIGIN/../lib library from AT_EXECPATH made canonical, so a program
 * that ships its libraries beside it (the JDK's lib/) starts under a
 * served root only if AT_EXECPATH names it in the program's namespace.
 * origin_helper and libdqorigin.so.0 (libexec/rtld-elf/tests, whose
 * origin_test is the unattached oracle) are placed at /opt/o/bin and
 * /opt/o/lib; exec forms: absolute, relative from /opt/o, an absolute
 * symbolic link /usr/bin/origin to the program, and a name through a
 * symbolically linked directory.  Each equals chroot(8) of the tree.
 */
#define	ORIGIN_DIR	"/../../libexec/rtld-elf/origin"

DQT_TREE_TC(origin_dlopen);
ATF_TC_BODY(origin_dlopen, tc)
{
	static const char *const keys[] = { "libreal=", "mainreal=",
	    "execreal=", NULL };
	static const char *const wants[] = { "/opt/o/lib/libdqorigin.so.0",
	    "/opt/o/bin/origin_helper", "/opt/o/bin/origin_helper", NULL };
	struct dqt_tree s;
	char src[PATH_MAX], lib[PATH_MAX];

	snprintf(src, sizeof(src), "%s" ORIGIN_DIR "/bin/origin_helper",
	    atf_tc_get_config_var(tc, "srcdir"));
	snprintf(lib, sizeof(lib), "%s" ORIGIN_DIR "/lib/libdqorigin.so.0",
	    atf_tc_get_config_var(tc, "srcdir"));
	if (access(src, X_OK) != 0 || access(lib, R_OK) != 0)
		atf_tc_skip("%s or its library is not installed", src);
	make_exec_tree(tc, "t");
	copy_into("t", src, "/opt/o/bin/origin_helper", 0755);
	copy_into("t", lib, "/opt/o/lib/libdqorigin.so.0", 0444);
	copy_libs("t", src);
	(void)mkdir("t/usr", 0755);
	(void)mkdir("t/usr/bin", 0755);
	dqt_tree_symlink("t", "usr/bin/origin", "/opt/o/bin/origin_helper");
	dqt_tree_symlink("t", "olnk", "opt/o/bin");
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT | DQ_TREE_F_EXEC_REAL);
	oracle_row(&s, NULL, "/opt/o/bin/origin_helper", NULL, keys, wants);
	oracle_row(&s, "/opt/o", "./bin/origin_helper", NULL, keys, wants);
	oracle_row(&s, NULL, "/usr/bin/origin", NULL, keys, wants);
	oracle_row(&s, "/", "olnk/origin_helper", NULL, keys, wants);
	dqt_tree_stop(&s);
}

/*
 * flua_shebang (rev 8 4): a "#!/usr/libexec/flua" script that prints
 * arg[0] and reads a file beside itself through arg[0]'s directory, run
 * by an absolute and a relative name; the interpreter and its libraries
 * come from the tree.  Equal to chroot(8) of the tree.
 */
#define	FLUA	"/usr/libexec/flua"

DQT_TREE_TC(flua_shebang);
ATF_TC_BODY(flua_shebang, tc)
{
	static const char *const keys[] = { "arg0=", "data=", NULL };
	static const char *const wabs[] = { "/s/f.lua", "beside", NULL };
	static const char *const wrel[] = { "./f.lua", "beside", NULL };
	struct dqt_tree s;

	if (access(FLUA, X_OK) != 0)
		atf_tc_skip(FLUA " is not installed");
	make_exec_tree(tc, "t");
	copy_into("t", FLUA, FLUA, 0555);
	copy_libs("t", FLUA);
	dqt_tree_mkdir("t", "s");
	dqt_tree_file("t", "s/f.lua", "#!" FLUA "\n"
	    "print(\"arg0=\" .. arg[0])\n"
	    "local d = arg[0]:match(\"^(.*/)\") or \"./\"\n"
	    "local f = io.open(d .. \"data.txt\")\n"
	    "print(\"data=\" .. (f and f:read(\"l\") or \"none\"))\n");
	dqt_tree_file("t", "s/data.txt", "beside\n");
	ATF_REQUIRE(chmod("t/s/f.lua", 0755) == 0);
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT | DQ_TREE_F_EXEC_REAL);
	oracle_row(&s, NULL, "/s/f.lua", NULL, keys, wabs);
	oracle_row(&s, "/s", "./f.lua", NULL, keys, wrel);
	dqt_tree_stop(&s);
}

/*
 * shebang_chain (rev 8 4, exec part): a script whose interpreter is a
 * script.  FreeBSD refuses the nested interpreter (imgact_shell.c: a
 * shell script cannot be the shell of a shell script), so script1 ->
 * #!/c/interp2 -> #!/c/interp1 fails ENOEXEC, served as in chroot(8)
 * (rev 8's "interp1 /t/interp2 script1" layout is Linux's, not
 * FreeBSD's).  One level, interp2 run directly, runs interp1 with the
 * script as its argument, and AT_EXECPATH and kern.proc.pathname name the
 * interpreter.
 */
DQT_TREE_TC(shebang_chain);
ATF_TC_BODY(shebang_chain, tc)
{
	static const char *const keys[] = { "argv0=", "argv1=", "execpath=",
	    "pathname=", NULL };
	static const char *const wants[] = { "/c/interp1", "/c/interp2",
	    "/c/interp1", "/c/interp1", NULL };
	static const char *const kfail[] = { "execve ", NULL };
	static const char *const wfail[] = { "8", NULL };
	struct dqt_tree s;
	char helper[PATH_MAX];

	make_exec_tree(tc, "t");
	snprintf(helper, sizeof(helper), "%s/%s",
	    atf_tc_get_config_var(tc, "srcdir"), HELPER);
	copy_into("t", helper, "/c/interp1", 0755);
	dqt_tree_file("t", "c/interp2", "#!/c/interp1\n");
	dqt_tree_file("t", "script1", "#!/c/interp2\n");
	ATF_REQUIRE(chmod("t/c/interp2", 0755) == 0);
	ATF_REQUIRE(chmod("t/script1", 0755) == 0);
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT | DQ_TREE_F_EXEC_REAL);
	oracle_row(&s, NULL, "/c/interp2", NULL, keys, wants);
	oracle_row(&s, NULL, "/script1", NULL, kfail, wfail);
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
	xrun(&s, NULL, "/bin/helper", "wait", find_interp, &a, &x);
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
	xrun(&s, NULL, "/s.sh", NULL, NULL, NULL, &x);
	ATF_CHECK(WIFEXITED(x.status) && WEXITSTATUS(x.status) == 0);
	check_line(&x, "argv0=/bin/helper\n");
	check_line(&x, "argv1=/s.sh\n");
	check_line(&x, "execpath=/bin/helper\n");
	/* A relative #! interpreter under a served cwd: EXDEV (D175). */
	xrun(&s, NULL, "/rel.sh", NULL, NULL, NULL, &x);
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
	xrun(&s, NULL, "/bin/helper", NULL, NULL, NULL, &x);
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
	ATF_TP_ADD_TC(tp, binpath_under_served_root);
	ATF_TP_ADD_TC(tp, jdk_launcher_selfpath);
	ATF_TP_ADD_TC(tp, origin_dlopen);
	ATF_TP_ADD_TC(tp, flua_shebang);
	ATF_TP_ADD_TC(tp, shebang_chain);
	ATF_TP_ADD_TC(tp, interp_from_tree);
	ATF_TP_ADD_TC(tp, shell_interp);
	ATF_TP_ADD_TC(tp, interp_errno_kills);
	ATF_TP_ADD_TC(tp, exec_held_at_interp);
	ATF_TP_ADD_TC(tp, held_interp_sigkill);
	ATF_TP_ADD_TC(tp, responsibility_in_exec_ebusy);
	return (atf_no_error());
}
