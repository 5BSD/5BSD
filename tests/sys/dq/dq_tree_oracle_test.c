/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * DescriptorQueue stage 1c-iii-b: the served-tree oracle (D173).  Two
 * identical trees are made: one is served by dq_serve_tree()'s iii-b mode
 * from its minted root, the other is the oracle.  The same fixed script
 * of *at calls runs from the served root in an attached child and from a
 * real descriptor of the oracle tree in the test itself; the transcripts
 * (results, errnos, sizes, types, modes, sorted directory listings) must
 * be identical.  Device, FIFO and socket nodes are reached through REAL.
 * tree_oracle_swap and the tree_swap_* cases run the tree with
 * DQ_TREE_F_SWAP (C6): regular files handed over by substitution.
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/procdesc.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/un.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <libdq.h>

#include "dqt_tree.h"

/* Every case is root (a controller of /dev/dq) and bounded in time. */
#define	DQ_TC_HEAD_BODY(name)						\
	ATF_TC_HEAD(name, tc)						\
	{								\
		atf_tc_set_md_var(tc, "require.user", "root");		\
		atf_tc_set_md_var(tc, "timeout", "120");		\
	}
#define	DQ_TC(name)	ATF_TC(name); DQ_TC_HEAD_BODY(name)
#define	DQ_TC_CLEANUP(name)	ATF_TC_WITH_CLEANUP(name); DQ_TC_HEAD_BODY(name)

#define	OUT_MAX		16384

struct out {
	char	buf[OUT_MAX];
	size_t	len;
	bool	truncated;	/* a line or a listing did not fit */
};

static void
emit(struct out *o, const char *fmt, ...)
{
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(o->buf + o->len, sizeof(o->buf) - o->len, fmt, ap);
	va_end(ap);
	if (n < 0 || o->len + (size_t)n >= sizeof(o->buf))
		o->truncated = true;
	if (n > 0)
		o->len = MIN(o->len + (size_t)n, sizeof(o->buf) - 1);
}

static int
cmpstr(const void *a, const void *b)
{

	return (strcmp(*(char *const *)a, *(char *const *)b));
}

/* The entries of a directory descriptor, sorted, with their types. */
static void
listing(struct out *o, int d)
{
	char buf[2048], *names[64], *p;
	struct dirent *dp;
	off_t base;
	ssize_t n;
	int i, k;

	k = 0;
	if (lseek(d, 0, SEEK_SET) != 0) {
		emit(o, "lseek %d\n", errno);
		return;
	}
	while ((n = getdirentries(d, buf, sizeof(buf), &base)) > 0) {
		for (p = buf; p < buf + n; p += dp->d_reclen) {
			dp = (struct dirent *)(void *)p;
			if (k == (int)nitems(names))
				o->truncated = true;
			else if (asprintf(&names[k], "%s:%u", dp->d_name,
			    dp->d_type) == -1)
				o->truncated = true;
			else
				k++;
		}
	}
	if (n < 0)
		emit(o, "getdirentries %d\n", errno);
	qsort(names, k, sizeof(names[0]), cmpstr);
	emit(o, "ls");
	for (i = 0; i < k; i++) {
		emit(o, " %s", names[i]);
		free(names[i]);
	}
	emit(o, "\n");
}

static void
st_line(struct out *o, const char *what, int r, const struct stat *st)
{

	if (r != 0)
		emit(o, "%s err %d\n", what, errno);
	else
		emit(o, "%s type %o mode %o size %jd nlink %u\n", what,
		    st->st_mode & S_IFMT, st->st_mode & ALLPERMS,
		    S_ISDIR(st->st_mode) ? (intmax_t)0 : (intmax_t)st->st_size,
		    S_ISDIR(st->st_mode) ? 0 : (unsigned)st->st_nlink);
}

#define	RET(o, what, x)	do {						\
	int _r = (x);							\
	emit((o), "%s %d\n", (what), _r < 0 ? errno : 0);		\
} while (0)

/* The script: the same calls from a directory descriptor D. */
static void
script(int D, struct out *o)
{
	struct sockaddr_un sun;
	struct stat st;
	char buf[128];
	ssize_t n;
	int fd, d, so;

	st_line(o, "stat a", fstatat(D, "a", &st, 0), &st);
	st_line(o, "lstat l", fstatat(D, "l", &st, AT_SYMLINK_NOFOLLOW), &st);
	st_line(o, "stat l", fstatat(D, "l", &st, 0), &st);
	st_line(o, "stat d", fstatat(D, "d", &st, 0), &st);
	st_line(o, "stat p", fstatat(D, "p", &st, 0), &st);
	st_line(o, "stat nope", fstatat(D, "nope", &st, 0), &st);
	st_line(o, "stat a/x", fstatat(D, "a/x", &st, 0), &st);
	st_line(o, "stat d/..", fstatat(D, "d/../a", &st, 0), &st);
	/* ".." after a symbolic link is the parent of its target. */
	st_line(o, "stat ds/../a", fstatat(D, "ds/../a", &st, 0), &st);
	st_line(o, "stat l/../a", fstatat(D, "l/../a", &st, 0), &st);
	st_line(o, "stat ds/f", fstatat(D, "ds/f", &st, 0), &st);
	/* Out of the tree: "..", and a symbolic link leaving it. */
	st_line(o, "stat ..", fstatat(D, "..", &st, 0), &st);
	st_line(o, "stat out", fstatat(D, "out", &st, 0), &st);
	st_line(o, "stat ../outside", fstatat(D, "../outside", &st, 0), &st);
	fd = openat(D, "a", O_RDONLY);
	if (fd < 0)
		emit(o, "open a %d\n", errno);
	else {
		n = read(fd, buf, sizeof(buf) - 1);
		buf[n > 0 ? n : 0] = '\0';
		emit(o, "read a %zd %s", n, buf);
		st_line(o, "fstat a", fstat(fd, &st), &st);
		close(fd);
	}
	RET(o, "open a wronly", fd = openat(D, "a", O_WRONLY | O_APPEND));
	if (fd >= 0) {
		emit(o, "write %zd\n", write(fd, "more\n", 5));
		close(fd);
	}
	RET(o, "open d wronly", openat(D, "d", O_WRONLY));
	RET(o, "open a dir", openat(D, "a", O_RDONLY | O_DIRECTORY));
	RET(o, "open l nofollow", openat(D, "l", O_RDONLY | O_NOFOLLOW));
	n = readlinkat(D, "l", buf, sizeof(buf));
	emit(o, "readlink l %zd %.*s\n", n, n > 0 ? (int)n : 0, buf);
	n = readlinkat(D, "a", buf, sizeof(buf));
	emit(o, "readlink a %d\n", n < 0 ? errno : 0);
	RET(o, "access a", faccessat(D, "a", R_OK | W_OK, 0));
	RET(o, "access nope", faccessat(D, "nope", F_OK, 0));
	RET(o, "mkdir nd", mkdirat(D, "nd", 0750));
	RET(o, "mkdir nd again", mkdirat(D, "nd", 0750));
	st_line(o, "stat nd", fstatat(D, "nd", &st, 0), &st);
	RET(o, "create nd/f", fd = openat(D, "nd/f", O_CREAT | O_EXCL |
	    O_WRONLY, 0640));
	if (fd >= 0) {
		emit(o, "write nd/f %zd\n", write(fd, "abc", 3));
		close(fd);
	}
	RET(o, "create nd/f excl", openat(D, "nd/f", O_CREAT | O_EXCL |
	    O_WRONLY, 0640));
	st_line(o, "stat nd/f", fstatat(D, "nd/f", &st, 0), &st);
	RET(o, "rename", renameat(D, "nd/f", D, "nd/g"));
	RET(o, "link", linkat(D, "nd/g", D, "nd/h", 0));
	st_line(o, "stat nd/g", fstatat(D, "nd/g", &st, 0), &st);
	RET(o, "symlink", symlinkat("g", D, "nd/s"));
	st_line(o, "stat nd/s", fstatat(D, "nd/s", &st, 0), &st);
	RET(o, "chmod nd/g", fchmodat(D, "nd/g", 0600, 0));
	st_line(o, "stat nd/g", fstatat(D, "nd/g", &st, 0), &st);
	RET(o, "rmdir nd nonempty", unlinkat(D, "nd", AT_REMOVEDIR));
	d = openat(D, "nd", O_RDONLY | O_DIRECTORY);
	if (d < 0)
		emit(o, "open nd %d\n", errno);
	else {
		listing(o, d);
		st_line(o, "stat via nd", fstatat(d, "g", &st, 0), &st);
		st_line(o, "stat via nd ..", fstatat(d, "../a", &st, 0), &st);
		RET(o, "unlink via nd", unlinkat(d, "h", 0));
		close(d);
	}
	RET(o, "unlink nd/g", unlinkat(D, "nd/g", 0));
	RET(o, "unlink nd/s", unlinkat(D, "nd/s", 0));
	RET(o, "rmdir nd", unlinkat(D, "nd", AT_REMOVEDIR));
	RET(o, "unlink nope", unlinkat(D, "nope", 0));
	/* The FIFO opens (REAL from a served start). */
	fd = openat(D, "p", O_RDONLY | O_NONBLOCK);
	emit(o, "open p %d\n", fd < 0 ? errno : 0);
	if (fd >= 0) {
		st_line(o, "fstat p", fstat(fd, &st), &st);
		close(fd);
	}
	/* An AF_UNIX connect to a socket node in the tree. */
	so = socket(AF_UNIX, SOCK_STREAM, 0);
	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	strlcpy(sun.sun_path, "sock", sizeof(sun.sun_path));
	sun.sun_len = SUN_LEN(&sun);
	RET(o, "connectat sock", connectat(D, so, (struct sockaddr *)&sun,
	    sun.sun_len));
	close(so);
	listing(o, D);
}

struct srv {
	int		 q;
	struct dqt_server server;	/* the controller thread */
	struct dq_tree	*tree;
};

static int
srv_handler(int q, const struct dq_event *ev, const void *body,
    size_t bodylen, void *arg)
{
	struct srv *s = arg;

	(void)q;
	(void)dq_serve_tree(s->tree, ev, body, bodylen);
	return (0);
}

/* One tree: a, l -> a, d/f, a FIFO p and a listening socket "sock". */
static int
make_tree(const char *dir, int *lsp)
{
	struct sockaddr_un sun;
	char path[PATH_MAX];
	int fd;

	ATF_REQUIRE(mkdir(dir, 0755) == 0);
	snprintf(path, sizeof(path), "%s/a", dir);
	fd = open(path, O_CREAT | O_WRONLY, 0644);
	ATF_REQUIRE(fd >= 0 && write(fd, "tree\n", 5) == 5);
	close(fd);
	snprintf(path, sizeof(path), "%s/l", dir);
	ATF_REQUIRE(symlink("a", path) == 0);
	snprintf(path, sizeof(path), "%s/d", dir);
	ATF_REQUIRE(mkdir(path, 0755) == 0);
	snprintf(path, sizeof(path), "%s/d/f", dir);
	ATF_REQUIRE(close(open(path, O_CREAT | O_WRONLY, 0644)) == 0);
	snprintf(path, sizeof(path), "%s/p", dir);
	ATF_REQUIRE(mkfifo(path, 0644) == 0);
	snprintf(path, sizeof(path), "%s/ds", dir);
	ATF_REQUIRE(symlink("d", path) == 0);
	snprintf(path, sizeof(path), "%s/out", dir);
	ATF_REQUIRE(symlink("../outside", path) == 0);
	*lsp = socket(AF_UNIX, SOCK_STREAM, 0);
	ATF_REQUIRE(*lsp >= 0);
	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	snprintf(sun.sun_path, sizeof(sun.sun_path), "%s/sock", dir);
	sun.sun_len = SUN_LEN(&sun);
	ATF_REQUIRE(bind(*lsp, (struct sockaddr *)&sun, sun.sun_len) == 0);
	ATF_REQUIRE(listen(*lsp, 4) == 0);
	fd = open(dir, O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(fd >= 0);
	return (fd);
}

static void
tree_oracle_run(uint32_t extra)
{
	struct srv s;
	struct out *real, *served;
	char cwd[PATH_MAX], prefix[PATH_MAX], bpath[PATH_MAX];
	int go[2], back[2], pd, status, ofd, bfd, sroot, ls1, ls2, fd, error;
	size_t got;
	uint64_t rootid;
	pid_t pid;
	char c;

	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	snprintf(bpath, sizeof(bpath), "%s/backing", cwd);
	snprintf(prefix, sizeof(prefix), "%s/served", cwd);
	fd = open("outside", O_CREAT | O_WRONLY, 0644);
	ATF_REQUIRE(fd >= 0 && write(fd, "outside!\n", 9) == 9);
	close(fd);
	ofd = make_tree("oracle", &ls1);
	bfd = make_tree(bpath, &ls2);
	memset(&s, 0, sizeof(s));
	s.q = dqt_open_queue();
	s.tree = dq_tree_create(s.q, bfd, prefix,
	    DQ_TREE_F_SERVED | DQ_TREE_F_WRITE | extra);
	ATF_REQUIRE(s.tree != NULL);
	ATF_REQUIRE(dq_tree_root(s.tree, &sroot, &rootid) == 0);
	dqt_server_start(&s.server, s.q, srv_handler, &s);

	served = calloc(1, sizeof(*served));
	real = calloc(1, sizeof(*real));
	ATF_REQUIRE(served != NULL && real != NULL);
	ATF_REQUIRE(pipe(go) == 0 && pipe(back) == 0);
	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(s.q);
		if (read(go[0], &c, 1) != 1)
			_exit(1);
		script(sroot, served);
		_exit(write(back[1], served, sizeof(*served)) ==
		    (ssize_t)sizeof(*served) ? 0 : DQT_EXIT_NORESULT);
	}
	/* Only the child holds the write ends: its death is an EOF here. */
	close(go[0]);
	close(back[1]);
	ATF_REQUIRE_MSG(dq_attach(s.q, pd) == 0, "attach: %s",
	    strerror(errno));
	ATF_REQUIRE(write(go[1], "g", 1) == 1);
	got = dqt_read_full(back[0], served, sizeof(*served));
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	dqt_require_exit0(status, "the served script");
	ATF_REQUIRE_EQ(sizeof(*served), got);
	close(go[1]);
	close(back[0]);

	script(ofd, real);
	/* Two transcripts cut at the same length compare nothing past it. */
	ATF_REQUIRE_MSG(!real->truncated && !served->truncated, "a transcript "
	    "was truncated (real %d, served %d): raise OUT_MAX",
	    real->truncated, served->truncated);
	if (strcmp(real->buf, served->buf) != 0) {
		printf("--- real\n%s--- served\n%s", real->buf, served->buf);
		atf_tc_fail("the served transcript differs from the real one");
	}
	error = dqt_server_stop(&s.server);
	ATF_CHECK_EQ_MSG(0, error, "controller thread: %s", strerror(error));
	close(sroot);
	dq_tree_destroy(s.tree);
	close(s.q);
	close(ls1);
	close(ls2);
	close(pd);
	free(real);
	free(served);
}

DQ_TC(tree_oracle);
ATF_TC_BODY(tree_oracle, tc)
{

	tree_oracle_run(0);
}

/*
 * C6: the same script with regular files substituted (DQ_TREE_F_SWAP):
 * the program holds the real files, and the transcript is still the real
 * one.
 */
DQ_TC(tree_oracle_swap);
ATF_TC_BODY(tree_oracle_swap, tc)
{

	tree_oracle_run(DQ_TREE_F_SWAP);
}

/*
 * T-A12: lpathconf(2) of a served symbolic link (ATTR, no pathconf in its
 * identity) against the real link.
 */
static const int lpc_names[] = { _PC_LINK_MAX, _PC_NAME_MAX, _PC_PATH_MAX,
    _PC_SYMLINK_MAX, _PC_FILESIZEBITS };
#define	LPC_N	nitems(lpc_names)

struct lpc_res {
	long	value[LPC_N];
	int	err[LPC_N];
};

static void
lpc_fill(const char *path, struct lpc_res *r)
{
	size_t i;

	for (i = 0; i < LPC_N; i++) {
		errno = 0;
		r->value[i] = lpathconf(path, lpc_names[i]);
		r->err[i] = r->value[i] == -1 ? errno : 0;
	}
}

static void
lpc_fn(void *arg __unused, void *out)
{

	lpc_fill("/l", out);
}

DQT_TREE_TC(lpathconf_symlink);
ATF_TC_BODY(lpathconf_symlink, tc)
{
	struct lpc_res real, served;
	struct dqt_tree s;
	size_t i;

	dqt_tree_make("t");
	lpc_fill("t/l", &real);
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT);
	memset(&served, 0, sizeof(served));
	dqt_require_exit0(dqt_tree_child(&s, s.sroot, s.sroot, lpc_fn, NULL, &served,
	    sizeof(served)), "child");
	for (i = 0; i < LPC_N; i++) {
		ATF_CHECK_MSG(real.value[i] != -1, "real lpathconf %d: %s",
		    lpc_names[i], strerror(real.err[i]));
		/* The link's own values (it presented none: EINVAL). */
		ATF_CHECK_EQ_MSG(real.value[i], served.value[i],
		    "name %d: real %ld served %ld (%s)", lpc_names[i],
		    real.value[i], served.value[i], strerror(served.err[i]));
	}
	dqt_tree_stop(&s);
}

/*
 * T-A02: under the served root, fstat(2) of a file just written against
 * stat(2) of its name (answered from the backing file).
 */
struct fs_res {
	int		 err[4];
	struct stat	 before, fst, st;
};

static void
fs_fn(void *arg __unused, void *out)
{
	struct fs_res *r = out;
	int fd;

	fd = open("/a", O_RDWR);
	r->err[0] = fd < 0 ? errno : 0;
	if (fd < 0)
		return;
	r->err[1] = DQT_ERRNO_OF(fstat(fd, &r->before));
	dqt_msleep(20);
	r->err[2] = write(fd, "more", 4) == 4 ? 0 : errno;
	r->err[3] = DQT_ERRNO_OF(fstat(fd, &r->fst));
	if (stat("/a", &r->st) != 0)
		r->err[3] = errno;
	(void)close(fd);
}

DQT_TREE_TC(fstat_stat_after_write);
ATF_TC_BODY(fstat_stat_after_write, tc)
{
	struct fs_res r;
	struct dqt_tree s;

	dqt_tree_make("t");
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT | DQ_TREE_F_WRITE);
	memset(&r, 0, sizeof(r));
	dqt_require_exit0(dqt_tree_child(&s, s.sroot, s.sroot, fs_fn, NULL, &r,
	    sizeof(r)), "child");
	DQT_CHECK_ERRNO(0, r.err[0], "open /a");
	DQT_CHECK_ERRNO(0, r.err[2], "write");
	DQT_CHECK_ERRNO(0, r.err[3], "fstat, stat");
	ATF_CHECK_EQ(r.st.st_size, r.fst.st_size);
	ATF_REQUIRE(timespeccmp(&r.st.st_mtim, &r.before.st_mtim, >));
	/*
	 * fstat has the times stat has, from the write's post-operation
	 * attributes (it kept the open-time ones).
	 */
	ATF_CHECK(timespeccmp(&r.fst.st_mtim, &r.st.st_mtim, ==));
	ATF_CHECK(timespeccmp(&r.fst.st_ctim, &r.st.st_ctim, ==));
	dqt_tree_stop(&s);
}

/*
 * ux-5 (D198): dq_serve_tree pushes what the kernel cannot know of a
 * namespace change: the identities it changed (SETIDENT: link count,
 * path) and the notes of the entries themselves and of parents deeper
 * than one component (DQ_PUSH_NOTIFY_IDENT).  Each script runs from the
 * served root in an attached child and from a real copy of the tree in
 * the test; the transcripts must be equal.  The descriptors and their
 * kqueues are the script's own.
 */
typedef void (*nscript_fn)(int D, struct out *o);

static u_int
kq_notes(int kq, int ms)
{
	struct kevent kev;
	struct timespec ts;
	u_int got;

	got = 0;
	ts.tv_sec = ms / 1000;
	ts.tv_nsec = (ms % 1000) * 1000000L;
	while (kevent(kq, NULL, 0, &kev, 1, &ts) == 1) {
		got |= kev.fflags;
		ts.tv_sec = 0;
		ts.tv_nsec = 50 * 1000000L;
	}
	return (got);
}

static int
kq_watch(int fd, u_int notes)
{
	struct kevent kev;
	int kq;

	kq = kqueue();
	if (kq == -1)
		return (-1);
	EV_SET(&kev, fd, EVFILT_VNODE, EV_ADD | EV_CLEAR, notes, 0, NULL);
	if (kevent(kq, &kev, 1, NULL, 0, NULL) != 0) {
		(void)close(kq);
		return (-1);
	}
	return (kq);
}

#define	ALLV	(NOTE_DELETE | NOTE_WRITE | NOTE_EXTEND | NOTE_ATTRIB | \
	NOTE_LINK | NOTE_RENAME)

/* The served file's path through F_KINFO, relative to D's path. */
static void
kinfo_line(struct out *o, const char *what, int fd)
{
	struct kinfo_file kif;
	const char *slash;

	memset(&kif, 0, sizeof(kif));
	kif.kf_structsize = sizeof(kif);
	if (fcntl(fd, F_KINFO, &kif) != 0) {
		emit(o, "%s kinfo err %d\n", what, errno);
		return;
	}
	slash = strrchr(kif.kf_path, '/');
	emit(o, "%s kinfo name %s\n", what, slash != NULL ? slash + 1 :
	    kif.kf_path);
}

/* T-A04: unlink of an open file: its st_nlink 0 and NOTE_DELETE. */
static void
ns_unlink(int D, struct out *o)
{
	struct stat st;
	int fd, kq;

	fd = openat(D, "a", O_RDONLY);
	kq = fd >= 0 ? kq_watch(fd, ALLV) : -1;
	if (kq < 0) {
		emit(o, "setup err %d\n", errno);
		return;
	}
	RET(o, "unlink a", unlinkat(D, "a", 0));
	emit(o, "notes %#x\n", kq_notes(kq, 1000) & (NOTE_DELETE |
	    NOTE_LINK | NOTE_RENAME));
	if (fstat(fd, &st) == 0)
		emit(o, "nlink %u\n", (unsigned)st.st_nlink);
	(void)close(kq);
	(void)close(fd);
}

/* T-A04: rename of an open file: F_KINFO's path and NOTE_RENAME. */
static void
ns_rename(int D, struct out *o)
{
	int fd, kq;

	fd = openat(D, "a", O_RDONLY);
	kq = fd >= 0 ? kq_watch(fd, ALLV) : -1;
	if (kq < 0) {
		emit(o, "setup err %d\n", errno);
		return;
	}
	kinfo_line(o, "before", fd);
	RET(o, "rename a b", renameat(D, "a", D, "b"));
	emit(o, "notes %#x\n", kq_notes(kq, 1000) & (NOTE_DELETE |
	    NOTE_LINK | NOTE_RENAME));
	kinfo_line(o, "after", fd);
	(void)close(kq);
	(void)close(fd);
}

/* A link of an open file: NOTE_LINK and st_nlink 2. */
static void
ns_link(int D, struct out *o)
{
	struct stat st;
	int fd, kq;

	fd = openat(D, "a", O_RDONLY);
	kq = fd >= 0 ? kq_watch(fd, ALLV) : -1;
	if (kq < 0) {
		emit(o, "setup err %d\n", errno);
		return;
	}
	RET(o, "link a h", linkat(D, "a", D, "h", 0));
	emit(o, "notes %#x\n", kq_notes(kq, 1000) & (NOTE_DELETE |
	    NOTE_LINK | NOTE_RENAME));
	if (fstat(fd, &st) == 0)
		emit(o, "nlink %u\n", (unsigned)st.st_nlink);
	/* A rename over it: the replaced file is deleted. */
	RET(o, "rename d/f h", renameat(D, "d/f", D, "h"));
	emit(o, "notes after replace %#x\n", kq_notes(kq, 1000) &
	    (NOTE_DELETE | NOTE_LINK | NOTE_RENAME));
	(void)close(kq);
	(void)close(fd);
}

/* A directory deeper than one component: its notes come from the controller. */
static void
ns_deep(int D, struct out *o)
{
	int d, kq;

	d = openat(D, "d", O_RDONLY | O_DIRECTORY);
	kq = d >= 0 ? kq_watch(d, ALLV) : -1;
	if (kq < 0) {
		emit(o, "setup err %d\n", errno);
		return;
	}
	RET(o, "mkdir d/x", mkdirat(D, "d/x", 0755));
	emit(o, "mkdir notes %#x\n", kq_notes(kq, 1000));
	RET(o, "rename d/x d/y", renameat(D, "d/x", D, "d/y"));
	emit(o, "rename notes %#x\n", kq_notes(kq, 1000));
	RET(o, "unlink d/f", unlinkat(D, "d/f", 0));
	emit(o, "unlink notes %#x\n", kq_notes(kq, 1000));
	RET(o, "rmdir d/y", unlinkat(D, "d/y", AT_REMOVEDIR));
	emit(o, "rmdir notes %#x\n", kq_notes(kq, 1000));
	(void)close(kq);
	(void)close(d);
}

/*
 * C10 (R4-M1), by path: utimes(2) of the name while two descriptors of the
 * file are open, GETATTR off: both descriptors' fstat show the time.
 */
static void
ns_utimes(int D, struct out *o)
{
	struct timespec ts[2];
	struct stat st;
	int f1, f2;

	f1 = openat(D, "a", O_RDONLY);
	f2 = openat(D, "a", O_RDONLY);
	if (f1 < 0 || f2 < 0) {
		emit(o, "setup err %d\n", errno);
		return;
	}
	ts[0].tv_sec = ts[1].tv_sec = 978307200;
	ts[0].tv_nsec = ts[1].tv_nsec = 0;
	RET(o, "utimensat a", utimensat(D, "a", ts, 0));
	if (fstat(f1, &st) == 0)
		emit(o, "f1 mtime %jd atime %jd\n", (intmax_t)st.st_mtim.tv_sec,
		    (intmax_t)st.st_atim.tv_sec);
	if (fstat(f2, &st) == 0)
		emit(o, "f2 mtime %jd atime %jd\n", (intmax_t)st.st_mtim.tv_sec,
		    (intmax_t)st.st_atim.tv_sec);
	(void)close(f1);
	(void)close(f2);
}

static void
ns_child(void *arg, void *out)
{
	nscript_fn fn = *(nscript_fn *)arg;
	struct out *o = out;

	memset(o, 0, sizeof(*o));
	fn(AT_FDCWD, o);
}

static void
ns_run(nscript_fn fn)
{
	struct dqt_tree s;
	struct out *real, *served;
	int cwd, ofd;

	dqt_tree_make("t");
	dqt_tree_make("o");
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT | DQ_TREE_F_WRITE);
	served = calloc(1, sizeof(*served));
	real = calloc(1, sizeof(*real));
	ATF_REQUIRE(served != NULL && real != NULL);
	ofd = open("o", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(ofd >= 0);
	cwd = open(".", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(cwd >= 0 && fchdir(ofd) == 0);
	fn(AT_FDCWD, real);
	ATF_REQUIRE(fchdir(cwd) == 0);
	(void)close(cwd);
	(void)close(ofd);
	dqt_require_exit0(dqt_tree_child(&s, s.sroot, s.sroot, ns_child, &fn,
	    served, sizeof(*served)), "the served script");
	ATF_CHECK(!real->truncated && !served->truncated);
	if (strcmp(real->buf, served->buf) != 0) {
		fprintf(stderr, "--- real\n%s--- served\n%s", real->buf,
		    served->buf);
		atf_tc_fail("the served transcript differs from the real one");
	}
	free(real);
	free(served);
	dqt_tree_stop(&s);
}

DQT_TREE_TC(unlink_nlink);
ATF_TC_BODY(unlink_nlink, tc)
{

	ns_run(ns_unlink);
}

DQT_TREE_TC(rename_kinfo_path);
ATF_TC_BODY(rename_kinfo_path, tc)
{

	ns_run(ns_rename);
}

DQT_TREE_TC(file_notes_unlink_rename_link);
ATF_TC_BODY(file_notes_unlink_rename_link, tc)
{

	ns_run(ns_link);
}

DQT_TREE_TC(deep_path_controller_push);
ATF_TC_BODY(deep_path_controller_push, tc)
{

	ns_run(ns_deep);
}

DQT_TREE_TC(sibling_utimes_by_path);
ATF_TC_BODY(sibling_utimes_by_path, tc)
{

	ns_run(ns_utimes);
}


/*
 * C6 (owner Q5 with Q1 = (b)): DQ_TREE_F_SWAP hands the regular file an
 * open names over by substitution.  The program then holds the real file;
 * what tells it from a served one, program-visibly, is the descriptor's
 * transfer state: a served answer is installed CAP_XFER_NONE (D159), a
 * substituted file keeps base's CAP_XFER_UNLIMITED (D305), so SCM_RIGHTS
 * works as on a disk.  Without the swap (the red library) every row below
 * that expects UNLIMITED reads NONE.
 */
#define	SW_N	12

struct sw_res {
	int	err[SW_N];
	int	xfer[SW_N];
	ino_t	ino[SW_N];
	off_t	size[SW_N];
	int	flags[SW_N];
	char	path[SW_N][PATH_MAX];
	char	data[16];
};

/* open(2) name with flags; its errno, transfer state, inode and size. */
static int
sw_open(struct sw_res *r, int i, int dirfd, const char *name, int flags,
    mode_t mode)
{
	struct kinfo_file kif;
	struct stat st;
	int fd;

	r->xfer[i] = -1;
	fd = openat(dirfd, name, flags, mode);
	if (fd < 0) {
		r->err[i] = errno;
		return (-1);
	}
	r->err[i] = 0;
	if (cap_xfer_get(fd, &r->xfer[i]) != 0)
		r->err[i] = errno;
	if (fstat(fd, &st) == 0) {
		r->ino[i] = st.st_ino;
		r->size[i] = st.st_size;
	}
	r->flags[i] = fcntl(fd, F_GETFL);
	kif.kf_structsize = sizeof(kif);
	if (fcntl(fd, F_KINFO, &kif) == 0)
		strlcpy(r->path[i], kif.kf_path, PATH_MAX);
	return (fd);
}

/*
 * tree_swap_root: a root controller and a root requester.  Read-class
 * opens are substituted: O_RDONLY (the backing inode, its data, "/a" in
 * F_KINFO, Q1 = (b)).  An O_PATH open stays served: it names the file to
 * *at(2) calls, which a served root answers for a served object only
 * (row 4: faccessat(AT_EMPTY_PATH) from it succeeds; substituted it was
 * EACCES, p6s suites_swap path_test:path_empty).  Write-class and
 * creating opens stay served (review 1 M1): equal euid 0 is not equal
 * privilege, and a substituted file would write and create with the
 * controller's.  The rule covers every euid-0 requester, so plain root
 * pins it; rows for a restricted root (NOPRIVS, jailed, MAC-restricted)
 * are needed only if the euid-0 rule is ever relaxed.
 */
static void
sw_root_fn(void *arg __unused, void *out)
{
	struct sw_res *r = out;
	ssize_t n;
	int fd;

	fd = sw_open(r, 0, AT_FDCWD, "/a", O_RDONLY, 0);
	if (fd >= 0) {
		n = read(fd, r->data, sizeof(r->data) - 1);
		r->data[n > 0 ? n : 0] = '\0';
		close(fd);
	}
	fd = sw_open(r, 1, AT_FDCWD, "/a", O_PATH, 0);
	if (fd >= 0) {
		r->err[4] = faccessat(fd, "", F_OK, AT_EMPTY_PATH) == 0 ? 0 :
		    errno;
		close(fd);
	}
	fd = sw_open(r, 2, AT_FDCWD, "/d/f", O_WRONLY | O_APPEND, 0);
	if (fd >= 0) {
		if (write(fd, "x", 1) != 1)
			r->err[2] = errno;
		close(fd);
	}
	fd = sw_open(r, 3, AT_FDCWD, "/new", O_CREAT | O_EXCL | O_RDWR, 0644);
	if (fd >= 0)
		close(fd);
}

DQT_TREE_TC(tree_swap_root);
ATF_TC_BODY(tree_swap_root, tc)
{
	struct dqt_tree s;
	struct sw_res *r;
	struct stat st;
	char p[PATH_MAX];
	int fd;

	dqt_tree_make("t");
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT | DQ_TREE_F_WRITE |
	    DQ_TREE_F_SWAP);
	r = calloc(1, sizeof(*r));
	ATF_REQUIRE(r != NULL);
	dqt_require_exit0(dqt_tree_child(&s, s.sroot, s.sroot, sw_root_fn,
	    NULL, r, sizeof(*r)), "child");
	snprintf(p, sizeof(p), "%s/a", s.backing);
	ATF_REQUIRE(stat(p, &st) == 0);
	DQT_CHECK_ERRNO(0, r->err[0], "open /a");
	ATF_CHECK_EQ_MSG(CAP_XFER_UNLIMITED, r->xfer[0], "/a not substituted "
	    "(transfer state %d)", r->xfer[0]);
	ATF_CHECK_EQ(st.st_ino, r->ino[0]);
	ATF_CHECK_STREQ("tree\n", r->data);
	ATF_CHECK_STREQ("/a", r->path[0]);
	DQT_CHECK_ERRNO(0, r->err[1], "open /a O_PATH");
	ATF_CHECK_EQ_MSG(CAP_XFER_NONE, r->xfer[1], "O_PATH /a was "
	    "substituted (transfer state %d)", r->xfer[1]);
	DQT_CHECK_ERRNO(0, r->err[4], "faccessat(O_PATH /a, AT_EMPTY_PATH)");
	DQT_CHECK_ERRNO(0, r->err[2], "open /d/f O_APPEND as root, write");
	ATF_CHECK_EQ_MSG(CAP_XFER_NONE, r->xfer[2], "a root write open was "
	    "substituted (transfer state %d)", r->xfer[2]);
	snprintf(p, sizeof(p), "%s/d/f", s.backing);
	fd = open(p, O_RDONLY);
	ATF_REQUIRE(fd >= 0);
	memset(p, 0, sizeof(p));
	ATF_CHECK_EQ(3, read(fd, p, sizeof(p)));
	ATF_CHECK_STREQ("f\nx", p);
	close(fd);
	DQT_CHECK_ERRNO(0, r->err[3], "open /new O_CREAT|O_EXCL as root");
	ATF_CHECK_EQ_MSG(CAP_XFER_NONE, r->xfer[3], "a root creating open was "
	    "substituted (transfer state %d)", r->xfer[3]);
	free(r);
	dqt_tree_stop(&s);
}

/*
 * tree_swap_equal_uid: a controller and a requester that share a non-zero
 * effective uid (the test process lowers its euid for its controller
 * thread after the attach; the child sets its uid before it).  Write-class
 * and creating opens are substituted: an append and an O_TRUNC open
 * (the kernel truncates the real file after the requester's own check);
 * O_CREAT | O_EXCL | O_EXLOCK hands over the creating open, which holds
 * the flock (base's F_FIRSTOPEN), so a second O_SHLOCK | O_NONBLOCK open
 * finds it held, and the file has the requested mode.  The mixed state
 * (review 1 M2): a write open of "/d/m" is substituted while no served
 * object of it is live; with a served one live (an O_RESOLVE_BENEATH open
 * from the served "/d", which the kernel offers no SWAP), the next write
 * open of it is served too.
 */
#define	SW_NOBODY	65534

static void
sw_equal_fn(void *arg __unused, void *out)
{
	struct sw_res *r = out;
	int d, fd, fd2, fs;

	fd = sw_open(r, 0, AT_FDCWD, "/d/f", O_WRONLY | O_APPEND, 0);
	if (fd >= 0) {
		if (write(fd, "x", 1) != 1)
			r->err[0] = errno;
		close(fd);
	}
	fd = sw_open(r, 1, AT_FDCWD, "/t", O_WRONLY | O_TRUNC, 0);
	if (fd >= 0)
		close(fd);
	fd = sw_open(r, 2, AT_FDCWD, "/new", O_CREAT | O_EXCL | O_RDWR |
	    O_EXLOCK, 0640);
	fd2 = sw_open(r, 3, AT_FDCWD, "/new", O_RDONLY | O_SHLOCK |
	    O_NONBLOCK, 0);
	if (fd2 >= 0)
		close(fd2);
	if (fd >= 0)
		close(fd);
	/* M2: substituted while nothing of /d/m is served ... */
	fd = sw_open(r, 4, AT_FDCWD, "/d/m", O_RDWR, 0);
	d = sw_open(r, 5, AT_FDCWD, "/d", O_RDONLY | O_DIRECTORY, 0);
	if (d < 0)
		return;
	/* ... a served object of it ... */
	fs = sw_open(r, 6, d, "m", O_RDWR | O_RESOLVE_BENEATH, 0);
	/* ... and the next write open is served too. */
	fd2 = sw_open(r, 7, AT_FDCWD, "/d/m", O_RDWR, 0);
	if (fd2 >= 0)
		close(fd2);
	if (fs >= 0)
		close(fs);
	if (fd >= 0)
		close(fd);
	close(d);
}

/*
 * Run fn in a pdfork child attached to s with uid SW_NOBODY, while this
 * process (and so the tree's controller thread) has euid SW_NOBODY.  No
 * ATF macro runs while the euid is lowered (the results file is root's):
 * failures are counted and checked after seteuid(0).
 */
static int
sw_pair_child(struct dqt_tree *s, dqt_tree_child_fn fn, struct sw_res *out,
    int *seterrp)
{
	gid_t gid;
	int ready[2], go[2], back[2], pd, status;
	size_t got;
	pid_t pid;
	char c;

	ATF_REQUIRE(pipe(ready) == 0 && pipe(go) == 0 && pipe(back) == 0);
	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(s->q);
		close(s->sroot);
		close(s->bfd);
		close(ready[0]);
		close(go[1]);
		close(back[0]);
		gid = SW_NOBODY;
		if (setgroups(1, &gid) != 0 || setgid(gid) != 0 ||
		    setuid(SW_NOBODY) != 0)
			_exit(1);
		(void)umask(0);
		(void)write(ready[1], "r", 1);
		if (read(go[0], &c, 1) != 1)
			_exit(1);
		fn(NULL, out);
		_exit(write(back[1], out, sizeof(*out)) ==
		    (ssize_t)sizeof(*out) ? 0 : 3);
	}
	close(ready[1]);
	close(go[0]);
	close(back[1]);
	ATF_REQUIRE_MSG(read(ready[0], &c, 1) == 1, "the child died before "
	    "attaching");
	ATF_REQUIRE_MSG(dq_attach_starts(s->q, pd, s->sroot, s->sroot) == 0,
	    "attach: %s", strerror(errno));
	*seterrp = seteuid(SW_NOBODY) == 0 ? 0 : errno;
	if (*seterrp == 0)
		(void)write(go[1], "g", 1);
	close(go[1]);
	got = dqt_read_full(back[0], out, sizeof(*out));
	(void)waitpid(pid, &status, 0);
	if (*seterrp == 0 && seteuid(0) != 0)
		abort();	/* the test cannot report as anyone else */
	if (got != sizeof(*out))
		memset(out, 0, sizeof(*out));
	close(ready[0]);
	close(back[0]);
	close(pd);
	return (status);
}

/* A file under dir owned by SW_NOBODY. */
static void
sw_nobody_file(const char *dir, const char *name, const char *data)
{
	char p[PATH_MAX];

	dqt_tree_file(dir, name, data);
	snprintf(p, sizeof(p), "%s/%s", dir, name);
	ATF_REQUIRE(chown(p, SW_NOBODY, SW_NOBODY) == 0);
}

DQT_TREE_TC(tree_swap_equal_uid);
ATF_TC_BODY(tree_swap_equal_uid, tc)
{
	struct dqt_tree s;
	struct sw_res *r;
	struct stat st;
	char p[PATH_MAX];
	int fd, seterr, status;

	ATF_REQUIRE(mkdir("t", 0755) == 0);
	ATF_REQUIRE(chown("t", SW_NOBODY, SW_NOBODY) == 0);
	dqt_tree_mkdir("t", "d");
	ATF_REQUIRE(chown("t/d", SW_NOBODY, SW_NOBODY) == 0);
	sw_nobody_file("t", "a", "tree\n");
	sw_nobody_file("t", "d/f", "f\n");
	sw_nobody_file("t", "d/m", "m\n");
	sw_nobody_file("t", "t", "to be truncated\n");
	/* The controller's creations take the requester's mode alone. */
	(void)umask(0);
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT | DQ_TREE_F_WRITE |
	    DQ_TREE_F_SWAP);
	r = calloc(1, sizeof(*r));
	ATF_REQUIRE(r != NULL);
	status = sw_pair_child(&s, sw_equal_fn, r, &seterr);
	DQT_CHECK_ERRNO(0, seterr, "seteuid for the controller");
	dqt_require_exit0(status, "child");
	DQT_CHECK_ERRNO(0, r->err[0], "open /d/f O_APPEND, write");
	ATF_CHECK_EQ_MSG(CAP_XFER_UNLIMITED, r->xfer[0], "/d/f not "
	    "substituted (transfer state %d)", r->xfer[0]);
	ATF_CHECK((r->flags[0] & O_APPEND) != 0);
	ATF_CHECK_STREQ("/d/f", r->path[0]);
	snprintf(p, sizeof(p), "%s/d/f", s.backing);
	fd = open(p, O_RDONLY);
	ATF_REQUIRE(fd >= 0);
	memset(p, 0, sizeof(p));
	ATF_CHECK_EQ(3, read(fd, p, sizeof(p)));
	ATF_CHECK_STREQ("f\nx", p);
	close(fd);
	DQT_CHECK_ERRNO(0, r->err[1], "open /t O_TRUNC");
	ATF_CHECK_EQ_MSG(CAP_XFER_UNLIMITED, r->xfer[1], "/t not substituted "
	    "(transfer state %d)", r->xfer[1]);
	ATF_CHECK_EQ(0, r->size[1]);
	snprintf(p, sizeof(p), "%s/t", s.backing);
	ATF_REQUIRE(stat(p, &st) == 0);
	ATF_CHECK_EQ(0, st.st_size);
	DQT_CHECK_ERRNO(0, r->err[2], "open /new O_CREAT|O_EXCL|O_EXLOCK");
	ATF_CHECK_EQ_MSG(CAP_XFER_UNLIMITED, r->xfer[2], "/new not "
	    "substituted (transfer state %d)", r->xfer[2]);
	DQT_CHECK_ERRNO(EWOULDBLOCK, r->err[3], "second open, O_SHLOCK");
	snprintf(p, sizeof(p), "%s/new", s.backing);
	ATF_REQUIRE(stat(p, &st) == 0);
	ATF_CHECK(S_ISREG(st.st_mode));
	ATF_CHECK_EQ(0640, st.st_mode & ALLPERMS);
	ATF_CHECK_EQ(SW_NOBODY, st.st_uid);
	DQT_CHECK_ERRNO(0, r->err[4], "open /d/m O_RDWR, nothing served");
	ATF_CHECK_EQ_MSG(CAP_XFER_UNLIMITED, r->xfer[4], "/d/m not "
	    "substituted (transfer state %d)", r->xfer[4]);
	DQT_CHECK_ERRNO(0, r->err[6], "openat d, m, O_RESOLVE_BENEATH");
	ATF_CHECK_EQ(CAP_XFER_NONE, r->xfer[6]);
	DQT_CHECK_ERRNO(0, r->err[7], "open /d/m O_RDWR, a served one live");
	ATF_CHECK_EQ_MSG(CAP_XFER_NONE, r->xfer[7], "a write open beside a "
	    "live served object was substituted (transfer state %d)",
	    r->xfer[7]);
	free(r);
	dqt_tree_stop(&s);
}

/*
 * tree_swap_refused_falls_back (T-knob): the kernel refuses the SWAP
 * answer (debug.dq.refuse_swap_reply, EFTYPE before the take, the event
 * left in flight); the tree closes its descriptor and answers the open
 * served, so the program gets the file, CAP_XFER_NONE, with its data.
 */
#define	SW_REFUSE	"debug.dq.refuse_swap_reply"

static void
sw_refused_fn(void *arg __unused, void *out)
{
	struct sw_res *r = out;
	ssize_t n;
	int fd;

	fd = sw_open(r, 0, AT_FDCWD, "/a", O_RDONLY, 0);
	if (fd >= 0) {
		n = read(fd, r->data, sizeof(r->data) - 1);
		r->data[n > 0 ? n : 0] = '\0';
		close(fd);
	}
}

DQT_TREE_TC_CLEANUP(tree_swap_refused_falls_back);
ATF_TC_BODY(tree_swap_refused_falls_back, tc)
{
	struct dqt_tree s;
	struct sw_res *r;
	size_t len;
	u_int one, left;

	dqt_require_fault_knob(SW_REFUSE);
	dqt_tree_make("t");
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT | DQ_TREE_F_SWAP);
	r = calloc(1, sizeof(*r));
	ATF_REQUIRE(r != NULL);
	one = 1;
	ATF_REQUIRE(sysctlbyname(SW_REFUSE, NULL, NULL, &one,
	    sizeof(one)) == 0);
	dqt_require_exit0(dqt_tree_child(&s, s.sroot, s.sroot, sw_refused_fn,
	    NULL, r, sizeof(*r)), "child");
	len = sizeof(left);
	ATF_REQUIRE(sysctlbyname(SW_REFUSE, &left, &len, NULL, 0) == 0);
	ATF_CHECK_EQ_MSG(0u, left, SW_REFUSE " was not consumed (%u left)",
	    left);
	DQT_CHECK_ERRNO(0, r->err[0], "open /a, SWAP refused");
	ATF_CHECK_EQ_MSG(CAP_XFER_NONE, r->xfer[0], "not the served answer "
	    "(transfer state %d)", r->xfer[0]);
	ATF_CHECK_STREQ("tree\n", r->data);
	free(r);
	dqt_tree_stop(&s);
}
ATF_TC_CLEANUP(tree_swap_refused_falls_back, tc)
{
	u_int zero;

	zero = 0;
	(void)sysctlbyname(SW_REFUSE, NULL, NULL, &zero, sizeof(zero));
}

/*
 * tree_swap_requester_uid: for a requester whose effective uid is not the
 * controller's, a read open is substituted (the kernel checks its own
 * permission), a write open stays served (the substituted file would
 * write with the controller's credential), and a read open it may not
 * make is its own EACCES (the kernel's open_swap_check, not the
 * controller's open).
 */

static void
sw_uid_fn(void *arg __unused, void *out)
{
	struct sw_res *r = out;
	int fd;

	fd = sw_open(r, 0, AT_FDCWD, "/a", O_RDONLY, 0);
	if (fd >= 0)
		close(fd);
	fd = sw_open(r, 1, AT_FDCWD, "/w", O_RDWR, 0);
	if (fd >= 0)
		close(fd);
	fd = sw_open(r, 2, AT_FDCWD, "/secret", O_RDONLY, 0);
	if (fd >= 0)
		close(fd);
}

DQT_TREE_TC(tree_swap_requester_uid);
ATF_TC_BODY(tree_swap_requester_uid, tc)
{
	struct dqt_tree s;
	struct sw_res *r;

	dqt_tree_make("t");
	dqt_tree_file("t", "w", "w\n");
	ATF_REQUIRE(chmod("t/w", 0666) == 0);
	dqt_tree_file("t", "secret", "s\n");
	ATF_REQUIRE(chmod("t/secret", 0600) == 0);
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT | DQ_TREE_F_WRITE |
	    DQ_TREE_F_SWAP);
	r = calloc(1, sizeof(*r));
	ATF_REQUIRE(r != NULL);
	dqt_require_exit0(dqt_tree_child_uid(&s, s.sroot, s.sroot, SW_NOBODY,
	    sw_uid_fn, NULL, r, sizeof(*r)), "child");
	DQT_CHECK_ERRNO(0, r->err[0], "open /a as nobody");
	ATF_CHECK_EQ_MSG(CAP_XFER_UNLIMITED, r->xfer[0], "a read open by "
	    "another uid not substituted (transfer state %d)", r->xfer[0]);
	DQT_CHECK_ERRNO(0, r->err[1], "open /w O_RDWR as nobody");
	ATF_CHECK_EQ_MSG(CAP_XFER_NONE, r->xfer[1], "a write open by another "
	    "uid was substituted (transfer state %d)", r->xfer[1]);
	DQT_CHECK_ERRNO(EACCES, r->err[2], "open /secret (0600 root) as "
	    "nobody");
	free(r);
	dqt_tree_stop(&s);
}

/*
 * tree_swap_keeps_served: what C6 leaves served.  A restricted lookup from
 * a served start (O_RESOLVE_BENEATH; the kernel offers no SWAP), a
 * directory, and every open of a tree without DQ_TREE_F_SWAP (the fully
 * served mode, the oracle) are served objects, CAP_XFER_NONE.
 */
static void
sw_keep_fn(void *arg __unused, void *out)
{
	struct sw_res *r = out;
	int d, fd;

	d = sw_open(r, 0, AT_FDCWD, "/d", O_RDONLY | O_DIRECTORY, 0);
	if (d < 0)
		return;
	fd = sw_open(r, 1, d, "f", O_RDONLY | O_RESOLVE_BENEATH, 0);
	if (fd >= 0)
		close(fd);
	close(d);
}

static void
sw_off_fn(void *arg __unused, void *out)
{
	struct sw_res *r = out;
	int fd;

	fd = sw_open(r, 0, AT_FDCWD, "/a", O_RDONLY, 0);
	if (fd >= 0)
		close(fd);
}

DQT_TREE_TC(tree_swap_keeps_served);
ATF_TC_BODY(tree_swap_keeps_served, tc)
{
	struct dqt_tree s;
	struct sw_res *r;

	dqt_tree_make("t");
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT | DQ_TREE_F_SWAP);
	r = calloc(1, sizeof(*r));
	ATF_REQUIRE(r != NULL);
	dqt_require_exit0(dqt_tree_child(&s, s.sroot, s.sroot, sw_keep_fn,
	    NULL, r, sizeof(*r)), "child");
	DQT_CHECK_ERRNO(0, r->err[0], "open /d");
	ATF_CHECK_EQ(CAP_XFER_NONE, r->xfer[0]);
	DQT_CHECK_ERRNO(0, r->err[1], "openat d, f, O_RESOLVE_BENEATH");
	ATF_CHECK_EQ(CAP_XFER_NONE, r->xfer[1]);
	dqt_tree_stop(&s);

	dqt_tree_make("u");
	dqt_tree_start(&s, "u", DQ_TREE_F_ROOT);
	memset(r, 0, sizeof(*r));
	dqt_require_exit0(dqt_tree_child(&s, s.sroot, s.sroot, sw_off_fn,
	    NULL, r, sizeof(*r)), "child, fully served");
	DQT_CHECK_ERRNO(0, r->err[0], "open /a, fully served");
	ATF_CHECK_EQ(CAP_XFER_NONE, r->xfer[0]);
	free(r);
	dqt_tree_stop(&s);
}
ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, tree_oracle);
	ATF_TP_ADD_TC(tp, tree_oracle_swap);
	ATF_TP_ADD_TC(tp, lpathconf_symlink);
	ATF_TP_ADD_TC(tp, fstat_stat_after_write);
	ATF_TP_ADD_TC(tp, unlink_nlink);
	ATF_TP_ADD_TC(tp, rename_kinfo_path);
	ATF_TP_ADD_TC(tp, file_notes_unlink_rename_link);
	ATF_TP_ADD_TC(tp, deep_path_controller_push);
	ATF_TP_ADD_TC(tp, sibling_utimes_by_path);
	ATF_TP_ADD_TC(tp, tree_swap_root);
	ATF_TP_ADD_TC(tp, tree_swap_equal_uid);
	ATF_TP_ADD_TC(tp, tree_swap_refused_falls_back);
	ATF_TP_ADD_TC(tp, tree_swap_requester_uid);
	ATF_TP_ADD_TC(tp, tree_swap_keeps_served);
	return (atf_no_error());
}
