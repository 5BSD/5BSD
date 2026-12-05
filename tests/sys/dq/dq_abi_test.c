/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * A hostile controller (unix-illusion plan rev 8 section 2, ux-1): the
 * controller stands in for the kernel and must keep the kernel's ABI.
 *
 *  - D191: a reply carries only an errno the requester's system call can
 *    return (sys/dev/dq/dq_errsets_audit.txt; its generated oracle
 *    dq_errsets.expected is installed beside this program), else the
 *    requester gets EIO and ds2_bad_replies counts it; EINTR never (D193).
 *  - 2.3: the RESOLVE body is 128 bytes and names the event's set.
 *  - 2.4 and N3: an identity a kernel could not present is refused EINVAL
 *    with its reason and counted in ds2_abi_data; dev, ino, gen and the
 *    fsid of a live object never change.  N4: a GETLK answer overlaps and
 *    conflicts.  A1 (2.5): one (dev, ino, gen) is one file.
 *  - D195: set-id bits may be presented, never honoured, and a write or a
 *    chown clears them as ufs does.
 *
 * The cases build on a tree before these changes as well (the compat
 * block below), so each pin's failure on that kernel can be shown.
 */

#include <sys/param.h>
#include <sys/acl.h>
#include <sys/event.h>
#include <sys/extattr.h>
#include <sys/uio.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dqt.h"

/*
 * Before D191 (dev before the ux-1 remainder): the names this file uses,
 * with the values the change gives them.
 */
#ifdef DQ_ES_OPEN
#define	ABI_REASON_IDENT	DQ_REASON_IDENT
#define	ABI_REASON_OWNER	DQ_REASON_OWNER
#define	ABI_REASON_STFLAGS	DQ_REASON_STFLAGS
#define	ABI_REASON_STATFS	DQ_REASON_STATFS
#define	ABI_SETATTR_F_IMPLIED	DQ_SETATTR_F_IMPLIED
#define	ABI_DS2_ABI_DATA(st)	((st)->ds2_abi_data)
#define	ABI_DS2_IMPLIED(st)	((st)->ds2_implied_failed)
_Static_assert(__offsetof(struct dq_resolve_body, drs_errset) == 112,
    "drs_errset");
#else
#define	ABI_REASON_IDENT	18
#define	ABI_REASON_OWNER	19
#define	ABI_REASON_STFLAGS	20
#define	ABI_REASON_STATFS	22
#define	ABI_SETATTR_F_IMPLIED	0x00000800
#define	ABI_DS2_ABI_DATA(st)	((st)->ds2_reserved_abi)
#define	ABI_DS2_IMPLIED(st)	((st)->ds2_reserved[0])
#endif
#define	ABI_BODY_SIZE		128	/* sizeof(struct dq_resolve_body) */
#define	ABI_ERRSET_OFF		112	/* offsetof(..., drs_errset) */

#define	DATA_LEN	8192
#define	USER_UID	1001
#define	USER_GID	1001
#define	OTHER_GID	1002
#define	PFX		"abi-m-"

extern char **environ;

static unsigned char data[DATA_LEN];
static char oracle_path[DQT_PATH_MAX];

/*
 * The sets, from dq_errsets.expected: "NAME VALUE lookup|object E..." for
 * the local file systems, "@CLASS NAME VALUE lookup|object E..." for an
 * object or a served start presented as fusefs or nfs (audit 2026-12-02
 * 1b).
 */
struct abi_set {
	char		 fs[8];		/* "" (local), "fusefs", "nfs" */
	char		 name[32];
	uint32_t	 value;
	bool		 allow[ELAST + 1];
};
static struct abi_set abi_sets[256];
static int abi_nsets;

static void
abi_load_sets(const atf_tc_t *tc)
{
	char path[PATH_MAX], line[1024], *p, *w;
	FILE *f;
	long e;

	(void)snprintf(path, sizeof(path), "%s/dq_errsets.expected",
	    atf_tc_get_config_var(tc, "srcdir"));
	f = fopen(path, "r");
	ATF_REQUIRE_MSG(f != NULL, "%s: %s", path, strerror(errno));
	abi_nsets = 0;
	while (fgets(line, sizeof(line), f) != NULL) {
		if (line[0] == '#' || line[0] == '\n')
			continue;
		ATF_REQUIRE((size_t)abi_nsets < nitems(abi_sets));
		p = line;
		abi_sets[abi_nsets].fs[0] = '\0';
		if (line[0] == '@') {
			w = strsep(&p, " \n");
			ATF_REQUIRE(w != NULL &&
			    strlen(w + 1) < sizeof(abi_sets[0].fs));
			strlcpy(abi_sets[abi_nsets].fs, w + 1,
			    sizeof(abi_sets[abi_nsets].fs));
		}
		w = strsep(&p, " \n");
		ATF_REQUIRE(w != NULL && strlen(w) < sizeof(abi_sets[0].name));
		strlcpy(abi_sets[abi_nsets].name, w,
		    sizeof(abi_sets[abi_nsets].name));
		w = strsep(&p, " \n");
		ATF_REQUIRE(w != NULL);
		abi_sets[abi_nsets].value = (uint32_t)strtoul(w, NULL, 10);
		(void)strsep(&p, " \n");		/* lookup|object */
		memset(abi_sets[abi_nsets].allow, 0,
		    sizeof(abi_sets[abi_nsets].allow));
		while ((w = strsep(&p, " \n")) != NULL) {
			if (*w == '\0')
				continue;
			e = strtol(w, NULL, 10);
			ATF_REQUIRE(e > 0 && e <= ELAST);
			abi_sets[abi_nsets].allow[e] = true;
		}
		abi_nsets++;
	}
	(void)fclose(f);
	ATF_REQUIRE(abi_nsets > 0);
}

/* fs: "" for the local sets, else "fusefs" or "nfs". */
static const struct abi_set *
abi_set_fs(const char *fs, const char *name)
{
	int i;

	for (i = 0; i < abi_nsets; i++)
		if (strcmp(abi_sets[i].fs, fs) == 0 &&
		    strcmp(abi_sets[i].name, name) == 0)
			return (&abi_sets[i]);
	atf_tc_fail("no set %s%s%s in dq_errsets.expected", fs,
	    fs[0] != '\0' ? " " : "", name);
}

static const struct abi_set *
abi_set(const char *name)
{

	return (abi_set_fs("", name));
}

/*
 * A controller in the test's thread (dqt_serve_until): every RESOLVE
 * whose first path contains PFX<n> is answered errno n; every SOCKET or
 * SOCKETPAIR event the n-th errno of seq; every other lookup PASS.  The
 * body of the last answered event is kept.
 */
struct abi_srv {
	int		 q;
	const int	*seq;		/* socket(2) answers, in order */
	int		 nseq, iseq;
	int		 failures;	/* replies the kernel refused */
	uint32_t	 last_len;	/* the last answered body's length */
	uint32_t	 last_errset;	/* its word at ABI_ERRSET_OFF */
	uint32_t	 last_op;
};

static void
abi_handle(const struct dq_event *ev, void *arg)
{
	struct abi_srv *s = arg;
	const struct dq_resolve_body *rb;
	const char *p1, *p2, *sp, *sp2, *m;
	uint32_t w;
	int e, rv;

	if (ev->de_op != DQ_OP_RESOLVE) {
		if (ev->de_id != 0)
			(void)dq_reply(s->q, ev->de_id, EIO, NULL, 0);
		return;
	}
	if (dq_event_resolve(ev, &rb, &p1, &p2, &sp, &sp2) != 0) {
		s->failures++;
		(void)dq_reply(s->q, ev->de_id, EIO, NULL, 0);
		return;
	}
	e = 0;
	if ((rb->drs_op == DQ_ROP_SOCKET || rb->drs_op == DQ_ROP_SOCKETPAIR) &&
	    s->iseq < s->nseq)
		e = s->seq[s->iseq++];
	else if ((m = strstr(p1, PFX)) != NULL)
		e = atoi(m + strlen(PFX));
	if (e == 0) {
		rv = dq_reply_resolve_pass(s->q, ev->de_id);
	} else {
		s->last_len = ev->de_size - (uint32_t)sizeof(*ev);
		memcpy(&w, (const char *)rb + ABI_ERRSET_OFF, sizeof(w));
		s->last_errset = w;
		s->last_op = rb->drs_op;
		rv = dq_reply_resolve_errno(s->q, ev->de_id, e);
	}
	if (rv != 0)
		s->failures++;
}

/* Run fn attached, serving with abi_handle until it exits. */
static void
abi_run(struct dqt_ctl *c, struct abi_srv *s, dqt_child_fn fn, void *arg,
    void *res, size_t reslen)
{
	struct dqt_achild ch;

	s->q = c->q;
	dqt_attach_spawn(c, &ch, fn, arg);
	ATF_REQUIRE_EQ_MSG(0, dqt_serve_until(c->q, ch.pd, NULL, abi_handle,
	    s, 60 * 1000), "the controller's wait ran out");
	dqt_attach_collect(&ch, res, reslen);
}

/* Run fn attached, serving with handle(ev, harg) until it exits. */
static void
abi_run_fn(struct dqt_ctl *c, int *qp, dqt_child_fn fn, dqt_event_fn handle,
    void *harg, void *res, size_t reslen)
{
	struct dqt_achild ch;

	*qp = c->q;
	dqt_attach_spawn(c, &ch, fn, NULL);
	ATF_REQUIRE_EQ_MSG(0, dqt_serve_until(c->q, ch.pd, NULL, handle,
	    harg, 60 * 1000), "the controller's wait ran out");
	dqt_attach_collect(&ch, res, reslen);
}

/*
 * errset_matrix: for each system call class, its call made once per errno
 * 1..ELAST, each answered with that errno.
 */
enum abi_call {
	AC_OPEN, AC_STAT, AC_STATFS, AC_PATHCONF, AC_ACCESS, AC_READLINK,
	AC_GETFH, AC_UNLINK, AC_RMDIR, AC_RENAME, AC_LINK, AC_SYMLINK,
	AC_MKDIR, AC_MKNOD, AC_MKFIFO, AC_CHMOD, AC_CHOWN, AC_CHFLAGS,
	AC_UTIMES, AC_TRUNCATE, AC_EXECVE, AC_CONNECT, AC_BIND, AC_SOCKET,
	AC_SOCKETPAIR, AC_CHDIR, AC_CHROOT, AC_EXTATTR, AC_REVOKE, AC_ACCT,
	AC_UNDELETE,
};
static const struct {
	enum abi_call	 call;
	const char	*set;
} abi_calls[] = {
	{ AC_OPEN, "OPEN" }, { AC_STAT, "STAT" }, { AC_STATFS, "STATFS" },
	{ AC_PATHCONF, "PATHCONF" }, { AC_ACCESS, "ACCESS" },
	{ AC_READLINK, "READLINK" }, { AC_GETFH, "GETFH" },
	{ AC_UNLINK, "UNLINK" }, { AC_RMDIR, "RMDIR" },
	{ AC_RENAME, "RENAME" }, { AC_LINK, "LINK" },
	{ AC_SYMLINK, "SYMLINK" }, { AC_MKDIR, "MKDIR" },
	{ AC_MKNOD, "MKNOD" }, { AC_MKFIFO, "MKFIFO" },
	{ AC_CHMOD, "CHMOD" }, { AC_CHOWN, "CHOWN" },
	{ AC_CHFLAGS, "CHFLAGS" }, { AC_UTIMES, "UTIMES" },
	{ AC_TRUNCATE, "TRUNCATE" }, { AC_EXECVE, "EXECVE" },
	{ AC_CONNECT, "CONNECT" }, { AC_BIND, "BIND" },
	{ AC_SOCKET, "SOCKET" }, { AC_SOCKETPAIR, "SOCKETPAIR" },
	{ AC_CHDIR, "CHDIR" }, { AC_CHROOT, "CHROOT" },
	{ AC_EXTATTR, "EXTATTR" }, { AC_REVOKE, "REVOKE" },
	{ AC_ACCT, "ACCT" }, { AC_UNDELETE, "UNDELETE" },
};

struct abi_matrix_res {
	int		 err[ELAST + 1];	/* 0: the call succeeded */
};

static int
abi_call(enum abi_call call, const char *path)
{
	struct sockaddr_un sun;
	struct timeval tv[2];
	fhandle_t fh;
	char buf[64];
	char *const argv[] = { __DECONST(char *, path), NULL };
	int fd, rv, sv[2];

	switch (call) {
	case AC_OPEN:
		fd = open(path, O_RDONLY);
		if (fd != -1)
			(void)close(fd);
		return (fd == -1 ? -1 : 0);
	case AC_STAT: {
		struct stat sb;
		return (stat(path, &sb));
	}
	case AC_STATFS: {
		struct statfs sfs;
		return (statfs(path, &sfs));
	}
	case AC_PATHCONF:
		return (pathconf(path, _PC_NAME_MAX) == -1 ? -1 : 0);
	case AC_ACCESS:
		return (access(path, R_OK));
	case AC_READLINK:
		return (readlink(path, buf, sizeof(buf)) == -1 ? -1 : 0);
	case AC_GETFH:
		return (getfh(path, &fh));
	case AC_UNLINK:
		return (unlink(path));
	case AC_RMDIR:
		return (rmdir(path));
	case AC_RENAME:
		return (rename(path, "abi-other"));
	case AC_LINK:
		return (link(path, "abi-other"));
	case AC_SYMLINK:
		return (symlink("abi-target", path));
	case AC_MKDIR:
		return (mkdir(path, 0755));
	case AC_MKNOD:
		return (mknod(path, S_IFCHR | 0600, 0));
	case AC_MKFIFO:
		return (mkfifo(path, 0600));
	case AC_CHMOD:
		return (chmod(path, 0644));
	case AC_CHOWN:
		return (chown(path, 0, 0));
	case AC_CHFLAGS:
		return (chflags(path, 0));
	case AC_UTIMES:
		memset(tv, 0, sizeof(tv));
		return (utimes(path, tv));
	case AC_TRUNCATE:
		return (truncate(path, 0));
	case AC_EXECVE:
		return (execve(path, argv, environ));
	case AC_CONNECT:
	case AC_BIND:
		fd = socket(AF_UNIX, SOCK_STREAM, 0);
		if (fd == -1)
			return (-2);
		memset(&sun, 0, sizeof(sun));
		sun.sun_family = AF_UNIX;
		strlcpy(sun.sun_path, path, sizeof(sun.sun_path));
		sun.sun_len = SUN_LEN(&sun);
		rv = call == AC_CONNECT ?
		    connect(fd, (struct sockaddr *)&sun, sun.sun_len) :
		    bind(fd, (struct sockaddr *)&sun, sun.sun_len);
		if (rv == -1) {
			rv = errno;
			(void)close(fd);
			errno = rv;
			return (-1);
		}
		(void)close(fd);
		return (0);
	case AC_SOCKET:
		fd = socket(AF_INET, SOCK_DGRAM, 0);
		if (fd != -1)
			(void)close(fd);
		return (fd == -1 ? -1 : 0);
	case AC_SOCKETPAIR:
		rv = socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
		if (rv == 0) {
			(void)close(sv[0]);
			(void)close(sv[1]);
		}
		return (rv);
	case AC_CHDIR:
		return (chdir(path));
	case AC_CHROOT:
		return (chroot(path));
	case AC_EXTATTR:
		return (extattr_get_file(path, EXTATTR_NAMESPACE_USER, "a",
		    buf, sizeof(buf)) == -1 ? -1 : 0);
	case AC_REVOKE:
		return (revoke(path));
	case AC_ACCT:
		return (acct(path));
	case AC_UNDELETE:
		return (undelete(path));
	}
	return (-2);
}

static void
child_matrix(void *arg, void *result)
{
	enum abi_call call = *(enum abi_call *)arg;
	struct abi_matrix_res *r = result;
	char path[64];
	int e;

	for (e = 1; e <= ELAST; e++) {
		(void)snprintf(path, sizeof(path), PFX "%d", e);
		errno = 0;
		r->err[e] = abi_call(call, path) == 0 ? 0 : errno;
	}
}

/* The context rules of an open(O_RDONLY) (the audit file's end). */
static bool
abi_open_rdonly_context(int e)
{

	return (e != EISDIR && e != EMLINK && e != EROFS && e != EAGAIN &&
	    e != EEXIST && e != ENOATTR);
}

ATF_TC(errset_matrix);
ATF_TC_HEAD(errset_matrix, tc)
{
	atf_tc_set_md_var(tc, "descr", "each system call class answered with "
	    "every errno 1..ELAST: the requester sees the errno iff its set "
	    "(dq_errsets.expected) and the open context allow it, else EIO, "
	    "and ds2_bad_replies counts each refusal (D191, A7, D193)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "1200");
}
ATF_TC_BODY(errset_matrix, tc)
{
	struct dqt_ctl c;
	struct abi_srv s;
	struct abi_matrix_res r;
	struct dq_stats2 st0, st1;
	const struct abi_set *set;
	static int seq[ELAST];
	unsigned bad, refused;
	size_t i;
	int e, want;
	bool allowed;

	abi_load_sets(tc);
	for (e = 1; e <= ELAST; e++)
		seq[e - 1] = e;
	for (i = 0; i < nitems(abi_calls); i++) {
		set = abi_set(abi_calls[i].set);
		dqt_init_manual(&c);
		dqt_stats2(&c, &st0);
		memset(&s, 0, sizeof(s));
		if (abi_calls[i].call == AC_SOCKET ||
		    abi_calls[i].call == AC_SOCKETPAIR) {
			s.seq = seq;
			s.nseq = ELAST;
		}
		memset(&r, 0, sizeof(r));
		abi_run(&c, &s, child_matrix, __DECONST(void *, &abi_calls[i].call),
		    &r, sizeof(r));
		ATF_CHECK_EQ_MSG(0, s.failures, "%s: %d replies refused",
		    set->name, s.failures);
		refused = 0;
		bad = 0;
		for (e = 1; e <= ELAST; e++) {
			allowed = set->allow[e] && (abi_calls[i].call != AC_OPEN ||
			    abi_open_rdonly_context(e));
			want = allowed ? e : EIO;
			/* kern_funlinkat: namei's EINVAL is EPERM. */
			if (abi_calls[i].call == AC_UNLINK && want == EINVAL)
				want = EPERM;
			if (!allowed)
				refused++;
			if (r.err[e] != want) {
				bad++;
				ATF_CHECK_MSG(false, "%s answered %d (%s): got %d "
				    "(%s), want %d", set->name, e, strerror(e),
				    r.err[e], strerror(r.err[e]), want);
			}
		}
		dqt_stats2(&c, &st1);
		ATF_CHECK_EQ_MSG(refused, st1.ds2_bad_replies - st0.ds2_bad_replies,
		    "%s: ds2_bad_replies %ju, %u refusals", set->name,
		    (uintmax_t)(st1.ds2_bad_replies - st0.ds2_bad_replies),
		    refused);
		dqt_fini(&c);
		if (bad != 0)
			printf("%s: %u of %d rows differ\n", set->name, bad, ELAST);
	}
}

/*
 * context_rules: open(2)'s errnos that only some flags produce (the audit
 * file's context rules), each allowed and refused.
 */
struct ctx_row {
	int		 flags;
	int		 answer;
	int		 want;
	const char	*what;
};
static const struct ctx_row ctx_rows[] = {
	{ O_RDONLY, EISDIR, EIO, "EISDIR to a read-only open" },
	{ O_RDONLY | O_CREAT, EISDIR, EISDIR, "EISDIR to O_CREAT|O_RDONLY" },
	{ O_RDWR, EISDIR, EISDIR, "EISDIR to O_RDWR" },
	{ O_PATH | O_TRUNC, EISDIR, EIO, "EISDIR to O_PATH" },
	{ O_RDONLY, EMLINK, EIO, "EMLINK following" },
	{ O_RDONLY | O_NOFOLLOW, EMLINK, EMLINK, "EMLINK to O_NOFOLLOW" },
	{ O_PATH | O_NOFOLLOW, EMLINK, EIO, "EMLINK to O_PATH|O_NOFOLLOW" },
	{ O_RDONLY | O_EXLOCK, EAGAIN, EIO, "EAGAIN to a blocking open" },
	{ O_RDONLY | O_EXLOCK | O_NONBLOCK, EAGAIN, EAGAIN,
	    "EAGAIN to O_NONBLOCK|O_EXLOCK" },
	{ O_RDONLY, EROFS, EIO, "EROFS to a read-only open" },
	{ O_RDONLY | O_TRUNC, EROFS, EROFS, "EROFS to O_TRUNC" },
	{ O_RDONLY | O_CREAT, EROFS, EROFS, "EROFS to O_CREAT" },
	{ O_RDONLY | O_CREAT, EEXIST, EIO, "EEXIST to O_CREAT" },
	{ O_RDONLY | O_CREAT | O_EXCL, EEXIST, EEXIST, "EEXIST to O_EXCL" },
	{ O_RDONLY, EOPNOTSUPP, EOPNOTSUPP, "EOPNOTSUPP (a socket node)" },
};

struct ctx_res {
	int		 err[nitems(ctx_rows)];
};

static void
child_ctx(void *arg __unused, void *result)
{
	struct ctx_res *r = result;
	char path[64];
	size_t i;
	int fd;

	for (i = 0; i < nitems(ctx_rows); i++) {
		(void)snprintf(path, sizeof(path), PFX "%d-%zu",
		    ctx_rows[i].answer, i);
		errno = 0;
		fd = open(path, ctx_rows[i].flags, 0644);
		r->err[i] = fd == -1 ? errno : 0;
		if (fd != -1)
			(void)close(fd);
	}
}

ATF_TC(context_rules);
ATF_TC_HEAD(context_rules, tc)
{
	atf_tc_set_md_var(tc, "descr", "EISDIR, EMLINK, EAGAIN, EROFS and "
	    "EEXIST reach an open(2) only with the flags FreeBSD produces them "
	    "for; otherwise EIO");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(context_rules, tc)
{
	struct dqt_ctl c;
	struct abi_srv s;
	struct ctx_res r;
	size_t i;

	dqt_init_manual(&c);
	memset(&s, 0, sizeof(s));
	memset(&r, 0, sizeof(r));
	abi_run(&c, &s, child_ctx, NULL, &r, sizeof(r));
	for (i = 0; i < nitems(ctx_rows); i++)
		DQT_CHECK_ERRNO(ctx_rows[i].want, r.err[i], ctx_rows[i].what);
	dqt_fini(&c);
}

/*
 * resolve_body_size: the body is 128 bytes and names the system call's
 * set (2.3); DQ_RESOLVE_EVENT_MAX bounds the record.
 */
static void
child_body_one(void *arg, void *result)
{
	int which = *(int *)arg, *err = result;
	struct statfs sfs;
	struct stat sb;

	errno = 0;
	if (which == 0)
		*err = stat(PFX "2", &sb) == 0 ? 0 : errno;
	else if (which == 1)
		*err = statfs(PFX "2", &sfs) == 0 ? 0 : errno;
	else
		*err = chmod(PFX "2", 0644) == 0 ? 0 : errno;
}

ATF_TC(resolve_body_size);
ATF_TC_HEAD(resolve_body_size, tc)
{
	atf_tc_set_md_var(tc, "descr", "a RESOLVE body is 128 bytes and its "
	    "drs_errset names the system call's set: stat, statfs and chmod, "
	    "one operation each (2.3)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(resolve_body_size, tc)
{
	static const char *const names[] = { "STAT", "STATFS", "CHMOD" };
	struct dqt_ctl c;
	struct abi_srv s;
	int err, i;

	abi_load_sets(tc);
	for (i = 0; i < 3; i++) {
		dqt_init_manual(&c);
		memset(&s, 0, sizeof(s));
		err = -1;
		abi_run(&c, &s, child_body_one, &i, &err, sizeof(err));
		ATF_CHECK_EQ_MSG(ENOENT, err, "%s: %d", names[i], err);
		/* The body, then the five strings with their NULs. */
		ATF_CHECK_MSG(s.last_len >= ABI_BODY_SIZE + strlen(PFX "2") + 5,
		    "%s: body of %u bytes", names[i], s.last_len);
		ATF_CHECK_EQ_MSG(abi_set(names[i])->value, s.last_errset,
		    "%s: drs_errset %#x", names[i], s.last_errset);
#ifdef DQ_RESOLVE_EVENT_MAX
		ATF_CHECK(sizeof(struct dq_event) + s.last_len <=
		    DQ_RESOLVE_EVENT_MAX);
#endif
		dqt_fini(&c);
	}
}

/*
 * eintr_never and intr_reply_eintr_refused (D193): a controller's EINTR
 * is EIO, with no signal pending, in the default mode and in intr mode.
 */
static void
child_stat_eintr(void *arg __unused, void *result)
{
	struct stat sb;
	int *err = result;

	errno = 0;
	*err = stat(PFX "4", &sb) == 0 ? 0 : errno;	/* 4: EINTR */
}

ATF_TC(intr_reply_eintr_refused);
ATF_TC_HEAD(intr_reply_eintr_refused, tc)
{
	atf_tc_set_md_var(tc, "descr", "in intr mode (DQ_QF_INTR, DQ_PF_INTR) "
	    "a controller's EINTR with no signal is EIO and a bad reply, for a "
	    "lookup and for a read (D193)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(intr_reply_eintr_refused, tc)
{
	struct dqt_ctl c;
	struct abi_srv s;
	struct dqt_object *o;
	struct dq_policy pol;
	struct dq_stats2 st0, st1;
	struct dqt_read_arg a;
	struct dqt_rr rr;
	int err, oracle;

	_Static_assert(EINTR == 4, "PFX \"4\" is EINTR");
	/* A lookup, intr mode. */
	dqt_init_manual(&c);
	ATF_REQUIRE_EQ(0, dq_queue_set_flags(c.q, DQ_QF_INTR, 0, NULL));
	dqt_stats2(&c, &st0);
	memset(&s, 0, sizeof(s));
	err = -1;
	abi_run(&c, &s, child_stat_eintr, NULL, &err, sizeof(err));
	DQT_CHECK_ERRNO(EIO, err, "stat answered EINTR, DQ_QF_INTR");
	dqt_stats2(&c, &st1);
	ATF_CHECK_EQ(1, st1.ds2_bad_replies - st0.ds2_bad_replies);
	dqt_fini(&c);

	/* A read, DQ_PF_INTR. */
	dqt_fill(data, sizeof(data), 61);
	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	dqt_init(&c);
	dq_policy_default(&pol);
	pol.dp_flags |= DQ_PF_INTR;
	o = dqt_mint(&c, oracle, oracle_path, data, sizeof(data), &pol);
	dqt_object_read_errno(&c, o, EINTR);
	dqt_stats2(&c, &st0);
	a.fd = o->fd;
	a.len = 16;
	memset(&rr, 0, sizeof(rr));
	dqt_run_child(dqt_child_read, &a, &rr, sizeof(rr));
	ATF_CHECK_EQ(-1, rr.rv);
	DQT_CHECK_ERRNO(EIO, rr.err, "read answered EINTR, DQ_PF_INTR");
	dqt_stats2(&c, &st1);
	ATF_CHECK_EQ(1, st1.ds2_bad_replies - st0.ds2_bad_replies);
	dqt_fini(&c);
	(void)close(oracle);
}

/*
 * Object operations: READ and WRITE have sets now (2.2): EPIPE is no
 * read's errno; EAGAIN no regular file's write's (ENXIO is: a closing
 * fusefs session, a failed ufs; review 2); ETIMEDOUT
 * (a soft NFS mount) is both's.
 */
struct obj_res {
	struct dqt_rr	 rr;
};

static void
child_write1(void *arg, void *result)
{
	struct dqt_rr *r = result;
	int fd = *(int *)arg;

	DQT_RR(*r, write(fd, "x", 1));
}

static void
child_fsync1(void *arg, void *result)
{
	struct dqt_rr *r = result;
	int fd = *(int *)arg;

	DQT_RR(*r, fsync(fd));
}

ATF_TC(errset_object_ops);
ATF_TC_HEAD(errset_object_ops, tc)
{
	atf_tc_set_md_var(tc, "descr", "READ, WRITE and FSYNC replies against "
	    "their sets: EPIPE to a read and EAGAIN to a write are EIO; ENXIO "
	    "to a write (a closing fusefs session) and ETIMEDOUT to read, "
	    "write and fsync pass (2.2, review 2)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(errset_object_ops, tc)
{
	static const struct {
		int	 op;		/* 0 read, 1 write, 2 fsync */
		int	 answer, want;
	} rows[] = {
		{ 0, EPIPE, EIO }, { 0, ETIMEDOUT, ETIMEDOUT },
		{ 0, EINTEGRITY, EINTEGRITY },
		{ 1, EAGAIN, EIO }, { 1, ENXIO, ENXIO },
		{ 1, ETIMEDOUT, ETIMEDOUT }, { 1, ENOSPC, ENOSPC },
		{ 2, ETIMEDOUT, ETIMEDOUT }, { 2, ENOTTY, EIO },
	};
	struct dqt_ctl c;
	struct dqt_object *o;
	struct dq_ident_file *id;
	struct dq_policy pol;
	struct dqt_read_arg a;
	struct dqt_rr rr;
	struct stat sb;
	struct statfs sfs;
	char what[64];
	size_t i;
	int fd, oracle;

	dqt_fill(data, sizeof(data), 62);
	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	dqt_init(&c);
	dqt_policy_write(&pol);
	id = calloc(1, sizeof(*id));
	ATF_REQUIRE(id != NULL);
	dqt_ident_of(oracle, oracle_path, id, &sb, &sfs);
	o = dqt_mint_ident_flags(&c, id, &pol, DQ_MINT_F_WRITE, data,
	    sizeof(data));
	free(id);
	for (i = 0; i < nitems(rows); i++) {
		memset(&rr, 0, sizeof(rr));
		fd = o->fd;
		if (rows[i].op == 0) {
			dqt_object_read_errno(&c, o, rows[i].answer);
			a.fd = fd;
			a.len = 16;
			dqt_run_child(dqt_child_read, &a, &rr, sizeof(rr));
		} else {
			dqt_object_serve_errno(&c, o, rows[i].answer);
			dqt_run_child(rows[i].op == 1 ? child_write1 :
			    child_fsync1, &fd, &rr, sizeof(rr));
		}
		(void)snprintf(what, sizeof(what), "%s answered %d",
		    rows[i].op == 0 ? "read" : rows[i].op == 1 ? "write" :
		    "fsync", rows[i].answer);
		ATF_CHECK_EQ_MSG(-1, rr.rv, "%s: rv %ld", what, rr.rv);
		DQT_CHECK_ERRNO(rows[i].want, rr.err, what);
	}
	dqt_fini(&c);
	(void)close(oracle);
}

/*
 * setident_dev_change_refused (N3): an identity that changes st_dev,
 * st_gen or the file system id of a live object is EINVAL, the object
 * keeps what it presented, and ds2_abi_data counts each refusal.  st_ino
 * may change (audit 2026-12-02 1g: setident_ino_change_accepted).
 */
ATF_TC(setident_dev_change_refused);
ATF_TC_HEAD(setident_dev_change_refused, tc)
{
	atf_tc_set_md_var(tc, "descr", "SETIDENT changing di_dev, di_gen or "
	    "ds_fsid is EINVAL; fstat is unchanged and ds2_abi_data counts "
	    "each (N3)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(setident_dev_change_refused, tc)
{
	struct dqt_ctl c;
	struct dqt_object *o;
	struct dq_ident_file *id;
	struct dq_stats2 st0, st1;
	struct stat before, after;
	int oracle, i;

	dqt_fill(data, sizeof(data), 63);
	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	dqt_init(&c);
	o = dqt_mint(&c, oracle, oracle_path, data, sizeof(data), NULL);
	ATF_REQUIRE_EQ(0, fstat(o->fd, &before));
	id = calloc(1, sizeof(*id));
	ATF_REQUIRE(id != NULL);
	dqt_stats2(&c, &st0);
	for (i = 0; i < 3; i++) {
		*id = o->ident;
		switch (i) {
		case 0: id->di_dev++; break;
		case 1: id->di_gen++; break;
		case 2: id->di_statfs.ds_fsid[0]++; break;
		}
		errno = 0;
		ATF_CHECK_EQ_MSG(-1, dq_set_ident(c.q, o->id, id),
		    "field %d: SETIDENT accepted", i);
		ATF_CHECK_EQ_MSG(EINVAL, errno, "field %d: errno %d", i, errno);
	}
	dqt_stats2(&c, &st1);
	ATF_CHECK_EQ(3, ABI_DS2_ABI_DATA(&st1) - ABI_DS2_ABI_DATA(&st0));
	ATF_REQUIRE_EQ(0, fstat(o->fd, &after));
	ATF_CHECK_EQ(before.st_dev, after.st_dev);
	ATF_CHECK_EQ(before.st_ino, after.st_ino);
	/* The same identity with other attributes still applies. */
	*id = o->ident;
	id->di_nlink = 2;
	ATF_CHECK_EQ(0, dq_set_ident(c.q, o->id, id));
	ATF_REQUIRE_EQ(0, fstat(o->fd, &after));
	ATF_CHECK_EQ(2, after.st_nlink);
	free(id);
	dqt_fini(&c);
	(void)close(oracle);
}

/*
 * Audit 2026-12-02 1g: st_ino is not fixed for a vnode's life (an msdosfs
 * rename moves the file's directory entry, which is its st_ino; fusefs
 * takes it from each attribute reply), so SETIDENT with a new di_ino is
 * applied, the object is re-indexed under it (a NOTE_OPEN of a sibling
 * minted with the new identity reaches it, one minted with the old one
 * does not), and nothing is counted.
 */
ATF_TC(setident_ino_change_accepted);
ATF_TC_HEAD(setident_ino_change_accepted, tc)
{
	atf_tc_set_md_var(tc, "descr", "SETIDENT changing di_ino is applied: "
	    "fstat shows the new st_ino, the identity index follows it, "
	    "ds2_abi_data counts nothing (audit 2026-12-02 1g)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(setident_ino_change_accepted, tc)
{
	struct dqt_ctl c;
	struct dqt_object *o, *s1, *s2;
	struct dq_ident_file *id;
	struct dq_policy pol;
	struct dq_stats2 st0, st1;
	struct kevent kev;
	struct timespec ts = { 1, 0 };
	struct stat after;
	int kq, oracle, n;

	dqt_fill(data, sizeof(data), 64);
	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	dqt_init(&c);
	o = dqt_mint(&c, oracle, oracle_path, data, sizeof(data), NULL);
	id = calloc(1, sizeof(*id));
	ATF_REQUIRE(id != NULL);
	*id = o->ident;
	id->di_ino += 1000;
	dqt_stats2(&c, &st0);
	ATF_REQUIRE_MSG(dq_set_ident(c.q, o->id, id) == 0, "SETIDENT with a "
	    "new di_ino: %s", strerror(errno));
	dqt_stats2(&c, &st1);
	ATF_CHECK_EQ(0, ABI_DS2_ABI_DATA(&st1) - ABI_DS2_ABI_DATA(&st0));
	ATF_REQUIRE_EQ(0, fstat(o->fd, &after));
	ATF_CHECK_EQ((ino_t)id->di_ino, after.st_ino);
	/* The index: a sibling of the new identity is one. */
	kq = kqueue();
	ATF_REQUIRE(kq != -1);
	EV_SET(&kev, o->fd, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_OPEN, 0,
	    NULL);
	ATF_REQUIRE_EQ(0, kevent(kq, &kev, 1, NULL, 0, NULL));
	dq_policy_default(&pol);
	s1 = dqt_mint_ident(&c, id, &pol, data, sizeof(data));
	n = kevent(kq, NULL, 0, &kev, 1, &ts);
	ATF_CHECK_MSG(n == 1 && (kev.fflags & NOTE_OPEN) != 0, "no NOTE_OPEN "
	    "from a sibling of the new identity");
	(void)s1;
	/* One of the old identity is not (the object left that key). */
	s2 = dqt_mint_ident(&c, &o->ident, &pol, data, sizeof(data));
	ts.tv_sec = 0;
	n = kevent(kq, NULL, 0, &kev, 1, &ts);
	ATF_CHECK_EQ_MSG(0, n, "NOTE_OPEN from a sibling of the old identity");
	(void)s2;
	(void)close(kq);
	free(id);
	dqt_fini(&c);
	(void)close(oracle);
}

/*
 * Audit 2026-12-02 1b: FreeBSD passes a fusefs daemon's errno 1..ELAST
 * through (fuse_device.c:532-540) and an NFS server's NFSv2/v3 status
 * below 10000 (nfscl_maperr), so a served object presented as fusefs or
 * nfs (ds_fstypename) has the wider set: a fusefs object's controller
 * answering ENOATTR to a read or EXDEV to a write, or ENOTSUP and ESTALE,
 * reaches the program unchanged; the kernel's own errnos are still EIO;
 * an nfs object passes an RFC 1813 status (ENOTEMPTY to a read) and
 * nothing else; a local one neither.
 */
ATF_TC(errset_presented_fs);
ATF_TC_HEAD(errset_presented_fs, tc)
{
	atf_tc_set_md_var(tc, "descr", "an object presented as fusefs passes "
	    "a daemon's errno (ENOATTR, EXDEV, ENOTSUP, ESTALE) but not the "
	    "kernel's (EINTR, EBADF); as nfs an RFC 1813 status (ENOTEMPTY); "
	    "as ufs neither (audit 2026-12-02 1b)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(errset_presented_fs, tc)
{
	static const struct {
		const char	*fs;
		int		 op;	/* 0 read, 1 write */
		int		 answer, want;
	} rows[] = {
		{ "fusefs", 0, ENOATTR, ENOATTR },
		{ "fusefs", 1, EXDEV, EXDEV },
		{ "fusefs", 0, ENOTSUP, ENOTSUP },
		{ "fusefs", 1, ESTALE, ESTALE },
		{ "fusefs", 0, EINTR, EIO },
		{ "fusefs", 1, EBADF, EIO },
		{ "fusefs", 1, EPIPE, EIO },
		{ "nfs", 0, ENOTEMPTY, ENOTEMPTY },
		{ "nfs", 0, ENOATTR, EIO },
		{ "ufs", 0, ENOATTR, EIO },
		{ "ufs", 1, EXDEV, EIO },
	};
	struct dqt_ctl c;
	struct dqt_object *o;
	struct dq_ident_file *id;
	struct dq_policy pol;
	struct dqt_read_arg a;
	struct dqt_rr rr;
	struct stat sb;
	struct statfs sfs;
	char what[64];
	size_t i;
	int fd, oracle;

	dqt_fill(data, sizeof(data), 65);
	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	dqt_init(&c);
	dqt_policy_write(&pol);
	id = calloc(1, sizeof(*id));
	ATF_REQUIRE(id != NULL);
	o = NULL;
	for (i = 0; i < nitems(rows); i++) {
		/* One object per file system (the harness holds a few). */
		if (i == 0 || strcmp(rows[i].fs, rows[i - 1].fs) != 0) {
			dqt_ident_of(oracle, oracle_path, id, &sb, &sfs);
			id->di_ino += i;
			(void)strlcpy(id->di_statfs.ds_fstypename, rows[i].fs,
			    sizeof(id->di_statfs.ds_fstypename));
			o = dqt_mint_ident_flags(&c, id, &pol, DQ_MINT_F_WRITE,
			    data, sizeof(data));
		}
		memset(&rr, 0, sizeof(rr));
		fd = o->fd;
		if (rows[i].op == 0) {
			dqt_object_read_errno(&c, o, rows[i].answer);
			a.fd = fd;
			a.len = 16;
			dqt_run_child(dqt_child_read, &a, &rr, sizeof(rr));
		} else {
			dqt_object_serve_errno(&c, o, rows[i].answer);
			dqt_run_child(child_write1, &fd, &rr, sizeof(rr));
		}
		(void)snprintf(what, sizeof(what), "%s %s answered %d",
		    rows[i].fs, rows[i].op == 0 ? "read" : "write",
		    rows[i].answer);
		ATF_CHECK_EQ_MSG(-1, rr.rv, "%s: rv %ld", what, rr.rv);
		DQT_CHECK_ERRNO(rows[i].want, rr.err, what);
	}
	free(id);
	dqt_fini(&c);
	(void)close(oracle);
}

/*
 * errset_presented_matrix (audit fix review 1 F5): the object sets of the
 * three classes, every errno 1..ELAST, against dq_errsets.expected's
 * local, "@fusefs" and "@nfs" lines: one object per class presented on a
 * local file system, fusefs and nfs, its READ and WRITE answered with
 * errno offset / 16.  The program sees the errno iff its class's set
 * allows it, else EIO.
 */
#define	PMX_NCLASS	3
static const char *const pmx_fs[PMX_NCLASS] = { "ufs", "fusefs", "nfs" };
static const char *const pmx_set[PMX_NCLASS] = { "", "fusefs", "nfs" };

struct pmx_srv {
	int		 q;
	int		 failures;
};

static void
pmx_handle(const struct dq_event *ev, void *arg)
{
	struct pmx_srv *s = arg;
	const struct dq_read_body *rb;
	const struct dq_write_body *wb;
	const void *wdata;
	size_t wlen;
	int e;

	if (ev->de_id == 0)
		return;
	e = EIO;
	if ((ev->de_op == DQ_OP_READ || ev->de_op == DQ_OP_READ_ASYNC) &&
	    dq_event_read(ev, &rb) == 0)
		e = (int)(rb->dr_offset / 16);
	else if (ev->de_op == DQ_OP_WRITE &&
	    dq_event_write(ev, &wb, &wdata, &wlen) == 0)
		e = (int)(wb->dw_offset / 16);
	else if (ev->de_op == DQ_OP_RESOLVE) {
		if (dq_reply_resolve_pass(s->q, ev->de_id) != 0)
			s->failures++;
		return;
	}
	if (e < 1 || e > ELAST)
		e = EIO;
	if (dq_reply(s->q, ev->de_id, e, NULL, 0) != 0)
		s->failures++;
}

struct pmx_res {
	int		 rd[PMX_NCLASS][ELAST + 1];
	int		 wr[PMX_NCLASS][ELAST + 1];
};

static void
child_pmx(void *arg, void *result)
{
	const int *fds = arg;
	struct pmx_res *r = result;
	char b;
	int i, e;

	(void)signal(SIGPIPE, SIG_IGN);
	for (i = 0; i < PMX_NCLASS; i++) {
		for (e = 1; e <= ELAST; e++) {
			errno = 0;
			r->rd[i][e] = pread(fds[i], &b, 1, (off_t)e * 16) == -1 ?
			    errno : 0;
			errno = 0;
			r->wr[i][e] = pwrite(fds[i], "x", 1, (off_t)e * 16) ==
			    -1 ? errno : 0;
		}
	}
}

ATF_TC(errset_presented_matrix);
ATF_TC_HEAD(errset_presented_matrix, tc)
{
	atf_tc_set_md_var(tc, "descr", "READ and WRITE of an object presented "
	    "as ufs, fusefs and nfs, answered with every errno 1..ELAST: the "
	    "program sees it iff the class's set in dq_errsets.expected allows "
	    "it, else EIO (audit fix review 1 F5)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "600");
}
ATF_TC_BODY(errset_presented_matrix, tc)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct pmx_srv s;
	struct pmx_res *r;
	struct dq_ident_file *id;
	struct dq_policy pol;
	const struct abi_set *rs, *ws;
	struct stat sb;
	struct statfs sfs;
	uint64_t object;
	unsigned bad;
	int fds[PMX_NCLASS], i, e, oracle, want;

	abi_load_sets(tc);
	dqt_fill(data, sizeof(data), 79);
	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	dqt_init_manual(&c);
	dqt_policy_write(&pol);
	id = calloc(1, sizeof(*id));
	r = calloc(1, sizeof(*r));
	ATF_REQUIRE(id != NULL && r != NULL);
	for (i = 0; i < PMX_NCLASS; i++) {
		dqt_ident_of(oracle, oracle_path, id, &sb, &sfs);
		id->di_ino += (uint64_t)i;
		(void)strlcpy(id->di_statfs.ds_fstypename, pmx_fs[i],
		    sizeof(id->di_statfs.ds_fstypename));
		ATF_REQUIRE_MSG(dq_mint_file_flags(c.q, id, &pol,
		    DQ_MINT_F_WRITE, &object, &fds[i], NULL) == 0,
		    "mint %s: %s", pmx_fs[i], strerror(errno));
	}
	memset(&s, 0, sizeof(s));
	s.q = c.q;
	dqt_attach_spawn(&c, &ch, child_pmx, fds);
	ATF_REQUIRE_EQ_MSG(0, dqt_serve_until(c.q, ch.pd, NULL, pmx_handle,
	    &s, 300 * 1000), "the controller's wait ran out");
	dqt_attach_collect(&ch, r, sizeof(*r));
	ATF_CHECK_EQ(0, s.failures);
	for (i = 0; i < PMX_NCLASS; i++) {
		rs = abi_set_fs(pmx_set[i], "READ");
		ws = abi_set_fs(pmx_set[i], "WRITE");
		bad = 0;
		for (e = 1; e <= ELAST; e++) {
			want = rs->allow[e] ? e : EIO;
			if (r->rd[i][e] != want && bad++ < 8)
				ATF_CHECK_MSG(false, "%s READ answered %d (%s): "
				    "got %d, want %d", pmx_fs[i], e,
				    strerror(e), r->rd[i][e], want);
			want = ws->allow[e] ? e : EIO;
			if (r->wr[i][e] != want && bad++ < 8)
				ATF_CHECK_MSG(false, "%s WRITE answered %d "
				    "(%s): got %d, want %d", pmx_fs[i], e,
				    strerror(e), r->wr[i][e], want);
		}
		if (bad != 0)
			printf("%s: %u rows differ\n", pmx_fs[i], bad);
	}
	for (i = 0; i < PMX_NCLASS; i++)
		(void)close(fds[i]);
	free(r);
	free(id);
	dqt_fini(&c);
	(void)close(oracle);
}

/*
 * errset_presented_lookup (audit fix review 1 F5): a lookup is classed by
 * its served start's file system (dq_resolve_reply_errno_allowed).  From a
 * directory presented as ufs, fusefs and nfs, a stat answered ENOATTR,
 * EXDEV, ESTALE, ENOTEMPTY and EINTR: each errno the start's class's STAT
 * set allows reaches the program, every other is EIO (EINTR always).
 */
static const int pl_errnos[] = { ENOATTR, EXDEV, ESTALE, ENOTEMPTY, EINTR };

struct pl_res {
	int		 err[PMX_NCLASS][nitems(pl_errnos)];
};

static void
child_pl(void *arg, void *result)
{
	const int *dfds = arg;
	struct pl_res *r = result;
	struct stat sb;
	char name[32];
	size_t j;
	int i;

	for (i = 0; i < PMX_NCLASS; i++) {
		for (j = 0; j < nitems(pl_errnos); j++) {
			(void)snprintf(name, sizeof(name), PFX "%d",
			    pl_errnos[j]);
			errno = 0;
			r->err[i][j] = fstatat(dfds[i], name, &sb, 0) == 0 ?
			    0 : errno;
		}
	}
}

ATF_TC(errset_presented_lookup);
ATF_TC_HEAD(errset_presented_lookup, tc)
{
	atf_tc_set_md_var(tc, "descr", "a stat from a served directory "
	    "presented as ufs, fusefs or nfs passes the errnos its class's "
	    "STAT set allows (ENOATTR from fusefs) and turns the rest into "
	    "EIO (EINTR always) (audit fix review 1 F5)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(errset_presented_lookup, tc)
{
	struct dqt_ctl c;
	struct abi_srv s;
	struct pl_res r;
	struct dq_ident_file *id;
	struct dq_policy pol;
	const struct abi_set *set;
	struct stat sb;
	struct statfs sfs;
	uint64_t object;
	size_t j;
	char dpath[PATH_MAX];
	int dfds[PMX_NCLASS], dfd, i, reason, want;

	abi_load_sets(tc);
	ATF_REQUIRE_EQ(0, mkdir("pl-dir", 0755));
	dfd = open("pl-dir", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(realpath("pl-dir", dpath) != NULL);
	ATF_REQUIRE(dfd != -1);
	id = calloc(1, sizeof(*id));
	ATF_REQUIRE(id != NULL);
	dqt_init_manual(&c);
	dq_policy_default(&pol);
	for (i = 0; i < PMX_NCLASS; i++) {
		dqt_ident_of(dfd, dpath, id, &sb, &sfs);
		reason = -1;
		(void)strlcpy(id->di_statfs.ds_fstypename, pmx_fs[i],
		    sizeof(id->di_statfs.ds_fstypename));
		ATF_REQUIRE_MSG(dq_mint_dir(c.q, id, &pol, &object, &dfds[i],
		    &reason) == 0, "mint dir %s: %s (reason %d)", pmx_fs[i],
		    strerror(errno), reason);
	}
	memset(&s, 0, sizeof(s));
	memset(&r, 0, sizeof(r));
	abi_run(&c, &s, child_pl, dfds, &r, sizeof(r));
	ATF_CHECK_EQ(0, s.failures);
	for (i = 0; i < PMX_NCLASS; i++) {
		set = abi_set_fs(pmx_set[i], "STAT");
		for (j = 0; j < nitems(pl_errnos); j++) {
			want = set->allow[pl_errnos[j]] ? pl_errnos[j] : EIO;
			ATF_CHECK_EQ_MSG(want, r.err[i][j], "stat from a %s "
			    "start answered %d (%s): got %d, want %d",
			    pmx_fs[i], pl_errnos[j], strerror(pl_errnos[j]),
			    r.err[i][j], want);
		}
	}
	/* The rows this case is for, whatever the file says. */
	ATF_CHECK_EQ_MSG(ENOATTR, r.err[1][0], "fusefs ENOATTR");
	ATF_CHECK_EQ_MSG(EIO, r.err[1][4], "fusefs EINTR");
	ATF_CHECK_EQ_MSG(EIO, r.err[0][0], "ufs ENOATTR");
	for (i = 0; i < PMX_NCLASS; i++)
		(void)close(dfds[i]);
	(void)close(dfd);
	free(id);
	dqt_fini(&c);
}

/*
 * ident_hostile (2.4): what no kernel presents is refused at the mint with
 * its reason.  setid_presented (D195): set-id bits are not among them.
 */
static void
expect_mint(struct dqt_ctl *c, const struct dq_ident_file *id, int want,
    const char *what)
{
	struct dq_policy pol;
	uint64_t object;
	int fd, reason;

	dq_policy_default(&pol);
	reason = -1;
	fd = -1;
	errno = 0;
	if (want == 0) {
		ATF_CHECK_EQ_MSG(0, dq_mint_file(c->q, id, &pol, &object, &fd,
		    &reason), "%s: mint refused, reason %d", what, reason);
	} else {
		ATF_CHECK_EQ_MSG(-1, dq_mint_file(c->q, id, &pol, &object,
		    &fd, &reason), "%s: mint accepted", what);
		ATF_CHECK_EQ_MSG(EINVAL, errno, "%s: errno %d", what, errno);
		ATF_CHECK_EQ_MSG(want, reason, "%s: reason %d want %d", what,
		    reason, want);
	}
	if (fd != -1)
		(void)close(fd);
}

ATF_TC(ident_hostile);
ATF_TC_HEAD(ident_hostile, tc)
{
	atf_tc_set_md_var(tc, "descr", "uid -1, an unknown file flag, more "
	    "free blocks or files than there are, a zero block size, namemax "
	    "300 and pathconf NAME_MAX 300 are refused with their reason (2.4)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(ident_hostile, tc)
{
	struct dqt_ctl c;
	struct dq_ident_file *id, *good;
	struct stat sb;
	struct statfs sfs;
	int oracle;

	dqt_fill(data, sizeof(data), 64);
	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	dqt_init(&c);
	id = calloc(1, sizeof(*id));
	good = calloc(1, sizeof(*good));
	ATF_REQUIRE(id != NULL && good != NULL);
	dqt_ident_of(oracle, oracle_path, good, &sb, &sfs);
	expect_mint(&c, good, 0, "the real identity");

	*id = *good;
	id->di_uid = (uint32_t)-1;
	expect_mint(&c, id, ABI_REASON_OWNER, "uid -1");
	*id = *good;
	id->di_gid = (uint32_t)-1;
	expect_mint(&c, id, ABI_REASON_OWNER, "gid -1");
	*id = *good;
	id->di_flags = 0x00800000;	/* no flag of sys/stat.h */
	expect_mint(&c, id, ABI_REASON_STFLAGS, "an unknown flag");
	*id = *good;
	id->di_statfs.ds_bfree = id->di_statfs.ds_blocks + 1;
	expect_mint(&c, id, ABI_REASON_STATFS, "bfree > blocks");
	*id = *good;
	id->di_statfs.ds_ffree = (int64_t)id->di_statfs.ds_files + 1;
	expect_mint(&c, id, ABI_REASON_STATFS, "ffree > files");
	*id = *good;
	id->di_statfs.ds_bsize = 0;
	expect_mint(&c, id, ABI_REASON_STATFS, "bsize 0");
	*id = *good;
	id->di_statfs.ds_namemax = 300;
	expect_mint(&c, id, ABI_REASON_STATFS, "namemax 300");
	*id = *good;
	id->di_pathconf.dp_valid |= (uint64_t)1 << DQ_PC_NAME_MAX;
	id->di_pathconf.dp_value[DQ_PC_NAME_MAX] = 300;
	expect_mint(&c, id, DQ_REASON_PATHCONF, "pathconf NAME_MAX 300");
	free(id);
	free(good);
	dqt_fini(&c);
	(void)close(oracle);
}

ATF_TC(setid_presented);
ATF_TC_HEAD(setid_presented, tc)
{
	atf_tc_set_md_var(tc, "descr", "an object may present S_ISUID and "
	    "S_ISGID (D195): the mint is accepted and fstat shows them as "
	    "stat of the real file does.  On dev the mint is refused "
	    "(DQ_REASON_SETID)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(setid_presented, tc)
{
	struct dqt_ctl c;
	struct dqt_object *o;
	struct dq_ident_file *id;
	struct stat sb;
	struct statfs sfs;
	int oracle;

	dqt_fill(data, sizeof(data), 65);
	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	ATF_REQUIRE_EQ(0, fchmod(oracle, 04755));
	dqt_init(&c);
	id = calloc(1, sizeof(*id));
	ATF_REQUIRE(id != NULL);
	dqt_ident_of(oracle, oracle_path, id, &sb, &sfs);
	ATF_REQUIRE((sb.st_mode & S_ISUID) != 0);
	o = dqt_mint_ident(&c, id, NULL, data, sizeof(data));
	ATF_REQUIRE_EQ(0, fstat(o->fd, &sb));
	ATF_CHECK_EQ(S_IFREG | 04755, sb.st_mode);
	id->di_mode = S_IFREG | 02755;
	expect_mint(&c, id, 0, "S_ISGID");
	free(id);
	dqt_fini(&c);
	(void)close(oracle);
}

/*
 * setid_clear_on_write (D195): a write that moves a byte, through a
 * descriptor opened by a credential without PRIV_VFS_RETAINSUGID (the
 * write's f_cred, as ffs_write's a_cred), makes the kernel post
 * SETATTR(MODE | F_IMPLIED) without the set-id bits.  OK: they go and
 * NOTE_ATTRIB fires; EPERM: the write keeps its count, the bits stay and
 * ds2_implied_failed counts it.  A root-opened descriptor and an empty
 * write keep them.  The requester opens the file through a RESOLVE FD
 * answer, so the descriptor carries its own credential.
 */
struct sid_srv {
	int		 q;
	struct dq_ident_file *ident;	/* 04757, owned by root */
	int		 deadline_ms;	/* the object's dp_deadline_ms */
	int		 setattr_errno;	/* the implied SETATTR's answer */
	int		 silent_sig;	/* != 0: do not answer the SETATTR,
					   send this signal to the writer */
	int		 nwrites, nsetattrs, failures;
	uint32_t	 mask, mode;	/* the last SETATTR body */
};

static void
sid_handle(const struct dq_event *ev, void *arg)
{
	struct sid_srv *s = arg;
	const struct dq_resolve_body *rb;
	const struct dq_write_body *wb;
	const struct dq_setattr_body *sb;
	const char *p1, *p2, *sp, *sp2;
	struct dq_policy pol;
	uint64_t object;
	const void *wdata;
	size_t wlen;
	int i;

	switch (ev->de_op) {
	case DQ_OP_RESOLVE:
		if (dq_event_resolve(ev, &rb, &p1, &p2, &sp, &sp2) != 0 ||
		    strstr(p1, "abi-sid") == NULL ||
		    !dq_resolve_accepts(rb, DQ_RESOLVE_FD)) {
			(void)dq_reply_resolve_pass(s->q, ev->de_id);
			return;
		}
		dqt_policy_write(&pol);
		pol.dp_deadline_ms = s->deadline_ms;
		if (dq_reply_resolve_fd(s->q, ev->de_id, DQ_KIND_FILE,
		    DQ_MINT_F_WRITE, s->ident, &pol, &object, NULL) != 0) {
			s->failures++;
			(void)dq_reply_resolve_errno(s->q, ev->de_id, EIO);
		}
		return;
	case DQ_OP_WRITE:
		s->nwrites++;
		if (dq_event_write(ev, &wb, &wdata, &wlen) != 0 ||
		    dq_reply_write(s->q, ev->de_id, wlen, wb->dw_offset) != 0)
			s->failures++;
		return;
	case DQ_OP_SETATTR:
		s->nsetattrs++;
		if (dq_event_setattr(ev, &sb) == 0) {
			s->mask = sb->dsa_mask;
			s->mode = sb->dsa_mode;
		}
		if (s->silent_sig == SIGINT) {
			/* A storm while the writer waits: none may end it. */
			for (i = 0; i < 50; i++)
				(void)kill(ev->de_caller.dc_pid, SIGINT);
			return;
		}
		if (s->silent_sig != 0) {
			(void)kill(ev->de_caller.dc_pid, s->silent_sig);
			return;
		}
		(void)dq_reply(s->q, ev->de_id, s->setattr_errno, NULL, 0);
		return;
	default:
		if (ev->de_id != 0)
			(void)dq_reply(s->q, ev->de_id, EIO, NULL, 0);
		return;
	}
}

struct wr_arg {
	uid_t		 uid;
	size_t		 len;
};
struct wr_res {
	struct dqt_rr	 open, write;
	mode_t		 mode;		/* fstat after the write */
	int		 attrib;	/* NOTE_ATTRIB after the write */
	int		 sigint;	/* SIGINTs caught during the write */
	long		 ms;		/* the write's duration */
};

static volatile sig_atomic_t sid_sigint;

static void
sid_on_sigint(int sig __unused)
{

	sid_sigint++;
}

static void
child_write_as(void *arg, void *result)
{
	struct wr_arg *a = arg;
	struct wr_res *r = result;
	struct timespec zero = { 0, 0 };
	struct sigaction sa;
	struct kevent kev;
	struct stat sb;
	gid_t g;
	int64_t start;
	int fd, kq;

	g = USER_GID;
	/* Out of root's groups: the file's group (wheel) has no write. */
	if (a->uid != 0 && (setgroups(1, &g) != 0 || setgid(g) != 0 ||
	    setuid(a->uid) != 0))
		_exit(2);
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = sid_on_sigint;		/* caught, no SA_RESTART */
	(void)sigaction(SIGINT, &sa, NULL);
	DQT_RR(r->open, fd = open("abi-sid", O_WRONLY));
	if (fd == -1)
		return;
	kq = kqueue();
	if (kq == -1)
		_exit(3);
	EV_SET(&kev, fd, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_ATTRIB, 0,
	    NULL);
	if (kevent(kq, &kev, 1, NULL, 0, NULL) != 0)
		_exit(4);
	start = dqt_now_ms();
	DQT_RR(r->write, write(fd, "xy", a->len));
	r->ms = (long)(dqt_now_ms() - start);
	r->sigint = sid_sigint;
	r->attrib = kevent(kq, NULL, 0, &kev, 1, &zero) == 1 &&
	    (kev.fflags & NOTE_ATTRIB) != 0;
	if (fstat(fd, &sb) == 0)
		r->mode = sb.st_mode;
	(void)close(kq);
	(void)close(fd);
}

/* One writer, attached; returns its exit status. */
static int
sid_run(struct dq_ident_file *id, uid_t uid, size_t len, struct sid_srv *s,
    struct wr_res *r, struct dq_stats2 *delta)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct dq_stats2 st0, st1;
	struct wr_arg a;
	int status;

	dqt_init_manual(&c);
	dqt_stats2(&c, &st0);
	s->q = c.q;
	s->ident = id;
	s->nwrites = s->nsetattrs = s->failures = 0;
	a.uid = uid;
	a.len = len;
	memset(r, 0, sizeof(*r));
	dqt_attach_spawn(&c, &ch, child_write_as, &a);
	ATF_REQUIRE_EQ(0, dqt_serve_until(c.q, ch.pd, NULL, sid_handle, s,
	    60 * 1000));
	status = dqt_attach_wait(&ch, r, sizeof(*r));
	dqt_stats2(&c, &st1);
	ABI_DS2_IMPLIED(delta) = ABI_DS2_IMPLIED(&st1) - ABI_DS2_IMPLIED(&st0);
	dqt_fini(&c);
	return (status);
}

/*
 * The real file systems' answer: uid 1001 (groups 1001) writes 2 bytes to
 * a 04757 root-owned file in dir; the mode after it.
 */
struct oracle_arg {
	char		 path[PATH_MAX];
};

static void
child_oracle_write(void *arg, void *result)
{
	struct oracle_arg *a = arg;
	mode_t *mode = result;
	struct stat sb;
	gid_t g;
	int fd;

	g = USER_GID;
	if (setgroups(1, &g) != 0 || setgid(g) != 0 || setuid(USER_UID) != 0)
		_exit(2);
	fd = open(a->path, O_WRONLY);
	if (fd == -1 || write(fd, "xy", 2) != 2 || fstat(fd, &sb) != 0)
		_exit(3);
	*mode = sb.st_mode;
	(void)close(fd);
}

static mode_t
oracle_write_mode(const char *dir)
{
	struct oracle_arg a;
	mode_t mode;
	int fd;

	(void)snprintf(a.path, sizeof(a.path), "%s/abi-oracle-sid", dir);
	fd = open(a.path, O_RDWR | O_CREAT | O_TRUNC, 0600);
	ATF_REQUIRE_MSG(fd != -1, "%s: %s", a.path, strerror(errno));
	ATF_REQUIRE_EQ(0, fchmod(fd, 04757));
	(void)close(fd);
	mode = 0;
	dqt_run_child(child_oracle_write, &a, &mode, sizeof(mode));
	return (mode);
}

ATF_TC_WITH_CLEANUP(setid_clear_on_write);
ATF_TC_HEAD(setid_clear_on_write, tc)
{
	atf_tc_set_md_var(tc, "descr", "a write by uid 1001 through its own "
	    "descriptor of a 04757 served file posts SETATTR(MODE|F_IMPLIED) "
	    "without the set-id bits; OK clears them as the work directory's file "
	    "system and tmpfs do and "
	    "fires NOTE_ATTRIB; EPERM keeps them, the write's count stands and "
	    "ds2_implied_failed counts it; root's descriptor and an empty "
	    "write keep them (D195).  On dev the FD answer itself is refused "
	    "(DQ_REASON_SETID: no set-id bits presented), so the open fails");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(setid_clear_on_write, tc)
{
	struct dq_ident_file *id;
	struct dq_stats2 d;
	struct sid_srv s;
	struct wr_res r;
	struct stat sb;
	struct statfs sfs;
	struct iovec iov[4];
	char cwd[PATH_MAX], tdir[PATH_MAX + 16];
	mode_t ufs_mode, tmpfs_mode;
	int oracle;

	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	/* uid 1001's relative lookup searches the work directory. */
	ATF_REQUIRE_EQ(0, chmod(".", 0755));
	/* The oracles: the work directory's file system and tmpfs. */
	ufs_mode = oracle_write_mode(cwd);
	(void)snprintf(tdir, sizeof(tdir), "%s/abi-tmpfs", cwd);
	ATF_REQUIRE_EQ(0, mkdir(tdir, 0755));
	iov[0].iov_base = __DECONST(char *, "fstype");
	iov[0].iov_len = sizeof("fstype");
	iov[1].iov_base = __DECONST(char *, "tmpfs");
	iov[1].iov_len = sizeof("tmpfs");
	iov[2].iov_base = __DECONST(char *, "fspath");
	iov[2].iov_len = sizeof("fspath");
	iov[3].iov_base = tdir;
	iov[3].iov_len = strlen(tdir) + 1;
	ATF_REQUIRE_MSG(nmount(iov, 4, 0) == 0, "tmpfs: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, chmod(tdir, 0755));
	tmpfs_mode = oracle_write_mode(tdir);
	ATF_REQUIRE_EQ(S_IFREG | 0757, ufs_mode);
	ATF_REQUIRE_EQ(S_IFREG | 0757, tmpfs_mode);

	dqt_fill(data, sizeof(data), 66);
	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	ATF_REQUIRE_EQ(0, fchmod(oracle, 04757));
	id = calloc(1, sizeof(*id));
	ATF_REQUIRE(id != NULL);
	dqt_ident_of(oracle, oracle_path, id, &sb, &sfs);
	ATF_REQUIRE_EQ(S_IFREG | 04757, sb.st_mode);

	/* OK: the bit goes, as on ufs and tmpfs; NOTE_ATTRIB fires. */
	memset(&d, 0, sizeof(d));
	memset(&s, 0, sizeof(s));
	sid_run(id, USER_UID, 2, &s, &r, &d);
	ATF_CHECK_EQ_MSG(0, s.failures, "%d replies refused", s.failures);
	ATF_REQUIRE_EQ_MSG(0, r.open.rv < 0 ? r.open.err : 0, "open: %s",
	    strerror(r.open.err));
	ATF_CHECK_EQ(2, r.write.rv);
	ATF_CHECK_EQ(1, s.nsetattrs);
	ATF_CHECK_EQ(DQ_SETATTR_MODE | ABI_SETATTR_F_IMPLIED, s.mask);
	ATF_CHECK_EQ(0757, s.mode);
	ATF_CHECK_EQ(ufs_mode, r.mode);
	ATF_CHECK_EQ(tmpfs_mode, r.mode);
	ATF_CHECK_MSG(r.attrib, "no NOTE_ATTRIB on the clearing");
	ATF_CHECK_EQ(0, ABI_DS2_IMPLIED(&d));

	/* EPERM: the bit stays, the count stands, the failure counts. */
	memset(&s, 0, sizeof(s));
	s.setattr_errno = EPERM;
	sid_run(id, USER_UID, 2, &s, &r, &d);
	ATF_CHECK_EQ(2, r.write.rv);
	ATF_CHECK_EQ(1, s.nsetattrs);
	ATF_CHECK_EQ(S_IFREG | 04757, r.mode);
	ATF_CHECK_MSG(!r.attrib, "NOTE_ATTRIB without a change");
	ATF_CHECK_EQ(1, ABI_DS2_IMPLIED(&d));

	/* A root descriptor, and an empty write: no SETATTR. */
	memset(&s, 0, sizeof(s));
	sid_run(id, 0, 2, &s, &r, &d);
	ATF_CHECK_EQ(2, r.write.rv);
	ATF_CHECK_EQ(0, s.nsetattrs);
	ATF_CHECK_EQ(S_IFREG | 04757, r.mode);
	memset(&s, 0, sizeof(s));
	sid_run(id, USER_UID, 0, &s, &r, &d);
	ATF_CHECK_EQ(0, r.write.rv);
	ATF_CHECK_EQ(0, s.nwrites);
	ATF_CHECK_EQ(0, s.nsetattrs);
	ATF_CHECK_EQ(S_IFREG | 04757, r.mode);
	free(id);
	(void)close(oracle);
}
ATF_TC_CLEANUP(setid_clear_on_write, tc)
{

	(void)unmount("abi-tmpfs", MNT_FORCE);
}

/*
 * setid_clear_deadline (D195, rev 8 2.10 #10): the controller never answers
 * the implied SETATTR.  With a 200 ms deadline the write returns its count
 * after the deadline, a SIGINT storm during the wait does not end it (the
 * writer catches them after), the bits stay and the failure counts.  With
 * no deadline, SIGKILL ends the wait (and the writer).
 */
ATF_TC(setid_clear_deadline);
ATF_TC_HEAD(setid_clear_deadline, tc)
{
	atf_tc_set_md_var(tc, "descr", "a silent controller and a 200 ms "
	    "deadline: the write returns its count at the deadline, a SIGINT "
	    "storm does not interrupt the implied SETATTR wait, the bits stay "
	    "and ds2_implied_failed counts it; with no deadline SIGKILL ends "
	    "the wait (D195, DQ_POST_UNINTR).  On dev the FD answer is refused "
	    "(DQ_REASON_SETID), so the open fails");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(setid_clear_deadline, tc)
{
	struct dq_ident_file *id;
	struct dq_stats2 d;
	struct sid_srv s;
	struct wr_res r;
	struct stat sb;
	struct statfs sfs;
	int oracle, status;

	ATF_REQUIRE_EQ(0, chmod(".", 0755));
	dqt_fill(data, sizeof(data), 71);
	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	ATF_REQUIRE_EQ(0, fchmod(oracle, 04757));
	id = calloc(1, sizeof(*id));
	ATF_REQUIRE(id != NULL);
	dqt_ident_of(oracle, oracle_path, id, &sb, &sfs);

	memset(&s, 0, sizeof(s));
	s.deadline_ms = 200;
	s.silent_sig = SIGINT;
	memset(&d, 0, sizeof(d));
	status = sid_run(id, USER_UID, 2, &s, &r, &d);
	dqt_require_exit0(status, "writer");
	ATF_REQUIRE_EQ_MSG(0, r.open.rv < 0 ? r.open.err : 0, "open: %s",
	    strerror(r.open.err));
	ATF_CHECK_EQ_MSG(2, r.write.rv, "write: %ld, %s", r.write.rv,
	    strerror(r.write.err));
	ATF_CHECK_MSG(r.ms >= 150, "the write took %ld ms, before the "
	    "deadline", r.ms);
	ATF_CHECK_MSG(r.sigint >= 1, "no SIGINT caught");
	ATF_CHECK_EQ(1, s.nsetattrs);
	ATF_CHECK_EQ(S_IFREG | 04757, r.mode);
	ATF_CHECK_EQ(1, ABI_DS2_IMPLIED(&d));

	/* No deadline: SIGKILL ends the wait. */
	memset(&s, 0, sizeof(s));
	s.deadline_ms = 0;
	s.silent_sig = SIGKILL;
	status = sid_run(id, USER_UID, 2, &s, &r, &d);
	ATF_CHECK_MSG(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
	    "writer status %#x", status);
	ATF_CHECK_EQ(1, s.nsetattrs);
	free(id);
	(void)close(oracle);
}

/*
 * setid_clear_on_chown (D195): a chown by the owner to a group it belongs
 * to clears S_ISGID in the same SETATTR (ufs_chown); root keeps it.  The
 * oracle is the ufs or tmpfs file beside the test.
 */
struct chown_arg {
	int		 fd;
	int		 ofd;
	bool		 asuser;
};
struct chown_res {
	struct dqt_rr	 served, oracle;
};

static void
child_chown(void *arg, void *result)
{
	struct chown_arg *a = arg;
	struct chown_res *r = result;
	gid_t groups[2] = { USER_GID, OTHER_GID };

	if (a->asuser && (setgroups(2, groups) != 0 ||
	    setgid(USER_GID) != 0 || setuid(USER_UID) != 0))
		_exit(2);
	DQT_RR(r->served, fchown(a->fd, -1, OTHER_GID));
	DQT_RR(r->oracle, fchown(a->ofd, -1, OTHER_GID));
}

ATF_TC(setid_clear_on_chown);
ATF_TC_HEAD(setid_clear_on_chown, tc)
{
	atf_tc_set_md_var(tc, "descr", "the owner's fchown of a 02755 served "
	    "file to another of its groups clears S_ISGID in the same SETATTR, "
	    "as on the real file; root's keeps it (D195, ufs_chown).  On dev "
	    "the mint of the 02755 identity is refused (DQ_REASON_SETID)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(setid_clear_on_chown, tc)
{
	struct dqt_ctl c;
	struct dqt_object *o;
	struct dq_policy pol;
	struct chown_arg a;
	struct chown_res r;
	struct stat sb, osb;
	char bpath[DQT_PATH_MAX];
	int backing, oracle, pass;

	for (pass = 0; pass < 2; pass++) {
		dqt_fill(data, sizeof(data), 67);
		oracle = dqt_make_rw("oracle", data, sizeof(data), oracle_path,
		    sizeof(oracle_path));
		backing = dqt_make_rw("backing", data, sizeof(data), bpath,
		    sizeof(bpath));
		ATF_REQUIRE_EQ(0, fchown(oracle, USER_UID, USER_GID));
		ATF_REQUIRE_EQ(0, fchown(backing, USER_UID, USER_GID));
		ATF_REQUIRE_EQ(0, fchmod(oracle, 02755));
		ATF_REQUIRE_EQ(0, fchmod(backing, 02755));
		dqt_init(&c);
		dqt_policy_write(&pol);
		o = dqt_mint_backing(&c, backing, bpath, &pol, DQ_MINT_F_WRITE);
		a.fd = o->fd;
		a.ofd = oracle;
		a.asuser = pass == 0;
		memset(&r, 0, sizeof(r));
		dqt_run_child(child_chown, &a, &r, sizeof(r));
		ATF_CHECK_EQ(0, r.oracle.rv);
		ATF_CHECK_EQ_MSG(0, r.served.rv, "fchown: %s",
		    strerror(r.served.err));
		ATF_REQUIRE_EQ(0, fstat(o->fd, &sb));
		ATF_REQUIRE_EQ(0, fstat(oracle, &osb));
		ATF_CHECK_EQ_MSG(osb.st_mode, sb.st_mode, "%s: served %o real %o",
		    pass == 0 ? "owner" : "root", sb.st_mode, osb.st_mode);
		ATF_CHECK_EQ(pass == 0 ? S_IFREG | 0755 : S_IFREG | 02755,
		    sb.st_mode);
		dqt_lock(&c);
		ATF_CHECK_EQ(pass == 0 ? (DQ_SETATTR_GID | DQ_SETATTR_MODE |
		    ABI_SETATTR_F_IMPLIED) :
		    DQ_SETATTR_GID, o->last_setattr.dsa_mask);
		dqt_unlock(&c);
		dqt_fini(&c);
		(void)close(backing);
		(void)close(oracle);
		(void)unlink("oracle");
		(void)unlink("backing");
	}
}

/*
 * getlk_hostile (N4): a GETLK answer must overlap the request and
 * conflict with its type, as lf_getlock's.
 */
static void
child_getlk(void *arg, void *result)
{
	struct flock fl;
	struct dqt_rr *r = result;
	int fd = *(int *)arg;

	memset(&fl, 0, sizeof(fl));
	fl.l_type = F_RDLCK;
	fl.l_whence = SEEK_SET;
	fl.l_start = 100;
	fl.l_len = 10;
	DQT_RR(*r, fcntl(fd, F_GETLK, &fl));
	if (r->rv == 0)
		r->rv = fl.l_type == F_WRLCK && fl.l_start == 105 ? 1 : 2;
}

ATF_TC(getlk_hostile);
ATF_TC_HEAD(getlk_hostile, tc)
{
	atf_tc_set_md_var(tc, "descr", "a GETLK answer outside the requested "
	    "range, or a read lock to a read-lock request, is EINVAL to the "
	    "controller and counted; an overlapping write lock is the "
	    "answer (N4)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(getlk_hostile, tc)
{
	struct dqt_ctl c;
	struct dqt_object *o;
	struct dq_lock_reply lr;
	struct dq_stats2 st0, st1;
	struct dqt_child ch;
	struct dqt_rr rr;
	uint64_t id;
	int fd, oracle;

	dqt_fill(data, sizeof(data), 68);
	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	dqt_init(&c);
	o = dqt_mint(&c, oracle, oracle_path, data, sizeof(data), NULL);
	dqt_hold(&c, true);
	dqt_stats2(&c, &st0);
	fd = o->fd;
	dqt_spawn(&ch, child_getlk, &fd);
	ATF_REQUIRE(dqt_wait_held(&c, 1, DQT_WAIT_MS));
	id = dqt_held_id(&c, 0);
	memset(&lr, 0, sizeof(lr));
	lr.dlr_type = F_WRLCK;
	lr.dlr_start = 200;
	lr.dlr_len = 10;
	lr.dlr_pid = 1;
	errno = 0;
	ATF_CHECK_EQ_MSG(-1, dq_reply_lock(c.q, id, &lr),
	    "a lock outside the range accepted");
	ATF_CHECK_EQ(EINVAL, errno);
	lr.dlr_type = F_RDLCK;
	lr.dlr_start = 105;
	errno = 0;
	ATF_CHECK_EQ_MSG(-1, dq_reply_lock(c.q, id, &lr),
	    "a read lock to a read-lock request accepted");
	ATF_CHECK_EQ(EINVAL, errno);
	lr.dlr_type = F_WRLCK;
	ATF_CHECK_EQ(0, dq_reply_lock(c.q, id, &lr));
	dqt_hold(&c, false);
	memset(&rr, 0, sizeof(rr));
	dqt_collect(&ch, &rr, sizeof(rr));
	ATF_CHECK_EQ(1, rr.rv);
	dqt_stats2(&c, &st1);
	ATF_CHECK_EQ(2, ABI_DS2_ABI_DATA(&st1) - ABI_DS2_ABI_DATA(&st0));
	dqt_fini(&c);
	(void)close(oracle);
}

/*
 * attr_context, sibling_type: ATTR answers a following lookup cannot
 * have (a symlink, a non-directory for "x/", no link); an identity of a
 * live object presented as another type is accepted (A1 keeps the index
 * one file per key by taking the stale object out of it).
 */
struct attr_srv {
	struct abi_srv	 s;
	struct dq_ident_file *ident;	/* the base answer */
	int		 refused;	/* EINVAL replies, per path tag */
	int		 nrefused[8];
};

static void
attr_handle(const struct dq_event *ev, void *arg)
{
	struct attr_srv *a = arg;
	const struct dq_resolve_body *rb;
	const char *p1, *p2, *sp, *sp2, *m;
	struct dq_ident_file *id;
	int tag;

	if (ev->de_op != DQ_OP_RESOLVE) {
		if (ev->de_id != 0)
			(void)dq_reply(a->s.q, ev->de_id, EIO, NULL, 0);
		return;
	}
	if (dq_event_resolve(ev, &rb, &p1, &p2, &sp, &sp2) != 0 ||
	    (m = strstr(p1, "abi-attr-")) == NULL) {
		(void)dq_reply_resolve_pass(a->s.q, ev->de_id);
		return;
	}
	tag = atoi(m + strlen("abi-attr-"));
	id = malloc(sizeof(*id));
	*id = *a->ident;
	switch (tag) {
	case 0:			/* a symlink to a following stat */
		id->di_mode = S_IFLNK | 0755;
		id->di_size = 3;
		break;
	case 1:			/* a file for "x/" */
		break;
	case 2:			/* no link */
		id->di_nlink = 0;
		break;
	case 3:			/* a live file's (dev, ino, gen) as a dir */
		id->di_mode = S_IFDIR | 0755;
		break;
	case 4:			/* the same (dev, ino), a new gen, as a dir */
		id->di_mode = S_IFDIR | 0755;
		id->di_gen++;
		break;
	case 5:			/* a revoked object's triple, as a dir */
		id->di_mode = S_IFDIR | 0755;
		id->di_gen += 7;
		break;
	}
	if (dq_reply_resolve_attr(a->s.q, ev->de_id, id) != 0) {
		if (errno == EINVAL && tag < 8)
			a->nrefused[tag]++;
		/* Then the controller's errno: what the lookup ends with. */
		(void)dq_reply_resolve_errno(a->s.q, ev->de_id, ENOENT);
	}
	free(id);
}

struct attr_res {
	int		 err[6];
};

static void
child_attr(void *arg __unused, void *result)
{
	struct attr_res *r = result;
	struct stat sb;

	errno = 0;
	r->err[0] = stat("abi-attr-0", &sb) == 0 ? 0 : errno;
	errno = 0;
	r->err[1] = stat("abi-attr-1/", &sb) == 0 ? 0 : errno;
	errno = 0;
	r->err[2] = stat("abi-attr-2", &sb) == 0 ? 0 : errno;
	errno = 0;
	r->err[3] = stat("abi-attr-3", &sb) == 0 ? 0 : errno;
	errno = 0;
	r->err[4] = stat("abi-attr-4", &sb) == 0 ? 0 : errno;
	errno = 0;
	r->err[5] = stat("abi-attr-5", &sb) == 0 ? 0 : errno;
}

ATF_TC(attr_context);
ATF_TC_HEAD(attr_context, tc)
{
	atf_tc_set_md_var(tc, "descr", "an ATTR answer of a symlink to a "
	    "following stat, of a file to \"x/\" or with no link is EINVAL to "
	    "the controller; one presenting a live object's (dev, ino, gen) "
	    "as another type is the newer statement and is accepted (the "
	    "object's st_ino is stale: a reused msdosfs entry, a fusefs "
	    "daemon's number; audit fix review 1 F3/F10); a new generation "
	    "is another file, and a revoked object is not compared (2.4, A1)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(attr_context, tc)
{
	struct dqt_ctl c;
	struct attr_srv a;
	struct attr_res r;
	struct dq_ident_file *id;
	struct dq_policy pol;
	struct stat sb;
	struct statfs sfs;
	uint64_t object, object2;
	int fd, fd2, oracle;

	dqt_fill(data, sizeof(data), 69);
	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	id = calloc(1, sizeof(*id));
	ATF_REQUIRE(id != NULL);
	dqt_ident_of(oracle, oracle_path, id, &sb, &sfs);
	dqt_init_manual(&c);
	/* The live object whose identity tags 3 and 4 present. */
	dq_policy_default(&pol);
	ATF_REQUIRE_EQ(0, dq_mint_file(c.q, id, &pol, &object, &fd, NULL));
	/* A revoked object of another generation: not compared (A1). */
	id->di_gen += 7;
	ATF_REQUIRE_EQ(0, dq_mint_file(c.q, id, &pol, &object2, &fd2, NULL));
	ATF_REQUIRE_EQ(0, dq_revoke(c.q, object2));
	id->di_gen -= 7;
	memset(&a, 0, sizeof(a));
	a.ident = id;
	memset(&r, 0, sizeof(r));
	{
		struct dqt_achild ch;

		a.s.q = c.q;
		dqt_attach_spawn(&c, &ch, child_attr, NULL);
		ATF_REQUIRE_EQ(0, dqt_serve_until(c.q, ch.pd, NULL,
		    attr_handle, &a, 60 * 1000));
		dqt_attach_collect(&ch, &r, sizeof(r));
	}
	ATF_CHECK_EQ_MSG(1, a.nrefused[0], "symlink to a following stat");
	ATF_CHECK_EQ_MSG(1, a.nrefused[1], "file for x/");
	ATF_CHECK_EQ_MSG(1, a.nrefused[2], "nlink 0");
	ATF_CHECK_EQ_MSG(0, a.nrefused[3], "a live file's st_ino presented "
	    "as a directory: refused");
	ATF_CHECK_EQ_MSG(0, a.nrefused[4], "a new generation");
	DQT_CHECK_ERRNO(ENOENT, r.err[0], "symlink");
	DQT_CHECK_ERRNO(ENOENT, r.err[1], "x/");
	DQT_CHECK_ERRNO(ENOENT, r.err[2], "nlink 0");
	DQT_CHECK_ERRNO(0, r.err[3], "another type at a live st_ino");
	DQT_CHECK_ERRNO(0, r.err[4], "new generation");
	ATF_CHECK_EQ_MSG(0, a.nrefused[5], "a revoked object's triple");
	DQT_CHECK_ERRNO(0, r.err[5], "revoked sibling");
	(void)close(fd2);
	(void)close(fd);
	free(id);
	dqt_fini(&c);
	(void)close(oracle);
}

/*
 * reused_ino_other_type (audit fix review 1 F3 and F10): a file system
 * whose st_ino follows a name (msdosfs's directory entries, a fusefs
 * daemon that numbers by path) gives a renamed file a new number and a
 * new node the old one: "mv a b; mkdir a" while a is held open.  The held
 * object keeps the old number until its next answer.  The new directory's
 * answers present that number with another type; they are the newer
 * statement and are accepted (FreeBSD has no check that could refuse
 * them), the stale object leaves the identity index (its siblings' notes
 * stop reaching it), and its next identity puts it back under its own key.
 */
struct ro_srv {
	struct abi_srv	 s;
	struct dq_ident_file *dir;	/* the file's (dev, ino, gen), S_IFDIR */
	int		 refused;
	uint64_t	 held;		/* the held object's id */
	int		 unlock_alls;	/* POSIX UNLOCK_ALL records on it */
};

static void
ro_handle(const struct dq_event *ev, void *arg)
{
	struct ro_srv *a = arg;
	const struct dq_resolve_body *rb;
	const struct dq_unlock_all_body *ub;
	const char *p1, *p2, *sp, *sp2;
	struct dq_policy pol;
	uint64_t object;
	int rv;

	if (ev->de_op == DQ_OP_UNLOCK_ALL && ev->de_object == a->held &&
	    dq_event_unlock_all(ev, &ub) == 0 && ub->dua_kind == DQ_LOCK_POSIX)
		a->unlock_alls++;
	if (ev->de_op != DQ_OP_RESOLVE) {
		if (ev->de_id != 0)
			(void)dq_reply(a->s.q, ev->de_id, EIO, NULL, 0);
		return;
	}
	if (dq_event_resolve(ev, &rb, &p1, &p2, &sp, &sp2) != 0 ||
	    strstr(p1, "abi-ro-") == NULL) {
		(void)dq_reply_resolve_pass(a->s.q, ev->de_id);
		return;
	}
	if (strstr(p1, "abi-ro-open") != NULL &&
	    dq_resolve_accepts(rb, DQ_RESOLVE_FD)) {
		dq_policy_default(&pol);
		rv = dq_reply_resolve_fd(a->s.q, ev->de_id, DQ_KIND_DIR, 0,
		    a->dir, &pol, &object, NULL);
	} else
		rv = dq_reply_resolve_attr(a->s.q, ev->de_id, a->dir);
	if (rv != 0) {
		a->refused++;
		(void)dq_reply_resolve_errno(a->s.q, ev->de_id, ENOENT);
	}
}

struct ro_res {
	int		 open, stat, kev, fflags, fstat, lock, close;
	mode_t		 mode;
};

static void
child_ro(void *arg, void *result)
{
	struct ro_res *r = result;
	struct kevent kev;
	struct timespec zero = { 0, 0 };
	struct stat sb;
	struct flock fl;
	int fd, held, kq, ofd;

	held = *(int *)arg;
	kq = kqueue();
	EV_SET(&kev, held, EVFILT_VNODE, EV_ADD | EV_CLEAR,
	    NOTE_OPEN | NOTE_CLOSE, 0, NULL);
	if (kq == -1 || kevent(kq, &kev, 1, NULL, 0, NULL) != 0)
		_exit(3);
	errno = 0;
	fd = open("abi-ro-open", O_RDONLY | O_DIRECTORY);
	r->open = fd == -1 ? errno : 0;
	if (fd != -1)
		(void)close(fd);
	r->kev = kevent(kq, NULL, 0, &kev, 1, &zero);
	r->fflags = r->kev == 1 ? (int)kev.fflags : 0;
	errno = 0;
	r->stat = stat("abi-ro-stat", &sb) == 0 ? 0 : errno;
	r->mode = sb.st_mode;
	/* The held file is still the file it was. */
	r->fstat = fstat(held, &sb) == 0 && S_ISREG(sb.st_mode) ? 0 : EIO;
	/*
	 * Review 2 L2: the held object left the index, so it is marked as
	 * holding POSIX locks: a process with locks elsewhere (P_ADVLOCK)
	 * that closes it posts one POSIX UNLOCK_ALL for it (a spare one).
	 */
	ofd = open(oracle_path, O_RDWR);
	memset(&fl, 0, sizeof(fl));
	fl.l_type = F_WRLCK;
	fl.l_whence = SEEK_SET;
	fl.l_len = 1;
	r->lock = ofd != -1 && fcntl(ofd, F_SETLK, &fl) == 0 ? 0 : errno;
	r->close = close(held) == 0 ? 0 : errno;
	(void)close(kq);
}

ATF_TC(reused_ino_other_type);
ATF_TC_HEAD(reused_ino_other_type, tc)
{
	atf_tc_set_md_var(tc, "descr", "an FD and an ATTR answer presenting "
	    "a held file's (dev, ino, gen) as a directory (mv a b; mkdir a "
	    "on a file system whose st_ino follows the name) are accepted; "
	    "the directory's open sends the held file no NOTE_OPEN, and the "
	    "held file's next identity puts it back among its siblings "
	    "(audit fix review 1 F3, F10)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(reused_ino_other_type, tc)
{
	struct dqt_ctl c;
	struct ro_srv a;
	struct ro_res r;
	struct dq_ident_file *id, *dir;
	struct dq_policy pol;
	struct dq_stats2 st0, st1;
	struct kevent kev;
	struct timespec ts = { 1, 0 };
	struct stat sb;
	struct statfs sfs;
	uint64_t object, object2;
	int fd, fd2, kq, n, oracle;

	dqt_fill(data, sizeof(data), 78);
	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	id = calloc(1, sizeof(*id));
	dir = calloc(1, sizeof(*dir));
	ATF_REQUIRE(id != NULL && dir != NULL);
	dqt_ident_of(oracle, oracle_path, id, &sb, &sfs);
	*dir = *id;
	dir->di_mode = S_IFDIR | 0755;
	dir->di_size = 512;
	dir->di_nlink = 2;
	dqt_init_manual(&c);
	dq_policy_default(&pol);
	ATF_REQUIRE_EQ(0, dq_mint_file(c.q, id, &pol, &object, &fd, NULL));
	dqt_stats2(&c, &st0);
	memset(&a, 0, sizeof(a));
	a.s.q = c.q;
	a.dir = dir;
	a.held = object;
	memset(&r, 0, sizeof(r));
	{
		struct dqt_achild ch;

		dqt_attach_spawn(&c, &ch, child_ro, &fd);
		ATF_REQUIRE_EQ(0, dqt_serve_until(c.q, ch.pd, NULL,
		    ro_handle, &a, 60 * 1000));
		dqt_attach_collect(&ch, &r, sizeof(r));
	}
	dqt_stats2(&c, &st1);
	ATF_CHECK_EQ_MSG(0, a.refused, "%d answer(s) presenting the held "
	    "file's st_ino as a directory refused", a.refused);
	ATF_CHECK_EQ(0, ABI_DS2_ABI_DATA(&st1) - ABI_DS2_ABI_DATA(&st0));
	DQT_CHECK_ERRNO(0, r.open, "open of the new directory");
	DQT_CHECK_ERRNO(0, r.stat, "stat of the new directory");
	ATF_CHECK_MSG(S_ISDIR(r.mode), "stat mode %o", r.mode);
	ATF_CHECK_EQ_MSG(0, r.kev, "the held file got %d note(s), fflags %#x, "
	    "from the directory's open", r.kev, r.fflags);
	DQT_CHECK_ERRNO(0, r.fstat, "fstat of the held file");
	DQT_CHECK_ERRNO(0, r.lock, "a lock on another file");
	DQT_CHECK_ERRNO(0, r.close, "close of the held file");
	ATF_CHECK_EQ_MSG(1, a.unlock_alls, "%d POSIX UNLOCK_ALL for the "
	    "unkeyed held object at its close, want 1 (review 2 L2)",
	    a.unlock_alls);

	/* Its own new number: a sibling there reaches it again. */
	id->di_ino += 1000;
	ATF_REQUIRE_MSG(dq_set_ident(c.q, object, id) == 0, "SETIDENT: %s",
	    strerror(errno));
	kq = kqueue();
	ATF_REQUIRE(kq != -1);
	EV_SET(&kev, fd, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_OPEN, 0, NULL);
	ATF_REQUIRE_EQ(0, kevent(kq, &kev, 1, NULL, 0, NULL));
	ATF_REQUIRE_EQ(0, dq_mint_file(c.q, id, &pol, &object2, &fd2, NULL));
	n = kevent(kq, NULL, 0, &kev, 1, &ts);
	ATF_CHECK_MSG(n == 1 && (kev.fflags & NOTE_OPEN) != 0, "no NOTE_OPEN "
	    "from a sibling at the held file's new st_ino");
	(void)close(kq);
	(void)close(fd2);
	(void)close(fd);
	free(dir);
	free(id);
	dqt_fini(&c);
	(void)close(oracle);
}

/*
 * fd_context: an FD answer to open(O_CREAT|O_EXCL) must be a creation
 * (2.4); the rest are the kernel's answers for the presented object, as
 * on the real file (D168, a regression row each).
 */
struct fd_srv {
	struct abi_srv	 s;
	struct dq_ident_file *file, *dir;
	int		 refused[8];
};

static void
fd_handle(const struct dq_event *ev, void *arg)
{
	struct fd_srv *f = arg;
	const struct dq_resolve_body *rb;
	const char *p1, *p2, *sp, *sp2, *m;
	struct dq_ident_file *id;
	struct dq_policy pol;
	uint64_t object;
	uint32_t kind;
	int tag;

	if (ev->de_op != DQ_OP_RESOLVE) {
		if (ev->de_id != 0)
			(void)dq_reply(f->s.q, ev->de_id, EIO, NULL, 0);
		return;
	}
	if (dq_event_resolve(ev, &rb, &p1, &p2, &sp, &sp2) != 0 ||
	    (m = strstr(p1, "abi-fd-")) == NULL ||
	    !dq_resolve_accepts(rb, DQ_RESOLVE_FD)) {
		(void)dq_reply_resolve_pass(f->s.q, ev->de_id);
		return;
	}
	tag = atoi(m + strlen("abi-fd-"));
	dqt_policy_write(&pol);
	kind = tag == 1 || tag == 2 ? DQ_KIND_DIR : DQ_KIND_FILE;
	id = kind == DQ_KIND_DIR ? f->dir : f->file;
	if (kind == DQ_KIND_DIR)
		dq_policy_default(&pol);
	if (tag == 3) {
		/* A read-only mount. */
		id = malloc(sizeof(*id));
		*id = *f->file;
		id->di_statfs.ds_flags |= MNT_RDONLY;
	}
	if (dq_reply_resolve_fd(f->s.q, ev->de_id, kind,
	    kind == DQ_KIND_FILE ? DQ_MINT_F_WRITE : 0, id, &pol,
	    &object, NULL) != 0) {
		if (errno == EINVAL && tag < 8)
			f->refused[tag]++;
		(void)dq_reply_resolve_errno(f->s.q, ev->de_id, EEXIST);
	}
	if (tag == 3)
		free(id);
}

struct fd_res {
	int		 err[5];
};

static void
child_fd(void *arg __unused, void *result)
{
	struct fd_res *r = result;
	int fd, i;
	static const struct {
		const char	*path;
		int		 flags;
	} rows[5] = {
		{ "abi-fd-0", O_RDWR | O_CREAT | O_EXCL },
		{ "abi-fd-1", O_RDONLY | O_CREAT },
		{ "abi-fd-2", O_RDWR },
		{ "abi-fd-3", O_RDWR },
		{ "abi-fd-4", O_RDONLY | O_DIRECTORY },
	};

	for (i = 0; i < 5; i++) {
		errno = 0;
		fd = open(rows[i].path, rows[i].flags, 0644);
		r->err[i] = fd == -1 ? errno : 0;
		if (fd != -1)
			(void)close(fd);
	}
}

ATF_TC(fd_context);
ATF_TC_HEAD(fd_context, tc)
{
	atf_tc_set_md_var(tc, "descr", "an FD answer without CREATED to "
	    "O_CREAT|O_EXCL is EINVAL to the controller (2.4); a directory to "
	    "O_CREAT or O_RDWR is EISDIR, a read-only mount's file to O_RDWR "
	    "EROFS, a file to O_DIRECTORY ENOTDIR, as the real open answers");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(fd_context, tc)
{
	struct dqt_ctl c;
	struct fd_srv f;
	struct fd_res r;
	struct dq_ident_file *file, *dir;
	struct stat sb;
	struct statfs sfs;
	char cwd[PATH_MAX], dpath[PATH_MAX + 16];
	int dfd, oracle;

	dqt_fill(data, sizeof(data), 70);
	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	ATF_REQUIRE_EQ(0, mkdir("abi-dir", 0755));
	dfd = open("abi-dir", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(dfd != -1);
	file = calloc(1, sizeof(*file));
	dir = calloc(1, sizeof(*dir));
	ATF_REQUIRE(file != NULL && dir != NULL);
	dqt_ident_of(oracle, oracle_path, file, &sb, &sfs);
	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	(void)snprintf(dpath, sizeof(dpath), "%s/abi-dir", cwd);
	ATF_REQUIRE_EQ(0, dq_ident_from_lstat(dir, dpath, AT_FDCWD,
	    "abi-dir"));
	dqt_init_manual(&c);
	memset(&f, 0, sizeof(f));
	f.file = file;
	f.dir = dir;
	memset(&r, 0, sizeof(r));
	{
		struct dqt_achild ch;

		f.s.q = c.q;
		dqt_attach_spawn(&c, &ch, child_fd, NULL);
		ATF_REQUIRE_EQ(0, dqt_serve_until(c.q, ch.pd, NULL, fd_handle,
		    &f, 60 * 1000));
		dqt_attach_collect(&ch, &r, sizeof(r));
	}
	ATF_CHECK_EQ_MSG(1, f.refused[0], "FD without CREATED to O_EXCL");
	DQT_CHECK_ERRNO(EEXIST, r.err[0], "O_CREAT|O_EXCL");
	DQT_CHECK_ERRNO(EISDIR, r.err[1], "a directory to O_CREAT");
	DQT_CHECK_ERRNO(EISDIR, r.err[2], "a directory to O_RDWR");
	DQT_CHECK_ERRNO(EROFS, r.err[3], "a read-only mount to O_RDWR");
	DQT_CHECK_ERRNO(ENOTDIR, r.err[4], "a file to O_DIRECTORY");
	free(file);
	free(dir);
	(void)close(dfd);
	dqt_fini(&c);
	(void)close(oracle);
}

/*
 * errset_vop_gaps: errnos the in-tree file systems return that the first
 * audit missed (review 1 of R2-6).  The oracle is this table, written
 * from the FreeBSD sources, not the audit file:
 *	access(W_OK)	EPERM	ufs_accessx, ufs/ufs/ufs_vnops.c:420
 *			(an immutable file, as root)
 *	rename		EMLINK	ufs_rename, ufs/ufs/ufs_vnops.c:1445
 *	extattr_set	EPERM	extattr_check_cred, kern/vfs_subr.c (the
 *			system namespace without privilege)
 *	extattr_get	EINVAL	ffs_getextattr, ufs/ffs/ffs_vnops.c
 *	acl_set_file	EPERM	ufs_setacl_posix1e, ufs/ufs/ufs_acl.c (a
 *			non-owner, an immutable file)
 *	fcntl(F_SETLK)	EOPNOTSUPP (fcntl.2: locking not supported),
 *			ESTALE, ETIMEDOUT (nfs_advlock)
 *	access, rename	EILSEQ	zfs_lookup, zfs_vnops_os.c:842; zfs_do_rename_impl
 *			:3338 (a name not UTF-8 on a utf8only dataset; review 2)
 *	fsync		EACCES, EROFS  ncl_flush, fs/nfsclient/nfs_clvnops.c:3393
 *			(a write RPC's deferred error; review 2)
 */
struct gap_res {
	int		 err[7];
};

static void
child_gaps(void *arg __unused, void *result)
{
	struct gap_res *r = result;
	char buf[8];
	acl_t acl;

	errno = 0;
	r->err[0] = access(PFX "1", W_OK) == 0 ? 0 : errno;
	errno = 0;
	r->err[1] = rename(PFX "31", "abi-other") == 0 ? 0 : errno;
	errno = 0;
	r->err[2] = extattr_set_file(PFX "1", EXTATTR_NAMESPACE_SYSTEM, "a",
	    "x", 1) == -1 ? errno : 0;
	errno = 0;
	r->err[3] = extattr_get_file(PFX "22", EXTATTR_NAMESPACE_USER, "a",
	    buf, sizeof(buf)) == -1 ? errno : 0;
	acl = acl_from_text("u::rw-,g::r--,o::r--");
	if (acl == NULL)
		_exit(3);
	errno = 0;
	r->err[4] = acl_set_file(PFX "1", ACL_TYPE_ACCESS, acl) == 0 ? 0 :
	    errno;
	acl_free(acl);
	errno = 0;
	r->err[5] = access(PFX "86", F_OK) == 0 ? 0 : errno;	/* EILSEQ */
	errno = 0;
	r->err[6] = rename(PFX "86", "abi-other") == 0 ? 0 : errno;
}

static void
child_setlk(void *arg, void *result)
{
	struct dqt_rr *r = result;
	struct flock fl;
	int fd = *(int *)arg;

	memset(&fl, 0, sizeof(fl));
	fl.l_type = F_RDLCK;
	fl.l_whence = SEEK_SET;
	DQT_RR(*r, fcntl(fd, F_SETLK, &fl));
}

static void
child_fsync_gap(void *arg, void *result)
{
	struct dqt_rr *r = result;
	int fd = *(int *)arg;

	DQT_RR(*r, fsync(fd));
}

ATF_TC(errset_vop_gaps);
ATF_TC_HEAD(errset_vop_gaps, tc)
{
	atf_tc_set_md_var(tc, "descr", "errnos a FreeBSD file system returns "
	    "reach the requester: access W_OK EPERM, rename EMLINK, "
	    "extattr_set EPERM, extattr_get EINVAL, acl_set_file EPERM, "
	    "access and rename EILSEQ (ZFS utf8only), EOPNOTSUPP, ESTALE, "
	    "ETIMEDOUT to a lock, EACCES and EROFS to fsync (nfsclient) (a "
	    "hand-written oracle from the sources, not the audit file)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(errset_vop_gaps, tc)
{
	static const int lockerr[] = { EOPNOTSUPP, ESTALE, ETIMEDOUT };
	static const int fsyncerr[] = { EACCES, EROFS };
	static const char *const what[] = { "access W_OK", "rename",
	    "extattr_set_file", "extattr_get_file", "acl_set_file",
	    "access EILSEQ", "rename EILSEQ" };
	static const int want[] = { EPERM, EMLINK, EPERM, EINVAL, EPERM,
	    EILSEQ, EILSEQ };
	struct dqt_ctl c;
	struct abi_srv s;
	struct gap_res r;
	struct dqt_object *o;
	struct dq_policy pol;
	struct dqt_rr rr;
	size_t i;
	int fd, oracle;

	dqt_init_manual(&c);
	memset(&s, 0, sizeof(s));
	memset(&r, 0, sizeof(r));
	abi_run(&c, &s, child_gaps, NULL, &r, sizeof(r));
	for (i = 0; i < nitems(want); i++)
		DQT_CHECK_ERRNO(want[i], r.err[i], what[i]);
	dqt_fini(&c);

	dqt_fill(data, sizeof(data), 72);
	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	dqt_init(&c);
	dqt_policy_write(&pol);
	o = dqt_mint(&c, oracle, oracle_path, data, sizeof(data), &pol);
	for (i = 0; i < nitems(lockerr); i++) {
		dqt_object_serve_errno(&c, o, lockerr[i]);
		fd = o->fd;
		memset(&rr, 0, sizeof(rr));
		dqt_run_child(child_setlk, &fd, &rr, sizeof(rr));
		ATF_CHECK_EQ(-1, rr.rv);
		DQT_CHECK_ERRNO(lockerr[i], rr.err, "F_SETLK");
	}
	/* nfsclient's deferred write errors reach fsync (ncl_flush). */
	for (i = 0; i < nitems(fsyncerr); i++) {
		dqt_object_serve_errno(&c, o, fsyncerr[i]);
		fd = o->fd;
		memset(&rr, 0, sizeof(rr));
		dqt_run_child(child_fsync_gap, &fd, &rr, sizeof(rr));
		ATF_CHECK_EQ(-1, rr.rv);
		DQT_CHECK_ERRNO(fsyncerr[i], rr.err, "fsync");
	}
	dqt_fini(&c);
	(void)close(oracle);
}

/*
 * eintr_pending (D193, rev 8 2.10 #3): a controller's EINTR is EIO also
 * while the requester has a signal pending (blocked), so it can never
 * pass for the kernel's own interrupted wait.
 */
static void
child_stat_eintr_pending(void *arg __unused, void *result)
{
	struct stat sb;
	sigset_t set;
	int *err = result;

	sigemptyset(&set);
	sigaddset(&set, SIGUSR1);
	if (sigprocmask(SIG_BLOCK, &set, NULL) != 0 ||
	    kill(getpid(), SIGUSR1) != 0)
		_exit(2);
	errno = 0;
	*err = stat(PFX "4", &sb) == 0 ? 0 : errno;	/* 4: EINTR */
}

struct pend_arg {
	int		 fd;
	bool		 lock;
};

static void
child_obj_eintr_pending(void *arg, void *result)
{
	struct pend_arg *a = arg;
	struct dqt_rr *r = result;
	struct flock fl;
	sigset_t set;

	sigemptyset(&set);
	sigaddset(&set, SIGUSR1);
	if (sigprocmask(SIG_BLOCK, &set, NULL) != 0 ||
	    kill(getpid(), SIGUSR1) != 0)
		_exit(2);
	if (a->lock) {
		memset(&fl, 0, sizeof(fl));
		fl.l_type = F_WRLCK;
		fl.l_whence = SEEK_SET;
		DQT_RR(*r, fcntl(a->fd, F_SETLK, &fl));
	} else
		DQT_RR(*r, write(a->fd, "x", 1));
}

ATF_TC(eintr_pending);
ATF_TC_HEAD(eintr_pending, tc)
{
	atf_tc_set_md_var(tc, "descr", "a controller's EINTR is EIO with a "
	    "signal pending: to a lookup in the default and the intr mode, "
	    "to a write and to a lock (D193, rev 8 2.10 #3)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(eintr_pending, tc)
{
	struct dqt_ctl c;
	struct abi_srv s;
	struct dq_stats2 st0, st1;
	struct dq_ident_file *id;
	struct dq_policy pol;
	struct dqt_object *o;
	struct pend_arg pa;
	struct dqt_rr rr;
	struct stat sb;
	struct statfs sfs;
	int err, mode, oracle;

	for (mode = 0; mode < 2; mode++) {
		dqt_init_manual(&c);
		if (mode == 1)
			ATF_REQUIRE_EQ(0, dq_queue_set_flags(c.q, DQ_QF_INTR,
			    0, NULL));
		dqt_stats2(&c, &st0);
		memset(&s, 0, sizeof(s));
		err = -1;
		abi_run(&c, &s, child_stat_eintr_pending, NULL, &err,
		    sizeof(err));
		DQT_CHECK_ERRNO(EIO, err, mode == 0 ? "default mode" :
		    "DQ_QF_INTR");
		dqt_stats2(&c, &st1);
		ATF_CHECK_EQ(1, st1.ds2_bad_replies - st0.ds2_bad_replies);
		dqt_fini(&c);
	}

	/*
	 * Object operations: a write (uninterruptible wait) and a lock (a
	 * catching wait), each with SIGUSR1 pending and blocked.
	 */
	dqt_fill(data, sizeof(data), 74);
	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	id = calloc(1, sizeof(*id));
	ATF_REQUIRE(id != NULL);
	dqt_ident_of(oracle, oracle_path, id, &sb, &sfs);
	dqt_init(&c);
	dqt_policy_write(&pol);
	o = dqt_mint_ident_flags(&c, id, &pol, DQ_MINT_F_WRITE, data,
	    sizeof(data));
	free(id);
	dqt_object_serve_errno(&c, o, EINTR);
	for (mode = 0; mode < 2; mode++) {
		pa.fd = o->fd;
		pa.lock = mode == 1;
		memset(&rr, 0, sizeof(rr));
		dqt_stats2(&c, &st0);
		dqt_run_child(child_obj_eintr_pending, &pa, &rr, sizeof(rr));
		ATF_CHECK_EQ(-1, rr.rv);
		DQT_CHECK_ERRNO(EIO, rr.err, mode == 0 ? "write" : "F_SETLK");
		dqt_stats2(&c, &st1);
		ATF_CHECK_EQ(1, st1.ds2_bad_replies - st0.ds2_bad_replies);
	}
	dqt_fini(&c);
	(void)close(oracle);
}

/*
 * nlink_dot_removed (review 1 finding 4): stat(".") in a removed directory
 * succeeds with st_nlink 0 on a real file system (cache_lookup_dot); a
 * controller presenting the same is not refused.
 */
struct dot_srv {
	int		 q;
	struct dq_ident_file *ident;
	int		 seen, refused;
};

static void
dot_handle(const struct dq_event *ev, void *arg)
{
	struct dot_srv *d = arg;
	const struct dq_resolve_body *rb;
	const char *p1, *p2, *sp, *sp2;

	if (ev->de_op != DQ_OP_RESOLVE) {
		if (ev->de_id != 0)
			(void)dq_reply(d->q, ev->de_id, EIO, NULL, 0);
		return;
	}
	if (dq_event_resolve(ev, &rb, &p1, &p2, &sp, &sp2) != 0 ||
	    strcmp(p1, ".") != 0 || rb->drs_op != DQ_ROP_STAT ||
	    !dq_resolve_accepts(rb, DQ_RESOLVE_ATTR)) {
		(void)dq_reply_resolve_pass(d->q, ev->de_id);
		return;
	}
	d->seen++;
	if (dq_reply_resolve_attr(d->q, ev->de_id, d->ident) != 0) {
		d->refused++;
		(void)dq_reply_resolve_errno(d->q, ev->de_id, ENOENT);
	}
}

struct dot_res {
	int		 err;
	nlink_t		 nlink;
};

static void
child_stat_dot(void *arg, void *result)
{
	struct dot_res *r = result;
	struct stat sb;
	int fd = *(int *)arg;

	if (fchdir(fd) != 0)
		_exit(2);
	errno = 0;
	r->err = stat(".", &sb) == 0 ? 0 : errno;
	r->nlink = sb.st_nlink;
}

ATF_TC(nlink_dot_removed);
ATF_TC_HEAD(nlink_dot_removed, tc)
{
	atf_tc_set_md_var(tc, "descr", "stat(\".\") in a removed directory "
	    "answered ATTR with st_nlink 0, as the real directory has, "
	    "succeeds: \".\" names no entry (review 1 finding 4)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(nlink_dot_removed, tc)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct dot_srv d;
	struct dot_res r;
	struct stat sb;
	struct statfs sfs;
	char cwd[PATH_MAX], path[PATH_MAX + 16];
	int fd;

	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	(void)snprintf(path, sizeof(path), "%s/abi-gone", cwd);
	ATF_REQUIRE_EQ(0, mkdir("abi-gone", 0755));
	fd = open("abi-gone", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(fd != -1);
	ATF_REQUIRE_EQ(0, rmdir("abi-gone"));
	ATF_REQUIRE_EQ(0, fstat(fd, &sb));
	ATF_REQUIRE_EQ_MSG(0, sb.st_nlink, "the real removed directory has "
	    "%ju links", (uintmax_t)sb.st_nlink);
	ATF_REQUIRE_EQ(0, fstatfs(fd, &sfs));
	memset(&d, 0, sizeof(d));
	d.ident = calloc(1, sizeof(*d.ident));
	ATF_REQUIRE(d.ident != NULL);
	ATF_REQUIRE_EQ(0, dq_ident_from_stat(d.ident, path, &sb, &sfs, fd));
	dqt_init_manual(&c);
	d.q = c.q;
	memset(&r, 0, sizeof(r));
	dqt_attach_spawn(&c, &ch, child_stat_dot, &fd);
	ATF_REQUIRE_EQ(0, dqt_serve_until(c.q, ch.pd, NULL, dot_handle, &d,
	    60 * 1000));
	dqt_attach_collect(&ch, &r, sizeof(r));
	ATF_REQUIRE_MSG(d.seen == 1, "stat(\".\") was consulted %d times",
	    d.seen);
	ATF_CHECK_EQ_MSG(0, d.refused, "the ATTR answer was refused");
	DQT_CHECK_ERRNO(0, r.err, "stat(\".\")");
	ATF_CHECK_EQ(0, r.nlink);
	free(d.ident);
	(void)close(fd);
	dqt_fini(&c);
}

/*
 * setid_consistent (rev 8 2.10 #9): stat(2) of a name answered ATTR and
 * fstat(2) of its descriptor answered FD agree on the set-id bits, as one
 * vn_stat answers both.
 */
struct sc_srv {
	int		 q;
	struct dq_ident_file *ident;
	int		 failures;
};

static void
sc_handle(const struct dq_event *ev, void *arg)
{
	struct sc_srv *s = arg;
	const struct dq_resolve_body *rb;
	const char *p1, *p2, *sp, *sp2;
	struct dq_policy pol;
	uint64_t object;
	int rv;

	if (ev->de_op != DQ_OP_RESOLVE) {
		if (ev->de_id != 0)
			(void)dq_reply(s->q, ev->de_id, EIO, NULL, 0);
		return;
	}
	if (dq_event_resolve(ev, &rb, &p1, &p2, &sp, &sp2) != 0 ||
	    strstr(p1, "abi-sc") == NULL) {
		(void)dq_reply_resolve_pass(s->q, ev->de_id);
		return;
	}
	dq_policy_default(&pol);
	if (dq_resolve_accepts(rb, DQ_RESOLVE_FD))
		rv = dq_reply_resolve_fd(s->q, ev->de_id, DQ_KIND_FILE, 0,
		    s->ident, &pol, &object, NULL);
	else
		rv = dq_reply_resolve_attr(s->q, ev->de_id, s->ident);
	if (rv != 0) {
		s->failures++;
		(void)dq_reply_resolve_errno(s->q, ev->de_id, EIO);
	}
}

struct sc_res {
	int		 err[2];
	struct stat	 st[2];
};

static void
child_sc(void *arg __unused, void *result)
{
	struct sc_res *r = result;
	int fd;

	errno = 0;
	r->err[0] = stat("abi-sc", &r->st[0]) == 0 ? 0 : errno;
	errno = 0;
	fd = open("abi-sc", O_RDONLY);
	r->err[1] = fd == -1 ? errno : fstat(fd, &r->st[1]) == 0 ? 0 : errno;
	if (fd != -1)
		(void)close(fd);
}

ATF_TC(setid_consistent);
ATF_TC_HEAD(setid_consistent, tc)
{
	atf_tc_set_md_var(tc, "descr", "stat(2) answered ATTR and fstat(2) of "
	    "the open answered FD present the same 04755 mode, as the real "
	    "file's stat and fstat do (D195, rev 8 2.10 #9).  On dev the FD "
	    "answer is refused (DQ_REASON_SETID)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(setid_consistent, tc)
{
	struct dqt_ctl c;
	struct sc_srv s;
	struct sc_res r;
	struct stat sb, fsb;
	struct statfs sfs;
	int oracle;

	dqt_fill(data, sizeof(data), 73);
	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	ATF_REQUIRE_EQ(0, fchmod(oracle, 04755));
	ATF_REQUIRE_EQ(0, stat(oracle_path, &sb));
	ATF_REQUIRE_EQ(0, fstat(oracle, &fsb));
	ATF_REQUIRE_EQ(sb.st_mode, fsb.st_mode);
	memset(&s, 0, sizeof(s));
	s.ident = calloc(1, sizeof(*s.ident));
	ATF_REQUIRE(s.ident != NULL);
	dqt_ident_of(oracle, oracle_path, s.ident, &sb, &sfs);
	dqt_init_manual(&c);
	memset(&r, 0, sizeof(r));
	abi_run_fn(&c, &s.q, child_sc, sc_handle, &s, &r, sizeof(r));
	ATF_CHECK_EQ(0, s.failures);
	DQT_CHECK_ERRNO(0, r.err[0], "stat");
	DQT_CHECK_ERRNO(0, r.err[1], "open/fstat");
	ATF_CHECK_EQ(fsb.st_mode, r.st[0].st_mode);
	ATF_CHECK_EQ(fsb.st_mode, r.st[1].st_mode);
	ATF_CHECK_EQ(r.st[0].st_ino, r.st[1].st_ino);
	free(s.ident);
	dqt_fini(&c);
	(void)close(oracle);
}

/*
 * chmod_gs_dir (rev 8 2.10 #12, item 8): chmod g+s of a served directory
 * answered FD: a member of the directory's group may (the SETATTR is
 * posted), a non-member gets EPERM before any SETATTR, as on the real
 * directory (ufs_chmod's PRIV_VFS_SETGID rule).
 */
struct gs_srv {
	int		 q;
	struct dq_ident_file *ident;	/* a directory, 1001:1002 */
	int		 setattrs, failures;
};

static void
gs_handle(const struct dq_event *ev, void *arg)
{
	struct gs_srv *g = arg;
	const struct dq_resolve_body *rb;
	const char *p1, *p2, *sp, *sp2;
	struct dq_policy pol;
	uint64_t object;

	switch (ev->de_op) {
	case DQ_OP_RESOLVE:
		if (dq_event_resolve(ev, &rb, &p1, &p2, &sp, &sp2) != 0 ||
		    strstr(p1, "abi-gs") == NULL ||
		    !dq_resolve_accepts(rb, DQ_RESOLVE_FD)) {
			(void)dq_reply_resolve_pass(g->q, ev->de_id);
			return;
		}
		dq_policy_default(&pol);
		if (dq_reply_resolve_fd(g->q, ev->de_id, DQ_KIND_DIR, 0,
		    g->ident, &pol, &object, NULL) != 0) {
			g->failures++;
			(void)dq_reply_resolve_errno(g->q, ev->de_id, EIO);
		}
		return;
	case DQ_OP_SETATTR:
		g->setattrs++;
		(void)dq_reply(g->q, ev->de_id, 0, NULL, 0);
		return;
	default:
		if (ev->de_id != 0)
			(void)dq_reply(g->q, ev->de_id, EIO, NULL, 0);
		return;
	}
}

struct gs_arg {
	bool		 member;
	const char	*path;
};

static void
child_gs(void *arg, void *result)
{
	struct gs_arg *a = arg;
	int *err = result;
	gid_t groups[2] = { USER_GID, OTHER_GID };

	if (setgroups(a->member ? 2 : 1, groups) != 0 ||
	    setgid(USER_GID) != 0 || setuid(USER_UID) != 0)
		_exit(2);
	errno = 0;
	*err = chmod(a->path, 02755) == 0 ? 0 : errno;
}

ATF_TC(chmod_gs_dir);
ATF_TC_HEAD(chmod_gs_dir, tc)
{
	atf_tc_set_md_var(tc, "descr", "chmod g+s of a served directory by "
	    "its owner: a member of its group may, a non-member gets EPERM "
	    "before any SETATTR, as on a real directory (D195, rev 8 2.10 "
	    "#12).  On dev the set-id chmod is refused EPERM (I3)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(chmod_gs_dir, tc)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct gs_srv g;
	struct gs_arg a;
	struct stat sb;
	struct statfs sfs;
	char cwd[PATH_MAX], path[PATH_MAX + 16];
	int err, member, oerr, dfd;

	ATF_REQUIRE_EQ(0, chmod(".", 0755));
	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	(void)snprintf(path, sizeof(path), "%s/abi-gsreal", cwd);
	for (member = 1; member >= 0; member--) {
		(void)rmdir("abi-gsreal");
		ATF_REQUIRE_EQ(0, mkdir("abi-gsreal", 0755));
		ATF_REQUIRE_EQ(0, chown("abi-gsreal", USER_UID, OTHER_GID));
		dfd = open("abi-gsreal", O_RDONLY | O_DIRECTORY);
		ATF_REQUIRE(dfd != -1);
		ATF_REQUIRE_EQ(0, fstat(dfd, &sb));
		ATF_REQUIRE_EQ(0, fstatfs(dfd, &sfs));
		memset(&g, 0, sizeof(g));
		g.ident = calloc(1, sizeof(*g.ident));
		ATF_REQUIRE(g.ident != NULL);
		ATF_REQUIRE_EQ(0, dq_ident_from_stat(g.ident, path, &sb, &sfs,
		    dfd));
		(void)close(dfd);
		/* The oracle: the real directory. */
		a.member = member;
		a.path = "abi-gsreal";
		oerr = -1;
		dqt_run_child(child_gs, &a, &oerr, sizeof(oerr));
		/* Served. */
		dqt_init_manual(&c);
		g.q = c.q;
		a.path = "abi-gs";
		err = -1;
		dqt_attach_spawn(&c, &ch, child_gs, &a);
		ATF_REQUIRE_EQ(0, dqt_serve_until(c.q, ch.pd, NULL, gs_handle,
		    &g, 60 * 1000));
		dqt_attach_collect(&ch, &err, sizeof(err));
		DQT_CHECK_ERRNO(member ? 0 : EPERM, oerr, member ?
		    "real, member" : "real, non-member");
		DQT_CHECK_ERRNO(oerr, err, member ? "served, member" :
		    "served, non-member");
		ATF_CHECK_EQ(0, g.failures);
		ATF_CHECK_EQ(member ? 1 : 0, g.setattrs);
		free(g.ident);
		dqt_fini(&c);
	}
}

/*
 * errset_manpage_consistency (rev 8 2.10 #2): every errno the installed
 * manual page of a system call lists is in its set or kernel-only.
 */
static const struct {
	const char	*name;
	int		 value;
} abi_errnames[] = {
	{ "EPERM", EPERM },
	{ "ENOENT", ENOENT },
	{ "ESRCH", ESRCH },
	{ "EINTR", EINTR },
	{ "EIO", EIO },
	{ "ENXIO", ENXIO },
	{ "E2BIG", E2BIG },
	{ "ENOEXEC", ENOEXEC },
	{ "EBADF", EBADF },
	{ "ECHILD", ECHILD },
	{ "EDEADLK", EDEADLK },
	{ "ENOMEM", ENOMEM },
	{ "EACCES", EACCES },
	{ "EFAULT", EFAULT },
	{ "ENOTBLK", ENOTBLK },
	{ "EBUSY", EBUSY },
	{ "EEXIST", EEXIST },
	{ "EXDEV", EXDEV },
	{ "ENODEV", ENODEV },
	{ "ENOTDIR", ENOTDIR },
	{ "EISDIR", EISDIR },
	{ "EINVAL", EINVAL },
	{ "ENFILE", ENFILE },
	{ "EMFILE", EMFILE },
	{ "ENOTTY", ENOTTY },
	{ "ETXTBSY", ETXTBSY },
	{ "EFBIG", EFBIG },
	{ "ENOSPC", ENOSPC },
	{ "ESPIPE", ESPIPE },
	{ "EROFS", EROFS },
	{ "EMLINK", EMLINK },
	{ "EPIPE", EPIPE },
	{ "EDOM", EDOM },
	{ "ERANGE", ERANGE },
	{ "EAGAIN", EAGAIN },
	{ "EINPROGRESS", EINPROGRESS },
	{ "EALREADY", EALREADY },
	{ "ENOTSOCK", ENOTSOCK },
	{ "EDESTADDRREQ", EDESTADDRREQ },
	{ "EMSGSIZE", EMSGSIZE },
	{ "EPROTOTYPE", EPROTOTYPE },
	{ "ENOPROTOOPT", ENOPROTOOPT },
	{ "EPROTONOSUPPORT", EPROTONOSUPPORT },
	{ "ESOCKTNOSUPPORT", ESOCKTNOSUPPORT },
	{ "EOPNOTSUPP", EOPNOTSUPP },
	{ "EPFNOSUPPORT", EPFNOSUPPORT },
	{ "EAFNOSUPPORT", EAFNOSUPPORT },
	{ "EADDRINUSE", EADDRINUSE },
	{ "EADDRNOTAVAIL", EADDRNOTAVAIL },
	{ "ENETDOWN", ENETDOWN },
	{ "ENETUNREACH", ENETUNREACH },
	{ "ENETRESET", ENETRESET },
	{ "ECONNABORTED", ECONNABORTED },
	{ "ECONNRESET", ECONNRESET },
	{ "ENOBUFS", ENOBUFS },
	{ "EISCONN", EISCONN },
	{ "ENOTCONN", ENOTCONN },
	{ "ESHUTDOWN", ESHUTDOWN },
	{ "ETOOMANYREFS", ETOOMANYREFS },
	{ "ETIMEDOUT", ETIMEDOUT },
	{ "ECONNREFUSED", ECONNREFUSED },
	{ "ELOOP", ELOOP },
	{ "ENAMETOOLONG", ENAMETOOLONG },
	{ "EHOSTDOWN", EHOSTDOWN },
	{ "EHOSTUNREACH", EHOSTUNREACH },
	{ "ENOTEMPTY", ENOTEMPTY },
	{ "EPROCLIM", EPROCLIM },
	{ "EUSERS", EUSERS },
	{ "EDQUOT", EDQUOT },
	{ "ESTALE", ESTALE },
	{ "EREMOTE", EREMOTE },
	{ "EBADRPC", EBADRPC },
	{ "ERPCMISMATCH", ERPCMISMATCH },
	{ "EPROGUNAVAIL", EPROGUNAVAIL },
	{ "EPROGMISMATCH", EPROGMISMATCH },
	{ "EPROCUNAVAIL", EPROCUNAVAIL },
	{ "ENOLCK", ENOLCK },
	{ "ENOSYS", ENOSYS },
	{ "EFTYPE", EFTYPE },
	{ "EAUTH", EAUTH },
	{ "ENEEDAUTH", ENEEDAUTH },
	{ "EIDRM", EIDRM },
	{ "ENOMSG", ENOMSG },
	{ "EOVERFLOW", EOVERFLOW },
	{ "ECANCELED", ECANCELED },
	{ "EILSEQ", EILSEQ },
	{ "ENOATTR", ENOATTR },
	{ "EDOOFUS", EDOOFUS },
	{ "EBADMSG", EBADMSG },
	{ "EMULTIHOP", EMULTIHOP },
	{ "ENOLINK", ENOLINK },
	{ "EPROTO", EPROTO },
	{ "ENOTCAPABLE", ENOTCAPABLE },
	{ "ECAPMODE", ECAPMODE },
	{ "ENOTRECOVERABLE", ENOTRECOVERABLE },
	{ "EOWNERDEAD", EOWNERDEAD },
	{ "EINTEGRITY", EINTEGRITY },
	{ "EWOULDBLOCK", EWOULDBLOCK },
	{ "ENOTSUP", ENOTSUP },
};

static int
abi_errno_of(const char *name)
{
	size_t i;

	for (i = 0; i < nitems(abi_errnames); i++)
		if (strcmp(abi_errnames[i].name, name) == 0)
			return (abi_errnames[i].value);
	return (0);
}

/* The audit file's kernel-only rows for a lookup set (kernelonly lines). */
static bool
abi_kernel_only(const char *set, int e)
{

	/*
	 * EIO is where every refused answer ends (dq(4)); socket(2)'s and
	 * socketpair(2)'s pages list it for the kernel's own deadline and
	 * dead controller, not as an answer.
	 */
	if (e == EIO)
		return (true);
	if (e == EFAULT || e == EBADF || e == EMFILE || e == ENFILE ||
	    e == ECAPMODE || e == EINTR || e == ENOTCAPABLE || e == EDEADLK)
		return (true);
	if (e == ENOMEM && strcmp(set, "EXECVE") == 0)
		return (true);
	if (e == EXDEV && strcmp(set, "RENAME") != 0 &&
	    strcmp(set, "LINK") != 0)
		return (true);
	return (false);
}

ATF_TC(errset_manpage_consistency);
ATF_TC_HEAD(errset_manpage_consistency, tc)
{
	atf_tc_set_md_var(tc, "descr", "every errno the installed section 2 "
	    "page of a system call lists in ERRORS is in its errno set or "
	    "kernel-only (rev 8 2.10 #2)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(errset_manpage_consistency, tc)
{
	static const struct {
		const char	*set;
		const char	*page;
	} pages[] = {
		{ "OPEN", "open" }, { "STAT", "stat" }, { "STATFS", "statfs" },
		{ "PATHCONF", "pathconf" }, { "ACCESS", "access" },
		{ "READLINK", "readlink" }, { "GETFH", "getfh" },
		{ "UNLINK", "unlink" }, { "RMDIR", "rmdir" },
		{ "RENAME", "rename" }, { "LINK", "link" },
		{ "SYMLINK", "symlink" }, { "MKDIR", "mkdir" },
		{ "MKNOD", "mknod" }, { "MKFIFO", "mkfifo" },
		{ "CHMOD", "chmod" }, { "CHOWN", "chown" },
		{ "CHFLAGS", "chflags" }, { "UTIMES", "utimes" },
		{ "TRUNCATE", "truncate" }, { "EXECVE", "execve" },
		{ "CONNECT", "connect" }, { "BIND", "bind" },
		{ "SOCKET", "socket" }, { "SOCKETPAIR", "socketpair" },
		{ "CHDIR", "chdir" }, { "CHROOT", "chroot" },
		{ "REVOKE", "revoke" }, { "ACCT", "acct" },
		{ "UNDELETE", "undelete" },
	};
	const struct abi_set *set;
	char cmd[PATH_MAX], line[512], name[64];
	struct stat sb;
	FILE *f;
	size_t i;
	int e, checked;
	bool errors;

	if (stat("/usr/share/man/man2/open.2.gz", &sb) != 0)
		atf_tc_skip("no man pages in the test image");
	abi_load_sets(tc);
	checked = 0;
	for (i = 0; i < nitems(pages); i++) {
		set = abi_set(pages[i].set);
		(void)snprintf(cmd, sizeof(cmd),
		    "zcat /usr/share/man/man2/%s.2.gz", pages[i].page);
		f = popen(cmd, "r");
		ATF_REQUIRE_MSG(f != NULL, "%s: %s", cmd, strerror(errno));
		errors = false;
		while (fgets(line, sizeof(line), f) != NULL) {
			if (strncmp(line, ".Sh ", 4) == 0) {
				errors = strncmp(line, ".Sh ERRORS", 10) == 0;
				continue;
			}
			if (!errors || sscanf(line, ".It Bq Er %63s", name) != 1)
				continue;
			e = abi_errno_of(name);
			ATF_CHECK_MSG(e != 0, "%s.2: unknown errno %s",
			    pages[i].page, name);
			if (e == 0)
				continue;
			checked++;
			ATF_CHECK_MSG(set->allow[e] ||
			    abi_kernel_only(set->name, e), "%s.2 lists %s, which "
			    "%s neither allows nor keeps for the kernel",
			    pages[i].page, name, set->name);
		}
		ATF_CHECK_EQ_MSG(0, pclose(f), "%s", cmd);
	}
	ATF_CHECK_MSG(checked > 100, "only %d errnos read from the pages",
	    checked);
}

/*
 * degenerate_slash (review 2 A3): mkdir("/") and rmdir("/") are EISDIR on
 * FreeBSD (lookup's degenerate name, vfs_lookup.c); a controller answering
 * so is not refused.  The oracle is the real call.
 */
struct slash_srv {
	int		 q;
	int		 seen;
	int		 mkdir_err, rmdir_err;	/* the real calls' errnos */
};

static void
slash_handle(const struct dq_event *ev, void *arg)
{
	struct slash_srv *s = arg;
	const struct dq_resolve_body *rb;
	const char *p1, *p2, *sp, *sp2;

	if (ev->de_op != DQ_OP_RESOLVE) {
		if (ev->de_id != 0)
			(void)dq_reply(s->q, ev->de_id, EIO, NULL, 0);
		return;
	}
	if (dq_event_resolve(ev, &rb, &p1, &p2, &sp, &sp2) == 0 &&
	    strcmp(p1, "/") == 0 && (rb->drs_op == DQ_ROP_MKDIR ||
	    rb->drs_op == DQ_ROP_RMDIR)) {
		s->seen++;
		(void)dq_reply_resolve_errno(s->q, ev->de_id,
		    rb->drs_op == DQ_ROP_MKDIR ? s->mkdir_err : s->rmdir_err);
		return;
	}
	(void)dq_reply_resolve_pass(s->q, ev->de_id);
}

struct slash_res {
	int		 err[2];
};

static void
child_slash(void *arg __unused, void *result)
{
	struct slash_res *r = result;

	errno = 0;
	r->err[0] = mkdir("/", 0755) == 0 ? 0 : errno;
	errno = 0;
	r->err[1] = rmdir("/") == 0 ? 0 : errno;
}

ATF_TC(degenerate_slash);
ATF_TC_HEAD(degenerate_slash, tc)
{
	atf_tc_set_md_var(tc, "descr", "mkdir(\"/\") and rmdir(\"/\") "
	    "answered with the real calls' errnos (EISDIR for mkdir, the "
	    "degenerate name) reach the requester as those (review 2 A3)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(degenerate_slash, tc)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct slash_srv s;
	struct slash_res r, real;

	memset(&real, 0, sizeof(real));
	dqt_run_child(child_slash, NULL, &real, sizeof(real));
	ATF_REQUIRE_EQ(EISDIR, real.err[0]);
	dqt_init_manual(&c);
	ATF_REQUIRE(real.err[1] != 0);
	memset(&s, 0, sizeof(s));
	s.q = c.q;
	s.mkdir_err = real.err[0];
	s.rmdir_err = real.err[1];
	memset(&r, 0, sizeof(r));
	dqt_attach_spawn(&c, &ch, child_slash, NULL);
	ATF_REQUIRE_EQ(0, dqt_serve_until(c.q, ch.pd, NULL, slash_handle, &s,
	    60 * 1000));
	dqt_attach_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ_MSG(2, s.seen, "%d consultations of \"/\"", s.seen);
	DQT_CHECK_ERRNO(EISDIR, r.err[0], "mkdir(\"/\")");
	DQT_CHECK_ERRNO(real.err[1], r.err[1], "rmdir(\"/\")");
	dqt_fini(&c);
}

/*
 * emlink_empty_path (review 2 finding 8): an O_EMPTY_PATH reopen of an
 * O_PATH descriptor reaches the node without following it.  For a served
 * symbolic link a controller's EMLINK is vn_open_vnode's answer and
 * reaches the requester; for a served file it is not, and is EIO.
 */
struct elnk_srv {
	int		 q;
	struct dq_ident_file *lnk, *file;
	int		 reopens, failures;
};

static void
elnk_handle(const struct dq_event *ev, void *arg)
{
	struct elnk_srv *s = arg;
	const struct dq_resolve_body *rb;
	const char *p1, *p2, *sp, *sp2;
	struct dq_policy pol;
	uint64_t object;
	int rv;

	if (ev->de_op != DQ_OP_RESOLVE) {
		if (ev->de_id != 0)
			(void)dq_reply(s->q, ev->de_id, EIO, NULL, 0);
		return;
	}
	if (dq_event_resolve(ev, &rb, &p1, &p2, &sp, &sp2) != 0) {
		(void)dq_reply_resolve_pass(s->q, ev->de_id);
		return;
	}
	if ((rb->drs_rflags & DQ_RF_EMPTYPATH) != 0 &&
	    rb->drs_start_kind == DQ_START_SERVED) {
		s->reopens++;
		(void)dq_reply_resolve_errno(s->q, ev->de_id, EMLINK);
		return;
	}
	dq_policy_default(&pol);
	if (strstr(p1, "abi-lnk") != NULL &&
	    dq_resolve_accepts(rb, DQ_RESOLVE_FD))
		rv = dq_reply_resolve_fd_symlink(s->q, ev->de_id, s->lnk, &pol,
		    "x", &object, NULL);
	else if (strstr(p1, "abi-pf") != NULL &&
	    dq_resolve_accepts(rb, DQ_RESOLVE_FD))
		rv = dq_reply_resolve_fd(s->q, ev->de_id, DQ_KIND_FILE, 0,
		    s->file, &pol, &object, NULL);
	else {
		(void)dq_reply_resolve_pass(s->q, ev->de_id);
		return;
	}
	if (rv != 0) {
		s->failures++;
		(void)dq_reply_resolve_errno(s->q, ev->de_id, EIO);
	}
}

struct elnk_res {
	int		 open[2];
	int		 err[2];
};

static void
child_elnk(void *arg __unused, void *result)
{
	struct elnk_res *r = result;
	int fd;

	fd = open("abi-lnk", O_PATH | O_NOFOLLOW);
	r->open[0] = fd == -1 ? errno : 0;
	if (fd != -1) {
		errno = 0;
		r->err[0] = openat(fd, "", O_EMPTY_PATH | O_RDONLY) == -1 ?
		    errno : 0;
		(void)close(fd);
	}
	fd = open("abi-pf", O_PATH);
	r->open[1] = fd == -1 ? errno : 0;
	if (fd != -1) {
		errno = 0;
		r->err[1] = openat(fd, "", O_EMPTY_PATH | O_RDONLY) == -1 ?
		    errno : 0;
		(void)close(fd);
	}
}

ATF_TC(emlink_empty_path);
ATF_TC_HEAD(emlink_empty_path, tc)
{
	atf_tc_set_md_var(tc, "descr", "an O_EMPTY_PATH reopen answered "
	    "EMLINK: EMLINK for a served symbolic link (vn_open_vnode), EIO "
	    "for a served file (review 2 finding 8)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(emlink_empty_path, tc)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct elnk_srv s;
	struct elnk_res r;
	struct stat sb;
	struct statfs sfs;
	char cwd[PATH_MAX], lpath[PATH_MAX + 16];
	int oracle;

	dqt_fill(data, sizeof(data), 75);
	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	ATF_REQUIRE_EQ(0, symlink("x", "real-lnk"));
	(void)snprintf(lpath, sizeof(lpath), "%s/real-lnk", cwd);
	memset(&s, 0, sizeof(s));
	s.lnk = calloc(1, sizeof(*s.lnk));
	s.file = calloc(1, sizeof(*s.file));
	ATF_REQUIRE(s.lnk != NULL && s.file != NULL);
	ATF_REQUIRE_EQ(0, dq_ident_from_lstat(s.lnk, lpath, AT_FDCWD,
	    "real-lnk"));
	dqt_ident_of(oracle, oracle_path, s.file, &sb, &sfs);
	dqt_init_manual(&c);
	s.q = c.q;
	memset(&r, 0, sizeof(r));
	dqt_attach_spawn(&c, &ch, child_elnk, NULL);
	ATF_REQUIRE_EQ(0, dqt_serve_until(c.q, ch.pd, NULL, elnk_handle, &s,
	    60 * 1000));
	dqt_attach_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ(0, s.failures);
	DQT_CHECK_ERRNO(0, r.open[0], "O_PATH|O_NOFOLLOW of a served link");
	DQT_CHECK_ERRNO(0, r.open[1], "O_PATH of a served file");
	ATF_CHECK_EQ_MSG(2, s.reopens, "%d reopens consulted", s.reopens);
	DQT_CHECK_ERRNO(EMLINK, r.err[0], "reopen of the link");
	DQT_CHECK_ERRNO(EIO, r.err[1], "reopen of the file");
	free(s.lnk);
	free(s.file);
	dqt_fini(&c);
	(void)close(oracle);
}

/*
 * setid_clear_vs_chmod (review 2 finding 5): the owner writes to its 04770
 * file; while the implied SETATTR waits, the owner's chmod 0750 is
 * answered.  The clearing is relative (ffs_write clears the bits in
 * place), so the mode stays 0750: group write does not come back.  The
 * real file cannot end otherwise.  This controller keeps the new contract
 * (DQ_SETATTR_F_IMPLIED clears from the current mode).
 */
struct il_srv {
	int		 q;
	int		 wakefd;	/* tells the chmod thread to go */
	struct dq_ident_file *ident;	/* 04770, 1001:1002 */
	mode_t		 backing;	/* the controller's file mode */
	uint64_t	 held;		/* the implied SETATTR, unanswered */
	uint32_t	 implied_mask;
	int		 failures;
};

static void
il_handle(const struct dq_event *ev, void *arg)
{
	struct il_srv *s = arg;
	const struct dq_resolve_body *rb;
	const struct dq_write_body *wb;
	const struct dq_setattr_body *sb;
	const char *p1, *p2, *sp, *sp2;
	const void *wdata;
	struct dq_policy pol;
	uint64_t object;
	size_t wlen;
	char b = 'g';

	switch (ev->de_op) {
	case DQ_OP_RESOLVE:
		if (dq_event_resolve(ev, &rb, &p1, &p2, &sp, &sp2) != 0 ||
		    strstr(p1, "abi-il") == NULL ||
		    !dq_resolve_accepts(rb, DQ_RESOLVE_FD)) {
			(void)dq_reply_resolve_pass(s->q, ev->de_id);
			return;
		}
		dqt_policy_write(&pol);
		if (dq_reply_resolve_fd(s->q, ev->de_id, DQ_KIND_FILE,
		    DQ_MINT_F_WRITE, s->ident, &pol, &object, NULL) != 0) {
			s->failures++;
			(void)dq_reply_resolve_errno(s->q, ev->de_id, EIO);
		}
		return;
	case DQ_OP_WRITE:
		if (dq_event_write(ev, &wb, &wdata, &wlen) != 0 ||
		    dq_reply_write(s->q, ev->de_id, wlen, wb->dw_offset) != 0)
			s->failures++;
		return;
	case DQ_OP_SETATTR:
		if (dq_event_setattr(ev, &sb) != 0) {
			s->failures++;
			return;
		}
		if ((sb->dsa_mask & ABI_SETATTR_F_IMPLIED) != 0 &&
		    s->held == 0) {
			/* Hold it; let the owner's chmod run first. */
			s->held = ev->de_id;
			s->implied_mask = sb->dsa_mask;
			if (write(s->wakefd, &b, 1) != 1)
				s->failures++;
			return;
		}
		/* The chmod: absolute; then the held clearing: relative. */
		s->backing = sb->dsa_mode & ALLPERMS;
		(void)dq_reply(s->q, ev->de_id, 0, NULL, 0);
		if (s->held != 0) {
			s->backing &= ~(S_ISUID | S_ISGID);
			(void)dq_reply(s->q, s->held, 0, NULL, 0);
		}
		return;
	default:
		if (ev->de_id != 0)
			(void)dq_reply(s->q, ev->de_id, EIO, NULL, 0);
		return;
	}
}

struct il_arg {
	int		 waitfd;
};
struct il_res {
	struct dqt_rr	 open, write, chmod;
	mode_t		 mode;
};

static int il_fd, il_waitfd;
static struct dqt_rr il_chmod;

static void *
il_chmodder(void *arg __unused)
{
	char b;

	if (read(il_waitfd, &b, 1) != 1)
		return (NULL);
	DQT_RR(il_chmod, fchmod(il_fd, 0750));
	return (NULL);
}

static void
child_il(void *arg, void *result)
{
	struct il_arg *a = arg;
	struct il_res *r = result;
	struct stat sb;
	pthread_t t;
	gid_t g;

	g = USER_GID;
	if (setgroups(1, &g) != 0 || setgid(g) != 0 || setuid(USER_UID) != 0)
		_exit(2);
	il_waitfd = a->waitfd;
	DQT_RR(r->open, il_fd = open("abi-il", O_RDWR));
	if (il_fd == -1)
		return;
	if (pthread_create(&t, NULL, il_chmodder, NULL) != 0)
		_exit(3);
	DQT_RR(r->write, write(il_fd, "xy", 2));
	(void)pthread_join(t, NULL);
	r->chmod = il_chmod;
	if (fstat(il_fd, &sb) == 0)
		r->mode = sb.st_mode;
}

ATF_TC(setid_clear_vs_chmod);
ATF_TC_HEAD(setid_clear_vs_chmod, tc)
{
	atf_tc_set_md_var(tc, "descr", "the owner's chmod 0750 answered while "
	    "the implied SETATTR of its write to a 04770 file waits: the mode "
	    "stays 0750, as on a real file, because the clearing is relative "
	    "(DQ_SETATTR_F_IMPLIED; review 2 finding 5).  On dev the FD "
	    "answer is refused (DQ_REASON_SETID)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(setid_clear_vs_chmod, tc)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct il_srv s;
	struct il_arg a;
	struct il_res r;
	struct stat sb;
	struct statfs sfs;
	int oracle, p[2];

	ATF_REQUIRE_EQ(0, chmod(".", 0755));
	dqt_fill(data, sizeof(data), 76);
	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	ATF_REQUIRE_EQ(0, fchown(oracle, USER_UID, OTHER_GID));
	ATF_REQUIRE_EQ(0, fchmod(oracle, 04770));
	memset(&s, 0, sizeof(s));
	s.ident = calloc(1, sizeof(*s.ident));
	ATF_REQUIRE(s.ident != NULL);
	dqt_ident_of(oracle, oracle_path, s.ident, &sb, &sfs);
	s.backing = 04770;
	ATF_REQUIRE_EQ(0, pipe(p));
	s.wakefd = p[1];
	a.waitfd = p[0];
	dqt_init_manual(&c);
	s.q = c.q;
	memset(&r, 0, sizeof(r));
	dqt_attach_spawn(&c, &ch, child_il, &a);
	ATF_REQUIRE_EQ(0, dqt_serve_until(c.q, ch.pd, NULL, il_handle, &s,
	    60 * 1000));
	dqt_attach_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ(0, s.failures);
	ATF_REQUIRE_EQ_MSG(0, r.open.rv < 0 ? r.open.err : 0, "open: %s",
	    strerror(r.open.err));
	ATF_CHECK_EQ(2, r.write.rv);
	ATF_CHECK_EQ_MSG(0, r.chmod.rv, "fchmod: %s", strerror(r.chmod.err));
	ATF_CHECK_EQ(DQ_SETATTR_MODE | ABI_SETATTR_F_IMPLIED, s.implied_mask);
	ATF_CHECK_EQ_MSG(S_IFREG | 0750, r.mode, "presented mode %o, the "
	    "chmod's 0750 undone", r.mode);
	ATF_CHECK_EQ(0750, s.backing);
	free(s.ident);
	(void)close(p[0]);
	(void)close(p[1]);
	dqt_fini(&c);
	(void)close(oracle);
}

/*
 * setid_clear_libdq_relative (review 3 L2): libdq_serve's side of the
 * relative clearing.  The backing file is 04770 when the object is minted
 * and 04750 when the write comes (a chmod the controller applied
 * meanwhile, which the kernel's view does not have: dsa_mode is 0770).
 * dq_serve_file clears S_ISUID|S_ISGID from the backing file's current
 * mode, so it ends 0750; an absolute controller would write 0770 back.
 */
struct lb_srv {
	int		 q;
	int		 backing;
	struct dq_ident_file *ident;	/* 04770, 1001:1002 */
	uint32_t	 implied_mask;
	int		 implied, failures;
};

static void
lb_handle(const struct dq_event *ev, void *arg)
{
	struct lb_srv *s = arg;
	const struct dq_resolve_body *rb;
	const struct dq_setattr_body *sb;
	const char *p1, *p2, *sp, *sp2;
	const void *body;
	struct dq_policy pol;
	uint64_t object;
	size_t bodylen;

	if (ev->de_op == DQ_OP_RESOLVE) {
		if (dq_event_resolve(ev, &rb, &p1, &p2, &sp, &sp2) != 0 ||
		    strstr(p1, "abi-lb") == NULL ||
		    !dq_resolve_accepts(rb, DQ_RESOLVE_FD)) {
			(void)dq_reply_resolve_pass(s->q, ev->de_id);
			return;
		}
		dqt_policy_write(&pol);
		if (dq_reply_resolve_fd(s->q, ev->de_id, DQ_KIND_FILE,
		    DQ_MINT_F_WRITE, s->ident, &pol, &object, NULL) != 0) {
			s->failures++;
			(void)dq_reply_resolve_errno(s->q, ev->de_id, EIO);
		}
		return;
	}
	if (ev->de_op == DQ_OP_SETATTR && dq_event_setattr(ev, &sb) == 0 &&
	    (sb->dsa_mask & ABI_SETATTR_F_IMPLIED) != 0) {
		s->implied++;
		s->implied_mask = sb->dsa_mask;
	}
	body = dq_event_body(ev, &bodylen);
	if (dq_serve_file(s->q, ev, body, bodylen, s->backing, NULL) != 0)
		s->failures++;
}

static void
child_lb(void *arg __unused, void *result)
{
	struct dqt_rr *r = result;
	gid_t g;
	int fd;

	g = USER_GID;
	if (setgroups(1, &g) != 0 || setgid(g) != 0 || setuid(USER_UID) != 0)
		_exit(2);
	fd = open("abi-lb", O_RDWR);
	if (fd == -1) {
		r->rv = -2;
		r->err = errno;
		return;
	}
	DQT_RR(*r, write(fd, "xy", 2));
}

ATF_TC(setid_clear_libdq_relative);
ATF_TC_HEAD(setid_clear_libdq_relative, tc)
{
	atf_tc_set_md_var(tc, "descr", "dq_serve_file applies the implied "
	    "SETATTR of a write to a set-id file relative to the backing "
	    "file's current mode: a 04750 backing (a chmod after the mint) "
	    "ends 0750, not the kernel view's 0770 (review 3 L2)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(setid_clear_libdq_relative, tc)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct lb_srv s;
	struct dqt_rr r;
	struct stat sb;
	struct statfs sfs;

	ATF_REQUIRE_EQ(0, chmod(".", 0755));
	dqt_fill(data, sizeof(data), 77);
	memset(&s, 0, sizeof(s));
	s.backing = dqt_make_rw("backing", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	ATF_REQUIRE_EQ(0, fchown(s.backing, USER_UID, OTHER_GID));
	ATF_REQUIRE_EQ(0, fchmod(s.backing, 04770));
	s.ident = calloc(1, sizeof(*s.ident));
	ATF_REQUIRE(s.ident != NULL);
	dqt_ident_of(s.backing, oracle_path, s.ident, &sb, &sfs);
	ATF_REQUIRE_EQ(S_IFREG | 04770, sb.st_mode);
	/* The chmod the kernel's view has not seen. */
	ATF_REQUIRE_EQ(0, fchmod(s.backing, 04750));
	dqt_init_manual(&c);
	s.q = c.q;
	memset(&r, 0, sizeof(r));
	dqt_attach_spawn(&c, &ch, child_lb, NULL);
	ATF_REQUIRE_EQ(0, dqt_serve_until(c.q, ch.pd, NULL, lb_handle, &s,
	    60 * 1000));
	dqt_attach_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ(0, s.failures);
	ATF_REQUIRE_EQ_MSG(2, r.rv, "open or write: rv %ld, %s", (long)r.rv,
	    strerror(r.err));
	ATF_CHECK_EQ(1, s.implied);
	ATF_CHECK_EQ(DQ_SETATTR_MODE | ABI_SETATTR_F_IMPLIED, s.implied_mask);
	ATF_REQUIRE_EQ(0, fstat(s.backing, &sb));
	ATF_CHECK_EQ_MSG(S_IFREG | 0750, sb.st_mode, "backing mode %o, the "
	    "chmod's 0750 undone", sb.st_mode);
	free(s.ident);
	(void)close(s.backing);
	dqt_fini(&c);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, errset_matrix);
	ATF_TP_ADD_TC(tp, context_rules);
	ATF_TP_ADD_TC(tp, resolve_body_size);
	ATF_TP_ADD_TC(tp, intr_reply_eintr_refused);
	ATF_TP_ADD_TC(tp, errset_object_ops);
	ATF_TP_ADD_TC(tp, errset_presented_fs);
	ATF_TP_ADD_TC(tp, errset_presented_matrix);
	ATF_TP_ADD_TC(tp, errset_presented_lookup);
	ATF_TP_ADD_TC(tp, setident_ino_change_accepted);
	ATF_TP_ADD_TC(tp, setident_dev_change_refused);
	ATF_TP_ADD_TC(tp, ident_hostile);
	ATF_TP_ADD_TC(tp, setid_presented);
	ATF_TP_ADD_TC(tp, setid_clear_on_write);
	ATF_TP_ADD_TC(tp, setid_clear_on_chown);
	ATF_TP_ADD_TC(tp, getlk_hostile);
	ATF_TP_ADD_TC(tp, attr_context);
	ATF_TP_ADD_TC(tp, reused_ino_other_type);
	ATF_TP_ADD_TC(tp, fd_context);
	ATF_TP_ADD_TC(tp, setid_clear_deadline);
	ATF_TP_ADD_TC(tp, errset_vop_gaps);
	ATF_TP_ADD_TC(tp, eintr_pending);
	ATF_TP_ADD_TC(tp, nlink_dot_removed);
	ATF_TP_ADD_TC(tp, setid_consistent);
	ATF_TP_ADD_TC(tp, chmod_gs_dir);
	ATF_TP_ADD_TC(tp, errset_manpage_consistency);
	ATF_TP_ADD_TC(tp, degenerate_slash);
	ATF_TP_ADD_TC(tp, emlink_empty_path);
	ATF_TP_ADD_TC(tp, setid_clear_vs_chmod);
	ATF_TP_ADD_TC(tp, setid_clear_libdq_relative);
	return (atf_no_error());
}
