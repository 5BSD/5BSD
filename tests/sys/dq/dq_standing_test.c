/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Standing rules (dq-standing-decisions, stage 1): answers a queue gives
 * without posting RESOLVE.  The harness controller (dqt_ctl) records every
 * event it is posted and answers PASS (or a chosen errno); a covered
 * lookup must post nothing, count in ds2_standing_pass or
 * ds2_standing_deny, and return what the controller's reply would have
 * made it return.  Every lookup a rule does not decide posts as before.
 */

#define	_ACL_PRIVATE		/* the __acl_* system calls (SR-W SR-P3) */
#include <sys/param.h>
#include <sys/acl.h>
#include <sys/capsicum.h>
#include <sys/extattr.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/uio.h>
#include <sys/jail.h>
#include <sys/procdesc.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <libdq.h>

#include "dqt.h"
#include "dqt_tree.h"

#define	DQ_TC_HEAD_BODY(name)						\
	ATF_TC_HEAD(name, tc)						\
	{								\
		atf_tc_set_md_var(tc, "require.user", "root");		\
		atf_tc_set_md_var(tc, "timeout", "180");		\
	}
#define	DQ_TC(name)	ATF_TC(name); DQ_TC_HEAD_BODY(name)
#define	DQ_TC_CLEANUP(name)	ATF_TC_WITH_CLEANUP(name); DQ_TC_HEAD_BODY(name)

#define	OP(rop)		DQ_STANDING_OP(DQ_ROP_ ## rop)

/* The work directory's real path, and names under it. */
static char wd[PATH_MAX];

static void
wd_init(void)
{

	ATF_REQUIRE(realpath(".", wd) != NULL);
	/* The harness records 127 bytes of a path. */
	ATF_REQUIRE_MSG(strlen(wd) + 48 < DQT_RPATH, "work directory %s too "
	    "long for the records", wd);
}

/* wd/rel, in one of eight rotating buffers. */
static const char *
at(const char *rel)
{
	static char buf[8][PATH_MAX];
	static int i;
	char *p;

	p = buf[i++ % 8];
	snprintf(p, PATH_MAX, "%s/%s", wd, rel);
	return (p);
}

static void
mkfile(const char *path)
{
	int fd;

	fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
	ATF_REQUIRE_MSG(fd >= 0, "%s: %s", path, strerror(errno));
	ATF_REQUIRE_EQ(2, write(fd, "x\n", 2));
	(void)close(fd);
}

static void
mkdirs(const char *path)
{

	ATF_REQUIRE_MSG(mkdir(path, 0755) == 0 || errno == EEXIST, "%s: %s",
	    path, strerror(errno));
}

static uint64_t
rule_ok(int q, int rootfd, const char *path, uint32_t flags, uint32_t ops,
    uint32_t action, int error)
{
	uint64_t id;

	id = 0;
	ATF_REQUIRE_MSG(dq_standing_add(q, rootfd, path, flags, ops, action,
	    error, &id) == 0, "standing rule %s: %s", path, strerror(errno));
	ATF_REQUIRE(id != 0);
	return (id);
}

/* The events of op (0: any) whose path is exactly path. */
static int
nposted(struct dqt_ctl *c, uint32_t op, const char *path)
{
	int i, n;

	n = 0;
	dqt_lock(c);
	for (i = 0; i < c->nrs; i++)
		if ((op == 0 || c->rs[i].op == op) &&
		    strcmp(c->rs[i].path, path) == 0)
			n++;
	dqt_unlock(c);
	return (n);
}

static int
nresolves(struct dqt_ctl *c)
{
	int n;

	dqt_lock(c);
	n = c->nrs;
	dqt_unlock(c);
	return (n);
}

/*
 * A child's script: each step one call, its result and (for the stat
 * family) the attributes it returned.
 */
enum kind {
	K_STAT, K_LSTAT, K_ACCESS, K_OPEN, K_READLINK, K_CHROOT, K_CHDIR,
	K_STATAT, K_OPENAT, K_DIRFD, K_CAPENTER, K_EMPTYSTAT, K_MKDIR,
	K_UNLINK, K_RMDIR, K_SYMLINK, K_CHMOD, K_TRUNCATE, K_MKFIFO, K_MKNOD,
	/* SR-W: two paths (path, path2), extattr and ACL calls. */
	K_RENAME, K_RENAME_NOREPLACE, K_LINK, K_SYMLINK_TO, K_XSET, K_XGET,
	K_XDEL, K_XLIST, K_XSET_LINK, K_ASET, K_AGET, K_ADEL_DEF, K_ACHECK
};
#define	NSTEPS		24
#define	NSTEPS_ST	12	/* steps that keep their stat (the
				   result fits DQT_RESULT_MAX) */

struct step {
	enum kind	 kind;
	int		 flags;
	char		 path[256];
	char		 path2[256];	/* K_RENAME, K_LINK: the new name;
					   K_SYMLINK_TO: the target */
};

struct steps {
	int		 n;
	struct step	 s[NSTEPS];
};

struct sres {
	struct dqt_rr	 r[NSTEPS];
	struct stat	 st[NSTEPS_ST];
};
_Static_assert(sizeof(struct sres) <= DQT_RESULT_MAX, "sres");

/* Step i's stat buffer: its own for the first NSTEPS_ST, else scratch. */
#define	STBUF(r, i, scratch)	((i) < NSTEPS_ST ? &(r)->st[(i)] : (scratch))

static void
step(struct steps *s, enum kind kind, const char *path, int flags)
{

	ATF_REQUIRE(s->n < NSTEPS);
	s->s[s->n].kind = kind;
	s->s[s->n].flags = flags;
	strlcpy(s->s[s->n].path, path, sizeof(s->s[0].path));
	s->s[s->n].path2[0] = '\0';
	s->n++;
}

/* A step with a second path (a rename's or link's new name, a target). */
static void
step2(struct steps *s, enum kind kind, const char *path, const char *path2)
{

	step(s, kind, path, 0);
	strlcpy(s->s[s->n - 1].path2, path2, sizeof(s->s[0].path2));
}

/*
 * The ACL steps: __acl_set_file, __acl_get_file, __acl_aclcheck_file and
 * __acl_delete_file (of the default ACL), each one lookup, with a minimal
 * POSIX.1e access ACL (user, group, other).
 */
static void
c_acl_step(const struct step *st, struct dqt_rr *rr)
{
	struct acl a;

	memset(&a, 0, sizeof(a));
	a.acl_maxcnt = ACL_MAX_ENTRIES;
	a.acl_cnt = 3;
	a.acl_entry[0].ae_tag = ACL_USER_OBJ;
	a.acl_entry[0].ae_perm = ACL_READ | ACL_WRITE;
	a.acl_entry[1].ae_tag = ACL_GROUP_OBJ;
	a.acl_entry[1].ae_perm = ACL_READ;
	a.acl_entry[2].ae_tag = ACL_OTHER;
	a.acl_entry[2].ae_perm = ACL_READ;
	switch (st->kind) {
	case K_ASET:
		DQT_RR(*rr, __acl_set_file(st->path, ACL_TYPE_ACCESS, &a));
		break;
	case K_AGET:
		DQT_RR(*rr, __acl_get_file(st->path, ACL_TYPE_ACCESS, &a));
		break;
	case K_ACHECK:
		DQT_RR(*rr, __acl_aclcheck_file(st->path, ACL_TYPE_ACCESS,
		    &a));
		break;
	default:
		DQT_RR(*rr, __acl_delete_file(st->path, ACL_TYPE_DEFAULT));
		break;
	}
}

static void
c_steps(void *arg, void *result)
{
	const struct steps *s = arg;
	struct sres *r = result;
	struct stat scr;
	char buf[PATH_MAX];
	int dfd, fd, i;

	dfd = -1;
	for (i = 0; i < s->n; i++) {
		switch (s->s[i].kind) {
		case K_STAT:
			DQT_RR(r->r[i], stat(s->s[i].path, STBUF(r, i, &scr)));
			break;
		case K_LSTAT:
			DQT_RR(r->r[i], lstat(s->s[i].path, STBUF(r, i, &scr)));
			break;
		case K_ACCESS:
			DQT_RR(r->r[i], access(s->s[i].path, F_OK));
			break;
		case K_OPEN:
			DQT_RR(r->r[i], open(s->s[i].path, s->s[i].flags,
			    0644));
			if (r->r[i].rv >= 0) {
				(void)fstat((int)r->r[i].rv, STBUF(r, i, &scr));
				(void)close((int)r->r[i].rv);
			}
			break;
		case K_READLINK:
			DQT_RR(r->r[i], readlink(s->s[i].path, buf,
			    sizeof(buf)));
			break;
		case K_CHROOT:
			DQT_RR(r->r[i], chroot(s->s[i].path));
			break;
		case K_CHDIR:
			DQT_RR(r->r[i], chdir(s->s[i].path));
			break;
		case K_DIRFD:
			/* The directory later steps start at. */
			DQT_RR(r->r[i], open(s->s[i].path, O_RDONLY |
			    O_DIRECTORY));
			dfd = (int)r->r[i].rv;
			break;
		case K_STATAT:
			DQT_RR(r->r[i], fstatat(dfd, s->s[i].path, STBUF(r, i, &scr),
			    s->s[i].flags));
			break;
		case K_OPENAT:
			DQT_RR(r->r[i], openat(dfd, s->s[i].path,
			    s->s[i].flags));
			if (r->r[i].rv >= 0) {
				(void)fstat((int)r->r[i].rv, STBUF(r, i, &scr));
				(void)close((int)r->r[i].rv);
			}
			break;
		case K_CAPENTER:
			DQT_RR(r->r[i], cap_enter());
			break;
		case K_MKDIR:
			DQT_RR(r->r[i], mkdir(s->s[i].path, 0755));
			break;
		case K_UNLINK:
			DQT_RR(r->r[i], unlink(s->s[i].path));
			break;
		case K_RMDIR:
			DQT_RR(r->r[i], rmdir(s->s[i].path));
			break;
		case K_SYMLINK:
			DQT_RR(r->r[i], symlink("target", s->s[i].path));
			break;
		case K_CHMOD:
			DQT_RR(r->r[i], chmod(s->s[i].path, 0600));
			break;
		case K_TRUNCATE:
			DQT_RR(r->r[i], truncate(s->s[i].path, 0));
			break;
		case K_MKFIFO:
			DQT_RR(r->r[i], mkfifo(s->s[i].path, 0600));
			break;
		case K_MKNOD:
			DQT_RR(r->r[i], mknod(s->s[i].path, S_IFCHR | 0600, 0));
			break;
		case K_RENAME:
			DQT_RR(r->r[i], rename(s->s[i].path, s->s[i].path2));
			break;
		case K_RENAME_NOREPLACE:
			DQT_RR(r->r[i], renameat2(AT_FDCWD, s->s[i].path,
			    AT_FDCWD, s->s[i].path2, AT_RENAME_NOREPLACE));
			break;
		case K_LINK:
			DQT_RR(r->r[i], link(s->s[i].path, s->s[i].path2));
			break;
		case K_SYMLINK_TO:
			DQT_RR(r->r[i], symlink(s->s[i].path2, s->s[i].path));
			break;
		case K_XSET:
			DQT_RR(r->r[i], extattr_set_file(s->s[i].path,
			    EXTATTR_NAMESPACE_USER, "srw", "v", 1));
			break;
		case K_XSET_LINK:
			DQT_RR(r->r[i], extattr_set_link(s->s[i].path,
			    EXTATTR_NAMESPACE_USER, "srw", "v", 1));
			break;
		case K_XGET:
			DQT_RR(r->r[i], extattr_get_file(s->s[i].path,
			    EXTATTR_NAMESPACE_USER, "srw", buf, sizeof(buf)));
			break;
		case K_XDEL:
			DQT_RR(r->r[i], extattr_delete_file(s->s[i].path,
			    EXTATTR_NAMESPACE_USER, "srw"));
			break;
		case K_XLIST:
			DQT_RR(r->r[i], extattr_list_file(s->s[i].path,
			    EXTATTR_NAMESPACE_USER, buf, sizeof(buf)));
			break;
		case K_ASET:
		case K_AGET:
		case K_ACHECK:
		case K_ADEL_DEF:
			/* The system calls themselves, one lookup each. */
			c_acl_step(&s->s[i], &r->r[i]);
			break;
		case K_EMPTYSTAT:
			/* The file itself (AT_EMPTY_PATH). */
			fd = open(s->s[i].path, O_RDONLY);
			DQT_RR(r->r[i], fd == -1 ? -1 :
			    fstatat(fd, "", STBUF(r, i, &scr), AT_EMPTY_PATH));
			if (fd != -1)
				(void)close(fd);
			break;
		}
	}
}

/* Run the script attached to c's queue (or unattached when c is NULL). */
static void
run_steps(struct dqt_ctl *c, const struct steps *s, struct sres *r)
{

	memset(r, 0, sizeof(*r));
	if (c == NULL)
		dqt_run_child(c_steps, __DECONST(void *, s), r, sizeof(*r));
	else
		dqt_attach_run(c, c_steps, __DECONST(void *, s), r,
		    sizeof(*r));
}

#define	CHECK_RR(res, i, want) do {					\
	char _ws[64], _gs[64];						\
									\
	(void)strerror_r((want), _ws, sizeof(_ws));			\
	(void)strerror_r((res)->r[(i)].err, _gs, sizeof(_gs));		\
	ATF_CHECK_EQ_MSG((want), (res)->r[(i)].err,			\
	    "step %d: want %d (%s), got %d (%s)", (int)(i), (want), _ws,\
	    (res)->r[(i)].err, _gs);					\
} while (0)

static void
stats2(struct dqt_ctl *c, uint64_t *pass, uint64_t *deny)
{
	struct dq_stats2 st;

	dqt_stats2(c, &st);
	*pass = st.ds2_standing_pass;
	*deny = st.ds2_standing_deny;
}

/*
 * Validation (dq-standing-decisions §4.3): every ADD and DEL refusal, in
 * dq.4's order.
 */
static void
rule_init(struct dq_standing_rule *r, const char *path, uint32_t ops)
{

	memset(r, 0, sizeof(*r));
	r->dqs_version = DQ_API_VERSION;
	r->dqs_flags = DQ_STANDING_F_SUBTREE;
	r->dqs_ops = ops;
	r->dqs_action = DQ_STANDING_PASS;
	r->dqs_rootfd = -1;
	r->dqs_pathlen = (uint32_t)strlen(path);
	memcpy(r->dqs_path, path, r->dqs_pathlen);
}

#define	ADD_REFUSED(q, r, want) do {					\
	DQT_CHECK_REFUSED(ioctl((q), DQ_IOC_STANDING_ADD, (r)), (want));\
} while (0)

/*
 * errno_rule_by_ops (D191): an ERRNO rule's errno is checked at the add
 * against the default errno sets of the operations it covers: ENOTEMPTY
 * for rmdir, EBUSY for unlink and ENOEXEC for execve are accepted
 * whatever open(2)'s set holds; ENOTEMPTY for stat alone, which no
 * stat(2), statfs(2) or pathconf(2) returns, is refused (rev 8 2.10 #4).
 * (rename and link take no rules.)
 */
DQ_TC(errno_rule_by_ops);
ATF_TC_BODY(errno_rule_by_ops, tc)
{
	static const struct {
		uint32_t	 ops;
		int		 error;
		const char	*what;
	} ok[] = {
		{ OP(RMDIR), ENOTEMPTY, "rmdir ENOTEMPTY" },
		{ OP(UNLINK), EBUSY, "unlink EBUSY" },
		{ OP(EXEC), ENOEXEC, "execve ENOEXEC" },
		{ OP(RMDIR) | OP(STAT), ENOTEMPTY, "rmdir|stat ENOTEMPTY" },
	};
	struct dqt_ctl c;
	struct dq_standing_rule r;
	char path[32];
	size_t i;

	dqt_init(&c);
	for (i = 0; i < nitems(ok); i++) {
		(void)snprintf(path, sizeof(path), "/abi-rule-%zu", i);
		rule_init(&r, path, ok[i].ops);
		r.dqs_action = DQ_STANDING_ERRNO;
		r.dqs_errno = ok[i].error;
		ATF_CHECK_EQ_MSG(0, ioctl(c.q, DQ_IOC_STANDING_ADD, &r),
		    "%s: %s", ok[i].what, strerror(errno));
	}
	rule_init(&r, "/abi-rule-stat", OP(STAT));
	r.dqs_action = DQ_STANDING_ERRNO;
	r.dqs_errno = ENOTEMPTY;	/* rev 8 2.10 #4: no stat(2) returns it */
	ADD_REFUSED(c.q, &r, EINVAL);
	dqt_fini(&c);
}

DQ_TC(validation);
ATF_TC_BODY(validation, tc)
{
	static const uint32_t excluded[] = { DQ_ROP_RENAME, DQ_ROP_LINK,
	    DQ_ROP_SOCKET, DQ_ROP_SOCKETPAIR, DQ_ROP_CONNECT, DQ_ROP_BIND,
	    DQ_ROP_INTERNAL, DQ_ROP_COREDUMP };
	static const char *const unnormalized[] = { "", "relative", "/a/",
	    "//a", "/a//b", "/a/./b", "/a/../b", "/.", "/.." };
	static const int badnos[] = { 0, EAGAIN, EINTR, ENOTCAPABLE, EPIPE,
	    -1 };
	struct dq_standing_rule r;
	struct dqt_ctl c;
	struct dqt_object *o;
	cap_rights_t rights;
	char path[DQ_PATH_MAX + 1];
	uint64_t id, ids[DQ_STANDING_MAX];
	u_int i;
	int fd, dfd, ofd, q, rop;

	/* The rev 1 layout, and the answer block appended to it (BR2). */
	ATF_REQUIRE_EQ(1064, sizeof(struct dq_standing_rule_v1));
	ATF_REQUIRE_EQ(1064, __offsetof(struct dq_standing_rule, dqs_limits));
	ATF_REQUIRE_EQ(1064 + 64 + 256 * 8, sizeof(struct dq_standing_rule));
	ATF_REQUIRE_EQ(32, __offsetof(struct dq_standing_rule, dqs_id));
	ATF_REQUIRE_EQ(400, sizeof(struct dq_stats2));
	q = dqt_open_queue();

	/* The rule itself: EINVAL. */
	rule_init(&r, "/a", OP(STAT));
	r.dqs_version++;
	ADD_REFUSED(q, &r, EINVAL);
	rule_init(&r, "/a", OP(STAT));
	r.dqs_flags = 0x4;
	ADD_REFUSED(q, &r, EINVAL);
	for (i = 0; i < 2; i++) {
		rule_init(&r, "/a", OP(STAT));
		r.dqs_action = i == 0 ? 0 : DQ_STANDING_ASK + 1;
		ADD_REFUSED(q, &r, EINVAL);
	}
	rule_init(&r, "/a", OP(STAT));
	r.dqs_pad0 = 1;
	ADD_REFUSED(q, &r, EINVAL);
	rule_init(&r, "/a", 0);
	ADD_REFUSED(q, &r, EINVAL);
	rule_init(&r, "/a", 1);			/* no operation 0 */
	ADD_REFUSED(q, &r, EINVAL);
	rule_init(&r, "/a", 1u << (DQ_ROP_MAX + 1));
	ADD_REFUSED(q, &r, EINVAL);
	for (i = 0; i < nitems(excluded); i++) {
		rule_init(&r, "/a", OP(STAT) |
		    DQ_STANDING_OP(excluded[i]));
		ADD_REFUSED(q, &r, EINVAL);
		ATF_CHECK((DQ_STANDING_OPS_ALL &
		    DQ_STANDING_OP(excluded[i])) == 0);
	}
	for (i = 0; i < nitems(unnormalized); i++) {
		rule_init(&r, unnormalized[i], OP(STAT));
		ADD_REFUSED(q, &r, EINVAL);
	}
	/*
	 * EXEC_INTERP only in an exact rule (review M1): the interpreter
	 * lookup is not consulted again at symbolic links.  Neither mask
	 * names it.
	 */
	rule_init(&r, "/a", OP(STAT) | OP(EXEC_INTERP));
	ADD_REFUSED(q, &r, EINVAL);
	rule_init(&r, "/a", OP(EXEC_INTERP));
	r.dqs_rootfd = 1000;
	ADD_REFUSED(q, &r, EINVAL);
	ATF_CHECK((DQ_STANDING_OPS_ALL & OP(EXEC_INTERP)) == 0);
	ATF_CHECK((DQ_STANDING_OPS_READ & OP(EXEC_INTERP)) == 0);
	ATF_CHECK((DQ_STANDING_OPS_READ & ~DQ_STANDING_OPS_ALL) == 0);
	/* Not NUL-terminated at dqs_pathlen; an inner NUL; too long. */
	rule_init(&r, "/abc", OP(STAT));
	r.dqs_pathlen = 2;
	ADD_REFUSED(q, &r, EINVAL);
	rule_init(&r, "/abc", OP(STAT));
	r.dqs_path[2] = '\0';
	ADD_REFUSED(q, &r, EINVAL);
	rule_init(&r, "/a", OP(STAT));
	r.dqs_pathlen = DQ_PATH_MAX;
	ADD_REFUSED(q, &r, EINVAL);
	memset(path, 'a', sizeof(path));
	path[0] = '/';
	path[DQ_PATH_MAX] = '\0';
	DQT_CHECK_REFUSED(dq_standing_add(q, -1, path, 0, OP(STAT),
	    DQ_STANDING_PASS, 0, NULL), ENAMETOOLONG);
	DQT_CHECK_REFUSED(dq_standing_add(q, -1, NULL, 0, OP(STAT),
	    DQ_STANDING_PASS, 0, NULL), EINVAL);
	/* The errno: only with ERRNO, from the allow-list, not EAGAIN... */
	for (i = 0; i < nitems(badnos); i++) {
		rule_init(&r, "/a", OP(STAT));
		r.dqs_action = DQ_STANDING_ERRNO;
		r.dqs_errno = badnos[i];
		ADD_REFUSED(q, &r, EINVAL);
	}
	rule_init(&r, "/a", OP(STAT));
	r.dqs_errno = EACCES;
	ADD_REFUSED(q, &r, EINVAL);
	r.dqs_action = DQ_STANDING_ASK;
	ADD_REFUSED(q, &r, EINVAL);
	/* EINVAL comes before the root is looked at. */
	rule_init(&r, "/a", 0);
	r.dqs_rootfd = 1000;
	ADD_REFUSED(q, &r, EINVAL);

	/* The root. */
	wd_init();
	mkdirs(at("vd"));
	mkfile(at("vf"));
	rule_init(&r, "/a", OP(STAT));
	r.dqs_rootfd = -2;
	ADD_REFUSED(q, &r, EBADF);
	r.dqs_rootfd = 1000;
	ADD_REFUSED(q, &r, EBADF);
	dfd = open(at("vd"), O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(dfd >= 0);
	cap_rights_init(&rights, CAP_READ, CAP_FSTAT);
	ATF_REQUIRE_EQ(0, cap_rights_limit(dfd, &rights));
	r.dqs_rootfd = dfd;
	ADD_REFUSED(q, &r, ENOTCAPABLE);
	(void)close(dfd);
	fd = open(at("vf"), O_RDONLY);
	ATF_REQUIRE(fd >= 0);
	r.dqs_rootfd = fd;
	ADD_REFUSED(q, &r, ENOTDIR);
	(void)close(fd);
	/* A served descriptor of another queue: no vnode. */
	ofd = dqt_make_oracle("vo", "x", 1, path, sizeof(path));
	dqt_init(&c);
	o = dqt_mint(&c, ofd, path, "x", 1, NULL);
	r.dqs_rootfd = o->fd;
	ADD_REFUSED(q, &r, EINVAL);
	dqt_fini(&c);
	(void)close(ofd);

	/* Each operation of DQ_STANDING_OPS_ALL alone, then all. */
	for (rop = 1; rop <= DQ_ROP_MAX; rop++) {
		if ((DQ_STANDING_OPS_ALL & DQ_STANDING_OP(rop)) == 0)
			continue;
		id = rule_ok(q, -1, "/ops", 0, DQ_STANDING_OP(rop),
		    DQ_STANDING_PASS, 0);
		ATF_CHECK_EQ(0, dq_standing_del(q, id));
	}
	id = rule_ok(q, -1, "/ops", DQ_STANDING_F_OPEN_WRITE,
	    DQ_STANDING_OPS_ALL, DQ_STANDING_ERRNO, ENOENT);
	ATF_CHECK_EQ(0, dq_standing_del(q, id));
	id = rule_ok(q, -1, "/ops", DQ_STANDING_F_SUBTREE |
	    DQ_STANDING_F_OPEN_WRITE, DQ_STANDING_OPS_ALL, DQ_STANDING_PASS, 0);
	ATF_CHECK_EQ(0, dq_standing_del(q, id));
	id = rule_ok(q, -1, "/ops", 0, DQ_STANDING_OPS_ALL | OP(EXEC_INTERP),
	    DQ_STANDING_PASS, 0);
	ATF_CHECK_EQ(0, dq_standing_del(q, id));

	/* EEXIST: same root and path, overlapping operations. */
	id = rule_ok(q, -1, "/e", 0, OP(STAT) | OP(OPEN), DQ_STANDING_PASS, 0);
	DQT_CHECK_REFUSED(dq_standing_add(q, -1, "/e", DQ_STANDING_F_SUBTREE,
	    OP(OPEN), DQ_STANDING_ASK, 0, NULL), EEXIST);
	(void)rule_ok(q, -1, "/e", 0, OP(ACCESS), DQ_STANDING_ASK, 0);
	dfd = open(at("vd"), O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(dfd >= 0);
	(void)rule_ok(q, dfd, "/e", 0, OP(STAT), DQ_STANDING_PASS, 0);
	(void)close(dfd);
	(void)rule_ok(q, -1, "/e/f", 0, OP(STAT), DQ_STANDING_PASS, 0);

	/* DEL: ESRCH for an unknown id, and for one deleted already. */
	DQT_CHECK_REFUSED(dq_standing_del(q, 0), ESRCH);
	DQT_CHECK_REFUSED(dq_standing_del(q, id + 1000), ESRCH);
	ATF_CHECK_EQ(0, dq_standing_del(q, id));
	DQT_CHECK_REFUSED(dq_standing_del(q, id), ESRCH);
	ATF_CHECK_EQ(0, dq_standing_flush(q));
	ATF_CHECK_EQ(0, dq_standing_flush(q));

	/* ENOSPC past DQ_STANDING_MAX; EEXIST comes first; ids distinct. */
	for (i = 0; i < DQ_STANDING_MAX; i++) {
		snprintf(path, sizeof(path), "/n%u", i);
		ids[i] = rule_ok(q, -1, path, 0, OP(STAT), DQ_STANDING_PASS, 0);
		ATF_CHECK(i == 0 || ids[i] > ids[i - 1]);
	}
	DQT_CHECK_REFUSED(dq_standing_add(q, -1, "/full", 0, OP(STAT),
	    DQ_STANDING_PASS, 0, NULL), ENOSPC);
	DQT_CHECK_REFUSED(dq_standing_add(q, -1, "/n0", 0, OP(STAT),
	    DQ_STANDING_PASS, 0, NULL), EEXIST);
	ATF_CHECK_EQ(0, dq_standing_del(q, ids[7]));
	(void)rule_ok(q, -1, "/full", 0, OP(STAT), DQ_STANDING_PASS, 0);
	ATF_CHECK_EQ(0, dq_standing_flush(q));
	(void)rule_ok(q, -1, "/n0", 0, OP(STAT), DQ_STANDING_PASS, 0);
	(void)close(q);
}

/*
 * ADD after the queue's death is ENXIO (review 2 N4): only a process that
 * shares the dead owner's descriptor table can still reach the queue
 * (dq_owner_test sharer_outlives_opener); an unpinned caller would get
 * EPERM first.
 */
struct death_arg {
	int		 go;		/* read: the opener is gone */
	int		 rep;		/* write: the sharer's results */
};

struct death_res {
	bool		 opened;
	struct dqt_rr	 r[3];
};

static void
c_opener_dies(void *arg, void *result)
{
	struct death_arg *a = arg;
	struct death_res *res = result;
	struct death_res sres;
	pid_t pid;
	int q;
	char b;

	q = dq_open();
	if (q == -1)
		_exit(6);
	if (dq_standing_add(q, -1, "/", DQ_STANDING_F_SUBTREE, OP(STAT),
	    DQ_STANDING_PASS, 0, NULL) != 0)
		_exit(7);
	res->opened = true;
	pid = rfork(RFPROC);
	if (pid == -1)
		_exit(8);
	if (pid != 0)
		return;
	/* The sharer: wait until the opener has been reaped. */
	memset(&sres, 0, sizeof(sres));
	if (read(a->go, &b, 1) != 1)
		_exit(9);
	DQT_RR(sres.r[0], dq_standing_add(q, -1, "/x", 0, OP(STAT),
	    DQ_STANDING_PASS, 0, NULL));
	DQT_RR(sres.r[1], dq_standing_del(q, 1));
	DQT_RR(sres.r[2], dq_standing_flush(q));
	(void)write(a->rep, &sres, sizeof(sres));
	_exit(0);
}

DQ_TC(add_after_death);
ATF_TC_BODY(add_after_death, tc)
{
	struct dqt_child ch;
	struct death_arg a;
	struct death_res opener, sharer;
	int go[2], rep[2], i;

	dqt_require_test_access();
	ATF_REQUIRE_EQ(0, pipe(go));
	ATF_REQUIRE_EQ(0, pipe(rep));
	a.go = go[0];
	a.rep = rep[1];
	memset(&opener, 0, sizeof(opener));
	dqt_spawn(&ch, c_opener_dies, &a);
	(void)close(go[0]);
	(void)close(rep[1]);
	dqt_collect(&ch, &opener, sizeof(opener));
	ATF_REQUIRE_MSG(opener.opened, "the opener has no queue");
	ATF_REQUIRE_EQ(1, write(go[1], "g", 1));
	memset(&sharer, 0, sizeof(sharer));
	ATF_REQUIRE_EQ((ssize_t)sizeof(sharer), (ssize_t)dqt_read_full(rep[0],
	    &sharer, sizeof(sharer)));
	for (i = 0; i < 3; i++)
		CHECK_RR(&sharer, i, ENXIO);
	(void)close(go[1]);
	(void)close(rep[0]);
}

/*
 * A /usr/share subtree STAT rule: the stat posts nothing, counts once in
 * ds2_standing_pass and returns what it returns unattached.
 */
DQ_TC(pass_no_event);
ATF_TC_BODY(pass_no_event, tc)
{
	struct dqt_ctl c;
	struct steps s;
	struct sres r, u;
	uint64_t pass, deny;

	memset(&s, 0, sizeof(s));
	step(&s, K_STAT, "/usr/share", 0);
	step(&s, K_STAT, "/usr/share/misc", 0);
	run_steps(NULL, &s, &u);
	CHECK_RR(&u, 0, 0);
	dqt_init(&c);
	stats2(&c, &pass, &deny);
	ATF_CHECK_EQ(0, pass);
	ATF_CHECK_EQ(0, deny);
	(void)rule_ok(c.q, -1, "/usr/share", DQ_STANDING_F_SUBTREE, OP(STAT),
	    DQ_STANDING_PASS, 0);
	run_steps(&c, &s, &r);
	CHECK_RR(&r, 0, 0);
	CHECK_RR(&r, 1, u.r[1].err);
	dqt_check_stat_eq(&r.st[0], &u.st[0]);
	ATF_CHECK_EQ(0, nposted(&c, 0, "/usr/share"));
	ATF_CHECK_EQ(0, nposted(&c, 0, "/usr/share/misc"));
	stats2(&c, &pass, &deny);
	ATF_CHECK_EQ_MSG(2, pass, "ds2_standing_pass %ju", (uintmax_t)pass);
	ATF_CHECK_EQ(0, deny);
	dqt_fini(&c);
}

DQ_TC(exact_vs_subtree);
ATF_TC_BODY(exact_vs_subtree, tc)
{
	struct dqt_ctl c;
	struct steps s;
	struct sres r;
	uint64_t id;

	wd_init();
	mkdirs(at("sx"));
	mkdirs(at("sx/a"));
	mkfile(at("sx/a/f"));
	memset(&s, 0, sizeof(s));
	step(&s, K_STAT, at("sx/a"), 0);
	step(&s, K_STAT, at("sx/a/f"), 0);
	step(&s, K_STAT, at("sx"), 0);
	dqt_init(&c);
	id = rule_ok(c.q, -1, at("sx/a"), 0, OP(STAT), DQ_STANDING_PASS, 0);
	run_steps(&c, &s, &r);
	CHECK_RR(&r, 0, 0);
	CHECK_RR(&r, 1, 0);
	ATF_CHECK_EQ(0, nposted(&c, DQ_ROP_STAT, at("sx/a")));
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_STAT, at("sx/a/f")));
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_STAT, at("sx")));
	ATF_CHECK_EQ(0, dq_standing_del(c.q, id));
	(void)rule_ok(c.q, -1, at("sx/a"), DQ_STANDING_F_SUBTREE, OP(STAT),
	    DQ_STANDING_PASS, 0);
	run_steps(&c, &s, &r);
	ATF_CHECK_EQ(0, nposted(&c, DQ_ROP_STAT, at("sx/a")));
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_STAT, at("sx/a/f")));
	ATF_CHECK_EQ(2, nposted(&c, DQ_ROP_STAT, at("sx")));
	dqt_fini(&c);
}

DQ_TC(component_aligned);
ATF_TC_BODY(component_aligned, tc)
{
	struct dqt_ctl c;
	struct steps s;
	struct sres r;

	wd_init();
	mkdirs(at("ca"));
	mkdirs(at("ca/lib"));
	mkdirs(at("ca/lib32"));
	mkfile(at("ca/lib/x"));
	memset(&s, 0, sizeof(s));
	step(&s, K_STAT, at("ca/lib32"), 0);
	step(&s, K_STAT, at("ca/lib/x"), 0);
	step(&s, K_STAT, at("ca/lib"), 0);
	step(&s, K_STAT, at("ca/li"), 0);
	dqt_init(&c);
	(void)rule_ok(c.q, -1, at("ca/lib"), DQ_STANDING_F_SUBTREE, OP(STAT),
	    DQ_STANDING_PASS, 0);
	run_steps(&c, &s, &r);
	CHECK_RR(&r, 0, 0);
	CHECK_RR(&r, 1, 0);
	CHECK_RR(&r, 2, 0);
	CHECK_RR(&r, 3, ENOENT);
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_STAT, at("ca/lib32")));
	ATF_CHECK_EQ(0, nposted(&c, DQ_ROP_STAT, at("ca/lib/x")));
	ATF_CHECK_EQ(0, nposted(&c, DQ_ROP_STAT, at("ca/lib")));
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_STAT, at("ca/li")));
	dqt_fini(&c);
}

/*
 * Empty components and "." are skipped and a trailing slash matches the
 * directory (the walk still applies it); any ".." posts.
 */
DQ_TC(dot_and_slashes);
ATF_TC_BODY(dot_and_slashes, tc)
{
	struct dqt_ctl c;
	struct steps s;
	struct sres r, u;
	char p[5][PATH_MAX];
	int i;

	wd_init();
	mkdirs(at("dt"));
	mkdirs(at("dt/x"));
	mkfile(at("dt/f"));
	snprintf(p[0], sizeof(p[0]), "%s//dt/./x", wd);
	snprintf(p[1], sizeof(p[1]), "%s/dt/x/", wd);
	snprintf(p[2], sizeof(p[2]), "%s/./dt/x/.", wd);
	snprintf(p[3], sizeof(p[3]), "%s/dt/f/", wd);	/* ENOTDIR */
	snprintf(p[4], sizeof(p[4]), "%s/dt/../dt/x", wd);
	memset(&s, 0, sizeof(s));
	for (i = 0; i < 5; i++)
		step(&s, K_STAT, p[i], 0);
	run_steps(NULL, &s, &u);
	dqt_init(&c);
	(void)rule_ok(c.q, -1, at("dt"), DQ_STANDING_F_SUBTREE, OP(STAT),
	    DQ_STANDING_PASS, 0);
	run_steps(&c, &s, &r);
	for (i = 0; i < 5; i++) {
		CHECK_RR(&r, i, u.r[i].err);
		ATF_CHECK_EQ_MSG(i == 4 ? 1 : 0, nposted(&c, DQ_ROP_STAT, p[i]),
		    "%s", p[i]);
	}
	CHECK_RR(&r, 3, ENOTDIR);
	dqt_fini(&c);
}

/*
 * OPEN covers read-class opens only (O_RDONLY without O_CREAT or
 * O_TRUNC; O_PATH and O_DIRECTORY read), unless the rule has
 * DQ_STANDING_F_OPEN_WRITE.
 */
DQ_TC(open_mode_class);
ATF_TC_BODY(open_mode_class, tc)
{
	static const int rd[] = { O_RDONLY, O_RDONLY | O_PATH,
	    O_RDONLY | O_CLOEXEC };
	static const int wr[] = { O_WRONLY, O_RDWR, O_RDONLY | O_CREAT,
	    O_RDONLY | O_TRUNC };
	struct dqt_ctl c;
	struct steps s;
	struct sres r;
	char p[PATH_MAX];
	u_int i;
	int n;

	wd_init();
	mkdirs(at("om"));
	mkdirs(at("omw"));
	memset(&s, 0, sizeof(s));
	for (i = 0; i < nitems(rd); i++) {
		snprintf(p, sizeof(p), "%s/om/r%u", wd, i);
		mkfile(p);
		step(&s, K_OPEN, p, rd[i]);
	}
	for (i = 0; i < nitems(wr); i++) {
		snprintf(p, sizeof(p), "%s/om/w%u", wd, i);
		mkfile(p);
		step(&s, K_OPEN, p, wr[i]);
	}
	dqt_init(&c);
	(void)rule_ok(c.q, -1, at("om"), DQ_STANDING_F_SUBTREE, OP(OPEN),
	    DQ_STANDING_PASS, 0);
	run_steps(&c, &s, &r);
	for (i = 0; i < nitems(rd); i++) {
		snprintf(p, sizeof(p), "%s/om/r%u", wd, i);
		ATF_CHECK_MSG(r.r[i].rv >= 0, "%s: %d", p, r.r[i].err);
		ATF_CHECK_EQ_MSG(0, nposted(&c, DQ_ROP_OPEN, p), "%s", p);
	}
	for (i = 0; i < nitems(wr); i++) {
		snprintf(p, sizeof(p), "%s/om/w%u", wd, i);
		ATF_CHECK_EQ_MSG(1, nposted(&c, DQ_ROP_OPEN, p),
		    "%s (flags %#x)", p, wr[i]);
	}
	/* With DQ_STANDING_F_OPEN_WRITE: every class. */
	memset(&s, 0, sizeof(s));
	for (i = 0; i < nitems(wr); i++) {
		snprintf(p, sizeof(p), "%s/omw/w%u", wd, i);
		if ((wr[i] & O_CREAT) == 0)
			mkfile(p);
		step(&s, K_OPEN, p, wr[i]);
	}
	(void)rule_ok(c.q, -1, at("omw"), DQ_STANDING_F_SUBTREE |
	    DQ_STANDING_F_OPEN_WRITE, OP(OPEN), DQ_STANDING_PASS, 0);
	n = nresolves(&c);
	run_steps(&c, &s, &r);
	for (i = 0; i < nitems(wr); i++)
		if ((wr[i] & O_TRUNC) == 0)
			CHECK_RR(&r, i, 0);
	ATF_CHECK_EQ(n, nresolves(&c));
	ATF_CHECK_EQ(0, access(at("omw/w2"), F_OK));	/* created */
	dqt_fini(&c);
}

DQ_TC(op_mask);
ATF_TC_BODY(op_mask, tc)
{
	struct dqt_ctl c;
	struct steps s;
	struct sres r;

	wd_init();
	mkdirs(at("opm"));
	mkfile(at("opm/f"));
	ATF_REQUIRE_EQ(0, symlink("f", at("opm/l")));
	memset(&s, 0, sizeof(s));
	step(&s, K_STAT, at("opm/f"), 0);
	step(&s, K_ACCESS, at("opm/f"), 0);
	step(&s, K_READLINK, at("opm/l"), 0);
	step(&s, K_OPEN, at("opm/f"), O_RDONLY);
	dqt_init(&c);
	(void)rule_ok(c.q, -1, at("opm"), DQ_STANDING_F_SUBTREE, OP(STAT),
	    DQ_STANDING_PASS, 0);
	run_steps(&c, &s, &r);
	CHECK_RR(&r, 0, 0);
	CHECK_RR(&r, 1, 0);
	ATF_CHECK_EQ(1, r.r[2].rv);
	ATF_CHECK_EQ(0, nposted(&c, DQ_ROP_STAT, at("opm/f")));
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_ACCESS, at("opm/f")));
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_READLINK, at("opm/l")));
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_OPEN, at("opm/f")));
	dqt_fini(&c);
}

/*
 * The longest fitting path decides: "/" PASS with an ASK beneath it posts
 * what is under the ASK and covers the rest; an exact PASS under the ASK
 * covers its one name.
 */
DQ_TC(longest_wins_ask);
ATF_TC_BODY(longest_wins_ask, tc)
{
	struct dqt_ctl c;
	struct steps s;
	struct sres r;
	uint64_t pass, deny;

	wd_init();
	mkdirs(at("home"));
	mkfile(at("home/x"));
	mkfile(at("home/y"));
	mkfile(at("other"));
	memset(&s, 0, sizeof(s));
	step(&s, K_STAT, at("home/x"), 0);
	step(&s, K_STAT, "/etc", 0);
	step(&s, K_STAT, at("other"), 0);
	step(&s, K_STAT, at("home"), 0);
	step(&s, K_STAT, at("home/y"), 0);
	dqt_init(&c);
	(void)rule_ok(c.q, -1, "/", DQ_STANDING_F_SUBTREE, OP(STAT),
	    DQ_STANDING_PASS, 0);
	(void)rule_ok(c.q, -1, at("home"), DQ_STANDING_F_SUBTREE, OP(STAT),
	    DQ_STANDING_ASK, 0);
	(void)rule_ok(c.q, -1, at("home/y"), 0, OP(STAT), DQ_STANDING_PASS,
	    0);
	run_steps(&c, &s, &r);
	CHECK_RR(&r, 0, 0);
	CHECK_RR(&r, 1, 0);
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_STAT, at("home/x")));
	ATF_CHECK_EQ(0, nposted(&c, DQ_ROP_STAT, "/etc"));
	ATF_CHECK_EQ(0, nposted(&c, DQ_ROP_STAT, at("other")));
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_STAT, at("home")));
	ATF_CHECK_EQ(0, nposted(&c, DQ_ROP_STAT, at("home/y")));
	stats2(&c, &pass, &deny);
	ATF_CHECK_EQ_MSG(3, pass, "ds2_standing_pass %ju", (uintmax_t)pass);
	dqt_fini(&c);
}

/*
 * An errno rule answers as a reply of that errno does: before the walk,
 * so EACCES on a name that does not exist (not ENOENT), and an O_CREAT
 * that creates nothing.
 */
DQ_TC(deny_errno_order);
ATF_TC_BODY(deny_errno_order, tc)
{
	struct dqt_ctl c;
	struct steps s;
	struct sres r, want;
	uint64_t pass, deny;
	int i;

	wd_init();
	mkdirs(at("dn"));
	mkfile(at("dn/f"));
	memset(&s, 0, sizeof(s));
	step(&s, K_STAT, at("dn/missing"), 0);
	step(&s, K_OPEN, at("dn/new"), O_WRONLY | O_CREAT);
	step(&s, K_STAT, at("dn/f"), 0);
	step(&s, K_ACCESS, at("dn/f"), 0);
	dqt_init(&c);
	/* The controller's own EACCES: the oracle. */
	dqt_resolve_fail(&c, "/dn/", EACCES);
	run_steps(&c, &s, &want);
	dqt_resolve_fail(&c, "", 0);
	ATF_CHECK_EQ(4, nresolves(&c));
	(void)rule_ok(c.q, -1, at("dn"), DQ_STANDING_F_SUBTREE |
	    DQ_STANDING_F_OPEN_WRITE, OP(STAT) | OP(OPEN) | OP(ACCESS),
	    DQ_STANDING_ERRNO, EACCES);
	run_steps(&c, &s, &r);
	for (i = 0; i < 4; i++) {
		CHECK_RR(&r, i, EACCES);
		CHECK_RR(&r, i, want.r[i].err);
	}
	ATF_CHECK_EQ(4, nresolves(&c));
	ATF_CHECK_EQ(-1, access(at("dn/new"), F_OK));
	stats2(&c, &pass, &deny);
	ATF_CHECK_EQ(0, pass);
	ATF_CHECK_EQ_MSG(4, deny, "ds2_standing_deny %ju", (uintmax_t)deny);
	dqt_fini(&c);
}

DQ_TC(dotdot_posts);
ATF_TC_BODY(dotdot_posts, tc)
{
	struct dqt_ctl c;
	struct steps s;
	struct sres r;
	char p[2][PATH_MAX];

	wd_init();
	mkdirs(at("dd"));
	mkfile(at("dd/x"));
	snprintf(p[0], sizeof(p[0]), "%s/dd/../dd/x", wd);
	snprintf(p[1], sizeof(p[1]), "%s/dd/x/..", wd);
	memset(&s, 0, sizeof(s));
	step(&s, K_STAT, p[0], 0);
	step(&s, K_STAT, p[1], 0);
	step(&s, K_STAT, at("dd/x"), 0);
	dqt_init(&c);
	(void)rule_ok(c.q, -1, "/", DQ_STANDING_F_SUBTREE, OP(STAT),
	    DQ_STANDING_PASS, 0);
	run_steps(&c, &s, &r);
	CHECK_RR(&r, 0, 0);
	CHECK_RR(&r, 1, ENOTDIR);
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_STAT, p[0]));
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_STAT, p[1]));
	ATF_CHECK_EQ(0, nposted(&c, DQ_ROP_STAT, at("dd/x")));
	dqt_fini(&c);
}

/*
 * A covered name that is a symbolic link out of the rule's tree: the
 * re-consultation of the target is matched again, not covered, posted,
 * and the controller's EACCES is the answer.
 */
DQ_TC(symlink_out_asks);
ATF_TC_BODY(symlink_out_asks, tc)
{
	struct dqt_resolve_seen rs;
	struct dqt_ctl c;
	struct steps s;
	struct sres r;
	int i;

	wd_init();
	mkdirs(at("so"));
	ATF_REQUIRE_EQ(0, symlink("/etc/master.passwd", at("so/l")));
	memset(&s, 0, sizeof(s));
	step(&s, K_STAT, at("so/l"), 0);
	dqt_init(&c);
	dqt_resolve_fail(&c, "master.passwd", EACCES);
	(void)rule_ok(c.q, -1, at("so"), DQ_STANDING_F_SUBTREE, OP(STAT),
	    DQ_STANDING_PASS, 0);
	run_steps(&c, &s, &r);
	CHECK_RR(&r, 0, EACCES);
	ATF_CHECK_EQ(0, nposted(&c, DQ_ROP_STAT, at("so/l")));
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_STAT, "/etc/master.passwd"));
	i = dqt_find_resolve(&c, "master.passwd", DQ_ROP_STAT, 0);
	ATF_REQUIRE(i != -1);
	dqt_resolve_at(&c, i, &rs);
	ATF_CHECK_EQ(DQ_START_REAL_ROOT, rs.start_kind);
	ATF_CHECK((rs.rflags & DQ_RF_SYMLINK_RESTART) != 0);
	dqt_fini(&c);
}

/*
 * The root qualifies every rule: after chroot(2) the old root's rules no
 * longer match (the old name posts), and a rule on the new root does.
 */
DQ_TC(chroot_root_qualifier);
ATF_TC_BODY(chroot_root_qualifier, tc)
{
	struct dqt_ctl c;
	struct steps s;
	struct sres r;
	int dfd;

	wd_init();
	mkdirs(at("cr"));
	mkfile(at("cr/f"));
	memset(&s, 0, sizeof(s));
	step(&s, K_STAT, at("cr/f"), 0);
	step(&s, K_CHROOT, at("cr"), 0);
	step(&s, K_STAT, "/f", 0);
	step(&s, K_STAT, at("cr/f"), 0);
	dqt_init(&c);
	(void)rule_ok(c.q, -1, at("cr"), DQ_STANDING_F_SUBTREE, OP(STAT),
	    DQ_STANDING_PASS, 0);
	dfd = open(at("cr"), O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(dfd >= 0);
	(void)rule_ok(c.q, dfd, "/f", 0, OP(STAT), DQ_STANDING_PASS, 0);
	(void)close(dfd);
	run_steps(&c, &s, &r);
	CHECK_RR(&r, 0, 0);
	CHECK_RR(&r, 1, 0);
	CHECK_RR(&r, 2, 0);
	CHECK_RR(&r, 3, ENOENT);
	/* Before the chroot covered, after it posted (and absent). */
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_STAT, at("cr/f")));
	ATF_CHECK_EQ(0, nposted(&c, DQ_ROP_STAT, "/f"));
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_CHROOT, at("cr")));
	dqt_fini(&c);
}

/*
 * dq_standing_add_defaults() (dq-supervision-follows-responsibility.md G9,
 * R-8; SR-W SR-P7, standing-rules-write-only-and-destinations.md): under
 * the process's root, SwitchBoard's install folders refuse with EACCES
 * every write-class lookup: the eight single-path operations FK2 covered,
 * write and creating opens, renames and links into and out of them,
 * extattr and ACL writes, and a relative name in them (Q-W1); a read open,
 * a stat and an extattr read post as before (+), and so does a write
 * elsewhere.  A process chrooted into the work directory, the rules' root,
 * stands for one whose root is the host's.  All or nothing: with a
 * conflicting rule on the second folder the call fails EEXIST and leaves
 * no rule of its own; *setp reports the full set.
 */
DQ_TC(defaults_install_folders);
ATF_TC_BODY(defaults_install_folders, tc)
{
	static const struct {
		uint32_t	 op;
		const char	*path;
	} refused[] = {
		{ DQ_ROP_MKDIR, DQ_STANDING_SB_APPS "/new.cap" },
		{ DQ_ROP_UNLINK, DQ_STANDING_SB_SYSTEM "/b.cap/f" },
		{ DQ_ROP_RMDIR, DQ_STANDING_SB_SYSTEM "/b.cap" },
		{ DQ_ROP_SYMLINK, DQ_STANDING_SB_APPS "/l" },
		{ DQ_ROP_SETATTR, DQ_STANDING_SB_SYSTEM "/b.cap/f" },
		{ DQ_ROP_TRUNCATE, DQ_STANDING_SB_SYSTEM "/b.cap/f" },
		{ DQ_ROP_MKFIFO, DQ_STANDING_SB_APPS "/fifo" },
		{ DQ_ROP_MKNOD, DQ_STANDING_SB_APPS "/node" },
		{ DQ_ROP_OPEN, DQ_STANDING_SB_APPS "/x" },
		{ DQ_ROP_RENAME, DQ_STANDING_SB_SYSTEM "/b.cap" },
		{ DQ_ROP_LINK, DQ_STANDING_SB_SYSTEM "/b.cap/f" },
		{ DQ_ROP_ACL, DQ_STANDING_SB_SYSTEM "/b.cap/f" },
		{ DQ_ROP_MKDIR, "rel.cap" },
	};
	uint64_t ids[DQ_STANDING_DEFAULTS], other, pass, deny;
	struct dqt_ctl c;
	struct steps s;
	struct sres r;
	struct stat st;
	uint32_t set;
	size_t i;
	int dfd;

	wd_init();
	mkdirs(at("Capabilities"));
	mkdirs(at("Capabilities/System"));
	mkdirs(at("Capabilities/System/b.cap"));
	mkfile(at("Capabilities/System/b.cap/f"));
	ATF_REQUIRE(truncate(at("Capabilities/System/b.cap/f"), 5) == 0);
	mkdirs(at("Capabilities/Apps"));
	mkdirs(at("elsewhere"));
	mkdirs(at("elsewhere/e.cap"));
	mkfile(at("elsewhere/g"));
	memset(&s, 0, sizeof(s));
	step(&s, K_CHROOT, wd, 0);					/* 0 */
	step(&s, K_STAT, DQ_STANDING_SB_SYSTEM "/b.cap/f", 0);		/* 1 */
	step(&s, K_OPEN, DQ_STANDING_SB_SYSTEM "/b.cap/f", O_RDONLY);	/* 2 */
	step(&s, K_XGET, DQ_STANDING_SB_SYSTEM "/b.cap/f", 0);		/* 3 */
	/* 4-11: FK2's eight operations, each refused. */
	step(&s, K_MKDIR, DQ_STANDING_SB_APPS "/new.cap", 0);
	step(&s, K_UNLINK, DQ_STANDING_SB_SYSTEM "/b.cap/f", 0);
	step(&s, K_RMDIR, DQ_STANDING_SB_SYSTEM "/b.cap", 0);
	step(&s, K_SYMLINK, DQ_STANDING_SB_APPS "/l", 0);
	step(&s, K_CHMOD, DQ_STANDING_SB_SYSTEM "/b.cap/f", 0);
	step(&s, K_TRUNCATE, DQ_STANDING_SB_SYSTEM "/b.cap/f", 0);
	step(&s, K_MKFIFO, DQ_STANDING_SB_APPS "/fifo", 0);
	step(&s, K_MKNOD, DQ_STANDING_SB_APPS "/node", 0);
	/* 12-19: SR-W's, each refused. */
	step(&s, K_OPEN, DQ_STANDING_SB_APPS "/x", O_WRONLY | O_CREAT);
	step(&s, K_OPEN, DQ_STANDING_SB_SYSTEM "/b.cap/f", O_RDONLY | O_CREAT);
	step2(&s, K_RENAME, "/elsewhere/e.cap", DQ_STANDING_SB_APPS "/e.cap");
	step2(&s, K_RENAME, DQ_STANDING_SB_SYSTEM "/b.cap", "/elsewhere/b2");
	step2(&s, K_LINK, "/elsewhere/g", DQ_STANDING_SB_APPS "/g");
	step2(&s, K_LINK, DQ_STANDING_SB_SYSTEM "/b.cap/f", "/elsewhere/f2");
	step(&s, K_XSET, DQ_STANDING_SB_SYSTEM "/b.cap/f", 0);
	step(&s, K_ASET, DQ_STANDING_SB_SYSTEM "/b.cap/f", 0);
	/* 20: a write elsewhere posts. */
	step(&s, K_MKDIR, "/elsewhere/d", 0);
	/* 21-22: a relative name in a folder is refused (Q-W1). */
	step(&s, K_CHDIR, DQ_STANDING_SB_APPS, 0);
	step(&s, K_MKDIR, "rel.cap", 0);
	dqt_init(&c);
	dfd = open(wd, O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(dfd >= 0);
	/* All or nothing: a rule of its own on Apps makes the call fail. */
	other = rule_ok(c.q, dfd, DQ_STANDING_SB_APPS, DQ_STANDING_F_SUBTREE,
	    OP(MKDIR), DQ_STANDING_ASK, 0);
	ATF_CHECK_ERRNO(EEXIST, dq_standing_add_defaults(c.q, dfd, ids,
	    NULL) == -1);
	ATF_REQUIRE_EQ(0, dq_standing_del(c.q, other));
	/* No rule of the failed call is left: this one would be EEXIST. */
	memset(ids, 0, sizeof(ids));
	set = 0;
	ATF_REQUIRE_EQ_MSG(0, dq_standing_add_defaults(c.q, dfd, ids, &set),
	    "dq_standing_add_defaults: %s", strerror(errno));
	ATF_CHECK(ids[0] != 0 && ids[1] != 0 && ids[0] != ids[1]);
	ATF_CHECK_EQ_MSG((uint32_t)DQ_STANDING_DEFAULTS_FULL, set,
	    "the set installed: %u", set);
	(void)close(dfd);
	run_steps(&c, &s, &r);
	for (i = 0; i <= 2; i++)
		CHECK_RR(&r, i, 0);
	for (i = 4; i <= 19; i++)
		CHECK_RR(&r, i, EACCES);
	CHECK_RR(&r, 20, 0);
	CHECK_RR(&r, 21, 0);
	CHECK_RR(&r, 22, EACCES);
	/* (+) the reads, and the write elsewhere. */
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_STAT,
	    DQ_STANDING_SB_SYSTEM "/b.cap/f"));
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_OPEN,
	    DQ_STANDING_SB_SYSTEM "/b.cap/f"));
	/* The extattr read only: the write was refused unposted. */
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_XATTR,
	    DQ_STANDING_SB_SYSTEM "/b.cap/f"));
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_MKDIR, "/elsewhere/d"));
	/*
	 * The refused ones did not post (a rename or link into a folder is
	 * posted with its source and refused after its destination's lookup:
	 * twopath_sides), and changed nothing.
	 */
	for (i = 0; i < nitems(refused); i++)
		ATF_CHECK_EQ_MSG(0, nposted(&c, refused[i].op,
		    refused[i].path), "op %u %s posted", refused[i].op,
		    refused[i].path);
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_RENAME, "/elsewhere/e.cap"));
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_LINK, "/elsewhere/g"));
	ATF_CHECK_EQ(0, stat(at("Capabilities/System/b.cap/f"), &st));
	ATF_CHECK_EQ(5, st.st_size);
	ATF_CHECK_EQ(1, st.st_nlink);
	ATF_CHECK_EQ(-1, access(at("Capabilities/Apps/new.cap"), F_OK));
	ATF_CHECK_EQ(-1, access(at("Capabilities/Apps/l"), F_OK));
	ATF_CHECK_EQ(-1, access(at("Capabilities/Apps/fifo"), F_OK));
	ATF_CHECK_EQ(-1, access(at("Capabilities/Apps/node"), F_OK));
	ATF_CHECK_EQ(-1, access(at("Capabilities/Apps/x"), F_OK));
	ATF_CHECK_EQ(-1, access(at("Capabilities/Apps/e.cap"), F_OK));
	ATF_CHECK_EQ(-1, access(at("Capabilities/Apps/g"), F_OK));
	ATF_CHECK_EQ(-1, access(at("Capabilities/Apps/rel.cap"), F_OK));
	ATF_CHECK_EQ(0, access(at("elsewhere/e.cap"), F_OK));
	ATF_CHECK_EQ(-1, access(at("elsewhere/b2"), F_OK));
	ATF_CHECK_EQ(-1, access(at("elsewhere/f2"), F_OK));
	stats2(&c, &pass, &deny);
	ATF_CHECK_EQ_MSG(17, deny, "ds2_standing_deny %ju", (uintmax_t)deny);
	dqt_fini(&c);
}

/*
 * A jailed process: a rule on the jail's root covers its absolute names;
 * its relative names post, as everywhere (Q16).
 */
#define	JAIL_NAME	"dq_standing_jail"

struct jres {
	struct dqt_rr	 r[4];
};

static void
jail_child(int go, int rep)
{
	struct jres res;
	struct stat st;
	char b;

	memset(&res, 0, sizeof(res));
	/* Jailed: the parent attaches only now (an attached process cannot
	   enter a jail). */
	b = 'j';
	if (write(rep, &b, 1) != 1 || read(go, &b, 1) != 1)
		_exit(9);
	DQT_RR(res.r[0], stat("/f", &st));
	DQT_RR(res.r[1], stat("f", &st));
	DQT_RR(res.r[2], stat("/g", &st));
	(void)write(rep, &res, sizeof(res));
	_exit(0);
}

DQ_TC_CLEANUP(jail_root);
ATF_TC_BODY(jail_root, tc)
{
	struct dqt_ctl c;
	struct jres res;
	pid_t pid;
	int dfd, go[2], gofd, jid, pd, rep[2], repfd, status;
	char b;

	wd_init();
	mkdirs(at("jr"));
	mkfile(at("jr/f"));
	mkfile(at("jr/g"));
	jid = jail_setv(JAIL_CREATE, "path", at("jr"), "name", JAIL_NAME,
	    "persist", "true", NULL);
	ATF_REQUIRE_MSG(jid != -1, "jail_setv: %s", jail_errmsg);
	dqt_init(&c);
	dfd = open(at("jr"), O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(dfd >= 0);
	(void)rule_ok(c.q, dfd, "/f", 0, OP(STAT), DQ_STANDING_PASS, 0);
	/* The same name under the global root is another rule. */
	(void)rule_ok(c.q, -1, "/g", 0, OP(STAT), DQ_STANDING_PASS, 0);
	(void)close(dfd);
	ATF_REQUIRE_EQ(0, pipe(go));
	ATF_REQUIRE_EQ(0, pipe(rep));
	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		/*
		 * No directory descriptor inherited from the runner:
		 * jail_attach refuses a process holding one.
		 */
		gofd = fcntl(go[0], F_DUPFD, 100);
		repfd = fcntl(rep[1], F_DUPFD, 100);
		if (gofd == -1 || repfd == -1 || dup2(gofd, 3) == -1 ||
		    dup2(repfd, 4) == -1)
			_exit(6);
		closefrom(5);
		if (jail_attach(jid) != 0)
			_exit(5);
		jail_child(3, 4);
	}
	(void)close(go[0]);
	(void)close(rep[1]);
	ATF_REQUIRE_EQ_MSG(1, read(rep[0], &b, 1), "the child did not enter "
	    "the jail");
	ATF_REQUIRE_MSG(dq_attach(c.q, pd) == 0, "attach: %s",
	    strerror(errno));
	ATF_REQUIRE_EQ(1, write(go[1], "g", 1));
	memset(&res, 0, sizeof(res));
	(void)close(go[1]);
	go[1] = -1;
	(void)dqt_read_full(rep[0], &res, sizeof(res));
	ATF_REQUIRE_EQ(0, pdwait(pd, &status, WEXITED, NULL, NULL));
	dqt_require_exit0(status, "jailed child");
	CHECK_RR(&res, 0, 0);
	CHECK_RR(&res, 1, 0);
	CHECK_RR(&res, 2, 0);
	ATF_CHECK_EQ(0, nposted(&c, DQ_ROP_STAT, "/f"));
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_STAT, "f"));
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_STAT, "/g"));
	(void)close(rep[0]);
	(void)close(pd);
	dqt_fini(&c);
}
ATF_TC_CLEANUP(jail_root, tc)
{
	int jid;

	jid = jail_getid(JAIL_NAME);
	if (jid != -1)
		(void)jail_remove(jid);
}

/*
 * Served starts and served roots are never decided by a rule: a "/" PASS
 * of every operation still posts them.  The same process's real absolute
 * names are covered.
 */
struct served_arg {
	int		 sroot;
};

static void
c_served_start(void *arg, void *out)
{
	struct served_arg *a = arg;
	struct jres *r = out;
	struct stat st;

	DQT_RR(r->r[0], fstatat(a->sroot, "a", &st, 0));
	DQT_RR(r->r[1], stat("/etc", &st));
}

static void
c_served_root(void *arg __unused, void *out)
{
	struct jres *r = out;
	struct stat st;

	DQT_RR(r->r[0], stat("/a", &st));
}

static int
tree_count(struct dqt_tree *s, uint32_t op, const char *path)
{
	int i, n;

	n = 0;
	pthread_mutex_lock(&s->mtx);
	for (i = 0; i < s->nev; i++)
		if (s->ev[i].op == op && strcmp(s->ev[i].path, path) == 0)
			n++;
	pthread_mutex_unlock(&s->mtx);
	return (n);
}

DQ_TC(served_start_posts);
ATF_TC_BODY(served_start_posts, tc)
{
	struct dqt_tree s;
	struct served_arg a;
	struct jres r;
	struct dq_stats2 st;
	int status;

	dqt_tree_make("t");
	dqt_tree_start(&s, "t", 0);
	(void)rule_ok(s.q, -1, "/", DQ_STANDING_F_SUBTREE |
	    DQ_STANDING_F_OPEN_WRITE, DQ_STANDING_OPS_ALL, DQ_STANDING_PASS, 0);
	a.sroot = s.sroot;
	memset(&r, 0, sizeof(r));
	status = dqt_tree_child_ex(&s, -1, -1, true, false, c_served_start,
	    &a, &r, sizeof(r));
	dqt_require_exit0(status, "child");
	CHECK_RR(&r, 0, 0);
	CHECK_RR(&r, 1, 0);
	ATF_CHECK_EQ(1, tree_count(&s, DQ_ROP_STAT, "a"));
	ATF_CHECK_EQ(0, tree_count(&s, DQ_ROP_STAT, "/etc"));
	ATF_REQUIRE_EQ(0, dq_get_stats2(s.q, &st));
	ATF_CHECK(st.ds2_standing_pass >= 1);
	dqt_tree_stop(&s);
}

DQ_TC(served_root_posts);
ATF_TC_BODY(served_root_posts, tc)
{
	struct dqt_tree s;
	struct jres r;
	int status;

	dqt_tree_make("t");
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT);
	(void)rule_ok(s.q, -1, "/", DQ_STANDING_F_SUBTREE |
	    DQ_STANDING_F_OPEN_WRITE, DQ_STANDING_OPS_ALL, DQ_STANDING_PASS, 0);
	memset(&r, 0, sizeof(r));
	status = dqt_tree_child(&s, s.sroot, s.sroot, c_served_root, NULL, &r,
	    sizeof(r));
	dqt_require_exit0(status, "child");
	CHECK_RR(&r, 0, 0);
	ATF_CHECK_EQ(1, tree_count(&s, DQ_ROP_STAT, "/a"));
	dqt_tree_stop(&s);
}

/*
 * The Linux ABI (dq_standing_linux, a freestanding Linux program): under
 * an ABI root (compat.linux.emul_path names a directory) no rule decides,
 * a "/" PASS rule notwithstanding; without one the program's lookups are
 * native ones, and only RINROOT (openat2 RESOLVE_IN_ROOT, whose
 * "absolute" name is relative to its descriptor) still posts.
 */
#define	LINUX_FD	9

static void
c_linux(void *arg, void *out)
{
	const char *dir = arg;
	struct jres *r = out;
	char *const argv[] = { __DECONST(char *, "dq_standing_linux"), NULL };
	char *const envp[] = { NULL };
	pid_t pid;
	int fd, status;

	DQT_RR(r->r[0], open(dir, O_RDONLY | O_DIRECTORY));
	fd = (int)r->r[0].rv;
	if (fd < 0)
		return;
	pid = fork();
	if (pid == 0) {
		if (dup2(fd, LINUX_FD) != LINUX_FD)
			_exit(126);
		execve("./dq_standing_linux", argv, envp);
		_exit(127);
	}
	r->r[1].rv = pid < 0 || waitpid(pid, &status, 0) != pid ||
	    !WIFEXITED(status) ? -1 : WEXITSTATUS(status);
	(void)close(fd);
}

static void
linux_setup(const atf_tc_t *tc, struct dqt_ctl *c, const char *emul)
{

	dqt_copy_helper(tc, "dq_standing_linux", "dq_standing_linux");
	wd_init();
	mkdirs(at("lx"));
	mkfile(at("lx/rin-f"));
	dqt_sysctl_save("compat.linux.emul_path");
	ATF_REQUIRE_MSG(sysctlbyname("compat.linux.emul_path", NULL, NULL,
	    emul, strlen(emul) + 1) == 0, "compat.linux.emul_path: %s",
	    strerror(errno));
	dqt_init(c);
	(void)rule_ok(c->q, -1, "/", DQ_STANDING_F_SUBTREE,
	    DQ_STANDING_OPS_READ, DQ_STANDING_PASS, 0);
}

static int
nposted_rflag(struct dqt_ctl *c, uint32_t op, const char *path,
    uint32_t rflag)
{
	int i, n;

	n = 0;
	dqt_lock(c);
	for (i = 0; i < c->nrs; i++)
		if (c->rs[i].op == op && strcmp(c->rs[i].path, path) == 0 &&
		    (c->rs[i].rflags & rflag) == rflag)
			n++;
	dqt_unlock(c);
	return (n);
}

ATF_TC_WITH_CLEANUP(rinroot_posts);
ATF_TC_HEAD(rinroot_posts, tc)
{
	atf_tc_set_md_var(tc, "require.arch", "amd64");
	atf_tc_set_md_var(tc, "require.kmods", "linux64");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(rinroot_posts, tc)
{
	struct dqt_ctl c;
	struct jres r;

	linux_setup(tc, &c, "/nonexistent-dq-standing");
	memset(&r, 0, sizeof(r));
	dqt_attach_run(&c, c_linux, __DECONST(char *, at("lx")), &r,
	    sizeof(r));
	CHECK_RR(&r, 0, 0);
	ATF_CHECK_EQ_MSG(0, r.r[1].rv, "dq_standing_linux: status %ld",
	    r.r[1].rv);
	/* A native-like Linux process: its absolute stat is covered... */
	ATF_CHECK_EQ(0, nposted(&c, DQ_ROP_STAT, "/etc"));
	/* ...and its RINROOT open, matching "/" by text, posts. */
	ATF_CHECK_EQ(1, nposted_rflag(&c, DQ_ROP_OPEN, "/rin-f",
	    DQ_RF_RINROOT));
	dqt_fini(&c);
}
ATF_TC_CLEANUP(rinroot_posts, tc)
{

	(void)dqt_sysctl_restore("compat.linux.emul_path");
}

ATF_TC_WITH_CLEANUP(linux_abi_posts);
ATF_TC_HEAD(linux_abi_posts, tc)
{
	atf_tc_set_md_var(tc, "require.arch", "amd64");
	atf_tc_set_md_var(tc, "require.kmods", "linux64");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(linux_abi_posts, tc)
{
	struct dqt_ctl c;
	struct jres r;
	char emul[PATH_MAX];

	ATF_REQUIRE(realpath(".", emul) != NULL);
	strlcat(emul, "/emul", sizeof(emul));
	ATF_REQUIRE_EQ(0, mkdir(emul, 0755));
	linux_setup(tc, &c, emul);
	memset(&r, 0, sizeof(r));
	dqt_attach_run(&c, c_linux, __DECONST(char *, at("lx")), &r,
	    sizeof(r));
	CHECK_RR(&r, 0, 0);
	ATF_CHECK_EQ_MSG(0, r.r[1].rv, "dq_standing_linux: status %ld",
	    r.r[1].rv);
	ATF_CHECK(nposted(&c, DQ_ROP_STAT, "/etc") >= 1);
	ATF_CHECK(nposted_rflag(&c, DQ_ROP_OPEN, "/rin-f",
	    DQ_RF_RINROOT) >= 1);
	dqt_fini(&c);
}
ATF_TC_CLEANUP(linux_abi_posts, tc)
{

	(void)dqt_sysctl_restore("compat.linux.emul_path");
}

/*
 * An exact EXEC_INTERP rule for the run-time linker: a dynamic image's
 * interpreter lookup (class 3) posts nothing; without the rule it posts.
 */
static void
c_exec(void *arg __unused, void *out)
{
	struct jres *r = out;
	pid_t pid;
	int status;

	pid = fork();
	if (pid == 0) {
		execl("/bin/test", "test", "-d", "/", (char *)NULL);
		_exit(127);
	}
	r->r[0].rv = pid < 0 || waitpid(pid, &status, 0) != pid ||
	    !WIFEXITED(status) ? -1 : WEXITSTATUS(status);
}

DQ_TC(exec_interp_exact);
ATF_TC_BODY(exec_interp_exact, tc)
{
	struct dqt_ctl c;
	struct jres r;
	uint64_t pass, deny;
	int n;

	dqt_init(&c);
	memset(&r, 0, sizeof(r));
	dqt_attach_run(&c, c_exec, NULL, &r, sizeof(r));
	ATF_CHECK_EQ(0, r.r[0].rv);
	n = nposted(&c, DQ_ROP_EXEC_INTERP, "/libexec/ld-elf.so.1");
	ATF_REQUIRE_EQ_MSG(1, n, "%d interpreter events unattached", n);
	(void)rule_ok(c.q, -1, "/libexec/ld-elf.so.1", 0, OP(EXEC_INTERP),
	    DQ_STANDING_PASS, 0);
	memset(&r, 0, sizeof(r));
	dqt_attach_run(&c, c_exec, NULL, &r, sizeof(r));
	ATF_CHECK_EQ(0, r.r[0].rv);
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_EXEC_INTERP,
	    "/libexec/ld-elf.so.1"));
	ATF_CHECK_EQ(2, nposted(&c, DQ_ROP_EXEC, "/bin/test"));
	stats2(&c, &pass, &deny);
	ATF_CHECK_EQ(1, pass);
	dqt_fini(&c);
}

/*
 * Review M1: the interpreter lookup (class 3) is not consulted again at
 * symbolic links (dqres_namei_symlink), so a subtree rule naming
 * EXEC_INTERP would pass a link out of its tree.  A #! script in a tree
 * whose interpreter is a link out of it: under a subtree rule of every
 * operation a subtree may name the script's exec posts nothing, its
 * interpreter lookup still posts and its answer decides the exec; a
 * subtree rule naming EXEC_INTERP is EINVAL and changes nothing.
 */
#define	INTERP_ENOENT	66

static void
c_exec_script(void *arg, void *out)
{
	const char *path = arg;
	struct jres *r = out;
	pid_t pid;
	int status;

	pid = fork();
	if (pid == 0) {
		execl(path, path, (char *)NULL);
		_exit(errno == ENOENT ? INTERP_ENOENT : 127);
	}
	r->r[0].rv = pid < 0 || waitpid(pid, &status, 0) != pid ||
	    !WIFEXITED(status) ? -1 : WEXITSTATUS(status);
}

DQ_TC(exec_interp_subtree_link);
ATF_TC_BODY(exec_interp_subtree_link, tc)
{
	struct dqt_ctl c;
	struct jres r;
	char script[PATH_MAX], interp[PATH_MAX];
	int fd;

	wd_init();
	mkdirs(at("il"));
	strlcpy(interp, at("il/l"), sizeof(interp));
	strlcpy(script, at("il/s"), sizeof(script));
	ATF_REQUIRE_EQ(0, symlink("/bin/sh", interp));
	fd = open(script, O_CREAT | O_WRONLY | O_TRUNC, 0755);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(dprintf(fd, "#!%s\nexit 0\n", interp) > 0);
	(void)close(fd);
	dqt_init(&c);
	(void)rule_ok(c.q, -1, at("il"), DQ_STANDING_F_SUBTREE |
	    DQ_STANDING_F_OPEN_WRITE, DQ_STANDING_OPS_ALL, DQ_STANDING_PASS, 0);
	memset(&r, 0, sizeof(r));
	dqt_attach_run(&c, c_exec_script, script, &r, sizeof(r));
	ATF_CHECK_EQ(0, r.r[0].rv);
	ATF_CHECK_EQ(0, nposted(&c, DQ_ROP_EXEC, script));
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_EXEC_INTERP, interp));
	/* The controller's answer to the interpreter decides the exec. */
	dqt_resolve_fail(&c, "il/l", ENOENT);
	memset(&r, 0, sizeof(r));
	dqt_attach_run(&c, c_exec_script, script, &r, sizeof(r));
	ATF_CHECK_EQ(INTERP_ENOENT, r.r[0].rv);
	ATF_CHECK_EQ(2, nposted(&c, DQ_ROP_EXEC_INTERP, interp));
	/* A subtree rule naming EXEC_INTERP is refused, not installed. */
	ATF_REQUIRE_EQ(0, dq_standing_flush(c.q));
	DQT_CHECK_REFUSED(dq_standing_add(c.q, -1, at("il"),
	    DQ_STANDING_F_SUBTREE, OP(EXEC) | OP(EXEC_INTERP),
	    DQ_STANDING_PASS, 0, NULL), EINVAL);
	memset(&r, 0, sizeof(r));
	dqt_attach_run(&c, c_exec_script, script, &r, sizeof(r));
	ATF_CHECK_EQ(INTERP_ENOENT, r.r[0].rv);
	ATF_CHECK_EQ(3, nposted(&c, DQ_ROP_EXEC_INTERP, interp));
	dqt_fini(&c);
}

/*
 * Rules apply to the attached process's descendants, across fork and
 * exec: test(1) in a grandchild stats a covered name with no event.
 */
static void
c_fork_exec(void *arg, void *out)
{
	const char *path = arg;
	struct jres *r = out;
	pid_t pid;
	int status;

	pid = fork();
	if (pid == 0) {
		execl("/bin/test", "test", "-f", path, (char *)NULL);
		_exit(127);
	}
	r->r[0].rv = pid < 0 || waitpid(pid, &status, 0) != pid ||
	    !WIFEXITED(status) ? -1 : WEXITSTATUS(status);
}

DQ_TC(fork_exec_inherit);
ATF_TC_BODY(fork_exec_inherit, tc)
{
	struct dqt_ctl c;
	struct jres r;
	uint64_t pass, deny;

	wd_init();
	mkdirs(at("fe"));
	mkfile(at("fe/f"));
	dqt_init(&c);
	(void)rule_ok(c.q, -1, at("fe"), DQ_STANDING_F_SUBTREE, OP(STAT) |
	    OP(ACCESS), DQ_STANDING_PASS, 0);
	memset(&r, 0, sizeof(r));
	dqt_attach_run(&c, c_fork_exec, __DECONST(char *, at("fe/f")), &r,
	    sizeof(r));
	ATF_CHECK_EQ(0, r.r[0].rv);
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_EXEC, "/bin/test"));
	ATF_CHECK_EQ(0, nposted(&c, 0, at("fe/f")));
	stats2(&c, &pass, &deny);
	ATF_CHECK(pass >= 1);
	dqt_fini(&c);
}

/*
 * The controller's death ends its rules: a covered lookup afterwards fails
 * closed with EIO, as every lookup of an attached process does.
 */
struct death_sync {
	struct dqt_sync	 sy;
	char		 path[PATH_MAX];
};

static void
c_covered_twice(void *arg, void *out)
{
	struct death_sync *d = arg;
	struct jres *r = out;
	struct stat st;

	DQT_RR(r->r[0], stat(d->path, &st));
	dqt_sync_post(d->sy.toparent[1]);
	if (!dqt_sync_wait(d->sy.tochild[0], 30000))
		_exit(8);
	DQT_RR(r->r[1], stat(d->path, &st));
}

DQ_TC(controller_death_fails_closed);
ATF_TC_BODY(controller_death_fails_closed, tc)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct death_sync d;
	struct jres r;

	wd_init();
	mkfile(at("cd"));
	strlcpy(d.path, at("cd"), sizeof(d.path));
	dqt_sync_init(&d.sy);
	dqt_init(&c);
	(void)rule_ok(c.q, -1, d.path, 0, OP(STAT), DQ_STANDING_PASS, 0);
	dqt_attach_spawn(&c, &ch, c_covered_twice, &d);
	ATF_REQUIRE(dqt_sync_wait(d.sy.toparent[0], 30000));
	dqt_close_queue(&c);
	dqt_sync_post(d.sy.tochild[1]);
	memset(&r, 0, sizeof(r));
	dqt_attach_collect(&ch, &r, sizeof(r));
	CHECK_RR(&r, 0, 0);
	CHECK_RR(&r, 1, EIO);
	dqt_fini(&c);
}

/* A deleted rule decides nothing: the next lookup posts. */
DQ_TC(del_then_posts);
ATF_TC_BODY(del_then_posts, tc)
{
	struct dqt_ctl c;
	struct steps s;
	struct sres r;
	uint64_t id;

	wd_init();
	mkfile(at("dp"));
	memset(&s, 0, sizeof(s));
	step(&s, K_STAT, at("dp"), 0);
	dqt_init(&c);
	id = rule_ok(c.q, -1, at("dp"), 0, OP(STAT), DQ_STANDING_PASS, 0);
	run_steps(&c, &s, &r);
	CHECK_RR(&r, 0, 0);
	ATF_CHECK_EQ(0, nposted(&c, DQ_ROP_STAT, at("dp")));
	ATF_REQUIRE_EQ(0, dq_standing_del(c.q, id));
	run_steps(&c, &s, &r);
	CHECK_RR(&r, 0, 0);
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_STAT, at("dp")));
	(void)rule_ok(c.q, -1, at("dp"), 0, OP(STAT), DQ_STANDING_PASS, 0);
	ATF_REQUIRE_EQ(0, dq_standing_flush(c.q));
	run_steps(&c, &s, &r);
	ATF_CHECK_EQ(2, nposted(&c, DQ_ROP_STAT, at("dp")));
	dqt_fini(&c);
}

/*
 * Eight threads stat a name while the controller adds the rule covering it
 * and removes it again 10000 times, by DEL or by FLUSH: no panic or
 * lock-order report, every lookup either covered or posted, never both or
 * neither, and none fails.
 */
#define	STRESS_THREADS	8
#define	STRESS_LOOKUPS	1500
#define	STRESS_CHANGES	10000

struct stress {
	char		 path[PATH_MAX];
	int		 fails;
};

static void *
stress_thread(void *arg)
{
	struct stress *s = arg;
	struct stat st;
	int i;

	for (i = 0; i < STRESS_LOOKUPS; i++)
		if (stat(s->path, &st) != 0)
			__atomic_add_fetch(&s->fails, 1, __ATOMIC_RELAXED);
	return (NULL);
}

static void
c_stress(void *arg, void *out)
{
	struct stress *s = arg;
	struct jres *r = out;
	pthread_t thr[STRESS_THREADS];
	int i;

	for (i = 0; i < STRESS_THREADS; i++)
		if (pthread_create(&thr[i], NULL, stress_thread, s) != 0)
			_exit(7);
	for (i = 0; i < STRESS_THREADS; i++)
		(void)pthread_join(thr[i], NULL);
	r->r[0].rv = s->fails;
}

static void
stress_changes(bool flush)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct stress s;
	struct jres r;
	struct dq_stats2 st;
	uint64_t id;
	int i;

	wd_init();
	mkfile(at("st"));
	memset(&s, 0, sizeof(s));
	strlcpy(s.path, at("st"), sizeof(s.path));
	dqt_init(&c);
	dqt_attach_spawn(&c, &ch, c_stress, &s);
	for (i = 0; i < STRESS_CHANGES; i++) {
		id = rule_ok(c.q, -1, s.path, 0, OP(STAT), DQ_STANDING_PASS, 0);
		if (flush)
			ATF_REQUIRE_EQ(0, dq_standing_flush(c.q));
		else
			ATF_REQUIRE_EQ(0, dq_standing_del(c.q, id));
	}
	/* Some lookups also run while the rule stays. */
	(void)rule_ok(c.q, -1, s.path, 0, OP(STAT), DQ_STANDING_PASS, 0);
	memset(&r, 0, sizeof(r));
	dqt_attach_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ_MSG(0, r.r[0].rv, "%ld lookups failed", r.r[0].rv);
	dqt_stats2(&c, &st);
	ATF_CHECK_EQ_MSG((uint64_t)STRESS_THREADS * STRESS_LOOKUPS,
	    st.ds2_standing_pass + st.ds2_resolves, "standing pass %ju + "
	    "resolves %ju", (uintmax_t)st.ds2_standing_pass,
	    (uintmax_t)st.ds2_resolves);
	ATF_CHECK_EQ(0, st.ds2_resolve_failclosed);
	printf("standing pass %ju, posted %ju\n",
	    (uintmax_t)st.ds2_standing_pass, (uintmax_t)st.ds2_resolves);
	dqt_fini(&c);
}

ATF_TC(stress_change_while_lookups);
ATF_TC_HEAD(stress_change_while_lookups, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "900");
}
ATF_TC_BODY(stress_change_while_lookups, tc)
{

	stress_changes(false);
}

ATF_TC(stress_flush_while_lookups);
ATF_TC_HEAD(stress_flush_while_lookups, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "900");
}
ATF_TC_BODY(stress_flush_while_lookups, tc)
{

	stress_changes(true);
}

/*
 * The controller closes its queue while eight threads stat a covered name
 * (review L1), once each thread has reported its first successful stat:
 * each lookup returns 0 or EIO, a thread never succeeds after its first
 * EIO, nothing failed closed before the close, and every thread meets the
 * close.  STRESS_DEADLINE only stops a thread that never sees the close.
 */
#define	STRESS_EIO	20
#define	STRESS_DEADLINE	120	/* s */

struct stress_close {
	char		 path[PATH_MAX];
	struct dqt_sync	 sy;
	long		 ok, eio, other, ok_after_eio, threads_eio;
};

struct stress_close_res {
	long		 ok, eio, other, ok_after_eio, threads_eio;
};

static void *
stress_close_thread(void *arg)
{
	struct stress_close *s = arg;
	struct timespec now, end;
	struct stat st;
	bool posted;
	int eio;

	(void)clock_gettime(CLOCK_MONOTONIC, &end);
	end.tv_sec += STRESS_DEADLINE;
	posted = false;
	for (eio = 0; eio < STRESS_EIO;) {
		if (stat(s->path, &st) == 0) {
			__atomic_add_fetch(&s->ok, 1, __ATOMIC_RELAXED);
			/* The parent closes once every thread got one. */
			if (!posted) {
				dqt_sync_post(s->sy.toparent[1]);
				posted = true;
			}
			if (eio > 0)
				__atomic_add_fetch(&s->ok_after_eio, 1,
				    __ATOMIC_RELAXED);
		} else if (errno == EIO) {
			eio++;
			__atomic_add_fetch(&s->eio, 1, __ATOMIC_RELAXED);
		} else
			__atomic_add_fetch(&s->other, 1, __ATOMIC_RELAXED);
		(void)clock_gettime(CLOCK_MONOTONIC, &now);
		if (now.tv_sec >= end.tv_sec)
			break;
	}
	if (eio > 0)
		__atomic_add_fetch(&s->threads_eio, 1, __ATOMIC_RELAXED);
	return (NULL);
}

static void
c_stress_close(void *arg, void *out)
{
	struct stress_close *s = arg;
	struct stress_close_res *r = out;
	pthread_t thr[STRESS_THREADS];
	int i;

	for (i = 0; i < STRESS_THREADS; i++)
		if (pthread_create(&thr[i], NULL, stress_close_thread, s) != 0)
			_exit(7);
	for (i = 0; i < STRESS_THREADS; i++)
		(void)pthread_join(thr[i], NULL);
	r->ok = s->ok;
	r->eio = s->eio;
	r->other = s->other;
	r->ok_after_eio = s->ok_after_eio;
	r->threads_eio = s->threads_eio;
}

ATF_TC(stress_close_while_lookups);
ATF_TC_HEAD(stress_close_while_lookups, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "600");
}
ATF_TC_BODY(stress_close_while_lookups, tc)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct stress_close s;
	struct stress_close_res r;
	struct dq_stats2 st;
	int i;

	wd_init();
	mkfile(at("sc"));
	memset(&s, 0, sizeof(s));
	strlcpy(s.path, at("sc"), sizeof(s.path));
	dqt_sync_init(&s.sy);
	dqt_init(&c);
	(void)rule_ok(c.q, -1, s.path, 0, OP(STAT), DQ_STANDING_PASS, 0);
	dqt_attach_spawn(&c, &ch, c_stress_close, &s);
	/* Every thread has had a covered stat succeed. */
	for (i = 0; i < STRESS_THREADS; i++)
		ATF_REQUIRE_MSG(dqt_sync_wait(s.sy.toparent[0], 30000),
		    "%d of %d threads reported a covered stat", i,
		    STRESS_THREADS);
	dqt_stats2(&c, &st);
	ATF_CHECK_EQ(0, st.ds2_resolve_failclosed);
	ATF_CHECK(st.ds2_standing_pass >= STRESS_THREADS);
	dqt_close_queue(&c);
	memset(&r, 0, sizeof(r));
	dqt_attach_collect(&ch, &r, sizeof(r));
	printf("ok %ld, EIO %ld, other %ld, ok after EIO %ld, threads that "
	    "met the close %ld\n", r.ok, r.eio, r.other, r.ok_after_eio,
	    r.threads_eio);
	ATF_CHECK_EQ(0, r.other);
	ATF_CHECK_EQ(0, r.ok_after_eio);
	ATF_CHECK(r.ok > 0);
	ATF_CHECK_EQ(STRESS_THREADS, r.threads_eio);
	dqt_fini(&c);
}

/*
 * A PASS is never made from a start hint (dq-standing-decisions Q16, §4.9;
 * SR-W 3.2): a relative start (the working directory, a directory
 * descriptor, a relative symbolic link's directory) posts under a "/" PASS
 * rule; ERRNO and ASK rules decide relative names (srw_p8).
 */
DQ_TC(relative_starts_post);
ATF_TC_BODY(relative_starts_post, tc)
{
	struct dqt_resolve_seen rs;
	struct dqt_ctl c;
	struct steps s;
	struct sres r;
	int i, k, n;

	wd_init();
	mkdirs(at("rs"));
	mkfile(at("rs/f"));
	ATF_REQUIRE_EQ(0, symlink("f", at("rs/l")));
	memset(&s, 0, sizeof(s));
	step(&s, K_CHDIR, at("rs"), 0);
	step(&s, K_STAT, "f", 0);
	step(&s, K_DIRFD, at("rs"), 0);
	step(&s, K_STATAT, "f", 0);
	step(&s, K_STAT, at("rs/l"), 0);
	dqt_init(&c);
	(void)rule_ok(c.q, -1, "/", DQ_STANDING_F_SUBTREE,
	    DQ_STANDING_OPS_READ, DQ_STANDING_PASS, 0);
	run_steps(&c, &s, &r);
	for (k = 0; k < s.n; k++)
		ATF_CHECK_MSG(r.r[k].rv >= 0, "step %d: %d", k, r.r[k].err);
	/* The absolute ones are covered. */
	ATF_CHECK_EQ(0, nposted(&c, 0, at("rs")));
	ATF_CHECK_EQ(0, nposted(&c, DQ_ROP_STAT, at("rs/l")));
	/* "f" from the cwd, from the descriptor, and as the link target. */
	ATF_CHECK_EQ(3, nposted(&c, DQ_ROP_STAT, "f"));
	n = 0;
	for (i = dqt_find_resolve(&c, "f", DQ_ROP_STAT, 0); i != -1;
	    i = dqt_find_resolve(&c, "f", DQ_ROP_STAT, i + 1)) {
		dqt_resolve_at(&c, i, &rs);
		if (strcmp(rs.path, "f") != 0)
			continue;
		n |= rs.start_kind == DQ_START_REAL_CWD ? 1 :
		    rs.start_kind == DQ_START_REAL_DIRFD ? 2 :
		    rs.start_kind == DQ_START_REAL_SYMDIR ? 4 : 8;
	}
	ATF_CHECK_EQ_MSG(7, n, "start kinds seen %#x", n);
	dqt_fini(&c);
}

/*
 * A rule never relaxes the walk (review 1 L8).  Under absolute-only every
 * one of these lookups is relative, so each also posts (review 2 N2); the
 * results equal the unattached ones whatever decides.
 */
DQ_TC(never_relaxes_beneath);
ATF_TC_BODY(never_relaxes_beneath, tc)
{
	struct dqt_ctl c;
	struct steps s;
	struct sres r, u;
	char lnk[PATH_MAX];

	wd_init();
	mkdirs(at("nb"));
	mkfile(at("outside"));
	snprintf(lnk, sizeof(lnk), "%s/nb/esc", wd);
	ATF_REQUIRE_EQ(0, symlink("../outside", lnk));
	memset(&s, 0, sizeof(s));
	step(&s, K_DIRFD, at("nb"), 0);
	step(&s, K_OPENAT, "esc", O_RDONLY | O_RESOLVE_BENEATH);
	step(&s, K_OPEN, lnk, O_RDONLY | O_RESOLVE_BENEATH);
	run_steps(NULL, &s, &u);
	CHECK_RR(&u, 1, ENOTCAPABLE);
	dqt_init(&c);
	(void)rule_ok(c.q, -1, "/", DQ_STANDING_F_SUBTREE |
	    DQ_STANDING_F_OPEN_WRITE, DQ_STANDING_OPS_ALL, DQ_STANDING_PASS, 0);
	run_steps(&c, &s, &r);
	CHECK_RR(&r, 0, 0);
	CHECK_RR(&r, 1, ENOTCAPABLE);
	CHECK_RR(&r, 2, u.r[2].err);
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_OPEN, "esc"));
	/* An absolute name under O_RESOLVE_BENEATH is refused unposted. */
	ATF_CHECK_EQ(0, nposted(&c, DQ_ROP_OPEN, lnk));
	dqt_fini(&c);
}

DQ_TC(never_relaxes_capmode);
ATF_TC_BODY(never_relaxes_capmode, tc)
{
	struct dqt_ctl c;
	struct steps s;
	struct sres r, u;
	int k;

	wd_init();
	mkdirs(at("nc"));
	mkfile(at("outside"));
	mkfile(at("nc/in"));
	ATF_REQUIRE_EQ(0, symlink("../outside", at("nc/esc")));
	memset(&s, 0, sizeof(s));
	step(&s, K_DIRFD, at("nc"), 0);
	step(&s, K_CAPENTER, "", 0);
	step(&s, K_OPENAT, "esc", O_RDONLY);
	step(&s, K_OPENAT, "in", O_RDONLY);
	step(&s, K_OPENAT, "/etc/passwd", O_RDONLY);
	run_steps(NULL, &s, &u);
	CHECK_RR(&u, 2, ENOTCAPABLE);
	CHECK_RR(&u, 3, 0);
	dqt_init(&c);
	(void)rule_ok(c.q, -1, "/", DQ_STANDING_F_SUBTREE |
	    DQ_STANDING_F_OPEN_WRITE, DQ_STANDING_OPS_ALL, DQ_STANDING_PASS, 0);
	run_steps(&c, &s, &r);
	for (k = 0; k < s.n; k++)
		CHECK_RR(&r, k, u.r[k].err);
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_OPEN, "esc"));
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_OPEN, "in"));
	ATF_CHECK_EQ(0, nposted(&c, DQ_ROP_OPEN, "/etc/passwd"));
	dqt_fini(&c);
}

/* fstatat(fd, "", AT_EMPTY_PATH): the attributes it gives unattached. */
DQ_TC(emptypath_same);
ATF_TC_BODY(emptypath_same, tc)
{
	struct dqt_ctl c;
	struct steps s;
	struct sres r, u;

	wd_init();
	mkdirs(at("ep"));
	mkfile(at("ep/f"));
	memset(&s, 0, sizeof(s));
	step(&s, K_EMPTYSTAT, at("ep/f"), 0);
	run_steps(NULL, &s, &u);
	CHECK_RR(&u, 0, 0);
	dqt_init(&c);
	(void)rule_ok(c.q, -1, "/", DQ_STANDING_F_SUBTREE,
	    DQ_STANDING_OPS_READ, DQ_STANDING_PASS, 0);
	run_steps(&c, &s, &r);
	CHECK_RR(&r, 0, 0);
	dqt_check_stat_eq(&r.st[0], &u.st[0]);
	/* The open is covered; the empty path's dirfd start posts. */
	ATF_CHECK_EQ(0, nposted(&c, DQ_ROP_OPEN, at("ep/f")));
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_STAT, ""));
	dqt_fini(&c);
}

/*
 * Slice SR-W (standing-rules-write-only-and-destinations.md rev 3.1):
 * write-only rules, RENAME and LINK rules (the source at the consultation,
 * the destination after its lookup), the ancestor fit and relative
 * refusals.  Every case chroots its child into the work directory, the
 * root its rules are added under (wd_rule).
 */
static uint64_t
wd_rule(struct dqt_ctl *c, const char *path, uint32_t flags, uint32_t ops,
    uint32_t action, int error)
{
	uint64_t id;
	int dfd;

	dfd = open(wd, O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(dfd >= 0);
	id = rule_ok(c->q, dfd, path, flags, ops, action, error);
	(void)close(dfd);
	return (id);
}

static int
wd_rule_errno(struct dqt_ctl *c, const char *path, uint32_t flags,
    uint32_t ops, uint32_t action, int error)
{
	int dfd, rv, save;

	dfd = open(wd, O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(dfd >= 0);
	rv = dq_standing_add(c->q, dfd, path, flags, ops, action, error, NULL);
	save = errno;
	(void)close(dfd);
	return (rv == 0 ? 0 : save);
}

/* The events of op whose two paths are exactly path and path2. */
static int
nposted2(struct dqt_ctl *c, uint32_t op, const char *path, const char *path2)
{
	int i, n;

	n = 0;
	dqt_lock(c);
	for (i = 0; i < c->nrs; i++)
		if (c->rs[i].op == op && strcmp(c->rs[i].path, path) == 0 &&
		    strcmp(c->rs[i].path2, path2) == 0)
			n++;
	dqt_unlock(c);
	return (n);
}

static off_t
file_size(const char *path)
{
	struct stat st;

	ATF_REQUIRE_MSG(stat(path, &st) == 0, "%s: %s", path, strerror(errno));
	return (st.st_size);
}

static void
mkfile5(const char *path)
{

	mkfile(path);
	ATF_REQUIRE(truncate(path, 5) == 0);
}

/*
 * SR-P0 (dev behaviour, green on dev and on SR-W): FK2's rule set (no
 * OPEN, RENAME or LINK) leaves a rename and a link into the folder and a
 * write open of a file in it to the controller, which passes them: the
 * hole SR-W closes for a queue that asks.
 */
DQ_TC(srw_p0_fk2_rules_post_twopath);
ATF_TC_BODY(srw_p0_fk2_rules_post_twopath, tc)
{
	static const uint32_t fk2 = OP(UNLINK) | OP(RMDIR) | OP(SYMLINK) |
	    OP(MKDIR) | OP(MKNOD) | OP(MKFIFO) | OP(SETATTR) | OP(TRUNCATE);
	struct dqt_ctl c;
	struct steps s;
	struct sres r;

	wd_init();
	mkdirs(at("D"));
	mkfile(at("D/h"));
	mkdirs(at("w"));
	mkdirs(at("w/x.cap"));
	mkfile(at("w/f"));
	memset(&s, 0, sizeof(s));
	step(&s, K_CHROOT, wd, 0);
	step2(&s, K_RENAME, "/w/x.cap", "/D/x.cap");
	step2(&s, K_LINK, "/w/f", "/D/g");
	step(&s, K_OPEN, "/D/h", O_WRONLY);
	dqt_init(&c);
	(void)wd_rule(&c, "/D", DQ_STANDING_F_SUBTREE, fk2, DQ_STANDING_ERRNO,
	    EACCES);
	run_steps(&c, &s, &r);
	CHECK_RR(&r, 1, 0);
	CHECK_RR(&r, 2, 0);
	CHECK_RR(&r, 3, 0);
	ATF_CHECK_EQ(1, nposted2(&c, DQ_ROP_RENAME, "/w/x.cap", "/D/x.cap"));
	ATF_CHECK_EQ(1, nposted2(&c, DQ_ROP_LINK, "/w/f", "/D/g"));
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_OPEN, "/D/h"));
	ATF_CHECK_EQ(0, access(at("D/x.cap"), F_OK));
	ATF_CHECK_EQ(0, access(at("D/g"), F_OK));
	dqt_fini(&c);
}

/*
 * SR-P1: the write class of an open (1.2).  A WRITES OPEN ERRNO rule
 * refuses exactly the opens that write, create or truncate; the others
 * post and behave as plain FreeBSD (O_PATH|O_TRUNC then fails EINVAL).
 */
DQ_TC(srw_p1_writes_open_class);
ATF_TC_BODY(srw_p1_writes_open_class, tc)
{
	static const struct {
		const char	*path;
		int		 flags;
		int		 want;		/* -1: refused EACCES */
	} t[] = {
		{ "/D/f", O_RDONLY, 0 },
		{ "/D/f", O_RDONLY | O_APPEND, 0 },
		{ "/D/xf", O_EXEC, 0 },
		{ "/D/sub", O_SEARCH, 0 },
		{ "/D/f", O_PATH, 0 },
		{ "/D/f", O_PATH | O_WRONLY, 0 },
		{ "/D/f", O_PATH | O_TRUNC, EINVAL },
		{ "/D/sub", O_RDONLY | O_CREAT | O_DIRECTORY, 0 },
		{ "/D/fifo", O_RDONLY | O_NONBLOCK, 0 },
		{ "/D/f", O_WRONLY, -1 },
		{ "/D/f", O_RDWR, -1 },
		{ "/D/f", O_RDONLY | O_CREAT, -1 },
		{ "/D/f", O_RDONLY | O_TRUNC, -1 },
		{ "/D/new1", O_PATH | O_CREAT, -1 },
		{ "/D/new2", O_EXEC | O_CREAT, -1 },
		{ "/D/xf", O_EXEC | O_TRUNC, -1 },
		{ "/D/fifo", O_WRONLY | O_NONBLOCK, -1 },
	};
	uint64_t pass, deny;
	struct dqt_ctl c;
	struct steps s;
	struct sres r;
	size_t i;
	int nref;

	wd_init();
	mkdirs(at("D"));
	mkdirs(at("D/sub"));
	mkfile5(at("D/f"));
	mkfile5(at("D/xf"));
	ATF_REQUIRE(chmod(at("D/xf"), 0755) == 0);
	ATF_REQUIRE(mkfifo(at("D/fifo"), 0644) == 0);
	memset(&s, 0, sizeof(s));
	step(&s, K_CHROOT, wd, 0);
	for (i = 0; i < nitems(t); i++)
		step(&s, K_OPEN, t[i].path, t[i].flags);
	dqt_init(&c);
	(void)wd_rule(&c, "/D", DQ_STANDING_F_SUBTREE | DQ_STANDING_F_WRITES,
	    OP(OPEN), DQ_STANDING_ERRNO, EACCES);
	run_steps(&c, &s, &r);
	CHECK_RR(&r, 0, 0);
	nref = 0;
	for (i = 0; i < nitems(t); i++) {
		CHECK_RR(&r, i + 1, t[i].want == -1 ? EACCES : t[i].want);
		if (t[i].want == -1)
			nref++;
	}
	/* Posted: one event per read-class open of each name. */
	ATF_CHECK_EQ(5, nposted(&c, DQ_ROP_OPEN, "/D/f"));
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_OPEN, "/D/xf"));
	ATF_CHECK_EQ(2, nposted(&c, DQ_ROP_OPEN, "/D/sub"));
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_OPEN, "/D/fifo"));
	ATF_CHECK_EQ(0, nposted(&c, DQ_ROP_OPEN, "/D/new1"));
	ATF_CHECK_EQ(0, nposted(&c, DQ_ROP_OPEN, "/D/new2"));
	/* Nothing written, truncated or created. */
	ATF_CHECK_EQ(5, file_size(at("D/f")));
	ATF_CHECK_EQ(5, file_size(at("D/xf")));
	ATF_CHECK_EQ(-1, access(at("D/new1"), F_OK));
	ATF_CHECK_EQ(-1, access(at("D/new2"), F_OK));
	stats2(&c, &pass, &deny);
	ATF_CHECK_EQ_MSG((uint64_t)nref, deny, "ds2_standing_deny %ju",
	    (uintmax_t)deny);
	ATF_CHECK_EQ(8, nref);
	dqt_fini(&c);
}

/*
 * SR-P2, SR-P2b (Q-W3): O_PATH|O_WRONLY and O_CREAT|O_DIRECTORY are read
 * class, as open(2) treats them: an OPEN read PASS rule (no OPEN_WRITE)
 * decides them; O_WRONLY still posts.  On dev both posted (write class).
 */
DQ_TC(srw_p2_opath_wronly_is_read);
ATF_TC_BODY(srw_p2_opath_wronly_is_read, tc)
{
	uint64_t pass, deny;
	struct dqt_ctl c;
	struct steps s;
	struct sres r;

	wd_init();
	mkdirs(at("D"));
	mkfile5(at("D/f"));
	memset(&s, 0, sizeof(s));
	step(&s, K_CHROOT, wd, 0);
	step(&s, K_OPEN, "/D/f", O_PATH | O_WRONLY);
	step(&s, K_OPEN, "/D/f", O_WRONLY);
	dqt_init(&c);
	(void)wd_rule(&c, "/D", DQ_STANDING_F_SUBTREE, OP(OPEN),
	    DQ_STANDING_PASS, 0);
	run_steps(&c, &s, &r);
	CHECK_RR(&r, 1, 0);
	CHECK_RR(&r, 2, 0);
	/* Only the O_WRONLY open posted. */
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_OPEN, "/D/f"));
	stats2(&c, &pass, &deny);
	ATF_CHECK_EQ_MSG(1, pass, "ds2_standing_pass %ju", (uintmax_t)pass);
	dqt_fini(&c);
}

DQ_TC(srw_p2b_creat_directory_is_read);
ATF_TC_BODY(srw_p2b_creat_directory_is_read, tc)
{
	uint64_t pass, deny;
	struct dqt_ctl c;
	struct steps s;
	struct sres r;

	wd_init();
	mkdirs(at("D"));
	mkdirs(at("D/sub"));
	memset(&s, 0, sizeof(s));
	step(&s, K_CHROOT, wd, 0);
	step(&s, K_OPEN, "/D/sub", O_RDONLY | O_CREAT | O_DIRECTORY);
	dqt_init(&c);
	(void)wd_rule(&c, "/D", DQ_STANDING_F_SUBTREE, OP(OPEN),
	    DQ_STANDING_PASS, 0);
	run_steps(&c, &s, &r);
	CHECK_RR(&r, 1, 0);
	ATF_CHECK_EQ(0, nposted(&c, DQ_ROP_OPEN, "/D/sub"));
	stats2(&c, &pass, &deny);
	ATF_CHECK_EQ_MSG(1, pass, "ds2_standing_pass %ju", (uintmax_t)pass);
	dqt_fini(&c);
}

/*
 * SR-P3: extattr and ACL calls by entry point (1.3).  A WRITES XATTR|ACL
 * ERRNO rule refuses the set and delete calls unposted and leaves the
 * get, list and check calls to the controller (their plain results, which
 * depend on the file system, are not compared).
 */
DQ_TC(srw_p3_writes_xattr_acl);
ATF_TC_BODY(srw_p3_writes_xattr_acl, tc)
{
	uint64_t pass, deny;
	struct dqt_ctl c;
	struct steps s;
	struct sres r;
	int i;

	wd_init();
	mkdirs(at("D"));
	mkdirs(at("D/sub"));
	mkfile(at("D/f"));
	memset(&s, 0, sizeof(s));
	step(&s, K_CHROOT, wd, 0);
	step(&s, K_XSET, "/D/f", 0);		/* 1-5: refused */
	step(&s, K_XDEL, "/D/f", 0);
	step(&s, K_XSET_LINK, "/D/f", 0);
	step(&s, K_ASET, "/D/f", 0);
	step(&s, K_ADEL_DEF, "/D/sub", 0);
	step(&s, K_XGET, "/D/f", 0);		/* 6-9: posted */
	step(&s, K_XLIST, "/D/f", 0);
	step(&s, K_AGET, "/D/f", 0);
	step(&s, K_ACHECK, "/D/f", 0);
	dqt_init(&c);
	(void)wd_rule(&c, "/D", DQ_STANDING_F_SUBTREE | DQ_STANDING_F_WRITES,
	    OP(XATTR) | OP(ACL), DQ_STANDING_ERRNO, EACCES);
	run_steps(&c, &s, &r);
	for (i = 1; i <= 5; i++)
		CHECK_RR(&r, i, EACCES);
	/* The four reads posted, one event each; the writes none. */
	ATF_CHECK_EQ(2, nposted(&c, DQ_ROP_XATTR, "/D/f"));
	ATF_CHECK_EQ(2, nposted(&c, DQ_ROP_ACL, "/D/f"));
	ATF_CHECK_EQ(0, nposted(&c, DQ_ROP_ACL, "/D/sub"));
	stats2(&c, &pass, &deny);
	ATF_CHECK_EQ_MSG(5, deny, "ds2_standing_deny %ju", (uintmax_t)deny);
	dqt_fini(&c);
}

/*
 * SR-P4 (and SR-P10's count): an ERRNO RENAME|LINK subtree rule refuses a
 * rename and a link into the subtree (the event is posted with its
 * source, then refused after the destination's lookup) and out of it (at
 * the consultation, unposted, Q-W2); a rename elsewhere posts and runs.
 * dq_dtrace_test counts dq:::standing-match for this case.
 */
DQ_TC(srw_p4_twopath_sides);
ATF_TC_BODY(srw_p4_twopath_sides, tc)
{
	uint64_t pass, deny;
	struct dqt_ctl c;
	struct steps s;
	struct sres r;
	int i;

	wd_init();
	mkdirs(at("D"));
	mkfile(at("D/in.f"));
	mkdirs(at("w"));
	mkfile(at("w/out.f"));
	mkfile(at("w/a.f"));
	memset(&s, 0, sizeof(s));
	step(&s, K_CHROOT, wd, 0);
	step2(&s, K_RENAME, "/w/out.f", "/D/x");	/* 1: in */
	step2(&s, K_RENAME, "/D/in.f", "/w/y");		/* 2: out */
	step2(&s, K_LINK, "/w/a.f", "/D/l");		/* 3: in */
	step2(&s, K_LINK, "/D/in.f", "/w/l2");		/* 4: out */
	step2(&s, K_RENAME, "/w/a.f", "/w/b.f");	/* 5: elsewhere */
	dqt_init(&c);
	(void)wd_rule(&c, "/D", DQ_STANDING_F_SUBTREE, OP(RENAME) | OP(LINK),
	    DQ_STANDING_ERRNO, EACCES);
	run_steps(&c, &s, &r);
	for (i = 1; i <= 4; i++)
		CHECK_RR(&r, i, EACCES);
	CHECK_RR(&r, 5, 0);
	ATF_CHECK_EQ(1, nposted2(&c, DQ_ROP_RENAME, "/w/out.f", "/D/x"));
	ATF_CHECK_EQ(0, nposted(&c, DQ_ROP_RENAME, "/D/in.f"));
	ATF_CHECK_EQ(1, nposted2(&c, DQ_ROP_LINK, "/w/a.f", "/D/l"));
	ATF_CHECK_EQ(0, nposted(&c, DQ_ROP_LINK, "/D/in.f"));
	ATF_CHECK_EQ(1, nposted2(&c, DQ_ROP_RENAME, "/w/a.f", "/w/b.f"));
	ATF_CHECK_EQ(0, access(at("w/out.f"), F_OK));
	ATF_CHECK_EQ(0, access(at("D/in.f"), F_OK));
	ATF_CHECK_EQ(-1, access(at("D/x"), F_OK));
	ATF_CHECK_EQ(-1, access(at("D/l"), F_OK));
	ATF_CHECK_EQ(-1, access(at("w/y"), F_OK));
	ATF_CHECK_EQ(-1, access(at("w/l2"), F_OK));
	ATF_CHECK_EQ(0, access(at("w/b.f"), F_OK));
	stats2(&c, &pass, &deny);
	ATF_CHECK_EQ_MSG(4, deny, "ds2_standing_deny %ju", (uintmax_t)deny);
	ATF_CHECK_EQ_MSG(0, pass, "ds2_standing_pass %ju", (uintmax_t)pass);
	dqt_fini(&c);
}

/*
 * SR-P5: the errno order of 2.4.  A source refusal comes at the
 * consultation; a destination refusal after the destination's lookup:
 * after the source's and the destination's own errors (ENOENT, ENOTDIR,
 * link's EPERM for a directory) and before EEXIST, EISDIR and EXDEV.
 */
#define	SRW_P5_MNT	"m"

static int
srw_mount_tmpfs(const char *dir)
{
	struct iovec iov[4];

	iov[0].iov_base = __DECONST(char *, "fstype");
	iov[0].iov_len = sizeof("fstype");
	iov[1].iov_base = __DECONST(char *, "tmpfs");
	iov[1].iov_len = sizeof("tmpfs");
	iov[2].iov_base = __DECONST(char *, "fspath");
	iov[2].iov_len = sizeof("fspath");
	iov[3].iov_base = __DECONST(char *, dir);
	iov[3].iov_len = strlen(dir) + 1;
	return (nmount(iov, 4, 0));
}

DQ_TC_CLEANUP(srw_p5_twopath_order);
ATF_TC_BODY(srw_p5_twopath_order, tc)
{
	uint64_t pass, deny;
	struct dqt_ctl c;
	struct steps s;
	struct sres r;

	wd_init();
	mkdirs(at("S"));
	mkdirs(at("S/ask"));
	mkfile(at("S/f"));
	mkfile(at("S/ask/f"));
	mkdirs(at("D"));
	mkfile(at("D/exists"));
	mkdirs(at("D/adir"));
	mkdirs(at("w"));
	mkfile(at("w/file"));
	mkdirs(at("w/dir"));
	mkfile(at("w/g"));
	mkdirs(at(SRW_P5_MNT));
	ATF_REQUIRE_MSG(srw_mount_tmpfs(at(SRW_P5_MNT)) == 0, "tmpfs: %s",
	    strerror(errno));
	mkfile(at(SRW_P5_MNT "/t"));
	memset(&s, 0, sizeof(s));
	step(&s, K_CHROOT, wd, 0);
	step2(&s, K_RENAME, "/S/f", "/D/x");			/* (a) 1 */
	step2(&s, K_RENAME, "/S/ask/f", "/D/y");		/* (b) 2 */
	step2(&s, K_RENAME, "/nonexistent", "/D/z");		/* (c) 3 */
	step2(&s, K_RENAME, "/w/file/x", "/D/z");		/* (d) 4 */
	step2(&s, K_LINK, "/w/dir", "/D/l");			/* (e) 5 */
	step2(&s, K_RENAME_NOREPLACE, "/w/g", "/D/exists");	/* (f) 6 */
	step2(&s, K_LINK, "/w/g", "/D/exists");			/* (g) 7 */
	step2(&s, K_RENAME, "/w/g", "/D/adir");			/* (h) 8 */
	step2(&s, K_RENAME, "/" SRW_P5_MNT "/t", "/D/t");	/* (i) 9 */
	dqt_init(&c);
	(void)wd_rule(&c, "/S", DQ_STANDING_F_SUBTREE, OP(RENAME),
	    DQ_STANDING_ERRNO, EPERM);
	(void)wd_rule(&c, "/S/ask", DQ_STANDING_F_SUBTREE, OP(RENAME),
	    DQ_STANDING_ASK, 0);
	(void)wd_rule(&c, "/D", DQ_STANDING_F_SUBTREE, OP(RENAME) | OP(LINK),
	    DQ_STANDING_ERRNO, EACCES);
	run_steps(&c, &s, &r);
	CHECK_RR(&r, 1, EPERM);
	CHECK_RR(&r, 2, EACCES);
	CHECK_RR(&r, 3, ENOENT);
	CHECK_RR(&r, 4, ENOTDIR);
	CHECK_RR(&r, 5, EPERM);
	CHECK_RR(&r, 6, EACCES);
	CHECK_RR(&r, 7, EACCES);
	CHECK_RR(&r, 8, EACCES);
	CHECK_RR(&r, 9, EACCES);
	ATF_CHECK_EQ(0, nposted(&c, DQ_ROP_RENAME, "/S/f"));
	ATF_CHECK_EQ(1, nposted2(&c, DQ_ROP_RENAME, "/S/ask/f", "/D/y"));
	ATF_CHECK_EQ(0, access(at("S/f"), F_OK));
	ATF_CHECK_EQ(0, access(at("S/ask/f"), F_OK));
	ATF_CHECK_EQ(0, access(at("w/g"), F_OK));
	ATF_CHECK_EQ(0, access(at(SRW_P5_MNT "/t"), F_OK));
	stats2(&c, &pass, &deny);
	ATF_CHECK_EQ_MSG(6, deny, "ds2_standing_deny %ju", (uintmax_t)deny);
	dqt_fini(&c);
	(void)unmount(at(SRW_P5_MNT), MNT_FORCE);
}
ATF_TC_CLEANUP(srw_p5_twopath_order, tc)
{
	char p[PATH_MAX];

	if (getcwd(p, sizeof(p)) != NULL &&
	    strlcat(p, "/" SRW_P5_MNT, sizeof(p)) < sizeof(p))
		(void)unmount(p, MNT_FORCE);
}

/*
 * SR-P6: symbolic links on the destination's walk.  The event's text
 * matches no rule and posts; the controller passes it; the destination
 * check, on the directory the walk reached, refuses it.  On dev the rule
 * is EINVAL at its add (and with no rule, all three move: SR-P0's shape).
 */
DQ_TC(srw_p6_twopath_dest_symlink);
ATF_TC_BODY(srw_p6_twopath_dest_symlink, tc)
{
	uint64_t pass, deny;
	struct dqt_ctl c;
	struct steps s;
	struct sres r;
	int i;

	wd_init();
	mkdirs(at("D"));
	mkdirs(at("w"));
	mkfile(at("w/x"));
	mkfile(at("w/f"));
	ATF_REQUIRE_EQ(0, symlink("/D", at("w/lnk")));
	ATF_REQUIRE_EQ(0, symlink("../D", at("w/rlnk")));
	memset(&s, 0, sizeof(s));
	step(&s, K_CHROOT, wd, 0);
	step2(&s, K_RENAME, "/w/x", "/w/lnk/x");
	step2(&s, K_RENAME, "/w/x", "/w/rlnk/x");
	step2(&s, K_LINK, "/w/f", "/w/lnk/g");
	dqt_init(&c);
	(void)wd_rule(&c, "/D", DQ_STANDING_F_SUBTREE, OP(RENAME) | OP(LINK),
	    DQ_STANDING_ERRNO, EACCES);
	run_steps(&c, &s, &r);
	for (i = 1; i <= 3; i++)
		CHECK_RR(&r, i, EACCES);
	ATF_CHECK_EQ(1, nposted2(&c, DQ_ROP_RENAME, "/w/x", "/w/lnk/x"));
	ATF_CHECK_EQ(1, nposted2(&c, DQ_ROP_RENAME, "/w/x", "/w/rlnk/x"));
	ATF_CHECK_EQ(1, nposted2(&c, DQ_ROP_LINK, "/w/f", "/w/lnk/g"));
	ATF_CHECK_EQ(-1, access(at("D/x"), F_OK));
	ATF_CHECK_EQ(-1, access(at("D/g"), F_OK));
	ATF_CHECK_EQ(0, access(at("w/x"), F_OK));
	stats2(&c, &pass, &deny);
	ATF_CHECK_EQ_MSG(3, deny, "ds2_standing_deny %ju", (uintmax_t)deny);
	dqt_fini(&c);
}

/*
 * SR-P8 (Q-W1): relative names are refused through their start hint by
 * ERRNO rules: a mkdir from a working directory in the subtree, a creating
 * openat from a descriptor of it; a name with ".." posts; a PASS rule
 * never decides a relative name (it posts).
 */
DQ_TC(srw_p8_relative_refusals);
ATF_TC_BODY(srw_p8_relative_refusals, tc)
{
	struct dqt_ctl c;
	struct steps s;
	struct sres r;

	wd_init();
	mkdirs(at("D"));
	mkdirs(at("sib"));
	mkdirs(at("P"));
	mkfile(at("P/f"));
	memset(&s, 0, sizeof(s));
	step(&s, K_CHROOT, wd, 0);				/* 0 */
	step(&s, K_CHDIR, "/D", 0);				/* 1 */
	step(&s, K_MKDIR, "x", 0);				/* 2 */
	step(&s, K_DIRFD, "/D", 0);				/* 3 */
	step(&s, K_OPENAT, "y", O_WRONLY | O_CREAT);		/* 4 */
	step(&s, K_CHDIR, "/sib", 0);				/* 5 */
	step(&s, K_MKDIR, "../D/z", 0);				/* 6 */
	step(&s, K_CHDIR, "/P", 0);				/* 7 */
	step(&s, K_STAT, "f", 0);				/* 8 */
	dqt_init(&c);
	(void)wd_rule(&c, "/D", DQ_STANDING_F_SUBTREE, OP(MKDIR),
	    DQ_STANDING_ERRNO, EACCES);
	(void)wd_rule(&c, "/D", DQ_STANDING_F_SUBTREE | DQ_STANDING_F_WRITES,
	    OP(OPEN), DQ_STANDING_ERRNO, EACCES);
	(void)wd_rule(&c, "/P", DQ_STANDING_F_SUBTREE, OP(STAT),
	    DQ_STANDING_PASS, 0);
	run_steps(&c, &s, &r);
	CHECK_RR(&r, 2, EACCES);
	CHECK_RR(&r, 4, EACCES);
	CHECK_RR(&r, 6, 0);
	CHECK_RR(&r, 8, 0);
	ATF_CHECK_EQ(0, nposted(&c, DQ_ROP_MKDIR, "x"));
	ATF_CHECK_EQ(0, nposted(&c, DQ_ROP_OPEN, "y"));
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_MKDIR, "../D/z"));
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_STAT, "f"));
	ATF_CHECK_EQ(-1, access(at("D/x"), F_OK));
	ATF_CHECK_EQ(-1, access(at("D/y"), F_OK));
	dqt_fini(&c);
}

/*
 * SR-P9: the new EINVAL causes, in the add's first group, and EEXIST by
 * (operation, class).
 */
DQ_TC(srw_p9_writes_validation);
ATF_TC_BODY(srw_p9_writes_validation, tc)
{
	struct dqt_ctl c;

	wd_init();
	dqt_init(&c);
	ATF_CHECK_EQ(EINVAL, wd_rule_errno(&c, "/v", DQ_STANDING_F_WRITES |
	    DQ_STANDING_F_OPEN_WRITE, OP(OPEN), DQ_STANDING_ERRNO, EACCES));
	ATF_CHECK_EQ(EINVAL, wd_rule_errno(&c, "/v", DQ_STANDING_F_WRITES,
	    OP(STAT) | OP(ACCESS), DQ_STANDING_ERRNO, EACCES));
	ATF_CHECK_EQ(EINVAL, wd_rule_errno(&c, "/v", 0, OP(RENAME),
	    DQ_STANDING_PASS, 0));
	ATF_CHECK_EQ(EINVAL, wd_rule_errno(&c, "/v", 0, OP(LINK) | OP(STAT),
	    DQ_STANDING_PASS, 0));
	/* EINVAL before the root: a bad descriptor is not reached. */
	ATF_CHECK_ERRNO(EINVAL, dq_standing_add(c.q, 1000, "/v",
	    DQ_STANDING_F_WRITES, OP(STAT), DQ_STANDING_ERRNO, EACCES,
	    NULL) == -1);
	/* Accepted. */
	ATF_CHECK_EQ(0, wd_rule_errno(&c, "/r", 0, OP(RENAME) | OP(LINK),
	    DQ_STANDING_ERRNO, EACCES));
	ATF_CHECK_EQ(0, wd_rule_errno(&c, "/a", 0, OP(RENAME),
	    DQ_STANDING_ASK, 0));
	ATF_CHECK_EQ(0, wd_rule_errno(&c, "/w", DQ_STANDING_F_WRITES,
	    OP(STAT) | OP(OPEN), DQ_STANDING_ERRNO, EACCES));
	/* Reads pass, writes refused, on one path: disjoint classes. */
	ATF_CHECK_EQ(0, wd_rule_errno(&c, "/e", DQ_STANDING_F_SUBTREE,
	    OP(OPEN), DQ_STANDING_PASS, 0));
	ATF_CHECK_EQ(0, wd_rule_errno(&c, "/e", DQ_STANDING_F_SUBTREE |
	    DQ_STANDING_F_WRITES, OP(OPEN), DQ_STANDING_ERRNO, EACCES));
	/* OPEN_WRITE covers writes too: EEXIST. */
	ATF_CHECK_EQ(0, wd_rule_errno(&c, "/e2", DQ_STANDING_F_OPEN_WRITE,
	    OP(OPEN), DQ_STANDING_PASS, 0));
	ATF_CHECK_EQ(EEXIST, wd_rule_errno(&c, "/e2", DQ_STANDING_F_WRITES,
	    OP(OPEN), DQ_STANDING_ERRNO, EACCES));
	/* A WRITES MKDIR rule and a plain MKDIR rule share the write class. */
	ATF_CHECK_EQ(0, wd_rule_errno(&c, "/e3", 0, OP(MKDIR),
	    DQ_STANDING_ASK, 0));
	ATF_CHECK_EQ(EEXIST, wd_rule_errno(&c, "/e3", DQ_STANDING_F_WRITES,
	    OP(MKDIR), DQ_STANDING_ERRNO, EACCES));
	dqt_fini(&c);
}

/*
 * SR-P11: ".." in a symbolic link or a name on the destination cannot hide
 * the folder: the destination check names the directory the walk reached.
 * Any text-matching destination check (rev 1 of the design) passes these.
 */
DQ_TC(srw_p11_dotdot_dest_bypass);
ATF_TC_BODY(srw_p11_dotdot_dest_bypass, tc)
{
	uint64_t pass, deny;
	struct dqt_ctl c;
	struct steps s;
	struct sres r;
	int dfd;

	wd_init();
	mkdirs(at("Capabilities"));
	mkdirs(at("Capabilities/System"));
	mkdirs(at("Capabilities/Apps"));
	mkdirs(at("tmp"));
	mkdirs(at("w"));
	mkdirs(at("w/x.cap"));
	mkdirs(at("w/y.cap"));
	mkdirs(at("w/z.cap"));
	ATF_REQUIRE_EQ(0, symlink("../Capabilities/Apps", at("w/rlnk")));
	ATF_REQUIRE_EQ(0, symlink("/tmp/../Capabilities/Apps", at("w/alnk")));
	memset(&s, 0, sizeof(s));
	step(&s, K_CHROOT, wd, 0);
	step2(&s, K_RENAME, "/w/x.cap", "/w/rlnk/x.cap");
	step2(&s, K_RENAME, "/w/y.cap", "/w/alnk/y.cap");
	step(&s, K_CHDIR, "/w", 0);
	step2(&s, K_RENAME, "z.cap", "../Capabilities/Apps/z.cap");
	dqt_init(&c);
	dfd = open(wd, O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(dfd >= 0);
	ATF_REQUIRE_EQ_MSG(0, dq_standing_add_defaults(c.q, dfd, NULL, NULL),
	    "dq_standing_add_defaults: %s", strerror(errno));
	(void)close(dfd);
	run_steps(&c, &s, &r);
	CHECK_RR(&r, 1, EACCES);
	CHECK_RR(&r, 2, EACCES);
	CHECK_RR(&r, 4, EACCES);
	ATF_CHECK_EQ(1, nposted2(&c, DQ_ROP_RENAME, "/w/x.cap",
	    "/w/rlnk/x.cap"));
	ATF_CHECK_EQ(1, nposted2(&c, DQ_ROP_RENAME, "/w/y.cap",
	    "/w/alnk/y.cap"));
	ATF_CHECK_EQ(1, nposted2(&c, DQ_ROP_RENAME, "z.cap",
	    "../Capabilities/Apps/z.cap"));
	ATF_CHECK_EQ(-1, access(at("Capabilities/Apps/x.cap"), F_OK));
	ATF_CHECK_EQ(-1, access(at("Capabilities/Apps/y.cap"), F_OK));
	ATF_CHECK_EQ(-1, access(at("Capabilities/Apps/z.cap"), F_OK));
	stats2(&c, &pass, &deny);
	ATF_CHECK_EQ_MSG(3, deny, "ds2_standing_deny %ju", (uintmax_t)deny);
	dqt_fini(&c);
}

/*
 * SR-P12 (Q-W4): a destination directory that cannot be named under the
 * process root fails closed (EACCES, counted) for a queue with a refusing
 * RENAME rule, here an unrelated directory made unnameable by the test
 * knob; without the knob the same rename runs.
 */
#define	DEST_NAME_FAIL	"debug.dq.dest_name_fail"
#define	DEST_SMR_ABORT	"debug.dq.dest_smr_abort"

static void
knob_set(const char *name, u_int v)
{

	ATF_REQUIRE_MSG(sysctlbyname(name, NULL, NULL, &v, sizeof(v)) == 0,
	    "%s: %s", name, strerror(errno));
}

static u_int
knob_get(const char *name)
{
	size_t len;
	u_int v;

	len = sizeof(v);
	ATF_REQUIRE_MSG(sysctlbyname(name, &v, &len, NULL, 0) == 0, "%s: %s",
	    name, strerror(errno));
	return (v);
}

DQ_TC_CLEANUP(srw_p12_dest_unnamed_fail_closed);
ATF_TC_BODY(srw_p12_dest_unnamed_fail_closed, tc)
{
	uint64_t pass, deny;
	struct dqt_ctl c;
	struct steps s;
	struct sres r;

	dqt_require_fault_knob(DEST_NAME_FAIL);
	wd_init();
	mkdirs(at("D"));
	mkdirs(at("u"));
	mkfile(at("a"));
	mkfile(at("b"));
	memset(&s, 0, sizeof(s));
	step(&s, K_CHROOT, wd, 0);
	step2(&s, K_RENAME, "/a", "/u/a");
	step2(&s, K_RENAME, "/b", "/u/b");
	dqt_init(&c);
	(void)wd_rule(&c, "/D", DQ_STANDING_F_SUBTREE, OP(RENAME),
	    DQ_STANDING_ERRNO, EACCES);
	knob_set(DEST_NAME_FAIL, 1);
	run_steps(&c, &s, &r);
	CHECK_RR(&r, 1, EACCES);
	CHECK_RR(&r, 2, 0);
	ATF_CHECK_EQ(0u, knob_get(DEST_NAME_FAIL));
	ATF_CHECK_EQ(0, access(at("a"), F_OK));
	ATF_CHECK_EQ(0, access(at("u/b"), F_OK));
	stats2(&c, &pass, &deny);
	ATF_CHECK_EQ_MSG(1, deny, "ds2_standing_deny %ju", (uintmax_t)deny);
	dqt_fini(&c);
}
ATF_TC_CLEANUP(srw_p12_dest_unnamed_fail_closed, tc)
{
	u_int zero;

	zero = 0;
	(void)sysctlbyname(DEST_NAME_FAIL, NULL, NULL, &zero, sizeof(zero));
}

/*
 * SR-P13: the slow path.  With the lock-free walk made to give up once,
 * the destination is named with no lock held and the call redone (a fresh
 * walk decides); twice, the settled name decides.  Either way a rename
 * into the subtree is refused and one elsewhere runs, and the controller
 * sees each RENAME once: the redo replays the lookups' answers.
 */
DQ_TC_CLEANUP(srw_p13_dest_slow_path);
ATF_TC_BODY(srw_p13_dest_slow_path, tc)
{
	uint64_t pass, deny;
	struct dqt_ctl c;
	struct steps s;
	struct sres r;
	u_int aborts;

	dqt_require_fault_knob(DEST_SMR_ABORT);
	wd_init();
	mkdirs(at("D"));
	mkdirs(at("u"));
	mkfile(at("a"));
	mkfile(at("b"));
	dqt_init(&c);
	(void)wd_rule(&c, "/D", DQ_STANDING_F_SUBTREE, OP(RENAME),
	    DQ_STANDING_ERRNO, EACCES);
	for (aborts = 1; aborts <= 2; aborts++) {
		memset(&s, 0, sizeof(s));
		step(&s, K_CHROOT, wd, 0);
		step2(&s, K_RENAME, aborts == 1 ? "/a" : "/b",
		    aborts == 1 ? "/D/a" : "/D/b");
		knob_set(DEST_SMR_ABORT, aborts);
		run_steps(&c, &s, &r);
		CHECK_RR(&r, 1, EACCES);
		ATF_CHECK_EQ_MSG(0u, knob_get(DEST_SMR_ABORT), "aborts %u",
		    aborts);
		memset(&s, 0, sizeof(s));
		step(&s, K_CHROOT, wd, 0);
		step2(&s, K_RENAME, aborts == 1 ? "/a" : "/b",
		    aborts == 1 ? "/u/a" : "/u/b");
		knob_set(DEST_SMR_ABORT, aborts);
		run_steps(&c, &s, &r);
		CHECK_RR(&r, 1, 0);
	}
	ATF_CHECK_EQ(1, nposted2(&c, DQ_ROP_RENAME, "/a", "/D/a"));
	ATF_CHECK_EQ(1, nposted2(&c, DQ_ROP_RENAME, "/a", "/u/a"));
	ATF_CHECK_EQ(1, nposted2(&c, DQ_ROP_RENAME, "/b", "/D/b"));
	ATF_CHECK_EQ(1, nposted2(&c, DQ_ROP_RENAME, "/b", "/u/b"));
	ATF_CHECK_EQ(-1, access(at("D/a"), F_OK));
	ATF_CHECK_EQ(-1, access(at("D/b"), F_OK));
	ATF_CHECK_EQ(0, access(at("u/a"), F_OK));
	ATF_CHECK_EQ(0, access(at("u/b"), F_OK));
	stats2(&c, &pass, &deny);
	ATF_CHECK_EQ_MSG(2, deny, "ds2_standing_deny %ju", (uintmax_t)deny);
	dqt_fini(&c);
}
ATF_TC_CLEANUP(srw_p13_dest_slow_path, tc)
{
	u_int zero;

	zero = 0;
	(void)sysctlbyname(DEST_SMR_ABORT, NULL, NULL, &zero, sizeof(zero));
}

/*
 * SR-P14 (R-L5): on a kernel that refuses WRITES and the two-path
 * operations (an older one, here the test knob) dq_standing_add_defaults
 * installs FK2's set and says so; FK2's refusals hold and the new ones
 * post.
 */
#define	REFUSE_WRITES	"debug.dq.standing_refuse_writes"

DQ_TC_CLEANUP(srw_p14_fallback_old_kernel);
ATF_TC_BODY(srw_p14_fallback_old_kernel, tc)
{
	uint64_t ids[DQ_STANDING_DEFAULTS];
	struct dqt_ctl c;
	struct steps s;
	struct sres r;
	uint32_t set;
	int dfd;

	dqt_require_fault_knob(REFUSE_WRITES);
	wd_init();
	mkdirs(at("Capabilities"));
	mkdirs(at("Capabilities/System"));
	mkdirs(at("Capabilities/Apps"));
	memset(&s, 0, sizeof(s));
	step(&s, K_CHROOT, wd, 0);
	step(&s, K_MKDIR, DQ_STANDING_SB_APPS "/a.cap", 0);
	step(&s, K_OPEN, DQ_STANDING_SB_APPS "/x", O_WRONLY | O_CREAT);
	dqt_init(&c);
	dfd = open(wd, O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(dfd >= 0);
	knob_set(REFUSE_WRITES, 1);
	set = 0;
	ATF_REQUIRE_EQ_MSG(0, dq_standing_add_defaults(c.q, dfd, ids, &set),
	    "dq_standing_add_defaults: %s", strerror(errno));
	(void)close(dfd);
	ATF_CHECK_EQ(0u, knob_get(REFUSE_WRITES));
	ATF_CHECK_EQ_MSG((uint32_t)DQ_STANDING_DEFAULTS_FK2, set,
	    "the set installed: %u", set);
	run_steps(&c, &s, &r);
	CHECK_RR(&r, 1, EACCES);
	CHECK_RR(&r, 2, 0);
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_OPEN, DQ_STANDING_SB_APPS "/x"));
	dqt_fini(&c);
}
ATF_TC_CLEANUP(srw_p14_fallback_old_kernel, tc)
{
	u_int zero;

	zero = 0;
	(void)sysctlbyname(REFUSE_WRITES, NULL, NULL, &zero, sizeof(zero));
}

/*
 * SR-P15 (Q-W5, review 3 L1 and L2): a refusing subtree rule also refuses
 * the operations it names on a proper ancestor of its path: (a) renaming
 * it, (b) removing it, (c) renaming onto a missing one, (f) a symbolic
 * link at a missing one; (d) a sibling posts; (e) an ASK on the ancestor
 * does not reopen it; (g) a rule naming only MKDIR does not refuse a
 * rename of its ancestor.
 */
DQ_TC(srw_p15_ancestor_swap);
ATF_TC_BODY(srw_p15_ancestor_swap, tc)
{
	uint64_t pass, deny;
	struct dqt_ctl c;
	struct steps s;
	struct sres r;
	int dfd;

	wd_init();
	mkdirs(at("Capabilities"));
	mkdirs(at("Capabilities/System"));
	mkdirs(at("Capabilities/Apps"));
	mkdirs(at("tmp"));
	mkdirs(at("tmp/C"));
	mkdirs(at("M"));
	mkdirs(at("M/sub"));
	memset(&s, 0, sizeof(s));
	step(&s, K_CHROOT, wd, 0);
	step2(&s, K_RENAME, "/Capabilities", "/CapOld");	/* (a) 1 */
	step(&s, K_RMDIR, "/Capabilities", 0);			/* (b) 2 */
	step2(&s, K_RENAME, "/tmp/C", "/Anc");			/* (c) 3 */
	step(&s, K_MKDIR, "/Capabilities2", 0);			/* (d) 4 */
	step2(&s, K_SYMLINK_TO, "/Anc", "/tmp/C");		/* (f) 5 */
	step2(&s, K_RENAME, "/M", "/M2");			/* (g) 6 */
	dqt_init(&c);
	dfd = open(wd, O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(dfd >= 0);
	ATF_REQUIRE_EQ_MSG(0, dq_standing_add_defaults(c.q, dfd, NULL, NULL),
	    "dq_standing_add_defaults: %s", strerror(errno));
	(void)close(dfd);
	/* (e) an ASK on the ancestor itself. */
	(void)wd_rule(&c, "/Capabilities", 0, OP(RENAME) | OP(RMDIR),
	    DQ_STANDING_ASK, 0);
	/* (c), (f): a rule under a missing ancestor. */
	(void)wd_rule(&c, "/Anc/Apps", DQ_STANDING_F_SUBTREE,
	    OP(RENAME) | OP(SYMLINK), DQ_STANDING_ERRNO, EACCES);
	/* (g) */
	(void)wd_rule(&c, "/M/sub", DQ_STANDING_F_SUBTREE, OP(MKDIR),
	    DQ_STANDING_ERRNO, EACCES);
	run_steps(&c, &s, &r);
	CHECK_RR(&r, 1, EACCES);
	CHECK_RR(&r, 2, EACCES);
	CHECK_RR(&r, 3, EACCES);
	CHECK_RR(&r, 4, 0);
	CHECK_RR(&r, 5, EACCES);
	CHECK_RR(&r, 6, 0);
	ATF_CHECK_EQ(0, nposted(&c, DQ_ROP_RENAME, "/Capabilities"));
	ATF_CHECK_EQ(0, nposted(&c, DQ_ROP_RMDIR, "/Capabilities"));
	ATF_CHECK_EQ(1, nposted2(&c, DQ_ROP_RENAME, "/tmp/C", "/Anc"));
	ATF_CHECK_EQ(1, nposted(&c, DQ_ROP_MKDIR, "/Capabilities2"));
	ATF_CHECK_EQ(0, nposted(&c, DQ_ROP_SYMLINK, "/Anc"));
	ATF_CHECK_EQ(1, nposted2(&c, DQ_ROP_RENAME, "/M", "/M2"));
	ATF_CHECK_EQ(0, access(at("Capabilities/Apps"), F_OK));
	ATF_CHECK_EQ(-1, access(at("CapOld"), F_OK));
	ATF_CHECK_EQ(-1, access(at("Anc"), F_OK));
	ATF_CHECK_EQ(0, access(at("tmp/C"), F_OK));
	stats2(&c, &pass, &deny);
	ATF_CHECK_EQ_MSG(4, deny, "ds2_standing_deny %ju", (uintmax_t)deny);
	dqt_fini(&c);
}

/*
 * SR-P17 (implementation review 1 I-M1): the stored destination of a redo
 * is never released under the rename's vnode locks.  The lock-free walk
 * gives up once, the rename parks after naming the directory A with no
 * lock held; meanwhile A is removed and a new directory made at its name;
 * the redo then walks to the new directory, and the reference to A (its
 * last: A is unlinked) is dropped only after the call's vnodes are
 * unlocked.  The rename lands in the new directory, nothing hangs, and the
 * controller is asked once (the redo replays its answer).
 *
 * What this pin does not show by itself (review 2 L1): vnode locks are
 * DUPOK, so WITNESS stays silent for a same-type pair, and an unlocked A
 * makes a vrele under the call's locks pass here too.  The unlocked
 * release is guarded by WITNESS_WARN in dqres_dest_release, which panics a
 * WITNESS kernel when a caller holds a vnode lock; this case drives that
 * release, so on a WITNESS test kernel it fails if the release moves back
 * under the locks (shown red once with forget calling release).
 */
#define	SRW_PARK_WAIT_MS	(300 * 1000)

struct srw_p17 {
	char	 from[256], to[256];
};

static void
c_srw_p17(void *arg, void *result)
{
	const struct srw_p17 *a = arg;
	struct dqt_rr *rr = result;

	DQT_RR(*rr, rename(a->from, a->to));
}

DQ_TC_CLEANUP(srw_p17_dest_stale_released_unlocked);
ATF_TC_BODY(srw_p17_dest_stale_released_unlocked, tc)
{
	struct dqt_achild ch;
	struct srw_p17 a;
	struct dqt_ctl c;
	struct dqt_rr rr;
	struct stat st1, st2;

	dqt_require_fault_knob(DEST_SMR_ABORT);
	dqt_require_fault_knob(DQT_HOOK_DEST);
	wd_init();
	mkdirs(at("D"));
	mkdirs(at("p"));
	mkdirs(at("p/A"));
	mkfile(at("f"));
	ATF_REQUIRE_EQ(0, stat(at("p/A"), &st1));
	memset(&a, 0, sizeof(a));
	strlcpy(a.from, at("f"), sizeof(a.from));
	strlcpy(a.to, at("p/A/f"), sizeof(a.to));
	dqt_init(&c);
	/* A RENAME rule elsewhere makes the destination check run. */
	(void)wd_rule(&c, "/D", DQ_STANDING_F_SUBTREE, OP(RENAME),
	    DQ_STANDING_ERRNO, EACCES);
	knob_set(DEST_SMR_ABORT, 1);
	dqt_hook_arm(DQT_HOOK_DEST, 1);
	dqt_attach_spawn(&c, &ch, c_srw_p17, &a);
	ATF_REQUIRE_MSG(dqt_hook_wait(DQT_HOOK_DEST, 1, SRW_PARK_WAIT_MS),
	    "the rename did not park after naming its destination");
	/* A goes; a new directory takes its name. */
	ATF_REQUIRE_EQ(0, rmdir(at("p/A")));
	mkdirs(at("p/A"));
	ATF_REQUIRE_EQ(0, stat(at("p/A"), &st2));
	ATF_REQUIRE(st1.st_ino != st2.st_ino || st1.st_gen != st2.st_gen);
	dqt_hook_release(DQT_HOOK_DEST);
	memset(&rr, 0, sizeof(rr));
	dqt_attach_collect(&ch, &rr, sizeof(rr));
	ATF_CHECK_EQ_MSG(0, rr.err, "rename: %s", strerror(rr.err));
	ATF_CHECK_EQ(0, access(at("p/A/f"), F_OK));
	ATF_CHECK_EQ(0u, knob_get(DEST_SMR_ABORT));
	/* The controller was asked once: the redo replayed its answer. */
	ATF_CHECK_EQ(1, nposted2(&c, DQ_ROP_RENAME, a.from, a.to));
	dqt_fini(&c);
}
ATF_TC_CLEANUP(srw_p17_dest_stale_released_unlocked, tc)
{
	u_int zero;

	zero = 0;
	(void)sysctlbyname(DEST_SMR_ABORT, NULL, NULL, &zero, sizeof(zero));
	dqt_hooks_cleanup();
}

/*
 * SR-P18 (implementation review 1 I-M2): an unsupervised link(2) that
 * takes a file system's ERELOOKUP retry with a signal pending is not
 * interrupted, as upstream's: the retry runs, the link is made, and the
 * signal is delivered after it (no EINTR).  The retry is simulated by the
 * test knob debug.dq.link_relookup, keyed to the child's pid so that no
 * other process's link takes it, which posts SIGUSR1 to the process as
 * it returns ERELOOKUP; softupdates gives no deterministic one.  The
 * handler is installed without SA_RESTART, so an interrupted link would
 * fail EINTR.
 */
#define	LINK_RELOOKUP	"debug.dq.link_relookup"

static volatile sig_atomic_t srw_p18_got;

static void
srw_p18_handler(int sig __unused)
{

	srw_p18_got++;
}

struct srw_p18 {
	char	 from[256], to[256];
};

struct srw_p18_res {
	struct dqt_rr	 rr;
	int		 got;
};

static void
c_srw_p18(void *arg, void *result)
{
	const struct srw_p18 *a = arg;
	struct srw_p18_res *r = result;
	struct sigaction sa;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = srw_p18_handler;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = 0;			/* no SA_RESTART */
	if (sigaction(SIGUSR1, &sa, NULL) != 0)
		_exit(2);
	knob_set(LINK_RELOOKUP, (u_int)getpid());
	DQT_RR(r->rr, link(a->from, a->to));
	r->got = srw_p18_got;
}

DQ_TC_CLEANUP(srw_p18_link_relookup_not_interrupted);
ATF_TC_BODY(srw_p18_link_relookup_not_interrupted, tc)
{
	struct srw_p18_res r;
	struct srw_p18 a;

	dqt_require_fault_knob(LINK_RELOOKUP);
	wd_init();
	mkfile(at("lf"));
	memset(&a, 0, sizeof(a));
	strlcpy(a.from, at("lf"), sizeof(a.from));
	strlcpy(a.to, at("lf2"), sizeof(a.to));
	memset(&r, 0, sizeof(r));
	/* Unsupervised: a plain child, no queue. */
	dqt_run_child(c_srw_p18, &a, &r, sizeof(r));
	ATF_CHECK_EQ_MSG(0, r.rr.err, "link: %s", strerror(r.rr.err));
	ATF_CHECK_EQ(0, access(at("lf2"), F_OK));
	ATF_CHECK_EQ_MSG(1, r.got, "SIGUSR1 delivered %d times", r.got);
	ATF_CHECK_EQ(0u, knob_get(LINK_RELOOKUP));
}
ATF_TC_CLEANUP(srw_p18_link_relookup_not_interrupted, tc)
{
	u_int zero;

	zero = 0;
	(void)sysctlbyname(LINK_RELOOKUP, NULL, NULL, &zero, sizeof(zero));
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, validation);
	ATF_TP_ADD_TC(tp, errno_rule_by_ops);
	ATF_TP_ADD_TC(tp, add_after_death);
	ATF_TP_ADD_TC(tp, pass_no_event);
	ATF_TP_ADD_TC(tp, exact_vs_subtree);
	ATF_TP_ADD_TC(tp, component_aligned);
	ATF_TP_ADD_TC(tp, dot_and_slashes);
	ATF_TP_ADD_TC(tp, open_mode_class);
	ATF_TP_ADD_TC(tp, op_mask);
	ATF_TP_ADD_TC(tp, longest_wins_ask);
	ATF_TP_ADD_TC(tp, deny_errno_order);
	ATF_TP_ADD_TC(tp, dotdot_posts);
	ATF_TP_ADD_TC(tp, symlink_out_asks);
	ATF_TP_ADD_TC(tp, chroot_root_qualifier);
	ATF_TP_ADD_TC(tp, jail_root);
	ATF_TP_ADD_TC(tp, served_start_posts);
	ATF_TP_ADD_TC(tp, served_root_posts);
	ATF_TP_ADD_TC(tp, rinroot_posts);
	ATF_TP_ADD_TC(tp, linux_abi_posts);
	ATF_TP_ADD_TC(tp, exec_interp_exact);
	ATF_TP_ADD_TC(tp, exec_interp_subtree_link);
	ATF_TP_ADD_TC(tp, fork_exec_inherit);
	ATF_TP_ADD_TC(tp, controller_death_fails_closed);
	ATF_TP_ADD_TC(tp, del_then_posts);
	ATF_TP_ADD_TC(tp, stress_change_while_lookups);
	ATF_TP_ADD_TC(tp, stress_flush_while_lookups);
	ATF_TP_ADD_TC(tp, stress_close_while_lookups);
	ATF_TP_ADD_TC(tp, relative_starts_post);
	ATF_TP_ADD_TC(tp, never_relaxes_beneath);
	ATF_TP_ADD_TC(tp, never_relaxes_capmode);
	ATF_TP_ADD_TC(tp, emptypath_same);
	ATF_TP_ADD_TC(tp, defaults_install_folders);
	ATF_TP_ADD_TC(tp, srw_p0_fk2_rules_post_twopath);
	ATF_TP_ADD_TC(tp, srw_p1_writes_open_class);
	ATF_TP_ADD_TC(tp, srw_p2_opath_wronly_is_read);
	ATF_TP_ADD_TC(tp, srw_p2b_creat_directory_is_read);
	ATF_TP_ADD_TC(tp, srw_p3_writes_xattr_acl);
	ATF_TP_ADD_TC(tp, srw_p4_twopath_sides);
	ATF_TP_ADD_TC(tp, srw_p5_twopath_order);
	ATF_TP_ADD_TC(tp, srw_p6_twopath_dest_symlink);
	ATF_TP_ADD_TC(tp, srw_p8_relative_refusals);
	ATF_TP_ADD_TC(tp, srw_p9_writes_validation);
	ATF_TP_ADD_TC(tp, srw_p11_dotdot_dest_bypass);
	ATF_TP_ADD_TC(tp, srw_p12_dest_unnamed_fail_closed);
	ATF_TP_ADD_TC(tp, srw_p13_dest_slow_path);
	ATF_TP_ADD_TC(tp, srw_p14_fallback_old_kernel);
	ATF_TP_ADD_TC(tp, srw_p15_ancestor_swap);
	ATF_TP_ADD_TC(tp, srw_p17_dest_stale_released_unlocked);
	ATF_TP_ADD_TC(tp, srw_p18_link_relookup_not_interrupted);
	return (atf_no_error());
}
