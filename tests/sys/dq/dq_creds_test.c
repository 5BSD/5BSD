/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * The requester's credential (C14, unix-illusion rev 8 7, D196).  A
 * RESOLVE carries the requester's supplementary groups after its strings
 * and the privileges the kernel evaluated for the operation
 * (dq_event_cred); dq_serve_tree decides directory access with them as
 * the file system would (dq_access: search on every directory walked,
 * write on the parent to create or remove, the sticky rule, a directory
 * moved to another parent) and gives what it creates to the requester.
 * Each tree case runs the same steps in the served root and, as the same
 * credential, in chroot(8) of an identical tree: the errnos and the
 * created names' owners must agree.
 */

#include <sys/param.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>

#include <grp.h>

#include "dqt_tree.h"

#define	RUID	1001		/* the requester */
#define	RGID	1001
#define	SGID0	2000		/* its supplementary groups */
#define	SGID1	2001
/*
 * A group the requester is not in: above every supplementary range these
 * cases build (SGID0 up to SGID0 + NG_TRUNC - 1; asserted there).  3000
 * was inside groups_ngroups_max's SGID0..SGID0 + 1022, so that case's
 * requester was a member of o's group.
 */
#define	OGID	5000

/* ------------------------------------------------------- credentials --- */

/* A credential set in a child before the attach (or the chroot). */
struct ccred {
	uid_t	uid;
	gid_t	gid;
	int	ngroups;
	gid_t	*groups;
};

static int
ccred_set(void *arg)
{
	struct ccred *c = arg;

	if (setgroups(c->ngroups, c->groups) != 0 || setgid(c->gid) != 0 ||
	    setuid(c->uid) != 0)
		return (-1);
	return (0);
}

/* What the controller saw: the first RESOLVE of op (0: any) on path. */
struct seen {
	pthread_mutex_t	mtx;
	uint32_t	op;
	char		path[64];
	bool		got;
	int		err;		/* dq_event_cred's errno */
	uint32_t	rflags;
	struct dq_cred	cred;
	uint32_t	ngroups;
	uint32_t	groups[DQ_NGROUPS_MAX];
};

static int
seen_hook(struct dqt_tree *s, const struct dq_event *ev,
    const struct dq_resolve_body *rb, const char *path)
{
	struct seen *w = s->hookarg;

	pthread_mutex_lock(&w->mtx);
	if (!w->got && (w->op == 0 || w->op == rb->drs_op) &&
	    strcmp(w->path, path) == 0) {
		w->got = true;
		w->rflags = rb->drs_rflags;
		w->err = dq_event_cred(ev, &w->cred) == 0 ? 0 : errno;
		if (w->err == 0) {
			w->ngroups = w->cred.dcr_ngroups;
			memcpy(w->groups, w->cred.dcr_groups,
			    w->ngroups * sizeof(uint32_t));
			w->cred.dcr_groups = NULL;
		}
	}
	pthread_mutex_unlock(&w->mtx);
	return (0);		/* the tree answers */
}

static void
seen_init(struct seen *w, uint32_t op, const char *path)
{

	memset(w, 0, sizeof(*w));
	ATF_REQUIRE(pthread_mutex_init(&w->mtx, NULL) == 0);
	w->op = op;
	strlcpy(w->path, path, sizeof(w->path));
}

struct one_res {
	int	err[2];
};

static void
stat_a_fn(void *arg __unused, void *out)
{
	struct one_res *r = out;
	struct stat st;

	r->err[0] = DQT_ERRNO_OF(stat("/a", &st));
	r->err[1] = DQT_ERRNO_OF(access("/d/f", R_OK));
}

/*
 * requester_groups_in_trailer: an unprivileged requester's stat(2) posts
 * its supplementary groups (not its effective gid) and no privilege bit;
 * access(2) runs with the real ids (DQ_RF_REALIDS).  A root requester's
 * posts the privileges it holds (LOOKUP).  Before C14 drs_ngroups and
 * drs_priv were 0.
 */
DQT_TREE_TC(requester_groups_in_trailer);
ATF_TC_BODY(requester_groups_in_trailer, tc)
{
	gid_t groups[] = { SGID0, SGID1, OGID + 7 };
	struct ccred c = { RUID, RGID, nitems(groups), groups };
	struct dqt_tree s;
	struct one_res r;
	struct seen *w, *wa;
	int status;

	w = malloc(sizeof(*w));
	wa = malloc(sizeof(*wa));
	ATF_REQUIRE(w != NULL && wa != NULL);
	dqt_tree_make("t");
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT);
	seen_init(w, DQ_ROP_STAT, "/a");
	s.hook = seen_hook;
	s.hookarg = w;
	status = dqt_tree_child_pre(&s, s.sroot, s.sroot, ccred_set, &c,
	    stat_a_fn, NULL, &r, sizeof(r));
	dqt_require_exit0(status, "unprivileged child");
	ATF_REQUIRE_MSG(w->got, "no STAT event for /a");
	DQT_CHECK_ERRNO(0, w->err, "dq_event_cred");
	ATF_CHECK_EQ(RUID, w->cred.dcr_uid);
	ATF_CHECK_EQ(RGID, w->cred.dcr_gid);
	ATF_CHECK_EQ(nitems(groups), w->ngroups);
	if (w->ngroups == nitems(groups)) {
		ATF_CHECK_EQ(SGID0, w->groups[0]);
		ATF_CHECK_EQ(SGID1, w->groups[1]);
		ATF_CHECK_EQ(OGID + 7, w->groups[2]);
	}
	ATF_CHECK(!w->cred.dcr_truncated);
	ATF_CHECK_EQ_MSG(0, w->cred.dcr_priv, "an unprivileged requester's "
	    "drs_priv is %#x", w->cred.dcr_priv);
	ATF_CHECK_EQ(0, w->rflags & DQ_RF_REALIDS);
	/* access(2): the real ids. */
	seen_init(wa, DQ_ROP_ACCESS, "/d/f");
	s.hookarg = wa;
	status = dqt_tree_child_pre(&s, s.sroot, s.sroot, ccred_set, &c,
	    stat_a_fn, NULL, &r, sizeof(r));
	dqt_require_exit0(status, "unprivileged child, access");
	ATF_REQUIRE_MSG(wa->got, "no ACCESS event for /d/f");
	ATF_CHECK_MSG((wa->rflags & DQ_RF_REALIDS) != 0, "access(2) without "
	    "AT_EACCESS has no DQ_RF_REALIDS");
	/* Root: the privileges it holds. */
	seen_init(w, DQ_ROP_STAT, "/a");
	s.hookarg = w;
	status = dqt_tree_child(&s, s.sroot, s.sroot, stat_a_fn, NULL, &r,
	    sizeof(r));
	dqt_require_exit0(status, "root child");
	ATF_REQUIRE_MSG(w->got, "no STAT event for /a (root)");
	ATF_CHECK_MSG((w->cred.dcr_priv & DQ_SAPRIV_LOOKUP) != 0, "root's "
	    "drs_priv %#x lacks DQ_SAPRIV_LOOKUP", w->cred.dcr_priv);
	s.hook = NULL;
	dqt_tree_stop(&s);
	free(w);
	free(wa);
}

/*
 * groups_ngroups_max: exactly DQ_NGROUPS_MAX supplementary groups are all
 * posted, without DQ_RF_GROUPS_TRUNC, and a search decided by the last
 * one matches chroot(8).
 */
static void
search_g_fn(void *arg __unused, void *out)
{
	struct one_res *r = out;
	struct stat st;

	r->err[0] = DQT_ERRNO_OF(stat("/g/f", &st));
	r->err[1] = DQT_ERRNO_OF(stat("/o/f", &st));
}

/* fn in chroot(8) of dir with credential c; out comes back. */
static void
oracle_run(const char *dir, struct ccred *c, dqt_tree_child_fn fn,
    void *arg, void *out, size_t outlen)
{
	int p[2], status;
	pid_t pid;

	ATF_REQUIRE(pipe(p) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(p[0]);
		if (chroot(dir) != 0 || chdir("/") != 0 || ccred_set(c) != 0)
			_exit(1);
		fn(arg, out);
		_exit(write(p[1], out, outlen) == (ssize_t)outlen ? 0 : 3);
	}
	close(p[1]);
	ATF_REQUIRE_MSG(dqt_read_full(p[0], out, outlen) == outlen,
	    "the chroot oracle returned no result");
	close(p[0]);
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	dqt_require_exit0(status, "chroot oracle");
}

/* The two directories of the group cases: g (group gin), o (group gout). */
static void
make_group_tree(const char *dir, gid_t gin, gid_t gout, mode_t mode)
{
	char p[PATH_MAX];

	dqt_tree_make(dir);
	dqt_tree_mkdir(dir, "g");
	dqt_tree_file(dir, "g/f", "g\n");
	dqt_tree_mkdir(dir, "o");
	dqt_tree_file(dir, "o/f", "o\n");
	snprintf(p, sizeof(p), "%s/g", dir);
	ATF_REQUIRE(chown(p, 0, gin) == 0 && chmod(p, mode) == 0);
	snprintf(p, sizeof(p), "%s/o", dir);
	ATF_REQUIRE(chown(p, 0, gout) == 0 && chmod(p, mode) == 0);
}

DQT_TREE_TC(groups_ngroups_max);
ATF_TC_BODY(groups_ngroups_max, tc)
{
	struct ccred c;
	struct dqt_tree s;
	struct one_res r, o;
	struct seen *w;
	char b2[PATH_MAX];
	int i, status;

	c.uid = RUID;
	c.gid = RGID;
	c.ngroups = DQ_NGROUPS_MAX;
	c.groups = calloc(DQ_NGROUPS_MAX, sizeof(gid_t));
	w = malloc(sizeof(*w));
	ATF_REQUIRE(c.groups != NULL && w != NULL);
	for (i = 0; i < DQ_NGROUPS_MAX; i++)
		c.groups[i] = SGID0 + i;
	/* g is searchable by its group only; its group is the last one. */
	make_group_tree("t", SGID0 + DQ_NGROUPS_MAX - 1, OGID, 0710);
	make_group_tree("t2", SGID0 + DQ_NGROUPS_MAX - 1, OGID, 0710);
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT);
	seen_init(w, DQ_ROP_STAT, "/g/f");
	s.hook = seen_hook;
	s.hookarg = w;
	status = dqt_tree_child_pre(&s, s.sroot, s.sroot, ccred_set, &c,
	    search_g_fn, NULL, &r, sizeof(r));
	dqt_require_exit0(status, "child");
	ATF_REQUIRE_MSG(w->got, "no STAT event for /g/f");
	DQT_CHECK_ERRNO(0, w->err, "dq_event_cred");
	ATF_CHECK_EQ(DQ_NGROUPS_MAX, w->ngroups);
	ATF_CHECK(!w->cred.dcr_truncated);
	if (w->ngroups == DQ_NGROUPS_MAX)
		ATF_CHECK_EQ((uint32_t)(SGID0 + DQ_NGROUPS_MAX - 1),
		    w->groups[DQ_NGROUPS_MAX - 1]);
	DQT_CHECK_ERRNO(0, r.err[0], "served: search by the last group");
	DQT_CHECK_ERRNO(EACCES, r.err[1], "served: search, not a member");
	s.hook = NULL;
	dqt_tree_stop(&s);
	ATF_REQUIRE(realpath("t2", b2) != NULL);
	oracle_run(b2, &c, search_g_fn, NULL, &o, sizeof(o));
	ATF_CHECK_EQ_MSG(o.err[0], r.err[0], "chroot %d, served %d", o.err[0],
	    r.err[0]);
	ATF_CHECK_EQ_MSG(o.err[1], r.err[1], "chroot %d, served %d", o.err[1],
	    r.err[1]);
	free(c.groups);
	free(w);
}

/*
 * groups_truncated: with kern.ngroups raised past DQ_NGROUPS_MAX (loader
 * tunable), a credential of 2000 groups posts the first 1023 with
 * DQ_RF_GROUPS_TRUNC.  A directory 0701 whose group is group #1500 (not
 * posted): its members are denied search, others allowed, so the
 * decision depends on an unknown membership and is refused (EACCES, as
 * chroot(8) denies the member), counted in tc_groups_unknown; one 0710 of
 * group #10 is decided from the posted list.
 */
#define	NG_TRUNC	2000
_Static_assert(OGID >= SGID0 + NG_TRUNC && OGID >= SGID0 + DQ_NGROUPS_MAX,
    "OGID is inside a supplementary group range");

DQT_TREE_TC(groups_truncated);
ATF_TC_BODY(groups_truncated, tc)
{
	struct dq_tree_counts cnt;
	struct ccred c;
	struct dqt_tree s;
	struct one_res r, o;
	struct seen *w;
	char b2[PATH_MAX], p[PATH_MAX];
	size_t len;
	int i, ng, status;

	len = sizeof(ng);
	if (sysctlbyname("kern.ngroups", &ng, &len, NULL, 0) != 0 ||
	    ng < NG_TRUNC)
		atf_tc_skip("DEFERRED_NGROUPS_TIER: needs kern.ngroups >= %d "
		    "(loader tunable)",
		    NG_TRUNC);
	c.uid = RUID;
	c.gid = RGID;
	c.ngroups = NG_TRUNC;
	c.groups = calloc(NG_TRUNC, sizeof(gid_t));
	w = malloc(sizeof(*w));
	ATF_REQUIRE(c.groups != NULL && w != NULL);
	for (i = 0; i < NG_TRUNC; i++)
		c.groups[i] = SGID0 + i;
	/* g: 0701 of group #1500; o: 0710 of group #10. */
	make_group_tree("t", SGID0 + 1499, SGID0 + 9, 0701);
	make_group_tree("t2", SGID0 + 1499, SGID0 + 9, 0701);
	ATF_REQUIRE(chmod("t/o", 0710) == 0 && chmod("t2/o", 0710) == 0);
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT);
	seen_init(w, DQ_ROP_STAT, "/g/f");
	s.hook = seen_hook;
	s.hookarg = w;
	status = dqt_tree_child_pre(&s, s.sroot, s.sroot, ccred_set, &c,
	    search_g_fn, NULL, &r, sizeof(r));
	dqt_require_exit0(status, "child");
	ATF_REQUIRE_MSG(w->got, "no STAT event for /g/f");
	DQT_CHECK_ERRNO(0, w->err, "dq_event_cred");
	ATF_CHECK_EQ(DQ_NGROUPS_MAX, w->ngroups);
	ATF_CHECK(w->cred.dcr_truncated);
	DQT_CHECK_ERRNO(EACCES, r.err[0], "served: membership not posted");
	DQT_CHECK_ERRNO(0, r.err[1], "served: search by group #10");
	dq_tree_get_counts(s.tree, &cnt);
	ATF_CHECK_MSG(cnt.tc_groups_unknown >= 1, "tc_groups_unknown %ju",
	    (uintmax_t)cnt.tc_groups_unknown);
	s.hook = NULL;
	dqt_tree_stop(&s);
	ATF_REQUIRE(realpath("t2", b2) != NULL);
	snprintf(p, sizeof(p), "%s", b2);
	oracle_run(p, &c, search_g_fn, NULL, &o, sizeof(o));
	ATF_CHECK_EQ_MSG(o.err[0], r.err[0], "chroot %d, served %d", o.err[0],
	    r.err[0]);
	ATF_CHECK_EQ_MSG(o.err[1], r.err[1], "chroot %d, served %d", o.err[1],
	    r.err[1]);
	free(c.groups);
	free(w);
}

/* ------------------------------------------------------------ DAC --- */

#define	DAC_N	15

struct dac_res {
	int	err[DAC_N];
};

/*
 * The requester's steps, in a served root or in chroot(8) (rev 8 7
 * tests): search denied mid-path (an existing and a missing name), access
 * through a supplementary group, creating in a directory it may not write
 * (a new name, an existing one), the sticky rule (another's file, its
 * own), a missing name in a directory it may not write, a directory it
 * cannot write moved to another parent, the same move within its
 * parent, and a link of a directory.
 */
static void
dac_fn(void *arg __unused, void *out)
{
	struct dac_res *r = out;
	struct stat st;
	int fd;

	r->err[0] = DQT_ERRNO_OF(stat("/s/x", &st));
	r->err[1] = DQT_ERRNO_OF(stat("/s/missing", &st));
	r->err[2] = DQT_ERRNO_OF(stat("/g/f", &st));
	r->err[3] = DQT_ERRNO_OF(mkdir("/ro/n", 0755));
	fd = open("/ro/nf", O_WRONLY | O_CREAT, 0644);
	r->err[4] = fd < 0 ? errno : 0;
	if (fd >= 0)
		close(fd);
	r->err[5] = DQT_ERRNO_OF(mkdir("/ro/e", 0755));
	r->err[6] = DQT_ERRNO_OF(unlink("/st/rootfile"));
	fd = open("/st/mine", O_WRONLY | O_CREAT | O_EXCL, 0644);
	r->err[7] = fd < 0 ? errno : 0;
	if (fd >= 0)
		close(fd);
	r->err[8] = DQT_ERRNO_OF(unlink("/st/mine"));
	r->err[9] = DQT_ERRNO_OF(unlink("/ro/missing"));
	r->err[10] = DQT_ERRNO_OF(rename("/w1/dd", "/w2/dd"));
	r->err[11] = DQT_ERRNO_OF(rename("/w1/dd", "/w1/dd2"));
	r->err[12] = DQT_ERRNO_OF(unlink("/ro/x"));
	r->err[13] = DQT_ERRNO_OF(rmdir("/ro/e"));
	/* A directory's link: EPERM before the target's checks (L2). */
	r->err[14] = DQT_ERRNO_OF(link("/w1", "/ro/lnk"));
}

static void
make_dac_tree(const char *dir)
{
	char p[PATH_MAX];

	dqt_tree_make(dir);
	dqt_tree_mkdir(dir, "s");
	dqt_tree_file(dir, "s/x", "x\n");
	snprintf(p, sizeof(p), "%s/s", dir);
	ATF_REQUIRE(chmod(p, 0700) == 0);
	dqt_tree_mkdir(dir, "g");
	dqt_tree_file(dir, "g/f", "f\n");
	snprintf(p, sizeof(p), "%s/g", dir);
	ATF_REQUIRE(chown(p, 0, SGID0) == 0 && chmod(p, 0750) == 0);
	dqt_tree_mkdir(dir, "ro");
	dqt_tree_mkdir(dir, "ro/e");
	dqt_tree_file(dir, "ro/x", "x\n");
	dqt_tree_mkdir(dir, "st");
	dqt_tree_file(dir, "st/rootfile", "r\n");
	snprintf(p, sizeof(p), "%s/st", dir);
	ATF_REQUIRE(chmod(p, 01777) == 0);
	snprintf(p, sizeof(p), "%s/st/rootfile", dir);
	ATF_REQUIRE(chmod(p, 0666) == 0);
	dqt_tree_mkdir(dir, "w1");
	dqt_tree_mkdir(dir, "w2");
	dqt_tree_mkdir(dir, "w1/dd");
	snprintf(p, sizeof(p), "%s/w1", dir);
	ATF_REQUIRE(chmod(p, 0777) == 0);
	snprintf(p, sizeof(p), "%s/w2", dir);
	ATF_REQUIRE(chmod(p, 0777) == 0);
	snprintf(p, sizeof(p), "%s/w1/dd", dir);
	ATF_REQUIRE(chown(p, RUID, RGID) == 0 && chmod(p, 0555) == 0);
}

/*
 * serve_tree_requester_dac: each step's errno equals chroot(8)'s, and the
 * notable ones are pinned: EACCES mid-path for an existing and a missing
 * name, the group's access, EACCES to create (EEXIST first for an
 * existing name), EPERM under the sticky rule, ENOENT for a missing name,
 * EACCES to move an unwritable directory to another parent.  Before C14
 * dq_serve_tree checked none of them (it created and removed as itself).
 */
DQT_TREE_TC(serve_tree_requester_dac);
ATF_TC_BODY(serve_tree_requester_dac, tc)
{
	static const int want[DAC_N] = { EACCES, EACCES, 0, EACCES, EACCES,
	    EEXIST, EPERM, 0, 0, ENOENT, EACCES, 0, EACCES, EACCES, EPERM };
	gid_t groups[] = { SGID0 };
	struct ccred c = { RUID, RGID, nitems(groups), groups };
	struct dqt_tree s;
	struct dac_res r, o;
	char b2[PATH_MAX];
	int i, status;

	make_dac_tree("t");
	make_dac_tree("t2");
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT | DQ_TREE_F_WRITE);
	memset(&r, 0, sizeof(r));
	status = dqt_tree_child_pre(&s, s.sroot, s.sroot, ccred_set, &c,
	    dac_fn, NULL, &r, sizeof(r));
	dqt_require_exit0(status, "served child");
	dqt_tree_stop(&s);
	ATF_REQUIRE(realpath("t2", b2) != NULL);
	memset(&o, 0, sizeof(o));
	oracle_run(b2, &c, dac_fn, NULL, &o, sizeof(o));
	for (i = 0; i < DAC_N; i++) {
		ATF_CHECK_EQ_MSG(o.err[i], r.err[i], "step %d: chroot %d, "
		    "served %d", i, o.err[i], r.err[i]);
		ATF_CHECK_EQ_MSG(want[i], r.err[i], "step %d: served %d, want "
		    "%d", i, r.err[i], want[i]);
	}
}

/* ------------------------------------------------------- ownership --- */

#define	OWN_N	6

struct own_res {
	int	err[OWN_N];
};

/*
 * The requester creates a file (with S_ISGID, in a directory of a group
 * it is not in), a directory, a FIFO and a symbolic link, then changes
 * its own directory's mode (path_test:path_directory_not_root's step).
 */
static void
own_fn(void *arg __unused, void *out)
{
	struct own_res *r = out;
	int fd;

	fd = open("/w/f", O_WRONLY | O_CREAT | O_EXCL, 02755);
	r->err[0] = fd < 0 ? errno : 0;
	if (fd >= 0)
		close(fd);
	r->err[1] = DQT_ERRNO_OF(mkdir("/w/d", 0755));
	r->err[2] = DQT_ERRNO_OF(mkfifo("/w/p", 0644));
	r->err[3] = DQT_ERRNO_OF(symlink("f", "/w/l"));
	r->err[4] = DQT_ERRNO_OF(chmod("/w/d", 0700));
	fd = open("/w/f2", O_WRONLY | O_CREAT | O_EXCL, 0640);
	r->err[5] = fd < 0 ? errno : 0;
	if (fd >= 0)
		close(fd);
}

static void
make_own_tree(const char *dir)
{
	char p[PATH_MAX];

	dqt_tree_make(dir);
	dqt_tree_mkdir(dir, "w");
	snprintf(p, sizeof(p), "%s/w", dir);
	ATF_REQUIRE(chown(p, 0, OGID) == 0 && chmod(p, 0777) == 0);
}

static void
check_owner(const char *b, const char *b2, const char *name)
{
	char p[PATH_MAX], p2[PATH_MAX];
	struct stat st, st2;

	snprintf(p, sizeof(p), "%s/w/%s", b, name);
	snprintf(p2, sizeof(p2), "%s/w/%s", b2, name);
	if (lstat(p, &st) != 0 || lstat(p2, &st2) != 0) {
		ATF_CHECK_MSG(false, "%s: %s", name, strerror(errno));
		return;
	}
	ATF_CHECK_EQ_MSG(RUID, st.st_uid, "%s: uid %u", name, st.st_uid);
	ATF_CHECK_EQ_MSG(st2.st_uid, st.st_uid, "%s: uid %u, chroot %u", name,
	    st.st_uid, st2.st_uid);
	ATF_CHECK_EQ_MSG(st2.st_gid, st.st_gid, "%s: gid %u, chroot %u", name,
	    st.st_gid, st2.st_gid);
	ATF_CHECK_EQ_MSG(st2.st_mode & ~S_IFMT & ~(mode_t)(S_ISVTX),
	    st.st_mode & ~S_IFMT & ~(mode_t)(S_ISVTX), "%s: mode %o, chroot "
	    "%o", name, st.st_mode, st2.st_mode);
}

/*
 * serve_tree_creates_as_requester: every name the requester creates has
 * its uid and the parent's gid, the S_ISGID it asked for in a directory
 * of a group it is not in is cleared, and it may then chmod its own
 * directory; all as in chroot(8).  Before C14 the names were the
 * controller's (N1), and the chmod was EPERM.  The modes compare after
 * both processes' umask (0 here) and mode bits only.
 */
DQT_TREE_TC(serve_tree_creates_as_requester);
ATF_TC_BODY(serve_tree_creates_as_requester, tc)
{
	gid_t groups[] = { SGID0 };
	struct ccred c = { RUID, RGID, nitems(groups), groups };
	struct dqt_tree s;
	struct own_res r, o;
	char b[PATH_MAX], b2[PATH_MAX];
	int i, status;

	(void)umask(0);
	make_own_tree("t");
	make_own_tree("t2");
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT | DQ_TREE_F_WRITE);
	memset(&r, 0, sizeof(r));
	status = dqt_tree_child_pre(&s, s.sroot, s.sroot, ccred_set, &c,
	    own_fn, NULL, &r, sizeof(r));
	dqt_require_exit0(status, "served child");
	dqt_tree_stop(&s);
	ATF_REQUIRE(realpath("t", b) != NULL && realpath("t2", b2) != NULL);
	memset(&o, 0, sizeof(o));
	oracle_run(b2, &c, own_fn, NULL, &o, sizeof(o));
	for (i = 0; i < OWN_N; i++) {
		DQT_CHECK_ERRNO(0, r.err[i], "served step");
		ATF_CHECK_EQ_MSG(o.err[i], r.err[i], "step %d: chroot %d, "
		    "served %d", i, o.err[i], r.err[i]);
	}
	check_owner(b, b2, "f");
	check_owner(b, b2, "d");
	check_owner(b, b2, "p");
	check_owner(b, b2, "l");
	check_owner(b, b2, "f2");
}


/*
 * serve_tree_owner_strict (review 1 M1): a controller that cannot give a
 * created name to the requester undoes the creation and refuses EACCES
 * (base never makes a name another user owns); with DQ_TREE_F_OWNER_KEEP
 * the name stays the controller's and is counted.  The controller here is
 * this process: the hook gives up the effective uid (to nobody) for the
 * mkdir it sees, so the tree creates and cannot chown; the test takes it
 * back once the child is done (the saved uid is root).
 */
#define	NOBODY	65534

static int
drop_hook(struct dqt_tree *s __unused, const struct dq_event *ev __unused,
    const struct dq_resolve_body *rb, const char *path)
{

	if (rb->drs_op == DQ_ROP_MKDIR && strcmp(path, "/w/n") == 0)
		ATF_REQUIRE(seteuid(NOBODY) == 0);
	return (0);
}

static void
mkdir_n_fn(void *arg __unused, void *out)
{
	struct one_res *r = out;

	r->err[0] = DQT_ERRNO_OF(mkdir("/w/n", 0755));
	r->err[1] = 0;
}

DQT_TREE_TC(serve_tree_owner_strict);
ATF_TC_BODY(serve_tree_owner_strict, tc)
{
	gid_t groups[] = { SGID0 };
	struct ccred c = { RUID, RGID, nitems(groups), groups };
	struct dq_tree_counts cnt;
	struct dqt_tree s;
	struct one_res r;
	struct stat st;
	int status;

	make_own_tree("t");
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT | DQ_TREE_F_WRITE);
	s.hook = drop_hook;
	status = dqt_tree_child_pre(&s, s.sroot, s.sroot, ccred_set, &c,
	    mkdir_n_fn, NULL, &r, sizeof(r));
	ATF_REQUIRE(seteuid(0) == 0);
	dqt_require_exit0(status, "child, strict");
	DQT_CHECK_ERRNO(EACCES, r.err[0], "mkdir, owner not given");
	ATF_CHECK_ERRNO(ENOENT, lstat("t/w/n", &st) == -1);
	dq_tree_get_counts(s.tree, &cnt);
	ATF_CHECK_EQ(0, cnt.tc_owner_kept);
	s.hook = NULL;
	dqt_tree_stop(&s);
	/* DQ_TREE_F_OWNER_KEEP: kept, the controller's, counted. */
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT | DQ_TREE_F_WRITE |
	    DQ_TREE_F_OWNER_KEEP);
	s.hook = drop_hook;
	status = dqt_tree_child_pre(&s, s.sroot, s.sroot, ccred_set, &c,
	    mkdir_n_fn, NULL, &r, sizeof(r));
	ATF_REQUIRE(seteuid(0) == 0);
	dqt_require_exit0(status, "child, keep");
	DQT_CHECK_ERRNO(0, r.err[0], "mkdir, owner kept");
	ATF_REQUIRE_MSG(lstat("t/w/n", &st) == 0, "t/w/n: %s",
	    strerror(errno));
	ATF_CHECK_EQ_MSG(NOBODY, st.st_uid, "kept name's uid %u", st.st_uid);
	dq_tree_get_counts(s.tree, &cnt);
	ATF_CHECK_EQ(1, cnt.tc_owner_kept);
	s.hook = NULL;
	dqt_tree_stop(&s);
}
/* ---------------------------------------------------- parse refusals --- */

/*
 * dq_event_cred_hostile: a RESOLVE record whose group array is out of
 * range, misaligned, overlaps the strings or claims more than
 * DQ_NGROUPS_MAX groups is refused EINVAL; a well-formed one is read.
 * Records are built here (libdq parses what it is given).  A library unit
 * pin: it passes on both C14 reds; its only red is a mutation of
 * dq_event_cred (review 1 L4).
 */
static size_t
mkrec(char *buf, size_t size, uint32_t ngroups, uint32_t groupoff,
    size_t bodylen)
{
	struct dq_event *ev;
	struct dq_resolve_body *rb;
	char *p;

	memset(buf, 0, size);
	ev = (struct dq_event *)(void *)buf;
	ev->de_version = DQ_API_VERSION;
	ev->de_op = DQ_OP_RESOLVE;
	ev->de_size = (uint32_t)(sizeof(*ev) + bodylen);
	ev->de_caller.dc_uid = ev->de_caller.dc_euid = RUID;
	ev->de_caller.dc_gid = ev->de_caller.dc_egid = RGID;
	rb = (struct dq_resolve_body *)(void *)(ev + 1);
	rb->drs_op = DQ_ROP_STAT;
	rb->drs_pathlen = 2;
	p = (char *)(rb + 1);
	memcpy(p, "/a", 2);	/* then five NULs: path, path2, hints, root */
	rb->drs_ngroups = ngroups;
	rb->drs_groupoff = groupoff;
	return (sizeof(*ev) + bodylen);
}

ATF_TC_WITHOUT_HEAD(dq_event_cred_hostile);
ATF_TC_BODY(dq_event_cred_hostile, tc)
{
	struct dq_cred cred;
	char *buf;
	size_t strs, size;
	uint32_t *g;

	size = 65536;
	buf = malloc(size);
	ATF_REQUIRE(buf != NULL);
	strs = roundup2(sizeof(struct dq_resolve_body) + 2 + 5, 8);
	/* Well formed: two groups right after the strings. */
	mkrec(buf, size, 2, (uint32_t)strs, strs + 8);
	g = (uint32_t *)(void *)(buf + sizeof(struct dq_event) + strs);
	g[0] = SGID0;
	g[1] = SGID1;
	ATF_REQUIRE_MSG(dq_event_cred((struct dq_event *)(void *)buf,
	    &cred) == 0, "well-formed: %s", strerror(errno));
	ATF_CHECK_EQ(2u, cred.dcr_ngroups);
	ATF_CHECK(cred.dcr_ngroups == 2 && cred.dcr_groups[1] == SGID1);
	ATF_CHECK(dq_cred_groupmember(&cred, SGID0));
	ATF_CHECK(dq_cred_groupmember(&cred, RGID));
	ATF_CHECK(!dq_cred_groupmember(&cred, OGID));
	/* No groups and offset 0: read. */
	mkrec(buf, size, 0, 0, strs);
	ATF_CHECK(dq_event_cred((struct dq_event *)(void *)buf, &cred) == 0);
#define	REFUSED(ng, off, blen, what) do {				\
	mkrec(buf, size, (ng), (off), (blen));				\
	errno = 0;							\
	ATF_CHECK_MSG(dq_event_cred((struct dq_event *)(void *)buf,	\
	    &cred) == -1 && errno == EINVAL, "%s accepted", (what));	\
} while (0)
	REFUSED(3, (uint32_t)strs, strs + 8, "array past the record");
	REFUSED(2, (uint32_t)strs + 4, strs + 16, "misaligned offset");
	REFUSED(2, (uint32_t)strs - 8, strs + 8, "array over the strings");
	REFUSED(DQ_NGROUPS_MAX + 1, (uint32_t)strs,
	    strs + roundup2((DQ_NGROUPS_MAX + 1) * 4, 8), "too many groups");
	REFUSED(0, (uint32_t)strs, strs, "offset without groups");
	REFUSED(1, 0xfffffff8u, strs + 8, "offset out of range");
#undef REFUSED
	free(buf);
}

/*
 * dq_access_rules: dq_access's own rules, without a kernel.  With the
 * groups truncated, a mode whose group and other classes decide the
 * request alike is decided; one where they differ is refused with
 * DQ_ACCESS_F_GROUPS_UNKNOWN (0705 with a member denied, a non-member
 * allowed, must never resolve to "other").  Owner, group and privilege
 * rows as vaccess(9).  A library unit pin: it passes on both C14 reds;
 * its only red is a mutation of dq_access (review 1 L4).
 */
ATF_TC_WITHOUT_HEAD(dq_access_rules);
ATF_TC_BODY(dq_access_rules, tc)
{
	uint32_t groups[] = { SGID0 };
	struct dq_cred c;
	struct stat st;
	int flags;

	memset(&c, 0, sizeof(c));
	c.dcr_uid = RUID;
	c.dcr_gid = RGID;
	c.dcr_ngroups = 1;
	c.dcr_groups = groups;
	memset(&st, 0, sizeof(st));
	st.st_mode = S_IFREG | 0640;
	st.st_uid = 0;
	st.st_gid = SGID0;
	ATF_CHECK_EQ(0, dq_access(&c, &st, R_OK, NULL));
	ATF_CHECK_EQ(EACCES, dq_access(&c, &st, W_OK, NULL));
	st.st_gid = OGID;
	ATF_CHECK_EQ(EACCES, dq_access(&c, &st, R_OK, NULL));
	/* The owner's class only, even when the others' grants more. */
	st.st_uid = RUID;
	st.st_mode = S_IFREG | 0047;
	ATF_CHECK_EQ(EACCES, dq_access(&c, &st, R_OK, NULL));
	ATF_CHECK_EQ(0, dq_access(&c, &st, DQ_ACCESS_ADMIN, NULL));
	st.st_uid = 0;
	ATF_CHECK_EQ(EPERM, dq_access(&c, &st, DQ_ACCESS_ADMIN, NULL));
	/* Privileges: a directory's search by LOOKUP, a file's x by EXEC. */
	st.st_mode = S_IFDIR | 0700;
	c.dcr_priv = DQ_SAPRIV_LOOKUP;
	ATF_CHECK_EQ(0, dq_access(&c, &st, X_OK, NULL));
	st.st_mode = S_IFREG | 0600;
	c.dcr_priv = DQ_SAPRIV_EXEC;
	ATF_CHECK_EQ(EACCES, dq_access(&c, &st, X_OK, NULL));
	st.st_mode = S_IFREG | 0700;
	ATF_CHECK_EQ(0, dq_access(&c, &st, X_OK, NULL));
	c.dcr_priv = 0;
	/* Truncated groups, file group not posted. */
	c.dcr_truncated = true;
	st.st_gid = OGID;
	st.st_mode = S_IFREG | 0705;
	ATF_CHECK_EQ(EACCES, dq_access(&c, &st, R_OK, &flags));
	ATF_CHECK_EQ(DQ_ACCESS_F_GROUPS_UNKNOWN, flags);
	/* The privilege grants what the unknown membership cannot (L3). */
	c.dcr_priv = DQ_SAPRIV_READ;
	ATF_CHECK_EQ(0, dq_access(&c, &st, R_OK, &flags));
	ATF_CHECK_EQ(0, flags);
	c.dcr_priv = 0;
	st.st_mode = S_IFREG | 0744;
	ATF_CHECK_EQ(0, dq_access(&c, &st, R_OK, &flags));
	ATF_CHECK_EQ(0, flags);
	st.st_gid = SGID0;
	st.st_mode = S_IFREG | 0750;
	ATF_CHECK_EQ(0, dq_access(&c, &st, R_OK, &flags));
	ATF_CHECK_EQ(0, flags);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, requester_groups_in_trailer);
	ATF_TP_ADD_TC(tp, groups_ngroups_max);
	ATF_TP_ADD_TC(tp, groups_truncated);
	ATF_TP_ADD_TC(tp, serve_tree_requester_dac);
	ATF_TP_ADD_TC(tp, serve_tree_creates_as_requester);
	ATF_TP_ADD_TC(tp, serve_tree_owner_strict);
	ATF_TP_ADD_TC(tp, dq_event_cred_hostile);
	ATF_TP_ADD_TC(tp, dq_access_rules);
	return (atf_no_error());
}
