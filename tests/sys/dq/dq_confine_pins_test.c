/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * confine(1) slice CF0: what dev gives the mechanisms a confine session is
 * built on (confine-and-learning-mode.md rev 2.3, section 10, CF0).  Each
 * case pins today's behaviour as the design states it from source; a
 * behaviour pin (CF0-2, CF0-3, CF0-7, CF0-26) passes because dev has the
 * hazard the design works around, and its expectation changes with the
 * slice that removes the hazard from sessions.
 *
 * Setup "SR": a controller thread with a hand-written handler (not
 * dq_serve_tree) serving the scratch directory S as the served root,
 * presented as "/".  /lib, /usr/lib and /libexec are answered REAL to the
 * real ones (so the run-time linker works), socket(2) and socketpair(2)
 * are passed, and every other name is decided by the case (ENOENT unless
 * the case says otherwise).  The child runs as the unprivileged user
 * "tests" unless a case says root.
 *
 * Rows pinned elsewhere, not duplicated: CF0-11 (DQ_ATTACH_F_NODIRS with a
 * directory open is EBUSY) is dq_cwd_test:attach_open_dirs; CF0-17 (the
 * last close of a process descriptor without PD_DAEMON kills with
 * SIGKILL) is sys/kern/procdesc:close_last_kills; CF0-13 is
 * sys/kern/jail_posixipc_test; CF0-4 and CF0-24 are
 * sys/fs/nullfs/nullfs_ro_test; CF0-18 is
 * usr.sbin/BSDExecGuard/guard_test:cf0_script_required_passes.  CF0-20
 * and CF0-25 need the confine daemon and land with CF2a.  CF0-4b is not
 * pinned: no 5BSD policy claims a vnode label element, so a label write
 * fails at internalisation before vn_setlabel.
 *
 * Verification pins of rev 3 (the decision audit's section 7), landing
 * with CF-K2; each records dev's behaviour that rev 3 relies on:
 *   CF0-27 (D20)  /dev/tty, ttyname(0) and posix_openpt in a jail whose
 *                 devfs has (a) rev 2.3's devfsrules_confine, no pts, and
 *                 (b) rev 3's, with ptmx, pts and the pts nodes unhidden;
 *   CF0-28 (U4)   a negative nice set on the host survives jail_attach_jd;
 *                 lowering it further inside the jail is refused;
 *   CF0-29 (Q20)  a login session's credential carries the default label
 *                 of every loaded label policy (a failure stops CF2a and
 *                 goes back to the owner);
 *   CF0-30 (Q26)  Veriexec's state on a default install (a failure, an
 *                 enforcing default, makes the VOP_GETLOWVNODE follow-up a
 *                 CF2a prerequisite);
 *   CF0-31 (G2)   no 5BSD host has a procfs (retired in 486ee1a2d47), so
 *                 G2's procfs rows never apply.
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/cap_process.h>
#include <sys/extattr.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/linker.h>
#include <sys/mac.h>
#include <sys/module.h>
#include <sys/mount.h>
#include <sys/procdesc.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <netinet/in.h>
#include <arpa/inet.h>

#include <bsm/audit.h>

#include <atf-c.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <jail.h>
#include <libutil.h>
#include <login_cap.h>
#include <pthread.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <libdq.h>
#include <liboes.h>

#include "dqt.h"

#define	CF_TC_HEAD_BODY(name, secs)					\
	ATF_TC_HEAD(name, tc)						\
	{								\
		atf_tc_set_md_var(tc, "require.user", "root");		\
		atf_tc_set_md_var(tc, "timeout", #secs);		\
	}
#define	CF_TC(name)		ATF_TC(name); CF_TC_HEAD_BODY(name, 120)
#define	CF_TC_CLEANUP(name)	ATF_TC_WITH_CLEANUP(name);		\
	CF_TC_HEAD_BODY(name, 120)

#define	HELPER		"dq_confine_helper"
#define	LINUX_PROG	"dq_confine_linux"
#define	TESTS_USER	"tests"
#define	JAIL_BASE	"/var/tmp/cf0j"
/* The record of every directory, mount and jail a case made outside its
   work directory, for its cleanup (one line each). */
#define	MADE_FILE	"made"

#define	SR_NEV		512
#define	SR_RES		16

/* ------------------------------------------------------------ helpers --- */

static void
tests_user(uid_t *uid, gid_t *gid)
{
	struct passwd *pw;

	pw = getpwnam(TESTS_USER);
	ATF_REQUIRE_MSG(pw != NULL, "no user %s", TESTS_USER);
	*uid = pw->pw_uid;
	*gid = pw->pw_gid;
}

/* Become uid/gid (no-op for root, uid 0). */
static int
become(uid_t uid, gid_t gid)
{

	if (uid == 0)
		return (0);
	if (setgroups(1, &gid) != 0 || setgid(gid) != 0 || setuid(uid) != 0)
		return (-1);
	return (0);
}

/*
 * Remember what the cleanup must undo: "d <dir>", "m <dir>", "j <jid>",
 * "u <md unit>", "r <devfs ruleset>".
 */
static void
made(char kind, const char *what)
{
	FILE *f;

	f = fopen(MADE_FILE, "a");
	ATF_REQUIRE(f != NULL);
	fprintf(f, "%c %s\n", kind, what);
	fclose(f);
}

/* Undo what made() recorded, last first; no ATF calls (cleanup). */
static void
made_undo(void)
{
	char lines[64][PATH_MAX + 4], cmd[PATH_MAX + 32];
	FILE *f;
	int n;

	f = fopen(MADE_FILE, "r");
	if (f == NULL)
		return;
	for (n = 0; n < 64 && fgets(lines[n], sizeof(lines[n]), f) != NULL;
	    n++)
		lines[n][strcspn(lines[n], "\n")] = '\0';
	fclose(f);
	while (n-- > 0) {
		switch (lines[n][0]) {
		case 'm':
			(void)unmount(lines[n] + 2, MNT_FORCE);
			break;
		case 'j':
			(void)jail_remove(atoi(lines[n] + 2));
			break;
		case 'u':
			snprintf(cmd, sizeof(cmd), "mdconfig -d -u '%s'",
			    lines[n] + 2);
			(void)system(cmd);
			break;
		case 'r':
			snprintf(cmd, sizeof(cmd), "devfs rule -s %d delset",
			    atoi(lines[n] + 2));
			(void)system(cmd);
			break;
		case 'd':
			snprintf(cmd, sizeof(cmd), "chflags -R 0 '%s'; "
			    "rm -rf '%s'", lines[n] + 2, lines[n] + 2);
			(void)system(cmd);
			break;
		}
	}
	(void)unlink(MADE_FILE);
}

/*
 * A fresh directory <prefix>.XXXXXX owned by uid, with mode.  Directories
 * that get mounts (jail roots and their devfs and nullfs mounts) are made
 * under JAIL_BASE, on the root file system: the guests' /tmp is a tmpfs,
 * and a mount on a tmpfs directory unmounted by the test sets the tmpfs ->
 * devfs (or -> ufs, through nullfs) order that the shutdown unmount of
 * /tmp then reverses (WITNESS; tools/build/fuchsia/known-lor.txt keeps
 * only the shutdown-established form).
 */
static void
real_dir(const char *prefix, uid_t uid, gid_t gid, mode_t mode, char *dir,
    size_t len)
{

	snprintf(dir, len, "%s.XXXXXX", prefix);
	ATF_REQUIRE_MSG(mkdtemp(dir) != NULL, "mkdtemp: %s", strerror(errno));
	made('d', dir);
	ATF_REQUIRE_EQ(0, chown(dir, uid, gid));
	ATF_REQUIRE_EQ(0, chmod(dir, mode));
}

static void
write_file(const char *path, const char *data, uid_t uid, gid_t gid,
    mode_t mode)
{
	int fd;

	fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0600);
	ATF_REQUIRE_MSG(fd >= 0, "%s: %s", path, strerror(errno));
	ATF_REQUIRE_EQ((ssize_t)strlen(data), write(fd, data, strlen(data)));
	ATF_REQUIRE_EQ(0, fchown(fd, uid, gid));
	ATF_REQUIRE_EQ(0, fchmod(fd, mode));
	ATF_REQUIRE_EQ(0, close(fd));
}

static void
copy_file(const char *src, const char *dst, mode_t mode)
{
	char buf[65536];
	ssize_t n;
	int in, out;

	in = open(src, O_RDONLY);
	ATF_REQUIRE_MSG(in >= 0, "%s: %s", src, strerror(errno));
	out = open(dst, O_CREAT | O_TRUNC | O_WRONLY, mode);
	ATF_REQUIRE_MSG(out >= 0, "%s: %s", dst, strerror(errno));
	while ((n = read(in, buf, sizeof(buf))) > 0)
		ATF_REQUIRE_EQ(n, write(out, buf, (size_t)n));
	ATF_REQUIRE_EQ(0, n);
	ATF_REQUIRE_EQ(0, fchmod(out, mode));
	close(in);
	close(out);
}

/* A program installed beside the tests. */
static void
helper_path(const atf_tc_t *tc, const char *prog, char *path, size_t len)
{

	snprintf(path, len, "%s/%s", atf_tc_get_config_var(tc, "srcdir"),
	    prog);
	ATF_REQUIRE_MSG(access(path, X_OK) == 0, "%s: %s", path,
	    strerror(errno));
}

static int
mount_null(const char *from, const char *on, bool ro)
{
	struct iovec iov[8];
	int n;

	n = 0;
	iov[n].iov_base = __DECONST(char *, "fstype");
	iov[n++].iov_len = sizeof("fstype");
	iov[n].iov_base = __DECONST(char *, "nullfs");
	iov[n++].iov_len = sizeof("nullfs");
	iov[n].iov_base = __DECONST(char *, "fspath");
	iov[n++].iov_len = sizeof("fspath");
	iov[n].iov_base = __DECONST(char *, on);
	iov[n++].iov_len = strlen(on) + 1;
	iov[n].iov_base = __DECONST(char *, "target");
	iov[n++].iov_len = sizeof("target");
	iov[n].iov_base = __DECONST(char *, from);
	iov[n++].iov_len = strlen(from) + 1;
	if (ro) {
		iov[n].iov_base = __DECONST(char *, "ro");
		iov[n++].iov_len = sizeof("ro");
		iov[n].iov_base = NULL;
		iov[n++].iov_len = 0;
	}
	return (nmount(iov, n, 0));
}

static int
mount_devfs(const char *on)
{
	struct iovec iov[4];

	iov[0].iov_base = __DECONST(char *, "fstype");
	iov[0].iov_len = sizeof("fstype");
	iov[1].iov_base = __DECONST(char *, "devfs");
	iov[1].iov_len = sizeof("devfs");
	iov[2].iov_base = __DECONST(char *, "fspath");
	iov[2].iov_len = sizeof("fspath");
	iov[3].iov_base = __DECONST(char *, on);
	iov[3].iov_len = strlen(on) + 1;
	return (nmount(iov, 4, 0));
}

/* mkdir -p dir/sub, then a read-only nullfs of from there. */
static void
jail_mirror(const char *dir, const char *from)
{
	char on[PATH_MAX], *p;

	snprintf(on, sizeof(on), "%s%s", dir, from);
	for (p = on + strlen(dir) + 1; (p = strchr(p, '/')) != NULL; p++) {
		*p = '\0';
		(void)mkdir(on, 0755);
		*p = '/';
	}
	ATF_REQUIRE(mkdir(on, 0755) == 0 || errno == EEXIST);
	ATF_REQUIRE_EQ_MSG(0, mount_null(from, on, true), "nullfs %s on %s: "
	    "%s", from, on, strerror(errno));
	made('m', on);
}

/* An integer jail parameter. */
struct jint {
	const char	*name;
	int		 value;
};

/*
 * A persistent jail created with JAIL_CREATE | JAIL_OWN_DESC; returns the
 * owning descriptor and the jid.  extra: integer parameters, ended by a
 * NULL name (or NULL for none).
 */
static int
jail_own(const char *path, const char *name, int *jidp, struct jint *extra)
{
	struct iovec iov[32];
	int desc, i, jid, n;

	n = 0;
#define	JIOV(s, l) do {							\
	iov[n].iov_base = __DECONST(char *, (s));			\
	iov[n++].iov_len = (l);						\
} while (0)
	JIOV("path", sizeof("path"));
	JIOV(path, strlen(path) + 1);
	JIOV("name", sizeof("name"));
	JIOV(name, strlen(name) + 1);
	JIOV("persist", sizeof("persist"));
	JIOV(NULL, 0);
	desc = -1;
	JIOV("desc", sizeof("desc"));
	JIOV(&desc, sizeof(desc));
	for (i = 0; extra != NULL && extra[i].name != NULL; i++) {
		JIOV(extra[i].name, strlen(extra[i].name) + 1);
		JIOV(&extra[i].value, sizeof(extra[i].value));
	}
#undef JIOV
	jid = jail_set(iov, n, JAIL_CREATE | JAIL_OWN_DESC);
	ATF_REQUIRE_MSG(jid > 0, "jail_set %s: %s", name, strerror(errno));
	ATF_REQUIRE(desc >= 0);
	*jidp = jid;
	return (desc);
}

/* Whether jid exists (jls -j). */
static bool
jail_exists(int jid)
{
	struct iovec iov[2];

	iov[0].iov_base = __DECONST(char *, "jid");
	iov[0].iov_len = sizeof("jid");
	iov[1].iov_base = &jid;
	iov[1].iov_len = sizeof(jid);
	return (jail_get(iov, 2, 0) == jid);
}

/* ------------------------------------------------------- the SR setup --- */

struct sr_ev {
	uint32_t	op, rflags, start_kind, rclass, accept;
	uint64_t	start;
	struct dq_caller caller;
	char		path[256];
	char		path2[256];
};

struct sr;
/* A case's answer to a RESOLVE: returns true when it replied. */
typedef bool (*sr_decide_t)(struct sr *, uint64_t id,
    const struct dq_resolve_body *, const char *path);

struct sr {
	int		 q;
	int		 sroot;		/* the served root (controller's) */
	uint64_t	 rootid;
	struct dq_ident_file rootident;
	struct dqt_server server;
	pthread_mutex_t	 mtx;
	pthread_cond_t	 cv;
	int		 nev;
	struct sr_ev	 ev[SR_NEV];
	sr_decide_t	 decide;
	void		*arg;
	int		 reply_failures;
	int		 last_reply_errno;
	char		 real[PATH_MAX];	/* the case's real directory */
};

static void
sr_replied(struct sr *s, int rv)
{

	if (rv == 0)
		return;
	pthread_mutex_lock(&s->mtx);
	s->reply_failures++;
	s->last_reply_errno = errno;
	pthread_mutex_unlock(&s->mtx);
}

static void
sr_reply_real(struct sr *s, uint64_t id, const char *real)
{

	sr_replied(s, dq_reply_resolve_real(s->q, id, real));
}

/* An errno the event takes: want if allowed, else EACCES. */
static void
sr_reply_errno(struct sr *s, uint64_t id, const struct dq_resolve_body *rb,
    int want)
{
	int e;

	e = dq_resolve_errno_allowed_ev(rb, want) ? want : EACCES;
	sr_replied(s, dq_reply_resolve_errno(s->q, id, e));
}

static bool
under(const char *path, const char *dir)
{
	size_t n;

	n = strlen(dir);
	return (strncmp(path, dir, n) == 0 &&
	    (path[n] == '/' || path[n] == '\0'));
}

/* The SR rules every case shares. */
static void
sr_default(struct sr *s, uint64_t id, const struct dq_resolve_body *rb,
    const char *path)
{

	if (rb->drs_op == DQ_ROP_SOCKET || rb->drs_op == DQ_ROP_SOCKETPAIR) {
		sr_replied(s, dq_reply_resolve_pass(s->q, id));
		return;
	}
	if ((under(path, "/lib") || under(path, "/usr/lib") ||
	    under(path, "/libexec")) &&
	    dq_resolve_accepts(rb, DQ_RESOLVE_REAL)) {
		sr_reply_real(s, id, path);
		return;
	}
	sr_reply_errno(s, id, rb, ENOENT);
}

static int
sr_handler(int q, const struct dq_event *ev, const void *body,
    size_t bodylen, void *arg)
{
	const struct dq_resolve_body *rb;
	const char *path, *path2;
	struct sr *s = arg;
	struct sr_ev *e;

	(void)body;
	(void)bodylen;
	switch (ev->de_op) {
	case DQ_OP_RESOLVE:
		if (dq_event_resolve(ev, &rb, &path, &path2, NULL, NULL) != 0) {
			sr_replied(s, -1);
			break;
		}
		pthread_mutex_lock(&s->mtx);
		if (s->nev < SR_NEV) {
			e = &s->ev[s->nev++];
			e->op = rb->drs_op;
			e->rflags = rb->drs_rflags;
			e->start_kind = rb->drs_start_kind;
			e->rclass = rb->drs_flags;
			e->accept = rb->drs_accept;
			e->start = rb->drs_start;
			e->caller = ev->de_caller;
			strlcpy(e->path, path, sizeof(e->path));
			strlcpy(e->path2, path2, sizeof(e->path2));
		}
		pthread_cond_broadcast(&s->cv);
		pthread_mutex_unlock(&s->mtx);
		if (s->decide != NULL && s->decide(s, ev->de_id, rb, path))
			break;
		sr_default(s, ev->de_id, rb, path);
		break;
	case DQ_OP_GETATTR:
		/* The served root is the only object. */
		sr_replied(s, dq_reply(q, ev->de_id, 0, &s->rootident,
		    sizeof(s->rootident)));
		break;
	case DQ_OP_READDIR:
		sr_replied(s, dq_reply_readdir(q, ev->de_id, 0, 1, NULL, 0));
		break;
	case DQ_OP_CLOSE:
	case DQ_OP_INTERRUPT:
	case DQ_OP_REPLY:
		break;
	default:
		sr_replied(s, dq_reply(q, ev->de_id,
		    dq_reply_errno_allowed(ev->de_op, EOPNOTSUPP) ?
		    EOPNOTSUPP : EIO, NULL, 0));
		break;
	}
	return (0);
}

/* The served root: S in the work directory, presented as "/". */
static void
sr_start(struct sr *s, sr_decide_t decide, void *arg)
{
	struct dq_policy pol;
	struct statfs sfs;
	struct stat st;
	int fd;

	memset(s, 0, sizeof(*s));
	pthread_mutex_init(&s->mtx, NULL);
	pthread_cond_init(&s->cv, NULL);
	s->decide = decide;
	s->arg = arg;
	ATF_REQUIRE(mkdir("S", 0755) == 0 || errno == EEXIST);
	fd = open("S", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ(0, fstat(fd, &st));
	ATF_REQUIRE_EQ(0, fstatfs(fd, &sfs));
	ATF_REQUIRE_EQ(0, dq_ident_from_stat(&s->rootident, "/", &st, &sfs,
	    fd));
	close(fd);
	s->q = dqt_open_queue();
	dq_policy_default_dir(&pol);
	ATF_REQUIRE_MSG(dq_mint_dir(s->q, &s->rootident, &pol, &s->rootid,
	    &s->sroot, NULL) == 0, "dq_mint_dir: %s", strerror(errno));
	dqt_server_start(&s->server, s->q, sr_handler, s);
}

static void
sr_stop(struct sr *s)
{
	int error;

	error = dqt_server_stop(&s->server);
	ATF_CHECK_EQ_MSG(0, error, "controller thread: %s", strerror(error));
	ATF_CHECK_EQ_MSG(0, s->reply_failures, "%d replies failed, the last "
	    "with %s", s->reply_failures, strerror(s->last_reply_errno));
	close(s->sroot);
	close(s->q);
}

/* The index of the first event of op (0: any) whose path is path, or -1. */
static int
sr_find(struct sr *s, uint32_t op, const char *path, int from)
{
	int i, found;

	found = -1;
	pthread_mutex_lock(&s->mtx);
	for (i = from; i < s->nev; i++) {
		if ((op == 0 || s->ev[i].op == op) &&
		    (path == NULL || strcmp(s->ev[i].path, path) == 0)) {
			found = i;
			break;
		}
	}
	pthread_mutex_unlock(&s->mtx);
	return (found);
}

static int
sr_count(struct sr *s, uint32_t op, uint32_t rflag)
{
	int i, n;

	n = 0;
	pthread_mutex_lock(&s->mtx);
	for (i = 0; i < s->nev; i++)
		if ((op == 0 || s->ev[i].op == op) &&
		    (rflag == 0 || (s->ev[i].rflags & rflag) != 0))
			n++;
	pthread_mutex_unlock(&s->mtx);
	return (n);
}

static void
sr_ev_at(struct sr *s, int i, struct sr_ev *e)
{

	pthread_mutex_lock(&s->mtx);
	*e = s->ev[i];
	pthread_mutex_unlock(&s->mtx);
}

/* A requester body: fills res[0..SR_RES-1] (errnos and values). */
typedef void (*sr_child_t)(void *arg, int *res);

/*
 * Run fn in a pdfork child that drops to uid/gid, is attached to s's
 * queue with the served root as root and working directory, and reports
 * SR_RES ints; returns the wait status.  Only the child holds the write
 * ends of the pipes, so its death is an EOF here at once.
 */
static int
sr_run(struct sr *s, uid_t uid, gid_t gid, sr_child_t fn, void *arg,
    int *res)
{
	int ready[2], go[2], back[2], pd, status;
	size_t got;
	pid_t pid;
	char c;

	memset(res, 0, sizeof(int) * SR_RES);
	ATF_REQUIRE(pipe(ready) == 0 && pipe(go) == 0 && pipe(back) == 0);
	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(s->q);
		close(s->sroot);
		close(ready[0]);
		close(go[1]);
		close(back[0]);
		if (become(uid, gid) != 0)
			_exit(1);
		(void)write(ready[1], "r", 1);
		if (read(go[0], &c, 1) != 1)
			_exit(DQT_EXIT_NOGO);
		fn(arg, res);
		_exit(write(back[1], res, sizeof(int) * SR_RES) ==
		    (ssize_t)(sizeof(int) * SR_RES) ? 0 : DQT_EXIT_NORESULT);
	}
	close(ready[1]);
	close(go[0]);
	close(back[1]);
	ATF_REQUIRE_MSG(read(ready[0], &c, 1) == 1, "the child died before "
	    "attaching");
	ATF_REQUIRE_MSG(dq_attach_starts(s->q, pd, s->sroot, s->sroot) == 0,
	    "attach: %s", strerror(errno));
	ATF_REQUIRE_EQ(1, write(go[1], "g", 1));
	got = dqt_read_full(back[0], res, sizeof(int) * SR_RES);
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	if (got != sizeof(int) * SR_RES)
		memset(res, 0, sizeof(int) * SR_RES);
	close(ready[0]);
	close(go[1]);
	close(back[0]);
	close(pd);
	return (status);
}

static void
sr_run_ok(struct sr *s, uid_t uid, gid_t gid, sr_child_t fn, void *arg,
    int *res)
{
	char buf[64];
	int status;

	status = sr_run(s, uid, gid, fn, arg, res);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child: %s", dqt_status_str(status, buf, sizeof(buf)));
}

/*
 * Exec path (argv[0] = path, then arg1 when not NULL) in an attached
 * child of uid/gid under the served root; its standard output in out.
 * Returns the wait status.
 */
static int
sr_exec(struct sr *s, uid_t uid, gid_t gid, const char *path,
    const char *arg1, char *out, size_t outlen)
{
	int ready[2], go[2], o[2], pd, status;
	char *argv[3];
	size_t len;
	ssize_t n;
	pid_t pid;
	char c;

	ATF_REQUIRE(pipe(ready) == 0 && pipe(go) == 0 && pipe(o) == 0);
	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(s->q);
		close(s->sroot);
		close(ready[0]);
		close(go[1]);
		close(o[0]);
		if (become(uid, gid) != 0)
			_exit(1);
		(void)write(ready[1], "r", 1);
		if (read(go[0], &c, 1) != 1)
			_exit(DQT_EXIT_NOGO);
		if (dup2(o[1], STDOUT_FILENO) == -1)
			_exit(125);
		argv[0] = __DECONST(char *, path);
		argv[1] = __DECONST(char *, arg1);
		argv[2] = NULL;
		execve(path, argv, NULL);
		dprintf(STDOUT_FILENO, "execve %d\n", errno);
		_exit(127);
	}
	close(ready[1]);
	close(go[0]);
	close(o[1]);
	ATF_REQUIRE_MSG(read(ready[0], &c, 1) == 1, "the child died before "
	    "attaching");
	ATF_REQUIRE_MSG(dq_attach_starts(s->q, pd, s->sroot, s->sroot) == 0,
	    "attach: %s", strerror(errno));
	ATF_REQUIRE_EQ(1, write(go[1], "g", 1));
	len = 0;
	while (len + 1 < outlen &&
	    (n = read(o[0], out + len, outlen - 1 - len)) > 0)
		len += (size_t)n;
	out[len] = '\0';
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	close(ready[0]);
	close(go[1]);
	close(o[0]);
	close(pd);
	return (status);
}

/* The case's answers: SR names mapped REAL (exact names). */
struct sr_map {
	const char	*name;
	char		 real[PATH_MAX];
	int		 error;		/* 0: REAL to real */
};
#define	SR_MAPS		8
struct sr_maps {
	struct sr_map	 m[SR_MAPS];
	int		 n;
};

static void
maps_add(struct sr_maps *ms, const char *name, const char *real, int error)
{

	ATF_REQUIRE(ms->n < SR_MAPS);
	ms->m[ms->n].name = name;
	if (real != NULL)
		strlcpy(ms->m[ms->n].real, real, sizeof(ms->m[0].real));
	ms->m[ms->n].error = error;
	ms->n++;
}

static bool
decide_maps(struct sr *s, uint64_t id, const struct dq_resolve_body *rb,
    const char *path)
{
	struct sr_maps *ms = s->arg;
	int i;

	for (i = 0; i < ms->n; i++) {
		if (strcmp(path, ms->m[i].name) != 0)
			continue;
		if (ms->m[i].error != 0)
			sr_reply_errno(s, id, rb, ms->m[i].error);
		else if (dq_resolve_accepts(rb, DQ_RESOLVE_REAL))
			sr_reply_real(s, id, ms->m[i].real);
		else
			sr_reply_errno(s, id, rb, EACCES);
		return (true);
	}
	return (false);
}

/* ------------------------------------------------------------- CF0-1 --- */

static void
c_read_x(void *arg __unused, int *res)
{
	struct stat st;
	char buf[16];
	ssize_t n;
	int fd;

	fd = open("/x", O_RDONLY);
	res[0] = DQT_ERRNO_OF(fd);
	if (fd < 0)
		return;
	n = read(fd, buf, sizeof(buf));
	res[1] = (int)n;
	res[2] = n == 4 && memcmp(buf, "real", 4) == 0;
	res[3] = DQT_ERRNO_OF(fstat(fd, &st));
	/* The inode number, low and high halves. */
	res[4] = (int)(st.st_ino & 0xffffffff);
	res[5] = (int)(st.st_ino >> 32);
	res[6] = (int)(st.st_dev & 0xffffffff);
	close(fd);
}

CF_TC_CLEANUP(cf0_1_real_read);
ATF_TC_BODY(cf0_1_real_read, tc)
{
	char x[PATH_MAX];
	struct sr_maps ms;
	struct stat st;
	struct sr s;
	int res[SR_RES], i;
	uid_t uid;
	gid_t gid;

	tests_user(&uid, &gid);
	memset(&ms, 0, sizeof(ms));
	sr_start(&s, decide_maps, &ms);
	real_dir("/tmp/cf0", uid, gid, 0755, s.real, sizeof(s.real));
	snprintf(x, sizeof(x), "%s/x", s.real);
	write_file(x, "real", uid, gid, 0644);
	ATF_REQUIRE_EQ(0, stat(x, &st));
	maps_add(&ms, "/x", x, 0);
	sr_run_ok(&s, uid, gid, c_read_x, NULL, res);
	DQT_CHECK_ERRNO(0, res[0], "open /x answered REAL");
	ATF_CHECK_EQ(4, res[1]);
	ATF_CHECK_MSG(res[2], "the content read is not the real file's");
	DQT_CHECK_ERRNO(0, res[3], "fstat");
	ATF_CHECK_EQ_MSG((uint64_t)(uint32_t)res[4] |
	    ((uint64_t)(uint32_t)res[5] << 32), (uint64_t)st.st_ino,
	    "fstat gives ino %#x%08x, the real file's is %ju", res[5], res[4],
	    (uintmax_t)st.st_ino);
	ATF_CHECK_EQ((uint32_t)(st.st_dev & 0xffffffff), (uint32_t)res[6]);
	i = sr_find(&s, DQ_ROP_OPEN, "/x", 0);
	ATF_CHECK_MSG(i >= 0, "no OPEN event for /x");
	sr_stop(&s);
}
ATF_TC_CLEANUP(cf0_1_real_read, tc)
{

	made_undo();
}

/* ------------------------------------------------------------ CF0-1b --- */

CF_TC_CLEANUP(cf0_1b_real_unsearchable);
ATF_TC_BODY(cf0_1b_real_unsearchable, tc)
{
	char d[PATH_MAX], x[PATH_MAX];
	struct sr_maps ms;
	struct sr_ev ev;
	struct sr s;
	int res[SR_RES], i;
	uid_t uid;
	gid_t gid;

	tests_user(&uid, &gid);
	memset(&ms, 0, sizeof(ms));
	sr_start(&s, decide_maps, &ms);
	/* cf0r.<n> is root 0700; d and x under it are the tests user's. */
	real_dir("/tmp/cf0r", 0, 0, 0700, s.real, sizeof(s.real));
	snprintf(d, sizeof(d), "%s/d", s.real);
	ATF_REQUIRE_EQ(0, mkdir(d, 0755));
	ATF_REQUIRE_EQ(0, chown(d, uid, gid));
	snprintf(x, sizeof(x), "%s/x", d);
	write_file(x, "real", uid, gid, 0644);
	maps_add(&ms, "/x", x, 0);
	sr_run_ok(&s, uid, gid, c_read_x, NULL, res);
	DQT_CHECK_ERRNO(EACCES, res[0], "open /x answered REAL under a "
	    "root 0700 directory");
	/*
	 * The EACCES is the real walk's: the event took REAL and the
	 * controller answered REAL (a failed reply fails sr_stop), not the
	 * EACCES decide_maps gives an event that does not take REAL.
	 */
	i = sr_find(&s, DQ_ROP_OPEN, "/x", 0);
	ATF_REQUIRE_MSG(i >= 0, "no OPEN event for /x");
	sr_ev_at(&s, i, &ev);
	ATF_CHECK_MSG((ev.accept & DQ_RACCEPT(DQ_RESOLVE_REAL)) != 0,
	    "the /x OPEN did not take REAL (accept %#x)", ev.accept);
	sr_stop(&s);
}
ATF_TC_CLEANUP(cf0_1b_real_unsearchable, tc)
{

	made_undo();
}

/* ------------------------------------------------------------- CF0-2 --- */

static void
c_setters(void *arg __unused, int *res)
{
	struct timespec ts[2];
	int fd;

	fd = open("/f", O_RDONLY);
	res[0] = DQT_ERRNO_OF(fd);
	if (fd < 0)
		return;
	res[1] = DQT_ERRNO_OF(fchmod(fd, 0600));
	res[2] = DQT_ERRNO_OF(fchflags(fd, UF_NODUMP));
	ts[0].tv_sec = 1000000000;
	ts[0].tv_nsec = 0;
	ts[1].tv_sec = 1000000000;
	ts[1].tv_nsec = 0;
	res[3] = DQT_ERRNO_OF(futimens(fd, ts));
	res[4] = DQT_ERRNO_OF(extattr_set_fd(fd, EXTATTR_NAMESPACE_USER, "a",
	    "v", 1));
	close(fd);
}

/*
 * C1 (behaviour): descriptor setters on a file answered REAL reach the
 * real file.  Sessions answer lower files through a read-only mirror
 * instead (CF-K1).
 */
CF_TC_CLEANUP(cf0_2_real_setters);
ATF_TC_BODY(cf0_2_real_setters, tc)
{
	char f[PATH_MAX], v[4];
	struct sr_maps ms;
	struct stat st;
	struct sr s;
	int res[SR_RES];
	uid_t uid;
	gid_t gid;

	tests_user(&uid, &gid);
	memset(&ms, 0, sizeof(ms));
	sr_start(&s, decide_maps, &ms);
	real_dir("/tmp/cf0", uid, gid, 0755, s.real, sizeof(s.real));
	snprintf(f, sizeof(f), "%s/f", s.real);
	write_file(f, "real", uid, gid, 0644);
	maps_add(&ms, "/f", f, 0);
	sr_run_ok(&s, uid, gid, c_setters, NULL, res);
	DQT_CHECK_ERRNO(0, res[0], "open /f O_RDONLY answered REAL");
	DQT_CHECK_ERRNO(0, res[1], "fchmod");
	DQT_CHECK_ERRNO(0, res[2], "fchflags");
	DQT_CHECK_ERRNO(0, res[3], "futimens");
	DQT_CHECK_ERRNO(0, res[4], "extattr_set_fd");
	ATF_REQUIRE_EQ(0, stat(f, &st));
	ATF_CHECK_EQ_MSG(0600, st.st_mode & 07777, "real mode %o",
	    st.st_mode & 07777);
	ATF_CHECK_MSG((st.st_flags & UF_NODUMP) != 0, "real flags %#x",
	    st.st_flags);
	ATF_CHECK_EQ(1000000000, st.st_mtim.tv_sec);
	ATF_CHECK_EQ(1, extattr_get_file(f, EXTATTR_NAMESPACE_USER, "a", v,
	    sizeof(v)));
	sr_stop(&s);
}
ATF_TC_CLEANUP(cf0_2_real_setters, tc)
{

	made_undo();
}

/* ------------------------------------------------------------- CF0-3 --- */

struct flock_arg {
	int	 locked[2];	/* child -> test: the lock is held */
	int	 release[2];	/* test -> child: let it go */
};

static void
c_flock(void *arg, int *res)
{
	struct flock_arg *a = arg;
	char c;
	int fd;

	fd = open("/f", O_RDONLY);
	res[0] = DQT_ERRNO_OF(fd);
	if (fd >= 0)
		res[1] = DQT_ERRNO_OF(flock(fd, LOCK_EX));
	(void)write(a->locked[1], "l", 1);
	(void)read(a->release[0], &c, 1);
	if (fd >= 0)
		close(fd);
}

/* sr_run_ok in a thread, for a test that acts while the child runs. */
struct sr_thread_arg {
	struct sr	*s;
	uid_t		 uid;
	gid_t		 gid;
	sr_child_t	 fn;
	void		*arg;
	int		*res;
};

static void *
sr_run_thread(void *arg)
{
	struct sr_thread_arg *t = arg;

	sr_run_ok(t->s, t->uid, t->gid, t->fn, t->arg, t->res);
	return (NULL);
}

/*
 * C1 (behaviour): a flock taken through a REAL answer is a host lock: a
 * host process's non-blocking flock of the real file gets EWOULDBLOCK.
 */
CF_TC_CLEANUP(cf0_3_real_flock);
ATF_TC_BODY(cf0_3_real_flock, tc)
{
	char f[PATH_MAX], c;
	struct flock_arg a;
	struct sr_maps ms;
	struct sr s;
	struct sr_thread_arg t;
	pthread_t thr;
	int res[SR_RES], fd, e;
	uid_t uid;
	gid_t gid;

	tests_user(&uid, &gid);
	memset(&ms, 0, sizeof(ms));
	sr_start(&s, decide_maps, &ms);
	real_dir("/tmp/cf0", uid, gid, 0755, s.real, sizeof(s.real));
	snprintf(f, sizeof(f), "%s/f", s.real);
	write_file(f, "real", uid, gid, 0644);
	maps_add(&ms, "/f", f, 0);
	ATF_REQUIRE(pipe(a.locked) == 0 && pipe(a.release) == 0);
	t.s = &s;
	t.uid = uid;
	t.gid = gid;
	t.fn = c_flock;
	t.arg = &a;
	t.res = res;
	ATF_REQUIRE_EQ(0, pthread_create(&thr, NULL, sr_run_thread, &t));
	/* The child wrote once it held the lock (or failed to). */
	ATF_REQUIRE_EQ(1, read(a.locked[0], &c, 1));
	fd = open(f, O_RDONLY);
	ATF_REQUIRE(fd >= 0);
	e = DQT_ERRNO_OF(flock(fd, LOCK_EX | LOCK_NB));
	close(fd);
	ATF_REQUIRE_EQ(1, write(a.release[1], "r", 1));
	ATF_REQUIRE_EQ(0, pthread_join(thr, NULL));
	DQT_CHECK_ERRNO(0, res[0], "open /f answered REAL");
	DQT_CHECK_ERRNO(0, res[1], "flock(LOCK_EX) by the attached child");
	DQT_CHECK_ERRNO(EWOULDBLOCK, e, "a host flock(LOCK_EX | LOCK_NB) of "
	    "the real file");
	sr_stop(&s);
}
ATF_TC_CLEANUP(cf0_3_real_flock, tc)
{

	made_undo();
}

/* ------------------------------------------------------------- CF0-5 --- */

CF_TC_CLEANUP(cf0_5_exec_real);
ATF_TC_BODY(cf0_5_exec_real, tc)
{
	char e[PATH_MAX], out[512], buf[64];
	struct sr_maps ms;
	struct sr_ev ev;
	struct sr s;
	int status, i, n, nlib;
	uid_t uid;
	gid_t gid;

	tests_user(&uid, &gid);
	memset(&ms, 0, sizeof(ms));
	sr_start(&s, decide_maps, &ms);
	real_dir("/tmp/cf0", uid, gid, 0755, s.real, sizeof(s.real));
	snprintf(e, sizeof(e), "%s/e", s.real);
	copy_file("/bin/echo", e, 0755);
	maps_add(&ms, "/bin/e", e, 0);
	status = sr_exec(&s, uid, gid, "/bin/e", "cf0-5", out, sizeof(out));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "exec /bin/e: %s, output \"%s\"",
	    dqt_status_str(status, buf, sizeof(buf)), out);
	ATF_CHECK_STREQ("cf0-5\n", out);
	/* One interpreter consultation, at the served root, answered REAL. */
	ATF_CHECK_EQ(1, sr_count(&s, DQ_ROP_EXEC_INTERP, 0));
	i = sr_find(&s, DQ_ROP_EXEC_INTERP, NULL, 0);
	ATF_REQUIRE(i >= 0);
	sr_ev_at(&s, i, &ev);
	ATF_CHECK_STREQ("/libexec/ld-elf.so.1", ev.path);
	ATF_CHECK_EQ(DQ_START_SERVED, ev.start_kind);
	ATF_CHECK_EQ(s.rootid, ev.start);
	ATF_CHECK_EQ(DQ_RCLASS_KERNEL, ev.rclass);
	ATF_CHECK((ev.accept & DQ_RACCEPT(DQ_RESOLVE_REAL)) != 0);
	/* rtld's library opens: user lookups the /lib rule answered. */
	nlib = 0;
	pthread_mutex_lock(&s.mtx);
	n = s.nev;
	pthread_mutex_unlock(&s.mtx);
	for (i = 0; i < n; i++) {
		sr_ev_at(&s, i, &ev);
		if (ev.op != DQ_ROP_OPEN || !under(ev.path, "/lib"))
			continue;
		nlib++;
		ATF_CHECK_EQ_MSG(DQ_RCLASS_USER, ev.rclass, "%s: class %u",
		    ev.path, ev.rclass);
		ATF_CHECK_EQ_MSG(DQ_START_SERVED, ev.start_kind, "%s: start "
		    "kind %u", ev.path, ev.start_kind);
	}
	ATF_CHECK_MSG(nlib >= 1, "no library open under /lib was posted");
	sr_stop(&s);
}
ATF_TC_CLEANUP(cf0_5_exec_real, tc)
{

	made_undo();
}

/* ------------------------------------------------------------- CF0-6 --- */

static bool
decide_symdir(struct sr *s, uint64_t id, const struct dq_resolve_body *rb,
    const char *path)
{
	char real[PATH_MAX];

	if ((rb->drs_rflags & DQ_RF_SYMLINK_RESTART) != 0) {
		sr_reply_errno(s, id, rb, ENOENT);
		return (true);
	}
	if (strcmp(path, "/d/l/passwd") == 0) {
		snprintf(real, sizeof(real), "%s/l/passwd", s->real);
		sr_reply_real(s, id, real);
		return (true);
	}
	return (false);
}

static void
c_open_dlp(void *arg __unused, int *res)
{
	int fd;

	fd = open("/d/l/passwd", O_RDONLY);
	res[0] = DQT_ERRNO_OF(fd);
	if (fd >= 0)
		close(fd);
}

CF_TC_CLEANUP(cf0_6_real_symlink_restart);
ATF_TC_BODY(cf0_6_real_symlink_restart, tc)
{
	char l[PATH_MAX];
	struct sr_ev ev;
	struct sr s;
	int res[SR_RES], i;
	uid_t uid;
	gid_t gid;

	tests_user(&uid, &gid);
	sr_start(&s, decide_symdir, NULL);
	real_dir("/tmp/cf0", uid, gid, 0755, s.real, sizeof(s.real));
	snprintf(l, sizeof(l), "%s/l", s.real);
	ATF_REQUIRE_EQ(0, symlink("../../etc", l));
	sr_run_ok(&s, uid, gid, c_open_dlp, NULL, res);
	DQT_CHECK_ERRNO(ENOENT, res[0], "the re-consultation answered "
	    "ENOENT");
	i = sr_find(&s, DQ_ROP_OPEN, NULL, 0);
	for (; i >= 0; i = sr_find(&s, DQ_ROP_OPEN, NULL, i + 1)) {
		sr_ev_at(&s, i, &ev);
		if ((ev.rflags & DQ_RF_SYMLINK_RESTART) != 0)
			break;
	}
	ATF_REQUIRE_MSG(i >= 0, "no DQ_RF_SYMLINK_RESTART event was posted");
	ATF_CHECK_EQ_MSG(DQ_START_REAL_SYMDIR, ev.start_kind, "start kind "
	    "%u, path \"%s\"", ev.start_kind, ev.path);
	sr_stop(&s);
}
ATF_TC_CLEANUP(cf0_6_real_symlink_restart, tc)
{

	made_undo();
}

/* ------------------------------------------------------------- CF0-7 --- */

/*
 * The race of H1, with the swap made deterministic: the controller swaps
 * the directory a for a symbolic link to a directory holding a listening
 * host socket after the consultation and before its REAL answer, which is
 * the window an attacker's racing thread aims at.
 */
static bool
decide_sock_race(struct sr *s, uint64_t id, const struct dq_resolve_body *rb,
    const char *path)
{
	char a[PATH_MAX], aold[PATH_MAX], real[PATH_MAX];

	if (rb->drs_op != DQ_ROP_CONNECT || strcmp(path, "/s") != 0)
		return (false);
	snprintf(a, sizeof(a), "%s/a", s->real);
	snprintf(aold, sizeof(aold), "%s/a.old", s->real);
	snprintf(real, sizeof(real), "%s/a/sock", s->real);
	if (!dq_resolve_accepts(rb, DQ_RESOLVE_REAL)) {
		sr_reply_errno(s, id, rb, EACCES);
		return (true);
	}
	/* The swap wins: a is now a link to h. */
	if (rename(a, aold) != 0 || symlink("h", a) != 0)
		sr_replied(s, -1);
	sr_reply_real(s, id, real);
	return (true);
}

static void
c_connect_s(void *arg __unused, int *res)
{
	struct sockaddr_un sun;
	int fd;

	fd = socket(PF_LOCAL, SOCK_STREAM, 0);
	res[0] = DQT_ERRNO_OF(fd);
	if (fd < 0)
		return;
	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	strlcpy(sun.sun_path, "/s", sizeof(sun.sun_path));
	sun.sun_len = SUN_LEN(&sun);
	res[1] = DQT_ERRNO_OF(connect(fd, (struct sockaddr *)&sun,
	    sun.sun_len));
	if (res[1] == 0)
		(void)write(fd, "c", 1);
	close(fd);
}

static int
listen_at(const char *path)
{
	struct sockaddr_un sun;
	int fd;

	fd = socket(PF_LOCAL, SOCK_STREAM, 0);
	ATF_REQUIRE(fd >= 0);
	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	strlcpy(sun.sun_path, path, sizeof(sun.sun_path));
	sun.sun_len = SUN_LEN(&sun);
	ATF_REQUIRE_MSG(bind(fd, (struct sockaddr *)&sun, sun.sun_len) == 0,
	    "bind %s: %s", path, strerror(errno));
	ATF_REQUIRE_EQ(0, chmod(path, 0777));
	ATF_REQUIRE_EQ(0, listen(fd, 4));
	return (fd);
}

CF_TC_CLEANUP(cf0_7_connect_race);
ATF_TC_BODY(cf0_7_connect_race, tc)
{
	char p[PATH_MAX], c;
	struct sr s;
	int res[SR_RES], hl, sl, fd, flags;
	uid_t uid;
	gid_t gid;

	tests_user(&uid, &gid);
	sr_start(&s, decide_sock_race, NULL);
	real_dir("/tmp/cf0", uid, gid, 0755, s.real, sizeof(s.real));
	/* a/sock: the session's socket; h/sock: a listening host socket. */
	snprintf(p, sizeof(p), "%s/a", s.real);
	ATF_REQUIRE_EQ(0, mkdir(p, 0755));
	snprintf(p, sizeof(p), "%s/a/sock", s.real);
	sl = listen_at(p);
	snprintf(p, sizeof(p), "%s/h", s.real);
	ATF_REQUIRE_EQ(0, mkdir(p, 0755));
	snprintf(p, sizeof(p), "%s/h/sock", s.real);
	hl = listen_at(p);
	sr_run_ok(&s, uid, gid, c_connect_s, NULL, res);
	DQT_CHECK_ERRNO(0, res[0], "socket");
	DQT_CHECK_ERRNO(0, res[1], "connect /s answered REAL, the swap won");
	/* The host socket took the connection; the session's did not. */
	flags = fcntl(sl, F_GETFL);
	ATF_REQUIRE(fcntl(sl, F_SETFL, flags | O_NONBLOCK) == 0);
	DQT_CHECK_ERRNO(EAGAIN, DQT_ERRNO_OF(accept(sl, NULL, NULL)),
	    "the session's socket has no connection");
	fd = accept(hl, NULL, NULL);
	ATF_CHECK_MSG(fd >= 0, "the host socket has no connection: %s",
	    strerror(errno));
	if (fd >= 0) {
		ATF_CHECK_EQ(1, read(fd, &c, 1));
		close(fd);
	}
	ATF_CHECK_EQ_MSG(0, sr_count(&s, 0, DQ_RF_SYMLINK_RESTART),
	    "a DQ_RF_SYMLINK_RESTART event was posted");
	close(sl);
	close(hl);
	sr_stop(&s);
}
ATF_TC_CLEANUP(cf0_7_connect_race, tc)
{

	made_undo();
}

/* ------------------------------------------------------ CF0-8, CF0-9 --- */

/* A plain attachment (no served root): pass and record. */
static bool
decide_pass(struct sr *s, uint64_t id, const struct dq_resolve_body *rb,
    const char *path __unused)
{

	if (dq_resolve_accepts(rb, DQ_RESOLVE_PASS))
		sr_replied(s, dq_reply_resolve_pass(s->q, id));
	else
		sr_reply_errno(s, id, rb, EACCES);
	return (true);
}

/*
 * The jail of CF0-8: path=/tmp/cf0j.<n> holding read-only nullfs mounts
 * of /lib, /libexec and /usr/lib and a copy of /bin/echo.
 */
static int
cf0_jail(char *dir, size_t len, int *jidp)
{
	char bin[PATH_MAX], name[64];

	real_dir(JAIL_BASE, 0, 0, 0755, dir, len);
	jail_mirror(dir, "/lib");
	jail_mirror(dir, "/libexec");
	jail_mirror(dir, "/usr/lib");
	snprintf(bin, sizeof(bin), "%s/bin", dir);
	ATF_REQUIRE_EQ(0, mkdir(bin, 0755));
	snprintf(bin, sizeof(bin), "%s/bin/echo", dir);
	copy_file("/bin/echo", bin, 0755);
	snprintf(name, sizeof(name), "cf0j_%d", (int)getpid());
	return (jail_own(dir, name, jidp, NULL));
}

/*
 * A pdfork child that enters the jail by descriptor, is attached (plain),
 * then runs fn or execs /bin/echo; returns the wait status.
 */
static int
jailed_run(struct sr *s, int jd, sr_child_t fn, int *res, int *attach_err)
{
	int ready[2], go[2], back[2], pd, status;
	char *argv[] = { __DECONST(char *, "/bin/echo"),
	    __DECONST(char *, "cf0-8"), NULL };
	pid_t pid;
	char c;

	memset(res, 0, sizeof(int) * SR_RES);
	ATF_REQUIRE(pipe(ready) == 0 && pipe(go) == 0 && pipe(back) == 0);
	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(s->q);
		close(s->sroot);
		close(ready[0]);
		close(go[1]);
		close(back[0]);
		if (jail_attach_jd(jd) != 0)
			_exit(10);
		close(jd);
		(void)write(ready[1], "r", 1);
		if (read(go[0], &c, 1) != 1)
			_exit(DQT_EXIT_NOGO);
		if (fn != NULL) {
			fn(NULL, res);
			_exit(write(back[1], res, sizeof(int) * SR_RES) ==
			    (ssize_t)(sizeof(int) * SR_RES) ? 0 :
			    DQT_EXIT_NORESULT);
		}
		if (dup2(back[1], STDOUT_FILENO) == -1)
			_exit(125);
		execve(argv[0], argv, NULL);
		_exit(127);
	}
	close(ready[1]);
	close(go[0]);
	close(back[1]);
	ATF_REQUIRE_MSG(read(ready[0], &c, 1) == 1, "the child could not "
	    "enter the jail");
	*attach_err = DQT_ERRNO_OF(dq_attach(s->q, pd));
	ATF_REQUIRE_EQ(1, write(go[1], "g", 1));
	(void)dqt_read_full(back[0], res, sizeof(int) * SR_RES);
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	close(ready[0]);
	close(go[1]);
	close(back[0]);
	close(pd);
	return (status);
}

CF_TC_CLEANUP(cf0_8_jailed_attach);
ATF_TC_BODY(cf0_8_jailed_attach, tc)
{
	char dir[PATH_MAX], buf[64];
	struct sr_ev ev;
	struct sr s;
	int res[SR_RES], jd, jid, status, err, i;

	sr_start(&s, decide_pass, NULL);
	jd = cf0_jail(dir, sizeof(dir), &jid);
	status = jailed_run(&s, jd, NULL, res, &err);
	DQT_CHECK_ERRNO(0, err, "attach of a child in the jail");
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "/bin/echo in the jail: %s", dqt_status_str(status, buf,
	    sizeof(buf)));
	i = sr_find(&s, DQ_ROP_EXEC, "/bin/echo", 0);
	ATF_REQUIRE_MSG(i >= 0, "the exec's lookup was not posted");
	sr_ev_at(&s, i, &ev);
	ATF_CHECK_EQ_MSG((uint32_t)jid, ev.caller.dc_jid, "de_caller jail id "
	    "%u, the jail is %d", ev.caller.dc_jid, jid);
	ATF_CHECK_MSG(sr_count(&s, DQ_ROP_OPEN, 0) >= 1, "the run-time "
	    "linker's opens were not posted");
	close(jd);
	ATF_CHECK_MSG(!jail_exists(jid), "jail %d outlived its owning "
	    "descriptor", jid);
	sr_stop(&s);
}
ATF_TC_CLEANUP(cf0_8_jailed_attach, tc)
{

	made_undo();
}

/*
 * /dev/ada0 need not exist (the guests' disks are vtbd): the pin is that
 * the open is posted as DQ_ROP_OPEN, which holds whatever the open then
 * answers.
 */
static void
c_open_devs(void *arg __unused, int *res)
{
	int fd;

	fd = open("/dev/null", O_RDONLY);
	res[0] = DQT_ERRNO_OF(fd);
	if (fd >= 0)
		close(fd);
	fd = open("/dev/ada0", O_RDONLY);
	res[1] = DQT_ERRNO_OF(fd);
	if (fd >= 0)
		close(fd);
}

CF_TC_CLEANUP(cf0_9_jailed_devices);
ATF_TC_BODY(cf0_9_jailed_devices, tc)
{
	char dir[PATH_MAX], devd[PATH_MAX];
	struct sr s;
	int res[SR_RES], jd, jid, status, err;

	sr_start(&s, decide_pass, NULL);
	jd = cf0_jail(dir, sizeof(dir), &jid);
	snprintf(devd, sizeof(devd), "%s/dev", dir);
	ATF_REQUIRE_EQ(0, mkdir(devd, 0755));
	ATF_REQUIRE_EQ_MSG(0, mount_devfs(devd), "devfs: %s",
	    strerror(errno));
	made('m', devd);
	status = jailed_run(&s, jd, c_open_devs, res, &err);
	DQT_CHECK_ERRNO(0, err, "attach of a child in the jail");
	ATF_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	ATF_CHECK_MSG(sr_find(&s, DQ_ROP_OPEN, "/dev/null", 0) >= 0,
	    "open /dev/null was not posted as DQ_ROP_OPEN");
	ATF_CHECK_MSG(sr_find(&s, DQ_ROP_OPEN, "/dev/ada0", 0) >= 0,
	    "open /dev/ada0 was not posted as DQ_ROP_OPEN");
	close(jd);
	sr_stop(&s);
}
ATF_TC_CLEANUP(cf0_9_jailed_devices, tc)
{

	made_undo();
}

/* ------------------------------------------------------------ CF0-10 --- */

static bool
decide_exdev(struct sr *s, uint64_t id, const struct dq_resolve_body *rb,
    const char *path __unused)
{

	if (rb->drs_op != DQ_ROP_RENAME)
		return (false);
	sr_replied(s, dq_reply_resolve_errno(s->q, id, EXDEV));
	return (true);
}

static void
c_rename(void *arg __unused, int *res)
{

	res[0] = DQT_ERRNO_OF(rename("/a", "/b"));
}

CF_TC(cf0_10_rename_exdev);
ATF_TC_BODY(cf0_10_rename_exdev, tc)
{
	struct sr s;
	int res[SR_RES];
	uid_t uid;
	gid_t gid;

	tests_user(&uid, &gid);
	sr_start(&s, decide_exdev, NULL);
	sr_run_ok(&s, uid, gid, c_rename, NULL, res);
	DQT_CHECK_ERRNO(EXDEV, res[0], "rename answered EXDEV");
	ATF_CHECK(sr_find(&s, DQ_ROP_RENAME, "/a", 0) >= 0);
	sr_stop(&s);
}

/* ------------------------------------------------------------ CF0-12 --- */

/*
 * The session child's order (5.2.3, H3 gate): the child is attributed to
 * the test before it runs on (responsibility_set(2) by the test on its
 * process descriptor; BSDConfine's child names the caller itself, with the
 * role, since kernel identity R2 replaced ORIGIN_SET), INFO, CLEAR,
 * jail_attach_jd, setsid, setlogin, setcred to "tests" last, attach, exec a
 * helper that calls service_open("system.Log") and reports INFO (the
 * design names system.Network, which is SYSTEM-only: switchboard refuses
 * it to the test's channel with the same ENOENT; see dq_confine_helper.c).
 */
struct origin_arg {
	audit_token_t	 token;
	int		 jd;
	uid_t		 uid;
	gid_t		 gid;
	char		 helper[PATH_MAX];
};

/* Run the helper's "origin" as a plain child of the test; its output. */
static void
control_origin(const char *helper, char *out, size_t outlen)
{
	char *argv[] = { __DECONST(char *, helper),
	    __DECONST(char *, "origin"), NULL };
	int o[2], status;
	size_t len;
	ssize_t n;
	pid_t pid;

	ATF_REQUIRE_EQ(0, pipe(o));
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(o[0]);
		if (dup2(o[1], STDOUT_FILENO) == -1)
			_exit(125);
		execve(argv[0], argv, NULL);
		_exit(127);
	}
	close(o[1]);
	len = 0;
	while (len + 1 < outlen &&
	    (n = read(o[0], out + len, outlen - 1 - len)) > 0)
		len += (size_t)n;
	out[len] = '\0';
	close(o[0]);
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "control helper: status %#x:\n%s", status, out);
}

CF_TC_CLEANUP(cf0_12_origin_clear_no_route);
ATF_TC_BODY(cf0_12_origin_clear_no_route, tc)
{
	struct mac_cap_process_info self, info;
	struct setcred wc = SETCRED_INITIALIZER;
	char out[1024], buf[64], want[128], c;
	struct origin_arg a;
	int att[2], ready[2], go[2], o[2], pd, status, jid, step, e;
	struct sr s;
	size_t len;
	ssize_t n;
	pid_t pid;

	tests_user(&a.uid, &a.gid);
	helper_path(tc, HELPER, a.helper, sizeof(a.helper));
	ATF_REQUIRE_MSG(cap_process(MAC_CAP_PROCESS_INFO, -1, 0, &self) == 0,
	    "INFO: %s", strerror(errno));
	/*
	 * The pin means something only where the test has a route to lose:
	 * the plane-on tier, where every process in the host reaches
	 * SwitchBoard (since channel S4b through the kernel's system route,
	 * with nothing installed: present=0, GET connects its line).
	 * Elsewhere ENOENT would hold whatever CLEAR did.
	 */
	e = cap_process(MAC_CAP_PROCESS_GET, -1, 0, NULL);
	if (e < 0)
		atf_tc_skip("DEFERRED_PLANEON_TIER: the test process has no "
		    "route (GET: %s); the pin needs the plane",
		    strerror(errno));
	close(e);
	/*
	 * Positive control: the same helper, unattached, with the test's
	 * route, no CLEAR and no jail, reaches SwitchBoard: whatever
	 * service_open answers (a provider may refuse root), it is not the
	 * missing route's ENOENT.
	 */
	control_origin(a.helper, out, sizeof(out));
	snprintf(want, sizeof(want), "errno=%d\n", ENOENT);
	ATF_REQUIRE_MSG(strstr(out, "service_open=") != NULL &&
	    strstr(out, want) == NULL, "control: service_open has no "
	    "route with the context in place:\n%s", out);
	ATF_REQUIRE_MSG(audit_token_get(-1, 0, 0, &a.token) == 0,
	    "audit_token_get: %s", strerror(errno));
	{
		char name[64];

		snprintf(name, sizeof(name), "cf0o_%d", (int)getpid());
		a.jd = jail_own("/", name, &jid, NULL);
	}
	sr_start(&s, decide_pass, NULL);
	ATF_REQUIRE(pipe(att) == 0 && pipe(ready) == 0 && pipe(go) == 0 &&
	    pipe(o) == 0);
	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		char *argv[] = { a.helper, __DECONST(char *, "origin"), NULL };
		gid_t g = a.gid;

		close(s.q);
		close(s.sroot);
		close(att[1]);
		close(ready[0]);
		close(go[1]);
		close(o[0]);
		/* Step 1: the test attributes this process to itself. */
		step = 1;
		if (read(att[0], &c, 1) != 1)
			goto fail;
		close(att[0]);
		step = 2;
		if (cap_process(MAC_CAP_PROCESS_INFO, -1, 0, &info) != 0 ||
		    info.responsible_uniqueid != self.uniqueid)
			goto fail;
		step = 3;
		if (cap_process(MAC_CAP_PROCESS_CLEAR, -1, 0, NULL) != 0)
			goto fail;
		/* CLEAR itself removed it, before the jail's prison check. */
		step = 30;
		if (cap_process(MAC_CAP_PROCESS_INFO, -1, 0, &info) != 0 ||
		    info.present != 0)
			goto fail;
		step = 4;
		if (jail_attach_jd(a.jd) != 0)
			goto fail;
		close(a.jd);
		step = 5;
		if (setsid() == -1)
			goto fail;
		step = 6;
		if (setlogin(TESTS_USER) != 0)
			goto fail;
		step = 7;
		wc.sc_uid = wc.sc_ruid = wc.sc_svuid = a.uid;
		wc.sc_gid = wc.sc_rgid = wc.sc_svgid = a.gid;
		wc.sc_supp_groups_nb = 1;
		wc.sc_supp_groups = &g;
		if (setcred(SETCREDF_UID | SETCREDF_RUID | SETCREDF_SVUID |
		    SETCREDF_GID | SETCREDF_RGID | SETCREDF_SVGID |
		    SETCREDF_SUPP_GROUPS, &wc, sizeof(wc)) != 0)
			goto fail;
		(void)write(ready[1], "r", 1);
		if (read(go[0], &c, 1) != 1)
			_exit(DQT_EXIT_NOGO);
		if (dup2(o[1], STDOUT_FILENO) == -1)
			_exit(125);
		execve(argv[0], argv, NULL);
		dprintf(STDOUT_FILENO, "execve %d\n", errno);
		_exit(127);
fail:
		e = errno;
		dprintf(o[1], "step %d errno %d\n", step, e);
		_exit(20 + step);
	}
	close(att[0]);
	close(ready[1]);
	close(go[0]);
	close(o[1]);
	ATF_REQUIRE_MSG(responsibility_set(pd, &a.token, 0) == 0,
	    "responsibility_set: %s", strerror(errno));
	ATF_REQUIRE_EQ(1, write(att[1], "a", 1));
	close(att[1]);
	if (read(ready[0], &c, 1) != 1) {
		len = (size_t)read(o[0], out, sizeof(out) - 1);
		out[len < sizeof(out) ? len : 0] = '\0';
		(void)waitpid(pid, &status, 0);
		atf_tc_fail("the child's setup failed: %s (%s)", out,
		    dqt_status_str(status, buf, sizeof(buf)));
	}
	ATF_REQUIRE_MSG(dq_attach(s.q, pd) == 0, "attach: %s",
	    strerror(errno));
	ATF_REQUIRE_EQ(1, write(go[1], "g", 1));
	len = 0;
	while (len + 1 < sizeof(out) &&
	    (n = read(o[0], out + len, sizeof(out) - 1 - len)) > 0)
		len += (size_t)n;
	out[len] = '\0';
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "helper: %s, output:\n%s", dqt_status_str(status, buf,
	    sizeof(buf)), out);
	/* service_open(3) without a context: MAC_CAP_PROCESS_GET's ENOENT. */
	snprintf(want, sizeof(want), "service_open=-1 errno=%d\n", ENOENT);
	ATF_CHECK_MSG(strstr(out, want) != NULL, "\"%s\" not in:\n%s", want,
	    out);
	ATF_CHECK_MSG(strstr(out, "present=0\n") != NULL, "a context is "
	    "present:\n%s", out);
	snprintf(want, sizeof(want), "responsible_uniqueid=%ju\n",
	    (uintmax_t)self.uniqueid);
	ATF_CHECK_MSG(strstr(out, want) != NULL, "the responsible process "
	    "is not the test's uniqueid (%ju):\n%s", (uintmax_t)self.uniqueid,
	    out);
	snprintf(want, sizeof(want), "uid=%u euid=%u\n", (u_int)a.uid,
	    (u_int)a.uid);
	ATF_CHECK_MSG(strstr(out, want) != NULL, "\"%s\" not in:\n%s", want,
	    out);
	snprintf(want, sizeof(want), "login=%s\n", TESTS_USER);
	ATF_CHECK_MSG(strstr(out, want) != NULL, "\"%s\" not in:\n%s", want,
	    out);
	snprintf(want, sizeof(want), "jailed=1\n");
	ATF_CHECK_MSG(strstr(out, want) != NULL, "\"%s\" not in:\n%s", want,
	    out);
	/* The helper's lookups were posted: it ran attached. */
	ATF_CHECK(sr_find(&s, DQ_ROP_EXEC, a.helper, 0) >= 0);
	close(ready[0]);
	close(go[1]);
	close(o[0]);
	close(pd);
	close(a.jd);
	sr_stop(&s);
}
ATF_TC_CLEANUP(cf0_12_origin_clear_no_route, tc)
{

	made_undo();
}

/* ------------------------------------------------------------ CF0-14 --- */

/*
 * Two sibling jails (path=/); an idle tests-user process in B; a
 * tests-user process in A signals it and attaches to it with ptrace.
 */
CF_TC_CLEANUP(cf0_14_sibling_jail_esrch);
ATF_TC_BODY(cf0_14_sibling_jail_esrch, tc)
{
	char name[64], c;
	int ja, jb, jida, jidb, bpipe[2], r[2], pd;
	int res[4];
	pid_t bpid, apid;
	int status;
	uid_t uid;
	gid_t gid;

	tests_user(&uid, &gid);
	snprintf(name, sizeof(name), "cf0a_%d", (int)getpid());
	ja = jail_own("/", name, &jida, NULL);
	snprintf(name, sizeof(name), "cf0b_%d", (int)getpid());
	jb = jail_own("/", name, &jidb, NULL);
	ATF_REQUIRE(pipe(bpipe) == 0 && pipe(r) == 0);
	bpid = pdfork(&pd, 0);
	ATF_REQUIRE(bpid >= 0);
	if (bpid == 0) {
		close(bpipe[1]);
		if (jail_attach_jd(jb) != 0 || become(uid, gid) != 0)
			_exit(1);
		/* Idle until the test closes the pipe. */
		(void)read(bpipe[0], &c, 1);
		_exit(0);
	}
	close(bpipe[0]);
	apid = fork();
	ATF_REQUIRE(apid >= 0);
	if (apid == 0) {
		close(r[0]);
		res[0] = res[1] = res[2] = res[3] = -1;
		if (jail_attach_jd(ja) == 0 && become(uid, gid) == 0) {
			res[0] = DQT_ERRNO_OF(kill(bpid, 0));
			res[1] = DQT_ERRNO_OF(kill(bpid, SIGTERM));
			res[2] = DQT_ERRNO_OF(ptrace(PT_ATTACH, bpid, NULL, 0));
			res[3] = 0;
		}
		_exit(write(r[1], res, sizeof(res)) == sizeof(res) ? 0 : 3);
	}
	close(r[1]);
	ATF_REQUIRE_EQ(sizeof(res), dqt_read_full(r[0], res, sizeof(res)));
	ATF_REQUIRE_EQ(apid, waitpid(apid, &status, 0));
	ATF_REQUIRE_EQ_MSG(0, res[3], "the jail A process could not be set "
	    "up");
	DQT_CHECK_ERRNO(ESRCH, res[0], "kill(B, 0) from jail A");
	DQT_CHECK_ERRNO(ESRCH, res[1], "kill(B, SIGTERM) from jail A");
	DQT_CHECK_ERRNO(ESRCH, res[2], "PT_ATTACH to B from jail A");
	close(bpipe[1]);
	ATF_REQUIRE_EQ(bpid, waitpid(bpid, &status, 0));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "the jail B process was disturbed: status %#x", status);
	close(pd);
	close(ja);
	close(jb);
	close(r[0]);
}
ATF_TC_CLEANUP(cf0_14_sibling_jail_esrch, tc)
{

	made_undo();
}

/* ------------------------------------------------------------ CF0-15 --- */

static bool
decide_realpath_attr(struct sr *s, uint64_t id,
    const struct dq_resolve_body *rb, const char *path)
{
	struct dq_ident_file ident;

	if (rb->drs_op != DQ_ROP_REALPATH || strcmp(path, "/a/b") != 0)
		return (false);
	ident = s->rootident;
	ident.di_mode = S_IFREG | 0644;
	ident.di_nlink = 1;
	ident.di_ino++;
	strlcpy(ident.di_path, "/a/b", sizeof(ident.di_path));
	ident.di_pathlen = strlen(ident.di_path);
	sr_replied(s, dq_reply_resolve_attr(s->q, id, &ident));
	return (true);
}

static void
c_realpath(void *arg __unused, int *res)
{
	char out[PATH_MAX];

	errno = 0;
	res[0] = realpath("/a/b", out) == NULL ? errno : 0;
	res[1] = res[0] == 0 && strcmp(out, "/a/b") == 0;
}

CF_TC(cf0_15_realpath_attr);
ATF_TC_BODY(cf0_15_realpath_attr, tc)
{
	struct sr s;
	int res[SR_RES];
	uid_t uid;
	gid_t gid;

	tests_user(&uid, &gid);
	sr_start(&s, decide_realpath_attr, NULL);
	sr_run_ok(&s, uid, gid, c_realpath, NULL, res);
	DQT_CHECK_ERRNO(0, res[0], "realpath(\"/a/b\") answered ATTR");
	ATF_CHECK_MSG(res[1], "realpath did not give /a/b");
	ATF_CHECK(sr_find(&s, DQ_ROP_REALPATH, "/a/b", 0) >= 0);
	sr_stop(&s);
}

/* ------------------------------------------------------------ CF0-16 --- */

CF_TC_CLEANUP(cf0_16_proc_pathname_real);
ATF_TC_BODY(cf0_16_proc_pathname_real, tc)
{
	char b[PATH_MAX], src[PATH_MAX], out[1024], want[PATH_MAX + 16];
	char buf[64];
	struct sr_maps ms;
	struct sr s;
	int status;
	uid_t uid;
	gid_t gid;

	tests_user(&uid, &gid);
	helper_path(tc, HELPER, src, sizeof(src));
	memset(&ms, 0, sizeof(ms));
	sr_start(&s, decide_maps, &ms);
	real_dir("/tmp/cf0", uid, gid, 0755, s.real, sizeof(s.real));
	snprintf(b, sizeof(b), "%s/b", s.real);
	copy_file(src, b, 0755);
	maps_add(&ms, "/b", b, 0);
	status = sr_exec(&s, uid, gid, "/b", "pathname", out, sizeof(out));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "exec /b: %s, output \"%s\"", dqt_status_str(status, buf,
	    sizeof(buf)), out);
	snprintf(want, sizeof(want), "pathname=%s\n", b);
	ATF_CHECK_MSG(strstr(out, want) != NULL, "\"%s\" not in output:\n%s",
	    want, out);
	sr_stop(&s);
}
ATF_TC_CLEANUP(cf0_16_proc_pathname_real, tc)
{

	made_undo();
}

/* ------------------------------------------------------------ CF0-19 --- */

static void
require_linux64(void)
{

	if (modfind("linux64elf") == -1 && kldfind("linux64.ko") == -1)
		atf_tc_fail("linux64 is not loaded: preload it "
		    "(linux64_load=\"YES\"; a late kldload is refused)");
}

static void
c_open_etc_cf0(void *arg __unused, int *res)
{
	int fd;

	fd = open("/etc/cf0", O_RDONLY);
	res[0] = DQT_ERRNO_OF(fd);
	if (fd >= 0)
		close(fd);
}

CF_TC_CLEANUP(cf0_19_linux_path_no_abi);
ATF_TC_BODY(cf0_19_linux_path_no_abi, tc)
{
	char l[PATH_MAX], src[PATH_MAX], out[256], buf[64];
	struct sr_maps ms;
	struct sr_ev native, lx;
	struct sr s;
	int status, i, res[SR_RES];
	uid_t uid;
	gid_t gid;

	require_linux64();
	tests_user(&uid, &gid);
	/* /compat/linux/etc/cf0 exists: a translating ABI would find it. */
	if (mkdir("/compat", 0755) == 0)
		made('d', "/compat");
	if (mkdir("/compat/linux", 0755) == 0)
		made('d', "/compat/linux");
	if (mkdir("/compat/linux/etc", 0755) == 0)
		made('d', "/compat/linux/etc");
	ATF_REQUIRE_MSG(access("/compat/linux/etc/cf0", F_OK) != 0,
	    "/compat/linux/etc/cf0 exists already");
	made('d', "/compat/linux/etc/cf0");
	write_file("/compat/linux/etc/cf0", "linux\n", 0, 0, 0644);
	helper_path(tc, LINUX_PROG, src, sizeof(src));
	memset(&ms, 0, sizeof(ms));
	sr_start(&s, decide_maps, &ms);
	real_dir("/tmp/cf0", uid, gid, 0755, s.real, sizeof(s.real));
	snprintf(l, sizeof(l), "%s/l", s.real);
	copy_file(src, l, 0755);
	maps_add(&ms, "/l", l, 0);
	/* The native oracle first: the same open by a FreeBSD process. */
	sr_run_ok(&s, uid, gid, c_open_etc_cf0, NULL, res);
	DQT_CHECK_ERRNO(ENOENT, res[0], "native open /etc/cf0");
	i = sr_find(&s, DQ_ROP_OPEN, "/etc/cf0", 0);
	ATF_REQUIRE_MSG(i >= 0, "the native open of /etc/cf0 was not posted");
	sr_ev_at(&s, i, &native);
	status = sr_exec(&s, uid, gid, "/l", NULL, out, sizeof(out));
	/* The program exits with the Linux errno of its open: ENOENT 2. */
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 2,
	    "the Linux program: %s", dqt_status_str(status, buf,
	    sizeof(buf)));
	i = sr_find(&s, DQ_ROP_OPEN, "/etc/cf0", i + 1);
	ATF_REQUIRE_MSG(i >= 0, "the Linux open did not post /etc/cf0");
	sr_ev_at(&s, i, &lx);
	ATF_CHECK_STREQ("/etc/cf0", lx.path);
	/*
	 * The path is not translated (no /compat/linux lookup is posted,
	 * below).  The one difference is DQ_RF_OTHERROOT: since C16 review 1
	 * (H2) a Linux ABI process, which has an ABI root, always carries it
	 * (dq.4, libdq.3), and the native requester, whose root is the
	 * owner's, never does.  Every other flag, the start kind and the
	 * class are the same.
	 */
	ATF_CHECK_MSG((native.rflags & DQ_RF_OTHERROOT) == 0,
	    "native rflags %#x carry DQ_RF_OTHERROOT", native.rflags);
	ATF_CHECK_MSG((lx.rflags & DQ_RF_OTHERROOT) != 0,
	    "Linux rflags %#x lack DQ_RF_OTHERROOT", lx.rflags);
	ATF_CHECK_EQ_MSG(native.rflags, lx.rflags & ~DQ_RF_OTHERROOT,
	    "rflags %#x native, %#x Linux", native.rflags, lx.rflags);
	ATF_CHECK_EQ(native.start_kind, lx.start_kind);
	ATF_CHECK_EQ(native.rclass, lx.rclass);
	ATF_CHECK_EQ(native.caller.dc_flags, lx.caller.dc_flags);
	ATF_CHECK_EQ(-1, sr_find(&s, 0, "/compat/linux/etc/cf0", 0));
	sr_stop(&s);
}
ATF_TC_CLEANUP(cf0_19_linux_path_no_abi, tc)
{

	made_undo();
}

/* ------------------------------------------------------------ CF0-21 --- */

CF_TC_CLEANUP(cf0_21_jail_own_desc);
ATF_TC_BODY(cf0_21_jail_own_desc, tc)
{
	char name[64];
	int jd, jid;

	snprintf(name, sizeof(name), "cf0d_%d", (int)getpid());
	jd = jail_own("/", name, &jid, NULL);
	ATF_REQUIRE(jail_exists(jid));
	ATF_REQUIRE_EQ(0, close(jd));
	ATF_CHECK_MSG(!jail_exists(jid), "jail %d still exists after its "
	    "owning descriptor was closed", jid);
}
ATF_TC_CLEANUP(cf0_21_jail_own_desc, tc)
{

	made_undo();
}

/* ------------------------------------------------------------ CF0-22 --- */

/* The fence: kern.ostype read last; every earlier event precedes it. */
#define	FENCE_OID	"kern.ostype"

CF_TC_CLEANUP(cf0_22_oes_jail_notify);
ATF_TC_BODY(cf0_22_oes_jail_notify, tc)
{
	static const oes_event_type_t evs[] = {
		OES_EVENT_NOTIFY_SYSCTL,
		OES_EVENT_NOTIFY_SOCKET_CONNECT,
	};
	struct jint extra[] = { { "ip4", JAIL_SYS_INHERIT }, { NULL, 0 } };
	const oes_message_t *msg;
	struct sockaddr_in sin;
	oes_client_t *client;
	char name[64];
	int jd, jid, status, fd, ncpu;
	bool sysctl_seen, connect_seen, fence;
	size_t len;
	pid_t pid;

	snprintf(name, sizeof(name), "cf0n_%d", (int)getpid());
	jd = jail_own("/", name, &jid, extra);
	client = oes_client_create_jail(jid, 0);
	ATF_REQUIRE_MSG(client != NULL, "a jail-scoped OES client: %s",
	    strerror(errno));
	ATF_REQUIRE_MSG(oes_set_mode(client, OES_MODE_NOTIFY, 0, 0) == 0,
	    "oes_set_mode: %s", strerror(errno));
	ATF_REQUIRE_MSG(oes_subscribe(client, evs, nitems(evs),
	    OES_SUB_REPLACE) == 0, "oes_subscribe: %s", strerror(errno));
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		/* Not a reader of the client: its events are delivered. */
		close(oes_client_fd(client));
		if (jail_attach_jd(jd) != 0)
			_exit(1);
		len = sizeof(ncpu);
		if (sysctlbyname("hw.ncpu", &ncpu, &len, NULL, 0) != 0)
			_exit(2);
		fd = socket(PF_INET, SOCK_DGRAM, 0);
		if (fd < 0)
			_exit(3);
		memset(&sin, 0, sizeof(sin));
		sin.sin_len = sizeof(sin);
		sin.sin_family = AF_INET;
		sin.sin_port = htons(9);
		sin.sin_addr.s_addr = inet_addr("192.0.2.1");
		/* Unroutable in the guest or not: the hook runs first. */
		(void)connect(fd, (struct sockaddr *)&sin, sizeof(sin));
		close(fd);
		len = sizeof(name);
		(void)sysctlbyname(FENCE_OID, name, &len, NULL, 0);
		_exit(0);
	}
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "the jailed child: status %#x", status);
	sysctl_seen = connect_seen = fence = false;
	/* Blocking reads up to the fence; the case timeout bounds a hang. */
	while (!fence) {
		ATF_REQUIRE_MSG(oes_read_event(client, &msg, true) == 0,
		    "oes_read_event: %s", strerror(errno));
		if (msg->em_process.ep_pid != pid)
			continue;
		ATF_CHECK_EQ(jid, msg->em_process.ep_jid);
		if (msg->em_event == OES_EVENT_NOTIFY_SYSCTL) {
			const char *n = oes_msg_string(msg,
			    msg->em_event_data.sysctl.name_off);

			if (n != NULL && strcmp(n, FENCE_OID) == 0)
				fence = true;
			else if (n != NULL && strcmp(n, "hw.ncpu") == 0) {
				ATF_CHECK_EQ(0, msg->em_event_data.sysctl.op);
				sysctl_seen = true;
			}
		} else if (msg->em_event == OES_EVENT_NOTIFY_SOCKET_CONNECT) {
			const oes_event_socket_addr_t *sa =
			    &msg->em_event_data.socket_connect;

			if (sa->address.esa_family == AF_INET &&
			    sa->address.esa_addr.v4 ==
			    inet_addr("192.0.2.1")) {
				ATF_CHECK_EQ(htons(9), sa->address.esa_port);
				connect_seen = true;
			}
		}
	}
	ATF_CHECK_MSG(sysctl_seen, "no NOTIFY_SYSCTL for hw.ncpu");
	ATF_CHECK_MSG(connect_seen, "no NOTIFY_SOCKET_CONNECT to "
	    "192.0.2.1:9");
	oes_client_destroy(client);
	close(jd);
}
ATF_TC_CLEANUP(cf0_22_oes_jail_notify, tc)
{

	made_undo();
}

/* ------------------------------------------------------------ CF0-23 --- */

CF_TC_CLEANUP(cf0_23_jail_statfs_restricted);
ATF_TC_BODY(cf0_23_jail_statfs_restricted, tc)
{
	struct jint extra[] = { { "enforce_statfs", 2 }, { NULL, 0 } };
	char dir[PATH_MAX], m1[PATH_MAX], m2[PATH_MAX], name[64];
	struct {
		int	n, root, rootfs, err, restricted, fsid0;
		char	first[MNAMELEN];
	} r;
	struct statfs sfs[16], st;
	int jd, jid, p[2], status, n, i;
	pid_t pid;

	real_dir(JAIL_BASE, 0, 0, 0755, dir, sizeof(dir));
	snprintf(m1, sizeof(m1), "%s/m1", dir);
	snprintf(m2, sizeof(m2), "%s/m2", dir);
	ATF_REQUIRE_EQ(0, mkdir(m1, 0755));
	ATF_REQUIRE_EQ(0, mkdir(m2, 0755));
	ATF_REQUIRE_EQ_MSG(0, mount_null("/usr/share", m1, true), "nullfs: %s",
	    strerror(errno));
	made('m', m1);
	ATF_REQUIRE_EQ_MSG(0, mount_null("/usr/share", m2, true), "nullfs: %s",
	    strerror(errno));
	made('m', m2);
	snprintf(name, sizeof(name), "cf0s_%d", (int)getpid());
	jd = jail_own(dir, name, &jid, extra);
	ATF_REQUIRE_EQ(0, pipe(p));
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		memset(&r, 0, sizeof(r));
		r.err = -1;
		if (jail_attach_jd(jd) == 0) {
			n = getfsstat(sfs, sizeof(sfs), MNT_NOWAIT);
			r.n = n;
			for (i = 0; i < n; i++) {
				if (strcmp(sfs[i].f_mntonname, "/") == 0)
					r.root++;
				if (i == 0)
					strlcpy(r.first, sfs[i].f_mntonname,
					    sizeof(r.first));
			}
			r.err = DQT_ERRNO_OF(statfs("/m1", &st));
			if (r.err == 0) {
				r.restricted = strcmp(st.f_mntonname,
				    "[restricted]") == 0;
				r.fsid0 = st.f_fsid.val[0] == 0 &&
				    st.f_fsid.val[1] == 0;
			}
		}
		_exit(write(p[1], &r, sizeof(r)) == sizeof(r) ? 0 : 3);
	}
	close(p[1]);
	ATF_REQUIRE_EQ(sizeof(r), dqt_read_full(p[0], &r, sizeof(r)));
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_CHECK_EQ_MSG(1, r.n, "getfsstat inside gives %d entries", r.n);
	ATF_CHECK_EQ_MSG(1, r.root, "%d entries are \"/\" (the first \"%s\")",
	    r.root, r.first);
	DQT_CHECK_ERRNO(0, r.err, "statfs of a path under a nested mount");
	ATF_CHECK_MSG(r.restricted, "its f_mntonname is not [restricted]");
	ATF_CHECK_MSG(r.fsid0, "its fsid is not zero");
	close(p[0]);
	close(jd);
}
ATF_TC_CLEANUP(cf0_23_jail_statfs_restricted, tc)
{

	made_undo();
}

/* ------------------------------------------------------------ CF0-26 --- */

/*
 * R3-H1, the hazard on dev (lands with CF2b, which adds the session row):
 * a jail root revoking a device through its own devfs revokes the host's
 * open descriptors of it too (devfs_revoke walks every devfs mount of the
 * cdev).  For /dev/null, the design's case, that is every process's
 * /dev/null in the guest; the pin shows the same mechanism on a device
 * only the test holds, a memory disk it creates (md(4), swap-backed), so
 * no other process is touched (review 1, C1).  Not a pty: devfs hides a
 * pts node from every prison but its creator's, so the jail cannot name
 * the host's.
 * Recorded as 2026-12-02-jail-root-revoke-kills-host-device-vnodes.md.
 */
CF_TC_CLEANUP(cf0_26_jail_revoke_host_md);
ATF_TC_BODY(cf0_26_jail_revoke_host_md, tc)
{
	char dir[PATH_MAX], devd[PATH_MAX], name[64], dev[64], b[512];
	int jd, jid, fd, status, rerr, werr, rv;
	FILE *mf;
	pid_t pid;
	int p[2];

	real_dir(JAIL_BASE, 0, 0, 0755, dir, sizeof(dir));
	snprintf(devd, sizeof(devd), "%s/dev", dir);
	ATF_REQUIRE_EQ(0, mkdir(devd, 0755));
	ATF_REQUIRE_EQ_MSG(0, mount_devfs(devd), "devfs: %s",
	    strerror(errno));
	made('m', devd);
	snprintf(name, sizeof(name), "cf0v_%d", (int)getpid());
	jd = jail_own(dir, name, &jid, NULL);
	/* The host's descriptor: a memory disk only this test holds. */
	mf = popen("mdconfig -a -t swap -s 1m", "r");
	ATF_REQUIRE(mf != NULL);
	ATF_REQUIRE(fgets(name, sizeof(name), mf) != NULL);
	ATF_REQUIRE_EQ(0, pclose(mf));
	name[strcspn(name, "\n")] = '\0';
	made('u', name);
	snprintf(dev, sizeof(dev), "/dev/%s", name);
	fd = open(dev, O_RDWR);
	ATF_REQUIRE_MSG(fd >= 0, "%s: %s", dev, strerror(errno));
	ATF_REQUIRE_EQ((ssize_t)sizeof(b), pread(fd, b, sizeof(b), 0));
	ATF_REQUIRE_EQ(0, pipe(p));
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		rv = -1;
		/* The same name in the jail's devfs. */
		if (jail_attach_jd(jd) == 0)
			rv = DQT_ERRNO_OF(revoke(dev));
		_exit(write(p[1], &rv, sizeof(rv)) == sizeof(rv) ? 0 : 3);
	}
	close(p[1]);
	ATF_REQUIRE_EQ(sizeof(rv), dqt_read_full(p[0], &rv, sizeof(rv)));
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	/* Fail here rather than block below if the revoke did not happen. */
	ATF_REQUIRE_EQ_MSG(0, rv, "jail root revoke(%s) through its devfs: %s",
	    dev, strerror(rv));
	rerr = DQT_ERRNO_OF(pread(fd, b, sizeof(b), 0));
	werr = DQT_ERRNO_OF(pwrite(fd, b, sizeof(b), 0));
	ATF_CHECK_MSG(rerr == EBADF || rerr == ENXIO, "the host's read after "
	    "the revoke: %s", rerr == 0 ? "succeeded" : strerror(rerr));
	ATF_CHECK_MSG(werr == EBADF || werr == ENXIO, "the host's write after "
	    "the revoke: %s", werr == 0 ? "succeeded" : strerror(werr));
	close(fd);
	close(p[0]);
	close(jd);
}
ATF_TC_CLEANUP(cf0_26_jail_revoke_host_md, tc)
{

	made_undo();
}

/* ------------------------------------------------------------ CF0-27 --- */

/*
 * D20.  devfsrules_confine hides everything, then unhides the nodes below
 * (5.5.1); rev 3 adds ptmx, pts and the pts nodes, as
 * devfsrules_unhide_login does for every jail.  The ruleset is made the
 * jail devfs's current one and applied, as the controller does with
 * DEVFSIO_SUSE and DEVFSIO_SAPPLY (5.2.2); devfs(8) issues the same
 * ioctls.  Ruleset numbers are the case's own (from its pid), deleted by
 * the cleanup.
 */
static const char *const cf27_rules[] = {
	"add hide",
	"add path null unhide",
	"add path zero unhide",
	"add path random unhide",
	"add path urandom unhide",
	"add path crypto unhide",
	"add path fd unhide",
	"add path stdin unhide",
	"add path stdout unhide",
	"add path stderr unhide",
	NULL
};
static const char *const cf27_rules_rev3[] = {
	"add path ptmx unhide",
	"add path pts unhide",
	"add path 'pts/*' unhide",
	NULL
};

static void
cf_system(const char *cmd)
{
	int rv;

	rv = system(cmd);
	ATF_REQUIRE_MSG(rv == 0, "\"%s\": status %#x", cmd, rv);
}

/* A devfs at devd with devfsrules_confine (rev 3 when rev3) applied. */
static void
cf27_devfs(const char *devd, bool rev3)
{
	char cmd[PATH_MAX + 64], num[16];
	const char *const *r;
	int rs;

	rs = 30000 + (int)(getpid() % 15000) * 2 + (rev3 ? 1 : 0);
	snprintf(num, sizeof(num), "%d", rs);
	made('r', num);
	for (r = cf27_rules; *r != NULL; r++) {
		snprintf(cmd, sizeof(cmd), "devfs rule -s %d %s", rs, *r);
		cf_system(cmd);
	}
	for (r = cf27_rules_rev3; rev3 && *r != NULL; r++) {
		snprintf(cmd, sizeof(cmd), "devfs rule -s %d %s", rs, *r);
		cf_system(cmd);
	}
	ATF_REQUIRE_EQ(0, mkdir(devd, 0755));
	ATF_REQUIRE_EQ_MSG(0, mount_devfs(devd), "devfs: %s",
	    strerror(errno));
	made('m', devd);
	snprintf(cmd, sizeof(cmd), "devfs -m '%s' ruleset %d", devd, rs);
	cf_system(cmd);
	snprintf(cmd, sizeof(cmd), "devfs -m '%s' rule applyset", devd);
	cf_system(cmd);
}

#define	CF27_NPTS	8
struct cf27_res {
	int	setup;			/* 0, or the step that failed */
	int	tty;			/* open("/dev/tty") */
	int	ttyname_err;
	char	name[64];		/* ttyname(0) */
	int	open_name;		/* open(ttyname(0)) */
	int	openpt;			/* posix_openpt() */
	char	newpts[64];		/* its ptsname() */
	int	ptsdir;			/* opendir("/dev/pts") */
	int	npts;
	char	pts[CF27_NPTS][16];
};

static bool
cf27_listed(const struct cf27_res *r, const char *path)
{
	const char *base;
	int i;

	base = strrchr(path, '/');
	base = base != NULL ? base + 1 : path;
	for (i = 0; i < r->npts && i < CF27_NPTS; i++)
		if (strcmp(r->pts[i], base) == 0)
			return (true);
	return (false);
}

/*
 * A root child takes the host pty slave as its controlling terminal
 * (setsid, TIOCSCTTY, standard input), enters the jail by descriptor,
 * and tries the terminal names.
 */
static void
cf27_run(bool rev3)
{
	char dir[PATH_MAX], devd[PATH_MAX], name[64], slave[64], *n;
	struct cf27_res r;
	struct dirent *de;
	DIR *d;
	int master, jd, jid, p[2], status, s, fd, m;
	pid_t pid;

	master = posix_openpt(O_RDWR | O_NOCTTY);
	ATF_REQUIRE_MSG(master >= 0, "posix_openpt: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, grantpt(master));
	ATF_REQUIRE_EQ(0, unlockpt(master));
	n = ptsname(master);
	ATF_REQUIRE(n != NULL);
	strlcpy(slave, n, sizeof(slave));
	real_dir(JAIL_BASE, 0, 0, 0755, dir, sizeof(dir));
	snprintf(devd, sizeof(devd), "%s/dev", dir);
	cf27_devfs(devd, rev3);
	snprintf(name, sizeof(name), "cf0t_%d_%c", (int)getpid(),
	    rev3 ? 'b' : 'a');
	jd = jail_own(dir, name, &jid, NULL);
	ATF_REQUIRE_EQ(0, pipe(p));
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(p[0]);
		close(master);
		memset(&r, 0, sizeof(r));
		r.setup = 1;
		if (setsid() == -1)
			goto out;
		r.setup = 2;
		s = open(slave, O_RDWR);
		if (s < 0 || ioctl(s, TIOCSCTTY, 0) == -1 ||
		    dup2(s, STDIN_FILENO) == -1)
			goto out;
		r.setup = 3;
		if (jail_attach_jd(jd) != 0)
			goto out;
		r.setup = 0;
		fd = open("/dev/tty", O_RDWR);
		r.tty = DQT_ERRNO_OF(fd);
		if (fd >= 0)
			close(fd);
		n = ttyname(STDIN_FILENO);
		if (n == NULL)
			r.ttyname_err = errno;
		else {
			strlcpy(r.name, n, sizeof(r.name));
			fd = open(r.name, O_RDWR);
			r.open_name = DQT_ERRNO_OF(fd);
			if (fd >= 0)
				close(fd);
		}
		m = posix_openpt(O_RDWR | O_NOCTTY);
		r.openpt = DQT_ERRNO_OF(m);
		if (m >= 0 && (n = ptsname(m)) != NULL)
			strlcpy(r.newpts, n, sizeof(r.newpts));
		d = opendir("/dev/pts");
		if (d == NULL)
			r.ptsdir = errno;
		while (d != NULL && (de = readdir(d)) != NULL) {
			if (strcmp(de->d_name, ".") == 0 ||
			    strcmp(de->d_name, "..") == 0)
				continue;
			if (r.npts < CF27_NPTS)
				strlcpy(r.pts[r.npts], de->d_name,
				    sizeof(r.pts[0]));
			r.npts++;
		}
		if (d != NULL)
			closedir(d);
out:
		_exit(write(p[1], &r, sizeof(r)) == sizeof(r) ? 0 : 3);
	}
	close(p[1]);
	ATF_REQUIRE_EQ(sizeof(r), dqt_read_full(p[0], &r, sizeof(r)));
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_REQUIRE_EQ_MSG(0, r.setup, "the child's setup failed at step %d "
	    "(1 setsid, 2 controlling terminal, 3 jail_attach_jd)", r.setup);
	printf("CF0-27 (%s): host pty %s; in the jail: /dev/tty %s; "
	    "ttyname(0) \"%s\" (%s); open of it %s; posix_openpt %s \"%s\"; "
	    "/dev/pts %s, %d entries:", rev3 ? "rev 3 ruleset" :
	    "rev 2.3 ruleset", slave, strerror(r.tty), r.name,
	    strerror(r.ttyname_err), strerror(r.open_name), strerror(r.openpt),
	    r.newpts, strerror(r.ptsdir), r.npts);
	for (s = 0; s < r.npts && s < CF27_NPTS; s++)
		printf(" %s", r.pts[s]);
	printf("\n");
	DQT_CHECK_ERRNO(0, r.ttyname_err, "ttyname(0) in the jail");
	ATF_CHECK_MSG(strcmp(r.name, slave) == 0, "ttyname(0) in the jail is "
	    "\"%s\", the host's name of the pty is \"%s\"", r.name, slave);
	if (!rev3) {
		DQT_CHECK_ERRNO(ENOENT, r.tty, "open /dev/tty without pts");
		DQT_CHECK_ERRNO(ENOENT, r.open_name, "open(ttyname(0)) "
		    "without pts");
	} else {
		DQT_CHECK_ERRNO(0, r.tty, "open /dev/tty with pts unhidden");
		DQT_CHECK_ERRNO(0, r.open_name, "open(ttyname(0)) with pts "
		    "unhidden");
		DQT_CHECK_ERRNO(0, r.openpt, "posix_openpt in the jail");
		DQT_CHECK_ERRNO(0, r.ptsdir, "opendir /dev/pts");
		ATF_CHECK_EQ_MSG(2, r.npts, "/dev/pts in the jail lists %d "
		    "entries, not the controlling pty and the jail's own",
		    r.npts);
		ATF_CHECK_MSG(cf27_listed(&r, slave), "/dev/pts in the jail "
		    "does not list the controlling pty %s", slave);
		ATF_CHECK_MSG(r.newpts[0] != '\0' && cf27_listed(&r, r.newpts),
		    "/dev/pts in the jail does not list its own pty \"%s\"",
		    r.newpts);
	}
	close(p[0]);
	close(jd);
	close(master);
}

CF_TC_CLEANUP(cf0_27a_tty_rules_rev23);
ATF_TC_BODY(cf0_27a_tty_rules_rev23, tc)
{

	cf27_run(false);
}
ATF_TC_CLEANUP(cf0_27a_tty_rules_rev23, tc)
{

	made_undo();
}

CF_TC_CLEANUP(cf0_27b_tty_rules_rev3);
ATF_TC_BODY(cf0_27b_tty_rules_rev3, tc)
{

	cf27_run(true);
}
ATF_TC_CLEANUP(cf0_27b_tty_rules_rev3, tc)
{

	made_undo();
}

/* ------------------------------------------------------------ CF0-28 --- */

/*
 * U4: the controller applies the login class's priority before the
 * attach (5.2.3 step 4a); the jail keeps it and cannot lower it further
 * (no PRIV_SCHED_SETPRIORITY in a jail: donice's EACCES).
 */
CF_TC(cf0_28_nice_across_attach);
ATF_TC_BODY(cf0_28_nice_across_attach, tc)
{
	char name[64];
	int r[5], jd, jid, p[2], status;
	pid_t pid;

	snprintf(name, sizeof(name), "cf0n_%d", (int)getpid());
	jd = jail_own("/", name, &jid, NULL);
	ATF_REQUIRE_EQ(0, pipe(p));
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(p[0]);
		r[0] = DQT_ERRNO_OF(setpriority(PRIO_PROCESS, 0, -5));
		r[1] = -1;
		r[2] = r[3] = r[4] = 0;
		if (r[0] == 0 && jail_attach_jd(jd) == 0) {
			r[1] = 0;
			errno = 0;
			r[2] = getpriority(PRIO_PROCESS, 0);
			if (r[2] == -1 && errno != 0)
				r[1] = errno;
			r[3] = DQT_ERRNO_OF(setpriority(PRIO_PROCESS, 0, -6));
			r[4] = getpriority(PRIO_PROCESS, 0);
		}
		_exit(write(p[1], r, sizeof(r)) == sizeof(r) ? 0 : 3);
	}
	close(p[1]);
	ATF_REQUIRE_EQ(sizeof(r), dqt_read_full(p[0], r, sizeof(r)));
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	DQT_CHECK_ERRNO(0, r[0], "setpriority -5 on the host");
	ATF_REQUIRE_EQ_MSG(0, r[1], "jail_attach_jd or getpriority failed "
	    "(%d)", r[1]);
	printf("CF0-28: nice after jail_attach_jd %d; setpriority -6 in the "
	    "jail: %s; nice then %d\n", r[2], strerror(r[3]), r[4]);
	ATF_CHECK_EQ_MSG(-5, r[2], "nice after jail_attach_jd is %d", r[2]);
	ATF_CHECK_MSG(r[3] == EACCES || r[3] == EPERM, "lowering the nice "
	    "in the jail: %s", r[3] == 0 ? "allowed" : strerror(r[3]));
	ATF_CHECK_EQ_MSG(-5, r[4], "nice after the refused lowering is %d",
	    r[4]);
	close(p[0]);
	close(jd);
}

/* ------------------------------------------------------------ CF0-29 --- */

/*
 * Q20: confine refuses a caller whose credential carries a label other
 * than the default of every loaded label policy (5.2.1).  A login
 * session's label comes from setusercontext(LOGIN_SETMAC), the login
 * class's "label" capability, as login(1), su(1) and sshd apply it.  The
 * policies of the tree that externalize a credential label are listed
 * here with their default (mpo_cred_externalize_label: mac_abac, whose
 * subjects default to type=unlabeled, abac_label_set_default(); mac_test
 * is a test policy and has no default to compare with).  A loaded policy
 * is found with mac_is_present(3).  The users: root and "tests" (the
 * default login class).
 */
static const struct {
	const char	*policy;	/* mac_is_present() name */
	const char	*text;		/* the default, as mac_to_text() */
} cf29_policies[] = {
	{ "mac_abac", "mac_abac/type=unlabeled" },
};

struct cf29_res {
	int	step;			/* 0, or the step that failed */
	int	error;
	char	text[256];
};

static void
cf29_session_label(const char *user, const char *policy,
    struct cf29_res *r)
{
	struct passwd *pw;
	login_cap_t *lc;
	mac_t label;
	char *text;
	int p[2], status;
	pid_t pid;

	ATF_REQUIRE_EQ(0, pipe(p));
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(p[0]);
		memset(r, 0, sizeof(*r));
		/* A session of its own: setusercontext sets the login name. */
		r->step = 1;
		if (setsid() == -1 || (pw = getpwnam(user)) == NULL)
			goto out;
		r->step = 2;
		lc = login_getpwclass(pw);
		if (setusercontext(lc, pw, pw->pw_uid, LOGIN_SETALL) != 0)
			goto out;
		login_close(lc);
		r->step = 3;
		if (mac_prepare(&label, policy) != 0)
			goto out;
		r->step = 4;
		if (mac_get_proc(label) != 0)
			goto out;
		r->step = 5;
		if (mac_to_text(label, &text) != 0)
			goto out;
		strlcpy(r->text, text, sizeof(r->text));
		r->step = 0;
out:
		r->error = r->step != 0 ? errno : 0;
		_exit(write(p[1], r, sizeof(*r)) == sizeof(*r) ? 0 : 3);
	}
	close(p[1]);
	ATF_REQUIRE_EQ(sizeof(*r), dqt_read_full(p[0], r, sizeof(*r)));
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	close(p[0]);
}

CF_TC(cf0_29_login_default_labels);
ATF_TC_BODY(cf0_29_login_default_labels, tc)
{
	static const char *const users[] = { "root", TESTS_USER };
	struct cf29_res r;
	size_t i, u;
	int loaded;

	if (mac_is_present(NULL) != 1) {
		printf("CF0-29: no MAC framework policy is loaded\n");
		return;
	}
	for (i = 0; i < nitems(cf29_policies); i++) {
		loaded = mac_is_present(cf29_policies[i].policy);
		printf("CF0-29: %s %s\n", cf29_policies[i].policy,
		    loaded == 1 ? "loaded" : "not loaded");
		if (loaded != 1)
			continue;
		for (u = 0; u < nitems(users); u++) {
			cf29_session_label(users[u], cf29_policies[i].policy,
			    &r);
			ATF_REQUIRE_EQ_MSG(0, r.step, "%s login session: step "
			    "%d (1 setsid, 2 setusercontext, 3 mac_prepare, "
			    "4 mac_get_proc, 5 mac_to_text): %s", users[u],
			    r.step, strerror(r.error));
			printf("CF0-29: %s login session: \"%s\" (default "
			    "\"%s\")\n", users[u], r.text,
			    cf29_policies[i].text);
			ATF_CHECK_MSG(strcmp(r.text, cf29_policies[i].text) ==
			    0, "a %s login session carries \"%s\", not the "
			    "default \"%s\": confine would refuse every such "
			    "caller (5.2.1); CF2a stops and goes back to the "
			    "owner (Q20)", users[u], r.text,
			    cf29_policies[i].text);
		}
	}
}

/* ------------------------------------------------------------ CF0-30 --- */

/*
 * Q26: confine refuses every request while Veriexec enforces (5.2.1 step
 * 5).  The guest stage is the GENERIC kernel (the release kernel
 * configuration, MAC_VERIEXEC built in) with installworld and
 * distribution's /boot and /etc, as release media install them; no
 * manifest is loaded by default.
 */
CF_TC(cf0_30_veriexec_default);
ATF_TC_BODY(cf0_30_veriexec_default, tc)
{
	char state[256];
	size_t len;
	int err, loaded;

	loaded = modfind("mac_veriexec") != -1;
	len = sizeof(state) - 1;
	err = DQT_ERRNO_OF(sysctlbyname("security.mac.veriexec.state", state,
	    &len, NULL, 0));
	state[err == 0 ? len : 0] = '\0';
	printf("CF0-30: mac_veriexec %s; security.mac.veriexec.state %s "
	    "\"%s\"\n", loaded ? "loaded" : "not loaded",
	    err == 0 ? "is" : strerror(err), state);
	ATF_CHECK_MSG(err != 0 || strstr(state, "enforce") == NULL,
	    "Veriexec enforces by default (\"%s\"): the mac_veriexec "
	    "VOP_GETLOWVNODE follow-up becomes a CF2a prerequisite (Q26)",
	    state);
}

/* ------------------------------------------------------------ CF0-31 --- */

/*
 * G2 serves /proc from the session's own procfs "where the host has
 * them".  5BSD retired procfs (486ee1a2d47): no 5BSD host has one, so
 * the design's procfs ".." rows never apply and its /proc row takes the
 * no-procfs branch (ENOENT beyond an empty served /proc).  The pin is
 * that fact: "procfs" is not a configured file system type, no procfs
 * module is loaded or installed, and a mount of it is refused with the
 * unknown type's EINVAL.  linprocfs, the Linux ABI's, is separate and waits
 * for confine's Linux support (D16).
 */
CF_TC_CLEANUP(cf0_31_no_host_procfs);
ATF_TC_BODY(cf0_31_no_host_procfs, tc)
{
	struct xvfsconf vfc;
	struct stat st;
	struct iovec iov[6];
	char dir[PATH_MAX];
	int error, rv;

	rv = getvfsbyname("procfs", &vfc);
	error = errno;
	ATF_CHECK_EQ_MSG(-1, rv, "procfs is a configured file system type "
	    "(typenum %d): G2's procfs rows apply and need pins",
	    vfc.vfc_typenum);
	if (rv == -1)
		ATF_CHECK_EQ_MSG(ENOENT, error, "getvfsbyname(procfs): %s",
		    strerror(error));
	real_dir(JAIL_BASE, 0, 0, 0755, dir, sizeof(dir));
	iov[0].iov_base = __DECONST(char *, "fstype");
	iov[0].iov_len = sizeof("fstype");
	iov[1].iov_base = __DECONST(char *, "procfs");
	iov[1].iov_len = sizeof("procfs");
	iov[2].iov_base = __DECONST(char *, "fspath");
	iov[2].iov_len = sizeof("fspath");
	iov[3].iov_base = dir;
	iov[3].iov_len = strlen(dir) + 1;
	iov[4].iov_base = __DECONST(char *, "from");
	iov[4].iov_len = sizeof("from");
	iov[5].iov_base = __DECONST(char *, "proc");
	iov[5].iov_len = sizeof("proc");
	rv = nmount(iov, 6, 0);
	error = errno;
	if (rv == 0)
		made('m', dir);
	ATF_CHECK_EQ_MSG(-1, rv, "a procfs mounted at %s", dir);
	/* vfs_domount's answer for a type it cannot find or load. */
	if (rv == -1)
		ATF_CHECK_EQ_MSG(EINVAL, error, "nmount(procfs): %s, not the "
		    "unknown type's EINVAL", strerror(error));
	ATF_CHECK_EQ_MSG(-1, modfind("procfs"), "a procfs module is loaded");
	ATF_CHECK_MSG(stat("/boot/kernel/procfs.ko", &st) == -1 &&
	    errno == ENOENT, "/boot/kernel/procfs.ko is installed");
	printf("CF0-31: getvfsbyname(procfs) and nmount(procfs) refused "
	    "(nmount: %s), no procfs module loaded or installed; /proc in "
	    "a session is the no-procfs branch\n", strerror(error));
}

ATF_TC_CLEANUP(cf0_31_no_host_procfs, tc)
{

	made_undo();
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, cf0_1_real_read);
	ATF_TP_ADD_TC(tp, cf0_1b_real_unsearchable);
	ATF_TP_ADD_TC(tp, cf0_2_real_setters);
	ATF_TP_ADD_TC(tp, cf0_3_real_flock);
	ATF_TP_ADD_TC(tp, cf0_5_exec_real);
	ATF_TP_ADD_TC(tp, cf0_6_real_symlink_restart);
	ATF_TP_ADD_TC(tp, cf0_7_connect_race);
	ATF_TP_ADD_TC(tp, cf0_8_jailed_attach);
	ATF_TP_ADD_TC(tp, cf0_9_jailed_devices);
	ATF_TP_ADD_TC(tp, cf0_10_rename_exdev);
	ATF_TP_ADD_TC(tp, cf0_12_origin_clear_no_route);
	ATF_TP_ADD_TC(tp, cf0_14_sibling_jail_esrch);
	ATF_TP_ADD_TC(tp, cf0_15_realpath_attr);
	ATF_TP_ADD_TC(tp, cf0_16_proc_pathname_real);
	ATF_TP_ADD_TC(tp, cf0_19_linux_path_no_abi);
	ATF_TP_ADD_TC(tp, cf0_21_jail_own_desc);
	ATF_TP_ADD_TC(tp, cf0_22_oes_jail_notify);
	ATF_TP_ADD_TC(tp, cf0_23_jail_statfs_restricted);
	ATF_TP_ADD_TC(tp, cf0_26_jail_revoke_host_md);
	ATF_TP_ADD_TC(tp, cf0_27a_tty_rules_rev23);
	ATF_TP_ADD_TC(tp, cf0_27b_tty_rules_rev3);
	ATF_TP_ADD_TC(tp, cf0_28_nice_across_attach);
	ATF_TP_ADD_TC(tp, cf0_29_login_default_labels);
	ATF_TP_ADD_TC(tp, cf0_30_veriexec_default);
	ATF_TP_ADD_TC(tp, cf0_31_no_host_procfs);
	return (atf_no_error());
}
