/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * CF-K2 (confine-and-learning-mode.md rev 3.2, section 7.3 and the CF-K2
 * handoff): DQ_RESOLVE_REALP, "REAL with a presented path", for lookups
 * restricted to their served start (capability mode, a rights-limited
 * descriptor, O_RESOLVE_BENEATH, RINROOT, NOXDEV, NOSYMLINKS,
 * NOMAGICLINKS), and DQ_QF_NODEADLINE, class-1 lookups with no deadline.
 *
 * Each case says what it pins.  The behaviour pins fail on the
 * pre-change kernel for the reason they name: a restricted lookup from a
 * served start is offered only the served kinds (drs_accept 0x4 for an
 * open, never DQ_RACCEPT(DQ_RESOLVE_REALP) 0x100), so the REALP reply is
 * refused with EINVAL; and DQ_QF_NODEADLINE is not a queue flag
 * (dq_queue_set_flags: EINVAL).  The regression pins (capability-mode
 * refusals before any event, a bare REAL refused, unrestricted lookups)
 * pass before and after.
 *
 * Setup "SR", from dq_confine_pins_test: a controller thread with a
 * hand-written handler (not dq_serve_tree) serving the scratch directory
 * S as the served root, presented as "/".  /lib, /usr/lib and /libexec
 * are answered REAL to the real ones (the run-time linker), sockets are
 * passed, lookups from real starts are passed, and every other name is
 * decided by the case's rules (ENOENT when none matches).  Served
 * directories ("/d" and others) are minted by the controller and handed
 * to the child by inheritance.  The child runs as "tests" unless a case
 * says root.
 *
 * The file builds against the headers of the pre-change tree too: the
 * REALP reply is laid out here and sent with dq_reply(), and the new
 * constants have fallbacks.
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/elf_common.h>
#include <sys/ktrace.h>
#include <sys/linker.h>
#include <sys/mman.h>
#include <sys/module.h>
#include <sys/mount.h>
#include <sys/procdesc.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pthread.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <libdq.h>

#include "dqt.h"

/*
 * The library's REALP reply (dq_reply_resolve_realp) exists only with
 * the CF-K2 headers: realp_libdq_reply is built and registered only then.
 */
#ifdef DQ_RESOLVE_REALP
#define	HAVE_LIBDQ_REALP	1
#endif

/* The CF-K2 ABI, for a build against the pre-change headers. */
#ifndef DQ_RESOLVE_REALP
#define	DQ_RESOLVE_REALP	8
#endif
#ifndef DQ_RF_RESTRICTED_RESTART
#define	DQ_RF_RESTRICTED_RESTART 0x00040000
#endif
#ifndef DQ_QF_NODEADLINE
#define	DQ_QF_NODEADLINE	0x00000002
#endif

#define	RP_TC_HEAD_BODY(name, secs)					\
	ATF_TC_HEAD(name, tc)						\
	{								\
		atf_tc_set_md_var(tc, "require.user", "root");		\
		atf_tc_set_md_var(tc, "timeout", #secs);		\
	}
#define	RP_TC_CLEANUP(name)	ATF_TC_WITH_CLEANUP(name);		\
	RP_TC_HEAD_BODY(name, 300)

#define	LINUX_PROG	"dq_realp_linux"
#define	TESTS_USER	"tests"
/*
 * The real trees live on the root file system: a case mounts nullfs in
 * one, and a mount on the guests' tmpfs /tmp that the test unmounts sets
 * the order the shutdown unmount of /tmp reverses (WITNESS).
 */
#define	REAL_BASE	"/var/tmp/realp"
#define	MADE_FILE	"made"
#define	KTR_FILE	"ktrace.out"
#define	DEADLINE_OID	"kern.dq.default_deadline_ms"
/* The deadline the NODEADLINE case lowers kern.dq.default_deadline_ms to. */
#define	SHORT_DEADLINE_MS	1000

/* Linux openat2(2) resolve flags (include/uapi/linux/openat2.h). */
#define	LINUX_RESOLVE_NO_XDEV	0x01
#define	LINUX_RESOLVE_IN_ROOT	0x10
/* Linux errnos the helper exits with. */
#define	LINUX_EXDEV		18

#define	RP_NEV		512
#define	RP_RES		16
#define	RP_OBJS		16
#define	RP_RULES	8
#define	RP_MAPS		4
#define	RP_STR		256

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

static int
become(uid_t uid, gid_t gid)
{

	if (uid == 0)
		return (0);
	if (setgroups(1, &gid) != 0 || setgid(gid) != 0 || setuid(uid) != 0)
		return (-1);
	return (0);
}

/* Remember what the cleanup must undo: "d <dir>", "m <mount point>". */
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
	char lines[32][PATH_MAX + 4], cmd[2 * PATH_MAX + 64];
	FILE *f;
	int n;

	f = fopen(MADE_FILE, "r");
	if (f == NULL)
		return;
	for (n = 0; n < 32 && fgets(lines[n], sizeof(lines[n]), f) != NULL;
	    n++)
		lines[n][strcspn(lines[n], "\n")] = '\0';
	fclose(f);
	while (n-- > 0) {
		switch (lines[n][0]) {
		case 'm':
			(void)unmount(lines[n] + 2, MNT_FORCE);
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

/* A fresh directory REAL_BASE.XXXXXX, owned by uid, mode 0755. */
static void
real_dir(uid_t uid, gid_t gid, char *dir, size_t len)
{

	snprintf(dir, len, "%s.XXXXXX", REAL_BASE);
	ATF_REQUIRE_MSG(mkdtemp(dir) != NULL, "mkdtemp: %s", strerror(errno));
	made('d', dir);
	ATF_REQUIRE_EQ(0, chown(dir, uid, gid));
	ATF_REQUIRE_EQ(0, chmod(dir, 0755));
}

/* dir/sub (mkdir -p), owned by uid. */
static void
sub_dir(const char *dir, const char *sub, uid_t uid, gid_t gid, char *out,
    size_t len)
{
	char *p;

	snprintf(out, len, "%s/%s", dir, sub);
	for (p = out + strlen(dir) + 1; ; p++) {
		p = strchr(p, '/');
		if (p != NULL)
			*p = '\0';
		ATF_REQUIRE_MSG(mkdir(out, 0755) == 0 || errno == EEXIST,
		    "mkdir %s: %s", out, strerror(errno));
		ATF_REQUIRE_EQ(0, chown(out, uid, gid));
		if (p == NULL)
			break;
		*p = '/';
	}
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
copy_file(const char *src, const char *dst, uid_t uid, gid_t gid,
    mode_t mode)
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
	ATF_REQUIRE_EQ(0, fchown(out, uid, gid));
	ATF_REQUIRE_EQ(0, fchmod(out, mode));
	close(in);
	close(out);
}

static int
mount_null(const char *from, const char *on)
{
	struct iovec iov[6];

	iov[0].iov_base = __DECONST(char *, "fstype");
	iov[0].iov_len = sizeof("fstype");
	iov[1].iov_base = __DECONST(char *, "nullfs");
	iov[1].iov_len = sizeof("nullfs");
	iov[2].iov_base = __DECONST(char *, "fspath");
	iov[2].iov_len = sizeof("fspath");
	iov[3].iov_base = __DECONST(char *, on);
	iov[3].iov_len = strlen(on) + 1;
	iov[4].iov_base = __DECONST(char *, "target");
	iov[4].iov_len = sizeof("target");
	iov[5].iov_base = __DECONST(char *, from);
	iov[5].iov_len = strlen(from) + 1;
	return (nmount(iov, 6, 0));
}

static void
require_linux64(void)
{

	if (modfind("linux64elf") == -1 && kldfind("linux64.ko") == -1)
		atf_tc_fail("linux64 is not loaded: preload it "
		    "(linux64_load=\"YES\"; a late kldload is refused)");
}

/*
 * The identity of real presented as view (absolute, normalized): stat(2)
 * of real (a followed final link is never an answer), the file system
 * named "/" so that the mount-on name is a prefix of any view path.
 * Returns 0 or an errno; no ATF call (the controller thread uses it).
 */
static int
ident_of(struct dq_ident_file *id, const char *view, const char *real)
{
	struct statfs sfs;
	struct stat st;

	if (stat(real, &st) != 0 || statfs(real, &sfs) != 0)
		return (errno);
	if (dq_ident_from_stat(id, view, &st, &sfs, -1) != 0)
		return (errno);
	strlcpy(id->di_statfs.ds_mntonname, "/",
	    sizeof(id->di_statfs.ds_mntonname));
	return (0);
}

static void
present(struct dq_ident_file *id, const char *view, const char *real)
{
	int error;

	error = ident_of(id, view, real);
	ATF_REQUIRE_MSG(error == 0, "identity of %s as %s: %s", real, view,
	    strerror(error));
}

/*
 * A REALP reply (CF-K2): struct dq_resolve_reply, the presented
 * attributes (struct dq_resolve_attr), the real absolute path (struct
 * dq_resolve_target, padded to 8).  Built here, not by libdq, so that
 * the pre-change tree builds the test; there the kernel refuses the
 * kind (EINVAL), which is what the behaviour pins record.
 */
static int
realp_send(int q, uint64_t id, const struct dq_ident_file *ident,
    const char *real)
{
	struct dq_resolve_reply *rr;
	struct dq_resolve_attr *ra;
	struct dq_resolve_target *rt;
	size_t len, tlen;
	char *buf;
	int error, ret;

	tlen = strlen(real);
	len = sizeof(*rr) + sizeof(*ra) + roundup2(sizeof(*rt) + tlen + 1, 8);
	buf = calloc(1, len);
	if (buf == NULL)
		return (-1);
	rr = (struct dq_resolve_reply *)(void *)buf;
	ra = (struct dq_resolve_attr *)(void *)(rr + 1);
	rt = (struct dq_resolve_target *)(void *)(ra + 1);
	rr->drr_kind = DQ_RESOLVE_REALP;
	ra->dra_ident = *ident;
	rt->drt_len = (uint32_t)tlen;
	memcpy(rt->drt_target, real, tlen);
	ret = dq_reply(q, id, 0, buf, len);
	error = errno;
	free(buf);
	errno = error;
	return (ret);
}

/* Lexical normalization of an absolute path ("." and ".." folded). */
static void
norm_path(const char *in, char *out, size_t len)
{
	const char *p, *q;
	char *slash;
	size_t n, o;

	out[0] = '\0';
	o = 0;
	for (p = in; *p != '\0'; p = q) {
		while (*p == '/')
			p++;
		for (q = p; *q != '\0' && *q != '/'; q++)
			;
		n = q - p;
		if (n == 0 || (n == 1 && p[0] == '.'))
			continue;
		if (n == 2 && p[0] == '.' && p[1] == '.') {
			slash = strrchr(out, '/');
			if (slash != NULL) {
				*slash = '\0';
				o = slash - out;
			}
			continue;
		}
		if (o + 1 + n + 1 > len)
			break;
		out[o++] = '/';
		memcpy(out + o, p, n);
		o += n;
		out[o] = '\0';
	}
	if (o == 0)
		strlcpy(out, "/", len);
}

/* Is path at or under dir (component boundary)? */
static bool
under(const char *path, const char *dir)
{
	size_t n;

	if (strcmp(dir, "/") == 0)
		return (path[0] == '/');
	n = strlen(dir);
	return (strncmp(path, dir, n) == 0 &&
	    (path[n] == '/' || path[n] == '\0'));
}

/* ------------------------------------------------------- the SR setup --- */

struct rp_ev {
	uint32_t	op, rflags, start_kind, start2_kind, accept, mode;
	uint64_t	start, start2;
	char		path[RP_STR];
	char		path2[RP_STR];
	char		startpath[RP_STR];
	char		startpath2[RP_STR];
};

/* A served directory the controller minted. */
struct rp_obj {
	uint64_t	id;
	char		view[PATH_MAX];
	char		real[PATH_MAX];
	struct dq_ident_file ident;
};

enum rp_act {
	RA_REALP,		/* REALP: ident presented, real walked */
	RA_REAL,		/* REAL to real */
	RA_REAL_REFUSED,	/* try a bare REAL (pinned EINVAL), then ENOENT */
	RA_ERRNO,
	RA_HOLD,		/* keep the event; the case answers it */
	RA_FD,			/* a served file minted from ident */
};

struct rp_rule {
	uint64_t	start;		/* the start object; 0: any */
	uint32_t	need;		/* drs_rflags bits all present */
	char		path[PATH_MAX];
	enum rp_act	act;
	char		real[PATH_MAX];
	struct dq_ident_file ident;
	int		error;
};

/* "Lite" overlay mode (cp, mv): view prefixes mapped to real ones. */
struct rp_map {
	char		view[PATH_MAX];
	char		real[PATH_MAX];
};

struct sr {
	int		 q;
	int		 sroot;		/* the served root (controller's) */
	uint64_t	 rootid;
	struct dqt_server server;
	pthread_mutex_t	 mtx;
	pthread_cond_t	 cv;
	int		 nev;
	struct rp_ev	 ev[RP_NEV];
	int		 nobj;
	struct rp_obj	 obj[RP_OBJS];
	int		 nrule;
	struct rp_rule	 rule[RP_RULES];
	bool		 lite;
	int		 nmap;
	struct rp_map	 map[RP_MAPS];
	char		 served[PATH_MAX];	/* lite: opens of directories at
						   or under it are minted */
	char		 tmplfile[PATH_MAX];	/* lite: identities of names a */
	char		 tmpldir[PATH_MAX];	/* create makes */
	const char	*ktrfile;	/* trace the child's capability
					   failures there */
	bool		 via_libdq;	/* REALP replies through libdq */
	const struct dq_limits *realp_lim; /* REALP replies with this block */
	/* What the controller saw go wrong. */
	int		 reply_failures;
	int		 last_reply_errno;
	int		 realp_unoffered;	/* REALP not in drs_accept */
	uint32_t	 unoffered_accept;
	uint32_t	 unoffered_rflags;
	int		 realp_refused;		/* the REALP reply failed */
	int		 realp_errno;
	int		 real_tries;		/* RA_REAL_REFUSED */
	int		 real_refused;
	int		 real_errno;
	int		 nheld;
	uint64_t	 held_id;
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

/* An errno the event takes: want if allowed, else EACCES. */
static void
sr_reply_errno(struct sr *s, uint64_t id, const struct dq_resolve_body *rb,
    int want)
{
	int e;

	e = dq_resolve_errno_allowed_ev(rb, want) ? want : EACCES;
	sr_replied(s, dq_reply_resolve_errno(s->q, id, e));
}

/*
 * REALP if the event takes it, else (the pre-change kernel) the errno
 * fallback: either way the child goes on, and the refusal is recorded
 * for realp_check() rather than counted as a failed reply.
 */
static void
sr_reply_realp(struct sr *s, uint64_t id, const struct dq_resolve_body *rb,
    const struct dq_ident_file *ident, const char *real, int fallback)
{
	int rv;

	if (!dq_resolve_accepts(rb, DQ_RESOLVE_REALP)) {
		pthread_mutex_lock(&s->mtx);
		s->realp_unoffered++;
		s->unoffered_accept = rb->drs_accept;
		s->unoffered_rflags = rb->drs_rflags;
		pthread_mutex_unlock(&s->mtx);
		sr_reply_errno(s, id, rb, fallback);
		return;
	}
	if (s->realp_lim != NULL)
		rv = dq_reply_resolve_realp_limits(s->q, id, ident, real,
		    s->realp_lim);
	else
#ifdef HAVE_LIBDQ_REALP
	if (s->via_libdq)
		rv = dq_reply_resolve_realp(s->q, id, ident, real);
	else
#endif
		rv = realp_send(s->q, id, ident, real);
	if (rv != 0) {
		pthread_mutex_lock(&s->mtx);
		s->realp_refused++;
		s->realp_errno = errno;
		pthread_mutex_unlock(&s->mtx);
		sr_reply_errno(s, id, rb, fallback);
	}
}

static struct rp_obj *
obj_find(struct sr *s, uint64_t id)
{
	int i;

	for (i = 0; i < s->nobj; i++)
		if (s->obj[i].id == id)
			return (&s->obj[i]);
	return (NULL);
}

/* The SR rules every case shares. */
static void
sr_default(struct sr *s, uint64_t id, const struct dq_resolve_body *rb,
    const char *path)
{

	if (rb->drs_op == DQ_ROP_SOCKET || rb->drs_op == DQ_ROP_SOCKETPAIR ||
	    dq_resolve_accepts(rb, DQ_RESOLVE_PASS)) {
		sr_replied(s, dq_reply_resolve_pass(s->q, id));
		return;
	}
	if ((under(path, "/lib") || under(path, "/usr/lib") ||
	    under(path, "/libexec")) &&
	    dq_resolve_accepts(rb, DQ_RESOLVE_REAL)) {
		sr_replied(s, dq_reply_resolve_real(s->q, id, path));
		return;
	}
	sr_reply_errno(s, id, rb, ENOENT);
}

static bool
sr_rules(struct sr *s, uint64_t id, const struct dq_resolve_body *rb,
    const char *path)
{
	struct rp_rule *r;
	struct dq_policy pol;
	uint64_t oid;
	int i, n, rv;

	pthread_mutex_lock(&s->mtx);
	n = s->nrule;
	pthread_mutex_unlock(&s->mtx);
	for (i = 0; i < n; i++) {
		r = &s->rule[i];
		if ((r->start != 0 && r->start != rb->drs_start) ||
		    (rb->drs_rflags & r->need) != r->need ||
		    strcmp(r->path, path) != 0)
			continue;
		switch (r->act) {
		case RA_REALP:
			sr_reply_realp(s, id, rb, &r->ident, r->real,
			    r->error != 0 ? r->error : EACCES);
			break;
		case RA_REAL:
			if (dq_resolve_accepts(rb, DQ_RESOLVE_REAL))
				sr_replied(s, dq_reply_resolve_real(s->q, id,
				    r->real));
			else
				sr_reply_errno(s, id, rb, EACCES);
			break;
		case RA_REAL_REFUSED:
			rv = dq_reply_resolve_real(s->q, id, r->real);
			pthread_mutex_lock(&s->mtx);
			s->real_tries++;
			if (rv != 0) {
				s->real_refused++;
				s->real_errno = errno;
			}
			pthread_mutex_unlock(&s->mtx);
			if (rv != 0)
				sr_reply_errno(s, id, rb, ENOENT);
			break;
		case RA_ERRNO:
			sr_reply_errno(s, id, rb, r->error);
			break;
		case RA_FD:
			dq_policy_default(&pol);
			sr_replied(s, dq_reply_resolve_fd(s->q, id,
			    DQ_KIND_FILE, 0, &r->ident, &pol, &oid, NULL));
			break;
		case RA_HOLD:
			pthread_mutex_lock(&s->mtx);
			s->held_id = id;
			s->nheld++;
			pthread_cond_broadcast(&s->cv);
			pthread_mutex_unlock(&s->mtx);
			break;
		}
		return (true);
	}
	return (false);
}

/* Lite: the real name of a view path (prefix maps, else the same). */
static void
lite_real(struct sr *s, const char *view, char *real, size_t len)
{
	size_t n;
	int i;

	for (i = 0; i < s->nmap; i++) {
		if (!under(view, s->map[i].view))
			continue;
		n = strlen(s->map[i].view);
		snprintf(real, len, "%s%s", s->map[i].real, view + n);
		return;
	}
	strlcpy(real, view, len);
}

/* Does the lookup make the name (so a missing name is not ENOENT)? */
static bool
lite_creates(const struct dq_resolve_body *rb)
{

	switch (rb->drs_op) {
	case DQ_ROP_OPEN:
		return ((rb->drs_mode & O_CREAT) != 0);
	case DQ_ROP_MKDIR:
	case DQ_ROP_SYMLINK:
	case DQ_ROP_MKNOD:
	case DQ_ROP_MKFIFO:
		return (true);
	default:
		return (false);
	}
}

/*
 * Lite: a pass-through view for cp(1) and mv(1).  Names map to real ones
 * by s->map (others to themselves); an O_DIRECTORY open of a directory at
 * or under s->served is answered with a served directory minted from it,
 * so that cp's later *at() calls start there; from there an
 * unrestricted lookup is REAL and a restricted one REALP; a rename is
 * EXDEV (mv then runs cp -PRp and rm -rf).
 */
static bool
lite_decide(struct sr *s, uint64_t id, const struct dq_resolve_body *rb,
    const char *path)
{
	struct dq_ident_file *ident;
	struct dq_policy pol;
	struct rp_obj *o;
	struct stat st;
	char joined[2 * PATH_MAX], view[PATH_MAX], real[PATH_MAX];
	const char *tmpl;
	uint64_t oid;
	bool exists;
	int error;

	if (rb->drs_start_kind != DQ_START_SERVED)
		return (false);
	if (rb->drs_op == DQ_ROP_RENAME) {
		sr_reply_errno(s, id, rb, EXDEV);
		return (true);
	}
	pthread_mutex_lock(&s->mtx);
	o = obj_find(s, rb->drs_start);
	pthread_mutex_unlock(&s->mtx);
	if (o == NULL) {
		sr_reply_errno(s, id, rb, EIO);
		return (true);
	}
	if (path[0] == '/')
		strlcpy(joined, path, sizeof(joined));
	else
		snprintf(joined, sizeof(joined), "%s/%s", o->view, path);
	norm_path(joined, view, sizeof(view));
	lite_real(s, view, real, sizeof(real));
	exists = lstat(real, &st) == 0;
	ident = malloc(sizeof(*ident));
	if (ident == NULL) {
		sr_reply_errno(s, id, rb, EIO);
		return (true);
	}
	if (rb->drs_op == DQ_ROP_OPEN && (rb->drs_mode & O_DIRECTORY) != 0 &&
	    exists && S_ISDIR(st.st_mode) && under(view, s->served) &&
	    dq_resolve_accepts(rb, DQ_RESOLVE_FD) &&
	    ident_of(ident, view, real) == 0 && s->nobj < RP_OBJS) {
		dq_policy_default_dir(&pol);
		if (dq_reply_resolve_fd(s->q, id, DQ_KIND_DIR, 0, ident, &pol,
		    &oid, NULL) != 0) {
			sr_replied(s, -1);
			sr_reply_errno(s, id, rb, EIO);
		} else {
			pthread_mutex_lock(&s->mtx);
			o = &s->obj[s->nobj++];
			o->id = oid;
			strlcpy(o->view, view, sizeof(o->view));
			strlcpy(o->real, real, sizeof(o->real));
			o->ident = *ident;
			pthread_mutex_unlock(&s->mtx);
		}
	} else if (dq_resolve_accepts(rb, DQ_RESOLVE_REAL)) {
		sr_replied(s, dq_reply_resolve_real(s->q, id, real));
	} else if (!exists && !lite_creates(rb)) {
		sr_reply_errno(s, id, rb, ENOENT);
	} else {
		/*
		 * A name the lookup creates is presented with a template's
		 * attributes: the kernel only checks the view path (D165)
		 * and walks the real one.
		 */
		tmpl = exists ? real : rb->drs_op == DQ_ROP_MKDIR ?
		    s->tmpldir : s->tmplfile;
		error = ident_of(ident, view, tmpl);
		if (error != 0)
			sr_reply_errno(s, id, rb, error);
		else
			sr_reply_realp(s, id, rb, ident, real, EACCES);
	}
	free(ident);
	return (true);
}

/*
 * Lite: an attribute change of a served directory (cp -p on the
 * directories it made) applied to its real directory, by the controller
 * (root): the kernel has made the requester's own permission checks on
 * the presented identity (dq_setattr_check).  The identity GETATTR
 * answers is then read again.
 */
static int
lite_setattr(struct sr *s, struct rp_obj *o, const struct dq_setattr_body *sb)
{
	struct dq_ident_file *ident;
	struct timespec ts[2];
	int error;

	if (o->real[0] == '\0')
		return (EPERM);
	if ((sb->dsa_mask & DQ_SETATTR_SIZE) != 0)
		return (EISDIR);
	if ((sb->dsa_mask & (DQ_SETATTR_UID | DQ_SETATTR_GID)) != 0 &&
	    chown(o->real, (sb->dsa_mask & DQ_SETATTR_UID) != 0 ?
	    sb->dsa_uid : (uid_t)-1, (sb->dsa_mask & DQ_SETATTR_GID) != 0 ?
	    sb->dsa_gid : (gid_t)-1) != 0)
		return (errno);
	if ((sb->dsa_mask & DQ_SETATTR_MODE) != 0 &&
	    chmod(o->real, sb->dsa_mode) != 0)
		return (errno);
	if ((sb->dsa_mask & DQ_SETATTR_FLAGS) != 0 &&
	    chflags(o->real, sb->dsa_flags) != 0)
		return (errno);
	if ((sb->dsa_mask & (DQ_SETATTR_ATIME | DQ_SETATTR_MTIME)) != 0) {
		ts[0].tv_sec = sb->dsa_atime.tv_sec;
		ts[0].tv_nsec = (sb->dsa_mask & DQ_SETATTR_ATIME) != 0 ?
		    sb->dsa_atime.tv_nsec : UTIME_OMIT;
		ts[1].tv_sec = sb->dsa_mtime.tv_sec;
		ts[1].tv_nsec = (sb->dsa_mask & DQ_SETATTR_MTIME) != 0 ?
		    sb->dsa_mtime.tv_nsec : UTIME_OMIT;
		if (utimensat(AT_FDCWD, o->real, ts, 0) != 0)
			return (errno);
	}
	ident = malloc(sizeof(*ident));
	if (ident == NULL)
		return (ENOMEM);
	error = ident_of(ident, o->view, o->real);
	if (error == 0) {
		pthread_mutex_lock(&s->mtx);
		o->ident = *ident;
		pthread_mutex_unlock(&s->mtx);
	}
	free(ident);
	return (error);
}

static int
sr_handler(int q, const struct dq_event *ev, const void *body,
    size_t bodylen, void *arg)
{
	const struct dq_resolve_body *rb;
	const struct dq_setattr_body *sb;
	const char *path, *path2, *sp, *sp2;
	struct sr *s = arg;
	struct rp_ev *e;
	struct rp_obj *o;
	bool done;

	(void)body;
	(void)bodylen;
	switch (ev->de_op) {
	case DQ_OP_RESOLVE:
		if (dq_event_resolve_ext(ev, &rb, &path, &path2, &sp, &sp2,
		    NULL) != 0) {
			sr_replied(s, -1);
			break;
		}
		pthread_mutex_lock(&s->mtx);
		if (s->nev < RP_NEV) {
			e = &s->ev[s->nev++];
			e->op = rb->drs_op;
			e->rflags = rb->drs_rflags;
			e->start_kind = rb->drs_start_kind;
			e->start2_kind = rb->drs_start2_kind;
			e->accept = rb->drs_accept;
			e->mode = rb->drs_mode;
			e->start = rb->drs_start;
			e->start2 = rb->drs_start2;
			strlcpy(e->path, path, sizeof(e->path));
			strlcpy(e->path2, path2 != NULL ? path2 : "",
			    sizeof(e->path2));
			strlcpy(e->startpath, sp != NULL ? sp : "",
			    sizeof(e->startpath));
			strlcpy(e->startpath2, sp2 != NULL ? sp2 : "",
			    sizeof(e->startpath2));
		}
		pthread_cond_broadcast(&s->cv);
		pthread_mutex_unlock(&s->mtx);
		done = sr_rules(s, ev->de_id, rb, path);
		if (!done && s->lite)
			done = lite_decide(s, ev->de_id, rb, path);
		if (!done)
			sr_default(s, ev->de_id, rb, path);
		break;
	case DQ_OP_GETATTR:
		pthread_mutex_lock(&s->mtx);
		o = obj_find(s, ev->de_object);
		pthread_mutex_unlock(&s->mtx);
		if (o != NULL)
			sr_replied(s, dq_reply(q, ev->de_id, 0, &o->ident,
			    sizeof(o->ident)));
		else
			sr_replied(s, dq_reply(q, ev->de_id, EIO, NULL, 0));
		break;
	case DQ_OP_READDIR:
		sr_replied(s, dq_reply_readdir(q, ev->de_id, 0, 1, NULL, 0));
		break;
	case DQ_OP_SETATTR:
		pthread_mutex_lock(&s->mtx);
		o = obj_find(s, ev->de_object);
		pthread_mutex_unlock(&s->mtx);
		if (s->lite && o != NULL && dq_event_setattr(ev, &sb) == 0)
			sr_replied(s, dq_reply(q, ev->de_id,
			    lite_setattr(s, o, sb), NULL, 0));
		else
			sr_replied(s, dq_reply(q, ev->de_id, EPERM, NULL, 0));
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

/* Register a served directory the controller minted with dq_mint_dir. */
static void
sr_obj_add(struct sr *s, uint64_t id, const char *view, const char *real,
    const struct dq_ident_file *ident)
{
	struct rp_obj *o;

	pthread_mutex_lock(&s->mtx);
	ATF_REQUIRE(s->nobj < RP_OBJS);
	o = &s->obj[s->nobj++];
	o->id = id;
	strlcpy(o->view, view, sizeof(o->view));
	strlcpy(o->real, real != NULL ? real : "", sizeof(o->real));
	o->ident = *ident;
	pthread_mutex_unlock(&s->mtx);
}

/* The served root: S in the work directory, presented as "/". */
static void
sr_start(struct sr *s)
{
	struct dq_ident_file ident;
	struct dq_policy pol;

	memset(s, 0, sizeof(*s));
	pthread_mutex_init(&s->mtx, NULL);
	pthread_cond_init(&s->cv, NULL);
	ATF_REQUIRE(mkdir("S", 0755) == 0 || errno == EEXIST);
	present(&ident, "/", "S");
	s->q = dqt_open_queue();
	dq_policy_default_dir(&pol);
	ATF_REQUIRE_MSG(dq_mint_dir(s->q, &ident, &pol, &s->rootid,
	    &s->sroot, NULL) == 0, "dq_mint_dir /: %s", strerror(errno));
	sr_obj_add(s, s->rootid, "/", NULL, &ident);
	dqt_server_start(&s->server, s->q, sr_handler, s);
}

/*
 * A served directory presented as view, minted from the real directory
 * real; returns the controller's descriptor (inherited by the child) and
 * the object id.
 */
static int
sr_dir(struct sr *s, const char *view, const char *real, uint64_t *idp)
{
	struct dq_ident_file ident;
	struct dq_policy pol;
	uint64_t id;
	int fd;

	present(&ident, view, real);
	dq_policy_default_dir(&pol);
	ATF_REQUIRE_MSG(dq_mint_dir(s->q, &ident, &pol, &id, &fd, NULL) == 0,
	    "dq_mint_dir %s: %s", view, strerror(errno));
	sr_obj_add(s, id, view, real, &ident);
	if (idp != NULL)
		*idp = id;
	return (fd);
}

/*
 * Publish a rule: it is complete before the controller thread can see it
 * (sr_rules takes the count under the lock).
 */
static void
rule_add(struct sr *s, uint64_t start, uint32_t need, const char *path,
    enum rp_act act, const char *real, int error,
    const struct dq_ident_file *ident)
{
	struct rp_rule *r;

	pthread_mutex_lock(&s->mtx);
	ATF_REQUIRE(s->nrule < RP_RULES);
	r = &s->rule[s->nrule];
	memset(r, 0, sizeof(*r));
	r->start = start;
	r->need = need;
	strlcpy(r->path, path, sizeof(r->path));
	r->act = act;
	if (real != NULL)
		strlcpy(r->real, real, sizeof(r->real));
	r->error = error;
	if (ident != NULL)
		r->ident = *ident;
	s->nrule++;
	pthread_mutex_unlock(&s->mtx);
}

/*
 * REALP for (start, path): view presented with the attributes of
 * identsrc (normally real itself), real walked.
 */
static void
rule_realp(struct sr *s, uint64_t start, const char *path, const char *view,
    const char *real, const char *identsrc)
{
	struct dq_ident_file ident;

	present(&ident, view, identsrc != NULL ? identsrc : real);
	rule_add(s, start, 0, path, RA_REALP, real, 0, &ident);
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

/* The REALP answers the case needs were offered and taken. */
static void
realp_check(struct sr *s)
{

	ATF_CHECK_MSG(s->realp_unoffered == 0, "REALP not offered: %d "
	    "event(s), the last with drs_accept %#x (rflags %#x)",
	    s->realp_unoffered, s->unoffered_accept, s->unoffered_rflags);
	ATF_CHECK_MSG(s->realp_refused == 0, "dq_reply REALP: %d refused, "
	    "the last with %s", s->realp_refused, strerror(s->realp_errno));
}

/* The index of the first event of op (0: any) on path, or -1. */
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

static void
sr_ev_at(struct sr *s, int i, struct rp_ev *e)
{

	pthread_mutex_lock(&s->mtx);
	*e = s->ev[i];
	pthread_mutex_unlock(&s->mtx);
}

/* Wait until the controller holds n events (RA_HOLD); the event itself. */
static uint64_t
sr_wait_held(struct sr *s, int n)
{
	uint64_t id;

	pthread_mutex_lock(&s->mtx);
	while (s->nheld < n)
		pthread_cond_wait(&s->cv, &s->mtx);
	id = s->held_id;
	pthread_mutex_unlock(&s->mtx);
	return (id);
}

/* A requester body: fills res[0..RP_RES-1] (errnos and values). */
typedef void (*sr_child_t)(void *arg, int *res);

struct rp_child {
	pid_t		pid;
	int		pd;
	int		go;
	int		back;
};

/*
 * fn in a pdfork child that drops to uid/gid and is attached to s's
 * queue with the served root as root and working directory; the
 * controller's served directories stay open in it (inheritance).  When
 * s->ktrfile is set, the child's capability failures are traced there
 * (ktrace -t p) from before it runs fn.  Only the child holds the write
 * ends of the pipes, so its death is an EOF here at once.
 */
static void
sr_spawn(struct sr *s, uid_t uid, gid_t gid, sr_child_t fn, void *arg,
    struct rp_child *c)
{
	int ready[2], go[2], back[2], res[RP_RES], fd;
	char ch;

	ATF_REQUIRE(pipe(ready) == 0 && pipe(go) == 0 && pipe(back) == 0);
	c->pid = pdfork(&c->pd, 0);
	ATF_REQUIRE(c->pid >= 0);
	if (c->pid == 0) {
		close(s->q);
		close(s->sroot);
		close(ready[0]);
		close(go[1]);
		close(back[0]);
		if (become(uid, gid) != 0)
			_exit(1);
		(void)write(ready[1], "r", 1);
		if (read(go[0], &ch, 1) != 1)
			_exit(DQT_EXIT_NOGO);
		memset(res, 0, sizeof(res));
		fn(arg, res);
		_exit(write(back[1], res, sizeof(res)) == (ssize_t)sizeof(res) ?
		    0 : DQT_EXIT_NORESULT);
	}
	close(ready[1]);
	close(go[0]);
	close(back[1]);
	ATF_REQUIRE_MSG(read(ready[0], &ch, 1) == 1, "the child died before "
	    "attaching");
	close(ready[0]);
	ATF_REQUIRE_MSG(dq_attach_starts(s->q, c->pd, s->sroot, s->sroot) == 0,
	    "attach: %s", strerror(errno));
	if (s->ktrfile != NULL) {
		fd = open(s->ktrfile, O_CREAT | O_TRUNC | O_WRONLY, 0600);
		ATF_REQUIRE(fd >= 0);
		close(fd);
		ATF_REQUIRE_MSG(ktrace(s->ktrfile, KTROP_SET, KTRFAC_CAPFAIL,
		    c->pid) == 0, "ktrace: %s", strerror(errno));
	}
	c->go = go[1];
	c->back = back[0];
	ATF_REQUIRE_EQ(1, write(c->go, "g", 1));
}

/* Collect the child: its results (zeros if it sent none) and status. */
static int
sr_collect(struct rp_child *c, int *res)
{
	size_t got;
	int status;

	got = dqt_read_full(c->back, res, sizeof(int) * RP_RES);
	ATF_REQUIRE_EQ(c->pid, waitpid(c->pid, &status, 0));
	if (got != sizeof(int) * RP_RES)
		memset(res, 0, sizeof(int) * RP_RES);
	close(c->go);
	close(c->back);
	close(c->pd);
	return (status);
}

static void
sr_run_ok(struct sr *s, uid_t uid, gid_t gid, sr_child_t fn, void *arg,
    int *res)
{
	struct rp_child c;
	char buf[64];
	int status;

	sr_spawn(s, uid, gid, fn, arg, &c);
	status = sr_collect(&c, res);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child: %s", dqt_status_str(status, buf, sizeof(buf)));
}

/*
 * Exec path with argv in an attached child of uid/gid under the served
 * root, its standard output and error in out.  dfd (if not -1) is the
 * child's descriptor 3; req (if not NULL) is readable on its descriptor
 * 4 (the Linux helper's request).  Returns the wait status.
 */
static int
sr_execv(struct sr *s, uid_t uid, gid_t gid, const char *path,
    char *const argv[], int dfd, const void *req, size_t reqlen, char *out,
    size_t outlen)
{
	int ready[2], go[2], o[2], rq[2], pd, status;
	size_t len;
	ssize_t n;
	pid_t pid;
	char ch;

	ATF_REQUIRE(pipe(ready) == 0 && pipe(go) == 0 && pipe(o) == 0 &&
	    pipe(rq) == 0);
	if (req != NULL)
		ATF_REQUIRE_EQ((ssize_t)reqlen, write(rq[1], req, reqlen));
	close(rq[1]);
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
		if (read(go[0], &ch, 1) != 1)
			_exit(DQT_EXIT_NOGO);
		if (dup2(o[1], STDOUT_FILENO) == -1 ||
		    dup2(o[1], STDERR_FILENO) == -1)
			_exit(125);
		if (dfd != -1 && (dup2(dfd, 3) == -1 ||
		    fcntl(3, F_SETFD, 0) == -1))
			_exit(125);
		if (dup2(rq[0], 4) == -1 || fcntl(4, F_SETFD, 0) == -1)
			_exit(125);
		execve(path, argv, NULL);
		dprintf(STDOUT_FILENO, "execve %s: %d\n", path, errno);
		_exit(127);
	}
	close(ready[1]);
	close(go[0]);
	close(o[1]);
	close(rq[0]);
	ATF_REQUIRE_MSG(read(ready[0], &ch, 1) == 1, "the child died before "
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

/*
 * Run the Linux helper (dq_realp_linux, copied to <real>/l and answered
 * REAL as "/l") with the served directory dfd as its descriptor 3:
 * openat2(3, path, RESOLVE_* resolve).  Returns its exit status (the
 * Linux errno, or 0).
 */
static int
run_linux(const atf_tc_t *tc, struct sr *s, const char *real, uid_t uid,
    gid_t gid, int dfd, const char *path, uint64_t resolve)
{
	char l[PATH_MAX], src[PATH_MAX], req[1024], out[256], buf[64];
	char *argv[2];
	size_t plen;
	int status;

	snprintf(src, sizeof(src), "%s/%s",
	    atf_tc_get_config_var(tc, "srcdir"), LINUX_PROG);
	ATF_REQUIRE_MSG(access(src, X_OK) == 0, "%s: %s", src,
	    strerror(errno));
	snprintf(l, sizeof(l), "%s/l", real);
	copy_file(src, l, uid, gid, 0755);
	rule_add(s, 0, 0, "/l", RA_REAL, l, 0, NULL);
	plen = strlen(path) + 1;
	ATF_REQUIRE(8 + plen <= sizeof(req));
	memcpy(req, &resolve, 8);
	memcpy(req + 8, path, plen);
	argv[0] = __DECONST(char *, "l");
	argv[1] = NULL;
	status = sr_execv(s, uid, gid, "/l", argv, dfd, req, 8 + plen, out,
	    sizeof(out));
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) != 120 &&
	    WEXITSTATUS(status) < 125, "the Linux helper: %s (%s)",
	    dqt_status_str(status, buf, sizeof(buf)), out);
	return (WEXITSTATUS(status));
}

/* The "restricted VFS lookup" records of a ktrace file (kdump -t p). */
static int
capfail_records(const char *file, const char *want, int *matching)
{
	char cmd[PATH_MAX + 32], line[1024];
	FILE *p;
	int n;

	snprintf(cmd, sizeof(cmd), "kdump -f '%s' -t p", file);
	p = popen(cmd, "r");
	ATF_REQUIRE(p != NULL);
	n = 0;
	*matching = 0;
	while (fgets(line, sizeof(line), p) != NULL) {
		if (strstr(line, "restricted VFS lookup") == NULL)
			continue;
		n++;
		if (want != NULL && strstr(line, want) != NULL)
			(*matching)++;
	}
	ATF_REQUIRE_EQ(0, pclose(p));
	return (n);
}

/* ----------------------------------------------------- the child bodies --- */

#define	H_CAPENTER	0x0001	/* cap_enter() first */
#define	H_BENEATHFD	0x0002	/* fcntl(d, F_SETFD, FD_RESOLVE_BENEATH) */
#define	H_LIMIT		0x0004	/* cap_rights_limit(d, READ|LOOKUP|FSTAT) */
#define	H_READ		0x0008	/* read, compare with the expected bytes */
#define	H_MMAPX		0x0010	/* mmap(PROT_READ | PROT_EXEC) */
#define	H_FEXEC		0x0020	/* fexecve the result as "echo" */
#define	H_WRITE		0x0040	/* write(2) on the result */
#define	H_STAT		0x0080	/* fstatat and faccessat first, then fstat */
#define	H_STATES	0x0100	/* res[14]: rights READ|FSTAT only; res[15]:
				   the states, xfer | cloexec << 8 | clofork << 16 */

struct op_arg {
	int		 d;
	const char	*name;
	uint32_t	 how;
	const char	*expect;	/* H_READ: the first bytes */
};

/*
 * res: [0] open, [1] read matched, [2] mmap, [3] rights equal to d's,
 * [4] write, [5] FD_RESOLVE_BENEATH on the result, [6] fexecve output
 * matched, [7] cap_enter, [8] cap_rights_limit/F_SETFD, [9] fstatat,
 * [10] faccessat, [11] fstat, [12] dev and ino of fstatat equal fstat's,
 * [13] fexecve child status.
 */
static void
c_open(void *arg, int *res)
{
	static char *const av[] = { __DECONST(char *, "echo"),
	    __DECONST(char *, "realp-exec"), NULL };
	static char *const ev[] = { NULL };
	struct op_arg *a = arg;
	cap_rights_t rd, rf, lim;
	struct stat st1, st2;
	char buf[64];
	ssize_t n;
	void *p;
	int fd, o[2], status;
	pid_t pid;

	if ((a->how & H_LIMIT) != 0) {
		cap_rights_init(&lim, CAP_READ, CAP_LOOKUP, CAP_FSTAT);
		res[8] = DQT_ERRNO_OF(cap_rights_limit(a->d, &lim));
	}
	if ((a->how & H_BENEATHFD) != 0)
		res[8] = DQT_ERRNO_OF(fcntl(a->d, F_SETFD, FD_RESOLVE_BENEATH));
	if ((a->how & H_CAPENTER) != 0)
		res[7] = DQT_ERRNO_OF(cap_enter());
	if ((a->how & H_STAT) != 0) {
		res[9] = DQT_ERRNO_OF(fstatat(a->d, a->name, &st1, 0));
		res[10] = DQT_ERRNO_OF(faccessat(a->d, a->name, R_OK, 0));
	}
	fd = openat(a->d, a->name, O_RDONLY);
	res[0] = DQT_ERRNO_OF(fd);
	if (fd < 0)
		return;
	if (cap_rights_get(a->d, &rd) == 0 && cap_rights_get(fd, &rf) == 0)
		res[3] = cap_rights_contains(&rd, &rf) &&
		    cap_rights_contains(&rf, &rd);
	res[5] = (fcntl(fd, F_GETFD) & FD_RESOLVE_BENEATH) != 0;
	if ((a->how & H_STATES) != 0) {
		cap_rights_t want;
		int x, e, f;

		cap_rights_init(&want, CAP_READ, CAP_FSTAT);
		res[14] = cap_rights_get(fd, &rf) == 0 &&
		    cap_rights_contains(&rf, &want) &&
		    cap_rights_contains(&want, &rf);
		if (cap_xfer_get(fd, &x) == 0 && cap_cloexec_get(fd, &e) == 0 &&
		    cap_clofork_get(fd, &f) == 0)
			res[15] = x | e << 8 | f << 16;
		else
			res[15] = -1;
	}
	if ((a->how & H_STAT) != 0) {
		res[11] = DQT_ERRNO_OF(fstat(fd, &st2));
		res[12] = res[9] == 0 && res[11] == 0 &&
		    st1.st_dev == st2.st_dev && st1.st_ino == st2.st_ino;
	}
	if ((a->how & H_READ) != 0) {
		n = read(fd, buf, sizeof(buf));
		res[1] = n >= (ssize_t)strlen(a->expect) &&
		    memcmp(buf, a->expect, strlen(a->expect)) == 0;
	}
	if ((a->how & H_MMAPX) != 0) {
		p = mmap(NULL, getpagesize(), PROT_READ | PROT_EXEC,
		    MAP_PRIVATE, fd, 0);
		res[2] = p == MAP_FAILED ? errno : 0;
		if (p != MAP_FAILED)
			munmap(p, getpagesize());
	}
	if ((a->how & H_WRITE) != 0)
		res[4] = DQT_ERRNO_OF(write(fd, "x", 1));
	if ((a->how & H_FEXEC) != 0 && pipe(o) == 0) {
		pid = fork();
		if (pid == 0) {
			close(o[0]);
			if (dup2(o[1], STDOUT_FILENO) == -1)
				_exit(125);
			fexecve(fd, av, ev);
			_exit(127);
		}
		close(o[1]);
		n = 0;
		if (pid > 0) {
			n = read(o[0], buf, sizeof(buf) - 1);
			if (waitpid(pid, &status, 0) == pid)
				res[13] = status;
		}
		res[6] = n == (ssize_t)strlen("realp-exec\n") &&
		    memcmp(buf, "realp-exec\n", (size_t)n) == 0;
		close(o[0]);
	}
	close(fd);
}

/*
 * The fixture most cases share: R (the real tree, owned by tests) with
 * R/d (served as "/d", descriptor d) holding a/f ("lower\n"), and R/e/x
 * outside d.
 */
struct fix {
	struct sr	 s;
	char		 real[PATH_MAX];
	char		 dreal[PATH_MAX];
	char		 f[PATH_MAX];		/* R/d/a/f */
	char		 ex[PATH_MAX];		/* R/e/x */
	int		 d;
	uint64_t	 did;
	struct dq_ident_file dident;	/* d's presented identity */
	uid_t		 uid;
	gid_t		 gid;
};

static void
fix_start(struct fix *x)
{
	char dir[PATH_MAX];

	tests_user(&x->uid, &x->gid);
	sr_start(&x->s);
	real_dir(x->uid, x->gid, x->real, sizeof(x->real));
	sub_dir(x->real, "d/a", x->uid, x->gid, dir, sizeof(dir));
	snprintf(x->dreal, sizeof(x->dreal), "%s/d", x->real);
	snprintf(x->f, sizeof(x->f), "%s/f", dir);
	write_file(x->f, "lower\n", x->uid, x->gid, 0644);
	sub_dir(x->real, "e", x->uid, x->gid, dir, sizeof(dir));
	snprintf(x->ex, sizeof(x->ex), "%s/x", dir);
	write_file(x->ex, "outside\n", x->uid, x->gid, 0644);
	x->d = sr_dir(&x->s, "/d", x->dreal, &x->did);
	pthread_mutex_lock(&x->s.mtx);
	x->dident = obj_find(&x->s, x->did)->ident;
	pthread_mutex_unlock(&x->s.mtx);
}

static void
fix_stop(struct fix *x)
{

	close(x->d);
	sr_stop(&x->s);
}

/* -------------------------------------------------- regression pins --- */

static void
c_ambient(void *arg, int *res)
{
	int d = *(int *)arg;

	res[7] = DQT_ERRNO_OF(cap_enter());
	res[0] = DQT_ERRNO_OF(open("/x", O_RDONLY));
	res[1] = DQT_ERRNO_OF(openat(AT_FDCWD, "x", O_RDONLY));
	res[2] = DQT_ERRNO_OF(openat(d, "/x", O_RDONLY));
}

/*
 * Pin (passes on dev and after): capability mode refuses ambient and
 * absolute lookups before dq is consulted; nothing is posted.
 */
RP_TC_CLEANUP(capmode_ambient_no_event);
ATF_TC_BODY(capmode_ambient_no_event, tc)
{
	struct dq_stats2 before, after;
	struct fix x;
	int res[RP_RES];

	fix_start(&x);
	ATF_REQUIRE_EQ(0, dq_get_stats2(x.s.q, &before));
	sr_run_ok(&x.s, x.uid, x.gid, c_ambient, &x.d, res);
	ATF_REQUIRE_EQ(0, dq_get_stats2(x.s.q, &after));
	DQT_CHECK_ERRNO(0, res[7], "cap_enter");
	DQT_CHECK_ERRNO(ECAPMODE, res[0], "open(\"/x\")");
	DQT_CHECK_ERRNO(ECAPMODE, res[1], "openat(AT_FDCWD, \"x\")");
	DQT_CHECK_ERRNO(ENOTCAPABLE, res[2], "openat(d, \"/x\")");
	ATF_CHECK_EQ_MSG(before.ds2_resolves, after.ds2_resolves,
	    "%ju RESOLVE events posted", (uintmax_t)(after.ds2_resolves -
	    before.ds2_resolves));
	ATF_CHECK_EQ_MSG(0, x.s.nev, "%d events recorded", x.s.nev);
	fix_stop(&x);
}
ATF_TC_CLEANUP(capmode_ambient_no_event, tc)
{

	made_undo();
}

/*
 * Pin (passes on dev and after, TK2-4): a bare REAL answer to a
 * restricted lookup from a served start is refused with EINVAL to the
 * controller (it has no presented path to check); the child gets the
 * controller's fallback.  REAL is not in drs_accept.
 */
RP_TC_CLEANUP(restricted_bare_real_refused);
ATF_TC_BODY(restricted_bare_real_refused, tc)
{
	struct op_arg a;
	struct rp_ev e;
	struct fix x;
	int i, res[RP_RES];

	fix_start(&x);
	rule_add(&x.s, x.did, 0, "a/f", RA_REAL_REFUSED, x.f, 0, NULL);
	a = (struct op_arg){ .d = x.d, .name = "a/f", .how = H_CAPENTER };
	sr_run_ok(&x.s, x.uid, x.gid, c_open, &a, res);
	DQT_CHECK_ERRNO(ENOENT, res[0], "capability-mode openat(d, a/f)");
	ATF_CHECK_EQ(1, x.s.real_tries);
	ATF_CHECK_EQ_MSG(1, x.s.real_refused, "the bare REAL was taken");
	ATF_CHECK_EQ_MSG(EINVAL, x.s.real_errno, "REAL refused with %s",
	    strerror(x.s.real_errno));
	i = sr_find(&x.s, DQ_ROP_OPEN, "a/f", 0);
	ATF_REQUIRE_MSG(i >= 0, "no OPEN event for a/f");
	sr_ev_at(&x.s, i, &e);
	ATF_CHECK_MSG((e.rflags & DQ_RF_STRICTREL) != 0, "rflags %#x",
	    e.rflags);
	ATF_CHECK_MSG((e.accept & (DQ_RACCEPT(DQ_RESOLVE_REAL) |
	    DQ_RACCEPT(DQ_RESOLVE_PASS))) == 0, "drs_accept %#x", e.accept);
	fix_stop(&x);
}
ATF_TC_CLEANUP(restricted_bare_real_refused, tc)
{

	made_undo();
}

/*
 * Pin (passes on dev and after, TK2-6): an unrestricted lookup from a
 * served start is offered REAL and not REALP, and REAL works as before.
 */
RP_TC_CLEANUP(unrestricted_real_offered);
ATF_TC_BODY(unrestricted_real_offered, tc)
{
	struct op_arg a;
	struct rp_ev e;
	struct fix x;
	int i, res[RP_RES];

	fix_start(&x);
	rule_add(&x.s, x.did, 0, "a/f", RA_REAL, x.f, 0, NULL);
	a = (struct op_arg){ .d = x.d, .name = "a/f", .how = H_READ,
	    .expect = "lower\n" };
	sr_run_ok(&x.s, x.uid, x.gid, c_open, &a, res);
	DQT_CHECK_ERRNO(0, res[0], "openat(d, a/f) answered REAL");
	ATF_CHECK_MSG(res[1], "the content is not the real file's");
	i = sr_find(&x.s, DQ_ROP_OPEN, "a/f", 0);
	ATF_REQUIRE_MSG(i >= 0, "no OPEN event for a/f");
	sr_ev_at(&x.s, i, &e);
	ATF_CHECK_MSG((e.accept & DQ_RACCEPT(DQ_RESOLVE_REAL)) != 0,
	    "REAL not offered: drs_accept %#x", e.accept);
	ATF_CHECK_MSG((e.accept & DQ_RACCEPT(DQ_RESOLVE_REALP)) == 0,
	    "REALP offered to an unrestricted lookup: drs_accept %#x",
	    e.accept);
	fix_stop(&x);
}
ATF_TC_CLEANUP(unrestricted_real_offered, tc)
{

	made_undo();
}

/* ---------------------------------------------- REALP behaviour pins --- */

/*
 * R5-M2 (a): an O_RESOLVE_BENEATH lookup (d marked FD_RESOLVE_BENEATH)
 * answered REALP succeeds and the descriptor inherits
 * FD_RESOLVE_BENEATH, as a real openat from such a descriptor does
 * (NIRES_BENEATH).  Dev: REALP is not offered (BENEATH from a served
 * start takes served kinds only).
 */
RP_TC_CLEANUP(realp_beneath);
ATF_TC_BODY(realp_beneath, tc)
{
	struct op_arg a;
	struct rp_ev e;
	struct fix x;
	int i, res[RP_RES];

	fix_start(&x);
	rule_realp(&x.s, x.did, "a/f", "/d/a/f", x.f, NULL);
	a = (struct op_arg){ .d = x.d, .name = "a/f",
	    .how = H_BENEATHFD | H_READ, .expect = "lower\n" };
	sr_run_ok(&x.s, x.uid, x.gid, c_open, &a, res);
	DQT_CHECK_ERRNO(0, res[8], "F_SETFD FD_RESOLVE_BENEATH");
	realp_check(&x.s);
	DQT_CHECK_ERRNO(0, res[0], "O_RESOLVE_BENEATH openat(d, a/f)");
	ATF_CHECK_MSG(res[1], "the content is not the real file's");
	ATF_CHECK_MSG(res[5], "FD_RESOLVE_BENEATH not inherited");
	i = sr_find(&x.s, DQ_ROP_OPEN, "a/f", 0);
	ATF_REQUIRE_MSG(i >= 0, "no OPEN event for a/f");
	sr_ev_at(&x.s, i, &e);
	ATF_CHECK_MSG((e.rflags & DQ_RF_BENEATH) != 0, "rflags %#x",
	    e.rflags);
	fix_stop(&x);
}
ATF_TC_CLEANUP(realp_beneath, tc)
{

	made_undo();
}

/*
 * R5-M2 (b): capability mode (cap_enter, then openat(d, a/f)) answered
 * REALP succeeds; the descriptor has d's rights, as a real openat under
 * STRICTREL installs them.  Dev: REALP not offered.
 */
RP_TC_CLEANUP(realp_capmode);
ATF_TC_BODY(realp_capmode, tc)
{
	struct op_arg a;
	struct fix x;
	int res[RP_RES];

	fix_start(&x);
	rule_realp(&x.s, x.did, "a/f", "/d/a/f", x.f, NULL);
	a = (struct op_arg){ .d = x.d, .name = "a/f",
	    .how = H_CAPENTER | H_READ, .expect = "lower\n" };
	sr_run_ok(&x.s, x.uid, x.gid, c_open, &a, res);
	DQT_CHECK_ERRNO(0, res[7], "cap_enter");
	realp_check(&x.s);
	DQT_CHECK_ERRNO(0, res[0], "capability-mode openat(d, a/f)");
	ATF_CHECK_MSG(res[1], "the content is not the real file's");
	ATF_CHECK_MSG(res[3], "the descriptor's rights are not d's");
	fix_stop(&x);
}
ATF_TC_CLEANUP(realp_capmode, tc)
{

	made_undo();
}

/*
 * R5-M2 (c): a rights-limited d (CAP_READ | CAP_LOOKUP | CAP_FSTAT),
 * outside capability mode: REALP succeeds, the result has d's rights,
 * write(2) is ENOTCAPABLE.  Dev: REALP not offered.
 */
RP_TC_CLEANUP(realp_rights_limited);
ATF_TC_BODY(realp_rights_limited, tc)
{
	struct op_arg a;
	struct fix x;
	int res[RP_RES];

	fix_start(&x);
	rule_realp(&x.s, x.did, "a/f", "/d/a/f", x.f, NULL);
	a = (struct op_arg){ .d = x.d, .name = "a/f",
	    .how = H_LIMIT | H_READ | H_WRITE, .expect = "lower\n" };
	sr_run_ok(&x.s, x.uid, x.gid, c_open, &a, res);
	DQT_CHECK_ERRNO(0, res[8], "cap_rights_limit");
	realp_check(&x.s);
	DQT_CHECK_ERRNO(0, res[0], "openat(limited d, a/f)");
	ATF_CHECK_MSG(res[1], "the content is not the real file's");
	ATF_CHECK_MSG(res[3], "the descriptor's rights are not d's");
	DQT_CHECK_ERRNO(ENOTCAPABLE, res[4], "write on the result");
	fix_stop(&x);
}
ATF_TC_CLEANUP(realp_rights_limited, tc)
{

	made_undo();
}

/*
 * Part C BR1 (design dq-jail-scope-and-capmode, T6): a REALP answer with
 * an answer block.  The result is the tighter of d's rights (what a real
 * openat under STRICTREL installs) and the block, with the block's states.
 * Dev: REALP is offered, the block is EINVAL (no DQ_RR_F_LIMITS), and the
 * errno fallback fails the open.
 */
RP_TC_CLEANUP(realp_block);
ATF_TC_BODY(realp_block, tc)
{
	struct dq_limits lim;
	struct op_arg a;
	struct fix x;
	cap_rights_t r;
	int res[RP_RES];

	fix_start(&x);
	dq_limits_init(&lim);
	cap_rights_init(&r, CAP_READ, CAP_FSTAT, CAP_WRITE);
	ATF_REQUIRE_EQ(0, dq_limits_rights(&lim, &r));
	ATF_REQUIRE_EQ(0, dq_limits_xfer(&lim, CAP_XFER_NONE));
	ATF_REQUIRE_EQ(0, dq_limits_clofork(&lim, CAP_CLOFORK_LOCKED));
	x.s.realp_lim = &lim;
	rule_realp(&x.s, x.did, "a/f", "/d/a/f", x.f, NULL);
	a = (struct op_arg){ .d = x.d, .name = "a/f",
	    .how = H_LIMIT | H_READ | H_STATES, .expect = "lower\n" };
	sr_run_ok(&x.s, x.uid, x.gid, c_open, &a, res);
	DQT_CHECK_ERRNO(0, res[8], "cap_rights_limit");
	realp_check(&x.s);
	DQT_CHECK_ERRNO(0, res[0], "openat(limited d, a/f)");
	ATF_CHECK_MSG(res[1], "the content is not the real file's");
	/* CAP_WRITE asked, d lacks it: clipped; CAP_LOOKUP d has, not asked. */
	ATF_CHECK_MSG(res[14], "the rights are not READ|FSTAT");
	ATF_CHECK_EQ(CAP_XFER_NONE | CAP_CLOEXEC_UNLOCKED << 8 |
	    CAP_CLOFORK_LOCKED << 16, res[15]);
	fix_stop(&x);
}
ATF_TC_CLEANUP(realp_block, tc)
{

	made_undo();
}

/*
 * R5-M2 (d): RINROOT, through the Linux openat2(d, "/a/f",
 * RESOLVE_IN_ROOT) (the only RINROOT caller).  The real path lies outside
 * d's real directory and still opens: the walk is not re-rooted at d.
 * Dev: REALP not offered (the helper exits with EACCES).
 */
RP_TC_CLEANUP(realp_rinroot_linux);
ATF_TC_BODY(realp_rinroot_linux, tc)
{
	char dir[PATH_MAX], g[PATH_MAX];
	struct rp_ev e;
	struct fix x;
	int i, rv;

	require_linux64();
	fix_start(&x);
	sub_dir(x.real, "r", x.uid, x.gid, dir, sizeof(dir));
	snprintf(g, sizeof(g), "%s/g", dir);
	write_file(g, "rinroot\n", x.uid, x.gid, 0644);
	rule_realp(&x.s, x.did, "/a/f", "/d/a/f", g, NULL);
	rv = run_linux(tc, &x.s, x.real, x.uid, x.gid, x.d, "/a/f",
	    LINUX_RESOLVE_IN_ROOT);
	realp_check(&x.s);
	ATF_CHECK_EQ_MSG(0, rv, "openat2(d, /a/f, RESOLVE_IN_ROOT): Linux "
	    "errno %d", rv);
	i = sr_find(&x.s, DQ_ROP_OPEN, "/a/f", 0);
	ATF_REQUIRE_MSG(i >= 0, "no OPEN event for /a/f");
	sr_ev_at(&x.s, i, &e);
	ATF_CHECK_MSG((e.rflags & DQ_RF_RINROOT) != 0, "rflags %#x",
	    e.rflags);
	ATF_CHECK_EQ(DQ_START_SERVED, e.start_kind);
	ATF_CHECK_EQ(x.did, e.start);
	fix_stop(&x);
}
ATF_TC_CLEANUP(realp_rinroot_linux, tc)
{

	made_undo();
}

/*
 * The NOXDEV fixture: R/mt/x on a nullfs mounted at R/m, so the real path
 * R/m/x crosses a mount that d's real directory does not.
 */
static void
noxdev_fixture(struct fix *x, char *mx, size_t len)
{
	char mt[PATH_MAX], m[PATH_MAX], src[PATH_MAX];

	sub_dir(x->real, "mt", x->uid, x->gid, mt, sizeof(mt));
	sub_dir(x->real, "m", x->uid, x->gid, m, sizeof(m));
	snprintf(src, sizeof(src), "%s/x", mt);
	write_file(src, "xdev\n", x->uid, x->gid, 0644);
	ATF_REQUIRE_EQ_MSG(0, mount_null(mt, m), "nullfs %s on %s: %s", mt,
	    m, strerror(errno));
	made('m', m);
	snprintf(mx, len, "%s/x", m);
}

/*
 * R5-M2 (e): NOXDEV through openat2(d, "x", RESOLVE_NO_XDEV).  The
 * controller presents x on d's device and file system; the real path
 * crosses a nullfs mount.  D165 checks NOXDEV on the presented identity,
 * so the walk may cross: success.  Dev: REALP not offered (EACCES).
 */
RP_TC_CLEANUP(realp_noxdev_linux);
ATF_TC_BODY(realp_noxdev_linux, tc)
{
	struct dq_ident_file ident;
	char mx[PATH_MAX];
	struct rp_ev e;
	struct fix x;
	int i, rv;

	require_linux64();
	fix_start(&x);
	noxdev_fixture(&x, mx, sizeof(mx));
	/* Presented on d's device and file system. */
	present(&ident, "/d/x", mx);
	ident.di_dev = x.dident.di_dev;
	ident.di_statfs = x.dident.di_statfs;
	rule_add(&x.s, x.did, 0, "x", RA_REALP, mx, 0, &ident);
	rv = run_linux(tc, &x.s, x.real, x.uid, x.gid, x.d, "x",
	    LINUX_RESOLVE_NO_XDEV);
	realp_check(&x.s);
	ATF_CHECK_EQ_MSG(0, rv, "openat2(d, x, RESOLVE_NO_XDEV) across a "
	    "real mount: Linux errno %d", rv);
	i = sr_find(&x.s, DQ_ROP_OPEN, "x", 0);
	ATF_REQUIRE_MSG(i >= 0, "no OPEN event for x");
	sr_ev_at(&x.s, i, &e);
	ATF_CHECK_MSG((e.rflags & DQ_RF_NOXDEV) != 0, "rflags %#x",
	    e.rflags);
	fix_stop(&x);
}
ATF_TC_CLEANUP(realp_noxdev_linux, tc)
{

	made_undo();
}

/*
 * NOXDEV, D165: a REALP whose presented device is not the start's is
 * EXDEV, before any walk.  Dev: REALP not offered (EACCES, Linux 13).
 */
RP_TC_CLEANUP(realp_noxdev_other_dev_exdev);
ATF_TC_BODY(realp_noxdev_other_dev_exdev, tc)
{
	struct dq_ident_file ident;
	char mx[PATH_MAX];
	struct fix x;
	int rv;

	require_linux64();
	fix_start(&x);
	noxdev_fixture(&x, mx, sizeof(mx));
	/* d's file system, another device. */
	present(&ident, "/d/x", mx);
	ident.di_statfs = x.dident.di_statfs;
	ident.di_dev = x.dident.di_dev + 1;
	rule_add(&x.s, x.did, 0, "x", RA_REALP, mx, 0, &ident);
	rv = run_linux(tc, &x.s, x.real, x.uid, x.gid, x.d, "x",
	    LINUX_RESOLVE_NO_XDEV);
	realp_check(&x.s);
	ATF_CHECK_EQ_MSG(LINUX_EXDEV, rv, "openat2(d, x, RESOLVE_NO_XDEV) "
	    "presented on another device: Linux errno %d", rv);
	fix_stop(&x);
}
ATF_TC_CLEANUP(realp_noxdev_other_dev_exdev, tc)
{

	made_undo();
}

/*
 * G1, a lower and a staged executable in capability mode:
 * openat(d, "a/echo"), read, mmap(PROT_READ | PROT_EXEC) and fexecve of
 * a real file answered REALP.  /rescue/echo is the image: a static one,
 * since a dynamic image cannot load its libraries in capability mode.
 * Dev: REALP not offered.
 */
static void
capmode_exec_case(bool staged)
{
	char dir[PATH_MAX], img[PATH_MAX];
	struct op_arg a;
	struct fix x;
	int res[RP_RES];

	ATF_REQUIRE_MSG(access("/rescue/echo", X_OK) == 0, "/rescue/echo: %s",
	    strerror(errno));
	fix_start(&x);
	/* The staged copy lives outside d's real tree, as upper does. */
	sub_dir(x.real, staged ? "upper/a" : "d/a", x.uid, x.gid, dir,
	    sizeof(dir));
	snprintf(img, sizeof(img), "%s/echo", dir);
	copy_file("/rescue/echo", img, x.uid, x.gid, 0755);
	rule_realp(&x.s, x.did, "a/echo", "/d/a/echo", img, NULL);
	a = (struct op_arg){ .d = x.d, .name = "a/echo",
	    .how = H_CAPENTER | H_READ | H_MMAPX | H_FEXEC, .expect = ELFMAG };
	sr_run_ok(&x.s, x.uid, x.gid, c_open, &a, res);
	DQT_CHECK_ERRNO(0, res[7], "cap_enter");
	realp_check(&x.s);
	DQT_CHECK_ERRNO(0, res[0], "capability-mode openat(d, a/echo)");
	ATF_CHECK_MSG(res[1], "the first bytes are not the image's");
	DQT_CHECK_ERRNO(0, res[2], "mmap(PROT_READ | PROT_EXEC)");
	ATF_CHECK_MSG(res[6], "fexecve did not run the image (status %#x)",
	    res[13]);
	fix_stop(&x);
}

RP_TC_CLEANUP(realp_capmode_lower_exec);
ATF_TC_BODY(realp_capmode_lower_exec, tc)
{

	capmode_exec_case(false);
}
ATF_TC_CLEANUP(realp_capmode_lower_exec, tc)
{

	made_undo();
}

RP_TC_CLEANUP(realp_capmode_staged_exec);
ATF_TC_BODY(realp_capmode_staged_exec, tc)
{

	capmode_exec_case(true);
}
ATF_TC_CLEANUP(realp_capmode_staged_exec, tc)
{

	made_undo();
}

/*
 * D165, TK2-2: a REALP whose view path is outside the start (/e/x from
 * /d) is ENOTCAPABLE and the real path is never walked (its access time
 * is unchanged).  Dev: REALP not offered, so the child sees the
 * controller's EACCES, not ENOTCAPABLE.
 */
RP_TC_CLEANUP(realp_outside_start_enotcapable);
ATF_TC_BODY(realp_outside_start_enotcapable, tc)
{
	struct stat before, after;
	struct op_arg a;
	struct fix x;
	int res[RP_RES];

	fix_start(&x);
	rule_realp(&x.s, x.did, "f", "/e/x", x.ex, NULL);
	ATF_REQUIRE_EQ(0, stat(x.ex, &before));
	a = (struct op_arg){ .d = x.d, .name = "f", .how = H_CAPENTER };
	sr_run_ok(&x.s, x.uid, x.gid, c_open, &a, res);
	ATF_REQUIRE_EQ(0, stat(x.ex, &after));
	realp_check(&x.s);
	DQT_CHECK_ERRNO(ENOTCAPABLE, res[0], "openat(d, f) answered /e/x");
	ATF_CHECK_MSG(before.st_atim.tv_sec == after.st_atim.tv_sec &&
	    before.st_atim.tv_nsec == after.st_atim.tv_nsec,
	    "the target's access time changed: it was walked and opened");
	fix_stop(&x);
}
ATF_TC_CLEANUP(realp_outside_start_enotcapable, tc)
{

	made_undo();
}

/*
 * R6-3b: under ktrace -t p, the D165 refusal of a capability-mode
 * openat(d, "f") answered REALP outside d leaves exactly one CAPFAIL
 * (namei) record, naming the presented path /e/x, as namei logs a real
 * escape.  Dev: no REALP, no D165 refusal, no record.
 */
RP_TC_CLEANUP(realp_outside_ktrace_capfail);
ATF_TC_BODY(realp_outside_ktrace_capfail, tc)
{
	struct op_arg a;
	struct fix x;
	int n, matching, res[RP_RES];

	fix_start(&x);
	rule_realp(&x.s, x.did, "f", "/e/x", x.ex, NULL);
	x.s.ktrfile = KTR_FILE;
	a = (struct op_arg){ .d = x.d, .name = "f", .how = H_CAPENTER };
	sr_run_ok(&x.s, x.uid, x.gid, c_open, &a, res);
	realp_check(&x.s);
	DQT_CHECK_ERRNO(ENOTCAPABLE, res[0], "openat(d, f) answered /e/x");
	n = capfail_records(KTR_FILE, "/e/x", &matching);
	ATF_CHECK_EQ_MSG(1, n, "%d restricted-lookup records", n);
	ATF_CHECK_EQ_MSG(1, matching, "%d records name /e/x", matching);
	fix_stop(&x);
}
ATF_TC_CLEANUP(realp_outside_ktrace_capfail, tc)
{

	made_undo();
}

/*
 * R5-M2: ktrace -t p of (a) O_RESOLVE_BENEATH and (b) capability mode,
 * both answered REALP inside d: they succeed and kdump shows no CAPFAIL
 * record (the rewrite to the absolute real path clears the KTR flags).
 * Dev: the opens fail (REALP not offered).
 */
RP_TC_CLEANUP(realp_ktrace_no_capfail);
ATF_TC_BODY(realp_ktrace_no_capfail, tc)
{
	static const uint32_t hows[2] = { H_BENEATHFD, H_CAPENTER };
	struct op_arg a;
	struct fix x;
	int i, n, matching, res[RP_RES];

	fix_start(&x);
	rule_realp(&x.s, x.did, "a/f", "/d/a/f", x.f, NULL);
	x.s.ktrfile = KTR_FILE;
	for (i = 0; i < 2; i++) {
		a = (struct op_arg){ .d = x.d, .name = "a/f",
		    .how = hows[i] | H_READ, .expect = "lower\n" };
		sr_run_ok(&x.s, x.uid, x.gid, c_open, &a, res);
		DQT_CHECK_ERRNO(0, res[0], i == 0 ? "O_RESOLVE_BENEATH open" :
		    "capability-mode open");
		ATF_CHECK_MSG(res[1], "the content is not the real file's");
		n = capfail_records(KTR_FILE, NULL, &matching);
		ATF_CHECK_EQ_MSG(0, n, "%s: %d restricted-lookup records",
		    i == 0 ? "beneath" : "capmode", n);
	}
	realp_check(&x.s);
	fix_stop(&x);
}
ATF_TC_CLEANUP(realp_ktrace_no_capfail, tc)
{

	made_undo();
}

/*
 * R6-3a: capability-mode fstatat(d, "f") and faccessat(d, "f", R_OK)
 * answered REALP, then openat plus fstat: fstatat agrees with fstat
 * (st_dev, st_ino), both the real file's; faccessat is the kernel's
 * verdict on the real file.  Dev: REALP not offered.
 */
RP_TC_CLEANUP(realp_fstatat_agrees);
ATF_TC_BODY(realp_fstatat_agrees, tc)
{
	struct op_arg a;
	struct fix x;
	int res[RP_RES];

	fix_start(&x);
	rule_realp(&x.s, x.did, "f", "/d/f", x.f, NULL);
	a = (struct op_arg){ .d = x.d, .name = "f",
	    .how = H_CAPENTER | H_STAT };
	sr_run_ok(&x.s, x.uid, x.gid, c_open, &a, res);
	realp_check(&x.s);
	DQT_CHECK_ERRNO(0, res[9], "fstatat(d, f)");
	DQT_CHECK_ERRNO(0, res[10], "faccessat(d, f, R_OK)");
	DQT_CHECK_ERRNO(0, res[0], "openat(d, f)");
	DQT_CHECK_ERRNO(0, res[11], "fstat");
	ATF_CHECK_MSG(res[12], "fstatat and fstat disagree on st_dev/st_ino");
	ATF_CHECK_MSG(sr_find(&x.s, DQ_ROP_STAT, "f", 0) >= 0,
	    "no STAT event");
	ATF_CHECK_MSG(sr_find(&x.s, DQ_ROP_ACCESS, "f", 0) >= 0,
	    "no ACCESS event");
	fix_stop(&x);
}
ATF_TC_CLEANUP(realp_fstatat_agrees, tc)
{

	made_undo();
}

/*
 * The links the real walk of a REALP answer meets.  Each case answers the
 * first lookup REALP with a real path whose last component is a symbolic
 * link: the deterministic form of a link raced in after the answer.  On
 * the pre-change kernel the first REALP is not offered, so no case gets
 * that far (the child sees the controller's EACCES).
 */

/* Events posted with every bit of rflag. */
static int
sr_count_rflags(struct sr *s, uint32_t rflag)
{
	int i, n;

	n = 0;
	pthread_mutex_lock(&s->mtx);
	for (i = 0; i < s->nev; i++)
		if ((s->ev[i].rflags & rflag) == rflag)
			n++;
	pthread_mutex_unlock(&s->mtx);
	return (n);
}

/* The ".." rules below need capability-mode ".." (the default). */
static void
require_cap_dotdot(void)
{
	size_t len;
	int v;

	len = sizeof(v);
	ATF_REQUIRE_EQ_MSG(0, sysctlbyname("vfs.lookup_cap_dotdot", &v, &len,
	    NULL, 0), "vfs.lookup_cap_dotdot: %s", strerror(errno));
	ATF_REQUIRE_MSG(v == 1, "vfs.lookup_cap_dotdot is %d; the case "
	    "needs the default 1", v);
}

/*
 * R/d/a/s, a link with target text, made by the test user; the first
 * lookup openat(d, "a/s") is answered REALP to it (presented as /d/a/s
 * with f's attributes).  realdir (PATH_MAX bytes) receives the link's
 * directory as realpath(3) names it, which the restart's second hint
 * must equal.
 */
static void
link_fixture(struct fix *x, const char *text, char *realdir)
{
	char link[PATH_MAX], dir[PATH_MAX];

	snprintf(dir, sizeof(dir), "%s/a", x->dreal);
	snprintf(link, sizeof(link), "%s/s", dir);
	ATF_REQUIRE_EQ(0, symlink(text, link));
	ATF_REQUIRE_EQ(0, lchown(link, x->uid, x->gid));
	ATF_REQUIRE(realpath(dir, realdir) != NULL);
	rule_realp(&x->s, x->did, "a/s", "/d/a/s", link, x->f);
}

/* The restart of path, with the original restriction and start. */
static void
check_restart(struct fix *x, const char *path, uint32_t restriction,
    const char *realdir, struct rp_ev *e)
{
	int i;

	i = sr_find(&x->s, DQ_ROP_OPEN, path, 0);
	ATF_REQUIRE_MSG(i >= 0, "no re-consultation of %s at the link", path);
	sr_ev_at(&x->s, i, e);
	ATF_CHECK_MSG((e->rflags & (DQ_RF_SYMLINK_RESTART |
	    DQ_RF_RESTRICTED_RESTART | restriction)) ==
	    (DQ_RF_SYMLINK_RESTART | DQ_RF_RESTRICTED_RESTART | restriction),
	    "rflags %#x", e->rflags);
	ATF_CHECK_EQ(DQ_START_SERVED, e->start_kind);
	ATF_CHECK_EQ_MSG(x->did, e->start, "start %#jx, not d",
	    (uintmax_t)e->start);
	ATF_CHECK_STREQ("/d", e->startpath);
	ATF_CHECK_EQ_MSG(DQ_START_REAL_SYMDIR, e->start2_kind,
	    "a relative target's second start is %u", e->start2_kind);
	ATF_CHECK_MSG((e->rflags & DQ_RF_STARTPATH2_VALID) != 0,
	    "no second hint: rflags %#x", e->rflags);
	ATF_CHECK_STREQ(realdir, e->startpath2);
	ATF_CHECK_MSG((e->accept & (DQ_RACCEPT(DQ_RESOLVE_PASS) |
	    DQ_RACCEPT(DQ_RESOLVE_REAL))) == 0, "drs_accept %#x", e->accept);
	ATF_CHECK_MSG((e->accept & DQ_RACCEPT(DQ_RESOLVE_REALP)) != 0,
	    "REALP not offered at the restart: drs_accept %#x", e->accept);
}

/*
 * TK2-4, M3: a relative link leaving the start (a/s -> ../../e/x, which
 * lands on R/e/x) in capability mode is consulted again: SYMLINK_RESTART
 * and RESTRICTED_RESTART with the original STRICTREL, the original start
 * and its hint "/d", and the link's real directory as the second start
 * (DQ_START_REAL_SYMDIR, hint present); never PASS or REAL.  Answered
 * REALP as /e/x: ENOTCAPABLE (D165 against the original start).
 */
RP_TC_CLEANUP(realp_symlink_restricted_restart);
ATF_TC_BODY(realp_symlink_restricted_restart, tc)
{
	struct dq_ident_file ident;
	char realdir[PATH_MAX];
	struct op_arg a;
	struct rp_ev e;
	struct fix x;
	int res[RP_RES];

	require_cap_dotdot();
	fix_start(&x);
	link_fixture(&x, "../../e/x", realdir);
	present(&ident, "/e/x", x.ex);
	rule_add(&x.s, x.did, DQ_RF_SYMLINK_RESTART, "../../e/x", RA_REALP,
	    x.ex, 0, &ident);
	a = (struct op_arg){ .d = x.d, .name = "a/s", .how = H_CAPENTER };
	sr_run_ok(&x.s, x.uid, x.gid, c_open, &a, res);
	realp_check(&x.s);
	DQT_CHECK_ERRNO(ENOTCAPABLE, res[0], "openat(d, a/s), s -> ../../e/x");
	check_restart(&x, "../../e/x", DQ_RF_STRICTREL, realdir, &e);
	fix_stop(&x);
}
ATF_TC_CLEANUP(realp_symlink_restricted_restart, tc)
{

	made_undo();
}

/*
 * M1 (coordinator decision 2026-12-04): a link with an absolute target
 * met by the real walk of a capability-mode or O_RESOLVE_BENEATH lookup
 * is refused as FreeBSD's namei refuses it (namei_handle_root): ENOTCAPABLE
 * before any event, and under ktrace -t p one CAPFAIL record naming the
 * link's target.  Both restrictions, one child each; the beneath child is
 * not in capability mode (d marked FD_RESOLVE_BENEATH).
 */
RP_TC_CLEANUP(realp_symlink_absolute_refused);
ATF_TC_BODY(realp_symlink_absolute_refused, tc)
{
	char realdir[PATH_MAX];
	struct op_arg a;
	struct fix x;
	int n, matching, res[RP_RES];

	fix_start(&x);
	link_fixture(&x, x.ex, realdir);
	x.s.ktrfile = KTR_FILE;
	a = (struct op_arg){ .d = x.d, .name = "a/s", .how = H_CAPENTER };
	sr_run_ok(&x.s, x.uid, x.gid, c_open, &a, res);
	realp_check(&x.s);
	DQT_CHECK_ERRNO(ENOTCAPABLE, res[0], "capability-mode openat(d, a/s), "
	    "s -> an absolute path");
	n = capfail_records(KTR_FILE, x.ex, &matching);
	ATF_CHECK_EQ_MSG(1, n, "%d restricted-lookup records", n);
	ATF_CHECK_EQ_MSG(1, matching, "%d records name %s", matching, x.ex);
	x.s.ktrfile = NULL;
	a = (struct op_arg){ .d = x.d, .name = "a/s", .how = H_BENEATHFD };
	sr_run_ok(&x.s, x.uid, x.gid, c_open, &a, res);
	DQT_CHECK_ERRNO(0, res[8], "F_SETFD FD_RESOLVE_BENEATH");
	DQT_CHECK_ERRNO(ENOTCAPABLE, res[0], "O_RESOLVE_BENEATH openat(d, "
	    "a/s), s -> an absolute path");
	ATF_CHECK_EQ_MSG(0, sr_count_rflags(&x.s, DQ_RF_SYMLINK_RESTART),
	    "an absolute link was posted");
	ATF_CHECK_MSG(sr_find(&x.s, 0, x.ex, 0) == -1, "an event names %s",
	    x.ex);
	fix_stop(&x);
}
ATF_TC_CLEANUP(realp_symlink_absolute_refused, tc)
{

	made_undo();
}

/*
 * L4 item 1: a relative link inside the start (a/s -> f) in capability
 * mode: the restart carries the link's real directory as the second hint
 * (DQ_START_REAL_SYMDIR), and a REALP answer inside d (/d/a/f) opens the
 * real file with d's rights.
 */
RP_TC_CLEANUP(realp_symlink_relative_inside);
ATF_TC_BODY(realp_symlink_relative_inside, tc)
{
	struct dq_ident_file ident;
	char realdir[PATH_MAX];
	struct op_arg a;
	struct rp_ev e;
	struct fix x;
	int res[RP_RES];

	fix_start(&x);
	link_fixture(&x, "f", realdir);
	present(&ident, "/d/a/f", x.f);
	rule_add(&x.s, x.did, DQ_RF_SYMLINK_RESTART, "f", RA_REALP, x.f, 0,
	    &ident);
	a = (struct op_arg){ .d = x.d, .name = "a/s",
	    .how = H_CAPENTER | H_READ, .expect = "lower\n" };
	sr_run_ok(&x.s, x.uid, x.gid, c_open, &a, res);
	realp_check(&x.s);
	DQT_CHECK_ERRNO(0, res[0], "openat(d, a/s), s -> f");
	ATF_CHECK_MSG(res[1], "the content is not the real file's");
	ATF_CHECK_MSG(res[3], "the descriptor's rights are not d's");
	check_restart(&x, "f", DQ_RF_STRICTREL, realdir, &e);
	fix_stop(&x);
}
ATF_TC_CLEANUP(realp_symlink_relative_inside, tc)
{

	made_undo();
}

/*
 * L4 item 2: a served answer to a restricted restart is installed with
 * the start's limited rights.  d is limited to CAP_READ | CAP_LOOKUP |
 * CAP_FSTAT; a/s -> f is answered with a served file whose policy allows
 * more (dq_policy_default); the descriptor's rights are d's, and write(2)
 * is ENOTCAPABLE before any WRITE event.
 */
RP_TC_CLEANUP(realp_restart_served_rights);
ATF_TC_BODY(realp_restart_served_rights, tc)
{
	struct dq_ident_file ident;
	char realdir[PATH_MAX];
	struct op_arg a;
	struct rp_ev e;
	struct fix x;
	int res[RP_RES];

	fix_start(&x);
	link_fixture(&x, "f", realdir);
	present(&ident, "/d/a/f", x.f);
	rule_add(&x.s, x.did, DQ_RF_SYMLINK_RESTART, "f", RA_FD, NULL, 0,
	    &ident);
	a = (struct op_arg){ .d = x.d, .name = "a/s", .how = H_LIMIT | H_WRITE };
	sr_run_ok(&x.s, x.uid, x.gid, c_open, &a, res);
	DQT_CHECK_ERRNO(0, res[8], "cap_rights_limit");
	realp_check(&x.s);
	DQT_CHECK_ERRNO(0, res[0], "openat(limited d, a/s), s -> f, served");
	ATF_CHECK_MSG(res[3], "the served descriptor's rights are not d's");
	DQT_CHECK_ERRNO(ENOTCAPABLE, res[4], "write on the result");
	check_restart(&x, "f", DQ_RF_STRICTREL, realdir, &e);
	fix_stop(&x);
}
ATF_TC_CLEANUP(realp_restart_served_rights, tc)
{

	made_undo();
}

#ifdef HAVE_LIBDQ_REALP
/*
 * L4 item 4: realp_capmode with the reply built by libdq's
 * dq_reply_resolve_realp() instead of by hand.  A new-interface case:
 * dev's library has no such function, so it is built and registered only
 * against the CF-K2 headers, and has no dev run.
 */
RP_TC_CLEANUP(realp_libdq_reply);
ATF_TC_BODY(realp_libdq_reply, tc)
{
	struct op_arg a;
	struct fix x;
	int res[RP_RES];

	fix_start(&x);
	x.s.via_libdq = true;
	rule_realp(&x.s, x.did, "a/f", "/d/a/f", x.f, NULL);
	a = (struct op_arg){ .d = x.d, .name = "a/f",
	    .how = H_CAPENTER | H_READ, .expect = "lower\n" };
	sr_run_ok(&x.s, x.uid, x.gid, c_open, &a, res);
	realp_check(&x.s);
	DQT_CHECK_ERRNO(0, res[0], "capability-mode openat(d, a/f)");
	ATF_CHECK_MSG(res[1], "the content is not the real file's");
	ATF_CHECK_MSG(res[3], "the descriptor's rights are not d's");
	fix_stop(&x);
}
ATF_TC_CLEANUP(realp_libdq_reply, tc)
{

	made_undo();
}
#endif

/* -------------------------------------------------------- NODEADLINE --- */

static volatile sig_atomic_t got_int;

static void
on_int(int sig __unused)
{

	got_int = 1;
}

/* res: [0] open("/hold"), [1] the SIGINT handler had run when it returned */
static void
c_hold(void *arg __unused, int *res)
{
	struct sigaction sa;
	int fd;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_int;
	sigemptyset(&sa.sa_mask);
	(void)sigaction(SIGINT, &sa, NULL);
	fd = open("/hold", O_RDONLY);
	res[0] = DQT_ERRNO_OF(fd);
	res[1] = got_int;
	if (fd >= 0)
		close(fd);
}

static void
nodeadline_set(struct sr *s)
{

	ATF_REQUIRE_MSG(dq_queue_set_flags(s->q, DQ_QF_NODEADLINE, 0,
	    NULL) == 0, "dq_queue_set_flags(DQ_QF_NODEADLINE): %s (no such "
	    "queue flag before CF-K2)", strerror(errno));
}

/*
 * K2b, D10: with DQ_QF_NODEADLINE a class-1 lookup outlives
 * kern.dq.default_deadline_ms (set to SHORT_DEADLINE_MS).  The proof
 * that the deadline passed is an event, not a sleep: a second child on a
 * queue without the flag, started after A's event was read, gets EIO at
 * its own deadline; then A is answered and its open succeeds.  Dev:
 * dq_queue_set_flags(DQ_QF_NODEADLINE) is EINVAL.
 */
RP_TC_CLEANUP(nodeadline_outlives_default);
ATF_TC_BODY(nodeadline_outlives_default, tc)
{
	struct rp_child ca;
	struct fix x;
	struct sr s2;
	uint64_t id;
	char buf[64];
	int status, res[RP_RES];

	dqt_sysctl_save_set_int(DEADLINE_OID, SHORT_DEADLINE_MS);
	fix_start(&x);
	nodeadline_set(&x.s);
	rule_add(&x.s, 0, 0, "/hold", RA_HOLD, NULL, 0, NULL);
	sr_spawn(&x.s, x.uid, x.gid, c_hold, NULL, &ca);
	id = sr_wait_held(&x.s, 1);
	sr_start(&s2);
	rule_add(&s2, 0, 0, "/hold", RA_HOLD, NULL, 0, NULL);
	sr_run_ok(&s2, x.uid, x.gid, c_hold, NULL, res);
	DQT_CHECK_ERRNO(EIO, res[0], "the queue without the flag: open at "
	    "its deadline");
	sr_stop(&s2);
	ATF_CHECK_EQ_MSG(0, dq_reply_resolve_real(x.s.q, id, x.f),
	    "answering the held lookup: %s", strerror(errno));
	status = sr_collect(&ca, res);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child: %s", dqt_status_str(status, buf, sizeof(buf)));
	DQT_CHECK_ERRNO(0, res[0], "open(\"/hold\") past the default "
	    "deadline");
	fix_stop(&x);
}
ATF_TC_CLEANUP(nodeadline_outlives_default, tc)
{

	(void)dqt_sysctl_restore(DEADLINE_OID);
	made_undo();
}

/*
 * K2b: SIGKILL ends a NODEADLINE wait (the lookup fails closed with the
 * process).  Dev: the flag is EINVAL.
 */
RP_TC_CLEANUP(nodeadline_sigkill);
ATF_TC_BODY(nodeadline_sigkill, tc)
{
	struct rp_child ca;
	struct fix x;
	char buf[64];
	int status, res[RP_RES];

	fix_start(&x);
	nodeadline_set(&x.s);
	rule_add(&x.s, 0, 0, "/hold", RA_HOLD, NULL, 0, NULL);
	sr_spawn(&x.s, x.uid, x.gid, c_hold, NULL, &ca);
	(void)sr_wait_held(&x.s, 1);
	ATF_REQUIRE_EQ(0, pdkill(ca.pd, SIGKILL));
	status = sr_collect(&ca, res);
	ATF_CHECK_MSG(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
	    "child: %s", dqt_status_str(status, buf, sizeof(buf)));
	fix_stop(&x);
}
ATF_TC_CLEANUP(nodeadline_sigkill, tc)
{

	made_undo();
}

/*
 * K2b without DQ_QF_INTR: a caught SIGINT does not end the wait; the open
 * completes after the answer and the handler runs as the call returns
 * (no EINTR).  Dev: the flag is EINVAL.
 */
RP_TC_CLEANUP(nodeadline_sigint_deferred);
ATF_TC_BODY(nodeadline_sigint_deferred, tc)
{
	struct rp_child ca;
	struct fix x;
	uint64_t id;
	char buf[64];
	int status, res[RP_RES];

	fix_start(&x);
	nodeadline_set(&x.s);
	rule_add(&x.s, 0, 0, "/hold", RA_HOLD, NULL, 0, NULL);
	sr_spawn(&x.s, x.uid, x.gid, c_hold, NULL, &ca);
	id = sr_wait_held(&x.s, 1);
	/* kill(2) leaves the signal pending in the waiting child. */
	ATF_REQUIRE_EQ(0, kill(ca.pid, SIGINT));
	ATF_CHECK_EQ_MSG(0, dq_reply_resolve_real(x.s.q, id, x.f),
	    "answering the held lookup: %s", strerror(errno));
	status = sr_collect(&ca, res);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child: %s", dqt_status_str(status, buf, sizeof(buf)));
	DQT_CHECK_ERRNO(0, res[0], "open(\"/hold\") with SIGINT pending");
	ATF_CHECK_MSG(res[1], "the SIGINT handler did not run");
	fix_stop(&x);
}
ATF_TC_CLEANUP(nodeadline_sigint_deferred, tc)
{

	made_undo();
}

/* ------------------------------------------------------- cp -R and mv --- */

/* A small tree: dir/f, dir/sub/g, dir/sub/deep/h, owned by uid. */
static void
make_tree(const char *dir, uid_t uid, gid_t gid)
{
	char p[PATH_MAX], q[PATH_MAX];

	sub_dir(dir, "sub/deep", uid, gid, p, sizeof(p));
	snprintf(q, sizeof(q), "%s/h", p);
	write_file(q, "deep\n", uid, gid, 0640);
	snprintf(q, sizeof(q), "%s/sub/g", dir);
	write_file(q, "sub\n", uid, gid, 0600);
	snprintf(q, sizeof(q), "%s/f", dir);
	write_file(q, "top\n", uid, gid, 0644);
}

static void
lite_start(struct sr *s, const char *real, uid_t uid, gid_t gid)
{
	char p[PATH_MAX];

	sr_start(s);
	s->lite = true;
	snprintf(s->tmplfile, sizeof(s->tmplfile), "%s/tmplf", real);
	write_file(s->tmplfile, "", uid, gid, 0644);
	sub_dir(real, "tmpld", uid, gid, p, sizeof(p));
	strlcpy(s->tmpldir, p, sizeof(s->tmpldir));
	strlcpy(s->served, "/dst", sizeof(s->served));
}

static void
lite_map(struct sr *s, const char *view, const char *real)
{

	ATF_REQUIRE(s->nmap < RP_MAPS);
	strlcpy(s->map[s->nmap].view, view, sizeof(s->map[0].view));
	strlcpy(s->map[s->nmap].real, real, sizeof(s->map[0].real));
	s->nmap++;
}

/*
 * G1, U3: cp -R /src /dst with /dst a served directory.  cp(1) opens the
 * target directory and copies with *at(2) calls under AT_RESOLVE_BENEATH
 * and O_RESOLVE_BENEATH from it: restricted lookups from a served start,
 * answered REALP (and REAL for the unrestricted mkdirat).  The copy
 * equals the source.  Dev: the restricted lookups are not offered REALP;
 * the controller's fallback (EACCES) makes cp fail.
 */
RP_TC_CLEANUP(realp_cp_r);
ATF_TC_BODY(realp_cp_r, tc)
{
	char real[PATH_MAX], src[PATH_MAX], dst[PATH_MAX], out[2048],
	    cmd[3 * PATH_MAX], buf[64];
	char *argv[] = { __DECONST(char *, "cp"), __DECONST(char *, "-R"),
	    __DECONST(char *, "/src"), __DECONST(char *, "/dst"), NULL };
	struct sr s;
	int status;
	uid_t uid;
	gid_t gid;

	tests_user(&uid, &gid);
	real_dir(uid, gid, real, sizeof(real));
	sub_dir(real, "src", uid, gid, src, sizeof(src));
	make_tree(src, uid, gid);
	sub_dir(real, "dst", uid, gid, dst, sizeof(dst));
	lite_start(&s, real, uid, gid);
	lite_map(&s, "/src", src);
	lite_map(&s, "/dst", dst);
	status = sr_execv(&s, uid, gid, "/bin/cp", argv, -1, NULL, 0, out,
	    sizeof(out));
	realp_check(&s);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "cp -R: %s: %s", dqt_status_str(status, buf, sizeof(buf)), out);
	snprintf(cmd, sizeof(cmd), "diff -r '%s' '%s/src'", src, dst);
	ATF_CHECK_EQ_MSG(0, system(cmd), "the copy differs: %s", cmd);
	sr_stop(&s);
}
ATF_TC_CLEANUP(realp_cp_r, tc)
{

	made_undo();
}

/*
 * G1, D1: mv /srcdir /dst with /dst a served directory.  The controller
 * answers the rename EXDEV (a cross-mount rename), so mv(1) runs
 * cp -PRp /srcdir /dst/srcdir and rm -rf /srcdir; cp's restricted
 * lookups (BENEATH, the -p setters) are answered REALP.  The moved tree
 * equals a reference copy and the source is gone.  Dev: cp fails as in
 * realp_cp_r, and mv with it.
 */
RP_TC_CLEANUP(realp_mv_dir);
ATF_TC_BODY(realp_mv_dir, tc)
{
	char real[PATH_MAX], src[PATH_MAX], dst[PATH_MAX], ref[PATH_MAX],
	    out[2048], cmd[3 * PATH_MAX], buf[64];
	char *argv[] = { __DECONST(char *, "mv"),
	    __DECONST(char *, "/srcdir"), __DECONST(char *, "/dst"), NULL };
	struct sr s;
	int status;
	uid_t uid;
	gid_t gid;

	tests_user(&uid, &gid);
	real_dir(uid, gid, real, sizeof(real));
	sub_dir(real, "srcdir", uid, gid, src, sizeof(src));
	make_tree(src, uid, gid);
	snprintf(ref, sizeof(ref), "%s/ref", real);
	snprintf(cmd, sizeof(cmd), "cp -Rp '%s' '%s'", src, ref);
	ATF_REQUIRE_EQ(0, system(cmd));
	sub_dir(real, "dst", uid, gid, dst, sizeof(dst));
	lite_start(&s, real, uid, gid);
	lite_map(&s, "/srcdir", src);
	lite_map(&s, "/dst", dst);
	status = sr_execv(&s, uid, gid, "/bin/mv", argv, -1, NULL, 0, out,
	    sizeof(out));
	realp_check(&s);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "mv: %s: %s", dqt_status_str(status, buf, sizeof(buf)), out);
	ATF_CHECK_MSG(sr_find(&s, DQ_ROP_RENAME, "/srcdir", 0) >= 0,
	    "mv did not try rename(2) first");
	snprintf(cmd, sizeof(cmd), "diff -r '%s' '%s/srcdir'", ref, dst);
	ATF_CHECK_EQ_MSG(0, system(cmd), "the moved tree differs: %s", cmd);
	ATF_CHECK_MSG(access(src, F_OK) != 0 && errno == ENOENT,
	    "the source is still there");
	sr_stop(&s);
}
ATF_TC_CLEANUP(realp_mv_dir, tc)
{

	made_undo();
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, capmode_ambient_no_event);
	ATF_TP_ADD_TC(tp, restricted_bare_real_refused);
	ATF_TP_ADD_TC(tp, unrestricted_real_offered);
	ATF_TP_ADD_TC(tp, realp_beneath);
	ATF_TP_ADD_TC(tp, realp_capmode);
	ATF_TP_ADD_TC(tp, realp_rights_limited);
	ATF_TP_ADD_TC(tp, realp_block);
	ATF_TP_ADD_TC(tp, realp_rinroot_linux);
	ATF_TP_ADD_TC(tp, realp_noxdev_linux);
	ATF_TP_ADD_TC(tp, realp_noxdev_other_dev_exdev);
	ATF_TP_ADD_TC(tp, realp_capmode_lower_exec);
	ATF_TP_ADD_TC(tp, realp_capmode_staged_exec);
	ATF_TP_ADD_TC(tp, realp_outside_start_enotcapable);
	ATF_TP_ADD_TC(tp, realp_outside_ktrace_capfail);
	ATF_TP_ADD_TC(tp, realp_ktrace_no_capfail);
	ATF_TP_ADD_TC(tp, realp_fstatat_agrees);
	ATF_TP_ADD_TC(tp, realp_symlink_restricted_restart);
	ATF_TP_ADD_TC(tp, realp_symlink_absolute_refused);
	ATF_TP_ADD_TC(tp, realp_symlink_relative_inside);
	ATF_TP_ADD_TC(tp, realp_restart_served_rights);
#ifdef HAVE_LIBDQ_REALP
	ATF_TP_ADD_TC(tp, realp_libdq_reply);
#endif
	ATF_TP_ADD_TC(tp, nodeadline_outlives_default);
	ATF_TP_ADD_TC(tp, nodeadline_sigkill);
	ATF_TP_ADD_TC(tp, nodeadline_sigint_deferred);
	ATF_TP_ADD_TC(tp, realp_cp_r);
	ATF_TP_ADD_TC(tp, realp_mv_dir);
	return (atf_no_error());
}
