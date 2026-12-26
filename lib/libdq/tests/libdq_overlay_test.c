/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * libdq's overlay (confine slice CF1; confine-and-learning-mode.md rev
 * 3.3, section 10, CF1): every case runs a session laid out as confine
 * lays it out (5.2.2), with what CF2a will make of it done by the test:
 *
 *	S/lw		the lower tree the case builds, on the host root
 *	S/st		staging, its own file system (a ZFS dataset on a ZFS
 *			root, a vnode md(4) UFS otherwise): upper/ and meta/
 *	S/R		R: a read-only nullfs of "/" (nounixbypass,
 *			privlocks), devfs at R/dev, the host's fdescfs kind at
 *			R/dev/fd when the host has one, a read-write nullfs
 *			of S/st/upper at R/.confine (see fx_env); further
 *			host mounts mirrored at their own paths when the
 *			overlay asks (ensure)
 *
 * a jail at R, a queue with DQ_QF_NODEADLINE, an overlay, the actor (a
 * process in the jail with the session's credential, over a
 * SOCK_SEQPACKET socket), worker threads in kevent(2), and the program:
 * a pdfork(2) child that enters the jail, takes the session's
 * credential, is attached with the overlay's root (DQ_ATTACH_F_NODIRS)
 * and runs the case.  The crash cases run the controller in a child that
 * kills itself at a crash point; the test then reconciles with a new
 * controller over the same staging.
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/file.h>
#include <sys/jail.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/procdesc.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <dirent.h>
#include <execinfo.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <pwd.h>
#include <sha256.h>
#include <stdatomic.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <libdq.h>

#define	FX_ENVFILE	"cf1.env"	/* the cleanup's record, in the cwd */
#define	FX_UPPER_REAL	"/.confine"	/* staging's name in R (see fx_env) */
#define	FX_MAXHIDE	8
#define	FX_MAXMIRROR	16

struct fx {
	char		 S[PATH_MAX];	/* the scratch root */
	char		 lw[PATH_MAX];	/* S/lw: the lower tree */
	char		 st[PATH_MAX];	/* S/st: staging */
	char		 R[PATH_MAX];	/* S/R */
	char		 img[PATH_MAX];	/* the md image (UFS) */
	char		 ds[PATH_MAX];	/* the dataset (ZFS) */
	int		 md;		/* the md unit, or -1 */
	bool		 zfs;
	int		 jd;		/* the jail's owning descriptor */
	int		 jid;
	char		 mirrors[FX_MAXMIRROR][PATH_MAX];
	int		 nmirrors;
	pthread_mutex_t	 mirmtx;

	/* The controller. */
	int		 q;
	struct dq_overlay *o;
	int		 lowerfd, upperfd, metafd, devfd;
	int		 rootfd, cwdfd;
	int		 actorsock;
	pid_t		 actorpid;
	pthread_mutex_t	 actmtx;
	int		 nwork;
	pthread_t	*work;
	int		 stop[2];
	uid_t		 uid;		/* the session's credential */
	gid_t		 gid;
	char		 hide[FX_MAXHIDE][PATH_MAX];	/* the policy's HIDE */
	int		 nhide;
	int		 crashpoint;	/* the controller kills itself here */
	void		(*crashact)(struct fx *);	/* first, at the point */
	atomic_int	 copyjobs;	/* DQ_OVERLAY_CP_COPY_JOB seen */
	/*
	 * A pause at a crash point (review 1, H1): the controller stops
	 * there, tells the program on its descriptor 7 (pausefd, the host
	 * side of that pipe), and goes on once its workers have read pwant
	 * more events, counted as they are read (before they are served, so
	 * an event that blocks still counts), or, with pcountpoint set, pwant
	 * passes of that crash point (each record read meanwhile is served
	 * on its own thread: fx_serve_apart).
	 */
	int		 pausepoint;
	int		 pausefd;
	int		 pwant;
	int		 pcountpoint;	/* count this crash point's passes
					   instead of reads (0: reads) */
	int		 pevents;
	atomic_bool	 paused;
	pthread_mutex_t	 pmtx;
	pthread_cond_t	 pcv;
	const char	*hostlock;	/* two_views_locks: the host's try */
	int		 hostlock_errno;
};

/* What a program reports: values (errnos, sizes) and strings. */
struct cres {
	int		 n;
	int64_t		 v[64];
	char		 s[4][PATH_MAX];
};

typedef void cfn_t(struct fx *, struct cres *);

/* errno of a call (0 on success), recorded in order. */
#define	FX_BASE		"/var/tmp"	/* sessions' scratch: the root fs */
#define	REC(r, expr)	((r)->v[(r)->n++] = (expr) == -1 ? errno : 0)
#define	VAL(r, x)	((r)->v[(r)->n++] = (int64_t)(x))

/*
 * Small host helpers.
 */
static void
xsystem(const char *fmt, ...)
{
	char cmd[PATH_MAX * 3];
	va_list ap;
	int st;

	va_start(ap, fmt);
	vsnprintf(cmd, sizeof(cmd), fmt, ap);
	va_end(ap);
	st = system(cmd);
	ATF_REQUIRE_MSG(st == 0, "\"%s\": status %d", cmd, st);
}

static void
lw_path(struct fx *f, char *out, size_t len, const char *rel)
{

	snprintf(out, len, "%s/%s", f->lw, rel);
}

/* A lower file with content, mode and owner. */
static void
lw_file(struct fx *f, const char *rel, mode_t mode, uid_t uid,
    const char *content)
{
	char p[PATH_MAX];
	int fd;

	lw_path(f, p, sizeof(p), rel);
	fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	ATF_REQUIRE_MSG(fd >= 0, "%s: %s", p, strerror(errno));
	if (content != NULL)
		ATF_REQUIRE((size_t)write(fd, content, strlen(content)) ==
		    strlen(content));
	ATF_REQUIRE(fchown(fd, uid, uid) == 0);
	ATF_REQUIRE(fchmod(fd, mode) == 0);
	close(fd);
}

static void
lw_dir(struct fx *f, const char *rel, mode_t mode, uid_t uid)
{
	char p[PATH_MAX];

	lw_path(f, p, sizeof(p), rel);
	ATF_REQUIRE_MSG(mkdir(p, 0700) == 0 || errno == EEXIST, "%s: %s", p,
	    strerror(errno));
	ATF_REQUIRE(chown(p, uid, uid) == 0);
	ATF_REQUIRE(chmod(p, mode) == 0);
}

/* A sparse lower file of size bytes with one byte at each end. */
static void
lw_big(struct fx *f, const char *rel, off_t size)
{
	char p[PATH_MAX];
	int fd;

	lw_path(f, p, sizeof(p), rel);
	fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	ATF_REQUIRE(fd >= 0);
	/* Real blocks, so a copy reads them (the cases measure copies). */
	{
		char *buf;
		off_t off;
		size_t bs = 1024 * 1024;

		buf = malloc(bs);
		ATF_REQUIRE(buf != NULL);
		memset(buf, 'b', bs);
		for (off = 0; off < size; off += (off_t)bs)
			ATF_REQUIRE(pwrite(fd, buf, bs, off) == (ssize_t)bs);
		free(buf);
	}
	close(fd);
}

static void
user_tests(uid_t *uid, gid_t *gid)
{
	struct passwd *pw;

	pw = getpwnam("tests");
	ATF_REQUIRE_MSG(pw != NULL, "the tests user is missing");
	*uid = pw->pw_uid;
	*gid = pw->pw_gid;
}

/* The upper node of a view path (staging, as the host sees it). */
static int
up_stat(struct fx *f, const char *vpath, struct stat *st)
{

	return (fstatat(f->upperfd, vpath + 1, st, AT_SYMLINK_NOFOLLOW));
}

static bool
up_empty_but_tmp(struct fx *f)
{
	struct dirent *de;
	DIR *d;
	int fd;
	bool empty;

	fd = openat(f->upperfd, ".", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(fd >= 0);
	d = fdopendir(fd);
	ATF_REQUIRE(d != NULL);
	empty = true;
	while ((de = readdir(d)) != NULL)
		if (strcmp(de->d_name, ".") != 0 &&
		    strcmp(de->d_name, "..") != 0 &&
		    strcmp(de->d_name, ".confine-tmp") != 0)
			empty = false;
	closedir(d);
	return (empty);
}

static int
nmount_kv(const char *fstype, const char *from, const char *on,
    const char *const *flags)
{
	struct iovec iov[32];
	int n;

	n = 0;
#define	KV(k, v) do {							\
	iov[n].iov_base = __DECONST(char *, (k));			\
	iov[n++].iov_len = strlen(k) + 1;				\
	iov[n].iov_base = __DECONST(char *, (v));			\
	iov[n++].iov_len = (v) == NULL ? 0 : strlen(v) + 1;		\
} while (0)
	KV("fstype", fstype);
	KV("fspath", on);
	if (from != NULL)
		KV("target", from);
	for (; flags != NULL && *flags != NULL; flags++)
		KV(*flags, NULL);
#undef KV
	return (nmount(iov, n, 0));
}

static const char *const mirror_opts[] = { "ro", "nounixbypass", "privlocks",
    NULL };

/*
 * The mirror of the host mount holding dev, its unmirrored parents first
 * (5.3.1, D18): what CF2a's mirror.c will do, for the case.
 */
static int
fx_ensure(void *arg, dev_t dev)
{
	struct fx *f = arg;
	struct statfs *mnts;
	struct stat st;
	char on[PATH_MAX];
	int i, j, n, error;
	size_t len, best;

	n = getmntinfo(&mnts, MNT_NOWAIT);
	if (n <= 0)
		return (EIO);
	error = ENOENT;
	pthread_mutex_lock(&f->mirmtx);
	for (i = 0; i < n; i++) {
		if (stat(mnts[i].f_mntonname, &st) != 0 || st.st_dev != dev ||
		    strcmp(mnts[i].f_mntonname, "/") == 0)
			continue;
		/* Parents first: every mount on the way, shortest first. */
		for (len = 2; len <= strlen(mnts[i].f_mntonname); len++) {
			best = 0;
			for (j = 0; j < n; j++) {
				if (strlen(mnts[j].f_mntonname) != len ||
				    strncmp(mnts[j].f_mntonname,
				    mnts[i].f_mntonname, len) != 0 ||
				    (mnts[i].f_mntonname[len] != '\0' &&
				    mnts[i].f_mntonname[len] != '/'))
					continue;
				snprintf(on, sizeof(on), "%s%s", f->R,
				    mnts[j].f_mntonname);
				for (best = 0; best < (size_t)f->nmirrors;
				    best++)
					if (strcmp(f->mirrors[best], on) == 0)
						break;
				if (best < (size_t)f->nmirrors)
					continue;
				if (nmount_kv("nullfs", mnts[j].f_mntonname,
				    on, mirror_opts) != 0) {
					error = errno;
					goto out;
				}
				strlcpy(f->mirrors[f->nmirrors++], on,
				    sizeof(f->mirrors[0]));
			}
		}
		error = 0;
		break;
	}
out:
	pthread_mutex_unlock(&f->mirmtx);
	return (error);
}

/* The policy: HIDE the listed paths and what is under them. */
static int
fx_policy(void *arg, const struct dq_event *ev,
    const struct dq_resolve_body *rb, const struct dq_overlay_name *n,
    struct dq_overlay_verdict *v)
{
	struct fx *f = arg;
	size_t len;
	int i;

	(void)ev;
	(void)rb;
	for (i = 0; i < f->nhide; i++) {
		len = strlen(f->hide[i]);
		if (strncmp(n->n_path, f->hide[i], len) == 0 &&
		    (n->n_path[len] == '\0' || n->n_path[len] == '/'))
			v->v_verdict = DQ_OVERLAY_HIDE;
	}
	return (0);
}

/* The actor callback: one call at a time on the socket. */
static int
fx_act(void *arg, const struct dq_overlay_mut *m)
{
	struct fx *f = arg;
	int error;

	pthread_mutex_lock(&f->actmtx);
	error = dq_overlay_actor_call(f->actorsock, m);
	pthread_mutex_unlock(&f->actmtx);
	return (error);
}

static void
fx_crash(void *arg, int point)
{
	struct fx *f = arg;

	if (point == DQ_OVERLAY_CP_COPY_JOB)
		atomic_fetch_add(&f->copyjobs, 1);
	if (point != 0 && point == f->pcountpoint &&
	    atomic_load(&f->paused)) {
		pthread_mutex_lock(&f->pmtx);
		f->pevents++;
		pthread_cond_signal(&f->pcv);
		pthread_mutex_unlock(&f->pmtx);
	}
	if (point != 0 && point == f->pausepoint) {
		f->pausepoint = 0;
		pthread_mutex_lock(&f->pmtx);
		f->pevents = 0;
		atomic_store(&f->paused, true);
		(void)write(f->pausefd, "p", 1);
		while (f->pevents < f->pwant)
			pthread_cond_wait(&f->pcv, &f->pmtx);
		atomic_store(&f->paused, false);
		pthread_mutex_unlock(&f->pmtx);
	}
	if (point == f->crashpoint) {
		/* Once: an action's own copies pass the point again. */
		f->crashpoint = 0;
		if (f->crashact != NULL)
			f->crashact(f);
		kill(getpid(), SIGKILL);
	}
}

static void
fx_serve(struct fx *f, const struct dq_event *e)
{
	size_t bodylen;

	if (dq_serve_overlay(f->o, e, dq_event_body(e, &bodylen),
	    bodylen) != 0 && errno != ESRCH)
		fprintf(stderr, "worker: event op %u: %s\n", e->de_op,
		    strerror(errno));
}

struct fx_one {
	struct fx		*f;
	const struct dq_event	*e;
	pthread_t		 t;
	bool			 started;
};

static void *
fx_serve_thread(void *arg)
{
	struct fx_one *one = arg;

	fx_serve(one->f, one->e);
	return (NULL);
}

/*
 * One read can return several records.  While a pause counts a crash
 * point (pcountpoint), every record of the read is served on its own
 * thread: served one after another, a record that waits on the paused
 * mutation's locks would keep the next from reaching the point, and the
 * pause would wait for it for ever (E3-ZT).  The records stay in buf until
 * every thread is joined.
 *
 * If the array cannot be allocated, or a thread cannot be created, the
 * record is served on the worker's own thread, the serial way.  That is the
 * shape that can wait for ever at the pause: the case then ends at its ATF
 * timeout instead of failing at once.  The fallback is there so that no
 * record is dropped; it is not a working path for the early case.
 */
static void
fx_serve_apart(struct fx *f, const void *buf, size_t n)
{
	const struct dq_event *e;
	struct fx_one *one;
	size_t i, cnt;

	cnt = 0;
	for (e = dq_event_first(buf, n); e != NULL;
	    e = dq_event_next(buf, n, e))
		cnt++;
	if ((one = calloc(cnt, sizeof(*one))) == NULL) {
		for (e = dq_event_first(buf, n); e != NULL;
		    e = dq_event_next(buf, n, e))
			fx_serve(f, e);
		return;
	}
	i = 0;
	for (e = dq_event_first(buf, n); e != NULL;
	    e = dq_event_next(buf, n, e), i++) {
		one[i].f = f;
		one[i].e = e;
		one[i].started = pthread_create(&one[i].t, NULL,
		    fx_serve_thread, &one[i]) == 0;
		if (!one[i].started)
			fx_serve(f, e);
	}
	for (i = 0; i < cnt; i++)
		if (one[i].started)
			pthread_join(one[i].t, NULL);
	free(one);
}

/* The workers: kevent(2) on the queue, every record to the overlay. */
static void *
fx_worker(void *arg)
{
	struct fx *f = arg;
	struct kevent ev[2], got;
	const struct dq_event *e;
	size_t len;
	ssize_t n;
	void *buf;
	int kq, maxio;

	len = sizeof(maxio);
	if (sysctlbyname("kern.dq.max_io", &maxio, &len, NULL, 0) != 0)
		maxio = 65536;
	len = MAX(DQ_RESOLVE_EVENT_MAX, (size_t)maxio + 4096);
	buf = malloc(len);
	kq = kqueue();
	if (buf == NULL || kq < 0)
		return (NULL);
	EV_SET(&ev[0], f->q, EVFILT_READ, EV_ADD, 0, 0, NULL);
	EV_SET(&ev[1], f->stop[0], EVFILT_READ, EV_ADD, 0, 0, NULL);
	if (kevent(kq, ev, 2, NULL, 0, NULL) != 0)
		return (NULL);
	for (;;) {
		if (kevent(kq, NULL, 0, &got, 1, NULL) != 1)
			continue;
		if ((int)got.ident == f->stop[0])
			break;
		if (dq_read_events(f->q, buf, len, &n) != 0)
			continue;	/* EAGAIN: another worker took it */
		if (atomic_load(&f->paused) && f->pcountpoint == 0) {
			pthread_mutex_lock(&f->pmtx);
			for (e = dq_event_first(buf, (size_t)n); e != NULL;
			    e = dq_event_next(buf, (size_t)n, e))
				f->pevents++;
			pthread_cond_signal(&f->pcv);
			pthread_mutex_unlock(&f->pmtx);
		}
		if (atomic_load(&f->paused) && f->pcountpoint != 0) {
			fx_serve_apart(f, buf, (size_t)n);
			continue;
		}
		for (e = dq_event_first(buf, (size_t)n); e != NULL;
		    e = dq_event_next(buf, (size_t)n, e))
			fx_serve(f, e);
	}
	close(kq);
	free(buf);
	return (NULL);
}

/* The jail descriptor jail_set(2) writes (see fx_env). */
static int fx_jdword[PAGE_SIZE / sizeof(int)] __aligned(PAGE_SIZE);
static int *const fx_jdbuf = fx_jdword;

/* A fault's stack on stderr, for the report (no debugger in guests). */
static void
fx_fault(int sig)
{
	void *pcs[64];
	int n;

	n = backtrace(pcs, nitems(pcs));
	backtrace_symbols_fd(pcs, n, STDERR_FILENO);
	signal(sig, SIG_DFL);
	raise(sig);
}

#define	FX_STEP(...)	fprintf(stderr, "fx: " __VA_ARGS__)

/*
 * The environment (what CF2a's session setup makes).
 */
/*
 * The large cases' room: their lower files (real blocks) and, at most, the
 * same again in staging (the copies).  A guest root too small for them
 * (vm-provider's ROOT_SIZE) is the guest's setup, not the overlay's
 * failure: skip with the token vm-provider counts as not a pass.
 */
static void
need_space(off_t lower)
{
	struct statfs sfs;
	uintmax_t avail, need;

	ATF_REQUIRE(statfs(FX_BASE, &sfs) == 0);
	avail = (uintmax_t)sfs.f_bavail * sfs.f_bsize;
	need = 2 * (uintmax_t)lower;
	if (avail < need)
		atf_tc_skip("DEFERRED_GUEST_SETUP: needs %ju MiB free under "
		    FX_BASE ", has %ju MiB (vm-provider ROOT_SIZE)",
		    need >> 20, avail >> 20);
}

static void
fx_env(struct fx *f, size_t stage_mb)
{
	struct statfs sfs;
	char p[PATH_MAX], *s;
	struct stat st;
	FILE *fp;
	int i;

	signal(SIGSEGV, fx_fault);
	signal(SIGBUS, fx_fault);
	FX_STEP("env\n");
	memset(f, 0, sizeof(*f));
	f->md = -1;
	f->jd = f->q = f->actorsock = -1;
	f->lowerfd = f->upperfd = f->metafd = f->devfd = -1;
	f->rootfd = f->cwdfd = -1;
	pthread_mutex_init(&f->mirmtx, NULL);
	pthread_mutex_init(&f->actmtx, NULL);
	ATF_REQUIRE_MSG(stat("/.confine", &st) == 0 && S_ISDIR(st.st_mode),
	    "/.confine is missing (etc/mtree/BSD.root.dist)");
	strlcpy(f->S, FX_BASE "/cf1.XXXXXX", sizeof(f->S));
	ATF_REQUIRE(mkdtemp(f->S) != NULL);
	ATF_REQUIRE(chmod(f->S, 0755) == 0);
	fp = fopen(FX_ENVFILE, "w");
	ATF_REQUIRE(fp != NULL);
	fprintf(fp, "%s\n", f->S);
	fclose(fp);
	snprintf(f->lw, sizeof(f->lw), "%s/lw", f->S);
	snprintf(f->st, sizeof(f->st), "%s/st", f->S);
	snprintf(f->R, sizeof(f->R), "%s/R", f->S);
	ATF_REQUIRE(mkdir(f->lw, 0755) == 0 && mkdir(f->st, 0700) == 0 &&
	    mkdir(f->R, 0755) == 0);

	/* Staging: its own file system (5.2.1). */
	ATF_REQUIRE(statfs("/", &sfs) == 0);
	f->zfs = strcmp(sfs.f_fstypename, "zfs") == 0;
	if (f->zfs) {
		strlcpy(p, sfs.f_mntfromname, sizeof(p));
		if ((s = strchr(p, '/')) != NULL)
			*s = '\0';
		snprintf(f->ds, sizeof(f->ds), "%s/%s", p,
		    strrchr(f->S, '/') + 1);
		for (i = 0; f->ds[i] != '\0'; i++)
			if (f->ds[i] == '.')
				f->ds[i] = '-';
		xsystem("zfs create -o mountpoint=%s -o setuid=off %s", f->st,
		    f->ds);
	} else {
		snprintf(f->img, sizeof(f->img), "%s.img", f->S);
		xsystem("truncate -s %zum %s", stage_mb, f->img);
		snprintf(p, sizeof(p), "mdconfig -a -t vnode -f %s", f->img);
		fp = popen(p, "r");
		ATF_REQUIRE(fp != NULL);
		ATF_REQUIRE(fscanf(fp, "md%d", &f->md) == 1);
		pclose(fp);
		xsystem("newfs -U /dev/md%d >/dev/null", f->md);
		xsystem("mount -o nosuid /dev/md%d %s", f->md, f->st);
	}
	snprintf(p, sizeof(p), "%s/upper", f->st);
	ATF_REQUIRE(mkdir(p, 0755) == 0);
	snprintf(p, sizeof(p), "%s/meta", f->st);
	ATF_REQUIRE(mkdir(p, 0700) == 0);

	/* R (5.2.2): the root mirror, devfs, fdescfs, staging. */
	ATF_REQUIRE_MSG(nmount_kv("nullfs", "/", f->R, mirror_opts) == 0,
	    "nullfs of /: %s", strerror(errno));
	snprintf(p, sizeof(p), "%s/dev", f->R);
	ATF_REQUIRE(nmount_kv("devfs", NULL, p, NULL) == 0);
	xsystem("devfs -m %s/dev ruleset 4 && devfs -m %s/dev rule applyset",
	    f->R, f->R);
	if (statfs("/dev/fd", &sfs) == 0 &&
	    strcmp(sfs.f_fstypename, "fdescfs") == 0) {
		snprintf(p, sizeof(p), "%s/dev/fd", f->R);
		ATF_REQUIRE(nmount_kv("fdescfs", NULL, p, NULL) == 0);
	}
	/*
	 * Staging straight at R/.confine (FX_UPPER_REAL), not on a tmpfs
	 * there as 5.2.2 lays it out: unmounting a nullfs over UFS or ZFS
	 * that sits on a tmpfs, then the tmpfs, is a WITNESS reversal
	 * (tmpfs -> ufs at the nullfs's vflush, ufs -> tmpfs at the
	 * tmpfs's, the covered vnodes first) that vm-provider stops a run
	 * on; CF2a's seal meets it (recorded for CF2a).  The overlay takes
	 * the prefix from its layout either way.
	 */
	snprintf(p, sizeof(p), "%s" FX_UPPER_REAL, f->R);
	{
		char up[PATH_MAX];

		snprintf(up, sizeof(up), "%s/upper", f->st);
		ATF_REQUIRE(nmount_kv("nullfs", up, p, NULL) == 0);
	}

	/* The jail at R. */
	{
		struct iovec iov[12];
		int n = 0;
		char name[64];

		snprintf(name, sizeof(name), "cf1-%d", getpid());
#define	JIOV(s, l) do {							\
	iov[n].iov_base = __DECONST(char *, (s));			\
	iov[n++].iov_len = (l);						\
} while (0)
		JIOV("path", sizeof("path"));
		JIOV(f->R, strlen(f->R) + 1);
		JIOV("name", sizeof("name"));
		JIOV(name, strlen(name) + 1);
		JIOV("persist", sizeof("persist"));
		JIOV(NULL, 0);
		/*
		 * jail_set(2) copies the descriptor out holding the jail's
		 * mutex, so a write fault on the word panics an INVARIANTS
		 * kernel ("page fault with non-sleepable locks held"), as it
		 * did here after system(3) had forked this process and left
		 * its stack copy-on-write.  The word is wired and written
		 * first (5bsd-issues 2026-12-16-jail-set-desc-copyout-under-
		 * prison-mutex.md).
		 */
		JIOV("desc", sizeof("desc"));
		JIOV(fx_jdbuf, sizeof(*fx_jdbuf));
#undef JIOV
		*fx_jdbuf = -1;
		ATF_REQUIRE(mlock(fx_jdbuf, sizeof(*fx_jdbuf)) == 0);
		f->jid = jail_set(iov, n, JAIL_CREATE | JAIL_OWN_DESC);
		ATF_REQUIRE_MSG(f->jid > 0, "jail_set: %s", strerror(errno));
		f->jd = *fx_jdbuf;
		(void)munlock(fx_jdbuf, sizeof(*fx_jdbuf));
	}
}

/* Unmount everything under S (deepest first), staging, the scratch. */
static void
fx_env_cleanup(const char *S)
{
	struct statfs *m;
	char cmd[PATH_MAX * 2];
	size_t sl;
	int i, n, n0, pass;
	bool any;

	sl = strlen(S);
	/* One unmount per pass: as many passes as mounts there were. */
	n0 = getmntinfo(&m, MNT_NOWAIT);
	for (pass = 0; pass <= n0; pass++) {
		any = false;
		n = getmntinfo(&m, MNT_NOWAIT);
		/* The longest name first: children before their parents. */
		{
			size_t best = 0;
			int bi = -1;

			for (i = 0; i < n; i++)
				if (strncmp(m[i].f_mntonname, S, sl) == 0 &&
				    (m[i].f_mntonname[sl] == '/' ||
				    m[i].f_mntonname[sl] == '\0') &&
				    strlen(m[i].f_mntonname) >= best) {
					best = strlen(m[i].f_mntonname);
					bi = i;
				}
			if (bi >= 0) {
				any = true;
				if (strcmp(m[bi].f_fstypename, "zfs") == 0) {
					snprintf(cmd, sizeof(cmd),
					    "zfs destroy -r %s",
					    m[bi].f_mntfromname);
					(void)system(cmd);
				} else
					(void)unmount(m[bi].f_mntonname,
					    MNT_FORCE);
			}
		}
		if (!any)
			break;
	}
	snprintf(cmd, sizeof(cmd), "for u in $(mdconfig -l -v | awk '$4 == "
	    "\"%s.img\" { print $1 }'); do mdconfig -d -u $u; done", S);
	(void)system(cmd);
	snprintf(cmd, sizeof(cmd), "chflags -R 0 %s 2>/dev/null; rm -rf %s "
	    "%s.img", S, S, S);
	(void)system(cmd);
}

static void
fx_env_done(struct fx *f)
{

	if (f->jd >= 0)
		close(f->jd);	/* the owning descriptor removes the jail */
	f->jd = -1;
	fx_env_cleanup(f->S);
	unlink(FX_ENVFILE);
}

/*
 * The controller (what CF2b's session controller does).
 */
static void
fx_ctl(struct fx *f, uint32_t flags, uid_t uid, gid_t gid)
{
	struct dq_overlay_layout l;
	char p[PATH_MAX];
	int sv[2], i, cpus, inflight;
	size_t len;
	pid_t pid;

	FX_STEP("ctl\n");
	f->uid = uid;
	f->gid = gid;
	/*
	 * Staging and R are confine's own (host_secrets hides the staging
	 * root, R2-H1): the view never shows them.
	 */
	f->nhide = 0;
	strlcpy(f->hide[f->nhide++], f->st, PATH_MAX);
	strlcpy(f->hide[f->nhide++], f->R, PATH_MAX);
	f->q = dq_open();
	ATF_REQUIRE_MSG(f->q >= 0, "dq_open: %s", strerror(errno));
	ATF_REQUIRE(dq_queue_set_flags(f->q, DQ_QF_NODEADLINE, 0, NULL) == 0);
	ATF_REQUIRE(fcntl(f->q, F_SETFL, O_NONBLOCK) == 0);
	f->lowerfd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	snprintf(p, sizeof(p), "%s/upper", f->st);
	f->upperfd = open(p, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	snprintf(p, sizeof(p), "%s/meta", f->st);
	f->metafd = open(p, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	snprintf(p, sizeof(p), "%s/dev", f->R);
	f->devfd = open(p, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	ATF_REQUIRE(f->lowerfd >= 0 && f->upperfd >= 0 && f->metafd >= 0 &&
	    f->devfd >= 0);

	/* The actor: the session's credential, in the jail. */
	ATF_REQUIRE(socketpair(PF_LOCAL, SOCK_SEQPACKET | SOCK_CLOEXEC, 0,
	    sv) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		gid_t g = gid;

		close(sv[0]);
		/* The socket and the jail descriptor only (see fx_run_as). */
		{
			int hs, hj;

			if ((hs = fcntl(sv[1], F_DUPFD, 64)) < 0 ||
			    (hj = fcntl(f->jd, F_DUPFD, 64)) < 0 ||
			    dup2(hs, 3) < 0 || dup2(hj, 4) < 0)
				_exit(1);
		}
		closefrom(5);
		if (jail_attach_jd(4) != 0) {
			fprintf(stderr, "actor: jail_attach_jd: %s\n",
			    strerror(errno));
			_exit(1);
		}
		close(4);
		/* Its own descriptor of upper, opened in the jail. */
		if (open(FX_UPPER_REAL, O_RDONLY | O_DIRECTORY | O_CLOEXEC) !=
		    4)
			_exit(1);
		if (setgroups(1, &g) != 0 || setgid(gid) != 0 ||
		    setuid(uid) != 0)
			_exit(1);
		_exit(dq_overlay_actor_serve(3, 4) == 0 ? 0 : 1);
	}
	close(sv[1]);
	f->actorsock = sv[0];
	f->actorpid = pid;

	memset(&l, 0, sizeof(l));
	l.ol_lowerfd = f->lowerfd;
	l.ol_upperfd = f->upperfd;
	l.ol_metafd = f->metafd;
	l.ol_devfd = f->devfd;
	l.ol_lower_real = "";
	l.ol_upper_real = FX_UPPER_REAL;
	l.ol_dev_real = "/dev";
	FX_STEP("create\n");
	f->o = dq_overlay_create(f->q, &l, flags);
	ATF_REQUIRE_MSG(f->o != NULL, "dq_overlay_create: %s",
	    strerror(errno));
	ATF_REQUIRE(dq_overlay_set_actor(f->o, fx_act, f) == 0);
	ATF_REQUIRE(dq_overlay_set_policy(f->o, fx_policy, f) == 0);
	ATF_REQUIRE(dq_overlay_set_mirror(f->o, fx_ensure, f) == 0);
	ATF_REQUIRE(dq_overlay_set_crashhook(f->o, fx_crash, f) == 0);
	ATF_REQUIRE_MSG(dq_overlay_reconcile(f->o) == 0, "reconcile: %s",
	    strerror(errno));
	FX_STEP("root\n");
	ATF_REQUIRE_MSG(dq_overlay_root(f->o, "/", &f->rootfd, &f->cwdfd) ==
	    0, "dq_overlay_root: %s", strerror(errno));

	/* Workers: min(kern.smp.cpus, kern.dq.max_inflight_per_object). */
	len = sizeof(cpus);
	ATF_REQUIRE(sysctlbyname("kern.smp.cpus", &cpus, &len, NULL, 0) == 0);
	len = sizeof(inflight);
	if (sysctlbyname("kern.dq.max_inflight_per_object", &inflight, &len,
	    NULL, 0) != 0 || inflight < 1)
		inflight = cpus;
	f->nwork = MIN(cpus, inflight);
	ATF_REQUIRE(pipe2(f->stop, O_CLOEXEC) == 0);
	f->work = calloc((size_t)f->nwork, sizeof(*f->work));
	ATF_REQUIRE(f->work != NULL);
	for (i = 0; i < f->nwork; i++)
		ATF_REQUIRE(pthread_create(&f->work[i], NULL, fx_worker, f) ==
		    0);
}

static void
fx_ctl_done(struct fx *f)
{
	int i, st;

	FX_STEP("ctl done\n");
	if (f->work != NULL) {
		(void)write(f->stop[1], "x", 1);
		for (i = 0; i < f->nwork; i++)
			pthread_join(f->work[i], NULL);
		free(f->work);
		f->work = NULL;
		close(f->stop[0]);
		close(f->stop[1]);
	}
	FX_STEP("destroy\n");
	dq_overlay_destroy(f->o);
	f->o = NULL;
	if (f->actorsock >= 0) {
		close(f->actorsock);
		(void)waitpid(f->actorpid, &st, 0);
	}
	f->actorsock = -1;
	if (f->rootfd >= 0)
		close(f->rootfd);
	if (f->cwdfd >= 0)
		close(f->cwdfd);
	close(f->q);
	close(f->lowerfd);
	close(f->upperfd);
	close(f->metafd);
	close(f->devfd);
	f->q = f->rootfd = f->cwdfd = -1;
}

/*
 * The program: a pdfork(2) child in the jail with the session's
 * credential (or root), attached with the overlay's root and working
 * directory, running fn; its report comes back over a pipe.  Returns
 * its wait status.
 */
static int
fx_run_as(struct fx *f, uid_t uid, gid_t gid, cfn_t *fn, struct cres *out)
{
	int ready[2], go[2], res[2], hs[2], ha[2], pd, st, hfd;
	ssize_t n;
	pid_t pid;
	char c;

	FX_STEP("run\n");
	memset(out, 0, sizeof(*out));
	ATF_REQUIRE(pipe(ready) == 0 && pipe(go) == 0 && pipe(res) == 0 &&
	    pipe(hs) == 0 && pipe(ha) == 0);
	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		struct cres r;
		gid_t g = gid;

		close(ready[0]);
		close(go[1]);
		close(res[0]);
		/*
		 * Only the pipes (DQ_ATTACH_F_NODIRS, and no queue), and the
		 * jail descriptor until the jail is entered: no directory of
		 * the host is open across jail_attach.  6 and 7 are a case's
		 * handshake with the host (hostlock).
		 */
		{
			int from[6] = { ready[1], go[0], res[1], hs[1], ha[0],
			    f->jd };
			int hi[6], i;

			/* Above 3..8 first, so no dup2 overwrites a source. */
			for (i = 0; i < 6; i++)
				if ((hi[i] = fcntl(from[i], F_DUPFD, 64)) < 0)
					_exit(120);
			for (i = 0; i < 6; i++)
				if (dup2(hi[i], 3 + i) < 0)
					_exit(120);
		}
		closefrom(9);
		if (jail_attach_jd(8) != 0) {
			fprintf(stderr, "program: jail_attach_jd: %s\n",
			    strerror(errno));
			_exit(121);
		}
		close(8);
		if (uid != 0 && (setgroups(1, &g) != 0 || setgid(gid) != 0 ||
		    setuid(uid) != 0))
			_exit(122);
		if (write(3, "r", 1) != 1 || read(4, &c, 1) != 1)
			_exit(123);
		memset(&r, 0, sizeof(r));
		fn(f, &r);
		(void)write(5, &r, sizeof(r));
		_exit(0);
	}
	close(ready[1]);
	close(go[0]);
	close(res[1]);
	if (read(ready[0], &c, 1) != 1) {
		(void)waitpid(pid, &st, 0);
		atf_tc_fail("the program died before it was ready: status %#x "
		    "(exit 120 descriptors, 121 jail_attach_jd, 122 "
		    "credential)", st);
	}
	ATF_REQUIRE_MSG(dq_attach_starts_flags(f->q, pd, f->rootfd, f->cwdfd,
	    DQ_ATTACH_F_NODIRS) == 0, "attach: %s", strerror(errno));
	FX_STEP("attached\n");
	ATF_REQUIRE(write(go[1], "g", 1) == 1);
	close(hs[1]);
	close(ha[0]);
	f->pausefd = ha[1];
	if (f->hostlock != NULL && read(hs[0], &c, 1) == 1) {
		hfd = open(f->hostlock, O_RDONLY);
		f->hostlock_errno = hfd < 0 ? errno :
		    flock(hfd, LOCK_EX | LOCK_NB) == 0 ? 0 : errno;
		if (hfd >= 0)
			close(hfd);
		(void)write(ha[1], "a", 1);
	}
	n = read(res[0], out, sizeof(*out));
	FX_STEP("reported %zd\n", n);
	ATF_REQUIRE(waitpid(pid, &st, 0) == pid);
	close(ready[0]);
	close(go[1]);
	close(res[0]);
	close(hs[0]);
	close(ha[1]);
	close(pd);
	if (n != (ssize_t)sizeof(*out))
		memset(out, 0, sizeof(*out));
	return (st);
}

static int
fx_run(struct fx *f, cfn_t *fn, struct cres *out)
{

	return (fx_run_as(f, f->uid, f->gid, fn, out));
}

/* The change set, as kind:path lines. */
struct chlist {
	int		 n;
	uint32_t	 kind[64];
	char		 path[64][PATH_MAX];
	char		 origin[64][PATH_MAX];
	struct dq_overlay_change ch[64];
};

static int
ch_cb(void *arg, const struct dq_overlay_change *c)
{
	struct chlist *l = arg;

	if (l->n < 64) {
		l->kind[l->n] = c->c_kind;
		strlcpy(l->path[l->n], c->c_path, PATH_MAX);
		strlcpy(l->origin[l->n], c->c_origin != NULL ? c->c_origin :
		    "", PATH_MAX);
		l->ch[l->n] = *c;
		l->n++;
	}
	return (0);
}

static void
changes(struct fx *f, struct chlist *l)
{

	memset(l, 0, sizeof(*l));
	ATF_REQUIRE(dq_overlay_changes(f->o, ch_cb, l) == 0);
}

/* The changes of a kind under the case's lower tree (prefix). */
static int
ch_count(const struct chlist *l, uint32_t kind, const char *path)
{
	int i, n;

	for (i = n = 0; i < l->n; i++)
		if (l->kind[i] == kind && (path == NULL ||
		    strcmp(l->path[i], path) == 0))
			n++;
	return (n);
}

static int
read_all(const char *path, char *buf, size_t len)
{
	ssize_t n;
	int fd;

	fd = open(path, O_RDONLY);
	if (fd < 0)
		return (-1);
	n = read(fd, buf, len - 1);
	close(fd);
	if (n < 0)
		return (-1);
	buf[n] = '\0';
	return (0);
}

/* The program's view of the case's lower tree. */
static void
vp(struct fx *f, char *out, size_t len, const char *rel)
{

	snprintf(out, len, "%s/%s", f->lw, rel);
}

#define	CASE_BEGIN(name, desc)						\
ATF_TC_WITH_CLEANUP(name);						\
ATF_TC_HEAD(name, tc)							\
{									\
	atf_tc_set_md_var(tc, "descr", desc);				\
	atf_tc_set_md_var(tc, "require.user", "root");			\
}									\
ATF_TC_CLEANUP(name, tc)						\
{									\
	char S[PATH_MAX];						\
	FILE *fp;							\
									\
	fp = fopen(FX_ENVFILE, "r");					\
	if (fp != NULL && fgets(S, sizeof(S), fp) != NULL) {		\
		S[strcspn(S, "\n")] = '\0';				\
		if (strncmp(S, "/var/tmp/cf1.", 13) == 0)		\
			fx_env_cleanup(S);				\
	}								\
	if (fp != NULL)							\
		fclose(fp);						\
}									\
ATF_TC_BODY(name, tc)

/*
 * The large-file cases: kyua's bound is an outer one for a loaded TCG
 * guest (gigabytes copied and hashed); the cases themselves wait on
 * events, never on this timer.
 */
#define	CASE_BEGIN_LONG(name, desc)					\
ATF_TC_WITH_CLEANUP(name);						\
ATF_TC_HEAD(name, tc)							\
{									\
	atf_tc_set_md_var(tc, "descr", desc);				\
	atf_tc_set_md_var(tc, "require.user", "root");			\
	atf_tc_set_md_var(tc, "timeout", "3600");			\
}									\
ATF_TC_CLEANUP(name, tc)						\
{									\
	char S[PATH_MAX];						\
	FILE *fp;							\
									\
	fp = fopen(FX_ENVFILE, "r");					\
	if (fp != NULL && fgets(S, sizeof(S), fp) != NULL) {		\
		S[strcspn(S, "\n")] = '\0';				\
		if (strncmp(S, "/var/tmp/cf1.", 13) == 0)		\
			fx_env_cleanup(S);				\
	}								\
	if (fp != NULL)							\
		fclose(fp);						\
}									\
ATF_TC_BODY(name, tc)

/*
 * rev 1: reads and copy-up.
 */
static void
c_read(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];

	vp(f, p, sizeof(p), "a");
	REC(r, read_all(p, r->s[0], sizeof(r->s[0])));
}

CASE_BEGIN(read_lower, "a lower file reads as lower; upper stays empty")
{
	struct fx f;
	struct cres r;

	fx_env(&f, 256);
	lw_file(&f, "a", 0644, 0, "lower-a\n");
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_read, &r));
	ATF_CHECK_EQ_MSG(0, r.v[0], "read: %s", strerror((int)r.v[0]));
	ATF_CHECK_STREQ("lower-a\n", r.s[0]);
	ATF_CHECK(up_empty_but_tmp(&f));
	fx_ctl_done(&f);
	fx_env_done(&f);
}

static void
c_write(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];
	int fd;

	vp(f, p, sizeof(p), "a");
	fd = open(p, O_WRONLY | O_TRUNC);
	REC(r, fd);
	if (fd >= 0) {
		REC(r, write(fd, "upper-a\n", 8));
		close(fd);
	}
	REC(r, read_all(p, r->s[0], sizeof(r->s[0])));
}

CASE_BEGIN(write_lower_copies_up, "a write-open copies up; lower unchanged; "
    "change set MODIFIED with the lower file's hash")
{
	struct fx f;
	struct cres r;
	struct chlist l;
	char p[PATH_MAX], buf[64];
	int i;

	fx_env(&f, 256);
	lw_file(&f, "a", 0666, 0, "lower-a\n");
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_write, &r));
	for (i = 0; i < 3; i++)
		ATF_CHECK_EQ_MSG(0, r.v[i], "step %d: %s", i,
		    strerror((int)r.v[i]));
	ATF_CHECK_STREQ("upper-a\n", r.s[0]);
	lw_path(&f, p, sizeof(p), "a");
	ATF_REQUIRE(read_all(p, buf, sizeof(buf)) == 0);
	ATF_CHECK_STREQ("lower-a\n", buf);
	changes(&f, &l);
	ATF_CHECK_EQ(1, ch_count(&l, DQ_OVERLAY_C_MODIFIED, p));
	for (i = 0; i < l.n; i++)
		if (strcmp(l.path[i], p) == 0) {
			uint8_t h[32];
			SHA256_CTX ctx;

			/* The base: the lower file's content hash. */
			SHA256_Init(&ctx);
			SHA256_Update(&ctx, "lower-a\n", 8);
			SHA256_Final(h, &ctx);
			ATF_CHECK(l.ch[i].c_hasbase && l.ch[i].c_base.b_hashed);
			ATF_CHECK_EQ(8, l.ch[i].c_base.b_size);
			ATF_CHECK(memcmp(h, l.ch[i].c_base.b_sha256, 32) == 0);
		}
	fx_ctl_done(&f);
	fx_env_done(&f);
}

static void
c_write_refused(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];

	vp(f, p, sizeof(p), "a");
	REC(r, open(p, O_WRONLY));
	vp(f, p, sizeof(p), "b");
	REC(r, open(p, O_RDWR));
}

CASE_BEGIN(write_refused_no_copy, "a write-open the kernel refuses (0444, "
    "root's 0644 as tests) is EACCES before any copy: upper stays empty")
{
	struct fx f;
	struct cres r;
	struct chlist l;
	uid_t uid;
	gid_t gid;

	user_tests(&uid, &gid);
	fx_env(&f, 256);
	lw_file(&f, "a", 0444, uid, "a\n");
	lw_file(&f, "b", 0644, 0, "b\n");
	fx_ctl(&f, 0, uid, gid);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_write_refused, &r));
	ATF_CHECK_EQ_MSG(EACCES, r.v[0], "0444: %s", strerror((int)r.v[0]));
	ATF_CHECK_EQ_MSG(EACCES, r.v[1], "root 0644: %s",
	    strerror((int)r.v[1]));
	ATF_CHECK(up_empty_but_tmp(&f));
	changes(&f, &l);
	ATF_CHECK_EQ(0, l.n);
	fx_ctl_done(&f);
	fx_env_done(&f);
}

static void
c_creat(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];
	int fd;

	vp(f, p, sizeof(p), "d/new");
	fd = open(p, O_WRONLY | O_CREAT | O_EXCL, 0640);
	REC(r, fd);
	if (fd >= 0)
		close(fd);
	vp(f, p, sizeof(p), "d/old");
	REC(r, open(p, O_WRONLY | O_CREAT | O_EXCL, 0640));
}

CASE_BEGIN(creat_in_lower_dir, "O_CREAT in a lower-only directory: upper "
    "has the parent with lower's metadata and the file with the program's "
    "uid; O_CREAT|O_EXCL of a lower name is EEXIST")
{
	struct fx f;
	struct cres r;
	struct stat st, lst;
	char p[PATH_MAX];
	uid_t uid;
	gid_t gid;

	user_tests(&uid, &gid);
	fx_env(&f, 256);
	lw_dir(&f, "d", 0775, uid);
	lw_file(&f, "d/old", 0644, 0, "old\n");
	fx_ctl(&f, 0, uid, gid);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_creat, &r));
	ATF_CHECK_EQ_MSG(0, r.v[0], "create: %s", strerror((int)r.v[0]));
	ATF_CHECK_EQ_MSG(EEXIST, r.v[1], "O_EXCL lower: %s",
	    strerror((int)r.v[1]));
	vp(&f, p, sizeof(p), "d");
	ATF_REQUIRE(up_stat(&f, p, &st) == 0);
	lw_path(&f, p, sizeof(p), "d");
	ATF_REQUIRE(stat(p, &lst) == 0);
	ATF_CHECK_EQ(lst.st_uid, st.st_uid);
	ATF_CHECK_EQ(lst.st_mode, st.st_mode);
	vp(&f, p, sizeof(p), "d/new");
	ATF_REQUIRE(up_stat(&f, p, &st) == 0);
	ATF_CHECK_EQ(uid, st.st_uid);
	vp(&f, p, sizeof(p), "d/old");
	ATF_CHECK(up_stat(&f, p, &st) != 0);
	fx_ctl_done(&f);
	fx_env_done(&f);
}

static void
c_unlink(struct fx *f, struct cres *r)
{
	struct dirent *de;
	struct stat st;
	char p[PATH_MAX];
	DIR *d;

	vp(f, p, sizeof(p), "x");
	REC(r, unlink(p));
	REC(r, stat(p, &st));
	vp(f, p, sizeof(p), "");
	d = opendir(p);
	VAL(r, d != NULL);
	VAL(r, 0);
	while (d != NULL && (de = readdir(d)) != NULL)
		if (strcmp(de->d_name, "x") == 0)
			r->v[r->n - 1]++;
	if (d != NULL)
		closedir(d);
}

CASE_BEGIN(unlink_lower, "unlink of a lower file: stat ENOENT, the listing "
    "omits it, the change set has DELETED")
{
	struct fx f;
	struct cres r;
	struct chlist l;
	char p[PATH_MAX];

	fx_env(&f, 256);
	lw_file(&f, "x", 0644, 0, "x\n");
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_unlink, &r));
	ATF_CHECK_EQ_MSG(0, r.v[0], "unlink: %s", strerror((int)r.v[0]));
	ATF_CHECK_EQ(ENOENT, r.v[1]);
	ATF_CHECK_EQ(1, r.v[2]);
	ATF_CHECK_EQ_MSG(0, r.v[3], "listed %jd times", (intmax_t)r.v[3]);
	changes(&f, &l);
	vp(&f, p, sizeof(p), "x");
	ATF_CHECK_EQ(1, ch_count(&l, DQ_OVERLAY_C_DELETED, p));
	lw_path(&f, p, sizeof(p), "x");
	ATF_CHECK(access(p, F_OK) == 0);
	fx_ctl_done(&f);
	fx_env_done(&f);
}

static void
c_unlink_sticky(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];

	vp(f, p, sizeof(p), "t/other");
	REC(r, unlink(p));
	REC(r, access(p, F_OK));
}

CASE_BEGIN(unlink_sticky_eperm, "unlink of another user's file in a sticky "
    "directory: EPERM from the actor; the placeholder is gone; no change")
{
	struct fx f;
	struct cres r;
	struct chlist l;
	struct stat st;
	char p[PATH_MAX];
	uid_t uid;
	gid_t gid;

	user_tests(&uid, &gid);
	fx_env(&f, 256);
	lw_dir(&f, "t", 01777, 0);
	/*
	 * Not writable by the user: ZFS, as Solaris, lets a user who may
	 * write a file remove it from a sticky directory.
	 */
	lw_file(&f, "t/other", 0644, 0, "o\n");
	fx_ctl(&f, 0, uid, gid);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_unlink_sticky, &r));
	ATF_CHECK_EQ_MSG(EPERM, r.v[0], "unlink: %s", strerror((int)r.v[0]));
	ATF_CHECK_EQ(0, r.v[1]);
	vp(&f, p, sizeof(p), "t/other");
	ATF_CHECK_MSG(up_stat(&f, p, &st) != 0, "the placeholder stayed");
	changes(&f, &l);
	ATF_CHECK_EQ(0, ch_count(&l, DQ_OVERLAY_C_DELETED, NULL) +
	    ch_count(&l, DQ_OVERLAY_C_MODIFIED, NULL) +
	    ch_count(&l, DQ_OVERLAY_C_CREATED, NULL));
	fx_ctl_done(&f);
	fx_env_done(&f);
}

static void
c_rmdir(struct fx *f, struct cres *r)
{
	struct dirent *de;
	char p[PATH_MAX];
	DIR *d;

	vp(f, p, sizeof(p), "full");
	REC(r, rmdir(p));
	vp(f, p, sizeof(p), "empty");
	REC(r, rmdir(p));
	REC(r, mkdir(p, 0755));
	/* The new directory is opaque: the lower entries do not show. */
	vp(f, p, sizeof(p), "full/sub");
	REC(r, rmdir(p));		/* a lower, empty directory */
	REC(r, mkdir(p, 0755));
	d = opendir(p);
	VAL(r, 0);
	while (d != NULL && (de = readdir(d)) != NULL)
		if (strcmp(de->d_name, ".") != 0 &&
		    strcmp(de->d_name, "..") != 0)
			r->v[r->n - 1]++;
	if (d != NULL)
		closedir(d);
}

CASE_BEGIN(rmdir_rules, "rmdir of a non-empty merged directory is ENOTEMPTY; "
    "rmdir then mkdir makes an opaque directory")
{
	struct fx f;
	struct cres r;

	fx_env(&f, 256);
	lw_dir(&f, "full", 0755, 0);
	lw_file(&f, "full/f", 0644, 0, "f\n");
	lw_dir(&f, "full/sub", 0755, 0);
	lw_dir(&f, "empty", 0755, 0);
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_rmdir, &r));
	ATF_CHECK_EQ_MSG(ENOTEMPTY, r.v[0], "rmdir full: %s",
	    strerror((int)r.v[0]));
	ATF_CHECK_EQ_MSG(0, r.v[1], "rmdir empty: %s", strerror((int)r.v[1]));
	ATF_CHECK_EQ_MSG(0, r.v[2], "mkdir: %s", strerror((int)r.v[2]));
	ATF_CHECK_EQ_MSG(0, r.v[3], "rmdir sub: %s", strerror((int)r.v[3]));
	ATF_CHECK_EQ_MSG(0, r.v[4], "mkdir sub: %s", strerror((int)r.v[4]));
	ATF_CHECK_EQ(0, r.v[5]);
	fx_ctl_done(&f);
	fx_env_done(&f);
}

/*
 * rev 2: rename and link (C2).
 */
static void
c_mv_ln(struct fx *f, struct cres *r)
{
	struct stat st;
	char p[PATH_MAX], q[PATH_MAX];

	vp(f, p, sizeof(p), "m");
	vp(f, q, sizeof(q), "m2");
	REC(r, rename(p, q));
	REC(r, read_all(q, r->s[0], sizeof(r->s[0])));
	REC(r, access(p, F_OK));
	vp(f, p, sizeof(p), "l");
	vp(f, q, sizeof(q), "l2");
	REC(r, link(p, q));
	REC(r, read_all(p, r->s[1], sizeof(r->s[1])));
	REC(r, read_all(q, r->s[2], sizeof(r->s[2])));
	REC(r, stat(q, &st));
	VAL(r, st.st_nlink);
}

CASE_BEGIN(rename_and_link_lower, "mv of a lower file keeps its content; ln "
    "of a lower file: both read in full, st_nlink 2 on the upper copy")
{
	struct fx f;
	struct cres r;

	fx_env(&f, 256);
	lw_file(&f, "m", 0644, 0, "content-m\n");
	lw_file(&f, "l", 0644, 0, "content-l\n");
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_mv_ln, &r));
	ATF_CHECK_EQ_MSG(0, r.v[0], "rename: %s", strerror((int)r.v[0]));
	ATF_CHECK_STREQ("content-m\n", r.s[0]);
	ATF_CHECK_EQ(ENOENT, r.v[2]);
	ATF_CHECK_EQ_MSG(0, r.v[3], "link: %s", strerror((int)r.v[3]));
	ATF_CHECK_STREQ("content-l\n", r.s[1]);
	ATF_CHECK_STREQ("content-l\n", r.s[2]);
	ATF_CHECK_EQ(2, r.v[7]);
	fx_ctl_done(&f);
	fx_env_done(&f);
}

static void
c_rename_rules(struct fx *f, struct cres *r)
{
	char p[PATH_MAX], q[PATH_MAX];

	/* Onto another user's lower name in a sticky directory. */
	vp(f, p, sizeof(p), "t/mine");
	vp(f, q, sizeof(q), "t/theirs");
	REC(r, rename(p, q));
	/* Onto a lower uchg file. */
	vp(f, q, sizeof(q), "imm");
	vp(f, p, sizeof(p), "src");
	REC(r, rename(p, q));
	/* A file onto a lower directory. */
	vp(f, q, sizeof(q), "dir");
	REC(r, rename(p, q));
	/* A directory onto a lower non-empty directory. */
	vp(f, p, sizeof(p), "srcdir");
	vp(f, q, sizeof(q), "full");
	REC(r, rename(p, q));
	REC(r, read_all(q, r->s[0], sizeof(r->s[0])));
}

/*
 * The rename verdict of an immutable file: uchg where the file system has
 * it (UFS), schg where it has only that (ZFS: EOPNOTSUPP for uchg).  The
 * kernel refuses both the same way.
 */
static int
make_immutable(const char *p)
{

	if (chflags(p, UF_IMMUTABLE) == 0)
		return (0);
	if (errno != EOPNOTSUPP)
		return (-1);
	return (chflags(p, SF_IMMUTABLE));
}

CASE_BEGIN(rename_kernel_verdicts, "rename onto lower targets: the kernel's "
    "EPERM (sticky, uchg), EISDIR, ENOTEMPTY; nothing changed")
{
	struct fx f;
	struct cres r;
	struct chlist l;
	char p[PATH_MAX];
	uid_t uid;
	gid_t gid;

	user_tests(&uid, &gid);
	fx_env(&f, 256);
	lw_dir(&f, "t", 01777, 0);
	lw_file(&f, "t/mine", 0644, uid, "m\n");
	lw_file(&f, "t/theirs", 0644, 0, "t\n");
	lw_file(&f, "imm", 0666, uid, "i\n");
	lw_path(&f, p, sizeof(p), "imm");
	ATF_REQUIRE(make_immutable(p) == 0);
	lw_file(&f, "src", 0644, uid, "s\n");
	lw_dir(&f, "dir", 0755, uid);
	lw_dir(&f, "srcdir", 0755, uid);
	lw_dir(&f, "full", 0755, uid);
	lw_file(&f, "full/x", 0644, uid, "x\n");
	ATF_REQUIRE(chmod(f.lw, 0777) == 0);
	fx_ctl(&f, 0, uid, gid);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_rename_rules, &r));
	ATF_CHECK_EQ_MSG(EPERM, r.v[0], "sticky: %s", strerror((int)r.v[0]));
	ATF_CHECK_EQ_MSG(EPERM, r.v[1], "uchg: %s", strerror((int)r.v[1]));
	ATF_CHECK_EQ_MSG(EISDIR, r.v[2], "onto a dir: %s",
	    strerror((int)r.v[2]));
	ATF_CHECK_EQ_MSG(ENOTEMPTY, r.v[3], "onto a full dir: %s",
	    strerror((int)r.v[3]));
	changes(&f, &l);
	ATF_CHECK_EQ(0, ch_count(&l, DQ_OVERLAY_C_DELETED, NULL) +
	    ch_count(&l, DQ_OVERLAY_C_CREATED, NULL) +
	    ch_count(&l, DQ_OVERLAY_C_MODIFIED, NULL));
	lw_path(&f, p, sizeof(p), "imm");
	(void)chflags(p, 0);
	fx_ctl_done(&f);
	fx_env_done(&f);
}

/*
 * rev 3 D1: a directory rename is a redirect.
 */
static void
c_redirect(struct fx *f, struct cres *r)
{
	struct dirent *de;
	struct stat a, b;
	char p[PATH_MAX], q[PATH_MAX], q2[PATH_MAX], n[PATH_MAX];
	DIR *d;
	int fd;

	vp(f, p, sizeof(p), "ld");
	vp(f, q, sizeof(q), "nd");
	REC(r, stat(p, &a));
	REC(r, rename(p, q));
	REC(r, stat(q, &b));
	VAL(r, a.st_ino == b.st_ino && a.st_dev == b.st_dev);
	REC(r, access(p, F_OK));
	d = opendir(q);
	VAL(r, 0);
	while (d != NULL && (de = readdir(d)) != NULL)
		if (strcmp(de->d_name, "f1") == 0 ||
		    strcmp(de->d_name, "f2") == 0)
			r->v[r->n - 1]++;
	if (d != NULL)
		closedir(d);
	snprintf(n, sizeof(n), "%s/f1", q);
	REC(r, read_all(n, r->s[0], sizeof(r->s[0])));
	snprintf(n, sizeof(n), "%s/n", q);
	fd = open(n, O_WRONLY | O_CREAT, 0644);
	REC(r, fd);
	if (fd >= 0)
		close(fd);
	vp(f, q2, sizeof(q2), "nd2");
	REC(r, rename(q, q2));
	snprintf(n, sizeof(n), "%s/f2", q2);
	REC(r, read_all(n, r->s[1], sizeof(r->s[1])));
	snprintf(n, sizeof(n), "%s/n", q2);
	REC(r, access(n, F_OK));
}

CASE_BEGIN(redirect_dir_rename, "rev 3 D1: mv of a lower directory: no EXDEV, "
    "the listing and st_ino kept, the old name ENOENT, one DIR_REDIRECT; a "
    "second rename keeps the first origin")
{
	struct fx f;
	struct cres r;
	struct chlist l;
	char p[PATH_MAX], o[PATH_MAX];
	int i;

	fx_env(&f, 256);
	lw_dir(&f, "ld", 0755, 0);
	lw_file(&f, "ld/f1", 0644, 0, "one\n");
	lw_file(&f, "ld/f2", 0644, 0, "two\n");
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_redirect, &r));
	for (i = 0; i < 3; i++)
		ATF_CHECK_EQ_MSG(0, r.v[i], "step %d: %s", i,
		    strerror((int)r.v[i]));
	ATF_CHECK_EQ_MSG(1, r.v[3], "st_ino changed");
	ATF_CHECK_EQ(ENOENT, r.v[4]);
	ATF_CHECK_EQ(2, r.v[5]);
	ATF_CHECK_STREQ("one\n", r.s[0]);
	ATF_CHECK_EQ_MSG(0, r.v[7], "create: %s", strerror((int)r.v[7]));
	ATF_CHECK_EQ_MSG(0, r.v[8], "second rename: %s",
	    strerror((int)r.v[8]));
	ATF_CHECK_STREQ("two\n", r.s[1]);
	ATF_CHECK_EQ(0, r.v[10]);
	changes(&f, &l);
	vp(&f, p, sizeof(p), "nd2");
	lw_path(&f, o, sizeof(o), "ld");
	ATF_CHECK_EQ(1, ch_count(&l, DQ_OVERLAY_C_REDIRECT, NULL));
	for (i = 0; i < l.n; i++)
		if (l.kind[i] == DQ_OVERLAY_C_REDIRECT) {
			ATF_CHECK_STREQ(p, l.path[i]);
			ATF_CHECK_STREQ(o, l.origin[i]);
		}
	ATF_CHECK_EQ(0, ch_count(&l, DQ_OVERLAY_C_DELETED, NULL));
	fx_ctl_done(&f);
	fx_env_done(&f);
}

static void
c_redirect_verdicts(struct fx *f, struct cres *r)
{
	char p[PATH_MAX], q[PATH_MAX];

	vp(f, p, sizeof(p), "t/theirs");
	vp(f, q, sizeof(q), "t/moved");
	REC(r, rename(p, q));
	vp(f, p, sizeof(p), "u");
	vp(f, q, sizeof(q), "u2");
	REC(r, rename(p, q));
	vp(f, p, sizeof(p), "t/theirs/f");
	REC(r, access(p, F_OK));
}

CASE_BEGIN(redirect_kernel_verdict, "rev 3.1 R5-M4: renaming another user's "
    "lower directory in a sticky directory, and a uchg one, is the actor's "
    "EPERM; nothing changed")
{
	struct fx f;
	struct cres r;
	struct chlist l;
	char p[PATH_MAX];
	uid_t uid;
	gid_t gid;

	user_tests(&uid, &gid);
	fx_env(&f, 256);
	lw_dir(&f, "t", 01777, 0);
	lw_dir(&f, "t/theirs", 0777, 0);
	lw_file(&f, "t/theirs/f", 0644, 0, "f\n");
	lw_dir(&f, "u", 0777, uid);
	lw_path(&f, p, sizeof(p), "u");
	ATF_REQUIRE(make_immutable(p) == 0);
	ATF_REQUIRE(chmod(f.lw, 0777) == 0);
	fx_ctl(&f, 0, uid, gid);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_redirect_verdicts, &r));
	ATF_CHECK_EQ_MSG(EPERM, r.v[0], "sticky: %s", strerror((int)r.v[0]));
	ATF_CHECK_EQ_MSG(EPERM, r.v[1], "uchg: %s", strerror((int)r.v[1]));
	ATF_CHECK_EQ(0, r.v[2]);
	changes(&f, &l);
	ATF_CHECK_EQ(0, ch_count(&l, DQ_OVERLAY_C_REDIRECT, NULL));
	(void)chflags(p, 0);
	fx_ctl_done(&f);
	fx_env_done(&f);
}

/*
 * Crash points (5.3.6; R5-M4): the controller runs in a child that kills
 * itself at the point; a new controller reconciles.
 */
static void
c_crash_rename(struct fx *f, struct cres *r)
{
	char p[PATH_MAX], q[PATH_MAX];

	vp(f, p, sizeof(p), "c");
	vp(f, q, sizeof(q), "c2");
	REC(r, rename(p, q));
	vp(f, p, sizeof(p), "cd");
	vp(f, q, sizeof(q), "cd2");
	REC(r, rename(p, q));
}

static void
crash_run(struct fx *f, int point, cfn_t *fn)
{
	struct cres r;
	pid_t pid;
	int st;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		f->crashpoint = point;
		fx_ctl(f, 0, 0, 0);
		(void)fx_run(f, fn, &r);
		_exit(0);	/* the point was not reached */
	}
	ATF_REQUIRE(waitpid(pid, &st, 0) == pid);
	ATF_REQUIRE_MSG(WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL,
	    "the controller did not stop at point %d (status %#x)", point, st);
}

/*
 * A staged file's rename (the source in upper: CF2b M2 renames a lower
 * file by a placeholder and a fill instead, pinned by crash_fill_*).
 */
static void
c_crash_rename_upper(struct fx *f, struct cres *r)
{
	char p[PATH_MAX], q[PATH_MAX];
	int fd;

	vp(f, p, sizeof(p), "c");
	fd = open(p, O_WRONLY | O_APPEND);	/* copies "c" up */
	REC(r, fd);
	if (fd >= 0)
		close(fd);
	vp(f, q, sizeof(q), "c2");
	REC(r, rename(p, q));
}

CASE_BEGIN(crash_after_actor_rename, "intent without commit: a controller "
    "killed after the actor's rename of a staged file; reconcile commits it")
{
	struct fx f;
	struct cres r;
	struct chlist l;
	char p[PATH_MAX];

	fx_env(&f, 256);
	lw_file(&f, "c", 0644, 0, "c\n");
	crash_run(&f, DQ_OVERLAY_CP_MUT_ACTED, c_crash_rename_upper);
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_read, &r));	/* serves after it */
	changes(&f, &l);
	vp(&f, p, sizeof(p), "c2");
	ATF_CHECK_EQ(1, ch_count(&l, DQ_OVERLAY_C_CREATED, p));
	vp(&f, p, sizeof(p), "c");
	ATF_CHECK_EQ(1, ch_count(&l, DQ_OVERLAY_C_DELETED, p));
	fx_ctl_done(&f);
	fx_env_done(&f);
}

CASE_BEGIN(crash_redirect_renamed, "R5-M4: killed after the actor's "
    "renameat of a redirect, before its records: reconcile commits it from "
    "the intent")
{
	struct fx f;
	struct cres r;
	struct chlist l;
	char p[PATH_MAX];

	fx_env(&f, 256);
	lw_file(&f, "c", 0644, 0, "c\n");
	lw_dir(&f, "cd", 0755, 0);
	lw_file(&f, "cd/in", 0644, 0, "in\n");
	f.crashpoint = 0;
	{
		/* The file rename first commits; the directory's crashes. */
		crash_run(&f, DQ_OVERLAY_CP_REDIRECT_RENAMED, c_crash_rename);
	}
	fx_ctl(&f, 0, 0, 0);
	(void)fx_run(&f, c_read, &r);
	changes(&f, &l);
	vp(&f, p, sizeof(p), "cd2");
	ATF_CHECK_EQ(1, ch_count(&l, DQ_OVERLAY_C_REDIRECT, p));
	fx_ctl_done(&f);
	fx_env_done(&f);
}

static void
c_list_cd(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];

	vp(f, p, sizeof(p), "cd/in");
	REC(r, read_all(p, r->s[0], sizeof(r->s[0])));
	vp(f, p, sizeof(p), "cd2");
	REC(r, access(p, F_OK));
}

CASE_BEGIN(crash_redirect_copied, "R5-M4: killed after the metadata-only "
    "copy and the intent, before the renameat: aborted, the copy removed, "
    "the old name as before, no whiteout")
{
	struct fx f;
	struct cres r;
	struct chlist l;
	struct stat st;
	char p[PATH_MAX];

	fx_env(&f, 256);
	lw_file(&f, "c", 0644, 0, "c\n");
	lw_dir(&f, "cd", 0755, 0);
	lw_file(&f, "cd/in", 0644, 0, "in\n");
	crash_run(&f, DQ_OVERLAY_CP_REDIRECT_COPIED, c_crash_rename);
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_list_cd, &r));
	ATF_CHECK_EQ(0, r.v[0]);
	ATF_CHECK_STREQ("in\n", r.s[0]);
	ATF_CHECK_EQ(ENOENT, r.v[1]);
	vp(&f, p, sizeof(p), "cd");
	ATF_CHECK_MSG(up_stat(&f, p, &st) != 0, "the copy stayed");
	changes(&f, &l);
	ATF_CHECK_EQ(0, ch_count(&l, DQ_OVERLAY_C_REDIRECT, NULL));
	vp(&f, p, sizeof(p), "cd");
	ATF_CHECK_EQ(0, ch_count(&l, DQ_OVERLAY_C_DELETED, p));
	fx_ctl_done(&f);
	fx_env_done(&f);
}

static void
c_copy_then_crash(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];
	int fd;

	vp(f, p, sizeof(p), "k");
	fd = open(p, O_WRONLY | O_APPEND);
	REC(r, fd);
	if (fd >= 0) {
		REC(r, write(fd, "more\n", 5));
		close(fd);
	}
	/* Then something that crashes the controller. */
	vp(f, p, sizeof(p), "c");
	REC(r, unlink(p));
}

CASE_BEGIN(crash_after_copyup, "index: a controller killed after a copy-up; "
    "the reload replays it and the change set lists it")
{
	struct fx f;
	struct chlist l;
	char p[PATH_MAX];

	fx_env(&f, 256);
	lw_file(&f, "k", 0644, 0, "k\n");
	lw_file(&f, "c", 0644, 0, "c\n");
	crash_run(&f, DQ_OVERLAY_CP_MUT_ACTED, c_copy_then_crash);
	fx_ctl(&f, 0, 0, 0);
	changes(&f, &l);
	vp(&f, p, sizeof(p), "k");
	ATF_CHECK_EQ(1, ch_count(&l, DQ_OVERLAY_C_MODIFIED, p));
	vp(&f, p, sizeof(p), "c");
	ATF_CHECK_EQ(1, ch_count(&l, DQ_OVERLAY_C_DELETED, p));
	fx_ctl_done(&f);
	fx_env_done(&f);
}

/*
 * Views and names.
 */
static void
c_listing(struct fx *f, struct cres *r)
{
	struct dirent *de;
	struct stat st;
	char p[PATH_MAX], q[PATH_MAX];
	DIR *d;
	int fd, i, seen, mism;

	vp(f, p, sizeof(p), "ls");
	d = opendir(p);
	VAL(r, d != NULL);
	seen = mism = 0;
	errno = 0;
	i = 0;
	while (d != NULL && (de = readdir(d)) != NULL) {
		if (i++ == 1) {
			/* Created mid-listing: not in this snapshot. */
			vp(f, q, sizeof(q), "ls/late");
			fd = open(q, O_WRONLY | O_CREAT, 0644);
			if (fd >= 0)
				close(fd);
		}
		if (strcmp(de->d_name, "late") == 0)
			seen += 100;
		else if (strcmp(de->d_name, ".") != 0 &&
		    strcmp(de->d_name, "..") != 0)
			seen++;
		snprintf(q, sizeof(q), "%s/%s", p, de->d_name);
		if (lstat(q, &st) != 0 || st.st_ino != de->d_fileno)
			mism++;
	}
	VAL(r, seen);
	VAL(r, mism);
	r->v[60] = errno;	/* why the first listing ended */
	if (d != NULL) {
		rewinddir(d);
		seen = 0;
		while ((de = readdir(d)) != NULL)
			if (strcmp(de->d_name, "late") == 0)
				seen++;
		closedir(d);
	}
	VAL(r, seen);
}

CASE_BEGIN(listing_snapshot, "readdir: complete and duplicate-free with an "
    "entry created mid-listing, which shows after a rewind; d_fileno is "
    "stat's st_ino for upper and lower names")
{
	struct fx f;
	struct cres r;
	char p[PATH_MAX];
	int i;

	fx_env(&f, 256);
	lw_dir(&f, "ls", 0777, 0);
	for (i = 0; i < 6; i++) {
		snprintf(p, sizeof(p), "ls/f%d", i);
		lw_file(&f, p, 0666, 0, "x\n");
	}
	lw_dir(&f, "ls/sub", 0755, 0);
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_listing, &r));
	ATF_CHECK_EQ(1, r.v[0]);
	ATF_CHECK_EQ_MSG(7, r.v[1], "entries %jd (errno %s)", (intmax_t)r.v[1],
	    strerror((int)r.v[60]));
	ATF_CHECK_EQ_MSG(0, r.v[2], "%jd d_fileno mismatches",
	    (intmax_t)r.v[2]);
	ATF_CHECK_EQ(1, r.v[3]);
	fx_ctl_done(&f);
	fx_env_done(&f);
}

static void
c_hidden(struct fx *f, struct cres *r)
{
	struct dirent *de;
	struct stat st;
	char p[PATH_MAX];
	DIR *d;

	vp(f, p, sizeof(p), "secret");
	REC(r, stat(p, &st));
	REC(r, open(p, O_RDONLY));
	vp(f, p, sizeof(p), "secret/inner");
	REC(r, stat(p, &st));
	vp(f, p, sizeof(p), "");
	d = opendir(p);
	VAL(r, 0);
	while (d != NULL && (de = readdir(d)) != NULL)
		if (strcmp(de->d_name, "secret") == 0)
			r->v[r->n - 1]++;
	if (d != NULL)
		closedir(d);
}

CASE_BEGIN(hidden_names, "a name the policy hides is ENOENT and not listed "
    "(5.3.7; the other_jails class is one such)")
{
	struct fx f;
	struct cres r;

	fx_env(&f, 256);
	lw_dir(&f, "secret", 0755, 0);
	lw_file(&f, "secret/inner", 0644, 0, "s\n");
	fx_ctl(&f, 0, 0, 0);
	vp(&f, f.hide[f.nhide++], PATH_MAX, "secret");
	ATF_REQUIRE_EQ(0, fx_run(&f, c_hidden, &r));
	ATF_CHECK_EQ(ENOENT, r.v[0]);
	ATF_CHECK_EQ(ENOENT, r.v[1]);
	ATF_CHECK_EQ(ENOENT, r.v[2]);
	ATF_CHECK_EQ(0, r.v[3]);
	fx_ctl_done(&f);
	fx_env_done(&f);
}

static void
c_readonly(struct fx *f, struct cres *r)
{
	char p[PATH_MAX], q[PATH_MAX];

	vp(f, p, sizeof(p), "a");
	REC(r, open(p, O_WRONLY));
	REC(r, open(p, O_RDONLY | O_TRUNC));
	REC(r, unlink(p));
	vp(f, q, sizeof(q), "b");
	REC(r, rename(p, q));
	REC(r, mkdir(q, 0755));
	REC(r, open(q, O_WRONLY | O_CREAT, 0644));
	REC(r, chmod(p, 0600));
	REC(r, symlink("x", q));
	REC(r, link(p, q));
	REC(r, truncate(p, 0));
}

CASE_BEGIN(readonly_overlay, "DQ_OVERLAY_F_READONLY: every mutation and every "
    "write open is EROFS")
{
	struct fx f;
	struct cres r;
	int i;

	fx_env(&f, 256);
	lw_file(&f, "a", 0666, 0, "a\n");
	fx_ctl(&f, DQ_OVERLAY_F_READONLY, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_readonly, &r));
	for (i = 0; i < r.n; i++)
		ATF_CHECK_EQ_MSG(EROFS, r.v[i], "call %d: %s", i,
		    strerror((int)r.v[i]));
	ATF_CHECK(up_empty_but_tmp(&f));
	fx_ctl_done(&f);
	fx_env_done(&f);
}

static void
c_symlinks(struct fx *f, struct cres *r)
{
	char p[PATH_MAX], q[PATH_MAX];

	/* An absolute link made in the session: inside the view. */
	vp(f, p, sizeof(p), "abs");
	vp(f, q, sizeof(q), "target");
	REC(r, symlink(q, p));
	REC(r, read_all(p, r->s[0], sizeof(r->s[0])));
	/* A link leaving the view's root: ".." stops at the root. */
	vp(f, p, sizeof(p), "up");
	REC(r, symlink("../../../../../../../../../../etc/passwd", p));
	REC(r, read_all(p, r->s[1], sizeof(r->s[1])));
	REC(r, read_all("/etc/passwd", r->s[2], sizeof(r->s[2])));
}

CASE_BEGIN(symlinks_in_view, "symbolic links made in the session resolve in "
    "the view, \"..\" clamped at its root")
{
	struct fx f;
	struct cres r;

	fx_env(&f, 256);
	lw_file(&f, "target", 0644, 0, "the-target\n");
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_symlinks, &r));
	ATF_CHECK_EQ(0, r.v[0]);
	ATF_CHECK_STREQ("the-target\n", r.s[0]);
	ATF_CHECK_EQ(0, r.v[2]);
	ATF_CHECK_EQ(0, r.v[3]);
	ATF_CHECK_STREQ(r.s[2], r.s[1]);
	fx_ctl_done(&f);
	fx_env_done(&f);
}

static void
c_misc(struct fx *f, struct cres *r)
{
	struct stat st;
	char p[PATH_MAX], q[PATH_MAX];
	int fd;

	/* fchmod of a lower file's descriptor: the mirror is read-only. */
	vp(f, p, sizeof(p), "a");
	fd = open(p, O_RDONLY);
	REC(r, fd);
	REC(r, fchmod(fd, 0600));
	if (fd >= 0)
		close(fd);
	/* A lower FIFO. */
	vp(f, p, sizeof(p), "fifo");
	REC(r, open(p, O_RDONLY | O_NONBLOCK));
	/* revoke(2) of a regular file. */
	vp(f, p, sizeof(p), "a");
	REC(r, revoke(p));
	/* /.confine/upper is another name of the view; no lower alias. */
	vp(f, p, sizeof(p), "made");
	fd = open(p, O_WRONLY | O_CREAT, 0644);
	REC(r, fd);
	if (fd >= 0) {
		(void)write(fd, "made\n", 5);
		close(fd);
	}
	snprintf(q, sizeof(q), FX_UPPER_REAL "%s", p);
	REC(r, read_all(q, r->s[0], sizeof(r->s[0])));
	{
		struct stat a, b;

		REC(r, stat(p, &a));
		REC(r, stat(q, &b));
		VAL(r, a.st_ino == b.st_ino && a.st_dev == b.st_dev);
	}
	snprintf(q, sizeof(q), "/.confine/lower%s", p);
	REC(r, stat(q, &st));
	/* /proc: empty, ENOENT beneath (rev 3.3). */
	REC(r, stat("/proc/curproc", &st));
	REC(r, open("/proc/1/status", O_RDONLY));
	{
		struct dirent *de;
		DIR *d;

		d = opendir("/proc");
		VAL(r, d != NULL);
		VAL(r, 0);
		while (d != NULL && (de = readdir(d)) != NULL)
			if (strcmp(de->d_name, ".") != 0 &&
			    strcmp(de->d_name, "..") != 0)
				r->v[r->n - 1]++;
		if (d != NULL)
			closedir(d);
	}
}

CASE_BEGIN(misc_rows, "fchmod of a lower file EROFS (D14); a lower FIFO "
    "EACCES (D17); revoke of a file EINVAL (D22); /.confine/upper/X is X "
    "(H9), /.confine/lower ENOENT; /proc empty, ENOENT beneath")
{
	struct fx f;
	struct cres r;
	char p[PATH_MAX];

	fx_env(&f, 256);
	lw_file(&f, "a", 0644, 0, "a\n");
	lw_path(&f, p, sizeof(p), "fifo");
	ATF_REQUIRE(mkfifo(p, 0666) == 0);
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_misc, &r));
	ATF_CHECK_EQ(0, r.v[0]);
	ATF_CHECK_EQ_MSG(EROFS, r.v[1], "fchmod: %s", strerror((int)r.v[1]));
	ATF_CHECK_EQ_MSG(EACCES, r.v[2], "fifo: %s", strerror((int)r.v[2]));
	ATF_CHECK_EQ_MSG(EINVAL, r.v[3], "revoke: %s", strerror((int)r.v[3]));
	ATF_CHECK_EQ(0, r.v[4]);
	ATF_CHECK_EQ_MSG(0, r.v[5], "alias read: %s", strerror((int)r.v[5]));
	ATF_CHECK_STREQ("made\n", r.s[0]);
	ATF_CHECK_EQ(1, r.v[8]);
	ATF_CHECK_EQ(ENOENT, r.v[9]);
	ATF_CHECK_EQ(ENOENT, r.v[10]);
	ATF_CHECK_EQ(ENOENT, r.v[11]);
	ATF_CHECK_EQ(1, r.v[12]);
	ATF_CHECK_EQ_MSG(0, r.v[13], "/proc lists %jd", (intmax_t)r.v[13]);
	fx_ctl_done(&f);
	fx_env_done(&f);
}

static void
c_dirchmod(struct fx *f, struct cres *r)
{
	struct stat st;
	char p[PATH_MAX];
	int fd;

	vp(f, p, sizeof(p), "dm");
	fd = open(p, O_RDONLY | O_DIRECTORY);
	REC(r, fd);
	REC(r, fchmod(fd, 0700));
	REC(r, fstat(fd, &st));
	VAL(r, st.st_mode & ALLPERMS);
	REC(r, stat(p, &st));
	VAL(r, st.st_mode & ALLPERMS);
	if (fd >= 0)
		close(fd);
}

CASE_BEGIN(dir_fchmod_served, "fchmod of a served directory: applied in upper, "
    "fstat and stat show it, the lower directory unchanged")
{
	struct fx f;
	struct cres r;
	struct stat st;
	char p[PATH_MAX];

	fx_env(&f, 256);
	lw_dir(&f, "dm", 0755, 0);
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_dirchmod, &r));
	ATF_CHECK_EQ(0, r.v[0]);
	ATF_CHECK_EQ_MSG(0, r.v[1], "fchmod: %s", strerror((int)r.v[1]));
	ATF_CHECK_EQ(0700, r.v[3]);
	ATF_CHECK_EQ(0700, r.v[5]);
	vp(&f, p, sizeof(p), "dm");
	ATF_REQUIRE(up_stat(&f, p, &st) == 0);
	ATF_CHECK_EQ(0700, st.st_mode & ALLPERMS);
	lw_path(&f, p, sizeof(p), "dm");
	ATF_REQUIRE(stat(p, &st) == 0);
	ATF_CHECK_EQ(0755, st.st_mode & ALLPERMS);
	fx_ctl_done(&f);
	fx_env_done(&f);
}

static void
c_stdev(struct fx *f, struct cres *r)
{
	struct stat a, b, d1, d2;
	char p[PATH_MAX], q[PATH_MAX];
	int fd;

	vp(f, p, sizeof(p), "sd/file");
	REC(r, stat(p, &a));
	fd = open(p, O_RDONLY);
	REC(r, fstat(fd, &b));
	VAL(r, a.st_dev == b.st_dev && a.st_ino == b.st_ino);
	if (fd >= 0)
		close(fd);
	vp(f, p, sizeof(p), "sd");
	REC(r, stat(p, &d1));
	vp(f, q, sizeof(q), "sd/newdir");
	REC(r, mkdir(q, 0755));
	REC(r, stat(q, &d2));
	VAL(r, d1.st_dev == d2.st_dev);
	vp(f, q, sizeof(q), "sd/newdir/new");
	fd = open(q, O_WRONLY | O_CREAT, 0644);
	REC(r, fd);
	if (fd >= 0) {
		REC(r, write(fd, "staged\n", 7));
		REC(r, fstat(fd, &a));
		close(fd);
	}
	REC(r, stat(q, &b));
	VAL(r, a.st_dev == b.st_dev && a.st_ino == b.st_ino);
	/* find -xdev: descends into the new directory. */
	{
		char cmd[PATH_MAX * 2];
		FILE *fp;

		snprintf(cmd, sizeof(cmd), "find %s -xdev -name new", p);
		fp = popen(cmd, "r");
		VAL(r, fp != NULL);
		r->s[0][0] = '\0';
		if (fp != NULL) {
			(void)fgets(r->s[0], sizeof(r->s[0]), fp);
			VAL(r, pclose(fp));
		}
		/* du -x: counts the new directory (one device). */
		snprintf(cmd, sizeof(cmd), "du -x %s", p);
		fp = popen(cmd, "r");
		r->s[1][0] = '\0';
		if (fp != NULL) {
			char line[PATH_MAX];

			while (fgets(line, sizeof(line), fp) != NULL)
				strlcat(r->s[1], line, sizeof(r->s[1]));
			(void)pclose(fp);
		}
	}
}

CASE_BEGIN(st_dev_rules, "rev 3.1 R5-M1: a file's stat and fstat agree; a "
    "lower directory and a directory created in it show one st_dev; find "
    "-xdev and du -x descend into the new directory")
{
	struct fx f;
	struct cres r;
	char p[PATH_MAX];

	fx_env(&f, 256);
	lw_dir(&f, "sd", 0755, 0);
	lw_file(&f, "sd/file", 0644, 0, "f\n");
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_stdev, &r));
	ATF_CHECK_EQ_MSG(1, r.v[2], "stat and fstat of a lower file differ");
	ATF_CHECK_EQ_MSG(0, r.v[4], "mkdir: %s", strerror((int)r.v[4]));
	ATF_CHECK_EQ_MSG(1, r.v[6], "the two directories' st_dev differ");
	ATF_CHECK_EQ_MSG(1, r.v[11], "stat and fstat of a staged file "
	    "differ");
	vp(&f, p, sizeof(p), "sd/newdir/new\n");
	ATF_CHECK_STREQ(p, r.s[0]);
	vp(&f, p, sizeof(p), "sd/newdir\n");
	ATF_CHECK_MSG(strstr(r.s[1], p) != NULL, "du -x: %s", r.s[1]);
	fx_ctl_done(&f);
	fx_env_done(&f);
}

static void
c_devstart(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];
	int dfd, fd;

	dfd = open("/dev", O_RDONLY | O_DIRECTORY);
	REC(r, dfd);
	fd = openat(dfd, "null", O_RDONLY);
	REC(r, fd);
	if (fd >= 0)
		close(fd);
	/* Leaving devfs: the view's answer (the policy hides it). */
	snprintf(p, sizeof(p), "..%s/hid", f->lw);
	REC(r, openat(dfd, p, O_RDONLY));
	snprintf(p, sizeof(p), "..%s/vis", f->lw);
	fd = openat(dfd, p, O_RDONLY);
	REC(r, fd);
	if (fd >= 0)
		close(fd);
	REC(r, openat(dfd, "../etc/master.passwd", O_RDONLY));
	if (dfd >= 0)
		close(dfd);
	/* fdescfs, where the host has it. */
	dfd = open("/dev/fd", O_RDONLY | O_DIRECTORY);
	REC(r, dfd);
	fd = openat(dfd, "0", O_RDONLY);
	REC(r, fd);
	snprintf(p, sizeof(p), "../..%s/hid", f->lw);
	REC(r, openat(dfd, p, O_RDONLY));
}

CASE_BEGIN(real_starts_dev, "rev 3 G2 and the devfs real start: openat from "
    "/dev and /dev/fd stays real inside the mount; \"..\" out of it is the "
    "view's answer, never the mirror's file")
{
	struct fx f;
	struct cres r;
	struct statfs sfs;
	uid_t uid;
	gid_t gid;

	user_tests(&uid, &gid);
	fx_env(&f, 256);
	lw_file(&f, "hid", 0644, 0, "hidden\n");
	lw_file(&f, "vis", 0644, 0, "visible\n");
	fx_ctl(&f, 0, uid, gid);
	vp(&f, f.hide[f.nhide++], PATH_MAX, "hid");
	ATF_REQUIRE_EQ(0, fx_run(&f, c_devstart, &r));
	ATF_CHECK_EQ_MSG(0, r.v[0], "open /dev: %s", strerror((int)r.v[0]));
	ATF_CHECK_EQ_MSG(0, r.v[1], "openat null: %s", strerror((int)r.v[1]));
	ATF_CHECK_EQ_MSG(ENOENT, r.v[2], "hidden through ..: %s",
	    strerror((int)r.v[2]));
	ATF_CHECK_EQ_MSG(0, r.v[3], "visible through ..: %s",
	    strerror((int)r.v[3]));
	ATF_CHECK_EQ_MSG(EACCES, r.v[4], "master.passwd as tests: %s",
	    strerror((int)r.v[4]));
	if (statfs("/dev/fd", &sfs) == 0 &&
	    strcmp(sfs.f_fstypename, "fdescfs") == 0) {
		ATF_CHECK_EQ_MSG(0, r.v[5], "open /dev/fd: %s",
		    strerror((int)r.v[5]));
		ATF_CHECK_EQ_MSG(0, r.v[6], "openat 0: %s",
		    strerror((int)r.v[6]));
		ATF_CHECK_EQ_MSG(ENOENT, r.v[7], "hidden through ../..: %s",
		    strerror((int)r.v[7]));
	}
	fx_ctl_done(&f);
	fx_env_done(&f);
}

static void
c_exlock(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];
	int fd;

	vp(f, p, sizeof(p), "lk");
	fd = open(p, O_RDONLY | O_EXLOCK | O_NONBLOCK);
	REC(r, fd);
	if (fd >= 0)
		close(fd);
}

CASE_BEGIN(exlock_copies_up, "an O_EXLOCK read-only open of a lower file is "
    "copied up and its lock does not conflict with a host locker")
{
	struct fx f;
	struct cres r;
	struct stat st;
	char p[PATH_MAX];
	int hfd;

	fx_env(&f, 256);
	lw_file(&f, "lk", 0644, 0, "lk\n");
	lw_path(&f, p, sizeof(p), "lk");
	hfd = open(p, O_RDONLY | O_EXLOCK);
	ATF_REQUIRE(hfd >= 0);
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_exlock, &r));
	ATF_CHECK_EQ_MSG(0, r.v[0], "O_EXLOCK: %s", strerror((int)r.v[0]));
	vp(&f, p, sizeof(p), "lk");
	ATF_CHECK(up_stat(&f, p, &st) == 0);
	close(hfd);
	fx_ctl_done(&f);
	fx_env_done(&f);
}

static void
c_cpr(struct fx *f, struct cres *r)
{
	char cmd[PATH_MAX * 3];

	snprintf(cmd, sizeof(cmd), "cp -R %s/src %s/dst", f->lw, f->lw);
	VAL(r, system(cmd));
	snprintf(cmd, sizeof(cmd), "cmp %s/src/a %s/dst/a && cmp %s/src/s/b "
	    "%s/dst/s/b", f->lw, f->lw, f->lw, f->lw);
	VAL(r, system(cmd));
	snprintf(cmd, sizeof(cmd), "cp -R %s/src %s/ldir/", f->lw, f->lw);
	VAL(r, system(cmd));
}

CASE_BEGIN(cp_r_restricted, "rev 3 (needs CF-K2): cp -R, whose creations "
    "are O_RESOLVE_BENEATH, succeeds into a new and into a lower directory")
{
	struct fx f;
	struct cres r;
	struct chlist l;
	char p[PATH_MAX];

	fx_env(&f, 256);
	lw_dir(&f, "src", 0755, 0);
	lw_file(&f, "src/a", 0644, 0, "aa\n");
	lw_dir(&f, "src/s", 0755, 0);
	lw_file(&f, "src/s/b", 0644, 0, "bb\n");
	lw_dir(&f, "ldir", 0755, 0);
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_cpr, &r));
	ATF_CHECK_EQ_MSG(0, r.v[0], "cp -R: %#jx", (intmax_t)r.v[0]);
	ATF_CHECK_EQ_MSG(0, r.v[1], "cmp: %#jx", (intmax_t)r.v[1]);
	ATF_CHECK_EQ_MSG(0, r.v[2], "cp -R into lower: %#jx",
	    (intmax_t)r.v[2]);
	changes(&f, &l);
	vp(&f, p, sizeof(p), "dst/s/b");
	ATF_CHECK_EQ(1, ch_count(&l, DQ_OVERLAY_C_CREATED, p));
	vp(&f, p, sizeof(p), "ldir/src/a");
	ATF_CHECK_EQ(1, ch_count(&l, DQ_OVERLAY_C_CREATED, p));
	fx_ctl_done(&f);
	fx_env_done(&f);
}

static void
c_stage(struct fx *f, struct cres *r)
{
	char cmd[PATH_MAX * 2];

	snprintf(cmd, sizeof(cmd), "cp /usr/tests/lib/libdq/"
	    "libdq_overlay_helper %s/cap/bin/stagedtool", f->lw);
	VAL(r, system(cmd));
}

/*
 * In capability mode, from a served directory: each step's failure is
 * its own exit status (10 and up); success is fexecve's image, true(1),
 * exiting 0.
 */
static void
c_capmode(struct fx *f, struct cres *r)
{
	const char *tools[] = { "bin/lowertool", "bin/stagedtool" };
	char p[PATH_MAX], buf[16];
	void *m;
	int dfd, fd, i, st;
	pid_t pid;

	vp(f, p, sizeof(p), "cap");
	dfd = open(p, O_RDONLY | O_DIRECTORY);
	REC(r, dfd);
	for (i = 0; i < 2; i++) {
		pid = fork();
		if (pid == 0) {
			/* The helper is static: rtld would not run here. */
			char *argv[] = { __DECONST(char *, "helper"),
			    __DECONST(char *, "true"), NULL };
			char *envp[] = { NULL };

			if (cap_enter() != 0)
				_exit(10);
			if (open("/etc/passwd", O_RDONLY) >= 0 ||
			    errno != ECAPMODE)
				_exit(11);
			fd = openat(dfd, tools[i], O_RDONLY);
			if (fd < 0)
				_exit(12);
			if (read(fd, buf, 4) != 4 ||
			    memcmp(buf, "\177ELF", 4) != 0)
				_exit(13);
			m = mmap(NULL, 4096, PROT_READ | PROT_EXEC,
			    MAP_SHARED, fd, 0);
			if (m == MAP_FAILED)
				_exit(14);
			fd = openat(dfd, tools[i], O_EXEC);
			if (fd < 0)
				_exit(15);
			fexecve(fd, argv, envp);
			_exit(16);
		}
		(void)waitpid(pid, &st, 0);
		VAL(r, WIFEXITED(st) ? WEXITSTATUS(st) : 255);
	}
}

CASE_BEGIN(capability_mode, "rev 3 (needs CF-K2): in capability mode, openat "
    "from a served directory, read, mmap(PROT_EXEC) and fexecve of a lower "
    "and a staged file; open of an absolute path ECAPMODE")
{
	struct fx f;
	struct cres r, c;
	char p[PATH_MAX];

	fx_env(&f, 256);
	lw_dir(&f, "cap", 0755, 0);
	lw_dir(&f, "cap/bin", 0755, 0);
	lw_path(&f, p, sizeof(p), "cap/bin/lowertool");
	xsystem("cp /usr/tests/lib/libdq/libdq_overlay_helper %s", p);
	fx_ctl(&f, 0, 0, 0);
	/* The staged tool: written in the session. */
	ATF_REQUIRE_EQ(0, fx_run(&f, c_stage, &c));
	ATF_REQUIRE_EQ(0, c.v[0]);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_capmode, &r));
	ATF_CHECK_EQ(0, r.v[0]);
	ATF_CHECK_EQ_MSG(0, r.v[1], "lower tool: step %jd", (intmax_t)r.v[1]);
	ATF_CHECK_EQ_MSG(0, r.v[2], "staged tool: step %jd",
	    (intmax_t)r.v[2]);
	fx_ctl_done(&f);
	fx_env_done(&f);
}

static void
c_pathname(struct fx *f, struct cres *r)
{
	char cmd[PATH_MAX];
	FILE *fp;

	(void)f;
	snprintf(cmd, sizeof(cmd), "/usr/tests/lib/libdq/libdq_overlay_helper "
	    "pathname");
	fp = popen(cmd, "r");
	VAL(r, fp != NULL);
	if (fp != NULL) {
		(void)fgets(r->s[0], sizeof(r->s[0]), fp);
		VAL(r, pclose(fp));
	}
}

CASE_BEGIN(lower_image_host_path, "rev 3 D5: an unmodified lower image's "
    "KERN_PROC_PATHNAME is its host path")
{
	struct fx f;
	struct cres r;

	fx_env(&f, 256);
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_pathname, &r));
	ATF_CHECK_EQ(0, r.v[1]);
	ATF_CHECK_STREQ("/usr/tests/lib/libdq/libdq_overlay_helper\n",
	    r.s[0]);
	fx_ctl_done(&f);
	fx_env_done(&f);
}

/*
 * Linux images (D16, R5-L4): ELF files whose only Linux mark is one of
 * the kernel's brand rules, made from a FreeBSD image by editing the
 * header (the image is refused before it would run).
 */
static void
elf_make(const char *to, int osabi, const char *interp)
{

	xsystem("/usr/tests/lib/libdq/libdq_overlay_helper mkelf %s %d %s",
	    to, osabi, interp != NULL ? interp : "");
}

static void
c_exec_linux(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];
	int st;
	pid_t pid;
	int i;
	const char *names[] = { "osabi", "interp", "unbranded", "free",
	    "noexec", NULL };

	for (i = 0; names[i] != NULL; i++) {
		vp(f, p, sizeof(p), names[i]);
		pid = fork();
		if (pid == 0) {
			char *argv[] = { p, NULL };

			execv(p, argv);
			_exit(errno);
		}
		(void)waitpid(pid, &st, 0);
		VAL(r, WIFEXITED(st) ? WEXITSTATUS(st) : 255);
	}
}

CASE_BEGIN(exec_linux_refused, "D16, R5-L4: exec of an image the kernel would "
    "run as Linux (EI_OSABI, only a Linux PT_INTERP, or no brand while the "
    "fallback brand is Linux) is ENOEXEC with a review notice; a FreeBSD "
    "image runs; a Linux image without execute permission is EACCES")
{
	struct fx f;
	struct cres r;
	struct chlist l;
	char p[PATH_MAX];
	size_t len;
	int fb, old;

	fx_env(&f, 256);
	lw_path(&f, p, sizeof(p), "osabi");
	elf_make(p, 3 /* ELFOSABI_LINUX */, NULL);
	lw_path(&f, p, sizeof(p), "interp");
	elf_make(p, 0, "/lib64/ld-linux-x86-64.so.2");
	lw_path(&f, p, sizeof(p), "unbranded");
	elf_make(p, 0, NULL);
	lw_path(&f, p, sizeof(p), "free");
	xsystem("cp /usr/bin/true %s", p);
	lw_path(&f, p, sizeof(p), "noexec");
	elf_make(p, 3, NULL);
	ATF_REQUIRE(chmod(p, 0644) == 0);
	len = sizeof(old);
	fb = 3;
	ATF_REQUIRE(sysctlbyname("kern.elf64.fallback_brand", &old, &len, &fb,
	    sizeof(fb)) == 0);
	fx_ctl(&f, 0, 0, 0);
	(void)fx_run(&f, c_exec_linux, &r);
	(void)sysctlbyname("kern.elf64.fallback_brand", NULL, NULL, &old,
	    sizeof(old));
	ATF_CHECK_EQ_MSG(ENOEXEC, r.v[0], "EI_OSABI: %jd", (intmax_t)r.v[0]);
	ATF_CHECK_EQ_MSG(ENOEXEC, r.v[1], "PT_INTERP: %jd", (intmax_t)r.v[1]);
	ATF_CHECK_EQ_MSG(ENOEXEC, r.v[2], "fallback: %jd", (intmax_t)r.v[2]);
	ATF_CHECK_EQ_MSG(0, r.v[3], "FreeBSD: %jd", (intmax_t)r.v[3]);
	/* Review 1 L3: the kernel's EACCES first, no notice. */
	ATF_CHECK_EQ_MSG(EACCES, r.v[4], "not executable: %jd",
	    (intmax_t)r.v[4]);
	changes(&f, &l);
	ATF_CHECK_EQ(3, ch_count(&l, DQ_OVERLAY_C_NOTICE, NULL));
	fx_ctl_done(&f);
	fx_env_done(&f);
}

static void
c_bigwrite(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];
	int fd;

	vp(f, p, sizeof(p), "big");
	fd = open(p, O_WRONLY | O_APPEND);
	REC(r, fd);
	if (fd >= 0) {
		REC(r, write(fd, "end\n", 4));
		close(fd);
	}
}

CASE_BEGIN_LONG(copyup_no_deadline,
    "rev 3 D10: a write-open of a large lower file "
    "succeeds after its copy with kern.dq.default_deadline_ms at 1000")
{
	struct fx f;
	struct cres r;
	size_t len;
	int old, ms;

	need_space((off_t)2 * 1024 * 1024 * 1024);
	fx_env(&f, 3 * 1024);
	lw_big(&f, "big", (off_t)2 * 1024 * 1024 * 1024);
	len = sizeof(old);
	ms = 1000;
	ATF_REQUIRE(sysctlbyname("kern.dq.default_deadline_ms", &old, &len,
	    &ms, sizeof(ms)) == 0);
	fx_ctl(&f, 0, 0, 0);
	(void)fx_run(&f, c_bigwrite, &r);
	(void)sysctlbyname("kern.dq.default_deadline_ms", NULL, NULL, &old,
	    sizeof(old));
	ATF_CHECK_EQ_MSG(0, r.v[0], "open: %s", strerror((int)r.v[0]));
	ATF_CHECK_EQ(0, r.v[1]);
	fx_ctl_done(&f);
	fx_env_done(&f);
}

static void
c_copies_and_execs(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];
	pid_t kids[24];
	int i, n, st, fails;

	n = 0;
	for (i = 0; i < 4; i++) {
		kids[n] = fork();
		if (kids[n] == 0) {
			int fd;

			snprintf(p, sizeof(p), "%s/g%d", f->lw, i);
			fd = open(p, O_WRONLY | O_APPEND);
			_exit(fd < 0 ? errno : 0);
		}
		n++;
	}
	/* While they copy: 50 execs, each a kernel consultation. */
	fails = 0;
	for (i = 0; i < 50; i++) {
		pid_t pid;

		pid = fork();
		if (pid == 0) {
			int devnull = open("/dev/null", O_WRONLY);

			dup2(devnull, 1);
			execl("/bin/echo", "echo", "x", (char *)NULL);
			_exit(126);
		}
		if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) ||
		    WEXITSTATUS(st) != 0)
			fails++;
	}
	VAL(r, fails);
	for (i = 0; i < n; i++) {
		(void)waitpid(kids[i], &st, 0);
		VAL(r, WIFEXITED(st) ? WEXITSTATUS(st) : 255);
	}
}

CASE_BEGIN_LONG(exec_under_copyup, "rev 3.1 R5-M3: four 1 GiB copy-ups while "
    "/bin/echo runs 50 times: every exec runs, the opens succeed (copies "
    "run on the copy pool, never on the workers)")
{
	struct fx f;
	struct cres r;
	char p[PATH_MAX];
	int i;

	need_space((off_t)4 * 1024 * 1024 * 1024);
	fx_env(&f, 5 * 1024);
	for (i = 0; i < 4; i++) {
		snprintf(p, sizeof(p), "g%d", i);
		lw_big(&f, p, (off_t)1024 * 1024 * 1024);
	}
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_copies_and_execs, &r));
	ATF_CHECK_EQ_MSG(0, r.v[0], "%jd execs failed", (intmax_t)r.v[0]);
	for (i = 1; i <= 4; i++)
		ATF_CHECK_EQ_MSG(0, r.v[i], "open %d: %s", i,
		    strerror((int)r.v[i]));
	fx_ctl_done(&f);
	fx_env_done(&f);
}

static void
c_coalesce(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];
	pid_t kids[20];
	int i, st;
	struct passwd *pw;

	pw = getpwnam("tests");
	vp(f, p, sizeof(p), "one");
	for (i = 0; i < 20; i++) {
		kids[i] = fork();
		if (kids[i] == 0) {
			int fd;

			if (i == 0 && pw != NULL &&
			    (setgid(pw->pw_gid) != 0 ||
			    setuid(pw->pw_uid) != 0))
				_exit(200);
			fd = open(p, O_WRONLY | O_APPEND);
			_exit(fd < 0 ? errno : 0);
		}
	}
	/*
	 * The refused open is answered by its own access check, before
	 * the copy (R6-2): when it has returned, the others still wait on
	 * the copy (a 1 GiB copy and hash).
	 */
	{
		int sts[20], waiting;
		bool reaped[20];

		memset(reaped, 0, sizeof(reaped));
		(void)waitpid(kids[0], &sts[0], 0);
		reaped[0] = true;
		waiting = 0;
		for (i = 1; i < 20; i++) {
			if (waitpid(kids[i], &sts[i], WNOHANG) == kids[i])
				reaped[i] = true;
			else
				waiting++;
		}
		for (i = 0; i < 20; i++) {
			if (!reaped[i])
				(void)waitpid(kids[i], &sts[i], 0);
			st = sts[i];
			VAL(r, WIFEXITED(st) ? WEXITSTATUS(st) : 255);
		}
		VAL(r, waiting);		/* [20] */
	}
}

CASE_BEGIN_LONG(copyup_coalesced,
    "rev 3.2 R6-2: 20 processes open one 1 GiB lower "
    "file for append at once, one without permission: one copy job, 19 "
    "opens succeed, the refused one EACCES before the copy ends")
{
	struct fx f;
	struct cres r;
	struct chlist l;
	char p[PATH_MAX];
	int i;

	need_space((off_t)1024 * 1024 * 1024);
	fx_env(&f, 2 * 1024);
	lw_big(&f, "one", (off_t)1024 * 1024 * 1024);
	lw_path(&f, p, sizeof(p), "one");
	ATF_REQUIRE(chmod(p, 0644) == 0);
	fx_ctl(&f, 0, 0, 0);
	atomic_store(&f.copyjobs, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_coalesce, &r));
	ATF_CHECK_EQ_MSG(EACCES, r.v[0], "the refused open: %jd",
	    (intmax_t)r.v[0]);
	for (i = 1; i < 20; i++)
		ATF_CHECK_EQ_MSG(0, r.v[i], "open %d: %jd", i,
		    (intmax_t)r.v[i]);
	ATF_CHECK_EQ_MSG(19, r.v[20], "the refused open returned with %jd "
	    "opens still waiting on the copy", (intmax_t)r.v[20]);
	ATF_CHECK_EQ_MSG(1, atomic_load(&f.copyjobs), "%d copy jobs ran",
	    atomic_load(&f.copyjobs));
	changes(&f, &l);
	vp(&f, p, sizeof(p), "one");
	/* Opened and never written: the copy is identical, no change. */
	ATF_CHECK_EQ(0, ch_count(&l, DQ_OVERLAY_C_MODIFIED, p));
	fx_ctl_done(&f);
	fx_env_done(&f);
}

/*
 * Two views (D13; K1 privlocks): a lower file held for reading keeps the
 * lower node, a write-open gets the upper copy; their locks are not
 * mutual, and a lock through the mirror is not the host's.
 */
static void
c_flock(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];
	int a, b, go[2], done[2];
	pid_t pid;
	char c;

	vp(f, p, sizeof(p), "fl");
	a = open(p, O_RDONLY);
	REC(r, a);
	REC(r, flock(a, LOCK_EX | LOCK_NB));
	/* The host's view of the lower file while A holds its lock. */
	(void)pipe(go);
	(void)pipe(done);
	pid = fork();
	if (pid == 0) {
		b = open(p, O_WRONLY);
		_exit(b < 0 ? 100 + errno : flock(b, LOCK_EX | LOCK_NB) == 0 ? 0 :
		    errno);
	}
	{
		int st;

		(void)waitpid(pid, &st, 0);
		VAL(r, WIFEXITED(st) ? WEXITSTATUS(st) : 255);
	}
	/* Tell the parent to try the host lock now (A still holds it). */
	(void)write(6, "h", 1);
	(void)read(7, &c, 1);
	close(a);
}

CASE_BEGIN(two_views_locks, "D13 and K1: B's write-open of a lower file A "
    "holds locked for reading is not blocked, and A's lock through the "
    "mirror is invisible to a host locker")
{
	struct fx f;
	struct cres r;
	char p[PATH_MAX];

	fx_env(&f, 256);
	lw_file(&f, "fl", 0666, 0, "fl\n");
	fx_ctl(&f, 0, 0, 0);
	lw_path(&f, p, sizeof(p), "fl");
	f.hostlock = p;
	ATF_REQUIRE_EQ(0, fx_run(&f, c_flock, &r));
	ATF_CHECK_EQ_MSG(0, r.v[0], "A open: %s", strerror((int)r.v[0]));
	ATF_CHECK_EQ_MSG(0, r.v[1], "A flock: %s", strerror((int)r.v[1]));
	ATF_CHECK_EQ_MSG(0, r.v[2], "B: %jd", (intmax_t)r.v[2]);
	ATF_CHECK_EQ_MSG(0, f.hostlock_errno, "host flock: %s",
	    strerror(f.hostlock_errno));
	fx_ctl_done(&f);
	fx_env_done(&f);
}

/*
 * A symbolic link swapped into a REAL walk (H1, 5.3.1 restarts): the
 * kernel re-consults it and the overlay resolves it in the view, so a
 * hidden name stays hidden.
 */
static void *
c_swapper(void *arg)
{
	struct fx *f = arg;
	char d[PATH_MAX], x[PATH_MAX], tgt[PATH_MAX];
	int i;

	vp(f, d, sizeof(d), "r/d");
	vp(f, x, sizeof(x), "r/d.x");
	/* From R/.confine/upper/<lw>/r, enough ".." to reach R's root. */
	snprintf(tgt, sizeof(tgt), "../../../../../../../../../../..%s/hid",
	    f->lw);
	for (i = 0; i < 200; i++) {
		if (rename(d, x) != 0)
			continue;
		(void)symlink(tgt, d);
		(void)unlink(d);
		(void)rename(x, d);
	}
	return (NULL);
}

static void
c_symlink_race(struct fx *f, struct cres *r)
{
	char p[PATH_MAX], buf[64];
	pthread_t t;
	int i, fd, leaked, ok, enoent, other;
	ssize_t n;

	vp(f, p, sizeof(p), "r/d");
	REC(r, mkdir(p, 0755));
	vp(f, p, sizeof(p), "r/d/secret");
	fd = open(p, O_WRONLY | O_CREAT, 0644);
	REC(r, fd);
	(void)write(fd, "decoy\n", 6);
	close(fd);
	leaked = ok = enoent = other = 0;
	(void)pthread_create(&t, NULL, c_swapper, f);
	for (i = 0; i < 400; i++) {
		fd = open(p, O_RDONLY);
		if (fd < 0) {
			if (errno == ENOENT)
				enoent++;
			else
				other++;
			continue;
		}
		n = read(fd, buf, sizeof(buf) - 1);
		close(fd);
		buf[n > 0 ? n : 0] = '\0';
		if (strcmp(buf, "SECRET\n") == 0)
			leaked++;
		else
			ok++;
	}
	pthread_join(t, NULL);
	VAL(r, leaked);
	VAL(r, ok);
	VAL(r, enoent);
	VAL(r, other);
}

CASE_BEGIN(symlink_swap_race, "H1: a directory swapped for a relative link "
    "to a hidden name during REAL opens: never the hidden file")
{
	struct fx f;
	struct cres r;

	fx_env(&f, 256);
	lw_dir(&f, "r", 0777, 0);
	lw_dir(&f, "hid", 0755, 0);
	lw_file(&f, "hid/secret", 0644, 0, "SECRET\n");
	fx_ctl(&f, 0, 0, 0);
	vp(&f, f.hide[f.nhide++], PATH_MAX, "hid");
	ATF_REQUIRE_EQ(0, fx_run(&f, c_symlink_race, &r));
	ATF_CHECK_EQ(0, r.v[0]);
	ATF_CHECK_EQ(0, r.v[1]);
	ATF_CHECK_EQ_MSG(0, r.v[2], "the hidden file was read %jd times",
	    (intmax_t)r.v[2]);
	printf("race: %jd decoy reads, %jd ENOENT, %jd other errors\n",
	    (intmax_t)r.v[3], (intmax_t)r.v[4], (intmax_t)r.v[5]);
	ATF_CHECK(r.v[3] > 0);
	ATF_CHECK_EQ(0, r.v[5]);
	fx_ctl_done(&f);
	fx_env_done(&f);
}

/*
 * The socket race (5.5.2): bind and connect while a thread swaps a
 * component for a link to "/": a socket lands in upper, or the mirror
 * refuses it (EROFS), or nothing answers (ECONNREFUSED).
 */
static void *
c_sockswap(void *arg)
{
	struct fx *f = arg;
	char d[PATH_MAX], x[PATH_MAX];
	int i;

	vp(f, d, sizeof(d), "so/d");
	vp(f, x, sizeof(x), "so/d.x");
	for (i = 0; i < 200; i++) {
		if (rename(d, x) != 0)
			continue;
		(void)symlink("/", d);
		(void)unlink(d);
		(void)rename(x, d);
	}
	return (NULL);
}

static void
c_sockrace(struct fx *f, struct cres *r)
{
	struct sockaddr_un sun;
	pthread_t t;
	int i, s, e, outcomes[5];

	memset(outcomes, 0, sizeof(outcomes));
	vp(f, sun.sun_path, sizeof(sun.sun_path), "so/d");
	REC(r, mkdir(sun.sun_path, 0755));
	(void)pthread_create(&t, NULL, c_sockswap, f);
	for (i = 0; i < 200; i++) {
		memset(&sun, 0, sizeof(sun));
		sun.sun_family = AF_UNIX;
		snprintf(sun.sun_path, sizeof(sun.sun_path), "%s/so/d/s%d",
		    f->lw, i);
		sun.sun_len = SUN_LEN(&sun);
		s = socket(PF_LOCAL, SOCK_STREAM, 0);
		e = bind(s, (struct sockaddr *)&sun, sun.sun_len) == 0 ? 0 :
		    errno;
		if (e == 0)
			outcomes[0]++;
		else if (e == EROFS)
			outcomes[1]++;
		else if (e == ENOENT || e == ENOTDIR)
			outcomes[2]++;
		else
			outcomes[4]++;
		close(s);
		s = socket(PF_LOCAL, SOCK_STREAM, 0);
		e = connect(s, (struct sockaddr *)&sun, sun.sun_len) == 0 ? 0 :
		    errno;
		if (e != 0 && e != ECONNREFUSED && e != ENOENT && e != ENOTDIR)
			outcomes[3]++;
		close(s);
	}
	pthread_join(t, NULL);
	for (i = 0; i < 5; i++)
		VAL(r, outcomes[i]);
}

CASE_BEGIN(socket_race, "5.5.2: bind and connect while a component is "
    "swapped for a link to /: in upper, EROFS or ECONNREFUSED; nothing on "
    "the host")
{
	struct fx f;
	struct cres r;
	struct stat st;
	char p[PATH_MAX];
	int i;

	fx_env(&f, 256);
	lw_dir(&f, "so", 0777, 0);
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_sockrace, &r));
	ATF_CHECK_EQ(0, r.v[0]);
	printf("bind: %jd in upper, %jd EROFS, %jd ENOENT/ENOTDIR\n",
	    (intmax_t)r.v[1], (intmax_t)r.v[2], (intmax_t)r.v[3]);
	ATF_CHECK_EQ_MSG(0, r.v[4], "connect: %jd unexpected errnos",
	    (intmax_t)r.v[4]);
	ATF_CHECK_EQ_MSG(0, r.v[5], "bind: %jd unexpected errnos",
	    (intmax_t)r.v[5]);
	for (i = 0; i < 200; i++) {
		snprintf(p, sizeof(p), "/s%d", i);
		ATF_CHECK_MSG(lstat(p, &st) != 0, "%s on the host", p);
	}
	fx_ctl_done(&f);
	fx_env_done(&f);
}

/*
 * Across host mounts (D2): a rename is EXDEV, and mv falls back to a copy
 * (needs CF-K2: cp's creations are O_RESOLVE_BENEATH).  The second host
 * mount is a nullfs of S/tmsrc (a tmpfs would make the cleanup's unmounts
 * a WITNESS reversal against UFS); the session reaches it through a lazy
 * mirror (D18).
 */
static void
c_xmount(struct fx *f, struct cres *r)
{
	char p[PATH_MAX], q[PATH_MAX], cmd[PATH_MAX * 3];

	vp(f, p, sizeof(p), "tm/file");
	vp(f, q, sizeof(q), "file");
	REC(r, rename(p, q));
	REC(r, read_all(p, r->s[0], sizeof(r->s[0])));
	vp(f, p, sizeof(p), "tm/dir");
	vp(f, q, sizeof(q), "moved");
	snprintf(cmd, sizeof(cmd), "mv %s %s", p, q);
	VAL(r, system(cmd));
	snprintf(cmd, sizeof(cmd), "%s/in", q);
	REC(r, read_all(cmd, r->s[1], sizeof(r->s[1])));
	REC(r, access(p, F_OK));
	/* A served directory has no ACLs to offer (dq.4): cp(1) asks. */
	VAL(r, pathconf(q, _PC_ACL_NFS4) > 0 ||
	    pathconf(q, _PC_ACL_EXTENDED) > 0);
}

CASE_BEGIN(cross_mount, "D2 and rev 3 D1: rename across host mounts is "
    "EXDEV; mv of a lower directory across them falls back to a copy")
{
	struct fx f;
	struct cres r;
	char p[PATH_MAX];

	fx_env(&f, 256);
	lw_path(&f, p, sizeof(p), "tm");
	ATF_REQUIRE(mkdir(p, 0777) == 0);
	{
		char src[PATH_MAX];

		snprintf(src, sizeof(src), "%s/tmsrc", f.S);
		ATF_REQUIRE(mkdir(src, 0777) == 0);
		ATF_REQUIRE(nmount_kv("nullfs", src, p, NULL) == 0);
	}
	lw_file(&f, "tm/file", 0644, 0, "tm-file\n");
	lw_dir(&f, "tm/dir", 0755, 0);
	lw_file(&f, "tm/dir/in", 0644, 0, "in\n");
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_xmount, &r));
	ATF_CHECK_EQ_MSG(EXDEV, r.v[0], "rename: %s", strerror((int)r.v[0]));
	ATF_CHECK_EQ_MSG(0, r.v[1], "read through the lazy mirror: %s",
	    strerror((int)r.v[1]));
	ATF_CHECK_STREQ("tm-file\n", r.s[0]);
	ATF_CHECK_EQ_MSG(0, r.v[2], "mv: %#jx", (intmax_t)r.v[2]);
	ATF_CHECK_STREQ("in\n", r.s[1]);
	ATF_CHECK_EQ(ENOENT, r.v[4]);
	ATF_CHECK_EQ_MSG(0, r.v[5], "a served directory claims ACLs");
	fx_ctl_done(&f);
	fx_env_done(&f);
}

/*
 * Review 1 (confine-cf1-review-1.md): the pins of its findings.
 */

/* The names a view directory lists, sorted, ' '-joined, into s. */
static int
list_names(const char *dir, char *s, size_t len)
{
	struct dirent *de;
	char *names[64];
	int i, j, n;
	DIR *d;

	s[0] = '\0';
	if ((d = opendir(dir)) == NULL)
		return (-1);
	n = 0;
	while ((de = readdir(d)) != NULL && n < 64)
		if (strcmp(de->d_name, ".") != 0 &&
		    strcmp(de->d_name, "..") != 0)
			names[n++] = strdup(de->d_name);
	closedir(d);
	for (i = 1; i < n; i++)
		for (j = i; j > 0 && strcmp(names[j - 1], names[j]) > 0; j--) {
			char *t = names[j];

			names[j] = names[j - 1];
			names[j - 1] = t;
		}
	for (i = 0; i < n; i++) {
		if (i > 0)
			strlcat(s, " ", len);
		strlcat(s, names[i], len);
		free(names[i]);
	}
	return (0);
}

/* Whether an upper directory holds a filler (".confine-ne-*"). */
static bool
up_has_filler(struct fx *f, const char *vpath)
{
	struct dirent *de;
	DIR *d;
	int fd;
	bool any;

	fd = openat(f->upperfd, vpath + 1, O_RDONLY | O_DIRECTORY);
	if (fd < 0)
		return (false);
	d = fdopendir(fd);
	ATF_REQUIRE(d != NULL);
	any = false;
	while ((de = readdir(d)) != NULL)
		if (strncmp(de->d_name, ".confine-ne-", 12) == 0)
			any = true;
	closedir(d);
	return (any);
}

/* Whether upper/.confine-tmp is empty (a reconcile purges it). */
static bool
up_tmp_empty(struct fx *f)
{
	struct dirent *de;
	DIR *d;
	int fd;
	bool empty;

	fd = openat(f->upperfd, ".confine-tmp", O_RDONLY | O_DIRECTORY);
	if (fd < 0)
		return (true);
	d = fdopendir(fd);
	ATF_REQUIRE(d != NULL);
	empty = true;
	while ((de = readdir(d)) != NULL)
		if (strcmp(de->d_name, ".") != 0 &&
		    strcmp(de->d_name, "..") != 0)
			empty = false;
	closedir(d);
	return (empty);
}

/* The case tree's parents in upper first (one creation), then ready. */
static void
c_pre(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];
	int fd;

	vp(f, p, sizeof(p), ".pre");
	fd = open(p, O_WRONLY | O_CREAT, 0644);
	REC(r, fd);
	if (fd >= 0)
		close(fd);
}

static void
precopy_parents(struct fx *f)
{
	struct cres r;

	fx_ctl(f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(f, c_pre, &r));
	ATF_REQUIRE_EQ(0, r.v[0]);
	fx_ctl_done(f);
}

/* H1: rename onto a merged directory whose upper part is empty. */
static void
c_rename_merged(struct fx *f, struct cres *r)
{
	char p[PATH_MAX], q[PATH_MAX];
	int fd;

	/* A creation copies "m" up with no entries; its removal leaves it. */
	vp(f, p, sizeof(p), "m/x");
	fd = open(p, O_WRONLY | O_CREAT, 0644);
	REC(r, fd);
	if (fd >= 0)
		close(fd);
	REC(r, unlink(p));
	vp(f, p, sizeof(p), "newd");
	REC(r, mkdir(p, 0755));
	vp(f, q, sizeof(q), "m");
	REC(r, rename(p, q));			/* [3] ENOTEMPTY */
	vp(f, p, sizeof(p), "rd");
	REC(r, rename(p, q));			/* [4] a redirect: ENOTEMPTY */
	vp(f, p, sizeof(p), "m/a");
	REC(r, access(p, F_OK));		/* [5] */
	/* Control: a merged directory that lists nothing is replaced. */
	vp(f, p, sizeof(p), "e/x");
	fd = open(p, O_WRONLY | O_CREAT, 0644);
	if (fd >= 0)
		close(fd);
	REC(r, unlink(p));			/* [6] */
	vp(f, p, sizeof(p), "newd");
	vp(f, q, sizeof(q), "e");
	REC(r, rename(p, q));			/* [7] 0 */
}

CASE_BEGIN(rename_onto_merged_dir, "review 1 H1: mv of a directory onto a "
    "merged directory whose upper part is empty but whose lower part lists "
    "names is ENOTEMPTY (file and redirect), nothing whited out; onto an "
    "empty merged directory it succeeds")
{
	struct fx f;
	struct cres r;
	struct chlist l;
	char p[PATH_MAX];

	fx_env(&f, 256);
	lw_dir(&f, "m", 0755, 0);
	lw_file(&f, "m/a", 0644, 0, "a\n");
	lw_dir(&f, "rd", 0755, 0);
	lw_file(&f, "rd/in", 0644, 0, "in\n");
	lw_dir(&f, "e", 0755, 0);
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_rename_merged, &r));
	ATF_CHECK_EQ(0, r.v[0]);
	ATF_CHECK_EQ(0, r.v[1]);
	ATF_CHECK_EQ_MSG(ENOTEMPTY, r.v[3], "rename: %s",
	    strerror((int)r.v[3]));
	ATF_CHECK_EQ_MSG(ENOTEMPTY, r.v[4], "redirect: %s",
	    strerror((int)r.v[4]));
	ATF_CHECK_EQ_MSG(0, r.v[5], "m/a: %s", strerror((int)r.v[5]));
	ATF_CHECK_EQ_MSG(0, r.v[7], "onto an empty merge: %s",
	    strerror((int)r.v[7]));
	vp(&f, p, sizeof(p), "m");
	ATF_CHECK(!up_has_filler(&f, p));
	changes(&f, &l);
	vp(&f, p, sizeof(p), "m/a");
	ATF_CHECK_EQ(0, ch_count(&l, DQ_OVERLAY_C_DELETED, p));
	ATF_CHECK_EQ(0, ch_count(&l, DQ_OVERLAY_C_REDIRECT, NULL));
	fx_ctl_done(&f);
	fx_env_done(&f);
}

/* H2: attribute changes follow the owner's and privilege's rules. */
static void
c_attr_user(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];

	vp(f, p, sizeof(p), "own");
	REC(r, chmod(p, 0644));			/* [0] the owner: 0 */
	vp(f, p, sizeof(p), "theirs");
	REC(r, chmod(p, 0666));			/* [1] EPERM */
	REC(r, utimes(p, NULL));		/* [2] EACCES */
}

static void
c_attr_root(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];

	vp(f, p, sizeof(p), "sys");
	REC(r, chflags(p, 0));			/* [0] 0 at securelevel 0 */
}

CASE_BEGIN(attr_owner_rules, "review 1 H2: chmod of the owner's 0444 lower "
    "file succeeds, another user's is EPERM, utimes(NULL) without write "
    "access EACCES; root clears an immutable lower file's flag")
{
	struct fx f;
	struct cres r;
	struct chlist l;
	struct stat st;
	char p[PATH_MAX];
	size_t len;
	uid_t uid;
	gid_t gid;
	int sl;
	bool uflag;

	user_tests(&uid, &gid);
	fx_env(&f, 256);
	lw_file(&f, "own", 0444, uid, "o\n");
	lw_file(&f, "theirs", 0644, 0, "t\n");
	lw_file(&f, "sys", 0644, 0, "s\n");
	lw_path(&f, p, sizeof(p), "sys");
	ATF_REQUIRE(make_immutable(p) == 0);
	ATF_REQUIRE(lstat(p, &st) == 0);
	uflag = (st.st_flags & UF_IMMUTABLE) != 0;
	ATF_REQUIRE(chmod(f.lw, 0777) == 0);
	fx_ctl(&f, 0, uid, gid);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_attr_user, &r));
	ATF_CHECK_EQ_MSG(0, r.v[0], "owner chmod: %s", strerror((int)r.v[0]));
	ATF_CHECK_EQ_MSG(EPERM, r.v[1], "chmod: %s", strerror((int)r.v[1]));
	ATF_CHECK_EQ_MSG(EACCES, r.v[2], "utimes: %s", strerror((int)r.v[2]));
	/*
	 * A system flag (ZFS has only schg) needs allow.chflags in a jail,
	 * which the session's jail does not have: the real tree's root
	 * there is refused as well.  uchg (UFS) is root's to clear.
	 */
	len = sizeof(sl);
	ATF_REQUIRE(sysctlbyname("kern.securelevel", &sl, &len, NULL, 0) == 0);
	if (sl <= 0 && uflag) {
		ATF_REQUIRE_EQ(0, fx_run_as(&f, 0, 0, c_attr_root, &r));
		ATF_CHECK_EQ_MSG(0, r.v[0], "chflags: %s",
		    strerror((int)r.v[0]));
		vp(&f, p, sizeof(p), "sys");
		ATF_CHECK(up_stat(&f, p, &st) == 0 && st.st_flags == 0);
	}
	changes(&f, &l);
	vp(&f, p, sizeof(p), "own");
	ATF_CHECK_EQ(1, ch_count(&l, DQ_OVERLAY_C_MODIFIED, p));
	vp(&f, p, sizeof(p), "theirs");
	ATF_CHECK_EQ_MSG(0, ch_count(&l, DQ_OVERLAY_C_MODIFIED, p),
	    "a refused change left a change");
	fx_ctl_done(&f);
	fx_env_done(&f);
}

/* H3 (a): killed after an unlink's intent, before its placeholder. */
static void
c_unlink_u(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];

	vp(f, p, sizeof(p), "u");
	REC(r, unlink(p));
}

static void
c_read_u(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];

	vp(f, p, sizeof(p), "u");
	REC(r, read_all(p, r->s[0], sizeof(r->s[0])));
}

CASE_BEGIN(crash_unlink_intent, "review 1 H3a: a controller killed after an "
    "unlink's intent, before its placeholder is placed: the lower file "
    "stays, nothing is deleted, the temporaries are purged")
{
	struct fx f;
	struct cres r;
	struct chlist l;
	char p[PATH_MAX];

	fx_env(&f, 256);
	lw_file(&f, "u", 0644, 0, "u\n");
	crash_run(&f, DQ_OVERLAY_CP_MUT_INTENT, c_unlink_u);
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_read_u, &r));
	ATF_CHECK_EQ(0, r.v[0]);
	ATF_CHECK_STREQ("u\n", r.s[0]);
	ATF_CHECK(up_tmp_empty(&f));
	changes(&f, &l);
	vp(&f, p, sizeof(p), "u");
	ATF_CHECK_EQ(0, ch_count(&l, DQ_OVERLAY_C_DELETED, p));
	fx_ctl_done(&f);
	fx_env_done(&f);
}

/* H3 (b): killed after a rename's intent, before the target's placeholder. */
static void
c_rename_ct(struct fx *f, struct cres *r)
{
	char p[PATH_MAX], q[PATH_MAX];

	vp(f, p, sizeof(p), "c");
	vp(f, q, sizeof(q), "t");
	REC(r, rename(p, q));
}

static void
c_read_ct(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];

	vp(f, p, sizeof(p), "c");
	REC(r, read_all(p, r->s[0], sizeof(r->s[0])));
	vp(f, p, sizeof(p), "t");
	REC(r, read_all(p, r->s[1], sizeof(r->s[1])));
}

CASE_BEGIN(crash_rename_target_intent, "review 1 H3b: a controller killed "
    "after a rename's intent, before the lower target's placeholder: both "
    "names keep their content, nothing is modified or deleted")
{
	struct fx f;
	struct cres r;
	struct chlist l;
	char p[PATH_MAX];

	fx_env(&f, 256);
	lw_file(&f, "c", 0644, 0, "c\n");
	lw_file(&f, "t", 0644, 0, "t\n");
	crash_run(&f, DQ_OVERLAY_CP_MUT_INTENT, c_rename_ct);
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_read_ct, &r));
	ATF_CHECK_STREQ("c\n", r.s[0]);
	ATF_CHECK_STREQ("t\n", r.s[1]);
	ATF_CHECK(up_tmp_empty(&f));
	changes(&f, &l);
	vp(&f, p, sizeof(p), "t");
	ATF_CHECK_EQ(0, ch_count(&l, DQ_OVERLAY_C_MODIFIED, p));
	vp(&f, p, sizeof(p), "c");
	ATF_CHECK_EQ(0, ch_count(&l, DQ_OVERLAY_C_DELETED, p));
	fx_ctl_done(&f);
	fx_env_done(&f);
}

/* H3 (c): killed with a filler placed. */
static void
c_rmdir_full(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];
	int fd;

	vp(f, p, sizeof(p), "mf/y");
	fd = open(p, O_WRONLY | O_CREAT, 0644);	/* copies "mf" up */
	REC(r, fd);
	if (fd >= 0)
		close(fd);
	vp(f, p, sizeof(p), "full");
	REC(r, rmdir(p));			/* the crash */
}

static void
c_rmdir_mf(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];

	vp(f, p, sizeof(p), "mf");
	REC(r, rmdir(p));			/* the crash */
}

static void
c_list_full(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];

	vp(f, p, sizeof(p), "full");
	REC(r, list_names(p, r->s[0], sizeof(r->s[0])));
	REC(r, rmdir(p));			/* ENOTEMPTY */
	vp(f, p, sizeof(p), "mf");
	REC(r, list_names(p, r->s[1], sizeof(r->s[1])));
	REC(r, rmdir(p));			/* ENOTEMPTY */
}

CASE_BEGIN(crash_filler_placed, "review 1 H3c: a controller killed with a "
    "filler placed (in a lower directory's placeholder, and in a merged "
    "directory's upper part): no filler is listed or left, the placeholder "
    "is gone, rmdir is ENOTEMPTY again")
{
	struct fx f;
	struct cres r;
	struct chlist l;
	struct stat st;
	char p[PATH_MAX];

	fx_env(&f, 256);
	lw_dir(&f, "full", 0755, 0);
	lw_file(&f, "full/x", 0644, 0, "x\n");
	lw_dir(&f, "mf", 0755, 0);
	lw_file(&f, "mf/x", 0644, 0, "x\n");
	crash_run(&f, DQ_OVERLAY_CP_MUT_PLACED, c_rmdir_full);
	crash_run(&f, DQ_OVERLAY_CP_MUT_PLACED, c_rmdir_mf);
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_list_full, &r));
	ATF_CHECK_STREQ("x", r.s[0]);
	ATF_CHECK_EQ_MSG(ENOTEMPTY, r.v[1], "rmdir full: %s",
	    strerror((int)r.v[1]));
	ATF_CHECK_STREQ("x y", r.s[1]);
	ATF_CHECK_EQ_MSG(ENOTEMPTY, r.v[3], "rmdir mf: %s",
	    strerror((int)r.v[3]));
	vp(&f, p, sizeof(p), "full");
	ATF_CHECK_MSG(up_stat(&f, p, &st) != 0, "the placeholder stayed");
	vp(&f, p, sizeof(p), "mf");
	ATF_CHECK(!up_has_filler(&f, p));
	ATF_CHECK(up_tmp_empty(&f));
	changes(&f, &l);
	ATF_CHECK_EQ(0, ch_count(&l, DQ_OVERLAY_C_DELETED, NULL));
	fx_ctl_done(&f);
	fx_env_done(&f);
}

/* H3 (d): an aborted copy-up removes only its own copy. */
static void
c_append_k(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];
	int fd;

	vp(f, p, sizeof(p), "k");
	fd = open(p, O_WRONLY | O_APPEND);
	REC(r, fd);
	if (fd >= 0)
		close(fd);
}

static void
act_other_k(struct fx *f)
{
	char p[PATH_MAX];
	int fd;

	/* Another node at the copy's path, as a racing commit leaves one. */
	snprintf(p, sizeof(p), "%s/upper%s/k", f->st, f->lw);
	fd = open(p, O_WRONLY | O_CREAT | O_EXCL, 0644);
	if (fd >= 0) {
		(void)write(fd, "other\n", 6);
		(void)fsync(fd);
		close(fd);
	}
}

static void
c_read_k(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];

	vp(f, p, sizeof(p), "k");
	REC(r, read_all(p, r->s[0], sizeof(r->s[0])));
}

CASE_BEGIN(crash_copy_intent, "review 1 H3d: a controller killed after a "
    "copy-up's intent, before the copy is placed, with another node at its "
    "path: the abort removes only the copy (by identity)")
{
	struct fx f;
	struct cres r;

	fx_env(&f, 256);
	lw_file(&f, "k", 0644, 0, "k\n");
	precopy_parents(&f);
	f.crashact = act_other_k;
	crash_run(&f, DQ_OVERLAY_CP_COPY_INTENT, c_append_k);
	f.crashact = NULL;
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_read_k, &r));
	ATF_CHECK_STREQ("other\n", r.s[0]);
	ATF_CHECK(up_tmp_empty(&f));
	fx_ctl_done(&f);
	fx_env_done(&f);
}

/* H3: killed after a copy is placed, before its flags and commit. */
static void
c_chflags_fz(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];

	vp(f, p, sizeof(p), "fz");
	REC(r, chmod(p, 0600));		/* EPERM after the copy: immutable */
}

static void
c_chmod_dz(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];

	vp(f, p, sizeof(p), "dz");
	REC(r, chmod(p, 0700));
}

CASE_BEGIN(crash_copy_renamed, "review 1 H3: a controller killed after a "
    "copy is renamed into place, before its times, flags and commit: "
    "reconcile commits it with the lower node's flags (a file's and a "
    "directory's), no change")
{
	struct fx f;
	struct cres r;
	struct chlist l;
	struct stat lst, ust;
	char p[PATH_MAX];

	fx_env(&f, 256);
	lw_file(&f, "fz", 0644, 0, "z\n");
	lw_path(&f, p, sizeof(p), "fz");
	ATF_REQUIRE(make_immutable(p) == 0);
	lw_dir(&f, "dz", 0755, 0);
	lw_path(&f, p, sizeof(p), "dz");
	ATF_REQUIRE(make_immutable(p) == 0);
	precopy_parents(&f);
	crash_run(&f, DQ_OVERLAY_CP_COPY_RENAMED, c_chflags_fz);
	crash_run(&f, DQ_OVERLAY_CP_COPY_RENAMED, c_chmod_dz);
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_read, &r));	/* serves after it */
	lw_path(&f, p, sizeof(p), "fz");
	ATF_REQUIRE(lstat(p, &lst) == 0);
	vp(&f, p, sizeof(p), "fz");
	ATF_REQUIRE_MSG(up_stat(&f, p, &ust) == 0, "the file's copy is gone");
	ATF_CHECK_EQ_MSG(lst.st_flags, ust.st_flags, "file flags %#lx, "
	    "lower %#lx", (u_long)ust.st_flags, (u_long)lst.st_flags);
	lw_path(&f, p, sizeof(p), "dz");
	ATF_REQUIRE(lstat(p, &lst) == 0);
	vp(&f, p, sizeof(p), "dz");
	ATF_REQUIRE_MSG(up_stat(&f, p, &ust) == 0, "the directory's copy is "
	    "gone");
	ATF_CHECK_EQ_MSG(lst.st_flags, ust.st_flags, "directory flags %#lx, "
	    "lower %#lx", (u_long)ust.st_flags, (u_long)lst.st_flags);
	changes(&f, &l);
	vp(&f, p, sizeof(p), "fz");
	ATF_CHECK_EQ(0, ch_count(&l, DQ_OVERLAY_C_MODIFIED, p));
	fx_ctl_done(&f);
	fx_env_done(&f);
}

/* H3: a REAL write between a copy's rename and its commit survives. */
static void
c_append_x(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];
	int fd;

	vp(f, p, sizeof(p), "w");
	fd = open(p, O_WRONLY | O_APPEND);
	REC(r, fd);
	if (fd >= 0) {
		REC(r, write(fd, "x\n", 2));
		REC(r, fsync(fd));
		close(fd);
	}
}

static void
act_append_x(struct fx *f)
{
	struct cres r;

	/* A second program writes the placed copy, then the crash. */
	(void)fx_run(f, c_append_x, &r);
}

static void
c_open_w(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];
	int fd;

	vp(f, p, sizeof(p), "w");
	fd = open(p, O_WRONLY | O_APPEND);
	REC(r, fd);
	if (fd >= 0)
		close(fd);
}

static void
c_read_w(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];

	vp(f, p, sizeof(p), "w");
	REC(r, read_all(p, r->s[0], sizeof(r->s[0])));
}

CASE_BEGIN(crash_copy_real_write, "review 1 H3: a write through the placed "
    "copy before its commit, then a crash: reconcile keeps the copy and "
    "the write")
{
	struct fx f;
	struct cres r;
	struct chlist l;
	char p[PATH_MAX];

	fx_env(&f, 256);
	lw_file(&f, "w", 0644, 0, "w\n");
	precopy_parents(&f);
	f.crashact = act_append_x;
	crash_run(&f, DQ_OVERLAY_CP_COPY_RENAMED, c_open_w);
	f.crashact = NULL;
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_read_w, &r));
	ATF_CHECK_STREQ("w\nx\n", r.s[0]);
	changes(&f, &l);
	vp(&f, p, sizeof(p), "w");
	ATF_CHECK_EQ(1, ch_count(&l, DQ_OVERLAY_C_MODIFIED, p));
	fx_ctl_done(&f);
	fx_env_done(&f);
}

/* H4: concurrent first creations under one fresh lower tree. */
#define	NCREAT	8

static void
c_concurrent_creat(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];
	pid_t kids[NCREAT];
	int go[2], i, st;
	char c;

	ATF_REQUIRE(pipe(go) == 0);
	for (i = 0; i < NCREAT; i++) {
		kids[i] = fork();
		if (kids[i] == 0) {
			int fd;

			close(go[1]);
			(void)read(go[0], &c, 1);	/* EOF: all at once */
			snprintf(p, sizeof(p), "%s/c1/c2/c3/f%d", f->lw, i);
			fd = open(p, O_WRONLY | O_CREAT, 0644);
			_exit(fd < 0 ? errno : 0);
		}
	}
	close(go[0]);
	close(go[1]);
	for (i = 0; i < NCREAT; i++) {
		(void)waitpid(kids[i], &st, 0);
		VAL(r, WIFEXITED(st) ? WEXITSTATUS(st) : 255);
	}
}

CASE_BEGIN(concurrent_first_creates, "review 1 H4: eight processes create "
    "files at once in one lower directory chain nothing has copied up: "
    "every creation succeeds (the parents' copies are shared)")
{
	struct fx f;
	struct cres r;
	int i;

	fx_env(&f, 256);
	lw_dir(&f, "c1", 0755, 0);
	lw_dir(&f, "c1/c2", 0755, 0);
	lw_dir(&f, "c1/c2/c3", 0755, 0);
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_concurrent_creat, &r));
	for (i = 0; i < NCREAT; i++)
		ATF_CHECK_EQ_MSG(0, r.v[i], "creation %d: %s", i,
		    strerror((int)r.v[i]));
	fx_ctl_done(&f);
	fx_env_done(&f);
}

/* H5: search permission on the directories a lookup passes. */
static void
c_search(struct fx *f, struct cres *r)
{
	struct stat st;
	char p[PATH_MAX];
	DIR *d;

	vp(f, p, sizeof(p), "priv/sub");
	REC(r, stat(p, &st));			/* [0] EACCES */
	d = opendir(p);
	VAL(r, d == NULL ? errno : 0);		/* [1] EACCES */
	if (d != NULL)
		closedir(d);
	vp(f, p, sizeof(p), "priv/sub/f");
	REC(r, open(p, O_RDONLY));		/* [2] EACCES */
	vp(f, p, sizeof(p), "pub");
	REC(r, chmod(p, 0));			/* [3] the owner: 0 */
	vp(f, p, sizeof(p), "pub/f");
	REC(r, stat(p, &st));			/* [4] EACCES */
	REC(r, open(p, O_RDONLY));		/* [5] EACCES */
	vp(f, p, sizeof(p), "pubx/f");
	REC(r, stat(p, &st));			/* [6] control: 0 */
}

static void
c_search_root(struct fx *f, struct cres *r)
{
	struct stat st;
	char p[PATH_MAX];

	vp(f, p, sizeof(p), "priv/sub/f");
	REC(r, stat(p, &st));			/* root: 0 */
}

CASE_BEGIN(search_permission, "review 1 H5: a non-root lookup through a "
    "0700 lower directory, or one the session made 000, is EACCES (stat, "
    "opendir, open); root's is not")
{
	struct fx f;
	struct cres r;
	uid_t uid;
	gid_t gid;

	user_tests(&uid, &gid);
	fx_env(&f, 256);
	lw_dir(&f, "priv", 0700, 0);
	lw_dir(&f, "priv/sub", 0755, 0);
	lw_file(&f, "priv/sub/f", 0644, 0, "f\n");
	lw_dir(&f, "pub", 0755, uid);
	lw_file(&f, "pub/f", 0644, uid, "f\n");
	lw_dir(&f, "pubx", 0711, 0);
	lw_file(&f, "pubx/f", 0644, 0, "f\n");
	fx_ctl(&f, 0, uid, gid);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_search, &r));
	ATF_CHECK_EQ_MSG(EACCES, r.v[0], "stat: %s", strerror((int)r.v[0]));
	ATF_CHECK_EQ_MSG(EACCES, r.v[1], "opendir: %s",
	    strerror((int)r.v[1]));
	ATF_CHECK_EQ_MSG(EACCES, r.v[2], "open: %s", strerror((int)r.v[2]));
	ATF_CHECK_EQ_MSG(0, r.v[3], "chmod: %s", strerror((int)r.v[3]));
	ATF_CHECK_EQ_MSG(EACCES, r.v[4], "stat after chmod 0: %s",
	    strerror((int)r.v[4]));
	ATF_CHECK_EQ_MSG(EACCES, r.v[5], "open after chmod 0: %s",
	    strerror((int)r.v[5]));
	ATF_CHECK_EQ_MSG(0, r.v[6], "0711: %s", strerror((int)r.v[6]));
	ATF_REQUIRE_EQ(0, fx_run_as(&f, 0, 0, c_search_root, &r));
	ATF_CHECK_EQ_MSG(0, r.v[0], "root: %s", strerror((int)r.v[0]));
	fx_ctl_done(&f);
	fx_env_done(&f);
}

/* M3: the actor needs only search permission on ancestors. */
static void
c_search_parents(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];

	vp(f, p, sizeof(p), "drop/d");
	REC(r, mkdir(p, 0755));			/* in a 0733 directory */
	vp(f, p, sizeof(p), "home/u/n");
	REC(r, mkdir(p, 0755));			/* under a 0711 one */
}

CASE_BEGIN(actor_search_parents, "review 1 M3: mkdir in a 0733 directory "
    "and under a 0711 one succeed for a user who cannot read them")
{
	struct fx f;
	struct cres r;
	uid_t uid;
	gid_t gid;

	user_tests(&uid, &gid);
	fx_env(&f, 256);
	lw_dir(&f, "drop", 0733, 0);
	lw_dir(&f, "home", 0711, 0);
	lw_dir(&f, "home/u", 0755, uid);
	fx_ctl(&f, 0, uid, gid);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_search_parents, &r));
	ATF_CHECK_EQ_MSG(0, r.v[0], "0733: %s", strerror((int)r.v[0]));
	ATF_CHECK_EQ_MSG(0, r.v[1], "0711: %s", strerror((int)r.v[1]));
	fx_ctl_done(&f);
	fx_env_done(&f);
}

/* M4: an existing file in an immutable lower directory is writable. */
static void
c_imm_dir(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];
	int fd;

	vp(f, p, sizeof(p), "idir/f");
	fd = open(p, O_WRONLY | O_APPEND);
	REC(r, fd);				/* [0] 0 */
	if (fd >= 0) {
		REC(r, write(fd, "x\n", 2));
		close(fd);
	}
	REC(r, read_all(p, r->s[0], sizeof(r->s[0])));
	REC(r, unlink(p));			/* EPERM: the directory's */
}

CASE_BEGIN(write_in_immutable_dir, "review 1 M4: a write-open of an existing "
    "file in an immutable lower directory copies it up and writes (the "
    "flag refuses only entry changes); unlink stays EPERM")
{
	struct fx f;
	struct cres r;
	struct stat lst, ust;
	char p[PATH_MAX];

	fx_env(&f, 256);
	lw_dir(&f, "idir", 0755, 0);
	lw_file(&f, "idir/f", 0666, 0, "f\n");
	lw_path(&f, p, sizeof(p), "idir");
	ATF_REQUIRE(make_immutable(p) == 0);
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_imm_dir, &r));
	ATF_CHECK_EQ_MSG(0, r.v[0], "open: %s", strerror((int)r.v[0]));
	ATF_CHECK_STREQ("f\nx\n", r.s[0]);
	ATF_CHECK_EQ_MSG(EPERM, r.v[3], "unlink: %s", strerror((int)r.v[3]));
	lw_path(&f, p, sizeof(p), "idir");
	ATF_REQUIRE(lstat(p, &lst) == 0);
	vp(&f, p, sizeof(p), "idir");
	ATF_REQUIRE(up_stat(&f, p, &ust) == 0);
	ATF_CHECK_EQ_MSG(lst.st_flags, ust.st_flags, "the upper directory's "
	    "flags %#lx", (u_long)ust.st_flags);
	fx_ctl_done(&f);
	fx_env_done(&f);
}

/* M5: a served directory's CLOSE racing its other operations. */
#define	NRACE	4
#define	NRACE_ITER	200

static void *
race_thread(void *arg)
{
	const char *p = arg;
	struct dirent *de;
	DIR *d;
	int i;
	intptr_t bad;

	bad = 0;
	for (i = 0; i < NRACE_ITER; i++) {
		if ((d = opendir(p)) == NULL) {
			bad++;
			continue;
		}
		/* At once: the object must be known when its first op lands. */
		if (flock(dirfd(d), LOCK_SH) != 0)
			bad++;
		errno = 0;
		while ((de = readdir(d)) != NULL)
			;
		if (errno != 0)
			bad++;
		closedir(d);
	}
	return ((void *)bad);
}

static void
c_close_race(struct fx *f, struct cres *r)
{
	pthread_t t[NRACE];
	char p[PATH_MAX];
	void *bad;
	int i, n;

	vp(f, p, sizeof(p), "rdir");
	for (i = 0; i < NRACE; i++)
		(void)pthread_create(&t[i], NULL, race_thread, p);
	n = 0;
	for (i = 0; i < NRACE; i++) {
		(void)pthread_join(t[i], &bad);
		n += (int)(intptr_t)bad;
	}
	VAL(r, n);
}

CASE_BEGIN(served_dir_close_race, "review 1 M5: four threads open, lock, "
    "list and close one served directory 200 times each: every operation "
    "succeeds (an object is known before its first operation lands, and "
    "its CLOSE does not free it under another worker) and the controller "
    "keeps serving")
{
	struct fx f;
	struct cres r;
	int i;

	fx_env(&f, 256);
	lw_dir(&f, "rdir", 0755, 0);
	for (i = 0; i < 8; i++) {
		char n[16];

		snprintf(n, sizeof(n), "rdir/e%d", i);
		lw_file(&f, n, 0644, 0, "e\n");
	}
	lw_file(&f, "a", 0644, 0, "a\n");
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_close_race, &r));
	ATF_CHECK_EQ_MSG(0, r.v[0], "%jd operations failed", (intmax_t)r.v[0]);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_read, &r));
	ATF_CHECK_STREQ("a\n", r.s[0]);
	fx_ctl_done(&f);
	fx_env_done(&f);
}

/* Review 2 M2: a crash between a copy's rename and its parent's restore. */
static void
c_append_pf(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];
	int fd;

	vp(f, p, sizeof(p), "pdir/f");
	fd = open(p, O_WRONLY | O_APPEND);
	REC(r, fd);
	if (fd >= 0)
		close(fd);
}

static void
c_read_pf(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];

	vp(f, p, sizeof(p), "pdir/f");
	REC(r, read_all(p, r->s[0], sizeof(r->s[0])));
}

CASE_BEGIN(crash_copy_parent_flags, "review 2 M2: a controller killed after "
    "a copy is renamed into an immutable directory, before the directory's "
    "flags are put back: reconcile restores them exactly (whatever flag "
    "the file system set meanwhile), the copy committed")
{
	struct fx f;
	struct cres r;
	struct stat lst, ust;
	char p[PATH_MAX];

	fx_env(&f, 256);
	lw_dir(&f, "pdir", 0755, 0);
	lw_file(&f, "pdir/f", 0666, 0, "f\n");
	lw_path(&f, p, sizeof(p), "pdir");
	ATF_REQUIRE(make_immutable(p) == 0);
	ATF_REQUIRE(lstat(p, &lst) == 0);
	crash_run(&f, DQ_OVERLAY_CP_COPY_PARENT, c_append_pf);
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_read_pf, &r));
	ATF_CHECK_STREQ("f\n", r.s[0]);
	vp(&f, p, sizeof(p), "pdir");
	ATF_REQUIRE(up_stat(&f, p, &ust) == 0);
	/* Exactly the lower directory's: a ZFS UF_ARCHIVE set meanwhile goes. */
	ATF_CHECK_EQ_MSG(lst.st_flags, ust.st_flags, "the directory's flags "
	    "%#lx, lower %#lx", (u_long)ust.st_flags, (u_long)lst.st_flags);
	vp(&f, p, sizeof(p), "pdir/f");
	ATF_CHECK_MSG(up_stat(&f, p, &ust) == 0, "the copy is gone");
	fx_ctl_done(&f);
	fx_env_done(&f);
}

/*
 * CF2b, CF1 review 1 M2 and O-2 (design "CF2b implementation", the M2
 * order): a lower file's rename gets the kernel's verdict on a placeholder
 * before any copy; across host mounts that verdict comes before EXDEV.
 */
static void
c_rename_m2(struct fx *f, struct cres *r)
{
	char p[PATH_MAX], q[PATH_MAX];

	/* Another user's file in a sticky directory: refused. */
	vp(f, p, sizeof(p), "t/theirs");
	vp(f, q, sizeof(q), "t/moved");
	REC(r, rename(p, q));
	/* The caller's own file there: allowed, the content follows. */
	vp(f, p, sizeof(p), "t/mine");
	vp(f, q, sizeof(q), "t/mine2");
	REC(r, rename(p, q));
	REC(r, read_all(q, r->s[0], sizeof(r->s[0])));
	REC(r, access(p, F_OK));
}

CASE_BEGIN(rename_refused_no_copy, "M2: a rename of a lower file the kernel "
    "refuses (sticky) is EPERM with no copy of the file; an allowed one "
    "reads in full after it")
{
	struct fx f;
	struct cres r;
	struct chlist l;
	struct stat st;
	char p[PATH_MAX];
	uid_t uid;
	gid_t gid;

	user_tests(&uid, &gid);
	fx_env(&f, 256);
	lw_dir(&f, "t", 01777, 0);
	lw_file(&f, "t/theirs", 0644, 0, "theirs\n");
	lw_file(&f, "t/mine", 0644, uid, "mine\n");
	fx_ctl(&f, 0, uid, gid);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_rename_m2, &r));
	ATF_CHECK_EQ_MSG(EPERM, r.v[0], "refused rename: %s",
	    strerror((int)r.v[0]));
	vp(&f, p, sizeof(p), "t/theirs");
	ATF_CHECK_MSG(up_stat(&f, p, &st) != 0,
	    "the refused rename left a copy of the file in upper");
	ATF_CHECK_EQ_MSG(0, r.v[1], "allowed rename: %s",
	    strerror((int)r.v[1]));
	ATF_CHECK_STREQ("mine\n", r.s[0]);
	ATF_CHECK_EQ(ENOENT, r.v[3]);
	/* One copy, the allowed rename's fill; none for the refused one. */
	ATF_CHECK_EQ_MSG(1, atomic_load(&f.copyjobs), "copy jobs: %d",
	    atomic_load(&f.copyjobs));
	ATF_CHECK(up_tmp_empty(&f));
	changes(&f, &l);
	vp(&f, p, sizeof(p), "t/mine2");
	ATF_CHECK_EQ(1, ch_count(&l, DQ_OVERLAY_C_CREATED, p));
	vp(&f, p, sizeof(p), "t/mine");
	ATF_CHECK_EQ(1, ch_count(&l, DQ_OVERLAY_C_DELETED, p));
	vp(&f, p, sizeof(p), "t/theirs");
	ATF_CHECK_EQ(0, ch_count(&l, DQ_OVERLAY_C_DELETED, p));
	fx_ctl_done(&f);
	fx_env_done(&f);
}

static void
c_xmount_verdict(struct fx *f, struct cres *r)
{
	char p[PATH_MAX], q[PATH_MAX];

	/* Another user's file in a sticky directory, to another mount. */
	vp(f, p, sizeof(p), "tm/t/theirs");
	vp(f, q, sizeof(q), "theirs");
	REC(r, rename(p, q));
	/* The caller's own: the kernel allows it; across mounts, EXDEV. */
	vp(f, p, sizeof(p), "tm/t/mine");
	vp(f, q, sizeof(q), "mine");
	REC(r, rename(p, q));
	REC(r, read_all(p, r->s[0], sizeof(r->s[0])));
	REC(r, access(q, F_OK));
}

CASE_BEGIN(rename_cross_mount_verdict, "O-2: across host mounts the "
    "kernel's EPERM (sticky) comes before EXDEV, as the lookup gives it; an "
    "allowed one is EXDEV and changes nothing")
{
	struct fx f;
	struct cres r;
	struct chlist l;
	char p[PATH_MAX];
	uid_t uid;
	gid_t gid;

	user_tests(&uid, &gid);
	fx_env(&f, 256);
	lw_path(&f, p, sizeof(p), "tm");
	ATF_REQUIRE(mkdir(p, 0777) == 0);
	{
		char src[PATH_MAX];

		snprintf(src, sizeof(src), "%s/tmsrc", f.S);
		ATF_REQUIRE(mkdir(src, 0777) == 0);
		ATF_REQUIRE(nmount_kv("nullfs", src, p, NULL) == 0);
	}
	lw_dir(&f, "tm/t", 01777, 0);
	lw_file(&f, "tm/t/theirs", 0644, 0, "theirs\n");
	lw_file(&f, "tm/t/mine", 0644, uid, "mine\n");
	lw_path(&f, p, sizeof(p), "");
	ATF_REQUIRE(chmod(p, 0777) == 0);
	fx_ctl(&f, 0, uid, gid);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_xmount_verdict, &r));
	ATF_CHECK_EQ_MSG(EPERM, r.v[0], "sticky across mounts: %s",
	    strerror((int)r.v[0]));
	ATF_CHECK_EQ_MSG(EXDEV, r.v[1], "allowed across mounts: %s",
	    strerror((int)r.v[1]));
	ATF_CHECK_STREQ("mine\n", r.s[0]);
	ATF_CHECK_EQ(ENOENT, r.v[3]);
	ATF_CHECK_EQ(0, atomic_load(&f.copyjobs));
	ATF_CHECK(up_tmp_empty(&f));
	changes(&f, &l);
	ATF_CHECK_EQ(0, ch_count(&l, DQ_OVERLAY_C_CREATED, NULL));
	ATF_CHECK_EQ(0, ch_count(&l, DQ_OVERLAY_C_DELETED, NULL));
	fx_ctl_done(&f);
	fx_env_done(&f);
}

/* The fill's crash points: a lower file c renamed to c2. */
static void
c_fill_rename(struct fx *f, struct cres *r)
{
	char p[PATH_MAX], q[PATH_MAX];

	vp(f, p, sizeof(p), "c");
	vp(f, q, sizeof(q), "c2");
	REC(r, rename(p, q));
}

static void
c_fill_read(struct fx *f, struct cres *r)
{
	char p[PATH_MAX];

	vp(f, p, sizeof(p), "c");
	REC(r, read_all(p, r->s[0], sizeof(r->s[0])));
	vp(f, p, sizeof(p), "c2");
	REC(r, read_all(p, r->s[1], sizeof(r->s[1])));
}

/* Killed before the fill commits: as before the rename (never answered). */
static void
fill_rolled_back(int point)
{
	struct fx f;
	struct cres r;
	struct chlist l;
	struct stat st;
	char p[PATH_MAX];

	fx_env(&f, 256);
	lw_file(&f, "c", 0644, 0, "c\n");
	crash_run(&f, point, c_fill_rename);
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_fill_read, &r));
	ATF_CHECK_EQ_MSG(0, r.v[0], "c after the crash: %s",
	    strerror((int)r.v[0]));
	ATF_CHECK_STREQ("c\n", r.s[0]);
	ATF_CHECK_EQ_MSG(ENOENT, r.v[1], "c2 after the crash: %s",
	    strerror((int)r.v[1]));
	vp(&f, p, sizeof(p), "c2");
	ATF_CHECK_MSG(up_stat(&f, p, &st) != 0, "the placeholder stayed");
	ATF_CHECK(up_tmp_empty(&f));
	changes(&f, &l);
	ATF_CHECK_EQ(0, ch_count(&l, DQ_OVERLAY_C_CREATED, NULL));
	ATF_CHECK_EQ(0, ch_count(&l, DQ_OVERLAY_C_DELETED, NULL));
	fx_ctl_done(&f);
	fx_env_done(&f);
}

CASE_BEGIN(crash_fill_renamed, "M2: killed after the actor renamed the "
    "placeholder, before the fill: reconcile removes it; c as before, no c2")
{

	fill_rolled_back(DQ_OVERLAY_CP_FILL_RENAMED);
}

CASE_BEGIN(crash_fill_copied, "M2: killed with the fill copy recorded in the "
    "temporaries, not placed: rolled back, the temporaries purged")
{

	fill_rolled_back(DQ_OVERLAY_CP_FILL_COPIED);
}

/* Review 1, M1: the change set's base for a renamed lower file. */
static bool
base_is(const struct chlist *l, const char *path, const char *content)
{
	SHA256_CTX ctx;
	uint8_t h[32];
	int i;

	SHA256_Init(&ctx);
	SHA256_Update(&ctx, content, strlen(content));
	SHA256_Final(h, &ctx);
	for (i = 0; i < l->n; i++)
		if (l->kind[i] == DQ_OVERLAY_C_DELETED &&
		    strcmp(l->path[i], path) == 0)
			return (l->ch[i].c_hasbase && l->ch[i].c_base.b_hashed &&
			    l->ch[i].c_base.b_size == (off_t)strlen(content) &&
			    memcmp(h, l->ch[i].c_base.b_sha256, 32) == 0);
	return (false);
}

CASE_BEGIN(crash_fill_placed, "M2: killed with the fill copy over the "
    "placeholder, before the commit: reconcile commits the rename")
{
	struct fx f;
	struct cres r;
	struct chlist l;
	char p[PATH_MAX];

	fx_env(&f, 256);
	lw_file(&f, "c", 0644, 0, "c\n");
	crash_run(&f, DQ_OVERLAY_CP_FILL_PLACED, c_fill_rename);
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_fill_read, &r));
	ATF_CHECK_EQ(ENOENT, r.v[0]);
	ATF_CHECK_EQ_MSG(0, r.v[1], "c2 after the crash: %s",
	    strerror((int)r.v[1]));
	ATF_CHECK_STREQ("c\n", r.s[1]);
	ATF_CHECK(up_tmp_empty(&f));
	changes(&f, &l);
	vp(&f, p, sizeof(p), "c2");
	ATF_CHECK_EQ(1, ch_count(&l, DQ_OVERLAY_C_CREATED, p));
	vp(&f, p, sizeof(p), "c");
	ATF_CHECK_EQ(1, ch_count(&l, DQ_OVERLAY_C_DELETED, p));
	/* M1: recovery commits with the copy's base and hash. */
	ATF_CHECK_MSG(base_is(&l, p, "c\n"),
	    "recovered: the deletion's base has no hash of the copy");
	fx_ctl_done(&f);
	fx_env_done(&f);
}

/*
 * Review 1, H1: events on a rename's names while it is between its
 * verdict and its fill are held and see the rename done.  The controller
 * pauses at DQ_OVERLAY_CP_FILL_RENAMED (the rename holding its directory
 * locks, its fill job registered) until the three racing calls have
 * reached its workers.
 */
struct race_arg {
	char		 c[PATH_MAX], c2[PATH_MAX], other[PATH_MAX];
	int		 which;
	int		 error;
};

static void *
race_call(void *arg)
{
	struct race_arg *a = arg;
	int fd;

	a->error = 0;
	switch (a->which) {
	case 0:
		if (rename(a->c, a->c2) != 0)
			a->error = errno;
		break;
	case 1:
		if (unlink(a->c) != 0)
			a->error = errno;
		break;
	case 2:
		if (rename(a->c, a->other) != 0)
			a->error = errno;
		break;
	default:
		fd = open(a->c2, O_WRONLY | O_CREAT | O_APPEND, 0644);
		if (fd < 0 || write(fd, "w\n", 2) != 2)
			a->error = errno;
		if (fd >= 0)
			close(fd);
		break;
	}
	return (NULL);
}

static void
c_fill_race(struct fx *f, struct cres *r)
{
	struct race_arg a[4];
	pthread_t t[4];
	char ch;
	int i;

	for (i = 0; i < 4; i++) {
		vp(f, a[i].c, sizeof(a[i].c), "c");
		vp(f, a[i].c2, sizeof(a[i].c2), "c2");
		vp(f, a[i].other, sizeof(a[i].other), "other");
		a[i].which = i;
	}
	(void)pthread_create(&t[0], NULL, race_call, &a[0]);
	/* The controller paused inside the rename: the racing calls now. */
	if (read(7, &ch, 1) != 1) {
		pthread_join(t[0], NULL);
		return;
	}
	for (i = 1; i < 4; i++)
		(void)pthread_create(&t[i], NULL, race_call, &a[i]);
	for (i = 0; i < 4; i++)
		pthread_join(t[i], NULL);
	for (i = 0; i < 4; i++)
		VAL(r, a[i].error);
	REC(r, read_all(a[0].c2, r->s[0], sizeof(r->s[0])));
	REC(r, access(a[0].other, F_OK));
	REC(r, access(a[0].c, F_OK));
}

CASE_BEGIN(fill_holds_racing_events, "review 1 H1: unlink, a second rename "
    "and an O_CREAT write on a rename's names while it waits for its fill "
    "are held: ENOENT, ENOENT, and the write lands in the renamed file")
{
	struct fx f;
	struct cres r;
	struct chlist l;
	char p[PATH_MAX];

	fx_env(&f, 256);
	lw_file(&f, "c", 0644, 0, "c\n");
	pthread_mutex_init(&f.pmtx, NULL);
	pthread_cond_init(&f.pcv, NULL);
	f.pausepoint = DQ_OVERLAY_CP_FILL_RENAMED;
	f.pwant = 3;
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_MSG(f.nwork >= 4, "needs 4 workers (one paused, one per "
	    "racing call on a regressed library): %d", f.nwork);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_fill_race, &r));
	ATF_REQUIRE_EQ_MSG(4 + 3, r.n, "the program reported %d values", r.n);
	ATF_CHECK_EQ_MSG(0, r.v[0], "rename: %s", strerror((int)r.v[0]));
	ATF_CHECK_EQ_MSG(ENOENT, r.v[1], "racing unlink: %s",
	    strerror((int)r.v[1]));
	ATF_CHECK_EQ_MSG(ENOENT, r.v[2], "racing rename: %s",
	    strerror((int)r.v[2]));
	ATF_CHECK_EQ_MSG(0, r.v[3], "racing O_CREAT write: %s",
	    strerror((int)r.v[3]));
	ATF_CHECK_STREQ("c\nw\n", r.s[0]);
	ATF_CHECK_EQ(ENOENT, r.v[5]);
	ATF_CHECK_EQ(ENOENT, r.v[6]);
	changes(&f, &l);
	vp(&f, p, sizeof(p), "other");
	ATF_CHECK_EQ(0, ch_count(&l, DQ_OVERLAY_C_CREATED, p));
	fx_ctl_done(&f);
	fx_env_done(&f);
}

CASE_BEGIN(fill_base_replayed, "review 1 M1: a renamed lower file's base "
    "carries the copy's hash, live and after the index is replayed")
{
	struct fx f;
	struct cres r;
	struct chlist l;
	char p[PATH_MAX];

	fx_env(&f, 256);
	lw_file(&f, "c", 0644, 0, "c-content\n");
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_fill_rename, &r));
	ATF_REQUIRE_EQ_MSG(0, r.v[0], "rename: %s", strerror((int)r.v[0]));
	vp(&f, p, sizeof(p), "c");
	changes(&f, &l);
	ATF_CHECK_MSG(base_is(&l, p, "c-content\n"),
	    "live: the deletion's base has no hash of the copy");
	fx_ctl_done(&f);
	/* A new controller replays the index. */
	fx_ctl(&f, 0, 0, 0);
	changes(&f, &l);
	ATF_CHECK_MSG(base_is(&l, p, "c-content\n"),
	    "replayed: the deletion's base has no hash of the copy");
	fx_ctl_done(&f);
	fx_env_done(&f);
}

/*
 * Review 1 round 2, L4: the same race with the pause at
 * DQ_OVERLAY_CP_MUT_INTENT, before the fill job is registered (the rename
 * holding its directory locks): the racing unlink and rename pass the
 * fill check at their start (no job yet) and wait on the locks; only the
 * re-check under the locks (ovl_rfill_held) holds them.  The pause ends
 * after both have passed DQ_OVERLAY_CP_MUT_LOCKWAIT, so both are past the
 * fill check and waiting on the rename's locks before the job exists
 * (counting reads let the rename register first: evidence R11b).
 */
static void
c_fill_race_early(struct fx *f, struct cres *r)
{
	struct race_arg a[3];
	pthread_t t[3];
	char ch;
	int i;

	for (i = 0; i < 3; i++) {
		vp(f, a[i].c, sizeof(a[i].c), "c");
		vp(f, a[i].c2, sizeof(a[i].c2), "c2");
		vp(f, a[i].other, sizeof(a[i].other), "other");
		a[i].which = i;		/* 0 the rename, 1 unlink, 2 rename */
	}
	(void)pthread_create(&t[0], NULL, race_call, &a[0]);
	if (read(7, &ch, 1) != 1) {
		pthread_join(t[0], NULL);
		return;
	}
	for (i = 1; i < 3; i++)
		(void)pthread_create(&t[i], NULL, race_call, &a[i]);
	for (i = 0; i < 3; i++)
		pthread_join(t[i], NULL);
	for (i = 0; i < 3; i++)
		VAL(r, a[i].error);
	REC(r, read_all(a[0].c2, r->s[0], sizeof(r->s[0])));
	REC(r, access(a[0].other, F_OK));
}

CASE_BEGIN(fill_holds_racing_events_early, "review 1 round 2 L4: an "
    "unlink and a second rename that reach the rename before its fill job "
    "is registered wait on its locks and are held by the re-check: ENOENT, "
    "ENOENT, one copy at the target")
{
	struct fx f;
	struct cres r;

	fx_env(&f, 256);
	lw_file(&f, "c", 0644, 0, "c\n");
	pthread_mutex_init(&f.pmtx, NULL);
	pthread_cond_init(&f.pcv, NULL);
	f.pausepoint = DQ_OVERLAY_CP_MUT_INTENT;
	f.pcountpoint = DQ_OVERLAY_CP_MUT_LOCKWAIT;
	f.pwant = 2;
	fx_ctl(&f, 0, 0, 0);
	ATF_REQUIRE_MSG(f.nwork >= 4, "needs 4 workers: %d", f.nwork);
	ATF_REQUIRE_EQ(0, fx_run(&f, c_fill_race_early, &r));
	ATF_REQUIRE_EQ_MSG(3 + 2, r.n, "the program reported %d values", r.n);
	ATF_CHECK_EQ_MSG(0, r.v[0], "rename: %s", strerror((int)r.v[0]));
	ATF_CHECK_EQ_MSG(ENOENT, r.v[1], "racing unlink: %s",
	    strerror((int)r.v[1]));
	ATF_CHECK_EQ_MSG(ENOENT, r.v[2], "racing rename: %s",
	    strerror((int)r.v[2]));
	ATF_CHECK_STREQ("c\n", r.s[0]);
	ATF_CHECK_EQ(ENOENT, r.v[4]);
	ATF_CHECK_EQ_MSG(1, atomic_load(&f.copyjobs), "copy jobs: %d",
	    atomic_load(&f.copyjobs));
	fx_ctl_done(&f);
	fx_env_done(&f);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, read_lower);
	ATF_TP_ADD_TC(tp, write_lower_copies_up);
	ATF_TP_ADD_TC(tp, write_refused_no_copy);
	ATF_TP_ADD_TC(tp, creat_in_lower_dir);
	ATF_TP_ADD_TC(tp, unlink_lower);
	ATF_TP_ADD_TC(tp, unlink_sticky_eperm);
	ATF_TP_ADD_TC(tp, rmdir_rules);
	ATF_TP_ADD_TC(tp, rename_and_link_lower);
	ATF_TP_ADD_TC(tp, rename_kernel_verdicts);
	ATF_TP_ADD_TC(tp, redirect_dir_rename);
	ATF_TP_ADD_TC(tp, redirect_kernel_verdict);
	ATF_TP_ADD_TC(tp, crash_after_actor_rename);
	ATF_TP_ADD_TC(tp, crash_redirect_renamed);
	ATF_TP_ADD_TC(tp, crash_redirect_copied);
	ATF_TP_ADD_TC(tp, crash_after_copyup);
	ATF_TP_ADD_TC(tp, listing_snapshot);
	ATF_TP_ADD_TC(tp, hidden_names);
	ATF_TP_ADD_TC(tp, readonly_overlay);
	ATF_TP_ADD_TC(tp, symlinks_in_view);
	ATF_TP_ADD_TC(tp, misc_rows);
	ATF_TP_ADD_TC(tp, dir_fchmod_served);
	ATF_TP_ADD_TC(tp, st_dev_rules);
	ATF_TP_ADD_TC(tp, real_starts_dev);
	ATF_TP_ADD_TC(tp, exlock_copies_up);
	ATF_TP_ADD_TC(tp, cp_r_restricted);
	ATF_TP_ADD_TC(tp, capability_mode);
	ATF_TP_ADD_TC(tp, lower_image_host_path);
	ATF_TP_ADD_TC(tp, exec_linux_refused);
	ATF_TP_ADD_TC(tp, copyup_no_deadline);
	ATF_TP_ADD_TC(tp, exec_under_copyup);
	ATF_TP_ADD_TC(tp, copyup_coalesced);
	ATF_TP_ADD_TC(tp, two_views_locks);
	ATF_TP_ADD_TC(tp, symlink_swap_race);
	ATF_TP_ADD_TC(tp, socket_race);
	ATF_TP_ADD_TC(tp, cross_mount);
	ATF_TP_ADD_TC(tp, rename_onto_merged_dir);
	ATF_TP_ADD_TC(tp, attr_owner_rules);
	ATF_TP_ADD_TC(tp, crash_unlink_intent);
	ATF_TP_ADD_TC(tp, crash_rename_target_intent);
	ATF_TP_ADD_TC(tp, crash_filler_placed);
	ATF_TP_ADD_TC(tp, crash_copy_intent);
	ATF_TP_ADD_TC(tp, crash_copy_renamed);
	ATF_TP_ADD_TC(tp, crash_copy_real_write);
	ATF_TP_ADD_TC(tp, concurrent_first_creates);
	ATF_TP_ADD_TC(tp, search_permission);
	ATF_TP_ADD_TC(tp, actor_search_parents);
	ATF_TP_ADD_TC(tp, write_in_immutable_dir);
	ATF_TP_ADD_TC(tp, served_dir_close_race);
	ATF_TP_ADD_TC(tp, crash_copy_parent_flags);
	ATF_TP_ADD_TC(tp, rename_refused_no_copy);
	ATF_TP_ADD_TC(tp, rename_cross_mount_verdict);
	ATF_TP_ADD_TC(tp, crash_fill_renamed);
	ATF_TP_ADD_TC(tp, crash_fill_copied);
	ATF_TP_ADD_TC(tp, crash_fill_placed);
	ATF_TP_ADD_TC(tp, fill_holds_racing_events);
	ATF_TP_ADD_TC(tp, fill_holds_racing_events_early);
	ATF_TP_ADD_TC(tp, fill_base_replayed);
	return (atf_no_error());
}
