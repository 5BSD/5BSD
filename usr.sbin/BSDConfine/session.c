/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * The session controller (confine-and-learning-mode.md 4, 5.2.2, 5.2.3,
 * 5.7, 5.12).  The spawner pdforks it, single-threaded, with the request's
 * credential and descriptors; it runs as root on the host and:
 *
 *  1. reads the rest of the request (argv, environment, working directory,
 *     the overlay's settings) from its control socket;
 *  2. makes the staging tree <staging_root>/<sid> (5.2.2) and, on ZFS
 *     staging, the session's dataset at <sid>/upper;
 *  3. mounts R (layout below), the session devfs with its ruleset, the
 *     session's own fdescfs where the host has one;
 *  4. creates the session jail and the actor jail by owning descriptor
 *     (TA4), both at R;
 *  5. opens the queue (DQ_QF_NODEADLINE, no DQ_QF_INTR: 5.3.3, D12), the
 *     overlay, and forks the actor (5.2.3's actor steps), then the
 *     installer child (5.2.3, TA2), which waits on the go socket;
 *  6. attaches the child, starts the worker threads, sends "go" and tells
 *     the daemon the session runs (with the pty master, if any);
 *  7. waits on one kqueue: the installer's end (or with --wait-all the last
 *     descendant's, as the reaper), the actor's end, the daemon's requests
 *     (SIGNAL), host unmounts (EVFILT_FS VQ_UNMOUNT: 5.3.1);
 *  8. ends: closes the session jail's owning descriptor, which removes the
 *     jail and kills what is left in it, reaps every descendant, and seals
 *     what CF2a seals (5.7 steps 1, 3, 4, 5, 10): the queue and workers,
 *     the actor, the actor jail, then every mount under R, deepest first.
 *     Steps 7 and 8 (the change set and the freeze, seal.c) run before
 *     the overlay goes; step 9 (socket links) is CF2b's; steps 2 and 6
 *     (network, SQLite checkpoint) come with CF6 and CF3.
 *
 * R's layout (5.2.2, decided in CF2a for the tmpfs lock-order issue
 * 2026-12-16-confine-seal-unmount-tmpfs-ufs-lock-order.md):
 *
 *	R			nullfs ro,nounixbypass,privlocks of "/"
 *	R/<host mounts>		the same, of each host mount, lazily
 *	R/dev			devfs, the session ruleset
 *	R/dev/fd		fdescfs, the session's own (if the host has one)
 *	R/.confine		nullfs ro of <sid>/skel (was: a tmpfs)
 *	R/.confine/upper	nullfs rw,nosuid of <sid>/upper
 *	R/.confine/hsock	the mount point of CF2b's socket links
 *
 * R/.confine is a read-only nullfs of a skeleton directory on the staging
 * file system instead of a tmpfs remounted read-only.  It keeps what the
 * tmpfs gave: a socket race resolved to /.confine gets EROFS (TA9), and
 * nothing in it is charged to staging (its two directories are made once).
 * It drops what the tmpfs cost: every vnode under R/.confine is then a
 * nullfs vnode sharing a vnode lock of the staging file system, so seal's
 * unmounts take vnode locks of one class only and no tmpfs/ufs reversal
 * arises.  The mount count is unchanged (M' + H + P + 3, + 1 on ZFS).
 */

#include <sys/param.h>
#include <sys/event.h>
#include <sys/jail.h>
#include <sys/mount.h>
#include <sys/procctl.h>
#include <sys/procdesc.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <paths.h>
#include <pthread.h>
#include <pthread_np.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include <libdq.h>
#include <ucl.h>

extern char **environ;

#include "confine_changes.h"
#include "bsdconfine.h"

struct cf_ctl {
	const struct cf_spawn_req *c_req;
	const struct cf_cred *c_cred;
	char		 c_sid[CONFINE_SID_LEN + 1];
	int		 c_ctl;
	int		 c_stdio[3];

	/* The request's blob. */
	uint32_t	 c_flags;
	char		*c_cwd;
	char		**c_argv;
	char		**c_env;
	char		**c_exclude;
	int		 c_nexclude;
	char		**c_include;
	int		 c_ninclude;
	char		**c_interps;	/* NULL-terminated, or NULL */
	char		**c_caller;	/* the classes (5.3.7) */
	int		 c_ncaller;
	char		**c_host;
	int		 c_nhost;
	char		**c_flag;
	int		 c_nflag;
	char		**c_unix;	/* allowed host sockets (5.5.2) */
	int		 c_nunix;
	char		**c_expose;	/* --expose */
	int		 c_nexpose;
	char		**c_ephemeral;	/* listed, never applied (5.8.1) */
	int		 c_nephemeral;

	/* Staging and R. */
	int		 c_stagefd;
	int		 c_sdirfd;
	char		 c_sdir[PATH_MAX];
	char		 c_R[PATH_MAX];
	char		 c_ds[MAXPATHLEN];	/* the session dataset, or "" */
	char		 c_command[1024];
	struct cf_mirrors *c_ms;

	/* Jails. */
	int		 c_jd, c_ajd;

	/* The queue, the overlay and its workers. */
	int		 c_q;
	struct dq_overlay *c_o;
	struct cf_review_rules *c_rules;	/* attention classes (5.8.2) */
	bool		 c_shell;	/* confine shell (5.8.3): read-only */
	int		 c_lowerfd, c_upperfd, c_metafd, c_devfd;
	int		 c_rootfd, c_cwdfd;
	int		 c_actorpd;
	int		 c_nwork;
	pthread_t	*c_work;
	int		 c_stop[2];

	/*
	 * The signaller: a process in the session jail that sends the
	 * session's signals there, so no host process group is ever
	 * signalled (review 1, M5).
	 */
	int		 c_sigsock, c_sigpd;

	/* The mounter (review 2, M1), and the helpers' pids (L2). */
	int		 c_mntsock, c_mntpd;
	pid_t		 c_actorpid, c_sigpid, c_mntpid;

	struct cf_pty	 c_pty;
	int		 c_instpd;
	pid_t		 c_instpid;
};

static struct cf_ctl cf;

static void cf_ctl_end(uint32_t how, int status, const char *fmt, ...)
    __printflike(3, 4) __dead2;

/*
 * The blob (bsdconfine.h): NUL-separated strings after the header.
 */
static int
cf_blob_take(void *buf, size_t len)
{
	struct cf_blob_hdr h;
	char *p, *end, **v, **t, **grown;
	uint32_t i, n, nlist;

	if (len < sizeof(h))
		return (EBADMSG);
	memcpy(&h, buf, sizeof(h));
	p = (char *)buf + sizeof(h);
	end = (char *)buf + len;
	nlist = h.bh_ncaller + h.bh_nhost + h.bh_nflag + h.bh_nunix +
	    h.bh_nexpose + h.bh_nephemeral;
	n = 1 + h.bh_argc + h.bh_envc + h.bh_nexclude + h.bh_ninclude +
	    h.bh_ninterps + nlist;
	if (h.bh_argc == 0 || n > len || h.bh_ncaller > CF_MAXLIST ||
	    h.bh_nhost > CF_MAXLIST || h.bh_nflag > CF_MAXLIST ||
	    h.bh_nunix > CF_MAXLIST || h.bh_nexpose > CF_MAXLIST ||
	    h.bh_nephemeral > CF_MAXLIST ||
	    h.bh_ninclude > CF_MAXLIST)
		return (EBADMSG);
	v = calloc(n + 5, sizeof(*v));
	if (v == NULL)
		return (ENOMEM);
	for (i = 0; i < n; i++) {
		if (p >= end || memchr(p, '\0', (size_t)(end - p)) == NULL) {
			free(v);
			return (EBADMSG);
		}
		v[i] = p;
		p += strlen(p) + 1;
	}
	/*
	 * The classes, the sockets and --expose follow the interpreters;
	 * they are taken out before the NULL-terminated lists below are made
	 * by moving entries.  Mirrors take the exposed paths as included
	 * jail paths too (5.3.1: --expose lifts other_jails and mirrors that
	 * jail's mounts).
	 */
	t = calloc(nlist + h.bh_ninclude + 1, sizeof(*t));
	if (t == NULL) {
		free(v);
		return (ENOMEM);
	}
	memcpy(t, v + (n - nlist), nlist * sizeof(*t));
	cf.c_caller = t;
	cf.c_ncaller = (int)h.bh_ncaller;
	cf.c_host = cf.c_caller + h.bh_ncaller;
	cf.c_nhost = (int)h.bh_nhost;
	cf.c_flag = cf.c_host + h.bh_nhost;
	cf.c_nflag = (int)h.bh_nflag;
	cf.c_unix = cf.c_flag + h.bh_nflag;
	cf.c_nunix = (int)h.bh_nunix;
	cf.c_expose = cf.c_unix + h.bh_nunix;
	cf.c_nexpose = (int)h.bh_nexpose;
	cf.c_ephemeral = cf.c_expose + h.bh_nexpose;
	cf.c_nephemeral = (int)h.bh_nephemeral;
	n -= nlist;
	/* The lists, each NULL-terminated, in v. */
	cf.c_flags = h.bh_flags;
	cf.c_shell = (h.bh_flags & CONFINE_OPEN_F_SHELL) != 0;
	if (cf.c_shell) {
		uint8_t base[CONFINE_SID_BYTES];

		/* A session id, not a path: nothing to walk out of staging. */
		if (cf_sid_parse(cf.c_req->sr_base, base) != 0) {
			free(v);
			return (EBADMSG);
		}
	}
	cf.c_cwd = v[0];
	cf.c_argv = v + 1;
	memmove(v + 1 + h.bh_argc + 1, v + 1 + h.bh_argc,
	    (n - 1 - h.bh_argc) * sizeof(*v));
	v[1 + h.bh_argc] = NULL;
	cf.c_env = v + 2 + h.bh_argc;
	memmove(cf.c_env + h.bh_envc + 1, cf.c_env + h.bh_envc,
	    (h.bh_nexclude + h.bh_ninclude + h.bh_ninterps) * sizeof(*v));
	cf.c_env[h.bh_envc] = NULL;
	cf.c_exclude = cf.c_env + h.bh_envc + 1;
	cf.c_nexclude = (int)h.bh_nexclude;
	cf.c_include = cf.c_exclude + h.bh_nexclude;
	cf.c_ninclude = (int)h.bh_ninclude;
	if (h.bh_ninterps > 0) {
		memmove(cf.c_include + h.bh_ninclude + 1,
		    cf.c_include + h.bh_ninclude,
		    h.bh_ninterps * sizeof(*v));
		cf.c_include[h.bh_ninclude] = NULL;
		cf.c_interps = cf.c_include + h.bh_ninclude + 1;
		cf.c_interps[h.bh_ninterps] = NULL;
	}
	/* The mirrors' included jail paths: mirror_include, then --expose. */
	if (h.bh_nexpose > 0) {
		memcpy(t + nlist, cf.c_include, h.bh_ninclude * sizeof(*t));
		cf.c_include = t + nlist;
		cf.c_ninclude = (int)h.bh_ninclude;
		/* t has room for nlist + ninclude + 1: grow it for expose. */
		grown = reallocarray(t, nlist + h.bh_ninclude +
		    h.bh_nexpose + 1, sizeof(*t));
		if (grown == NULL)
			return (ENOMEM);
		t = grown;
		cf.c_caller = t;
		cf.c_host = cf.c_caller + h.bh_ncaller;
		cf.c_flag = cf.c_host + h.bh_nhost;
		cf.c_unix = cf.c_flag + h.bh_nflag;
		cf.c_expose = cf.c_unix + h.bh_nunix;
		cf.c_ephemeral = cf.c_expose + h.bh_nexpose;
		cf.c_include = t + nlist;
		memcpy(cf.c_include + h.bh_ninclude, cf.c_expose,
		    h.bh_nexpose * sizeof(*t));
		cf.c_ninclude += (int)h.bh_nexpose;
	}
	return (0);
}

/* A mirror went: the overlay asks for that device again. */
static void
cf_forget(void *arg __unused, dev_t dev)
{

	if (cf.c_o != NULL)
		(void)dq_overlay_mirror_forget(cf.c_o, dev);
}

/*
 * A worker: kevent(2) on the queue and the stop pipe, every record to the
 * overlay.  An END verdict (ECANCELED) is reported to the main thread
 * through the stop pipe's other direction: the session ends.
 */
static int cf_endpipe[2] = { -1, -1 };

static void *
cf_worker(void *arg __unused)
{
	struct kevent ev[2], got;
	const struct dq_event *e;
	size_t bodylen, len;
	ssize_t n;
	void *buf;
	int kq, maxio;

	len = sizeof(maxio);
	if (sysctlbyname("kern.dq.max_io", &maxio, &len, NULL, 0) != 0 ||
	    maxio <= 0) {
		syslog(LOG_ERR, "kern.dq.max_io: %m");
		(void)write(cf_endpipe[1], "w", 1);
		return (NULL);
	}
	len = MAX(DQ_RESOLVE_EVENT_MAX, (size_t)maxio + PAGE_SIZE);
	buf = malloc(len);
	kq = kqueue();
	if (buf == NULL || kq < 0) {
		(void)write(cf_endpipe[1], "w", 1);
		return (NULL);
	}
	EV_SET(&ev[0], cf.c_q, EVFILT_READ, EV_ADD, 0, 0, NULL);
	EV_SET(&ev[1], cf.c_stop[0], EVFILT_READ, EV_ADD, 0, 0, NULL);
	if (kevent(kq, ev, 2, NULL, 0, NULL) != 0) {
		(void)write(cf_endpipe[1], "w", 1);
		return (NULL);
	}
	for (;;) {
		if (kevent(kq, NULL, 0, &got, 1, NULL) != 1)
			continue;	/* EINTR */
		if ((int)got.ident == cf.c_stop[0])
			break;
		if (dq_read_events(cf.c_q, buf, len, &n) != 0)
			continue;	/* EAGAIN: another worker took it */
		for (e = dq_event_first(buf, (size_t)n); e != NULL;
		    e = dq_event_next(buf, (size_t)n, e)) {
			if (dq_serve_overlay(cf.c_o, e, dq_event_body(e,
			    &bodylen), bodylen) == 0 || errno == ESRCH)
				continue;
			if (errno == ECANCELED)
				(void)write(cf_endpipe[1], "e", 1);
			else
				syslog(LOG_ERR, "session %s: event op %u: %m",
				    cf.c_sid, e->de_op);
		}
	}
	close(kq);
	free(buf);
	return (NULL);
}

static int
cf_workers_start(void)
{
	size_t len;
	int cpus, inflight, i, error;

	/* min(kern.smp.cpus, kern.dq.max_inflight_per_object): 5.3.8. */
	len = sizeof(cpus);
	if (sysctlbyname("kern.smp.cpus", &cpus, &len, NULL, 0) != 0)
		return (errno);
	len = sizeof(inflight);
	if (sysctlbyname("kern.dq.max_inflight_per_object", &inflight, &len,
	    NULL, 0) != 0)
		return (errno);
	cf.c_nwork = MAX(1, MIN(cpus, inflight));
	if (pipe2(cf.c_stop, O_CLOEXEC) != 0)
		return (errno);
	if ((cf.c_work = calloc((size_t)cf.c_nwork, sizeof(*cf.c_work))) ==
	    NULL)
		return (ENOMEM);
	for (i = 0; i < cf.c_nwork; i++)
		if ((error = pthread_create(&cf.c_work[i], NULL, cf_worker,
		    NULL)) != 0) {
			cf.c_nwork = i;
			return (error);
		}
	return (0);
}

static void
cf_workers_stop(void)
{
	int i;

	if (cf.c_work == NULL)
		return;
	(void)write(cf.c_stop[1], "x", 1);
	for (i = 0; i < cf.c_nwork; i++)
		pthread_join(cf.c_work[i], NULL);
	free(cf.c_work);
	cf.c_work = NULL;
}

/*
 * A jail at R by owning descriptor (L1, TA4).  persist, so it exists
 * before any process is in it; the owning descriptor removes it when the
 * controller closes it or dies.
 */
static int
cf_jail(const char *name, bool vnet, int *jdp)
{
	struct iovec iov[64];
	char hostname[MAXHOSTNAMELEN];
	int n, jid, jd, securelevel, zero, two, nnew, rsn;
	size_t len;

	len = sizeof(hostname);
	if (sysctlbyname("kern.hostname", hostname, &len, NULL, 0) != 0)
		return (errno);
	len = sizeof(securelevel);
	if (sysctlbyname("kern.securelevel", &securelevel, &len, NULL, 0) !=
	    0)
		return (errno);
	rsn = cf.c_req->sr_cfg.cw_devfs_ruleset;
	zero = 0;
	two = 2;
	nnew = JAIL_SYS_NEW;
	jd = -1;
	n = 0;
#define	P(k, v, l) do {							\
	iov[n].iov_base = __DECONST(char *, (k));			\
	iov[n].iov_len = strlen(k) + 1;					\
	n++;								\
	iov[n].iov_base = __DECONST(void *, (v));			\
	iov[n].iov_len = (l);						\
	n++;								\
} while (0)
#define	PS(k, s)	P(k, s, strlen(s) + 1)
#define	PI(k, ip)	P(k, ip, sizeof(int))
	PS("path", cf.c_R);
	PS("name", name);
	P("persist", NULL, 0);
	PS("host.hostname", hostname);
	PI("securelevel", &securelevel);
	PI("enforce_statfs", &two);
	PI("children.max", &zero);
	PI("sysvmsg", &nnew);
	PI("sysvsem", &nnew);
	PI("sysvshm", &nnew);
	P("allow.noraw_sockets", NULL, 0);
	P("allow.nomount", NULL, 0);
	P("allow.nochflags", NULL, 0);
	P("allow.noset_hostname", NULL, 0);
	PI("devfs_ruleset", &rsn);
	if (vnet)
		PI("vnet", &nnew);
	PI("desc", &jd);
#undef PI
#undef PS
#undef P
	jid = jail_set(iov, (u_int)n, JAIL_CREATE | JAIL_OWN_DESC);
	if (jid < 0)
		return (errno);
	*jdp = jd;
	return (0);
}

/* Write all, for the go socket. */
static int
cf_send(int s, const void *buf, size_t len)
{

	return (send(s, buf, len, MSG_NOSIGNAL) == (ssize_t)len ? 0 :
	    (errno != 0 ? errno : EPIPE));
}

/* Report a child's failed step to the controller and end it: exit 125. */
static void __dead2
cf_child_fail(int go, const struct cf_step_error *e)
{

	(void)cf_send(go, "E", 1);
	(void)cf_send(go, e, sizeof(*e));
	_exit(CONFINE_EXIT_FAILURE);
}

/*
 * Move the listed descriptors to 3, 4, ... in order, through numbers above
 * every one of them, and close everything else from 3 + n up.  A -1 slot
 * stays closed.
 */
static int
cf_child_fds(const int *from, int n)
{
	int hi[16], i, base;

	base = 64;
	for (i = 0; i < n; i++) {
		hi[i] = -1;
		if (from[i] >= 0 &&
		    (hi[i] = fcntl(from[i], F_DUPFD_CLOEXEC, base)) < 0)
			return (errno);
	}
	for (i = 0; i < n; i++) {
		if (hi[i] < 0)
			(void)close(3 + i);
		else if (dup3(hi[i], 3 + i, O_CLOEXEC) < 0)
			return (errno);
	}
	closefrom(3 + n);
	return (0);
}

/*
 * The signaller (M5): it enters the session jail as root and sends each
 * {signo, pgid} it reads with killpg(2).  A process group outside the jail
 * is not visible from inside it (ESRCH), so a group id the host reused can
 * never be signalled.  Descriptors: 3 its socket, 4 the session jail.
 * Hardened as the actor is (CF2a review 2, L1): the caller's audit state
 * and attribution, no discovery route (5.2.3 steps 1-4a, as host root),
 * and tracing disabled, so a root session's installer, which is jail root
 * beside it, can neither trace it nor reach a service through it.
 */
static void __dead2
cf_signaller_main(int sock)
{
	struct cf_step_error e;
	int32_t m[2];
	int fds[2], v;

	setproctitle("session %s: signaller", cf.c_sid);
	fds[0] = sock;
	fds[1] = cf.c_jd;
	if (cf_child_fds(fds, 2) != 0)
		_exit(CONFINE_EXIT_FAILURE);
	if (cf_cred_pre(cf.c_cred, true, &e) != 0) {
		syslog(LOG_ERR, "session %s: signaller step %d: %s: %s",
		    cf.c_sid, e.se_step, e.se_what, strerror(e.se_errno));
		_exit(CONFINE_EXIT_FAILURE);
	}
	v = PROC_TRACE_CTL_DISABLE;
	if (procctl(P_PID, 0, PROC_TRACE_CTL, &v) != 0 ||
	    jail_attach_jd(4) != 0)
		_exit(CONFINE_EXIT_FAILURE);
	(void)close(4);
	while (recv(3, m, sizeof(m), 0) == (ssize_t)sizeof(m))
		(void)killpg((pid_t)m[1], m[0]);
	_exit(0);
}

static int
cf_signaller_start(void)
{
	int sv[2];
	pid_t pid;

	if (socketpair(PF_LOCAL, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0)
		return (errno);
	cf_assert_single_threaded(getpid());
	pid = pdfork(&cf.c_sigpd, PD_CLOEXEC);
	cf.c_sigpid = pid;
	if (pid < 0) {
		(void)close(sv[0]);
		(void)close(sv[1]);
		return (errno);
	}
	if (pid == 0) {
		(void)close(sv[0]);
		cf_signaller_main(sv[1]);
	}
	(void)close(sv[1]);
	cf.c_sigsock = sv[0];
	return (0);
}

/*
 * The mounter (review 2, M1): mirrors are mounted by a child chrooted to
 * R (mirror.c, cf_mounter_main).  Descriptors: 3 its socket, 4 R.
 */
static int
cf_mounter_start(void)
{
	int sv[2], fds[2], rfd;
	pid_t pid;

	rfd = open(cf.c_R, O_SEARCH | O_DIRECTORY | O_CLOEXEC);
	if (rfd < 0)
		return (errno);
	if (socketpair(PF_LOCAL, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0) {
		(void)close(rfd);
		return (errno);
	}
	cf_assert_single_threaded(getpid());
	pid = pdfork(&cf.c_mntpd, PD_CLOEXEC);
	if (pid < 0) {
		(void)close(sv[0]);
		(void)close(sv[1]);
		(void)close(rfd);
		return (errno);
	}
	if (pid == 0) {
		fds[0] = sv[1];
		fds[1] = rfd;
		setproctitle("session %s: mounter", cf.c_sid);
		if (cf_child_fds(fds, 2) != 0)
			_exit(CONFINE_EXIT_FAILURE);
		cf_mounter_main();
	}
	cf.c_mntpid = pid;
	(void)close(sv[1]);
	(void)close(rfd);
	cf.c_mntsock = sv[0];
	return (0);
}

/* A mirror failure the session cannot go on with: end it (fail closed). */
static void
cf_fatal(void *arg __unused)
{

	(void)write(cf_endpipe[1], "m", 1);
}

/* Signal a process group of the session, through the signaller. */
static void
cf_killpg(pid_t pg, int signo)
{
	int32_t m[2];

	if (cf.c_sigsock < 0 || pg <= 0)
		return;
	m[0] = signo;
	m[1] = (int32_t)pg;
	(void)send(cf.c_sigsock, m, sizeof(m), MSG_NOSIGNAL);
}

/*
 * The installer child (5.2.3, TA2).  Descriptors: 3 the go socket, 4 the
 * session jail, 5-7 what becomes 0-2, 8 the pty slave.
 */
static void __dead2
cf_installer_main(int go)
{
	struct cf_step_error e;
	const char *path;
	char c;
	int fds[6], i, tty;

	/* Before its first word to the controller (review 4, L3). */
	setproctitle("session %s: installer", cf.c_sid);
	fds[0] = go;
	fds[1] = cf.c_jd;
	for (i = 0; i < 3; i++)
		fds[2 + i] = cf.c_pty.cp_slave >= 0 && isatty(cf.c_stdio[i]) ?
		    cf.c_pty.cp_slave : cf.c_stdio[i];
	fds[5] = cf.c_pty.cp_slave;
	memset(&e, 0, sizeof(e));
	if (cf_child_fds(fds, 6) != 0) {
		e.se_step = 10;
		e.se_errno = errno;
		strlcpy(e.se_what, "descriptors", sizeof(e.se_what));
		cf_child_fail(3, &e);
	}
	tty = cf.c_pty.cp_slave >= 0 ? 8 : -1;
	/*
	 * Steps 1-4a, as host root; steps 2 and 3 come from the controller
	 * after the attach (cf_cred_attribute()).
	 */
	if (cf_cred_pre(cf.c_cred, false, &e) != 0)
		cf_child_fail(3, &e);
	/* Step 5. */
	if (jail_attach_jd(4) != 0) {
		e.se_step = 5;
		e.se_errno = errno;
		strlcpy(e.se_what, "jail_attach_jd", sizeof(e.se_what));
		cf_child_fail(3, &e);
	}
	(void)close(4);
	/* Steps 6-9. */
	if (cf_cred_post(cf.c_cred, true, tty,
	    cf.c_pty.cp_have_tio ? &cf.c_pty.cp_tio : NULL,
	    tty >= 0 ? &cf.c_pty.cp_ws : NULL, &e) != 0)
		cf_child_fail(3, &e);
	/* Step 10: 0, 1 and 2; nothing else but the go socket. */
	for (i = 0; i < 3; i++)
		if (dup2(5 + i, i) < 0) {
			e.se_step = 10;
			e.se_errno = errno;
			strlcpy(e.se_what, "descriptors", sizeof(e.se_what));
			cf_child_fail(3, &e);
		}
	closefrom(4);
	/* Step 11: the environment was filtered by the daemon (D23). */
	environ = cf.c_env;
	/* Step 12: wait to be attached. */
	if (cf_send(3, "R", 1) != 0 || recv(3, &c, 1, 0) != 1 || c != 'G')
		_exit(CONFINE_EXIT_FAILURE);
	(void)close(3);
	if ((path = getenv("PATH")) == NULL)
		path = _PATH_DEFPATH;
	execvP(cf.c_argv[0], path, cf.c_argv);
	i = errno;
	(void)dprintf(STDERR_FILENO, "confine: %s: %s\n", cf.c_argv[0],
	    strerror(i));
	_exit(i == ENOENT || i == ENOTDIR ? CONFINE_EXIT_NOTFOUND :
	    CONFINE_EXIT_NOEXEC);
}

/*
 * The teardown: everything this controller made, in seal order.  A seal
 * failure (steps 7 and 8, seal.c) leaves its cause in sealerr; the session
 * is then not sealed and nothing else changes.
 */
static void
cf_teardown(char *sealerr, size_t sealerrlen)
{
	struct kevent kev;
	struct cf_seal sl;
	int kq;

	/*
	 * An aborted session still has its jail: removing it first kills
	 * its processes (a lookup they wait in fails closed below).
	 */
	if (cf.c_jd >= 0)
		(void)close(cf.c_jd);
	cf.c_jd = -1;
	cf_workers_stop();
	cf_glue_set_overlay(NULL);
	/* The signaller was in the jail: it is gone with it. */
	if (cf.c_sigsock >= 0)
		(void)close(cf.c_sigsock);
	if (cf.c_sigpd >= 0)
		(void)close(cf.c_sigpd);
	cf.c_sigsock = cf.c_sigpd = -1;
	/*
	 * Seal steps 7 and 8 (5.7), here rather than after step 5: the change
	 * set needs the overlay's index, which goes with the overlay below;
	 * the unmounts of step 5 do not touch the staging tree the seal reads.
	 * TC0: the workers have stopped and the jail is gone, so no request
	 * reaches the overlay; dq_overlay_quiesce() then lets every queued
	 * copy and rename fill finish (the actor is still alive for them) and
	 * stops the copy threads, so nothing writes under upper or the index
	 * once the seal reads them (review 1, H1).
	 */
	sealerr[0] = '\0';
	if (cf.c_o != NULL) {
		if (cf_test_kernel())
			cf_test_pause_at(CF_TEST_PAUSE_TEARDOWN, "quiesce");
		dq_overlay_quiesce(cf.c_o);
	}
	if (!cf.c_shell && cf.c_o != NULL && cf.c_rules != NULL &&
	    cf.c_metafd >= 0 && cf.c_upperfd >= 0) {
		memset(&sl, 0, sizeof(sl));
		sl.s_o = cf.c_o;
		sl.s_metafd = cf.c_metafd;
		sl.s_upperfd = cf.c_upperfd;
		sl.s_lowerfd = cf.c_lowerfd;
		sl.s_sid = cf.c_sid;
		sl.s_ds = cf.c_ds;
		sl.s_home = cf_glue_home();
		sl.s_ephemeral = cf.c_ephemeral;
		sl.s_nephemeral = cf.c_nephemeral;
		sl.s_rules = cf.c_rules;
		if (cf_seal(&sl, sealerr, sealerrlen) != 0)
			syslog(LOG_ERR, "session %s: not sealed: %s",
			    cf.c_sid, sealerr);
	}
	if (cf.c_o != NULL)
		dq_overlay_destroy(cf.c_o);
	cf.c_o = NULL;
	if (cf.c_q >= 0)
		(void)close(cf.c_q);	/* step 1: lookups fail closed */
	cf.c_q = -1;
	/* Step 3: the actor ends when its socket closes. */
	cf_actor_stop();
	if (cf.c_actorpd >= 0) {
		kq = kqueue();
		EV_SET(&kev, cf.c_actorpd, EVFILT_PROCDESC, EV_ADD, NOTE_EXIT,
		    0, NULL);
		if (kq >= 0 && kevent(kq, &kev, 1, &kev, 1, NULL) < 0)
			(void)pdkill(cf.c_actorpd, SIGKILL);
		if (kq >= 0)
			(void)close(kq);
		(void)close(cf.c_actorpd);
	}
	cf.c_actorpd = -1;
	/*
	 * The mounter ends when its socket closes, before R it is chrooted to
	 * is unmounted (review 3, L8); the mirrors forget the socket first,
	 * under their lock (review 4, L4).
	 */
	if (cf.c_ms != NULL)
		cf_mirrors_set_mounter(cf.c_ms, -1, NULL, NULL);
	if (cf.c_mntsock >= 0)
		(void)close(cf.c_mntsock);
	cf.c_mntsock = -1;
	if (cf.c_mntpd >= 0) {
		kq = kqueue();
		EV_SET(&kev, cf.c_mntpd, EVFILT_PROCDESC, EV_ADD, NOTE_EXIT,
		    0, NULL);
		if (kq >= 0 && kevent(kq, &kev, 1, &kev, 1, NULL) < 0)
			(void)pdkill(cf.c_mntpd, SIGKILL);
		if (kq >= 0)
			(void)close(kq);
		(void)close(cf.c_mntpd);
	}
	cf.c_mntpd = -1;
	/* Step 4. */
	if (cf.c_ajd >= 0)
		(void)close(cf.c_ajd);
	cf.c_ajd = -1;
	if (cf.c_rootfd >= 0)
		(void)close(cf.c_rootfd);
	if (cf.c_cwdfd >= 0)
		(void)close(cf.c_cwdfd);
	if (cf.c_devfd >= 0)
		(void)close(cf.c_devfd);
	if (cf.c_upperfd >= 0)
		(void)close(cf.c_upperfd);
	cf.c_rootfd = cf.c_cwdfd = cf.c_devfd = cf.c_upperfd = -1;
	/*
	 * Steps 5 and 10: every mount under R, deepest first (children
	 * before parents): the lazy mirrors, fdescfs, devfs, the upper
	 * nullfs, R/.confine, then R.  On ZFS the dataset at <sid>/upper
	 * stays mounted until reject (R4-1).
	 */
	if (cf.c_ms != NULL)
		cf_mirrors_teardown(cf.c_ms);
	if (cf.c_R[0] != '\0')
		(void)cf_unmount_under(cf.c_R);
	/*
	 * Step 9, after the hsock mounts went with step 5's unmounts: the
	 * allowed sockets' link directories the header records (5.5.2).
	 */
	if (cf.c_sdirfd >= 0)
		(void)cf_sockdirs_remove(cf.c_sdirfd, cf.c_sid);
}

static void
cf_ctl_end(uint32_t how, int status, const char *fmt, ...)
{
	struct cf_ended ce;
	va_list ap;
	char sealerr[512];
	void *hb;
	size_t hl, rl;

	memset(&ce, 0, sizeof(ce));
	ce.ce_how = how;
	ce.ce_status = status;

	if (fmt != NULL) {
		va_start(ap, fmt);
		vsnprintf(ce.ce_reason, sizeof(ce.ce_reason), fmt, ap);
		va_end(ap);
	}
	if (how == CONFINE_ENDED_FAILED)
		syslog(LOG_NOTICE, "session %s: %s", cf.c_sid, ce.ce_reason);
	cf_teardown(sealerr, sizeof(sealerr));
	/* A session that ran but could not be sealed says so (CF2c C2). */
	if (sealerr[0] != '\0') {
		rl = strlen(ce.ce_reason);
		(void)snprintf(ce.ce_reason + rl, sizeof(ce.ce_reason) - rl,
		    "%snot sealed: %s", rl > 0 ? "; " : "", sealerr);
	}
	/* The hidden names the session looked up, for the hint (D6). */
	if (cf_glue_hidden(&hb, &hl) == 0) {
		(void)cf_ctl_send(cf.c_ctl, CF_CTL_HIDDEN, hb, hl, -1);
		free(hb);
	}
	if (cf.c_sdirfd >= 0 && !cf.c_shell)
		(void)cf_header_write(cf.c_sdirfd, cf.c_sid, cf.c_cred->cc_uid,
		    how == CONFINE_ENDED_EXITED ? "ended" : how ==
		    CONFINE_ENDED_FAILED ? "failed" : "aborted", cf.c_command,
		    cf.c_ds);
	(void)cf_ctl_send(cf.c_ctl, CF_CTL_ENDED, &ce, sizeof(ce), -1);
	_exit(0);
}

/* The staging tree for this session (5.2.2). */
static int
cf_staging_make(void)
{
	static const char *const sub[] = { CF_S_META, CF_S_JOURNAL,
	    CF_S_UPPER, CF_S_SKEL, CF_S_ROOT };
	static const mode_t mode[] = { 0700, 0700, 0755, 0755, 0755 };
	char p[PATH_MAX];
	size_t i;
	int skel, error;

	cf.c_stagefd = open(cf.c_req->sr_cfg.cw_staging_root, O_SEARCH |
	    O_DIRECTORY | O_CLOEXEC);
	if (cf.c_stagefd < 0)
		return (errno);
	if (mkdirat(cf.c_stagefd, cf.c_sid, 0700) != 0)
		return (errno);
	cf.c_sdirfd = openat(cf.c_stagefd, cf.c_sid, O_RDONLY | O_DIRECTORY |
	    O_NOFOLLOW | O_CLOEXEC);
	if (cf.c_sdirfd < 0)
		return (errno);
	for (i = 0; i < nitems(sub); i++)
		if (mkdirat(cf.c_sdirfd, sub[i], mode[i]) != 0)
			return (errno);
	/* The journal belongs to the session's uid (5.2.2; CF3 uses it). */
	if (fchownat(cf.c_sdirfd, CF_S_JOURNAL, cf.c_cred->cc_uid,
	    cf.c_cred->cc_gid, AT_SYMLINK_NOFOLLOW) != 0)
		return (errno);
	skel = openat(cf.c_sdirfd, CF_S_SKEL, O_SEARCH | O_DIRECTORY |
	    O_NOFOLLOW | O_CLOEXEC);
	if (skel < 0)
		return (errno);
	error = 0;
	if (mkdirat(skel, "upper", 0755) != 0 ||
	    mkdirat(skel, "hsock", 0755) != 0)
		error = errno;
	(void)close(skel);
	if (error != 0)
		return (error);
	snprintf(cf.c_sdir, sizeof(cf.c_sdir), "%s/%s",
	    cf.c_req->sr_cfg.cw_staging_root, cf.c_sid);
	snprintf(cf.c_R, sizeof(cf.c_R), "%s/" CF_S_ROOT, cf.c_sdir);
	/*
	 * On ZFS staging, upper is the session's own dataset (R4-1), named
	 * as reject, abort and recovery derive it when the header below was
	 * never written (cf_zfs_session_dataset).
	 */
	/* confine shell has no upper of its own: it shows the base's. */
	if (!cf.c_shell && (error = cf_zfs_session_dataset(
	    cf.c_req->sr_cfg.cw_staging_root, cf.c_sid, cf.c_ds,
	    sizeof(cf.c_ds))) != 0)
		return (error);
	if (cf.c_ds[0] != '\0') {
		snprintf(p, sizeof(p), "%s/" CF_S_UPPER, cf.c_sdir);
		if ((error = cf_zfs_create(cf.c_ds, p)) != 0) {
			cf.c_ds[0] = '\0';
			return (error);
		}
		/* The dataset's root is upper's root: root 0755. */
		if (chmod(p, 0755) != 0)
			return (errno);
	}
	/* A test may kill the controller here (core-a-r5). */
	if (cf_test_kernel())
		cf_test_pause_at(CF_TEST_PAUSE_STAGING, cf.c_sid);
	/* A "shell" record is removed by the daemon, never listed. */
	return (cf_header_write(cf.c_sdirfd, cf.c_sid, cf.c_cred->cc_uid,
	    cf.c_shell ? "shell" : "running", cf.c_command, cf.c_ds));
}

/* R and its mounts (5.2.2 setup order 1-8). */
static int
cf_mounts_make(void)
{
	static const char *const ro[] = { "ro", NULL };
	static const char *const rw[] = { "nosuid", NULL };
	struct statfs sf;
	char on[PATH_MAX], from[PATH_MAX];
	int error;

	cf.c_ms = cf_mirrors_create(cf.c_R, cf.c_req->sr_cfg.cw_staging_root,
	    cf.c_exclude, cf.c_nexclude, cf.c_include, cf.c_ninclude);
	if (cf.c_ms == NULL)
		return (ENOMEM);
	if ((error = cf_mirror_root(cf.c_ms)) != 0)
		return (error);
	snprintf(on, sizeof(on), "%s" CF_R_DEV, cf.c_R);
	if ((error = cf_devfs_setup(on, cf.c_req->sr_cfg.cw_devfs_ruleset)) !=
	    0)
		return (error);
	/* The session's own fdescfs, never nodup (R5-L3), if the host has. */
	if (statfs(CF_R_FD, &sf) == 0 &&
	    strcmp(sf.f_fstypename, "fdescfs") == 0) {
		snprintf(on, sizeof(on), "%s" CF_R_FD, cf.c_R);
		if ((error = cf_nmount("fdescfs", "fdescfs", on, NULL)) != 0)
			return (error);
	}
	snprintf(from, sizeof(from), "%s/" CF_S_SKEL, cf.c_sdir);
	snprintf(on, sizeof(on), "%s" CF_R_CONFINE, cf.c_R);
	if ((error = cf_nmount("nullfs", from, on, ro)) != 0)
		return (error);
	snprintf(on, sizeof(on), "%s" CF_R_UPPER, cf.c_R);
	if (!cf.c_shell) {
		snprintf(from, sizeof(from), "%s/" CF_S_UPPER, cf.c_sdir);
		return (cf_nmount("nullfs", from, on, rw));
	}
	/*
	 * confine shell (5.8.3): the base session's frozen upper, read-only:
	 * its @seal snapshot on ZFS staging, its upper directory elsewhere.
	 */
	if (snprintf(from, sizeof(from), "%s/%s/" CF_S_UPPER "%s",
	    cf.c_req->sr_cfg.cw_staging_root, cf.c_req->sr_base,
	    cf.c_req->sr_base_dataset[0] != '\0' ? "/" CF_SEAL_SNAPDIR : "") >=
	    (int)sizeof(from))
		return (ENAMETOOLONG);
	return (cf_nmount("nullfs", from, on, ro));
}

/*
 * The queue and the layout's descriptors: no thread starts here (the
 * overlay's threads start in cf_overlay_make, after the children fork).
 */
static int
cf_queue_open(void)
{
	char p[PATH_MAX];

	cf.c_q = dq_open();
	if (cf.c_q < 0)
		return (errno);
	/* No deadline and no DQ_QF_INTR (5.3.3 step 5, D12). */
	if (dq_queue_set_flags(cf.c_q, DQ_QF_NODEADLINE, 0, NULL) != 0 ||
	    fcntl(cf.c_q, F_SETFL, O_NONBLOCK) != 0)
		return (errno);
	cf.c_lowerfd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (cf.c_shell) {
		/* The read-only mount: nothing here can write the base. */
		snprintf(p, sizeof(p), "%s" CF_R_UPPER, cf.c_R);
		cf.c_upperfd = open(p, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	} else
		cf.c_upperfd = openat(cf.c_sdirfd, CF_S_UPPER, O_RDONLY |
		    O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	cf.c_metafd = openat(cf.c_sdirfd, CF_S_META, O_RDONLY | O_DIRECTORY |
	    O_NOFOLLOW | O_CLOEXEC);
	snprintf(p, sizeof(p), "%s" CF_R_DEV, cf.c_R);
	cf.c_devfd = open(p, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (cf.c_lowerfd < 0 || cf.c_upperfd < 0 || cf.c_metafd < 0 ||
	    cf.c_devfd < 0)
		return (errno);
	return (0);
}

/*
 * The policy (5.3.7) and the allowed host sockets (5.5.2), before any
 * child forks and any thread starts: the classes from the request's
 * configuration and --expose (recorded in the header), each allowed
 * socket linked into its file system's link directory and that directory
 * mounted at R/.confine/hsock/<rand>.  A socket that cannot be allowed is
 * reported on the caller's stderr and the session goes on.
 */
static char cf_policy_err[512];

static int
cf_policy_make(void)
{
	struct cf_glue_conf gc;
	int skel, error, i;

	memset(&gc, 0, sizeof(gc));
	gc.gc_cred = cf.c_cred;
	gc.gc_sid = cf.c_sid;
	gc.gc_R = cf.c_R;
	gc.gc_lowerfd = cf.c_lowerfd;
	gc.gc_ms = cf.c_ms;
	gc.gc_caller = cf.c_caller;
	gc.gc_ncaller = cf.c_ncaller;
	gc.gc_host = cf.c_host;
	gc.gc_nhost = cf.c_nhost;
	gc.gc_flag = cf.c_flag;
	gc.gc_nflag = cf.c_nflag;
	gc.gc_expose = cf.c_expose;
	gc.gc_nexpose = cf.c_nexpose;
	if ((error = cf_glue_init(&gc, cf_policy_err,
	    sizeof(cf_policy_err))) != 0)
		return (error);
	/*
	 * The attention classes the seal writes into meta/changes (5.8.2,
	 * CF2c), read now so a broken file fails the session before it runs;
	 * the daemon validated the same files for this request.
	 */
	if ((error = cf_review_rules_load(CF_REVIEW_DEFAULTS, CF_CONFIG,
	    &cf.c_rules, cf_policy_err, sizeof(cf_policy_err))) != 0)
		return (error);
	for (i = 0; i < cf.c_nexpose; i++)
		if ((error = cf_header_append(cf.c_sdirfd, "expose",
		    ucl_object_fromstring(cf.c_expose[i]))) != 0) {
			snprintf(cf_policy_err, sizeof(cf_policy_err),
			    "the header's expose list: %s", strerror(error));
			return (error);
		}
	skel = openat(cf.c_sdirfd, CF_S_SKEL "/hsock", O_SEARCH |
	    O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (skel < 0) {
		error = errno;
		snprintf(cf_policy_err, sizeof(cf_policy_err),
		    "the hsock mount points: %s", strerror(error));
		return (error);
	}
	error = cf_hsock_setup(cf.c_sdirfd, skel, cf.c_unix, cf.c_nunix,
	    cf.c_stdio[2]);
	(void)close(skel);
	if (error != 0)
		snprintf(cf_policy_err, sizeof(cf_policy_err),
		    "the allowed sockets: %s", strerror(error));
	return (error);
}

/*
 * confine shell (5.8.3): the base session's overlay index, copied into
 * this session's meta, so the read-only view shows the base's whiteouts,
 * copy-ups and redirects and its own overlay never writes the base's meta.
 * Reached from the staging root by descriptor, no link followed.
 */
static int
cf_shell_index(void)
{
	char buf[64 * 1024];
	ssize_t n, w, off;
	int bd, bm, in, out, error;

	bd = openat(cf.c_stagefd, cf.c_req->sr_base, O_SEARCH | O_DIRECTORY |
	    O_NOFOLLOW | O_CLOEXEC);
	if (bd < 0)
		return (errno);
	bm = openat(bd, CF_S_META, O_SEARCH | O_DIRECTORY | O_NOFOLLOW |
	    O_CLOEXEC);
	error = bm < 0 ? errno : 0;
	(void)close(bd);
	if (bm < 0)
		return (error);
	in = openat(bm, "index", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	error = in < 0 ? errno : 0;
	(void)close(bm);
	if (in < 0)
		return (error);
	out = openat(cf.c_metafd, "index", O_WRONLY | O_CREAT | O_EXCL |
	    O_NOFOLLOW | O_CLOEXEC, 0600);
	if (out < 0) {
		error = errno;
		(void)close(in);
		return (error);
	}
	error = 0;
	while (error == 0 && (n = read(in, buf, sizeof(buf))) != 0) {
		if (n < 0) {
			error = errno;
			break;
		}
		for (off = 0; off < n; off += w)
			if ((w = write(out, buf + off, (size_t)(n - off))) < 0) {
				error = errno;
				break;
			}
	}
	if (error == 0 && fsync(out) != 0)
		error = errno;
	(void)close(in);
	if (close(out) != 0 && error == 0)
		error = errno;
	return (error);
}

/*
 * A test kernel's copy-job pause point (CF2c review 1, H1): a copy thread
 * about to run a job stops while $CF_TEST_PAUSE_COPYJOB.at exists.  It is
 * called on the overlay's copy threads; every other crash point passes.
 */
static void
cf_copyjob_hook(void *arg __unused, int point)
{

	if (point == DQ_OVERLAY_CP_COPY_JOB)
		cf_test_pause_at(CF_TEST_PAUSE_COPYJOB, "copyjob");
}

/*
 * The overlay: it starts the index appender and the copy threads, so every
 * child of the controller is forked before it (M13, 5.2.3; review 1, H2).
 */
static int
cf_overlay_make(void)
{
	struct dq_overlay_layout l;

	memset(&l, 0, sizeof(l));
	l.ol_lowerfd = cf.c_lowerfd;
	l.ol_upperfd = cf.c_upperfd;
	l.ol_metafd = cf.c_metafd;
	l.ol_devfd = cf.c_devfd;
	l.ol_lower_real = "";
	l.ol_upper_real = CF_R_UPPER;
	l.ol_dev_real = CF_R_DEV;
	if (cf.c_shell) {
		int error;

		if ((error = cf_shell_index()) != 0)
			return (error);
	}
	cf.c_o = dq_overlay_create(cf.c_q, &l, cf.c_shell ?
	    DQ_OVERLAY_F_READONLY : 0);
	if (cf.c_o == NULL)
		return (errno);
	cf_glue_set_overlay(cf.c_o);
	if (cf_test_kernel() &&
	    dq_overlay_set_crashhook(cf.c_o, cf_copyjob_hook, NULL) != 0)
		return (errno);
	if (dq_overlay_set_actor(cf.c_o, cf_actor_call, NULL) != 0 ||
	    dq_overlay_set_policy(cf.c_o, cf_glue_policy, NULL) != 0 ||
	    dq_overlay_set_mirror(cf.c_o, cf_mirror_ensure, cf.c_ms) != 0 ||
	    (cf.c_interps != NULL && dq_overlay_set_interpreters(cf.c_o,
	    (const char *const *)cf.c_interps) != 0))
		return (errno);
	/* A new staging tree has no index to reconcile; TO12 asks anyway. */
	if (dq_overlay_reconcile(cf.c_o) != 0)
		return (errno);
	/* The caller's working directory, or "/" when the view has none. */
	if (dq_overlay_root(cf.c_o, cf.c_cwd, &cf.c_rootfd, &cf.c_cwdfd) !=
	    0 && dq_overlay_root(cf.c_o, "/", &cf.c_rootfd, &cf.c_cwdfd) != 0)
		return (errno);
	return (0);
}

/*
 * A forwarded signal, for the session's foreground process group (the
 * pty's, else the session leader's), sent inside the session jail.
 */
static void
cf_signal(int signo)
{
	pid_t pg;

	if (signo != SIGINT && signo != SIGQUIT && signo != SIGHUP &&
	    signo != SIGTERM)
		return;
	pg = -1;
	if (cf.c_pty.cp_master >= 0)
		pg = tcgetpgrp(cf.c_pty.cp_master);
	if (pg <= 0)
		pg = cf.c_instpid;	/* the session leader's group */
	cf_killpg(pg, signo);
}

/*
 * The client that opened the session is gone (5.12 "CLI disconnects"):
 * drop this controller's copy of the pty master, the last one once the
 * client's has closed, so the terminal hangs up, and send SIGHUP to the
 * foreground group and the session leader's.
 */
static void
cf_hangup(void)
{

	cf_signal(SIGHUP);
	cf_killpg(cf.c_instpid, SIGHUP);
	if (cf.c_pty.cp_master >= 0)
		(void)close(cf.c_pty.cp_master);
	cf.c_pty.cp_master = -1;
}

/*
 * Every descendant but the controller's own helpers (actor, signaller,
 * mounter) gone?  Counted by pid (PROC_REAP_GETPIDS), so a helper that
 * died unnoticed is never taken for a session process (review 2, L2).
 */
static bool
cf_reaped(void)
{
	struct procctl_reaper_status rs;
	struct procctl_reaper_pids rp;
	struct procctl_reaper_pidinfo *pi;
	u_int i, n;
	int st;

	while (waitpid(-1, &st, WNOHANG) > 0)
		continue;
	if (procctl(P_PID, getpid(), PROC_REAP_STATUS, &rs) != 0 ||
	    rs.rs_descendants == 0)
		return (true);
	pi = calloc(rs.rs_descendants, sizeof(*pi));
	if (pi == NULL)	/* by count: the helpers whose descriptors are open */
		return (rs.rs_descendants <= (cf.c_actorpd >= 0 ? 1u : 0u) +
		    (cf.c_sigpd >= 0 ? 1u : 0u) + (cf.c_mntpd >= 0 ? 1u : 0u));
	memset(&rp, 0, sizeof(rp));
	rp.rp_count = rs.rs_descendants;
	rp.rp_pids = pi;
	n = 0;
	if (procctl(P_PID, getpid(), PROC_REAP_GETPIDS, &rp) == 0)
		for (i = 0; i < rs.rs_descendants; i++)
			if ((pi[i].pi_flags & REAPER_PIDINFO_VALID) != 0 &&
			    pi[i].pi_pid != cf.c_actorpid &&
			    pi[i].pi_pid != cf.c_sigpid &&
			    pi[i].pi_pid != cf.c_mntpid)
				n++;
	free(pi);
	return (n == 0);
}

void
cf_session_main(const struct cf_spawn_req *req, int *fds)
{
	struct kevent ev[7], got;
	struct cf_step_error se;
	struct group *gr;
	uint32_t type;
	void *buf;
	size_t len, cl;
	ssize_t n;
	int error, kq, status, go[2], i, fd;
	bool exited, waitall;
	char c;

	memset(&cf, 0, sizeof(cf));
	cf.c_req = req;
	cf.c_cred = &req->sr_cred;
	cf.c_ctl = fds[CF_SFD_CTL];
	for (i = 0; i < 3; i++)
		cf.c_stdio[i] = fds[CF_SFD_STDIN + i];
	/* The caller's process descriptor was the daemon's check only. */
	(void)close(fds[CF_SFD_CALLER]);
	cf.c_stagefd = cf.c_sdirfd = cf.c_jd = cf.c_ajd = cf.c_q = -1;
	cf.c_lowerfd = cf.c_upperfd = cf.c_metafd = cf.c_devfd = -1;
	cf.c_rootfd = cf.c_cwdfd = cf.c_actorpd = -1;
	cf.c_instpd = cf.c_sigsock = cf.c_sigpd = -1;
	cf.c_mntsock = cf.c_mntpd = -1;
	cf.c_actorpid = cf.c_sigpid = cf.c_mntpid = -1;
	cf.c_pty.cp_master = cf.c_pty.cp_slave = -1;
	(void)cf_sid_text(req->sr_sid, cf.c_sid, sizeof(cf.c_sid));
	setproctitle("session %s", cf.c_sid);
	/* The main thread is told apart from the workers (tests: kqueue). */
	pthread_set_name_np(pthread_self(), "cf-main");
	(void)signal(SIGPIPE, SIG_IGN);

	error = cf_ctl_recv(cf.c_ctl, &type, &buf, &len, NULL);
	if (error != 0 || type != CF_CTL_BLOB ||
	    (error = cf_blob_take(buf, len)) != 0)
		cf_ctl_end(CONFINE_ENDED_FAILED, CONFINE_EXIT_FAILURE,
		    "the request: %s", strerror(error != 0 ? error : EBADMSG));
	cl = 0;
	for (i = 0; cf.c_argv[i] != NULL && cl < sizeof(cf.c_command) - 1;
	    i++) {
		cl = strlcat(cf.c_command, i == 0 ? "" : " ",
		    sizeof(cf.c_command));
		cl = strlcat(cf.c_command, cf.c_argv[i],
		    sizeof(cf.c_command));
	}
	if (procctl(P_PID, getpid(), PROC_REAP_ACQUIRE, NULL) != 0)
		cf_ctl_end(CONFINE_ENDED_FAILED, CONFINE_EXIT_FAILURE,
		    "reaper: %s", strerror(errno));
	if ((error = cf_staging_make()) != 0)
		cf_ctl_end(CONFINE_ENDED_FAILED, CONFINE_EXIT_FAILURE,
		    "staging %s: %s", cf.c_req->sr_cfg.cw_staging_root,
		    strerror(error));
	if ((error = cf_mounts_make()) != 0)
		cf_ctl_end(CONFINE_ENDED_FAILED, CONFINE_EXIT_FAILURE,
		    "mounts: %s", strerror(error));
	{
		char jn[64];

		snprintf(jn, sizeof(jn), "confine_%s", cf.c_sid);
		if ((error = cf_jail(jn, true, &cf.c_jd)) != 0)
			cf_ctl_end(CONFINE_ENDED_FAILED, CONFINE_EXIT_FAILURE,
			    "the session jail: %s", strerror(error));
		snprintf(jn, sizeof(jn), "confine_%s_actor", cf.c_sid);
		if ((error = cf_jail(jn, false, &cf.c_ajd)) != 0)
			cf_ctl_end(CONFINE_ENDED_FAILED, CONFINE_EXIT_FAILURE,
			    "the actor jail: %s", strerror(error));
	}
	gr = getgrnam("tty");
	if ((error = cf_pty_open(&cf.c_pty, cf.c_stdio, cf.c_cred->cc_uid,
	    gr != NULL ? gr->gr_gid : cf.c_cred->cc_gid)) != 0)
		cf_ctl_end(CONFINE_ENDED_FAILED, CONFINE_EXIT_FAILURE,
		    "the session pty: %s", strerror(error));
	/*
	 * The kqueue first: the jail events are watched before the list
	 * of other jails is read, so no jail made in between is missed.
	 */
	if ((kq = kqueue()) < 0)
		cf_ctl_end(CONFINE_ENDED_FAILED, CONFINE_EXIT_FAILURE,
		    "kqueue: %s", strerror(errno));
	EV_SET(&ev[0], 0, EVFILT_JAIL, EV_ADD | EV_CLEAR, NOTE_JAIL_CHILD, 0,
	    NULL);
	if (kevent(kq, ev, 1, NULL, 0, NULL) != 0)
		cf_ctl_end(CONFINE_ENDED_FAILED, CONFINE_EXIT_FAILURE,
		    "EVFILT_JAIL: %s", strerror(errno));
	if ((error = cf_mirrors_jails_refresh(cf.c_ms)) != 0)
		cf_ctl_end(CONFINE_ENDED_FAILED, CONFINE_EXIT_FAILURE,
		    "the other jails: %s", strerror(error));
	if ((error = cf_queue_open()) != 0)
		cf_ctl_end(CONFINE_ENDED_FAILED, CONFINE_EXIT_FAILURE,
		    "the queue: %s", strerror(error));
	if ((error = cf_policy_make()) != 0)
		cf_ctl_end(CONFINE_ENDED_FAILED, CONFINE_EXIT_FAILURE,
		    "%s", cf_policy_err);
	/* The sockets' directories are watched from here on (TB6). */
	if ((error = cf_hsock_watch(kq)) != 0)
		cf_ctl_end(CONFINE_ENDED_FAILED, CONFINE_EXIT_FAILURE,
		    "the allowed sockets' watch: %s", strerror(error));

	/*
	 * The children, while the controller is single-threaded (5.2.3, M13;
	 * each fork asserts it): the actor, the signaller, the installer.
	 */
	if ((error = cf_actor_start(cf.c_sid, cf.c_cred, cf.c_ajd,
	    &cf.c_actorpd, &cf.c_actorpid)) != 0)
		cf_ctl_end(CONFINE_ENDED_FAILED, CONFINE_EXIT_FAILURE,
		    "the actor: %s", strerror(error));
	if ((error = cf_signaller_start()) != 0)
		cf_ctl_end(CONFINE_ENDED_FAILED, CONFINE_EXIT_FAILURE,
		    "the signaller: %s", strerror(error));
	if ((error = cf_mounter_start()) != 0)
		cf_ctl_end(CONFINE_ENDED_FAILED, CONFINE_EXIT_FAILURE,
		    "the mounter: %s", strerror(error));
	/* The end pipe first: a mirror failure may come as soon as the
	   overlay exists (review 3, L7). */
	if (pipe2(cf_endpipe, O_CLOEXEC | O_NONBLOCK) != 0)
		cf_ctl_end(CONFINE_ENDED_FAILED, CONFINE_EXIT_FAILURE,
		    "pipe: %s", strerror(errno));
	cf_mirrors_set_mounter(cf.c_ms, cf.c_mntsock, cf_fatal, NULL);
	cf_mirrors_set_pause(cf.c_ms, cf.c_sid);
	if (socketpair(PF_LOCAL, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, go) != 0)
		cf_ctl_end(CONFINE_ENDED_FAILED, CONFINE_EXIT_FAILURE,
		    "socketpair: %s", strerror(errno));
	cf_assert_single_threaded(getpid());
	cf.c_instpid = pdfork(&cf.c_instpd, PD_CLOEXEC);
	if (cf.c_instpid < 0)
		cf_ctl_end(CONFINE_ENDED_FAILED, CONFINE_EXIT_FAILURE,
		    "pdfork: %s", strerror(errno));
	if (cf.c_instpid == 0) {
		(void)close(go[0]);
		cf_installer_main(go[1]);
	}
	(void)close(go[1]);
	for (i = 0; i < 3; i++)
		(void)close(cf.c_stdio[i]);
	if (cf.c_pty.cp_slave >= 0)
		(void)close(cf.c_pty.cp_slave);
	/* Only now the overlay and its threads (review 1, H2). */
	cf_mirrors_set_forget(cf.c_ms, cf_forget, NULL);
	if ((error = cf_overlay_make()) != 0)
		cf_ctl_end(CONFINE_ENDED_FAILED, CONFINE_EXIT_FAILURE,
		    "the overlay: %s", strerror(error));
	n = recv(go[0], &c, 1, 0);
	if (n == 1 && c == 'E') {
		memset(&se, 0, sizeof(se));
		(void)recv(go[0], &se, sizeof(se), 0);
		se.se_what[sizeof(se.se_what) - 1] = '\0';
		if (se.se_step == 3 && se.se_errno == EPERM)
			cf_ctl_end(CONFINE_ENDED_FAILED, CONFINE_EXIT_FAILURE,
			    "%s", se.se_what);
		cf_ctl_end(CONFINE_ENDED_FAILED, CONFINE_EXIT_FAILURE,
		    "session setup step %d, %s: %s", se.se_step, se.se_what,
		    strerror(se.se_errno));
	}
	if (n != 1 || c != 'R')
		cf_ctl_end(CONFINE_ENDED_FAILED, CONFINE_EXIT_FAILURE,
		    "the session's first process died during setup");
	if (dq_attach_starts_flags(cf.c_q, cf.c_instpd, cf.c_rootfd,
	    cf.c_cwdfd, DQ_ATTACH_F_NODIRS) != 0)
		cf_ctl_end(CONFINE_ENDED_FAILED, CONFINE_EXIT_FAILURE,
		    "attach: %s", strerror(errno));
	/* Steps 2 and 3 for the installer, now attached (review 1 M2). */
	if (cf_cred_attribute(cf.c_cred, cf.c_instpd, cf.c_instpid, &se) != 0) {
		if (se.se_step == 3 && se.se_errno == EPERM)
			cf_ctl_end(CONFINE_ENDED_FAILED, CONFINE_EXIT_FAILURE,
			    "%s", se.se_what);
		cf_ctl_end(CONFINE_ENDED_FAILED, CONFINE_EXIT_FAILURE,
		    "session setup step %d, %s: %s", se.se_step, se.se_what,
		    strerror(se.se_errno));
	}
	/* The workers, after the attach. */
	if ((error = cf_workers_start()) != 0)
		cf_ctl_end(CONFINE_ENDED_FAILED, CONFINE_EXIT_FAILURE,
		    "workers: %s", strerror(error != 0 ? error : errno));
	/*
	 * A mirror failure raised while the overlay was made is read now,
	 * before the command may start (review 4, L4).
	 */
	{
		char ec;

		if (read(cf_endpipe[0], &ec, 1) == 1)
			cf_ctl_end(CONFINE_ENDED_ABORTED, CONFINE_EXIT_FAILURE,
			    "the overlay ended the session");
	}
	if (cf_ctl_send(cf.c_ctl, CF_CTL_STARTED, NULL, 0,
	    cf.c_pty.cp_master) != 0)
		cf_ctl_end(CONFINE_ENDED_ABORTED, CONFINE_EXIT_FAILURE,
		    "the daemon is gone");
	if (cf_send(go[0], "G", 1) != 0)
		cf_ctl_end(CONFINE_ENDED_FAILED, CONFINE_EXIT_FAILURE,
		    "go: %s", strerror(errno));
	(void)close(go[0]);

	/* Step 7: one kqueue, no timers (TA5). */
	waitall = (cf.c_flags & CONFINE_OPEN_F_WAIT_ALL) != 0;
	/* Orphans reparent to this reaper; their exits are events. */
	(void)signal(SIGCHLD, SIG_DFL);
	EV_SET(&ev[0], cf.c_instpd, EVFILT_PROCDESC, EV_ADD, NOTE_EXIT, 0,
	    NULL);
	EV_SET(&ev[1], cf.c_actorpd, EVFILT_PROCDESC, EV_ADD, NOTE_EXIT, 0,
	    NULL);
	EV_SET(&ev[2], cf.c_ctl, EVFILT_READ, EV_ADD, 0, 0, NULL);
	/* EVFILT_FS reports only the events its fflags ask for. */
	EV_SET(&ev[3], 0, EVFILT_FS, EV_ADD | EV_CLEAR, VQ_UNMOUNT, 0, NULL);
	EV_SET(&ev[4], SIGCHLD, EVFILT_SIGNAL, EV_ADD, 0, 0, NULL);
	EV_SET(&ev[5], cf_endpipe[0], EVFILT_READ, EV_ADD, 0, 0, NULL);
	EV_SET(&ev[6], cf.c_sigpd, EVFILT_PROCDESC, EV_ADD, NOTE_EXIT, 0,
	    NULL);
	if (kevent(kq, ev, 7, NULL, 0, NULL) != 0)
		cf_ctl_end(CONFINE_ENDED_ABORTED, CONFINE_EXIT_FAILURE,
		    "kevent: %s", strerror(errno));
	exited = false;
	status = 0;
	for (;;) {
		if (kevent(kq, NULL, 0, &got, 1, NULL) != 1)
			continue;	/* EINTR */
		if (got.filter == EVFILT_PROCDESC &&
		    (int)got.ident == cf.c_instpd) {
			status = (int)got.data;
			exited = true;
			(void)close(cf.c_instpd);
			cf.c_instpd = -1;
			if (!waitall || cf_reaped())
				break;
		} else if (got.filter == EVFILT_PROCDESC &&
		    (int)got.ident == cf.c_sigpd) {
			/* The session killed its signaller: no more signals. */
			(void)close(cf.c_sigpd);
			cf.c_sigpd = -1;
			(void)close(cf.c_sigsock);
			cf.c_sigsock = -1;
			if (exited && cf_reaped())
				break;
		} else if (got.filter == EVFILT_JAIL) {
			(void)cf_mirrors_jails_refresh(cf.c_ms);
		} else if (got.filter == EVFILT_VNODE) {
			cf_hsock_event(&got);
		} else if (got.filter == EVFILT_PROCDESC) {
			/* 5.12: the actor died: the session ends. */
			(void)close(cf.c_actorpd);
			cf.c_actorpd = -1;
			cf_ctl_end(CONFINE_ENDED_ABORTED, CONFINE_EXIT_FAILURE,
			    "the session's actor died");
		} else if (got.filter == EVFILT_SIGNAL) {
			if (exited && cf_reaped())
				break;
		} else if (got.filter == EVFILT_FS) {
			if ((got.fflags & VQ_UNMOUNT) != 0)
				(void)cf_mirrors_vq_unmount(cf.c_ms);
		} else if ((int)got.ident == cf_endpipe[0]) {
			cf_ctl_end(CONFINE_ENDED_ABORTED, CONFINE_EXIT_FAILURE,
			    "the overlay ended the session");
		} else {
			fd = -1;
			error = cf_ctl_recv(cf.c_ctl, &type, &buf, &len, &fd);
			if (fd >= 0)
				(void)close(fd);
			if (error != 0)	/* the daemon is gone */
				cf_ctl_end(CONFINE_ENDED_ABORTED,
				    CONFINE_EXIT_FAILURE, "the daemon is gone");
			if (type == CF_CTL_SIGNAL && len == sizeof(uint32_t))
				cf_signal((int)*(uint32_t *)buf);
			else if (type == CF_CTL_HANGUP)
				cf_hangup();
			free(buf);
		}
	}

	/*
	 * End (5.7): the owning descriptor's close removes the jail and
	 * kills what is left in it; then every descendant but the actor is
	 * reaped, each exit an event.  A descendant whose process descriptor
	 * is held outside the session is reaped when that holder closes it
	 * (BSDConfine.8 BUGS; review 1, L5).
	 */
	(void)close(cf.c_jd);
	cf.c_jd = -1;
	/*
	 * Only exits wake the reap below: the control socket and the end pipe
	 * are level-triggered and read no more (review 2, L3).
	 */
	EV_SET(&ev[0], cf.c_ctl, EVFILT_READ, EV_DELETE, 0, 0, NULL);
	EV_SET(&ev[1], cf_endpipe[0], EVFILT_READ, EV_DELETE, 0, 0, NULL);
	EV_SET(&ev[2], 0, EVFILT_FS, EV_DELETE, 0, 0, NULL);
	EV_SET(&ev[3], 0, EVFILT_JAIL, EV_DELETE, 0, 0, NULL);
	for (i = 0; i < 4; i++)	/* one by one: an error stops a list */
		(void)kevent(kq, &ev[i], 1, NULL, 0, NULL);
	while (!cf_reaped())
		(void)kevent(kq, NULL, 0, &got, 1, NULL);
	(void)close(kq);
	cf_ctl_end(CONFINE_ENDED_EXITED, status, NULL);
}
