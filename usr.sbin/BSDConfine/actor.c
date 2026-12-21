/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * The actor (confine-and-learning-mode.md 4, 5.2.3, 5.3.4; slice CF2b).
 *
 * The actor holds the caller's credential in the actor jail (root R, no
 * vnet) and performs the overlay's namespace changes in upper, so the
 * kernel decides each of them for the session's credential (sticky rule,
 * file flags, permissions, type checks).  It takes 5.2.3's steps 1-4a as
 * host root, attaches to the actor jail, takes steps 7-9, disables
 * tracing and keeps only its socket and its own descriptor of upper,
 * opened inside the jail.  It never execs.
 *
 * The wire is libdq's (dq_overlay_actor_call, dq_overlay_actor_serve;
 * libdq(3) "Overlays"): one fixed header, the names and the parents'
 * paths below upper, and for an access check only, the lower node's
 * descriptor by SCM_RIGHTS.  The parents travel as paths, not as
 * descriptors, because a directory descriptor a jailed process receives
 * from another prison carries O_RESOLVE_BENEATH (externalize_fdflags),
 * under which rename(2) of a directory is ENOTCAPABLE.  TB1: the actor
 * opens each parent itself beneath its descriptor of upper, one component
 * at a time, never "..", never following a link (O_NOFOLLOW), and acts
 * with one *at call on a single name, never following a link.
 *
 * Calls are made one at a time on the socket (cf_actor_mtx): an overlay
 * worker's mutation, a copy thread's access check, or the policy's
 * readability check (overlay_glue.c).  The actor never calls back, so a
 * caller holding overlay locks cannot deadlock on it.
 */

#include <sys/param.h>
#include <sys/jail.h>
#include <sys/procctl.h>
#include <sys/procdesc.h>
#include <sys/socket.h>

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include <libdq.h>

#include "bsdconfine.h"

static pthread_mutex_t cf_actor_mtx = PTHREAD_MUTEX_INITIALIZER;
static int cf_actor_sock = -1;

/*
 * The actor process.  Descriptors: 3 its socket, 4 the actor jail, then
 * (after the attach) 4 its own descriptor of upper.
 */
static void __dead2
cf_actor_main(const char *sid, const struct cf_cred *c, int sock, int ajd)
{
	struct cf_step_error e;
	int fds[2], v, i;

	setproctitle("session %s: actor", sid);
	fds[0] = sock;
	fds[1] = ajd;
	/* As cf_child_fds(): through high numbers, then 3 and 4. */
	for (i = 0; i < 2; i++)
		if ((fds[i] = fcntl(fds[i], F_DUPFD_CLOEXEC, 64)) < 0)
			_exit(CONFINE_EXIT_FAILURE);
	if (dup3(fds[0], 3, O_CLOEXEC) < 0 || dup3(fds[1], 4, O_CLOEXEC) < 0)
		_exit(CONFINE_EXIT_FAILURE);
	closefrom(5);
	/* The actor is attributed to the caller itself (it is never attached). */
	if (cf_cred_pre(c, true, &e) != 0) {
		syslog(LOG_ERR, "session %s: actor step %d: %s: %s", sid,
		    e.se_step, e.se_what, strerror(e.se_errno));
		_exit(CONFINE_EXIT_FAILURE);
	}
	if (jail_attach_jd(4) != 0) {
		syslog(LOG_ERR, "session %s: actor jail_attach_jd: %m", sid);
		_exit(CONFINE_EXIT_FAILURE);
	}
	(void)close(4);
	if (open(CF_R_UPPER, O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
	    O_CLOEXEC) != 4) {
		syslog(LOG_ERR, "session %s: actor upper: %m", sid);
		_exit(CONFINE_EXIT_FAILURE);
	}
	if (cf_cred_post(c, false, -1, NULL, NULL, &e) != 0) {
		syslog(LOG_ERR, "session %s: actor step %d: %s: %s", sid,
		    e.se_step, e.se_what, strerror(e.se_errno));
		_exit(CONFINE_EXIT_FAILURE);
	}
	v = PROC_TRACE_CTL_DISABLE;
	if (procctl(P_PID, 0, PROC_TRACE_CTL, &v) != 0)
		_exit(CONFINE_EXIT_FAILURE);
	_exit(dq_overlay_actor_serve(3, 4) == 0 ? 0 : 1);
}

/*
 * Fork the actor (the controller is single-threaded here: asserted).  Its
 * process descriptor and pid are the controller's; the socket is kept
 * here for cf_actor_call().
 */
int
cf_actor_start(const char *sid, const struct cf_cred *c, int ajd, int *pdp,
    pid_t *pidp)
{
	int sv[2];
	pid_t pid;

	if (socketpair(PF_LOCAL, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0)
		return (errno);
	cf_assert_single_threaded(getpid());
	pid = pdfork(pdp, PD_CLOEXEC);
	*pidp = pid;
	if (pid < 0) {
		(void)close(sv[0]);
		(void)close(sv[1]);
		return (errno);
	}
	if (pid == 0) {
		(void)close(sv[0]);
		cf_actor_main(sid, c, sv[1], ajd);
	}
	(void)close(sv[1]);
	cf_actor_sock = sv[0];
	return (0);
}

/* The overlay's actor callback: one call at a time on the socket. */
int
cf_actor_call(void *arg __unused, const struct dq_overlay_mut *m)
{
	int error;

	pthread_mutex_lock(&cf_actor_mtx);
	error = cf_actor_sock < 0 ? EIO :
	    dq_overlay_actor_call(cf_actor_sock, m);
	pthread_mutex_unlock(&cf_actor_mtx);
	return (error);
}

/*
 * Does the session's credential have access mode (R_OK, X_OK) to the
 * lower node fd (O_PATH)?  The kernel's verdict, by the actor's
 * faccessat(2) with AT_EACCESS (5.3.7 precedence, TB3): 0 when it has,
 * else the errno (EIO when the actor is gone).
 */
int
cf_actor_readable(int fd, uid_t uid, gid_t gid, int mode)
{
	struct dq_overlay_mut m;

	memset(&m, 0, sizeof(m));
	m.m_op = DQ_OVERLAY_M_ACCESS;
	m.m_dfd = m.m_dfd2 = -1;
	m.m_fd = fd;
	m.m_access = mode;
	m.m_euid = uid;
	m.m_egid = gid;
	return (cf_actor_call(NULL, &m));
}

/* The actor ends when its socket closes (5.7 step 3). */
void
cf_actor_stop(void)
{

	pthread_mutex_lock(&cf_actor_mtx);
	if (cf_actor_sock >= 0)
		(void)close(cf_actor_sock);
	cf_actor_sock = -1;
	pthread_mutex_unlock(&cf_actor_mtx);
}
