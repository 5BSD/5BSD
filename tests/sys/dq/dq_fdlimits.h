/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * The harness of the descriptor-rights tests (dq_fdlimits_pins_test,
 * dq_fdlimits_test): a supervisor thread answering the opens of the names
 * under test, an attached program, and probes of a descriptor's rights and
 * Boundary states.  Included by one program each; static inline so that a
 * program need not use all of it.
 */
#ifndef DQ_FDLIMITS_H
#define	DQ_FDLIMITS_H

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dqt.h"

#define	PN_NRES		24

struct pn;
typedef void pn_answer_t(struct pn *, const struct dq_event *,
    const struct dq_resolve_body *, const char *);

struct pn {
	struct dqt_ctl	 c;
	const char	*name[4];	/* opens to answer: path suffixes */
	pn_answer_t	*answer[4];
	int		 seen[4];	/* RESOLVEs of each name */
	int		 refused[8];	/* errnos of refused replies */
	char		 cwd[PATH_MAX];
};

struct pn_res {
	int		 v[PN_NRES];
};

/* Probe results: 0 = the call succeeded, otherwise its errno. */
enum {
	R_OPEN, R_SEND, R_XFER_LOOSEN, R_CLOEXEC_LOOSEN, R_CLOFORK_LOOSEN,
	R_FORK, R_EXEC, R_EXEC2, R_RIGHTS, R_IOCTLS, R_WRITE, R_SIZE,
	R_OPEN2, R_SEND2, R_RIGHTS2, R_EXISTS, R_READ, R_GET
};

static inline void
pn_write_file(const char *path, const char *text)
{
	int fd;

	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	ATF_REQUIRE_MSG(fd != -1, "%s: %s", path, strerror(errno));
	ATF_REQUIRE_EQ((ssize_t)strlen(text), write(fd, text, strlen(text)));
	ATF_REQUIRE_EQ(0, close(fd));
}

static inline void
pn_init(struct pn *x)
{

	dqt_require_plane();
	memset(x, 0, sizeof(*x));
	dqt_init_manual(&x->c);
	ATF_REQUIRE(getcwd(x->cwd, sizeof(x->cwd)) != NULL);
}

/* An absolute symbolic link name -> <cwd>/target. */
static inline void
pn_link_abs(const char *target, const char *name)
{
	char cwd[PATH_MAX], path[PATH_MAX];

	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	ATF_REQUIRE(snprintf(path, sizeof(path), "%s/%s", cwd, target) <
	    (int)sizeof(path));
	ATF_REQUIRE_EQ(0, symlink(path, name));
}

static inline void
pn_on(struct pn *x, int i, const char *name, pn_answer_t *answer)
{

	x->name[i] = name;
	x->answer[i] = answer;
}

static inline bool
pn_match(const char *name, const char *path)
{
	size_t nl, pl;

	if (name == NULL)
		return (false);
	nl = strlen(name);
	pl = strlen(path);
	return (pl >= nl && strcmp(path + pl - nl, name) == 0 &&
	    (pl == nl || path[pl - nl - 1] == '/'));
}

static inline void
pn_event(const struct dq_event *ev, void *arg)
{
	struct pn *x = arg;
	const struct dq_resolve_body *rb;
	const char *path;
	int i;

	if (ev->de_op != DQ_OP_RESOLVE) {
		if (ev->de_id != 0)
			(void)dq_reply(x->c.q, ev->de_id, EIO, NULL, 0);
		return;
	}
	ATF_REQUIRE_EQ(0, dq_event_resolve(ev, &rb, &path, NULL, NULL, NULL));
	for (i = 0; i < 4; i++) {
		if (rb->drs_op == DQ_ROP_OPEN && pn_match(x->name[i], path)) {
			x->seen[i]++;
			x->answer[i](x, ev, rb, path);
			return;
		}
	}
	if (dq_reply_resolve_pass(x->c.q, ev->de_id) != 0 && errno != ESRCH)
		atf_tc_fail("PASS of \"%s\": %s", path, strerror(errno));
}

static inline void
pn_run(struct pn *x, dqt_child_fn fn, void *arg, struct pn_res *res)
{
	struct dqt_achild ch;
	int error, status;

	memset(res, 0, sizeof(*res));
	dqt_attach_spawn(&x->c, &ch, fn, arg);
	error = dqt_serve_until(x->c.q, ch.pd, NULL, pn_event, x, 30000);
	if (error == ETIMEDOUT)
		atf_tc_fail("the program neither asked nor exited");
	ATF_REQUIRE_EQ_MSG(0, error, "serving the queue: %s", strerror(error));
	status = dqt_attach_wait(&ch, res, sizeof(*res));
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "the program failed, status %#x", status);
}

/* Answers. */
static inline void
a_pass(struct pn *x, const struct dq_event *ev,
    const struct dq_resolve_body *rb __unused, const char *path __unused)
{

	ATF_CHECK_EQ(0, dq_reply_resolve_pass(x->c.q, ev->de_id));
}

/* An FD answer minting the file "oracle" with the given rights. */
static inline void
pn_reply_fd(struct pn *x, const struct dq_event *ev, const cap_rights_t *r,
    bool write)
{
	struct dq_ident_file ident;
	struct dq_policy pol;
	struct statfs sfs;
	struct stat st;
	char path[PATH_MAX];
	uint64_t obj;
	int fd;

	ATF_REQUIRE(snprintf(path, sizeof(path), "%s/oracle", x->cwd) <
	    (int)sizeof(path));
	fd = open(path, O_RDONLY | O_CLOEXEC);
	ATF_REQUIRE_MSG(fd != -1, "%s: %s", path, strerror(errno));
	dqt_ident_of(fd, path, &ident, &st, &sfs);
	if (write)
		dqt_policy_write(&pol);
	else
		dq_policy_default(&pol);
	if (r != NULL)
		pol.dp_rights = *r;
	ATF_CHECK_EQ(0, dq_reply_resolve_fd(x->c.q, ev->de_id, DQ_KIND_FILE,
	    write ? DQ_MINT_F_WRITE : 0, &ident, &pol, &obj, NULL));
	(void)close(fd);
}

static inline void
a_fd(struct pn *x, const struct dq_event *ev,
    const struct dq_resolve_body *rb __unused, const char *path __unused)
{

	pn_reply_fd(x, ev, NULL, false);
}

static inline void
a_fd_noread_write(struct pn *x, const struct dq_event *ev,
    const struct dq_resolve_body *rb __unused, const char *path __unused)
{
	cap_rights_t r;

	/* Writable object, but no CAP_WRITE among the rights. */
	cap_rights_init(&r, CAP_READ, CAP_SEEK, CAP_FSTAT);
	pn_reply_fd(x, ev, &r, true);
}

static inline void
a_fd_rw_rights(struct pn *x, const struct dq_event *ev,
    const struct dq_resolve_body *rb __unused, const char *path __unused)
{
	cap_rights_t r;

	cap_rights_init(&r, CAP_READ, CAP_WRITE, CAP_SEEK, CAP_FSTAT);
	pn_reply_fd(x, ev, &r, false);
}

/* The supervisor's own open for a SWAP answer, as dq(4) asks for it. */
static inline int
pn_swap_fd(const char *name, int flags)
{
	int fd;

	fd = open(name, flags | O_CLOEXEC | O_CLOFORK);
	ATF_REQUIRE_MSG(fd != -1, "supervisor open %s: %s", name,
	    strerror(errno));
	return (fd);
}

static inline void
a_swap_limited(struct pn *x, const struct dq_event *ev,
    const struct dq_resolve_body *rb __unused, const char *path __unused)
{
	cap_rights_t r;
	int fd;

	fd = pn_swap_fd("subst", O_RDONLY);
	cap_rights_init(&r, CAP_READ, CAP_FSTAT);
	ATF_REQUIRE_EQ(0, cap_rights_limit(fd, &r));
	ATF_CHECK_EQ(0, dq_reply_resolve_swap(x->c.q, ev->de_id, fd, 0));
}

/*
 * A locked exec or fork state on the supervisor's entry refuses the reply
 * (EFTYPE, the entry kept, the event pending); a plain entry then answers.
 */
static inline void
a_swap_locked(struct pn *x, const struct dq_event *ev,
    const struct dq_resolve_body *rb __unused, const char *path __unused)
{
	int fd;

	fd = pn_swap_fd("subst", O_RDONLY);
	ATF_REQUIRE_EQ(0, cap_cloexec_limit(fd, CAP_CLOEXEC_LOCKED));
	x->refused[0] = DQT_ERRNO_OF(dq_reply_resolve_swap(x->c.q, ev->de_id,
	    fd, 0));
	x->refused[1] = DQT_ERRNO_OF(fcntl(fd, F_GETFD));
	(void)close(fd);
	fd = pn_swap_fd("subst", O_RDONLY);
	ATF_REQUIRE_EQ(0, cap_clofork_limit(fd, CAP_CLOFORK_LOCKED));
	x->refused[2] = DQT_ERRNO_OF(dq_reply_resolve_swap(x->c.q, ev->de_id,
	    fd, 0));
	x->refused[3] = DQT_ERRNO_OF(fcntl(fd, F_GETFD));
	(void)close(fd);
	fd = pn_swap_fd("subst", O_RDONLY);
	ATF_CHECK_EQ(0, dq_reply_resolve_swap(x->c.q, ev->de_id, fd, 0));
}

static inline void
a_swap_once(struct pn *x, const struct dq_event *ev,
    const struct dq_resolve_body *rb __unused, const char *path __unused)
{
	int fd;

	fd = pn_swap_fd("subst", O_RDONLY);
	ATF_REQUIRE_EQ(0, cap_xfer_limit(fd, CAP_XFER_ONCE));
	ATF_CHECK_EQ(0, dq_reply_resolve_swap(x->c.q, ev->de_id, fd, 0));
}

static inline void
a_swap_noxfer(struct pn *x, const struct dq_event *ev,
    const struct dq_resolve_body *rb __unused, const char *path __unused)
{
	int fd;

	fd = pn_swap_fd("subst", O_RDONLY);
	ATF_CHECK_EQ(0, dq_reply_resolve_swap(x->c.q, ev->de_id, fd,
	    DQ_SWAP_F_NOXFER));
}

static inline void
a_real(struct pn *x, const struct dq_event *ev,
    const struct dq_resolve_body *rb __unused, const char *path __unused)
{
	char real[PATH_MAX];

	ATF_REQUIRE(snprintf(real, sizeof(real), "%s/reallink", x->cwd) <
	    (int)sizeof(real));
	ATF_CHECK_EQ(0, dq_reply_resolve_real(x->c.q, ev->de_id, real));
}

/* Probes, in the program. */
static inline int
pn_send(int fd)
{
	int sv[2], e, r;

	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0)
		return (errno);
	e = dqt_send_fd(sv[0], fd) == 0 ? 0 : errno;
	if (e == 0) {
		r = dqt_recv_fd(sv[1]);
		if (r >= 0)
			(void)close(r);
	}
	(void)close(sv[0]);
	(void)close(sv[1]);
	return (e);
}

/* 0: a fork child has the descriptor; 1: it does not. */
static inline int
pn_fork(int fd)
{
	pid_t pid;
	int status;

	pid = fork();
	if (pid == -1)
		return (-1);
	if (pid == 0)
		_exit(fcntl(fd, F_GETFD) == -1 ? 1 : 0);
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
		return (-1);
	return (WEXITSTATUS(status));
}

/*
 * 0: an exec'd image (depth 1), or the image that image execs (depth 2),
 * can read from the descriptor; non-zero: it cannot.  The probe forks, and
 * every table copy (a fork's, and the one an exec makes of a shared
 * table) leaves out close-on-fork entries: a descriptor with
 * CAP_CLOFORK_LOCKED is probed with pn_open_exec instead.
 */
static inline int
pn_exec(int fd, int depth)
{
	char cmd[128];
	pid_t pid;
	int status;

	if (depth == 1)
		(void)snprintf(cmd, sizeof(cmd), "exec 2>/dev/null; : <&%d",
		    fd);
	else
		(void)snprintf(cmd, sizeof(cmd),
		    "exec 2>/dev/null; : <&%d && exec /bin/sh -c ': <&%d'",
		    fd, fd);
	pid = fork();
	if (pid == -1)
		return (-1);
	if (pid == 0) {
		execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
		_exit(126);
	}
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
		return (-1);
	return (WEXITSTATUS(status));
}


/*
 * The exec probe for a descriptor whose states forbid any fork: a child
 * opens name itself (the open is consulted and answered as the program's)
 * and execs sh with no fork between, the descriptor its own; depth 2 has
 * that sh exec another.  0: the image (depth 1) or the next (depth 2) can
 * read from the descriptor; non-zero: it cannot; 125: the open failed.
 */
static inline int
pn_open_exec(const char *name, int flags, int depth)
{
	char cmd[128];
	pid_t pid;
	int fd, status;

	pid = fork();
	if (pid == -1)
		return (-1);
	if (pid == 0) {
		fd = open(name, flags);
		if (fd == -1)
			_exit(125);
		if (depth == 1)
			(void)snprintf(cmd, sizeof(cmd),
			    "exec 2>/dev/null; true <&%d", fd);
		else
			(void)snprintf(cmd, sizeof(cmd), "exec 2>/dev/null; "
			    "true <&%d && exec /bin/sh -c 'true <&%d'", fd, fd);
		execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
		_exit(126);
	}
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
		return (-1);
	return (WEXITSTATUS(status));
}

/* Every state probe of fd into res. */
static inline void
pn_states(int fd, struct pn_res *res)
{

	res->v[R_SEND] = pn_send(fd);
	res->v[R_FORK] = pn_fork(fd);
	res->v[R_EXEC] = pn_exec(fd, 1);
	res->v[R_EXEC2] = pn_exec(fd, 2);
	res->v[R_XFER_LOOSEN] = DQT_ERRNO_OF(cap_xfer_limit(fd,
	    CAP_XFER_UNLIMITED));
	res->v[R_CLOEXEC_LOOSEN] = DQT_ERRNO_OF(cap_cloexec_limit(fd,
	    CAP_CLOEXEC_UNLOCKED));
	res->v[R_CLOFORK_LOOSEN] = DQT_ERRNO_OF(cap_clofork_limit(fd,
	    CAP_CLOFORK_UNLOCKED));
}

/* 1 when fd's rights are exactly want. */
static inline int
pn_rights_are(int fd, const cap_rights_t *want)
{
	cap_rights_t got;

	if (cap_rights_get(fd, &got) != 0)
		return (-errno);
	return (cap_rights_contains(&got, want) &&
	    cap_rights_contains(want, &got));
}

/* 1 when fd holds every right (cap_rights_get of a fresh open). */
static inline int
pn_rights_full(int fd)
{
	cap_rights_t all, got;
	cap_ioctl_t cmds[1];

	if (cap_rights_get(fd, &got) != 0)
		return (-errno);
	CAP_ALL(&all);
	if (!cap_rights_contains(&got, &all))
		return (0);
	return (cap_ioctls_get(fd, cmds, nitems(cmds)) == CAP_IOCTLS_ALL);
}

struct pn_arg {
	const char	*name;
	int		 flags;
};

/* Open name and probe everything; no FD_CLOEXEC, so exec probes mean. */
static inline void
p_open_probe(void *arg, void *result)
{
	struct pn_arg *a = arg;
	struct pn_res *res = result;
	int fd;

	fd = open(a->name, a->flags, 0644);
	res->v[R_OPEN] = fd == -1 ? errno : 0;
	if (fd == -1)
		return;
	res->v[R_RIGHTS] = pn_rights_full(fd);
	pn_states(fd, res);
	(void)close(fd);
}

/* The program's view of a default entry: everything allowed. */
static inline void
pn_check_default(const struct pn_res *res, const char *what)
{

	ATF_CHECK_EQ_MSG(0, res->v[R_OPEN], "%s: open %s", what,
	    strerror(res->v[R_OPEN]));
	ATF_CHECK_EQ_MSG(0, res->v[R_SEND], "%s: send %d", what,
	    res->v[R_SEND]);
	ATF_CHECK_EQ_MSG(0, res->v[R_FORK], "%s: fork %d", what,
	    res->v[R_FORK]);
	ATF_CHECK_EQ_MSG(0, res->v[R_EXEC], "%s: exec %d", what,
	    res->v[R_EXEC]);
	ATF_CHECK_EQ_MSG(0, res->v[R_EXEC2], "%s: second exec %d", what,
	    res->v[R_EXEC2]);
	ATF_CHECK_EQ_MSG(0, res->v[R_XFER_LOOSEN], "%s: xfer %d", what,
	    res->v[R_XFER_LOOSEN]);
	ATF_CHECK_EQ_MSG(0, res->v[R_CLOEXEC_LOOSEN], "%s: cloexec %d", what,
	    res->v[R_CLOEXEC_LOOSEN]);
	ATF_CHECK_EQ_MSG(0, res->v[R_CLOFORK_LOOSEN], "%s: clofork %d", what,
	    res->v[R_CLOFORK_LOOSEN]);
}


#endif /* !DQ_FDLIMITS_H */
