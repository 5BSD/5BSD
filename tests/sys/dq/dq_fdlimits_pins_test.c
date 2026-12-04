/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * Descriptor rights of what dq(4) hands over (design
 * dq-jail-scope-and-capmode.md rev 3.1, Part C), slice BR0: the rights and
 * Boundary states (transfer, close-on-exec, close-on-fork) an attached
 * program's open receives for each RESOLVE answer, as the kernel installs
 * them without an answer block.  Rows BRP1-BRP15 of 11.11 and 12.1; BRP7
 * is dq_resolve_test:resolve_reply_refused (drr_pad0), BRP8 and BRP9 are
 * tests/sys/kern/cap_confinement_test and cap_xfer_test, BRP11 is
 * dq_realp_test (the start's rights), BRP13 is cap_confinement_test.
 *
 * The supervisor is the test's own thread: it answers the opens of the
 * names under test through a per-case function and passes everything
 * else.  The program is an attached child whose results come back over a
 * pipe.  A state is probed by what it does: a send over a socketpair, a
 * fork child's F_GETFD, an exec'd sh(1) redirecting from the descriptor,
 * and cap_*_limit() to the loosest state (accepted only when it is the
 * state already held).
 */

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
	R_OPEN2, R_SEND2, R_RIGHTS2, R_EXISTS, R_READ
};

static void
pn_write_file(const char *path, const char *text)
{
	int fd;

	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	ATF_REQUIRE_MSG(fd != -1, "%s: %s", path, strerror(errno));
	ATF_REQUIRE_EQ((ssize_t)strlen(text), write(fd, text, strlen(text)));
	ATF_REQUIRE_EQ(0, close(fd));
}

static void
pn_init(struct pn *x)
{

	dqt_require_plane();
	memset(x, 0, sizeof(*x));
	dqt_init_manual(&x->c);
	ATF_REQUIRE(getcwd(x->cwd, sizeof(x->cwd)) != NULL);
}

static void
pn_on(struct pn *x, int i, const char *name, pn_answer_t *answer)
{

	x->name[i] = name;
	x->answer[i] = answer;
}

static bool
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

static void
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

static void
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
static void
a_pass(struct pn *x, const struct dq_event *ev,
    const struct dq_resolve_body *rb __unused, const char *path __unused)
{

	ATF_CHECK_EQ(0, dq_reply_resolve_pass(x->c.q, ev->de_id));
}

/* An FD answer minting the file "oracle" with the given rights. */
static void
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

static void
a_fd(struct pn *x, const struct dq_event *ev,
    const struct dq_resolve_body *rb __unused, const char *path __unused)
{

	pn_reply_fd(x, ev, NULL, false);
}

static void
a_fd_noread_write(struct pn *x, const struct dq_event *ev,
    const struct dq_resolve_body *rb __unused, const char *path __unused)
{
	cap_rights_t r;

	/* Writable object, but no CAP_WRITE among the rights. */
	cap_rights_init(&r, CAP_READ, CAP_SEEK, CAP_FSTAT);
	pn_reply_fd(x, ev, &r, true);
}

static void
a_fd_rw_rights(struct pn *x, const struct dq_event *ev,
    const struct dq_resolve_body *rb __unused, const char *path __unused)
{
	cap_rights_t r;

	cap_rights_init(&r, CAP_READ, CAP_WRITE, CAP_SEEK, CAP_FSTAT);
	pn_reply_fd(x, ev, &r, false);
}

/* The supervisor's own open for a SWAP answer, as dq(4) asks for it. */
static int
pn_swap_fd(const char *name, int flags)
{
	int fd;

	fd = open(name, flags | O_CLOEXEC | O_CLOFORK);
	ATF_REQUIRE_MSG(fd != -1, "supervisor open %s: %s", name,
	    strerror(errno));
	return (fd);
}

static void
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
static void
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

static void
a_swap_once(struct pn *x, const struct dq_event *ev,
    const struct dq_resolve_body *rb __unused, const char *path __unused)
{
	int fd;

	fd = pn_swap_fd("subst", O_RDONLY);
	ATF_REQUIRE_EQ(0, cap_xfer_limit(fd, CAP_XFER_ONCE));
	ATF_CHECK_EQ(0, dq_reply_resolve_swap(x->c.q, ev->de_id, fd, 0));
}

static void
a_swap_noxfer(struct pn *x, const struct dq_event *ev,
    const struct dq_resolve_body *rb __unused, const char *path __unused)
{
	int fd;

	fd = pn_swap_fd("subst", O_RDONLY);
	ATF_CHECK_EQ(0, dq_reply_resolve_swap(x->c.q, ev->de_id, fd,
	    DQ_SWAP_F_NOXFER));
}

static void
a_real(struct pn *x, const struct dq_event *ev,
    const struct dq_resolve_body *rb __unused, const char *path __unused)
{
	char real[PATH_MAX];

	ATF_REQUIRE(snprintf(real, sizeof(real), "%s/realdst", x->cwd) <
	    (int)sizeof(real));
	ATF_CHECK_EQ(0, dq_reply_resolve_real(x->c.q, ev->de_id, real));
}

/* Probes, in the program. */
static int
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
static int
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
 * can read from the descriptor; non-zero: it cannot.
 */
static int
pn_exec(int fd, int depth)
{
	char cmd[128];
	pid_t pid;
	int status;

	if (depth == 1)
		(void)snprintf(cmd, sizeof(cmd), ": <&%d", fd);
	else
		(void)snprintf(cmd, sizeof(cmd),
		    ": <&%d && exec /bin/sh -c ': <&%d'", fd, fd);
	pid = fork();
	if (pid == -1)
		return (-1);
	if (pid == 0) {
		(void)close(STDERR_FILENO);
		execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
		_exit(126);
	}
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
		return (-1);
	return (WEXITSTATUS(status));
}

/* Every state probe of fd into res. */
static void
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
static int
pn_rights_are(int fd, const cap_rights_t *want)
{
	cap_rights_t got;

	if (cap_rights_get(fd, &got) != 0)
		return (-errno);
	return (cap_rights_contains(&got, want) &&
	    cap_rights_contains(want, &got));
}

/* 1 when fd holds every right (cap_rights_get of a fresh open). */
static int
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
static void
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
static void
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

/*
 * BRP1: an FD answer installs CAP_XFER_NONE ("until stage 1c-iv"): a send
 * is ENOTCAPABLE and the state cannot be loosened; exec and fork keep it.
 */
ATF_TC_WITHOUT_HEAD(fd_answer_xfer_none);
ATF_TC_BODY(fd_answer_xfer_none, tc)
{
	struct pn x;
	struct pn_res res;
	struct pn_arg a = { "fdx", O_RDONLY };

	pn_write_file("oracle", "ORACLE");
	pn_init(&x);
	pn_on(&x, 0, "fdx", a_fd);
	pn_run(&x, p_open_probe, &a, &res);
	ATF_CHECK_EQ(1, x.seen[0]);
	ATF_REQUIRE_EQ_MSG(0, res.v[R_OPEN], "open: %s",
	    strerror(res.v[R_OPEN]));
	ATF_CHECK_EQ(ENOTCAPABLE, res.v[R_SEND]);
	ATF_CHECK_EQ(ENOTCAPABLE, res.v[R_XFER_LOOSEN]);
	ATF_CHECK_EQ(0, res.v[R_CLOEXEC_LOOSEN]);
	ATF_CHECK_EQ(0, res.v[R_CLOFORK_LOOSEN]);
	ATF_CHECK_EQ(0, res.v[R_FORK]);
	ATF_CHECK_EQ(0, res.v[R_EXEC]);
	dqt_fini(&x.c);
}

/*
 * BRP2: the order of 11.7.  Without CAP_WRITE a write on an O_RDWR served
 * descriptor is ENOTCAPABLE; with CAP_WRITE on an O_RDONLY one it is the
 * access mode's EBADF.
 */
static void
p_write_order(void *arg __unused, void *result)
{
	struct pn_res *res = result;
	int fd;

	fd = open("fdrw", O_RDWR);
	res->v[R_OPEN] = fd == -1 ? errno : 0;
	if (fd != -1) {
		res->v[R_WRITE] = DQT_ERRNO_OF(write(fd, "x", 1));
		(void)close(fd);
	}
	fd = open("fdro", O_RDONLY);
	res->v[R_OPEN2] = fd == -1 ? errno : 0;
	if (fd != -1) {
		res->v[R_SEND2] = DQT_ERRNO_OF(write(fd, "x", 1));
		(void)close(fd);
	}
}

ATF_TC_WITHOUT_HEAD(fd_answer_rights_order);
ATF_TC_BODY(fd_answer_rights_order, tc)
{
	struct pn x;
	struct pn_res res;

	pn_write_file("oracle", "ORACLE");
	pn_init(&x);
	pn_on(&x, 0, "fdrw", a_fd_noread_write);
	pn_on(&x, 1, "fdro", a_fd_rw_rights);
	pn_run(&x, p_write_order, NULL, &res);
	ATF_CHECK_EQ_MSG(0, res.v[R_OPEN], "open O_RDWR: %s",
	    strerror(res.v[R_OPEN]));
	ATF_CHECK_EQ(ENOTCAPABLE, res.v[R_WRITE]);
	ATF_CHECK_EQ_MSG(0, res.v[R_OPEN2], "open O_RDONLY: %s",
	    strerror(res.v[R_OPEN2]));
	ATF_CHECK_EQ(EBADF, res.v[R_SEND2]);
	dqt_fini(&x.c);
}

/*
 * BRP3: a SWAP installs the supervisor entry's rights, limited by its
 * transfer ceiling.
 */
static void
p_swap_rights(void *arg __unused, void *result)
{
	struct pn_res *res = result;
	cap_rights_t want;
	int fd;

	fd = open("orig", O_RDONLY);
	res->v[R_OPEN] = fd == -1 ? errno : 0;
	if (fd == -1)
		return;
	cap_rights_init(&want, CAP_READ, CAP_FSTAT);
	res->v[R_RIGHTS] = pn_rights_are(fd, &want);
	pn_states(fd, res);
	(void)close(fd);
}

ATF_TC_WITHOUT_HEAD(swap_entry_rights);
ATF_TC_BODY(swap_entry_rights, tc)
{
	struct pn x;
	struct pn_res res;

	pn_write_file("orig", "ORIGINAL");
	pn_write_file("subst", "SUBSTITUTE");
	pn_init(&x);
	pn_on(&x, 0, "orig", a_swap_limited);
	pn_run(&x, p_swap_rights, NULL, &res);
	ATF_REQUIRE_EQ_MSG(0, res.v[R_OPEN], "open: %s",
	    strerror(res.v[R_OPEN]));
	ATF_CHECK_EQ(1, res.v[R_RIGHTS]);
	/* The states are the plain entry's. */
	ATF_CHECK_EQ(0, res.v[R_SEND]);
	ATF_CHECK_EQ(0, res.v[R_EXEC]);
	ATF_CHECK_EQ(0, res.v[R_FORK]);
	dqt_fini(&x.c);
}

/*
 * BRP4: a SWAP of an entry with a locked exec or fork state is refused
 * EFTYPE; the entry stays open and the event pending, answered after.
 */
ATF_TC_WITHOUT_HEAD(swap_locked_states_refused);
ATF_TC_BODY(swap_locked_states_refused, tc)
{
	struct pn x;
	struct pn_res res;
	struct pn_arg a = { "orig", O_RDONLY };

	pn_write_file("orig", "ORIGINAL");
	pn_write_file("subst", "SUBSTITUTE");
	pn_init(&x);
	pn_on(&x, 0, "orig", a_swap_locked);
	pn_run(&x, p_open_probe, &a, &res);
	ATF_CHECK_EQ(EFTYPE, x.refused[0]);
	ATF_CHECK_EQ(0, x.refused[1]);
	ATF_CHECK_EQ(EFTYPE, x.refused[2]);
	ATF_CHECK_EQ(0, x.refused[3]);
	ATF_CHECK_EQ(1, x.seen[0]);
	pn_check_default(&res, "plain swap after the refusals");
	dqt_fini(&x.c);
}

/*
 * BRP5: a CAP_XFER_ONCE supervisor entry is consumed by the take, so the
 * program's entry is NONE; DQ_SWAP_F_NOXFER installs NONE.  (A NONE entry
 * refuses the reply: dq_swap_test:swap_refusals.)
 */
static void
p_two_xfer(void *arg __unused, void *result)
{
	struct pn_res *res = result;
	int fd;

	fd = open("orig", O_RDONLY);
	res->v[R_OPEN] = fd == -1 ? errno : 0;
	if (fd != -1) {
		res->v[R_SEND] = pn_send(fd);
		res->v[R_XFER_LOOSEN] = DQT_ERRNO_OF(cap_xfer_limit(fd,
		    CAP_XFER_UNLIMITED));
		(void)close(fd);
	}
	fd = open("orig2", O_RDONLY);
	res->v[R_OPEN2] = fd == -1 ? errno : 0;
	if (fd != -1) {
		res->v[R_SEND2] = pn_send(fd);
		res->v[R_CLOEXEC_LOOSEN] = DQT_ERRNO_OF(cap_xfer_limit(fd,
		    CAP_XFER_UNLIMITED));
		(void)close(fd);
	}
}

ATF_TC_WITHOUT_HEAD(swap_xfer_states);
ATF_TC_BODY(swap_xfer_states, tc)
{
	struct pn x;
	struct pn_res res;

	pn_write_file("orig", "ORIGINAL");
	pn_write_file("orig2", "ORIGINAL2");
	pn_write_file("subst", "SUBSTITUTE");
	pn_init(&x);
	pn_on(&x, 0, "orig", a_swap_once);
	pn_on(&x, 1, "orig2", a_swap_noxfer);
	pn_run(&x, p_two_xfer, NULL, &res);
	ATF_REQUIRE_EQ(0, res.v[R_OPEN]);
	ATF_CHECK_EQ(ENOTCAPABLE, res.v[R_SEND]);
	ATF_CHECK_EQ(ENOTCAPABLE, res.v[R_XFER_LOOSEN]);
	ATF_REQUIRE_EQ(0, res.v[R_OPEN2]);
	ATF_CHECK_EQ(ENOTCAPABLE, res.v[R_SEND2]);
	ATF_CHECK_EQ(ENOTCAPABLE, res.v[R_CLOEXEC_LOOSEN]);
	dqt_fini(&x.c);
}

/*
 * BRP6: PASS and REAL answers to an unrestricted open install the
 * kernel's own open: every right, sendable, kept across exec and fork.
 */
ATF_TC_WITHOUT_HEAD(pass_answer_full);
ATF_TC_BODY(pass_answer_full, tc)
{
	struct pn x;
	struct pn_res res;
	struct pn_arg a = { "plain", O_RDWR };

	pn_write_file("plain", "PLAIN");
	pn_init(&x);
	pn_on(&x, 0, "plain", a_pass);
	pn_run(&x, p_open_probe, &a, &res);
	ATF_CHECK_EQ(1, x.seen[0]);
	pn_check_default(&res, "PASS");
	ATF_CHECK_EQ(1, res.v[R_RIGHTS]);
	dqt_fini(&x.c);
}

/*
 * BRP6 and BRP15: a REAL answer, re-consulted after the rewrite and
 * answered PASS there, completes with the real open's capabilities.
 */
ATF_TC_WITHOUT_HEAD(real_answer_full);
ATF_TC_BODY(real_answer_full, tc)
{
	struct pn x;
	struct pn_res res;
	struct pn_arg a = { "realsrc", O_RDWR };

	pn_write_file("realdst", "REALDST");
	pn_init(&x);
	pn_on(&x, 0, "realsrc", a_real);
	pn_on(&x, 1, "realdst", a_pass);
	pn_run(&x, p_open_probe, &a, &res);
	ATF_CHECK_EQ(1, x.seen[0]);
	ATF_CHECK_EQ(1, x.seen[1]);
	pn_check_default(&res, "REAL");
	ATF_CHECK_EQ(1, res.v[R_RIGHTS]);
	dqt_fini(&x.c);
}

/*
 * BRP10: an open a standing PASS rule covers gets the default states, and
 * no DQ_IOC_STANDING_ADD exists for a rule with an appended block.
 */
ATF_TC_WITHOUT_HEAD(standing_pass_defaults);
ATF_TC_BODY(standing_pass_defaults, tc)
{
	struct pn x;
	struct pn_res res;
	struct pn_arg a = { NULL, O_RDONLY };
	char path[PATH_MAX], *big;
	size_t len;

	pn_write_file("stand", "STAND");
	pn_init(&x);
	ATF_REQUIRE(snprintf(path, sizeof(path), "%s/stand", x.cwd) <
	    (int)sizeof(path));
	/* Standing rules decide absolute names only. */
	a.name = path;
	ATF_REQUIRE_MSG(dq_standing_add(x.c.q, -1, path, 0,
	    DQ_STANDING_OP(DQ_ROP_OPEN), DQ_STANDING_PASS, 0, NULL) == 0,
	    "dq_standing_add: %s", strerror(errno));
	pn_on(&x, 0, "stand", a_pass);
	pn_run(&x, p_open_probe, &a, &res);
	ATF_CHECK_EQ(0, x.seen[0]);
	pn_check_default(&res, "standing PASS");
	/* The rev 1 rule (1064 bytes), the block and 256 commands. */
	len = 1064 + 64 + 256 * sizeof(uint64_t);
	big = calloc(1, len);
	ATF_REQUIRE(big != NULL);
	ATF_CHECK_ERRNO(ENOTTY, ioctl(x.c.q, _IOC(IOC_INOUT, 'j', 40, len),
	    big) == -1);
	free(big);
	dqt_fini(&x.c);
}

/*
 * BRP12: a PASS answer to O_RDWR | O_TRUNC truncates, and to O_CREAT
 * creates, in the kernel's own open after the reply.
 */
static void
p_effects(void *arg __unused, void *result)
{
	struct pn_res *res = result;
	struct stat st;
	int fd;

	fd = open("trunc", O_RDWR | O_TRUNC);
	res->v[R_OPEN] = fd == -1 ? errno : 0;
	if (fd != -1) {
		res->v[R_SIZE] = fstat(fd, &st) == 0 ? (int)st.st_size : -1;
		(void)close(fd);
	}
	fd = open("creat", O_RDWR | O_CREAT | O_EXCL, 0644);
	res->v[R_OPEN2] = fd == -1 ? errno : 0;
	if (fd != -1)
		(void)close(fd);
}

ATF_TC_WITHOUT_HEAD(pass_open_effects);
ATF_TC_BODY(pass_open_effects, tc)
{
	struct pn x;
	struct pn_res res;
	struct stat st;

	pn_write_file("trunc", "TRUNCATE ME");
	pn_init(&x);
	pn_on(&x, 0, "trunc", a_pass);
	pn_on(&x, 1, "creat", a_pass);
	pn_run(&x, p_effects, NULL, &res);
	ATF_CHECK_EQ(0, res.v[R_OPEN]);
	ATF_CHECK_EQ(0, res.v[R_SIZE]);
	ATF_CHECK_EQ(0, res.v[R_OPEN2]);
	ATF_CHECK_EQ(0, stat("creat", &st));
	ATF_CHECK_EQ(0, stat("trunc", &st));
	ATF_CHECK_EQ(0, st.st_size);
	dqt_fini(&x.c);
}

/*
 * BRP14: /dev/fd/N answered PASS is installed by dupfdopen with fd N's
 * rights and states.
 */
static void
p_devfd(void *arg __unused, void *result)
{
	struct pn_res *res = result;
	cap_rights_t r;
	int fd, nfd;

	fd = open("src", O_RDONLY);
	res->v[R_OPEN] = fd == -1 ? errno : 0;
	if (fd == -1)
		return;
	cap_rights_init(&r, CAP_READ, CAP_FSTAT);
	if (cap_rights_limit(fd, &r) != 0 ||
	    cap_xfer_limit(fd, CAP_XFER_NONE) != 0 ||
	    cap_cloexec_limit(fd, CAP_CLOEXEC_LOCKED) != 0 ||
	    cap_clofork_limit(fd, CAP_CLOFORK_LOCKED) != 0 ||
	    dup2(fd, STDIN_FILENO) != STDIN_FILENO) {
		res->v[R_OPEN] = errno;
		return;
	}
	(void)close(fd);
	nfd = open("/dev/fd/0", O_RDONLY);
	res->v[R_OPEN2] = nfd == -1 ? errno : 0;
	if (nfd == -1)
		return;
	res->v[R_RIGHTS2] = pn_rights_are(nfd, &r);
	pn_states(nfd, res);
	(void)close(nfd);
}

ATF_TC_WITHOUT_HEAD(devfd_dup_keeps_entry);
ATF_TC_BODY(devfd_dup_keeps_entry, tc)
{
	struct pn x;
	struct pn_res res;

	pn_write_file("src", "SOURCE");
	pn_init(&x);
	pn_on(&x, 0, "/dev/fd/0", a_pass);
	pn_run(&x, p_devfd, NULL, &res);
	ATF_REQUIRE_EQ(0, res.v[R_OPEN]);
	ATF_CHECK_EQ(1, x.seen[0]);
	ATF_REQUIRE_EQ_MSG(0, res.v[R_OPEN2], "open /dev/fd/0: %s",
	    strerror(res.v[R_OPEN2]));
	ATF_CHECK_EQ(1, res.v[R_RIGHTS2]);
	ATF_CHECK_EQ(ENOTCAPABLE, res.v[R_SEND]);
	ATF_CHECK_EQ(1, res.v[R_FORK]);
	ATF_CHECK(res.v[R_EXEC] != 0);
	ATF_CHECK_EQ(ENOTCAPABLE, res.v[R_XFER_LOOSEN]);
	ATF_CHECK_EQ(ENOTCAPABLE, res.v[R_CLOEXEC_LOOSEN]);
	ATF_CHECK_EQ(ENOTCAPABLE, res.v[R_CLOFORK_LOOSEN]);
	dqt_fini(&x.c);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, fd_answer_xfer_none);
	ATF_TP_ADD_TC(tp, fd_answer_rights_order);
	ATF_TP_ADD_TC(tp, swap_entry_rights);
	ATF_TP_ADD_TC(tp, swap_locked_states_refused);
	ATF_TP_ADD_TC(tp, swap_xfer_states);
	ATF_TP_ADD_TC(tp, pass_answer_full);
	ATF_TP_ADD_TC(tp, real_answer_full);
	ATF_TP_ADD_TC(tp, standing_pass_defaults);
	ATF_TP_ADD_TC(tp, pass_open_effects);
	ATF_TP_ADD_TC(tp, devfd_dup_keeps_entry);
	return (atf_no_error());
}
