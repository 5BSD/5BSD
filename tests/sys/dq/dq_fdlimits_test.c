/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * Descriptor rights of what dq(4) hands over (design
 * dq-jail-scope-and-capmode.md rev 3.1, Part C), the behaviour the slices
 * change: BRE (an O_EMPTY_PATH reopen of a served descriptor keeps its
 * Boundary states), BR1 (the answer block, DQ_RR_F_LIMITS) and BR2 (a
 * standing PASS rule's block).  dq_fdlimits_pins_test holds today's
 * behaviour.
 */

#include "dq_fdlimits.h"

/*
 * BRE (12.6 step 3a): an attached program's O_EMPTY_PATH reopen of a
 * served descriptor is answered by the controller (D164) and installed by
 * dqres_install with the source entry's exec and fork states.
 */
static void
p_served_reopen(void *arg __unused, void *result)
{
	struct pn_res *res = result;
	int fd, nfd;

	fd = open("srv", O_RDONLY);
	res->v[R_OPEN] = fd == -1 ? errno : 0;
	if (fd == -1)
		return;
	if (cap_cloexec_limit(fd, CAP_CLOEXEC_LOCKED) != 0 ||
	    cap_clofork_limit(fd, CAP_CLOFORK_ONCE) != 0) {
		res->v[R_OPEN] = errno;
		return;
	}
	nfd = openat(fd, "", O_EMPTY_PATH | O_RDONLY);
	res->v[R_OPEN2] = nfd == -1 ? errno : 0;
	if (nfd == -1)
		return;
	res->v[R_CLOEXEC_LOOSEN] = DQT_ERRNO_OF(cap_cloexec_limit(nfd,
	    CAP_CLOEXEC_UNLOCKED));
	res->v[R_CLOFORK_LOOSEN] = DQT_ERRNO_OF(cap_clofork_limit(nfd,
	    CAP_CLOFORK_UNLOCKED));
	/* ONCE, not LOCKED: ONCE may still be tightened to LOCKED. */
	res->v[R_FORK] = DQT_ERRNO_OF(cap_clofork_limit(nfd,
	    CAP_CLOFORK_ONCE));
	res->v[R_XFER_LOOSEN] = DQT_ERRNO_OF(cap_xfer_limit(nfd,
	    CAP_XFER_UNLIMITED));
	(void)close(nfd);
	(void)close(fd);
}

ATF_TC_WITHOUT_HEAD(served_emptypath_keeps_states);
ATF_TC_BODY(served_emptypath_keeps_states, tc)
{
	struct pn x;
	struct pn_res res;

	pn_write_file("oracle", "ORACLE");
	pn_init(&x);
	pn_on(&x, 0, "srv", a_fd);
	pn_on(&x, 1, "", a_fd);		/* the empty-path reopen */
	pn_run(&x, p_served_reopen, NULL, &res);
	ATF_REQUIRE_EQ_MSG(0, res.v[R_OPEN], "open: %s",
	    strerror(res.v[R_OPEN]));
	ATF_CHECK_EQ(1, x.seen[1]);
	ATF_REQUIRE_EQ_MSG(0, res.v[R_OPEN2], "reopen: %s",
	    strerror(res.v[R_OPEN2]));
	ATF_CHECK_EQ(ENOTCAPABLE, res.v[R_CLOEXEC_LOOSEN]);
	ATF_CHECK_EQ(ENOTCAPABLE, res.v[R_CLOFORK_LOOSEN]);
	ATF_CHECK_EQ(0, res.v[R_FORK]);
	ATF_CHECK_EQ(ENOTCAPABLE, res.v[R_XFER_LOOSEN]);
	dqt_fini(&x.c);
}

/*
 * BR1: the answer block (DQ_RR_F_LIMITS).  Each answer of BR-D3 carries a
 * block from the test's own copy; the program's entry is the tighter of
 * what the kernel would install and the block (BR-D4).
 */
static struct dq_limits blk;
static int blk_refused[8];
static const cap_ioctl_t blk_cmds[] = { FIONREAD, FIOCLEX };

static void
a_pass_blk(struct pn *x, const struct dq_event *ev,
    const struct dq_resolve_body *rb __unused, const char *path __unused)
{

	/*
	 * A kernel without answer blocks refuses it (EINVAL, the event
	 * pending): the failure is recorded and the open passed plainly,
	 * so the program fails its checks instead of waiting forever.
	 */
	if (dq_reply_resolve_pass_limits(x->c.q, ev->de_id, &blk) != 0) {
		ATF_CHECK_EQ_MSG(0, errno, "PASS with a block: %s",
		    strerror(errno));
		(void)dq_reply_resolve_pass(x->c.q, ev->de_id);
	}
}

static void
a_fd_blk(struct pn *x, const struct dq_event *ev,
    const struct dq_resolve_body *rb __unused, const char *path __unused)
{
	struct dq_ident_file ident;
	struct dq_policy pol;
	struct statfs sfs;
	struct stat st;
	char path2[PATH_MAX];
	uint64_t obj;
	int fd;

	ATF_REQUIRE(snprintf(path2, sizeof(path2), "%s/oracle", x->cwd) <
	    (int)sizeof(path2));
	fd = open(path2, O_RDONLY | O_CLOEXEC);
	ATF_REQUIRE(fd != -1);
	dqt_ident_of(fd, path2, &ident, &st, &sfs);
	dq_policy_default(&pol);
	ATF_CHECK_EQ_MSG(0, dq_reply_resolve_fd_limits(x->c.q, ev->de_id,
	    DQ_KIND_FILE, 0, &ident, &pol, &obj, NULL, &blk),
	    "FD with a block: %s", strerror(errno));
	(void)close(fd);
}

/* SWAP of an entry limited to READ|FSTAT|IOCTL, ioctls FIONREAD, FIONBIO. */
static void
a_swap_limited_blk(struct pn *x, const struct dq_event *ev,
    const struct dq_resolve_body *rb __unused, const char *path __unused)
{
	static const cap_ioctl_t own[] = { FIONREAD, FIONBIO };
	cap_rights_t r;
	int fd;

	fd = pn_swap_fd("subst", O_RDONLY);
	cap_rights_init(&r, CAP_READ, CAP_FSTAT, CAP_IOCTL);
	ATF_REQUIRE_EQ(0, cap_rights_limit(fd, &r));
	ATF_REQUIRE_EQ(0, cap_ioctls_limit(fd, own, nitems(own)));
	ATF_CHECK_EQ_MSG(0, dq_reply_resolve_swap_limits(x->c.q, ev->de_id,
	    fd, 0, &blk), "SWAP with a block: %s", strerror(errno));
}

static void
a_real_blk(struct pn *x, const struct dq_event *ev,
    const struct dq_resolve_body *rb __unused, const char *path __unused)
{
	char real[PATH_MAX];

	ATF_REQUIRE(snprintf(real, sizeof(real), "%s/reallink", x->cwd) <
	    (int)sizeof(real));
	if (dq_reply_resolve_real_limits(x->c.q, ev->de_id, real, &blk) != 0) {
		ATF_CHECK_EQ_MSG(0, errno, "REAL with a block: %s",
		    strerror(errno));
		(void)dq_reply_resolve_pass(x->c.q, ev->de_id);
	}
}

/* The full set of probes of an open with the given flags. */
static void
p_open_all(void *arg, void *result)
{
	struct pn_arg *a = arg;
	struct pn_res *res = result;
	cap_rights_t r;
	cap_ioctl_t cmds[4];
	ssize_t n;
	int e, f, fd, x;

	fd = open(a->name, a->flags, 0644);
	res->v[R_OPEN] = fd == -1 ? errno : 0;
	if (fd == -1)
		return;
	if (cap_rights_get(fd, &r) == 0)
		res->v[R_RIGHTS] = (cap_rights_is_set(&r, CAP_READ) ? 1 : 0) |
		    (cap_rights_is_set(&r, CAP_WRITE) ? 2 : 0) |
		    (cap_rights_is_set(&r, CAP_FSTAT) ? 4 : 0) |
		    (cap_rights_is_set(&r, CAP_SEEK) ? 8 : 0) |
		    (cap_rights_is_set(&r, CAP_IOCTL) ? 16 : 0) |
		    (cap_rights_is_set(&r, CAP_MMAP) ? 32 : 0) |
		    (cap_rights_is_set(&r, CAP_FCHMOD) ? 64 : 0);
	n = cap_ioctls_get(fd, cmds, nitems(cmds));
	res->v[R_IOCTLS] = n == CAP_IOCTLS_ALL ? -1 : (int)n;
	if (n == 1)
		res->v[R_SIZE] = cmds[0] == FIONREAD;
	res->v[R_READ] = DQT_ERRNO_OF(lseek(fd, 0, SEEK_SET));
	/* BR4: the states as the getters report them, before the probes. */
	if (cap_xfer_get(fd, &x) == 0 && cap_cloexec_get(fd, &e) == 0 &&
	    cap_clofork_get(fd, &f) == 0)
		res->v[R_GET] = x | e << 8 | f << 16;
	else
		res->v[R_GET] = -errno;
	pn_states(fd, res);
	(void)close(fd);
}

#define	RB_READ		1
#define	RB_WRITE	2
#define	RB_FSTAT	4
#define	RB_SEEK		8
#define	RB_IOCTL	16

/* BT1, BT6, BT9: a PASS with a block of every part. */
ATF_TC_WITHOUT_HEAD(pass_block_all_parts);
ATF_TC_BODY(pass_block_all_parts, tc)
{
	struct pn x;
	struct pn_res res;
	struct pn_arg a = { "plain", O_RDONLY };
	cap_rights_t r;
	uint64_t applied;

	pn_write_file("plain", "PLAIN");
	dq_limits_init(&blk);
	cap_rights_init(&r, CAP_READ, CAP_FSTAT, CAP_IOCTL);
	ATF_REQUIRE_EQ(0, dq_limits_rights(&blk, &r));
	ATF_REQUIRE_EQ(0, dq_limits_ioctls(&blk, blk_cmds, 1));
	ATF_REQUIRE_EQ(0, dq_limits_xfer(&blk, CAP_XFER_NONE));
	ATF_REQUIRE_EQ(0, dq_limits_cloexec(&blk, CAP_CLOEXEC_LOCKED));
	ATF_REQUIRE_EQ(0, dq_limits_clofork(&blk, CAP_CLOFORK_LOCKED));
	applied = dqt_counter("kern.dq.limits_applied");
	pn_init(&x);
	pn_on(&x, 0, "plain", a_pass_blk);
	pn_run(&x, p_open_all, &a, &res);
	ATF_REQUIRE_EQ_MSG(0, res.v[R_OPEN], "open: %s",
	    strerror(res.v[R_OPEN]));
	ATF_CHECK_EQ(RB_READ | RB_FSTAT | RB_IOCTL, res.v[R_RIGHTS]);
	ATF_CHECK_EQ(1, res.v[R_IOCTLS]);
	ATF_CHECK_EQ(1, res.v[R_SIZE]);
	/* No CAP_SEEK: Capsicum's order, ENOTCAPABLE (11.7). */
	ATF_CHECK_EQ(ENOTCAPABLE, res.v[R_READ]);
	ATF_CHECK_EQ(ENOTCAPABLE, res.v[R_SEND]);
	ATF_CHECK_EQ(1, res.v[R_FORK]);
	ATF_CHECK(res.v[R_EXEC] != 0);
	ATF_CHECK_EQ(ENOTCAPABLE, res.v[R_XFER_LOOSEN]);
	ATF_CHECK_EQ(ENOTCAPABLE, res.v[R_CLOEXEC_LOOSEN]);
	ATF_CHECK_EQ(ENOTCAPABLE, res.v[R_CLOFORK_LOOSEN]);
	ATF_CHECK_EQ(CAP_XFER_NONE | CAP_CLOEXEC_LOCKED << 8 |
	    CAP_CLOFORK_LOCKED << 16, res.v[R_GET]);
	ATF_CHECK(dqt_counter("kern.dq.limits_applied") > applied);
	dqt_fini(&x.c);
}

/*
 * BT5: CLOEXEC_ONCE, CLOFORK_LOCKED and XFER_NONE: the next image has it,
 * the one after does not, a fork child does not, and it cannot be sent.
 */
/* BT5: the exec probes open in the probing process (pn_open_exec). */
static void
p_open_next(void *arg, void *result)
{
	struct pn_arg *a = arg;
	struct pn_res *res = result;

	p_open_all(arg, result);
	res->v[R_EXEC] = pn_open_exec(a->name, a->flags, 1);
	res->v[R_EXEC2] = pn_open_exec(a->name, a->flags, 2);
}

ATF_TC_WITHOUT_HEAD(pass_block_next_program_only);
ATF_TC_BODY(pass_block_next_program_only, tc)
{
	struct pn x;
	struct pn_res res;
	struct pn_arg a = { "plain", O_RDONLY };

	pn_write_file("plain", "PLAIN");
	dq_limits_init(&blk);
	ATF_REQUIRE_EQ(0, dq_limits_xfer(&blk, CAP_XFER_NONE));
	ATF_REQUIRE_EQ(0, dq_limits_cloexec(&blk, CAP_CLOEXEC_ONCE));
	ATF_REQUIRE_EQ(0, dq_limits_clofork(&blk, CAP_CLOFORK_LOCKED));
	pn_init(&x);
	pn_on(&x, 0, "plain", a_pass_blk);
	pn_run(&x, p_open_next, &a, &res);
	ATF_REQUIRE_EQ(0, res.v[R_OPEN]);
	ATF_CHECK_EQ(0, res.v[R_EXEC]);
	ATF_CHECK(res.v[R_EXEC2] != 0);
	ATF_CHECK_EQ(1, res.v[R_FORK]);
	ATF_CHECK_EQ(ENOTCAPABLE, res.v[R_SEND]);
	/* Rights were not named: the kernel's own open's. */
	ATF_CHECK_EQ(0, res.v[R_READ]);
	ATF_CHECK_EQ(-1, res.v[R_IOCTLS]);
	dqt_fini(&x.c);
}

/* BT1, BT3: an FD answer's block narrows rights; transfer stays NONE. */
ATF_TC_WITHOUT_HEAD(fd_block);
ATF_TC_BODY(fd_block, tc)
{
	struct pn x;
	struct pn_res res;
	struct pn_arg a = { "fdx", O_RDONLY };
	cap_rights_t r;
	uint64_t clipped;

	pn_write_file("oracle", "ORACLE");
	dq_limits_init(&blk);
	cap_rights_init(&r, CAP_READ, CAP_FSTAT);
	ATF_REQUIRE_EQ(0, dq_limits_rights(&blk, &r));
	ATF_REQUIRE_EQ(0, dq_limits_xfer(&blk, CAP_XFER_UNLIMITED));
	ATF_REQUIRE_EQ(0, dq_limits_cloexec(&blk, CAP_CLOEXEC_ONCE));
	clipped = dqt_counter("kern.dq.limits_clipped");
	pn_init(&x);
	pn_on(&x, 0, "fdx", a_fd_blk);
	pn_run(&x, p_open_all, &a, &res);
	ATF_REQUIRE_EQ_MSG(0, res.v[R_OPEN], "open: %s",
	    strerror(res.v[R_OPEN]));
	ATF_CHECK_EQ(RB_READ | RB_FSTAT, res.v[R_RIGHTS]);
	ATF_CHECK_EQ(ENOTCAPABLE, res.v[R_SEND]);
	ATF_CHECK_EQ(ENOTCAPABLE, res.v[R_XFER_LOOSEN]);
	ATF_CHECK_EQ(0, res.v[R_EXEC]);
	ATF_CHECK(res.v[R_EXEC2] != 0);
	/* XFER UNLIMITED asked of a NONE entry is clipped (BR-D5). */
	ATF_CHECK(dqt_counter("kern.dq.limits_clipped") > clipped);
	dqt_fini(&x.c);
}

/*
 * BT4, BT7: a SWAP of an UNLIMITED entry with a block asking ONCE: the
 * first send works and the second does not; rights are the tighter of the
 * entry's and the block's, ioctls the intersection of the two lists.
 */
static void
p_once(void *arg __unused, void *result)
{
	struct pn_res *res = result;
	cap_ioctl_t cmds[4];
	cap_rights_t r;
	ssize_t n;
	int fd;

	fd = open("orig", O_RDONLY);
	res->v[R_OPEN] = fd == -1 ? errno : 0;
	if (fd == -1)
		return;
	if (cap_rights_get(fd, &r) == 0)
		res->v[R_RIGHTS] = (cap_rights_is_set(&r, CAP_READ) ? 1 : 0) |
		    (cap_rights_is_set(&r, CAP_FSTAT) ? 4 : 0) |
		    (cap_rights_is_set(&r, CAP_IOCTL) ? 16 : 0);
	n = cap_ioctls_get(fd, cmds, nitems(cmds));
	res->v[R_IOCTLS] = n == CAP_IOCTLS_ALL ? -1 : (int)n;
	res->v[R_SIZE] = n == 1 && cmds[0] == FIONREAD;
	res->v[R_SEND] = pn_send(fd);
	res->v[R_SEND2] = pn_send(fd);
	(void)close(fd);
}

ATF_TC_WITHOUT_HEAD(swap_block_once_and_intersection);
ATF_TC_BODY(swap_block_once_and_intersection, tc)
{
	struct pn x;
	struct pn_res res;
	cap_rights_t r;

	pn_write_file("orig", "ORIGINAL");
	pn_write_file("subst", "SUBSTITUTE");
	dq_limits_init(&blk);
	cap_rights_init(&r, CAP_READ, CAP_FSTAT, CAP_IOCTL, CAP_WRITE);
	ATF_REQUIRE_EQ(0, dq_limits_rights(&blk, &r));
	ATF_REQUIRE_EQ(0, dq_limits_ioctls(&blk, blk_cmds, nitems(blk_cmds)));
	ATF_REQUIRE_EQ(0, dq_limits_xfer(&blk, CAP_XFER_ONCE));
	pn_init(&x);
	pn_on(&x, 0, "orig", a_swap_limited_blk);
	pn_run(&x, p_once, NULL, &res);
	ATF_REQUIRE_EQ_MSG(0, res.v[R_OPEN], "open: %s",
	    strerror(res.v[R_OPEN]));
	ATF_CHECK_EQ(RB_READ | RB_FSTAT | RB_IOCTL, res.v[R_RIGHTS]);
	ATF_CHECK_EQ(1, res.v[R_IOCTLS]);
	ATF_CHECK_EQ(1, res.v[R_SIZE]);
	ATF_CHECK_EQ(0, res.v[R_SEND]);
	ATF_CHECK_EQ(ENOTCAPABLE, res.v[R_SEND2]);
	dqt_fini(&x.c);
}

/*
 * M10: a REAL answer's block holds through the re-consultation, which a
 * plain PASS answers: an answer without a block loosens nothing.
 */
ATF_TC_WITHOUT_HEAD(real_block_accumulates);
ATF_TC_BODY(real_block_accumulates, tc)
{
	struct pn x;
	struct pn_res res;
	struct pn_arg a = { "realsrc", O_RDONLY };
	cap_rights_t r;

	pn_write_file("realdst", "REALDST");
	/*
	 * The REAL answer names reallink, an absolute symbolic link to
	 * realdst: the walk is consulted again at it (DQ_RF_SYMLINK_RESTART).
	 */
	pn_link_abs("realdst", "reallink");
	dq_limits_init(&blk);
	cap_rights_init(&r, CAP_READ, CAP_FSTAT, CAP_SEEK);
	ATF_REQUIRE_EQ(0, dq_limits_rights(&blk, &r));
	ATF_REQUIRE_EQ(0, dq_limits_clofork(&blk, CAP_CLOFORK_LOCKED));
	pn_init(&x);
	pn_on(&x, 0, "realsrc", a_real_blk);
	pn_on(&x, 1, "realdst", a_pass);
	pn_run(&x, p_open_all, &a, &res);
	ATF_CHECK_EQ(1, x.seen[0]);
	ATF_CHECK_EQ(1, x.seen[1]);
	ATF_REQUIRE_EQ(0, res.v[R_OPEN]);
	ATF_CHECK_EQ(RB_READ | RB_FSTAT | RB_SEEK, res.v[R_RIGHTS]);
	ATF_CHECK_EQ(1, res.v[R_FORK]);
	ATF_CHECK_EQ(0, res.v[R_SEND]);
	dqt_fini(&x.c);
}

/*
 * BT8: the transfer ceiling.  The entry keeps its rights; what a send of
 * it conveys is the ceiling.
 */
static void
p_ceiling(void *arg __unused, void *result)
{
	struct pn_res *res = result;
	cap_rights_t r;
	int fd, nfd, sv[2];

	fd = open("plain", O_RDONLY);
	res->v[R_OPEN] = fd == -1 ? errno : 0;
	if (fd == -1)
		return;
	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0)
		return;
	res->v[R_SEND] = dqt_send_fd(sv[0], fd) == 0 ? 0 : errno;
	nfd = dqt_recv_fd(sv[1]);
	res->v[R_OPEN2] = nfd == -1 ? errno : 0;
	if (nfd != -1 && cap_rights_get(nfd, &r) == 0)
		res->v[R_RIGHTS2] = (cap_rights_is_set(&r, CAP_READ) ? 1 : 0) |
		    (cap_rights_is_set(&r, CAP_FSTAT) ? 4 : 0) |
		    (cap_rights_is_set(&r, CAP_SEEK) ? 8 : 0);
	if (cap_rights_get(fd, &r) == 0)
		res->v[R_RIGHTS] = cap_rights_is_set(&r, CAP_SEEK) ? 8 : 0;
}

ATF_TC_WITHOUT_HEAD(pass_block_xfer_ceiling);
ATF_TC_BODY(pass_block_xfer_ceiling, tc)
{
	struct pn x;
	struct pn_res res;
	cap_rights_t r;

	pn_write_file("plain", "PLAIN");
	dq_limits_init(&blk);
	cap_rights_init(&r, CAP_READ, CAP_FSTAT);
	ATF_REQUIRE_EQ(0, dq_limits_xfer_rights(&blk, &r));
	pn_init(&x);
	pn_on(&x, 0, "plain", a_pass_blk);
	pn_run(&x, p_ceiling, NULL, &res);
	ATF_REQUIRE_EQ(0, res.v[R_OPEN]);
	ATF_CHECK_EQ(0, res.v[R_SEND]);
	ATF_REQUIRE_EQ(0, res.v[R_OPEN2]);
	ATF_CHECK_EQ(RB_READ | RB_FSTAT, res.v[R_RIGHTS2]);
	ATF_CHECK_EQ(RB_SEEK, res.v[R_RIGHTS]);
	dqt_fini(&x.c);
}

/*
 * BT10 and H4: refused blocks, each EINVAL with the event still pending,
 * then a plain PASS answers it.  The open's own flags (O_RDWR | O_TRUNC)
 * need CAP_READ, CAP_WRITE and CAP_FTRUNCATE; a read-only block is
 * refused before the open truncates anything.
 */
static int
blk_raw(struct pn *x, uint64_t id, const struct dq_fd_limits *dfl,
    size_t ncmds)
{
	struct {
		struct dq_resolve_reply	rr;
		uint64_t		cmds[DQ_FDL_IOCTLS_MAX + 1];
		struct dq_fd_limits	dfl;
	} r;
	char *p;

	memset(&r, 0, sizeof(r));
	r.rr.drr_kind = DQ_RESOLVE_PASS;
	r.rr.drr_flags = DQ_RR_F_LIMITS;
	p = (char *)r.cmds + ncmds * sizeof(uint64_t);
	memcpy(p, dfl, sizeof(*dfl));
	return (dq_reply(x->c.q, id, 0, &r, sizeof(r.rr) +
	    ncmds * sizeof(uint64_t) + sizeof(*dfl)));
}

static void
a_refusals(struct pn *x, const struct dq_event *ev,
    const struct dq_resolve_body *rb __unused, const char *path __unused)
{
	struct dq_fd_limits dfl;
	struct dq_limits l;
	cap_rights_t r;

	/* Rights that do not cover O_RDWR | O_TRUNC (H4). */
	dq_limits_init(&l);
	cap_rights_init(&r, CAP_READ, CAP_FSTAT);
	ATF_REQUIRE_EQ(0, dq_limits_rights(&l, &r));
	blk_refused[0] = DQT_ERRNO_OF(dq_reply_resolve_pass_limits(x->c.q,
	    ev->de_id, &l));
	/* A state value outside its kind. */
	dq_limits_init(&l);
	dfl = l.dl_block;
	dfl.dfl_flags = DQ_FDL_CLOEXEC;
	dfl.dfl_cloexec_state = 7;
	blk_refused[1] = DQT_ERRNO_OF(blk_raw(x, ev->de_id, &dfl, 0));
	/* A rights version that is not CAP_RIGHTS_VERSION. */
	dfl = l.dl_block;
	dfl.dfl_rights_version = CAP_RIGHTS_VERSION + 1;
	blk_refused[2] = DQT_ERRNO_OF(blk_raw(x, ev->de_id, &dfl, 0));
	/* More than 256 commands. */
	dfl = l.dl_block;
	dfl.dfl_flags = DQ_FDL_IOCTLS;
	dfl.dfl_nioctls = DQ_FDL_IOCTLS_MAX + 1;
	blk_refused[3] = DQT_ERRNO_OF(blk_raw(x, ev->de_id, &dfl,
	    DQ_FDL_IOCTLS_MAX + 1));
	/* A part set without its flag; a flag outside DQ_FDL_VALID. */
	dfl = l.dl_block;
	dfl.dfl_xfer_state = CAP_XFER_NONE;
	blk_refused[4] = DQT_ERRNO_OF(blk_raw(x, ev->de_id, &dfl, 0));
	dfl = l.dl_block;
	dfl.dfl_flags = 0x200;
	blk_refused[5] = DQT_ERRNO_OF(blk_raw(x, ev->de_id, &dfl, 0));
	/* A block with fewer bytes than it says. */
	dfl = l.dl_block;
	dfl.dfl_flags = DQ_FDL_IOCTLS;
	dfl.dfl_nioctls = 2;
	blk_refused[6] = DQT_ERRNO_OF(blk_raw(x, ev->de_id, &dfl, 1));
	ATF_CHECK_EQ(0, dq_reply_resolve_pass(x->c.q, ev->de_id));
}

/* A block on a lookup that installs nothing (stat): EINVAL. */
static void
a_stat_blk(struct pn *x, const struct dq_event *ev,
    const struct dq_resolve_body *rb, const char *path __unused)
{
	struct dq_limits l;

	if (rb->drs_op != DQ_ROP_STAT) {
		ATF_CHECK_EQ(0, dq_reply_resolve_pass(x->c.q, ev->de_id));
		return;
	}
	dq_limits_init(&l);
	ATF_REQUIRE_EQ(0, dq_limits_xfer(&l, CAP_XFER_NONE));
	blk_refused[7] = DQT_ERRNO_OF(dq_reply_resolve_pass_limits(x->c.q,
	    ev->de_id, &l));
	ATF_CHECK_EQ(0, dq_reply_resolve_pass(x->c.q, ev->de_id));
}

static void
p_refusals(void *arg __unused, void *result)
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
	res->v[R_OPEN2] = DQT_ERRNO_OF(stat("statme", &st));
}

ATF_TC_WITHOUT_HEAD(block_refusals);
ATF_TC_BODY(block_refusals, tc)
{
	struct pn x;
	struct pn_res res;
	int i;

	pn_write_file("trunc", "TRUNCATE ME");
	pn_write_file("statme", "STAT");
	memset(blk_refused, 0, sizeof(blk_refused));
	pn_init(&x);
	pn_on(&x, 0, "trunc", a_refusals);
	pn_run(&x, p_refusals, NULL, &res);
	ATF_REQUIRE_EQ(0, res.v[R_OPEN]);
	ATF_CHECK_EQ(0, res.v[R_SIZE]);
	for (i = 0; i < 7; i++)
		ATF_CHECK_EQ_MSG(EINVAL, blk_refused[i], "refusal %d: %d", i,
		    blk_refused[i]);
	dqt_fini(&x.c);
}

/*
 * BT10: a block on an answer to a lookup that is not an open (stat) is
 * EINVAL; the event stays pending.  The handler sees every op on the name.
 */
static void
pn_event_any(const struct dq_event *ev, void *arg)
{
	struct pn *x = arg;
	const struct dq_resolve_body *rb;
	const char *path;

	if (ev->de_op != DQ_OP_RESOLVE) {
		if (ev->de_id != 0)
			(void)dq_reply(x->c.q, ev->de_id, EIO, NULL, 0);
		return;
	}
	ATF_REQUIRE_EQ(0, dq_event_resolve(ev, &rb, &path, NULL, NULL, NULL));
	if (pn_match("statme", path)) {
		a_stat_blk(x, ev, rb, path);
		return;
	}
	(void)dq_reply_resolve_pass(x->c.q, ev->de_id);
}

ATF_TC_WITHOUT_HEAD(block_on_stat_refused);
ATF_TC_BODY(block_on_stat_refused, tc)
{
	struct pn x;
	struct pn_res res;
	struct dqt_achild ch;
	int error;

	pn_write_file("trunc", "T");
	pn_write_file("statme", "STAT");
	blk_refused[7] = 0;
	pn_init(&x);
	dqt_attach_spawn(&x.c, &ch, p_refusals, NULL);
	error = dqt_serve_until(x.c.q, ch.pd, NULL, pn_event_any, &x, 30000);
	ATF_REQUIRE_EQ(0, error);
	(void)dqt_attach_wait(&ch, &res, sizeof(res));
	ATF_CHECK_EQ(0, res.v[R_OPEN2]);
	ATF_CHECK_EQ(EINVAL, blk_refused[7]);
	dqt_fini(&x.c);
}

/*
 * M8: /dev/fd/N answered PASS with a block: the copy dupfdopen makes is
 * the tighter of fd N's entry and the block.
 */
static void
p_devfd_blk(void *arg __unused, void *result)
{
	struct pn_res *res = result;
	int e, f, fd, nfd, x;

	fd = open("src", O_RDONLY);
	if (fd == -1 || dup2(fd, STDIN_FILENO) != STDIN_FILENO) {
		res->v[R_OPEN] = errno;
		return;
	}
	(void)close(fd);
	nfd = open("/dev/fd/0", O_RDONLY);
	res->v[R_OPEN2] = nfd == -1 ? errno : 0;
	if (nfd == -1)
		return;
	if (cap_xfer_get(nfd, &x) == 0 && cap_cloexec_get(nfd, &e) == 0 &&
	    cap_clofork_get(nfd, &f) == 0)
		res->v[R_GET] = x | e << 8 | f << 16;
	pn_states(nfd, res);
	/* The source entry is untouched. */
	res->v[R_SEND2] = pn_send(STDIN_FILENO);
	(void)close(nfd);
}

ATF_TC_WITHOUT_HEAD(devfd_block);
ATF_TC_BODY(devfd_block, tc)
{
	struct pn x;
	struct pn_res res;
	uint64_t applied;

	pn_write_file("src", "SOURCE");
	dq_limits_init(&blk);
	ATF_REQUIRE_EQ(0, dq_limits_xfer(&blk, CAP_XFER_NONE));
	ATF_REQUIRE_EQ(0, dq_limits_clofork(&blk, CAP_CLOFORK_LOCKED));
	applied = dqt_counter("kern.dq.limits_applied");
	pn_init(&x);
	pn_on(&x, 0, "/dev/fd/0", a_pass_blk);
	pn_run(&x, p_devfd_blk, NULL, &res);
	ATF_REQUIRE_EQ(0, res.v[R_OPEN]);
	ATF_REQUIRE_EQ_MSG(0, res.v[R_OPEN2], "open /dev/fd/0: %s",
	    strerror(res.v[R_OPEN2]));
	ATF_CHECK_EQ(ENOTCAPABLE, res.v[R_SEND]);
	ATF_CHECK_EQ(1, res.v[R_FORK]);
	/* The block's states, the exec state fd 0's (default). */
	ATF_CHECK_EQ(CAP_XFER_NONE | CAP_CLOEXEC_UNLOCKED << 8 |
	    CAP_CLOFORK_LOCKED << 16, res.v[R_GET]);
	ATF_CHECK_EQ(0, res.v[R_SEND2]);
	/* M2: the /dev/fd install under a block is noted as any other. */
	ATF_CHECK(dqt_counter("kern.dq.limits_applied") > applied);
	dqt_fini(&x.c);
}

/*
 * BT13 (bounded): many opens answered with blocks while the program forks
 * and execs; every descriptor is installed with the block's states.
 */
#define	STORM_N		200
static void
p_storm(void *arg __unused, void *result)
{
	struct pn_res *res = result;
	int fd, i;

	for (i = 0; i < STORM_N; i++) {
		fd = open("plain", O_RDONLY);
		if (fd == -1) {
			res->v[R_OPEN]++;
			continue;
		}
		if (cap_clofork_limit(fd, CAP_CLOFORK_UNLOCKED) != -1 ||
		    errno != ENOTCAPABLE)
			res->v[R_CLOFORK_LOOSEN]++;
		if ((i % 20) == 0) {
			if (pn_fork(fd) != 1)
				res->v[R_FORK]++;
			if (pn_exec(fd, 1) == 0)
				res->v[R_EXEC]++;
		}
		(void)close(fd);
	}
}

ATF_TC_WITHOUT_HEAD(block_storm);
ATF_TC_BODY(block_storm, tc)
{
	struct pn x;
	struct pn_res res;

	pn_write_file("plain", "PLAIN");
	dq_limits_init(&blk);
	ATF_REQUIRE_EQ(0, dq_limits_cloexec(&blk, CAP_CLOEXEC_LOCKED));
	ATF_REQUIRE_EQ(0, dq_limits_clofork(&blk, CAP_CLOFORK_LOCKED));
	pn_init(&x);
	pn_on(&x, 0, "plain", a_pass_blk);
	pn_run(&x, p_storm, NULL, &res);
	ATF_CHECK_EQ(STORM_N, x.seen[0]);
	ATF_CHECK_EQ(0, res.v[R_OPEN]);
	ATF_CHECK_EQ(0, res.v[R_CLOFORK_LOOSEN]);
	ATF_CHECK_EQ(0, res.v[R_FORK]);
	ATF_CHECK_EQ(0, res.v[R_EXEC]);
	dqt_fini(&x.c);
}

/*
 * BR2 (BT11): a standing PASS rule with a block.  An open it decides posts
 * nothing and installs what a PASS reply with the block would; an open
 * whose flags the block does not cover is posted instead (H4).
 */
static void
p_two_opens(void *arg, void *result)
{
	struct pn_res *res = result;
	int fd;

	fd = open(arg, O_RDONLY);
	res->v[R_OPEN] = fd == -1 ? errno : 0;
	if (fd != -1) {
		res->v[R_SEND] = pn_send(fd);
		res->v[R_CLOEXEC_LOOSEN] = DQT_ERRNO_OF(cap_cloexec_limit(fd,
		    CAP_CLOEXEC_UNLOCKED));
		(void)close(fd);
	}
	fd = open(arg, O_RDWR);
	res->v[R_OPEN2] = fd == -1 ? errno : 0;
	if (fd != -1) {
		res->v[R_SEND2] = pn_send(fd);
		(void)close(fd);
	}
}

ATF_TC_WITHOUT_HEAD(standing_rule_block);
ATF_TC_BODY(standing_rule_block, tc)
{
	struct pn x;
	struct pn_res res;
	struct dq_limits l;
	cap_rights_t r;
	char path[PATH_MAX];

	pn_write_file("stand", "STAND");
	pn_init(&x);
	ATF_REQUIRE(snprintf(path, sizeof(path), "%s/stand", x.cwd) <
	    (int)sizeof(path));
	dq_limits_init(&l);
	cap_rights_init(&r, CAP_READ, CAP_FSTAT, CAP_SEEK);
	ATF_REQUIRE_EQ(0, dq_limits_rights(&l, &r));
	ATF_REQUIRE_EQ(0, dq_limits_xfer(&l, CAP_XFER_NONE));
	ATF_REQUIRE_EQ(0, dq_limits_cloexec(&l, CAP_CLOEXEC_LOCKED));
	ATF_REQUIRE_MSG(dq_standing_add_limits(x.c.q, -1, path,
	    DQ_STANDING_F_OPEN_WRITE, DQ_STANDING_OP(DQ_ROP_OPEN),
	    DQ_STANDING_PASS, 0, &l, NULL) == 0, "dq_standing_add_limits: %s",
	    strerror(errno));
	pn_on(&x, 0, "stand", a_pass);
	pn_run(&x, p_two_opens, path, &res);
	ATF_REQUIRE_EQ(0, res.v[R_OPEN]);
	ATF_CHECK_EQ(ENOTCAPABLE, res.v[R_SEND]);
	ATF_CHECK_EQ(ENOTCAPABLE, res.v[R_CLOEXEC_LOOSEN]);
	/* The O_RDWR open was posted and passed: a default entry. */
	ATF_CHECK_EQ(1, x.seen[0]);
	ATF_REQUIRE_EQ(0, res.v[R_OPEN2]);
	ATF_CHECK_EQ(0, res.v[R_SEND2]);
	dqt_fini(&x.c);
}

/* BT11: the scope of a rule's block, and the old layout's command. */
ATF_TC_WITHOUT_HEAD(standing_rule_block_scope);
ATF_TC_BODY(standing_rule_block_scope, tc)
{
	struct dq_standing_rule_v1 v1;
	struct dq_limits l;
	int q;

	dqt_require_plane();
	q = dqt_open_queue();
	dq_limits_init(&l);
	ATF_REQUIRE_EQ(0, dq_limits_xfer(&l, CAP_XFER_NONE));
	/* Only a PASS rule for opens alone carries one. */
	ATF_CHECK_ERRNO(EINVAL, dq_standing_add_limits(q, -1, "/a", 0,
	    DQ_STANDING_OP(DQ_ROP_OPEN), DQ_STANDING_ERRNO, EACCES, &l,
	    NULL) == -1);
	ATF_CHECK_ERRNO(EINVAL, dq_standing_add_limits(q, -1, "/a", 0,
	    DQ_STANDING_OP(DQ_ROP_OPEN), DQ_STANDING_ASK, 0, &l,
	    NULL) == -1);
	ATF_CHECK_ERRNO(EINVAL, dq_standing_add_limits(q, -1, "/a", 0,
	    DQ_STANDING_OP(DQ_ROP_OPEN) | DQ_STANDING_OP(DQ_ROP_STAT),
	    DQ_STANDING_PASS, 0, &l, NULL) == -1);
	ATF_CHECK_EQ(0, dq_standing_add_limits(q, -1, "/a", 0,
	    DQ_STANDING_OP(DQ_ROP_OPEN), DQ_STANDING_PASS, 0, &l, NULL));
	/* The layout without the block is still accepted. */
	memset(&v1, 0, sizeof(v1));
	v1.dqs_version = DQ_API_VERSION;
	v1.dqs_ops = DQ_STANDING_OP(DQ_ROP_STAT);
	v1.dqs_action = DQ_STANDING_PASS;
	v1.dqs_rootfd = -1;
	v1.dqs_pathlen = 2;
	memcpy(v1.dqs_path, "/b", 2);
	ATF_CHECK_EQ_MSG(0, ioctl(q, DQ_IOC_STANDING_ADD_V1, &v1),
	    "DQ_IOC_STANDING_ADD_V1: %s", strerror(errno));
	ATF_CHECK(v1.dqs_id != 0);
	/* ... and never with DQ_STANDING_F_LIMITS. */
	v1.dqs_flags = DQ_STANDING_F_LIMITS;
	memcpy(v1.dqs_path, "/c", 2);
	ATF_CHECK_ERRNO(EINVAL, ioctl(q, DQ_IOC_STANDING_ADD_V1, &v1) == -1);
	(void)close(q);
}

/*
 * A block's ioctl list intersected with a start list that names FIONREAD
 * 256 times (fdlimits_apply, filecaps_restrict): the start is STRICTREL,
 * so the entry before the block carries that list, and a block of
 * {FIONREAD} keeps all 256 copies.  A functional case only: a kernel
 * without blocks refuses the answer (EINVAL), and every kernel with them
 * has the H1 fix (issue 2026-12-05-filecaps-restrict-ioctl-intersection-
 * heap-overflow), so it cannot show that overflow.  H1's pin is
 * cap_xfer_test:xfer_ioctls_duplicates_restrict (dev result: run DF-PIN).
 * The opens repeat with small M_FILECAPS allocations churning between.
 */
#define	DUP_CMDS	256
static void
p_dup_ioctls(void *arg __unused, void *result)
{
	struct pn_res *res = result;
	cap_ioctl_t cmds[DUP_CMDS], got[DUP_CMDS + 1], one;
	cap_rights_t r;
	ssize_t n;
	int d, fd, i, j, k;

	for (i = 0; i < DUP_CMDS; i++)
		cmds[i] = FIONREAD;
	one = FIONREAD;
	d = open(".", O_RDONLY | O_DIRECTORY);
	cap_rights_init(&r, CAP_LOOKUP, CAP_READ, CAP_FSTAT, CAP_IOCTL);
	if (d == -1 || cap_rights_limit(d, &r) != 0 ||
	    cap_ioctls_limit(d, cmds, DUP_CMDS) != 0) {
		res->v[R_OPEN] = errno;
		return;
	}
	for (k = 0; k < 32; k++) {
		fd = openat(d, "plain", O_RDONLY);
		if (fd == -1) {
			res->v[R_OPEN] = errno;
			return;
		}
		n = cap_ioctls_get(fd, got, nitems(got));
		if (n != DUP_CMDS)
			res->v[R_IOCTLS]++;
		for (i = 0; i < n && i < DUP_CMDS; i++)
			if (got[i] != FIONREAD)
				res->v[R_SIZE]++;
		(void)close(fd);
		for (j = 0; j < 64; j++) {
			fd = openat(d, "plain", O_RDONLY | O_CLOEXEC);
			if (fd != -1) {
				(void)cap_ioctls_limit(fd, &one, 1);
				(void)close(fd);
			}
		}
	}
	(void)close(d);
}

ATF_TC_WITHOUT_HEAD(block_ioctls_duplicate_start);
ATF_TC_BODY(block_ioctls_duplicate_start, tc)
{
	struct pn x;
	struct pn_res res;
	static const cap_ioctl_t one[] = { FIONREAD };

	pn_write_file("plain", "PLAIN");
	dq_limits_init(&blk);
	ATF_REQUIRE_EQ(0, dq_limits_ioctls(&blk, one, nitems(one)));
	pn_init(&x);
	pn_on(&x, 0, "plain", a_pass_blk);
	pn_run(&x, p_dup_ioctls, NULL, &res);
	ATF_REQUIRE_EQ_MSG(0, res.v[R_OPEN], "open: %s",
	    strerror(res.v[R_OPEN]));
	ATF_CHECK_EQ(0, res.v[R_IOCTLS]);
	ATF_CHECK_EQ(0, res.v[R_SIZE]);
	dqt_fini(&x.c);
}

/*
 * Review 1, H2: a reopen of a descriptor installed under a block keeps the
 * block's transfer ceiling.  The block sets only DQ_FDL_XFER_RIGHTS, so
 * the entry has every right (not STRICTREL); its O_EMPTY_PATH reopen,
 * sent, conveys no more than the ceiling.  The reopen is consulted (an
 * attached empty-path open) and passed plainly.
 */
static void
p_reopen_ceiling(void *arg __unused, void *result)
{
	struct pn_res *res = result;
	cap_rights_t r;
	int fd, nfd, rfd, sv[2];

	fd = open("plain", O_RDONLY);
	res->v[R_OPEN] = fd == -1 ? errno : 0;
	if (fd == -1)
		return;
	nfd = openat(fd, "", O_EMPTY_PATH | O_RDONLY);
	res->v[R_OPEN2] = nfd == -1 ? errno : 0;
	if (nfd == -1)
		return;
	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0)
		return;
	res->v[R_SEND] = dqt_send_fd(sv[0], nfd) == 0 ? 0 : errno;
	rfd = dqt_recv_fd(sv[1]);
	if (rfd != -1 && cap_rights_get(rfd, &r) == 0)
		res->v[R_RIGHTS2] = (cap_rights_is_set(&r, CAP_READ) ? 1 : 0) |
		    (cap_rights_is_set(&r, CAP_FSTAT) ? 4 : 0) |
		    (cap_rights_is_set(&r, CAP_SEEK) ? 8 : 0) |
		    (cap_rights_is_set(&r, CAP_WRITE) ? 2 : 0);
	if (cap_rights_get(nfd, &r) == 0)
		res->v[R_RIGHTS] = cap_rights_is_set(&r, CAP_SEEK) ? 8 : 0;
}

ATF_TC_WITHOUT_HEAD(reopen_keeps_block_ceiling);
ATF_TC_BODY(reopen_keeps_block_ceiling, tc)
{
	struct pn x;
	struct pn_res res;
	cap_rights_t r;

	pn_write_file("plain", "PLAIN");
	dq_limits_init(&blk);
	cap_rights_init(&r, CAP_READ, CAP_FSTAT);
	ATF_REQUIRE_EQ(0, dq_limits_xfer_rights(&blk, &r));
	pn_init(&x);
	pn_on(&x, 0, "plain", a_pass_blk);
	pn_on(&x, 1, "", a_pass);	/* the empty-path reopen */
	pn_run(&x, p_reopen_ceiling, NULL, &res);
	ATF_REQUIRE_EQ(0, res.v[R_OPEN]);
	ATF_REQUIRE_EQ_MSG(0, res.v[R_OPEN2], "reopen: %s",
	    strerror(res.v[R_OPEN2]));
	ATF_CHECK_EQ(0, res.v[R_SEND]);
	/* The reopened entry has every right; a send conveys the ceiling. */
	ATF_CHECK_EQ(RB_SEEK, res.v[R_RIGHTS]);
	ATF_CHECK_EQ(RB_READ | RB_FSTAT, res.v[R_RIGHTS2]);
	dqt_fini(&x.c);
}

/*
 * Review 1, L7: standing rules with a block deleted and added again while
 * the program opens what they cover.  A decision takes a reference to the
 * rule's block under the read lock and builds the ceiling after it; DEL
 * and FLUSH drop the rule's own.  Each open is either decided by a rule
 * (CAP_XFER_NONE) or posted and passed (unlimited); nothing else.
 */
#define	RACE_OPENS	400
struct race {
	int		 q;
	char		 path[PATH_MAX];
	volatile int	 stop;
	int		 adds;
};

static void *
race_rules(void *arg)
{
	struct race *rc = arg;
	struct dq_limits l;
	uint64_t id;

	dq_limits_init(&l);
	(void)dq_limits_xfer(&l, CAP_XFER_NONE);
	while (!rc->stop) {
		if (dq_standing_add_limits(rc->q, -1, rc->path, 0,
		    DQ_STANDING_OP(DQ_ROP_OPEN), DQ_STANDING_PASS, 0, &l,
		    &id) != 0)
			continue;
		rc->adds++;
		if ((rc->adds & 1) != 0)
			(void)dq_standing_del(rc->q, id);
		else
			(void)dq_standing_flush(rc->q);
	}
	return (NULL);
}

static void
p_race_opens(void *arg, void *result)
{
	struct pn_res *res = result;
	int fd, i, s;

	for (i = 0; i < RACE_OPENS; i++) {
		fd = open(arg, O_RDONLY);
		if (fd == -1) {
			res->v[R_OPEN]++;
			continue;
		}
		if (cap_xfer_get(fd, &s) != 0)
			res->v[R_GET]++;
		else if (s == CAP_XFER_NONE)
			res->v[R_EXISTS]++;
		else if (s != CAP_XFER_UNLIMITED)
			res->v[R_GET]++;
		(void)close(fd);
	}
}

ATF_TC_WITHOUT_HEAD(standing_rule_block_del_race);
ATF_TC_BODY(standing_rule_block_del_race, tc)
{
	struct pn x;
	struct pn_res res;
	struct race rc;
	pthread_t t;

	pn_write_file("race", "RACE");
	pn_init(&x);
	memset(&rc, 0, sizeof(rc));
	rc.q = x.c.q;
	ATF_REQUIRE(snprintf(rc.path, sizeof(rc.path), "%s/race", x.cwd) <
	    (int)sizeof(rc.path));
	pn_on(&x, 0, "race", a_pass);
	ATF_REQUIRE_EQ(0, pthread_create(&t, NULL, race_rules, &rc));
	pn_run(&x, p_race_opens, rc.path, &res);
	rc.stop = 1;
	ATF_REQUIRE_EQ(0, pthread_join(t, NULL));
	ATF_CHECK_EQ(0, res.v[R_OPEN]);
	ATF_CHECK_EQ(0, res.v[R_GET]);
	ATF_CHECK(rc.adds > 0);
	ATF_CHECK_EQ(RACE_OPENS, res.v[R_EXISTS] + x.seen[0]);
	dqt_fini(&x.c);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, served_emptypath_keeps_states);
	ATF_TP_ADD_TC(tp, pass_block_all_parts);
	ATF_TP_ADD_TC(tp, pass_block_next_program_only);
	ATF_TP_ADD_TC(tp, fd_block);
	ATF_TP_ADD_TC(tp, swap_block_once_and_intersection);
	ATF_TP_ADD_TC(tp, real_block_accumulates);
	ATF_TP_ADD_TC(tp, pass_block_xfer_ceiling);
	ATF_TP_ADD_TC(tp, block_refusals);
	ATF_TP_ADD_TC(tp, block_on_stat_refused);
	ATF_TP_ADD_TC(tp, devfd_block);
	ATF_TP_ADD_TC(tp, block_storm);
	ATF_TP_ADD_TC(tp, standing_rule_block);
	ATF_TP_ADD_TC(tp, standing_rule_block_scope);
	ATF_TP_ADD_TC(tp, block_ioctls_duplicate_start);
	ATF_TP_ADD_TC(tp, reopen_keeps_block_ceiling);
	ATF_TP_ADD_TC(tp, standing_rule_block_del_race);
	return (atf_no_error());
}
