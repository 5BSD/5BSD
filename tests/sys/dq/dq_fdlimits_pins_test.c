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

#include "dq_fdlimits.h"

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
	/*
	 * The REAL answer names reallink, an absolute symbolic link to
	 * realdst: the walk is consulted again at it (DQ_RF_SYMLINK_RESTART).
	 */
	pn_link_abs("realdst", "reallink");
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
 * no DQ_IOC_STANDING_ADD existed for a rule with an appended block (BR2
 * adds it: a zero rule is then EINVAL).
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
	/* Slice BR2: that is DQ_IOC_STANDING_ADD (BR0 pinned ENOTTY). */
	ATF_CHECK_ERRNO(EINVAL, ioctl(x.c.q, _IOC(IOC_INOUT, 'j', 40, len),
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
