/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * Descriptor rights of what dq(4) hands over (design
 * dq-jail-scope-and-capmode.md rev 3.1, Part C), the behaviour the slices
 * change: BRE (an O_EMPTY_PATH reopen of a served descriptor keeps its
 * Boundary states).  dq_fdlimits_pins_test holds today's behaviour.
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

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, served_emptypath_keeps_states);
	return (atf_no_error());
}
