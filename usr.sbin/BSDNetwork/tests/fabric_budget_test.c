/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <atf-c.h>
#include <errno.h>
#include <stdint.h>
#include "fabric_budget.h"

ATF_TC_WITHOUT_HEAD(reservation);
ATF_TC_BODY(reservation, tc)
{
	uint64_t limits[] = { 4, 4 }, used = 99;

	(void)tc;
	/* 16 workers + two labels with four stacks each, 63 units/stack. */
	ATF_REQUIRE_EQ(0, fabric_pf_budget(1023, 64, 16, 63,
	    limits, 2, 0, &used));
	ATF_CHECK_EQ(520, used);
	ATF_REQUIRE_EQ(0, fabric_pf_budget(584, 64, 16, 63,
	    limits, 2, 0, &used));
	ATF_CHECK_EQ(520, used);
	used = 99;
	ATF_CHECK_EQ(ENOSPC, fabric_pf_budget(583, 64, 16, 63,
	    limits, 2, 0, &used));
	ATF_CHECK_EQ(99, used);
	/* A changed kernel cap must cause the same configuration to fail. */
	ATF_CHECK_EQ(ENOSPC, fabric_pf_budget(584, 64, 16, 64,
	    limits, 2, 0, &used));
	ATF_CHECK_EQ(99, used);
	ATF_REQUIRE_EQ(0, fabric_pf_budget(80, 64, 16, 63,
	    NULL, 0, 0, &used));
	ATF_CHECK_EQ(16, used);
}

ATF_TC_WITHOUT_HEAD(bounds);
ATF_TC_BODY(bounds, tc)
{
	uint64_t limits[] = { UINT64_MAX, 1 }, used = 77;

	(void)tc;
	ATF_CHECK_EQ(ENOSPC, fabric_pf_budget(UINT64_MAX, 0, 1, 2,
	    limits, 1, 0, &used));
	ATF_CHECK_EQ(77, used);
	limits[0] = UINT64_MAX - 1;
	ATF_REQUIRE_EQ(0, fabric_pf_budget(UINT64_MAX, 0, 1, 1,
	    limits, 1, 0, &used));
	ATF_CHECK_EQ(UINT64_MAX, used);
	used = 77;
	ATF_CHECK_EQ(ENOSPC, fabric_pf_budget(UINT64_MAX, 0, 1, 1,
	    limits, 2, 0, &used));
	ATF_CHECK_EQ(77, used);
	ATF_CHECK_EQ(ENOSPC, fabric_pf_budget(10, 11, 1, 1,
	    NULL, 0, 0, &used));
	ATF_CHECK_EQ(ENOSPC, fabric_pf_budget(10, 10, 1, 1,
	    NULL, 0, 0, &used));
	ATF_CHECK_EQ(EINVAL, fabric_pf_budget(0, 0, 1, 1,
	    NULL, 0, 0, &used));
	ATF_CHECK_EQ(EINVAL, fabric_pf_budget(10, 0, 0, 1,
	    NULL, 0, 0, &used));
	ATF_CHECK_EQ(EINVAL, fabric_pf_budget(10, 0, 1, 0,
	    NULL, 0, 0, &used));
	ATF_CHECK_EQ(EINVAL, fabric_pf_budget(10, 0, 1, 1,
	    NULL, 1, 0, &used));
	ATF_CHECK_EQ(EINVAL, fabric_pf_budget(10, 0, 1, 1,
	    NULL, 0, 0, NULL));
	ATF_CHECK_EQ(77, used);
}
ATF_TC_WITHOUT_HEAD(openstates);
ATF_TC_BODY(openstates, tc)
{
	uint64_t limits[] = { 4 }, used = 77;

	(void)tc;
	/* 16 workers + 252 stack units + 20 OpenStates units + 64 reserve. */
	ATF_REQUIRE_EQ(0, fabric_pf_budget(352, 64, 16, 63,
	    limits, 1, 20, &used));
	ATF_CHECK_EQ(288, used);
	used = 77;
	ATF_CHECK_EQ(ENOSPC, fabric_pf_budget(351, 64, 16, 63,
	    limits, 1, 20, &used));
	ATF_CHECK_EQ(77, used);
	ATF_CHECK_EQ(ENOSPC, fabric_pf_budget(UINT64_MAX, 0, 1, 1,
	    NULL, 0, UINT64_MAX, &used));
	ATF_CHECK_EQ(77, used);
	ATF_REQUIRE_EQ(0, fabric_pf_budget(UINT64_MAX, 0, 1, 1,
	    NULL, 0, UINT64_MAX - 1, &used));
	ATF_CHECK_EQ(UINT64_MAX, used);
}
ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, reservation);
	ATF_TP_ADD_TC(tp, bounds);
	ATF_TP_ADD_TC(tp, openstates);
	return (atf_no_error());
}
