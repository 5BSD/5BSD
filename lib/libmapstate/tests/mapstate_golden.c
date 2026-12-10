/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * mapstate_golden: makes the golden stores of mapstate_golden.h in the
 * directory named by the test variable "out", closed in order.  Not a
 * test of the suite: it is run once, in a guest, to make files/ (the
 * mapstatectl(8) dumps beside them are made there too), and the files
 * are never replaced afterwards (13.8).
 *
 *	mapstate_golden -v out=DIR generate
 */

#include "mapstate_golden.h"

ATF_TC_WITHOUT_HEAD(generate);
ATF_TC_BODY(generate, tc)
{
	static const char *names[] = { "l1-full", "l1-feat" };
	struct mapstate_schema s;
	struct mapstate *ms;
	size_t i;

	ATF_REQUIRE(chdir(atf_tc_get_config_var(tc, "out")) == 0);
	for (i = 0; i < nitems(names); i++) {
		s = golden_schema(names[i]);
		ms = mt_open(&s, MAPSTATE_O_CREATE | MAPSTATE_O_ACTIVATE, 0);
		golden_fill(ms, names[i]);
		MT_OK(mapstate_close(ms));
	}
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, generate);
	return (atf_no_error());
}
