/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <atf-c.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include "session_budget.h"

ATF_TC_WITHOUT_HEAD(label_limit);
ATF_TC_BODY(label_limit, tc)
{
	struct network_session_budget *budget;
	uint64_t ids[NETWORKCMP_MAX_LABEL_WORKERS], id = 0, other, replacement;
	char label[NETWORKCMP_SESSION_LABEL_SIZE] = "agent";
	(void)tc;
	ATF_REQUIRE_EQ(0, network_session_budget_create(&budget));
	for (unsigned i = 0; i < NETWORKCMP_MAX_LABEL_WORKERS; i++) {
		ATF_REQUIRE_EQ(0, network_session_budget_reserve(budget, label, &ids[i]));
		ATF_CHECK(ids[i] != 0);
	}
	/* Caller storage is not retained. */
	memcpy(label, "other", 6);
	ATF_REQUIRE_EQ(0, network_session_budget_reserve(budget, label, &other));
	ATF_CHECK_EQ(ENOSPC, network_session_budget_reserve(budget, "agent", &id));
	ATF_CHECK_EQ(0, id);
	ATF_REQUIRE_EQ(0, network_session_budget_release(budget, ids[0]));
	ATF_REQUIRE_EQ(0, network_session_budget_reserve(budget, "agent", &replacement));
	ATF_CHECK(replacement > other);
	ATF_CHECK_EQ(ENOENT, network_session_budget_release(budget, ids[0]));
	ATF_CHECK_EQ(ENOSPC, network_session_budget_reserve(budget, "agent", &id));
	ATF_REQUIRE_EQ(0, network_session_budget_release(budget, replacement));
	for (unsigned i = 1; i < NETWORKCMP_MAX_LABEL_WORKERS; i++)
		ATF_REQUIRE_EQ(0, network_session_budget_release(budget, ids[i]));
	ATF_REQUIRE_EQ(0, network_session_budget_release(budget, other));
	network_session_budget_destroy(budget);
}

ATF_TC_WITHOUT_HEAD(total_limit);
ATF_TC_BODY(total_limit, tc)
{
	struct network_session_budget *budget;
	uint64_t ids[NETWORKCMP_MAX_WORKERS], id = 99;
	char label[NETWORKCMP_SESSION_LABEL_SIZE];
	(void)tc;
	ATF_REQUIRE_EQ(0, network_session_budget_create(&budget));
	for (unsigned i = 0; i < NETWORKCMP_MAX_WORKERS; i++) {
		snprintf(label, sizeof(label), "label-%u", i / NETWORKCMP_MAX_LABEL_WORKERS);
		ATF_REQUIRE_EQ(0, network_session_budget_reserve(budget, label, &ids[i]));
	}
	ATF_CHECK_EQ(ENOSPC, network_session_budget_reserve(budget, "new-label", &id));
	ATF_CHECK_EQ(99, id);
	ATF_REQUIRE_EQ(0, network_session_budget_release(budget, ids[0]));
	ATF_REQUIRE_EQ(0, network_session_budget_reserve(budget, "new-label", &id));
	ATF_CHECK(id > ids[NETWORKCMP_MAX_WORKERS - 1]);
	ATF_CHECK_EQ(ENOENT, network_session_budget_release(budget, ids[0]));
	ATF_CHECK_EQ(ENOSPC, network_session_budget_reserve(budget, "another", &id));
	network_session_budget_destroy(budget);
}

ATF_TC_WITHOUT_HEAD(invalid_inputs);
ATF_TC_BODY(invalid_inputs, tc)
{
	struct network_session_budget *budget;
	uint64_t id = 99;
	char label[NETWORKCMP_SESSION_LABEL_SIZE];
	(void)tc;
	ATF_CHECK_EQ(EINVAL, network_session_budget_create(NULL));
	ATF_REQUIRE_EQ(0, network_session_budget_create(&budget));
	memset(label, 'a', sizeof(label));
	ATF_CHECK_EQ(EINVAL, network_session_budget_reserve(budget, label, &id));
	ATF_CHECK_EQ(EINVAL, network_session_budget_reserve(budget, NULL, &id));
	ATF_CHECK_EQ(EINVAL, network_session_budget_reserve(NULL, "a", &id));
	ATF_CHECK_EQ(EINVAL, network_session_budget_reserve(budget, "a", NULL));
	ATF_CHECK_EQ(99, id);
	ATF_CHECK_EQ(EINVAL, network_session_budget_release(NULL, 1));
	ATF_CHECK_EQ(EINVAL, network_session_budget_release(budget, 0));
	ATF_CHECK_EQ(ENOENT, network_session_budget_release(budget, 99));
	ATF_REQUIRE_EQ(0, network_session_budget_reserve(budget, "", &id));
	ATF_REQUIRE_EQ(0, network_session_budget_release(budget, id));
	label[sizeof(label) - 1] = '\0';
	ATF_REQUIRE_EQ(0, network_session_budget_reserve(budget, label, &id));
	ATF_REQUIRE_EQ(0, network_session_budget_release(budget, id));
	network_session_budget_destroy(budget);
	network_session_budget_destroy(NULL);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, label_limit);
	ATF_TP_ADD_TC(tp, total_limit);
	ATF_TP_ADD_TC(tp, invalid_inputs);
	return (atf_no_error());
}
