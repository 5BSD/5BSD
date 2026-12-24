/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <atf-c.h>
#include <errno.h>
#include <stdint.h>
#include "fabric_queue.h"

static void
take(struct fabric_queue *q, uint64_t expected, void *expected_cookie, int expected_error)
{
	uint64_t id;
	void *cookie;
	int error;

	ATF_REQUIRE_EQ(0, fabric_queue_take(q, &id, &cookie, &error));
	ATF_CHECK_EQ(expected, id);
	ATF_CHECK(cookie == expected_cookie);
	ATF_CHECK_EQ(expected_error, error);
}

ATF_TC_WITHOUT_HEAD(ordering);
ATF_TC_BODY(ordering, tc)
{
	struct fabric_queue *q;
	struct fabric_queue_key a = {FABRIC_QUEUE_NETWORK, {1}};
	struct fabric_queue_key pair[] = {
	    {FABRIC_QUEUE_NETWORK, {1}}, {FABRIC_QUEUE_PORT, {2}}};
	struct fabric_queue_key independent = {FABRIC_QUEUE_NETWORK, {3}};
	uint64_t first, second, third, fourth, id;
	void *cookie;
	int values[4];

	(void)tc;
	ATF_REQUIRE_EQ(0, fabric_queue_create(4, 5, &q));
	ATF_REQUIRE_EQ(0, fabric_queue_submit(q, &a, 1, &values[0], &first));
	/* Caller storage may change after submit: keys were copied. */
	a.uuid[0] = 9;
	ATF_REQUIRE_EQ(0, fabric_queue_submit(q, pair, 2, &values[1], &second));
	ATF_REQUIRE_EQ(0, fabric_queue_submit(q, &pair[1], 1, &values[2], &third));
	ATF_REQUIRE_EQ(0, fabric_queue_submit(q, &independent, 1, &values[3], &fourth));
	ATF_REQUIRE_EQ(0, fabric_queue_start(q, &id, &cookie));
	ATF_CHECK_EQ(first, id);
	ATF_CHECK(cookie == &values[0]);
	/* second waits for first; third must not overtake queued second. */
	ATF_REQUIRE_EQ(0, fabric_queue_start(q, &id, &cookie));
	ATF_CHECK_EQ(fourth, id);
	ATF_REQUIRE_EQ(0, fabric_queue_finish(q, fourth, 0));
	take(q, fourth, &values[3], 0);
	id = 99; cookie = &values[3];
	ATF_CHECK_EQ(EAGAIN, fabric_queue_start(q, &id, &cookie));
	ATF_CHECK_EQ(99, id);
	ATF_CHECK(cookie == &values[3]);
	/* Failure completes ordering after caller has finished its unwind. */
	ATF_REQUIRE_EQ(0, fabric_queue_finish(q, first, EIO));
	ATF_REQUIRE_EQ(0, fabric_queue_start(q, &id, &cookie));
	ATF_CHECK_EQ(second, id);
	ATF_CHECK_EQ(EAGAIN, fabric_queue_start(q, &id, &cookie));
	ATF_REQUIRE_EQ(0, fabric_queue_finish(q, second, 0));
	ATF_REQUIRE_EQ(0, fabric_queue_start(q, &id, &cookie));
	ATF_CHECK_EQ(third, id);
	ATF_REQUIRE_EQ(0, fabric_queue_finish(q, third, 0));
	take(q, first, &values[0], EIO);
	take(q, second, &values[1], 0);
	take(q, third, &values[2], 0);
	ATF_REQUIRE_EQ(0, fabric_queue_destroy(q));
}

ATF_TC_WITHOUT_HEAD(capacity_and_reuse);
ATF_TC_BODY(capacity_and_reuse, tc)
{
	struct fabric_queue *q;
	struct fabric_queue_key keys[] = {
	    {FABRIC_QUEUE_NETWORK, {1}}, {FABRIC_QUEUE_PORT, {1}}};
	uint64_t first, second, third, id = 99;
	void *cookie = NULL;
	int error = 99;

	(void)tc;
	ATF_REQUIRE_EQ(0, fabric_queue_create(2, 2, &q));
	ATF_CHECK_EQ(EAGAIN, fabric_queue_take(q, &id, &cookie, &error));
	ATF_CHECK_EQ(99, id);
	ATF_CHECK_EQ(99, error);
	ATF_REQUIRE_EQ(0, fabric_queue_submit(q, keys, 2, NULL, &first));
	ATF_CHECK_EQ(EAGAIN, fabric_queue_submit(q, keys, 1, NULL, &id));
	ATF_CHECK_EQ(99, id);
	ATF_CHECK_EQ(EBUSY, fabric_queue_destroy(q));
	ATF_REQUIRE_EQ(0, fabric_queue_start(q, &id, &cookie));
	ATF_REQUIRE_EQ(0, fabric_queue_finish(q, first, 0));
	/* Completed result retains job capacity, but releases key capacity. */
	ATF_REQUIRE_EQ(0, fabric_queue_submit(q, keys, 1, NULL, &second));
	ATF_CHECK_EQ(EAGAIN, fabric_queue_submit(q, keys, 1, NULL, &id));
	take(q, first, NULL, 0);
	ATF_REQUIRE_EQ(0, fabric_queue_submit(q, keys, 1, NULL, &third));
	ATF_CHECK(third > second && second > first);
	/* Reused earlier array slot cannot overtake the older pending job. */
	ATF_REQUIRE_EQ(0, fabric_queue_start(q, &id, &cookie));
	ATF_CHECK_EQ(second, id);
	ATF_CHECK_EQ(EAGAIN, fabric_queue_start(q, &id, &cookie));
	ATF_REQUIRE_EQ(0, fabric_queue_finish(q, second, 0));
	ATF_REQUIRE_EQ(0, fabric_queue_start(q, &id, &cookie));
	ATF_CHECK_EQ(third, id);
	ATF_REQUIRE_EQ(0, fabric_queue_finish(q, third, 0));
	ATF_CHECK_EQ(EBUSY, fabric_queue_destroy(q));
	take(q, second, NULL, 0);
	take(q, third, NULL, 0);
	ATF_REQUIRE_EQ(0, fabric_queue_destroy(q));
}

ATF_TC_WITHOUT_HEAD(invalid_and_independent);
ATF_TC_BODY(invalid_and_independent, tc)
{
	struct fabric_queue *q, *other, *unchanged = NULL;
	struct fabric_queue_key duplicate[] = {
	    {FABRIC_QUEUE_NETWORK, {1}}, {FABRIC_QUEUE_NETWORK, {1}}};
	struct fabric_queue_key different_kind = {FABRIC_QUEUE_PORT, {1}};
	uint64_t first, second, id = 99;
	void *cookie = NULL;

	(void)tc;
	ATF_CHECK_EQ(EINVAL, fabric_queue_create(0, 1, &unchanged));
	ATF_CHECK_EQ(EOVERFLOW, fabric_queue_create(SIZE_MAX, 1, &unchanged));
	ATF_CHECK_EQ(EOVERFLOW, fabric_queue_create(1, SIZE_MAX, &unchanged));
	ATF_CHECK(unchanged == NULL);
	ATF_REQUIRE_EQ(0, fabric_queue_create(3, 4, &q));
	ATF_REQUIRE_EQ(0, fabric_queue_create(1, 1, &other));
	ATF_CHECK_EQ(EINVAL, fabric_queue_submit(q, duplicate, 2, NULL, &id));
	ATF_CHECK_EQ(EINVAL, fabric_queue_submit(q, duplicate, 0, NULL, &id));
	duplicate[0].kind = 0;
	ATF_CHECK_EQ(EINVAL, fabric_queue_submit(q, duplicate, 1, NULL, &id));
	ATF_CHECK_EQ(99, id);
	duplicate[0].kind = FABRIC_QUEUE_NETWORK;
	ATF_REQUIRE_EQ(0, fabric_queue_submit(q, duplicate, 1, NULL, &first));
	ATF_REQUIRE_EQ(0, fabric_queue_submit(q, &different_kind, 1, NULL, &second));
	ATF_CHECK_EQ(EINVAL, fabric_queue_finish(q, first, 0));
	ATF_CHECK_EQ(ENOENT, fabric_queue_finish(other, first, 0));
	ATF_REQUIRE_EQ(0, fabric_queue_start(q, &id, &cookie));
	ATF_CHECK_EQ(first, id);
	ATF_CHECK_EQ(EINVAL, fabric_queue_finish(q, first, -1));
	ATF_CHECK_EQ(EINVAL, fabric_queue_finish(q, first, ELAST + 1));
	/* Same UUID in another namespace is independent. */
	ATF_REQUIRE_EQ(0, fabric_queue_start(q, &id, &cookie));
	ATF_CHECK_EQ(second, id);
	ATF_REQUIRE_EQ(0, fabric_queue_finish(q, first, 0));
	ATF_CHECK_EQ(EINVAL, fabric_queue_finish(q, first, 0));
	ATF_REQUIRE_EQ(0, fabric_queue_finish(q, second, 0));
	take(q, first, NULL, 0);
	ATF_CHECK_EQ(ENOENT, fabric_queue_finish(q, first, 0));
	take(q, second, NULL, 0);
	ATF_REQUIRE_EQ(0, fabric_queue_destroy(q));
	ATF_REQUIRE_EQ(0, fabric_queue_destroy(other));
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, ordering);
	ATF_TP_ADD_TC(tp, capacity_and_reuse);
	ATF_TP_ADD_TC(tp, invalid_and_independent);
	return (atf_no_error());
}
