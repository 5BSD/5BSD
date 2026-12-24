/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <atf-c.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <time.h>
#include <unistd.h>
#include "fabric_pool.h"

/* Inject only the thread-creation boundary; successful calls use libthr. */
static int create_calls, fail_create;
int __real_pthread_create(pthread_t *, const pthread_attr_t *,
    void *(*)(void *), void *);
int __wrap_pthread_create(pthread_t *, const pthread_attr_t *,
    void *(*)(void *), void *);
int
__wrap_pthread_create(pthread_t *thread, const pthread_attr_t *attr,
    void *(*start)(void *), void *argument)
{
	if (++create_calls == fail_create)
		return (EAGAIN);
	return (__real_pthread_create(thread, attr, start, argument));
}

/* The design's 30-second Fabric call budget, not a periodic poll interval. */
#define CALL_BUDGET_MS 30000

static int64_t
now_ms(void)
{
	struct timespec t;
	ATF_REQUIRE_EQ(0, clock_gettime(CLOCK_MONOTONIC, &t));
	return ((int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000);
}

static void
wait_readable(int fd, int64_t deadline)
{
	struct pollfd p = {.fd = fd, .events = POLLIN};
	int64_t left;
	int result;

	for (;;) {
		left = deadline - now_ms();
		ATF_REQUIRE_MSG(left > 0, "event exceeded Fabric call budget");
		result = poll(&p, 1, (int)left);
		if (result < 0 && errno == EINTR)
			continue;
		ATF_REQUIRE_MSG(result == 1 && (p.revents & POLLIN),
		    "expected readable completion within Fabric call budget");
		return;
	}
}

static void
take_result(struct fabric_pool *p, uint64_t *id, void **cookie, int *error)
{
	int result;
	int64_t deadline = now_ms() + CALL_BUDGET_MS;

	while ((result = fabric_pool_take(p, id, cookie, error)) == EAGAIN)
		wait_readable(fabric_pool_fd(p), deadline);
	ATF_REQUIRE_EQ(0, result);
}

struct operation {
	int started_fd, release_fd, result;
	atomic_int starts;
};

static int
run(void *argument)
{
	struct operation *op = argument;
	char byte = 1;
	ssize_t n;

	atomic_fetch_add(&op->starts, 1);
	if (op->started_fd >= 0) {
		do { n = write(op->started_fd, &byte, 1); } while (n < 0 && errno == EINTR);
		if (n != 1)
			return (EIO);
	}
	if (op->release_fd >= 0) {
		do { n = read(op->release_fd, &byte, 1); } while (n < 0 && errno == EINTR);
		if (n != 1)
			return (EIO);
	}
	return (op->result);
}

ATF_TC_WITHOUT_HEAD(parallel_order);
ATF_TC_BODY(parallel_order, tc)
{
	struct fabric_pool *p;
	struct fabric_queue_key a = {FABRIC_QUEUE_NETWORK, {1}};
	struct fabric_queue_key b = {FABRIC_QUEUE_NETWORK, {2}};
	struct operation first = {.started_fd = -1, .release_fd = -1};
	struct operation second = {.started_fd = -1, .release_fd = -1};
	struct operation other = {.started_fd = -1, .release_fd = -1, .result = ENOENT};
	int started[2], release[2], error;
	uint64_t first_id, second_id, other_id, id;
	void *cookie;
	char byte = 1;

	(void)tc;
	ATF_REQUIRE_EQ(0, pipe(started));
	ATF_REQUIRE_EQ(0, pipe(release));
	first.started_fd = started[1]; first.release_fd = release[0];
	ATF_REQUIRE_EQ(0, fabric_pool_create(2, 3, 3, &p));
	ATF_REQUIRE_EQ(0, fabric_pool_submit(p, &a, 1, run, &first, &first_id));
	wait_readable(started[0], now_ms() + CALL_BUDGET_MS);
	ATF_REQUIRE_EQ(1, read(started[0], &byte, 1));
	ATF_REQUIRE_EQ(0, fabric_pool_submit(p, &a, 1, run, &second, &second_id));
	ATF_REQUIRE_EQ(0, fabric_pool_submit(p, &b, 1, run, &other, &other_id));
	take_result(p, &id, &cookie, &error);
	ATF_CHECK_EQ(other_id, id);
	ATF_CHECK(cookie == &other);
	ATF_CHECK_EQ(ENOENT, error);
	ATF_CHECK_EQ(0, atomic_load(&second.starts));
	ATF_CHECK_EQ(EBUSY, fabric_pool_destroy(p));
	ATF_REQUIRE_EQ(1, write(release[1], &byte, 1));
	take_result(p, &id, &cookie, &error);
	ATF_CHECK_EQ(first_id, id);
	ATF_CHECK_EQ(0, error);
	take_result(p, &id, &cookie, &error);
	ATF_CHECK_EQ(second_id, id);
	ATF_CHECK_EQ(0, error);
	ATF_CHECK_EQ(1, atomic_load(&first.starts));
	ATF_CHECK_EQ(1, atomic_load(&second.starts));
	ATF_CHECK_EQ(1, atomic_load(&other.starts));
	ATF_REQUIRE_EQ(0, fabric_pool_destroy(p));
	ATF_REQUIRE_EQ(0, close(started[0]));
	ATF_REQUIRE_EQ(0, close(started[1]));
	ATF_REQUIRE_EQ(0, close(release[0]));
	ATF_REQUIRE_EQ(0, close(release[1]));
}

ATF_TC_WITHOUT_HEAD(backpressure_and_errors);
ATF_TC_BODY(backpressure_and_errors, tc)
{
	struct fabric_pool *p, *unchanged = NULL;
	struct fabric_queue_key key = {FABRIC_QUEUE_PORT, {1}};
	struct operation op = {.started_fd = -1, .release_fd = -1, .result = -1};
	uint64_t id = 99, expected;
	void *cookie = &op;
	int error = 99;

	(void)tc;
	ATF_CHECK_EQ(EINVAL, fabric_pool_create(0, 1, 1, &unchanged));
	ATF_CHECK_EQ(EINVAL, fabric_pool_create(2, 1, 1, &unchanged));
	ATF_CHECK_EQ(EINVAL, fabric_pool_create(1, 1, 0, &unchanged));
	ATF_CHECK(unchanged == NULL);
	ATF_REQUIRE_EQ(0, fabric_pool_create(1, 1, 1, &p));
	ATF_CHECK_EQ(EAGAIN, fabric_pool_take(p, &id, &cookie, &error));
	ATF_CHECK_EQ(99, id);
	ATF_CHECK_EQ(99, error);
	ATF_CHECK(cookie == &op);
	ATF_CHECK_EQ(EINVAL, fabric_pool_submit(p, &key, 1, NULL, &op, &id));
	ATF_CHECK_EQ(99, id);
	ATF_REQUIRE_EQ(0, fabric_pool_submit(p, &key, 1, run, &op, &expected));
	wait_readable(fabric_pool_fd(p), now_ms() + CALL_BUDGET_MS);
	ATF_CHECK_EQ(EAGAIN, fabric_pool_submit(p, &key, 1, run, &op, &id));
	ATF_CHECK_EQ(99, id);
	ATF_CHECK_EQ(EBUSY, fabric_pool_destroy(p));
	take_result(p, &id, &cookie, &error);
	ATF_CHECK_EQ(expected, id);
	ATF_CHECK_EQ(EPROTO, error);
	op.result = EPERM;
	ATF_REQUIRE_EQ(0, fabric_pool_submit(p, &key, 1, run, &op, &expected));
	take_result(p, &id, &cookie, &error);
	ATF_CHECK_EQ(expected, id);
	ATF_CHECK_EQ(EPERM, error);
	ATF_CHECK_EQ(2, atomic_load(&op.starts));
	ATF_REQUIRE_EQ(0, fabric_pool_destroy(p));
}

ATF_TC_WITHOUT_HEAD(partial_startup);
ATF_TC_BODY(partial_startup, tc)
{
	struct fabric_pool *p = NULL;
	int fail;

	(void)tc;
	/* Failure before any thread and after one live idle thread. */
	for (fail = 1; fail <= 2; fail++) {
		create_calls = 0;
		fail_create = fail;
		ATF_CHECK_EQ(EAGAIN, fabric_pool_create(2, 2, 2, &p));
		ATF_CHECK(p == NULL);
		ATF_CHECK_EQ(fail, create_calls);
	}
	fail_create = 0;
	ATF_REQUIRE_EQ(0, fabric_pool_create(2, 2, 2, &p));
	ATF_REQUIRE_EQ(0, fabric_pool_destroy(p));
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, parallel_order);
	ATF_TP_ADD_TC(tp, backpressure_and_errors);
	ATF_TP_ADD_TC(tp, partial_startup);
	return (atf_no_error());
}
