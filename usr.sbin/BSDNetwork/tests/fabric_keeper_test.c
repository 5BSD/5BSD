/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <sys/types.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <atf-c.h>
#include <channel.h>
#include "fabric_keeper_wire.h"
#include "fabric_keeper.h"

struct receiver {
	int error, fd, calls;
	uint64_t id;
};
static int
receive(void *arg, uint64_t id, int fd)
{
	struct receiver *r = arg;

	r->calls++;
	if (r->error != 0)
		return (r->error);
	/* Model successful ownership handoff, without closing on main's thread. */
	r->id = id;
	r->fd = fd;
	return (0);
}
static void
release(struct fabric_keeper *keeper, uint64_t id)
{
	struct receiver r = { .fd = -1 };

	ATF_REQUIRE_EQ(0, fabric_keeper_return_to_worker(keeper, id, receive, &r));
	ATF_CHECK_EQ(id, r.id);
	ATF_REQUIRE_EQ(0, close(r.fd));
}

ATF_TC_WITHOUT_HEAD(ownership);
ATF_TC_BODY(ownership, tc)
{
	struct fabric_keeper *keeper;
	struct receiver r = { .error = ECONNRESET, .fd = -1 };
	int ends[2], fd = -1;
	uint64_t id, untouched = 123;
	char byte;

	ATF_REQUIRE_EQ(0, pipe(ends));
	ATF_REQUIRE_EQ(0, fabric_keeper_create(1, &keeper));
	ATF_REQUIRE_EQ(0, fabric_keeper_accept(keeper, FABRIC_KEEPER_INTERFACE, ends[0], &id));
	ATF_REQUIRE(id != 0);
	ATF_CHECK_EQ(EEXIST, fabric_keeper_accept(keeper, FABRIC_KEEPER_INTERFACE, ends[0], &untouched));
	ATF_CHECK_EQ(123, untouched);
	ATF_CHECK_EQ(EBUSY, fabric_keeper_destroy(keeper));
	ATF_REQUIRE_EQ(0, fabric_keeper_get(keeper, id, &fd));
	ATF_CHECK_EQ(ends[0], fd);
	ATF_CHECK_EQ(ECONNRESET,
	    fabric_keeper_return_to_worker(keeper, id, receive, &r));
	ATF_REQUIRE_EQ(0, fabric_keeper_get(keeper, id, &fd));
	ATF_CHECK_EQ(ends[0], fd);
	ATF_CHECK_EQ(-1, r.fd);
	ATF_REQUIRE_EQ(1, write(ends[1], "x", 1));
	ATF_REQUIRE_EQ(1, read(fd, &byte, 1));
	ATF_CHECK_EQ('x', byte);
	r.error = 0;
	ATF_REQUIRE_EQ(0, fabric_keeper_return_to_worker(keeper, id, receive, &r));
	fd = -1;
	ATF_CHECK_EQ(ENOENT, fabric_keeper_get(keeper, id, &fd));
	ATF_CHECK_EQ(-1, fd);
	ATF_CHECK_EQ(ENOENT, fabric_keeper_return_to_worker(keeper, id, receive, &r));
	ATF_CHECK_EQ(2, r.calls);
	ATF_REQUIRE_EQ(0, fabric_keeper_destroy(keeper));
	ATF_REQUIRE(fcntl(r.fd, F_GETFD) != -1);
	ATF_REQUIRE_EQ(0, close(r.fd));
	ATF_REQUIRE_EQ(0, close(ends[1]));
}

ATF_TC_WITHOUT_HEAD(capacity_and_enumeration);
ATF_TC_BODY(capacity_and_enumeration, tc)
{
	struct fabric_keeper *keeper, *other;
	enum fabric_keeper_kind kind = 0;
	int a[2], b[2], c[2], fd;
	uint64_t first, second, third, oid, cursor, unchanged = 99;

	ATF_REQUIRE_EQ(0, pipe(a));
	ATF_REQUIRE_EQ(0, pipe(b));
	ATF_REQUIRE_EQ(0, pipe(c));
	ATF_REQUIRE_EQ(0, fabric_keeper_create(2, &keeper));
	ATF_REQUIRE_EQ(0, fabric_keeper_create(1, &other));
	ATF_REQUIRE_EQ(0, fabric_keeper_accept(keeper, FABRIC_KEEPER_INTERFACE, a[0], &first));
	ATF_REQUIRE_EQ(0, fabric_keeper_accept(keeper, FABRIC_KEEPER_STACK, b[0], &second));
	ATF_REQUIRE_EQ(0, fabric_keeper_accept(other, FABRIC_KEEPER_INTERFACE, a[1], &oid));
	ATF_CHECK_EQ(ENOSPC, fabric_keeper_accept(keeper, FABRIC_KEEPER_INTERFACE, c[0], &unchanged));
	ATF_CHECK_EQ(99, unchanged);
	ATF_REQUIRE(fcntl(c[0], F_GETFD) != -1);
	release(keeper, first);
	ATF_REQUIRE_EQ(0, fabric_keeper_accept(keeper, FABRIC_KEEPER_INTERFACE, c[0], &third));
	ATF_REQUIRE(third > second && second > first);
	/* Slot-array reuse must not change monotonically ordered enumeration. */
	ATF_REQUIRE_EQ(0, fabric_keeper_get_kind(keeper, second, &kind));
	ATF_CHECK_EQ(FABRIC_KEEPER_STACK, kind);
	ATF_REQUIRE_EQ(0, fabric_keeper_get_kind(keeper, third, &kind));
	ATF_CHECK_EQ(FABRIC_KEEPER_INTERFACE, kind);
	ATF_REQUIRE_EQ(0, fabric_keeper_next(keeper, 0, &cursor, &fd));
	ATF_CHECK_EQ(second, cursor);
	ATF_CHECK_EQ(b[0], fd);
	ATF_REQUIRE_EQ(0, fabric_keeper_next(keeper, cursor, &cursor, &fd));
	ATF_CHECK_EQ(third, cursor);
	ATF_CHECK_EQ(c[0], fd);
	ATF_CHECK_EQ(ENOENT, fabric_keeper_next(keeper, cursor, &cursor, &fd));
	ATF_CHECK_EQ(third, cursor);
	ATF_CHECK_EQ(c[0], fd);
	ATF_REQUIRE_EQ(0, fabric_keeper_get(other, oid, &fd));
	ATF_CHECK_EQ(a[1], fd);
	release(keeper, second);
	release(keeper, third);
	release(other, oid);
	ATF_REQUIRE_EQ(0, fabric_keeper_destroy(keeper));
	ATF_REQUIRE_EQ(0, fabric_keeper_destroy(other));
	ATF_REQUIRE_EQ(0, close(b[1]));
	ATF_REQUIRE_EQ(0, close(c[1]));
}

ATF_TC_WITHOUT_HEAD(invalid_arguments);
ATF_TC_BODY(invalid_arguments, tc)
{
	struct fabric_keeper *keeper, *unchanged = NULL;
	struct receiver r = { .error = -1, .fd = -1 };
	int ends[2], fd = 42;
	uint64_t id, out = 99;

	ATF_CHECK_EQ(EINVAL, fabric_keeper_create(0, &unchanged));
	ATF_CHECK(unchanged == NULL);
	ATF_CHECK_EQ(EOVERFLOW, fabric_keeper_create(SIZE_MAX, &unchanged));
	ATF_CHECK(unchanged == NULL);
	ATF_CHECK_EQ(EINVAL, fabric_keeper_create(1, NULL));
	ATF_REQUIRE_EQ(0, fabric_keeper_create(1, &keeper));
	ATF_CHECK_EQ(EINVAL, fabric_keeper_accept(keeper, 0, -1, &out));
	ATF_CHECK_EQ(EINVAL, fabric_keeper_get_kind(keeper, 0, NULL));
	ATF_CHECK_EQ(EBADF, fabric_keeper_accept(keeper, FABRIC_KEEPER_INTERFACE, -1, &out));
	ATF_CHECK_EQ(99, out);
	ATF_CHECK_EQ(EINVAL, fabric_keeper_accept(NULL, FABRIC_KEEPER_INTERFACE, -1, &out));
	ATF_CHECK_EQ(EINVAL, fabric_keeper_get(keeper, 0, &fd));
	ATF_CHECK_EQ(42, fd);
	ATF_CHECK_EQ(EINVAL, fabric_keeper_next(keeper, 0, NULL, &fd));
	ATF_CHECK_EQ(ENOENT, fabric_keeper_next(keeper, 0, &out, &fd));
	ATF_CHECK_EQ(99, out);
	ATF_CHECK_EQ(42, fd);
	ATF_REQUIRE_EQ(0, pipe(ends));
	ATF_REQUIRE_EQ(0, fabric_keeper_accept(keeper, FABRIC_KEEPER_INTERFACE, ends[0], &id));
	ATF_CHECK_EQ(EINVAL, fabric_keeper_return_to_worker(keeper, id, NULL, &r));
	ATF_CHECK_EQ(EPROTO, fabric_keeper_return_to_worker(keeper, id, receive, &r));
	ATF_REQUIRE_EQ(0, fabric_keeper_get(keeper, id, &fd));
	ATF_CHECK_EQ(ends[0], fd);
	release(keeper, id);
	ATF_REQUIRE_EQ(0, fabric_keeper_destroy(keeper));
	ATF_REQUIRE_EQ(0, close(ends[1]));
	ATF_CHECK_EQ(EINVAL, fabric_keeper_destroy(NULL));
}

/* A fake send boundary: no channel calls or kernel object ownership here. */
static int send_error, sent_fd, send_calls;
static struct channel_message *expected_message;
static const void *expected_data;
static size_t expected_length;
int
channel_send_reply(struct channel_message *message,
    const struct channel_outgoing *outgoing)
{
	send_calls++;
	ATF_CHECK(message == expected_message);
	ATF_CHECK_EQ(sizeof(*outgoing), outgoing->size);
	ATF_CHECK(outgoing->data == expected_data);
	ATF_CHECK_EQ(expected_length, outgoing->length);
	ATF_CHECK_EQ(1, outgoing->nfds);
	ATF_CHECK_EQ(CHANNEL_SEND_MOVE, outgoing->flags);
	ATF_CHECK(outgoing->fd_specs == NULL);
	if (send_error != 0) {
		errno = send_error;
		return (-1);
	}
	sent_fd = outgoing->fds[0];
	return (0);
}

ATF_TC_WITHOUT_HEAD(reply_transfer);
ATF_TC_BODY(reply_transfer, tc)
{
	struct fabric_keeper *keeper;
	int ends[2], fd, token;
	uint64_t id;

	expected_message = (void *)&token;
	expected_data = &id;
	expected_length = sizeof(id);
	send_calls = 0;
	send_error = ECONNRESET;
	sent_fd = -1;
	ATF_REQUIRE_EQ(0, pipe(ends));
	ATF_REQUIRE_EQ(0, fabric_keeper_create(1, &keeper));
	ATF_REQUIRE_EQ(0, fabric_keeper_accept(keeper, FABRIC_KEEPER_INTERFACE, ends[0], &id));
	ATF_CHECK_EQ(EINVAL, fabric_keeper_reply(keeper, id, NULL, &id, sizeof(id)));
	ATF_CHECK_EQ(EINVAL, fabric_keeper_reply(keeper, id, expected_message, NULL, sizeof(id)));
	ATF_CHECK_EQ(0, send_calls);
	ATF_CHECK_EQ(ECONNRESET, fabric_keeper_reply(keeper, id,
	    expected_message, &id, sizeof(id)));
	ATF_CHECK_EQ(-1, sent_fd);
	ATF_REQUIRE_EQ(0, fabric_keeper_get(keeper, id, &fd));
	ATF_CHECK_EQ(ends[0], fd);
	send_error = 0;
	ATF_REQUIRE_EQ(0, fabric_keeper_reply(keeper, id,
	    expected_message, &id, sizeof(id)));
	ATF_CHECK_EQ(ends[0], sent_fd);
	ATF_CHECK_EQ(2, send_calls);
	ATF_CHECK_EQ(ENOENT, fabric_keeper_get(keeper, id, &fd));
	ATF_REQUIRE_EQ(0, fabric_keeper_destroy(keeper));
	ATF_REQUIRE_EQ(0, close(sent_fd));
	ATF_REQUIRE_EQ(0, close(ends[1]));
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, reply_transfer);
	ATF_TP_ADD_TC(tp, ownership);
	ATF_TP_ADD_TC(tp, capacity_and_enumeration);
	ATF_TP_ADD_TC(tp, invalid_arguments);
	return (atf_no_error());
}
