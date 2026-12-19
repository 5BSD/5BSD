/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * The receive bound of a client's end (channel S3 review 1, H1 and L2),
 * through libchannel's public calls only, so the same program runs on
 * either backend.  On a channel(4) end every request sent holds a kernel
 * call record that takes its size of the client end's own bound until its
 * reply is received or the request is cancelled.  A request the client
 * gives up on must give that room back, and a request the bound cannot
 * take yet must wait for the client's own receives, not ask for
 * writability (which reports the peer's room).  A mac_capability(4)
 * instance has no such reservation; there the same cases hold trivially.
 *
 * The pair is a chan_pair(2) pair when this libchannel drives channel(4)
 * ends, else a transition pair (mac_capability_channel_create(2)), driven
 * by the device's commands as before channel S3.
 */

#include <sys/types.h>
#include <sys/channel.h>
#include <sys/sysctl.h>

#include <atf-c.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <channel.h>

#define	OUT(_data, _length)						\
	(&(struct channel_outgoing)					\
	CHANNEL_OUTGOING_INITIALIZER((_data), (_length)))

struct bound_state {
	bool		answer;		/* the provider replies */
	unsigned	requests;
	unsigned	replies;
	unsigned	canceled;
	unsigned	events;
	int		reply_error;
};

static bool
pin_channels(struct channel **client, struct channel **provider)
{
	struct channel_options client_options =
	    CHANNEL_OPTIONS_INITIALIZER(CHANNEL_ROLE_CLIENT);
	struct channel_options provider_options =
	    CHANNEL_OPTIONS_INITIALIZER(CHANNEL_ROLE_PROVIDER);
	int pair[2];
	bool native;

	ATF_REQUIRE_MSG(chan_pair(pair, 0, -1) == 0, "chan_pair: %s",
	    strerror(errno));
	native = channel_create(pair[0], &client_options, client) == 0;
	if (!native) {
		(void)close(pair[0]);
		(void)close(pair[1]);
		if (mac_capability_channel_create(pair) == -1)
			atf_tc_skip("no channel this libchannel drives: %s",
			    strerror(errno));
		ATF_REQUIRE_MSG(channel_create(pair[0], &client_options,
		    client) == 0, "client: %s", strerror(errno));
	}
	/* On success channel_create() owns the descriptor. */
	ATF_REQUIRE_MSG(channel_create(pair[1], &provider_options,
	    provider) == 0, "provider: %s", strerror(errno));
	printf("backend: %s\n", native ? "channel(4) end" :
	    "mac_capability(4) transition pair");
	return (native);
}

/*
 * How many records fill an end's bound: the bound (kern.ipc.chan.recvspace)
 * over one record's reservation, read from CHAN_CTL_INFO on a scratch pair,
 * plus one.  The cases send that many unanswered requests.
 */
static unsigned
records_to_fill(void)
{
	struct chan_info ci;
	struct chan_msg m;
	u_int recvspace;
	size_t len;
	int pair[2];
	char byte = 'r';

	len = sizeof(recvspace);
	ATF_REQUIRE_MSG(sysctlbyname("kern.ipc.chan.recvspace", &recvspace,
	    &len, NULL, 0) == 0, "kern.ipc.chan.recvspace: %s",
	    strerror(errno));
	ATF_REQUIRE(chan_pair(pair, CHAN_NONBLOCK, -1) == 0);
	memset(&m, 0, sizeof(m));
	m.cm_data = &byte;
	m.cm_len = sizeof(byte);
	ATF_REQUIRE(chan_send(pair[0], &m, CHAN_ASYNC_CALL, NULL) == 0);
	ATF_REQUIRE(chan_ctl(pair[0], CHAN_CTL_INFO, &ci) == 0);
	ATF_REQUIRE(ci.ci_rcv_bytes > 0);
	(void)close(pair[0]);
	(void)close(pair[1]);
	return (recvspace / ci.ci_rcv_bytes + 1);
}

/*
 * Every message the cases expect is already queued when they dispatch (the
 * sends are this process's own), so readiness is asserted, not waited for:
 * no bound on a wait decides how a broken library fails.
 */
static int
dispatch_queued(struct channel *channel)
{
	int ready;

	ready = channel_wait(channel, 0, 0);
	ATF_REQUIRE_MSG(ready > 0, "channel readiness: %s",
	    ready == 0 ? "no message is queued" : strerror(errno));
	return (channel_dispatch(channel));
}

static void
reply_handler(struct channel_request *request, struct channel_message *reply,
    int error, void *argument)
{
	struct bound_state *state;

	state = argument;
	if (error == ECANCELED)
		state->canceled++;
	else if (error != 0)
		state->reply_error = error;
	else {
		state->replies++;
		channel_message_free(reply);
	}
	channel_request_release(request);
}

static void
request_handler(struct channel *channel, struct channel_message *request,
    void *argument)
{
	struct bound_state *state;

	(void)channel;
	state = argument;
	state->requests++;
	if (state->answer)
		ATF_REQUIRE_MSG(channel_send_reply(request, OUT("reply", 5)) ==
		    0, "reply: %s", strerror(errno));
	channel_message_free(request);
}

static void
event_handler(struct channel *channel, struct channel_message *event,
    void *argument)
{
	struct bound_state *state;

	(void)channel;
	state = argument;
	state->events++;
	channel_message_free(event);
}

static void
setup(struct bound_state *state, struct channel **client,
    struct channel **provider)
{

	memset(state, 0, sizeof(*state));
	(void)pin_channels(client, provider);
	ATF_REQUIRE(channel_set_request_handler(*provider, request_handler,
	    state) == 0);
	ATF_REQUIRE(channel_set_event_handler(*client, event_handler,
	    state) == 0);
}

/*
 * Requests the provider takes and never answers, each cancelled by the
 * client: a cancelled request leaves nothing reserved, so the client's
 * bound never fills with them.
 */
static void
cancel_unanswered(struct bound_state *state, struct channel *client,
    struct channel *provider)
{
	struct channel_request *request;
	unsigned i, n;

	n = records_to_fill();
	for (i = 0; i < n; i++) {
		ATF_REQUIRE_MSG(channel_send_request(client, OUT("q", 1),
		    reply_handler, state, &request) == 0, "request %u: %s", i,
		    strerror(errno));
		ATF_REQUIRE_MSG(channel_wants_write(client) == 0,
		    "request %u of %u held: the client's bound is full", i, n);
		ATF_REQUIRE_EQ(1, dispatch_queued(provider));
		ATF_REQUIRE_EQ(0, channel_request_cancel(request));
	}
	ATF_CHECK_EQ(n, state->requests);
	ATF_CHECK_EQ(n, state->canceled);
}

ATF_TC_WITHOUT_HEAD(cancelled_requests_release_bound);
ATF_TC_BODY(cancelled_requests_release_bound, tc)
{
	struct bound_state state;
	struct channel_request *request;
	struct channel *client, *provider;

	(void)tc;
	setup(&state, &client, &provider);
	cancel_unanswered(&state, client, provider);
	/* The next request is sent, answered, and its reply received. */
	state.answer = true;
	ATF_REQUIRE(channel_send_request(client, OUT("q", 1), reply_handler,
	    &state, &request) == 0);
	ATF_CHECK_EQ_MSG(0, channel_wants_write(client),
	    "the request after the cancelled ones is held");
	ATF_REQUIRE_EQ(1, dispatch_queued(provider));
	ATF_REQUIRE_EQ(1, dispatch_queued(client));
	ATF_CHECK_EQ(1, state.replies);
	ATF_CHECK_EQ(0, state.reply_error);
	channel_destroy(client);
	channel_destroy(provider);
}

ATF_TC_WITHOUT_HEAD(cancelled_requests_then_event);
ATF_TC_BODY(cancelled_requests_then_event, tc)
{
	struct bound_state state;
	struct channel *client, *provider;

	(void)tc;
	setup(&state, &client, &provider);
	cancel_unanswered(&state, client, provider);
	/* The provider's event reaches the client. */
	ATF_REQUIRE(channel_send_event(provider, OUT("event", 5)) == 0);
	ATF_CHECK_EQ_MSG(0, channel_wants_write(provider),
	    "the event is held: the client's bound is full");
	ATF_REQUIRE_EQ(1, dispatch_queued(client));
	ATF_CHECK_EQ(1, state.events);
	channel_destroy(client);
	channel_destroy(provider);
}

/*
 * The client's queue full of the provider's events: a request the client
 * sends then does not ask for writability (that would wake at once and
 * send nothing), and goes once the client receives.
 */
ATF_TC_WITHOUT_HEAD(own_bound_full_request_waits_for_receive);
ATF_TC_BODY(own_bound_full_request_waits_for_receive, tc)
{
	struct bound_state state;
	struct channel_request *request;
	struct channel *client, *provider;
	unsigned sent;
	int n;

	(void)tc;
	setup(&state, &client, &provider);
	state.answer = true;
	/* Events until the provider's send is refused and queued. */
	for (sent = 0; channel_wants_write(provider) == 0; sent++)
		ATF_REQUIRE_MSG(channel_send_event(provider, OUT("event", 5)) ==
		    0, "event %u: %s", sent, strerror(errno));
	ATF_REQUIRE(sent > 1);
	ATF_REQUIRE(channel_send_request(client, OUT("q", 1), reply_handler,
	    &state, &request) == 0);
	ATF_CHECK_EQ_MSG(0, channel_wants_write(client),
	    "a request refused for the client's own bound asks for "
	    "writability");
	/* The client receives the events; that sends its request. */
	while (state.events < sent - 1) {
		n = dispatch_queued(client);
		ATF_REQUIRE_MSG(n > 0, "client dispatch: %s", strerror(errno));
		if (channel_wants_write(provider) == 1)
			ATF_REQUIRE_EQ(0, channel_flush(provider));
	}
	ATF_CHECK_EQ(0, channel_wants_write(client));
	ATF_REQUIRE_EQ(1, dispatch_queued(provider));
	ATF_CHECK_EQ(1, state.requests);
	while (state.replies == 0)
		ATF_REQUIRE(dispatch_queued(client) > 0);
	ATF_CHECK_EQ(sent, state.events);
	channel_destroy(client);
	channel_destroy(provider);
}

/*
 * L2: a request sent after the provider closed reports the peer gone:
 * ECONNRESET on a channel(4) end, as its receive does; the device's EPIPE
 * on a mac_capability(4) instance (libchannel.3 BACKENDS).
 */
ATF_TC_WITHOUT_HEAD(request_after_peer_close);
ATF_TC_BODY(request_after_peer_close, tc)
{
	struct bound_state state;
	struct channel_request *request;
	struct channel *client, *provider;
	bool native;

	(void)tc;
	memset(&state, 0, sizeof(state));
	native = pin_channels(&client, &provider);
	channel_destroy(provider);
	ATF_CHECK_EQ(-1, channel_send_request(client, OUT("q", 1),
	    reply_handler, &state, &request));
	ATF_CHECK_EQ_MSG(native ? ECONNRESET : EPIPE, errno, "errno %d (%s)",
	    errno, strerror(errno));
	ATF_CHECK_EQ(-1, channel_error(client));
	channel_destroy(client);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, cancelled_requests_release_bound);
	ATF_TP_ADD_TC(tp, cancelled_requests_then_event);
	ATF_TP_ADD_TC(tp, own_bound_full_request_waits_for_receive);
	ATF_TP_ADD_TC(tp, request_after_peer_close);
	return (atf_no_error());
}
