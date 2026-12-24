/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Software identity: wire and identity
 * contract between the kernel stamp, libchannel, libservice, and SwitchBoard.
 *
 * Layout cases need no live capability plane.  The sender-ABI cases build a
 * real channel pair over /dev/mac_capability and skip when it is absent.
 */

#include <sys/types.h>
#include <sys/channel.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <lookup_identity.h>
#include <identity_wire.h>
#include <name_result.h>

#include <dev/mac_capability/mac_capability_channel_proto.h>
#include <dev/mac_capability/mac_capability_ioctl.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <atf-c.h>
#include <channel.h>
#include <libservice.h>
#include <service_bootstrap.h>
#include <service_private.h>
#include <switchboard_svc_proto.h>

/*
 * --- Layout contract (compile-time) ---------------------------------------
 */
_Static_assert(sizeof(struct svc_new_client_msg) == 776,
    "svc_new_client_msg wire layout");
_Static_assert(offsetof(struct svc_new_client_msg, client_imageid) == 416,
    "client_imageid layout");
_Static_assert(offsetof(struct svc_new_client_msg, client_abi) == 424,
    "client_abi follows client_imageid");
_Static_assert(sizeof(struct service_identity) == 776,
    "service_identity layout");
_Static_assert(sizeof(struct service_message_metadata) == 56,
    "service_message_metadata layout");
_Static_assert(sizeof(struct channel_sender) == 32,
    "channel_sender layout");
_Static_assert(sizeof(struct mac_capability_cred_trailer) == 24,
    "cred trailer size is part of the ioctl numbers");
_Static_assert(SERVICE_CLIENT_ABI_NATIVE == CHANNEL_ABI_NATIVE &&
    CHANNEL_ABI_NATIVE == MAC_CAPABILITY_ABI_NATIVE &&
    SVC_CLIENT_ABI_NATIVE == MAC_CAPABILITY_ABI_NATIVE &&
    SERVICE_CLIENT_ABI_LINUX == MAC_CAPABILITY_ABI_LINUX &&
    SVC_CLIENT_ABI_LINUX == MAC_CAPABILITY_ABI_LINUX &&
    SERVICE_CLIENT_ABI_UNKNOWN == 0 && CHANNEL_ABI_UNKNOWN == 0,
    "ABI codes agree across kernel, libchannel, libservice, switchboard");

_Static_assert(offsetof(struct svc_new_client_msg, client_uniqueid) == 760 &&
    offsetof(struct svc_new_client_msg, client_execgen) == 768 &&
    offsetof(struct service_identity, client_uniqueid) == 760 &&
    offsetof(struct service_identity, client_execgen) == 768,
    "launched-main sender identity append layout");
_Static_assert(offsetof(struct svc_new_client_msg, client_prison) == 428 &&
    offsetof(struct service_identity, client_prison) == 428,
    "lookup prison uses prior identity padding");
_Static_assert(SERVICE_IDENTITY_F_LAUNCH_MAIN == SVC_NEW_CLIENT_F_LAUNCH_MAIN,
    "public and broker launched-main flag agree");

ATF_TC_WITHOUT_HEAD(wire_layout);
ATF_TC_BODY(wire_layout, tc)
{
	struct svc_new_client_msg nc;
	struct service_identity id;
	struct service_message_metadata md;

	(void)tc;
	/* Runtime mirrors of the static asserts, so a report shows numbers. */
	ATF_CHECK_EQ(776u, (unsigned)sizeof(nc));
	ATF_CHECK_EQ(64u, (unsigned)sizeof(nc.client_label));
	ATF_CHECK_EQ(776u, (unsigned)sizeof(id));
	ATF_CHECK_EQ(56u, (unsigned)sizeof(md));
	/* The identity stamp fields follow rights in order. */
	ATF_CHECK_EQ(offsetof(struct service_identity, rights) + 8,
	    offsetof(struct service_identity, client_imageid));
	ATF_CHECK_EQ(offsetof(struct service_identity, client_imageid) + 8,
	    offsetof(struct service_identity, client_abi));
	ATF_CHECK_EQ(offsetof(struct service_message_metadata, sender_prison) +
	    4, offsetof(struct service_message_metadata, sender_abi));
}

static void
capability_channel_pair(int *first, int *second)
{
	int pair[2], error;

	/* A session channel as switchboard mints one (chan_pair(2)). */
	error = chan_pair(pair, 0, -1);
	ATF_REQUIRE_MSG(error == 0, "channel pair: %s", strerror(errno));
	*first = pair[0];
	*second = pair[1];
}

struct echo_provider {
	struct channel *channel;
	struct channel_sender seen;
	unsigned replies;
	int error;
};

static void
echo_request(struct channel *channel, struct channel_message *message,
    void *cookie)
{
	struct echo_provider *provider = cookie;
	const struct channel_sender *sender;

	(void)channel;
	sender = channel_message_sender(message);
	if (sender != NULL)
		provider->seen = *sender;
	if (channel_send_reply(message,
	    &(struct channel_outgoing)CHANNEL_OUTGOING_INITIALIZER("ok", 2))
	    == -1)
		provider->error = errno;
	provider->replies++;
	channel_message_free(message);
}

static void *
echo_thread(void *cookie)
{
	struct echo_provider *provider = cookie;
	int ready;

	while (provider->replies == 0 && provider->error == 0) {
		ready = channel_wait(provider->channel, 0, 5000);
		if (ready <= 0) {
			provider->error = ready == 0 ? ETIMEDOUT : errno;
			break;
		}
		if (channel_dispatch(provider->channel) < 0) {
			provider->error = errno;
			break;
		}
	}
	return (NULL);
}

/*
 * A provider built on libchannel sees the stamped sender ABI on a request,
 * and a client built on libservice sees it in the reply's message metadata
 * (metadata_from_message copies channel_sender.abi -> sender_abi).  The
 * provider's reply is kernel-originated on the credential side, so its
 * metadata carries no uid stamp and ABI UNKNOWN; the request side carries
 * the process's own identity.
 */
ATF_TC_WITH_CLEANUP(sender_abi_round_trip);
ATF_TC_HEAD(sender_abi_round_trip, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "sender ABI is stamped on requests and surfaced by libchannel and libservice");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(sender_abi_round_trip, tc)
{
	struct channel_options provider_options =
	    CHANNEL_OPTIONS_INITIALIZER(CHANNEL_ROLE_PROVIDER);
	struct echo_provider provider;
	struct service_session *session;
	struct service_message message = {
		.size = sizeof(message),
		.data = "hi",
		.length = 2,
	};
	char buf[8];
	struct service_reply reply = {
		.size = sizeof(reply),
		.data = buf,
		.capacity = sizeof(buf),
	};
	struct service_call_options options = SERVICE_CALL_OPTIONS_INITIALIZER;
	pthread_t thread;
	int client_fd, provider_fd;

	(void)tc;
	memset(&provider, 0, sizeof(provider));
	capability_channel_pair(&client_fd, &provider_fd);
	ATF_REQUIRE_EQ(0, channel_create(provider_fd, &provider_options,
	    &provider.channel));
	ATF_REQUIRE_EQ(0, channel_set_request_handler(provider.channel,
	    echo_request, &provider));
	ATF_REQUIRE_EQ(0, pthread_create(&thread, NULL, echo_thread,
	    &provider));

	ATF_REQUIRE_EQ(0, service_session_create(client_fd, &session));
	options.timeout_ms = 5000;
	ATF_REQUIRE_MSG(service_session_call(session, &message, &reply,
	    &options) == 0, "session call: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, pthread_join(thread, NULL));
	ATF_CHECK_EQ(0, provider.error);
	ATF_CHECK_EQ(1u, provider.replies);

	/* Request side: the provider saw this process's stamp. */
	ATF_CHECK_EQ(getuid(), provider.seen.uid);
	ATF_CHECK_EQ(getgid(), provider.seen.gid);
	ATF_CHECK(provider.seen.imageid != 0);

	/* Reply side: libservice's metadata mirrors the reply's stamp. */
	ATF_CHECK_EQ(2u, (unsigned)reply.length);
	ATF_CHECK_EQ(sizeof(reply.metadata), reply.metadata.size);
	ATF_CHECK_EQ(2u, (unsigned)reply.metadata.payload_length);
	/* A reply sent by this same process is stamped with its identity. */
	ATF_CHECK_EQ(getuid(), reply.metadata.sender_uid);
	ATF_CHECK_EQ(provider.seen.imageid, reply.metadata.sender_imageid);

	if (provider.seen.abi == CHANNEL_ABI_UNKNOWN)
		atf_tc_expect_fail("running kernel does not stamp the sender ABI");
	ATF_CHECK_EQ(CHANNEL_ABI_NATIVE, provider.seen.abi);
	ATF_CHECK_EQ(SERVICE_CLIENT_ABI_NATIVE, reply.metadata.sender_abi);

	service_session_close(session);
	channel_destroy(provider.channel);
}
ATF_TC_CLEANUP(sender_abi_round_trip, tc)
{
	(void)tc;
}

ATF_TC_WITHOUT_HEAD(lookup_process_descriptor_modes);
ATF_TC_BODY(lookup_process_descriptor_modes, tc)
{
	cap_rights_t rights, expected;
	pid_t pid, child;
	int fd, status;
	u_int mode;

	ATF_REQUIRE_EQ(0, cap_getmode(&mode));
	ATF_REQUIRE_EQ(0, mode);
	ATF_REQUIRE_EQ(0, service_lookup_identity(&fd));
	if (fd == -1) atf_tc_skip("process descriptor acquisition unavailable");
	ATF_REQUIRE_EQ(0, pdgetpid(fd, &pid));
	ATF_CHECK_EQ(getpid(), pid);
	ATF_REQUIRE_EQ(0, cap_rights_get(fd, &rights));
	cap_rights_init(&expected, CAP_PDGETPID, CAP_EVENT, CAP_KQUEUE_EVENT);
	ATF_CHECK(cap_rights_contains(&rights, &expected));
	ATF_CHECK(cap_rights_contains(&expected, &rights));
	ATF_REQUIRE_EQ(0, cap_getmode(&mode)); ATF_CHECK_EQ(0, mode);
	close(fd);
	child = fork(); ATF_REQUIRE(child >= 0);
	if (child == 0) {
		if (cap_enter() == -1) _exit(1);
		if (service_lookup_identity(&fd) == -1 || fd == -1) _exit(2);
		if (pdgetpid(fd, &pid) == -1 || pid != getpid()) _exit(3);
		if (cap_rights_get(fd, &rights) == -1 ||
		    !cap_rights_contains(&expected, &rights)) _exit(4);
		close(fd); _exit(0);
	}
	ATF_REQUIRE_EQ(child, waitpid(child, &status, 0));
	ATF_REQUIRE(WIFEXITED(status)); ATF_CHECK_EQ(0, WEXITSTATUS(status));
}

struct lookup_cancel_fixture {
	int process, reply, ready[2], gate[2];
};
static void *
lookup_cancel_worker(void *arg)
{
	struct lookup_cancel_fixture *fixture = arg;
	struct service_lookup_owned owned = {.process = &fixture->process,
	    .reply = &fixture->reply};
	int old;
	char byte;

	pthread_cleanup_push(service_lookup_cleanup, &owned);
	(void)pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &old);
	ssize_t count;
	do { count = write(fixture->ready[1], "r", 1); } while (count == -1 && errno == EINTR);
	if (count != 1) abort();
	do { count = read(fixture->gate[0], &byte, 1); } while (count == -1 && errno == EINTR);
	if (count != 1) abort();
	/* Model cancellation delivered when the inner RPC restores the outer
	 * state after returning an owned reply descriptor. */
	(void)pthread_setcancelstate(old, NULL);
	pthread_testcancel();
	pthread_cleanup_pop(1);
	return (NULL);
}
ATF_TC_WITHOUT_HEAD(lookup_cancellation_closes_owned_fds);
ATF_TC_BODY(lookup_cancellation_closes_owned_fds, tc)
{
	struct lookup_cancel_fixture fixture;
	pthread_t thread;
	int pair[2], process, reply, unrelated;
	void *result;
	char byte;

	ATF_REQUIRE_EQ(0, pipe(pair));
	fixture.process = process = pair[0]; fixture.reply = reply = pair[1];
	unrelated = dup(process); ATF_REQUIRE(unrelated >= 0);
	ATF_REQUIRE_EQ(0, pipe(fixture.ready)); ATF_REQUIRE_EQ(0, pipe(fixture.gate));
	ATF_REQUIRE_EQ(0, pthread_create(&thread, NULL, lookup_cancel_worker, &fixture));
	ATF_REQUIRE_EQ(1, read(fixture.ready[0], &byte, 1));
	ATF_REQUIRE_EQ(0, pthread_cancel(thread));
	ATF_REQUIRE_EQ(1, write(fixture.gate[1], "g", 1));
	ATF_REQUIRE_EQ(0, pthread_join(thread, &result));
	ATF_CHECK(result == PTHREAD_CANCELED);
	ATF_CHECK_EQ(-1, fixture.process); ATF_CHECK_EQ(-1, fixture.reply);
	ATF_CHECK_ERRNO(EBADF, fcntl(process, F_GETFD) == -1);
	ATF_CHECK_ERRNO(EBADF, fcntl(reply, F_GETFD) == -1);
	ATF_CHECK(fcntl(unrelated, F_GETFD) >= 0);
	close(unrelated);
	for (unsigned i = 0; i < 2; i++) { close(fixture.ready[i]); close(fixture.gate[i]); }
}

/* Pure format fixtures: no live capability channels. */
static struct svc_new_client_msg
identity_fixture(void)
{
	struct svc_new_client_msg n = {
	    .op = SVC_OP_NEW_CLIENT, .flags = SVC_NEW_CLIENT_F_LAUNCH_MAIN,
	    .service_name = "system.Fabric", .client_label = "cloud/controller",
	    .resource_owner = "cloud", .generation = {1}, .rights = 0x13579,
	    .client_imageid = 23, .client_abi = SVC_CLIENT_ABI_NATIVE,
	    .client_prison = 3, .container = "cloud", .groups = {"group.one"},
	    .storage_client_id = 29, .client_uniqueid = 31, .client_execgen = 37,
	};
	return (n);
}

ATF_TC_WITHOUT_HEAD(identity_copyout_bounds);
ATF_TC_BODY(identity_copyout_bounds, tc)
{
	struct svc_new_client_msg n = identity_fixture();
	struct service_identity got;
	unsigned char bytes[sizeof(got) + 2], saved[sizeof(bytes)];
	const size_t sizes[] = {SERVICE_IDENTITY_V1_SIZE, sizeof(got)};
	const size_t invalid[] = {0, SERVICE_IDENTITY_V1_SIZE - 1,
	    SERVICE_IDENTITY_V1_SIZE + 1, sizeof(got) - 1, sizeof(got) + 1,
	    SIZE_MAX};

	(void)tc;
	for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
		memset(bytes, 0xa5, sizeof(bytes));
		ATF_REQUIRE(service_identity_export(bytes + 1, sizes[i], &n));
		ATF_CHECK_EQ(0xa5, bytes[0]);
		for (size_t j = sizes[i] + 1; j < sizeof(bytes); j++)
			ATF_CHECK_EQ(0xa5, bytes[j]);
		memset(&got, 0, sizeof(got));
		memcpy(&got, bytes + 1, sizes[i]);
		ATF_CHECK_EQ(sizes[i], got.size);
		ATF_CHECK_STREQ(n.service_name, got.service_name);
		ATF_CHECK_STREQ(n.client_label, got.client_label);
		ATF_CHECK_STREQ(n.resource_owner, got.resource_owner);
		ATF_CHECK_EQ(0, memcmp(n.generation, got.installation,
		    sizeof(got.installation)));
		ATF_CHECK_STREQ(n.container, got.container);
		for (unsigned j = 0; j < SERVICE_GROUPS_MAX; j++)
			ATF_CHECK_STREQ(n.groups[j], got.groups[j]);
		ATF_CHECK_EQ(n.rights, got.rights);
		ATF_CHECK_EQ(n.storage_client_id, got.storage_client_id);
		ATF_CHECK_EQ(n.client_imageid, got.client_imageid);
		ATF_CHECK_EQ(n.client_abi, got.client_abi);
		if (sizes[i] == SERVICE_IDENTITY_V1_SIZE) {
			/* All seven old reserved bytes, including reused padding. */
			for (size_t j = 425; j < 432; j++)
				ATF_CHECK_EQ(0, bytes[1 + j]);
		} else {
			ATF_CHECK_EQ(n.flags, got.flags);
			ATF_CHECK_EQ(n.client_prison, got.client_prison);
			ATF_CHECK_EQ(n.client_uniqueid, got.client_uniqueid);
			ATF_CHECK_EQ(n.client_execgen, got.client_execgen);
		}
	}
	memset(bytes, 0xa5, sizeof(bytes));
	memcpy(saved, bytes, sizeof(saved));
	for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
		ATF_CHECK(!service_identity_size_valid(invalid[i]));
		ATF_CHECK(!service_identity_export(bytes + 1, invalid[i], &n));
		ATF_CHECK_EQ(0, memcmp(bytes, saved, sizeof(bytes)));
	}
}

ATF_TC_WITHOUT_HEAD(identity_decode_bounds);
ATF_TC_BODY(identity_decode_bounds, tc)
{
	struct svc_new_client_msg n = identity_fixture(), got, saved;
	const size_t invalid[] = {0, SVC_NEW_CLIENT_V1_SIZE - 1,
	    SVC_NEW_CLIENT_V1_SIZE + 1, sizeof(n) - 1, sizeof(n) + 1, SIZE_MAX};
	unsigned char *pages;
	long page_size = sysconf(_SC_PAGESIZE);

	(void)tc;
	ATF_REQUIRE(page_size >= (long)sizeof(n));
	pages = mmap(NULL, (size_t)page_size * 2, PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_PRIVATE, -1, 0);
	ATF_REQUIRE(pages != MAP_FAILED);
	ATF_REQUIRE_EQ(0, mprotect(pages + page_size, (size_t)page_size, PROT_NONE));
	ATF_REQUIRE(service_identity_decode(&n, sizeof(n), &got));
	ATF_CHECK_EQ(0, memcmp(&n, &got, sizeof(n)));
	n.flags = 0;
	n.client_prison = 0;
	memcpy(pages + page_size - SVC_NEW_CLIENT_V1_SIZE, &n, SVC_NEW_CLIENT_V1_SIZE);
	/* The legacy message ends exactly at the unreadable page. */
	ATF_REQUIRE(service_identity_decode(pages + page_size - SVC_NEW_CLIENT_V1_SIZE,
	    SVC_NEW_CLIENT_V1_SIZE, &got));
	ATF_CHECK_EQ(0, got.client_uniqueid);
	ATF_CHECK_EQ(0, got.client_execgen);
	ATF_CHECK_EQ(n.storage_client_id, got.storage_client_id);
	memset(&got, 0xa5, sizeof(got));
	saved = got;
	for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
		/* Unsupported sizes must not read even one input byte. */
		ATF_CHECK(!service_identity_decode(pages + page_size, invalid[i], &got));
		ATF_CHECK_EQ(0, memcmp(&got, &saved, sizeof(got)));
	}
	ATF_REQUIRE_EQ(0, munmap(pages, (size_t)page_size * 2));
}

static void
identity_decode_refused(struct svc_new_client_msg *n, size_t length)
{
	struct svc_new_client_msg got, saved;

	memset(&got, 0xa5, sizeof(got));
	saved = got;
	ATF_CHECK(!service_identity_decode(n, length, &got));
	ATF_CHECK_EQ(0, memcmp(&got, &saved, sizeof(got)));
}

ATF_TC_WITHOUT_HEAD(identity_decode_malformed);
ATF_TC_BODY(identity_decode_malformed, tc)
{
	struct svc_new_client_msg n;

	(void)tc;
	n = identity_fixture(); n.flags = 0x80000000;
	identity_decode_refused(&n, sizeof(n));
	n = identity_fixture(); n.client_uniqueid = 0;
	identity_decode_refused(&n, sizeof(n));
	n = identity_fixture(); n.client_execgen = 0;
	identity_decode_refused(&n, sizeof(n));
	n = identity_fixture(); n.client_imageid = 0;
	identity_decode_refused(&n, sizeof(n));
	n = identity_fixture(); n.op = SVC_OP_READY;
	identity_decode_refused(&n, sizeof(n));
	n = identity_fixture(); memset(n.generation, 0, sizeof(n.generation));
	identity_decode_refused(&n, sizeof(n));
	n = identity_fixture(); n.resource_owner[0] = '\0';
	identity_decode_refused(&n, sizeof(n));
	for (size_t i = 0; i < sizeof(n.reserved8); i++) {
		n = identity_fixture(); n.reserved8[i] = 1;
		identity_decode_refused(&n, sizeof(n));
	}
#define BAD_STRING(field) do { \
	n = identity_fixture(); memset(n.field, 'x', sizeof(n.field)); \
	identity_decode_refused(&n, sizeof(n)); \
} while (0)
	BAD_STRING(service_name);
	BAD_STRING(client_label);
	BAD_STRING(resource_owner);
	BAD_STRING(container);
	for (size_t i = 0; i < SVC_GROUPS_MAX; i++) {
		BAD_STRING(groups[i]);
	}
#undef BAD_STRING
	n = identity_fixture(); n.client_prison = 0;
	identity_decode_refused(&n, SVC_NEW_CLIENT_V1_SIZE);
	n = identity_fixture(); n.flags = 0;
	identity_decode_refused(&n, SVC_NEW_CLIENT_V1_SIZE);
	for (size_t i = 0; i < sizeof(n.reserved8); i++) {
		n = identity_fixture(); n.flags = 0; n.client_prison = 0;
		n.reserved8[i] = 1;
		identity_decode_refused(&n, SVC_NEW_CLIENT_V1_SIZE);
	}
}

struct publication_fixture {
	int errors[2];
	bool peer_replies[2];
	unsigned calls;
	int activation_status;
};

static int
publication_exchange(const struct svc_name_result_req *req, bool *peer_reply,
    void *context)
{
	struct publication_fixture *f = context;
	unsigned i = f->calls++;

	ATF_REQUIRE(i < 2);
	ATF_CHECK(!*peer_reply);
	ATF_CHECK_EQ(SVC_OP_NAME_RESULT, req->op);
	ATF_CHECK_STREQ("system.Fabric", req->name);
	ATF_CHECK_EQ(f->activation_status < 0 ? EIO : f->activation_status,
	    req->status);
	ATF_CHECK_EQ(0, req->reserved);
	ATF_CHECK_EQ(i == 0 && f->activation_status == 0 ?
	    SVC_NAME_RESULT_IDENTITY_V2 : 0, req->flags);
	*peer_reply = f->peer_replies[i];
	errno = f->errors[i];
	return (f->errors[i] == 0 ? 0 : -1);
}

ATF_TC_WITHOUT_HEAD(publication_identity_negotiation);
ATF_TC_BODY(publication_identity_negotiation, tc)
{
	const struct {
		int activation, first_error;
		bool peer_reply;
		int second_error;
		unsigned calls;
		int final_error;
	} cases[] = {
		{0, 0, true, 0, 1, 0},
		{0, EINVAL, true, 0, 2, 0},
		{0, EINVAL, false, 0, 1, EINVAL},
		{0, EACCES, true, 0, 1, EACCES},
		{0, EPROTO, false, 0, 1, EPROTO},
		{0, ECONNRESET, false, 0, 1, ECONNRESET},
		{0, ETIMEDOUT, false, 0, 1, ETIMEDOUT},
		{0, EINVAL, true, EINVAL, 2, EINVAL},
		{0, EINVAL, true, ECONNRESET, 2, ECONNRESET},
		{EIO, EINVAL, true, 0, 1, EINVAL},
		{-1, 0, true, 0, 1, 0},
	};

	(void)tc;
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		struct publication_fixture f = {
			.errors = {cases[i].first_error, cases[i].second_error},
			.peer_replies = {cases[i].peer_reply, true},
			.activation_status = cases[i].activation,
		};
		int result = service_name_result_negotiate("system.Fabric",
		    cases[i].activation, publication_exchange, &f);
		ATF_CHECK_EQ(cases[i].final_error == 0 ? 0 : -1, result);
		ATF_CHECK_EQ(cases[i].final_error, errno);
		ATF_CHECK_EQ(cases[i].calls, f.calls);
	}
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, publication_identity_negotiation);
	ATF_TP_ADD_TC(tp, identity_copyout_bounds);
	ATF_TP_ADD_TC(tp, identity_decode_bounds);
	ATF_TP_ADD_TC(tp, identity_decode_malformed);
	ATF_TP_ADD_TC(tp, lookup_cancellation_closes_owned_fds);
	ATF_TP_ADD_TC(tp, lookup_process_descriptor_modes);
	ATF_TP_ADD_TC(tp, wire_layout);
	ATF_TP_ADD_TC(tp, sender_abi_round_trip);
	return (atf_no_error());
}
