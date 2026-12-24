/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <atf-c.h>
#include <fcntl.h>
#include <unistd.h>
#include <bsm/audit_token_internal.h>
/* Exercise the production codec, including its private wire layout. */
#include "../fabric_control.c"

struct channel { int unused; };
struct channel_message {
	_Alignas(uint64_t) unsigned char data[sizeof(struct fabric_control_handoff)];
	size_t length, nfds;
	enum channel_message_kind kind;
	audit_token_t token;
	int fd;
};
static struct channel endpoint;
static struct channel_message received;
static int send_error, token_error, info_error, take_error;
static uint32_t received_type;
static const struct fabric_control_peer peer = {7, 42, 6, 2};

int
channel_send_event(struct channel *channel, const struct channel_outgoing *out)
{
	ATF_CHECK(channel == &endpoint);
	ATF_REQUIRE(out->length <= sizeof(received.data));
	ATF_CHECK_EQ(sizeof(*out), out->size);
	if (send_error != 0) { errno = send_error; return (-1); }
	ATF_REQUIRE_EQ(-1, received.fd);
	memcpy(received.data, out->data, out->length);
	received.length = out->length;
	received.kind = CHANNEL_MESSAGE_EVENT;
	received.nfds = out->nfds;
	if (out->nfds != 0) {
		ATF_REQUIRE_EQ(1, out->nfds);
		ATF_CHECK_EQ(CHANNEL_SEND_MOVE, out->flags);
		ATF_REQUIRE(out->fd_specs != NULL);
		ATF_CHECK_EQ(CHANNEL_FD_TYPE_CHANNEL, out->fd_specs[0].type);
		ATF_CHECK_EQ(CHANNEL_FD_LOCK_INHERIT, out->fd_specs[0].flags);
		ATF_CHECK_EQ(0, out->fd_specs[0].rights);
		ATF_CHECK_EQ(0, out->fd_specs[0].reserved);
		received.fd = dup(out->fds[0]);
		ATF_REQUIRE(received.fd >= 0);
		ATF_REQUIRE_EQ(0, close(out->fds[0]));
	} else {
		ATF_CHECK(out->fds == NULL);
		ATF_CHECK_EQ(0, out->flags);
	}
	return (0);
}
int
channel_message_audit_token(const struct channel_message *m, audit_token_t *out)
{
	if (token_error != 0) { errno = token_error; return (-1); }
	*out = m->token; return (0);
}
enum channel_message_kind
channel_message_kind(const struct channel_message *m) { return (m->kind); }
const void *
channel_message_data(const struct channel_message *m) { return (m->data); }
size_t
channel_message_length(const struct channel_message *m) { return (m->length); }
size_t
channel_message_fd_count(const struct channel_message *m) { return (m->nfds); }
int
channel_message_fd_info(const struct channel_message *m, size_t index,
    struct channel_fd_info *info)
{
	ATF_CHECK(m == &received); ATF_CHECK_EQ(0, index);
	if (info_error != 0) { errno = info_error; return (-1); }
	*info = (struct channel_fd_info){.type = received_type}; return (0);
}
int
channel_message_take_fd(struct channel_message *m, size_t index)
{
	int fd;
	ATF_CHECK_EQ(0, index);
	if (take_error != 0) { errno = take_error; return (-1); }
	fd = m->fd; m->fd = -1; return (fd);
}
static void
setup(struct service_identity *identity)
{
	memset(&received, 0, sizeof(received)); received.fd = -1;
	received.token.__at_w[AUDIT_TOKEN_W_UNIQUEID] = peer.uniqueid;
	received.token.__at_w[AUDIT_TOKEN_W_EXECGEN] = peer.execgen;
	received.token.__at_w[AUDIT_TOKEN_W_PID_JID] = AUDIT_TOKEN_PAIR(123, peer.prison);
	send_error = token_error = info_error = take_error = 0;
	received_type = CHANNEL_FD_TYPE_CHANNEL;
	memset(identity, 0, sizeof(*identity)); identity->size = sizeof(*identity);
	strlcpy(identity->service_name, NETWORKCMP_FABRIC_INTERFACE, sizeof(identity->service_name));
	strlcpy(identity->client_label, "org.test.agent", sizeof(identity->client_label));
	strlcpy(identity->resource_owner, "owner", sizeof(identity->resource_owner));
	strlcpy(identity->container, "container", sizeof(identity->container));
	strlcpy(identity->groups[0], "group", sizeof(identity->groups[0]));
	identity->installation[0] = 5; identity->rights = SERVICE_RIGHTS_ALL;
	identity->client_imageid = 100; identity->client_uniqueid = 200;
	identity->client_execgen = 300; identity->client_prison = 4;
	identity->client_abi = SERVICE_CLIENT_ABI_LINUX;
	identity->flags = SERVICE_IDENTITY_F_LAUNCH_MAIN;
	identity->storage_client_id = 400;
}

ATF_TC_WITHOUT_HEAD(handoff_ownership);
ATF_TC_BODY(handoff_ownership, tc)
{
	struct service_identity identity, decoded;
	uint64_t id = 0;
	int pair[2], fd = -1;
	(void)tc;
	setup(&identity); ATF_REQUIRE_EQ(0, pipe(pair));
	send_error = EAGAIN;
	ATF_CHECK_EQ(EAGAIN, fabric_control_send_handoff(&endpoint, 7, 9, pair[0], &identity));
	ATF_CHECK(fcntl(pair[0], F_GETFD) >= 0);
	send_error = 0;
	identity.flags = 0;
	ATF_CHECK_EQ(EINVAL, fabric_control_send_handoff(&endpoint, 7, 9, pair[0], &identity));
	ATF_CHECK(fcntl(pair[0], F_GETFD) >= 0);
	identity.flags = SERVICE_IDENTITY_F_LAUNCH_MAIN;
	/* Bytes after a terminated label are not sent as incidental memory. */
	identity.client_label[sizeof(identity.client_label) - 1] = 'x';
	ATF_REQUIRE_EQ(0, fabric_control_send_handoff(&endpoint, 7, 9, pair[0], &identity));
	ATF_CHECK_ERRNO(EBADF, fcntl(pair[0], F_GETFD) == -1);
	ATF_REQUIRE_EQ(0, fabric_control_receive_handoff(&peer, &received, &id, &decoded, &fd));
	ATF_CHECK_EQ(9, id); ATF_CHECK(fd >= 0); ATF_CHECK_EQ(-1, received.fd);
	identity.client_label[sizeof(identity.client_label) - 1] = 0;
	ATF_CHECK_EQ(0, memcmp(&identity, &decoded, sizeof(identity)));
	ATF_REQUIRE_EQ(0, close(fd)); ATF_REQUIRE_EQ(0, close(pair[1]));
}

ATF_TC_WITHOUT_HEAD(handoff_validation);
ATF_TC_BODY(handoff_validation, tc)
{
	struct service_identity identity, decoded;
	struct channel_message saved;
	struct fabric_control_handoff *packet;
	struct fabric_control_peer expected;
	uint64_t id;
	int pair[2], fd, want;
	(void)tc;
	setup(&identity); ATF_REQUIRE_EQ(0, pipe(pair));
	ATF_REQUIRE_EQ(0, fabric_control_send_handoff(&endpoint, 7, 9, pair[0], &identity));
	saved = received;
	for (unsigned i = 0; i < 18; i++) {
		received = saved; expected = peer;
		token_error = info_error = take_error = 0;
		received_type = CHANNEL_FD_TYPE_CHANNEL;
		packet = (void *)received.data;
		want = EPROTO; id = 99; fd = -1; decoded.size = 99;
		switch (i) {
		case 0: token_error = ENOENT; want = EPERM; break;
		case 1: expected.uniqueid++; want = EPERM; break;
		case 2: expected.execgen++; want = EPERM; break;
		case 3: expected.prison++; want = EPERM; break;
		case 4: received.kind = CHANNEL_MESSAGE_REQUEST; break;
		case 5: received.length--; break;
		case 6: received.nfds = 0; break;
		case 7: packet->header.generation++; break;
		case 8: packet->header.version++; break;
		case 9: packet->header.magic++; break;
		case 10: packet->header.id = 0; break;
		case 11: packet->header.operation = FABRIC_CONTROL_DRAINED; break;
		case 12: packet->identity.size = SERVICE_IDENTITY_V1_SIZE; break;
		case 13: packet->identity.reserved8[0] = 1; break;
		case 14: memset(packet->identity.client_label, 'x', sizeof(packet->identity.client_label)); break;
		case 15: received_type = CHANNEL_FD_TYPE_SOCKET; break;
		case 16: info_error = ENOTSUP; want = ENOTSUP; break;
		case 17: take_error = EIO; want = EIO; break;
		}
		ATF_CHECK_EQ(want, fabric_control_receive_handoff(&expected,
		    &received, &id, &decoded, &fd));
		ATF_CHECK_EQ(99, id); ATF_CHECK_EQ(99, decoded.size); ATF_CHECK_EQ(-1, fd);
		ATF_CHECK_EQ(saved.fd, received.fd);
		ATF_CHECK(fcntl(received.fd, F_GETFD) >= 0);
	}
	ATF_REQUIRE_EQ(0, close(received.fd)); ATF_REQUIRE_EQ(0, close(pair[1]));
}

ATF_TC_WITHOUT_HEAD(status_roundtrip);
ATF_TC_BODY(status_roundtrip, tc)
{
	struct service_identity unused;
	struct channel_message saved;
	struct fabric_control_reply *packet;
	enum fabric_control_status status;
	uint64_t id;
	int error;
	(void)tc;
	setup(&unused);
	for (unsigned i = 0; i < 3; i++) {
		enum fabric_control_status sent = i == 2 ? FABRIC_CONTROL_DRAINED : FABRIC_CONTROL_ADOPTED;
		int sent_error = i == 1 ? EACCES : 0;
		ATF_REQUIRE_EQ(0, fabric_control_send_status(&endpoint, 7, 9, sent, sent_error));
		ATF_REQUIRE_EQ(0, fabric_control_receive_status(&peer, &received, &id, &status, &error));
		ATF_CHECK_EQ(9, id); ATF_CHECK_EQ(sent, status); ATF_CHECK_EQ(sent_error, error);
	}
	saved = received;
	for (unsigned i = 0; i < 5; i++) {
		received = saved; packet = (void *)received.data;
		id = 99; status = FABRIC_CONTROL_ADOPTED; error = 99;
		switch (i) {
		case 0: packet->reserved = 1; break;
		case 1: packet->error = EIO; break;
		case 2: packet->header.operation = 99; break;
		case 3: received.nfds = 1; break;
		case 4: packet->header.generation++; break;
		}
		ATF_CHECK_EQ(EPROTO, fabric_control_receive_status(&peer, &received, &id, &status, &error));
		ATF_CHECK_EQ(99, id); ATF_CHECK_EQ(FABRIC_CONTROL_ADOPTED, status); ATF_CHECK_EQ(99, error);
	}
	ATF_CHECK_EQ(EINVAL, fabric_control_send_status(&endpoint, 7, 9, FABRIC_CONTROL_DRAINED, EIO));
	ATF_CHECK_EQ(EINVAL, fabric_control_send_status(&endpoint, 7, 9, FABRIC_CONTROL_ADOPTED, -1));
	send_error = EAGAIN;
	ATF_CHECK_EQ(EAGAIN, fabric_control_send_status(&endpoint, 7, 9, FABRIC_CONTROL_DRAINED, 0));
}
ATF_TC_WITHOUT_HEAD(ready_roundtrip_and_validation);
ATF_TC_BODY(ready_roundtrip_and_validation, tc)
{
	struct service_identity unused;
	struct channel_message saved;
	struct fabric_control_ready *packet;
	uint64_t watermark;
	(void)tc; setup(&unused);
	ATF_CHECK_EQ(EINVAL,fabric_control_send_ready(&endpoint,7,0));
	ATF_REQUIRE_EQ(0,fabric_control_send_ready(&endpoint,7,101));
	ATF_REQUIRE_EQ(0,fabric_control_receive_ready(&peer,&received,&watermark));
	ATF_CHECK_EQ(101,watermark); saved=received;
	for(unsigned i=0;i<9;i++) {
		received=saved; packet=(void*)received.data; watermark=999;
		switch(i) {
		case 0: packet->header.generation++; break;
		case 1: packet->header.id++; break;
		case 2: packet->header.version++; break;
		case 3: packet->watermark=0; break;
		case 4: received.nfds=1; break;
		case 5: received.length--; break;
		case 6: received.kind=CHANNEL_MESSAGE_REQUEST; break;
		case 7: token_error=EIO; break;
		case 8: packet->header.operation=FABRIC_CONTROL_ADOPTED; break;
		}
		ATF_CHECK_EQ(i==7?EPERM:i==8?ENOMSG:EPROTO,
		    fabric_control_receive_ready(&peer,&received,&watermark));
		ATF_CHECK_EQ(999,watermark); token_error=0;
	}
	send_error=EAGAIN; ATF_CHECK_EQ(EAGAIN,fabric_control_send_ready(&endpoint,7,101));
}
ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, handoff_ownership);
	ATF_TP_ADD_TC(tp, handoff_validation);
	ATF_TP_ADD_TC(tp, status_roundtrip);
	ATF_TP_ADD_TC(tp, ready_roundtrip_and_validation);
	return (atf_no_error());
}
