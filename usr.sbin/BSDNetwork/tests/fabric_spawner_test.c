/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <sys/types.h>
#include <sys/event.h>
#include <atf-c.h>
#include <bsm/audit_token_internal.h>
static int mock_kevent(int, const struct kevent *, int, struct kevent *, int,
    const struct timespec *);
#define kevent(...) mock_kevent(__VA_ARGS__)
#include "../fabric_spawner.c"
#undef kevent

struct channel { int unused; };
struct channel_message {
	struct spawn_packet packet;
	size_t length, nfds;
	enum channel_message_kind kind;
	audit_token_t token;
	int fds[2];
	uint32_t types[2];
};
static struct channel endpoint;
static struct channel_message received;
static const struct fabric_control_peer main_pin = {9, 10, 11, 2};
static int send_error, token_error, take_fail_index, spawn_error, wait_error, watch_error, child_token_error;
static bool writing, live, spawn_partial;
static unsigned forks, hardens, watches, waits, frees, takes;
static uint64_t spawned_generation;

static void
stamp(audit_token_t *token, uint64_t uniqueid, uint64_t execgen, int jail)
{
	memset(token, 0, sizeof(*token));
	token->__at_w[AUDIT_TOKEN_W_UNIQUEID] = uniqueid;
	token->__at_w[AUDIT_TOKEN_W_EXECGEN] = execgen;
	token->__at_w[AUDIT_TOKEN_W_PID_JID] = AUDIT_TOKEN_PAIR(99, jail);
}
static void
clear_message(void)
{
	for (unsigned i = 0; i < 2; i++) {
		if (received.fds[i] >= 0)
			ATF_REQUIRE_EQ(0, close(received.fds[i]));
		received.fds[i] = -1;
	}
}
static void
reset(void)
{
	memset(&received, 0, sizeof(received));
	received.fds[0] = received.fds[1] = -1;
	stamp(&received.token, main_pin.uniqueid, main_pin.execgen, main_pin.prison);
	send_error = token_error = spawn_error = wait_error = watch_error = child_token_error = 0;
	take_fail_index = -1;
	writing = live = spawn_partial = false;
	forks = hardens = watches = waits = frees = takes = 0;
}
int
channel_send_event(struct channel *channel, const struct channel_outgoing *out)
{
	ATF_CHECK(channel == &endpoint);
	ATF_REQUIRE_EQ(sizeof(received.packet), out->length);
	if (send_error != 0) { errno = send_error; return (-1); }
	ATF_REQUIRE_EQ(-1, received.fds[0]);
	ATF_REQUIRE_EQ(-1, received.fds[1]);
	memcpy(&received.packet, out->data, out->length);
	received.length = out->length; received.nfds = out->nfds;
	received.kind = CHANNEL_MESSAGE_EVENT;
	if (out->nfds != 0) {
		ATF_REQUIRE_EQ(2, out->nfds);
		ATF_REQUIRE_EQ(CHANNEL_SEND_MOVE, out->flags);
		for (unsigned i = 0; i < 2; i++) {
			ATF_CHECK_EQ(i == 0 ? CHANNEL_FD_TYPE_ANY : CHANNEL_FD_TYPE_CHANNEL,
			    out->fd_specs[i].type);
			ATF_CHECK_EQ(CHANNEL_FD_LOCK_INHERIT, out->fd_specs[i].flags);
			ATF_CHECK_EQ(0, out->fd_specs[i].rights);
			received.fds[i] = dup(out->fds[i]);
			ATF_REQUIRE(received.fds[i] >= 0);
			received.types[i] = i == 0 ? CHANNEL_FD_TYPE_OTHER : CHANNEL_FD_TYPE_CHANNEL;
		}
		for (unsigned i = 0; i < 2; i++)
			ATF_REQUIRE_EQ(0, close(out->fds[i]));
	} else
		ATF_CHECK_EQ(0, out->flags);
	return (0);
}
int channel_wants_write(const struct channel *c __unused) { return (writing); }
int channel_message_audit_token(const struct channel_message *m, audit_token_t *out)
{
	if (token_error != 0) { errno = token_error; return (-1); }
	*out = m->token; return (0);
}
enum channel_message_kind channel_message_kind(const struct channel_message *m) { return (m->kind); }
size_t channel_message_length(const struct channel_message *m) { return (m->length); }
size_t channel_message_fd_count(const struct channel_message *m) { return (m->nfds); }
const void *channel_message_data(const struct channel_message *m) { return (&m->packet); }
int channel_message_fd_info(const struct channel_message *m, size_t i, struct channel_fd_info *out)
{
	ATF_REQUIRE(i < 2); out->type = m->types[i]; return (0);
}
int channel_message_borrow_fd(const struct channel_message *m, size_t i)
{
	ATF_REQUIRE(i < 2); return (m->fds[i]);
}
int channel_message_take_fd(struct channel_message *m, size_t i)
{
	int fd;
	ATF_REQUIRE(i < 2); takes++;
	if ((int)i == take_fail_index) { errno = EIO; return (-1); }
	fd = m->fds[i]; m->fds[i] = -1; return (fd);
}
void channel_message_free(struct channel_message *m)
{
	ATF_CHECK(m == &received); frees++; clear_message();
}
int audit_token_get(int pd, pid_t pid, int flags, audit_token_t *out)
{
	ATF_CHECK_EQ(-1, received.fds[0]); ATF_CHECK_EQ(0, pid); ATF_CHECK_EQ(0, flags);
	ATF_CHECK(fcntl(pd, F_GETFD) >= 0);
	if (child_token_error != 0) { errno = child_token_error; return (-1); }
	stamp(out, 40, 50, 2); return (0);
}
static void entry(struct channel *c __unused, const struct fabric_control_peer *p __unused,
    void *arg __unused)
{
	atf_tc_fail("real child entry called in pure test");
}
int fabric_spawn_start(const struct fabric_control_peer *pin,
    const struct channel_options *options __unused, fabric_spawn_entry *fn,
    void *arg __unused, struct fabric_spawned *out)
{
	int pair[2];
	forks++; ATF_CHECK(fn == entry); spawned_generation = pin->generation;
	ATF_CHECK_EQ(main_pin.uniqueid, pin->uniqueid);
	*out = (struct fabric_spawned){ .pd = -1, .control_fd = -1 };
	if (spawn_error == 0 || spawn_partial) {
		ATF_REQUIRE_EQ(0, pipe(pair)); out->pd = pair[0]; out->control_fd = pair[1];
		out->peer = (struct fabric_control_peer){pin->generation,40,50,2}; live = true;
	}
	return (spawn_error);
}
int service_harden_fd(int fd, unsigned flags)
{
	ATF_CHECK(fcntl(fd, F_GETFD) >= 0); ATF_CHECK_EQ(0, flags); hardens++; return (0);
}
int pdwait(int fd, int *status, int flags, struct __wrusage *u, struct __siginfo *si)
{
	waits++; ATF_CHECK(fcntl(fd, F_GETFD) >= 0);
	ATF_CHECK_EQ(WEXITED | WNOHANG, flags); ATF_CHECK(u == NULL && si == NULL);
	if (wait_error != 0) { errno = wait_error; return (-1); }
	if (live) { errno = EWOULDBLOCK; return (-1); }
	*status = 0; return (0);
}
static int mock_kevent(int kq __unused, const struct kevent *changes, int n,
    struct kevent *events, int nevents, const struct timespec *timeout)
{
	watches++; ATF_REQUIRE_EQ(1,n); ATF_CHECK(events == NULL && timeout == NULL);
	ATF_CHECK_EQ(0,nevents); ATF_CHECK_EQ(EVFILT_PROCDESC,changes[0].filter);
	ATF_CHECK_EQ(NOTE_EXIT,changes[0].fflags);
	if (watch_error != 0) { errno = watch_error; return (-1); }
	return (0);
}
static struct spawner fresh(void)
{
	return ((struct spawner){ .control = &endpoint, .main = main_pin,
	    .entry = entry, .child = { .pd = -1, .control_fd = -1 }, .watch_pd = -1 });
}
static void cleanup(struct spawner *s)
{
	if (s->watch_pd >= 0) ATF_REQUIRE_EQ(0,close(s->watch_pd));
	if (s->child.pd >= 0) ATF_REQUIRE_EQ(0,close(s->child.pd));
	if (s->child.control_fd >= 0) ATF_REQUIRE_EQ(0,close(s->child.control_fd));
	clear_message();
}
static void start(struct spawner *s, uint64_t generation)
{
	ATF_REQUIRE_EQ(0,fabric_spawner_send_start(&endpoint,main_pin.generation,generation));
	start_event(&endpoint,&received,s);
}

ATF_TC_WITHOUT_HEAD(launch_move_and_replacement);
ATF_TC_BODY(launch_move_and_replacement, tc)
{
	struct spawner s;
	struct fabric_spawned child;
	struct channel_options options;
	int error = -1, pd;
	(void)tc; reset(); s = fresh();
	options = fabric_spawner_channel_options(CHANNEL_ROLE_PROVIDER);
	ATF_CHECK_EQ(1, options.max_queued_messages); ATF_CHECK_EQ(2, options.max_queued_fds);
	ATF_CHECK_EQ(sizeof(struct spawn_packet), options.max_queued_bytes);
	start(&s,1); ATF_REQUIRE_EQ(0,s.error); ATF_REQUIRE_EQ(1,forks);
	ATF_CHECK_EQ(1,hardens); ATF_CHECK_EQ(1,watches); ATF_CHECK_EQ(1,spawned_generation);
	pd = s.child.pd;
	ATF_REQUIRE_EQ(0,report_started(&s)); ATF_CHECK_EQ(-1,s.child.pd);
	ATF_CHECK_EQ(-1,fcntl(pd,F_GETFD)); ATF_CHECK(fcntl(s.watch_pd,F_GETFD)>=0);
	ATF_REQUIRE_EQ(0,fabric_spawner_receive_started(&main_pin,1,&received,&error,&child));
	ATF_CHECK_EQ(0,error); ATF_CHECK_EQ(40,child.peer.uniqueid);
	ATF_CHECK_EQ(50,child.peer.execgen); ATF_CHECK_EQ(1,child.peer.generation);
	ATF_REQUIRE_EQ(0,close(child.pd)); ATF_REQUIRE_EQ(0,close(child.control_fd));
	start(&s,2); ATF_CHECK_EQ(EBUSY,s.launch_error); ATF_CHECK_EQ(1,forks);
	ATF_REQUIRE_EQ(0,report_started(&s));
	ATF_REQUIRE_EQ(0,fabric_spawner_receive_started(&main_pin,2,&received,&error,&child));
	ATF_CHECK_EQ(EBUSY,error); ATF_CHECK_EQ(-1,child.pd);
	live = false; start(&s,3); ATF_REQUIRE_EQ(0,s.error);
	ATF_CHECK_EQ(2,forks); ATF_CHECK_EQ(3,spawned_generation);
	cleanup(&s);
}
ATF_TC_WITHOUT_HEAD(reply_backpressure);
ATF_TC_BODY(reply_backpressure, tc)
{
	struct spawner s; int pd, fd;
	(void)tc; reset(); s=fresh(); start(&s,1);
	pd=s.child.pd; fd=s.child.control_fd;
	send_error=ENOBUFS; writing=true;
	ATF_CHECK_EQ(0,report_started(&s)); ATF_CHECK_EQ(1,s.pending_generation);
	ATF_CHECK_EQ(pd,s.child.pd); ATF_CHECK(fcntl(fd,F_GETFD)>=0);
	writing=false; ATF_CHECK_EQ(ENOBUFS,report_started(&s));
	send_error=0; ATF_REQUIRE_EQ(0,report_started(&s));
	ATF_CHECK_EQ(0,s.pending_generation); ATF_CHECK_EQ(-1,s.child.control_fd);
	cleanup(&s);
}
ATF_TC_WITHOUT_HEAD(protocol_refusals);
ATF_TC_BODY(protocol_refusals, tc)
{
	struct spawner s;
	(void)tc;
	for (unsigned scenario=0; scenario<7; scenario++) {
		reset(); s=fresh();
		ATF_REQUIRE_EQ(0,fabric_spawner_send_start(&endpoint,9,1));
		switch(scenario) {
		case 0: stamp(&received.token,20,11,2); break;
		case 1: received.packet.generation++; break;
		case 2: received.packet.reserved=1; break;
		case 3: received.nfds=1; break;
		case 4: s.last_generation=1; break;
		case 5: s.pending_generation=1; break;
		case 6: received.kind=CHANNEL_MESSAGE_REQUEST; break;
		}
		start_event(&endpoint,&received,&s);
		ATF_CHECK_EQ(scenario==0 ? EPERM : EPROTO,s.error);
		ATF_CHECK_EQ(0,forks); ATF_CHECK_EQ(1,frees); cleanup(&s);
	}
}
ATF_TC_WITHOUT_HEAD(launch_failures);
ATF_TC_BODY(launch_failures, tc)
{
	struct spawner s;
	(void)tc; reset(); s=fresh(); spawn_error=ENOMEM;
	start(&s,1); ATF_CHECK_EQ(0,s.error); ATF_CHECK_EQ(ENOMEM,s.launch_error);
	ATF_REQUIRE_EQ(0,report_started(&s)); ATF_CHECK_EQ(0,received.nfds);
	cleanup(&s);
	reset(); s=fresh(); spawn_error=EACCES; spawn_partial=true;
	start(&s,1); ATF_CHECK_EQ(EACCES,s.error); ATF_CHECK(s.child.pd>=0); cleanup(&s);
	reset(); s=fresh(); watch_error=ENOSPC;
	start(&s,1); ATF_CHECK_EQ(ENOSPC,s.error); ATF_CHECK(s.child.pd>=0);
	ATF_CHECK(s.watch_pd>=0); cleanup(&s);
}
ATF_TC_WITHOUT_HEAD(reply_validation_and_partial_take);
ATF_TC_BODY(reply_validation_and_partial_take, tc)
{
	struct spawner s;
	struct fabric_spawned child;
	int error;
	(void)tc;
	for (unsigned scenario=0; scenario<7; scenario++) {
		reset(); s=fresh(); start(&s,1); ATF_REQUIRE_EQ(0,report_started(&s)); error=999;
		switch(scenario) {
		case 0: received.packet.worker_generation=2; break;
		case 1: received.packet.error=EPERM; break;
		case 2: received.types[0]=CHANNEL_FD_TYPE_CHANNEL; break;
		case 3: received.types[1]=CHANNEL_FD_TYPE_OTHER; break;
		case 4: stamp(&received.token,10,12,2); break;
		case 5: take_fail_index=0; break;
		case 6: take_fail_index=1; break;
		}
		ATF_CHECK_EQ(scenario==4 ? EPERM : scenario>=5 ? EIO : EPROTO,
		    fabric_spawner_receive_started(&main_pin,1,&received,&error,&child));
		ATF_CHECK_EQ(999,error);
		if(scenario<5) ATF_CHECK_EQ(0,takes);
		if(scenario==6) { ATF_REQUIRE(child.pd>=0); ATF_REQUIRE_EQ(0,close(child.pd)); }
		else ATF_CHECK_EQ(-1,child.pd);
		ATF_CHECK_EQ(-1,child.control_fd); cleanup(&s);
	}
}
ATF_TC_WITHOUT_HEAD(exit_observation_failure);
ATF_TC_BODY(exit_observation_failure, tc)
{
	struct spawner s;
	int pd;
	(void)tc; reset(); s=fresh(); start(&s,1);
	ATF_REQUIRE_EQ(0,report_started(&s)); clear_message();
	pd=s.watch_pd; wait_error=EIO;
	start(&s,2); ATF_CHECK_EQ(EIO,s.error); ATF_CHECK_EQ(1,forks);
	ATF_CHECK_EQ(pd,s.watch_pd); ATF_CHECK(fcntl(pd,F_GETFD)>=0);
	wait_error=0; live=false;
	ATF_CHECK_EQ(0,retire_exited(&s)); ATF_CHECK_EQ(-1,s.watch_pd);
	ATF_CHECK_EQ(-1,fcntl(pd,F_GETFD)); cleanup(&s);
}
ATF_TC_WITHOUT_HEAD(early_exit_retains_ownership);
ATF_TC_BODY(early_exit_retains_ownership, tc)
{
	struct spawner s;
	struct fabric_spawned child;
	int error = 999;
	(void)tc; reset(); s=fresh(); start(&s,1);
	ATF_REQUIRE_EQ(0,report_started(&s)); child_token_error=ESRCH;
	ATF_CHECK_EQ(ESRCH,
	    fabric_spawner_receive_started(&main_pin,1,&received,&error,&child));
	ATF_CHECK_EQ(999,error); ATF_CHECK_EQ(2,takes);
	ATF_REQUIRE(child.pd>=0 && child.control_fd>=0);
	ATF_CHECK_EQ(0,child.peer.uniqueid);
	channel_message_free(&received);
	ATF_CHECK(fcntl(child.pd,F_GETFD)>=0);
	ATF_CHECK(fcntl(child.control_fd,F_GETFD)>=0);
	ATF_REQUIRE_EQ(0,close(child.pd)); ATF_REQUIRE_EQ(0,close(child.control_fd));
	cleanup(&s);
}
ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp,launch_move_and_replacement);
	ATF_TP_ADD_TC(tp,reply_backpressure);
	ATF_TP_ADD_TC(tp,protocol_refusals);
	ATF_TP_ADD_TC(tp,launch_failures);
	ATF_TP_ADD_TC(tp,reply_validation_and_partial_take);
	ATF_TP_ADD_TC(tp,exit_observation_failure);
	ATF_TP_ADD_TC(tp,early_exit_retains_ownership);
	return(atf_no_error());
}
