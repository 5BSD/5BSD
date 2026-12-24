/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <sys/types.h>
#include <sys/event.h>
#include <time.h>
#include <atf-c.h>
#include <fcntl.h>

static int reactor_kevent(int, const struct kevent *, int,
    struct kevent *, int, const struct timespec *);
/* Only production reactor calls are mocked; ATF retains its own libc calls. */
#define kevent(...) reactor_kevent(__VA_ARGS__)
#include "../fabric_worker.c"
#undef kevent

struct channel { int unused; };
struct channel_message { uint64_t id; int fd; };
struct fabric_sessions { int unused; };
struct fabric_pool { int unused; };
struct fidl_bsd_connection { int fd, error; bool writing; };
struct fabric_session { struct fidl_bsd_connection connection; };
static struct channel control;
static struct fabric_sessions sessions;
static struct fabric_pool pool;
static struct networkcmp_config config;
static struct fabric_worker *current;
static int state, decode_error, adopt_error, status_error, watch_error;
static bool control_writing, drain_destroyed;
static uint64_t drain_id;
static unsigned freed_messages, status_calls, reported, watch_calls;
static struct kevent last_changes[2];
static int last_nchanges;
static uint64_t last_status_id;
static enum fabric_control_status last_status;
static int last_status_error;
static unsigned jobs_left, jobs_taken, completions;
static int pool_error, completion_error, auth_error, ready_error, extension_error;
static unsigned ready_calls, extension_calls;
int
fabric_control_authenticate(const struct fabric_control_peer *pin,
    const struct channel_message *message __unused)
{
	ATF_CHECK_EQ(7,pin->generation); return(auth_error);
}
int
fabric_control_send_ready(struct channel *channel, uint64_t generation, uint64_t watermark)
{
	ATF_CHECK(channel==&control); ATF_CHECK_EQ(7,generation);
	ATF_CHECK_EQ(101,watermark); ready_calls++; return(ready_error);
}
static int
extension(void *arg, struct channel_message *message __unused)
{
	ATF_CHECK(arg==&state); extension_calls++; return(extension_error);
}

static int
reactor_kevent(int kq, const struct kevent *changes, int nchanges,
    struct kevent *events, int nevents, const struct timespec *timeout)
{
	ATF_CHECK_EQ(55, kq); ATF_REQUIRE(nchanges > 0 && nchanges <= 2);
	ATF_CHECK(events == NULL); ATF_CHECK_EQ(0, nevents); ATF_CHECK(timeout == NULL);
	watch_calls++; last_nchanges = nchanges;
	memcpy(last_changes, changes, nchanges * sizeof(*changes));
	if (watch_error != 0) { errno = watch_error; return (-1); }
	return (0);
}
int
channel_fd(const struct channel *channel)
{
	ATF_CHECK(channel == &control); return (10);
}
int
channel_wants_write(const struct channel *channel)
{
	ATF_CHECK(channel == &control); return (control_writing);
}
void
channel_message_free(struct channel_message *message)
{
	if (message->fd >= 0) ATF_REQUIRE_EQ(0, close(message->fd));
	message->fd = -1; freed_messages++;
}
int
fabric_control_receive_handoff(const struct fabric_control_peer *pin,
    struct channel_message *message, uint64_t *id,
    struct service_identity *identity, int *fd)
{
	ATF_CHECK_EQ(7, pin->generation);
	if (decode_error != 0) return (decode_error);
	memset(identity, 0, sizeof(*identity));
	*id = message->id; *fd = message->fd; message->fd = -1;
	return (0);
}
int
fabric_sessions_adopt(struct fabric_sessions *table, uint64_t id, int fd,
    const struct networkcmp_config *cfg, const char *listener,
    const struct service_identity *identity __unused,
    const struct fidl_bsd_options *options,
    const struct bsd_network_v1_NetworkFabric_server *operations, void *context,
    struct fabric_session **out)
{
	ATF_CHECK(table == &sessions); ATF_CHECK(cfg == &config);
	ATF_CHECK_STREQ(NETWORKCMP_FABRIC_INTERFACE, listener);
	ATF_CHECK(options == &current->options.sessions);
	ATF_CHECK(operations == &current->operations);
	ATF_CHECK(context == &client_find(current, id)->context);
	*out = NULL;
	if (adopt_error != 0) {
		ATF_REQUIRE_EQ(0, close(fd)); return (adopt_error);
	}
	*out = calloc(1, sizeof(**out)); ATF_REQUIRE(*out != NULL);
	(*out)->connection.fd = fd;
	return (0);
}
struct fidl_bsd_connection *
fabric_session_connection(struct fabric_session *session)
{
	ATF_REQUIRE(session != NULL); return (&session->connection);
}
int
fidl_bsd_connection_error(const struct fidl_bsd_connection *connection)
{
	return (connection->error);
}
int
fidl_bsd_connection_fd(const struct fidl_bsd_connection *connection)
{
	return (connection->fd);
}
int
fidl_bsd_connection_wants_write(const struct fidl_bsd_connection *connection)
{
	return (connection->writing);
}
int
fabric_control_send_status(struct channel *channel, uint64_t generation,
    uint64_t id, enum fabric_control_status status, int error)
{
	ATF_CHECK(channel == &control); ATF_CHECK_EQ(7, generation);
	status_calls++;
	if (status_error != 0) return (status_error);
	last_status_id = id; last_status = status; last_status_error = error;
	return (0);
}
int
fabric_sessions_next_drained(struct fabric_sessions *table, uint64_t *id)
{
	struct worker_client *client;
	ATF_CHECK(table == &sessions);
	if (drain_id == 0) return (EAGAIN);
	if (!drain_destroyed) {
		client = client_find(current, drain_id); ATF_REQUIRE(client != NULL);
		ATF_REQUIRE(client->context.session != NULL);
		ATF_REQUIRE_EQ(0, close(client->context.session->connection.fd));
		free(client->context.session); drain_destroyed = true;
	}
	*id = drain_id; return (0);
}
int
fabric_sessions_reported(struct fabric_sessions *table, uint64_t id)
{
	ATF_CHECK(table == &sessions); ATF_CHECK_EQ(drain_id, id);
	ATF_CHECK(drain_destroyed); reported++; drain_id = 0;
	return (0);
}
int
fabric_pool_take(struct fabric_pool *queue, uint64_t *id, void **cookie, int *result)
{
	ATF_CHECK(queue == &pool);
	if (pool_error != 0) return (pool_error);
	if (jobs_left == 0) return (EAGAIN);
	jobs_left--; *id = ++jobs_taken; *cookie = (void *)(uintptr_t)*id;
	*result = *id == 1 ? 0 : EIO; return (0);
}
static int
completed(void *context, uint64_t id, void *cookie, int result)
{
	ATF_CHECK(context == &state); ATF_CHECK_EQ(id, (uintptr_t)cookie);
	ATF_CHECK_EQ(id == 1 ? 0 : EIO, result); completions++;
	return (completion_error);
}
static void
setup(void)
{
	current = calloc(1, sizeof(*current)); ATF_REQUIRE(current != NULL);
	current->control = &control; current->main.generation = 7;
	current->config = &config; current->sessions = &sessions; current->pool = &pool;
	current->ready_sent = true; current->recovery_watermark = 101;
	current->kq = 55; current->options.state = &state; current->options.complete = completed;
	decode_error = adopt_error = status_error = watch_error = 0;
	auth_error = ready_error = 0; extension_error = ENOMSG;
	ready_calls = extension_calls = 0;
	control_writing = drain_destroyed = false; drain_id = 0;
	freed_messages = status_calls = reported = watch_calls = 0;
	jobs_left = jobs_taken = completions = 0; pool_error = completion_error = 0;
}
static void
handoff(uint64_t id)
{
	struct channel_message message;
	int pair[2];
	ATF_REQUIRE_EQ(0, pipe(pair));
	message = (struct channel_message){id, pair[0]};
	handoff_event(&control, &message, current);
	ATF_CHECK_EQ(-1, message.fd);
	ATF_REQUIRE_EQ(0, close(pair[1]));
}
static void
cleanup(void)
{
	for (unsigned i = 0; i < NETWORKCMP_MAX_WORKERS; i++) {
		struct fabric_session *session = current->clients[i].context.session;
		if (session != NULL) {
			ATF_REQUIRE_EQ(0, close(session->connection.fd)); free(session);
		}
	}
	free(current); current = NULL;
}

ATF_TC_WITHOUT_HEAD(reply_backpressure_and_watches);
ATF_TC_BODY(reply_backpressure_and_watches, tc)
{
	struct worker_client *client;
	unsigned calls;
	(void)tc; setup(); handoff(1);
	ATF_CHECK_EQ(0, current->error); ATF_CHECK_EQ(1, freed_messages);
	client = client_find(current, 1); ATF_REQUIRE(client != NULL);
	ATF_CHECK(!client->acknowledged);
	ATF_REQUIRE_EQ(0, update_watches(current)); ATF_CHECK_EQ(0, watch_calls);
	status_error = ENOBUFS; control_writing = true;
	ATF_REQUIRE_EQ(0, report_progress(current)); ATF_CHECK(!client->acknowledged);
	ATF_REQUIRE_EQ(0, update_watches(current)); ATF_CHECK_EQ(1, watch_calls);
	ATF_CHECK(last_changes[0].udata == NULL);
	ATF_CHECK_EQ(EV_ENABLE, last_changes[0].flags);
	status_error = 0;
	ATF_REQUIRE_EQ(0, report_progress(current)); ATF_CHECK(client->acknowledged);
	ATF_CHECK_EQ(FABRIC_CONTROL_ADOPTED, last_status); ATF_CHECK_EQ(1, last_status_id);
	ATF_REQUIRE_EQ(0, update_watches(current)); ATF_CHECK_EQ(2, last_nchanges);
	ATF_CHECK_EQ(EVFILT_READ, last_changes[0].filter);
	ATF_CHECK_EQ(1, (uintptr_t)last_changes[0].udata);
	ATF_CHECK((last_changes[1].flags & EV_DISABLE) != 0);
	client->context.session->connection.writing = true;
	ATF_REQUIRE_EQ(0, update_watches(current)); ATF_CHECK(client->writing);
	calls = watch_calls;
	ATF_REQUIRE_EQ(0, update_watches(current)); ATF_CHECK_EQ(calls, watch_calls);
	client->context.session->connection.writing = false; watch_error = EIO;
	ATF_CHECK_EQ(EIO, update_watches(current)); ATF_CHECK(client->writing);
	watch_error = 0; ATF_REQUIRE_EQ(0, update_watches(current));
	ATF_CHECK(!client->writing);
	drain_id = 1; status_error = ENOBUFS;
	ATF_REQUIRE_EQ(0, report_progress(current));
	ATF_CHECK(client->context.session == NULL); ATF_CHECK_EQ(0, reported);
	ATF_CHECK_EQ(1, client->context.id);
	ATF_REQUIRE_EQ(0, update_watches(current));
	status_error = 0; ATF_REQUIRE_EQ(0, report_progress(current));
	ATF_CHECK_EQ(FABRIC_CONTROL_DRAINED, last_status); ATF_CHECK_EQ(1, reported);
	ATF_CHECK(client_find(current, 1) == NULL); cleanup();
}

ATF_TC_WITHOUT_HEAD(rejected_handoff_and_terminal_status);
ATF_TC_BODY(rejected_handoff_and_terminal_status, tc)
{
	struct channel_message message;
	int pair[2];
	(void)tc; setup();
	decode_error = EPERM; handoff(1);
	ATF_CHECK_EQ(EPERM, current->error); ATF_CHECK(client_find(current, 1) == NULL);
	decode_error = 0; current->error = 0; adopt_error = EACCES; handoff(1);
	ATF_REQUIRE_EQ(0, report_progress(current));
	ATF_CHECK_EQ(EACCES, last_status_error); ATF_CHECK(client_find(current, 1) == NULL);
	adopt_error = 0; handoff(1); ATF_CHECK_EQ(EPROTO, current->error);
	current->error = 0; handoff(2);
	status_error = EAGAIN; control_writing = false;
	ATF_CHECK_EQ(EAGAIN, report_progress(current));
	ATF_CHECK(!client_find(current, 2)->acknowledged);
	ATF_REQUIRE_EQ(0, pipe(pair)); message = (struct channel_message){0, pair[0]};
	unexpected_request(&control, &message, current);
	ATF_CHECK_EQ(EPROTO, current->error);
	ATF_CHECK_ERRNO(EBADF, fcntl(pair[0], F_GETFD) == -1);
	ATF_REQUIRE_EQ(0, close(pair[1])); cleanup();
}

ATF_TC_WITHOUT_HEAD(pool_completion_dispatch);
ATF_TC_BODY(pool_completion_dispatch, tc)
{
	(void)tc; setup(); jobs_left = 2;
	ATF_REQUIRE_EQ(0, complete_jobs(current));
	ATF_CHECK_EQ(2, completions); ATF_CHECK_EQ(0, jobs_left);
	ATF_REQUIRE_EQ(0, complete_jobs(current)); ATF_CHECK_EQ(2, completions);
	pool_error = EIO; ATF_CHECK_EQ(EIO, complete_jobs(current));
	ATF_CHECK_EQ(2, completions); pool_error = 0;
	jobs_left = 2; jobs_taken = 0; completions = 0; completion_error = EINVAL;
	ATF_CHECK_EQ(EINVAL, complete_jobs(current));
	ATF_CHECK_EQ(1, completions); ATF_CHECK_EQ(1, jobs_left); cleanup();
}
ATF_TC_WITHOUT_HEAD(recovery_ready_backpressure);
ATF_TC_BODY(recovery_ready_backpressure, tc)
{
	(void)tc; setup(); current->ready_sent=false; current->recovery_watermark=0;
	ATF_REQUIRE_EQ(0,report_progress(current)); ATF_CHECK_EQ(0,ready_calls);
	ATF_CHECK_EQ(EINVAL,fabric_worker_recovered(current,0));
	ATF_REQUIRE_EQ(0,fabric_worker_recovered(current,101));
	ATF_CHECK_EQ(EALREADY,fabric_worker_recovered(current,102));
	ready_error=ENOBUFS; control_writing=true;
	ATF_REQUIRE_EQ(0,report_progress(current)); ATF_CHECK(!current->ready_sent);
	ATF_CHECK_EQ(101,current->recovery_watermark);
	control_writing=false; ATF_CHECK_EQ(ENOBUFS,report_progress(current));
	ready_error=0; ATF_REQUIRE_EQ(0,report_progress(current));
	ATF_CHECK(current->ready_sent); ATF_CHECK_EQ(3,ready_calls);
	ATF_REQUIRE_EQ(0,report_progress(current)); ATF_CHECK_EQ(3,ready_calls);
	handoff(1); ATF_REQUIRE(client_find(current,1)!=NULL); cleanup();
}
ATF_TC_WITHOUT_HEAD(bootstrap_control_and_early_handoff);
ATF_TC_BODY(bootstrap_control_and_early_handoff, tc)
{
	struct channel_message message={0,-1};
	(void)tc; setup(); current->ready_sent=false; current->recovery_watermark=0;
	current->options.control=extension; extension_error=0;
	handoff_event(&control,&message,current);
	ATF_CHECK_EQ(0,current->error); ATF_CHECK_EQ(1,extension_calls);
	auth_error=EPERM; handoff_event(&control,&message,current);
	ATF_CHECK_EQ(EPERM,current->error); ATF_CHECK_EQ(1,extension_calls);
	auth_error=0; current->error=0; extension_error=ENOMSG;
	handoff(1); ATF_CHECK_EQ(EPROTO,current->error);
	ATF_CHECK(client_find(current,1)==NULL); cleanup();
}
static int progress_error, progress_calls;
static int
recovery_progress(void *arg)
{
	ATF_REQUIRE(arg == &state);
	progress_calls++;
	return (progress_error);
}
ATF_TC_WITHOUT_HEAD(recovery_progress_retry);
ATF_TC_BODY(recovery_progress_retry, tc)
{
	(void)tc; setup(); current->ready_sent = false;
	current->recovery_watermark = 0;
	current->options.progress = recovery_progress;
	progress_calls = 0; progress_error = EAGAIN; control_writing = true;
	ATF_REQUIRE_EQ(0, report_progress(current));
	ATF_CHECK_EQ(1, progress_calls); ATF_CHECK_EQ(0, ready_calls);
	control_writing = false;
	ATF_CHECK_EQ(EAGAIN, report_progress(current));
	progress_error = 0;
	ATF_REQUIRE_EQ(0, report_progress(current));
	ATF_CHECK_EQ(0, ready_calls);
	ATF_REQUIRE_EQ(0, fabric_worker_recovered(current, 101));
	progress_error = ENOBUFS; control_writing = true;
	ATF_REQUIRE_EQ(0, report_progress(current));
	ATF_CHECK_EQ(0, ready_calls);
	progress_error = 0;
	ATF_REQUIRE_EQ(0, report_progress(current));
	ATF_CHECK(current->ready_sent);
	progress_error = EIO;
	ATF_CHECK_EQ(EIO, report_progress(current));
	cleanup();
}
ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, reply_backpressure_and_watches);
	ATF_TP_ADD_TC(tp, rejected_handoff_and_terminal_status);
	ATF_TP_ADD_TC(tp, pool_completion_dispatch);
	ATF_TP_ADD_TC(tp, recovery_ready_backpressure);
	ATF_TP_ADD_TC(tp, bootstrap_control_and_early_handoff);
	ATF_TP_ADD_TC(tp, recovery_progress_retry);
	return (atf_no_error());
}
