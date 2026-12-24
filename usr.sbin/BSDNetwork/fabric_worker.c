/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <sys/types.h>
#include <sys/event.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <channel.h>
#include <libservice.h>
#include <networkcmp_protocol.h>
#include "fabric_worker.h"

/* kevent's udata carries the reservation ID, never a freed session pointer. */
_Static_assert(sizeof(uintptr_t) >= sizeof(uint64_t), "64-bit worker event IDs");

struct worker_client {
	struct fabric_worker_client context;
	int adopt_error;
	bool acknowledged, watching, writing;
};
struct fabric_worker {
	struct channel *control;
	struct fabric_control_peer main;
	const struct networkcmp_config *config;
	struct fabric_worker_options options;
	struct bsd_network_v1_NetworkFabric_server operations;
	struct fabric_sessions *sessions;
	struct fabric_pool *pool;
	struct worker_client clients[NETWORKCMP_MAX_WORKERS];
	uint64_t last_id, recovery_watermark;
	int kq, error;
	bool control_writing, ready_sent;
};

static _Noreturn void
worker_exit(int error)
{
	(void)dprintf(STDERR_FILENO, "BSDNetwork Fabric worker: %s\n",
	    strerror(error != 0 ? error : EIO));
	_exit(1);
}

static struct worker_client *
client_find(struct fabric_worker *worker, uint64_t id)
{
	for (unsigned i = 0; i < NETWORKCMP_MAX_WORKERS; i++)
		if (worker->clients[i].context.id == id)
			return (&worker->clients[i]);
	return (NULL);
}

static int
watch_add(struct fabric_worker *worker, int fd, uint64_t id, bool writable)
{
	struct kevent changes[2];
	void *tag = (void *)(uintptr_t)id;

	EV_SET(&changes[0], fd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, tag);
	EV_SET(&changes[1], fd, EVFILT_WRITE,
	    EV_ADD | (writable ? EV_ENABLE : EV_DISABLE), 0, 0, tag);
	return (kevent(worker->kq, changes, 2, NULL, 0, NULL) == -1 ? errno : 0);
}

static int
watch_write(struct fabric_worker *worker, int fd, uint64_t id, bool writable)
{
	struct kevent change;

	EV_SET(&change, fd, EVFILT_WRITE, writable ? EV_ENABLE : EV_DISABLE,
	    0, 0, (void *)(uintptr_t)id);
	return (kevent(worker->kq, &change, 1, NULL, 0, NULL) == -1 ? errno : 0);
}

static void
handoff_event(struct channel *channel, struct channel_message *message, void *arg)
{
	struct fabric_worker *worker = arg;
	struct worker_client *client;
	struct service_identity identity;
	uint64_t id;
	int fd, error;

	if (worker->error != 0)
		goto done;
	if (channel != worker->control) {
		worker->error = EPROTO;
		goto done;
	}
	error = fabric_control_authenticate(&worker->main, message);
	if (error != 0) {
		worker->error = error;
		goto done;
	}
	if (worker->options.control != NULL) {
		error = worker->options.control(worker->options.state, message);
		if (error != ENOMSG) {
			worker->error = error >= 0 && error <= ELAST ? error : EPROTO;
			goto done;
		}
	}
	if (!worker->ready_sent) {
		worker->error = EPROTO;
		goto done;
	}
	error = fabric_control_receive_handoff(&worker->main, message, &id, &identity, &fd);
	if (error != 0) {
		worker->error = error;
		goto done;
	}
	client = client_find(worker, 0);
	/* Main's shared budget bounds all handoffs, including pending replies. */
	if (id <= worker->last_id || client == NULL) {
		worker->error = close(fd) == -1 ? errno : EPROTO;
		goto done;
	}
	worker->last_id = id;
	client->context = (struct fabric_worker_client){ .id = id,
	    .pool = worker->pool, .control = worker->control, .state = worker->options.state };
	client->adopt_error = fabric_sessions_adopt(worker->sessions, id, fd,
	    worker->config, NETWORKCMP_FABRIC_INTERFACE, &identity,
	    &worker->options.sessions, &worker->operations, &client->context,
	    &client->context.session);
	/* Send adoption results outside channel dispatch; retain through backpressure. */
done:
	channel_message_free(message);
}

/* Requests are never part of this private event protocol. */
static void
unexpected_request(struct channel *channel __unused,
    struct channel_message *message, void *arg)
{
	struct fabric_worker *worker = arg;

	worker->error = EPROTO;
	channel_message_free(message);
}

static bool
status_blocked(struct fabric_worker *worker, int error)
{
	/* A retained outgoing queue provides the writable event for retry. */
	return ((error == EAGAIN || error == ENOBUFS) &&
	    channel_wants_write(worker->control) != 0);
}

int
fabric_worker_recovered(struct fabric_worker *worker, uint64_t watermark)
{
	if (worker == NULL || watermark == 0)
		return (EINVAL);
	if (worker->error != 0)
		return (worker->error);
	if (worker->recovery_watermark != 0 || worker->ready_sent)
		return (EALREADY);
	worker->recovery_watermark = watermark;
	return (0);
}

static int
report_progress(struct fabric_worker *worker)
{
	struct worker_client *client;
	uint64_t id;
	int error;

	if (worker->options.progress != NULL) {
		error = worker->options.progress(worker->options.state);
		if (error != 0)
			return (status_blocked(worker, error) ? 0 : error);
	}

	if (!worker->ready_sent) {
		if (worker->recovery_watermark == 0)
			return (0);
		error = fabric_control_send_ready(worker->control, worker->main.generation,
		    worker->recovery_watermark);
		if (error != 0)
			return (status_blocked(worker, error) ? 0 : error);
		worker->ready_sent = true;
	}

	for (unsigned i = 0; i < NETWORKCMP_MAX_WORKERS; i++) {
		client = &worker->clients[i];
		if (client->context.id == 0 || client->acknowledged)
			continue;
		error = fabric_control_send_status(worker->control, worker->main.generation,
		    client->context.id, FABRIC_CONTROL_ADOPTED, client->adopt_error);
		if (error != 0)
			return (status_blocked(worker, error) ? 0 : error);
		client->acknowledged = true;
		if (client->adopt_error != 0)
			memset(client, 0, sizeof(*client));
	}
	for (;;) {
		error = fabric_sessions_next_drained(worker->sessions, &id);
		if (error == EAGAIN)
			return (0);
		if (error != 0)
			return (error);
		client = client_find(worker, id);
		if (client == NULL || !client->acknowledged)
			return (EPROTO);
		client->context.session = NULL; /* next_drained destroyed it. */
		error = fabric_control_send_status(worker->control, worker->main.generation,
		    id, FABRIC_CONTROL_DRAINED, 0);
		if (error != 0)
			return (status_blocked(worker, error) ? 0 : error);
		error = fabric_sessions_reported(worker->sessions, id);
		if (error != 0)
			return (error);
		memset(client, 0, sizeof(*client));
	}
}

static int
update_watches(struct fabric_worker *worker)
{
	struct worker_client *client;
	struct fidl_bsd_connection *connection;
	bool writing;
	int error;

	writing = channel_wants_write(worker->control) != 0;
	if (writing != worker->control_writing) {
		error = watch_write(worker, channel_fd(worker->control), 0, writing);
		if (error != 0)
			return (error);
		worker->control_writing = writing;
	}
	for (unsigned i = 0; i < NETWORKCMP_MAX_WORKERS; i++) {
		client = &worker->clients[i];
		if (!client->acknowledged || client->context.session == NULL)
			continue;
		connection = fabric_session_connection(client->context.session);
		if (fidl_bsd_connection_error(connection) != 0)
			continue;
		writing = fidl_bsd_connection_wants_write(connection) != 0;
		if (!client->watching) {
			error = watch_add(worker, fidl_bsd_connection_fd(connection),
			    client->context.id, writing);
		} else if (writing != client->writing) {
			error = watch_write(worker, fidl_bsd_connection_fd(connection),
			    client->context.id, writing);
		} else {
			continue;
		}
		if (error != 0)
			return (error);
		client->watching = true;
		client->writing = writing;
	}
	return (0);
}

static int
complete_jobs(struct fabric_worker *worker)
{
	uint64_t id;
	void *cookie;
	int error, result;

	for (;;) {
		error = fabric_pool_take(worker->pool, &id, &cookie, &result);
		if (error == EAGAIN)
			return (0);
		if (error != 0)
			return (error);
		error = worker->options.complete(worker->options.state, id, cookie, result);
		if (error != 0)
			return (error);
	}
}

_Noreturn void
fabric_worker_run(struct channel *control, const struct fabric_control_peer *main,
    const struct networkcmp_config *config, const struct fabric_worker_options *options)
{
	struct fabric_worker *worker;
	struct worker_client *client;
	struct kevent event, change;
	uint64_t id;
	int error, result;

	if (control == NULL || main == NULL || config == NULL || options == NULL ||
	    !config->fabric_enabled || main->generation == 0 || main->uniqueid == 0 || main->execgen == 0 ||
	    main->prison < 0 || options->complete == NULL || options->bootstrap == NULL ||
	    options->sessions.size != sizeof(options->sessions) || options->sessions.reserved != 0 ||
	    options->sessions.max_pending_requests == 0 ||
	    options->sessions.max_queued_messages == 0 ||
	    options->sessions.max_queued_bytes == 0 || options->sessions.max_queued_fds == 0 ||
	    fabric_dispatch_validate_operations(options->operations) != 0)
		worker_exit(EINVAL);
	worker = calloc(1, sizeof(*worker));
	if (worker == NULL)
		worker_exit(ENOMEM);
	worker->control = control; worker->main = *main; worker->config = config;
	worker->options = *options; worker->operations = *options->operations;
	if (service_worker_enter_capability_mode(SERVICE_PROTECT_EXTERNAL |
	    SERVICE_PROTECT_NOFORK | SERVICE_PROTECT_NOEXEC) == -1)
		worker_exit(errno);
	worker->kq = kqueuex(KQUEUE_CLOEXEC);
	if (worker->kq == -1 || service_harden_fd(worker->kq, 0) == -1)
		worker_exit(errno);
	error = fabric_sessions_create(&worker->sessions);
	if (error != 0)
		worker_exit(error);
	error = fabric_pool_create(options->threads, options->jobs, options->keys, &worker->pool);
	if (error != 0)
		worker_exit(error);
	if (channel_set_event_handler(control, handoff_event, worker) == -1 ||
	    channel_set_request_handler(control, unexpected_request, worker) == -1)
		worker_exit(errno);
	worker->control_writing = channel_wants_write(control) != 0;
	error = watch_add(worker, channel_fd(control), 0, worker->control_writing);
	if (error != 0)
		worker_exit(error);
	EV_SET(&change, fabric_pool_fd(worker->pool), EVFILT_READ,
	    EV_ADD | EV_ENABLE, 0, 0, NULL);
	if (kevent(worker->kq, &change, 1, NULL, 0, NULL) == -1)
		worker_exit(errno);
	error = options->bootstrap(options->state, worker, control, worker->pool);
	if (error != 0)
		worker_exit(error);
	for (;;) {
		if (worker->error != 0)
			worker_exit(worker->error);
		error = report_progress(worker);
		if (error == 0)
			error = update_watches(worker);
		if (error != 0)
			worker_exit(error);
		result = kevent(worker->kq, NULL, 0, &event, 1, NULL);
		if (result == -1 && errno == EINTR)
			continue;
		if (result == -1)
			worker_exit(errno);
		if (result == 0)
			continue;
		id = (uint64_t)(uintptr_t)event.udata;
		if (id != 0) {
			client = client_find(worker, id);
			if (client == NULL || client->context.session == NULL)
				continue;
			error = (event.flags & EV_ERROR) != 0 ?
			    (event.data != 0 ? (int)event.data : EIO) :
			    fidl_bsd_connection_dispatch(fabric_session_connection(client->context.session));
			if (error != 0)
				fabric_session_disconnect(client->context.session, error);
		} else if ((event.flags & (EV_ERROR | EV_EOF)) != 0) {
			worker_exit(EPIPE);
		} else if ((int)event.ident == channel_fd(control)) {
			if (channel_dispatch(control) == -1 || channel_flush(control) == -1)
				worker_exit(errno);
		} else if ((int)event.ident == fabric_pool_fd(worker->pool)) {
			error = complete_jobs(worker);
			if (error != 0)
				worker_exit(error);
		} else {
			worker_exit(EPROTO);
		}
	}
}
