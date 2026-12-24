/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <sys/types.h>
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/procdesc.h>
#include <sys/wait.h>
#include <bsm/libbsm.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <libservice.h>
#include "fabric_spawner.h"

#define SPAWNER_MAGIC UINT32_C(0x4653504e)
#define SPAWNER_VERSION 1
#define SPAWNER_START 1
#define SPAWNER_STARTED 2
struct spawn_packet {
	uint32_t magic;
	uint16_t version, operation;
	uint64_t generation, worker_generation;
	int32_t error;
	uint32_t reserved;
};
_Static_assert(sizeof(struct spawn_packet) == 32, "spawner packet");

struct spawner {
	struct channel *control;
	struct fabric_control_peer main;
	struct channel_options worker_options;
	fabric_spawn_entry *entry;
	void *context;
	struct fabric_spawned child;
	uint64_t last_generation, pending_generation;
	int kq, watch_pd, error, launch_error;
	bool writing;
};

struct channel_options
fabric_spawner_channel_options(enum channel_role role)
{
	/* One launch reply owns exactly one procdesc and one channel endpoint. */
	return ((struct channel_options){ .size = sizeof(struct channel_options),
	    .role = role, .max_pending_requests = 1, .max_queued_messages = 1,
	    .max_queued_bytes = sizeof(struct spawn_packet), .max_queued_fds = 2 });
}

static int
packet_receive(const struct fabric_control_peer *peer,
    const struct channel_message *message, uint16_t operation,
    struct spawn_packet *packet)
{
	audit_token_t token;
	const void *data;

	if (peer == NULL || message == NULL || peer->generation == 0 ||
	    peer->uniqueid == 0 || peer->execgen == 0 || peer->prison < 0)
		return (EINVAL);
	if (channel_message_audit_token(message, &token) == -1 ||
	    audit_token_to_uniqueid(token) != peer->uniqueid ||
	    audit_token_to_execgen(token) != peer->execgen ||
	    audit_token_to_jid(token) != peer->prison)
		return (EPERM);
	if (channel_message_kind(message) != CHANNEL_MESSAGE_EVENT ||
	    channel_message_length(message) != sizeof(*packet))
		return (EPROTO);
	data = channel_message_data(message);
	if (data == NULL)
		return (EPROTO);
	memcpy(packet, data, sizeof(*packet));
	if (packet->magic != SPAWNER_MAGIC || packet->version != SPAWNER_VERSION ||
	    packet->operation != operation || packet->generation != peer->generation ||
	    packet->worker_generation == 0 || packet->reserved != 0 ||
	    packet->error < 0 || packet->error > ELAST)
		return (EPROTO);
	return (0);
}

static struct spawn_packet
packet_make(uint16_t operation, uint64_t generation, uint64_t worker, int error)
{
	return ((struct spawn_packet){ SPAWNER_MAGIC, SPAWNER_VERSION,
	    operation, generation, worker, error, 0 });
}

int
fabric_spawner_send_start(struct channel *channel, uint64_t generation,
    uint64_t worker_generation)
{
	struct spawn_packet packet = packet_make(SPAWNER_START, generation,
	    worker_generation, 0);
	struct channel_outgoing out = CHANNEL_OUTGOING_INITIALIZER(&packet, sizeof(packet));

	if (channel == NULL || generation == 0 || worker_generation == 0)
		return (EINVAL);
	return (channel_send_event(channel, &out) == -1 ? errno : 0);
}

int
fabric_spawner_receive_started(const struct fabric_control_peer *peer,
    uint64_t worker_generation, struct channel_message *message,
    int *launch_error, struct fabric_spawned *child)
{
	struct spawn_packet packet;
	struct channel_fd_info info;
	audit_token_t token;
	int error;

	if (child == NULL || launch_error == NULL || worker_generation == 0)
		return (EINVAL);
	*child = (struct fabric_spawned){ .pd = -1, .control_fd = -1 };
	error = packet_receive(peer, message, SPAWNER_STARTED, &packet);
	if (error != 0)
		return (error);
	if (packet.worker_generation != worker_generation ||
	    channel_message_fd_count(message) != (packet.error == 0 ? 2u : 0u))
		return (EPROTO);
	if (packet.error != 0) {
		*launch_error = packet.error;
		return (0);
	}
	for (unsigned i = 0; i < 2; i++) {
		if (channel_message_fd_info(message, i, &info) == -1)
			return (errno);
		if (info.type != (i == 0 ? CHANNEL_FD_TYPE_OTHER : CHANNEL_FD_TYPE_CHANNEL))
			return (EPROTO);
	}
	/* Take both handles before reading identity: a child may already have
	 * exited. Main must retain its procdesc to confirm exit, discard queued
	 * handoffs and recover, rather than treating that race as a unit failure.
	 */
	child->pd = channel_message_take_fd(message, 0);
	if (child->pd < 0)
		return (errno);
	child->control_fd = channel_message_take_fd(message, 1);
	if (child->control_fd < 0)
		return (errno);
	/* The descriptor, not TYPE_OTHER or packet contents, proves identity. */
	if (audit_token_get(child->pd, 0, 0, &token) == -1)
		return (errno);
	if (audit_token_to_uniqueid(token) == 0 || audit_token_to_execgen(token) == 0 ||
	    audit_token_to_jid(token) < 0)
		return (EPROTO);
	child->peer = (struct fabric_control_peer){ worker_generation,
	    audit_token_to_uniqueid(token), audit_token_to_execgen(token),
	    audit_token_to_jid(token) };
	*launch_error = 0;
	return (0);
}

static int
report_started(struct spawner *spawner)
{
	struct spawn_packet packet;
	struct channel_outgoing out;
	const struct channel_fd_spec specs[2] = {
	    { .type = CHANNEL_FD_TYPE_ANY, .flags = CHANNEL_FD_LOCK_INHERIT },
	    { .type = CHANNEL_FD_TYPE_CHANNEL, .flags = CHANNEL_FD_LOCK_INHERIT } };
	int fds[2];

	if (spawner->pending_generation == 0)
		return (0);
	packet = packet_make(SPAWNER_STARTED, spawner->main.generation,
	    spawner->pending_generation, spawner->launch_error);
	out = (struct channel_outgoing)CHANNEL_OUTGOING_INITIALIZER(&packet, sizeof(packet));
	if (spawner->launch_error == 0) {
		fds[0] = spawner->child.pd;
		fds[1] = spawner->child.control_fd;
		out.fds = fds;
		out.nfds = 2;
		out.fd_specs = specs;
		out.flags = CHANNEL_SEND_MOVE;
	}
	if (channel_send_event(spawner->control, &out) == -1) {
		/* Retained queue supplies a writable event; otherwise fail closed. */
		if ((errno == EAGAIN || errno == ENOBUFS) &&
		    channel_wants_write(spawner->control))
			return (0);
		return (errno);
	}
	if (spawner->launch_error == 0) {
		spawner->child.pd = -1;
		spawner->child.control_fd = -1;
	}
	spawner->pending_generation = 0;
	return (0);
}

/* Nonblocking check also resolves START vs procdesc event delivery order. */
static int
retire_exited(struct spawner *spawner)
{
	int result, status, pd;

	if (spawner->watch_pd < 0)
		return (0);
	do {
		result = pdwait(spawner->watch_pd, &status, WEXITED | WNOHANG, NULL, NULL);
	} while (result == -1 && errno == EINTR);
	if (result == -1)
		return (errno == EWOULDBLOCK ? EBUSY : errno);
	pd = spawner->watch_pd;
	spawner->watch_pd = -1;
	/* Closing the watched descriptor removes its kqueue registration. */
	return (close(pd) == -1 ? errno : 0);
}

static void
start_event(struct channel *channel, struct channel_message *message, void *arg)
{
	struct spawner *spawner = arg;
	struct fabric_control_peer main;
	struct spawn_packet packet;
	struct kevent change;
	int error;

	if (spawner->error != 0)
		goto done;
	if (channel != spawner->control || spawner->pending_generation != 0) {
		spawner->error = EPROTO;
		goto done;
	}
	error = packet_receive(&spawner->main, message, SPAWNER_START, &packet);
	if (error != 0) {
		spawner->error = error;
		goto done;
	}
	if (packet.error != 0 || channel_message_fd_count(message) != 0 ||
	    packet.worker_generation <= spawner->last_generation) {
		spawner->error = EPROTO;
		goto done;
	}
	spawner->last_generation = packet.worker_generation;
	spawner->pending_generation = packet.worker_generation;
	error = retire_exited(spawner);
	if (error != 0) {
		if (error == EBUSY)
			spawner->launch_error = error;
		else
			spawner->error = error;
		goto done;
	}
	main = spawner->main;
	main.generation = packet.worker_generation;
	spawner->launch_error = fabric_spawn_start(&main, &spawner->worker_options,
	    spawner->entry, spawner->context, &spawner->child);
	if (spawner->launch_error != 0) {
		/* Post-fork setup failure is terminal: keep child for exit cleanup. */
		if (spawner->child.pd >= 0)
			spawner->error = spawner->launch_error;
		goto done;
	}
	/* Keep independent supervision after moving the returned handles. */
	spawner->watch_pd = fcntl(spawner->child.pd, F_DUPFD_CLOEXEC, 0);
	if (spawner->watch_pd < 0 || service_harden_fd(spawner->watch_pd, 0) == -1) {
		spawner->error = errno;
		goto done;
	}
	EV_SET(&change, spawner->watch_pd, EVFILT_PROCDESC,
	    EV_ADD | EV_ENABLE, NOTE_EXIT, 0, NULL);
	if (kevent(spawner->kq, &change, 1, NULL, 0, NULL) == -1)
		spawner->error = errno;
done:
	channel_message_free(message);
}

static void
unexpected_request(struct channel *channel __unused,
    struct channel_message *message, void *arg)
{
	((struct spawner *)arg)->error = EPROTO;
	channel_message_free(message);
}

static _Noreturn void
spawner_exit(struct spawner *spawner, int error)
{
	struct fabric_spawned watched = { .pd = spawner->watch_pd, .control_fd = -1 };
	int cleanup;

	/* Child cleanup happens in this dedicated process, never main's loop. */
	cleanup = fabric_spawn_stop(&watched);
	if (cleanup == 0)
		cleanup = fabric_spawn_stop(&spawner->child);
	(void)dprintf(STDERR_FILENO, "BSDNetwork Fabric spawner: %s; cleanup: %s\n",
	    strerror(error != 0 ? error : EIO), strerror(cleanup));
	_exit(1);
}

_Noreturn void
fabric_spawner_run(struct channel *control, const struct fabric_control_peer *main,
    const struct channel_options *worker, fabric_spawn_entry *entry, void *context)
{
	struct spawner spawner = { .control = control, .entry = entry,
	    .context = context, .child = { .pd = -1, .control_fd = -1 },
	    .watch_pd = -1, .kq = -1 };
	struct kevent changes[2], event;
	bool writing;
	int error, result;

	if (control == NULL || main == NULL || worker == NULL || entry == NULL ||
	    main->generation == 0 || main->uniqueid == 0 || main->execgen == 0 || main->prison < 0)
		spawner_exit(&spawner, EINVAL);
	spawner.main = *main;
	spawner.worker_options = *worker;
	/* atfork has dropped libservice routing, retaining the protection handle.
	 * The final worker's enter helper would close that handle: do not use it
	 * here, because replacements must inherit it to apply NOFORK themselves.
	 */
	if (service_worker_protect(SERVICE_PROTECT_EXTERNAL | SERVICE_PROTECT_NOEXEC) == -1 ||
	    cap_enter() == -1)
		spawner_exit(&spawner, errno);
	spawner.kq = kqueuex(KQUEUE_CLOEXEC);
	if (spawner.kq < 0 || service_harden_fd(spawner.kq, 0) == -1 ||
	    channel_set_event_handler(control, start_event, &spawner) == -1 ||
	    channel_set_request_handler(control, unexpected_request, &spawner) == -1)
		spawner_exit(&spawner, errno);
	EV_SET(&changes[0], channel_fd(control), EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, NULL);
	EV_SET(&changes[1], channel_fd(control), EVFILT_WRITE, EV_ADD | EV_DISABLE, 0, 0, NULL);
	if (kevent(spawner.kq, changes, 2, NULL, 0, NULL) == -1)
		spawner_exit(&spawner, errno);
	for (;;) {
		if (spawner.error != 0)
			spawner_exit(&spawner, spawner.error);
		error = report_started(&spawner);
		if (error != 0)
			spawner_exit(&spawner, error);
		writing = channel_wants_write(control) != 0;
		if (writing != spawner.writing) {
			EV_SET(&changes[0], channel_fd(control), EVFILT_WRITE,
			    writing ? EV_ENABLE : EV_DISABLE, 0, 0, NULL);
			if (kevent(spawner.kq, changes, 1, NULL, 0, NULL) == -1)
				spawner_exit(&spawner, errno);
			spawner.writing = writing;
		}
		result = kevent(spawner.kq, NULL, 0, &event, 1, NULL);
		if (result == -1 && errno == EINTR)
			continue;
		if (result == -1)
			spawner_exit(&spawner, errno);
		if (result == 0)
			continue;
		if ((event.flags & EV_ERROR) != 0)
			spawner_exit(&spawner, event.data != 0 ? (int)event.data : EIO);
		if (event.filter == EVFILT_PROCDESC && (int)event.ident == spawner.watch_pd) {
			error = retire_exited(&spawner);
			if (error != 0)
				spawner_exit(&spawner, error);
		} else if ((int)event.ident == channel_fd(control)) {
			if ((event.flags & EV_EOF) != 0 || channel_dispatch(control) == -1 ||
			    channel_flush(control) == -1)
				spawner_exit(&spawner, EPIPE);
		} else {
			spawner_exit(&spawner, EPROTO);
		}
	}
}
