/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <sys/types.h>
#include <sys/event.h>
#include <sys/procdesc.h>
#include <sys/wait.h>
#include <bsm/libbsm.h>
#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdlib.h>
#include <unistd.h>
#include <libservice.h>
#include "config.h"
#include "fabric_supervisor.h"

enum supervisor_phase { LAUNCHING, BOOTSTRAP, READY, STOPPING };
enum supervisor_watch { SPAWNER_PD, SPAWNER_CHANNEL, WORKER_PD, WORKER_CHANNEL, NWATCHES };
struct fabric_supervisor {
	int kq, error;
	unsigned tags[NWATCHES];
	struct fabric_spawned spawner, worker;
	struct channel *spawner_control, *worker_control;
	struct channel_options worker_options;
	struct fabric_handoffs *handoffs;
	const struct networkcmp_config *config;
	struct network_session_budget *budget;
	struct fabric_supervisor_callbacks callbacks;
	void *context;
	uint64_t generation, ready_watermark;
	enum supervisor_phase phase;
	bool spawner_writing, worker_writing;
};
struct spawner_bootstrap {
	struct channel_options options;
	fabric_spawn_entry *entry;
	void *context;
};

static void
spawner_entry(struct channel *control, const struct fabric_control_peer *main, void *arg)
{
	struct spawner_bootstrap *bootstrap = arg;

	fabric_spawner_run(control, main, &bootstrap->options,
	    bootstrap->entry, bootstrap->context);
}

static int
watch(struct fabric_supervisor *s, enum supervisor_watch tag, int fd, bool process)
{
	struct kevent changes[2];

	EV_SET(&changes[0], fd, process ? EVFILT_PROCDESC : EVFILT_READ,
	    EV_ADD | EV_ENABLE, process ? NOTE_EXIT : 0, 0, &s->tags[tag]);
	if (!process)
		EV_SET(&changes[1], fd, EVFILT_WRITE, EV_ADD | EV_DISABLE,
		    0, 0, &s->tags[tag]);
	return (kevent(s->kq, changes, process ? 1 : 2, NULL, 0, NULL) == -1 ? errno : 0);
}

static int
sync_channel(struct fabric_supervisor *s, struct channel *channel,
    enum supervisor_watch tag, bool *previous)
{
	struct kevent change;
	bool writing;

	if (channel == NULL)
		return (0);
	writing = channel_wants_write(channel) != 0;
	if (writing == *previous)
		return (0);
	EV_SET(&change, channel_fd(channel), EVFILT_WRITE,
	    writing ? EV_ENABLE : EV_DISABLE, 0, 0, &s->tags[tag]);
	if (kevent(s->kq, &change, 1, NULL, 0, NULL) == -1)
		return (errno);
	*previous = writing;
	return (0);
}

int
fabric_supervisor_sync(struct fabric_supervisor *s)
{
	int error;

	if (s == NULL)
		return (EINVAL);
	if (s->error != 0)
		return (s->error);
	error = 0;
	if (s->callbacks.progress != NULL && s->worker_control != NULL &&
	    (s->phase == BOOTSTRAP || s->phase == READY)) {
		error = s->callbacks.progress(s->context, s);
		if ((error == EAGAIN || error == ENOBUFS) &&
		    channel_wants_write(s->worker_control) != 0)
			error = 0;
	}
	if (error == 0)
		error = sync_channel(s, s->spawner_control, SPAWNER_CHANNEL, &s->spawner_writing);
	if (error == 0 && s->phase != STOPPING)
		error = sync_channel(s, s->worker_control, WORKER_CHANNEL, &s->worker_writing);
	if (error != 0)
		s->error = error;
	return (error);
}

static int
launch(struct fabric_supervisor *s)
{
	int error;

	if (s->generation == UINT64_MAX)
		return (EOVERFLOW);
	s->generation++;
	s->phase = LAUNCHING;
	error = fabric_spawner_send_start(s->spawner_control,
	    s->spawner.peer.generation, s->generation);
	return (error);
}

static void
unexpected_request(struct channel *channel __unused,
    struct channel_message *message, void *arg)
{
	((struct fabric_supervisor *)arg)->error = EPROTO;
	channel_message_free(message);
}

static void
worker_message(struct channel *channel, struct channel_message *message, void *arg)
{
	struct fabric_supervisor *s = arg;
	uint64_t watermark;
	int error;

	if (s->error != 0 || s->phase == STOPPING)
		goto done;
	if (channel != s->worker_control ||
	    (s->phase != BOOTSTRAP && s->phase != READY)) {
		s->error = EPROTO;
		goto done;
	}
	error = fabric_control_receive_ready(&s->worker.peer, message, &watermark);
	if (error == 0) {
		if (s->phase != BOOTSTRAP) {
			s->error = EPROTO;
			goto done;
		}
		s->ready_watermark = watermark;
		s->phase = READY;
	} else if (error == ENOMSG) {
		/* receive_ready authenticated the original peer before routing. */
		s->error = s->callbacks.message(s->context, s, message);
	} else {
		s->error = error;
	}
done:
	channel_message_free(message);
}

static void
spawner_message(struct channel *channel, struct channel_message *message, void *arg)
{
	struct fabric_supervisor *s = arg;
	int error, refused;

	if (s->error != 0)
		goto done;
	if (channel != s->spawner_control || s->phase != LAUNCHING || s->worker.pd >= 0) {
		s->error = EPROTO;
		goto done;
	}
	error = fabric_spawner_receive_started(&s->spawner.peer, s->generation,
	    message, &refused, &s->worker);
	if (error == ESRCH && s->worker.pd >= 0) {
		/* Exit raced launch identity capture. No session has been handed off;
		 * retain ownership and observe the actual pd exit before replacement.
		 */
		s->phase = STOPPING;
		s->error = watch(s, WORKER_PD, s->worker.pd, true);
		goto done;
	}
	if (error != 0 || refused != 0) {
		s->error = error != 0 ? error : refused;
		goto done;
	}
	if (service_harden_fd(s->worker.pd, 0) == -1 ||
	    service_harden_fd(s->worker.control_fd, 0) == -1) {
		s->error = errno;
		goto done;
	}
	s->error = watch(s, WORKER_PD, s->worker.pd, true);
	if (s->error != 0)
		goto done;
	if (channel_create(s->worker.control_fd, &s->worker_options, &s->worker_control) == -1) {
		s->error = errno;
		goto done;
	}
	s->worker.control_fd = -1;
	s->error = fabric_handoffs_create(s->budget, s->config, s->worker_control,
	    &s->worker.peer, &s->handoffs);
	if (s->error != 0)
		goto done;
	if (channel_set_event_handler(s->worker_control, worker_message, s) == -1 ||
	    channel_set_request_handler(s->worker_control, unexpected_request, s) == -1) {
		s->error = errno;
		goto done;
	}
	s->error = watch(s, WORKER_CHANNEL, channel_fd(s->worker_control), false);
	if (s->error != 0)
		goto done;
	s->phase = BOOTSTRAP;
	s->error = s->callbacks.started(s->context, s, s->worker_control, &s->worker.peer);
done:
	channel_message_free(message);
}

int
fabric_supervisor_create(int kq, const struct networkcmp_config *config,
    struct network_session_budget *budget, const struct channel_options *worker_options,
    fabric_spawn_entry *entry, void *worker_context,
    const struct fabric_supervisor_callbacks *callbacks, void *context,
    struct fabric_supervisor **out)
{
	struct fabric_supervisor *s;
	struct spawner_bootstrap bootstrap;
	struct channel_options options;
	struct fabric_control_peer main;
	audit_token_t token;
	int error;

	if (out == NULL)
		return (EINVAL);
	*out = NULL;
	if (kq < 0 || config == NULL || !config->fabric_enabled || budget == NULL ||
	    worker_options == NULL || worker_options->size != sizeof(*worker_options) ||
	    worker_options->role != CHANNEL_ROLE_PROVIDER ||
	    worker_options->max_pending_requests == 0 || worker_options->max_queued_messages == 0 ||
	    worker_options->max_queued_bytes == 0 || worker_options->max_queued_fds == 0 ||
	    entry == NULL || callbacks == NULL ||
	    callbacks->started == NULL || callbacks->message == NULL || callbacks->exited == NULL)
		return (EINVAL);
	if (audit_token_get(-1, 0, 0, &token) == -1)
		return (errno);
	main = (struct fabric_control_peer){1, audit_token_to_uniqueid(token),
	    audit_token_to_execgen(token), audit_token_to_jid(token)};
	s = calloc(1, sizeof(*s));
	if (s == NULL)
		return (ENOMEM);
	*out = s;
	s->kq = kq;
	s->config = config;
	s->budget = budget;
	s->callbacks = *callbacks;
	s->context = context;
	s->worker_options = *worker_options;
	s->worker_options.role = CHANNEL_ROLE_CLIENT;
	s->worker.pd = s->worker.control_fd = -1;
	s->spawner.pd = s->spawner.control_fd = -1;
	bootstrap = (struct spawner_bootstrap){*worker_options, entry, worker_context};
	options = fabric_spawner_channel_options(CHANNEL_ROLE_PROVIDER);
	error = fabric_spawn_start(&main, &options, spawner_entry, &bootstrap, &s->spawner);
	if (error != 0)
		return (s->error = error);
	/* These bootstrap handles stay in main; only the spawner's worker
	 * results need the spawn primitive's one-transfer allowance.
	 */
	if (service_harden_fd(s->spawner.pd, 0) == -1 ||
	    service_harden_fd(s->spawner.control_fd, 0) == -1)
		return (s->error = errno);
	options.role = CHANNEL_ROLE_CLIENT;
	if (channel_create(s->spawner.control_fd, &options, &s->spawner_control) == -1)
		return (s->error = errno);
	s->spawner.control_fd = -1;
	if (channel_set_event_handler(s->spawner_control, spawner_message, s) == -1 ||
	    channel_set_request_handler(s->spawner_control, unexpected_request, s) == -1)
		return (s->error = errno);
	error = watch(s, SPAWNER_PD, s->spawner.pd, true);
	if (error == 0)
		error = watch(s, SPAWNER_CHANNEL, channel_fd(s->spawner_control), false);
	if (error == 0)
		error = launch(s);
	if (error != 0)
		return (s->error = error);
	return (fabric_supervisor_sync(s));
}

uint64_t
fabric_supervisor_ready_watermark(const struct fabric_supervisor *s)
{
	return (s != NULL && s->error == 0 && s->phase == READY ? s->ready_watermark : 0);
}

struct fabric_handoffs *
fabric_supervisor_handoffs(struct fabric_supervisor *s)
{
	return (s != NULL && s->error == 0 && s->phase == READY ? s->handoffs : NULL);
}

/* Exit MUST be proven before calling; no normal work between channel teardown
 * and releasing this worker's reservations. Keeper state is not owned here.
 */
static int
retire_worker(struct fabric_supervisor *s)
{
	int error, fd;

	if (s->worker_control != NULL) {
		channel_destroy(s->worker_control);
		s->worker_control = NULL;
	}
	if (s->handoffs != NULL) {
		error = fabric_handoffs_worker_exited(s->handoffs);
		if (error != 0)
			return (error);
		error = fabric_handoffs_destroy(s->handoffs);
		if (error != 0)
			return (error);
		s->handoffs = NULL;
	}
	fd = s->worker.control_fd;
	s->worker.control_fd = -1;
	if (fd >= 0 && close(fd) == -1)
		return (errno);
	fd = s->worker.pd;
	s->worker.pd = -1;
	if (fd >= 0 && close(fd) == -1)
		return (errno);
	s->worker_writing = false;
	s->ready_watermark = 0;
	return (0);
}

static int
stop_worker(struct fabric_supervisor *s)
{
	struct kevent changes[2];

	s->phase = STOPPING;
	if (pdkill(s->worker.pd, SIGKILL) == -1 && errno != ESRCH)
		return (errno);
	/* Keep queued descriptors and reservations until observed exit, but stop
	 * dispatch on the broken channel so EOF cannot spin the main loop.
	 */
	if (s->worker_control == NULL)
		return (0);
	EV_SET(&changes[0], channel_fd(s->worker_control), EVFILT_READ, EV_DISABLE,
	    0, 0, &s->tags[WORKER_CHANNEL]);
	EV_SET(&changes[1], channel_fd(s->worker_control), EVFILT_WRITE, EV_DISABLE,
	    0, 0, &s->tags[WORKER_CHANNEL]);
	return (kevent(s->kq, changes, 2, NULL, 0, NULL) == -1 ? errno : 0);
}

int
fabric_supervisor_event(struct fabric_supervisor *s, const struct kevent *event,
    bool *handled)
{
	int tag, error = 0, result, status;

	if (s == NULL || event == NULL || handled == NULL)
		return (EINVAL);
	*handled = false;
	for (tag = 0; tag < NWATCHES; tag++)
		if (event->udata == &s->tags[tag])
			break;
	if (tag == NWATCHES)
		return (0);
	*handled = true;
	if (s->error != 0)
		return (s->error);
	if ((event->flags & EV_ERROR) != 0)
		return (s->error = event->data != 0 ? (int)event->data : EIO);
	switch (tag) {
	case SPAWNER_PD:
		error = EPIPE; /* Never restart the privileged spawner in this unit. */
		break;
	case WORKER_PD:
		if ((int)event->ident != s->worker.pd || event->filter != EVFILT_PROCDESC ||
		    (event->fflags & NOTE_EXIT) == 0) {
			error = EPROTO;
			break;
		}
		do {
			result = pdwait(s->worker.pd, &status, WEXITED | WNOHANG, NULL, NULL);
		} while (result == -1 && errno == EINTR);
		if (result == -1) {
			error = errno;
			break;
		}
		error = retire_worker(s);
		if (error == 0)
			error = s->callbacks.exited(s->context, s->generation, status);
		if (error == 0)
			error = launch(s);
		break;
	case SPAWNER_CHANNEL:
		if (s->spawner_control == NULL ||
		    (int)event->ident != channel_fd(s->spawner_control)) {
			error = EPROTO;
			break;
		}
		if ((event->flags & EV_EOF) != 0 || channel_dispatch(s->spawner_control) == -1)
			error = EPIPE;
		else if (s->error == 0 && channel_flush(s->spawner_control) == -1)
			error = EPIPE;
		break;
	case WORKER_CHANNEL:
		if (s->phase == STOPPING)
			break;
		if (s->worker_control == NULL || (int)event->ident != channel_fd(s->worker_control)) {
			error = EPROTO;
			break;
		}
		if ((event->flags & EV_EOF) != 0 || channel_dispatch(s->worker_control) == -1)
			error = stop_worker(s);
		else if (s->error == 0 && channel_flush(s->worker_control) == -1)
			error = stop_worker(s);
		break;
	}
	if (error != 0)
		s->error = error;
	return (fabric_supervisor_sync(s));
}

int
fabric_supervisor_destroy(struct fabric_supervisor *s)
{
	int error;

	if (s == NULL)
		return (0);
	/* Blocking teardown; ordinary dispatch must have stopped first. */
	error = fabric_spawn_stop(&s->worker);
	if (error != 0)
		return (error);
	error = retire_worker(s);
	if (error != 0)
		return (error);
	if (s->spawner_control != NULL) {
		channel_destroy(s->spawner_control);
		s->spawner_control = NULL;
	}
	error = fabric_spawn_stop(&s->spawner);
	if (error != 0)
		return (error);
	free(s);
	return (0);
}
