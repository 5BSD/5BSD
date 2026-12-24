/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <sys/types.h>
#include <sys/channel.h>
#include <sys/procdesc.h>
#include <sys/wait.h>
#include <bsm/libbsm.h>
#include <errno.h>
#include <signal.h>
#include <string.h>
#include <unistd.h>
#include <channel.h>
#include <libservice.h>
#include "fabric_spawn.h"

/* 5BSD close removes the fd table entry even when final file close errors. */
static int
close_owned(int *fd)
{
	int old;

	if (*fd < 0)
		return (0);
	old = *fd;
	*fd = -1;
	return (close(old) == -1 ? errno : 0);
}

int
fabric_spawn_start(const struct fabric_control_peer *main,
    const struct channel_options *options, fabric_spawn_entry *entry,
    void *context, struct fabric_spawned *out)
{
	struct channel *control;
	audit_token_t token;
	int ends[2], error, cleanup;
	pid_t pid;

	if (out == NULL)
		return (EINVAL);
	*out = (struct fabric_spawned){ .pd = -1, .control_fd = -1 };
	if (main == NULL || main->generation == 0 || main->uniqueid == 0 ||
	    main->execgen == 0 || main->prison < 0 || options == NULL ||
	    options->size != sizeof(*options) || entry == NULL ||
	    (options->role != CHANNEL_ROLE_CLIENT && options->role != CHANNEL_ROLE_PROVIDER) ||
	    options->max_pending_requests == 0 || options->max_queued_messages == 0 ||
	    options->max_queued_bytes == 0 || options->max_queued_fds == 0)
		return (EINVAL);
	if (!service_worker_protect_available())
		return (ENOTSUP);
	/* Only the child's raw endpoint intentionally crosses this fork. Both
	 * branches close the other endpoint before making any application calls.
	 */
	if (chan_pair(ends, CHAN_CLOEXEC, -1) == -1)
		return (errno);
	/* Private children die when their last supervising file reference closes.
	 * A transferred/queued descriptor and the spawner watch duplicate retain
	 * that reference; PD_DAEMON would orphan an unpublished child on death.
	 */
	pid = pdfork(&out->pd, PD_CLOEXEC | PD_NOWAITPID);
	if (pid == -1) {
		error = errno;
		out->pd = -1;
		cleanup = close_owned(&ends[0]);
		if (cleanup != 0)
			error = cleanup;
		cleanup = close_owned(&ends[1]);
		return (cleanup != 0 ? cleanup : error);
	}
	if (pid == 0) {
		if (close_owned(&ends[0]) != 0)
			_exit(1);
		if (channel_create(ends[1], options, &control) == -1)
			_exit(1);
		/* channel_create consumed ends[1] and locked private inheritance. */
		entry(control, main, context);
		_exit(1);
	}
	/* Publish ownership immediately: every subsequent failure has a child. */
	out->control_fd = ends[0];
	error = close_owned(&ends[1]);
	if (error != 0)
		return (error);
	if (service_harden_fd(out->pd, SERVICE_HARDEN_XFER_ONCE) == -1 ||
	    service_harden_fd(out->control_fd, SERVICE_HARDEN_XFER_ONCE) == -1)
		return (errno);
	if (audit_token_get(out->pd, 0, 0, &token) == -1)
		return (errno);
	out->peer = (struct fabric_control_peer){ .generation = main->generation,
	    .uniqueid = audit_token_to_uniqueid(token),
	    .execgen = audit_token_to_execgen(token), .prison = audit_token_to_jid(token) };
	if (out->peer.uniqueid == 0 || out->peer.execgen == 0 || out->peer.prison < 0)
		return (EPROTO);
	return (0);
}

int
fabric_spawn_stop(struct fabric_spawned *child)
{
	int error, result, status;

	if (child == NULL)
		return (EINVAL);
	if (child->pd >= 0) {
		if (pdkill(child->pd, SIGKILL) == -1 && errno != ESRCH)
			return (errno);
		do {
			result = pdwait(child->pd, &status, WEXITED, NULL, NULL);
		} while (result == -1 && errno == EINTR);
		if (result == -1)
			return (errno);
	}
	error = close_owned(&child->control_fd);
	result = close_owned(&child->pd);
	memset(&child->peer, 0, sizeof(child->peer));
	return (error != 0 ? error : result);
}
