/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

#include <sys/types.h>

#include <stdbool.h>
#include <string.h>

#include "manifest_compare.h"

bool
switchboard_manifest_equal(const struct svc_manifest *a,
    const struct svc_manifest *b)
{
	unsigned i;

	if (strcmp(a->label, b->label) != 0 ||
	    strcmp(a->program, b->program) != 0 ||
	    strcmp(a->user, b->user) != 0 ||
	    strcmp(a->group, b->group) != 0 ||
	    a->narguments != b->narguments ||
	    a->nenvironment != b->nenvironment ||
	    a->restart != b->restart ||
	    a->management != b->management ||
	    a->stop_timeout != b->stop_timeout ||
	    a->max_failures != b->max_failures ||
	    a->throttle_interval != b->throttle_interval ||
	    a->band != b->band ||
	    a->umask_val != b->umask_val ||
	    a->nice_set != b->nice_set ||
	    a->nice_val != b->nice_val ||
	    memcmp(&a->limits, &b->limits, sizeof(a->limits)) != 0 ||
	    memcmp(&a->soft, &b->soft, sizeof(a->soft)) != 0 ||
	    a->watchdog_interval != b->watchdog_interval ||
	    a->nprovides != b->nprovides ||
	    a->cap_system != b->cap_system ||
	    a->n_sysctl_isolate != b->n_sysctl_isolate ||
	    a->protect_flags != b->protect_flags ||
	    a->ambient != b->ambient ||
	    a->unix_protocol != b->unix_protocol ||
	    a->exec_application != b->exec_application ||
	    a->timer_interval_sec != b->timer_interval_sec ||
	    strcmp(a->activation_path, b->activation_path) != 0 ||
	    strcmp(a->queue_directory, b->queue_directory) != 0 ||
	    a->activation_on_mount != b->activation_on_mount ||
	    a->has_calendar != b->has_calendar ||
	    a->calendar_persistent != b->calendar_persistent ||
	    (a->has_calendar &&
	    memcmp(&a->calendar, &b->calendar, sizeof(a->calendar)) != 0) ||
	    a->nactivation_sockets != b->nactivation_sockets ||
	    a->nanointments != b->nanointments ||
	    a->nlaunch_responsible != b->nlaunch_responsible ||
	    a->roles != b->roles)
		return (false);
	/*
	 * Compare every activation source, not just the timer and path: a change
	 * to a socket listener, queue directory, mount watch, or calendar must be
	 * detected on reload, or the change is silently dropped (the unit keeps its
	 * old activation).  Socket entries mix scalars, a binary address, and path
	 * strings, so compare field by field rather than memcmp (trailing bytes).
	 */
	for (i = 0; i < a->nactivation_sockets; i++) {
		const struct svc_activation_socket *sa = &a->activation_sockets[i];
		const struct svc_activation_socket *sb = &b->activation_sockets[i];

		if (strcmp(sa->name, sb->name) != 0 ||
		    sa->domain != sb->domain || sa->socktype != sb->socktype ||
		    sa->port != sb->port || sa->backlog != sb->backlog ||
		    memcmp(sa->addr, sb->addr, sizeof(sa->addr)) != 0 ||
		    strcmp(sa->unixpath, sb->unixpath) != 0 ||
		    sa->path_mode != sb->path_mode ||
		    strcmp(sa->path_owner, sb->path_owner) != 0 ||
		    strcmp(sa->path_group, sb->path_group) != 0)
			return (false);
	}
	for (i = 0; i < a->narguments; i++)
		if (strcmp(a->arguments[i], b->arguments[i]) != 0)
			return (false);
	for (i = 0; i < a->nenvironment; i++)
		if (strcmp(a->environment[i], b->environment[i]) != 0)
			return (false);
	/* Compare only populated entries; unused trailing bytes are irrelevant. */
	for (i = 0; i < a->nprovides; i++) {
		unsigned j;

		if (strcmp(a->provides[i], b->provides[i]) != 0 ||
		    a->nrequires[i] != b->nrequires[i])
			return (false);
		/*
		 * A changed per-endpoint attribute requirement must be detected
		 * on reload: it is reach policy (docs/book/src/plane/attributes.md),
		 * and a silently retained old value would keep gating (or not
		 * gating) the endpoint the way the previous policy file said.
		 */
		for (j = 0; j < a->nrequires[i]; j++)
			if (strcmp(a->requires[i][j], b->requires[i][j]) != 0)
				return (false);
	}
	for (i = 0; i < a->nanointments; i++)
		if (strcmp(a->anointments[i], b->anointments[i]) != 0)
			return (false);
	for (i = 0; i < a->nlaunch_responsible; i++)
		if (strcmp(a->launch_responsible[i],
		    b->launch_responsible[i]) != 0)
			return (false);
	/*
	 * Per-OID sysctl isolation set (Phase 2): a changed isolate list must be
	 * detected on reload so the provider is restarted with the new scoped
	 * SYSCTL token, or the change is silently dropped.
	 */
	for (i = 0; i < a->n_sysctl_isolate; i++)
		if (strcmp(a->sysctl_isolate[i], b->sysctl_isolate[i]) != 0)
			return (false);
	return (true);
}
