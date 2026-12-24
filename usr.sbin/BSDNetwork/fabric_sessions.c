/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <errno.h>
#include <stdlib.h>
#include <unistd.h>
#include "fabric_sessions.h"

struct fabric_session_record {
	uint64_t id;
	struct fabric_session *session;
};

struct fabric_sessions {
	uint64_t last_id;
	unsigned count;
	struct fabric_session_record records[NETWORKCMP_MAX_WORKERS];
};

int
fabric_sessions_create(struct fabric_sessions **out)
{
	if (out == NULL)
		return (EINVAL);
	*out = calloc(1, sizeof(**out));
	return (*out != NULL ? 0 : ENOMEM);
}

static int
reject_fd(int fd, int error)
{
	if (fd >= 0 && close(fd) == -1)
		return (errno);
	return (error);
}

int
fabric_sessions_adopt(struct fabric_sessions *table, uint64_t id, int fd,
    const struct networkcmp_config *config, const char *listener,
    const struct service_identity *identity, const struct fidl_bsd_options *options,
    const struct bsd_network_v1_NetworkFabric_server *operations, void *context,
    struct fabric_session **out)
{
	struct fabric_session_record *record = NULL;
	struct fabric_session *session;
	int error;

	if (out != NULL)
		*out = NULL;
	if (table == NULL || id == 0 || fd < 0 || out == NULL)
		return (reject_fd(fd, EINVAL));
	if (id <= table->last_id)
		return (reject_fd(fd, ESTALE));
	table->last_id = id;
	if (table->count == NETWORKCMP_MAX_WORKERS)
		return (reject_fd(fd, ENOSPC));
	for (unsigned i = 0; i < NETWORKCMP_MAX_WORKERS; i++) {
		if (table->records[i].id == 0) {
			record = &table->records[i];
			break;
		}
	}
	if (record == NULL)
		return (reject_fd(fd, ENOSPC));
	error = fabric_session_create(fd, config, listener, identity, options,
	    operations, context, &session);
	if (error != 0)
		return (error);
	record->id = id;
	record->session = session;
	table->count++;
	*out = session;
	return (0);
}

static struct fabric_session_record *
find_record(struct fabric_sessions *table, uint64_t id)
{
	if (table != NULL && id != 0) {
		for (unsigned i = 0; i < NETWORKCMP_MAX_WORKERS; i++) {
			if (table->records[i].id == id)
				return (&table->records[i]);
		}
	}
	return (NULL);
}

struct fabric_session *
fabric_sessions_get(struct fabric_sessions *table, uint64_t id)
{
	struct fabric_session_record *record = find_record(table, id);

	return (record != NULL ? record->session : NULL);
}

int
fabric_sessions_disconnect(struct fabric_sessions *table, uint64_t id, int error)
{
	struct fabric_session_record *record;

	if (table == NULL || id == 0)
		return (EINVAL);
	record = find_record(table, id);
	if (record == NULL)
		return (ENOENT);
	fabric_session_disconnect(record->session, error);
	return (0);
}

int
fabric_sessions_next_drained(struct fabric_sessions *table, uint64_t *id)
{
	struct fabric_session_record *record;
	int error;

	if (table == NULL || id == NULL)
		return (EINVAL);
	for (unsigned i = 0; i < NETWORKCMP_MAX_WORKERS; i++) {
		record = &table->records[i];
		if (record->id == 0)
			continue;
		if (record->session != NULL) {
			error = fidl_bsd_connection_error(
			    fabric_session_connection(record->session));
			if (error == 0)
				continue;
			fabric_session_disconnect(record->session, error);
			error = fabric_session_destroy(record->session);
			if (error == EBUSY)
				continue;
			if (error != 0)
				return (error);
			record->session = NULL;
		}
		*id = record->id;
		return (0);
	}
	return (EAGAIN);
}

int
fabric_sessions_reported(struct fabric_sessions *table, uint64_t id)
{
	struct fabric_session_record *record;

	if (table == NULL || id == 0)
		return (EINVAL);
	record = find_record(table, id);
	if (record == NULL)
		return (ENOENT);
	if (record->session != NULL)
		return (EBUSY);
	record->id = 0;
	table->count--;
	return (0);
}

int
fabric_sessions_destroy(struct fabric_sessions *table)
{
	if (table == NULL)
		return (EINVAL);
	if (table->count != 0)
		return (EBUSY);
	free(table);
	return (0);
}
