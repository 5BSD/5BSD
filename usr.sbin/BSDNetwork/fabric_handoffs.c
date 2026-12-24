/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <errno.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <libservice.h>
#include <networkcmp_protocol.h>
#include "fabric_admission.h"
#include "fabric_handoffs.h"

struct handoff_record {
	uint64_t id;
	bool active;
	char label[NETWORKCMP_SESSION_LABEL_SIZE];
};
struct fabric_handoffs {
	struct network_session_budget *budget;
	const struct networkcmp_config *config;
	struct channel *channel;
	struct fabric_control_peer peer;
	bool exited;
	unsigned count;
	struct handoff_record records[NETWORKCMP_MAX_WORKERS];
};

int
fabric_handoffs_create(struct network_session_budget *budget,
    const struct networkcmp_config *config, struct channel *channel,
    const struct fabric_control_peer *peer, struct fabric_handoffs **out)
{
	struct fabric_handoffs *handoffs;

	if (out != NULL)
		*out = NULL;
	if (budget == NULL || config == NULL || channel == NULL || peer == NULL ||
	    out == NULL || peer->generation == 0 || peer->uniqueid == 0 ||
	    peer->execgen == 0 || peer->prison < 0)
		return (EINVAL);
	handoffs = calloc(1, sizeof(*handoffs));
	if (handoffs == NULL)
		return (ENOMEM);
	handoffs->budget = budget;
	handoffs->config = config;
	handoffs->channel = channel;
	handoffs->peer = *peer;
	*out = handoffs;
	return (0);
}

static int
retire(struct fabric_handoffs *handoffs, struct handoff_record *record)
{
	int error;

	error = network_session_budget_release(handoffs->budget, record->id);
	if (error != 0)
		return (error);
	memset(record, 0, sizeof(*record));
	handoffs->count--;
	return (0);
}

int
fabric_handoffs_send(struct fabric_handoffs *handoffs, int fd,
    const struct service_identity *identity, uint64_t *id)
{
	struct handoff_record *record = NULL;
	struct fabric_admission admission;
	uint64_t reserved;
	int error, cleanup;

	if (handoffs == NULL || fd < 0 || identity == NULL || id == NULL)
		return (EINVAL);
	if (handoffs->exited)
		return (ESRCH);
	error = fabric_admission_from_service(handoffs->config,
	    NETWORKCMP_FABRIC_INTERFACE, identity, &admission);
	if (error != 0)
		return (error);
	for (unsigned i = 0; i < NETWORKCMP_MAX_WORKERS; i++) {
		if (handoffs->records[i].id == 0) {
			record = &handoffs->records[i];
			break;
		}
	}
	if (record == NULL)
		return (ENOSPC);
	error = network_session_budget_reserve(handoffs->budget, admission.label, &reserved);
	if (error != 0)
		return (error);
	record->id = reserved;
	strlcpy(record->label, admission.label, sizeof(record->label));
	handoffs->count++;
	error = fabric_control_send_handoff(handoffs->channel,
	    handoffs->peer.generation, reserved, fd, identity);
	if (error != 0) {
		cleanup = retire(handoffs, record);
		return (cleanup != 0 ? cleanup : error);
	}
	*id = reserved;
	return (0);
}

int
fabric_handoffs_status(struct fabric_handoffs *handoffs,
    const struct channel_message *message, struct fabric_handoff_result *out)
{
	struct handoff_record *record = NULL;
	struct fabric_handoff_result result = {0};
	int error;

	if (handoffs == NULL || message == NULL || out == NULL)
		return (EINVAL);
	if (handoffs->exited)
		return (ESTALE);
	error = fabric_control_receive_status(&handoffs->peer, message,
	    &result.id, &result.status, &result.error);
	if (error != 0)
		return (error);
	for (unsigned i = 0; i < NETWORKCMP_MAX_WORKERS; i++) {
		if (handoffs->records[i].id == result.id && result.id != 0) {
			record = &handoffs->records[i];
			break;
		}
	}
	if (record == NULL)
		return (EPROTO);
	strlcpy(result.label, record->label, sizeof(result.label));
	if (result.status == FABRIC_CONTROL_ADOPTED && !record->active) {
		if (result.error == 0)
			record->active = true;
		else if ((error = retire(handoffs, record)) != 0)
			return (error);
	} else if (result.status == FABRIC_CONTROL_DRAINED && record->active) {
		error = retire(handoffs, record);
		if (error != 0)
			return (error);
	} else {
		return (EPROTO);
	}
	*out = result;
	return (0);
}

int
fabric_handoffs_worker_exited(struct fabric_handoffs *handoffs)
{
	int error;

	if (handoffs == NULL)
		return (EINVAL);
	handoffs->exited = true;
	for (unsigned i = 0; i < NETWORKCMP_MAX_WORKERS; i++) {
		if (handoffs->records[i].id != 0) {
			error = retire(handoffs, &handoffs->records[i]);
			if (error != 0)
				return (error);
		}
	}
	return (0);
}

int
fabric_handoffs_destroy(struct fabric_handoffs *handoffs)
{
	if (handoffs == NULL)
		return (EINVAL);
	if (handoffs->count != 0)
		return (EBUSY);
	free(handoffs);
	return (0);
}
