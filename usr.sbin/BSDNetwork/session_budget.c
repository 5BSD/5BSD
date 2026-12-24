/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <errno.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "session_budget.h"

struct network_session_slot {
	uint64_t id;
	char label[NETWORKCMP_SESSION_LABEL_SIZE];
};

struct network_session_budget {
	uint64_t issued;
	unsigned count;
	struct network_session_slot slots[NETWORKCMP_MAX_WORKERS];
};

int
network_session_budget_create(struct network_session_budget **out)
{
	if (out == NULL)
		return (EINVAL);
	*out = calloc(1, sizeof(**out));
	return (*out != NULL ? 0 : ENOMEM);
}

void
network_session_budget_destroy(struct network_session_budget *budget)
{
	free(budget);
}

int
network_session_budget_reserve(struct network_session_budget *budget,
    const char *label, uint64_t *id)
{
	struct network_session_slot *slot = NULL;
	size_t length;
	unsigned same = 0;

	if (budget == NULL || label == NULL || id == NULL)
		return (EINVAL);
	length = strnlen(label, NETWORKCMP_SESSION_LABEL_SIZE);
	if (length == NETWORKCMP_SESSION_LABEL_SIZE)
		return (EINVAL);
	if (budget->issued == UINT64_MAX)
		return (EOVERFLOW);
	if (budget->count == NETWORKCMP_MAX_WORKERS)
		return (ENOSPC);
	for (unsigned i = 0; i < NETWORKCMP_MAX_WORKERS; i++) {
		if (budget->slots[i].id == 0) {
			if (slot == NULL)
				slot = &budget->slots[i];
		} else if (strcmp(budget->slots[i].label, label) == 0 &&
		    ++same == NETWORKCMP_MAX_LABEL_WORKERS) {
			return (ENOSPC);
		}
	}
	if (slot == NULL)
		return (ENOSPC);
	memcpy(slot->label, label, length + 1);
	slot->id = ++budget->issued;
	budget->count++;
	*id = slot->id;
	return (0);
}

int
network_session_budget_release(struct network_session_budget *budget, uint64_t id)
{
	if (budget == NULL || id == 0)
		return (EINVAL);
	for (unsigned i = 0; i < NETWORKCMP_MAX_WORKERS; i++) {
		if (budget->slots[i].id == id) {
			memset(&budget->slots[i], 0, sizeof(budget->slots[i]));
			budget->count--;
			return (0);
		}
	}
	return (ENOENT);
}
