/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include "fabric_keeper.h"

struct keeper_slot {
	uint64_t id;
	int fd;
	enum fabric_keeper_kind kind;
};
struct fabric_keeper {
	struct keeper_slot *slots;
	size_t capacity, count;
	uint64_t last_id;
};

int
fabric_keeper_create(size_t capacity, struct fabric_keeper **out)
{
	struct fabric_keeper *keeper;

	if (out == NULL || capacity == 0)
		return (EINVAL);
	if (capacity > SIZE_MAX / sizeof(struct keeper_slot))
		return (EOVERFLOW);
	keeper = calloc(1, sizeof(*keeper));
	if (keeper == NULL)
		return (ENOMEM);
	keeper->slots = calloc(capacity, sizeof(*keeper->slots));
	if (keeper->slots == NULL) {
		free(keeper);
		return (ENOMEM);
	}
	keeper->capacity = capacity;
	*out = keeper;
	return (0);
}

int
fabric_keeper_accept(struct fabric_keeper *keeper, enum fabric_keeper_kind kind,
    int fd, uint64_t *out)
{
	size_t i, vacant;
	struct keeper_slot *slot;

	if (keeper == NULL || out == NULL ||
	    (kind != FABRIC_KEEPER_INTERFACE && kind != FABRIC_KEEPER_STACK))
		return (EINVAL);
	if (fd < 0 || fcntl(fd, F_GETFD) == -1)
		return (fd < 0 ? EBADF : errno);
	vacant = keeper->capacity;
	for (i = 0; i < keeper->capacity; i++) {
		slot = &keeper->slots[i];
		if (slot->id != 0 && slot->fd == fd)
			return (EEXIST);
		if (slot->id == 0 && vacant == keeper->capacity)
			vacant = i;
	}
	if (keeper->last_id == UINT64_MAX)
		return (EOVERFLOW);
	if (vacant == keeper->capacity)
		return (ENOSPC);
	slot = &keeper->slots[vacant];
	slot->id = ++keeper->last_id;
	slot->fd = fd;
	slot->kind = kind;
	keeper->count++;
	*out = slot->id;
	return (0);
}

static struct keeper_slot *
lookup(const struct fabric_keeper *keeper, uint64_t id)
{
	size_t i;

	for (i = 0; i < keeper->capacity; i++)
		if (keeper->slots[i].id == id)
			return (&keeper->slots[i]);
	return (NULL);
}

int
fabric_keeper_get_kind(const struct fabric_keeper *keeper, uint64_t id,
    enum fabric_keeper_kind *kind)
{
	const struct keeper_slot *slot;

	if (keeper == NULL || kind == NULL || id == 0)
		return (EINVAL);
	slot = lookup(keeper, id);
	if (slot == NULL)
		return (ENOENT);
	*kind = slot->kind;
	return (0);
}

int
fabric_keeper_get(const struct fabric_keeper *keeper, uint64_t id, int *fd)
{
	const struct keeper_slot *slot;

	if (keeper == NULL || fd == NULL || id == 0)
		return (EINVAL);
	slot = lookup(keeper, id);
	if (slot == NULL)
		return (ENOENT);
	*fd = slot->fd;
	return (0);
}

int
fabric_keeper_next(const struct fabric_keeper *keeper, uint64_t after,
    uint64_t *id, int *fd)
{
	const struct keeper_slot *best = NULL, *slot;
	size_t i;

	if (keeper == NULL || id == NULL || fd == NULL)
		return (EINVAL);
	for (i = 0; i < keeper->capacity; i++) {
		slot = &keeper->slots[i];
		if (slot->id > after && (best == NULL || slot->id < best->id))
			best = slot;
	}
	if (best == NULL)
		return (ENOENT);
	*id = best->id;
	*fd = best->fd;
	return (0);
}

int
fabric_keeper_return_to_worker(struct fabric_keeper *keeper, uint64_t id,
    fabric_keeper_transfer *transfer, void *context)
{
	struct keeper_slot *slot;
	int error;

	if (keeper == NULL || transfer == NULL || id == 0)
		return (EINVAL);
	slot = lookup(keeper, id);
	if (slot == NULL)
		return (ENOENT);
	error = transfer(context, id, slot->fd);
	if (error != 0)
		return (error > 0 && error <= ELAST ? error : EPROTO);
	slot->id = 0;
	slot->fd = -1;
	slot->kind = 0;
	keeper->count--;
	return (0);
}

int
fabric_keeper_destroy(struct fabric_keeper *keeper)
{
	if (keeper == NULL)
		return (EINVAL);
	if (keeper->count != 0)
		return (EBUSY);
	free(keeper->slots);
	free(keeper);
	return (0);
}
