/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#ifndef BSDNETWORK_FABRIC_KEEPER_INSPECT_H
#define BSDNETWORK_FABRIC_KEEPER_INSPECT_H
#include <stdint.h>
#include "fabric_keeper.h"
struct fabric_keeper_info {
	uint64_t slot;
	uint64_t rights;
	uint32_t kind;
	uint32_t object_id;
	uint32_t generation;
	uint32_t flags;
};
/* Inspect an already-admitted owning keeper handle. This is recovery inventory,
 * not authentication of arbitrary incoming descriptors. The slot and held fd
 * anchor identity; interface index/generation and jail ID are observations,
 * not globally unique persistent identifiers. Never use interface names.
 * Main event-loop only; borrows the fd, never transfers, derives or closes it.
 * Returns a positive errno; output remains unchanged on failure. */
int fabric_keeper_inspect(const struct fabric_keeper *, uint64_t,
    enum fabric_keeper_kind, struct fabric_keeper_info *);
/* One inspected owner after cursor zero or a previous slot. ENOENT ends
 * enumeration. Other failures must be resolved, not skipped as end-of-set.
 * Serialize the complete inventory with keeper mutations during recovery;
 * this function does not create an immutable snapshot. Output is unchanged
 * on failure, so the coordinator advances only after success. */
int fabric_keeper_inspect_next(const struct fabric_keeper *, uint64_t after,
    struct fabric_keeper_info *);
#endif
