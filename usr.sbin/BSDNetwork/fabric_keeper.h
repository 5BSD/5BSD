/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#ifndef BSDNETWORK_FABRIC_KEEPER_H
#define BSDNETWORK_FABRIC_KEEPER_H
#include <stddef.h>
#include <stdint.h>

struct fabric_keeper;
enum fabric_keeper_kind {
	FABRIC_KEEPER_INTERFACE = 1,
	FABRIC_KEEPER_STACK = 2,
};

/* Main event-loop only: no internal locks, no reentrant calls from transfer.
 * Capacity is supplied by startup resource accounting, never by a client.
 * All functions return zero or a positive errno; outputs change only on success.
 * There is deliberately no operation that closes an owning descriptor here.
 */
int fabric_keeper_create(size_t capacity, struct fabric_keeper **);
/* Consumes fd only on success. Slot IDs are nonzero and never reused during
 * this keeper's lifetime. Repeated acceptance of the same fd is EEXIST.
 * The admission path must validate object type/ownership before acceptance;
 * kind is its result, not an unchecked field from the sender.
 */
int fabric_keeper_accept(struct fabric_keeper *, enum fabric_keeper_kind,
    int fd, uint64_t *slot);
/* The admitted kind is immutable until the slot is retired. */
int fabric_keeper_get_kind(const struct fabric_keeper *, uint64_t slot,
    enum fabric_keeper_kind *);
/* Borrowed descriptor: only derive operational handles; never close or move
 * this handle except through return_to_worker. Worker exit leaves it intact.
 */
int fabric_keeper_get(const struct fabric_keeper *, uint64_t slot, int *fd);
/* Enumerate in increasing ID order, starting after zero; ENOENT ends the set.
 * Session/restart code must serialize enumeration with keeper mutations.
 */
int fabric_keeper_next(const struct fabric_keeper *, uint64_t after,
    uint64_t *slot, int *fd);
/* The callback performs an ownership transfer (e.g. CHANNEL_SEND_MOVE): zero
 * means consumed, positive errno means fd remains owned by the keeper.
 * Never close fd in main: return it to the pool worker for destruction.
 * A failed transfer retains the original slot and fd for retry/reconciliation.
 */
typedef int fabric_keeper_transfer(void *, uint64_t slot, int fd);
int fabric_keeper_return_to_worker(struct fabric_keeper *, uint64_t slot,
    fabric_keeper_transfer *, void *);
/* EBUSY while any descriptor remains. At unit exit the OS closes remaining
 * descriptors; ordinary worker death must never destroy or reset the keeper.
 */
int fabric_keeper_destroy(struct fabric_keeper *);
#endif
