/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#ifndef BSDNETWORK_FABRIC_QUEUE_H
#define BSDNETWORK_FABRIC_QUEUE_H
#include <stddef.h>
#include <stdint.h>

enum fabric_queue_kind {
	FABRIC_QUEUE_NETWORK = 1,
	FABRIC_QUEUE_PORT,
	FABRIC_QUEUE_REMOTE_GROUP
};
struct fabric_queue_key {
	enum fabric_queue_kind kind;
	unsigned char uuid[16];
};
struct fabric_queue;
/* Serialized by the worker event loop, never accessed directly by pool threads.
 * Limits bound outstanding jobs (including unreaped results) and the total
 * keys on queued/running jobs. Caller derives both from resource configuration.
 */
int fabric_queue_create(size_t jobs, size_t keys, struct fabric_queue **);
/* Copy the complete set of affected object keys. One stable UUID/kind identity
 * across generations; do not substitute descriptor numbers or names. All
 * sharing operations, including remote-group updates, must list every affected
 * object. Cookie is borrowed until take; client disconnect does not cancel work.
 * EAGAIN for capacity, EINVAL for duplicate/invalid keys; output unchanged.
 */
int fabric_queue_submit(struct fabric_queue *, const struct fabric_queue_key *,
    size_t nkeys, void *cookie, uint64_t *id);
/* Oldest runnable job: cannot overtake any earlier unfinished sharing job.
 * Disjoint work may overtake blocked work. Caller starts at most threads jobs.
 * The returned job stays running until finish, including after peer death.
 */
int fabric_queue_start(struct fabric_queue *, uint64_t *id, void **cookie);
/* Event loop records the pool completion AFTER effects/state are committed or
 * unwound; this releases ordering keys, not result capacity. No callback/I/O.
 */
int fabric_queue_finish(struct fabric_queue *, uint64_t id, int error);
/* Take oldest submitted completed job and release its capacity. EAGAIN if none.
 * Outputs unchanged on error. Caller owns cookie disposal/reply after success.
 */
int fabric_queue_take(struct fabric_queue *, uint64_t *id, void **cookie,
    int *error);
/* EBUSY until all work has completed and all results have been taken. */
int fabric_queue_destroy(struct fabric_queue *);
#endif
