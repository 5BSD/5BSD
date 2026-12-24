/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#ifndef BSDNETWORK_FABRIC_POOL_H
#define BSDNETWORK_FABRIC_POOL_H
#include "fabric_queue.h"
struct fabric_pool;
typedef int fabric_pool_operation(void *);
/* Create after the fabric-worker fork. threads is resolved configuration,
 * 1..jobs. All public calls belong to ONE event-loop thread. Operations run
 * outside locks on pool threads, must return an errno (zero on success), and
 * must finish committing/unwinding before returning. They must not access the
 * pool API, exit/cancel their thread, or dispose their borrowed cookie.
 */
int fabric_pool_create(size_t threads, size_t jobs, size_t keys,
    struct fabric_pool **);
/* Borrowed nonblocking completion fd for EVFILT_READ. Do not read or close it.
 * After readiness, call take until EAGAIN, including after successful takes.
 * Unexpected internal notification/synchronization failure aborts the worker
 * process, so its supervising main can reconcile, instead of losing wakeups.
 */
int fabric_pool_fd(const struct fabric_pool *);
int fabric_pool_submit(struct fabric_pool *, const struct fabric_queue_key *,
    size_t nkeys, fabric_pool_operation *, void *cookie, uint64_t *id);
/* Nonblocking: records completions, dispatches newly runnable jobs, then takes
 * one completed result. No cancellation on disconnect. Outputs unchanged on
 * error. Cookie remains caller-owned through completion even if its peer exits.
 */
int fabric_pool_take(struct fabric_pool *, uint64_t *id, void **cookie, int *error);
/* EBUSY while queued/running/unreaped work exists. Otherwise joins idle threads
 * and destroys the pool. Use only at worker teardown, not while serving events.
 */
int fabric_pool_destroy(struct fabric_pool *);
#endif
