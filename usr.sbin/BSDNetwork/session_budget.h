/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#ifndef BSDNETWORK_SESSION_BUDGET_H
#define BSDNETWORK_SESSION_BUDGET_H
#include <stdint.h>

#define NETWORKCMP_MAX_WORKERS 4096u
#define NETWORKCMP_MAX_LABEL_WORKERS 64u
#define NETWORKCMP_SESSION_LABEL_SIZE 64u

struct network_session_budget;
/* Main event-loop owned; no concurrent calls. One table for ordinary workers
 * and shared-worker sessions. Reserve before fork/handoff. Release only after
 * worker exit, failed handoff, or authenticated session-drained notification;
 * transport disconnect alone must not release a reservation.
 * IDs never repeat during this table's lifetime. Returns positive errno.
 */
int network_session_budget_create(struct network_session_budget **);
void network_session_budget_destroy(struct network_session_budget *);
/* label must terminate within NETWORKCMP_SESSION_LABEL_SIZE bytes. Copies it.
 * Failure leaves *id unchanged. ENOSPC is an admission limit, EOVERFLOW means
 * the lifetime ID space is exhausted. No per-admission allocation.
 */
int network_session_budget_reserve(struct network_session_budget *,
    const char *label, uint64_t *id);
/* Unknown/already-released IDs return ENOENT without changing accounting. */
int network_session_budget_release(struct network_session_budget *, uint64_t id);
#endif
