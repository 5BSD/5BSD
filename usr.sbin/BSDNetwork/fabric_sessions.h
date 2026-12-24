/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#ifndef BSDNETWORK_FABRIC_SESSIONS_H
#define BSDNETWORK_FABRIC_SESSIONS_H
#include "fabric_session.h"
#include "session_budget.h"

struct fabric_sessions;
/* Worker event-loop owned. Main remains the admission authority and reserves
 * the shared total/per-label budget before handoff. This table is bounded by
 * that same total, including drained records not yet reported to main.
 * All calls return 0 or positive errno; none starts a thread or kernel job.
 */
int fabric_sessions_create(struct fabric_sessions **);
/* Main's reservation IDs arrive in increasing order on its private control
 * channel. Every valid new ID is consumed even if adoption fails. Stale IDs
 * return ESTALE. Consumes fd on every outcome; *out is NULL on failure.
 * Only use with authenticated main metadata and an already-reserved ID.
 */
int fabric_sessions_adopt(struct fabric_sessions *, uint64_t id, int fd,
    const struct networkcmp_config *, const char *,
    const struct service_identity *, const struct fidl_bsd_options *,
    const struct bsd_network_v1_NetworkFabric_server *, void *,
    struct fabric_session **out);
/* Borrowed until next_drained can retire this session. Use reservation IDs,
 * not session addresses, as event identifiers. A drained record returns NULL.
 */
struct fabric_session *fabric_sessions_get(struct fabric_sessions *, uint64_t id);
int fabric_sessions_disconnect(struct fabric_sessions *, uint64_t id, int error);
/* Call outside dispatch after transport events and pool completion handling.
 * Retires errored connections only after all session work holds are released.
 * Returns one retained drained ID, or EAGAIN without changing *id. Repeated
 * calls return that record until reported() succeeds; failed notification
 * sends therefore cannot silently lose main's reservation.
 */
int fabric_sessions_next_drained(struct fabric_sessions *, uint64_t *id);
/* Call only after successful drain notification on the private main channel.
 * This retires the record, not main's budget directly. EBUSY if not drained.
 */
int fabric_sessions_reported(struct fabric_sessions *, uint64_t id);
/* EBUSY while any active, draining or unreported record remains. */
int fabric_sessions_destroy(struct fabric_sessions *);
#endif
