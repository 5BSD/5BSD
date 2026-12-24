/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#ifndef BSDNETWORK_FABRIC_SPAWNER_H
#define BSDNETWORK_FABRIC_SPAWNER_H
#include "fabric_spawn.h"
#include <channel.h>

/* Same-build private protocol. One outstanding START per main/spawner pair;
 * worker generations are nonzero and strictly increasing, including refusals.
 * The peer pin identifies the spawner incarnation, not a worker generation.
 */
struct channel_options fabric_spawner_channel_options(enum channel_role);
int fabric_spawner_send_start(struct channel *, uint64_t generation,
    uint64_t worker_generation);
/* Validates the original spawner token and exact expected worker generation.
 * A remote launch refusal is returned in launch_error. On success, ownership
 * moves to child before its identity is read from the process descriptor, never
 * from wire data. On any local error child may own handles: stop/reap before
 * discarding them. ESRCH with an owned pd is a possible early worker exit;
 * confirm it through that descriptor and recover. Caller always frees message. Not a readiness response.
 */
int fabric_spawner_receive_started(const struct fabric_control_peer *,
    uint64_t worker_generation, struct channel_message *, int *launch_error,
    struct fabric_spawned *child);
/* Dedicated pre-NOPRIVS child only, no application threads or listeners.
 * Keeps the inherited protection handle for later worker forks; enters capmode
 * with EXTERNAL|NOEXEC. worker_entry is trusted immutable bootstrap code.
 * Keeps one private procdesc until confirmed exit. Replacement requests while
 * it is alive receive EBUSY; no overlapping workers. Main must watch both the
 * spawner and returned worker process descriptors. Spawner death ends the unit.
 * Terminal failures stop the owned child and exit. No polling or deadlines.
 */
_Noreturn void fabric_spawner_run(struct channel *,
    const struct fabric_control_peer *main, const struct channel_options *worker,
    fabric_spawn_entry *worker_entry, void *context);
#endif
