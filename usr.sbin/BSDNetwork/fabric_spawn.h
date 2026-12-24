/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#ifndef BSDNETWORK_FABRIC_SPAWN_H
#define BSDNETWORK_FABRIC_SPAWN_H
#include "fabric_control.h"
struct channel_options;

struct fabric_spawned {
	int pd;
	int control_fd;
	struct fabric_control_peer peer;
};
/* Dedicated-child entry; must not return. The channel and private context copy
 * belong to the child. Entry applies its spawner/worker protection before any
 * application work. The spawner retains its capprotect handle for future forks;
 * the final worker uses service_worker_enter_capability_mode().
 */
typedef void fabric_spawn_entry(struct channel *,
    const struct fabric_control_peer *main, void *context);
/* Caller is either main before NOPRIVS or its single-threaded spawner. It has
 * primed libservice and a usable worker-protection handle. Application-owned
 * descriptors other than the new child endpoint must be close-on-fork.
 * main is a trusted bootstrap pin, not a field from a client request.
 * No PD_DAEMON: the last supervising file reference kills a live child.
 * Explicit teardown still confirms exit before releasing admission state.
 * Returned descriptors permit one transfer (spawner to main); the retained
 * supervising duplicate must be hardened with transfer disabled.
 * out is initialized with -1 descriptors. Returns 0 or positive errno.
 * IMPORTANT: after pdfork succeeds, even an error returns owned pd/control_fd
 * in out. Caller MUST stop/reap that child before discarding those handles.
 * Success does not prove child readiness; watch its pd and complete bootstrap.
 */
int fabric_spawn_start(const struct fabric_control_peer *main,
    const struct channel_options *, fabric_spawn_entry *, void *context,
    struct fabric_spawned *out);
/* Kill and reap the exact process descriptor, retrying only interrupted wait.
 * Failure to kill/reap retains both descriptors; no guessed timeout or PID
 * lookup. After a successful reap, closes owned handles and clears the pin.
 * This can block: use on teardown, not main's serving event loop.
 */
int fabric_spawn_stop(struct fabric_spawned *);
#endif
