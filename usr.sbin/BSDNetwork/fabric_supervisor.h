/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#ifndef BSDNETWORK_FABRIC_SUPERVISOR_H
#define BSDNETWORK_FABRIC_SUPERVISOR_H
#include <stdbool.h>
#include "fabric_spawner.h"
#include "fabric_handoffs.h"
struct kevent;
struct fabric_supervisor;

struct fabric_supervisor_callbacks {
	/* Main event-loop callbacks: must not block, reenter dispatch or destroy
	 * the supervisor. Channel/message are borrowed. Implement the recovery
	 * protocol here, the worker emits READY only after durable recovery completes.
	 */
	int (*started)(void *, struct fabric_supervisor *, struct channel *,
	    const struct fabric_control_peer *);
	/* Original worker token is checked before this callback. The application
	 * must validate its full message envelope and generation; session status
	 * uses fabric_handoffs_status(). Supervisor frees the message afterward.
	 */
	int (*message)(void *, struct fabric_supervisor *, struct channel_message *);
	int (*exited)(void *, uint64_t generation, int wait_status);
	/* Optional bounded application progress while a worker is BOOTSTRAP/READY.
	 * Called before updating write watches, including after channel flush.
	 * EAGAIN/ENOBUFS needs queued worker-channel output as the retry wake source;
	 * otherwise it is fatal. No reentrant supervisor dispatch/sync/destroy.
	 */
	int (*progress)(void *, struct fabric_supervisor *);

};
/* Before main NOPRIVS; authorized libservice and close-on-fork application FDs.
 * kq/config/budget are borrowed; SAME budget as ordinary sessions. Worker entry
 * and context are trusted bootstrap code/data copied by fork, never from IPC.
 * Config must already be validated. This forks the spawner and queues the first
 * launch, but never claims worker readiness. Returns positive errno.
 * On error *out may own children; caller MUST destroy it before discarding it.
 */
int fabric_supervisor_create(int kq, const struct networkcmp_config *,
    struct network_session_budget *, const struct channel_options *worker_options,
    fabric_spawn_entry *, void *worker_context,
    const struct fabric_supervisor_callbacks *, void *main_context,
    struct fabric_supervisor **out);
/* Handle only this supervisor's kevents. Other events leave *handled=false.
 * Worker-channel failure kills that worker asynchronously; reservations remain
 * until pd exit. Exit destroys its channel/queued handoffs before releasing
 * reservations and requesting a replacement. Spawner death/error is fatal to
 * the unit: caller must stop normal serving and tear down, never respawn it.
 */
int fabric_supervisor_event(struct fabric_supervisor *, const struct kevent *,
    bool *handled);
/* Zero until authenticated READY from this worker; otherwise its committed
 * Reconciled watermark. The supervisor cannot verify the durable commit itself.
 */
uint64_t fabric_supervisor_ready_watermark(const struct fabric_supervisor *);
/* NULL until authenticated READY. Borrowed; never retain across event dispatch. */
struct fabric_handoffs *fabric_supervisor_handoffs(struct fabric_supervisor *);
/* Call after application sends (including handoffs) and before main waits.
 * An error is fatal to the unit. Events and create call this automatically.
 */
int fabric_supervisor_sync(struct fabric_supervisor *);
/* Teardown only: may block on confirmed child exit. On failure retains object
 * and all remaining owned handles; caller cannot free it or resume serving.
 * Does not close keeper objects or borrowed kq/config/budget.
 */
int fabric_supervisor_destroy(struct fabric_supervisor *);
#endif
