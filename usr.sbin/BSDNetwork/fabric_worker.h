/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#ifndef BSDNETWORK_FABRIC_WORKER_H
#define BSDNETWORK_FABRIC_WORKER_H
#include "fabric_control.h"
#include "fabric_pool.h"
#include "fabric_sessions.h"

struct fabric_worker;

/* Every generated operation receives this per-session context. It is borrowed
 * until all session holds have drained. Take a hold before submitting work;
 * retain/copy request data and release the hold after commit/unwind/reply.
 * Pool threads may not call channel, session or pool event-loop APIs.
 */
struct fabric_worker_client {
	uint64_t id;
	struct fabric_session *session;
	struct fabric_pool *pool;
	struct channel *control;
	void *state;
};
struct fabric_worker_options {
	size_t threads, jobs, keys;
	struct fidl_bsd_options sessions;
	const struct bsd_network_v1_NetworkFabric_server *operations;
	void *state;
	/* Event-loop callback; complete owns disposal of cookie and session hold.
	 * Return positive errno only for a fatal worker invariant failure.
	 */
	int (*complete)(void *state, uint64_t job, void *cookie, int result);
	/* Called after loop/pool/protection setup. Start recovery without blocking;
	 * returning zero does NOT admit sessions. Save the borrowed worker handle
	 * for event-loop completions and call recovered only after durable recovery.
	 */
	int (*bootstrap)(void *state, struct fabric_worker *, struct channel *, struct fabric_pool *);
	/* Optional recovery/keeper control dispatcher. The original main token is
	 * checked first. Borrowed message: may take FDs only when returning zero;
	 * ENOMSG must leave it untouched for session handoff decoding. Validate the
	 * full extension envelope/generation. Owning closes belong on the pool.
	 * Other positive errno is fatal; never free the borrowed message here.
	 */
	int (*control)(void *state, struct channel_message *);
	/* Optional bounded event-loop progress, before readiness/status sends and
	 * before waiting. Retries pending recovery sends after channel progress.
	 * EAGAIN/ENOBUFS is retryable only when control has queued output; otherwise
	 * it is fatal because there is no writable-event source for the retry.
	 * Must not block, reenter the loop or report readiness for inventory alone.
	 */
	int (*progress)(void *state);

};
/* Event-loop only. Record completed durable recovery and its Reconciled
 * watermark. The loop retains/sends READY through backpressure, then allows
 * handoffs. Repeated calls return EALREADY. Does not perform recovery/commit.
 */
int fabric_worker_recovered(struct fabric_worker *, uint64_t watermark);
/* Dedicated child only, after the spawner fork and before any pool threads.
 * Bootstrap supplies native control with explicit finite queue limits, trusted
 * main pin, validated config, retained network gate, and no inherited listeners.
 * No NOPRIVS ancestor may be used. This applies EXTERNAL|NOFORK|NOEXEC and enters
 * capability mode. Consumes the process: terminal control/internal errors exit,
 * allowing main's keeper/journal recovery; never returns with live pool threads.
 * Does not itself perform bootstrap, restore keeper state or enable Fabric.
 */
_Noreturn void fabric_worker_run(struct channel *,
    const struct fabric_control_peer *, const struct networkcmp_config *,
    const struct fabric_worker_options *);
#endif
