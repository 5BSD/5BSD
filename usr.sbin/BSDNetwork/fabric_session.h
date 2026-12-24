/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#ifndef BSDNETWORK_FABRIC_SESSION_H
#define BSDNETWORK_FABRIC_SESSION_H
#include "fabric_dispatch.h"
struct service_identity;
struct fabric_session;
/* Single event-loop thread for every call. Consumes fd on every outcome.
 * Admission precedes hardening/connection creation and guarded binding.
 * Caller supplies explicit transport limits and a complete operation table.
 * Context remains borrowed until destroy succeeds. Returns 0 or positive errno;
 * *out is NULL on failure. No kernel/network work or worker thread is started.
 */
int fabric_session_create(int fd, const struct networkcmp_config *, const char *,
    const struct service_identity *, const struct fidl_bsd_options *,
    const struct bsd_network_v1_NetworkFabric_server *, void *,
    struct fabric_session **);
/* Borrowed connection and admitted identity; never destroy/change them. */
struct fidl_bsd_connection *fabric_session_connection(struct fabric_session *);
const struct fabric_admission *fabric_session_identity(const struct fabric_session *);
/* Hold before submitting asynchronous work; release only after its commit or
 * unwind and reply attempt. Work owns/retains its own request and payload.
 * Disconnect closes transport, but never cancels work or releases its holds.
 */
int fabric_session_hold(struct fabric_session *);
int fabric_session_release(struct fabric_session *);
void fabric_session_disconnect(struct fabric_session *, int error);
/* Outside a callback/dispatch only. EBUSY while holds remain; otherwise destroys
 * connection first, then guarded handler state. Consumes session on success.
 */
int fabric_session_destroy(struct fabric_session *);
#endif
