/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#ifndef BSDNETWORK_FABRIC_DISPATCH_H
#define BSDNETWORK_FABRIC_DISPATCH_H
#include <fidl/bsd.network.v1/c/bsd.h>
#include "fabric_admission.h"
struct fabric_dispatch;
/* Shared startup/bind check: every generated operation must be supplied. */
int fabric_dispatch_validate_operations(
    const struct bsd_network_v1_NetworkFabric_server *);
/* Bind once to a newly created, unbound connection, on its dispatch thread.
 * Copies the admission and complete operation table. Context is borrowed.
 * No connection/fd ownership. Output unchanged on error. A generated-binder
 * failure closes the connection; caller still destroys it. Invalid arguments
 * and allocation failure before binding leave the connection untouched. Operations are called
 * only after original-request authorization and retain requests themselves if
 * asynchronous. Strings/received descriptors keep the generated API lifetime.
 */
int fabric_dispatch_bind(struct fidl_bsd_connection *,
    const struct fabric_admission *,
    const struct bsd_network_v1_NetworkFabric_server *, void *,
    struct fabric_dispatch **);
/* Call only after connection destruction and completion of all delegated work.
 * Does not close the connection or cancel queued operations.
 */
void fabric_dispatch_destroy(struct fabric_dispatch *);
#endif
