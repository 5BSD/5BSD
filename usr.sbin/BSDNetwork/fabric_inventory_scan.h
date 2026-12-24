/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#ifndef BSDNETWORK_FABRIC_INVENTORY_SCAN_H
#define BSDNETWORK_FABRIC_INVENTORY_SCAN_H
#include <stddef.h>
struct channel;
struct channel_message;
struct fabric_control_peer;
struct fabric_keeper_info;
struct fabric_inventory_scan;
/* Worker event-loop only. Capacity comes from startup keeper accounting,
 * never a received packet. Channel is borrowed, peer is copied. One scan per
 * worker generation; destroy before freeing the channel. No owned descriptors.
 */
int fabric_inventory_scan_create(struct channel *, const struct fabric_control_peer *,
    size_t capacity, struct fabric_inventory_scan **);
/* Called from the worker progress callback, also after writable notifications.
 * At most one send per call, at most one request outstanding. EAGAIN/ENOBUFS
 * retains the unsent cursor: caller must require queued output as a wake source.
 */
int fabric_inventory_scan_pump(struct fabric_inventory_scan *);
/* Borrowed message; no attachments taken/freed. ENOMSG is another family.
 * Other failures make the scan terminal. Receiving before a request was sent,
 * replay, overflow and non-end inventory errors cannot complete the scan.
 */
int fabric_inventory_scan_receive(struct fabric_inventory_scan *,
    const struct channel_message *);
/* Exposes immutable records only after explicit end-of-set; EAGAIN while
 * scanning, terminal errno on failure. Outputs unchanged on failure.
 * Completion is inventory only: never call worker_recovered until reconciliation
 * and its durable Reconciled event commit have independently completed.
 */
int fabric_inventory_scan_view(const struct fabric_inventory_scan *,
    const struct fabric_keeper_info **, size_t *count);
void fabric_inventory_scan_destroy(struct fabric_inventory_scan *);
#endif
