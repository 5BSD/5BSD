/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#ifndef BSDNETWORK_FABRIC_INVENTORY_SERVER_H
#define BSDNETWORK_FABRIC_INVENTORY_SERVER_H
struct channel;
struct channel_message;
struct fabric_control_peer;
struct fabric_keeper;
struct fabric_inventory_server;
/* Main event-loop only, one server per worker generation. All handles borrowed.
 * Caller validates BOOTSTRAP before receive and serializes keeper mutations
 * with this entire scan. Admission and object deletion use separate protocols.
 */
int fabric_inventory_server_create(const struct fabric_keeper *, struct channel *,
    const struct fabric_control_peer *, struct fabric_inventory_server **);
/* Decode/authenticate one request; retain one inspected response. ENOMSG is
 * another family. Duplicate/pipelined requests and cursor rewinds are fatal.
 * Does not send or take attachments. Caller frees the borrowed message. */
int fabric_inventory_server_receive(struct fabric_inventory_server *,
    const struct channel_message *);
/* Send the retained response, without re-inspecting on retry. EAGAIN/ENOBUFS
 * requires queued output to supply a writable event (supervisor progress hook).
 * Never transfers, derives or closes keeper descriptors. */
int fabric_inventory_server_pump(struct fabric_inventory_server *);
/* Zero only after EOF was accepted by the channel (possibly queued), EAGAIN
 * while scanning, terminal errno otherwise. Not proof of worker receipt,
 * durable reconciliation or readiness. */
int fabric_inventory_server_result(const struct fabric_inventory_server *);
void fabric_inventory_server_destroy(struct fabric_inventory_server *);
#endif
