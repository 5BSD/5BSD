/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#ifndef BSDNETWORK_FABRIC_INVENTORY_H
#define BSDNETWORK_FABRIC_INVENTORY_H
#include <stdint.h>
struct channel;
struct channel_message;
struct fabric_control_peer;
struct fabric_keeper;
struct fabric_keeper_info;
/* Private same-build event protocol, no attachments. One request outstanding
 * per recovery worker. Main serializes the full scan with keeper mutations;
 * a failed send retains the pending request/cursor for writable-event retry.
 * Receivers authenticate the original token then the complete envelope.
 * ENOMSG means a different authenticated event family; outputs stay unchanged
 * on any receive failure. The caller frees messages and checks recovery phase.
 */
int fabric_inventory_send_next(struct channel *, uint64_t generation,
    uint64_t after);
int fabric_inventory_receive_next(const struct fabric_control_peer *,
    const struct channel_message *, uint64_t *after);
/* status=0 carries one owner; ENOENT means end, ESTALE an unhealthy slot.
 * Other positive errno values report inventory failure, never completion.
 * Nonzero status must have info=NULL; the wire record is all zero then.
 */
int fabric_inventory_send_item(struct channel *, uint64_t generation,
    uint64_t after, int status, const struct fabric_keeper_info *);
int fabric_inventory_receive_item(const struct fabric_control_peer *,
    const struct channel_message *, uint64_t expected_after, int *status,
    struct fabric_keeper_info *);
/* Main only, after successful receive_next and BOOTSTRAP phase validation.
 * Return value is send status; inventory errors are carried in the response.
 * No fd transfer/close; send success does not advance durable recovery. */
int fabric_inventory_answer(const struct fabric_keeper *, struct channel *,
    uint64_t generation, uint64_t after);
#endif
