/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#ifndef BSDNETWORK_FABRIC_KEEPER_WIRE_H
#define BSDNETWORK_FABRIC_KEEPER_WIRE_H
#include <stddef.h>
#include <stdint.h>
struct fabric_keeper;
struct channel_message;
/* Reply on the already-authenticated private worker control channel, moving
 * the requested owning fd. The caller supplies its control-protocol reply
 * bytes (including slot/correlation); this helper performs no admission.
 * Error retains the slot and descriptor. Success transfers it to libchannel,
 * which consumes the descriptor according to CHANNEL_SEND_MOVE semantics.
 * Main must not close the borrowed fd on either path.
 */
int fabric_keeper_reply(struct fabric_keeper *, uint64_t,
    struct channel_message *, const void *, size_t);
#endif
