/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#ifndef BSDNETWORK_FABRIC_CONTROL_H
#define BSDNETWORK_FABRIC_CONTROL_H
#include <stdint.h>
struct channel;
struct channel_message;
struct service_identity;

/* Pin from a trusted process descriptor at bootstrap, never from this wire.
 * Generation is assigned by main for this worker incarnation. Each direction
 * pins its actual sender, including the post-fork execution generation.
 */
struct fabric_control_peer {
	uint64_t generation, uniqueid, execgen;
	int32_t prison;
};
enum fabric_control_status {
	FABRIC_CONTROL_ADOPTED = 2,
	FABRIC_CONTROL_DRAINED = 3
};
/* Private same-build native ABI, event messages only. Configure the channel's
 * queue/FD bounds explicitly before use. All calls return positive errno.
 * Main reserves id before send. Success moves fd (sent or queued); failure
 * leaves fd with main. Neither outcome by itself releases the reservation.
 */
int fabric_control_send_handoff(struct channel *, uint64_t generation,
    uint64_t id, int fd, const struct service_identity *);
/* Authenticate original kernel token, validate complete envelope/identity and
 * exactly one channel descriptor, then take it. Output unchanged on failure;
 * the message retains all FDs on validation failure. Caller frees the message.
 * Success gives caller fd ownership; pass it to fabric_sessions_adopt().
 */
int fabric_control_receive_handoff(const struct fabric_control_peer *,
    struct channel_message *, uint64_t *id, struct service_identity *, int *fd);
/* ADOPTED carries zero or a positive errno after adoption consumes its fd.
 * DRAINED has error zero, after all work and session resources are retired.
 * Main must also validate id/state against its current handoff registry.
 * A failed status send retains caller's pending record for retry or worker exit.
 */
int fabric_control_send_status(struct channel *, uint64_t generation,
    uint64_t id, enum fabric_control_status, int error);
int fabric_control_receive_status(const struct fabric_control_peer *,
    const struct channel_message *, uint64_t *id,
    enum fabric_control_status *, int *error);
/* Original-token authentication only. Extensions must additionally validate
 * their complete framing, generation and attachments before consuming them.
 */
int fabric_control_authenticate(const struct fabric_control_peer *,
    const struct channel_message *);
/* Worker emits READY only after durable recovery/Reconciled commit. Its
 * nonzero watermark belongs to that committed state, not a guessed counter.
 * Receive leaves output unchanged on failure; ENOMSG means an authenticated
 * event from another control family, requiring that family's validation.
 */
int fabric_control_send_ready(struct channel *, uint64_t generation, uint64_t watermark);
int fabric_control_receive_ready(const struct fabric_control_peer *,
    const struct channel_message *, uint64_t *watermark);
#endif
