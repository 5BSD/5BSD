/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#ifndef BSDNETWORK_FABRIC_HANDOFFS_H
#define BSDNETWORK_FABRIC_HANDOFFS_H
#include "fabric_control.h"
#include "session_budget.h"
struct networkcmp_config;
struct fabric_handoffs;
struct fabric_handoff_result {
	uint64_t id;
	enum fabric_control_status status;
	int error;
	char label[NETWORKCMP_SESSION_LABEL_SIZE];
};
/* Main event-loop only. One registry per worker incarnation. Budget is the
 * SAME object used by ordinary workers. Config and budget are borrowed and
 * must outlive this registry; validated immutable config, copied peer pin.
 * Channel is borrowed and must stay valid until shutdown begins as below.
 */
int fabric_handoffs_create(struct network_session_budget *,
    const struct networkcmp_config *, struct channel *,
    const struct fabric_control_peer *, struct fabric_handoffs **);
/* Validate broker admission, reserve, record, then move fd. Failure retains fd
 * with caller; success consumes it and publishes the reservation ID. *id is
 * unchanged on failure. Send failure rolls back its reservation.
 */
int fabric_handoffs_send(struct fabric_handoffs *, int fd,
    const struct service_identity *, uint64_t *id);
/* Authenticate/decode through the control codec and correlate with this
 * registry. ADOPTED(error) retires a pending handoff; ADOPTED(0) activates it;
 * only DRAINED may retire an active session. Unknown, duplicate or out-of-order
 * reports are protocol errors without releasing capacity. Outputs unchanged
 * on failure. Message ownership stays with caller.
 */
int fabric_handoffs_status(struct fabric_handoffs *,
    const struct channel_message *, struct fabric_handoff_result *);
/* Call ONLY after authoritative process-descriptor worker-exit observation,
 * never on channel error alone. First stop control dispatch and destroy the
 * borrowed channel, including its queued handoff descriptors. No normal call
 * may intervene between channel destruction and this call. Releases only this
 * worker's reservations, including unacknowledged moves; permanently refuses
 * new sends/status afterward. This call does not access the destroyed channel.
 */
int fabric_handoffs_worker_exited(struct fabric_handoffs *);
/* EBUSY while any reservation remains. Does not destroy borrowed objects. */
int fabric_handoffs_destroy(struct fabric_handoffs *);
#endif
