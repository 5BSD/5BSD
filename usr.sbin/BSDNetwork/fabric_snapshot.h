/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#ifndef BSDNETWORK_FABRIC_SNAPSHOT_H
#define BSDNETWORK_FABRIC_SNAPSHOT_H
#include <networkcmp.h>

#define FABRIC_SNAPSHOT_PAGE_MAX 16

/* Shared validation for captured and persisted metadata; no mutation. */
int fabric_snapshot_validate_network(const struct networkcmp_fabric_snapshot_network *);
int fabric_snapshot_validate_port(const struct networkcmp_fabric_snapshot_port *);

/* Zero-initialize for a new admitted session. All access is session-serialized. */
struct fabric_snapshot_session {
	struct networkcmp_fabric_snapshot *capture;
	uint64_t last_id;
};
struct fabric_snapshot_page {
	uint64_t snapshot_id, high_watermark;
	uint32_t total_networks, total_ports, next_offset;
	bool done;
	size_t nnetworks, nports;
	const struct networkcmp_fabric_snapshot_network *networks;
	const struct networkcmp_fabric_snapshot_port *ports;
};
/*
 * The reader takes the committed-state lock, copies complete metadata and its
 * event watermark, then releases the lock before returning. No allocation,
 * kernel operation or serialization belongs under that lock. Capacities come
 * from provider configuration, never from a wire request. Return errno or 0.
 */
typedef int fabric_snapshot_reader(void *,
    struct networkcmp_fabric_snapshot_network *, size_t,
    struct networkcmp_fabric_snapshot_port *, size_t,
    size_t *, size_t *, uint64_t *);

#ifdef FABRIC_SNAPSHOT_TESTING
void fabric_snapshot_test_fail_after(int);
#endif

/* Allocates before the reader; failure preserves the previous capture and ID. */
int fabric_snapshot_take(struct fabric_snapshot_session *, size_t, size_t,
    fabric_snapshot_reader *, void *);
/* Borrowed page views remain valid until successful replacement or close. */
int fabric_snapshot_read(const struct fabric_snapshot_session *, uint64_t,
    uint32_t, struct fabric_snapshot_page *);
/*
 * Request semantics for an already admitted, identity-checked agent session.
 * Zero ID requires offset zero and starts a capture; other IDs only read the
 * retained capture. Limits are provider configuration, not request fields.
 * The caller holds session serialization through reply encoding.
 */
int fabric_snapshot_request(struct fabric_snapshot_session *, uint64_t,
    uint32_t, size_t, size_t, fabric_snapshot_reader *, void *,
    struct fabric_snapshot_page *);
/* Release retained storage. A closed session must not be reused. */
void fabric_snapshot_close(struct fabric_snapshot_session *);
#endif
