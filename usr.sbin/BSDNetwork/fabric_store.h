/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#ifndef BSDNETWORK_FABRIC_STORE_H
#define BSDNETWORK_FABRIC_STORE_H
#include <mapstate.h>
#include "fabric_snapshot.h"

#define FABRIC_STORE_TABLES 3
#define FABRIC_STORE_BOOT_BYTES 16
struct fabric_store {
	struct mapstate *map;
	uint32_t metadata, networks, ports;
};
struct fabric_store_reader;
/* Add these tables to the worker's full libmapstate schema. They hold
 * committed Snapshot metadata, not policy bodies, keeper slots or journals.
 * Limits come from configuration. Records use explicit little-endian fields,
 * fixed byte offsets, zero reserved bytes and canonical lowercase UUID keys.
 */
int fabric_store_tables(uint32_t max_networks, uint32_t max_ports,
    struct mapstate_table [FABRIC_STORE_TABLES]);
/* Borrow an already-open store; verify table shapes before binding. */
int fabric_store_attach(struct mapstate *, struct fabric_store *);
/* These writes participate in the caller's ONE transaction with journal,
 * events and object state. Caller must abort that transaction on any error,
 * and advance the watermark when committing a mutation. No helper commits.
 */
int fabric_store_put_metadata(const struct fabric_store *, struct mapstate_txn *,
    const unsigned char boot_id[FABRIC_STORE_BOOT_BYTES], uint64_t watermark);
int fabric_store_put_network(const struct fabric_store *, struct mapstate_txn *,
    const struct networkcmp_fabric_snapshot_network *);
int fabric_store_put_port(const struct fabric_store *, struct mapstate_txn *,
    const struct networkcmp_fabric_snapshot_port *);
int fabric_store_delete_network(const struct fabric_store *, struct mapstate_txn *,
    const char id[37]);
int fabric_store_delete_port(const struct fabric_store *, struct mapstate_txn *,
    const char id[37]);
/* Allocate a view before capture; one reader per concurrent pool thread.
 * Reader borrows the store, and must be destroyed before mapstate_close.
 */
int fabric_store_reader_create(const struct fabric_store *,
    const unsigned char boot_id[FABRIC_STORE_BOOT_BYTES],
    struct fabric_store_reader **);
void fabric_store_reader_destroy(struct fabric_store_reader *);
/* fabric_snapshot_reader callback: metadata and both tables from ONE view;
 * closes the view on all paths before reply serialization/blocking work.
 * Output arrays are scratch on error; counts/watermark publish only on success.
 * EINTEGRITY if this open store has observed any CRC mismatch, including
 * a row libmapstate skipped during capture. Stats errors also prevent success.
 * This is detection, not repair; startup/recovery must reconcile the store.
 * ESTALE for a previous boot. Startup owns discarding/reconciling old state.
 */
int fabric_store_read(void *, struct networkcmp_fabric_snapshot_network *, size_t,
    struct networkcmp_fabric_snapshot_port *, size_t, size_t *, size_t *, uint64_t *);
#endif
