/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
/* Real libmapstate transactions. Guest-only, like lib/libmapstate/tests. */
#include <errno.h>
#include <string.h>
#include <atf-c.h>
#include "fabric_store.h"

ATF_TC_WITHOUT_HEAD(transaction_visibility);
ATF_TC_BODY(transaction_visibility, tc)
{
	struct mapstate_table tables[FABRIC_STORE_TABLES];
	struct mapstate_schema schema = { .ms_name = "fabric_test",
	    .ms_ntables = FABRIC_STORE_TABLES, .ms_tables = tables,
	    .ms_readers = 1, /* One preallocated Snapshot reader. */
	    .ms_unclean_max = 1, /* Anonymous store: recovery never runs. */
	    .ms_queue_max = 1 /* Synchronous transactions; no writer queue. */ };
	struct mapstate *map;
	struct mapstate_txn *tx;
	struct fabric_store store;
	struct fabric_store_reader *reader;
	struct fabric_snapshot_session session = {0};
	struct fabric_snapshot_page page;
	unsigned char boot[FABRIC_STORE_BOOT_BYTES] = {1};
	struct networkcmp_fabric_snapshot_network network = {
	    .net_gen = 1, .type = NETWORKCMP_FABRIC_NETWORK_LOCAL,
	    .isolation = NETWORKCMP_FABRIC_ISOLATION_VNET, .mtu = 1500,
	    .net_id = "00000000-0000-0000-0000-000000000001" };
	struct networkcmp_fabric_snapshot_port port = {
	    .port_id = "00000000-0000-0000-0000-000000000002",
	    .net_id = "00000000-0000-0000-0000-000000000001",
	    .instance_uuid = "00000000-0000-0000-0000-000000000003",
	    .state = NETWORKCMP_FABRIC_SNAPSHOT_BOUND,
	    .plug_gen = 1, .binding_gen = 2, .port_gen = 3 };
	uint64_t previous;

	ATF_REQUIRE_EQ(0, fabric_store_tables(2, 3, tables));
	ATF_REQUIRE_EQ(0, mapstate_open_anon(&schema, &map));
	ATF_REQUIRE_EQ(0, fabric_store_attach(map, &store));
	ATF_REQUIRE_EQ(0, mapstate_txn_begin(map, &tx));
	ATF_REQUIRE_EQ(0, fabric_store_put_metadata(&store, tx, boot, 10));
	ATF_REQUIRE_EQ(0, fabric_store_put_network(&store, tx, &network));
	ATF_REQUIRE_EQ(0, fabric_store_put_port(&store, tx, &port));
	ATF_REQUIRE_EQ(0, mapstate_txn_commit(tx));
	ATF_REQUIRE_EQ(0, fabric_store_reader_create(&store, boot, &reader));
	ATF_REQUIRE_EQ(0, fabric_snapshot_request(&session, 0, 0, 2, 3,
	    fabric_store_read, reader, &page));
	ATF_CHECK_EQ(10, page.high_watermark);
	ATF_CHECK_EQ(3, page.ports[0].port_gen);

	/* Neither half of an uncommitted mutation is visible to Snapshot. */
	port.port_gen = 8;
	ATF_REQUIRE_EQ(0, mapstate_txn_begin(map, &tx));
	ATF_REQUIRE_EQ(0, fabric_store_put_port(&store, tx, &port));
	ATF_REQUIRE_EQ(0, fabric_store_put_metadata(&store, tx, boot, 11));
	ATF_REQUIRE_EQ(0, fabric_snapshot_request(&session, 0, 0, 2, 3,
	    fabric_store_read, reader, &page));
	ATF_CHECK_EQ(10, page.high_watermark);
	ATF_CHECK_EQ(3, page.ports[0].port_gen);
	mapstate_txn_abort(tx);
	ATF_REQUIRE_EQ(0, fabric_snapshot_request(&session, 0, 0, 2, 3,
	    fabric_store_read, reader, &page));
	ATF_CHECK_EQ(10, page.high_watermark);
	ATF_CHECK_EQ(3, page.ports[0].port_gen);

	ATF_REQUIRE_EQ(0, mapstate_txn_begin(map, &tx));
	ATF_REQUIRE_EQ(0, fabric_store_put_port(&store, tx, &port));
	ATF_REQUIRE_EQ(0, fabric_store_put_metadata(&store, tx, boot, 11));
	ATF_REQUIRE_EQ(0, mapstate_txn_commit(tx));
	ATF_REQUIRE_EQ(0, fabric_snapshot_request(&session, 0, 0, 2, 3,
	    fabric_store_read, reader, &page));
	ATF_CHECK_EQ(11, page.high_watermark);
	ATF_CHECK_EQ(8, page.ports[0].port_gen);

	ATF_REQUIRE_EQ(0, mapstate_txn_begin(map, &tx));
	ATF_REQUIRE_EQ(0, fabric_store_delete_port(&store, tx, port.port_id));
	ATF_REQUIRE_EQ(0, fabric_store_delete_network(&store, tx, network.net_id));
	ATF_REQUIRE_EQ(0, fabric_store_put_metadata(&store, tx, boot, 12));
	ATF_REQUIRE_EQ(0, mapstate_txn_commit(tx));
	ATF_REQUIRE_EQ(0, fabric_snapshot_request(&session, 0, 0, 2, 3,
	    fabric_store_read, reader, &page));
	ATF_CHECK_EQ(12, page.high_watermark);
	ATF_CHECK_EQ(0, page.nports);
	ATF_CHECK_EQ(0, page.nnetworks);
	previous = page.snapshot_id;

	/* Reader cannot quietly serve records from a different boot. */
	boot[0] = 2;
	ATF_REQUIRE_EQ(0, mapstate_txn_begin(map, &tx));
	ATF_REQUIRE_EQ(0, fabric_store_put_metadata(&store, tx, boot, 1));
	ATF_REQUIRE_EQ(0, mapstate_txn_commit(tx));
	ATF_CHECK_EQ(ESTALE, fabric_snapshot_request(&session, 0, 0, 2, 3,
	    fabric_store_read, reader, &page));
	ATF_CHECK_EQ(previous, page.snapshot_id);
	fabric_snapshot_close(&session);
	fabric_store_reader_destroy(reader);
	ATF_REQUIRE_EQ(0, mapstate_close(map));
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, transaction_visibility);
	return (atf_no_error());
}
