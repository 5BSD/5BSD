/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <sys/endian.h>
#include <errno.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <atf-c.h>
#include "fabric_store.h"

/* An in-memory mapstate boundary fixture, NOT a test of LMDB durability. */
struct row { unsigned char key[36], value[144]; size_t klen, vlen; bool present; };
struct mapstate { struct row rows[3]; };
struct mapstate_view { struct mapstate image; bool active; };
struct mapstate_txn { int unused; };
static struct mapstate committed;
static struct mapstate_txn transaction;
static struct mapstate_table definitions[FABRIC_STORE_TABLES];
static int begins, ends, alloc_error, begin_error, get_error, iter_error;
static bool commit_during_read;
static uint64_t crc_mismatches;
static uint32_t crc_skip_table;
static int stats_calls, stats_error_call;

int
mapstate_stats(struct mapstate *map, struct mapstate_stats *out)
{
	ATF_CHECK(map == &committed);
	stats_calls++;
	if (stats_error_call == stats_calls)
		return (EIO);
	memset(out, 0, sizeof(*out));
	out->st_crc_mismatch = crc_mismatches;
	return (0);
}
static const unsigned char boot_id[FABRIC_STORE_BOOT_BYTES] = {1, 2, 3};
static const char uuid[] = "ABCDEF00-0000-0000-0000-000000000001";
static const char lower_uuid[] = "abcdef00-0000-0000-0000-000000000001";

static size_t
index_of(uint32_t id)
{
	ATF_REQUIRE(id == 10 || id == 20 || id == 30);
	return (id / 10 - 1);
}
int
mapstate_table(struct mapstate *map, const char *name, uint32_t *id)
{
	size_t i;
	ATF_CHECK(map == &committed);
	for (i = 0; i < FABRIC_STORE_TABLES; i++)
		if (strcmp(definitions[i].mt_name, name) == 0) {
			*id = (i + 1) * 10;
			return (0);
		}
	return (ENOENT);
}
int
mapstate_table_info(struct mapstate *map, uint32_t id, struct mapstate_table *out)
{
	ATF_CHECK(map == &committed);
	*out = definitions[index_of(id)];
	return (0);
}
int
mapstate_put(struct mapstate_txn *tx, uint32_t id, const void *key, size_t klen,
    const void *value, size_t vlen)
{
	struct row *row = &committed.rows[index_of(id)];
	ATF_CHECK(tx == &transaction);
	ATF_REQUIRE(klen <= sizeof(row->key) && vlen <= sizeof(row->value));
	memcpy(row->key, key, klen);
	memcpy(row->value, value, vlen);
	row->klen = klen;
	row->vlen = vlen;
	row->present = true;
	return (0);
}
int
mapstate_del(struct mapstate_txn *tx, uint32_t id, const void *key, size_t klen,
    const void *value, size_t vlen)
{
	struct row *row = &committed.rows[index_of(id)];
	ATF_CHECK(tx == &transaction);
	ATF_CHECK(value == NULL && vlen == 0);
	if (!row->present || klen != row->klen || memcmp(key, row->key, klen) != 0)
		return (ENOENT);
	row->present = false;
	return (0);
}
int
mapstate_view_alloc(struct mapstate *map, struct mapstate_view **out)
{
	ATF_CHECK(map == &committed);
	if (alloc_error != 0)
		return (alloc_error);
	*out = calloc(1, sizeof(**out));
	return (*out != NULL ? 0 : ENOMEM);
}
int
mapstate_view_begin(struct mapstate_view *view)
{
	ATF_CHECK(!view->active);
	if (begin_error != 0)
		return (begin_error);
	view->image = committed;
	view->active = true;
	begins++;
	return (0);
}
void
mapstate_view_end(struct mapstate_view *view)
{
	ATF_CHECK(view->active);
	view->active = false;
	ends++;
}
void
mapstate_view_free(struct mapstate_view *view)
{
	ATF_CHECK(!view->active);
	free(view);
}
int
mapstate_get(struct mapstate_view *view, uint32_t id, const void *key, size_t klen,
    const void **out, size_t *length)
{
	struct row *row = &view->image.rows[index_of(id)];
	ATF_CHECK(view->active);
	if (get_error != 0)
		return (get_error);
	if (id == crc_skip_table) {
		crc_mismatches++;
		return (ENOENT);
	}
	if (!row->present || row->klen != klen || memcmp(row->key, key, klen) != 0)
		return (ENOENT);
	*out = row->value;
	*length = row->vlen;
	return (0);
}
int
mapstate_iter(struct mapstate_view *view, uint32_t id, const void *from, size_t length,
    int (*callback)(const void *, size_t, const void *, size_t, void *), void *arg)
{
	struct row *row = &view->image.rows[index_of(id)];
	ATF_CHECK(view->active);
	ATF_CHECK(from == NULL && length == 0);
	if (iter_error != 0)
		return (iter_error);
	if (id == crc_skip_table) {
		crc_mismatches++;
		return (0); /* Production mapstate_iter skips a CRC-damaged row. */
	}
	if (commit_during_read) {
		/* A later commit changes both metadata and ports; this view stays old. */
		le64enc(committed.rows[0].value + 24, 99);
		le64enc(committed.rows[2].value + 128, 99);
		commit_during_read = false;
	}
	return (row->present ? callback(row->key, row->klen, row->value, row->vlen, arg) : 0);
}

static struct fabric_store
setup(void)
{
	struct fabric_store store;
	struct networkcmp_fabric_snapshot_network n = { .net_gen = 7,
	    .type = NETWORKCMP_FABRIC_NETWORK_VLAN,
	    .isolation = NETWORKCMP_FABRIC_ISOLATION_VNET, .mtu = 1500, .segmentation_id = 123 };
	struct networkcmp_fabric_snapshot_port p = { .state = NETWORKCMP_FABRIC_SNAPSHOT_BOUND,
	    .plug_gen = 3, .binding_gen = 4, .port_gen = 5 };

	memset(&committed, 0, sizeof(committed));
	begins = ends = alloc_error = begin_error = get_error = iter_error = 0;
	commit_during_read = false;
	crc_mismatches = crc_skip_table = 0;
	stats_calls = stats_error_call = 0;
	ATF_REQUIRE_EQ(0, fabric_store_tables(2, 3, definitions));
	ATF_REQUIRE_EQ(0, fabric_store_attach(&committed, &store));
	strlcpy(n.net_id, uuid, sizeof(n.net_id));
	strlcpy(n.physnet, "uplink", sizeof(n.physnet));
	strlcpy(p.port_id, uuid, sizeof(p.port_id));
	strlcpy(p.net_id, uuid, sizeof(p.net_id));
	strlcpy(p.instance_uuid, uuid, sizeof(p.instance_uuid));
	ATF_REQUIRE_EQ(0, fabric_store_put_metadata(&store, &transaction, boot_id, 10));
	ATF_REQUIRE_EQ(0, fabric_store_put_network(&store, &transaction, &n));
	ATF_REQUIRE_EQ(0, fabric_store_put_port(&store, &transaction, &p));
	return (store);
}

ATF_TC_WITHOUT_HEAD(roundtrip);
ATF_TC_BODY(roundtrip, tc)
{
	struct fabric_store store = setup();
	struct fabric_store_reader *reader;
	struct fabric_snapshot_session session = {0};
	struct fabric_snapshot_page page;

	ATF_CHECK_EQ(1, le32dec(committed.rows[0].value));
	ATF_CHECK_EQ(10, le64dec(committed.rows[0].value + 24));
	ATF_CHECK_EQ(7, le64dec(committed.rows[1].value + 72));
	ATF_CHECK_EQ(123, le16dec(committed.rows[1].value + 88));
	ATF_CHECK_EQ(5, le64dec(committed.rows[2].value + 128));
	ATF_REQUIRE_EQ(0, fabric_store_reader_create(&store, boot_id, &reader));
	ATF_REQUIRE_EQ(0, fabric_snapshot_request(&session, 0, 0, 2, 3,
	    fabric_store_read, reader, &page));
	ATF_CHECK_EQ(1, page.nnetworks);
	ATF_CHECK_EQ(1, page.nports);
	ATF_CHECK_EQ(10, page.high_watermark);
	ATF_CHECK_STREQ(lower_uuid, page.networks[0].net_id);
	ATF_CHECK_STREQ("uplink", page.networks[0].physnet);
	ATF_CHECK_EQ(1500, page.networks[0].mtu);
	ATF_CHECK_EQ(5, page.ports[0].port_gen);
	ATF_CHECK_EQ(1, begins);
	ATF_CHECK_EQ(begins, ends);
	ATF_REQUIRE_EQ(0, fabric_store_delete_network(&store, &transaction, uuid));
	ATF_REQUIRE_EQ(0, fabric_store_delete_port(&store, &transaction, uuid));
	ATF_REQUIRE_EQ(0, fabric_snapshot_request(&session, 0, 0, 2, 3,
	    fabric_store_read, reader, &page));
	ATF_CHECK_EQ(0, page.nnetworks);
	ATF_CHECK_EQ(0, page.nports);
	fabric_snapshot_close(&session);
	fabric_store_reader_destroy(reader);
}

ATF_TC_WITHOUT_HEAD(one_view);
ATF_TC_BODY(one_view, tc)
{
	struct fabric_store store = setup();
	struct fabric_store_reader *reader;
	struct fabric_snapshot_session session = {0};
	struct fabric_snapshot_page page;

	ATF_REQUIRE_EQ(0, fabric_store_reader_create(&store, boot_id, &reader));
	commit_during_read = true;
	ATF_REQUIRE_EQ(0, fabric_snapshot_request(&session, 0, 0, 2, 3,
	    fabric_store_read, reader, &page));
	ATF_CHECK_EQ(10, page.high_watermark);
	ATF_CHECK_EQ(5, page.ports[0].port_gen);
	ATF_CHECK_EQ(1, begins);
	ATF_CHECK_EQ(1, ends);
	ATF_REQUIRE_EQ(0, fabric_snapshot_request(&session, 0, 0, 2, 3,
	    fabric_store_read, reader, &page));
	ATF_CHECK_EQ(99, page.high_watermark);
	ATF_CHECK_EQ(99, page.ports[0].port_gen);
	ATF_CHECK_EQ(2, begins);
	ATF_CHECK_EQ(2, ends);
	fabric_snapshot_close(&session);
	fabric_store_reader_destroy(reader);
}

ATF_TC_WITHOUT_HEAD(read_failures);
ATF_TC_BODY(read_failures, tc)
{
	struct fabric_store store = setup();
	struct fabric_store_reader *reader;
	struct fabric_snapshot_session session = {0};
	struct fabric_snapshot_page page, saved;
	struct mapstate original = committed;
	uint64_t old_id;
	int errors[] = { EPROTO, ESTALE, EPROTO, EPROTO, EPROTO, ENOENT, EIO, EIO, EIO, EPROTO };
	size_t i;

	ATF_REQUIRE_EQ(0, fabric_store_reader_create(&store, boot_id, &reader));
	ATF_REQUIRE_EQ(0, fabric_snapshot_request(&session, 0, 0, 2, 3,
	    fabric_store_read, reader, &page));
	saved = page;
	old_id = page.snapshot_id;
	for (i = 0; i < sizeof(errors) / sizeof(errors[0]); i++) {
		committed = original;
		begin_error = get_error = iter_error = 0;
		switch (i) {
		case 0: committed.rows[0].value[4] = 1; break;
		case 1: committed.rows[0].value[8] = 2; break;
		case 2: committed.rows[1].value[69] = 1; break;
		case 3: committed.rows[2].key[0] = 'b'; break;
		case 4: committed.rows[2].vlen--; break;
		case 5: committed.rows[0].present = false; break;
		case 6: get_error = EIO; break;
		case 7: iter_error = EIO; break;
		case 8: begin_error = EIO; break;
		case 9: memset(committed.rows[0].value + 8, 0, FABRIC_STORE_BOOT_BYTES); break;
		}
		ATF_CHECK_EQ(errors[i], fabric_snapshot_request(&session, 0, 0, 2, 3,
		    fabric_store_read, reader, &page));
		ATF_CHECK_EQ(0, memcmp(&saved, &page, sizeof(page)));
		ATF_CHECK_EQ(old_id, session.last_id);
		ATF_CHECK_EQ(begins, ends);
	}
	committed = original;
	begin_error = get_error = iter_error = 0;
	ATF_CHECK_EQ(E2BIG, fabric_snapshot_request(&session, 0, 0, 0, 3,
	    fabric_store_read, reader, &page));
	ATF_CHECK_EQ(old_id, session.last_id);
	ATF_CHECK_EQ(begins, ends);
	fabric_snapshot_close(&session);
	fabric_store_reader_destroy(reader);
}

ATF_TC_WITHOUT_HEAD(schema_and_arguments);
ATF_TC_BODY(schema_and_arguments, tc)
{
	struct fabric_store store = setup(), old = store;
	struct fabric_store_reader *reader = NULL;
	struct mapstate_table tables[FABRIC_STORE_TABLES], saved[FABRIC_STORE_TABLES];
	unsigned char zero[FABRIC_STORE_BOOT_BYTES] = {0};

	memset(tables, 0xa5, sizeof(tables));
	memcpy(saved, tables, sizeof(saved));
	ATF_CHECK_EQ(EINVAL, fabric_store_tables(0, 3, tables));
	ATF_CHECK_EQ(0, memcmp(tables, saved, sizeof(tables)));
	ATF_CHECK_EQ(EOVERFLOW, fabric_store_tables(UINT32_MAX, 1, tables));
	ATF_CHECK_EQ(0, memcmp(tables, saved, sizeof(tables)));
	definitions[1].mt_flags |= MAPSTATE_T_EVICT;
	ATF_CHECK_EQ(EPROTO, fabric_store_attach(&committed, &store));
	ATF_CHECK_EQ(0, memcmp(&store, &old, sizeof(store)));
	ATF_CHECK_EQ(EINVAL, fabric_store_put_metadata(&store, &transaction, zero, 1));
	ATF_CHECK_EQ(EINVAL, fabric_store_put_metadata(&store, &transaction, boot_id, 0));
	ATF_CHECK_EQ(EINVAL, fabric_store_put_network(NULL, &transaction, NULL));
	ATF_CHECK_EQ(EINVAL, fabric_store_put_port(&store, NULL, NULL));
	ATF_CHECK_EQ(EINVAL, fabric_store_delete_network(&store, &transaction, "bad"));
	ATF_CHECK_EQ(EINVAL, fabric_store_reader_create(&store, zero, &reader));
	alloc_error = ENOMEM;
	ATF_CHECK_EQ(ENOMEM, fabric_store_reader_create(&store, boot_id, &reader));
	ATF_CHECK(reader == NULL);
	fabric_store_reader_destroy(NULL);
}

ATF_TC_WITHOUT_HEAD(crc_damage_refuses_capture);
ATF_TC_BODY(crc_damage_refuses_capture, tc)
{
	struct fabric_store store;
	struct fabric_store_reader *reader;
	struct fabric_snapshot_session session;
	struct fabric_snapshot_page page, saved;
	struct networkcmp_fabric_snapshot_network network;
	struct networkcmp_fabric_snapshot_port port;
	size_t networks, ports;
	uint64_t watermark;
	int scenario, expected;

	for (scenario = 0; scenario < 6; scenario++) {
		store = setup();
		memset(&session, 0, sizeof(session));
		ATF_REQUIRE_EQ(0, fabric_store_reader_create(&store, boot_id, &reader));
		ATF_REQUIRE_EQ(0, fabric_snapshot_request(&session, 0, 0, 2, 3,
		    fabric_store_read, reader, &page));
		saved = page;
		expected = scenario < 4 ? EINTEGRITY : EIO;
		switch (scenario) {
		case 0: crc_skip_table = 20; break;
		case 1: crc_skip_table = 30; break;
		case 2: crc_skip_table = 10; break;
		case 3: crc_mismatches = 1; break;
		case 4: stats_error_call = stats_calls + 1; break;
		case 5: stats_error_call = stats_calls + 2; break;
		}
		ATF_CHECK_EQ(expected, fabric_snapshot_request(&session, 0, 0, 2, 3,
		    fabric_store_read, reader, &page));
		ATF_CHECK_EQ(0, memcmp(&saved, &page, sizeof(page)));
		ATF_CHECK_EQ(saved.snapshot_id, session.last_id);
		ATF_CHECK_EQ(begins, ends);
		/* A failed replacement must not invalidate the previous capture. */
		ATF_REQUIRE_EQ(0, fabric_snapshot_request(&session, saved.snapshot_id,
		    0, 2, 3, fabric_store_read, reader, &page));
		ATF_CHECK_EQ(0, memcmp(&saved, &page, sizeof(page)));
		if (scenario < 4) {
			/* Even a later read which skips no row cannot clear observed damage. */
			crc_skip_table = 0;
			networks = 123; ports = 456; watermark = 789;
			ATF_CHECK_EQ(EINTEGRITY, fabric_store_read(reader, &network, 1,
			    &port, 1, &networks, &ports, &watermark));
			ATF_CHECK_EQ(123, networks);
			ATF_CHECK_EQ(456, ports);
			ATF_CHECK_EQ(789, watermark);
		}
		fabric_snapshot_close(&session);
		fabric_store_reader_destroy(reader);
	}
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, roundtrip);
	ATF_TP_ADD_TC(tp, one_view);
	ATF_TP_ADD_TC(tp, read_failures);
	ATF_TP_ADD_TC(tp, schema_and_arguments);
	ATF_TP_ADD_TC(tp, crc_damage_refuses_capture);
	return (atf_no_error());
}
