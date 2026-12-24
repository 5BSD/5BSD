/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <sys/endian.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include "fabric_store.h"

/* Disk format v1, independent of C struct layout and native enum size. */
#define META_BYTES 32
#define NETWORK_BYTES 96
#define PORT_BYTES 144
#define UUID_BYTES 36
#define STORE_VERSION 1
static const unsigned char metadata_key = 0;
static const char *const table_names[FABRIC_STORE_TABLES] = {
	"fabric_metadata", "fabric_networks", "fabric_ports"
};
static const uint32_t key_sizes[FABRIC_STORE_TABLES] = {1, UUID_BYTES, UUID_BYTES};
static const uint32_t value_sizes[FABRIC_STORE_TABLES] = {META_BYTES, NETWORK_BYTES, PORT_BYTES};

struct fabric_store_reader {
	struct fabric_store store;
	struct mapstate_view *view;
	unsigned char boot_id[FABRIC_STORE_BOOT_BYTES];
};

static int
boot_valid(const unsigned char *id)
{
	size_t i;

	if (id != NULL)
		for (i = 0; i < FABRIC_STORE_BOOT_BYTES; i++)
			if (id[i] != 0)
				return (1);
	return (0);
}

/* The fixed-size record field is zero padded, including optional UUIDs. */
static int
uuid_copy(unsigned char *out, const char *id, int optional)
{
	size_t i;
	unsigned char c;

	memset(out, 0, UUID_BYTES + 1);
	if (id == NULL)
		return (EINVAL);
	if (optional && id[0] == '\0')
		return (0);
	if (strnlen(id, UUID_BYTES + 1) != UUID_BYTES)
		return (EINVAL);
	for (i = 0; i < UUID_BYTES; i++) {
		c = (unsigned char)id[i];
		if (i == 8 || i == 13 || i == 18 || i == 23) {
			if (c != '-')
				return (EINVAL);
		} else {
			if (c >= 'A' && c <= 'F')
				c += 'a' - 'A';
			if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
				return (EINVAL);
		}
		out[i] = c;
	}
	return (0);
}

static int
network_encode(const struct networkcmp_fabric_snapshot_network *n,
    unsigned char out[NETWORK_BYTES])
{
	int error;

	if ((error = fabric_snapshot_validate_network(n)) != 0)
		return (error);
	memset(out, 0, NETWORK_BYTES);
	if ((error = uuid_copy(out, n->net_id, 0)) != 0)
		return (error);
	memcpy(out + 37, n->physnet, strlen(n->physnet));
	le64enc(out + 72, n->net_gen);
	le32enc(out + 80, n->type);
	le32enc(out + 84, n->isolation);
	le16enc(out + 88, n->segmentation_id);
	le16enc(out + 90, n->mtu);
	le32enc(out + 92, n->error);
	return (0);
}

static int
port_encode(const struct networkcmp_fabric_snapshot_port *p,
    unsigned char out[PORT_BYTES])
{
	int error;

	if ((error = fabric_snapshot_validate_port(p)) != 0)
		return (error);
	memset(out, 0, PORT_BYTES);
	if ((error = uuid_copy(out, p->port_id, 0)) != 0 ||
	    (error = uuid_copy(out + 37, p->net_id, 1)) != 0 ||
	    (error = uuid_copy(out + 74, p->instance_uuid, 1)) != 0)
		return (error);
	le64enc(out + 112, p->plug_gen);
	le64enc(out + 120, p->binding_gen);
	le64enc(out + 128, p->port_gen);
	le32enc(out + 136, p->state);
	le32enc(out + 140, p->error);
	return (0);
}

int
fabric_store_tables(uint32_t networks, uint32_t ports,
    struct mapstate_table out[FABRIC_STORE_TABLES])
{
	struct mapstate_table tables[FABRIC_STORE_TABLES] = {0};
	size_t i;

	if (out == NULL || networks == 0 || ports == 0)
		return (EINVAL);
	if (networks > UINT32_MAX - ports)
		return (EOVERFLOW);
	for (i = 0; i < FABRIC_STORE_TABLES; i++) {
		tables[i].mt_name = table_names[i];
		tables[i].mt_kind = MAPSTATE_LIVE;
		tables[i].mt_flags = MAPSTATE_T_CRC;
		tables[i].mt_key_min = tables[i].mt_key_max = key_sizes[i];
		tables[i].mt_val_min = tables[i].mt_val_max = value_sizes[i];
		tables[i].mt_max_entries = i == 0 ? 1 : (i == 1 ? networks : ports);
	}
	memcpy(out, tables, sizeof(tables));
	return (0);
}

int
fabric_store_attach(struct mapstate *map, struct fabric_store *out)
{
	struct mapstate_table table;
	struct fabric_store candidate = { .map = map };
	uint32_t ids[FABRIC_STORE_TABLES];
	size_t i;
	int error;

	if (map == NULL || out == NULL)
		return (EINVAL);
	for (i = 0; i < FABRIC_STORE_TABLES; i++) {
		if ((error = mapstate_table(map, table_names[i], &ids[i])) != 0 ||
		    (error = mapstate_table_info(map, ids[i], &table)) != 0)
			return (error);
		if (table.mt_kind != MAPSTATE_LIVE || table.mt_flags != MAPSTATE_T_CRC ||
		    table.mt_key_min != key_sizes[i] || table.mt_key_max != key_sizes[i] ||
		    table.mt_val_min != value_sizes[i] || table.mt_val_max != value_sizes[i] ||
		    table.mt_max_entries == 0 || (i == 0 && table.mt_max_entries != 1))
			return (EPROTO);
	}
	candidate.metadata = ids[0];
	candidate.networks = ids[1];
	candidate.ports = ids[2];
	*out = candidate;
	return (0);
}

int
fabric_store_put_metadata(const struct fabric_store *store, struct mapstate_txn *tx,
    const unsigned char boot_id[FABRIC_STORE_BOOT_BYTES], uint64_t watermark)
{
	unsigned char value[META_BYTES] = {0};

	if (store == NULL || tx == NULL || !boot_valid(boot_id) || watermark == 0)
		return (EINVAL);
	le32enc(value, STORE_VERSION);
	memcpy(value + 8, boot_id, FABRIC_STORE_BOOT_BYTES);
	le64enc(value + 24, watermark);
	return (mapstate_put(tx, store->metadata, &metadata_key, sizeof(metadata_key),
	    value, sizeof(value)));
}

int
fabric_store_put_network(const struct fabric_store *store, struct mapstate_txn *tx,
    const struct networkcmp_fabric_snapshot_network *network)
{
	unsigned char value[NETWORK_BYTES];
	int error;

	if (store == NULL || tx == NULL)
		return (EINVAL);
	if ((error = network_encode(network, value)) != 0)
		return (error);
	return (mapstate_put(tx, store->networks, value, UUID_BYTES, value, sizeof(value)));
}

int
fabric_store_put_port(const struct fabric_store *store, struct mapstate_txn *tx,
    const struct networkcmp_fabric_snapshot_port *port)
{
	unsigned char value[PORT_BYTES];
	int error;

	if (store == NULL || tx == NULL)
		return (EINVAL);
	if ((error = port_encode(port, value)) != 0)
		return (error);
	return (mapstate_put(tx, store->ports, value, UUID_BYTES, value, sizeof(value)));
}

static int
delete_record(const struct fabric_store *store, struct mapstate_txn *tx,
    uint32_t table, const char *id)
{
	unsigned char key[UUID_BYTES + 1];
	int error;

	if (store == NULL || tx == NULL)
		return (EINVAL);
	if ((error = uuid_copy(key, id, 0)) != 0)
		return (error);
	return (mapstate_del(tx, table, key, UUID_BYTES, NULL, 0));
}

int
fabric_store_delete_network(const struct fabric_store *store, struct mapstate_txn *tx,
    const char id[37])
{
	return (delete_record(store, tx, store != NULL ? store->networks : 0, id));
}

int
fabric_store_delete_port(const struct fabric_store *store, struct mapstate_txn *tx,
    const char id[37])
{
	return (delete_record(store, tx, store != NULL ? store->ports : 0, id));
}

int
fabric_store_reader_create(const struct fabric_store *store,
    const unsigned char boot_id[FABRIC_STORE_BOOT_BYTES], struct fabric_store_reader **out)
{
	struct fabric_store_reader *reader;
	int error;

	if (store == NULL || store->map == NULL || out == NULL || !boot_valid(boot_id))
		return (EINVAL);
	reader = calloc(1, sizeof(*reader));
	if (reader == NULL)
		return (ENOMEM);
	reader->store = *store;
	memcpy(reader->boot_id, boot_id, sizeof(reader->boot_id));
	error = mapstate_view_alloc(store->map, &reader->view);
	if (error != 0) {
		free(reader);
		return (error);
	}
	*out = reader;
	return (0);
}

void
fabric_store_reader_destroy(struct fabric_store_reader *reader)
{
	if (reader == NULL)
		return;
	mapstate_view_free(reader->view);
	free(reader);
}

struct capture_arrays {
	struct networkcmp_fabric_snapshot_network *networks;
	struct networkcmp_fabric_snapshot_port *ports;
	size_t max_networks, max_ports, nnetworks, nports;
};

static int
read_network(const void *key, size_t klen, const void *value, size_t vlen, void *arg)
{
	struct capture_arrays *arrays = arg;
	struct networkcmp_fabric_snapshot_network n = {0};
	const unsigned char *v = value;
	unsigned char encoded[NETWORK_BYTES];

	if (klen != UUID_BYTES || vlen != NETWORK_BYTES)
		return (EPROTO);
	if (arrays->nnetworks == arrays->max_networks)
		return (E2BIG);
	memcpy(n.net_id, v, sizeof(n.net_id));
	memcpy(n.physnet, v + 37, sizeof(n.physnet));
	n.net_gen = le64dec(v + 72);
	n.type = le32dec(v + 80);
	n.isolation = le32dec(v + 84);
	n.segmentation_id = le16dec(v + 88);
	n.mtu = le16dec(v + 90);
	n.error = le32dec(v + 92);
	if (network_encode(&n, encoded) != 0 || memcmp(encoded, v, sizeof(encoded)) != 0 ||
	    memcmp(encoded, key, UUID_BYTES) != 0)
		return (EPROTO);
	arrays->networks[arrays->nnetworks++] = n;
	return (0);
}

static int
read_port(const void *key, size_t klen, const void *value, size_t vlen, void *arg)
{
	struct capture_arrays *arrays = arg;
	struct networkcmp_fabric_snapshot_port p = {0};
	const unsigned char *v = value;
	unsigned char encoded[PORT_BYTES];

	if (klen != UUID_BYTES || vlen != PORT_BYTES)
		return (EPROTO);
	if (arrays->nports == arrays->max_ports)
		return (E2BIG);
	memcpy(p.port_id, v, sizeof(p.port_id));
	memcpy(p.net_id, v + 37, sizeof(p.net_id));
	memcpy(p.instance_uuid, v + 74, sizeof(p.instance_uuid));
	p.plug_gen = le64dec(v + 112);
	p.binding_gen = le64dec(v + 120);
	p.port_gen = le64dec(v + 128);
	p.state = le32dec(v + 136);
	p.error = le32dec(v + 140);
	if (port_encode(&p, encoded) != 0 || memcmp(encoded, v, sizeof(encoded)) != 0 ||
	    memcmp(encoded, key, UUID_BYTES) != 0)
		return (EPROTO);
	arrays->ports[arrays->nports++] = p;
	return (0);
}

/* libmapstate's CRC policy is cache-like: damaged rows read as absent.
 * Fabric state is authoritative, so no successful capture may hide a row.
 * A store-wide observed mismatch poisons capture until recovery replaces the
 * store. This deliberately also refuses damage observed by another reader.
 * Call outside the view: stats itself opens a temporary read transaction.
 */
static int
store_integrity(const struct fabric_store *store)
{
	struct mapstate_stats stats;
	int error;

	if ((error = mapstate_stats(store->map, &stats)) != 0)
		return (error);
	return (stats.st_crc_mismatch != 0 ? EINTEGRITY : 0);
}

int
fabric_store_read(void *arg, struct networkcmp_fabric_snapshot_network *networks,
    size_t max_networks, struct networkcmp_fabric_snapshot_port *ports,
    size_t max_ports, size_t *nnetworks, size_t *nports, uint64_t *watermark)
{
	struct fabric_store_reader *reader = arg;
	struct capture_arrays arrays = { .networks = networks, .ports = ports,
	    .max_networks = max_networks, .max_ports = max_ports };
	const void *value;
	const unsigned char *meta;
	size_t length;
	uint64_t sequence = 0;
	int error, integrity_error;

	if (reader == NULL || nnetworks == NULL || nports == NULL || watermark == NULL ||
	    (networks == NULL && max_networks != 0) || (ports == NULL && max_ports != 0))
		return (EINVAL);
	if ((error = store_integrity(&reader->store)) != 0)
		return (error);
	if ((error = mapstate_view_begin(reader->view)) != 0)
		return (error);
	error = mapstate_get(reader->view, reader->store.metadata, &metadata_key,
	    sizeof(metadata_key), &value, &length);
	if (error != 0)
		goto done;
	meta = value;
	if (length != META_BYTES || le32dec(meta) != STORE_VERSION || le32dec(meta + 4) != 0 ||
	    !boot_valid(meta + 8) || (sequence = le64dec(meta + 24)) == 0) {
		error = EPROTO;
		goto done;
	}
	if (memcmp(meta + 8, reader->boot_id, FABRIC_STORE_BOOT_BYTES) != 0) {
		error = ESTALE;
		goto done;
	}
	error = mapstate_iter(reader->view, reader->store.networks, NULL, 0, read_network, &arrays);
	if (error == 0)
		error = mapstate_iter(reader->view, reader->store.ports, NULL, 0, read_port, &arrays);
done:
	mapstate_view_end(reader->view);
	integrity_error = store_integrity(&reader->store);
	if (integrity_error == EINTEGRITY || error == 0)
		error = integrity_error;
	if (error == 0) {
		*nnetworks = arrays.nnetworks;
		*nports = arrays.nports;
		*watermark = sequence;
	}
	return (error);
}
