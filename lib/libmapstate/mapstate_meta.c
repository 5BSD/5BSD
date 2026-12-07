/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Layouts (the epoch file, the ms.meta header, table descriptors), the
 * schema digest and checks, the record framing, and the map size.
 */

#include <sys/param.h>
#include <sys/endian.h>

#include <errno.h>
#include <limits.h>
#include <sha256.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "mapstate_impl.h"

/* The suffixes the store's names in dirfd carry (mapstate(3), FILES). */
static const char *const ms_suffixes[] = {
	".epoch", ".new", ".corrupt"
};

void
ms_epoch_encode(const struct ms_epoch *e, uint8_t b[EP_SIZE])
{

	memset(b, 0, EP_SIZE);
	memcpy(b + EP_OFF_MAGIC, EP_MAGIC, sizeof(EP_MAGIC));
	le64enc(b + EP_OFF_OPEN, e->open_seq);
	le64enc(b + EP_OFF_CLEAN, e->clean_seq);
	memcpy(b + EP_OFF_BOOTID, e->boot_id, MS_BOOTID_LEN);
	memcpy(b + EP_OFF_FSTYPE, e->fstype, MS_FSTYPE_LEN);
	le32enc(b + EP_OFF_UNCLEAN, e->unclean_starts);
	le32enc(b + EP_OFF_VERIFY, e->verify_in_progress);
	ms_crc32c_init();
	le32enc(b + EP_OFF_CRC, ms_crc32c(0, b, EP_OFF_CRC));
}

/* 0, or EINTEGRITY for a bad magic or CRC. */
int
ms_epoch_decode(const uint8_t b[EP_SIZE], struct ms_epoch *e)
{

	if (memcmp(b + EP_OFF_MAGIC, EP_MAGIC, sizeof(EP_MAGIC)) != 0)
		return (EINTEGRITY);
	ms_crc32c_init();
	if (le32dec(b + EP_OFF_CRC) != ms_crc32c(0, b, EP_OFF_CRC))
		return (EINTEGRITY);
	e->open_seq = le64dec(b + EP_OFF_OPEN);
	e->clean_seq = le64dec(b + EP_OFF_CLEAN);
	memcpy(e->boot_id, b + EP_OFF_BOOTID, MS_BOOTID_LEN);
	memcpy(e->fstype, b + EP_OFF_FSTYPE, MS_FSTYPE_LEN);
	e->unclean_starts = le32dec(b + EP_OFF_UNCLEAN);
	e->verify_in_progress = le32dec(b + EP_OFF_VERIFY);
	return (0);
}

void
ms_hdr_encode(const struct ms_hdr *h, uint8_t b[HDR_SIZE])
{

	memset(b, 0, HDR_SIZE);
	memcpy(b + HDR_OFF_MAGIC, HDR_MAGIC, sizeof(HDR_MAGIC));
	le64enc(b + HDR_OFF_COMPAT, h->feat[MAPSTATE_F_COMPAT]);
	le64enc(b + HDR_OFF_ROCOMPAT, h->feat[MAPSTATE_F_RO_COMPAT]);
	le64enc(b + HDR_OFF_INCOMPAT, h->feat[MAPSTATE_F_INCOMPAT]);
	le64enc(b + HDR_OFF_CLEAN, h->clean_seq);
	le64enc(b + HDR_OFF_COMMIT, h->commit_seq);
	le64enc(b + HDR_OFF_WMASK, h->writer_mask);
	memcpy(b + HDR_OFF_DIGEST, h->digest, MS_SHA256_LEN);
}

/* 0, or EINTEGRITY for a garbled header (a later layout may be longer). */
int
ms_hdr_decode(const uint8_t *b, size_t len, struct ms_hdr *h)
{

	if (len < HDR_SIZE ||
	    memcmp(b + HDR_OFF_MAGIC, HDR_MAGIC, sizeof(HDR_MAGIC)) != 0)
		return (EINTEGRITY);
	h->feat[MAPSTATE_F_COMPAT] = le64dec(b + HDR_OFF_COMPAT);
	h->feat[MAPSTATE_F_RO_COMPAT] = le64dec(b + HDR_OFF_ROCOMPAT);
	h->feat[MAPSTATE_F_INCOMPAT] = le64dec(b + HDR_OFF_INCOMPAT);
	h->clean_seq = le64dec(b + HDR_OFF_CLEAN);
	h->commit_seq = le64dec(b + HDR_OFF_COMMIT);
	h->writer_mask = le64dec(b + HDR_OFF_WMASK);
	memcpy(h->digest, b + HDR_OFF_DIGEST, MS_SHA256_LEN);
	return (0);
}

void
ms_tdesc_encode(const struct ms_tdesc *d, uint8_t b[TD_SIZE])
{

	memset(b, 0, TD_SIZE);
	le32enc(b + TD_OFF_KIND, d->kind);
	le32enc(b + TD_OFF_FLAGS, d->flags);
	le32enc(b + TD_OFF_KMIN, d->key_min);
	le32enc(b + TD_OFF_KMAX, d->key_max);
	le32enc(b + TD_OFF_VMIN, d->val_min);
	le32enc(b + TD_OFF_VMAX, d->val_max);
	le64enc(b + TD_OFF_MAXENT, d->max_entries);
	le64enc(b + TD_OFF_FMAX, d->frozen_max);
	le64enc(b + TD_OFF_FEATURE, d->feature);
	le64enc(b + TD_OFF_COUNT, d->count);
	le64enc(b + TD_OFF_SEQ, d->seq);
	le64enc(b + TD_OFF_MAINT, d->maint_seq);
	le64enc(b + TD_OFF_MMASK, d->maint_mask);
	le64enc(b + TD_OFF_FGEN, d->fgen);
	le64enc(b + TD_OFF_FLEN, d->flen);
	memcpy(b + TD_OFF_FSHA, d->fsha, MS_SHA256_LEN);
}

int
ms_tdesc_decode(const uint8_t *b, size_t len, struct ms_tdesc *d)
{

	if (len < TD_SIZE)
		return (EINTEGRITY);
	d->kind = le32dec(b + TD_OFF_KIND);
	d->flags = le32dec(b + TD_OFF_FLAGS);
	d->key_min = le32dec(b + TD_OFF_KMIN);
	d->key_max = le32dec(b + TD_OFF_KMAX);
	d->val_min = le32dec(b + TD_OFF_VMIN);
	d->val_max = le32dec(b + TD_OFF_VMAX);
	d->max_entries = le64dec(b + TD_OFF_MAXENT);
	d->frozen_max = le64dec(b + TD_OFF_FMAX);
	d->feature = le64dec(b + TD_OFF_FEATURE);
	d->count = le64dec(b + TD_OFF_COUNT);
	d->seq = le64dec(b + TD_OFF_SEQ);
	d->maint_seq = le64dec(b + TD_OFF_MAINT);
	d->maint_mask = le64dec(b + TD_OFF_MMASK);
	d->fgen = le64dec(b + TD_OFF_FGEN);
	d->flen = le64dec(b + TD_OFF_FLEN);
	memcpy(d->fsha, b + TD_OFF_FSHA, MS_SHA256_LEN);
	return (0);
}

void
ms_tdesc_from_def(const struct mapstate_table *t, struct ms_tdesc *d)
{

	memset(d, 0, sizeof(*d));
	d->kind = t->mt_kind;
	d->flags = t->mt_flags;
	d->key_min = t->mt_key_min;
	d->key_max = t->mt_key_max;
	d->val_min = t->mt_val_min;
	d->val_max = t->mt_val_max;
	d->max_entries = t->mt_max_entries;
	d->frozen_max = t->mt_frozen_max_bytes;
	d->feature = t->mt_feature;
}

/*
 * The store's descriptor of a table matches the schema's: the same kind,
 * flags and bounds (13.8: a changed layout is a new table name).
 */
bool
ms_tdesc_matches(const struct ms_tdesc *a, const struct ms_tdesc *b)
{

	return (a->kind == b->kind && a->flags == b->flags &&
	    a->key_min == b->key_min && a->key_max == b->key_max &&
	    a->val_min == b->val_min && a->val_max == b->val_max &&
	    a->max_entries == b->max_entries &&
	    a->frozen_max == b->frozen_max && a->feature == b->feature);
}

/*
 * The schema digest: SHA-256 of the canonical encoding of every table's
 * name, kind, flags, bounds and feature, in schema order.
 */
void
ms_schema_digest(const struct mapstate_schema *s, uint8_t out[MS_SHA256_LEN])
{
	SHA256_CTX ctx;
	struct ms_tdesc d;
	uint8_t b[TD_SIZE], n[4];
	uint32_t i;
	size_t len;

	SHA256_Init(&ctx);
	le32enc(n, s->ms_ntables);
	SHA256_Update(&ctx, n, sizeof(n));
	for (i = 0; i < s->ms_ntables; i++) {
		len = strlen(s->ms_tables[i].mt_name);
		le32enc(n, (uint32_t)len);
		SHA256_Update(&ctx, n, sizeof(n));
		SHA256_Update(&ctx, s->ms_tables[i].mt_name, len);
		ms_tdesc_from_def(&s->ms_tables[i], &d);
		ms_tdesc_encode(&d, b);
		/* Only the declared part: kind through feature. */
		SHA256_Update(&ctx, b, TD_OFF_COUNT);
	}
	SHA256_Final(out, &ctx);
}

static bool
one_bit(uint64_t v)
{

	return (v != 0 && (v & (v - 1)) == 0);
}

#define	CHECK(cond, ...) do {						\
	if (!(cond)) {							\
		ms_detail(__VA_ARGS__);					\
		return (EINVAL);					\
	}								\
} while (0)

/*
 * Check a schema against itself and against LMDB's key bound for this
 * page size, maxkey (mdb_env_get_maxkeysize()).
 */
int
ms_schema_check(const struct mapstate_schema *s, size_t maxkey)
{
	const struct mapstate_table *t, *u;
	uint64_t known, all;
	size_t len, slen, sval, maxsuffix;
	uint32_t i, j;

	CHECK(s != NULL && s->ms_name != NULL, "schema: no name");
	maxsuffix = 0;
	for (i = 0; i < nitems(ms_suffixes); i++)
		maxsuffix = MAX(maxsuffix, strlen(ms_suffixes[i]));
	len = strlen(s->ms_name);
	CHECK(len > 0 && len <= NAME_MAX - maxsuffix &&
	    strchr(s->ms_name, '/') == NULL && strcmp(s->ms_name, ".") != 0 &&
	    strcmp(s->ms_name, "..") != 0,
	    "schema: bad store name \"%s\"", s->ms_name);
	CHECK((s->ms_flags & ~(MAPSTATE_S_DURABLE | MAPSTATE_S_PRIMARY)) == 0,
	    "schema %s: unknown flags %#x", s->ms_name, s->ms_flags);
	CHECK(s->ms_ntables == 0 || s->ms_tables != NULL,
	    "schema %s: no tables array", s->ms_name);
	/* Every table and order index is a DBI: 2n + 2 fits an MDB_dbi. */
	CHECK(s->ms_ntables <= (UINT_MAX - MS_RESERVED_DBIS) / 2,
	    "schema %s: too many tables", s->ms_name);
	CHECK(s->ms_readers >= 1 && s->ms_readers < INT_MAX,
	    "schema %s: ms_readers must be at least 1", s->ms_name);
	CHECK(s->ms_unclean_max >= 1,
	    "schema %s: ms_unclean_max must be at least 1", s->ms_name);
	CHECK((s->ms_feat_compat & s->ms_feat_ro_compat) == 0 &&
	    (s->ms_feat_compat & s->ms_feat_incompat) == 0 &&
	    (s->ms_feat_ro_compat & s->ms_feat_incompat) == 0,
	    "schema %s: a feature bit is in two classes", s->ms_name);
	CHECK(s->ms_source_max <= SIZE_MAX / 4 && s->ms_source_max <= UINT32_MAX,
	    "schema %s: ms_source_max too large", s->ms_name);
	known = s->ms_feat_compat | s->ms_feat_ro_compat | s->ms_feat_incompat;
	all = MAPSTATE_T_MULTI | MAPSTATE_T_ORDER_U64 | MAPSTATE_T_EVICT |
	    MAPSTATE_T_TEXTKEY | MAPSTATE_T_CRC;
	for (i = 0; i < s->ms_ntables; i++) {
		t = &s->ms_tables[i];
		CHECK(t->mt_name != NULL && t->mt_name[0] != '\0',
		    "schema %s: table %u has no name", s->ms_name, i);
		len = strlen(t->mt_name);
		/*
		 * A table name is an identifier, bounded as a file name is
		 * (NAME_MAX); "t.<name>", "o.<name>" and "t/<name>" are also
		 * LMDB keys.
		 */
		CHECK(len <= NAME_MAX && len + 2 <= maxkey,
		    "table %s: name longer than %zu", t->mt_name,
		    MIN((size_t)NAME_MAX, maxkey - 2));
		/*
		 * An identifier's characters only (L1b review 1 M-2): names
		 * are printed by mapstatectl(8) and carried in its text dumps,
		 * so no space, control byte, '/' or byte outside ASCII.
		 */
		CHECK(strspn(t->mt_name, MS_NAME_CHARS) == len,
		    "schema %s: table %u: a table name has only letters, "
		    "digits, '_', '.' and '-'", s->ms_name, i);
		for (j = 0; j < i; j++) {
			u = &s->ms_tables[j];
			CHECK(strcmp(t->mt_name, u->mt_name) != 0,
			    "table %s: declared twice", t->mt_name);
		}
		CHECK((t->mt_flags & ~all) == 0, "table %s: unknown flags %#x",
		    t->mt_name, t->mt_flags);
		CHECK(t->mt_key_min >= 1 && t->mt_key_min <= t->mt_key_max,
		    "table %s: bad key bounds", t->mt_name);
		CHECK(t->mt_val_min <= t->mt_val_max,
		    "table %s: bad value bounds", t->mt_name);
		CHECK(t->mt_max_entries >= 1,
		    "table %s: mt_max_entries must be at least 1", t->mt_name);
		CHECK(t->mt_feature == 0 ||
		    (one_bit(t->mt_feature) && (t->mt_feature & known) != 0),
		    "table %s: mt_feature must be one declared feature bit",
		    t->mt_name);
		switch (t->mt_kind) {
		case MAPSTATE_LIVE:
			CHECK(t->mt_frozen_max_bytes == 0,
			    "table %s: a live table has no image bound",
			    t->mt_name);
			if ((t->mt_flags & MAPSTATE_T_ORDER_U64) != 0)
				CHECK(t->mt_key_min == sizeof(uint64_t) &&
				    t->mt_key_max == sizeof(uint64_t) &&
				    (t->mt_flags & MAPSTATE_T_TEXTKEY) == 0,
				    "table %s: ORDER_U64 keys are 8 bytes",
				    t->mt_name);
			if ((t->mt_flags & MAPSTATE_T_MULTI) != 0) {
				CHECK(t->mt_val_min == t->mt_val_max &&
				    t->mt_val_max > 0,
				    "table %s: MULTI values have one size",
				    t->mt_name);
				CHECK((t->mt_flags & (MAPSTATE_T_EVICT |
				    MAPSTATE_T_TEXTKEY)) == 0,
				    "table %s: MULTI excludes EVICT and TEXTKEY",
				    t->mt_name);
				sval = t->mt_val_max +
				    ((t->mt_flags & MAPSTATE_T_CRC) != 0 ?
				    RF_CRC_LEN : 0);
				/* Sorted duplicates are keys of a sub-tree. */
				CHECK(sval <= maxkey,
				    "table %s: MULTI value longer than %zu",
				    t->mt_name, maxkey);
			}
			slen = (t->mt_flags & MAPSTATE_T_TEXTKEY) != 0 ?
			    MS_SHA256_LEN : t->mt_key_max;
			CHECK(slen <= maxkey, "table %s: key longer than %zu",
			    t->mt_name, maxkey);
			/* Framed values must fit LMDB's 32-bit data size. */
			CHECK((uint64_t)t->mt_val_max + t->mt_key_max +
			    RF_SEQ_LEN + RF_CRC_LEN + RF_TLEN_LEN <= UINT32_MAX,
			    "table %s: value bound too large", t->mt_name);
			break;
		case MAPSTATE_FROZEN:
			CHECK(t->mt_flags == 0,
			    "table %s: frozen tables take no flags",
			    t->mt_name);
			/* cdb(5): a 32-bit data size and record count. */
			CHECK((uint64_t)t->mt_key_max + t->mt_val_max +
			    sizeof(uint32_t) <= UINT32_MAX &&
			    t->mt_max_entries <= UINT32_MAX,
			    "table %s: bounds exceed cdb(5)", t->mt_name);
			/* The cdb(5) header is 40 bytes. */
			CHECK(t->mt_frozen_max_bytes >= 40 &&
			    t->mt_frozen_max_bytes <= SIZE_MAX / 4,
			    "table %s: bad mt_frozen_max_bytes", t->mt_name);
			break;
		default:
			CHECK(0, "table %s: unknown kind %u", t->mt_name,
			    t->mt_kind);
		}
	}
	return (0);
}

/* Offsets of a live value's framing (mapstate_impl.h). */
void
ms_table_framing(struct ms_table *t)
{
	const struct mapstate_table *d = &t->def;
	size_t off = 0;

	t->rf_seq = t->rf_crc = t->rf_text = SIZE_MAX;
	if (d->mt_kind != MAPSTATE_LIVE)
		return;
	if ((d->mt_flags & MAPSTATE_T_MULTI) != 0) {
		/* Fixed-size duplicates: the value, then its CRC. */
		t->rf_val = 0;
		if ((d->mt_flags & MAPSTATE_T_CRC) != 0)
			t->rf_crc = d->mt_val_max;
		t->stored_key_max = d->mt_key_max;
		t->stored_val_max = d->mt_val_max +
		    ((d->mt_flags & MAPSTATE_T_CRC) != 0 ? RF_CRC_LEN : 0);
		return;
	}
	if ((d->mt_flags & MAPSTATE_T_EVICT) != 0) {
		t->rf_seq = off;
		off += RF_SEQ_LEN;
	}
	if ((d->mt_flags & MAPSTATE_T_CRC) != 0) {
		t->rf_crc = off;
		off += RF_CRC_LEN;
	}
	if ((d->mt_flags & MAPSTATE_T_TEXTKEY) != 0) {
		t->rf_text = off;
		off += RF_TLEN_LEN;
		t->stored_key_max = MS_SHA256_LEN;
		t->stored_val_max = off + d->mt_key_max + d->mt_val_max;
	} else {
		t->stored_key_max = d->mt_key_max;
		t->stored_val_max = off + d->mt_val_max;
	}
	t->rf_val = off;	/* after the text, for TEXTKEY */
}

int
ms_table_key(const struct ms_table *t, char *buf, size_t len)
{

	return (snprintf(buf, len, "%s%s", MS_KEY_TABLE, t->name) <
	    (int)len ? 0 : ENAMETOOLONG);
}

/*
 * Arithmetic for the map size; every step saturates, and a saturated
 * result is refused by the caller.
 */
static uint64_t
sat_add(uint64_t a, uint64_t b)
{
	uint64_t r;

	return (__builtin_add_overflow(a, b, &r) ? UINT64_MAX : r);
}

static uint64_t
sat_mul(uint64_t a, uint64_t b)
{
	uint64_t r;

	return (__builtin_mul_overflow(a, b, &r) ? UINT64_MAX : r);
}

static uint64_t
pages_of(uint64_t bytes, unsigned int psize)
{

	return (bytes == UINT64_MAX ? UINT64_MAX :
	    bytes / psize + (bytes % psize != 0));
}

/* Leaf and overflow bytes of one entry: key, value and node overhead. */
static uint64_t
entry_bytes(uint64_t key, uint64_t val, unsigned int psize)
{
	uint64_t ov, inl;

	ov = mdb_env_node_overhead();
	key = roundup2(key, 2);
	val = roundup2(val, 2);
	inl = ov + key + val;
	/*
	 * LMDB keeps at least MDB_MINKEYS (2) nodes per page, so a node
	 * near half a page or more goes to overflow pages: the node then
	 * holds a page number, and the value takes whole pages, the first
	 * with a page header (counted as one more page).  Treat anything
	 * over a quarter page as overflow, which costs more.
	 */
	if (inl * 4 <= psize)
		return (inl);
	return (sat_add(ov + key + sizeof(uint64_t),
	    sat_mul(pages_of(val, psize) + 1, psize)));
}

/*
 * Pages of a B+tree holding n entries of the given size: leaves may be
 * as little as a quarter full before LMDB rebalances them (mdb.c
 * FILL_THRESHOLD, 25%), and the branch pages above them number no more
 * than the leaves (every branch page has two children at least).
 */
static uint64_t
tree_pages(uint64_t n, uint64_t entry, unsigned int psize)
{
	uint64_t leaves;

	leaves = sat_add(sat_mul(pages_of(sat_mul(n, entry), psize), 4), 1);
	return (sat_mul(leaves, 2));
}

/*
 * The map size of section 4.3, in bytes; 0 if it overflows:
 *
 *   2 x (live trees + ms.meta) + frozen images x (ms_readers + 2)
 *     + the freelist and the two meta pages.
 */
size_t
ms_map_size(const struct mapstate *ms, unsigned int psize)
{
	const struct mapstate_schema *s = &ms->schema;
	const struct ms_table *t;
	uint64_t live, frozen, meta, total, fpages;
	uint32_t i;

	live = 0;
	frozen = 0;
	/* ms.meta: the header, the manifest, one descriptor per table. */
	meta = tree_pages(1, entry_bytes(sizeof(MS_KEY_HDR), HDR_SIZE, psize),
	    psize);
	meta = sat_add(meta, tree_pages(1, entry_bytes(sizeof(MS_KEY_SRC),
	    s->ms_source_max, psize), psize));
	meta = sat_add(meta, tree_pages(s->ms_ntables,
	    entry_bytes(NAME_MAX + sizeof(MS_KEY_TABLE), TD_SIZE, psize),
	    psize));
	/* ms.frozen's nodes, and the main tree's DBI records. */
	meta = sat_add(meta, tree_pages((uint64_t)s->ms_ntables * 2 +
	    MS_RESERVED_DBIS, entry_bytes(NAME_MAX + 2, 64, psize), psize));
	for (i = 0; i < ms->ntables; i++) {
		t = &ms->tables[i];
		if (t->def.mt_kind == MAPSTATE_FROZEN) {
			/* The image, its padding to one page, the trailer. */
			fpages = pages_of(sat_add(MAX(t->def.mt_frozen_max_bytes,
			    psize), FT_SIZE), psize) + 1;
			frozen = sat_add(frozen, sat_mul(fpages, psize));
			continue;
		}
		if ((t->def.mt_flags & MAPSTATE_T_MULTI) != 0) {
			/* A main node per key and a sub-tree entry per value. */
			live = sat_add(live, sat_mul(tree_pages(
			    t->def.mt_max_entries, entry_bytes(
			    t->stored_key_max, t->stored_val_max, psize) +
			    entry_bytes(0, t->stored_val_max, psize), psize),
			    psize));
			continue;
		}
		live = sat_add(live, sat_mul(tree_pages(t->def.mt_max_entries,
		    entry_bytes(t->stored_key_max, t->stored_val_max, psize),
		    psize), psize));
		if ((t->def.mt_flags & MAPSTATE_T_EVICT) != 0)
			live = sat_add(live, sat_mul(tree_pages(
			    t->def.mt_max_entries, entry_bytes(RF_SEQ_LEN,
			    t->stored_key_max, psize), psize), psize));
	}
	total = sat_mul(sat_add(live, sat_mul(meta, psize)), 2);
	total = sat_add(total, sat_mul(frozen, (uint64_t)s->ms_readers + 2));
	/* The freelist lists page numbers, 8 bytes each. */
	total = sat_add(total, sat_mul(tree_pages(pages_of(total, psize),
	    sizeof(uint64_t), psize), psize));
	/* LMDB's two meta pages. */
	total = sat_add(total, 2 * (uint64_t)psize);
	if (total >= SIZE_MAX / 2)
		return (0);
	total = roundup2(total, psize);
	if (total > SIZE_MAX / 2)
		return (0);
	return ((size_t)total);
}
