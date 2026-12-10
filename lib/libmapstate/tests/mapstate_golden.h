/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * The golden stores of mapped-state design 13.8 (rev 1 13.8): made once
 * by mapstate_golden at L1c, kept in files/ with their mapstatectl(8)
 * dumps, and opened by every later library, which must read the same
 * contents.  New golden stores are added, never replaced.
 *
 *   l1-full	every table kind, a compat feature bit, a source manifest;
 *   l1-feat	ro_compat and incompat bits activated, a table that needs
 *		the incompat feature, and a compat table with its stamp.
 */

#ifndef _MAPSTATE_GOLDEN_H_
#define	_MAPSTATE_GOLDEN_H_

#include <sys/param.h>

#include "mapstate_test.h"

/* Records per table: twice the EVICT bound, so that table has evicted. */
#define	GOLDEN_RECORDS	((int)(2 * mt_tables[T_EVICT].mt_max_entries))

static const struct mapstate_table golden_feat_tables[] = {
	{ "kv", MAPSTATE_LIVE, 0, 1, 64, 0, 64, 100, 0, 0 },
	{ "idx", MAPSTATE_LIVE, 0, 1, 64, 0, 64, 100, 0, 0x1 },
	{ "inc", MAPSTATE_LIVE, 0, 1, 64, 0, 64, 100, 0, 0x4 },
};

static inline struct mapstate_schema
golden_schema(const char *name)
{
	struct mapstate_schema s = mt_schema(0);

	s.ms_name = name;
	if (strcmp(name, "l1-feat") == 0) {
		s.ms_tables = golden_feat_tables;
		s.ms_ntables = nitems(golden_feat_tables);
		s.ms_feat_compat = 0x1;
		s.ms_feat_ro_compat = 0x2;
		s.ms_feat_incompat = 0x4;
	} else
		s.ms_feat_compat = 0x4;
	return (s);
}

/* The golden contents: key i of every table, deterministic. */
static inline void
golden_fill(struct mapstate *ms, const char *name)
{
	struct mapstate_frozen *fz;
	struct mapstate_txn *tx;
	char k[32], v[32];
	uint64_t u;
	uint32_t t;
	int i;

	MT_OK(mapstate_txn_begin(ms, &tx));
	if (strcmp(name, "l1-feat") == 0) {
		for (t = 0; t < nitems(golden_feat_tables); t++)
			for (i = 0; i < GOLDEN_RECORDS; i++) {
				snprintf(k, sizeof(k), "%s%d",
				    golden_feat_tables[t].mt_name, i);
				MT_OK(mapstate_put(tx, t, k, strlen(k), k,
				    strlen(k)));
			}
		MT_OK(mapstate_txn_commit(tx));
		return;
	}
	for (i = 0; i < GOLDEN_RECORDS; i++) {
		snprintf(k, sizeof(k), "k%d", i);
		snprintf(v, sizeof(v), "golden-%d", i);
		MT_OK(mapstate_put(tx, T_KV, k, strlen(k), v, strlen(v)));
		MT_OK(mapstate_put(tx, T_CRC, k, strlen(k), v, strlen(v)));
		MT_OK(mapstate_put(tx, T_EVICT, k, strlen(k), v, strlen(v)));
		snprintf(k, sizeof(k), "/golden/text/%d", i);
		MT_OK(mapstate_put(tx, T_TEXT, k, strlen(k), v, strlen(v)));
		u = (uint64_t)i;
		MT_OK(mapstate_put(tx, T_U64, &u, sizeof(u), v, strlen(v)));
		snprintf(k, sizeof(k), "m%d", i);
		memset(v, 'A' + i, 8);
		MT_OK(mapstate_put(tx, T_MULTI, k, strlen(k), v, 8));
	}
	MT_OK(mapstate_frozen_begin(tx, T_FROZEN, &fz));
	for (i = 0; i < GOLDEN_RECORDS; i++) {
		snprintf(k, sizeof(k), "f%d", i);
		snprintf(v, sizeof(v), "frozen-%d", i);
		MT_OK(mapstate_frozen_add(fz, k, strlen(k), v, strlen(v), 0));
	}
	MT_OK(mapstate_frozen_commit(fz));
	MT_OK(mapstate_source_set(tx, "golden-source", 13));
	MT_OK(mapstate_txn_commit(tx));
}

#endif /* !_MAPSTATE_GOLDEN_H_ */
