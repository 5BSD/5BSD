/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * libmapstate: typed, crash-safe state in a memory-mapped store, for base
 * system services.  See mapstate(3).
 */

#ifndef _MAPSTATE_H_
#define	_MAPSTATE_H_

#include <sys/cdefs.h>
#include <sys/types.h>
#include <stdint.h>

/* Table kinds. */
#define	MAPSTATE_LIVE		1	/* B+tree, changed per key */
#define	MAPSTATE_FROZEN		2	/* perfect-hash image, replaced whole */

/* Table flags. */
#define	MAPSTATE_T_MULTI	0x0001	/* LIVE: several fixed-size values */
#define	MAPSTATE_T_ORDER_U64	0x0002	/* LIVE: native uint64_t keys */
#define	MAPSTATE_T_EVICT	0x0004	/* LIVE: evict oldest at max_entries */
#define	MAPSTATE_T_TEXTKEY	0x0008	/* LIVE: key is SHA-256 of the text */
#define	MAPSTATE_T_CRC		0x0010	/* LIVE: CRC32C per record */

struct mapstate_table {
	const char	*mt_name;
	uint32_t	 mt_kind;
	uint32_t	 mt_flags;
	uint32_t	 mt_key_min, mt_key_max;	/* equal: fixed size */
	uint32_t	 mt_val_min, mt_val_max;
	uint64_t	 mt_max_entries;	/* LIVE: entries; FROZEN: records */
	uint64_t	 mt_frozen_max_bytes;	/* FROZEN: image bound */
	uint64_t	 mt_feature;		/* 0, or the feature bit it needs */
};

/*
 * MAPSTATE_FROZEN_BYTES(n, kmax, vmax): the largest image a frozen table
 * of at most n records, keys of at most kmax bytes and values of at most
 * vmax bytes, can make, so a sufficient mt_frozen_max_bytes for it.  The
 * terms are the cdb(5) image cdbw_output(3) writes: the fixed header;
 * max(10, n + (n + 3) / 4) hash slots and n + 1 data offsets of at most
 * one word each, with less than one word of padding between the two
 * arrays; then each record's data, which libmapstate frames as the key's
 * length, the key and the value.  The arguments are evaluated more than
 * once.
 */
#define	MAPSTATE_CDB_HEADER	40	/* cdb(5): the fixed header */
#define	MAPSTATE_CDB_WORD	4	/* cdb(5): widest slot or offset */
#define	MAPSTATE_CDB_MIN_SLOTS	10	/* cdbw_output(3): fewest slots */
#define	MAPSTATE_FROZEN_KLEN	4	/* a record's key length field */
#define	MAPSTATE_CDB_SLOTS(n)						\
	((uint64_t)(n) + ((uint64_t)(n) + 3) / 4 < MAPSTATE_CDB_MIN_SLOTS ? \
	    (uint64_t)MAPSTATE_CDB_MIN_SLOTS :				\
	    (uint64_t)(n) + ((uint64_t)(n) + 3) / 4)
#define	MAPSTATE_FROZEN_BYTES(n, kmax, vmax)				\
	((uint64_t)MAPSTATE_CDB_HEADER +				\
	    MAPSTATE_CDB_WORD * MAPSTATE_CDB_SLOTS(n) +			\
	    (MAPSTATE_CDB_WORD - 1) +					\
	    MAPSTATE_CDB_WORD * ((uint64_t)(n) + 1) +			\
	    (uint64_t)(n) * (MAPSTATE_FROZEN_KLEN + (uint64_t)(kmax) +	\
	    (uint64_t)(vmax)))

/* Schema flags. */
#define	MAPSTATE_S_DURABLE	0x0001	/* else lazy */
#define	MAPSTATE_S_PRIMARY	0x0002	/* else derived */

struct mapstate_schema {
	const char	*ms_name;		/* the store's file names */
	uint32_t	 ms_flags;
	uint32_t	 ms_ntables;
	const struct mapstate_table *ms_tables;
	uint64_t	 ms_feat_compat;
	uint64_t	 ms_feat_ro_compat;
	uint64_t	 ms_feat_incompat;
	uint32_t	 ms_readers;		/* most views open at once */
	uint32_t	 ms_unclean_max;	/* unclean starts before a rebuild */
	uint64_t	 ms_queue_max;		/* writer queue bound, records */
	uint64_t	 ms_lazy_max_records;	/* 0: sync at idle and close only */
	uint64_t	 ms_source_max;		/* source manifest bound, bytes */
};

/* Open flags. */
#define	MAPSTATE_O_CREATE		0x0001
#define	MAPSTATE_O_RDONLY		0x0002
#define	MAPSTATE_O_WEAK_DURABILITY	0x0004	/* PRIMARY on non-ZFS */
#define	MAPSTATE_O_ACTIVATE		0x0008	/* may set ro_compat/incompat */
#define	MAPSTATE_O_SYNC_CHECKED		0x0010	/* DURABLE on ZFS: sync checked */
#define	MAPSTATE_O_NOWAIT		0x0020	/* EWOULDBLOCK if the lock is held */

/* Positive result of mapstate_open(): a DERIVED store was recreated. */
#define	MAPSTATE_REBUILD	1

/* Table state after open. */
#define	MAPSTATE_TS_OK		0
#define	MAPSTATE_TS_ABSENT	1	/* frozen digest failed, or stale */

/* Frozen add flags. */
#define	MAPSTATE_FA_REPLACE	0x0001	/* last value wins */

/* Feature mask selectors for mapstate_features(). */
#define	MAPSTATE_F_COMPAT	0
#define	MAPSTATE_F_RO_COMPAT	1
#define	MAPSTATE_F_INCOMPAT	2

struct mapstate;
struct mapstate_view;
struct mapstate_txn;
struct mapstate_frozen;
struct mapstate_writer;

/* The head of every record posted to a mapstate_writer. */
struct mapstate_record {
	struct mapstate_record	*mr_next;	/* owned by the library */
};

struct mapstate_stats {
	uint64_t	st_generation;		/* commit_seq */
	uint64_t	st_commits;
	uint64_t	st_syncs;
	uint64_t	st_file_bytes;
	uint64_t	st_map_bytes;
	uint64_t	st_pages_used;
	uint64_t	st_pages_free;
	uint64_t	st_readers_max;
	uint64_t	st_readers_now;
	uint64_t	st_evictions;
	uint64_t	st_recovered_prev;
	uint64_t	st_rebuilds;
	uint64_t	st_dropped;
	uint64_t	st_map_full;
	uint64_t	st_crc_mismatch;
	uint64_t	st_unclean_starts;
	uint64_t	st_rebuilt_system_crash;
	uint64_t	st_frozen_absent;
	uint64_t	st_readers_reclaimed;
	uint32_t	st_depth_max;		/* deepest live tree */
	uint32_t	st_weak_unordered;	/* served unordered after verify */
};

struct mapstate_verify_report {
	int		mvr_reason;	/* MDB_VERIFY_* of the LMDB verifier */
	int		mvr_errno;
	uint64_t	mvr_pgno;
	uint64_t	mvr_txnid;
	uint64_t	mvr_tree_pages;
	uint64_t	mvr_free_pages;
	uint64_t	mvr_lost_pages;
	uint64_t	mvr_entries;
	uint32_t	mvr_frozen_bad;	/* frozen images whose digest failed */
};

typedef int mapstate_apply_fn(struct mapstate_txn *, void *, void *);

__BEGIN_DECLS
/* Open and close.  Never takes a path. */
int	mapstate_open(int, const struct mapstate_schema *, uint32_t,
	    struct mapstate **);
int	mapstate_open_anon(const struct mapstate_schema *, struct mapstate **);
int	mapstate_open_stored(int, const char *, uint32_t,
	    struct mapstate **);
const char *mapstate_stored_verdict(struct mapstate *);
int	mapstate_close(struct mapstate *);
int	mapstate_sync(struct mapstate *);
const char *mapstate_errdetail(void);

int	mapstate_table(struct mapstate *, const char *, uint32_t *);
int	mapstate_table_state(struct mapstate *, uint32_t);
uint32_t mapstate_table_count(struct mapstate *);
int	mapstate_table_info(struct mapstate *, uint32_t,
	    struct mapstate_table *);
int	mapstate_features(struct mapstate *, int, uint64_t *);
int	mapstate_source_get(struct mapstate *, void *, size_t *);

/* Read views. */
int	mapstate_view_alloc(struct mapstate *, struct mapstate_view **);
int	mapstate_view_begin(struct mapstate_view *);
void	mapstate_view_end(struct mapstate_view *);
void	mapstate_view_free(struct mapstate_view *);
uint64_t mapstate_view_generation(struct mapstate_view *);

int	mapstate_get(struct mapstate_view *, uint32_t, const void *, size_t,
	    const void **, size_t *);
int	mapstate_get_copy(struct mapstate_view *, uint32_t, const void *,
	    size_t, void *, size_t, size_t *);
int	mapstate_get_multi(struct mapstate_view *, uint32_t, const void *,
	    size_t, const void **, size_t *);
int	mapstate_iter(struct mapstate_view *, uint32_t, const void *, size_t,
	    int (*)(const void *, size_t, const void *, size_t, void *),
	    void *);
int	mapstate_prefixes(const char *, size_t, char,
	    int (*)(const char *, size_t, void *), void *);

/* Writes. */
int	mapstate_txn_begin(struct mapstate *, struct mapstate_txn **);
int	mapstate_put(struct mapstate_txn *, uint32_t, const void *, size_t,
	    const void *, size_t);
int	mapstate_del(struct mapstate_txn *, uint32_t, const void *, size_t,
	    const void *, size_t);
int	mapstate_clear(struct mapstate_txn *, uint32_t);
int	mapstate_source_set(struct mapstate_txn *, const void *, size_t);
int	mapstate_txn_commit(struct mapstate_txn *);
void	mapstate_txn_abort(struct mapstate_txn *);

int	mapstate_frozen_begin(struct mapstate_txn *, uint32_t,
	    struct mapstate_frozen **);
int	mapstate_frozen_add(struct mapstate_frozen *, const void *, size_t,
	    const void *, size_t, uint32_t);
int	mapstate_frozen_commit(struct mapstate_frozen *);
void	mapstate_frozen_abort(struct mapstate_frozen *);

/* Group-commit writer. */
int	mapstate_writer_start(struct mapstate *, mapstate_apply_fn *, void *,
	    struct mapstate_writer **);
int	mapstate_writer_post(struct mapstate_writer *, void *);
int	mapstate_writer_drain(struct mapstate_writer *);
void	mapstate_writer_stop(struct mapstate_writer *);

/* Verification and statistics. */
int	mapstate_verify(struct mapstate *, struct mapstate_verify_report *);
int	mapstate_stats(struct mapstate *, struct mapstate_stats *);
int	mapstate_table_stats(struct mapstate *, uint32_t, uint64_t *,
	    uint32_t *, uint64_t *);
__END_DECLS

#endif /* !_MAPSTATE_H_ */
