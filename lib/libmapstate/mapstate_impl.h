/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * libmapstate internals: the on-disk layouts and the private structures.
 * Every layout is little-endian with fixed offsets (mapped-state design
 * rev 2.2.1, sections 4.1, 6.4 and 6.5).
 */

#ifndef _MAPSTATE_IMPL_H_
#define	_MAPSTATE_IMPL_H_

#include <sys/queue.h>

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>

#include "lmdb.h"
#include "mapstate.h"

/*
 * The library's internal functions carry a _mapstate_ prefix in its
 * objects, so the static archive defines no short global names a static
 * consumer could collide with (the shared object exports mapstate_* only,
 * by Version.map).
 */
#define	ms_crc32c	_mapstate_crc32c
#define	ms_crc32c_init	_mapstate_crc32c_init
#define	ms_dead	_mapstate_dead
#define	ms_detail	_mapstate_detail
#define	ms_epoch_decode	_mapstate_epoch_decode
#define	ms_epoch_encode	_mapstate_epoch_encode
#define	ms_errno	_mapstate_errno
#define	ms_frozen_image	_mapstate_frozen_image
#define	ms_frozen_iter	_mapstate_frozen_iter
#define	ms_frozen_lookup	_mapstate_frozen_lookup
#define	ms_hdr_decode	_mapstate_hdr_decode
#define	ms_hdr_encode	_mapstate_hdr_encode
#define	ms_map_size	_mapstate_map_size
#define	ms_publish_meta	_mapstate_publish_meta
#define	ms_schema_check	_mapstate_schema_check
#define	ms_schema_digest	_mapstate_schema_digest
#define	ms_sha256	_mapstate_sha256
#define	ms_siphash24	_mapstate_siphash24
#define	ms_table_dbis	_mapstate_table_dbis
#define	ms_table_framing	_mapstate_table_framing
#define	ms_table_key	_mapstate_table_key
#define	ms_tdesc_decode	_mapstate_tdesc_decode
#define	ms_tdesc_encode	_mapstate_tdesc_encode
#define	ms_tdesc_from_def	_mapstate_tdesc_from_def
#define	ms_tdesc_matches	_mapstate_tdesc_matches
#define	ms_txn_begin	_mapstate_txn_begin
#define	ms_txn_put_frozen	_mapstate_txn_put_frozen
#define	ms_view_frames_drop	_mapstate_view_frames_drop

#define	MS_SHA256_LEN	32
#define	MS_BOOTID_LEN	16	/* kern.boot_id (kern_mib.c) */
#define	MS_FSTYPE_LEN	8	/* f_fstypename, truncated (6.5) */

/*
 * The epoch file "<name>.epoch" (6.5): 64 bytes, under one 512-byte
 * sector, written with pwrite(2) and fsync(2) only.
 */
#define	EP_MAGIC	"MSEPOCH"	/* with its NUL: 8 bytes */
#define	EP_OFF_MAGIC	0
#define	EP_OFF_OPEN	8
#define	EP_OFF_CLEAN	16
#define	EP_OFF_BOOTID	24
#define	EP_OFF_FSTYPE	40
#define	EP_OFF_UNCLEAN	48
#define	EP_OFF_VERIFY	52
#define	EP_OFF_CRC	56
#define	EP_SIZE		64

struct ms_epoch {
	uint64_t	open_seq;
	uint64_t	clean_seq;
	uint8_t		boot_id[MS_BOOTID_LEN];
	char		fstype[MS_FSTYPE_LEN];
	uint32_t	unclean_starts;
	uint32_t	verify_in_progress;
};

/*
 * ms.meta, a named database of the store.  Key "hdr" holds the header,
 * key "src" the source manifest, and key "t/<table>" each table's
 * descriptor.
 */
#define	MS_DBI_META	"ms.meta"
#define	MS_DBI_FROZEN	"ms.frozen"	/* key: table name; value: image */
#define	MS_DBI_TABLE	"t."		/* prefix of a live table's DBI */
#define	MS_DBI_ORDER	"o."		/* prefix of an EVICT order index */
#define	MS_KEY_HDR	"hdr"
#define	MS_KEY_SRC	"src"
#define	MS_KEY_TABLE	"t/"		/* prefix of a descriptor key */
/* The characters of a table name (ms_schema_check()). */
#define	MS_NAME_CHARS	"ABCDEFGHIJKLMNOPQRSTUVWXYZ" \
			"abcdefghijklmnopqrstuvwxyz" "0123456789" "_.-"
/* DBIs besides the tables and their order indexes. */
#define	MS_RESERVED_DBIS	2	/* ms.meta and ms.frozen */

#define	HDR_MAGIC	"MAPSTAT"	/* with its NUL: 8 bytes */
#define	HDR_OFF_MAGIC	0
#define	HDR_OFF_COMPAT	8
#define	HDR_OFF_ROCOMPAT 16
#define	HDR_OFF_INCOMPAT 24
#define	HDR_OFF_CLEAN	32
#define	HDR_OFF_COMMIT	40
#define	HDR_OFF_WMASK	48		/* last writer's feature mask */
#define	HDR_OFF_DIGEST	56		/* schema digest, SHA-256 */
#define	HDR_SIZE	88

struct ms_hdr {
	uint64_t	feat[3];		/* MAPSTATE_F_* order */
	uint64_t	clean_seq;
	uint64_t	commit_seq;
	uint64_t	writer_mask;
	uint8_t		digest[MS_SHA256_LEN];
};

#define	TD_OFF_KIND	0
#define	TD_OFF_FLAGS	4
#define	TD_OFF_KMIN	8
#define	TD_OFF_KMAX	12
#define	TD_OFF_VMIN	16
#define	TD_OFF_VMAX	20
#define	TD_OFF_MAXENT	24
#define	TD_OFF_FMAX	32
#define	TD_OFF_FEATURE	40
#define	TD_OFF_COUNT	48		/* LIVE: entries (values for MULTI) */
#define	TD_OFF_SEQ	56		/* EVICT: next insertion sequence */
#define	TD_OFF_MAINT	64		/* compat: last_maint_seq (7.7) */
#define	TD_OFF_MMASK	72		/* compat: writer_feature_mask */
#define	TD_OFF_FGEN	80		/* FROZEN: generation */
#define	TD_OFF_FLEN	88		/* FROZEN: image length */
#define	TD_OFF_FSHA	96		/* FROZEN: SHA-256 of the image */
#define	TD_SIZE		128

/* What a table descriptor records; the first part must match the schema. */
struct ms_tdesc {
	uint32_t	kind, flags;
	uint32_t	key_min, key_max, val_min, val_max;
	uint64_t	max_entries, frozen_max, feature;
	uint64_t	count;
	uint64_t	seq;
	uint64_t	maint_seq, maint_mask;
	uint64_t	fgen, flen;
	uint8_t		fsha[MS_SHA256_LEN];
};

/*
 * A frozen image value: the cdbw image, zero padding, then this trailer.
 * Values are at least one page long, so LMDB always stores them in
 * overflow pages (4.2).
 */
#define	FT_MAGIC	"MSFROZN"	/* with its NUL: 8 bytes */
#define	FT_OFF_LEN	0		/* image length */
#define	FT_OFF_GEN	8		/* generation */
#define	FT_OFF_MAGIC	16
#define	FT_SIZE		24

/* Record framing of a live value: [seq][crc][textlen text][value]. */
#define	RF_SEQ_LEN	8
#define	RF_CRC_LEN	4
#define	RF_TLEN_LEN	4

struct ms_table {
	struct mapstate_table def;		/* name owned below */
	char		*name;
	MDB_dbi		 dbi;			/* LIVE table */
	MDB_dbi		 odbi;			/* EVICT order index */
	/* Published to views: the DBIs exist from dbi_epoch on. */
	_Atomic(uint64_t) present_epoch;	/* UINT64_MAX: not yet */
	_Atomic(int)	 state;			/* MAPSTATE_TS_* */
	size_t		 rf_seq, rf_crc, rf_text, rf_val; /* framing offsets */
	size_t		 stored_key_max;	/* key as stored */
	size_t		 stored_val_max;	/* value as stored */
	/* Writer side, under ms_wlock. */
	struct ms_tdesc	 d;			/* committed descriptor */
	bool		 in_store;		/* the store has a descriptor */
	/* Committed counts, for statistics without the writer's lock. */
	_Atomic(uint64_t) pub_count, pub_flen;
	bool		 have_dbi;		/* the DBIs exist */
};

struct ms_stats {
	_Atomic(uint64_t) commits, syncs, evictions, recovered_prev;
	_Atomic(uint64_t) rebuilds, dropped, map_full, crc_mismatch;
	_Atomic(uint64_t) unclean_starts, rebuilt_system_crash, frozen_absent;
	_Atomic(uint64_t) readers_reclaimed;
	_Atomic(uint32_t) weak_unordered;
};

struct mapstate {
	struct mapstate_schema	 schema;	/* copy; names owned */
	char			*name;
	uint32_t		 oflags;
	bool			 anon, rdonly;
	bool			 prevsnap;	/* opened MDB_PREVSNAPSHOT, no commit yet */
	bool			 stored;	/* mapstate_open_stored() */
	char			 verdict[256];	/* stored: what a consumer would do */
	uint8_t			 digest[MS_SHA256_LEN];	/* schema digest */
	_Atomic(bool)		 dead;		/* forked child, or closed */
	MDB_env			*env;
	unsigned int		 psize;
	size_t			 mapsize;
	int			 epochfd;	/* holds the flock(2) */
	struct ms_epoch		 epoch;
	dev_t			 st_dev;	/* the epoch file, for EBUSY */
	ino_t			 st_ino;
	MDB_dbi			 metadbi, frozendbi;
	_Atomic(uint64_t)	 dbi_epoch;	/* bumped as DBIs are published */
	struct ms_table		*tables;
	uint32_t		 ntables;
	uint64_t		 known[3];	/* the schema's feature masks */
	/* Writer side. */
	pthread_mutex_t		 wlock;		/* one write txn at a time */
	struct ms_hdr		 hdr;		/* committed header */
	bool			 have_hdr;
	/* The committed header's sequence and features, lock-free. */
	_Atomic(uint64_t)	 pub_commit_seq;
	_Atomic(uint64_t)	 pub_feat[3];
	_Atomic(uint32_t)	 nviews;
	_Atomic(bool)		 writer_active;
	struct ms_stats		 st;
	LIST_ENTRY(mapstate)	 link;		/* open stores of the process */
};

struct ms_vframe {				/* a view's frozen-table cache */
	const void	*base;
	uint64_t	 gen;
	struct cdbr	*cdbr;
};

struct mapstate_view {
	struct mapstate	*ms;
	MDB_txn		*txn;
	uint64_t	 epoch;			/* dbi_epoch at begin */
	bool		 active;
	struct ms_vframe *frames;		/* per table */
};

struct ms_ttx {				/* a table's state inside a txn */
	struct ms_tdesc	 d;
	bool		 dirty;
	bool		 cleared;		/* cleared or replaced in this txn */
	bool		 create;		/* DBI created in this txn */
};

struct mapstate_txn {
	struct mapstate	*ms;
	MDB_txn		*txn;
	struct ms_hdr	 hdr;
	struct ms_ttx	*t;
	int		 failed;		/* the LMDB error that poisoned it */
	bool		 src_dirty;
	struct mapstate_frozen *fz;		/* open frozen build */
};

/* mapstate_util.c */
void	ms_crc32c_init(void);
uint32_t ms_crc32c(uint32_t, const void *, size_t);
uint64_t ms_siphash24(const uint8_t [16], const void *, size_t);
void	ms_sha256(const void *, size_t, uint8_t [MS_SHA256_LEN]);
void	ms_detail(const char *, ...) __printflike(1, 2);
int	ms_errno(int);

/* mapstate_meta.c */
void	ms_epoch_encode(const struct ms_epoch *, uint8_t [EP_SIZE]);
int	ms_epoch_decode(const uint8_t [EP_SIZE], struct ms_epoch *);
void	ms_hdr_encode(const struct ms_hdr *, uint8_t [HDR_SIZE]);
int	ms_hdr_decode(const uint8_t *, size_t, struct ms_hdr *);
void	ms_tdesc_encode(const struct ms_tdesc *, uint8_t [TD_SIZE]);
int	ms_tdesc_decode(const uint8_t *, size_t, struct ms_tdesc *);
void	ms_tdesc_from_def(const struct mapstate_table *, struct ms_tdesc *);
bool	ms_tdesc_matches(const struct ms_tdesc *, const struct ms_tdesc *);
void	ms_schema_digest(const struct mapstate_schema *,
	    uint8_t [MS_SHA256_LEN]);
int	ms_schema_check(const struct mapstate_schema *, size_t);
size_t	ms_map_size(const struct mapstate *, unsigned int);
int	ms_table_key(const struct ms_table *, char *, size_t);
void	ms_table_framing(struct ms_table *);

/* mapstate.c */
int	ms_dead(struct mapstate *);
void	ms_publish_meta(struct mapstate *);
int	ms_table_dbis(MDB_txn *, struct ms_table *, unsigned int);

/* mapstate_txn.c */
int	ms_txn_begin(struct mapstate *, struct mapstate_txn **);
int	ms_txn_put_frozen(struct mapstate_txn *, uint32_t, const void *,
	    size_t, uint64_t, const uint8_t [MS_SHA256_LEN]);

/* mapstate_frozen.c */
int	ms_frozen_lookup(struct mapstate_view *, uint32_t, const void *,
	    size_t, const void **, size_t *);
int	ms_frozen_iter(struct mapstate_view *, uint32_t,
	    int (*)(const void *, size_t, const void *, size_t, void *),
	    void *);
int	ms_frozen_image(const void *, size_t, const void **, size_t *,
	    uint64_t *);
void	ms_view_frames_drop(struct mapstate_view *);

#endif /* !_MAPSTATE_IMPL_H_ */
