/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * bsdexecguard(8)'s store: the compiled policy in a libmapstate store
 * (mapped-state-library.md 10, slice G1).
 *
 * The schema is "execguard", DERIVED and LAZY: everything in it can be
 * compiled again from the configuration, so a damaged store is rebuilt by
 * the open ladder (mapstate(3)) and never refused.  The table pol.prog
 * holds every program declaration twice, under its file's identity
 * (dev, ino, gen; only when the file existed at the load) and under its
 * declared path, each with the declaration's index.  A lookup reads both
 * keys and takes the record with the larger index, which is exactly
 * eg_config_program()'s rule (the last declaration that matches either
 * the file or the path wins); within one key MAPSTATE_FA_REPLACE keeps
 * the last declared.
 *
 * pol.assign holds the assign rules by index, pol.conf their count and
 * no_taker, and pol.runner every code runner (the built-in list and
 * code_runners) by identity and by path.  A decision reads pol.prog,
 * pol.conf and pol.assign in one view (eg_store_classify()), so it sees
 * one compile whole and needs no lock: a reload's compile is one commit.
 * No decision reads pol.runner in G1 (the base decides nothing by it): it
 * is compiled so its format is fixed now, as verdict and scan are.
 *
 * The source manifest is a SHA-256 over what the compile reads (every
 * declaration, in order, with its identity; the assign rules; no_taker;
 * every code runner path, built-in ones included, and identity; the
 * record versions and sizes the compiler writes) and the boot
 * environment's identity (the root file system's type, source and fsid,
 * statfs(2) of "/", read once per process, before capability mode:
 * eg_store_be()), so a policy
 * change and a boot environment switch both recompile, and a clean
 * restart with the same inputs keeps the tables and the generation.
 * policy_gen lives in the live table ms.gen and is incremented by every
 * compile.  A compile is committed, then the store is synced before the
 * caller goes on: the policy tables are durable before the first answer
 * (10.2), although the store as a whole is lazy.
 *
 * The verdict and scan tables are declared with the layouts of 10.1 so
 * the format is fixed now; nothing writes them in G1 (the guard has
 * nothing yet worth keeping across a restart: see the G1 implementation
 * handoff in the design).  A boot environment change clears them.
 *
 * Isolation (7.3): the store is opened from a descriptor only, the cache
 * claim of system.Filesystem (service_storage_open_cache), or with no
 * pool from two anonymous memory objects (mapstate_open_anon, 7.5).
 */

#include <sys/param.h>
#include <sys/endian.h>
#include <sys/mount.h>

#include <errno.h>
#include <pthread.h>
#include <sha256.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>

#include <mapstate.h>

#include "guard.h"

/* Keys of pol.prog: a kind byte, then the identity or the path. */
#define	EG_KEY_IDENT	'i'
#define	EG_KEY_PATH	'p'
#define	EG_IDENT_KEYLEN	(1 + 3 * 8)

/* The record of pol.prog, little-endian, read with mapstate_get_copy. */
struct eg_prog_disk {
	uint8_t		epd_version[4];		/* 1 */
	uint8_t		epd_policy[4];		/* enum eg_broker_policy */
	uint8_t		epd_index[8];		/* declaration index */
	char		epd_label[EG_LABEL_MAX];
};
#define	EG_PROG_VERSION	1

/* The record of ms.gen. */
struct eg_gen_disk {
	uint8_t		egd_policy_gen[8];
	uint8_t		egd_probe_gen[8];
};
static const char eg_gen_key[] = "gen";

/* The record of pol.conf (key "conf"). */
struct eg_conf_disk {
	uint8_t		ecd_version[4];		/* 1 */
	uint8_t		ecd_nassigns[4];
	uint8_t		ecd_flags[4];		/* EG_CONF_F_* */
	uint8_t		ecd_pad[4];
};
#define	EG_CONF_VERSION		1
#define	EG_CONF_F_NO_TAKER_DENY	0x0001
static const char eg_conf_key[] = "conf";

/*
 * The record of pol.assign (key 'a' and the rule's index, 4 bytes
 * little-endian): the fixed part, then the jail name and the path prefix,
 * each of its own length (0: any), without terminators.
 */
struct eg_assign_disk {
	uint8_t		ead_version[4];		/* 1 */
	uint8_t		ead_uid[8];		/* int64; -1: any */
	uint8_t		ead_jail_len[2];
	uint8_t		ead_prefix_len[2];
	uint8_t		ead_pad[4];
	char		ead_label[EG_LABEL_MAX];
};
#define	EG_ASSIGN_VERSION	1
#define	EG_KEY_ASSIGN		'a'
#define	EG_ASSIGN_KEYLEN	(1 + 4)
/* A jail's name fits pr_name (MAXHOSTNAMELEN); a prefix is a path. */
#define	EG_ASSIGN_VAL_MAX	(sizeof(struct eg_assign_disk) + \
				 MAXHOSTNAMELEN + PATH_MAX)

/* The record of pol.runner (keys as pol.prog's). */
struct eg_runner_disk {
	uint8_t		erd_version[4];		/* 1 */
	uint8_t		erd_flags[4];		/* 0 */
};
#define	EG_RUNNER_VERSION	1

/*
 * Bounds (10.1).  Programs: a store holds at most EG_STORE_PROGRAMS_MAX
 * declarations, each under two keys; a configuration with more is not
 * compiled (ENOSPC) and the guard keeps deciding from its parsed form.
 * It bounds the image (two keys of at most 1 + PATH_MAX bytes and one
 * record each, plus cdb(5)'s 24 bytes of slot and length per record), and
 * the map reserves that image per reader (mapstate(3) map size): 16384
 * declarations give about 37 MB of image and, with 64 workers, 2.4 GB of
 * address space, none of it memory until written.  verdict_max and
 * scan_max are the defaults of 10.1 until execguard.ucl carries them
 * (P1): kern.dq.exec_cache_max's default, 4096.
 *
 * Assign rules and code runners are written by hand in execguard.ucl, not
 * installed by packages, so their bound is a sixteenth of the programs':
 * 1024 records of at most one jail name and one path (about 4.5 MB of
 * pol.assign image per reader).  A configuration over either bound is not
 * compiled (ENOSPC) and the guard decides from its parsed form, logged.
 */
#define	EG_STORE_PROGRAMS_MAX	16384
#define	EG_STORE_ASSIGNS_MAX	(EG_STORE_PROGRAMS_MAX / 16)
#define	EG_STORE_RUNNERS_MAX	(EG_STORE_PROGRAMS_MAX / 16)
#define	EG_CDB_RECORD_OVERHEAD	24
#define	EG_STORE_VERDICT_MAX	4096
#define	EG_STORE_SCAN_MAX	4096

enum {
	EG_T_PROG,
	EG_T_GEN,
	EG_T_VERDICT,
	EG_T_SCAN,
	EG_T_CONF,
	EG_T_ASSIGN,
	EG_T_RUNNER,
	EG_T_COUNT
};

static const struct mapstate_table eg_tables[EG_T_COUNT] = {
	[EG_T_PROG] = {
		.mt_name = "pol.prog",
		.mt_kind = MAPSTATE_FROZEN,
		.mt_key_min = 2,
		.mt_key_max = 1 + PATH_MAX,
		.mt_val_min = sizeof(struct eg_prog_disk),
		.mt_val_max = sizeof(struct eg_prog_disk),
		.mt_max_entries = 2 * EG_STORE_PROGRAMS_MAX,
		.mt_frozen_max_bytes = 2 * EG_STORE_PROGRAMS_MAX *
		    (1 + PATH_MAX + sizeof(struct eg_prog_disk) +
		    EG_CDB_RECORD_OVERHEAD),
	},
	[EG_T_GEN] = {
		.mt_name = "ms.gen",
		.mt_kind = MAPSTATE_LIVE,
		.mt_key_min = sizeof(eg_gen_key) - 1,
		.mt_key_max = sizeof(eg_gen_key) - 1,
		.mt_val_min = sizeof(struct eg_gen_disk),
		.mt_val_max = sizeof(struct eg_gen_disk),
		.mt_max_entries = 1,
	},
	/* (use, image id, named id) -> struct eg_verdict (10.1). */
	[EG_T_VERDICT] = {
		.mt_name = "verdict",
		.mt_kind = MAPSTATE_LIVE,
		.mt_flags = MAPSTATE_T_EVICT | MAPSTATE_T_CRC,
		.mt_key_min = 56,
		.mt_key_max = 56,
		.mt_val_min = 128,
		.mt_val_max = 128,
		.mt_max_entries = EG_STORE_VERDICT_MAX,
	},
	/* image id -> validators, fingerprint, analyser, result (10.1). */
	[EG_T_SCAN] = {
		.mt_name = "scan",
		.mt_kind = MAPSTATE_LIVE,
		.mt_flags = MAPSTATE_T_EVICT | MAPSTATE_T_CRC,
		.mt_key_min = 24,
		.mt_key_max = 24,
		.mt_val_min = 128,
		.mt_val_max = 128,
		.mt_max_entries = EG_STORE_SCAN_MAX,
	},
	/* "conf" -> the number of assign rules and no_taker. */
	[EG_T_CONF] = {
		.mt_name = "pol.conf",
		.mt_kind = MAPSTATE_FROZEN,
		.mt_key_min = sizeof(eg_conf_key) - 1,
		.mt_key_max = sizeof(eg_conf_key) - 1,
		.mt_val_min = sizeof(struct eg_conf_disk),
		.mt_val_max = sizeof(struct eg_conf_disk),
		.mt_max_entries = 1,
		.mt_frozen_max_bytes = sizeof(eg_conf_key) - 1 +
		    sizeof(struct eg_conf_disk) + EG_CDB_RECORD_OVERHEAD,
	},
	/* rule index -> struct eg_assign_disk and its strings (10.1). */
	[EG_T_ASSIGN] = {
		.mt_name = "pol.assign",
		.mt_kind = MAPSTATE_FROZEN,
		.mt_key_min = EG_ASSIGN_KEYLEN,
		.mt_key_max = EG_ASSIGN_KEYLEN,
		.mt_val_min = sizeof(struct eg_assign_disk),
		.mt_val_max = EG_ASSIGN_VAL_MAX,
		.mt_max_entries = EG_STORE_ASSIGNS_MAX,
		.mt_frozen_max_bytes = EG_STORE_ASSIGNS_MAX *
		    (EG_ASSIGN_KEYLEN + EG_ASSIGN_VAL_MAX +
		    EG_CDB_RECORD_OVERHEAD),
	},
	/* identity or path -> a code runner (10.1). */
	[EG_T_RUNNER] = {
		.mt_name = "pol.runner",
		.mt_kind = MAPSTATE_FROZEN,
		.mt_key_min = 2,
		.mt_key_max = 1 + PATH_MAX,
		.mt_val_min = sizeof(struct eg_runner_disk),
		.mt_val_max = sizeof(struct eg_runner_disk),
		.mt_max_entries = 2 * EG_STORE_RUNNERS_MAX,
		.mt_frozen_max_bytes = 2 * EG_STORE_RUNNERS_MAX *
		    (1 + PATH_MAX + sizeof(struct eg_runner_disk) +
		    EG_CDB_RECORD_OVERHEAD),
	},
};

/* The frozen policy tables: one absent means the store must compile. */
static const int eg_frozen[] = { EG_T_PROG, EG_T_CONF, EG_T_ASSIGN,
    EG_T_RUNNER };

/*
 * readers: the workers plus the compiling thread; the store is opened
 * before the workers exist, so the count is set per open (10.1:
 * execguard_workers + 1).  The writer queue is unused in G1.
 */
static void
eg_schema(struct mapstate_schema *s, uint32_t readers)
{

	memset(s, 0, sizeof(*s));
	s->ms_name = "execguard";
	s->ms_flags = 0;			/* DERIVED, LAZY */
	s->ms_ntables = EG_T_COUNT;
	s->ms_tables = eg_tables;
	s->ms_readers = readers;
	s->ms_unclean_max = 2;			/* 6.5 */
	s->ms_queue_max = EG_STORE_VERDICT_MAX;	/* verdict_max */
	s->ms_lazy_max_records = 0;		/* 6.2 */
	s->ms_source_max = EG_STORE_MANIFEST_LEN;
}

struct eg_store {
	struct mapstate	*ms;
	uint32_t	 t[EG_T_COUNT];
	bool		 anon;
	bool		 rebuilt;		/* the open made it again */
	bool		 absent;		/* a frozen table is absent */
	_Atomic uint64_t lookups;		/* decisions it answered */
};

struct eg_store_view {
	struct eg_store		*st;
	struct mapstate_view	*v;
};

static int
eg_store_tables(struct eg_store *st)
{
	int error, i;

	for (i = 0; i < EG_T_COUNT; i++) {
		error = mapstate_table(st->ms, eg_tables[i].mt_name,
		    &st->t[i]);
		if (error != 0)
			return (error);
	}
	/* Any frozen policy table absent: the next sync compiles (10.4). */
	st->absent = false;
	for (i = 0; i < (int)nitems(eg_frozen); i++)
		if (mapstate_table_state(st->ms, st->t[eg_frozen[i]]) !=
		    MAPSTATE_TS_OK)
			st->absent = true;
	return (0);
}

static int
eg_store_wrap(struct mapstate *ms, bool anon, bool rebuilt,
    struct eg_store **stp)
{
	struct eg_store *st;
	int error;

	st = calloc(1, sizeof(*st));
	if (st == NULL) {
		(void)mapstate_close(ms);
		return (ENOMEM);
	}
	st->ms = ms;
	st->anon = anon;
	st->rebuilt = rebuilt;
	error = eg_store_tables(st);
	if (error != 0) {
		(void)mapstate_close(ms);
		free(st);
		return (error);
	}
	*stp = st;
	return (0);
}

int
eg_store_open(int dirfd, uint32_t readers, uint32_t flags,
    struct eg_store **stp)
{
	struct mapstate_schema s;
	struct mapstate *ms;
	int error;

	*stp = NULL;
	eg_schema(&s, readers);
	error = mapstate_open(dirfd, &s, MAPSTATE_O_CREATE |
	    (flags & EG_STORE_NOWAIT ? MAPSTATE_O_NOWAIT : 0), &ms);
	if (error < 0)
		return (EINVAL);
	if (error != 0 && error != MAPSTATE_REBUILD)
		return (error);
	return (eg_store_wrap(ms, false, error == MAPSTATE_REBUILD, stp));
}

int
eg_store_open_anon(uint32_t readers, struct eg_store **stp)
{
	struct mapstate_schema s;
	struct mapstate *ms;
	int error;

	*stp = NULL;
	eg_schema(&s, readers);
	error = mapstate_open_anon(&s, &ms);
	if (error != 0)
		return (error);
	return (eg_store_wrap(ms, true, false, stp));
}

int
eg_store_close(struct eg_store *st)
{
	int error;

	if (st == NULL)
		return (0);
	error = mapstate_close(st->ms);
	free(st);
	return (error);
}

bool
eg_store_anon(const struct eg_store *st)
{

	return (st->anon);
}

bool
eg_store_rebuilt(const struct eg_store *st)
{

	return (st->rebuilt);
}

/*
 * The boot environment's identity: the root file system's type, source
 * and fsid ("zfs:zroot/ROOT/default:<fsid>"), what a boot environment
 * switch changes.  The fsid also tells apart a boot environment destroyed
 * and made again under the same name.  On UFS the source is a device
 * name, which can change with no boot environment change (a disk added, a
 * driver renamed): that costs one needless compile and verdict clear,
 * nothing more.  Read once per process (statfs(2) of "/" is refused in
 * capability mode, and nothing but a reroot, which ends this process,
 * changes it); the guard reads it before cap_enter(2).  If statfs fails
 * the identity is "", and two such starts in a row see no change.
 */
static pthread_once_t eg_be_once = PTHREAD_ONCE_INIT;
static char eg_be_buf[MFSNAMELEN + 1 + MNAMELEN + 1 + 16];

static void
eg_be_read(void)
{
	struct statfs sfs;

	if (statfs("/", &sfs) == 0)
		(void)snprintf(eg_be_buf, sizeof(eg_be_buf), "%s:%s:%08x%08x",
		    sfs.f_fstypename, sfs.f_mntfromname,
		    (unsigned)sfs.f_fsid.val[0], (unsigned)sfs.f_fsid.val[1]);
}

const char *
eg_store_be(void)
{

	(void)pthread_once(&eg_be_once, eg_be_read);
	return (eg_be_buf);
}

static void
eg_sha_u64(SHA256_CTX *c, uint64_t v)
{
	uint8_t b[8];

	le64enc(b, v);
	SHA256_Update(c, b, sizeof(b));
}

static void
eg_sha_str(SHA256_CTX *c, const char *s)
{
	size_t len;

	len = s != NULL ? strlen(s) : 0;
	eg_sha_u64(c, len);
	if (len != 0)
		SHA256_Update(c, s, len);
}

void
eg_store_manifest(const struct eg_config *cfg, const char *be,
    uint8_t out[EG_STORE_MANIFEST_LEN])
{
	const struct eg_program *p;
	const struct eg_assign *a;
	SHA256_CTX c;
	size_t i, n;

	if (be == NULL)
		be = eg_store_be();
	SHA256_Init(&c);
	/*
	 * The tag is the compiler's version: bump it on any change to the
	 * keys, the records or the compile's semantics that the inputs hashed
	 * below do not show (the key encodings, the conf and runner record
	 * layouts are covered only by it).
	 */
	SHA256_Update(&c, "execguard-manifest-3", 20);
	eg_sha_str(&c, be);
	/* The compiler's own inputs: the record layouts it writes. */
	eg_sha_u64(&c, EG_PROG_VERSION);
	eg_sha_u64(&c, EG_CONF_VERSION);
	eg_sha_u64(&c, EG_ASSIGN_VERSION);
	eg_sha_u64(&c, EG_RUNNER_VERSION);
	eg_sha_u64(&c, sizeof(struct eg_prog_disk));
	eg_sha_u64(&c, sizeof(struct eg_assign_disk));
	eg_sha_u64(&c, cfg->nprograms);
	for (i = 0; i < cfg->nprograms; i++) {
		p = &cfg->programs[i];
		eg_sha_str(&c, p->path);
		eg_sha_u64(&c, p->ident.valid ? 1 : 0);
		eg_sha_u64(&c, p->ident.dev);
		eg_sha_u64(&c, p->ident.ino);
		eg_sha_u64(&c, p->ident.gen);
		eg_sha_u64(&c, (uint64_t)p->policy);
		eg_sha_str(&c, p->label);
	}
	eg_sha_u64(&c, cfg->no_taker_deny ? 1 : 0);
	eg_sha_u64(&c, cfg->nassigns);
	for (i = 0; i < cfg->nassigns; i++) {
		a = &cfg->assigns[i];
		eg_sha_str(&c, a->jail);
		eg_sha_u64(&c, (uint64_t)a->uid);
		eg_sha_str(&c, a->path_prefix);
		eg_sha_str(&c, a->label);
	}
	/* Every code runner path, the built-in list included. */
	n = eg_code_runner_count(cfg);
	eg_sha_u64(&c, n);
	for (i = 0; i < n; i++)
		eg_sha_str(&c, eg_code_runner_path(cfg, i));
	eg_sha_u64(&c, cfg->nrunner_idents);
	for (i = 0; i < cfg->nrunner_idents; i++) {
		eg_sha_u64(&c, cfg->runner_idents[i].dev);
		eg_sha_u64(&c, cfg->runner_idents[i].ino);
		eg_sha_u64(&c, cfg->runner_idents[i].gen);
	}
	/* The BE part alone, so a BE change can be told from a policy one. */
	SHA256_Final(out, &c);
	SHA256_Init(&c);
	SHA256_Update(&c, "execguard-be-1", 14);
	eg_sha_str(&c, be);
	SHA256_Final(out + SHA256_DIGEST_LENGTH, &c);
}

static size_t
eg_ident_key(uint8_t *key, const struct eg_ident *id)
{

	key[0] = EG_KEY_IDENT;
	le64enc(key + 1, id->dev);
	le64enc(key + 9, id->ino);
	le64enc(key + 17, id->gen);
	return (EG_IDENT_KEYLEN);
}

static size_t
eg_path_key(uint8_t *key, const char *path)
{
	size_t len;

	len = strlen(path);
	key[0] = EG_KEY_PATH;
	memcpy(key + 1, path, len);
	return (1 + len);
}

static int
eg_gen_read_txn(struct eg_store *st, struct eg_gen_disk *g)
{
	struct mapstate_view *v;
	size_t len;
	int error;

	memset(g, 0, sizeof(*g));
	error = mapstate_view_alloc(st->ms, &v);
	if (error != 0)
		return (error);
	error = mapstate_view_begin(v);
	if (error == 0) {
		error = mapstate_get_copy(v, st->t[EG_T_GEN], eg_gen_key,
		    sizeof(eg_gen_key) - 1, g, sizeof(*g), &len);
		mapstate_view_end(v);
	}
	mapstate_view_free(v);
	if (error == ENOENT) {
		memset(g, 0, sizeof(*g));
		error = 0;
	}
	return (error);
}

int
eg_store_generations(struct eg_store *st, uint64_t *policy_gen,
    uint64_t *probe_gen)
{
	struct eg_gen_disk g;
	int error;

	error = eg_gen_read_txn(st, &g);
	if (error != 0)
		return (error);
	if (policy_gen != NULL)
		*policy_gen = le64dec(g.egd_policy_gen);
	if (probe_gen != NULL)
		*probe_gen = le64dec(g.egd_probe_gen);
	return (0);
}

/* pol.conf: the number of assign rules and no_taker. */
static int
eg_compile_conf(const struct eg_config *cfg, struct eg_store *st,
    struct mapstate_txn *tx)
{
	struct mapstate_frozen *fz;
	struct eg_conf_disk rec;
	int error;

	memset(&rec, 0, sizeof(rec));
	le32enc(rec.ecd_version, EG_CONF_VERSION);
	le32enc(rec.ecd_nassigns, (uint32_t)cfg->nassigns);
	le32enc(rec.ecd_flags, cfg->no_taker_deny ? EG_CONF_F_NO_TAKER_DENY :
	    0);
	error = mapstate_frozen_begin(tx, st->t[EG_T_CONF], &fz);
	if (error != 0)
		return (error);
	error = mapstate_frozen_add(fz, eg_conf_key, sizeof(eg_conf_key) - 1,
	    &rec, sizeof(rec), 0);
	if (error != 0) {
		mapstate_frozen_abort(fz);
		return (error);
	}
	return (mapstate_frozen_commit(fz));
}

static size_t
eg_assign_key(uint8_t *key, uint32_t index)
{

	key[0] = EG_KEY_ASSIGN;
	le32enc(key + 1, index);
	return (EG_ASSIGN_KEYLEN);
}

/* pol.assign: every rule under its index, in the order declared. */
static int
eg_compile_assigns(const struct eg_config *cfg, struct eg_store *st,
    struct mapstate_txn *tx)
{
	struct mapstate_frozen *fz;
	struct eg_assign_disk *rec;
	const struct eg_assign *a;
	uint8_t key[EG_ASSIGN_KEYLEN], *buf;
	size_t i, jlen, plen;
	int error;

	buf = malloc(EG_ASSIGN_VAL_MAX);
	if (buf == NULL)
		return (ENOMEM);
	rec = (struct eg_assign_disk *)(void *)buf;
	error = mapstate_frozen_begin(tx, st->t[EG_T_ASSIGN], &fz);
	if (error != 0) {
		free(buf);
		return (error);
	}
	for (i = 0; i < cfg->nassigns; i++) {
		a = &cfg->assigns[i];
		jlen = a->jail != NULL ? strlen(a->jail) : 0;
		plen = a->path_prefix != NULL ? strlen(a->path_prefix) : 0;
		if (jlen >= MAXHOSTNAMELEN || plen >= PATH_MAX) {
			error = ENAMETOOLONG;
			break;
		}
		memset(rec, 0, sizeof(*rec));
		le32enc(rec->ead_version, EG_ASSIGN_VERSION);
		le64enc(rec->ead_uid, (uint64_t)(int64_t)a->uid);
		le16enc(rec->ead_jail_len, (uint16_t)jlen);
		le16enc(rec->ead_prefix_len, (uint16_t)plen);
		strlcpy(rec->ead_label, a->label, sizeof(rec->ead_label));
		if (jlen != 0)
			memcpy(buf + sizeof(*rec), a->jail, jlen);
		if (plen != 0)
			memcpy(buf + sizeof(*rec) + jlen, a->path_prefix, plen);
		error = mapstate_frozen_add(fz, key,
		    eg_assign_key(key, (uint32_t)i), buf,
		    sizeof(*rec) + jlen + plen, 0);
		if (error != 0)
			break;
	}
	free(buf);
	if (error != 0) {
		mapstate_frozen_abort(fz);
		return (error);
	}
	return (mapstate_frozen_commit(fz));
}

/* pol.runner: every code runner by path, and by identity when it exists. */
static int
eg_compile_runners(const struct eg_config *cfg, struct eg_store *st,
    struct mapstate_txn *tx)
{
	struct mapstate_frozen *fz;
	struct eg_runner_disk rec;
	uint8_t key[1 + PATH_MAX];
	const char *path;
	size_t i;
	int error;

	memset(&rec, 0, sizeof(rec));
	le32enc(rec.erd_version, EG_RUNNER_VERSION);
	error = mapstate_frozen_begin(tx, st->t[EG_T_RUNNER], &fz);
	if (error != 0)
		return (error);
	for (i = 0; error == 0 && (path = eg_code_runner_path(cfg, i)) != NULL;
	    i++) {
		if (strlen(path) >= PATH_MAX)
			continue;
		error = mapstate_frozen_add(fz, key, eg_path_key(key, path),
		    &rec, sizeof(rec), MAPSTATE_FA_REPLACE);
	}
	for (i = 0; error == 0 && i < cfg->nrunner_idents; i++)
		error = mapstate_frozen_add(fz, key,
		    eg_ident_key(key, &cfg->runner_idents[i]), &rec,
		    sizeof(rec), MAPSTATE_FA_REPLACE);
	if (error != 0) {
		mapstate_frozen_abort(fz);
		return (error);
	}
	return (mapstate_frozen_commit(fz));
}

/*
 * Compile the policy tables (pol.prog, pol.conf, pol.assign, pol.runner)
 * from cfg into tx, and the source manifest: one commit, so a reader sees
 * one configuration whole.
 */
int
eg_config_compile(const struct eg_config *cfg, struct eg_store *st,
    struct mapstate_txn *tx, const uint8_t manifest[EG_STORE_MANIFEST_LEN])
{
	struct mapstate_frozen *fz;
	const struct eg_program *p;
	struct eg_prog_disk rec;
	uint8_t key[1 + PATH_MAX];
	size_t i, klen;
	int error;

	if (cfg->nprograms > EG_STORE_PROGRAMS_MAX ||
	    cfg->nassigns > EG_STORE_ASSIGNS_MAX ||
	    eg_code_runner_count(cfg) > EG_STORE_RUNNERS_MAX ||
	    cfg->nrunner_idents > EG_STORE_RUNNERS_MAX)
		return (ENOSPC);
	error = eg_compile_conf(cfg, st, tx);
	if (error == 0)
		error = eg_compile_assigns(cfg, st, tx);
	if (error == 0)
		error = eg_compile_runners(cfg, st, tx);
	if (error != 0)
		return (error);
	error = mapstate_frozen_begin(tx, st->t[EG_T_PROG], &fz);
	if (error != 0)
		return (error);
	for (i = 0; i < cfg->nprograms; i++) {
		p = &cfg->programs[i];
		memset(&rec, 0, sizeof(rec));
		le32enc(rec.epd_version, EG_PROG_VERSION);
		le32enc(rec.epd_policy, (uint32_t)p->policy);
		le64enc(rec.epd_index, (uint64_t)i);
		strlcpy(rec.epd_label, p->label, sizeof(rec.epd_label));
		if (p->ident.valid) {
			klen = eg_ident_key(key, &p->ident);
			error = mapstate_frozen_add(fz, key, klen, &rec,
			    sizeof(rec), MAPSTATE_FA_REPLACE);
			if (error != 0)
				break;
		}
		if (p->path == NULL || p->path[0] == '\0' ||
		    strlen(p->path) >= PATH_MAX)
			continue;
		klen = eg_path_key(key, p->path);
		error = mapstate_frozen_add(fz, key, klen, &rec, sizeof(rec),
		    MAPSTATE_FA_REPLACE);
		if (error != 0)
			break;
	}
	if (error != 0) {
		mapstate_frozen_abort(fz);
		return (error);
	}
	error = mapstate_frozen_commit(fz);
	if (error != 0)
		return (error);
	return (mapstate_source_set(tx, manifest, EG_STORE_MANIFEST_LEN));
}

int
eg_store_sync_config(struct eg_store *st, const struct eg_config *cfg,
    const uint8_t manifest[EG_STORE_MANIFEST_LEN], int *whatp)
{
	uint8_t have[EG_STORE_MANIFEST_LEN];
	struct mapstate_txn *tx;
	struct eg_gen_disk g;
	size_t len;
	bool be_changed, same;
	int error, what;

	*whatp = EG_STORE_KEPT;
	len = sizeof(have);
	error = mapstate_source_get(st->ms, have, &len);
	/*
	 * ERANGE: a stored manifest longer than this layout's (another
	 * guard's): changed, as one of another length is, so it compiles.
	 */
	if (error == ERANGE) {
		error = 0;
		len = 0;
	}
	if (error != 0 && error != ENOENT)
		return (error);
	same = error == 0 && len == EG_STORE_MANIFEST_LEN &&
	    memcmp(have, manifest, EG_STORE_MANIFEST_LEN) == 0;
	/*
	 * A boot environment change needs a stored manifest to differ from:
	 * a new or rebuilt store (no manifest, ENOENT) has no verdicts to
	 * clear.  A manifest of another length is counted as changed.
	 */
	be_changed = error == 0 && (len != EG_STORE_MANIFEST_LEN ||
	    memcmp(have + SHA256_DIGEST_LENGTH,
	    manifest + SHA256_DIGEST_LENGTH, SHA256_DIGEST_LENGTH) != 0);
	if (same && !st->absent && !st->rebuilt)
		return (0);
	error = eg_gen_read_txn(st, &g);
	if (error != 0)
		return (error);
	error = mapstate_txn_begin(st->ms, &tx);
	if (error != 0)
		return (error);
	error = eg_config_compile(cfg, st, tx, manifest);
	what = EG_STORE_COMPILED;
	if (error == 0 && be_changed) {
		/* Verdicts are bound to the files of one boot environment. */
		error = mapstate_clear(tx, st->t[EG_T_VERDICT]);
		what |= EG_STORE_BE_CHANGED;
	}
	if (error == 0) {
		le64enc(g.egd_policy_gen, le64dec(g.egd_policy_gen) + 1);
		error = mapstate_put(tx, st->t[EG_T_GEN], eg_gen_key,
		    sizeof(eg_gen_key) - 1, &g, sizeof(g));
	}
	if (error != 0) {
		mapstate_txn_abort(tx);
		return (error);
	}
	error = mapstate_txn_commit(tx);
	if (error != 0)
		return (error);
	/* Durable before the first answer (10.2); a no-op when anonymous. */
	error = mapstate_sync(st->ms);
	if (error != 0)
		return (error);
	st->absent = false;
	st->rebuilt = false;
	*whatp = what;
	return (0);
}

int
eg_store_view_alloc(struct eg_store *st, struct eg_store_view **vp)
{
	struct eg_store_view *sv;
	int error;

	*vp = NULL;
	sv = calloc(1, sizeof(*sv));
	if (sv == NULL)
		return (ENOMEM);
	error = mapstate_view_alloc(st->ms, &sv->v);
	if (error != 0) {
		free(sv);
		return (error);
	}
	sv->st = st;
	*vp = sv;
	return (0);
}

void
eg_store_view_free(struct eg_store_view *sv)
{

	if (sv == NULL)
		return;
	mapstate_view_free(sv->v);
	free(sv);
}

static int
eg_prog_get(struct eg_store_view *sv, const uint8_t *key, size_t klen,
    struct eg_prog_disk *rec)
{
	size_t len;
	int error;

	error = mapstate_get_copy(sv->v, sv->st->t[EG_T_PROG], key, klen,
	    rec, sizeof(*rec), &len);
	if (error == 0 && (len != sizeof(*rec) ||
	    le32dec(rec->epd_version) != EG_PROG_VERSION))
		error = EINTEGRITY;
	return (error);
}

/*
 * The program declaration for file or path, as eg_config_program() finds
 * it in the parsed form: 0 with *out filled, ENOENT, or an error of the
 * store (the caller then decides from the parsed form).  The view begun.
 */
static int
eg_store_program_locked(struct eg_store_view *sv, const struct eg_ident *file,
    const char *path, struct eg_store_prog *out)
{
	struct eg_prog_disk byid, bypath;
	uint8_t key[1 + PATH_MAX];
	const struct eg_prog_disk *best;
	bool hid, hpath;
	int error;

	hid = hpath = false;
	if (file != NULL && file->valid) {
		error = eg_prog_get(sv, key, eg_ident_key(key, file), &byid);
		if (error == 0)
			hid = true;
		else if (error != ENOENT)
			return (error);
	}
	if (path != NULL && path[0] != '\0' && strlen(path) < PATH_MAX) {
		error = eg_prog_get(sv, key, eg_path_key(key, path), &bypath);
		if (error == 0)
			hpath = true;
		else if (error != ENOENT)
			return (error);
	}
	if (!hid && !hpath)
		return (ENOENT);
	if (hid && hpath)
		best = le64dec(byid.epd_index) >= le64dec(bypath.epd_index) ?
		    &byid : &bypath;
	else
		best = hid ? &byid : &bypath;
	out->policy = (enum eg_broker_policy)le32dec(best->epd_policy);
	out->index = le64dec(best->epd_index);
	memcpy(out->label, best->epd_label, sizeof(out->label));
	out->label[sizeof(out->label) - 1] = '\0';
	return (0);
}

/* As above, in a view of its own, ended before the return. */
int
eg_store_program(struct eg_store_view *sv, const struct eg_ident *file,
    const char *path, struct eg_store_prog *out)
{
	int error;

	error = mapstate_view_begin(sv->v);
	if (error != 0)
		return (error);
	error = eg_store_program_locked(sv, file, path, out);
	mapstate_view_end(sv->v);
	return (error);
}

static int
eg_conf_get(struct eg_store_view *sv, struct eg_conf_disk *rec)
{
	size_t len;
	int error;

	error = mapstate_get_copy(sv->v, sv->st->t[EG_T_CONF], eg_conf_key,
	    sizeof(eg_conf_key) - 1, rec, sizeof(*rec), &len);
	if (error == 0 && (len != sizeof(*rec) ||
	    le32dec(rec->ecd_version) != EG_CONF_VERSION))
		error = EINTEGRITY;
	return (error);
}

/*
 * Whether assign rule index matches (jail name, real uid, path); its label
 * in label when it does.  Reads the record in place, under the view.
 */
static int
eg_assign_match(struct eg_store_view *sv, uint32_t index, const char *jail,
    uint32_t ruid, const char *path, bool *matchp,
    char label[EG_LABEL_MAX])
{
	struct eg_assign_disk hdr;
	const struct eg_assign_disk *rec;
	char prefix[PATH_MAX];
	uint8_t key[EG_ASSIGN_KEYLEN];
	const uint8_t *val;
	const void *p;
	size_t len, jlen, plen;
	int64_t uid;
	int error;

	*matchp = false;
	error = mapstate_get(sv->v, sv->st->t[EG_T_ASSIGN], key,
	    eg_assign_key(key, index), &p, &len);
	if (error == ENOENT)
		return (EINTEGRITY);	/* pol.conf counts it */
	if (error != 0)
		return (error);
	/* No alignment promise: copy the fixed part out. */
	if (len < sizeof(*rec))
		return (EINTEGRITY);
	val = p;
	memcpy(&hdr, val, sizeof(hdr));
	rec = &hdr;
	jlen = le16dec(rec->ead_jail_len);
	plen = le16dec(rec->ead_prefix_len);
	if (le32dec(rec->ead_version) != EG_ASSIGN_VERSION ||
	    len != sizeof(*rec) + jlen + plen || plen >= sizeof(prefix))
		return (EINTEGRITY);
	if (jail == NULL)
		jail = "";
	if (jlen != 0 && (strlen(jail) != jlen ||
	    memcmp(val + sizeof(*rec), jail, jlen) != 0))
		return (0);
	uid = (int64_t)le64dec(rec->ead_uid);
	if (uid != -1 && (uint64_t)uid != ruid)
		return (0);
	if (plen != 0) {
		memcpy(prefix, val + sizeof(*rec) + jlen, plen);
		prefix[plen] = '\0';
		if (!eg_path_under(prefix, path))
			return (0);
	}
	*matchp = true;
	memcpy(label, rec->ead_label, EG_LABEL_MAX);
	label[EG_LABEL_MAX - 1] = '\0';
	return (0);
}

/*
 * The decision's policy part (guard.c's eg_decide), from one view: the
 * program's declaration, then, unless it settles the exec, the assign
 * rules top to bottom.  The view ends before the return, so the caller's
 * registration lookup and OFFER_CHECK run with none held (10.5).  0, or an
 * error of the store (the caller then decides from the parsed form).
 */
int
eg_store_classify(struct eg_store_view *sv, const struct eg_ident *file,
    const char *path, const char *jail, uint32_t ruid,
    struct eg_class *out)
{
	struct eg_conf_disk conf;
	struct eg_store_prog decl;
	uint32_t i, n;
	bool match;
	int error;

	memset(out, 0, sizeof(*out));
	error = mapstate_view_begin(sv->v);
	if (error != 0)
		return (error);
	error = eg_conf_get(sv, &conf);
	if (error != 0)
		goto out;
	out->no_taker_deny = (le32dec(conf.ecd_flags) &
	    EG_CONF_F_NO_TAKER_DENY) != 0;
	error = eg_store_program_locked(sv, file, path, &decl);
	if (error == 0) {
		out->declared = true;
		out->policy = decl.policy;
		if (decl.policy == EG_POLICY_NEVER)
			goto out;
		if (decl.policy == EG_POLICY_REQUIRED) {
			/* A required program never falls to the rules. */
			memcpy(out->label, decl.label, sizeof(out->label));
			goto out;
		}
	} else if (error != ENOENT)
		goto out;
	error = 0;
	n = le32dec(conf.ecd_nassigns);
	for (i = 0; i < n; i++) {
		error = eg_assign_match(sv, i, jail, ruid, path, &match,
		    out->label);
		if (error != 0 || match)
			break;
	}
out:
	mapstate_view_end(sv->v);
	if (error == 0)
		atomic_fetch_add_explicit(&sv->st->lookups, 1,
		    memory_order_relaxed);
	return (error);
}

/* Whether the store knows file or path as a code runner: 0, ENOENT. */
int
eg_store_runner(struct eg_store_view *sv, const struct eg_ident *file,
    const char *path)
{
	struct eg_runner_disk rec;
	uint8_t key[1 + PATH_MAX];
	size_t len;
	int error;

	error = mapstate_view_begin(sv->v);
	if (error != 0)
		return (error);
	error = ENOENT;
	if (file != NULL && file->valid)
		error = mapstate_get_copy(sv->v, sv->st->t[EG_T_RUNNER], key,
		    eg_ident_key(key, file), &rec, sizeof(rec), &len);
	if (error == ENOENT && path != NULL && path[0] != '\0' &&
	    strlen(path) < PATH_MAX)
		error = mapstate_get_copy(sv->v, sv->st->t[EG_T_RUNNER], key,
		    eg_path_key(key, path), &rec, sizeof(rec), &len);
	if (error == 0 && (len != sizeof(rec) ||
	    le32dec(rec.erd_version) != EG_RUNNER_VERSION))
		error = EINTEGRITY;
	mapstate_view_end(sv->v);
	return (error);
}

/* The decisions this store answered (eg_store_classify()), since open. */
uint64_t
eg_store_lookups(const struct eg_store *st)
{

	return (atomic_load_explicit(&st->lookups, memory_order_relaxed));
}
