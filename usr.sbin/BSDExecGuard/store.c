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
 * The source manifest is a SHA-256 over what the compile reads (every
 * declaration, in order, with its identity) and the boot environment's
 * identity (the root mount's source, vfs.root.mountfrom), so a policy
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
#include <sys/sysctl.h>

#include <errno.h>
#include <pthread.h>
#include <sha256.h>
#include <stdbool.h>
#include <stdint.h>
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
 */
#define	EG_STORE_PROGRAMS_MAX	16384
#define	EG_CDB_RECORD_OVERHEAD	24
#define	EG_STORE_VERDICT_MAX	4096
#define	EG_STORE_SCAN_MAX	4096

enum {
	EG_T_PROG,
	EG_T_GEN,
	EG_T_VERDICT,
	EG_T_SCAN,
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
};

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
	st->absent = mapstate_table_state(st->ms, st->t[EG_T_PROG]) !=
	    MAPSTATE_TS_OK;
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

/* The boot environment's identity: the root mount's source. */
static void
eg_be_identity(char *buf, size_t len)
{
	size_t l;

	l = len;
	if (sysctlbyname("vfs.root.mountfrom", buf, &l, NULL, 0) != 0 ||
	    l == 0)
		buf[0] = '\0';
	buf[len - 1] = '\0';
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
	char bebuf[MAXPATHLEN];
	const struct eg_program *p;
	SHA256_CTX c;
	size_t i;

	if (be == NULL) {
		eg_be_identity(bebuf, sizeof(bebuf));
		be = bebuf;
	}
	SHA256_Init(&c);
	SHA256_Update(&c, "execguard-manifest-1", 20);
	eg_sha_str(&c, be);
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

/* Compile pol.prog from cfg into tx, and the source manifest. */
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

	if (cfg->nprograms > EG_STORE_PROGRAMS_MAX)
		return (ENOSPC);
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
	if (error != 0 && error != ENOENT)
		return (error);
	same = error == 0 && len == EG_STORE_MANIFEST_LEN &&
	    memcmp(have, manifest, EG_STORE_MANIFEST_LEN) == 0;
	be_changed = error != 0 || len != EG_STORE_MANIFEST_LEN ||
	    memcmp(have + SHA256_DIGEST_LENGTH,
	    manifest + SHA256_DIGEST_LENGTH, SHA256_DIGEST_LENGTH) != 0;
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
 * store (the caller then decides from the parsed form).  One view, ended
 * before the return: nothing blocks while it is held.
 */
int
eg_store_program(struct eg_store_view *sv, const struct eg_ident *file,
    const char *path, struct eg_store_prog *out)
{
	struct eg_prog_disk byid, bypath;
	uint8_t key[1 + PATH_MAX];
	const struct eg_prog_disk *best;
	bool hid, hpath;
	int error;

	error = mapstate_view_begin(sv->v);
	if (error != 0)
		return (error);
	hid = hpath = false;
	if (file != NULL && file->valid) {
		error = eg_prog_get(sv, key, eg_ident_key(key, file), &byid);
		if (error == 0)
			hid = true;
		else if (error != ENOENT)
			goto out;
	}
	if (path != NULL && path[0] != '\0' && strlen(path) < PATH_MAX) {
		error = eg_prog_get(sv, key, eg_path_key(key, path), &bypath);
		if (error == 0)
			hpath = true;
		else if (error != ENOENT)
			goto out;
	}
	error = 0;
	if (!hid && !hpath) {
		error = ENOENT;
		goto out;
	}
	if (hid && hpath)
		best = le64dec(byid.epd_index) >= le64dec(bypath.epd_index) ?
		    &byid : &bypath;
	else
		best = hid ? &byid : &bypath;
	out->policy = (enum eg_broker_policy)le32dec(best->epd_policy);
	out->index = le64dec(best->epd_index);
	memcpy(out->label, best->epd_label, sizeof(out->label));
	out->label[sizeof(out->label) - 1] = '\0';
out:
	mapstate_view_end(sv->v);
	return (error);
}
