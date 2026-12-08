/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * libFuzzer target over a libmapstate store (mapped-state design 13.5).
 * The input, after its first byte (reserved), is the data file of a store
 * of the schema below.  Beside it the harness puts the epoch file of a
 * real store of that schema, made at start-up in the fuzzing directory
 * (this boot, this file system), with its clean mark taken back: the run
 * before was not orderly on this boot, so the open verifies the input
 * (step 6), then serves it, recovers its previous snapshot, rebuilds it or
 * refuses it.  Every served store is iterated, read and verified.  Faults
 * are what the sanitizers and the fuzzer report.
 *
 * At start-up the harness opens the real store's own data file behind that
 * epoch and requires the open to verify it and serve it unchanged: a
 * harness whose inputs were all rebuilt before being read would stop there
 * (L1c review 1 H-1).  At exit it prints how many inputs reached the
 * verify, and how they ended.  With MAPSTATE_FUZZ_SEED=DIR it also writes
 * that data file, as an input, to DIR/seed.
 *
 * With MAPSTATE_FUZZ_SMOKE=1 the run is a smoke campaign with a stated
 * end, not a time: it exits once a mutated input (one that differs from
 * the seed) has been verified and served, and another has been rebuilt,
 * so both ends of the ladder are shown to read fuzzed bytes.
 *
 * A clean-flagged store may fault by design (the verify is skipped); its
 * property, a served store within ms_unclean_max + 1 starts, is the ATF
 * fuzzer's (mapstate_fuzz_test).
 */

#include <sys/param.h>
#include <sys/stat.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sys/endian.h>

#include "mapstate.h"
#include "lmdb.h"

/* The store: a live table, a MULTI one, an EVICT one, a frozen one. */
static const struct mapstate_table tables[] = {
	{ "kv", MAPSTATE_LIVE, 0, 1, 64, 0, 512, 1000, 0, 0 },
	{ "multi", MAPSTATE_LIVE, MAPSTATE_T_MULTI, 1, 32, 8, 8, 16, 0, 0 },
	{ "evict", MAPSTATE_LIVE, MAPSTATE_T_EVICT | MAPSTATE_T_CRC, 1, 32,
	    0, 64, 4, 0, 0 },
	{ "frozen", MAPSTATE_FROZEN, 0, 1, 256, 0, 256, 1000, 1 << 20, 0 },
};
enum { T_KV, T_MULTI, T_EVICT, T_FROZEN };

/* The epoch file (mapped-state design 6.5; lib/libmapstate/tests). */
#define	EP_OPEN		8
#define	EP_CLEAN	16
#define	EP_CRC		56
#define	EP_SIZE		64

static uint32_t
crc32c(const uint8_t *p, size_t len)
{
	uint32_t c = ~0U;
	int k;

	while (len-- > 0) {
		c ^= *p++;
		for (k = 0; k < 8; k++)
			c = (c & 1) != 0 ? (c >> 1) ^ 0x82f63b78U : c >> 1;
	}
	return (~c);
}

static char dir[PATH_MAX];
static uint8_t epoch[EP_SIZE];		/* the real store's, made unclean */
static uint8_t *seed_data;		/* its data file */
static size_t seed_len;
static int smoke;

/* What the inputs reached (printed at exit). */
static struct {
	uint64_t	inputs, verifies, verified, served, prev, rebuilt;
	uint64_t	refused, mutated_served, mutated_rebuilt;
} n;

/*
 * The verify libmapstate calls (linked with --wrap=mdb_env_verify_fd):
 * counted, so the harness can show that its inputs are read.
 */
int	__wrap_mdb_env_verify_fd(int, unsigned int, unsigned int,
	    MDB_verify_report *);
int	__real_mdb_env_verify_fd(int, unsigned int, unsigned int,
	    MDB_verify_report *);

int
__wrap_mdb_env_verify_fd(int fd, unsigned int psize, unsigned int flags,
    MDB_verify_report *rep)
{
	int rc;

	n.verifies++;
	if ((rc = __real_mdb_env_verify_fd(fd, psize, flags, rep)) == 0)
		n.verified++;
	return (rc);
}

static struct mapstate_schema
schema(void)
{
	struct mapstate_schema s;

	memset(&s, 0, sizeof(s));
	s.ms_name = "st";
	s.ms_ntables = nitems(tables);
	s.ms_tables = tables;
	s.ms_readers = 1;
	/* Step 2 counts this start: one more is still a verify (step 4). */
	s.ms_unclean_max = 2;
	s.ms_queue_max = 1;
	return (s);
}

static void
put(const char *path, const uint8_t *b, size_t len)
{
	int fd;

	if ((fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600)) < 0)
		err(1, "%s", path);
	if (len > 0 && write(fd, b, len) != (ssize_t)len)
		err(1, "%s", path);
	(void)close(fd);
}

static uint8_t *
get(const char *path, size_t *lenp)
{
	struct stat st;
	uint8_t *b;
	int fd;

	if ((fd = open(path, O_RDONLY)) < 0 || fstat(fd, &st) != 0)
		err(1, "%s", path);
	if ((b = malloc((size_t)st.st_size + 1)) == NULL)
		err(1, "malloc");
	if (pread(fd, b, (size_t)st.st_size, 0) != st.st_size)
		err(1, "%s", path);
	(void)close(fd);
	*lenp = (size_t)st.st_size;
	return (b);
}

static int
open_store(struct mapstate **msp)
{
	struct mapstate_schema s = schema();
	int dfd, rc;

	if ((dfd = open(".", O_RDONLY | O_DIRECTORY)) < 0)
		err(1, "%s", dir);
	rc = mapstate_open(dfd, &s, 0, msp);
	(void)close(dfd);
	return (rc);
}

/* The input's store, behind the unclean epoch. */
static void
stage(const uint8_t *data, size_t len)
{

	(void)unlink("st/lock.mdb");
	(void)mkdir("st", 0700);
	put("st/data.mdb", data, len);
	put("st.epoch", epoch, sizeof(epoch));
}

static void
fill(struct mapstate *ms)
{
	struct mapstate_frozen *fz;
	struct mapstate_txn *tx;
	char k[16];
	int i;

	if (mapstate_txn_begin(ms, &tx) != 0)
		errx(1, "seed: %s", mapstate_errdetail());
	for (i = 0; i < 32; i++) {
		snprintf(k, sizeof(k), "k%02d", i);
		if (mapstate_put(tx, T_KV, k, strlen(k), k, strlen(k)) != 0 ||
		    mapstate_put(tx, T_EVICT, k, strlen(k), k, strlen(k)) != 0)
			errx(1, "seed: %s", mapstate_errdetail());
		/* The MULTI table holds 16 values: two for each of 8 keys. */
		if (i * 2 < (int)tables[T_MULTI].mt_max_entries &&
		    (mapstate_put(tx, T_MULTI, k, strlen(k), "AAAAAAAA", 8) !=
		    0 || mapstate_put(tx, T_MULTI, k, strlen(k), "BBBBBBBB",
		    8) != 0))
			errx(1, "seed: %s", mapstate_errdetail());
	}
	if (mapstate_frozen_begin(tx, T_FROZEN, &fz) != 0)
		errx(1, "seed: %s", mapstate_errdetail());
	for (i = 0; i < 64; i++) {
		snprintf(k, sizeof(k), "f%02d", i);
		if (mapstate_frozen_add(fz, k, strlen(k), k, strlen(k), 0) != 0)
			errx(1, "seed: %s", mapstate_errdetail());
	}
	if (mapstate_frozen_commit(fz) != 0 || mapstate_txn_commit(tx) != 0)
		errx(1, "seed: %s", mapstate_errdetail());
}

static void
report(void)
{

	fprintf(stderr, "mapstate-fuzz: %ju inputs: %ju verifies (%ju "
	    "passed); %ju served (%ju from the previous snapshot, %ju "
	    "mutated), %ju rebuilt (%ju mutated), %ju refused\n",
	    (uintmax_t)n.inputs, (uintmax_t)n.verifies, (uintmax_t)n.verified,
	    (uintmax_t)n.served, (uintmax_t)n.prev,
	    (uintmax_t)n.mutated_served, (uintmax_t)n.rebuilt,
	    (uintmax_t)n.mutated_rebuilt, (uintmax_t)n.refused);
}

int	LLVMFuzzerInitialize(int *, char ***);

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
	struct mapstate_schema s = schema();
	struct mapstate_stats st;
	struct mapstate *ms;
	const char *seed;
	uint8_t *data, *in;
	size_t len;
	char path[PATH_MAX];
	int dfd, rc;

	(void)argc;
	(void)argv;
	snprintf(dir, sizeof(dir), "/tmp/mapstate-fuzz.%d", (int)getpid());
	if (mkdir(dir, 0700) != 0 || chdir(dir) != 0)
		err(1, "%s", dir);
	/* A real store, closed in order: its epoch is this boot's. */
	if ((dfd = open(".", O_RDONLY | O_DIRECTORY)) < 0)
		err(1, "%s", dir);
	if (mapstate_open(dfd, &s, MAPSTATE_O_CREATE, &ms) != 0)
		errx(1, "seed: %s", mapstate_errdetail());
	(void)close(dfd);
	fill(ms);
	if (mapstate_close(ms) != 0)
		errx(1, "seed: %s", mapstate_errdetail());
	data = get("st.epoch", &len);
	if (len != sizeof(epoch))
		errx(1, "st.epoch: %zu bytes", len);
	memcpy(epoch, data, sizeof(epoch));
	free(data);
	/* Its clean mark taken back: an unclean start on this boot. */
	le64enc(epoch + EP_CLEAN, le64dec(epoch + EP_OPEN) - 1);
	le32enc(epoch + EP_CRC, crc32c(epoch, EP_CRC));

	/* The harness's own check: the good store is verified and served. */
	data = get("st/data.mdb", &len);
	stage(data, len);
	rc = open_store(&ms);
	if (rc != 0)
		errx(1, "the seed store did not open unchanged (%d): %s", rc,
		    mapstate_errdetail());
	if (mapstate_stats(ms, &st) != 0 || st.st_unclean_starts != 1 ||
	    n.verifies == 0 || n.verified == 0 || st.st_rebuilds != 0)
		errx(1, "the seed store was not verified and served: %ju "
		    "unclean starts, %ju verifies", (uintmax_t)
		    st.st_unclean_starts, (uintmax_t)n.verifies);
	(void)mapstate_close(ms);
	memset(&n, 0, sizeof(n));
	if ((seed = getenv("MAPSTATE_FUZZ_SEED")) != NULL) {
		if ((in = malloc(len + 1)) == NULL)
			err(1, "malloc");
		in[0] = 0;
		memcpy(in + 1, data, len);
		snprintf(path, sizeof(path), "%s/seed", seed);
		put(path, in, len + 1);
		free(in);
	}
	seed_data = data;
	seed_len = len;
	smoke = getenv("MAPSTATE_FUZZ_SMOKE") != NULL;
	if (atexit(report) != 0)
		err(1, "atexit");
	return (0);
}

static int
visit(const void *k, size_t kl, const void *v, size_t vl, void *arg)
{

	(void)k;
	(void)v;
	*(size_t *)arg += kl + vl;
	return (0);
}

int	LLVMFuzzerTestOneInput(const uint8_t *, size_t);

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct mapstate_verify_report rep;
	struct mapstate_stats st;
	struct mapstate_view *v;
	struct mapstate *ms;
	const void *p;
	size_t sum, vlen;
	uint32_t t;
	int rc;
	bool mutated;

	if (size < 1)
		return (0);
	n.inputs++;
	mutated = size - 1 != seed_len ||
	    memcmp(data + 1, seed_data, seed_len) != 0;
	stage(data + 1, size - 1);
	rc = open_store(&ms);
	if (rc != 0 && rc != MAPSTATE_REBUILD) {
		n.refused++;
		return (0);
	}
	if (rc == MAPSTATE_REBUILD) {
		n.rebuilt++;
		n.mutated_rebuilt += mutated;
	} else {
		n.served++;
		n.mutated_served += mutated;
		if (mapstate_stats(ms, &st) == 0 && st.st_recovered_prev != 0)
			n.prev++;
	}
	if (mapstate_view_alloc(ms, &v) == 0) {
		for (t = 0; t < nitems(tables); t++)
			if (mapstate_view_begin(v) == 0) {
				sum = 0;
				(void)mapstate_iter(v, t, NULL, 0, visit, &sum);
				(void)mapstate_get(v, t, "k07", 3, &p, &vlen);
				mapstate_view_end(v);
			}
		mapstate_view_free(v);
	}
	(void)mapstate_verify(ms, &rep);
	(void)mapstate_close(ms);
	if (smoke && n.mutated_served > 0 && n.mutated_rebuilt > 0) {
		/* libFuzzer takes an exit(3) of the target for a crash. */
		report();
		fprintf(stderr, "mapstate-fuzz: smoke campaign done\n");
		_Exit(0);
	}
	return (0);
}
