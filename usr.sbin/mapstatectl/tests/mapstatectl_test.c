/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * mapstatectl(8): stores are made with libmapstate in the case's work
 * directory, and the installed tool is run on them.
 */

#include <sys/param.h>
#include <sys/wait.h>

#include <sysexits.h>

#include "mapstate_test.h"

#define	CTL		"/usr/sbin/mapstatectl"
#define	MT_COPY		"copy"

/* Run mapstatectl with stdin from in and stdout to out; its exit status. */
static int
ctl(const char *in, const char *out, const char *a0, const char *a1,
    const char *a2)
{
	pid_t pid;
	int fd, status;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (in != NULL) {
			if ((fd = open(in, O_RDONLY)) < 0)
				_exit(126);
			(void)dup2(fd, STDIN_FILENO);
		}
		if (out != NULL) {
			if ((fd = open(out, O_WRONLY | O_CREAT | O_TRUNC,
			    0600)) < 0)
				_exit(126);
			(void)dup2(fd, STDOUT_FILENO);
		}
		execl(CTL, "mapstatectl", a0, a1, a2, (char *)NULL);
		_exit(127);
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE_MSG(WIFEXITED(status), "mapstatectl status %#x", status);
	return (WEXITSTATUS(status));
}

#define	CTL_EXPECT(want, in, out, a0, a1, a2) do {			\
	int ctl_rc_ = ctl(in, out, a0, a1, a2);				\
	ATF_REQUIRE_MSG(ctl_rc_ == (want),				\
	    "mapstatectl %s %s %s: exit %d, want %d", a0, a1,		\
	    (a2) != NULL ? (const char *)(a2) : "", ctl_rc_, (want));	\
} while (0)

/* Every table kind of mapstate_test.h, a feature bit and a manifest. */
static struct mapstate_schema
full_schema(const char *name, uint32_t flags)
{
	struct mapstate_schema s;

	s = mt_schema(flags);
	s.ms_name = name;
	s.ms_feat_compat = 0x4;
	return (s);
}

static void
fill(struct mapstate *ms)
{
	struct mapstate_frozen *fz;
	struct mapstate_txn *tx;
	uint64_t u;
	char k[32], v[64];
	int i;

	MT_OK(mapstate_txn_begin(ms, &tx));
	for (i = 0; i < 50; i++) {
		snprintf(k, sizeof(k), "key%02d", i);
		snprintf(v, sizeof(v), "VALUE-%04d", i);
		MT_OK(mapstate_put(tx, T_KV, k, strlen(k), v, strlen(v)));
		snprintf(v, sizeof(v), "CRC-RECORD-%04d", i);
		MT_OK(mapstate_put(tx, T_CRC, k, strlen(k), v, strlen(v)));
		snprintf(k, sizeof(k), "/a/long/text/key/%d", i);
		MT_OK(mapstate_put(tx, T_TEXT, k, strlen(k), "t", 1));
		u = (uint64_t)i * 1000;
		MT_OK(mapstate_put(tx, T_U64, &u, sizeof(u), "u", 1));
	}
	for (i = 0; i < 4; i++) {
		snprintf(k, sizeof(k), "e%d", i);
		MT_OK(mapstate_put(tx, T_EVICT, k, strlen(k), "ev", 2));
	}
	MT_OK(mapstate_put(tx, T_MULTI, "m", 1, "AAAAAAAA", 8));
	MT_OK(mapstate_put(tx, T_MULTI, "m", 1, "BBBBBBBB", 8));
	MT_OK(mapstate_frozen_begin(tx, T_FROZEN, &fz));
	for (i = 0; i < 100; i++) {
		snprintf(k, sizeof(k), "f%d", i);
		snprintf(v, sizeof(v), "FROZEN-RECORD-%04d", i);
		MT_OK(mapstate_frozen_add(fz, k, strlen(k), v, strlen(v), 0));
	}
	MT_OK(mapstate_frozen_commit(fz));
	MT_OK(mapstate_source_set(tx, "manifest-1", 10));
	MT_OK(mapstate_txn_commit(tx));
}

static void
make_store(const char *name, uint32_t sflags, uint32_t oflags)
{
	struct mapstate_schema s;
	struct mapstate *ms;

	s = full_schema(name, sflags);
	ms = mt_open(&s, MAPSTATE_O_CREATE | oflags, 0);
	fill(ms);
	MT_OK(mapstate_close(ms));
}

static void
files_equal(const char *a, const char *b)
{
	struct stat sa, sb;
	char *ba, *bb;
	int fa, fb;

	fa = open(a, O_RDONLY);
	fb = open(b, O_RDONLY);
	ATF_REQUIRE(fa >= 0 && fb >= 0);
	ATF_REQUIRE(fstat(fa, &sa) == 0 && fstat(fb, &sb) == 0);
	ATF_REQUIRE_MSG(sa.st_size == sb.st_size, "%s and %s differ in size",
	    a, b);
	ba = malloc((size_t)sa.st_size + 1);
	bb = malloc((size_t)sb.st_size + 1);
	ATF_REQUIRE(ba != NULL && bb != NULL);
	ATF_REQUIRE(read(fa, ba, (size_t)sa.st_size) == sa.st_size);
	ATF_REQUIRE(read(fb, bb, (size_t)sb.st_size) == sb.st_size);
	ATF_REQUIRE_MSG(memcmp(ba, bb, (size_t)sa.st_size) == 0,
	    "%s and %s differ", a, b);
	free(ba);
	free(bb);
	(void)close(fa);
	(void)close(fb);
}

static bool
file_has(const char *path, const char *text)
{
	struct stat st;
	char *b;
	bool found;
	int fd;

	fd = open(path, O_RDONLY);
	ATF_REQUIRE(fd >= 0 && fstat(fd, &st) == 0);
	b = calloc(1, (size_t)st.st_size + 1);
	ATF_REQUIRE(b != NULL);
	ATF_REQUIRE(read(fd, b, (size_t)st.st_size) == st.st_size);
	found = strstr(b, text) != NULL;
	free(b);
	(void)close(fd);
	return (found);
}

/* Flip one byte of a marker in a store's data.mdb, as damage would. */
static void
flip(const char *data, const char *marker)
{
	struct stat st;
	uint8_t *b;
	size_t mlen, off;
	int fd;

	fd = open(data, O_RDWR);
	ATF_REQUIRE(fd >= 0 && fstat(fd, &st) == 0);
	b = malloc((size_t)st.st_size);
	ATF_REQUIRE(b != NULL);
	ATF_REQUIRE(pread(fd, b, (size_t)st.st_size, 0) == st.st_size);
	mlen = strlen(marker);
	for (off = 0; off + mlen <= (size_t)st.st_size; off++)
		if (memcmp(b + off, marker, mlen) == 0)
			break;
	ATF_REQUIRE_MSG(off + mlen <= (size_t)st.st_size, "%s not found",
	    marker);
	b[off + 2] ^= 0x20;
	ATF_REQUIRE(pwrite(fd, b + off + 2, 1, (off_t)(off + 2)) == 1);
	free(b);
	(void)close(fd);
}

static void
require_absent(const char *name)
{
	struct stat st;

	ATF_REQUIRE_MSG(stat(name, &st) != 0 && errno == ENOENT,
	    "%s exists", name);
}

/*
 * dump, then load into a new store, gives the same logical contents:
 * the consumer's schema opens the copy and reads every kind of table,
 * and the copy dumps to the same bytes.
 */
ATF_TC_WITHOUT_HEAD(dump_load_roundtrip);
ATF_TC_BODY(dump_load_roundtrip, tc)
{
	struct mapstate_schema s;
	struct mapstate_view *v;
	struct mapstate *ms;
	const void *vals[4];
	char buf[64];
	size_t n, len;
	uint64_t u;

	make_store(MT_NAME, 0, 0);
	CTL_EXPECT(0, NULL, "d1", "dump", MT_NAME, NULL);
	CTL_EXPECT(0, "d1", NULL, "load", MT_COPY, NULL);
	require_absent(MT_COPY ".load");
	require_absent(MT_COPY ".load.epoch");
	CTL_EXPECT(0, NULL, "d2", "dump", MT_COPY, NULL);
	files_equal("d1", "d2");

	s = full_schema(MT_COPY, 0);
	ms = mt_open(&s, 0, 0);
	mt_expect(ms, T_KV, "key07", "VALUE-0007");
	mt_expect(ms, T_CRC, "key49", "CRC-RECORD-0049");
	mt_expect(ms, T_TEXT, "/a/long/text/key/3", "t");
	mt_expect(ms, T_EVICT, "e3", "ev");
	mt_expect(ms, T_FROZEN, "f42", "FROZEN-RECORD-0042");
	MT_OK(mapstate_view_alloc(ms, &v));
	MT_OK(mapstate_view_begin(v));
	n = nitems(vals);
	MT_OK(mapstate_get_multi(v, T_MULTI, "m", 1, vals, &n));
	ATF_REQUIRE_EQ(2, n);
	u = 7000;
	MT_OK(mapstate_get_copy(v, T_U64, &u, sizeof(u), buf, sizeof(buf),
	    &len));
	mapstate_view_end(v);
	mapstate_view_free(v);
	len = sizeof(buf);
	MT_OK(mapstate_source_get(ms, buf, &len));
	ATF_REQUIRE(len == 10 && memcmp(buf, "manifest-1", 10) == 0);
	MT_OK(mapstate_close(ms));
}

ATF_TC_WITHOUT_HEAD(verify_and_stat);
ATF_TC_BODY(verify_and_stat, tc)
{

	uint8_t eb[EPT_SIZE], ea[EPT_SIZE], *db, *da;
	size_t dbl, dal;

	make_store(MT_NAME, 0, 0);
	mt_epoch_read(eb);
	mt_file(MT_DATA, &db, &dbl);
	CTL_EXPECT(0, NULL, "v", "verify", MT_NAME, NULL);
	ATF_REQUIRE(file_has("v", "passes"));
	ATF_REQUIRE(file_has("v", "closed in order"));
	CTL_EXPECT(0, NULL, "s", "stat", MT_NAME, NULL);
	ATF_REQUIRE(file_has("s", "table frozen frozen"));
	ATF_REQUIRE(file_has("s", "table kv live flags 0 entries 50"));
	ATF_REQUIRE(file_has("s", "features compat 0x4"));
	CTL_EXPECT(0, NULL, "d", "dump", MT_NAME, NULL);
	/* Read-only: the epoch and the data file are as they were. */
	mt_epoch_read(ea);
	ATF_REQUIRE_MSG(memcmp(eb, ea, EPT_SIZE) == 0,
	    "mapstatectl wrote the epoch file");
	mt_file(MT_DATA, &da, &dal);
	ATF_REQUIRE_MSG(dbl == dal && memcmp(db, da, dbl) == 0,
	    "mapstatectl wrote the data file");
	free(db);
	free(da);
}

static void
crash_child(void *arg __unused)
{
	struct mapstate_schema s;
	struct mapstate *ms;
	int dfd;

	s = full_schema(MT_NAME, 0);
	dfd = open(".", O_RDONLY | O_DIRECTORY);
	MT_CHILD_OK(mapstate_open(dfd, &s, 0, &ms));
	MT_CHILD_OK(mt_child_put(ms, "key07", "after-the-crash"));
	/* No close: the service crashes. */
}

/*
 * L1b review 1 H-1: a store its service left unclean is verified and
 * served, not refused; what a consumer would decide is printed.
 */
ATF_TC_WITHOUT_HEAD(unclean_store_is_verified);
ATF_TC_BODY(unclean_store_is_verified, tc)
{

	make_store(MT_NAME, 0, 0);
	mt_in_child(crash_child, NULL);
	CTL_EXPECT(0, NULL, "v", "verify", MT_NAME, NULL);
	ATF_REQUIRE(file_has("v", "not closed in order"));
	ATF_REQUIRE(file_has("v", "passes"));
	CTL_EXPECT(0, NULL, "d", "dump", MT_NAME, NULL);
	/* "after-the-crash" in hex. */
	ATF_REQUIRE(file_has("d", "61667465722d7468652d6372617368"));
}

/*
 * L1b review 1 H-1(b): a store marked clean with a damaged live page is
 * verified before it is mapped: verify exits 1, it does not crash.
 */
ATF_TC_WITHOUT_HEAD(clean_store_damaged_page);
ATF_TC_BODY(clean_store_damaged_page, tc)
{

	make_store(MT_NAME, 0, 0);
	mt_damage_pages("VALUE-0007", strlen("VALUE-0007"));
	CTL_EXPECT(1, NULL, NULL, "verify", MT_NAME, NULL);
	CTL_EXPECT(1, NULL, NULL, "dump", MT_NAME, NULL);
}

/* A damaged frozen image: verify reports it, dump refuses to lose it. */
ATF_TC_WITHOUT_HEAD(damaged_frozen_fails_closed);
ATF_TC_BODY(damaged_frozen_fails_closed, tc)
{

	make_store(MT_NAME, 0, 0);
	flip(MT_DATA, "FROZEN-RECORD-0042");
	CTL_EXPECT(1, NULL, "v", "verify", MT_NAME, NULL);
	ATF_REQUIRE(file_has("v", "damaged"));
	CTL_EXPECT(1, NULL, "d", "dump", MT_NAME, NULL);
}

/* A record failing its CRC is skipped by reads: dump refuses. */
ATF_TC_WITHOUT_HEAD(crc_failure_fails_dump);
ATF_TC_BODY(crc_failure_fails_dump, tc)
{

	make_store(MT_NAME, 0, 0);
	flip(MT_DATA, "CRC-RECORD-0042");
	CTL_EXPECT(1, NULL, "d", "dump", MT_NAME, NULL);
	ATF_REQUIRE(!file_has("d", "\nend\n"));
}

/* A store held by a running instance: no wait without -w. */
ATF_TC_WITHOUT_HEAD(held_store_is_busy);
ATF_TC_BODY(held_store_is_busy, tc)
{
	struct mapstate_schema s;
	struct mapstate *ms;

	make_store(MT_NAME, 0, 0);
	s = full_schema(MT_NAME, 0);
	ms = mt_open(&s, 0, 0);
	CTL_EXPECT(EX_TEMPFAIL, NULL, NULL, "verify", MT_NAME, NULL);
	MT_OK(mapstate_close(ms));
	CTL_EXPECT(0, NULL, NULL, "-w", "verify", MT_NAME);
}

/* load makes new stores only, and a bad dump leaves nothing behind. */
ATF_TC_WITHOUT_HEAD(load_refusals);
ATF_TC_BODY(load_refusals, tc)
{
	FILE *f;

	make_store(MT_NAME, 0, 0);
	CTL_EXPECT(0, NULL, "d", "dump", MT_NAME, NULL);
	CTL_EXPECT(EX_CANTCREAT, "d", NULL, "load", MT_NAME, NULL);

	/* A record for a table the dump did not declare. */
	f = fopen("bad", "w");
	ATF_REQUIRE(f != NULL);
	fprintf(f, "mapstate-dump 1\nfeatures 0 0 0\n"
	    "table kv live 0 1 64 0 512 1000 0 0\n"
	    "data kv\n6b 76\n"
	    "data nosuch\n6b 76\nend\n");
	ATF_REQUIRE(fclose(f) == 0);
	CTL_EXPECT(EX_DATAERR, "bad", NULL, "load", MT_COPY, NULL);
	require_absent(MT_COPY);
	require_absent(MT_COPY ".epoch");
	require_absent(MT_COPY ".load");
	require_absent(MT_COPY ".load.epoch");
	require_absent(MT_COPY ".load.new");

	/* Not a dump at all. */
	f = fopen("bad", "w");
	ATF_REQUIRE(f != NULL);
	fprintf(f, "something else\n");
	ATF_REQUIRE(fclose(f) == 0);
	CTL_EXPECT(EX_DATAERR, "bad", NULL, "load", MT_COPY, NULL);
	require_absent(MT_COPY);
}

/*
 * A PRIMARY store, whose class the store does not record, is verified
 * and dumped without MAPSTATE_O_WEAK_DURABILITY.
 */
ATF_TC_WITHOUT_HEAD(primary_store_read_only);
ATF_TC_BODY(primary_store_read_only, tc)
{

	make_store(MT_NAME, MAPSTATE_S_PRIMARY | MAPSTATE_S_DURABLE,
	    MAPSTATE_O_WEAK_DURABILITY | (mt_on_zfs() ?
	    MAPSTATE_O_SYNC_CHECKED : 0));
	CTL_EXPECT(0, NULL, NULL, "verify", MT_NAME, NULL);
	CTL_EXPECT(0, NULL, "d", "dump", MT_NAME, NULL);
}

/*
 * On ZFS, a DURABLE store needs MAPSTATE_O_SYNC_CHECKED to be opened for
 * writing.  mapstatectl opens it read-only, which needs no statement, and
 * load writes a LAZY store, which needs none either: the tool never
 * claims the flag.
 */
ATF_TC_WITHOUT_HEAD(durable_on_zfs_needs_no_statement);
ATF_TC_BODY(durable_on_zfs_needs_no_statement, tc)
{
	struct mapstate_schema s;
	struct mapstate *ms;

	MT_REQUIRE_ZFS();
	make_store(MT_NAME, MAPSTATE_S_DURABLE, MAPSTATE_O_SYNC_CHECKED);
	CTL_EXPECT(0, NULL, NULL, "verify", MT_NAME, NULL);
	CTL_EXPECT(0, NULL, NULL, "stat", MT_NAME, NULL);
	CTL_EXPECT(0, NULL, "d", "dump", MT_NAME, NULL);
	CTL_EXPECT(0, "d", NULL, "load", MT_COPY, NULL);
	/* The consumer's own open of the copy still needs the statement. */
	s = full_schema(MT_COPY, MAPSTATE_S_DURABLE);
	ATF_REQUIRE_EQ(EOPNOTSUPP, mapstate_open(mt_dirfd(), &s, 0, &ms));
	ms = mt_open(&s, 0, 0);
	mt_expect(ms, T_KV, "key07", "VALUE-0007");
	MT_OK(mapstate_close(ms));
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, dump_load_roundtrip);
	ATF_TP_ADD_TC(tp, verify_and_stat);
	ATF_TP_ADD_TC(tp, unclean_store_is_verified);
	ATF_TP_ADD_TC(tp, clean_store_damaged_page);
	ATF_TP_ADD_TC(tp, damaged_frozen_fails_closed);
	ATF_TP_ADD_TC(tp, crc_failure_fails_dump);
	ATF_TP_ADD_TC(tp, held_store_is_busy);
	ATF_TP_ADD_TC(tp, load_refusals);
	ATF_TP_ADD_TC(tp, primary_store_read_only);
	ATF_TP_ADD_TC(tp, durable_on_zfs_needs_no_statement);
	return (atf_no_error());
}
