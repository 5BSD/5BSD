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
#include <sys/capsicum.h>
#include <sys/wait.h>

#include <signal.h>
#include <sysexits.h>

#include "mapstate_fi.h"
#include "mapstate_test.h"
#include "mapstate_vcache.h"

/* The tool under test; tests/san builds it sanitized and names its own. */
#ifndef CTL
#define	CTL		"/usr/sbin/mapstatectl"
#endif
#define	MT_COPY		"copy"
/* The shim of lib/libmapstate/tests, preloaded (mapstate_fi.h). */
#define	FI_SO		"/usr/tests/lib/libmapstate/libmapstate_fi.so"
#define	FI_FD		3	/* the shim's count or trace descriptor */

/*
 * Run mapstatectl with argv, stdin from in, stdout to out, stderr to
 * err, and the shim preloaded with fi (MAPSTATE_FI) when fi is not NULL,
 * its descriptor FI_FD the file fifile.  The raw wait status.
 */
static int
ctl_run(const char *in, const char *out, const char *err, const char *fi,
    const char *fifile, const char *const argv[])
{
	pid_t pid;
	int fd, status;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (in != NULL && ((fd = open(in, O_RDONLY)) < 0 ||
		    dup2(fd, STDIN_FILENO) < 0))
			_exit(126);
		if (out != NULL && ((fd = open(out, O_WRONLY | O_CREAT |
		    O_TRUNC, 0600)) < 0 || dup2(fd, STDOUT_FILENO) < 0))
			_exit(126);
		if (err != NULL && ((fd = open(err, O_WRONLY | O_CREAT |
		    O_TRUNC, 0600)) < 0 || dup2(fd, STDERR_FILENO) < 0))
			_exit(126);
		if (fi != NULL) {
			if (fifile != NULL && ((fd = open(fifile, O_WRONLY |
			    O_CREAT | O_TRUNC, 0600)) < 0 ||
			    dup2(fd, FI_FD) < 0))
				_exit(126);
			if (setenv("LD_PRELOAD", FI_SO, 1) != 0 ||
			    setenv("MAPSTATE_FI", fi, 1) != 0)
				_exit(126);
		}
		execv(CTL, __DECONST(char *const *, argv));
		_exit(127);
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	return (status);
}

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

/* Remove a store's files, by its name. */
static void
rm_store(const char *name)
{
	char p[PATH_MAX];

	snprintf(p, sizeof(p), "%s/data.mdb", name);
	(void)unlink(p);
	snprintf(p, sizeof(p), "%s/lock.mdb", name);
	(void)unlink(p);
	(void)rmdir(name);
	snprintf(p, sizeof(p), "%s.epoch", name);
	(void)unlink(p);
}

static void
wl_cleanup(void)
{

	rm_store(MT_NAME);
}

static void
wl_cleanup_copy(void)
{

	rm_store(MT_COPY);
	rm_store(MT_COPY ".load");
	rm_store(MT_COPY ".load.new");
}

/* Write text to a file. */
static void
put_text(const char *path, const char *text, size_t len)
{
	int fd;

	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(write(fd, text, len) == (ssize_t)len);
	(void)close(fd);
}

/* Nothing of a load of MT_COPY is left. */
static void
nothing_left(const char *what)
{
	static const char *names[] = { MT_COPY, MT_COPY ".epoch",
	    MT_COPY ".load", MT_COPY ".load.epoch", MT_COPY ".load.new" };
	struct stat st;
	size_t i;

	for (i = 0; i < nitems(names); i++)
		ATF_REQUIRE_MSG(stat(names[i], &st) != 0 && errno == ENOENT,
		    "%s: %s is left", what, names[i]);
}

/*
 * L1b review 2 L-B, L-D: the dump parser refuses what dump does not
 * write, and leaves nothing behind.
 */
ATF_TC_WITHOUT_HEAD(load_parser_refusals);
ATF_TC_BODY(load_parser_refusals, tc)
{
	static const struct {
		const char	*what;
		const char	*dump;
		size_t		 len;	/* 0: strlen */
	} bad[] = {
#define	HEAD	"mapstate-dump 1\nfeatures 0 0 0\n"
#define	KV	"table kv live 0 1 64 0 512 1000 0 0\n"
#define	KW	"table kw live 0 1 64 0 512 1000 0 0\n"
		{ "a repeated section", HEAD KV "data kv\n6b 76\ndata kv\n6b "
		    "77\nend\n", 0 },
		{ "a missing section", HEAD KV KW "data kv\n6b 76\nend\n", 0 },
		{ "sections out of order", HEAD KV KW "data kw\n6b 76\ndata "
		    "kv\n6b 76\nend\n", 0 },
		{ "a NUL in a line", HEAD KV "data kv\n6b 76\0zz\nend\n",
		    sizeof(HEAD KV "data kv\n6b 76\0zz\nend\n") - 1 },
		{ "a signed count", HEAD "table kv live 0 1 64 0 512 -1 0 0\n"
		    "data kv\nend\n", 0 },
		{ "a count with a leading zero", HEAD "table kv live 0 1 64 0 "
		    "0512 1000 0 0\ndata kv\nend\n", 0 },
		{ "a count in hex", HEAD "table kv live 0 1 0x40 0 512 1000 0 "
		    "0\ndata kv\nend\n", 0 },
		{ "a tab before a count", HEAD "table kv live 0 1 \t64 0 512 "
		    "1000 0 0\ndata kv\nend\n", 0 },
		{ "a mask in decimal", "mapstate-dump 1\nfeatures 5 0 0\n" KV
		    "data kv\nend\n", 0 },
		{ "a mask with a leading zero", "mapstate-dump 1\nfeatures 0x04 "
		    "0 0\n" KV "data kv\nend\n", 0 },
#undef HEAD
#undef KV
#undef KW
	};
	const char *argv[] = { "mapstatectl", "load", MT_COPY, NULL };
	size_t i;
	int st;

	for (i = 0; i < nitems(bad); i++) {
		put_text("bad", bad[i].dump, bad[i].len != 0 ? bad[i].len :
		    strlen(bad[i].dump));
		st = ctl_run("bad", NULL, NULL, NULL, NULL, argv);
		ATF_REQUIRE_MSG(WIFEXITED(st) && WEXITSTATUS(st) == EX_DATAERR,
		    "%s: status %#x, want EX_DATAERR", bad[i].what, st);
		nothing_left(bad[i].what);
	}
}

/* Rewrite ms.meta of a store through LMDB itself (a damaged writer). */
static void
meta_put(const void *key, size_t klen, const char *val)
{
	MDB_env *env;
	MDB_txn *txn;
	MDB_dbi dbi;
	MDB_val k, v;

	ATF_REQUIRE(mdb_env_create(&env) == 0);
	ATF_REQUIRE(mdb_env_set_maxdbs(env, 2 * T_NTABLES + 2) == 0);
	ATF_REQUIRE(mdb_env_open(env, MT_NAME, 0, 0600) == 0);
	ATF_REQUIRE(mdb_txn_begin(env, NULL, 0, &txn) == 0);
	ATF_REQUIRE(mdb_dbi_open(txn, "ms.meta", 0, &dbi) == 0);
	k.mv_data = __DECONST(void *, key);
	k.mv_size = klen;
	v.mv_data = __DECONST(char *, val);
	v.mv_size = strlen(val);
	ATF_REQUIRE(mdb_put(txn, dbi, &k, &v, 0) == 0);
	ATF_REQUIRE(mdb_txn_commit(txn) == 0);
	mdb_env_close(env);
	(void)unlink(MT_NAME "/lock.mdb");
}

/*
 * L1b review 2 L-B (review 1 L-2, L-3): a descriptor key "t/" alone, or
 * a table name with a NUL, is damage: refused, not read as no tables or
 * as a shorter name.
 */
ATF_TC_WITHOUT_HEAD(stored_key_damage);
ATF_TC_BODY(stored_key_damage, tc)
{
	static const char nul_key[] = { 't', '/', 'k', 'v', '\0', 'x' };

	make_store(MT_NAME, 0, 0);
	meta_put("t/", 2, "garbage");
	CTL_EXPECT(1, NULL, NULL, "verify", MT_NAME, NULL);
	CTL_EXPECT(1, NULL, NULL, "dump", MT_NAME, NULL);
	wl_cleanup();
	make_store(MT_NAME, 0, 0);
	meta_put(nul_key, sizeof(nul_key), "garbage");
	CTL_EXPECT(1, NULL, NULL, "verify", MT_NAME, NULL);
}

#ifndef CTL_SANITIZED	/* The shim cases (tests/san/Makefile). */
/* The rights mapstatectl limited the parent directory to (the shim). */
static void
rights_of(const char *cmd, cap_rights_t *r)
{
	const char *argv[] = { "mapstatectl", cmd, MT_COPY,
	    NULL };
	unsigned long long w0, w1;
	char line[256];
	FILE *f;
	int st, found, fd;

	st = ctl_run(strcmp(cmd, "load") == 0 ? "d" : NULL, "out", NULL,
	    "trace:3", "trace", argv);
	ATF_REQUIRE_MSG(WIFEXITED(st) && WEXITSTATUS(st) == 0,
	    "mapstatectl %s: status %#x", cmd, st);
	f = fopen("trace", "r");
	ATF_REQUIRE(f != NULL);
	found = 0;
	while (fgets(line, sizeof(line), f) != NULL)
		/* The parent's limit; caph_limit_stdio() limits 0-2 too. */
		if (sscanf(line, "rights %d %llx:%llx", &fd, &w0, &w1) == 3 &&
		    fd > STDERR_FILENO) {
			memset(r, 0, sizeof(*r));
			r->cr_rights[0] = w0;
			r->cr_rights[1] = w1;
			found++;
		}
	(void)fclose(f);
	ATF_REQUIRE_EQ_MSG(1, found, "mapstatectl %s limited %d descriptors",
	    cmd, found);
}

/*
 * L1b review 2 L-B (review 1 L-5): the read commands limit the parent to
 * mapstate(3)'s read-only set, without load's rights to make, rename and
 * remove; load has them.
 */
ATF_TC_WITHOUT_HEAD(parent_rights);
ATF_TC_BODY(parent_rights, tc)
{
	static const char *reads[] = { "verify", "stat", "dump" };
	cap_rights_t r;
	size_t i;

	make_store(MT_COPY, 0, 0);
	for (i = 0; i < nitems(reads); i++) {
		rights_of(reads[i], &r);
		ATF_REQUIRE_MSG(cap_rights_is_set(&r, CAP_LOOKUP, CAP_READ,
		    CAP_PREAD, CAP_FLOCK) && !cap_rights_is_set(&r,
		    CAP_UNLINKAT) && !cap_rights_is_set(&r, CAP_MKDIRAT) &&
		    !cap_rights_is_set(&r, CAP_RENAMEAT_SOURCE),
		    "mapstatectl %s: rights %#jx:%#jx", reads[i],
		    (uintmax_t)r.cr_rights[0], (uintmax_t)r.cr_rights[1]);
	}
	CTL_EXPECT(0, NULL, "d", "dump", MT_COPY, NULL);
	wl_cleanup_copy();
	rights_of("load", &r);
	ATF_REQUIRE(cap_rights_is_set(&r, CAP_UNLINKAT, CAP_MKDIRAT,
	    CAP_RENAMEAT_SOURCE, CAP_RENAMEAT_TARGET));
}
#endif /* !CTL_SANITIZED */

static void
two_commits(void *arg __unused)
{
	struct mapstate_schema s = full_schema(MT_NAME, 0);
	struct mapstate *ms;
	int dfd;

	dfd = open(".", O_RDONLY | O_DIRECTORY);
	MT_CHILD_OK(mapstate_open(dfd, &s, 0, &ms));
	MT_CHILD_OK(mt_child_put(ms, "key01", "first-commit"));
	MT_CHILD_OK(mt_child_put(ms, "key02", "second-commit"));
	/* No close: the latest snapshot is the second commit's. */
}

/*
 * L1b review 2 L-B and L-C: the latest snapshot damaged, the previous one
 * served, with that verdict; dump refuses it unless -p, which says on
 * the standard error that the last commit is missing.
 */
ATF_TC_WITHOUT_HEAD(previous_snapshot_dump);
ATF_TC_BODY(previous_snapshot_dump, tc)
{
	const char *dump[] = { "mapstatectl", "dump", MT_NAME, NULL };
	const char *dump_p[] = { "mapstatectl", "-p", "dump", MT_NAME, NULL };
	int st;

	make_store(MT_NAME, 0, 0);
	mt_in_child(two_commits, NULL);
	mt_damage_latest_root();
	CTL_EXPECT(0, NULL, "v", "verify", MT_NAME, NULL);
	ATF_REQUIRE(file_has("v", "the previous one"));
	st = ctl_run(NULL, "d", "e", NULL, NULL, dump);
	ATF_REQUIRE_MSG(WIFEXITED(st) && WEXITSTATUS(st) == 1,
	    "dump of a previous-snapshot store: status %#x, want 1", st);
	ATF_REQUIRE(file_has("e", "-p dumps it"));
	st = ctl_run(NULL, "d", "e", NULL, NULL, dump_p);
	ATF_REQUIRE_MSG(WIFEXITED(st) && WEXITSTATUS(st) == 0,
	    "dump -p: status %#x", st);
	ATF_REQUIRE(file_has("e", "the last commit is not in this dump"));
	/* "first-commit" in hex, and not "second-commit". */
	ATF_REQUIRE(file_has("d", "66697273742d636f6d6d6974"));
	ATF_REQUIRE(!file_has("d", "7365636f6e642d636f6d6d6974"));
}

#ifndef CTL_SANITIZED	/* The shim cases (tests/san/Makefile). */
/*
 * The order of load's last steps (L1b review 1 M-1 and L-7), from the
 * shim's trace: the staging store verified, its directory renamed into
 * place, the parent synced, then the epoch file renamed, and synced.
 */
ATF_TC_WITHOUT_HEAD(load_order);
ATF_TC_BODY(load_order, tc)
{
	const char *argv[] = { "mapstatectl", "load", MT_COPY, NULL };
	char line[PATH_MAX + 64], op[32], path[PATH_MAX];
	int st, fd, n, verify, dir, dirsync, epoch, epochsync, dirfd;
	FILE *f;

	make_store(MT_NAME, 0, 0);
	CTL_EXPECT(0, NULL, "d", "dump", MT_NAME, NULL);
	st = ctl_run("d", NULL, NULL, "trace:3", "trace", argv);
	ATF_REQUIRE_MSG(WIFEXITED(st) && WEXITSTATUS(st) == 0,
	    "load: status %#x", st);
	f = fopen("trace", "r");
	ATF_REQUIRE(f != NULL);
	verify = dir = dirsync = epoch = epochsync = -1;
	dirfd = -1;
	for (n = 0; fgets(line, sizeof(line), f) != NULL; n++) {
		if (sscanf(line, "%31s %d %1023s", op, &fd, path) != 3)
			continue;
		if (strcmp(op, "verify") == 0 && dir < 0)
			verify = n;
		else if (strcmp(op, "renameat") == 0 &&
		    strcmp(path, MT_COPY ".load") == 0) {
			dir = n;
			dirfd = fd;
		} else if (strcmp(op, "renameat") == 0 &&
		    strcmp(path, MT_COPY ".load.epoch") == 0)
			epoch = n;
		else if (strcmp(op, "fsync") == 0 && fd == dirfd &&
		    dir >= 0 && epoch < 0 && dirsync < 0)
			dirsync = n;
		else if (strcmp(op, "fsync") == 0 && fd == dirfd &&
		    epoch >= 0 && epochsync < 0)
			epochsync = n;
	}
	(void)fclose(f);
	ATF_REQUIRE_MSG(verify >= 0 && dir > verify && dirsync > dir &&
	    epoch > dirsync && epochsync > epoch, "load's order: verify %d, "
	    "directory renamed %d, parent synced %d, epoch renamed %d, parent "
	    "synced %d", verify, dir, dirsync, epoch, epochsync);
}

/*
 * load at each crash point (L1c): a crash before each call that changes
 * the files leaves either no store under the target name, or the whole
 * store, or (between the renames) the store without its epoch file with
 * the staging epoch beside it; never an epoch file alone.  After any of
 * them the target is recovered: a whole store opens with the source's
 * contents; otherwise the leftovers are removed and the load is redone.
 */
ATF_TC_WITHOUT_HEAD(load_crash_points);
ATF_TC_BODY(load_crash_points, tc)
{
	const char *argv[] = { "mapstatectl", "load", MT_COPY, NULL };
	struct mapstate_schema s;
	struct mapstate *ms;
	struct stat sb;
	char fi[32], buf[32];
	uint64_t c, i;
	bool dir, ep;
	FILE *f;
	int st;

	make_store(MT_NAME, 0, 0);
	CTL_EXPECT(0, NULL, "d", "dump", MT_NAME, NULL);
	st = ctl_run("d", NULL, NULL, "count:3", "count", argv);
	ATF_REQUIRE_MSG(WIFEXITED(st) && WEXITSTATUS(st) == 0,
	    "counting load: status %#x", st);
	f = fopen("count", "r");
	ATF_REQUIRE(f != NULL && fgets(buf, sizeof(buf), f) != NULL);
	(void)fclose(f);
	c = strtoull(buf, NULL, 10);
	ATF_REQUIRE(c > 0);
	printf("load makes %ju calls that change files\n", (uintmax_t)c);
	for (i = 1; i <= c; i++) {
		wl_cleanup_copy();
		snprintf(fi, sizeof(fi), "crash:%ju", (uintmax_t)i);
		st = ctl_run("d", NULL, NULL, fi, NULL, argv);
		ATF_REQUIRE_MSG(WIFEXITED(st) && WEXITSTATUS(st) ==
		    FI_EXIT_CRASH, "crash at call %ju: status %#x",
		    (uintmax_t)i, st);
		dir = stat(MT_COPY, &sb) == 0;
		ep = stat(MT_COPY ".epoch", &sb) == 0;
		ATF_REQUIRE_MSG(dir || !ep, "crash at call %ju: an epoch file "
		    "with no store", (uintmax_t)i);
		if (dir && !ep)
			ATF_REQUIRE_MSG(stat(MT_COPY ".load.epoch", &sb) == 0,
			    "crash at call %ju: the store without an epoch, "
			    "and no staging epoch", (uintmax_t)i);
		if (dir && ep) {
			s = full_schema(MT_COPY, 0);
			ms = mt_open(&s, 0, 0);
			mt_expect(ms, T_KV, "key07", "VALUE-0007");
			MT_OK(mapstate_close(ms));
			continue;
		}
		/* A refused second load, then the leftovers removed. */
		if (dir || stat(MT_COPY ".load", &sb) == 0 ||
		    stat(MT_COPY ".load.epoch", &sb) == 0) {
			st = ctl_run("d", NULL, NULL, NULL, NULL, argv);
			ATF_REQUIRE_MSG(WIFEXITED(st) && WEXITSTATUS(st) ==
			    EX_CANTCREAT, "crash at call %ju: a second load: "
			    "status %#x", (uintmax_t)i, st);
		}
		wl_cleanup_copy();
		st = ctl_run("d", NULL, NULL, NULL, NULL, argv);
		ATF_REQUIRE_MSG(WIFEXITED(st) && WEXITSTATUS(st) == 0,
		    "crash at call %ju: the redone load: status %#x",
		    (uintmax_t)i, st);
	}
}

/*
 * load's renames across a power loss (slice T0, the case L1c deferred):
 * load crashed before each call from its directory rename on, then a
 * power cut, and the copy of the disk must never hold an epoch file
 * without its store.  The crash points are found first on the working
 * directory: the first call whose crash leaves the store renamed, and the
 * one before it.  GENERIC-TEST.
 *   - ZFS root, g_vcache write-back, a cut that lets a seeded subset of
 *     the unflushed sectors land (the seed is the crash point).  ZFS
 *     keeps namespace operations in order whatever is synced.
 *   - UFS (soft updates), g_vcache write-through, so that what load made
 *     durable is on the disk and nothing else.
 * Both are end to end: never an epoch file alone, on ZFS or UFS.  Neither
 * pins the fsync between the renames: both renames are in one directory,
 * so on UFS one directory block carries both entries and load's final
 * fsync of the parent writes them together, and no fsync policy can leave
 * an epoch file alone on this layout.  The call order, that fsync
 * included, is load_order's trace (vcache-t0 review 2 L-1).
 */
static void
load_power_loss(bool zfs)
{
	const char *argv[] = { "mapstatectl", "load", MT_COPY, NULL };
	struct stack st;
	struct stat sb;
	char fi[32], buf[32], work[PATH_MAX];
	uint64_t c, i, first;
	bool dir, ep;
	FILE *f;
	int status;

	ATF_REQUIRE(getcwd(work, sizeof(work)) != NULL);
	make_store(MT_NAME, 0, 0);
	CTL_EXPECT(0, NULL, "d", "dump", MT_NAME, NULL);
	status = ctl_run("d", NULL, NULL, "count:3", "count", argv);
	ATF_REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	f = fopen("count", "r");
	ATF_REQUIRE(f != NULL && fgets(buf, sizeof(buf), f) != NULL);
	(void)fclose(f);
	c = strtoull(buf, NULL, 10);
	for (first = 0, i = 1; i <= c && first == 0; i++) {
		wl_cleanup_copy();
		snprintf(fi, sizeof(fi), "crash:%ju", (uintmax_t)i);
		(void)ctl_run("d", NULL, NULL, fi, NULL, argv);
		if (stat(MT_COPY, &sb) == 0)
			first = i;
	}
	ATF_REQUIRE_MSG(first > 1, "no crash point leaves the store renamed");
	printf("load: %ju calls; the store is renamed from crash point %ju\n",
	    (uintmax_t)c, (uintmax_t)first);
	for (i = first - 1; i <= c; i++) {
		ATF_REQUIRE(chdir(work) == 0);
		if (zfs)
			stack_zfs(&st);
		else
			stack_ufs(&st, true);
		ATF_REQUIRE(chdir(st.mnt) == 0);
		make_store(MT_NAME, 0, 0);
		CTL_EXPECT(0, NULL, "d", "dump", MT_NAME, NULL);
		snprintf(fi, sizeof(fi), "crash:%ju", (uintmax_t)i);
		status = ctl_run("d", NULL, NULL, fi, NULL, argv);
		ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) ==
		    FI_EXIT_CRASH, "crash at call %ju: status %#x",
		    (uintmax_t)i, status);
		if (zfs)
			stack_cut(&st, "reorder", (intmax_t)i);
		else
			stack_cut(&st, "drop", 0);
		dir = stat(MT_COPY, &sb) == 0;
		ep = stat(MT_COPY ".epoch", &sb) == 0;
		printf("crash at call %ju, then a cut: store %s, epoch %s\n",
		    (uintmax_t)i, dir ? "there" : "absent",
		    ep ? "there" : "absent");
		ATF_REQUIRE_MSG(dir || !ep, "crash at call %ju and a power "
		    "cut: an epoch file with no store", (uintmax_t)i);
		stack_teardown(&st);
	}
}

#define	LOAD_POWER_LOSS_TC(name)					\
	ATF_TC_WITH_CLEANUP(name);					\
	ATF_TC_HEAD(name, tc)						\
	{								\
		atf_tc_set_md_var(tc, "require.user", "root");		\
		atf_tc_set_md_var(tc, "is.exclusive", "true");		\
	}								\
	ATF_TC_CLEANUP(name, tc)					\
	{								\
		vc_cleanup();						\
	}

LOAD_POWER_LOSS_TC(load_power_loss_zfs);
ATF_TC_BODY(load_power_loss_zfs, tc)
{

	VC_REQUIRE();
	MT_REQUIRE_ZFS();
	load_power_loss(true);
}

LOAD_POWER_LOSS_TC(load_power_loss_ufs);
ATF_TC_BODY(load_power_loss_ufs, tc)
{

	VC_REQUIRE();
	load_power_loss(false);
}
#endif /* !CTL_SANITIZED */

/*
 * The dump parser's fuzz target (L1c): every line of a valid dump that
 * has every kind of line (small_store())
 * deleted, repeated, swapped with the next, and its first, middle and
 * last character changed, and the dump cut at every line.  load ends by
 * an exit status, never a signal; a load that succeeds leaves a store
 * that verifies, and one that fails leaves nothing.
 */
/*
 * Every kind of dump line, once: the features, a table line of every
 * kind of table, the source manifest, and one record in each table.
 */
static void
small_store(void)
{
	struct mapstate_schema s = full_schema(MT_NAME, 0);
	struct mapstate_frozen *fz;
	struct mapstate_txn *tx;
	struct mapstate *ms;
	uint64_t u = 1;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	MT_OK(mapstate_txn_begin(ms, &tx));
	MT_OK(mapstate_put(tx, T_KV, "k", 1, "v", 1));
	MT_OK(mapstate_put(tx, T_CRC, "k", 1, "v", 1));
	MT_OK(mapstate_put(tx, T_EVICT, "k", 1, "v", 1));
	MT_OK(mapstate_put(tx, T_MULTI, "k", 1, "AAAAAAAA", 8));
	MT_OK(mapstate_put(tx, T_TEXT, "/k", 2, "v", 1));
	MT_OK(mapstate_put(tx, T_U64, &u, sizeof(u), "v", 1));
	MT_OK(mapstate_frozen_begin(tx, T_FROZEN, &fz));
	MT_OK(mapstate_frozen_add(fz, "f", 1, "v", 1, 0));
	MT_OK(mapstate_frozen_commit(fz));
	MT_OK(mapstate_source_set(tx, "source", 6));
	MT_OK(mapstate_txn_commit(tx));
	MT_OK(mapstate_close(ms));
}

ATF_TC_WITHOUT_HEAD(load_parser_mutations);
ATF_TC_BODY(load_parser_mutations, tc)
{
	const char *argv[] = { "mapstatectl", "load", MT_COPY, NULL };
	uint8_t *d;
	size_t len, nl, i, j, *start, *end, k, at[3];
	char *m, what[64];
	int st, kind;

	small_store();
	CTL_EXPECT(0, NULL, "d", "dump", MT_NAME, NULL);
	mt_file("d", &d, &len);
	for (nl = 0, i = 0; i < len; i++)
		nl += d[i] == '\n';
	start = calloc(nl, sizeof(*start));
	end = calloc(nl, sizeof(*end));
	m = malloc(2 * len + 2);
	ATF_REQUIRE(start != NULL && end != NULL && m != NULL);
	for (i = 0, j = 0, k = 0; i < len; i++)
		if (d[i] == '\n') {
			start[k] = j;
			end[k++] = i + 1;	/* with its newline */
			j = i + 1;
		}
	for (k = 0; k < nl; k++)
		for (kind = 0; kind < 7; kind++) {
			size_t n = 0, l = end[k] - start[k];

			switch (kind) {
			case 0:		/* deleted */
				memcpy(m, d, start[k]);
				memcpy(m + start[k], d + end[k], len - end[k]);
				n = len - l;
				break;
			case 1:		/* repeated */
				memcpy(m, d, end[k]);
				memcpy(m + end[k], d + start[k], len - start[k]);
				n = len + l;
				break;
			case 2:		/* swapped with the next */
				if (k + 1 == nl)
					continue;
				memcpy(m, d, len);
				memcpy(m + start[k], d + start[k + 1],
				    end[k + 1] - start[k + 1]);
				memcpy(m + start[k] + end[k + 1] - start[k + 1],
				    d + start[k], l);
				n = len;
				break;
			case 3:		/* first, middle, last character */
			case 4:
			case 5:
				if (l < 2)
					continue;
				at[0] = start[k];
				at[1] = start[k] + (l - 1) / 2;
				at[2] = end[k] - 2;
				memcpy(m, d, len);
				m[at[kind - 3]] ^= 0x01;
				n = len;
				break;
			case 6:		/* cut after the line */
				memcpy(m, d, end[k]);
				n = end[k];
				break;
			}
			put_text("m", m, n);
			snprintf(what, sizeof(what), "line %zu, mutation %d", k,
			    kind);
			wl_cleanup_copy();
			st = ctl_run("m", NULL, NULL, NULL, NULL, argv);
			ATF_REQUIRE_MSG(WIFEXITED(st), "%s: load died, status "
			    "%#x", what, st);
			if (WEXITSTATUS(st) == 0)
				CTL_EXPECT(0, NULL, NULL, "verify", MT_COPY,
				    NULL);
			else
				nothing_left(what);
		}
	free(start);
	free(end);
	free(m);
	free(d);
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
	ATF_TP_ADD_TC(tp, load_parser_refusals);
	ATF_TP_ADD_TC(tp, stored_key_damage);
#ifndef CTL_SANITIZED
	/* These preload the shim (see tests/san/Makefile). */
	ATF_TP_ADD_TC(tp, parent_rights);
	ATF_TP_ADD_TC(tp, load_order);
	ATF_TP_ADD_TC(tp, load_crash_points);
	ATF_TP_ADD_TC(tp, load_power_loss_zfs);
	ATF_TP_ADD_TC(tp, load_power_loss_ufs);
#endif
	ATF_TP_ADD_TC(tp, previous_snapshot_dump);
	ATF_TP_ADD_TC(tp, load_parser_mutations);
	return (atf_no_error());
}
