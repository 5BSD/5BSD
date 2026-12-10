/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Helpers shared by the libmapstate tests.  Every case runs in its own ATF
 * work directory; stores are made in it, through a directory descriptor.
 * The tests run in guests only (tools/build/fuchsia/vm-provider.sh).
 */

#ifndef _MAPSTATE_TEST_H_
#define	_MAPSTATE_TEST_H_

#include <sys/types.h>
#include <sys/endian.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "lmdb.h"
#include "mapstate.h"

#define	MT_NAME		"st"
#define	MT_DATA		MT_NAME "/data.mdb"
#define	MT_EPOCH	MT_NAME ".epoch"

/* Table ids of mt_tables[], in order. */
enum { T_KV, T_CRC, T_EVICT, T_MULTI, T_TEXT, T_U64, T_FROZEN, T_NTABLES };

static const struct mapstate_table mt_tables[] = {
	{ "kv", MAPSTATE_LIVE, 0, 1, 64, 0, 512, 1000, 0, 0 },
	{ "crc", MAPSTATE_LIVE, MAPSTATE_T_CRC, 1, 64, 0, 256, 1000, 0, 0 },
	{ "evict", MAPSTATE_LIVE, MAPSTATE_T_EVICT | MAPSTATE_T_CRC, 1, 32,
	    0, 64, 4, 0, 0 },
	{ "multi", MAPSTATE_LIVE, MAPSTATE_T_MULTI, 1, 32, 8, 8, 16, 0, 0 },
	{ "text", MAPSTATE_LIVE, MAPSTATE_T_TEXTKEY | MAPSTATE_T_CRC, 1, 4096,
	    0, 64, 100, 0, 0 },
	{ "u64", MAPSTATE_LIVE, MAPSTATE_T_ORDER_U64, 8, 8, 0, 16, 100, 0, 0 },
	{ "frozen", MAPSTATE_FROZEN, 0, 1, 256, 0, 256, 1000, 1 << 20, 0 },
};

static inline struct mapstate_schema
mt_schema(uint32_t flags)
{
	struct mapstate_schema s;

	memset(&s, 0, sizeof(s));
	s.ms_name = MT_NAME;
	s.ms_flags = flags;
	s.ms_ntables = T_NTABLES;
	s.ms_tables = mt_tables;
	s.ms_readers = 4;
	s.ms_unclean_max = 2;
	s.ms_queue_max = 64;
	s.ms_source_max = 4096;
	return (s);
}

#define	MT_OK(expr) do {						\
	int mt_rc_ = (expr);						\
	ATF_REQUIRE_MSG(mt_rc_ == 0, "%s: %d (%s) %s", #expr, mt_rc_,	\
	    strerror(mt_rc_), mapstate_errdetail());			\
} while (0)

#define	MT_RC(want, expr) do {						\
	int mt_rc_ = (expr);						\
	ATF_REQUIRE_MSG(mt_rc_ == (want), "%s: %d (%s), want %d %s",	\
	    #expr, mt_rc_, mt_rc_ == MAPSTATE_REBUILD ? "MAPSTATE_REBUILD" :	\
	    mt_rc_ > 0 ? strerror(mt_rc_) : "",				\
	    (int)(want), mapstate_errdetail());				\
} while (0)

static inline int
mt_dirfd(void)
{
	int fd;

	fd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	ATF_REQUIRE_MSG(fd >= 0, "open .: %s", strerror(errno));
	return (fd);
}

/* The working directory is on ZFS. */
static inline bool
mt_on_zfs(void)
{
	struct statfs sfs;

	ATF_REQUIRE(statfs(".", &sfs) == 0);
	return (strcmp(sfs.f_fstypename, "zfs") == 0);
}

/*
 * A case that checks a ZFS behaviour skips elsewhere with the tier token
 * vm-provider counts (not a pass): it runs with ROOT_FS=zfs.
 */
#define	MT_REQUIRE_ZFS() do {						\
	if (!mt_on_zfs())						\
		atf_tc_skip("DEFERRED_ZFS_ROOT_TIER: the working "	\
		    "directory is not on ZFS");				\
} while (0)

static inline struct mapstate *
mt_open(const struct mapstate_schema *s, uint32_t oflags, int want)
{
	struct mapstate *ms;
	int dfd;

	/*
	 * The guests' ZFS datasets keep the default sync=standard, which a
	 * consumer states with MAPSTATE_O_SYNC_CHECKED (6.2); the refusal
	 * without it is pinned by durable_on_zfs_needs_sync_checked.
	 */
	if ((s->ms_flags & MAPSTATE_S_DURABLE) != 0)
		oflags |= MAPSTATE_O_SYNC_CHECKED;
	dfd = mt_dirfd();
	MT_RC(want, mapstate_open(dfd, s, oflags, &ms));
	(void)close(dfd);
	return (ms);
}

static inline void
mt_put(struct mapstate *ms, uint32_t tid, const char *k, const char *v)
{
	struct mapstate_txn *tx;

	MT_OK(mapstate_txn_begin(ms, &tx));
	MT_OK(mapstate_put(tx, tid, k, strlen(k), v, strlen(v)));
	MT_OK(mapstate_txn_commit(tx));
}

/* Look a string up in a fresh view: 0 and a copy, or the error. */
static inline int
mt_get(struct mapstate *ms, uint32_t tid, const char *k, char *buf,
    size_t len)
{
	struct mapstate_view *v;
	size_t vlen;
	int rc;

	MT_OK(mapstate_view_alloc(ms, &v));
	MT_OK(mapstate_view_begin(v));
	rc = mapstate_get_copy(v, tid, k, strlen(k), buf, len - 1, &vlen);
	if (rc == 0)
		buf[vlen] = '\0';
	mapstate_view_end(v);
	mapstate_view_free(v);
	return (rc);
}

static inline void
mt_expect(struct mapstate *ms, uint32_t tid, const char *k, const char *want)
{
	char buf[1024];
	int rc;

	rc = mt_get(ms, tid, k, buf, sizeof(buf));
	if (want == NULL) {
		ATF_REQUIRE_MSG(rc == ENOENT, "%s: %d, want ENOENT", k, rc);
		return;
	}
	ATF_REQUIRE_MSG(rc == 0, "%s: %d (%s)", k, rc, strerror(rc));
	ATF_REQUIRE_MSG(strcmp(buf, want) == 0, "%s: \"%s\", want \"%s\"", k,
	    buf, want);
}

/*
 * The epoch file's layout (mapped-state design 6.5): 64 bytes, the CRC32C
 * of bytes 0-55 at 56.  The tests rewrite fields to stand for what a
 * crash or another boot leaves.
 */
#define	EPT_OPEN	8
#define	EPT_CLEAN	16
#define	EPT_BOOTID	24
#define	EPT_FSTYPE	40
#define	EPT_UNCLEAN	48
#define	EPT_VERIFY	52
#define	EPT_CRC		56
#define	EPT_SIZE	64

static inline uint32_t
mt_crc32c(const uint8_t *p, size_t len)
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

static inline void
mt_epoch_read(uint8_t b[EPT_SIZE])
{
	int fd;

	fd = open(MT_EPOCH, O_RDONLY);
	ATF_REQUIRE_MSG(fd >= 0, "open %s: %s", MT_EPOCH, strerror(errno));
	ATF_REQUIRE(pread(fd, b, EPT_SIZE, 0) == EPT_SIZE);
	(void)close(fd);
}

static inline void
mt_epoch_write(uint8_t b[EPT_SIZE], bool fixcrc)
{
	int fd;

	if (fixcrc)
		le32enc(b + EPT_CRC, mt_crc32c(b, EPT_CRC));
	fd = open(MT_EPOCH, O_WRONLY);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(pwrite(fd, b, EPT_SIZE, 0) == EPT_SIZE);
	(void)close(fd);
}

/* Run fn in a child that ends with _exit(2): a crash, as far as the store
 * can tell (no mapstate_close()). */
static inline void
mt_in_child(void (*fn)(void *), void *arg)
{
	pid_t pid;
	int status;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		fn(arg);
		_exit(0);
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child status %#x", status);
}

/* One commit of k = v in the live table T_KV; the error, for a child. */
static inline int
mt_child_put(struct mapstate *ms, const char *k, const char *v)
{
	struct mapstate_txn *tx;
	int rc;

	if ((rc = mapstate_txn_begin(ms, &tx)) != 0)
		return (rc);
	if ((rc = mapstate_put(tx, T_KV, k, strlen(k), v, strlen(v))) != 0) {
		mapstate_txn_abort(tx);
		return (rc);
	}
	return (mapstate_txn_commit(tx));
}

/* A file's bytes. */
static inline void
mt_file(const char *path, uint8_t **bufp, size_t *lenp)
{
	struct stat st;
	int fd;

	fd = open(path, O_RDONLY);
	ATF_REQUIRE_MSG(fd >= 0 && fstat(fd, &st) == 0, "%s: %s", path,
	    strerror(errno));
	*lenp = (size_t)st.st_size;
	*bufp = malloc(*lenp + 1);
	ATF_REQUIRE(*bufp != NULL);
	ATF_REQUIRE(pread(fd, *bufp, *lenp, 0) == st.st_size);
	(void)close(fd);
}

/*
 * Damage, in data.mdb, the page header of every page that holds marker
 * (mlen bytes): the page's lower bound (mdb.c MDB_page2: page number and
 * txnid, 8 bytes each, then pad, flags, lower, upper, 2 bytes each) is
 * set far past the page, as damage would.  LMDB pages are the system's
 * page size.  An ms.meta header starts with "MAPSTAT" and its NUL.
 */
#define	MT_PAGE_LOWER	20
static inline void
mt_damage_pages(const void *marker, size_t mlen)
{
	uint8_t *b, bad[2];
	size_t len, off, psize, page;
	int fd, n;

	psize = (size_t)getpagesize();
	mt_file(MT_DATA, &b, &len);
	fd = open(MT_DATA, O_WRONLY);
	ATF_REQUIRE(fd >= 0);
	le16enc(bad, UINT16_MAX);
	n = 0;
	for (off = 0; off + mlen <= len; off++) {
		if (memcmp(b + off, marker, mlen) != 0)
			continue;
		page = off / psize * psize;
		ATF_REQUIRE(pwrite(fd, bad, sizeof(bad),
		    (off_t)(page + MT_PAGE_LOWER)) == sizeof(bad));
		n++;
	}
	ATF_REQUIRE_MSG(n > 0, "the marker is not in %s", MT_DATA);
	(void)close(fd);
	free(b);
}

/*
 * The data file layout, as lib/liblmdb/tests pins it: a page header, then
 * the meta (MDB_meta) on pages 0 and 1.
 */
#define	SZ		sizeof(size_t)
#define	PG_FLAGS	(2 * SZ + 2)
#define	PG_PTRS		(2 * SZ + 8)
#define	MM_DBS		(PG_PTRS + 8 + sizeof(void *) + SZ)
#define	DB_SIZE		(8 + 5 * SZ)
#define	DB_ROOT		(8 + 4 * SZ)
#define	MM_TXNID	(MM_DBS + 2 * DB_SIZE + SZ)
#define	MAIN_DBI_	1

/* Damage the root page of the main tree that the newest meta names. */
static inline void
mt_damage_latest_root(void)
{
	uint8_t m0[256], m1[256], *m;
	uint64_t t0, t1, root;
	size_t psize = (size_t)getpagesize();
	uint16_t flags;
	int fd;

	fd = open(MT_DATA, O_RDWR);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(pread(fd, m0, sizeof(m0), 0) == sizeof(m0));
	ATF_REQUIRE(pread(fd, m1, sizeof(m1), (off_t)psize) == sizeof(m1));
	memcpy(&t0, m0 + MM_TXNID, 8);
	memcpy(&t1, m1 + MM_TXNID, 8);
	m = t0 > t1 ? m0 : m1;
	memcpy(&root, m + MM_DBS + MAIN_DBI_ * DB_SIZE + DB_ROOT, 8);
	ATF_REQUIRE(root > 1);
	flags = 0;
	ATF_REQUIRE(pwrite(fd, &flags, 2, (off_t)(root * psize + PG_FLAGS)) ==
	    2);
	(void)close(fd);
}

#define	MT_P_LEAF	0x02		/* mdb.c P_LEAF */
#define	MT_NODE_FLAGS	4		/* mdb.c MDB_node: after mn_lo, mn_hi */
#define	MT_NODE_KSIZE	6
#define	MT_NODE_KEY	8

static inline uint64_t
mt_latest_txnid(const uint8_t *b, size_t psize)
{
	uint64_t t0, t1;

	memcpy(&t0, b + MM_TXNID, 8);
	memcpy(&t1, b + psize + MM_TXNID, 8);
	return (t0 > t1 ? t0 : t1);
}

/*
 * Damage the node of key in the leaf pages the latest commit wrote: its
 * flags become a value no node has (the pread reader and the verify both
 * refuse it), so the read of that key alone fails.  Older copies of the
 * page, which the previous snapshot names, are left whole.
 */
static inline void
mt_damage_latest_node(const char *key)
{
	uint8_t *b, bad[2];
	size_t len, psize, p, off, klen;
	uint64_t pgno, txnid, latest;
	uint16_t flags, ksize;
	int fd, n;

	psize = (size_t)getpagesize();
	klen = strlen(key);
	mt_file(MT_DATA, &b, &len);
	latest = mt_latest_txnid(b, psize);
	fd = open(MT_DATA, O_WRONLY);
	ATF_REQUIRE(fd >= 0);
	le16enc(bad, 0x08);
	n = 0;
	for (p = 2; (p + 1) * psize <= len; p++) {
		memcpy(&pgno, b + p * psize, 8);
		memcpy(&txnid, b + p * psize + 8, 8);
		memcpy(&flags, b + p * psize + PG_FLAGS, 2);
		if (pgno != p || txnid != latest || flags != MT_P_LEAF)
			continue;
		for (off = p * psize + PG_PTRS + MT_NODE_KEY;
		    off + klen <= (p + 1) * psize; off++) {
			if (memcmp(b + off, key, klen) != 0)
				continue;
			memcpy(&ksize, b + off - MT_NODE_KEY + MT_NODE_KSIZE,
			    2);
			if (ksize != klen)
				continue;
			ATF_REQUIRE(pwrite(fd, bad, sizeof(bad),
			    (off_t)(off - MT_NODE_KEY + MT_NODE_FLAGS)) ==
			    sizeof(bad));
			n++;
		}
	}
	ATF_REQUIRE_MSG(n == 1, "%d nodes of %s in the latest commit's leaves",
	    n, key);
	(void)close(fd);
	free(b);
}

/* In a child: a check that fails exits non-zero. */
#define	MT_CHILD_OK(expr) do {						\
	int mt_rc_ = (expr);						\
	if (mt_rc_ != 0) {						\
		fprintf(stderr, "%s: %d %s\n", #expr, mt_rc_,		\
		    mapstate_errdetail());				\
		_exit(1);						\
	}								\
} while (0)

#endif /* !_MAPSTATE_TEST_H_ */
