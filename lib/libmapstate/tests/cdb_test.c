/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * NetBSD's cdb reader and writer as libmapstate builds them
 * (contrib/netbsd-cdb, with lib/libmapstate/cdb/nbtool_config.h), compiled
 * into this program from the same sources: images written to anonymous
 * memory and read in place, the empty image, a damaged header, stable
 * output, and the alignment of in-place reads that libmapstate relies on
 * (cdbr_find() loads its index entries in place: 4.2 of the mapped-state
 * design).
 */

#include "nbtool_config.h"

#include <sys/param.h>
#include <sys/mman.h>
#include <sys/stat.h>

#include <atf-c.h>
#include <cdbr.h>
#include <cdbw.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Build an image of n records "key%d" -> "val%d" into anonymous memory. */
static uint8_t *
build(int n, uint32_t (*seeder)(void), size_t *lenp)
{
	struct cdbw *w;
	struct stat st;
	uint8_t *img;
	char k[32], v[32];
	int fd, i;

	w = cdbw_open();
	ATF_REQUIRE(w != NULL);
	for (i = 0; i < n; i++) {
		snprintf(k, sizeof(k), "key%d", i);
		snprintf(v, sizeof(v), "val%d", i);
		ATF_REQUIRE(cdbw_put(w, k, strlen(k), v, strlen(v)) == 0);
	}
	/* cdbw_output() write(2)s: an object that grows on write. */
	fd = memfd_create("cdb_test", 0);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(cdbw_output(w, fd, "cdb_test", seeder) == 0);
	cdbw_close(w);
	ATF_REQUIRE(fstat(fd, &st) == 0 && st.st_size >= 40);
	/* A page-aligned private copy, as an LMDB overflow page is. */
	img = mmap(NULL, (size_t)st.st_size, PROT_READ | PROT_WRITE,
	    MAP_PRIVATE, fd, 0);
	ATF_REQUIRE(img != MAP_FAILED);
	(void)close(fd);
	*lenp = (size_t)st.st_size;
	return (img);
}

ATF_TC_WITHOUT_HEAD(roundtrip);
ATF_TC_BODY(roundtrip, tc)
{
	struct cdbr *r;
	const void *d;
	uint8_t *img;
	size_t len, dlen;
	char k[32], v[32];
	int i;

	img = build(2000, cdbw_stable_seeder, &len);
	r = cdbr_open_mem(img, len, CDBR_DEFAULT, NULL, NULL);
	ATF_REQUIRE(r != NULL);
	ATF_REQUIRE_EQ(2000, cdbr_entries(r));
	for (i = 0; i < 2000; i++) {
		snprintf(k, sizeof(k), "key%d", i);
		snprintf(v, sizeof(v), "val%d", i);
		ATF_REQUIRE(cdbr_find(r, k, strlen(k), &d, &dlen) == 0);
		ATF_REQUIRE(dlen == strlen(v) && memcmp(d, v, dlen) == 0);
		ATF_REQUIRE(cdbr_get(r, (uint32_t)i, &d, &dlen) == 0);
		ATF_REQUIRE(dlen == strlen(v) && memcmp(d, v, dlen) == 0);
	}
	/* Any key hashes to some record: the caller compares (libmapstate). */
	ATF_REQUIRE(cdbr_find(r, "absent", 6, &d, &dlen) == 0);
	ATF_REQUIRE(cdbr_get(r, 2000, &d, &dlen) == -1 && errno == EINVAL);
	cdbr_close(r);
	(void)munmap(img, len);
}

ATF_TC_WITHOUT_HEAD(empty_image);
ATF_TC_BODY(empty_image, tc)
{
	struct cdbr *r;
	const void *d;
	uint8_t *img;
	size_t len, dlen;

	img = build(0, cdbw_stable_seeder, &len);
	/* cdb(5): the 40-byte header and the one-byte end offset. */
	ATF_REQUIRE_EQ(41, len);
	r = cdbr_open_mem(img, len, CDBR_DEFAULT, NULL, NULL);
	ATF_REQUIRE(r != NULL);
	ATF_REQUIRE_EQ(0, cdbr_entries(r));
	/* libmapstate checks cdbr_entries() first: find refuses. */
	errno = 0;
	ATF_REQUIRE(cdbr_find(r, "k", 1, &d, &dlen) == -1 && errno == EINVAL);
	cdbr_close(r);
	(void)munmap(img, len);
}

ATF_TC_WITHOUT_HEAD(damaged_header);
ATF_TC_BODY(damaged_header, tc)
{
	uint8_t *img;
	size_t len;

	img = build(10, cdbw_stable_seeder, &len);
	errno = 0;
	ATF_REQUIRE(cdbr_open_mem(img, 39, CDBR_DEFAULT, NULL, NULL) == NULL);
	ATF_REQUIRE_EQ(EINVAL, errno);
	/* A data size reaching past the image. */
	img[24] = 0xff;
	img[25] = 0xff;
	errno = 0;
	ATF_REQUIRE(cdbr_open_mem(img, len, CDBR_DEFAULT, NULL, NULL) == NULL);
	ATF_REQUIRE_EQ(EINVAL, errno);
	img[0] ^= 1;
	ATF_REQUIRE(cdbr_open_mem(img, len, CDBR_DEFAULT, NULL, NULL) == NULL);
	(void)munmap(img, len);
}

static uint32_t seed_calls;

static uint32_t
counting_seeder(void)
{

	return (++seed_calls * 2654435761U);
}

ATF_TC_WITHOUT_HEAD(stable_output);
ATF_TC_BODY(stable_output, tc)
{
	uint8_t *a, *b;
	size_t alen, blen;

	/* The same seeds give the same bytes (libmapstate's 4.2 seed). */
	seed_calls = 0;
	a = build(500, counting_seeder, &alen);
	ATF_REQUIRE(seed_calls >= 1);
	seed_calls = 0;
	b = build(500, counting_seeder, &blen);
	ATF_REQUIRE(alen == blen && memcmp(a, b, alen) == 0);
	(void)munmap(a, alen);
	(void)munmap(b, blen);
}

/*
 * cdbr loads 16- and 32-bit index entries in place, aligned to the
 * image start; at every 4-byte-aligned start the lookups hold.
 */
ATF_TC_WITHOUT_HEAD(aligned_in_place_reads);
ATF_TC_BODY(aligned_in_place_reads, tc)
{
	struct cdbr *r;
	const void *d;
	uint8_t *img, *buf;
	size_t len, dlen, off;
	char k[32];
	int i;

	img = build(70000, cdbw_stable_seeder, &len);	/* 4-byte entries */
	buf = malloc(len + 64);
	ATF_REQUIRE(buf != NULL);
	for (off = 0; off < 64; off += 4) {
		memcpy(buf + off, img, len);
		r = cdbr_open_mem(buf + off, len, CDBR_DEFAULT, NULL, NULL);
		ATF_REQUIRE(r != NULL);
		for (i = 0; i < 70000; i += 997) {
			snprintf(k, sizeof(k), "key%d", i);
			ATF_REQUIRE(cdbr_find(r, k, strlen(k), &d, &dlen) == 0);
		}
		cdbr_close(r);
	}
	free(buf);
	(void)munmap(img, len);
}

/*
 * mi_vector_hash() takes a word path for a 4-byte-aligned key and a byte
 * path otherwise; both must give the same hash, or a lookup would depend
 * on where the caller's key sits.  Every length from 0 to 32 (three
 * words, the loop's stride, and its tails), at each of the four
 * alignments, under two seeds.  (L1c review 2 L2-5; it also pins the 5BSD
 * local change that sends a length not a multiple of 4 down the byte
 * path, contrib/netbsd-cdb/FREEBSD-upgrade.)
 */
ATF_TC_WITHOUT_HEAD(hash_same_at_every_alignment);
ATF_TC_BODY(hash_same_at_every_alignment, tc)
{
	static const uint32_t seeds[] = { 0, 0x9e3779b9 };
	uint32_t store[(32 + 4) / sizeof(uint32_t) + 1];
	uint32_t want[3], got[3];
	uint8_t pattern[32], *b;
	size_t len, a, s, i;

	for (i = 0; i < sizeof(pattern); i++)
		pattern[i] = (uint8_t)(i * 37 + 11);
	b = (uint8_t *)store;
	for (s = 0; s < nitems(seeds); s++)
		for (len = 0; len <= sizeof(pattern); len++) {
			memcpy(b, pattern, len);
			mi_vector_hash(b, len, seeds[s], want);
			for (a = 1; a < sizeof(uint32_t); a++) {
				memset(store, 0xa5, sizeof(store));
				memcpy(b + a, pattern, len);
				mi_vector_hash(b + a, len, seeds[s], got);
				ATF_REQUIRE_MSG(memcmp(want, got,
				    sizeof(want)) == 0, "length %zu, "
				    "alignment %zu, seed %#x: the paths "
				    "differ", len, a, seeds[s]);
			}
		}
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, roundtrip);
	ATF_TP_ADD_TC(tp, empty_image);
	ATF_TP_ADD_TC(tp, damaged_header);
	ATF_TP_ADD_TC(tp, stable_output);
	ATF_TP_ADD_TC(tp, aligned_in_place_reads);
	ATF_TP_ADD_TC(tp, hash_same_at_every_alignment);
	return (atf_no_error());
}
