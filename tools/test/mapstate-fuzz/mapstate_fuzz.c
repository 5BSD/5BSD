/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * libFuzzer target over a libmapstate store (mapped-state design 13.5).
 * The input, after its first byte (reserved), is the data file of a store
 * of the schema below, left unclean, so the open verifies it: the open
 * rejects or rebuilds it, or every operation completes.  Faults are what
 * the sanitizers and the fuzzer report.  A clean-flagged store may fault
 * by design (the verify is skipped); its property, a served store within
 * ms_unclean_max + 1 starts, is the ATF fuzzer's (mapstate_fuzz_test).
 */

#include <sys/param.h>
#include <sys/stat.h>

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sys/endian.h>

#include "mapstate.h"

/* The store: a live table, a MULTI one, an EVICT one, a frozen one. */
static const struct mapstate_table tables[] = {
	{ "kv", MAPSTATE_LIVE, 0, 1, 64, 0, 512, 1000, 0, 0 },
	{ "multi", MAPSTATE_LIVE, MAPSTATE_T_MULTI, 1, 32, 8, 8, 16, 0, 0 },
	{ "evict", MAPSTATE_LIVE, MAPSTATE_T_EVICT | MAPSTATE_T_CRC, 1, 32,
	    0, 64, 4, 0, 0 },
	{ "frozen", MAPSTATE_FROZEN, 0, 1, 256, 0, 256, 1000, 1 << 20, 0 },
};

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

static void
put(const char *path, const uint8_t *b, size_t len)
{
	int fd;

	if ((fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600)) < 0)
		abort();
	if (len > 0 && write(fd, b, len) != (ssize_t)len)
		abort();
	(void)close(fd);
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
	struct mapstate_schema s;
	struct mapstate_verify_report rep;
	struct mapstate_view *v;
	struct mapstate *ms;
	uint8_t e[EP_SIZE];
	uint32_t t;
	size_t sum;
	int dfd, rc;

	if (size < 1)
		return (0);
	memset(&s, 0, sizeof(s));
	s.ms_name = "st";
	s.ms_ntables = nitems(tables);
	s.ms_tables = tables;
	s.ms_readers = 1;
	s.ms_unclean_max = 1;
	s.ms_queue_max = 1;
	if (dir[0] == '\0') {
		snprintf(dir, sizeof(dir), "/tmp/mapstate-fuzz.%d",
		    (int)getpid());
		(void)mkdir(dir, 0700);
	}
	if (chdir(dir) != 0)
		abort();
	(void)unlink("st/lock.mdb");
	(void)mkdir("st", 0700);
	put("st/data.mdb", data + 1, size - 1);
	/* An epoch the store's last run left unclean: the open verifies. */
	memset(e, 0, sizeof(e));
	memcpy(e, "MSEPOCH", 8);
	le64enc(e + EP_OPEN, 2);
	le64enc(e + EP_CLEAN, 1);
	le32enc(e + EP_CRC, crc32c(e, EP_CRC));
	put("st.epoch", e, sizeof(e));
	if ((dfd = open(".", O_RDONLY | O_DIRECTORY)) < 0)
		abort();
	rc = mapstate_open(dfd, &s, 0, &ms);
	(void)close(dfd);
	if (rc != 0 && rc != MAPSTATE_REBUILD)
		return (0);
	if (mapstate_view_alloc(ms, &v) == 0) {
		for (t = 0; t < nitems(tables); t++)
			if (mapstate_view_begin(v) == 0) {
				sum = 0;
				(void)mapstate_iter(v, t, NULL, 0, visit, &sum);
				mapstate_view_end(v);
			}
		mapstate_view_free(v);
	}
	(void)mapstate_verify(ms, &rep);
	(void)mapstate_close(ms);
	return (0);
}
