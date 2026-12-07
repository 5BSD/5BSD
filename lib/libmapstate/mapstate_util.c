/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Checksums and helpers: CRC32C, SipHash-2-4, SHA-256 (libmd), the
 * per-thread error detail, and the mapping of LMDB codes to errno values.
 */

#include <sys/types.h>
#include <sys/endian.h>

#include <errno.h>
#include <pthread.h>
#include <sha256.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "mapstate_impl.h"

/*
 * CRC32C (Castagnoli), the reflected polynomial 0x82F63B78 of RFC 3720,
 * appendix B.4, with the table computed once.
 */
#define	CRC32C_POLY	0x82f63b78U

static uint32_t crc32c_table[256];
static pthread_once_t crc32c_once = PTHREAD_ONCE_INIT;

static void
crc32c_build(void)
{
	uint32_t c;
	int i, k;

	for (i = 0; i < 256; i++) {
		c = (uint32_t)i;
		for (k = 0; k < 8; k++)
			c = (c & 1) != 0 ? (c >> 1) ^ CRC32C_POLY : c >> 1;
		crc32c_table[i] = c;
	}
}

void
ms_crc32c_init(void)
{

	(void)pthread_once(&crc32c_once, crc32c_build);
}

/* Continue a CRC; start with 0.  ms_crc32c_init() must have run. */
uint32_t
ms_crc32c(uint32_t crc, const void *buf, size_t len)
{
	const uint8_t *p = buf;

	crc = ~crc;
	while (len-- > 0)
		crc = crc32c_table[(crc ^ *p++) & 0xff] ^ (crc >> 8);
	return (~crc);
}

/*
 * SipHash-2-4, from "SipHash: a fast short-input PRF" (Aumasson and
 * Bernstein, 2012), little-endian as the paper specifies.
 */
#define	ROTL(x, b)	(uint64_t)(((x) << (b)) | ((x) >> (64 - (b))))
#define	SIPROUND do {							\
	v0 += v1; v1 = ROTL(v1, 13); v1 ^= v0; v0 = ROTL(v0, 32);	\
	v2 += v3; v3 = ROTL(v3, 16); v3 ^= v2;				\
	v0 += v3; v3 = ROTL(v3, 21); v3 ^= v0;				\
	v2 += v1; v1 = ROTL(v1, 17); v1 ^= v2; v2 = ROTL(v2, 32);	\
} while (0)

uint64_t
ms_siphash24(const uint8_t key[16], const void *msg, size_t len)
{
	const uint8_t *m = msg;
	uint64_t k0, k1, v0, v1, v2, v3, b, w;
	size_t i, left;

	k0 = le64dec(key);
	k1 = le64dec(key + 8);
	v0 = k0 ^ 0x736f6d6570736575ULL;
	v1 = k1 ^ 0x646f72616e646f6dULL;
	v2 = k0 ^ 0x6c7967656e657261ULL;
	v3 = k1 ^ 0x7465646279746573ULL;
	b = (uint64_t)len << 56;
	for (i = 0; i + 8 <= len; i += 8) {
		w = le64dec(m + i);
		v3 ^= w;
		SIPROUND;
		SIPROUND;
		v0 ^= w;
	}
	left = len - i;
	while (left-- > 0)
		b |= (uint64_t)m[i + left] << (8 * left);
	v3 ^= b;
	SIPROUND;
	SIPROUND;
	v0 ^= b;
	v2 ^= 0xff;
	SIPROUND;
	SIPROUND;
	SIPROUND;
	SIPROUND;
	return (v0 ^ v1 ^ v2 ^ v3);
}

void
ms_sha256(const void *buf, size_t len, uint8_t out[MS_SHA256_LEN])
{
	SHA256_CTX ctx;

	SHA256_Init(&ctx);
	SHA256_Update(&ctx, buf, len);
	SHA256_Final(out, &ctx);
}

/*
 * The detail of the calling thread's last failure, such as the right a
 * descriptor lacks.  Its size only bounds a message the library writes.
 */
static _Thread_local char ms_detail_buf[256];

void
ms_detail(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	(void)vsnprintf(ms_detail_buf, sizeof(ms_detail_buf), fmt, ap);
	va_end(ap);
}

const char *
mapstate_errdetail(void)
{

	return (ms_detail_buf);
}

/* An LMDB result as an errno value (mapstate(3), ERRORS). */
int
ms_errno(int rc)
{

	switch (rc) {
	case MDB_SUCCESS:
		return (0);
	case MDB_NOTFOUND:
		return (ENOENT);
	case MDB_KEYEXIST:
		return (EEXIST);
	case MDB_MAP_FULL:
	case MDB_TXN_FULL:
	case MDB_PAGE_FULL:
	case MDB_CURSOR_FULL:
		return (ENOSPC);
	case MDB_READERS_FULL:
		return (EAGAIN);
	case MDB_PAGE_NOTFOUND:
	case MDB_CORRUPTED:
	case MDB_BAD_CHECKSUM:
		return (EINTEGRITY);
	case MDB_VERSION_MISMATCH:
	case MDB_INVALID:
	case MDB_INCOMPATIBLE:
		return (EFTYPE);
	case MDB_ENV_BUSY:
		return (EBUSY);
	case MDB_MAP_RESIZED:
		return (ESTALE);
	case MDB_PANIC:
		return (EIO);
	default:
		if (rc > 0)
			return (rc);
		return (EINVAL);
	}
}
