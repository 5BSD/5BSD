/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * The scripted workload of the crash, kill and crash-state tests
 * (mapped-state design 13.3), and the reference states it passes
 * through.  One batch per kind of commit, so every kind is cut at every
 * write step: an insert, an update that evicts, a frozen replace.  Each
 * batch writes as many keys as the EVICT table holds, so the update batch
 * evicts every key the insert batch put there.
 */

#ifndef _MAPSTATE_WORK_H_
#define	_MAPSTATE_WORK_H_

#include "mapstate_test.h"

enum { WL_INSERT = 1, WL_UPDATE, WL_FROZEN, WL_BATCHES = WL_FROZEN };

static inline uint64_t
wl_keys(void)
{

	return (mt_tables[T_EVICT].mt_max_entries);
}

/* Batch k (1..WL_BATCHES) in one transaction; its error. */
static inline int
wl_batch(struct mapstate *ms, int k)
{
	struct mapstate_frozen *fz;
	struct mapstate_txn *tx;
	char key[16];
	uint64_t i;
	int rc;

	if ((rc = mapstate_txn_begin(ms, &tx)) != 0)
		return (rc);
	for (i = 0; rc == 0 && i < wl_keys(); i++) {
		switch (k) {
		case WL_INSERT:
			snprintf(key, sizeof(key), "a%ju", (uintmax_t)i);
			rc = mapstate_put(tx, T_KV, key, strlen(key), "v1", 2);
			if (rc == 0)
				rc = mapstate_put(tx, T_EVICT, key, strlen(key),
				    "v1", 2);
			break;
		case WL_UPDATE:
			snprintf(key, sizeof(key), "a%ju", (uintmax_t)i);
			rc = mapstate_put(tx, T_KV, key, strlen(key), "v2", 2);
			snprintf(key, sizeof(key), "b%ju", (uintmax_t)i);
			if (rc == 0)
				rc = mapstate_put(tx, T_EVICT, key, strlen(key),
				    "v2", 2);
			break;
		}
	}
	if (rc == 0 && k == WL_FROZEN) {
		rc = mapstate_frozen_begin(tx, T_FROZEN, &fz);
		for (i = 0; rc == 0 && i < wl_keys(); i++) {
			snprintf(key, sizeof(key), "f%ju", (uintmax_t)i);
			rc = mapstate_frozen_add(fz, key, strlen(key), "z3", 2,
			    0);
		}
		if (rc == 0)
			rc = mapstate_frozen_commit(fz);
		else
			mapstate_frozen_abort(fz);
	}
	if (rc != 0) {
		mapstate_txn_abort(tx);
		return (rc);
	}
	return (mapstate_txn_commit(tx));
}

/* Does the store hold exactly the state after batch k (0: none)? */
static inline bool
wl_is(struct mapstate *ms, int k)
{
	char key[16], buf[16];
	uint64_t i;
	int rc;

	for (i = 0; i < wl_keys(); i++) {
		snprintf(key, sizeof(key), "a%ju", (uintmax_t)i);
		rc = mt_get(ms, T_KV, key, buf, sizeof(buf));
		if (k == 0 ? rc != ENOENT : rc != 0 ||
		    strcmp(buf, k == WL_INSERT ? "v1" : "v2") != 0)
			return (false);
		rc = mt_get(ms, T_EVICT, key, buf, sizeof(buf));
		if (k == WL_INSERT ? rc != 0 : rc != ENOENT)
			return (false);
		snprintf(key, sizeof(key), "b%ju", (uintmax_t)i);
		rc = mt_get(ms, T_EVICT, key, buf, sizeof(buf));
		if (k >= WL_UPDATE ? rc != 0 : rc != ENOENT)
			return (false);
		snprintf(key, sizeof(key), "f%ju", (uintmax_t)i);
		rc = mt_get(ms, T_FROZEN, key, buf, sizeof(buf));
		if (k >= WL_FROZEN ? rc != 0 || strcmp(buf, "z3") != 0 :
		    rc != ENOENT)
			return (false);
	}
	return (true);
}

/* The batch whose state the store holds, or -1 for none of them. */
static inline int
wl_state(struct mapstate *ms)
{
	int k;

	for (k = 0; k <= WL_BATCHES; k++)
		if (wl_is(ms, k))
			return (k);
	return (-1);
}

/* A store's files, kept to be put back for each run (13.3). */
struct wl_image {
	uint8_t	*data, *epoch;
	size_t	 dlen, elen;
};

static inline void
wl_save(struct wl_image *im)
{

	mt_file(MT_DATA, &im->data, &im->dlen);
	mt_file(MT_EPOCH, &im->epoch, &im->elen);
}

static inline void
wl_put_file(const char *path, const uint8_t *b, size_t len)
{
	int fd;

	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	ATF_REQUIRE_MSG(fd >= 0, "%s: %s", path, strerror(errno));
	ATF_REQUIRE(len == 0 || write(fd, b, len) == (ssize_t)len);
	(void)close(fd);
}

/* Remove a directory's files and the directory, if it is there. */
static inline void
wl_rmdir(const char *dir)
{
	char p[PATH_MAX];

	snprintf(p, sizeof(p), "%s/data.mdb", dir);
	(void)unlink(p);
	snprintf(p, sizeof(p), "%s/lock.mdb", dir);
	(void)unlink(p);
	(void)rmdir(dir);
}

/* Put the saved files back, and nothing else of a store. */
static inline void
wl_restore(const struct wl_image *im)
{

	wl_rmdir(MT_NAME ".new");
	wl_rmdir(MT_NAME ".corrupt");
	wl_rmdir(MT_NAME);
	ATF_REQUIRE(mkdir(MT_NAME, 0700) == 0);
	wl_put_file(MT_DATA, im->data, im->dlen);
	wl_put_file(MT_EPOCH, im->epoch, im->elen);
}

#endif /* !_MAPSTATE_WORK_H_ */
