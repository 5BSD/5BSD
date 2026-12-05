/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Helpers shared by the liblmdb tests.  Every case runs in its own ATF work
 * directory, so the environments live under the current directory.
 */

#ifndef _LMDB_TEST_H_
#define	_LMDB_TEST_H_

#include <sys/stat.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lmdb.h"

#define	LT_ENVDIR	"env"
#define	LT_DATA		LT_ENVDIR "/data.mdb"

#define	LT_OK(expr) do {						\
	int lt_rc_ = (expr);						\
	ATF_REQUIRE_MSG(lt_rc_ == MDB_SUCCESS, "%s: %s", #expr,		\
	    mdb_strerror(lt_rc_));					\
} while (0)

#define	LT_RC(want, expr) do {						\
	int lt_rc_ = (expr);						\
	ATF_REQUIRE_MSG(lt_rc_ == (want), "%s: %s, want %s", #expr,	\
	    mdb_strerror(lt_rc_), mdb_strerror(want));			\
} while (0)

static inline MDB_val
lt_val(const char *s)
{
	MDB_val v;

	v.mv_size = strlen(s);
	v.mv_data = __DECONST(char *, s);
	return (v);
}

static inline void
lt_mkdir(const char *dir)
{
	ATF_REQUIRE_MSG(mkdir(dir, 0700) == 0, "mkdir %s: %s", dir,
	    strerror(errno));
}

/* Put one string pair into the main database and commit. */
static inline void
lt_put(MDB_env *env, const char *key, const char *val)
{
	MDB_txn *txn;
	MDB_dbi dbi;
	MDB_val k = lt_val(key), v = lt_val(val);

	LT_OK(mdb_txn_begin(env, NULL, 0, &txn));
	LT_OK(mdb_dbi_open(txn, NULL, 0, &dbi));
	LT_OK(mdb_put(txn, dbi, &k, &v, 0));
	LT_OK(mdb_txn_commit(txn));
}

/* Look a string key up in the main database; MDB_NOTFOUND or a copy. */
static inline int
lt_get(MDB_env *env, const char *key, char *buf, size_t len)
{
	MDB_txn *txn;
	MDB_dbi dbi;
	MDB_val k = lt_val(key), v;
	int rc;

	LT_OK(mdb_txn_begin(env, NULL, MDB_RDONLY, &txn));
	LT_OK(mdb_dbi_open(txn, NULL, 0, &dbi));
	rc = mdb_get(txn, dbi, &k, &v);
	if (rc == MDB_SUCCESS) {
		ATF_REQUIRE(v.mv_size < len);
		memcpy(buf, v.mv_data, v.mv_size);
		buf[v.mv_size] = '\0';
	}
	mdb_txn_abort(txn);
	return (rc);
}

/* Create an environment handle and open it by path. */
static inline MDB_env *
lt_open(const char *dir, unsigned int flags, unsigned int maxreaders,
    unsigned int maxdbs, size_t mapsize)
{
	MDB_env *env;

	LT_OK(mdb_env_create(&env));
	if (maxreaders)
		LT_OK(mdb_env_set_maxreaders(env, maxreaders));
	if (maxdbs)
		LT_OK(mdb_env_set_maxdbs(env, maxdbs));
	if (mapsize)
		LT_OK(mdb_env_set_mapsize(env, mapsize));
	LT_OK(mdb_env_open(env, dir, flags, 0600));
	return (env);
}

#endif /* !_LMDB_TEST_H_ */
