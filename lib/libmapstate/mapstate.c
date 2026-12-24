/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Opening and closing a store: the epoch file and its flock(2), the open
 * ladder of the mapped-state design (rev 2.2.1, section 6.4), the orderly
 * close, the anonymous store, fork handling, verification and statistics.
 *
 * The ladder's rule (H-A): nothing is written into the existing data file
 * before a verify of it passes.  Until then the ladder reads it only with
 * pread(2), through mdb_env_verify_fd() and mdb_env_read_fd(), and keeps
 * its own state in the epoch file beside the store.  mdb_env_openat()
 * runs only once the store has been chosen to serve; it writes nothing to
 * data.mdb, and a clean open makes no LMDB write at all before the
 * consumer's first commit.
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/endian.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysctl.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "mapstate_impl.h"

#define	MS_DATA		"data.mdb"	/* LMDB's default names */
#define	MS_LOCK		"lock.mdb"

/* Open stores of this process: the EBUSY check and the fork handler. */
static LIST_HEAD(, mapstate) ms_open_list = LIST_HEAD_INITIALIZER(ms_open_list);
static pthread_mutex_t ms_list_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_once_t ms_once = PTHREAD_ONCE_INIT;
static int ms_init_error;
static size_t ms_maxkey;		/* mdb_env_get_maxkeysize() */
static unsigned int ms_psize;		/* LMDB's page size here */

static void
ms_atfork_prepare(void) __no_lock_analysis
{

	(void)pthread_mutex_lock(&ms_list_lock);
}

static void
ms_atfork_parent(void) __no_lock_analysis
{

	(void)pthread_mutex_unlock(&ms_list_lock);
}

/*
 * The child marks every open store dead and forgets its epoch descriptor
 * number (8.3, L10, amended by review 2 N1).  The epoch file is opened
 * O_CLOFORK, so fork(2) itself has not given the child a copy: a flock(2)
 * lock belongs to the open file description, and a child holding a
 * reference would keep the store's single-instance lock after the parent
 * died.  Being part of the fork, that also covers a fork racing
 * mapstate_open() or mapstate_close() in another thread, and _Fork(2) or
 * rfork(2), which run no atfork handler.  The number is never closed here:
 * an earlier atfork child handler may already have reused it.  Nothing else
 * is touched: no LMDB call, no descriptor (LMDB's record locks are per
 * process, and its reader slots are the parent's).
 */
static void
ms_atfork_child(void) __no_lock_analysis
{
	struct mapstate *ms;

	LIST_FOREACH(ms, &ms_open_list, link) {
		atomic_store_explicit(&ms->dead, true, memory_order_relaxed);
		ms->epochfd = -1;
	}
	(void)pthread_mutex_unlock(&ms_list_lock);
}

/*
 * Learn LMDB's page size and key bound for this system from a throwaway
 * environment on anonymous memory, so that a schema is checked before
 * anything of a store is touched.
 */
static void
ms_init(void)
{
	MDB_env *env;
	MDB_stat st;
	int dfd, lfd, rc;

	ms_crc32c_init();
	if (pthread_atfork(ms_atfork_prepare, ms_atfork_parent,
	    ms_atfork_child) != 0) {
		ms_init_error = ENOMEM;
		return;
	}
	if ((rc = mdb_env_create(&env)) != 0) {
		ms_init_error = ms_errno(rc);
		return;
	}
	dfd = memfd_create("mapstate-probe", MFD_CLOEXEC);
	lfd = memfd_create("mapstate-probe", MFD_CLOEXEC);
	if (dfd < 0 || lfd < 0) {
		ms_init_error = errno;
		if (dfd >= 0)
			(void)close(dfd);
		if (lfd >= 0)
			(void)close(lfd);
		mdb_env_close(env);
		return;
	}
	rc = mdb_env_openfd(env, dfd, lfd, MDB_NOSYNC | MDB_NOTLS);
	if (rc == 0)
		rc = mdb_env_stat(env, &st);
	if (rc == 0) {
		ms_maxkey = (size_t)mdb_env_get_maxkeysize(env);
		ms_psize = st.ms_psize;
	}
	ms_init_error = ms_errno(rc);
	mdb_env_close(env);
}

static int
ms_init_once(void)
{

	(void)pthread_once(&ms_once, ms_init);
	return (ms_init_error);
}

/*
 * Publish the committed header's sequence and features and the tables'
 * counts, for mapstate_stats(), mapstate_features() and
 * mapstate_table_stats(), which must not wait for a write transaction
 * (an apply function of the writer may call them).
 */
void
ms_publish_meta(struct mapstate *ms)
{
	uint32_t i;
	int f;

	atomic_store_explicit(&ms->pub_commit_seq, ms->hdr.commit_seq,
	    memory_order_relaxed);
	for (f = MAPSTATE_F_COMPAT; f <= MAPSTATE_F_INCOMPAT; f++)
		atomic_store_explicit(&ms->pub_feat[f], ms->hdr.feat[f],
		    memory_order_relaxed);
	for (i = 0; i < ms->ntables; i++) {
		atomic_store_explicit(&ms->tables[i].pub_count,
		    ms->tables[i].d.count, memory_order_relaxed);
		atomic_store_explicit(&ms->tables[i].pub_flen,
		    ms->tables[i].d.flen, memory_order_relaxed);
	}
}

int
ms_dead(struct mapstate *ms)
{

	return (atomic_load_explicit(&ms->dead, memory_order_relaxed) ?
	    EBADF : 0);
}

/* The rights mapstate_open() needs on dirfd (7.3), with their names. */
static const struct {
	uint64_t	right;
	const char	*name;
	bool		write;		/* not needed for MAPSTATE_O_RDONLY */
} ms_rights_needed[] = {
	{ CAP_LOOKUP, "CAP_LOOKUP", false },
	{ CAP_CREATE, "CAP_CREATE", false },
	{ CAP_READ, "CAP_READ", false },
	{ CAP_WRITE, "CAP_WRITE", false },
	{ CAP_PREAD, "CAP_PREAD", false },
	{ CAP_PWRITE, "CAP_PWRITE", false },
	{ CAP_FTRUNCATE, "CAP_FTRUNCATE", false },
	{ CAP_FSTAT, "CAP_FSTAT", false },
	{ CAP_FSTATFS, "CAP_FSTATFS", false },
	{ CAP_FSYNC, "CAP_FSYNC", false },
	{ CAP_MMAP_RW, "CAP_MMAP_RW", false },
	{ CAP_FLOCK, "CAP_FLOCK", false },
	{ CAP_FCNTL, "CAP_FCNTL", false },
	{ CAP_MKDIRAT, "CAP_MKDIRAT", true },
	{ CAP_RENAMEAT_SOURCE, "CAP_RENAMEAT_SOURCE", true },
	{ CAP_RENAMEAT_TARGET, "CAP_RENAMEAT_TARGET", true },
	{ CAP_UNLINKAT, "CAP_UNLINKAT", true },
};

static int
ms_check_rights(int dirfd, bool rdonly)
{
	cap_rights_t have, need;
	size_t i;

	if (cap_rights_get(dirfd, &have) != 0) {
		ms_detail("cap_rights_get(dirfd): %s", strerror(errno));
		return (errno);
	}
	for (i = 0; i < nitems(ms_rights_needed); i++) {
		if (rdonly && ms_rights_needed[i].write)
			continue;
		cap_rights_init(&need, ms_rights_needed[i].right);
		if (!cap_rights_contains(&have, &need)) {
			ms_detail("dirfd lacks %s", ms_rights_needed[i].name);
			return (ENOTCAPABLE);
		}
	}
	return (0);
}

static void
ms_free(struct mapstate *ms)
{
	uint32_t i;

	if (ms == NULL)
		return;
	if (ms->tables != NULL)
		for (i = 0; i < ms->ntables; i++)
			free(ms->tables[i].name);
	free(ms->tables);
	free(ms->name);
	(void)pthread_mutex_destroy(&ms->wlock);
	free(ms);
}

static struct mapstate *
ms_alloc(const struct mapstate_schema *s, uint32_t oflags)
{
	struct mapstate *ms;
	struct ms_table *t;
	uint32_t i;

	if ((ms = calloc(1, sizeof(*ms))) == NULL)
		return (NULL);
	if (pthread_mutex_init(&ms->wlock, NULL) != 0) {
		free(ms);
		return (NULL);
	}
	ms->epochfd = -1;
	ms->schema = *s;
	ms->oflags = oflags;
	ms->rdonly = (oflags & MAPSTATE_O_RDONLY) != 0;
	ms->known[MAPSTATE_F_COMPAT] = s->ms_feat_compat;
	ms->known[MAPSTATE_F_RO_COMPAT] = s->ms_feat_ro_compat;
	ms->known[MAPSTATE_F_INCOMPAT] = s->ms_feat_incompat;
	ms_schema_digest(s, ms->digest);
	ms->ntables = s->ms_ntables;
	if ((ms->name = strdup(s->ms_name)) == NULL)
		goto fail;
	ms->schema.ms_name = ms->name;
	if (ms->ntables > 0 &&
	    (ms->tables = calloc(ms->ntables, sizeof(*ms->tables))) == NULL)
		goto fail;
	ms->schema.ms_tables = NULL;	/* use ms->tables[].def */
	for (i = 0; i < ms->ntables; i++) {
		t = &ms->tables[i];
		t->def = s->ms_tables[i];
		if ((t->name = strdup(t->def.mt_name)) == NULL)
			goto fail;
		t->def.mt_name = t->name;
		atomic_init(&t->present_epoch, UINT64_MAX);
		atomic_init(&t->state, MAPSTATE_TS_OK);
		ms_table_framing(t);
		ms_tdesc_from_def(&t->def, &t->d);
	}
	return (ms);
fail:
	ms_free(ms);
	return (NULL);
}

static unsigned int
ms_maxdbs(const struct mapstate *ms)
{
	unsigned int n;
	uint32_t i;

	n = MS_RESERVED_DBIS;
	for (i = 0; i < ms->ntables; i++) {
		if (ms->tables[i].def.mt_kind != MAPSTATE_LIVE)
			continue;
		n++;
		if ((ms->tables[i].def.mt_flags & MAPSTATE_T_EVICT) != 0)
			n++;
	}
	return (n);
}

static unsigned int
ms_dbi_flags(const struct ms_table *t)
{
	unsigned int f = 0;

	if ((t->def.mt_flags & MAPSTATE_T_MULTI) != 0)
		f |= MDB_DUPSORT | MDB_DUPFIXED;
	if ((t->def.mt_flags & MAPSTATE_T_ORDER_U64) != 0)
		f |= MDB_INTEGERKEY;
	return (f);
}

static int
ms_dbi_name(const char *prefix, const struct ms_table *t, char *buf,
    size_t len)
{

	return (snprintf(buf, len, "%s%s", prefix, t->name) < (int)len ? 0 :
	    ENAMETOOLONG);
}

/* Open a live table's DBI, and its order index for EVICT. */
int
ms_table_dbis(MDB_txn *txn, struct ms_table *t, unsigned int cf)
{
	char name[NAME_MAX + 8];
	int rc;

	if (ms_dbi_name(MS_DBI_TABLE, t, name, sizeof(name)) != 0)
		return (EINVAL);
	if ((rc = mdb_dbi_open(txn, name, ms_dbi_flags(t) | cf, &t->dbi)) != 0)
		return (rc);
	if ((t->def.mt_flags & MAPSTATE_T_EVICT) == 0)
		return (0);
	if (ms_dbi_name(MS_DBI_ORDER, t, name, sizeof(name)) != 0)
		return (EINVAL);
	return (mdb_dbi_open(txn, name, MDB_INTEGERKEY | cf, &t->odbi));
}

/*
 * Open the DBIs of a store in txn: with MDB_CREATE in a store being made,
 * otherwise only those that exist (the others are created by the first
 * commit, so a clean open writes nothing).
 */
static int
ms_open_dbis(struct mapstate *ms, MDB_txn *txn, bool create)
{
	struct ms_table *t;
	unsigned int cf;
	uint32_t i;
	int rc;

	cf = create ? MDB_CREATE : 0;
	if ((rc = mdb_dbi_open(txn, MS_DBI_META, cf, &ms->metadbi)) != 0 ||
	    (rc = mdb_dbi_open(txn, MS_DBI_FROZEN, cf, &ms->frozendbi)) != 0)
		return (rc == MDB_NOTFOUND ? MDB_CORRUPTED : rc);
	for (i = 0; i < ms->ntables; i++) {
		t = &ms->tables[i];
		if (t->def.mt_kind != MAPSTATE_LIVE) {
			/* A frozen table lives in ms.frozen: always there. */
			atomic_store_explicit(&t->present_epoch, 0,
			    memory_order_relaxed);
			continue;
		}
		rc = ms_table_dbis(txn, t, cf);
		if (rc == MDB_NOTFOUND)
			continue;
		if (rc != 0)
			return (rc);
		t->have_dbi = true;
		atomic_store_explicit(&t->present_epoch, 0,
		    memory_order_relaxed);
	}
	return (0);
}

/* Write the header and every table's descriptor of a new store. */
static int
ms_init_meta(struct mapstate *ms, MDB_txn *txn)
{
	char key[NAME_MAX + 8];
	uint8_t hb[HDR_SIZE], tb[TD_SIZE];
	struct ms_hdr h;
	struct ms_tdesc d;
	MDB_val k, v;
	uint64_t wmask;
	uint32_t i;
	int rc;

	wmask = ms->known[0] | ms->known[1] | ms->known[2];
	memset(&h, 0, sizeof(h));
	h.feat[MAPSTATE_F_COMPAT] = ms->known[MAPSTATE_F_COMPAT];
	if ((ms->oflags & MAPSTATE_O_ACTIVATE) != 0) {
		h.feat[MAPSTATE_F_RO_COMPAT] = ms->known[MAPSTATE_F_RO_COMPAT];
		h.feat[MAPSTATE_F_INCOMPAT] = ms->known[MAPSTATE_F_INCOMPAT];
	}
	h.commit_seq = 1;
	h.writer_mask = wmask;
	memcpy(h.digest, ms->digest, sizeof(h.digest));
	ms_hdr_encode(&h, hb);
	k.mv_data = __DECONST(char *, MS_KEY_HDR);
	k.mv_size = sizeof(MS_KEY_HDR) - 1;
	v.mv_data = hb;
	v.mv_size = sizeof(hb);
	if ((rc = mdb_put(txn, ms->metadbi, &k, &v, 0)) != 0)
		return (rc);
	for (i = 0; i < ms->ntables; i++) {
		ms_tdesc_from_def(&ms->tables[i].def, &d);
		d.maint_seq = h.commit_seq;
		d.maint_mask = wmask;
		ms_tdesc_encode(&d, tb);
		if (ms_table_key(&ms->tables[i], key, sizeof(key)) != 0)
			return (EINVAL);
		k.mv_data = key;
		k.mv_size = strlen(key);
		v.mv_data = tb;
		v.mv_size = sizeof(tb);
		if ((rc = mdb_put(txn, ms->metadbi, &k, &v, 0)) != 0)
			return (rc);
	}
	return (0);
}

/* Set up an environment handle with the sizes the schema states (4.3). */
static int
ms_env_create(struct mapstate *ms, MDB_env **envp)
{
	MDB_env *env;
	int rc;

	if ((rc = mdb_env_create(&env)) != 0)
		return (rc);
	if ((rc = mdb_env_set_mapsize(env, ms->mapsize)) != 0 ||
	    (rc = mdb_env_set_maxreaders(env, ms->schema.ms_readers + 1)) != 0 ||
	    (rc = mdb_env_set_maxdbs(env, ms_maxdbs(ms))) != 0) {
		mdb_env_close(env);
		return (rc);
	}
	*envp = env;
	return (0);
}

/* Remove a store directory left over (".new", ".corrupt"): files only. */
static int
ms_remove_dir(int pfd, const char *name)
{
	struct dirent *de;
	DIR *dir;
	int fd, error;

	fd = openat(pfd, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0)
		return (errno == ENOENT ? 0 : errno);
	if ((dir = fdopendir(fd)) == NULL) {
		error = errno;
		(void)close(fd);
		return (error);
	}
	error = 0;
	while ((de = readdir(dir)) != NULL) {
		if (strcmp(de->d_name, ".") == 0 ||
		    strcmp(de->d_name, "..") == 0)
			continue;
		if (unlinkat(dirfd(dir), de->d_name, 0) != 0) {
			error = errno;
			break;
		}
	}
	(void)closedir(dir);
	if (error == 0 && unlinkat(pfd, name, AT_REMOVEDIR) != 0)
		error = errno;
	return (error);
}

static int
ms_suffixed(const struct mapstate *ms, const char *suffix, char *buf,
    size_t len)
{

	return (snprintf(buf, len, "%s%s", ms->name, suffix) < (int)len ? 0 :
	    ENAMETOOLONG);
}

/*
 * Make a new, empty store under "<name>.new", then put it in place.  With
 * replace, the existing store is kept as "<name>.corrupt" (only the newest
 * one).  Without it there is no store to move aside: a first create, or
 * the finish of an interrupted rebuild, whose "<name>.corrupt" is kept.
 */
static int
ms_build_store(struct mapstate *ms, int dirfd, bool replace)
{
	char nname[NAME_MAX + 1], cname[NAME_MAX + 1];
	MDB_env *env;
	MDB_txn *txn;
	int nfd, rc;

	if (ms_suffixed(ms, ".new", nname, sizeof(nname)) != 0 ||
	    ms_suffixed(ms, ".corrupt", cname, sizeof(cname)) != 0)
		return (ENAMETOOLONG);
	if ((rc = ms_remove_dir(dirfd, nname)) != 0)
		return (rc);
	if (mkdirat(dirfd, nname, 0700) != 0)
		return (errno);
	nfd = openat(dirfd, nname, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (nfd < 0)
		return (errno);
	if ((rc = ms_env_create(ms, &env)) != 0) {
		(void)close(nfd);
		return (ms_errno(rc));
	}
	/* Made durably whatever the class: it is renamed into place. */
	rc = mdb_env_openat(env, nfd, MDB_NOTLS, 0600);
	if (rc == 0)
		rc = mdb_txn_begin(env, NULL, 0, &txn);
	if (rc == 0) {
		if ((rc = ms_open_dbis(ms, txn, true)) == 0)
			rc = ms_init_meta(ms, txn);
		if (rc == 0)
			rc = mdb_txn_commit(txn);
		else
			mdb_txn_abort(txn);
	}
	mdb_env_close(env);
	/*
	 * The data file's name: LMDB syncs the file with fdatasync(2), which
	 * on UFS does not write the directory entry (only fsync(2) does,
	 * softdep_fsync), so a durable commit could be lost with its name.
	 */
	if (rc == 0 && fsync(nfd) != 0)
		rc = errno;
	else if (rc != 0)
		rc = ms_errno(rc);
	(void)close(nfd);
	if (rc != 0)
		return (rc);
	if (replace) {
		if ((rc = ms_remove_dir(dirfd, cname)) != 0)
			return (rc);
		if (renameat(dirfd, ms->name, dirfd, cname) != 0)
			return (errno);
	}
	if (renameat(dirfd, nname, dirfd, ms->name) != 0)
		return (errno);
	if (fsync(dirfd) != 0)
		return (errno);
	return (0);
}

static int
ms_epoch_write(struct mapstate *ms)
{
	uint8_t b[EP_SIZE];
	ssize_t n;

	ms_epoch_encode(&ms->epoch, b);
	n = pwrite(ms->epochfd, b, sizeof(b), 0);
	if (n < 0)
		return (errno);
	if (n != (ssize_t)sizeof(b))
		return (EIO);
	if (fsync(ms->epochfd) != 0)
		return (errno);
	return (0);
}

static void
ms_boot_id(uint8_t id[MS_BOOTID_LEN])
{
	size_t len = MS_BOOTID_LEN;

	/* Without kern.boot_id every start reads as a new boot. */
	if (sysctlbyname("kern.boot_id", id, &len, NULL, 0) != 0 ||
	    len != MS_BOOTID_LEN)
		memset(id, 0, MS_BOOTID_LEN);
}

static bool
ms_boot_id_known(const uint8_t id[MS_BOOTID_LEN])
{
	size_t i;

	for (i = 0; i < MS_BOOTID_LEN; i++)
		if (id[i] != 0)
			return (true);
	return (false);
}

/*
 * The pread reader reports a value's length from its leaf node before it
 * has followed the value's overflow pages, so a damaged node can claim up
 * to 4 GiB.  No value is longer than the data file: a longer claim is
 * damage (MDB_CORRUPTED), and nothing is allocated for it.
 */
static int
ms_value_fits(int datafd, size_t vlen)
{
	struct stat st;

	if (fstat(datafd, &st) != 0)
		return (errno);
	if (st.st_size < 0 || (uintmax_t)vlen > (uintmax_t)st.st_size)
		return (MDB_CORRUPTED);
	return (0);
}

/*
 * Read the header, or a table descriptor, of one snapshot with pread.  A
 * later layout may be longer: its prefix is what this one decodes, so a
 * longer record is read whole and its prefix copied to buf (a meaningful
 * change also sets an incompat bit, which refuses with EFTYPE).
 */
static int
ms_read_meta(int datafd, unsigned int meta, const char *key, uint8_t *buf,
    size_t len, size_t *vlen)
{
	uint8_t *big;
	size_t blen;
	int rc;

	rc = mdb_env_read_fd(datafd, 0, meta, MS_DBI_META, key, strlen(key),
	    buf, len, vlen);
	if (rc != ERANGE)
		return (rc);
	blen = *vlen;
	if ((rc = ms_value_fits(datafd, blen)) != 0)
		return (rc);
	if ((big = malloc(blen)) == NULL)
		return (ENOMEM);
	rc = mdb_env_read_fd(datafd, 0, meta, MS_DBI_META, key, strlen(key),
	    big, blen, vlen);
	if (rc == ERANGE)
		rc = MDB_CORRUPTED;	/* the same read gave another length */
	if (rc == 0) {
		memcpy(buf, big, len);
		*vlen = len;
	}
	free(big);
	return (rc);
}

/* An LMDB result of the pread reader that means the pages are damaged. */
static bool
ms_damaged(int rc)
{

	return (rc == MDB_CORRUPTED || rc == MDB_PAGE_NOTFOUND || rc == EIO);
}

enum ms_verdict {
	MSV_SERVE,		/* open it */
	MSV_REBUILD,		/* DERIVED: rebuild; PRIMARY: EINTEGRITY */
	MSV_INCOMPAT,		/* DERIVED: rebuild; PRIMARY: EFTYPE */
	MSV_VERIFY,		/* a damaged read: verify first (L1a L3) */
};

/*
 * Check the header and table descriptors of the chosen snapshot against
 * the schema (13.8), and mark stale compat tables (7.7).
 */
static int
ms_check_store(struct mapstate *ms, int datafd, unsigned int meta,
    enum ms_verdict *verdict)
{
	char key[NAME_MAX + 8];
	uint8_t tb[TD_SIZE];
	struct ms_tdesc want, have;
	struct ms_table *t;
	struct ms_hdr *h = &ms->hdr;
	size_t vlen;
	uint32_t i;
	int rc;

	if ((h->feat[MAPSTATE_F_INCOMPAT] & ~ms->known[MAPSTATE_F_INCOMPAT]) !=
	    0) {
		ms_detail("store %s: unknown incompat features %#jx", ms->name,
		    (uintmax_t)(h->feat[MAPSTATE_F_INCOMPAT] &
		    ~ms->known[MAPSTATE_F_INCOMPAT]));
		*verdict = MSV_INCOMPAT;
		return (0);
	}
	if (!ms->rdonly && (h->feat[MAPSTATE_F_RO_COMPAT] &
	    ~ms->known[MAPSTATE_F_RO_COMPAT]) != 0) {
		ms_detail("store %s: unknown ro_compat features %#jx", ms->name,
		    (uintmax_t)(h->feat[MAPSTATE_F_RO_COMPAT] &
		    ~ms->known[MAPSTATE_F_RO_COMPAT]));
		*verdict = MSV_INCOMPAT;
		return (0);
	}
	for (i = 0; i < ms->ntables; i++) {
		t = &ms->tables[i];
		if (ms_table_key(t, key, sizeof(key)) != 0)
			return (EINVAL);
		rc = ms_read_meta(datafd, meta, key, tb, sizeof(tb), &vlen);
		if (rc == MDB_NOTFOUND) {
			/* A table this store has not had yet: compat. */
			t->in_store = false;
			ms_tdesc_from_def(&t->def, &t->d);
			continue;
		}
		if (rc == 0 && ms_tdesc_decode(tb, vlen, &have) != 0) {
			ms_detail("table %s: garbled descriptor", t->name);
			*verdict = MSV_REBUILD;
			return (0);
		}
		if (ms_damaged(rc)) {
			ms_detail("table %s: a damaged descriptor read",
			    t->name);
			*verdict = MSV_VERIFY;
			return (0);
		}
		if (rc != 0)
			return (ms_errno(rc));
		ms_tdesc_from_def(&t->def, &want);
		if (!ms_tdesc_matches(&have, &want)) {
			ms_detail("table %s: the store's layout differs from "
			    "the schema's", t->name);
			*verdict = MSV_INCOMPAT;
			return (0);
		}
		t->d = have;
		t->in_store = true;
		/*
		 * A compat table is maintained by every writer that knows
		 * it, at every commit; a later commit without its stamp was
		 * made by a writer that did not know it (7.7, M-4).
		 */
		if ((t->def.mt_feature & ms->known[MAPSTATE_F_COMPAT]) != 0 &&
		    have.maint_seq < h->commit_seq) {
			atomic_store_explicit(&t->state, MAPSTATE_TS_ABSENT,
			    memory_order_relaxed);
			ms_detail("table %s: stale (maintained at %ju, store "
			    "at %ju)", t->name, (uintmax_t)have.maint_seq,
			    (uintmax_t)h->commit_seq);
		}
	}
	*verdict = MSV_SERVE;
	return (0);
}

/*
 * Step 8: compare every frozen image with its digest, reading it with
 * pread.  At open (mark) a mismatch makes the table absent (DERIVED) or
 * the store fail (PRIMARY: EINTEGRITY); mapstate_verify() only counts.
 * With damagedp, a read that finds the pages damaged (not an image that
 * reads whole and does not match) stops the check and sets *damagedp, so
 * that an open not yet verified verifies first (L1a follow-up L3).
 */
static int
ms_check_digests(struct mapstate *ms, int datafd, unsigned int meta,
    bool mark, uint32_t *badp, bool *damagedp)
{
	uint8_t sha[MS_SHA256_LEN];
	struct ms_table *t;
	const void *img;
	uint8_t *buf;
	size_t vlen, ilen;
	uint64_t gen;
	uint32_t i;
	int rc;
	bool bad;

	for (i = 0; i < ms->ntables; i++) {
		t = &ms->tables[i];
		if (t->def.mt_kind != MAPSTATE_FROZEN || !t->in_store ||
		    t->d.fgen == 0)
			continue;
		bad = false;
		buf = NULL;
		rc = mdb_env_read_fd(datafd, 0, meta, MS_DBI_FROZEN, t->name,
		    strlen(t->name), NULL, 0, &vlen);
		if (rc == ERANGE && (rc = ms_value_fits(datafd, vlen)) == 0) {
			if ((buf = malloc(vlen)) == NULL)
				return (ENOMEM);
			rc = mdb_env_read_fd(datafd, 0, meta, MS_DBI_FROZEN,
			    t->name, strlen(t->name), buf, vlen, &vlen);
			if (rc == ERANGE)
				rc = MDB_CORRUPTED;
		}
		if (rc == 0) {
			if (ms_frozen_image(buf, vlen, &img, &ilen, &gen) != 0 ||
			    ilen != t->d.flen || gen != t->d.fgen)
				bad = true;
			else {
				ms_sha256(img, ilen, sha);
				bad = memcmp(sha, t->d.fsha, sizeof(sha)) != 0;
			}
		} else if (damagedp != NULL && ms_damaged(rc)) {
			free(buf);
			ms_detail("table %s: a damaged frozen image read",
			    t->name);
			*damagedp = true;
			return (0);
		} else if (rc == MDB_NOTFOUND || ms_damaged(rc))
			bad = true;
		else {
			free(buf);
			return (ms_errno(rc));
		}
		free(buf);
		if (!bad)
			continue;
		ms_detail("table %s: frozen image does not match its digest",
		    t->name);
		if (badp != NULL)
			(*badp)++;
		if (!mark)
			continue;
		atomic_fetch_add_explicit(&ms->st.frozen_absent, 1,
		    memory_order_relaxed);
		if ((ms->schema.ms_flags & MAPSTATE_S_PRIMARY) != 0)
			return (EINTEGRITY);
		atomic_store_explicit(&t->state, MAPSTATE_TS_ABSENT,
		    memory_order_relaxed);
	}
	return (0);
}

/* Load the committed header and descriptors through the mapping. */
static int
ms_load_meta(struct mapstate *ms, MDB_txn *txn)
{
	char key[NAME_MAX + 8];
	struct ms_table *t;
	MDB_val k, v;
	uint32_t i;
	int rc;

	k.mv_data = __DECONST(char *, MS_KEY_HDR);
	k.mv_size = sizeof(MS_KEY_HDR) - 1;
	if ((rc = mdb_get(txn, ms->metadbi, &k, &v)) != 0)
		return (rc == MDB_NOTFOUND ? MDB_CORRUPTED : rc);
	if (ms_hdr_decode(v.mv_data, v.mv_size, &ms->hdr) != 0)
		return (MDB_CORRUPTED);
	ms->have_hdr = true;
	for (i = 0; i < ms->ntables; i++) {
		t = &ms->tables[i];
		if (ms_table_key(t, key, sizeof(key)) != 0)
			return (EINVAL);
		k.mv_data = key;
		k.mv_size = strlen(key);
		rc = mdb_get(txn, ms->metadbi, &k, &v);
		if (rc == MDB_NOTFOUND) {
			t->in_store = false;
			ms_tdesc_from_def(&t->def, &t->d);
			continue;
		}
		if (rc != 0)
			return (rc);
		if (ms_tdesc_decode(v.mv_data, v.mv_size, &t->d) != 0)
			return (MDB_CORRUPTED);
		t->in_store = true;
	}
	ms_publish_meta(ms);
	return (0);
}

/*
 * Map the store and open its tables.  Nothing is written to data.mdb:
 * mdb_env_openat() reads the meta pages and maps the file, the DBIs are
 * opened in a read transaction, and missing tables wait for the first
 * commit.
 */
static int
ms_serve(struct mapstate *ms, int sfd, bool prev)
{
	MDB_envinfo info;
	MDB_txn *txn;
	unsigned int flags;
	int dead, rc;

	if ((rc = ms_env_create(ms, &ms->env)) != 0)
		return (rc);
	flags = MDB_NOTLS;
	if ((ms->schema.ms_flags & MAPSTATE_S_DURABLE) == 0)
		flags |= MDB_NOSYNC;
	if (prev)
		flags |= MDB_PREVSNAPSHOT;
	if (ms->rdonly)
		flags |= MDB_RDONLY;
	if ((rc = mdb_env_openat(ms->env, sfd, flags, 0600)) != 0)
		return (rc);
	/* Reader slots of processes that are gone (8.3, M8). */
	if (!ms->rdonly && mdb_reader_check(ms->env, &dead) == 0 && dead > 0)
		atomic_fetch_add_explicit(&ms->st.readers_reclaimed,
		    (uint64_t)dead, memory_order_relaxed);
	/* A core holds none of the store (8.3, L1). */
	if ((rc = mdb_env_info(ms->env, &info)) != 0)
		return (rc);
	if (madvise(info.me_mapaddr, info.me_mapsize, MADV_NOCORE) != 0)
		return (errno);
	if ((rc = mdb_txn_begin(ms->env, NULL, MDB_RDONLY, &txn)) != 0)
		return (rc);
	if ((rc = ms_open_dbis(ms, txn, false)) == 0)
		rc = ms_load_meta(ms, txn);
	/* A stale or damaged table is read by no view until it is redone. */
	for (uint32_t i = 0; rc == 0 && i < ms->ntables; i++)
		if (atomic_load_explicit(&ms->tables[i].state,
		    memory_order_relaxed) == MAPSTATE_TS_ABSENT)
			atomic_store_explicit(&ms->tables[i].present_epoch,
			    UINT64_MAX, memory_order_relaxed);
	if (rc != 0) {
		mdb_txn_abort(txn);
		return (rc);
	}
	/* Handles opened in a read transaction persist once it commits. */
	return (mdb_txn_commit(txn));
}

static int
ms_register(struct mapstate *ms)
{
	struct mapstate *o;
	int error = 0;

	(void)pthread_mutex_lock(&ms_list_lock);
	if (!ms->anon)
		LIST_FOREACH(o, &ms_open_list, link)
			/* A dead entry is a forked copy of the parent's. */
			if (!o->anon && !atomic_load(&o->dead) &&
			    o->st_dev == ms->st_dev &&
			    o->st_ino == ms->st_ino) {
				error = EBUSY;
				break;
			}
	if (error == 0)
		LIST_INSERT_HEAD(&ms_open_list, ms, link);
	(void)pthread_mutex_unlock(&ms_list_lock);
	return (error);
}

static void
ms_unregister(struct mapstate *ms)
{

	(void)pthread_mutex_lock(&ms_list_lock);
	LIST_REMOVE(ms, link);
	(void)pthread_mutex_unlock(&ms_list_lock);
}

/* Undo an open that failed after registration. */
static void
ms_abandon(struct mapstate *ms, bool registered)
{

	if (ms->env != NULL)
		mdb_env_close(ms->env);
	if (registered)
		ms_unregister(ms);
	if (ms->epochfd >= 0)
		(void)close(ms->epochfd);
	ms_free(ms);
}

static int
ms_fail(int error, const char *what, const struct mapstate *ms)
{

	if (error != 0 && mapstate_errdetail()[0] == '\0')
		ms_detail("store %s: %s: %s", ms->name, what, strerror(error));
	return (error);
}

static int	ms_adopt_stored(struct mapstate *, int);

/* Append to a stored open's account of what a consumer would decide. */
static void __printflike(2, 3)
ms_verdict(struct mapstate *ms, const char *fmt, ...)
{
	va_list ap;
	size_t len;

	len = strlen(ms->verdict);
	if (len > 0 && len + 2 < sizeof(ms->verdict)) {
		(void)strlcat(ms->verdict, "; ", sizeof(ms->verdict));
		len += 2;
	}
	va_start(ap, fmt);
	(void)vsnprintf(ms->verdict + len, sizeof(ms->verdict) - len, fmt, ap);
	va_end(ap);
}

/*
 * The open of 6.4.  With stored, s names no tables: the ladder checks the
 * store as a whole, then ms_adopt_stored() takes the tables from the
 * store's own descriptors (mapstate_open_stored()).
 */
static int
ms_open(int dirfd, const struct mapstate_schema *s, uint32_t oflags,
    bool stored, struct mapstate **msp)
{
	uint8_t eb[EP_SIZE], hb[HDR_SIZE], bootid[MS_BOOTID_LEN];
	char ename[NAME_MAX + 1], nname[NAME_MAX + 1];
	struct statfs sfs;
	struct stat st;
	struct ms_epoch prior;
	struct mapstate *ms;
	MDB_verify_report rep;
	enum ms_verdict verdict;
	unsigned int meta;
	uint32_t nbad;
	size_t vlen;
	ssize_t n;
	int datafd, sfd, error, rc;
	bool registered, primary, zfs, ordered, prior_ok, prior_clean;
	bool prior_verifying, same_boot, clean, prev, rebuilt, create, need;
	bool written, refused, verified, damaged, cclean, replace;

	*msp = NULL;
	ms_detail("%s", "");
	if ((error = ms_init_once()) != 0)
		return (error);
	if ((oflags & ~(MAPSTATE_O_CREATE | MAPSTATE_O_RDONLY |
	    MAPSTATE_O_WEAK_DURABILITY | MAPSTATE_O_ACTIVATE |
	    MAPSTATE_O_SYNC_CHECKED | MAPSTATE_O_NOWAIT |
	    MAPSTATE_O_NO_PREVSNAPSHOT)) != 0 ||
	    ((oflags & MAPSTATE_O_RDONLY) != 0 &&
	    (oflags & (MAPSTATE_O_CREATE | MAPSTATE_O_ACTIVATE)) != 0)) {
		ms_detail("bad open flags %#x", oflags);
		return (EINVAL);
	}
	if ((error = ms_schema_check(s, ms_maxkey)) != 0)
		return (error);
	if ((error = ms_check_rights(dirfd, (oflags & MAPSTATE_O_RDONLY) != 0))
	    != 0)
		return (error);
	if (fstatfs(dirfd, &sfs) != 0) {
		ms_detail("fstatfs(dirfd): %s", strerror(errno));
		return (errno);
	}
	zfs = strcmp(sfs.f_fstypename, "zfs") == 0;
	primary = (s->ms_flags & MAPSTATE_S_PRIMARY) != 0;
	/*
	 * 6.2: DURABLE on ZFS needs the dataset's effective sync property to
	 * be standard or always.  The library cannot read it through a
	 * directory descriptor, so the caller states that it checked it.  A
	 * read-only open commits nothing, so it needs no statement (review 2
	 * N2).
	 */
	if (zfs && (s->ms_flags & MAPSTATE_S_DURABLE) != 0 &&
	    (oflags & (MAPSTATE_O_SYNC_CHECKED | MAPSTATE_O_RDONLY)) == 0) {
		ms_detail("store %s: DURABLE on zfs needs "
		    "MAPSTATE_O_SYNC_CHECKED (the dataset's sync property is "
		    "not readable here)", s->ms_name);
		return (EOPNOTSUPP);
	}
	/* 6.2: PRIMARY needs a file system that orders and flushes. */
	if (primary && !zfs && (oflags & MAPSTATE_O_WEAK_DURABILITY) == 0) {
		ms_detail("store %s: PRIMARY on %s needs "
		    "MAPSTATE_O_WEAK_DURABILITY", s->ms_name, sfs.f_fstypename);
		return (EOPNOTSUPP);
	}
	if ((ms = ms_alloc(s, oflags)) == NULL)
		return (ENOMEM);
	if ((ms->mapsize = ms_map_size(ms, ms_psize)) == 0) {
		ms_detail("store %s: the schema's map size overflows",
		    s->ms_name);
		ms_free(ms);
		return (EINVAL);
	}
	ms->psize = ms_psize;
	ms->stored = stored;
	create = (oflags & MAPSTATE_O_CREATE) != 0;
	registered = written = refused = verified = cclean = false;
	datafd = sfd = -1;
	prev = rebuilt = false;
	meta = MDB_VERIFY_META_LATEST;

	/* Step 1: the epoch file, and the single-instance lock. */
	if ((error = ms_suffixed(ms, ".epoch", ename, sizeof(ename))) != 0 ||
	    (error = ms_suffixed(ms, ".new", nname, sizeof(nname))) != 0)
		goto fail;
	/*
	 * Made even without MAPSTATE_O_CREATE: a missing epoch file beside an
	 * existing store is a rebuild (step 2), not ENOENT.
	 */
	ms->epochfd = openat(dirfd, ename, (ms->rdonly ? O_RDONLY :
	    O_RDWR | O_CREAT) | O_CLOEXEC | O_CLOFORK, 0600);
	if (ms->epochfd < 0) {
		error = errno;
		goto fail;
	}
	if (fstat(ms->epochfd, &st) != 0) {
		error = errno;
		goto fail;
	}
	ms->st_dev = st.st_dev;
	ms->st_ino = st.st_ino;
	if ((error = ms_register(ms)) != 0) {
		ms_detail("store %s is already open in this process", ms->name);
		goto fail;
	}
	registered = true;
	/*
	 * An instance that is still exiting holds the lock; the kernel
	 * releases it at that process's last close, and this sleeps until
	 * then (an event, not a poll).
	 */
	if (flock(ms->epochfd, (ms->rdonly ? LOCK_SH : LOCK_EX) |
	    ((oflags & MAPSTATE_O_NOWAIT) != 0 ? LOCK_NB : 0)) != 0) {
		error = errno;
		if (error == EWOULDBLOCK)
			ms_detail("store %s is open in another process",
			    ms->name);
		goto fail;
	}

	/* Step 2: what the previous run left. */
	n = pread(ms->epochfd, eb, sizeof(eb), 0);
	if (n < 0) {
		error = errno;
		goto fail;
	}
	prior_ok = n == (ssize_t)sizeof(eb) && ms_epoch_decode(eb, &prior) == 0;
	if (!prior_ok)
		memset(&prior, 0, sizeof(prior));
	ms_boot_id(bootid);
	sfd = openat(dirfd, ms->name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (sfd < 0 && errno != ENOENT) {
		error = errno;
		goto fail;
	}
	if (!ms->rdonly && (error = ms_remove_dir(dirfd, nname)) != 0)
		goto fail;

	ms->epoch = prior;
	ms->epoch.open_seq = prior.open_seq + 1;
	memcpy(ms->epoch.boot_id, bootid, sizeof(bootid));
	memset(ms->epoch.fstype, 0, sizeof(ms->epoch.fstype));
	strncpy(ms->epoch.fstype, sfs.f_fstypename, sizeof(ms->epoch.fstype));

	if (sfd < 0 && prior_ok && (!create || !primary)) {
		/*
		 * An epoch a previous run wrote, and no store beside it: a
		 * rebuild was interrupted between moving the damaged store
		 * aside and renaming the new one into place (L1a follow-up
		 * L4).  A DERIVED store is made again and reported as the
		 * rebuild it finishes, with or without MAPSTATE_O_CREATE,
		 * keeping that rebuild's "<name>.corrupt"; a PRIMARY or
		 * read-only open refuses.  A PRIMARY store is never rebuilt,
		 * so for it the state can only be a removed store, which
		 * MAPSTATE_O_CREATE makes again below.
		 */
		ms_detail("store %s: the epoch file has no store beside it",
		    ms->name);
		goto rebuild;
	}
	if (sfd < 0) {
		/* No store: make one. */
		if (!create) {
			error = ENOENT;
			goto fail;
		}
		ms->epoch.clean_seq = prior_ok ? prior.clean_seq : 0;
		ms->epoch.unclean_starts = 0;
		ms->epoch.verify_in_progress = 0;
		if ((error = ms_epoch_write(ms)) != 0 ||
		    (error = ms_build_store(ms, dirfd, false)) != 0)
			goto fail;
		goto serve;
	}

	/*
	 * A missing or garbled epoch beside an existing store counts as
	 * ms_unclean_max unclean starts: rebuild.
	 */
	prior_clean = prior_ok && prior.clean_seq == prior.open_seq;
	prior_verifying = prior_ok && prior.verify_in_progress != 0;
	same_boot = prior_ok && ms_boot_id_known(bootid) &&
	    memcmp(prior.boot_id, bootid, sizeof(bootid)) == 0;
	ordered = zfs && prior_ok &&
	    strncmp(prior.fstype, "zfs", sizeof(prior.fstype)) == 0;
	if (!prior_ok)
		ms->epoch.unclean_starts = ms->schema.ms_unclean_max;
	else if (prior_clean)
		ms->epoch.unclean_starts = 0;
	else
		ms->epoch.unclean_starts = prior.unclean_starts + 1;
	ms->epoch.verify_in_progress = prior_ok ? prior.verify_in_progress : 0;
	atomic_store_explicit(&ms->st.unclean_starts,
	    ms->epoch.unclean_starts, memory_order_relaxed);

	/* Step 3: the new epoch, before anything else. */
	if (!ms->rdonly) {
		if ((error = ms_epoch_write(ms)) != 0)
			goto fail;
		written = prior_ok;
	}

	/*
	 * Step 4: short cuts to a rebuild.  A stored open takes none: it
	 * verifies every store by pread and only reports what a consumer's
	 * open would decide (L1b review 1 H-1).
	 */
	if (ms->stored) {
		if (!prior_ok)
			ms_verdict(ms, "the epoch file is garbled: a "
			    "consumer would rebuild a DERIVED store and refuse "
			    "a PRIMARY one");
		else if (prior_verifying)
			ms_verdict(ms, "a verify did not finish: a consumer "
			    "would rebuild a DERIVED store and refuse a "
			    "PRIMARY one");
		else if (!prior_clean)
			ms_verdict(ms, "not closed in order (%u unclean "
			    "starts before): a consumer would verify it, and "
			    "rebuild a DERIVED one at its ms_unclean_max",
			    prior.unclean_starts);
	} else if (!prior_clean &&
	    (ms->epoch.unclean_starts >= ms->schema.ms_unclean_max ||
	    prior_verifying)) {
		ms_detail("store %s: %s", ms->name, !prior_ok ?
		    "missing or garbled epoch file" : prior_verifying ?
		    "the previous verify did not finish" :
		    "too many unclean starts");
		goto rebuild;
	}

	datafd = openat(sfd, MS_DATA, O_RDONLY | O_CLOEXEC);
	if (datafd < 0) {
		if (errno != ENOENT) {
			error = errno;
			goto fail;
		}
		ms_detail("store %s: no data file", ms->name);
		goto rebuild;
	}

	/* Step 5: ms.meta of the latest snapshot, by pread. */
	need = false;
	rc = ms_read_meta(datafd, meta, MS_KEY_HDR, hb, sizeof(hb), &vlen);
	if (rc == 0 && ms_hdr_decode(hb, vlen, &ms->hdr) != 0)
		rc = MDB_NOTFOUND;
	if (rc == MDB_NOTFOUND && !ms->stored) {
		ms_detail("store %s: missing or garbled ms.meta", ms->name);
		goto rebuild;
	}
	if (rc == MDB_VERSION_MISMATCH || rc == MDB_INCOMPATIBLE) {
		ms_detail("store %s: another LMDB data format", ms->name);
		goto incompat;
	}
	if (ms_damaged(rc) || rc == MDB_NOTFOUND)
		need = true;	/* damaged on the path: verify, maybe PREV */
	else if (rc != 0) {
		error = ms_errno(rc);
		goto fail;
	}
	clean = !need && prior_clean && ms->hdr.clean_seq == prior.clean_seq;

	/* Step 6: choose the check. */
	if (ms->stored) {
		/* What a consumer would do (L1b review 2 L-A). */
		cclean = clean;
		if (clean)
			ms_verdict(ms, "closed in order: a consumer would open "
			    "it without a verify");
		else if (need)
			ms_verdict(ms, "the header read found damage: a "
			    "consumer would verify it");
		else if (prior_clean)
			ms_verdict(ms, "the epoch and the store disagree on "
			    "the clean mark: a consumer would verify it");
		if (!clean && !same_boot && !ordered)
			ms_verdict(ms, "unclean after another boot, on a "
			    "file system that does not order writes (%.*s "
			    "then, %s now): a DERIVED consumer would rebuild "
			    "it, a PRIMARY one verify it",
			    (int)strnlen(prior.fstype, sizeof(prior.fstype)),
			    prior.fstype, sfs.f_fstypename);
		clean = false;		/* verify it all the same */
	} else if (!clean && !same_boot && !ordered) {
		/*
		 * A system crash on a file system without write-order
		 * guarantees: a stale page, or a stale freelist, cannot be
		 * found, so a DERIVED store is rebuilt whole.
		 */
		if (!primary) {
			atomic_fetch_add_explicit(
			    &ms->st.rebuilt_system_crash, 1,
			    memory_order_relaxed);
			ms_detail("store %s: unclean after another boot on %s",
			    ms->name, sfs.f_fstypename);
			goto rebuild;
		}
		atomic_store_explicit(&ms->st.weak_unordered, 1,
		    memory_order_relaxed);
	}

	/* Step 7: verify. */
verify:
	if (!clean) {
		if (!ms->rdonly) {
			ms->epoch.verify_in_progress = 1;
			if ((error = ms_epoch_write(ms)) != 0)
				goto fail;
		}
		rc = mdb_env_verify_fd(datafd, 0, MDB_VERIFY_META_LATEST, &rep);
		if (rc == MDB_CORRUPTED) {
			/* A journal consumer may not forget an acknowledged commit. */
			if ((oflags & MAPSTATE_O_NO_PREVSNAPSHOT) != 0) {
				ms_detail("store %s: latest snapshot failed verification; "
				    "previous snapshot fallback refused", ms->name);
				error = EINTEGRITY;
				refused = true;
				goto fail;
			}
			rc = mdb_env_verify_fd(datafd, 0, MDB_VERIFY_META_PREV,
			    &rep);
			if (rc == 0) {
				meta = MDB_VERIFY_META_PREV;
				prev = true;
				if (ms->stored && cclean)
					ms_verdict(ms, "the latest "
					    "snapshot fails its verify and "
					    "the previous one passes: a "
					    "consumer that trusts the clean "
					    "mark maps the latest one unless "
					    "its reads find the damage, one "
					    "that verifies opens the previous "
					    "one");
				else if (ms->stored)
					ms_verdict(ms, "the latest "
					    "snapshot failed its verify and "
					    "the previous one passed: a "
					    "consumer would open that one");
				atomic_fetch_add_explicit(
				    &ms->st.recovered_prev, 1,
				    memory_order_relaxed);
			}
		}
		if (rc == MDB_CORRUPTED) {
			ms_detail("store %s: verify failed, reason %d at page "
			    "%ju", ms->name, rep.mvr_reason,
			    (uintmax_t)rep.mvr_pgno);
			goto rebuild;
		}
		if (rc == MDB_VERSION_MISMATCH || rc == MDB_INCOMPATIBLE)
			goto incompat;
		if (rc != 0) {
			error = ms_errno(rc);
			goto fail;
		}
		verified = true;
		if (prev || need) {
			rc = ms_read_meta(datafd, meta, MS_KEY_HDR, hb,
			    sizeof(hb), &vlen);
			if (rc == 0 && ms_hdr_decode(hb, vlen, &ms->hdr) != 0)
				rc = MDB_NOTFOUND;
			if (rc != 0) {
				ms_detail("store %s: no ms.meta in the "
				    "verified snapshot", ms->name);
				goto rebuild;
			}
		}
	}

	if ((error = ms_check_store(ms, datafd, meta, &verdict)) != 0)
		goto fail;
	/*
	 * A damaged read on the clean path goes to the verify, which may
	 * find the previous snapshot good, rather than straight to a
	 * rebuild or a refusal (L1a follow-up L3).
	 */
	if (verdict == MSV_VERIFY && !verified)
		goto reverify;
	if (verdict == MSV_REBUILD || verdict == MSV_VERIFY)
		goto rebuild;
	if (verdict == MSV_INCOMPAT)
		goto incompat;

	/* Step 8: frozen digests, always. */
	nbad = 0;
	damaged = false;
	if ((error = ms_check_digests(ms, datafd, meta, true, &nbad,
	    verified ? NULL : &damaged)) == 0 && damaged)
		goto reverify;
	if (error != 0) {
		/*
		 * PRIMARY: a frozen image does not match its digest.  Any
		 * other error, even after a DERIVED table was marked absent,
		 * counts as a start (L1a review 3 L-1).
		 */
		refused = primary && error == EINTEGRITY && nbad != 0;
		goto fail;
	}
	if (ms->epoch.verify_in_progress != 0 && !ms->rdonly) {
		ms->epoch.verify_in_progress = 0;
		if ((error = ms_epoch_write(ms)) != 0)
			goto fail;
	}
	(void)close(datafd);
	datafd = -1;
	goto serve;

reverify:
	/* The tables are judged again on the snapshot the verify picks. */
	for (uint32_t i = 0; i < ms->ntables; i++)
		atomic_store_explicit(&ms->tables[i].state, MAPSTATE_TS_OK,
		    memory_order_relaxed);
	clean = false;
	goto verify;

incompat:
	if (primary || ms->rdonly) {
		refused = true;
		error = EFTYPE;
		goto fail;
	}
	goto do_rebuild;

rebuild:
	/* Step 9. */
	if (primary || ms->rdonly) {
		refused = true;
		error = EINTEGRITY;
		goto fail;
	}
do_rebuild:
	/* No store beside the epoch: finish the interrupted rebuild. */
	replace = sfd >= 0;
	if (datafd >= 0) {
		(void)close(datafd);
		datafd = -1;
	}
	if (sfd >= 0) {
		(void)close(sfd);
		sfd = -1;
	}
	if ((error = ms_build_store(ms, dirfd, replace)) != 0)
		goto fail;
	ms->epoch.unclean_starts = 0;
	ms->epoch.verify_in_progress = 0;
	if ((error = ms_epoch_write(ms)) != 0)
		goto fail;
	atomic_fetch_add_explicit(&ms->st.rebuilds, 1, memory_order_relaxed);
	for (uint32_t i = 0; i < ms->ntables; i++)
		atomic_store_explicit(&ms->tables[i].state, MAPSTATE_TS_OK,
		    memory_order_relaxed);
	rebuilt = true;
	prev = false;

serve:
	if (sfd < 0) {
		sfd = openat(dirfd, ms->name, O_RDONLY | O_DIRECTORY |
		    O_CLOEXEC);
		if (sfd < 0) {
			error = errno;
			goto fail;
		}
	}
	rc = ms_serve(ms, sfd, prev);
	(void)close(sfd);
	sfd = -1;
	if (rc == MDB_ENV_BUSY) {
		refused = true;
		ms_detail("store %s: a previous instance is still exiting "
		    "(lock.mdb is held); open again once it is reaped",
		    ms->name);
	}
	if (rc != 0) {
		error = ms_errno(rc);
		goto fail;
	}
	ms->prevsnap = prev;
	if (stored && (error = ms_adopt_stored(ms, dirfd)) != 0)
		goto fail;
	*msp = ms;
	return (rebuilt ? MAPSTATE_REBUILD : 0);

fail:
	if (datafd >= 0)
		(void)close(datafd);
	if (sfd >= 0)
		(void)close(sfd);
	/*
	 * A refused open was no start of the store: put back what the
	 * previous run left, so that refusals (an older consumer's, say)
	 * never add up to a rebuild.  The refusals are marked where they are
	 * made (review 2 N4): a PRIMARY or read-only store that is
	 * incompatible (EFTYPE) or would need a rebuild (EINTEGRITY), a
	 * PRIMARY store whose frozen image does not match its digest
	 * (EINTEGRITY), an opt-in refusal of previous-snapshot fallback
	 * (EINTEGRITY), and a previous instance still exiting that holds
	 * lock.mdb (EBUSY, L-B).  Any other failure counts as a start, as a
	 * crash does, whatever its errno, so a store whose open fails the same
	 * way every time still reaches ms_unclean_max.
	 */
	if (written && refused && (pwrite(ms->epochfd, eb, sizeof(eb), 0) !=
	    (ssize_t)sizeof(eb) || fsync(ms->epochfd) != 0))
		ms_detail("store %s: the epoch file could not be restored",
		    ms->name);
	(void)ms_fail(error, "open", ms);
	ms_abandon(ms, registered);
	return (error);
}

int
mapstate_open(int dirfd, const struct mapstate_schema *s, uint32_t oflags,
    struct mapstate **msp)
{

	return (ms_open(dirfd, s, oflags, false, msp));
}

/*
 * Open a store read-only with the tables its own descriptors record, for
 * a tool that has no consumer's schema (mapstatectl(8)).  The schema of
 * the ladder names the store and no table; it declares every incompat
 * feature bit known, so the ladder judges the store as a whole, and
 * ms_adopt_stored() judges the tables afterwards.
 */
int
mapstate_open_stored(int dirfd, const char *name, uint32_t oflags,
    struct mapstate **msp)
{
	struct mapstate_schema s;

	*msp = NULL;
	if ((oflags & MAPSTATE_O_RDONLY) == 0 ||
	    (oflags & ~(MAPSTATE_O_RDONLY | MAPSTATE_O_NOWAIT)) != 0) {
		ms_detail("mapstate_open_stored: bad open flags %#x "
		    "(MAPSTATE_O_RDONLY is required)", oflags);
		return (EINVAL);
	}
	memset(&s, 0, sizeof(s));
	s.ms_name = name;
	s.ms_readers = 1;		/* the tool's one view */
	s.ms_unclean_max = 1;		/* not counted: read-only */
	s.ms_feat_incompat = UINT64_MAX;	/* every bit: judged later */
	return (ms_open(dirfd, &s, oflags, true, msp));
}

/*
 * mapstate_open_stored(), after the ladder: list the table descriptors of
 * ms.meta ("t/<name>"), check them as a schema, check them against the
 * store as an open does (13.8, 7.7, step 8), and serve again with DBIs for
 * them.  The store cannot change meanwhile: the shared flock is held.
 */
static int
ms_adopt_stored(struct mapstate *ms, int dirfd)
{
	struct mapstate_schema s;
	struct mapstate_table *defs;
	struct ms_tdesc *ds;
	struct ms_table *t;
	enum ms_verdict verdict;
	MDB_cursor *c;
	MDB_txn *txn;
	MDB_val k, v;
	MDB_cursor_op op;
	uint64_t dormant;
	unsigned int meta;
	uint32_t i, n;
	size_t plen;
	int datafd, sfd, error, rc;

	defs = NULL;
	ds = NULL;
	datafd = sfd = -1;
	plen = sizeof(MS_KEY_TABLE) - 1;
	if ((rc = mdb_txn_begin(ms->env, NULL, MDB_RDONLY, &txn)) != 0)
		return (ms_errno(rc));
	if ((rc = mdb_cursor_open(txn, ms->metadbi, &c)) != 0) {
		mdb_txn_abort(txn);
		return (ms_errno(rc));
	}
	/* Count, then fill: one transaction, so both passes agree. */
	error = 0;
	n = 0;
	for (int pass = 0; pass < 2 && error == 0; pass++) {
		if (pass == 1 && n > 0 &&
		    ((defs = calloc(n, sizeof(*defs))) == NULL ||
		    (ds = calloc(n, sizeof(*ds))) == NULL)) {
			error = ENOMEM;
			break;
		}
		i = 0;
		k.mv_data = __DECONST(char *, MS_KEY_TABLE);
		k.mv_size = plen;
		op = MDB_SET_RANGE;
		while ((rc = mdb_cursor_get(c, &k, &v, op)) == 0 &&
		    k.mv_size >= plen && memcmp(k.mv_data, MS_KEY_TABLE,
		    plen) == 0) {
			op = MDB_NEXT;
			/*
			 * A descriptor key names its table: "t/" alone, or a
			 * name with a NUL in it, is damage (L1b review 1 L-2,
			 * L-3), not the end of the list or a shorter name.
			 */
			if (k.mv_size == plen ||
			    memchr((const char *)k.mv_data + plen, '\0',
			    k.mv_size - plen) != NULL) {
				error = EINTEGRITY;
				break;
			}
			if (pass == 0) {
				if (n == UINT32_MAX) {
					error = EINTEGRITY;
					break;
				}
				n++;
				continue;
			}
			if (i == n || k.mv_size - plen > NAME_MAX ||
			    ms_tdesc_decode(v.mv_data, v.mv_size,
			    &ds[i]) != 0) {
				error = EINTEGRITY;
				break;
			}
			defs[i].mt_name = strndup((const char *)k.mv_data +
			    plen, k.mv_size - plen);
			if (defs[i].mt_name == NULL) {
				error = ENOMEM;
				break;
			}
			i++;
		}
		if (error == 0 && rc != 0 && rc != MDB_NOTFOUND)
			error = ms_errno(rc);
	}
	mdb_cursor_close(c);
	mdb_txn_abort(txn);
	if (error != 0) {
		if (error == EINTEGRITY)
			ms_detail("store %s: a garbled table descriptor",
			    ms->name);
		goto out;
	}

	/*
	 * The schema the descriptors state.  A table may need a feature the
	 * store has not activated (a dormant table): that bit is declared
	 * ro_compat, which a read-only open does not judge.
	 */
	dormant = 0;
	for (i = 0; i < n; i++) {
		defs[i].mt_kind = ds[i].kind;
		defs[i].mt_flags = ds[i].flags;
		defs[i].mt_key_min = ds[i].key_min;
		defs[i].mt_key_max = ds[i].key_max;
		defs[i].mt_val_min = ds[i].val_min;
		defs[i].mt_val_max = ds[i].val_max;
		defs[i].mt_max_entries = ds[i].max_entries;
		defs[i].mt_frozen_max_bytes = ds[i].frozen_max;
		defs[i].mt_feature = ds[i].feature;
		dormant |= ds[i].feature;
	}
	s = ms->schema;
	s.ms_ntables = n;
	s.ms_tables = defs;
	s.ms_feat_compat = ms->hdr.feat[MAPSTATE_F_COMPAT];
	s.ms_feat_ro_compat = ms->hdr.feat[MAPSTATE_F_RO_COMPAT];
	s.ms_feat_incompat = ms->hdr.feat[MAPSTATE_F_INCOMPAT];
	dormant &= ~(s.ms_feat_compat | s.ms_feat_ro_compat |
	    s.ms_feat_incompat);
	s.ms_feat_ro_compat |= dormant;
	if ((error = ms_schema_check(&s, ms_maxkey)) != 0) {
		error = EINTEGRITY;
		goto out;
	}

	/* Take the tables, then judge them as an open would. */
	if (n > 0 && (ms->tables = calloc(n, sizeof(*ms->tables))) == NULL) {
		error = ENOMEM;
		goto out;
	}
	for (i = 0; i < n; i++) {
		t = &ms->tables[i];
		t->def = defs[i];
		t->name = __DECONST(char *, defs[i].mt_name);
		defs[i].mt_name = NULL;		/* now owned by the table */
		ms->ntables = i + 1;
		atomic_init(&t->present_epoch, UINT64_MAX);
		atomic_init(&t->state, MAPSTATE_TS_OK);
		ms_table_framing(t);
		ms_tdesc_from_def(&t->def, &t->d);
	}
	ms->schema.ms_ntables = n;
	ms->schema.ms_feat_compat = s.ms_feat_compat;
	ms->schema.ms_feat_ro_compat = s.ms_feat_ro_compat;
	ms->schema.ms_feat_incompat = s.ms_feat_incompat;
	ms->known[MAPSTATE_F_COMPAT] = s.ms_feat_compat;
	ms->known[MAPSTATE_F_RO_COMPAT] = s.ms_feat_ro_compat;
	ms->known[MAPSTATE_F_INCOMPAT] = s.ms_feat_incompat;
	if ((sfd = openat(dirfd, ms->name, O_RDONLY | O_DIRECTORY |
	    O_CLOEXEC)) < 0 ||
	    (datafd = openat(sfd, MS_DATA, O_RDONLY | O_CLOEXEC)) < 0) {
		error = errno;
		goto out;
	}
	meta = ms->prevsnap ? MDB_VERIFY_META_PREV : MDB_VERIFY_META_LATEST;
	if ((error = ms_check_store(ms, datafd, meta, &verdict)) != 0)
		goto out;
	if (verdict != MSV_SERVE) {
		error = verdict == MSV_INCOMPAT ? EFTYPE : EINTEGRITY;
		goto out;
	}
	/* A frozen image that does not match its digest reads as absent. */
	if ((error = ms_check_digests(ms, datafd, meta, true, NULL,
	    NULL)) != 0)
		goto out;

	/* Serve again: the environment needs a DBI for every table. */
	mdb_env_close(ms->env);
	ms->env = NULL;
	if ((ms->mapsize = ms_map_size(ms, ms->psize)) == 0) {
		ms_detail("store %s: the stored tables' map size overflows",
		    ms->name);
		error = EINTEGRITY;
		goto out;
	}
	if ((rc = ms_serve(ms, sfd, ms->prevsnap)) != 0)
		error = ms_errno(rc);
out:
	if (datafd >= 0)
		(void)close(datafd);
	if (sfd >= 0)
		(void)close(sfd);
	for (i = 0; defs != NULL && i < n; i++)
		free(__DECONST(char *, defs[i].mt_name));
	free(defs);
	free(ds);
	return (error);
}

int
mapstate_open_anon(const struct mapstate_schema *s, struct mapstate **msp)
{
	struct mapstate *ms;
	MDB_envinfo info;
	MDB_txn *txn;
	int dfd, lfd, error, rc;

	*msp = NULL;
	ms_detail("%s", "");
	if ((error = ms_init_once()) != 0)
		return (error);
	if ((error = ms_schema_check(s, ms_maxkey)) != 0)
		return (error);
	if ((ms = ms_alloc(s, MAPSTATE_O_ACTIVATE)) == NULL)
		return (ENOMEM);
	ms->anon = true;
	ms->psize = ms_psize;
	if ((ms->mapsize = ms_map_size(ms, ms_psize)) == 0) {
		ms_free(ms);
		return (EINVAL);
	}
	if ((rc = ms_env_create(ms, &ms->env)) != 0) {
		ms->env = NULL;
		ms_free(ms);
		return (ms_errno(rc));
	}
	/* Anonymous memory that grows on write (lmdb.h, L0-2). */
	dfd = memfd_create("mapstate-data", MFD_CLOEXEC);
	lfd = memfd_create("mapstate-lock", MFD_CLOEXEC);
	if (dfd < 0 || lfd < 0) {
		error = errno;
		if (dfd >= 0)
			(void)close(dfd);
		if (lfd >= 0)
			(void)close(lfd);
		ms_abandon(ms, false);
		return (error);
	}
	/* The call owns both descriptors from here, whatever it returns. */
	rc = mdb_env_openfd(ms->env, dfd, lfd, MDB_NOSYNC | MDB_NOTLS);
	if (rc == 0 && (rc = mdb_env_info(ms->env, &info)) == 0 &&
	    madvise(info.me_mapaddr, info.me_mapsize, MADV_NOCORE) != 0)
		rc = errno;
	if (rc == 0 && (rc = mdb_txn_begin(ms->env, NULL, 0, &txn)) == 0) {
		if ((rc = ms_open_dbis(ms, txn, true)) == 0 &&
		    (rc = ms_init_meta(ms, txn)) == 0)
			rc = ms_load_meta(ms, txn);
		if (rc == 0)
			rc = mdb_txn_commit(txn);
		else
			mdb_txn_abort(txn);
	}
	if (rc == 0 && (error = ms_register(ms)) != 0)
		rc = error;
	if (rc != 0) {
		ms_abandon(ms, false);
		return (ms_errno(rc));
	}
	*msp = ms;
	return (0);
}

int
mapstate_close(struct mapstate *ms)
{
	struct mapstate_txn *tx;
	int error, rc;

	if ((error = ms_dead(ms)) != 0)
		return (error);
	if (atomic_load(&ms->writer_active) || atomic_load(&ms->nviews) > 0) {
		ms_detail("store %s: a writer or views remain", ms->name);
		return (EBUSY);
	}
	error = 0;
	if (!ms->anon && !ms->rdonly) {
		/* An orderly close: the clean mark, durably, in LMDB... */
		if ((error = ms_txn_begin(ms, &tx)) == 0) {
			tx->hdr.clean_seq = ms->epoch.open_seq;
			error = mapstate_txn_commit(tx);
		}
		if (error == 0 &&
		    (ms->schema.ms_flags & MAPSTATE_S_DURABLE) == 0 &&
		    (rc = mdb_env_sync(ms->env, 1)) != 0)
			error = ms_errno(rc);
		/* ...then in the epoch file.  A crash between reads unclean. */
		if (error == 0) {
			ms->epoch.clean_seq = ms->epoch.open_seq;
			ms->epoch.unclean_starts = 0;
			error = ms_epoch_write(ms);
		}
	}
	mdb_env_close(ms->env);
	ms->env = NULL;
	ms_unregister(ms);
	/* The last close of the epoch descriptor releases the flock. */
	if (ms->epochfd >= 0)
		(void)close(ms->epochfd);
	ms_free(ms);
	return (error);
}

int
mapstate_sync(struct mapstate *ms)
{
	int error, rc;

	if ((error = ms_dead(ms)) != 0)
		return (error);
	if (ms->anon || ms->rdonly)
		return (0);
	if ((rc = mdb_env_sync(ms->env, 1)) != 0)
		return (ms_errno(rc));
	atomic_fetch_add_explicit(&ms->st.syncs, 1, memory_order_relaxed);
	return (0);
}

int
mapstate_table(struct mapstate *ms, const char *name, uint32_t *tidp)
{
	uint32_t i;

	if (ms_dead(ms) != 0)
		return (EBADF);
	for (i = 0; i < ms->ntables; i++)
		if (strcmp(ms->tables[i].name, name) == 0) {
			*tidp = i;
			return (0);
		}
	return (ENOENT);
}

/* For mapstate_open_stored(): what a consumer's open would decide. */
const char *
mapstate_stored_verdict(struct mapstate *ms)
{

	return (ms_dead(ms) != 0 ? "" : ms->verdict);
}

uint32_t
mapstate_table_count(struct mapstate *ms)
{

	return (ms_dead(ms) != 0 ? 0 : ms->ntables);
}

/* A table's definition; mt_name points into the store until close. */
int
mapstate_table_info(struct mapstate *ms, uint32_t tid,
    struct mapstate_table *tp)
{
	int error;

	if ((error = ms_dead(ms)) != 0)
		return (error);
	if (tid >= ms->ntables)
		return (EINVAL);
	*tp = ms->tables[tid].def;
	return (0);
}

int
mapstate_table_state(struct mapstate *ms, uint32_t tid)
{

	if (tid >= ms->ntables) {
		errno = EINVAL;
		return (-1);
	}
	return (atomic_load_explicit(&ms->tables[tid].state,
	    memory_order_relaxed));
}

int
mapstate_features(struct mapstate *ms, int which, uint64_t *maskp)
{
	int error;

	if ((error = ms_dead(ms)) != 0)
		return (error);
	if (which < MAPSTATE_F_COMPAT || which > MAPSTATE_F_INCOMPAT)
		return (EINVAL);
	*maskp = atomic_load_explicit(&ms->pub_feat[which],
	    memory_order_relaxed);
	return (0);
}

int
mapstate_source_get(struct mapstate *ms, void *buf, size_t *lenp)
{
	MDB_txn *txn;
	MDB_val k, v;
	int error, rc;

	if ((error = ms_dead(ms)) != 0)
		return (error);
	if ((rc = mdb_txn_begin(ms->env, NULL, MDB_RDONLY, &txn)) != 0)
		return (ms_errno(rc));
	k.mv_data = __DECONST(char *, MS_KEY_SRC);
	k.mv_size = sizeof(MS_KEY_SRC) - 1;
	rc = mdb_get(txn, ms->metadbi, &k, &v);
	if (rc == 0) {
		if (*lenp < v.mv_size)
			error = ERANGE;
		else if (v.mv_size > 0)
			memcpy(buf, v.mv_data, v.mv_size);
		*lenp = v.mv_size;
	} else
		error = ms_errno(rc);
	mdb_txn_abort(txn);
	return (error);
}

/*
 * Verify the open store as the ladder would, with pread on LMDB's own
 * descriptor of data.mdb, while no write transaction of this process runs.
 */
int
mapstate_verify(struct mapstate *ms, struct mapstate_verify_report *r)
{
	MDB_verify_report rep;
	int datafd, error, rc;
	unsigned int meta;
	uint32_t bad;

	if ((error = ms_dead(ms)) != 0)
		return (error);
	memset(r, 0, sizeof(*r));
	if (ms->anon)
		return (EOPNOTSUPP);
	(void)pthread_mutex_lock(&ms->wlock);
	if ((rc = mdb_env_get_fd(ms->env, &datafd)) != 0) {
		(void)pthread_mutex_unlock(&ms->wlock);
		return (ms_errno(rc));
	}
	/* Before its first commit, a PREVSNAPSHOT open serves PREV. */
	meta = ms->prevsnap ? MDB_VERIFY_META_PREV : MDB_VERIFY_META_LATEST;
	rc = mdb_env_verify_fd(datafd, 0, meta, &rep);
	r->mvr_reason = rep.mvr_reason;
	r->mvr_errno = rep.mvr_errno;
	r->mvr_pgno = rep.mvr_pgno;
	r->mvr_txnid = rep.mvr_txnid;
	r->mvr_tree_pages = rep.mvr_tree_pages;
	r->mvr_free_pages = rep.mvr_free_pages;
	r->mvr_lost_pages = rep.mvr_lost_pages;
	r->mvr_entries = rep.mvr_entries;
	error = ms_errno(rc);
	if (rc == 0) {
		/* Digests, as at open; counted, the table states kept. */
		bad = 0;
		error = ms_check_digests(ms, datafd, meta, false, &bad, NULL);
		r->mvr_frozen_bad = bad;
		if (error == 0 && bad != 0)
			error = EINTEGRITY;
	}
	(void)pthread_mutex_unlock(&ms->wlock);
	return (error);
}

int
mapstate_stats(struct mapstate *ms, struct mapstate_stats *sp)
{
	struct ms_table *t;
	MDB_envinfo info;
	MDB_stat st;
	MDB_txn *txn;
	struct stat fst;
	uint64_t used;
	uint32_t i;
	int error, fd, rc;

	if ((error = ms_dead(ms)) != 0)
		return (error);
	memset(sp, 0, sizeof(*sp));
	sp->st_generation = atomic_load_explicit(&ms->pub_commit_seq,
	    memory_order_relaxed);
	sp->st_commits = atomic_load(&ms->st.commits);
	sp->st_syncs = atomic_load(&ms->st.syncs);
	sp->st_evictions = atomic_load(&ms->st.evictions);
	sp->st_recovered_prev = atomic_load(&ms->st.recovered_prev);
	sp->st_rebuilds = atomic_load(&ms->st.rebuilds);
	sp->st_dropped = atomic_load(&ms->st.dropped);
	sp->st_map_full = atomic_load(&ms->st.map_full);
	sp->st_crc_mismatch = atomic_load(&ms->st.crc_mismatch);
	sp->st_unclean_starts = atomic_load(&ms->st.unclean_starts);
	sp->st_rebuilt_system_crash = atomic_load(&ms->st.rebuilt_system_crash);
	sp->st_frozen_absent = atomic_load(&ms->st.frozen_absent);
	sp->st_readers_reclaimed = atomic_load(&ms->st.readers_reclaimed);
	sp->st_weak_unordered = atomic_load(&ms->st.weak_unordered);
	if ((rc = mdb_env_info(ms->env, &info)) != 0)
		return (ms_errno(rc));
	sp->st_map_bytes = info.me_mapsize;
	sp->st_readers_max = info.me_maxreaders;
	sp->st_readers_now = info.me_numreaders;
	if (mdb_env_get_fd(ms->env, &fd) == 0 && fstat(fd, &fst) == 0)
		sp->st_file_bytes = (uint64_t)fst.st_size;
	if ((rc = mdb_txn_begin(ms->env, NULL, MDB_RDONLY, &txn)) != 0)
		return (ms_errno(rc));
	/* The two meta pages, then every tree's pages. */
	used = 2;
	for (i = 0; i < 2; i++)
		if (mdb_stat(txn, i, &st) == 0)	/* FREE_DBI, MAIN_DBI */
			used += st.ms_branch_pages + st.ms_leaf_pages +
			    st.ms_overflow_pages;
	if (mdb_stat(txn, ms->metadbi, &st) == 0)
		used += st.ms_branch_pages + st.ms_leaf_pages +
		    st.ms_overflow_pages;
	if (mdb_stat(txn, ms->frozendbi, &st) == 0)
		used += st.ms_branch_pages + st.ms_leaf_pages +
		    st.ms_overflow_pages;
	for (i = 0; i < ms->ntables; i++) {
		t = &ms->tables[i];
		if (t->def.mt_kind != MAPSTATE_LIVE ||
		    atomic_load(&t->present_epoch) == UINT64_MAX)
			continue;
		if (mdb_stat(txn, t->dbi, &st) != 0)
			continue;
		used += st.ms_branch_pages + st.ms_leaf_pages +
		    st.ms_overflow_pages;
		sp->st_depth_max = MAX(sp->st_depth_max, st.ms_depth);
		if ((t->def.mt_flags & MAPSTATE_T_EVICT) != 0 &&
		    mdb_stat(txn, t->odbi, &st) == 0)
			used += st.ms_branch_pages + st.ms_leaf_pages +
			    st.ms_overflow_pages;
	}
	mdb_txn_abort(txn);
	sp->st_pages_used = used;
	sp->st_pages_free = info.me_last_pgno + 1 > used ?
	    info.me_last_pgno + 1 - used : 0;
	return (0);
}

int
mapstate_table_stats(struct mapstate *ms, uint32_t tid, uint64_t *entriesp,
    uint32_t *depthp, uint64_t *bytesp)
{
	struct ms_table *t;
	MDB_stat st;
	MDB_txn *txn;
	int error, rc;

	if ((error = ms_dead(ms)) != 0)
		return (error);
	if (tid >= ms->ntables)
		return (EINVAL);
	t = &ms->tables[tid];
	if (t->def.mt_kind == MAPSTATE_FROZEN) {
		*entriesp = atomic_load_explicit(&t->pub_count,
		    memory_order_relaxed);
		*bytesp = atomic_load_explicit(&t->pub_flen,
		    memory_order_relaxed);
		*depthp = 0;
		return (0);
	}
	*entriesp = 0;
	*depthp = 0;
	*bytesp = 0;
	if (atomic_load(&t->present_epoch) == UINT64_MAX)
		return (0);
	if ((rc = mdb_txn_begin(ms->env, NULL, MDB_RDONLY, &txn)) != 0)
		return (ms_errno(rc));
	if ((rc = mdb_stat(txn, t->dbi, &st)) == 0) {
		*entriesp = st.ms_entries;
		*depthp = st.ms_depth;
		*bytesp = (st.ms_branch_pages + st.ms_leaf_pages +
		    st.ms_overflow_pages) * (uint64_t)st.ms_psize;
	}
	mdb_txn_abort(txn);
	return (ms_errno(rc));
}
