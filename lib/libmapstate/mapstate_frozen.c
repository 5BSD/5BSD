/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Frozen tables (4.2): a NetBSD cdbw(3) minimal perfect-hash image, built
 * off to the side and stored as one LMDB value, read in place with
 * cdbr(3).
 *
 * Build: the records are kept in a tree(3) of keys, so that duplicates are
 * resolved before cdbw_put() (which cannot take one); the image is written
 * to an anonymous memory object (memfd_create(2), an SHM_ANON object that
 * grows on write) with a deterministic seed, mapped, hashed with SHA-256,
 * and copied once into an MDB_RESERVE value.
 *
 * A cdb record holds only data, and cdbr_find() returns some record for
 * any key, so each record is [key length, LE32][key][value] and a lookup
 * compares the key.
 */

/* The cdb names, as libmapstate builds the cdb code (cdb/nbtool_config.h). */
#include "nbtool_config.h"

#include <sys/param.h>
#include <sys/endian.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/tree.h>

#include <cdbr.h>
#include <cdbw.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "mapstate_impl.h"

/* The record's key length field, and cdb(5)'s fixed header (mapstate.h). */
#define	FR_KLEN		MAPSTATE_FROZEN_KLEN
#define	CDB_HEADER_SIZE	MAPSTATE_CDB_HEADER

struct fz_node {
	RB_ENTRY(fz_node) link;
	size_t		 kl, vl;
	uint8_t		*k, *v;
};

static int
fz_cmp(const struct fz_node *a, const struct fz_node *b)
{
	int c;

	c = memcmp(a->k, b->k, MIN(a->kl, b->kl));
	if (c != 0)
		return (c);
	return (a->kl < b->kl ? -1 : a->kl > b->kl);
}

RB_HEAD(fz_tree, fz_node);
RB_GENERATE_STATIC(fz_tree, fz_node, link, fz_cmp);

struct mapstate_frozen {
	struct mapstate_txn	*tx;
	uint32_t		 tid;
	struct fz_tree		 tree;
	uint64_t		 n;
};

/*
 * The seed generator of the build in progress: SipHash-2-4 keyed by the
 * schema digest, over (table name, new generation, attempt), so that the
 * same input gives the same image.  cdbw_output() takes a generator with
 * no argument, and one build runs per thread at a time, so its context
 * is per thread.  This is not a security property: a perfect hash has no
 * chains to lengthen.
 */
struct fz_seed {
	uint8_t		 key[16];
	const char	*name;
	uint64_t	 gen;
	uint32_t	 attempt;
};
static _Thread_local struct fz_seed *fz_seed_ctx;

static uint32_t
fz_seedgen(void)
{
	struct fz_seed *s = fz_seed_ctx;
	uint8_t msg[NAME_MAX + 2 + 12];
	size_t len;

	len = strlen(s->name);
	memcpy(msg, s->name, len);
	le64enc(msg + len, s->gen);
	le32enc(msg + len + 8, s->attempt++);
	return ((uint32_t)ms_siphash24(s->key, msg, len + 12));
}

static void
fz_tree_free(struct mapstate_frozen *fz)
{
	struct fz_node *n, *next;

	RB_FOREACH_SAFE(n, fz_tree, &fz->tree, next) {
		RB_REMOVE(fz_tree, &fz->tree, n);
		free(n->k);
		free(n->v);
		free(n);
	}
}

int
mapstate_frozen_begin(struct mapstate_txn *tx, uint32_t tid,
    struct mapstate_frozen **fzp)
{
	struct mapstate_frozen *fz;
	struct ms_table *t;
	int error;

	*fzp = NULL;
	if ((error = ms_dead(tx->ms)) != 0)
		return (error);
	if (tx->failed != 0)
		return (ms_errno(tx->failed));
	if (tid >= tx->ms->ntables)
		return (EINVAL);
	t = &tx->ms->tables[tid];
	if (t->def.mt_kind != MAPSTATE_FROZEN)
		return (EINVAL);
	if (tx->fz != NULL)
		return (EBUSY);
	if ((fz = calloc(1, sizeof(*fz))) == NULL)
		return (ENOMEM);
	fz->tx = tx;
	fz->tid = tid;
	RB_INIT(&fz->tree);
	tx->fz = fz;
	*fzp = fz;
	return (0);
}

int
mapstate_frozen_add(struct mapstate_frozen *fz, const void *k, size_t kl,
    const void *v, size_t vl, uint32_t flags)
{
	const struct mapstate_table *d = &fz->tx->ms->tables[fz->tid].def;
	struct fz_node key, *n, *old;
	uint8_t *nv;

	if ((flags & ~MAPSTATE_FA_REPLACE) != 0 ||
	    kl < d->mt_key_min || kl > d->mt_key_max ||
	    vl < d->mt_val_min || vl > d->mt_val_max)
		return (EINVAL);
	key.k = __DECONST(uint8_t *, k);
	key.kl = kl;
	if ((old = RB_FIND(fz_tree, &fz->tree, &key)) != NULL) {
		if ((flags & MAPSTATE_FA_REPLACE) == 0)
			return (EEXIST);
		if ((nv = malloc(MAX(vl, 1))) == NULL)
			return (ENOMEM);
		memcpy(nv, v, vl);
		free(old->v);
		old->v = nv;
		old->vl = vl;
		return (0);
	}
	if (fz->n >= d->mt_max_entries)
		return (ENOSPC);
	if ((n = calloc(1, sizeof(*n))) == NULL)
		return (ENOMEM);
	n->k = malloc(kl);
	n->v = malloc(MAX(vl, 1));
	if (n->k == NULL || n->v == NULL) {
		free(n->k);
		free(n->v);
		free(n);
		return (ENOMEM);
	}
	memcpy(n->k, k, kl);
	memcpy(n->v, v, vl);
	n->kl = kl;
	n->vl = vl;
	RB_INSERT(fz_tree, &fz->tree, n);
	fz->n++;
	return (0);
}

void
mapstate_frozen_abort(struct mapstate_frozen *fz)
{

	if (fz == NULL)
		return;
	fz_tree_free(fz);
	fz->tx->fz = NULL;
	free(fz);
}

/* Write the image into fd; records in key order. */
static int
fz_output(struct mapstate_frozen *fz, int fd, struct fz_seed *seed)
{
	struct fz_node *n;
	struct cdbw *w;
	uint8_t *rec;
	int error;

	if ((w = cdbw_open()) == NULL)
		return (ENOMEM);
	error = 0;
	RB_FOREACH(n, fz_tree, &fz->tree) {
		if ((rec = malloc(FR_KLEN + n->kl + n->vl)) == NULL) {
			error = ENOMEM;
			break;
		}
		le32enc(rec, (uint32_t)n->kl);
		memcpy(rec + FR_KLEN, n->k, n->kl);
		memcpy(rec + FR_KLEN + n->kl, n->v, n->vl);
		/* cdbw_put() copies both the key and the data. */
		if (cdbw_put(w, n->k, n->kl, rec, FR_KLEN + n->kl + n->vl) != 0)
			error = errno != 0 ? errno : ENOMEM;
		free(rec);
		if (error != 0)
			break;
	}
	if (error == 0) {
		fz_seed_ctx = seed;
		if (cdbw_output(w, fd, "mapstate", fz_seedgen) != 0)
			error = errno != 0 ? errno : EIO;
		fz_seed_ctx = NULL;
	}
	cdbw_close(w);
	return (error);
}

int
mapstate_frozen_commit(struct mapstate_frozen *fz)
{
	struct mapstate_txn *tx = fz->tx;
	struct mapstate *ms = tx->ms;
	struct ms_table *t = &ms->tables[fz->tid];
	struct ms_tdesc *d = &tx->t[fz->tid].d;
	uint8_t sha[MS_SHA256_LEN];
	struct fz_seed seed;
	struct stat st;
	void *img;
	uint64_t gen;
	int fd, error;

	memset(&st, 0, sizeof(st));
	if ((error = ms_dead(ms)) != 0)
		return (error);
	if (tx->failed != 0) {
		mapstate_frozen_abort(fz);
		return (ms_errno(tx->failed));
	}
	/* Generations never repeat in a store: seq counts them. */
	gen = d->seq + 1;
	memcpy(seed.key, ms->digest, sizeof(seed.key));
	seed.name = t->name;
	seed.gen = gen;
	seed.attempt = 0;
	img = MAP_FAILED;
	/*
	 * cdbw_output() write(2)s the image, so the anonymous object must grow
	 * on write: memfd_create(2) (SHM_ANON with SHM_GROW_ON_WRITE).
	 */
	fd = memfd_create("mapstate-frozen", MFD_CLOEXEC);
	if (fd < 0) {
		error = errno;
		goto out;
	}
	errno = 0;
	if ((error = fz_output(fz, fd, &seed)) != 0)
		goto out;
	if (fstat(fd, &st) != 0) {
		error = errno;
		goto out;
	}
	/* cdbw_output() does not check its writes for an empty table. */
	if (st.st_size < CDB_HEADER_SIZE) {
		error = EIO;
		goto out;
	}
	if ((uint64_t)st.st_size > t->def.mt_frozen_max_bytes) {
		ms_detail("table %s: image of %jd bytes exceeds "
		    "mt_frozen_max_bytes", t->name, (intmax_t)st.st_size);
		error = ENOSPC;
		goto out;
	}
	img = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_SHARED, fd, 0);
	if (img == MAP_FAILED) {
		error = errno;
		goto out;
	}
	ms_sha256(img, (size_t)st.st_size, sha);
	error = ms_txn_put_frozen(tx, fz->tid, img, (size_t)st.st_size, gen,
	    sha);
	if (error == 0) {
		d->seq = gen;
		d->count = fz->n;
	}
out:
	if (img != MAP_FAILED)
		(void)munmap(img, (size_t)st.st_size);
	if (fd >= 0)
		(void)close(fd);
	mapstate_frozen_abort(fz);
	return (error);
}

/* The image inside a frozen value, by its trailer. */
int
ms_frozen_image(const void *val, size_t vlen, const void **imgp,
    size_t *ilenp, uint64_t *genp)
{
	const uint8_t *tr;
	uint64_t ilen;

	if (val == NULL || vlen < FT_SIZE)
		return (EINTEGRITY);
	tr = (const uint8_t *)val + vlen - FT_SIZE;
	if (memcmp(tr + FT_OFF_MAGIC, FT_MAGIC, sizeof(FT_MAGIC)) != 0)
		return (EINTEGRITY);
	ilen = le64dec(tr + FT_OFF_LEN);
	if (ilen > vlen - FT_SIZE)
		return (EINTEGRITY);
	/* cdbr(3) loads its 16- and 32-bit index entries in place. */
	if (((uintptr_t)val & (sizeof(uint32_t) - 1)) != 0)
		return (EINTEGRITY);
	*imgp = val;
	*ilenp = (size_t)ilen;
	*genp = le64dec(tr + FT_OFF_GEN);
	return (0);
}

void
ms_view_frames_drop(struct mapstate_view *v)
{
	uint32_t i;

	if (v->frames == NULL)
		return;
	for (i = 0; i < v->ms->ntables; i++)
		if (v->frames[i].cdbr != NULL) {
			cdbr_close(v->frames[i].cdbr);
			v->frames[i].cdbr = NULL;
		}
}

/*
 * The view's reader of a frozen table's current image.  A reader is kept
 * per view and table, and made again only when the image or its
 * generation changes, which happens at a commit that replaces the table.
 */
static int
ms_frozen_reader(struct mapstate_view *v, uint32_t tid, struct cdbr **rp)
{
	struct ms_table *t = &v->ms->tables[tid];
	struct ms_vframe *f = &v->frames[tid];
	const void *img;
	MDB_val k, val;
	size_t ilen;
	uint64_t gen;
	int error, rc;

	k.mv_data = t->name;
	k.mv_size = strlen(t->name);
	if ((rc = mdb_get(v->txn, v->ms->frozendbi, &k, &val)) != 0)
		return (ms_errno(rc));
	if ((error = ms_frozen_image(val.mv_data, val.mv_size, &img, &ilen,
	    &gen)) != 0)
		return (error);
	if (f->cdbr == NULL || f->base != img || f->gen != gen) {
		if (f->cdbr != NULL) {
			cdbr_close(f->cdbr);
			f->cdbr = NULL;
		}
		errno = 0;
		f->cdbr = cdbr_open_mem(__DECONST(void *, img), ilen,
		    CDBR_DEFAULT, NULL, NULL);
		if (f->cdbr == NULL)
			return (errno == ENOMEM ? ENOMEM : EINTEGRITY);
		f->base = img;
		f->gen = gen;
	}
	*rp = f->cdbr;
	return (0);
}

/* Split a cdb record into its key and value. */
static int
ms_frozen_record(const void *rec, size_t rlen, const void **kp, size_t *klp,
    const void **valp, size_t *vlenp)
{
	const uint8_t *b = rec;
	uint32_t kl;

	if (rlen < FR_KLEN)
		return (EINTEGRITY);
	kl = le32dec(b);
	if (kl > rlen - FR_KLEN)
		return (EINTEGRITY);
	*kp = b + FR_KLEN;
	*klp = kl;
	*valp = b + FR_KLEN + kl;
	*vlenp = rlen - FR_KLEN - kl;
	return (0);
}

int
ms_frozen_lookup(struct mapstate_view *v, uint32_t tid, const void *key,
    size_t klen, const void **valp, size_t *vlenp)
{
	const struct mapstate_table *d = &v->ms->tables[tid].def;
	struct cdbr *r;
	const void *rec, *k;
	size_t rlen, kl;
	int error;

	if (klen < d->mt_key_min || klen > d->mt_key_max)
		return (EINVAL);
	if ((error = ms_frozen_reader(v, tid, &r)) != 0)
		return (error);
	if (cdbr_entries(r) == 0)
		return (ENOENT);
	if (cdbr_find(r, key, klen, &rec, &rlen) != 0)
		return (EINTEGRITY);
	if ((error = ms_frozen_record(rec, rlen, &k, &kl, valp, vlenp)) != 0)
		return (error);
	/* One record compare: any key hashes to some record. */
	if (kl != klen || memcmp(k, key, klen) != 0)
		return (ENOENT);
	return (0);
}

int
ms_frozen_iter(struct mapstate_view *v, uint32_t tid,
    int (*cb)(const void *, size_t, const void *, size_t, void *), void *arg)
{
	struct cdbr *r;
	const void *rec, *k, *val;
	size_t rlen, kl, vlen;
	uint32_t i, n;
	int error;

	error = ms_frozen_reader(v, tid, &r);
	if (error == ENOENT)
		return (0);
	if (error != 0)
		return (error);
	n = cdbr_entries(r);
	for (i = 0; i < n; i++) {
		if (cdbr_get(r, i, &rec, &rlen) != 0)
			return (EINTEGRITY);
		if ((error = ms_frozen_record(rec, rlen, &k, &kl, &val,
		    &vlen)) != 0)
			return (error);
		if ((error = cb(k, kl, val, vlen, arg)) != 0)
			return (error);
	}
	return (0);
}
