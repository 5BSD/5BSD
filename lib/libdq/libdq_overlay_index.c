/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * libdq's overlay: the index (confine-and-learning-mode.md 5.3.6).
 *
 * meta/index is an append-only log.  Each record is
 *
 *	u32 type, u32 len, u64 seq, u64 sum, len bytes of payload, zeros to
 *	the next 8-byte boundary
 *
 * with every integer little-endian, sum the FNV-1a hash of the first 16
 * bytes and the payload (a torn tail after a crash is found by it and cut
 * off at load), and the first record a header (magic "DQOVIDX", version 1).
 * Strings are a u32 length and the bytes.  Records reach the file through
 * one appender thread with group commit (R6-2): a writer queues its record
 * and waits for its own durability flag; the appender writes every queued
 * record with one write(2), makes one fsync(2), then marks them.  No
 * writer holds a lock across an fsync.
 *
 * The map (whiteouts, copy-ups, redirects) is rebuilt at load by replaying
 * the log; an intent with neither commit nor abort is left for
 * dq_overlay_reconcile(), which decides it from upper (each case has
 * exactly two states, since the actor's *at calls are atomic per name).
 */

#include <sys/param.h>
#include <sys/endian.h>
#include <sys/stat.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "libdq.h"
#include "libdq_overlay_impl.h"

#define	OVL_INDEX_NAME		"index"
#define	OVL_INDEX_MAGIC		"DQOVIDX"	/* 8 bytes with the NUL */
#define	OVL_INDEX_VERSION	1
#define	OVL_RECHDR		24

/*
 * The map: view path -> entry, chained.  Grown by doubling when the load
 * passes one entry per bucket, so lookups stay constant on average.
 */
static uint32_t
ovl_hash(const char *s)
{
	uint32_t h;

	h = 2166136261u;
	while (*s != '\0')
		h = (h ^ (unsigned char)*s++) * 16777619u;
	return (h);
}

static int
ovl_map_grow(struct ovl_map *m)
{
	struct ovl_entry **tab, *e, *n;
	size_t i, size;

	size = m->m_size == 0 ? 64 : m->m_size * 2;
	tab = calloc(size, sizeof(*tab));
	if (tab == NULL)
		return (ENOMEM);
	for (i = 0; i < m->m_size; i++) {
		for (e = m->m_tab[i]; e != NULL; e = n) {
			n = e->e_next;
			e->e_next = tab[e->e_hash & (size - 1)];
			tab[e->e_hash & (size - 1)] = e;
		}
	}
	free(m->m_tab);
	m->m_tab = tab;
	m->m_size = size;
	return (0);
}

struct ovl_entry *
ovl_map_get(struct ovl_map *m, const char *path)
{
	struct ovl_entry *e;
	uint32_t h;

	if (m->m_size == 0)
		return (NULL);
	h = ovl_hash(path);
	for (e = m->m_tab[h & (m->m_size - 1)]; e != NULL; e = e->e_next)
		if (e->e_hash == h && strcmp(e->e_path, path) == 0)
			return (e);
	return (NULL);
}

struct ovl_entry *
ovl_map_add(struct ovl_map *m, const char *path)
{
	struct ovl_entry *e;

	if ((e = ovl_map_get(m, path)) != NULL)
		return (e);
	if (m->m_count >= m->m_size && ovl_map_grow(m) != 0)
		return (NULL);
	e = calloc(1, sizeof(*e));
	if (e == NULL || (e->e_path = strdup(path)) == NULL) {
		free(e);
		return (NULL);
	}
	e->e_hash = ovl_hash(path);
	e->e_next = m->m_tab[e->e_hash & (m->m_size - 1)];
	m->m_tab[e->e_hash & (m->m_size - 1)] = e;
	m->m_count++;
	return (e);
}

static void
ovl_entry_free(struct ovl_entry *e)
{

	free(e->e_path);
	free(e->e_origin);
	free(e);
}

void
ovl_map_del(struct ovl_map *m, const char *path)
{
	struct ovl_entry **ep, *e;
	uint32_t h;

	if (m->m_size == 0)
		return;
	h = ovl_hash(path);
	for (ep = &m->m_tab[h & (m->m_size - 1)]; (e = *ep) != NULL;
	    ep = &e->e_next) {
		if (e->e_hash == h && strcmp(e->e_path, path) == 0) {
			*ep = e->e_next;
			m->m_count--;
			ovl_entry_free(e);
			return;
		}
	}
}

/* Drop an entry that no longer says anything. */
void
ovl_map_gc(struct ovl_map *m, const char *path)
{
	struct ovl_entry *e;

	e = ovl_map_get(m, path);
	if (e != NULL && e->e_flags == 0 && e->e_pending == 0)
		ovl_map_del(m, path);
}

/* path at or under dir, at a component boundary ("/" holds everything). */
bool
ovl_path_under(const char *path, const char *dir)
{
	size_t len;

	len = strlen(dir);
	if (len == 1 && dir[0] == '/')
		return (true);
	return (strncmp(path, dir, len) == 0 &&
	    (path[len] == '\0' || path[len] == '/'));
}

/* Every entry strictly under dir, removed (its subtree is gone). */
void
ovl_map_drop_under(struct ovl_map *m, const char *dir)
{
	struct ovl_entry **ep, *e;
	size_t i;

	for (i = 0; i < m->m_size; i++) {
		for (ep = &m->m_tab[i]; (e = *ep) != NULL;) {
			if (strcmp(e->e_path, dir) != 0 &&
			    ovl_path_under(e->e_path, dir) &&
			    e->e_pending == 0) {
				*ep = e->e_next;
				m->m_count--;
				ovl_entry_free(e);
			} else
				ep = &e->e_next;
		}
	}
}

/*
 * Every entry strictly under from moves under to (a directory renamed).
 * The moved entries are collected first, so a target under the source
 * is never visited twice.
 */
int
ovl_map_rekey(struct ovl_map *m, const char *from, const char *to)
{
	struct ovl_entry **ep, *e, *moved, *n;
	size_t flen, i;
	char *np;

	flen = strlen(from);
	moved = NULL;
	for (i = 0; i < m->m_size; i++) {
		for (ep = &m->m_tab[i]; (e = *ep) != NULL;) {
			if (strcmp(e->e_path, from) != 0 &&
			    ovl_path_under(e->e_path, from)) {
				*ep = e->e_next;
				m->m_count--;
				e->e_next = moved;
				moved = e;
			} else
				ep = &e->e_next;
		}
	}
	for (e = moved; e != NULL; e = n) {
		n = e->e_next;
		if (asprintf(&np, "%s%s", strcmp(to, "/") == 0 ? "" : to,
		    e->e_path + (flen == 1 ? 0 : flen)) < 0) {
			ovl_entry_free(e);
			continue;
		}
		free(e->e_path);
		e->e_path = np;
		e->e_hash = ovl_hash(np);
		if (m->m_count >= m->m_size && ovl_map_grow(m) != 0) {
			ovl_entry_free(e);
			continue;
		}
		/* A stale entry at the new name is replaced. */
		ovl_map_del(m, np);
		e->e_next = m->m_tab[e->e_hash & (m->m_size - 1)];
		m->m_tab[e->e_hash & (m->m_size - 1)] = e;
		m->m_count++;
	}
	return (0);
}

void
ovl_map_free(struct ovl_map *m)
{
	struct ovl_entry *e, *n;
	size_t i;

	for (i = 0; i < m->m_size; i++)
		for (e = m->m_tab[i]; e != NULL; e = n) {
			n = e->e_next;
			ovl_entry_free(e);
		}
	free(m->m_tab);
	m->m_tab = NULL;
	m->m_size = m->m_count = 0;
}

void
ovl_base_from_stat(struct ovl_base *b, const struct stat *st)
{

	memset(b, 0, sizeof(*b));
	b->b_dev = (uint64_t)st->st_dev;
	b->b_ino = (uint64_t)st->st_ino;
	b->b_gen = st->st_gen;
	b->b_size = (uint64_t)st->st_size;
	b->b_mtime_sec = st->st_mtim.tv_sec;
	b->b_mtime_nsec = (int32_t)st->st_mtim.tv_nsec;
	b->b_ctime_sec = st->st_ctim.tv_sec;
	b->b_ctime_nsec = (int32_t)st->st_ctim.tv_nsec;
	b->b_mode = st->st_mode;
	b->b_uid = st->st_uid;
	b->b_gid = st->st_gid;
	b->b_flags = st->st_flags;
	b->b_atime_sec = st->st_atim.tv_sec;
	b->b_atime_nsec = (int32_t)st->st_atim.tv_nsec;
}

/*
 * Encoding.
 */
struct ovl_buf {
	unsigned char	*b_p;
	size_t		 b_len, b_cap;
	bool		 b_fail;
};

static void
ovl_put(struct ovl_buf *b, const void *p, size_t len)
{
	unsigned char *n;
	size_t cap;

	if (b->b_fail)
		return;
	if (b->b_len + len > b->b_cap) {
		cap = MAX(b->b_cap * 2, b->b_len + len + 64);
		if ((n = realloc(b->b_p, cap)) == NULL) {
			b->b_fail = true;
			return;
		}
		b->b_p = n;
		b->b_cap = cap;
	}
	memcpy(b->b_p + b->b_len, p, len);
	b->b_len += len;
}

static void
ovl_put32(struct ovl_buf *b, uint32_t v)
{
	unsigned char x[4];

	le32enc(x, v);
	ovl_put(b, x, sizeof(x));
}

static void
ovl_put64(struct ovl_buf *b, uint64_t v)
{
	unsigned char x[8];

	le64enc(x, v);
	ovl_put(b, x, sizeof(x));
}

static void
ovl_putstr(struct ovl_buf *b, const char *s)
{
	size_t len;

	len = s == NULL ? 0 : strlen(s);
	ovl_put32(b, (uint32_t)len);
	if (len > 0)
		ovl_put(b, s, len);
}

static void
ovl_putbase(struct ovl_buf *b, const struct ovl_base *x)
{

	ovl_put64(b, x->b_dev);
	ovl_put64(b, x->b_ino);
	ovl_put64(b, x->b_gen);
	ovl_put64(b, x->b_size);
	ovl_put64(b, (uint64_t)x->b_mtime_sec);
	ovl_put64(b, (uint64_t)x->b_ctime_sec);
	ovl_put32(b, (uint32_t)x->b_mtime_nsec);
	ovl_put32(b, (uint32_t)x->b_ctime_nsec);
	ovl_put32(b, x->b_mode);
	ovl_put32(b, x->b_uid);
	ovl_put32(b, x->b_gid);
	ovl_put32(b, x->b_flags);
	ovl_put32(b, x->b_hashed);
	ovl_put32(b, (uint32_t)x->b_atime_nsec);
	ovl_put64(b, (uint64_t)x->b_atime_sec);
	ovl_put(b, x->b_sha256, sizeof(x->b_sha256));
}

struct ovl_rd {
	const unsigned char *r_p;
	size_t		 r_len, r_off;
	bool		 r_fail;
};

static uint32_t
ovl_get32(struct ovl_rd *r)
{
	uint32_t v;

	if (r->r_fail || r->r_len - r->r_off < 4) {
		r->r_fail = true;
		return (0);
	}
	v = le32dec(r->r_p + r->r_off);
	r->r_off += 4;
	return (v);
}

static uint64_t
ovl_get64(struct ovl_rd *r)
{
	uint64_t v;

	if (r->r_fail || r->r_len - r->r_off < 8) {
		r->r_fail = true;
		return (0);
	}
	v = le64dec(r->r_p + r->r_off);
	r->r_off += 8;
	return (v);
}

static char *
ovl_getstr(struct ovl_rd *r)
{
	uint32_t len;
	char *s;

	len = ovl_get32(r);
	if (r->r_fail || r->r_len - r->r_off < len || len >= PATH_MAX) {
		r->r_fail = true;
		return (NULL);
	}
	if (len == 0)
		return (NULL);
	if ((s = malloc(len + 1)) == NULL) {
		r->r_fail = true;
		return (NULL);
	}
	memcpy(s, r->r_p + r->r_off, len);
	s[len] = '\0';
	r->r_off += len;
	return (s);
}

static void
ovl_getbase(struct ovl_rd *r, struct ovl_base *x)
{

	x->b_dev = ovl_get64(r);
	x->b_ino = ovl_get64(r);
	x->b_gen = ovl_get64(r);
	x->b_size = ovl_get64(r);
	x->b_mtime_sec = (int64_t)ovl_get64(r);
	x->b_ctime_sec = (int64_t)ovl_get64(r);
	x->b_mtime_nsec = (int32_t)ovl_get32(r);
	x->b_ctime_nsec = (int32_t)ovl_get32(r);
	x->b_mode = ovl_get32(r);
	x->b_uid = ovl_get32(r);
	x->b_gid = ovl_get32(r);
	x->b_flags = ovl_get32(r);
	x->b_hashed = ovl_get32(r);
	x->b_atime_nsec = (int32_t)ovl_get32(r);
	x->b_atime_sec = (int64_t)ovl_get64(r);
	if (r->r_fail || r->r_len - r->r_off < sizeof(x->b_sha256)) {
		r->r_fail = true;
		return;
	}
	memcpy(x->b_sha256, r->r_p + r->r_off, sizeof(x->b_sha256));
	r->r_off += sizeof(x->b_sha256);
}

static uint64_t
ovl_sum(const unsigned char *hdr, const unsigned char *p, size_t len)
{
	uint64_t h;
	size_t i;

	h = 14695981039346656037ull;
	for (i = 0; i < 16; i++)
		h = (h ^ hdr[i]) * 1099511628211ull;
	for (i = 0; i < len; i++)
		h = (h ^ p[i]) * 1099511628211ull;
	return (h);
}

/* One framed record into buf (the header's sum over its first 16 bytes). */
static void
ovl_frame(struct ovl_buf *b, uint32_t type, uint64_t seq,
    const unsigned char *payload, size_t len)
{
	unsigned char hdr[OVL_RECHDR];
	static const unsigned char zero[8];

	le32enc(hdr, type);
	le32enc(hdr + 4, (uint32_t)len);
	le64enc(hdr + 8, seq);
	le64enc(hdr + 16, ovl_sum(hdr, payload, len));
	ovl_put(b, hdr, sizeof(hdr));
	if (len > 0)
		ovl_put(b, payload, len);
	if ((len & 7) != 0)
		ovl_put(b, zero, 8 - (len & 7));
}

/*
 * The appender (R6-2): one thread writes every queued record with one
 * write(2) and one fsync(2), then marks them durable.  A failed write or
 * fsync fails the whole batch: each writer gets the errno, and the file
 * is cut back to where the batch began so no partial batch stays.
 */
static void *
ovl_appender(void *arg)
{
	struct dq_overlay *o = arg;
	STAILQ_HEAD(, ovl_rec) batch;
	struct ovl_buf b;
	struct ovl_rec *r;
	off_t at;
	ssize_t n;
	int error;

	pthread_mutex_lock(&o->o_appmtx);
	for (;;) {
		while (STAILQ_EMPTY(&o->o_appq) && !o->o_appstop)
			pthread_cond_wait(&o->o_appcv, &o->o_appmtx);
		if (STAILQ_EMPTY(&o->o_appq))
			break;
		STAILQ_INIT(&batch);
		STAILQ_CONCAT(&batch, &o->o_appq);
		pthread_mutex_unlock(&o->o_appmtx);

		memset(&b, 0, sizeof(b));
		STAILQ_FOREACH(r, &batch, r_link)
			ovl_frame(&b, r->r_type, r->r_seq, r->r_payload,
			    r->r_len);
		error = b.b_fail ? ENOMEM : 0;
		at = error == 0 ? lseek(o->o_indexfd, 0, SEEK_END) : -1;
		if (error == 0 && at < 0)
			error = errno;
		if (error == 0) {
			n = pwrite(o->o_indexfd, b.b_p, b.b_len, at);
			if (n < 0)
				error = errno;
			else if ((size_t)n != b.b_len)
				error = EIO;
			else if (fsync(o->o_indexfd) != 0)
				error = errno;
			if (error != 0)
				(void)ftruncate(o->o_indexfd, at);
		}
		free(b.b_p);

		pthread_mutex_lock(&o->o_appmtx);
		STAILQ_FOREACH(r, &batch, r_link) {
			r->r_error = error;
			atomic_store_explicit(&r->r_done, true,
			    memory_order_release);
		}
		pthread_cond_broadcast(&o->o_donecv);
	}
	pthread_mutex_unlock(&o->o_appmtx);
	return (NULL);
}

/*
 * Queue a record and wait until it is durable; *seqp (may be NULL) gets
 * its sequence.  The sequence is assigned under the queue's mutex, so the
 * file holds records in sequence order.
 */
int
ovl_index_append(struct dq_overlay *o, uint32_t type, const void *payload,
    size_t len, uint64_t *seqp)
{
	struct ovl_rec r;
	int error;

	memset(&r, 0, sizeof(r));
	r.r_type = type;
	r.r_len = (uint32_t)len;
	r.r_payload = __DECONST(unsigned char *, payload);
	atomic_init(&r.r_done, false);
	pthread_mutex_lock(&o->o_appmtx);
	if (!o->o_apprun) {
		pthread_mutex_unlock(&o->o_appmtx);
		return (ENXIO);
	}
	r.r_seq = o->o_nextseq++;
	STAILQ_INSERT_TAIL(&o->o_appq, &r, r_link);
	pthread_cond_signal(&o->o_appcv);
	while (!atomic_load_explicit(&r.r_done, memory_order_acquire))
		pthread_cond_wait(&o->o_donecv, &o->o_appmtx);
	error = r.r_error;
	pthread_mutex_unlock(&o->o_appmtx);
	if (error == 0 && seqp != NULL)
		*seqp = r.r_seq;
	return (error);
}

/*
 * Records.
 */
static int
ovl_append_buf(struct dq_overlay *o, uint32_t type, struct ovl_buf *b,
    uint64_t *seqp)
{
	int error;

	error = b->b_fail ? ENOMEM : ovl_index_append(o, type, b->b_p,
	    b->b_len, seqp);
	free(b->b_p);
	return (error);
}

int
ovl_rec_intent(struct dq_overlay *o, struct ovl_intent *in)
{
	struct ovl_buf b;
	int i;

	memset(&b, 0, sizeof(b));
	if (in->i_type == OVL_R_COPYUP_INTENT) {
		ovl_put32(&b, in->i_kind);
		ovl_putstr(&b, in->i_path);
		ovl_putbase(&b, &in->i_base);
		ovl_putstr(&b, in->i_ctmp);
		ovl_put64(&b, in->i_udev);
		ovl_put64(&b, in->i_uino);
		ovl_put32(&b, in->i_pflags);
	} else {
		ovl_put32(&b, in->i_op);
		ovl_put32(&b, in->i_flags);
		ovl_putstr(&b, in->i_path);
		ovl_putstr(&b, in->i_path2);
		ovl_putstr(&b, in->i_origin);
		ovl_putbase(&b, &in->i_base);
		ovl_putbase(&b, &in->i_base2);
		ovl_put64(&b, in->i_udev);
		ovl_put64(&b, in->i_uino);
		for (i = 0; i < 2; i++) {
			ovl_put32(&b, in->i_phkind[i]);
			ovl_putstr(&b, in->i_ph[i]);
			ovl_putstr(&b, in->i_phtmp[i]);
			ovl_put64(&b, in->i_phdev[i]);
			ovl_put64(&b, in->i_phino[i]);
		}
		ovl_putstr(&b, in->i_fill);
	}
	return (ovl_append_buf(o, in->i_type, &b, &in->i_seq));
}

int
ovl_rec_mut_commit(struct dq_overlay *o, const struct ovl_intent *in)
{
	struct ovl_buf b;

	memset(&b, 0, sizeof(b));
	ovl_put64(&b, in->i_seq);
	if (in->i_op == OVL_OP_REDIRECT) {
		/* DIR_REDIRECT is the redirect's commit (5.3.4 step 4). */
		ovl_putstr(&b, in->i_path2);
		ovl_putstr(&b, in->i_origin);
		ovl_putbase(&b, &in->i_base);
		return (ovl_append_buf(o, OVL_R_DIR_REDIRECT, &b, NULL));
	}
	return (ovl_append_buf(o, OVL_R_MUT_COMMIT, &b, NULL));
}

/*
 * A RENAME_FILL's copy is complete in the temporaries: its name and
 * identity, and the source's base as the copy found it with the copy's
 * hash (review 1, M1: the commit and its replay use this base, not the
 * intent's verdict-time one), durable before it is placed (5.3.4, M2).
 */
int
ovl_rec_fill(struct dq_overlay *o, const struct ovl_intent *in)
{
	struct ovl_buf b;

	memset(&b, 0, sizeof(b));
	ovl_put64(&b, in->i_seq);
	ovl_putstr(&b, in->i_ctmp);
	ovl_put64(&b, in->i_fdev);
	ovl_put64(&b, in->i_fino);
	ovl_putbase(&b, &in->i_base);
	return (ovl_append_buf(o, OVL_R_FILL, &b, NULL));
}

int
ovl_rec_abort(struct dq_overlay *o, const struct ovl_intent *in)
{
	struct ovl_buf b;

	memset(&b, 0, sizeof(b));
	ovl_put64(&b, in->i_seq);
	return (ovl_append_buf(o, in->i_type == OVL_R_COPYUP_INTENT ?
	    OVL_R_COPYUP_ABORT : OVL_R_MUT_ABORT, &b, NULL));
}

int
ovl_rec_copyup_commit(struct dq_overlay *o, const struct ovl_intent *in,
    const struct stat *ust)
{
	struct ovl_buf b;

	memset(&b, 0, sizeof(b));
	ovl_put64(&b, in->i_seq);
	ovl_put64(&b, (uint64_t)ust->st_dev);
	ovl_put64(&b, (uint64_t)ust->st_ino);
	ovl_put32(&b, in->i_base.b_hashed);
	ovl_put32(&b, 0);
	ovl_put(&b, in->i_base.b_sha256, sizeof(in->i_base.b_sha256));
	return (ovl_append_buf(o, OVL_R_COPYUP_COMMIT, &b, NULL));
}

int
ovl_rec_notice(struct dq_overlay *o, uint32_t code, const char *path)
{
	struct ovl_notice *n;
	struct ovl_buf b;
	int error;

	memset(&b, 0, sizeof(b));
	ovl_put32(&b, code);
	ovl_putstr(&b, path);
	error = ovl_append_buf(o, OVL_R_NOTICE, &b, NULL);
	if (error != 0)
		return (error);
	if ((n = calloc(1, sizeof(*n))) == NULL ||
	    (n->n_path = strdup(path)) == NULL) {
		free(n);
		return (ENOMEM);
	}
	n->n_code = code;
	pthread_rwlock_wrlock(&o->o_idxlock);
	STAILQ_INSERT_TAIL(&o->o_notices, n, n_link);
	pthread_rwlock_unlock(&o->o_idxlock);
	return (0);
}

void
ovl_intent_free(struct ovl_intent *in)
{

	if (in == NULL)
		return;
	free(in->i_path);
	free(in->i_path2);
	free(in->i_origin);
	free(in->i_ph[0]);
	free(in->i_ph[1]);
	free(in->i_phtmp[0]);
	free(in->i_phtmp[1]);
	free(in->i_fill);
	free(in->i_ctmp);
	free(in);
}

/*
 * What a committed mutation says of the view (5.3.4 step 6), the same at
 * load (replay) and live; the caller holds o_idxlock for writing.
 */
static void
ovl_whiteout(struct dq_overlay *o, const char *path,
    const struct ovl_base *base, uint32_t extra)
{
	struct ovl_entry *e;

	if ((e = ovl_map_add(&o->o_map, path)) == NULL)
		return;
	if ((e->e_flags & OVL_E_WHITEOUT) == 0) {
		e->e_wbase = (e->e_flags & OVL_E_COPYUP) != 0 ? e->e_cbase :
		    *base;
		e->e_flags |= OVL_E_WHITEOUT | extra;
	}
	e->e_flags &= ~OVL_E_COPYUP;
}

/* A redirected directory removed: its origin is deleted for accept. */
static void
ovl_gone(struct dq_overlay *o, const struct ovl_entry *e)
{
	struct ovl_notice *n;

	if ((e->e_flags & OVL_E_REDIRECT) == 0 || e->e_origin == NULL)
		return;
	if ((n = calloc(1, sizeof(*n))) == NULL ||
	    (n->n_path = strdup(e->e_origin)) == NULL) {
		free(n);
		return;
	}
	n->n_base = e->e_obase;
	STAILQ_INSERT_TAIL(&o->o_gone, n, n_link);
}

/* The target of a rename or link replaced: what was there is gone. */
static void
ovl_replace_target(struct dq_overlay *o, const struct ovl_intent *in)
{
	struct ovl_entry *e;

	e = ovl_map_get(&o->o_map, in->i_path2);
	if (e != NULL && (e->e_flags & OVL_E_REDIRECT) != 0) {
		ovl_gone(o, e);
		e->e_flags &= ~OVL_E_REDIRECT;
		free(e->e_origin);
		e->e_origin = NULL;
	}
	if ((in->i_flags & OVL_I_LOWER2) != 0)
		ovl_whiteout(o, in->i_path2, &in->i_base2, 0);
	else if (e != NULL)
		e->e_flags &= ~OVL_E_COPYUP;
	ovl_map_drop_under(&o->o_map, in->i_path2);
	ovl_map_gc(&o->o_map, in->i_path2);
}

void
ovl_apply_commit(struct dq_overlay *o, const struct ovl_intent *in)
{
	struct ovl_entry *e, *src;
	struct ovl_base obase;
	char *origin;

	if (in->i_type == OVL_R_COPYUP_INTENT) {
		if ((e = ovl_map_add(&o->o_map, in->i_path)) != NULL) {
			e->e_cbase = in->i_base;
			e->e_flags |= OVL_E_COPYUP;
		}
		return;
	}
	switch (in->i_op) {
	case DQ_ROP_UNLINK:
	case DQ_ROP_RMDIR:
		if ((e = ovl_map_get(&o->o_map, in->i_path)) != NULL &&
		    (e->e_flags & OVL_E_REDIRECT) != 0) {
			ovl_gone(o, e);
			e->e_flags &= ~OVL_E_REDIRECT;
			free(e->e_origin);
			e->e_origin = NULL;
		}
		if ((in->i_flags & OVL_I_LOWER) != 0)
			ovl_whiteout(o, in->i_path, &in->i_base, 0);
		else if (e != NULL)
			e->e_flags &= ~OVL_E_COPYUP;
		ovl_map_drop_under(&o->o_map, in->i_path);
		ovl_map_gc(&o->o_map, in->i_path);
		break;
	case DQ_ROP_RENAME:
	case OVL_OP_RENAME_FILL:
		/* A fill's commit is a file rename's (5.3.4, M2). */
		ovl_replace_target(o, in);
		if ((in->i_flags & OVL_I_DIR) != 0)
			ovl_map_rekey(&o->o_map, in->i_path, in->i_path2);
		src = ovl_map_get(&o->o_map, in->i_path);
		if ((in->i_flags & OVL_I_LOWER) != 0)
			ovl_whiteout(o, in->i_path, &in->i_base, 0);
		else if (src != NULL)
			src->e_flags &= ~OVL_E_COPYUP;
		ovl_map_gc(&o->o_map, in->i_path);
		break;
	case OVL_OP_REDIRECT:
		ovl_replace_target(o, in);
		ovl_map_rekey(&o->o_map, in->i_path, in->i_path2);
		/*
		 * The source's own entry: a directory redirected before keeps
		 * its first origin and whiteout state; otherwise its lower
		 * name is the origin, whited out by the redirect.
		 */
		src = ovl_map_get(&o->o_map, in->i_path);
		origin = NULL;
		obase = in->i_base;
		if (src != NULL && (src->e_flags & OVL_E_REDIRECT) != 0) {
			origin = src->e_origin;
			obase = src->e_obase;
			src->e_origin = NULL;
			src->e_flags &= ~OVL_E_REDIRECT;
		} else {
			origin = in->i_origin != NULL ? strdup(in->i_origin) :
			    NULL;
			ovl_whiteout(o, in->i_path, &in->i_base,
			    OVL_E_BYREDIRECT);
			src = ovl_map_get(&o->o_map, in->i_path);
		}
		if ((e = ovl_map_add(&o->o_map, in->i_path2)) != NULL) {
			free(e->e_origin);
			e->e_origin = origin;
			e->e_obase = obase;
			e->e_flags |= OVL_E_REDIRECT;
			if (src != NULL && (src->e_flags & OVL_E_COPYUP) != 0) {
				/* The directory's metadata base moves too. */
				e->e_cbase = src->e_cbase;
				e->e_flags |= OVL_E_COPYUP;
			}
		} else
			free(origin);
		if (src != NULL)
			src->e_flags &= ~OVL_E_COPYUP;
		ovl_map_gc(&o->o_map, in->i_path);
		break;
	default:
		/* mkdir, mknod, mkfifo, symlink, link: upper says it all. */
		break;
	}
}

/*
 * Load: read the log, cut a torn tail, replay.
 */
static struct ovl_intent *
ovl_intent_find(struct dq_overlay *o, uint64_t seq)
{
	struct ovl_intent *in;

	LIST_FOREACH(in, &o->o_intents, i_link)
		if (in->i_seq == seq)
			return (in);
	return (NULL);
}

static int
ovl_replay(struct dq_overlay *o, uint32_t type, uint64_t seq,
    const unsigned char *p, size_t len)
{
	struct ovl_notice *n;
	struct ovl_intent *in;
	struct ovl_rd r;
	uint64_t iseq;
	int i;

	memset(&r, 0, sizeof(r));
	r.r_p = p;
	r.r_len = len;
	switch (type) {
	case OVL_R_COPYUP_INTENT:
	case OVL_R_MUT_INTENT:
		if ((in = calloc(1, sizeof(*in))) == NULL)
			return (ENOMEM);
		in->i_seq = seq;
		in->i_type = type;
		if (type == OVL_R_COPYUP_INTENT) {
			in->i_kind = ovl_get32(&r);
			in->i_path = ovl_getstr(&r);
			ovl_getbase(&r, &in->i_base);
			in->i_ctmp = ovl_getstr(&r);
			in->i_udev = ovl_get64(&r);
			in->i_uino = ovl_get64(&r);
			in->i_pflags = ovl_get32(&r);
		} else {
			in->i_op = ovl_get32(&r);
			in->i_flags = ovl_get32(&r);
			in->i_path = ovl_getstr(&r);
			in->i_path2 = ovl_getstr(&r);
			in->i_origin = ovl_getstr(&r);
			ovl_getbase(&r, &in->i_base);
			ovl_getbase(&r, &in->i_base2);
			in->i_udev = ovl_get64(&r);
			in->i_uino = ovl_get64(&r);
			for (i = 0; i < 2; i++) {
				in->i_phkind[i] = ovl_get32(&r);
				in->i_ph[i] = ovl_getstr(&r);
				in->i_phtmp[i] = ovl_getstr(&r);
				in->i_phdev[i] = ovl_get64(&r);
				in->i_phino[i] = ovl_get64(&r);
			}
			in->i_fill = ovl_getstr(&r);
		}
		if (r.r_fail || in->i_path == NULL) {
			ovl_intent_free(in);
			return (EINTEGRITY);
		}
		LIST_INSERT_HEAD(&o->o_intents, in, i_link);
		return (0);
	case OVL_R_COPYUP_COMMIT:
	case OVL_R_MUT_COMMIT:
	case OVL_R_DIR_REDIRECT:
	case OVL_R_COPYUP_ABORT:
	case OVL_R_MUT_ABORT:
		iseq = ovl_get64(&r);
		if (r.r_fail || (in = ovl_intent_find(o, iseq)) == NULL)
			return (EINTEGRITY);
		LIST_REMOVE(in, i_link);
		if (type == OVL_R_COPYUP_COMMIT) {
			(void)ovl_get64(&r);
			(void)ovl_get64(&r);
			in->i_base.b_hashed = ovl_get32(&r);
			(void)ovl_get32(&r);
			if (r.r_fail || len - r.r_off <
			    sizeof(in->i_base.b_sha256)) {
				ovl_intent_free(in);
				return (EINTEGRITY);
			}
			memcpy(in->i_base.b_sha256, p + r.r_off,
			    sizeof(in->i_base.b_sha256));
		}
		if (type != OVL_R_COPYUP_ABORT && type != OVL_R_MUT_ABORT)
			ovl_apply_commit(o, in);
		ovl_intent_free(in);
		return (0);
	case OVL_R_FILL:
		iseq = ovl_get64(&r);
		if (r.r_fail || (in = ovl_intent_find(o, iseq)) == NULL ||
		    in->i_op != OVL_OP_RENAME_FILL)
			return (EINTEGRITY);
		free(in->i_ctmp);
		in->i_ctmp = ovl_getstr(&r);
		in->i_fdev = ovl_get64(&r);
		in->i_fino = ovl_get64(&r);
		ovl_getbase(&r, &in->i_base);	/* the copy's (M1) */
		if (r.r_fail || in->i_ctmp == NULL)
			return (EINTEGRITY);
		in->i_filled = true;
		return (0);
	case OVL_R_NOTICE:
		if ((n = calloc(1, sizeof(*n))) == NULL)
			return (ENOMEM);
		n->n_code = ovl_get32(&r);
		n->n_path = ovl_getstr(&r);
		if (r.r_fail || n->n_path == NULL) {
			free(n->n_path);
			free(n);
			return (EINTEGRITY);
		}
		STAILQ_INSERT_TAIL(&o->o_notices, n, n_link);
		return (0);
	case OVL_R_SEAL:
		return (0);
	default:
		return (EINTEGRITY);
	}
}

static int
ovl_index_load(struct dq_overlay *o)
{
	struct stat st;
	unsigned char *buf, hdr[OVL_RECHDR];
	uint64_t seq, sum;
	uint32_t type, len;
	size_t off, rlen;
	ssize_t n;
	int error;

	if (fstat(o->o_indexfd, &st) != 0)
		return (errno);
	if (st.st_size == 0)
		return (0);
	if ((buf = malloc((size_t)st.st_size)) == NULL)
		return (ENOMEM);
	n = pread(o->o_indexfd, buf, (size_t)st.st_size, 0);
	if (n != st.st_size) {
		error = n < 0 ? errno : EIO;
		free(buf);
		return (error);
	}
	error = 0;
	off = 0;
	while (off + OVL_RECHDR <= (size_t)n) {
		memcpy(hdr, buf + off, OVL_RECHDR);
		type = le32dec(hdr);
		len = le32dec(hdr + 4);
		seq = le64dec(hdr + 8);
		sum = le64dec(hdr + 16);
		rlen = OVL_RECHDR + roundup2((size_t)len, 8);
		if (len > (size_t)n || off + rlen > (size_t)n ||
		    ovl_sum(hdr, buf + off + OVL_RECHDR, len) != sum)
			break;		/* a torn tail */
		if (off == 0) {
			if (type != OVL_R_HEADER || len < 12 ||
			    memcmp(buf + off + OVL_RECHDR, OVL_INDEX_MAGIC,
			    8) != 0 || le32dec(buf + off + OVL_RECHDR + 8) !=
			    OVL_INDEX_VERSION) {
				error = EFTYPE;
				break;
			}
		} else if ((error = ovl_replay(o, type, seq,
		    buf + off + OVL_RECHDR, len)) != 0)
			break;
		if (seq >= o->o_nextseq)
			o->o_nextseq = seq + 1;
		off += rlen;
	}
	free(buf);
	if (error != 0)
		return (error);
	/* Cut whatever followed the last whole record (a torn batch). */
	if (off < (size_t)st.st_size && (ftruncate(o->o_indexfd, (off_t)off) != 0
	    || fsync(o->o_indexfd) != 0))
		return (errno);
	return (0);
}

int
ovl_index_open(struct dq_overlay *o)
{
	struct ovl_buf b;
	struct stat st;
	int error;

	o->o_indexfd = openat(o->o_metafd, OVL_INDEX_NAME,
	    O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_RESOLVE_BENEATH,
	    0600);
	if (o->o_indexfd < 0)
		return (errno);
	o->o_nextseq = 1;
	error = ovl_index_load(o);
	if (error != 0)
		return (error);
	if (fstat(o->o_indexfd, &st) != 0)
		return (errno);
	if (st.st_size == 0) {
		/* A new index: its header, durable with its directory. */
		memset(&b, 0, sizeof(b));
		ovl_put(&b, OVL_INDEX_MAGIC, 8);
		ovl_put32(&b, OVL_INDEX_VERSION);
		ovl_put32(&b, 0);
		{
			struct ovl_buf f;

			memset(&f, 0, sizeof(f));
			if (!b.b_fail)
				ovl_frame(&f, OVL_R_HEADER, 0, b.b_p, b.b_len);
			free(b.b_p);
			if (f.b_fail) {
				free(f.b_p);
				return (ENOMEM);
			}
			if (pwrite(o->o_indexfd, f.b_p, f.b_len, 0) !=
			    (ssize_t)f.b_len || fsync(o->o_indexfd) != 0 ||
			    fsync(o->o_metafd) != 0) {
				error = errno != 0 ? errno : EIO;
				free(f.b_p);
				return (error);
			}
			free(f.b_p);
		}
	}
	pthread_mutex_lock(&o->o_appmtx);
	o->o_apprun = true;
	o->o_appstop = false;
	pthread_mutex_unlock(&o->o_appmtx);
	error = pthread_create(&o->o_appthr, NULL, ovl_appender, o);
	if (error != 0) {
		pthread_mutex_lock(&o->o_appmtx);
		o->o_apprun = false;
		pthread_mutex_unlock(&o->o_appmtx);
	}
	return (error);
}

void
ovl_index_close(struct dq_overlay *o)
{
	struct ovl_intent *in;
	struct ovl_notice *n;
	bool run;

	pthread_mutex_lock(&o->o_appmtx);
	run = o->o_apprun;
	o->o_appstop = true;
	pthread_cond_signal(&o->o_appcv);
	pthread_mutex_unlock(&o->o_appmtx);
	if (run)
		pthread_join(o->o_appthr, NULL);
	pthread_mutex_lock(&o->o_appmtx);
	o->o_apprun = false;
	pthread_mutex_unlock(&o->o_appmtx);
	while ((in = LIST_FIRST(&o->o_intents)) != NULL) {
		LIST_REMOVE(in, i_link);
		ovl_intent_free(in);
	}
	while ((n = STAILQ_FIRST(&o->o_notices)) != NULL) {
		STAILQ_REMOVE_HEAD(&o->o_notices, n_link);
		free(n->n_path);
		free(n);
	}
	while ((n = STAILQ_FIRST(&o->o_gone)) != NULL) {
		STAILQ_REMOVE_HEAD(&o->o_gone, n_link);
		free(n->n_path);
		free(n);
	}
	if (o->o_indexfd >= 0)
		close(o->o_indexfd);
	o->o_indexfd = -1;
}

/*
 * Reconciliation (5.3.6): each open intent against upper.
 *
 * An intent names every node its step makes visible, by its name in the
 * temporaries and its identity (struct ovl_intent): a node still in the
 * temporaries was never placed (the step did not happen), a node of the
 * intent's identity at its path was placed, and only nodes of a recorded
 * identity are ever removed.  The temporaries are read before they are
 * purged.
 */

/* Remove an upper node the overlay made (clearing its flags first). */
static int
ovl_upper_remove(struct dq_overlay *o, const char *vpath, uint64_t dev,
    uint64_t ino)
{
	struct stat st;
	const char *rel;

	rel = ovl_urel(vpath);
	if (fstatat(o->o_upperfd, rel, &st, AT_SYMLINK_NOFOLLOW |
	    AT_RESOLVE_BENEATH) != 0)
		return (errno == ENOENT ? 0 : errno);
	if ((uint64_t)st.st_dev != dev || (uint64_t)st.st_ino != ino)
		return (0);		/* not ours: leave it */
	if (st.st_flags != 0)
		(void)chflagsat(o->o_upperfd, rel, 0, AT_SYMLINK_NOFOLLOW |
		    AT_RESOLVE_BENEATH);
	if (unlinkat(o->o_upperfd, rel, (S_ISDIR(st.st_mode) ? AT_REMOVEDIR :
	    0) | AT_RESOLVE_BENEATH) != 0)
		return (errno);
	return (0);
}

/* Whether upper has a node at vpath, of the identity when ino != 0. */
static bool
ovl_upper_is(struct dq_overlay *o, const char *vpath, uint64_t dev,
    uint64_t ino, struct stat *stp)
{
	struct stat st;

	if (vpath == NULL || fstatat(o->o_upperfd, ovl_urel(vpath), &st,
	    AT_SYMLINK_NOFOLLOW | AT_RESOLVE_BENEATH) != 0)
		return (false);
	if (stp != NULL)
		*stp = st;
	return (ino == 0 || ((uint64_t)st.st_dev == dev &&
	    (uint64_t)st.st_ino == ino));
}

/* Whether the temporaries hold a node of the identity under name. */
static bool
ovl_tmp_is(struct dq_overlay *o, const char *name, uint64_t dev,
    uint64_t ino)
{
	struct stat st;
	char rel[PATH_MAX];

	if (name == NULL || strchr(name, '/') != NULL)
		return (false);
	snprintf(rel, sizeof(rel), "%s/%s", OVL_TMPDIR, name);
	return (fstatat(o->o_upperfd, rel, &st, AT_SYMLINK_NOFOLLOW |
	    AT_RESOLVE_BENEATH) == 0 && (uint64_t)st.st_dev == dev &&
	    (uint64_t)st.st_ino == ino);
}

/*
 * The upper directory holding the overlay's own entry (a copy-up's
 * parent, a filler's directory), its entry-refusing flags cleared; *fp
 * the flags to put back (0 if none were set).
 */
int
ovl_entrydir(struct dq_overlay *o, const char *entry, int *dfdp, u_long *fp)
{
	struct stat st;
	char pv[PATH_MAX], *slash;
	int error;

	*fp = 0;
	strlcpy(pv, entry, sizeof(pv));
	slash = strrchr(pv, '/');
	if (slash == NULL)
		return (EINVAL);
	if (slash == pv)
		slash[1] = '\0';
	else
		*slash = '\0';
	if ((error = ovl_upper_dir(o, pv, dfdp)) != 0)
		return (error);
	if (fstat(*dfdp, &st) == 0 && (st.st_flags & OVL_NOENTRY_FLAGS) != 0 &&
	    fchflags(*dfdp, 0) == 0)
		*fp = st.st_flags;
	return (0);
}

/*
 * Put back the flags ovl_entrydir() cleared: the directory's complete
 * flags as they were, so a flag the file system set meanwhile (ZFS sets
 * UF_ARCHIVE on a directory an entry went into) is dropped and the copy
 * stays identical to its base (no attribute change at accept).
 */
void
ovl_entrydir_restore(int dfd, u_long flags)
{

	if (flags != 0)
		(void)fchflags(dfd, flags);
}

/* A mutation's filler, an empty regular file only (5.3.4). */
static void
ovl_fill_remove(struct dq_overlay *o, const char *fill)
{
	struct stat st;
	const char *name;
	u_long flags;
	int dfd;

	if (fill == NULL || ovl_entrydir(o, fill, &dfd, &flags) != 0)
		return;
	name = strrchr(fill, '/') + 1;
	if (fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
	    S_ISREG(st.st_mode) && st.st_size == 0)
		(void)unlinkat(dfd, name, 0);
	ovl_entrydir_restore(dfd, flags);
	close(dfd);
}

/*
 * The directory whose flags the intent cleared around its own entry (a
 * copy-up's parent, a filler's directory) gets them back: the session
 * cannot have changed them meanwhile (the overlay held the directory's
 * lock), so entry-refusing flags that differ from the recorded ones are
 * the crash's, whatever else is set (the file system may have set a flag
 * when the entry went in: ZFS's UF_ARCHIVE; review 2 M2).  The recorded
 * flags are the directory's complete flags before the clear, and are put
 * back as they were.
 */
static void
ovl_entrydir_flags(struct dq_overlay *o, const struct ovl_intent *in)
{
	struct stat st;
	const char *entry;
	char pv[PATH_MAX], *slash;
	int dfd;

	entry = in->i_type == OVL_R_COPYUP_INTENT ? in->i_path : in->i_fill;
	if (in->i_pflags == 0 || entry == NULL)
		return;
	strlcpy(pv, entry, sizeof(pv));
	slash = strrchr(pv, '/');
	if (slash == NULL)
		return;
	if (slash == pv)
		slash[1] = '\0';
	else
		*slash = '\0';
	if (ovl_upper_dir(o, pv, &dfd) != 0)
		return;
	if (fstat(dfd, &st) == 0 && (st.st_flags & OVL_NOENTRY_FLAGS) !=
	    (in->i_pflags & OVL_NOENTRY_FLAGS))
		(void)fchflags(dfd, in->i_pflags);
	close(dfd);
}

/*
 * A copy-up placed before the crash: the copy was complete before its
 * rename (content, hash, owner, mode, ACL, attributes), so only its times
 * and flags may be missing.  They are missing when the copy lacks one of
 * the lower node's flags (the flags come last; a file system may have set
 * one of its own meanwhile, as ZFS sets UF_ARCHIVE); the times are set
 * then only when the content is still the copy's (a REAL write after the
 * rename keeps its own times).
 */
static void
ovl_copy_finish(struct dq_overlay *o, struct ovl_intent *in,
    const struct stat *ust)
{
	struct timespec ts[2];
	const struct ovl_base *b = &in->i_base;
	const char *rel;
	uint8_t h[32];
	bool same;
	int fd;

	rel = ovl_urel(in->i_path);
	same = true;
	if (S_ISREG(ust->st_mode)) {
		fd = openat(o->o_upperfd, rel, O_RDONLY | O_NOFOLLOW |
		    O_CLOEXEC | O_RESOLVE_BENEATH);
		same = fd >= 0 && b->b_hashed && ovl_sha256_fd(fd, h) == 0 &&
		    memcmp(h, b->b_sha256, sizeof(h)) == 0;
		if (fd >= 0)
			close(fd);
	}
	if (b->b_flags != 0 && (ust->st_flags & b->b_flags) == b->b_flags)
		return;		/* finished before the crash */
	if (same) {
		ts[0].tv_sec = b->b_atime_sec;
		ts[0].tv_nsec = b->b_atime_nsec;
		ts[1].tv_sec = b->b_mtime_sec;
		ts[1].tv_nsec = b->b_mtime_nsec;
		(void)utimensat(o->o_upperfd, rel, ts, AT_SYMLINK_NOFOLLOW |
		    AT_RESOLVE_BENEATH);
	}
	if (b->b_flags != 0)
		(void)chflagsat(o->o_upperfd, rel, b->b_flags,
		    AT_SYMLINK_NOFOLLOW | AT_RESOLVE_BENEATH);
}

/* Decide one intent: true is committed. */
static bool
ovl_reconcile_one(struct dq_overlay *o, struct ovl_intent *in)
{
	struct stat st;
	int i;

	if (in->i_type == OVL_R_COPYUP_INTENT) {
		/* Placed: the copy at its path; else it did not happen. */
		if (ovl_upper_is(o, in->i_path, in->i_udev, in->i_uino, &st) &&
		    (st.st_mode & S_IFMT) == (in->i_kind & S_IFMT)) {
			ovl_copy_finish(o, in, &st);
			return (true);
		}
		return (false);
	}
	/* A placeholder never placed: the mutation never reached upper. */
	for (i = 0; i < 2; i++)
		if (in->i_ph[i] != NULL && ovl_tmp_is(o, in->i_phtmp[i],
		    in->i_phdev[i], in->i_phino[i]))
			return (false);
	switch (in->i_op) {
	case DQ_ROP_UNLINK:
	case DQ_ROP_RMDIR:
		/* The placeholder, or the upper node itself, gone. */
		return (!ovl_upper_is(o, in->i_path, in->i_phdev[0],
		    in->i_phino[0], NULL));
	case DQ_ROP_RENAME:
		return (ovl_upper_is(o, in->i_path2, in->i_udev, in->i_uino,
		    NULL) && !ovl_upper_is(o, in->i_path, in->i_udev,
		    in->i_uino, NULL));
	case DQ_ROP_LINK:
		return (ovl_upper_is(o, in->i_path2, in->i_udev, in->i_uino,
		    NULL));
	case OVL_OP_RENAME_FILL:
		/*
		 * Committed only when the fill copy is in place at the target
		 * (its base and hash from OVL_R_FILL).  Otherwise undone
		 * (ovl_reconcile_undo): the source placeholder renamed to the
		 * target, if the crash came before its removal, goes by
		 * identity; the rename was never answered, and its target had
		 * no upper node, so that restores the view before it.
		 */
		if (!in->i_filled || (in->i_flags & OVL_I_TRIAL) != 0 ||
		    !ovl_upper_is(o, in->i_path2, in->i_fdev, in->i_fino, &st))
			return (false);
		{
			struct ovl_intent fin = *in;

			/* Its times and flags may be missing, as a copy-up's. */
			fin.i_path = in->i_path2;
			ovl_copy_finish(o, &fin, &st);
		}
		return (!ovl_upper_is(o, in->i_path, 0, 0, NULL));
	case OVL_OP_REDIRECT:
		/* The single renameat (R5-M4): newpath there, source gone. */
		return (ovl_upper_is(o, in->i_path2, in->i_udev, in->i_uino,
		    NULL) && !ovl_upper_is(o, in->i_path, in->i_udev,
		    in->i_uino, NULL));
	default:
		/* mkdir, mknod, mkfifo, symlink: the node made. */
		return (ovl_upper_is(o, in->i_path, 0, 0, NULL));
	}
}

/*
 * An aborted intent's leftovers: its filler, then placeholders of their
 * identity, and a redirect's own metadata copy.  A copy-up placed nothing
 * that stays (ovl_reconcile_one), and the temporaries are purged after.
 */
static void
ovl_reconcile_undo(struct dq_overlay *o, struct ovl_intent *in)
{
	int i;

	if (in->i_type == OVL_R_COPYUP_INTENT)
		return;
	/* A placeholder's flags first: its filler may be in it. */
	for (i = 0; i < 2; i++)
		if (in->i_ph[i] != NULL && ovl_upper_is(o, in->i_ph[i],
		    in->i_phdev[i], in->i_phino[i], NULL))
			(void)chflagsat(o->o_upperfd, ovl_urel(in->i_ph[i]), 0,
			    AT_SYMLINK_NOFOLLOW | AT_RESOLVE_BENEATH);
	ovl_fill_remove(o, in->i_fill);
	for (i = 0; i < 2; i++)
		if (in->i_ph[i] != NULL)
			(void)ovl_upper_remove(o, in->i_ph[i], in->i_phdev[i],
			    in->i_phino[i]);
	if (in->i_op == OVL_OP_RENAME_FILL) {
		/*
		 * The source's placeholder renamed to the target, or the
		 * fill copy placed there without its commit: removed by
		 * identity, flags first.
		 */
		if (ovl_upper_is(o, in->i_path2, in->i_phdev[0],
		    in->i_phino[0], NULL)) {
			(void)chflagsat(o->o_upperfd, ovl_urel(in->i_path2), 0,
			    AT_SYMLINK_NOFOLLOW | AT_RESOLVE_BENEATH);
			(void)ovl_upper_remove(o, in->i_path2, in->i_phdev[0],
			    in->i_phino[0]);
		}
		if (in->i_filled && ovl_upper_is(o, in->i_path2, in->i_fdev,
		    in->i_fino, NULL)) {
			(void)chflagsat(o->o_upperfd, ovl_urel(in->i_path2), 0,
			    AT_SYMLINK_NOFOLLOW | AT_RESOLVE_BENEATH);
			(void)ovl_upper_remove(o, in->i_path2, in->i_fdev,
			    in->i_fino);
		}
	}
	if (in->i_op == OVL_OP_REDIRECT && (in->i_flags & OVL_I_MADECOPY) != 0)
		(void)ovl_upper_remove(o, in->i_path, in->i_udev, in->i_uino);
}

/* Remove what the copies and placeholders left in upper/.confine-tmp. */
static void
ovl_purge_tmp(struct dq_overlay *o)
{
	struct dirent *de;
	DIR *d;
	int fd;

	fd = openat(o->o_upperfd, OVL_TMPDIR, O_RDONLY | O_DIRECTORY |
	    O_NOFOLLOW | O_CLOEXEC | O_RESOLVE_BENEATH);
	if (fd < 0 || (d = fdopendir(fd)) == NULL) {
		if (fd >= 0)
			close(fd);
		return;
	}
	while ((de = readdir(d)) != NULL) {
		if (strcmp(de->d_name, ".") == 0 ||
		    strcmp(de->d_name, "..") == 0)
			continue;
		(void)chflagsat(dirfd(d), de->d_name, 0, AT_SYMLINK_NOFOLLOW);
		/* A temporary directory is a metadata-only copy: empty. */
		if (unlinkat(dirfd(d), de->d_name, 0) != 0)
			(void)unlinkat(dirfd(d), de->d_name, AT_REMOVEDIR);
	}
	closedir(d);
}

int
ovl_index_reconcile(struct dq_overlay *o)
{
	struct ovl_intent *in;
	struct stat ust;
	int error;

	/* Oldest first: a later intent may build on an earlier one. */
	while ((in = LIST_FIRST(&o->o_intents)) != NULL) {
		while (LIST_NEXT(in, i_link) != NULL)
			in = LIST_NEXT(in, i_link);
		LIST_REMOVE(in, i_link);
		if (ovl_reconcile_one(o, in)) {
			ovl_fill_remove(o, in->i_fill);
			if (in->i_type == OVL_R_COPYUP_INTENT) {
				if (!ovl_upper_is(o, in->i_path, 0, 0, &ust))
					memset(&ust, 0, sizeof(ust));
				error = ovl_rec_copyup_commit(o, in, &ust);
			} else
				error = ovl_rec_mut_commit(o, in);
			if (error == 0) {
				pthread_rwlock_wrlock(&o->o_idxlock);
				ovl_apply_commit(o, in);
				pthread_rwlock_unlock(&o->o_idxlock);
			}
		} else {
			ovl_reconcile_undo(o, in);
			error = ovl_rec_abort(o, in);
		}
		ovl_entrydir_flags(o, in);
		ovl_intent_free(in);
		if (error != 0)
			return (error);
	}
	/* Only now: the temporaries were the evidence of "never placed". */
	ovl_purge_tmp(o);
	return (0);
}
