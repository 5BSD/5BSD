/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Crash-state images (mapped-state design 13.3; rev 1 13.3
 * mapstate_crashstate_test, the ALICE/CrashMonkey method in process).
 * A child runs the workload of mapstate_work.h on a DURABLE store with
 * the shim logging every write and sync with its data, and a mark after
 * each commit that returned.  For each sync point s the test builds the
 * images a crash could leave: everything up to s, plus
 *   - each prefix of the writes before the next sync (an ordered disk),
 *   - each subset of them (an unordered one, the UFS model),
 *   - each of them torn at each sector boundary, after the writes before
 *     it (a prefix).
 * Each image is opened through the ladder of 6.4 in its own directory:
 *   - as a service crash (the same boot): it opens, holds the state after
 *     the last commit that returned before s or the next one, verifies;
 *   - as a system crash on a file system without write order (another
 *     boot, recorded on UFS): an unclean store is rebuilt whole, never
 *     served stale; a store the image shows closed in order is served;
 *   - as a system crash on ZFS (another boot, recorded on ZFS, on the
 *     ZFS-root tier): it is verified and served as a service crash is.
 * Every subset is tried: the number comes from the run (the writes LMDB
 * makes between two syncs of one commit), not a constant.  Its bound comes
 * from the run too: a commit writes each page it changed once, so the
 * writes between two syncs are at most the pages of data.mdb after the
 * run, plus the epoch file's one; the test fails above it, and prints how
 * many images it built.
 */

#include <sys/param.h>

#include "mapstate_fi.h"
#include "mapstate_work.h"

#define	IMG		"img"

struct rec {
	struct fi_rec	 r;
	uint8_t		*data;
	uint64_t	 mark;		/* marks before it */
};

struct runlog {
	struct rec	*recs;
	size_t		 n;
	uint64_t	 data_ino, epoch_ino;
	size_t		 data_pages;	/* of data.mdb after the run */
	struct wl_image	 base;		/* the store before the workload */
};

enum model { M_SERVICE, M_UNORDERED, M_ORDERED };

static void
workload(void *arg)
{
	struct mapstate_schema s = mt_schema(MAPSTATE_S_DURABLE);
	struct mapstate *ms;
	int dfd, k, logfd;

	logfd = *(int *)arg;
	dfd = open(".", O_RDONLY | O_DIRECTORY);
	fi_log(logfd);
	MT_CHILD_OK(mapstate_open(dfd, &s, mt_on_zfs() ?
	    MAPSTATE_O_SYNC_CHECKED : 0, &ms));
	for (k = 1; k <= WL_BATCHES; k++) {
		MT_CHILD_OK(wl_batch(ms, k));
		fi_mark((uint64_t)k);
	}
	MT_CHILD_OK(mapstate_close(ms));
	fi_log(-1);
}

static void
record(struct runlog *rl)
{
	struct mapstate_schema s = mt_schema(MAPSTATE_S_DURABLE);
	struct mapstate *ms;
	struct stat st;
	uint8_t *b, *p, *end;
	size_t len, cap;
	uint64_t marks;
	int logfd;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	MT_OK(mapstate_close(ms));
	wl_save(&rl->base);
	logfd = open("fi.log", O_RDWR | O_CREAT | O_TRUNC, 0600);
	ATF_REQUIRE(logfd >= 0);
	mt_in_child(workload, &logfd);
	(void)close(logfd);
	ATF_REQUIRE(stat(MT_DATA, &st) == 0);
	rl->data_ino = st.st_ino;
	rl->data_pages = (size_t)st.st_size / (size_t)getpagesize();
	ATF_REQUIRE(stat(MT_EPOCH, &st) == 0);
	rl->epoch_ino = st.st_ino;

	mt_file("fi.log", &b, &len);
	/* Count the records, then read them. */
	cap = 0;
	for (p = b, end = b + len; p + sizeof(struct fi_rec) <= end; cap++) {
		struct fi_rec r;

		memcpy(&r, p, sizeof(r));
		p += sizeof(r) + r.fr_len;
	}
	ATF_REQUIRE(p == end);
	rl->recs = calloc(MAX(cap, 1), sizeof(*rl->recs));
	ATF_REQUIRE(rl->recs != NULL);
	rl->n = 0;
	marks = 0;
	for (p = b; p + sizeof(struct fi_rec) <= end;) {
		memcpy(&rl->recs[rl->n].r, p, sizeof(struct fi_rec));
		p += sizeof(struct fi_rec);
		ATF_REQUIRE(p + rl->recs[rl->n].r.fr_len <= end);
		rl->recs[rl->n].data = p;
		p += rl->recs[rl->n].r.fr_len;
		if (rl->recs[rl->n].r.fr_op == FI_OP_MARK)
			marks = rl->recs[rl->n].r.fr_off;
		rl->recs[rl->n].mark = marks;
		rl->n++;
	}
	ATF_REQUIRE_MSG(marks == WL_BATCHES, "the log holds %ju marks",
	    (uintmax_t)marks);
	/* The log, for a failure's report. */
	for (size_t i = 0; i < rl->n; i++)
		printf("rec %zu: op %u %s off %ju len %ju dsync %u mark %ju\n",
		    i, rl->recs[i].r.fr_op,
		    rl->recs[i].r.fr_ino == rl->data_ino ? "data" :
		    rl->recs[i].r.fr_ino == rl->epoch_ino ? "epoch" : "other",
		    (uintmax_t)rl->recs[i].r.fr_off,
		    (uintmax_t)rl->recs[i].r.fr_len, rl->recs[i].r.fr_dsync,
		    (uintmax_t)rl->recs[i].mark);
}

/* A record that makes what came before it durable. */
static bool
is_sync(const struct rec *r)
{

	return (r->r.fr_op == FI_OP_SYNC ||
	    (r->r.fr_op == FI_OP_WRITE && r->r.fr_dsync != 0));
}

/* A record that changes a file of the store (data.mdb or the epoch). */
static uint8_t **
target(const struct runlog *rl, const struct rec *r, uint8_t **d, size_t *dl,
    uint8_t **e, size_t *el, size_t **lenp)
{

	if (r->r.fr_ino == rl->data_ino) {
		*lenp = dl;
		return (d);
	}
	if (r->r.fr_ino == rl->epoch_ino) {
		*lenp = el;
		return (e);
	}
	return (NULL);
}

static void
apply(const struct runlog *rl, const struct rec *r, uint8_t **d, size_t *dl,
    uint8_t **e, size_t *el, uint64_t upto)
{
	uint8_t **buf;
	size_t *lenp, need;

	if (r->r.fr_op != FI_OP_WRITE && r->r.fr_op != FI_OP_TRUNC)
		return;
	if ((buf = target(rl, r, d, dl, e, el, &lenp)) == NULL)
		return;
	need = r->r.fr_op == FI_OP_TRUNC ? r->r.fr_off :
	    MAX(*lenp, r->r.fr_off + MIN(r->r.fr_len, upto));
	if (need > *lenp) {
		*buf = realloc(*buf, need);
		ATF_REQUIRE(*buf != NULL);
		memset(*buf + *lenp, 0, need - *lenp);
	}
	*lenp = need;
	if (r->r.fr_op == FI_OP_WRITE)
		memcpy(*buf + r->r.fr_off, r->data, MIN(r->r.fr_len, upto));
}

/* Open one image; check it under a model. */
static void
check(const struct runlog *rl, uint8_t *d, size_t dl, uint8_t *e,
    size_t el, enum model m, uint64_t lastmark, const char *what)
{
	struct mapstate_schema s = mt_schema(MAPSTATE_S_DURABLE);
	struct mapstate_verify_report rep;
	struct mapstate *ms;
	char p[PATH_MAX];
	bool unclean;
	int dfd, rc, k;

	(void)rl;
	wl_rmdir(IMG "/" MT_NAME ".new");
	wl_rmdir(IMG "/" MT_NAME ".corrupt");
	wl_rmdir(IMG "/" MT_NAME);
	(void)mkdir(IMG, 0700);
	ATF_REQUIRE(mkdir(IMG "/" MT_NAME, 0700) == 0);
	wl_put_file(IMG "/" MT_DATA, d, dl);
	unclean = el < EPT_SIZE ||
	    le64dec(e + EPT_OPEN) != le64dec(e + EPT_CLEAN);
	if (m != M_SERVICE && el >= EPT_SIZE) {
		/* Another boot, recorded on the model's file system. */
		e[EPT_BOOTID] ^= 0xff;
		memset(e + EPT_FSTYPE, 0, EPT_UNCLEAN - EPT_FSTYPE);
		memcpy(e + EPT_FSTYPE, m == M_ORDERED ? "zfs" : "ufs", 3);
		le32enc(e + EPT_CRC, mt_crc32c(e, EPT_CRC));
	}
	snprintf(p, sizeof(p), IMG "/" MT_EPOCH);
	wl_put_file(p, e, el);
	dfd = open(IMG, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	ATF_REQUIRE(dfd >= 0);
	rc = mapstate_open(dfd, &s, mt_on_zfs() ? MAPSTATE_O_SYNC_CHECKED : 0,
	    &ms);
	(void)close(dfd);
	ATF_REQUIRE_MSG(rc == 0 || rc == MAPSTATE_REBUILD, "%s: open %d (%s)",
	    what, rc, mapstate_errdetail());
	k = wl_state(ms);
	if (m == M_UNORDERED && unclean) {
		ATF_REQUIRE_MSG(rc == MAPSTATE_REBUILD && k == 0,
		    "%s: an unclean store after another boot on UFS was "
		    "served (open %d, batch %d)", what, rc, k);
	} else {
		ATF_REQUIRE_MSG(rc == 0, "%s: rebuilt (%s)", what,
		    mapstate_errdetail());
		ATF_REQUIRE_MSG(k >= 0 && ((uint64_t)k == lastmark ||
		    (uint64_t)k == lastmark + 1), "%s: the store holds batch "
		    "%d, the last commit that returned was %ju", what, k,
		    (uintmax_t)lastmark);
	}
	ATF_REQUIRE_MSG(mapstate_verify(ms, &rep) == 0, "%s: verify, "
	    "reason %d", what, rep.mvr_reason);
	MT_OK(mapstate_close(ms));
}

/* Build an image: records [0, cut), then the writes chosen from w. */
static void
image(const struct runlog *rl, size_t cut, const size_t *w, size_t nw,
    uint64_t chosen, size_t torn_at, uint64_t torn_len, enum model m,
    const char *what)
{
	uint8_t *d, *e;
	size_t dl, el, i;

	dl = rl->base.dlen;
	el = rl->base.elen;
	d = malloc(MAX(dl, 1));
	e = malloc(MAX(el, 1));
	ATF_REQUIRE(d != NULL && e != NULL);
	memcpy(d, rl->base.data, dl);
	memcpy(e, rl->base.epoch, el);
	for (i = 0; i < cut; i++)
		apply(rl, &rl->recs[i], &d, &dl, &e, &el, UINT64_MAX);
	for (i = 0; i < nw; i++)
		if ((chosen & ((uint64_t)1 << i)) != 0)
			apply(rl, &rl->recs[w[i]], &d, &dl, &e, &el,
			    UINT64_MAX);
	if (torn_at != SIZE_MAX)
		apply(rl, &rl->recs[torn_at], &d, &dl, &e, &el, torn_len);
	check(rl, d, dl, e, el, m, cut > 0 ? rl->recs[cut - 1].mark : 0,
	    what);
	free(d);
	free(e);
}

static void
images(enum model m)
{
	struct runlog rl;
	char what[128];
	size_t s, cut, *w, nw, i, j, maxw;
	uint64_t mask, t, nimg;

	record(&rl);
	w = calloc(rl.n + 1, sizeof(*w));
	ATF_REQUIRE(w != NULL);
	maxw = 0;
	nimg = 0;
	/* Each cut just after a sync, and the one before any. */
	for (s = 0; s <= rl.n; s++) {
		if (s > 0 && !is_sync(&rl.recs[s - 1]))
			continue;
		cut = s;
		nw = 0;
		for (i = cut; i < rl.n && !is_sync(&rl.recs[i]); i++)
			if (rl.recs[i].r.fr_op == FI_OP_WRITE)
				w[nw++] = i;
		/* A sync write ends the interval: it may land or not. */
		if (i < rl.n && rl.recs[i].r.fr_op == FI_OP_WRITE)
			w[nw++] = i;
		/* The bound above; the subsets are the bits of a uint64_t. */
		ATF_REQUIRE_MSG(nw <= rl.data_pages + 1 &&
		    nw < sizeof(mask) * CHAR_BIT, "%zu writes between two "
		    "syncs, data.mdb has %zu pages", nw, rl.data_pages);
		maxw = MAX(maxw, nw);
		if (m == M_UNORDERED) {
			for (mask = 0; mask < ((uint64_t)1 << nw); mask++) {
				snprintf(what, sizeof(what), "cut %zu, subset "
				    "%#jx of %zu", cut, (uintmax_t)mask, nw);
				image(&rl, cut, w, nw, mask, SIZE_MAX, 0, m,
				    what);
				nimg++;
			}
		} else {
			for (i = 0; i <= nw; i++) {
				snprintf(what, sizeof(what), "cut %zu, prefix "
				    "%zu of %zu", cut, i, nw);
				image(&rl, cut, w, nw, ((uint64_t)1 << i) - 1,
				    SIZE_MAX, 0, m, what);
				nimg++;
			}
		}
		/* Each write torn at each sector boundary, after those before. */
		for (j = 0; j < nw; j++)
			for (t = DEV_BSIZE; t < rl.recs[w[j]].r.fr_len;
			    t += DEV_BSIZE) {
				snprintf(what, sizeof(what), "cut %zu, write "
				    "%zu torn at %ju", cut, w[j],
				    (uintmax_t)t);
				image(&rl, cut, w, j, ((uint64_t)1 << j) - 1,
				    w[j], t, m, what);
				nimg++;
			}
	}
	printf("%zu log records, at most %zu writes between syncs, %ju "
	    "images\n", rl.n, maxw, (uintmax_t)nimg);
	free(w);
	free(rl.recs);
}

ATF_TC_WITHOUT_HEAD(service_crash_images);
ATF_TC_BODY(service_crash_images, tc)
{

	images(M_SERVICE);
}

ATF_TC_WITHOUT_HEAD(system_crash_unordered_images);
ATF_TC_BODY(system_crash_unordered_images, tc)
{

	images(M_UNORDERED);
}

ATF_TC_WITHOUT_HEAD(system_crash_ordered_images);
ATF_TC_BODY(system_crash_ordered_images, tc)
{

	MT_REQUIRE_ZFS();
	images(M_ORDERED);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, service_crash_images);
	ATF_TP_ADD_TC(tp, system_crash_unordered_images);
	ATF_TP_ADD_TC(tp, system_crash_ordered_images);
	return (atf_no_error());
}
