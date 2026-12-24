/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * g_vcache: a test-only GEOM class that models a drive's volatile write
 * cache (mapped-state design 13.3 and 15.8, slice T0).
 *
 * The cache holds one record per sector: the newest data written to it,
 * ordered by its last write.  Reads see the cached data over the provider
 * below.  BIO_FLUSH writes the records below, oldest first, then passes
 * the flush down.  The capacity is a create parameter; when the cache is
 * full, its oldest record is written back first and is durable from then
 * on.
 *
 * A cut models a power loss: "cut drop" lets no unflushed record reach
 * the disk below; "cut reorder seed=N" lets a subset chosen by the seed
 * (each record kept with probability 1/2) reach it, in an order permuted
 * by the same seed.  A sector is never torn.  After a cut every I/O fails
 * with ENXIO until "rearm".  "passthrough on" makes the cache
 * write-through (a drive with its write cache off).  The disk below's
 * "GEOM::candelete" is answered 0: BIO_DELETE is not modelled.
 *
 * Every request and every control verb is carried out by the geom's worker
 * thread, which may sleep on the I/O below: requests in arrival order, a
 * verb before the requests still queued (a cut finds them in flight, and
 * they fail with ENXIO).  "hold on" stops the worker taking requests (it
 * still carries out verbs), so that a test can queue one: the provider's
 * G_VCACHE_IOC_WAITQ ioctl sleeps until that many are queued.  When the
 * geom is destroyed, the requests still queued and any that arrive later
 * fail with ENXIO, as at power off, and so does every verb but destroy.
 * A destroyed geom stays listed until the last access to its provider
 * goes (g_dev drops a destroyed device's access from a later event).
 * G_VCACHE_IOC_PARK keeps a thread in the provider's ioctl, and so keeps
 * devfs from finishing the device's destruction, so that a test can send
 * a verb in that window (G_VCACHE_IOC_WAITPARK sleeps until the thread is
 * there).  The class is built only into a test kernel (options
 * GEOM_VCACHE_TEST, a row of the test-kernel option ledger,
 * sys/conf/test-options) and has no module.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/bio.h>
#include <sys/kernel.h>
#include <sys/kthread.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/queue.h>
#include <sys/sbuf.h>
#include <sys/tree.h>

#include <geom/geom.h>
#include <geom/vcache/g_vcache.h>

static const char g_vcache_marker[] __used =
    "@(#)5BSD GEOM_VCACHE_TEST test kernel: not for publication";

static MALLOC_DEFINE(M_VCACHE, "g_vcache", "g_vcache test cache");

/* One cached sector: its newest data, in last-write order. */
struct g_vcache_rec {
	RB_ENTRY(g_vcache_rec)	 r_tree;
	TAILQ_ENTRY(g_vcache_rec) r_order;
	off_t			 r_off;
	uint8_t			 r_data[];
};

static int
g_vcache_rec_cmp(struct g_vcache_rec *a, struct g_vcache_rec *b)
{

	return (a->r_off < b->r_off ? -1 : a->r_off > b->r_off);
}

RB_HEAD(g_vcache_tree, g_vcache_rec);
RB_GENERATE_STATIC(g_vcache_tree, g_vcache_rec, r_tree, g_vcache_rec_cmp);

/* A control verb, carried out by the worker between two requests. */
enum g_vcache_cmd {
	G_VCACHE_CMD_NONE,
	G_VCACHE_CMD_CUT_DROP,
	G_VCACHE_CMD_CUT_REORDER,
	G_VCACHE_CMD_REARM,
	G_VCACHE_CMD_PASSTHROUGH_ON,
	G_VCACHE_CMD_PASSTHROUGH_OFF,
	G_VCACHE_CMD_HOLD_ON,
	G_VCACHE_CMD_HOLD_OFF,
};

struct g_vcache_softc {
	struct mtx		 sc_mtx;
	struct bio_queue_head	 sc_queue;	/* (m) */
	uint64_t		 sc_nqueued;	/* (m) requests in sc_queue */
	uint64_t		 sc_nparked;	/* (m) threads in IOC_PARK */
	bool			 sc_hold;	/* (m) take no requests */
	enum g_vcache_cmd	 sc_cmd;	/* (m) pending verb */
	uint64_t		 sc_seed;	/* (m) for CUT_REORDER */
	int			 sc_cmd_error;	/* (m) the verb's result */
	bool			 sc_stop;	/* (m, t) set with both held */
	bool			 sc_stopped;	/* (m) the worker has exited */
	/*
	 * The worker's own state.  dumpconf reads the counters below without
	 * the worker's ordering, as statistics.
	 */
	struct g_vcache_tree	 sc_tree;
	TAILQ_HEAD(, g_vcache_rec) sc_order;
	u_int			 sc_secsize;
	uint64_t		 sc_nrec;
	uint64_t		 sc_maxrec;
	bool			 sc_cut;
	bool			 sc_passthrough;
	uint64_t		 sc_flushes;
	uint64_t		 sc_writebacks;
	uint64_t		 sc_cuts;
	uint64_t		 sc_landed;	/* records the last cut let land */
};

static g_access_t g_vcache_access;
static g_orphan_t g_vcache_orphan;
static g_start_t g_vcache_start;
static g_dumpconf_t g_vcache_dumpconf;
static g_provgone_t g_vcache_providergone;
static g_ioctl_t g_vcache_ioctl;
static void g_vcache_config(struct gctl_req *, struct g_class *,
    const char *);
static int g_vcache_destroy_geom(struct gctl_req *, struct g_class *,
    struct g_geom *);

struct g_class g_vcache_class = {
	.name = G_VCACHE_CLASS_NAME,
	.version = G_VERSION,
	.ctlreq = g_vcache_config,
	.destroy_geom = g_vcache_destroy_geom,
	.access = g_vcache_access,
	.orphan = g_vcache_orphan,
	.start = g_vcache_start,
	.dumpconf = g_vcache_dumpconf,
	.providergone = g_vcache_providergone,
	.ioctl = g_vcache_ioctl,
};

/* splitmix64: the seeded choices of "cut reorder". */
static uint64_t
g_vcache_next(uint64_t *s)
{
	uint64_t z;

	z = (*s += 0x9e3779b97f4a7c15ULL);
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
	z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
	return (z ^ (z >> 31));
}

static void
g_vcache_free_rec(struct g_vcache_softc *sc, struct g_vcache_rec *r)
{

	RB_REMOVE(g_vcache_tree, &sc->sc_tree, r);
	TAILQ_REMOVE(&sc->sc_order, r, r_order);
	sc->sc_nrec--;
	free(r, M_VCACHE);
}

static void
g_vcache_drop_all(struct g_vcache_softc *sc)
{
	struct g_vcache_rec *r;

	while ((r = TAILQ_FIRST(&sc->sc_order)) != NULL)
		g_vcache_free_rec(sc, r);
}

/* Write one record to the disk below (the worker; it may sleep). */
static int
g_vcache_write_rec(struct g_consumer *cp, struct g_vcache_softc *sc,
    struct g_vcache_rec *r)
{

	return (g_write_data(cp, r->r_off, r->r_data, sc->sc_secsize));
}

/* Write every record below, oldest first, and empty the cache. */
static int
g_vcache_write_back_all(struct g_consumer *cp, struct g_vcache_softc *sc)
{
	struct g_vcache_rec *r;
	int error;

	while ((r = TAILQ_FIRST(&sc->sc_order)) != NULL) {
		if ((error = g_vcache_write_rec(cp, sc, r)) != 0)
			return (error);
		sc->sc_writebacks++;
		g_vcache_free_rec(sc, r);
	}
	return (0);
}

static void
g_vcache_do_read(struct g_consumer *cp, struct g_vcache_softc *sc,
    struct bio *bp)
{
	struct g_vcache_rec key, *r;
	uint8_t *data;
	off_t off;
	int error;

	data = g_read_data(cp, bp->bio_offset, bp->bio_length, &error);
	if (data == NULL) {
		g_io_deliver(bp, error);
		return;
	}
	memcpy(bp->bio_data, data, bp->bio_length);
	g_free(data);
	/* The cached sectors over what the disk below holds. */
	for (off = 0; off < bp->bio_length; off += sc->sc_secsize) {
		key.r_off = bp->bio_offset + off;
		r = RB_FIND(g_vcache_tree, &sc->sc_tree, &key);
		if (r != NULL)
			memcpy(bp->bio_data + off, r->r_data, sc->sc_secsize);
	}
	bp->bio_completed = bp->bio_length;
	g_io_deliver(bp, 0);
}

static void
g_vcache_do_write(struct g_consumer *cp, struct g_vcache_softc *sc,
    struct bio *bp)
{
	struct g_vcache_rec key, *r, *old;
	off_t off;
	int error;

	if (sc->sc_passthrough) {
		error = g_write_data(cp, bp->bio_offset, bp->bio_data,
		    bp->bio_length);
		if (error == 0)
			bp->bio_completed = bp->bio_length;
		g_io_deliver(bp, error);
		return;
	}
	for (off = 0; off < bp->bio_length; off += sc->sc_secsize) {
		key.r_off = bp->bio_offset + off;
		r = RB_FIND(g_vcache_tree, &sc->sc_tree, &key);
		if (r != NULL) {
			/* The newest data, now the newest write. */
			TAILQ_REMOVE(&sc->sc_order, r, r_order);
		} else {
			if (sc->sc_nrec == sc->sc_maxrec) {
				/* Full: the oldest record goes to disk. */
				old = TAILQ_FIRST(&sc->sc_order);
				error = g_vcache_write_rec(cp, sc, old);
				if (error != 0) {
					g_io_deliver(bp, error);
					return;
				}
				sc->sc_writebacks++;
				g_vcache_free_rec(sc, old);
			}
			r = malloc(sizeof(*r) + sc->sc_secsize, M_VCACHE,
			    M_WAITOK);
			r->r_off = key.r_off;
			RB_INSERT(g_vcache_tree, &sc->sc_tree, r);
			sc->sc_nrec++;
		}
		memcpy(r->r_data, bp->bio_data + off, sc->sc_secsize);
		TAILQ_INSERT_TAIL(&sc->sc_order, r, r_order);
	}
	bp->bio_completed = bp->bio_length;
	g_io_deliver(bp, 0);
}

static void
g_vcache_do_flush(struct g_consumer *cp, struct g_vcache_softc *sc,
    struct bio *bp)
{
	int error;

	sc->sc_flushes++;
	if ((error = g_vcache_write_back_all(cp, sc)) == 0)
		error = g_io_flush(cp);
	g_io_deliver(bp, error);
}

/*
 * A cut: the seed's subset of the records (each kept with probability
 * 1/2) is written below in the seed's permuted order; the rest is lost.
 */
static void
g_vcache_do_cut_reorder(struct g_consumer *cp, struct g_vcache_softc *sc,
    uint64_t seed)
{
	struct g_vcache_rec **keep, *r, *t;
	uint64_t n, i, j;

	keep = malloc(sizeof(*keep) * (sc->sc_nrec + 1), M_VCACHE, M_WAITOK);
	n = 0;
	TAILQ_FOREACH(r, &sc->sc_order, r_order)
		if ((g_vcache_next(&seed) & 1) != 0)
			keep[n++] = r;
	for (i = n; i > 1; i--) {
		j = g_vcache_next(&seed) % i;
		t = keep[i - 1];
		keep[i - 1] = keep[j];
		keep[j] = t;
	}
	sc->sc_landed = 0;
	for (i = 0; i < n; i++)
		if (g_vcache_write_rec(cp, sc, keep[i]) == 0)
			sc->sc_landed++;
	free(keep, M_VCACHE);
}

static int
g_vcache_do_cmd(struct g_consumer *cp, struct g_vcache_softc *sc,
    enum g_vcache_cmd cmd, uint64_t seed)
{
	int error;

	switch (cmd) {
	case G_VCACHE_CMD_CUT_DROP:
	case G_VCACHE_CMD_CUT_REORDER:
		if (sc->sc_cut)
			return (EALREADY);
		sc->sc_landed = 0;
		if (cmd == G_VCACHE_CMD_CUT_REORDER)
			g_vcache_do_cut_reorder(cp, sc, seed);
		g_vcache_drop_all(sc);
		sc->sc_cut = true;
		sc->sc_cuts++;
		return (0);
	case G_VCACHE_CMD_REARM:
		sc->sc_cut = false;
		return (0);
	case G_VCACHE_CMD_PASSTHROUGH_ON:
		if (sc->sc_cut)
			return (ENXIO);
		/*
		 * What the cache holds goes to disk first, as the drive
		 * would; write-through only once nothing cached is left to
		 * overlay a read.
		 */
		if ((error = g_vcache_write_back_all(cp, sc)) != 0)
			return (error);
		sc->sc_passthrough = true;
		return (0);
	case G_VCACHE_CMD_PASSTHROUGH_OFF:
		sc->sc_passthrough = false;
		return (0);
	case G_VCACHE_CMD_HOLD_ON:
	case G_VCACHE_CMD_HOLD_OFF:
		mtx_lock(&sc->sc_mtx);
		sc->sc_hold = cmd == G_VCACHE_CMD_HOLD_ON;
		mtx_unlock(&sc->sc_mtx);
		return (0);
	default:
		return (EINVAL);
	}
}

static void
g_vcache_worker(void *arg)
{
	struct g_geom *gp = arg;
	struct g_vcache_softc *sc = gp->softc;
	struct g_consumer *cp = LIST_FIRST(&gp->consumer);
	enum g_vcache_cmd cmd;
	struct bio *bp;
	uint64_t seed;

	mtx_lock(&sc->sc_mtx);
	for (;;) {
		if (sc->sc_cmd != G_VCACHE_CMD_NONE) {
			cmd = sc->sc_cmd;
			seed = sc->sc_seed;
			mtx_unlock(&sc->sc_mtx);
			sc->sc_cmd_error = g_vcache_do_cmd(cp, sc, cmd, seed);
			mtx_lock(&sc->sc_mtx);
			sc->sc_cmd = G_VCACHE_CMD_NONE;
			wakeup(&sc->sc_cmd);
			continue;
		}
		if (sc->sc_stop)
			break;
		/* Held, the queue waits; a cut fails it all the same. */
		bp = sc->sc_hold && !sc->sc_cut ? NULL :
		    bioq_takefirst(&sc->sc_queue);
		if (bp == NULL) {
			msleep(sc, &sc->sc_mtx, PRIBIO, "vcache:w", 0);
			continue;
		}
		sc->sc_nqueued--;
		mtx_unlock(&sc->sc_mtx);
		if (sc->sc_cut)
			g_io_deliver(bp, ENXIO);
		else if (bp->bio_cmd == BIO_READ)
			g_vcache_do_read(cp, sc, bp);
		else if (bp->bio_cmd == BIO_WRITE)
			g_vcache_do_write(cp, sc, bp);
		else if (bp->bio_cmd == BIO_FLUSH)
			g_vcache_do_flush(cp, sc, bp);
		else
			g_io_deliver(bp, EOPNOTSUPP);
		mtx_lock(&sc->sc_mtx);
	}
	/*
	 * Stopping: the requests still queued fail, and what the cache held
	 * is lost, as at power off.  g_vcache_start() fails those that come
	 * later.
	 */
	while ((bp = bioq_takefirst(&sc->sc_queue)) != NULL) {
		sc->sc_nqueued--;
		mtx_unlock(&sc->sc_mtx);
		g_io_deliver(bp, ENXIO);
		mtx_lock(&sc->sc_mtx);
	}
	wakeup(&sc->sc_nqueued);
	wakeup(&sc->sc_nparked);
	g_vcache_drop_all(sc);
	sc->sc_stopped = true;
	wakeup(&sc->sc_stopped);
	mtx_unlock(&sc->sc_mtx);
	kthread_exit();
}

static void
g_vcache_start(struct bio *bp)
{
	struct g_geom *gp = bp->bio_to->geom;
	struct g_vcache_softc *sc = gp->softc;
	struct bio *cbp;

	switch (bp->bio_cmd) {
	case BIO_GETATTR:
		/* BIO_DELETE is refused, so a TRIM is never offered. */
		if (g_handleattr_int(bp, "GEOM::candelete", 0))
			return;
		/* The other attributes are the provider below's. */
		if ((cbp = g_clone_bio(bp)) == NULL) {
			g_io_deliver(bp, ENOMEM);
			return;
		}
		cbp->bio_done = g_std_done;
		g_io_request(cbp, LIST_FIRST(&gp->consumer));
		return;
	case BIO_READ:
	case BIO_WRITE:
	case BIO_FLUSH:
		mtx_lock(&sc->sc_mtx);
		if (sc->sc_stop) {
			/* The worker is gone or going: power is off. */
			mtx_unlock(&sc->sc_mtx);
			g_io_deliver(bp, ENXIO);
			return;
		}
		bioq_insert_tail(&sc->sc_queue, bp);
		sc->sc_nqueued++;
		wakeup(sc);
		wakeup(&sc->sc_nqueued);
		mtx_unlock(&sc->sc_mtx);
		return;
	default:
		g_io_deliver(bp, EOPNOTSUPP);
		return;
	}
}

/*
 * G_VCACHE_IOC_PARK: stay in the provider's ioctl until a signal, whether
 * or not the geom stops.  devfs finishes destroying a device only once no
 * thread is in its methods, and g_dev keeps its access to the provider
 * until then, so a geom destroyed while a thread is parked stays listed.
 * The softc stays too: it is freed when the provider goes, after that.
 * EINTR, never a restart (which would park again).
 */
static int
g_vcache_park(struct g_vcache_softc *sc)
{
	int error;

	mtx_lock(&sc->sc_mtx);
	sc->sc_nparked++;
	wakeup(&sc->sc_nparked);
	do
		error = msleep(&sc->sc_nparked, &sc->sc_mtx, PRIBIO | PCATCH,
		    "vcache:p", 0);
	while (error == 0);
	sc->sc_nparked--;
	mtx_unlock(&sc->sc_mtx);
	return (EINTR);
}

/*
 * G_VCACHE_IOC_WAITQ: sleep until at least that many requests are queued
 * (a test's event that its request is held), or the geom stops.
 * G_VCACHE_IOC_WAITPARK: the same for threads parked.  The sleep is the
 * caller's, and a signal ends it.
 */
static int
g_vcache_ioctl(struct g_provider *pp, u_long cmd, void *data,
    int fflag __unused, struct thread *td __unused)
{
	struct g_vcache_softc *sc = pp->geom->softc;
	uint64_t *count;
	int error, n;

	if (cmd != G_VCACHE_IOC_WAITQ && cmd != G_VCACHE_IOC_PARK &&
	    cmd != G_VCACHE_IOC_WAITPARK)
		return (ENOIOCTL);
	if (sc == NULL)
		return (ENXIO);
	if (cmd == G_VCACHE_IOC_PARK)
		return (g_vcache_park(sc));
	n = *(int *)data;
	if (n < 1)
		return (EINVAL);
	count = cmd == G_VCACHE_IOC_WAITQ ? &sc->sc_nqueued : &sc->sc_nparked;
	error = 0;
	mtx_lock(&sc->sc_mtx);
	while (error == 0 && *count < (uint64_t)n && !sc->sc_stop)
		error = msleep(count, &sc->sc_mtx, PRIBIO | PCATCH,
		    cmd == G_VCACHE_IOC_WAITQ ? "vcache:q" : "vcache:P", 0);
	if (error == 0 && *count < (uint64_t)n)
		error = ENXIO;
	mtx_unlock(&sc->sc_mtx);
	return (error);
}

static int
g_vcache_access(struct g_provider *pp, int dr, int dw, int de)
{

	return (g_access(LIST_FIRST(&pp->geom->consumer), dr, dw, de));
}

/*
 * Hand a verb to the worker and wait for it (the g_event thread, with the
 * topology lock).  A verb may write below (a seeded cut, passthrough on)
 * while no one has the provider open, so the consumer holds write access
 * for its duration.
 *
 * A geom destroyed with "force" stays listed while its provider is open,
 * or until g_dev drops a destroyed device's access from a later event,
 * but its worker is gone: nothing would take the verb, and the g_event
 * thread waiting here would stop all of GEOM.  The verb fails with ENXIO,
 * as an I/O request does, power being off.
 *
 * A verb and g_vcache_stop() never overlap: both run as GEOM events (a
 * verb and a destroy are ctl requests, an orphan comes from the event
 * loop), so the g_event thread runs one at a time, and stop waits for the
 * worker to exit before it returns.  Holding the topology lock is not what
 * orders them: g_access() below may drop it in g_topology_sleep().
 * g_is_geom_thread() also accepts g_up and g_down, but neither takes the
 * topology lock, so the two assertions below together pin the event thread.
 * sc_stop is written with the topology lock and sc_mtx held.
 */
static int
g_vcache_cmd(struct g_geom *gp, enum g_vcache_cmd cmd, uint64_t seed)
{
	struct g_vcache_softc *sc = gp->softc;
	struct g_consumer *cp = LIST_FIRST(&gp->consumer);
	int error;

	g_topology_assert();
	KASSERT(g_is_geom_thread(curthread),
	    ("g_vcache: verb %d off a GEOM thread", cmd));
	if (sc->sc_stop)
		return (ENXIO);
	if ((error = g_access(cp, 0, 1, 0)) != 0)
		return (error);
	mtx_lock(&sc->sc_mtx);
	while (sc->sc_cmd != G_VCACHE_CMD_NONE)
		msleep(&sc->sc_cmd, &sc->sc_mtx, PRIBIO, "vcache:c", 0);
	sc->sc_cmd = cmd;
	sc->sc_seed = seed;
	wakeup(sc);
	while (sc->sc_cmd != G_VCACHE_CMD_NONE)
		msleep(&sc->sc_cmd, &sc->sc_mtx, PRIBIO, "vcache:c", 0);
	error = sc->sc_cmd_error;
	mtx_unlock(&sc->sc_mtx);
	(void)g_access(cp, 0, -1, 0);
	return (error);
}

/*
 * Stop the worker, on the g_event thread: from a ctl destroy or an orphan.
 * (destroy_geom is reached only from g_unload_class() at a module unload,
 * and the class is compiled in with no module.)  On that thread stop
 * cannot begin while a verb is pending; see g_vcache_cmd().
 */
static void
g_vcache_stop(struct g_vcache_softc *sc)
{

	g_topology_assert();
	KASSERT(g_is_geom_thread(curthread),
	    ("g_vcache: stop off a GEOM thread"));
	mtx_lock(&sc->sc_mtx);
	KASSERT(sc->sc_cmd == G_VCACHE_CMD_NONE,
	    ("g_vcache: stop with verb %d pending", sc->sc_cmd));
	sc->sc_stop = true;
	wakeup(sc);
	while (!sc->sc_stopped)
		msleep(&sc->sc_stopped, &sc->sc_mtx, PRIBIO, "vcache:s", 0);
	mtx_unlock(&sc->sc_mtx);
}

static int
g_vcache_destroy(struct g_geom *gp, bool force)
{
	struct g_vcache_softc *sc = gp->softc;
	struct g_provider *pp;

	g_topology_assert();
	if (sc == NULL)
		return (ENXIO);
	pp = LIST_FIRST(&gp->provider);
	if (pp != NULL && (pp->acr != 0 || pp->acw != 0 || pp->ace != 0) &&
	    !force)
		return (EBUSY);
	g_vcache_stop(sc);
	g_wither_geom(gp, ENXIO);
	return (0);
}

static void
g_vcache_providergone(struct g_provider *pp)
{
	struct g_vcache_softc *sc = pp->geom->softc;

	pp->geom->softc = NULL;
	mtx_destroy(&sc->sc_mtx);
	free(sc, M_VCACHE);
}

static void
g_vcache_orphan(struct g_consumer *cp)
{

	g_topology_assert();
	(void)g_vcache_destroy(cp->geom, true);
}

static int
g_vcache_destroy_geom(struct gctl_req *req __unused, struct g_class *mp __unused,
    struct g_geom *gp)
{

	return (g_vcache_destroy(gp, false));
}

static void
g_vcache_ctl_create(struct gctl_req *req, struct g_class *mp)
{
	struct g_vcache_softc *sc;
	struct g_provider *pp, *newpp;
	struct g_consumer *cp;
	struct g_geom *gp;
	intmax_t *size;
	char name[64];
	int error;

	pp = gctl_get_provider(req, "arg0");
	if (pp == NULL)
		return;
	size = gctl_get_paraml(req, "size", sizeof(*size));
	if (size == NULL)
		return;
	if (*size < (intmax_t)pp->sectorsize || *size % pp->sectorsize != 0) {
		gctl_error(req, "Invalid size %jd for provider %s.", *size,
		    pp->name);
		return;
	}
	if (snprintf(name, sizeof(name), "%s%s", pp->name, G_VCACHE_SUFFIX) >=
	    (int)sizeof(name)) {
		gctl_error(req, "Invalid provider name.");
		return;
	}
	LIST_FOREACH(gp, &mp->geom, geom)
		if (strcmp(gp->name, name) == 0) {
			gctl_error(req, "Provider %s already exists.", name);
			return;
		}
	gp = g_new_geom(mp, name);
	sc = malloc(sizeof(*sc), M_VCACHE, M_WAITOK | M_ZERO);
	mtx_init(&sc->sc_mtx, "g_vcache", NULL, MTX_DEF);
	bioq_init(&sc->sc_queue);
	RB_INIT(&sc->sc_tree);
	TAILQ_INIT(&sc->sc_order);
	sc->sc_secsize = pp->sectorsize;
	sc->sc_maxrec = *size / pp->sectorsize;
	gp->softc = sc;

	cp = g_new_consumer(gp);
	if ((error = g_attach(cp, pp)) != 0) {
		gctl_error(req, "Cannot attach to provider %s.", pp->name);
		g_destroy_consumer(cp);
		gp->softc = NULL;
		mtx_destroy(&sc->sc_mtx);
		free(sc, M_VCACHE);
		g_destroy_geom(gp);
		return;
	}
	error = kthread_add(g_vcache_worker, gp, NULL, NULL, 0, 0,
	    "g_vcache %s", pp->name);
	if (error != 0) {
		gctl_error(req, "Cannot start the worker (error=%d).", error);
		g_detach(cp);
		g_destroy_consumer(cp);
		gp->softc = NULL;
		mtx_destroy(&sc->sc_mtx);
		free(sc, M_VCACHE);
		g_destroy_geom(gp);
		return;
	}
	newpp = g_new_providerf(gp, "%s", gp->name);
	newpp->mediasize = pp->mediasize;
	newpp->sectorsize = pp->sectorsize;
	newpp->stripesize = pp->stripesize;
	newpp->stripeoffset = pp->stripeoffset;
	g_error_provider(newpp, 0);
}

static struct g_geom *
g_vcache_find(struct gctl_req *req, struct g_class *mp)
{
	struct g_geom *gp;
	const char *name;

	name = gctl_get_asciiparam(req, "arg0");
	if (name == NULL) {
		gctl_error(req, "No 'arg0' argument.");
		return (NULL);
	}
	if (strncmp(name, _PATH_DEV, strlen(_PATH_DEV)) == 0)
		name += strlen(_PATH_DEV);
	LIST_FOREACH(gp, &mp->geom, geom)
		if (strcmp(gp->name, name) == 0 && gp->softc != NULL)
			return (gp);
	gctl_error(req, "Device %s is invalid.", name);
	return (NULL);
}

static void
g_vcache_config(struct gctl_req *req, struct g_class *mp, const char *verb)
{
	struct g_geom *gp;
	const char *mode;
	uint32_t *version;
	intmax_t *seed;
	int *flag, error;

	g_topology_assert();
	version = gctl_get_paraml(req, "version", sizeof(*version));
	if (version == NULL)
		return;
	if (*version != G_VCACHE_VERSION) {
		gctl_error(req, "Userland and kernel parts are out of sync.");
		return;
	}
	if (strcmp(verb, "create") == 0) {
		g_vcache_ctl_create(req, mp);
		return;
	}
	if ((gp = g_vcache_find(req, mp)) == NULL)
		return;
	if (strcmp(verb, "destroy") == 0) {
		flag = gctl_get_paraml(req, "force", sizeof(*flag));
		if (flag == NULL)
			return;
		error = g_vcache_destroy(gp, *flag != 0);
	} else if (strcmp(verb, "cut") == 0) {
		mode = gctl_get_asciiparam(req, "mode");
		if (mode != NULL && strcmp(mode, "drop") == 0)
			error = g_vcache_cmd(gp, G_VCACHE_CMD_CUT_DROP, 0);
		else if (mode != NULL && strcmp(mode, "reorder") == 0) {
			seed = gctl_get_paraml(req, "seed", sizeof(*seed));
			if (seed == NULL)
				return;
			error = g_vcache_cmd(gp, G_VCACHE_CMD_CUT_REORDER,
			    (uint64_t)*seed);
		} else {
			gctl_error(req, "Invalid 'mode' argument.");
			return;
		}
	} else if (strcmp(verb, "rearm") == 0)
		error = g_vcache_cmd(gp, G_VCACHE_CMD_REARM, 0);
	else if (strcmp(verb, "passthrough") == 0) {
		flag = gctl_get_paraml(req, "on", sizeof(*flag));
		if (flag == NULL)
			return;
		error = g_vcache_cmd(gp, *flag != 0 ?
		    G_VCACHE_CMD_PASSTHROUGH_ON : G_VCACHE_CMD_PASSTHROUGH_OFF,
		    0);
	} else if (strcmp(verb, "hold") == 0) {
		flag = gctl_get_paraml(req, "on", sizeof(*flag));
		if (flag == NULL)
			return;
		error = g_vcache_cmd(gp, *flag != 0 ? G_VCACHE_CMD_HOLD_ON :
		    G_VCACHE_CMD_HOLD_OFF, 0);
	} else {
		gctl_error(req, "Unknown verb.");
		return;
	}
	if (error != 0)
		gctl_error(req, "%s %s: error %d.", verb, gp->name, error);
}

static void
g_vcache_dumpconf(struct sbuf *sb, const char *indent, struct g_geom *gp,
    struct g_consumer *cp, struct g_provider *pp)
{
	struct g_vcache_softc *sc = gp->softc;

	if (pp != NULL || cp != NULL || sc == NULL)
		return;
	mtx_lock(&sc->sc_mtx);
	sbuf_printf(sb, "%s<Capacity>%ju</Capacity>\n", indent,
	    (uintmax_t)sc->sc_maxrec);
	sbuf_printf(sb, "%s<Cached>%ju</Cached>\n", indent,
	    (uintmax_t)sc->sc_nrec);
	sbuf_printf(sb, "%s<Cut>%d</Cut>\n", indent, sc->sc_cut);
	sbuf_printf(sb, "%s<Passthrough>%d</Passthrough>\n", indent,
	    sc->sc_passthrough);
	sbuf_printf(sb, "%s<Hold>%d</Hold>\n", indent, sc->sc_hold);
	sbuf_printf(sb, "%s<Queued>%ju</Queued>\n", indent,
	    (uintmax_t)sc->sc_nqueued);
	sbuf_printf(sb, "%s<Flushes>%ju</Flushes>\n", indent,
	    (uintmax_t)sc->sc_flushes);
	sbuf_printf(sb, "%s<Writebacks>%ju</Writebacks>\n", indent,
	    (uintmax_t)sc->sc_writebacks);
	sbuf_printf(sb, "%s<Cuts>%ju</Cuts>\n", indent,
	    (uintmax_t)sc->sc_cuts);
	sbuf_printf(sb, "%s<Landed>%ju</Landed>\n", indent,
	    (uintmax_t)sc->sc_landed);
	mtx_unlock(&sc->sc_mtx);
}

DECLARE_GEOM_CLASS(g_vcache_class, g_vcache);
