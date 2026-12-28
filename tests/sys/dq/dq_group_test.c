/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * The identity group (C10, D243): every object of one identity (di_dev,
 * di_ino) on a queue presents one size and one set of attributes (mode,
 * owner, flags, times), and a change through one of them is seen through
 * the others, as two descriptors of one vnode see it.  The answers are
 * applied by the numbers the queue gives them in the controller's order,
 * so a waiter that applies an older answer late does not take a newer one
 * back.  Each case pairs two opens of a served file with two opens of a
 * plain file (the control: one vnode).
 *
 * The objects are served from a backing file through dq_serve_file()
 * (libdqtest's dqt_mint_backing): its replies carry post-operation
 * attributes, as libdq's controllers send them.
 */

#include <sys/param.h>
#include <sys/event.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "dqt.h"

#define	LEN		(3 * 4096)
#define	PAST_SEC	978307200	/* 2001-01-01T00:00:00Z */

static unsigned char data[LEN];
static char bpath[DQT_PATH_MAX], cpath[DQT_PATH_MAX];

/* Two served siblings a, b of one backing file; two opens of a control. */
struct grp {
	struct dqt_ctl	 c;
	struct dqt_object *a, *b;
	int		 backing;
	int		 control;
	int		 ca, cb;
};

static void
grp_init_pol(struct grp *g, unsigned seed, const struct dq_policy *pol)
{

	dqt_fill(data, sizeof(data), seed);
	g->backing = dqt_make_rw("backing", data, sizeof(data), bpath,
	    sizeof(bpath));
	g->control = dqt_make_rw("control", data, sizeof(data), cpath,
	    sizeof(cpath));
	g->ca = open(cpath, O_RDWR);
	g->cb = open(cpath, O_RDWR);
	ATF_REQUIRE(g->ca != -1 && g->cb != -1);
	dqt_init(&g->c);
	g->a = dqt_mint_backing(&g->c, g->backing, bpath, pol, DQ_MINT_F_WRITE);
	g->b = dqt_mint_backing(&g->c, g->backing, bpath, pol, DQ_MINT_F_WRITE);
}

static void
grp_init(struct grp *g, unsigned seed)
{

	grp_init_pol(g, seed, NULL);
}

static void
grp_fini(struct grp *g)
{

	dqt_fini(&g->c);
	(void)close(g->ca);
	(void)close(g->cb);
	(void)close(g->control);
	(void)close(g->backing);
}

/* One operation on one descriptor, in a forked requester. */
enum gop { G_FUTIMENS, G_FCHMOD, G_FCHOWN, G_FCHFLAGS, G_PREAD, G_PWRITE,
    G_FTRUNCATE, G_FSTAT };

struct gop_arg {
	int		 fd;
	enum gop	 op;
	off_t		 off;
	size_t		 len;
	long		 v;
};

struct gop_res {
	long		 rv;
	int		 err;
	struct stat	 st;
};

static void
child_gop(void *arg, void *result)
{
	struct gop_arg *a = arg;
	struct gop_res *r = result;
	struct timespec ts[2];
	char buf[4096];

	memset(buf, 'g', sizeof(buf));
	errno = 0;
	switch (a->op) {
	case G_FUTIMENS:
		ts[0].tv_sec = ts[1].tv_sec = a->v;
		ts[0].tv_nsec = ts[1].tv_nsec = 0;
		r->rv = futimens(a->fd, ts);
		break;
	case G_FCHMOD:
		r->rv = fchmod(a->fd, (mode_t)a->v);
		break;
	case G_FCHOWN:
		r->rv = fchown(a->fd, (uid_t)a->v, (gid_t)(a->v + 1));
		break;
	case G_FCHFLAGS:
		r->rv = fchflags(a->fd, (u_long)a->v);
		break;
	case G_PREAD:
		r->rv = pread(a->fd, buf, MIN(a->len, sizeof(buf)), a->off);
		break;
	case G_PWRITE:
		r->rv = pwrite(a->fd, buf, MIN(a->len, sizeof(buf)), a->off);
		break;
	case G_FTRUNCATE:
		r->rv = ftruncate(a->fd, a->off);
		break;
	case G_FSTAT:
		r->rv = fstat(a->fd, &r->st);
		break;
	}
	r->err = r->rv == -1 ? errno : 0;
}

static struct gop_res
gop(int fd, enum gop op, off_t off, size_t len, long v)
{
	struct gop_arg a;
	struct gop_res r;

	memset(&a, 0, sizeof(a));
	a.fd = fd;
	a.op = op;
	a.off = off;
	a.len = len;
	a.v = v;
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_gop, &a, &r, sizeof(r));
	return (r);
}

static void
gop_ok(int fd, enum gop op, off_t off, size_t len, long v)
{
	struct gop_res r;

	r = gop(fd, op, off, len, v);
	ATF_REQUIRE_MSG(r.rv != -1, "op %d on fd %d: %s", op, fd,
	    strerror(r.err));
}

/* fstat in the controller process: no event without DQ_EVENTS_GETATTR. */
static struct stat
st_of(int fd)
{
	struct stat st;

	ATF_REQUIRE_EQ(0, fstat(fd, &st));
	return (st);
}

static int
watch(int fd, u_int notes)
{
	struct kevent kev;
	int kq;

	kq = kqueue();
	ATF_REQUIRE(kq != -1);
	EV_SET(&kev, fd, EVFILT_VNODE, EV_ADD | EV_CLEAR, notes, 0, NULL);
	ATF_REQUIRE_EQ(0, kevent(kq, &kev, 1, NULL, 0, NULL));
	return (kq);
}

/* The notes that arrived until want did, or ms passed. */
static u_int
notes_until(int kq, u_int want, int ms)
{
	struct kevent kev;
	struct timespec ts;
	u_int got;

	got = 0;
	ts.tv_sec = ms / 1000;
	ts.tv_nsec = (ms % 1000) * 1000000L;
	while ((got & want) != want &&
	    kevent(kq, NULL, 0, &kev, 1, &ts) == 1)
		got |= kev.fflags;
	return (got);
}

ATF_TC(sibling_utimes_backdate);
ATF_TC_HEAD(sibling_utimes_backdate, tc)
{
	atf_tc_set_md_var(tc, "descr", "C10 (R4-M1): futimens(2) to "
	    "2001-01-01 through one open is the access and modification time "
	    "every other open of the file shows, as on a vnode; an absolute "
	    "time may be earlier than the one it replaces");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(sibling_utimes_backdate, tc)
{
	struct grp g;
	struct stat cs, ss;

	grp_init(&g, 1);
	gop_ok(g.ca, G_FUTIMENS, 0, 0, PAST_SEC);
	gop_ok(g.a->fd, G_FUTIMENS, 0, 0, PAST_SEC);
	cs = st_of(g.cb);
	ss = st_of(g.b->fd);
	ATF_REQUIRE_EQ(PAST_SEC, cs.st_mtim.tv_sec);
	ATF_CHECK_EQ_MSG(cs.st_mtim.tv_sec, ss.st_mtim.tv_sec, "the sibling's "
	    "mtime %jd, the control's %jd", (intmax_t)ss.st_mtim.tv_sec,
	    (intmax_t)cs.st_mtim.tv_sec);
	ATF_CHECK_EQ_MSG(cs.st_atim.tv_sec, ss.st_atim.tv_sec, "the sibling's "
	    "atime %jd, the control's %jd", (intmax_t)ss.st_atim.tv_sec,
	    (intmax_t)cs.st_atim.tv_sec);
	grp_fini(&g);
}

/* An attribute set through a, read through b; the control the same. */
static void
attr_case(unsigned seed, enum gop op, long v)
{
	struct grp g;
	struct stat cs, ss;

	grp_init(&g, seed);
	gop_ok(g.ca, op, 0, 0, v);
	gop_ok(g.a->fd, op, 0, 0, v);
	cs = st_of(g.cb);
	ss = st_of(g.b->fd);
	ATF_CHECK_EQ_MSG(cs.st_mode, ss.st_mode, "mode: sibling %#o, control "
	    "%#o", ss.st_mode, cs.st_mode);
	ATF_CHECK_EQ_MSG(cs.st_uid, ss.st_uid, "uid: sibling %u, control %u",
	    ss.st_uid, cs.st_uid);
	ATF_CHECK_EQ_MSG(cs.st_gid, ss.st_gid, "gid: sibling %u, control %u",
	    ss.st_gid, cs.st_gid);
	ATF_CHECK_EQ_MSG(cs.st_flags, ss.st_flags, "flags: sibling %#x, "
	    "control %#x", ss.st_flags, cs.st_flags);
	/* And through the object the change went through. */
	ss = st_of(g.a->fd);
	ATF_CHECK_EQ(cs.st_mode, ss.st_mode);
	ATF_CHECK_EQ(cs.st_uid, ss.st_uid);
	ATF_CHECK_EQ(cs.st_flags, ss.st_flags);
	grp_fini(&g);
}

ATF_TC(sibling_chmod);
ATF_TC_HEAD(sibling_chmod, tc)
{
	atf_tc_set_md_var(tc, "descr", "C10 (R4-M1): fchmod(0600) through one "
	    "open is the mode another open's fstat shows, as on a vnode");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(sibling_chmod, tc)
{

	attr_case(2, G_FCHMOD, 0600);
}

ATF_TC(sibling_fchown);
ATF_TC_HEAD(sibling_fchown, tc)
{
	atf_tc_set_md_var(tc, "descr", "C10 (R4-M1): fchown(1234, 1235) "
	    "through one open is the owner another open's fstat shows");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(sibling_fchown, tc)
{

	attr_case(3, G_FCHOWN, 1234);
}

ATF_TC(sibling_fchflags);
ATF_TC_HEAD(sibling_fchflags, tc)
{
	atf_tc_set_md_var(tc, "descr", "C10 (R4-M1): fchflags(UF_NODUMP) "
	    "through one open is the flags another open's fstat shows");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(sibling_fchflags, tc)
{

	attr_case(4, G_FCHFLAGS, UF_NODUMP);
}

/* b watches NOTE_READ; a reads one byte; b's kevent fires. */
static void
note_read_case(unsigned seed, bool cached)
{
	struct dq_policy pol;
	struct grp g;
	u_int cgot, sgot;
	int ckq, skq;

	dqt_policy_write(&pol);
	if (cached)
		pol.dp_cache = DQ_CACHE_DATA;
	grp_init_pol(&g, seed, &pol);
	if (cached)	/* the page is resident: the read below is cached */
		gop_ok(g.a->fd, G_PREAD, 0, 1, 0);
	ckq = watch(g.cb, NOTE_READ);
	skq = watch(g.b->fd, NOTE_READ);
	gop_ok(g.ca, G_PREAD, 0, 1, 0);
	gop_ok(g.a->fd, G_PREAD, 0, 1, 0);
	cgot = notes_until(ckq, NOTE_READ, DQT_WAIT_MS);
	sgot = notes_until(skq, NOTE_READ, DQT_WAIT_MS);
	ATF_REQUIRE_EQ(NOTE_READ, cgot);
	ATF_CHECK_EQ_MSG(NOTE_READ, sgot, "%s: the sibling's notes %#x",
	    cached ? "a read from the pages" : "a READ answered", sgot);
	(void)close(ckq);
	(void)close(skq);
	grp_fini(&g);
}

ATF_TC(sibling_note_read);
ATF_TC_HEAD(sibling_note_read, tc)
{
	atf_tc_set_md_var(tc, "descr", "C10 (R5-M2): a read(2) through one "
	    "open raises NOTE_READ on another open's EVFILT_VNODE knote, as a "
	    "vnode raises it on all its knotes; answered and from DATA-cached "
	    "pages");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(sibling_note_read, tc)
{

	note_read_case(5, false);
	note_read_case(6, true);
}

ATF_TC(cached_read_atime);
ATF_TC_HEAD(cached_read_atime, tc)
{
	atf_tc_set_md_var(tc, "descr", "C10 (R5-L3): with dp_cache DATA and "
	    "GETATTR off, a read(2) served from the pages moves st_atime after "
	    "it was set into the past, through the reader and its sibling, as "
	    "on a vnode");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cached_read_atime, tc)
{
	struct dq_policy pol;
	struct grp g;
	struct stat cs, ss, bs;

	dqt_policy_write(&pol);
	pol.dp_cache = DQ_CACHE_DATA;
	grp_init_pol(&g, 7, &pol);
	gop_ok(g.a->fd, G_PREAD, 0, 1, 0);	/* the page in */
	gop_ok(g.ca, G_FUTIMENS, 0, 0, PAST_SEC);
	gop_ok(g.a->fd, G_FUTIMENS, 0, 0, PAST_SEC);
	ATF_REQUIRE_EQ(PAST_SEC, st_of(g.a->fd).st_atim.tv_sec);
	gop_ok(g.ca, G_PREAD, 0, 1, 0);
	gop_ok(g.a->fd, G_PREAD, 0, 1, 0);	/* from the page */
	cs = st_of(g.cb);
	ss = st_of(g.a->fd);
	bs = st_of(g.b->fd);
	ATF_REQUIRE(cs.st_atim.tv_sec > PAST_SEC);
	ATF_CHECK_MSG(ss.st_atim.tv_sec > PAST_SEC, "the reader's atime "
	    "stayed %jd", (intmax_t)ss.st_atim.tv_sec);
	ATF_CHECK_MSG(bs.st_atim.tv_sec > PAST_SEC, "the sibling's atime "
	    "stayed %jd", (intmax_t)bs.st_atim.tv_sec);
	grp_fini(&g);
}

ATF_TC(postop_growth_note_extend);
ATF_TC_HEAD(postop_growth_note_extend, tc)
{
	atf_tc_set_md_var(tc, "descr", "C10 (issue 2026-11-17): a write "
	    "inside the file whose reply's post-operation size is larger "
	    "(another party extended the backing file) raises NOTE_EXTEND with "
	    "NOTE_WRITE, on the writer and its sibling");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(postop_growth_note_extend, tc)
{
	struct grp g;
	u_int agot, bgot;
	int akq, bkq;
	char x;

	grp_init(&g, 8);
	akq = watch(g.a->fd, NOTE_WRITE | NOTE_EXTEND);
	bkq = watch(g.b->fd, NOTE_WRITE | NOTE_EXTEND);
	x = 'x';
	ATF_REQUIRE_EQ(1, pwrite(g.backing, &x, 1, 4 * LEN));
	gop_ok(g.a->fd, G_PWRITE, 0, 1, 0);
	agot = notes_until(akq, NOTE_WRITE | NOTE_EXTEND, DQT_WAIT_MS);
	bgot = notes_until(bkq, NOTE_WRITE | NOTE_EXTEND, DQT_WAIT_MS);
	ATF_CHECK_EQ_MSG(NOTE_WRITE | NOTE_EXTEND, agot, "the writer's notes "
	    "%#x", agot);
	ATF_CHECK_EQ_MSG(NOTE_WRITE | NOTE_EXTEND, bgot, "the sibling's notes "
	    "%#x", bgot);
	ATF_CHECK_EQ(4 * LEN + 1, st_of(g.a->fd).st_size);
	ATF_CHECK_EQ(4 * LEN + 1, st_of(g.b->fd).st_size);
	(void)close(akq);
	(void)close(bkq);
	grp_fini(&g);
}

ATF_TC(revoked_sibling_frozen);
ATF_TC_HEAD(revoked_sibling_frozen, tc)
{
	atf_tc_set_md_var(tc, "descr", "C10 (R3-H2): a revoked sibling keeps "
	    "its frozen identity: a write through another open grows that one "
	    "and returns, the revoked one's fstat keeps its size");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(revoked_sibling_frozen, tc)
{
	struct grp g;
	struct gop_res r;

	grp_init(&g, 9);
	ATF_REQUIRE_EQ(0, dq_revoke(g.c.q, g.b->id));
	r = gop(g.a->fd, G_PWRITE, 2 * LEN, 100, 0);
	ATF_CHECK_EQ_MSG(100, r.rv, "the write: %s", strerror(r.err));
	ATF_CHECK_EQ(2 * LEN + 100, st_of(g.a->fd).st_size);
	ATF_CHECK_EQ(LEN, st_of(g.b->fd).st_size);
	grp_fini(&g);
}

/*
 * A GETATTR reply racing a growing write of the same object, the GETATTR
 * answered first (as the backing file was before the write) and the write
 * after, then the reverse (the GETATTR answered after the write, as the
 * file then was): the size never steps back, whichever waiter applies
 * first (they are numbered in the controller's order).
 */
struct race_res {
	long		 wrv;
	int		 werr;
};

ATF_TC(getattr_vs_write_race);
ATF_TC_HEAD(getattr_vs_write_race, tc)
{
	atf_tc_set_md_var(tc, "descr", "C10: a GETATTR answer racing a "
	    "growing write on one object, answered in either order: the size "
	    "never steps back to the GETATTR's when it was answered first");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(getattr_vs_write_race, tc)
{
	struct dq_ident_file id;
	struct dq_policy pol;
	struct dqt_child cw, cs;
	struct gop_arg wa, sa;
	struct gop_res wr, sr;
	struct dqt_ctl *c;
	struct grp g;
	uint64_t gid, wid, woff;
	int order, i;

	for (order = 0; order < 2; order++) {
		dqt_policy_write(&pol);
		pol.dp_events |= DQ_EVENTS_GETATTR;
		grp_init_pol(&g, 10 + order, &pol);
		c = &g.c;
		dqt_hold(c, true);
		memset(&wa, 0, sizeof(wa));
		wa.fd = g.a->fd;
		wa.op = G_PWRITE;
		wa.off = 2 * LEN;
		wa.len = 100;
		memset(&sa, 0, sizeof(sa));
		sa.fd = g.a->fd;
		sa.op = G_FSTAT;
		dqt_spawn(&cs, child_gop, &sa);
		ATF_REQUIRE(dqt_wait_held(c, 1, DQT_WAIT_MS));
		dqt_spawn(&cw, child_gop, &wa);
		ATF_REQUIRE(dqt_wait_held(c, 2, DQT_WAIT_MS));
		gid = wid = 0;
		woff = 0;
		dqt_lock(c);
		for (i = 0; i < 2; i++) {
			if (c->held[i].op == DQ_OP_GETATTR)
				gid = c->held[i].id;
			else if (c->held[i].op == DQ_OP_WRITE) {
				wid = c->held[i].id;
				woff = c->held[i].offset;
			}
		}
		dqt_unlock(c);
		ATF_REQUIRE(gid != 0 && wid != 0);
		id = g.a->ident;
		if (order == 0) {
			/* As the file was before the write. */
			id.di_size = LEN;
			ATF_REQUIRE_EQ(0, dq_reply(c->q, gid, 0, &id,
			    sizeof(id)));
			ATF_REQUIRE_EQ(0, dq_reply_write(c->q, wid, 100, woff));
		} else {
			ATF_REQUIRE_EQ(0, dq_reply_write(c->q, wid, 100, woff));
			/* As the file was after it. */
			id.di_size = 2 * LEN + 100;
			ATF_REQUIRE_EQ(0, dq_reply(c->q, gid, 0, &id,
			    sizeof(id)));
		}
		dqt_collect(&cw, &wr, sizeof(wr));
		dqt_collect(&cs, &sr, sizeof(sr));
		ATF_CHECK_EQ(100, wr.rv);
		ATF_CHECK_EQ(0, sr.rv);
		/* Read locally: GETATTR off. */
		dqt_hold(c, false);
		dqt_policy_write(&pol);
		ATF_REQUIRE_EQ(0, dq_set_policy(c->q, g.a->id, &pol));
		ATF_REQUIRE_EQ(0, dq_set_policy(c->q, g.b->id, &pol));
		ATF_CHECK_EQ_MSG(2 * LEN + 100, st_of(g.a->fd).st_size,
		    "order %d: the size stepped back to %jd", order,
		    (intmax_t)st_of(g.a->fd).st_size);
		ATF_CHECK_EQ(2 * LEN + 100, st_of(g.b->fd).st_size);
		grp_fini(&g);
	}
}

ATF_TC(proofs_bounded);
ATF_TC_HEAD(proofs_bounded, tc)
{
	atf_tc_set_md_var(tc, "descr", "C10 (issue 2026-11-20): writes that "
	    "prove falling ends at rising numbers, answered without "
	    "post-operation sizes, keep no size proof once applied: "
	    "debug.dq.proofs_live does not grow with the write count");
	atf_tc_set_md_var(tc, "require.user", "root");
}
#define	PROOF_WRITES	48
struct proofs_arg {
	int		 fd;
};
static void
child_falling_writes(void *arg, void *result)
{
	struct proofs_arg *a = arg;
	struct dqt_rr *r = result;
	char x;
	int i;

	x = 'p';
	r->rv = 0;
	for (i = 0; i < PROOF_WRITES; i++) {
		if (pwrite(a->fd, &x, 1, (off_t)(PROOF_WRITES - i) * 4096) !=
		    1) {
			r->rv = -1;
			r->err = errno;
			return;
		}
	}
}
ATF_TC_BODY(proofs_bounded, tc)
{
	struct proofs_arg pa;
	struct dqt_child ch;
	struct dqt_rr r;
	struct grp g;
	struct dqt_held h;
	uint64_t after, before;
	int i;

	/*
	 * debug.dq.proofs_live is system-wide: this relies on no other dq
	 * test running at once (dq_group_test is is_exclusive; review 1 L7).
	 */
	dqt_require_fault_knob("debug.dq.proofs_live");
	grp_init(&g, 12);
	before = dqt_counter("debug.dq.proofs_live");
	dqt_hold(&g.c, true);
	pa.fd = g.a->fd;
	dqt_spawn(&ch, child_falling_writes, &pa);
	for (i = 0; i < PROOF_WRITES; i++) {
		ATF_REQUIRE_MSG(dqt_wait_held(&g.c, i + 1, DQT_WAIT_MS),
		    "write %d not posted", i);
		dqt_lock(&g.c);
		h = g.c.held[i];
		dqt_unlock(&g.c);
		ATF_REQUIRE_EQ(DQ_OP_WRITE, h.op);
		/* No post-operation size: only the write's own proof. */
		ATF_REQUIRE_EQ(0, dq_reply_write(g.c.q, h.id, 1, h.offset));
	}
	memset(&r, 0, sizeof(r));
	dqt_collect(&ch, &r, sizeof(r));
	ATF_REQUIRE_EQ_MSG(0, r.rv, "the writes: %s", strerror(r.err));
	after = dqt_counter("debug.dq.proofs_live");
	ATF_CHECK_MSG(after <= before + 1, "%ju proofs kept after %d writes "
	    "(the staircase grows with the writes)", (uintmax_t)(after - before),
	    PROOF_WRITES);
	ATF_CHECK_EQ(PROOF_WRITES * 4096 + 1, st_of(g.a->fd).st_size);
	ATF_CHECK_EQ(PROOF_WRITES * 4096 + 1, st_of(g.b->fd).st_size);
	dqt_hold(&g.c, false);
	grp_fini(&g);
}

ATF_TC(fault_no_walk);
ATF_TC_HEAD(fault_no_walk, tc)
{
	atf_tc_set_md_var(tc, "descr", "C10 (R5-M1): page-ins apply nothing "
	    "and walk no sibling: with 64 siblings, a thousand faults on one "
	    "mapping leave debug.dq.ident_walks unchanged");
	atf_tc_set_md_var(tc, "require.user", "root");
}
#define	FAULTS		1000
#define	NSIBS		64
static void
child_faults(void *arg, void *result)
{
	int fd = *(int *)arg;
	struct dqt_rr *r = result;
	unsigned char *p;
	int i;

	p = mmap(NULL, LEN, PROT_READ, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED) {
		r->rv = -1;
		r->err = errno;
		return;
	}
	r->rv = 0;
	for (i = 0; i < FAULTS; i++) {
		if (dqt_touch(p + (i % 3) * 4096, false, 0, NULL) != 0 ||
		    msync(p, LEN, MS_INVALIDATE) != 0) {
			r->rv = -1;
			r->err = errno;
			break;
		}
	}
	(void)munmap(p, LEN);
}
ATF_TC_BODY(fault_no_walk, tc)
{
	struct dq_policy pol;
	struct dqt_rr r;
	struct grp g;
	uint64_t walks, obj;
	unsigned reads;
	int fds[NSIBS], i;

	dqt_require_fault_knob("debug.dq.ident_walks");
	grp_init(&g, 13);
	dqt_policy_write(&pol);
	for (i = 0; i < NSIBS; i++)
		ATF_REQUIRE_MSG(dq_mint_file(g.c.q, &g.a->ident, &pol, &obj,
		    &fds[i], NULL) == 0, "sibling %d: %s", i, strerror(errno));
	walks = dqt_counter("debug.dq.ident_walks");
	dqt_lock(&g.c);
	reads = g.a->reads;
	dqt_unlock(&g.c);
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_faults, &g.a->fd, &r, sizeof(r));
	ATF_REQUIRE_EQ_MSG(0, r.rv, "the faults: %s", strerror(r.err));
	dqt_lock(&g.c);
	reads = g.a->reads - reads;
	dqt_unlock(&g.c);
	ATF_CHECK_MSG(reads >= FAULTS / 2, "only %u page-ins", reads);
	ATF_CHECK_EQ_MSG(walks, dqt_counter("debug.dq.ident_walks"),
	    "%ju sibling walks during the faults",
	    (uintmax_t)(dqt_counter("debug.dq.ident_walks") - walks));
	for (i = 0; i < NSIBS; i++)
		(void)close(fds[i]);
	grp_fini(&g);
}

/*
 * The order two waiters apply their answers in, forced (R4-L4): DTrace
 * chill()s the waiter that must apply second at dq:::ident-apply-start,
 * which fires at the entry of the apply with no lock held, so only that
 * thread is delayed.  The applies are traced (dq:::ident-apply on the
 * object the answer was for), so the case reports the order that ran.
 * Without the probe (a kernel before C10) nothing is forced: the replies
 * are still ordered, the applies are not, and the case says so.
 */
struct chill {
	pid_t		 pid;
	int		 out;
	bool		 armed;
	char		 log[2048];
};

extern char **environ;

static void
chill_start(struct chill *ch, pid_t target)
{
	posix_spawn_file_actions_t fa;
	struct pollfd pfd;
	char script[512], *argv[6];
	size_t n;
	ssize_t got;
	int p[2];

	memset(ch, 0, sizeof(*ch));
	ch->pid = -1;
	ch->out = -1;
	(void)snprintf(script, sizeof(script),
	    "BEGIN { printf(\"ARMED\\n\"); } "
	    "dq:::ident-apply-start /pid == %d/ { chill(200000000); } "
	    "dq:::ident-apply /arg3 == 0/ { printf(\"APPLY %%d %%d\\n\", pid, "
	    "arg1); }", (int)target);
	ATF_REQUIRE_EQ(0, pipe(p));
	ATF_REQUIRE_EQ(0, posix_spawn_file_actions_init(&fa));
	ATF_REQUIRE_EQ(0, posix_spawn_file_actions_adddup2(&fa, p[1], 1));
	ATF_REQUIRE_EQ(0, posix_spawn_file_actions_adddup2(&fa, p[1], 2));
	ATF_REQUIRE_EQ(0, posix_spawn_file_actions_addclose(&fa, p[0]));
	argv[0] = __DECONST(char *, "dtrace");
	argv[1] = __DECONST(char *, "-w");
	argv[2] = __DECONST(char *, "-q");
	argv[3] = __DECONST(char *, "-n");
	argv[4] = script;
	argv[5] = NULL;
	ATF_REQUIRE_EQ(0, posix_spawn(&ch->pid, "/usr/sbin/dtrace", &fa, NULL,
	    argv, environ));
	(void)posix_spawn_file_actions_destroy(&fa);
	(void)close(p[1]);
	ch->out = p[0];
	/* Until it says ARMED, or exits (no probe), or the bound passes. */
	n = 0;
	pfd.fd = ch->out;
	pfd.events = POLLIN;
	while (n < sizeof(ch->log) - 1 && strstr(ch->log, "ARMED") == NULL &&
	    poll(&pfd, 1, 4 * DQT_WAIT_MS) == 1) {
		got = read(ch->out, ch->log + n, sizeof(ch->log) - 1 - n);
		if (got <= 0)
			break;
		n += (size_t)got;
		ch->log[n] = '\0';
	}
	ch->armed = strstr(ch->log, "ARMED") != NULL;
}

/* Stop the tracer; the pids whose applies it saw, in order (up to 4). */
static int
chill_stop(struct chill *ch, pid_t *order, int max)
{
	char *line, *next, *pos;
	size_t n;
	ssize_t got;
	int k, status, pid, seq;

	if (ch->pid == -1)
		return (0);
	(void)kill(ch->pid, SIGINT);
	n = strlen(ch->log);
	while (n < sizeof(ch->log) - 1 &&
	    (got = read(ch->out, ch->log + n, sizeof(ch->log) - 1 - n)) > 0)
		n += (size_t)got;
	ch->log[n] = '\0';
	(void)waitpid(ch->pid, &status, 0);
	(void)close(ch->out);
	k = 0;
	for (line = ch->log; line != NULL && k < max; line = next) {
		next = strchr(line, '\n');
		if (next != NULL)
			*next++ = '\0';
		pos = strstr(line, "APPLY ");
		if (pos != NULL && sscanf(pos, "APPLY %d %d", &pid, &seq) == 2)
			order[k++] = pid;
	}
	return (k);
}

/*
 * Two requesters whose answers the supervisor gives in a chosen order,
 * applied in a chosen order: first, second are the requesters in the
 * supervisor's order; the waiter of late (0: first, 1: second) is held at
 * its apply.  answer(i) gives requester i's answer, doing on the backing
 * file what the answer says.
 */
struct ordered {
	struct grp	*g;
	struct gop_arg	 arg[2];
	uint64_t	 id[2];
	uint64_t	 off[2];
	uint32_t	 op[2];
};
typedef void (*answer_fn)(struct ordered *, int);

static const char *
ordered_run(struct ordered *od, answer_fn answer, int late, char *note,
    size_t notelen)
{
	struct dqt_child ch[2];
	struct gop_res res[2];
	struct chill cl;
	pid_t order[4];
	int i, k;

	dqt_hold(&od->g->c, true);
	for (i = 0; i < 2; i++) {
		dqt_spawn(&ch[i], child_gop, &od->arg[i]);
		ATF_REQUIRE(dqt_wait_held(&od->g->c, i + 1, DQT_WAIT_MS));
		dqt_lock(&od->g->c);
		od->id[i] = od->g->c.held[i].id;
		od->off[i] = od->g->c.held[i].offset;
		od->op[i] = od->g->c.held[i].op;
		dqt_unlock(&od->g->c);
	}
	chill_start(&cl, ch[late].pid);
	answer(od, 0);
	answer(od, 1);
	for (i = 0; i < 2; i++) {
		memset(&res[i], 0, sizeof(res[i]));
		dqt_collect(&ch[i], &res[i], sizeof(res[i]));
		ATF_CHECK_MSG(res[i].rv != -1, "requester %d: %s", i,
		    strerror(res[i].err));
	}
	k = chill_stop(&cl, order, nitems(order));
	dqt_hold(&od->g->c, false);
	if (!cl.armed) {
		(void)snprintf(note, notelen, "applies not forced (no "
		    "dq:::ident-apply-start): replies ordered only");
		return (note);
	}
	(void)snprintf(note, notelen, "applies forced: %s first",
	    k >= 1 && order[0] == ch[late].pid ? "the late waiter (not "
	    "forced after all)" : late == 0 ? "the second answer's" :
	    "the first answer's");
	return (note);
}

/* T: truncate a to TSIZE; W: write 100 bytes through b at WOFF. */
#define	TSIZE		100
#define	WOFF		(2 * LEN)

static void
answer_tw(struct ordered *od, int i)
{
	char buf[100];

	if (od->op[i] == DQ_OP_SETATTR) {
		ATF_REQUIRE_EQ(0, ftruncate(od->g->backing, TSIZE));
		ATF_REQUIRE_EQ(0, dq_reply(od->g->c.q, od->id[i], 0, NULL, 0));
	} else {
		ATF_REQUIRE_EQ(DQ_OP_WRITE, od->op[i]);
		memset(buf, 'w', sizeof(buf));
		ATF_REQUIRE_EQ(100, pwrite(od->g->backing, buf, 100,
		    (off_t)od->off[i]));
		ATF_REQUIRE_EQ(0, dq_reply_write(od->g->c.q, od->id[i], 100,
		    od->off[i]));
	}
}

ATF_TC(size_order_interleavings);
ATF_TC_HEAD(size_order_interleavings, tc)
{
	atf_tc_set_md_var(tc, "descr", "C10 (R3-H1): a truncation through one "
	    "open and an extending write through another, answered T then W "
	    "and W then T, each applied in both orders: every open's size is "
	    "the backing file's");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_BODY(size_order_interleavings, tc)
{
	struct ordered od;
	struct stat bs;
	struct grp g;
	char note[160];
	int sup, late;

	for (sup = 0; sup < 2; sup++) {
		for (late = 0; late < 2; late++) {
			grp_init(&g, 20 + sup * 2 + late);
			memset(&od, 0, sizeof(od));
			od.g = &g;
			/* The supervisor answers arg[0] first. */
			od.arg[sup].fd = g.a->fd;
			od.arg[sup].op = G_FTRUNCATE;
			od.arg[sup].off = TSIZE;
			od.arg[1 - sup].fd = g.b->fd;
			od.arg[1 - sup].op = G_PWRITE;
			od.arg[1 - sup].off = WOFF;
			od.arg[1 - sup].len = 100;
			(void)ordered_run(&od, answer_tw, late, note,
			    sizeof(note));
			ATF_REQUIRE_EQ(0, fstat(g.backing, &bs));
			printf("%s then %s, %s\n", sup == 0 ? "T" : "W",
			    sup == 0 ? "W" : "T", note);
			ATF_CHECK_EQ_MSG(bs.st_size, st_of(g.a->fd).st_size,
			    "%s first, %s: a's size %jd, the file's %jd",
			    sup == 0 ? "T" : "W", note,
			    (intmax_t)st_of(g.a->fd).st_size,
			    (intmax_t)bs.st_size);
			ATF_CHECK_EQ_MSG(bs.st_size, st_of(g.b->fd).st_size,
			    "%s first, %s: b's size %jd, the file's %jd",
			    sup == 0 ? "T" : "W", note,
			    (intmax_t)st_of(g.b->fd).st_size,
			    (intmax_t)bs.st_size);
			grp_fini(&g);
		}
	}
}

/* S: futimens(2001) through a; W: a write through b (mtime stamped). */
static void
answer_sw(struct ordered *od, int i)
{
	char buf[100];

	if (od->op[i] == DQ_OP_SETATTR)
		ATF_REQUIRE_EQ(0, dq_reply(od->g->c.q, od->id[i], 0, NULL, 0));
	else {
		memset(buf, 'w', sizeof(buf));
		ATF_REQUIRE_EQ(100, pwrite(od->g->backing, buf, 100,
		    (off_t)od->off[i]));
		ATF_REQUIRE_EQ(0, dq_reply_write(od->g->c.q, od->id[i], 100,
		    od->off[i]));
	}
}

ATF_TC(attr_order_interleavings);
ATF_TC_HEAD(attr_order_interleavings, tc)
{
	atf_tc_set_md_var(tc, "descr", "C10 (R4-M1): a backdating futimens "
	    "through one open and a write (whose mtime the kernel stamps) "
	    "through another, answered in both orders and applied in both: "
	    "every open's mtime follows the supervisor's order");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_BODY(attr_order_interleavings, tc)
{
	struct ordered od;
	struct stat as, bs;
	struct grp g;
	char note[160];
	int sup, late;

	for (sup = 0; sup < 2; sup++) {
		for (late = 0; late < 2; late++) {
			grp_init(&g, 30 + sup * 2 + late);
			memset(&od, 0, sizeof(od));
			od.g = &g;
			od.arg[sup].fd = g.a->fd;
			od.arg[sup].op = G_FUTIMENS;
			od.arg[sup].v = PAST_SEC;
			od.arg[1 - sup].fd = g.b->fd;
			od.arg[1 - sup].op = G_PWRITE;
			od.arg[1 - sup].off = 0;
			od.arg[1 - sup].len = 100;
			(void)ordered_run(&od, answer_sw, late, note,
			    sizeof(note));
			printf("%s then %s, %s\n", sup == 0 ? "S" : "W",
			    sup == 0 ? "W" : "S", note);
			as = st_of(g.a->fd);
			bs = st_of(g.b->fd);
			if (sup == 0) {
				/* The write's stamp is the newer answer. */
				ATF_CHECK_MSG(as.st_mtim.tv_sec > PAST_SEC,
				    "S first, %s: a's mtime %jd", note,
				    (intmax_t)as.st_mtim.tv_sec);
				ATF_CHECK_MSG(bs.st_mtim.tv_sec > PAST_SEC,
				    "S first, %s: b's mtime %jd", note,
				    (intmax_t)bs.st_mtim.tv_sec);
			} else {
				ATF_CHECK_EQ_MSG(PAST_SEC, as.st_mtim.tv_sec,
				    "W first, %s: a's mtime %jd", note,
				    (intmax_t)as.st_mtim.tv_sec);
				ATF_CHECK_EQ_MSG(PAST_SEC, bs.st_mtim.tv_sec,
				    "W first, %s: b's mtime %jd", note,
				    (intmax_t)bs.st_mtim.tv_sec);
			}
			ATF_CHECK_EQ(as.st_mtim.tv_sec, bs.st_mtim.tv_sec);
			ATF_CHECK_EQ(as.st_mtim.tv_nsec, bs.st_mtim.tv_nsec);
			grp_fini(&g);
		}
	}
}

/*
 * R5-L1: a GETATTR answer and a SETIDENT, both numbered in the order the
 * supervisor gave them, whatever order the GETATTR's waiter applies in.
 * SETIDENT unlinks (nlink 0) and renames (a new path); the GETATTR answer
 * describes the file before that.  SETIDENT then GETATTR: the GETATTR is
 * the last word (nlink 1, the old path).  GETATTR then SETIDENT, the
 * GETATTR applied late (held at its apply): it no longer brings back nlink
 * 1 or the old path.
 */
ATF_TC(getattr_stale_after_setident_nlink);
ATF_TC_HEAD(getattr_stale_after_setident_nlink, tc)
{
	atf_tc_set_md_var(tc, "descr", "C10 (R5-L1): a GETATTR answer older "
	    "than a SETIDENT (nlink 0, a new path), applied after it, brings "
	    "back neither st_nlink 1 nor the old path (fstat, F_KINFO); "
	    "answered after the SETIDENT, it is the last word");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_BODY(getattr_stale_after_setident_nlink, tc)
{
	struct dq_ident_file old, nid;
	struct kinfo_file kif;
	struct dq_policy pol;
	struct dqt_child ch;
	struct gop_arg sa;
	struct gop_res sr;
	struct chill cl;
	struct stat st;
	struct grp g;
	pid_t order[4];
	uint64_t gid;
	int sup;

	for (sup = 0; sup < 2; sup++) {
		dqt_policy_write(&pol);
		pol.dp_events |= DQ_EVENTS_GETATTR;
		grp_init_pol(&g, 40 + sup, &pol);
		old = g.a->ident;
		nid = old;
		nid.di_nlink = 0;
		(void)strlcpy(nid.di_path, "/renamed-by-setident",
		    sizeof(nid.di_path));
		nid.di_pathlen = strlen(nid.di_path);
		dqt_hold(&g.c, true);
		memset(&sa, 0, sizeof(sa));
		sa.fd = g.a->fd;
		sa.op = G_FSTAT;
		dqt_spawn(&ch, child_gop, &sa);
		ATF_REQUIRE(dqt_wait_held(&g.c, 1, DQT_WAIT_MS));
		dqt_lock(&g.c);
		gid = g.c.held[0].id;
		dqt_unlock(&g.c);
		chill_start(&cl, ch.pid);
		if (sup == 0) {
			ATF_REQUIRE_EQ(0, dq_set_ident(g.c.q, g.a->id, &nid));
			ATF_REQUIRE_EQ(0, dq_reply(g.c.q, gid, 0, &old,
			    sizeof(old)));
		} else {
			ATF_REQUIRE_EQ(0, dq_reply(g.c.q, gid, 0, &old,
			    sizeof(old)));
			ATF_REQUIRE_EQ(0, dq_set_ident(g.c.q, g.a->id, &nid));
		}
		memset(&sr, 0, sizeof(sr));
		dqt_collect(&ch, &sr, sizeof(sr));
		(void)chill_stop(&cl, order, nitems(order));
		printf("%s first, applies %s\n", sup == 0 ? "SETIDENT" :
		    "GETATTR", cl.armed ? "forced" : "not forced");
		dqt_hold(&g.c, false);
		/* Read locally from now on. */
		dqt_policy_write(&pol);
		ATF_REQUIRE_EQ(0, dq_set_policy(g.c.q, g.a->id, &pol));
		ATF_REQUIRE_EQ(0, dq_set_policy(g.c.q, g.b->id, &pol));
		st = st_of(g.a->fd);
		memset(&kif, 0, sizeof(kif));
		kif.kf_structsize = sizeof(kif);
		ATF_REQUIRE_EQ(0, fcntl(g.a->fd, F_KINFO, &kif));
		if (sup == 0) {
			ATF_CHECK_EQ(1, st.st_nlink);
			ATF_CHECK_STREQ(old.di_path, kif.kf_path);
		} else {
			ATF_CHECK_EQ_MSG(0, st.st_nlink, "the older GETATTR "
			    "brought back st_nlink %ju", (uintmax_t)st.st_nlink);
			ATF_CHECK_STREQ_MSG(nid.di_path, kif.kf_path, "the "
			    "older GETATTR brought back the path %s",
			    kif.kf_path);
		}
		/* The sibling follows the same answers. */
		st = st_of(g.b->fd);
		ATF_CHECK_EQ(sup == 0 ? 1 : 0, st.st_nlink);
		grp_fini(&g);
	}
}

/*
 * C10 stress (the slice's console step: run on an INVARIANTS/WITNESS
 * kernel): four siblings of one file for WITNESS_SECONDS (10 s), one
 * writer, two shared writable mappings that write and msync, one truncator.
 * Afterwards every sibling presents the backing file's size.  A SIGBUS at
 * an offset below both sizes read around it is reported (a truncation and
 * a regrowth between the two reads also give one).
 * The two mappings' pages are each object's own (one VM object per
 * identity is C19), so their bytes are not compared.
 */
#define	W_LEN		(64 * 4096)
#define	WITNESS_SECONDS	10

struct wit_arg {
	int		 fd;
	int		 role;		/* 0 writer, 1-2 mapper, 3 truncator */
	time_t		 until;
	unsigned	 seed;
};

struct wit_res {
	long		 ops;
	long		 sigbus;
	long		 inside;	/* SIGBUS below the size */
	int		 err;
};

static sigjmp_buf wit_jmp;

static void
wit_sigbus(int sig __unused)
{

	siglongjmp(wit_jmp, 1);
}

static void
child_wit(void *arg, void *out)
{
	struct wit_arg *a = arg;
	struct wit_res *r = out;
	volatile unsigned char *p;
	struct sigaction sa;
	struct stat st;
	off_t before, off;
	char buf[512];
	unsigned s;

	memset(r, 0, sizeof(*r));
	s = a->seed;
	memset(buf, 'w', sizeof(buf));
	p = NULL;
	if (a->role == 1 || a->role == 2) {
		p = mmap(NULL, W_LEN, PROT_READ | PROT_WRITE, MAP_SHARED,
		    a->fd, 0);
		if (p == MAP_FAILED) {
			r->err = errno;
			return;
		}
		memset(&sa, 0, sizeof(sa));
		sa.sa_handler = wit_sigbus;
		(void)sigaction(SIGBUS, &sa, NULL);
	}
	while (time(NULL) < a->until) {
		s = s * 1103515245 + 12345;
		off = (off_t)((s >> 8) % (W_LEN - sizeof(buf)));
		switch (a->role) {
		case 0:
			if (pwrite(a->fd, buf, 1 + (s & 255), off) < 0)
				r->err = errno;
			break;
		case 3:
			if (ftruncate(a->fd, W_LEN / 4 + off / 2) != 0)
				r->err = errno;
			break;
		default:
			if (fstat(a->fd, &st) != 0)
				break;
			before = st.st_size;
			if (sigsetjmp(wit_jmp, 1) != 0) {
				r->sigbus++;
				if (fstat(a->fd, &st) == 0 && off < before &&
				    off < st.st_size)
					r->inside++;
				continue;
			}
			p[off] = (unsigned char)s;
			if ((s & 15) == 0)
				(void)msync(__DEVOLATILE(void *, p), W_LEN,
				    MS_ASYNC);
			break;
		}
		r->ops++;
	}
	if (p != NULL) {
		(void)msync(__DEVOLATILE(void *, p), W_LEN, MS_SYNC);
		(void)munmap(__DEVOLATILE(void *, p), W_LEN);
	}
}

ATF_TC(sibling_apply_witness);
ATF_TC_HEAD(sibling_apply_witness, tc)
{
	atf_tc_set_md_var(tc, "descr", "C10 stress: four siblings, a writer, "
	    "two writing and msyncing mappings and a truncator for 10 s; then "
	    "every sibling's size is the backing file's");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_BODY(sibling_apply_witness, tc)
{
	struct dqt_object *o[4];
	struct dqt_child ch[4];
	struct wit_arg wa[4];
	struct wit_res wr[4];
	struct dq_policy pol;
	struct dqt_ctl c;
	struct stat bs, ss;
	unsigned char *wdata;
	char wpath[DQT_PATH_MAX];
	int backing, i;
	time_t until;

	wdata = calloc(1, W_LEN);
	ATF_REQUIRE(wdata != NULL);
	dqt_fill(wdata, W_LEN, 60);
	backing = dqt_make_rw("wbacking", wdata, W_LEN, wpath, sizeof(wpath));
	dqt_init(&c);
	dqt_policy_write(&pol);
	pol.dp_mmap_shared_write = DQ_ALLOW;
	for (i = 0; i < 4; i++)
		o[i] = dqt_mint_backing(&c, backing, wpath, &pol,
		    DQ_MINT_F_WRITE);
	until = time(NULL) + WITNESS_SECONDS;
	for (i = 0; i < 4; i++) {
		wa[i].fd = o[i]->fd;
		wa[i].role = i;
		wa[i].until = until;
		wa[i].seed = 61 + i;
		dqt_spawn(&ch[i], child_wit, &wa[i]);
	}
	for (i = 0; i < 4; i++) {
		memset(&wr[i], 0, sizeof(wr[i]));
		dqt_collect(&ch[i], &wr[i], sizeof(wr[i]));
		printf("role %d: %ld operations, %ld SIGBUS (%ld inside), "
		    "errno %d\n", i, wr[i].ops, wr[i].sigbus, wr[i].inside,
		    wr[i].err);
		/*
		 * Reported, not failed: a truncation and a regrowth between
		 * the two fstats can put a legitimate SIGBUS below both.
		 */
	}
	ATF_REQUIRE_EQ(0, fstat(backing, &bs));
	for (i = 0; i < 4; i++) {
		ATF_REQUIRE_EQ(0, fstat(o[i]->fd, &ss));
		ATF_CHECK_EQ_MSG(bs.st_size, ss.st_size, "sibling %d presents "
		    "%jd, the file is %jd", i, (intmax_t)ss.st_size,
		    (intmax_t)bs.st_size);
	}
	dqt_fini(&c);
	(void)close(backing);
	free(wdata);
}

/*
 * ux-p cost rows (R5-M1), recorded, never failed: one read(2) of 4 KiB
 * and one page fault on a served file with 1, 8 and 64 objects of its
 * identity, in three settings: no knotes and the access time within the
 * grain (no walk), no knotes and the access time a second later (one
 * walk), one sibling with an EVFILT_VNODE knote (a walk at every read).
 * The fault row must not grow with the siblings: page-ins never walk.
 */
#define	COST_READS	1000
#define	COST_FAULTS	500
#define	COST_WALKS	3

struct cost_arg {
	int		 fd;
	int		 mode;	/* 0 reads, 1 reads a second apart, 2 faults */
};

struct cost_res {
	int64_t		 ns;
	int		 n;
	int		 err;
};

static int64_t
now_ns(void)
{
	struct timespec ts;

	(void)clock_gettime(CLOCK_MONOTONIC, &ts);
	return ((int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec);
}

static void
child_cost(void *arg, void *out)
{
	struct cost_arg *a = arg;
	struct cost_res *r = out;
	struct timespec gap = { 1, 100 * 1000 * 1000 };
	unsigned char *p;
	char buf[4096];
	int64_t t;
	int i;

	memset(r, 0, sizeof(*r));
	switch (a->mode) {
	case 0:
		t = now_ns();
		for (i = 0; i < COST_READS; i++)
			if (pread(a->fd, buf, sizeof(buf), 0) < 0)
				r->err = errno;
		r->ns = now_ns() - t;
		r->n = COST_READS;
		break;
	case 1:
		for (i = 0; i < COST_WALKS; i++) {
			(void)nanosleep(&gap, NULL);
			t = now_ns();
			if (pread(a->fd, buf, sizeof(buf), 0) < 0)
				r->err = errno;
			r->ns += now_ns() - t;
		}
		r->n = COST_WALKS;
		break;
	default:
		p = mmap(NULL, 4096, PROT_READ, MAP_SHARED, a->fd, 0);
		if (p == MAP_FAILED) {
			r->err = errno;
			return;
		}
		t = now_ns();
		for (i = 0; i < COST_FAULTS; i++) {
			(void)dqt_touch(p, false, 0, NULL);
			(void)msync(p, 4096, MS_INVALIDATE);
		}
		r->ns = now_ns() - t;
		r->n = COST_FAULTS;
		(void)munmap(p, 4096);
		break;
	}
}

static int64_t
cost_of(int fd, int mode)
{
	struct cost_arg a;
	struct cost_res r;

	a.fd = fd;
	a.mode = mode;
	dqt_run_child(child_cost, &a, &r, sizeof(r));
	ATF_CHECK_EQ_MSG(0, r.err, "mode %d: %s", mode, strerror(r.err));
	return (r.n > 0 ? r.ns / r.n : 0);
}

ATF_TC(ident_cost_rows);
ATF_TC_HEAD(ident_cost_rows, tc)
{
	atf_tc_set_md_var(tc, "descr", "ux-p (R5-M1): the cost of a 4 KiB "
	    "read and of a page fault with 1, 8 and 64 objects of one "
	    "identity, without and with a walk; recorded, not checked");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "900");
}
ATF_TC_BODY(ident_cost_rows, tc)
{
	static const int counts[] = { 1, 8, 64 };
	struct dqt_object *a;
	struct dq_policy pol;
	struct dqt_ctl c;
	uint64_t obj;
	int64_t nowalk, walk, watch_ns, fault;
	int fds[64], backing, kq, i, k;

	for (k = 0; k < (int)nitems(counts); k++) {
		dqt_fill(data, sizeof(data), 70 + k);
		backing = dqt_make_rw("costbacking", data, sizeof(data), bpath,
		    sizeof(bpath));
		dqt_init(&c);
		a = dqt_mint_backing(&c, backing, bpath, NULL, DQ_MINT_F_WRITE);
		dqt_policy_write(&pol);
		for (i = 0; i < counts[k] - 1; i++)
			ATF_REQUIRE(dq_mint_file(c.q, &a->ident, &pol, &obj,
			    &fds[i], NULL) == 0);
		nowalk = cost_of(a->fd, 0);
		walk = cost_of(a->fd, 1);
		fault = cost_of(a->fd, 2);
		watch_ns = 0;
		if (counts[k] > 1) {
			kq = watch(fds[0], NOTE_READ);
			watch_ns = cost_of(a->fd, 0);
			(void)close(kq);
		}
		printf("COST objects=%d read_nowalk_ns=%jd read_walk_ns=%jd "
		    "read_watched_ns=%jd fault_ns=%jd\n", counts[k],
		    (intmax_t)nowalk, (intmax_t)walk, (intmax_t)watch_ns,
		    (intmax_t)fault);
		for (i = 0; i < counts[k] - 1; i++)
			(void)close(fds[i]);
		dqt_fini(&c);
		(void)close(backing);
		(void)unlink("costbacking");
	}
}


/*
 * Review 1 H1: the group is (dev, ino, gen).  A held object of another
 * generation under the same (dev, ino) is another file (a reused inode
 * number, A1): a write through the current file's object, and a SETIDENT
 * of it, leave the held object's size, generation and notes alone, and
 * its own GETATTR answer (its generation) is accepted, not refused
 * DQ_REASON_IDENT with fstat(2) waiting.
 */
ATF_TC(other_generation_not_member);
ATF_TC_HEAD(other_generation_not_member, tc)
{
	atf_tc_set_md_var(tc, "descr", "an object of another generation under "
	    "the same (dev, ino) is not in the identity group: a write and a "
	    "SETIDENT through the current file's object change neither its "
	    "size, st_gen nor notes, and its GETATTR answer is accepted "
	    "(review 1 H1)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(other_generation_not_member, tc)
{
	static unsigned char old[LEN];
	struct dqt_ctl c;
	struct dqt_object *a, *b;
	struct dq_ident_file *ia, *ib;
	struct dq_policy pol;
	struct dq_stats2 st0, st1;
	struct gop_res r;
	struct stat sb;
	struct statfs sfs;
	u_int got;
	int backing, kq;

	dqt_fill(data, sizeof(data), 90);
	dqt_fill(old, sizeof(old), 91);
	backing = dqt_make_rw("backing", data, sizeof(data), bpath,
	    sizeof(bpath));
	ia = calloc(1, sizeof(*ia));
	ib = calloc(1, sizeof(*ib));
	ATF_REQUIRE(ia != NULL && ib != NULL);
	dqt_ident_of(backing, bpath, ib, &sb, &sfs);
	dqt_init(&c);
	/* B: the current file, served from the backing file. */
	b = dqt_mint_backing(&c, backing, bpath, NULL, DQ_MINT_F_WRITE);
	/* A: the held file that had the number before (another generation). */
	*ia = *ib;
	ia->di_gen = ib->di_gen + 1;
	dq_policy_default(&pol);
	pol.dp_events |= DQ_EVENTS_GETATTR;
	dqt_stats2(&c, &st0);
	a = dqt_mint_ident(&c, ia, &pol, old, sizeof(old));
	kq = watch(a->fd, NOTE_WRITE | NOTE_EXTEND | NOTE_ATTRIB);

	/* A write through B that extends the file, then a SETIDENT of B. */
	gop_ok(b->fd, G_PWRITE, LEN, 4096, 0);
	dqt_ident_of(backing, bpath, ib, &sb, &sfs);
	ATF_REQUIRE_EQ(LEN + 4096, sb.st_size);
	ATF_REQUIRE_MSG(dq_set_ident(c.q, b->id, ib) == 0, "SETIDENT of B: %s",
	    strerror(errno));
	got = notes_until(kq, NOTE_WRITE, 0);
	ATF_CHECK_EQ_MSG(0u, got, "the held object of the other generation got "
	    "notes %#x from the current file's write and SETIDENT", got);

	/* A's own fstat: its GETATTR answer (its generation) is taken. */
	r = gop(a->fd, G_FSTAT, 0, 0, 0);
	ATF_CHECK_EQ_MSG(0, r.rv, "fstat of the held object: %s",
	    strerror(r.err));
	ATF_CHECK_EQ_MSG((off_t)LEN, r.st.st_size, "held object's size %jd",
	    (intmax_t)r.st.st_size);
	ATF_CHECK_EQ_MSG((uint32_t)ia->di_gen, (uint32_t)r.st.st_gen,
	    "held object's st_gen %u, its own %u", (u_int)r.st.st_gen,
	    (u_int)ia->di_gen);
	dqt_stats2(&c, &st1);
	ATF_CHECK_EQ_MSG(0, st1.ds2_abi_data - st0.ds2_abi_data, "%ju "
	    "answers refused (DQ_REASON_IDENT)",
	    (uintmax_t)(st1.ds2_abi_data - st0.ds2_abi_data));
	(void)close(kq);
	free(ia);
	free(ib);
	dqt_fini(&c);
	(void)close(backing);
}


/*
 * C10 review 1 M1: a SETIDENT numbered before a write's reply but applied
 * after it must not take the size below the end the write proved.  The
 * SETIDENT is parked between its number and its apply
 * (debug.dq.setident_apply_pause); the write's reply carries no
 * post-operation size, so only its proof says the file reaches its end.
 * Its waiter must not prune that proof while the older SETIDENT is still
 * to be applied.
 */
struct m1_arg {
	int			 q;
	uint64_t		 id;
	struct dq_ident_file	*ident;
	int			 rv, err;
};

static void *
m1_setident(void *arg)
{
	struct m1_arg *a = arg;

	a->rv = dq_set_ident(a->q, a->id, a->ident);
	a->err = a->rv == -1 ? errno : 0;
	return (NULL);
}

static void
child_write_far(void *arg, void *result)
{
	struct dqt_rr *r = result;
	char x;

	x = 'm';
	DQT_RR(*r, pwrite(*(int *)arg, &x, 1, (off_t)LEN + 8192));
}

ATF_TC_WITH_CLEANUP(setident_keeps_newer_write_proof);
ATF_TC_HEAD(setident_keeps_newer_write_proof, tc)
{
	atf_tc_set_md_var(tc, "descr", "a SETIDENT numbered before a write's "
	    "reply and applied after it keeps the end the write proved: the "
	    "write's waiter does not prune a proof the older SETIDENT still "
	    "needs (C10 review 1 M1)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(setident_keeps_newer_write_proof, tc)
{
	struct m1_arg ma;
	struct dqt_child ch;
	struct dqt_held h;
	struct dqt_rr r;
	struct grp g;
	pthread_t t;
	int fd;

	dqt_require_fault_knob(DQT_HOOK_SETIDENT_APPLY);
	grp_init(&g, 13);
	/* The SETIDENT: the size the controller had, numbered, then parked. */
	memset(&ma, 0, sizeof(ma));
	ma.q = g.c.q;
	ma.id = g.a->id;
	ma.ident = &g.a->ident;
	dqt_hook_arm(DQT_HOOK_SETIDENT_APPLY, 1);
	ATF_REQUIRE_EQ(0, pthread_create(&t, NULL, m1_setident, &ma));
	ATF_REQUIRE_MSG(dqt_hook_wait(DQT_HOOK_SETIDENT_APPLY, 1, DQT_WAIT_MS),
	    "the SETIDENT never reached its apply");
	/* A write past the end, answered without a post-operation size. */
	dqt_hold(&g.c, true);
	fd = g.a->fd;
	dqt_spawn(&ch, child_write_far, &fd);
	ATF_REQUIRE(dqt_wait_held(&g.c, 1, DQT_WAIT_MS));
	dqt_lock(&g.c);
	h = g.c.held[0];
	dqt_unlock(&g.c);
	ATF_REQUIRE_EQ(DQ_OP_WRITE, h.op);
	ATF_REQUIRE_EQ(0, dq_reply_write(g.c.q, h.id, 1, h.offset));
	memset(&r, 0, sizeof(r));
	dqt_collect(&ch, &r, sizeof(r));
	ATF_REQUIRE_EQ_MSG(1, r.rv, "the write: %s", strerror(r.err));
	/* Then the older SETIDENT applies. */
	dqt_hook_release(DQT_HOOK_SETIDENT_APPLY);
	ATF_REQUIRE_EQ(0, pthread_join(t, NULL));
	ATF_CHECK_EQ_MSG(0, ma.rv, "SETIDENT: %s", strerror(ma.err));
	ATF_CHECK_EQ_MSG((off_t)LEN + 8193, st_of(g.a->fd).st_size,
	    "size %jd: the older SETIDENT took it below the write's end",
	    (intmax_t)st_of(g.a->fd).st_size);
	ATF_CHECK_EQ((off_t)LEN + 8193, st_of(g.b->fd).st_size);
	dqt_hold(&g.c, false);
	grp_fini(&g);
}
ATF_TC_CLEANUP(setident_keeps_newer_write_proof, tc)
{

	dqt_hooks_cleanup();
}

/*
 * C10 review 1 M2: overlapping writes through two objects of one file put
 * their bytes in the group's pages in the order the controller answered
 * them, as one vnode serialises them.  W1 through a (answered first) is
 * parked before its page copy (debug.dq.write_apply_pause); W2 through b
 * (answered second) copies into both objects' pages; then W1 is released.
 * The cached reads of both must return W2's bytes, the backing file's.
 */
struct m2_arg {
	int	 fd;
	char	 c;
};

static void
child_write_page(void *arg, void *result)
{
	struct m2_arg *a = arg;
	struct dqt_rr *r = result;
	char buf[4096];

	memset(buf, a->c, sizeof(buf));
	DQT_RR(*r, pwrite(a->fd, buf, sizeof(buf), 0));
}

static void
child_read_byte(void *arg, void *result)
{
	struct m2_arg *a = arg;
	char *c = result;

	if (pread(a->fd, c, 1, 100) != 1)
		*c = '?';
}

ATF_TC_WITH_CLEANUP(overlapping_writes_pages_by_number);
ATF_TC_HEAD(overlapping_writes_pages_by_number, tc)
{
	atf_tc_set_md_var(tc, "descr", "two overlapping writes through two "
	    "objects of one file, the older one's page copy applied last: the "
	    "cached reads through both return the newer write's bytes, as the "
	    "backing file holds them (C10 review 1 M2)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(overlapping_writes_pages_by_number, tc)
{
	struct dq_policy pol;
	struct dqt_child ch;
	struct m2_arg w1, w2, ra, rb;
	struct dqt_rr r1, r2;
	struct grp g;
	char ca, cb, real;

	dqt_require_fault_knob(DQT_HOOK_WRITE_APPLY);
	dqt_policy_write(&pol);
	pol.dp_cache = DQ_CACHE_DATA;
	grp_init_pol(&g, 14, &pol);
	/* Both objects' first page resident. */
	gop_ok(g.a->fd, G_PREAD, 0, 4096, 0);
	gop_ok(g.b->fd, G_PREAD, 0, 4096, 0);
	dqt_hook_arm(DQT_HOOK_WRITE_APPLY, 1);
	w1.fd = g.a->fd;
	w1.c = '1';
	dqt_spawn(&ch, child_write_page, &w1);
	ATF_REQUIRE_MSG(dqt_hook_wait(DQT_HOOK_WRITE_APPLY, 1, DQT_WAIT_MS),
	    "the first write never reached its page copy");
	w2.fd = g.b->fd;
	w2.c = '2';
	memset(&r2, 0, sizeof(r2));
	dqt_run_child(child_write_page, &w2, &r2, sizeof(r2));
	ATF_CHECK_EQ(4096, r2.rv);
	dqt_hook_release(DQT_HOOK_WRITE_APPLY);
	memset(&r1, 0, sizeof(r1));
	dqt_collect(&ch, &r1, sizeof(r1));
	ATF_CHECK_EQ(4096, r1.rv);
	ATF_REQUIRE_EQ(1, pread(g.backing, &real, 1, 100));
	ATF_REQUIRE_EQ_MSG('2', real, "the backing file holds '%c'", real);
	ra.fd = g.a->fd;
	rb.fd = g.b->fd;
	ca = cb = 0;
	dqt_run_child(child_read_byte, &ra, &ca, sizeof(ca));
	dqt_run_child(child_read_byte, &rb, &cb, sizeof(cb));
	ATF_CHECK_MSG(ca == '2', "the cached read through a returns '%c', the "
	    "file holds '2'", ca);
	ATF_CHECK_MSG(cb == '2', "the cached read through b returns '%c', the "
	    "file holds '2'", cb);
	grp_fini(&g);
}
ATF_TC_CLEANUP(overlapping_writes_pages_by_number, tc)
{

	dqt_hooks_cleanup();
}

/*
 * The write-life hint (C21, R2-12): Linux's F_SET_RW_HINT and
 * F_GET_RW_HINT, which 5BSD keeps per vnode (v_write_hint).  A served file
 * keeps one per identity on its queue, shared by its group and taken by a
 * member minted later, and lets the presented identity's owner, or
 * PRIV_VFS_ADMIN, set it (VADMIN, decided before the argument is read, as
 * for a vnode).  dq_rwhint_linux runs on two descriptors of one file and
 * exits with a bit per call that differed; descriptor 11 says the caller
 * may set the hint, descriptor 12 that it already reads
 * RWH_WRITE_LIFE_SHORT.  The control is two opens of a root-owned file;
 * the served rows use the root-owned siblings a and b, and identities
 * presented as owned by nobody over the same root-owned backing, so the
 * owner rule is decided by the presented uid, not the backing's.
 */
#define	RWH_FD			9
#define	RWH_FD2			10
#define	RWH_MAYSET_FD		11
#define	RWH_PRESET_FD		12
#define	RWH_EXE_FD		13	/* the helper's image */
#define	RWH_NOBODY		65534
#define	RWH_OTHER		65533	/* neither owner nor privileged */

enum rwh_as { RWH_ROOT, RWH_AS_NOBODY, RWH_AS_OTHER };

static int
rwhint_run(int exe, int fd, int fd2, enum rwh_as as, bool mayset,
    bool preset)
{
	char *const argv[] = { __DECONST(char *, "dq_rwhint_linux"), NULL };
	char *const envp[] = { NULL };
	gid_t gid;
	uid_t uid;
	pid_t pid;
	int hexe, hfd, hfd2, status;

	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		/*
		 * The helper reads "may set" and "preset" from whether 11
		 * and 12 are open, so nothing else may be there (review 1
		 * R1-L1): the sources and the image first go above 13, so
		 * no dup2 below replaces another source; then 9 and 10, 11
		 * and 12 only when the row asks, the image at 13 (close-on-
		 * exec, for fexecve), and nothing past it.
		 */
		hfd = fcntl(fd, F_DUPFD, RWH_EXE_FD + 1);
		hfd2 = fcntl(fd2, F_DUPFD, RWH_EXE_FD + 1);
		hexe = fcntl(exe, F_DUPFD, RWH_EXE_FD + 1);
		if (hfd < 0 || hfd2 < 0 || hexe < 0 ||
		    dup2(hfd, RWH_FD) != RWH_FD ||
		    dup2(hfd2, RWH_FD2) != RWH_FD2 ||
		    dup2(hexe, RWH_EXE_FD) != RWH_EXE_FD ||
		    fcntl(RWH_EXE_FD, F_SETFD, FD_CLOEXEC) != 0)
			_exit(124);
		(void)close(RWH_MAYSET_FD);
		(void)close(RWH_PRESET_FD);
		if (mayset && dup2(hexe, RWH_MAYSET_FD) != RWH_MAYSET_FD)
			_exit(124);
		if (preset && dup2(hexe, RWH_PRESET_FD) != RWH_PRESET_FD)
			_exit(124);
		closefrom(RWH_EXE_FD + 1);
		if (as != RWH_ROOT) {
			uid = as == RWH_AS_NOBODY ? RWH_NOBODY : RWH_OTHER;
			gid = (gid_t)uid;
			if (setgroups(1, &gid) != 0 || setgid(gid) != 0 ||
			    setuid(uid) != 0)
				_exit(125);
		}
		fexecve(RWH_EXE_FD, argv, envp);
		_exit(126);
	}
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_REQUIRE_MSG(WIFEXITED(status), "dq_rwhint_linux status %#x",
	    status);
	return (WEXITSTATUS(status));
}

/* Two siblings of a's file presented as another inode owned by nobody. */
static void
rwhint_mint_nobody(struct grp *g, int inodd, struct dqt_object **o1,
    struct dqt_object **o2)
{
	struct dq_ident_file *id;

	id = calloc(1, sizeof(*id));
	ATF_REQUIRE(id != NULL);
	*id = g->a->ident;
	id->di_ino += (uint64_t)inodd;	/* another file: its own group */
	id->di_uid = RWH_NOBODY;
	*o1 = dqt_mint_ident(&g->c, id, NULL, data, sizeof(data));
	*o2 = dqt_mint_ident(&g->c, id, NULL, data, sizeof(data));
	free(id);
}

#define	RWH_CHECK(bits, what) \
	ATF_CHECK_EQ_MSG(0, (bits), "%s: bits %#x", (what), (bits))

ATF_TC(rw_hint_set_by_owner);
ATF_TC_HEAD(rw_hint_set_by_owner, tc)
{
	atf_tc_set_md_var(tc, "descr", "Linux F_SET_RW_HINT on a served file: "
	    "the presented owner or a privileged caller sets the hint, the "
	    "group reads it back (also a member minted later), anyone else "
	    "gets EPERM before the argument is read, as on a vnode (R2-12)");
	atf_tc_set_md_var(tc, "require.arch", "amd64");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(rw_hint_set_by_owner, tc)
{
	struct grp g;
	struct dqt_object *n1, *n2, *p1, *p2, *c;
	int exe, bits;

	/* Built with the tests (Makefile); missing, the row fails. */
	dqt_copy_helper(tc, "dq_rwhint_linux", "dq_rwhint_linux");
	exe = open("dq_rwhint_linux", O_EXEC | O_CLOEXEC);
	ATF_REQUIRE_MSG(exe != -1, "dq_rwhint_linux: %s", strerror(errno));
	grp_init(&g, 61);
	/* The vnode control: nobody is refused, root (the owner) sets. */
	bits = rwhint_run(exe, g.ca, g.cb, RWH_AS_NOBODY, false, false);
	ATF_REQUIRE_EQ_MSG(0, bits, "vnode as nobody: bits %#x", bits);
	bits = rwhint_run(exe, g.ca, g.cb, RWH_ROOT, true, false);
	ATF_REQUIRE_EQ_MSG(0, bits, "vnode as root: bits %#x", bits);
	/* Root-owned served siblings: the same answers. */
	bits = rwhint_run(exe, g.a->fd, g.b->fd, RWH_AS_NOBODY, false, false);
	RWH_CHECK(bits, "served root-owned, as nobody (2: a bad pointer not "
	    "EPERM, 4: set not EPERM, 1/8: read not 0)");
	bits = rwhint_run(exe, g.a->fd, g.b->fd, RWH_ROOT, true, false);
	RWH_CHECK(bits, "served root-owned, as root (2: set refused, 4/8: "
	    "not read back through each sibling)");
	/* A member minted after the set takes the group's hint. */
	c = dqt_mint_backing(&g.c, g.backing, bpath, NULL, DQ_MINT_F_WRITE);
	bits = rwhint_run(exe, c->fd, g.a->fd, RWH_ROOT, true, true);
	RWH_CHECK(bits, "a member minted later (1: the hint not inherited)");
	/*
	 * Presented as owned by nobody over the root-owned backing: a third
	 * uid is refused, nobody (the presented owner) sets it.
	 */
	rwhint_mint_nobody(&g, 1, &n1, &n2);
	bits = rwhint_run(exe, n1->fd, n2->fd, RWH_AS_OTHER, false, false);
	RWH_CHECK(bits, "served nobody-owned, as a third uid (2/4: not EPERM)");
	bits = rwhint_run(exe, n1->fd, n2->fd, RWH_AS_NOBODY, true, false);
	RWH_CHECK(bits, "served nobody-owned, as nobody (2: the presented "
	    "owner refused)");
	/* Root on another nobody-owned identity: PRIV_VFS_ADMIN. */
	rwhint_mint_nobody(&g, 2, &p1, &p2);
	bits = rwhint_run(exe, p1->fd, p2->fd, RWH_ROOT, true, false);
	RWH_CHECK(bits, "served nobody-owned, as root (2: privilege refused)");
	grp_fini(&g);
	(void)close(exe);
}

/*
 * OFD locks on a served file follow the file system its identity presents
 * (C21): F_OFD_SETLK and F_OFD_GETLK are EOPNOTSUPP for a file system
 * without VFCF_OFDLOCKS (devfs, the oracle /dev/null), one this kernel
 * does not know, or a revoked object, before anything is posted, as
 * fcntl_ofd_check answers for a vnode (a revoked one has no mount); the
 * backing file's own type still takes them.
 */
static int
ofd_errno(int fd, int cmd)
{
	struct flock fl;

	memset(&fl, 0, sizeof(fl));
	fl.l_type = F_RDLCK;
	fl.l_whence = SEEK_SET;
	fl.l_start = 0;
	fl.l_len = 1;
	return (fcntl(fd, cmd, &fl) == -1 ? errno : 0);
}

/*
 * ofd_errno in a forked requester: the controller's own lock request on a
 * served file is EDEADLK (dq_deadlock_check(), after F_OFD_CHECK), so
 * only a requester shows what a program gets.
 */
struct ofd_arg {
	int	fd;
	int	cmd;
};

static void
child_ofd(void *arg, void *result)
{
	struct ofd_arg *a = arg;
	int *e = result;

	*e = ofd_errno(a->fd, a->cmd);
}

static int
ofd_errno_req(int fd, int cmd)
{
	struct ofd_arg a;
	int e;

	a.fd = fd;
	a.cmd = cmd;
	e = -1;
	dqt_run_child(child_ofd, &a, &e, sizeof(e));
	return (e);
}

static struct dqt_object *
ofd_mint_as(struct grp *g, const char *fstype)
{
	struct dq_ident_file *id;
	struct dqt_object *o;

	id = calloc(1, sizeof(*id));
	ATF_REQUIRE(id != NULL);
	*id = g->a->ident;
	id->di_ino++;			/* another file: not in a's group */
	ATF_REQUIRE(strlcpy(id->di_statfs.ds_fstypename, fstype,
	    sizeof(id->di_statfs.ds_fstypename)) <
	    sizeof(id->di_statfs.ds_fstypename));
	o = dqt_mint_ident(&g->c, id, NULL, data, sizeof(data));
	free(id);
	return (o);
}

ATF_TC(ofd_presented_fs_no_ofdlocks);
ATF_TC_HEAD(ofd_presented_fs_no_ofdlocks, tc)
{
	atf_tc_set_md_var(tc, "descr", "F_OFD_SETLK and F_OFD_GETLK on a "
	    "served file presenting a file system without OFD locks (devfs) "
	    "or an unknown one, or revoked: EOPNOTSUPP, nothing posted, as for "
	    "a vnode (C21)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(ofd_presented_fs_no_ofdlocks, tc)
{
	struct grp g;
	struct dqt_object *dev, *unknown, *rv;
	unsigned locks;
	int oracle, e;

	oracle = open("/dev/null", O_RDWR);
	ATF_REQUIRE(oracle != -1);
	ATF_REQUIRE_EQ(EOPNOTSUPP, ofd_errno(oracle, F_OFD_GETLK));
	ATF_REQUIRE_EQ(EOPNOTSUPP, ofd_errno(oracle, F_OFD_SETLK));
	grp_init(&g, 62);
	dev = ofd_mint_as(&g, "devfs");
	unknown = ofd_mint_as(&g, "dqnosuchfs");
	/* An OFD-capable type, revoked: as a revoked vnode (no mount). */
	rv = ofd_mint_as(&g, g.a->ident.di_statfs.ds_fstypename);
	ATF_REQUIRE_EQ(0, dq_revoke(g.c.q, rv->id));
	locks = dqt_events(&g.c, DQ_OP_LOCK);
	e = ofd_errno_req(dev->fd, F_OFD_GETLK);
	ATF_CHECK_EQ_MSG(EOPNOTSUPP, e, "devfs F_OFD_GETLK: %s", strerror(e));
	e = ofd_errno_req(dev->fd, F_OFD_SETLK);
	ATF_CHECK_EQ_MSG(EOPNOTSUPP, e, "devfs F_OFD_SETLK: %s", strerror(e));
	e = ofd_errno_req(unknown->fd, F_OFD_SETLK);
	ATF_CHECK_EQ_MSG(EOPNOTSUPP, e, "unknown file system F_OFD_SETLK: %s",
	    strerror(e));
	e = ofd_errno_req(rv->fd, F_OFD_SETLK);
	ATF_CHECK_EQ_MSG(EOPNOTSUPP, e, "revoked F_OFD_SETLK: %s", strerror(e));
	ATF_CHECK_EQ_MSG(locks, dqt_events(&g.c, DQ_OP_LOCK),
	    "a refused OFD lock was posted");
	/*
	 * The backing file system's own type takes them, as the control
	 * (a requester's test: no conflict).
	 */
	ATF_REQUIRE_EQ(0, ofd_errno(g.ca, F_OFD_GETLK));
	e = ofd_errno_req(g.a->fd, F_OFD_GETLK);
	ATF_CHECK_EQ_MSG(0, e, "backing type F_OFD_GETLK: %s", strerror(e));
	grp_fini(&g);
	(void)close(oracle);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, sibling_utimes_backdate);
	ATF_TP_ADD_TC(tp, sibling_chmod);
	ATF_TP_ADD_TC(tp, sibling_fchown);
	ATF_TP_ADD_TC(tp, sibling_fchflags);
	ATF_TP_ADD_TC(tp, sibling_note_read);
	ATF_TP_ADD_TC(tp, cached_read_atime);
	ATF_TP_ADD_TC(tp, postop_growth_note_extend);
	ATF_TP_ADD_TC(tp, revoked_sibling_frozen);
	ATF_TP_ADD_TC(tp, getattr_vs_write_race);
	ATF_TP_ADD_TC(tp, proofs_bounded);
	ATF_TP_ADD_TC(tp, fault_no_walk);
	ATF_TP_ADD_TC(tp, size_order_interleavings);
	ATF_TP_ADD_TC(tp, attr_order_interleavings);
	ATF_TP_ADD_TC(tp, getattr_stale_after_setident_nlink);
	ATF_TP_ADD_TC(tp, sibling_apply_witness);
	ATF_TP_ADD_TC(tp, ident_cost_rows);
	ATF_TP_ADD_TC(tp, other_generation_not_member);
	ATF_TP_ADD_TC(tp, setident_keeps_newer_write_proof);
	ATF_TP_ADD_TC(tp, overlapping_writes_pages_by_number);
	ATF_TP_ADD_TC(tp, rw_hint_set_by_owner);
	ATF_TP_ADD_TC(tp, ofd_presented_fs_no_ofdlocks);
	return (atf_no_error());
}
