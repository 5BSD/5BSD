/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Mappings of a served file (D102, D103): the dq pager fills faulting pages
 * with READ events (page-aligned offsets, the run clipped at the presented
 * size and max_io, a short reply zero-filling to the end of the page),
 * writes dirty pages of shared writable mappings back with WRITE_ASYNC
 * (msync, fsync, the page daemon, the last unmap and close), and answers
 * SIGBUS where a vnode would and where the controller fails.  Requesters
 * are forked children (the controller must never touch its own served
 * mappings: a fault there waits for itself until the deadline, declared);
 * the oracle is a real file of the same bytes mapped the same way.
 */

#include <sys/param.h>
#include <sys/event.h>
#include <sys/file.h>
#include <sys/linker.h>
#include <sys/mman.h>
#include <sys/module.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <libutil.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dqt_tree.h"

#define	NPAGES		3
#define	TAIL		100
#define	DATA_LEN	(NPAGES * 4096 + TAIL)
#define	MAPLEN		((NPAGES + 1) * 4096)

static unsigned char data[DATA_LEN];
static char backing_path[DQT_PATH_MAX];
static char oracle_path[DQT_PATH_MAX];

/* A writable object that allows shared writable mappings. */
static void
policy_shared(struct dq_policy *pol, uint32_t events, int deadline_ms)
{

	dqt_policy_write(pol);
	pol->dp_mmap_shared_write = DQ_ALLOW;
	pol->dp_events = events;
	pol->dp_deadline_ms = deadline_ms;
}

static void
setup_pol(struct dqt_fixture *f, unsigned seed, const struct dq_policy *pol,
    uint32_t mflags)
{

	ATF_REQUIRE_EQ(4096, getpagesize());
	dqt_fill(data, sizeof(data), seed);
	dqt_fixture_init(f, data, sizeof(data), backing_path, oracle_path, pol,
	    mflags);
}

static void
setup(struct dqt_fixture *f, unsigned seed)
{
	struct dq_policy pol;

	policy_shared(&pol, 0, DQ_DEADLINE_DEFAULT);
	setup_pol(f, seed, &pol, DQ_MINT_F_WRITE);
}

/* Every READ the pager posted is page-aligned and within the size. */
static void
check_fault_reads(struct dqt_ctl *c, uint64_t size)
    __requires_unlocked(c->mtx)
{
	int i;

	dqt_lock(c);
	for (i = 0; i < c->nrd; i++) {
		ATF_CHECK_EQ_MSG(0, c->rd[i].offset % 4096, "READ at %ju",
		    (uintmax_t)c->rd[i].offset);
		ATF_CHECK_MSG(c->rd[i].offset + c->rd[i].len <= roundup2(size,
		    4096), "READ [%ju, +%u) past the last page",
		    (uintmax_t)c->rd[i].offset, c->rd[i].len);
	}
	dqt_unlock(c);
}

struct map_arg {
	int		 sfd, ofd;
	int		 flags;
	int		 prot;
};

struct map_res {
	int		 serr, oerr;		/* mmap errnos */
	int		 same;			/* bytes equal over the map */
	int		 sig;			/* a signal touching it */
	unsigned char	 tail_s, tail_o;	/* a byte past EOF in the page */
};

static void
child_map_compare(void *arg, void *result)
{
	struct map_arg *a = arg;
	struct map_res *r = result;
	unsigned char *s, *o;
	size_t i;

	s = mmap(NULL, DATA_LEN, a->prot, a->flags, a->sfd, 0);
	r->serr = s == MAP_FAILED ? errno : 0;
	o = mmap(NULL, DATA_LEN, a->prot, a->flags, a->ofd, 0);
	r->oerr = o == MAP_FAILED ? errno : 0;
	if (s == MAP_FAILED || o == MAP_FAILED)
		return;
	r->same = 1;
	for (i = 0; i < DATA_LEN; i += 512) {
		unsigned char v;

		r->sig = dqt_touch(s + i, false, 0, &v);
		if (r->sig != 0) {
			r->same = 0;
			return;
		}
		if (v != o[i])
			r->same = 0;
	}
	if (memcmp(s, o, DATA_LEN) != 0)
		r->same = 0;
	/* The rest of the last page reads as zeros on both. */
	r->tail_s = s[DATA_LEN + 10];
	r->tail_o = o[DATA_LEN + 10];
}

ATF_TC(read_oracle);
ATF_TC_HEAD(read_oracle, tc)
{
	atf_tc_set_md_var(tc, "descr", "MAP_PRIVATE and MAP_SHARED read "
	    "mappings hold the real file's bytes, zeros past EOF in the last "
	    "page; every fault READ is page-aligned and within the last page");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(read_oracle, tc)
{
	struct dqt_fixture f;
	struct map_arg a;
	struct map_res r;
	int k;

	setup(&f, 1);
	for (k = 0; k < 2; k++) {
		a.sfd = f.o->fd;
		a.ofd = f.oracle;
		a.prot = PROT_READ;
		a.flags = k == 0 ? MAP_PRIVATE : MAP_SHARED;
		memset(&r, 0, sizeof(r));
		dqt_run_child(child_map_compare, &a, &r, sizeof(r));
		ATF_CHECK_EQ(r.oerr, r.serr);
		ATF_CHECK_EQ_MSG(0, r.sig, "signal %d", r.sig);
		ATF_CHECK_MSG(r.same, "flags %#x: bytes differ", a.flags);
		ATF_CHECK_EQ(0, r.tail_s);
		ATF_CHECK_EQ(r.tail_o, r.tail_s);
	}
	dqt_lock(&f.c);
	ATF_CHECK(f.c.events[DQ_OP_READ] >= 1);
	dqt_unlock(&f.c);
	check_fault_reads(&f.c, DATA_LEN);
	dqt_fixture_fini(&f);
}

struct prot_res {
	int		 e[4];
};

static void
child_shared_write(void *arg, void *result)
{
	int *fds = arg;
	struct prot_res *r = result;
	void *p;
	int i;

	for (i = 0; i < 4; i++) {
		if (fds[i] == -1)
			continue;
		p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fds[i],
		    0);
		r->e[i] = p == MAP_FAILED ? errno : 0;
		if (p != MAP_FAILED)
			(void)munmap(p, 4096);
	}
}

ATF_TC(shared_write_rules);
ATF_TC_HEAD(shared_write_rules, tc)
{
	atf_tc_set_md_var(tc, "descr", "a shared PROT_WRITE mapping needs "
	    "DQ_MINT_F_WRITE and dp_mmap_shared_write = ALLOW: EACCES for a "
	    "read-only object (as for a read-only real file) and for a "
	    "writable one under DENY");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(shared_write_rules, tc)
{
	struct dqt_fixture f;
	struct dqt_object *ro, *deny;
	struct dq_policy pol;
	struct prot_res r;
	int fds[4], oro;

	setup(&f, 2);
	dq_policy_default(&pol);
	ro = dqt_mint_backing(&f.c, f.backing, backing_path, &pol, 0);
	dqt_policy_write(&pol);
	deny = dqt_mint_backing(&f.c, f.backing, backing_path, &pol,
	    DQ_MINT_F_WRITE);
	oro = open(oracle_path, O_RDONLY);
	ATF_REQUIRE(oro != -1);
	fds[0] = f.o->fd;
	fds[1] = ro->fd;
	fds[2] = deny->fd;
	fds[3] = oro;
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_shared_write, fds, &r, sizeof(r));
	ATF_CHECK_EQ(0, r.e[0]);
	ATF_CHECK_EQ(EACCES, r.e[1]);
	ATF_CHECK_EQ(r.e[3], r.e[1]);
	ATF_CHECK_EQ(EACCES, r.e[2]);
	(void)close(oro);
	dqt_fixture_fini(&f);
}

struct cow_res {
	int		 sig_cow, sig_new, sig_shared;
	unsigned char	 cow;
};

static void
child_cow_revoke(void *arg, void *result)
{
	struct dqt_sync *s = arg;
	struct cow_res *r = result;
	unsigned char *p, *q;
	int *fdp;

	fdp = (int *)(void *)(s + 1);
	p = mmap(NULL, MAPLEN, PROT_READ | PROT_WRITE, MAP_PRIVATE, *fdp, 0);
	q = mmap(NULL, MAPLEN, PROT_READ, MAP_SHARED, *fdp, 0);
	if (p == MAP_FAILED || q == MAP_FAILED)
		_exit(3);
	/* A private copy of page 0, and page 0 of the shared map resident. */
	(void)dqt_touch(p, true, 0x5a, NULL);
	(void)dqt_touch(q, false, 0, NULL);
	dqt_sync_post(s->toparent[1]);
	(void)dqt_sync_wait(s->tochild[0], DQT_WAIT_MS);
	/* Revoked: the copy is the process's own; the object's pages are gone. */
	r->sig_cow = dqt_touch(p, false, 0, &r->cow);
	r->sig_new = dqt_touch(p + 4096, false, 0, NULL);
	r->sig_shared = dqt_touch(q, false, 0, NULL);
}

ATF_TC(private_cow_and_revoke);
ATF_TC_HEAD(private_cow_and_revoke, tc)
{
	atf_tc_set_md_var(tc, "descr", "after DQ_IOC_REVOKE a private copy "
	    "made by a write survives; a page never faulted in and the shared "
	    "mapping's pages raise SIGBUS");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(private_cow_and_revoke, tc)
{
	struct dqt_fixture f;
	struct {
		struct dqt_sync s;
		int fd;
	} a;
	struct dqt_child ch;
	struct cow_res r;

	setup(&f, 3);
	dqt_sync_init(&a.s);
	a.fd = f.o->fd;
	dqt_spawn(&ch, child_cow_revoke, &a);
	ATF_REQUIRE(dqt_sync_wait(a.s.toparent[0], DQT_WAIT_MS));
	ATF_REQUIRE_EQ(0, dq_revoke(f.c.q, f.o->id));
	dqt_sync_post(a.s.tochild[1]);
	dqt_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ(0, r.sig_cow);
	ATF_CHECK_EQ(0x5a, r.cow);
	ATF_CHECK_EQ(SIGBUS, r.sig_new);
	ATF_CHECK_EQ(SIGBUS, r.sig_shared);
	dqt_fixture_fini(&f);
}

struct wb_res {
	int		 sig;
	int		 msync_rv, msync_err;
	int		 seen;		/* the backing file had the bytes */
};

struct wb_arg {
	int		 fd, backing;
	int		 do_msync;	/* else munmap + close, no msync */
};

static void
child_shared_writeback(void *arg, void *result)
{
	struct wb_arg *a = arg;
	struct wb_res *r = result;
	unsigned char *p, got[4];

	p = mmap(NULL, DATA_LEN, PROT_READ | PROT_WRITE, MAP_SHARED, a->fd, 0);
	if (p == MAP_FAILED)
		_exit(3);
	r->sig = dqt_touch(p + 5000, true, 0xa1, NULL);
	r->sig |= dqt_touch(p + 5001, true, 0xa2, NULL);
	if (a->do_msync) {
		r->msync_rv = msync(p, DATA_LEN, MS_SYNC);
		r->msync_err = r->msync_rv == -1 ? errno : 0;
		/* MS_SYNC returned after the controller wrote it. */
		if (pread(a->backing, got, 2, 5000) == 2 && got[0] == 0xa1 &&
		    got[1] == 0xa2)
			r->seen = 1;
	}
	(void)munmap(p, DATA_LEN);
	(void)close(a->fd);
}

ATF_TC(msync_writeback);
ATF_TC_HEAD(msync_writeback, tc)
{
	atf_tc_set_md_var(tc, "descr", "a store to a shared writable mapping "
	    "is written back by msync(MS_SYNC) as WRITE_ASYNC (page-aligned, "
	    "dw_flags 0, kernel caller), and msync returns after the "
	    "controller wrote it");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(msync_writeback, tc)
{
	struct dqt_fixture f;
	struct wb_arg a;
	struct wb_res r;
	int i;

	setup(&f, 4);
	a.fd = f.o->fd;
	a.backing = f.backing;
	a.do_msync = 1;
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_shared_writeback, &a, &r, sizeof(r));
	ATF_CHECK_EQ(0, r.sig);
	ATF_CHECK_EQ_MSG(0, r.msync_rv, "msync: %s", strerror(r.msync_err));
	ATF_CHECK(r.seen);
	dqt_lock(&f.c);
	ATF_REQUIRE(f.c.events[DQ_OP_WRITE_ASYNC] >= 1);
	dqt_unlock(&f.c);
	dqt_lock(&f.c);
	for (i = 0; i < f.c.nwr; i++) {
		ATF_CHECK_EQ(0, f.c.wr[i].offset % 4096);
		ATF_CHECK_EQ(0, f.c.wr[i].flags);
	}
	ATF_CHECK((f.c.op_caller[DQ_OP_WRITE_ASYNC].dc_flags &
	    DQ_CALLER_F_KERNEL) != 0);
	dqt_unlock(&f.c);
	dqt_fixture_fini(&f);
}

ATF_TC(msync_refused);
ATF_TC_HEAD(msync_refused, tc)
{
	atf_tc_set_md_var(tc, "descr", "a controller that refuses the "
	    "WRITE_ASYNC makes msync(MS_SYNC) fail with EIO; the page stays "
	    "dirty");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(msync_refused, tc)
{
	struct dqt_ctl c;
	struct dqt_object *o;
	struct dq_ident_file *id;
	struct dq_policy pol;
	struct wb_arg a;
	struct wb_res r;
	struct statfs sfs;
	struct stat sb;
	int oracle;

	dqt_fill(data, sizeof(data), 5);
	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	dqt_init(&c);
	id = calloc(1, sizeof(*id));
	ATF_REQUIRE(id != NULL);
	dqt_ident_of(oracle, oracle_path, id, &sb, &sfs);
	policy_shared(&pol, 0, DQ_DEADLINE_DEFAULT);
	o = dqt_mint_ident_flags(&c, id, &pol, DQ_MINT_F_WRITE, data,
	    sizeof(data));
	free(id);
	dqt_object_serve_errno(&c, o, EIO);	/* every WRITE_ASYNC refused */
	a.fd = o->fd;
	a.backing = oracle;
	a.do_msync = 1;
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_shared_writeback, &a, &r, sizeof(r));
	ATF_CHECK_EQ(-1, r.msync_rv);
	ATF_CHECK_EQ(EIO, r.msync_err);
	dqt_lock(&c);
	ATF_CHECK(c.events[DQ_OP_WRITE_ASYNC] >= 1);
	dqt_unlock(&c);
	dqt_fini(&c);
	(void)close(oracle);
}

ATF_TC(munmap_close_writes_back);
ATF_TC_HEAD(munmap_close_writes_back, tc)
{
	atf_tc_set_md_var(tc, "descr", "dirty pages left by munmap and close "
	    "without msync are written back (WRITE_ASYNC) before CLOSE, which "
	    "carries the closing process (C9); no data is lost");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(munmap_close_writes_back, tc)
{
	struct dqt_fixture f;
	struct dq_policy pol;
	struct dqt_child ch;
	struct wb_arg a;
	struct wb_res r;
	unsigned char got[2];

	policy_shared(&pol, DQ_EVENTS_CLOSE, DQ_DEADLINE_DEFAULT);
	setup_pol(&f, 6, &pol, DQ_MINT_F_WRITE);
	a.fd = f.o->fd;
	a.backing = f.backing;
	a.do_msync = 0;
	dqt_spawn(&ch, child_shared_writeback, &a);
	/* The child holds the only other reference: the last close is its. */
	(void)close(f.o->fd);
	f.o->fd = -1;
	dqt_collect(&ch, &r, sizeof(r));
	ATF_REQUIRE(dqt_wait_events(&f.c, DQ_OP_CLOSE, 1, 4 * DQT_WAIT_MS));
	dqt_lock(&f.c);
	ATF_CHECK(f.c.events[DQ_OP_WRITE_ASYNC] >= 1);
	ATF_CHECK_MSG(f.c.op_seq[DQ_OP_WRITE_ASYNC] < f.c.op_seq[DQ_OP_CLOSE],
	    "WRITE_ASYNC seq %ju after CLOSE seq %ju",
	    (uintmax_t)f.c.op_seq[DQ_OP_WRITE_ASYNC],
	    (uintmax_t)f.c.op_seq[DQ_OP_CLOSE]);
	/* The record carries the closing process (C9: allocated at its close). */
	ATF_CHECK_EQ(0, f.c.op_caller[DQ_OP_CLOSE].dc_flags &
	    DQ_CALLER_F_KERNEL);
	ATF_CHECK_EQ(ch.pid, f.c.op_caller[DQ_OP_CLOSE].dc_pid);
	dqt_unlock(&f.c);
	ATF_REQUIRE_EQ(2, pread(f.backing, got, 2, 5000));
	ATF_CHECK_EQ(0xa1, got[0]);
	ATF_CHECK_EQ(0xa2, got[1]);
	dqt_fixture_fini(&f);
}

struct bus_res {
	int		 sig_err, sig_eof, sig_ok;
};

static void
child_sigbus(void *arg, void *result)
{
	int *fds = arg;
	struct bus_res *r = result;
	unsigned char *p, *q;

	/* fds[0]: an object whose reads fail; fds[1]: a healthy one. */
	p = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fds[0], 0);
	q = mmap(NULL, MAPLEN + 4096, PROT_READ, MAP_SHARED, fds[1], 0);
	if (p == MAP_FAILED || q == MAP_FAILED)
		_exit(3);
	r->sig_err = dqt_touch(p, false, 0, NULL);
	r->sig_ok = dqt_touch(q + DATA_LEN - 1, false, 0, NULL);
	/* A whole page past the end of the file, as a vnode answers. */
	r->sig_eof = dqt_touch(q + MAPLEN, false, 0, NULL);
}

ATF_TC(sigbus_cases);
ATF_TC_HEAD(sigbus_cases, tc)
{
	atf_tc_set_md_var(tc, "descr", "SIGBUS for a fault the controller "
	    "answers with an error and for a page wholly past the end of the "
	    "file (as on the real file); the last partial page is readable");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(sigbus_cases, tc)
{
	struct dqt_fixture f;
	struct dqt_object *bad;
	struct bus_res r;
	int fds[2];

	setup(&f, 7);
	bad = dqt_mint_ident(&f.c, &f.o->ident, NULL, data, sizeof(data));
	dqt_object_read_errno(&f.c, bad, EIO);
	fds[0] = bad->fd;
	fds[1] = f.o->fd;
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_sigbus, fds, &r, sizeof(r));
	ATF_CHECK_EQ(SIGBUS, r.sig_err);
	ATF_CHECK_EQ(0, r.sig_ok);
	ATF_CHECK_EQ(SIGBUS, r.sig_eof);
	dqt_fixture_fini(&f);
}

static void
child_touch_page(void *arg, void *result)
{
	int fd = *(int *)arg;
	struct bus_res *r = result;
	unsigned char *p;

	p = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED)
		_exit(3);
	r->sig_err = dqt_touch(p, false, 0, NULL);
}

ATF_TC(sigbus_deadline);
ATF_TC_HEAD(sigbus_deadline, tc)
{
	atf_tc_set_md_var(tc, "descr", "a fault whose READ is not answered "
	    "within the object's deadline raises SIGBUS and posts INTERRUPT "
	    "for the delivered READ");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(sigbus_deadline, tc)
{
	struct dqt_fixture f;
	struct dq_policy pol;
	struct bus_res r;

	policy_shared(&pol, 0, 300);
	setup_pol(&f, 8, &pol, DQ_MINT_F_WRITE);
	dqt_hold(&f.c, true);
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_touch_page, &f.o->fd, &r, sizeof(r));
	ATF_CHECK_EQ(SIGBUS, r.sig_err);
	ATF_CHECK(dqt_wait_interrupts(&f.c, 1, DQT_WAIT_MS));
	dqt_hold(&f.c, false);
	dqt_fixture_fini(&f);
}

static volatile sig_atomic_t alarms;

static void
on_alarm(int sig __unused)
{

	alarms++;
}

struct i12_res {
	int		 sig;
	int		 alarms;
	unsigned char	 v;
};

static void
child_fault_signals(void *arg, void *result)
{
	int fd = *(int *)arg;
	struct i12_res *r = result;
	struct sigaction sa;
	unsigned char *p;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_alarm;	/* caught, no SA_RESTART */
	(void)sigaction(SIGALRM, &sa, NULL);
	(void)sigaction(SIGCHLD, &sa, NULL);
	p = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED)
		_exit(3);
	/*
	 * Blocks in the fault while the controller holds the READ.  The
	 * handlers cannot run before the fault returns (its wait catches no
	 * signal), so they are counted afterwards.
	 */
	r->sig = dqt_touch(p + 7, false, 0, &r->v);
	r->alarms = alarms;
}

ATF_TC(fault_survives_signals);
ATF_TC_HEAD(fault_survives_signals, tc)
{
	atf_tc_set_md_var(tc, "descr", "I12: caught signals (SIGALRM, SIGCHLD) "
	    "sent while a fault waits for its READ are no SIGBUS: the fault "
	    "completes with the bytes the controller sends after them, and the "
	    "handlers run once it has");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(fault_survives_signals, tc)
{
	struct dqt_fixture f;
	struct dqt_child ch;
	struct i12_res r;

	setup(&f, 9);
	dqt_hold(&f.c, true);
	dqt_spawn(&ch, child_fault_signals, &f.o->fd);
	/* The READ was delivered: the child is inside the fault's wait. */
	ATF_REQUIRE(dqt_wait_held(&f.c, 1, DQT_WAIT_MS));
	dqt_lock(&f.c);
	ATF_CHECK_EQ(DQ_OP_READ, f.c.held[0].op);
	ATF_REQUIRE_EQ(0, f.c.held[0].offset);
	dqt_unlock(&f.c);
	ATF_REQUIRE_EQ(0, kill(ch.pid, SIGALRM));
	ATF_REQUIRE_EQ(0, kill(ch.pid, SIGCHLD));
	/*
	 * A caught signal must not end the fault.  The check that cannot
	 * miss is the reply: an interrupted event is gone, and dq_reply to
	 * it fails (ESRCH).  The INTERRUPT count is best-effort: the woken
	 * thread posts it in its own time, and no fence orders that, so the
	 * 200 ms only give a wrong INTERRUPT the chance to show by name.
	 */
	dqt_msleep(200);
	dqt_lock(&f.c);
	ATF_CHECK_EQ(0, f.c.ninterrupted);
	ATF_REQUIRE_EQ(0, dq_reply(f.c.q, f.c.held[0].id, 0, data,
	    MIN(f.c.held[0].len, sizeof(data))));
	dqt_unlock(&f.c);
	dqt_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ_MSG(0, r.sig, "signal %d", r.sig);
	ATF_CHECK_MSG(r.alarms >= 1, "handlers ran %d times", r.alarms);
	ATF_CHECK_EQ(data[7], r.v);
	dqt_hold(&f.c, false);
	dqt_fixture_fini(&f);
}

/*
 * T-A28 (rev 8 fault_single_exit): a thread waits in a fault for a READ
 * the controller holds; another thread of the process calls _exit.  The
 * exit single-threads the process (SINGLE_EXIT) before it marks it
 * exiting, and a non-catching wait is not aborted by that: the fault's
 * wait must notice by itself.  The page deadline is 3 s.
 */
static void *
fault_touch(void *arg)
{
	volatile unsigned char *p = arg;

	(void)p[0];
	return (NULL);
}

ATF_TC(fault_single_exit);
ATF_TC_HEAD(fault_single_exit, tc)
{
	atf_tc_set_md_var(tc, "descr", "_exit of a process with a thread "
	    "waiting in a served fault (T-A28)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(fault_single_exit, tc)
{
	struct dqt_fixture f;
	struct dq_policy pol;
	pthread_t thr;
	int64_t start, ms;
	int go[2], status;
	pid_t pid;
	void *p;
	char c;

	policy_shared(&pol, 0, 3000);
	setup_pol(&f, 10, &pol, DQ_MINT_F_WRITE);
	dqt_hold(&f.c, true);
	ATF_REQUIRE_EQ(0, pipe(go));
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		p = mmap(NULL, 4096, PROT_READ, MAP_SHARED, f.o->fd, 0);
		if (p == MAP_FAILED ||
		    pthread_create(&thr, NULL, fault_touch, p) != 0)
			_exit(3);
		if (read(go[0], &c, 1) != 1)
			_exit(4);
		_exit(0);
	}
	ATF_REQUIRE(dqt_wait_held(&f.c, 1, DQT_WAIT_MS));
	start = dqt_now_ms();
	ATF_REQUIRE_EQ(1, write(go[1], "g", 1));
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ms = dqt_now_ms() - start;
	ATF_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	/*
	 * The fault's wait sees the exit's single-threading and ends within
	 * a slice (it waited for the 3 s page deadline).
	 */
	ATF_CHECK_MSG(ms < 1500, "the exit took %jd ms", (intmax_t)ms);
	ATF_CHECK(dqt_wait_interrupts(&f.c, 1, DQT_WAIT_MS));
	(void)close(go[0]);
	(void)close(go[1]);
	dqt_hold(&f.c, false);
	dqt_fixture_fini(&f);
}

struct mincore_res {
	char		 vs[NPAGES + 1], vo[NPAGES + 1];
	int		 es, eo;
};

static void
child_mincore(void *arg, void *result)
{
	int *fds = arg;
	struct mincore_res *r = result;
	unsigned char *s, *o;

	s = mmap(NULL, MAPLEN, PROT_READ, MAP_SHARED, fds[0], 0);
	o = mmap(NULL, MAPLEN, PROT_READ, MAP_SHARED, fds[1], 0);
	if (s == MAP_FAILED || o == MAP_FAILED)
		_exit(3);
	(void)dqt_touch(s, false, 0, NULL);
	(void)dqt_touch(s + 2 * 4096, false, 0, NULL);
	(void)dqt_touch(o, false, 0, NULL);
	(void)dqt_touch(o + 2 * 4096, false, 0, NULL);
	r->es = mincore(s, MAPLEN, r->vs) == -1 ? errno : 0;
	r->eo = mincore(o, MAPLEN, r->vo) == -1 ? errno : 0;
}

ATF_TC(mincore_residency);
ATF_TC_HEAD(mincore_residency, tc)
{
	atf_tc_set_md_var(tc, "descr", "mincore reports the faulted pages of a "
	    "served mapping resident, as for the real file, and the untouched "
	    "ones not (the dq pager reads no pages ahead)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(mincore_residency, tc)
{
	struct dqt_fixture f;
	struct mincore_res r;
	int fds[2];

	setup(&f, 10);
	fds[0] = f.o->fd;
	fds[1] = f.oracle;
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_mincore, fds, &r, sizeof(r));
	ATF_REQUIRE_EQ(0, r.es);
	ATF_REQUIRE_EQ(0, r.eo);
	ATF_CHECK((r.vs[0] & MINCORE_INCORE) != 0);
	ATF_CHECK((r.vs[2] & MINCORE_INCORE) != 0);
	ATF_CHECK_EQ(r.vo[0] & MINCORE_INCORE, r.vs[0] & MINCORE_INCORE);
	ATF_CHECK_EQ(r.vo[2] & MINCORE_INCORE, r.vs[2] & MINCORE_INCORE);
	ATF_CHECK_EQ(0, r.vs[1] & MINCORE_INCORE);
	ATF_CHECK_EQ(0, r.vs[3] & MINCORE_INCORE);
	dqt_fixture_fini(&f);
}

struct inval_res {
	unsigned char	 before, after;
	int		 sig;
};

static void
child_invalidate(void *arg, void *result)
{
	struct dqt_sync *s = arg;
	struct inval_res *r = result;
	unsigned char *p;
	int *fdp;

	fdp = (int *)(void *)(s + 1);
	p = mmap(NULL, 4096, PROT_READ, MAP_SHARED, *fdp, 0);
	if (p == MAP_FAILED)
		_exit(3);
	r->sig = dqt_touch(p + 9, false, 0, &r->before);
	dqt_sync_post(s->toparent[1]);
	(void)dqt_sync_wait(s->tochild[0], DQT_WAIT_MS);
	r->sig |= dqt_touch(p + 9, false, 0, &r->after);
}

ATF_TC(invalidate_through_mapping);
ATF_TC_HEAD(invalidate_through_mapping, tc)
{
	atf_tc_set_md_var(tc, "descr", "the controller changes the backing "
	    "bytes and pushes INVALIDATE: an existing mapping, never unmapped, "
	    "sees the new bytes at its next access (a new READ)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(invalidate_through_mapping, tc)
{
	struct dqt_fixture f;
	struct {
		struct dqt_sync s;
		int fd;
	} a;
	struct dqt_child ch;
	struct inval_res r;
	unsigned char nb;
	unsigned reads;

	setup(&f, 11);
	dqt_sync_init(&a.s);
	a.fd = f.o->fd;
	dqt_spawn(&ch, child_invalidate, &a);
	ATF_REQUIRE(dqt_sync_wait(a.s.toparent[0], DQT_WAIT_MS));
	reads = dqt_events(&f.c, DQ_OP_READ);
	nb = (unsigned char)~data[9];
	ATF_REQUIRE_EQ(1, pwrite(f.backing, &nb, 1, 9));
	ATF_REQUIRE_MSG(dq_push_invalidate(f.c.q, f.o->id, 0, 0) == 0,
	    "INVALIDATE: %s", strerror(errno));
	dqt_sync_post(a.s.tochild[1]);
	dqt_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ(0, r.sig);
	ATF_CHECK_EQ(data[9], r.before);
	ATF_CHECK_EQ(nb, r.after);
	dqt_lock(&f.c);
	ATF_CHECK(f.c.events[DQ_OP_READ] > reads);
	dqt_unlock(&f.c);
	dqt_fixture_fini(&f);
}

static void
child_fork_revoke(void *arg, void *result)
{
	struct dqt_sync *s = arg;
	struct bus_res *r = result;
	unsigned char *p;
	int *fdp, status;
	pid_t pid;

	fdp = (int *)(void *)(s + 1);
	p = mmap(NULL, 2 * 4096, PROT_READ, MAP_SHARED, *fdp, 0);
	if (p == MAP_FAILED)
		_exit(3);
	(void)dqt_touch(p, false, 0, NULL);
	pid = fork();
	if (pid == 0) {
		/* The grandchild inherits the mapping. */
		dqt_sync_post(s->toparent[1]);
		(void)dqt_sync_wait(s->tochild[0], DQT_WAIT_MS);
		_exit(dqt_touch(p + 4096, false, 0, NULL));
	}
	(void)waitpid(pid, &status, 0);
	r->sig_err = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

ATF_TC(fork_mapping_revoke);
ATF_TC_HEAD(fork_mapping_revoke, tc)
{
	atf_tc_set_md_var(tc, "descr", "a forked child's inherited mapping "
	    "raises SIGBUS after DQ_IOC_REVOKE");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(fork_mapping_revoke, tc)
{
	struct dqt_fixture f;
	struct {
		struct dqt_sync s;
		int fd;
	} a;
	struct dqt_child ch;
	struct bus_res r;

	setup(&f, 12);
	dqt_sync_init(&a.s);
	a.fd = f.o->fd;
	dqt_spawn(&ch, child_fork_revoke, &a);
	ATF_REQUIRE(dqt_sync_wait(a.s.toparent[0], DQT_WAIT_MS));
	ATF_REQUIRE_EQ(0, dq_revoke(f.c.q, f.o->id));
	dqt_sync_post(a.s.tochild[1]);
	dqt_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ(SIGBUS, r.sig_err);
	dqt_fixture_fini(&f);
}

struct vm_res {
	int		 found;
	int		 type;
	char		 path[PATH_MAX];
	uint64_t	 size, fileid;
};

static void
child_vmmap(void *arg, void *result)
{
	int fd = *(int *)arg;
	struct vm_res *r = result;
	struct kinfo_vmentry *kv;
	unsigned char *p;
	int i, n;

	p = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED)
		_exit(3);
	(void)dqt_touch(p, false, 0, NULL);
	kv = kinfo_getvmmap(getpid(), &n);
	if (kv == NULL)
		_exit(4);
	for (i = 0; i < n; i++) {
		if (kv[i].kve_start != (uintptr_t)p)
			continue;
		r->found = 1;
		r->type = kv[i].kve_type;
		(void)strlcpy(r->path, kv[i].kve_path, sizeof(r->path));
		r->size = kv[i].kve_vn_size;
		r->fileid = kv[i].kve_vn_fileid;
	}
	free(kv);
}

ATF_TC(vmmap_identity);
ATF_TC_HEAD(vmmap_identity, tc)
{
	atf_tc_set_md_var(tc, "descr", "kinfo_getvmmap (procstat -v) shows a "
	    "served mapping as a vnode mapping with the presented path, size "
	    "and file id");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(vmmap_identity, tc)
{
	struct dqt_fixture f;
	struct vm_res r;

	setup(&f, 13);
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_vmmap, &f.o->fd, &r, sizeof(r));
	ATF_REQUIRE(r.found);
	ATF_CHECK_EQ(KVME_TYPE_VNODE, r.type);
	ATF_CHECK_STREQ(backing_path, r.path);
	ATF_CHECK_EQ(DATA_LEN, r.size);
	ATF_CHECK_EQ(f.o->ident.di_ino, r.fileid);
	dqt_fixture_fini(&f);
}

struct short_res {
	int		 sig;
	struct dqt_rr	 rd;
};

static void
child_short(void *arg, void *result)
{
	int *fds = arg;
	struct short_res *r = result;
	unsigned char *p, buf[64];

	p = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fds[0], 0);
	if (p == MAP_FAILED)
		_exit(3);
	r->sig = dqt_touch(p + 4000, false, 0, NULL);
	r->rd.rv = pread(fds[1], buf, sizeof(buf), 4000);
	r->rd.err = r->rd.rv == -1 ? errno : 0;
}

ATF_TC(short_reply_inside_size);
ATF_TC_HEAD(short_reply_inside_size, tc)
{
	atf_tc_set_md_var(tc, "descr", "a READ answered short while the "
	    "presented size says the bytes exist is an error, not zeros: "
	    "SIGBUS for a fault, EIO for a DQ_CACHE_DATA read");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(short_reply_inside_size, tc)
{
	struct dqt_fixture f;
	struct dqt_object *m, *d;
	struct dq_policy pol;
	struct short_res r;
	int fds[2];

	setup(&f, 14);
	/* Both present DATA_LEN bytes and serve only 100. */
	dq_policy_default(&pol);
	m = dqt_mint_ident(&f.c, &f.o->ident, &pol, data, 100);
	pol.dp_cache = DQ_CACHE_DATA;
	d = dqt_mint_ident(&f.c, &f.o->ident, &pol, data, 100);
	fds[0] = m->fd;
	fds[1] = d->fd;
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_short, fds, &r, sizeof(r));
	ATF_CHECK_EQ(SIGBUS, r.sig);
	ATF_CHECK_EQ(-1, r.rd.rv);
	ATF_CHECK_EQ(EIO, r.rd.err);
	dqt_fixture_fini(&f);
}

/*
 * T-R02: the path a served mapping reports (kinfo_getvmmap, which procstat
 * -v reads, and linprocfs maps).  A runs under a served root with /a
 * mapped; it reads its own rows, and the test, unattached, reads A's.
 */
struct vmp_arg {
	int	 tochild[2];
	int	 toparent[2];
	int	 lpfd;		/* a real directory holding linprocfs */
};

struct vmp_res {
	int	 err[4];
	char	 kve[PATH_MAX];	/* A's own kinfo_getvmmap row */
	char	 kf[PATH_MAX];	/* A's own kinfo_getfile row of the fd */
	char	 lp[PATH_MAX];	/* A's own linprocfs maps row */
};

/* The path of the mapping at start in a kinfo_getvmmap table, or NULL. */
static bool
vm_kve_path(pid_t pid, uintptr_t start, char *out)
{
	struct kinfo_vmentry *kve;
	int cnt, i;
	bool found;

	out[0] = '\0';
	kve = kinfo_getvmmap(pid, &cnt);
	if (kve == NULL)
		return (false);
	found = false;
	for (i = 0; i < cnt; i++) {
		if (kve[i].kve_start == start) {
			strlcpy(out, kve[i].kve_path, PATH_MAX);
			found = true;
			break;
		}
	}
	free(kve);
	return (found);
}

/* The name field of a linprocfs maps line starting at start. */
static int
vm_lp_path(int lpfd, pid_t pid, uintptr_t start, char *out)
{
	char name[64], buf[16384], key[32], *line, *next, *sp;
	ssize_t n;
	int fd;

	out[0] = '\0';
	snprintf(name, sizeof(name), "%d/maps", (int)pid);
	fd = openat(lpfd, name, O_RDONLY);
	if (fd < 0)
		return (errno);
	n = dqt_read_full(fd, buf, sizeof(buf) - 1);
	(void)close(fd);
	buf[n] = '\0';
	snprintf(key, sizeof(key), "%016lx-", (unsigned long)start);
	for (line = buf; line != NULL && *line != '\0'; line = next) {
		next = strchr(line, '\n');
		if (next != NULL)
			*next++ = '\0';
		if (strncmp(line, key, strlen(key)) != 0)
			continue;
		sp = strrchr(line, ' ');
		strlcpy(out, sp != NULL ? sp + 1 : "", PATH_MAX);
		return (0);
	}
	return (ENOENT);
}

static void
vm_a_fn(void *argp, void *out)
{
	struct vmp_arg *v = argp;
	struct vmp_res *r = out;
	struct kinfo_file *kif;
	volatile unsigned char *p;
	uintptr_t start;
	pid_t me;
	int cnt, fd, i;
	char c;

	fd = open("/a", O_RDONLY);
	r->err[0] = fd < 0 ? errno : 0;
	p = fd < 0 ? MAP_FAILED :
	    mmap(NULL, PAGE_SIZE, PROT_READ, MAP_SHARED, fd, 0);
	r->err[1] = p == MAP_FAILED ? errno : 0;
	start = p == MAP_FAILED ? 0 : (uintptr_t)p;
	if (p != MAP_FAILED)
		(void)p[0];
	if (!vm_kve_path(getpid(), start, r->kve))
		r->err[2] = ENOENT;
	kif = kinfo_getfile(getpid(), &cnt);
	for (i = 0; kif != NULL && i < cnt; i++)
		if (kif[i].kf_fd == fd)
			strlcpy(r->kf, kif[i].kf_path, sizeof(r->kf));
	free(kif);
	r->err[3] = vm_lp_path(v->lpfd, getpid(), start, r->lp);
	me = getpid();
	(void)write(v->toparent[1], &me, sizeof(me));
	(void)write(v->toparent[1], &start, sizeof(start));
	(void)read(v->tochild[0], &c, 1);
}

static bool
vm_mount_linprocfs(const char *dir)
{
	struct iovec iov[4];

	if (modfind("linprocfs") < 0 && kldload("linprocfs") < 0 &&
	    errno != EEXIST)
		return (false);
	if (mkdir(dir, 0755) != 0)
		return (false);
	iov[0].iov_base = __DECONST(char *, "fstype");
	iov[0].iov_len = sizeof("fstype");
	iov[1].iov_base = __DECONST(char *, "linprocfs");
	iov[1].iov_len = sizeof("linprocfs");
	iov[2].iov_base = __DECONST(char *, "fspath");
	iov[2].iov_len = sizeof("fspath");
	iov[3].iov_base = __DECONST(char *, dir);
	iov[3].iov_len = strlen(dir) + 1;
	return (nmount(iov, 4, 0) == 0);
}

DQT_TREE_TC_CLEANUP(vmmap_path_served_root);
ATF_TC_BODY(vmmap_path_served_root, tc)
{
	struct dqt_tree s;
	struct vmp_arg v;
	struct vmp_res ra;
	char raw[PATH_MAX], viewed[PATH_MAX];
	uintptr_t start;
	size_t got;
	int pd, status, ready[2], go[2], back[2];
	pid_t apid, pid;
	char c;

	dqt_tree_make("t");
	/* A reads linprocfs through a real directory: PASS it. */
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT | DQ_TREE_F_OUTSIDE_PASS);
	ATF_REQUIRE_MSG(vm_mount_linprocfs("lp"), "linprocfs: %s",
	    strerror(errno));
	memset(&v, 0, sizeof(v));
	v.lpfd = open("lp", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(v.lpfd >= 0);
	ATF_REQUIRE(pipe(v.tochild) == 0 && pipe(v.toparent) == 0);
	snprintf(raw, sizeof(raw), "%s/a", s.backing);

	/* A, run by hand: it stays alive while the test looks at it. */
	ATF_REQUIRE(pipe(ready) == 0 && pipe(go) == 0 && pipe(back) == 0);
	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(s.q);
		close(s.sroot);
		close(s.bfd);
		(void)write(ready[1], "r", 1);
		if (read(go[0], &c, 1) != 1)
			_exit(1);
		memset(&ra, 0, sizeof(ra));
		vm_a_fn(&v, &ra);
		_exit(write(back[1], &ra, sizeof(ra)) == (ssize_t)sizeof(ra) ?
		    0 : DQT_EXIT_NORESULT);
	}
	close(ready[1]);
	close(go[0]);
	close(back[1]);
	ATF_REQUIRE(read(ready[0], &c, 1) == 1);
	ATF_REQUIRE(dq_attach_starts(s.q, pd, s.sroot, s.sroot) == 0);
	ATF_REQUIRE(write(go[1], "g", 1) == 1);
	ATF_REQUIRE(read(v.toparent[0], &apid, sizeof(apid)) ==
	    sizeof(apid));
	ATF_REQUIRE(read(v.toparent[0], &start, sizeof(start)) ==
	    sizeof(start));

	/* The test, unattached: the raw di_path, by both routes. */
	ATF_CHECK_MSG(vm_kve_path(apid, start, viewed), "no row at %#jx",
	    (uintmax_t)start);
	ATF_CHECK_STREQ(raw, viewed);
	ATF_CHECK_EQ(0, vm_lp_path(v.lpfd, apid, start, viewed));
	ATF_CHECK_STREQ(raw, viewed);

	ATF_REQUIRE(write(v.tochild[1], "g", 1) == 1);
	memset(&ra, 0, sizeof(ra));
	got = dqt_read_full(back[0], &ra, sizeof(ra));
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	dqt_require_exit0(status, "A");
	ATF_REQUIRE_EQ(sizeof(ra), got);
	DQT_CHECK_ERRNO(0, ra.err[0], "open /a");
	DQT_CHECK_ERRNO(0, ra.err[1], "mmap /a");
	DQT_CHECK_ERRNO(0, ra.err[2], "own vmmap row");
	DQT_CHECK_ERRNO(0, ra.err[3], "own linprocfs row");
	/* The descriptor's own row is presented (D174). */
	ATF_CHECK_STREQ("/a", ra.kf);
	/*
	 * The mapping's rows are presented to A as the descriptor's is,
	 * by both routes (B2: they showed the raw di_path, the backing
	 * path outside its root).
	 */
	ATF_CHECK_STREQ("/a", ra.kve);
	ATF_CHECK_STREQ("/a", ra.lp);
	close(pd);
	close(v.lpfd);
	dqt_tree_stop(&s);
}
ATF_TC_CLEANUP(vmmap_path_served_root, tc)
{

	(void)unmount("lp", MNT_FORCE);
}

/*
 * Review 1 M2: a served tree (dq_serve_tree) keeps the backing file of an
 * object whose CLOSE says mappings outlived it (DQ_EVENT_F_MAPPED), so a
 * page faulted in after the close is still served; the object leaves the
 * tree at RELEASE.  rtld's open, mmap, close is this pattern.  A tree
 * that closed its backing file at that CLOSE would answer the page-in
 * EIO: SIGBUS.
 */
#define	TREE_PAGES	3

struct treemap_arg {
	int		 posted[2], go[2];
};

struct treemap_res {
	int		 err[3];	/* open, mmap, close */
	int		 sig;
	unsigned char	 val;
	int		 resident;	/* page 2 before the touch: 1, -1 error */
};

static void
tree_map_fn(void *argp, void *out)
{
	struct treemap_arg *a = argp;
	struct treemap_res *r = out;
	unsigned char *p;
	char c, inc;
	int fd;

	fd = open("/big", O_RDONLY);
	r->err[0] = fd < 0 ? errno : 0;
	if (fd < 0)
		return;
	p = mmap(NULL, TREE_PAGES * 4096, PROT_READ, MAP_SHARED, fd, 0);
	r->err[1] = p == MAP_FAILED ? errno : 0;
	if (p == MAP_FAILED)
		return;
	/* No read-ahead: page 2 stays out until it is touched. */
	(void)madvise(p, TREE_PAGES * 4096, MADV_RANDOM);
	(void)dqt_touch(p, false, 0, NULL);
	r->err[2] = close(fd) == 0 ? 0 : errno;
	c = 'c';
	(void)write(a->posted[1], &c, 1);
	if (read(a->go[0], &c, 1) != 1)
		return;
	/*
	 * Not resident (mincore says so, or the case proves nothing): the
	 * touch is a page-in after the close.
	 */
	r->resident = mincore(p + 2 * 4096, 4096, &inc) == 0 ?
	    ((inc & MINCORE_INCORE) != 0 ? 1 : 0) : -1;
	r->sig = dqt_touch(p + 2 * 4096 + 7, false, 0, &r->val);
	(void)munmap(p, TREE_PAGES * 4096);
}

struct treemap_thr {
	struct dqt_tree		*s;
	struct treemap_arg	*a;
	struct treemap_res	 r;
	int			 status;
};

static void *
tree_map_thread(void *arg)
{
	struct treemap_thr *t = arg;

	t->status = dqt_tree_child(t->s, t->s->sroot, t->s->sroot,
	    tree_map_fn, t->a, &t->r, sizeof(t->r));
	return (NULL);
}

DQT_TREE_TC(served_tree_mapping_outlives_close);
ATF_TC_BODY(served_tree_mapping_outlives_close, tc)
{
	unsigned char buf[TREE_PAGES * 4096];
	struct treemap_arg a;
	struct treemap_thr t;
	struct pollfd pfd;
	struct dqt_tree s;
	pthread_t thr;
	uint64_t cobj, robj;
	int fd, cobjs, robjs;
	bool cmapped, released;
	size_t i;
	char c;

	dqt_tree_make("t");
	for (i = 0; i < sizeof(buf); i++)
		buf[i] = (unsigned char)(i * 7 + 3);
	fd = open("t/big", O_CREAT | O_TRUNC | O_WRONLY, 0644);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ((ssize_t)sizeof(buf), write(fd, buf, sizeof(buf)));
	(void)close(fd);
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT);
	ATF_REQUIRE(pipe(a.posted) == 0 && pipe(a.go) == 0);
	memset(&t, 0, sizeof(t));
	t.s = &s;
	t.a = &a;
	ATF_REQUIRE_EQ(0, pthread_create(&thr, NULL, tree_map_thread, &t));
	pfd.fd = a.posted[0];
	pfd.events = POLLIN;
	ATF_REQUIRE_MSG(poll(&pfd, 1, 4 * DQT_WAIT_MS) == 1, "the child did not "
	    "map and close /big");
	ATF_REQUIRE_EQ(1, read(a.posted[0], &c, 1));
	cmapped = dqt_tree_wait_term(&s, DQ_OP_CLOSE, DQ_EVENT_F_MAPPED,
	    4 * DQT_WAIT_MS, &cobj, &cobjs);
	ATF_CHECK_MSG(cmapped, "no CLOSE+MAPPED for /big");
	c = 'g';
	ATF_REQUIRE_EQ(1, write(a.go[1], &c, 1));
	ATF_REQUIRE_EQ(0, pthread_join(thr, NULL));
	dqt_require_exit0(t.status, "the mapping child");
	ATF_CHECK_EQ(0, t.r.err[0]);
	ATF_CHECK_EQ(0, t.r.err[1]);
	ATF_CHECK_EQ(0, t.r.err[2]);
	ATF_REQUIRE_EQ_MSG(0, t.r.resident, "page 2 was %s before the touch: "
	    "no page-in to prove", t.r.resident == 1 ? "resident" :
	    "unknown (mincore failed)");
	ATF_CHECK_EQ_MSG(0, t.r.sig, "a page-in after the close: signal %d",
	    t.r.sig);
	ATF_CHECK_EQ(buf[2 * 4096 + 7], t.r.val);
	released = dqt_tree_wait_term(&s, DQ_OP_RELEASE, 0, 4 * DQT_WAIT_MS,
	    &robj, &robjs);
	ATF_CHECK_MSG(released, "no RELEASE for /big after its munmap");
	if (cmapped && released) {
		ATF_CHECK_EQ(cobj, robj);
		ATF_CHECK_EQ_MSG(cobjs - 1, robjs, "the tree held %d objects "
		    "after CLOSE+MAPPED and %d after RELEASE", cobjs, robjs);
	}
	dqt_tree_stop(&s);
}

/* How many times the kernel message buffer holds needle. */
static int
msgbuf_count(const char *needle)
{
	const char *p;
	size_t len;
	char *buf;
	int n;

	len = 0;
	ATF_REQUIRE_MSG(sysctlbyname("kern.msgbuf", NULL, &len, NULL, 0) == 0,
	    "kern.msgbuf: %s", strerror(errno));
	len += 4096;
	buf = malloc(len + 1);
	ATF_REQUIRE(buf != NULL);
	ATF_REQUIRE_MSG(sysctlbyname("kern.msgbuf", buf, &len, NULL, 0) == 0,
	    "kern.msgbuf: %s", strerror(errno));
	buf[len] = '\0';
	n = 0;
	for (p = buf; (p = strstr(p, needle)) != NULL; p += strlen(needle))
		n++;
	free(buf);
	return (n);
}

static void
child_fault_forever(void *arg, void *result __unused)
{
	int fd = *(int *)arg;
	unsigned char *p;

	p = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED)
		_exit(3);
	(void)dqt_touch(p, false, 0, NULL);
	_exit(5);		/* the READ is held: never reached */
}

ATF_TC(abandoned_pagein_quiet);
ATF_TC_HEAD(abandoned_pagein_quiet, tc)
{
	atf_tc_set_md_var(tc, "descr", "a program killed while its fault "
	    "waits for a served page leaves no 'vm_fault: pager read error' "
	    "console line, as a program on a disk leaves none (Q8 (a); dev "
	    "prints the line for the killed pid)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(abandoned_pagein_quiet, tc)
{
	struct dqt_fixture f;
	struct dqt_child ch;
	char needle[96];
	int before, after, status;

	setup(&f, 14);
	dqt_hold(&f.c, true);
	dqt_spawn(&ch, child_fault_forever, &f.o->fd);
	ATF_REQUIRE(dqt_wait_held(&f.c, 1, DQT_WAIT_MS));
	(void)snprintf(needle, sizeof(needle),
	    "vm_fault: pager read error, pid %d (", (int)ch.pid);
	before = msgbuf_count(needle);
	ATF_REQUIRE_EQ(0, kill(ch.pid, SIGKILL));
	ATF_REQUIRE_EQ(ch.pid, waitpid(ch.pid, &status, 0));
	ATF_CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
	(void)close(ch.pipefd);
	after = msgbuf_count(needle);
	ATF_CHECK_EQ_MSG(before, after, "the console gained %d line(s) "
	    "\"%s...\"", after - before, needle);
	ATF_CHECK(dqt_wait_interrupts(&f.c, 1, DQT_WAIT_MS));
	dqt_hold(&f.c, false);
	dqt_fixture_fini(&f);
}

/*
 * C9 (ux-4): close versus the last munmap (dq-ux4-close-vs-unmap-r2.md rev
 * 7a, section 2).  A native process's close of the last descriptor is the
 * last close, as on a vnode: the flock/OFD release, NOTE_CLOSE and CLOSE
 * happen there, and a mapping that outlives it keeps the object's pages,
 * not the open file.  CLOSE then carries DQ_EVENT_F_MAPPED and the id lives
 * until RELEASE (op 19), posted once the last VM reference is gone.
 *
 * The requester is scripted: the test sends it one command at a time over
 * a pipe and reads its answer, so the test can act between any two of its
 * steps (a close, an munmap) and hold kernel threads at the debug.dq pause
 * points (options DQ_FAULT_INJECTION) between them.  The test closes its
 * own copy of the descriptor first, so the requester's close is the last.
 */
enum sc_op {
	SC_MAP = 1,	/* map[m] = mmap(MAPLEN, prot, flags, fd[fd], 0) */
	SC_STORE,	/* map[m][off] = val, read back */
	SC_LOAD,	/* map[m][off] */
	SC_UNMAP,	/* munmap(map[m], MAPLEN) */
	SC_CLOSE,	/* close(fd[fd]) */
	SC_OPEN,	/* fd[fd] = open(the oracle, O_RDWR) */
	SC_MSYNC,	/* msync(map[m], MAPLEN, val) */
	SC_FLOCK,	/* flock(fd[fd], val) */
	SC_TRUNC,	/* ftruncate(fd[fd], off) */
	SC_FORK,	/* a grandchild sharing the maps waits for SC_GSTORE */
	SC_GSTORE,	/* the grandchild stores val at map[m][off], exits */
	SC_SETUID,	/* setuid(val) */
	SC_PWRITE,	/* pwrite(fd[fd], &val, 1, off) */
	SC_EXIT,
};

#define	SC_MAPS		4
#define	SC_FDS		4
#define	SC_WAIT_MS	(4 * DQT_WAIT_MS)

struct sc_cmd {
	int		 op, m, fd, prot, flags, val;
	off_t		 off;
};

struct sc_rep {
	long		 rv;
	int		 err;
	int		 sig;
	unsigned char	 val;
};

struct sc_arg {
	int		 cmd[2], rep[2];
	int		 fds[SC_FDS];
	char		 opath[DQT_PATH_MAX];
};

struct sc {
	struct dqt_child ch;
	struct sc_arg	 a;
	bool		 sent;		/* a command awaits its answer */
};

static void
sc_child(void *arg, void *result __unused)
{
	struct sc_arg *a = arg;
	unsigned char *map[SC_MAPS];
	struct sc_cmd c, gc;
	struct sc_rep r;
	int gp[2], i, status;
	pid_t gpid;

	memset(map, 0, sizeof(map));
	gp[0] = gp[1] = -1;
	gpid = -1;
	(void)close(a->cmd[1]);
	(void)close(a->rep[0]);
	for (;;) {
		/* The test's end (or its failure) closes the pipe: leave. */
		if (dqt_read_full(a->cmd[0], &c, sizeof(c)) != sizeof(c))
			_exit(0);
		if (c.op == SC_EXIT)
			break;
		memset(&r, 0, sizeof(r));
		errno = 0;
		switch (c.op) {
		case SC_MAP:
			map[c.m] = mmap(NULL, MAPLEN, c.prot, c.flags,
			    a->fds[c.fd], 0);
			if (map[c.m] == MAP_FAILED) {
				map[c.m] = NULL;
				r.rv = -1;
			}
			break;
		case SC_STORE:
			r.sig = dqt_touch(map[c.m] + c.off, true,
			    (unsigned char)c.val, &r.val);
			break;
		case SC_LOAD:
			r.sig = dqt_touch(map[c.m] + c.off, false, 0, &r.val);
			break;
		case SC_UNMAP:
			r.rv = munmap(map[c.m], MAPLEN);
			map[c.m] = NULL;
			break;
		case SC_CLOSE:
			r.rv = close(a->fds[c.fd]);
			a->fds[c.fd] = -1;
			break;
		case SC_OPEN:
			r.rv = a->fds[c.fd] = open(a->opath, O_RDWR);
			break;
		case SC_MSYNC:
			r.rv = msync(map[c.m], MAPLEN, c.val);
			break;
		case SC_FLOCK:
			r.rv = flock(a->fds[c.fd], c.val);
			break;
		case SC_TRUNC:
			r.rv = ftruncate(a->fds[c.fd], c.off);
			break;
		case SC_SETUID:
			r.rv = setuid((uid_t)c.val);
			break;
		case SC_PWRITE:
			r.val = (unsigned char)c.val;
			r.rv = pwrite(a->fds[c.fd], &r.val, 1, c.off);
			break;
		case SC_FORK:
			if (pipe(gp) != 0) {
				r.rv = -1;
				break;
			}
			gpid = fork();
			if (gpid == 0) {
				/* Only the inherited mappings are used. */
				for (i = 0; i < SC_FDS; i++)
					if (a->fds[i] != -1)
						(void)close(a->fds[i]);
				(void)close(gp[1]);
				if (dqt_read_full(gp[0], &gc, sizeof(gc)) !=
				    sizeof(gc))
					_exit(100);
				_exit(dqt_touch(map[gc.m] + gc.off, true,
				    (unsigned char)gc.val, NULL));
			}
			(void)close(gp[0]);
			r.rv = gpid;
			break;
		case SC_GSTORE:
			r.rv = -1;
			if (write(gp[1], &c, sizeof(c)) == sizeof(c) &&
			    waitpid(gpid, &status, 0) == gpid)
				r.rv = WIFEXITED(status) ? WEXITSTATUS(status) :
				    128 + WTERMSIG(status);
			(void)close(gp[1]);
			break;
		default:
			r.rv = -1;
			errno = EINVAL;
			break;
		}
		r.err = r.rv == -1 ? errno : 0;
		if (write(a->rep[1], &r, sizeof(r)) != sizeof(r))
			_exit(4);
	}
}

/*
 * Start the requester with fds[0] = sfd (inherited) and the oracle's path
 * for SC_OPEN; sfd is then closed in the test, so the requester holds the
 * last descriptor of its open file.
 */
static void
sc_start(struct sc *s, int *sfdp, const char *opath, int extra)
{
	int i;

	memset(s, 0, sizeof(*s));
	ATF_REQUIRE_EQ(0, pipe(s->a.cmd));
	ATF_REQUIRE_EQ(0, pipe(s->a.rep));
	for (i = 0; i < SC_FDS; i++)
		s->a.fds[i] = -1;
	s->a.fds[0] = *sfdp;
	s->a.fds[2] = extra;
	if (opath != NULL)
		(void)strlcpy(s->a.opath, opath, sizeof(s->a.opath));
	dqt_spawn(&s->ch, sc_child, &s->a);
	(void)close(s->a.cmd[0]);
	(void)close(s->a.rep[1]);
	ATF_REQUIRE_EQ(0, close(*sfdp));
	*sfdp = -1;
}

static void
sc_send(struct sc *s, int op, int m, int fd, int prot, int flags, off_t off,
    int val)
{
	struct sc_cmd c;

	ATF_REQUIRE(!s->sent);
	memset(&c, 0, sizeof(c));
	c.op = op;
	c.m = m;
	c.fd = fd;
	c.prot = prot;
	c.flags = flags;
	c.off = off;
	c.val = val;
	ATF_REQUIRE_EQ(sizeof(c), (size_t)write(s->a.cmd[1], &c, sizeof(c)));
	s->sent = true;
}

static struct sc_rep
sc_recv(struct sc *s)
{
	struct pollfd pfd;
	struct sc_rep r;

	ATF_REQUIRE(s->sent);
	pfd.fd = s->a.rep[0];
	pfd.events = POLLIN;
	pfd.revents = 0;
	ATF_REQUIRE_MSG(poll(&pfd, 1, SC_WAIT_MS) == 1,
	    "the requester did not answer within %d ms", SC_WAIT_MS);
	ATF_REQUIRE_EQ_MSG(sizeof(r), dqt_read_full(s->a.rep[0], &r,
	    sizeof(r)), "the requester died");
	s->sent = false;
	return (r);
}

static struct sc_rep
sc_do(struct sc *s, int op, int m, int fd, int prot, int flags, off_t off,
    int val)
{

	sc_send(s, op, m, fd, prot, flags, off, val);
	return (sc_recv(s));
}

static void
sc_map(struct sc *s, int m, int fd, int prot, int flags)
{
	struct sc_rep r;

	r = sc_do(s, SC_MAP, m, fd, prot, flags, 0, 0);
	ATF_REQUIRE_EQ_MSG(0, r.rv, "mmap %d of fd %d: %s", m, fd,
	    strerror(r.err));
}

static int
sc_store(struct sc *s, int m, off_t off, int val)
{

	return (sc_do(s, SC_STORE, m, 0, 0, 0, off, val).sig);
}

static int
sc_load(struct sc *s, int m, off_t off, unsigned char *val)
{
	struct sc_rep r;

	r = sc_do(s, SC_LOAD, m, 0, 0, 0, off, 0);
	if (val != NULL)
		*val = r.val;
	return (r.sig);
}

static void
sc_unmap(struct sc *s, int m)
{

	ATF_REQUIRE_EQ(0, sc_do(s, SC_UNMAP, m, 0, 0, 0, 0, 0).rv);
}

static void
sc_close(struct sc *s, int fd)
{

	ATF_REQUIRE_EQ(0, sc_do(s, SC_CLOSE, 0, fd, 0, 0, 0, 0).rv);
}

static void
sc_end(struct sc *s)
{
	int dummy;

	if (s->sent)
		(void)sc_recv(s);
	sc_send(s, SC_EXIT, 0, 0, 0, 0, 0, 0);
	(void)close(s->a.cmd[1]);
	dqt_collect(&s->ch, &dummy, sizeof(dummy));
	(void)close(s->a.rep[0]);
}

/* WRITE_ASYNC bodies for object id at offset off (-1: any) seen so far. */
static unsigned
writes_of(struct dqt_ctl *c, uint64_t id, int64_t off)
    __requires_unlocked(c->mtx)
{
	unsigned n;
	int i;

	n = 0;
	dqt_lock(c);
	for (i = 0; i < c->nwr; i++)
		if (c->wr[i].object == id &&
		    (off < 0 || c->wr[i].offset == (uint64_t)off))
			n++;
	dqt_unlock(c);
	return (n);
}

static bool
cond_writes(struct dqt_ctl *c, uintptr_t id, uintptr_t n)
    __requires_exclusive(c->mtx)
{
	unsigned k;
	int i;

	k = 0;
	for (i = 0; i < c->nwr; i++)
		if (c->wr[i].object == (uint64_t)id)
			k++;
	return (k >= (unsigned)n);
}

static bool
cond_unlocks(struct dqt_ctl *c, uintptr_t o, uintptr_t n)
    __requires_exclusive(c->mtx)
{

	return (((struct dqt_object *)o)->nunlocks >= (int)n);
}

static uint64_t
objects_live(struct dqt_ctl *c)
{
	struct dq_stats2 st;

	dqt_stats2(c, &st);
	return (st.ds2_objects_live);
}

static uint64_t
close_dropped(struct dqt_ctl *c)
{
	struct dq_stats2 st;

	dqt_stats2(c, &st);
	return (st.ds2_close_dropped);
}

/*
 * The id of an object whose CLOSE was seen ends exactly once: a plain
 * CLOSE, or CLOSE with DQ_EVENT_F_MAPPED and then one RELEASE.  Waits for
 * the RELEASE when the CLOSE said MAPPED.
 */
static void
check_ends_once(struct dqt_ctl *c, uint64_t id, const char *what)
{
	unsigned closes, mapped;

	ATF_REQUIRE_MSG(dqt_wait_term(c, id, DQ_OP_CLOSE, DQT_TERM_ANY, 1,
	    SC_WAIT_MS), "%s: no CLOSE", what);
	mapped = dqt_term_count(c, id, DQ_OP_CLOSE, DQT_TERM_MAPPED);
	if (mapped != 0)
		ATF_CHECK_MSG(dqt_wait_term(c, id, DQ_OP_RELEASE, DQT_TERM_ANY,
		    1, SC_WAIT_MS), "%s: CLOSE said MAPPED and no RELEASE "
		    "followed", what);
	dqt_close_fence(c);
	closes = dqt_term_count(c, id, DQ_OP_CLOSE, DQT_TERM_ANY);
	ATF_CHECK_EQ_MSG(1, closes, "%s: %u CLOSE records", what, closes);
	ATF_CHECK_EQ_MSG(mapped != 0 ? 1u : 0u, dqt_term_count(c, id,
	    DQ_OP_RELEASE, DQT_TERM_ANY), "%s: RELEASE records", what);
}

/*
 * A barrier on dq_taskq, so a test can say that a task queued before it
 * has run (and posted nothing).  dq_taskq has two threads and runs tasks
 * first in, first out: with one of them parked in a blocker object's
 * destroy pass (debug.dq.destroy_pass_pause), the other runs every task
 * queued meanwhile in order, and a close fence's CLOSE (its own destroy
 * pass, queued last) is posted only after them.  barrier_begin parks the
 * blocker; barrier_end runs the fence, lets the blocker go and waits for
 * the blocker's own CLOSE: its thread has left the pause point (a later
 * barrier's park wait cannot count it) and its id is no longer live
 * (ds2_objects_live is lowered before CLOSE is queued).
 */
static uint64_t
barrier_begin(struct dqt_ctl *c)
{
	struct dqt_object *b;
	struct dq_policy pol;
	char path[DQT_PATH_MAX];
	int fd;

	fd = dqt_make_oracle("barrier", "b", 1, path, sizeof(path));
	dq_policy_default(&pol);
	pol.dp_events |= DQ_EVENTS_CLOSE;
	b = dqt_mint(c, fd, path, "b", 1, &pol);
	(void)close(fd);
	dqt_hook_arm(DQT_HOOK_DESTROY_PASS, 1);
	ATF_REQUIRE_EQ(0, close(b->fd));
	b->fd = -1;
	ATF_REQUIRE_MSG(dqt_hook_wait(DQT_HOOK_DESTROY_PASS, 1, DQT_WAIT_MS),
	    "the barrier's blocker did not park in its destroy pass");
	return (b->id);
}

static void
barrier_end(struct dqt_ctl *c, uint64_t blocker)
{

	dqt_close_fence(c);
	dqt_hook_release(DQT_HOOK_DESTROY_PASS);
	ATF_REQUIRE_MSG(dqt_wait_term(c, blocker, DQ_OP_CLOSE, DQT_TERM_PLAIN,
	    1, DQT_WAIT_MS), "the barrier's blocker did not end");
}

/* A policy of policy_shared() that subscribes to CLOSE. */
static void
setup_close(struct dqt_fixture *f, unsigned seed, int deadline_ms)
{
	struct dq_policy pol;

	policy_shared(&pol, DQ_EVENTS_CLOSE, deadline_ms);
	setup_pol(f, seed, &pol, DQ_MINT_F_WRITE);
}

#define	W_OFF		5000		/* a byte of page 1 */
#define	W_PAGE		4096		/* its page's offset */

struct probe_arg {
	int		 sfd;		/* a sibling served descriptor */
	char		 opath[DQT_PATH_MAX];
};

struct probe_res {
	struct dqt_rr	 s, o;
};

/* LOCK_EX|LOCK_NB through another open file of the served and real file. */
static void
child_probe_flock(void *arg, void *result)
{
	struct probe_arg *a = arg;
	struct probe_res *r = result;
	int ofd;

	DQT_RR(r->s, flock(a->sfd, LOCK_EX | LOCK_NB));
	ofd = open(a->opath, O_RDWR);
	if (ofd == -1) {
		r->o.rv = -2;
		r->o.err = errno;
		return;
	}
	DQT_RR(r->o, flock(ofd, LOCK_EX | LOCK_NB));
}

ATF_TC(close_unlocks_while_mapped);
ATF_TC_HEAD(close_unlocks_while_mapped, tc)
{
	atf_tc_set_md_var(tc, "descr", "C9: a native process that flocks, "
	    "maps and closes a served file releases the lock at the close, "
	    "before munmap, as the real file does: the controller has the "
	    "UNLOCK_ALL and another open file gets LOCK_EX|LOCK_NB");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(close_unlocks_while_mapped, tc)
{
	struct dqt_fixture f;
	struct dqt_object *o2;
	struct dq_policy pol;
	struct probe_arg pa;
	struct probe_res pr;
	struct sc s;

	policy_shared(&pol, 0, DQ_DEADLINE_DEFAULT);
	setup_pol(&f, 30, &pol, DQ_MINT_F_WRITE);
	o2 = dqt_mint_backing(&f.c, f.backing, backing_path, &pol,
	    DQ_MINT_F_WRITE);
	sc_start(&s, &f.o->fd, oracle_path, -1);
	ATF_REQUIRE(sc_do(&s, SC_OPEN, 0, 1, 0, 0, 0, 0).rv >= 0);
	ATF_REQUIRE_EQ(0, sc_do(&s, SC_FLOCK, 0, 0, 0, 0, 0, LOCK_EX).rv);
	ATF_REQUIRE_EQ(0, sc_do(&s, SC_FLOCK, 0, 1, 0, 0, 0, LOCK_EX).rv);
	sc_map(&s, 0, 0, PROT_READ, MAP_SHARED);
	sc_map(&s, 1, 1, PROT_READ, MAP_SHARED);
	ATF_REQUIRE_EQ(0, sc_load(&s, 0, 0, NULL));
	ATF_REQUIRE_EQ(0, sc_load(&s, 1, 0, NULL));
	sc_close(&s, 0);
	sc_close(&s, 1);
	/* Both mappings live: the closes were the last. */
	ATF_CHECK_MSG(dqt_wait_cond(&f.c, cond_unlocks, (uintptr_t)f.o, 1,
	    DQT_WAIT_MS), "no UNLOCK_ALL at the close: the mapping holds the "
	    "open file until munmap (N9)");
	memset(&pa, 0, sizeof(pa));
	pa.sfd = o2->fd;
	(void)strlcpy(pa.opath, oracle_path, sizeof(pa.opath));
	memset(&pr, 0, sizeof(pr));
	dqt_run_child(child_probe_flock, &pa, &pr, sizeof(pr));
	ATF_CHECK_EQ_MSG(0, pr.o.rv, "the oracle: flock: %s",
	    strerror(pr.o.err));
	ATF_CHECK_EQ_MSG(pr.o.rv, pr.s.rv, "the served file's lock outlived "
	    "the last close: %s", strerror(pr.s.err));
	sc_unmap(&s, 0);
	sc_unmap(&s, 1);
	sc_end(&s);
	dqt_fixture_fini(&f);
}

/*
 * Audit 2026-12-02 2b: RELEASE's credential ids are the file's own
 * (f_cred), as deferred I/O on behalf of a file uses (vn_closefile's
 * VOP_CLOSE, NFS write-back), not those of whoever drops the last
 * reference; CLOSE's are the closing thread's.  The controller opened the
 * object (f_cred root); a requester that became uid 1234 closes it and
 * unmaps it last.
 */
ATF_TC(release_ids_file_cred);
ATF_TC_HEAD(release_ids_file_cred, tc)
{
	atf_tc_set_md_var(tc, "descr", "audit 2026-12-02 2b: a mapped object "
	    "closed and unmapped by a requester that is uid 1234: CLOSE carries "
	    "uid 1234, RELEASE the kernel caller with the file's credential "
	    "(uid 0)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(release_ids_file_cred, tc)
{
	struct dqt_fixture f;
	struct dq_caller cl, rl;
	struct sc s;
	uint64_t id;

	setup_close(&f, 32, DQ_DEADLINE_DEFAULT);
	id = f.o->id;
	sc_start(&s, &f.o->fd, NULL, -1);
	sc_map(&s, 0, 0, PROT_READ, MAP_SHARED);
	ATF_REQUIRE_EQ(0, sc_load(&s, 0, 0, NULL));
	ATF_REQUIRE_EQ(0, sc_do(&s, SC_SETUID, 0, 0, 0, 0, 0, 1234).rv);
	sc_close(&s, 0);
	ATF_REQUIRE(dqt_wait_term(&f.c, id, DQ_OP_CLOSE, DQT_TERM_MAPPED, 1,
	    SC_WAIT_MS));
	sc_unmap(&s, 0);
	ATF_REQUIRE(dqt_wait_term(&f.c, id, DQ_OP_RELEASE, DQT_TERM_ANY, 1,
	    SC_WAIT_MS));
	dqt_lock(&f.c);
	cl = f.c.op_caller[DQ_OP_CLOSE];
	rl = f.c.op_caller[DQ_OP_RELEASE];
	dqt_unlock(&f.c);
	ATF_CHECK_EQ(1234, cl.dc_uid);
	ATF_CHECK_EQ(1234, cl.dc_euid);
	ATF_CHECK((rl.dc_flags & DQ_CALLER_F_KERNEL) != 0);
	ATF_CHECK_EQ(0, rl.dc_pid);
	ATF_CHECK_EQ_MSG(0, rl.dc_uid, "RELEASE uid %u: not the file's "
	    "credential", rl.dc_uid);
	ATF_CHECK_EQ(0, rl.dc_euid);
	sc_end(&s);
	dqt_fixture_fini(&f);
}

ATF_TC(close_record_mapped_flag);
ATF_TC_HEAD(close_record_mapped_flag, tc)
{
	atf_tc_set_md_var(tc, "descr", "C9: the last close of a mapped "
	    "object posts CLOSE with DQ_EVENT_F_MAPPED and the id stays "
	    "counted; the munmap posts RELEASE for the same object, by which "
	    "the id is no longer counted");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(close_record_mapped_flag, tc)
{
	struct dqt_fixture f;
	struct sc s;
	uint64_t id, live;

	setup_close(&f, 31, DQ_DEADLINE_DEFAULT);
	id = f.o->id;
	sc_start(&s, &f.o->fd, NULL, -1);
	sc_map(&s, 0, 0, PROT_READ, MAP_SHARED);
	ATF_REQUIRE_EQ(0, sc_load(&s, 0, 0, NULL));
	live = objects_live(&f.c);
	sc_close(&s, 0);
	ATF_CHECK_MSG(dqt_wait_term(&f.c, id, DQ_OP_CLOSE, DQT_TERM_MAPPED, 1,
	    SC_WAIT_MS), "no CLOSE with DQ_EVENT_F_MAPPED at the close of a "
	    "mapped object");
	ATF_CHECK_EQ(0, dqt_term_count(&f.c, id, DQ_OP_CLOSE,
	    DQT_TERM_PLAIN));
	ATF_CHECK_EQ(0, dqt_term_count(&f.c, id, DQ_OP_RELEASE,
	    DQT_TERM_ANY));
	ATF_CHECK_EQ_MSG(live, objects_live(&f.c), "the id ended at a CLOSE "
	    "that said MAPPED");
	sc_unmap(&s, 0);
	ATF_CHECK_MSG(dqt_wait_term(&f.c, id, DQ_OP_RELEASE, DQT_TERM_ANY, 1,
	    SC_WAIT_MS), "no RELEASE after the last munmap");
	ATF_CHECK_EQ_MSG(live - 1, objects_live(&f.c), "the id is still "
	    "counted when its RELEASE is read");
	/*
	 * CLOSE carries the closing process; RELEASE, a VM event that may
	 * come from another process after the closer exited, the kernel
	 * (review 1 L1).
	 */
	dqt_lock(&f.c);
	ATF_CHECK_EQ(s.ch.pid, f.c.op_caller[DQ_OP_CLOSE].dc_pid);
	ATF_CHECK((f.c.op_caller[DQ_OP_RELEASE].dc_flags &
	    DQ_CALLER_F_KERNEL) != 0);
	ATF_CHECK_EQ(0, f.c.op_caller[DQ_OP_RELEASE].dc_pid);
	dqt_unlock(&f.c);
	sc_end(&s);
	dqt_fixture_fini(&f);
}

/* Map page 0..2 readable, touch them, close: the mapped-after-close setup. */
static void
mapped_closed(struct dqt_fixture *f, unsigned seed, uint32_t events,
    struct sc *s)
{
	struct dq_policy pol;
	int i;

	policy_shared(&pol, events, DQ_DEADLINE_DEFAULT);
	setup_pol(f, seed, &pol, DQ_MINT_F_WRITE);
	sc_start(s, &f->o->fd, NULL, -1);
	sc_map(s, 0, 0, PROT_READ, MAP_SHARED);
	for (i = 0; i < NPAGES; i++)
		ATF_REQUIRE_EQ(0, sc_load(s, 0, i * 4096, NULL));
	sc_close(s, 0);
}

ATF_TC(revoke_after_close_sigbus);
ATF_TC_HEAD(revoke_after_close_sigbus, tc)
{
	atf_tc_set_md_var(tc, "descr", "C9 (I10): REVOKE of an object closed "
	    "while mapped removes its pages: the next access through the "
	    "mapping is SIGBUS");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(revoke_after_close_sigbus, tc)
{
	struct dqt_fixture f;
	struct sc s;

	mapped_closed(&f, 32, 0, &s);
	ATF_REQUIRE_EQ(0, dq_revoke(f.c.q, f.o->id));
	ATF_CHECK_EQ(SIGBUS, sc_load(&s, 0, 9, NULL));
	sc_unmap(&s, 0);
	sc_end(&s);
	dqt_fixture_fini(&f);
}

ATF_TC(release_after_revoke);
ATF_TC_HEAD(release_after_revoke, tc)
{
	atf_tc_set_md_var(tc, "descr", "C9: an object closed while mapped "
	    "and revoked ends with one RELEASE at the munmap on the live "
	    "queue");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(release_after_revoke, tc)
{
	struct dqt_fixture f;
	struct sc s;
	uint64_t id;

	mapped_closed(&f, 33, DQ_EVENTS_CLOSE, &s);
	id = f.o->id;
	ATF_REQUIRE_EQ(0, dq_revoke(f.c.q, id));
	ATF_CHECK_EQ(SIGBUS, sc_load(&s, 0, 9, NULL));
	sc_unmap(&s, 0);
	ATF_CHECK_MSG(dqt_wait_term(&f.c, id, DQ_OP_RELEASE, DQT_TERM_ANY, 1,
	    SC_WAIT_MS), "no RELEASE at the munmap of a revoked object closed "
	    "while mapped");
	dqt_close_fence(&f.c);
	ATF_CHECK(dqt_term_count(&f.c, id, DQ_OP_RELEASE, DQT_TERM_ANY) <= 1);
	sc_end(&s);
	dqt_fixture_fini(&f);
}

ATF_TC(invalidate_after_close);
ATF_TC_HEAD(invalidate_after_close, tc)
{
	atf_tc_set_md_var(tc, "descr", "C9: INVALIDATE of an object closed "
	    "while mapped: the next access reads the controller's new bytes "
	    "(a new READ)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(invalidate_after_close, tc)
{
	struct dqt_fixture f;
	struct sc s;
	unsigned reads;
	unsigned char nb, v;

	mapped_closed(&f, 34, 0, &s);
	reads = dqt_events(&f.c, DQ_OP_READ);
	nb = (unsigned char)~data[9];
	ATF_REQUIRE_EQ(1, pwrite(f.backing, &nb, 1, 9));
	ATF_REQUIRE_MSG(dq_push_invalidate(f.c.q, f.o->id, 0, 0) == 0,
	    "INVALIDATE: %s", strerror(errno));
	ATF_CHECK_EQ(0, sc_load(&s, 0, 9, &v));
	ATF_CHECK_EQ(nb, v);
	ATF_CHECK(dqt_events(&f.c, DQ_OP_READ) > reads);
	sc_unmap(&s, 0);
	sc_end(&s);
	dqt_fixture_fini(&f);
}

ATF_TC(shrink_after_close);
ATF_TC_HEAD(shrink_after_close, tc)
{
	atf_tc_set_md_var(tc, "descr", "C9: SETIDENT to a smaller size of an "
	    "object closed while mapped: an access past the new end is "
	    "SIGBUS and the new last page's tail reads zero");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(shrink_after_close, tc)
{
	struct dq_ident_file *id;
	struct dqt_fixture f;
	struct sc s;
	unsigned char v;

	mapped_closed(&f, 35, 0, &s);
	id = calloc(1, sizeof(*id));
	ATF_REQUIRE(id != NULL);
	*id = f.o->ident;
	id->di_size = 4096 + 10;
	ATF_REQUIRE_MSG(dq_set_ident(f.c.q, f.o->id, id) == 0, "SETIDENT: %s",
	    strerror(errno));
	free(id);
	ATF_CHECK_EQ(SIGBUS, sc_load(&s, 0, 2 * 4096, NULL));
	v = 0xff;
	ATF_CHECK_EQ(0, sc_load(&s, 0, 4096 + 20, &v));
	ATF_CHECK_EQ(0, v);
	sc_unmap(&s, 0);
	sc_end(&s);
	dqt_fixture_fini(&f);
}

ATF_TC(msync_sync_after_close);
ATF_TC_HEAD(msync_sync_after_close, tc)
{
	atf_tc_set_md_var(tc, "descr", "C9: a byte written through a shared "
	    "writable mapping after the last close is written back by "
	    "msync(MS_SYNC), which returns 0 after the controller wrote it");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(msync_sync_after_close, tc)
{
	struct dqt_fixture f;
	struct sc_rep r;
	struct sc s;
	unsigned char got;

	setup_close(&f, 36, DQ_DEADLINE_DEFAULT);
	sc_start(&s, &f.o->fd, NULL, -1);
	sc_map(&s, 0, 0, PROT_READ | PROT_WRITE, MAP_SHARED);
	ATF_REQUIRE_EQ(0, sc_load(&s, 0, W_OFF, NULL));
	sc_close(&s, 0);
	ATF_REQUIRE_EQ(0, sc_store(&s, 0, W_OFF, 0xa1));
	r = sc_do(&s, SC_MSYNC, 0, 0, 0, 0, 0, MS_SYNC);
	ATF_CHECK_EQ_MSG(0, r.rv, "msync: %s", strerror(r.err));
	/* MS_SYNC returned: the controller had written the byte. */
	ATF_REQUIRE_EQ(1, pread(f.backing, &got, 1, W_OFF));
	ATF_CHECK_EQ(0xa1, got);
	ATF_CHECK(writes_of(&f.c, f.o->id, W_PAGE) >= 1);
	sc_unmap(&s, 0);
	check_ends_once(&f.c, f.o->id, "msync after close");
	sc_end(&s);
	dqt_fixture_fini(&f);
}

ATF_TC(sibling_truncate_mapped_after_close);
ATF_TC_HEAD(sibling_truncate_mapped_after_close, tc)
{
	atf_tc_set_md_var(tc, "descr", "T-A29 (C10): another open file of "
	    "the identity truncates while an object closed while mapped keeps "
	    "its pages; its access past the new end is SIGBUS, as the real "
	    "file's is");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(sibling_truncate_mapped_after_close, tc)
{
	struct dqt_fixture f;
	struct dqt_object *o2;
	struct dq_policy pol;
	struct sc s;
	int fd2;

	policy_shared(&pol, 0, DQ_DEADLINE_DEFAULT);
	setup_pol(&f, 37, &pol, DQ_MINT_F_WRITE);
	o2 = dqt_mint_backing(&f.c, f.backing, backing_path, &pol,
	    DQ_MINT_F_WRITE);
	fd2 = o2->fd;
	sc_start(&s, &f.o->fd, oracle_path, fd2);
	ATF_REQUIRE(sc_do(&s, SC_OPEN, 0, 1, 0, 0, 0, 0).rv >= 0);
	sc_map(&s, 0, 0, PROT_READ, MAP_SHARED);
	sc_map(&s, 1, 1, PROT_READ, MAP_SHARED);
	ATF_REQUIRE_EQ(0, sc_load(&s, 0, 2 * 4096, NULL));
	ATF_REQUIRE_EQ(0, sc_load(&s, 1, 2 * 4096, NULL));
	sc_close(&s, 0);
	ATF_REQUIRE_EQ(0, sc_do(&s, SC_TRUNC, 0, 2, 0, 0, 4096, 0).rv);
	ATF_REQUIRE_EQ(0, sc_do(&s, SC_TRUNC, 0, 1, 0, 0, 4096, 0).rv);
	ATF_CHECK_EQ(SIGBUS, sc_load(&s, 1, 2 * 4096, NULL));
	/* The sibling's truncation reached the closed, mapped object. */
	ATF_CHECK_EQ(SIGBUS, sc_load(&s, 0, 2 * 4096, NULL));
	sc_unmap(&s, 0);
	sc_unmap(&s, 1);
	sc_end(&s);
	dqt_fixture_fini(&f);
}

/*
 * T-A29 (C10): a truncation through one open reaches another open's
 * mapping, as one vnode's pages: an access past the new end is SIGBUS, and
 * a page it had dirtied past the end is dropped, so its write-back does
 * not regrow the file.  The oracle is mapped and truncated the same way.
 */
ATF_TC(sibling_truncate_mapped);
ATF_TC_HEAD(sibling_truncate_mapped, tc)
{
	atf_tc_set_md_var(tc, "descr", "T-A29 (C10): ftruncate through one "
	    "open while another maps the file and dirtied a page past the new "
	    "end: the mapping's access past the end is SIGBUS and msync does "
	    "not regrow the file, as on the real file");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(sibling_truncate_mapped, tc)
{
	struct dqt_fixture f;
	struct dqt_object *o2;
	struct dq_policy pol;
	struct stat st;
	struct sc s;

	policy_shared(&pol, 0, DQ_DEADLINE_DEFAULT);
	setup_pol(&f, 38, &pol, DQ_MINT_F_WRITE);
	o2 = dqt_mint_backing(&f.c, f.backing, backing_path, &pol,
	    DQ_MINT_F_WRITE);
	sc_start(&s, &f.o->fd, oracle_path, o2->fd);
	ATF_REQUIRE(sc_do(&s, SC_OPEN, 0, 1, 0, 0, 0, 0).rv >= 0);
	sc_map(&s, 0, 0, PROT_READ | PROT_WRITE, MAP_SHARED);
	sc_map(&s, 1, 1, PROT_READ | PROT_WRITE, MAP_SHARED);
	ATF_REQUIRE_EQ(0, sc_store(&s, 0, 2 * 4096 + 5, 0xa5));
	ATF_REQUIRE_EQ(0, sc_store(&s, 1, 2 * 4096 + 5, 0xa5));
	ATF_REQUIRE_EQ(0, sc_do(&s, SC_TRUNC, 0, 2, 0, 0, 4096, 0).rv);
	ATF_REQUIRE_EQ(0, sc_do(&s, SC_TRUNC, 0, 1, 0, 0, 4096, 0).rv);
	ATF_REQUIRE_EQ(SIGBUS, sc_load(&s, 1, 2 * 4096, NULL));
	ATF_CHECK_EQ_MSG(SIGBUS, sc_load(&s, 0, 2 * 4096, NULL), "the "
	    "sibling's mapping past the truncated end");
	ATF_REQUIRE_EQ(0, sc_do(&s, SC_MSYNC, 1, 0, 0, 0, 0, MS_SYNC).rv);
	ATF_CHECK_EQ(0, sc_do(&s, SC_MSYNC, 0, 0, 0, 0, 0, MS_SYNC).rv);
	ATF_REQUIRE_EQ(0, fstat(f.oracle, &st));
	ATF_REQUIRE_EQ(4096, st.st_size);
	ATF_REQUIRE_EQ(0, fstat(f.backing, &st));
	ATF_CHECK_EQ_MSG(4096, st.st_size, "the write-back regrew the backing "
	    "file to %jd", (intmax_t)st.st_size);
	sc_unmap(&s, 0);
	sc_unmap(&s, 1);
	sc_end(&s);
	dqt_fixture_fini(&f);
}

/*
 * T-A03 (C10): bytes written through one open are in another open's
 * mapping, as in one vnode's pages (write_resident on the siblings).
 */
ATF_TC(sibling_write_visible_in_mapping);
ATF_TC_HEAD(sibling_write_visible_in_mapping, tc)
{
	atf_tc_set_md_var(tc, "descr", "T-A03 (C10): a byte pwritten through "
	    "one open is read through another open's resident mapping, as on "
	    "the real file");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(sibling_write_visible_in_mapping, tc)
{
	struct dqt_fixture f;
	struct dqt_object *o2;
	struct dq_policy pol;
	struct sc s;
	unsigned char v;

	policy_shared(&pol, 0, DQ_DEADLINE_DEFAULT);
	setup_pol(&f, 39, &pol, DQ_MINT_F_WRITE);
	o2 = dqt_mint_backing(&f.c, f.backing, backing_path, &pol,
	    DQ_MINT_F_WRITE);
	sc_start(&s, &f.o->fd, oracle_path, o2->fd);
	ATF_REQUIRE(sc_do(&s, SC_OPEN, 0, 1, 0, 0, 0, 0).rv >= 0);
	ATF_REQUIRE(sc_do(&s, SC_OPEN, 0, 3, 0, 0, 0, 0).rv >= 0);
	sc_map(&s, 0, 2, PROT_READ, MAP_SHARED);	/* the sibling */
	sc_map(&s, 1, 1, PROT_READ, MAP_SHARED);	/* the oracle */
	ATF_REQUIRE_EQ(0, sc_load(&s, 0, 10, NULL));
	ATF_REQUIRE_EQ(0, sc_load(&s, 1, 10, NULL));
	ATF_REQUIRE_EQ(1, sc_do(&s, SC_PWRITE, 0, 3, 0, 0, 10, 0x5a).rv);
	ATF_REQUIRE_EQ(1, sc_do(&s, SC_PWRITE, 0, 0, 0, 0, 10, 0x5a).rv);
	v = 0;
	ATF_REQUIRE_EQ(0, sc_load(&s, 1, 10, &v));
	ATF_REQUIRE_EQ(0x5a, v);
	v = 0;
	ATF_REQUIRE_EQ(0, sc_load(&s, 0, 10, &v));
	ATF_CHECK_EQ_MSG(0x5a, v, "the sibling's mapping reads %#x", v);
	sc_unmap(&s, 0);
	sc_unmap(&s, 1);
	sc_end(&s);
	dqt_fixture_fini(&f);
}

/*
 * T-A03 (C10): B dirties its partial last page through a mapping, A
 * appends, B msyncs: A's appended bytes survive B's write-back of its
 * page, as one vnode's page carries both.
 */
ATF_TC(sibling_partial_page_append);
ATF_TC_HEAD(sibling_partial_page_append, tc)
{
	atf_tc_set_md_var(tc, "descr", "T-A03 (C10): an open dirties the "
	    "file's partial last page through a mapping, another open appends "
	    "past the end, the first msyncs: the appended bytes and the "
	    "mapped byte both stay, as on the real file");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(sibling_partial_page_append, tc)
{
	struct dqt_fixture f;
	struct dqt_object *o2;
	struct dq_policy pol;
	struct sc s;
	unsigned char v;
	off_t last;
	int fd;

	policy_shared(&pol, 0, DQ_DEADLINE_DEFAULT);
	setup_pol(&f, 40, &pol, DQ_MINT_F_WRITE);
	o2 = dqt_mint_backing(&f.c, f.backing, backing_path, &pol,
	    DQ_MINT_F_WRITE);
	last = NPAGES * 4096;	/* the partial last page: TAIL bytes */
	sc_start(&s, &f.o->fd, oracle_path, o2->fd);
	ATF_REQUIRE(sc_do(&s, SC_OPEN, 0, 1, 0, 0, 0, 0).rv >= 0);
	ATF_REQUIRE(sc_do(&s, SC_OPEN, 0, 3, 0, 0, 0, 0).rv >= 0);
	sc_map(&s, 0, 2, PROT_READ | PROT_WRITE, MAP_SHARED);	/* B */
	sc_map(&s, 1, 1, PROT_READ | PROT_WRITE, MAP_SHARED);	/* oracle */
	ATF_REQUIRE_EQ(0, sc_store(&s, 0, last + 5, 0xb1));
	ATF_REQUIRE_EQ(0, sc_store(&s, 1, last + 5, 0xb1));
	/* A appends inside the page, past the old end. */
	ATF_REQUIRE_EQ(1, sc_do(&s, SC_PWRITE, 0, 3, 0, 0, last + TAIL + 7,
	    0xa7).rv);
	ATF_REQUIRE_EQ(1, sc_do(&s, SC_PWRITE, 0, 0, 0, 0, last + TAIL + 7,
	    0xa7).rv);
	ATF_REQUIRE_EQ(0, sc_do(&s, SC_MSYNC, 1, 0, 0, 0, 0, MS_SYNC).rv);
	ATF_CHECK_EQ(0, sc_do(&s, SC_MSYNC, 0, 0, 0, 0, 0, MS_SYNC).rv);
	for (fd = 0; fd < 2; fd++) {
		int bf = fd == 0 ? f.oracle : f.backing;

		v = 0;
		ATF_REQUIRE_EQ(1, pread(bf, &v, 1, last + 5));
		ATF_CHECK_EQ_MSG(0xb1, v, "%s: the mapped byte %#x",
		    fd == 0 ? "oracle" : "served", v);
		v = 0;
		ATF_REQUIRE_EQ(1, pread(bf, &v, 1, last + TAIL + 7));
		ATF_CHECK_EQ_MSG(0xa7, v, "%s: the appended byte %#x",
		    fd == 0 ? "oracle" : "served", v);
	}
	sc_unmap(&s, 0);
	sc_unmap(&s, 1);
	sc_end(&s);
	dqt_fixture_fini(&f);
}

/*
 * U3: a byte written through the only writable mapping reaches the backing
 * file exactly once and the id ends exactly once, whatever the order of
 * the close, the munmap and the first destroy pass: (a) munmap, then
 * close; (b) close, the first pass held before its flush test, munmap,
 * release; (c) the same, held after its flush test.
 */
static void
last_writable_round(char order)
{
	struct dqt_fixture f;
	struct sc s;
	uint64_t id;
	unsigned char got;

	setup_close(&f, 40 + order, DQ_DEADLINE_DEFAULT);
	id = f.o->id;
	sc_start(&s, &f.o->fd, NULL, -1);
	sc_map(&s, 0, 0, PROT_READ | PROT_WRITE, MAP_SHARED);
	ATF_REQUIRE_EQ(0, sc_store(&s, 0, W_OFF, 0xa1));
	if (order == 'a') {
		sc_unmap(&s, 0);
		sc_close(&s, 0);
	} else {
		dqt_hook_arm(DQT_HOOK_DESTROY_PASS, order == 'b' ? 1 : 2);
		sc_close(&s, 0);
		if (!dqt_hook_wait(DQT_HOOK_DESTROY_PASS, 1, DQT_WAIT_MS))
			atf_tc_fail("order %c: no destroy pass before the "
			    "munmap (the mapping holds the open file: N9)",
			    order);
		sc_unmap(&s, 0);
		dqt_hook_release(DQT_HOOK_DESTROY_PASS);
	}
	check_ends_once(&f.c, id, "last writable munmap");
	ATF_CHECK_EQ_MSG(1, writes_of(&f.c, id, W_PAGE), "order %c: the "
	    "page was written back %u times", order,
	    writes_of(&f.c, id, W_PAGE));
	ATF_REQUIRE_EQ(1, pread(f.backing, &got, 1, W_OFF));
	ATF_CHECK_EQ(0xa1, got);
	sc_end(&s);
	dqt_fixture_fini(&f);
}

ATF_TC_WITH_CLEANUP(close_vs_last_writable_munmap);
ATF_TC_HEAD(close_vs_last_writable_munmap, tc)
{
	atf_tc_set_md_var(tc, "descr", "C9 (U3): the only writable "
	    "mapping's byte is written back once and the id ends once in "
	    "three forced orders of close, munmap and the first destroy pass");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(close_vs_last_writable_munmap, tc)
{

	dqt_require_fault_knob(DQT_HOOK_DESTROY_PASS);
	last_writable_round('a');
	last_writable_round('b');
	last_writable_round('c');
}
ATF_TC_CLEANUP(close_vs_last_writable_munmap, tc)
{

	dqt_hooks_cleanup();
}

/*
 * The keeper (review 3 R3-2): a MAP_PRIVATE mapping of the same
 * descriptor keeps the object's VM object referenced, so the ending is
 * mapped, without a shared writable mapping of its own (dq_mmap counts
 * only MAP_SHARED mappings with write in maxprot).  Map 0 is the shared
 * writable one, map 1 the keeper.
 */
static void
keeper_setup(struct dqt_fixture *f, unsigned seed, int deadline_ms,
    struct sc *s)
{

	setup_close(f, seed, deadline_ms);
	sc_start(s, &f->o->fd, NULL, -1);
	sc_map(s, 0, 0, PROT_READ | PROT_WRITE, MAP_SHARED);
	sc_map(s, 1, 0, PROT_READ, MAP_PRIVATE);
	ATF_REQUIRE_EQ(0, sc_load(s, 1, 0, NULL));
}

/* Unmap the shared writable mapping: the late-flush request is made. */
static void
unmap_writable(struct sc *s)
{
	uint64_t fr;

	fr = dqt_counter("debug.dq.flush_requests");
	sc_unmap(s, 0);
	ATF_CHECK_EQ_MSG(fr + 1, dqt_counter("debug.dq.flush_requests"),
	    "the last writable munmap after the close made no late-flush "
	    "request");
}

/*
 * After the keeper's munmap: one RELEASE, and one CLOSE before it, or none
 * when close_droppable (a CLOSE posted on a full queue is a counted drop).
 */
static void
keeper_end1(struct dqt_fixture *f, struct sc *s, uint64_t id,
    bool close_droppable)
{
	unsigned closes;

	sc_unmap(s, 1);
	ATF_CHECK_MSG(dqt_wait_term(&f->c, id, DQ_OP_RELEASE, DQT_TERM_ANY, 1,
	    SC_WAIT_MS), "no RELEASE after the keeper's munmap");
	dqt_close_fence(&f->c);
	closes = dqt_term_count(&f->c, id, DQ_OP_CLOSE, DQT_TERM_ANY);
	if (close_droppable)
		ATF_CHECK_MSG(closes <= 1, "%u CLOSE records", closes);
	else
		ATF_CHECK_EQ(1, closes);
	ATF_CHECK_EQ(1, dqt_term_count(&f->c, id, DQ_OP_RELEASE,
	    DQT_TERM_ANY));
	sc_end(s);
}

static void
keeper_end(struct dqt_fixture *f, struct sc *s, uint64_t id)
{

	keeper_end1(f, s, id, false);
}

ATF_TC_WITH_CLEANUP(ending_pause_lateflush);
ATF_TC_HEAD(ending_pause_lateflush, tc)
{
	atf_tc_set_md_var(tc, "descr", "C9 (N1, N2): the last writable munmap "
	    "made while the first pass is between its mode decision and its "
	    "detach section starts a late pass: the byte is written back "
	    "once, CLOSE+MAPPED is posted once, RELEASE follows the keeper");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(ending_pause_lateflush, tc)
{
	struct dqt_fixture f;
	struct sc s;
	uint64_t id;
	unsigned char got;

	dqt_require_fault_knob(DQT_HOOK_DESTROY_ENDING);
	keeper_setup(&f, 50, DQ_DEADLINE_DEFAULT, &s);
	id = f.o->id;
	ATF_REQUIRE_EQ(0, sc_store(&s, 0, W_OFF, 0xa1));
	dqt_hook_arm(DQT_HOOK_DESTROY_ENDING, 1);
	sc_close(&s, 0);
	if (!dqt_hook_wait(DQT_HOOK_DESTROY_ENDING, 1, DQT_WAIT_MS))
		atf_tc_fail("no settled first pass before the munmap (the "
		    "mapping holds the open file: N9)");
	/* A writable mapping was left: the pass did not flush. */
	ATF_CHECK_EQ(0, writes_of(&f.c, id, -1));
	unmap_writable(&s);
	dqt_hook_release(DQT_HOOK_DESTROY_ENDING);
	ATF_CHECK_MSG(dqt_wait_term(&f.c, id, DQ_OP_CLOSE, DQT_TERM_MAPPED, 1,
	    SC_WAIT_MS), "no CLOSE+MAPPED");
	ATF_CHECK_MSG(dqt_wait_cond(&f.c, cond_writes, id, 1, SC_WAIT_MS),
	    "the byte written before the close was not written back");
	keeper_end(&f, &s, id);
	ATF_CHECK_EQ(1, writes_of(&f.c, id, W_PAGE));
	ATF_REQUIRE_EQ(1, pread(f.backing, &got, 1, W_OFF));
	ATF_CHECK_EQ(0xa1, got);
	dqt_fixture_fini(&f);
}
ATF_TC_CLEANUP(ending_pause_lateflush, tc)
{

	dqt_hooks_cleanup();
}

static void
late_flush_round(u_int point)
{
	struct dqt_fixture f;
	struct sc s;
	uint64_t id;
	unsigned char got;

	keeper_setup(&f, 51 + point, DQ_DEADLINE_DEFAULT, &s);
	id = f.o->id;
	ATF_REQUIRE_EQ(0, sc_store(&s, 0, W_OFF, 0xa1));
	dqt_hook_arm(DQT_HOOK_DESTROY_PASS, point);
	sc_close(&s, 0);
	if (!dqt_hook_wait(DQT_HOOK_DESTROY_PASS, 1, DQT_WAIT_MS))
		atf_tc_fail("point %u: no destroy pass before the munmap (the "
		    "mapping holds the open file: N9)", point);
	unmap_writable(&s);
	dqt_hook_release(DQT_HOOK_DESTROY_PASS);
	ATF_CHECK_MSG(dqt_wait_term(&f.c, id, DQ_OP_CLOSE, DQT_TERM_MAPPED, 1,
	    SC_WAIT_MS), "point %u: no CLOSE+MAPPED", point);
	ATF_CHECK_MSG(dqt_wait_cond(&f.c, cond_writes, id, 1, SC_WAIT_MS),
	    "point %u: the dirty byte was not written back", point);
	keeper_end(&f, &s, id);
	ATF_CHECK_EQ_MSG(1, writes_of(&f.c, id, W_PAGE), "point %u", point);
	ATF_REQUIRE_EQ(1, pread(f.backing, &got, 1, W_OFF));
	ATF_CHECK_EQ(0xa1, got);
	dqt_fixture_fini(&f);
}

ATF_TC_WITH_CLEANUP(late_flush_while_queued);
ATF_TC_HEAD(late_flush_while_queued, tc)
{
	atf_tc_set_md_var(tc, "descr", "C9 (F2): the last writable munmap "
	    "while the first pass is held before (a) or after (b) its flush "
	    "test: the dirty byte is written back once, CLOSE carries MAPPED, "
	    "RELEASE follows the keeper");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(late_flush_while_queued, tc)
{

	dqt_require_fault_knob(DQT_HOOK_DESTROY_PASS);
	late_flush_round(1);
	late_flush_round(2);
}
ATF_TC_CLEANUP(late_flush_while_queued, tc)
{

	dqt_hooks_cleanup();
}

/* The page deadline of the two deadline pins: theirs to choose. */
#define	GIVEUP_DEADLINE_MS	1000

ATF_TC(deadline_given_up_mapped_ending);
ATF_TC_HEAD(deadline_given_up_mapped_ending, tc)
{
	atf_tc_set_md_var(tc, "descr", "C9 (R3-7): a dirty page whose "
	    "write-back the controller holds past the page deadline is given "
	    "up and counted (ds2_close_dropped) by the first pass's mapped "
	    "ending: CLOSE+MAPPED, then RELEASE at the keeper's munmap");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(deadline_given_up_mapped_ending, tc)
{
	struct dqt_fixture f;
	struct sc s;
	uint64_t dropped, id;

	keeper_setup(&f, 60, GIVEUP_DEADLINE_MS, &s);
	id = f.o->id;
	ATF_REQUIRE_EQ(0, sc_store(&s, 0, W_OFF, 0xa1));
	sc_unmap(&s, 0);
	dropped = close_dropped(&f.c);
	dqt_hold(&f.c, true);
	sc_close(&s, 0);
	/* The held WRITE_ASYNC expires; the next pass gives the page up. */
	ATF_CHECK_MSG(dqt_wait_term(&f.c, id, DQ_OP_CLOSE, DQT_TERM_MAPPED, 1,
	    GIVEUP_DEADLINE_MS + SC_WAIT_MS), "no CLOSE+MAPPED after the "
	    "page deadline");
	ATF_CHECK_EQ(dropped + 1, close_dropped(&f.c));
	dqt_hold(&f.c, false);
	keeper_end(&f, &s, id);
	dqt_fixture_fini(&f);
}

ATF_TC(deadline_given_up_late_pass);
ATF_TC_HEAD(deadline_given_up_late_pass, tc)
{
	atf_tc_set_md_var(tc, "descr", "C9 (R3-7): a byte written after the "
	    "close, whose late-pass write-back the controller holds past the "
	    "(reset) page deadline, is given up and counted; CLOSE+MAPPED came "
	    "before, RELEASE follows the keeper");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(deadline_given_up_late_pass, tc)
{
	struct dqt_fixture f;
	struct sc s;
	uint64_t dropped, id;

	dqt_require_fault_knob(DQT_HOOK_DESTROY_PASS);
	keeper_setup(&f, 61, GIVEUP_DEADLINE_MS, &s);
	id = f.o->id;
	ATF_REQUIRE_EQ(0, sc_load(&s, 0, W_OFF, NULL));
	sc_close(&s, 0);
	ATF_CHECK_MSG(dqt_wait_term(&f.c, id, DQ_OP_CLOSE, DQT_TERM_MAPPED, 1,
	    SC_WAIT_MS), "no CLOSE+MAPPED at the close");
	ATF_REQUIRE_EQ(0, sc_store(&s, 0, W_OFF, 0xa1));
	dropped = close_dropped(&f.c);
	dqt_hold(&f.c, true);
	unmap_writable(&s);
	/* The late pass's WRITE_ASYNC expires: its INTERRUPT. */
	ATF_CHECK(dqt_wait_interrupts(&f.c, 1, GIVEUP_DEADLINE_MS +
	    SC_WAIT_MS));
	/* The late pass ends before the last reference can go. */
	keeper_end(&f, &s, id);
	ATF_CHECK_EQ(dropped + 1, close_dropped(&f.c));
	dqt_hold(&f.c, false);
	dqt_fixture_fini(&f);
}

static int
timer_wait_ms(int ms)
{
	struct kevent kev;
	int kq;

	kq = kqueue();
	ATF_REQUIRE(kq != -1);
	EV_SET(&kev, 1, EVFILT_TIMER, EV_ADD | EV_ONESHOT, 0, ms, NULL);
	ATF_REQUIRE_EQ(0, kevent(kq, &kev, 1, NULL, 0, NULL));
	return (kq);
}

static void
timer_wait(int kq)
{
	struct kevent kev;

	ATF_REQUIRE_EQ(1, kevent(kq, NULL, 0, &kev, 1, NULL));
	ATF_REQUIRE_EQ(EVFILT_TIMER, kev.filter);
	(void)close(kq);
}

/*
 * One object: a regression pin only.  It passes without the
 * count-before-copy rule too (the give-up loop's busy sleep waits for the
 * write-back); settle_copy_window_two_objects pins the rule (review 1 M1).
 */
ATF_TC_WITH_CLEANUP(settle_vs_post_copy_window);
ATF_TC_HEAD(settle_vs_post_copy_window, tc)
{
	atf_tc_set_md_var(tc, "descr", "C9 (R4-1, regression): a write-back in its copy "
	    "window (the VM object unlocked) is counted, so a pass past its "
	    "page deadline does not give the page up under it: the WRITE is "
	    "answered once, nothing is dropped, CLOSE+MAPPED, RELEASE");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(settle_vs_post_copy_window, tc)
{
	struct dqt_fixture f;
	struct sc_rep r;
	struct sc s;
	uint64_t dropped, id;
	unsigned char got;
	int kq;

	dqt_require_fault_knob(DQT_HOOK_ASYNC_POST_COPY);
	keeper_setup(&f, 62, GIVEUP_DEADLINE_MS, &s);
	id = f.o->id;
	ATF_REQUIRE_EQ(0, sc_store(&s, 0, W_OFF, 0xa1));
	sc_unmap(&s, 0);
	dropped = close_dropped(&f.c);
	dqt_hook_arm(DQT_HOOK_DESTROY_PASS, 1);
	sc_close(&s, 0);
	if (!dqt_hook_wait(DQT_HOOK_DESTROY_PASS, 1, DQT_WAIT_MS))
		atf_tc_fail("no destroy pass before the keeper's munmap (the "
		    "mapping holds the open file: N9)");
	/* The pass computed its deadline before it parked: wait it out. */
	kq = timer_wait_ms(GIVEUP_DEADLINE_MS);
	timer_wait(kq);
	/* msync through the keeper reaches the object's dirty page. */
	dqt_hook_arm(DQT_HOOK_ASYNC_POST_COPY, 1);
	sc_send(&s, SC_MSYNC, 1, 0, 0, 0, 0, MS_ASYNC);
	ATF_REQUIRE_MSG(dqt_hook_wait(DQT_HOOK_ASYNC_POST_COPY, 1,
	    DQT_WAIT_MS), "msync's write-back did not reach its copy window");
	dqt_hook_release(DQT_HOOK_DESTROY_PASS);
	dqt_hook_release(DQT_HOOK_ASYNC_POST_COPY);
	r = sc_recv(&s);
	ATF_CHECK_EQ_MSG(0, r.rv, "msync: %s", strerror(r.err));
	ATF_CHECK_MSG(dqt_wait_term(&f.c, id, DQ_OP_CLOSE, DQT_TERM_MAPPED, 1,
	    SC_WAIT_MS), "no CLOSE+MAPPED");
	ATF_CHECK_EQ(1, writes_of(&f.c, id, W_PAGE));
	ATF_CHECK_EQ_MSG(dropped, close_dropped(&f.c), "a page written back "
	    "was given up");
	ATF_REQUIRE_EQ(1, pread(f.backing, &got, 1, W_OFF));
	ATF_CHECK_EQ(0xa1, got);
	keeper_end(&f, &s, id);
	dqt_fixture_fini(&f);
}
ATF_TC_CLEANUP(settle_vs_post_copy_window, tc)
{

	dqt_hooks_cleanup();
}

/*
 * R4-1, review 1 M1: what the count-before-copy rule protects is I11.
 * Two objects, each with a dirty page whose msync write-back is held in
 * its copy window (the page shared-busy, the VM object unlocked) while
 * the object's first pass, past its page deadline, reaches its settle
 * section.  With the rule the posts are counted, both passes return to
 * wait for them (o_asyncwait), the WRITEs complete and both ids end
 * CLOSE+MAPPED.  Without it each pass reads o_async == 0, finds the
 * page busy and sleeps on it in the give-up loop; with both dq_taskq
 * threads asleep on PEND pages no completion (nor the async deadline,
 * also a dq_taskq task) can ever run: the barrier after the passes'
 * release, which needs a dq_taskq thread, reaches its bound.
 */
/*
 * barrier_begin/barrier_end with the blocker parked at its unmapped
 * ending: every task queued before the fence has finished.
 */
static void
ending_barrier(struct dqt_ctl *c)
{
	struct dqt_object *b;
	struct dq_policy pol;
	char path[DQT_PATH_MAX];
	int fd;

	fd = dqt_make_oracle("barrier", "b", 1, path, sizeof(path));
	dq_policy_default(&pol);
	b = dqt_mint(c, fd, path, "b", 1, &pol);
	(void)close(fd);
	dqt_hook_arm(DQT_HOOK_DESTROY_ENDING, 1);
	ATF_REQUIRE_EQ(0, close(b->fd));
	b->fd = -1;
	if (!dqt_hook_wait(DQT_HOOK_DESTROY_ENDING, 1, DQT_WAIT_MS)) {
		/*
		 * Let the held posts go first: kyua waits for the requesters,
		 * and runs the cleanup that would release them only after.
		 */
		dqt_hooks_cleanup();
		atf_tc_fail("no dq_taskq thread ran the barrier's blocker "
		    "within %d ms: both are held", DQT_WAIT_MS);
	}
	dqt_close_fence(c);
	dqt_hook_release(DQT_HOOK_DESTROY_ENDING);
}

static void
copy_window_object(struct dqt_fixture *f, struct dqt_object *o,
    struct sc *s)
{

	sc_start(s, &o->fd, NULL, -1);
	sc_map(s, 0, 0, PROT_READ | PROT_WRITE, MAP_SHARED);
	ATF_REQUIRE_EQ(0, sc_store(s, 0, W_OFF, 0xa1));
	sc_unmap(s, 0);
	sc_map(s, 1, 0, PROT_READ, MAP_PRIVATE);
	ATF_REQUIRE_EQ(0, sc_load(s, 1, 0, NULL));
	(void)f;
}

ATF_TC_WITH_CLEANUP(settle_copy_window_two_objects);
ATF_TC_HEAD(settle_copy_window_two_objects, tc)
{
	atf_tc_set_md_var(tc, "descr", "C9 (R4-1, review 1 M1): two objects "
	    "whose msync write-backs are held in their copy windows while "
	    "both first passes, past their deadlines, settle: the counted "
	    "posts make both passes wait for them, so both WRITEs complete "
	    "and both ids end CLOSE+MAPPED (without the rule both dq_taskq "
	    "threads sleep on PEND pages for good)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(settle_copy_window_two_objects, tc)
{
	struct dqt_fixture f;
	struct dqt_object *o[2];
	struct dq_policy pol;
	struct sc_rep r;
	struct sc s[2];
	uint64_t dropped, id[2];
	int i, kq;

	dqt_require_fault_knob(DQT_HOOK_ASYNC_POST_COPY);
	setup_close(&f, 74, GIVEUP_DEADLINE_MS);
	policy_shared(&pol, DQ_EVENTS_CLOSE, GIVEUP_DEADLINE_MS);
	/*
	 * Each object is minted after the other's requester started: a
	 * requester forked holding the other's descriptor would keep that
	 * file open.
	 */
	o[0] = f.o;
	for (i = 0; i < 2; i++) {
		if (i == 1)
			o[1] = dqt_mint_backing(&f.c, f.backing, backing_path,
			    &pol, DQ_MINT_F_WRITE);
		id[i] = o[i]->id;
		copy_window_object(&f, o[i], &s[i]);
	}
	dropped = close_dropped(&f.c);
	/* Both first passes held before their flush tests. */
	for (i = 0; i < 2; i++) {
		dqt_hook_arm(DQT_HOOK_DESTROY_PASS, 1);
		sc_close(&s[i], 0);
		if (!dqt_hook_wait(DQT_HOOK_DESTROY_PASS, (uint64_t)i + 1,
		    DQT_WAIT_MS))
			atf_tc_fail("object %d: no destroy pass before the "
			    "keeper's munmap (the mapping holds the open file: "
			    "N9)", i);
	}
	/* Their deadlines were computed before they parked. */
	kq = timer_wait_ms(GIVEUP_DEADLINE_MS);
	timer_wait(kq);
	/* Both write-backs in their copy windows. */
	for (i = 0; i < 2; i++) {
		dqt_hook_arm(DQT_HOOK_ASYNC_POST_COPY, 1);
		sc_send(&s[i], SC_MSYNC, 1, 0, 0, 0, 0, MS_ASYNC);
		ATF_REQUIRE_MSG(dqt_hook_wait(DQT_HOOK_ASYNC_POST_COPY,
		    (uint64_t)i + 1, DQT_WAIT_MS), "object %d: msync's "
		    "write-back did not reach its copy window", i);
	}
	dqt_hook_release(DQT_HOOK_DESTROY_PASS);
	/*
	 * Both passes settled before the posts go on: a barrier whose
	 * blocker parks at its ending (a fresh hook: the released passes may
	 * not have left their parks yet), then the close fence on the other
	 * dq_taskq thread.  Without the rule neither thread is ever free and
	 * the blocker never parks.
	 */
	ending_barrier(&f.c);
	dqt_hook_release(DQT_HOOK_ASYNC_POST_COPY);
	for (i = 0; i < 2; i++) {
		r = sc_recv(&s[i]);
		ATF_CHECK_EQ_MSG(0, r.rv, "object %d: msync: %s", i,
		    strerror(r.err));
		ATF_CHECK_MSG(dqt_wait_term(&f.c, id[i], DQ_OP_CLOSE,
		    DQT_TERM_MAPPED, 1, SC_WAIT_MS), "object %d: no "
		    "CLOSE+MAPPED", i);
		ATF_CHECK_EQ_MSG(1, writes_of(&f.c, id[i], W_PAGE),
		    "object %d", i);
	}
	ATF_CHECK_EQ_MSG(dropped, close_dropped(&f.c), "a page written back "
	    "was given up");
	for (i = 0; i < 2; i++)
		keeper_end(&f, &s[i], id[i]);
	dqt_fixture_fini(&f);
}
ATF_TC_CLEANUP(settle_copy_window_two_objects, tc)
{

	dqt_hooks_cleanup();
}

/*
 * R5-1, R6-1, R6-2: the object's only write-back, refused because the one
 * slot of a depth-1 queue holds a read of another object (left unread with
 * the controller paused, no deadline), counts and uncounts itself 0 -> 1
 * -> 0 without kicking the pass that posted it: the pass parks on room
 * once, and in the window passes == 1 + the page-deadline callout's kicks.
 * The window is one EVFILT_TIMER of the object's own deadline D armed
 * before the close, so it ends before the earliest page deadline (computed
 * at the first pass, after the close).  The case's timeout is D plus the
 * bounds of its waits.
 */
#define	NOSPIN_DEADLINE_MS	3000
#define	NOSPIN_WAITS		7	/* the bounded waits after the window */

struct fill_res {
	ssize_t	 rv;
	int	 err;
};

static void
child_fill_read(void *arg, void *result)
{
	struct fill_res *r = result;
	char buf[16];

	r->rv = pread(*(int *)arg, buf, sizeof(buf), 0);
	r->err = r->rv == -1 ? errno : 0;
}

static bool
posted_reach(const struct dq_stats *st, uintptr_t n)
{

	return (st->ds_events_posted >= n);
}

static void
refused_round(bool keeper, unsigned seed)
{
	struct dqt_fixture f;
	struct dqt_object *fo;
	struct dqt_child chf;
	struct dq_policy pol;
	struct dq_stats st;
	struct fill_res fr;
	struct sc s;
	uint64_t bar, dropped, id, kicks, kicks0, parks0, passes, passes0;
	u_int depth;
	int fillfd, kq;
	bool gaveup;

	if (keeper)
		keeper_setup(&f, seed, NOSPIN_DEADLINE_MS, &s);
	else {
		setup_close(&f, seed, NOSPIN_DEADLINE_MS);
		sc_start(&s, &f.o->fd, NULL, -1);
		sc_map(&s, 0, 0, PROT_READ | PROT_WRITE, MAP_SHARED);
	}
	id = f.o->id;
	ATF_REQUIRE_EQ(0, sc_store(&s, 0, W_OFF, 0xa1));
	sc_unmap(&s, 0);
	dq_policy_default(&pol);
	pol.dp_deadline_ms = 0;
	fo = dqt_mint_backing(&f.c, f.backing, backing_path, &pol, 0);
	fillfd = fo->fd;
	ATF_REQUIRE_EQ(0, dq_set_queue_depth(f.c.q, 1));
	dqt_pause(&f.c);
	dqt_stats(&f.c, &st);
	dqt_spawn(&chf, child_fill_read, &fillfd);
	ATF_REQUIRE(dqt_wait_stats(&f.c, posted_reach,
	    st.ds_events_posted + 1, DQT_WAIT_MS));
	dropped = close_dropped(&f.c);
	parks0 = dqt_counter("debug.dq.destroy_parks");
	passes0 = dqt_counter("debug.dq.destroy_passes");
	kicks0 = dqt_counter("debug.dq.destroy_deadline_kicks");
	kq = timer_wait_ms(NOSPIN_DEADLINE_MS);
	sc_close(&s, 0);
	if (!dqt_park_wait(parks0 + 1, NOSPIN_DEADLINE_MS))
		atf_tc_fail("the first pass did not park on room within the "
		    "window (%d ms): no room park, or a host slower than D for "
		    "one pass", NOSPIN_DEADLINE_MS);
	timer_wait(kq);
	passes = dqt_counter("debug.dq.destroy_passes") - passes0;
	kicks = dqt_counter("debug.dq.destroy_deadline_kicks") - kicks0;
	/*
	 * passes == 1 + kicks once every kicked pass has started; the passes
	 * are read first, and a kick counted after that read whose pass has
	 * not started yet only makes kicks larger, so the check that cannot
	 * be raced is passes <= 1 + kicks.  A refused write-back that kicked
	 * its own pass makes passes grow without kicks.
	 */
	ATF_CHECK_MSG(passes >= 1 && passes <= 1 + kicks, "%ju passes with "
	    "%ju page-deadline kicks and no room event: the refused write-back "
	    "kicked its own pass", (uintmax_t)passes, (uintmax_t)kicks);
	/* The release: the filler's read answered, a room event. */
	dqt_resume(&f.c);
	dqt_collect(&chf, &fr, sizeof(fr));
	ATF_CHECK_EQ(16, fr.rv);
	/* The queue's depth back to the system's, for the records to come. */
	ATF_REQUIRE(dqt_sysctl_get_uint("kern.dq.queue_depth", &depth));
	ATF_REQUIRE_EQ(0, dq_set_queue_depth(f.c.q, depth));
	/*
	 * The room event or the deadline ends the pass, whichever comes
	 * first, and the window's kicks cannot say which: a kick after they
	 * were read, or a room pass that starts past the deadline, gives the
	 * page up too.  The room event came before the filler's answer was
	 * collected, so the barrier orders every pass it or a kick queued; a
	 * pass that gave the page up counted it then, and its CLOSE may have
	 * met the full queue (a counted gap).
	 */
	bar = barrier_begin(&f.c);
	barrier_end(&f.c, bar);
	gaveup = close_dropped(&f.c) != dropped;
	if (!gaveup) {
		ATF_CHECK_MSG(dqt_wait_cond(&f.c, cond_writes, id, 1,
		    SC_WAIT_MS), "the page was not written after the room "
		    "event");
		ATF_CHECK_MSG(dqt_wait_term(&f.c, id, DQ_OP_CLOSE, keeper ?
		    DQT_TERM_MAPPED : DQT_TERM_PLAIN, 1, SC_WAIT_MS),
		    "no CLOSE%s", keeper ? "+MAPPED" : "");
		ATF_CHECK_EQ(dropped, close_dropped(&f.c));
		ATF_CHECK_EQ(1, writes_of(&f.c, id, W_PAGE));
	} else {
		ATF_CHECK_EQ(dropped + 1, close_dropped(&f.c));
		ATF_CHECK_EQ(0, writes_of(&f.c, id, -1));
	}
	if (keeper)
		keeper_end1(&f, &s, id, gaveup);
	else
		sc_end(&s);
	dqt_fixture_fini(&f);
}

ATF_TC_WITH_CLEANUP(refused_post_no_spin);
ATF_TC_HEAD(refused_post_no_spin, tc)
{
	atf_tc_set_md_var(tc, "descr", "C9 (R5-1): a destroy pass whose only "
	    "write-back a full queue refuses parks on room and is not kicked "
	    "by the refusal: passes == 1 + page-deadline kicks while the "
	    "queue stays full (unmapped ending)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "%d",
	    (NOSPIN_DEADLINE_MS + NOSPIN_WAITS * SC_WAIT_MS) / 1000);
}
ATF_TC_BODY(refused_post_no_spin, tc)
{

	dqt_require_fault_knob(DQT_HOOK_DESTROY_PASS);
	refused_round(false, 63);
}
ATF_TC_CLEANUP(refused_post_no_spin, tc)
{

	dqt_hooks_cleanup();
}

ATF_TC_WITH_CLEANUP(refused_post_no_spin_mapped);
ATF_TC_HEAD(refused_post_no_spin_mapped, tc)
{
	atf_tc_set_md_var(tc, "descr", "C9 (R5-1): as refused_post_no_spin "
	    "with a keeper mapping (the mapped mode): one pass in the window, "
	    "then CLOSE+MAPPED and, after the keeper's munmap, RELEASE");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "%d",
	    (NOSPIN_DEADLINE_MS + NOSPIN_WAITS * SC_WAIT_MS) / 1000);
}
ATF_TC_BODY(refused_post_no_spin_mapped, tc)
{

	dqt_require_fault_knob(DQT_HOOK_DESTROY_PASS);
	refused_round(true, 64);
}
ATF_TC_CLEANUP(refused_post_no_spin_mapped, tc)
{

	dqt_hooks_cleanup();
}

ATF_TC(fork_writable_after_close);
ATF_TC_HEAD(fork_writable_after_close, tc)
{
	atf_tc_set_md_var(tc, "descr", "C9: a child forked after the close "
	    "inherits the shared writable mapping; the parent's munmap makes "
	    "no request, the child's byte is written back when it exits, then "
	    "RELEASE");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(fork_writable_after_close, tc)
{
	struct dqt_fixture f;
	struct sc_rep r;
	struct sc s;
	uint64_t fr, id;
	unsigned char got;

	dqt_require_fault_knob(DQT_HOOK_DESTROY_PASS);
	setup_close(&f, 65, DQ_DEADLINE_DEFAULT);
	id = f.o->id;
	sc_start(&s, &f.o->fd, NULL, -1);
	sc_map(&s, 0, 0, PROT_READ | PROT_WRITE, MAP_SHARED);
	ATF_REQUIRE_EQ(0, sc_load(&s, 0, W_OFF, NULL));
	sc_close(&s, 0);
	r = sc_do(&s, SC_FORK, 0, 0, 0, 0, 0, 0);
	ATF_REQUIRE_MSG(r.rv > 0, "fork: %s", strerror(r.err));
	fr = dqt_counter("debug.dq.flush_requests");
	sc_unmap(&s, 0);
	ATF_CHECK_EQ_MSG(fr, dqt_counter("debug.dq.flush_requests"),
	    "a request at an munmap that left a writable mapping");
	r = sc_do(&s, SC_GSTORE, 0, 0, 0, 0, W_OFF, 0xa2);
	ATF_CHECK_EQ_MSG(0, r.rv, "the child's store: %ld", r.rv);
	ATF_CHECK_MSG(dqt_wait_cond(&f.c, cond_writes, id, 1, SC_WAIT_MS),
	    "the child's byte was not written back");
	ATF_REQUIRE_EQ(1, pread(f.backing, &got, 1, W_OFF));
	ATF_CHECK_EQ(0xa2, got);
	ATF_CHECK_MSG(dqt_wait_term(&f.c, id, DQ_OP_RELEASE, DQT_TERM_ANY, 1,
	    SC_WAIT_MS), "no RELEASE after the last mapping went");
	ATF_CHECK_EQ(1, dqt_term_count(&f.c, id, DQ_OP_CLOSE,
	    DQT_TERM_MAPPED));
	sc_end(&s);
	dqt_fixture_fini(&f);
}

struct push_arg {
	int		 q;
	uint64_t	 id;
	struct dq_ident_file *ident;	/* NULL: INVALIDATE */
	int		 rv, err;
};

static void *
push_thread(void *arg)
{
	struct push_arg *p = arg;

	errno = 0;
	p->rv = p->ident == NULL ? dq_push_invalidate(p->q, p->id, 0, 0) :
	    dq_set_ident(p->q, p->id, p->ident);
	p->err = p->rv == -1 ? errno : 0;
	return (NULL);
}

ATF_TC_WITH_CLEANUP(mapped_means_vm_refs);
ATF_TC_HEAD(mapped_means_vm_refs, tc)
{
	atf_tc_set_md_var(tc, "descr", "C9 (U1): MAPPED means VM references "
	    "remained at the ending: an INVALIDATE push held inside its "
	    "pager hold across the close of a descriptor never mapped makes "
	    "CLOSE+MAPPED, and RELEASE comes only once the push is released");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(mapped_means_vm_refs, tc)
{
	struct dqt_fixture f;
	struct push_arg pa;
	pthread_t thr;
	struct sc s;
	uint64_t id, live;

	dqt_require_fault_knob(DQT_HOOK_VM_HOLD);
	setup_close(&f, 66, DQ_DEADLINE_DEFAULT);
	id = f.o->id;
	sc_start(&s, &f.o->fd, NULL, -1);
	memset(&pa, 0, sizeof(pa));
	pa.q = f.c.q;
	pa.id = id;
	dqt_hook_arm(DQT_HOOK_VM_HOLD, 2);
	ATF_REQUIRE_EQ(0, pthread_create(&thr, NULL, push_thread, &pa));
	ATF_REQUIRE_MSG(dqt_hook_wait(DQT_HOOK_VM_HOLD, 1, DQT_WAIT_MS),
	    "the INVALIDATE did not reach its hold");
	live = objects_live(&f.c);
	sc_close(&s, 0);
	ATF_CHECK_MSG(dqt_wait_term(&f.c, id, DQ_OP_CLOSE, DQT_TERM_MAPPED, 1,
	    SC_WAIT_MS), "no CLOSE+MAPPED while the push holds the pager");
	ATF_CHECK_EQ(0, dqt_term_count(&f.c, id, DQ_OP_RELEASE,
	    DQT_TERM_ANY));
	ATF_CHECK_EQ(live, objects_live(&f.c));
	dqt_hook_release(DQT_HOOK_VM_HOLD);
	ATF_REQUIRE_EQ(0, pthread_join(thr, NULL));
	ATF_CHECK_EQ_MSG(0, pa.rv, "INVALIDATE: %s", strerror(pa.err));
	ATF_CHECK_MSG(dqt_wait_term(&f.c, id, DQ_OP_RELEASE, DQT_TERM_ANY, 1,
	    SC_WAIT_MS), "no RELEASE after the push dropped its reference");
	sc_end(&s);
	dqt_fixture_fini(&f);
}
ATF_TC_CLEANUP(mapped_means_vm_refs, tc)
{

	dqt_hooks_cleanup();
}

static void
hold_terminate_round(u_int point)
{
	struct dqt_fixture f;
	struct push_arg pa;
	pthread_t thr;
	struct sc s;

	setup_close(&f, 67 + point, DQ_DEADLINE_DEFAULT);
	sc_start(&s, &f.o->fd, NULL, -1);
	memset(&pa, 0, sizeof(pa));
	pa.q = f.c.q;
	pa.id = f.o->id;
	pa.ident = calloc(1, sizeof(*pa.ident));
	ATF_REQUIRE(pa.ident != NULL);
	*pa.ident = f.o->ident;
	pa.ident->di_size = 4096;
	dqt_hook_arm(DQT_HOOK_VM_HOLD, point);
	ATF_REQUIRE_EQ(0, pthread_create(&thr, NULL, push_thread, &pa));
	ATF_REQUIRE_MSG(dqt_hook_wait(DQT_HOOK_VM_HOLD, 1, DQT_WAIT_MS),
	    "point %u: the shrink did not reach its hold", point);
	dqt_hook_arm(DQT_HOOK_DESTROY_PASS, 1);
	sc_close(&s, 0);
	ATF_REQUIRE_MSG(dqt_hook_wait(DQT_HOOK_DESTROY_PASS, 1, DQT_WAIT_MS),
	    "point %u: no destroy pass", point);
	dqt_hook_release(DQT_HOOK_DESTROY_PASS);
	dqt_hook_release(DQT_HOOK_VM_HOLD);
	ATF_REQUIRE_EQ(0, pthread_join(thr, NULL));
	ATF_CHECK_EQ_MSG(0, pa.rv, "point %u: SETIDENT: %s", point,
	    strerror(pa.err));
	check_ends_once(&f.c, f.o->id, point == 1 ? "point 1" : "point 2");
	free(pa.ident);
	sc_end(&s);
	dqt_fixture_fini(&f);
}

ATF_TC_WITH_CLEANUP(hold_vs_terminate_race);
ATF_TC_HEAD(hold_vs_terminate_race, tc)
{
	atf_tc_set_md_var(tc, "descr", "C9: a SETIDENT shrink held before "
	    "(1) and after (2) its o_closing test while the program closes a "
	    "descriptor never mapped and the destroy pass is released: no "
	    "panic, the push returns 0, the id ends once");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(hold_vs_terminate_race, tc)
{

	dqt_require_fault_knob(DQT_HOOK_VM_HOLD);
	hold_terminate_round(1);
	hold_terminate_round(2);
}
ATF_TC_CLEANUP(hold_vs_terminate_race, tc)
{

	dqt_hooks_cleanup();
}

ATF_TC_WITH_CLEANUP(setpolicy_close_after_close);
ATF_TC_HEAD(setpolicy_close_after_close, tc)
{
	atf_tc_set_md_var(tc, "descr", "C9 (N4): the CLOSE subscription at "
	    "the last close decides: an object closed unsubscribed while "
	    "mapped and subscribed afterwards ends with neither CLOSE nor "
	    "RELEASE; one closed subscribed and unsubscribed afterwards ends "
	    "with CLOSE+MAPPED and RELEASE");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(setpolicy_close_after_close, tc)
{
	struct dqt_fixture f;
	struct dqt_object *o2;
	struct dq_policy pol;
	struct sc s, s2;
	uint64_t bar, id, id2, live;

	dqt_require_fault_knob(DQT_HOOK_DESTROY_PASS);
	policy_shared(&pol, 0, DQ_DEADLINE_DEFAULT);
	setup_pol(&f, 70, &pol, DQ_MINT_F_WRITE);
	id = f.o->id;
	sc_start(&s, &f.o->fd, NULL, -1);
	/*
	 * A private mapping: not write-counted, so its munmap makes no
	 * late-flush request and drops the last VM reference itself.
	 */
	sc_map(&s, 0, 0, PROT_READ, MAP_PRIVATE);
	ATF_REQUIRE_EQ(0, sc_load(&s, 0, 0, NULL));
	sc_close(&s, 0);
	pol.dp_events = DQ_EVENTS_CLOSE;
	ATF_REQUIRE_MSG(dq_set_policy(f.c.q, id, &pol) == 0, "SETPOLICY: %s",
	    strerror(errno));
	/*
	 * The first phase has ended (its pass ran before the fence), so the
	 * munmap drops the last VM reference and queues the release task.
	 */
	bar = barrier_begin(&f.c);
	barrier_end(&f.c, bar);
	live = objects_live(&f.c);
	bar = barrier_begin(&f.c);
	sc_unmap(&s, 0);
	barrier_end(&f.c, bar);
	/* The blocker minted after live has ended too. */
	ATF_CHECK_EQ_MSG(live - 1, objects_live(&f.c), "the id did not end "
	    "at the munmap");
	ATF_CHECK_EQ_MSG(0, dqt_term_count(&f.c, id, DQ_OP_CLOSE,
	    DQT_TERM_ANY), "CLOSE for an object closed unsubscribed");
	ATF_CHECK_EQ(0, dqt_term_count(&f.c, id, DQ_OP_RELEASE,
	    DQT_TERM_ANY));
	sc_end(&s);

	/* The converse. */
	pol.dp_events = DQ_EVENTS_CLOSE;
	o2 = dqt_mint_backing(&f.c, f.backing, backing_path, &pol,
	    DQ_MINT_F_WRITE);
	id2 = o2->id;
	sc_start(&s2, &o2->fd, NULL, -1);
	sc_map(&s2, 0, 0, PROT_READ, MAP_SHARED);
	ATF_REQUIRE_EQ(0, sc_load(&s2, 0, 0, NULL));
	sc_close(&s2, 0);
	pol.dp_events = 0;
	ATF_REQUIRE_MSG(dq_set_policy(f.c.q, id2, &pol) == 0, "SETPOLICY: %s",
	    strerror(errno));
	ATF_CHECK_MSG(dqt_wait_term(&f.c, id2, DQ_OP_CLOSE, DQT_TERM_MAPPED,
	    1, SC_WAIT_MS), "no CLOSE+MAPPED for an object closed subscribed");
	sc_unmap(&s2, 0);
	ATF_CHECK_MSG(dqt_wait_term(&f.c, id2, DQ_OP_RELEASE, DQT_TERM_ANY, 1,
	    SC_WAIT_MS), "no RELEASE for an object closed subscribed");
	sc_end(&s2);
	dqt_fixture_fini(&f);
}
ATF_TC_CLEANUP(setpolicy_close_after_close, tc)
{

	dqt_hooks_cleanup();
}

/*
 * D2: a Linux 64-bit program keeps the open file until munmap, as vn_mmap
 * does on this tree for that ABI (the mapping holds the struct file, as on
 * Linux).  dq_mmap_linux flocks, maps and closes the served file and the
 * oracle, then waits; the locks stay held and no CLOSE is seen until it
 * unmaps.
 */
#define	LX_PHASE1	5	/* flock, flock, mmap, mmap, close, close: 6 */

struct lx_res {
	long		 r[6];
};

ATF_TC(linux64_mapping_keeps_file);
ATF_TC_HEAD(linux64_mapping_keeps_file, tc)
{
	atf_tc_set_md_var(tc, "descr", "C9 (D2): a Linux 64-bit program's "
	    "flock on a served file it mapped and closed stays held, and no "
	    "CLOSE is seen, until it unmaps, as on the real file; then the "
	    "lock is free and the id ends once");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.arch", "amd64");
}
ATF_TC_BODY(linux64_mapping_keeps_file, tc)
{
	char *const argv[] = { __DECONST(char *, "dq_mmap_linux"), NULL };
	char *const envp[] = { NULL };
	struct dqt_fixture f;
	struct dqt_object *o2;
	struct dq_policy pol;
	struct probe_arg pa;
	struct probe_res pr;
	struct lx_res lr;
	long fds[2];
	int image, in[2], out[2], i, ofd, status;
	uint64_t id, live;
	pid_t pid;
	char b;

	setup_close(&f, 71, DQ_DEADLINE_DEFAULT);
	id = f.o->id;
	policy_shared(&pol, 0, DQ_DEADLINE_DEFAULT);
	o2 = dqt_mint_backing(&f.c, f.backing, backing_path, &pol,
	    DQ_MINT_F_WRITE);
	dqt_copy_helper(tc, "dq_mmap_linux", "dq_mmap_linux");
	image = open("dq_mmap_linux", O_RDONLY | O_CLOEXEC);
	ATF_REQUIRE(image != -1);
	ATF_REQUIRE_EQ(0, pipe(in));
	ATF_REQUIRE_EQ(0, pipe(out));
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		ofd = open(oracle_path, O_RDWR);
		if (ofd == -1 || fcntl(f.o->fd, F_SETFD, 0) != 0)
			_exit(3);
		fds[0] = f.o->fd;
		fds[1] = ofd;
		if (write(in[1], fds, sizeof(fds)) != sizeof(fds) ||
		    dup2(in[0], 0) != 0 || dup2(out[1], 1) != 1)
			_exit(4);
		/* The program's standard input ends when the test closes it. */
		(void)close(in[1]);
		(void)close(out[0]);
		(void)fexecve(image, argv, envp);
		_exit(5);
	}
	(void)close(in[0]);
	(void)close(out[1]);
	(void)close(image);
	ATF_REQUIRE_EQ(0, close(f.o->fd));
	f.o->fd = -1;
	live = objects_live(&f.c);
	memset(&lr, 0, sizeof(lr));
	ATF_REQUIRE_EQ_MSG(sizeof(lr), dqt_read_full(out[0], &lr, sizeof(lr)),
	    "no answers from dq_mmap_linux");
	for (i = 0; i <= LX_PHASE1; i++)
		ATF_REQUIRE_MSG(lr.r[i] >= 0, "dq_mmap_linux step %d: %ld", i,
		    lr.r[i]);
	/* Mapped and closed: both locks held, no CLOSE yet. */
	memset(&pa, 0, sizeof(pa));
	pa.sfd = o2->fd;
	(void)strlcpy(pa.opath, oracle_path, sizeof(pa.opath));
	memset(&pr, 0, sizeof(pr));
	dqt_run_child(child_probe_flock, &pa, &pr, sizeof(pr));
	ATF_CHECK_EQ(-1, pr.o.rv);
	ATF_CHECK_EQ(EWOULDBLOCK, pr.o.err);
	ATF_CHECK_EQ(pr.o.rv, pr.s.rv);
	ATF_CHECK_EQ(pr.o.err, pr.s.err);
	ATF_CHECK_EQ_MSG(live, objects_live(&f.c), "the id ended while the "
	    "Linux program's mapping holds the file");
	ATF_CHECK_EQ(0, dqt_term_count(&f.c, id, DQ_OP_CLOSE, DQT_TERM_ANY));
	/* munmap: the file's last reference. */
	b = 'u';
	ATF_REQUIRE_EQ(1, write(in[1], &b, 1));
	ATF_REQUIRE_EQ(1, dqt_read_full(out[0], &b, 1));
	check_ends_once(&f.c, id, "Linux munmap");
	memset(&pr, 0, sizeof(pr));
	dqt_run_child(child_probe_flock, &pa, &pr, sizeof(pr));
	ATF_CHECK_EQ(0, pr.o.rv);
	ATF_CHECK_EQ(pr.o.rv, pr.s.rv);
	(void)close(in[1]);
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	dqt_require_exit0(status, "dq_mmap_linux");
	(void)close(out[0]);
	dqt_fixture_fini(&f);
}

/*
 * The drop-wakeup proofs of the two new kicks (debug.dq.drop_wakeup):
 * with the kick dropped, the waiter stays where it is, so it has no other
 * way out (no polling).
 */
#define	DROP_WAKEUP		"debug.dq.drop_wakeup"
#define	WAKE_LATEFLUSH		0x0800	/* DQ_WAKE_* of dq_var.h */
#define	WAKE_RELE		0x1000

ATF_TC_WITH_CLEANUP(wake_lateflush);
ATF_TC_HEAD(wake_lateflush, tc)
{
	atf_tc_set_md_var(tc, "descr", "C9: a parked first pass (waiting "
	    "for a write-back) runs for a late-flush request only by the "
	    "request's kick: with it dropped, nothing is flushed until the "
	    "write-back's completion kicks the pass");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(wake_lateflush, tc)
{
	struct dqt_fixture f;
	struct dqt_held h;
	struct sc_rep r;
	struct sc s;
	uint64_t bar, before, fr, id, passes;

	dqt_require_fault_knob(DROP_WAKEUP);
	dqt_require_fault_knob(DQT_HOOK_DESTROY_PASS);
	keeper_setup(&f, 72, DQ_DEADLINE_DEFAULT, &s);
	id = f.o->id;
	/* Page 2 resident before the controller holds (a fault would wait). */
	ATF_REQUIRE_EQ(0, sc_load(&s, 0, 2 * 4096 + 1, NULL));
	ATF_REQUIRE_EQ(0, sc_store(&s, 0, 1, 0xa1));
	/* A write-back of page 0 in flight, held. */
	dqt_hold(&f.c, true);
	r = sc_do(&s, SC_MSYNC, 0, 0, 0, 0, 0, MS_ASYNC);
	ATF_REQUIRE_EQ(0, r.rv);
	ATF_REQUIRE(dqt_wait_held(&f.c, 1, DQT_WAIT_MS));
	dqt_lock(&f.c);
	h = f.c.held[0];
	dqt_unlock(&f.c);
	ATF_REQUIRE_EQ(DQ_OP_WRITE_ASYNC, h.op);
	/* The first pass waits for it (a writable mapping left: no flush). */
	sc_close(&s, 0);
	bar = barrier_begin(&f.c);
	barrier_end(&f.c, bar);
	ATF_REQUIRE_EQ(0, sc_store(&s, 0, 2 * 4096 + 1, 0xa3));
	before = dqt_drop_count(WAKE_LATEFLUSH);
	dqt_sysctl_save_set_uint(DROP_WAKEUP, WAKE_LATEFLUSH);
	passes = dqt_counter("debug.dq.destroy_passes");
	fr = dqt_counter("debug.dq.flush_requests");
	sc_unmap(&s, 0);
	ATF_REQUIRE_EQ_MSG(fr + 1, dqt_counter("debug.dq.flush_requests"),
	    "no late-flush request at the last writable munmap");
	dqt_drop_wait(WAKE_LATEFLUSH, before + 1);
	ATF_CHECK_EQ_MSG(passes, dqt_counter("debug.dq.destroy_passes"),
	    "a pass ran with the request's kick dropped");
	ATF_CHECK_EQ(0, dqt_term_count(&f.c, id, DQ_OP_CLOSE, DQT_TERM_ANY));
	ATF_REQUIRE(dqt_sysctl_restore(DROP_WAKEUP));
	/* The release: the held write-back completes, its kick. */
	dqt_hold(&f.c, false);
	ATF_REQUIRE_EQ(0, dq_reply_write(f.c.q, h.id, h.len, h.offset));
	ATF_CHECK_MSG(dqt_wait_term(&f.c, id, DQ_OP_CLOSE, DQT_TERM_MAPPED, 1,
	    SC_WAIT_MS), "no CLOSE+MAPPED");
	ATF_CHECK_EQ(1, writes_of(&f.c, id, 2 * 4096));
	keeper_end(&f, &s, id);
	dqt_fixture_fini(&f);
}
ATF_TC_CLEANUP(wake_lateflush, tc)
{

	(void)dqt_sysctl_restore(DROP_WAKEUP);
	dqt_hooks_cleanup();
}

ATF_TC_WITH_CLEANUP(wake_release);
ATF_TC_HEAD(wake_release, tc)
{
	atf_tc_set_md_var(tc, "descr", "C9: RELEASE is posted only by the "
	    "task the last VM reference queues: with that wakeup dropped the "
	    "id stays counted and no RELEASE comes until it is let through");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(wake_release, tc)
{
	struct dqt_fixture f;
	struct sc s;
	uint64_t before, id, live;

	dqt_require_fault_knob(DROP_WAKEUP);
	setup_close(&f, 73, DQ_DEADLINE_DEFAULT);
	id = f.o->id;
	sc_start(&s, &f.o->fd, NULL, -1);
	sc_map(&s, 0, 0, PROT_READ, MAP_SHARED);
	ATF_REQUIRE_EQ(0, sc_load(&s, 0, 0, NULL));
	sc_close(&s, 0);
	ATF_CHECK_MSG(dqt_wait_term(&f.c, id, DQ_OP_CLOSE, DQT_TERM_MAPPED, 1,
	    SC_WAIT_MS), "no CLOSE+MAPPED");
	live = objects_live(&f.c);
	before = dqt_drop_count(WAKE_RELE);
	dqt_sysctl_save_set_uint(DROP_WAKEUP, WAKE_RELE);
	sc_unmap(&s, 0);
	dqt_drop_wait(WAKE_RELE, before + 1);
	ATF_CHECK_EQ(0, dqt_term_count(&f.c, id, DQ_OP_RELEASE,
	    DQT_TERM_ANY));
	ATF_CHECK_EQ_MSG(live, objects_live(&f.c), "the id ended with the "
	    "release task's wakeup dropped");
	/* Let it through: clearing the bit queues the held task. */
	ATF_REQUIRE(dqt_sysctl_restore(DROP_WAKEUP));
	ATF_CHECK_MSG(dqt_wait_term(&f.c, id, DQ_OP_RELEASE, DQT_TERM_ANY, 1,
	    SC_WAIT_MS), "no RELEASE once the wakeup was let through");
	sc_end(&s);
	dqt_fixture_fini(&f);
}
ATF_TC_CLEANUP(wake_release, tc)
{

	(void)dqt_sysctl_restore(DROP_WAKEUP);
}
ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, read_oracle);
	ATF_TP_ADD_TC(tp, shared_write_rules);
	ATF_TP_ADD_TC(tp, private_cow_and_revoke);
	ATF_TP_ADD_TC(tp, msync_writeback);
	ATF_TP_ADD_TC(tp, msync_refused);
	ATF_TP_ADD_TC(tp, munmap_close_writes_back);
	ATF_TP_ADD_TC(tp, sigbus_cases);
	ATF_TP_ADD_TC(tp, sigbus_deadline);
	ATF_TP_ADD_TC(tp, fault_survives_signals);
	ATF_TP_ADD_TC(tp, fault_single_exit);
	ATF_TP_ADD_TC(tp, mincore_residency);
	ATF_TP_ADD_TC(tp, invalidate_through_mapping);
	ATF_TP_ADD_TC(tp, fork_mapping_revoke);
	ATF_TP_ADD_TC(tp, vmmap_identity);
	ATF_TP_ADD_TC(tp, short_reply_inside_size);
	ATF_TP_ADD_TC(tp, vmmap_path_served_root);
	ATF_TP_ADD_TC(tp, served_tree_mapping_outlives_close);
	ATF_TP_ADD_TC(tp, abandoned_pagein_quiet);
	ATF_TP_ADD_TC(tp, close_unlocks_while_mapped);
	ATF_TP_ADD_TC(tp, close_record_mapped_flag);
	ATF_TP_ADD_TC(tp, release_ids_file_cred);
	ATF_TP_ADD_TC(tp, revoke_after_close_sigbus);
	ATF_TP_ADD_TC(tp, release_after_revoke);
	ATF_TP_ADD_TC(tp, invalidate_after_close);
	ATF_TP_ADD_TC(tp, shrink_after_close);
	ATF_TP_ADD_TC(tp, msync_sync_after_close);
	ATF_TP_ADD_TC(tp, sibling_truncate_mapped_after_close);
	ATF_TP_ADD_TC(tp, sibling_truncate_mapped);
	ATF_TP_ADD_TC(tp, sibling_write_visible_in_mapping);
	ATF_TP_ADD_TC(tp, sibling_partial_page_append);
	ATF_TP_ADD_TC(tp, close_vs_last_writable_munmap);
	ATF_TP_ADD_TC(tp, ending_pause_lateflush);
	ATF_TP_ADD_TC(tp, late_flush_while_queued);
	ATF_TP_ADD_TC(tp, deadline_given_up_mapped_ending);
	ATF_TP_ADD_TC(tp, deadline_given_up_late_pass);
	ATF_TP_ADD_TC(tp, settle_vs_post_copy_window);
	ATF_TP_ADD_TC(tp, settle_copy_window_two_objects);
	ATF_TP_ADD_TC(tp, refused_post_no_spin);
	ATF_TP_ADD_TC(tp, refused_post_no_spin_mapped);
	ATF_TP_ADD_TC(tp, fork_writable_after_close);
	ATF_TP_ADD_TC(tp, mapped_means_vm_refs);
	ATF_TP_ADD_TC(tp, hold_vs_terminate_race);
	ATF_TP_ADD_TC(tp, setpolicy_close_after_close);
	ATF_TP_ADD_TC(tp, linux64_mapping_keeps_file);
	ATF_TP_ADD_TC(tp, wake_lateflush);
	ATF_TP_ADD_TC(tp, wake_release);
	return (atf_no_error());
}
