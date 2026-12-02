/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * The poll, select and kqueue oracle of served descriptors (ux-5, D243;
 * unix-illusion rev 8 0y.3).  One script runs in a requester on two opens
 * of a served file (a and b, served from one backing file) and on two
 * opens of a tmpfs file with the same bytes, at the same offsets; every
 * result is recorded and the two transcripts must be equal, field by
 * field:
 *
 * - alone: EVFILT_READ data after lseek, read, a pwrite past the end
 *   through the other descriptor (the D243 case) and an ftruncate below
 *   the offset (negative data, as a vnode gives); NOTE_FILE_POLL;
 *   EVFILT_WRITE; EVFILT_VNODE write, extend and attrib through the other
 *   descriptor; poll(2) standard and extended events and select(2) at the
 *   start, the middle and the end;
 * - mixed: one kqueue with the file, a pipe and a socket pair, each
 *   triggered in turn;
 * - nested: that kqueue registered in a second one, and polled;
 * - lifecycle: the last close removes the knotes, and the end of the
 *   file system (revoke; a forced unmount of the tmpfs) is EV_EOF.
 *
 * The namespace notes (link, rename, delete) are the served tree's
 * (dq_tree_oracle_test, dq_note_test).
 */

#include <sys/param.h>
#include <sys/event.h>
#include <sys/mount.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dqt.h"

#define	LEN		(4 * 4096)
#define	NREC		96

static unsigned char data[LEN];
static char bpath[DQT_PATH_MAX];

struct rec {
	int		 n;
	long		 v[NREC];
	char		 what[NREC][12];
};

static void
put(struct rec *r, const char *what, long v)
{

	if (r->n < NREC) {
		(void)strlcpy(r->what[r->n], what, sizeof(r->what[0]));
		r->v[r->n++] = v;
	}
}

static int
kev_cmp(const void *x, const void *y)
{
	const struct kevent *a = x, *b = y;

	if (a->filter != b->filter)
		return (a->filter < b->filter ? -1 : 1);
	return (a->ident < b->ident ? -1 : a->ident > b->ident ? 1 : 0);
}

/* The pending events of kq, by filter: data, flags, fflags. */
static void
put_events(struct rec *r, const char *what, int kq)
{
	struct kevent ev[8];
	struct timespec ts = { 0, 0 };
	char w[12];
	int i, n;

	n = kevent(kq, NULL, 0, ev, nitems(ev), &ts);
	put(r, what, n);
	/* By filter: the order of activation is not the contract. */
	if (n > 1)
		qsort(ev, n, sizeof(ev[0]), kev_cmp);
	for (i = 0; i < n; i++) {
		/* The label's first words and the filter: as long as fits. */
		(void)snprintf(w, sizeof(w), "%d %s", ev[i].filter, what);
		put(r, w, ev[i].filter);
		put(r, w, (long)ev[i].data);
		put(r, w, ev[i].flags & (EV_EOF | EV_ERROR));
		put(r, w, ev[i].fflags);
	}
}

static void
put_kq_read(struct rec *r, const char *what, int fd, u_int fflags)
{
	struct kevent kev;
	struct timespec ts = { 0, 0 };
	int kq, n;

	kq = kqueue();
	EV_SET(&kev, fd, EVFILT_READ, EV_ADD, fflags, 0, NULL);
	(void)kevent(kq, &kev, 1, NULL, 0, NULL);
	n = kevent(kq, NULL, 0, &kev, 1, &ts);
	put(r, what, n);
	put(r, what, n == 1 ? (long)kev.data : -999);
	(void)close(kq);
}

static void
put_poll(struct rec *r, const char *what, int fd)
{
	struct pollfd p;
	fd_set rs, ws, es;
	struct timeval tv = { 0, 0 };

	p.fd = fd;
	p.events = POLLIN | POLLOUT | POLLRDNORM | POLLWRNORM | POLLRDBAND |
	    POLLWRBAND | POLLPRI | POLLINIGNEOF;
	p.revents = 0;
	put(r, what, poll(&p, 1, 0));
	put(r, what, p.revents);
	FD_ZERO(&rs);
	FD_ZERO(&ws);
	FD_ZERO(&es);
	FD_SET(fd, &rs);
	FD_SET(fd, &ws);
	FD_SET(fd, &es);
	put(r, what, select(fd + 1, &rs, &ws, &es, &tv));
	put(r, what, (FD_ISSET(fd, &rs) ? 1 : 0) | (FD_ISSET(fd, &ws) ? 2 : 0) |
	    (FD_ISSET(fd, &es) ? 4 : 0));
}

/*
 * The script, in the requester (no ATF call).  a and b are two opens of
 * one file (the served pair or the tmpfs pair).
 */
static void
script(int a, int b, struct rec *r)
{
	struct kevent kev[3];
	struct pollfd p;
	char buf[128];
	int kq, kq2, kq3, pp[2], sp[2];

	memset(buf, 'k', sizeof(buf));
	/* Alone. */
	put_poll(r, "poll 0", a);
	put_kq_read(r, "read data 0", a, 0);
	put(r, "lseek mid", (long)lseek(a, LEN / 2, SEEK_SET));
	put_poll(r, "poll mid", a);
	put_kq_read(r, "read data mid", a, 0);
	put(r, "read 100", read(a, buf, 100));
	put_kq_read(r, "read data after read", a, 0);
	kq = kqueue();
	EV_SET(&kev[0], a, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
	EV_SET(&kev[1], a, EVFILT_WRITE, EV_ADD | EV_CLEAR, 0, 0, NULL);
	EV_SET(&kev[2], a, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_WRITE |
	    NOTE_EXTEND | NOTE_ATTRIB, 0, NULL);
	put(r, "register", kevent(kq, kev, 3, NULL, 0, NULL));
	put_events(r, "registered", kq);
	/* D243: through the other descriptor. */
	put(r, "pwrite b past end", pwrite(b, buf, 10, LEN + 100));
	put_events(r, "after b's extend", kq);
	put_kq_read(r, "read data after extend", a, 0);
	put(r, "ftruncate b", ftruncate(b, LEN / 4));
	put_events(r, "after b's truncate", kq);
	put_kq_read(r, "read data negative", a, 0);
	put(r, "fchmod b", fchmod(b, 0600));
	put_events(r, "after b's chmod", kq);
	put(r, "lseek end", (long)lseek(a, 0, SEEK_END));
	put_poll(r, "poll eof", a);
	put_kq_read(r, "read data eof", a, 0);
	put_kq_read(r, "read file_poll eof", a, NOTE_FILE_POLL);

	/* Mixed. */
	if (pipe(pp) != 0 || socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0) {
		put(r, "pipe, socketpair", -errno);
		return;
	}
	kq2 = kqueue();
	EV_SET(&kev[0], a, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_WRITE |
	    NOTE_EXTEND, 0, NULL);
	EV_SET(&kev[1], pp[0], EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
	EV_SET(&kev[2], sp[0], EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
	put(r, "mixed register", kevent(kq2, kev, 3, NULL, 0, NULL));
	put_events(r, "mixed idle", kq2);
	/* Nested: kq2 in kq3, and polled. */
	kq3 = kqueue();
	EV_SET(&kev[0], kq2, EVFILT_READ, EV_ADD, 0, 0, NULL);
	put(r, "nested register", kevent(kq3, kev, 1, NULL, 0, NULL));
	put(r, "pipe write", write(pp[1], buf, 3));
	p.fd = kq2;
	p.events = POLLIN;
	p.revents = 0;
	put(r, "nested poll", poll(&p, 1, 0));
	put(r, "nested revents", p.revents);
	put_events(r, "nested kq3", kq3);
	put_events(r, "mixed pipe", kq2);
	put(r, "socket write", write(sp[1], buf, 5));
	put_events(r, "mixed socket", kq2);
	put(r, "pwrite b in", pwrite(b, buf, 4, 0));
	put_events(r, "mixed file write", kq2);
	put(r, "pwrite b extend", pwrite(b, buf, 4, LEN));
	put_events(r, "mixed file extend", kq2);
	(void)close(kq3);
	(void)close(kq2);
	(void)close(pp[0]);
	(void)close(pp[1]);
	(void)close(sp[0]);
	(void)close(sp[1]);
	(void)close(kq);
}

/* The lifecycle: knotes removed at the last close. */
static void
script_close(int a, int b, struct rec *r)
{
	struct kevent kev;
	char buf[8];
	int kq, da;

	da = dup(a);
	kq = kqueue();
	EV_SET(&kev, da, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_WRITE, 0,
	    NULL);
	put(r, "close register", kevent(kq, &kev, 1, NULL, 0, NULL));
	put(r, "close dup", close(da));
	memset(buf, 'c', sizeof(buf));
	put(r, "pwrite after close", pwrite(b, buf, 4, 0));
	put_events(r, "after close", kq);
	(void)close(kq);
}

struct pair_arg {
	int		 a, b;
	struct dqt_sync	 s;
};

struct pair_res {
	struct rec	 r;
	struct rec	 eof;
};

/* The script, then (after the test ends the file system) EV_EOF. */
static void
child_pair(void *arg, void *out)
{
	struct pair_arg *pa = arg;
	struct pair_res *res = out;
	struct kevent kev[2];
	int kq;

	memset(res, 0, sizeof(*res));
	script(pa->a, pa->b, &res->r);
	script_close(pa->a, pa->b, &res->r);
	kq = kqueue();
	EV_SET(&kev[0], pa->a, EVFILT_READ, EV_ADD, 0, 0, NULL);
	EV_SET(&kev[1], pa->a, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_WRITE,
	    0, NULL);
	put(&res->eof, "eof register", kevent(kq, kev, 2, NULL, 0, NULL));
	(void)kevent(kq, NULL, 0, kev, 2, &(struct timespec){ 0, 0 });
	dqt_sync_post(pa->s.toparent[1]);
	if (!dqt_sync_wait(pa->s.tochild[0], 4 * DQT_WAIT_MS))
		return;
	put_events(&res->eof, "after the end", kq);
	(void)close(kq);
}

static void
compare(const struct rec *served, const struct rec *vn, const char *what)
{
	int i;

	ATF_CHECK_EQ_MSG(vn->n, served->n, "%s: %d results served, %d vnode",
	    what, served->n, vn->n);
	for (i = 0; i < MIN(served->n, vn->n); i++) {
		ATF_CHECK_STREQ_MSG(vn->what[i], served->what[i], "%s #%d",
		    what, i);
		ATF_CHECK_EQ_MSG(vn->v[i], served->v[i], "%s #%d %s: served "
		    "%ld, vnode %ld", what, i, vn->what[i], served->v[i],
		    vn->v[i]);
	}
}

ATF_TC_WITH_CLEANUP(kqueue_oracle);
ATF_TC_HEAD(kqueue_oracle, tc)
{
	atf_tc_set_md_var(tc, "descr", "ux-5 (D243): poll, select and kqueue "
	    "on two opens of a served file give what they give on two opens "
	    "of a tmpfs file: alone, mixed with a pipe and a socket pair, "
	    "nested, and over the lifecycle (last close, EV_EOF)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(kqueue_oracle, tc)
{
	struct pair_res *sres, *vres;
	struct pair_arg pa;
	struct dqt_child ch;
	struct dqt_ctl c;
	struct dqt_object *a, *b;
	char tpath[PATH_MAX];
	int backing, va, vb, fd;

	dqt_fill(data, sizeof(data), 50);
	ATF_REQUIRE(mkdir("mnt", 0755) == 0);
	{
		struct iovec iov[4];

		iov[0].iov_base = __DECONST(char *, "fstype");
		iov[0].iov_len = sizeof("fstype");
		iov[1].iov_base = __DECONST(char *, "tmpfs");
		iov[1].iov_len = sizeof("tmpfs");
		iov[2].iov_base = __DECONST(char *, "fspath");
		iov[2].iov_len = sizeof("fspath");
		iov[3].iov_base = __DECONST(char *, "mnt");
		iov[3].iov_len = sizeof("mnt");
		ATF_REQUIRE_MSG(nmount(iov, 4, 0) == 0, "mount tmpfs: %s",
		    strerror(errno));
	}
	(void)snprintf(tpath, sizeof(tpath), "mnt/file");
	fd = open(tpath, O_CREAT | O_RDWR, 0644);
	ATF_REQUIRE(fd >= 0 && write(fd, data, sizeof(data)) ==
	    (ssize_t)sizeof(data));
	(void)close(fd);
	va = open(tpath, O_RDWR);
	vb = open(tpath, O_RDWR);
	ATF_REQUIRE(va >= 0 && vb >= 0);

	backing = dqt_make_rw("backing", data, sizeof(data), bpath,
	    sizeof(bpath));
	dqt_init(&c);
	a = dqt_mint_backing(&c, backing, bpath, NULL, DQ_MINT_F_WRITE);
	b = dqt_mint_backing(&c, backing, bpath, NULL, DQ_MINT_F_WRITE);

	sres = calloc(1, sizeof(*sres));
	vres = calloc(1, sizeof(*vres));
	ATF_REQUIRE(sres != NULL && vres != NULL);

	/* The tmpfs pair, ended by a forced unmount. */
	memset(&pa, 0, sizeof(pa));
	pa.a = va;
	pa.b = vb;
	dqt_sync_init(&pa.s);
	dqt_spawn(&ch, child_pair, &pa);
	ATF_REQUIRE(dqt_sync_wait(pa.s.toparent[0], 8 * DQT_WAIT_MS));
	(void)close(va);
	(void)close(vb);
	ATF_REQUIRE_MSG(unmount("mnt", MNT_FORCE) == 0, "unmount: %s",
	    strerror(errno));
	dqt_sync_post(pa.s.tochild[1]);
	dqt_collect(&ch, vres, sizeof(*vres));

	/* The served pair, ended by a revoke. */
	memset(&pa, 0, sizeof(pa));
	pa.a = a->fd;
	pa.b = b->fd;
	dqt_sync_init(&pa.s);
	dqt_spawn(&ch, child_pair, &pa);
	ATF_REQUIRE(dqt_sync_wait(pa.s.toparent[0], 8 * DQT_WAIT_MS));
	ATF_REQUIRE_EQ(0, dq_revoke(c.q, a->id));
	dqt_sync_post(pa.s.tochild[1]);
	dqt_collect(&ch, sres, sizeof(*sres));

	compare(&sres->r, &vres->r, "script");
	compare(&sres->eof, &vres->eof, "the end");
	free(sres);
	free(vres);
	dqt_fini(&c);
	(void)close(backing);
}
ATF_TC_CLEANUP(kqueue_oracle, tc)
{

	(void)unmount("mnt", MNT_FORCE);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, kqueue_oracle);
	return (atf_no_error());
}
