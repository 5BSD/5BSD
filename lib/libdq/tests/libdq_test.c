/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * libdq: the record walkers and typed accessors (no device needed), and
 * dq_serve_file() answering each stage 1b-i operation from a backing file
 * (needs /dev/dq; fails without it).  The controller is a thread of the
 * test process that hands every record to dq_serve_file(); requesters are
 * forked children that inherit the minted descriptor (the queue is
 * O_CLOFORK).  The oracle is the backing file itself, or a second real file
 * holding the same bytes, operated on the same way.
 */

#include <sys/param.h>
#include <sys/filio.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <libdq.h>

#include "dqt.h"

#define	DATA_LEN	8192

static unsigned char data[DATA_LEN];

/*
 * Walkers and accessors
 */

/* Append a record of op with body[bodylen] (padded to 8) at *off. */
static struct dq_event *
put_record(char *buf, size_t *off, uint32_t op, uint32_t flags,
    const void *body, size_t bodylen)
{
	struct dq_event *ev;
	size_t size;

	size = roundup2(sizeof(*ev) + bodylen, 8);
	ev = (struct dq_event *)(void *)(buf + *off);
	memset(ev, 0, size);
	ev->de_version = DQ_API_VERSION;
	ev->de_size = (uint32_t)size;
	ev->de_op = op;
	ev->de_flags = flags;
	ev->de_id = *off + 1;
	if (bodylen != 0)
		memcpy(ev + 1, body, bodylen);
	*off += size;
	return (ev);
}

ATF_TC_WITHOUT_HEAD(walk_padded_records);
ATF_TC_BODY(walk_padded_records, tc)
{
	char buf[1024], wbody[sizeof(struct dq_write_body) + 37];
	char rbody[sizeof(struct dq_reply_record) + 24];
	struct dq_write_body *wb;
	struct dq_reply_record *rr;
	const struct dq_write_body *wbp;
	const struct dq_reply_record *rrp;
	const struct dq_read_body *rbp;
	const struct dq_event *ev;
	struct dq_read_body rb;
	const void *p;
	size_t off, len;
	int n;

	off = 0;
	memset(wbody, 0, sizeof(wbody));
	wb = (struct dq_write_body *)(void *)wbody;
	wb->dw_offset = 100;
	wb->dw_len = 37;
	memset(wb + 1, 'w', 37);
	(void)put_record(buf, &off, DQ_OP_WRITE, 0, wbody, sizeof(wbody));
	ATF_CHECK_EQ(sizeof(struct dq_event) + 16 + 40, off);
	memset(&rb, 0, sizeof(rb));
	rb.dr_offset = 7;
	rb.dr_len = 9;
	(void)put_record(buf, &off, DQ_OP_READ, 0, &rb, sizeof(rb));
	memset(rbody, 0, sizeof(rbody));
	rr = (struct dq_reply_record *)(void *)rbody;
	rr->drr_id = 1;
	rr->drr_len = 20;
	memset(rr + 1, 'r', 20);
	(void)put_record(buf, &off, DQ_OP_REPLY, DQ_EVENT_F_OBSERVED, rbody,
	    sizeof(*rr) + 20);
	(void)put_record(buf, &off, DQ_OP_REPLY,
	    DQ_EVENT_F_OBSERVED | DQ_EVENT_F_NODATA, rbody, sizeof(*rr));

	n = 0;
	for (ev = dq_event_first(buf, off); ev != NULL;
	    ev = dq_event_next(buf, off, ev))
		n++;
	ATF_CHECK_EQ(4, n);
	/* A buffer cut inside the last record: three whole ones. */
	n = 0;
	for (ev = dq_event_first(buf, off - 8); ev != NULL;
	    ev = dq_event_next(buf, off - 8, ev))
		n++;
	ATF_CHECK_EQ(3, n);

	ev = dq_event_first(buf, off);
	ATF_REQUIRE_EQ(0, dq_event_write(ev, &wbp, &p, &len));
	ATF_CHECK_EQ(100, wbp->dw_offset);
	ATF_CHECK_EQ(37, len);
	ATF_CHECK(memcmp(p, wb + 1, 37) == 0);
	errno = 0;
	ATF_CHECK_EQ(-1, dq_event_read(ev, &rbp));
	ATF_CHECK_EQ(EINVAL, errno);
	ev = dq_event_next(buf, off, ev);
	ATF_REQUIRE_EQ(0, dq_event_read(ev, &rbp));
	ATF_CHECK_EQ(7, rbp->dr_offset);
	ev = dq_event_next(buf, off, ev);
	ATF_REQUIRE_EQ(0, dq_event_reply_record(ev, &rrp, &p, &len));
	ATF_CHECK_EQ(20, len);
	ATF_REQUIRE(p != NULL);
	ATF_CHECK_EQ('r', ((const char *)p)[19]);
	ev = dq_event_next(buf, off, ev);
	ATF_REQUIRE_EQ(0, dq_event_reply_record(ev, &rrp, &p, &len));
	ATF_CHECK_EQ(20, len);	/* lengths kept */
	ATF_CHECK(p == NULL);	/* bytes removed */
}

ATF_TC_WITHOUT_HEAD(accessor_bounds);
ATF_TC_BODY(accessor_bounds, tc)
{
	char buf[256], body[sizeof(struct dq_ioctl_body) + 8];
	struct dq_ioctl_body *ib;
	const struct dq_ioctl_body *ibp;
	const struct dq_lock_body *lb;
	struct dq_event *ev;
	const void *in;
	size_t off, len;

	/* An IOCTL whose dio_len claims more than the record holds. */
	off = 0;
	memset(body, 0, sizeof(body));
	ib = (struct dq_ioctl_body *)(void *)body;
	ib->dio_cmd = 1;
	ib->dio_len = 64;
	ev = put_record(buf, &off, DQ_OP_IOCTL, 0, body, sizeof(body));
	errno = 0;
	ATF_CHECK_EQ(-1, dq_event_ioctl(ev, &ibp, &in, &len));
	ATF_CHECK_EQ(EINVAL, errno);
	ib = (struct dq_ioctl_body *)(void *)(ev + 1);
	ib->dio_len = 8;
	ATF_CHECK_EQ(0, dq_event_ioctl(ev, &ibp, &in, &len));
	ATF_CHECK_EQ(8, len);
	ib->dio_len = 0;
	ATF_CHECK_EQ(0, dq_event_ioctl(ev, &ibp, &in, &len));
	ATF_CHECK(in == NULL);
	/* A LOCK record too short for its body. */
	off = 0;
	ev = put_record(buf, &off, DQ_OP_LOCK, 0, body, 16);
	errno = 0;
	ATF_CHECK_EQ(-1, dq_event_lock(ev, &lb));
	ATF_CHECK_EQ(EINVAL, errno);
	/* A record of no fixed size is refused by the walker. */
	ev->de_size = sizeof(*ev) + 4;
	ATF_CHECK(dq_event_first(buf, sizeof(buf)) == NULL);
}

ATF_TC_WITHOUT_HEAD(async_accessors);
ATF_TC_BODY(async_accessors, tc)
{
	char buf[256], wbody[sizeof(struct dq_write_body) + 4096];
	const struct dq_write_body *wbp;
	const struct dq_read_body *rbp;
	struct dq_write_body *wb;
	struct dq_read_body rb;
	struct dq_event *ev;
	char *big;
	const void *p;
	size_t off, len;

	/* READ_ASYNC has the READ body. */
	off = 0;
	memset(&rb, 0, sizeof(rb));
	rb.dr_offset = 8192;
	rb.dr_len = 4096;
	ev = put_record(buf, &off, DQ_OP_READ_ASYNC, 0, &rb, sizeof(rb));
	ATF_REQUIRE_EQ(0, dq_event_read(ev, &rbp));
	ATF_CHECK_EQ(8192, rbp->dr_offset);
	errno = 0;
	ATF_CHECK_EQ(-1, dq_event_write(ev, &wbp, &p, &len));
	ATF_CHECK_EQ(EINVAL, errno);
	/* WRITE_ASYNC has the WRITE body and a page of data. */
	big = malloc(sizeof(struct dq_event) + sizeof(wbody));
	ATF_REQUIRE(big != NULL);
	memset(wbody, 0, sizeof(wbody));
	wb = (struct dq_write_body *)(void *)wbody;
	wb->dw_offset = 4096;
	wb->dw_len = 4096;
	memset(wb + 1, 'p', 4096);
	off = 0;
	ev = put_record(big, &off, DQ_OP_WRITE_ASYNC, 0, wbody, sizeof(wbody));
	ATF_REQUIRE_EQ(0, dq_event_write(ev, &wbp, &p, &len));
	ATF_CHECK_EQ(4096, wbp->dw_offset);
	ATF_CHECK_EQ(0, wbp->dw_flags);
	ATF_CHECK_EQ(4096, len);
	ATF_CHECK_EQ('p', ((const char *)p)[4095]);
	ATF_CHECK(dq_reply_errno_allowed(DQ_OP_WRITE_ASYNC, ENOSPC));
	ATF_CHECK(!dq_reply_errno_allowed(DQ_OP_WRITE_ASYNC, EPIPE));
	/* READ has its own set now (D191): EPIPE is no read's errno. */
	ATF_CHECK(!dq_reply_errno_allowed(DQ_OP_READ_ASYNC, EPIPE));
	ATF_CHECK(dq_reply_errno_allowed(DQ_OP_READ_ASYNC, ETIMEDOUT));
	/* EINTR is the kernel's alone, for every operation (D193). */
	ATF_CHECK(!dq_reply_errno_allowed(DQ_OP_WRITE, EINTR));
	ATF_CHECK(!dq_reply_errno_allowed(DQ_OP_LOCK, EINTR));
	ATF_CHECK(!dq_reply_errno_allowed(DQ_OP_READ, EINTR));
	ATF_CHECK(!dq_reply_errno_allowed(DQ_OP_GETATTR, EINTR));
	free(big);
}

ATF_TC_WITHOUT_HEAD(resolve_accessor);
ATF_TC_BODY(resolve_accessor, tc)
{
	char buf[512], body[sizeof(struct dq_resolve_body) + 64];
	const struct dq_resolve_body *rbp;
	struct dq_resolve_body *rb;
	struct dq_event *ev;
	const char *p1, *p2, *sp, *sp2, *rp;
	uint64_t root;
	size_t off;
	char *s;

	/* 1c-iii-c appended the served root (drs_root, a fifth string). */
	ATF_REQUIRE_EQ(128, sizeof(struct dq_resolve_body));
	memset(body, 0, sizeof(body));
	rb = (struct dq_resolve_body *)(void *)body;
	rb->drs_op = DQ_ROP_RENAME;
	rb->drs_flags = DQ_RCLASS_USER;
	rb->drs_pathlen = 3;
	rb->drs_path2len = 4;
	rb->drs_startpathlen = 0;
	rb->drs_startpath2len = 2;
	rb->drs_rflags = DQ_RF_STARTPATH2_VALID;
	rb->drs_root = 7;
	rb->drs_rootpathlen = 2;
	s = (char *)(rb + 1);
	memcpy(s, "a/b\0c/de\0\0/x\0/r\0", 16);
	off = 0;
	ev = put_record(buf, &off, DQ_OP_RESOLVE, 0, body,
	    sizeof(*rb) + 16);
	ATF_REQUIRE_EQ(0, dq_event_resolve(ev, &rbp, &p1, &p2, &sp, &sp2));
	ATF_CHECK_STREQ("/x", sp2);
	ATF_REQUIRE_EQ(0, dq_event_resolve_root(ev, NULL, &root, &rp));
	ATF_CHECK_EQ(7, root);
	ATF_CHECK_STREQ("/r", rp);
	ATF_CHECK_EQ(0, rbp->drs_pad2);
	ATF_CHECK_EQ(0, rbp->drs_accept);
	ATF_CHECK_EQ(0, rbp->drs_cmode);
	ATF_CHECK_EQ(DQ_ROP_RENAME, rbp->drs_op);
	ATF_CHECK_STREQ("a/b", p1);
	ATF_CHECK_STREQ("c/de", p2);
	ATF_CHECK_STREQ("", sp);
	/* A length that runs past the record, or a missing NUL. */
	((struct dq_resolve_body *)(void *)(ev + 1))->drs_path2len = 200;
	errno = 0;
	ATF_CHECK_EQ(-1, dq_event_resolve(ev, &rbp, &p1, &p2, &sp, &sp2));
	ATF_CHECK_EQ(EINVAL, errno);
	((struct dq_resolve_body *)(void *)(ev + 1))->drs_path2len = 3;
	errno = 0;
	ATF_CHECK_EQ(-1, dq_event_resolve(ev, &rbp, &p1, &p2, &sp, &sp2));
	ATF_CHECK_EQ(EINVAL, errno);
	((struct dq_resolve_body *)(void *)(ev + 1))->drs_path2len = 4;
	/* The fourth and fifth strings must end where their lengths say. */
	((struct dq_resolve_body *)(void *)(ev + 1))->drs_startpath2len = 5;
	errno = 0;
	ATF_CHECK_EQ(-1, dq_event_resolve(ev, &rbp, &p1, &p2, &sp, &sp2));
	ATF_CHECK_EQ(EINVAL, errno);
	((struct dq_resolve_body *)(void *)(ev + 1))->drs_startpath2len = 2;
	((struct dq_resolve_body *)(void *)(ev + 1))->drs_rootpathlen = 1;
	errno = 0;
	ATF_CHECK_EQ(-1, dq_event_resolve(ev, &rbp, &p1, &p2, &sp, &sp2));
	ATF_CHECK_EQ(EINVAL, errno);
	/* Another operation. */
	ev->de_op = DQ_OP_READ;
	errno = 0;
	ATF_CHECK_EQ(-1, dq_event_resolve(ev, &rbp, NULL, NULL, NULL, NULL));
	ATF_CHECK_EQ(EINVAL, errno);
	ATF_CHECK(dq_reply_errno_allowed(DQ_OP_RESOLVE, EACCES));
	ATF_CHECK(!dq_reply_errno_allowed(DQ_OP_RESOLVE, EPIPE));
	/* socket(2) and socketpair(2) have their own list (1c-ii). */
	ATF_CHECK(dq_reply_errno_allowed(DQ_OP_RESOLVE, ENOBUFS));
	ATF_CHECK(dq_resolve_errno_allowed(DQ_ROP_SOCKET, EACCES));
	/* A7: descriptor limits are the kernel's verdict. */
	ATF_CHECK(!dq_resolve_errno_allowed(DQ_ROP_SOCKETPAIR, EMFILE));
	ATF_CHECK(!dq_resolve_errno_allowed(DQ_ROP_SOCKET, ENFILE));
	ATF_CHECK(!dq_resolve_errno_allowed(DQ_ROP_SOCKET, ENOENT));
	ATF_CHECK(!dq_resolve_errno_allowed(DQ_ROP_OPEN, ENOBUFS));
	ATF_CHECK(dq_resolve_errno_allowed(DQ_ROP_OPEN, ENOENT));
	ATF_CHECK(!dq_resolve_errno_allowed(DQ_ROP_OPEN, EINTR));
	ATF_CHECK(!dq_reply_errno_allowed(DQ_OP_RESOLVE, EINTR));

	/* A SOCKET body: five empty strings, the request in the fixed part. */
	memset(body, 0, sizeof(body));
	rb->drs_op = DQ_ROP_SOCKET;
	rb->drs_flags = DQ_RCLASS_USER;
	rb->drs_rflags = DQ_RF_USER;
	rb->drs_start_kind = DQ_START_NONE;
	rb->drs_domain = 2;
	rb->drs_type = 1;
	rb->drs_protocol = 6;
	off = 0;
	ev = put_record(buf, &off, DQ_OP_RESOLVE, 0, body, sizeof(*rb) + 5);
	ATF_REQUIRE_EQ(0, dq_event_resolve(ev, &rbp, &p1, &p2, &sp, &sp2));
	ATF_CHECK_STREQ("", p1);
	ATF_CHECK_EQ(DQ_ROP_SOCKET, rbp->drs_op);
	ATF_CHECK_EQ(DQ_START_NONE, rbp->drs_start_kind);
	ATF_CHECK_EQ(2, rbp->drs_domain);
	ATF_CHECK_EQ(1, rbp->drs_type);
	ATF_CHECK_EQ(6, rbp->drs_protocol);
}

ATF_TC_WITHOUT_HEAD(errno_allow_lists);
ATF_TC_BODY(errno_allow_lists, tc)
{

	ATF_CHECK(dq_reply_errno_allowed(DQ_OP_WRITE, ENOSPC));
	ATF_CHECK(!dq_reply_errno_allowed(DQ_OP_WRITE, EPIPE));
	ATF_CHECK(dq_reply_errno_allowed(DQ_OP_SETATTR, EROFS));
	ATF_CHECK(dq_reply_errno_allowed(DQ_OP_SETATTR, EACCES));
	ATF_CHECK(dq_reply_errno_allowed(DQ_OP_SETATTR, ESTALE));
	ATF_CHECK(!dq_reply_errno_allowed(DQ_OP_SETATTR, ESPIPE));
	ATF_CHECK(dq_reply_errno_allowed(DQ_OP_WRITE, ESTALE));
	ATF_CHECK(dq_reply_errno_allowed(DQ_OP_FALLOCATE, EDQUOT));
	ATF_CHECK(dq_reply_errno_allowed(DQ_OP_FSYNC, EIO));
	ATF_CHECK(dq_reply_errno_allowed(DQ_OP_FSYNC, ENOSPC));
	ATF_CHECK(dq_reply_errno_allowed(DQ_OP_FSYNC, EPERM));	/* ncl_flush */
	ATF_CHECK(!dq_reply_errno_allowed(DQ_OP_FSYNC, ENOTTY));
	ATF_CHECK(dq_reply_errno_allowed(DQ_OP_FALLOCATE, EOPNOTSUPP));
	ATF_CHECK(dq_reply_errno_allowed(DQ_OP_FSPACECTL, ENODEV));
	ATF_CHECK(dq_reply_errno_allowed(DQ_OP_LOCK, EDEADLK));
	ATF_CHECK(!dq_reply_errno_allowed(DQ_OP_LOCK, EPERM));
	ATF_CHECK(dq_reply_errno_allowed(DQ_OP_IOCTL, ENOTTY));
	ATF_CHECK(!dq_reply_errno_allowed(DQ_OP_IOCTL, EMLINK));
	ATF_CHECK(!dq_reply_errno_allowed(DQ_OP_READ, EPIPE));
	ATF_CHECK(dq_reply_errno_allowed(DQ_OP_WRITE, 0));
	/*
	 * D191 rev 8 2.2: WRITE drops EAGAIN, gains ETIMEDOUT; review 2 keeps
	 * ENXIO (fuse_isdeadfs, ffs_fsfail_cleanup).
	 */
	ATF_CHECK(!dq_reply_errno_allowed(DQ_OP_WRITE, EAGAIN));
	ATF_CHECK(dq_reply_errno_allowed(DQ_OP_WRITE, ENXIO));
	ATF_CHECK(dq_reply_errno_allowed(DQ_OP_WRITE, ETIMEDOUT));
	ATF_CHECK(dq_reply_errno_allowed(DQ_OP_GETATTR, ESTALE));
	ATF_CHECK(!dq_reply_errno_allowed(DQ_OP_GETATTR, EISDIR));
	ATF_CHECK(dq_reply_errno_allowed(DQ_OP_FSYNC, ETIMEDOUT));
	/* Per system call: stat cannot fail EXDEV, a rename can. */
	ATF_CHECK(!dq_resolve_errno_allowed(DQ_ROP_STAT, EXDEV));
	ATF_CHECK(dq_resolve_errno_allowed(DQ_ROP_RENAME, EXDEV));
	ATF_CHECK(dq_resolve_errno_allowed(DQ_ROP_RMDIR, ENOTEMPTY));
	ATF_CHECK(!dq_resolve_errno_allowed(DQ_ROP_OPEN, ENOTTY));
	/* Every path walk reaches zfs_lookup (review 2 A1). */
	ATF_CHECK(dq_resolve_errno_allowed(DQ_ROP_STAT, EILSEQ));
	ATF_CHECK(dq_resolve_errno_allowed(DQ_ROP_RENAME, EILSEQ));
}

/*
 * dq_serve_file() against a backing file
 */

struct ctl {
	int		 q;
	int		 backing;
	struct dqt_server server;	/* the controller thread */
	struct dq_serve_state *st;
	struct dq_ident_file ident;
	struct dq_serve_opts opts;
	uint64_t	 object;
	int		 fd;
	unsigned	 failures;
	unsigned	 ops[DQ_OP_REPLY + 1];
	pthread_mutex_t	 mtx;
};

/* Every record to dq_serve_file(), counted by operation. */
static int
serve_one(int q, const struct dq_event *ev, const void *body, size_t bodylen,
    void *arg)
{
	struct ctl *c = arg;

	pthread_mutex_lock(&c->mtx);
	if (ev->de_op <= DQ_OP_REPLY)
		c->ops[ev->de_op]++;
	pthread_mutex_unlock(&c->mtx);
	if (dq_serve_file(q, ev, body, bodylen, c->backing, &c->opts) != 0) {
		pthread_mutex_lock(&c->mtx);
		c->failures++;
		pthread_mutex_unlock(&c->mtx);
	}
	return (0);
}

static char backing_path[PATH_MAX];

static void
ctl_start(struct ctl *c, unsigned seed, uint32_t events)
{
	struct dq_policy pol;
	struct statfs sfs;
	struct stat sb;
	size_t i;
	int fd, reason;

	memset(c, 0, sizeof(*c));
	for (i = 0; i < sizeof(data); i++)
		data[i] = (unsigned char)(i * 7 + seed);
	fd = open("backing", O_RDWR | O_CREAT | O_TRUNC, 0644);
	ATF_REQUIRE(fd != -1);
	ATF_REQUIRE_EQ((ssize_t)sizeof(data), write(fd, data, sizeof(data)));
	ATF_REQUIRE(realpath("backing", backing_path) != NULL);
	c->backing = fd;
	c->q = dqt_open_queue();
	ATF_REQUIRE_EQ(0, fstat(fd, &sb));
	ATF_REQUIRE_EQ(0, fstatfs(fd, &sfs));
	ATF_REQUIRE_EQ(0, dq_ident_from_stat(&c->ident, backing_path, &sb,
	    &sfs, fd));
	dq_policy_default(&pol);
	pol.dp_write = DQ_EVENT;
	pol.dp_ioctl = DQ_EVENT;
	pol.dp_mmap_shared_write = DQ_ALLOW;
	pol.dp_events = events;
	ATF_REQUIRE_MSG(dq_mint_file_flags(c->q, &c->ident, &pol,
	    DQ_MINT_F_WRITE, &c->object, &c->fd, &reason) == 0,
	    "mint: %s (reason %d)", strerror(errno), reason);
	c->st = dq_serve_state_create();
	ATF_REQUIRE(c->st != NULL);
	c->opts.so_state = c->st;
	c->opts.so_ident = &c->ident;
	c->opts.so_flags = DQ_SERVE_F_SYNC_IDENT;
	ATF_REQUIRE_EQ(0, pthread_mutex_init(&c->mtx, NULL));
	dqt_server_start(&c->server, c->q, serve_one, c);
}

static void
ctl_stop(struct ctl *c)
{
	int error;

	error = dqt_server_stop(&c->server);
	ATF_CHECK_EQ_MSG(0, error, "controller thread: %s", strerror(error));
	ATF_CHECK_EQ_MSG(0, c->failures, "dq_serve_file failed %u times",
	    c->failures);
	(void)close(c->fd);
	dq_serve_state_destroy(c->st);
	(void)close(c->q);
	(void)close(c->backing);
	(void)pthread_mutex_destroy(&c->mtx);
}

/* Run fn(arg, result) in a forked requester; result comes back by pipe. */
static void
requester(void (*fn)(void *, void *), void *arg, void *result, size_t len)
{
	char buf[4096];
	ssize_t n;
	pid_t pid;
	int pfd[2], status;

	ATF_REQUIRE(len <= sizeof(buf));
	ATF_REQUIRE_EQ(0, pipe(pfd));
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		(void)close(pfd[0]);
		memset(buf, 0, sizeof(buf));
		fn(arg, buf);
		(void)write(pfd[1], buf, len);
		_exit(0);
	}
	(void)close(pfd[1]);
	n = read(pfd[0], result, len);
	ATF_CHECK_EQ((ssize_t)len, n);
	(void)close(pfd[0]);
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

struct rr {
	long		 rv;
	int		 err;
};

struct io_res {
	struct rr	 r[12];
	struct stat	 st;
	unsigned char	 buf[64];
	struct spacectl_range rmsr;
	struct flock	 fl;
};

static void
child_io(void *arg, void *result)
{
	int fd = *(int *)arg;
	struct io_res *r = result;
	struct spacectl_range rq;
	unsigned char w[16];
	int e;

	memset(w, 0xee, sizeof(w));
	DQT_RR(r->r[0], pread(fd, r->buf, sizeof(r->buf), 100));
	DQT_RR(r->r[1], pwrite(fd, w, sizeof(w), 200));
	(void)fcntl(fd, F_SETFL, O_APPEND);
	DQT_RR(r->r[2], write(fd, w, sizeof(w)));
	DQT_RR(r->r[3], lseek(fd, 0, SEEK_CUR));
	(void)fcntl(fd, F_SETFL, 0);
	DQT_RR(r->r[4], fchmod(fd, 0600));
	DQT_RR(r->r[5], fsync(fd));
	DQT_RR(r->r[6], fdatasync(fd));
	e = posix_fallocate(fd, 0, DATA_LEN * 2);
	r->r[7].rv = e == 0 ? 0 : -1;
	r->r[7].err = e;
	rq.r_offset = 1024;	/* clear of the bytes written at 200 */
	rq.r_len = 512;
	DQT_RR(r->r[8], fspacectl(fd, SPACECTL_DEALLOC, &rq, 0, &r->rmsr));
	DQT_RR(r->r[9], ioctl(fd, FIODTYPE, &e));
	DQT_RR(r->r[10], ftruncate(fd, DATA_LEN + 16));
	DQT_RR(r->r[11], fstat(fd, &r->st));
}

ATF_TC(serve_each_op);
ATF_TC_HEAD(serve_each_op, tc)
{
	atf_tc_set_md_var(tc, "descr", "dq_serve_file answers READ, WRITE "
	    "(positioned and appending), SETATTR, FSYNC (both modes), "
	    "FALLOCATE, FSPACECTL, IOCTL (ENOTTY) and GETATTR from a backing "
	    "file, and the bytes and attributes are the backing file's");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(serve_each_op, tc)
{
	struct ctl c;
	struct io_res r;
	struct stat bs;
	unsigned char got[16], w[16];
	int fd;

	ctl_start(&c, 1, DQ_EVENTS_GETATTR);
	fd = c.fd;
	memset(&r, 0, sizeof(r));
	requester(child_io, &fd, &r, sizeof(r));
	ATF_CHECK_EQ(64, r.r[0].rv);
	ATF_CHECK(memcmp(r.buf, data + 100, 64) == 0);
	ATF_CHECK_EQ(16, r.r[1].rv);
	ATF_CHECK_EQ(16, r.r[2].rv);
	/* The append went to the backing end and moved the offset there. */
	ATF_CHECK_EQ(DATA_LEN + 16, r.r[3].rv);
	ATF_CHECK_EQ(0, r.r[4].rv);
	ATF_CHECK_EQ(0, r.r[5].rv);
	ATF_CHECK_EQ(0, r.r[6].rv);
	if (r.r[7].rv != 0)
		ATF_CHECK_EQ(posix_fallocate(c.backing, 0, DATA_LEN * 2),
		    r.r[7].err);
	ATF_CHECK_EQ_MSG(0, r.r[8].rv, "fspacectl: %s", strerror(r.r[8].err));
	ATF_CHECK_EQ(1536, r.rmsr.r_offset);
	ATF_CHECK_EQ(0, r.rmsr.r_len);
	ATF_CHECK_EQ(ENOTTY, r.r[9].err);
	ATF_CHECK_EQ(0, r.r[10].rv);
	ATF_CHECK_EQ(0, r.r[11].rv);

	ATF_REQUIRE_EQ(0, fstat(c.backing, &bs));
	ATF_CHECK_EQ(bs.st_size, r.st.st_size);
	ATF_CHECK_EQ(bs.st_mode, r.st.st_mode);
	ATF_CHECK_EQ(bs.st_mtim.tv_sec, r.st.st_mtim.tv_sec);
	ATF_CHECK_EQ(bs.st_mtim.tv_nsec, r.st.st_mtim.tv_nsec);
	ATF_CHECK_EQ(bs.st_blocks, r.st.st_blocks);
	memset(w, 0xee, sizeof(w));
	ATF_REQUIRE_EQ(16, pread(c.backing, got, sizeof(got), 200));
	ATF_CHECK(memcmp(got, w, 16) == 0);
	ATF_REQUIRE_EQ(16, pread(c.backing, got, sizeof(got), DATA_LEN));
	ATF_CHECK(memcmp(got, w, 16) == 0);
	/* The deallocated range reads as zeros. */
	memset(w, 0, sizeof(w));
	ATF_REQUIRE_EQ(16, pread(c.backing, got, sizeof(got), 1024 + 496));
	ATF_CHECK(memcmp(got, w, 16) == 0);
	pthread_mutex_lock(&c.mtx);
	ATF_CHECK(c.ops[DQ_OP_GETATTR] >= 1);
	ATF_CHECK_EQ(2, c.ops[DQ_OP_FSYNC]);
	pthread_mutex_unlock(&c.mtx);
	ctl_stop(&c);
}

struct lock_arg {
	int		 fd;
	int		 ready[2], go[2];
};

static void
child_hold_lock(void *arg, void *result)
{
	struct lock_arg *a = arg;
	struct rr *r = result;
	struct flock fl;
	char b;

	memset(&fl, 0, sizeof(fl));
	fl.l_type = F_WRLCK;
	fl.l_whence = SEEK_SET;
	fl.l_len = 10;
	r->rv = fcntl(a->fd, F_SETLK, &fl);
	r->err = r->rv == -1 ? errno : 0;
	b = 'r';
	(void)write(a->ready[1], &b, 1);
	(void)read(a->go[0], &b, 1);
}

static void
child_try_lock(void *arg, void *result)
{
	int fd = *(int *)arg;
	struct io_res *r = result;

	memset(&r->fl, 0, sizeof(r->fl));
	r->fl.l_type = F_WRLCK;
	r->fl.l_whence = SEEK_SET;
	r->fl.l_start = 5;
	r->fl.l_len = 1;
	DQT_RR(r->r[0], fcntl(fd, F_SETLK, &r->fl));
	DQT_RR(r->r[1], fcntl(fd, F_GETLK, &r->fl));
	DQT_RR(r->r[2], flock(fd, LOCK_EX | LOCK_NB));
}

ATF_TC(serve_locks);
ATF_TC_HEAD(serve_locks, tc)
{
	atf_tc_set_md_var(tc, "descr", "dq_serve_file proxies each lock owner "
	    "onto its own open of the backing file: a second process conflicts "
	    "(EAGAIN, GETLK names the range), and the holder's exit "
	    "(UNLOCK_ALL) frees it");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(serve_locks, tc)
{
	struct ctl c;
	struct lock_arg a;
	struct io_res r;
	char buf[sizeof(struct rr)];
	pid_t pid;
	int status, fd, waited;
	char b;

	ctl_start(&c, 2, 0);
	a.fd = c.fd;
	ATF_REQUIRE_EQ(0, pipe(a.ready));
	ATF_REQUIRE_EQ(0, pipe(a.go));
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		child_hold_lock(&a, buf);
		_exit(((struct rr *)(void *)buf)->rv == 0 ? 0 : 1);
	}
	ATF_REQUIRE_EQ(1, read(a.ready[0], &b, 1));
	fd = c.fd;
	memset(&r, 0, sizeof(r));
	requester(child_try_lock, &fd, &r, sizeof(r));
	ATF_CHECK_EQ(EAGAIN, r.r[0].err);
	ATF_CHECK_EQ(0, r.r[1].rv);
	ATF_CHECK_EQ(F_WRLCK, r.fl.l_type);
	ATF_CHECK_EQ(0, r.fl.l_start);
	ATF_CHECK_EQ(10, r.fl.l_len);
	ATF_CHECK_EQ(EWOULDBLOCK, r.r[2].err);
	ATF_CHECK(dq_serve_state_owners(c.st) >= 2);
	b = 'g';
	(void)write(a.go[1], &b, 1);
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	for (waited = 0; waited < 5000; waited += 10) {
		pthread_mutex_lock(&c.mtx);
		b = c.ops[DQ_OP_UNLOCK_ALL] >= 2;
		pthread_mutex_unlock(&c.mtx);
		if (b)
			break;
		usleep(10000);
	}
	ATF_REQUIRE_MSG(b, "no UNLOCK_ALL for the holder's exit in 5 s");
	memset(&r, 0, sizeof(r));
	requester(child_try_lock, &fd, &r, sizeof(r));
	ATF_CHECK_EQ_MSG(0, r.r[0].rv, "after release: %s",
	    strerror(r.r[0].err));
	ctl_stop(&c);
}

static void
child_map_write(void *arg, void *result)
{
	int fd = *(int *)arg;
	struct io_res *r = result;
	unsigned char *p;

	p = mmap(NULL, DATA_LEN, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED) {
		r->r[0].rv = -1;
		r->r[0].err = errno;
		return;
	}
	/* A fault (READ) and a store, then the write-back (WRITE_ASYNC). */
	memcpy(r->buf, p + 4096, 16);
	p[4096 + 5] = 0x77;
	DQT_RR(r->r[1], msync(p, DATA_LEN, MS_SYNC));
	DQT_RR(r->r[2], munmap(p, DATA_LEN));
}

ATF_TC(serve_mmap_writeback);
ATF_TC_HEAD(serve_mmap_writeback, tc)
{
	atf_tc_set_md_var(tc, "descr", "dq_serve_file answers a fault's READ "
	    "and the WRITE_ASYNC of msync: the mapping holds the backing bytes "
	    "and the store reaches the backing file at its offset");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(serve_mmap_writeback, tc)
{
	struct ctl c;
	struct io_res r;
	unsigned char got;
	int fd;

	ctl_start(&c, 3, 0);
	fd = c.fd;
	memset(&r, 0, sizeof(r));
	requester(child_map_write, &fd, &r, sizeof(r));
	ATF_REQUIRE_EQ_MSG(0, r.r[0].rv, "mmap: %s", strerror(r.r[0].err));
	ATF_CHECK(memcmp(r.buf, data + 4096, 16) == 0);
	ATF_CHECK_EQ_MSG(0, r.r[1].rv, "msync: %s", strerror(r.r[1].err));
	ATF_CHECK_EQ(0, r.r[2].rv);
	ATF_REQUIRE_EQ(1, pread(c.backing, &got, 1, 4096 + 5));
	ATF_CHECK_EQ(0x77, got);
	pthread_mutex_lock(&c.mtx);
	ATF_CHECK(c.ops[DQ_OP_WRITE_ASYNC] >= 1);
	pthread_mutex_unlock(&c.mtx);
	ctl_stop(&c);
}

/*
 * T-R06: dq_dispatch with a handler that stops.  The requester's first
 * call (a read) is answered by the handler, which then stops; its second
 * (a read with a 1 s deadline, or an F_SETLKW, which has none) was read
 * from the queue in the same batch and is left unanswered.
 */
struct stop_arg {
	int		 fd;
	int		 go[2];		/* the test: the first event is queued */
	bool		 lock;		/* the second call is F_SETLKW */
};

struct stop_res {
	struct rr	 r;		/* the second call */
	long		 ms;		/* its time */
};

static long
stop_now_ms(void)
{
	struct timespec ts;

	(void)clock_gettime(CLOCK_MONOTONIC, &ts);
	return ((long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000);
}

static void
stop_alarm(int sig __unused)
{
}

static void *
stop_first(void *argp)
{
	struct stop_arg *a = argp;
	unsigned char buf[16];

	(void)pread(a->fd, buf, sizeof(buf), 0);
	return (NULL);
}

static void
child_stop(struct stop_arg *a, struct stop_res *r)
{
	struct sigaction sa;
	struct flock fl;
	unsigned char buf[16];
	sigset_t set, oset;
	pthread_t thr;
	long start;
	char c;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = stop_alarm;
	(void)sigaction(SIGALRM, &sa, NULL);
	sigemptyset(&set);
	sigaddset(&set, SIGALRM);
	(void)pthread_sigmask(SIG_BLOCK, &set, &oset);
	(void)pthread_create(&thr, NULL, stop_first, a);
	(void)pthread_sigmask(SIG_SETMASK, &oset, NULL);
	if (read(a->go[0], &c, 1) != 1)
		_exit(2);
	/* A dropped call that would wait for ever ends with the signal. */
	(void)alarm(3);
	start = stop_now_ms();
	if (a->lock) {
		memset(&fl, 0, sizeof(fl));
		fl.l_type = F_RDLCK;
		fl.l_whence = SEEK_SET;
		r->r.rv = fcntl(a->fd, F_SETLKW, &fl);
	} else
		r->r.rv = pread(a->fd, buf, sizeof(buf), 0);
	r->r.err = r->r.rv == -1 ? errno : 0;
	r->ms = stop_now_ms() - start;
	(void)alarm(0);
	(void)pthread_join(thr, NULL);
}

/* Answer the first record (a READ) with 16 bytes and stop. */
static int
stop_handler(int q, const struct dq_event *ev, const void *body __unused,
    size_t bodylen __unused, void *arg)
{
	int *handled = arg;

	(*handled)++;
	if (ev->de_op == DQ_OP_READ)
		(void)dq_reply(q, ev->de_id, 0, data, 16);
	return (1);
}

/* Wait (5 s at most) until n records are queued on q. */
static void
stop_wait_queued(int q, uint64_t n)
{
	struct dq_stats st;
	long end;

	end = stop_now_ms() + 5000;
	for (;;) {
		ATF_REQUIRE_EQ(0, dq_get_stats(q, &st));
		if (st.ds_queue_current >= n)
			return;
		ATF_REQUIRE_MSG(stop_now_ms() < end, "%ju of %ju records queued",
		    (uintmax_t)st.ds_queue_current, (uintmax_t)n);
		(void)usleep(1000);
	}
}

static void
stop_round(bool lock, struct stop_res *r, int *handled, int *n)
{
	struct dq_ident_file ident;
	struct dq_policy pol;
	struct stop_arg a;
	struct statfs sfs;
	struct stat sb;
	char path[PATH_MAX];
	uint64_t object;
	pid_t pid;
	int fd, q, rfd[2], status;

	fd = open("stop", O_RDWR | O_CREAT | O_TRUNC, 0644);
	ATF_REQUIRE(fd != -1);
	ATF_REQUIRE_EQ((ssize_t)sizeof(data), write(fd, data, sizeof(data)));
	ATF_REQUIRE(realpath("stop", path) != NULL);
	ATF_REQUIRE_EQ(0, fstat(fd, &sb));
	ATF_REQUIRE_EQ(0, fstatfs(fd, &sfs));
	ATF_REQUIRE_EQ(0, dq_ident_from_stat(&ident, path, &sb, &sfs, fd));
	q = dqt_open_queue();
	dq_policy_default(&pol);
	pol.dp_deadline_ms = 1000;
	memset(&a, 0, sizeof(a));
	ATF_REQUIRE_EQ(0, dq_mint_file(q, &ident, &pol, &object, &a.fd, NULL));
	a.lock = lock;
	ATF_REQUIRE_EQ(0, pipe(a.go));
	ATF_REQUIRE_EQ(0, pipe(rfd));
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		struct stop_res cr;

		memset(&cr, 0, sizeof(cr));
		child_stop(&a, &cr);
		_exit(write(rfd[1], &cr, sizeof(cr)) == sizeof(cr) ? 0 : 3);
	}
	(void)close(rfd[1]);
	stop_wait_queued(q, 1);
	ATF_REQUIRE_EQ(1, write(a.go[1], "g", 1));
	stop_wait_queued(q, 2);
	*handled = 0;
	*n = dq_dispatch(q, stop_handler, handled);
	memset(r, 0, sizeof(*r));
	ATF_CHECK_EQ((ssize_t)sizeof(*r), read(rfd[0], r, sizeof(*r)));
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	(void)close(rfd[0]);
	(void)close(a.go[0]);
	(void)close(a.go[1]);
	(void)close(a.fd);
	(void)close(q);
	(void)close(fd);
}

ATF_TC(dispatch_stop_drops);
ATF_TC_HEAD(dispatch_stop_drops, tc)
{
	atf_tc_set_md_var(tc, "descr", "dq_dispatch: the records after a "
	    "handler's stop are left unanswered (T-R06)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(dispatch_stop_drops, tc)
{
	struct stop_res r;
	int handled, n;

	/*
	 * A read behind the stop is answered EIO at once (it waited out its
	 * 1 s deadline).
	 */
	stop_round(false, &r, &handled, &n);
	ATF_CHECK_EQ(1, handled);
	ATF_CHECK_EQ(1, n);
	ATF_CHECK_EQ(-1, r.r.rv);
	ATF_CHECK_EQ(EIO, r.r.err);
	ATF_CHECK_MSG(r.ms < 900, "the dropped read ended after %ld ms",
	    r.ms);

	/*
	 * A lock behind the stop, which has no deadline: EIO at once (it
	 * hung until the 3 s signal's EINTR).
	 */
	stop_round(true, &r, &handled, &n);
	ATF_CHECK_EQ(1, handled);
	ATF_CHECK_EQ(-1, r.r.rv);
	ATF_CHECK_EQ(EIO, r.r.err);
	ATF_CHECK_MSG(r.ms < 2900, "the dropped lock ended after %ld ms",
	    r.ms);
}

/*
 * Review 3 #9: dq_get_stats2 passes the size of the caller's struct, so a
 * program built against another struct dq_stats2 fails EINVAL instead of
 * having the kernel's struct written past its own; the plain function, a
 * stale binary's call, cannot know the size and refuses.
 */
ATF_TC(stats2_size_checked);
ATF_TC_HEAD(stats2_size_checked, tc)
{
	atf_tc_set_md_var(tc, "descr", "dq_get_stats2 refuses a struct of "
	    "another size (EINVAL), and the sizeless function refuses");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(stats2_size_checked, tc)
{
	struct dq_stats2 st;
	int q;

	q = dq_open();
	ATF_REQUIRE_MSG(q >= 0, "dq_open: %s", strerror(errno));
	ATF_CHECK_EQ(0, dq_get_stats2(q, &st));
	ATF_CHECK_EQ(sizeof(st), st.ds2_size);
	errno = 0;
	ATF_CHECK_EQ(-1, dq_get_stats2_sized(q, &st, sizeof(st) - 8));
	ATF_CHECK_EQ(EINVAL, errno);
	errno = 0;
	ATF_CHECK_EQ(-1, (dq_get_stats2)(q, &st));
	ATF_CHECK_EQ(EINVAL, errno);
	(void)close(q);
}

/*
 * The exec guard's records (BX-4a): an EXEC_DECIDE parses into its body
 * and strings; lengths past the record and strings not ending where they
 * say are EINVAL; EXEC_RESULT has a fixed body; an answer starts with no
 * descriptors.
 */
ATF_TC_WITHOUT_HEAD(exec_accessors);
ATF_TC_BODY(exec_accessors, tc)
{
	/* named, exec, image, named (none), cwd, root, jail, interp. */
	static const char strs[] = "img\0" "/x/img\0" "/g/img\0" "\0"
	    "/\0" "/\0" "0\0" "/libexec/ld-elf.so.1\0" "img\0arg\0" "A=1\0";
	char buf[2048], body[sizeof(struct dq_exec_event) + 64];
	struct dq_exec_event *de;
	const struct dq_exec_event *dep;
	const struct dq_exec_result *resp;
	struct dq_exec_result res;
	struct dq_exec_strings st;
	struct dq_exec_answer a;
	struct dq_event *ev;
	size_t off;

	ATF_REQUIRE_EQ(768, sizeof(struct dq_exec_event));
	ATF_REQUIRE_EQ(48, sizeof(struct dq_exec_answer));
	memset(body, 0, sizeof(body));
	de = (struct dq_exec_event *)(void *)body;
	de->dxe_version = DQ_EXEC_EVENT_VERSION;
	de->dxe_named_len = 3;
	de->dxe_exec_len = 6;
	de->dxe_image_global_len = 6;
	de->dxe_named_global_len = 0;
	de->dxe_cwd_global_len = 1;
	de->dxe_root_global_len = 1;
	de->dxe_jailname_len = 1;
	de->dxe_interp_len = 20;
	de->dxe_argv_len = 8;
	de->dxe_env_len = 4;
	memcpy(de + 1, strs, sizeof(strs) - 1);
	off = 0;
	ev = put_record(buf, &off, DQ_OP_EXEC_DECIDE, 1, body,
	    roundup2(sizeof(*de) + sizeof(strs) - 1, 8));
	ATF_REQUIRE_EQ(0, dq_event_exec(ev, &dep, &st));
	ATF_CHECK_EQ(de->dxe_version, dep->dxe_version);
	ATF_CHECK_STREQ("img", st.named);
	ATF_CHECK_STREQ("/x/img", st.exec);
	ATF_CHECK_STREQ("/g/img", st.image_global);
	ATF_CHECK_STREQ("", st.named_global);
	ATF_CHECK_STREQ("/", st.cwd_global);
	ATF_CHECK_STREQ("0", st.jailname);
	ATF_CHECK_STREQ("/libexec/ld-elf.so.1", st.interp);
	ATF_CHECK_EQ(8, st.argv_len);
	ATF_CHECK(memcmp(st.argv, "img\0arg\0", 8) == 0);
	ATF_CHECK_EQ(4, st.env_len);
	ATF_CHECK(memcmp(st.env, "A=1\0", 4) == 0);
	/* A string that does not end where its length says. */
	((struct dq_exec_event *)(void *)(ev + 1))->dxe_exec_len = 5;
	errno = 0;
	ATF_CHECK_EQ(-1, dq_event_exec(ev, &dep, &st));
	ATF_CHECK_EQ(EINVAL, errno);
	((struct dq_exec_event *)(void *)(ev + 1))->dxe_exec_len = 6;
	/* argv and env past the record. */
	((struct dq_exec_event *)(void *)(ev + 1))->dxe_env_len = 400;
	errno = 0;
	ATF_CHECK_EQ(-1, dq_event_exec(ev, &dep, &st));
	ATF_CHECK_EQ(EINVAL, errno);
	((struct dq_exec_event *)(void *)(ev + 1))->dxe_env_len = 4;
	((struct dq_exec_event *)(void *)(ev + 1))->dxe_version = 2;
	errno = 0;
	ATF_CHECK_EQ(-1, dq_event_exec(ev, &dep, &st));
	ATF_CHECK_EQ(EINVAL, errno);
	/* Another operation. */
	errno = 0;
	ATF_CHECK_EQ(-1, dq_event_exec_result(ev, &resp));
	ATF_CHECK_EQ(EINVAL, errno);

	memset(&res, 0, sizeof(res));
	res.dxr_event = 9;
	res.dxr_errno = EACCES;
	off = 0;
	ev = put_record(buf, &off, DQ_OP_EXEC_RESULT, 0, &res, sizeof(res));
	ATF_REQUIRE_EQ(0, dq_event_exec_result(ev, &resp));
	ATF_CHECK_EQ(9, resp->dxr_event);
	ATF_CHECK_EQ(EACCES, resp->dxr_errno);

	memset(&a, 0xa5, sizeof(a));
	dq_exec_answer_init(&a, DQ_EXEC_ATTACH);
	ATF_CHECK_EQ(DQ_EXEC_ATTACH, a.dxa_verdict);
	ATF_CHECK_EQ(-1, a.dxa_tokenfd);
	ATF_CHECK_EQ(-1, a.dxa_rootfd);
	ATF_CHECK_EQ(-1, a.dxa_cwdfd);
	ATF_CHECK_EQ(-1, a.dxa_bootfd);
	ATF_CHECK_EQ(0, a.dxa_flags | a.dxa_ttl_s | a.dxa_pad0 | a.dxa_pad1);
	ATF_CHECK_EQ(0, a.dxa_spare);
}

/*
 * C9 D1, the forward-compatibility rule of dq.4: a record (de_id 0) whose
 * op the controller does not know takes no reply and is ignored; an
 * unknown op with an id is answered EIO.  dq_serve_file and dq_serve_tree
 * both follow it.  No device: the queue descriptor is -1, so an attempted
 * reply fails EBADF and shows that one was made.
 */
#define	OP_UNKNOWN	25	/* unassigned (dq.h) */

ATF_TC_WITHOUT_HEAD(serve_unknown_record);
ATF_TC_BODY(serve_unknown_record, tc)
{
	char buf[256];
	struct dq_event *ev;
	struct dq_tree *t;
	size_t off;
	int rootfd;

	off = 0;
	ev = put_record(buf, &off, OP_UNKNOWN, 0, NULL, 0);
	ev->de_id = 0;
	ev->de_object = 7;
	errno = 0;
	ATF_CHECK_EQ_MSG(0, dq_serve_file(-1, ev, NULL, 0, -1, NULL),
	    "dq_serve_file answered an unknown record: %s", strerror(errno));
	ev->de_id = 1;
	errno = 0;
	ATF_CHECK_EQ(-1, dq_serve_file(-1, ev, NULL, 0, -1, NULL));
	ATF_CHECK_EQ(EBADF, errno);

	rootfd = open(".", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(rootfd != -1);
	t = dq_tree_create(-1, rootfd, "/", 0);
	ATF_REQUIRE_MSG(t != NULL, "dq_tree_create: %s", strerror(errno));
	ev->de_id = 0;
	ev->de_object = 0;
	ATF_CHECK_EQ(0, dq_serve_tree(t, ev, NULL, 0));
	ev->de_object = 7;
	ATF_CHECK_EQ(0, dq_serve_tree(t, ev, NULL, 0));
	ev->de_id = 1;
	errno = 0;
	ATF_CHECK_EQ(-1, dq_serve_tree(t, ev, NULL, 0));
	ATF_CHECK_EQ(EBADF, errno);
	dq_tree_destroy(t);
	(void)close(rootfd);
}

/*
 * The answer-block builder (dq(4) "Answer blocks"): each setter sets its
 * part and its flag, and refuses a value outside the part.
 */
ATF_TC_WITHOUT_HEAD(limits_builder);
ATF_TC_BODY(limits_builder, tc)
{
	static const cap_ioctl_t cmds[] = { FIONREAD };
	struct dq_limits l;
	cap_rights_t r;

	dq_limits_init(&l);
	ATF_CHECK_EQ(0u, l.dl_block.dfl_flags);
	ATF_CHECK_EQ((uint32_t)CAP_RIGHTS_VERSION,
	    l.dl_block.dfl_rights_version);
	cap_rights_init(&r, CAP_READ);
	ATF_CHECK_EQ(0, dq_limits_rights(&l, &r));
	ATF_CHECK_EQ(0, dq_limits_fcntls(&l, CAP_FCNTL_GETFL));
	ATF_CHECK_EQ(0, dq_limits_ioctls(&l, cmds, nitems(cmds)));
	ATF_CHECK_EQ(0, dq_limits_xfer_rights(&l, &r));
	ATF_CHECK_EQ(0, dq_limits_xfer_fcntls(&l, 0));
	ATF_CHECK_EQ(0, dq_limits_xfer_ioctls(&l, NULL, 0));
	ATF_CHECK_EQ(0, dq_limits_xfer(&l, CAP_XFER_ONCE));
	ATF_CHECK_EQ(0, dq_limits_cloexec(&l, CAP_CLOEXEC_LOCKED));
	ATF_CHECK_EQ(0, dq_limits_clofork(&l, CAP_CLOFORK_ONCE));
	ATF_CHECK_EQ((uint32_t)DQ_FDL_VALID, l.dl_block.dfl_flags);
	ATF_CHECK_EQ(1u, l.dl_block.dfl_nioctls);
	ATF_CHECK_EQ(CAP_XFER_ONCE, l.dl_block.dfl_xfer_state);
	ATF_CHECK_EQ(CAP_CLOEXEC_LOCKED, l.dl_block.dfl_cloexec_state);
	ATF_CHECK_EQ(CAP_CLOFORK_ONCE, l.dl_block.dfl_clofork_state);
	ATF_CHECK_ERRNO(EINVAL, dq_limits_fcntls(&l, 0x80000000) == -1);
	ATF_CHECK_ERRNO(EINVAL, dq_limits_ioctls(&l, cmds,
	    DQ_FDL_IOCTLS_MAX + 1) == -1);
	ATF_CHECK_ERRNO(EINVAL, dq_limits_ioctls(&l, NULL, 1) == -1);
	ATF_CHECK_ERRNO(EINVAL, dq_limits_xfer(&l, 3) == -1);
	ATF_CHECK_ERRNO(EINVAL, dq_limits_cloexec(&l, 3) == -1);
	ATF_CHECK_ERRNO(EINVAL, dq_limits_clofork(&l, -1) == -1);
	ATF_CHECK_ERRNO(EINVAL, dq_limits_rights(&l, NULL) == -1);
}

/*
 * FK2: a DQ_OP_FOLLOW record parses into struct dq_follow_record; another
 * operation, a record shorter than the structure, or another version is
 * EINVAL.
 */
ATF_TC_WITHOUT_HEAD(follow_accessor);
ATF_TC_BODY(follow_accessor, tc)
{
	char buf[2048];
	struct dq_follow_record fr, got;
	const struct dq_event *ev;
	size_t off;

	memset(&fr, 0, sizeof(fr));
	fr.dfr_version = DQ_FOLLOW_VERSION;
	fr.dfr_flags = DQ_FOLLOW_F_INHERITED;
	fr.dfr_pid = 42;
	fr.dfr_setter_pid = 7;
	off = 0;
	(void)put_record(buf, &off, DQ_OP_FOLLOW, 0, &fr, sizeof(fr));
	ev = dq_event_first(buf, off);
	ATF_REQUIRE(ev != NULL);
	memset(&got, 0xa5, sizeof(got));
	ATF_REQUIRE_EQ_MSG(0, dq_event_follow(ev, &got), "%s",
	    strerror(errno));
	ATF_CHECK(memcmp(&fr, &got, sizeof(fr)) == 0);
	/* Another operation. */
	off = 0;
	(void)put_record(buf, &off, DQ_OP_JAIL, 0, &fr, sizeof(fr));
	errno = 0;
	ATF_CHECK_EQ(-1, dq_event_follow(dq_event_first(buf, off), &got));
	ATF_CHECK_EQ(EINVAL, errno);
	/* Too short. */
	off = 0;
	(void)put_record(buf, &off, DQ_OP_FOLLOW, 0, &fr, sizeof(fr) - 8);
	errno = 0;
	ATF_CHECK_EQ(-1, dq_event_follow(dq_event_first(buf, off), &got));
	ATF_CHECK_EQ(EINVAL, errno);
	/* Another version, leaving *rec as it was. */
	fr.dfr_version = DQ_FOLLOW_VERSION + 1;
	off = 0;
	(void)put_record(buf, &off, DQ_OP_FOLLOW, 0, &fr, sizeof(fr));
	memset(&got, 0xa5, sizeof(got));
	errno = 0;
	ATF_CHECK_EQ(-1, dq_event_follow(dq_event_first(buf, off), &got));
	ATF_CHECK_EQ(EINVAL, errno);
	ATF_CHECK_EQ(0xa5a5a5a5u, got.dfr_version);
	errno = 0;
	ATF_CHECK_EQ(-1, dq_event_follow(NULL, &got));
	ATF_CHECK_EQ(EINVAL, errno);
}

/*
 * XK2: dq_queue_execdecide() sets and clears DQ_QF_EXECDECIDE, reporting
 * the state from before, and the exec hold's supervisor phase is on while
 * it is set (security.execguard.phases_active, 1 << EXEC_HOLD_PHASE_BROKER).
 * Other test programs may run at once and set the flag on their own
 * queues, so the phase's clearing is XK1's pins' (dq(4) tests), not this
 * case's.
 */
static u_int
phases_active(void)
{
	size_t len;
	u_int v;

	len = sizeof(v);
	ATF_REQUIRE_MSG(sysctlbyname("security.execguard.phases_active", &v,
	    &len, NULL, 0) == 0, "phases_active: %s", strerror(errno));
	return (v);
}

ATF_TC(execdecide_toggle);
ATF_TC_HEAD(execdecide_toggle, tc)
{
	atf_tc_set_md_var(tc, "descr", "dq_queue_execdecide sets and clears "
	    "DQ_QF_EXECDECIDE, reports the previous state, and the exec "
	    "hold's supervisor phase is on while it is set");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(execdecide_toggle, tc)
{
	uint32_t flags;
	int q, was;

	q = dq_open();
	ATF_REQUIRE_MSG(q >= 0, "dq_open: %s", strerror(errno));
	was = -1;
	ATF_REQUIRE_EQ_MSG(0, dq_queue_execdecide(q, 1, &was), "%s",
	    strerror(errno));
	ATF_CHECK_EQ(0, was);
	ATF_CHECK_EQ(1u << 2, phases_active() & (1u << 2));
	ATF_CHECK_EQ(0, dq_queue_set_flags(q, 0, 0, &flags));
	ATF_CHECK_EQ((uint32_t)DQ_QF_EXECDECIDE, flags & DQ_QF_EXECDECIDE);
	ATF_CHECK_EQ(0, dq_queue_execdecide(q, 1, &was));
	ATF_CHECK_EQ(1, was);
	ATF_CHECK_EQ(0, dq_queue_execdecide(q, 0, &was));
	ATF_CHECK_EQ(1, was);
	ATF_CHECK_EQ(0, dq_queue_set_flags(q, 0, 0, &flags));
	ATF_CHECK_EQ(0u, flags & DQ_QF_EXECDECIDE);
	ATF_CHECK_EQ(0, dq_queue_execdecide(q, 0, &was));
	ATF_CHECK_EQ(0, was);
	(void)close(q);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, walk_padded_records);
	ATF_TP_ADD_TC(tp, serve_unknown_record);
	ATF_TP_ADD_TC(tp, accessor_bounds);
	ATF_TP_ADD_TC(tp, errno_allow_lists);
	ATF_TP_ADD_TC(tp, serve_each_op);
	ATF_TP_ADD_TC(tp, serve_locks);
	ATF_TP_ADD_TC(tp, async_accessors);
	ATF_TP_ADD_TC(tp, serve_mmap_writeback);
	ATF_TP_ADD_TC(tp, resolve_accessor);
	ATF_TP_ADD_TC(tp, dispatch_stop_drops);
	ATF_TP_ADD_TC(tp, stats2_size_checked);
	ATF_TP_ADD_TC(tp, exec_accessors);
	ATF_TP_ADD_TC(tp, limits_builder);
	ATF_TP_ADD_TC(tp, follow_accessor);
	ATF_TP_ADD_TC(tp, execdecide_toggle);
	return (atf_no_error());
}
