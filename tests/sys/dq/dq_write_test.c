/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Writes (D95): write(2) and its relatives on a writable served file are
 * WRITE events, one per kern.dq.max_io chunk, answered here by
 * dq_serve_file() from a backing file.  The oracle is a second real file
 * holding the same bytes: every call runs on both in the requester, and
 * the return values, errnos, offsets and the resulting bytes are compared.
 */

#include <sys/param.h>
#include <sys/event.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <aio.h>
#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "dqt.h"

#define	DATA_LEN	8192
#define	MAX_OPS		8

static unsigned char data[DATA_LEN];
static char backing_path[DQT_PATH_MAX];
static char oracle_path[DQT_PATH_MAX];

static void
setup_flags(struct dqt_fixture *f, unsigned seed, uint32_t mflags)
{

	dqt_fill(data, sizeof(data), seed);
	dqt_fixture_init(f, data, sizeof(data), backing_path, oracle_path, NULL,
	    mflags);
}

static void
setup(struct dqt_fixture *f, unsigned seed)
{

	setup_flags(f, seed, DQ_MINT_F_WRITE);
}

/* The two files hold the same bytes. */
static void
check_same_contents(struct dqt_fixture *f)
{
	struct stat bs, os;
	unsigned char *b, *o;

	ATF_REQUIRE_EQ(0, fstat(f->backing, &bs));
	ATF_REQUIRE_EQ(0, fstat(f->oracle, &os));
	ATF_REQUIRE_EQ_MSG(os.st_size, bs.st_size, "size: served %jd oracle %jd",
	    (intmax_t)bs.st_size, (intmax_t)os.st_size);
	b = malloc((size_t)bs.st_size + 1);
	o = malloc((size_t)os.st_size + 1);
	ATF_REQUIRE(b != NULL && o != NULL);
	ATF_REQUIRE_EQ(bs.st_size, pread(f->backing, b, (size_t)bs.st_size, 0));
	ATF_REQUIRE_EQ(os.st_size, pread(f->oracle, o, (size_t)os.st_size, 0));
	ATF_CHECK(memcmp(b, o, (size_t)bs.st_size) == 0);
	free(b);
	free(o);
}

/* A pair of results: the served descriptor's and the oracle's. */
struct pair {
	struct dqt_rr	 s, o;
	off_t		 soff, ooff;	/* lseek(fd, 0, SEEK_CUR) after */
};

struct ops_res {
	struct pair	 p[MAX_OPS];
	int		 n;
	struct stat	 sst, ost;
};

struct ops_arg {
	int		 sfd, ofd;
	int		 which;
};

#define	BOTH(r, call) do {						\
	int _fd;							\
	struct pair *_p;						\
									\
	if ((r)->n >= (int)nitems((r)->p))				\
		_exit(DQT_EXIT_NORESULT);	/* a child: no ATF */	\
	_p = &(r)->p[(r)->n++];						\
	_fd = a->sfd;							\
	_p->s.rv = (long)(call);					\
	_p->s.err = _p->s.rv == -1 ? errno : 0;				\
	_p->soff = lseek(_fd, 0, SEEK_CUR);				\
	_fd = a->ofd;							\
	_p->o.rv = (long)(call);					\
	_p->o.err = _p->o.rv == -1 ? errno : 0;				\
	_p->ooff = lseek(_fd, 0, SEEK_CUR);				\
} while (0)

static void
check_pairs(const struct ops_res *r)
{
	int i;

	for (i = 0; i < r->n; i++) {
		ATF_CHECK_EQ_MSG(r->p[i].o.rv, r->p[i].s.rv,
		    "op %d: served %ld oracle %ld", i, r->p[i].s.rv,
		    r->p[i].o.rv);
		ATF_CHECK_EQ_MSG(r->p[i].o.err, r->p[i].s.err,
		    "op %d: served errno %d oracle %d", i, r->p[i].s.err,
		    r->p[i].o.err);
		ATF_CHECK_EQ_MSG(r->p[i].ooff, r->p[i].soff,
		    "op %d: served offset %jd oracle %jd", i,
		    (intmax_t)r->p[i].soff, (intmax_t)r->p[i].ooff);
	}
}

static void
child_family(void *arg, void *result)
{
	struct ops_arg *a = arg;
	struct ops_res *r = result;
	struct iovec iov[3];
	char buf[300];

	memset(buf, 'a', 100);
	memset(buf + 100, 'b', 100);
	memset(buf + 200, 'c', 100);
	iov[0].iov_base = buf;
	iov[0].iov_len = 7;
	iov[1].iov_base = buf + 100;
	iov[1].iov_len = 150;
	iov[2].iov_base = buf + 250;
	iov[2].iov_len = 50;
	BOTH(r, write(_fd, buf, 100));
	BOTH(r, pwrite(_fd, buf + 100, 100, 50));
	BOTH(r, writev(_fd, iov, 3));
	/* Past the end: the hole is zeros. */
	BOTH(r, pwrite(_fd, buf, 10, DATA_LEN + 4000));
	BOTH(r, write(_fd, buf, 0));
	BOTH(r, pwrite(_fd, buf, 10, -1));
	(void)fstat(a->sfd, &r->sst);
	(void)fstat(a->ofd, &r->ost);
}

ATF_TC(write_pwrite_writev);
ATF_TC_HEAD(write_pwrite_writev, tc)
{
	atf_tc_set_md_var(tc, "descr", "write, pwrite and writev (into a "
	    "hole, of length 0, at a negative offset) answer as on the real "
	    "file; the bytes, the offsets and st_size agree");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(write_pwrite_writev, tc)
{
	struct dqt_fixture f;
	struct ops_arg a;
	struct ops_res r;

	setup(&f, 1);
	a.sfd = f.o->fd;
	a.ofd = f.oracle;
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_family, &a, &r, sizeof(r));
	check_pairs(&r);
	check_same_contents(&f);
	ATF_CHECK_EQ(r.ost.st_size, r.sst.st_size);
	/* Length 0 and the negative offset posted nothing: 4 writes. */
	dqt_lock(&f.c);
	ATF_CHECK_EQ(4, f.c.events[DQ_OP_WRITE]);
	ATF_REQUIRE(f.c.nwr >= 4);
	ATF_CHECK_EQ(0, f.c.wr[0].offset);
	ATF_CHECK_EQ(100, f.c.wr[0].len);
	ATF_CHECK_EQ(50, f.c.wr[1].offset);
	ATF_CHECK_EQ(100, f.c.wr[2].offset);	/* the implicit offset */
	ATF_CHECK_EQ(207, f.c.wr[2].len);
	ATF_CHECK_EQ(0, f.c.wr[0].flags);
	dqt_unlock(&f.c);
	dqt_fixture_fini(&f);
}

static void
child_aio(void *arg, void *result)
{
	struct ops_arg *a = arg;
	struct ops_res *r = result;
	const struct aiocb *list[1];
	struct aiocb cb;
	char buf[64];
	int fds[2], i;

	memset(buf, 'z', sizeof(buf));
	fds[0] = a->sfd;
	fds[1] = a->ofd;
	for (i = 0; i < 2; i++) {
		struct dqt_rr *rr = i == 0 ? &r->p[0].s : &r->p[0].o;

		memset(&cb, 0, sizeof(cb));
		cb.aio_fildes = fds[i];
		cb.aio_buf = buf;
		cb.aio_nbytes = sizeof(buf);
		cb.aio_offset = 300;
		if (aio_write(&cb) == -1) {
			rr->rv = -1;
			rr->err = errno;
			continue;
		}
		list[0] = &cb;
		while (aio_error(&cb) == EINPROGRESS)
			(void)aio_suspend(list, 1, NULL);
		rr->err = aio_error(&cb);
		rr->rv = aio_return(&cb);
	}
	r->n = 1;
}

ATF_TC(aio_write);
ATF_TC_HEAD(aio_write, tc)
{
	atf_tc_set_md_var(tc, "descr", "aio_write: as aio_read, EOPNOTSUPP "
	    "unless vfs.aio.enable_unsafe (aio(4) trusts only local vnodes); "
	    "with it the aio daemon posts the WRITE and the bytes land");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(aio_write, tc)
{
	struct dqt_fixture f;
	struct ops_arg a;
	struct ops_res r;
	u_int unsafe;

	setup(&f, 2);
	a.sfd = f.o->fd;
	a.ofd = f.oracle;
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_aio, &a, &r, sizeof(r));
	ATF_CHECK_EQ(64, r.p[0].o.rv);
	if (dqt_sysctl_get_uint("vfs.aio.enable_unsafe", &unsafe) && unsafe == 0) {
		ATF_CHECK_EQ(-1, r.p[0].s.rv);
		ATF_CHECK_EQ(EOPNOTSUPP, r.p[0].s.err);
		dqt_lock(&f.c);
		ATF_CHECK_EQ(0, f.c.events[DQ_OP_WRITE]);
		dqt_unlock(&f.c);
	} else {
		ATF_CHECK_EQ(64, r.p[0].s.rv);
		check_same_contents(&f);
		dqt_lock(&f.c);
		ATF_CHECK((f.c.last_caller.dc_flags & DQ_CALLER_F_KERNEL) != 0);
		dqt_unlock(&f.c);
	}
	dqt_fixture_fini(&f);
}

static void
child_append(void *arg, void *result)
{
	struct ops_arg *a = arg;
	struct ops_res *r = result;
	char buf[10];

	memset(buf, 'A', sizeof(buf));
	(void)fcntl(a->sfd, F_SETFL, O_APPEND);
	(void)fcntl(a->ofd, F_SETFL, O_APPEND);
	(void)lseek(a->sfd, 0, SEEK_SET);
	(void)lseek(a->ofd, 0, SEEK_SET);
	BOTH(r, write(_fd, buf, sizeof(buf)));
	/* pwrite on an O_APPEND descriptor appends too (FOF_APPEND rule). */
	BOTH(r, pwrite(_fd, buf, 3, 0));
	BOTH(r, write(_fd, buf, 1));
	(void)fstat(a->sfd, &r->sst);
	(void)fstat(a->ofd, &r->ost);
}

ATF_TC(append);
ATF_TC_HEAD(append, tc)
{
	atf_tc_set_md_var(tc, "descr", "O_APPEND: DQ_WRITE_F_APPEND, the "
	    "controller's end of file is where the bytes go and the implicit "
	    "offset becomes offset + written, as on the real file");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(append, tc)
{
	struct dqt_fixture f;
	struct ops_arg a;
	struct ops_res r;
	int i;

	setup(&f, 3);
	a.sfd = f.o->fd;
	a.ofd = f.oracle;
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_append, &a, &r, sizeof(r));
	check_pairs(&r);
	check_same_contents(&f);
	ATF_CHECK_EQ(r.ost.st_size, r.sst.st_size);
	dqt_lock(&f.c);
	ATF_REQUIRE_EQ(3, f.c.nwr);
	for (i = 0; i < 3; i++)
		ATF_CHECK((f.c.wr[i].flags & DQ_WRITE_F_APPEND) != 0);
	dqt_unlock(&f.c);
	dqt_fixture_fini(&f);
}

static void
child_appender(void *arg, void *result)
{
	int fd = *(int *)arg;
	struct dqt_rr *r = result;
	char buf[8];
	int i;

	memset(buf, (int)('0' + getpid() % 10), sizeof(buf));
	r->rv = 0;
	for (i = 0; i < 20; i++) {
		if (write(fd, buf, sizeof(buf)) != (ssize_t)sizeof(buf)) {
			r->rv = -1;
			r->err = errno;
			return;
		}
	}
}

/*
 * Owner decision 2026-11-20 (review 3 re-review): a mutation the
 * controller has received is not given up when a sibling single-threads
 * the process to the user boundary without taking it down (here an
 * execve that fails): restarted, it would be applied twice.  Thread A
 * appends one byte to an object with no deadline; the controller holds
 * the WRITE; thread B execs a path that does not exist.  The controller
 * applies each WRITE it holds to the backing file, as a real one would
 * before answering, then answers.  Exactly one byte must land.
 */
struct bwrite_arg {
	int	fd;
	int	go[2];
	int	catch;			/* SIGUSR1 caught with SA_RESTART */
};

struct bwrite_res {
	struct dqt_rr	 a;		/* A's write */
	struct dqt_rr	 b;		/* B's execve */
	int		 signals;
};

static volatile sig_atomic_t restart_signals;

static void
on_restart_signal(int sig __unused)
{

	restart_signals++;
}

static struct bwrite_res *bwrite_r;

static void *
bwrite_writer(void *arg)
{
	struct bwrite_arg *a = arg;

	DQT_RR(bwrite_r->a, write(a->fd, "A", 1));
	return (NULL);
}

static void
child_bwrite(void *arg, void *result)
{
	struct bwrite_arg *a = arg;
	struct sigaction sa;
	pthread_t thr;
	char ch;

	bwrite_r = result;
	if (a->catch) {
		memset(&sa, 0, sizeof(sa));
		sa.sa_handler = on_restart_signal;
		sa.sa_flags = SA_RESTART;
		(void)sigaction(SIGUSR1, &sa, NULL);
	}
	if (fcntl(a->fd, F_SETFL, O_APPEND) != 0)
		_exit(6);
	if (pthread_create(&thr, NULL, bwrite_writer, a) != 0)
		_exit(3);
	if (read(a->go[0], &ch, 1) != 1)
		_exit(4);
	DQT_RR(bwrite_r->b, execl("/nonexistent/dq_write_test", "x",
	    (char *)NULL));
	(void)pthread_join(thr, NULL);
	bwrite_r->signals = restart_signals;
}

static void
bwrite_setup_ex(struct dqt_fixture *f, unsigned seed, uint32_t pflags,
    bool handler, struct bwrite_arg *a, struct dqt_child *ch)
{
	struct dq_policy pol;

	dqt_fill(data, sizeof(data), seed);
	dqt_policy_write(&pol);
	pol.dp_deadline_ms = 0;		/* no deadline ends the wait */
	pol.dp_flags = pflags;
	dqt_fixture_init(f, data, sizeof(data), backing_path, oracle_path,
	    &pol, DQ_MINT_F_WRITE);
	memset(a, 0, sizeof(*a));
	a->fd = f->o->fd;
	a->catch = handler;
	ATF_REQUIRE_EQ(0, pipe(a->go));
	dqt_hold(&f->c, true);
	dqt_spawn(ch, child_bwrite, a);
	ATF_REQUIRE(dqt_wait_held(&f->c, 1, DQT_WAIT_MS));
	ATF_REQUIRE_EQ(1, write(a->go[1], "g", 1));
}

static void
bwrite_setup(struct dqt_fixture *f, unsigned seed, uint32_t pflags,
    struct bwrite_arg *a, struct dqt_child *ch)
{

	bwrite_setup_ex(f, seed, pflags, (pflags & DQ_PF_INTR) != 0, a, ch);
}

ATF_TC(append_boundary_once);
ATF_TC_HEAD(append_boundary_once, tc)
{
	atf_tc_set_md_var(tc, "descr", "an O_APPEND write the controller "
	    "received is not restarted when a sibling's execve fails: it "
	    "appends exactly once (owner, 2026-11-20)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(append_boundary_once, tc)
{
	struct dqt_fixture f;
	struct dqt_child ch;
	struct dqt_held h[DQT_MAX_HELD];
	struct bwrite_arg a;
	struct bwrite_res r;
	struct stat st;
	off_t end;
	int i, n, status;

	bwrite_setup(&f, 41, 0, &a, &ch);
	/*
	 * A kernel that gives the write up posts an INTERRUPT and then the
	 * restarted WRITE; one that keeps it posts nothing more.  Either
	 * way, wait no longer than the suite's bound for that.
	 */
	(void)dqt_wait_interrupts(&f.c, 1, DQT_WAIT_MS);
	(void)dqt_wait_held(&f.c, 2, DQT_WAIT_MS);
	dqt_hold(&f.c, false);
	dqt_lock(&f.c);
	n = f.c.nheld;
	memcpy(h, f.c.held, (size_t)n * sizeof(h[0]));
	dqt_unlock(&f.c);
	for (i = 0; i < n; i++) {
		if (h[i].op != DQ_OP_WRITE)
			continue;
		/* Applied first, as a controller does, then answered. */
		ATF_REQUIRE_EQ(0, fstat(f.backing, &st));
		end = st.st_size;
		ATF_REQUIRE_EQ(1, pwrite(f.backing, "A", 1, end));
		(void)dq_reply_write(f.c.q, h[i].id, 1, (uint64_t)end);
	}
	status = dqt_wait(&ch, &r, sizeof(r));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "status %#x", status);
	ATF_CHECK_EQ_MSG(1, r.a.rv, "A's write: %s", strerror(r.a.err));
	ATF_CHECK_EQ(-1, r.b.rv);
	ATF_CHECK_EQ(ENOENT, r.b.err);
	ATF_REQUIRE_EQ(0, fstat(f.backing, &st));
	ATF_CHECK_EQ_MSG(DATA_LEN + 1, st.st_size, "%jd bytes appended for "
	    "one write: the received write was restarted",
	    (intmax_t)(st.st_size - DATA_LEN));
	(void)close(a.go[0]);
	(void)close(a.go[1]);
	dqt_fixture_fini(&f);
}

ATF_TC(append_boundary_sigkill);
ATF_TC_HEAD(append_boundary_sigkill, tc)
{
	atf_tc_set_md_var(tc, "descr", "a received write with no deadline "
	    "that waits for its answer while a sibling's execve single-"
	    "threads the process ends at SIGKILL (the dying-process wakeup)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(append_boundary_sigkill, tc)
{
	struct dqt_fixture f;
	struct dqt_child ch;
	struct bwrite_arg a;
	int status;

	bwrite_setup(&f, 42, 0, &a, &ch);
	/* The write keeps waiting, now without catching signals. */
	ATF_REQUIRE_MSG(dqt_wait_wmesg(ch.pid, "dqbndy", DQT_WAIT_MS),
	    "the received write did not wait for its answer at the "
	    "boundary");
	ATF_REQUIRE_EQ(0, kill(ch.pid, SIGKILL));
	/* The case's timeout is the hang detector. */
	ATF_REQUIRE_EQ(ch.pid, waitpid(ch.pid, &status, 0));
	ATF_CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
	(void)close(ch.pipefd);
	ATF_CHECK(dqt_wait_interrupts(&f.c, 1, DQT_WAIT_MS));
	dqt_hold(&f.c, false);
	(void)close(a.go[0]);
	(void)close(a.go[1]);
	dqt_fixture_fini(&f);
}

ATF_TC(append_two_writers);
ATF_TC_HEAD(append_two_writers, tc)
{
	atf_tc_set_md_var(tc, "descr", "two appenders interleaved: every "
	    "record lands whole at the end, none is lost or overwritten");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(append_two_writers, tc)
{
	struct dqt_fixture f;
	struct dqt_child ch[2];
	struct dqt_rr r[2];
	struct stat st;
	unsigned char *buf;
	off_t off;
	int i;

	setup(&f, 4);
	ATF_REQUIRE_EQ(0, fcntl(f.o->fd, F_SETFL, O_APPEND));
	for (i = 0; i < 2; i++)
		dqt_spawn(&ch[i], child_appender, &f.o->fd);
	for (i = 0; i < 2; i++) {
		dqt_collect(&ch[i], &r[i], sizeof(r[i]));
		ATF_CHECK_EQ_MSG(0, r[i].rv, "appender %d: %s", i,
		    strerror(r[i].err));
	}
	ATF_REQUIRE_EQ(0, fstat(f.backing, &st));
	ATF_CHECK_EQ(DATA_LEN + 2 * 20 * 8, st.st_size);
	ATF_REQUIRE_EQ(0, fstat(f.o->fd, &st));
	ATF_CHECK_EQ(DATA_LEN + 2 * 20 * 8, st.st_size);
	/* Every 8-byte record past the original end is one writer's. */
	buf = malloc(2 * 20 * 8);
	ATF_REQUIRE(buf != NULL);
	ATF_REQUIRE_EQ(2 * 20 * 8, pread(f.backing, buf, 2 * 20 * 8, DATA_LEN));
	for (off = 0; off < 2 * 20 * 8; off += 8) {
		for (i = 1; i < 8; i++)
			ATF_CHECK_EQ(buf[off], buf[off + i]);
	}
	free(buf);
	dqt_fixture_fini(&f);
}

static void
child_sync_flags(void *arg, void *result)
{
	struct ops_arg *a = arg;
	struct ops_res *r = result;
	char buf[4];

	memset(buf, 's', sizeof(buf));
	(void)fcntl(a->sfd, F_SETFL, O_FSYNC);
	(void)fcntl(a->ofd, F_SETFL, O_FSYNC);
	BOTH(r, pwrite(_fd, buf, sizeof(buf), 0));
	(void)fcntl(a->sfd, F_SETFL, O_DSYNC);
	(void)fcntl(a->ofd, F_SETFL, O_DSYNC);
	BOTH(r, pwrite(_fd, buf, sizeof(buf), 8));
	(void)fcntl(a->sfd, F_SETFL, O_FSYNC | O_DSYNC);
	(void)fcntl(a->ofd, F_SETFL, O_FSYNC | O_DSYNC);
	BOTH(r, pwrite(_fd, buf, sizeof(buf), 16));
	(void)fcntl(a->sfd, F_SETFL, 0);
	(void)fcntl(a->ofd, F_SETFL, 0);
	BOTH(r, pwrite(_fd, buf, sizeof(buf), 24));
}

ATF_TC(sync_flags);
ATF_TC_HEAD(sync_flags, tc)
{
	atf_tc_set_md_var(tc, "descr", "O_SYNC is DQ_WRITE_F_SYNC, O_DSYNC "
	    "DQ_WRITE_F_DSYNC, both together SYNC alone (a full sync "
	    "dominates, as vn_write computes ioflag), neither 0");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(sync_flags, tc)
{
	struct dqt_fixture f;
	struct ops_arg a;
	struct ops_res r;

	setup(&f, 5);
	a.sfd = f.o->fd;
	a.ofd = f.oracle;
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_sync_flags, &a, &r, sizeof(r));
	check_pairs(&r);
	check_same_contents(&f);
	dqt_lock(&f.c);
	ATF_REQUIRE_EQ(4, f.c.nwr);
	ATF_CHECK_EQ(DQ_WRITE_F_SYNC, f.c.wr[0].flags);
	ATF_CHECK_EQ(DQ_WRITE_F_DSYNC, f.c.wr[1].flags);
	ATF_CHECK_EQ(DQ_WRITE_F_SYNC, f.c.wr[2].flags);
	ATF_CHECK_EQ(0, f.c.wr[3].flags);
	dqt_unlock(&f.c);
	dqt_fixture_fini(&f);
}

struct big_arg {
	int		 fd;
	size_t		 len;
	off_t		 off;
};

static volatile sig_atomic_t got_signal;

static void
on_signal(int sig __unused)
{

	got_signal = 1;
}

static void
child_big_pwrite(void *arg, void *result)
{
	struct big_arg *a = arg;
	struct dqt_rr *r = result;
	struct sigaction sa;
	char *buf;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_signal;	/* no SA_RESTART */
	(void)sigaction(SIGUSR1, &sa, NULL);
	buf = malloc(a->len);
	memset(buf, 'B', a->len);
	r->rv = pwrite(a->fd, buf, a->len, a->off);
	r->err = r->rv == -1 ? errno : 0;
	free(buf);
}

/* Answer the held event i as a write of n bytes at off. */
static void
answer_write(struct dqt_fixture *f, int i, uint64_t n, uint64_t off)
{

	ATF_REQUIRE_MSG(dq_reply_write(f->c.q, dqt_held_id(&f->c, i), n,
	    off) == 0,
	    "dq_reply_write: %s", strerror(errno));
}

ATF_TC(short_write);
ATF_TC_HEAD(short_write, tc)
{
	atf_tc_set_md_var(tc, "descr", "a controller that takes fewer bytes "
	    "ends the call with that count (a short write) and posts no "
	    "further chunk; a reply count above dw_len is EINVAL and the event "
	    "stays in flight");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(short_write, tc)
{
	struct dqt_fixture f;
	struct dqt_child ch;
	struct big_arg a;
	struct dqt_rr r;
	struct stat st;
	u_int max_io;

	ATF_REQUIRE(dqt_sysctl_get_uint("kern.dq.max_io", &max_io));
	setup(&f, 6);
	dqt_hold(&f.c, true);
	a.fd = f.o->fd;
	a.len = (size_t)max_io + 100;
	a.off = 0;
	dqt_spawn(&ch, child_big_pwrite, &a);
	ATF_REQUIRE(dqt_wait_held(&f.c, 1, DQT_WAIT_MS));
	dqt_lock(&f.c);
	ATF_CHECK_EQ(DQ_OP_WRITE, f.c.held[0].op);
	dqt_unlock(&f.c);
	errno = 0;
	ATF_CHECK_EQ(-1, dq_reply_write(f.c.q, dqt_held_id(&f.c, 0),
	    (uint64_t)max_io + 1, 0));
	ATF_CHECK_EQ(EINVAL, errno);
	answer_write(&f, 0, 5, 0);
	dqt_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ(5, r.rv);
	/* A second chunk would have been posted before the fence. */
	dqt_fence(&f.c);
	dqt_lock(&f.c);
	ATF_CHECK_EQ(1, f.c.nheld);	/* no second chunk */
	/* The kernel's size follows the controller's word, not the request. */
	ATF_REQUIRE_EQ(0, fstat(f.o->fd, &st));
	dqt_unlock(&f.c);
	ATF_CHECK_EQ(DATA_LEN, st.st_size);
	dqt_hold(&f.c, false);
	dqt_fixture_fini(&f);
}

/*
 * A write of two max_io chunks; the first is accepted, and while the
 * second waits the requester is signalled (SIGUSR1, caught, no
 * SA_RESTART).  pol: the object's policy (NULL: the default).
 */
static void
mid_chunk_start(struct dqt_fixture *f, const struct dq_policy *pol,
    struct dqt_child *ch, struct big_arg *a, u_int *max_io)
{

	ATF_REQUIRE(dqt_sysctl_get_uint("kern.dq.max_io", max_io));
	dqt_fill(data, sizeof(data), 7);
	dqt_fixture_init(f, data, sizeof(data), backing_path, oracle_path,
	    pol, DQ_MINT_F_WRITE);
	dqt_hold(&f->c, true);
	a->fd = f->o->fd;
	a->len = 2 * (size_t)*max_io;
	a->off = 0;
	dqt_spawn(ch, child_big_pwrite, a);
	ATF_REQUIRE(dqt_wait_held(&f->c, 1, DQT_WAIT_MS));
	answer_write(f, 0, *max_io, 0);
	ATF_REQUIRE(dqt_wait_held(&f->c, 2, DQT_WAIT_MS));
	dqt_lock(&f->c);
	ATF_REQUIRE_EQ(2, f->c.nwr);
	ATF_CHECK_EQ((uint64_t)*max_io, f->c.wr[1].offset);
	ATF_CHECK_EQ(*max_io, f->c.wr[1].len);
	dqt_unlock(&f->c);
	ATF_REQUIRE_EQ(0, kill(ch->pid, SIGUSR1));
}

ATF_TC(eintr_mid_chunk_intr);
ATF_TC_HEAD(eintr_mid_chunk_intr, tc)
{
	atf_tc_set_md_var(tc, "descr", "DQ_PF_INTR: a signal while the second "
	    "max_io chunk waits: INTERRUPT names it and the call returns the "
	    "bytes of the accepted chunk (the short count), not EINTR");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(eintr_mid_chunk_intr, tc)
{
	struct dqt_fixture f;
	struct dqt_child ch;
	struct dq_policy pol;
	struct big_arg a;
	struct dqt_rr r;
	u_int max_io;

	dqt_policy_write(&pol);
	pol.dp_flags = DQ_PF_INTR;
	mid_chunk_start(&f, &pol, &ch, &a, &max_io);
	ATF_CHECK(dqt_wait_interrupts(&f.c, 1, DQT_WAIT_MS));
	dqt_lock(&f.c);
	ATF_CHECK_EQ(f.c.held[1].id, f.c.interrupted[0]);
	dqt_unlock(&f.c);
	dqt_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ_MSG((long)max_io, r.rv, "rv %ld errno %d", r.rv, r.err);
	/* The late reply to the abandoned chunk is ESRCH. */
	errno = 0;
	ATF_CHECK_EQ(-1, dq_reply_write(f.c.q, dqt_held_id(&f.c, 1), max_io,
	    max_io));
	ATF_CHECK_EQ(ESRCH, errno);
	dqt_hold(&f.c, false);
	dqt_fixture_fini(&f);
}

ATF_TC(signal_mid_write_uninterruptible);
ATF_TC_HEAD(signal_mid_write_uninterruptible, tc)
{
	atf_tc_set_md_var(tc, "descr", "the default policy: a signal while the "
	    "second chunk waits does not end the write, which completes when "
	    "the controller answers, as a local file system's (D192)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(signal_mid_write_uninterruptible, tc)
{
	struct dqt_fixture f;
	struct dqt_child ch;
	struct big_arg a;
	struct dqt_rr r;
	u_int max_io;

	mid_chunk_start(&f, NULL, &ch, &a, &max_io);
	/* Nothing is abandoned: the write still waits for its answer. */
	dqt_msleep(300);
	dqt_lock(&f.c);
	ATF_CHECK_EQ(0, f.c.ninterrupted);
	dqt_unlock(&f.c);
	answer_write(&f, 1, max_io, max_io);
	dqt_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ_MSG((long)(2 * max_io), r.rv, "rv %ld errno %d", r.rv,
	    r.err);
	dqt_hold(&f.c, false);
	dqt_fixture_fini(&f);
}

/*
 * DQ_PF_INTR is not exempt from the rule that a mutation the controller
 * received is never restarted by the kernel (owner, 2026-11-23): a signal
 * ends the wait, but the call fails with EINTR whatever SA_RESTART says,
 * as on an NFS intr mount.  A kernel that restarts it posts the WRITE a
 * second time, and a controller that had applied the first appends twice.
 */
struct intr_res {
	struct dqt_rr	 rr;
	int		 signals;
};

static void
child_append_restart(void *arg, void *result)
{
	struct intr_res *r = result;
	struct sigaction sa;
	int *fdp = arg;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_restart_signal;
	sa.sa_flags = SA_RESTART;
	(void)sigaction(SIGUSR1, &sa, NULL);
	DQT_RR(r->rr, write(*fdp, "A", 1));
	r->signals = restart_signals;
}

ATF_TC(intr_delivered_write_no_restart);
ATF_TC_HEAD(intr_delivered_write_no_restart, tc)
{
	atf_tc_set_md_var(tc, "descr", "DQ_PF_INTR: an SA_RESTART signal "
	    "while the controller holds a received O_APPEND write ends the "
	    "call with EINTR; the write is not restarted, so the controller "
	    "sees it exactly once (owner, 2026-11-23)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(intr_delivered_write_no_restart, tc)
{
	struct dqt_fixture f;
	struct dqt_child ch;
	struct dq_policy pol;
	struct intr_res r;
	struct stat st;
	uint64_t first;

	dqt_fill(data, sizeof(data), 43);
	dqt_policy_write(&pol);
	pol.dp_deadline_ms = 0;		/* only the signal ends the wait */
	pol.dp_flags = DQ_PF_INTR;
	dqt_fixture_init(&f, data, sizeof(data), backing_path, oracle_path,
	    &pol, DQ_MINT_F_WRITE);
	ATF_REQUIRE_EQ(0, fcntl(f.o->fd, F_SETFL, O_APPEND));
	dqt_hold(&f.c, true);
	dqt_spawn(&ch, child_append_restart, &f.o->fd);
	ATF_REQUIRE(dqt_wait_held(&f.c, 1, DQT_WAIT_MS));
	dqt_lock(&f.c);
	ATF_REQUIRE_EQ(DQ_OP_WRITE, f.c.held[0].op);
	first = f.c.held[0].id;
	dqt_unlock(&f.c);
	/*
	 * The controller has the write and does not answer it.  Whatever
	 * comes after it is served: a restarted WRITE is appended to the
	 * backing file and answered, so the child returns on either kernel.
	 */
	dqt_hold(&f.c, false);
	ATF_REQUIRE_EQ(0, kill(ch.pid, SIGUSR1));
	memset(&r, 0, sizeof(r));
	dqt_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ_MSG(-1, r.rr.rv, "the received write was restarted: "
	    "write returned %ld", r.rr.rv);
	ATF_CHECK_EQ(EINTR, r.rr.err);
	ATF_CHECK_EQ(1, r.signals);
	/* The controller is told the answer is no longer wanted. */
	ATF_CHECK(dqt_wait_interrupts(&f.c, 1, DQT_WAIT_MS));
	dqt_lock(&f.c);
	ATF_CHECK_EQ(1, f.c.ninterrupted);
	ATF_CHECK_EQ(first, f.c.interrupted[0]);
	dqt_unlock(&f.c);
	errno = 0;
	ATF_CHECK_EQ(-1, dq_reply_write(f.c.q, first, 1, DATA_LEN));
	ATF_CHECK_EQ(ESRCH, errno);
	ATF_CHECK_EQ_MSG(1u, dqt_events(&f.c, DQ_OP_WRITE),
	    "%u WRITE events for one write(2)", dqt_events(&f.c, DQ_OP_WRITE));
	ATF_REQUIRE_EQ(0, fstat(f.backing, &st));
	ATF_CHECK_EQ_MSG(DATA_LEN, st.st_size, "%jd bytes appended by a "
	    "write that failed", (intmax_t)(st.st_size - DATA_LEN));
	dqt_fixture_fini(&f);
}

/*
 * A sibling single-threading the process to the user boundary is not a
 * signal: in DQ_PF_INTR mode too a write the controller received waits
 * for its answer there (D404, D193), and is neither restarted nor failed
 * with an EINTR no signal caused.  An SA_RESTART signal sent while it
 * waits does not end the wait either; its handler runs when the write
 * returns with its answer.
 */
ATF_TC(intr_append_boundary_once);
ATF_TC_HEAD(intr_append_boundary_once, tc)
{
	atf_tc_set_md_var(tc, "descr", "DQ_PF_INTR: an O_APPEND write the "
	    "controller received waits for its answer while a sibling's "
	    "failing execve single-threads the process, also when a caught "
	    "signal arrives during that wait: it returns its answer and "
	    "appends exactly once");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(intr_append_boundary_once, tc)
{
	struct dqt_fixture f;
	struct dqt_child ch;
	struct dqt_held h[DQT_MAX_HELD];
	struct bwrite_arg a;
	struct bwrite_res r;
	struct stat st;
	off_t end;
	int i, n, status;

	bwrite_setup(&f, 44, DQ_PF_INTR, &a, &ch);
	/*
	 * A kernel that gives the write up never sleeps there: it fails
	 * the write, or restarts it and holds the second WRITE.
	 */
	ATF_CHECK_MSG(dqt_wait_wmesg(ch.pid, "dqbndy", DQT_WAIT_MS),
	    "the received write did not wait for its answer at the "
	    "boundary");
	ATF_REQUIRE_EQ(0, kill(ch.pid, SIGUSR1));
	dqt_hold(&f.c, false);
	dqt_lock(&f.c);
	n = f.c.nheld;
	memcpy(h, f.c.held, (size_t)n * sizeof(h[0]));
	dqt_unlock(&f.c);
	for (i = 0; i < n; i++) {
		if (h[i].op != DQ_OP_WRITE)
			continue;
		/* Applied first, as a controller does, then answered. */
		ATF_REQUIRE_EQ(0, fstat(f.backing, &st));
		end = st.st_size;
		ATF_REQUIRE_EQ(1, pwrite(f.backing, "A", 1, end));
		(void)dq_reply_write(f.c.q, h[i].id, 1, (uint64_t)end);
	}
	status = dqt_wait(&ch, &r, sizeof(r));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "status %#x", status);
	ATF_CHECK_EQ_MSG(1, r.a.rv, "A's write: %s", strerror(r.a.err));
	ATF_CHECK_EQ(-1, r.b.rv);
	ATF_CHECK_EQ(ENOENT, r.b.err);
	ATF_CHECK_EQ(1, r.signals);
	ATF_CHECK_EQ(0u, dqt_events(&f.c, DQ_OP_INTERRUPT));
	ATF_CHECK_EQ_MSG(1u, dqt_events(&f.c, DQ_OP_WRITE),
	    "%u WRITE events for one write(2)", dqt_events(&f.c, DQ_OP_WRITE));
	ATF_REQUIRE_EQ(0, fstat(f.backing, &st));
	ATF_CHECK_EQ_MSG(DATA_LEN + 1, st.st_size, "%jd bytes appended for "
	    "one write", (intmax_t)(st.st_size - DATA_LEN));
	(void)close(a.go[0]);
	(void)close(a.go[1]);
	dqt_fixture_fini(&f);
}

/*
 * The control: a write the controller has not read is still withdrawn
 * silently and restarted by an SA_RESTART signal in DQ_PF_INTR mode, and
 * the controller sees it once.  The handler tells the parent it ran, which
 * is after the first event was withdrawn; the controller reads the queue
 * only once the restarted WRITE is queued.
 */
struct pend_arg {
	int	fd;
	int	tell[2];
};

static int pend_tellfd;

static void
on_pend_signal(int sig __unused)
{

	restart_signals++;
	(void)write(pend_tellfd, "s", 1);
}

static void
child_append_pending(void *arg, void *result)
{
	struct pend_arg *a = arg;
	struct intr_res *r = result;
	struct sigaction sa;

	pend_tellfd = a->tell[1];
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_pend_signal;
	sa.sa_flags = SA_RESTART;
	(void)sigaction(SIGUSR1, &sa, NULL);
	DQT_RR(r->rr, write(a->fd, "A", 1));
	r->signals = restart_signals;
}

ATF_TC(intr_pending_write_restarts);
ATF_TC_HEAD(intr_pending_write_restarts, tc)
{
	atf_tc_set_md_var(tc, "descr", "DQ_PF_INTR: an SA_RESTART signal "
	    "while an O_APPEND write is queued and the controller has not "
	    "read it restarts the write; it is withdrawn silently, posted "
	    "again and applied once");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(intr_pending_write_restarts, tc)
{
	struct dqt_fixture f;
	struct dqt_child ch;
	struct dq_policy pol;
	struct dq_stats ds;
	struct pend_arg a;
	struct intr_res r;
	struct stat st;
	char s;

	dqt_fill(data, sizeof(data), 45);
	dqt_policy_write(&pol);
	pol.dp_deadline_ms = 0;		/* only the signal ends the wait */
	pol.dp_flags = DQ_PF_INTR;
	dqt_fixture_init(&f, data, sizeof(data), backing_path, oracle_path,
	    &pol, DQ_MINT_F_WRITE);
	ATF_REQUIRE_EQ(0, fcntl(f.o->fd, F_SETFL, O_APPEND));
	a.fd = f.o->fd;
	ATF_REQUIRE_EQ(0, pipe(a.tell));
	dqt_pause(&f.c);
	dqt_spawn(&ch, child_append_pending, &a);
	ATF_REQUIRE(dqt_wait_stats(&f.c, dqt_pred_current, 1, DQT_WAIT_MS));
	ATF_REQUIRE(dqt_wait_wmesg(ch.pid, DQT_WMESG_REPLY, DQT_WAIT_MS));
	ATF_REQUIRE_EQ(0, kill(ch.pid, SIGUSR1));
	/* The case's timeout is the hang detector. */
	ATF_REQUIRE_EQ(1, read(a.tell[0], &s, 1));
	ATF_REQUIRE(dqt_wait_stats(&f.c, dqt_pred_current, 1, DQT_WAIT_MS));
	dqt_resume(&f.c);
	memset(&r, 0, sizeof(r));
	dqt_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ_MSG(1, r.rr.rv, "the unread write was not restarted: "
	    "%s", strerror(r.rr.err));
	ATF_CHECK_EQ(1, r.signals);
	ATF_CHECK_EQ(1u, dqt_events(&f.c, DQ_OP_WRITE));
	ATF_CHECK_EQ(0u, dqt_events(&f.c, DQ_OP_INTERRUPT));
	dqt_stats(&f.c, &ds);
	ATF_CHECK_EQ(0u, ds.ds_interrupts);
	ATF_REQUIRE_EQ(0, fstat(f.backing, &st));
	ATF_CHECK_EQ(DATA_LEN + 1, st.st_size);
	(void)close(a.tell[0]);
	(void)close(a.tell[1]);
	dqt_fixture_fini(&f);
}

/*
 * The read-copy window (R2-2b): the controller's read(2) of the queue
 * copies the head event out with q_mtx dropped, and the event is marked
 * delivered only after the copy.  An SA_RESTART signal that ends the wait
 * in that window found it still pending: it was withdrawn as unread and
 * the write restarted, while the controller got the copy, so a controller
 * that applied it applied the write twice.  The read is held in the window
 * at debug.dq.read_copy_pause; debug.dq.waits_woken says the waiter has
 * decided before the copy is let go.  The write under copy counts as
 * read: the wait ends with EINTR (DQ_PF_INTR, as
 * intr_delivered_write_no_restart, coordinator 2026-12-24) without
 * waiting for the copy, and once the copy succeeds the read posts one
 * INTERRUPT naming it.
 */
ATF_TC_WITH_CLEANUP(readcopy_withdraw_not_restarted);
ATF_TC_HEAD(readcopy_withdraw_not_restarted, tc)
{
	atf_tc_set_md_var(tc, "descr", "DQ_PF_INTR: an SA_RESTART signal "
	    "while the controller's read copies the write out: the write is "
	    "decided as delivered (EINTR, one INTERRUPT), never given up "
	    "unread and restarted (R2-2b)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(readcopy_withdraw_not_restarted, tc)
{
	struct dqt_fixture f;
	struct dqt_child ch;
	struct dq_policy pol;
	struct intr_res r;
	uint64_t first, woken;
	unsigned nwrites;
	bool interrupted;

	dqt_require_fault_knob(DQT_HOOK_READ_COPY);
	dqt_fill(data, sizeof(data), 47);
	dqt_policy_write(&pol);
	/*
	 * The signal ends the wait long before the suite's bound; the
	 * deadline is there so a regressed kernel fails instead of hanging:
	 * its restarted WRITE, which nothing answers, ends at the deadline
	 * with EIO, and the case reports two WRITE records (review 1 R1-M1).
	 * A stall past the bound before the signal is a false failure only,
	 * as for readcopy_deadline_interrupt.
	 */
	pol.dp_deadline_ms = DQT_WAIT_MS;
	pol.dp_flags = DQ_PF_INTR;
	dqt_fixture_init(&f, data, sizeof(data), backing_path, oracle_path,
	    &pol, DQ_MINT_F_WRITE);
	ATF_REQUIRE_EQ(0, fcntl(f.o->fd, F_SETFL, O_APPEND));
	dqt_hold(&f.c, true);
	dqt_hook_arm(DQT_HOOK_READ_COPY, 1);
	dqt_spawn(&ch, child_append_restart, &f.o->fd);
	/*
	 * The reader parks with the WRITE marked: the waiter is already
	 * asleep, since the post and its sleep are one q_mtx hold.
	 */
	ATF_REQUIRE(dqt_hook_wait(DQT_HOOK_READ_COPY, 1, DQT_WAIT_MS));
	woken = dqt_counter("debug.dq.waits_woken");
	ATF_REQUIRE_EQ(0, kill(ch.pid, SIGUSR1));
	ATF_REQUIRE(dqt_woken_wait(woken + 1, DQT_WAIT_MS));
	dqt_hook_release(DQT_HOOK_READ_COPY);
	interrupted = dqt_wait_interrupts(&f.c, 1, DQT_WAIT_MS);
	memset(&r, 0, sizeof(r));
	dqt_collect(&ch, &r, sizeof(r));
	nwrites = dqt_events(&f.c, DQ_OP_WRITE);
	ATF_CHECK_EQ_MSG(1u, nwrites, "%u WRITE records for one write(2): "
	    "the copied write was given up unread and restarted", nwrites);
	ATF_CHECK_MSG(interrupted, "no INTERRUPT for the copied write");
	ATF_CHECK_EQ_MSG(-1, r.rr.rv, "write returned %ld", r.rr.rv);
	ATF_CHECK_EQ(EINTR, r.rr.err);
	ATF_CHECK_EQ(1, r.signals);
	dqt_lock(&f.c);
	first = f.c.held[0].id;
	if (interrupted)
		ATF_CHECK_EQ(first, f.c.interrupted[0]);
	dqt_unlock(&f.c);
	errno = 0;
	ATF_CHECK_EQ(-1, dq_reply_write(f.c.q, first, 1, DATA_LEN));
	ATF_CHECK_EQ(ESRCH, errno);
	dqt_hold(&f.c, false);
	dqt_fixture_fini(&f);
}
ATF_TC_CLEANUP(readcopy_withdraw_not_restarted, tc)
{

	dqt_hooks_cleanup();
}

/*
 * The same window when the copy fails (the controller's buffer is made
 * inaccessible while its read is parked): the waiter does not wait for
 * the copy; the signal ends the call with EINTR, as for a read mutation
 * (coordinator 2026-12-24), and hands the event to the read, which finds
 * the copy failed and drops it unread: the controller's read returns
 * EFAULT and gets no record of it, and no INTERRUPT follows.  This pins
 * the reader's settlement of a failed copy; it passes without the
 * hand-off too (a silent withdrawal answers the same).
 */
struct rc_reader {
	int		 q;
	void		*buf;
	size_t		 len;
	ssize_t		 n;
	int		 err;
};

static void *
rc_read(void *arg)
{
	struct rc_reader *rd = arg;

	rd->n = read(rd->q, rd->buf, rd->len);
	rd->err = rd->n == -1 ? errno : 0;
	return (NULL);
}

ATF_TC_WITH_CLEANUP(readcopy_failed_copy_eintr);
ATF_TC_HEAD(readcopy_failed_copy_eintr, tc)
{
	atf_tc_set_md_var(tc, "descr", "DQ_PF_INTR: an SA_RESTART signal "
	    "while the controller's read copies the write out, and the copy "
	    "fails: EINTR, the write is dropped unread, no record and no "
	    "INTERRUPT reach the controller (R2-2b)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(readcopy_failed_copy_eintr, tc)
{
	struct dqt_ctl c;
	struct dqt_child ch;
	struct dq_ident_file ident;
	struct dq_policy pol;
	struct dqt_object *o;
	struct rc_reader rd;
	struct intr_res r;
	struct dq_stats ds;
	struct statfs sfs;
	struct stat st;
	pthread_t thr;
	uint64_t woken;
	char buf[4096];
	long pagesz;
	int oracle, flags;

	dqt_require_fault_knob(DQT_HOOK_READ_COPY);
	dqt_fill(data, sizeof(data), 48);
	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	dqt_ident_of(oracle, oracle_path, &ident, &st, &sfs);
	dqt_init_manual(&c);
	dqt_policy_write(&pol);
	/* As readcopy_withdraw_not_restarted: fail, never hang (R1-M1). */
	pol.dp_deadline_ms = DQT_WAIT_MS;
	pol.dp_flags = DQ_PF_INTR;
	o = dqt_mint_ident_flags(&c, &ident, &pol, DQ_MINT_F_WRITE, data,
	    sizeof(data));
	pagesz = sysconf(_SC_PAGESIZE);
	ATF_REQUIRE(pagesz > 0);
	memset(&rd, 0, sizeof(rd));
	rd.q = c.q;
	rd.len = (size_t)pagesz;
	rd.buf = mmap(NULL, rd.len, PROT_READ | PROT_WRITE, MAP_ANON, -1, 0);
	ATF_REQUIRE(rd.buf != MAP_FAILED);
	dqt_hook_arm(DQT_HOOK_READ_COPY, 1);
	dqt_spawn(&ch, child_append_restart, &o->fd);
	ATF_REQUIRE_EQ(0, pthread_create(&thr, NULL, rc_read, &rd));
	ATF_REQUIRE(dqt_hook_wait(DQT_HOOK_READ_COPY, 1, DQT_WAIT_MS));
	woken = dqt_counter("debug.dq.waits_woken");
	ATF_REQUIRE_EQ(0, kill(ch.pid, SIGUSR1));
	ATF_REQUIRE(dqt_woken_wait(woken + 1, DQT_WAIT_MS));
	/*
	 * The parked read has not copied yet: its buffer becomes
	 * inaccessible now, the range kept reserved so nothing else can
	 * be mapped there before the copy runs.
	 */
	ATF_REQUIRE_EQ(0, mprotect(rd.buf, rd.len, PROT_NONE));
	dqt_hook_release(DQT_HOOK_READ_COPY);
	ATF_REQUIRE_EQ(0, pthread_join(thr, NULL));
	ATF_CHECK_EQ_MSG(-1, rd.n, "the copy into an inaccessible buffer "
	    "read %zd", rd.n);
	ATF_CHECK_EQ(EFAULT, rd.err);
	memset(&r, 0, sizeof(r));
	dqt_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ_MSG(-1, r.rr.rv, "write returned %ld", r.rr.rv);
	ATF_CHECK_EQ(EINTR, r.rr.err);
	ATF_CHECK_EQ(1, r.signals);
	/* The failed copy left it unread: nothing more, no INTERRUPT. */
	flags = fcntl(c.q, F_GETFL);
	ATF_REQUIRE(flags != -1);
	ATF_REQUIRE_EQ(0, fcntl(c.q, F_SETFL, flags | O_NONBLOCK));
	errno = 0;
	ATF_CHECK_EQ(-1, read(c.q, buf, sizeof(buf)));
	ATF_CHECK_EQ(EAGAIN, errno);
	dqt_stats(&c, &ds);
	ATF_CHECK_EQ(0u, ds.ds_interrupts);
	ATF_CHECK_EQ(0, ds.ds_queue_current);
	dqt_fini(&c);
	(void)close(oracle);
}
ATF_TC_CLEANUP(readcopy_failed_copy_eintr, tc)
{

	dqt_hooks_cleanup();
}

/*
 * The other ends of a wait whose event is under copy (R2-2b, review 1
 * M1), each with the read parked at debug.dq.read_copy_pause and
 * debug.dq.waits_woken telling the test the waiter has decided before the
 * copy is let go.  The default policy (no DQ_PF_INTR): signals do not end
 * the wait.  A wait given up during the copy returns at once, and the read
 * settles the event when its copy succeeds: the controller gets the record
 * and then one INTERRUPT naming it, as for a delivered event.  Without the
 * hand-off the event was withdrawn as unread: no INTERRUPT for a record
 * the controller read.
 */
static void
rc_start(struct dqt_fixture *f, unsigned seed, int deadline_ms,
    struct dqt_child *ch, uint64_t *wokenp)
{
	struct dq_policy pol;

	dqt_require_fault_knob(DQT_HOOK_READ_COPY);
	dqt_fill(data, sizeof(data), seed);
	dqt_policy_write(&pol);
	pol.dp_deadline_ms = deadline_ms;
	dqt_fixture_init(f, data, sizeof(data), backing_path, oracle_path,
	    &pol, DQ_MINT_F_WRITE);
	dqt_hold(&f->c, true);
	dqt_hook_arm(DQT_HOOK_READ_COPY, 1);
	*wokenp = dqt_counter("debug.dq.waits_woken");
	dqt_spawn(ch, child_append_restart, &f->o->fd);
	ATF_REQUIRE(dqt_hook_wait(DQT_HOOK_READ_COPY, 1, DQT_WAIT_MS));
}

/* After the release: the WRITE record, then one INTERRUPT naming it. */
static void
rc_check_settled(struct dqt_fixture *f)
{
	unsigned nwrites;

	ATF_REQUIRE(dqt_wait_held(&f->c, 1, DQT_WAIT_MS));
	ATF_CHECK_MSG(dqt_wait_interrupts(&f->c, 1, DQT_WAIT_MS),
	    "no INTERRUPT for the WRITE the controller read");
	nwrites = dqt_events(&f->c, DQ_OP_WRITE);
	ATF_CHECK_EQ_MSG(1u, nwrites, "%u WRITE records for one write(2)",
	    nwrites);
	dqt_lock(&f->c);
	if (f->c.ninterrupted > 0)
		ATF_CHECK_EQ(f->c.held[0].id, f->c.interrupted[0]);
	dqt_unlock(&f->c);
}

/*
 * The deadline: the object's deadline is the suite's named bound
 * (DQT_WAIT_MS), and it starts at the post, so the read must mark and park
 * the event before it fires.  That is expected, not guaranteed: a stall
 * of more than the bound between the post and the park lets the waiter
 * withdraw an unmarked event, the read never parks, and dqt_hook_wait
 * fails.  The failure is only ever a false one (a deadline before the mark
 * cannot produce the INTERRUPT the case requires), and a run under
 * build-level host load is rerun alone at low load before it counts
 * (process.md, 2026-12-23).  If it flakes, the deterministic form is a
 * test-kernel knob that expires the next answer wait on demand (review 1).
 * Parked in time, the waiter is woken by the deadline during the copy.
 */
ATF_TC_WITH_CLEANUP(readcopy_deadline_interrupt);
ATF_TC_HEAD(readcopy_deadline_interrupt, tc)
{
	atf_tc_set_md_var(tc, "descr", "a write whose deadline passes while "
	    "the controller's read copies it out: EIO at once, then the read "
	    "posts one INTERRUPT for the record it copied (R2-2b)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(readcopy_deadline_interrupt, tc)
{
	struct dqt_fixture f;
	struct dqt_child ch;
	struct intr_res r;
	struct dq_stats ds;
	uint64_t woken;

	rc_start(&f, 51, DQT_WAIT_MS, &ch, &woken);
	ATF_REQUIRE_MSG(dqt_woken_wait(woken + 1, 2 * DQT_WAIT_MS),
	    "the deadline did not end the wait");
	memset(&r, 0, sizeof(r));
	/* The waiter returned without the copy: the read is still parked. */
	dqt_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ_MSG(-1, r.rr.rv, "write returned %ld", r.rr.rv);
	ATF_CHECK_EQ(EIO, r.rr.err);
	dqt_hook_release(DQT_HOOK_READ_COPY);
	rc_check_settled(&f);
	dqt_stats(&f.c, &ds);
	ATF_CHECK_EQ(1u, ds.ds_deadline_misses);
	ATF_CHECK_EQ(1u, ds.ds_interrupts);
	dqt_hold(&f.c, false);
	dqt_fixture_fini(&f);
}
ATF_TC_CLEANUP(readcopy_deadline_interrupt, tc)
{

	dqt_hooks_cleanup();
}

/* SIGKILL: the dying process gives the event up during the copy. */
ATF_TC_WITH_CLEANUP(readcopy_sigkill_interrupt);
ATF_TC_HEAD(readcopy_sigkill_interrupt, tc)
{
	atf_tc_set_md_var(tc, "descr", "a writer killed while the "
	    "controller's read copies its write out dies at once; the read "
	    "posts one INTERRUPT for the record it copied (R2-2b)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(readcopy_sigkill_interrupt, tc)
{
	struct dqt_fixture f;
	struct dqt_child ch;
	uint64_t woken;
	int status;

	rc_start(&f, 52, 0, &ch, &woken);
	ATF_REQUIRE_EQ(0, kill(ch.pid, SIGKILL));
	ATF_REQUIRE(dqt_woken_wait(woken + 1, DQT_WAIT_MS));
	/* Dead before the copy ends: the read is still parked. */
	ATF_REQUIRE_EQ(ch.pid, waitpid(ch.pid, &status, 0));
	ATF_CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
	(void)close(ch.pipefd);
	dqt_hook_release(DQT_HOOK_READ_COPY);
	rc_check_settled(&f);
	dqt_hold(&f.c, false);
	dqt_fixture_fini(&f);
}
ATF_TC_CLEANUP(readcopy_sigkill_interrupt, tc)
{

	dqt_hooks_cleanup();
}

/*
 * The default-mode boundary (the issue's first trigger): thread A's
 * O_APPEND write is under copy when thread B's failing execve
 * single-threads the process.  The write counts as read, so it waits on
 * through the boundary for its answer, which the controller (now
 * serving: it appends each WRITE it reads, then answers) gives once.
 * Given up and restarted instead, the copied WRITE and the restarted one
 * would both be appended.
 */
ATF_TC_WITH_CLEANUP(readcopy_boundary_once);
ATF_TC_HEAD(readcopy_boundary_once, tc)
{
	atf_tc_set_md_var(tc, "descr", "an O_APPEND write under the "
	    "controller's copy when a sibling's execve fails waits on "
	    "through the boundary and appends once (R2-2b)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(readcopy_boundary_once, tc)
{
	struct dqt_fixture f;
	struct dqt_child ch;
	struct bwrite_arg a;
	struct bwrite_res r;
	struct dq_policy pol;
	struct stat st;
	uint64_t woken;
	unsigned nwrites;
	int status;

	dqt_require_fault_knob(DQT_HOOK_READ_COPY);
	dqt_fill(data, sizeof(data), 53);
	dqt_policy_write(&pol);
	pol.dp_deadline_ms = 0;
	dqt_fixture_init(&f, data, sizeof(data), backing_path, oracle_path,
	    &pol, DQ_MINT_F_WRITE);
	memset(&a, 0, sizeof(a));
	a.fd = f.o->fd;
	ATF_REQUIRE_EQ(0, pipe(a.go));
	dqt_hook_arm(DQT_HOOK_READ_COPY, 1);
	woken = dqt_counter("debug.dq.waits_woken");
	dqt_spawn(&ch, child_bwrite, &a);
	ATF_REQUIRE(dqt_hook_wait(DQT_HOOK_READ_COPY, 1, DQT_WAIT_MS));
	ATF_REQUIRE_EQ(1, write(a.go[1], "g", 1));
	ATF_REQUIRE(dqt_woken_wait(woken + 1, DQT_WAIT_MS));
	dqt_hook_release(DQT_HOOK_READ_COPY);
	status = dqt_wait(&ch, &r, sizeof(r));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "status %#x", status);
	ATF_CHECK_EQ_MSG(1, r.a.rv, "A's write: %s", strerror(r.a.err));
	ATF_CHECK_EQ(ENOENT, r.b.err);
	nwrites = dqt_events(&f.c, DQ_OP_WRITE);
	ATF_CHECK_EQ_MSG(1u, nwrites, "%u WRITE records for one write(2): "
	    "the copied write was given up at the boundary", nwrites);
	ATF_REQUIRE_EQ(0, fstat(f.backing, &st));
	ATF_CHECK_EQ_MSG(DATA_LEN + 1, st.st_size, "%jd bytes appended for "
	    "one write", (intmax_t)(st.st_size - DATA_LEN));
	(void)close(a.go[0]);
	(void)close(a.go[1]);
	dqt_fixture_fini(&f);
}
ATF_TC_CLEANUP(readcopy_boundary_once, tc)
{

	dqt_hooks_cleanup();
}

/*
 * The fault path (DQ_WAIT_FAULT): a page-in READ under copy when its
 * process is killed.  The child maps the file first, then the read is
 * armed, so the parked record is the page-in's.
 */
struct rcf_arg {
	int	fd;
	int	mapped[2];
	int	go[2];
};

static void
child_fault(void *argp, void *result __unused)
{
	struct rcf_arg *a = argp;
	volatile const char *p;
	char c;

	p = mmap(NULL, 4096, PROT_READ, MAP_SHARED, a->fd, 0);
	if (p == MAP_FAILED)
		_exit(5);
	(void)write(a->mapped[1], "m", 1);
	if (read(a->go[0], &c, 1) != 1)
		_exit(6);
	c = p[0];			/* the page-in */
	_exit(c == 0 ? 7 : 8);
}

ATF_TC_WITH_CLEANUP(readcopy_fault_sigkill_interrupt);
ATF_TC_HEAD(readcopy_fault_sigkill_interrupt, tc)
{
	atf_tc_set_md_var(tc, "descr", "a process killed while the "
	    "controller's read copies its page-in out dies at once; the "
	    "read posts one INTERRUPT for the READ it copied (R2-2b)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(readcopy_fault_sigkill_interrupt, tc)
{
	struct dqt_fixture f;
	struct dqt_child ch;
	struct rcf_arg a;
	uint64_t woken;
	int status;
	char c;

	dqt_require_fault_knob(DQT_HOOK_READ_COPY);
	dqt_fill(data, sizeof(data), 54);
	dqt_fixture_init(&f, data, sizeof(data), backing_path, oracle_path,
	    NULL, 0);
	dqt_hold(&f.c, true);
	memset(&a, 0, sizeof(a));
	a.fd = f.o->fd;
	ATF_REQUIRE(pipe(a.mapped) == 0 && pipe(a.go) == 0);
	dqt_spawn(&ch, child_fault, &a);
	ATF_REQUIRE_EQ(1, read(a.mapped[0], &c, 1));
	dqt_hook_arm(DQT_HOOK_READ_COPY, 1);
	woken = dqt_counter("debug.dq.waits_woken");
	ATF_REQUIRE_EQ(1, write(a.go[1], "g", 1));
	ATF_REQUIRE(dqt_hook_wait(DQT_HOOK_READ_COPY, 1, DQT_WAIT_MS));
	ATF_REQUIRE_EQ(0, kill(ch.pid, SIGKILL));
	ATF_REQUIRE(dqt_woken_wait(woken + 1, DQT_WAIT_MS));
	ATF_REQUIRE_EQ(ch.pid, waitpid(ch.pid, &status, 0));
	ATF_CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
	(void)close(ch.pipefd);
	dqt_hook_release(DQT_HOOK_READ_COPY);
	ATF_REQUIRE(dqt_wait_held(&f.c, 1, DQT_WAIT_MS));
	ATF_CHECK_MSG(dqt_wait_interrupts(&f.c, 1, DQT_WAIT_MS),
	    "no INTERRUPT for the page-in the controller read");
	dqt_lock(&f.c);
	ATF_CHECK_EQ(DQ_OP_READ, f.c.held[0].op);
	if (f.c.ninterrupted > 0)
		ATF_CHECK_EQ(f.c.held[0].id, f.c.interrupted[0]);
	dqt_unlock(&f.c);
	dqt_hold(&f.c, false);
	(void)close(a.mapped[0]);
	(void)close(a.mapped[1]);
	(void)close(a.go[0]);
	(void)close(a.go[1]);
	dqt_fixture_fini(&f);
}
ATF_TC_CLEANUP(readcopy_fault_sigkill_interrupt, tc)
{

	dqt_hooks_cleanup();
}

ATF_TC(short_count_default);
ATF_TC_HEAD(short_count_default, tc)
{
	atf_tc_set_md_var(tc, "descr", "a controller errno on the second chunk "
	    "after the first was accepted: the write returns the accepted "
	    "bytes (D194, ZFS's rule; the errno was returned and the count "
	    "lost)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(short_count_default, tc)
{
	struct dqt_fixture f;
	struct dqt_child ch;
	struct big_arg a;
	struct dqt_rr r;
	struct stat st;
	u_int max_io;

	ATF_REQUIRE(dqt_sysctl_get_uint("kern.dq.max_io", &max_io));
	setup(&f, 8);
	dqt_hold(&f.c, true);
	a.fd = f.o->fd;
	a.len = 2 * (size_t)max_io;
	a.off = 0;
	dqt_spawn(&ch, child_big_pwrite, &a);
	ATF_REQUIRE(dqt_wait_held(&f.c, 1, DQT_WAIT_MS));
	answer_write(&f, 0, max_io, 0);
	ATF_REQUIRE(dqt_wait_held(&f.c, 2, DQT_WAIT_MS));
	ATF_REQUIRE_EQ(0, dq_reply(f.c.q, dqt_held_id(&f.c, 1), ENOSPC, NULL,
	    0));
	dqt_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ_MSG((long)max_io, r.rv, "rv %ld errno %d", r.rv, r.err);
	ATF_REQUIRE_EQ(0, fstat(f.o->fd, &st));
	ATF_CHECK(st.st_size >= (off_t)max_io);
	dqt_hold(&f.c, false);
	dqt_fixture_fini(&f);
}

static volatile sig_atomic_t got_xfsz;

static void
on_xfsz(int sig __unused)
{

	got_xfsz++;
}

struct fsize_res {
	struct ops_res	 ops;
	int		 xfsz;
};

static void
child_fsize(void *arg, void *result)
{
	struct ops_arg *a = arg;
	struct fsize_res *fr = result;
	struct ops_res *r = &fr->ops;
	struct rlimit rl;
	struct sigaction sa;
	char buf[100];

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_xfsz;
	(void)sigaction(SIGXFSZ, &sa, NULL);
	rl.rlim_cur = rl.rlim_max = DATA_LEN + 50;
	(void)setrlimit(RLIMIT_FSIZE, &rl);
	memset(buf, 'f', sizeof(buf));
	/* Clamped at the limit: 50 of 100. */
	BOTH(r, pwrite(_fd, buf, sizeof(buf), DATA_LEN));
	/* At the limit: EFBIG with SIGXFSZ. */
	BOTH(r, pwrite(_fd, buf, sizeof(buf), DATA_LEN + 50));
	/* Below it, whole. */
	BOTH(r, pwrite(_fd, buf, sizeof(buf), 0));
	fr->xfsz = got_xfsz;
}

ATF_TC(rlimit_fsize);
ATF_TC_HEAD(rlimit_fsize, tc)
{
	atf_tc_set_md_var(tc, "descr", "RLIMIT_FSIZE clamps a write that "
	    "crosses it and refuses one at it with EFBIG and SIGXFSZ, as on "
	    "the real file; the clamped tail is not posted");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(rlimit_fsize, tc)
{
	struct dqt_fixture f;
	struct ops_arg a;
	struct fsize_res r;

	setup(&f, 8);
	a.sfd = f.o->fd;
	a.ofd = f.oracle;
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_fsize, &a, &r, sizeof(r));
	check_pairs(&r.ops);
	ATF_CHECK_EQ(50, r.ops.p[0].s.rv);
	ATF_CHECK_EQ(EFBIG, r.ops.p[1].s.err);
	/* One SIGXFSZ per file. */
	ATF_CHECK_EQ(2, r.xfsz);
	check_same_contents(&f);
	dqt_lock(&f.c);
	ATF_REQUIRE_EQ(2, f.c.nwr);
	ATF_CHECK_EQ(50, f.c.wr[0].len);
	dqt_unlock(&f.c);
	dqt_fixture_fini(&f);
}

struct note_res {
	int		 nev;
	u_int		 fflags[4];
	struct dqt_rr	 w1, w2;
};

static void
child_write_notes(void *arg, void *result)
{
	int fd = *(int *)arg;
	struct note_res *r = result;
	struct kevent kev, out[4];
	struct timespec ts = { 1, 0 };
	char buf[10];
	int kq, n, i;

	memset(buf, 'n', sizeof(buf));
	kq = kqueue();
	EV_SET(&kev, fd, EVFILT_VNODE, EV_ADD | EV_CLEAR,
	    NOTE_WRITE | NOTE_EXTEND, 0, NULL);
	(void)kevent(kq, &kev, 1, NULL, 0, NULL);
	r->w1.rv = pwrite(fd, buf, sizeof(buf), 0);	/* inside: WRITE */
	n = kevent(kq, NULL, 0, out, 4, &ts);
	for (i = 0; i < n && r->nev < 4; i++)
		r->fflags[r->nev++] = out[i].fflags;
	r->w2.rv = pwrite(fd, buf, sizeof(buf), DATA_LEN);	/* EXTEND */
	n = kevent(kq, NULL, 0, out, 4, &ts);
	for (i = 0; i < n && r->nev < 4; i++)
		r->fflags[r->nev++] = out[i].fflags;
	(void)close(kq);
}

ATF_TC(notes_and_size);
ATF_TC_HEAD(notes_and_size, tc)
{
	atf_tc_set_md_var(tc, "descr", "a write raises NOTE_WRITE, and "
	    "NOTE_EXTEND when it ends past di_size, which then follows; a "
	    "read-only object refuses write with EBADF before any event");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(notes_and_size, tc)
{
	struct dqt_fixture f;
	struct note_res r;
	struct stat st;
	char buf[4];

	setup(&f, 9);
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_write_notes, &f.o->fd, &r, sizeof(r));
	ATF_CHECK_EQ(10, r.w1.rv);
	ATF_CHECK_EQ(10, r.w2.rv);
	ATF_REQUIRE_EQ(2, r.nev);
	ATF_CHECK_EQ(NOTE_WRITE, r.fflags[0]);
	ATF_CHECK_EQ(NOTE_WRITE | NOTE_EXTEND, r.fflags[1]);
	ATF_REQUIRE_EQ(0, fstat(f.o->fd, &st));
	ATF_CHECK_EQ(DATA_LEN + 10, st.st_size);
	dqt_fixture_fini(&f);

	/* Read-only: the generic layer's EBADF, in the controller, no event. */
	setup_flags(&f, 10, 0);
	memset(buf, 'x', sizeof(buf));
	errno = 0;
	ATF_CHECK_EQ(-1, write(f.o->fd, buf, sizeof(buf)));
	ATF_CHECK_EQ(EBADF, errno);
	dqt_lock(&f.c);
	ATF_CHECK_EQ(0, f.c.records);
	dqt_unlock(&f.c);
	dqt_fixture_fini(&f);
}

ATF_TC(controller_errnos);
ATF_TC_HEAD(controller_errnos, tc)
{
	atf_tc_set_md_var(tc, "descr", "an allowed errno (ENOSPC) reaches the "
	    "writer as itself; one outside WRITE's allow-list (EPIPE) arrives "
	    "as EIO, no SIGPIPE, and counts in ds2_bad_replies");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(controller_errnos, tc)
{
	struct dqt_fixture f;
	struct dqt_child ch;
	struct big_arg a;
	struct dqt_rr r;
	struct dq_stats2 st;

	setup(&f, 11);
	dqt_hold(&f.c, true);
	a.fd = f.o->fd;
	a.len = 10;
	a.off = 0;
	dqt_spawn(&ch, child_big_pwrite, &a);
	ATF_REQUIRE(dqt_wait_held(&f.c, 1, DQT_WAIT_MS));
	ATF_REQUIRE_EQ(0, dq_reply(f.c.q, dqt_held_id(&f.c, 0), ENOSPC, NULL,
	    0));
	dqt_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ(ENOSPC, r.err);
	dqt_spawn(&ch, child_big_pwrite, &a);
	ATF_REQUIRE(dqt_wait_held(&f.c, 2, DQT_WAIT_MS));
	/* An errno with a body is EINVAL; the event stays in flight. */
	{
		struct dq_write_reply wr = { 0, 0 };

		errno = 0;
		ATF_CHECK_EQ(-1, dq_reply(f.c.q, dqt_held_id(&f.c, 1), ENOSPC,
		    &wr,
		    sizeof(wr)));
		ATF_CHECK_EQ(EINVAL, errno);
		/* So is a reply body of the wrong size. */
		errno = 0;
		ATF_CHECK_EQ(-1, dq_reply(f.c.q, dqt_held_id(&f.c, 1), 0, &wr,
		    8));
		ATF_CHECK_EQ(EINVAL, errno);
	}
	ATF_REQUIRE_EQ(0, dq_reply(f.c.q, dqt_held_id(&f.c, 1), EPIPE, NULL,
	    0));
	dqt_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ(-1, r.rv);
	ATF_CHECK_EQ(EIO, r.err);
	dqt_stats2(&f.c, &st);
	ATF_CHECK_EQ(1, st.ds2_bad_replies);
	ATF_CHECK(!dq_reply_errno_allowed(DQ_OP_WRITE, EPIPE));
	ATF_CHECK(dq_reply_errno_allowed(DQ_OP_WRITE, ENOSPC));
	dqt_hold(&f.c, false);
	dqt_fixture_fini(&f);
}

static long
elapsed_ms(const struct timespec *t0)
{
	struct timespec t1;

	(void)clock_gettime(CLOCK_MONOTONIC, &t1);
	return ((t1.tv_sec - t0->tv_sec) * 1000 +
	    (t1.tv_nsec - t0->tv_nsec) / 1000000);
}

ATF_TC(edeadlk_while_held);
ATF_TC_HEAD(edeadlk_while_held, tc)
{
	atf_tc_set_md_var(tc, "descr", "K-B1: while a requester's write is "
	    "held by the controller (its range lock taken), the controller's "
	    "own write, read and ftruncate of the object are EDEADLK at once, "
	    "checked before any lock, not a wait on the requester's range");
	atf_tc_set_md_var(tc, "require.user", "root");
	/* An old kernel waits on the range lock forever: bound it. */
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(edeadlk_while_held, tc)
{
	struct dqt_fixture f;
	struct dqt_child ch;
	struct big_arg a;
	struct dqt_rr r;
	struct timespec t0;
	char buf[8];

	setup(&f, 12);
	dqt_hold(&f.c, true);
	a.fd = f.o->fd;
	a.len = 10;
	a.off = 0;
	/* An implicit-offset write would take the whole file; pwrite [0,10). */
	dqt_spawn(&ch, child_big_pwrite, &a);
	ATF_REQUIRE(dqt_wait_held(&f.c, 1, DQT_WAIT_MS));

	memset(buf, 'c', sizeof(buf));
	(void)clock_gettime(CLOCK_MONOTONIC, &t0);
	errno = 0;
	ATF_CHECK_EQ(-1, pwrite(f.o->fd, buf, sizeof(buf), 0));
	ATF_CHECK_EQ(EDEADLK, errno);
	errno = 0;
	ATF_CHECK_EQ(-1, pread(f.o->fd, buf, sizeof(buf), 0));
	ATF_CHECK_EQ(EDEADLK, errno);
	errno = 0;
	ATF_CHECK_EQ(-1, write(f.o->fd, buf, sizeof(buf)));
	ATF_CHECK_EQ(EDEADLK, errno);
	errno = 0;
	ATF_CHECK_EQ(-1, ftruncate(f.o->fd, 1));
	ATF_CHECK_EQ(EDEADLK, errno);
	ATF_CHECK_MSG(elapsed_ms(&t0) < 2000, "took %ld ms", elapsed_ms(&t0));
	/* Nothing the controller tried reached its own queue. */
	dqt_lock(&f.c);
	ATF_CHECK_EQ(1, f.c.nwr);
	dqt_unlock(&f.c);

	answer_write(&f, 0, 10, 0);
	dqt_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ(10, r.rv);
	dqt_hold(&f.c, false);
	dqt_fixture_fini(&f);
}

ATF_TC(reply_offset_and_zero);
ATF_TC_HEAD(reply_offset_and_zero, tc)
{
	atf_tc_set_md_var(tc, "descr", "K-N1: a reply to a positioned write "
	    "naming another offset is EINVAL to the controller and the event "
	    "stays in flight; K-N2: written 0 with errno 0 for a non-empty "
	    "chunk reaches the writer as EIO");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(reply_offset_and_zero, tc)
{
	struct dqt_fixture f;
	struct dqt_child ch;
	struct big_arg a;
	struct dqt_rr r;

	setup(&f, 13);
	dqt_hold(&f.c, true);
	a.fd = f.o->fd;
	a.len = 10;
	a.off = 100;
	dqt_spawn(&ch, child_big_pwrite, &a);
	ATF_REQUIRE(dqt_wait_held(&f.c, 1, DQT_WAIT_MS));
	dqt_lock(&f.c);
	ATF_REQUIRE_EQ(1, f.c.nwr);
	ATF_CHECK_EQ(0, f.c.wr[0].flags & DQ_WRITE_F_APPEND);
	dqt_unlock(&f.c);
	errno = 0;
	ATF_CHECK_EQ(-1, dq_reply_write(f.c.q, dqt_held_id(&f.c, 0), 10, 101));
	ATF_CHECK_EQ(EINVAL, errno);
	/* Still in flight: the correct offset with nothing written. */
	ATF_CHECK_EQ(0, dq_reply_write(f.c.q, dqt_held_id(&f.c, 0), 0, 100));
	dqt_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ(-1, r.rv);
	ATF_CHECK_EQ(EIO, r.err);
	dqt_hold(&f.c, false);
	dqt_fixture_fini(&f);
}

/*
 * T-A02: the attributes fstat(2) shows after a served write, against what
 * stat(2) of the backing file shows.  The requester stats, writes 16
 * bytes and stats again.
 */
struct times_res {
	struct dqt_rr	 w;
	struct stat	 before, after;
};

static void
child_write_times(void *arg, void *result)
{
	struct times_res *r = result;
	int fd = *(int *)arg;
	char buf[16];

	memset(buf, 'm', sizeof(buf));
	(void)fstat(fd, &r->before);
	/* A clock tick past the open-time times. */
	dqt_msleep(20);
	DQT_RR(r->w, pwrite(fd, buf, sizeof(buf), DATA_LEN - 8));
	(void)fstat(fd, &r->after);
}

/*
 * Bad-fix audit (327e7e3f415, the size): another party truncates the backing
 * file; a served write inside the new size then carries a post-operation
 * block with the backing file's size.  The served file must show what the
 * real file shows: the smaller size through fstat(2) and lseek(SEEK_END),
 * and a mapping's page past the new end raises SIGBUS.
 */
struct trunc_res {
	struct dqt_rr	 w;
	struct stat	 st;
	off_t		 end;
	int		 bus;		/* 1: touching page 1 raised SIGBUS */
};

static sigjmp_buf trunc_jb;

static void
trunc_bus(int sig __unused)
{

	siglongjmp(trunc_jb, 1);
}

static void
trunc_probe(int fd, struct trunc_res *r)
{
	volatile char *p;
	char buf[16];

	memset(buf, 't', sizeof(buf));
	DQT_RR(r->w, pwrite(fd, buf, sizeof(buf), 0));
	(void)fstat(fd, &r->st);
	r->end = lseek(fd, 0, SEEK_END);
	p = mmap(NULL, DATA_LEN, PROT_READ, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED) {
		r->bus = -1;
		return;
	}
	signal(SIGBUS, trunc_bus);
	signal(SIGSEGV, trunc_bus);
	if (sigsetjmp(trunc_jb, 1) == 0) {
		(void)p[PAGE_SIZE];
		r->bus = 0;
	} else
		r->bus = 1;
	(void)munmap(__DEVOLATILE(char *, p), DATA_LEN);
}

static void
child_trunc_probe(void *arg, void *result)
{

	trunc_probe(*(int *)arg, result);
}

ATF_TC(postop_size_after_external_truncate);
ATF_TC_HEAD(postop_size_after_external_truncate, tc)
{
	atf_tc_set_md_var(tc, "descr", "a backing file truncated by another "
	    "party: a served write's post-operation size shows the smaller "
	    "size, as the real file does (bad-fix audit)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(postop_size_after_external_truncate, tc)
{
	struct dqt_fixture f;
	struct trunc_res s, o;
	struct stat bs;
	int fd;

	setup(&f, 63);
	ATF_REQUIRE_EQ(0, ftruncate(f.backing, 100));
	ATF_REQUIRE_EQ(0, ftruncate(f.oracle, 100));
	memset(&s, 0, sizeof(s));
	memset(&o, 0, sizeof(o));
	fd = f.o->fd;
	dqt_run_child(child_trunc_probe, &fd, &s, sizeof(s));
	fd = f.oracle;
	dqt_run_child(child_trunc_probe, &fd, &o, sizeof(o));
	ATF_REQUIRE_EQ(0, fstat(f.backing, &bs));
	printf("backing %jd; served st_size %jd end %jd bus %d; oracle "
	    "st_size %jd end %jd bus %d\n", (intmax_t)bs.st_size,
	    (intmax_t)s.st.st_size, (intmax_t)s.end, s.bus,
	    (intmax_t)o.st.st_size, (intmax_t)o.end, o.bus);
	ATF_REQUIRE_EQ(16, s.w.rv);
	ATF_CHECK_EQ(100, bs.st_size);
	ATF_CHECK_EQ(o.st.st_size, s.st.st_size);
	ATF_CHECK_EQ(o.end, s.end);
	ATF_CHECK_EQ(o.bus, s.bus);
	dqt_fixture_fini(&f);
}

ATF_TC(mtime_after_write);
ATF_TC_HEAD(mtime_after_write, tc)
{
	atf_tc_set_md_var(tc, "descr", "fstat(2) after a served write shows "
	    "the times, size and blocks of the backing file (T-A02)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(mtime_after_write, tc)
{
	struct dqt_fixture f;
	struct times_res r;
	struct stat bs;
	int fd;

	setup(&f, 14);
	fd = f.o->fd;
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_write_times, &fd, &r, sizeof(r));
	ATF_REQUIRE_EQ(16, r.w.rv);
	ATF_REQUIRE_EQ(0, fstat(f.backing, &bs));
	ATF_CHECK_EQ(DATA_LEN + 8, bs.st_size);
	ATF_CHECK_EQ(bs.st_size, r.after.st_size);
	/* The backing file's times moved. */
	ATF_REQUIRE(timespeccmp(&bs.st_mtim, &r.before.st_mtim, >));
	/*
	 * The served file's times are the backing file's, from the reply's
	 * post-operation attributes (fstat kept the open-time ones).
	 */
	ATF_CHECK(timespeccmp(&r.after.st_mtim, &bs.st_mtim, ==));
	ATF_CHECK(timespeccmp(&r.after.st_ctim, &bs.st_ctim, ==));
	ATF_CHECK_EQ(bs.st_blocks, r.after.st_blocks);
	dqt_fixture_fini(&f);
}

/*
 * C7 (R2-H3): the size of the post-operation attributes is a lower bound.
 * A requester writes 10 bytes at 100 and fstats; the controller answers
 * with a block whose size is above, or below, what the write proves.
 */
#define	POSTOP_SEC	4000000000LL	/* later than any stamp (2096) */

struct postop_res {
	struct dqt_rr	 w;
	struct stat	 before, after;
};

static void
child_write_fstat(void *arg, void *result)
{
	struct postop_res *r = result;
	int fd = *(int *)arg;
	char buf[10];

	memset(buf, 'p', sizeof(buf));
	(void)fstat(fd, &r->before);
	dqt_msleep(20);
	DQT_RR(r->w, pwrite(fd, buf, sizeof(buf), 100));
	(void)fstat(fd, &r->after);
}

static void
postop_round(struct dqt_fixture *f, uint64_t size, struct postop_res *r,
    uint64_t *ignored)
{
	struct dq_postop_attr pa;
	struct dq_write_reply wr;
	struct dqt_child ch;
	uint64_t n0, n1;
	size_t len;
	int fd;

	/*
	 * kern.dq.postop_ignored is system-wide: its delta across this one
	 * reply is this reply's, since this program runs alone (Makefile)
	 * and no other program sends a block that is ignored.
	 */
	len = sizeof(n0);
	ATF_REQUIRE_EQ(0, sysctlbyname("kern.dq.postop_ignored", &n0, &len,
	    NULL, 0));
	dqt_hold(&f->c, true);
	fd = f->o->fd;
	memset(r, 0, sizeof(*r));
	dqt_spawn(&ch, child_write_fstat, &fd);
	ATF_REQUIRE(dqt_wait_held(&f->c, 1, DQT_WAIT_MS));
	memset(&pa, 0, sizeof(pa));
	pa.dpa_valid = DQ_PA_SIZE | DQ_PA_MTIME | DQ_PA_CTIME;
	pa.dpa_size = size;
	pa.dpa_mtime.tv_sec = pa.dpa_ctime.tv_sec = POSTOP_SEC;
	memset(&wr, 0, sizeof(wr));
	wr.dwr_written = 10;
	wr.dwr_offset = 100;
	ATF_REQUIRE_MSG(dq_reply_postop(f->c.q, dqt_held_id(&f->c, 0), &wr,
	    sizeof(wr), &pa) == 0, "dq_reply_postop: %s", strerror(errno));
	dqt_collect(&ch, r, sizeof(*r));
	dqt_hold(&f->c, false);
	len = sizeof(n1);
	ATF_REQUIRE_EQ(0, sysctlbyname("kern.dq.postop_ignored", &n1, &len,
	    NULL, 0));
	*ignored = n1 - n0;
}

ATF_TC(postop_size_larger_accepted);
ATF_TC_HEAD(postop_size_larger_accepted, tc)
{
	atf_tc_set_md_var(tc, "descr", "post-operation attributes whose size "
	    "is above the write's end are applied: the backing file may have "
	    "grown by another writer (C7, R2-H3)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(postop_size_larger_accepted, tc)
{
	struct dqt_fixture f;
	struct postop_res r;
	uint64_t ignored;

	setup(&f, 16);
	postop_round(&f, DATA_LEN + 100, &r, &ignored);
	ATF_CHECK_EQ(10, r.w.rv);
	ATF_CHECK_EQ(0, ignored);
	ATF_CHECK_EQ(DATA_LEN + 100, r.after.st_size);
	ATF_CHECK_EQ(POSTOP_SEC, r.after.st_mtim.tv_sec);
	ATF_CHECK_EQ(POSTOP_SEC, r.after.st_ctim.tv_sec);
	dqt_fixture_fini(&f);
}

ATF_TC(postop_size_smaller_ignored);
ATF_TC_HEAD(postop_size_smaller_ignored, tc)
{
	atf_tc_set_md_var(tc, "descr", "post-operation attributes whose size "
	    "is below the write's end are ignored and counted; the write "
	    "succeeds (C7, R2-H3)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(postop_size_smaller_ignored, tc)
{
	struct dqt_fixture f;
	struct postop_res r;
	uint64_t ignored;

	setup(&f, 17);
	postop_round(&f, 50, &r, &ignored);
	ATF_CHECK_EQ(10, r.w.rv);
	ATF_CHECK_EQ(1, ignored);
	/*
	 * Nothing of the block: the size is the kernel's and the times are
	 * its stamp, as with no block.
	 */
	ATF_CHECK_EQ(r.before.st_size, r.after.st_size);
	ATF_CHECK(r.after.st_mtim.tv_sec != POSTOP_SEC);
	ATF_CHECK(r.after.st_ctim.tv_sec != POSTOP_SEC);
	ATF_CHECK(timespeccmp(&r.after.st_mtim, &r.before.st_mtim, >));
	dqt_fixture_fini(&f);
}

/*
 * Review 1 H1: two disjoint extending writers whose replies carry
 * post-operation sizes, answered A (the smaller end) then B, with A's
 * apply held back a second (debug.dq.delay_postop_apply) so that B's
 * larger size is applied first.  The presented size, the backing file and
 * the mapping must end at B's end: no apply may move the size back.
 */
#define	TWO_A_OFF	(DATA_LEN)
#define	TWO_B_OFF	(DATA_LEN + 6000)
#define	TWO_A_BLOCKS	1000
#define	TWO_B_BLOCKS	2000
#define	TWO_LEN		100
#define	DELAY_POSTOP	"debug.dq.delay_postop_apply"

static void
child_pwrite_at(void *arg, void *result)
{
	struct big_arg *a = arg;
	struct dqt_rr *r = result;
	char buf[TWO_LEN];

	memset(buf, a->off == TWO_A_OFF ? 'A' : 'B', sizeof(buf));
	DQT_RR(*r, pwrite(a->fd, buf, a->len, a->off));
}

struct two_map_res {
	int		 sig_a, sig_b;
	unsigned char	 va, vb;
	struct stat	 st;
};

/* A requester's view: its fstat, and its mapping of both writes. */
static void
child_two_map(void *arg, void *result)
{
	struct two_map_res *r = result;
	int fd = *(int *)arg;
	unsigned char *p;
	size_t maplen;

	(void)fstat(fd, &r->st);
	maplen = TWO_B_OFF + TWO_LEN;
	p = mmap(NULL, maplen, PROT_READ, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED)
		_exit(3);
	r->sig_b = dqt_touch(p + TWO_B_OFF + 50, false, 0, &r->vb);
	r->sig_a = dqt_touch(p + TWO_A_OFF + 50, false, 0, &r->va);
	(void)munmap(p, maplen);
}

static void
two_reply(struct dqt_fixture *f, int i, off_t off)
{
	struct dq_postop_attr pa;
	struct dq_write_reply wr;
	struct stat bs;
	char buf[TWO_LEN];

	/* The controller's write, then what fstat says of its file. */
	memset(buf, off == TWO_A_OFF ? 'A' : 'B', sizeof(buf));
	ATF_REQUIRE_EQ(TWO_LEN, pwrite(f->backing, buf, TWO_LEN, off));
	ATF_REQUIRE_EQ(0, fstat(f->backing, &bs));
	dq_postop_from_stat(&pa, &bs, DQ_PA_SIZE | DQ_PA_MTIME | DQ_PA_CTIME |
	    DQ_PA_BLOCKS);
	/* A count of each writer's own, to see whose block was applied. */
	pa.dpa_blocks = off == TWO_A_OFF ? TWO_A_BLOCKS : TWO_B_BLOCKS;
	memset(&wr, 0, sizeof(wr));
	wr.dwr_written = TWO_LEN;
	wr.dwr_offset = (uint64_t)off;
	ATF_REQUIRE_MSG(dq_reply_postop(f->c.q, dqt_held_id(&f->c, i), &wr,
	    sizeof(wr), &pa) == 0, "dq_reply_postop: %s", strerror(errno));
}

/*
 * A new object's rangelock serves its requests in cheat mode, as one sx
 * lock: a second writer drains behind the first, whatever their ranges,
 * instead of being posted (kern_rangelock.c).  Two writers that meet
 * switch it to tracking ranges for good, as they do any file's, so the
 * disjoint pair of the test is then in flight at once.  These two write
 * inside the file and change no size.
 */
static void
warm_reply(struct dqt_fixture *f, int i, off_t off)
{
	struct dq_write_reply wr;
	char buf[TWO_LEN];

	memset(buf, 'B', sizeof(buf));
	ATF_REQUIRE_EQ(TWO_LEN, pwrite(f->backing, buf, TWO_LEN, off));
	memset(&wr, 0, sizeof(wr));
	wr.dwr_written = TWO_LEN;
	wr.dwr_offset = (uint64_t)off;
	ATF_REQUIRE_MSG(dq_reply(f->c.q, dqt_held_id(&f->c, i), 0, &wr,
	    sizeof(wr)) == 0, "dq_reply: %s", strerror(errno));
}

static void
two_precise_rangelock(struct dqt_fixture *f)
{
	struct dqt_child c0, c1;
	struct big_arg w0, w1;
	struct dqt_rr r0, r1;

	w0.fd = w1.fd = f->o->fd;
	w0.len = w1.len = TWO_LEN;
	w0.off = 0;
	w1.off = 4096;
	dqt_spawn(&c0, child_pwrite_at, &w0);
	ATF_REQUIRE(dqt_wait_held(&f->c, 1, DQT_WAIT_MS));
	dqt_spawn(&c1, child_pwrite_at, &w1);
	/* The second drains the cheat mode behind the first. */
	ATF_REQUIRE(dqt_wait_wmesg(c1.pid, "ranged1", DQT_WAIT_MS));
	warm_reply(f, 0, w0.off);
	ATF_REQUIRE(dqt_wait_held(&f->c, 2, DQT_WAIT_MS));
	warm_reply(f, 1, w1.off);
	dqt_collect(&c0, &r0, sizeof(r0));
	dqt_collect(&c1, &r1, sizeof(r1));
	ATF_REQUIRE_EQ(TWO_LEN, r0.rv);
	ATF_REQUIRE_EQ(TWO_LEN, r1.rv);
}

ATF_TC_WITH_CLEANUP(postop_two_writers_size);
ATF_TC_HEAD(postop_two_writers_size, tc)
{
	atf_tc_set_md_var(tc, "descr", "two disjoint extending writers whose "
	    "post-operation sizes are applied out of order end with the "
	    "larger size, the backing file's, and a mapping to it (review 1 "
	    "H1)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(postop_two_writers_size, tc)
{
	struct dqt_fixture f;
	struct dqt_child cha, chb;
	struct big_arg a, b;
	struct dqt_rr ra, rb;
	struct two_map_res m;
	struct stat bs;
	int fd, ia, ib;

	dqt_require_fault_knob(DELAY_POSTOP);
	setup(&f, 18);
	dqt_hold(&f.c, true);
	two_precise_rangelock(&f);
	a.fd = b.fd = f.o->fd;
	a.len = b.len = TWO_LEN;
	a.off = TWO_A_OFF;
	b.off = TWO_B_OFF;
	dqt_spawn(&cha, child_pwrite_at, &a);
	dqt_spawn(&chb, child_pwrite_at, &b);
	ATF_REQUIRE_MSG(dqt_wait_held(&f.c, 4, DQT_WAIT_MS),
	    "the two disjoint writes are not both posted");
	dqt_lock(&f.c);
	ia = f.c.held[2].offset == TWO_A_OFF ? 2 : 3;
	ib = 5 - ia;
	ATF_REQUIRE_EQ(TWO_A_OFF, f.c.held[ia].offset);
	ATF_REQUIRE_EQ(TWO_B_OFF, f.c.held[ib].offset);
	dqt_unlock(&f.c);
	/* A's apply waits a second; B's reply lands meanwhile. */
	dqt_sysctl_save_set_uint(DELAY_POSTOP, 1);
	two_reply(&f, ia, TWO_A_OFF);
	dqt_msleep(100);
	two_reply(&f, ib, TWO_B_OFF);
	dqt_collect(&chb, &rb, sizeof(rb));
	dqt_collect(&cha, &ra, sizeof(ra));
	ATF_REQUIRE(dqt_sysctl_restore(DELAY_POSTOP));
	ATF_CHECK_EQ(TWO_LEN, ra.rv);
	ATF_CHECK_EQ(TWO_LEN, rb.rv);

	ATF_REQUIRE_EQ(0, fstat(f.backing, &bs));
	ATF_CHECK_EQ(TWO_B_OFF + TWO_LEN, bs.st_size);
	/* The mapping reaches B's bytes: the VM object was not cut. */
	dqt_hold(&f.c, false);
	memset(&m, 0, sizeof(m));
	fd = f.o->fd;
	dqt_run_child(child_two_map, &fd, &m, sizeof(m));
	ATF_CHECK_EQ_MSG(bs.st_size, m.st.st_size, "presented size %jd, "
	    "backing %jd", (intmax_t)m.st.st_size, (intmax_t)bs.st_size);
	ATF_CHECK_EQ_MSG(0, m.sig_b, "B's page: signal %d", m.sig_b);
	ATF_CHECK_EQ_MSG(0, m.sig_a, "A's page: signal %d", m.sig_a);
	ATF_CHECK_EQ('B', m.vb);
	ATF_CHECK_EQ('A', m.va);
	/* The block count goes with the newer reply too (review 2). */
	ATF_CHECK_EQ_MSG(TWO_B_BLOCKS, m.st.st_blocks, "st_blocks %jd",
	    (intmax_t)m.st.st_blocks);
	dqt_fixture_fini(&f);
}
ATF_TC_CLEANUP(postop_two_writers_size, tc)
{

	(void)dqt_sysctl_restore(DELAY_POSTOP);
}

/*
 * T-A24: fspacectl(2) past the end of the file.  vop_stddeallocate
 * answers {EOF, 0}, or {offset, 0} past it, which the requester then
 * sees; the served file's controller says the same and is refused.
 */
struct space_res {
	struct dqt_rr		 r;
	struct spacectl_range	 rm;
};

static void
child_space_past_eof(void *arg, void *result)
{
	struct space_res *r = result;
	struct spacectl_range rq;
	int fd = *(int *)arg;

	rq.r_offset = DATA_LEN - 100;
	rq.r_len = 1000;
	DQT_RR(r->r, fspacectl(fd, SPACECTL_DEALLOC, &rq, 0, &r->rm));
}

ATF_TC(fspacectl_past_eof);
ATF_TC_HEAD(fspacectl_past_eof, tc)
{
	atf_tc_set_md_var(tc, "descr", "fspacectl(2) of a range that ends "
	    "past the end of the file (T-A24)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(fspacectl_past_eof, tc)
{
	struct dqt_fixture f;
	struct dq_policy pol;
	struct space_res s, o;
	int fd;

	dqt_policy_write(&pol);
	pol.dp_deadline_ms = 1000;
	dqt_fill(data, sizeof(data), 15);
	dqt_fixture_init(&f, data, sizeof(data), backing_path, oracle_path,
	    &pol, DQ_MINT_F_WRITE);
	memset(&o, 0, sizeof(o));
	fd = f.oracle;
	dqt_run_child(child_space_past_eof, &fd, &o, sizeof(o));
	ATF_CHECK_EQ(0, o.r.rv);
	ATF_CHECK_EQ(DATA_LEN, o.rm.r_offset);
	ATF_CHECK_EQ(0, o.rm.r_len);
	memset(&s, 0, sizeof(s));
	fd = f.o->fd;
	dqt_run_child(child_space_past_eof, &fd, &s, sizeof(s));
	/*
	 * The controller's {EOF, 0} is accepted and reaches the requester
	 * unchanged, as the real file's (it was refused, EINVAL to the
	 * controller, and the requester failed EIO at its deadline).
	 */
	ATF_CHECK_EQ_MSG(0, s.r.rv, "fspacectl: %s", strerror(s.r.err));
	ATF_CHECK_EQ(o.rm.r_offset, s.rm.r_offset);
	ATF_CHECK_EQ(o.rm.r_len, s.rm.r_len);
	dqt_lock(&f.c);
	ATF_CHECK_EQ(0, f.c.reply_failures);
	dqt_unlock(&f.c);
	dqt_fini(&f.c);
	(void)close(f.backing);
	(void)close(f.oracle);
}

/*
 * Review 1 H1: a deallocation changes no size, so an FSPACECTL reply's
 * post-operation size is not applied, even one that would shrink the file.
 */
static void
child_space_mid(void *arg, void *result)
{
	struct space_res *r = result;
	struct spacectl_range rq;
	int fd = *(int *)arg;

	rq.r_offset = 0;
	rq.r_len = 4096;
	DQT_RR(r->r, fspacectl(fd, SPACECTL_DEALLOC, &rq, 0, &r->rm));
}

ATF_TC(postop_fspacectl_no_size);
ATF_TC_HEAD(postop_fspacectl_no_size, tc)
{
	atf_tc_set_md_var(tc, "descr", "the size of an FSPACECTL reply's "
	    "post-operation block is not applied: a deallocation changes none "
	    "(review 1 H1)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(postop_fspacectl_no_size, tc)
{
	struct dqt_fixture f;
	struct dq_postop_attr pa;
	struct dq_fspacectl_reply sr;
	struct dqt_child ch;
	struct space_res s;
	struct stat st;
	int fd;

	setup(&f, 19);
	dqt_hold(&f.c, true);
	fd = f.o->fd;
	memset(&s, 0, sizeof(s));
	dqt_spawn(&ch, child_space_mid, &fd);
	ATF_REQUIRE(dqt_wait_held(&f.c, 1, DQT_WAIT_MS));
	memset(&pa, 0, sizeof(pa));
	pa.dpa_valid = DQ_PA_SIZE;
	pa.dpa_size = 10;		/* a shrink, were it applied */
	sr.dscr_offset = 4096;
	sr.dscr_len = 0;
	ATF_REQUIRE_MSG(dq_reply_postop(f.c.q, dqt_held_id(&f.c, 0), &sr,
	    sizeof(sr), &pa) == 0, "dq_reply_postop: %s", strerror(errno));
	dqt_collect(&ch, &s, sizeof(s));
	ATF_CHECK_EQ_MSG(0, s.r.rv, "fspacectl: %s", strerror(s.r.err));
	ATF_REQUIRE_EQ(0, fstat(f.o->fd, &st));
	ATF_CHECK_EQ(DATA_LEN, st.st_size);
	dqt_hold(&f.c, false);
	dqt_fixture_fini(&f);
}

/*
 * Review 2: futimens(2) sets the times in the future (2030) and a write
 * follows.  A local file system's write sets the modification time to
 * now; the served file's must be the backing file's after the write (the
 * reply's post-operation block names now), not 2030.
 */
#define	FUTURE_SEC	1900000000	/* 2030 */

struct future_res {
	struct dqt_rr	 t, w;
	struct stat	 set, after;
};

static void
future_then_write(int fd, struct future_res *r)
{
	struct timespec ts[2];
	char buf[16];

	ts[0].tv_sec = ts[1].tv_sec = FUTURE_SEC;
	ts[0].tv_nsec = ts[1].tv_nsec = 0;
	memset(buf, 'f', sizeof(buf));
	DQT_RR(r->t, futimens(fd, ts));
	(void)fstat(fd, &r->set);
	DQT_RR(r->w, pwrite(fd, buf, sizeof(buf), 100));
	(void)fstat(fd, &r->after);
}

static void
child_future_write(void *arg, void *result)
{

	future_then_write(*(int *)arg, result);
}

ATF_TC(postop_time_after_future_set);
ATF_TC_HEAD(postop_time_after_future_set, tc)
{
	atf_tc_set_md_var(tc, "descr", "a write after futimens(2) to 2030 "
	    "shows the modification time its reply names (now), as a local "
	    "file's write sets it (review 2)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(postop_time_after_future_set, tc)
{
	struct dqt_fixture f;
	struct future_res r, o;
	struct stat bs;
	int fd;

	setup(&f, 20);
	fd = f.o->fd;
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_future_write, &fd, &r, sizeof(r));
	ATF_REQUIRE_EQ_MSG(0, r.t.rv, "futimens: %s", strerror(r.t.err));
	ATF_REQUIRE_EQ(16, r.w.rv);
	ATF_CHECK_EQ(FUTURE_SEC, r.set.st_mtim.tv_sec);
	ATF_REQUIRE_EQ(0, fstat(f.backing, &bs));
	/* The oracle: the same two calls on a local file. */
	memset(&o, 0, sizeof(o));
	future_then_write(f.oracle, &o);
	ATF_REQUIRE_EQ(16, o.w.rv);
	ATF_CHECK(o.after.st_mtim.tv_sec < FUTURE_SEC);
	ATF_CHECK(bs.st_mtim.tv_sec < FUTURE_SEC);
	ATF_CHECK_MSG(r.after.st_mtim.tv_sec < FUTURE_SEC,
	    "the served mtime stayed at %jd", (intmax_t)r.after.st_mtim.tv_sec);
	ATF_CHECK(timespeccmp(&r.after.st_mtim, &bs.st_mtim, ==));
	ATF_CHECK(timespeccmp(&r.after.st_ctim, &bs.st_ctim, ==));
	dqt_fixture_fini(&f);
}

/*
 * Bad-fix audit (7cad15105ff): a post-operation block the kernel refuses
 * is an error dq_serve_file reports (and answers EIO, so the write fails
 * at once), not a reason to stop offering blocks: the next reply still
 * carries one.  DQ_PF_NO_STAMP keeps the kernel's stamp out, so only a
 * block moves the presented times.
 */
#define	REFUSE_POSTOP	"debug.dq.refuse_postop_reply"

ATF_TC_WITH_CLEANUP(postop_refused_reported);
ATF_TC_HEAD(postop_refused_reported, tc)
{
	atf_tc_set_md_var(tc, "descr", "a refused post-operation block is "
	    "reported by dq_serve_file and the write fails EIO; the next "
	    "reply still carries a block (bad-fix audit)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(postop_refused_reported, tc)
{
	struct dqt_fixture f;
	struct dq_policy pol;
	struct postop_res r;
	struct stat bs;
	int fd, failures, last;

	dqt_require_fault_knob(REFUSE_POSTOP);
	dqt_policy_write(&pol);
	pol.dp_flags = DQ_PF_NO_STAMP;
	dqt_fill(data, sizeof(data), 22);
	dqt_fixture_init(&f, data, sizeof(data), backing_path, oracle_path,
	    &pol, DQ_MINT_F_WRITE);
	fd = f.o->fd;

	dqt_sysctl_save_set_uint(REFUSE_POSTOP, 1);
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_write_fstat, &fd, &r, sizeof(r));
	ATF_REQUIRE(dqt_sysctl_restore(REFUSE_POSTOP));
	ATF_CHECK_EQ(-1, r.w.rv);
	ATF_CHECK_EQ(EIO, r.w.err);
	dqt_lock(&f.c);
	failures = f.c.reply_failures;
	last = f.c.last_reply_errno;
	f.c.reply_failures = 0;
	dqt_unlock(&f.c);
	ATF_CHECK_EQ_MSG(1, failures, "dq_serve_file failures %d", failures);
	ATF_CHECK_EQ_MSG(EINVAL, last, "last errno %d", last);

	memset(&r, 0, sizeof(r));
	dqt_run_child(child_write_fstat, &fd, &r, sizeof(r));
	ATF_REQUIRE_EQ(10, r.w.rv);
	ATF_REQUIRE_EQ(0, fstat(f.backing, &bs));
	ATF_CHECK_MSG(timespeccmp(&r.after.st_mtim, &bs.st_mtim, ==),
	    "the second reply carried no block: served mtime %jd.%09ld, "
	    "backing %jd.%09ld", (intmax_t)r.after.st_mtim.tv_sec,
	    r.after.st_mtim.tv_nsec, (intmax_t)bs.st_mtim.tv_sec,
	    bs.st_mtim.tv_nsec);
	ATF_CHECK(timespeccmp(&r.after.st_mtim, &r.before.st_mtim, !=));
	dqt_fixture_fini(&f);
}
ATF_TC_CLEANUP(postop_refused_reported, tc)
{

	(void)dqt_sysctl_restore(REFUSE_POSTOP);
}

/*
 * copy_file_range(2) with a served side (C11).  Every copy runs in the
 * requester on the served pair and on an oracle pair of real files that
 * hold the same bytes; the return values, errnos, the offsets after and
 * the destination bytes are compared.
 */
#define	CFR_LEN		(512 * 1024)	/* more than one buffer and max_io */
#define	CFR_MAXOPS	6

static unsigned char cfr_in[CFR_LEN], cfr_out[CFR_LEN];
static char cfr_path2[DQT_PATH_MAX], cfr_path3[DQT_PATH_MAX];

struct cfr_op {
	off_t		 inoff, outoff;	/* -1: the descriptor's offset */
	size_t		 len;
};

struct cfr_arg {
	int		 sin, sout;	/* the pair with a served side */
	int		 oin, oout;	/* the oracle pair */
	struct cfr_op	 ops[CFR_MAXOPS];
	int		 nops;
};

struct cfr_one {
	struct dqt_rr	 r;
	off_t		 in, out;	/* the offsets after */
};

struct cfr_res {
	struct cfr_one	 s[CFR_MAXOPS], o[CFR_MAXOPS];
};

static void
cfr_one(int in, int out, const struct cfr_op *op, struct cfr_one *r)
{
	off_t inoff, outoff;

	inoff = op->inoff;
	outoff = op->outoff;
	DQT_RR(r->r, copy_file_range(in, op->inoff < 0 ? NULL : &inoff, out,
	    op->outoff < 0 ? NULL : &outoff, op->len, 0));
	r->in = op->inoff < 0 ? lseek(in, 0, SEEK_CUR) : inoff;
	r->out = op->outoff < 0 ? lseek(out, 0, SEEK_CUR) : outoff;
}

static void
child_cfr(void *arg, void *result)
{
	struct cfr_arg *a = arg;
	struct cfr_res *r = result;
	int i;

	for (i = 0; i < a->nops; i++) {
		cfr_one(a->sin, a->sout, &a->ops[i], &r->s[i]);
		cfr_one(a->oin, a->oout, &a->ops[i], &r->o[i]);
	}
}

static void
cfr_check(const struct cfr_arg *a, const struct cfr_res *r)
{
	int i;

	for (i = 0; i < a->nops; i++) {
		ATF_CHECK_EQ_MSG(r->o[i].r.rv, r->s[i].r.rv,
		    "copy %d: served %ld oracle %ld", i, r->s[i].r.rv,
		    r->o[i].r.rv);
		DQT_CHECK_ERRNO(r->o[i].r.err, r->s[i].r.err, "copy errno");
		ATF_CHECK_EQ_MSG(r->o[i].in, r->s[i].in,
		    "copy %d: input offset served %jd oracle %jd", i,
		    (intmax_t)r->s[i].in, (intmax_t)r->o[i].in);
		ATF_CHECK_EQ_MSG(r->o[i].out, r->s[i].out,
		    "copy %d: output offset served %jd oracle %jd", i,
		    (intmax_t)r->s[i].out, (intmax_t)r->o[i].out);
	}
}

/* Two real files hold the same bytes (through their own descriptors). */
static void
cfr_check_same(int a, int b)
{
	struct stat as, bs;
	unsigned char *x, *y;

	ATF_REQUIRE_EQ(0, fstat(a, &as));
	ATF_REQUIRE_EQ(0, fstat(b, &bs));
	ATF_REQUIRE_EQ_MSG(bs.st_size, as.st_size, "size: %jd want %jd",
	    (intmax_t)as.st_size, (intmax_t)bs.st_size);
	x = malloc((size_t)as.st_size + 1);
	y = malloc((size_t)bs.st_size + 1);
	ATF_REQUIRE(x != NULL && y != NULL);
	ATF_REQUIRE_EQ(as.st_size, pread(a, x, (size_t)as.st_size, 0));
	ATF_REQUIRE_EQ(bs.st_size, pread(b, y, (size_t)bs.st_size, 0));
	ATF_CHECK_MSG(memcmp(x, y, (size_t)as.st_size) == 0,
	    "the copies' bytes differ");
	free(x);
	free(y);
}

/* The copies every pair below runs: explicit, implicit, past the end. */
static void
cfr_ops_common(struct cfr_arg *a)
{

	a->ops[0] = (struct cfr_op){ .inoff = 100, .outoff = 300,
	    .len = 5000 };
	a->ops[1] = (struct cfr_op){ .inoff = -1, .outoff = -1,
	    .len = 3000 };
	/* Several buffers and max_io chunks, to the input's end and past. */
	a->ops[2] = (struct cfr_op){ .inoff = 7, .outoff = 9,
	    .len = CFR_LEN };
	a->ops[3] = (struct cfr_op){ .inoff = CFR_LEN, .outoff = 0,
	    .len = 10 };
	a->ops[4] = (struct cfr_op){ .inoff = 0, .outoff = 0, .len = 0 };
	a->nops = 5;
}

/* A writable served object of cfr_out, from the file name, on c. */
static struct dqt_object *
cfr_mint_out(struct dqt_ctl *c, const char *name, char *path, int *backingp)
{

	*backingp = dqt_make_rw(name, cfr_out, sizeof(cfr_out), path,
	    DQT_PATH_MAX);
	return (dqt_mint_backing(c, *backingp, path, NULL, DQ_MINT_F_WRITE));
}

ATF_TC(cfr_served_to_served);
ATF_TC_HEAD(cfr_served_to_served, tc)
{
	atf_tc_set_md_var(tc, "descr", "copy_file_range between two served "
	    "files copies the bytes, as between two real files (dev: EINVAL, "
	    "no fo_copy_file_range)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cfr_served_to_served, tc)
{
	struct dqt_fixture f;
	struct dqt_object *out;
	struct cfr_arg a;
	struct cfr_res *r;
	int backing2, oracle2;

	dqt_fill(cfr_in, sizeof(cfr_in), 51);
	dqt_fill(cfr_out, sizeof(cfr_out), 52);
	dqt_fixture_init(&f, cfr_in, sizeof(cfr_in), backing_path,
	    oracle_path, NULL, DQ_MINT_F_WRITE);
	out = cfr_mint_out(&f.c, "backing2", cfr_path2, &backing2);
	oracle2 = dqt_make_rw("oracle2", cfr_out, sizeof(cfr_out), cfr_path3,
	    sizeof(cfr_path3));
	a.sin = f.o->fd;
	a.sout = out->fd;
	a.oin = f.oracle;
	a.oout = oracle2;
	cfr_ops_common(&a);
	r = calloc(1, sizeof(*r));
	ATF_REQUIRE(r != NULL);
	dqt_run_child(child_cfr, &a, r, sizeof(*r));
	cfr_check(&a, r);
	cfr_check_same(backing2, oracle2);
	free(r);
	(void)close(oracle2);
	dqt_fixture_fini(&f);
	(void)close(backing2);
}

ATF_TC(cfr_served_to_real);
ATF_TC_HEAD(cfr_served_to_real, tc)
{
	atf_tc_set_md_var(tc, "descr", "copy_file_range from a served file to "
	    "a real one copies the bytes (dev: EINVAL)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cfr_served_to_real, tc)
{
	struct dqt_fixture f;
	struct cfr_arg a;
	struct cfr_res *r;
	int out, oracle2;

	dqt_fill(cfr_in, sizeof(cfr_in), 53);
	dqt_fill(cfr_out, sizeof(cfr_out), 54);
	dqt_fixture_init(&f, cfr_in, sizeof(cfr_in), backing_path,
	    oracle_path, NULL, DQ_MINT_F_WRITE);
	out = dqt_make_rw("out", cfr_out, sizeof(cfr_out), cfr_path2,
	    sizeof(cfr_path2));
	oracle2 = dqt_make_rw("oracle2", cfr_out, sizeof(cfr_out), cfr_path3,
	    sizeof(cfr_path3));
	a.sin = f.o->fd;
	a.sout = out;
	a.oin = f.oracle;
	a.oout = oracle2;
	cfr_ops_common(&a);
	r = calloc(1, sizeof(*r));
	ATF_REQUIRE(r != NULL);
	dqt_run_child(child_cfr, &a, r, sizeof(*r));
	cfr_check(&a, r);
	cfr_check_same(out, oracle2);
	free(r);
	(void)close(out);
	(void)close(oracle2);
	dqt_fixture_fini(&f);
}

ATF_TC(cfr_real_to_served);
ATF_TC_HEAD(cfr_real_to_served, tc)
{
	atf_tc_set_md_var(tc, "descr", "copy_file_range from a real file to a "
	    "served one copies the bytes (dev: EINVAL, vn_copy_range "
	    "refused the partner)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cfr_real_to_served, tc)
{
	struct dqt_fixture f;
	struct dqt_object *out;
	struct cfr_arg a;
	struct cfr_res *r;
	int backing2, oracle2;

	dqt_fill(cfr_in, sizeof(cfr_in), 55);
	dqt_fill(cfr_out, sizeof(cfr_out), 56);
	/* The oracle is the real input; the served object is the output. */
	dqt_fixture_init(&f, cfr_in, sizeof(cfr_in), backing_path,
	    oracle_path, NULL, DQ_MINT_F_WRITE);
	out = cfr_mint_out(&f.c, "backing2", cfr_path2, &backing2);
	oracle2 = dqt_make_rw("oracle2", cfr_out, sizeof(cfr_out), cfr_path3,
	    sizeof(cfr_path3));
	a.sin = f.oracle;
	a.sout = out->fd;
	a.oin = open(oracle_path, O_RDONLY);
	ATF_REQUIRE(a.oin != -1);
	a.oout = oracle2;
	cfr_ops_common(&a);
	r = calloc(1, sizeof(*r));
	ATF_REQUIRE(r != NULL);
	dqt_run_child(child_cfr, &a, r, sizeof(*r));
	cfr_check(&a, r);
	cfr_check_same(backing2, oracle2);
	free(r);
	(void)close(a.oin);
	(void)close(oracle2);
	dqt_fixture_fini(&f);
	(void)close(backing2);
}

ATF_TC(cfr_overlap_same_identity);
ATF_TC_HEAD(cfr_overlap_same_identity, tc)
{
	atf_tc_set_md_var(tc, "descr", "copy_file_range between two served "
	    "objects of one identity, and between a served object and its "
	    "backing file, refuses overlapping ranges with EINVAL and copies "
	    "disjoint ones, as within one real file");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cfr_overlap_same_identity, tc)
{
	struct dqt_fixture f;
	struct dqt_object *twin;
	struct cfr_arg a;
	struct cfr_res *r;
	int oracle_b;

	dqt_fill(cfr_in, sizeof(cfr_in), 57);
	dqt_fixture_init(&f, cfr_in, sizeof(cfr_in), backing_path,
	    oracle_path, NULL, DQ_MINT_F_WRITE);
	/* A second object presenting the backing file's identity. */
	twin = dqt_mint_backing(&f.c, f.backing, backing_path, NULL,
	    DQ_MINT_F_WRITE);
	oracle_b = open(oracle_path, O_RDWR);
	ATF_REQUIRE(oracle_b != -1);
	a.oin = f.oracle;
	a.oout = oracle_b;
	a.ops[0] = (struct cfr_op){ .inoff = 0, .outoff = 500, .len = 1000 };
	a.ops[1] = (struct cfr_op){ .inoff = 600, .outoff = 0, .len = 1000 };
	a.ops[2] = (struct cfr_op){ .inoff = 0, .outoff = 4096,
	    .len = 4096 };
	a.nops = 3;
	r = calloc(1, sizeof(*r));
	ATF_REQUIRE(r != NULL);
	/* Served to served, one identity. */
	a.sin = f.o->fd;
	a.sout = twin->fd;
	dqt_run_child(child_cfr, &a, r, sizeof(*r));
	cfr_check(&a, r);
	cfr_check_same(f.backing, f.oracle);
	/* Served to its own backing file (real). */
	a.sin = f.o->fd;
	a.sout = f.backing;
	a.ops[2].inoff = 8192;
	a.ops[2].outoff = 12288;
	memset(r, 0, sizeof(*r));
	dqt_run_child(child_cfr, &a, r, sizeof(*r));
	cfr_check(&a, r);
	cfr_check_same(f.backing, f.oracle);
	free(r);
	(void)close(oracle_b);
	dqt_fixture_fini(&f);
}

/* A copy that stops early: EOF inside the copy, and an output limit. */
static void
child_cfr_fsize(void *arg, void *result)
{
	struct rlimit rl;

	(void)signal(SIGXFSZ, SIG_IGN);
	rl.rlim_cur = rl.rlim_max = 6000;
	if (setrlimit(RLIMIT_FSIZE, &rl) != 0)
		_exit(DQT_EXIT_NORESULT);
	child_cfr(arg, result);
}

ATF_TC(cfr_partial_count);
ATF_TC_HEAD(cfr_partial_count, tc)
{
	atf_tc_set_md_var(tc, "descr", "copy_file_range with a served side "
	    "returns the partial count at the input's end and at the file "
	    "size limit, then 0 and EFBIG, as between real files");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cfr_partial_count, tc)
{
	struct dqt_fixture f;
	struct dqt_object *out;
	struct cfr_arg a;
	struct cfr_res *r;
	int backing2, oracle2;

	dqt_fill(cfr_in, sizeof(cfr_in), 58);
	dqt_fill(cfr_out, 4096, 59);
	dqt_fixture_init(&f, cfr_in, 10000, backing_path, oracle_path, NULL,
	    DQ_MINT_F_WRITE);
	backing2 = dqt_make_rw("backing2", cfr_out, 4096, cfr_path2,
	    sizeof(cfr_path2));
	out = dqt_mint_backing(&f.c, backing2, cfr_path2, NULL,
	    DQ_MINT_F_WRITE);
	oracle2 = dqt_make_rw("oracle2", cfr_out, 4096, cfr_path3,
	    sizeof(cfr_path3));
	a.sin = f.o->fd;
	a.sout = out->fd;
	a.oin = f.oracle;
	a.oout = oracle2;
	/* 9000 asked from 8000: the input's end gives 2000, then 0. */
	a.ops[0] = (struct cfr_op){ .inoff = 8000, .outoff = 0,
	    .len = 9000 };
	a.ops[1] = (struct cfr_op){ .inoff = 10000, .outoff = 0,
	    .len = 9000 };
	/* The 6000-byte limit: 4000 of 5000 at 2000, then EFBIG at it. */
	a.ops[2] = (struct cfr_op){ .inoff = 0, .outoff = 2000,
	    .len = 5000 };
	a.ops[3] = (struct cfr_op){ .inoff = 0, .outoff = 6000, .len = 10 };
	a.nops = 4;
	r = calloc(1, sizeof(*r));
	ATF_REQUIRE(r != NULL);
	dqt_run_child(child_cfr_fsize, &a, r, sizeof(*r));
	cfr_check(&a, r);
	ATF_CHECK_EQ(2000, r->s[0].r.rv);
	ATF_CHECK_EQ(4000, r->s[2].r.rv);
	ATF_CHECK_EQ(EFBIG, r->s[3].r.err);
	cfr_check_same(backing2, oracle2);
	free(r);
	(void)close(oracle2);
	dqt_fixture_fini(&f);
	(void)close(backing2);
}

/*
 * The file size limit at a buffer boundary: the copy's count is clipped
 * before the first read, as vn_generic_copy_file_range clips it, so no
 * buffer's write meets the limit (no EFBIG after bytes were copied, no
 * SIGXFSZ); a copy whose output offset is at the limit is EFBIG with one
 * SIGXFSZ before anything is read.
 */
struct cfr_fsize_arg {
	struct cfr_arg	 a;
	rlim_t		 lim;
};

struct cfr_fsize_res {
	struct cfr_res	 r;
	int		 ssig[CFR_MAXOPS], osig[CFR_MAXOPS];
};

static void
child_cfr_fsize_sig(void *arg, void *result)
{
	struct cfr_fsize_arg *fa = arg;
	struct cfr_fsize_res *fr = result;
	struct cfr_arg *a = &fa->a;
	struct rlimit rl;
	struct sigaction sa;
	int i;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_xfsz;
	if (sigaction(SIGXFSZ, &sa, NULL) != 0)
		_exit(DQT_EXIT_NORESULT);
	rl.rlim_cur = rl.rlim_max = fa->lim;
	if (setrlimit(RLIMIT_FSIZE, &rl) != 0)
		_exit(DQT_EXIT_NORESULT);
	for (i = 0; i < a->nops; i++) {
		got_xfsz = 0;
		cfr_one(a->sin, a->sout, &a->ops[i], &fr->r.s[i]);
		fr->ssig[i] = got_xfsz;
		got_xfsz = 0;
		cfr_one(a->oin, a->oout, &a->ops[i], &fr->r.o[i]);
		fr->osig[i] = got_xfsz;
	}
}

/* The buffer the served copy uses: the larger st_blksize, clipped. */
static size_t
cfr_buffer(int in, int out)
{
	struct stat ins, outs;
	u_long maxphys;
	size_t b, len;

	ATF_REQUIRE_EQ(0, fstat(in, &ins));
	ATF_REQUIRE_EQ(0, fstat(out, &outs));
	len = sizeof(maxphys);
	ATF_REQUIRE_EQ(0, sysctlbyname("kern.maxphys", &maxphys, &len, NULL,
	    0));
	b = MAX((size_t)MAX(ins.st_blksize, 0), (size_t)MAX(outs.st_blksize,
	    0));
	if (b < 4096)
		b = 4096;
	else if (b > maxphys)
		b = maxphys;
	return (b);
}

ATF_TC(cfr_fsize_at_buffer_boundary);
ATF_TC_HEAD(cfr_fsize_at_buffer_boundary, tc)
{
	atf_tc_set_md_var(tc, "descr", "copy_file_range with a served side "
	    "and RLIMIT_FSIZE at the output offset plus two buffers copies "
	    "the two buffers without EFBIG or SIGXFSZ, and at the limit is "
	    "EFBIG with one SIGXFSZ and no READ posted, as between real "
	    "files (the count is clipped before the first read)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cfr_fsize_at_buffer_boundary, tc)
{
	struct dqt_fixture f;
	struct dqt_object *out;
	struct cfr_fsize_arg fa;
	struct cfr_fsize_res *fr;
	unsigned char *in;
	size_t b, inlen;
	unsigned reads;
	int backing2, oracle2;

	dqt_fill(cfr_out, sizeof(cfr_out), 61);
	/* The buffer is known once both served files answer fstat. */
	dqt_fixture_init(&f, cfr_in, 4096, backing_path, oracle_path, NULL,
	    DQ_MINT_F_WRITE);
	out = cfr_mint_out(&f.c, "backing2", cfr_path2, &backing2);
	b = cfr_buffer(f.o->fd, out->fd);
	dqt_fixture_fini(&f);
	(void)close(backing2);

	/* Four buffers and a page of input: the copies never reach its end. */
	inlen = 4 * b + 4096;
	in = malloc(inlen);
	ATF_REQUIRE(in != NULL);
	dqt_fill(in, inlen, 60);
	dqt_fixture_init(&f, in, inlen, backing_path, oracle_path, NULL,
	    DQ_MINT_F_WRITE);
	out = cfr_mint_out(&f.c, "backing2", cfr_path2, &backing2);
	ATF_REQUIRE_EQ_MSG(b, cfr_buffer(f.o->fd, out->fd),
	    "the buffer changed with the input's size");
	oracle2 = dqt_make_rw("oracle2", cfr_out, sizeof(cfr_out), cfr_path3,
	    sizeof(cfr_path3));
	memset(&fa, 0, sizeof(fa));
	fa.a.sin = f.o->fd;
	fa.a.sout = out->fd;
	fa.a.oin = f.oracle;
	fa.a.oout = oracle2;
	fa.lim = 1000 + 2 * b;
	/* Three buffers asked at 1000: the limit is two buffers on. */
	fa.a.ops[0] = (struct cfr_op){ .inoff = 0, .outoff = 1000,
	    .len = 3 * b };
	fa.a.nops = 1;
	fr = calloc(1, sizeof(*fr));
	ATF_REQUIRE(fr != NULL);
	dqt_run_child(child_cfr_fsize_sig, &fa, fr, sizeof(*fr));
	cfr_check(&fa.a, &fr->r);
	ATF_CHECK_EQ_MSG((ssize_t)(2 * b), fr->r.s[0].r.rv,
	    "served copy returned %ld, want %zu", fr->r.s[0].r.rv, 2 * b);
	ATF_CHECK_EQ_MSG(0, fr->ssig[0], "served copy: %d SIGXFSZ, want 0",
	    fr->ssig[0]);
	ATF_CHECK_EQ_MSG(0, fr->osig[0], "real copy: %d SIGXFSZ, want 0",
	    fr->osig[0]);
	cfr_check_same(backing2, oracle2);

	/* At the limit, from input no copy has read yet. */
	dqt_lock(&f.c);
	reads = f.o->reads;
	dqt_unlock(&f.c);
	fa.a.ops[0] = (struct cfr_op){ .inoff = 3 * b, .outoff = 1000 + 2 * b,
	    .len = 10 };
	memset(fr, 0, sizeof(*fr));
	dqt_run_child(child_cfr_fsize_sig, &fa, fr, sizeof(*fr));
	cfr_check(&fa.a, &fr->r);
	ATF_CHECK_EQ(EFBIG, fr->r.s[0].r.err);
	ATF_CHECK_EQ_MSG(1, fr->ssig[0], "served copy: %d SIGXFSZ, want 1",
	    fr->ssig[0]);
	ATF_CHECK_EQ_MSG(1, fr->osig[0], "real copy: %d SIGXFSZ, want 1",
	    fr->osig[0]);
	dqt_lock(&f.c);
	ATF_CHECK_EQ_MSG(reads, f.o->reads, "%u READ posted at the limit",
	    f.o->reads - reads);
	dqt_unlock(&f.c);
	cfr_check_same(backing2, oracle2);
	free(fr);
	(void)close(oracle2);
	dqt_fixture_fini(&f);
	(void)close(backing2);
	free(in);
}


/*
 * setid_clear_applied_before_chmod (review 1 F6 of the 2026-12-02 audit
 * fix): the deterministic form of dq_abi_test:setid_clear_vs_chmod.  The
 * owner writes to its 04770 file; the controller holds the write's implied
 * SETATTR, answers the owner's chmod 0750 first and the clearing second.
 * debug.dq.setattr_apply_pause parks the chmod's requester between its
 * reply and its apply, so the clearing (the newer answer) is applied first
 * and the chmod (the older) after it: the order the old rule got wrong
 * (the clearing recorded its number as the mode's, the chmod was then
 * skipped and 0770 stayed).  The real file ends 0750.
 */
#define	SC_UID		1001
#define	SC_GID		1002
#define	SC_NAME		"wr-scl"
#define	SC_SYNC		"wr-scl-sync"

struct scl_srv {
	int		 q;
	int		 wakefd;	/* tells the chmod thread to go */
	struct dq_ident_file *ident;	/* 04770, 1001:1002 */
	mode_t		 backing;	/* the controller's file mode */
	uint64_t	 held;		/* the implied SETATTR, unanswered */
	bool		 parked;	/* the chmod was parked at the sync */
	int		 failures;
};

static void
scl_handle(const struct dq_event *ev, void *arg)
{
	struct scl_srv *s = arg;
	const struct dq_resolve_body *rb;
	const struct dq_write_body *wb;
	const struct dq_setattr_body *sb;
	const char *p1, *p2, *sp, *sp2;
	const void *wdata;
	struct dq_policy pol;
	uint64_t object;
	size_t wlen;
	char b = 'g';

	switch (ev->de_op) {
	case DQ_OP_RESOLVE:
		if (dq_event_resolve(ev, &rb, &p1, &p2, &sp, &sp2) != 0) {
			s->failures++;
			return;
		}
		if (strstr(p1, SC_SYNC) != NULL) {
			/*
			 * The write returned, its clearing applied: the
			 * chmod's requester is parked before its apply.
			 */
			s->parked = dqt_hook_wait(DQT_HOOK_SETATTR_APPLY, 1,
			    DQT_WAIT_MS);
			dqt_hook_release(DQT_HOOK_SETATTR_APPLY);
			(void)dq_reply_resolve_errno(s->q, ev->de_id, ENOENT);
			return;
		}
		if (strstr(p1, SC_NAME) == NULL ||
		    !dq_resolve_accepts(rb, DQ_RESOLVE_FD)) {
			(void)dq_reply_resolve_pass(s->q, ev->de_id);
			return;
		}
		dqt_policy_write(&pol);
		if (dq_reply_resolve_fd(s->q, ev->de_id, DQ_KIND_FILE,
		    DQ_MINT_F_WRITE, s->ident, &pol, &object, NULL) != 0) {
			s->failures++;
			(void)dq_reply_resolve_errno(s->q, ev->de_id, EIO);
		}
		return;
	case DQ_OP_WRITE:
		if (dq_event_write(ev, &wb, &wdata, &wlen) != 0 ||
		    dq_reply_write(s->q, ev->de_id, wlen, wb->dw_offset) != 0)
			s->failures++;
		return;
	case DQ_OP_SETATTR:
		if (dq_event_setattr(ev, &sb) != 0) {
			s->failures++;
			return;
		}
		if ((sb->dsa_mask & DQ_SETATTR_F_IMPLIED) != 0 &&
		    s->held == 0) {
			/* Hold it; let the owner's chmod be answered first. */
			s->held = ev->de_id;
			if (write(s->wakefd, &b, 1) != 1)
				s->failures++;
			return;
		}
		/* The chmod (absolute), then the held clearing (relative). */
		s->backing = sb->dsa_mode & ALLPERMS;
		(void)dq_reply(s->q, ev->de_id, 0, NULL, 0);
		if (s->held != 0) {
			s->backing &= ~(S_ISUID | S_ISGID);
			(void)dq_reply(s->q, s->held, 0, NULL, 0);
		}
		return;
	default:
		if (ev->de_id != 0)
			(void)dq_reply(s->q, ev->de_id, EIO, NULL, 0);
		return;
	}
}

struct scl_res {
	struct dqt_rr	 open, write, chmod;
	mode_t		 mode;
};

static int scl_fd, scl_waitfd;
static struct dqt_rr scl_chmod;

static void *
scl_chmodder(void *arg __unused)
{
	char b;

	if (read(scl_waitfd, &b, 1) != 1)
		return (NULL);
	DQT_RR(scl_chmod, fchmod(scl_fd, 0750));
	return (NULL);
}

static void
child_scl(void *arg, void *result)
{
	struct scl_res *r = result;
	struct stat sb;
	pthread_t t;
	gid_t g;

	g = SC_GID;
	if (setgroups(1, &g) != 0 || setgid(g) != 0 || setuid(SC_UID) != 0)
		_exit(2);
	scl_waitfd = *(int *)arg;
	DQT_RR(r->open, scl_fd = open(SC_NAME, O_RDWR));
	if (scl_fd == -1)
		return;
	if (pthread_create(&t, NULL, scl_chmodder, NULL) != 0)
		_exit(3);
	DQT_RR(r->write, write(scl_fd, "xy", 2));
	/* The write's clearing is applied: release the parked chmod. */
	(void)stat(SC_SYNC, &sb);
	(void)pthread_join(t, NULL);
	r->chmod = scl_chmod;
	if (fstat(scl_fd, &sb) == 0)
		r->mode = sb.st_mode;
}

ATF_TC_WITH_CLEANUP(setid_clear_applied_before_chmod);
ATF_TC_HEAD(setid_clear_applied_before_chmod, tc)
{
	atf_tc_set_md_var(tc, "descr", "the owner's chmod 0750, answered "
	    "before its write's implied set-id clearing, is applied after "
	    "it (debug.dq.setattr_apply_pause): the mode is 0750, as on the "
	    "real file (audit fix review 1 F6)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(setid_clear_applied_before_chmod, tc)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct scl_srv s;
	struct scl_res r;
	struct stat sb;
	struct statfs sfs;
	int oracle, p[2];

	dqt_require_fault_knob(DQT_HOOK_SETATTR_APPLY);
	ATF_REQUIRE_EQ(0, chmod(".", 0755));
	dqt_fill(data, sizeof(data), 77);
	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	ATF_REQUIRE_EQ(0, fchown(oracle, SC_UID, SC_GID));
	ATF_REQUIRE_EQ(0, fchmod(oracle, 04770));
	memset(&s, 0, sizeof(s));
	s.ident = calloc(1, sizeof(*s.ident));
	ATF_REQUIRE(s.ident != NULL);
	dqt_ident_of(oracle, oracle_path, s.ident, &sb, &sfs);
	s.backing = 04770;
	ATF_REQUIRE_EQ(0, pipe(p));
	s.wakefd = p[1];
	dqt_init_manual(&c);
	s.q = c.q;
	memset(&r, 0, sizeof(r));
	dqt_hook_arm(DQT_HOOK_SETATTR_APPLY, 1);
	dqt_attach_spawn(&c, &ch, child_scl, &p[0]);
	ATF_REQUIRE_EQ(0, dqt_serve_until(c.q, ch.pd, NULL, scl_handle, &s,
	    60 * 1000));
	dqt_attach_collect(&ch, &r, sizeof(r));
	dqt_hooks_cleanup();
	ATF_CHECK_EQ(0, s.failures);
	ATF_REQUIRE_EQ_MSG(0, r.open.rv < 0 ? r.open.err : 0, "open: %s",
	    strerror(r.open.err));
	ATF_CHECK_EQ(2, r.write.rv);
	ATF_CHECK_EQ_MSG(0, r.chmod.rv, "fchmod: %s", strerror(r.chmod.err));
	ATF_CHECK_MSG(s.parked, "the chmod's requester never parked before "
	    "its apply: the order was not forced");
	ATF_CHECK_EQ_MSG(S_IFREG | 0750, r.mode, "presented mode %o, the "
	    "chmod's 0750 undone by the older-numbered clearing", r.mode);
	ATF_CHECK_EQ(0750, s.backing);
	free(s.ident);
	(void)close(p[0]);
	(void)close(p[1]);
	dqt_fini(&c);
	(void)close(oracle);
}
ATF_TC_CLEANUP(setid_clear_applied_before_chmod, tc)
{

	dqt_hooks_cleanup();
}


/*
 * Regression pins of the existing stops of a served wait, proven on the
 * base kernel (R2-3 touches the stop paths a served wait takes; the
 * existing ones must not change).  The default policy: the wait catches no
 * signal and defers stops (SIGDEFERSTOP_SILENT), as a local file system's
 * disk wait.
 * - append_boundary_signal_waits: a caught SA_RESTART signal sent while a
 *   received O_APPEND write waits for its answer at a sibling's failing
 *   execve's boundary neither ends nor restarts it; the handler runs when
 *   the write returns its answer (DQ_PF_INTR: intr_append_boundary_once).
 * - sigstop_during_wait: SIGSTOP while a received write waits does not
 *   stop the process until the write has its answer (the stop is
 *   deferred), and the write returns its answer once, never EINTR; after
 *   SIGCONT the program goes on.
 * - ptrace_stop_waits: PT_ATTACH (transparent by default: the thread may
 *   be stopped where it sleeps) while a received write waits; after
 *   PT_DETACH the write has returned its answer once, whichever way the
 *   stop was taken.
 */
ATF_TC(append_boundary_signal_waits);
ATF_TC_HEAD(append_boundary_signal_waits, tc)
{
	atf_tc_set_md_var(tc, "descr", "the default policy: a caught signal "
	    "while a received O_APPEND write waits for its answer at a "
	    "sibling's execve boundary does not end it; it appends once and "
	    "the handler runs after (R2-3 regression pin)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(append_boundary_signal_waits, tc)
{
	struct dqt_fixture f;
	struct dqt_child ch;
	struct dqt_held h[DQT_MAX_HELD];
	struct bwrite_arg a;
	struct bwrite_res r;
	struct stat st;
	off_t end;
	int i, n, status;

	bwrite_setup_ex(&f, 46, 0, true, &a, &ch);
	ATF_REQUIRE_MSG(dqt_wait_wmesg(ch.pid, "dqbndy", DQT_WAIT_MS),
	    "the received write did not wait for its answer at the "
	    "boundary");
	ATF_REQUIRE_EQ(0, kill(ch.pid, SIGUSR1));
	dqt_hold(&f.c, false);
	dqt_lock(&f.c);
	n = f.c.nheld;
	memcpy(h, f.c.held, (size_t)n * sizeof(h[0]));
	dqt_unlock(&f.c);
	for (i = 0; i < n; i++) {
		if (h[i].op != DQ_OP_WRITE)
			continue;
		ATF_REQUIRE_EQ(0, fstat(f.backing, &st));
		end = st.st_size;
		ATF_REQUIRE_EQ(1, pwrite(f.backing, "A", 1, end));
		(void)dq_reply_write(f.c.q, h[i].id, 1, (uint64_t)end);
	}
	status = dqt_wait(&ch, &r, sizeof(r));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "status %#x", status);
	ATF_CHECK_EQ_MSG(1, r.a.rv, "A's write: %s", strerror(r.a.err));
	ATF_CHECK_EQ(ENOENT, r.b.err);
	ATF_CHECK_EQ(1, r.signals);
	ATF_CHECK_EQ(0u, dqt_events(&f.c, DQ_OP_INTERRUPT));
	ATF_CHECK_EQ_MSG(1u, dqt_events(&f.c, DQ_OP_WRITE),
	    "%u WRITE events for one write(2)", dqt_events(&f.c, DQ_OP_WRITE));
	ATF_REQUIRE_EQ(0, fstat(f.backing, &st));
	ATF_CHECK_EQ(DATA_LEN + 1, st.st_size);
	(void)close(a.go[0]);
	(void)close(a.go[1]);
	dqt_fixture_fini(&f);
}

/* One held O_APPEND write (default policy, no deadline), its child. */
static void
stopw_start(struct dqt_fixture *f, unsigned seed, int deadline_ms,
    uint32_t pflags, struct dqt_child *ch)
{
	struct dq_policy pol;

	dqt_fill(data, sizeof(data), seed);
	dqt_policy_write(&pol);
	pol.dp_deadline_ms = deadline_ms;
	pol.dp_flags = pflags;
	dqt_fixture_init(f, data, sizeof(data), backing_path, oracle_path,
	    &pol, DQ_MINT_F_WRITE);
	ATF_REQUIRE_EQ(0, fcntl(f->o->fd, F_SETFL, O_APPEND));
	dqt_hold(&f->c, true);
	dqt_spawn(ch, child_append_restart, &f->o->fd);
	/* The post and its sleep are one q_mtx hold: held means asleep. */
	ATF_REQUIRE(dqt_wait_held(&f->c, 1, DQT_WAIT_MS));
}

/* Apply and answer the held write, as a controller does. */
static void
stopw_answer(struct dqt_fixture *f)
{
	struct stat st;
	uint64_t id;
	off_t end;

	dqt_lock(&f->c);
	ATF_REQUIRE_EQ(DQ_OP_WRITE, f->c.held[0].op);
	id = f->c.held[0].id;
	dqt_unlock(&f->c);
	ATF_REQUIRE_EQ(0, fstat(f->backing, &st));
	end = st.st_size;
	ATF_REQUIRE_EQ(1, pwrite(f->backing, "A", 1, end));
	ATF_REQUIRE_MSG(dq_reply_write(f->c.q, id, 1, (uint64_t)end) == 0,
	    "reply: %s", strerror(errno));
}

/*
 * The same on a failure path, where the write may already have ended (its
 * deadline): nothing is required, so a failing pin still gets to release
 * its stop.  Returns whether the reply was taken.
 */
static bool
stopw_answer_try(struct dqt_fixture *f)
{
	struct stat st;
	uint64_t id;

	dqt_lock(&f->c);
	if (f->c.held[0].op != DQ_OP_WRITE) {
		dqt_unlock(&f->c);
		return (false);
	}
	id = f->c.held[0].id;
	dqt_unlock(&f->c);
	if (fstat(f->backing, &st) != 0 ||
	    pwrite(f->backing, "A", 1, st.st_size) != 1)
		return (false);
	return (dq_reply_write(f->c.q, id, 1, (uint64_t)st.st_size) == 0);
}

/* After the child: one WRITE, answered, appended once, never EINTR. */
static void
stopw_check(struct dqt_fixture *f, const struct intr_res *r)
{
	struct stat st;

	ATF_CHECK_EQ_MSG(1, r->rr.rv, "write returned %ld: %s", r->rr.rv,
	    strerror(r->rr.err));
	ATF_CHECK_EQ(0, r->signals);
	ATF_CHECK_EQ(0u, dqt_events(&f->c, DQ_OP_INTERRUPT));
	ATF_CHECK_EQ_MSG(1u, dqt_events(&f->c, DQ_OP_WRITE),
	    "%u WRITE events for one write(2)", dqt_events(&f->c, DQ_OP_WRITE));
	ATF_REQUIRE_EQ(0, fstat(f->backing, &st));
	ATF_CHECK_EQ(DATA_LEN + 1, st.st_size);
}

ATF_TC(sigstop_during_wait);
ATF_TC_HEAD(sigstop_during_wait, tc)
{
	atf_tc_set_md_var(tc, "descr", "the default policy: SIGSTOP while a "
	    "received write waits is taken after the write has its answer; "
	    "the write returns it once (R2-3 regression pin)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(sigstop_during_wait, tc)
{
	struct dqt_fixture f;
	struct dqt_child ch;
	struct intr_res r;
	int status;

	stopw_start(&f, 47, 0, 0, &ch);
	ATF_REQUIRE_EQ(0, kill(ch.pid, SIGSTOP));
	/*
	 * The stop is deferred until the wait ends: answer it, then the
	 * child stops at the system call's return.
	 */
	stopw_answer(&f);
	ATF_REQUIRE_EQ(ch.pid, waitpid(ch.pid, &status, WUNTRACED));
	ATF_CHECK_MSG(WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP,
	    "status %#x", status);
	ATF_REQUIRE_EQ(0, kill(ch.pid, SIGCONT));
	memset(&r, 0, sizeof(r));
	dqt_collect(&ch, &r, sizeof(r));
	stopw_check(&f, &r);
	dqt_hold(&f.c, false);
	dqt_fixture_fini(&f);
}

ATF_TC(ptrace_stop_waits);
ATF_TC_HEAD(ptrace_stop_waits, tc)
{
	atf_tc_set_md_var(tc, "descr", "the default policy: PT_ATTACH while a "
	    "received write waits: after PT_DETACH the write returned its "
	    "answer once, never EINTR (R2-3 "
	    "regression pin)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(ptrace_stop_waits, tc)
{
	struct dqt_fixture f;
	struct dqt_child ch;
	struct intr_res r;
	int status;

	stopw_start(&f, 48, 0, 0, &ch);
	ATF_REQUIRE_MSG(ptrace(PT_ATTACH, ch.pid, NULL, 0) == 0,
	    "PT_ATTACH: %s", strerror(errno));
	stopw_answer(&f);
	ATF_REQUIRE_EQ(ch.pid, waitpid(ch.pid, &status, 0));
	ATF_CHECK_MSG(WIFSTOPPED(status), "status %#x", status);
	ATF_REQUIRE_MSG(ptrace(PT_DETACH, ch.pid, (caddr_t)1, 0) == 0,
	    "PT_DETACH: %s", strerror(errno));
	memset(&r, 0, sizeof(r));
	dqt_collect(&ch, &r, sizeof(r));
	stopw_check(&f, &r);
	dqt_hold(&f.c, false);
	dqt_fixture_fini(&f);
}

/*
 * R2-3 (owner Q9 (a)): a served wait during stop_all_proc() (ACPI
 * suspend, Xen migration; debug.dq.stop_all_proc on a test kernel) is
 * stopped where it waits, and the stop does not wait for its answer; once
 * resumed it waits again for the same answer, so a received mutation is
 * neither given up nor restarted.  The test's own process is not stopped:
 * its controller thread answers while everything else is, which a stopped
 * supervisor could not, and a second thread runs the stop.
 * - allproc_write_stops_in_place: the default policy, no deadline.  On a
 *   kernel without the stop in place the wait re-sleeps after
 *   stop_all_proc()'s abort, the stop waits for the answer and
 *   debug.dq.stop_all_proc_wait times out; the case then answers, so the
 *   stop completes and is released, and fails.
 * - allproc_intr_write_stops_in_place: DQ_PF_INTR, the same (the
 *   TDF_ALLPROCSUSP arm went to the boundary wait, which no stop could
 *   abort).
 * - allproc_entering_sleep_stops (review 1 M1): the stop is requested
 *   while the requester is on its way into its sleep (parked at
 *   debug.dq.wait_enter_pause, which the stop aborts): a sleep that
 *   defers stops would sleep until the deadline, forever with deadline 0,
 *   the controller being stopped too; with TDP2_ALLPROC_INPLACE it refuses
 *   to start and the thread stops in place.
 * The stop must complete within DQT_WAIT_MS: stop_all_proc() stops every
 * process of the guest, looping with kern_yield(), and a loaded guest may
 * take longer, a false failure only, rerun alone at low load before it
 * counts (process.md, 2026-12-23; review 1 L4).
 * - allproc_intr_entering_sleep_stops (D-R4): the same with DQ_PF_INTR: the
 *   catching sleep gets EINTR from thread_suspend_check(1) with no signal,
 *   which the wait takes for the stop.
 */
#define	SAP_KNOB	"debug.dq.stop_all_proc"

static void *
sap_stopper(void *arg)
{
	int *errp = arg;
	int one;

	one = 1;
	*errp = sysctlbyname(SAP_KNOB, NULL, NULL, &one, sizeof(one)) == 0 ?
	    0 : errno;
	return (NULL);
}

#define	SAP_RELEASE	SAP_KNOB "_release"

/*
 * Before a pin makes its stop: no stop is in effect, so the knob's mark is
 * 0 and a release is refused (ESRCH).  A knob that counted every stop of
 * the boot (p6s H1) answered a pin's wait for 1 at once from the second
 * stop on, before the pin's own stop; its release then raced the stopper
 * thread's entry, was lost, and the stop kept every other process of the
 * guest stopped.  Checked first in every stop pin, so a regressed knob
 * fails the first pin kyua runs after any stop, whatever the order, and
 * no stop is made.  The mark is read with a 1 ms bound: the knob compares
 * it before it sleeps, and nothing can change it here.
 */
static void
sap_precheck(void)
{
	int one;

	one = 1;
	ATF_REQUIRE_MSG(sysctlbyname(SAP_RELEASE, NULL, NULL, &one,
	    sizeof(one)) == -1 && errno == ESRCH,
	    "a release with no stop in effect was taken (%s)", strerror(errno));
	ATF_REQUIRE_MSG(!dqt_hook_wait(SAP_KNOB, 1, 1),
	    "stop_all_proc_wait returned with no stop in effect");
}

static void
allproc_run(unsigned seed, uint32_t pflags, bool enter)
{
	struct dqt_fixture f;
	struct dqt_child ch;
	struct intr_res r;
	pthread_t thr;
	int serr;
	bool stopped;

	dqt_require_fault_knob(SAP_KNOB);
	sap_precheck();
	if (enter)
		dqt_hook_arm(DQT_HOOK_WAIT_ENTER, 1);
	stopw_start(&f, seed, 0, pflags, &ch);
	/*
	 * enter: the requester is parked after its post, before its first
	 * sleep; the stop aborts the park, so the requester goes into its
	 * sleep with the stop already in effect.
	 */
	if (enter)
		ATF_REQUIRE(dqt_hook_wait(DQT_HOOK_WAIT_ENTER, 1, DQT_WAIT_MS));
	serr = -1;
	ATF_REQUIRE_EQ(0, pthread_create(&thr, NULL, sap_stopper, &serr));
	/* With the write unanswered, the stop completes. */
	stopped = dqt_hook_wait(SAP_KNOB, 1, DQT_WAIT_MS);
	/*
	 * Answered while the child is stopped; it waits on when resumed.  A
	 * stop that did not complete waits for this answer: on that path a
	 * failed reply must not end the case with its writer inside the stop.
	 */
	if (stopped)
		stopw_answer(&f);
	else
		(void)stopw_answer_try(&f);
	if (!stopped)
		ATF_REQUIRE_MSG(dqt_hook_wait(SAP_KNOB, 1, DQT_WAIT_MS),
		    "stop_all_proc did not complete after the answer");
	dqt_hook_release(SAP_KNOB);
	ATF_REQUIRE_EQ(0, pthread_join(thr, NULL));
	ATF_CHECK_EQ_MSG(0, serr, SAP_KNOB ": %s", strerror(serr));
	memset(&r, 0, sizeof(r));
	dqt_collect(&ch, &r, sizeof(r));
	ATF_CHECK_MSG(stopped, "stop_all_proc waited for the served write's "
	    "answer: it was not stopped where it waits");
	stopw_check(&f, &r);
	dqt_hold(&f.c, false);
	dqt_fixture_fini(&f);
}

ATF_TC(allproc_write_stops_in_place);
ATF_TC_HEAD(allproc_write_stops_in_place, tc)
{
	atf_tc_set_md_var(tc, "descr", "stop_all_proc() with a received write "
	    "unanswered (default policy, no deadline): the stop completes, "
	    "the write waits on after the resume and returns its answer once "
	    "(R2-3, T-knob)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(allproc_write_stops_in_place, tc)
{

	allproc_run(49, 0, false);
}

ATF_TC(allproc_intr_write_stops_in_place);
ATF_TC_HEAD(allproc_intr_write_stops_in_place, tc)
{
	atf_tc_set_md_var(tc, "descr", "DQ_PF_INTR: stop_all_proc() with a "
	    "received write unanswered: the stop completes, the write waits "
	    "on after the resume and returns its answer once, never EINTR "
	    "(R2-3, T-knob)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(allproc_intr_write_stops_in_place, tc)
{

	allproc_run(50, DQ_PF_INTR, false);
}

ATF_TC_WITH_CLEANUP(allproc_entering_sleep_stops);
ATF_TC_HEAD(allproc_entering_sleep_stops, tc)
{
	atf_tc_set_md_var(tc, "descr", "stop_all_proc() requested while a "
	    "received write (default policy, no deadline) enters its sleep: "
	    "the stop completes, the write returns its answer once after the "
	    "resume (R2-3 review 1 M1, T-knob)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(allproc_entering_sleep_stops, tc)
{

	allproc_run(51, 0, true);
}
ATF_TC_CLEANUP(allproc_entering_sleep_stops, tc)
{

	dqt_hooks_cleanup();
}

ATF_TC_WITH_CLEANUP(allproc_intr_entering_sleep_stops);
ATF_TC_HEAD(allproc_intr_entering_sleep_stops, tc)
{
	atf_tc_set_md_var(tc, "descr", "DQ_PF_INTR: stop_all_proc() requested "
	    "while a received write enters its catching sleep: the EINTR no "
	    "signal caused is taken for the stop; the write returns its "
	    "answer once (R2-3 D-R4, T-knob)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(allproc_intr_entering_sleep_stops, tc)
{

	allproc_run(52, DQ_PF_INTR, true);
}
ATF_TC_CLEANUP(allproc_intr_entering_sleep_stops, tc)
{

	dqt_hooks_cleanup();
}

/*
 * allproc_deadline_moves (D-R2, review 1 L3): a received write with a
 * deadline (AD_DEADLINE_MS) is stopped where it waits for twice that, so
 * its deadline passes while it is stopped.  After the resume the case
 * waits for the write's next sleep for its answer (dtrace's sched:::sleep
 * on "dqwait", started before the stop, which a stopped dtrace(1) reads
 * after the resume), or for the child to finish, and only then answers:
 * with the deadline moved, the wait sleeps and takes the answer; without
 * (red/dq-transparency-2-reroot-dr2) it wakes EWOULDBLOCK at once and the
 * write fails EIO, before any answer can reach it.  The hold is a sleep of
 * the test's own, which only establishes that the time elapsed.
 */
#define	AD_DEADLINE_MS	3000	/* the hold, twice it, outlasts it */

ATF_TC(allproc_deadline_moves);
ATF_TC_HEAD(allproc_deadline_moves, tc)
{
	atf_tc_set_md_var(tc, "descr", "a received write stopped by "
	    "stop_all_proc() for longer than its deadline returns its answer "
	    "after the resume: the time stopped does not count (R2-3 D-R2, "
	    "T-knob)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(allproc_deadline_moves, tc)
{
	struct dqt_sleepwatch w;
	struct dqt_fixture f;
	struct dqt_child ch;
	struct intr_res r;
	pthread_t thr;
	int serr;
	bool slept;

	dqt_require_fault_knob(SAP_KNOB);
	sap_precheck();
	stopw_start(&f, 53, AD_DEADLINE_MS, 0, &ch);
	/* The child is asleep already: only a later "dqwait" is reported. */
	ATF_REQUIRE_EQ_MSG(0, dqt_sleepwatch_start(&w, DQT_WMESG_REPLY),
	    "dtrace on sched:::sleep (dtraceall preloaded?)");
	serr = -1;
	ATF_REQUIRE_EQ(0, pthread_create(&thr, NULL, sap_stopper, &serr));
	if (!dqt_hook_wait(SAP_KNOB, 1, DQT_WAIT_MS)) {
		/*
		 * The write did not stop where it waits, so stop_all_proc()
		 * waits for it with every other process stopped, the
		 * controller included.  Answer it, as allproc_run does, so
		 * the stop completes and is released and the case fails
		 * instead of leaving the writer thread inside the stop (its
		 * exit could not end it).  The answer fails harmlessly when
		 * the deadline already ended the write.
		 */
		(void)stopw_answer_try(&f);
		ATF_REQUIRE_MSG(dqt_hook_wait(SAP_KNOB, 1, DQT_WAIT_MS),
		    "stop_all_proc did not complete after the answer");
		dqt_hook_release(SAP_KNOB);
		ATF_REQUIRE_EQ(0, pthread_join(thr, NULL));
		dqt_sleepwatch_stop(&w);
		memset(&r, 0, sizeof(r));
		dqt_collect(&ch, &r, sizeof(r));
		dqt_hold(&f.c, false);
		dqt_fixture_fini(&f);
		atf_tc_fail("stop_all_proc waited for the served write's "
		    "answer: it was not stopped where it waits");
	}
	dqt_msleep(2 * AD_DEADLINE_MS);
	dqt_hook_release(SAP_KNOB);
	ATF_REQUIRE_EQ(0, pthread_join(thr, NULL));
	ATF_CHECK_EQ(0, serr);
	/* Its next sleep for the answer, or its end. */
	slept = dqt_sleepwatch_next_before(&w, ch.pid, ch.pipefd);
	dqt_sleepwatch_stop(&w);
	if (slept)
		stopw_answer(&f);
	memset(&r, 0, sizeof(r));
	dqt_collect(&ch, &r, sizeof(r));
	ATF_CHECK_MSG(slept, "the write did not wait again after the resume");
	stopw_check(&f, &r);
	dqt_hold(&f.c, false);
	dqt_fixture_fini(&f);
}

/*
 * Regression pins of the other callers of thread_suspend_check()'s
 * deferred-stop branch, which review 1 M1's opt-in must leave unchanged:
 * tty(4)'s write defers stops with SIGDEFERSTOP_ERESTART.  A write to a
 * pty slave whose master does not read blocks; a stop (SIGSTOP, or
 * stop_all_proc() on a test kernel) ends it at the boundary, and once
 * the master reads, the write returns a positive count, never -1 (a stop
 * that caught it blocked makes it a short count, as dofilewrite() returns a
 * partial write interrupted by ERESTART; one that came first, the whole
 * count).  No event marks the moment the write blocks, and either order
 * gives a result of that form.  These pins cannot tell whether
 * TDP2_ALLPROC_INPLACE leaked into tty's sleeps: a refused tty sleep would
 * also end at the boundary with a short count; only that the bit is set
 * and restored solely by dq_wait_mask_enter()/leave() rules it out.
 */
#define	TTYW_LEN	(64 * 1024)	/* past any tty output queue */

struct ttyw_res {
	ssize_t	n;
	int	err;
};

static pid_t
ttyw_start(int *masterp, int *backp)
{
	struct ttyw_res res;
	char *buf;
	int back[2], m, s;
	pid_t pid;

	m = posix_openpt(O_RDWR | O_NOCTTY);
	ATF_REQUIRE(m >= 0);
	ATF_REQUIRE(grantpt(m) == 0 && unlockpt(m) == 0);
	s = open(ptsname(m), O_RDWR | O_NOCTTY);
	ATF_REQUIRE(s >= 0);
	ATF_REQUIRE(pipe(back) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(m);
		close(back[0]);
		buf = malloc(TTYW_LEN);
		if (buf == NULL)
			_exit(1);
		memset(buf, 'x', TTYW_LEN);
		res.n = write(s, buf, TTYW_LEN);
		res.err = res.n < 0 ? errno : 0;
		_exit(write(back[1], &res, sizeof(res)) == sizeof(res) ? 0 : 1);
	}
	close(s);
	close(back[1]);
	*masterp = m;
	*backp = back[0];
	return (pid);
}

/*
 * Read the master until the child reports, then check its count; the
 * caller closes the master.
 */
static void
ttyw_finish(pid_t pid, int m, int back)
{
	struct ttyw_res res;
	struct pollfd pfd[2];
	char buf[4096];
	int status;

	memset(&res, 0, sizeof(res));
	for (;;) {
		pfd[0].fd = m;
		pfd[0].events = POLLIN;
		pfd[1].fd = back;
		pfd[1].events = POLLIN;
		ATF_REQUIRE(poll(pfd, 2, -1) > 0);
		if ((pfd[0].revents & POLLIN) != 0)
			(void)read(m, buf, sizeof(buf));
		if ((pfd[1].revents & (POLLIN | POLLHUP)) != 0)
			break;
	}
	ATF_REQUIRE_EQ(sizeof(res), dqt_read_full(back, &res, sizeof(res)));
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_CHECK_MSG(res.n > 0 && res.n <= TTYW_LEN, "write returned %zd: %s",
	    res.n, strerror(res.err));
	close(back);
}

ATF_TC(sigstop_tty_write_restarts);
ATF_TC_HEAD(sigstop_tty_write_restarts, tc)
{
	atf_tc_set_md_var(tc, "descr", "a blocked pty write across SIGSTOP "
	    "and SIGCONT returns a positive count, never -1 (deferred-stop "
	    "regression pin, R2-3 review 1 M1)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(sigstop_tty_write_restarts, tc)
{
	int back, m, status;
	pid_t pid;

	pid = ttyw_start(&m, &back);
	ATF_REQUIRE_EQ(0, kill(pid, SIGSTOP));
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, WUNTRACED));
	ATF_CHECK(WIFSTOPPED(status));
	ATF_REQUIRE_EQ(0, kill(pid, SIGCONT));
	ttyw_finish(pid, m, back);
	close(m);
}

ATF_TC(allproc_tty_write_restarts);
ATF_TC_HEAD(allproc_tty_write_restarts, tc)
{
	atf_tc_set_md_var(tc, "descr", "a blocked pty write across "
	    "stop_all_proc() returns a positive count, never -1 (deferred-stop "
	    "regression pin, R2-3 review 1 M1, T-knob)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
/*
 * The release path of the stop_all_proc() variant: a regressed tty
 * ERESTART path leaves the write blocked inside the kernel, the stop
 * waiting for it, and every other process of the guest stopped.  The
 * master is then read until the slave goes away (read(2) returns 0 or
 * fails), so the write completes, the stop with it, and the case fails
 * instead of wedging the guest until the run deadline.
 */
static void *
ttyw_drain(void *arg)
{
	char buf[4096];
	int m = *(int *)arg;

	while (read(m, buf, sizeof(buf)) > 0)
		;
	return (NULL);
}

ATF_TC_BODY(allproc_tty_write_restarts, tc)
{
	pthread_t thr, drainer;
	int back, m, serr;
	pid_t pid;
	bool stopped, draining;

	dqt_require_fault_knob(SAP_KNOB);
	sap_precheck();
	pid = ttyw_start(&m, &back);
	serr = -1;
	ATF_REQUIRE_EQ(0, pthread_create(&thr, NULL, sap_stopper, &serr));
	stopped = dqt_hook_wait(SAP_KNOB, 1, DQT_WAIT_MS);
	draining = false;
	if (!stopped) {
		ATF_REQUIRE_EQ(0, pthread_create(&drainer, NULL, ttyw_drain,
		    &m));
		draining = true;
		ATF_REQUIRE_MSG(dqt_hook_wait(SAP_KNOB, 1, DQT_WAIT_MS),
		    "stop_all_proc did not complete after the master read");
	}
	dqt_hook_release(SAP_KNOB);
	ATF_REQUIRE_EQ(0, pthread_join(thr, NULL));
	ATF_CHECK_EQ(0, serr);
	ttyw_finish(pid, m, back);
	if (draining)
		ATF_REQUIRE_EQ(0, pthread_join(drainer, NULL));
	close(m);
	ATF_CHECK_MSG(stopped, "stop_all_proc waited for a blocked pty write");
}

/*
 * allproc_pipe_sleeper_restarts (regression pin of FreeBSD's ALLPROC path,
 * T-knob): a process asleep in read(2) of a pipe across stop_all_proc()
 * gets its byte after the resume, never EINTR (the abort's ERESTART
 * restarts the read at the boundary).  No kernel event says the child is
 * asleep yet; a run where it is still on its way into read(2) checks the
 * same result.
 */
struct sap_pipe_res {
	ssize_t	n;
	int	err;
	char	c;
};

ATF_TC(allproc_pipe_sleeper_restarts);
ATF_TC_HEAD(allproc_pipe_sleeper_restarts, tc)
{
	atf_tc_set_md_var(tc, "descr", "a read(2) of a pipe across "
	    "stop_all_proc() returns its byte after the resume, never EINTR "
	    "(R2-3 regression pin, T-knob)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(allproc_pipe_sleeper_restarts, tc)
{
	struct sap_pipe_res res;
	pthread_t thr;
	pid_t pid;
	int p[2], back[2], serr, status;
	bool stopped;

	dqt_require_fault_knob(SAP_KNOB);
	sap_precheck();
	ATF_REQUIRE(pipe(p) == 0 && pipe(back) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(p[1]);
		close(back[0]);
		memset(&res, 0, sizeof(res));
		res.n = read(p[0], &res.c, 1);
		res.err = res.n < 0 ? errno : 0;
		_exit(write(back[1], &res, sizeof(res)) == sizeof(res) ? 0 : 1);
	}
	close(p[0]);
	close(back[1]);
	serr = -1;
	ATF_REQUIRE_EQ(0, pthread_create(&thr, NULL, sap_stopper, &serr));
	stopped = dqt_hook_wait(SAP_KNOB, 1, DQT_WAIT_MS);
	/*
	 * A reader that did not stop holds the stop, with every other process
	 * stopped: its byte ends the read, so the stop completes and is
	 * released, and the case fails instead of wedging the guest.
	 */
	ATF_REQUIRE_EQ(1, write(p[1], "x", 1));
	if (!stopped)
		ATF_REQUIRE_MSG(dqt_hook_wait(SAP_KNOB, 1, DQT_WAIT_MS),
		    "stop_all_proc did not complete after the write");
	dqt_hook_release(SAP_KNOB);
	ATF_REQUIRE_EQ(0, pthread_join(thr, NULL));
	ATF_CHECK_EQ(0, serr);
	ATF_CHECK_MSG(stopped, "stop_all_proc waited for a pipe reader");
	memset(&res, 0, sizeof(res));
	ATF_REQUIRE_EQ(sizeof(res), dqt_read_full(back[0], &res, sizeof(res)));
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_CHECK_EQ_MSG(1, res.n, "read returned %zd: %s", res.n,
	    strerror(res.err));
	ATF_CHECK_EQ('x', res.c);
	close(p[1]);
	close(back[0]);
}

/*
 * allproc_wait_is_per_stop (the T-knob itself): debug.dq.stop_all_proc_wait
 * waits for the stop in effect, and a release with no stop in effect is
 * refused, before and after each of two stops in one case.  Every stop pin
 * checks the first half first (sap_precheck()), so a regressed knob fails
 * whichever stop pin kyua runs after the first stop of the boot (p6s H1);
 * this pin also checks the mark is back to 0 after each release.
 */

ATF_TC(allproc_wait_is_per_stop);
ATF_TC_HEAD(allproc_wait_is_per_stop, tc)
{
	atf_tc_set_md_var(tc, "descr", "debug.dq.stop_all_proc_wait waits "
	    "for the stop in effect, not an earlier one, and a release with "
	    "no stop in effect fails ESRCH (p6s H1, T-knob)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(allproc_wait_is_per_stop, tc)
{
	pthread_t thr;
	int i, serr;

	dqt_require_fault_knob(SAP_KNOB);
	sap_precheck();
	for (i = 0; i < 2; i++) {
		serr = -1;
		ATF_REQUIRE_EQ(0, pthread_create(&thr, NULL, sap_stopper,
		    &serr));
		ATF_REQUIRE_MSG(dqt_hook_wait(SAP_KNOB, 1, DQT_WAIT_MS),
		    "stop %d did not complete", i + 1);
		dqt_hook_release(SAP_KNOB);
		ATF_REQUIRE_EQ(0, pthread_join(thr, NULL));
		ATF_CHECK_EQ_MSG(0, serr, SAP_KNOB ": %s", strerror(serr));
		ATF_CHECK_MSG(!dqt_hook_wait(SAP_KNOB, 1, 1),
		    "stop %d still counted after its release", i + 1);
		sap_precheck();
	}
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, write_pwrite_writev);
	ATF_TP_ADD_TC(tp, aio_write);
	ATF_TP_ADD_TC(tp, append);
	ATF_TP_ADD_TC(tp, append_two_writers);
	ATF_TP_ADD_TC(tp, append_boundary_once);
	ATF_TP_ADD_TC(tp, append_boundary_sigkill);
	ATF_TP_ADD_TC(tp, sync_flags);
	ATF_TP_ADD_TC(tp, short_write);
	ATF_TP_ADD_TC(tp, eintr_mid_chunk_intr);
	ATF_TP_ADD_TC(tp, signal_mid_write_uninterruptible);
	ATF_TP_ADD_TC(tp, intr_delivered_write_no_restart);
	ATF_TP_ADD_TC(tp, intr_append_boundary_once);
	ATF_TP_ADD_TC(tp, append_boundary_signal_waits);
	ATF_TP_ADD_TC(tp, sigstop_during_wait);
	ATF_TP_ADD_TC(tp, ptrace_stop_waits);
	ATF_TP_ADD_TC(tp, allproc_write_stops_in_place);
	ATF_TP_ADD_TC(tp, allproc_intr_write_stops_in_place);
	ATF_TP_ADD_TC(tp, allproc_pipe_sleeper_restarts);
	ATF_TP_ADD_TC(tp, allproc_entering_sleep_stops);
	ATF_TP_ADD_TC(tp, allproc_intr_entering_sleep_stops);
	ATF_TP_ADD_TC(tp, allproc_deadline_moves);
	ATF_TP_ADD_TC(tp, sigstop_tty_write_restarts);
	ATF_TP_ADD_TC(tp, allproc_tty_write_restarts);
	ATF_TP_ADD_TC(tp, allproc_wait_is_per_stop);
	ATF_TP_ADD_TC(tp, intr_pending_write_restarts);
	ATF_TP_ADD_TC(tp, readcopy_withdraw_not_restarted);
	ATF_TP_ADD_TC(tp, readcopy_failed_copy_eintr);
	ATF_TP_ADD_TC(tp, readcopy_deadline_interrupt);
	ATF_TP_ADD_TC(tp, readcopy_sigkill_interrupt);
	ATF_TP_ADD_TC(tp, readcopy_boundary_once);
	ATF_TP_ADD_TC(tp, readcopy_fault_sigkill_interrupt);
	ATF_TP_ADD_TC(tp, short_count_default);
	ATF_TP_ADD_TC(tp, rlimit_fsize);
	ATF_TP_ADD_TC(tp, notes_and_size);
	ATF_TP_ADD_TC(tp, controller_errnos);
	ATF_TP_ADD_TC(tp, edeadlk_while_held);
	ATF_TP_ADD_TC(tp, reply_offset_and_zero);
	ATF_TP_ADD_TC(tp, mtime_after_write);
	ATF_TP_ADD_TC(tp, postop_size_after_external_truncate);
	ATF_TP_ADD_TC(tp, postop_size_larger_accepted);
	ATF_TP_ADD_TC(tp, postop_size_smaller_ignored);
	ATF_TP_ADD_TC(tp, postop_two_writers_size);
	ATF_TP_ADD_TC(tp, postop_fspacectl_no_size);
	ATF_TP_ADD_TC(tp, postop_time_after_future_set);
	ATF_TP_ADD_TC(tp, postop_refused_reported);
	ATF_TP_ADD_TC(tp, fspacectl_past_eof);
	ATF_TP_ADD_TC(tp, cfr_served_to_served);
	ATF_TP_ADD_TC(tp, cfr_served_to_real);
	ATF_TP_ADD_TC(tp, cfr_real_to_served);
	ATF_TP_ADD_TC(tp, cfr_overlap_same_identity);
	ATF_TP_ADD_TC(tp, cfr_partial_count);
	ATF_TP_ADD_TC(tp, cfr_fsize_at_buffer_boundary);
	ATF_TP_ADD_TC(tp, setid_clear_applied_before_chmod);
	return (atf_no_error());
}
