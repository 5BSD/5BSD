/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Pins for libprivatelmdb (mapped-state library, slice L0): the local open
 * by descriptor (mdb_env_openat(), mdb_env_openfd()) and the behaviour of
 * LMDB 1.0.3 on FreeBSD that libmapstate builds on: robust process-shared
 * mutexes, MDB_NOTLS read transactions, the renew re-check under preemption,
 * an open that writes nothing to the data file, and capability mode.
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <pthread_np.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "lmdb_test.h"

/*
 * Write shim.  liblmdb's calls of these functions bind to the definitions
 * in this program, which count the writes that reach the watched file (the
 * data file, by device and inode) and pass every call on.
 *
 * fdatasync(2) too: once armed, the first sync of the watched file after a
 * pwrite(2) into its two meta pages (below meta_end) fails with EIO
 * without syncing, and the shim disarms.
 */
static ssize_t (*real_pwrite)(int, const void *, size_t, off_t);
static ssize_t (*real_pwritev)(int, const struct iovec *, int, off_t);
static ssize_t (*real_write)(int, const void *, size_t);
static ssize_t (*real_writev)(int, const struct iovec *, int);
static int (*real_ftruncate)(int, off_t);
static int (*real_fdatasync)(int);

static atomic_bool watch_on;
static dev_t watch_dev;
static ino_t watch_ino;
static atomic_uint watch_writes;
static atomic_uint watch_syncs;
static atomic_bool sync_fail_armed;
static atomic_bool meta_written;
static off_t meta_end;

static void __attribute__((constructor))
shim_init(void)
{
	real_pwrite = dlsym(RTLD_NEXT, "pwrite");
	real_pwritev = dlsym(RTLD_NEXT, "pwritev");
	real_write = dlsym(RTLD_NEXT, "write");
	real_writev = dlsym(RTLD_NEXT, "writev");
	real_ftruncate = dlsym(RTLD_NEXT, "ftruncate");
	real_fdatasync = dlsym(RTLD_NEXT, "fdatasync");
}

static bool
shim_watched(int fd)
{
	struct stat st;

	return (atomic_load(&watch_on) && fstat(fd, &st) == 0 &&
	    st.st_dev == watch_dev && st.st_ino == watch_ino);
}

static bool
shim_count(int fd)
{
	if (!shim_watched(fd))
		return (false);
	atomic_fetch_add(&watch_writes, 1);
	return (true);
}

ssize_t
pwrite(int fd, const void *buf, size_t n, off_t off)
{
	if (shim_count(fd) && off < meta_end && atomic_load(&sync_fail_armed))
		atomic_store(&meta_written, true);
	return (real_pwrite(fd, buf, n, off));
}

int
fdatasync(int fd)
{
	if (shim_watched(fd)) {
		atomic_fetch_add(&watch_syncs, 1);
		if (atomic_load(&meta_written) &&
		    atomic_exchange(&sync_fail_armed, false)) {
			errno = EIO;
			return (-1);
		}
	}
	return (real_fdatasync(fd));
}

ssize_t
pwritev(int fd, const struct iovec *iov, int cnt, off_t off)
{
	shim_count(fd);
	return (real_pwritev(fd, iov, cnt, off));
}

ssize_t
write(int fd, const void *buf, size_t n)
{
	shim_count(fd);
	return (real_write(fd, buf, n));
}

ssize_t
writev(int fd, const struct iovec *iov, int cnt)
{
	shim_count(fd);
	return (real_writev(fd, iov, cnt));
}

int
ftruncate(int fd, off_t len)
{
	shim_count(fd);
	return (real_ftruncate(fd, len));
}

static void
watch(const char *path)
{
	struct stat st;

	ATF_REQUIRE(stat(path, &st) == 0);
	watch_dev = st.st_dev;
	watch_ino = st.st_ino;
	atomic_store(&watch_writes, 0);
	atomic_store(&watch_syncs, 0);
	atomic_store(&watch_on, true);
}

/* Count the reader slots mdb_reader_list() shows for pid (or all, if 0). */
struct readers {
	pid_t	pid;
	int	n;
};

static int
reader_line(const char *msg, void *ctx)
{
	struct readers *r = ctx;
	int pid;

	if (sscanf(msg, "%d", &pid) == 1 && (r->pid == 0 || pid == r->pid))
		r->n++;
	return (0);
}

static int
readers(MDB_env *env, pid_t pid)
{
	struct readers r = { pid, 0 };

	ATF_REQUIRE(mdb_reader_list(env, reader_line, &r) >= 0);
	return (r.n);
}

/*
 * A writer killed while it holds the write mutex: the next writer's lock
 * returns EOWNERDEAD (a robust process-shared mutex in lock.mdb), LMDB
 * recovers, the dead writer's transaction is gone, and its reader slot is
 * reclaimed by the pid-lock check.
 */
ATF_TC_WITHOUT_HEAD(robust_mutex_killed_writer);
ATF_TC_BODY(robust_mutex_killed_writer, tc)
{
	MDB_env *env;
	char buf[16], c;
	int ready[2], status, dead;
	pid_t pid;

	lt_mkdir(LT_ENVDIR);
	/* Open before the child, so the lock region outlives it. */
	env = lt_open(LT_ENVDIR, 0, 0, 0, 0);
	lt_put(env, "committed", "1");
	ATF_REQUIRE(pipe(ready) == 0);

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		MDB_env *cenv;
		MDB_txn *rtxn, *wtxn;
		MDB_dbi dbi;
		MDB_val k = lt_val("uncommitted"), v = lt_val("1");

		/* Its own environment: the parent's is not used after fork. */
		if (mdb_env_create(&cenv) ||
		    mdb_env_open(cenv, LT_ENVDIR, MDB_NOTLS, 0600) ||
		    mdb_txn_begin(cenv, NULL, MDB_RDONLY, &rtxn) ||
		    mdb_txn_begin(cenv, NULL, 0, &wtxn) ||
		    mdb_dbi_open(wtxn, NULL, 0, &dbi) ||
		    mdb_put(wtxn, dbi, &k, &v, 0))
			_exit(1);
		(void)real_write(ready[1], "r", 1);
		for (;;)
			pause();
	}
	close(ready[1]);
	ATF_REQUIRE_EQ(read(ready[0], &c, 1), 1);
	ATF_REQUIRE_EQ(readers(env, pid), 1);
	ATF_REQUIRE(kill(pid, SIGKILL) == 0);
	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
	ATF_REQUIRE(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);

	/* The robust mutex is recovered, not a hang or MDB_PANIC. */
	lt_put(env, "after", "1");
	ATF_REQUIRE_EQ(lt_get(env, "committed", buf, sizeof(buf)), MDB_SUCCESS);
	ATF_REQUIRE_EQ(lt_get(env, "uncommitted", buf, sizeof(buf)),
	    MDB_NOTFOUND);
	ATF_REQUIRE_EQ(lt_get(env, "after", buf, sizeof(buf)), MDB_SUCCESS);
	/* The recovery cleared the dead reader; nothing is left to clear. */
	ATF_REQUIRE_EQ(readers(env, pid), 0);
	LT_OK(mdb_reader_check(env, &dead));
	ATF_REQUIRE_EQ(dead, 0);
	mdb_env_close(env);
}

/*
 * MDB_NOTLS: one thread opens several read transactions (each its own
 * reader slot), others use, reset and renew them, and a renewed
 * transaction sees a later commit.
 */
#define	NOTLS_TXNS	4

struct notls_arg {
	MDB_env		*env;
	MDB_txn		*txn;
	MDB_dbi		dbi;
	int		i;
	int		failed;
};

static void *
notls_use(void *p)
{
	struct notls_arg *a = p;
	char key[16], want[16];
	MDB_val k, v;

	snprintf(key, sizeof(key), "k%d", a->i);
	snprintf(want, sizeof(want), "v%d", a->i);
	k = lt_val(key);
	if (mdb_get(a->txn, a->dbi, &k, &v) || v.mv_size != strlen(want) ||
	    memcmp(v.mv_data, want, v.mv_size) != 0)
		a->failed = 1;
	mdb_txn_reset(a->txn);
	if (mdb_txn_renew(a->txn) || mdb_get(a->txn, a->dbi, &k, &v))
		a->failed = 1;
	mdb_txn_reset(a->txn);
	return (NULL);
}

static void *
notls_renew(void *p)
{
	struct notls_arg *a = p;
	MDB_val k = lt_val("late"), v;

	if (mdb_txn_renew(a->txn) || mdb_get(a->txn, a->dbi, &k, &v) ||
	    v.mv_size != 1 || *(char *)v.mv_data != 'L')
		a->failed = 1;
	return (NULL);
}

ATF_TC_WITHOUT_HEAD(notls_txns_across_threads);
ATF_TC_BODY(notls_txns_across_threads, tc)
{
	struct notls_arg a[NOTLS_TXNS];
	pthread_t thr[NOTLS_TXNS];
	MDB_env *env;
	MDB_txn *txn;
	MDB_dbi dbi;
	char key[16], val[16];
	int i;

	lt_mkdir(LT_ENVDIR);
	env = lt_open(LT_ENVDIR, MDB_NOTLS, NOTLS_TXNS + 1, 0, 0);
	for (i = 0; i < NOTLS_TXNS; i++) {
		snprintf(key, sizeof(key), "k%d", i);
		snprintf(val, sizeof(val), "v%d", i);
		lt_put(env, key, val);
	}
	LT_OK(mdb_txn_begin(env, NULL, MDB_RDONLY, &txn));
	LT_OK(mdb_dbi_open(txn, NULL, 0, &dbi));
	mdb_txn_abort(txn);

	/* All begun in this thread: only MDB_NOTLS allows that. */
	for (i = 0; i < NOTLS_TXNS; i++) {
		a[i] = (struct notls_arg){ .env = env, .dbi = dbi, .i = i };
		LT_OK(mdb_txn_begin(env, NULL, MDB_RDONLY, &a[i].txn));
	}
	ATF_REQUIRE_EQ(readers(env, getpid()), NOTLS_TXNS);
	for (i = 0; i < NOTLS_TXNS; i++)
		ATF_REQUIRE(pthread_create(&thr[i], NULL, notls_use, &a[i]) == 0);
	for (i = 0; i < NOTLS_TXNS; i++) {
		ATF_REQUIRE(pthread_join(thr[i], NULL) == 0);
		ATF_CHECK_EQ_MSG(a[i].failed, 0, "txn %d", i);
	}
	/* A reset transaction keeps its slot, and renews to the new snapshot. */
	ATF_REQUIRE_EQ(readers(env, getpid()), NOTLS_TXNS);
	lt_put(env, "late", "L");
	for (i = 0; i < NOTLS_TXNS; i++)
		ATF_REQUIRE(pthread_create(&thr[i], NULL, notls_renew, &a[i]) == 0);
	for (i = 0; i < NOTLS_TXNS; i++) {
		ATF_REQUIRE(pthread_join(thr[i], NULL) == 0);
		ATF_CHECK_EQ_MSG(a[i].failed, 0, "renew %d", i);
		mdb_txn_abort(a[i].txn);
	}
	/* Abort releases a MDB_NOTLS slot. */
	ATF_REQUIRE_EQ(readers(env, getpid()), 0);
	mdb_env_close(env);
}

/*
 * The renew re-check (mdb_txn_renew0(), ITS#7970) under preemption:
 * readers renew, read and reset in a loop while a writer commits, and a
 * parker suspends each reader in turn for two commits at a time
 * (pthread_suspend_np(3)), so a reader is stopped at arbitrary points of
 * its renew while the meta pages and freed pages turn over.  Each commit
 * writes "a" and "z" to its own transaction ID; filler keys between them
 * put the two in different leaves, so a copy of the meta mixing two
 * commits' roots can read them unequal ("torn").  The main signal is
 * "mislabeled": both equal, but not the ID of the transaction that read
 * them (a newer snapshot under an older ID).  A torn copy may also end in
 * an error, which "errors" counts.
 *
 * The pin is probabilistic in its red direction: without L0-4 it saw 14
 * and 2 mislabeled reads in its two red runs, and at about 2 per run a
 * build without the fix still passes one run about 13% of the time
 * (e^-2).  A single green run is not proof; L0-4 rests on three (E1-ON,
 * E2-ON, G-ON, 0 mislabeled in 18-58 million reads; together about 0.2%).
 * Keep the parks and reads counts printed below in every verdict.
 */
#define	RENEW_READERS	4
/* Each park spans two commits: every reader is parked about
 * RENEW_COMMITS / (2 * RENEW_READERS) times. */
#define	RENEW_COMMITS	4096
/* A commit here rewrites two leaves, their branch and the free database:
 * a few pages, rounded up. */
#define	RENEW_PAGES_PER_COMMIT	8
/* Filler keys between "a" and "z": two pages' worth of entries. */
#define	RENEW_FILLER_SIZE	64
#define	RENEW_FILLERS		(2 * getpagesize() / RENEW_FILLER_SIZE)

static struct {
	MDB_env		*env;
	MDB_dbi		dbi;
	pthread_mutex_t	mtx;
	pthread_cond_t	cv;
	uint64_t	commits;	/* under mtx */
	bool		writer_done;	/* under mtx */
	atomic_bool	stop;
	atomic_ulong	reads;
	atomic_ulong	torn;		/* a != z */
	atomic_ulong	mislabeled;	/* a == b != mdb_txn_id() */
	atomic_ulong	newer;		/* of those, a > mdb_txn_id() */
	atomic_ulong	errors;
	atomic_int	writer_rc;	/* the writer's failure, if any */
	unsigned long	parks;
} rn;

static void *
renew_writer(void *p __unused)
{
	MDB_txn *txn;
	MDB_val ka = lt_val("a"), kb = lt_val("z"), v;
	uint64_t id;
	int i, rc;

	for (i = 0; i < RENEW_COMMITS; i++) {
		if ((rc = mdb_txn_begin(rn.env, NULL, 0, &txn)) != 0) {
			atomic_store(&rn.writer_rc, rc);
			atomic_fetch_add(&rn.errors, 1);
			break;
		}
		id = mdb_txn_id(txn);
		v.mv_size = sizeof(id);
		v.mv_data = &id;
		if ((rc = mdb_put(txn, rn.dbi, &ka, &v, 0)) != 0 ||
		    (rc = mdb_put(txn, rn.dbi, &kb, &v, 0)) != 0 ||
		    (rc = mdb_txn_commit(txn)) != 0) {
			atomic_store(&rn.writer_rc, rc);
			atomic_fetch_add(&rn.errors, 1);
			break;
		}
		pthread_mutex_lock(&rn.mtx);
		rn.commits++;
		pthread_cond_broadcast(&rn.cv);
		pthread_mutex_unlock(&rn.mtx);
	}
	pthread_mutex_lock(&rn.mtx);
	rn.writer_done = true;
	pthread_cond_broadcast(&rn.cv);
	pthread_mutex_unlock(&rn.mtx);
	return (NULL);
}

static void *
renew_reader(void *p)
{
	MDB_txn *txn = p;
	MDB_val ka = lt_val("a"), kb = lt_val("z"), va, vb;
	uint64_t a, b;

	while (!atomic_load(&rn.stop)) {
		if (mdb_txn_renew(txn) || mdb_get(txn, rn.dbi, &ka, &va) ||
		    mdb_get(txn, rn.dbi, &kb, &vb) || va.mv_size != sizeof(a) ||
		    vb.mv_size != sizeof(b)) {
			atomic_fetch_add(&rn.errors, 1);
			mdb_txn_reset(txn);
			continue;
		}
		memcpy(&a, va.mv_data, sizeof(a));
		memcpy(&b, vb.mv_data, sizeof(b));
		if (a != b)
			atomic_fetch_add(&rn.torn, 1);
		else if (a != mdb_txn_id(txn)) {
			atomic_fetch_add(&rn.mislabeled, 1);
			if (a > mdb_txn_id(txn))
				atomic_fetch_add(&rn.newer, 1);
		}
		atomic_fetch_add(&rn.reads, 1);
		mdb_txn_reset(txn);
	}
	return (NULL);
}

static void *
renew_parker(void *p)
{
	pthread_t *rthr = p;
	uint64_t until;
	int i;

	pthread_mutex_lock(&rn.mtx);
	for (i = 0; !rn.writer_done; i = (i + 1) % RENEW_READERS) {
		pthread_mutex_unlock(&rn.mtx);
		if (pthread_suspend_np(rthr[i]) != 0) {
			atomic_fetch_add(&rn.errors, 1);
			return (NULL);
		}
		pthread_mutex_lock(&rn.mtx);
		until = rn.commits + 2;
		while (rn.commits < until && !rn.writer_done)
			pthread_cond_wait(&rn.cv, &rn.mtx);
		pthread_mutex_unlock(&rn.mtx);
		if (pthread_resume_np(rthr[i]) != 0)
			atomic_fetch_add(&rn.errors, 1);
		rn.parks++;
		pthread_mutex_lock(&rn.mtx);
	}
	pthread_mutex_unlock(&rn.mtx);
	return (NULL);
}

ATF_TC(renew_recheck_under_preemption);
ATF_TC_HEAD(renew_recheck_under_preemption, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MDB_NOTLS readers parked inside renew while commits turn the "
	    "meta pages over still read a consistent, correctly labelled "
	    "snapshot (L0-4)");
}
ATF_TC_BODY(renew_recheck_under_preemption, tc)
{
	pthread_t writer, parker, rthr[RENEW_READERS];
	MDB_txn *txns[RENEW_READERS], *txn;
	MDB_val ka = lt_val("a"), kb = lt_val("z"), v;
	uint64_t id;
	int i;

	lt_mkdir(LT_ENVDIR);
	/* The lazy class: commits without fsync, so they come fast. */
	/* Map room for every commit's pages: a parked reader pins the
	 * snapshot it started from, so freed pages wait for it. */
	rn.env = lt_open(LT_ENVDIR, MDB_NOTLS | MDB_NOSYNC,
	    RENEW_READERS + 1, 0,
	    (size_t)RENEW_COMMITS * RENEW_PAGES_PER_COMMIT * getpagesize());
	pthread_mutex_init(&rn.mtx, NULL);
	pthread_cond_init(&rn.cv, NULL);
	LT_OK(mdb_txn_begin(rn.env, NULL, 0, &txn));
	LT_OK(mdb_dbi_open(txn, NULL, 0, &rn.dbi));
	id = mdb_txn_id(txn);
	v.mv_size = sizeof(id);
	v.mv_data = &id;
	LT_OK(mdb_put(txn, rn.dbi, &ka, &v, 0));
	LT_OK(mdb_put(txn, rn.dbi, &kb, &v, 0));
	for (i = 0; i < RENEW_FILLERS; i++) {
		char fk[16], fv[RENEW_FILLER_SIZE];
		MDB_val k, fval;

		snprintf(fk, sizeof(fk), "m%05d", i);
		memset(fv, 'f', sizeof(fv));
		k = lt_val(fk);
		fval.mv_size = sizeof(fv);
		fval.mv_data = fv;
		LT_OK(mdb_put(txn, rn.dbi, &k, &fval, 0));
	}
	LT_OK(mdb_txn_commit(txn));
	{
		/* "a" and "z" sit in different leaves. */
		MDB_envinfo info;
		MDB_val va, vz;
		size_t ps = getpagesize();

		LT_OK(mdb_env_info(rn.env, &info));
		LT_OK(mdb_txn_begin(rn.env, NULL, MDB_RDONLY, &txn));
		LT_OK(mdb_get(txn, rn.dbi, &ka, &va));
		LT_OK(mdb_get(txn, rn.dbi, &kb, &vz));
		ATF_REQUIRE((((char *)va.mv_data - (char *)info.me_mapaddr) / ps) !=
		    (((char *)vz.mv_data - (char *)info.me_mapaddr) / ps));
		mdb_txn_abort(txn);
	}

	for (i = 0; i < RENEW_READERS; i++) {
		LT_OK(mdb_txn_begin(rn.env, NULL, MDB_RDONLY, &txns[i]));
		mdb_txn_reset(txns[i]);
		ATF_REQUIRE(pthread_create(&rthr[i], NULL, renew_reader,
		    txns[i]) == 0);
	}
	ATF_REQUIRE(pthread_create(&writer, NULL, renew_writer, NULL) == 0);
	ATF_REQUIRE(pthread_create(&parker, NULL, renew_parker, rthr) == 0);
	ATF_REQUIRE(pthread_join(writer, NULL) == 0);
	ATF_REQUIRE(pthread_join(parker, NULL) == 0);
	atomic_store(&rn.stop, true);
	for (i = 0; i < RENEW_READERS; i++) {
		ATF_REQUIRE(pthread_join(rthr[i], NULL) == 0);
		mdb_txn_abort(txns[i]);
	}
	printf("commits %ju parks %lu reads %lu torn %lu mislabeled %lu "
	    "(newer %lu) errors %lu writer %s\n", (uintmax_t)rn.commits, rn.parks,
	    atomic_load(&rn.reads), atomic_load(&rn.torn),
	    atomic_load(&rn.mislabeled), atomic_load(&rn.newer),
	    atomic_load(&rn.errors),
	    mdb_strerror(atomic_load(&rn.writer_rc)));
	ATF_REQUIRE_EQ(rn.commits, RENEW_COMMITS);
	ATF_CHECK(rn.parks > 0);
	ATF_CHECK(atomic_load(&rn.reads) > 0);
	ATF_CHECK_EQ(atomic_load(&rn.errors), 0);
	ATF_CHECK_EQ(atomic_load(&rn.torn), 0);
	/*
	 * A snapshot newer than its ID: LMDB 1.0.3's re-check covered the
	 * reader slot, not the meta page (local change L0-4,
	 * 5bsd-issues/2026-12-05-lmdb-renew-meta-slot-overwritten-under-
	 * parked-reader.md).
	 */
	ATF_CHECK_EQ(atomic_load(&rn.mislabeled), 0);
	mdb_env_close(rn.env);
}

/*
 * The open writes nothing to data.mdb (mapped-state design 6.4): neither
 * mdb_env_openat() of an existing environment, with or without
 * MDB_PREVSNAPSHOT, nor a read transaction, nor the close; nor the pread
 * verifier and reader.  The shim first proves that it sees liblmdb's
 * writes.
 */
ATF_TC_WITHOUT_HEAD(openat_writes_nothing);
ATF_TC_BODY(openat_writes_nothing, tc)
{
	static const unsigned int flags[] = { 0, MDB_PREVSNAPSHOT };
	MDB_verify_report rep;
	MDB_env *env;
	char buf[16];
	size_t len;
	unsigned int i;
	int dirfd, fd;

	lt_mkdir(LT_ENVDIR);
	env = lt_open(LT_ENVDIR, 0, 0, 0, 0);
	lt_put(env, "k", "v1");
	mdb_env_close(env);

	watch(LT_DATA);
	env = lt_open(LT_ENVDIR, 0, 0, 0, 0);
	lt_put(env, "k", "v2");
	mdb_env_close(env);
	ATF_REQUIRE_MSG(atomic_load(&watch_writes) > 0,
	    "the shim saw no commit write");

	for (i = 0; i < nitems(flags); i++) {
		atomic_store(&watch_writes, 0);
		ATF_REQUIRE((dirfd = open(LT_ENVDIR, O_DIRECTORY)) >= 0);
		LT_OK(mdb_env_create(&env));
		LT_OK(mdb_env_openat(env, dirfd, flags[i], 0600));
		ATF_REQUIRE_EQ(lt_get(env, "k", buf, sizeof(buf)), MDB_SUCCESS);
		ATF_CHECK_STREQ(buf, flags[i] ? "v1" : "v2");
		mdb_env_close(env);
		close(dirfd);
		ATF_CHECK_EQ_MSG(atomic_load(&watch_writes), 0,
		    "flags %#x: %u writes", flags[i],
		    atomic_load(&watch_writes));
	}

	atomic_store(&watch_writes, 0);
	ATF_REQUIRE((fd = open(LT_DATA, O_RDONLY)) >= 0);
	LT_OK(mdb_env_verify_fd(fd, 0, MDB_VERIFY_META_LATEST, &rep));
	LT_OK(mdb_env_verify_fd(fd, 0, MDB_VERIFY_META_PREV, &rep));
	LT_OK(mdb_env_read_fd(fd, 0, MDB_VERIFY_META_LATEST, NULL, "k", 1,
	    buf, sizeof(buf), &len));
	close(fd);
	ATF_CHECK_EQ(atomic_load(&watch_writes), 0);
	atomic_store(&watch_on, false);
}

/*
 * L0-5: the first commit after an MDB_PREVSNAPSHOT open is the newest
 * snapshot, for readers and for the next writer.  Upstream left
 * mti_txnid at the older meta (mdb_env_share_locks() picked it while
 * PREVSNAPSHOT was still set): a reader saw the abandoned older snapshot,
 * and the next commit began from it under the same txnid, overwriting the
 * first commit's meta, so that commit was lost.
 */
ATF_TC_WITHOUT_HEAD(prevsnapshot_first_commit_kept);
ATF_TC_BODY(prevsnapshot_first_commit_kept, tc)
{
	MDB_env *env;
	char buf[16];

	lt_mkdir(LT_ENVDIR);
	env = lt_open(LT_ENVDIR, 0, 0, 0, 0);
	lt_put(env, "a", "1");
	lt_put(env, "b", "2");		/* the snapshot given up */
	mdb_env_close(env);
	env = lt_open(LT_ENVDIR, MDB_PREVSNAPSHOT, 0, 0, 0);
	LT_RC(MDB_NOTFOUND, lt_get(env, "b", buf, sizeof(buf)));
	lt_put(env, "c", "3");		/* the first commit */
	/* A reader now sees it. */
	LT_OK(lt_get(env, "c", buf, sizeof(buf)));
	ATF_CHECK_STREQ(buf, "3");
	lt_put(env, "d", "4");		/* the next commit keeps it */
	LT_OK(lt_get(env, "c", buf, sizeof(buf)));
	mdb_env_close(env);
	env = lt_open(LT_ENVDIR, 0, 0, 0, 0);
	LT_OK(lt_get(env, "c", buf, sizeof(buf)));
	ATF_CHECK_STREQ(buf, "3");
	LT_OK(lt_get(env, "d", buf, sizeof(buf)));
	ATF_CHECK_STREQ(buf, "4");
	LT_RC(MDB_NOTFOUND, lt_get(env, "b", buf, sizeof(buf)));
	mdb_env_close(env);
}

/* mdb_env_openat() refuses MDB_NOSUBDIR and bad descriptors, and does not
 * keep the directory descriptor. */
ATF_TC_WITHOUT_HEAD(openat_args);
ATF_TC_BODY(openat_args, tc)
{
	MDB_env *env;
	char buf[16];
	int dirfd;

	lt_mkdir(LT_ENVDIR);
	ATF_REQUIRE((dirfd = open(LT_ENVDIR, O_DIRECTORY)) >= 0);
	LT_OK(mdb_env_create(&env));
	LT_RC(EINVAL, mdb_env_openat(env, dirfd, MDB_NOSUBDIR, 0600));
	LT_RC(EINVAL, mdb_env_openat(env, -1, 0, 0600));
	LT_RC(EINVAL, mdb_env_openat(env, AT_FDCWD, 0, 0600));
	LT_OK(mdb_env_openat(env, dirfd, 0, 0600));
	ATF_REQUIRE(close(dirfd) == 0);
	lt_put(env, "k", "v");
	ATF_REQUIRE_EQ(lt_get(env, "k", buf, sizeof(buf)), MDB_SUCCESS);
	mdb_env_close(env);
	ATF_REQUIRE(access(LT_ENVDIR "/data.mdb", F_OK) == 0);
	ATF_REQUIRE(access(LT_ENVDIR "/lock.mdb", F_OK) == 0);
}

/*
 * Capability mode with exactly the rights of the mapped-state design 7.3
 * on the directory descriptor: create, write, read and reopen.
 */
enum capmode_mmap { CM_MMAP_RW, CM_MMAP_R, CM_NO_MMAP };

static void
capmode_rights(cap_rights_t *r, enum capmode_mmap m)
{
	cap_rights_init(r, CAP_LOOKUP, CAP_CREATE, CAP_MKDIRAT,
	    CAP_READ, CAP_WRITE, CAP_PREAD, CAP_PWRITE,
	    CAP_FTRUNCATE, CAP_FSTAT, CAP_FSTATFS, CAP_FSYNC,
	    CAP_FLOCK, CAP_FCNTL,
	    CAP_RENAMEAT_SOURCE, CAP_RENAMEAT_TARGET, CAP_UNLINKAT);
	if (m == CM_MMAP_RW)
		cap_rights_set(r, CAP_MMAP_RW);
	else if (m == CM_MMAP_R)
		cap_rights_set(r, CAP_MMAP_R);
}

/* Run in a forked child (cap_enter(2) cannot be undone): the error, or 0. */
static int
capmode_child(enum capmode_mmap m)
{
	cap_rights_t r;
	MDB_env *env;
	MDB_txn *txn;
	MDB_dbi dbi;
	MDB_val k = lt_val("cap"), v = lt_val("ok"), g;
	int dirfd, rc, pass;

	if ((dirfd = open(LT_ENVDIR, O_DIRECTORY)) < 0)
		return (errno);
	capmode_rights(&r, m);
	if (cap_rights_limit(dirfd, &r) != 0 || cap_enter() != 0)
		return (errno);
	/* Create, then reopen the existing environment. */
	for (pass = 0; pass < 2; pass++) {
		if ((rc = mdb_env_create(&env)) != 0)
			return (rc);
		if ((rc = mdb_env_openat(env, dirfd, MDB_NOTLS, 0600)) != 0)
			return (rc);
		if (pass == 0 &&
		    ((rc = mdb_txn_begin(env, NULL, 0, &txn)) != 0 ||
		    (rc = mdb_dbi_open(txn, NULL, 0, &dbi)) != 0 ||
		    (rc = mdb_put(txn, dbi, &k, &v, 0)) != 0 ||
		    (rc = mdb_txn_commit(txn)) != 0))
			return (rc);
		if ((rc = mdb_txn_begin(env, NULL, MDB_RDONLY, &txn)) != 0 ||
		    (rc = mdb_dbi_open(txn, NULL, 0, &dbi)) != 0 ||
		    (rc = mdb_get(txn, dbi, &k, &g)) != 0)
			return (rc);
		if (g.mv_size != 2 || memcmp(g.mv_data, "ok", 2) != 0)
			return (MDB_CORRUPTED);
		mdb_txn_abort(txn);
		if ((rc = mdb_reader_check(env, NULL)) != 0)
			return (rc);
		mdb_env_close(env);
	}
	return (0);
}

static int
capmode_run(enum capmode_mmap m)
{
	int status;
	pid_t pid;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		int rc = capmode_child(m);

		/* LMDB's own errors are negative: name them, exit 255. */
		if (rc != 0)
			fprintf(stderr, "capability-mode child: %s\n",
			    mdb_strerror(rc));
		_exit(rc > 0 && rc < 255 ? rc : rc == 0 ? 0 : 255);
	}
	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
	ATF_REQUIRE(WIFEXITED(status));
	return (WEXITSTATUS(status));
}

ATF_TC_WITHOUT_HEAD(capmode_openat);
ATF_TC_BODY(capmode_openat, tc)
{
	MDB_env *env;
	char buf[16];
	int rc;

	lt_mkdir(LT_ENVDIR);
	rc = capmode_run(CM_MMAP_RW);
	ATF_REQUIRE_MSG(rc == 0, "capability-mode child: %d (%s)", rc,
	    strerror(rc));
	env = lt_open(LT_ENVDIR, 0, 0, 0, 0);
	ATF_REQUIRE_EQ(lt_get(env, "cap", buf, sizeof(buf)), MDB_SUCCESS);
	ATF_CHECK_STREQ(buf, "ok");
	mdb_env_close(env);
}

/*
 * Rights are bits: CAP_MMAP_R with CAP_WRITE holds every bit of
 * CAP_MMAP_W, so the design's list with CAP_MMAP_R in place of
 * CAP_MMAP_RW still maps lock.mdb read-write and opens.  Without CAP_MMAP
 * the maps are refused, and so is the open.  The data map stays read-only
 * because LMDB maps it so (no MDB_WRITEMAP), not because of the rights.
 */
ATF_TC_WITHOUT_HEAD(capmode_openat_mmap_rights);
ATF_TC_BODY(capmode_openat_mmap_rights, tc)
{
	int rc;

	lt_mkdir(LT_ENVDIR);
	rc = capmode_run(CM_NO_MMAP);
	ATF_REQUIRE_MSG(rc == ENOTCAPABLE, "without CAP_MMAP: %d (%s)",
	    rc, strerror(rc));
	rc = capmode_run(CM_MMAP_R);
	ATF_REQUIRE_MSG(rc == 0, "CAP_MMAP_R and CAP_WRITE: %d (%s)",
	    rc, strerror(rc));
}

/*
 * FreeBSD shared memory objects, memfd_create(2) ones included, refuse
 * fcntl(2) record locks (no DFLAG_RECLOCK): the reason mdb_env_openfd()
 * takes none.
 */
ATF_TC_WITHOUT_HEAD(shm_refuses_record_locks);
ATF_TC_BODY(shm_refuses_record_locks, tc)
{
	struct flock fl = { .l_type = F_WRLCK, .l_whence = SEEK_SET,
	    .l_start = 0, .l_len = 1 };
	int fd, i;

	for (i = 0; i < 2; i++) {
		fd = i ? memfd_create("lmdb_open_test", MFD_CLOEXEC) :
		    shm_open(SHM_ANON, O_RDWR, 0600);
		ATF_REQUIRE(fd >= 0);
		fl.l_type = F_WRLCK;
		ATF_REQUIRE(fcntl(fd, F_SETLK, &fl) == -1);
		ATF_CHECK_EQ(errno, EBADF);
		fl.l_type = F_WRLCK;
		ATF_REQUIRE(fcntl(fd, F_GETLK, &fl) == -1);
		ATF_CHECK_EQ(errno, EBADF);
		close(fd);
	}
}

/* An anonymous store object: grows when written past its end. */
static int
anon_object(void)
{
	return (memfd_create("lmdb_open_test", MFD_CLOEXEC));
}

static bool
fd_open(int fd)
{
	return (fcntl(fd, F_GETFD) != -1);
}

/*
 * An anonymous environment on two memfd_create(2) objects: it works,
 * keeps its readers to itself, and owns the descriptors (closed at
 * mdb_env_close()).
 */
ATF_TC_WITHOUT_HEAD(openfd_anon);
ATF_TC_BODY(openfd_anon, tc)
{
	MDB_env *env;
	MDB_txn *r1, *r2;
	char buf[16], key[16], val[16];
	int dfd, lfd, i, dead;

	ATF_REQUIRE((dfd = anon_object()) >= 0);
	ATF_REQUIRE((lfd = anon_object()) >= 0);
	LT_OK(mdb_env_create(&env));
	LT_OK(mdb_env_set_maxreaders(env, 3));
	LT_OK(mdb_env_openfd(env, dfd, lfd, MDB_NOSYNC | MDB_NOTLS));
	/* Rewrite 8 keys many times: commits reuse freed pages. */
	for (i = 0; i < 64; i++) {
		snprintf(key, sizeof(key), "k%d", i % 8);
		snprintf(val, sizeof(val), "v%d", i);
		lt_put(env, key, val);
	}
	ATF_REQUIRE_EQ(lt_get(env, "k7", buf, sizeof(buf)), MDB_SUCCESS);
	ATF_CHECK_STREQ(buf, "v63");
	LT_OK(mdb_txn_begin(env, NULL, MDB_RDONLY, &r1));
	LT_OK(mdb_txn_begin(env, NULL, MDB_RDONLY, &r2));
	ATF_CHECK_EQ(readers(env, getpid()), 2);
	LT_OK(mdb_reader_check(env, &dead));
	ATF_CHECK_EQ(dead, 0);
	mdb_txn_abort(r1);
	mdb_txn_abort(r2);
	ATF_REQUIRE(fd_open(dfd) && fd_open(lfd));
	mdb_env_close(env);
	ATF_CHECK(!fd_open(dfd));
	ATF_CHECK(!fd_open(lfd));
}

/* Without MDB_NOSYNC a commit asks for fdatasync(2), which a shared memory
 * object refuses. */
ATF_TC_WITHOUT_HEAD(openfd_shm_sync_refused);
ATF_TC_BODY(openfd_shm_sync_refused, tc)
{
	MDB_env *env;
	MDB_txn *txn;
	MDB_dbi dbi;
	MDB_val k = lt_val("k"), v = lt_val("v");
	int dfd, lfd;

	ATF_REQUIRE((dfd = anon_object()) >= 0);
	ATF_REQUIRE((lfd = anon_object()) >= 0);
	LT_OK(mdb_env_create(&env));
	LT_OK(mdb_env_openfd(env, dfd, lfd, 0));
	LT_OK(mdb_txn_begin(env, NULL, 0, &txn));
	LT_OK(mdb_dbi_open(txn, NULL, 0, &dbi));
	LT_OK(mdb_put(txn, dbi, &k, &v, 0));
	LT_RC(EINVAL, mdb_txn_commit(txn));
	mdb_env_close(env);
}

/* A refused mdb_env_openfd() still consumes the descriptors. */
ATF_TC_WITHOUT_HEAD(openfd_refusal_consumes);
ATF_TC_BODY(openfd_refusal_consumes, tc)
{
	static const unsigned int bad[] = { MDB_RDONLY, MDB_NOLOCK,
	    MDB_NOSUBDIR, MDB_PREVSNAPSHOT | MDB_NOSYNC };
	MDB_env *env;
	unsigned int i;
	int dfd, lfd;

	for (i = 0; i < nitems(bad); i++) {
		ATF_REQUIRE((dfd = anon_object()) >= 0);
		ATF_REQUIRE((lfd = anon_object()) >= 0);
		LT_OK(mdb_env_create(&env));
		LT_RC(EINVAL, mdb_env_openfd(env, dfd, lfd, bad[i]));
		ATF_CHECK(!fd_open(dfd));
		ATF_CHECK(!fd_open(lfd));
		mdb_env_close(env);
	}
	ATF_REQUIRE((dfd = anon_object()) >= 0);
	LT_OK(mdb_env_create(&env));
	LT_RC(EINVAL, mdb_env_openfd(env, dfd, dfd, MDB_NOSYNC));
	ATF_CHECK(!fd_open(dfd));
	mdb_env_close(env);
	/* One object behind two descriptors. */
	ATF_REQUIRE((dfd = anon_object()) >= 0);
	ATF_REQUIRE((lfd = dup(dfd)) >= 0);
	LT_OK(mdb_env_create(&env));
	LT_RC(EINVAL, mdb_env_openfd(env, dfd, lfd, MDB_NOSYNC));
	ATF_CHECK(!fd_open(dfd));
	ATF_CHECK(!fd_open(lfd));
	mdb_env_close(env);
}

/*
 * A failure inside the open, after mdb_fopen() took both descriptors: a
 * data object of garbage is MDB_INVALID, both descriptors are closed, and
 * mdb_env_close() afterwards is harmless.
 */
ATF_TC_WITHOUT_HEAD(openfd_failure_after_takeover);
ATF_TC_BODY(openfd_failure_after_takeover, tc)
{
	MDB_env *env;
	char *junk;
	size_t len = 2 * (size_t)getpagesize();
	int dfd, lfd;

	ATF_REQUIRE((junk = malloc(len)) != NULL);
	memset(junk, 0xa5, len);
	ATF_REQUIRE((dfd = anon_object()) >= 0);
	ATF_REQUIRE((lfd = anon_object()) >= 0);
	ATF_REQUIRE_EQ(pwrite(dfd, junk, len, 0), (ssize_t)len);
	free(junk);
	LT_OK(mdb_env_create(&env));
	LT_RC(MDB_INVALID, mdb_env_openfd(env, dfd, lfd, MDB_NOSYNC));
	ATF_CHECK(!fd_open(dfd));
	ATF_CHECK(!fd_open(lfd));
	mdb_env_close(env);
}

/*
 * The meta page's two database records, last page and transaction ID in
 * an LMDB 1.0 data file (lmdb_verify_test.c pins the whole layout; the case
 * below cross-checks the last two against mdb_env_info()).
 */
#define	MM_DBS		(2 * sizeof(size_t) + 8 + 8 + sizeof(void *) + \
			    sizeof(size_t))
#define	MM_DBS_SIZE	(2 * (8 + 5 * sizeof(size_t)))
#define	MM_LAST		(MM_DBS + MM_DBS_SIZE)
#define	MM_TXNID	(MM_LAST + sizeof(size_t))

struct meta_slot {
	unsigned char	dbs[MM_DBS_SIZE];
	size_t		last;
	size_t		txnid;
};

static void
meta_slot(int fd, unsigned int psize, unsigned int slot, struct meta_slot *m)
{
	off_t base = (off_t)slot * psize;

	ATF_REQUIRE_EQ(pread(fd, m->dbs, sizeof(m->dbs), base + MM_DBS),
	    (ssize_t)sizeof(m->dbs));
	ATF_REQUIRE_EQ(pread(fd, &m->last, sizeof(m->last), base + MM_LAST),
	    (ssize_t)sizeof(m->last));
	ATF_REQUIRE_EQ(pread(fd, &m->txnid, sizeof(m->txnid), base + MM_TXNID),
	    (ssize_t)sizeof(m->txnid));
}

/*
 * An #mdb_env_openfd() environment has no O_DSYNC descriptor: the meta
 * page goes out with pwrite(2) on the data descriptor, then fdatasync(2).
 * When that sync fails, the commit fails as an O_DSYNC write would (local
 * change L0-2, "meta_restore"): EIO, and the environment unusable
 * (MDB_PANIC).  The slot gets upstream's partial restore: its old
 * transaction ID and last page, so it can never be the newest meta, with
 * the failed commit's database records, so it no longer describes the
 * snapshot it held.  The newest meta, the last good commit, verifies; the
 * older slot does not, as after a failed O_DSYNC meta write.  Regular
 * files: a memory object refuses fdatasync(2) before the meta is written
 * (openfd_shm_sync_refused).
 */
ATF_TC_WITHOUT_HEAD(openfd_meta_sync_failure_restores);
ATF_TC_BODY(openfd_meta_sync_failure_restores, tc)
{
	MDB_verify_report rep;
	MDB_envinfo info;
	MDB_stat st;
	MDB_env *env;
	MDB_txn *txn;
	MDB_dbi dbi;
	MDB_val k = lt_val("k"), v = lt_val("v-failed");
	char key[16], val[16];
	struct meta_slot cur, old, now;
	unsigned int psize, slot;
	int rc;
	int dfd, lfd, fd, i;

	ATF_REQUIRE((dfd = open("data.mdb", O_RDWR | O_CREAT | O_CLOEXEC,
	    0600)) >= 0);
	ATF_REQUIRE((lfd = open("lock.mdb", O_RDWR | O_CREAT | O_CLOEXEC,
	    0600)) >= 0);
	LT_OK(mdb_env_create(&env));
	LT_OK(mdb_env_openfd(env, dfd, lfd, 0));
	for (i = 0; i < 4; i++) {
		snprintf(key, sizeof(key), "k%d", i);
		snprintf(val, sizeof(val), "v%d", i);
		lt_put(env, key, val);
	}
	LT_OK(mdb_env_stat(env, &st));
	psize = st.ms_psize;
	LT_OK(mdb_env_info(env, &info));

	ATF_REQUIRE((fd = open("data.mdb", O_RDONLY | O_CLOEXEC)) >= 0);
	/* The last commit's slot: the offsets are right. */
	meta_slot(fd, psize, info.me_last_txnid & 1, &cur);
	ATF_REQUIRE_EQ(cur.txnid, info.me_last_txnid);
	ATF_REQUIRE_EQ(cur.last, info.me_last_pgno);
	/* The slot the next commit writes, and what it holds now. */
	slot = (info.me_last_txnid + 1) & 1;
	meta_slot(fd, psize, slot, &old);
	ATF_REQUIRE_EQ(old.txnid, info.me_last_txnid - 1);
	LT_OK(mdb_env_verify_fd(fd, 0, MDB_VERIFY_META_PREV, &rep));
	ATF_REQUIRE_EQ(rep.mvr_txnid, old.txnid);

	watch("data.mdb");
	meta_end = 2 * (off_t)psize;
	atomic_store(&meta_written, false);
	atomic_store(&sync_fail_armed, true);
	LT_OK(mdb_txn_begin(env, NULL, 0, &txn));
	LT_OK(mdb_dbi_open(txn, NULL, 0, &dbi));
	LT_OK(mdb_put(txn, dbi, &k, &v, 0));
	LT_RC(EIO, mdb_txn_commit(txn));
	atomic_store(&watch_on, false);
	ATF_CHECK(atomic_load(&meta_written));
	ATF_CHECK(!atomic_load(&sync_fail_armed));
	/* The data sync, then the meta sync that failed. */
	ATF_CHECK_EQ(atomic_load(&watch_syncs), 2);

	/* The old transaction ID and last page are back in the slot, under
	 * the failed commit's database records (upstream's restore writes
	 * back only those two fields). */
	meta_slot(fd, psize, slot, &now);
	ATF_CHECK_EQ_MSG(now.txnid, old.txnid, "slot %u txnid %zu, was %zu",
	    slot, now.txnid, old.txnid);
	ATF_CHECK_EQ_MSG(now.last, old.last, "slot %u last page %zu, was %zu",
	    slot, now.last, old.last);
	ATF_CHECK(memcmp(now.dbs, old.dbs, sizeof(now.dbs)) != 0);
	/* The environment is unusable. */
	LT_RC(MDB_PANIC, mdb_txn_begin(env, NULL, MDB_RDONLY, &txn));
	mdb_env_close(env);

	/* The newest meta is the last good commit, and verifies. */
	LT_OK(mdb_env_verify_fd(fd, 0, MDB_VERIFY_META_LATEST, &rep));
	ATF_CHECK_EQ(rep.mvr_txnid, info.me_last_txnid);
	/* The restored slot no longer describes a snapshot. */
	rc = mdb_env_verify_fd(fd, 0, MDB_VERIFY_META_PREV, &rep);
	printf("restored slot %u: %s reason %d pgno %jd\n", slot,
	    rc ? mdb_strerror(rc) : "ok", rep.mvr_reason,
	    (intmax_t)rep.mvr_pgno);
	ATF_CHECK_EQ(rc, MDB_CORRUPTED);
	close(fd);

	/* A fresh open sees the last good commit. */
	ATF_REQUIRE((dfd = open("data.mdb", O_RDWR | O_CLOEXEC)) >= 0);
	ATF_REQUIRE((lfd = open("lock.mdb", O_RDWR | O_CLOEXEC)) >= 0);
	LT_OK(mdb_env_create(&env));
	LT_OK(mdb_env_openfd(env, dfd, lfd, 0));
	ATF_CHECK_EQ(lt_get(env, "k", val, sizeof(val)), MDB_NOTFOUND);
	ATF_REQUIRE_EQ(lt_get(env, "k3", val, sizeof(val)), MDB_SUCCESS);
	ATF_CHECK_STREQ(val, "v3");
	mdb_env_close(env);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, robust_mutex_killed_writer);
	ATF_TP_ADD_TC(tp, notls_txns_across_threads);
	ATF_TP_ADD_TC(tp, renew_recheck_under_preemption);
	ATF_TP_ADD_TC(tp, openat_writes_nothing);
	ATF_TP_ADD_TC(tp, openat_args);
	ATF_TP_ADD_TC(tp, capmode_openat);
	ATF_TP_ADD_TC(tp, capmode_openat_mmap_rights);
	ATF_TP_ADD_TC(tp, shm_refuses_record_locks);
	ATF_TP_ADD_TC(tp, openfd_anon);
	ATF_TP_ADD_TC(tp, openfd_shm_sync_refused);
	ATF_TP_ADD_TC(tp, openfd_refusal_consumes);
	ATF_TP_ADD_TC(tp, openfd_failure_after_takeover);
	ATF_TP_ADD_TC(tp, openfd_meta_sync_failure_restores);
	ATF_TP_ADD_TC(tp, prevsnapshot_first_commit_kept);

	return (atf_no_error());
}
