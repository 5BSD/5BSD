/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * The open ladder (mapped-state design rev 2.2.1, sections 6.4 and 6.5),
 * under a shim that enforces its rule (H-A): nothing is written into the
 * existing data file before a verify of it passes.
 *
 * The shim interposes the libc write paths, mmap(2), and the LMDB entry
 * points libmapstate calls.  While armed (from before mapstate_open()
 * until a verify returns success, or until the open returns on the clean
 * path), it records as a violation any write, pwrite, writev, pwritev or
 * ftruncate of the store's existing data.mdb, any LMDB write transaction
 * on it, and any mapping of it before mdb_env_openat() (so the ladder
 * reads only with pread).  A rebuild makes its store in a new file, which
 * the shim does not guard.
 *
 * Crashes are a child process that ends without mapstate_close(); other
 * boots and file systems are the epoch file's fields rewritten (its CRC
 * recomputed), as a crash or a reboot would leave them.
 */

#include <sys/param.h>
#include <sys/event.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/procdesc.h>
#include <sys/uio.h>

#include <dlfcn.h>
#include <limits.h>
#include <poll.h>

#include "mapstate_test.h"

static struct {
	bool	armed;
	bool	guard;
	bool	openat_done;
	dev_t	dev;
	ino_t	ino;
	int	violations;
	char	what[256];
	int	verify_calls;
	int	verify_ok;
	int	fstat_fail_at;	/* fail this fstat of data.mdb by libmapstate */
	int	fstat_calls;
} shim;

static ssize_t (*real_pwrite)(int, const void *, size_t, off_t);
static ssize_t (*real_pwritev)(int, const struct iovec *, int, off_t);
static ssize_t (*real_write)(int, const void *, size_t);
static ssize_t (*real_writev)(int, const struct iovec *, int);
static int (*real_ftruncate)(int, off_t);
static void *(*real_mmap)(void *, size_t, int, int, int, off_t);
static int (*real_mdb_txn_begin)(MDB_env *, MDB_txn *, unsigned int,
    MDB_txn **);
static int (*real_mdb_env_verify_fd)(mdb_filehandle_t, unsigned int,
    unsigned int, MDB_verify_report *);
static int (*real_fstat)(int, struct stat *);
static int (*real_mdb_env_openat)(MDB_env *, int, unsigned int,
    mdb_mode_t);

/*
 * The real functions, found on first use: a library may call one before
 * this program's constructors run.  dlsym(3) allocates with rtld's own
 * allocator, so resolving inside mmap() does not recurse.
 */
#define	REAL(fn) do {							\
	if (real_##fn == NULL)						\
		real_##fn = dlsym(RTLD_NEXT, #fn);			\
} while (0)

static bool
guarded(int fd)
{
	struct stat st;

	if (!shim.armed || !shim.guard || fd < 0)
		return (false);
	return (fstat(fd, &st) == 0 && st.st_dev == shim.dev &&
	    st.st_ino == shim.ino);
}

static void
violation(const char *what)
{

	if (shim.violations++ == 0)
		strlcpy(shim.what, what, sizeof(shim.what));
}

ssize_t
pwrite(int fd, const void *buf, size_t n, off_t off)
{

	if (guarded(fd))
		violation("pwrite of data.mdb");
	REAL(pwrite);
	return (real_pwrite(fd, buf, n, off));
}

ssize_t
pwritev(int fd, const struct iovec *iov, int cnt, off_t off)
{

	if (guarded(fd))
		violation("pwritev of data.mdb");
	REAL(pwritev);
	return (real_pwritev(fd, iov, cnt, off));
}

ssize_t
write(int fd, const void *buf, size_t n)
{

	if (guarded(fd))
		violation("write of data.mdb");
	REAL(write);
	return (real_write(fd, buf, n));
}

ssize_t
writev(int fd, const struct iovec *iov, int cnt)
{

	if (guarded(fd))
		violation("writev of data.mdb");
	REAL(writev);
	return (real_writev(fd, iov, cnt));
}

int
ftruncate(int fd, off_t len)
{

	if (guarded(fd))
		violation("ftruncate of data.mdb");
	REAL(ftruncate);
	return (real_ftruncate(fd, len));
}

void *
mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off)
{

	if (fd >= 0 && !shim.openat_done && guarded(fd))
		violation("mmap of data.mdb before mdb_env_openat");
	REAL(mmap);
	return (real_mmap(addr, len, prot, flags, fd, off));
}

/*
 * fstat(2) of the guarded data.mdb by libmapstate itself (not by LMDB):
 * the call numbered fstat_fail_at fails with EOVERFLOW, an error that is not
 * damage (ms_damaged() takes EIO for damage).
 */
int
fstat(int fd, struct stat *sb)
{
	Dl_info caller, lib;

	REAL(fstat);
	if (real_fstat(fd, sb) != 0)
		return (-1);
	if (!shim.armed || !shim.guard || shim.fstat_fail_at == 0 ||
	    sb->st_dev != shim.dev || sb->st_ino != shim.ino ||
	    dladdr(__builtin_return_address(0), &caller) == 0 ||
	    dladdr((void *)(uintptr_t)mapstate_open, &lib) == 0 ||
	    caller.dli_fbase != lib.dli_fbase)
		return (0);
	if (++shim.fstat_calls != shim.fstat_fail_at)
		return (0);
	errno = EOVERFLOW;
	return (-1);
}

int
mdb_txn_begin(MDB_env *env, MDB_txn *parent, unsigned int flags,
    MDB_txn **txn)
{
	mdb_filehandle_t fd;

	if ((flags & MDB_RDONLY) == 0 && shim.armed &&
	    mdb_env_get_fd(env, &fd) == 0 && guarded(fd))
		violation("LMDB write transaction before the verify");
	REAL(mdb_txn_begin);
	return (real_mdb_txn_begin(env, parent, flags, txn));
}

int
mdb_env_verify_fd(mdb_filehandle_t fd, unsigned int psize,
    unsigned int flags, MDB_verify_report *rep)
{
	int rc;

	shim.verify_calls++;
	REAL(mdb_env_verify_fd);
	rc = real_mdb_env_verify_fd(fd, psize, flags, rep);
	if (rc == 0) {
		shim.verify_ok++;
		shim.armed = false;
	}
	return (rc);
}

int
mdb_env_openat(MDB_env *env, int dirfd, unsigned int flags, mdb_mode_t mode)
{

	shim.openat_done = true;
	REAL(mdb_env_openat);
	return (real_mdb_env_openat(env, dirfd, flags, mode));
}

/* Open under the shim; require no violation. */
static struct mapstate *
ladder_open(const struct mapstate_schema *s, uint32_t oflags, int want)
{
	struct mapstate *ms;
	struct stat st;

	memset(&shim, 0, sizeof(shim));
	if (stat(MT_DATA, &st) == 0) {
		shim.guard = true;
		shim.dev = st.st_dev;
		shim.ino = st.st_ino;
	}
	shim.armed = true;
	ms = mt_open(s, oflags, want);
	shim.armed = false;
	ATF_REQUIRE_MSG(shim.violations == 0, "%d violations, first: %s",
	    shim.violations, shim.what);
	return (ms);
}

static struct mapstate_schema ladder_schema;

/* A crash: open, commit "a" then "b", end without a close. */
static void
crash_child(void *arg)
{
	const char *tag = arg;
	struct mapstate *ms;
	struct mapstate_txn *tx;
	int dfd, rc;

	dfd = open(".", O_RDONLY | O_DIRECTORY);
	rc = mapstate_open(dfd, &ladder_schema, MAPSTATE_O_CREATE, &ms);
	if (rc != 0 && rc != MAPSTATE_REBUILD)
		_exit(1);
	MT_CHILD_OK(mapstate_txn_begin(ms, &tx));
	MT_CHILD_OK(mapstate_put(tx, T_KV, "a", 1, tag, strlen(tag)));
	MT_CHILD_OK(mapstate_txn_commit(tx));
	MT_CHILD_OK(mapstate_txn_begin(ms, &tx));
	MT_CHILD_OK(mapstate_put(tx, T_KV, "b", 1, tag, strlen(tag)));
	MT_CHILD_OK(mapstate_put(tx, T_KV, tag, strlen(tag), "x", 1));
	MT_CHILD_OK(mapstate_txn_commit(tx));
	/* No close: the epoch file says this run was not orderly. */
}

static void
crash(const char *tag)
{

	mt_in_child(crash_child, __DECONST(char *, tag));
}

static void	file_bytes(const char *, uint8_t **, size_t *);

/* A frozen table whose values carry findable markers. */
static void
frozen_free_fill(struct mapstate *ms)
{
	struct mapstate_frozen *fz;
	struct mapstate_txn *tx;
	char k[16], v[32];
	int i;

	MT_OK(mapstate_txn_begin(ms, &tx));
	MT_OK(mapstate_frozen_begin(tx, T_FROZEN, &fz));
	for (i = 0; i < 100; i++) {
		snprintf(k, sizeof(k), "f%d", i);
		snprintf(v, sizeof(v), "FROZEN-RECORD-%04d", i);
		MT_OK(mapstate_frozen_add(fz, k, strlen(k), v, strlen(v), 0));
	}
	MT_OK(mapstate_frozen_commit(fz));
	MT_OK(mapstate_txn_commit(tx));
}

/* Flip one byte of a marker in data.mdb, as damage would. */
static void
flip_marker(const char *marker)
{
	uint8_t *b;
	size_t len, mlen, off;
	int fd;

	file_bytes(MT_DATA, &b, &len);
	mlen = strlen(marker);
	for (off = 0; off + mlen <= len; off++)
		if (memcmp(b + off, marker, mlen) == 0)
			break;
	ATF_REQUIRE_MSG(off + mlen <= len, "%s not found", marker);
	b[off + 2] ^= 0x20;
	fd = open(MT_DATA, O_WRONLY);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(pwrite(fd, b + off + 2, 1, (off_t)(off + 2)) == 1);
	(void)close(fd);
	free(b);
}

static void
file_bytes(const char *path, uint8_t **bufp, size_t *lenp)
{
	struct stat st;
	int fd;

	fd = open(path, O_RDONLY);
	ATF_REQUIRE(fd >= 0 && fstat(fd, &st) == 0);
	*lenp = (size_t)st.st_size;
	*bufp = malloc(*lenp);
	ATF_REQUIRE(*bufp != NULL);
	ATF_REQUIRE(pread(fd, *bufp, *lenp, 0) == st.st_size);
	(void)close(fd);
}

ATF_TC_WITHOUT_HEAD(clean_reopen_writes_nothing);
ATF_TC_BODY(clean_reopen_writes_nothing, tc)
{
	struct mapstate *ms;
	uint8_t *before, *after;
	size_t blen, alen;

	ladder_schema = mt_schema(MAPSTATE_S_DURABLE);
	ms = ladder_open(&ladder_schema, MAPSTATE_O_CREATE, 0);
	mt_put(ms, T_KV, "a", "1");
	frozen_free_fill(ms);
	MT_OK(mapstate_close(ms));
	file_bytes(MT_DATA, &before, &blen);
	ms = ladder_open(&ladder_schema, 0, 0);
	ATF_REQUIRE_EQ(0, shim.verify_calls);
	mt_expect(ms, T_KV, "a", "1");
	/* Open and reads made no LMDB write at all. */
	file_bytes(MT_DATA, &after, &alen);
	ATF_REQUIRE(blen == alen && memcmp(before, after, blen) == 0);
	MT_OK(mapstate_close(ms));
	free(before);
	free(after);
}

ATF_TC_WITHOUT_HEAD(unclean_same_boot_verifies);
ATF_TC_BODY(unclean_same_boot_verifies, tc)
{
	struct mapstate_stats st;
	struct mapstate *ms;
	uint8_t ep[EPT_SIZE];

	ladder_schema = mt_schema(0);
	crash("one");
	ms = ladder_open(&ladder_schema, 0, 0);
	ATF_REQUIRE_EQ(1, shim.verify_calls);
	ATF_REQUIRE_EQ(1, shim.verify_ok);
	/* Every committed transaction survives a service crash. */
	mt_expect(ms, T_KV, "a", "one");
	mt_expect(ms, T_KV, "b", "one");
	MT_OK(mapstate_stats(ms, &st));
	ATF_REQUIRE_EQ(1, st.st_unclean_starts);
	ATF_REQUIRE_EQ(0, st.st_rebuilds);
	/* The marker is cleared once the store passed. */
	mt_epoch_read(ep);
	ATF_REQUIRE_EQ(0, le32dec(ep + EPT_VERIFY));
	ATF_REQUIRE_EQ(1, le32dec(ep + EPT_UNCLEAN));
	MT_OK(mapstate_close(ms));
	/* The orderly close resets the count. */
	mt_epoch_read(ep);
	ATF_REQUIRE_EQ(0, le32dec(ep + EPT_UNCLEAN));
	ATF_REQUIRE_EQ(le64dec(ep + EPT_OPEN), le64dec(ep + EPT_CLEAN));
}

/*
 * 6.5: ms_unclean_max consecutive unclean starts rebuild the store
 * without trying it.  The schema here declares 2.
 */
ATF_TC_WITHOUT_HEAD(unclean_limit_rebuilds);
ATF_TC_BODY(unclean_limit_rebuilds, tc)
{
	struct mapstate_stats st;
	struct mapstate *ms;
	struct stat sb;

	ladder_schema = mt_schema(0);
	crash("one");
	crash("two");		/* its open was the first unclean start */
	ms = ladder_open(&ladder_schema, 0, MAPSTATE_REBUILD);
	ATF_REQUIRE_EQ(0, shim.verify_calls);
	mt_expect(ms, T_KV, "a", NULL);
	MT_OK(mapstate_stats(ms, &st));
	ATF_REQUIRE_EQ(1, st.st_rebuilds);
	ATF_REQUIRE(stat(MT_NAME ".corrupt/data.mdb", &sb) == 0);
	MT_OK(mapstate_close(ms));
	ms = ladder_open(&ladder_schema, 0, 0);
	MT_OK(mapstate_close(ms));
}

ATF_TC_WITHOUT_HEAD(unclean_max_one_rebuilds_first);
ATF_TC_BODY(unclean_max_one_rebuilds_first, tc)
{
	struct mapstate *ms;

	ladder_schema = mt_schema(0);
	ladder_schema.ms_unclean_max = 1;
	crash("one");
	ms = ladder_open(&ladder_schema, 0, MAPSTATE_REBUILD);
	ATF_REQUIRE_EQ(0, shim.verify_calls);
	MT_OK(mapstate_close(ms));
}

ATF_TC_WITHOUT_HEAD(verify_marker_rebuilds);
ATF_TC_BODY(verify_marker_rebuilds, tc)
{
	struct mapstate *ms;
	uint8_t ep[EPT_SIZE];

	ladder_schema = mt_schema(0);
	crash("one");
	/* The previous start crashed inside its verify. */
	mt_epoch_read(ep);
	le32enc(ep + EPT_VERIFY, 1);
	mt_epoch_write(ep, true);
	ms = ladder_open(&ladder_schema, 0, MAPSTATE_REBUILD);
	ATF_REQUIRE_EQ(0, shim.verify_calls);
	MT_OK(mapstate_close(ms));
	mt_epoch_read(ep);
	ATF_REQUIRE_EQ(0, le32dec(ep + EPT_VERIFY));
}

ATF_TC_WITHOUT_HEAD(bad_epoch_rebuilds);
ATF_TC_BODY(bad_epoch_rebuilds, tc)
{
	struct mapstate *ms;
	uint8_t ep[EPT_SIZE];

	ladder_schema = mt_schema(MAPSTATE_S_DURABLE);
	ms = ladder_open(&ladder_schema, MAPSTATE_O_CREATE, 0);
	mt_put(ms, T_KV, "a", "1");
	MT_OK(mapstate_close(ms));
	/* A torn write: the CRC no longer matches. */
	mt_epoch_read(ep);
	ep[EPT_OPEN] ^= 1;
	mt_epoch_write(ep, false);
	ms = ladder_open(&ladder_schema, 0, MAPSTATE_REBUILD);
	mt_expect(ms, T_KV, "a", NULL);
	mt_put(ms, T_KV, "a", "2");
	MT_OK(mapstate_close(ms));
	/* A missing epoch file beside an existing store (6.4 step 2). */
	ATF_REQUIRE(unlink(MT_EPOCH) == 0);
	ms = ladder_open(&ladder_schema, 0, MAPSTATE_REBUILD);
	mt_expect(ms, T_KV, "a", NULL);
	MT_OK(mapstate_close(ms));
}

/* Make the epoch say: the last run was on another boot, on fstype. */
static void
other_boot(const char *fstype)
{
	uint8_t ep[EPT_SIZE];

	mt_epoch_read(ep);
	arc4random_buf(ep + EPT_BOOTID, 16);
	if (fstype != NULL) {
		memset(ep + EPT_FSTYPE, 0, 8);
		memcpy(ep + EPT_FSTYPE, fstype, strlen(fstype));
	}
	mt_epoch_write(ep, true);
}

/*
 * 6.4 step 6: an unclean store after another boot, on a file system
 * without write-order guarantees, is rebuilt whole when DERIVED.
 */
ATF_TC_WITHOUT_HEAD(other_boot_unordered_rebuilds);
ATF_TC_BODY(other_boot_unordered_rebuilds, tc)
{
	struct mapstate_stats st;
	struct mapstate *ms;

	ladder_schema = mt_schema(0);
	crash("one");
	other_boot("ufs");
	ms = ladder_open(&ladder_schema, 0, MAPSTATE_REBUILD);
	ATF_REQUIRE_EQ(0, shim.verify_calls);
	mt_expect(ms, T_KV, "a", NULL);
	MT_OK(mapstate_stats(ms, &st));
	ATF_REQUIRE_EQ(1, st.st_rebuilt_system_crash);
	MT_OK(mapstate_close(ms));
}

/* PRIMARY there (only under WEAK_DURABILITY) is verified, then served. */
ATF_TC_WITHOUT_HEAD(other_boot_unordered_primary_verifies);
ATF_TC_BODY(other_boot_unordered_primary_verifies, tc)
{
	struct mapstate_stats st;
	struct mapstate *ms;
	struct mapstate_txn *tx;
	int dfd;

	ladder_schema = mt_schema(MAPSTATE_S_PRIMARY);
	dfd = mt_dirfd();
	MT_OK(mapstate_open(dfd, &ladder_schema, MAPSTATE_O_CREATE |
	    MAPSTATE_O_WEAK_DURABILITY, &ms));
	(void)close(dfd);
	MT_OK(mapstate_txn_begin(ms, &tx));
	MT_OK(mapstate_put(tx, T_KV, "a", 1, "primary", 7));
	MT_OK(mapstate_txn_commit(tx));
	/* Then a run that ends without a close. */
	{
		pid_t pid;
		int status;

		MT_OK(mapstate_close(ms));
		pid = fork();
		ATF_REQUIRE(pid >= 0);
		if (pid == 0) {
			dfd = open(".", O_RDONLY | O_DIRECTORY);
			MT_CHILD_OK(mapstate_open(dfd, &ladder_schema,
			    MAPSTATE_O_WEAK_DURABILITY, &ms));
			_exit(0);
		}
		ATF_REQUIRE(waitpid(pid, &status, 0) == pid &&
		    WIFEXITED(status) && WEXITSTATUS(status) == 0);
	}
	other_boot("ufs");
	ms = ladder_open(&ladder_schema, MAPSTATE_O_WEAK_DURABILITY, 0);
	ATF_REQUIRE_EQ(1, shim.verify_ok);
	mt_expect(ms, T_KV, "a", "primary");
	MT_OK(mapstate_stats(ms, &st));
	ATF_REQUIRE_EQ(1, st.st_weak_unordered);
	MT_OK(mapstate_close(ms));
}

/*
 * 6.4 step 6: an unclean store after another boot on ZFS (write order and
 * block checksums) is verified, not rebuilt: the guard's path after a
 * system crash.  The unordered half is other_boot_unordered_rebuilds.
 */
ATF_TC_WITHOUT_HEAD(other_boot_ordered_verifies);
ATF_TC_BODY(other_boot_ordered_verifies, tc)
{
	struct mapstate_stats st;
	struct mapstate *ms;

	MT_REQUIRE_ZFS();
	ladder_schema = mt_schema(0);
	crash("one");
	other_boot(NULL);
	ms = ladder_open(&ladder_schema, 0, 0);
	ATF_REQUIRE_EQ(1, shim.verify_ok);
	mt_expect(ms, T_KV, "a", "one");
	mt_expect(ms, T_KV, "b", "one");
	MT_OK(mapstate_stats(ms, &st));
	ATF_REQUIRE_EQ(0, st.st_rebuilds);
	ATF_REQUIRE_EQ(0, st.st_rebuilt_system_crash);
	MT_OK(mapstate_close(ms));
}

/*
 * 6.4 step 7.4: the latest snapshot fails its verify, the previous one
 * passes, and the store opens on it with MDB_PREVSNAPSHOT.
 */
ATF_TC_WITHOUT_HEAD(prev_snapshot_after_damaged_latest);
ATF_TC_BODY(prev_snapshot_after_damaged_latest, tc)
{
	struct mapstate_stats st;
	struct mapstate *ms;

	ladder_schema = mt_schema(0);
	crash("one");		/* commits a=one, then b=one */
	mt_damage_latest_root();
	ms = ladder_open(&ladder_schema, 0, 0);
	ATF_REQUIRE_EQ(2, shim.verify_calls);
	ATF_REQUIRE_EQ(1, shim.verify_ok);
	MT_OK(mapstate_stats(ms, &st));
	ATF_REQUIRE_EQ(1, st.st_recovered_prev);
	/* The commit before the damaged one: a, without b. */
	mt_expect(ms, T_KV, "a", "one");
	mt_expect(ms, T_KV, "b", NULL);
	/* The first commit replaces the damaged meta, as LMDB intends. */
	mt_put(ms, T_KV, "c", "after");
	MT_OK(mapstate_close(ms));
	ms = ladder_open(&ladder_schema, 0, 0);
	ATF_REQUIRE_EQ(0, shim.verify_calls);
	mt_expect(ms, T_KV, "c", "after");
	MT_OK(mapstate_close(ms));
}

/* The opt-in policy still admits clean and verified-latest stores. */
ATF_TC_WITHOUT_HEAD(latest_snapshot_healthy);
ATF_TC_BODY(latest_snapshot_healthy, tc)
{
	struct mapstate *ms;

	ladder_schema = mt_schema(0);
	ms = ladder_open(&ladder_schema, MAPSTATE_O_CREATE |
	    MAPSTATE_O_NO_PREVSNAPSHOT, 0);
	mt_put(ms, T_KV, "a", "clean");
	MT_OK(mapstate_close(ms));
	ms = ladder_open(&ladder_schema, MAPSTATE_O_NO_PREVSNAPSHOT, 0);
	ATF_REQUIRE_EQ(0, shim.verify_calls);
	mt_expect(ms, T_KV, "a", "clean");
	MT_OK(mapstate_close(ms));
	crash("two");
	ms = ladder_open(&ladder_schema, MAPSTATE_O_NO_PREVSNAPSHOT, 0);
	ATF_REQUIRE_EQ(1, shim.verify_calls);
	ATF_REQUIRE_EQ(1, shim.verify_ok);
	mt_expect(ms, T_KV, "a", "two");
	mt_expect(ms, T_KV, "b", "two");
	MT_OK(mapstate_close(ms));
}

/* Opt-in journal policy: refusal is repeatable and changes neither file. */
ATF_TC_WITHOUT_HEAD(refuse_previous_snapshot);
ATF_TC_BODY(refuse_previous_snapshot, tc)
{
	struct mapstate_schema primary;
	struct mapstate *ms;
	uint8_t epoch_before[EPT_SIZE], epoch_after[EPT_SIZE];
	uint8_t *data_before, *data_after;
	size_t before_len, after_len;
	int attempt;

	ladder_schema = mt_schema(0);
	crash("one");
	mt_damage_latest_root();
	mt_epoch_read(epoch_before);
	file_bytes(MT_DATA, &data_before, &before_len);
	primary = mt_schema(MAPSTATE_S_PRIMARY);
	for (attempt = 0; attempt < 2; attempt++) {
		ms = ladder_open(&primary, MAPSTATE_O_NO_PREVSNAPSHOT |
		    MAPSTATE_O_WEAK_DURABILITY, EINTEGRITY);
		ATF_REQUIRE(ms == NULL);
		ATF_REQUIRE_EQ(1, shim.verify_calls);
		ATF_REQUIRE_EQ(0, shim.verify_ok);
		ATF_REQUIRE(!shim.openat_done);
		mt_epoch_read(epoch_after);
		ATF_REQUIRE(memcmp(epoch_before, epoch_after, EPT_SIZE) == 0);
		file_bytes(MT_DATA, &data_after, &after_len);
		ATF_REQUIRE_EQ(before_len, after_len);
		ATF_REQUIRE(memcmp(data_before, data_after, before_len) == 0);
		free(data_after);
	}
	free(data_before);
	/* The original fallback remains the default without the new flag. */
	ms = ladder_open(&primary, MAPSTATE_O_WEAK_DURABILITY, 0);
	ATF_REQUIRE_EQ(2, shim.verify_calls);
	mt_expect(ms, T_KV, "a", "one");
	mt_expect(ms, T_KV, "b", NULL);
	MT_OK(mapstate_close(ms));
}

ATF_TC_WITHOUT_HEAD(frozen_digest_mismatch_absent);
ATF_TC_BODY(frozen_digest_mismatch_absent, tc)
{
	struct mapstate_view *v;
	struct mapstate *ms;
	const void *p;
	size_t vlen;

	ladder_schema = mt_schema(0);
	ms = ladder_open(&ladder_schema, MAPSTATE_O_CREATE, 0);
	frozen_free_fill(ms);
	MT_OK(mapstate_close(ms));
	flip_marker("FROZEN-RECORD-0042");
	/* Clean: no verify, but the digest is checked by pread (step 8). */
	ms = ladder_open(&ladder_schema, 0, 0);
	ATF_REQUIRE_EQ(0, shim.verify_calls);
	ATF_REQUIRE_EQ(MAPSTATE_TS_ABSENT, mapstate_table_state(ms, T_FROZEN));
	MT_OK(mapstate_view_alloc(ms, &v));
	MT_OK(mapstate_view_begin(v));
	ATF_REQUIRE_EQ(ESTALE, mapstate_get(v, T_FROZEN, "f42", 3, &p, &vlen));
	mapstate_view_end(v);
	/* The consumer recompiles it with its first commit. */
	frozen_free_fill(ms);
	ATF_REQUIRE_EQ(MAPSTATE_TS_OK, mapstate_table_state(ms, T_FROZEN));
	MT_OK(mapstate_view_begin(v));
	MT_OK(mapstate_get(v, T_FROZEN, "f42", 3, &p, &vlen));
	mapstate_view_end(v);
	mapstate_view_free(v);
	MT_OK(mapstate_close(ms));
}

/*
 * L1a review 3 L-1: in step 8, a DERIVED table marked absent for a bad
 * digest does not make a later, unrelated error a refusal.  Table fa's
 * image is damaged; reading fb's image then fails with EOVERFLOW (the length
 * check's fstat(2), the second libmapstate makes of data.mdb).  The
 * failure counts as a start: the epoch file is not put back.
 */
static const struct mapstate_table two_frozen[] = {
	{ "fa", MAPSTATE_FROZEN, 0, 1, 64, 0, 64, 1000, 1 << 16, 0 },
	{ "fb", MAPSTATE_FROZEN, 0, 1, 64, 0, 64, 1000, 1 << 16, 0 },
};

static void
two_frozen_fill(struct mapstate *ms)
{
	struct mapstate_frozen *fz;
	struct mapstate_txn *tx;
	char k[16], v[32];
	uint32_t tid;
	int i;

	MT_OK(mapstate_txn_begin(ms, &tx));
	for (tid = 0; tid < nitems(two_frozen); tid++) {
		MT_OK(mapstate_frozen_begin(tx, tid, &fz));
		for (i = 0; i < 100; i++) {
			snprintf(k, sizeof(k), "k%d", i);
			snprintf(v, sizeof(v), "%s-RECORD-%04d",
			    tid == 0 ? "FA" : "FB", i);
			MT_OK(mapstate_frozen_add(fz, k, strlen(k), v,
			    strlen(v), 0));
		}
		MT_OK(mapstate_frozen_commit(fz));
	}
	MT_OK(mapstate_txn_commit(tx));
}

ATF_TC_WITHOUT_HEAD(frozen_absent_then_error_counts);
ATF_TC_BODY(frozen_absent_then_error_counts, tc)
{
	uint8_t before[EPT_SIZE], after[EPT_SIZE];
	struct mapstate *ms;
	struct stat st;

	ladder_schema = mt_schema(0);
	ladder_schema.ms_ntables = nitems(two_frozen);
	ladder_schema.ms_tables = two_frozen;
	ms = mt_open(&ladder_schema, MAPSTATE_O_CREATE, 0);
	two_frozen_fill(ms);
	MT_OK(mapstate_close(ms));
	flip_marker("FA-RECORD-0042");
	mt_epoch_read(before);

	memset(&shim, 0, sizeof(shim));
	ATF_REQUIRE(stat(MT_DATA, &st) == 0);
	shim.guard = true;
	shim.dev = st.st_dev;
	shim.ino = st.st_ino;
	shim.fstat_fail_at = 2;
	shim.armed = true;
	ms = mt_open(&ladder_schema, 0, EOVERFLOW);
	shim.armed = false;
	ATF_REQUIRE(ms == NULL);
	ATF_REQUIRE_EQ_MSG(2, shim.fstat_calls,
	    "libmapstate made %d fstat calls of data.mdb, want 2 (fa, fb)",
	    shim.fstat_calls);

	mt_epoch_read(after);
	ATF_REQUIRE_MSG(le64dec(after + EPT_OPEN) ==
	    le64dec(before + EPT_OPEN) + 1,
	    "open_seq %ju after the failed open, %ju before: the failure was "
	    "taken for a refusal and the epoch file put back",
	    (uintmax_t)le64dec(after + EPT_OPEN),
	    (uintmax_t)le64dec(before + EPT_OPEN));
}

ATF_TC_WITHOUT_HEAD(frozen_digest_mismatch_primary_fails);
ATF_TC_BODY(frozen_digest_mismatch_primary_fails, tc)
{
	struct mapstate *ms;

	ladder_schema = mt_schema(MAPSTATE_S_PRIMARY);
	ms = ladder_open(&ladder_schema, MAPSTATE_O_CREATE |
	    MAPSTATE_O_WEAK_DURABILITY, 0);
	frozen_free_fill(ms);
	MT_OK(mapstate_close(ms));
	flip_marker("FROZEN-RECORD-0042");
	ms = ladder_open(&ladder_schema, MAPSTATE_O_WEAK_DURABILITY,
	    EINTEGRITY);
	ATF_REQUIRE(ms == NULL);
}

/*
 * 6.4 step 1: one instance at a time.  A second process's open sleeps on
 * the epoch file's flock(2) until the first instance's last close.
 *
 * The order is shown by what the second open finds: had it run while the
 * first instance was open, the epoch file would have shown that run as
 * not closed (an unclean start, and a verify); after the close it finds a
 * clean store.  The first instance announces its close on a pipe before
 * closing, and keeps committing after the second process says it is
 * about to open, so that an open which did not wait would overlap it.
 */
ATF_TC_WITHOUT_HEAD(second_instance_waits);
ATF_TC_BODY(second_instance_waits, tc)
{
	struct mapstate_txn *tx;
	struct mapstate *ms;
	struct kevent ev;
	int go[2], ready[2], closing[2], pd, kq, dfd, status, i;
	char c;
	pid_t pid;

	ladder_schema = mt_schema(0);
	ATF_REQUIRE(pipe(go) == 0 && pipe(ready) == 0 && pipe(closing) == 0);
	/* Forked before this process opens the store: it inherits nothing. */
	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		struct mapstate_stats st;
		struct mapstate *cms;

		if (read(go[0], &c, 1) != 1)
			_exit(2);
		dfd = open(".", O_RDONLY | O_DIRECTORY);
		if (write(ready[1], "r", 1) != 1)
			_exit(2);
		MT_CHILD_OK(mapstate_open(dfd, &ladder_schema, 0, &cms));
		/* The first instance had announced its close already. */
		if (fcntl(closing[0], F_SETFL, O_NONBLOCK) != 0 ||
		    read(closing[0], &c, 1) != 1)
			_exit(3);
		/* And it had closed: a clean store, no verify. */
		MT_CHILD_OK(mapstate_stats(cms, &st));
		if (st.st_unclean_starts != 0)
			_exit(4);
		mt_expect(cms, T_KV, "k", "last");
		MT_CHILD_OK(mapstate_close(cms));
		_exit(0);
	}
	ms = mt_open(&ladder_schema, MAPSTATE_O_CREATE, 0);
	mt_put(ms, T_KV, "k", "first");
	ATF_REQUIRE(write(go[1], "g", 1) == 1);
	ATF_REQUIRE(read(ready[0], &c, 1) == 1);
	/* The child is on its way into mapstate_open(): keep working. */
	for (i = 0; i < 200; i++) {
		MT_OK(mapstate_txn_begin(ms, &tx));
		MT_OK(mapstate_put(tx, T_KV, "k", 1, i < 199 ? "more" : "last",
		    4));
		MT_OK(mapstate_txn_commit(tx));
	}
	ATF_REQUIRE(write(closing[1], "c", 1) == 1);
	MT_OK(mapstate_close(ms));
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&ev, pd, EVFILT_PROCDESC, EV_ADD, NOTE_EXIT, 0, NULL);
	ATF_REQUIRE(kevent(kq, &ev, 1, &ev, 1, NULL) == 1);
	status = (int)ev.data;
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child status %#x", status);
	(void)close(kq);
	(void)close(pd);
}

/*
 * L1a follow-up L3: a clean store, but the read of a frozen image finds
 * its pages damaged (the overflow run's page count, not the image's
 * bytes): the open verifies before deciding, as for an unclean store,
 * instead of marking the table absent without a verify.  Both snapshots
 * share the image, so the verify fails and the DERIVED store is rebuilt.
 */
#define	P_OVERFLOW_	0x04		/* mdb.c P_OVERFLOW */
#define	PG_PAGES	(PG_FLAGS + 2)	/* mdb.c mp_pb.pb_pages */

static void
damage_overflow_run(const char *marker)
{
	uint8_t *b, bad[4];
	size_t len, psize, p, off, mlen;
	uint64_t pgno;
	uint32_t pages;
	uint16_t flags;
	int fd, n;

	psize = (size_t)getpagesize();
	mlen = strlen(marker);
	mt_file(MT_DATA, &b, &len);
	for (off = 0; off + mlen <= len; off++)
		if (memcmp(b + off, marker, mlen) == 0)
			break;
	ATF_REQUIRE_MSG(off + mlen <= len, "%s not found", marker);
	fd = open(MT_DATA, O_WRONLY);
	ATF_REQUIRE(fd >= 0);
	le32enc(bad, UINT32_MAX);
	n = 0;
	/* The run's head: an overflow page whose run holds the marker. */
	for (p = 0; p * psize < len; p++) {
		memcpy(&pgno, b + p * psize, sizeof(pgno));
		memcpy(&flags, b + p * psize + PG_FLAGS, sizeof(flags));
		memcpy(&pages, b + p * psize + PG_PAGES, sizeof(pages));
		if (pgno != p || (flags & P_OVERFLOW_) == 0 ||
		    off < p * psize || off >= (p + pages) * psize)
			continue;
		ATF_REQUIRE(pwrite(fd, bad, sizeof(bad),
		    (off_t)(p * psize + PG_PAGES)) == sizeof(bad));
		n++;
	}
	ATF_REQUIRE_MSG(n > 0, "no overflow run holds %s", marker);
	(void)close(fd);
	free(b);
}

ATF_TC_WITHOUT_HEAD(clean_damaged_frozen_read_verifies);
ATF_TC_BODY(clean_damaged_frozen_read_verifies, tc)
{
	struct mapstate *ms;

	ladder_schema = mt_schema(0);
	ms = ladder_open(&ladder_schema, MAPSTATE_O_CREATE, 0);
	frozen_free_fill(ms);
	MT_OK(mapstate_close(ms));
	damage_overflow_run("FROZEN-RECORD-0042");
	ms = ladder_open(&ladder_schema, 0, MAPSTATE_REBUILD);
	ATF_REQUIRE_MSG(shim.verify_calls > 0, "a damaged read on the clean "
	    "path was not verified");
	MT_OK(mapstate_close(ms));
}

/*
 * L1a follow-up L3, where the previous snapshot is good (L1c review 1
 * M-3).  A clean store's latest commit is always its close's, which
 * rewrites the ms.meta leaf (the clean mark) and nothing else: the
 * previous snapshot holds the same data, without the mark.  The table
 * descriptor in the close's leaf is damaged; the clean-path read finds the
 * damage, the verify fails the latest snapshot and passes the previous
 * one, and the store is served from it, with the last data commit's
 * contents and no rebuild.
 *
 * The reverify also resets the table states the first pass set.  That
 * matters only for a frozen table marked absent by a digest mismatch
 * before another table's image read finds damage, both in the latest
 * snapshot only.  A clean store's latest-only pages are the close's
 * ms.meta leaf and main-tree leaf, and every image read goes through the
 * main-tree leaf's ms.frozen record, so the first image read would find
 * that damage before any table is marked: no store the library writes
 * reaches the reset, and it is not pinned.
 */
/* One commit: each of the ntables frozen tables from tid 0 gets an image. */
static void
frozen_tagged_fill(struct mapstate *ms, uint32_t tid, uint32_t ntables,
    const char *tag)
{
	struct mapstate_frozen *fz;
	struct mapstate_txn *tx;
	char k[16], v[32];
	uint32_t t;
	int i;

	MT_OK(mapstate_txn_begin(ms, &tx));
	for (t = tid; t < tid + ntables; t++) {
		MT_OK(mapstate_frozen_begin(tx, t, &fz));
		for (i = 0; i < 100; i++) {
			snprintf(k, sizeof(k), "f%d", i);
			snprintf(v, sizeof(v), "%c-%s-RECORD-%04d", 'A' + t,
			    tag, i);
			MT_OK(mapstate_frozen_add(fz, k, strlen(k), v,
			    strlen(v), 0));
		}
		MT_OK(mapstate_frozen_commit(fz));
	}
	MT_OK(mapstate_txn_commit(tx));
}

static void
expect_frozen(struct mapstate *ms, uint32_t tid, const char *want)
{
	struct mapstate_view *v;
	const void *p;
	size_t vlen;

	ATF_REQUIRE_EQ(MAPSTATE_TS_OK, mapstate_table_state(ms, tid));
	MT_OK(mapstate_view_alloc(ms, &v));
	MT_OK(mapstate_view_begin(v));
	MT_OK(mapstate_get(v, tid, "f42", 3, &p, &vlen));
	ATF_REQUIRE_MSG(vlen == strlen(want) && memcmp(p, want, vlen) == 0,
	    "table %u f42: \"%.*s\", want \"%s\"", tid, (int)vlen,
	    (const char *)p, want);
	mapstate_view_end(v);
	mapstate_view_free(v);
}

ATF_TC_WITHOUT_HEAD(clean_damaged_descriptor_prev);
ATF_TC_BODY(clean_damaged_descriptor_prev, tc)
{
	struct mapstate_stats st;
	struct mapstate *ms;

	ladder_schema = mt_schema(0);
	ms = ladder_open(&ladder_schema, MAPSTATE_O_CREATE, 0);
	frozen_tagged_fill(ms, T_FROZEN, 1, "ONE");
	frozen_tagged_fill(ms, T_FROZEN, 1, "TWO");
	MT_OK(mapstate_close(ms));
	/* The close's commit rewrote the ms.meta leaf with the descriptor. */
	mt_damage_latest_node("t/frozen");
	ms = ladder_open(&ladder_schema, 0, 0);
	ATF_REQUIRE_EQ_MSG(2, shim.verify_calls, "a damaged descriptor read "
	    "on the clean path: %d verifies, want 2 (latest, previous)",
	    shim.verify_calls);
	ATF_REQUIRE_EQ(1, shim.verify_ok);
	MT_OK(mapstate_stats(ms, &st));
	ATF_REQUIRE_EQ(1, st.st_recovered_prev);
	ATF_REQUIRE_EQ(0, st.st_rebuilds);
	/* The last data commit's image; the close's mark is not in it. */
	expect_frozen(ms, T_FROZEN, "G-TWO-RECORD-0042");
	MT_OK(mapstate_close(ms));
}

/*
 * L1a follow-up L4: a rebuild interrupted after it moved the damaged store
 * aside (to st.corrupt) leaves the epoch file with no store beside it, the
 * new one never renamed into place.  Its finish keeps st.corrupt and
 * reports the rebuild, with or without MAPSTATE_O_CREATE (L1c review 1
 * M-2); a PRIMARY or read-only open refuses.
 */
static void
interrupted_rebuild(void)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate *ms;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	mt_put(ms, T_KV, "k", "v");
	MT_OK(mapstate_close(ms));
	ATF_REQUIRE(rename(MT_NAME, MT_NAME ".corrupt") == 0);
}

static void
interrupted_rebuild_finished(struct mapstate *ms)
{
	struct mapstate_stats st;
	struct stat sb;

	MT_OK(mapstate_stats(ms, &st));
	ATF_REQUIRE_EQ(1, st.st_rebuilds);
	ATF_REQUIRE_MSG(stat(MT_NAME ".corrupt/data.mdb", &sb) == 0,
	    "the interrupted rebuild's st.corrupt is gone");
	mt_expect(ms, T_KV, "k", NULL);
}

ATF_TC_WITHOUT_HEAD(interrupted_rebuild_finishes);
ATF_TC_BODY(interrupted_rebuild_finishes, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate_schema p = mt_schema(MAPSTATE_S_PRIMARY);
	struct mapstate *ms;

	interrupted_rebuild();
	ms = mt_open(&p, MAPSTATE_O_WEAK_DURABILITY, EINTEGRITY);
	ms = mt_open(&s, MAPSTATE_O_RDONLY, EINTEGRITY);
	ms = mt_open(&s, 0, MAPSTATE_REBUILD);
	interrupted_rebuild_finished(ms);
	mt_put(ms, T_KV, "k", "again");
	MT_OK(mapstate_close(ms));
	ms = mt_open(&s, 0, 0);
	mt_expect(ms, T_KV, "k", "again");
	MT_OK(mapstate_close(ms));
}

ATF_TC_WITHOUT_HEAD(interrupted_rebuild_finishes_create);
ATF_TC_BODY(interrupted_rebuild_finishes_create, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate *ms;

	interrupted_rebuild();
	ms = mt_open(&s, MAPSTATE_O_CREATE, MAPSTATE_REBUILD);
	interrupted_rebuild_finished(ms);
	MT_OK(mapstate_close(ms));
}

/* A PRIMARY store is never rebuilt: with O_CREATE it is made again. */
ATF_TC_WITHOUT_HEAD(removed_primary_store_created);
ATF_TC_BODY(removed_primary_store_created, tc)
{
	struct mapstate_schema p = mt_schema(MAPSTATE_S_PRIMARY);
	struct mapstate_stats st;
	struct mapstate *ms;

	ms = mt_open(&p, MAPSTATE_O_CREATE | MAPSTATE_O_WEAK_DURABILITY, 0);
	mt_put(ms, T_KV, "k", "v");
	MT_OK(mapstate_close(ms));
	ATF_REQUIRE(rename(MT_NAME, MT_NAME ".gone") == 0);
	ms = mt_open(&p, MAPSTATE_O_WEAK_DURABILITY, EINTEGRITY);
	ms = mt_open(&p, MAPSTATE_O_CREATE | MAPSTATE_O_WEAK_DURABILITY, 0);
	MT_OK(mapstate_stats(ms, &st));
	ATF_REQUIRE_EQ(0, st.st_rebuilds);
	mt_expect(ms, T_KV, "k", NULL);
	MT_OK(mapstate_close(ms));
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, clean_reopen_writes_nothing);
	ATF_TP_ADD_TC(tp, unclean_same_boot_verifies);
	ATF_TP_ADD_TC(tp, unclean_limit_rebuilds);
	ATF_TP_ADD_TC(tp, unclean_max_one_rebuilds_first);
	ATF_TP_ADD_TC(tp, verify_marker_rebuilds);
	ATF_TP_ADD_TC(tp, bad_epoch_rebuilds);
	ATF_TP_ADD_TC(tp, other_boot_unordered_rebuilds);
	ATF_TP_ADD_TC(tp, other_boot_unordered_primary_verifies);
	ATF_TP_ADD_TC(tp, other_boot_ordered_verifies);
	ATF_TP_ADD_TC(tp, prev_snapshot_after_damaged_latest);
	ATF_TP_ADD_TC(tp, refuse_previous_snapshot);
	ATF_TP_ADD_TC(tp, latest_snapshot_healthy);
	ATF_TP_ADD_TC(tp, frozen_digest_mismatch_absent);
	ATF_TP_ADD_TC(tp, frozen_digest_mismatch_primary_fails);
	ATF_TP_ADD_TC(tp, frozen_absent_then_error_counts);
	ATF_TP_ADD_TC(tp, second_instance_waits);
	ATF_TP_ADD_TC(tp, clean_damaged_frozen_read_verifies);
	ATF_TP_ADD_TC(tp, clean_damaged_descriptor_prev);
	ATF_TP_ADD_TC(tp, interrupted_rebuild_finishes);
	ATF_TP_ADD_TC(tp, interrupted_rebuild_finishes_create);
	ATF_TP_ADD_TC(tp, removed_primary_store_created);
	return (atf_no_error());
}
