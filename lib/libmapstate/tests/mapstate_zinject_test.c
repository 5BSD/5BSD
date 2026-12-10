/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * ZFS checksum errors on a store (mapped-state design 13.3,
 * mapstate_zinject_test), on the ZFS-root tier.  A pool of its own, on a
 * swap-backed md(4) disk, holds the store; zinject(8) makes every read of
 * the store's data file fail its checksum:
 *   - a serving reader (a child that opened the store before the
 *     injection) reading a page it had not touched fails: SIGBUS when
 *     the page comes through the map, an error when LMDB reads it into
 *     its page cache (MDB_RPAGE_CACHE);
 *   - the next open's pread verify gets EIO, and the DERIVED store is
 *     rebuilt (MAPSTATE_REBUILD).
 * The pool caches no data blocks (primarycache=metadata) and reads none
 * ahead (prefetch=none), and it is exported and imported after the store
 * is made.
 *
 * The case failed in four ZFS runs of six ("read without an error", L1c
 * review 1 H-2).  Cause, shown in guests ZV-ON and ZV2-ON with the case as
 * it failed: ZFS's predictive prefetch.  The reader's open faults the meta
 * pages and the tree roots in (4 of the store's 15 pages; the leaves stay
 * out of the VM object), and ZFS prefetches the following data blocks into
 * the ARC: primarycache=metadata does not keep a prefetched buffer out
 * until its first use.  After the injection the reader's leaf faults were
 * served from those buffers, never from the disk.  With
 * vfs.zfs.prefetch.disable=1 the case as it failed passed ten runs of ten;
 * with prefetch on it failed the first.  (A dd(1) of the file after the
 * injection, or the reader's MS_INVALIDATE below, each alone also passed
 * ten of ten.)
 *
 * So the pool reads nothing ahead, and the case checks what the reader
 * will touch: it drops the file's clean resident pages (msync(2)
 * MS_INVALIDATE) and checks with mincore(2) that none is left, printing
 * what its open had left resident; and a dd(1) of the file must fail.
 * With the test variable zinject_repeat=N the case runs N times.
 */

#include <sys/param.h>
#include <sys/event.h>
#include <sys/mman.h>
#include <sys/procdesc.h>
#include <sys/resource.h>
#include <sys/sysctl.h>
#include <sys/user.h>

#include <signal.h>
#include <stdarg.h>

#include "mapstate_test.h"

#define	POOL_SIZE	"64m"	/* SPA_MINDEVSIZE, zpool's smallest vdev */

static char	pool[32], md[32], mnt[PATH_MAX], wd[PATH_MAX];

/* Run a command; its exit status. */
static int __printflike(1, 2)
sh(const char *fmt, ...)
{
	char cmd[PATH_MAX * 2];
	va_list ap;

	va_start(ap, fmt);
	(void)vsnprintf(cmd, sizeof(cmd), fmt, ap);
	va_end(ap);
	printf("+ %s\n", cmd);
	fflush(stdout);
	return (system(cmd));
}

/* What the reader found in its map of the data file before the injection. */
struct residency {
	size_t	pages;		/* of the file */
	size_t	before;		/* resident after the open */
	size_t	after;		/* resident after MS_INVALIDATE */
	int	error;		/* errno of a step that failed, or 0 */
};

static size_t
resident(const void *addr, size_t pages, char *vec)
{
	size_t i, n;

	if (mincore(addr, pages * (size_t)getpagesize(), vec) != 0)
		return (SIZE_MAX);
	for (n = 0, i = 0; i < pages; i++)
		n += (vec[i] & MINCORE_INCORE) != 0;
	return (n);
}

/*
 * In the reader: find its map of data.mdb (by inode, in its own VM map),
 * count the file's resident pages, drop them, and count again.
 */
static void
drop_resident(struct residency *r)
{
	int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_VMMAP, (int)getpid() };
	struct kinfo_vmentry *kve;
	struct stat st;
	char *buf, *p, *vec;
	void *addr;
	size_t len;

	memset(r, 0, sizeof(*r));
	addr = NULL;
	buf = vec = NULL;
	if (stat(MT_DATA, &st) != 0 || sysctl(mib, nitems(mib), NULL, &len,
	    NULL, 0) != 0 || (buf = malloc(len)) == NULL ||
	    sysctl(mib, nitems(mib), buf, &len, NULL, 0) != 0) {
		r->error = errno;
		goto out;
	}
	for (p = buf; p < buf + len; p += kve->kve_structsize) {
		kve = (struct kinfo_vmentry *)(void *)p;
		if (kve->kve_structsize == 0)
			break;
		if (kve->kve_type == KVME_TYPE_VNODE &&
		    kve->kve_vn_fileid == st.st_ino &&
		    kve->kve_offset == 0) {
			addr = (void *)(uintptr_t)kve->kve_start;
			break;
		}
	}
	if (addr == NULL) {
		r->error = ENOENT;
		goto out;
	}
	r->pages = (size_t)st.st_size / (size_t)getpagesize();
	if ((vec = malloc(r->pages)) == NULL) {
		r->error = errno;
		goto out;
	}
	r->before = resident(addr, r->pages, vec);
	if (msync(addr, r->pages * (size_t)getpagesize(), MS_INVALIDATE) !=
	    0) {
		r->error = errno;
		goto out;
	}
	r->after = resident(addr, r->pages, vec);
out:
	free(vec);
	free(buf);
}

static void
names(void)
{

	snprintf(pool, sizeof(pool), "mstz%d", (int)getpid());
	ATF_REQUIRE(getcwd(wd, sizeof(wd)) != NULL);
	snprintf(mnt, sizeof(mnt), "%s/mnt", wd);
}

ATF_TC_WITH_CLEANUP(checksum_errors);
ATF_TC_HEAD(checksum_errors, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.progs", "zpool zinject mdconfig");
}

static void
checksum_errors_once(void)
{
	struct mapstate_schema s = mt_schema(0);
	struct residency res;
	struct mapstate_txn *tx;
	struct mapstate *ms;
	struct kevent ev;
	FILE *f;
	pid_t pid;
	char k[24], c, line[64];
	int ready[2], go[2], pd, kq, dfd, i, n, status, rc;

	names();
	f = popen("mdconfig -a -t swap -s " POOL_SIZE, "r");
	ATF_REQUIRE(f != NULL && fgets(line, sizeof(line), f) != NULL);
	(void)pclose(f);
	line[strcspn(line, "\n")] = '\0';
	strlcpy(md, line, sizeof(md));
	f = fopen("md", "w");
	ATF_REQUIRE(f != NULL);
	fprintf(f, "%s %s\n", md, pool);
	(void)fclose(f);
	/*
	 * Data blocks are neither cached nor prefetched, and a block is an
	 * LMDB page: a read of a page the reader has not touched reaches the
	 * disk.
	 */
	ATF_REQUIRE(sh("zpool create -O primarycache=metadata -O prefetch=none "
	    "-O recordsize=%d -m %s %s /dev/%s", getpagesize(), mnt, pool,
	    md) == 0);
	ATF_REQUIRE(chdir(mnt) == 0);

	/* Live leaves the open does not read: two pages of records. */
	n = 2 * getpagesize() / 16;
	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	MT_OK(mapstate_txn_begin(ms, &tx));
	for (i = 0; i < n && i < (int)mt_tables[T_KV].mt_max_entries; i++) {
		snprintf(k, sizeof(k), "k%d", i);
		MT_OK(mapstate_put(tx, T_KV, k, strlen(k), k, strlen(k)));
	}
	MT_OK(mapstate_txn_commit(tx));
	MT_OK(mapstate_close(ms));
	ATF_REQUIRE(chdir("/") == 0);
	ATF_REQUIRE(sh("zpool export %s", pool) == 0);
	ATF_REQUIRE(sh("zpool import -d /dev/%s %s", md, pool) == 0);
	ATF_REQUIRE(chdir(mnt) == 0);

	/* A reader that opened the store before the injection. */
	ATF_REQUIRE(pipe(ready) == 0 && pipe(go) == 0);
	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		struct rlimit nocore = { 0, 0 };
		char buf[64];

		/*
		 * No core: writing it panics a kernel on a pool with direct
		 * I/O (5bsd-issues 2026-12-07-zfs-direct-io-coredump-unmanaged-
		 * page-panic.md, fixed apart), which this case does not test.
		 * This process is the one that faults.
		 */
		if (setrlimit(RLIMIT_CORE, &nocore) != 0 ||
		    getrlimit(RLIMIT_CORE, &nocore) != 0 ||
		    nocore.rlim_cur != 0)
			_exit(5);
		dfd = open(".", O_RDONLY | O_DIRECTORY);
		MT_CHILD_OK(mapstate_open(dfd, &s, 0, &ms));
		drop_resident(&res);
		if (write(ready[1], &res, sizeof(res)) != sizeof(res) ||
		    read(go[0], &c, 1) != 1)
			_exit(2);
		/* A read that fails: an error, or SIGBUS through the map. */
		for (i = 0; i < n; i++) {
			snprintf(k, sizeof(k), "k%d", i);
			if (mt_get(ms, T_KV, k, buf, sizeof(buf)) != 0)
				_exit(4);
		}
		_exit(0);
	}
	ATF_REQUIRE(read(ready[0], &res, sizeof(res)) == sizeof(res));
	printf("the reader's open left %zu of the file's %zu pages resident; "
	    "%zu after MS_INVALIDATE\n", res.before, res.pages, res.after);
	ATF_REQUIRE_MSG(res.error == 0, "the reader's map of %s: %s", MT_DATA,
	    strerror(res.error));
	ATF_REQUIRE_MSG(res.after == 0, "%zu pages of %s stay resident: a "
	    "read of them would not reach the disk", res.after, MT_DATA);
	ATF_REQUIRE(sh("zinject -t data -e checksum -f 100 %s/%s", mnt,
	    MT_DATA) == 0);
	/* The injection is in force: a read of the whole file fails. */
	ATF_REQUIRE_MSG(sh("dd if=%s/%s of=/dev/null bs=%d", mnt, MT_DATA,
	    getpagesize()) != 0, "the data file still reads whole");
	ATF_REQUIRE(write(go[1], "g", 1) == 1);
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&ev, pd, EVFILT_PROCDESC, EV_ADD, NOTE_EXIT, 0, NULL);
	ATF_REQUIRE(kevent(kq, &ev, 1, &ev, 1, NULL) == 1);
	status = (int)ev.data;
	(void)close(kq);
	(void)close(pd);
	(void)close(ready[0]);
	(void)close(ready[1]);
	(void)close(go[0]);
	(void)close(go[1]);
	ATF_REQUIRE_MSG((WIFSIGNALED(status) && WTERMSIG(status) == SIGBUS) ||
	    (WIFEXITED(status) && WEXITSTATUS(status) == 4),
	    "the serving reader read damaged pages without an error: status "
	    "%#x", status);

	/* The next open: the verify reads EIO, the store is rebuilt. */
	dfd = mt_dirfd();
	rc = mapstate_open(dfd, &s, 0, &ms);
	(void)close(dfd);
	ATF_REQUIRE_MSG(rc == MAPSTATE_REBUILD, "open after the checksum "
	    "errors: %d (%s)", rc, mapstate_errdetail());
	mt_expect(ms, T_KV, "k0", NULL);
	MT_OK(mapstate_close(ms));
	ATF_REQUIRE(sh("zinject -c all") == 0);
	ATF_REQUIRE(chdir(wd) == 0);
	ATF_REQUIRE(sh("zpool destroy %s", pool) == 0);
	ATF_REQUIRE(sh("mdconfig -d -u %s", md) == 0);
	ATF_REQUIRE(unlink("md") == 0);
}

ATF_TC_BODY(checksum_errors, tc)
{
	unsigned long i, repeat;

	MT_REQUIRE_ZFS();
	repeat = strtoul(atf_tc_get_config_var_wd(tc, "zinject_repeat", "1"),
	    NULL, 10);
	for (i = 0; i < repeat; i++) {
		printf("run %lu of %lu\n", i + 1, repeat);
		checksum_errors_once();
	}
	printf("%lu of %lu runs passed\n", repeat, repeat);
}

ATF_TC_CLEANUP(checksum_errors, tc)
{
	char line[96], m[32], p[32];
	FILE *f;

	(void)tc;
	(void)system("zinject -c all");
	if ((f = fopen("md", "r")) == NULL)
		return;
	if (fgets(line, sizeof(line), f) != NULL &&
	    sscanf(line, "%31s %31s", m, p) == 2) {
		(void)sh("zpool destroy -f %s", p);
		(void)sh("mdconfig -d -u %s", m);
	}
	(void)fclose(f);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, checksum_errors);
	return (atf_no_error());
}
