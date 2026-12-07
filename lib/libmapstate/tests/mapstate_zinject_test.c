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
 * The pool caches no data blocks (primarycache=metadata), and it is
 * exported and imported after the store is made, so the reads reach the
 * disk.
 */

#include <sys/param.h>
#include <sys/event.h>
#include <sys/procdesc.h>
#include <sys/resource.h>

#include <signal.h>
#include <stdarg.h>

#include "mapstate_test.h"

#define	POOL_SIZE	"64m"	/* SPA_MINDEVSIZE, zpool's smallest vdev */

static char	pool[32], md[32], mnt[PATH_MAX];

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

static void
names(void)
{
	char cwd[PATH_MAX];

	snprintf(pool, sizeof(pool), "mstz%d", (int)getpid());
	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	snprintf(mnt, sizeof(mnt), "%s/mnt", cwd);
}

ATF_TC_WITH_CLEANUP(checksum_errors);
ATF_TC_HEAD(checksum_errors, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.progs", "zpool zinject mdconfig");
}

ATF_TC_BODY(checksum_errors, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate_txn *tx;
	struct mapstate *ms;
	struct kevent ev;
	FILE *f;
	pid_t pid;
	char k[24], c, line[64];
	int ready[2], go[2], pd, kq, dfd, i, n, status, rc;

	MT_REQUIRE_ZFS();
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
	 * Data blocks are not cached, and a block is an LMDB page: a read of
	 * a page the reader has not touched reaches the disk.
	 */
	ATF_REQUIRE(sh("zpool create -O primarycache=metadata -O recordsize=%d "
	    "-m %s %s /dev/%s", getpagesize(), mnt, pool, md) == 0);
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
		 * page-panic.md), which this case does not test.
		 */
		if (setrlimit(RLIMIT_CORE, &nocore) != 0)
			_exit(5);
		dfd = open(".", O_RDONLY | O_DIRECTORY);
		MT_CHILD_OK(mapstate_open(dfd, &s, 0, &ms));
		if (write(ready[1], "r", 1) != 1 || read(go[0], &c, 1) != 1)
			_exit(2);
		/* A read that fails: an error, or SIGBUS through the map. */
		for (i = 0; i < n; i++) {
			snprintf(k, sizeof(k), "k%d", i);
			if (mt_get(ms, T_KV, k, buf, sizeof(buf)) != 0)
				_exit(4);
		}
		_exit(0);
	}
	ATF_REQUIRE(read(ready[0], &c, 1) == 1);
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
	(void)sh("zinject -c all");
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
