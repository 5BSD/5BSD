/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in
 *    the documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * ZFS Direct I/O with user buffers backed by unmanaged pages.
 *
 * A Direct I/O write holds the user's pages and write-protects them with
 * pmap_remove_write() so that they stay stable while ZFS checksums them.
 * Unmanaged pages (the shared page, largepage shared memory) cannot be
 * write-protected that way; before the fix an INVARIANTS kernel panicked
 * "pmap_remove_write: page ... is not managed" on such a write, from
 * write(2) or from a core dump, and a kernel without INVARIANTS wrote
 * blocks whose checksum did not match the data when the page changed
 * during the write (5bsd-issues
 * 2026-12-07-zfs-direct-io-coredump-unmanaged-page-panic.md).  Such writes
 * must succeed, with the data written, as they do through the ARC.
 */

#include <sys/param.h>
#include <sys/auxv.h>
#include <sys/linker.h>
#include <sys/mman.h>
#include <sys/module.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <libutil.h>

#include <atf-c.h>

#define	POOL_SIZE	"256m"
#define	STATE_FILE	"pool"

static char pool[32], md[32], mnt[MAXPATHLEN];

static int
sh(const char *fmt, ...)
{
	char cmd[1024];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(cmd, sizeof(cmd), fmt, ap);
	va_end(ap);
	return (system(cmd));
}

/*
 * A pool on a swap-backed md(4) disk with three file systems:
 * "std" (direct=standard), "always" (direct=always) and "small"
 * (direct=standard, recordsize of one page, no compression: a compressed
 * block is checksummed from the compression buffer, a stable copy, so only
 * an uncompressed block shows an unstable source).
 */
static void
pool_setup(void)
{
	char line[64];
	size_t len;
	FILE *f;
	int on;

	if (modfind("zfs") < 0)
		atf_tc_skip("this kernel has no ZFS");
	len = sizeof(on);
	ATF_REQUIRE(sysctlbyname("vfs.zfs.dio_enabled", &on, &len, NULL,
	    0) == 0);
	if (on == 0)
		atf_tc_skip("vfs.zfs.dio_enabled is 0: ZFS Direct I/O is off");

	snprintf(pool, sizeof(pool), "dioum%d", (int)getpid());
	ATF_REQUIRE(getcwd(mnt, sizeof(mnt)) != NULL);
	strlcat(mnt, "/mnt", sizeof(mnt));
	f = popen("mdconfig -a -t swap -s " POOL_SIZE, "r");
	ATF_REQUIRE(f != NULL && fgets(line, sizeof(line), f) != NULL);
	(void)pclose(f);
	line[strcspn(line, "\n")] = '\0';
	strlcpy(md, line, sizeof(md));
	f = fopen(STATE_FILE, "w");
	ATF_REQUIRE(f != NULL);
	fprintf(f, "%s %s\n", md, pool);
	(void)fclose(f);
	ATF_REQUIRE(sh("zpool create -m %s %s /dev/%s", mnt, pool, md) == 0);
	ATF_REQUIRE(sh("zfs create -o direct=standard %s/std", pool) == 0);
	ATF_REQUIRE(sh("zfs create -o direct=always %s/always", pool) == 0);
	ATF_REQUIRE(sh("zfs create -o direct=standard -o compression=off "
	    "-o recordsize=%d "
	    "%s/small", getpagesize(), pool) == 0);
}

static void
pool_cleanup(void)
{
	char line[96], m[32], p[32];
	FILE *f;

	if ((f = fopen(STATE_FILE, "r")) == NULL)
		return;
	if (fgets(line, sizeof(line), f) != NULL &&
	    sscanf(line, "%31s %31s", m, p) == 2) {
		(void)sh("zpool destroy -f %s", p);
		(void)sh("mdconfig -d -u %s", m);
	}
	(void)fclose(f);
}

/* The address of the shared page, which must be an OBJT_PHYS mapping. */
static void *
shared_page(void)
{
	struct kinfo_vmentry *kv;
	uintptr_t va;
	void *tk;
	int cnt, i, type;

	ATF_REQUIRE(elf_aux_info(AT_TIMEKEEP, &tk, sizeof(tk)) == 0);
	va = trunc_page((uintptr_t)tk);
	kv = kinfo_getvmmap(getpid(), &cnt);
	ATF_REQUIRE(kv != NULL);
	type = -1;
	for (i = 0; i < cnt; i++) {
		if (va >= kv[i].kve_start && va < kv[i].kve_end)
			type = kv[i].kve_type;
	}
	free(kv);
	ATF_REQUIRE_MSG(type == KVME_TYPE_PHYS,
	    "the shared page mapping has type %d, not KVME_TYPE_PHYS", type);
	return ((void *)va);
}

/*
 * Write the shared page to path at offset 0 and check the file: every byte
 * that did not change between two snapshots of the page taken around the
 * write (the time keeping data changes all the time) must be in the file.
 */
static void
write_shared_page(const char *path, int oflags)
{
	char *before, *after, *file, *sp;
	size_t i, ps, stable;
	ssize_t n;
	int fd;

	ps = getpagesize();
	sp = shared_page();
	before = malloc(ps);
	after = malloc(ps);
	file = malloc(ps);
	ATF_REQUIRE(before != NULL && after != NULL && file != NULL);

	fd = open(path, O_RDWR | O_CREAT | O_TRUNC | oflags, 0644);
	ATF_REQUIRE_MSG(fd >= 0, "open %s: %s", path, strerror(errno));
	memcpy(before, sp, ps);
	n = pwrite(fd, sp, ps, 0);
	memcpy(after, sp, ps);
	ATF_REQUIRE_MSG(n == (ssize_t)ps, "pwrite %s: %zd, %s", path, n,
	    strerror(errno));
	ATF_REQUIRE(close(fd) == 0);

	fd = open(path, O_RDONLY);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(pread(fd, file, ps, 0) == (ssize_t)ps);
	ATF_REQUIRE(close(fd) == 0);
	stable = 0;
	for (i = 0; i < ps; i++) {
		if (before[i] != after[i])
			continue;
		stable++;
		ATF_REQUIRE_MSG(file[i] == before[i],
		    "%s: byte %zu is %#x, the shared page has %#x", path, i,
		    (unsigned char)file[i], (unsigned char)before[i]);
	}
	ATF_REQUIRE_MSG(stable >= ps / 2, "only %zu stable bytes", stable);
	free(before);
	free(after);
	free(file);
}

/* A largepage shared memory mapping of the smallest large page size. */
static char *
largepage(size_t *szp)
{
	size_t ps[MAXPAGESIZES];
	char *p;
	int fd, n;

	n = getpagesizes(ps, MAXPAGESIZES);
	ATF_REQUIRE(n > 0);
	if (n < 2)
		atf_tc_skip("no large page sizes");
	fd = shm_create_largepage(SHM_ANON, O_CREAT | O_RDWR, 1,
	    SHM_LARGEPAGE_ALLOC_DEFAULT, 0);
	if (fd < 0 && errno == ENOTTY)
		atf_tc_skip("no large page support");
	ATF_REQUIRE_MSG(fd >= 0, "shm_create_largepage: %s", strerror(errno));
	if (ftruncate(fd, ps[1]) != 0) {
		if (errno == ENOMEM)
			atf_tc_skip("no free %zu-byte large page", ps[1]);
		atf_tc_fail("ftruncate %zu: %s", ps[1], strerror(errno));
	}
	p = mmap(NULL, ps[1], PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	ATF_REQUIRE(close(fd) == 0);
	*szp = ps[1];
	return (p);
}

static void
fill(char *p, size_t sz, unsigned seed)
{
	size_t i;

	for (i = 0; i < sz; i++)
		p[i] = (char)(seed + i * 7 + i / 4096);
}

ATF_TC_WITH_CLEANUP(shared_page_write_odirect);
ATF_TC_HEAD(shared_page_write_odirect, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "An O_DIRECT write(2) from the shared page to a direct=standard "
	    "file system succeeds and writes the page");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.progs", "zpool zfs mdconfig");
}
ATF_TC_BODY(shared_page_write_odirect, tc)
{
	char path[MAXPATHLEN];

	pool_setup();
	snprintf(path, sizeof(path), "%s/std/f", mnt);
	write_shared_page(path, O_DIRECT);
	snprintf(path, sizeof(path), "%s/small/f", mnt);
	write_shared_page(path, O_DIRECT);
}
ATF_TC_CLEANUP(shared_page_write_odirect, tc)
{
	pool_cleanup();
}

ATF_TC_WITH_CLEANUP(shared_page_write_direct_always);
ATF_TC_HEAD(shared_page_write_direct_always, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A write(2) without O_DIRECT from the shared page to a "
	    "direct=always file system succeeds and writes the page");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.progs", "zpool zfs mdconfig");
}
ATF_TC_BODY(shared_page_write_direct_always, tc)
{
	char path[MAXPATHLEN];

	pool_setup();
	snprintf(path, sizeof(path), "%s/always/f", mnt);
	write_shared_page(path, 0);
}
ATF_TC_CLEANUP(shared_page_write_direct_always, tc)
{
	pool_cleanup();
}

ATF_TC_WITH_CLEANUP(largepage_write_odirect);
ATF_TC_HEAD(largepage_write_odirect, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "An O_DIRECT write(2) from largepage shared memory succeeds "
	    "and writes the data");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.progs", "zpool zfs mdconfig");
}
ATF_TC_BODY(largepage_write_odirect, tc)
{
	char path[MAXPATHLEN], *buf, *lp;
	size_t sz;
	int fd;

	pool_setup();
	lp = largepage(&sz);
	fill(lp, sz, 1);
	snprintf(path, sizeof(path), "%s/std/f", mnt);
	fd = open(path, O_RDWR | O_CREAT | O_TRUNC | O_DIRECT, 0644);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_MSG(pwrite(fd, lp, sz, 0) == (ssize_t)sz, "pwrite: %s",
	    strerror(errno));
	ATF_REQUIRE(close(fd) == 0);

	buf = malloc(sz);
	ATF_REQUIRE(buf != NULL);
	fd = open(path, O_RDONLY);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(pread(fd, buf, sz, 0) == (ssize_t)sz);
	ATF_REQUIRE(close(fd) == 0);
	ATF_REQUIRE_MSG(memcmp(buf, lp, sz) == 0, "the file differs");
	free(buf);
}
ATF_TC_CLEANUP(largepage_write_odirect, tc)
{
	pool_cleanup();
}

ATF_TC_WITH_CLEANUP(largepage_read_odirect);
ATF_TC_HEAD(largepage_read_odirect, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "An O_DIRECT read(2) into largepage shared memory returns the "
	    "file's data");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.progs", "zpool zfs mdconfig");
}
ATF_TC_BODY(largepage_read_odirect, tc)
{
	char path[MAXPATHLEN], *buf, *lp;
	size_t sz;
	int fd;

	pool_setup();
	lp = largepage(&sz);
	buf = malloc(sz);
	ATF_REQUIRE(buf != NULL);
	fill(buf, sz, 3);
	snprintf(path, sizeof(path), "%s/std/f", mnt);
	fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(pwrite(fd, buf, sz, 0) == (ssize_t)sz);
	ATF_REQUIRE(fsync(fd) == 0);
	ATF_REQUIRE(close(fd) == 0);

	memset(lp, 0, sz);
	fd = open(path, O_RDONLY | O_DIRECT);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_MSG(pread(fd, lp, sz, 0) == (ssize_t)sz, "pread: %s",
	    strerror(errno));
	ATF_REQUIRE(close(fd) == 0);
	ATF_REQUIRE_MSG(memcmp(buf, lp, sz) == 0, "the data read differs");
	free(buf);
}
ATF_TC_CLEANUP(largepage_read_odirect, tc)
{
	pool_cleanup();
}

#define	VERIFY_SYSCTL	"vfs.zfs.vdev.direct_write_verify"
#define	VERIFY_STATE	"verify"
#define	VERIFY_WRITES	8000

/* The pool's DIO (Direct I/O verify error) count for its md vdev. */
static long
dio_verify_errors(void)
{
	char line[256], name[64], cmd[128];
	long dio, n;
	FILE *f;

	snprintf(cmd, sizeof(cmd), "zpool status -d -p %s", pool);
	f = popen(cmd, "r");
	ATF_REQUIRE(f != NULL);
	dio = -1;
	while (fgets(line, sizeof(line), f) != NULL) {
		if (sscanf(line, " %63s %*s %*s %*s %*s %ld", name, &n) == 2 &&
		    strcmp(name, md) == 0)
			dio = n;
	}
	(void)pclose(f);
	ATF_REQUIRE_MSG(dio >= 0, "no DIO count for %s in zpool status", md);
	return (dio);
}

ATF_TC_WITH_CLEANUP(shared_page_write_verify);
ATF_TC_HEAD(shared_page_write_verify, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Many O_DIRECT writes from the shared page store blocks whose "
	    "checksum matches: no Direct I/O write verify error, and the file "
	    "reads back from disk");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.progs", "zpool zfs mdconfig");
	atf_tc_set_md_var(tc, "timeout", "600");
}
ATF_TC_BODY(shared_page_write_verify, tc)
{
	char path[MAXPATHLEN], *buf, *sp;
	size_t len, ps;
	ssize_t n;
	long i, failed;
	FILE *f;
	int fd, old, on;

	pool_setup();
	sp = shared_page();
	ps = getpagesize();

	/*
	 * With the verify on, a Direct I/O write whose source changed after
	 * it was checksummed fails with EIO and counts in the DIO column
	 * instead of storing a block whose checksum does not match.  Without
	 * INVARIANTS that is the only sign of an unstable source, and the
	 * shared page's time keeping data changes several times a second.
	 */
	len = sizeof(old);
	ATF_REQUIRE(sysctlbyname(VERIFY_SYSCTL, &old, &len, NULL, 0) == 0);
	f = fopen(VERIFY_STATE, "w");
	ATF_REQUIRE(f != NULL);
	fprintf(f, "%d\n", old);
	ATF_REQUIRE(fclose(f) == 0);
	on = 1;
	ATF_REQUIRE(sysctlbyname(VERIFY_SYSCTL, NULL, NULL, &on,
	    sizeof(on)) == 0);

	snprintf(path, sizeof(path), "%s/small/f", mnt);
	fd = open(path, O_RDWR | O_CREAT | O_TRUNC | O_DIRECT, 0644);
	ATF_REQUIRE_MSG(fd >= 0, "open %s: %s", path, strerror(errno));
	failed = 0;
	for (i = 0; i < VERIFY_WRITES; i++) {
		if (pwrite(fd, sp, ps, (off_t)i * ps) != (ssize_t)ps)
			failed++;
	}
	ATF_REQUIRE(fsync(fd) == 0);
	ATF_REQUIRE(close(fd) == 0);
	ATF_CHECK_EQ_MSG(failed, 0, "%ld of %d O_DIRECT writes failed",
	    failed, VERIFY_WRITES);
	ATF_CHECK_EQ_MSG(dio_verify_errors(), 0,
	    "Direct I/O write verify errors on %s", md);

	/* Read the file back from disk, not from the ARC. */
	ATF_REQUIRE(sh("zpool export %s", pool) == 0);
	ATF_REQUIRE(sh("zpool import -d /dev/%s %s", md, pool) == 0);
	buf = malloc(ps);
	ATF_REQUIRE(buf != NULL);
	fd = open(path, O_RDONLY);
	ATF_REQUIRE(fd >= 0);
	for (i = 0; i < VERIFY_WRITES; i++) {
		n = pread(fd, buf, ps, (off_t)i * ps);
		ATF_REQUIRE_MSG(n == (ssize_t)ps, "pread page %ld: %zd, %s", i,
		    n, strerror(errno));
	}
	ATF_REQUIRE(close(fd) == 0);
	free(buf);
}
ATF_TC_CLEANUP(shared_page_write_verify, tc)
{
	FILE *f;
	int old;

	if ((f = fopen(VERIFY_STATE, "r")) != NULL) {
		if (fscanf(f, "%d", &old) == 1)
			(void)sysctlbyname(VERIFY_SYSCTL, NULL, NULL, &old,
			    sizeof(old));
		(void)fclose(f);
	}
	pool_cleanup();
}

ATF_TC_WITH_CLEANUP(coredump);
ATF_TC_HEAD(coredump, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A core dump, which includes the shared page, to a direct=standard "
	    "file system with a one-page recordsize is written");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.progs", "zpool zfs mdconfig");
}
ATF_TC_BODY(coredump, tc)
{
	char corefile[MAXPATHLEN], dir[MAXPATHLEN];
	struct dirent *de;
	struct stat sb;
	size_t len, nl;
	DIR *d;
	pid_t pid;
	int status;

	len = sizeof(corefile);
	ATF_REQUIRE(sysctlbyname("kern.corefile", corefile, &len, NULL,
	    0) == 0);
	if (strcmp(corefile, "%N.core") != 0)
		atf_tc_skip("kern.corefile is \"%s\", not the default "
		    "\"%%N.core\"", corefile);

	pool_setup();
	(void)shared_page();
	snprintf(dir, sizeof(dir), "%s/small", mnt);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		struct rlimit rl = { RLIM_INFINITY, RLIM_INFINITY };

		if (chdir(dir) != 0 || setrlimit(RLIMIT_CORE, &rl) != 0)
			_exit(1);
		signal(SIGABRT, SIG_DFL);
		abort();
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE_MSG(WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT,
	    "status %#x", status);
	ATF_REQUIRE_MSG(WCOREDUMP(status), "no core was dumped");

	d = opendir(dir);
	ATF_REQUIRE(d != NULL);
	nl = 0;
	while ((de = readdir(d)) != NULL) {
		len = strlen(de->d_name);
		if (len > 5 && strcmp(de->d_name + len - 5, ".core") == 0) {
			ATF_REQUIRE(fstatat(dirfd(d), de->d_name, &sb, 0) == 0);
			ATF_REQUIRE_MSG(sb.st_size > 0, "%s is empty",
			    de->d_name);
			nl++;
		}
	}
	(void)closedir(d);
	ATF_REQUIRE_MSG(nl == 1, "%zu core files in %s", nl, dir);
}
ATF_TC_CLEANUP(coredump, tc)
{
	pool_cleanup();
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, shared_page_write_odirect);
	ATF_TP_ADD_TC(tp, shared_page_write_direct_always);
	ATF_TP_ADD_TC(tp, largepage_write_odirect);
	ATF_TP_ADD_TC(tp, largepage_read_odirect);
	ATF_TP_ADD_TC(tp, shared_page_write_verify);
	ATF_TP_ADD_TC(tp, coredump);
	return (atf_no_error());
}
