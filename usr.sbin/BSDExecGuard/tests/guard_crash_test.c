/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * The guard's store across crashes
 * (mapped-state-library.md 15.4, G1), on the guest tiers:
 *  - ufs_system_crash_rebuilds: a store on UFS on g_vcache, compiled by a
 *    guard that dies without closing it, then a power cut that lands a
 *    seeded subset of the cached writes and "another boot": the next open
 *    rebuilds the store whole (or finds none), the guard compiles it, and
 *    it answers as the configuration does; it is never kept as it was
 *    (test kernel: options GEOM_VCACHE_TEST, DEFERRED_TEST_KERNEL_TIER
 *    elsewhere);
 *  - zfs_checksum_restart_bound: zinject(8) checksum errors on the store's
 *    data file: the next start rebuilds and compiles in one open, so a
 *    damaged store costs one start, not a loop (ZFS root tier,
 *    DEFERRED_ZFS_ROOT_TIER elsewhere);
 * A real boot environment switch needs a reboot, which a test case cannot
 * make: the manifest's boot environment input is pinned by guard_store_test
 * (store_be_change_recompiles, store_be_identity_real).
 * The g_vcache helpers are libmapstate's test helpers (mapstate_vcache.h,
 * slice T0).
 */

#include <sys/param.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "mapstate_vcache.h"

#include "guard.h"

#define	READERS		4
#define	EG_EPOCH	"execguard.epoch"
#define	EG_DATA		"execguard/data.mdb"

/* A program file of the work directory and the configuration naming it. */
static char wd[PATH_MAX], prog[PATH_MAX];

static void
gc_write(const char *path, const char *text, mode_t mode)
{
	int fd;

	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	ATF_REQUIRE_MSG(fd != -1, "%s: %s", path, strerror(errno));
	ATF_REQUIRE_EQ((ssize_t)strlen(text), write(fd, text, strlen(text)));
	ATF_REQUIRE_EQ(0, fchown(fd, 0, 0));
	ATF_REQUIRE_EQ(0, fchmod(fd, mode));
	ATF_REQUIRE_EQ(0, close(fd));
}

static struct eg_config *
gc_config(void)
{
	struct eg_config *cfg;
	char decl[PATH_MAX + 128], err[256], p[PATH_MAX + 16];

	ATF_REQUIRE(getcwd(wd, sizeof(wd)) != NULL);
	ATF_REQUIRE_EQ(0, chmod(".", 0755));
	snprintf(prog, sizeof(prog), "%s/prog", wd);
	gc_write("prog", "x\n", 0755);
	(void)mkdir("base", 0755);
	(void)mkdir("local", 0755);
	gc_write("c.ucl", "brokers { \"L\" { priority = 1; } }\n", 0644);
	snprintf(decl, sizeof(decl), "program \"%s\" { broker = \"required\"; "
	    "broker_label = \"L\"; }\n", prog);
	gc_write("base/a.ucl", decl, 0644);
	snprintf(p, sizeof(p), "%s/c.ucl", wd);
	err[0] = '\0';
	ATF_REQUIRE_EQ_MSG(0, eg_config_load(p, "base", "local", &cfg, err,
	    sizeof(err)), "%s", err);
	return (cfg);
}

static int
gc_sync(struct eg_store *st, const struct eg_config *cfg, const char *be)
{
	uint8_t m[EG_STORE_MANIFEST_LEN];
	int error, what;

	eg_store_manifest(cfg, be, m);
	error = eg_store_sync_config(st, cfg, m, &what);
	ATF_REQUIRE_MSG(error == 0, "compile: %s", strerror(error));
	return (what);
}

/* The store answers the configuration's declaration of prog. */
static void
gc_answers(struct eg_store *st)
{
	struct eg_store_view *sv;
	struct eg_store_prog sp;

	ATF_REQUIRE_EQ(0, eg_store_view_alloc(st, &sv));
	ATF_REQUIRE_EQ_MSG(0, eg_store_program(sv, NULL, prog, &sp),
	    "the store does not declare %s", prog);
	ATF_CHECK_EQ(EG_POLICY_REQUIRED, sp.policy);
	ATF_CHECK_STREQ("L", sp.label);
	eg_store_view_free(sv);
}

/* The epoch file in dfd gets another boot id, as a reboot leaves it. */
static void
gc_other_boot(int dfd)
{
	uint8_t e[EPT_SIZE];
	int fd, i;

	fd = openat(dfd, EG_EPOCH, O_RDWR);
	if (fd == -1)
		return;		/* the cut landed no epoch file */
	if (pread(fd, e, EPT_SIZE, 0) != EPT_SIZE) {
		(void)close(fd);
		return;		/* a short epoch: the library's garbled case */
	}
	for (i = 0; i < 16; i++)
		e[EPT_BOOTID + i] ^= 0xff;
	le32enc(e + EPT_CRC, mt_crc32c(e, EPT_CRC));
	ATF_REQUIRE_EQ(EPT_SIZE, pwrite(fd, e, EPT_SIZE, 0));
	(void)close(fd);
}

ATF_TC_WITH_CLEANUP(ufs_system_crash_rebuilds);
ATF_TC_HEAD(ufs_system_crash_rebuilds, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "is.exclusive", "true");
}
ATF_TC_CLEANUP(ufs_system_crash_rebuilds, tc)
{

	vc_cleanup();
}
ATF_TC_BODY(ufs_system_crash_rebuilds, tc)
{
	struct eg_config *cfg;
	struct eg_store *st;
	struct stack stk;
	intmax_t seed;
	pid_t pid;
	int dfd, error, status, what;

	VC_REQUIRE();
	seed = strtoimax(atf_tc_get_config_var_wd(tc, "seed", "1"), NULL, 10);
	cfg = gc_config();
	stack_ufs(&stk, false);
	/* A guard compiles the store and dies with it open. */
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		uint8_t m[EG_STORE_MANIFEST_LEN];

		dfd = open(stk.mnt, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		if (dfd == -1 || eg_store_open(dfd, READERS, 0, &st) != 0)
			_exit(1);
		eg_store_manifest(cfg, NULL, m);
		/* No close: the guard dies with the store open. */
		_exit(eg_store_sync_config(st, cfg, m, &what) == 0 &&
		    what == EG_STORE_COMPILED ? 0 : 2);
	}
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "the first guard: status %#x", status);
	stack_cut(&stk, "reorder", seed);	/* chdir(stk.mnt) */
	dfd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	ATF_REQUIRE(dfd != -1);
	gc_other_boot(dfd);
	error = eg_store_open(dfd, READERS, 0, &st);
	ATF_REQUIRE_MSG(error == 0, "seed %jd: open after the cut: %s (%s)",
	    seed, strerror(error), mapstate_errdetail());
	what = gc_sync(st, cfg, NULL);
	printf("seed %jd: rebuilt %d, what %#x\n", seed,
	    (int)eg_store_rebuilt(st), what);
	ATF_CHECK_MSG((what & EG_STORE_COMPILED) != 0, "seed %jd: the store "
	    "was kept after a system crash on UFS", seed);
	gc_answers(st);
	ATF_CHECK_EQ(0, eg_store_close(st));
	(void)close(dfd);
	stack_teardown(&stk);
	eg_config_free(cfg);
}

/* A pool of its own on a swap-backed md(4) disk (mapstate_zinject_test). */
static char zpool_name[32], zmd[32], zmnt[PATH_MAX];

static void
gc_zfs_require(void)
{
	struct statfs sfs;

	ATF_REQUIRE(statfs(".", &sfs) == 0);
	if (strcmp(sfs.f_fstypename, "zfs") != 0)
		atf_tc_skip("DEFERRED_ZFS_ROOT_TIER: the working directory is "
		    "not on ZFS");
}

ATF_TC_WITH_CLEANUP(zfs_checksum_restart_bound);
ATF_TC_HEAD(zfs_checksum_restart_bound, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.progs", "zpool zinject mdconfig");
	atf_tc_set_md_var(tc, "is.exclusive", "true");
}
ATF_TC_BODY(zfs_checksum_restart_bound, tc)
{
	struct eg_config *cfg;
	struct eg_store *st;
	FILE *f;
	char line[64];
	int dfd, error, what;

	gc_zfs_require();
	cfg = gc_config();
	snprintf(zpool_name, sizeof(zpool_name), "egz%d", (int)getpid());
	snprintf(zmnt, sizeof(zmnt), "%s/mnt", wd);
	f = popen("mdconfig -a -t swap -s 64m", "r");
	ATF_REQUIRE(f != NULL && fgets(line, sizeof(line), f) != NULL);
	(void)pclose(f);
	line[strcspn(line, "\n")] = '\0';
	strlcpy(zmd, line, sizeof(zmd));
	f = fopen("zfs.resources", "w");
	ATF_REQUIRE(f != NULL);
	fprintf(f, "%s %s\n", zmd, zpool_name);
	(void)fclose(f);
	/* No data cached or read ahead: a read reaches the disk. */
	ATF_REQUIRE(vc_sh("zpool create -O primarycache=metadata "
	    "-O prefetch=none -O recordsize=%d -m %s %s /dev/%s",
	    getpagesize(), zmnt, zpool_name, zmd) == 0);
	dfd = open(zmnt, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	ATF_REQUIRE(dfd != -1);
	ATF_REQUIRE_EQ(0, eg_store_open(dfd, READERS, 0, &st));
	ATF_REQUIRE_EQ(EG_STORE_COMPILED, gc_sync(st, cfg, NULL));
	ATF_REQUIRE_EQ(0, eg_store_close(st));
	(void)close(dfd);
	ATF_REQUIRE(vc_sh("zpool export %s", zpool_name) == 0);
	ATF_REQUIRE(vc_sh("zpool import -d /dev/%s %s", zmd, zpool_name) == 0);
	ATF_REQUIRE(vc_sh("zinject -t data -e checksum -f 100 %s/%s", zmnt,
	    EG_DATA) == 0);
	ATF_REQUIRE_MSG(vc_sh("dd if=%s/%s of=/dev/null bs=%d status=none",
	    zmnt, EG_DATA, getpagesize()) != 0, "the data file still reads "
	    "whole");
	/* One start: the verify reads EIO, the store is rebuilt, compiled. */
	dfd = open(zmnt, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	ATF_REQUIRE(dfd != -1);
	error = eg_store_open(dfd, READERS, 0, &st);
	ATF_REQUIRE_MSG(error == 0, "open after the checksum errors: %s (%s)",
	    strerror(error), mapstate_errdetail());
	ATF_CHECK_MSG(eg_store_rebuilt(st), "the damaged store was not "
	    "rebuilt at the first start");
	what = gc_sync(st, cfg, NULL);
	ATF_CHECK_MSG((what & EG_STORE_COMPILED) != 0, "a rebuilt store was "
	    "not compiled");
	gc_answers(st);
	ATF_CHECK_EQ(0, eg_store_close(st));
	(void)close(dfd);
	ATF_REQUIRE(vc_sh("zinject -c all") == 0);
	ATF_REQUIRE(vc_sh("zpool destroy %s", zpool_name) == 0);
	ATF_REQUIRE(vc_sh("mdconfig -d -u %s", zmd) == 0);
	ATF_REQUIRE_EQ(0, unlink("zfs.resources"));
	eg_config_free(cfg);
}
ATF_TC_CLEANUP(zfs_checksum_restart_bound, tc)
{
	char md[32], pool[32];
	FILE *f;

	if ((f = fopen("zfs.resources", "r")) == NULL)
		return;
	if (fscanf(f, "%31s %31s", md, pool) == 2) {
		(void)vc_sh("zinject -c all");
		(void)vc_sh("zpool destroy -f %s", pool);
		(void)vc_sh("mdconfig -d -u %s", md);
	}
	(void)fclose(f);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, ufs_system_crash_rebuilds);
	ATF_TP_ADD_TC(tp, zfs_checksum_restart_bound);
	return (atf_no_error());
}
