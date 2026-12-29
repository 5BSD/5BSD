/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * LinuxKPI request_firmware_nowait() called from a KLD with THIS_MODULE,
 * as the LinuxKPI driver modules that use it (iwlwifi, rtw88) call it.
 *
 * The cases load the test module lkpifw.ko (installed beside this program,
 * sys/modules/lkpifw_test) by absolute path and drive it through
 * debug.lkpifw_test.*.  A write of a firmware name to
 * debug.lkpifw_test.request makes the request and returns once the
 * callback has run.
 *
 * The contract pinned is FreeBSD main's: the request returns 0, the
 * callback runs once with the image, or with NULL when there is none, and
 * the request takes no reference on the caller's KLD, nor on a device
 * whose bus has no deferred unbind (a PCI device: LinuxKPI PCI detach
 * fails with EBUSY while another device reference remains).  Before
 * fix/iwlwifi-firmware-load the request held the caller's KLD by its
 * THIS_MODULE value and failed with ENODEV when none matched; on amd64
 * THIS_MODULE (&__this_linker_file, an R_X86_64_32S relocation) keeps only
 * 32 bits of the linker_file_t, so it never matched, and iwlwifi failed
 * its attach with "Couldn't request the fw" and 19.
 *
 * The present-file case also pins firmware(9)'s /boot/firmware/<name> read
 * in the request's task context.  The cleanups unload lkpifw and remove the
 * file, and /boot/firmware if the case created it, whatever the body did.
 * firmware(9) keeps the image it read (about 4 KB) registered until an
 * unload pass runs: firmware_put() queues that pass only for images a KLD
 * provided.
 */

#include <sys/param.h>
#include <sys/linker.h>
#include <sys/module.h>
#include <sys/stat.h>
#include <sys/sysctl.h>

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <atf-c.h>

#define	LKPIFW_FILE	"lkpifw.ko"
#define	FW_DIR		"/boot/firmware"
/*
 * A new name per run: a reused name could be answered from firmware(9)'s
 * registry instead of read.  The body records the path (and whether it
 * created FW_DIR) in the work directory for the cleanup, which runs in
 * another process.
 */
#define	FW_PATH_RECORD	"fw_path"
#define	FW_DIR_RECORD	"fw_dir_created"
static char fw_name[64], fw_path[MAXPATHLEN];
#define	FW_SIZE		4099

static int
lkpifw_load(const atf_tc_t *tc)
{
	char path[MAXPATHLEN];
	int id;

	ATF_REQUIRE_MSG(kldfind(LKPIFW_FILE) == -1 && errno == ENOENT,
	    "lkpifw is already loaded before the case starts");
	snprintf(path, sizeof(path), "%s/%s",
	    atf_tc_get_config_var(tc, "srcdir"), LKPIFW_FILE);
	id = kldload(path);
	ATF_REQUIRE_MSG(id != -1, "kldload %s: %s", path, strerror(errno));
	return (id);
}

static int
lkpifw_refs(int id)
{
	struct kld_file_stat st;

	memset(&st, 0, sizeof(st));
	st.version = sizeof(st);
	ATF_REQUIRE_MSG(kldstat(id, &st) == 0, "kldstat %d: %s", id,
	    strerror(errno));
	return (st.refs);
}

static void
lkpifw_cleanup(void)
{
	char path[MAXPATHLEN];
	ssize_t n;
	int fd, id;

	if ((id = kldfind(LKPIFW_FILE)) != -1)
		(void)kldunload(id);
	if ((fd = open(FW_PATH_RECORD, O_RDONLY)) != -1) {
		n = read(fd, path, sizeof(path) - 1);
		(void)close(fd);
		if (n > 0) {
			path[n] = '\0';
			(void)unlink(path);
		}
	}
	if (access(FW_DIR_RECORD, F_OK) == 0)
		(void)rmdir(FW_DIR);
}

/* Request NAME; return 0 or the errno of the sysctl write. */
static int
request(const char *name)
{

	if (sysctlbyname("debug.lkpifw_test.request", NULL, NULL, name,
	    strlen(name) + 1) == 0)
		return (0);
	return (errno);
}

static u_long
read_ulong(const char *oid)
{
	u_long v;
	size_t len;

	len = sizeof(v);
	ATF_REQUIRE_MSG(sysctlbyname(oid, &v, &len, NULL, 0) == 0,
	    "%s: %s", oid, strerror(errno));
	return (v);
}

static int
read_int(const char *oid)
{
	int v;
	size_t len;

	len = sizeof(v);
	ATF_REQUIRE_MSG(sysctlbyname(oid, &v, &len, NULL, 0) == 0,
	    "%s: %s", oid, strerror(errno));
	return (v);
}

ATF_TC_WITH_CLEANUP(nowait_from_kld_runs_callback);
ATF_TC_HEAD(nowait_from_kld_runs_callback, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "request_firmware_nowait(THIS_MODULE, ...) from a KLD for an image "
	    "nobody has returns 0, runs the callback once with NULL, and takes "
	    "no reference on the KLD or the device");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(nowait_from_kld_runs_callback, tc)
{
	int after, calls, devrefs, error, id, refs;

	id = lkpifw_load(tc);
	refs = lkpifw_refs(id);
	error = request("lkpifw-test-no-such-image.bin");
	ATF_REQUIRE_MSG(error == 0,
	    "request_firmware_nowait from a KLD: %s (ENODEV: the request "
	    "held the KLD by THIS_MODULE, which names no linker file)",
	    strerror(error));
	calls = read_int("debug.lkpifw_test.calls");
	ATF_CHECK_EQ_MSG(calls, 1, "the callback ran %d times, not once",
	    calls);
	devrefs = read_int("debug.lkpifw_test.dev_refs");
	ATF_CHECK_EQ_MSG(devrefs, 1, "the callback saw %d device references; "
	    "the request must take none on a bus without async hooks",
	    devrefs);
	ATF_CHECK_EQ_MSG(read_int("debug.lkpifw_test.loaded"), 0,
	    "the callback received an image nobody has");
	after = lkpifw_refs(id);
	ATF_CHECK_EQ_MSG(after, refs,
	    "the request left the KLD's reference count at %d, was %d "
	    "(it takes none)",
	    after, refs);
}
ATF_TC_CLEANUP(nowait_from_kld_runs_callback, tc)
{
	lkpifw_cleanup();
}

ATF_TC_WITH_CLEANUP(nowait_from_kld_reads_boot_firmware_file);
ATF_TC_HEAD(nowait_from_kld_reads_boot_firmware_file, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "request_firmware_nowait(THIS_MODULE, ...) from a KLD hands the "
	    "callback the bytes of /boot/firmware/<name> (firmware(9) binary "
	    "file, read in the request's task)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(nowait_from_kld_reads_boot_firmware_file, tc)
{
	unsigned char buf[FW_SIZE];
	u_long got, sum;
	size_t i;
	int after, error, fd, id, refs;

	sum = 0;
	for (i = 0; i < sizeof(buf); i++) {
		buf[i] = (unsigned char)(i * 7 + 3);
		sum += buf[i];
	}
	snprintf(fw_name, sizeof(fw_name), "lkpifw-test-%d.bin", (int)getpid());
	snprintf(fw_path, sizeof(fw_path), "%s/%s", FW_DIR, fw_name);
	fd = open(FW_PATH_RECORD, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	ATF_REQUIRE(fd != -1);
	ATF_REQUIRE(write(fd, fw_path, strlen(fw_path)) ==
	    (ssize_t)strlen(fw_path));
	ATF_REQUIRE(close(fd) == 0);
	if (mkdir(FW_DIR, 0755) == 0) {
		fd = open(FW_DIR_RECORD, O_WRONLY | O_CREAT | O_TRUNC, 0644);
		ATF_REQUIRE(fd != -1 && close(fd) == 0);
	} else
		ATF_REQUIRE_MSG(errno == EEXIST, "mkdir %s: %s", FW_DIR,
		    strerror(errno));
	fd = open(fw_path, O_WRONLY | O_CREAT | O_EXCL, 0444);
	ATF_REQUIRE_MSG(fd != -1, "create %s: %s", fw_path, strerror(errno));
	ATF_REQUIRE(write(fd, buf, sizeof(buf)) == (ssize_t)sizeof(buf));
	ATF_REQUIRE(close(fd) == 0);

	id = lkpifw_load(tc);
	refs = lkpifw_refs(id);
	error = request(fw_name);
	ATF_REQUIRE_MSG(error == 0,
	    "request_firmware_nowait from a KLD: %s (ENODEV: the request "
	    "held the KLD by THIS_MODULE, which names no linker file)",
	    strerror(error));
	ATF_REQUIRE_EQ_MSG(read_int("debug.lkpifw_test.calls"), 1,
	    "the callback did not run exactly once");
	ATF_CHECK_EQ_MSG(read_int("debug.lkpifw_test.dev_refs"), 1,
	    "the request held the device over the callback");
	ATF_REQUIRE_EQ_MSG(read_int("debug.lkpifw_test.loaded"), 1,
	    "the callback received no image for %s", fw_path);
	got = read_ulong("debug.lkpifw_test.size");
	ATF_CHECK_EQ_MSG(got, (u_long)FW_SIZE, "image size %lu, file size %d",
	    got, FW_SIZE);
	got = read_ulong("debug.lkpifw_test.sum");
	ATF_CHECK_EQ_MSG(got, sum, "image byte sum %lu, file byte sum %lu",
	    got, sum);
	after = lkpifw_refs(id);
	ATF_CHECK_EQ_MSG(after, refs,
	    "the request left the KLD's reference count at %d, was %d "
	    "(it takes none)",
	    after, refs);
}
ATF_TC_CLEANUP(nowait_from_kld_reads_boot_firmware_file, tc)
{
	lkpifw_cleanup();
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, nowait_from_kld_runs_callback);
	ATF_TP_ADD_TC(tp, nowait_from_kld_reads_boot_firmware_file);
	return (atf_no_error());
}
