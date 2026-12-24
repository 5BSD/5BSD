/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * fdatasync(2), O_DSYNC and O_SYNC writes that grow a UFS file must leave
 * the new size and block pointers on the disk when they return, as POSIX
 * requires for the metadata needed to retrieve the data.
 *
 * Each case makes a UFS file system on a swap-backed md(4) device, creates
 * a file and makes it durable with fsync(2), then grows it (within the
 * direct blocks, or past them so that an indirect block is allocated) and
 * syncs it the way the case names.  Right after that returns, with the file
 * system still mounted and nothing else written, dd(1) copies the device to
 * a second md(4) device: the copy is what a crash at that moment would
 * leave.  fsck_ffs(8) repairs the copy, which is mounted read-only, and the
 * file must have the new size and contents.
 *
 * Before FreeBSD 8ff663dde22, 1498efc4243, 26d84bb8bf9 and e8534ba3ad3 the
 * data-only sync tested the in-core IN_SIZEMOD | IN_IBLKDATA bits against
 * the chflags(2) word, skipped dirty indirect blocks, and (with soft
 * updates) could leave the inode or indirect block written with the new
 * pointers rolled back, so the copy held the old size.  The cases were
 * shown red on a kernel with none of the four commits; no case shows that
 * 1498efc4243 or e8534ba3ad3 is needed on its own.  The fsync(2) cases
 * are controls for the method and pass on either kernel.
 *
 * The window.  The copy is taken while background writes may still run,
 * so a kernel without the commits can turn green if the syncer writes the
 * inode (and its indirect block) before dd(1) reads them; a kernel with
 * them cannot turn red that way.  No tunable bounds when that happens:
 * kern.metadelay, kern.filedelay and kern.dirdelay are the delays of a
 * bufobj's first entry on the syncer worklist, but the device's bufobj may
 * already be due from the fixture's own metadata writes, the mount's lazy
 * sync (ffs_sync_lazy(), which writes dirty inodes) fires at an offset set
 * by the order of mounts, and soft updates can rush the syncer.  So the
 * case checks no time bound; an exact crash image needs a write-through
 * g_vcache cut taken at the sync's return, as mapstate_vcache_test does.
 * The margin seen: without the commits each of the nine non-control cases
 * then in this file was red in four runs (36 of 36), in runs where a case
 * took up to 19 seconds.
 */

#include <sys/param.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define	MD_FILE		"md.units"
#define	MNT		"mnt"
#define	LOOK		"look"
#define	FNAME		"f"
#define	FSCK_OUT	"fsck.out"
#define	BASE		4096		/* bytes made durable by fsync(2) */
#define	GROW		(96 * 1024)	/* bytes appended, in the direct blocks */
#define	FAR		(1024 * 1024)	/* past UFS_NDADDR 32 KB blocks */

enum how { HOW_FSYNC, HOW_FDATASYNC, HOW_ODSYNC, HOW_OSYNC };

static void
run(const char *cmd)
{
	ATF_REQUIRE_EQ_MSG(0, system(cmd), "%s", cmd);
}

static void
md_create(char *unit, size_t len)
{
	FILE *fp;

	fp = popen("mdconfig -a -t swap -s 64m", "r");
	ATF_REQUIRE(fp != NULL);
	ATF_REQUIRE(fgets(unit, len, fp) != NULL);
	ATF_REQUIRE_EQ(0, pclose(fp));
	unit[strcspn(unit, "\n")] = '\0';
	fp = fopen(MD_FILE, "a");
	ATF_REQUIRE(fp != NULL);
	fprintf(fp, "%s\n", unit);
	ATF_REQUIRE_EQ(0, fclose(fp));
}

/* A UFS file system on a new md(4) device, mounted on MNT. */
static void
fixture(bool softdep, char *unit, size_t len)
{
	char cmd[256];

	md_create(unit, len);
	snprintf(cmd, sizeof(cmd), "newfs %s /dev/%s >/dev/null",
	    softdep ? "-U" : "", unit);
	run(cmd);
	ATF_REQUIRE_EQ(0, mkdir(MNT, 0755));
	snprintf(cmd, sizeof(cmd), "mount /dev/%s %s", unit, MNT);
	run(cmd);
}

static void
cleanup(void)
{
	char cmd[256], unit[32];
	FILE *fp;

	(void)system("umount -f " LOOK " 2>/dev/null");
	(void)system("umount -f " MNT " 2>/dev/null");
	fp = fopen(MD_FILE, "r");
	if (fp == NULL)
		return;
	while (fgets(unit, sizeof(unit), fp) != NULL) {
		unit[strcspn(unit, "\n")] = '\0';
		snprintf(cmd, sizeof(cmd), "mdconfig -d -u %s", unit);
		(void)system(cmd);
	}
	fclose(fp);
}

static unsigned char
pattern(off_t off)
{
	return ((unsigned char)(off * 7 / 512 + 1));
}

static void
write_at(int fd, off_t off, size_t len)
{
	unsigned char buf[8192];
	size_t i, n;

	while (len > 0) {
		n = MIN(len, sizeof(buf));
		for (i = 0; i < n; i++)
			buf[i] = pattern(off + i);
		ATF_REQUIRE_MSG(pwrite(fd, buf, n, off) == (ssize_t)n,
		    "pwrite at %jd: %s", (intmax_t)off, strerror(errno));
		off += n;
		len -= n;
	}
}

/*
 * Check that path is size bytes long and holds the pattern at
 * [0, BASE) and [off, size), and zeros in between.
 */
static void
check_file(const char *path, off_t off, off_t size)
{
	struct stat sb;
	unsigned char buf[8192], want;
	off_t pos;
	ssize_t n, i;
	int fd;

	fd = open(path, O_RDONLY);
	ATF_REQUIRE_MSG(fd >= 0, "%s on the copy: %s", path, strerror(errno));
	ATF_REQUIRE_EQ(0, fstat(fd, &sb));
	ATF_REQUIRE_MSG(sb.st_size == size,
	    "the copy has %s at %jd bytes, %jd were synced", path,
	    (intmax_t)sb.st_size, (intmax_t)size);
	for (pos = 0; pos < size; pos += n) {
		n = pread(fd, buf, MIN((off_t)sizeof(buf), size - pos), pos);
		ATF_REQUIRE_MSG(n > 0, "read %s at %jd: %s", path,
		    (intmax_t)pos, n < 0 ? strerror(errno) : "EOF");
		for (i = 0; i < n; i++) {
			want = (pos + i < BASE || pos + i >= off) ?
			    pattern(pos + i) : 0;
			ATF_REQUIRE_MSG(buf[i] == want,
			    "the copy's %s differs at byte %jd: %#x, not %#x",
			    path, (intmax_t)(pos + i), buf[i], want);
		}
	}
	ATF_REQUIRE_EQ(0, close(fd));
}

/*
 * Make a durable BASE-byte file, write len bytes at off and sync them as
 * how says, copy the device at once, and check the copy.
 */
static void
grow_and_check(bool softdep, enum how how, off_t off, size_t len)
{
	char cmd[256], unit[32], copy[32];
	int fd, oflags, status;

	fixture(softdep, unit, sizeof(unit));
	md_create(copy, sizeof(copy));

	fd = open(MNT "/" FNAME, O_RDWR | O_CREAT | O_EXCL, 0644);
	ATF_REQUIRE_MSG(fd >= 0, "create: %s", strerror(errno));
	write_at(fd, 0, BASE);
	ATF_REQUIRE_EQ(0, fsync(fd));
	ATF_REQUIRE_EQ(0, close(fd));

	oflags = O_RDWR;
	if (how == HOW_ODSYNC)
		oflags |= O_DSYNC;
	else if (how == HOW_OSYNC)
		oflags |= O_SYNC;
	fd = open(MNT "/" FNAME, oflags);
	ATF_REQUIRE_MSG(fd >= 0, "open: %s", strerror(errno));
	write_at(fd, off, len);
	if (how == HOW_FSYNC)
		ATF_REQUIRE_EQ(0, fsync(fd));
	else if (how == HOW_FDATASYNC)
		ATF_REQUIRE_EQ(0, fdatasync(fd));

	/* The descriptor stays open: close(2) must not write anything. */
	snprintf(cmd, sizeof(cmd),
	    "dd if=/dev/%s of=/dev/%s bs=1m status=none", unit, copy);
	run(cmd);
	ATF_REQUIRE_EQ(0, close(fd));

	/*
	 * fsck_ffs -y exits 0 once it has left the copy clean.  Anything else
	 * (16, ERERUN: a repair needs another pass; 2, a return to single user;
	 * 8, a fatal error) is not the same red as lost data: say so, with
	 * fsck's report on stderr.
	 */
	snprintf(cmd, sizeof(cmd), "fsck_ffs -y /dev/%s >" FSCK_OUT " 2>&1",
	    copy);
	status = system(cmd);
	if (status == -1 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		(void)system("cat " FSCK_OUT " >&2");
		atf_tc_fail("fsck_ffs -y on the copy: status %#x (exit %d); "
		    "fsck did not leave the copy clean, see stderr", status,
		    WIFEXITED(status) ? WEXITSTATUS(status) : -1);
	}
	ATF_REQUIRE_EQ(0, mkdir(LOOK, 0755));
	snprintf(cmd, sizeof(cmd), "mount -o ro /dev/%s %s", copy, LOOK);
	run(cmd);
	check_file(LOOK "/" FNAME, off, off + len);
}

#define	DATASYNC_TC(name, softdep, how, off, len, descr)		\
ATF_TC_WITH_CLEANUP(name);						\
ATF_TC_HEAD(name, tc)							\
{									\
	atf_tc_set_md_var(tc, "descr", descr);				\
	atf_tc_set_md_var(tc, "require.user", "root");			\
	atf_tc_set_md_var(tc, "require.progs",				\
	    "mdconfig newfs fsck_ffs dd");				\
}									\
ATF_TC_BODY(name, tc)							\
{									\
	grow_and_check(softdep, how, off, len);				\
}									\
ATF_TC_CLEANUP(name, tc)						\
{									\
	cleanup();							\
}

DATASYNC_TC(fsync_grow_su, true, HOW_FSYNC, BASE, GROW,
    "Control: fsync(2) after appending in the direct blocks, soft updates")
DATASYNC_TC(fsync_indirect_su, true, HOW_FSYNC, FAR, GROW,
    "Control: fsync(2) after a write that allocates an indirect block, "
    "soft updates")
DATASYNC_TC(fdatasync_grow_su, true, HOW_FDATASYNC, BASE, GROW,
    "fdatasync(2) after appending in the direct blocks writes the new "
    "size and pointers, soft updates")
DATASYNC_TC(fdatasync_indirect_su, true, HOW_FDATASYNC, FAR, GROW,
    "fdatasync(2) after a write that allocates an indirect block writes "
    "the inode and the indirect block, soft updates")
DATASYNC_TC(odsync_grow_su, true, HOW_ODSYNC, BASE, GROW,
    "O_DSYNC writes appending in the direct blocks write the new size and "
    "pointers, soft updates")
DATASYNC_TC(odsync_indirect_su, true, HOW_ODSYNC, FAR, GROW,
    "An O_DSYNC write that allocates an indirect block writes the inode "
    "and the indirect block, soft updates")
DATASYNC_TC(osync_grow_su, true, HOW_OSYNC, BASE, GROW,
    "O_SYNC writes appending in the direct blocks leave the new size and "
    "pointers on disk, soft updates")
DATASYNC_TC(osync_indirect_su, true, HOW_OSYNC, FAR, GROW,
    "An O_SYNC write that allocates an indirect block leaves the inode "
    "and the indirect block on disk, soft updates")
DATASYNC_TC(fdatasync_grow_nosu, false, HOW_FDATASYNC, BASE, GROW,
    "fdatasync(2) after appending in the direct blocks writes the new "
    "size and pointers, no soft updates")
DATASYNC_TC(fdatasync_indirect_nosu, false, HOW_FDATASYNC, FAR, GROW,
    "fdatasync(2) after a write that allocates an indirect block writes "
    "the inode and the indirect block, no soft updates")
DATASYNC_TC(odsync_grow_nosu, false, HOW_ODSYNC, BASE, GROW,
    "O_DSYNC writes appending in the direct blocks write the new size and "
    "pointers, no soft updates")
DATASYNC_TC(odsync_indirect_nosu, false, HOW_ODSYNC, FAR, GROW,
    "An O_DSYNC write that allocates an indirect block writes the inode "
    "and the indirect block, no soft updates")

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, fsync_grow_su);
	ATF_TP_ADD_TC(tp, fsync_indirect_su);
	ATF_TP_ADD_TC(tp, fdatasync_grow_su);
	ATF_TP_ADD_TC(tp, fdatasync_indirect_su);
	ATF_TP_ADD_TC(tp, odsync_grow_su);
	ATF_TP_ADD_TC(tp, odsync_indirect_su);
	ATF_TP_ADD_TC(tp, osync_grow_su);
	ATF_TP_ADD_TC(tp, osync_indirect_su);
	ATF_TP_ADD_TC(tp, fdatasync_grow_nosu);
	ATF_TP_ADD_TC(tp, fdatasync_indirect_nosu);
	ATF_TP_ADD_TC(tp, odsync_grow_nosu);
	ATF_TP_ADD_TC(tp, odsync_indirect_nosu);
	return (atf_no_error());
}
