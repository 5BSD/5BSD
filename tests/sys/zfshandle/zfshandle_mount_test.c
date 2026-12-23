/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * TrustedZFS Phase 3 tests: anonymous mounts.  The dirfd is the only way
 * in; the handle and every root dirfd anchor the mount, and the last of them
 * to go unmounts it.
 */

#include <sys/param.h>
#include <sys/mount.h>
#include <sys/stat.h>

#include <dirent.h>
#include <fcntl.h>
#include <trustedzfs.h>

#include "zfshandle_test_helpers.h"

static void
zht_setup(const atf_tc_t *tc, char *ds, size_t dslen)
{
	zht_require(tc);
	zht_pool_create(tc);
	snprintf(ds, dslen, "%s/data", zht_pool);
	ATF_REQUIRE_EQ(0, zht_systemf("zfs create %s", ds));
}

static fsid_t
mount_fsid(int fd)
{
	struct statfs sfs;

	ATF_REQUIRE_MSG(fstatfs(fd, &sfs) == 0, "fstatfs: %s",
	    strerror(errno));
	return (sfs.f_fsid);
}

/* Is this very mount on the mount list?  Its name there is "[anon]". */
static bool
anon_mounted(const fsid_t *fsid)
{
	struct statfs *sfs;
	int i, n;

	n = getmntinfo(&sfs, MNT_NOWAIT);
	ATF_REQUIRE_MSG(n > 0, "getmntinfo: %s", strerror(errno));
	for (i = 0; i < n; i++) {
		if (memcmp(&sfs[i].f_fsid, fsid, sizeof(*fsid)) != 0)
			continue;
		ATF_REQUIRE_STREQ("[anon]", sfs[i].f_mntonname);
		return (true);
	}
	return (false);
}

/* Create a file under a directory of the mount. */
static bool
can_create(int dirfd, const char *name)
{
	int fd;

	fd = openat(dirfd, name, O_CREAT | O_EXCL | O_RDWR, 0644);
	if (fd < 0)
		return (false);
	close(fd);
	return (true);
}

ATF_TC_WITH_CLEANUP(mount_dirfd_io);
ATF_TC_HEAD(mount_dirfd_io, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "anonymous mount: file I/O through the dirfd, no path access");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(mount_dirfd_io, tc)
{
	char ds[256], buf[64];
	fsid_t fsid;
	int zfd, dirfd, fd;

	zht_setup(tc, ds, sizeof(ds));
	zfd = tzfs_open(ds, ZH_MOUNT, 0);
	ATF_REQUIRE(zfd >= 0);

	dirfd = tzfs_mount(zfd, false);
	ATF_REQUIRE_MSG(dirfd >= 0, "mount: %s", strerror(errno));

	/* Visible on the mount list as [anon]... */
	fsid = mount_fsid(dirfd);
	ATF_REQUIRE(anon_mounted(&fsid));

	/* ...and fully usable through the dirfd. */
	fd = openat(dirfd, "hello.txt", O_CREAT | O_RDWR, 0644);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ(5, write(fd, "world", 5));
	close(fd);
	fd = openat(dirfd, "hello.txt", O_RDONLY);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ(5, read(fd, buf, sizeof(buf)));
	ATF_REQUIRE_EQ(0, memcmp(buf, "world", 5));
	close(fd);

	ATF_REQUIRE_EQ(0, tzfs_unmount(zfd));
	close(dirfd);
	close(zfd);
}
ATF_TC_CLEANUP(mount_dirfd_io, tc)
{
	zht_pool_cleanup(tc);
}

ATF_TC_WITH_CLEANUP(unmount_revokes);
ATF_TC_HEAD(unmount_revokes, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ZFD_UNMOUNT drops the handle's anchor; the root dirfd's close "
	    "then unmounts and revokes what was opened below it");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(unmount_revokes, tc)
{
	char ds[256];
	fsid_t fsid;
	int zfd, dirfd, subfd;

	zht_setup(tc, ds, sizeof(ds));
	zfd = tzfs_open(ds, ZH_MOUNT, 0);
	ATF_REQUIRE(zfd >= 0);
	dirfd = tzfs_mount(zfd, false);
	ATF_REQUIRE_MSG(dirfd >= 0, "mount: %s", strerror(errno));
	fsid = mount_fsid(dirfd);
	ATF_REQUIRE_EQ(0, mkdirat(dirfd, "sub", 0755));
	/* Opened below the root: not an anchor. */
	subfd = openat(dirfd, "sub", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(subfd >= 0);

	ATF_REQUIRE_EQ(0, tzfs_unmount(zfd));
	ATF_REQUIRE_MSG(anon_mounted(&fsid),
	    "ZFD_UNMOUNT unmounted while the root dirfd anchors");
	ATF_REQUIRE_MSG(can_create(dirfd, "x"),
	    "create through the root dirfd: %s", strerror(errno));
	ATF_REQUIRE_MSG(can_create(subfd, "x"),
	    "create through the subdirectory: %s", strerror(errno));

	/* The handle has no anchor left to drop. */
	ATF_REQUIRE_ERRNO(ENOENT, tzfs_unmount(zfd) == -1);

	close(dirfd);
	ATF_REQUIRE_MSG(!anon_mounted(&fsid),
	    "the last anchor's close left the mount listed");
	ATF_REQUIRE_MSG(!can_create(subfd, "y"),
	    "a subdirectory descriptor outlived the unmount");

	close(subfd);
	close(zfd);
}
ATF_TC_CLEANUP(unmount_revokes, tc)
{
	zht_pool_cleanup(tc);
}

ATF_TC_WITH_CLEANUP(close_unmounts);
ATF_TC_HEAD(close_unmounts, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "closing the handle leaves the root dirfd's mount; closing that "
	    "too unmounts");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(close_unmounts, tc)
{
	char ds[256];
	fsid_t fsid;
	int zfd, dirfd;

	zht_setup(tc, ds, sizeof(ds));
	zfd = tzfs_open(ds, ZH_MOUNT, 0);
	ATF_REQUIRE(zfd >= 0);
	dirfd = tzfs_mount(zfd, false);
	ATF_REQUIRE_MSG(dirfd >= 0, "mount: %s", strerror(errno));
	fsid = mount_fsid(dirfd);
	ATF_REQUIRE(anon_mounted(&fsid));

	close(zfd);
	ATF_REQUIRE_MSG(anon_mounted(&fsid),
	    "the handle's close unmounted while the root dirfd anchors");
	ATF_REQUIRE_MSG(can_create(dirfd, "y"),
	    "create through the root dirfd: %s", strerror(errno));

	/* The forced unmount runs from the close path. */
	close(dirfd);
	ATF_REQUIRE_MSG(!anon_mounted(&fsid),
	    "the last anchor's close left the mount listed");
}
ATF_TC_CLEANUP(close_unmounts, tc)
{
	zht_pool_cleanup(tc);
}

ATF_TC_WITH_CLEANUP(data_persists);
ATF_TC_HEAD(data_persists, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "data written through an anonymous mount survives remount");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(data_persists, tc)
{
	char ds[256], buf[64];
	int zfd, dirfd, fd;

	zht_setup(tc, ds, sizeof(ds));
	zfd = tzfs_open(ds, ZH_MOUNT, 0);
	ATF_REQUIRE(zfd >= 0);

	dirfd = tzfs_mount(zfd, false);
	ATF_REQUIRE(dirfd >= 0);
	fd = openat(dirfd, "keep.txt", O_CREAT | O_RDWR, 0644);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ(4, write(fd, "data", 4));
	close(fd);
	ATF_REQUIRE_EQ(0, tzfs_unmount(zfd));
	close(dirfd);

	dirfd = tzfs_mount(zfd, true);	/* read-only remount */
	ATF_REQUIRE(dirfd >= 0);
	fd = openat(dirfd, "keep.txt", O_RDONLY);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ(4, read(fd, buf, sizeof(buf)));
	ATF_REQUIRE_EQ(0, memcmp(buf, "data", 4));
	close(fd);
	ATF_REQUIRE_EQ(0, tzfs_unmount(zfd));
	close(dirfd);
	close(zfd);
}
ATF_TC_CLEANUP(data_persists, tc)
{
	zht_pool_cleanup(tc);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, mount_dirfd_io);
	ATF_TP_ADD_TC(tp, unmount_revokes);
	ATF_TP_ADD_TC(tp, close_unmounts);
	ATF_TP_ADD_TC(tp, data_persists);
	return (atf_no_error());
}
