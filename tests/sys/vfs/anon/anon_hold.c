/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * anon_hold: hold anonymous-mount anchors until the system goes down (AM-Z
 * of anonymous-mounts-tmpfs-nullfs.md, the shutdown case that replaces the
 * described-only AP-H3s).  A guest's shutdown script starts it, reads its
 * ready line, and then calls reboot(2) without the world stop, so the
 * anchors are still open when vfs_unmountall() unmounts their mounts.
 *
 *	anon_hold [dataset]
 *
 * Makes an anonymous tmpfs, an anonymous nullfs view of "/", and, with a
 * dataset, a TrustedZFS claim of it (handle and root descriptor), writes a
 * file through each writable one, prints one line
 *
 *	ANON_HOLD_READY anon_mounts=N zfs=V0:V1 tmpfs=V0:V1 nullfs=V0:V1
 *
 * on standard output, and then waits for a signal that never comes, holding
 * every descriptor.  Any failure exits non-zero before the line.
 */

#include <sys/param.h>
#include <sys/mount.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/zfshandle.h>

#include <err.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <trustedzfs.h>

static void
put(int dirfd, const char *what)
{
	int fd;

	fd = openat(dirfd, "anon_hold", O_CREAT | O_WRONLY | O_TRUNC, 0644);
	if (fd < 0 || write(fd, what, strlen(what)) != (ssize_t)strlen(what) ||
	    close(fd) != 0)
		err(1, "write through the %s anchor", what);
}

static void
fsid_of(int fd, char *buf, size_t len)
{
	struct statfs sfs;

	if (fstatfs(fd, &sfs) != 0)
		err(1, "fstatfs");
	if (strcmp(sfs.f_mntonname, "[anon]") != 0)
		errx(1, "%s is not anonymous", sfs.f_fstypename);
	snprintf(buf, len, "%d:%d", sfs.f_fsid.val[0], sfs.f_fsid.val[1]);
}

int
main(int argc, char **argv)
{
	char nullfs[32], tmpfs[32], zfs[32];
	struct iovec iov[2];
	sigset_t none;
	size_t len;
	u_int mounts;
	int dirfd, lower, nfd, tfd, zfd;

	if (argc > 2)
		errx(64, "usage: anon_hold [dataset]");

	iov[0].iov_base = __DECONST(char *, "size");
	iov[0].iov_len = sizeof("size");
	iov[1].iov_base = __DECONST(char *, "1m");
	iov[1].iov_len = sizeof("1m");
	tfd = mount_anon("tmpfs", iov, nitems(iov), -1, 0);
	if (tfd < 0)
		err(1, "mount_anon tmpfs");
	put(tfd, "tmpfs");
	fsid_of(tfd, tmpfs, sizeof(tmpfs));

	lower = open("/", O_RDONLY | O_DIRECTORY);
	if (lower < 0)
		err(1, "open /");
	nfd = mount_anon("nullfs", NULL, 0, lower, 0);
	if (nfd < 0)
		err(1, "mount_anon nullfs");
	(void)close(lower);
	fsid_of(nfd, nullfs, sizeof(nullfs));

	strlcpy(zfs, "none", sizeof(zfs));
	if (argc == 2) {
		zfd = tzfs_open(argv[1], ZH_MOUNT, 0);
		if (zfd < 0)
			err(1, "tzfs_open %s", argv[1]);
		dirfd = tzfs_mount(zfd, false);
		if (dirfd < 0)
			err(1, "tzfs_mount %s", argv[1]);
		put(dirfd, "zfs");
		fsid_of(dirfd, zfs, sizeof(zfs));
	}

	len = sizeof(mounts);
	if (sysctlbyname("vfs.anon_mounts", &mounts, &len, NULL, 0) != 0)
		err(1, "vfs.anon_mounts");
	printf("ANON_HOLD_READY anon_mounts=%u zfs=%s tmpfs=%s nullfs=%s\n",
	    mounts, zfs, tmpfs, nullfs);
	if (fflush(stdout) != 0)
		err(1, "stdout");

	/* Hold everything: no signal is ever expected. */
	sigemptyset(&none);
	for (;;)
		(void)sigsuspend(&none);
}
