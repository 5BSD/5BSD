/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * The per-session dataset on ZFS staging (confine-and-learning-mode.md
 * 5.2.2, R4-1): <staging dataset>/<sid>, setuid=off, mountpoint=legacy and
 * canmount=noauto (so no "zfs mount -a" ever mounts it at an inherited
 * name), mounted by the controller at <sid>/upper and left mounted until
 * reject.
 *
 * zfs(8) creates and destroys it: this program's sources cannot take the
 * OpenZFS headers libzfs_core needs, because the FIDL runtime's include
 * path puts the kernel tree's sys/ ahead of OpenZFS's libspl types.  The
 * child is waited for; nothing is polled.
 */

#include <sys/param.h>
#include <sys/mount.h>
#include <sys/wait.h>

#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include "bsdconfine.h"

#define	CF_ZFS	"/sbin/zfs"

/* Run zfs(8) on ds; 0, EIO when it fails (logged), or the spawn error. */
static int
cf_zfs_run(char *const *argv, const char *ds, bool quiet)
{
	char *const env[] = { __DECONST(char *, "PATH=/sbin:/bin"), NULL };
	posix_spawn_file_actions_t fa;
	pid_t pid;
	int error, status;

	/* Its output is not ours; its errors reach the log as a status. */
	if ((error = posix_spawn_file_actions_init(&fa)) != 0)
		return (error);
	error = posix_spawn_file_actions_addopen(&fa, STDOUT_FILENO,
	    "/dev/null", O_WRONLY, 0);
	if (error == 0)
		error = posix_spawn(&pid, CF_ZFS, &fa, NULL, argv, env);
	posix_spawn_file_actions_destroy(&fa);
	if (error != 0)
		return (error);
	while (waitpid(pid, &status, 0) < 0)
		if (errno != EINTR)
			return (errno);
	if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
		return (0);
	if (!quiet)
		syslog(LOG_ERR, "zfs %s %s: status %#x", argv[1], ds, status);
	return (EIO);
}

/* The dataset mounted at path, or "" when path is not a ZFS mount. */
int
cf_zfs_dataset_of(const char *path, char *ds, size_t len)
{
	struct statfs sf;

	ds[0] = '\0';
	if (statfs(path, &sf) != 0)
		return (errno);
	if (strcmp(sf.f_fstypename, "zfs") != 0)
		return (0);
	if (strlcpy(ds, sf.f_mntfromname, len) >= len)
		return (ENAMETOOLONG);
	return (0);
}

/*
 * A session's dataset name, <staging dataset>/<sid>, or "" when the staging
 * root is not a ZFS mount.  The controller creates it under this name, and
 * reject, abort and daemon recovery derive it the same way when the
 * session's header does not name it (a controller killed between the
 * create and the first header write, or an unreadable header).
 */
int
cf_zfs_session_dataset(const char *staging_root, const char *sid, char *ds,
    size_t len)
{
	char stageds[MAXPATHLEN];
	int error;

	ds[0] = '\0';
	if ((error = cf_zfs_dataset_of(staging_root, stageds,
	    sizeof(stageds))) != 0 || stageds[0] == '\0')
		return (error);
	if (snprintf(ds, len, "%s/%s", stageds, sid) >= (int)len) {
		ds[0] = '\0';
		return (ENAMETOOLONG);
	}
	return (0);
}

int
cf_zfs_create(const char *ds, const char *mountpoint)
{
	char *const create[] = { __DECONST(char *, "zfs"),
	    __DECONST(char *, "create"), __DECONST(char *, "-o"),
	    __DECONST(char *, "setuid=off"), __DECONST(char *, "-o"),
	    __DECONST(char *, "mountpoint=legacy"), __DECONST(char *, "-o"),
	    __DECONST(char *, "canmount=noauto"), __DECONST(char *, ds), NULL };
	static const char *const opts[] = { "nosuid", NULL };
	int error;

	if ((error = cf_zfs_run(create, ds, false)) != 0)
		return (error);
	error = cf_nmount("zfs", ds, mountpoint, opts);
	if (error != 0)
		(void)cf_zfs_destroy(ds);
	return (error);
}

int
cf_zfs_destroy(const char *ds)
{
	char *const destroy[] = { __DECONST(char *, "zfs"),
	    __DECONST(char *, "destroy"), __DECONST(char *, "-r"),
	    __DECONST(char *, "-f"), __DECONST(char *, ds), NULL };
	char *const exists[] = { __DECONST(char *, "zfs"),
	    __DECONST(char *, "list"), __DECONST(char *, "-H"),
	    __DECONST(char *, "-o"), __DECONST(char *, "name"),
	    __DECONST(char *, ds), NULL };
	struct statfs *m;
	int i, n;

	n = getmntinfo(&m, MNT_NOWAIT);
	for (i = 0; i < n; i++)
		if (strcmp(m[i].f_fstypename, "zfs") == 0 &&
		    strcmp(m[i].f_mntfromname, ds) == 0 &&
		    cf_unmount_fsid(&m[i].f_fsid) != 0)
			return (errno);
	if (cf_zfs_run(exists, ds, true) != 0)
		return (0);	/* already gone */
	return (cf_zfs_run(destroy, ds, false));
}

/*
 * Seal step 8 on ZFS staging (5.7): the session dataset's snapshot
 * <ds>@<name>, the frozen upper that accept and confine shell read.
 */
int
cf_zfs_snapshot(const char *ds, const char *name)
{
	char snap[MAXPATHLEN];
	char *const argv[] = { __DECONST(char *, "zfs"),
	    __DECONST(char *, "snapshot"), snap, NULL };

	if (snprintf(snap, sizeof(snap), "%s@%s", ds, name) >=
	    (int)sizeof(snap))
		return (ENAMETOOLONG);
	return (cf_zfs_run(argv, snap, false));
}
