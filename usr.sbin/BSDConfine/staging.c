/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * The staging tree (confine-and-learning-mode.md 5.2.1 step 4, 5.2.2):
 * the staging root must be a file system of its own, mounted nosuid (a
 * ZFS dataset with setuid=off); each session is <root>/<sid>, root 0700,
 * described by session.ucl.  Removal (confine reject) walks by descriptor
 * and never follows a link.
 */

#include <sys/param.h>
#include <sys/mount.h>
#include <sys/stat.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <ucl.h>
#include <unistd.h>

#include "bsdconfine.h"

int
cf_staging_check(const char *root, char *errbuf, size_t errlen)
{
	struct statfs sf, psf;
	char parent[PATH_MAX], *s;

	if (statfs(root, &sf) != 0) {
		snprintf(errbuf, errlen, "%s: %s; create it as its "
		    "own file system, mounted nosuid (BSDConfine(8))", root,
		    strerror(errno));
		return (ENOENT);
	}
	strlcpy(parent, root, sizeof(parent));
	if ((s = strrchr(parent, '/')) != NULL)
		*(s == parent ? s + 1 : s) = '\0';
	if (statfs(parent, &psf) != 0 ||
	    memcmp(&sf.f_fsid, &psf.f_fsid, sizeof(sf.f_fsid)) == 0 ||
	    strcmp(sf.f_mntonname, root) != 0) {
		snprintf(errbuf, errlen, "%s is not a file system "
		    "of its own; create one (\"confine setup\" on a ZFS root, "
		    "BSDConfine(8))", root);
		return (EPERM);
	}
	if ((sf.f_flags & MNT_NOSUID) == 0) {
		snprintf(errbuf, errlen, "%s is not mounted nosuid "
		    "(on ZFS: setuid=off)", root);
		return (EPERM);
	}
	return (0);
}

int
cf_sid_text(const uint8_t *sid, char *out, size_t len)
{
	int i;

	if (len < CONFINE_SID_LEN + 1)
		return (ENAMETOOLONG);
	for (i = 0; i < CONFINE_SID_BYTES; i++)
		snprintf(out + 2 * i, 3, "%02x", sid[i]);
	return (0);
}

int
cf_sid_parse(const char *text, uint8_t *sid)
{
	unsigned v;
	int i;

	if (strlen(text) != CONFINE_SID_LEN)
		return (EINVAL);
	for (i = 0; i < CONFINE_SID_LEN; i++)
		if (!((text[i] >= '0' && text[i] <= '9') ||
		    (text[i] >= 'a' && text[i] <= 'f')))
			return (EINVAL);
	for (i = 0; i < CONFINE_SID_BYTES; i++) {
		if (sscanf(text + 2 * i, "%2x", &v) != 1)
			return (EINVAL);
		sid[i] = (uint8_t)v;
	}
	return (0);
}

/* The header as an object, or NULL (errno) when none can be read. */
static ucl_object_t *
cf_header_load(int sdirfd)
{
	struct ucl_parser *p;
	ucl_object_t *top;
	int fd;

	fd = openat(sdirfd, CF_S_HEADER, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return (NULL);
	if ((p = ucl_parser_new(UCL_PARSER_NO_FILEVARS)) == NULL) {
		(void)close(fd);
		errno = ENOMEM;
		return (NULL);
	}
	top = ucl_parser_add_fd(p, fd) ? ucl_parser_get_object(p) : NULL;
	(void)close(fd);
	ucl_parser_free(p);
	if (top != NULL && ucl_object_type(top) != UCL_OBJECT) {
		ucl_object_unref(top);
		top = NULL;
	}
	if (top == NULL)
		errno = EINVAL;
	return (top);
}

/*
 * session.ucl, replaced whole: written beside, synced, renamed, and the
 * directory synced, so a crash leaves the old header or the new one.
 */
static int
cf_header_emit(int sdirfd, const ucl_object_t *top)
{
	unsigned char *text;
	size_t len;
	int fd, error;

	text = ucl_object_emit(top, UCL_EMIT_CONFIG);
	if (text == NULL)
		return (ENOMEM);
	len = strlen((char *)text);
	error = 0;
	fd = openat(sdirfd, CF_S_HEADER ".new", O_WRONLY | O_CREAT | O_TRUNC |
	    O_NOFOLLOW | O_CLOEXEC, 0600);
	if (fd < 0 || write(fd, text, len) != (ssize_t)len || fsync(fd) != 0)
		error = errno != 0 ? errno : EIO;
	if (fd >= 0)
		(void)close(fd);
	free(text);
	if (error == 0 && renameat(sdirfd, CF_S_HEADER ".new", sdirfd,
	    CF_S_HEADER) != 0)
		error = errno;
	if (error == 0 && fsync(sdirfd) != 0)
		error = errno;
	return (error);
}

/*
 * The header's lists (CF2b): "sockdirs", the allowed-socket link
 * directories the controller made on host file systems, each recorded
 * before it is made (5.5.2), and "expose", the --expose paths (5.3.7).
 * cf_header_write() keeps them from the header it replaces.
 */
static const char *const cf_header_lists[] = { "sockdirs", "expose" };

int
cf_header_write(int sdirfd, const char *sid, uid_t uid, const char *state,
    const char *command, const char *dataset)
{
	ucl_object_t *top, *old;
	const ucl_object_t *l;
	size_t i;
	int error;

	top = ucl_object_typed_new(UCL_OBJECT);
	if (top == NULL)
		return (ENOMEM);
	if ((old = cf_header_load(sdirfd)) != NULL) {
		for (i = 0; i < nitems(cf_header_lists); i++)
			if ((l = ucl_object_lookup(old, cf_header_lists[i])) !=
			    NULL && ucl_object_type(l) == UCL_ARRAY)
				ucl_object_insert_key(top, ucl_object_copy(l),
				    cf_header_lists[i], 0, true);
		ucl_object_unref(old);
	}
	ucl_object_insert_key(top, ucl_object_fromint(1), "version", 0, false);
	ucl_object_insert_key(top, ucl_object_fromstring(sid), "sid", 0,
	    false);
	ucl_object_insert_key(top, ucl_object_fromint(uid), "uid", 0, false);
	ucl_object_insert_key(top, ucl_object_fromstring(state), "state", 0,
	    false);
	ucl_object_insert_key(top, ucl_object_fromstring(command), "command",
	    0, false);
	ucl_object_insert_key(top, ucl_object_fromstring(dataset), "dataset",
	    0, false);
	error = cf_header_emit(sdirfd, top);
	ucl_object_unref(top);
	return (error);
}

/*
 * Append elem (consumed) to the header's list key; the header must exist.
 * Durable when it returns 0, as cf_header_write().
 */
int
cf_header_append(int sdirfd, const char *key, ucl_object_t *elem)
{
	ucl_object_t *top, *l;
	int error;

	if ((top = cf_header_load(sdirfd)) == NULL) {
		error = errno;
		ucl_object_unref(elem);
		return (error);
	}
	l = __DECONST(ucl_object_t *, ucl_object_lookup(top, key));
	if (l == NULL) {
		l = ucl_object_typed_new(UCL_ARRAY);
		ucl_object_insert_key(top, l, key, 0, true);
	} else if (ucl_object_type(l) != UCL_ARRAY) {
		ucl_object_unref(top);
		ucl_object_unref(elem);
		return (EINVAL);
	}
	ucl_array_append(l, elem);
	error = cf_header_emit(sdirfd, top);
	ucl_object_unref(top);
	return (error);
}

/* A copy of the header's list key (NULL with errno: none, or no header). */
ucl_object_t *
cf_header_list(int sdirfd, const char *key)
{
	ucl_object_t *top, *l;
	const ucl_object_t *o;

	if ((top = cf_header_load(sdirfd)) == NULL)
		return (NULL);
	o = ucl_object_lookup(top, key);
	l = o != NULL && ucl_object_type(o) == UCL_ARRAY ?
	    ucl_object_copy(o) : NULL;
	ucl_object_unref(top);
	if (l == NULL)
		errno = ENOENT;
	return (l);
}

int
cf_header_read(int sdirfd, uid_t *uidp, char *state, size_t slen,
    char *command, size_t clen, char *dataset, size_t dlen)
{
	struct ucl_parser *p;
	ucl_object_t *top;
	const ucl_object_t *o;
	int fd, error;
	int64_t v;

	fd = openat(sdirfd, CF_S_HEADER, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return (errno);
	p = ucl_parser_new(UCL_PARSER_NO_FILEVARS);
	if (p == NULL) {
		(void)close(fd);
		return (ENOMEM);
	}
	error = ucl_parser_add_fd(p, fd) ? 0 : EINVAL;
	(void)close(fd);
	top = error == 0 ? ucl_parser_get_object(p) : NULL;
	if (top == NULL)
		error = EINVAL;
	if (error == 0) {
		o = ucl_object_lookup(top, "uid");
		if (o == NULL || !ucl_object_toint_safe(o, &v) || v < 0)
			error = EINVAL;
		else
			*uidp = (uid_t)v;
#define	CF_STR(key, buf, len) do {					\
	o = ucl_object_lookup(top, key);				\
	if (o == NULL || ucl_object_type(o) != UCL_STRING)		\
		error = EINVAL;						\
	else								\
		strlcpy(buf, ucl_object_tostring(o), len);		\
} while (0)
		CF_STR("state", state, slen);
		CF_STR("command", command, clen);
		CF_STR("dataset", dataset, dlen);
#undef CF_STR
	}
	ucl_object_unref(top);
	ucl_parser_free(p);
	return (error);
}

/*
 * Remove name under parentfd and everything beneath it (confine reject),
 * by descriptor, never following a link, clearing the file flags a session
 * may have set (a host file system's securelevel can still refuse the
 * system ones).  Iterative (review 1, M6): one directory is open at a
 * time, and a finished directory is left through its ".." and removed by
 * its inode number, so neither the stack nor the descriptors grow with the
 * depth of the tree a session wrote.  It runs in a child of the spawner,
 * never in the daemon's thread.
 */
int
cf_tree_remove(int parentfd, const char *name)
{
	struct dirent *de;
	struct stat st, top, cur;
	char child[MAXNAMLEN + 1];
	DIR *d;
	int fd, nfd, up, error, dfd;
	bool found;

	if (fstatat(parentfd, name, &top, AT_SYMLINK_NOFOLLOW) != 0)
		return (errno == ENOENT ? 0 : errno);
	if (top.st_flags != 0)
		(void)chflagsat(parentfd, name, 0, AT_SYMLINK_NOFOLLOW);
	if (!S_ISDIR(top.st_mode))
		return (unlinkat(parentfd, name, 0) == 0 ? 0 : errno);
	fd = openat(parentfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
	    O_CLOEXEC);
	if (fd < 0)
		return (errno);
	error = 0;
	for (;;) {
		/* The first entry of this directory, files removed as met. */
		if ((dfd = dup(fd)) < 0 || (d = fdopendir(dfd)) == NULL) {
			error = errno;
			if (dfd >= 0)
				(void)close(dfd);
			break;
		}
		rewinddir(d);
		found = false;
		while ((de = readdir(d)) != NULL) {
			if (strcmp(de->d_name, ".") == 0 ||
			    strcmp(de->d_name, "..") == 0)
				continue;
			if (fstatat(fd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) !=
			    0)
				continue;
			if (st.st_flags != 0)
				(void)chflagsat(fd, de->d_name, 0,
				    AT_SYMLINK_NOFOLLOW);
			if (!S_ISDIR(st.st_mode)) {
				if (unlinkat(fd, de->d_name, 0) != 0 &&
				    error == 0)
					error = errno;
				continue;
			}
			if (st.st_dev != top.st_dev) {
				/* Something is still mounted: never into it. */
				error = EBUSY;
				continue;
			}
			strlcpy(child, de->d_name, sizeof(child));
			found = true;
			break;
		}
		closedir(d);
		if (found) {
			/* Down into the subdirectory. */
			nfd = openat(fd, child, O_RDONLY | O_DIRECTORY |
			    O_NOFOLLOW | O_CLOEXEC);
			if (nfd < 0) {
				error = errno;
				break;
			}
			(void)close(fd);
			fd = nfd;
			continue;
		}
		/* This directory is empty: up, and remove it there. */
		if (fstat(fd, &cur) != 0) {
			error = errno;
			break;
		}
		if (cur.st_dev == top.st_dev && cur.st_ino == top.st_ino) {
			(void)close(fd);
			fd = -1;
			if (unlinkat(parentfd, name, AT_REMOVEDIR) != 0 &&
			    error == 0)
				error = errno;
			break;
		}
		up = openat(fd, "..", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		(void)close(fd);
		fd = up;
		if (fd < 0 || (dfd = dup(fd)) < 0 ||
		    (d = fdopendir(dfd)) == NULL) {
			error = errno;
			break;
		}
		found = false;
		while ((de = readdir(d)) != NULL)
			if (de->d_fileno == cur.st_ino &&
			    strcmp(de->d_name, "..") != 0 &&
			    strcmp(de->d_name, ".") != 0) {
				found = unlinkat(fd, de->d_name,
				    AT_REMOVEDIR) == 0;
				break;
			}
		closedir(d);
		if (!found) {
			error = error != 0 ? error : ENOTEMPTY;
			break;
		}
	}
	if (fd >= 0)
		(void)close(fd);
	return (error);
}

/*
 * confine reject, in a child of the spawner (review 1, M6): what is still
 * mounted under the session's R, its ZFS dataset (the request's, the header's,
 * or derived from the staging root and the sid), then its
 * staging tree.  The exit status is 0 or the errno, which the daemon
 * answers with.
 */
void
cf_reject_main(const struct cf_spawn_req *req)
{
	char sid[CONFINE_SID_LEN + 1], R[PATH_MAX], ds[MAXPATHLEN];
	char state[64], command[1024];
	uid_t uid;
	int root, sdir, error;

	(void)cf_sid_text(req->sr_sid, sid, sizeof(sid));
	setproctitle("reject %s", sid);
	root = open(req->sr_cfg.cw_staging_root, O_RDONLY | O_DIRECTORY |
	    O_CLOEXEC);
	if (root < 0)
		_exit(errno);
	strlcpy(ds, req->sr_dataset, sizeof(ds));
	sdir = openat(root, sid, O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
	    O_CLOEXEC);
	if (sdir >= 0) {
		if (ds[0] == '\0')
			(void)cf_header_read(sdir, &uid, state, sizeof(state),
			    command, sizeof(command), ds, sizeof(ds));
		(void)close(sdir);
	}
	/*
	 * A controller killed between the dataset's create and the first
	 * header write left the name nowhere: it is the staging dataset's
	 * child named by the sid (core-a-r5), "" on UFS staging.
	 */
	if (ds[0] == '\0' && (error = cf_zfs_session_dataset(
	    req->sr_cfg.cw_staging_root, sid, ds, sizeof(ds))) != 0) {
		syslog(LOG_ERR, "reject %s: session dataset: %s", sid,
		    strerror(error));
		_exit(error);
	}
	snprintf(R, sizeof(R), "%s/%s/" CF_S_ROOT, req->sr_cfg.cw_staging_root,
	    sid);
	if ((error = cf_unmount_under(R)) != 0) {
		syslog(LOG_ERR, "reject %s: unmount under R: %s", sid,
		    strerror(error));
		_exit(error);
	}
	if (ds[0] != '\0' && (error = cf_zfs_destroy(ds)) != 0) {
		syslog(LOG_ERR, "reject %s: dataset %s: %s", sid, ds,
		    strerror(error));
		_exit(error);
	}
	error = cf_tree_remove(root, sid);
	if (error != 0)
		syslog(LOG_ERR, "reject %s: staging tree: %s", sid,
		    strerror(error));
	_exit(error);
}
