/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * PID 1's service manager loss count and kept cores (loss_guard.h).
 */

#include <sys/param.h>
#include <sys/stat.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "loss_guard.h"

/*
 * A count as stored: at most three decimal digits per byte of an unsigned
 * int, and the newline.
 */
#define	LOSS_GUARD_TEXT_MAX	(3 * sizeof(unsigned) + 1)

/* The file being written, renamed over LOSS_GUARD_FILE once synced. */
#define	LOSS_GUARD_TEMP		LOSS_GUARD_FILE ".new"

bool
loss_guard_parse(const char *buf, size_t len, unsigned *countp)
{
	unsigned count, digit;
	size_t i;

	if (len > 0 && buf[len - 1] == '\n')
		len--;
	if (len == 0)
		return (false);
	count = 0;
	for (i = 0; i < len; i++) {
		if (buf[i] < '0' || buf[i] > '9')
			return (false);
		digit = (unsigned)(buf[i] - '0');
		if (count > (UINT_MAX - digit) / 10)
			return (false);
		count = count * 10 + digit;
	}
	*countp = count;
	return (true);
}

int
loss_guard_read(int dirfd, unsigned *countp)
{
	char buf[LOSS_GUARD_TEXT_MAX];
	struct stat st;
	ssize_t n;
	int fd, saved;

	fd = openat(dirfd, LOSS_GUARD_FILE, O_RDONLY | O_NOFOLLOW | O_CLOEXEC |
	    O_NONBLOCK);
	if (fd == -1) {
		/*
		 * A symbolic link is not a count either (O_NOFOLLOW: EMLINK,
		 * or ELOOP elsewhere): the next write's rename replaces it.
		 */
		if (errno == EMLINK || errno == ELOOP)
			errno = EFTYPE;
		if (errno != ENOENT)
			return (-1);
		*countp = 0;
		return (0);
	}
	if (fstat(fd, &st) == -1)
		goto fail;
	if (!S_ISREG(st.st_mode) || st.st_size > (off_t)sizeof(buf)) {
		errno = EFTYPE;
		goto fail;
	}
	do
		n = pread(fd, buf, sizeof(buf), 0);
	while (n == -1 && errno == EINTR);
	if (n == -1)
		goto fail;
	(void)close(fd);
	if (!loss_guard_parse(buf, (size_t)n, countp))
		return (errno = EFTYPE, -1);
	return (0);
fail:
	saved = errno;
	(void)close(fd);
	errno = saved;
	return (-1);
}

int
loss_guard_write(int dirfd, unsigned count)
{
	char buf[LOSS_GUARD_TEXT_MAX + 1];
	ssize_t n;
	size_t off;
	int fd, len, saved;

	len = snprintf(buf, sizeof(buf), "%u\n", count);
	if (len < 0 || (size_t)len >= sizeof(buf))
		return (errno = EOVERFLOW, -1);
	/*
	 * A new file, never one left behind or linked there: O_EXCL after the
	 * unlink.
	 */
	if (unlinkat(dirfd, LOSS_GUARD_TEMP, 0) == -1 && errno != ENOENT)
		return (-1);
	fd = openat(dirfd, LOSS_GUARD_TEMP, O_WRONLY | O_CREAT | O_EXCL |
	    O_NOFOLLOW | O_CLOEXEC, S_IRUSR | S_IWUSR);
	if (fd == -1)
		return (-1);
	for (off = 0; off < (size_t)len; off += (size_t)n) {
		n = write(fd, buf + off, (size_t)len - off);
		if (n == -1 && errno == EINTR) {
			n = 0;
			continue;
		}
		if (n == -1)
			goto fail;
	}
	if (fsync(fd) == -1)
		goto fail;
	if (close(fd) == -1) {
		fd = -1;
		goto fail;
	}
	fd = -1;
	if (renameat(dirfd, LOSS_GUARD_TEMP, dirfd, LOSS_GUARD_FILE) == -1)
		goto fail;
	return (fsync(dirfd));
fail:
	saved = errno;
	if (fd != -1)
		(void)close(fd);
	(void)unlinkat(dirfd, LOSS_GUARD_TEMP, 0);
	errno = saved;
	return (-1);
}

int
loss_guard_clear(int dirfd)
{

	/* A write cut short leaves its temporary file; it holds no count. */
	if (unlinkat(dirfd, LOSS_GUARD_TEMP, 0) == -1 && errno != ENOENT)
		return (-1);
	if (unlinkat(dirfd, LOSS_GUARD_FILE, 0) == -1 && errno != ENOENT)
		return (-1);
	return (fsync(dirfd));
}

/* name.index, or -1 (ENAMETOOLONG) when it does not fit a file name. */
static int
loss_guard_kept_name(char *buf, size_t size, const char *core, unsigned index)
{
	int len;

	len = snprintf(buf, size, "%s.%u", core, index);
	if (len < 0 || (size_t)len >= size)
		return (errno = ENAMETOOLONG, -1);
	return (0);
}

int
loss_guard_rotate(int dirfd, const char *core, unsigned keep)
{
	char from[NAME_MAX + 1], to[NAME_MAX + 1];
	struct stat st;
	unsigned i, n;

	if (keep == 0 || core[0] == '\0' || strchr(core, '/') != NULL)
		return (errno = EINVAL, -1);
	if (fstatat(dirfd, core, &st, AT_SYMLINK_NOFOLLOW) == -1)
		return (errno == ENOENT ? 0 : -1);
	if (!S_ISREG(st.st_mode))
		return (errno = EFTYPE, -1);

	/* The kept cores present: core.0 up to the first one missing. */
	for (n = 0; n < UINT_MAX; n++) {
		if (loss_guard_kept_name(from, sizeof(from), core, n) == -1)
			return (-1);
		if (fstatat(dirfd, from, &st, AT_SYMLINK_NOFOLLOW) == -1) {
			if (errno != ENOENT)
				return (-1);
			break;
		}
	}
	/* Oldest first, so no rename replaces a core not yet moved. */
	for (i = n; i-- > 0;) {
		if (loss_guard_kept_name(from, sizeof(from), core, i) == -1)
			return (-1);
		if (i + 1 >= keep) {
			if (unlinkat(dirfd, from, 0) == -1 && errno != ENOENT)
				return (-1);
			continue;
		}
		if (loss_guard_kept_name(to, sizeof(to), core, i + 1) == -1 ||
		    renameat(dirfd, from, dirfd, to) == -1)
			return (-1);
	}
	if (loss_guard_kept_name(to, sizeof(to), core, 0) == -1 ||
	    renameat(dirfd, core, dirfd, to) == -1)
		return (-1);
	if (fsync(dirfd) == -1)
		return (-1);
	return (1);
}
