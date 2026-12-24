/* SPDX-License-Identifier: BSD-2-Clause */
#include <sys/types.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <unistd.h>

#include "bsdtrace.h"

ssize_t
hwt_write_pt_file(const char *path, const uint8_t *buf, size_t len)
{
	ssize_t nw;
	size_t off;
	int fd;

	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		warn("open %s", path);
		return (-1);
	}
	for (off = 0; off < len; off += (size_t)nw) {
		nw = write(fd, buf + off, len - off);
		if (nw < 0 && errno == EINTR) {
			nw = 0;
			continue;
		}
		if (nw <= 0) {
			if (nw == 0)
				errno = EIO;
			warn("write %s", path);
			(void)close(fd);
			return (-1);
		}
	}
	if (close(fd) != 0) {
		warn("close %s", path);
		return (-1);
	}
	return ((ssize_t)len);
}

