/* SPDX-License-Identifier: BSD-2-Clause */
#include <sys/types.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <unistd.h>

static int mode, calls, closed;
static size_t written;
static int
mock_open(const char *path, int flags, ...)
{
	(void)path;
	(void)flags;
	if (mode == 4) { errno = EACCES; return (-1); }
	return (9);
}
static ssize_t
mock_write(int fd, const void *buf, size_t len)
{
	(void)buf;
	assert(fd == 9);
	calls++;
	if (mode == 1 && calls == 1) { errno = EINTR; return (-1); }
	if (mode == 2) return (0);
	if (mode == 3) { errno = ENOSPC; return (-1); }
	if (len > 2) len = 2;
	written += len;
	return ((ssize_t)len);
}
static int
mock_close(int fd)
{
	assert(fd == 9);
	closed++;
	if (mode == 5) { errno = EIO; return (-1); }
	return (0);
}
#define open mock_open
#define write mock_write
#define close mock_close
#include "../hwt_snapshot.c"
#undef open
#undef write
#undef close

int
main(void)
{
	const uint8_t buf[5] = {0};
	mode = 1;
	assert(hwt_write_pt_file("x", buf, 5) == 5 && calls == 4 &&
	    written == 5 && closed == 1);
	mode = 2; calls = closed = 0;
	assert(hwt_write_pt_file("x", buf, 5) == -1 && errno == EIO &&
	    calls == 1 && closed == 1);
	mode = 3; calls = closed = 0;
	assert(hwt_write_pt_file("x", buf, 5) == -1 && closed == 1);
	mode = 4; closed = 0;
	assert(hwt_write_pt_file("x", buf, 5) == -1 && closed == 0);
	mode = 5; calls = closed = 0;
	assert(hwt_write_pt_file("x", buf, 5) == -1 && closed == 1);
	return (0);
}
