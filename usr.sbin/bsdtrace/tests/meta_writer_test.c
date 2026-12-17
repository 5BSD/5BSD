/* SPDX-License-Identifier: BSD-2-Clause */
#include <assert.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>
#include "../meta.c"

/* The tested header writes do not need path escaping. */
int
json_escape(char *dst, size_t size, const char *src)
{
	return (strlcpy(dst, src, size) >= size ? -1 : 0);
}

int
main(void)
{
	struct meta_writer *mw;
	char path[] = "/tmp/bsdtrace-meta-test.XXXXXXXX";
	int fd;

	fd = mkstemp(path);
	assert(fd >= 0);
	close(fd);
	mw = meta_writer_open(path);
	assert(mw != NULL);
	meta_writer_header(mw, 1, 2);
	assert(meta_writer_close(mw) == 0);
	unlink(path);
	if (access("/dev/full", W_OK) == 0) {
		mw = meta_writer_open("/dev/full");
		assert(mw != NULL);
		meta_writer_header(mw, 1, 2);
		assert(meta_writer_close(mw) == -1);
	}
	return (0);
}
