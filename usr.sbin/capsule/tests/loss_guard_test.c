/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * PID 1's service manager loss count and kept cores (loss_guard.h), run on
 * the test's own working directory in place of /var/crash.
 */
#include <sys/param.h>
#include <sys/stat.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "loss_guard.h"

static int
here(void)
{
	int fd;

	fd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	ATF_REQUIRE(fd >= 0);
	return (fd);
}

static void
put(const char *name, const char *text)
{
	int fd;

	fd = open(name, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ((ssize_t)strlen(text), write(fd, text, strlen(text)));
	ATF_REQUIRE_EQ(0, close(fd));
}

/* The contents of name, or "" when it does not exist. */
static const char *
get(const char *name)
{
	static char buf[64];
	ssize_t n;
	int fd;

	fd = open(name, O_RDONLY);
	if (fd == -1) {
		ATF_REQUIRE_EQ(ENOENT, errno);
		return ("");
	}
	n = read(fd, buf, sizeof(buf) - 1);
	ATF_REQUIRE(n >= 0);
	buf[n] = '\0';
	ATF_REQUIRE_EQ(0, close(fd));
	return (buf);
}

static bool
exists(const char *name)
{
	struct stat st;

	return (lstat(name, &st) == 0);
}

ATF_TC_WITHOUT_HEAD(parse);
ATF_TC_BODY(parse, tc)
{
	static const char *const bad[] = {
	    "", "\n", "3\n\n", "-1", "+1", " 3", "3 ", "3x", "x",
	    "4294967296", "99999999999",
	};
	unsigned count, i;
	char max[32];

	ATF_CHECK(loss_guard_parse("0", 1, &count) && count == 0);
	ATF_CHECK(loss_guard_parse("3\n", 2, &count) && count == 3);
	ATF_CHECK(loss_guard_parse("12", 2, &count) && count == 12);
	snprintf(max, sizeof(max), "%u\n", UINT_MAX);
	ATF_CHECK(loss_guard_parse(max, strlen(max), &count) &&
	    count == UINT_MAX);
	/* The length bounds the text: a NUL or digits beyond it are not read. */
	ATF_CHECK(loss_guard_parse("25", 1, &count) && count == 2);
	ATF_CHECK(!loss_guard_parse("3\0", 2, &count));
	for (i = 0; i < nitems(bad); i++)
		ATF_CHECK_MSG(!loss_guard_parse(bad[i], strlen(bad[i]), &count),
		    "\"%s\" parsed as %u", bad[i], count);
}

ATF_TC_WITHOUT_HEAD(count_roundtrip);
ATF_TC_BODY(count_roundtrip, tc)
{
	struct stat st;
	unsigned count;
	int dirfd;

	dirfd = here();
	count = 7;
	ATF_REQUIRE_EQ(0, loss_guard_read(dirfd, &count));
	ATF_CHECK_EQ(0, count);
	ATF_REQUIRE_EQ(0, loss_guard_write(dirfd, 1));
	ATF_CHECK_STREQ("1\n", get(LOSS_GUARD_FILE));
	ATF_REQUIRE_EQ(0, loss_guard_write(dirfd, UINT_MAX));
	ATF_REQUIRE_EQ(0, loss_guard_read(dirfd, &count));
	ATF_CHECK_EQ(UINT_MAX, count);
	ATF_REQUIRE_EQ(0, lstat(LOSS_GUARD_FILE, &st));
	ATF_CHECK(S_ISREG(st.st_mode));
	ATF_CHECK_EQ(0600, st.st_mode & ALLPERMS);
	ATF_CHECK(!exists(LOSS_GUARD_FILE ".new"));
	ATF_REQUIRE_EQ(0, loss_guard_clear(dirfd));
	ATF_CHECK(!exists(LOSS_GUARD_FILE));
	ATF_REQUIRE_EQ(0, loss_guard_clear(dirfd));
	ATF_REQUIRE_EQ(0, loss_guard_read(dirfd, &count));
	ATF_CHECK_EQ(0, count);
	ATF_REQUIRE_EQ(0, close(dirfd));
}

/* A leftover temporary file, or a link planted as one, is replaced. */
ATF_TC_WITHOUT_HEAD(write_replaces_leftover);
ATF_TC_BODY(write_replaces_leftover, tc)
{
	unsigned count;
	int dirfd;

	dirfd = here();
	put("victim", "keep\n");
	ATF_REQUIRE_EQ(0, symlink("victim", LOSS_GUARD_FILE ".new"));
	ATF_REQUIRE_EQ(0, loss_guard_write(dirfd, 2));
	ATF_CHECK_STREQ("keep\n", get("victim"));
	ATF_REQUIRE_EQ(0, loss_guard_read(dirfd, &count));
	ATF_CHECK_EQ(2, count);
	ATF_REQUIRE_EQ(0, close(dirfd));
}

ATF_TC_WITHOUT_HEAD(read_rejects);
ATF_TC_BODY(read_rejects, tc)
{
	unsigned count;
	int dirfd;

	dirfd = here();
	put(LOSS_GUARD_FILE, "garbage\n");
	ATF_CHECK_EQ(-1, loss_guard_read(dirfd, &count));
	ATF_CHECK_EQ(EFTYPE, errno);
	/* Longer than any count. */
	put(LOSS_GUARD_FILE, "000000000000000000000001\n");
	ATF_CHECK_EQ(-1, loss_guard_read(dirfd, &count));
	ATF_CHECK_EQ(EFTYPE, errno);
	ATF_REQUIRE_EQ(0, unlink(LOSS_GUARD_FILE));
	ATF_REQUIRE_EQ(0, mkdir(LOSS_GUARD_FILE, 0700));
	ATF_CHECK_EQ(-1, loss_guard_read(dirfd, &count));
	ATF_CHECK_EQ(EFTYPE, errno);
	ATF_REQUIRE_EQ(0, rmdir(LOSS_GUARD_FILE));
	/* Not followed, and not a count: the next write replaces it. */
	put("target", "1\n");
	ATF_REQUIRE_EQ(0, symlink("target", LOSS_GUARD_FILE));
	ATF_CHECK_EQ(-1, loss_guard_read(dirfd, &count));
	ATF_CHECK_EQ(EFTYPE, errno);
	ATF_REQUIRE_EQ(0, loss_guard_write(dirfd, 1));
	ATF_REQUIRE_EQ(0, loss_guard_read(dirfd, &count));
	ATF_CHECK_EQ(1, count);
	ATF_CHECK_STREQ("1\n", get("target"));
	ATF_REQUIRE_EQ(0, close(dirfd));
}

/* A clear also removes the temporary file a cut-short write left. */
ATF_TC_WITHOUT_HEAD(clear_removes_leftover);
ATF_TC_BODY(clear_removes_leftover, tc)
{
	int dirfd;

	dirfd = here();
	put(LOSS_GUARD_FILE ".new", "2\n");
	ATF_REQUIRE_EQ(0, loss_guard_clear(dirfd));
	ATF_CHECK(!exists(LOSS_GUARD_FILE ".new"));
	ATF_REQUIRE_EQ(0, loss_guard_write(dirfd, 3));
	put(LOSS_GUARD_FILE ".new", "4\n");
	ATF_REQUIRE_EQ(0, loss_guard_clear(dirfd));
	ATF_CHECK(!exists(LOSS_GUARD_FILE));
	ATF_CHECK(!exists(LOSS_GUARD_FILE ".new"));
	ATF_REQUIRE_EQ(0, close(dirfd));
}

/*
 * A compressed core (kern.compress_user_cores) is kept in its own series,
 * and the plain series is left alone.
 */
ATF_TC_WITHOUT_HEAD(rotate_compressed);
ATF_TC_BODY(rotate_compressed, tc)
{
	int dirfd;

	dirfd = here();
	put("sm.core.0", "plain");
	put("sm.core.gz", "gz1");
	ATF_REQUIRE_EQ(1, loss_guard_rotate(dirfd, "sm.core.gz", 2));
	put("sm.core.gz", "gz2");
	ATF_REQUIRE_EQ(1, loss_guard_rotate(dirfd, "sm.core.gz", 2));
	ATF_CHECK(!exists("sm.core.gz"));
	ATF_CHECK_STREQ("gz2", get("sm.core.gz.0"));
	ATF_CHECK_STREQ("gz1", get("sm.core.gz.1"));
	ATF_CHECK_EQ(0, loss_guard_rotate(dirfd, "sm.core.zst", 2));
	ATF_CHECK_EQ(0, loss_guard_rotate(dirfd, "sm.core", 2));
	ATF_CHECK_STREQ("plain", get("sm.core.0"));
	ATF_REQUIRE_EQ(0, close(dirfd));
}

/* Four crashes, three kept: the newest is .0, the oldest is gone. */
ATF_TC_WITHOUT_HEAD(rotate_keeps_newest);
ATF_TC_BODY(rotate_keeps_newest, tc)
{
	char text[16];
	int dirfd, i;

	dirfd = here();
	for (i = 1; i <= 4; i++) {
		snprintf(text, sizeof(text), "crash%d", i);
		put("sm.core", text);
		ATF_REQUIRE_EQ(1, loss_guard_rotate(dirfd, "sm.core", 3));
		ATF_CHECK(!exists("sm.core"));
	}
	ATF_CHECK_STREQ("crash4", get("sm.core.0"));
	ATF_CHECK_STREQ("crash3", get("sm.core.1"));
	ATF_CHECK_STREQ("crash2", get("sm.core.2"));
	ATF_CHECK(!exists("sm.core.3"));
	ATF_REQUIRE_EQ(0, close(dirfd));
}

/* An exit without a core pushes no evidence out. */
ATF_TC_WITHOUT_HEAD(rotate_without_core);
ATF_TC_BODY(rotate_without_core, tc)
{
	int dirfd;

	dirfd = here();
	put("sm.core.0", "a");
	put("sm.core.1", "b");
	ATF_CHECK_EQ(0, loss_guard_rotate(dirfd, "sm.core", 2));
	ATF_CHECK_STREQ("a", get("sm.core.0"));
	ATF_CHECK_STREQ("b", get("sm.core.1"));
	ATF_REQUIRE_EQ(0, close(dirfd));
}

/*
 * keep 1 replaces .0; a lowered keep removes the surplus kept cores (those
 * contiguous with .0).
 */
ATF_TC_WITHOUT_HEAD(rotate_lowered_keep);
ATF_TC_BODY(rotate_lowered_keep, tc)
{
	int dirfd;

	dirfd = here();
	put("sm.core.0", "a");
	put("sm.core.1", "b");
	put("sm.core.2", "c");
	put("sm.core", "new");
	ATF_REQUIRE_EQ(1, loss_guard_rotate(dirfd, "sm.core", 2));
	ATF_CHECK_STREQ("new", get("sm.core.0"));
	ATF_CHECK_STREQ("a", get("sm.core.1"));
	ATF_CHECK(!exists("sm.core.2"));
	ATF_CHECK(!exists("sm.core.3"));
	put("sm.core", "newer");
	ATF_REQUIRE_EQ(1, loss_guard_rotate(dirfd, "sm.core", 1));
	ATF_CHECK_STREQ("newer", get("sm.core.0"));
	ATF_CHECK(!exists("sm.core.1"));
	ATF_REQUIRE_EQ(0, close(dirfd));
}

/* Only a regular file is moved; bad arguments are refused. */
ATF_TC_WITHOUT_HEAD(rotate_rejects);
ATF_TC_BODY(rotate_rejects, tc)
{
	int dirfd;

	dirfd = here();
	put("target", "x");
	ATF_REQUIRE_EQ(0, symlink("target", "sm.core"));
	ATF_CHECK_EQ(-1, loss_guard_rotate(dirfd, "sm.core", 3));
	ATF_CHECK_EQ(EFTYPE, errno);
	ATF_CHECK(exists("sm.core"));
	ATF_CHECK(!exists("sm.core.0"));
	ATF_REQUIRE_EQ(0, unlink("sm.core"));
	put("sm.core", "x");
	ATF_CHECK_EQ(-1, loss_guard_rotate(dirfd, "sm.core", 0));
	ATF_CHECK_EQ(EINVAL, errno);
	ATF_CHECK_EQ(-1, loss_guard_rotate(dirfd, "", 3));
	ATF_CHECK_EQ(EINVAL, errno);
	ATF_CHECK_EQ(-1, loss_guard_rotate(dirfd, "../sm.core", 3));
	ATF_CHECK_EQ(EINVAL, errno);
	ATF_CHECK(exists("sm.core"));
	ATF_REQUIRE_EQ(0, close(dirfd));
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, parse);
	ATF_TP_ADD_TC(tp, count_roundtrip);
	ATF_TP_ADD_TC(tp, write_replaces_leftover);
	ATF_TP_ADD_TC(tp, read_rejects);
	ATF_TP_ADD_TC(tp, clear_removes_leftover);
	ATF_TP_ADD_TC(tp, rotate_compressed);
	ATF_TP_ADD_TC(tp, rotate_keeps_newest);
	ATF_TP_ADD_TC(tp, rotate_without_core);
	ATF_TP_ADD_TC(tp, rotate_lowered_keep);
	ATF_TP_ADD_TC(tp, rotate_rejects);
	return (atf_no_error());
}
