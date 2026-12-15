/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * mount_anon(2) records (AUE_MOUNT_ANON, class ad): a nullfs view's record
 * carries the lower directory as an attribute token, as a path mount's
 * record carries its path's vnode (AM2 review 1 L5, pinned for AM2 review
 * 2 L-B); a tmpfs record has no attribute token.
 *
 * No wait for something that may not come: after the call the case makes
 * a fence, a failing nmount(2) (AUE_NMOUNT, class ad too), and reads this
 * process's records up to the fence's.  One thread's records reach the
 * pipe in the order its calls finished.
 */

#include <sys/param.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/uio.h>

#include <bsm/audit.h>
#include <bsm/audit_kevents.h>
#include <bsm/libbsm.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "utils.h"

/* One record, as far as the cases look at it. */
struct rec {
	u_short		event;
	pid_t		subject;
	bool		has_lowerfd;
	uint32_t	lowerfd;
	bool		has_attr;
	uint64_t	attr_nid;
	int		nattr;
};

static void
read_rec(FILE *pipestream, struct rec *r)
{
	tokenstr_t tok;
	u_char *buf;
	int off, reclen;

	memset(r, 0, sizeof(*r));
	r->subject = -1;
	reclen = au_read_rec(pipestream, &buf);
	ATF_REQUIRE_MSG(reclen > 0, "au_read_rec: %s", strerror(errno));
	for (off = 0; off < reclen; off += tok.len) {
		ATF_REQUIRE(au_fetch_tok(&tok, buf + off, reclen - off) == 0);
		switch (tok.id) {
		case AUT_HEADER32:
			r->event = tok.tt.hdr32.e_type;
			break;
		case AUT_HEADER32_EX:
			r->event = tok.tt.hdr32_ex.e_type;
			break;
		case AUT_SUBJECT32:
			r->subject = tok.tt.subj32.pid;
			break;
		case AUT_SUBJECT32_EX:
			r->subject = tok.tt.subj32_ex.pid;
			break;
		case AUT_ARG32:
			if (strcmp(tok.tt.arg32.text, "lowerfd") == 0) {
				r->has_lowerfd = true;
				r->lowerfd = tok.tt.arg32.val;
			}
			break;
		case AUT_ATTR32:
			r->has_attr = true;
			r->attr_nid = tok.tt.attr32.nid;
			r->nattr++;
			break;
		}
	}
	free(buf);
}

/* This process's last AUE_MOUNT_ANON record before the fence. */
static bool
record_before_fence(FILE *pipestream, struct rec *out)
{
	struct rec r;
	bool found;

	found = false;
	for (;;) {
		read_rec(pipestream, &r);
		if (r.subject != getpid())
			continue;
		if (r.event == AUE_NMOUNT)
			return (found);
		if (r.event == AUE_MOUNT_ANON) {
			*out = r;
			found = true;
		}
	}
}

static void
fence(void)
{

	ATF_REQUIRE_EQ(-1, nmount(NULL, 0, 0));
}

ATF_TC_WITH_CLEANUP(mount_anon_nullfs_lower_attr);
ATF_TC_HEAD(mount_anon_nullfs_lower_attr, tc)
{
	atf_tc_set_md_var(tc, "descr", "A mount_anon(2) nullfs record "
	    "carries the lower directory's attributes and lowerfd");
}
ATF_TC_BODY(mount_anon_nullfs_lower_attr, tc)
{
	struct pollfd fds[1];
	struct rec r;
	struct stat sb;
	FILE *pipestream;
	int anchor, lowerfd;

	ATF_REQUIRE(mkdir("lower", 0755) == 0);
	lowerfd = open("lower", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(lowerfd >= 0);
	ATF_REQUIRE(fstat(lowerfd, &sb) == 0);
	pipestream = setup(fds, "ad");
	anchor = mount_anon("nullfs", NULL, 0, lowerfd, 0);
	ATF_REQUIRE_MSG(anchor >= 0, "mount_anon nullfs: %s", strerror(errno));
	fence();
	ATF_REQUIRE_MSG(record_before_fence(pipestream, &r),
	    "no AUE_MOUNT_ANON record");
	ATF_CHECK_MSG(r.has_attr, "no attributes of the lower directory");
	ATF_CHECK_EQ(1, r.nattr);
	ATF_CHECK_EQ((uint64_t)sb.st_ino, r.attr_nid);
	ATF_CHECK(r.has_lowerfd);
	ATF_CHECK_EQ((uint32_t)lowerfd, r.lowerfd);
	ATF_REQUIRE_EQ(0, fclose(pipestream));
	ATF_REQUIRE(close(anchor) == 0);
	close(lowerfd);
}
ATF_TC_CLEANUP(mount_anon_nullfs_lower_attr, tc)
{
	cleanup();
}

ATF_TC_WITH_CLEANUP(mount_anon_tmpfs_no_attr);
ATF_TC_HEAD(mount_anon_tmpfs_no_attr, tc)
{
	atf_tc_set_md_var(tc, "descr", "A mount_anon(2) tmpfs record has no "
	    "attribute token and no lowerfd");
}
ATF_TC_BODY(mount_anon_tmpfs_no_attr, tc)
{
	struct pollfd fds[1];
	struct iovec iov[2];
	struct rec r;
	FILE *pipestream;
	int anchor;

	iov[0].iov_base = __DECONST(char *, "size");
	iov[0].iov_len = sizeof("size");
	iov[1].iov_base = __DECONST(char *, "1m");
	iov[1].iov_len = sizeof("1m");
	pipestream = setup(fds, "ad");
	anchor = mount_anon("tmpfs", iov, nitems(iov), -1, 0);
	ATF_REQUIRE_MSG(anchor >= 0, "mount_anon tmpfs: %s", strerror(errno));
	fence();
	ATF_REQUIRE_MSG(record_before_fence(pipestream, &r),
	    "no AUE_MOUNT_ANON record");
	ATF_CHECK_MSG(!r.has_attr, "a tmpfs record has an attribute token");
	ATF_CHECK(!r.has_lowerfd);
	ATF_REQUIRE_EQ(0, fclose(pipestream));
	ATF_REQUIRE(close(anchor) == 0);
}
ATF_TC_CLEANUP(mount_anon_tmpfs_no_attr, tc)
{
	cleanup();
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, mount_anon_nullfs_lower_attr);
	ATF_TP_ADD_TC(tp, mount_anon_tmpfs_no_attr);
	return (atf_no_error());
}
