/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * VNET descriptor records, class nt: vnet_create(2) (AUE_VNET_CREATE) and
 * vnet_open(2) (AUE_VNET_OPEN) name the descriptor they were given, the
 * rights asked for and the flags; a vnet_create(2) that succeeded also names
 * the prison it made.  A failed call leaves the same arguments and its
 * errno, and no prison, even when it failed after making one.
 *
 * No wait for something that may not come: after the call the case makes
 * a fence, a failing socket(2) (AUE_SOCKET, class nt too), and reads this
 * process's records up to the fence's.  One thread's records reach the
 * pipe in the order its calls finished.
 */

#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/sysctl.h>

#include <net/vnet_desc.h>

#include <bsm/audit.h>
#include <bsm/audit_kevents.h>
#include <bsm/libbsm.h>

#include <atf-c.h>
#include <errno.h>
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
	bool		has_fd;		/* "jfd" or "fd" */
	uint32_t	fd;
	bool		has_rights;
	uint64_t	rights;
	bool		has_flags;
	uint32_t	flags;
	bool		has_jid;
	uint32_t	jid;
	int		error;		/* BSM errno of the return token */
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
			if (strcmp(tok.tt.arg32.text, "jfd") == 0 ||
			    strcmp(tok.tt.arg32.text, "fd") == 0) {
				r->has_fd = true;
				r->fd = tok.tt.arg32.val;
			} else if (strcmp(tok.tt.arg32.text, "flags") == 0) {
				r->has_flags = true;
				r->flags = tok.tt.arg32.val;
			} else if (strcmp(tok.tt.arg32.text, "jid") == 0) {
				r->has_jid = true;
				r->jid = tok.tt.arg32.val;
			}
			break;
		case AUT_ARG64:
			if (strcmp(tok.tt.arg64.text, "rights") == 0) {
				r->has_rights = true;
				r->rights = tok.tt.arg64.val;
			}
			break;
		case AUT_RETURN32:
			r->error = tok.tt.ret32.status;
			break;
		}
	}
	free(buf);
}

/* This process's last record of the event before the fence. */
static bool
record_before_fence(FILE *pipestream, u_short event, struct rec *out)
{
	struct rec r;
	bool found;

	found = false;
	for (;;) {
		read_rec(pipestream, &r);
		if (r.subject != getpid())
			continue;
		if (r.event == AUE_SOCKET)
			return (found);
		if (r.event == event) {
			*out = r;
			found = true;
		}
	}
}

static void
fence(void)
{

	ATF_REQUIRE_EQ(-1, socket(-1, 0, 0));
}

static void
check_args(const struct rec *r, int fd, uint64_t rights, int flags)
{

	ATF_CHECK_MSG(r->has_fd, "no descriptor argument");
	ATF_CHECK_EQ((uint32_t)fd, r->fd);
	ATF_CHECK_MSG(r->has_rights, "no rights argument");
	ATF_CHECK_EQ(rights, r->rights);
	ATF_CHECK_MSG(r->has_flags, "no flags argument");
	ATF_CHECK_EQ((uint32_t)flags, r->flags);
}

static void
require_vimage(void)
{

	if (feature_present("vimage") == 0)
		atf_tc_skip("the kernel has no VIMAGE");
}

ATF_TC_WITH_CLEANUP(vnet_create_args);
ATF_TC_HEAD(vnet_create_args, tc)
{
	atf_tc_set_md_var(tc, "descr", "vnet_create(2) records its arguments "
	    "and the prison it made; a refused call names no prison");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(vnet_create_args, tc)
{
	struct pollfd fds[1];
	struct vnet_info info;
	struct rec r;
	FILE *pipestream;
	int vfd;

	require_vimage();
	pipestream = setup(fds, "nt");
	vfd = vnet_create(-1, VNR_INFO | VNR_DERIVE, VNET_F_CLOFORK);
	ATF_REQUIRE_MSG(vfd >= 0, "vnet_create: %s", strerror(errno));
	fence();
	ATF_REQUIRE_MSG(record_before_fence(pipestream, AUE_VNET_CREATE, &r),
	    "no AUE_VNET_CREATE record");
	check_args(&r, -1, VNR_INFO | VNR_DERIVE, VNET_F_CLOFORK);
	ATF_CHECK_EQ(0, r.error);
	ATF_REQUIRE(ioctl(vfd, VNIOC_INFO, &info) == 0);
	ATF_CHECK_MSG(r.has_jid, "the record does not name the new prison");
	ATF_CHECK_EQ((uint32_t)info.vni_jid, r.jid);

	/* An unknown right is refused before anything is made. */
	ATF_REQUIRE_ERRNO(EINVAL, vnet_create(-1, ~0ULL, 0) == -1);
	fence();
	ATF_REQUIRE_MSG(record_before_fence(pipestream, AUE_VNET_CREATE, &r),
	    "no AUE_VNET_CREATE record of the refused call");
	check_args(&r, -1, ~0ULL, 0);
	ATF_CHECK_EQ(au_errno_to_bsm(EINVAL), r.error);
	ATF_CHECK_MSG(!r.has_jid, "a refused call names prison %u", r.jid);
	ATF_REQUIRE_EQ(0, fclose(pipestream));
	ATF_REQUIRE(close(vfd) == 0);
}
ATF_TC_CLEANUP(vnet_create_args, tc)
{
	cleanup();
}

ATF_TC_WITH_CLEANUP(vnet_create_no_descriptor);
ATF_TC_HEAD(vnet_create_no_descriptor, tc)
{
	atf_tc_set_md_var(tc, "descr", "The record of a vnet_create(2) that "
	    "made its prison but no descriptor does not name the prison");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(vnet_create_no_descriptor, tc)
{
	struct pollfd fds[1];
	struct rlimit full, none;
	struct rec r;
	FILE *pipestream;
	int error, vfd;

	require_vimage();
	pipestream = setup(fds, "nt");
	/*
	 * With a descriptor limit of 0 the only failure is the install's,
	 * which comes after the prison is made.
	 */
	ATF_REQUIRE_EQ(0, getrlimit(RLIMIT_NOFILE, &full));
	none = full;
	none.rlim_cur = 0;
	ATF_REQUIRE_EQ(0, setrlimit(RLIMIT_NOFILE, &none));
	vfd = vnet_create(-1, VNR_INFO, 0);
	error = errno;
	ATF_REQUIRE_EQ(0, setrlimit(RLIMIT_NOFILE, &full));
	ATF_REQUIRE_MSG(vfd == -1 && error == EMFILE, "vnet_create: %d, %s",
	    vfd, vfd == -1 ? strerror(error) : "expected EMFILE");
	fence();
	ATF_REQUIRE_MSG(record_before_fence(pipestream, AUE_VNET_CREATE, &r),
	    "no AUE_VNET_CREATE record");
	check_args(&r, -1, VNR_INFO, 0);
	ATF_CHECK_EQ(au_errno_to_bsm(EMFILE), r.error);
	ATF_CHECK_MSG(!r.has_jid, "the record names prison %u, which is gone",
	    r.jid);
	ATF_REQUIRE_EQ(0, fclose(pipestream));
}
ATF_TC_CLEANUP(vnet_create_no_descriptor, tc)
{
	cleanup();
}

ATF_TC_WITH_CLEANUP(vnet_open_args);
ATF_TC_HEAD(vnet_open_args, tc)
{
	atf_tc_set_md_var(tc, "descr", "vnet_open(2) records its arguments, "
	    "for a call that succeeds and for a refused one");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(vnet_open_args, tc)
{
	struct pollfd fds[1];
	struct rec r;
	FILE *pipestream;
	int nfd, vfd;

	require_vimage();
	vfd = vnet_create(-1, VNR_INFO | VNR_DERIVE, 0);
	ATF_REQUIRE_MSG(vfd >= 0, "vnet_create: %s", strerror(errno));
	pipestream = setup(fds, "nt");
	nfd = vnet_open(vfd, VNR_INFO, VNET_F_CLOEXEC);
	ATF_REQUIRE_MSG(nfd >= 0, "vnet_open: %s", strerror(errno));
	fence();
	ATF_REQUIRE_MSG(record_before_fence(pipestream, AUE_VNET_OPEN, &r),
	    "no AUE_VNET_OPEN record");
	check_args(&r, vfd, VNR_INFO, VNET_F_CLOEXEC);
	ATF_CHECK_EQ(0, r.error);

	/* A right the source does not hold. */
	ATF_REQUIRE_ERRNO(ENOTCAPABLE,
	    vnet_open(vfd, VNR_SYSCTL, 0) == -1);
	fence();
	ATF_REQUIRE_MSG(record_before_fence(pipestream, AUE_VNET_OPEN, &r),
	    "no AUE_VNET_OPEN record of the refused call");
	check_args(&r, vfd, VNR_SYSCTL, 0);
	ATF_CHECK_EQ(au_errno_to_bsm(ENOTCAPABLE), r.error);
	ATF_REQUIRE_EQ(0, fclose(pipestream));
	ATF_REQUIRE(close(nfd) == 0);
	ATF_REQUIRE(close(vfd) == 0);
}
ATF_TC_CLEANUP(vnet_open_args, tc)
{
	cleanup();
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, vnet_create_args);
	ATF_TP_ADD_TC(tp, vnet_create_no_descriptor);
	ATF_TP_ADD_TC(tp, vnet_open_args);
	return (atf_no_error());
}
