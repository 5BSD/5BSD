/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * channel(4) calls leave audit records (AUE_CHAN_*, class ip) whose
 * argument tokens are numbered by the argument they come from: the flags
 * are argument 3 of chan_send(2) and chan_recv(2) and argument 4 of
 * chan_call(2) (S1 review 1, L1).  A CHAN_MOVE send closes the sender's
 * descriptors as close(2) does, with close(2)'s audit of the file (its
 * attributes) in the send's own record, which still names the end
 * (S1 review 1, M1).
 *
 * No wait for something that may not come: after the calls the case makes
 * a fence, a chan_ctl(2) CHAN_CTL_INFO (AUE_CHAN_CTL, class ip too), and
 * reads records up to the fence's.  One thread's records reach the pipe in
 * the order its calls finished.
 */

#include <sys/param.h>
#include <sys/channel.h>
#include <sys/stat.h>

#include <bsm/audit.h>
#include <bsm/audit_kevents.h>
#include <bsm/libbsm.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "utils.h"

/* One record, as far as the cases look at it. */
struct rec {
	u_short		event;
	pid_t		subject;
	int		nargs;
	struct {
		u_char		no;
		char		name[32];
		uint64_t	val;
	} args[16];
	bool		has_attr;
	uint64_t	attr_nid;	/* an attribute token's node */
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
			if (r->nargs == (int)nitems(r->args))
				break;
			r->args[r->nargs].no = tok.tt.arg32.no;
			strlcpy(r->args[r->nargs].name, tok.tt.arg32.text,
			    sizeof(r->args[r->nargs].name));
			r->args[r->nargs].val = tok.tt.arg32.val;
			r->nargs++;
			break;
		case AUT_ATTR32:
			r->has_attr = true;
			r->attr_nid = tok.tt.attr32.nid;
			break;
		}
	}
	free(buf);
}

/* The number of the argument token named name in r, or 0. */
static u_char
arg_no(const struct rec *r, const char *name)
{
	int i;

	for (i = 0; i < r->nargs; i++)
		if (strcmp(r->args[i].name, name) == 0)
			return (r->args[i].no);
	return (0);
}

/* The value of the argument token named name in r, or -1. */
static uint64_t
arg_val(const struct rec *r, const char *name)
{
	int i;

	for (i = 0; i < r->nargs; i++)
		if (strcmp(r->args[i].name, name) == 0)
			return (r->args[i].val);
	return ((uint64_t)-1);
}

/* Read this process's records up to the fence, keeping those of event. */
static int
records_until_fence(FILE *pipestream, u_short event, struct rec *out, int max)
{
	struct rec r;
	int n;

	n = 0;
	for (;;) {
		read_rec(pipestream, &r);
		if (r.subject != getpid())
			continue;
		if (r.event == AUE_CHAN_CTL)
			return (n);
		if (r.event == event && n < max)
			out[n++] = r;
	}
}

static void
fence(int fd)
{
	struct chan_info ci;

	ATF_REQUIRE(chan_ctl(fd, CHAN_CTL_INFO, &ci) == 0);
}

ATF_TC_WITH_CLEANUP(chan_flags_argument);
ATF_TC_HEAD(chan_flags_argument, tc)
{
	atf_tc_set_md_var(tc, "descr", "The flags of chan_send(2) and "
	    "chan_recv(2) are argument 3 of their records, those of "
	    "chan_call(2) argument 4");
}
ATF_TC_BODY(chan_flags_argument, tc)
{
	struct pollfd fds[1];
	struct chan_msg m, rep;
	struct timespec past;
	struct rec r[2];
	FILE *pipestream;
	char buf[16];
	int P[2];

	ATF_REQUIRE(chan_pair(P, CHAN_NONBLOCK, -1) == 0);
	pipestream = setup(fds, "ip");
	memset(&m, 0, sizeof(m));
	m.cm_data = __DECONST(char *, "s");
	m.cm_len = 1;
	ATF_REQUIRE(chan_send(P[0], &m, CHAN_WAIT, NULL) == 0);
	fence(P[0]);
	ATF_REQUIRE_EQ(1, records_until_fence(pipestream, AUE_CHAN_SEND, r, 2));
	ATF_CHECK_EQ(3, arg_no(&r[0], "flags"));
	ATF_CHECK_EQ(1, arg_no(&r[0], "fd"));

	memset(&m, 0, sizeof(m));
	m.cm_data = buf;
	m.cm_len = sizeof(buf);
	ATF_REQUIRE(chan_recv(P[1], &m, 0, NULL) == 0);
	fence(P[0]);
	ATF_REQUIRE_EQ(1, records_until_fence(pipestream, AUE_CHAN_RECV, r, 2));
	ATF_CHECK_EQ(3, arg_no(&r[0], "flags"));

	memset(&m, 0, sizeof(m));
	m.cm_data = __DECONST(char *, "c");
	m.cm_len = 1;
	memset(&rep, 0, sizeof(rep));
	ATF_REQUIRE(clock_gettime(CLOCK_MONOTONIC, &past) == 0);
	ATF_REQUIRE_EQ(-1, chan_call(P[0], &m, &rep, CHAN_WAIT, &past));
	ATF_REQUIRE_EQ(ETIMEDOUT, errno);
	fence(P[0]);
	ATF_REQUIRE_EQ(1, records_until_fence(pipestream, AUE_CHAN_CALL, r, 2));
	ATF_CHECK_EQ(4, arg_no(&r[0], "flags"));
	ATF_REQUIRE_EQ(0, fclose(pipestream));
	close(P[0]);
	close(P[1]);
}
ATF_TC_CLEANUP(chan_flags_argument, tc)
{
	cleanup();
}

ATF_TC_WITH_CLEANUP(chan_move_closes_audited);
ATF_TC_HEAD(chan_move_closes_audited, tc)
{
	atf_tc_set_md_var(tc, "descr", "A CHAN_MOVE send audits the close of "
	    "a moved descriptor as close(2) does: its attributes in the "
	    "send's record");
}
ATF_TC_BODY(chan_move_closes_audited, tc)
{
	struct pollfd fds[1];
	struct chan_msg m;
	struct rec r[2];
	struct stat sb;
	FILE *pipestream;
	int P[2], fd;

	ATF_REQUIRE(chan_pair(P, 0, -1) == 0);
	fd = open("moved_file", O_RDWR | O_CREAT, 0600);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(fstat(fd, &sb) == 0);
	pipestream = setup(fds, "ip");
	memset(&m, 0, sizeof(m));
	m.cm_data = __DECONST(char *, "m");
	m.cm_len = 1;
	m.cm_fds = &fd;
	m.cm_nfds = 1;
	ATF_REQUIRE(chan_send(P[0], &m, CHAN_MOVE, NULL) == 0);
	ATF_CHECK_EQ(-1, fcntl(fd, F_GETFD));
	fence(P[0]);
	ATF_REQUIRE_EQ(1, records_until_fence(pipestream, AUE_CHAN_SEND, r, 2));
	ATF_CHECK_MSG(r[0].has_attr, "no attributes of the moved file");
	ATF_CHECK_EQ((uint64_t)sb.st_ino, r[0].attr_nid);
	ATF_CHECK_EQ(P[0], (int)arg_val(&r[0], "fd"));
	ATF_REQUIRE_EQ(0, fclose(pipestream));
	close(P[0]);
	close(P[1]);
}
ATF_TC_CLEANUP(chan_move_closes_audited, tc)
{
	cleanup();
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, chan_flags_argument);
	ATF_TP_ADD_TC(tp, chan_move_closes_audited);
	return (atf_no_error());
}
