/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * jail_socket(2) leaves an audit record (AUE_JAIL_SOCKET, class nt) that
 * names the jail descriptor and the socket's domain, type and protocol as
 * argument tokens numbered by the call's arguments, whether the call
 * succeeds or is refused.  The type is the value the caller passed, with
 * any SOCK_NONBLOCK bit, as in socket(2)'s record.  Before the event's BSM
 * conversion the kernel printed "BSM conversion requested for unknown
 * event 43990" and wrote nothing
 * (5bsd-issues/2026-12-17-jail-socket-audit-event-unconverted.md).
 *
 * No wait for something that may not come: after the call the case makes a
 * fence, a socket(2) that fails (AUE_SOCKET, class nt too), and reads this
 * process's records up to the fence's.  One thread's records reach the pipe
 * in the order its calls finished.
 */

#include <sys/param.h>
#include <sys/jail.h>
#include <sys/socket.h>
#include <sys/uio.h>

#include <netinet/in.h>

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
	int		error;		/* the return token's errno, or -1 */
	int		nargs;
	struct {
		u_char		no;
		char		name[32];
		uint32_t	val;
	} args[8];
};

static void
read_rec(FILE *pipestream, struct rec *r)
{
	tokenstr_t tok;
	u_char *buf;
	int off, reclen;

	memset(r, 0, sizeof(*r));
	r->subject = -1;
	r->error = -1;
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
		case AUT_RETURN32:
			if (au_bsm_to_errno(tok.tt.ret32.status,
			    &r->error) != 0)
				r->error = -1;
			break;
		case AUT_RETURN64:
			if (au_bsm_to_errno(tok.tt.ret64.err, &r->error) != 0)
				r->error = -1;
			break;
		}
	}
	free(buf);
}

/* Whether r has argument number no, called name, with value val. */
static bool
has_arg(const struct rec *r, int no, const char *name, uint32_t val)
{
	int i;

	for (i = 0; i < r->nargs; i++)
		if (r->args[i].no == no &&
		    strcmp(r->args[i].name, name) == 0 &&
		    r->args[i].val == val)
			return (true);
	return (false);
}

/*
 * The fence: a socket(2) of no address family is refused and audited in
 * jail_socket(2)'s class.
 */
static void
fence(void)
{

	ATF_REQUIRE_EQ(-1, socket(0, SOCK_STREAM, 0));
}

/*
 * Read this process's records up to the fence's; return whether an
 * AUE_JAIL_SOCKET record came before it, in *r.
 */
static bool
record_before_fence(FILE *pipestream, struct rec *r)
{
	struct rec cur;
	bool found;

	found = false;
	for (;;) {
		read_rec(pipestream, &cur);
		if (cur.subject != getpid())
			continue;
		if (cur.event == AUE_SOCKET)
			return (found);
		if (cur.event == AUE_JAIL_SOCKET) {
			*r = cur;
			found = true;
		}
	}
}

static void
check_args(const struct rec *r, int jfd, int domain, int type, int protocol)
{

	ATF_CHECK_MSG(has_arg(r, 1, "jfd", (uint32_t)jfd),
	    "no argument 1 jfd %#x", (uint32_t)jfd);
	ATF_CHECK_MSG(has_arg(r, 2, "domain", (uint32_t)domain),
	    "no argument 2 domain %#x", (uint32_t)domain);
	ATF_CHECK_MSG(has_arg(r, 3, "type", (uint32_t)type),
	    "no argument 3 type %#x", (uint32_t)type);
	ATF_CHECK_MSG(has_arg(r, 4, "protocol", (uint32_t)protocol),
	    "no argument 4 protocol %#x", (uint32_t)protocol);
}

/*
 * Create a jail with its own VNET and return an owning descriptor for it:
 * the jail is removed when the descriptor is closed, also by the exit of a
 * case that failed.
 */
static int
create_jail(void)
{
	struct iovec iov[10];
	char name[MAXHOSTNAMELEN];
	int desc, n, vnet;

	snprintf(name, sizeof(name), "audit_jail_socket_%d", (int)getpid());
	desc = -1;
	vnet = JAIL_SYS_NEW;
	n = 0;
#define	ITEM(p, l) do {							\
	iov[n].iov_base = __DECONST(void *, (p));			\
	iov[n++].iov_len = (l);						\
} while (0)
	ITEM("name", sizeof("name"));
	ITEM(name, strlen(name) + 1);
	ITEM("path", sizeof("path"));
	ITEM("/", sizeof("/"));
	ITEM("persist", sizeof("persist"));
	ITEM(NULL, 0);
	ITEM("vnet", sizeof("vnet"));
	ITEM(&vnet, sizeof(vnet));
	ITEM("desc", sizeof("desc"));
	ITEM(&desc, sizeof(desc));
#undef ITEM
	ATF_REQUIRE_MSG(jail_set(iov, n, JAIL_CREATE | JAIL_OWN_DESC) > 0,
	    "jail_set: %s", strerror(errno));
	ATF_REQUIRE(desc >= 0);
	return (desc);
}

ATF_TC_WITH_CLEANUP(jail_socket_success);
ATF_TC_HEAD(jail_socket_success, tc)
{
	atf_tc_set_md_var(tc, "descr", "A successful jail_socket(2) leaves an "
	    "audit record that names the jail descriptor and the socket's "
	    "domain, type and protocol");
}
ATF_TC_BODY(jail_socket_success, tc)
{
	struct pollfd fds[1];
	struct rec r;
	FILE *pipestream;
	int jfd, s;

	jfd = create_jail();
	pipestream = setup(fds, "nt");
	s = jail_socket(jfd, AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	ATF_REQUIRE_MSG(s >= 0, "jail_socket: %s", strerror(errno));
	fence();
	ATF_REQUIRE_MSG(record_before_fence(pipestream, &r),
	    "no AUE_JAIL_SOCKET record");
	ATF_CHECK_EQ_MSG(0, r.error, "record's errno %d, not 0", r.error);
	check_args(&r, jfd, AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	ATF_REQUIRE_EQ(0, fclose(pipestream));
	ATF_REQUIRE_EQ(0, close(s));
	ATF_REQUIRE_EQ(0, close(jfd));
}
ATF_TC_CLEANUP(jail_socket_success, tc)
{
	cleanup();
}

ATF_TC_WITH_CLEANUP(jail_socket_failure);
ATF_TC_HEAD(jail_socket_failure, tc)
{
	atf_tc_set_md_var(tc, "descr", "A jail_socket(2) refused for its "
	    "descriptor leaves an audit record with the error and the same "
	    "arguments, the type as passed");
}
ATF_TC_BODY(jail_socket_failure, tc)
{
	struct pollfd fds[1];
	struct rec r;
	FILE *pipestream;

	pipestream = setup(fds, "nt");
	/* Failure reason: no such descriptor. */
	ATF_REQUIRE_ERRNO(EBADF, jail_socket(-1, AF_INET6,
	    SOCK_STREAM | SOCK_NONBLOCK, IPPROTO_TCP) == -1);
	fence();
	ATF_REQUIRE_MSG(record_before_fence(pipestream, &r),
	    "no AUE_JAIL_SOCKET record");
	ATF_CHECK_EQ_MSG(EBADF, r.error, "record's errno %d, not EBADF",
	    r.error);
	check_args(&r, -1, AF_INET6, SOCK_STREAM | SOCK_NONBLOCK,
	    IPPROTO_TCP);
	ATF_REQUIRE_EQ(0, fclose(pipestream));
}
ATF_TC_CLEANUP(jail_socket_failure, tc)
{
	cleanup();
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, jail_socket_success);
	ATF_TP_ADD_TC(tp, jail_socket_failure);
	return (atf_no_error());
}
