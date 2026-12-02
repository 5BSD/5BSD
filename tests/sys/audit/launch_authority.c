/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Launch authority calls leave audit records (AUE_AUTH_*, class pc):
 * auth_issuer(2), auth_grant(2), auth_install(2), auth_revoke(2),
 * auth_grant_info(2), auth_self(2), auth_clear(2) and auth_libdir(2), each
 * with its subject and arguments, successful or not: auth_grant(2) the
 * role and mode the grant would carry, auth_revoke(2) the issuer as well as
 * the grant.  Before their BSM conversion the kernel printed "BSM
 * conversion requested for unknown event" and wrote nothing
 * (5bsd-issues/2026-12-02-launch-grant-audit-events-unconverted.md).
 * responsibility_set(2)'s record (AUE_RESPONSIBILITY_SET, class pc) names
 * the process whose attribution changed (a process token) and the
 * responsible process asked for (pid and uniqueid).
 *
 * No wait for something that may not come: after the calls the case makes
 * a fence, an audit_token_check(2) of its own token (AUE_AUDIT_TOKEN_CHECK,
 * class pc too), and reads records up to the fence's.  One thread's records
 * reach the pipe in the order its calls finished.
 */

#include <sys/types.h>
#include <sys/cap_authority.h>
#include <sys/procdesc.h>
#include <sys/wait.h>

#include <bsm/audit.h>
#include <bsm/audit_kevents.h>
#include <bsm/libbsm.h>

#include <atf-c.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "utils.h"

static const struct {
	u_short		event;
	const char	*name;
	bool		arg;		/* carries an argument token */
} calls[] = {
	{ AUE_AUTH_ISSUER, "auth_issuer", true },
	{ AUE_AUTH_GRANT, "auth_grant", true },
	{ AUE_AUTH_INSTALL, "auth_install", true },
	{ AUE_AUTH_REVOKE, "auth_revoke", true },
	{ AUE_AUTH_GRANT_INFO, "auth_grant_info", true },
	{ AUE_AUTH_SELF, "auth_self", false },
	{ AUE_AUTH_CLEAR, "auth_clear", false },
	{ AUE_AUTH_LIBDIR, "auth_libdir", true },
};

/* Descriptor numbers no process has, told apart in the records. */
#define	ISSUER_FD	(-7)
#define	GRANT_FD	(-9)

/* One record, as far as the cases look at it. */
struct rec {
	u_short		event;
	pid_t		subject;
	pid_t		process;	/* a process token's pid, or -1 */
	int		nargs;
	struct {
		char		name[32];
		uint64_t	val;
	} args[16];
};

static void
add_arg(struct rec *r, const char *name, uint64_t val)
{

	if (r->nargs == (int)nitems(r->args))
		return;
	strlcpy(r->args[r->nargs].name, name, sizeof(r->args[r->nargs].name));
	r->args[r->nargs].val = val;
	r->nargs++;
}

static void
read_rec(FILE *pipestream, struct rec *r)
{
	tokenstr_t tok;
	u_char *buf;
	int off, reclen;

	memset(r, 0, sizeof(*r));
	r->subject = -1;
	r->process = -1;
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
		case AUT_PROCESS32:
			r->process = tok.tt.proc32.pid;
			break;
		case AUT_PROCESS32_EX:
			r->process = tok.tt.proc32_ex.pid;
			break;
		case AUT_ARG32:
			add_arg(r, tok.tt.arg32.text, tok.tt.arg32.val);
			break;
		case AUT_ARG64:
			add_arg(r, tok.tt.arg64.text, tok.tt.arg64.val);
			break;
		case AUT_ATTR32:
			add_arg(r, "attr", 0);
			break;
		}
	}
	free(buf);
}

/* Whether r has the argument name with value val. */
static bool
has_arg(const struct rec *r, const char *name, uint64_t val)
{
	int i;

	for (i = 0; i < r->nargs; i++)
		if (strcmp(r->args[i].name, name) == 0 && r->args[i].val == val)
			return (true);
	return (false);
}

/* Make each call once; most fail (no issuer, bad descriptors). */
static void
make_calls(void)
{
	struct launch_grant_spec spec;
	struct launch_grant_info info;
	int fd;

	fd = auth_issuer(0);
	if (fd >= 0)
		close(fd);
	memset(&spec, 0, sizeof(spec));
	spec.version = LAUNCH_GRANT_VERSION;
	spec.mode = LG_SINGLE_USE;
	spec.role = CAP_AUTH_ROLE_RESPONSIBILITY;
	(void)auth_grant(ISSUER_FD, &spec);
	(void)auth_install(-1);
	(void)auth_revoke(ISSUER_FD, GRANT_FD);
	(void)auth_grant_info(-1, &info);
	(void)auth_self(&info);
	(void)auth_clear();
	(void)auth_libdir(0);
}

ATF_TC_WITH_CLEANUP(auth_calls_audited);
ATF_TC_HEAD(auth_calls_audited, tc)
{
	atf_tc_set_md_var(tc, "descr", "Every auth_*(2) call leaves an audit "
	    "record with its subject and arguments; auth_grant(2)'s names "
	    "the role and mode, auth_revoke(2)'s the issuer");
}
ATF_TC_BODY(auth_calls_audited, tc)
{
	struct pollfd fds[1];
	audit_token_t me;
	struct rec r;
	FILE *pipestream;
	bool seen[nitems(calls)], arg[nitems(calls)];
	bool grant_role, grant_mode, revoke_issuer, revoke_grant;
	int i;

	memset(seen, 0, sizeof(seen));
	memset(arg, 0, sizeof(arg));
	grant_role = grant_mode = revoke_issuer = revoke_grant = false;
	ATF_REQUIRE_EQ(0, audit_token_get(-1, 0, 0, &me));
	pipestream = setup(fds, "pc");
	make_calls();
	ATF_REQUIRE_EQ(0, audit_token_check(&me, 0));
	for (;;) {
		read_rec(pipestream, &r);
		if (r.subject != getpid())
			continue;
		if (r.event == AUE_AUDIT_TOKEN_CHECK)
			break;
		for (i = 0; i < (int)nitems(calls); i++)
			if (calls[i].event == r.event) {
				seen[i] = true;
				arg[i] = arg[i] || r.nargs > 0;
			}
		if (r.event == AUE_AUTH_GRANT) {
			grant_role = grant_role || has_arg(&r, "role",
			    CAP_AUTH_ROLE_RESPONSIBILITY);
			grant_mode = grant_mode || has_arg(&r, "mode",
			    LG_SINGLE_USE);
		}
		if (r.event == AUE_AUTH_REVOKE) {
			revoke_issuer = revoke_issuer || has_arg(&r,
			    "issuer fd", (uint32_t)ISSUER_FD);
			revoke_grant = revoke_grant || has_arg(&r,
			    "grant fd", (uint32_t)GRANT_FD);
		}
	}
	ATF_REQUIRE_EQ(0, fclose(pipestream));
	for (i = 0; i < (int)nitems(calls); i++) {
		ATF_CHECK_MSG(seen[i], "%s: no audit record", calls[i].name);
		if (calls[i].arg)
			ATF_CHECK_MSG(arg[i], "%s: no argument token",
			    calls[i].name);
	}
	ATF_CHECK_MSG(grant_role, "auth_grant: no role argument");
	ATF_CHECK_MSG(grant_mode, "auth_grant: no mode argument");
	ATF_CHECK_MSG(revoke_issuer, "auth_revoke: no issuer argument");
	ATF_CHECK_MSG(revoke_grant, "auth_revoke: no grant argument");
}
ATF_TC_CLEANUP(auth_calls_audited, tc)
{
	cleanup();
}

ATF_TC_WITH_CLEANUP(responsibility_set_audited);
ATF_TC_HEAD(responsibility_set_audited, tc)
{
	atf_tc_set_md_var(tc, "descr", "responsibility_set(2)'s audit record "
	    "names the process whose attribution changed and the responsible "
	    "process asked for");
}
ATF_TC_BODY(responsibility_set_audited, tc)
{
	struct pollfd fds[1];
	audit_token_t me;
	struct rec r;
	FILE *pipestream;
	char c;
	int gate[2], pd, status;
	pid_t child;
	bool seen;

	/* A kernel without the call fails it (ENOSYS), not the case. */
	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	ATF_REQUIRE_EQ(0, audit_token_get(-1, 0, 0, &me));
	ATF_REQUIRE_EQ(0, pipe(gate));
	child = pdfork(&pd, PD_DAEMON);
	ATF_REQUIRE(child != -1);
	if (child == 0) {
		(void)close(gate[1]);
		(void)read(gate[0], &c, 1);
		_exit(0);
	}
	(void)close(gate[0]);
	pipestream = setup(fds, "pc");
	/* The caller's own token: no role needed. */
	ATF_REQUIRE_EQ_MSG(0, responsibility_set(pd, &me, 0),
	    "responsibility_set: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, audit_token_check(&me, 0));
	seen = false;
	for (;;) {
		read_rec(pipestream, &r);
		if (r.subject != getpid())
			continue;
		if (r.event == AUE_AUDIT_TOKEN_CHECK)
			break;
		if (r.event != AUE_RESPONSIBILITY_SET)
			continue;
		seen = true;
		ATF_CHECK_EQ_MSG(child, r.process,
		    "target process %d, not %d", (int)r.process, (int)child);
		ATF_CHECK_MSG(has_arg(&r, "responsible pid",
		    (uint32_t)getpid()), "no responsible pid");
		ATF_CHECK_MSG(has_arg(&r, "responsible uniqueid",
		    audit_token_to_uniqueid(me)), "no responsible uniqueid");
		ATF_CHECK_MSG(has_arg(&r, "pd", (uint32_t)pd), "no pd");
	}
	ATF_REQUIRE_EQ(0, fclose(pipestream));
	ATF_CHECK_MSG(seen, "responsibility_set: no audit record");
	ATF_REQUIRE_EQ(1, write(gate[1], "x", 1));
	ATF_REQUIRE_EQ(child, waitpid(child, &status, 0));
	(void)close(pd);
}
ATF_TC_CLEANUP(responsibility_set_audited, tc)
{
	cleanup();
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, auth_calls_audited);
	ATF_TP_ADD_TC(tp, responsibility_set_audited);
	return (atf_no_error());
}
