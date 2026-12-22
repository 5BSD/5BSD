/*-
 * Copyright (c) 2018 Aniket Pandey
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * SUCH DAMAGE.
 */

#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/mman.h>

#include <bsm/audit_kevents.h>
#include <bsm/libbsm.h>
#include <security/audit/audit_ioctl.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "utils.h"

static int filedesc;
static char ioregex[80];
static const char *auclass = "io";
static struct pollfd fds[1];
static unsigned long request = AUDITPIPE_FLUSH;


ATF_TC_WITH_CLEANUP(ioctl_success);
ATF_TC_HEAD(ioctl_success, tc)
{
	atf_tc_set_md_var(tc, "descr", "Tests the audit of a successful "
					"ioctl(2) call");
}

ATF_TC_BODY(ioctl_success, tc)
{
	/* auditpipe(4) supports quite a few ioctls */
	ATF_REQUIRE((filedesc = open("/dev/auditpipe", O_RDONLY)) != -1);
	/* Prepare the regex to be checked in the audit record */
	snprintf(ioregex, sizeof(ioregex),
	"ioctl.*%#lx.*%#x.*return,success", request, filedesc);

	FILE *pipefd = setup(fds, auclass);
	ATF_REQUIRE(ioctl(filedesc, request) != -1);
	check_audit(fds, ioregex, pipefd);
	close(filedesc);
}

ATF_TC_CLEANUP(ioctl_success, tc)
{
	cleanup();
}


ATF_TC_WITH_CLEANUP(ioctl_failure);
ATF_TC_HEAD(ioctl_failure, tc)
{
	atf_tc_set_md_var(tc, "descr", "Tests the audit of an unsuccessful "
					"ioctl(2) call");
}

ATF_TC_BODY(ioctl_failure, tc)
{
	snprintf(ioregex, sizeof(ioregex),
	"ioctl.*%#lx.*return,failure : Bad file descriptor", request);

	FILE *pipefd = setup(fds, auclass);
	/* Failure reason: Invalid file descriptor */
	ATF_REQUIRE_EQ(-1, ioctl(-1, request));
	check_audit(fds, ioregex, pipefd);
}

ATF_TC_CLEANUP(ioctl_failure, tc)
{
	cleanup();
}


/*
 * 5BSD: sys_ioctl() refuses some requests before it looks at the
 * descriptor: a command whose direction and length do not agree (ENOTTY)
 * and an argument it cannot copy in (EFAULT).  The record of such a call
 * names the descriptor and the command as well
 * (5bsd-issues/2026-12-22-ioctl-early-errors-audited-without-fd-and-cmd.md);
 * before, it carried the error alone.
 *
 * These cases do not wait for a record that may not come.  After the call
 * under test each makes a fence, an ioctl(2) on descriptor -1 (EBADF), and
 * reads this process's records up to the fence's: one thread's records
 * reach the pipe in the order its calls finished.  setup()'s own ioctl(2)
 * calls on the pipe may be among them; they succeeded and are passed over.
 */

/* One record, as far as these cases look at it. */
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
 * Make the fence, then read this process's ioctl(2) records up to the
 * fence's.  The record of the refused call is the one that failed for
 * another reason than the fence's; require it and check that it names the
 * descriptor and the command.
 */
static void
check_refused(FILE *pipestream, int error, int fd, unsigned long cmd)
{
	struct rec cur, r;
	int nrefused;

	ATF_REQUIRE_ERRNO(EBADF, ioctl(-1, request) == -1);
	memset(&r, 0, sizeof(r));
	nrefused = 0;
	for (;;) {
		read_rec(pipestream, &cur);
		if (cur.subject != getpid() || cur.event != AUE_IOCTL ||
		    cur.error == 0)
			continue;
		if (cur.error == EBADF)
			break;
		r = cur;
		nrefused++;
	}
	ATF_REQUIRE_EQ(0, fclose(pipestream));
	ATF_REQUIRE_MSG(nrefused == 1, "%d records of the refused ioctl",
	    nrefused);
	ATF_CHECK_EQ_MSG(error, r.error, "record's errno %d, not %d", r.error,
	    error);
	ATF_CHECK_MSG(has_arg(&r, 1, "fd", (uint32_t)fd),
	    "no argument 1 fd %#x", (uint32_t)fd);
	ATF_CHECK_MSG(has_arg(&r, 2, "cmd", (uint32_t)cmd),
	    "no argument 2 cmd %#x", (uint32_t)cmd);
}


ATF_TC_WITH_CLEANUP(ioctl_failure_command);
ATF_TC_HEAD(ioctl_failure_command, tc)
{
	atf_tc_set_md_var(tc, "descr", "The audit record of an ioctl(2) "
	    "refused for the shape of its command names the descriptor and "
	    "the command");
}

ATF_TC_BODY(ioctl_failure_command, tc)
{
	/*
	 * A command that takes no parameters and states the largest
	 * parameter length there is.
	 */
	unsigned long cmd = _IOC(IOC_VOID, 'f', 1, IOCPARM_MASK);
	FILE *pipefd;

	ATF_REQUIRE((filedesc = open("/dev/null", O_RDONLY)) != -1);
	pipefd = setup(fds, auclass);
	/* Failure reason: the command's direction and length disagree */
	ATF_REQUIRE_ERRNO(ENOTTY, ioctl(filedesc, cmd) == -1);
	check_refused(pipefd, ENOTTY, filedesc, cmd);
	close(filedesc);
}

ATF_TC_CLEANUP(ioctl_failure_command, tc)
{
	cleanup();
}


ATF_TC_WITH_CLEANUP(ioctl_failure_argument);
ATF_TC_HEAD(ioctl_failure_argument, tc)
{
	atf_tc_set_md_var(tc, "descr", "The audit record of an ioctl(2) "
	    "whose argument cannot be copied in names the descriptor and "
	    "the command");
}

ATF_TC_BODY(ioctl_failure_argument, tc)
{
	FILE *pipefd;
	void *arg;

	ATF_REQUIRE((filedesc = open("/dev/null", O_RDONLY)) != -1);
	/* A page that cannot be read. */
	arg = mmap(NULL, getpagesize(), PROT_NONE, MAP_ANON | MAP_PRIVATE,
	    -1, 0);
	ATF_REQUIRE(arg != MAP_FAILED);
	pipefd = setup(fds, auclass);
	/* Failure reason: the argument is not readable */
	ATF_REQUIRE_ERRNO(EFAULT, ioctl(filedesc, FIONBIO, arg) == -1);
	check_refused(pipefd, EFAULT, filedesc, FIONBIO);
	close(filedesc);
}

ATF_TC_CLEANUP(ioctl_failure_argument, tc)
{
	cleanup();
}


ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, ioctl_success);
	ATF_TP_ADD_TC(tp, ioctl_failure);
	ATF_TP_ADD_TC(tp, ioctl_failure_command);
	ATF_TP_ADD_TC(tp, ioctl_failure_argument);

	return (atf_no_error());
}
