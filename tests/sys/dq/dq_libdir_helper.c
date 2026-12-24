/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * The image of the attached library-directory pins (D336 keeps the grant's
 * library directories; dq_execguard_test, dq_follow_test).  Dynamically
 * linked, so that, executed in capability mode under a launch grant, it
 * reaches main only if the run-time linker found its libraries through
 * auth_libdir(2) (or LD_LIBRARY_PATH_FDS, which the caller may set).
 *
 *   dq_libdir_helper
 *	Print one line on standard output:
 *
 *	    reached=1 libdir=<e> self=<e> valid=<0|1> respset=<e>
 *
 *	libdir: auth_libdir(0), 0 or its errno.  self, valid: auth_self(2),
 *	0 or its errno, and the grant's valid word.  respset:
 *	responsibility_set(2) naming a third process, which needs the role
 *	CAP_AUTH_ROLE_RESPONSIBILITY: two pdfork(2) children of its own, the
 *	first attributed to the second; 0 or its errno, or minus the errno of
 *	the step before it that failed (the pipe, a pdfork(2),
 *	audit_token_get(2) of the second child).
 *
 *	Then read commands from standard input until its end of file (so
 *	that the test can also read this process's flags from kinfo_proc
 *	ki_flag2; procctl(2) is not available in capability mode), each
 *	answered by one line, then exit 0:
 *
 *	    'a'          ask=<e>: auth_libdir(0) again;
 *	    'f'          fork=<e>: a fork(2) child's auth_libdir(0);
 *	    'c'          clear=<e>: auth_clear(2);
 *	    'j' <int>    jail=<e>: jail_attach(2) to the jid that follows;
 *	    'x' <path>   execv(2) of the NUL-terminated path, with no
 *	                 argument: the new image prints its own line and
 *	                 reads on; exec=<e> if the exec fails.
 *
 *   dq_libdir_helper race
 *	dq_follow_test's fork race (review 1 H1), for a process H that holds
 *	a valid grant and is not attached.  H makes a pdfork(2) child C,
 *	prints "cpid=<pid>" and reads a 'g'; it then tells C to fork(2) (the
 *	test has armed debug.mac_capability.test_issuer_fork_park for C, so
 *	the fork parks after the child's flags and tables are copied).  On
 *	'q' (the fork is parked) H opens a queue and attaches C
 *	(DQ_IOC_ATTACH: H holds C's grant, so it may), printing
 *	"attach=<e>".  The child G, released, prints
 *	"race=<e> nnp=<0|1> dq=<flags>": its auth_libdir(0), its
 *	P2_NO_NEW_PRIVS and its PROC_DQ_STATUS flags.  C then prints
 *	"cattached=<e>" (its own auth_libdir(0), attached) and exits; H waits
 *	for it and exits.
 *
 * Every line is flushed before anything else happens.  Exit 125: the
 * helper could not do its part (a malformed command, a failed setup step
 * the line has no field for).
 */

#include <sys/param.h>
#include <sys/cap_authority.h>
#include <sys/jail.h>
#include <sys/procctl.h>
#include <sys/procdesc.h>
#include <sys/wait.h>

#include <bsm/audit.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <libdq.h>

extern char **environ;

static void
say(const char *fmt, ...)
{
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vprintf(fmt, ap);
	va_end(ap);
	if (n < 0 || fflush(stdout) != 0)
		_exit(125);
}

static int
libdir_errno(void)
{
	int fd;

	fd = auth_libdir(0);
	if (fd < 0)
		return (errno);
	(void)close(fd);
	return (0);
}

/* A pdfork child that waits for the end of file on in, then exits. */
static pid_t
waiter(int in, int out, int *pdp)
{
	char b;
	pid_t pid;

	pid = pdfork(pdp, 0);
	if (pid == 0) {
		(void)close(out);
		(void)read(in, &b, 1);
		_exit(0);
	}
	return (pid);
}

static int
third_party(void)
{
	audit_token_t tok;
	int error, p[2], pd1, pd2, status;

	if (pipe(p) != 0)
		return (-errno);
	if (waiter(p[0], p[1], &pd1) == -1)
		return (-errno);
	if (waiter(p[0], p[1], &pd2) == -1) {
		error = -errno;
		(void)close(p[1]);
		(void)pdwait(pd1, &status, WEXITED, NULL, NULL);
		return (error);
	}
	(void)close(p[0]);
	if (audit_token_get(pd2, 0, 0, &tok) != 0)
		error = -errno;
	else
		error = responsibility_set(pd1, &tok, 0) == 0 ? 0 : errno;
	(void)close(p[1]);
	(void)pdwait(pd1, &status, WEXITED, NULL, NULL);
	(void)pdwait(pd2, &status, WEXITED, NULL, NULL);
	return (error);
}

/* Read exactly len bytes of standard input; false at its end. */
static bool
in_full(void *buf, size_t len)
{
	size_t got;
	ssize_t n;

	for (got = 0; got < len; got += (size_t)n) {
		n = read(STDIN_FILENO, (char *)buf + got, len - got);
		if (n <= 0)
			return (false);
	}
	return (true);
}

static void
commands(void)
{
	char c, path[PATH_MAX];
	char *argv[2];
	pid_t pid;
	size_t i;
	int jid, status;

	while (in_full(&c, 1)) {
		switch (c) {
		case 'a':
			say("ask=%d\n", libdir_errno());
			break;
		case 'f':
			pid = fork();
			if (pid == -1)
				_exit(125);
			if (pid == 0) {
				say("fork=%d\n", libdir_errno());
				_exit(0);
			}
			if (waitpid(pid, &status, 0) != pid)
				_exit(125);
			break;
		case 'c':
			say("clear=%d\n", auth_clear() == 0 ? 0 : errno);
			break;
		case 'j':
			if (!in_full(&jid, sizeof(jid)))
				_exit(125);
			say("jail=%d\n", jail_attach(jid) == 0 ? 0 : errno);
			break;
		case 'x':
			for (i = 0; i < sizeof(path); i++) {
				if (!in_full(&path[i], 1))
					_exit(125);
				if (path[i] == '\0')
					break;
			}
			if (i == sizeof(path))
				_exit(125);
			argv[0] = path;
			argv[1] = NULL;
			execve(path, argv, environ);
			say("exec=%d\n", errno);
			break;
		default:
			_exit(125);
		}
	}
}

static int
race(void)
{
	struct procctl_dq_status ds;
	char b;
	pid_t c, g;
	int go[2], nnp, pd, q, status;

	if (pipe(go) != 0)
		return (125);
	c = pdfork(&pd, 0);
	if (c == -1)
		return (125);
	if (c == 0) {
		/* C: fork on the go byte; the fork parks in the kernel. */
		(void)close(go[1]);
		if (read(go[0], &b, 1) != 1)
			_exit(125);
		g = fork();
		if (g == -1)
			_exit(125);
		if (g == 0) {
			if (procctl(P_PID, getpid(), PROC_NO_NEW_PRIVS_STATUS,
			    &nnp) != 0)
				_exit(125);
			memset(&ds, 0, sizeof(ds));
			if (procctl(P_PID, getpid(), PROC_DQ_STATUS, &ds) != 0)
				_exit(125);
			say("race=%d nnp=%d dq=%#x\n", libdir_errno(),
			    nnp == PROC_NO_NEW_PRIVS_ENABLE, ds.flags);
			_exit(0);
		}
		if (waitpid(g, &status, 0) != g)
			_exit(125);
		say("cattached=%d\n", libdir_errno());
		_exit(0);
	}
	(void)close(go[0]);
	say("cpid=%d\n", (int)c);
	if (!in_full(&b, 1) || b != 'g')
		return (125);
	if (write(go[1], "f", 1) != 1)
		return (125);
	if (!in_full(&b, 1) || b != 'q')
		return (125);
	q = dq_open();
	if (q == -1)
		say("attach=%d\n", -errno);
	else
		say("attach=%d\n", dq_attach(q, pd) == 0 ? 0 : errno);
	if (pdwait(pd, &status, WEXITED, NULL, NULL) != 0)
		return (125);
	return (0);
}

int
main(int argc, char **argv)
{
	struct launch_grant_info info;
	int libdir, respset, self;

	if (argc == 2 && strcmp(argv[1], "race") == 0)
		return (race());
	if (argc > 1)
		return (125);
	libdir = libdir_errno();
	memset(&info, 0, sizeof(info));
	self = auth_self(&info) == 0 ? 0 : errno;
	respset = third_party();
	say("reached=1 libdir=%d self=%d valid=%u respset=%d\n", libdir, self,
	    info.valid, respset);
	commands();
	return (0);
}
