/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * The image dq_follow_pins_test executes (FS0,
 * dq-supervision-follows-responsibility.md 8.1).  Statically linked: a
 * case pins a launch grant to a copy of it, and an exec that selects a
 * software authority would take the grant's library directories, of which
 * these grants have none.
 *
 *   dq_follow_helper stat PATH
 *	stat(2) PATH; exit with the errno (0 on success).
 *   dq_follow_helper mark FD
 *	write "m" to descriptor FD; exit 0.
 *   dq_follow_helper chain FD PATH
 *	write "c" to descriptor FD, then execv(PATH, PATH mark FD): a path
 *	exec by the same process; exit 1 if it fails.
 *   dq_follow_helper open PATH
 *	open(2) PATH read-only; print "open=<errno>" (0 on success).
 *   dq_follow_helper report
 *	print "flag2=<hex> valid=<0|1> nnp=<0|1>": this process's p_flag2
 *	(ki_flag2), whether it holds a valid software authority
 *	(auth_self(2)) and whether PROC_NO_NEW_PRIVS is set.
 *   dq_follow_helper launch TOKEN PATH IMAGE
 *	the launcher: make a pdfork(2) child T that waits, attribute T to
 *	the process the audit token TOKEN names (responsibility_set(2); 16
 *	hex digits per word), print "set=<errno> tpid=<pid> rpid=<pid>"
 *	(T's responsible pid, kinfo_proc, after the call), then let T
 *	execute "IMAGE open PATH" and print "tstatus=<wait status>".
 *   dq_follow_helper await FD PATH
 *	open(2) PATH read-only, print "open=<errno>", then wait for a byte
 *	on descriptor FD and exit 0: an image that stays alive until told.
 *   dq_follow_helper ids
 *	print "euid=<euid> ruid=<ruid>".
 *   dq_follow_helper setcred
 *	setcred(2) to this process's own ids; print "setcred=<errno>".
 *   dq_follow_helper rlaunch CMDFD OUTFD TOKEN...
 *	the role launcher of dq_follow_test (FK1): make a pdfork(2) child T
 *	that runs the command loop of dq_follow_t.h on CMDFD and OUTFD,
 *	print "tpid=<pid>" on OUTFD, then for each TOKEN ("-": none, a
 *	disclaim) attribute T to it and print "set=<errno> rpid=<pid>",
 *	then wait for T and print "tstatus=<wait status>".
 *   dq_follow_helper tspawn CMDFD OUTFD SOCKFD
 *	make a pdfork(2) child T that runs the command loop of
 *	dq_follow_t.h, send T's process descriptor over the UNIX socket
 *	SOCKFD (SCM_RIGHTS), then wait for T and print "tstatus=<wait
 *	status>" on OUTFD.  Run as another user, it gives a test a pre-exec
 *	T of that user that never changed credentials (no P_SUGID).
 *
 * Every line ends with a newline and is flushed before anything else
 * happens.  Exit 125: the helper could not do its part (not an errno a
 * probe reports).
 */

#include <sys/param.h>
#include <sys/cap_authority.h>
#include <sys/procctl.h>
#include <sys/procdesc.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "responsibility_pins.h"
#include "dq_follow_t.h"

#define	BROKEN	125	/* distinct from any errno a probe reports */

static int
kinfo(pid_t pid, struct kinfo_proc *kp)
{
	size_t len;
	int mib[4];

	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_PID;
	mib[3] = pid;
	len = sizeof(*kp);
	if (sysctl(mib, nitems(mib), kp, &len, NULL, 0) != 0 ||
	    len != sizeof(*kp))
		return (-1);
	return (0);
}

static int
parse_token(const char *s, audit_token_t *tok)
{
	char word[17];
	size_t i;
	char *end;

	if (strlen(s) != 16 * nitems(tok->__at_w))
		return (-1);
	for (i = 0; i < nitems(tok->__at_w); i++) {
		memcpy(word, s + 16 * i, 16);
		word[16] = '\0';
		errno = 0;
		tok->__at_w[i] = strtoull(word, &end, 16);
		if (errno != 0 || *end != '\0')
			return (-1);
	}
	return (0);
}

static int
fdarg(const char *s)
{
	char *end;
	long v;

	errno = 0;
	v = strtol(s, &end, 10);
	if (errno != 0 || *end != '\0' || v < 0 || v > INT_MAX)
		exit(BROKEN);
	return ((int)v);
}

static void
say(const char *fmt, ...) __printflike(1, 2);

static void
say(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	(void)vprintf(fmt, ap);
	va_end(ap);
	if (fflush(stdout) != 0)
		exit(BROKEN);
}

static int
report(void)
{
	struct launch_grant_info info;
	struct kinfo_proc kp;
	unsigned valid;
	int nnp;

	if (kinfo(getpid(), &kp) != 0)
		return (BROKEN);
	memset(&info, 0, sizeof(info));
	valid = auth_self(&info) == 0 ? info.valid : 0;
	if (procctl(P_PID, getpid(), PROC_NO_NEW_PRIVS_STATUS, &nnp) != 0)
		return (BROKEN);
	say("flag2=%#x valid=%u nnp=%d\n", (unsigned)kp.ki_flag2, valid,
	    nnp == PROC_NO_NEW_PRIVS_ENABLE);
	return (0);
}

static int
launch(const char *hex, const char *path, const char *image)
{
	struct kinfo_proc kp;
	audit_token_t tok;
	pid_t t;
	int error, p[2], pd, status;
	char c;

	/* On a kernel without the call, nosys() would kill the launcher. */
	if (signal(SIGSYS, SIG_IGN) == SIG_ERR)
		return (BROKEN);
	if (parse_token(hex, &tok) != 0 || pipe(p) != 0)
		return (BROKEN);
	t = pdfork(&pd, 0);
	if (t == -1)
		return (BROKEN);
	if (t == 0) {
		(void)close(p[1]);
		if (read(p[0], &c, 1) != 1)
			_exit(BROKEN);
		execl(image, image, "open", path, (char *)NULL);
		_exit(BROKEN);
	}
	(void)close(p[0]);
	error = pin_responsibility_set(pd, &tok, 0) == 0 ? 0 : errno;
	if (kinfo(t, &kp) != 0)
		return (BROKEN);
	say("set=%d tpid=%d rpid=%d\n", error, (int)t, (int)kp.ki_rpid);
	if (write(p[1], "g", 1) != 1)
		return (BROKEN);
	if (pdwait(pd, &status, WEXITED, NULL, NULL) != 0)
		return (BROKEN);
	say("tstatus=%#x\n", status);
	return (0);
}

static int
rlaunch(int cmd, int out, int ntok, char **toks)
{
	struct kinfo_proc kp;
	audit_token_t tok;
	pid_t t;
	int error, i, pd, status;

	if (signal(SIGSYS, SIG_IGN) == SIG_ERR)
		return (BROKEN);
	t = pdfork(&pd, 0);
	if (t == -1)
		return (BROKEN);
	if (t == 0)
		fkt_loop(cmd, out);
	(void)close(cmd);
	dprintf(out, "tpid=%d\n", (int)t);
	for (i = 0; i < ntok; i++) {
		if (strcmp(toks[i], "-") == 0)
			error = pin_responsibility_set(pd, NULL, 0) == 0 ? 0 :
			    errno;
		else if (parse_token(toks[i], &tok) != 0)
			return (BROKEN);
		else
			error = pin_responsibility_set(pd, &tok, 0) == 0 ? 0 :
			    errno;
		if (kinfo(t, &kp) != 0)
			return (BROKEN);
		dprintf(out, "set=%d rpid=%d\n", error, (int)kp.ki_rpid);
	}
	if (pdwait(pd, &status, WEXITED, NULL, NULL) != 0)
		return (BROKEN);
	dprintf(out, "tstatus=%#x\n", status);
	return (0);
}

static int
tspawn(int cmd, int out, int sock)
{
	struct msghdr msg;
	struct cmsghdr *cm;
	struct iovec iov;
	char cbuf[CMSG_SPACE(sizeof(int))], b;
	pid_t t;
	int pd, status;

	t = pdfork(&pd, 0);
	if (t == -1)
		return (BROKEN);
	if (t == 0) {
		(void)close(sock);
		fkt_loop(cmd, out);
	}
	(void)close(cmd);
	memset(&msg, 0, sizeof(msg));
	memset(cbuf, 0, sizeof(cbuf));
	b = 't';
	iov.iov_base = &b;
	iov.iov_len = 1;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cbuf;
	msg.msg_controllen = sizeof(cbuf);
	cm = CMSG_FIRSTHDR(&msg);
	cm->cmsg_level = SOL_SOCKET;
	cm->cmsg_type = SCM_RIGHTS;
	cm->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cm), &pd, sizeof(int));
	if (sendmsg(sock, &msg, 0) != 1)
		return (BROKEN);
	(void)close(sock);
	if (pdwait(pd, &status, WEXITED, NULL, NULL) != 0)
		return (BROKEN);
	dprintf(out, "tstatus=%#x\n", status);
	return (0);
}

int
main(int argc, char **argv)
{
	struct stat sb;
	int fd;

	if (argc == 3 && strcmp(argv[1], "stat") == 0)
		return (stat(argv[2], &sb) == 0 ? 0 : errno);
	if (argc == 3 && strcmp(argv[1], "mark") == 0) {
		fd = fdarg(argv[2]);
		return (write(fd, "m", 1) == 1 ? 0 : BROKEN);
	}
	if (argc == 4 && strcmp(argv[1], "chain") == 0) {
		fd = fdarg(argv[2]);
		if (write(fd, "c", 1) != 1)
			return (BROKEN);
		execl(argv[3], argv[3], "mark", argv[2], (char *)NULL);
		return (1);
	}
	if (argc == 3 && strcmp(argv[1], "open") == 0) {
		fd = open(argv[2], O_RDONLY);
		say("open=%d\n", fd == -1 ? errno : 0);
		return (0);
	}
	if (argc == 2 && strcmp(argv[1], "report") == 0)
		return (report());
	if (argc == 5 && strcmp(argv[1], "launch") == 0)
		return (launch(argv[2], argv[3], argv[4]));
	if (argc == 4 && strcmp(argv[1], "await") == 0) {
		char b;

		fd = open(argv[3], O_RDONLY);
		say("open=%d\n", fd == -1 ? errno : 0);
		return (read(fdarg(argv[2]), &b, 1) == 1 ? 0 : BROKEN);
	}
	if (argc == 2 && strcmp(argv[1], "ids") == 0) {
		say("euid=%d ruid=%d\n", (int)geteuid(), (int)getuid());
		return (0);
	}
	if (argc == 2 && strcmp(argv[1], "setcred") == 0) {
		fkt_setcred(STDOUT_FILENO, (int)getuid());
		return (0);
	}
	if (argc >= 4 && strcmp(argv[1], "rlaunch") == 0)
		return (rlaunch(fdarg(argv[2]), fdarg(argv[3]), argc - 4,
		    argv + 4));
	if (argc == 5 && strcmp(argv[1], "tspawn") == 0)
		return (tspawn(fdarg(argv[2]), fdarg(argv[3]), fdarg(argv[4])));
	fprintf(stderr, "usage: dq_follow_helper stat PATH | mark FD | "
	    "chain FD PATH | open PATH | report | launch TOKEN PATH IMAGE | "
	    "await FD PATH | ids | setcred | rlaunch CMDFD OUTFD TOKEN... | "
	    "tspawn CMDFD OUTFD SOCKFD\n");
	return (BROKEN);
}
