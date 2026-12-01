/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * The image responsibility_test runs under a launch grant carrying
 * CAP_AUTH_ROLE_RESPONSIBILITY: "set" followed by audit tokens in hex (16
 * hex digits per word, words in order); "capset" does the same from
 * capability mode, where the child's kinfo_proc is not read (rpid -1).
 * For each token it makes a pdfork child that waits, calls
 * responsibility_set(2) on that child with the token, and writes a struct
 * resp_report to standard output: the errno (0 on success), the child's
 * pid and the child's responsible fields from kinfo_proc as read after
 * the call.  The child is killed by closing its
 * descriptor.  Exits 0, or 2 when it cannot do its part.
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/procdesc.h>
#include <sys/sysctl.h>
#include <sys/user.h>

#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "responsibility_pins.h"

#define	BROKEN	2

static int
parse(const char *s, audit_token_t *tok)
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

int
main(int argc, char **argv)
{
	struct resp_report r;
	struct kinfo_proc kp;
	audit_token_t tok;
	char c;
	int i, p[2], pd;
	pid_t pid;

	if (signal(SIGSYS, SIG_IGN) == SIG_ERR)
		return (BROKEN);
	if (argc < 2 || (strcmp(argv[1], "set") != 0 &&
	    strcmp(argv[1], "capset") != 0))
		return (BROKEN);
	/* "capset": the same from capability mode. */
	if (strcmp(argv[1], "capset") == 0 && cap_enter() != 0)
		return (BROKEN);
	for (i = 2; i < argc; i++) {
		if (parse(argv[i], &tok) != 0 || pipe(p) != 0)
			return (BROKEN);
		pid = pdfork(&pd, 0);
		if (pid == -1)
			return (BROKEN);
		if (pid == 0) {
			(void)close(p[1]);
			while (read(p[0], &c, 1) > 0)
				;
			_exit(0);
		}
		(void)close(p[0]);
		memset(&r, 0, sizeof(r));
		r.child = pid;
		r.error = pin_responsibility_set(pd, &tok, 0) == 0 ? 0 : errno;
		/* kern.proc.pid is not reachable from capability mode. */
		if (kinfo(pid, &kp) == 0) {
			r.rpid = kp.ki_rpid;
			r.r_uniqueid = KP_R_UNIQUEID(&kp);
			r.r_execgen = KP_R_EXECGEN(&kp);
		} else
			r.rpid = -1;
		if (write(STDOUT_FILENO, &r, sizeof(r)) != (ssize_t)sizeof(r))
			return (BROKEN);
		(void)close(p[1]);
		(void)close(pd);
	}
	return (0);
}
