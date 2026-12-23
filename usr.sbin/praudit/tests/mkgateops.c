/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Writes input/gate_ops_trail: one record of each audit event the global
 * operations slice GP5 gave a kernel record, shaped as the kernel writes it
 * (sys/security/audit/audit_bsm.c): a "system" service perform op
 * (AUE_SETTIMEOFDAY with its text token), kenv(2), mac_syscall(2),
 * rctl_add_rule(2) and a refused rctl_remove_rule(2).  The expected praudit
 * output beside it names the events from audit_event(5), so the
 * praudit_gate_ops case shows the new events have their names and classes.
 * Not built with the tests: the trail is checked in.
 *
 *	cc -o mkgateops mkgateops.c -lbsm && ./mkgateops > input/gate_ops_trail
 */

#include <sys/types.h>
#include <sys/kenv.h>
#include <sys/queue.h>

#include <netinet/in.h>

#include <bsm/audit_internal.h>
#include <bsm/audit_kevents.h>
#include <bsm/libbsm.h>

#include <err.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

#ifndef AUE_RCTL_ADD_RULE
#define	AUE_RCTL_ADD_RULE	44000
#define	AUE_RCTL_REMOVE_RULE	44001
#endif

#define	NTOK	8

static const struct timeval when = { 1764000000, 123000 };

/* Write a record: a 32-bit header, the tokens, a trailer. */
static void
record(u_short event, token_t **toks, int n)
{
	static u_char body[MAX_AUDIT_RECORD_SIZE];
	u_char buf[MAX_AUDIT_HEADER_SIZE + AUDIT_TRAILER_SIZE];
	token_t *hdr, *trl;
	size_t len, used, total;
	int i;

	used = 0;
	for (i = 0; i < n; i++) {
		len = sizeof(body) - used;
		if (toks[i] == NULL || au_close_token(toks[i], body + used,
		    &len) != 0)
			errx(1, "token %d", i);
		used += len;
	}
	total = used + AUDIT_TRAILER_SIZE + AUDIT_HEADER_SIZE;
	hdr = au_to_header32_tm(total, event, 0, when);
	trl = au_to_trailer(total);
	len = sizeof(buf);
	if (hdr == NULL || au_close_token(hdr, buf, &len) != 0)
		errx(1, "header");
	fwrite(buf, len, 1, stdout);
	fwrite(body, used, 1, stdout);
	len = sizeof(buf);
	if (trl == NULL || au_close_token(trl, buf, &len) != 0)
		errx(1, "trailer");
	fwrite(buf, len, 1, stdout);
}

static token_t *
subject(void)
{
	au_tid_t tid = { 0x1234, 0x0a000001 };

	return (au_to_subject32(1001, 0, 0, 1004, 1005, 4301, 91, &tid));
}

int
main(void)
{
	token_t *t[NTOK];
	int n;

	n = 0;
	t[n++] = au_to_text("system gate settime owner 42 "
	    "time 1764000000.000000000");
	t[n++] = subject();
	t[n++] = au_to_return32(0, 0);
	record(AUE_SETTIMEOFDAY, t, n);

	n = 0;
	t[n++] = au_to_arg32(1, "what", KENV_UNSET);
	t[n++] = au_to_text("gp5.audit.absent");
	t[n++] = subject();
	t[n++] = au_to_return32(au_errno_to_bsm(ENOENT), -1);
	record(AUE_KENV, t, n);

	n = 0;
	t[n++] = au_to_text("mac_abac");
	t[n++] = au_to_arg32(2, "call", 1);
	t[n++] = subject();
	t[n++] = au_to_return32(0, 0);
	record(AUE_MAC_SYSCALL, t, n);

	n = 0;
	t[n++] = au_to_text("process:4301:openfiles:log=100000");
	t[n++] = subject();
	t[n++] = au_to_return32(0, 0);
	record(AUE_RCTL_ADD_RULE, t, n);

	n = 0;
	t[n++] = au_to_text("process:4301:openfiles:log=100000");
	t[n++] = subject();
	t[n++] = au_to_return32(au_errno_to_bsm(ESRCH), -1);
	record(AUE_RCTL_REMOVE_RULE, t, n);
	return (0);
}
