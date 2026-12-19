/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * The PID 1 fixture of service_reachability_test:prebind_lookup_answered
 * (channel-ipc-promotion.md, slice S4b, 5.6.3): a lookup made before the
 * boot's SwitchBoard binds the system route is answered once it has bound
 * it.
 *
 * Booted as PID 1 in a plane-on guest of its own (vm-provider.sh
 * INIT_PATH=<this program>), before anything else runs, it creates an
 * issuer, which arms the system route for the boot exactly as Capsule's
 * does, and forks a child.  The child takes its own line (cap_process(2)
 * GET: connected to the armed, still unbound route) and sends one lookup on
 * it as an asynchronous request (CHAN_ASYNC_CALL), so the request is queued
 * before PID 1 goes on; then it tells PID 1, and waits for the answer.  PID
 * 1 closes its issuer and execs /sbin/capsule with its own arguments, and
 * the boot goes on as usual: Capsule starts SwitchBoard, which binds the
 * route, takes the line over and answers the lookup.  The name is one no
 * unit provides, so SwitchBoard's answer is ENOENT, an answer that only
 * SwitchBoard gives on a line (the kernel's "no route" is ENOENT of GET,
 * recorded separately).
 *
 * Every step records its result in the kernel environment (kenv(2), the
 * only store that needs no writable file system this early) under
 * sb_prebind.<step>: get, send, answer (the reply's status) or wait (the
 * receive's errno).  A child that dies before it reports closes the pipe,
 * which ends PID 1's wait; nothing polls or times out.  The test case reads
 * the records after the boot; a lookup that was never answered leaves no
 * answer record, and the case fails.
 */

#include <sys/param.h>
#include <sys/cap_authority.h>
#include <sys/cap_process.h>
#include <sys/channel.h>
#include <sys/kenv.h>

#include <errno.h>
#include <kenv.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "switchboard_svc_proto.h"

#define	PB_KENV_PREFIX	"sb_prebind."
#define	PB_NAME		"org.test.prebind.none"

static void
record(const char *step, int value)
{
	char name[KENV_MNAMELEN], val[16];

	snprintf(name, sizeof(name), PB_KENV_PREFIX "%s", step);
	snprintf(val, sizeof(val), "%d", value);
	(void)kenv(KENV_SET, name, val, strlen(val) + 1);
}

/* The child: its line, one queued lookup, PID 1 told, then the answer. */
static void __dead2
child(int report)
{
	struct svc_lookup_req req;
	struct svc_reply reply;
	struct chan_msg m;
	uint64_t token;
	int fd;

	fd = cap_process(MAC_CAP_PROCESS_GET, -1, 0, NULL);
	record("get", fd == -1 ? errno : 0);
	if (fd == -1)
		_exit(1);
	memset(&req, 0, sizeof(req));
	req.op = SVC_OP_LOOKUP;
	strlcpy(req.name, PB_NAME, sizeof(req.name));
	memset(&m, 0, sizeof(m));
	m.cm_data = &req;
	m.cm_len = sizeof(req);
	if (chan_send(fd, &m, CHAN_ASYNC_CALL | CHAN_WAIT, NULL) == -1) {
		record("send", errno);
		_exit(1);
	}
	token = m.cm_token;
	record("send", 0);
	/* Queued before the bind: PID 1 may go on. */
	(void)write(report, "q", 1);
	(void)close(report);
	for (;;) {
		memset(&m, 0, sizeof(m));
		memset(&reply, 0, sizeof(reply));
		m.cm_data = &reply;
		m.cm_len = sizeof(reply);
		if (chan_recv(fd, &m, CHAN_WAIT, NULL) == -1) {
			if (errno == EINTR)
				continue;
			record("wait", errno);
			_exit(1);
		}
		if ((m.cm_flags & CHAN_RF_REPLY) != 0 && m.cm_token == token)
			break;
	}
	record("answer", m.cm_len == sizeof(reply) ? reply.status : -1);
	_exit(0);
}

int
main(int argc __unused, char *argv[])
{
	static char capsule[] = "/sbin/capsule";
	char byte;
	int issuer, p[2];
	pid_t pid;

	if (getpid() != 1) {
		fprintf(stderr, "prebind_init: runs only as PID 1\n");
		return (2);
	}
	/* A child that exits early must not take PID 1 with it. */
	(void)signal(SIGPIPE, SIG_IGN);
	(void)kenv(KENV_SET, PB_KENV_PREFIX "started",
	    __DECONST(char *, "1"), 2);
	/* Arms the system route for the boot, as Capsule's issuer does. */
	issuer = auth_issuer(0);
	record("issuer", issuer == -1 ? errno : 0);
	if (issuer != -1 && pipe(p) == 0) {
		pid = fork();
		if (pid == 0) {
			(void)close(p[0]);
			(void)close(issuer);
			child(p[1]);
		}
		(void)close(p[1]);
		if (pid != -1)
			record("queued", read(p[0], &byte, 1) == 1 ? 0 : EPIPE);
		(void)close(p[0]);
	}
	if (issuer != -1)
		(void)close(issuer);
	(void)signal(SIGPIPE, SIG_DFL);
	argv[0] = capsule;
	execv(capsule, argv);
	/* Nothing to hand PID 1 to: the boot stops here, visibly. */
	return (1);
}
