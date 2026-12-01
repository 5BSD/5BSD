/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * R1 pin (kernel-identity-and-coalitions.md 3.2): an OES message carries,
 * in the area appended after em_event_data (em_process_tokens,
 * em_target_tokens), the audit tokens of a process record's responsible
 * process and of its parent, and ep_responsible_pid is the responsible
 * process's pid, as kinfo_proc's ki_rpid.  Before R1 the message had no
 * tokens (OES_PROCESS_AUDIT_TOKENS undefined) and ep_responsible_pid was
 * the responsible coalition's leader.
 */

#include <sys/param.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "test_common.h"
#include "responsibility_pins.h"

#ifdef OES_PROCESS_AUDIT_TOKENS
static void
kinfo_get(pid_t pid, struct kinfo_proc *kp)
{
	size_t len;
	int mib[4];

	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_PID;
	mib[3] = pid;
	len = sizeof(*kp);
	ATF_REQUIRE_EQ_MSG(0, sysctl(mib, nitems(mib), kp, &len, NULL, 0),
	    "kern.proc.pid.%d: %s", (int)pid, strerror(errno));
	ATF_REQUIRE_EQ(sizeof(*kp), len);
}
#endif

ATF_TC(responsible_token_in_exec_event);
ATF_TC_HEAD(responsible_token_in_exec_event, tc)
{
	atf_tc_set_md_var(tc, "descr", "An exec event's target carries its "
	    "responsible process's and its parent's audit tokens, and the "
	    "responsible process's pid");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(responsible_token_in_exec_event, tc)
{
#ifndef OES_PROCESS_AUDIT_TOKENS
	atf_tc_fail("the OES message carries no audit tokens "
	    "(OES_PROCESS_AUDIT_TOKENS: kernel-identity R1)");
#else
	oes_event_type_t events[] = { OES_EVENT_NOTIFY_EXEC };
	oes_message_t *msg;
	const oes_process_t *ep;
	const oes_process_tokens_t *tk;
	struct kinfo_proc kp;
	audit_token_t me;
	int fd, gate[2], status;
	pid_t pid;
	char c;

	msg = malloc(OES_MSG_MAX_SIZE);
	ATF_REQUIRE(msg != NULL);
	ATF_REQUIRE_EQ(0, pin_audit_token_get(-1, 0, 0, &me));
	fd = test_open_oes();
	ATF_REQUIRE_MSG(fd >= 0, "open /dev/oes: %s", strerror(errno));
	ATF_REQUIRE(test_set_descendants_scope(fd) == 0);
	ATF_REQUIRE(test_set_mode(fd, OES_MODE_NOTIFY) == 0);
	ATF_REQUIRE(test_subscribe(fd, events, nitems(events),
	    OES_SUB_REPLACE) == 0);

	ATF_REQUIRE(pipe(gate) == 0);
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		(void)close(gate[1]);
		if (read(gate[0], &c, 1) != 1)
			_exit(2);
		execl("/usr/bin/true", "true", (char *)NULL);
		_exit(2);
	}
	(void)close(gate[0]);
	kinfo_get(pid, &kp);
	ATF_REQUIRE(KP_R_UNIQUEID(&kp) != 0);
	ATF_REQUIRE_EQ(1, write(gate[1], "x", 1));
	ATF_REQUIRE_EQ_MSG(0, test_wait_event_pid_full(fd, pid,
	    OES_EVENT_NOTIFY_EXEC, OES_TEST_DEADLINE_MS, msg),
	    "no exec event of %d", (int)pid);
	ATF_REQUIRE(oes_message_has_tokens(msg));
	ep = &msg->em_event_data.exec.target;
	tk = &msg->em_target_tokens;
	ATF_CHECK_EQ(pid, ep->ep_pid);
	ATF_CHECK_EQ(kp.ki_rpid, ep->ep_responsible_pid);
	ATF_CHECK_EQ(kp.ki_rpid, audit_token_to_pid(tk->et_responsible));
	ATF_CHECK_EQ(KP_R_UNIQUEID(&kp),
	    audit_token_to_uniqueid(tk->et_responsible));
	ATF_CHECK_EQ(KP_R_EXECGEN(&kp),
	    audit_token_to_execgen(tk->et_responsible));
	/* The exec'ing process is em_process too, with the same tokens. */
	ATF_CHECK_EQ(audit_token_to_uniqueid(tk->et_responsible),
	    audit_token_to_uniqueid(msg->em_process_tokens.et_responsible));
	/*
	 * The parent (this process) is known (ep_ppid): its token must be
	 * there unless the record says its lock was busy
	 * (OES_PROC_META_PARENT_TOKEN_UNAVAILABLE), when it is zero.  A
	 * kernel that never fills it fails here.
	 */
	ATF_REQUIRE_EQ(getpid(), ep->ep_ppid);
	if ((ep->ep_meta_flags & OES_PROC_META_PARENT_TOKEN_UNAVAILABLE) !=
	    0) {
		ATF_CHECK_EQ(0, audit_token_to_uniqueid(tk->et_parent));
	} else {
		ATF_CHECK_EQ(getpid(), audit_token_to_pid(tk->et_parent));
		ATF_CHECK_EQ(audit_token_to_uniqueid(me),
		    audit_token_to_uniqueid(tk->et_parent));
		ATF_CHECK_EQ(audit_token_to_execgen(me),
		    audit_token_to_execgen(tk->et_parent));
	}
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	(void)close(fd);
	free(msg);
#endif
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, responsible_token_in_exec_event);
	return (atf_no_error());
}
