/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * The launch token (dq-supervision-follows-responsibility.md G-1, pin SB-10):
 * svc_launch_token_image() and svc_launch_token_supervised() of
 * unit_token.c, linked alone, with tokens built from the private layout
 * (<bsm/audit_token_internal.h>) and the dq(4) status read stubbed.
 */

#include <sys/types.h>
#include <sys/procctl.h>

#include <bsm/audit.h>
#include <bsm/audit_token_internal.h>
#include <atf-c.h>
#include <errno.h>
#include <string.h>

#include "switchboard.h"

#define	U	((uint64_t)1000)	/* the launched process's uniqueid */
#define	V	((uint64_t)2000)	/* another process */
#define	PID	4242
#define	JID	0
#define	FORKGEN	((uint64_t)70)		/* its execgen before the exec */
#define	E1	((uint64_t)71)		/* the launch image */
#define	E2	((uint64_t)72)		/* a later image */

/* The status stub: what svc_dq_status_read() reports, and how often. */
static uint32_t stub_flags;
static uint64_t stub_qgid;
static unsigned stub_reads;
static unsigned stub_latches;
static int stub_latch_error;

int
svc_dq_status_read(pid_t pid, uint32_t *flagsp, uint64_t *qgidp)
{

	ATF_REQUIRE_EQ(PID, pid);
	stub_reads++;
	*flagsp = stub_flags;
	*qgidp = stub_qgid;
	return (0);
}

int
svc_launch_token_latch(struct svc_runtime *svc, uint64_t qgid)
{

	(void)svc;
	ATF_REQUIRE_EQ(stub_qgid, qgid);
	stub_latches++;
	return (stub_latch_error);
}

bool
bundle_registry_is_system(unsigned idx)
{

	(void)idx;
	return (false);
}

static audit_token_t
token(uint64_t uniqueid, uint64_t execgen, pid_t pid, int jid)
{
	audit_token_t t;

	memset(&t, 0, sizeof(t));
	t.__at_w[AUDIT_TOKEN_W_UNIQUEID] = uniqueid;
	t.__at_w[AUDIT_TOKEN_W_EXECGEN] = execgen;
	t.__at_w[AUDIT_TOKEN_W_IMAGEID] = execgen + 500;
	t.__at_w[AUDIT_TOKEN_W_PID_JID] = AUDIT_TOKEN_PAIR(pid, jid);
	return (t);
}

static struct svc_runtime svc;

/* A launch recorded as svc_launch_token_record() records it. */
static void
launch(uint64_t uniqueid)
{

	memset(&svc, 0, sizeof(svc));
	svc.pid = PID;
	svc.launch_uniqueid = uniqueid;
	svc.launch_execgen_fork = FORKGEN;
	svc.launch_jid = JID;
	stub_flags = 0;
	stub_qgid = 0;
	stub_reads = stub_latches = 0;
	stub_latch_error = 0;
}

static int
image(uint64_t uniqueid, uint64_t execgen, pid_t pid, int jid)
{
	audit_token_t t = token(uniqueid, execgen, pid, jid);

	return (svc_launch_token_image(&svc, &t));
}

ATF_TC_WITHOUT_HEAD(image_check);
ATF_TC_BODY(image_check, tc)
{

	launch(U);
	/* (a) the pre-exec execgen: refused, nothing latched. */
	ATF_CHECK_EQ(EACCES, image(U, FORKGEN, PID, JID));
	ATF_CHECK_EQ(0, svc.launch_execgen);
	/* (b) the launch image: admitted, latched. */
	ATF_CHECK_EQ(0, image(U, E1, PID, JID));
	ATF_CHECK_EQ(E1, svc.launch_execgen);
	/* (c) a later image of the same process. */
	ATF_CHECK_EQ(EACCES, image(U, E2, PID, JID));
	/* (d) another process that has the pid. */
	ATF_CHECK_EQ(EACCES, image(V, E1, PID, JID));
	/* (e) the pid is never compared. */
	ATF_CHECK_EQ(0, image(U, E1, PID + 1, JID));
	/* (h) execgen 0. */
	ATF_CHECK_EQ(EACCES, image(U, 0, PID, JID));
	/* (l) another jail. */
	ATF_CHECK_EQ(EACCES, image(U, E1, PID, JID + 7));
	/* None of the refusals moved the latch. */
	ATF_CHECK_EQ(E1, svc.launch_execgen);
}

ATF_TC_WITHOUT_HEAD(no_launch_and_relaunch);
ATF_TC_BODY(no_launch_and_relaunch, tc)
{

	/* (f) no launch recorded. */
	launch(0);
	ATF_CHECK_EQ(EACCES, image(U, E1, PID, JID));
	/* (g) after a relaunch U', the old process's launch image. */
	launch(U);
	ATF_CHECK_EQ(0, image(U, E1, PID, JID));
	launch(V);
	ATF_CHECK_EQ(EACCES, image(U, E1, PID, JID));
	/* The clear forgets everything. */
	launch(U);
	ATF_CHECK_EQ(0, image(U, E1, PID, JID));
	svc_launch_token_clear(&svc);
	ATF_CHECK_EQ(EACCES, image(U, E1, PID, JID));
	ATF_CHECK_EQ(0, svc.launch_uniqueid);
	ATF_CHECK(!svc.launch_supervised);
}

ATF_TC_WITHOUT_HEAD(stamped_first_message_latches);
ATF_TC_BODY(stamped_first_message_latches, tc)
{

	/*
	 * (i)-(k): the image check runs on the stamped path too, so a first
	 * stamped message latches the image as a token-path one would.
	 */
	launch(U);
	ATF_CHECK_EQ(0, image(U, E1, PID, JID));	/* (i) */
	ATF_CHECK_EQ(E1, svc.launch_execgen);
	ATF_CHECK_EQ(EACCES, image(U, E2, PID, JID));	/* (j) */
	ATF_CHECK_EQ(EACCES, image(V, E1, PID, JID));	/* (k) */
}

ATF_TC_WITHOUT_HEAD(supervision_check);
ATF_TC_BODY(supervision_check, tc)
{

	launch(U);
	ATF_REQUIRE_EQ(0, image(U, E1, PID, JID));
	/* (m) neither ATTACHED nor FOLLOW: refused, nothing latched. */
	stub_flags = 0;
	ATF_CHECK_EQ(EACCES, svc_launch_token_supervised(&svc));
	ATF_CHECK(!svc.launch_supervised);
	ATF_CHECK_EQ(0, stub_latches);
	ATF_CHECK_EQ(1, stub_reads);
	/* (n) ATTACHED: admitted, latched; later messages read nothing. */
	stub_reads = 0;
	stub_flags = PROC_DQ_ATTACHED;
	stub_qgid = 9;
	ATF_CHECK_EQ(0, svc_launch_token_supervised(&svc));
	ATF_CHECK(svc.launch_supervised);
	ATF_CHECK_EQ(0, svc_launch_token_supervised(&svc));
	ATF_CHECK_EQ(0, svc_launch_token_supervised(&svc));
	ATF_CHECK_EQ(1, stub_reads);
	ATF_CHECK_EQ(1, stub_latches);
	/* FOLLOW counts as supervised too. */
	launch(U);
	stub_flags = PROC_DQ_FOLLOW;
	stub_qgid = 11;
	ATF_CHECK_EQ(0, svc_launch_token_supervised(&svc));
	ATF_CHECK(svc.launch_supervised);
	/* A unit with no process is never supervised. */
	launch(U);
	svc.pid = 0;
	stub_flags = PROC_DQ_ATTACHED;
	ATF_CHECK_EQ(EACCES, svc_launch_token_supervised(&svc));
	ATF_CHECK_EQ(0, stub_reads);
}

/*
 * A latch refusal (H-2, a role-carrying helper) is final for the launch:
 * later messages are refused with no status read and no second latch
 * (FSB review 1 L1); the token clear forgets it.
 */
ATF_TC_WITHOUT_HEAD(refusal_runs_once);
ATF_TC_BODY(refusal_runs_once, tc)
{

	launch(U);
	stub_flags = PROC_DQ_ATTACHED;
	stub_qgid = 5;
	stub_latch_error = EPERM;
	ATF_CHECK_EQ(EPERM, svc_launch_token_supervised(&svc));
	ATF_CHECK(svc.launch_refused);
	ATF_CHECK(!svc.launch_supervised);
	ATF_CHECK_EQ(EACCES, svc_launch_token_supervised(&svc));
	ATF_CHECK_EQ(EACCES, svc_launch_token_supervised(&svc));
	ATF_CHECK_EQ(1, stub_reads);
	ATF_CHECK_EQ(1, stub_latches);
	svc_launch_token_clear(&svc);
	ATF_CHECK(!svc.launch_refused);
}

ATF_TC_WITHOUT_HEAD(client_identity);
ATF_TC_BODY(client_identity, tc)
{
	audit_token_t t;
	uint64_t u, e;
	int32_t prison;

	launch(U);
	t = token(U, E1, PID, JID);
	ATF_CHECK(svc_launch_client_identity(&svc, &t, E1 + 500, &u, &e, &prison));
	ATF_CHECK_EQ(U, u);
	ATF_CHECK_EQ(E1, e);
	ATF_CHECK_EQ(JID, prison);
	ATF_CHECK_EQ(E1, svc.launch_execgen);
	/* A fork shares imageid; uniqueid and execgen still differ. */
	t = token(V, E2, PID + 1, JID);
	t.__at_w[AUDIT_TOKEN_W_IMAGEID] = E1 + 500;
	ATF_CHECK(!svc_launch_client_identity(&svc, &t, E1 + 500, &u, &e, &prison));
	ATF_CHECK_EQ(V, u);
	ATF_CHECK_EQ(E2, e);
	ATF_CHECK_EQ(E1, svc.launch_execgen);
	t = token(U, E2, PID, JID);
	ATF_CHECK(!svc_launch_client_identity(&svc, &t, E2 + 500, &u, &e, &prison));
	t = token(U, E1, PID, JID + 1);
	ATF_CHECK(!svc_launch_client_identity(&svc, &t, E1 + 500, &u, &e, &prison));
	ATF_CHECK_EQ(JID + 1, prison);
	t = token(U, E1, PID, JID);
	ATF_CHECK(!svc_launch_client_identity(NULL, &t, E1 + 500, &u, &e, &prison));
	ATF_CHECK_EQ(U, u);
	ATF_CHECK(!svc_launch_client_identity(&svc, NULL, E1 + 500, &u, &e, &prison));
	ATF_CHECK_EQ(0, u);
	ATF_CHECK_EQ(0, e);
	ATF_CHECK(!svc_launch_client_identity(&svc, &t, E1 + 501, &u, &e, &prison));
	ATF_CHECK_EQ(0, u);
	ATF_CHECK_EQ(0, e);
	launch(U);
	t = token(U, FORKGEN, PID, JID);
	ATF_CHECK(!svc_launch_client_identity(&svc, &t, FORKGEN + 500, &u, &e, &prison));
	ATF_CHECK_EQ(0, svc.launch_execgen);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, image_check);
	ATF_TP_ADD_TC(tp, no_launch_and_relaunch);
	ATF_TP_ADD_TC(tp, stamped_first_message_latches);
	ATF_TP_ADD_TC(tp, supervision_check);
	ATF_TP_ADD_TC(tp, refusal_runs_once);
	ATF_TP_ADD_TC(tp, client_identity);
	return (atf_no_error());
}
