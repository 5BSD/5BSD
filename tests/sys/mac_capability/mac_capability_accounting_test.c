/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Tests for the mac_capability accounting service (resource ledger and enforcement).
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/procctl.h>
#include <sys/procdesc.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/wait.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <atf-c.h>

#include "mac_capability_ioctl.h"
#include "mac_capability_test_helpers.h"
#include "mac_capability_accounting_proto.h"

/* RACCT constants — may not be in userspace headers */
#ifndef RACCT_CPU
#define	RACCT_CPU	0
#endif
#ifndef RACCT_MEMLOCK
#define	RACCT_MEMLOCK	5
#endif
#ifndef RACCT_NOFILE
#define	RACCT_NOFILE	7
#endif
#ifndef RACCT_NPROC
#define	RACCT_NPROC	6
#endif
#ifndef RACCT_NPTS
#define	RACCT_NPTS	9
#endif
#ifndef RACCT_SWAP
#define	RACCT_SWAP	10
#endif
#ifndef RACCT_NTHR
#define	RACCT_NTHR	11
#endif
#ifndef RACCT_MSGQQUEUED
#define	RACCT_MSGQQUEUED	12
#endif
#ifndef RACCT_MSGQSIZE
#define	RACCT_MSGQSIZE	13
#endif
#ifndef RACCT_NMSGQ
#define	RACCT_NMSGQ	14
#endif
#ifndef RACCT_NSEM
#define	RACCT_NSEM	15
#endif
#ifndef RACCT_NSHM
#define	RACCT_NSHM	17
#endif
#ifndef RACCT_SHMSIZE
#define	RACCT_SHMSIZE	18
#endif
#ifndef RACCT_NSEMOP
#define	RACCT_NSEMOP	16
#endif
#ifndef RACCT_WALLCLOCK
#define	RACCT_WALLCLOCK	19
#endif
#ifndef RACCT_MAX
#define	RACCT_MAX	24
#endif

static int
acct_call_raw(int fd, const void *req, size_t reqlen,
    const int *req_fds, int nfds,
    void *reply, size_t replylen)
{
	struct mac_capability_call_args ca;

	memset(&ca, 0, sizeof(ca));
	ca.req = req;
	ca.req_len = reqlen;
	ca.req_fds = req_fds;
	ca.req_nfds = nfds;
	ca.reply = reply;
	ca.reply_len = replylen;
	return (ioctl(fd, MAC_CAPABILITY_CALL, &ca));
}

/*
 * Connect to the accounting service.  The service is compiled in, so a
 * failed connect is a failure.  It reports racct(9)/rctl results: without
 * racct (or rctl) every operation answers ERR, which is named as a skip here
 * instead of being inferred from a service error.
 */
static int
acct_connect(void)
{
	int fd;

	require_racct(true);
	fd = mac_capability_connect("accounting");
	ATF_REQUIRE_MSG(fd >= 0, "connect accounting: %s", strerror(errno));
	return (fd);
}

static bool
acct_rules_has(const struct acct_rules_reply *reply, uint32_t resource,
    uint32_t action, uint32_t signal, uint64_t limit)
{
	u_int i;

	for (i = 0; i < reply->nrules && i < ACCT_MAX_RULES; i++) {
		if (reply->rules[i].resource != resource)
			continue;
		if (reply->rules[i].action != action)
			continue;
		if (reply->rules[i].signal != signal)
			continue;
		if (reply->rules[i].limit != limit)
			continue;
		return (true);
	}

	return (false);
}

/* ----------------------------------------------------------------
 * Self-targeting tests
 * ---------------------------------------------------------------- */

ATF_TC(acct_charge_self);
ATF_TC_HEAD(acct_charge_self, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_CHARGE on self succeeds");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_charge_self, tc)
{
	struct acct_charge_request req;
	struct acct_reply reply;
	int fd;

	int64_t before;

	fd = acct_connect();
	before = racct_usage(getpid(), "memorylocked");

	memset(&req, 0, sizeof(req));
	req.op = ACCT_OP_CHARGE;
	req.resource = RACCT_MEMLOCK;
	req.amount = 4096;
	ATF_REQUIRE(acct_call_raw(fd, &req, sizeof(req), NULL, 0,
	    &reply, sizeof(reply)) == 0);
	ATF_CHECK_EQ(reply.status, ACCT_STATUS_OK);
	ATF_CHECK_EQ(racct_usage(getpid(), "memorylocked"), before + 4096);

	close(fd);
}

ATF_TC(acct_release_self);
ATF_TC_HEAD(acct_release_self, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_RELEASE on self succeeds");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_release_self, tc)
{
	struct acct_charge_request creq, rreq;
	struct acct_reply reply;
	int fd;

	int64_t before;

	fd = acct_connect();
	before = racct_usage(getpid(), "memorylocked");

	/* Charge first */
	memset(&creq, 0, sizeof(creq));
	creq.op = ACCT_OP_CHARGE;
	creq.resource = RACCT_MEMLOCK;
	creq.amount = 4096;
	ATF_REQUIRE(acct_call_raw(fd, &creq, sizeof(creq), NULL, 0,
	    &reply, sizeof(reply)) == 0);
	ATF_REQUIRE_EQ(reply.status, ACCT_STATUS_OK);
	ATF_REQUIRE_EQ(racct_usage(getpid(), "memorylocked"), before + 4096);

	/* Release */
	memset(&rreq, 0, sizeof(rreq));
	rreq.op = ACCT_OP_RELEASE;
	rreq.resource = RACCT_MEMLOCK;
	rreq.amount = 4096;
	ATF_REQUIRE(acct_call_raw(fd, &rreq, sizeof(rreq), NULL, 0,
	    &reply, sizeof(reply)) == 0);
	ATF_CHECK_EQ(reply.status, ACCT_STATUS_OK);
	ATF_CHECK_EQ(racct_usage(getpid(), "memorylocked"), before);

	close(fd);
}

ATF_TC(acct_set_self);
ATF_TC_HEAD(acct_set_self, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_SET on self succeeds");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_set_self, tc)
{
	struct acct_charge_request req;
	struct acct_reply reply;
	int fd;

	fd = acct_connect();

	memset(&req, 0, sizeof(req));
	req.op = ACCT_OP_SET;
	req.resource = RACCT_MEMLOCK;
	req.amount = 8192;
	ATF_REQUIRE(acct_call_raw(fd, &req, sizeof(req), NULL, 0,
	    &reply, sizeof(reply)) == 0);
	ATF_CHECK_EQ(reply.status, ACCT_STATUS_OK);
	ATF_CHECK_EQ(racct_usage(getpid(), "memorylocked"), 8192);

	close(fd);
}

ATF_TC(acct_rule_lifecycle_self);
ATF_TC_HEAD(acct_rule_lifecycle_self, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_ADD_RULE and REMOVE_RULE change GET_RULES output");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_rule_lifecycle_self, tc)
{
	struct acct_rule_request rreq;
	struct acct_get_rules_request greq;
	struct acct_reply reply;
	struct acct_rules_reply rules;
	int fd;

	fd = acct_connect();

	memset(&rreq, 0, sizeof(rreq));
	rreq.op = ACCT_OP_ADD_RULE;
	rreq.resource = RACCT_NOFILE;
	rreq.action = ACCT_RULE_LOG;
	rreq.limit = 123456;
	ATF_REQUIRE(acct_call_raw(fd, &rreq, sizeof(rreq), NULL, 0,
	    &reply, sizeof(reply)) == 0);
	ATF_CHECK_EQ(reply.status, ACCT_STATUS_OK);

	memset(&greq, 0, sizeof(greq));
	greq.op = ACCT_OP_GET_RULES;
	ATF_REQUIRE(acct_call_raw(fd, &greq, sizeof(greq), NULL, 0,
	    &rules, sizeof(rules)) == 0);
	ATF_REQUIRE_EQ(rules.status, ACCT_STATUS_OK);
	ATF_CHECK(acct_rules_has(&rules, RACCT_NOFILE, ACCT_RULE_LOG, 0,
	    123456));

	rreq.op = ACCT_OP_REMOVE_RULE;
	ATF_REQUIRE(acct_call_raw(fd, &rreq, sizeof(rreq), NULL, 0,
	    &reply, sizeof(reply)) == 0);
	ATF_CHECK_EQ(reply.status, ACCT_STATUS_OK);

	ATF_REQUIRE(acct_call_raw(fd, &greq, sizeof(greq), NULL, 0,
	    &rules, sizeof(rules)) == 0);
	ATF_REQUIRE_EQ(rules.status, ACCT_STATUS_OK);
	ATF_CHECK(!acct_rules_has(&rules, RACCT_NOFILE, ACCT_RULE_LOG, 0,
	    123456));

	close(fd);
}

ATF_TC(acct_rule_invalid_signal);
ATF_TC_HEAD(acct_rule_invalid_signal, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_ADD_RULE rejects invalid signal actions");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_rule_invalid_signal, tc)
{
	struct acct_rule_request req;
	struct acct_reply reply;
	int fd;

	fd = acct_connect();

	memset(&req, 0, sizeof(req));
	req.op = ACCT_OP_ADD_RULE;
	req.resource = RACCT_NOFILE;
	req.action = ACCT_RULE_SIGNAL;
	req.signal = 0;
	req.limit = 1;
	ATF_REQUIRE(acct_call_raw(fd, &req, sizeof(req), NULL, 0,
	    &reply, sizeof(reply)) == 0);
	ATF_CHECK_EQ(reply.status, ACCT_STATUS_ERR);

	close(fd);
}

/* ----------------------------------------------------------------
 * Procdesc-targeting tests
 * ---------------------------------------------------------------- */

ATF_TC(acct_charge_child);
ATF_TC_HEAD(acct_charge_child, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_CHARGE on child via procdesc succeeds");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_charge_child, tc)
{
	struct acct_charge_request req;
	struct acct_reply reply;
	int64_t before;
	int fd, pd, status;
	pid_t pid;

	fd = acct_connect();

	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(fd);
		for (;;)
			pause();
	}

	memset(&req, 0, sizeof(req));
	req.op = ACCT_OP_CHARGE;
	req.resource = RACCT_MEMLOCK;
	req.amount = 4096;
	before = racct_usage(pid, "memorylocked");
	ATF_REQUIRE(acct_call_raw(fd, &req, sizeof(req), &pd, 1,
	    &reply, sizeof(reply)) == 0);
	ATF_CHECK_EQ(reply.status, ACCT_STATUS_OK);
	ATF_CHECK_EQ(racct_usage(pid, "memorylocked"), before + 4096);

	ATF_REQUIRE_EQ(pdkill(pd, SIGKILL), 0);
	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
	close(pd);
	close(fd);
}

ATF_TC(acct_dead_child);
ATF_TC_HEAD(acct_dead_child, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_CHARGE on dead child returns DEAD");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_dead_child, tc)
{
	struct acct_charge_request req;
	struct acct_reply reply;
	int fd, pd, status;
	pid_t pid;

	fd = acct_connect();

	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0)
		_exit(0);

	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);

	memset(&req, 0, sizeof(req));
	req.op = ACCT_OP_CHARGE;
	req.resource = RACCT_MEMLOCK;
	req.amount = 4096;
	ATF_REQUIRE(acct_call_raw(fd, &req, sizeof(req), &pd, 1,
	    &reply, sizeof(reply)) == 0);
	ATF_CHECK_EQ(reply.status, ACCT_STATUS_DEAD);

	close(pd);
	close(fd);
}

ATF_TC(acct_release_child);
ATF_TC_HEAD(acct_release_child, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_RELEASE on child via procdesc succeeds");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_release_child, tc)
{
	struct acct_charge_request req;
	struct acct_reply reply;
	int64_t before;
	int fd, pd, status;
	pid_t pid;

	fd = acct_connect();

	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(fd);
		for (;;)
			pause();
	}

	/* Charge then release */
	memset(&req, 0, sizeof(req));
	req.op = ACCT_OP_CHARGE;
	req.resource = RACCT_MEMLOCK;
	req.amount = 4096;
	before = racct_usage(pid, "memorylocked");
	ATF_REQUIRE(acct_call_raw(fd, &req, sizeof(req), &pd, 1,
	    &reply, sizeof(reply)) == 0);
	ATF_REQUIRE_EQ(reply.status, ACCT_STATUS_OK);
	ATF_REQUIRE_EQ(racct_usage(pid, "memorylocked"), before + 4096);

	req.op = ACCT_OP_RELEASE;
	ATF_REQUIRE(acct_call_raw(fd, &req, sizeof(req), &pd, 1,
	    &reply, sizeof(reply)) == 0);
	ATF_CHECK_EQ(reply.status, ACCT_STATUS_OK);
	ATF_CHECK_EQ(racct_usage(pid, "memorylocked"), before);

	ATF_REQUIRE_EQ(pdkill(pd, SIGKILL), 0);
	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
	close(pd);
	close(fd);
}

ATF_TC(acct_set_child);
ATF_TC_HEAD(acct_set_child, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_SET on child via procdesc succeeds");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_set_child, tc)
{
	struct acct_charge_request req;
	struct acct_reply reply;
	int fd, pd, status;
	pid_t pid;

	fd = acct_connect();

	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(fd);
		for (;;)
			pause();
	}

	memset(&req, 0, sizeof(req));
	req.op = ACCT_OP_SET;
	req.resource = RACCT_MEMLOCK;
	req.amount = 8192;
	ATF_REQUIRE(acct_call_raw(fd, &req, sizeof(req), &pd, 1,
	    &reply, sizeof(reply)) == 0);
	ATF_CHECK_EQ(reply.status, ACCT_STATUS_OK);
	ATF_CHECK_EQ(racct_usage(pid, "memorylocked"), 8192);

	ATF_REQUIRE_EQ(pdkill(pd, SIGKILL), 0);
	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
	close(pd);
	close(fd);
}

ATF_TC(acct_rule_child);
ATF_TC_HEAD(acct_rule_child, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_ADD_RULE and GET_RULES on child via procdesc");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_rule_child, tc)
{
	struct acct_rule_request rreq;
	struct acct_get_rules_request greq;
	struct acct_reply reply;
	struct acct_rules_reply rules;
	int fd, pd, status;
	pid_t pid;

	fd = acct_connect();

	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(fd);
		for (;;)
			pause();
	}

	/* Add rule on child */
	memset(&rreq, 0, sizeof(rreq));
	rreq.op = ACCT_OP_ADD_RULE;
	rreq.resource = RACCT_NOFILE;
	rreq.action = ACCT_RULE_LOG;
	rreq.limit = 999;
	ATF_REQUIRE(acct_call_raw(fd, &rreq, sizeof(rreq), &pd, 1,
	    &reply, sizeof(reply)) == 0);
	ATF_CHECK_EQ(reply.status, ACCT_STATUS_OK);

	/* Query rules on child */
	memset(&greq, 0, sizeof(greq));
	greq.op = ACCT_OP_GET_RULES;
	ATF_REQUIRE(acct_call_raw(fd, &greq, sizeof(greq), &pd, 1,
	    &rules, sizeof(rules)) == 0);
	ATF_CHECK_EQ(rules.status, ACCT_STATUS_OK);

	/* Remove rule */
	rreq.op = ACCT_OP_REMOVE_RULE;
	ATF_REQUIRE(acct_call_raw(fd, &rreq, sizeof(rreq), &pd, 1,
	    &reply, sizeof(reply)) == 0);

	ATF_REQUIRE_EQ(pdkill(pd, SIGKILL), 0);
	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
	close(pd);
	close(fd);
}

/* ----------------------------------------------------------------
 * Error cases
 * ---------------------------------------------------------------- */

ATF_TC(acct_invalid_resource);
ATF_TC_HEAD(acct_invalid_resource, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_CHARGE with invalid resource returns EINVAL");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
}
ATF_TC_BODY(acct_invalid_resource, tc)
{
	struct acct_charge_request req;
	struct acct_reply reply;
	int fd;

	fd = acct_connect();

	memset(&req, 0, sizeof(req));
	req.op = ACCT_OP_CHARGE;
	req.resource = 9999;
	req.amount = 4096;
	ATF_CHECK_ERRNO(EINVAL,
	    acct_call_raw(fd, &req, sizeof(req), NULL, 0,
	    &reply, sizeof(reply)) == -1);

	close(fd);
}

ATF_TC(acct_bad_op);
ATF_TC_HEAD(acct_bad_op, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Unknown operation returns EINVAL");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
}
ATF_TC_BODY(acct_bad_op, tc)
{
	struct acct_charge_request req;
	struct acct_reply reply;
	int fd;

	fd = acct_connect();

	memset(&req, 0, sizeof(req));
	req.op = 99;
	req.resource = 0;
	req.amount = 0;
	ATF_CHECK_ERRNO(EINVAL,
	    acct_call_raw(fd, &req, sizeof(req), NULL, 0,
	    &reply, sizeof(reply)) == -1);

	close(fd);
}

ATF_TC(acct_wrong_fd_type);
ATF_TC_HEAD(acct_wrong_fd_type, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Attaching a non-procdesc fd returns EINVAL");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
}
ATF_TC_BODY(acct_wrong_fd_type, tc)
{
	struct acct_charge_request req;
	struct acct_reply reply;
	int fd, pipefd[2];

	fd = acct_connect();
	ATF_REQUIRE(pipe(pipefd) == 0);

	memset(&req, 0, sizeof(req));
	req.op = ACCT_OP_CHARGE;
	req.resource = RACCT_MEMLOCK;
	req.amount = 4096;
	ATF_CHECK_ERRNO(EINVAL,
	    acct_call_raw(fd, &req, sizeof(req), &pipefd[0], 1,
	    &reply, sizeof(reply)) == -1);

	close(pipefd[0]);
	close(pipefd[1]);
	close(fd);
}

ATF_TC(acct_get_rules_self);
ATF_TC_HEAD(acct_get_rules_self, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_GET_RULES on self returns (possibly empty) rule list");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
}
ATF_TC_BODY(acct_get_rules_self, tc)
{
	struct acct_get_rules_request req;
	struct acct_rules_reply reply;
	int fd;

	fd = acct_connect();

	memset(&req, 0, sizeof(req));
	req.op = ACCT_OP_GET_RULES;
	ATF_REQUIRE(acct_call_raw(fd, &req, sizeof(req), NULL, 0,
	    &reply, sizeof(reply)) == 0);
	ATF_CHECK_EQ(reply.status, ACCT_STATUS_OK);

	close(fd);
}

/* ----------------------------------------------------------------
 * Additional coverage tests
 * ---------------------------------------------------------------- */

ATF_TC(acct_rule_signal);
ATF_TC_HEAD(acct_rule_signal, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_ADD_RULE with ACCT_RULE_SIGNAL stores correct signal");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_rule_signal, tc)
{
	struct acct_rule_request rreq;
	struct acct_get_rules_request greq;
	struct acct_reply reply;
	struct acct_rules_reply rules;
	int fd;

	fd = acct_connect();

	memset(&rreq, 0, sizeof(rreq));
	rreq.op = ACCT_OP_ADD_RULE;
	rreq.resource = RACCT_NOFILE;
	rreq.action = ACCT_RULE_SIGNAL;
	rreq.signal = SIGUSR1;
	rreq.limit = 500;
	ATF_REQUIRE(acct_call_raw(fd, &rreq, sizeof(rreq), NULL, 0,
	    &reply, sizeof(reply)) == 0);
	ATF_CHECK_EQ(reply.status, ACCT_STATUS_OK);

	memset(&greq, 0, sizeof(greq));
	greq.op = ACCT_OP_GET_RULES;
	ATF_REQUIRE(acct_call_raw(fd, &greq, sizeof(greq), NULL, 0,
	    &rules, sizeof(rules)) == 0);
	ATF_REQUIRE_EQ(rules.status, ACCT_STATUS_OK);
	ATF_CHECK(acct_rules_has(&rules, RACCT_NOFILE, ACCT_RULE_SIGNAL,
	    SIGUSR1, 500));

	/* Cleanup */
	rreq.op = ACCT_OP_REMOVE_RULE;
	acct_call_raw(fd, &rreq, sizeof(rreq), NULL, 0,
	    &reply, sizeof(reply));

	close(fd);
}

ATF_TC(acct_rule_throttle);
ATF_TC_HEAD(acct_rule_throttle, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_ADD_RULE with ACCT_RULE_DENY on MEMLOCK succeeds");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_rule_throttle, tc)
{
	struct acct_rule_request rreq;
	struct acct_get_rules_request greq;
	struct acct_reply reply;
	struct acct_rules_reply rules;
	int fd;

	fd = acct_connect();

	memset(&rreq, 0, sizeof(rreq));
	rreq.op = ACCT_OP_ADD_RULE;
	rreq.resource = RACCT_MEMLOCK;
	rreq.action = ACCT_RULE_DENY;
	rreq.limit = 65536;
	ATF_REQUIRE(acct_call_raw(fd, &rreq, sizeof(rreq), NULL, 0,
	    &reply, sizeof(reply)) == 0);
	ATF_CHECK_EQ(reply.status, ACCT_STATUS_OK);

	memset(&greq, 0, sizeof(greq));
	greq.op = ACCT_OP_GET_RULES;
	ATF_REQUIRE(acct_call_raw(fd, &greq, sizeof(greq), NULL, 0,
	    &rules, sizeof(rules)) == 0);
	ATF_REQUIRE_EQ(rules.status, ACCT_STATUS_OK);
	ATF_CHECK(acct_rules_has(&rules, RACCT_MEMLOCK, ACCT_RULE_DENY,
	    0, 65536));

	/* Cleanup */
	rreq.op = ACCT_OP_REMOVE_RULE;
	acct_call_raw(fd, &rreq, sizeof(rreq), NULL, 0,
	    &reply, sizeof(reply));

	close(fd);
}

ATF_TC(acct_multiple_rules);
ATF_TC_HEAD(acct_multiple_rules, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Adding 3 different rules and verifying all via GET_RULES");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_multiple_rules, tc)
{
	struct acct_rule_request rreq;
	struct acct_get_rules_request greq;
	struct acct_reply reply;
	struct acct_rules_reply rules;
	int fd;

	fd = acct_connect();

	/* Rule 1: DENY on RACCT_NOFILE */
	memset(&rreq, 0, sizeof(rreq));
	rreq.op = ACCT_OP_ADD_RULE;
	rreq.resource = RACCT_NOFILE;
	rreq.action = ACCT_RULE_DENY;
	rreq.limit = 100;
	ATF_REQUIRE(acct_call_raw(fd, &rreq, sizeof(rreq), NULL, 0,
	    &reply, sizeof(reply)) == 0);
	ATF_CHECK_EQ(reply.status, ACCT_STATUS_OK);

	/* Rule 2: LOG on RACCT_MEMLOCK */
	memset(&rreq, 0, sizeof(rreq));
	rreq.op = ACCT_OP_ADD_RULE;
	rreq.resource = RACCT_MEMLOCK;
	rreq.action = ACCT_RULE_LOG;
	rreq.limit = 200;
	ATF_REQUIRE(acct_call_raw(fd, &rreq, sizeof(rreq), NULL, 0,
	    &reply, sizeof(reply)) == 0);
	ATF_CHECK_EQ(reply.status, ACCT_STATUS_OK);

	/* Rule 3: SIGNAL on RACCT_NPROC */
	memset(&rreq, 0, sizeof(rreq));
	rreq.op = ACCT_OP_ADD_RULE;
	rreq.resource = RACCT_NPROC;
	rreq.action = ACCT_RULE_SIGNAL;
	rreq.signal = SIGUSR1;
	rreq.limit = 300;
	ATF_REQUIRE(acct_call_raw(fd, &rreq, sizeof(rreq), NULL, 0,
	    &reply, sizeof(reply)) == 0);
	ATF_CHECK_EQ(reply.status, ACCT_STATUS_OK);

	/* Verify all 3 rules are present */
	memset(&greq, 0, sizeof(greq));
	greq.op = ACCT_OP_GET_RULES;
	ATF_REQUIRE(acct_call_raw(fd, &greq, sizeof(greq), NULL, 0,
	    &rules, sizeof(rules)) == 0);
	ATF_REQUIRE_EQ(rules.status, ACCT_STATUS_OK);
	ATF_CHECK(acct_rules_has(&rules, RACCT_NOFILE, ACCT_RULE_DENY,
	    0, 100));
	ATF_CHECK(acct_rules_has(&rules, RACCT_MEMLOCK, ACCT_RULE_LOG,
	    0, 200));
	ATF_CHECK(acct_rules_has(&rules, RACCT_NPROC, ACCT_RULE_SIGNAL,
	    SIGUSR1, 300));

	/* Cleanup all 3 rules */
	memset(&rreq, 0, sizeof(rreq));
	rreq.op = ACCT_OP_REMOVE_RULE;
	rreq.resource = RACCT_NOFILE;
	rreq.action = ACCT_RULE_DENY;
	rreq.limit = 100;
	acct_call_raw(fd, &rreq, sizeof(rreq), NULL, 0,
	    &reply, sizeof(reply));

	rreq.resource = RACCT_MEMLOCK;
	rreq.action = ACCT_RULE_LOG;
	rreq.limit = 200;
	acct_call_raw(fd, &rreq, sizeof(rreq), NULL, 0,
	    &reply, sizeof(reply));

	rreq.resource = RACCT_NPROC;
	rreq.action = ACCT_RULE_SIGNAL;
	rreq.signal = SIGUSR1;
	rreq.limit = 300;
	acct_call_raw(fd, &rreq, sizeof(rreq), NULL, 0,
	    &reply, sizeof(reply));

	close(fd);
}

ATF_TC(acct_charge_zero);
ATF_TC_HEAD(acct_charge_zero, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_CHARGE with amount=0 succeeds as a no-op");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_charge_zero, tc)
{
	struct acct_charge_request req;
	struct acct_reply reply;
	int64_t before;
	int fd;

	fd = acct_connect();

	memset(&req, 0, sizeof(req));
	req.op = ACCT_OP_CHARGE;
	req.resource = RACCT_MEMLOCK;
	req.amount = 0;
	before = racct_usage(getpid(), "memorylocked");
	ATF_REQUIRE(acct_call_raw(fd, &req, sizeof(req), NULL, 0,
	    &reply, sizeof(reply)) == 0);
	ATF_CHECK_EQ(reply.status, ACCT_STATUS_OK);
	ATF_CHECK_EQ(racct_usage(getpid(), "memorylocked"), before);

	close(fd);
}

ATF_TC(acct_set_then_get_rules);
ATF_TC_HEAD(acct_set_then_get_rules, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_SET does not affect GET_RULES (charges and rules are independent)");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_set_then_get_rules, tc)
{
	struct acct_charge_request sreq;
	struct acct_get_rules_request greq;
	struct acct_reply reply;
	struct acct_rules_reply rules_before, rules_after;
	int fd;

	fd = acct_connect();

	/* Get rules before SET */
	memset(&greq, 0, sizeof(greq));
	greq.op = ACCT_OP_GET_RULES;
	ATF_REQUIRE(acct_call_raw(fd, &greq, sizeof(greq), NULL, 0,
	    &rules_before, sizeof(rules_before)) == 0);
	ATF_REQUIRE_EQ(rules_before.status, ACCT_STATUS_OK);

	/* SET a resource value */
	memset(&sreq, 0, sizeof(sreq));
	sreq.op = ACCT_OP_SET;
	sreq.resource = RACCT_MEMLOCK;
	sreq.amount = 16384;
	ATF_REQUIRE(acct_call_raw(fd, &sreq, sizeof(sreq), NULL, 0,
	    &reply, sizeof(reply)) == 0);

	/* Get rules after SET */
	ATF_REQUIRE(acct_call_raw(fd, &greq, sizeof(greq), NULL, 0,
	    &rules_after, sizeof(rules_after)) == 0);
	ATF_REQUIRE_EQ(rules_after.status, ACCT_STATUS_OK);

	/* Rule count should be unchanged */
	ATF_CHECK_EQ(rules_before.nrules, rules_after.nrules);

	close(fd);
}

ATF_TC(acct_remove_nonexistent_rule);
ATF_TC_HEAD(acct_remove_nonexistent_rule, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_REMOVE_RULE on a rule that was never added returns ERR "
	    "(rctl finds no rule: ESRCH)");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_remove_nonexistent_rule, tc)
{
	struct acct_rule_request rreq;
	struct acct_reply reply;
	int fd;

	fd = acct_connect();

	/* Positive control: the same rule, added, removes with OK. */
	memset(&rreq, 0, sizeof(rreq));
	rreq.op = ACCT_OP_ADD_RULE;
	rreq.resource = RACCT_NOFILE;
	rreq.action = ACCT_RULE_DENY;
	rreq.limit = 77777;
	ATF_REQUIRE(acct_call_raw(fd, &rreq, sizeof(rreq), NULL, 0,
	    &reply, sizeof(reply)) == 0);
	ATF_REQUIRE_EQ(reply.status, ACCT_STATUS_OK);
	rreq.op = ACCT_OP_REMOVE_RULE;
	ATF_REQUIRE(acct_call_raw(fd, &rreq, sizeof(rreq), NULL, 0,
	    &reply, sizeof(reply)) == 0);
	ATF_REQUIRE_EQ(reply.status, ACCT_STATUS_OK);

	/* Now it no longer exists: rctl_rule_remove() answers ESRCH. */
	ATF_REQUIRE(acct_call_raw(fd, &rreq, sizeof(rreq), NULL, 0,
	    &reply, sizeof(reply)) == 0);
	ATF_CHECK_EQ(reply.status, ACCT_STATUS_ERR);

	close(fd);
}

/* ----------------------------------------------------------------
 * Numeric domain
 *
 * racct(9) counters and rctl rule amounts are signed 64-bit values.  The
 * service refuses a charge or set amount, and a rule limit, above INT64_MAX
 * before it changes a counter or a rule; INT64_MAX itself stays valid, and
 * a release stays clamped to the current usage.  Every case targets a child
 * that only waits in pause(2), so the counters and rules read back are the
 * ones the service made.  The child goes with its process descriptor.
 * ---------------------------------------------------------------- */

/* 2^63: the smallest value that is negative as an int64_t. */
#define	ACCT_SIGN_BIT	((uint64_t)INT64_MAX + 1)

static pid_t
acct_paused_child(int fd, int *pdp)
{
	pid_t pid;

	pid = pdfork(pdp, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(fd);
		for (;;)
			pause();
	}
	return (pid);
}

static void
acct_reap_child(pid_t pid, int pd)
{
	int status;

	ATF_REQUIRE_EQ(pdkill(pd, SIGKILL), 0);
	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
	close(pd);
}

static void
acct_get_rules(int fd, int pd, struct acct_rules_reply *rules)
{
	struct acct_get_rules_request greq;

	memset(&greq, 0, sizeof(greq));
	greq.op = ACCT_OP_GET_RULES;
	memset(rules, 0, sizeof(*rules));
	ATF_REQUIRE(acct_call_raw(fd, &greq, sizeof(greq), &pd, 1,
	    rules, sizeof(*rules)) == 0);
	ATF_REQUIRE_EQ(rules->status, ACCT_STATUS_OK);
}

/*
 * A charge or set of "amount" on a child that holds 4096 of the resource
 * fails with EINVAL and leaves the child's usage as it was.
 *
 * Without the bound the amount is used as an int64_t.  UINT64_MAX is then
 * -1: a charge answers OK and takes one unit off the child, its user, jail
 * and login class (which is why the child holds something first: every one
 * of those counters stays non-negative, and the case fails on its checks).
 * 2^63 as a charge, and either value as a set, drive the child's counter
 * below zero, which racct_adjust_resource() asserts against for a resource
 * that is not sloppy: an INVARIANTS kernel panics there, another kernel
 * answers OK and zeroes the counters.
 */
static void
acct_amount_refused(uint32_t op, uint64_t amount)
{
	struct acct_charge_request req;
	struct acct_reply reply;
	int64_t held;
	int fd, pd;
	pid_t pid;

	fd = acct_connect();
	pid = acct_paused_child(fd, &pd);

	memset(&req, 0, sizeof(req));
	req.op = ACCT_OP_CHARGE;
	req.resource = RACCT_MEMLOCK;
	req.amount = 4096;
	ATF_REQUIRE(acct_call_raw(fd, &req, sizeof(req), &pd, 1,
	    &reply, sizeof(reply)) == 0);
	ATF_REQUIRE_EQ(reply.status, ACCT_STATUS_OK);
	held = racct_usage(pid, "memorylocked");
	ATF_REQUIRE_MSG(held >= 4096, "memorylocked is %jd after a 4096 charge",
	    (intmax_t)held);

	req.op = op;
	req.amount = amount;
	ATF_CHECK_ERRNO(EINVAL,
	    acct_call_raw(fd, &req, sizeof(req), &pd, 1,
	    &reply, sizeof(reply)) == -1);
	ATF_CHECK_EQ(racct_usage(pid, "memorylocked"), held);

	acct_reap_child(pid, pd);
	close(fd);
}

ATF_TC(acct_charge_uint64_max_refused);
ATF_TC_HEAD(acct_charge_uint64_max_refused, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_CHARGE of UINT64_MAX fails with EINVAL and takes nothing "
	    "off the usage");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_charge_uint64_max_refused, tc)
{

	acct_amount_refused(ACCT_OP_CHARGE, UINT64_MAX);
}

ATF_TC(acct_charge_sign_bit_refused);
ATF_TC_HEAD(acct_charge_sign_bit_refused, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_CHARGE of 2^63 fails with EINVAL and leaves the usage");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_charge_sign_bit_refused, tc)
{

	acct_amount_refused(ACCT_OP_CHARGE, ACCT_SIGN_BIT);
}

ATF_TC(acct_set_uint64_max_refused);
ATF_TC_HEAD(acct_set_uint64_max_refused, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_SET to UINT64_MAX fails with EINVAL and leaves the usage");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_set_uint64_max_refused, tc)
{

	acct_amount_refused(ACCT_OP_SET, UINT64_MAX);
}

ATF_TC(acct_set_sign_bit_refused);
ATF_TC_HEAD(acct_set_sign_bit_refused, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_SET to 2^63 fails with EINVAL and leaves the usage");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_set_sign_bit_refused, tc)
{

	acct_amount_refused(ACCT_OP_SET, ACCT_SIGN_BIT);
}

/*
 * ACCT_OP_ADD_RULE with "limit" is answered ERR and the child's rule list
 * stays as it was.
 *
 * Without the bound the limit becomes the rule's signed amount.  2^63 is a
 * negative amount that rctl accepts: the rule is installed and listed.
 * UINT64_MAX is -1, RCTL_AMOUNT_UNDEFINED, which rctl_rule_add() asserts a
 * rule does not carry: an INVARIANTS kernel panics there, another kernel
 * installs the rule.
 */
static void
acct_rule_add_refused(uint64_t limit)
{
	struct acct_rule_request rreq;
	struct acct_reply reply;
	struct acct_rules_reply rules;
	uint32_t nrules;
	int fd, pd;
	pid_t pid;

	fd = acct_connect();
	pid = acct_paused_child(fd, &pd);

	acct_get_rules(fd, pd, &rules);
	nrules = rules.nrules;

	memset(&rreq, 0, sizeof(rreq));
	rreq.op = ACCT_OP_ADD_RULE;
	rreq.resource = RACCT_NOFILE;
	rreq.action = ACCT_RULE_LOG;
	rreq.limit = limit;
	ATF_REQUIRE(acct_call_raw(fd, &rreq, sizeof(rreq), &pd, 1,
	    &reply, sizeof(reply)) == 0);
	ATF_CHECK_EQ(reply.status, ACCT_STATUS_ERR);

	acct_get_rules(fd, pd, &rules);
	ATF_CHECK_EQ(rules.nrules, nrules);
	ATF_CHECK(!acct_rules_has(&rules, RACCT_NOFILE, ACCT_RULE_LOG, 0,
	    limit));

	acct_reap_child(pid, pd);
	close(fd);
}

ATF_TC(acct_rule_add_uint64_max_refused);
ATF_TC_HEAD(acct_rule_add_uint64_max_refused, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_ADD_RULE with limit UINT64_MAX answers ERR and adds "
	    "no rule");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_rule_add_uint64_max_refused, tc)
{

	acct_rule_add_refused(UINT64_MAX);
}

ATF_TC(acct_rule_add_sign_bit_refused);
ATF_TC_HEAD(acct_rule_add_sign_bit_refused, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_ADD_RULE with limit 2^63 answers ERR and adds no rule");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_rule_add_sign_bit_refused, tc)
{

	acct_rule_add_refused(ACCT_SIGN_BIT);
}

/*
 * ACCT_OP_REMOVE_RULE with "limit" is answered ERR and leaves a rule of the
 * same resource and action, with limit 1000, in place.
 *
 * Without the bound, UINT64_MAX is the amount -1, which rctl_rule_remove()
 * takes as "any amount": the request answers OK and the rule is gone.  2^63
 * matches no rule there either (ESRCH, answered ERR), so that value shows
 * no difference on a kernel without the bound; its case pins the answer
 * and that the rule stays.
 */
static void
acct_rule_remove_refused(uint64_t limit)
{
	struct acct_rule_request rreq;
	struct acct_reply reply;
	struct acct_rules_reply rules;
	uint32_t nrules;
	int fd, pd;
	pid_t pid;

	fd = acct_connect();
	pid = acct_paused_child(fd, &pd);

	memset(&rreq, 0, sizeof(rreq));
	rreq.op = ACCT_OP_ADD_RULE;
	rreq.resource = RACCT_NOFILE;
	rreq.action = ACCT_RULE_LOG;
	rreq.limit = 1000;
	ATF_REQUIRE(acct_call_raw(fd, &rreq, sizeof(rreq), &pd, 1,
	    &reply, sizeof(reply)) == 0);
	ATF_REQUIRE_EQ(reply.status, ACCT_STATUS_OK);
	acct_get_rules(fd, pd, &rules);
	ATF_REQUIRE(acct_rules_has(&rules, RACCT_NOFILE, ACCT_RULE_LOG, 0,
	    1000));
	nrules = rules.nrules;

	rreq.op = ACCT_OP_REMOVE_RULE;
	rreq.limit = limit;
	ATF_REQUIRE(acct_call_raw(fd, &rreq, sizeof(rreq), &pd, 1,
	    &reply, sizeof(reply)) == 0);
	ATF_CHECK_EQ(reply.status, ACCT_STATUS_ERR);

	acct_get_rules(fd, pd, &rules);
	ATF_CHECK_EQ(rules.nrules, nrules);
	ATF_CHECK(acct_rules_has(&rules, RACCT_NOFILE, ACCT_RULE_LOG, 0,
	    1000));

	acct_reap_child(pid, pd);
	close(fd);
}

ATF_TC(acct_rule_remove_uint64_max_refused);
ATF_TC_HEAD(acct_rule_remove_uint64_max_refused, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_REMOVE_RULE with limit UINT64_MAX answers ERR and is "
	    "not a wildcard");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_rule_remove_uint64_max_refused, tc)
{

	acct_rule_remove_refused(UINT64_MAX);
}

ATF_TC(acct_rule_remove_sign_bit_refused);
ATF_TC_HEAD(acct_rule_remove_sign_bit_refused, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_REMOVE_RULE with limit 2^63 answers ERR and removes "
	    "no rule");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_rule_remove_sign_bit_refused, tc)
{

	acct_rule_remove_refused(ACCT_SIGN_BIT);
}

ATF_TC(acct_amount_int64_max_valid);
ATF_TC_HEAD(acct_amount_int64_max_valid, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_CHARGE and ACCT_OP_SET of INT64_MAX are valid requests: "
	    "a deny rule answers them DENIED, not EINVAL");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_amount_int64_max_valid, tc)
{
	struct acct_charge_request req;
	struct acct_rule_request rreq;
	struct acct_reply reply;
	int64_t before;
	int fd, pd;
	pid_t pid;

	fd = acct_connect();
	pid = acct_paused_child(fd, &pd);

	/*
	 * The largest valid amount is answered with a status, not refused
	 * like the larger ones.  The status is DENIED: the amount is above
	 * the usage bound (acct_charge_int64_max_no_rule_denied).  The deny
	 * rule gives the same status without that bound, so that this case
	 * changes no counter on any kernel.  It goes with the child.
	 */
	before = racct_usage(pid, "memorylocked");
	memset(&rreq, 0, sizeof(rreq));
	rreq.op = ACCT_OP_ADD_RULE;
	rreq.resource = RACCT_MEMLOCK;
	rreq.action = ACCT_RULE_DENY;
	rreq.limit = (uint64_t)before + 4096;
	ATF_REQUIRE(acct_call_raw(fd, &rreq, sizeof(rreq), &pd, 1,
	    &reply, sizeof(reply)) == 0);
	ATF_REQUIRE_EQ(reply.status, ACCT_STATUS_OK);

	memset(&req, 0, sizeof(req));
	req.op = ACCT_OP_CHARGE;
	req.resource = RACCT_MEMLOCK;
	req.amount = INT64_MAX;
	ATF_REQUIRE(acct_call_raw(fd, &req, sizeof(req), &pd, 1,
	    &reply, sizeof(reply)) == 0);
	ATF_CHECK_EQ(reply.status, ACCT_STATUS_DENIED);
	ATF_CHECK_EQ(racct_usage(pid, "memorylocked"), before);

	req.op = ACCT_OP_SET;
	ATF_REQUIRE(acct_call_raw(fd, &req, sizeof(req), &pd, 1,
	    &reply, sizeof(reply)) == 0);
	ATF_CHECK_EQ(reply.status, ACCT_STATUS_DENIED);
	ATF_CHECK_EQ(racct_usage(pid, "memorylocked"), before);

	acct_reap_child(pid, pd);
	close(fd);
}

ATF_TC(acct_rule_int64_max_valid);
ATF_TC_HEAD(acct_rule_int64_max_valid, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A rule with limit INT64_MAX is added, listed and removed");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_rule_int64_max_valid, tc)
{
	struct acct_rule_request rreq;
	struct acct_reply reply;
	struct acct_rules_reply rules;
	uint32_t nrules;
	int fd, pd;
	pid_t pid;

	fd = acct_connect();
	pid = acct_paused_child(fd, &pd);

	acct_get_rules(fd, pd, &rules);
	nrules = rules.nrules;

	memset(&rreq, 0, sizeof(rreq));
	rreq.op = ACCT_OP_ADD_RULE;
	rreq.resource = RACCT_NOFILE;
	rreq.action = ACCT_RULE_LOG;
	rreq.limit = INT64_MAX;
	ATF_REQUIRE(acct_call_raw(fd, &rreq, sizeof(rreq), &pd, 1,
	    &reply, sizeof(reply)) == 0);
	ATF_CHECK_EQ(reply.status, ACCT_STATUS_OK);
	acct_get_rules(fd, pd, &rules);
	ATF_CHECK_EQ(rules.nrules, nrules + 1);
	ATF_CHECK(acct_rules_has(&rules, RACCT_NOFILE, ACCT_RULE_LOG, 0,
	    INT64_MAX));

	rreq.op = ACCT_OP_REMOVE_RULE;
	ATF_REQUIRE(acct_call_raw(fd, &rreq, sizeof(rreq), &pd, 1,
	    &reply, sizeof(reply)) == 0);
	ATF_CHECK_EQ(reply.status, ACCT_STATUS_OK);
	acct_get_rules(fd, pd, &rules);
	ATF_CHECK_EQ(rules.nrules, nrules);
	ATF_CHECK(!acct_rules_has(&rules, RACCT_NOFILE, ACCT_RULE_LOG, 0,
	    INT64_MAX));

	acct_reap_child(pid, pd);
	close(fd);
}

ATF_TC(acct_release_uint64_max_clamped);
ATF_TC_HEAD(acct_release_uint64_max_clamped, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_RELEASE of UINT64_MAX is not refused: it releases the "
	    "current usage");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_release_uint64_max_clamped, tc)
{
	struct acct_charge_request req;
	struct acct_reply reply;
	int fd, pd;
	pid_t pid;

	fd = acct_connect();
	pid = acct_paused_child(fd, &pd);

	memset(&req, 0, sizeof(req));
	req.op = ACCT_OP_CHARGE;
	req.resource = RACCT_MEMLOCK;
	req.amount = 4096;
	ATF_REQUIRE(acct_call_raw(fd, &req, sizeof(req), &pd, 1,
	    &reply, sizeof(reply)) == 0);
	ATF_REQUIRE_EQ(reply.status, ACCT_STATUS_OK);
	ATF_REQUIRE(racct_usage(pid, "memorylocked") >= 4096);

	req.op = ACCT_OP_RELEASE;
	req.amount = UINT64_MAX;
	ATF_REQUIRE(acct_call_raw(fd, &req, sizeof(req), &pd, 1,
	    &reply, sizeof(reply)) == 0);
	ATF_CHECK_EQ(reply.status, ACCT_STATUS_OK);
	ATF_CHECK_EQ(racct_usage(pid, "memorylocked"), 0);

	acct_reap_child(pid, pd);
	close(fd);
}

/* ----------------------------------------------------------------
 * Counter range
 *
 * A user, a jail and a login class are charged for the sum of what their
 * processes use, in signed 64-bit counters.  The service leaves no process
 * with more than ACCT_USAGE_MAX of a resource, so that the sum over every
 * process that can exist stays in range; more is DENIED, with or without a
 * rule.
 *
 * The cases use RACCT_NSEMOP where they compare the counters of a user: a
 * child inherits it, and the kernel only compares it with a limit (semop(2))
 * and never changes it, so nothing else in the test system moves the counter
 * of root.
 * ---------------------------------------------------------------- */

/*
 * The bound of the service (mac_capability_accounting.c, described in
 * mac_capability_accounting(4)): PID_MAX is 99999.
 */
#define	ACCT_USAGE_MAX	(INT64_MAX / 2 / 100000)

/*
 * The status of a charge, release or set on the process of pd, or on the
 * caller if pd is -1.
 */
static uint32_t
acct_amount_status(int fd, int pd, uint32_t op, uint32_t resource,
    uint64_t amount)
{
	struct acct_charge_request req;
	struct acct_reply reply;

	memset(&req, 0, sizeof(req));
	req.op = op;
	req.resource = resource;
	req.amount = amount;
	memset(&reply, 0, sizeof(reply));
	ATF_REQUIRE_MSG(acct_call_raw(fd, &req, sizeof(req),
	    pd == -1 ? NULL : &pd, pd == -1 ? 0 : 1,
	    &reply, sizeof(reply)) == 0, "operation %u, resource %u: %s",
	    op, resource, strerror(errno));
	return (reply.status);
}

/*
 * A charge or set of INT64_MAX processes, without a rule, is DENIED and
 * leaves the counters of the child and of its user.
 *
 * Without the bound the child's one process and the amount wrap to a negative
 * count: an INVARIANTS kernel panics in racct_adjust_resource().  Another
 * kernel answers OK to the charge and sets the counts to zero.  A set of
 * INT64_MAX fits the child itself, but not its user, which has more than one
 * process here (this case and its child).
 */
static void
acct_int64_max_denied(uint32_t op)
{
	int fd, pd;
	pid_t pid;

	fd = acct_connect();
	pid = acct_paused_child(fd, &pd);
	ATF_REQUIRE_EQ(racct_usage(pid, "maxproc"), 1);
	ATF_REQUIRE(racct_usage_filter("user:0", "maxproc") >= 2);

	ATF_CHECK_EQ(acct_amount_status(fd, pd, op, RACCT_NPROC, INT64_MAX),
	    ACCT_STATUS_DENIED);
	ATF_CHECK_EQ(racct_usage(pid, "maxproc"), 1);
	ATF_CHECK(racct_usage_filter("user:0", "maxproc") >= 2);

	acct_reap_child(pid, pd);
	close(fd);
}

ATF_TC(acct_charge_int64_max_no_rule_denied);
ATF_TC_HEAD(acct_charge_int64_max_no_rule_denied, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Without a rule, ACCT_OP_CHARGE of INT64_MAX is DENIED and leaves "
	    "the usage of the process and its user");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_charge_int64_max_no_rule_denied, tc)
{

	acct_int64_max_denied(ACCT_OP_CHARGE);
}

ATF_TC(acct_set_int64_max_no_rule_denied);
ATF_TC_HEAD(acct_set_int64_max_no_rule_denied, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Without a rule, ACCT_OP_SET to INT64_MAX is DENIED and leaves "
	    "the usage of the process and its user");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_set_int64_max_no_rule_denied, tc)
{

	acct_int64_max_denied(ACCT_OP_SET);
}

/*
 * A process at the bound can still fork, its child has the same usage, and
 * the counter of the user follows both exactly.
 *
 * Without the bound the last step is what differs: the charge of one more
 * unit answers OK.
 */
ATF_TC(acct_usage_bound_and_fork);
ATF_TC_HEAD(acct_usage_bound_and_fork, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_SET and ACCT_OP_CHARGE reach the usage bound but do not "
	    "pass it, and a process at the bound can fork");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_usage_bound_and_fork, tc)
{
	int64_t base;
	int fd, pd, sv[2];
	pid_t child, pid;
	char c;

	fd = acct_connect();
	base = racct_usage_filter("user:0", "nsemop");
	ATF_REQUIRE_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);

	/*
	 * On the first byte the child forks and reports the pid, or -1.  On
	 * the second one it ends the grandchild and reports a byte.
	 */
	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(fd);
		close(sv[0]);
		if (read(sv[1], &c, 1) != 1)
			_exit(1);
		child = fork();
		if (child == 0) {
			close(sv[1]);
			for (;;)
				pause();
		}
		if (write(sv[1], &child, sizeof(child)) !=
		    (ssize_t)sizeof(child) ||
		    child == -1)
			_exit(1);
		(void)read(sv[1], &c, 1);
		if (kill(child, SIGKILL) != 0 ||
		    waitpid(child, NULL, 0) != child ||
		    write(sv[1], &c, 1) != 1)
			_exit(1);
		for (;;)
			pause();
	}
	close(sv[1]);

	ATF_REQUIRE_EQ(racct_usage(pid, "nsemop"), 0);
	ATF_CHECK_EQ(acct_amount_status(fd, pd, ACCT_OP_SET, RACCT_NSEMOP,
	    ACCT_USAGE_MAX - 1), ACCT_STATUS_OK);
	ATF_CHECK_EQ(acct_amount_status(fd, pd, ACCT_OP_CHARGE, RACCT_NSEMOP,
	    1), ACCT_STATUS_OK);
	ATF_CHECK_EQ(racct_usage(pid, "nsemop"), ACCT_USAGE_MAX);
	ATF_CHECK_EQ(racct_usage_filter("user:0", "nsemop"),
	    base + ACCT_USAGE_MAX);

	c = 0;
	ATF_REQUIRE_EQ(write(sv[0], &c, 1), 1);
	ATF_REQUIRE_EQ(read(sv[0], &child, sizeof(child)),
	    (ssize_t)sizeof(child));
	ATF_REQUIRE_MSG(child != -1,
	    "a process at the usage bound cannot fork");
	ATF_CHECK_EQ(racct_usage(child, "nsemop"), ACCT_USAGE_MAX);
	ATF_CHECK_EQ(racct_usage_filter("user:0", "nsemop"),
	    base + 2 * ACCT_USAGE_MAX);

	ATF_REQUIRE_EQ(write(sv[0], &c, 1), 1);
	ATF_REQUIRE_EQ(read(sv[0], &c, 1), 1);
	ATF_CHECK_EQ(racct_usage_filter("user:0", "nsemop"),
	    base + ACCT_USAGE_MAX);

	ATF_CHECK_EQ(acct_amount_status(fd, pd, ACCT_OP_CHARGE, RACCT_NSEMOP,
	    1), ACCT_STATUS_DENIED);
	ATF_CHECK_EQ(acct_amount_status(fd, pd, ACCT_OP_SET, RACCT_NSEMOP,
	    ACCT_USAGE_MAX + 1), ACCT_STATUS_DENIED);
	ATF_CHECK_EQ(racct_usage(pid, "nsemop"), ACCT_USAGE_MAX);

	acct_reap_child(pid, pd);
	ATF_CHECK_EQ(racct_usage_filter("user:0", "nsemop"), base);
	close(sv[0]);
	close(fd);
}

/*
 * The kernel takes one process and one thread off the counters when the child
 * exits, so the service does not lower them; raising them works, and the exit
 * gives everything back.
 *
 * Without the refusal the release answers OK and the count is 0.  The later
 * steps raise the count again before the case ends the child, because the exit
 * would drive it below zero: an INVARIANTS kernel panics there.
 */
static void
acct_kernel_count_kept(uint32_t resource, const char *name)
{
	int fd, pd;
	pid_t pid;

	fd = acct_connect();
	pid = acct_paused_child(fd, &pd);
	ATF_REQUIRE_EQ(racct_usage(pid, name), 1);

	ATF_CHECK_EQ(acct_amount_status(fd, pd, ACCT_OP_RELEASE, resource, 1),
	    ACCT_STATUS_DENIED);
	ATF_CHECK_EQ(racct_usage(pid, name), 1);
	ATF_CHECK_EQ(acct_amount_status(fd, pd, ACCT_OP_SET, resource, 0),
	    ACCT_STATUS_DENIED);
	ATF_CHECK_EQ(racct_usage(pid, name), 1);

	ATF_CHECK_EQ(acct_amount_status(fd, pd, ACCT_OP_CHARGE, resource, 2),
	    ACCT_STATUS_OK);
	ATF_CHECK_EQ(acct_amount_status(fd, pd, ACCT_OP_SET, resource, 5),
	    ACCT_STATUS_OK);
	ATF_CHECK_EQ(racct_usage(pid, name), 5);
	ATF_CHECK_EQ(acct_amount_status(fd, pd, ACCT_OP_SET, resource, 4),
	    ACCT_STATUS_DENIED);

	acct_reap_child(pid, pd);
	close(fd);
}

ATF_TC(acct_nproc_not_lowered);
ATF_TC_HEAD(acct_nproc_not_lowered, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_RELEASE and ACCT_OP_SET do not lower RACCT_NPROC");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_nproc_not_lowered, tc)
{

	acct_kernel_count_kept(RACCT_NPROC, "maxproc");
}

ATF_TC(acct_nthr_not_lowered);
ATF_TC_HEAD(acct_nthr_not_lowered, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_RELEASE and ACCT_OP_SET do not lower RACCT_NTHR");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_nthr_not_lowered, tc)
{

	acct_kernel_count_kept(RACCT_NTHR, "nthr");
}

/*
 * The kernel also takes back, by the amount it charged, what it charged of a
 * pseudo-terminal, a swap reservation and the System V objects: from the
 * process when the call that charged it fails at a later step (msgsnd(2) can
 * sleep in between), and from the user, jail and login class when the object
 * goes.  So the service raises these, also for amounts it charged itself, but
 * does not lower them.
 *
 * Without the refusal the release and the set to 0 answer OK.  The case
 * charges the paused child itself and leaves the kernel nothing to take back,
 * so the child's exit, which sets every one of them to 0, needs no care.  The
 * child may have some usage already (swap), so the steps are relative to it.
 *
 * Every one of these resources is RACCT_SLOPPY, and rctl_get_racct(2) leaves
 * sloppy resources out of a process's view (rctl_racct_to_sbuf() with sloppy
 * 0).  The containers of the process's credential show them, and the
 * service's racct_add() and racct_set() on the process change those by the
 * same amount.  So the child moves to a login class of its own
 * (setloginclass(2) carries its usage over, racct_proc_ucred_changed()), and
 * the case reads that class: nothing else is in it, and the paused child
 * changes none of these by itself.
 */
static void
acct_kernel_amount_kept(int fd, int pd, const char *filter, uint32_t resource,
    const char *name)
{
	int64_t base;

	base = racct_usage_filter(filter, name);
	ATF_REQUIRE_MSG(base >= 0, "%s: usage %jd", name, (intmax_t)base);

	ATF_REQUIRE_EQ_MSG(acct_amount_status(fd, pd, ACCT_OP_CHARGE, resource,
	    2), ACCT_STATUS_OK, "%s: charge refused", name);
	ATF_REQUIRE_EQ_MSG(racct_usage_filter(filter, name), base + 2,
	    "%s: charge not applied", name);

	ATF_CHECK_EQ_MSG(acct_amount_status(fd, pd, ACCT_OP_RELEASE, resource,
	    1), ACCT_STATUS_DENIED, "%s: release answered", name);
	ATF_CHECK_EQ_MSG(racct_usage_filter(filter, name), base + 2,
	    "%s: release lowered the usage", name);
	ATF_CHECK_EQ_MSG(acct_amount_status(fd, pd, ACCT_OP_SET, resource, 0),
	    ACCT_STATUS_DENIED, "%s: set to 0 answered", name);
	ATF_CHECK_EQ_MSG(racct_usage_filter(filter, name), base + 2,
	    "%s: set lowered the usage", name);

	ATF_CHECK_EQ_MSG(acct_amount_status(fd, pd, ACCT_OP_SET, resource,
	    (uint64_t)base + 5), ACCT_STATUS_OK, "%s: raising set refused",
	    name);
	ATF_CHECK_EQ_MSG(racct_usage_filter(filter, name), base + 5,
	    "%s: raising set not applied", name);
	ATF_CHECK_EQ_MSG(acct_amount_status(fd, pd, ACCT_OP_SET, resource,
	    (uint64_t)base + 4), ACCT_STATUS_DENIED, "%s: lowering set answered",
	    name);
}

ATF_TC(acct_kernel_amounts_not_lowered);
ATF_TC_HEAD(acct_kernel_amounts_not_lowered, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_RELEASE and ACCT_OP_SET do not lower the resources the "
	    "kernel takes back by amount (pseudo-terminals, swap, System V)");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_kernel_amounts_not_lowered, tc)
{
	static const struct {
		uint32_t	resource;
		const char	*name;
	} kept[] = {
		{ RACCT_NPTS, "pseudoterminals" },
		{ RACCT_SWAP, "swapuse" },
		{ RACCT_MSGQQUEUED, "msgqqueued" },
		{ RACCT_MSGQSIZE, "msgqsize" },
		{ RACCT_NMSGQ, "nmsgq" },
		{ RACCT_NSEM, "nsem" },
		{ RACCT_NSHM, "nshm" },
		{ RACCT_SHMSIZE, "shmsize" },
	};
	char class[MAXLOGNAME], filter[sizeof("loginclass:") + MAXLOGNAME];
	int error, fd, pd, sv[2];
	pid_t pid;
	u_int i;

	/* The class belongs to this run: two runs never share one. */
	snprintf(class, sizeof(class), "acctkept%d", (int)getpid());
	snprintf(filter, sizeof(filter), "loginclass:%s", class);
	fd = acct_connect();
	ATF_REQUIRE_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);

	/* The child reports setloginclass(2)'s errno, then waits. */
	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(fd);
		close(sv[0]);
		error = setloginclass(class) == 0 ? 0 : errno;
		if (write(sv[1], &error, sizeof(error)) !=
		    (ssize_t)sizeof(error))
			_exit(1);
		for (;;)
			pause();
	}
	close(sv[1]);
	/* A child that dies before its report gives end of file, not a hang. */
	ATF_REQUIRE_EQ_MSG(read(sv[0], &error, sizeof(error)),
	    (ssize_t)sizeof(error), "the child did not report");
	ATF_REQUIRE_EQ_MSG(error, 0, "setloginclass(%s): %s", class,
	    strerror(error));
	close(sv[0]);

	for (i = 0; i < nitems(kept); i++)
		acct_kernel_amount_kept(fd, pd, filter, kept[i].resource,
		    kept[i].name);
	acct_reap_child(pid, pd);
	close(fd);
}

/*
 * CPU and wall clock time only grow, so the service raises them but does not
 * lower them.  Without the refusal the set to 0 answers OK.
 *
 * racctd replaces both with the measured value about once a second, and may do
 * so between any two steps, so the case does not compare the usage with what
 * it set.  Every step has one answer for the raised value and for the measured
 * one.  For that the measured value must be above 1 microsecond, which is why
 * the case uses itself: getrusage(2) adds the time of the running thread to
 * the CPU time that racctd reads.
 */
static void
acct_time_total_kept(uint32_t resource)
{
	const uint64_t high = 1000 * (uint64_t)1000000;	/* 1000 seconds */
	struct rusage ru;
	int fd;

	fd = acct_connect();
	ATF_REQUIRE_EQ(getrusage(RUSAGE_SELF, &ru), 0);
	ATF_REQUIRE(ru.ru_utime.tv_sec + ru.ru_stime.tv_sec > 0 ||
	    ru.ru_utime.tv_usec + ru.ru_stime.tv_usec > 1);

	ATF_CHECK_EQ(acct_amount_status(fd, -1, ACCT_OP_SET, resource, high),
	    ACCT_STATUS_OK);
	ATF_CHECK_EQ(acct_amount_status(fd, -1, ACCT_OP_SET, resource, high),
	    ACCT_STATUS_OK);
	ATF_CHECK_EQ(acct_amount_status(fd, -1, ACCT_OP_RELEASE, resource, 1),
	    ACCT_STATUS_DENIED);
	ATF_CHECK_EQ(acct_amount_status(fd, -1, ACCT_OP_SET, resource, 0),
	    ACCT_STATUS_DENIED);
	/* The usage is still above 1: the refused set did not make it 0. */
	ATF_CHECK_EQ(acct_amount_status(fd, -1, ACCT_OP_SET, resource, 1),
	    ACCT_STATUS_DENIED);

	close(fd);
}

ATF_TC(acct_cputime_not_lowered);
ATF_TC_HEAD(acct_cputime_not_lowered, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_RELEASE and ACCT_OP_SET do not lower RACCT_CPU");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_cputime_not_lowered, tc)
{

	acct_time_total_kept(RACCT_CPU);
}

ATF_TC(acct_wallclock_not_lowered);
ATF_TC_HEAD(acct_wallclock_not_lowered, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ACCT_OP_RELEASE and ACCT_OP_SET do not lower RACCT_WALLCLOCK");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_wallclock_not_lowered, tc)
{

	acct_time_total_kept(RACCT_WALLCLOCK);
}

/*
 * One user can charge more virtual memory than a counter holds, and nobody
 * else is refused for it.
 *
 * The user (65534) has a program with 57-bit addresses map 2^54 bytes of
 * guards, which cost nothing, and fork until 2^63 bytes are charged.  Every
 * child inherits the charge.  It then fills what is left of the range, in
 * case a fork was refused.
 *
 * On a kernel that refuses the sum (red/acct-numeric-domains-vmem) the fork
 * that would pass INT64_MAX fails with EAGAIN, and with the range filled to
 * the last page mmap(2) and fork(2) of this process, which belongs to root,
 * fail: the case reports the mmap(2) first.
 *
 * The counters of the user, the login class and the host are below the true
 * sums from then on.  The exits of the 512 processes and a change of login
 * class afterwards take more off them than they show, which an INVARIANTS
 * kernel must accept.
 */
#ifdef __amd64__
#define	ACCT_LA57_MAP	((size_t)1 << 54)
#define	ACCT_LA57_FORKS	((int)(INT64_MAX / ACCT_LA57_MAP))
#define	ACCT_LA57_PROBE	((size_t)64 << 20)
#define	ACCT_LA57_UID	65534
#define	ACCT_LA57_USER	"user:65534"

struct acct_la57_report {
	const char	*failed;	/* the parent has the same strings */
	int		error;		/* errno of the failed step or fork */
	int		forked;		/* children made */
};

/*
 * Return in a process that has 57-bit user addresses and a fixed layout,
 * which leaves the upper part of the address space in one piece.  Both take
 * effect at an exec, so the first call executes the program again with the
 * same arguments, and the case starts over.
 */
static void
acct_require_la57(void)
{
	char path[PATH_MAX], *args, **argv, *cp;
	size_t len;
	int argc, i, mib[4], val;

	ATF_REQUIRE_MSG(procctl(P_PID, getpid(), PROC_LA_STATUS, &val) == 0,
	    "PROC_LA_STATUS: %s", strerror(errno));
	if ((val & PROC_LA_STATUS_LA57) != 0)
		return;
	ATF_REQUIRE_MSG((val & ~PROC_LA_STATUS_LA48) !=
	    PROC_LA_CTL_LA57_ON_EXEC, "exec did not give 57-bit addresses");
	val = PROC_LA_CTL_LA57_ON_EXEC;
	if (procctl(P_PID, getpid(), PROC_LA_CTL, &val) != 0) {
		/*
		 * vm-provider.sh counts the token: the run that has them is
		 * NEED_LA57=1 (QEMU's -cpu max); a bhyve guest has none here.
		 */
		if (errno == ENOTSUP)
			atf_tc_skip("DEFERRED_LA57_TIER: the machine has no "
			    "57-bit addresses");
		atf_tc_fail("PROC_LA_CTL: %s", strerror(errno));
	}
	val = PROC_ASLR_FORCE_DISABLE;
	ATF_REQUIRE_MSG(procctl(P_PID, getpid(), PROC_ASLR_CTL, &val) == 0,
	    "PROC_ASLR_CTL: %s", strerror(errno));

	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_PATHNAME;
	mib[3] = -1;
	len = sizeof(path);
	ATF_REQUIRE_MSG(sysctl(mib, nitems(mib), path, &len, NULL, 0) == 0,
	    "KERN_PROC_PATHNAME: %s", strerror(errno));
	mib[2] = KERN_PROC_ARGS;
	mib[3] = getpid();
	len = 0;
	ATF_REQUIRE_MSG(sysctl(mib, nitems(mib), NULL, &len, NULL, 0) == 0,
	    "KERN_PROC_ARGS: %s", strerror(errno));
	args = malloc(len);
	ATF_REQUIRE(args != NULL);
	ATF_REQUIRE_MSG(sysctl(mib, nitems(mib), args, &len, NULL, 0) == 0,
	    "KERN_PROC_ARGS: %s", strerror(errno));
	argc = 0;
	for (cp = args; cp < args + len; cp += strlen(cp) + 1)
		argc++;
	argv = calloc(argc + 1, sizeof(*argv));
	ATF_REQUIRE(argv != NULL);
	for (cp = args, i = 0; i < argc; cp += strlen(cp) + 1, i++)
		argv[i] = cp;
	execv(path, argv);
	atf_tc_fail("exec %s: %s", path, strerror(errno));
}

static bool
acct_la57_guard(size_t size)
{

	return (mmap(NULL, size, PROT_NONE, MAP_GUARD, -1, 0) != MAP_FAILED);
}

/*
 * The user's first process: charge the memory, report on "report", and stay,
 * like all its children, until "release" is at its end.
 */
static void __dead2
acct_la57_user(int report, int release)
{
	struct acct_la57_report r;
	size_t size;
	pid_t pid;
	int status;
	char c;

	memset(&r, 0, sizeof(r));
	if (setgid(ACCT_LA57_UID) != 0 || setuid(ACCT_LA57_UID) != 0) {
		r.failed = "setuid";
		r.error = errno;
	} else if (!acct_la57_guard(ACCT_LA57_MAP)) {
		r.failed = "mmap of the guard";
		r.error = errno;
	}
	while (r.failed == NULL && r.forked < ACCT_LA57_FORKS) {
		pid = fork();
		if (pid == 0) {
			close(report);
			(void)read(release, &c, 1);
			_exit(0);
		}
		if (pid == -1) {
			r.error = errno;
			break;
		}
		r.forked++;
	}
	if (r.failed == NULL) {
		for (size = ACCT_LA57_MAP / 2; size >= (size_t)getpagesize();
		    size /= 2)
			(void)acct_la57_guard(size);
	}
	if (write(report, &r, sizeof(r)) != (ssize_t)sizeof(r))
		_exit(1);
	(void)read(release, &c, 1);
	while ((pid = wait(&status)) > 0) {
		if (status != 0)
			_exit(2);
	}
	_exit(0);
}
#endif

ATF_TC(acct_vmem_overflow_refuses_nobody);
ATF_TC_HEAD(acct_vmem_overflow_refuses_nobody, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A user who charges 2^63 bytes of address space does not make "
	    "mmap(2) and fork(2) fail for others");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_vmem_overflow_refuses_nobody, tc)
{
#ifdef __amd64__
	struct acct_la57_report r;
	int64_t before;
	void *p;
	pid_t child, user;
	int fork_error, mmap_error, release[2], report[2], status;

	acct_require_la57();
	require_racct(true);
	before = racct_usage_filter(ACCT_LA57_USER, "vmemoryuse");

	ATF_REQUIRE_EQ(pipe(report), 0);
	ATF_REQUIRE_EQ(pipe(release), 0);
	user = fork();
	ATF_REQUIRE_MSG(user != -1, "fork: %s", strerror(errno));
	if (user == 0) {
		close(report[0]);
		close(release[1]);
		acct_la57_user(report[1], release[0]);
	}
	close(report[1]);
	close(release[0]);
	/* A user process that dies leaves the pipe at its end. */
	ATF_REQUIRE_EQ_MSG(read(report[0], &r, sizeof(r)),
	    (ssize_t)sizeof(r), "the user's process died");
	ATF_REQUIRE_MSG(r.failed == NULL, "%s: %s", r.failed,
	    strerror(r.error));

	/* What another user's process gets now; judged after the cleanup. */
	mmap_error = fork_error = 0;
	p = mmap(NULL, ACCT_LA57_PROBE, PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_PRIVATE, -1, 0);
	if (p == MAP_FAILED)
		mmap_error = errno;
	child = fork();
	if (child == 0)
		_exit(0);
	if (child == -1)
		fork_error = errno;

	close(release[1]);
	if (child != -1)
		ATF_REQUIRE_EQ(waitpid(child, &status, 0), child);
	ATF_REQUIRE_EQ(waitpid(user, &status, 0), user);
	ATF_CHECK_EQ_MSG(status, 0, "the user's process ended with %#x",
	    status);

	ATF_CHECK_MSG(mmap_error == 0, "mmap of root failed: %s",
	    strerror(mmap_error));
	ATF_CHECK_MSG(fork_error == 0, "fork of root failed: %s",
	    strerror(fork_error));
	ATF_CHECK_MSG(r.forked == ACCT_LA57_FORKS,
	    "fork %d of %d of the user failed: %s", r.forked + 1,
	    ACCT_LA57_FORKS, strerror(r.error));

	/* Move this memory off the login class that now shows less than it. */
	child = fork();
	ATF_REQUIRE_MSG(child != -1, "fork: %s", strerror(errno));
	if (child == 0)
		_exit(setloginclass("acct_la57") == 0 ? 0 : errno);
	ATF_REQUIRE_EQ(waitpid(child, &status, 0), child);
	ATF_REQUIRE(WIFEXITED(status));
	ATF_CHECK_MSG(WEXITSTATUS(status) == 0, "setloginclass: %s",
	    strerror(WEXITSTATUS(status)));

	ATF_CHECK_MSG(racct_usage_filter(ACCT_LA57_USER, "vmemoryuse") <=
	    before, "memory stays charged to the user");
#else
	atf_tc_skip("needs the 57-bit addresses of amd64");
#endif
}

/* ----------------------------------------------------------------
 * Connect authorization
 * ---------------------------------------------------------------- */

ATF_TC(acct_unprivileged_connect_denied);
ATF_TC_HEAD(acct_unprivileged_connect_denied, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A delegated control fd denies non-root accounting connect with EPERM");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_accounting");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(acct_unprivileged_connect_denied, tc)
{
	struct mac_capability_connect_args ca;
	pid_t pid;
	int ctl, status;

	/*
	 * The control device is intentionally root-only.  Open it as the
	 * broker, then verify that MAC_CAPABILITY_CONNECT evaluates the
	 * credentials of the unprivileged process using the delegated fd.
	 */
	ctl = mac_capability_open();
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (setgid(65534) != 0 || setuid(65534) != 0)
			_exit(2);
		memset(&ca, 0, sizeof(ca));
		strlcpy(ca.name, "accounting", sizeof(ca.name));
		if (ioctl(ctl, MAC_CAPABILITY_CONNECT, &ca) == 0) {
			close(ca.fd);
			_exit(3);
		}
		_exit(errno == EPERM ? 0 : 4);
	}
	close(ctl);
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE(WIFEXITED(status));
	ATF_CHECK_EQ_MSG(WEXITSTATUS(status), 0,
	    "unprivileged connect child failed with status %d",
	    WEXITSTATUS(status));
}

/* ----------------------------------------------------------------
 * Test registration
 * ---------------------------------------------------------------- */

ATF_TP_ADD_TCS(tp)
{
	/* Connect authorization */
	ATF_TP_ADD_TC(tp, acct_unprivileged_connect_denied);

	/* Self-targeting */
	ATF_TP_ADD_TC(tp, acct_charge_self);
	ATF_TP_ADD_TC(tp, acct_release_self);
	ATF_TP_ADD_TC(tp, acct_set_self);
	ATF_TP_ADD_TC(tp, acct_get_rules_self);
	ATF_TP_ADD_TC(tp, acct_rule_lifecycle_self);
	ATF_TP_ADD_TC(tp, acct_rule_invalid_signal);

	/* Procdesc-targeting */
	ATF_TP_ADD_TC(tp, acct_charge_child);
	ATF_TP_ADD_TC(tp, acct_release_child);
	ATF_TP_ADD_TC(tp, acct_set_child);
	ATF_TP_ADD_TC(tp, acct_rule_child);
	ATF_TP_ADD_TC(tp, acct_dead_child);

	/* Error cases */
	ATF_TP_ADD_TC(tp, acct_invalid_resource);
	ATF_TP_ADD_TC(tp, acct_bad_op);
	ATF_TP_ADD_TC(tp, acct_wrong_fd_type);

	/* Additional coverage */
	ATF_TP_ADD_TC(tp, acct_rule_signal);
	ATF_TP_ADD_TC(tp, acct_rule_throttle);
	ATF_TP_ADD_TC(tp, acct_multiple_rules);
	ATF_TP_ADD_TC(tp, acct_charge_zero);
	ATF_TP_ADD_TC(tp, acct_set_then_get_rules);
	ATF_TP_ADD_TC(tp, acct_remove_nonexistent_rule);

	/* Numeric domain */
	ATF_TP_ADD_TC(tp, acct_charge_uint64_max_refused);
	ATF_TP_ADD_TC(tp, acct_charge_sign_bit_refused);
	ATF_TP_ADD_TC(tp, acct_set_uint64_max_refused);
	ATF_TP_ADD_TC(tp, acct_set_sign_bit_refused);
	ATF_TP_ADD_TC(tp, acct_rule_add_uint64_max_refused);
	ATF_TP_ADD_TC(tp, acct_rule_add_sign_bit_refused);
	ATF_TP_ADD_TC(tp, acct_rule_remove_uint64_max_refused);
	ATF_TP_ADD_TC(tp, acct_rule_remove_sign_bit_refused);
	ATF_TP_ADD_TC(tp, acct_amount_int64_max_valid);
	ATF_TP_ADD_TC(tp, acct_rule_int64_max_valid);
	ATF_TP_ADD_TC(tp, acct_release_uint64_max_clamped);

	/* Counter range */
	ATF_TP_ADD_TC(tp, acct_charge_int64_max_no_rule_denied);
	ATF_TP_ADD_TC(tp, acct_set_int64_max_no_rule_denied);
	ATF_TP_ADD_TC(tp, acct_usage_bound_and_fork);
	ATF_TP_ADD_TC(tp, acct_nproc_not_lowered);
	ATF_TP_ADD_TC(tp, acct_nthr_not_lowered);
	ATF_TP_ADD_TC(tp, acct_kernel_amounts_not_lowered);
	ATF_TP_ADD_TC(tp, acct_cputime_not_lowered);
	ATF_TP_ADD_TC(tp, acct_wallclock_not_lowered);
	ATF_TP_ADD_TC(tp, acct_vmem_overflow_refuses_nobody);

	return (atf_no_error());
}
