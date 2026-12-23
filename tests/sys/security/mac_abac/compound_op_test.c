/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * A request that carries more than one operation bit (shmat(2) without
 * SHM_RDONLY asks for READ|WRITE) is admitted by an ALLOW rule only when the
 * rule names every bit, and is refused by a DENY rule that names any of them
 * (mac_abac(4), "Compound operations").  Before that rule an ALLOW naming
 * READ alone admitted a read-write attach.
 *
 * kernel_test's ABAC_SYS_TEST dry run accepts a single operation bit only, so
 * these cases attach for real.  The rules name a subject label that only this
 * test's forked child carries; the ATF process itself stays unlabelled, so
 * nothing else is constrained even in enforcing mode.  The segment is made
 * and removed by the unlabelled parent.  The child reports through its exit
 * status alone.
 */

#include <sys/types.h>
#include <sys/ipc.h>
#include <sys/mac.h>
#include <sys/shm.h>
#include <sys/sysctl.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <security/mac_abac/mac_abac.h>

#define	COMPOUND_SET	61011		/* rule set no other test uses */
#define	SUBJECT_TYPE	"type=abac-compound-test"
#define	STATE_FILE	"abac-compound-state"

/* Child exit status: bit 0 the read-write attach, bit 1 the read-only one. */
#define	CHILD_RW_REFUSED	0x01
#define	CHILD_RO_REFUSED	0x02
#define	CHILD_SETUP_FAILED	0x80

static void
call_ok(int command, void *argument)
{
	ATF_REQUIRE_MSG(mac_syscall("mac_abac", command, argument) == 0,
	    "mac_abac command %d: %s", command, strerror(errno));
}

static int
sysctl_int(const char *name)
{
	size_t len;
	int v;

	len = sizeof(v);
	ATF_REQUIRE_MSG(sysctlbyname(name, &v, &len, NULL, 0) == 0,
	    "read %s: %s", name, strerror(errno));
	return (v);
}

static void
set_defpol_allow(void)
{
	int defpol;

	defpol = 0;
	call_ok(ABAC_SYS_SETDEFPOL, &defpol);
}

/* Record mode and default policy for the cleanup, then empty the table. */
static void
save_state(void)
{
	FILE *f;

	ATF_REQUIRE_EQ_MSG(0, sysctl_int("security.mac.mac_abac.locked"),
	    "mac_abac is locked");
	ATF_REQUIRE_EQ_MSG(1, sysctl_int("security.mac.mac_abac.enabled"),
	    "mac_abac is not enabled");
	/*
	 * These cases replace the rule table and cannot restore it.  An
	 * enforcing default-deny policy is a real policy in force: clearing
	 * its rules would deny everything, so leave it alone.
	 */
	if (sysctl_int("security.mac.mac_abac.mode") == ABAC_MODE_ENFORCING &&
	    sysctl_int("security.mac.mac_abac.default_policy") != 0)
		atf_tc_skip("an enforcing default-deny policy is loaded; "
		    "these cases would replace its rules");
	f = fopen(STATE_FILE, "w");
	ATF_REQUIRE(f != NULL);
	fprintf(f, "%d %d\n", sysctl_int("security.mac.mac_abac.mode"),
	    sysctl_int("security.mac.mac_abac.default_policy"));
	ATF_REQUIRE(fclose(f) == 0);
	/* Default allow first, so no instant runs with neither rules nor it. */
	set_defpol_allow();
	call_ok(ABAC_SYS_RULE_CLEAR, NULL);
}

static void
restore_state(void)
{
	FILE *f;
	int mode, defpol;

	f = fopen(STATE_FILE, "r");
	if (f == NULL)
		return;
	(void)mac_syscall("mac_abac", ABAC_SYS_RULE_CLEAR, NULL);
	/*
	 * Mode first: restoring a default deny while this case's enforcing
	 * mode is still set would deny everything until the mode returned.
	 */
	if (fscanf(f, "%d %d", &mode, &defpol) == 2) {
		(void)mac_syscall("mac_abac", ABAC_SYS_SETMODE, &mode);
		(void)mac_syscall("mac_abac", ABAC_SYS_SETDEFPOL, &defpol);
	}
	(void)fclose(f);
}

/* Add a rule for the child's label against any object, in COMPOUND_SET. */
static void
add_rule(uint8_t action, uint32_t operations)
{
	static const char subject[] = SUBJECT_TYPE;
	static const char object[] = "*";
	struct abac_rule_arg *rule;
	char *data;
	size_t size;

	size = sizeof(*rule) + sizeof(subject) + sizeof(object);
	rule = calloc(1, size);
	ATF_REQUIRE(rule != NULL);
	rule->vr_action = action;
	rule->vr_set = COMPOUND_SET;
	rule->vr_operations = operations;
	rule->vr_subject_len = sizeof(subject);
	rule->vr_object_len = sizeof(object);
	data = (char *)(rule + 1);
	memcpy(data, subject, sizeof(subject));
	memcpy(data + sizeof(subject), object, sizeof(object));
	call_ok(ABAC_SYS_RULE_ADD, rule);
	free(rule);
}

/* Default allow for everyone else; enforce; enable the test set. */
static void
enforce(void)
{
	struct abac_set_range range;
	int mode;

	set_defpol_allow();
	range.vsr_start = COMPOUND_SET;
	range.vsr_end = COMPOUND_SET;
	call_ok(ABAC_SYS_SET_ENABLE, &range);
	mode = ABAC_MODE_ENFORCING;
	call_ok(ABAC_SYS_SETMODE, &mode);
}

/*
 * Make a segment as the unlabelled parent, attach it read-write and then
 * read-only from a child carrying SUBJECT_TYPE, and return the child's
 * CHILD_* bits.
 */
static int
attach_from_labelled_child(void)
{
	mac_t label;
	pid_t pid;
	void *p;
	int id, status, bits;

	id = shmget(IPC_PRIVATE, getpagesize(), IPC_CREAT | 0600);
	ATF_REQUIRE_MSG(id != -1, "shmget: %s", strerror(errno));
	pid = fork();
	ATF_REQUIRE_MSG(pid != -1, "fork: %s", strerror(errno));
	if (pid == 0) {
		if (mac_from_text(&label, "mac_abac/" SUBJECT_TYPE) != 0 ||
		    mac_set_proc(label) != 0)
			_exit(CHILD_SETUP_FAILED);
		bits = 0;
		p = shmat(id, NULL, 0);
		if (p == (void *)-1) {
			if (errno != EACCES)
				_exit(CHILD_SETUP_FAILED);
			bits |= CHILD_RW_REFUSED;
		} else
			(void)shmdt(p);
		p = shmat(id, NULL, SHM_RDONLY);
		if (p == (void *)-1) {
			if (errno != EACCES)
				_exit(CHILD_SETUP_FAILED);
			bits |= CHILD_RO_REFUSED;
		} else
			(void)shmdt(p);
		_exit(bits);
	}
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_REQUIRE_MSG(shmctl(id, IPC_RMID, NULL) == 0, "shmctl: %s",
	    strerror(errno));
	ATF_REQUIRE_MSG(WIFEXITED(status), "child did not exit: status %#x",
	    status);
	ATF_REQUIRE_MSG(WEXITSTATUS(status) != CHILD_SETUP_FAILED,
	    "child setup failed (label or an errno other than EACCES)");
	return (WEXITSTATUS(status));
}

ATF_TC_WITH_CLEANUP(allow_read_refuses_read_write_attach);
ATF_TC_HEAD(allow_read_refuses_read_write_attach, tc)
{
	atf_tc_set_md_var(tc, "descr", "an ALLOW naming read alone does not "
	    "admit a read-write shmat; a read-only shmat is admitted");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_abac");
	atf_tc_set_md_var(tc, "is.exclusive", "true");
}
ATF_TC_BODY(allow_read_refuses_read_write_attach, tc)
{
	int bits;

	(void)tc;
	save_state();
	/* First match: the read-write attach falls through to the deny. */
	add_rule(ABAC_ACTION_ALLOW, ABAC_OP_READ);
	add_rule(ABAC_ACTION_DENY, ABAC_OP_WRITE);
	enforce();
	bits = attach_from_labelled_child();
	ATF_CHECK_MSG((bits & CHILD_RW_REFUSED) != 0,
	    "read-write shmat was admitted by an allow naming read alone");
	ATF_CHECK_MSG((bits & CHILD_RO_REFUSED) == 0,
	    "read-only shmat was refused under an allow naming read");
}
ATF_TC_CLEANUP(allow_read_refuses_read_write_attach, tc)
{
	(void)tc;
	restore_state();
}

ATF_TC_WITH_CLEANUP(allow_read_write_admits_read_write_attach);
ATF_TC_HEAD(allow_read_write_admits_read_write_attach, tc)
{
	atf_tc_set_md_var(tc, "descr", "an ALLOW naming read and write admits "
	    "a read-write shmat ahead of a later deny");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_abac");
	atf_tc_set_md_var(tc, "is.exclusive", "true");
}
ATF_TC_BODY(allow_read_write_admits_read_write_attach, tc)
{
	int bits;

	(void)tc;
	save_state();
	add_rule(ABAC_ACTION_ALLOW, ABAC_OP_READ | ABAC_OP_WRITE);
	add_rule(ABAC_ACTION_DENY, ABAC_OP_WRITE);
	enforce();
	bits = attach_from_labelled_child();
	ATF_CHECK_MSG((bits & CHILD_RW_REFUSED) == 0,
	    "read-write shmat was refused under an allow naming both bits");
	ATF_CHECK_MSG((bits & CHILD_RO_REFUSED) == 0,
	    "read-only shmat was refused under an allow naming read");
}
ATF_TC_CLEANUP(allow_read_write_admits_read_write_attach, tc)
{
	(void)tc;
	restore_state();
}

ATF_TC_WITH_CLEANUP(deny_write_refuses_read_write_attach);
ATF_TC_HEAD(deny_write_refuses_read_write_attach, tc)
{
	atf_tc_set_md_var(tc, "descr", "a DENY naming write alone refuses a "
	    "read-write shmat (fail closed); a read-only shmat is admitted");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_abac");
	atf_tc_set_md_var(tc, "is.exclusive", "true");
}
ATF_TC_BODY(deny_write_refuses_read_write_attach, tc)
{
	int bits;

	(void)tc;
	save_state();
	add_rule(ABAC_ACTION_DENY, ABAC_OP_WRITE);
	enforce();
	bits = attach_from_labelled_child();
	ATF_CHECK_MSG((bits & CHILD_RW_REFUSED) != 0,
	    "read-write shmat was admitted past a deny naming write");
	ATF_CHECK_MSG((bits & CHILD_RO_REFUSED) == 0,
	    "read-only shmat was refused by a deny naming write alone");
}
ATF_TC_CLEANUP(deny_write_refuses_read_write_attach, tc)
{
	(void)tc;
	restore_state();
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, allow_read_refuses_read_write_attach);
	ATF_TP_ADD_TC(tp, allow_read_write_admits_read_write_attach);
	ATF_TP_ADD_TC(tp, deny_write_refuses_read_write_attach);
	return (atf_no_error());
}
