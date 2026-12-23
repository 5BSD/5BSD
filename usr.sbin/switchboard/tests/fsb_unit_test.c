/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Role-carrying helpers and instance names
 * (dq-supervision-follows-responsibility.md F-3.4, G-4, OQ-1, pin SB-8u):
 * svc_helper_role_carrying() and svc_instance_name() of unit_token.c, linked
 * alone, on synthetic slots.  Bundle index 1 is a System bundle, 2 an Apps
 * bundle.
 */

#include <sys/types.h>

#include <atf-c.h>
#include <string.h>

#include "switchboard.h"

#define	SYSTEM_BUNDLE	1
#define	APPS_BUNDLE	2

bool
bundle_registry_is_system(unsigned idx)
{

	return (idx == SYSTEM_BUNDLE);
}

int
svc_dq_status_read(pid_t pid, uint32_t *flagsp, uint64_t *qgidp)
{

	(void)pid;
	(void)flagsp;
	(void)qgidp;
	atf_tc_fail("no status read expected");
}

int
svc_launch_token_latch(struct svc_runtime *svc, uint64_t qgid)
{

	(void)svc;
	(void)qgid;
	atf_tc_fail("no latch expected");
}

static struct svc_runtime slot;

static struct svc_runtime *
helper(unsigned bundle)
{

	memset(&slot, 0, sizeof(slot));
	strlcpy(slot.manifest.label, "org.test.fsb/probe",
	    sizeof(slot.manifest.label));
	slot.manifest.is_helper = true;
	slot.owner_uid = (uid_t)-1;
	slot.bundle_idx = bundle;
	return (&slot);
}

ATF_TC_WITHOUT_HEAD(role_carrying);
ATF_TC_BODY(role_carrying, tc)
{
	struct svc_runtime *s;

	/* Core: a root-owned System bundle's control=core unit. */
	s = helper(SYSTEM_BUNDLE);
	s->manifest.management = SVC_MGMT_CORE;
	ATF_CHECK(svc_helper_role_carrying(s));
	/* Launch roles. */
	s = helper(SYSTEM_BUNDLE);
	s->manifest.roles = 1;
	ATF_CHECK(svc_helper_role_carrying(s));
	/* Declared attributes. */
	s = helper(APPS_BUNDLE);
	s->manifest.nanointments = 1;
	ATF_CHECK(svc_helper_role_carrying(s));
	/* System gates. */
	s = helper(APPS_BUNDLE);
	s->manifest.cap_system = 1;
	ATF_CHECK(svc_helper_role_carrying(s));
	/* ambient, in a System bundle. */
	s = helper(SYSTEM_BUNDLE);
	s->manifest.ambient = true;
	ATF_CHECK(svc_helper_role_carrying(s));
	/* An attribute set left on the domain by the bundle policy. */
	s = helper(APPS_BUNDLE);
	s->domain.anoint.n = 1;
	ATF_CHECK(svc_helper_role_carrying(s));
	s = helper(APPS_BUNDLE);
	s->domain.anoint.admin_rights = true;
	ATF_CHECK(svc_helper_role_carrying(s));

	/* The System role alone (OQ-1): allowed. */
	s = helper(SYSTEM_BUNDLE);
	ATF_CHECK(!svc_helper_role_carrying(s));
	/* A plain Apps helper. */
	s = helper(APPS_BUNDLE);
	ATF_CHECK(!svc_helper_role_carrying(s));
	/* ambient in an Apps bundle is cleared by svc_exec() (G-4 L3). */
	s = helper(APPS_BUNDLE);
	s->manifest.ambient = true;
	ATF_CHECK(!svc_helper_role_carrying(s));
	/* control=core outside a System bundle is not Core. */
	s = helper(APPS_BUNDLE);
	s->manifest.management = SVC_MGMT_CORE;
	ATF_CHECK(!svc_helper_role_carrying(s));
}

ATF_TC_WITHOUT_HEAD(instance_name);
ATF_TC_BODY(instance_name, tc)
{
	char buf[SVC_INSTANCE_NAME_MAX];
	struct svc_runtime *s;

	s = helper(APPS_BUNDLE);
	ATF_CHECK_STREQ("org.test.fsb/probe",
	    svc_instance_name(s, buf, sizeof(buf)));
	s->dq_gid = 17;
	ATF_CHECK_STREQ("org.test.fsb/probe@q17",
	    svc_instance_name(s, buf, sizeof(buf)));
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, role_carrying);
	ATF_TP_ADD_TC(tp, instance_name);
	return (atf_no_error());
}
