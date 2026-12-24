/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * unit_token.c — the launch token (dq-supervision-follows-responsibility.md
 * F-1, G-1).
 *
 * A dq(4) attach strips a process's software authority (D336), so a
 * supervised unit's messages on its unit channel carry no authority stamp
 * and svc_request() could not tell them from anybody's.  The kernel still
 * stamps every channel(4) message with the sender's audit token
 * (chan_stamp.cs_token).  Switchboard reads the child's token through its own
 * process descriptor while the child waits at the launch gate, before it runs
 * anything of its own, and admits a message without an authority stamp only
 * when its token names that process (uniqueid, never reused within a boot),
 * in the jail it was launched in, running the launch image (the first
 * post-exec execgen seen, never the pre-exec one), and only once that process
 * is attached to, or follows, a dq(4) queue.  A message admitted that way is
 * served with no grants: the anonymous domain for a LOOKUP, the unit's kind
 * and uid with no attributes for a HELPER_OPEN (G-2).
 *
 * Kept in its own file, with the dq(4) status read and the latch's helper
 * policy supplied by the rest of switchboard, so that unit_token_test can link
 * it alone.
 */

#include <sys/types.h>
#include <sys/procctl.h>

#include <bsm/libbsm.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <syslog.h>

#include "switchboard.h"

/*
 * Record the launch token of the child pd_fd names, which waits at its
 * launch gate: its uniqueid, its pre-exec execgen and its jail.  Called once
 * per launch, after pdfork(2) and before the gate opens.  0, or -1 with
 * errno (the launch fails: a launch without a token could not be told from
 * anybody once supervised).
 */
int
svc_launch_token_record(struct svc_runtime *svc, int pd_fd)
{
	audit_token_t t;

	svc_launch_token_clear(svc);
	if (audit_token_get(pd_fd, 0, 0, &t) == -1)
		return (-1);
	svc->launch_uniqueid = audit_token_to_uniqueid(t);
	svc->launch_execgen_fork = audit_token_to_execgen(t);
	svc->launch_jid = audit_token_to_jid(t);
	if (svc->launch_uniqueid == 0) {
		svc_launch_token_clear(svc);
		errno = ESRCH;
		return (-1);
	}
	return (0);
}

/*
 * The image check, on both paths (G-1): the sender is the launched process,
 * in the jail it was launched in, running the launch image.  The first
 * post-exec execgen seen is latched as the launch image's.  0, or EACCES.
 */
int
svc_launch_token_image(struct svc_runtime *svc, const audit_token_t *t)
{
	uint64_t eg;

	if (svc->launch_uniqueid == 0 ||
	    audit_token_to_uniqueid(*t) != svc->launch_uniqueid ||
	    audit_token_to_jid(*t) != svc->launch_jid)
		return (EACCES);
	eg = audit_token_to_execgen(*t);
	/* The pre-exec child runs switchboard's code and never speaks. */
	if (eg == 0 || eg == svc->launch_execgen_fork)
		return (EACCES);
	if (svc->launch_execgen == 0) {
		svc->launch_execgen = eg;	/* the launch image */
		syslog(LOG_INFO, "service %s: launch token latched (uniqueid "
		    "%ju execgen %ju)", svc->manifest.label,
		    (uintmax_t)svc->launch_uniqueid, (uintmax_t)eg);
		return (0);
	}
	return (eg == svc->launch_execgen ? 0 : EACCES);
}

/*
 * Lookup metadata is not a grant. The broker supplies the recorded-main bit;
 * the provider must bind every request's kernel token to these identities and the lookup prison.
 * imageid alone cannot do this: a fork shares the credential's imageid.
 */
bool
svc_launch_client_identity(struct svc_runtime *svc, const audit_token_t *token,
    uint64_t imageid, uint64_t *uniqueid, uint64_t *execgen, int32_t *prison)
{

	*uniqueid = *execgen = 0;
	*prison = 0;
	if (token == NULL || imageid == 0 ||
	    audit_token_to_imageid(*token) != imageid)
		return (false);
	*uniqueid = audit_token_to_uniqueid(*token);
	*execgen = audit_token_to_execgen(*token);
	if (*uniqueid == 0 || *execgen == 0) {
		*uniqueid = *execgen = 0;
		return (false);
	}
	*prison = audit_token_to_jid(*token);
	return (svc != NULL && svc_launch_token_image(svc, token) == 0);
}

/*
 * The supervision check of the token path (G-1, H2): 0 when the launched
 * process is attached to, or follows, a dq(4) queue; EACCES otherwise, with
 * nothing latched.  The status is read once per launch in the normal case:
 * an attachment lasts for the life of the process, and a dead binding still
 * reports ATTACHED.  The first success runs svc_launch_token_latch() (the
 * helper re-key and its role check, G-3, H-2), which may refuse.
 */
int
svc_launch_token_supervised(struct svc_runtime *svc)
{
	uint64_t qgid;
	uint32_t flags;
	int error;

	if (svc->launch_supervised)
		return (0);
	/* Refused once (H-2): no further status read or log line. */
	if (svc->launch_refused)
		return (EACCES);
	if (svc->pid <= 0 || svc_dq_status_read(svc->pid, &flags, &qgid) != 0 ||
	    (flags & (PROC_DQ_ATTACHED | PROC_DQ_FOLLOW)) == 0)
		return (EACCES);
	error = svc_launch_token_latch(svc, qgid);
	if (error != 0) {
		svc->launch_refused = true;
		return (error);
	}
	svc->launch_supervised = true;
	return (0);
}

/*
 * The unit's discovery scope without its grants (G-2, HELPER_OPEN by token):
 * the domain kind and uid switchboard gave the unit, no attributes, no
 * authority identity, and the request's sender from the token.
 */
void
svc_domain_unattested(const struct svc_runtime *svc, const audit_token_t *t,
    struct svc_domain *out)
{

	*out = svc->domain;
	memset(&out->anoint, 0, sizeof(out->anoint));
	out->authority_issuer = 0;
	out->authority_identity = 0;
	out->request_uniqueid = audit_token_to_uniqueid(*t);
	out->request_imageid = audit_token_to_imageid(*t);
}

/*
 * The domain svc_authority_resolve() gives a sender with no authority stamp
 * (kind USER, uid -1, no attributes, no identity), with the request's sender
 * from the token (G-2, LOOKUP by token): what the unit's own line answers an
 * unstamped lookup.
 */
void
svc_domain_anonymous(const audit_token_t *t, struct svc_domain *out)
{

	memset(out, 0, sizeof(*out));
	out->kind = SVC_DOMAIN_USER;
	out->uid = (uid_t)-1;
	out->request_uniqueid = audit_token_to_uniqueid(*t);
	out->request_imageid = audit_token_to_imageid(*t);
}

/*
 * Would this private helper run without something its launch grants it, if
 * it ran followed or attached (dq-supervision-follows-responsibility.md
 * F-3.4, G-4, owner answer OQ-1)?  A supervised exec selects no software
 * authority (D336), so a helper whose grant or authority record carries more
 * than the System role would run without what it declared.  Read from what
 * svc_authority_issue_application() would put in its grant and record:
 *   - Core (svc_authority_core(): a root-owned System bundle's control=core
 *     unit);
 *   - manifest launch roles (refused for helpers at verify already; a
 *     backstop);
 *   - software attributes: declared anointments, system gates, `ambient` (a
 *     System bundle only: svc_exec() clears it for every other bundle), or
 *     an attribute set left on the unit's domain by its bundle policy.
 * The System role alone (any System-bundle unit) is not role-carrying: it
 * only makes the launch fail-open for OES, and a followed exec is attached.
 */
bool
svc_helper_role_carrying(const struct svc_runtime *svc)
{
	const struct svc_manifest *m = &svc->manifest;
	bool system_bundle = bundle_registry_is_system(svc->bundle_idx);

	/* Must stay identical to svc_authority_core() (authority.c). */
	if (svc->owner_uid == (uid_t)-1 && system_bundle &&
	    m->management == SVC_MGMT_CORE)
		return (true);
	if (m->roles != 0)
		return (true);
	if (m->nanointments != 0 || m->cap_system != 0)
		return (true);
	if (m->ambient && system_bundle)
		return (true);
	return (svc->domain.anoint.n != 0 || svc->domain.anoint.all ||
	    svc->domain.anoint.admin_rights);
}
