/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * responsibility.c — who a launched unit exists on behalf of.
 *
 * Every native unit runs in its own kernel coalition; the coalition carries a
 * permanent id and a set-once "responsible parent" edge
 * (COALITION_OP_SET_RESPONSIBLE).  This file decides the parent from the
 * launch context and records it, following the management model:
 *
 *   - a private helper, or a per-user unit requested by a unit of the same
 *     owner, is responsible to the REQUESTING UNIT's coalition;
 *   - a shared SYSTEM/CORE provider activated on demand by an arbitrary
 *     client answers for ITSELF (a client that happened to touch
 *     system.Crypto first does not own it; per-request attribution is the
 *     badge's job);
 *   - a boot-launched, operator-started, or adopted unit is responsible to
 *     SWITCHBOARD's own root coalition, so the chain ends at the system.
 *
 * The edge is attribution only: it never changes membership, signals, or
 * lifetime, and it is walkable from any process (ps -o coal,rcoal,rpid,
 * procstat coalition, OES events) back to a session or the system.
 *
 * The same decision names the unit's responsible PROCESS, which the kernel
 * keeps per process (responsibility_set(2); kernel-identity-and-
 * coalitions.md 3.4, dq-supervision-follows-responsibility.md R-D11):
 *
 *   - a private helper answers to the process that requested it, named by
 *     the audit token of the request's sender;
 *   - a per-user agent and a shared provider answer for themselves;
 *   - everything else (boot, operator start, rc, adoption) answers to
 *     switchboard.
 *
 * It is set on every launch after pdfork(2) and before the child executes
 * (svc_responsibility_attribute()).  A requester that is gone by then
 * cannot be named (ESRCH); the first launch for its request is then
 * switchboard's, and the launch audit record names the requester, unless
 * the requester was last seen supervised (attached to, or following, a
 * dq(4) queue) or never seen at all: switchboard never takes over a
 * supervised requester's helper (R-D10, Q5), and that launch fails.  A
 * later launch for the same request (a restart) also fails: nobody else
 * waits on a private helper.
 */

#include <sys/types.h>
#include <sys/capsicum.h>
#include <sys/procctl.h>
#include <sys/sysctl.h>

#include <bsm/audit.h>
#include <bsm/libbsm.h>
#include <channel.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include <dev/mac_capability/mac_capability_coalition_proto.h>

#include "switchboard.h"
#include "authority.h"

/*
 * Does `requester` manage `unit`, in the sense that a launch it caused is
 * its own doing rather than a shared service?  Mirrors
 * svc_management_check_class: a per-user unit belongs to its owner, a
 * helper belongs to whoever opened it, and SYSTEM/CORE providers belong to
 * no requester.
 */
static bool
requester_manages(const struct svc_runtime *unit,
    const struct svc_runtime *requester)
{

	if (unit->manifest.is_helper)
		return (true);
	if (unit->manifest.management == SVC_MGMT_USER)
		return (unit->owner_uid != (uid_t)-1 &&
		    requester->owner_uid == unit->owner_uid);
	return (false);
}

static int
dup_parent(int fd)
{

	if (fd < 0)
		return (-1);
	return (fcntl(fd, F_DUPFD_CLOEXEC, 0));
}

/*
 * Forget the coalition edge only (a parent coalition that is gone): the
 * responsible process decided with it stays.
 */
static void
responsibility_coalition_clear(struct svc_responsible *r)
{

	if (r->parent_fd >= 0)
		(void)close(r->parent_fd);
	r->parent_fd = -1;
	r->kind = SVC_RESP_UNSET;
	memset(r->label, 0, sizeof(r->label));
	r->uid = 0;
	r->owner_uid = 0;
	r->parent_id = 0;
}

void
svc_responsibility_clear(struct svc_runtime *svc)
{

	if (svc->responsible.parent_fd >= 0)
		(void)close(svc->responsible.parent_fd);
	memset(&svc->responsible, 0, sizeof(svc->responsible));
	svc->responsible.parent_fd = -1;
}

void
svc_responsibility_decide(struct svc_runtime *unit,
    const struct svc_runtime *requester,
    const struct svc_domain *session)
{
	struct svc_responsible *r = &unit->responsible;

	svc_responsibility_clear(unit);
	/* The process (R-D11); the coalition edge follows. */
	if (requester != NULL)
		r->proc = unit->manifest.is_helper ? SVC_PRESP_REQUESTER :
		    SVC_PRESP_SELF;
	else if (session != NULL)
		r->proc = SVC_PRESP_SELF;
	else
		r->proc = SVC_PRESP_SWITCHBOARD;
	if (requester != NULL) {
		if (requester_manages(unit, requester) &&
		    requester->coalition_fd >= 0) {
			r->parent_fd = dup_parent(requester->coalition_fd);
			if (r->parent_fd >= 0) {
				r->kind = SVC_RESP_UNIT;
				r->owner_uid = requester->owner_uid;
				strlcpy(r->label, requester->manifest.label,
				    sizeof(r->label));
				r->parent_id = requester->coalition_id;
				return;
			}
			syslog(LOG_NOTICE, "responsibility: %s: cannot hold "
			    "%s's coalition (%m); rooting the unit itself",
			    unit->manifest.label, requester->manifest.label);
		}
		r->kind = SVC_RESP_SELF;
		return;
	}
	if (session != NULL) {
		/* A software grant is not evidence of a login-session coalition. */
		r->kind = SVC_RESP_SELF;
		return;
	}
	/* Boot, operator start, adoption: the system (id 0 = no root minted). */
	if (sd.root_coalition_fd >= 0 && sd.root_coalition_id != 0) {
		r->parent_fd = dup_parent(sd.root_coalition_fd);
		if (r->parent_fd >= 0) {
			r->kind = SVC_RESP_SWITCHBOARD;
			r->parent_id = sd.root_coalition_id;
			return;
		}
	}
	r->kind = SVC_RESP_SELF;
}

/*
 * procctl(2) PROC_DQ_STATUS of pid: 0 with its flags and queue id, or -1
 * with errno.  Switchboard may read any process's status (launch-grant role
 * CAP_AUTH_ROLE_RESPONSIBILITY: p_cansee).  The launch token's supervision
 * check (unit_token.c) reads a unit's own pid this way; the pid is kept from
 * reuse by switchboard's process descriptor of it.
 */
int
svc_dq_status_read(pid_t pid, uint32_t *flagsp, uint64_t *qgidp)
{
	struct procctl_dq_status st;

	memset(&st, 0, sizeof(st));
	if (procctl(P_PID, pid, PROC_DQ_STATUS, &st) != 0)
		return (-1);
	*flagsp = st.flags;
	*qgidp = st.qgid;
	return (0);
}

/*
 * Whether the process pid and uniqueid name is attached to, or follows, a
 * dq(4) queue (dq-supervision-follows-responsibility.md F-3.2): 1 with the
 * queue's id in *qgidp, or 0 with *qgidp 0, from procctl(2) PROC_DQ_STATUS
 * by its pid, believed only when the pid still names the same process
 * afterwards (its uniqueid, never reused), so the answer is about that
 * process and not one that took the pid later; -1 when that cannot be read
 * (the process is gone).
 */
int
svc_requester_dq_status(pid_t pid, uint64_t uniqueid, uint64_t *qgidp)
{
	audit_token_t tok;
	uint64_t qgid;
	uint32_t flags;

	*qgidp = 0;
	if (pid <= 0 || uniqueid == 0 ||
	    svc_dq_status_read(pid, &flags, &qgid) != 0 ||
	    audit_token_get(-1, pid, AUDIT_TOKEN_MAY_EXIT, &tok) != 0 ||
	    audit_token_to_uniqueid(tok) != uniqueid)
		return (-1);
	if ((flags & (PROC_DQ_ATTACHED | PROC_DQ_FOLLOW)) == 0)
		return (0);
	*qgidp = qgid;
	return (1);
}

/* R2's form: 1 supervised, 0 not, -1 unreadable. */
static int
requester_state(pid_t pid, uint64_t uniqueid)
{
	uint64_t qgid;

	return (svc_requester_dq_status(pid, uniqueid, &qgid));
}

/*
 * Record who requested a private helper, from the request's kernel stamp:
 * its pid and uniqueid, its audit token read by pid while that pid is still
 * the same process (uniqueid), and whether it is supervised.  A request
 * without a stamp names nobody, and the launch is switchboard's.
 */
void
svc_responsibility_requester(struct svc_runtime *unit,
    const struct channel_message *request)
{
	struct svc_responsible *r = &unit->responsible;
	const struct channel_process_identity *pi;
	audit_token_t tok;

	if (r->proc != SVC_PRESP_REQUESTER)
		return;
	r->have_requester_token = false;
	r->requester_supervised = false;
	r->requester_launches = 0;
	pi = request != NULL ? channel_message_process(request) : NULL;
	if (pi == NULL || pi->uniqueid == 0) {
		syslog(LOG_NOTICE, "responsibility: %s: the request names no "
		    "process; the launch is switchboard's",
		    unit->manifest.label);
		r->proc = SVC_PRESP_SWITCHBOARD;
		return;
	}
	r->requester_pid = pi->pid;
	r->requester_uniqueid = pi->uniqueid;
	/* An exiting requester still names itself; the kernel decides. */
	if (audit_token_get(-1, pi->pid, AUDIT_TOKEN_MAY_EXIT, &tok) == 0 &&
	    audit_token_to_uniqueid(tok) == pi->uniqueid) {
		r->requester_token = tok;
		r->have_requester_token = true;
	}
	/* Never read counts as supervised: never replaced by switchboard. */
	r->requester_supervised = requester_state(pi->pid, pi->uniqueid) != 0;
}

/*
 * Set the responsible process of the child pd_fd names, which has not
 * executed (its launch gate is closed), as decided.  The requester's
 * supervision is read again first while it lives.  A requester the kernel
 * cannot name (ESRCH: gone, or gone before switchboard read its token) is
 * replaced by switchboard on the first launch for its request, unless it
 * was last seen supervised; on a later launch (a restart) the launch
 * fails.  Any other failure fails the launch: a child that is not
 * attributed as decided would answer to switchboard's own launcher, and a
 * supervised requester's helper would run unsupervised.  0, or -1 with
 * errno.
 */
int
svc_responsibility_attribute(struct svc_runtime *svc, int pd_fd)
{
	struct svc_responsible *r = &svc->responsible;
	audit_token_t own;
	int rc;

	r->requester_gone = false;
	switch (r->proc) {
	case SVC_PRESP_SELF:
		rc = responsibility_set(pd_fd, NULL, 0);
		break;
	case SVC_PRESP_REQUESTER:
		r->requester_launches++;
		rc = -1;
		errno = ESRCH;
		if (r->have_requester_token) {
			int st = requester_state(r->requester_pid,
			    r->requester_uniqueid);

			if (st != -1)
				r->requester_supervised = st != 0;
			rc = responsibility_set(pd_fd, &r->requester_token, 0);
		}
		if (rc == 0 || errno != ESRCH)
			break;
		if (r->requester_supervised || r->requester_launches > 1) {
			syslog(LOG_ERR, "responsibility: %s: requester pid %d "
			    "uniqueid %ju is gone; not launched on its behalf "
			    "(%s)", svc->manifest.label, (int)r->requester_pid,
			    (uintmax_t)r->requester_uniqueid,
			    r->requester_supervised ? "supervised" :
			    "a restart");
			errno = ESRCH;
			return (-1);
		}
		syslog(LOG_NOTICE, "responsibility: %s: requester pid %d "
		    "uniqueid %ju is gone; the launch is switchboard's",
		    svc->manifest.label, (int)r->requester_pid,
		    (uintmax_t)r->requester_uniqueid);
		r->requester_gone = true;
		/* FALLTHROUGH */
	case SVC_PRESP_SWITCHBOARD:
	default:
		rc = audit_token_get(-1, 0, 0, &own);
		if (rc == 0)
			rc = responsibility_set(pd_fd, &own, 0);
		break;
	}
	if (rc != 0) {
		int error = errno;

		syslog(LOG_ERR, "responsibility: %s: responsibility_set: %m",
		    svc->manifest.label);
		errno = error;
	}
	return (rc);
}

/*
 * After the attribution of a helper launched for a requester, while the
 * child still waits at its launch gate, check that the child follows what it
 * must (dq-supervision-follows-responsibility.md F-3.5, G-3).  Read only for
 * a launch attributed to its requester (SVC_PRESP_REQUESTER).
 *   - The child follows queue G: the slot's key is G.  A key-0 slot that
 *     gains a follow (the requester was attached between its request and
 *     the gate) is checked for roles first: a role-carrying helper fails
 *     the launch (EPERM).  A key that changes is logged: over-supervision,
 *     never under (residual R-5).
 *   - The child follows nothing while its requester was last seen
 *     supervised: the launch fails (EPERM), so a supervised requester's
 *     helper never runs unsupervised (whatever the follow's own rules did).
 *   - The child follows nothing for an unsupervised requester: key 0.
 * 0, or -1 with errno (the launch fails).
 */
int
svc_responsibility_verify(struct svc_runtime *svc, pid_t pid)
{
	struct svc_responsible *r = &svc->responsible;
	char before[SVC_INSTANCE_NAME_MAX];
	uint64_t qgid;
	uint32_t flags;

	if (r->proc != SVC_PRESP_REQUESTER)
		return (0);
	if (svc_dq_status_read(pid, &flags, &qgid) != 0) {
		syslog(LOG_ERR, "responsibility: %s: status of pid %d: %m",
		    svc->manifest.label, (int)pid);
		return (-1);
	}
	if ((flags & PROC_DQ_FOLLOW) == 0) {
		if (r->requester_supervised) {
			syslog(LOG_ERR, "responsibility: %s: helper for a "
			    "supervised requester would run unsupervised",
			    svc->manifest.label);
			errno = EPERM;
			return (-1);
		}
		return (0);
	}
	if (qgid == svc->dq_gid)
		return (0);
	if (svc->dq_gid == 0 && svc_helper_role_carrying(svc)) {
		syslog(LOG_ERR, "responsibility: %s: role-carrying helper would "
		    "follow queue %ju without its roles; not launched",
		    svc->manifest.label, (uintmax_t)qgid);
		errno = EPERM;
		return (-1);
	}
	(void)svc_instance_name(svc, before, sizeof(before));
	svc->dq_gid = qgid;
	syslog(LOG_NOTICE, "responsibility: re-keyed %s to @q%ju", before,
	    (uintmax_t)qgid);
	return (0);
}

/*
 * The responsible process as the launch record names it: "self",
 * "switchboard", or "requester:<pid>:<uniqueid>", with
 * " requester_gone=<pid>:<uniqueid>" when that requester was replaced.
 */
const char *
svc_responsibility_process_name(const struct svc_responsible *r, char *buf,
    size_t len)
{

	switch (r->proc) {
	case SVC_PRESP_SELF:
		(void)strlcpy(buf, "self", len);
		break;
	case SVC_PRESP_REQUESTER:
		if (r->requester_gone)
			(void)snprintf(buf, len,
			    "switchboard requester_gone=%d:%ju",
			    (int)r->requester_pid,
			    (uintmax_t)r->requester_uniqueid);
		else
			(void)snprintf(buf, len, "requester:%d:%ju",
			    (int)r->requester_pid,
			    (uintmax_t)r->requester_uniqueid);
		break;
	case SVC_PRESP_SWITCHBOARD:
	default:
		(void)strlcpy(buf, "switchboard", len);
		break;
	}
	return (buf);
}

/*
 * Does this unit's launch constraint allow the party that is about to be
 * recorded as responsible for it?  An empty constraint allows anyone.  The
 * token vocabulary is the one svc_responsibility_name() prints and
 * libcapbundle validates: self, switchboard, session, session:uid=<n>,
 * bundle (any unit of this unit's own bundle), or a full unit label.
 */
bool
svc_responsible_allowed_scoped(const struct svc_manifest *m, uid_t owner_uid,
    const struct svc_responsible *r)
{
	char uidtok[32];
	unsigned i;

	if (m->nlaunch_responsible == 0)
		return (true);
	(void)snprintf(uidtok, sizeof(uidtok), "session:uid=%u",
	    (unsigned)r->uid);
	for (i = 0; i < m->nlaunch_responsible; i++) {
		const char *t = m->launch_responsible[i];

		switch (r->kind) {
		case SVC_RESP_SELF:
			if (strcmp(t, "self") == 0)
				return (true);
			break;
		case SVC_RESP_SWITCHBOARD:
			if (strcmp(t, "switchboard") == 0)
				return (true);
			break;
		case SVC_RESP_SESSION:
			if (strcmp(t, "session") == 0 ||
			    strcmp(t, uidtok) == 0)
				return (true);
			break;
		case SVC_RESP_UNIT:
			if (r->owner_uid != owner_uid)
				break;
			if (strcmp(t, r->label) == 0)
				return (true);
			if (strcmp(t, "bundle") == 0) {
				const char *a = strchr(m->label, '/');
				const char *b = strchr(r->label, '/');
				size_t la = a != NULL ?
				    (size_t)(a - m->label) : strlen(m->label);
				size_t lb = b != NULL ?
				    (size_t)(b - r->label) : strlen(r->label);

				if (la != 0 && la == lb &&
				    strncmp(m->label, r->label, la) == 0)
					return (true);
			}
			break;
		case SVC_RESP_UNSET:
		default:
			break;
		}
	}
	return (false);
}

const char *
svc_responsibility_name(const struct svc_responsible *r, char *buf,
    size_t len)
{

	switch (r->kind) {
	case SVC_RESP_SELF:
		return ("self");
	case SVC_RESP_SWITCHBOARD:
		return ("switchboard");
	case SVC_RESP_UNIT:
		return (r->label);
	case SVC_RESP_SESSION:
		(void)snprintf(buf, len, "session:uid=%u", (unsigned)r->uid);
		return (buf);
	default:
		return ("unset");
	}
}

/*
 * Record the decided parent on a freshly minted coalition and learn both
 * ids.  Best-effort: attribution must never fail a launch.  A parent whose
 * coalition is gone (EBADF/ESRCH) degrades to a self-root, logged.
 */
void
svc_responsibility_apply(struct svc_runtime *svc, int coalition_fd)
{
	struct coalition_stat_reply sr;
	struct svc_responsible *r = &svc->responsible;
	char nbuf[64];
	int rc;

	svc->coalition_id = 0;
	if (coalition_fd < 0)
		return;
	if (r->kind == SVC_RESP_UNSET)
		svc_responsibility_decide(svc, NULL, NULL);
	if (r->kind == SVC_RESP_SELF || r->parent_fd < 0)
		rc = mac_cap_coalition_set_responsible(coalition_fd, -1,
		    COALITION_RESP_SELF);
	else {
		rc = mac_cap_coalition_set_responsible(coalition_fd,
		    r->parent_fd, 0);
		if (rc != 0) {
			syslog(LOG_NOTICE, "responsibility: %s: parent %s "
			    "unavailable (%m); rooting the unit itself",
			    svc->manifest.label,
			    svc_responsibility_name(r, nbuf, sizeof(nbuf)));
			responsibility_coalition_clear(r);
			r->kind = SVC_RESP_SELF;
			rc = mac_cap_coalition_set_responsible(coalition_fd,
			    -1, COALITION_RESP_SELF);
		}
	}
	if (rc != 0)
		syslog(LOG_WARNING, "responsibility: %s: set_responsible: %m",
		    svc->manifest.label);
	if (mac_cap_coalition_stat(coalition_fd, &sr) != 0) {
		syslog(LOG_WARNING, "responsibility: %s: coalition stat: %m",
		    svc->manifest.label);
		return;
	}
	svc->coalition_id = sr.id;
	r->parent_id = sr.responsible_id;
	syslog(LOG_INFO, "service %s: coalition %ju responsible to %s (%ju)",
	    svc->manifest.label, (uintmax_t)sr.id,
	    svc_responsibility_name(r, nbuf, sizeof(nbuf)),
	    (uintmax_t)sr.responsible_id);
}

/*
 * Coalition ids are unique for one boot only (a kernel counter).  Pair them
 * with the kernel's boot id so a record from one boot can never be confused
 * with the same number from another.  Hex, 32 chars; "unknown" if the
 * sysctl is unavailable.
 */
const char *
svc_boot_id(char *buf, size_t len)
{
	static const char hex[] = "0123456789abcdef";
	unsigned char id[16];
	size_t n = sizeof(id), i;

	if (len < 2 * sizeof(id) + 1 ||
	    sysctlbyname("kern.boot_id", id, &n, NULL, 0) == -1 ||
	    n != sizeof(id)) {
		(void)strlcpy(buf, "unknown", len);
		return (buf);
	}
	for (i = 0; i < sizeof(id); i++) {
		buf[2 * i] = hex[id[i] >> 4];
		buf[2 * i + 1] = hex[id[i] & 0xf];
	}
	buf[2 * sizeof(id)] = '\0';
	return (buf);
}

/*
 * The system's attribution root: a member-less, self-rooted coalition with
 * no termination signal, held for switchboard's lifetime.
 */
int
svc_responsibility_root_init(void)
{
	struct coalition_stat_reply sr;
	int fd, error;

	sd.root_coalition_fd = -1;
	sd.root_coalition_id = 0;
	fd = mac_cap_create_coalition();
	if (fd == -1)
		return (-1);
	if (cap_clofork_limit(fd, CAP_CLOFORK_LOCKED) == -1 ||
	    cap_cloexec_limit(fd, CAP_CLOEXEC_LOCKED) == -1 ||
	    mac_cap_coalition_set_signal(fd, 0) != 0 ||
	    mac_cap_coalition_set_responsible(fd, -1, COALITION_RESP_SELF) != 0 ||
	    mac_cap_coalition_stat(fd, &sr) != 0) {
		error = errno;
		(void)close(fd);
		errno = error;
		return (-1);
	}
	sd.root_coalition_fd = fd;
	sd.root_coalition_id = sr.id;
	{
		char bid[40];

		syslog(LOG_NOTICE, "responsibility: boot %s root coalition %ju",
		    svc_boot_id(bid, sizeof(bid)), (uintmax_t)sr.id);
	}
	return (0);
}

/* Legacy global callers do not select arbitrary personal identities. */
bool
svc_responsible_allowed(const struct svc_manifest *m,
    const struct svc_responsible *r)
{
	return (svc_responsible_allowed_scoped(m, (uid_t)-1, r));
}
