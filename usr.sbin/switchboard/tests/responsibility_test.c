/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * responsibility_test — the responsible-parent decision (responsibility.c)
 * against the management model, plus the apply path's degradation, with the
 * kernel coalition calls stubbed; and the responsible-process decision and
 * its attribution (kernel identity R2), with responsibility_set(2) and the
 * request's stamp stubbed and the token reads real (this test process).
 */

#include <sys/types.h>
#include <sys/procctl.h>
#include <sys/stat.h>

#include <bsm/audit.h>
#include <bsm/audit_token_internal.h>
#include <bsm/libbsm.h>
#include <channel.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <dev/mac_capability/mac_capability_coalition_proto.h>

#include "switchboard.h"
#include "authority.h"

struct switchboard_state sd;

/* --- stubs: the pieces responsibility.c reaches --- */

static int set_resp_calls, set_resp_parent, set_resp_status;
static uint32_t set_resp_flags;
static int stat_status;
static uint64_t stat_id = 700, stat_rid = 600;

int
mac_cap_coalition_set_responsible(int coalition_fd, int parent_fd,
    uint32_t flags)
{

	(void)coalition_fd;
	set_resp_calls++;
	set_resp_parent = parent_fd;
	set_resp_flags = flags;
	if (set_resp_status != 0 && parent_fd >= 0) {
		errno = set_resp_status;
		return (set_resp_status);
	}
	return (0);
}

int
mac_cap_coalition_stat(int coalition_fd, struct coalition_stat_reply *sr)
{

	(void)coalition_fd;
	memset(sr, 0, sizeof(*sr));
	if (stat_status != 0) {
		errno = stat_status;
		return (stat_status);
	}
	sr->id = stat_id;
	sr->responsible_id = stat_rid;
	return (0);
}

int
mac_cap_coalition_set_signal(int coalition_fd, int sig)
{

	(void)coalition_fd;
	(void)sig;
	return (0);
}

int
mac_cap_create_coalition(void)
{

	errno = ENODEV;
	return (-1);
}

/* FSB: the re-key (execute.c), reached only by the helper verify. */
static int rekey_calls;

void
svc_rekey(struct svc_runtime *svc, uint64_t dq_gid)
{

	rekey_calls++;
	svc->dq_gid = dq_gid;
}

/* FSB: the role rule (unit_token.c), reached only by the helper verify. */
static bool role_carrying;

bool
svc_helper_role_carrying(const struct svc_runtime *svc)
{

	(void)svc;
	return (role_carrying);
}

/*
 * FSB: the child's supervision as the helper verify reads it
 * (PROC_DQ_STATUS).  While dq_armed, the answer is dq_errno, or dq_flags and
 * dq_qgid; every other call, and every case that does not arm it, reaches
 * the kernel.
 */
int	__sys_procctl(idtype_t, id_t, int, void *);

static bool dq_armed;
static int dq_calls, dq_errno;
static pid_t dq_pid;
static uint32_t dq_flags;
static uint64_t dq_qgid;

int
procctl(idtype_t idtype, id_t id, int cmd, void *data)
{
	struct procctl_dq_status *st = data;

	if (!dq_armed || cmd != PROC_DQ_STATUS)
		return (__sys_procctl(idtype, id, cmd, data));
	dq_calls++;
	dq_pid = (pid_t)id;
	if (dq_errno != 0) {
		errno = dq_errno;
		return (-1);
	}
	st->flags = dq_flags;
	st->qgid = dq_qgid;
	return (0);
}

/*
 * responsibility_set(2): the calls switchboard made (target, whether resp
 * was NULL, and its uniqueid) and, per call, the errno to answer (0 for
 * success).
 */
#define	RS_MAX	4
static int rs_calls;
static int rs_pd[RS_MAX];
static bool rs_null[RS_MAX];
static uint64_t rs_uniqueid[RS_MAX];
static int rs_errno[RS_MAX];

int
responsibility_set(int pd, const audit_token_t *resp, int flags)
{
	int i = rs_calls++;

	ATF_REQUIRE(i < RS_MAX);
	ATF_REQUIRE_EQ(flags, 0);
	rs_pd[i] = pd;
	rs_null[i] = resp == NULL;
	rs_uniqueid[i] = resp != NULL ?
	    resp->__at_w[AUDIT_TOKEN_W_UNIQUEID] : 0;
	if (rs_errno[i] != 0) {
		errno = rs_errno[i];
		return (-1);
	}
	return (0);
}

static void
rs_reset(void)
{

	rs_calls = 0;
	memset(rs_errno, 0, sizeof(rs_errno));
}

/* The request's stamp, as libchannel reports it. */
static struct channel_process_identity stamp_process;

const struct channel_process_identity *
channel_message_process(const struct channel_message *m)
{

	return (m != NULL ? &stamp_process : NULL);
}

/* This process's uniqueid, from its own token. */
static uint64_t
own_uniqueid(void)
{
	audit_token_t tok;

	ATF_REQUIRE_EQ(0, audit_token_get(-1, 0, 0, &tok));
	return (audit_token_to_uniqueid(tok));
}

/* --- helpers --- */

static void
unit_init(struct svc_runtime *u, const char *label, int mgmt, uid_t owner)
{

	memset(u, 0, sizeof(*u));
	svc_runtime_init_fds(u);
	strlcpy(u->manifest.label, label, sizeof(u->manifest.label));
	u->manifest.management = mgmt;
	u->owner_uid = owner;
}

/* A real, distinct descriptor to stand in for a coalition fd. */
static int
some_fd(void)
{
	int fd = open("/dev/null", O_RDONLY);

	ATF_REQUIRE(fd >= 0);
	return (fd);
}

static bool
same_file(int a, int b)
{
	struct stat sa, sb;

	return (a >= 0 && b >= 0 && fstat(a, &sa) == 0 &&
	    fstat(b, &sb) == 0 && sa.st_dev == sb.st_dev &&
	    sa.st_ino == sb.st_ino);
}

/* --- decide --- */

ATF_TC_WITHOUT_HEAD(helper_is_responsible_to_requester);
ATF_TC_BODY(helper_is_responsible_to_requester, tc)
{
	struct svc_runtime req, unit;

	unit_init(&req, "app/main", SVC_MGMT_SYSTEM, (uid_t)-1);
	req.coalition_fd = some_fd();
	req.coalition_id = 41;
	unit_init(&unit, "app/helper", SVC_MGMT_SYSTEM, (uid_t)-1);
	unit.manifest.is_helper = true;

	svc_responsibility_decide(&unit, &req, NULL);
	ATF_CHECK_EQ(unit.responsible.kind, SVC_RESP_UNIT);
	ATF_CHECK_STREQ(unit.responsible.label, "app/main");
	ATF_CHECK_EQ(unit.responsible.parent_id, 41);
	/* An owned dup of the requester's coalition fd, close-on-exec. */
	ATF_CHECK(unit.responsible.parent_fd >= 0);
	ATF_CHECK(unit.responsible.parent_fd != req.coalition_fd);
	ATF_CHECK(same_file(unit.responsible.parent_fd, req.coalition_fd));
	ATF_CHECK(fcntl(unit.responsible.parent_fd, F_GETFD) & FD_CLOEXEC);
	svc_responsibility_clear(&unit);
	ATF_CHECK_EQ(unit.responsible.parent_fd, -1);
	ATF_CHECK_EQ(unit.responsible.kind, SVC_RESP_UNSET);
}

ATF_TC_WITHOUT_HEAD(shared_provider_roots_itself);
ATF_TC_BODY(shared_provider_roots_itself, tc)
{
	struct svc_runtime req, unit;

	unit_init(&req, "user/agent", SVC_MGMT_USER, 1001);
	req.coalition_fd = some_fd();
	/* SYSTEM and CORE providers answer for themselves, whoever asked. */
	unit_init(&unit, "system.Crypto", SVC_MGMT_SYSTEM, (uid_t)-1);
	svc_responsibility_decide(&unit, &req, NULL);
	ATF_CHECK_EQ(unit.responsible.kind, SVC_RESP_SELF);
	ATF_CHECK_EQ(unit.responsible.parent_fd, -1);

	unit_init(&unit, "core.Filesystem", SVC_MGMT_CORE, (uid_t)-1);
	svc_responsibility_decide(&unit, &req, NULL);
	ATF_CHECK_EQ(unit.responsible.kind, SVC_RESP_SELF);
	ATF_CHECK_EQ(unit.responsible.parent_fd, -1);
}

ATF_TC_WITHOUT_HEAD(user_unit_follows_owner);
ATF_TC_BODY(user_unit_follows_owner, tc)
{
	struct svc_runtime req, unit;

	unit_init(&req, "user/agent", SVC_MGMT_USER, 1001);
	req.coalition_fd = some_fd();
	req.coalition_id = 9;
	/* Same owner: the requester is responsible. */
	unit_init(&unit, "user/worker", SVC_MGMT_USER, 1001);
	svc_responsibility_decide(&unit, &req, NULL);
	ATF_CHECK_EQ(unit.responsible.kind, SVC_RESP_UNIT);
	ATF_CHECK_EQ(unit.responsible.parent_id, 9);
	svc_responsibility_clear(&unit);
	/* Different owner: not this requester's doing. */
	unit_init(&unit, "user/worker", SVC_MGMT_USER, 1002);
	svc_responsibility_decide(&unit, &req, NULL);
	ATF_CHECK_EQ(unit.responsible.kind, SVC_RESP_SELF);
	/* An un-owned USER unit never binds to a uid it does not have. */
	unit_init(&unit, "user/worker", SVC_MGMT_USER, (uid_t)-1);
	unit_init(&req, "user/agent", SVC_MGMT_USER, (uid_t)-1);
	req.coalition_fd = some_fd();
	svc_responsibility_decide(&unit, &req, NULL);
	ATF_CHECK_EQ(unit.responsible.kind, SVC_RESP_SELF);
}

ATF_TC_WITHOUT_HEAD(requester_without_coalition_degrades_to_self);
ATF_TC_BODY(requester_without_coalition_degrades_to_self, tc)
{
	struct svc_runtime req, unit;

	unit_init(&req, "app/main", SVC_MGMT_SYSTEM, (uid_t)-1);
	req.coalition_fd = -1;	/* an rc-adopted or stopped requester */
	unit_init(&unit, "app/helper", SVC_MGMT_SYSTEM, (uid_t)-1);
	unit.manifest.is_helper = true;
	svc_responsibility_decide(&unit, &req, NULL);
	ATF_CHECK_EQ(unit.responsible.kind, SVC_RESP_SELF);
	ATF_CHECK_EQ(unit.responsible.parent_fd, -1);
}

ATF_TC_WITHOUT_HEAD(authority_does_not_imply_session_coalition);
ATF_TC_BODY(authority_does_not_imply_session_coalition, tc)
{
	struct svc_runtime unit;
	struct svc_domain caller = { .kind = SVC_DOMAIN_USER, .uid = 1001,
	    .authority_issuer = 1, .authority_identity = 1 };

	unit_init(&unit, "user/worker", SVC_MGMT_USER, 1001);
	svc_responsibility_decide(&unit, NULL, &caller);
	ATF_CHECK_EQ(unit.responsible.kind, SVC_RESP_SELF);
	ATF_CHECK_EQ(unit.responsible.parent_fd, -1);
	ATF_CHECK_EQ(unit.responsible.parent_id, 0);
}

ATF_TC_WITHOUT_HEAD(boot_and_operator_belong_to_switchboard);
ATF_TC_BODY(boot_and_operator_belong_to_switchboard, tc)
{
	struct svc_runtime unit;

	sd.root_coalition_fd = some_fd();
	sd.root_coalition_id = 3;
	unit_init(&unit, "system.Log", SVC_MGMT_SYSTEM, (uid_t)-1);
	svc_responsibility_decide(&unit, NULL, NULL);
	ATF_CHECK_EQ(unit.responsible.kind, SVC_RESP_SWITCHBOARD);
	ATF_CHECK_EQ(unit.responsible.parent_id, 3);
	ATF_CHECK(same_file(unit.responsible.parent_fd, sd.root_coalition_fd));
	svc_responsibility_clear(&unit);

	/* No root coalition available: the unit roots itself. */
	close(sd.root_coalition_fd);
	sd.root_coalition_fd = -1;
	sd.root_coalition_id = 0;
	svc_responsibility_decide(&unit, NULL, NULL);
	ATF_CHECK_EQ(unit.responsible.kind, SVC_RESP_SELF);
}

ATF_TC_WITHOUT_HEAD(name_strings);
ATF_TC_BODY(name_strings, tc)
{
	struct svc_responsible r;
	char buf[64];

	memset(&r, 0, sizeof(r));
	ATF_CHECK_STREQ(svc_responsibility_name(&r, buf, sizeof(buf)), "unset");
	r.kind = SVC_RESP_SELF;
	ATF_CHECK_STREQ(svc_responsibility_name(&r, buf, sizeof(buf)), "self");
	r.kind = SVC_RESP_SWITCHBOARD;
	ATF_CHECK_STREQ(svc_responsibility_name(&r, buf, sizeof(buf)),
	    "switchboard");
	r.kind = SVC_RESP_UNIT;
	strlcpy(r.label, "app/main", sizeof(r.label));
	ATF_CHECK_STREQ(svc_responsibility_name(&r, buf, sizeof(buf)),
	    "app/main");
	r.kind = SVC_RESP_SESSION;
	r.uid = 1001;
	ATF_CHECK_STREQ(svc_responsibility_name(&r, buf, sizeof(buf)),
	    "session:uid=1001");
}

/* --- apply --- */

ATF_TC_WITHOUT_HEAD(apply_records_parent_and_learns_ids);
ATF_TC_BODY(apply_records_parent_and_learns_ids, tc)
{
	struct svc_runtime req, unit;
	int cfd;

	unit_init(&req, "app/main", SVC_MGMT_SYSTEM, (uid_t)-1);
	req.coalition_fd = some_fd();
	req.coalition_id = 600;
	unit_init(&unit, "app/helper", SVC_MGMT_SYSTEM, (uid_t)-1);
	unit.manifest.is_helper = true;
	svc_responsibility_decide(&unit, &req, NULL);

	set_resp_calls = 0;
	set_resp_status = 0;
	stat_status = 0;
	cfd = some_fd();
	svc_responsibility_apply(&unit, cfd);
	ATF_CHECK_EQ(set_resp_calls, 1);
	ATF_CHECK_EQ(set_resp_parent, unit.responsible.parent_fd);
	ATF_CHECK_EQ(set_resp_flags, 0);
	ATF_CHECK_EQ(unit.coalition_id, 700);
	ATF_CHECK_EQ(unit.responsible.parent_id, 600);
	ATF_CHECK_EQ(unit.responsible.kind, SVC_RESP_UNIT);
	/* The parent dup is kept for the next launch (restart). */
	ATF_CHECK(unit.responsible.parent_fd >= 0);
}

ATF_TC_WITHOUT_HEAD(apply_self_uses_self_flag);
ATF_TC_BODY(apply_self_uses_self_flag, tc)
{
	struct svc_runtime unit;

	unit_init(&unit, "system.Crypto", SVC_MGMT_SYSTEM, (uid_t)-1);
	unit.responsible.kind = SVC_RESP_SELF;
	set_resp_calls = 0;
	set_resp_status = 0;
	stat_status = 0;
	stat_rid = 700;
	svc_responsibility_apply(&unit, some_fd());
	ATF_CHECK_EQ(set_resp_calls, 1);
	ATF_CHECK_EQ(set_resp_parent, -1);
	ATF_CHECK_EQ(set_resp_flags, COALITION_RESP_SELF);
	ATF_CHECK_EQ(unit.coalition_id, 700);
	ATF_CHECK_EQ(unit.responsible.parent_id, 700);
}

ATF_TC_WITHOUT_HEAD(apply_unset_defaults_to_switchboard);
ATF_TC_BODY(apply_unset_defaults_to_switchboard, tc)
{
	struct svc_runtime unit;

	/* An operator start or boot launch never went through decide(). */
	sd.root_coalition_fd = some_fd();
	sd.root_coalition_id = 3;
	unit_init(&unit, "system.Log", SVC_MGMT_SYSTEM, (uid_t)-1);
	set_resp_calls = 0;
	set_resp_status = 0;
	stat_status = 0;
	svc_responsibility_apply(&unit, some_fd());
	ATF_CHECK_EQ(unit.responsible.kind, SVC_RESP_SWITCHBOARD);
	ATF_CHECK_EQ(set_resp_calls, 1);
	ATF_CHECK(set_resp_parent >= 0);
	close(sd.root_coalition_fd);
	sd.root_coalition_fd = -1;
}

ATF_TC_WITHOUT_HEAD(apply_dead_parent_degrades_to_self);
ATF_TC_BODY(apply_dead_parent_degrades_to_self, tc)
{
	struct svc_runtime req, unit;

	unit_init(&req, "app/main", SVC_MGMT_SYSTEM, (uid_t)-1);
	req.coalition_fd = some_fd();
	unit_init(&unit, "app/helper", SVC_MGMT_SYSTEM, (uid_t)-1);
	unit.manifest.is_helper = true;
	svc_responsibility_decide(&unit, &req, NULL);

	/* The kernel says the parent is gone: fall back to a self-root. */
	set_resp_calls = 0;
	set_resp_status = EBADF;
	stat_status = 0;
	stat_rid = 700;
	svc_responsibility_apply(&unit, some_fd());
	ATF_CHECK_EQ(set_resp_calls, 2);
	ATF_CHECK_EQ(set_resp_parent, -1);
	ATF_CHECK_EQ(set_resp_flags, COALITION_RESP_SELF);
	ATF_CHECK_EQ(unit.responsible.kind, SVC_RESP_SELF);
	ATF_CHECK_EQ(unit.responsible.parent_fd, -1);
	ATF_CHECK_EQ(unit.coalition_id, 700);
	/* The responsible process decided with the edge stays (R2). */
	ATF_CHECK_EQ(unit.responsible.proc, SVC_PRESP_REQUESTER);
	set_resp_status = 0;
}

ATF_TC_WITHOUT_HEAD(apply_never_fails_the_launch);
ATF_TC_BODY(apply_never_fails_the_launch, tc)
{
	struct svc_runtime unit;

	unit_init(&unit, "system.Log", SVC_MGMT_SYSTEM, (uid_t)-1);
	unit.responsible.kind = SVC_RESP_SELF;
	/* stat failing leaves the ids at 0 and nothing else changed. */
	stat_status = EIO;
	svc_responsibility_apply(&unit, some_fd());
	ATF_CHECK_EQ(unit.coalition_id, 0);
	ATF_CHECK_EQ(unit.responsible.kind, SVC_RESP_SELF);
	stat_status = 0;
	/* No coalition at all (an RC unit): nothing to record. */
	set_resp_calls = 0;
	svc_responsibility_apply(&unit, -1);
	ATF_CHECK_EQ(set_resp_calls, 0);
	ATF_CHECK_EQ(unit.coalition_id, 0);
}


/* --- launch constraints (svc_responsible_allowed) --- */

static void
constrain(struct svc_runtime *u, const char *a, const char *b)
{

	u->manifest.nlaunch_responsible = 0;
	if (a != NULL)
		strlcpy(u->manifest.launch_responsible[
		    u->manifest.nlaunch_responsible++], a,
		    sizeof(u->manifest.launch_responsible[0]));
	if (b != NULL)
		strlcpy(u->manifest.launch_responsible[
		    u->manifest.nlaunch_responsible++], b,
		    sizeof(u->manifest.launch_responsible[0]));
}

static void
set_resp(struct svc_runtime *u, enum svc_responsible_kind kind,
    const char *label, uid_t uid)
{

	memset(&u->responsible, 0, sizeof(u->responsible));
	u->responsible.parent_fd = -1;
	u->responsible.kind = kind;
	u->responsible.owner_uid = u->owner_uid;
	u->responsible.uid = uid;
	if (label != NULL)
		strlcpy(u->responsible.label, label,
		    sizeof(u->responsible.label));
}

ATF_TC_WITHOUT_HEAD(constraint_absent_allows_anyone);
ATF_TC_BODY(constraint_absent_allows_anyone, tc)
{
	struct svc_runtime u;

	unit_init(&u, "app/worker", SVC_MGMT_SYSTEM, (uid_t)-1);
	ATF_CHECK_EQ(0U, u.manifest.nlaunch_responsible);
	set_resp(&u, SVC_RESP_SESSION, NULL, 1001);
	ATF_CHECK(svc_responsible_allowed_scoped(&u.manifest, u.owner_uid, &u.responsible));
	set_resp(&u, SVC_RESP_SELF, NULL, 0);
	ATF_CHECK(svc_responsible_allowed_scoped(&u.manifest, u.owner_uid, &u.responsible));
	set_resp(&u, SVC_RESP_UNIT, "other/main", 0);
	ATF_CHECK(svc_responsible_allowed_scoped(&u.manifest, u.owner_uid, &u.responsible));
}

ATF_TC_WITHOUT_HEAD(constraint_matches_simple_kinds);
ATF_TC_BODY(constraint_matches_simple_kinds, tc)
{
	struct svc_runtime u;

	unit_init(&u, "app/worker", SVC_MGMT_SYSTEM, (uid_t)-1);

	constrain(&u, "self", NULL);
	set_resp(&u, SVC_RESP_SELF, NULL, 0);
	ATF_CHECK(svc_responsible_allowed_scoped(&u.manifest, u.owner_uid, &u.responsible));
	set_resp(&u, SVC_RESP_SWITCHBOARD, NULL, 0);
	ATF_CHECK(!svc_responsible_allowed_scoped(&u.manifest, u.owner_uid, &u.responsible));

	constrain(&u, "switchboard", NULL);
	set_resp(&u, SVC_RESP_SWITCHBOARD, NULL, 0);
	ATF_CHECK(svc_responsible_allowed_scoped(&u.manifest, u.owner_uid, &u.responsible));
	set_resp(&u, SVC_RESP_SELF, NULL, 0);
	ATF_CHECK(!svc_responsible_allowed_scoped(&u.manifest, u.owner_uid, &u.responsible));

	/* An unset party never satisfies a constraint. */
	constrain(&u, "self", "switchboard");
	set_resp(&u, SVC_RESP_UNSET, NULL, 0);
	ATF_CHECK(!svc_responsible_allowed_scoped(&u.manifest, u.owner_uid, &u.responsible));
}

ATF_TC_WITHOUT_HEAD(constraint_session_any_and_by_uid);
ATF_TC_BODY(constraint_session_any_and_by_uid, tc)
{
	struct svc_runtime u;

	unit_init(&u, "user/worker", SVC_MGMT_USER, 1001);

	/* "session" is any login session. */
	constrain(&u, "session", NULL);
	set_resp(&u, SVC_RESP_SESSION, NULL, 1001);
	ATF_CHECK(svc_responsible_allowed_scoped(&u.manifest, u.owner_uid, &u.responsible));
	set_resp(&u, SVC_RESP_SESSION, NULL, 4242);
	ATF_CHECK(svc_responsible_allowed_scoped(&u.manifest, u.owner_uid, &u.responsible));

	/* A uid-qualified token is exact. */
	constrain(&u, "session:uid=1001", NULL);
	set_resp(&u, SVC_RESP_SESSION, NULL, 1001);
	ATF_CHECK(svc_responsible_allowed_scoped(&u.manifest, u.owner_uid, &u.responsible));
	set_resp(&u, SVC_RESP_SESSION, NULL, 1002);
	ATF_CHECK(!svc_responsible_allowed_scoped(&u.manifest, u.owner_uid, &u.responsible));
	/* And it does not leak into other kinds. */
	set_resp(&u, SVC_RESP_SWITCHBOARD, NULL, 1001);
	ATF_CHECK(!svc_responsible_allowed_scoped(&u.manifest, u.owner_uid, &u.responsible));
}

ATF_TC_WITHOUT_HEAD(constraint_unit_label_and_bundle);
ATF_TC_BODY(constraint_unit_label_and_bundle, tc)
{
	struct svc_runtime u;

	unit_init(&u, "org.test.app/worker", SVC_MGMT_SYSTEM, (uid_t)-1);

	/* An exact label. */
	constrain(&u, "org.test.app/main", NULL);
	set_resp(&u, SVC_RESP_UNIT, "org.test.app/main", 0);
	ATF_CHECK(svc_responsible_allowed_scoped(&u.manifest, u.owner_uid, &u.responsible));
	set_resp(&u, SVC_RESP_UNIT, "org.test.app/other", 0);
	ATF_CHECK(!svc_responsible_allowed_scoped(&u.manifest, u.owner_uid, &u.responsible));

	/* "bundle": any unit of this unit's own bundle, and only that one. */
	constrain(&u, "bundle", NULL);
	set_resp(&u, SVC_RESP_UNIT, "org.test.app/main", 0);
	ATF_CHECK(svc_responsible_allowed_scoped(&u.manifest, u.owner_uid, &u.responsible));
	set_resp(&u, SVC_RESP_UNIT, "org.test.app/anything", 0);
	ATF_CHECK(svc_responsible_allowed_scoped(&u.manifest, u.owner_uid, &u.responsible));
	set_resp(&u, SVC_RESP_UNIT, "org.test.other/main", 0);
	ATF_CHECK(!svc_responsible_allowed_scoped(&u.manifest, u.owner_uid, &u.responsible));
	/* A same-label personal caller cannot satisfy a global launch constraint. */
	set_resp(&u, SVC_RESP_UNIT, "org.test.app/main", 0);
	u.responsible.owner_uid = 1001;
	ATF_CHECK(!svc_responsible_allowed_scoped(&u.manifest, u.owner_uid,
	    &u.responsible));
	/* A prefix of the bundle id is not the bundle id. */
	set_resp(&u, SVC_RESP_UNIT, "org.test.ap/main", 0);
	ATF_CHECK(!svc_responsible_allowed_scoped(&u.manifest, u.owner_uid, &u.responsible));
	set_resp(&u, SVC_RESP_UNIT, "org.test.appx/main", 0);
	ATF_CHECK(!svc_responsible_allowed_scoped(&u.manifest, u.owner_uid, &u.responsible));
	/* "bundle" does not admit a session or the switchboard. */
	set_resp(&u, SVC_RESP_SESSION, NULL, 1001);
	ATF_CHECK(!svc_responsible_allowed_scoped(&u.manifest, u.owner_uid, &u.responsible));
	set_resp(&u, SVC_RESP_SWITCHBOARD, NULL, 0);
	ATF_CHECK(!svc_responsible_allowed_scoped(&u.manifest, u.owner_uid, &u.responsible));
}

ATF_TC_WITHOUT_HEAD(constraint_any_entry_suffices);
ATF_TC_BODY(constraint_any_entry_suffices, tc)
{
	struct svc_runtime u;

	unit_init(&u, "org.test.app/worker", SVC_MGMT_SYSTEM, (uid_t)-1);
	constrain(&u, "switchboard", "bundle");
	set_resp(&u, SVC_RESP_SWITCHBOARD, NULL, 0);
	ATF_CHECK(svc_responsible_allowed_scoped(&u.manifest, u.owner_uid, &u.responsible));
	set_resp(&u, SVC_RESP_UNIT, "org.test.app/main", 0);
	ATF_CHECK(svc_responsible_allowed_scoped(&u.manifest, u.owner_uid, &u.responsible));
	set_resp(&u, SVC_RESP_SESSION, NULL, 1001);
	ATF_CHECK(!svc_responsible_allowed_scoped(&u.manifest, u.owner_uid, &u.responsible));
}


/* --- the responsible process (kernel identity R2, R-D11) --- */

ATF_TC_WITHOUT_HEAD(process_decision_follows_the_launch);
ATF_TC_BODY(process_decision_follows_the_launch, tc)
{
	struct svc_domain session = { .kind = SVC_DOMAIN_USER, .uid = 1001 };
	struct svc_runtime req, unit;

	unit_init(&req, "app/main", SVC_MGMT_SYSTEM, (uid_t)-1);
	req.coalition_fd = some_fd();
	/* A private helper answers to its requester. */
	unit_init(&unit, "app/helper", SVC_MGMT_SYSTEM, (uid_t)-1);
	unit.manifest.is_helper = true;
	svc_responsibility_decide(&unit, &req, NULL);
	ATF_CHECK_EQ(unit.responsible.proc, SVC_PRESP_REQUESTER);
	svc_responsibility_clear(&unit);
	/* Even when its requester has no coalition to hold. */
	req.coalition_fd = -1;
	svc_responsibility_decide(&unit, &req, NULL);
	ATF_CHECK_EQ(unit.responsible.kind, SVC_RESP_SELF);
	ATF_CHECK_EQ(unit.responsible.proc, SVC_PRESP_REQUESTER);
	svc_responsibility_clear(&unit);
	/* A per-user agent of the requester's owner answers for itself (Q6). */
	unit_init(&req, "user/agent", SVC_MGMT_USER, 1001);
	req.coalition_fd = some_fd();
	unit_init(&unit, "user/worker", SVC_MGMT_USER, 1001);
	svc_responsibility_decide(&unit, &req, NULL);
	ATF_CHECK_EQ(unit.responsible.kind, SVC_RESP_UNIT);
	ATF_CHECK_EQ(unit.responsible.proc, SVC_PRESP_SELF);
	svc_responsibility_clear(&unit);
	/* A shared provider answers for itself. */
	unit_init(&unit, "system.Crypto", SVC_MGMT_SYSTEM, (uid_t)-1);
	svc_responsibility_decide(&unit, &req, NULL);
	ATF_CHECK_EQ(unit.responsible.proc, SVC_PRESP_SELF);
	/* So does a launch from a login session. */
	svc_responsibility_decide(&unit, NULL, &session);
	ATF_CHECK_EQ(unit.responsible.proc, SVC_PRESP_SELF);
	/* Boot and operator starts answer to switchboard. */
	svc_responsibility_decide(&unit, NULL, NULL);
	ATF_CHECK_EQ(unit.responsible.proc, SVC_PRESP_SWITCHBOARD);
	svc_responsibility_clear(&unit);
	/* So does a unit no decision ever reached (an rc unit). */
	ATF_CHECK_EQ(unit.responsible.proc, SVC_PRESP_SWITCHBOARD);
}

/* A helper's requester is named by the stamp's pid and uniqueid. */
ATF_TC_WITHOUT_HEAD(requester_named_from_the_stamp);
ATF_TC_BODY(requester_named_from_the_stamp, tc)
{
	struct svc_runtime req, unit;
	struct channel_message *m = (struct channel_message *)&stamp_process;

	unit_init(&req, "app/main", SVC_MGMT_SYSTEM, (uid_t)-1);
	unit_init(&unit, "app/helper", SVC_MGMT_SYSTEM, (uid_t)-1);
	unit.manifest.is_helper = true;
	svc_responsibility_decide(&unit, &req, NULL);
	stamp_process.pid = getpid();
	stamp_process.uniqueid = own_uniqueid();
	svc_responsibility_requester(&unit, m);
	ATF_CHECK_EQ(unit.responsible.proc, SVC_PRESP_REQUESTER);
	ATF_CHECK(unit.responsible.have_requester_token);
	ATF_CHECK_EQ(audit_token_to_uniqueid(unit.responsible.requester_token),
	    own_uniqueid());
	/* This test is not attached to a dq(4) queue. */
	ATF_CHECK(!unit.responsible.requester_supervised);

	/* A pid that names another process now: no token, not known. */
	svc_responsibility_decide(&unit, &req, NULL);
	stamp_process.uniqueid = own_uniqueid() + 1;
	svc_responsibility_requester(&unit, m);
	ATF_CHECK_EQ(unit.responsible.proc, SVC_PRESP_REQUESTER);
	ATF_CHECK(!unit.responsible.have_requester_token);
	ATF_CHECK(unit.responsible.requester_supervised);

	/* A request with no stamp names nobody: switchboard's launch. */
	svc_responsibility_decide(&unit, &req, NULL);
	svc_responsibility_requester(&unit, NULL);
	ATF_CHECK_EQ(unit.responsible.proc, SVC_PRESP_SWITCHBOARD);

	/* Only a helper records a requester. */
	unit.manifest.is_helper = false;
	svc_responsibility_decide(&unit, &req, NULL);
	stamp_process.uniqueid = own_uniqueid();
	svc_responsibility_requester(&unit, m);
	ATF_CHECK_EQ(unit.responsible.proc, SVC_PRESP_SELF);
	ATF_CHECK(!unit.responsible.have_requester_token);
}

/* Each decision becomes one responsibility_set(2) on the child. */
ATF_TC_WITHOUT_HEAD(attribute_sets_the_decision);
ATF_TC_BODY(attribute_sets_the_decision, tc)
{
	struct svc_runtime unit;
	char buf[96];

	unit_init(&unit, "app/helper", SVC_MGMT_SYSTEM, (uid_t)-1);
	rs_reset();
	unit.responsible.proc = SVC_PRESP_SELF;
	ATF_CHECK_EQ(0, svc_responsibility_attribute(&unit, 7));
	ATF_CHECK_EQ(1, rs_calls);
	ATF_CHECK_EQ(7, rs_pd[0]);
	ATF_CHECK(rs_null[0]);
	ATF_CHECK_STREQ("self", svc_responsibility_process_name(
	    &unit.responsible, buf, sizeof(buf)));

	rs_reset();
	unit.responsible.proc = SVC_PRESP_SWITCHBOARD;
	ATF_CHECK_EQ(0, svc_responsibility_attribute(&unit, 7));
	ATF_CHECK_EQ(1, rs_calls);
	ATF_CHECK(!rs_null[0]);
	ATF_CHECK_EQ(own_uniqueid(), rs_uniqueid[0]);
	ATF_CHECK_STREQ("switchboard", svc_responsibility_process_name(
	    &unit.responsible, buf, sizeof(buf)));

	rs_reset();
	unit.responsible.proc = SVC_PRESP_REQUESTER;
	unit.responsible.requester_pid = 99;
	unit.responsible.requester_uniqueid = 4242;
	memset(&unit.responsible.requester_token, 0,
	    sizeof(unit.responsible.requester_token));
	unit.responsible.requester_token.__at_w[AUDIT_TOKEN_W_UNIQUEID] = 4242;
	unit.responsible.have_requester_token = true;
	ATF_CHECK_EQ(0, svc_responsibility_attribute(&unit, 7));
	ATF_CHECK_EQ(1, rs_calls);
	ATF_CHECK_EQ(4242, rs_uniqueid[0]);
	ATF_CHECK(!unit.responsible.requester_gone);
	ATF_CHECK_STREQ("requester:99:4242", svc_responsibility_process_name(
	    &unit.responsible, buf, sizeof(buf)));
}

/* F9: a gone requester that was not supervised: switchboard, recorded. */
ATF_TC_WITHOUT_HEAD(attribute_gone_requester_is_switchboard);
ATF_TC_BODY(attribute_gone_requester_is_switchboard, tc)
{
	struct svc_runtime unit;
	char buf[96];

	unit_init(&unit, "app/helper", SVC_MGMT_SYSTEM, (uid_t)-1);
	unit.responsible.proc = SVC_PRESP_REQUESTER;
	unit.responsible.requester_pid = 99;
	unit.responsible.requester_uniqueid = 4242;
	unit.responsible.requester_token.__at_w[AUDIT_TOKEN_W_UNIQUEID] = 4242;
	unit.responsible.have_requester_token = true;
	unit.responsible.requester_supervised = false;
	rs_reset();
	rs_errno[0] = ESRCH;
	ATF_CHECK_EQ(0, svc_responsibility_attribute(&unit, 7));
	ATF_CHECK_EQ(2, rs_calls);
	ATF_CHECK_EQ(4242, rs_uniqueid[0]);
	ATF_CHECK_EQ(own_uniqueid(), rs_uniqueid[1]);
	ATF_CHECK(unit.responsible.requester_gone);
	ATF_CHECK_STREQ("switchboard requester_gone=99:4242",
	    svc_responsibility_process_name(&unit.responsible, buf,
	    sizeof(buf)));

	/* A requester gone before its token was read: the same. */
	unit.responsible.have_requester_token = false;
	unit.responsible.requester_launches = 0;
	rs_reset();
	ATF_CHECK_EQ(0, svc_responsibility_attribute(&unit, 7));
	ATF_CHECK_EQ(1, rs_calls);
	ATF_CHECK_EQ(own_uniqueid(), rs_uniqueid[0]);
	ATF_CHECK(unit.responsible.requester_gone);
}

/* M3: a later launch for the same request (a restart) never falls back. */
ATF_TC_WITHOUT_HEAD(attribute_gone_requester_restart_fails);
ATF_TC_BODY(attribute_gone_requester_restart_fails, tc)
{
	struct svc_runtime unit;

	unit_init(&unit, "app/helper", SVC_MGMT_SYSTEM, (uid_t)-1);
	unit.responsible.proc = SVC_PRESP_REQUESTER;
	unit.responsible.requester_pid = 99;
	unit.responsible.requester_uniqueid = 4242;
	unit.responsible.requester_token.__at_w[AUDIT_TOKEN_W_UNIQUEID] = 4242;
	unit.responsible.have_requester_token = true;
	unit.responsible.requester_supervised = false;
	/* The first launch named the requester. */
	rs_reset();
	ATF_CHECK_EQ(0, svc_responsibility_attribute(&unit, 7));
	ATF_CHECK_EQ(1, rs_calls);
	/* The restart finds it gone. */
	rs_reset();
	rs_errno[0] = ESRCH;
	errno = 0;
	ATF_CHECK_EQ(-1, svc_responsibility_attribute(&unit, 7));
	ATF_CHECK_EQ(ESRCH, errno);
	ATF_CHECK_EQ(1, rs_calls);
	ATF_CHECK(!unit.responsible.requester_gone);
}

/*
 * M3: the requester's supervision is read again at the launch while it
 * lives (this test process: not supervised), replacing an older answer.
 */
ATF_TC_WITHOUT_HEAD(attribute_rereads_supervision);
ATF_TC_BODY(attribute_rereads_supervision, tc)
{
	struct svc_runtime unit;

	unit_init(&unit, "app/helper", SVC_MGMT_SYSTEM, (uid_t)-1);
	unit.responsible.proc = SVC_PRESP_REQUESTER;
	unit.responsible.requester_pid = getpid();
	unit.responsible.requester_uniqueid = own_uniqueid();
	ATF_REQUIRE_EQ(0, audit_token_get(-1, 0, 0,
	    &unit.responsible.requester_token));
	unit.responsible.have_requester_token = true;
	unit.responsible.requester_supervised = true;
	rs_reset();
	rs_errno[0] = ESRCH;
	ATF_CHECK_EQ(0, svc_responsibility_attribute(&unit, 7));
	ATF_CHECK(!unit.responsible.requester_supervised);
	ATF_CHECK(unit.responsible.requester_gone);
	ATF_CHECK_EQ(2, rs_calls);
}

/*
 * R-D10/Q5: a supervised requester's helper is never switchboard's, and
 * any other refusal fails the launch rather than leave the child
 * attributed to switchboard's launcher.
 */
ATF_TC_WITHOUT_HEAD(attribute_fails_closed);
ATF_TC_BODY(attribute_fails_closed, tc)
{
	struct svc_runtime unit;

	unit_init(&unit, "app/helper", SVC_MGMT_SYSTEM, (uid_t)-1);
	unit.responsible.proc = SVC_PRESP_REQUESTER;
	unit.responsible.requester_pid = 99;
	unit.responsible.requester_uniqueid = 4242;
	unit.responsible.requester_token.__at_w[AUDIT_TOKEN_W_UNIQUEID] = 4242;
	unit.responsible.have_requester_token = true;
	unit.responsible.requester_supervised = true;
	rs_reset();
	rs_errno[0] = ESRCH;
	errno = 0;
	ATF_CHECK_EQ(-1, svc_responsibility_attribute(&unit, 7));
	ATF_CHECK_EQ(ESRCH, errno);
	ATF_CHECK_EQ(1, rs_calls);
	ATF_CHECK(!unit.responsible.requester_gone);

	unit.responsible.requester_supervised = false;
	unit.responsible.requester_launches = 0;
	rs_reset();
	rs_errno[0] = EPERM;
	errno = 0;
	ATF_CHECK_EQ(-1, svc_responsibility_attribute(&unit, 7));
	ATF_CHECK_EQ(EPERM, errno);
	ATF_CHECK_EQ(1, rs_calls);

	unit.responsible.proc = SVC_PRESP_SELF;
	rs_reset();
	rs_errno[0] = EBUSY;
	errno = 0;
	ATF_CHECK_EQ(-1, svc_responsibility_attribute(&unit, 7));
	ATF_CHECK_EQ(EBUSY, errno);
}

/*
 * svc_responsibility_verify(): the last check of a helper before its launch
 * gate opens.  The unit is one launched for its requester; the child is
 * pid 77, with the supervision the case chooses.
 */
#define	VERIFY_PID	77
#define	VERIFY_QUEUE	42

static void
verify_init(struct svc_runtime *svc, uint64_t key, bool requester_supervised,
    uint32_t child_flags, uint64_t child_qgid)
{

	unit_init(svc, "org.test/parent/helper", SVC_MGMT_SYSTEM,
	    (uid_t)-1);
	svc->responsible.proc = SVC_PRESP_REQUESTER;
	svc->responsible.requester_supervised = requester_supervised;
	svc->dq_gid = key;
	strlcpy(svc->run_container, "created-under-this-name",
	    sizeof(svc->run_container));
	role_carrying = false;
	rekey_calls = 0;
	dq_armed = true;
	dq_calls = 0;
	dq_errno = 0;
	dq_flags = child_flags;
	dq_qgid = child_qgid;
	errno = 0;
}

/* The child's own status was read, once. */
static void
verify_read_once(void)
{

	ATF_CHECK_EQ(1, dq_calls);
	ATF_CHECK_EQ(VERIFY_PID, dq_pid);
}

/*
 * The child follows a queue the slot is not keyed to: the slot takes the
 * queue as its key, and keeps the container it was created with.
 */
ATF_TC_WITHOUT_HEAD(verify_follow_rekeys);
ATF_TC_BODY(verify_follow_rekeys, tc)
{
	struct svc_runtime helper;

	verify_init(&helper, 0, false, PROC_DQ_ATTACHED | PROC_DQ_FOLLOW,
	    VERIFY_QUEUE);
	ATF_CHECK_EQ(0, svc_responsibility_verify(&helper, VERIFY_PID));
	verify_read_once();
	ATF_CHECK_EQ(1, rekey_calls);
	ATF_CHECK_EQ(VERIFY_QUEUE, helper.dq_gid);
	ATF_CHECK_STREQ("created-under-this-name", helper.run_container);
}

/* The child follows the queue the slot is keyed to: nothing changes. */
ATF_TC_WITHOUT_HEAD(verify_follow_same_key);
ATF_TC_BODY(verify_follow_same_key, tc)
{
	struct svc_runtime helper;

	verify_init(&helper, VERIFY_QUEUE, true,
	    PROC_DQ_ATTACHED | PROC_DQ_FOLLOW, VERIFY_QUEUE);
	ATF_CHECK_EQ(0, svc_responsibility_verify(&helper, VERIFY_PID));
	verify_read_once();
	ATF_CHECK_EQ(0, rekey_calls);
	ATF_CHECK_EQ(VERIFY_QUEUE, helper.dq_gid);
}

/* A supervised requester's helper that follows nothing is not launched. */
ATF_TC_WITHOUT_HEAD(verify_unfollowed_supervised_fails);
ATF_TC_BODY(verify_unfollowed_supervised_fails, tc)
{
	struct svc_runtime helper;

	verify_init(&helper, VERIFY_QUEUE, true, 0, 0);
	ATF_CHECK_EQ(-1, svc_responsibility_verify(&helper, VERIFY_PID));
	ATF_CHECK_EQ(EPERM, errno);
	verify_read_once();
	ATF_CHECK_EQ(0, rekey_calls);
	ATF_CHECK_EQ(VERIFY_QUEUE, helper.dq_gid);
}

/* An unsupervised requester's helper follows nothing, and launches. */
ATF_TC_WITHOUT_HEAD(verify_unfollowed_unsupervised);
ATF_TC_BODY(verify_unfollowed_unsupervised, tc)
{
	struct svc_runtime helper;

	verify_init(&helper, 0, false, 0, 0);
	ATF_CHECK_EQ(0, svc_responsibility_verify(&helper, VERIFY_PID));
	verify_read_once();
	ATF_CHECK_EQ(0, rekey_calls);
	ATF_CHECK_EQ(0, helper.dq_gid);
}

/*
 * A role-carrying helper created unkeyed whose child follows a queue would
 * run without its roles: it is not launched, and the slot stays unkeyed.
 */
ATF_TC_WITHOUT_HEAD(verify_role_carrying_fails);
ATF_TC_BODY(verify_role_carrying_fails, tc)
{
	struct svc_runtime helper;

	verify_init(&helper, 0, false, PROC_DQ_ATTACHED | PROC_DQ_FOLLOW,
	    VERIFY_QUEUE);
	role_carrying = true;
	ATF_CHECK_EQ(-1, svc_responsibility_verify(&helper, VERIFY_PID));
	ATF_CHECK_EQ(EPERM, errno);
	verify_read_once();
	ATF_CHECK_EQ(0, rekey_calls);
	ATF_CHECK_EQ(0, helper.dq_gid);
}

/* A child whose supervision cannot be read is not launched. */
ATF_TC_WITHOUT_HEAD(verify_unreadable_status_fails);
ATF_TC_BODY(verify_unreadable_status_fails, tc)
{
	struct svc_runtime helper;

	verify_init(&helper, 0, false, 0, 0);
	dq_errno = ESRCH;
	ATF_CHECK_EQ(-1, svc_responsibility_verify(&helper, VERIFY_PID));
	ATF_CHECK_EQ(ESRCH, errno);
	verify_read_once();
	ATF_CHECK_EQ(0, rekey_calls);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, helper_is_responsible_to_requester);
	ATF_TP_ADD_TC(tp, shared_provider_roots_itself);
	ATF_TP_ADD_TC(tp, user_unit_follows_owner);
	ATF_TP_ADD_TC(tp, requester_without_coalition_degrades_to_self);
	ATF_TP_ADD_TC(tp, authority_does_not_imply_session_coalition);
	ATF_TP_ADD_TC(tp, boot_and_operator_belong_to_switchboard);
	ATF_TP_ADD_TC(tp, name_strings);
	ATF_TP_ADD_TC(tp, apply_records_parent_and_learns_ids);
	ATF_TP_ADD_TC(tp, apply_self_uses_self_flag);
	ATF_TP_ADD_TC(tp, apply_unset_defaults_to_switchboard);
	ATF_TP_ADD_TC(tp, apply_dead_parent_degrades_to_self);
	ATF_TP_ADD_TC(tp, apply_never_fails_the_launch);
	ATF_TP_ADD_TC(tp, constraint_absent_allows_anyone);
	ATF_TP_ADD_TC(tp, constraint_matches_simple_kinds);
	ATF_TP_ADD_TC(tp, constraint_session_any_and_by_uid);
	ATF_TP_ADD_TC(tp, constraint_unit_label_and_bundle);
	ATF_TP_ADD_TC(tp, constraint_any_entry_suffices);
	ATF_TP_ADD_TC(tp, process_decision_follows_the_launch);
	ATF_TP_ADD_TC(tp, requester_named_from_the_stamp);
	ATF_TP_ADD_TC(tp, attribute_sets_the_decision);
	ATF_TP_ADD_TC(tp, attribute_gone_requester_is_switchboard);
	ATF_TP_ADD_TC(tp, attribute_fails_closed);
	ATF_TP_ADD_TC(tp, attribute_gone_requester_restart_fails);
	ATF_TP_ADD_TC(tp, attribute_rereads_supervision);
	ATF_TP_ADD_TC(tp, verify_follow_rekeys);
	ATF_TP_ADD_TC(tp, verify_follow_same_key);
	ATF_TP_ADD_TC(tp, verify_unfollowed_supervised_fails);
	ATF_TP_ADD_TC(tp, verify_unfollowed_unsupervised);
	ATF_TP_ADD_TC(tp, verify_role_carrying_fails);
	ATF_TP_ADD_TC(tp, verify_unreadable_status_fails);
	return (atf_no_error());
}
