/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Global operations leave audit records (GP5,
 * 5bsd-designs/global-privileges-slices.md).
 *
 * The mac_capability "system" service's perform operations step the clock,
 * slew it, write a sysctl, load and unload a module and create a jail inside
 * an ioctl(2), whose own record is AUE_IOCTL.  Each now leaves a record of
 * its own with the event of the system call it stands in for, the caller as
 * subject, the outcome (a refusal by the gate included) and a text token
 * "system gate <gate> owner <image id> ..." (mac_capability_system(4),
 * AUDIT).  kenv(2), mac_syscall(2), rctl_add_rule(2) and rctl_remove_rule(2)
 * had no audit event at all; they now record their arguments.
 *
 * No wait for something that may not come: after the calls a case makes a
 * fence, an audit_token_check(2) of its own token (class pc), and reads its
 * own records up to the fence's.  One thread's records reach the pipe in the
 * order its calls finished, and a perform op's record is committed before
 * the ioctl(2) that carried it returns.
 * The pipe keeps its maximum queue length; a record it drops when full
 * fails the case (AUDITPIPE_GET_DROPS) rather than leaving it waiting.
 */

#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/kenv.h>
#include <sys/linker.h>
#include <sys/mac.h>
#include <sys/rctl.h>
#include <sys/sysctl.h>
#include <sys/time.h>

#include <security/audit/audit_ioctl.h>

#include <bsm/audit.h>
#include <bsm/audit_kevents.h>
#include <bsm/libbsm.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <kenv.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "mac_capability_ioctl.h"
#include "mac_capability_system_proto.h"
#include "utils.h"

/* mac_abac(4)'s read-only mode query (sys/security/mac_abac/mac_abac.h). */
#define	ABAC_SYS_GETMODE	1

/* The empty test module GP3 installs with the kern tests. */
#define	KLDCAP_PATH	"/usr/tests/sys/kern/kldcap.ko"

#define	GATE_PREFIX	"system gate "

/* One record, as far as the cases look at it. */
struct rec {
	u_short		event;
	pid_t		subject;
	char		text[MAXPATHLEN];	/* the last text token, or "" */
	bool		has_what;
	uint32_t	what;
	bool		has_call;
	uint32_t	call;
	int		error;		/* BSM errno of the return token */
};

static void
read_rec(FILE *pipestream, struct rec *r)
{
	tokenstr_t tok;
	u_char *buf;
	int off, reclen;

	memset(r, 0, sizeof(*r));
	r->subject = -1;
	reclen = au_read_rec(pipestream, &buf);
	ATF_REQUIRE_MSG(reclen > 0, "au_read_rec: %s", strerror(errno));
	for (off = 0; off < reclen; off += tok.len) {
		ATF_REQUIRE(au_fetch_tok(&tok, buf + off, reclen - off) == 0);
		switch (tok.id) {
		case AUT_HEADER32:
			r->event = tok.tt.hdr32.e_type;
			break;
		case AUT_HEADER32_EX:
			r->event = tok.tt.hdr32_ex.e_type;
			break;
		case AUT_SUBJECT32:
			r->subject = tok.tt.subj32.pid;
			break;
		case AUT_SUBJECT32_EX:
			r->subject = tok.tt.subj32_ex.pid;
			break;
		case AUT_TEXT:
			strlcpy(r->text, tok.tt.text.text, sizeof(r->text));
			break;
		case AUT_ARG32:
			if (strcmp(tok.tt.arg32.text, "what") == 0) {
				r->has_what = true;
				r->what = tok.tt.arg32.val;
			} else if (strcmp(tok.tt.arg32.text, "call") == 0) {
				r->has_call = true;
				r->call = tok.tt.arg32.val;
			}
			break;
		case AUT_RETURN32:
			r->error = tok.tt.ret32.status;
			break;
		}
	}
	free(buf);
}

/* The records this process wrote before the fence, kept for the checks. */
#define	MAXRECS	64
struct recs {
	int		n;
	struct rec	r[MAXRECS];
};

static audit_token_t me;

/* The pipe's drop count when the case began (AUDITPIPE_GET_DROPS). */
static uint64_t drops0;

static uint64_t
pipe_drops(int fd)
{
	uint64_t drops;

	ATF_REQUIRE(ioctl(fd, AUDITPIPE_GET_DROPS, &drops) == 0);
	return (drops);
}

static void
fence_and_read(FILE *pipestream, struct recs *out)
{
	struct rec r;

	ATF_REQUIRE_EQ(0, audit_token_check(&me, 0));
	out->n = 0;
	for (;;) {
		/*
		 * A record is dropped only while the pipe is full, so a read
		 * that would block comes after any drop that lost a record
		 * this loop waits for: checked before every read, a lost
		 * fence fails here instead of blocking.
		 */
		if (pipe_drops(fileno(pipestream)) != drops0)
			atf_tc_fail("the audit pipe dropped %ju records",
			    (uintmax_t)(pipe_drops(fileno(pipestream)) -
			    drops0));
		read_rec(pipestream, &r);
		if (r.subject != getpid())
			continue;
		if (r.event == AUE_AUDIT_TOKEN_CHECK)
			break;
		if (out->n < MAXRECS)
			out->r[out->n++] = r;
	}
	ATF_REQUIRE_EQ(0, fclose(pipestream));
}

/* How many records have the event and text; *last gets the last one. */
static int
count_recs(const struct recs *rs, u_short event, const char *text,
    const struct rec **last)
{
	int i, n;

	n = 0;
	for (i = 0; i < rs->n; i++) {
		if (rs->r[i].event != event)
			continue;
		if (text != NULL && strcmp(rs->r[i].text, text) != 0)
			continue;
		n++;
		if (last != NULL)
			*last = &rs->r[i];
	}
	return (n);
}

/* Records of perform ops: text tokens beginning "system gate ". */
static int
count_gate_recs(const struct recs *rs, u_short event)
{
	int i, n;

	n = 0;
	for (i = 0; i < rs->n; i++)
		if (rs->r[i].event == event &&
		    strncmp(rs->r[i].text, GATE_PREFIX,
		    strlen(GATE_PREFIX)) == 0)
			n++;
	return (n);
}

/*
 * The pipe, preselecting the classes of every event a case reads plus pc
 * for the fence.
 */
static FILE *
setup_classes(struct pollfd fds[], const char *const *classes)
{
	au_class_ent_t *ce;
	au_mask_t mask;
	FILE *pipestream;
	int i;

	pipestream = setup(fds, classes[0]);
	mask.am_success = mask.am_failure = 0;
	for (i = 0; classes[i] != NULL; i++) {
		ATF_REQUIRE((ce = getauclassnam(classes[i])) != NULL);
		mask.am_success |= ce->ac_class;
		mask.am_failure |= ce->ac_class;
	}
	ATF_REQUIRE(ioctl(fds[0].fd, AUDITPIPE_SET_PRESELECT_FLAGS, &mask) == 0);
	ATF_REQUIRE(ioctl(fds[0].fd, AUDITPIPE_SET_PRESELECT_NAFLAGS,
	    &mask) == 0);
	ATF_REQUIRE(ioctl(fds[0].fd, AUDITPIPE_FLUSH) == 0);
	drops0 = pipe_drops(fds[0].fd);
	return (pipestream);
}

static int
sys_connect(void)
{
	struct mac_capability_connect_args ca;
	int ctl;

	ctl = open("/dev/mac_capability", O_RDWR);
	ATF_REQUIRE_MSG(ctl >= 0, "open /dev/mac_capability: %s",
	    strerror(errno));
	memset(&ca, 0, sizeof(ca));
	strlcpy(ca.name, "system", sizeof(ca.name));
	ATF_REQUIRE_MSG(ioctl(ctl, MAC_CAPABILITY_CONNECT, &ca) == 0,
	    "connect system: %s", strerror(errno));
	ATF_REQUIRE(close(ctl) == 0);
	return (ca.fd);
}

static int
sys_call(int fd, void *req, size_t reqlen, void *reply, size_t replylen)
{
	struct mac_capability_call_args ca;

	memset(&ca, 0, sizeof(ca));
	ca.req = req;
	ca.req_len = reqlen;
	ca.reply = reply;
	ca.reply_len = replylen;
	return (ioctl(fd, MAC_CAPABILITY_CALL, &ca));
}

static void
sys_claim(int fd, uint32_t gates)
{
	struct sys_request req;

	memset(&req, 0, sizeof(req));
	req.op = SYS_OP_CLAIM;
	req.gates = gates;
	ATF_REQUIRE_MSG(sys_call(fd, &req, sizeof(req), NULL, 0) == 0,
	    "claim %#x: %s", gates, strerror(errno));
}

static int
sys_settime(int fd, int64_t sec, int64_t nsec)
{
	struct sys_settime_request req;

	memset(&req, 0, sizeof(req));
	req.op = SYS_OP_SETTIME;
	req.clockid = CLOCK_REALTIME;
	req.sec = sec;
	req.nsec = nsec;
	return (sys_call(fd, &req, sizeof(req), NULL, 0));
}

static int
sys_adjtime(int fd, int64_t dsec, int64_t dusec, struct sys_adjtime_reply *rep)
{
	struct sys_adjtime_request req;

	memset(&req, 0, sizeof(req));
	req.op = SYS_OP_ADJTIME;
	req.delta_sec = dsec;
	req.delta_usec = dusec;
	memset(rep, 0, sizeof(*rep));
	return (sys_call(fd, &req, sizeof(req), rep, sizeof(*rep)));
}

static int
sys_sysctl(int fd, const int *mib, u_int depth, void *oldp, size_t oldcap,
    const void *newp, size_t newlen)
{
	uint8_t buf[sizeof(struct sys_sysctl_request) + 64];
	struct sys_sysctl_request *req;
	u_int i;

	ATF_REQUIRE(newlen <= 64);
	req = (struct sys_sysctl_request *)buf;
	memset(buf, 0, sizeof(buf));
	req->op = SYS_OP_SYSCTL;
	req->depth = depth;
	req->newlen = (uint32_t)newlen;
	req->oldlen = (uint32_t)oldcap;
	for (i = 0; i < depth; i++)
		req->mib[i] = mib[i];
	if (newlen > 0)
		memcpy(buf + sizeof(*req), newp, newlen);
	return (sys_call(fd, req, sizeof(*req) + newlen, oldp, oldcap));
}

static int
sys_kldload(int fd, const char *name, int *fileidp)
{
	uint8_t buf[sizeof(struct sys_kldload_request) + MAXPATHLEN];
	struct sys_kldload_request *req;
	struct sys_kldload_reply rep;
	size_t namelen;
	int rc;

	namelen = strlen(name) + 1;
	ATF_REQUIRE(namelen <= MAXPATHLEN);
	req = (struct sys_kldload_request *)buf;
	memset(buf, 0, sizeof(buf));
	req->op = SYS_OP_KLDLOAD;
	req->namelen = (uint32_t)namelen;
	memcpy(buf + sizeof(*req), name, namelen);
	memset(&rep, 0, sizeof(rep));
	rc = sys_call(fd, req, sizeof(*req) + namelen, &rep, sizeof(rep));
	if (rc == 0)
		*fileidp = rep.fileid;
	return (rc);
}

static int
sys_kldunload(int fd, int fileid)
{
	struct sys_kldunload_request req;

	memset(&req, 0, sizeof(req));
	req.op = SYS_OP_KLDUNLOAD;
	req.fileid = fileid;
	return (sys_call(fd, &req, sizeof(req), NULL, 0));
}

/* Create a persistent jail rooted at / named name; returns its descriptor. */
static int
sys_jail_create(int fd, const char *name, int *jidp)
{
	uint8_t buf[sizeof(struct sys_jail_request) + 256];
	struct sys_jail_request *jr;
	struct sys_jail_param pp;
	struct sys_jail_reply rep;
	size_t off;
	int persist = 1, descslot = -1;

	jr = (struct sys_jail_request *)buf;
	memset(buf, 0, sizeof(buf));
	jr->op = SYS_OP_JAIL_SET;
	jr->jail_flags = JAIL_CREATE | JAIL_OWN_DESC;
	jr->nparams = 4;
	off = sizeof(*jr);
#define	JP_APPEND(nm, val, vlen)	do {				\
	pp.name_len = (uint32_t)(strlen(nm) + 1);			\
	pp.value_len = (uint32_t)(vlen);				\
	ATF_REQUIRE(off + sizeof(pp) + pp.name_len + pp.value_len <=	\
	    sizeof(buf));						\
	memcpy(buf + off, &pp, sizeof(pp));				\
	off += sizeof(pp);						\
	memcpy(buf + off, (nm), pp.name_len);				\
	off += pp.name_len;						\
	memcpy(buf + off, (val), pp.value_len);				\
	off += pp.value_len;						\
} while (0)
	JP_APPEND("name", name, strlen(name) + 1);
	JP_APPEND("path", "/", sizeof("/"));
	JP_APPEND("persist", &persist, sizeof(persist));
	JP_APPEND("desc", &descslot, sizeof(descslot));
#undef	JP_APPEND
	jr->buflen = (uint32_t)(off - sizeof(*jr));
	memset(&rep, 0, sizeof(rep));
	ATF_REQUIRE_MSG(sys_call(fd, jr, off, &rep, sizeof(rep)) == 0,
	    "jail create: %s", strerror(errno));
	*jidp = rep.jid;
	return (rep.desc_fd);
}

static void
check_gate_rec(const struct recs *rs, u_short event, const char *what,
    const char *text, int error)
{
	const struct rec *r;
	int n;

	n = count_recs(rs, event, text, &r);
	ATF_CHECK_MSG(n == 1, "%s: %d records with text \"%s\"", what, n, text);
	if (n == 1)
		ATF_CHECK_MSG(r->error == au_errno_to_bsm(error),
		    "%s: return token %d, not %d", what, r->error,
		    au_errno_to_bsm(error));
}

ATF_TC_WITH_CLEANUP(perform_ops_audited);
ATF_TC_HEAD(perform_ops_audited, tc)
{
	atf_tc_set_md_var(tc, "descr", "Every perform operation of the "
	    "system service leaves a record with its event, the gate, the "
	    "claim owner and its outcome; sysctl reads leave none");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.files", KLDCAP_PATH);
}
ATF_TC_BODY(perform_ops_audited, tc)
{
	static const char *const classes[] = { "ad", "ot", "pc", NULL };
	struct sys_adjtime_reply arep;
	struct pollfd fds[1];
	struct timespec now;
	struct recs rs;
	FILE *pipestream;
	char text[MAXPATHLEN], name[64];
	int svc, mib[2] = { CTL_KERN, KERN_MAXFILES };
	int maxfiles, fileid, jid, jfd, rc;
	uint64_t img;

	ATF_REQUIRE_EQ(0, audit_token_get(-1, 0, 0, &me));
	img = audit_token_to_imageid(me);
	ATF_REQUIRE_MSG(img != 0, "the test process has no image id");
	if (kldfind("kldcap") != -1)
		atf_tc_skip("kldcap.ko is loaded; the case loads it itself");
	svc = sys_connect();
	pipestream = setup_classes(fds, classes);

	/* Refused by the gate before any claim: owner 0, EPERM. */
	ATF_REQUIRE_ERRNO(EPERM, sys_adjtime(svc, 0, 0, &arep) == -1);

	sys_claim(svc, SYS_GATE_SETTIME | SYS_GATE_SYSCTL | SYS_GATE_KLDLOAD |
	    SYS_GATE_KLDUNLOAD | SYS_GATE_JAIL);

	/* A step to the time it is, and a slew of nothing, put back. */
	ATF_REQUIRE_EQ(0, clock_gettime(CLOCK_REALTIME, &now));
	ATF_REQUIRE_MSG(sys_settime(svc, now.tv_sec, now.tv_nsec) == 0,
	    "settime: %s", strerror(errno));
	ATF_REQUIRE_MSG(sys_adjtime(svc, 0, 0, &arep) == 0, "adjtime: %s",
	    strerror(errno));
	if (arep.old_sec != 0 || arep.old_usec != 0)
		ATF_REQUIRE(sys_adjtime(svc, arep.old_sec, arep.old_usec,
		    &arep) == 0);

	/* A read leaves no record of its own; writing the value back does. */
	ATF_REQUIRE(sys_sysctl(svc, mib, 2, &maxfiles, sizeof(maxfiles),
	    NULL, 0) == 0);
	ATF_REQUIRE(sys_sysctl(svc, mib, 2, NULL, 0, &maxfiles,
	    sizeof(maxfiles)) == 0);

	/* A load that fails, then a load and an unload that succeed. */
	ATF_REQUIRE_ERRNO(ENOENT,
	    sys_kldload(svc, "/nonexistent/gp5.ko", &fileid) == -1);
	rc = sys_kldload(svc, KLDCAP_PATH, &fileid);
	ATF_REQUIRE_MSG(rc == 0, "kldload %s: %s", KLDCAP_PATH,
	    strerror(errno));
	ATF_REQUIRE_MSG(sys_kldunload(svc, fileid) == 0, "kldunload: %s",
	    strerror(errno));

	/* A jail that goes when its owning descriptor closes. */
	snprintf(name, sizeof(name), "gp5_audit_%d", (int)getpid());
	jfd = sys_jail_create(svc, name, &jid);
	fence_and_read(pipestream, &rs);
	ATF_REQUIRE(close(jfd) == 0);
	ATF_REQUIRE(close(svc) == 0);

	snprintf(text, sizeof(text), GATE_PREFIX "settime owner 0 delta 0 0");
	check_gate_rec(&rs, AUE_ADJTIME, "refused adjtime", text, EPERM);
	snprintf(text, sizeof(text), GATE_PREFIX "settime owner %ju "
	    "time %jd.%09ld", (uintmax_t)img, (intmax_t)now.tv_sec,
	    now.tv_nsec);
	check_gate_rec(&rs, AUE_SETTIMEOFDAY, "settime", text, 0);
	snprintf(text, sizeof(text), GATE_PREFIX "settime owner %ju "
	    "delta 0 0", (uintmax_t)img);
	check_gate_rec(&rs, AUE_ADJTIME, "adjtime", text, 0);
	snprintf(text, sizeof(text), GATE_PREFIX "sysctl owner %ju "
	    "oid %d.%d newlen %zu", (uintmax_t)img, CTL_KERN, KERN_MAXFILES,
	    sizeof(maxfiles));
	check_gate_rec(&rs, AUE_SYSCTL, "sysctl write", text, 0);
	ATF_CHECK_MSG(count_gate_recs(&rs, AUE_SYSCTL) == 1,
	    "sysctl: %d records for one read and one write",
	    count_gate_recs(&rs, AUE_SYSCTL));
	snprintf(text, sizeof(text), GATE_PREFIX "kldload owner %ju "
	    "fileid -1 file /nonexistent/gp5.ko", (uintmax_t)img);
	check_gate_rec(&rs, AUE_MODLOAD, "failed kldload", text, ENOENT);
	snprintf(text, sizeof(text), GATE_PREFIX "kldload owner %ju "
	    "fileid %d file %s", (uintmax_t)img, fileid, KLDCAP_PATH);
	check_gate_rec(&rs, AUE_MODLOAD, "kldload", text, 0);
	snprintf(text, sizeof(text), GATE_PREFIX "kldunload owner %ju "
	    "fileid %d flags 0", (uintmax_t)img, fileid);
	check_gate_rec(&rs, AUE_MODUNLOAD, "kldunload", text, 0);
	snprintf(text, sizeof(text), GATE_PREFIX "jail owner %ju "
	    "flags %#x jid %d name %s", (uintmax_t)img,
	    JAIL_CREATE | JAIL_OWN_DESC, jid, name);
	check_gate_rec(&rs, AUE_JAIL_SET, "jail_set", text, 0);
}
ATF_TC_CLEANUP(perform_ops_audited, tc)
{
	cleanup();
}

ATF_TC_WITH_CLEANUP(global_syscalls_audited);
ATF_TC_HEAD(global_syscalls_audited, tc)
{
	atf_tc_set_md_var(tc, "descr", "kenv(2), mac_syscall(2), "
	    "rctl_add_rule(2) and rctl_remove_rule(2) leave records with "
	    "their arguments");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(global_syscalls_audited, tc)
{
	static const char *const classes[] = { "ad", "pc", NULL };
	static const char kname[] = "gp5.audit.absent";
	struct pollfd fds[1];
	const struct rec *r;
	struct recs rs;
	FILE *pipestream;
	char rule[128];
	int mode, n;

	ATF_REQUIRE_EQ(0, audit_token_get(-1, 0, 0, &me));
	snprintf(rule, sizeof(rule), "process:%d:openfiles:log=100000",
	    (int)getpid());
	pipestream = setup_classes(fds, classes);
	/* Unsetting a variable no one set: refused, but recorded. */
	ATF_REQUIRE_ERRNO(ENOENT, kenv(KENV_UNSET, kname, NULL, 0) == -1);
	ATF_REQUIRE_MSG(rctl_add_rule(rule, strlen(rule) + 1, NULL, 0) == 0,
	    "rctl_add_rule: %s", strerror(errno));
	ATF_REQUIRE_MSG(rctl_remove_rule(rule, strlen(rule) + 1, NULL, 0) == 0,
	    "rctl_remove_rule: %s", strerror(errno));
	/* Recorded whether or not mac_abac(4) is in the kernel. */
	(void)mac_syscall("mac_abac", ABAC_SYS_GETMODE, &mode);
	fence_and_read(pipestream, &rs);

	n = count_recs(&rs, AUE_KENV, kname, &r);
	ATF_CHECK_MSG(n == 1, "kenv: %d records", n);
	if (n == 1) {
		ATF_CHECK_MSG(r->has_what && r->what == KENV_UNSET,
		    "kenv: no \"what\" argument of KENV_UNSET");
		ATF_CHECK_MSG(r->error == au_errno_to_bsm(ENOENT),
		    "kenv: return token %d, not ENOENT", r->error);
	}
	n = count_recs(&rs, AUE_RCTL_ADD_RULE, rule, &r);
	ATF_CHECK_MSG(n == 1, "rctl_add_rule: %d records", n);
	n = count_recs(&rs, AUE_RCTL_REMOVE_RULE, rule, &r);
	ATF_CHECK_MSG(n == 1, "rctl_remove_rule: %d records", n);
	n = count_recs(&rs, AUE_MAC_SYSCALL, "mac_abac", &r);
	ATF_CHECK_MSG(n == 1, "mac_syscall: %d records", n);
	if (n == 1)
		ATF_CHECK_MSG(r->has_call && r->call == ABAC_SYS_GETMODE,
		    "mac_syscall: no \"call\" argument of ABAC_SYS_GETMODE");
}
ATF_TC_CLEANUP(global_syscalls_audited, tc)
{
	cleanup();
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, perform_ops_audited);
	ATF_TP_ADD_TC(tp, global_syscalls_audited);
	return (atf_no_error());
}
