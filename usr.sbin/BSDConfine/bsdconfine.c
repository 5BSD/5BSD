/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * BSDConfine(8): the confine(1) session daemon (confine-and-learning-mode.md
 * rev 3.3, 4, 5.1, 5.2.1, 5.12; slice CF2a).  A SwitchBoard unit of the
 * base system, run as root outside capability mode.
 *
 * main() forks the spawner before anything else (M13, TA1), then exposes
 * org.5bsd.Confine and serves it from one thread: one kqueue for the
 * listener, every client connection, and every session's controller (its
 * process descriptor and its control socket).  No timer is armed (TA5).
 *
 * Admission (5.2.1): the caller's credential comes only from its audit token
 * (TA3), bound to what the kernel stamped on the Open message at send time:
 * the token, and the process pdopentoken(2) opens with it, must have the
 * stamped pid, lifetime ID (uniqueid) and image ID, and the credential read
 * from that process (kinfo_proc, groups) must have the stamped uid and gid.
 * So a caller cannot name its own later exec (review 1, H1).  The daemon
 * reads kinfo_proc, the groups, the audit state, the limits and the MAC
 * label of the process, then audit_token_check(2)s the token again: what it
 * read belongs to that process and that exec.  Refused, EPERM: a jailed caller,
 * one with no-new-privs (an attached process included), one in capability
 * mode, one with a MAC label other than the default; a non-root caller
 * until max_sessions_uid is set; any caller while Veriexec enforces.
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/mac.h>
#include <sys/mount.h>
#include <sys/procctl.h>
#include <sys/procdesc.h>
#include <sys/queue.h>
#include <sys/stat.h>
#include <sys/sysctl.h>

#include <sys/user.h>
#include <sys/wait.h>

#include <bsm/audit.h>
#include <bsm/libbsm.h>
#include <dirent.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <fidl/bsd.confine.v1/c/bsd.h>
#include <fidl/bsd/runtime_c.h>
#include <grp.h>
#include <pwd.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <sysexits.h>
#include <unistd.h>
#include <vis.h>

#include <channel.h>
#include <libservice.h>

#include "confine_changes.h"
#include "bsdconfine.h"

struct cf_conn;

struct cf_waiter {
	struct cf_conn		*w_conn;
	struct fidl_bsd_request	*w_req;
};

struct cf_sess {
	LIST_ENTRY(cf_sess)	 s_link;
	char			 s_sid[CONFINE_SID_LEN + 1];
	uid_t			 s_uid;
	uint32_t		 s_state;	/* CONFINE_STATE_* */
	char			 s_command[1024];
	char			 s_dataset[MAXPATHLEN];
	int			 s_pd;		/* the controller, or -1 */
	int			 s_ctl;		/* its control socket, or -1 */
	bool			 s_started;
	struct cf_ended		 s_ended;
	bool			 s_have_ended;
	void			*s_hidden;	/* CF_CTL_HIDDEN, or NULL */
	size_t			 s_hiddenlen;
	struct cf_waiter	 s_open;	/* the pending Open reply */
	struct cf_conn		*s_owner;	/* the client that opened it */
	bool			 s_shell;	/* confine shell: recorded nowhere */
	char			 s_base[CONFINE_SID_LEN + 1];	/* shell: the base */
	int			 s_nshells;	/* live shells over this session */
	bool			 s_gone;	/* shell: staging removed, record kept
					   for its opener's Wait (RC7) */
	struct cf_rcache	*s_rc;		/* ReviewOpen's index (M6) */
	int			 s_rejpd;	/* a reject's child, or -1 */
	struct cf_waiter	 s_reject;	/* its pending reply */
	int			 s_nwait;
	struct cf_waiter	*s_wait;
};

struct cf_conn {
	LIST_ENTRY(cf_conn)	 c_link;
	struct fidl_bsd_connection *c_conn;
	int			 c_fd;
	bool			 c_writing;
	bool			 c_dead;
};

static LIST_HEAD(, cf_sess) cf_sessions = LIST_HEAD_INITIALIZER(cf_sessions);

static int	cf_reject_spawn(struct cf_sess *s);
static void	cf_rcache_free(struct cf_sess *s);
static int	cf_session_upper_mounted(const struct cf_sess *s);
static int	cf_review_prepare(struct fidl_bsd_request *req, const char *sid,
	    size_t sidlen, struct cf_sess **sp, int *metafdp, int *changesfdp,
	    bool *sealedp);
static LIST_HEAD(, cf_conn) cf_conns = LIST_HEAD_INITIALIZER(cf_conns);
static struct cf_config cf_cfg;
static const char *cf_cfgpath = CF_CONFIG;
static int cf_kq = -1;
static int cf_spawnsock = -1;

/* kevent udata tags. */
enum { CF_EV_LISTEN = 1, CF_EV_CONN, CF_EV_PD, CF_EV_CTL, CF_EV_REJECT };

/* MAC policies whose default label 5.2.1 accepts (CF0-29). */
static const struct {
	const char	*policy;
	const char	*deflt;
} cf_labels[] = {
	{ "mac_abac", "mac_abac/type=unlabeled" },
};

static void
cf_watch(int fd, short filter, u_short flags, void *udata)
{
	struct kevent kev;

	EV_SET(&kev, fd, filter, flags, 0, 0, udata);
	if (kevent(cf_kq, &kev, 1, NULL, 0, NULL) != 0 && !(flags & EV_DELETE))
		syslog(LOG_ERR, "kevent %d: %m", fd);
}

static struct cf_sess *
cf_sess_find(const char *sid, size_t len)
{
	struct cf_sess *s;

	if (len != CONFINE_SID_LEN)
		return (NULL);
	LIST_FOREACH(s, &cf_sessions, s_link)
		if (memcmp(s->s_sid, sid, CONFINE_SID_LEN) == 0)
			return (s);
	return (NULL);
}

static int
cf_sessions_running(uid_t uid, bool any)
{
	struct cf_sess *s;
	int n;

	n = 0;
	LIST_FOREACH(s, &cf_sessions, s_link)
		if (s->s_state == CONFINE_STATE_RUNNING &&
		    (any || s->s_uid == uid))
			n++;
	return (n);
}

/* The kernel-stamped sender of a request. */
static const struct channel_sender *
cf_sender(struct fidl_bsd_request *req)
{
	const struct channel_message *msg;

	msg = fidl_bsd_request_native(req);
	return (msg != NULL ? channel_message_sender(msg) : NULL);
}

static bool
cf_may(struct fidl_bsd_request *req, const struct cf_sess *s)
{
	const struct channel_sender *snd;

	snd = cf_sender(req);
	return (snd != NULL && (snd->uid == 0 || snd->uid == s->s_uid));
}

/*
 * Replies.  Every reply is queued on its connection; a connection that is
 * gone has released its requests already (cf_conn_drop).
 */
static void
cf_reply_open(struct cf_waiter *w, uint32_t err, const char *reason,
    const char *sid, int pty)
{
	struct bsd_confine_v1_Started r;

	memset(&r, 0, sizeof(r));
	r.error = err;
	r.reason = reason != NULL ? reason : "";
	r.reason_size = strlen(r.reason);
	r.sid = sid != NULL ? sid : "";
	r.sid_size = strlen(r.sid);
	r.pty = pty;
	if (w->w_conn != NULL && !w->w_conn->c_dead)
		(void)bsd_confine_v1_Confine_Open_reply(w->w_conn->c_conn,
		    w->w_req, &r);
	fidl_bsd_request_release(w->w_req);
	w->w_conn = NULL;
	w->w_req = NULL;
}

/*
 * Wait's answer.  The hidden names (D6) are the controller's
 * CF_CTL_HIDDEN, as cf_glue_hidden() made it: a u32 count of names left
 * out, then at most CONFINE_HIDDEN_MAX "class\0path\0" pairs.
 */
static void
cf_reply_wait(struct cf_waiter *w, uint32_t err, const struct cf_ended *e,
    const struct cf_sess *s)
{
	struct bsd_confine_v1_Confine_Wait_Result r;
	struct bsd_confine_v1_HiddenName hn[CONFINE_HIDDEN_MAX];
	const char *p, *end, *k;
	uint32_t more;
	size_t n;

	memset(&r, 0, sizeof(r));
	if (err != 0) {
		r.tag = bsd_confine_v1_Confine_Wait_Result_err_tag;
		r.value.err = err;
	} else {
		r.tag = bsd_confine_v1_Confine_Wait_Result_response_tag;
		r.value.response.how = e->ce_how;
		r.value.response.status = e->ce_status;
		r.value.response.reason = e->ce_reason;
		r.value.response.reason_size = strlen(e->ce_reason);
		n = 0;
		if (s != NULL && s->s_hidden != NULL &&
		    s->s_hiddenlen >= sizeof(more)) {
			memcpy(&more, s->s_hidden, sizeof(more));
			p = (const char *)s->s_hidden + sizeof(more);
			end = (const char *)s->s_hidden + s->s_hiddenlen;
			while (n < CONFINE_HIDDEN_MAX && p < end &&
			    memchr(p, '\0', (size_t)(end - p)) != NULL) {
				k = p;
				p += strlen(p) + 1;
				if (p >= end ||
				    memchr(p, '\0', (size_t)(end - p)) == NULL)
					break;
				hn[n].kind = __DECONST(char *, k);
				hn[n].kind_size = strlen(k);
				hn[n].path = __DECONST(char *, p);
				hn[n].path_size = strlen(p);
				p += strlen(p) + 1;
				n++;
			}
			r.value.response.hidden_more = more;
		}
		r.value.response.hidden = hn;
		r.value.response.hidden_size = n;
	}
	if (w->w_conn != NULL && !w->w_conn->c_dead)
		(void)bsd_confine_v1_Confine_Wait_reply(w->w_conn->c_conn,
		    w->w_req, &r);
	fidl_bsd_request_release(w->w_req);
	w->w_conn = NULL;
	w->w_req = NULL;
}

/* A session's end: answer the pending Open and every Wait. */
static void
cf_sess_ended(struct cf_sess *s, const struct cf_ended *e)
{
	int i;
	bool defer;

	s->s_ended = *e;
	s->s_have_ended = true;
	s->s_state = e->ce_how == CONFINE_ENDED_ABORTED ?
	    CONFINE_STATE_ABORTED : CONFINE_STATE_ENDED;
	if (s->s_open.w_req != NULL)
		cf_reply_open(&s->s_open, 0, NULL, s->s_sid, -1);
	/*
	 * confine shell records nothing (5.8.3): its base may be rejected
	 * again (its mounts went before ENDED, or with cf_sess_abort()), and
	 * its staging goes through a reject's child; its Waits are answered
	 * when that child is done (cf_reject_done), so a shell's CLI returns
	 * with nothing of it left (review 1, M7).
	 */
	defer = false;
	if (s->s_shell) {
		struct cf_sess *b;
		int error;

		if (s->s_base[0] != '\0' && (b = cf_sess_find(s->s_base,
		    strlen(s->s_base))) != NULL && b->s_nshells > 0)
			b->s_nshells--;
		s->s_base[0] = '\0';
		if (s->s_rejpd >= 0)
			defer = true;
		else if ((error = cf_reject_spawn(s)) == 0)
			defer = true;
		else
			syslog(LOG_ERR, "shell session %s: staging not "
			    "removed: %s", s->s_sid, strerror(error));
	}
	for (i = 0; !defer && i < s->s_nwait; i++)
		cf_reply_wait(&s->s_wait[i], 0, e, s);
	if (!defer) {
		free(s->s_wait);
		s->s_wait = NULL;
		s->s_nwait = 0;
	}
	if (s->s_ctl >= 0) {
		cf_watch(s->s_ctl, EVFILT_READ, EV_DELETE, NULL);
		(void)close(s->s_ctl);
	}
	s->s_ctl = -1;
	if (s->s_pd >= 0) {
		cf_watch(s->s_pd, EVFILT_PROCDESC, EV_DELETE, NULL);
		(void)close(s->s_pd);
	}
	s->s_pd = -1;
}

/*
 * A session whose header names no dataset: its name is the staging
 * dataset's child named by the sid, as the controller made it
 * (cf_zfs_session_dataset), "" on UFS staging.  Reject destroys it if it
 * exists; a failure leaves the record empty and reject derives it again.
 */
static void
cf_sess_dataset(struct cf_sess *s)
{
	int error;

	if (s->s_dataset[0] != '\0')
		return;
	if ((error = cf_zfs_session_dataset(cf_cfg.staging_root, s->s_sid,
	    s->s_dataset, sizeof(s->s_dataset))) != 0)
		syslog(LOG_WARNING, "session %s: dataset name: %s", s->s_sid,
		    strerror(error));
}

/*
 * The controller is gone without saying how the session ended (it died,
 * or confine stop killed it): its owning jail descriptors are closed, so
 * the jails and their processes are gone; unmount what it left under R and
 * mark the session aborted (5.12).
 */
static void
cf_sess_abort(struct cf_sess *s, const char *why)
{
	struct cf_ended e;
	char R[PATH_MAX];
	int sdir;

	snprintf(R, sizeof(R), "%s/%s/" CF_S_ROOT, cf_cfg.staging_root,
	    s->s_sid);
	(void)cf_unmount_under(R);
	sdir = open(cf_cfg.staging_root, O_SEARCH | O_DIRECTORY | O_CLOEXEC);
	if (sdir >= 0) {
		int fd = openat(sdir, s->s_sid, O_RDONLY | O_DIRECTORY |
		    O_NOFOLLOW | O_CLOEXEC);

		if (fd >= 0) {
			/*
			 * The controller recorded the session dataset; the
			 * daemon's record of a live session has none, and
			 * writing that would lose it, so reject could not
			 * destroy it (review 4, L6).  A controller killed
			 * before its first header write recorded nothing:
			 * the name is derived (core-a-r5).
			 */
			if (s->s_dataset[0] == '\0') {
				uid_t u;
				char st[64], cmd[1024];

				(void)cf_header_read(fd, &u, st, sizeof(st),
				    cmd, sizeof(cmd), s->s_dataset,
				    sizeof(s->s_dataset));
			}
			cf_sess_dataset(s);
			(void)cf_header_write(fd, s->s_sid, s->s_uid,
			    "aborted", s->s_command, s->s_dataset);
			/* The allowed sockets' link directories (5.12). */
			(void)cf_sockdirs_remove(fd, s->s_sid);
			(void)close(fd);
		}
		(void)close(sdir);
	}
	memset(&e, 0, sizeof(e));
	e.ce_how = CONFINE_ENDED_ABORTED;
	e.ce_status = CONFINE_EXIT_FAILURE;
	strlcpy(e.ce_reason, why, sizeof(e.ce_reason));
	syslog(LOG_NOTICE, "session %s aborted: %s", s->s_sid, why);
	cf_sess_ended(s, &e);
}

/* A message from a controller. */
static void
cf_ctl_event(struct cf_sess *s)
{
	struct cf_ended e;
	uint32_t type;
	size_t len;
	void *buf;
	int error, fd;

	error = cf_ctl_recv(s->s_ctl, &type, &buf, &len, &fd);
	if (error != 0) {
		/* Its process descriptor's exit reports the end. */
		cf_watch(s->s_ctl, EVFILT_READ, EV_DELETE, NULL);
		(void)close(s->s_ctl);
		s->s_ctl = -1;
		return;
	}
	switch (type) {
	case CF_CTL_STARTED:
		s->s_started = true;
		if (s->s_open.w_req != NULL)
			cf_reply_open(&s->s_open, 0, NULL, s->s_sid, fd);
		break;
	case CF_CTL_HIDDEN:
		/* The hint for Wait (D6): kept as the controller sent it. */
		free(s->s_hidden);
		s->s_hidden = buf;
		s->s_hiddenlen = len;
		buf = NULL;
		break;
	case CF_CTL_ENDED:
		if (len != sizeof(e))
			break;
		memcpy(&e, buf, sizeof(e));
		e.ce_reason[sizeof(e.ce_reason) - 1] = '\0';
		cf_sess_ended(s, &e);
		break;
	default:
		syslog(LOG_ERR, "session %s: control message %u", s->s_sid,
		    type);
	}
	if (fd >= 0)
		(void)close(fd);	/* sent (a duplicate) or unexpected */
	free(buf);
}

/*
 * Admission (5.2.1).
 */
static int
cf_label_check(pid_t pid, char *text, size_t len)
{
	char *s;
	mac_t label;
	size_t i;
	int error;

	text[0] = '\0';
	for (i = 0; i < nitems(cf_labels); i++) {
		if (mac_is_present(cf_labels[i].policy) != 1)
			continue;
		if (mac_prepare(&label, cf_labels[i].policy) != 0)
			return (errno);
		error = mac_get_pid(pid, label) == 0 ? 0 : errno;
		if (error == 0 && mac_to_text(label, &s) != 0)
			error = errno;
		mac_free(label);
		if (error != 0)
			return (error);
		error = strcmp(s, cf_labels[i].deflt) == 0 ? 0 : EPERM;
		if (error == 0 && text[0] == '\0')
			strlcpy(text, s, len);
		free(s);
		if (error != 0)
			return (error);
	}
	return (0);
}

static bool
cf_listed(char *const *list, int n, const char *name)
{
	int i;

	for (i = 0; i < n; i++)
		if (strcmp(list[i], name) == 0)
			return (true);
	return (false);
}

/* The caller: credential, refusals.  reason for the CLI on EPERM. */
static int
cf_admit(struct fidl_bsd_request *req, const uint64_t *tokwords,
    struct cf_cred *c, int *pdp, char *reason, size_t rlen)
{
	const struct channel_message *msg;
	const struct channel_process_identity *proc;
	const struct channel_sender *snd;
	struct auditpinfo_addr api;
	struct kinfo_proc kp;
	audit_token_t tok, now;
	gid_t groups[CF_NGROUPS + 1];
	char state[256];
	size_t len;
	int mib[4], pd, flag, error, i, n;

	*pdp = -1;
	reason[0] = '\0';
	memset(c, 0, sizeof(*c));
	msg = fidl_bsd_request_native(req);
	proc = msg != NULL ? channel_message_process(msg) : NULL;
	snd = msg != NULL ? channel_message_sender(msg) : NULL;
	if (proc == NULL || snd == NULL)
		return (EPERM);
	memcpy(&tok, tokwords, sizeof(tok));
	/*
	 * The token's process, held: its pid is not reused while we look.
	 * PD_DAEMON: closing this descriptor must never kill the caller.
	 */
	pd = pdopentoken(&tok, PD_DAEMON | PD_CLOEXEC);
	if (pd < 0) {
		/* A token of no live exec: never the sender's own. */
		snprintf(reason, rlen, "the request's audit token "
		    "names no live process");
		return (EPERM);
	}
	error = EPERM;
	/*
	 * The token, and the process it opens now, must be the sender as
	 * the kernel stamped the message at send time (review 1, H1): its
	 * pid, its lifetime ID and its image ID.  The pid alone would let a
	 * caller name its own next exec (a set-user-ID image) with a token
	 * whose exec generation it predicted; the uids and gids are checked
	 * against the stamp once read, below.
	 */
	if (audit_token_get(pd, 0, 0, &now) != 0 ||
	    audit_token_to_pid(now) != proc->pid ||
	    audit_token_to_pid(tok) != proc->pid ||
	    audit_token_to_uniqueid(now) != proc->uniqueid ||
	    audit_token_to_uniqueid(tok) != proc->uniqueid ||
	    audit_token_to_imageid(now) != snd->imageid ||
	    audit_token_to_imageid(tok) != snd->imageid ||
	    audit_token_to_execgen(now) != audit_token_to_execgen(tok)) {
		snprintf(reason, rlen, "the request's audit token "
		    "is not its sender's");
		goto fail;
	}
	c->cc_token = tok;
	c->cc_pid = proc->pid;
	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_PID;
	mib[3] = proc->pid;
	len = sizeof(kp);
	if (sysctl(mib, 4, &kp, &len, NULL, 0) != 0 || len != sizeof(kp))
		goto fail;
	mib[2] = KERN_PROC_GROUPS;
	len = sizeof(groups);
	if (sysctl(mib, 4, groups, &len, NULL, 0) != 0 ||
	    len < sizeof(gid_t))
		goto fail;
	n = (int)(len / sizeof(gid_t));
	memset(&api, 0, sizeof(api));
	api.ap_pid = proc->pid;
	if (auditon(A_GETPINFO_ADDR, &api, sizeof(api)) != 0) {
		error = errno;
		goto fail;
	}
	flag = 0;
	if (procctl(P_PID, proc->pid, PROC_NO_NEW_PRIVS_STATUS, &flag) != 0) {
		error = errno;
		goto fail;
	}
	/* Its limits, what its login class does not set (as su(1) keeps). */
	for (i = 0; i < RLIM_NLIMITS; i++) {
		int rmib[5] = { CTL_KERN, KERN_PROC, KERN_PROC_RLIMIT,
		    proc->pid, i };

		len = sizeof(c->cc_rlimit[i]);
		if (sysctl(rmib, 5, &c->cc_rlimit[i], &len, NULL, 0) != 0) {
			error = errno;
			goto fail;
		}
	}
	error = cf_label_check(proc->pid, c->cc_label, sizeof(c->cc_label));
	if (error != 0) {
		snprintf(reason, rlen, "the caller carries a MAC "
		    "label other than the default (nested sessions wait for "
		    "the NS series)");
		goto fail;
	}
	/* What we read belongs to the token's process and exec. */
	if (audit_token_check(&tok, 0) != 0) {
		error = ESRCH;
		goto fail;
	}
	error = EPERM;
	if (kp.ki_jid != 0) {
		snprintf(reason, rlen, "a jailed caller is refused");
		goto fail;
	}
	if (flag == PROC_NO_NEW_PRIVS_ENABLE) {
		snprintf(reason, rlen, "a caller with no-new-privs "
		    "(or attached to a supervisor) is refused");
		goto fail;
	}
	if ((kp.ki_cr_flags & KI_CRF_CAPABILITY_MODE) != 0) {
		snprintf(reason, rlen, "a caller in capability mode "
		    "is refused");
		goto fail;
	}
	/* The credential read is the one the kernel stamped at send time. */
	if (kp.ki_uid != snd->uid || groups[0] != snd->gid ||
	    audit_token_to_euid(tok) != snd->uid ||
	    audit_token_to_egid(tok) != snd->gid) {
		snprintf(reason, rlen, "the request's audit token "
		    "is not its sender's");
		error = EPERM;
		goto fail;
	}
	c->cc_ruid = kp.ki_ruid;
	c->cc_uid = kp.ki_uid;
	c->cc_svuid = kp.ki_svuid;
	c->cc_rgid = kp.ki_rgid;
	c->cc_gid = groups[0];
	c->cc_svgid = kp.ki_svgid;
	c->cc_ngroups = n - 1;
	for (i = 1; i < n; i++)
		c->cc_groups[i - 1] = groups[i];
	strlcpy(c->cc_login, kp.ki_login, sizeof(c->cc_login));
	strlcpy(c->cc_class, kp.ki_loginclass, sizeof(c->cc_class));
	c->cc_audit.ai_auid = api.ap_auid;
	c->cc_audit.ai_mask = api.ap_mask;
	c->cc_audit.ai_termid = api.ap_termid;
	c->cc_audit.ai_asid = api.ap_asid;
	c->cc_audit.ai_flags = api.ap_flags;

	/* Veriexec (R2-M6, Q26). */
	len = sizeof(state) - 1;
	if (sysctlbyname("security.mac.veriexec.state", state, &len, NULL,
	    0) == 0) {
		state[len] = '\0';
		if (strstr(state, "enforce") != NULL) {
			snprintf(reason, rlen, "unavailable while "
			    "Veriexec enforces");
			goto fail;
		}
	}
	/* Bounds (R2-M4, Q16, Q29). */
	if (c->cc_uid != 0) {
		struct passwd *pw;
		struct group *gr;

		if (cf_cfg.max_sessions_uid < 0) {
			snprintf(reason, rlen, "non-root sessions "
			    "are not enabled; set max_sessions_uid in "
			    CF_CONFIG);
			goto fail;
		}
		if (cf_cfg.nallow_users > 0 || cf_cfg.nallow_groups > 0) {
			bool ok = false;

			pw = getpwuid(c->cc_uid);
			if (pw != NULL && cf_listed(cf_cfg.allow_users,
			    cf_cfg.nallow_users, pw->pw_name))
				ok = true;
			for (i = 0; !ok && i < n; i++)
				if ((gr = getgrgid(groups[i])) != NULL &&
				    cf_listed(cf_cfg.allow_groups,
				    cf_cfg.nallow_groups, gr->gr_name))
					ok = true;
			if (!ok) {
				snprintf(reason, rlen, "the caller "
				    "is not in allow_users or allow_groups");
				goto fail;
			}
		}
		if (cf_sessions_running(c->cc_uid, false) >=
		    cf_cfg.max_sessions_uid) {
			snprintf(reason, rlen, "the caller has "
			    "max_sessions_uid sessions running");
			error = EAGAIN;
			goto fail;
		}
	}
	if (cf_cfg.max_sessions >= 0 &&
	    cf_sessions_running(0, true) >= cf_cfg.max_sessions) {
		snprintf(reason, rlen, "max_sessions sessions are "
		    "running");
		error = EAGAIN;
		goto fail;
	}
	/* The staging file system (Q12). */
	if ((error = cf_staging_check(cf_cfg.staging_root, reason, rlen)) !=
	    0)
		goto fail;
	*pdp = pd;
	return (0);
fail:
	(void)close(pd);
	return (error);
}

/*
 * A descriptor the CLI passed must survive the controller's forks and the
 * installer's exec: confine(1) sends them with their own inheritance state
 * (fidl_bsd_connection_preserve_sent_inheritance); a locked one would
 * vanish at the fork.  A directory is refused (TA7).
 */
static int
cf_stdio_ok(int fd)
{
	struct stat st;
	int state;

	if (fd < 0 || fstat(fd, &st) != 0)
		return (EBADF);
	if (S_ISDIR(st.st_mode))
		return (EISDIR);
	if (cap_clofork_get(fd, &state) != 0 ||
	    state != CAP_CLOFORK_UNLOCKED ||
	    cap_cloexec_get(fd, &state) != 0 ||
	    state != CAP_CLOEXEC_UNLOCKED)
		return (EINVAL);
	return (0);
}

/*
 * --expose (5.3.7): at most CF_MAXLIST absolute paths of fewer than
 * PATH_MAX bytes, with no NUL, empty, "." or ".." component.
 */
static int
cf_expose_ok(const struct bsd_confine_v1_OpenRequest *o, char *reason,
    size_t rlen)
{
	const char *p, *c, *end;
	size_t i;

	if (o->expose_size > CF_MAXLIST) {
		snprintf(reason, rlen, "more than %d --expose paths",
		    CF_MAXLIST);
		return (E2BIG);
	}
	for (i = 0; i < o->expose_size; i++) {
		p = o->expose[i].data;
		end = p + o->expose[i].data_size;
		if (o->expose[i].data_size == 0 ||
		    o->expose[i].data_size >= PATH_MAX || p[0] != '/' ||
		    memchr(p, '\0', o->expose[i].data_size) != NULL)
			goto bad;
		for (c = p + 1; c < end; c++) {
			const char *t = memchr(c, '/', (size_t)(end - c));

			if (t == NULL)
				t = end;
			if ((t - c == 1 && c[0] == '.') ||
			    (t - c == 2 && c[0] == '.' && c[1] == '.') ||
			    (t == c && t != end))
				goto bad;
			c = t;
		}
	}
	return (0);
bad:
	snprintf(reason, rlen, "--expose takes an absolute path with no "
	    "\".\" or \"..\" component");
	return (EINVAL);
}

/* The blob for the controller (bsdconfine.h). */
static int
cf_blob_make(const struct bsd_confine_v1_OpenRequest *o, void **bufp,
    size_t *lenp)
{
	struct cf_blob_hdr h;
	char *buf, *p;
	size_t len, i, j, envc;
	bool drop;

	memset(&h, 0, sizeof(h));
	h.bh_flags = o->flags;
	h.bh_argc = (uint32_t)o->argv_size;
	h.bh_nexclude = (uint32_t)cf_cfg.nmirror_exclude;
	h.bh_ninclude = (uint32_t)cf_cfg.nmirror_include;
	h.bh_ninterps = (uint32_t)cf_cfg.ninterps;
	h.bh_ncaller = (uint32_t)cf_cfg.ncaller_secrets;
	h.bh_nhost = (uint32_t)cf_cfg.nhost_secrets;
	h.bh_nflag = (uint32_t)cf_cfg.nsystem_credentials;
	h.bh_nunix = (uint32_t)cf_cfg.nunix_allow;
	h.bh_nexpose = (uint32_t)o->expose_size;
	h.bh_nephemeral = (uint32_t)cf_cfg.nephemeral;
	len = sizeof(h) + o->cwd_size + 1;
	for (i = 0; i < o->argv_size; i++)
		len += o->argv[i].data_size + 1;
	envc = 0;
	for (i = 0; i < o->env_size; i++)
		len += o->env[i].data_size + 1;
	for (i = 0; i < (size_t)cf_cfg.nmirror_exclude; i++)
		len += strlen(cf_cfg.mirror_exclude[i]) + 1;
	for (i = 0; i < (size_t)cf_cfg.nmirror_include; i++)
		len += strlen(cf_cfg.mirror_include[i]) + 1;
	for (i = 0; i < (size_t)cf_cfg.ninterps; i++)
		len += strlen(cf_cfg.interps[i]) + 1;
#define	CF_LIST_LEN(v, n) do {						\
	for (i = 0; i < (size_t)(n); i++)				\
		len += strlen((v)[i]) + 1;				\
} while (0)
	CF_LIST_LEN(cf_cfg.caller_secrets, cf_cfg.ncaller_secrets);
	CF_LIST_LEN(cf_cfg.host_secrets, cf_cfg.nhost_secrets);
	CF_LIST_LEN(cf_cfg.system_credentials, cf_cfg.nsystem_credentials);
	CF_LIST_LEN(cf_cfg.unix_allow, cf_cfg.nunix_allow);
	CF_LIST_LEN(cf_cfg.ephemeral, cf_cfg.nephemeral);
#undef CF_LIST_LEN
	for (i = 0; i < o->expose_size; i++)
		len += o->expose[i].data_size + 1;
	if (len > CF_CTL_MAX)
		return (E2BIG);
	if ((buf = malloc(len)) == NULL)
		return (ENOMEM);
	p = buf + sizeof(h);
#define	PUT(s, n) do { memcpy(p, (s), (n)); p[(n)] = '\0'; p += (n) + 1; } \
	while (0)
	PUT(o->cwd, o->cwd_size);
	for (i = 0; i < o->argv_size; i++)
		PUT(o->argv[i].data, o->argv[i].data_size);
	/* The environment, without the dropped names (D23). */
	for (i = 0; i < o->env_size; i++) {
		drop = memchr(o->env[i].data, '=', o->env[i].data_size) ==
		    NULL || memchr(o->env[i].data, '\0',
		    o->env[i].data_size) != NULL;
		for (j = 0; !drop && j < (size_t)cf_cfg.nenv_drop; j++) {
			size_t kl = strlen(cf_cfg.env_drop[j]);

			if (o->env[i].data_size > kl &&
			    memcmp(o->env[i].data, cf_cfg.env_drop[j], kl) ==
			    0 && o->env[i].data[kl] == '=')
				drop = true;
		}
		if (drop)
			continue;
		PUT(o->env[i].data, o->env[i].data_size);
		envc++;
	}
	for (i = 0; i < (size_t)cf_cfg.nmirror_exclude; i++)
		PUT(cf_cfg.mirror_exclude[i], strlen(cf_cfg.mirror_exclude[i]));
	for (i = 0; i < (size_t)cf_cfg.nmirror_include; i++)
		PUT(cf_cfg.mirror_include[i], strlen(cf_cfg.mirror_include[i]));
	for (i = 0; i < (size_t)cf_cfg.ninterps; i++)
		PUT(cf_cfg.interps[i], strlen(cf_cfg.interps[i]));
	for (i = 0; i < (size_t)cf_cfg.ncaller_secrets; i++)
		PUT(cf_cfg.caller_secrets[i], strlen(cf_cfg.caller_secrets[i]));
	for (i = 0; i < (size_t)cf_cfg.nhost_secrets; i++)
		PUT(cf_cfg.host_secrets[i], strlen(cf_cfg.host_secrets[i]));
	for (i = 0; i < (size_t)cf_cfg.nsystem_credentials; i++)
		PUT(cf_cfg.system_credentials[i],
		    strlen(cf_cfg.system_credentials[i]));
	for (i = 0; i < (size_t)cf_cfg.nunix_allow; i++)
		PUT(cf_cfg.unix_allow[i], strlen(cf_cfg.unix_allow[i]));
	for (i = 0; i < o->expose_size; i++)
		PUT(o->expose[i].data, o->expose[i].data_size);
	for (i = 0; i < (size_t)cf_cfg.nephemeral; i++)
		PUT(cf_cfg.ephemeral[i], strlen(cf_cfg.ephemeral[i]));
#undef PUT
	h.bh_envc = (uint32_t)envc;
	memcpy(buf, &h, sizeof(h));
	*bufp = buf;
	*lenp = (size_t)(p - buf);
	return (0);
}

static void
cf_open(void *ctx, struct fidl_bsd_connection *conn __unused,
    struct fidl_bsd_request *req, struct bsd_confine_v1_OpenRequest *o)
{
	struct cf_conn *cc = ctx;
	struct cf_spawn_req *sr;
	struct cf_sess *s;
	struct cf_waiter w;
	char reason[512], sid[CONFINE_SID_LEN + 1];
	int fds[CF_SFD_COUNT], sv[2], pd, cpd, error, i, rs;
	void *blob;
	size_t bloblen, cl;

	reason[0] = '\0';
	fidl_bsd_request_retain(req);
	w.w_conn = cc;
	w.w_req = req;
	sr = NULL;
	blob = NULL;
	pd = cpd = -1;
	sv[0] = sv[1] = -1;
	if (o->argv_size == 0 || (o->flags & ~CONFINE_OPEN_F_VALID) != 0 ||
	    o->net != CONFINE_NET_NONE || o->profile_size != 0 ||
	    o->cwd_size == 0 || o->cwd[0] != '/') {
		/* No profile (CF5) and no network mode but none (CF6) yet. */
		snprintf(reason, sizeof(reason), "a malformed "
		    "request, a profile or a network mode this version "
		    "lacks");
		error = EINVAL;
		goto fail;
	}
	if ((error = cf_expose_ok(o, reason, sizeof(reason))) != 0)
		goto fail;
	if ((error = cf_stdio_ok(o->fd0)) != 0 ||
	    (error = cf_stdio_ok(o->fd1)) != 0 ||
	    (error = cf_stdio_ok(o->fd2)) != 0) {
		snprintf(reason, sizeof(reason), "a descriptor "
		    "is a directory or cannot be inherited: %s",
		    strerror(error));
		goto fail;
	}
	/*
	 * The configuration, read for every request: an admin's change to
	 * the bounds applies to the next request with no restart.  A file
	 * that does not parse refuses the request and keeps nothing stale.
	 */
	{
		struct cf_config ncfg;

		error = cf_config_load(cf_cfgpath, &ncfg, reason,
		    sizeof(reason));
		if (error != 0) {
			cf_config_free(&ncfg);
			goto fail;
		}
		/* The staging root is the one the daemon started with. */
		strlcpy(ncfg.staging_root, cf_cfg.staging_root,
		    sizeof(ncfg.staging_root));
		cf_config_free(&cf_cfg);
		cf_cfg = ncfg;
	}
	if ((sr = calloc(1, sizeof(*sr))) == NULL) {
		error = ENOMEM;
		goto fail;
	}
	error = cf_admit(req, o->token, &sr->sr_cred, &cpd, reason,
	    sizeof(reason));
	if (error != 0) {
		if (reason[0] != '\0')
			syslog(LOG_NOTICE, "refused pid %d: %s",
			    audit_token_to_pid(*(const audit_token_t *)
			    (const void *)o->token), reason);
		goto fail;
	}
	if ((rs = cf_devfs_ruleset_resolve(cf_cfg.devfs_ruleset)) < 0) {
		syslog(LOG_ERR, "devfs ruleset %s: not found",
		    cf_cfg.devfs_ruleset);
		error = ENOENT;
		goto fail;
	}
	sr->sr_kind = CF_SPAWN_SESSION;
	sr->sr_len = sizeof(*sr);
	arc4random_buf(sr->sr_sid, sizeof(sr->sr_sid));
	(void)cf_sid_text(sr->sr_sid, sid, sizeof(sid));
	strlcpy(sr->sr_cfg.cw_staging_root, cf_cfg.staging_root,
	    sizeof(sr->sr_cfg.cw_staging_root));
	sr->sr_cfg.cw_devfs_ruleset = rs;
	/*
	 * confine shell (5.8.3): a read-only view over a sealed session of the
	 * caller's; the controller mounts its frozen upper read-only.
	 */
	if ((o->flags & CONFINE_OPEN_F_SHELL) != 0) {
		struct cf_sess *b;
		int bmeta, bchg;
		bool sealed;

		error = cf_review_prepare(req, o->base, o->base_size, &b,
		    &bmeta, &bchg, &sealed);
		if (bchg >= 0)
			(void)close(bchg);
		if (bmeta >= 0)
			(void)close(bmeta);
		if (error == 0 && (!sealed || b->s_shell))
			error = EAGAIN;
		/* Its frozen upper is reachable after a reboot too (M8). */
		if (error == 0)
			error = cf_session_upper_mounted(b);
		if (error != 0) {
			snprintf(reason, sizeof(reason), "confine shell: "
			    "the session %s", error == EAGAIN ?
			    "is not sealed" : error == ENOENT ? "does not exist" :
			    "cannot be read");
			goto fail;
		}
		strlcpy(sr->sr_base, b->s_sid, sizeof(sr->sr_base));
		strlcpy(sr->sr_base_dataset, b->s_dataset,
		    sizeof(sr->sr_base_dataset));
	} else if (o->base_size != 0) {
		error = EINVAL;
		goto fail;
	}
	if ((error = cf_blob_make(o, &blob, &bloblen)) != 0)
		goto fail;
	if (socketpair(PF_LOCAL, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
		error = errno;
		goto fail;
	}
	fds[CF_SFD_CTL] = sv[1];
	fds[CF_SFD_STDIN] = o->fd0;
	fds[CF_SFD_STDOUT] = o->fd1;
	fds[CF_SFD_STDERR] = o->fd2;
	fds[CF_SFD_CALLER] = cpd;
	error = cf_spawn(cf_spawnsock, sr, fds, CF_SFD_COUNT, &pd);
	(void)close(sv[1]);
	sv[1] = -1;
	(void)close(cpd);
	cpd = -1;
	if (error != 0)
		goto fail;
	error = cf_ctl_send(sv[0], CF_CTL_BLOB, blob, bloblen, -1);
	if (error != 0) {
		(void)pdkill(pd, SIGKILL);
		goto fail;
	}
	if ((s = calloc(1, sizeof(*s))) == NULL) {
		(void)pdkill(pd, SIGKILL);
		error = ENOMEM;
		goto fail;
	}
	strlcpy(s->s_sid, sid, sizeof(s->s_sid));
	s->s_uid = sr->sr_cred.cc_uid;
	s->s_state = CONFINE_STATE_RUNNING;
	s->s_shell = (o->flags & CONFINE_OPEN_F_SHELL) != 0;
	if (s->s_shell) {
		struct cf_sess *b;

		/* The base may not be rejected while this shell runs (M3). */
		strlcpy(s->s_base, sr->sr_base, sizeof(s->s_base));
		if ((b = cf_sess_find(s->s_base, strlen(s->s_base))) != NULL)
			b->s_nshells++;
	}
	cl = 0;
	for (i = 0; i < (int)o->argv_size; i++) {
		char vbuf[1024];

		if (cl >= sizeof(s->s_command) - 1)
			break;
		(void)strnvisx(vbuf, sizeof(vbuf), o->argv[i].data,
		    o->argv[i].data_size, VIS_WHITE | VIS_SAFE);
		if (i > 0)
			(void)strlcat(s->s_command, " ", sizeof(s->s_command));
		cl = strlcat(s->s_command, vbuf, sizeof(s->s_command));
	}
	s->s_pd = pd;
	s->s_ctl = sv[0];
	s->s_rejpd = -1;
	s->s_open = w;
	s->s_owner = cc;
	LIST_INSERT_HEAD(&cf_sessions, s, s_link);
	{
		struct kevent kev;

		EV_SET(&kev, s->s_pd, EVFILT_PROCDESC, EV_ADD, NOTE_EXIT, 0,
		    (void *)(uintptr_t)CF_EV_PD);
		(void)kevent(cf_kq, &kev, 1, NULL, 0, NULL);
		EV_SET(&kev, s->s_ctl, EVFILT_READ, EV_ADD, 0, 0,
		    (void *)(uintptr_t)CF_EV_CTL);
		(void)kevent(cf_kq, &kev, 1, NULL, 0, NULL);
	}
	syslog(LOG_INFO, "session %s for uid %u: %s", sid,
	    (u_int)s->s_uid, s->s_command);
	free(blob);
	free(sr);
	return;
fail:
	if (sv[0] >= 0)
		(void)close(sv[0]);
	if (sv[1] >= 0)
		(void)close(sv[1]);
	if (cpd >= 0)
		(void)close(cpd);
	if (pd >= 0)
		(void)close(pd);
	free(blob);
	free(sr);
	cf_reply_open(&w, (uint32_t)error, reason, NULL, -1);
}

static void
cf_info(void *ctx __unused, struct fidl_bsd_connection *conn,
    struct fidl_bsd_request *req, struct fidl_bsd_empty *e __unused)
{
	struct bsd_confine_v1_ProtocolInfo pi;

	pi.wire_version = CONFINE_WIRE_VERSION;
	(void)bsd_confine_v1_Confine_GetProtocolInfo_reply(conn, req, &pi);
}

static void
cf_wait(void *ctx, struct fidl_bsd_connection *conn __unused,
    struct fidl_bsd_request *req, struct bsd_confine_v1_ConfineWaitRequest *a)
{
	struct cf_waiter w, *grown;
	struct cf_sess *s;

	fidl_bsd_request_retain(req);
	w.w_conn = ctx;
	w.w_req = req;
	s = cf_sess_find(a->sid, a->sid_size);
	if (s == NULL || !cf_may(req, s)) {
		cf_reply_wait(&w, ENOENT, NULL, NULL);
		return;
	}
	if (s->s_have_ended && !(s->s_shell && s->s_rejpd >= 0)) {
		cf_reply_wait(&w, 0, &s->s_ended, s);
		return;
	}
	grown = reallocarray(s->s_wait, (size_t)s->s_nwait + 1,
	    sizeof(*grown));
	if (grown == NULL) {
		cf_reply_wait(&w, ENOMEM, NULL, NULL);
		return;
	}
	s->s_wait = grown;
	s->s_wait[s->s_nwait++] = w;
}

#define	CF_EMPTY_REPLY(name, conn, req, error) do {			\
	struct bsd_confine_v1_Confine_##name##_Result r;		\
									\
	memset(&r, 0, sizeof(r));					\
	if ((error) != 0) {						\
		r.tag = bsd_confine_v1_Confine_##name##_Result_err_tag;	\
		r.value.err = (uint32_t)(error);			\
	} else								\
		r.tag =							\
		    bsd_confine_v1_Confine_##name##_Result_response_tag;\
	(void)bsd_confine_v1_Confine_##name##_reply(conn, req, &r);	\
} while (0)

static void
cf_signal_req(void *ctx __unused, struct fidl_bsd_connection *conn,
    struct fidl_bsd_request *req,
    struct bsd_confine_v1_ConfineSignalRequest *a)
{
	struct cf_sess *s;
	uint32_t signo;
	int error;

	s = cf_sess_find(a->sid, a->sid_size);
	if (s == NULL || !cf_may(req, s))
		error = ENOENT;
	else if (a->signo != SIGINT && a->signo != SIGQUIT &&
	    a->signo != SIGHUP && a->signo != SIGTERM)
		error = EINVAL;
	else if (s->s_ctl < 0 || !s->s_started)
		error = ESRCH;
	else {
		signo = (uint32_t)a->signo;
		error = cf_ctl_send(s->s_ctl, CF_CTL_SIGNAL, &signo,
		    sizeof(signo), -1);
	}
	CF_EMPTY_REPLY(Signal, conn, req, error);
}

/* confine stop (5.1, R5-M6): kill the controller; the rest is 5.12. */
static void
cf_stop(void *ctx __unused, struct fidl_bsd_connection *conn,
    struct fidl_bsd_request *req, struct bsd_confine_v1_ConfineStopRequest *a)
{
	struct cf_sess *s;
	int error;

	s = cf_sess_find(a->sid, a->sid_size);
	if (s == NULL || !cf_may(req, s))
		error = ENOENT;
	else if (s->s_pd < 0)
		error = ESRCH;
	else {
		error = pdkill(s->s_pd, SIGKILL) == 0 ? 0 : errno;
		if (error == 0)
			syslog(LOG_NOTICE, "session %s: stop by uid %u",
			    s->s_sid, (u_int)cf_sender(req)->uid);
	}
	CF_EMPTY_REPLY(Stop, conn, req, error);
}

/*
 * Start a reject's child for s (review 1, M6): it removes the session's
 * staging and its dataset; its exit is watched (CF_EV_REJECT) and
 * cf_reject_done() finishes.
 */
static int
cf_reject_spawn(struct cf_sess *s)
{
	struct cf_spawn_req *sr;
	struct kevent kev;
	int error, pd;

	if ((sr = calloc(1, sizeof(*sr))) == NULL)
		return (ENOMEM);
	sr->sr_kind = CF_SPAWN_REJECT;
	sr->sr_len = sizeof(*sr);
	error = cf_sid_parse(s->s_sid, sr->sr_sid);
	strlcpy(sr->sr_cfg.cw_staging_root, cf_cfg.staging_root,
	    sizeof(sr->sr_cfg.cw_staging_root));
	strlcpy(sr->sr_dataset, s->s_dataset, sizeof(sr->sr_dataset));
	if (error == 0)
		error = cf_spawn(cf_spawnsock, sr, NULL, 0, &pd);
	free(sr);
	if (error != 0)
		return (error);
	EV_SET(&kev, pd, EVFILT_PROCDESC, EV_ADD, NOTE_EXIT, 0,
	    (void *)(uintptr_t)CF_EV_REJECT);
	if (kevent(cf_kq, &kev, 1, NULL, 0, NULL) != 0) {
		/* Its exit could not be watched: not started (review 2, L6). */
		error = errno;
		(void)close(pd);
		return (error);
	}
	s->s_rejpd = pd;
	return (0);
}

/*
 * confine reject: remove an ended session's staging and its dataset, in a
 * child of the spawner (review 1, M6); the answer goes when its process
 * descriptor reports the exit.
 */
static void
cf_reply_reject(struct cf_waiter *w, int error)
{
	struct bsd_confine_v1_Confine_Reject_Result r;

	memset(&r, 0, sizeof(r));
	if (error != 0) {
		r.tag = bsd_confine_v1_Confine_Reject_Result_err_tag;
		r.value.err = (uint32_t)error;
	} else
		r.tag = bsd_confine_v1_Confine_Reject_Result_response_tag;
	if (w->w_conn != NULL && !w->w_conn->c_dead)
		(void)bsd_confine_v1_Confine_Reject_reply(w->w_conn->c_conn,
		    w->w_req, &r);
	fidl_bsd_request_release(w->w_req);
	w->w_conn = NULL;
	w->w_req = NULL;
}

static void
cf_reject(void *ctx, struct fidl_bsd_connection *conn __unused,
    struct fidl_bsd_request *req,
    struct bsd_confine_v1_ConfineRejectRequest *a)
{
	struct cf_waiter w;
	struct cf_sess *s;
	int error;

	fidl_bsd_request_retain(req);
	w.w_conn = ctx;
	w.w_req = req;
	s = cf_sess_find(a->sid, a->sid_size);
	/* A confine shell is no session to reject (it records nothing). */
	if (s == NULL || !cf_may(req, s) || s->s_shell) {
		cf_reply_reject(&w, ENOENT);
		return;
	}
	/*
	 * EBUSY too while a confine shell shows this session (review 1, M3):
	 * its upper is under the shell's read-only mount.  CF3's accept and
	 * purge follow the same rule.
	 */
	if (s->s_state == CONFINE_STATE_RUNNING || s->s_rejpd >= 0 ||
	    s->s_nshells > 0) {
		cf_reply_reject(&w, EBUSY);
		return;
	}
	if ((error = cf_reject_spawn(s)) != 0) {
		cf_reply_reject(&w, error);
		return;
	}
	s->s_reject = w;
}

/* A reject's child ended: its exit status is the errno. */
static void
cf_reject_done(struct cf_sess *s, int status)
{
	int error;

	error = WIFEXITED(status) ? WEXITSTATUS(status) : EIO;
	(void)close(s->s_rejpd);
	s->s_rejpd = -1;
	if (s->s_reject.w_req != NULL)
		cf_reply_reject(&s->s_reject, error);
	/* A confine shell's Waits waited for its staging to go (M7). */
	if (s->s_shell && s->s_have_ended) {
		int i;

		for (i = 0; i < s->s_nwait; i++)
			cf_reply_wait(&s->s_wait[i], 0, &s->s_ended, s);
		free(s->s_wait);
		s->s_wait = NULL;
		s->s_nwait = 0;
	}
	if (error == 0 && s->s_shell && s->s_owner != NULL &&
	    !s->s_owner->c_dead) {
		/*
		 * A tombstone (re-check RC7): a Wait from the shell's CLI
		 * that comes after this still gets the end, not ENOENT.  It
		 * goes when the opener's connection does (cf_conn_drop).
		 */
		syslog(LOG_INFO, "session %s rejected", s->s_sid);
		s->s_gone = true;
		cf_rcache_free(s);
	} else if (error == 0) {
		syslog(LOG_INFO, "session %s rejected", s->s_sid);
		LIST_REMOVE(s, s_link);
		cf_rcache_free(s);
		free(s->s_wait);
		free(s->s_hidden);
		free(s);
	} else
		syslog(LOG_ERR, "session %s: reject: %s", s->s_sid,
		    strerror(error));
}

static void
cf_list(void *ctx __unused, struct fidl_bsd_connection *conn,
    struct fidl_bsd_request *req, struct fidl_bsd_empty *e __unused)
{
	struct bsd_confine_v1_Confine_List_Result r;
	struct bsd_confine_v1_SessionInfo *v;
	const struct channel_sender *snd;
	struct cf_sess *s;
	size_t n;

	memset(&r, 0, sizeof(r));
	snd = cf_sender(req);
	n = 0;
	LIST_FOREACH(s, &cf_sessions, s_link)
		n++;
	v = calloc(MAX(n, 1), sizeof(*v));
	if (v == NULL || snd == NULL) {
		r.tag = bsd_confine_v1_Confine_List_Result_err_tag;
		r.value.err = v == NULL ? ENOMEM : EPERM;
	} else {
		n = 0;
		LIST_FOREACH(s, &cf_sessions, s_link) {
			if (snd->uid != 0 && snd->uid != s->s_uid)
				continue;
			if (s->s_shell)
				continue;	/* records nothing (5.8.3) */
			if (n == 1024)
				break;
			v[n].sid = s->s_sid;
			v[n].sid_size = strlen(s->s_sid);
			v[n].uid = s->s_uid;
			v[n].state = s->s_state;
			v[n].command = s->s_command;
			v[n].command_size = strlen(s->s_command);
			n++;
		}
		r.tag = bsd_confine_v1_Confine_List_Result_response_tag;
		r.value.response.sessions = v;
		r.value.response.sessions_size = n;
	}
	(void)bsd_confine_v1_Confine_List_reply(conn, req, &r);
	free(v);
}

/*
 * confine review (5.8, CF2c): the session's meta directory, by descriptor
 * from the staging root with no link followed.
 */
static int
cf_session_dir(const struct cf_sess *s, const char *sub, int *fdp)
{
	int st, sd, error;

	*fdp = -1;
	if ((st = open(cf_cfg.staging_root, O_SEARCH | O_DIRECTORY |
	    O_CLOEXEC)) < 0)
		return (errno);
	sd = openat(st, s->s_sid, O_SEARCH | O_DIRECTORY | O_NOFOLLOW |
	    O_CLOEXEC);
	error = sd < 0 ? errno : 0;
	(void)close(st);
	if (sd < 0)
		return (error);
	if (sub == NULL) {
		*fdp = sd;
		return (0);
	}
	*fdp = openat(sd, sub, O_SEARCH | O_DIRECTORY | O_NOFOLLOW |
	    O_CLOEXEC);
	error = *fdp < 0 ? errno : 0;
	(void)close(sd);
	return (error);
}

/*
 * The daemon's record of a session's change set (review 1, M6): the seal
 * verdict, valid while meta/changes keeps the identity and times it had,
 * and, once ReviewOpen first needs it, the staged files sorted by path.
 * meta/changes is written once (renamed into place), so a new identity
 * means a new file; the verdict and the index are then made again.
 */
struct cf_rentry {
	char		*re_path;
	struct cf_staged re_st;
};

struct cf_rcache {
	dev_t		 rc_dev;
	ino_t		 rc_ino;
	off_t		 rc_size;
	struct timespec	 rc_mtime;
	struct timespec	 rc_ctime;
	struct stat	 rc_seal;	/* meta/SEAL as judged (zero: none) */
	bool		 rc_sealed;
	bool		 rc_indexed;
	struct cf_rentry *rc_v;
	size_t		 rc_n, rc_cap;
};

static void
cf_rcache_free(struct cf_sess *s)
{
	struct cf_rcache *rc;
	size_t i;

	if ((rc = s->s_rc) == NULL)
		return;
	for (i = 0; i < rc->rc_n; i++)
		free(rc->rc_v[i].re_path);
	free(rc->rc_v);
	free(rc);
	s->s_rc = NULL;
}

static bool
cf_rcache_valid(const struct cf_rcache *rc, const struct stat *st,
    const struct stat *seal)
{

	return (rc != NULL && rc->rc_seal.st_ino == seal->st_ino &&
	    rc->rc_seal.st_size == seal->st_size &&
	    rc->rc_seal.st_ctim.tv_sec == seal->st_ctim.tv_sec &&
	    rc->rc_seal.st_ctim.tv_nsec == seal->st_ctim.tv_nsec && rc->rc_dev == st->st_dev &&
	    rc->rc_ino == st->st_ino && rc->rc_size == st->st_size &&
	    rc->rc_mtime.tv_sec == st->st_mtim.tv_sec &&
	    rc->rc_mtime.tv_nsec == st->st_mtim.tv_nsec &&
	    rc->rc_ctime.tv_sec == st->st_ctim.tv_sec &&
	    rc->rc_ctime.tv_nsec == st->st_ctim.tv_nsec);
}

/* An ended session of the caller's, with its meta and changes open. */
static int
cf_review_prepare(struct fidl_bsd_request *req, const char *sid,
    size_t sidlen, struct cf_sess **sp, int *metafdp, int *changesfdp,
    bool *sealedp)
{
	struct cf_rcache *rc;
	struct cf_sess *s;
	struct stat st;
	struct stat sst;
	bool sealed;
	int error;

	*metafdp = *changesfdp = -1;
	s = cf_sess_find(sid, sidlen);
	if (s == NULL || !cf_may(req, s) || s->s_shell)
		return (ENOENT);
	if (s->s_state == CONFINE_STATE_RUNNING || s->s_rejpd >= 0)
		return (EBUSY);
	if ((error = cf_session_dir(s, CF_S_META, metafdp)) != 0)
		return (error);
	*changesfdp = openat(*metafdp, "changes", O_RDONLY | O_NOFOLLOW |
	    O_CLOEXEC);
	if (*changesfdp < 0) {
		error = errno == ENOENT ? EAGAIN : errno;
		goto fail;
	}
	if (fstat(*changesfdp, &st) != 0) {
		error = errno;
		goto fail;
	}
	/* A SEAL replaced or edited since is judged again. */
	if (fstatat(*metafdp, "SEAL", &sst, AT_SYMLINK_NOFOLLOW) != 0)
		memset(&sst, 0, sizeof(sst));
	if (cf_rcache_valid(s->s_rc, &st, &sst)) {
		*sealedp = s->s_rc->rc_sealed;
		*sp = s;
		return (0);
	}
	if ((error = cf_seal_check(*metafdp, s->s_sid, *changesfdp,
	    &sealed)) != 0)
		goto fail;
	cf_rcache_free(s);
	if ((rc = calloc(1, sizeof(*rc))) != NULL) {
		rc->rc_dev = st.st_dev;
		rc->rc_ino = st.st_ino;
		rc->rc_size = st.st_size;
		rc->rc_mtime = st.st_mtim;
		rc->rc_ctime = st.st_ctim;
		rc->rc_seal = sst;
		rc->rc_sealed = sealed;
		s->s_rc = rc;
	}
	*sealedp = sealed;
	*sp = s;
	return (0);
fail:
	if (*changesfdp >= 0)
		(void)close(*changesfdp);
	(void)close(*metafdp);
	*metafdp = *changesfdp = -1;
	return (error);
}

/*
 * Read-only rights on a descriptor handed to a client: read, seek and
 * fstat, and fcntl(2) limited to F_GETFL, which fdopen(3) asks before a
 * stream reads (the rights caph_limit_stream(3) gives a stream).  F_GETFL
 * only reports the open flags (O_RDONLY here).
 */
static int
cf_limit_ro(int fd)
{
	cap_rights_t r;

	if (cap_rights_limit(fd, cap_rights_init(&r, CAP_READ, CAP_SEEK,
	    CAP_FSTAT, CAP_FCNTL)) != 0 ||
	    cap_fcntls_limit(fd, CAP_FCNTL_GETFL) != 0)
		return (errno);
	return (0);
}

static void
cf_review(void *ctx __unused, struct fidl_bsd_connection *conn,
    struct fidl_bsd_request *req,
    struct bsd_confine_v1_ConfineReviewRequest *a)
{
	struct bsd_confine_v1_Confine_Review_Result r;
	struct cf_sess *s;
	bool sealed;
	int metafd, cfd, error;

	memset(&r, 0, sizeof(r));
	error = cf_review_prepare(req, a->sid, a->sid_size, &s, &metafd,
	    &cfd, &sealed);
	if (error == 0)
		error = cf_limit_ro(cfd);
	if (error != 0) {
		r.tag = bsd_confine_v1_Confine_Review_Result_err_tag;
		r.value.err = (uint32_t)error;
	} else {
		r.tag = bsd_confine_v1_Confine_Review_Result_response_tag;
		r.value.response.changes = cfd;
		r.value.response.flags = sealed ? CONFINE_REVIEW_F_SEALED : 0;
		r.value.response.state = s->s_state;
	}
	(void)bsd_confine_v1_Confine_Review_reply(conn, req, &r);
	if (cfd >= 0)
		(void)close(cfd);
	if (metafd >= 0)
		(void)close(metafd);
}

/* The index: the staged regular files the change set records. */
static int
cf_rcache_add(void *arg, const struct cf_change *ch)
{
	struct cf_rcache *rc = arg;
	struct cf_rentry *nv;

	if (!ch->ch_hasstaged || !ch->ch_hashed ||
	    (ch->ch_kind != CF_CH_CREATED && ch->ch_kind != CF_CH_MODIFIED &&
	    ch->ch_kind != CF_CH_SQLITE))
		return (0);
	if (rc->rc_n == rc->rc_cap) {
		nv = reallocarray(rc->rc_v, rc->rc_cap * 2 + 64, sizeof(*nv));
		if (nv == NULL)
			return (ENOMEM);
		rc->rc_v = nv;
		rc->rc_cap = rc->rc_cap * 2 + 64;
	}
	if ((rc->rc_v[rc->rc_n].re_path = strdup(ch->ch_path)) == NULL)
		return (ENOMEM);
	rc->rc_v[rc->rc_n].re_st = ch->ch_staged;
	rc->rc_n++;
	return (0);
}

static int
cf_rentry_cmp(const void *a, const void *b)
{

	return (strcmp(((const struct cf_rentry *)a)->re_path,
	    ((const struct cf_rentry *)b)->re_path));
}

/* Build the index once per change set; cfd is meta/changes. */
static int
cf_rcache_index(struct cf_sess *s, int cfd)
{
	struct cf_rcache *rc;
	FILE *fp;
	int fd, error;

	if ((rc = s->s_rc) == NULL)
		return (ENOMEM);
	if (rc->rc_indexed)
		return (0);
	if ((fd = dup(cfd)) < 0)
		return (errno);
	if (lseek(fd, 0, SEEK_SET) != 0 || (fp = fdopen(fd, "r")) == NULL) {
		error = errno;
		(void)close(fd);
		return (error);
	}
	error = cf_changes_read(fp, cf_rcache_add, rc);
	(void)fclose(fp);
	if (error != 0) {
		cf_rcache_free(s);
		return (error);
	}
	qsort(rc->rc_v, rc->rc_n, sizeof(*rc->rc_v), cf_rentry_cmp);
	rc->rc_indexed = true;
	return (0);
}

/*
 * On ZFS staging the session dataset is mounted at <sid>/upper again if a
 * reboot left it unmounted (canmount=noauto; review 1, M8), so the @seal
 * snapshot is reachable through it.  Checked by the dataset name statfs
 * reports at that point, not by the path alone.
 */
static int
cf_session_upper_mounted(const struct cf_sess *s)
{
	static const char *const opts[] = { "nosuid", NULL };
	char p[PATH_MAX];
	struct statfs sf;

	if (s->s_dataset[0] == '\0')
		return (0);
	if (snprintf(p, sizeof(p), "%s/%s/" CF_S_UPPER, cf_cfg.staging_root,
	    s->s_sid) >= (int)sizeof(p))
		return (ENAMETOOLONG);
	if (statfs(p, &sf) != 0)
		return (errno);
	if (strcmp(sf.f_fstypename, "zfs") == 0 &&
	    strcmp(sf.f_mntfromname, s->s_dataset) == 0 &&
	    strcmp(sf.f_mntonname, p) == 0)
		return (0);
	return (cf_nmount("zfs", s->s_dataset, p, opts));
}

/*
 * The staged file of a sealed session: from the @seal snapshot on ZFS
 * staging, from <sid>/upper elsewhere, one component at a time with no
 * link followed, and only the node the change set records (inode, size
 * and modification time; on ZFS the snapshot's device differs).
 */
static int
cf_review_open_file(const struct cf_sess *s, const char *path,
    const struct cf_staged *rec, int *fdp)
{
	char dir[PATH_MAX];
	const char *name;
	struct stat st;
	int sd, dfd, fd, error;

	*fdp = -1;
	if ((name = strrchr(path, '/')) == NULL || name[1] == '\0')
		return (ENOENT);
	if ((error = cf_session_upper_mounted(s)) != 0)
		return (error);
	if (snprintf(dir, sizeof(dir), "%s%s%.*s", CF_S_UPPER,
	    s->s_dataset[0] != '\0' ? "/" CF_SEAL_SNAPDIR : "",
	    (int)(name - path), path) >= (int)sizeof(dir))
		return (ENAMETOOLONG);
	if ((error = cf_session_dir(s, NULL, &sd)) != 0)
		return (error);
	dfd = cf_walk_nofollow(sd, dir);
	error = dfd < 0 ? errno : 0;
	(void)close(sd);
	if (dfd < 0)
		return (error);
	fd = openat(dfd, name + 1, O_RDONLY | O_NOFOLLOW | O_NONBLOCK |
	    O_CLOEXEC);
	error = fd < 0 ? errno : 0;
	(void)close(dfd);
	if (fd < 0)
		return (error);
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
	    (uint64_t)st.st_ino != rec->s_ino ||
	    (int64_t)st.st_size != rec->s_size ||
	    st.st_mtim.tv_sec != rec->s_mtime.tv_sec ||
	    st.st_mtim.tv_nsec != rec->s_mtime.tv_nsec ||
	    (s->s_dataset[0] == '\0' && (uint64_t)st.st_dev != rec->s_dev)) {
		(void)close(fd);
		return (ESTALE);
	}
	*fdp = fd;
	return (0);
}

/*
 * Whether the requester uid may read the staged node fd (review 1, M1;
 * re-check RC1: the caller's credential, not the session owner's):
 * a copy-up keeps a lower file's mode, owner and ACL, so a file the user
 * could only write must not be handed over for reading.  The kernel
 * decides it, in a child that takes uid and its login groups (as the
 * session's own reads are decided, O-1).  Root reads everything, as root
 * does on the host.  0, or EACCES.
 */
static int
cf_user_may_read(uid_t uid, int fd)
{
	gid_t groups[NGROUPS_MAX + 1];
	struct passwd *pw;
	pid_t pid;
	int ngroups, status;

	if (uid == 0)
		return (0);
	if ((pw = getpwuid(uid)) == NULL)
		return (EACCES);
	ngroups = (int)nitems(groups);
	if (getgrouplist(pw->pw_name, pw->pw_gid, groups, &ngroups) != 0)
		return (EACCES);
	if ((pid = fork()) < 0)
		return (errno);
	if (pid == 0) {
		/* Only async-signal-safe calls in the child. */
		if (setgroups(ngroups, groups) != 0 ||
		    setgid(pw->pw_gid) != 0 || setuid(uid) != 0)
			_exit(EACCES);
		_exit(faccessat(fd, "", R_OK, AT_EMPTY_PATH | AT_EACCESS) ==
		    0 ? 0 : EACCES);
	}
	while (waitpid(pid, &status, 0) < 0)
		if (errno != EINTR)
			return (errno);
	return (WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : EACCES);
}

static void
cf_review_open(void *ctx __unused, struct fidl_bsd_connection *conn,
    struct fidl_bsd_request *req,
    struct bsd_confine_v1_ConfineReviewOpenRequest *a)
{
	struct bsd_confine_v1_Confine_ReviewOpen_Result r;
	struct cf_rentry key, *e;
	struct cf_sess *s;
	char path[PATH_MAX];
	bool sealed;
	int metafd, cfd, fd, error;

	memset(&r, 0, sizeof(r));
	fd = -1;
	e = NULL;
	error = cf_review_prepare(req, a->sid, a->sid_size, &s, &metafd,
	    &cfd, &sealed);
	if (error == 0 && !sealed)
		error = EAGAIN;
	if (error == 0 && (a->path_size == 0 || a->path_size >= sizeof(path) ||
	    memchr(a->path, '\0', a->path_size) != NULL || a->path[0] != '/'))
		error = ENOENT;
	if (error == 0)
		error = cf_rcache_index(s, cfd);
	if (error == 0) {
		memcpy(path, a->path, a->path_size);
		path[a->path_size] = '\0';
		key.re_path = path;
		e = bsearch(&key, s->s_rc->rc_v, s->s_rc->rc_n,
		    sizeof(*s->s_rc->rc_v), cf_rentry_cmp);
		if (e == NULL)
			error = ENOENT;
	}
	if (error == 0)
		error = cf_review_open_file(s, e->re_path, &e->re_st, &fd);
	/*
	 * The requester's question (re-check RC1): could this caller read
	 * the file?  The requester is the session's user or root (cf_may).
	 */
	if (error == 0)
		error = cf_sender(req) == NULL ? EACCES :
		    cf_user_may_read((uid_t)cf_sender(req)->uid, fd);
	if (error == 0)
		error = cf_limit_ro(fd);
	if (error != 0) {
		r.tag = bsd_confine_v1_Confine_ReviewOpen_Result_err_tag;
		r.value.err = (uint32_t)error;
	} else {
		r.tag = bsd_confine_v1_Confine_ReviewOpen_Result_response_tag;
		r.value.response.file = fd;
	}
	(void)bsd_confine_v1_Confine_ReviewOpen_reply(conn, req, &r);
	if (fd >= 0)
		(void)close(fd);
	if (cfd >= 0)
		(void)close(cfd);
	if (metafd >= 0)
		(void)close(metafd);
}

static const struct bsd_confine_v1_Confine_server cf_server = {
	.GetProtocolInfo = cf_info,
	.Open = cf_open,
	.Wait = cf_wait,
	.Signal = cf_signal_req,
	.Stop = cf_stop,
	.Review = cf_review,
	.ReviewOpen = cf_review_open,
	.Reject = cf_reject,
	.List = cf_list,
};

/* Release a dead connection's pending requests, then the connection. */
static void
cf_conn_drop(struct cf_conn *cc)
{
	struct cf_sess *s;
	struct cf_sess *tmp;
	int i, j;

	cc->c_dead = true;
	LIST_FOREACH_SAFE(s, &cf_sessions, s_link, tmp) {
		/* A shell's tombstone goes with its opener (RC7). */
		if (s->s_gone && s->s_owner == cc) {
			LIST_REMOVE(s, s_link);
			free(s->s_wait);
			free(s->s_hidden);
			free(s);
			continue;
		}
		/*
		 * The client that opened a running session is gone: hang
		 * the session up, as a closed terminal does (5.12).
		 */
		if (s->s_owner == cc) {
			s->s_owner = NULL;
			if (s->s_ctl >= 0 && !s->s_have_ended)
				(void)cf_ctl_send(s->s_ctl, CF_CTL_HANGUP,
				    NULL, 0, -1);
		}
		if (s->s_reject.w_conn == cc) {
			fidl_bsd_request_release(s->s_reject.w_req);
			s->s_reject.w_conn = NULL;
			s->s_reject.w_req = NULL;
		}
		if (s->s_open.w_conn == cc) {
			fidl_bsd_request_release(s->s_open.w_req);
			s->s_open.w_conn = NULL;
			s->s_open.w_req = NULL;
		}
		for (i = j = 0; i < s->s_nwait; i++) {
			if (s->s_wait[i].w_conn == cc)
				fidl_bsd_request_release(s->s_wait[i].w_req);
			else
				s->s_wait[j++] = s->s_wait[i];
		}
		s->s_nwait = j;
	}
	cf_watch(cc->c_fd, EVFILT_READ, EV_DELETE, NULL);
	cf_watch(cc->c_fd, EVFILT_WRITE, EV_DELETE, NULL);
	LIST_REMOVE(cc, c_link);
	fidl_bsd_connection_destroy(cc->c_conn);
	free(cc);
}

static void
cf_accept(struct service_listener *listener)
{
	struct service_identity id;
	struct cf_conn *cc;
	int fd, error;

	memset(&id, 0, sizeof(id));
	id.size = sizeof(id);
	if (service_listener_accept(listener, &id, &fd) != 0) {
		/*
		 * The listener closes for good when SwitchBoard stops the
		 * unit: exit, and the sessions end with their controllers
		 * (5.12).
		 */
		if (errno == ECANCELED) {
			syslog(LOG_NOTICE, "the service is closing: exiting");
			exit(0);
		}
		if (errno != EINTR && errno != EAGAIN &&
		    errno != ECONNABORTED)
			syslog(LOG_ERR, "accept: %m");
		return;
	}
	if ((cc = calloc(1, sizeof(*cc))) == NULL) {
		(void)close(fd);
		return;
	}
	error = fidl_bsd_connection_create(fd, FIDL_BSD_SERVER, &cc->c_conn);
	if (error == 0)
		error = bsd_confine_v1_Confine_bind(cc->c_conn, &cf_server,
		    cc);
	if (error != 0) {
		syslog(LOG_ERR, "connection: %s", strerror(error));
		if (cc->c_conn != NULL)
			fidl_bsd_connection_destroy(cc->c_conn);
		else
			(void)close(fd);
		free(cc);
		return;
	}
	cc->c_fd = fidl_bsd_connection_fd(cc->c_conn);
	LIST_INSERT_HEAD(&cf_conns, cc, c_link);
	{
		struct kevent kev[2];

		EV_SET(&kev[0], cc->c_fd, EVFILT_READ, EV_ADD, 0, 0, cc);
		EV_SET(&kev[1], cc->c_fd, EVFILT_WRITE, EV_ADD | EV_DISABLE,
		    0, 0, cc);
		(void)kevent(cf_kq, kev, 2, NULL, 0, NULL);
	}
}

/*
 * At start (5.12): a session the previous daemon left running is aborted;
 * what its controller left mounted under R is unmounted.  Every session in
 * the staging tree enters the table for list and reject.
 */
static void
cf_recover(void)
{
	struct cf_sess *s;
	struct dirent *de;
	char state[32], R[PATH_MAX];
	uint8_t sid[CONFINE_SID_BYTES];
	DIR *d;
	int fd;

	if ((d = opendir(cf_cfg.staging_root)) == NULL)
		return;
	while ((de = readdir(d)) != NULL) {
		if (cf_sid_parse(de->d_name, sid) != 0)
			continue;
		fd = openat(dirfd(d), de->d_name, O_RDONLY | O_DIRECTORY |
		    O_NOFOLLOW | O_CLOEXEC);
		if (fd < 0)
			continue;
		if ((s = calloc(1, sizeof(*s))) == NULL) {
			(void)close(fd);
			break;
		}
		strlcpy(s->s_sid, de->d_name, sizeof(s->s_sid));
		s->s_pd = s->s_ctl = s->s_rejpd = -1;
		if (cf_header_read(fd, &s->s_uid, state, sizeof(state),
		    s->s_command, sizeof(s->s_command), s->s_dataset,
		    sizeof(s->s_dataset)) != 0) {
			syslog(LOG_WARNING, "session %s: no readable header",
			    s->s_sid);
			strlcpy(state, "running", sizeof(state));
			s->s_uid = 0;
			/* Nothing a failed read left is trusted. */
			s->s_dataset[0] = '\0';
		}
		cf_sess_dataset(s);
		snprintf(R, sizeof(R), "%s/%s/" CF_S_ROOT,
		    cf_cfg.staging_root, s->s_sid);
		(void)cf_unmount_under(R);
		/* Stale link directories of allowed sockets (5.5.2, 5.12). */
		(void)cf_sockdirs_remove(fd, s->s_sid);
		if (strcmp(state, "running") == 0) {
			(void)cf_header_write(fd, s->s_sid, s->s_uid,
			    "aborted", s->s_command, s->s_dataset);
			syslog(LOG_NOTICE, "session %s aborted: the daemon "
			    "restarted", s->s_sid);
			strlcpy(state, "aborted", sizeof(state));
		}
		s->s_shell = strcmp(state, "shell") == 0;
		s->s_state = strcmp(state, "aborted") == 0 ?
		    CONFINE_STATE_ABORTED : CONFINE_STATE_ENDED;
		s->s_have_ended = true;
		s->s_ended.ce_how = s->s_state == CONFINE_STATE_ENDED ?
		    CONFINE_ENDED_EXITED : CONFINE_ENDED_ABORTED;
		s->s_ended.ce_status = 0;
		strlcpy(s->s_ended.ce_reason, s->s_state == CONFINE_STATE_ENDED
		    ? "" : "the session was aborted", sizeof(s->s_ended.ce_reason));
		LIST_INSERT_HEAD(&cf_sessions, s, s_link);
		(void)close(fd);
	}
	closedir(d);
}

static void
usage(void)
{

	fprintf(stderr, "usage: BSDConfine [-f config]\n");
	exit(EX_USAGE);
}

int
main(int argc, char **argv)
{
	struct service_provider *provider;
	struct service_listener *listener;
	struct cf_conn *cc, *next;
	struct cf_sess *s;
	struct kevent kev;
	char errbuf[512];
	int ch, error, lfd;

	while ((ch = getopt(argc, argv, "f:")) != -1) {
		switch (ch) {
		case 'f':
			cf_cfgpath = optarg;
			break;
		default:
			usage();
		}
	}
	if (argc != optind)
		usage();
	openlog("BSDConfine", LOG_PID | LOG_PERROR, LOG_DAEMON);
	errbuf[0] = '\0';
	if ((error = cf_config_load(cf_cfgpath, &cf_cfg, errbuf,
	    sizeof(errbuf))) != 0)
		errx(1, "%s", errbuf[0] != '\0' ? errbuf : strerror(error));
	/* The spawner, before any library starts a thread (M13, TA1). */
	if ((error = cf_spawner_start(&cf_spawnsock)) != 0)
		errc(1, error, "the spawner");
	(void)signal(SIGPIPE, SIG_IGN);
	cf_recover();
	if ((cf_kq = kqueue()) < 0)
		err(1, "kqueue");
	/* A confine shell a crash left behind: its staging goes (5.8.3). */
	LIST_FOREACH(s, &cf_sessions, s_link)
		if (s->s_shell && (error = cf_reject_spawn(s)) != 0)
			syslog(LOG_ERR, "shell session %s: staging not "
			    "removed: %s", s->s_sid, strerror(error));
	/* An ambient provider (bsdconfine.ucl): no capability mode. */
	if (service_provider_create(&provider) != 0 ||
	    service_provider_protect(provider, SERVICE_PROTECT_EXTERNAL) != 0 ||
	    service_provider_expose(provider, CONFINE_SERVICE,
	    &listener) != 0 ||
	    service_provider_enter_ambient(provider) != 0)
		err(1, "exposing %s", CONFINE_SERVICE);
	lfd = service_listener_fd(listener);
	EV_SET(&kev, lfd, EVFILT_READ, EV_ADD, 0, 0,
	    (void *)(uintptr_t)CF_EV_LISTEN);
	if (kevent(cf_kq, &kev, 1, NULL, 0, NULL) != 0)
		err(1, "kevent");
	if (service_provider_ready(provider) != 0)
		err(1, "ready");
	syslog(LOG_INFO, "ready; staging %s", cf_cfg.staging_root);
	for (;;) {
		if (kevent(cf_kq, NULL, 0, &kev, 1, NULL) != 1)
			continue;	/* EINTR */
		if (kev.udata == (void *)(uintptr_t)CF_EV_LISTEN) {
			cf_accept(listener);
		} else if (kev.udata == (void *)(uintptr_t)CF_EV_REJECT) {
			LIST_FOREACH(s, &cf_sessions, s_link)
				if (s->s_rejpd == (int)kev.ident)
					break;
			if (s != NULL)
				cf_reject_done(s, (int)kev.data);
		} else if (kev.udata == (void *)(uintptr_t)CF_EV_PD ||
		    kev.udata == (void *)(uintptr_t)CF_EV_CTL) {
			LIST_FOREACH(s, &cf_sessions, s_link)
				if ((int)kev.ident == (kev.filter ==
				    EVFILT_PROCDESC ? s->s_pd : s->s_ctl))
					break;
			if (s == NULL)
				continue;
			if (kev.filter == EVFILT_READ) {
				cf_ctl_event(s);
			} else {
				/* Its last words first, if any. */
				while (s->s_ctl >= 0 && !s->s_have_ended)
					cf_ctl_event(s);
				if (!s->s_have_ended)
					cf_sess_abort(s, "the session's "
					    "controller ended");
				else if (s->s_pd >= 0) {
					(void)close(s->s_pd);
					s->s_pd = -1;
				}
			}
		} else {
			cc = kev.udata;
			if (fidl_bsd_connection_dispatch(cc->c_conn) != 0 ||
			    fidl_bsd_connection_error(cc->c_conn) != 0)
				cf_conn_drop(cc);
		}
		/* Output queued by any reply: watch for room to flush it. */
		LIST_FOREACH_SAFE(cc, &cf_conns, c_link, next) {
			bool w = fidl_bsd_connection_wants_write(cc->c_conn);

			if (w != cc->c_writing) {
				cc->c_writing = w;
				cf_watch(cc->c_fd, EVFILT_WRITE, w ? EV_ENABLE :
				    EV_DISABLE, cc);
			}
		}
	}
}
