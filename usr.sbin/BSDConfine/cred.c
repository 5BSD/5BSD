/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * The session's credential, taken by the installer child and the actor
 * (confine-and-learning-mode.md 5.2.3, R2-M1, TA2), in this order and
 * nothing else:
 *
 *  1. setaudit_addr: before the jail, whose root lacks the audit privilege;
 *  2. responsibility_set(2) to the caller, named by its audit token as
 *     admission verified it, while the process has not executed: the
 *     daemon's launch grant carries CAP_AUTH_ROLE_RESPONSIBILITY (`roles`
 *     in its manifest), which its forks still hold (kernel identity R2; it
 *     replaced cap_process ORIGIN_SET).  The actor does it here, before
 *     the jail; the installer's controller does it for the installer after
 *     attaching it to the session's queue (cf_cred_attribute()): attributed
 *     first, an installer whose caller is attached to or following a dq(4)
 *     queue would follow that queue, and the session's attach would be
 *     EBUSY (review 1 M2), while an attached process keeps its binding
 *     whatever it is attributed to;
 *  3. the responsible process must be the caller (R2-L5): its process ID
 *     and its lifetime ID (uniqueid) are the caller's audit token's;
 *  4. CLEAR: no discovery route (H3; CF0-12);
 *  4a. setusercontext(LOGIN_SETPRIORITY) while host root (U4, CF0-28);
 *  4b. the caller's resource limits (step 7's class overrides them);
 *  5. jail_attach_jd, by the caller of cf_cred_post;
 *  6. setsid, setlogin, and with a pty TIOCSCTTY and the terminal's modes
 *     and size (U5);
 *  7. setusercontext without SETUSER, SETGROUP, SETLOGIN, SETMAC, SETPATH,
 *     SETENV and SETPRIORITY: limits, umask, login class, CPU mask;
 *  8. __mac_set_proc with the caller's recorded label;
 *  9. setcred, last: every uid and gid and the groups at once.
 *
 * Nothing after step 9 needs privilege.  Each step that fails names
 * itself in the cf_step_error the child reports (exit 125).
 */

#include <sys/param.h>
#include <sys/cap_process.h>
#include <sys/ioctl.h>
#include <sys/mac.h>
#include <sys/sysctl.h>
#include <sys/ucred.h>
#include <sys/user.h>

#include <bsm/audit.h>
#include <bsm/libbsm.h>
#include <errno.h>
#include <login_cap.h>
#include <pwd.h>
#include <stdio.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

#include "bsdconfine.h"

static struct passwd cf_pw;
static char cf_pwbuf[4096];
static login_cap_t *cf_lc;

static int
cf_fail(struct cf_step_error *e, int step, int error, const char *what)
{

	e->se_step = step;
	e->se_errno = error;
	strlcpy(e->se_what, what, sizeof(e->se_what));
	return (error);
}

/*
 * Steps 2 and 3 for the not yet executed process pd names (pid), from a
 * process with the role that can see the caller: the controller, after the
 * installer's attach.
 */
int
cf_cred_attribute(const struct cf_cred *c, int pd, pid_t pid,
    struct cf_step_error *e)
{
	struct kinfo_proc kp;
	size_t len = sizeof(kp);
	int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, pid };

	memset(e, 0, sizeof(*e));
	if (responsibility_set(pd, &c->cc_token, 0) != 0)
		return (cf_fail(e, 2, errno, "responsibility to the caller"));
	if (sysctl(mib, 4, &kp, &len, NULL, 0) != 0)
		return (cf_fail(e, 3, errno, "the first process's kinfo_proc"));
	if (kp.ki_rpid != c->cc_pid ||
	    kp.ki_r_uniqueid != audit_token_to_uniqueid(c->cc_token))
		return (cf_fail(e, 3, EPERM,
		    "the responsible process is not the caller"));
	return (0);
}

int
cf_cred_pre(const struct cf_cred *c, bool attribute, struct cf_step_error *e)
{
	struct mac_cap_process_info info;
	struct passwd *pw;
	int error;
	int i;

	memset(e, 0, sizeof(*e));
	/* The caller's account and class, read before the jail. */
	error = getpwuid_r(c->cc_uid, &cf_pw, cf_pwbuf, sizeof(cf_pwbuf), &pw);
	if (pw == NULL)
		return (cf_fail(e, 0, error != 0 ? error : ENOENT,
		    "the caller's uid is not in the password database"));
	cf_lc = c->cc_class[0] != '\0' ?
	    login_getclassbyname(c->cc_class, &cf_pw) :
	    login_getpwclass(&cf_pw);
	if (cf_lc == NULL)
		return (cf_fail(e, 0, errno != 0 ? errno : ENOENT,
		    "the caller's login class"));

	if (setaudit_addr(&c->cc_audit, sizeof(c->cc_audit)) != 0)
		return (cf_fail(e, 1, errno, "setaudit_addr"));
	if (attribute) {
		if (responsibility_set(-1, &c->cc_token, 0) != 0)
			return (cf_fail(e, 2, errno,
			    "responsibility to the caller"));
		if (cap_process(MAC_CAP_PROCESS_INFO, -1, 0, &info) != 0)
			return (cf_fail(e, 3, errno, "cap_process INFO"));
		if (info.responsible_pid != c->cc_pid ||
		    info.responsible_uniqueid !=
		    audit_token_to_uniqueid(c->cc_token))
			return (cf_fail(e, 3, EPERM,
			    "the responsible process is not the caller"));
	}
	if (cap_process(MAC_CAP_PROCESS_CLEAR, -1, 0, NULL) != 0)
		return (cf_fail(e, 4, errno, "cap_process CLEAR"));
	if (cap_process(MAC_CAP_PROCESS_INFO, -1, 0, &info) != 0 ||
	    info.present != 0)
		return (cf_fail(e, 4, errno != 0 ? errno : EPERM,
		    "a discovery route survived CLEAR"));
	if (setusercontext(cf_lc, &cf_pw, c->cc_uid, LOGIN_SETPRIORITY) != 0)
		return (cf_fail(e, 41, errno, "the login class's priority"));
	/*
	 * 4b. The caller's resource limits, which step 7's login class then
	 * overrides where it sets one, as su(1) leaves them; host root may
	 * raise a hard limit back to the caller's.
	 */
	for (i = 0; i < RLIM_NLIMITS; i++)
		if (setrlimit(i, &c->cc_rlimit[i]) != 0)
			return (cf_fail(e, 42, errno, "the caller's limits"));
	return (0);
}

int
cf_cred_post(const struct cf_cred *c, bool session, int ttyfd, const struct termios *tio,
    const struct winsize *ws, struct cf_step_error *e)
{
	struct setcred wc = SETCRED_INITIALIZER;
	mac_t label;
	int i;
	int error;

	/* The actor takes no session and no terminal (5.2.3). */
	if (session && setsid() == -1)
		return (cf_fail(e, 6, errno, "setsid"));
	/* Always: an empty name too, or the controller's would stay (L1). */
	if (session && setlogin(c->cc_login) != 0)
		return (cf_fail(e, 6, errno, "setlogin"));
	if (session && ttyfd >= 0) {
		if (ioctl(ttyfd, TIOCSCTTY, NULL) != 0)
			return (cf_fail(e, 6, errno, "TIOCSCTTY"));
		if (tio != NULL && tcsetattr(ttyfd, TCSANOW, tio) != 0)
			return (cf_fail(e, 6, errno, "the terminal's modes"));
		if (ws != NULL && ioctl(ttyfd, TIOCSWINSZ, ws) != 0)
			return (cf_fail(e, 6, errno, "the terminal's size"));
	}
	if (setusercontext(cf_lc, &cf_pw, c->cc_uid, LOGIN_SETALL &
	    ~(LOGIN_SETUSER | LOGIN_SETGROUP | LOGIN_SETLOGIN | LOGIN_SETMAC |
	    LOGIN_SETPATH | LOGIN_SETENV | LOGIN_SETPRIORITY)) != 0)
		return (cf_fail(e, 7, errno, "setusercontext"));
	/*
	 * 7b. No hard limit above the caller's: the class may lower a limit,
	 * never raise one the caller (or its parent) had lowered (L3); su -l
	 * would need authentication to do that, a session must not.
	 */
	for (i = 0; i < RLIM_NLIMITS; i++) {
		struct rlimit rl;

		if (getrlimit(i, &rl) != 0)
			return (cf_fail(e, 7, errno, "getrlimit"));
		if (rl.rlim_max <= c->cc_rlimit[i].rlim_max)
			continue;
		rl.rlim_max = c->cc_rlimit[i].rlim_max;
		if (rl.rlim_cur > rl.rlim_max)
			rl.rlim_cur = rl.rlim_max;
		if (setrlimit(i, &rl) != 0)
			return (cf_fail(e, 7, errno, "the caller's hard limits"));
	}
	if (c->cc_label[0] != '\0') {
		if (mac_from_text(&label, c->cc_label) != 0)
			return (cf_fail(e, 8, errno, "the caller's MAC label"));
		error = mac_set_proc(label) == 0 ? 0 : errno;
		mac_free(label);
		if (error != 0)
			return (cf_fail(e, 8, error, "__mac_set_proc"));
	}
	wc.sc_uid = c->cc_uid;
	wc.sc_ruid = c->cc_ruid;
	wc.sc_svuid = c->cc_svuid;
	wc.sc_gid = c->cc_gid;
	wc.sc_rgid = c->cc_rgid;
	wc.sc_svgid = c->cc_svgid;
	wc.sc_supp_groups_nb = c->cc_ngroups;
	wc.sc_supp_groups = __DECONST(gid_t *, c->cc_groups);
	if (setcred(SETCREDF_UID | SETCREDF_RUID | SETCREDF_SVUID |
	    SETCREDF_GID | SETCREDF_RGID | SETCREDF_SVGID | SETCREDF_SUPP_GROUPS,
	    &wc, sizeof(wc)) != 0)
		return (cf_fail(e, 9, errno, "setcred"));
	login_close(cf_lc);
	cf_lc = NULL;
	return (0);
}
