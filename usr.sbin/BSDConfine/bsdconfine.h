/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * BSDConfine(8), the confine(1) session daemon (confine-and-learning-mode.md
 * rev 3.3, slice CF2a): its internal interfaces.
 *
 *	bsdconfine.c	main(): the spawner first, then the service, the
 *			admission (5.2.1) and the session table
 *	config.c	/etc/confine.ucl
 *	spawner.c	the single-threaded spawner (M13, TA1)
 *	session.c	the session controller (5.2.2, 5.2.3, 5.7)
 *	mirror.c	R's mounts: the mirrors, devfs, fdescfs, staging
 *	cred.c		the session's credential, set in a child (TA2)
 *	pty.c		the session pty
 *	staging.c	the staging tree: create, describe, remove
 *	zfs.c		the per-session dataset on ZFS staging
 *	actor.c		the actor process (5.2.3, 5.3.4; slice CF2b)
 *	overlay_glue.c	the overlay's policy: hidden classes, flagged reads,
 *			allowed host sockets and their hsock mounts (5.3.7,
 *			5.5.2; slice CF2b)
 */
#ifndef _BSDCONFINE_H_
#define	_BSDCONFINE_H_

#include <sys/types.h>
#include <sys/param.h>
#include <sys/limits.h>
#include <sys/user.h>
#include <sys/resource.h>

#include <bsm/audit.h>
#include <stdbool.h>
#include <stdint.h>
#include <termios.h>

#include "confine_proto.h"

#define	CF_CONFIG		"/etc/confine.ucl"
#define	CF_STAGING_ROOT		"/var/db/confine"
#define	CF_REVIEW_DEFAULTS	"/etc/defaults/confine-review.ucl"
#define	CF_DEVFS_RULES		"/etc/defaults/devfs.rules"
#define	CF_DEVFS_RULES_LOCAL	"/etc/devfs.rules"

/* R's own names (5.2.2), relative to R. */
#define	CF_R_CONFINE		"/.confine"
#define	CF_R_UPPER		"/.confine/upper"
#define	CF_R_DEV		"/dev"
#define	CF_R_FD			"/dev/fd"
#define	CF_R_HSOCK		"/.confine/hsock"

/* An allowed socket's link directory: <mount point>/.confine-sock/<sid>. */
#define	CF_SOCKDIR		".confine-sock"

/* The session directory's entries, relative to <staging_root>/<sid>. */
#define	CF_S_HEADER		"session.ucl"
#define	CF_S_META		"meta"
#define	CF_S_JOURNAL		"journal"
#define	CF_S_UPPER		"upper"
#define	CF_S_SKEL		"skel"
#define	CF_S_ROOT		"root"

#define	CF_MAXLIST		64	/* entries of a configuration list */
_Static_assert(CF_MAXLIST == CONFINE_EXPOSE_MAX,
    "confine(1)'s --expose bound is the daemon's list bound");

/*
 * /etc/confine.ucl (config.c).  An unset bound is -1: non-root sessions
 * are refused until the admin sets max_sessions_uid (R2-M4, Q16, Q29).
 */
struct cf_config {
	char	 staging_root[PATH_MAX];
	int	 max_sessions;		/* -1: unbounded */
	int	 max_sessions_uid;	/* -1: non-root refused */
	int	 nallow_users;
	char	*allow_users[CF_MAXLIST];
	int	 nallow_groups;
	char	*allow_groups[CF_MAXLIST];
	char	 devfs_ruleset[64];	/* a name or a number */
	int	 nmirror_exclude;
	char	*mirror_exclude[CF_MAXLIST];	/* fstypes */
	int	 nmirror_include;
	char	*mirror_include[CF_MAXLIST];	/* jail paths */
	int	 nenv_drop;
	char	*env_drop[CF_MAXLIST];
	int	 ninterps;
	char	*interps[CF_MAXLIST];	/* linux_interpreters, or none */
	/* The hidden and flagged classes (5.3.7), from confine-review.ucl. */
	int	 ncaller_secrets;
	char	*caller_secrets[CF_MAXLIST];	/* relative to the home */
	int	 nhost_secrets;
	char	*host_secrets[CF_MAXLIST];	/* absolute patterns */
	int	 nsystem_credentials;
	char	*system_credentials[CF_MAXLIST];	/* flagged reads */
	int	 nunix_allow;
	char	*unix_allow[CF_MAXLIST];	/* unix_allow_default (5.5.2) */
	int	 nephemeral;
	char	*ephemeral[CF_MAXLIST];	/* listed, never applied (5.8.1) */
};

int	cf_config_load(const char *path, struct cf_config *cfg, char *errbuf,
	    size_t errlen);
void	cf_config_free(struct cf_config *cfg);

/*
 * The caller, as the daemon read it from the audit token (5.2.1, TA3).
 * Fixed size: it travels to the spawner and the controller as bytes.
 */
#define	CF_NGROUPS		(NGROUPS_MAX + 1)
#define	CF_LABELLEN		256
struct cf_cred {
	audit_token_t	 cc_token;
	pid_t		 cc_pid;
	uid_t		 cc_ruid, cc_uid, cc_svuid;
	gid_t		 cc_rgid, cc_gid, cc_svgid;
	int		 cc_ngroups;
	gid_t		 cc_groups[CF_NGROUPS];
	char		 cc_login[MAXLOGNAME];
	char		 cc_class[LOGINCLASSLEN + 1];
	struct auditinfo_addr cc_audit;
	char		 cc_label[CF_LABELLEN];	/* mac_to_text, or "" */
	/* The caller's resource limits: what its class does not set. */
	struct rlimit	 cc_rlimit[RLIM_NLIMITS];
};

/*
 * The spawner's request (spawner.c; design CF2a "{u32 kind, u32 len,
 * sid[16], credential record}"), with descriptors by SCM_RIGHTS in this
 * order, and its reply "{error, pd}" with the controller's process
 * descriptor.
 */
#define	CF_SPAWN_SESSION	1
#define	CF_SPAWN_REJECT		2	/* remove a session's staging; no fds */
enum {
	CF_SFD_CTL,		/* the controller's end of its control socket */
	CF_SFD_STDIN,
	CF_SFD_STDOUT,
	CF_SFD_STDERR,
	CF_SFD_CALLER,		/* the caller's process descriptor */
	CF_SFD_COUNT
};
struct cf_spawn_req {
	uint32_t	 sr_kind;
	uint32_t	 sr_len;	/* sizeof(struct cf_spawn_req) */
	uint8_t		 sr_sid[CONFINE_SID_BYTES];
	struct cf_cred	 sr_cred;
	struct cf_config_wire {
		char	 cw_staging_root[PATH_MAX];
		int	 cw_devfs_ruleset;	/* resolved number */
	}		 sr_cfg;
	char		 sr_dataset[MAXPATHLEN];	/* REJECT: the session's */
	/* SESSION with CONFINE_OPEN_F_SHELL: the sealed session shown. */
	char		 sr_base[CONFINE_SID_LEN + 1];
	char		 sr_base_dataset[MAXPATHLEN];
};
struct cf_spawn_reply {
	int32_t		 sp_error;
	int32_t		 sp_pad;
};

void	cf_assert_single_threaded(pid_t self);
int	cf_spawner_start(int *sockp);	/* fork it: before any thread */
int	cf_spawn(int sock, const struct cf_spawn_req *req, const int *fds,
	    int nfds, int *pdp);
void	cf_reject_main(const struct cf_spawn_req *req) __dead2;

/*
 * The control socket between the daemon and one controller (SOCK_STREAM,
 * framed {u32 type, u32 len, payload}).
 */
#define	CF_CTL_BLOB	1	/* daemon: flags, cwd, argv, env, config */
#define	CF_CTL_SIGNAL	2	/* daemon: u32 signo */
#define	CF_CTL_STARTED	3	/* controller: the pty master by SCM_RIGHTS,
				   if any; then the session runs */
#define	CF_CTL_ENDED	4	/* controller: struct cf_ended */
#define	CF_CTL_HANGUP	5	/* daemon: the client that opened the session
				   is gone: hang the session up (5.12) */
#define	CF_CTL_HIDDEN	6	/* controller, before ENDED: the hidden names
				   looked up (D6), "class\0path\0" pairs */
struct cf_ctl_hdr {
	uint32_t	ch_type;
	uint32_t	ch_len;
};
struct cf_ended {
	uint32_t	ce_how;		/* CONFINE_ENDED_* */
	int32_t		ce_status;
	char		ce_reason[1024];
};
#define	CF_CTL_MAX	(16 * 1024 * 1024)	/* a blob's bound */

int	cf_ctl_send(int s, uint32_t type, const void *buf, size_t len,
	    int fd);
int	cf_ctl_recv(int s, uint32_t *typep, void **bufp, size_t *lenp,
	    int *fdp);

/*
 * The blob: what the controller needs from the request besides the
 * credential.  Strings NUL-separated: cwd, then argc arguments, then envc
 * environment entries, then the overlay's settings from the
 * configuration (exclusions, interpreters, the classes, the allowed
 * sockets), the request's --expose paths and the configuration's
 * ephemeral paths, in the header's order.
 */
struct cf_blob_hdr {
	uint32_t	bh_flags;	/* CONFINE_OPEN_F_* */
	uint32_t	bh_argc;
	uint32_t	bh_envc;
	uint32_t	bh_nexclude;	/* mirror_exclude fstypes */
	uint32_t	bh_ninclude;	/* mirror_include paths */
	uint32_t	bh_ninterps;	/* linux_interpreters (0: built in) */
	uint32_t	bh_ncaller;	/* caller_secrets patterns */
	uint32_t	bh_nhost;	/* host_secrets patterns */
	uint32_t	bh_nflag;	/* system_credentials patterns */
	uint32_t	bh_nunix;	/* allowed host sockets */
	uint32_t	bh_nexpose;	/* --expose paths */
	uint32_t	bh_nephemeral;	/* ephemeral paths (5.8.1; CF2c) */
};

/* The controller (session.c): the spawner's child; never returns. */
void	cf_session_main(const struct cf_spawn_req *req, int *fds)
	    __dead2;

/* mirror.c */
struct cf_mirrors;
struct cf_mirrors *cf_mirrors_create(const char *R, const char *staging,
	    char *const *exclude, int nexclude, char *const *include,
	    int ninclude);
int	cf_mirror_root(struct cf_mirrors *m);
int	cf_mirror_ensure(void *arg, dev_t dev);
int	cf_mirrors_vq_unmount(struct cf_mirrors *m);
void	cf_mirrors_teardown(struct cf_mirrors *m);
void	cf_mirrors_set_forget(struct cf_mirrors *m, void (*fn)(void *, dev_t),
	    void *arg);
void	cf_mirrors_set_mounter(struct cf_mirrors *m, int sock,
	    void (*fatal)(void *), void *arg);
void	cf_mounter_main(void) __dead2;
/* A test kernel's mirror pause point (mirror.c, cf_mirrors_set_pause). */
#define	CF_TEST_PAUSE_DIR	"/var/run/confine-test"
void	cf_mirrors_set_pause(struct cf_mirrors *m, const char *sid);
/* Test kernels only (mirror.c): is this one; pause at <base>.at/.go. */
bool	cf_test_kernel(void);
void	cf_test_pause_at(const char *base, const char *what);
/* The staging pause point: after the session dataset, before the header. */
#define	CF_TEST_PAUSE_STAGING	CF_TEST_PAUSE_DIR "/staging"
/*
 * The teardown pause point (CF2c review 1, H1): "quiesce" before
 * dq_overlay_quiesce(), "seal" when cf_seal() starts.  The copy-job pause
 * point: a copy thread about to run a job (DQ_OVERLAY_CP_COPY_JOB).
 */
#define	CF_TEST_PAUSE_TEARDOWN	CF_TEST_PAUSE_DIR "/teardown"
#define	CF_TEST_PAUSE_COPYJOB	CF_TEST_PAUSE_DIR "/copyjob"
int	cf_mirrors_jails_refresh(struct cf_mirrors *m);
int	cf_mirrors_hidden(struct cf_mirrors *m, const char *path,
	    char *jroot, size_t jlen);
bool	cf_under(const char *path, const char *dir);
int	cf_walk_nofollow(int dirfd, const char *rel);
int	cf_nmount(const char *fstype, const char *from, const char *on,
	    const char *const *flags);
int	cf_unmount_under(const char *dir);
struct fsid;
int	cf_unmount_fsid(const struct fsid *fsid);

/* devfs (mirror.c) */
int	cf_devfs_ruleset_resolve(const char *name);
int	cf_devfs_setup(const char *devdir, int ruleset);

/* cred.c: steps 1-4a (pre), 5 by the caller, 6-9 (post) of 5.2.3. */
struct cf_step_error {
	int		 se_step;
	int		 se_errno;
	char		 se_what[128];
};
int	cf_cred_pre(const struct cf_cred *c, bool attribute,
	    struct cf_step_error *e);
int	cf_cred_attribute(const struct cf_cred *c, int pd, pid_t pid,
	    struct cf_step_error *e);
int	cf_cred_post(const struct cf_cred *c, bool session, int ttyfd,
	    const struct termios *tio, const struct winsize *ws,
	    struct cf_step_error *e);

/* pty.c */
struct cf_pty {
	int		 cp_master;
	int		 cp_slave;
	bool		 cp_have_tio;
	struct termios	 cp_tio;
	struct winsize	 cp_ws;
};
int	cf_pty_open(struct cf_pty *p, const int *stdio, uid_t uid,
	    gid_t ttygid);

/* staging.c */
int	cf_staging_check(const char *root, char *errbuf, size_t errlen);
int	cf_sid_text(const uint8_t *sid, char *out, size_t len);
int	cf_sid_parse(const char *text, uint8_t *sid);
int	cf_header_write(int sdirfd, const char *sid, uid_t uid,
	    const char *state, const char *command, const char *dataset);
int	cf_header_read(int sdirfd, uid_t *uidp, char *state, size_t slen,
	    char *command, size_t clen, char *dataset, size_t dlen);
struct ucl_object_s;
int	cf_header_append(int sdirfd, const char *key,
	    struct ucl_object_s *elem);
struct ucl_object_s *cf_header_list(int sdirfd, const char *key);
int	cf_tree_remove(int parentfd, const char *name);

/*
 * seal.c: seal steps 7 and 8 (5.7; CF2c): meta/changes, the ZFS snapshot,
 * meta/SEAL.  0, or the errno with the cause in reason.
 */
struct dq_overlay;
struct cf_review_rules;
struct cf_seal {
	struct dq_overlay	*s_o;
	int			 s_metafd;	/* <sid>/meta */
	int			 s_upperfd;	/* <sid>/upper */
	int			 s_lowerfd;	/* the host "/" */
	const char		*s_sid;
	const char		*s_ds;		/* the session dataset, or "" */
	const char		*s_home;	/* the caller's, or NULL */
	char *const		*s_ephemeral;
	int			 s_nephemeral;
	const struct cf_review_rules *s_rules;
};
int	cf_seal(const struct cf_seal *s, char *reason, size_t rlen);
int	cf_seal_check(int metafd, const char *sid, int changesfd,
	    bool *sealedp);
/* The snapshot a sealed session's frozen upper is read from on ZFS. */
#define	CF_SEAL_SNAPDIR		".zfs/snapshot/seal"

/* zfs.c: the per-session dataset on ZFS staging (5.2.2, R4-1). */
int	cf_zfs_dataset_of(const char *path, char *ds, size_t len);
int	cf_zfs_session_dataset(const char *staging_root, const char *sid,
	    char *ds, size_t len);
int	cf_zfs_create(const char *ds, const char *mountpoint);
int	cf_zfs_destroy(const char *ds);
int	cf_zfs_snapshot(const char *ds, const char *name);

/*
 * actor.c: the actor process (5.2.3's actor steps; it serves libdq's
 * overlay actor on its socket) and calls to it, one at a time.
 */
struct dq_overlay_mut;
int	cf_actor_start(const char *sid, const struct cf_cred *c, int ajd,
	    int *pdp, pid_t *pidp);
int	cf_actor_call(void *arg, const struct dq_overlay_mut *m);
int	cf_actor_readable(int fd, uid_t uid, gid_t gid, int mode);
void	cf_actor_stop(void);

/*
 * overlay_glue.c: the session's policy (5.3.7) and its allowed host
 * sockets (5.5.2).
 */
struct cf_mirrors;
struct dq_overlay;
struct cf_glue_conf {
	const struct cf_cred	*gc_cred;
	const char		*gc_sid;
	const char		*gc_R;
	int			 gc_lowerfd;	/* the controller's host "/" */
	struct cf_mirrors	*gc_ms;
	char *const		*gc_caller;	/* caller_secrets */
	int			 gc_ncaller;
	char *const		*gc_host;	/* host_secrets */
	int			 gc_nhost;
	char *const		*gc_flag;	/* system_credentials */
	int			 gc_nflag;
	char *const		*gc_expose;	/* --expose */
	int			 gc_nexpose;
};
int	cf_glue_init(const struct cf_glue_conf *gc, char *errbuf,
	    size_t errlen);
void	cf_glue_set_overlay(struct dq_overlay *o);
struct dq_event;
struct dq_resolve_body;
struct dq_overlay_name;
struct dq_overlay_verdict;
int	cf_glue_policy(void *arg, const struct dq_event *ev,
	    const struct dq_resolve_body *rb, const struct dq_overlay_name *n,
	    struct dq_overlay_verdict *v);
int	cf_glue_hidden(void **bufp, size_t *lenp);
const char *cf_glue_home(void);
int	cf_hsock_setup(int sdirfd, int skelfd, char *const *paths, int n,
	    int errfd);
struct kevent;
int	cf_hsock_watch(int kq);
void	cf_hsock_event(const struct kevent *kev);
int	cf_sockdirs_remove(int sdirfd, const char *sid);

#endif /* !_BSDCONFINE_H_ */
