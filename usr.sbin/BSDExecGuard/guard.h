/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * bsdexecguard(8), the reference exec guard: its configuration, its policy
 * declarations and its core.  The core is also built into the tests with
 * BSDEXECGUARD_TESTING, which leaves main() out (bsdexecguard.c) and lets a
 * test hand it Broker sessions with the label SwitchBoard would give.
 */

#ifndef _BSDEXECGUARD_GUARD_H_
#define	_BSDEXECGUARD_GUARD_H_

#include <sys/types.h>
#include <stdbool.h>
#include <stdint.h>

#define	EG_LABEL_MAX		64
#define	EG_DEFAULT_CONFIG	"/etc/execguard.ucl"
#define	EG_POLICY_BASE		"/usr/share/execguard/policy.d"
#define	EG_POLICY_LOCAL		"/usr/local/share/execguard/policy.d"

/* A program's declaration (policy.d): never, optional (the default), required. */
enum eg_broker_policy {
	EG_POLICY_OPTIONAL = 0,
	EG_POLICY_NEVER,
	EG_POLICY_REQUIRED,
};

/*
 * A file by identity: the device, inode and generation stat(2) gave when
 * the configuration was loaded (the exec event's def_fsid, def_fileid and
 * def_gen).  A hard link or a symbolic link to a declared program is the
 * same file.
 */
struct eg_ident {
	bool		valid;
	uint64_t	dev;
	uint64_t	ino;
	uint64_t	gen;
};

struct eg_program {
	char			*path;		/* absolute, as declared */
	struct eg_ident		 ident;		/* the file at load, if any */
	enum eg_broker_policy	 policy;
	char			 label[EG_LABEL_MAX];	/* broker_label, or "" */
	char			*source;	/* the drop-in that declared it */
	bool			 local;		/* from the local directory */
};

struct eg_broker_conf {
	char		label[EG_LABEL_MAX];
	int32_t		priority;
};

/* An assign rule: every key given must match; the first match wins. */
struct eg_assign {
	char		*jail;		/* the jail's name; NULL: any */
	long		uid;		/* -1: any (the real uid) */
	char		*path_prefix;	/* NULL: any */
	char		label[EG_LABEL_MAX];
};

struct eg_config {
	int		 workers;		/* 0: hold_max */
	bool		 no_taker_deny;		/* no_taker = "deny" */
	struct eg_broker_conf *brokers;
	size_t		 nbrokers;
	struct eg_assign *assigns;
	size_t		 nassigns;
	char		**allow_never;		/* drop-in names */
	size_t		 nallow_never;
	char		**code_runners;		/* beyond the built-in list */
	size_t		 ncode_runners;
	struct eg_ident	*runner_idents;		/* every code runner's file */
	size_t		 nrunner_idents;
	struct eg_program *programs;
	size_t		 nprograms;
	/* During a load only: a descriptor of "/" (policy.c), else -1. */
	int		 rootfd;
};

/* policy.c */
int	eg_config_load(const char *path, const char *policy_base,
	    const char *policy_local, struct eg_config **cfgp, char *err,
	    size_t errlen);
/*
 * As eg_config_load, every file reached from rootfd (a descriptor of "/")
 * by absolute path, symbolic links followed by the library itself
 * (eg_resolve_at): what capability mode allows (bsdexecguard.c's reload).
 * path, policy_base and policy_local must be absolute (EINVAL).
 */
int	eg_config_load_at(int rootfd, const char *path, const char *policy_base,
	    const char *policy_local, struct eg_config **cfgp, char *err,
	    size_t errlen);
/*
 * path (absolute) with every symbolic link resolved beneath rootfd, as
 * realpath(3) would, into buf: 0, or the errno (ELOOP after MAXSYMLINKS).
 */
int	eg_resolve_at(int rootfd, const char *path, char *buf, size_t len);
void	eg_config_free(struct eg_config *cfg);
const struct eg_program *eg_config_program(const struct eg_config *cfg,
	    const struct eg_ident *file, const char *path);
const struct eg_broker_conf *eg_config_broker(const struct eg_config *cfg,
	    const char *label);
bool	eg_code_runner(const struct eg_config *cfg, const char *path);
/* The code runners' paths (built-in, then code_runners); NULL past the end. */
const char *eg_code_runner_path(const struct eg_config *cfg, size_t i);
size_t	eg_code_runner_count(const struct eg_config *cfg);
bool	eg_path_under(const char *prefix, const char *path);

/* store.c: the compiled policy (mapped-state-library.md 10, G1). */
#define	EG_STORE_MANIFEST_LEN	64	/* SHA-256 of the inputs, then of the BE */
#define	EG_STORE_NOWAIT		0x0001	/* EWOULDBLOCK: another guard has it */
#define	EG_STORE_KEPT		0	/* eg_store_sync_config: unchanged */
#define	EG_STORE_COMPILED	0x0001	/* ... compiled, policy_gen + 1 */
#define	EG_STORE_BE_CHANGED	0x0002	/* ... and the boot environment changed */
struct eg_store;
struct eg_store_view;
struct mapstate_txn;
struct eg_store_prog {
	enum eg_broker_policy	policy;
	uint64_t		index;		/* in cfg->programs at compile */
	char			label[EG_LABEL_MAX];
};
/*
 * What the policy says of one exec (eg_store_classify, or the parsed form):
 * the program's declaration if any, the Broker label it names or the first
 * assign rule gives ("" for none), and no_taker.
 */
struct eg_class {
	bool			declared;
	enum eg_broker_policy	policy;		/* when declared */
	char			label[EG_LABEL_MAX];
	bool			no_taker_deny;
};
int	eg_store_open(int dirfd, uint32_t readers, uint32_t flags,
	    struct eg_store **stp);
int	eg_store_open_anon(uint32_t readers, struct eg_store **stp);
int	eg_store_close(struct eg_store *st);
bool	eg_store_anon(const struct eg_store *st);
bool	eg_store_rebuilt(const struct eg_store *st);
/* be NULL: this boot environment (vfs.root.mountfrom). */
void	eg_store_manifest(const struct eg_config *cfg, const char *be,
	    uint8_t out[EG_STORE_MANIFEST_LEN]);
int	eg_config_compile(const struct eg_config *cfg, struct eg_store *st,
	    struct mapstate_txn *tx,
	    const uint8_t manifest[EG_STORE_MANIFEST_LEN]);
int	eg_store_sync_config(struct eg_store *st, const struct eg_config *cfg,
	    const uint8_t manifest[EG_STORE_MANIFEST_LEN], int *whatp);
int	eg_store_generations(struct eg_store *st, uint64_t *policy_gen,
	    uint64_t *probe_gen);
int	eg_store_view_alloc(struct eg_store *st, struct eg_store_view **vp);
void	eg_store_view_free(struct eg_store_view *sv);
int	eg_store_program(struct eg_store_view *sv, const struct eg_ident *file,
	    const char *path, struct eg_store_prog *out);
int	eg_store_classify(struct eg_store_view *sv, const struct eg_ident *file,
	    const char *path, const char *jail, uint32_t ruid,
	    struct eg_class *out);
int	eg_store_runner(struct eg_store_view *sv, const struct eg_ident *file,
	    const char *path);
uint64_t eg_store_lookups(const struct eg_store *st);
/* The boot environment's identity, read once per process (store.c). */
const char *eg_store_be(void);

/* guard.c */
struct eg_guard;
/* The workers a guard with cfg runs (execguard_workers, hold_max). */
int	eg_guard_workers(const struct eg_config *cfg, int *np);
/*
 * The guard takes cfg (on success: on an error the caller keeps it), and
 * eg_guard_stop() frees the one in use.
 */
int	eg_guard_start(struct eg_config *cfg, struct eg_guard **gp);
/*
 * As eg_guard_start, deciding from st (compiled from cfg by the caller;
 * the guard keeps it compiled across reloads and owns it from here on:
 * eg_guard_stop() closes it).  st NULL: the parsed form only.
 */
int	eg_guard_start_store(struct eg_config *cfg, struct eg_store *st,
	    struct eg_guard **gp);
/* A session's fd is consumed; a label not under brokers is EPERM. */
int	eg_guard_serve_session(struct eg_guard *g, int session_fd,
	    const char *label);
/* A new configuration in place of the old (SIGHUP); the guard takes it. */
void	eg_guard_reload(struct eg_guard *g, struct eg_config *cfg);
/*
 * The READY switch (mapped-state-library.md 7.5 L7): compile the guard's
 * configuration into st and make it the store decisions read, at each
 * worker's next decision.  The guard owns st from a 0 return (on an error
 * the caller keeps it, and the store in use stays).  *whatp as
 * eg_store_sync_config's.
 */
int	eg_guard_swap_store(struct eg_guard *g, struct eg_store *st,
	    int *whatp);
/* Stop; the stores the guard owns are closed: the first close error, or 0. */
int	eg_guard_stop(struct eg_guard *g);
/* The store decisions read now, or NULL (the tests). */
struct eg_store *eg_guard_store(struct eg_guard *g);
uint64_t eg_guard_epoch(const struct eg_guard *g);
/* Sessions now; a descriptor readable once one has ended since. */
size_t	eg_guard_sessions(struct eg_guard *g);
int	eg_guard_ended_fd(struct eg_guard *g);
/* Registrations now; wait until there are n (the tests). */
size_t	eg_guard_registrations(struct eg_guard *g);
void	eg_guard_wait_registrations(struct eg_guard *g, size_t n);

#endif /* !_BSDEXECGUARD_GUARD_H_ */
