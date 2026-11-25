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

struct eg_program {
	char			*path;		/* absolute, as declared */
	enum eg_broker_policy	 policy;
	char			 label[EG_LABEL_MAX];	/* broker_label, or "" */
	char			*source;	/* the drop-in that declared it */
};

struct eg_broker_conf {
	char		label[EG_LABEL_MAX];
	int32_t		priority;
};

/* An assign rule: every key given must match; the first match wins. */
struct eg_assign {
	int		jid;		/* -1: any */
	long		uid;		/* -1: any (the real uid) */
	char		*path_prefix;	/* NULL: any */
	char		label[EG_LABEL_MAX];
};

struct eg_config {
	int		 workers;
	bool		 no_taker_deny;		/* no_taker = "deny" */
	struct eg_broker_conf *brokers;
	size_t		 nbrokers;
	struct eg_assign *assigns;
	size_t		 nassigns;
	char		**allow_never;		/* drop-in names */
	size_t		 nallow_never;
	char		**code_runners;		/* beyond the built-in list */
	size_t		 ncode_runners;
	struct eg_program *programs;
	size_t		 nprograms;
};

/* policy.c */
int	eg_config_load(const char *path, const char *policy_base,
	    const char *policy_local, struct eg_config **cfgp, char *err,
	    size_t errlen);
void	eg_config_free(struct eg_config *cfg);
const struct eg_program *eg_config_program(const struct eg_config *cfg,
	    const char *path);
bool	eg_code_runner(const struct eg_config *cfg, const char *path);

/* guard.c */
struct eg_guard;
int	eg_guard_start(struct eg_config *cfg, struct eg_guard **gp);
int	eg_guard_serve_session(struct eg_guard *g, int session_fd,
	    const char *label);
void	eg_guard_stop(struct eg_guard *g);
uint64_t eg_guard_epoch(const struct eg_guard *g);

#endif /* !_BSDEXECGUARD_GUARD_H_ */
