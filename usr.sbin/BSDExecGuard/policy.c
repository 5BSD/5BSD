/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * bsdexecguard(8): the configuration (execguard.ucl(5)) and the policy
 * declarations of programs (policy.d), exec-guard-start-plan.md section 4.
 *
 * A declaration says whether a program may never be brokered, may be, or
 * must be.  Drop-ins come from the base directory (built with the system)
 * and the local one (installed with packages).  A drop-in counts only if
 * it is a regular file owned by root and not writable by its group or
 * others.  A "never" from the local directory counts only when the
 * administrator lists the drop-in again in allow_never, and a "never" for
 * a code runner (a shell or an interpreter) never counts: either is
 * logged and the program stays optional.  Later declarations of the same
 * program replace earlier ones; the base directory is read first.
 */

#include <sys/param.h>
#include <sys/stat.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include <ucl.h>

#include "guard.h"

/*
 * The shells and interpreters a "never" may not cover (D-EG3: the complete
 * list arrives with the base mute table; configuration adds code_runners).
 */
static const char *const eg_builtin_runners[] = {
	"/bin/sh", "/bin/csh", "/bin/tcsh", "/rescue/sh",
	"/libexec/ld-elf.so.1", "/usr/bin/env", "/usr/libexec/flua",
	"/usr/bin/awk", "/usr/bin/sed", "/usr/bin/xargs", "/usr/bin/find",
	"/usr/local/bin/bash", "/usr/local/bin/zsh", "/usr/local/bin/python3",
	"/usr/local/bin/perl", "/usr/local/bin/ruby", "/usr/local/bin/lua",
};

static void eg_err(char *, size_t, const char *, ...) __printflike(3, 4);

static void
eg_err(char *err, size_t errlen, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	(void)vsnprintf(err, errlen, fmt, ap);
	va_end(ap);
}

/*
 * The parsed document's top object.  libucl adds no chunk for an empty
 * file and so has no top object; an empty file is an empty object.  NULL
 * only when that object cannot be allocated.
 */
static ucl_object_t *
eg_ucl_root(struct ucl_parser *parser)
{
	ucl_object_t *root;

	root = ucl_parser_get_object(parser);
	if (root == NULL)
		root = ucl_object_typed_new(UCL_OBJECT);
	return (root);
}

static bool
eg_keys_valid(const ucl_object_t *obj, const char *const *keys, size_t n,
    const char **badp)
{
	const ucl_object_t *e;
	ucl_object_iter_t it = NULL;
	size_t i;

	while ((e = ucl_object_iterate(obj, &it, true)) != NULL) {
		for (i = 0; i < n; i++)
			if (strcmp(ucl_object_key(e), keys[i]) == 0)
				break;
		if (i == n) {
			*badp = ucl_object_key(e);
			return (false);
		}
	}
	return (true);
}

static int
eg_strings(const ucl_object_t *arr, char ***outp, size_t *np)
{
	const ucl_object_t *e;
	ucl_object_iter_t it = NULL;
	char **out;
	size_t n;

	if (arr == NULL) {
		*outp = NULL;
		*np = 0;
		return (0);
	}
	n = 0;
	out = calloc(ucl_array_size(arr) + 1, sizeof(*out));
	if (out == NULL)
		return (ENOMEM);
	while ((e = ucl_object_iterate(arr, &it, true)) != NULL) {
		if (ucl_object_type(e) != UCL_STRING ||
		    (out[n] = strdup(ucl_object_tostring(e))) == NULL) {
			while (n > 0)
				free(out[--n]);
			free(out);
			return (EINVAL);
		}
		n++;
	}
	*outp = out;
	*np = n;
	return (0);
}

static void
eg_strings_free(char **v, size_t n)
{

	while (n > 0)
		free(v[--n]);
	free(v);
}

static int
eg_label(const ucl_object_t *o, char *label)
{
	const char *s;

	if (o == NULL || ucl_object_type(o) != UCL_STRING)
		return (EINVAL);
	s = ucl_object_tostring(o);
	if (*s == '\0' || strlcpy(label, s, EG_LABEL_MAX) >= EG_LABEL_MAX)
		return (EINVAL);
	return (0);
}

static bool
eg_in(char *const *v, size_t n, const char *s)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (strcmp(v[i], s) == 0)
			return (true);
	return (false);
}

bool
eg_code_runner(const struct eg_config *cfg, const char *path)
{
	size_t i;

	for (i = 0; i < nitems(eg_builtin_runners); i++)
		if (strcmp(eg_builtin_runners[i], path) == 0)
			return (true);
	return (eg_in(cfg->code_runners, cfg->ncode_runners, path));
}

const struct eg_program *
eg_config_program(const struct eg_config *cfg, const char *path)
{
	size_t i;

	for (i = cfg->nprograms; i > 0; i--)
		if (strcmp(cfg->programs[i - 1].path, path) == 0)
			return (&cfg->programs[i - 1]);
	return (NULL);
}

/* One drop-in, already opened and checked: its program declarations. */
static int
eg_dropin(struct eg_config *cfg, int fd, const char *name, bool local,
    char *err, size_t errlen)
{
	static const char *const pkeys[] = { "broker", "broker_label" };
	const ucl_object_t *progs, *p, *o;
	ucl_object_t *root = NULL;
	struct ucl_parser *parser;
	struct eg_program *np, *prog;
	ucl_object_iter_t it = NULL;
	char dropin[NAME_MAX + 1], *dot;
	const char *bad, *s;
	int error;

	strlcpy(dropin, name, sizeof(dropin));
	if ((dot = strrchr(dropin, '.')) != NULL)
		*dot = '\0';
	parser = ucl_parser_new(UCL_PARSER_NO_FILEVARS |
	    UCL_PARSER_DISABLE_MACRO);
	if (parser == NULL)
		return (ENOMEM);
	if (!ucl_parser_add_fd(parser, fd) ||
	    ucl_parser_get_error(parser) != NULL) {
		eg_err(err, errlen, "%s: %s", name,
		    ucl_parser_get_error(parser));
		ucl_parser_free(parser);
		return (EINVAL);
	}
	root = eg_ucl_root(parser);
	error = 0;
	if (root == NULL) {
		error = ENOMEM;
		goto out;
	}
	if (!eg_keys_valid(root, (const char *const []){ "program" }, 1,
	    &bad)) {
		eg_err(err, errlen, "%s: unknown key %s", name, bad);
		error = EINVAL;
		goto out;
	}
	progs = ucl_object_lookup(root, "program");
	while (progs != NULL && (p = ucl_object_iterate(progs, &it, true)) !=
	    NULL) {
		if (ucl_object_type(p) != UCL_OBJECT ||
		    ucl_object_key(p)[0] != '/' ||
		    !eg_keys_valid(p, pkeys, nitems(pkeys), &bad)) {
			eg_err(err, errlen, "%s: bad program %s", name,
			    ucl_object_key(p));
			error = EINVAL;
			goto out;
		}
		np = reallocarray(cfg->programs, cfg->nprograms + 1,
		    sizeof(*np));
		if (np == NULL) {
			error = ENOMEM;
			goto out;
		}
		cfg->programs = np;
		prog = &cfg->programs[cfg->nprograms];
		memset(prog, 0, sizeof(*prog));
		prog->path = strdup(ucl_object_key(p));
		prog->source = strdup(dropin);
		if (prog->path == NULL || prog->source == NULL) {
			free(prog->path);
			free(prog->source);
			error = ENOMEM;
			goto out;
		}
		cfg->nprograms++;
		o = ucl_object_lookup(p, "broker");
		s = o != NULL && ucl_object_type(o) == UCL_STRING ?
		    ucl_object_tostring(o) : "";
		if (strcmp(s, "never") == 0)
			prog->policy = EG_POLICY_NEVER;
		else if (strcmp(s, "required") == 0)
			prog->policy = EG_POLICY_REQUIRED;
		else if (strcmp(s, "optional") == 0)
			prog->policy = EG_POLICY_OPTIONAL;
		else {
			eg_err(err, errlen, "%s: %s: broker must be never, "
			    "optional or required", name, prog->path);
			error = EINVAL;
			goto out;
		}
		o = ucl_object_lookup(p, "broker_label");
		if (o != NULL && eg_label(o, prog->label) != 0) {
			eg_err(err, errlen, "%s: %s: bad broker_label", name,
			    prog->path);
			error = EINVAL;
			goto out;
		}
		if (prog->policy == EG_POLICY_NEVER &&
		    eg_code_runner(cfg, prog->path)) {
			syslog(LOG_WARNING, "%s: never for the code runner %s "
			    "ignored", name, prog->path);
			prog->policy = EG_POLICY_OPTIONAL;
		} else if (prog->policy == EG_POLICY_NEVER && local &&
		    !eg_in(cfg->allow_never, cfg->nallow_never, dropin)) {
			syslog(LOG_WARNING, "%s: never for %s needs allow_never "
			    "\"%s\" in the configuration", name, prog->path,
			    dropin);
			prog->policy = EG_POLICY_OPTIONAL;
		}
	}
out:
	if (root != NULL)
		ucl_object_unref(root);
	ucl_parser_free(parser);
	return (error);
}

/* Every *.ucl drop-in of dir that root owns and only root may write. */
static int
eg_policy_dir(struct eg_config *cfg, const char *dir, bool local, char *err,
    size_t errlen)
{
	struct dirent **names;
	struct stat sb;
	size_t len;
	int dfd, error, fd, i, n;

	dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (dfd == -1)
		return (errno == ENOENT ? 0 : errno);
	n = scandirat(dfd, ".", &names, NULL, alphasort);
	if (n == -1) {
		error = errno;
		(void)close(dfd);
		return (error);
	}
	error = 0;
	for (i = 0; i < n; i++) {
		len = strlen(names[i]->d_name);
		if (error != 0 || len < 5 ||
		    strcmp(names[i]->d_name + len - 4, ".ucl") != 0)
			goto next;
		fd = openat(dfd, names[i]->d_name, O_RDONLY | O_NOFOLLOW |
		    O_CLOEXEC);
		if (fd == -1) {
			syslog(LOG_WARNING, "%s/%s: %m", dir,
			    names[i]->d_name);
			goto next;
		}
		if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode) ||
		    sb.st_uid != 0 || (sb.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
			syslog(LOG_WARNING, "%s/%s: not a regular file only "
			    "root may write: ignored", dir, names[i]->d_name);
			(void)close(fd);
			goto next;
		}
		error = eg_dropin(cfg, fd, names[i]->d_name, local, err,
		    errlen);
		(void)close(fd);
next:
		free(names[i]);
	}
	free(names);
	(void)close(dfd);
	return (error);
}

void
eg_config_free(struct eg_config *cfg)
{
	size_t i;

	if (cfg == NULL)
		return;
	free(cfg->brokers);
	for (i = 0; i < cfg->nassigns; i++)
		free(cfg->assigns[i].path_prefix);
	free(cfg->assigns);
	eg_strings_free(cfg->allow_never, cfg->nallow_never);
	eg_strings_free(cfg->code_runners, cfg->ncode_runners);
	for (i = 0; i < cfg->nprograms; i++) {
		free(cfg->programs[i].path);
		free(cfg->programs[i].source);
	}
	free(cfg->programs);
	free(cfg);
}

static int
eg_config_top(struct eg_config *cfg, const ucl_object_t *root, char *err,
    size_t errlen)
{
	static const char *const keys[] = { "consult", "execguard_workers",
	    "no_taker", "brokers", "assign", "allow_never", "code_runners" };
	static const char *const akeys[] = { "jail", "uid", "path_prefix",
	    "broker" };
	const ucl_object_t *o, *e, *v;
	ucl_object_iter_t it = NULL;
	struct eg_assign *a;
	const char *bad;
	int64_t n;
	size_t i;

	if (!eg_keys_valid(root, keys, nitems(keys), &bad)) {
		eg_err(err, errlen, "unknown key %s", bad);
		return (EINVAL);
	}
	o = ucl_object_lookup(root, "consult");
	if (o != NULL && (ucl_object_type(o) != UCL_STRING ||
	    strcmp(ucl_object_tostring(o), "never") != 0)) {
		/* Offers (consult = "priority") are a later version. */
		eg_err(err, errlen, "consult must be \"never\"");
		return (EINVAL);
	}
	o = ucl_object_lookup(root, "execguard_workers");
	if (o != NULL) {
		if (!ucl_object_toint_safe(o, &n) || n < 1 || n > 1024) {
			eg_err(err, errlen, "execguard_workers: 1..1024");
			return (EINVAL);
		}
		cfg->workers = (int)n;
	}
	o = ucl_object_lookup(root, "no_taker");
	if (o != NULL) {
		if (ucl_object_type(o) != UCL_STRING ||
		    (strcmp(ucl_object_tostring(o), "pass") != 0 &&
		    strcmp(ucl_object_tostring(o), "deny") != 0)) {
			eg_err(err, errlen, "no_taker must be pass or deny");
			return (EINVAL);
		}
		cfg->no_taker_deny = strcmp(ucl_object_tostring(o), "deny") ==
		    0;
	}
	o = ucl_object_lookup(root, "brokers");
	if (o != NULL) {
		if (ucl_object_type(o) != UCL_OBJECT) {
			eg_err(err, errlen, "brokers is an object");
			return (EINVAL);
		}
		i = 0;
		while (ucl_object_iterate(o, &it, true) != NULL)
			i++;
		it = NULL;
		cfg->brokers = calloc(i + 1, sizeof(*cfg->brokers));
		if (cfg->brokers == NULL)
			return (ENOMEM);
		while ((e = ucl_object_iterate(o, &it, true)) != NULL) {
			struct eg_broker_conf *b = &cfg->brokers[cfg->nbrokers];

			v = ucl_object_lookup(e, "priority");
			if (ucl_object_type(e) != UCL_OBJECT ||
			    strlcpy(b->label, ucl_object_key(e),
			    sizeof(b->label)) >= sizeof(b->label) ||
			    b->label[0] == '\0' || v == NULL ||
			    !ucl_object_toint_safe(v, &n) || n < INT32_MIN ||
			    n > INT32_MAX ||
			    !eg_keys_valid(e, (const char *const []){
			    "priority" }, 1, &bad)) {
				eg_err(err, errlen, "brokers: bad entry %s",
				    ucl_object_key(e));
				return (EINVAL);
			}
			b->priority = (int32_t)n;
			for (i = 0; i < cfg->nbrokers; i++)
				if (strcmp(cfg->brokers[i].label, b->label) ==
				    0) {
					eg_err(err, errlen, "brokers: %s twice",
					    b->label);
					return (EINVAL);
				}
			cfg->nbrokers++;
		}
	}
	o = ucl_object_lookup(root, "assign");
	if (o != NULL) {
		if (ucl_object_type(o) != UCL_ARRAY) {
			eg_err(err, errlen, "assign must be a list");
			return (EINVAL);
		}
		cfg->assigns = calloc(ucl_array_size(o) + 1,
		    sizeof(*cfg->assigns));
		if (cfg->assigns == NULL)
			return (ENOMEM);
		it = NULL;
		while ((e = ucl_object_iterate(o, &it, true)) != NULL) {
			a = &cfg->assigns[cfg->nassigns++];
			a->jid = -1;
			a->uid = -1;
			if (ucl_object_type(e) != UCL_OBJECT ||
			    !eg_keys_valid(e, akeys, nitems(akeys), &bad) ||
			    eg_label(ucl_object_lookup(e, "broker"),
			    a->label) != 0) {
				eg_err(err, errlen, "assign: bad rule");
				return (EINVAL);
			}
			v = ucl_object_lookup(e, "jail");
			if (v != NULL) {
				if (!ucl_object_toint_safe(v, &n) || n < 0 ||
				    n > INT_MAX) {
					eg_err(err, errlen, "assign: jail is a "
					    "jail id");
					return (EINVAL);
				}
				a->jid = (int)n;
			}
			v = ucl_object_lookup(e, "uid");
			if (v != NULL) {
				if (!ucl_object_toint_safe(v, &n) || n < 0 ||
				    n > UINT32_MAX) {
					eg_err(err, errlen, "assign: bad uid");
					return (EINVAL);
				}
				a->uid = (long)n;
			}
			v = ucl_object_lookup(e, "path_prefix");
			if (v != NULL) {
				if (ucl_object_type(v) != UCL_STRING ||
				    ucl_object_tostring(v)[0] != '/' ||
				    (a->path_prefix = strdup(
				    ucl_object_tostring(v))) == NULL) {
					eg_err(err, errlen, "assign: "
					    "path_prefix is absolute");
					return (EINVAL);
				}
			}
		}
	}
	if (eg_strings(ucl_object_lookup(root, "allow_never"),
	    &cfg->allow_never, &cfg->nallow_never) != 0 ||
	    eg_strings(ucl_object_lookup(root, "code_runners"),
	    &cfg->code_runners, &cfg->ncode_runners) != 0) {
		eg_err(err, errlen, "allow_never and code_runners are lists "
		    "of strings");
		return (EINVAL);
	}
	return (0);
}

int
eg_config_load(const char *path, const char *policy_base,
    const char *policy_local, struct eg_config **cfgp, char *err,
    size_t errlen)
{
	struct ucl_parser *parser;
	struct eg_config *cfg;
	int error, fd;

	*cfgp = NULL;
	cfg = calloc(1, sizeof(*cfg));
	if (cfg == NULL)
		return (ENOMEM);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd == -1) {
		error = errno;
		eg_err(err, errlen, "%s: %s", path, strerror(error));
		free(cfg);
		return (error);
	}
	parser = ucl_parser_new(UCL_PARSER_NO_FILEVARS |
	    UCL_PARSER_DISABLE_MACRO);
	if (parser == NULL) {
		(void)close(fd);
		free(cfg);
		return (ENOMEM);
	}
	if (!ucl_parser_add_fd(parser, fd) ||
	    ucl_parser_get_error(parser) != NULL) {
		eg_err(err, errlen, "%s: %s", path,
		    ucl_parser_get_error(parser));
		error = EINVAL;
	} else {
		ucl_object_t *root = eg_ucl_root(parser);

		error = root == NULL ? ENOMEM :
		    eg_config_top(cfg, root, err, errlen);
		if (root != NULL)
			ucl_object_unref(root);
	}
	ucl_parser_free(parser);
	(void)close(fd);
	if (error == 0)
		error = eg_policy_dir(cfg, policy_base, false, err, errlen);
	if (error == 0)
		error = eg_policy_dir(cfg, policy_local, true, err, errlen);
	if (error != 0) {
		eg_config_free(cfg);
		return (error);
	}
	*cfgp = cfg;
	return (0);
}
