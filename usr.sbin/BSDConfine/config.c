/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * /etc/confine.ucl (BSDConfine(8), confine.ucl in the manual), and from
 * /etc/defaults/confine-review.ucl the hidden and flagged classes (5.3.7;
 * the file is required since CF2b) and the linux_interpreters list (the
 * list the overlay refuses with ENOEXEC, D16; libdq's own when absent).
 * Unknown keys of /etc/confine.ucl are refused, so a misspelt bound is
 * never ignored.
 */

#include <sys/param.h>

#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ucl.h>
#include <unistd.h>

#include "confine_changes.h"
#include "bsdconfine.h"

static int
cf_err(char *errbuf, size_t errlen, int error, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(errbuf, errlen, fmt, ap);
	va_end(ap);
	return (error);
}

static int
cf_strings(const ucl_object_t *o, const char *key, char **out, int *np,
    char *errbuf, size_t errlen)
{
	const ucl_object_t *e;
	ucl_object_iter_t it;
	int n;

	/* An explicit list replaces the default. */
	for (n = 0; n < *np; n++)
		free(out[n]);
	*np = 0;
	it = NULL;
	n = 0;
	while ((e = ucl_object_iterate(o, &it, true)) != NULL) {
		if (ucl_object_type(e) != UCL_STRING)
			return (cf_err(errbuf, errlen, EINVAL,
			    "%s: entries must be strings", key));
		if (n == CF_MAXLIST)
			return (cf_err(errbuf, errlen, E2BIG,
			    "%s: more than %d entries", key, CF_MAXLIST));
		if ((out[n] = strdup(ucl_object_tostring(e))) == NULL)
			return (ENOMEM);
		*np = ++n;
	}
	return (0);
}

static int
cf_bound(const ucl_object_t *o, const char *key, int *out, char *errbuf,
    size_t errlen)
{
	int64_t v;

	if (!ucl_object_toint_safe(o, &v) || v < 0 || v > INT_MAX)
		return (cf_err(errbuf, errlen, EINVAL,
		    "%s: a non-negative integer", key));
	*out = (int)v;
	return (0);
}

static int
cf_add(char **list, int *np, const char *s)
{

	if (*np == CF_MAXLIST)
		return (E2BIG);
	if ((list[*np] = strdup(s)) == NULL)
		return (ENOMEM);
	(*np)++;
	return (0);
}

static struct ucl_parser *
cf_parse(const char *path, int *errorp, char *errbuf, size_t errlen)
{
	struct ucl_parser *p;

	p = ucl_parser_new(UCL_PARSER_NO_FILEVARS);
	if (p == NULL) {
		*errorp = ENOMEM;
		return (NULL);
	}
	if (!ucl_parser_add_file(p, path)) {
		*errorp = cf_err(errbuf, errlen, EINVAL, "%s: %s", path,
		    ucl_parser_get_error(p) != NULL ?
		    ucl_parser_get_error(p) : "unreadable");
		ucl_parser_free(p);
		return (NULL);
	}
	*errorp = 0;
	return (p);
}

/* linux_interpreters from the review defaults, if that file exists. */
/*
 * The hidden and flagged classes (5.3.7): "hidden { caller_secrets = [];
 * host_secrets = []; }" and "flagged { system_credentials = []; }".  A
 * class given replaces the one before it; other_homes and other_jails are
 * computed, not listed.
 */
static int
cf_classes(const ucl_object_t *root, const char *file,
    struct cf_config *cfg, char *errbuf, size_t errlen)
{
	const ucl_object_t *o, *e;
	ucl_object_iter_t it;
	const char *k;
	int error;

	error = 0;
	if ((o = ucl_object_lookup(root, "hidden")) != NULL) {
		if (ucl_object_type(o) != UCL_OBJECT)
			return (cf_err(errbuf, errlen, EINVAL,
			    "%s: hidden: an object", file));
		it = NULL;
		while (error == 0 && (e = ucl_object_iterate(o, &it, true)) !=
		    NULL) {
			k = ucl_object_key(e);
			if (strcmp(k, "caller_secrets") == 0)
				error = cf_strings(e, "hidden.caller_secrets",
				    cfg->caller_secrets,
				    &cfg->ncaller_secrets, errbuf, errlen);
			else if (strcmp(k, "host_secrets") == 0)
				error = cf_strings(e, "hidden.host_secrets",
				    cfg->host_secrets, &cfg->nhost_secrets,
				    errbuf, errlen);
			else
				error = cf_err(errbuf, errlen, EINVAL,
				    "%s: hidden: unknown class \"%s\"", file,
				    k);
		}
	}
	if (error == 0 && (o = ucl_object_lookup(root, "flagged")) != NULL) {
		if (ucl_object_type(o) != UCL_OBJECT)
			return (cf_err(errbuf, errlen, EINVAL,
			    "%s: flagged: an object", file));
		it = NULL;
		while (error == 0 && (e = ucl_object_iterate(o, &it, true)) !=
		    NULL) {
			k = ucl_object_key(e);
			if (strcmp(k, "system_credentials") == 0)
				error = cf_strings(e,
				    "flagged.system_credentials",
				    cfg->system_credentials,
				    &cfg->nsystem_credentials, errbuf, errlen);
			else
				error = cf_err(errbuf, errlen, EINVAL,
				    "%s: flagged: unknown class \"%s\"", file,
				    k);
		}
	}
	return (error);
}

/*
 * /etc/defaults/confine-review.ucl: the classes (required since CF2b: a
 * session without them would show every host secret) and the Linux
 * interpreters (libdq's built-in list when the key is absent).  Keys this
 * daemon does not read are left to confine review (CF2c).
 */
static int
cf_review_defaults(struct cf_config *cfg, char *errbuf, size_t errlen)
{
	struct ucl_parser *p;
	ucl_object_t *root;
	const ucl_object_t *o;
	int error;

	if ((p = cf_parse(CF_REVIEW_DEFAULTS, &error, errbuf, errlen)) ==
	    NULL)
		return (error);
	root = ucl_parser_get_object(p);
	error = root == NULL ? cf_err(errbuf, errlen, EINVAL, "%s: empty",
	    CF_REVIEW_DEFAULTS) : 0;
	if (error == 0 &&
	    (o = ucl_object_lookup(root, "linux_interpreters")) != NULL)
		error = cf_strings(o, "linux_interpreters", cfg->interps,
		    &cfg->ninterps, errbuf, errlen);
	if (error == 0)
		error = cf_classes(root, CF_REVIEW_DEFAULTS, cfg, errbuf,
		    errlen);
	if (error == 0 && (cfg->ncaller_secrets == 0 ||
	    cfg->nhost_secrets == 0))
		error = cf_err(errbuf, errlen, EINVAL, "%s: hidden: "
		    "caller_secrets and host_secrets are required",
		    CF_REVIEW_DEFAULTS);
	ucl_object_unref(root);
	ucl_parser_free(p);
	return (error);
}

int
cf_config_load(const char *path, struct cf_config *cfg, char *errbuf,
    size_t errlen)
{
	static const char *const excl[] = { "devfs", "fdescfs", "linprocfs",
	    "linsysfs", "autofs" };
	static const char *const drop[] = { "SSH_AUTH_SOCK", "GPG_AGENT_INFO",
	    "DBUS_SESSION_BUS_ADDRESS" };
	static const char *const eph[] = { "/tmp", "/var/tmp", "/var/run",
	    "/dev" };
	struct ucl_parser *p;
	ucl_object_t *root;
	const ucl_object_t *e;
	ucl_object_iter_t it;
	const char *k;
	size_t i;
	int error;

	memset(cfg, 0, sizeof(*cfg));
	cfg->max_sessions = cfg->max_sessions_uid = -1;
	strlcpy(cfg->staging_root, CF_STAGING_ROOT, sizeof(cfg->staging_root));
	strlcpy(cfg->devfs_ruleset, "devfsrules_confine",
	    sizeof(cfg->devfs_ruleset));
	for (i = 0; i < nitems(excl); i++)
		if ((error = cf_add(cfg->mirror_exclude, &cfg->nmirror_exclude,
		    excl[i])) != 0)
			return (error);
	for (i = 0; i < nitems(drop); i++)
		if ((error = cf_add(cfg->env_drop, &cfg->nenv_drop,
		    drop[i])) != 0)
			return (error);
	/* 5.8.1: names listed in the change set but never applied. */
	for (i = 0; i < nitems(eph); i++)
		if ((error = cf_add(cfg->ephemeral, &cfg->nephemeral,
		    eph[i])) != 0)
			return (error);
	/* 5.5.2: unix_allow_default. */
	if ((error = cf_add(cfg->unix_allow, &cfg->nunix_allow,
	    "/var/run/log")) != 0)
		return (error);
	if ((error = cf_review_defaults(cfg, errbuf, errlen)) != 0)
		return (error);
	if (access(path, F_OK) != 0)
		return (0);	/* every default */
	if ((p = cf_parse(path, &error, errbuf, errlen)) == NULL)
		return (error);
	root = ucl_parser_get_object(p);
	it = NULL;
	error = 0;
	while (error == 0 && root != NULL &&
	    (e = ucl_object_iterate(root, &it, true)) != NULL) {
		k = ucl_object_key(e);
		if (strcmp(k, "staging_root") == 0) {
			if (ucl_object_type(e) != UCL_STRING ||
			    ucl_object_tostring(e)[0] != '/' ||
			    strlcpy(cfg->staging_root, ucl_object_tostring(e),
			    sizeof(cfg->staging_root)) >=
			    sizeof(cfg->staging_root))
				error = cf_err(errbuf, errlen, EINVAL,
				    "staging_root: an absolute path");
		} else if (strcmp(k, "max_sessions") == 0)
			error = cf_bound(e, k, &cfg->max_sessions, errbuf,
			    errlen);
		else if (strcmp(k, "max_sessions_uid") == 0)
			error = cf_bound(e, k, &cfg->max_sessions_uid, errbuf,
			    errlen);
		else if (strcmp(k, "allow_users") == 0)
			error = cf_strings(e, k, cfg->allow_users,
			    &cfg->nallow_users, errbuf, errlen);
		else if (strcmp(k, "allow_groups") == 0)
			error = cf_strings(e, k, cfg->allow_groups,
			    &cfg->nallow_groups, errbuf, errlen);
		else if (strcmp(k, "devfs_ruleset") == 0) {
			if (ucl_object_type(e) != UCL_STRING ||
			    strlcpy(cfg->devfs_ruleset, ucl_object_tostring(e),
			    sizeof(cfg->devfs_ruleset)) >=
			    sizeof(cfg->devfs_ruleset))
				error = cf_err(errbuf, errlen, EINVAL,
				    "devfs_ruleset: a ruleset name or number");
		} else if (strcmp(k, "mirror_exclude") == 0)
			error = cf_strings(e, k, cfg->mirror_exclude,
			    &cfg->nmirror_exclude, errbuf, errlen);
		else if (strcmp(k, "mirror_include") == 0)
			error = cf_strings(e, k, cfg->mirror_include,
			    &cfg->nmirror_include, errbuf, errlen);
		else if (strcmp(k, "environment") == 0) {
			const ucl_object_t *d;

			if (ucl_object_type(e) != UCL_OBJECT ||
			    ucl_object_lookup(e, "drop") == NULL ||
			    e->len != 1)
				error = cf_err(errbuf, errlen, EINVAL,
				    "environment: an object with one key, "
				    "drop");
			else {
				d = ucl_object_lookup(e, "drop");
				error = cf_strings(d, "environment.drop",
				    cfg->env_drop, &cfg->nenv_drop, errbuf,
				    errlen);
			}
		} else if (strcmp(k, "unix_allow_default") == 0)
			error = cf_strings(e, k, cfg->unix_allow,
			    &cfg->nunix_allow, errbuf, errlen);
		else if (strcmp(k, "ephemeral") == 0)
			error = cf_strings(e, k, cfg->ephemeral,
			    &cfg->nephemeral, errbuf, errlen);
		else if (strcmp(k, "hidden") == 0 || strcmp(k, "flagged") == 0 ||
		    strcmp(k, "attention") == 0)
			continue;	/* below, the classes */
		else
			error = cf_err(errbuf, errlen, EINVAL,
			    "%s: unknown key \"%s\"", path, k);
	}
	if (error == 0 && root != NULL)
		error = cf_classes(root, path, cfg, errbuf, errlen);
	/*
	 * The attention classes (5.8.2, CF2c): the review reads them at seal;
	 * a malformed block refuses the request now, as the hidden classes do.
	 */
	if (error == 0) {
		struct cf_review_rules *rr;

		error = cf_review_rules_load(CF_REVIEW_DEFAULTS, path, &rr,
		    errbuf, errlen);
		cf_review_rules_free(rr);
	}
	/*
	 * The home exception of host_secrets (a pattern matching the caller's
	 * home is not applied to that caller) rests on caller_secrets hiding
	 * the caller's own keys there: a replaced caller_secrets must keep
	 * its two .ssh entries, the id_ and the .key patterns (review 1,
	 * L4).  Refusing is safer
	 * than documenting: a site file could otherwise show root's keys to
	 * every root session without a word.
	 */
	if (error == 0) {
		bool id = false, key = false;

		for (i = 0; i < (size_t)cfg->ncaller_secrets; i++) {
			id |= strcmp(cfg->caller_secrets[i], ".ssh/id_*") == 0;
			key |= strcmp(cfg->caller_secrets[i], ".ssh/*.key") == 0;
		}
		if (!id || !key)
			error = cf_err(errbuf, errlen, EINVAL, "%s: "
			    "hidden.caller_secrets must keep \".ssh/id_*\" and "
			    "\".ssh/*.key\" (the home exception of "
			    "host_secrets relies on them)", path);
	}
	for (i = 0; error == 0 && i < (size_t)cfg->nunix_allow; i++)
		if (cfg->unix_allow[i][0] != '/')
			error = cf_err(errbuf, errlen, EINVAL,
			    "unix_allow_default: %s: an absolute path",
			    cfg->unix_allow[i]);
	for (i = 0; error == 0 && i < (size_t)cfg->nephemeral; i++)
		if (cfg->ephemeral[i][0] != '/')
			error = cf_err(errbuf, errlen, EINVAL,
			    "ephemeral: %s: an absolute path", cfg->ephemeral[i]);
	ucl_object_unref(root);
	ucl_parser_free(p);
	return (error);
}

void
cf_config_free(struct cf_config *cfg)
{
	int i;

	for (i = 0; i < cfg->nallow_users; i++)
		free(cfg->allow_users[i]);
	for (i = 0; i < cfg->nallow_groups; i++)
		free(cfg->allow_groups[i]);
	for (i = 0; i < cfg->nmirror_exclude; i++)
		free(cfg->mirror_exclude[i]);
	for (i = 0; i < cfg->nmirror_include; i++)
		free(cfg->mirror_include[i]);
	for (i = 0; i < cfg->nenv_drop; i++)
		free(cfg->env_drop[i]);
	for (i = 0; i < cfg->ninterps; i++)
		free(cfg->interps[i]);
	for (i = 0; i < cfg->ncaller_secrets; i++)
		free(cfg->caller_secrets[i]);
	for (i = 0; i < cfg->nhost_secrets; i++)
		free(cfg->host_secrets[i]);
	for (i = 0; i < cfg->nsystem_credentials; i++)
		free(cfg->system_credentials[i]);
	for (i = 0; i < cfg->nunix_allow; i++)
		free(cfg->unix_allow[i]);
	for (i = 0; i < cfg->nephemeral; i++)
		free(cfg->ephemeral[i]);
	memset(cfg, 0, sizeof(*cfg));
}
