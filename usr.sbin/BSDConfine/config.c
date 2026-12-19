/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * /etc/confine.ucl (BSDConfine(8), confine.ucl in the manual), and the
 * linux_interpreters list of /etc/defaults/confine-review.ucl when that
 * file exists (CF1's open item: the list the overlay refuses with ENOEXEC,
 * D16).  Unknown keys are refused, so a misspelt bound is never ignored.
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
static int
cf_review_defaults(struct cf_config *cfg, char *errbuf, size_t errlen)
{
	struct ucl_parser *p;
	ucl_object_t *root;
	const ucl_object_t *o;
	int error;

	if (access(CF_REVIEW_DEFAULTS, F_OK) != 0)
		return (0);	/* CF2c ships it; the built-in list until then */
	if ((p = cf_parse(CF_REVIEW_DEFAULTS, &error, errbuf, errlen)) ==
	    NULL)
		return (error);
	root = ucl_parser_get_object(p);
	error = 0;
	if (root != NULL &&
	    (o = ucl_object_lookup(root, "linux_interpreters")) != NULL)
		error = cf_strings(o, "linux_interpreters", cfg->interps,
		    &cfg->ninterps, errbuf, errlen);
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
		} else
			error = cf_err(errbuf, errlen, EINVAL,
			    "%s: unknown key \"%s\"", path, k);
	}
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
	memset(cfg, 0, sizeof(*cfg));
}
