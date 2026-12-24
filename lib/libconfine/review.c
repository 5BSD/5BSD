/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * Attention classes of a confine change set (confine-and-learning-mode.md
 * 5.8.2, CF2c handoff C3).  The pattern classes are data: the "attention"
 * object of /etc/defaults/confine-review.ucl, where a class given again in
 * /etc/confine.ucl replaces it.  The computed classes (set-id, permissions,
 * PATH shadowing, staging paths, the notices) are code.
 *
 * A pattern is an fnmatch(3) pattern with FNM_PATHNAME, matched against as
 * many leading components of a path as the pattern has, so it names a node
 * and everything under it (the hidden classes' rule, 5.3.7).  A pattern
 * starting "~/" is relative to the session caller's home.
 */

#include <sys/cdefs.h>
#include <sys/types.h>
#include <sys/param.h>
#include <sys/stat.h>

#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <ucl.h>

#include "confine_changes.h"

/* The pattern classes, in the order of the "attention" object's keys. */
static const struct {
	const char	*key;
	uint32_t	 bit;
} cf_pclasses[] = {
	{ "users_groups",	CF_AC_USERS_GROUPS },
	{ "persistence",	CF_AC_PERSISTENCE },
	{ "trust",		CF_AC_TRUST },
	{ "system_config",	CF_AC_SYSTEM_CONFIG },
	{ "user_config",	CF_AC_USER_CONFIG },
};
#define	CF_NPCLASS	nitems(cf_pclasses)

struct cf_review_rules {
	char		**r_pat[CF_NPCLASS];
	size_t		 r_npat[CF_NPCLASS];
};

static int cf_rerr(char *, size_t, int, const char *, ...) __printflike(4, 5);

static int
cf_rerr(char *errbuf, size_t errlen, int error, const char *fmt, ...)
{
	va_list ap;

	if (errbuf != NULL && errlen > 0) {
		va_start(ap, fmt);
		(void)vsnprintf(errbuf, errlen, fmt, ap);
		va_end(ap);
	}
	return (error);
}

static void
cf_pclass_clear(struct cf_review_rules *r, size_t c)
{
	size_t i;

	for (i = 0; i < r->r_npat[c]; i++)
		free(r->r_pat[c][i]);
	free(r->r_pat[c]);
	r->r_pat[c] = NULL;
	r->r_npat[c] = 0;
}

void
cf_review_rules_free(struct cf_review_rules *r)
{
	size_t c;

	if (r == NULL)
		return;
	for (c = 0; c < CF_NPCLASS; c++)
		cf_pclass_clear(r, c);
	free(r);
}

/* One class's list: absolute or "~/" patterns only. */
static int
cf_pclass_set(struct cf_review_rules *r, size_t c, const ucl_object_t *o,
    const char *file, char *errbuf, size_t errlen)
{
	const ucl_object_t *e;
	ucl_object_iter_t it;
	const char *s;
	char **v;
	size_t n;

	if (ucl_object_type(o) != UCL_ARRAY)
		return (cf_rerr(errbuf, errlen, EINVAL,
		    "%s: attention.%s: a list", file, cf_pclasses[c].key));
	n = 0;
	it = NULL;
	while (ucl_object_iterate(o, &it, true) != NULL)
		n++;
	if ((v = calloc(n + 1, sizeof(*v))) == NULL)
		return (errno);
	cf_pclass_clear(r, c);
	r->r_pat[c] = v;
	it = NULL;
	while ((e = ucl_object_iterate(o, &it, true)) != NULL) {
		if (ucl_object_type(e) != UCL_STRING)
			return (cf_rerr(errbuf, errlen, EINVAL,
			    "%s: attention.%s: strings", file,
			    cf_pclasses[c].key));
		s = ucl_object_tostring(e);
		if (s[0] != '/' && strncmp(s, "~/", 2) != 0)
			return (cf_rerr(errbuf, errlen, EINVAL,
			    "%s: attention.%s: \"%s\" is neither absolute nor "
			    "under ~/", file, cf_pclasses[c].key, s));
		if ((v[r->r_npat[c]] = strdup(s)) == NULL)
			return (errno);
		r->r_npat[c]++;
	}
	return (0);
}

static int
cf_rules_file(struct cf_review_rules *r, const char *file, int required,
    char *errbuf, size_t errlen)
{
	struct ucl_parser *p;
	ucl_object_t *root;
	const ucl_object_t *o, *e;
	ucl_object_iter_t it;
	const char *k;
	size_t c;
	int error, fd;

	/*
	 * Opened here, not by libucl, so a missing optional file is told from
	 * a broken one by open(2)'s own errno.
	 */
	if ((fd = open(file, O_RDONLY | O_CLOEXEC)) < 0) {
		error = errno;
		if (!required && error == ENOENT)
			return (0);
		return (cf_rerr(errbuf, errlen, error, "%s: %s", file,
		    strerror(error)));
	}
	if ((p = ucl_parser_new(UCL_PARSER_NO_FILEVARS)) == NULL) {
		(void)close(fd);
		return (ENOMEM);
	}
	if (!ucl_parser_add_fd(p, fd)) {
		(void)cf_rerr(errbuf, errlen, EINVAL, "%s: %s", file,
		    ucl_parser_get_error(p) != NULL ? ucl_parser_get_error(p) :
		    "unreadable");
		ucl_parser_free(p);
		(void)close(fd);
		return (EINVAL);
	}
	(void)close(fd);
	root = ucl_parser_get_object(p);
	error = 0;
	if (root != NULL && (o = ucl_object_lookup(root, "attention")) !=
	    NULL) {
		if (ucl_object_type(o) != UCL_OBJECT)
			error = cf_rerr(errbuf, errlen, EINVAL,
			    "%s: attention: an object", file);
		it = NULL;
		while (error == 0 &&
		    (e = ucl_object_iterate(o, &it, true)) != NULL) {
			k = ucl_object_key(e);
			for (c = 0; c < CF_NPCLASS; c++)
				if (strcmp(k, cf_pclasses[c].key) == 0)
					break;
			if (c == CF_NPCLASS)
				error = cf_rerr(errbuf, errlen, EINVAL,
				    "%s: attention: unknown class \"%s\"",
				    file, k);
			else
				error = cf_pclass_set(r, c, e, file, errbuf,
				    errlen);
		}
	}
	if (root != NULL)
		ucl_object_unref(root);
	ucl_parser_free(p);
	return (error);
}

int
cf_review_rules_load(const char *defaults, const char *override,
    struct cf_review_rules **rp, char *errbuf, size_t errlen)
{
	struct cf_review_rules *r;
	int error;

	*rp = NULL;
	if ((r = calloc(1, sizeof(*r))) == NULL)
		return (errno);
	error = cf_rules_file(r, defaults, 1, errbuf, errlen);
	if (error == 0 && override != NULL)
		error = cf_rules_file(r, override, 0, errbuf, errlen);
	if (error != 0) {
		cf_review_rules_free(r);
		return (error);
	}
	*rp = r;
	return (0);
}

/* The number of components of an absolute path ("/" has none). */
static size_t
cf_ncomp(const char *p)
{
	size_t n;

	n = 0;
	while (*p != '\0') {
		while (*p == '/')
			p++;
		if (*p == '\0')
			break;
		n++;
		while (*p != '\0' && *p != '/')
			p++;
	}
	return (n);
}

/*
 * Whether pat names path or a node above it: pat against path cut to as
 * many components as pat has.
 */
static int
cf_pat_covers(const char *pat, const char *path)
{
	char cut[PATH_MAX];
	const char *p;
	size_t want, n, len;

	want = cf_ncomp(pat);
	if (want == 0 || cf_ncomp(path) < want)
		return (0);
	p = path;
	n = 0;
	while (*p != '\0') {
		while (*p == '/')
			p++;
		if (*p == '\0')
			break;
		while (*p != '\0' && *p != '/')
			p++;
		if (++n == want)
			break;
	}
	len = (size_t)(p - path);
	if (len >= sizeof(cut))
		return (0);
	memcpy(cut, path, len);
	cut[len] = '\0';
	return (fnmatch(pat, cut, FNM_PATHNAME) == 0);
}

/* pat with a leading "~/" replaced by home; 0 if it cannot apply. */
static int
cf_pat_expand(const char *pat, const char *home, char *buf, size_t len)
{

	if (strncmp(pat, "~/", 2) != 0)
		return (strlcpy(buf, pat, len) < len);
	if (home == NULL || home[0] != '/')
		return (0);
	return (snprintf(buf, len, "%s%s%s", home,
	    home[strlen(home) - 1] == '/' ? "" : "/", pat + 2) <
	    (int)len);
}

static int
cf_matches(const struct cf_review_rules *r, size_t c, const char *path,
    const char *home)
{
	char pat[PATH_MAX];
	size_t i;

	if (path == NULL)
		return (0);
	for (i = 0; i < r->r_npat[c]; i++)
		if (cf_pat_expand(r->r_pat[c][i], home, pat, sizeof(pat)) &&
		    cf_pat_covers(pat, path))
			return (1);
	return (0);
}

/* Whether path is at or under dir ("~/" dirs relative to home). */
static int
cf_under(const char *dir, const char *path, const char *home)
{
	char d[PATH_MAX];
	size_t len;

	if (!cf_pat_expand(dir, home, d, sizeof(d)))
		return (0);
	len = strlen(d);
	return (strncmp(path, d, len) == 0 &&
	    (path[len] == '\0' || path[len] == '/'));
}

/*
 * Whether path is in the caller's home, which no system path rule covers;
 * a home of "/" or one inside a system path exempts nothing (RC6).
 */
static int
cf_home_exempts(const char *home, const char *path,
    const char *const *sysdirs, size_t n)
{
	size_t i;

	if (home == NULL || home[0] != '/' || home[1] == '\0')
		return (0);
	for (i = 0; i < n; i++)
		if (cf_under(sysdirs[i], home, NULL))
			return (0);
	return (cf_under(home, path, NULL));
}

uint32_t
cf_review_classify(const struct cf_review_rules *r,
    const struct cf_change *ch, const struct cf_review_ctx *ctx)
{
	/*
	 * System paths for "ownership given to unprivileged users" (5.8.2): the
	 * base and /usr/local trees, listed by subtree so a home under /usr
	 * (/usr/home, the realpath of /home) is not one (review 1, M4).
	 */
	static const char *const sysdirs[] = { "/bin", "/sbin", "/lib",
	    "/libexec", "/boot", "/etc", "/usr/bin", "/usr/sbin",
	    "/usr/lib", "/usr/lib32", "/usr/libexec", "/usr/libdata",
	    "/usr/share", "/usr/include", "/usr/local/bin",
	    "/usr/local/sbin", "/usr/local/lib", "/usr/local/libexec",
	    "/usr/local/etc", "/usr/local/share" };
	const char *home;
	uint32_t c;
	size_t i;
	int created, written;

	home = ctx != NULL ? ctx->rc_home : NULL;
	c = 0;
	if (ctx != NULL && ctx->rc_ephemeral)
		c |= CF_AC_EPHEMERAL;
	if (ch->ch_kind == CF_CH_NOTICE) {
		if (ch->ch_origin == NULL)
			return (c);
		if (strcmp(ch->ch_origin, "hidden") == 0 ||
		    strcmp(ch->ch_origin, "linux") == 0)
			c |= CF_AC_REFUSALS;
		else if (strcmp(ch->ch_origin, "unrepresentable") == 0)
			c |= CF_AC_UNREPRESENTABLE;
		else if (strcmp(ch->ch_origin, "flagged") == 0)
			c |= CF_AC_READS;
		return (c);
	}

	/* The pattern classes, on the path and a redirect's origin. */
	for (i = 0; i < CF_NPCLASS; i++)
		if (cf_matches(r, i, ch->ch_path, home) ||
		    (ch->ch_kind == CF_CH_REDIRECT &&
		    cf_matches(r, i, ch->ch_origin, home)))
			c |= cf_pclasses[i].bit;

	created = ch->ch_kind == CF_CH_CREATED ||
	    (ch->ch_kind == CF_CH_SQLITE && !ch->ch_hasbase);
	written = created || ch->ch_kind == CF_CH_MODIFIED ||
	    ch->ch_kind == CF_CH_SQLITE;
	if (!ch->ch_hasattr)
		return (c);

	/* Set-id, and a mode widened on an existing node (rev 1 5.8.2). */
	if ((written || ch->ch_kind == CF_CH_META) && !S_ISLNK(ch->ch_mode) &&
	    (ch->ch_mode & (S_ISUID | S_ISGID)) != 0 &&
	    (!ch->ch_hasbase || (ch->ch_base.b_mode & (S_ISUID | S_ISGID)) !=
	    (ch->ch_mode & (S_ISUID | S_ISGID))))
		c |= CF_AC_SETID;
	if (ch->ch_hasbase && !S_ISLNK(ch->ch_mode) &&
	    (ch->ch_mode & ~ch->ch_base.b_mode & (S_IWGRP | S_IWOTH)) != 0)
		c |= CF_AC_SETID;

	/* Permissions (5.8.2). */
	if (created && !S_ISLNK(ch->ch_mode) &&
	    (ch->ch_mode & (S_IWGRP | S_IWOTH)) != 0 && ctx != NULL &&
	    ctx->rc_parent_root_owned)
		c |= CF_AC_PERMISSIONS;
	if (ch->ch_uid != 0 && (created || (ch->ch_hasbase &&
	    ch->ch_base.b_uid != ch->ch_uid)) &&
	    !cf_home_exempts(home, ch->ch_path, sysdirs, nitems(sysdirs)))
		for (i = 0; i < nitems(sysdirs); i++)
			if (cf_under(sysdirs[i], ch->ch_path, NULL)) {
				c |= CF_AC_PERMISSIONS;
				break;
			}

	/* PATH shadowing (5.8.2). */
	if (created && S_ISREG(ch->ch_mode) && (ch->ch_mode & 0111) != 0 &&
	    (cf_under("~/bin", ch->ch_path, home) ||
	    cf_under("~/.local/bin", ch->ch_path, home) ||
	    ((cf_under("/usr/local/bin", ch->ch_path, NULL) ||
	    cf_under("/usr/local/sbin", ch->ch_path, NULL)) && ctx != NULL &&
	    ctx->rc_shadows_base)))
		c |= CF_AC_PATH_SHADOWING;

	/* Staging paths (rev 3, D5). */
	if (written && ctx != NULL && ctx->rc_mentions_staging)
		c |= CF_AC_STAGING_PATHS;
	return (c);
}
