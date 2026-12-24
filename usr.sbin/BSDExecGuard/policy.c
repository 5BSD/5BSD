/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * bsdexecguard(8): the configuration (execguard.ucl(5)) and the policy
 * declarations of programs (policy.d), exec-guard-start-plan.md section 4.
 *
 * The configuration is a regular file owned by root that neither its group
 * nor others may write; any other is refused.  A key given twice is an
 * error, except brokers, assign, allow_never and code_runners, whose values
 * add up in order.
 *
 * A declaration says whether a program may never be brokered, may be, or
 * must be.  Drop-ins come from the base directory (built with the system)
 * and the local one (installed with packages); a directory counts only if
 * root owns it and only root may write it, and a drop-in only if it is a
 * regular file with the same ownership.  The base directory is read first,
 * and a malformed base drop-in fails the load.  A local drop-in may only
 * add or narrow: it may declare a program the base does not declare, or
 * make a base "optional" program "required"; it may not change any other
 * base declaration, make a code runner (a shell or an interpreter)
 * "required", or declare "never" unless the administrator lists the
 * drop-in in allow_never.  A local declaration that tries is ignored and
 * logged, and a malformed local drop-in is skipped and logged as a whole.
 * A "never" for a code runner never counts.  Later declarations of the
 * same program replace earlier ones.
 *
 * Programs and code runners are matched by file identity (device, inode,
 * generation as stat(2) gives them at load) and by path, so a hard link or
 * a symbolic link to a declared program is that program, and a program
 * replaced since the load is still found by its path.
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

#define	EG_PARSER_FLAGS	(UCL_PARSER_NO_FILEVARS | UCL_PARSER_DISABLE_MACRO | \
	UCL_PARSER_NO_IMPLICIT_ARRAYS)

static void eg_err(char *, size_t, const char *, ...) __printflike(3, 4);

static void
eg_err(char *err, size_t errlen, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	(void)vsnprintf(err, errlen, fmt, ap);
	va_end(ap);
}

static const char *
eg_ucl_error(struct ucl_parser *parser)
{
	const char *s;

	s = ucl_parser_get_error(parser);
	return (s != NULL ? s : "unreadable");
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

/*
 * The values of a key.  With UCL_PARSER_NO_IMPLICIT_ARRAYS a key given more
 * than once is an array marked UCL_OBJECT_MULTIVALUE, whose elements are
 * the values in order; any other value is the one value.
 */
static bool
eg_multi(const ucl_object_t *o)
{

	return (o != NULL && ucl_object_type(o) == UCL_ARRAY &&
	    (o->flags & UCL_OBJECT_MULTIVALUE) != 0);
}

struct eg_values {
	const ucl_object_t	*o;
	ucl_object_iter_t	 it;
	bool			 done;
};

static void
eg_values_init(struct eg_values *v, const ucl_object_t *o)
{

	v->o = o;
	v->it = NULL;
	v->done = o == NULL;
}

static const ucl_object_t *
eg_values_next(struct eg_values *v)
{

	if (v->done)
		return (NULL);
	if (eg_multi(v->o))
		return (ucl_object_iterate(v->o, &v->it, true));
	v->done = true;
	return (v->o);
}

/*
 * obj's keys are all among keys and each is given once; else the message
 * and false.
 */
static bool
eg_keys_valid(const ucl_object_t *obj, const char *const *keys, size_t n,
    const char *what, char *err, size_t errlen)
{
	const ucl_object_t *e;
	ucl_object_iter_t it = NULL;
	size_t i;

	while ((e = ucl_object_iterate(obj, &it, true)) != NULL) {
		for (i = 0; i < n; i++)
			if (strcmp(ucl_object_key(e), keys[i]) == 0)
				break;
		if (i == n) {
			eg_err(err, errlen, "%s: unknown key %s", what,
			    ucl_object_key(e));
			return (false);
		}
		if (eg_multi(e)) {
			eg_err(err, errlen, "%s: %s given twice", what,
			    ucl_object_key(e));
			return (false);
		}
	}
	return (true);
}

/*
 * The strings of a key: each value a string or a list of strings, all
 * added up.  *outp has *np entries.
 */
static int
eg_strings(const ucl_object_t *o, char ***outp, size_t *np)
{
	const ucl_object_t *v, *e;
	struct eg_values vals;
	ucl_object_iter_t it;
	char **out, **nout;
	size_t n;

	*outp = NULL;
	*np = 0;
	out = NULL;
	n = 0;
	eg_values_init(&vals, o);
	while ((v = eg_values_next(&vals)) != NULL) {
		it = NULL;
		while ((e = ucl_object_iterate(v, &it, true)) != NULL) {
			if (ucl_object_type(e) != UCL_STRING)
				goto bad;
			nout = reallocarray(out, n + 1, sizeof(*out));
			if (nout == NULL)
				goto nomem;
			out = nout;
			out[n] = strdup(ucl_object_tostring(e));
			if (out[n] == NULL)
				goto nomem;
			n++;
		}
	}
	*outp = out;
	*np = n;
	return (0);
nomem:
	while (n > 0)
		free(out[--n]);
	free(out);
	return (ENOMEM);
bad:
	while (n > 0)
		free(out[--n]);
	free(out);
	return (EINVAL);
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

/*
 * path, absolute, with every symbolic link resolved beneath rootfd (a
 * descriptor of "/"), as realpath(3) does by name: each component is
 * looked up from rootfd with fstatat(AT_SYMLINK_NOFOLLOW), a link's target
 * is read and walked in its place (an absolute one from "/"), and ".."
 * removes the component before it, which is a directory already resolved.
 * Capability mode refuses an absolute link target and a ".." above the
 * descriptor in a kernel walk (ENOTCAPABLE); this walk follows them itself,
 * so a declared program behind such a link keeps its identity after
 * cap_enter(2), and loading behaves the same in and out of it.
 */
int
eg_resolve_at(int rootfd, const char *path, char *buf, size_t len)
{
	char rest[PATH_MAX], link[PATH_MAX], res[PATH_MAX], comp[NAME_MAX + 1];
	struct stat sb;
	const char *next;
	size_t clen, n, prev, rlen;
	ssize_t ln;
	int nlinks;
	bool slash;

	if (path[0] != '/')
		return (EINVAL);
	if (strlcpy(rest, path + 1, sizeof(rest)) >= sizeof(rest))
		return (ENAMETOOLONG);
	strlcpy(res, "/", sizeof(res));
	rlen = 1;
	nlinks = 0;
	while (rest[0] != '\0') {
		next = strchr(rest, '/');
		clen = next != NULL ? (size_t)(next - rest) : strlen(rest);
		if (clen >= sizeof(comp))
			return (ENAMETOOLONG);
		memcpy(comp, rest, clen);
		comp[clen] = '\0';
		/* A component followed by a slash must be a directory. */
		slash = next != NULL;
		next = next != NULL ? next + 1 : rest + clen;
		memmove(rest, next, strlen(next) + 1);
		if (clen == 0 || strcmp(comp, ".") == 0)
			continue;
		if (strcmp(comp, "..") == 0) {
			if (rlen > 1) {
				rlen = (size_t)(strrchr(res, '/') - res);
				if (rlen == 0)
					rlen = 1;
				res[rlen] = '\0';
			}
			continue;
		}
		prev = rlen;
		if (rlen + 1 + clen >= sizeof(res))
			return (ENAMETOOLONG);
		if (rlen > 1)
			res[rlen++] = '/';
		memcpy(res + rlen, comp, clen + 1);
		rlen += clen;
		if (fstatat(rootfd, res + 1, &sb, AT_SYMLINK_NOFOLLOW) != 0)
			return (errno);
		if (S_ISLNK(sb.st_mode)) {
			if (++nlinks > MAXSYMLINKS)
				return (ELOOP);
			ln = readlinkat(rootfd, res + 1, link, sizeof(link) - 1);
			if (ln < 0)
				return (errno);
			if (ln == 0)
				return (ENOENT);
			link[ln] = '\0';
			n = strlen(rest);
			if ((size_t)ln + 1 + n >= sizeof(rest))
				return (ENAMETOOLONG);
			/*
			 * The target, then what was left, with the slash that
			 * followed the link (a trailing one included).
			 */
			memmove(rest + ln + (slash ? 1 : 0), rest, n + 1);
			memcpy(rest, link, (size_t)ln);
			if (slash)
				rest[ln] = '/';
			rlen = link[0] == '/' ? 1 : prev;
			res[rlen] = '\0';
		} else if (slash && !S_ISDIR(sb.st_mode))
			return (ENOTDIR);
	}
	if (strlcpy(buf, res, len) >= len)
		return (ENAMETOOLONG);
	return (0);
}

/* A resolved absolute path as rootfd's relative name ("/" is "."). */
static const char *
eg_rel(const char *res)
{

	return (res[1] != '\0' ? res + 1 : ".");
}

/* The file path names now (following links), or none. */
static void
eg_ident_of(const struct eg_config *cfg, const char *path,
    struct eg_ident *id)
{
	char res[PATH_MAX];
	struct stat sb;

	memset(id, 0, sizeof(*id));
	/* The resolved file itself, not a link put in its place since. */
	if (eg_resolve_at(cfg->rootfd, path, res, sizeof(res)) != 0 ||
	    fstatat(cfg->rootfd, eg_rel(res), &sb, AT_SYMLINK_NOFOLLOW) != 0)
		return;
	id->valid = true;
	id->dev = (uint64_t)sb.st_dev;
	id->ino = (uint64_t)sb.st_ino;
	id->gen = (uint64_t)sb.st_gen;
}

static bool
eg_ident_eq(const struct eg_ident *a, const struct eg_ident *b)
{

	return (a->valid && b->valid && a->dev == b->dev && a->ino == b->ino &&
	    a->gen == b->gen);
}

/* path is prefix, or below it: prefix's components are whole. */
bool
eg_path_under(const char *prefix, const char *path)
{
	size_t len;

	len = strlen(prefix);
	if (len == 0 || strncmp(path, prefix, len) != 0)
		return (false);
	return (prefix[len - 1] == '/' || path[len] == '\0' ||
	    path[len] == '/');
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

size_t
eg_code_runner_count(const struct eg_config *cfg)
{

	return (nitems(eg_builtin_runners) + cfg->ncode_runners);
}

const char *
eg_code_runner_path(const struct eg_config *cfg, size_t i)
{

	if (i < nitems(eg_builtin_runners))
		return (eg_builtin_runners[i]);
	i -= nitems(eg_builtin_runners);
	return (i < cfg->ncode_runners ? cfg->code_runners[i] : NULL);
}

/* A declaration of a code runner, by path or by the file. */
static bool
eg_runner_decl(const struct eg_config *cfg, const struct eg_program *p)
{
	size_t i;

	if (eg_code_runner(cfg, p->path))
		return (true);
	for (i = 0; i < cfg->nrunner_idents; i++)
		if (eg_ident_eq(&cfg->runner_idents[i], &p->ident))
			return (true);
	return (false);
}

const struct eg_program *
eg_config_program(const struct eg_config *cfg, const struct eg_ident *file,
    const char *path)
{
	const struct eg_program *p;
	size_t i;

	for (i = cfg->nprograms; i > 0; i--) {
		p = &cfg->programs[i - 1];
		if ((file != NULL && eg_ident_eq(&p->ident, file)) ||
		    (path != NULL && path[0] != '\0' &&
		    strcmp(p->path, path) == 0))
			return (p);
	}
	return (NULL);
}

const struct eg_broker_conf *
eg_config_broker(const struct eg_config *cfg, const char *label)
{
	size_t i;

	for (i = 0; i < cfg->nbrokers; i++)
		if (strcmp(cfg->brokers[i].label, label) == 0)
			return (&cfg->brokers[i]);
	return (NULL);
}

static void
eg_program_free(struct eg_program *p)
{

	free(p->path);
	free(p->source);
}

/*
 * Take one parsed declaration into cfg under the rules above; it is
 * consumed either way.  ENOMEM is the only error.
 */
static int
eg_program_take(struct eg_config *cfg, struct eg_program *p, const char *name)
{
	const struct eg_program *base;
	struct eg_program *np;
	const char *why;
	size_t i;

	why = NULL;
	base = NULL;
	if (p->local) {
		for (i = cfg->nprograms; i > 0 && base == NULL; i--)
			if (!cfg->programs[i - 1].local &&
			    (strcmp(cfg->programs[i - 1].path, p->path) == 0 ||
			    eg_ident_eq(&cfg->programs[i - 1].ident,
			    &p->ident)))
				base = &cfg->programs[i - 1];
		if (p->policy == EG_POLICY_REQUIRED && eg_runner_decl(cfg, p))
			why = "required for a code runner";
		else if (base != NULL && !(base->policy == EG_POLICY_OPTIONAL &&
		    p->policy == EG_POLICY_REQUIRED))
			why = "changes the base declaration (a local one may "
			    "only make optional required)";
		else if (p->policy == EG_POLICY_NEVER && eg_runner_decl(cfg, p))
			why = "never for a code runner";
		else if (p->policy == EG_POLICY_NEVER &&
		    !eg_in(cfg->allow_never, cfg->nallow_never, p->source))
			why = "never needs the drop-in under allow_never";
	} else if (p->policy == EG_POLICY_NEVER && eg_runner_decl(cfg, p)) {
		syslog(LOG_WARNING, "%s: never for the code runner %s ignored",
		    name, p->path);
		p->policy = EG_POLICY_OPTIONAL;
	}
	if (why != NULL) {
		syslog(LOG_WARNING, "%s: %s: %s: ignored", name, p->path, why);
		eg_program_free(p);
		return (0);
	}
	if (p->label[0] != '\0' && eg_config_broker(cfg, p->label) == NULL)
		syslog(LOG_WARNING, "%s: %s: broker_label %s is not under "
		    "brokers", name, p->path, p->label);
	if (!p->ident.valid)
		syslog(LOG_NOTICE, "%s: %s: no such file: matched by path only",
		    name, p->path);
	np = reallocarray(cfg->programs, cfg->nprograms + 1, sizeof(*np));
	if (np == NULL) {
		eg_program_free(p);
		return (ENOMEM);
	}
	cfg->programs = np;
	cfg->programs[cfg->nprograms++] = *p;
	return (0);
}

/*
 * One drop-in, already opened and checked: its declarations parsed whole
 * first, then taken.  EINVAL (with the message) for a malformed one.
 */
static int
eg_dropin(struct eg_config *cfg, int fd, const char *name, bool local,
    char *err, size_t errlen)
{
	static const char *const pkeys[] = { "broker", "broker_label" };
	const ucl_object_t *progs, *v, *p, *o;
	struct eg_program *decls, *nd, *prog;
	struct ucl_parser *parser;
	struct eg_values vals;
	ucl_object_iter_t it;
	ucl_object_t *root;
	char dropin[NAME_MAX + 1], *dot;
	const char *s;
	size_t i, ndecls;
	int error;

	strlcpy(dropin, name, sizeof(dropin));
	if ((dot = strrchr(dropin, '.')) != NULL)
		*dot = '\0';
	parser = ucl_parser_new(EG_PARSER_FLAGS);
	if (parser == NULL)
		return (ENOMEM);
	if (!ucl_parser_add_fd(parser, fd) ||
	    ucl_parser_get_error(parser) != NULL) {
		eg_err(err, errlen, "%s: %s", name, eg_ucl_error(parser));
		ucl_parser_free(parser);
		return (EINVAL);
	}
	root = eg_ucl_root(parser);
	ucl_parser_free(parser);
	if (root == NULL)
		return (ENOMEM);
	decls = NULL;
	ndecls = 0;
	error = 0;
	/* "program" only, given once per declaration: the values add up. */
	it = NULL;
	while ((p = ucl_object_iterate(root, &it, true)) != NULL) {
		if (strcmp(ucl_object_key(p), "program") != 0) {
			eg_err(err, errlen, "%s: unknown key %s", name,
			    ucl_object_key(p));
			error = EINVAL;
			goto out;
		}
	}
	progs = ucl_object_lookup(root, "program");
	eg_values_init(&vals, progs);
	while (error == 0 && (v = eg_values_next(&vals)) != NULL) {
		if (ucl_object_type(v) != UCL_OBJECT) {
			eg_err(err, errlen, "%s: program is an object", name);
			error = EINVAL;
			break;
		}
		it = NULL;
		while ((p = ucl_object_iterate(v, &it, true)) != NULL) {
			if (eg_multi(p) || ucl_object_type(p) != UCL_OBJECT ||
			    ucl_object_key(p)[0] != '/') {
				eg_err(err, errlen, "%s: bad program %s", name,
				    ucl_object_key(p));
				error = EINVAL;
				break;
			}
			if (!eg_keys_valid(p, pkeys, nitems(pkeys), name, err,
			    errlen)) {
				error = EINVAL;
				break;
			}
			nd = reallocarray(decls, ndecls + 1, sizeof(*nd));
			if (nd == NULL) {
				error = ENOMEM;
				break;
			}
			decls = nd;
			prog = &decls[ndecls];
			memset(prog, 0, sizeof(*prog));
			prog->local = local;
			prog->path = strdup(ucl_object_key(p));
			prog->source = strdup(dropin);
			if (prog->path == NULL || prog->source == NULL) {
				eg_program_free(prog);
				error = ENOMEM;
				break;
			}
			ndecls++;
			eg_ident_of(cfg, prog->path, &prog->ident);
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
				eg_err(err, errlen, "%s: %s: broker must be "
				    "never, optional or required", name,
				    prog->path);
				error = EINVAL;
				break;
			}
			o = ucl_object_lookup(p, "broker_label");
			if (o != NULL && eg_label(o, prog->label) != 0) {
				eg_err(err, errlen, "%s: %s: bad broker_label",
				    name, prog->path);
				error = EINVAL;
				break;
			}
		}
	}
out:
	ucl_object_unref(root);
	if (error == 0) {
		for (i = 0; i < ndecls; i++) {
			if (error == 0)
				error = eg_program_take(cfg, &decls[i], name);
			else
				eg_program_free(&decls[i]);
		}
	} else {
		for (i = 0; i < ndecls; i++)
			eg_program_free(&decls[i]);
	}
	free(decls);
	return (error);
}

/* Root owns it and only root may write it. */
static bool
eg_root_only(const struct stat *sb)
{

	return (sb->st_uid == 0 && (sb->st_mode & (S_IWGRP | S_IWOTH)) == 0);
}

/*
 * Every *.ucl drop-in of dir, in name order.  A malformed base drop-in is
 * an error; a malformed local one is skipped and logged.
 */
static int
eg_policy_dir(struct eg_config *cfg, const char *dir, bool local, char *err,
    size_t errlen)
{
	struct dirent **names;
	struct stat sb;
	char derr[256];
	char res[PATH_MAX];
	size_t len;
	int dfd, error, fd, i, n;

	error = eg_resolve_at(cfg->rootfd, dir, res, sizeof(res));
	if (error != 0)
		return (error == ENOENT ? 0 : error);
	dfd = openat(cfg->rootfd, eg_rel(res), O_RDONLY | O_DIRECTORY |
	    O_CLOEXEC);
	if (dfd == -1)
		return (errno == ENOENT ? 0 : errno);
	if (fstat(dfd, &sb) != 0 || !eg_root_only(&sb)) {
		syslog(LOG_WARNING, "%s: a directory others may write: "
		    "ignored", dir);
		(void)close(dfd);
		return (0);
	}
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
		    !eg_root_only(&sb)) {
			syslog(LOG_WARNING, "%s/%s: not a regular file only "
			    "root may write: ignored", dir, names[i]->d_name);
			(void)close(fd);
			goto next;
		}
		derr[0] = '\0';
		error = eg_dropin(cfg, fd, names[i]->d_name, local, derr,
		    sizeof(derr));
		(void)close(fd);
		if (error == EINVAL && local) {
			syslog(LOG_WARNING, "%s/%s: %s: skipped", dir,
			    names[i]->d_name, derr);
			error = 0;
		} else if (error != 0)
			eg_err(err, errlen, "%s/%s", dir, derr);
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
	for (i = 0; i < cfg->nassigns; i++) {
		free(cfg->assigns[i].jail);
		free(cfg->assigns[i].path_prefix);
	}
	free(cfg->assigns);
	eg_strings_free(cfg->allow_never, cfg->nallow_never);
	eg_strings_free(cfg->code_runners, cfg->ncode_runners);
	free(cfg->runner_idents);
	for (i = 0; i < cfg->nprograms; i++)
		eg_program_free(&cfg->programs[i]);
	free(cfg->programs);
	free(cfg);
}

/* A key that may be given once: its value, or NULL; EINVAL if twice. */
static int
eg_once(const ucl_object_t *root, const char *key, const ucl_object_t **op,
    char *err, size_t errlen)
{

	*op = ucl_object_lookup(root, key);
	if (eg_multi(*op)) {
		eg_err(err, errlen, "%s given twice", key);
		return (EINVAL);
	}
	return (0);
}

static int
eg_config_brokers(struct eg_config *cfg, const ucl_object_t *o, char *err,
    size_t errlen)
{
	static const char *const bkeys[] = { "priority" };
	const ucl_object_t *v, *e, *pr;
	struct eg_broker_conf *nb, *b;
	struct eg_values vals;
	ucl_object_iter_t it;
	int64_t n;

	eg_values_init(&vals, o);
	while ((v = eg_values_next(&vals)) != NULL) {
		if (ucl_object_type(v) != UCL_OBJECT) {
			eg_err(err, errlen, "brokers is an object");
			return (EINVAL);
		}
		it = NULL;
		while ((e = ucl_object_iterate(v, &it, true)) != NULL) {
			nb = reallocarray(cfg->brokers, cfg->nbrokers + 1,
			    sizeof(*nb));
			if (nb == NULL)
				return (ENOMEM);
			cfg->brokers = nb;
			b = &cfg->brokers[cfg->nbrokers];
			memset(b, 0, sizeof(*b));
			if (eg_multi(e) || ucl_object_type(e) != UCL_OBJECT ||
			    strlcpy(b->label, ucl_object_key(e),
			    sizeof(b->label)) >= sizeof(b->label) ||
			    b->label[0] == '\0' ||
			    !eg_keys_valid(e, bkeys, nitems(bkeys), "brokers",
			    err, errlen) ||
			    (pr = ucl_object_lookup(e, "priority")) == NULL ||
			    !ucl_object_toint_safe(pr, &n) || n < INT32_MIN ||
			    n > INT32_MAX) {
				eg_err(err, errlen, "brokers: bad entry %s",
				    ucl_object_key(e));
				return (EINVAL);
			}
			if (eg_config_broker(cfg, b->label) != NULL) {
				eg_err(err, errlen, "brokers: %s twice",
				    b->label);
				return (EINVAL);
			}
			b->priority = (int32_t)n;
			cfg->nbrokers++;
		}
	}
	return (0);
}

static int
eg_config_assigns(struct eg_config *cfg, const ucl_object_t *o, char *err,
    size_t errlen)
{
	static const char *const akeys[] = { "jail", "uid", "path_prefix",
	    "broker" };
	const ucl_object_t *v, *e, *w;
	struct eg_assign *na, *a;
	struct eg_values vals;
	ucl_object_iter_t it;
	int64_t n;

	eg_values_init(&vals, o);
	while ((v = eg_values_next(&vals)) != NULL) {
		if (ucl_object_type(v) != UCL_ARRAY) {
			eg_err(err, errlen, "assign must be a list");
			return (EINVAL);
		}
		it = NULL;
		while ((e = ucl_object_iterate(v, &it, true)) != NULL) {
			na = reallocarray(cfg->assigns, cfg->nassigns + 1,
			    sizeof(*na));
			if (na == NULL)
				return (ENOMEM);
			cfg->assigns = na;
			a = &cfg->assigns[cfg->nassigns++];
			memset(a, 0, sizeof(*a));
			a->uid = -1;
			if (ucl_object_type(e) != UCL_OBJECT ||
			    !eg_keys_valid(e, akeys, nitems(akeys), "assign",
			    err, errlen))
				return (EINVAL);
			if (eg_label(ucl_object_lookup(e, "broker"),
			    a->label) != 0) {
				eg_err(err, errlen, "assign: a rule names a "
				    "broker");
				return (EINVAL);
			}
			if (eg_config_broker(cfg, a->label) == NULL) {
				eg_err(err, errlen, "assign: broker %s is not "
				    "under brokers", a->label);
				return (EINVAL);
			}
			w = ucl_object_lookup(e, "jail");
			if (w != NULL) {
				if (ucl_object_type(w) != UCL_STRING ||
				    ucl_object_tostring(w)[0] == '\0') {
					eg_err(err, errlen, "assign: jail is a "
					    "jail's name");
					return (EINVAL);
				}
				a->jail = strdup(ucl_object_tostring(w));
				if (a->jail == NULL)
					return (ENOMEM);
			}
			w = ucl_object_lookup(e, "uid");
			if (w != NULL) {
				if (!ucl_object_toint_safe(w, &n) || n < 0 ||
				    n > UINT32_MAX) {
					eg_err(err, errlen, "assign: bad uid");
					return (EINVAL);
				}
				a->uid = (long)n;
			}
			w = ucl_object_lookup(e, "path_prefix");
			if (w != NULL) {
				if (ucl_object_type(w) != UCL_STRING ||
				    ucl_object_tostring(w)[0] != '/') {
					eg_err(err, errlen, "assign: "
					    "path_prefix is absolute");
					return (EINVAL);
				}
				a->path_prefix = strdup(ucl_object_tostring(w));
				if (a->path_prefix == NULL)
					return (ENOMEM);
			}
		}
	}
	return (0);
}

/* Every code runner's file now: the built-in list and code_runners. */
static int
eg_config_runners(struct eg_config *cfg)
{
	struct eg_ident id;
	size_t i, n;

	n = nitems(eg_builtin_runners) + cfg->ncode_runners;
	cfg->runner_idents = calloc(n, sizeof(*cfg->runner_idents));
	if (cfg->runner_idents == NULL)
		return (ENOMEM);
	for (i = 0; i < n; i++) {
		eg_ident_of(cfg, i < nitems(eg_builtin_runners) ?
		    eg_builtin_runners[i] :
		    cfg->code_runners[i - nitems(eg_builtin_runners)], &id);
		if (id.valid)
			cfg->runner_idents[cfg->nrunner_idents++] = id;
	}
	return (0);
}

static int
eg_config_top(struct eg_config *cfg, const ucl_object_t *root, char *err,
    size_t errlen)
{
	static const char *const keys[] = { "consult", "execguard_workers",
	    "no_taker", "brokers", "assign", "allow_never", "code_runners" };
	const ucl_object_t *e, *o;
	ucl_object_iter_t it = NULL;
	int64_t n;
	size_t i;
	int error;

	/* Only these keys; which ones may be repeated is checked below. */
	while ((e = ucl_object_iterate(root, &it, true)) != NULL) {
		for (i = 0; i < nitems(keys); i++)
			if (strcmp(ucl_object_key(e), keys[i]) == 0)
				break;
		if (i == nitems(keys)) {
			eg_err(err, errlen, "unknown key %s",
			    ucl_object_key(e));
			return (EINVAL);
		}
	}
	if ((error = eg_once(root, "consult", &o, err, errlen)) != 0)
		return (error);
	if (o != NULL && (ucl_object_type(o) != UCL_STRING ||
	    strcmp(ucl_object_tostring(o), "never") != 0)) {
		/* Offers (consult = "priority") are a later version. */
		eg_err(err, errlen, "consult must be \"never\"");
		return (EINVAL);
	}
	if ((error = eg_once(root, "execguard_workers", &o, err, errlen)) != 0)
		return (error);
	if (o != NULL) {
		/* At most security.execguard.hold_max are used (guard.c). */
		if (!ucl_object_toint_safe(o, &n) || n < 1 || n > INT_MAX) {
			eg_err(err, errlen, "execguard_workers: at least 1");
			return (EINVAL);
		}
		cfg->workers = (int)n;
	}
	if ((error = eg_once(root, "no_taker", &o, err, errlen)) != 0)
		return (error);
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
	error = eg_config_brokers(cfg, ucl_object_lookup(root, "brokers"),
	    err, errlen);
	if (error == 0)
		error = eg_config_assigns(cfg, ucl_object_lookup(root,
		    "assign"), err, errlen);
	if (error != 0)
		return (error);
	error = eg_strings(ucl_object_lookup(root, "allow_never"),
	    &cfg->allow_never, &cfg->nallow_never);
	if (error == 0)
		error = eg_strings(ucl_object_lookup(root, "code_runners"),
		    &cfg->code_runners, &cfg->ncode_runners);
	if (error == EINVAL)
		eg_err(err, errlen, "allow_never and code_runners are lists "
		    "of strings");
	if (error == 0)
		error = eg_config_runners(cfg);
	return (error);
}

/*
 * The configuration file: its directory resolved (eg_resolve_at), the
 * file itself opened without following a link, as open(O_NOFOLLOW) did.
 */
static int
eg_config_open_at(int rootfd, const char *path, int *fdp)
{
	char dir[PATH_MAX], res[PATH_MAX], rel[PATH_MAX];
	const char *base;
	size_t dlen;
	int error;

	base = strrchr(path, '/');
	dlen = (size_t)(base - path);
	base++;
	if (base[0] == '\0' || dlen >= sizeof(dir))
		return (EINVAL);
	if (dlen == 0)
		strlcpy(dir, "/", sizeof(dir));
	else {
		memcpy(dir, path, dlen);
		dir[dlen] = '\0';
	}
	error = eg_resolve_at(rootfd, dir, res, sizeof(res));
	if (error != 0)
		return (error);
	if (snprintf(rel, sizeof(rel), "%s%s%s", res[1] != '\0' ? res + 1 :
	    "", res[1] != '\0' ? "/" : "", base) >= (int)sizeof(rel))
		return (ENAMETOOLONG);
	*fdp = openat(rootfd, rel, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	return (*fdp == -1 ? errno : 0);
}

int
eg_config_load_at(int rootfd, const char *path, const char *policy_base,
    const char *policy_local, struct eg_config **cfgp, char *err,
    size_t errlen)
{
	struct ucl_parser *parser;
	struct eg_config *cfg;
	ucl_object_t *root;
	struct stat sb;
	int error, fd;

	*cfgp = NULL;
	if (path[0] != '/' || policy_base[0] != '/' ||
	    policy_local[0] != '/') {
		eg_err(err, errlen, "%s: not an absolute path", path[0] != '/' ?
		    path : policy_base[0] != '/' ? policy_base : policy_local);
		return (EINVAL);
	}
	error = eg_config_open_at(rootfd, path, &fd);
	if (error != 0) {
		eg_err(err, errlen, "%s: %s", path, strerror(error));
		return (error);
	}
	if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode) || !eg_root_only(&sb)) {
		eg_err(err, errlen, "%s: not a regular file only root may "
		    "write", path);
		(void)close(fd);
		return (EPERM);
	}
	cfg = calloc(1, sizeof(*cfg));
	parser = ucl_parser_new(EG_PARSER_FLAGS);
	if (cfg == NULL || parser == NULL) {
		if (parser != NULL)
			ucl_parser_free(parser);
		free(cfg);
		(void)close(fd);
		return (ENOMEM);
	}
	cfg->rootfd = rootfd;
	if (!ucl_parser_add_fd(parser, fd) ||
	    ucl_parser_get_error(parser) != NULL) {
		eg_err(err, errlen, "%s: %s", path, eg_ucl_error(parser));
		error = EINVAL;
	} else {
		root = eg_ucl_root(parser);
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
	/* The descriptor is the caller's: not kept past the load. */
	cfg->rootfd = -1;
	if (error != 0) {
		eg_config_free(cfg);
		return (error);
	}
	*cfgp = cfg;
	return (0);
}

/* A relative path made absolute against the working directory. */
static int
eg_absolute(const char *path, char *buf, size_t len)
{
	char cwd[PATH_MAX];

	if (path[0] == '/')
		return (strlcpy(buf, path, len) < len ? 0 : ENAMETOOLONG);
	if (getcwd(cwd, sizeof(cwd)) == NULL)
		return (errno);
	return (snprintf(buf, len, "%s/%s", cwd, path) < (int)len ? 0 :
	    ENAMETOOLONG);
}

/*
 * The load from a process outside capability mode (the tests, the start
 * of bsdexecguard): the paths made absolute, "/" opened for the load.
 */
int
eg_config_load(const char *path, const char *policy_base,
    const char *policy_local, struct eg_config **cfgp, char *err,
    size_t errlen)
{
	char apath[PATH_MAX], abase[PATH_MAX], alocal[PATH_MAX];
	int error, rootfd;

	*cfgp = NULL;
	if ((error = eg_absolute(path, apath, sizeof(apath))) != 0 ||
	    (error = eg_absolute(policy_base, abase, sizeof(abase))) != 0 ||
	    (error = eg_absolute(policy_local, alocal, sizeof(alocal))) != 0) {
		eg_err(err, errlen, "%s: %s", path, strerror(error));
		return (error);
	}
	rootfd = open("/", O_SEARCH | O_DIRECTORY | O_CLOEXEC);
	if (rootfd == -1) {
		error = errno;
		eg_err(err, errlen, "/: %s", strerror(error));
		return (error);
	}
	error = eg_config_load_at(rootfd, apath, abase, alocal, cfgp, err,
	    errlen);
	(void)close(rootfd);
	return (error);
}
