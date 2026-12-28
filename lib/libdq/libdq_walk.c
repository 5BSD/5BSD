/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * libdq's component walker; see libdq_walk.h.  Moved from libdq_tree.c
 * (dq_tree_lookup and its helpers) with no change of behaviour: the
 * backing tree's descriptor became the view's operations.
 */

#include <sys/param.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysctl.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "libdq.h"
#include "libdq_walk.h"

/* Lexical normalization of an absolute path: no ".", "..", "//". */
int
dq_walk_normalize(const char *in, char *out, size_t outlen)
{
	char buf[PATH_MAX], *comp, *next;
	size_t len;

	if (in[0] != '/' || strlcpy(buf, in, sizeof(buf)) >= sizeof(buf))
		return (ENAMETOOLONG);
	len = 0;
	out[0] = '\0';
	for (comp = buf; comp != NULL; comp = next) {
		while (*comp == '/')
			comp++;
		next = strchr(comp, '/');
		if (next != NULL)
			*next++ = '\0';
		if (*comp == '\0' || strcmp(comp, ".") == 0)
			continue;
		if (strcmp(comp, "..") == 0) {
			while (len > 0 && out[len - 1] != '/')
				len--;
			if (len > 0)
				len--;
			out[len] = '\0';
			continue;
		}
		if (len + 1 + strlen(comp) + 1 > outlen)
			return (ENAMETOOLONG);
		out[len++] = '/';
		strcpy(out + len, comp);
		len += strlen(comp);
	}
	if (len == 0)
		strlcpy(out, "/", outlen);
	return (0);
}

/* The backing path below the prefix of an absolute normalized name. */
const char *
dq_walk_below(const char *prefix, size_t prefixlen, const char *norm)
{

	if (prefixlen == 1)
		return (norm + 1);
	if (strncmp(norm, prefix, prefixlen) != 0)
		return (NULL);
	if (norm[prefixlen] == '\0')
		return ("");
	if (norm[prefixlen] != '/')
		return (NULL);
	return (norm + prefixlen + 1);
}

/*
 * An absolute normalized name under the prefix as a tree-relative
 * absolute name ("/" for the prefix itself; it points into norm or is a
 * literal), or NULL when it is not under the prefix.
 */
const char *
dq_walk_vname(const char *prefix, size_t prefixlen, const char *norm)
{
	const char *below;

	if (norm[0] != '/' ||
	    (below = dq_walk_below(prefix, prefixlen, norm)) == NULL)
		return (NULL);
	/* A non-empty below follows the '/' that ends the prefix. */
	return (below[0] == '\0' ? "/" : below - 1);
}

/* Drop the last component of an absolute normalized name ("/" stays). */
void
dq_walk_pop(char *name)
{
	char *s;

	s = strrchr(name, '/');
	if (s == NULL || s == name)
		strcpy(name, "/");
	else
		*s = '\0';
}

/* vfs.lookup_cap_dotdot{,_nonlocal}, as namei reads them. */
static bool
dq_walk_sysctl_on(const char *name)
{
	size_t len;
	int v;

	len = sizeof(v);
	if (sysctlbyname(name, &v, &len, NULL, 0) != 0)
		return (true);
	return (v != 0);
}

static bool
dq_walk_cap_dotdot(void)
{

	return (dq_walk_sysctl_on("vfs.lookup_cap_dotdot"));
}

/*
 * Is the directory a ".." leaves on a local file system?  Inside the
 * prefix the backing directory reached (confined), outside the real one
 * (nameicap_check_dotdot's MNT_LOCAL test, round 4).
 */
static bool
dq_walk_dir_local(const struct dq_walk *w, bool inside, const char *rel,
    const char *cur)
{
	struct statfs sfs;

	if (inside)
		return (w->w_ops->wo_dir_local(w->w_arg, rel));
	if (statfs(cur, &sfs) != 0)
		return (true);
	return ((sfs.f_flags & MNT_LOCAL) != 0);
}

/*
 * Resolve a path of an event as namei would (1c-iii-b, review rounds 2
 * and 3): from the event's start (its hint) or the root, component by
 * component.  Inside the prefix through the backing tree (lstat per
 * component, confined beneath rootfd, symbolic links spliced in, at most
 * MAXSYMLINKS, ".." the parent of the directory actually reached, ".." at
 * the tree's root leaving it).  Outside the prefix the names are real:
 * before a ".." the directory reached is made canonical with realpath(3),
 * and so is the parent of the final name, so names after an absolute
 * symbolic link match the real file system.
 *
 * rf restricts the lookup as the kernel restricts it (DQ_RF_STRICTREL,
 * DQ_RF_BENEATH, DQ_RF_RINROOT of this path): below the start, a ".."
 * that would leave it, an absolute path or symbolic link target, and
 * under STRICTREL any ".." while vfs.lookup_cap_dotdot is 0, are
 * ENOTCAPABLE; under RINROOT an absolute name restarts at the start and
 * ".." stays there.
 *
 * *minep says the result is inside; res->tr_name is the resolved
 * real-namespace name either way (empty without a hint), and inside
 * res->tr_rel is the backing path.  In iii-a mode a backing symbolic link
 * leading out of the prefix is EACCES.
 */
int
dq_walk_lookup(const struct dq_walk *w, const char *path, const char *start,
    bool startvalid, bool follow, uint32_t rf, const char *rootv,
    struct dq_walk_res *res, bool *minep)
{
	char *work, *tmp, cur[PATH_MAX], rel[PATH_MAX], tgt[PATH_MAX];
	char cur0[PATH_MAX], rel0[PATH_MAX], canon[PATH_MAX];
	const char *p, *q, *r;
	struct stat st;
	ssize_t n;
	size_t clen;
	int bdepth, error, loops, depth, phase;
	bool inside, inside0, last, trailing, viasym, restricted, rinroot;
	bool strict, capdotdot, nonlocal, vroot, dotlast;
	const char *rootrel;

	*minep = false;
	res->tr_exists = false;
	res->tr_boundary = false;
	res->tr_trailing = false;
	res->tr_name[0] = '\0';
	res->tr_rel[0] = '\0';
	restricted = (rf & (DQ_RF_STRICTREL | DQ_RF_BENEATH |
	    DQ_RF_RINROOT)) != 0;
	rinroot = (rf & DQ_RF_RINROOT) != 0;
	strict = (rf & DQ_RF_STRICTREL) != 0;
	capdotdot = !strict || dq_walk_cap_dotdot();
	/*
	 * namei folds O_RESOLVE_BENEATH into STRICTREL with CAP_DOTDOT, so
	 * nameicap_check_dotdot's non-local refusal applies to BENEATH too;
	 * the lookup_cap_dotdot refusal applies only under STRICTREL proper.
	 */
	nonlocal = (rf & (DQ_RF_STRICTREL | DQ_RF_BENEATH)) == 0 ||
	    dq_walk_sysctl_on("vfs.lookup_cap_dotdot_nonlocal");
	work = malloc(PATH_MAX * 2);
	tmp = malloc(PATH_MAX * 2);
	if (work == NULL || tmp == NULL) {
		free(work);
		free(tmp);
		return (ENOMEM);
	}
	error = 0;
	loops = 0;
	viasym = false;
	dotlast = false;
	depth = 0;
	inside0 = false;
	cur0[0] = rel0[0] = '\0';
	/*
	 * Under a served root inside the tree (iii-c), names are walked in
	 * the tree as chroot(2) walks them: from the tree's root, with the
	 * process's root rootv ("/" or "/d", relative to the tree) the place
	 * absolute names and absolute link targets start and ".." stops.
	 * The start hint (a served directory's real-namespace name, checked
	 * by the caller to be the start's own) becomes tree-relative; a
	 * start outside the tree is never walked from the real "/" (EIO).
	 */
	vroot = rootv != NULL;
	rootrel = vroot ? rootv + 1 : "";
	if (vroot) {
		if (!startvalid || start == NULL ||
		    (start = dq_walk_vname(w->w_prefix, w->w_prefixlen,
		    start)) == NULL) {
			error = EIO;
			goto done;
		}
	}
	if (restricted) {
		/* Phase 0 walks the start, phase 1 the path from it. */
		if (!startvalid || start == NULL || start[0] != '/')
			goto done;
		if (path[0] == '/' && !rinroot) {
			error = ENOTCAPABLE;
			goto done;
		}
		strlcpy(work, start, PATH_MAX * 2);
	} else if (path[0] == '/' && vroot)
		/* An absolute name starts at the process's root. */
		snprintf(work, PATH_MAX * 2, "%s/%s", rootv, path);
	else if (path[0] == '/')
		strlcpy(work, path, PATH_MAX * 2);
	else if (startvalid && start != NULL && start[0] == '/')
		snprintf(work, PATH_MAX * 2, "%s/%s", start, path);
	else
		goto done;		/* no hint: not this tree's */
	phase = restricted ? 0 : 1;
restart:
	if (vroot) {
		/* The tree's root is "/": cur keeps real-namespace names. */
		strlcpy(cur, w->w_prefix, sizeof(cur));
		inside = true;
	} else {
		strlcpy(cur, "/", sizeof(cur));
		inside = w->w_prefixlen == 1;
	}
	rel[0] = '\0';
	p = work;
	for (;;) {
		while (*p == '/')
			p++;
		if (*p == '\0') {
			if (phase == 0) {
				/* The start reached: the path from here. */
				phase = 1;
				depth = 0;
				strlcpy(cur0, cur, sizeof(cur0));
				strlcpy(rel0, rel, sizeof(rel0));
				inside0 = inside;
				strlcpy(work, path, PATH_MAX * 2);
				p = work;
				continue;
			}
			break;
		}
		for (q = p; *q != '\0' && *q != '/'; q++)
			;
		clen = (size_t)(q - p);
		for (r = q; *r == '/'; r++)
			;
		last = *r == '\0' && phase == 1;
		trailing = last && *q == '/';
		/*
		 * Every component is looked up in the directory reached:
		 * its search permission first (namei's VEXEC, C14), so a
		 * missing name under an unsearchable directory is EACCES.  A
		 * name too long is ENAMETOOLONG before that (below), as
		 * lookup() parses a component before VOP_LOOKUP checks.
		 */
		if (inside && w->w_search != NULL && p[0] == '.' &&
		    (clen == 1 || (clen == 2 && p[1] == '.')) &&
		    (error = w->w_search(w->w_sarg, rel)) != 0)
			goto done;
		/*
		 * A "." or ".." names the directory reached, which no named
		 * component's lstat describes: stat it after the walk.
		 */
		dotlast = (clen == 1 && p[0] == '.') ||
		    (clen == 2 && p[0] == '.' && p[1] == '.');
		if (clen == 1 && p[0] == '.') {
			p = q;
			continue;
		}
		if (clen == 2 && p[0] == '.' && p[1] == '.') {
			if (phase == 1 && restricted) {
				if (!capdotdot || (!nonlocal &&
				    !dq_walk_dir_local(w, inside, rel, cur))) {
					error = ENOTCAPABLE;
					goto done;
				}
				if (depth == 0) {
					if (rinroot) {
						p = q;	/* clamped */
						continue;
					}
					error = ENOTCAPABLE;
					goto done;
				}
				depth--;
			}
			if (vroot && inside && (rel[0] == '\0' ||
			    strcmp(rel, rootrel) == 0)) {
				/* ".." at the root stays, as chroot(2). */
				p = q;
				continue;
			}
			if (inside && rel[0] != '\0') {
				/* The parent of the backing directory reached. */
				if (strchr(rel, '/') != NULL)
					*strrchr(rel, '/') = '\0';
				else
					rel[0] = '\0';
				dq_walk_pop(cur);
			} else if (inside && w->w_prefixlen > 1) {
				/* Out of the tree's root, into the real parent. */
				inside = false;
				dq_walk_pop(cur);
			} else if (!inside) {
				/* A real directory: its canonical parent. */
				if (realpath(cur, canon) != NULL)
					strlcpy(cur, canon, sizeof(cur));
				dq_walk_pop(cur);
			}
			p = q;
			continue;
		}
		if (clen >= NAME_MAX + 1 ||
		    strlen(cur) + 1 + clen + 1 > sizeof(cur)) {
			error = ENAMETOOLONG;
			goto done;
		}
		if (inside && w->w_search != NULL &&
		    (error = w->w_search(w->w_sarg, rel)) != 0)
			goto done;
		if (strcmp(cur, "/") != 0)
			strlcat(cur, "/", sizeof(cur));
		strncat(cur, p, clen);
		if (phase == 1 && restricted)
			depth++;
		if (!inside) {
			/* Down a real directory; entering the prefix. */
			if (strcmp(cur, w->w_prefix) == 0)
				inside = true;
			p = q;
			continue;
		}
		if (rel[0] != '\0')
			strlcat(rel, "/", sizeof(rel));
		strncat(rel, p, clen);
		if (w->w_ops->wo_alias != NULL &&
		    w->w_ops->wo_alias(w->w_arg, rel)) {
			/*
			 * A name the view resolves as another name of its
			 * root: the walk goes on from the root, as from the
			 * directory itself.  Only the root can reach it
			 * under a restriction, so the depth below the start
			 * is the root's.
			 */
			strlcpy(cur, w->w_prefix, sizeof(cur));
			rel[0] = '\0';
			if (phase == 1 && restricted)
				depth = 0;
			dotlast = true;
			p = q;
			continue;
		}
		if (w->w_ops->wo_boundary != NULL &&
		    w->w_ops->wo_boundary(w->w_arg, rel)) {
			if (phase == 0) {
				/* A start is a walked directory. */
				error = EIO;
				goto done;
			}
			/*
			 * The root of a file system the view does not walk:
			 * the rest of the path is read lexically below it.
			 * A ".." that leaves it continues the walk from its
			 * parent; a path that ends below it is the
			 * boundary's (tr_boundary), for the caller to hand
			 * to the kernel.
			 */
			bdepth = 0;
			p = q;
			for (;;) {
				while (*p == '/')
					p++;
				if (*p == '\0')
					break;
				for (q = p; *q != '\0' && *q != '/'; q++)
					;
				clen = (size_t)(q - p);
				if (clen == 1 && p[0] == '.') {
					p = q;
					continue;
				}
				if (clen == 2 && p[0] == '.' && p[1] == '.') {
					if (phase == 1 && restricted) {
						if (!capdotdot) {
							error = ENOTCAPABLE;
							goto done;
						}
						depth--;
					}
					if (bdepth == 0)
						break;
					bdepth--;
					dq_walk_pop(cur);
					*strrchr(rel, '/') = '\0';
					p = q;
					continue;
				}
				if (clen >= NAME_MAX + 1 || strlen(cur) + 1 +
				    clen + 1 > sizeof(cur) || strlen(rel) +
				    1 + clen + 1 > sizeof(rel)) {
					error = ENAMETOOLONG;
					goto done;
				}
				strlcat(cur, "/", sizeof(cur));
				strncat(cur, p, clen);
				strlcat(rel, "/", sizeof(rel));
				strncat(rel, p, clen);
				bdepth++;
				if (phase == 1 && restricted)
					depth++;
				p = q;
			}
			if (*p == '\0') {
				res->tr_boundary = true;
				res->tr_trailing = p > work && p[-1] == '/';
				strlcpy(res->tr_name, cur,
				    sizeof(res->tr_name));
				strlcpy(res->tr_rel, rel, sizeof(res->tr_rel));
				*minep = true;
				goto done;
			}
			/* The ".." at p leaves the boundary: its parent. */
			dq_walk_pop(cur);
			if (strchr(rel, '/') != NULL)
				*strrchr(rel, '/') = '\0';
			else
				rel[0] = '\0';
			dotlast = true;
			p = q;
			continue;
		}
		if (w->w_ops->wo_lstat(w->w_arg, rel, &st) != 0) {
			error = errno;
			if (error == ENOENT && last) {
				error = 0;
				break;		/* found: does not exist */
			}
			goto done;
		}
		if (S_ISLNK(st.st_mode) && (!last || follow || trailing)) {
			if (++loops > MAXSYMLINKS) {
				error = ELOOP;
				goto done;
			}
			n = w->w_ops->wo_readlink(w->w_arg, rel, tgt,
			    sizeof(tgt) - 1);
			if (n <= 0) {
				error = n < 0 ? errno : ENOENT;
				goto done;
			}
			tgt[n] = '\0';
			viasym = true;
			if ((size_t)n + strlen(q) + 1 > MAXPATHLEN) {
				error = ENAMETOOLONG;
				goto done;
			}
			/* An absolute target starts at the process's root. */
			snprintf(tmp, PATH_MAX * 2, "%s%s%s",
			    vroot && tgt[0] == '/' ? rootv : "", tgt, q);
			strlcpy(work, tmp, PATH_MAX * 2);
			if (tgt[0] == '/') {
				if (phase == 1 && restricted) {
					if (!rinroot) {
						error = ENOTCAPABLE;
						goto done;
					}
					/* RINROOT: from the start again. */
					strlcpy(cur, cur0, sizeof(cur));
					strlcpy(rel, rel0, sizeof(rel));
					inside = inside0;
					depth = 0;
					p = work;
					continue;
				}
				goto restart;
			}
			/* Relative: from the link's directory. */
			if (phase == 1 && restricted)
				depth--;
			dq_walk_pop(cur);
			if (strchr(rel, '/') != NULL)
				*strrchr(rel, '/') = '\0';
			else
				rel[0] = '\0';
			p = work;
			continue;
		}
		if (!last && !S_ISDIR(st.st_mode)) {
			error = ENOTDIR;
			goto done;
		}
		if (last) {
			if (trailing && !S_ISDIR(st.st_mode)) {
				error = ENOTDIR;
				goto done;
			}
			res->tr_exists = true;
			res->tr_st = st;
		}
		p = q;
	}
	if (!inside) {
		/* A backing symlink out of the prefix: iii-a cannot follow. */
		if (viasym && !w->w_follow_out) {
			error = EACCES;
			goto done;
		}
		/* The real parent, canonical; the last name as given. */
		strlcpy(tmp, cur, PATH_MAX * 2);
		if (strcmp(cur, "/") != 0) {
			dq_walk_pop(tmp);
			if (realpath(tmp, canon) != NULL) {
				snprintf(tmp, PATH_MAX * 2, "%s%s%s", canon,
				    strcmp(canon, "/") == 0 ? "" : "/",
				    strrchr(cur, '/') + 1);
				strlcpy(cur, tmp, sizeof(cur));
			}
		}
		strlcpy(res->tr_name, cur, sizeof(res->tr_name));
		goto done;
	}
	strlcpy(res->tr_name, cur, sizeof(res->tr_name));
	if (rel[0] == '\0') {
		if (w->w_ops->wo_lstat(w->w_arg, "", &res->tr_st) != 0) {
			error = errno;
			goto done;
		}
		res->tr_exists = true;
	} else if (dotlast) {
		/* "d/." or "d/e/..": the directory reached exists. */
		if (w->w_ops->wo_lstat(w->w_arg, rel, &res->tr_st) != 0) {
			error = errno;
			goto done;
		}
		res->tr_exists = true;
	}
	strlcpy(res->tr_rel, rel[0] != '\0' ? rel : ".", sizeof(res->tr_rel));
	*minep = true;
done:
	free(work);
	free(tmp);
	return (error);
}

/*
 * The presented mount point of a backing node whose real mount point is
 * mnt, rewritten in place (D201): ds_mntonname must be a component-bounded
 * prefix of the node's presented name, and the kernel presents it to each
 * reader.  A mount inside the backing tree is named in the presented
 * namespace (the prefix joined with its part below the tree's real path);
 * one at or above the tree keeps its real name when the prefix is the
 * tree's real path, as every presented name then is a real one; anything
 * else, and a name that does not fit, is "/", a prefix of every name.
 */
