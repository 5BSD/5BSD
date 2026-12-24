/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * libdq's component walker (internal): the name resolution dq_serve_tree()
 * has used since stage 1c-iii, factored out so that a controller with
 * another backing view (the overlay of confine, two layers) walks names
 * the same way.  A view answers lstat, readlink and "is this directory
 * on a local file system" for a path relative to its root ("" is the
 * root); the walker does the rest: start hints, served roots (chroot(2)
 * semantics), STRICTREL, BENEATH and RINROOT, symbolic links, "..".
 * Not part of the library's interface: the symbols are hidden.
 */

#ifndef _LIBDQ_WALK_H_
#define	_LIBDQ_WALK_H_

#include <sys/types.h>
#include <sys/stat.h>

#include <limits.h>
#include <stdbool.h>
#include <stdint.h>

struct dq_walk_ops {
	/* lstat(2) of rel below the view's root ("" is the root): 0 or -1. */
	int	(*wo_lstat)(void *arg, const char *rel, struct stat *st);
	/* readlink(2) of rel: the length, or -1. */
	ssize_t	(*wo_readlink)(void *arg, const char *rel, char *buf,
		    size_t len);
	/* Whether the directory rel is on a local file system (MNT_LOCAL). */
	bool	(*wo_dir_local)(void *arg, const char *rel);
	/*
	 * Optional (NULL: none).  wo_alias: rel is another name of the
	 * view's root (the walk continues there).  wo_boundary: rel is the
	 * root of a file system the view does not walk; the rest of the
	 * path is read lexically below it, and a result there is
	 * tr_boundary.
	 */
	bool	(*wo_alias)(void *arg, const char *rel);
	bool	(*wo_boundary)(void *arg, const char *rel);
};

struct dq_walk {
	const struct dq_walk_ops *w_ops;
	void		*w_arg;
	const char	*w_prefix;	/* the view's real-namespace name */
	size_t		 w_prefixlen;
	bool		 w_follow_out;	/* a backing link may leave the prefix */
	/*
	 * Optional (NULL: none): the requester's search permission on the
	 * directory rel ("" the root) of the view, asked before every
	 * component looked up in it ("." and ".." included), as namei
	 * checks VEXEC; 0 or the errno that ends the walk (C14).
	 */
	int		(*w_search)(void *sarg, const char *rel);
	void		*w_sarg;
};

/* What a walk found. */
struct dq_walk_res {
	char	 tr_rel[PATH_MAX];	/* backing path, "." for the root */
	char	 tr_name[PATH_MAX];	/* real-namespace name presented */
	bool	 tr_exists;
	bool	 tr_boundary;		/* below a wo_boundary root, unwalked */
	bool	 tr_trailing;		/* tr_boundary: the path ended in '/' */
	struct stat tr_st;		/* lstat of tr_rel when it exists */
};

__BEGIN_DECLS
int	dq_walk_normalize(const char *in, char *out, size_t outlen) __hidden;
const char *dq_walk_below(const char *prefix, size_t prefixlen,
	    const char *norm) __hidden;
const char *dq_walk_vname(const char *prefix, size_t prefixlen,
	    const char *norm) __hidden;
void	dq_walk_pop(char *name) __hidden;
int	dq_walk_lookup(const struct dq_walk *w, const char *path,
	    const char *start, bool startvalid, bool follow, uint32_t rf,
	    const char *rootv, struct dq_walk_res *res, bool *minep)
	    __hidden;
__END_DECLS

#endif /* !_LIBDQ_WALK_H_ */
