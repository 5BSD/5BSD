/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * A confine session's change set, meta/changes (confine-and-learning-mode.md
 * 5.8.1, slice CF2c handoff C1), and its attention classes (5.8.2, C3).
 * BSDConfine(8) writes it at seal; confine(1) reads it for the review, and
 * CF3's applier for accept.
 *
 * The file: the line "confine-changes 1", then one record per line, eleven
 * fields separated by one space:
 *
 *	kind path origin base staged sha256 mode uid gid flags classes
 *
 * Every field is strsnvis(3)-encoded with VIS_CSTYLE | VIS_OCTAL |
 * VIS_WHITE | VIS_GLOB, so a field holds no space, newline or control byte;
 * an empty or absent field is "-", and a field whose bytes are "-" is
 * encoded "\055".  The text is program-controlled: a reader shows names only
 * after encoding them again for its own output.
 */
#ifndef _CONFINE_CHANGES_H_
#define	_CONFINE_CHANGES_H_

#include <sys/types.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

#define	CF_CHANGES_MAGIC	"confine-changes"
#define	CF_CHANGES_VERSION	1
#define	CF_CHANGES_NFIELDS	11

/* Kinds (5.8.1; 5.7 step 7 for sqlite). */
#define	CF_CH_CREATED		1
#define	CF_CH_MODIFIED		2
#define	CF_CH_DELETED		3
#define	CF_CH_META		4	/* a directory's attributes */
#define	CF_CH_REDIRECT		5	/* ch_origin renamed to ch_path */
#define	CF_CH_NOTICE		6	/* ch_origin names the notice */
#define	CF_CH_SQLITE		7	/* a created (no base) or modified
					   SQLite database */

/* Attention classes (5.8.2): one bit each, written by name. */
#define	CF_AC_SETID		0x00000001
#define	CF_AC_USERS_GROUPS	0x00000002
#define	CF_AC_PERSISTENCE	0x00000004
#define	CF_AC_TRUST		0x00000008
#define	CF_AC_REFUSALS		0x00000010
#define	CF_AC_LEFTOVERS		0x00000020
#define	CF_AC_UNREPRESENTABLE	0x00000040
#define	CF_AC_LOST		0x00000080
#define	CF_AC_PERMISSIONS	0x00000100
#define	CF_AC_PATH_SHADOWING	0x00000200
#define	CF_AC_SYSTEM_CONFIG	0x00000400
#define	CF_AC_USER_CONFIG	0x00000800
#define	CF_AC_STAGING_PATHS	0x00001000
#define	CF_AC_READS		0x00002000
#define	CF_AC_EPHEMERAL		0x00004000	/* listed, never applied */
#define	CF_AC_ALL		0x00007fff
/* The classes that make a review item critical (C3). */
#define	CF_AC_CRITICAL		(CF_AC_SETID | CF_AC_USERS_GROUPS | \
				 CF_AC_TRUST)
/* The classes that are attention items (all but ephemeral alone). */
#define	CF_AC_ATTENTION		(CF_AC_ALL & ~CF_AC_EPHEMERAL)

/* A lower node's identity at copy-up (struct dq_overlay_base). */
struct cf_base {
	uint64_t	 b_dev;
	uint64_t	 b_ino;
	uint64_t	 b_gen;
	int64_t		 b_size;
	struct timespec	 b_mtime;
	struct timespec	 b_ctime;
	mode_t		 b_mode;
	uid_t		 b_uid;
	gid_t		 b_gid;
	uint32_t	 b_flags;
};

/* The staged node's identity at seal. */
struct cf_staged {
	uint64_t	 s_dev;
	uint64_t	 s_ino;
	int64_t		 s_size;
	struct timespec	 s_mtime;
	struct timespec	 s_ctime;
};

struct cf_change {
	uint32_t	 ch_kind;	/* CF_CH_* */
	const char	*ch_path;	/* the view path */
	const char	*ch_origin;	/* REDIRECT: the origin; NOTICE: the
					   notice name; else NULL */
	int		 ch_hasbase;
	struct cf_base	 ch_base;
	int		 ch_hasstaged;
	struct cf_staged ch_staged;
	int		 ch_hashed;
	uint8_t		 ch_sha256[32];
	int		 ch_hasattr;	/* mode, uid, gid, flags present */
	mode_t		 ch_mode;
	uid_t		 ch_uid;
	gid_t		 ch_gid;
	uint32_t	 ch_flags;
	uint32_t	 ch_classes;	/* CF_AC_* */
};

/*
 * Writing: the header line, then one line per record.  0, or the errno
 * (EINVAL for a kind or a class bit that has no name).
 */
int	cf_changes_write_header(FILE *fp);
int	cf_change_write(FILE *fp, const struct cf_change *ch);

/*
 * Reading: cb is called once per record, with strings valid only during
 * the call; a nonzero return from cb stops the read and is returned.
 * Returns 0, EFTYPE for a malformed file (version, field count, encoding,
 * kind, class), or the errno of the read.
 */
int	cf_changes_read(FILE *fp,
	    int (*cb)(void *, const struct cf_change *), void *arg);

/* Names. */
const char *cf_change_kind_name(uint32_t kind);
const char *cf_class_name(uint32_t bit);
int	cf_class_lookup(const char *name, uint32_t *bitp);

/*
 * Attention classes (5.8.2, C3).  The pattern classes come from the
 * "attention" object of /etc/defaults/confine-review.ucl, a class given
 * again in /etc/confine.ucl replacing it.  cf_review_rules_load() reads
 * both (override may be NULL or missing); errbuf gets the reason.
 */
struct cf_review_rules;
int	cf_review_rules_load(const char *defaults, const char *override,
	    struct cf_review_rules **rp, char *errbuf, size_t errlen);
void	cf_review_rules_free(struct cf_review_rules *r);

/*
 * What the classifier cannot learn from the record, found by the caller
 * (the controller, at seal) on the host and in upper.
 */
struct cf_review_ctx {
	const char	*rc_home;		/* the caller's home, or NULL */
	int		 rc_parent_root_owned;	/* the nearest existing lower
						   ancestor is root's */
	int		 rc_shadows_base;	/* a file of the same base name
						   is in /bin, /sbin, /usr/bin
						   or /usr/sbin */
	int		 rc_mentions_staging;	/* the bytes hold /.confine/ */
	int		 rc_ephemeral;		/* under an ephemeral name */
};

/* The classes of one record (ch_classes is not read). */
uint32_t cf_review_classify(const struct cf_review_rules *r,
	    const struct cf_change *ch, const struct cf_review_ctx *ctx);

#endif /* !_CONFINE_CHANGES_H_ */
