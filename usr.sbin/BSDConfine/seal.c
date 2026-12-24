/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * Seal steps 7 and 8 (confine-and-learning-mode.md 5.7, CF2c handoff C2):
 * the change set meta/changes (format in confine_changes.h), the ZFS
 * snapshot <ds>@seal on ZFS staging, then meta/SEAL.  The controller calls
 * cf_seal() at the end of a session that ran, once its workers have
 * stopped, its jail is gone and dq_overlay_quiesce() has let every queued
 * copy and rename fill finish and stopped the copy threads, so nothing
 * writes under upper or the index any more (trap TC0, review 1 H1), and
 * before the overlay is destroyed (it holds the index).  A change still
 * pending after the quiesce makes dq_overlay_changes() fail with EBUSY,
 * and the session is not sealed.
 *
 * Every created, modified and SQLite regular file is hashed (SHA-256) on
 * every staging file system: accept (CF3) compares the hash and the staged
 * identity before it applies anything.  On ZFS the snapshot is the frozen
 * copy as well.  libdq already drops a copy identical to its base (TO7,
 * content, owner, mode, flags, ACL and extended attributes).
 *
 * The files are written durably in this order: meta/changes.tmp, fsync,
 * renameat to meta/changes, fsync of meta; the snapshot; meta/SEAL.tmp
 * ("sealed <sid> <sha256 of meta/changes>"), fsync, renameat to meta/SEAL,
 * fsync of meta.  A session is sealed exactly when meta/SEAL exists and
 * names the hash of meta/changes; any failure leaves no SEAL, and review
 * and accept say "not sealed".
 *
 * The controller runs as root and reads files the session wrote: each is
 * reached one component at a time with O_NOFOLLOW beneath upper, must be
 * the node the overlay reported (device and inode), must be a regular
 * file, and is only hashed and searched for two byte strings.
 */

#include <sys/param.h>
#include <sys/stat.h>

#include <errno.h>
#include <fcntl.h>
#include <sha256.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include <libdq.h>

#include "confine_changes.h"
#include "bsdconfine.h"

#define	CF_SEAL_CHANGES		"changes"
#define	CF_SEAL_CHANGES_TMP	"changes.tmp"
#define	CF_SEAL_FILE		"SEAL"
#define	CF_SEAL_FILE_TMP	"SEAL.tmp"
#define	CF_SEAL_SNAPSHOT	"seal"

/* 5.7 step 6: an SQLite database starts with these 16 bytes. */
static const char cf_sqlite_magic[16] = "SQLite format 3";
/* 5.8.2, D5: staged text naming the staging tree. */
static const char cf_staging_mark[] = "/.confine/";
#define	CF_MARKLEN	(sizeof(cf_staging_mark) - 1)

struct cf_seal_run {
	const struct cf_seal	*r_s;
	FILE			*r_fp;
	int			 r_error;
	char			*r_reason;
	size_t			 r_rlen;
	size_t			 r_count;
	char			 r_synced[PATH_MAX];	/* the last directory synced */
};

static int
cf_seal_fail(struct cf_seal_run *r, int error, const char *what,
    const char *path)
{

	if (r->r_error == 0) {
		r->r_error = error;
		(void)snprintf(r->r_reason, r->r_rlen, "%s%s%s: %s", what,
		    path != NULL ? " " : "", path != NULL ? path : "",
		    strerror(error));
	}
	return (error);
}

static int	cf_seal_split(const char *path, char *dir, size_t dlen,
	    const char **namep);

/*
 * UFS staging (review 1, M5): the upper directory holding a change is
 * synced before SEAL, so a crash after SEAL cannot leave its names
 * behind.  Records come sorted by path, so one directory is synced once
 * for a run of its entries.  Deleted names and redirects are the overlay
 * index's records, made durable by libdq, not upper's (re-check RC3).
 */
/* UFS staging: fsync the directory path itself (its mode, owner, flags). */
static int
cf_seal_sync_dir(struct cf_seal_run *r, const char *path)
{
	int dfd, error;

	if (r->r_s->s_ds != NULL && r->r_s->s_ds[0] != '\0')
		return (0);
	if ((dfd = cf_walk_nofollow(r->r_s->s_upperfd, path + 1)) < 0)
		return (cf_seal_fail(r, errno, "staged directory", path));
	error = fsync(dfd) != 0 ? errno : 0;
	(void)close(dfd);
	return (error != 0 ? cf_seal_fail(r, error, "syncing the directory",
	    path) : 0);
}

static int
cf_seal_sync_parent(struct cf_seal_run *r, const char *path)
{
	char dir[PATH_MAX];
	const char *name;
	int dfd, error;

	if (r->r_s->s_ds != NULL && r->r_s->s_ds[0] != '\0')
		return (0);	/* the ZFS snapshot commits it */
	if ((error = cf_seal_split(path, dir, sizeof(dir), &name)) != 0)
		return (cf_seal_fail(r, error, "staged name", path));
	if (strcmp(dir, r->r_synced) == 0)
		return (0);
	if ((dfd = cf_walk_nofollow(r->r_s->s_upperfd, dir)) < 0) {
		/* A deleted or redirected-away name has no directory left. */
		return (errno == ENOENT ? 0 :
		    cf_seal_fail(r, errno, "staged directory of", path));
	}
	error = fsync(dfd) != 0 ? errno : 0;
	(void)close(dfd);
	if (error != 0)
		return (cf_seal_fail(r, error, "syncing the directory of",
		    path));
	(void)strlcpy(r->r_synced, dir, sizeof(r->r_synced));
	return (0);
}

/* Whether path is at or under one of the ephemeral names (5.8.1). */
static bool
cf_seal_ephemeral(const struct cf_seal *s, const char *path)
{
	int i;

	for (i = 0; i < s->s_nephemeral; i++)
		if (cf_under(path, s->s_ephemeral[i]))
			return (true);
	return (false);
}

/*
 * Split a view path ("/a/b/c") into the directory below the root ("a/b")
 * and the last component ("c").  0, or ENAMETOOLONG/EINVAL.
 */
static int
cf_seal_split(const char *path, char *dir, size_t dlen, const char **namep)
{
	const char *slash;
	size_t n;

	if (path[0] != '/' || path[1] == '\0')
		return (EINVAL);
	slash = strrchr(path, '/');
	/* The directory part without its leading "/" ("" for "/c"). */
	n = slash == path ? 0 : (size_t)(slash - path) - 1;
	if (n + 1 > dlen)
		return (ENAMETOOLONG);
	memcpy(dir, path + 1, n);
	dir[n] = '\0';
	if (n == 0)
		(void)strlcpy(dir, ".", dlen);
	*namep = slash + 1;
	return (0);
}

/* The staged node the overlay reported, with the same size and times. */
static bool
cf_seal_same(const struct stat *a, const struct stat *b)
{

	return (a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
	    a->st_size == b->st_size &&
	    a->st_mtim.tv_sec == b->st_mtim.tv_sec &&
	    a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
	    a->st_ctim.tv_sec == b->st_ctim.tv_sec &&
	    a->st_ctim.tv_nsec == b->st_ctim.tv_nsec);
}

/*
 * Hash the staged regular file path (whose upper stat the overlay gave as
 * ust), and learn whether it starts with the SQLite magic and whether its
 * bytes hold "/.confine/".
 */
static int
cf_seal_hash(struct cf_seal_run *r, const char *path, const struct stat *ust,
    uint8_t h[32], bool *sqlitep, bool *markp)
{
	char dir[PATH_MAX], buf[64 * 1024 + CF_MARKLEN];
	const char *name;
	SHA256_CTX ctx;
	struct stat st;
	size_t keep, off;
	ssize_t n;
	int dfd, fd, error;

	*sqlitep = *markp = false;
	if ((error = cf_seal_split(path, dir, sizeof(dir), &name)) != 0)
		return (cf_seal_fail(r, error, "staged name", path));
	if ((dfd = cf_walk_nofollow(r->r_s->s_upperfd, dir)) < 0)
		return (cf_seal_fail(r, errno, "staged directory of", path));
	fd = openat(dfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK |
	    O_CLOEXEC);
	error = fd < 0 ? errno : 0;
	(void)close(dfd);
	if (fd < 0)
		return (cf_seal_fail(r, error, "staged file", path));
	if (fstat(fd, &st) != 0)
		error = errno;
	else if (!S_ISREG(st.st_mode))
		error = EFTYPE;
	else if (!cf_seal_same(&st, ust))
		error = ESTALE;
	else
		error = 0;
	if (error != 0) {
		(void)close(fd);
		return (cf_seal_fail(r, error, "staged file changed", path));
	}
	SHA256_Init(&ctx);
	keep = 0;
	off = 0;
	for (;;) {
		n = read(fd, buf + keep, sizeof(buf) - keep);
		if (n < 0) {
			error = errno;
			(void)close(fd);
			return (cf_seal_fail(r, error, "staged file read",
			    path));
		}
		if (n == 0)
			break;
		SHA256_Update(&ctx, (unsigned char *)buf + keep, (size_t)n);
		if (off == 0 && keep + (size_t)n >= sizeof(cf_sqlite_magic) &&
		    memcmp(buf, cf_sqlite_magic, sizeof(cf_sqlite_magic)) == 0)
			*sqlitep = true;
		off += (size_t)n;
		if (!*markp && memmem(buf, keep + (size_t)n, cf_staging_mark,
		    CF_MARKLEN) != NULL)
			*markp = true;
		/* Keep the tail, so a mark split across reads is found. */
		if (keep + (size_t)n >= CF_MARKLEN - 1) {
			memmove(buf, buf + keep + (size_t)n - (CF_MARKLEN - 1),
			    CF_MARKLEN - 1);
			keep = CF_MARKLEN - 1;
		} else
			keep += (size_t)n;
	}
	/*
	 * The bytes hashed are the node the record names, unchanged during
	 * the read (review 1, L2).  On UFS staging the data is made durable
	 * before SEAL says it is sealed (M5); on ZFS the snapshot commits it.
	 */
	error = 0;
	if (fstat(fd, &st) != 0)
		error = errno;
	else if (!cf_seal_same(&st, ust))
		error = ESTALE;
	else if ((r->r_s->s_ds == NULL || r->r_s->s_ds[0] == '\0') &&
	    fsync(fd) != 0)
		error = errno;
	(void)close(fd);
	if (error != 0)
		return (cf_seal_fail(r, error, "staged file changed or not "
		    "synced", path));
	SHA256_Final(h, &ctx);
	return (0);
}

/*
 * The owner of the nearest existing lower ancestor of a created name
 * (5.8.2 permissions): root's, or not.  An ancestor reached through a link
 * or a non-directory counts as absent, so the walk goes on up; "/" is
 * root's.
 */
static bool
cf_seal_parent_root_owned(const struct cf_seal *s, const char *path)
{
	char p[PATH_MAX], *slash;
	struct stat st;
	int fd;

	if (strlcpy(p, path, sizeof(p)) >= sizeof(p))
		return (true);
	while ((slash = strrchr(p, '/')) != NULL && slash != p) {
		*slash = '\0';
		if ((fd = cf_walk_nofollow(s->s_lowerfd, p + 1)) < 0)
			continue;
		if (fstat(fd, &st) != 0) {
			(void)close(fd);
			continue;
		}
		(void)close(fd);
		return (st.st_uid == 0);
	}
	return (true);
}

/* A base command of this name (5.8.2 PATH shadowing). */
static bool
cf_seal_shadows_base(const struct cf_seal *s, const char *path)
{
	static const char *const dirs[] = { "bin", "sbin", "usr/bin",
	    "usr/sbin" };
	const char *name;
	struct stat st;
	size_t i;
	int dfd;
	bool found;

	if ((name = strrchr(path, '/')) == NULL || name[1] == '\0')
		return (false);
	name++;
	found = false;
	for (i = 0; !found && i < nitems(dirs); i++) {
		if ((dfd = cf_walk_nofollow(s->s_lowerfd, dirs[i])) < 0)
			continue;
		found = fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW) == 0;
		(void)close(dfd);
	}
	return (found);
}

static const char *
cf_seal_notice_name(uint32_t code)
{

	switch (code) {
	case DQ_OVERLAY_N_LINUX:
		return ("linux");
	case DQ_OVERLAY_N_UNREPRESENTABLE:
		return ("unrepresentable");
	case DQ_OVERLAY_N_HIDDEN:
		return ("hidden");
	case DQ_OVERLAY_N_FLAGGED:
		return ("flagged");
	default:
		return (NULL);
	}
}

static int
cf_seal_change(void *arg, const struct dq_overlay_change *c)
{
	struct cf_seal_run *r = arg;
	const struct cf_seal *s = r->r_s;
	struct cf_review_ctx ctx;
	struct cf_change ch;
	bool sqlite, mark;
	int error;

	memset(&ch, 0, sizeof(ch));
	memset(&ctx, 0, sizeof(ctx));
	ch.ch_path = c->c_path;
	switch (c->c_kind) {
	case DQ_OVERLAY_C_CREATED:
		ch.ch_kind = CF_CH_CREATED;
		break;
	case DQ_OVERLAY_C_MODIFIED:
		ch.ch_kind = CF_CH_MODIFIED;
		break;
	case DQ_OVERLAY_C_DELETED:
		ch.ch_kind = CF_CH_DELETED;
		break;
	case DQ_OVERLAY_C_META:
		ch.ch_kind = CF_CH_META;
		break;
	case DQ_OVERLAY_C_REDIRECT:
		ch.ch_kind = CF_CH_REDIRECT;
		ch.ch_origin = c->c_origin;
		break;
	case DQ_OVERLAY_C_NOTICE:
		ch.ch_kind = CF_CH_NOTICE;
		if ((ch.ch_origin = cf_seal_notice_name(c->c_notice)) == NULL)
			return (cf_seal_fail(r, EFTYPE, "unknown notice for",
			    c->c_path));
		break;
	default:
		return (cf_seal_fail(r, EFTYPE, "unknown change kind for",
		    c->c_path));
	}
	if (ch.ch_kind == CF_CH_REDIRECT && ch.ch_origin == NULL)
		return (cf_seal_fail(r, EFTYPE, "redirect without origin",
		    c->c_path));
	if (c->c_hasbase && ch.ch_kind != CF_CH_NOTICE) {
		ch.ch_hasbase = 1;
		ch.ch_base.b_dev = (uint64_t)c->c_base.b_dev;
		ch.ch_base.b_ino = (uint64_t)c->c_base.b_ino;
		ch.ch_base.b_gen = c->c_base.b_gen;
		ch.ch_base.b_size = (int64_t)c->c_base.b_size;
		ch.ch_base.b_mtime = c->c_base.b_mtime;
		ch.ch_base.b_ctime = c->c_base.b_ctime;
		ch.ch_base.b_mode = c->c_base.b_mode;
		ch.ch_base.b_uid = c->c_base.b_uid;
		ch.ch_base.b_gid = c->c_base.b_gid;
		ch.ch_base.b_flags = c->c_base.b_flags;
	}
	if (c->c_hasupper && ch.ch_kind != CF_CH_NOTICE &&
	    ch.ch_kind != CF_CH_DELETED) {
		ch.ch_hasstaged = 1;
		ch.ch_staged.s_dev = (uint64_t)c->c_upper_st.st_dev;
		ch.ch_staged.s_ino = (uint64_t)c->c_upper_st.st_ino;
		ch.ch_staged.s_size = (int64_t)c->c_upper_st.st_size;
		ch.ch_staged.s_mtime = c->c_upper_st.st_mtim;
		ch.ch_staged.s_ctime = c->c_upper_st.st_ctim;
		ch.ch_hasattr = 1;
		ch.ch_mode = c->c_upper_st.st_mode;
		ch.ch_uid = c->c_upper_st.st_uid;
		ch.ch_gid = c->c_upper_st.st_gid;
		ch.ch_flags = (uint32_t)c->c_upper_st.st_flags;
	}
	if ((ch.ch_kind == CF_CH_CREATED || ch.ch_kind == CF_CH_MODIFIED) &&
	    ch.ch_hasstaged && S_ISREG(ch.ch_mode)) {
		if ((error = cf_seal_hash(r, c->c_path, &c->c_upper_st,
		    ch.ch_sha256, &sqlite, &mark)) != 0)
			return (error);
		ch.ch_hashed = 1;
		if (sqlite)
			ch.ch_kind = CF_CH_SQLITE;
		ctx.rc_mentions_staging = mark;
	}
	ctx.rc_home = s->s_home;
	ctx.rc_ephemeral = cf_seal_ephemeral(s, c->c_path);
	if (ch.ch_kind == CF_CH_CREATED ||
	    (ch.ch_kind == CF_CH_SQLITE && !ch.ch_hasbase)) {
		ctx.rc_parent_root_owned = cf_seal_parent_root_owned(s,
		    c->c_path);
		if (ch.ch_hasattr && S_ISREG(ch.ch_mode) &&
		    (cf_under(c->c_path, "/usr/local/bin") ||
		    cf_under(c->c_path, "/usr/local/sbin")))
			ctx.rc_shadows_base = cf_seal_shadows_base(s,
			    c->c_path);
	}
	if (ch.ch_kind != CF_CH_NOTICE && ch.ch_kind != CF_CH_DELETED &&
	    (error = cf_seal_sync_parent(r, c->c_path)) != 0)
		return (error);
	/* A created or changed directory's own inode, too (RC3). */
	if ((ch.ch_kind == CF_CH_CREATED || ch.ch_kind == CF_CH_META) &&
	    ch.ch_hasattr && S_ISDIR(ch.ch_mode) &&
	    (error = cf_seal_sync_dir(r, c->c_path)) != 0)
		return (error);
	ch.ch_classes = cf_review_classify(s->s_rules, &ch, &ctx);
	if ((error = cf_change_write(r->r_fp, &ch)) != 0)
		return (cf_seal_fail(r, error, "meta/changes record for",
		    c->c_path));
	r->r_count++;
	return (0);
}

/* SHA-256 of an open file from its start, as 64 hex digits. */
static int
cf_seal_file_hash(int fd, char hex[65])
{
	unsigned char buf[64 * 1024], h[32];
	SHA256_CTX ctx;
	ssize_t n;
	size_t i;

	if (lseek(fd, 0, SEEK_SET) != 0)
		return (errno);
	SHA256_Init(&ctx);
	while ((n = read(fd, buf, sizeof(buf))) > 0)
		SHA256_Update(&ctx, buf, (size_t)n);
	if (n < 0)
		return (errno);
	SHA256_Final(h, &ctx);
	for (i = 0; i < sizeof(h); i++)
		(void)snprintf(hex + 2 * i, 3, "%02x", h[i]);
	return (0);
}

/* Write name.tmp with text, fsync it, rename it to name, fsync meta. */
static int
cf_seal_put(int metafd, const char *tmp, const char *name, const char *text)
{
	size_t len, off;
	ssize_t n;
	int fd, error;

	fd = openat(metafd, tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW |
	    O_CLOEXEC, 0600);
	if (fd < 0)
		return (errno);
	len = strlen(text);
	for (off = 0; off < len; off += (size_t)n)
		if ((n = write(fd, text + off, len - off)) < 0) {
			error = errno;
			(void)close(fd);
			return (error);
		}
	if (fsync(fd) != 0) {
		error = errno;
		(void)close(fd);
		return (error);
	}
	if (close(fd) != 0)
		return (errno);
	if (renameat(metafd, tmp, metafd, name) != 0 || fsync(metafd) != 0)
		return (errno);
	return (0);
}

int
cf_seal(const struct cf_seal *s, char *reason, size_t rlen)
{
	struct cf_seal_run r;
	char hex[65], line[128];
	int fd, error;

	if (cf_test_kernel())
		cf_test_pause_at(CF_TEST_PAUSE_TEARDOWN, "seal");
	memset(&r, 0, sizeof(r));
	r.r_s = s;
	r.r_reason = reason;
	r.r_rlen = rlen;
	reason[0] = '\0';
	/* A stale SEAL (none should exist) must not outlive a new attempt. */
	if (unlinkat(s->s_metafd, CF_SEAL_FILE, 0) != 0 && errno != ENOENT)
		return (cf_seal_fail(&r, errno, "old meta/SEAL", NULL));
	fd = openat(s->s_metafd, CF_SEAL_CHANGES_TMP, O_RDWR | O_CREAT |
	    O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (fd < 0)
		return (cf_seal_fail(&r, errno, "meta/changes.tmp", NULL));
	if ((r.r_fp = fdopen(fd, "w+")) == NULL) {
		error = errno;
		(void)close(fd);
		return (cf_seal_fail(&r, error, "meta/changes.tmp", NULL));
	}
	if ((error = cf_changes_write_header(r.r_fp)) != 0)
		(void)cf_seal_fail(&r, error, "meta/changes header", NULL);
	if (r.r_error == 0) {
		error = dq_overlay_changes(s->s_o, cf_seal_change, &r);
		if (error != 0)
			(void)cf_seal_fail(&r, error, "the change set", NULL);
	}
	if (r.r_error == 0 && (fflush(r.r_fp) != 0 ||
	    fsync(fileno(r.r_fp)) != 0))
		(void)cf_seal_fail(&r, errno, "meta/changes.tmp", NULL);
	if (r.r_error == 0 && (error = cf_seal_file_hash(fileno(r.r_fp),
	    hex)) != 0)
		(void)cf_seal_fail(&r, error, "meta/changes hash", NULL);
	if (fclose(r.r_fp) != 0 && r.r_error == 0)
		(void)cf_seal_fail(&r, errno, "meta/changes.tmp", NULL);
	if (r.r_error != 0) {
		(void)unlinkat(s->s_metafd, CF_SEAL_CHANGES_TMP, 0);
		return (r.r_error);
	}
	if (renameat(s->s_metafd, CF_SEAL_CHANGES_TMP, s->s_metafd,
	    CF_SEAL_CHANGES) != 0 || fsync(s->s_metafd) != 0)
		return (cf_seal_fail(&r, errno, "meta/changes", NULL));
	/* Step 8 on ZFS staging: the frozen upper, before SEAL. */
	if (s->s_ds != NULL && s->s_ds[0] != '\0' &&
	    (error = cf_zfs_snapshot(s->s_ds, CF_SEAL_SNAPSHOT)) != 0)
		return (cf_seal_fail(&r, error, "zfs snapshot", s->s_ds));
	(void)snprintf(line, sizeof(line), "sealed %s %s\n", s->s_sid, hex);
	if ((error = cf_seal_put(s->s_metafd, CF_SEAL_FILE_TMP, CF_SEAL_FILE,
	    line)) != 0)
		return (cf_seal_fail(&r, error, "meta/SEAL", NULL));
	syslog(LOG_INFO, "session %s sealed: %zu changes", s->s_sid,
	    r.r_count);
	return (0);
}

/*
 * Whether a session is sealed (review, ReviewOpen, accept): meta/SEAL
 * reads "sealed <sid> <hex>" and hex is the SHA-256 of changesfd, the open
 * meta/changes.  0 with *sealedp set either way, or the errno of a read.
 */
int
cf_seal_check(int metafd, const char *sid, int changesfd, bool *sealedp)
{
	char buf[CONFINE_SID_LEN + 64 + 16], want[CONFINE_SID_LEN + 64 + 16];
	char hex[65];
	ssize_t n;
	int fd, error;

	*sealedp = false;
	fd = openat(metafd, CF_SEAL_FILE, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return (errno == ENOENT ? 0 : errno);
	n = read(fd, buf, sizeof(buf) - 1);
	error = n < 0 ? errno : 0;
	(void)close(fd);
	if (n < 0)
		return (error);
	buf[n] = '\0';
	if ((error = cf_seal_file_hash(changesfd, hex)) != 0)
		return (error);
	(void)snprintf(want, sizeof(want), "sealed %s %s\n", sid, hex);
	*sealedp = strcmp(buf, want) == 0;
	return (lseek(changesfd, 0, SEEK_SET) == 0 ? 0 : errno);
}
