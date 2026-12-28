/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * meta/changes, the change set of a sealed confine session
 * (confine-and-learning-mode.md 5.8.1, CF2c handoff C1; the format is in
 * confine_changes.h).
 */

#include <sys/types.h>
#include <sys/param.h>
#include <sys/stat.h>

#include <errno.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vis.h>

#include "confine_changes.h"

#define	CF_VIS_FLAGS	(VIS_CSTYLE | VIS_OCTAL | VIS_WHITE | VIS_GLOB)

static const struct {
	uint32_t	 k;
	const char	*name;
} cf_kinds[] = {
	{ CF_CH_CREATED,	"created" },
	{ CF_CH_MODIFIED,	"modified" },
	{ CF_CH_DELETED,	"deleted" },
	{ CF_CH_META,		"meta" },
	{ CF_CH_REDIRECT,	"redirect" },
	{ CF_CH_NOTICE,		"notice" },
	{ CF_CH_SQLITE,		"sqlite" },
};

static const struct {
	uint32_t	 bit;
	const char	*name;
} cf_classes[] = {
	{ CF_AC_SETID,		"setid" },
	{ CF_AC_USERS_GROUPS,	"users_groups" },
	{ CF_AC_PERSISTENCE,	"persistence" },
	{ CF_AC_TRUST,		"trust" },
	{ CF_AC_REFUSALS,	"refusals" },
	{ CF_AC_LEFTOVERS,	"leftovers" },
	{ CF_AC_UNREPRESENTABLE, "unrepresentable" },
	{ CF_AC_LOST,		"lost" },
	{ CF_AC_PERMISSIONS,	"permissions" },
	{ CF_AC_PATH_SHADOWING,	"path_shadowing" },
	{ CF_AC_SYSTEM_CONFIG,	"system_config" },
	{ CF_AC_USER_CONFIG,	"user_config" },
	{ CF_AC_STAGING_PATHS,	"staging_paths" },
	{ CF_AC_READS,		"reads" },
	{ CF_AC_EPHEMERAL,	"ephemeral" },
};

const char *
cf_change_kind_name(uint32_t kind)
{
	size_t i;

	for (i = 0; i < nitems(cf_kinds); i++)
		if (cf_kinds[i].k == kind)
			return (cf_kinds[i].name);
	return (NULL);
}

static int
cf_kind_lookup(const char *name, uint32_t *kp)
{
	size_t i;

	for (i = 0; i < nitems(cf_kinds); i++)
		if (strcmp(cf_kinds[i].name, name) == 0) {
			*kp = cf_kinds[i].k;
			return (0);
		}
	return (EFTYPE);
}

const char *
cf_class_name(uint32_t bit)
{
	size_t i;

	for (i = 0; i < nitems(cf_classes); i++)
		if (cf_classes[i].bit == bit)
			return (cf_classes[i].name);
	return (NULL);
}

int
cf_class_lookup(const char *name, uint32_t *bitp)
{
	size_t i;

	for (i = 0; i < nitems(cf_classes); i++)
		if (strcmp(cf_classes[i].name, name) == 0) {
			*bitp = cf_classes[i].bit;
			return (0);
		}
	return (EFTYPE);
}

/*
 * One field: strsnvis(3)-encoded; NULL or "" as "-"; the bytes "-" as
 * "\055", so the absent marker never decodes to a name.
 */
static int
cf_put_field(FILE *fp, const char *s, int last)
{
	char *buf;
	size_t len, blen;
	int r;

	if (s == NULL || s[0] == '\0')
		r = fputs("-", fp);
	else if (strcmp(s, "-") == 0)
		r = fputs("\\055", fp);
	else {
		len = strlen(s);
		if (len > (SIZE_MAX - 1) / 4)
			return (ENAMETOOLONG);
		blen = 4 * len + 1;
		if ((buf = malloc(blen)) == NULL)
			return (errno);
		if (strsnvis(buf, blen, s, CF_VIS_FLAGS, "") < 0) {
			free(buf);
			return (EINVAL);
		}
		r = fputs(buf, fp);
		free(buf);
	}
	if (r == EOF || fputc(last ? '\n' : ' ', fp) == EOF)
		return (errno != 0 ? errno : EIO);
	return (0);
}

int
cf_changes_write_header(FILE *fp)
{

	if (fprintf(fp, "%s %d\n", CF_CHANGES_MAGIC, CF_CHANGES_VERSION) < 0)
		return (errno != 0 ? errno : EIO);
	return (0);
}

int
cf_change_write(FILE *fp, const struct cf_change *ch)
{
	char base[256], staged[160], hash[65], mode[16], uid[16], gid[16];
	char flags[16], classes[512];
	const char *kind, *cn;
	uint32_t bit;
	size_t i, o;
	int error;

	if ((kind = cf_change_kind_name(ch->ch_kind)) == NULL)
		return (EINVAL);
	if ((ch->ch_classes & ~CF_AC_ALL) != 0)
		return (EINVAL);
	base[0] = staged[0] = hash[0] = mode[0] = uid[0] = gid[0] =
	    flags[0] = classes[0] = '\0';
	if (ch->ch_hasbase)
		(void)snprintf(base, sizeof(base), "%ju:%ju:%ju:%jd:%jd.%09ld:"
		    "%jd.%09ld:%o:%u:%u:%x", (uintmax_t)ch->ch_base.b_dev,
		    (uintmax_t)ch->ch_base.b_ino, (uintmax_t)ch->ch_base.b_gen,
		    (intmax_t)ch->ch_base.b_size,
		    (intmax_t)ch->ch_base.b_mtime.tv_sec,
		    ch->ch_base.b_mtime.tv_nsec,
		    (intmax_t)ch->ch_base.b_ctime.tv_sec,
		    ch->ch_base.b_ctime.tv_nsec, (unsigned)ch->ch_base.b_mode,
		    (unsigned)ch->ch_base.b_uid, (unsigned)ch->ch_base.b_gid,
		    (unsigned)ch->ch_base.b_flags);
	if (ch->ch_hasstaged)
		(void)snprintf(staged, sizeof(staged), "%ju:%ju:%jd:%jd.%09ld:"
		    "%jd.%09ld", (uintmax_t)ch->ch_staged.s_dev,
		    (uintmax_t)ch->ch_staged.s_ino,
		    (intmax_t)ch->ch_staged.s_size,
		    (intmax_t)ch->ch_staged.s_mtime.tv_sec,
		    ch->ch_staged.s_mtime.tv_nsec,
		    (intmax_t)ch->ch_staged.s_ctime.tv_sec,
		    ch->ch_staged.s_ctime.tv_nsec);
	if (ch->ch_hashed)
		for (i = 0; i < sizeof(ch->ch_sha256); i++)
			(void)snprintf(hash + 2 * i, 3, "%02x",
			    ch->ch_sha256[i]);
	if (ch->ch_hasattr) {
		(void)snprintf(mode, sizeof(mode), "%o",
		    (unsigned)ch->ch_mode);
		(void)snprintf(uid, sizeof(uid), "%u", (unsigned)ch->ch_uid);
		(void)snprintf(gid, sizeof(gid), "%u", (unsigned)ch->ch_gid);
		(void)snprintf(flags, sizeof(flags), "%x",
		    (unsigned)ch->ch_flags);
	}
	o = 0;
	for (bit = 1; bit != 0 && bit <= CF_AC_ALL; bit <<= 1) {
		if ((ch->ch_classes & bit) == 0)
			continue;
		cn = cf_class_name(bit);
		o += snprintf(classes + o, sizeof(classes) - o, "%s%s",
		    o == 0 ? "" : ",", cn);
		if (o >= sizeof(classes))
			return (ENAMETOOLONG);
	}
	if ((error = cf_put_field(fp, kind, 0)) != 0 ||
	    (error = cf_put_field(fp, ch->ch_path, 0)) != 0 ||
	    (error = cf_put_field(fp, ch->ch_origin, 0)) != 0 ||
	    (error = cf_put_field(fp, base, 0)) != 0 ||
	    (error = cf_put_field(fp, staged, 0)) != 0 ||
	    (error = cf_put_field(fp, hash, 0)) != 0 ||
	    (error = cf_put_field(fp, mode, 0)) != 0 ||
	    (error = cf_put_field(fp, uid, 0)) != 0 ||
	    (error = cf_put_field(fp, gid, 0)) != 0 ||
	    (error = cf_put_field(fp, flags, 0)) != 0 ||
	    (error = cf_put_field(fp, classes, 1)) != 0)
		return (error);
	return (0);
}

/*
 * Whether raw is exactly how the writer encodes the decoded bytes d
 * (review 1, L1): one encoding per value, so nothing the writer never
 * produces is accepted (raw control bytes, other escapes).
 */
static bool
cf_canonical(const char *d, const char *raw)
{
	char *buf;
	size_t len;
	bool ok;

	if (strcmp(d, "-") == 0)
		return (strcmp(raw, "\\055") == 0);
	len = strlen(d);
	if (len > (SIZE_MAX - 1) / 4 || (buf = malloc(4 * len + 1)) == NULL)
		return (false);
	ok = strsnvis(buf, 4 * len + 1, d, CF_VIS_FLAGS, "") >= 0 &&
	    strcmp(buf, raw) == 0;
	free(buf);
	return (ok);
}

/*
 * Decode one field in place: "-" is absent (*outp NULL); anything else must
 * decode completely to bytes without a NUL.
 */
static int
cf_get_field(char *f, char **outp)
{
	char *d;
	int n;

	if (strcmp(f, "-") == 0) {
		*outp = NULL;
		return (0);
	}
	if ((d = malloc(strlen(f) + 1)) == NULL)
		return (errno);
	n = strunvis(d, f);
	if (n < 0 || (size_t)n != strlen(d) || n == 0 || !cf_canonical(d, f)) {
		free(d);
		return (EFTYPE);
	}
	*outp = d;
	return (0);
}

/* An unsigned decimal, octal or hexadecimal number up to the next sep. */
static int
cf_num(const char **sp, int base, char sep, uintmax_t max, uintmax_t *vp)
{
	const char *s;
	char *end;
	uintmax_t v;

	s = *sp;
	/* No sign, space or 0x prefix: only what the writer prints. */
	if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X'))
		return (EFTYPE);
	/* No leading zeros: the writer prints "644", never "0644" (RC5). */
	if (s[0] == '0' && s[1] != sep && s[1] != '\0')
		return (EFTYPE);
	if (*s < '0' || *s > (base == 8 ? '7' : '9')) {
		if (base != 16 || !((*s >= 'a' && *s <= 'f')))
			return (EFTYPE);
	}
	errno = 0;
	v = strtoumax(s, &end, base);
	if (errno != 0 || end == s || v > max || *end != sep)
		return (EFTYPE);
	*vp = v;
	*sp = sep == '\0' ? end : end + 1;
	return (0);
}

static int
cf_ts(const char **sp, char sep, struct timespec *ts)
{
	uintmax_t sec, nsec;
	int error;

	/* Nanoseconds as the writer prints them: nine digits (RC5). */
	if ((error = cf_num(sp, 10, '.', INT64_MAX, &sec)) != 0)
		return (error);
	if (strspn(*sp, "0123456789") != 9 || (*sp)[9] != sep)
		return (EFTYPE);
	for (nsec = 0; **sp != sep; (*sp)++)
		nsec = nsec * 10 + (uintmax_t)(**sp - '0');
	if (sep != '\0')
		(*sp)++;
	ts->tv_sec = (time_t)sec;
	ts->tv_nsec = (long)nsec;
	return (0);
}

static int
cf_parse_base(const char *s, struct cf_base *b)
{
	uintmax_t v[7];
	int error;

	if ((error = cf_num(&s, 10, ':', UINT64_MAX, &v[0])) != 0 ||
	    (error = cf_num(&s, 10, ':', UINT64_MAX, &v[1])) != 0 ||
	    (error = cf_num(&s, 10, ':', UINT64_MAX, &v[2])) != 0 ||
	    (error = cf_num(&s, 10, ':', INT64_MAX, &v[3])) != 0 ||
	    (error = cf_ts(&s, ':', &b->b_mtime)) != 0 ||
	    (error = cf_ts(&s, ':', &b->b_ctime)) != 0 ||
	    (error = cf_num(&s, 8, ':', 0177777, &v[4])) != 0 ||
	    (error = cf_num(&s, 10, ':', UINT32_MAX, &v[5])) != 0 ||
	    (error = cf_num(&s, 10, ':', UINT32_MAX, &v[6])) != 0)
		return (error);
	b->b_dev = v[0];
	b->b_ino = v[1];
	b->b_gen = v[2];
	b->b_size = (int64_t)v[3];
	b->b_mode = (mode_t)v[4];
	b->b_uid = (uid_t)v[5];
	b->b_gid = (gid_t)v[6];
	if ((error = cf_num(&s, 16, '\0', UINT32_MAX, &v[0])) != 0)
		return (error);
	b->b_flags = (uint32_t)v[0];
	return (0);
}

static int
cf_parse_staged(const char *s, struct cf_staged *st)
{
	uintmax_t v[3];
	int error;

	if ((error = cf_num(&s, 10, ':', UINT64_MAX, &v[0])) != 0 ||
	    (error = cf_num(&s, 10, ':', UINT64_MAX, &v[1])) != 0 ||
	    (error = cf_num(&s, 10, ':', INT64_MAX, &v[2])) != 0 ||
	    (error = cf_ts(&s, ':', &st->s_mtime)) != 0 ||
	    (error = cf_ts(&s, '\0', &st->s_ctime)) != 0)
		return (error);
	st->s_dev = v[0];
	st->s_ino = v[1];
	st->s_size = (int64_t)v[2];
	return (0);
}

static int
cf_parse_hash(const char *s, uint8_t h[32])
{
	unsigned int b;
	size_t i;

	if (strlen(s) != 64)
		return (EFTYPE);
	for (i = 0; i < 32; i++) {
		if (strspn(s + 2 * i, "0123456789abcdef") < 2 ||
		    sscanf(s + 2 * i, "%2x", &b) != 1)
			return (EFTYPE);
		h[i] = (uint8_t)b;
	}
	return (0);
}

static int
cf_parse_classes(char *s, uint32_t *cp)
{
	char *n;
	uint32_t bit;

	*cp = 0;
	while ((n = strsep(&s, ",")) != NULL) {
		if (cf_class_lookup(n, &bit) != 0)
			return (EFTYPE);
		*cp |= bit;
	}
	return (0);
}

/* An absolute path with no empty, "." or ".." component. */
static bool
cf_path_ok(const char *p)
{
	const char *c, *e;
	size_t n;

	if (p == NULL || p[0] != '/')
		return (false);
	if (p[1] == '\0')
		return (true);
	for (c = p + 1;; c = e + 1) {
		e = strchrnul(c, '/');
		n = (size_t)(e - c);
		if (n == 0 || (n == 1 && c[0] == '.') ||
		    (n == 2 && c[0] == '.' && c[1] == '.'))
			return (false);
		if (*e == '\0')
			return (true);
	}
}

static bool
cf_notice_ok(const char *n)
{

	return (strcmp(n, "linux") == 0 || strcmp(n, "unrepresentable") == 0 ||
	    strcmp(n, "hidden") == 0 || strcmp(n, "flagged") == 0);
}

static int
cf_parse_record(char *line, struct cf_change *ch, char *f[CF_CHANGES_NFIELDS])
{
	char *raw[CF_CHANGES_NFIELDS], *p;
	uintmax_t v;
	const char *s;
	int i, error;

	p = line;
	for (i = 0; i < CF_CHANGES_NFIELDS; i++) {
		raw[i] = strsep(&p, " ");
		if (raw[i] == NULL || raw[i][0] == '\0')
			return (EFTYPE);
	}
	if (p != NULL)
		return (EFTYPE);
	for (i = 0; i < CF_CHANGES_NFIELDS; i++)
		if ((error = cf_get_field(raw[i], &f[i])) != 0)
			return (error);
	memset(ch, 0, sizeof(*ch));
	if (f[0] == NULL || f[1] == NULL ||
	    cf_kind_lookup(f[0], &ch->ch_kind) != 0)
		return (EFTYPE);
	ch->ch_path = f[1];
	ch->ch_origin = f[2];
	if (!cf_path_ok(ch->ch_path) || (ch->ch_kind == CF_CH_REDIRECT &&
	    !cf_path_ok(ch->ch_origin)) || (ch->ch_kind == CF_CH_NOTICE &&
	    f[2] != NULL && !cf_notice_ok(f[2])))
		return (EFTYPE);
	if ((ch->ch_kind == CF_CH_REDIRECT || ch->ch_kind == CF_CH_NOTICE) !=
	    (f[2] != NULL))
		return (EFTYPE);
	if (f[3] != NULL) {
		if ((error = cf_parse_base(f[3], &ch->ch_base)) != 0)
			return (error);
		ch->ch_hasbase = 1;
	}
	if (f[4] != NULL) {
		if ((error = cf_parse_staged(f[4], &ch->ch_staged)) != 0)
			return (error);
		ch->ch_hasstaged = 1;
	}
	if (f[5] != NULL) {
		if ((error = cf_parse_hash(f[5], ch->ch_sha256)) != 0)
			return (error);
		ch->ch_hashed = 1;
	}
	/* mode, uid, gid and flags: all four or none. */
	if ((f[6] == NULL) != (f[7] == NULL) || (f[6] == NULL) !=
	    (f[8] == NULL) || (f[6] == NULL) != (f[9] == NULL))
		return (EFTYPE);
	if (f[6] != NULL) {
		s = f[6];
		if ((error = cf_num(&s, 8, '\0', 0177777, &v)) != 0)
			return (error);
		ch->ch_mode = (mode_t)v;
		s = f[7];
		if ((error = cf_num(&s, 10, '\0', UINT32_MAX, &v)) != 0)
			return (error);
		ch->ch_uid = (uid_t)v;
		s = f[8];
		if ((error = cf_num(&s, 10, '\0', UINT32_MAX, &v)) != 0)
			return (error);
		ch->ch_gid = (gid_t)v;
		s = f[9];
		if ((error = cf_num(&s, 16, '\0', UINT32_MAX, &v)) != 0)
			return (error);
		ch->ch_flags = (uint32_t)v;
		ch->ch_hasattr = 1;
	}
	if (f[10] != NULL &&
	    (error = cf_parse_classes(f[10], &ch->ch_classes)) != 0)
		return (error);
	/* Field mixes the writer never makes. */
	if ((ch->ch_kind == CF_CH_DELETED || ch->ch_kind == CF_CH_NOTICE) &&
	    (ch->ch_hasstaged || ch->ch_hashed || ch->ch_hasattr))
		return (EFTYPE);
	if (ch->ch_kind == CF_CH_NOTICE && ch->ch_hasbase)
		return (EFTYPE);
	/* What the writer always gives a kind (RC5). */
	switch (ch->ch_kind) {
	case CF_CH_MODIFIED:
	case CF_CH_META:
		if (!ch->ch_hasbase)
			return (EFTYPE);
		/* FALLTHROUGH */
	case CF_CH_CREATED:
	case CF_CH_SQLITE:
		if (!ch->ch_hasstaged || !ch->ch_hasattr)
			return (EFTYPE);
		if ((ch->ch_kind == CF_CH_SQLITE ||
		    (ch->ch_kind != CF_CH_META && S_ISREG(ch->ch_mode))) &&
		    !ch->ch_hashed)
			return (EFTYPE);
		break;
	default:
		break;
	}
	return (0);
}

int
cf_changes_read(FILE *fp, int (*cb)(void *, const struct cf_change *),
    void *arg)
{
	struct cf_change ch;
	char *line, *f[CF_CHANGES_NFIELDS], hdr[64];
	size_t cap;
	ssize_t n;
	int i, error;

	line = NULL;
	cap = 0;
	(void)snprintf(hdr, sizeof(hdr), "%s %d", CF_CHANGES_MAGIC,
	    CF_CHANGES_VERSION);
	errno = 0;
	if ((n = getline(&line, &cap, fp)) < 0) {
		error = ferror(fp) ? errno : EFTYPE;
		free(line);
		return (error);
	}
	if (n < 1 || line[n - 1] != '\n' || strlen(line) != (size_t)n ||
	    (line[n - 1] = '\0', strcmp(line, hdr) != 0)) {
		free(line);
		return (EFTYPE);
	}
	error = 0;
	while (error == 0 && (n = getline(&line, &cap, fp)) >= 0) {
		/* A record ends with a newline; a torn last line is EFTYPE. */
		if (n < 1 || line[n - 1] != '\n' || strlen(line) !=
		    (size_t)n) {
			error = EFTYPE;
			break;
		}
		line[n - 1] = '\0';
		memset(f, 0, sizeof(f));
		error = cf_parse_record(line, &ch, f);
		if (error == 0)
			error = cb(arg, &ch);
		for (i = 0; i < CF_CHANGES_NFIELDS; i++)
			free(f[i]);
	}
	if (error == 0 && ferror(fp))
		error = errno != 0 ? errno : EIO;
	free(line);
	return (error);
}
