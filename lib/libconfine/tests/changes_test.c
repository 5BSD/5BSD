/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * meta/changes and the attention classes (confine-and-learning-mode.md
 * 5.8, CF2c handoff C1 and C3): the format round-trips, hostile names never
 * reach the file as raw bytes, malformed files are refused, and each class
 * comes from its own cause.  No privilege, no session.
 */

#include <sys/param.h>
#include <sys/stat.h>

#include <errno.h>
#include <paths.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <atf-c.h>

#include "confine_changes.h"

#define	MAXREC	16

struct got {
	int		 n;
	struct cf_change ch[MAXREC];
	char		*path[MAXREC];
	char		*origin[MAXREC];
};

static int
collect(void *arg, const struct cf_change *ch)
{
	struct got *g;

	g = arg;
	ATF_REQUIRE(g->n < MAXREC);
	g->ch[g->n] = *ch;
	g->path[g->n] = strdup(ch->ch_path);
	g->origin[g->n] = ch->ch_origin != NULL ? strdup(ch->ch_origin) :
	    NULL;
	g->ch[g->n].ch_path = g->path[g->n];
	g->ch[g->n].ch_origin = g->origin[g->n];
	g->n++;
	return (0);
}

/* Write recs to a memory buffer; return it (NUL-terminated) and its size. */
static char *
write_all(const struct cf_change *recs, int n, size_t *lenp)
{
	char *buf;
	FILE *fp;
	int i;

	buf = NULL;
	ATF_REQUIRE((fp = open_memstream(&buf, lenp)) != NULL);
	ATF_REQUIRE_EQ(0, cf_changes_write_header(fp));
	for (i = 0; i < n; i++)
		ATF_REQUIRE_EQ_MSG(0, cf_change_write(fp, &recs[i]),
		    "record %d", i);
	ATF_REQUIRE_EQ(0, fclose(fp));
	return (buf);
}

static int
read_buf(const char *buf, size_t len, struct got *g)
{
	FILE *fp;
	int error;

	memset(g, 0, sizeof(*g));
	/* fmemopen(3) refuses a zero size (EINVAL): an empty file instead. */
	if (len == 0)
		ATF_REQUIRE((fp = fopen(_PATH_DEVNULL, "r")) != NULL);
	else
		ATF_REQUIRE((fp = fmemopen(__DECONST(char *, buf), len,
		    "r")) != NULL);
	error = cf_changes_read(fp, collect, g);
	(void)fclose(fp);
	return (error);
}

static void
fill_base(struct cf_change *ch)
{

	ch->ch_hasbase = 1;
	ch->ch_base.b_dev = 0x5a0000001ULL;
	ch->ch_base.b_ino = 123456789012ULL;
	ch->ch_base.b_gen = 7;
	ch->ch_base.b_size = 4096;
	ch->ch_base.b_mtime.tv_sec = 1766400000;
	ch->ch_base.b_mtime.tv_nsec = 5;
	ch->ch_base.b_ctime.tv_sec = 1766400001;
	ch->ch_base.b_ctime.tv_nsec = 999999999;
	ch->ch_base.b_mode = S_IFREG | 0644;
	ch->ch_base.b_uid = 0;
	ch->ch_base.b_gid = 5;
	ch->ch_base.b_flags = 0x20;
}

static void
fill_staged(struct cf_change *ch, mode_t mode)
{
	size_t i;

	ch->ch_hasstaged = 1;
	ch->ch_staged.s_dev = 99;
	ch->ch_staged.s_ino = 42;
	ch->ch_staged.s_size = 3;
	ch->ch_staged.s_mtime.tv_sec = 1766400100;
	ch->ch_staged.s_ctime.tv_sec = 1766400101;
	ch->ch_staged.s_ctime.tv_nsec = 1;
	ch->ch_hashed = 1;
	for (i = 0; i < sizeof(ch->ch_sha256); i++)
		ch->ch_sha256[i] = (uint8_t)(i * 7 + 1);
	ch->ch_hasattr = 1;
	ch->ch_mode = mode;
	ch->ch_uid = 1001;
	ch->ch_gid = 1001;
	ch->ch_flags = 0;
}

ATF_TC_WITHOUT_HEAD(round_trip);
ATF_TC_BODY(round_trip, tc)
{
	struct cf_change r[7];
	struct got g;
	char *buf;
	size_t len;
	int i;

	memset(r, 0, sizeof(r));
	r[0].ch_kind = CF_CH_CREATED;
	r[0].ch_path = "/home/u/f";
	fill_staged(&r[0], S_IFREG | 0644);
	r[0].ch_classes = CF_AC_USER_CONFIG | CF_AC_STAGING_PATHS;
	r[1].ch_kind = CF_CH_MODIFIED;
	r[1].ch_path = "/etc/rc.conf";
	fill_base(&r[1]);
	fill_staged(&r[1], S_IFREG | 0644);
	r[1].ch_classes = CF_AC_PERSISTENCE;
	r[2].ch_kind = CF_CH_DELETED;
	r[2].ch_path = "/usr/local/x";
	fill_base(&r[2]);
	r[3].ch_kind = CF_CH_META;
	r[3].ch_path = "/usr/local/etc";
	fill_base(&r[3]);
	fill_staged(&r[3], S_IFDIR | 0775);
	r[3].ch_hashed = 0;
	r[4].ch_kind = CF_CH_REDIRECT;
	r[4].ch_path = "/home/u/b";
	r[4].ch_origin = "/home/u/a";
	r[5].ch_kind = CF_CH_NOTICE;
	r[5].ch_path = "/home/u/.ssh/id_ed25519";
	r[5].ch_origin = "hidden";
	r[5].ch_classes = CF_AC_REFUSALS;
	r[6].ch_kind = CF_CH_SQLITE;
	r[6].ch_path = "/var/db/pkg/local.sqlite";
	fill_base(&r[6]);
	fill_staged(&r[6], S_IFREG | 0644);
	r[6].ch_classes = CF_AC_ALL;

	buf = write_all(r, (int)nitems(r), &len);
	ATF_REQUIRE_EQ(0, read_buf(buf, len, &g));
	ATF_REQUIRE_EQ((int)nitems(r), g.n);
	for (i = 0; i < g.n; i++) {
		ATF_CHECK_EQ_MSG(r[i].ch_kind, g.ch[i].ch_kind, "kind %d", i);
		ATF_CHECK_STREQ(r[i].ch_path, g.ch[i].ch_path);
		if (r[i].ch_origin == NULL)
			ATF_CHECK(g.ch[i].ch_origin == NULL);
		else
			ATF_CHECK_STREQ(r[i].ch_origin, g.ch[i].ch_origin);
		ATF_CHECK_EQ(r[i].ch_hasbase, g.ch[i].ch_hasbase);
		ATF_CHECK(memcmp(&r[i].ch_base, &g.ch[i].ch_base,
		    sizeof(r[i].ch_base)) == 0);
		ATF_CHECK_EQ(r[i].ch_hasstaged, g.ch[i].ch_hasstaged);
		ATF_CHECK(memcmp(&r[i].ch_staged, &g.ch[i].ch_staged,
		    sizeof(r[i].ch_staged)) == 0);
		ATF_CHECK_EQ(r[i].ch_hashed, g.ch[i].ch_hashed);
		/* An unhashed record writes "-": no digest to compare. */
		if (r[i].ch_hashed)
			ATF_CHECK_MSG(memcmp(r[i].ch_sha256, g.ch[i].ch_sha256,
			    sizeof(r[i].ch_sha256)) == 0, "sha256 %d", i);
		ATF_CHECK_EQ(r[i].ch_hasattr, g.ch[i].ch_hasattr);
		ATF_CHECK_EQ(r[i].ch_mode, g.ch[i].ch_mode);
		ATF_CHECK_EQ(r[i].ch_uid, g.ch[i].ch_uid);
		ATF_CHECK_EQ(r[i].ch_gid, g.ch[i].ch_gid);
		ATF_CHECK_EQ(r[i].ch_flags, g.ch[i].ch_flags);
		ATF_CHECK_EQ_MSG(r[i].ch_classes, g.ch[i].ch_classes,
		    "classes %d", i);
	}
	free(buf);
}

/*
 * A name with a newline, a space, a tab, ESC [ 2 J, '#', a backslash and a
 * leading '-', and a name that is exactly "-": each decodes to its own
 * bytes, and the file holds none of the raw bytes.  '#' and '*' (VIS_GLOB
 * extras) are graphic, so VIS_CSTYLE writes them escaped ("\#", "\*"):
 * the file holds no '#' outside an escape.
 */
static bool
unescaped(const char *buf, char c)
{
	const char *p;

	for (p = buf; *p != '\0'; p++) {
		if (*p == '\\' && p[1] != '\0')
			p++;		/* the escaped byte, or an octal's first digit */
		else if (*p == c)
			return (true);
	}
	return (false);
}

ATF_TC_WITHOUT_HEAD(hostile_names);
ATF_TC_BODY(hostile_names, tc)
{
	static const char *const names[] = {
		"/home/u/-a b\tc\nd\033[2Je#f\\g*h",
		"/-",
		"/tmp/\nconfine-changes 1\ncreated /etc/x",
	};
	struct cf_change r[nitems(names)];
	struct got g;
	char *buf, *line, *p;
	size_t len, i;

	memset(r, 0, sizeof(r));
	for (i = 0; i < nitems(names); i++) {
		r[i].ch_kind = CF_CH_CREATED;
		r[i].ch_path = names[i];
		/* A created directory: staged and attributes, no hash. */
		fill_staged(&r[i], S_IFDIR | 0755);
		r[i].ch_hashed = 0;
	}
	buf = write_all(r, (int)nitems(r), &len);
	ATF_REQUIRE_EQ_MSG(strlen(buf), len, "a NUL in the file");
	ATF_CHECK_MSG(strchr(buf, '\033') == NULL, "a raw ESC in the file");
	ATF_CHECK_MSG(strchr(buf, '\t') == NULL, "a raw tab in the file");
	ATF_CHECK_MSG(!unescaped(buf, '#'), "an unescaped # in the file");
	ATF_CHECK_MSG(strstr(buf, "e\\#f") != NULL, "the # is not written \\#");
	/* One header and one line per record, eleven fields each. */
	p = buf;
	i = 0;
	while ((line = strsep(&p, "\n")) != NULL) {
		if (line[0] == '\0' && p == NULL)
			break;
		if (i > 0) {
			size_t sp = 0;
			const char *c;

			for (c = line; *c != '\0'; c++)
				sp += *c == ' ';
			ATF_CHECK_EQ_MSG(CF_CHANGES_NFIELDS - 1, (int)sp,
			    "line %zu has %zu spaces", i, sp);
		}
		i++;
	}
	ATF_CHECK_EQ_MSG(nitems(names) + 1, i, "%zu lines", i);
	free(buf);

	buf = write_all(r, (int)nitems(r), &len);
	ATF_REQUIRE_EQ(0, read_buf(buf, len, &g));
	ATF_REQUIRE_EQ((int)nitems(names), g.n);
	for (i = 0; i < nitems(names); i++)
		ATF_CHECK_STREQ(names[i], g.ch[i].ch_path);
	free(buf);
}

static void
expect_refused(const char *text)
{
	struct got g;

	ATF_CHECK_EQ_MSG(EFTYPE, read_buf(text, strlen(text), &g),
	    "accepted: %s", text);
}

ATF_TC_WITHOUT_HEAD(refused);
ATF_TC_BODY(refused, tc)
{
	struct got g;
	static const char good[] = "confine-changes 1\n"
	    "created /a - - 1:2:3:4.000000000:5.000000005 - 40755 0 0 0 -\n";

	ATF_REQUIRE_EQ(0, read_buf(good, strlen(good), &g));
	ATF_REQUIRE_EQ(1, g.n);
	expect_refused("");
	expect_refused("confine-changes 2\n");
	expect_refused("confine-changes 1");
	/* Field counts. */
	expect_refused("confine-changes 1\ncreated /a - - - - 644 0 0 0\n");
	expect_refused("confine-changes 1\n"
	    "created /a - - - - 644 0 0 0 - x\n");
	expect_refused("confine-changes 1\n"
	    "created  /a - - - 644 0 0 0 -\n");
	/* A torn last record. */
	expect_refused("confine-changes 1\ncreated /a - - - - 644 0 0 0 -");
	/* Kinds, classes, encodings, numbers. */
	expect_refused("confine-changes 1\nmade /a - - - - 644 0 0 0 -\n");
	expect_refused("confine-changes 1\n"
	    "created /a - - - - 644 0 0 0 setid,nosuch\n");
	expect_refused("confine-changes 1\n"
	    "created /a\\000b - - - - 644 0 0 0 -\n");
	expect_refused("confine-changes 1\ncreated - - - - - 644 0 0 0 -\n");
	expect_refused("confine-changes 1\ncreated /a - - - - 948 0 0 0 -\n");
	expect_refused("confine-changes 1\ncreated /a - - - - 644 0 - 0 -\n");
	expect_refused("confine-changes 1\ncreated /a - - - abc 644 0 0 0 -\n");
	expect_refused("confine-changes 1\n"
	    "created /a - - 1:2:3:4.1000000000:5.0 - 644 0 0 0 -\n");
	/* Re-check RC5: leading zeros, short nanoseconds, missing fields. */
	expect_refused("confine-changes 1\n"
	    "created /a - - 1:2:3:4.000000000:5.000000005 - 040755 0 0 0 -\n");
	expect_refused("confine-changes 1\n"
	    "created /a - - 1:2:3:4.000000000:5.000000005 - 40755 00 0 0 -\n");
	expect_refused("confine-changes 1\n"
	    "created /a - - 1:2:3:4.0:5.000000005 - 40755 0 0 0 -\n");
	expect_refused("confine-changes 1\n"
	    "created /a - - 1:2:3:4.000000000:5.000000005 - 100644 0 0 0 -\n");
	expect_refused("confine-changes 1\n"
	    "modified /a - - 1:2:3:4.000000000:5.000000005 - 40755 0 0 0 -\n");
	expect_refused("confine-changes 1\ncreated /a - - - - 40755 0 0 0 -\n");
	/* Not the writer's encoding, or values it never writes (review 1, L1). */
	expect_refused("confine-changes 1\ncreated /a\001b - - - - 644 0 0 0 -\n");
	expect_refused("confine-changes 1\ncreated /a\\x41 - - - - 644 0 0 0 -\n");
	expect_refused("confine-changes 1\ncreated /a - - - - 644 0 0 0x1 -\n");
	expect_refused("confine-changes 1\ncreated \\055 - - - - 644 0 0 0 -\n");
	expect_refused("confine-changes 1\ncreated a/b - - - - 644 0 0 0 -\n");
	expect_refused("confine-changes 1\ncreated /a/../b - - - - 644 0 0 0 -\n");
	expect_refused("confine-changes 1\ncreated /a//b - - - - 644 0 0 0 -\n");
	expect_refused("confine-changes 1\nnotice /a nosuch - - - - - - - -\n");
	expect_refused("confine-changes 1\ndeleted /a - - - - 644 0 0 0 -\n");
	{
		static const char nul[] = "confine-changes 1\000x\n";

		ATF_CHECK_EQ_MSG(EFTYPE, read_buf(nul, sizeof(nul) - 1, &g),
		    "a header with a NUL accepted");
	}
	/* An origin only for redirect and notice, and always for them. */
	expect_refused("confine-changes 1\ncreated /a /b - - - - - - - -\n");
	expect_refused("confine-changes 1\nredirect /a - - - - - - - - -\n");
}

static struct cf_review_rules *
rules(void)
{
	struct cf_review_rules *r;
	char err[512];
	FILE *fp;

	ATF_REQUIRE((fp = fopen("review.ucl", "w")) != NULL);
	fprintf(fp, "attention {\n"
	    "  users_groups = [ \"/etc/master.passwd\", \"/etc/group\" ];\n"
	    "  persistence = [ \"/etc/rc.d\", \"~/.profile\" ];\n"
	    "  trust = [ \"/etc/ssl\" ];\n"
	    "  system_config = [ \"/etc/resolv.conf\" ];\n"
	    "  user_config = [ \"~/.ssh/config\" ];\n"
	    "}\n");
	ATF_REQUIRE_EQ(0, fclose(fp));
	ATF_REQUIRE_EQ_MSG(0, cf_review_rules_load("review.ucl", "nonexistent",
	    &r, err, sizeof(err)), "%s", err);
	return (r);
}

static uint32_t
classify(const struct cf_review_rules *r, uint32_t kind, const char *path,
    mode_t mode, uid_t uid, const struct cf_review_ctx *ctx)
{
	struct cf_change ch;

	memset(&ch, 0, sizeof(ch));
	ch.ch_kind = kind;
	ch.ch_path = path;
	ch.ch_hasattr = 1;
	ch.ch_mode = mode;
	ch.ch_uid = uid;
	return (cf_review_classify(r, &ch, ctx));
}

ATF_TC_WITHOUT_HEAD(classes);
ATF_TC_BODY(classes, tc)
{
	struct cf_review_rules *r;
	struct cf_review_ctx ctx, root_parent, shadow, staging, eph;
	struct cf_change ch;

	r = rules();
	memset(&ctx, 0, sizeof(ctx));
	ctx.rc_home = "/home/u";
	root_parent = shadow = staging = eph = ctx;
	root_parent.rc_parent_root_owned = 1;
	shadow.rc_shadows_base = 1;
	staging.rc_mentions_staging = 1;
	eph.rc_ephemeral = 1;

	/* Nothing for an ordinary file. */
	ATF_CHECK_EQ(0u, classify(r, CF_CH_CREATED, "/home/u/f",
	    S_IFREG | 0644, 1001, &ctx));
	/* Each pattern class, including under a matched directory. */
	ATF_CHECK_EQ(CF_AC_USERS_GROUPS, classify(r, CF_CH_MODIFIED,
	    "/etc/group", S_IFREG | 0644, 0, &ctx));
	ATF_CHECK_EQ(CF_AC_PERSISTENCE, classify(r, CF_CH_CREATED,
	    "/etc/rc.d/evil", S_IFREG | 0555, 0, &ctx));
	ATF_CHECK_EQ(CF_AC_PERSISTENCE, classify(r, CF_CH_MODIFIED,
	    "/home/u/.profile", S_IFREG | 0644, 1001, &ctx));
	ATF_CHECK_EQ(CF_AC_TRUST, classify(r, CF_CH_CREATED,
	    "/etc/ssl/certs/x.pem", S_IFREG | 0644, 0, &ctx));
	ATF_CHECK_EQ(CF_AC_SYSTEM_CONFIG, classify(r, CF_CH_MODIFIED,
	    "/etc/resolv.conf", S_IFREG | 0644, 0, &ctx));
	ATF_CHECK_EQ(CF_AC_USER_CONFIG, classify(r, CF_CH_CREATED,
	    "/home/u/.ssh/config", S_IFREG | 0600, 1001, &ctx));
	/* A pattern is not a prefix of a component. */
	ATF_CHECK_EQ(0u, classify(r, CF_CH_CREATED, "/etc/rc.desktop",
	    S_IFREG | 0644, 0, &ctx));
	/* Set-id: added on a created file. */
	ATF_CHECK_EQ(CF_AC_SETID, classify(r, CF_CH_CREATED,
	    "/home/u/tool", S_IFREG | 04755, 1001, &ctx));
	/* Set-id: group write added to an existing file. */
	memset(&ch, 0, sizeof(ch));
	ch.ch_kind = CF_CH_META;
	ch.ch_path = "/home/u/doc";
	ch.ch_hasbase = 1;
	ch.ch_base.b_mode = S_IFREG | 0644;
	ch.ch_base.b_uid = 1001;
	ch.ch_hasattr = 1;
	ch.ch_mode = S_IFREG | 0664;
	ch.ch_uid = 1001;
	ATF_CHECK_EQ(CF_AC_SETID, cf_review_classify(r, &ch, &ctx));
	/* Set-id kept as it was is no item. */
	ch.ch_base.b_mode = S_IFREG | 04755;
	ch.ch_mode = S_IFREG | 04755;
	ATF_CHECK_EQ(0u, cf_review_classify(r, &ch, &ctx));
	/* Permissions: world-writable under a root-owned tree. */
	ATF_CHECK_EQ(CF_AC_PERMISSIONS, classify(r, CF_CH_CREATED,
	    "/var/db/x", S_IFREG | 0666, 0, &root_parent));
	/* Permissions: a non-root owner under a system path. */
	ATF_CHECK_EQ(CF_AC_PERMISSIONS, classify(r, CF_CH_CREATED,
	    "/usr/share/x", S_IFREG | 0644, 1001, &ctx));
	/* A home under /usr is not a system path (review 1, M4). */
	{
		struct cf_review_ctx uh = ctx;

		uh.rc_home = "/usr/home/u";
		ATF_CHECK_EQ(0u, classify(r, CF_CH_CREATED, "/usr/home/u/f",
		    S_IFREG | 0644, 1001, &uh));
		ATF_CHECK_EQ(0u, classify(r, CF_CH_CREATED, "/usr/home/v/f",
		    S_IFREG | 0644, 1001, &uh));
		/* A home of "/" exempts nothing (RC6). */
		uh.rc_home = "/";
		ATF_CHECK_EQ(CF_AC_PERMISSIONS, classify(r, CF_CH_CREATED,
		    "/usr/share/x", S_IFREG | 0644, 1001, &uh));
	}
	/* PATH shadowing. */
	ATF_CHECK_EQ(CF_AC_PATH_SHADOWING, classify(r, CF_CH_CREATED,
	    "/home/u/.local/bin/ls", S_IFREG | 0755, 1001, &ctx));
	ATF_CHECK_EQ(CF_AC_PATH_SHADOWING, classify(r, CF_CH_CREATED,
	    "/usr/local/bin/ls", S_IFREG | 0755, 0, &shadow));
	ATF_CHECK_EQ(0u, classify(r, CF_CH_CREATED, "/usr/local/bin/ls",
	    S_IFREG | 0755, 0, &ctx));
	/* Staging paths. */
	ATF_CHECK_EQ(CF_AC_STAGING_PATHS, classify(r, CF_CH_MODIFIED,
	    "/home/u/.cache/x", S_IFREG | 0644, 1001, &staging));
	/* Ephemeral alone is no attention item. */
	ATF_CHECK_EQ(CF_AC_EPHEMERAL, classify(r, CF_CH_CREATED, "/tmp/x",
	    S_IFREG | 0644, 1001, &eph));
	ATF_CHECK((CF_AC_EPHEMERAL & CF_AC_ATTENTION) == 0);
	/* Notices. */
	memset(&ch, 0, sizeof(ch));
	ch.ch_kind = CF_CH_NOTICE;
	ch.ch_path = "/home/u/.ssh/id_ed25519";
	ch.ch_origin = "hidden";
	ATF_CHECK_EQ(CF_AC_REFUSALS, cf_review_classify(r, &ch, &ctx));
	ch.ch_origin = "flagged";
	ATF_CHECK_EQ(CF_AC_READS, cf_review_classify(r, &ch, &ctx));
	ch.ch_origin = "unrepresentable";
	ATF_CHECK_EQ(CF_AC_UNREPRESENTABLE, cf_review_classify(r, &ch, &ctx));
	/* Critical classes. */
	ATF_CHECK((CF_AC_TRUST & CF_AC_CRITICAL) != 0);
	ATF_CHECK((CF_AC_SETID & CF_AC_CRITICAL) != 0);
	ATF_CHECK((CF_AC_PERSISTENCE & CF_AC_CRITICAL) == 0);
	cf_review_rules_free(r);
}

ATF_TC_WITHOUT_HEAD(rules_refused);
ATF_TC_BODY(rules_refused, tc)
{
	struct cf_review_rules *r;
	char err[512];
	FILE *fp;

	ATF_REQUIRE((fp = fopen("bad.ucl", "w")) != NULL);
	fprintf(fp, "attention { nosuch = [ \"/x\" ]; }\n");
	ATF_REQUIRE_EQ(0, fclose(fp));
	ATF_CHECK_EQ(EINVAL, cf_review_rules_load("bad.ucl", NULL, &r, err,
	    sizeof(err)));
	ATF_REQUIRE((fp = fopen("rel.ucl", "w")) != NULL);
	fprintf(fp, "attention { trust = [ \"etc/ssl\" ]; }\n");
	ATF_REQUIRE_EQ(0, fclose(fp));
	ATF_CHECK_EQ(EINVAL, cf_review_rules_load("rel.ucl", NULL, &r, err,
	    sizeof(err)));
	ATF_CHECK(cf_review_rules_load("missing.ucl", NULL, &r, err,
	    sizeof(err)) != 0);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, round_trip);
	ATF_TP_ADD_TC(tp, hostile_names);
	ATF_TP_ADD_TC(tp, refused);
	ATF_TP_ADD_TC(tp, classes);
	ATF_TP_ADD_TC(tp, rules_refused);
	return (atf_no_error());
}
