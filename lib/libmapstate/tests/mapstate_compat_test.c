/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Format compatibility (mapped-state design 13.8, rev 1 13.8): the golden
 * stores of files/, made at L1c by mapstate_golden, opened by this
 * library.  Each must read the same contents as its mapstatectl(8) dump,
 * and the rules of 13.8 hold on them:
 *   - a newer consumer without MAPSTATE_O_ACTIVATE adds a table and a
 *     ro_compat bit without setting the bit, and the older consumer still
 *     opens the store;
 *   - a store whose incompat bit the consumer does not know is refused;
 *   - a compat table an older consumer did not maintain reads as stale.
 */

#include <sys/param.h>
#include <sys/wait.h>

#include "mapstate_golden.h"

#define	CTL	"/usr/sbin/mapstatectl"

static void
copy_file(const char *from, const char *to)
{
	uint8_t *b;
	size_t len;
	int fd;

	mt_file(from, &b, &len);
	fd = open(to, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	ATF_REQUIRE_MSG(fd >= 0, "%s: %s", to, strerror(errno));
	ATF_REQUIRE(write(fd, b, len) == (ssize_t)len);
	(void)close(fd);
	free(b);
}

/* Put golden store name into the work directory under its name. */
static void
golden(const atf_tc_t *tc, const char *name)
{
	char from[PATH_MAX], to[PATH_MAX];
	const char *src;

	src = atf_tc_get_config_var(tc, "srcdir");
	ATF_REQUIRE(mkdir(name, 0700) == 0);
	snprintf(from, sizeof(from), "%s/files/%s.data.mdb", src, name);
	snprintf(to, sizeof(to), "%s/data.mdb", name);
	copy_file(from, to);
	snprintf(from, sizeof(from), "%s/files/%s.epoch", src, name);
	snprintf(to, sizeof(to), "%s.epoch", name);
	copy_file(from, to);
}

static struct mapstate *
open_as(const struct mapstate_schema *s, uint32_t oflags, int want)
{
	struct mapstate *ms;
	int dfd, rc;

	dfd = mt_dirfd();
	rc = mapstate_open(dfd, s, oflags, &ms);
	(void)close(dfd);
	ATF_REQUIRE_MSG(rc == want, "open %s: %d, want %d (%s)", s->ms_name,
	    rc, want, mapstate_errdetail());
	return (rc == 0 ? ms : NULL);
}

static void
same_dump(const atf_tc_t *tc, const char *name)
{
	char ref[PATH_MAX], out[PATH_MAX];
	uint8_t *a, *b;
	size_t al, bl;
	pid_t pid;
	int fd, status;

	snprintf(out, sizeof(out), "%s.now.dump", name);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		fd = open(out, O_WRONLY | O_CREAT | O_TRUNC, 0600);
		if (fd < 0 || dup2(fd, STDOUT_FILENO) < 0)
			_exit(126);
		execl(CTL, "mapstatectl", "dump", name, (char *)NULL);
		_exit(127);
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "mapstatectl dump %s: status %#x", name, status);
	snprintf(ref, sizeof(ref), "%s/files/%s.dump",
	    atf_tc_get_config_var(tc, "srcdir"), name);
	mt_file(ref, &a, &al);
	mt_file(out, &b, &bl);
	ATF_REQUIRE_MSG(al == bl && memcmp(a, b, al) == 0,
	    "%s no longer reads as its golden dump", name);
	free(a);
	free(b);
}

ATF_TC_WITHOUT_HEAD(golden_contents);
ATF_TC_BODY(golden_contents, tc)
{
	static const char *names[] = { "l1-full", "l1-feat" };
	struct mapstate_verify_report rep;
	struct mapstate_schema s;
	struct mapstate *ms;
	size_t i;

	for (i = 0; i < nitems(names); i++) {
		golden(tc, names[i]);
		same_dump(tc, names[i]);
		s = golden_schema(names[i]);
		ms = open_as(&s, 0, 0);
		MT_OK(mapstate_verify(ms, &rep));
		MT_OK(mapstate_close(ms));
	}
}

/*
 * The golden contents are reproducible from source (L1c review 1 L-10): a
 * fresh store made by mapstate_golden's steps dumps as the golden dump.
 * The golden data and epoch files themselves are not reproducible byte for
 * byte (the epoch file carries the boot id of the guest that made it);
 * they are frozen artifacts, and only their dumps are compared.
 */
ATF_TC_WITHOUT_HEAD(golden_reproducible);
ATF_TC_BODY(golden_reproducible, tc)
{
	static const char *names[] = { "l1-full", "l1-feat" };
	struct mapstate_schema s;
	struct mapstate *ms;
	size_t i;

	for (i = 0; i < nitems(names); i++) {
		s = golden_schema(names[i]);
		ms = open_as(&s, MAPSTATE_O_CREATE | MAPSTATE_O_ACTIVATE, 0);
		golden_fill(ms, names[i]);
		MT_OK(mapstate_close(ms));
		same_dump(tc, names[i]);
	}
}

static const struct mapstate_table newer_tables[] = {
	{ "kv", MAPSTATE_LIVE, 0, 1, 64, 0, 512, 1000, 0, 0 },
	{ "added", MAPSTATE_LIVE, 0, 1, 64, 0, 64, 100, 0, 0x40 },
};

/*
 * 13.8 rule 1: a newer consumer without ACTIVATE leaves the store to the
 * older one: neither its ro_compat nor its incompat bit is set.
 */
ATF_TC_WITHOUT_HEAD(newer_without_activate);
ATF_TC_BODY(newer_without_activate, tc)
{
	struct mapstate_schema s, old;
	struct mapstate *ms;
	uint64_t m;

	golden(tc, "l1-full");
	old = golden_schema("l1-full");
	s = old;
	s.ms_tables = newer_tables;
	s.ms_ntables = nitems(newer_tables);
	s.ms_feat_ro_compat = 0x40;
	s.ms_feat_incompat = 0x80;
	ms = open_as(&s, 0, 0);
	mt_put(ms, T_KV, "after", "newer");
	MT_OK(mapstate_features(ms, MAPSTATE_F_RO_COMPAT, &m));
	ATF_REQUIRE_EQ(0, m);
	MT_OK(mapstate_features(ms, MAPSTATE_F_INCOMPAT, &m));
	ATF_REQUIRE_EQ(0, m);
	MT_OK(mapstate_close(ms));
	ms = open_as(&old, 0, 0);
	mt_expect(ms, T_KV, "after", "newer");
	mt_expect(ms, T_KV, "k1", "golden-1");
	MT_OK(mapstate_close(ms));
}

/* An incompat bit the consumer does not know: refused, never misread. */
ATF_TC_WITHOUT_HEAD(unknown_incompat_refused);
ATF_TC_BODY(unknown_incompat_refused, tc)
{
	struct mapstate_schema s, old;
	struct mapstate *ms;

	golden(tc, "l1-feat");
	s = golden_schema("l1-feat");
	old = s;
	old.ms_ntables = 1;
	old.ms_feat_compat = old.ms_feat_ro_compat = old.ms_feat_incompat = 0;
	(void)open_as(&old, MAPSTATE_O_RDONLY, EFTYPE);
	ms = open_as(&s, 0, 0);
	mt_expect(ms, 2, "inc3", "inc3");
	MT_OK(mapstate_close(ms));
}

/* 13.8 rule 3: a compat table an older writer did not maintain is stale. */
ATF_TC_WITHOUT_HEAD(stale_compat_table);
ATF_TC_BODY(stale_compat_table, tc)
{
	struct mapstate_schema s, old;
	struct mapstate *ms;

	golden(tc, "l1-feat");
	s = golden_schema("l1-feat");
	ms = open_as(&s, 0, 0);
	ATF_REQUIRE_EQ(MAPSTATE_TS_OK, mapstate_table_state(ms, 1));
	MT_OK(mapstate_close(ms));
	/* The older writer: it knows "kv" and the incompat table only. */
	old = s;
	old.ms_feat_compat = 0;
	{
		static const struct mapstate_table t[] = {
			{ "kv", MAPSTATE_LIVE, 0, 1, 64, 0, 64, 100, 0, 0 },
			{ "inc", MAPSTATE_LIVE, 0, 1, 64, 0, 64, 100, 0, 0x4 },
		};
		old.ms_tables = t;
		old.ms_ntables = nitems(t);
		ms = open_as(&old, 0, 0);
	}
	mt_put(ms, 0, "kv-old", "older writer");
	MT_OK(mapstate_close(ms));
	ms = open_as(&s, 0, 0);
	ATF_REQUIRE_EQ(MAPSTATE_TS_ABSENT, mapstate_table_state(ms, 1));
	MT_OK(mapstate_close(ms));
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, golden_contents);
	ATF_TP_ADD_TC(tp, golden_reproducible);
	ATF_TP_ADD_TC(tp, newer_without_activate);
	ATF_TP_ADD_TC(tp, unknown_incompat_refused);
	ATF_TP_ADD_TC(tp, stale_compat_table);
	return (atf_no_error());
}
