/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * bsdexecguard(8)'s compiled policy (store.c; mapped-state-library.md 10,
 * slice G1), without a dq(4) queue: the store answers what the parsed
 * configuration answers, a clean restart keeps the compiled tables and
 * their generation, a policy or boot environment change recompiles, a
 * damaged store is rebuilt, the memory-only store works, and a second
 * guard cannot open a store another holds.
 */

#include <sys/param.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "guard.h"

#define	READERS	4
#define	BE_A	"zfs:pool/ROOT/a"
#define	BE_B	"zfs:pool/ROOT/b"

static void
write_file(const char *path, const char *text, mode_t mode)
{
	int fd;

	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	ATF_REQUIRE_MSG(fd != -1, "%s: %s", path, strerror(errno));
	ATF_REQUIRE_EQ((ssize_t)strlen(text), write(fd, text, strlen(text)));
	ATF_REQUIRE_EQ(0, fchown(fd, 0, 0));
	ATF_REQUIRE_EQ(0, fchmod(fd, mode));
	ATF_REQUIRE_EQ(0, close(fd));
}

/* A file of the work directory; its absolute path in buf. */
static void
make_file(const char *name, char *buf, size_t len)
{
	char dir[PATH_MAX];

	ATF_REQUIRE(realpath(".", dir) != NULL);
	snprintf(buf, len, "%s/%s", dir, name);
	write_file(name, "x\n", 0755);
}

static void
ident_of(const char *path, struct eg_ident *id)
{
	struct stat sb;

	memset(id, 0, sizeof(*id));
	ATF_REQUIRE_EQ_MSG(0, stat(path, &sb), "%s: %s", path,
	    strerror(errno));
	id->valid = true;
	id->dev = (uint64_t)sb.st_dev;
	id->ino = (uint64_t)sb.st_ino;
	id->gen = (uint64_t)sb.st_gen;
}

static struct eg_config *
load(void)
{
	struct eg_config *cfg;
	char err[512];

	err[0] = '\0';
	ATF_REQUIRE_EQ_MSG(0, eg_config_load("c.ucl", "base", "local", &cfg,
	    err, sizeof(err)), "%s", err);
	return (cfg);
}

/*
 * f1 never, then f2 required by broker "L", then a path that names no
 * file optional: three declarations, the second and third after the
 * first.
 */
static char f1[PATH_MAX], f2[PATH_MAX];
static const char ghost[] = "/nonexistent/eg-ghost";

static struct eg_config *
setup(const char *f1policy)
{
	char decl[3 * PATH_MAX + 256];

	(void)mkdir("base", 0755);
	(void)mkdir("local", 0755);
	ATF_REQUIRE_EQ(0, chmod(".", 0755));
	make_file("f1", f1, sizeof(f1));
	make_file("f2", f2, sizeof(f2));
	write_file("c.ucl", "brokers { \"L\" { priority = 1; } }\n", 0644);
	snprintf(decl, sizeof(decl),
	    "program \"%s\" { %s }\n"
	    "program \"%s\" { broker = \"required\"; broker_label = \"L\"; }\n"
	    "program \"%s\" { broker = \"optional\"; }\n",
	    f1, f1policy, f2, ghost);
	write_file("base/a.ucl", decl, 0644);
	return (load());
}

#define	NEVER		"broker = \"never\";"
#define	REQUIRED_L	"broker = \"required\"; broker_label = \"L\";"

/* The store and the parsed form agree on (file, path). */
static void
check_one(struct eg_store_view *sv, const struct eg_config *cfg,
    const struct eg_ident *file, const char *path, const char *what)
{
	const struct eg_program *p;
	struct eg_store_prog sp;
	int error;

	p = eg_config_program(cfg, file, path);
	error = eg_store_program(sv, file, path, &sp);
	if (p == NULL) {
		ATF_CHECK_EQ_MSG(ENOENT, error, "%s: store %d, config none",
		    what, error);
		return;
	}
	ATF_REQUIRE_EQ_MSG(0, error, "%s: store error %d", what, error);
	ATF_CHECK_EQ_MSG((uint64_t)(p - cfg->programs), sp.index,
	    "%s: store declaration %ju, config %td", what,
	    (uintmax_t)sp.index, p - cfg->programs);
	ATF_CHECK_EQ_MSG(p->policy, sp.policy, "%s: policy", what);
	ATF_CHECK_STREQ_MSG(p->label, sp.label, "%s: label", what);
}

static void
check_all(struct eg_store *st, const struct eg_config *cfg)
{
	struct eg_store_view *sv;
	struct eg_ident i1, i2, none;

	ident_of(f1, &i1);
	ident_of(f2, &i2);
	memset(&none, 0, sizeof(none));
	ATF_REQUIRE_EQ(0, eg_store_view_alloc(st, &sv));
	check_one(sv, cfg, &i1, f1, "f1 by file and path");
	check_one(sv, cfg, &i2, f2, "f2 by file and path");
	check_one(sv, cfg, &none, f1, "f1 by path only");
	check_one(sv, cfg, &i1, "/elsewhere/f1", "f1 by file only");
	check_one(sv, cfg, &none, ghost, "a declared path with no file");
	check_one(sv, cfg, &none, "/nonexistent/undeclared", "undeclared");
	/*
	 * The file is f1's (declared first) and the path f2's (declared
	 * later): the later declaration wins, as eg_config_program() says.
	 * A store that looked the identity up first would answer f1's.
	 */
	check_one(sv, cfg, &i1, f2, "f1's file under f2's path");
	/* The other way round: f2's file (later) wins over f1's path. */
	check_one(sv, cfg, &i2, f1, "f2's file under f1's path");
	eg_store_view_free(sv);
}

static int
open_dir(void)
{
	int dfd;

	(void)mkdir("store", 0700);
	dfd = open("store", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	ATF_REQUIRE(dfd != -1);
	return (dfd);
}

static struct eg_store *
store_at(int dfd)
{
	struct eg_store *st;
	int error;

	error = eg_store_open(dfd, READERS, 0, &st);
	ATF_REQUIRE_MSG(error == 0, "eg_store_open: %s", strerror(error));
	return (st);
}

static int
sync_cfg(struct eg_store *st, const struct eg_config *cfg, const char *be)
{
	uint8_t m[EG_STORE_MANIFEST_LEN];
	int error, what;

	eg_store_manifest(cfg, be, m);
	error = eg_store_sync_config(st, cfg, m, &what);
	ATF_REQUIRE_MSG(error == 0, "eg_store_sync_config: %s",
	    strerror(error));
	return (what);
}

static uint64_t
policy_gen(struct eg_store *st)
{
	uint64_t gen;

	ATF_REQUIRE_EQ(0, eg_store_generations(st, &gen, NULL));
	return (gen);
}

ATF_TC(store_lookup_matches_config);
ATF_TC_HEAD(store_lookup_matches_config, tc)
{
	atf_tc_set_md_var(tc, "descr", "the compiled pol.prog answers what "
	    "eg_config_program() answers, including a file and a path of "
	    "two declarations (the later wins)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(store_lookup_matches_config, tc)
{
	struct eg_config *cfg;
	struct eg_store *st;
	int dfd;

	cfg = setup(NEVER);
	dfd = open_dir();
	st = store_at(dfd);
	ATF_CHECK_EQ(EG_STORE_COMPILED, sync_cfg(st, cfg, BE_A));
	check_all(st, cfg);
	ATF_CHECK_EQ(0, eg_store_close(st));
	eg_config_free(cfg);
	(void)close(dfd);
}

ATF_TC(store_clean_restart_keeps_tables);
ATF_TC_HEAD(store_clean_restart_keeps_tables, tc)
{
	atf_tc_set_md_var(tc, "descr", "after an orderly close the same "
	    "inputs compile nothing: the tables and policy_gen are the "
	    "stored ones, and they answer");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(store_clean_restart_keeps_tables, tc)
{
	struct eg_config *cfg;
	struct eg_store *st;
	int dfd;

	cfg = setup(NEVER);
	dfd = open_dir();
	st = store_at(dfd);
	ATF_REQUIRE_EQ(EG_STORE_COMPILED, sync_cfg(st, cfg, BE_A));
	ATF_CHECK_EQ(1, policy_gen(st));
	ATF_REQUIRE_EQ(0, eg_store_close(st));
	st = store_at(dfd);
	ATF_CHECK(!eg_store_rebuilt(st));
	ATF_CHECK_EQ_MSG(EG_STORE_KEPT, sync_cfg(st, cfg, BE_A),
	    "a clean restart recompiled");
	ATF_CHECK_EQ(1, policy_gen(st));
	check_all(st, cfg);
	ATF_CHECK_EQ(0, eg_store_close(st));
	eg_config_free(cfg);
	(void)close(dfd);
}

ATF_TC(store_policy_change_recompiles);
ATF_TC_HEAD(store_policy_change_recompiles, tc)
{
	atf_tc_set_md_var(tc, "descr", "a changed drop-in recompiles at the "
	    "next start, policy_gen grows by one, and the new declaration "
	    "answers");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(store_policy_change_recompiles, tc)
{
	struct eg_config *cfg, *cfg2;
	struct eg_store_view *sv;
	struct eg_store_prog sp;
	struct eg_store *st;
	struct eg_ident i1;
	int dfd;

	cfg = setup(NEVER);
	dfd = open_dir();
	st = store_at(dfd);
	ATF_REQUIRE_EQ(EG_STORE_COMPILED, sync_cfg(st, cfg, BE_A));
	ATF_REQUIRE_EQ(0, eg_store_close(st));
	cfg2 = setup(REQUIRED_L);
	st = store_at(dfd);
	ATF_CHECK_EQ(EG_STORE_COMPILED, sync_cfg(st, cfg2, BE_A));
	ATF_CHECK_EQ(2, policy_gen(st));
	ident_of(f1, &i1);
	ATF_REQUIRE_EQ(0, eg_store_view_alloc(st, &sv));
	ATF_REQUIRE_EQ(0, eg_store_program(sv, &i1, f1, &sp));
	ATF_CHECK_EQ(EG_POLICY_REQUIRED, sp.policy);
	ATF_CHECK_STREQ("L", sp.label);
	eg_store_view_free(sv);
	check_all(st, cfg2);
	ATF_CHECK_EQ(0, eg_store_close(st));
	eg_config_free(cfg);
	eg_config_free(cfg2);
	(void)close(dfd);
}

ATF_TC(store_be_change_recompiles);
ATF_TC_HEAD(store_be_change_recompiles, tc)
{
	atf_tc_set_md_var(tc, "descr", "the same policy under another boot "
	    "environment recompiles and says the boot environment changed");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(store_be_change_recompiles, tc)
{
	struct eg_config *cfg;
	struct eg_store *st;
	int dfd;

	cfg = setup(NEVER);
	dfd = open_dir();
	st = store_at(dfd);
	ATF_REQUIRE_EQ(EG_STORE_COMPILED, sync_cfg(st, cfg, BE_A));
	ATF_CHECK_EQ(EG_STORE_KEPT, sync_cfg(st, cfg, BE_A));
	ATF_CHECK_EQ(EG_STORE_COMPILED | EG_STORE_BE_CHANGED,
	    sync_cfg(st, cfg, BE_B));
	ATF_CHECK_EQ(2, policy_gen(st));
	check_all(st, cfg);
	ATF_CHECK_EQ(0, eg_store_close(st));
	eg_config_free(cfg);
	(void)close(dfd);
}

ATF_TC(store_damaged_rebuilds);
ATF_TC_HEAD(store_damaged_rebuilds, tc)
{
	atf_tc_set_md_var(tc, "descr", "a store whose LMDB meta pages are "
	    "overwritten opens rebuilt (DERIVED), is compiled again and "
	    "answers");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(store_damaged_rebuilds, tc)
{
	struct eg_config *cfg;
	struct eg_store *st;
	char *junk;
	size_t jlen;
	int dfd, fd, what;

	cfg = setup(NEVER);
	dfd = open_dir();
	st = store_at(dfd);
	ATF_REQUIRE_EQ(EG_STORE_COMPILED, sync_cfg(st, cfg, BE_A));
	ATF_REQUIRE_EQ(0, eg_store_close(st));
	/* Both meta pages (LMDB keeps two, at the first two pages). */
	jlen = 2 * (size_t)getpagesize();
	junk = malloc(jlen);
	ATF_REQUIRE(junk != NULL);
	memset(junk, 0xa5, jlen);
	fd = open("store/execguard/data.mdb", O_WRONLY);
	ATF_REQUIRE_MSG(fd != -1, "data.mdb: %s", strerror(errno));
	ATF_REQUIRE_EQ((ssize_t)jlen, pwrite(fd, junk, jlen, 0));
	free(junk);
	ATF_REQUIRE_EQ(0, fsync(fd));
	ATF_REQUIRE_EQ(0, close(fd));
	st = store_at(dfd);
	ATF_CHECK_MSG(eg_store_rebuilt(st), "the damaged store was not rebuilt");
	what = sync_cfg(st, cfg, BE_A);
	ATF_CHECK_MSG((what & EG_STORE_COMPILED) != 0,
	    "a rebuilt store was not compiled");
	check_all(st, cfg);
	ATF_CHECK_EQ(0, eg_store_close(st));
	eg_config_free(cfg);
	(void)close(dfd);
}

ATF_TC(store_memory_only);
ATF_TC_HEAD(store_memory_only, tc)
{
	atf_tc_set_md_var(tc, "descr", "with no claim the guard's anonymous "
	    "store (7.5) compiles and answers as the stored one");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(store_memory_only, tc)
{
	struct eg_config *cfg;
	struct eg_store *st;
	int error;

	cfg = setup(NEVER);
	error = eg_store_open_anon(READERS, &st);
	ATF_REQUIRE_MSG(error == 0, "eg_store_open_anon: %s", strerror(error));
	ATF_CHECK(eg_store_anon(st));
	ATF_CHECK_EQ(EG_STORE_COMPILED, sync_cfg(st, cfg, BE_A));
	check_all(st, cfg);
	ATF_CHECK_EQ(0, eg_store_close(st));
	eg_config_free(cfg);
}

ATF_TC(store_second_guard_refused);
ATF_TC_HEAD(store_second_guard_refused, tc)
{
	atf_tc_set_md_var(tc, "descr", "while one guard holds the store, a "
	    "second process opening it with EG_STORE_NOWAIT is refused "
	    "(the epoch flock), and opens it once the first has closed");
	atf_tc_set_md_var(tc, "require.user", "root");
}

/* The child's open of the store: its errno as the exit status. */
static int
child_open(int dfd)
{
	struct eg_store *st;
	pid_t pid;
	int error, status;

	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		error = eg_store_open(dfd, READERS, EG_STORE_NOWAIT, &st);
		if (error == 0)
			error = eg_store_close(st);
		_exit(error > 255 ? 255 : error);
	}
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_REQUIRE(WIFEXITED(status));
	return (WEXITSTATUS(status));
}

ATF_TC_BODY(store_second_guard_refused, tc)
{
	struct eg_config *cfg;
	struct eg_store *st;
	int dfd, got;

	cfg = setup(NEVER);
	dfd = open_dir();
	st = store_at(dfd);
	ATF_REQUIRE_EQ(EG_STORE_COMPILED, sync_cfg(st, cfg, BE_A));
	got = child_open(dfd);
	ATF_CHECK_MSG(got == EWOULDBLOCK || got == EAGAIN,
	    "a second guard opened a held store: %d", got);
	ATF_REQUIRE_EQ(0, eg_store_close(st));
	ATF_CHECK_EQ_MSG(0, child_open(dfd), "the store stayed held");
	eg_config_free(cfg);
	(void)close(dfd);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, store_lookup_matches_config);
	ATF_TP_ADD_TC(tp, store_clean_restart_keeps_tables);
	ATF_TP_ADD_TC(tp, store_policy_change_recompiles);
	ATF_TP_ADD_TC(tp, store_be_change_recompiles);
	ATF_TP_ADD_TC(tp, store_damaged_rebuilds);
	ATF_TP_ADD_TC(tp, store_memory_only);
	ATF_TP_ADD_TC(tp, store_second_guard_refused);
	return (0);
}
