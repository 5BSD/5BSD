/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * bsdexecguard(8)'s compiled policy (store.c; mapped-state-library.md 10,
 * slice G1), without a dq(4) queue: the store answers what the parsed
 * configuration answers, a clean restart keeps the compiled tables and
 * their generation, a policy or boot environment change recompiles, a
 * damaged store is rebuilt, the memory-only store works, a second guard
 * cannot open a store another holds and waits for it without NOWAIT; the
 * assign rules, no_taker and the code runners answer as the parsed form;
 * eg_resolve_at() resolves as realpath(3), in capability mode too, so a
 * reload works there; the boot environment identity is the root file
 * system's.
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/mount.h>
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

/*
 * The assign rules, no_taker and a program of each policy (pol.assign,
 * pol.conf, pol.prog read in one view by eg_store_classify).
 */
static char sub[PATH_MAX], subx[PATH_MAX];

static struct eg_config *
setup_assign(void)
{
	char conf[2 * PATH_MAX + 512], decl[3 * PATH_MAX + 256], wd[PATH_MAX];

	(void)mkdir("base", 0755);
	(void)mkdir("local", 0755);
	ATF_REQUIRE_EQ(0, chmod(".", 0755));
	ATF_REQUIRE(realpath(".", wd) != NULL);
	make_file("f1", f1, sizeof(f1));
	make_file("f2", f2, sizeof(f2));
	snprintf(sub, sizeof(sub), "%s/sub", wd);
	snprintf(subx, sizeof(subx), "%s/subx", wd);
	snprintf(conf, sizeof(conf),
	    "no_taker = \"deny\";\n"
	    "brokers { \"L\" { priority = 1; } \"M\" { priority = 2; } }\n"
	    "assign [\n"
	    "  { jail = \"j1\"; broker = \"M\"; },\n"
	    "  { uid = 1234; broker = \"L\"; },\n"
	    "  { path_prefix = \"%s\"; broker = \"M\"; },\n"
	    "  { broker = \"L\"; },\n"
	    "]\n", sub);
	write_file("c.ucl", conf, 0644);
	snprintf(decl, sizeof(decl),
	    "program \"%s\" { broker = \"never\"; }\n"
	    "program \"%s\" { broker = \"required\"; broker_label = \"L\"; }\n"
	    "program \"%s\" { broker = \"optional\"; }\n",
	    f1, f2, ghost);
	write_file("base/a.ucl", decl, 0644);
	return (load());
}

static void
expect_class(struct eg_store_view *sv, const struct eg_ident *file,
    const char *path, const char *jail, uint32_t ruid, bool declared,
    enum eg_broker_policy policy, const char *label, const char *what)
{
	struct eg_class c;
	int error;

	error = eg_store_classify(sv, file, path, jail, ruid, &c);
	ATF_REQUIRE_EQ_MSG(0, error, "%s: store error %d", what, error);
	ATF_CHECK_EQ_MSG(declared, c.declared, "%s: declared %d", what,
	    c.declared);
	if (declared)
		ATF_CHECK_EQ_MSG(policy, c.policy, "%s: policy %d", what,
		    c.policy);
	ATF_CHECK_STREQ_MSG(label, c.label, "%s: label", what);
	ATF_CHECK_MSG(c.no_taker_deny, "%s: no_taker deny lost", what);
}

ATF_TC(store_assign_matches_config);
ATF_TC_HEAD(store_assign_matches_config, tc)
{
	atf_tc_set_md_var(tc, "descr", "pol.assign and pol.conf answer as "
	    "the parsed rules: first match wins by jail, uid and whole-"
	    "component path prefix; never and required programs do not reach "
	    "the rules, an optional one does; no_taker is kept");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(store_assign_matches_config, tc)
{
	struct eg_store_view *sv;
	struct eg_config *cfg;
	struct eg_store *st;
	struct eg_ident i1, i2, none;
	char p[PATH_MAX + 8];
	int dfd;

	cfg = setup_assign();
	dfd = open_dir();
	st = store_at(dfd);
	ATF_REQUIRE_EQ(EG_STORE_COMPILED, sync_cfg(st, cfg, BE_A));
	ident_of(f1, &i1);
	ident_of(f2, &i2);
	memset(&none, 0, sizeof(none));
	ATF_REQUIRE_EQ(0, eg_store_view_alloc(st, &sv));
	expect_class(sv, &none, "/x", "j1", 0, false, 0, "M", "jail rule");
	expect_class(sv, &none, "/x", "", 1234, false, 0, "L", "uid rule");
	snprintf(p, sizeof(p), "%s/a", sub);
	expect_class(sv, &none, p, "", 0, false, 0, "M", "prefix rule");
	expect_class(sv, &none, subx, "", 0, false, 0, "L",
	    "a prefix is whole components: the catch-all");
	expect_class(sv, &none, "/x", "j1", 1234, false, 0, "M",
	    "the first match wins");
	expect_class(sv, &i1, f1, "j1", 0, true, EG_POLICY_NEVER, "",
	    "never: no rule");
	expect_class(sv, &i2, f2, "j1", 0, true, EG_POLICY_REQUIRED, "L",
	    "required: its own label, no rule");
	expect_class(sv, &none, ghost, "j1", 0, true, EG_POLICY_OPTIONAL, "M",
	    "optional: the rules");
	eg_store_view_free(sv);
	ATF_CHECK_EQ(0, eg_store_close(st));
	eg_config_free(cfg);
	(void)close(dfd);
}

ATF_TC(store_runner_matches_config);
ATF_TC_HEAD(store_runner_matches_config, tc)
{
	atf_tc_set_md_var(tc, "descr", "pol.runner holds the built-in code "
	    "runners and code_runners by path and by identity; other files "
	    "are not runners");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(store_runner_matches_config, tc)
{
	struct eg_store_view *sv;
	struct eg_config *cfg;
	struct eg_store *st;
	struct eg_ident ish, irun, i1, none;
	char run[PATH_MAX], conf[PATH_MAX + 128];
	int dfd;

	(void)mkdir("base", 0755);
	(void)mkdir("local", 0755);
	ATF_REQUIRE_EQ(0, chmod(".", 0755));
	make_file("f1", f1, sizeof(f1));
	make_file("myrun", run, sizeof(run));
	snprintf(conf, sizeof(conf), "code_runners [ \"%s\" ]\n", run);
	write_file("c.ucl", conf, 0644);
	cfg = load();
	dfd = open_dir();
	st = store_at(dfd);
	ATF_REQUIRE_EQ(EG_STORE_COMPILED, sync_cfg(st, cfg, BE_A));
	ident_of("/bin/sh", &ish);
	ident_of(run, &irun);
	ident_of(f1, &i1);
	memset(&none, 0, sizeof(none));
	ATF_REQUIRE_EQ(0, eg_store_view_alloc(st, &sv));
	ATF_CHECK_EQ_MSG(0, eg_store_runner(sv, &none, "/bin/sh"),
	    "/bin/sh by path");
	ATF_CHECK_EQ_MSG(0, eg_store_runner(sv, &ish, "/elsewhere/sh"),
	    "/bin/sh by identity");
	ATF_CHECK_EQ_MSG(0, eg_store_runner(sv, &irun, "/elsewhere/run"),
	    "code_runners by identity");
	ATF_CHECK_EQ_MSG(0, eg_store_runner(sv, &none, run),
	    "code_runners by path");
	ATF_CHECK_EQ_MSG(ENOENT, eg_store_runner(sv, &i1, f1),
	    "a declared program is not a runner");
	eg_store_view_free(sv);
	ATF_CHECK_EQ(0, eg_store_close(st));
	eg_config_free(cfg);
	(void)close(dfd);
}

ATF_TC(store_second_guard_blocks);
ATF_TC_HEAD(store_second_guard_blocks, tc)
{
	atf_tc_set_md_var(tc, "descr", "a second guard's open (without "
	    "EG_STORE_NOWAIT) waits on the epoch flock until the first guard "
	    "has closed the store: it never opens while the first holds it");
	atf_tc_set_md_var(tc, "require.user", "root");
}

/* Child exit statuses of the blocking case. */
#define	B_NOWAIT_OPENED	10	/* the NOWAIT probe opened a held store */
#define	B_OPEN_FAILED	11	/* the blocking open failed */
#define	B_OPENED_EARLY	12	/* it opened while the first still held */
#define	B_PIPE		13

ATF_TC_BODY(store_second_guard_blocks, tc)
{
	struct eg_config *cfg;
	struct eg_store *st;
	pid_t a, b;
	ssize_t n;
	char c;
	int dfd, error, flags, held[2], cmd[2], trying[2], eof[2], status;

	cfg = setup(NEVER);
	dfd = open_dir();
	st = store_at(dfd);
	ATF_REQUIRE_EQ(EG_STORE_COMPILED, sync_cfg(st, cfg, BE_A));
	ATF_REQUIRE_EQ(0, eg_store_close(st));
	ATF_REQUIRE(pipe(held) == 0 && pipe(cmd) == 0 && pipe(trying) == 0 &&
	    pipe(eof) == 0);
	/*
	 * The first guard: holds the store until told, then closes its end of
	 * eof before it lets the store go.  So eof reads end-of-file only
	 * after the first stopped being able to answer from the store, and a
	 * second guard that finds eof still open opened a held store.
	 */
	a = fork();
	ATF_REQUIRE(a != -1);
	if (a == 0) {
		(void)close(eof[0]);
		if (eg_store_open(dfd, READERS, 0, &st) != 0)
			_exit(1);
		if (write(held[1], "h", 1) != 1 || read(cmd[0], &c, 1) != 1)
			_exit(B_PIPE);
		(void)close(eof[1]);
		_exit(eg_store_close(st) != 0 ? 2 : 0);
	}
	(void)close(eof[1]);
	ATF_REQUIRE_EQ(1, read(held[0], &c, 1));
	b = fork();
	ATF_REQUIRE(b != -1);
	if (b == 0) {
		flags = fcntl(eof[0], F_GETFL);
		if (flags == -1 ||
		    fcntl(eof[0], F_SETFL, flags | O_NONBLOCK) == -1 ||
		    write(trying[1], "t", 1) != 1)
			_exit(B_PIPE);
		/* The first holds it: the probe is refused. */
		error = eg_store_open(dfd, READERS, EG_STORE_NOWAIT, &st);
		if (error == 0)
			_exit(B_NOWAIT_OPENED);
		error = eg_store_open(dfd, READERS, 0, &st);
		if (error != 0)
			_exit(B_OPEN_FAILED);
		n = read(eof[0], &c, 1);
		if (n != 0)
			_exit(B_OPENED_EARLY);
		_exit(eg_store_close(st) != 0 ? 3 : 0);
	}
	ATF_REQUIRE_EQ(1, read(trying[0], &c, 1));
	/* Let the first go: its close is the event the second waits on. */
	ATF_REQUIRE_EQ(1, write(cmd[1], "g", 1));
	ATF_REQUIRE_EQ(a, waitpid(a, &status, 0));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "first guard: status %#x", status);
	ATF_REQUIRE_EQ(b, waitpid(b, &status, 0));
	ATF_REQUIRE(WIFEXITED(status));
	ATF_CHECK_MSG(WEXITSTATUS(status) != B_NOWAIT_OPENED,
	    "the probe opened a held store");
	ATF_CHECK_MSG(WEXITSTATUS(status) != B_OPEN_FAILED,
	    "the blocking open failed instead of waiting");
	ATF_CHECK_MSG(WEXITSTATUS(status) != B_OPENED_EARLY,
	    "the second guard opened while the first held the store");
	ATF_CHECK_EQ_MSG(0, WEXITSTATUS(status), "second guard: status %d",
	    WEXITSTATUS(status));
	eg_config_free(cfg);
	(void)close(dfd);
}

/*
 * The tree of links the resolver cases use, in the work directory:
 * real/file; abs -> <wd>/real (an absolute target); rel -> real; loop1 <->
 * loop2.
 */
static void
make_links(char wd[PATH_MAX])
{
	char target[PATH_MAX + 8];

	ATF_REQUIRE(realpath(".", wd) != NULL);
	ATF_REQUIRE_EQ(0, mkdir("real", 0755));
	write_file("real/file", "x\n", 0755);
	snprintf(target, sizeof(target), "%s/real", wd);
	ATF_REQUIRE_EQ(0, symlink(target, "abs"));
	ATF_REQUIRE_EQ(0, symlink("real", "rel"));
	ATF_REQUIRE_EQ(0, symlink("loop2", "loop1"));
	ATF_REQUIRE_EQ(0, symlink("loop1", "loop2"));
}

static void
expect_resolved(int rootfd, const char *path, int want, const char *real)
{
	char got[PATH_MAX];
	int error;

	error = eg_resolve_at(rootfd, path, got, sizeof(got));
	ATF_CHECK_EQ_MSG(want, error, "%s: error %d, want %d", path, error,
	    want);
	if (want == 0 && error == 0)
		ATF_CHECK_STREQ_MSG(real, got, "%s", path);
}

ATF_TC(store_resolve_follows_links);
ATF_TC_HEAD(store_resolve_follows_links, tc)
{
	atf_tc_set_md_var(tc, "descr", "eg_resolve_at() resolves as "
	    "realpath(3) does, absolute and relative links and \"..\", "
	    "refuses a loop (ELOOP) and a file used as a directory "
	    "(ENOTDIR), and gives the same answers in capability mode");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(store_resolve_follows_links, tc)
{
	char wd[PATH_MAX], p[PATH_MAX + 32], real[PATH_MAX], got[PATH_MAX];
	pid_t pid;
	int rootfd, status;

	make_links(wd);
	rootfd = open("/", O_SEARCH | O_DIRECTORY | O_CLOEXEC);
	ATF_REQUIRE(rootfd != -1);
	snprintf(p, sizeof(p), "%s/real/file", wd);
	ATF_REQUIRE(realpath(p, real) != NULL);
	expect_resolved(rootfd, p, 0, real);
	snprintf(p, sizeof(p), "%s/abs/file", wd);
	expect_resolved(rootfd, p, 0, real);
	snprintf(p, sizeof(p), "%s/rel/../rel/./file", wd);
	expect_resolved(rootfd, p, 0, real);
	snprintf(p, sizeof(p), "%s/loop1/file", wd);
	expect_resolved(rootfd, p, ELOOP, NULL);
	snprintf(p, sizeof(p), "%s/real/file/x", wd);
	expect_resolved(rootfd, p, ENOTDIR, NULL);
	expect_resolved(rootfd, "relative", EINVAL, NULL);
	/* In capability mode: the absolute link a kernel walk refuses. */
	snprintf(p, sizeof(p), "%s/abs/file", wd);
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		if (cap_enter() != 0)
			_exit(2);
		if (eg_resolve_at(rootfd, p, got, sizeof(got)) != 0)
			_exit(3);
		_exit(strcmp(got, real) == 0 ? 0 : 4);
	}
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "in capability mode: status %#x (3: not resolved, 4: another "
	    "path)", status);
	(void)close(rootfd);
}

ATF_TC(store_reload_in_capmode);
ATF_TC_HEAD(store_reload_in_capmode, tc)
{
	atf_tc_set_md_var(tc, "descr", "a reload in capability mode "
	    "(eg_config_load_at from a descriptor of \"/\") reads the "
	    "configuration and the drop-ins and gives a program declared "
	    "behind an absolute link its file's identity");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(store_reload_in_capmode, tc)
{
	struct eg_config *cfg;
	struct eg_ident ident;
	char wd[PATH_MAX], c[PATH_MAX + 8], b[PATH_MAX + 8], l[PATH_MAX + 8];
	char decl[PATH_MAX + 128], err[256], file[PATH_MAX];
	pid_t pid;
	int rootfd, status;

	make_links(wd);
	ATF_REQUIRE_EQ(0, chmod(".", 0755));
	(void)mkdir("base", 0755);
	(void)mkdir("local", 0755);
	write_file("c.ucl", "", 0644);
	snprintf(decl, sizeof(decl), "program \"%s/abs/file\" { broker = "
	    "\"optional\"; }\n", wd);
	write_file("base/a.ucl", decl, 0644);
	snprintf(c, sizeof(c), "%s/c.ucl", wd);
	snprintf(b, sizeof(b), "%s/base", wd);
	snprintf(l, sizeof(l), "%s/local", wd);
	snprintf(file, sizeof(file), "%s/real/file", wd);
	ident_of(file, &ident);
	rootfd = open("/", O_SEARCH | O_DIRECTORY | O_CLOEXEC);
	ATF_REQUIRE(rootfd != -1);
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		if (cap_enter() != 0)
			_exit(2);
		if (eg_config_load_at(rootfd, c, b, l, &cfg, err,
		    sizeof(err)) != 0)
			_exit(3);
		if (cfg->nprograms != 1 || !cfg->programs[0].ident.valid)
			_exit(4);
		_exit(eg_config_program(cfg, &ident, "/elsewhere") != NULL ?
		    0 : 5);
	}
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "reload in capability mode: status %#x (3: load failed, 4: no "
	    "identity, 5: not found by identity)", status);
	(void)close(rootfd);
}

ATF_TC(store_be_identity_real);
ATF_TC_HEAD(store_be_identity_real, tc)
{
	atf_tc_set_md_var(tc, "descr", "the boot environment's identity in "
	    "the manifest is the root file system's type and source "
	    "(statfs(2) of \"/\"), not empty: a switch of boot environment "
	    "changes it");
}
ATF_TC_BODY(store_be_identity_real, tc)
{
	struct statfs sfs;
	char want[MFSNAMELEN + 1 + MNAMELEN];

	ATF_REQUIRE_EQ(0, statfs("/", &sfs));
	snprintf(want, sizeof(want), "%s:%s", sfs.f_fstypename,
	    sfs.f_mntfromname);
	ATF_CHECK_STREQ_MSG(want, eg_store_be(), "the identity a boot "
	    "environment switch changes");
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
	ATF_TP_ADD_TC(tp, store_assign_matches_config);
	ATF_TP_ADD_TC(tp, store_runner_matches_config);
	ATF_TP_ADD_TC(tp, store_second_guard_blocks);
	ATF_TP_ADD_TC(tp, store_resolve_follows_links);
	ATF_TP_ADD_TC(tp, store_reload_in_capmode);
	ATF_TP_ADD_TC(tp, store_be_identity_real);
	return (0);
}
