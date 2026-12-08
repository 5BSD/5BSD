/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * mapstatectl: verify, report, dump and load a libmapstate store
 * (mapped-state design rev 2.3, section 14; rev 1 section 15.2 step 6).
 *
 * Every command but load opens the store read-only with the tables the
 * store records (mapstate_open_stored(3)), so it needs no consumer's
 * schema and writes nothing.  load makes a new store from a dump, under a
 * staging name, and renames it into place once it is complete and
 * verified.  The store is named by the path of its directory; the tool
 * opens that directory's parent and then enters capability mode.
 */

#include <sys/param.h>
#include <sys/stat.h>

#include <capsicum_helpers.h>
#include <ctype.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <libgen.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sysexits.h>
#include <unistd.h>

#include <mapstate.h>

/*
 * A build under AddressSanitizer (the tests' sanitized tier) tells the
 * runtime before entering capability mode, so that a report needs no
 * file system or sysctl access it would no longer have.
 */
#if defined(__has_feature)
#if __has_feature(address_sanitizer)
#include <sanitizer/common_interface_defs.h>
#define	MAPSTATECTL_SANITIZED
#endif
#endif

#define	DUMP_MAGIC	"mapstate-dump 1"
#define	STAGING		".load"		/* load's staging suffix */
#define	EPOCH		".epoch"	/* the library's epoch file suffix */

/* Exit status 1: the store is damaged, refused, or would lose data. */
#define	EXIT_STORE	1

static bool	 wait_lock;
static bool	 allow_prev;		/* dump -p */
static int	 pfd = -1;
static char	*store;			/* the store's name in pfd */

static void __dead2
usage(void)
{

	fprintf(stderr,
	    "usage: mapstatectl [-w] verify path\n"
	    "       mapstatectl [-w] stat path\n"
	    "       mapstatectl [-pw] dump path\n"
	    "       mapstatectl load path\n");
	exit(EX_USAGE);
}

/* The exit status for an error number from libmapstate. */
static int
status_of(int error)
{

	switch (error) {
	case EINTEGRITY:
	case EFTYPE:
	case ESTALE:
		return (EXIT_STORE);
	case EWOULDBLOCK:
		return (EX_TEMPFAIL);
	case ENOENT:
		return (EX_NOINPUT);
	case ENOMEM:
		return (EX_OSERR);
	default:
		return (EX_SOFTWARE);
	}
}

static void __dead2
fail(int error, const char *what)
{
	const char *detail;

	detail = mapstate_errdetail();
	if (detail[0] != '\0')
		errx(status_of(error), "%s: %s: %s (%s)", store, what,
		    strerror(error), detail);
	errx(status_of(error), "%s: %s: %s", store, what, strerror(error));
}

/*
 * Open the parent of path, keep the store's name, limit the parent's
 * rights to what mapstate(3) needs for the command (L1b review 1 L-5),
 * and enter capability mode.
 */
static void
setup(const char *path, bool writer)
{
	cap_rights_t rights;
	char *p1, *p2, *dir, *base;

	if ((p1 = strdup(path)) == NULL || (p2 = strdup(path)) == NULL)
		err(EX_OSERR, "strdup");
	dir = dirname(p1);
	base = basename(p2);
	if (strcmp(base, "/") == 0 || strcmp(base, ".") == 0 ||
	    strcmp(base, "..") == 0)
		errx(EX_USAGE, "%s: not the path of a store", path);
	if ((store = strdup(base)) == NULL)
		err(EX_OSERR, "strdup");
	pfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (pfd < 0)
		err(EX_NOINPUT, "%s", dir);
	free(p1);
	free(p2);
	/* mapstate(3), "Opening": a read-only open's rights. */
	cap_rights_init(&rights, CAP_LOOKUP, CAP_CREATE, CAP_READ, CAP_WRITE,
	    CAP_PREAD, CAP_PWRITE, CAP_FTRUNCATE, CAP_FSTAT, CAP_FSTATFS,
	    CAP_FSYNC, CAP_MMAP_RW, CAP_FLOCK, CAP_FCNTL);
	/* load also makes, renames and removes; and looks names up. */
	if (writer)
		cap_rights_set(&rights, CAP_MKDIRAT, CAP_RENAMEAT_SOURCE,
		    CAP_RENAMEAT_TARGET, CAP_UNLINKAT, CAP_FSTATAT);
	if (caph_rights_limit(pfd, &rights) != 0)
		err(EX_OSERR, "cap_rights_limit");
	caph_cache_catpages();
#ifdef MAPSTATECTL_SANITIZED
	{
		__sanitizer_sandbox_arguments sargs;

		memset(&sargs, 0, sizeof(sargs));
		sargs.coverage_fd = -1;
		__sanitizer_sandbox_on_notify(&sargs);
	}
#endif
	if (caph_limit_stdio() != 0 || caph_enter() != 0)
		err(EX_OSERR, "capability mode");
}

static struct mapstate *
open_stored(const char *name)
{
	struct mapstate *ms;
	int rc;

	rc = mapstate_open_stored(pfd, name, MAPSTATE_O_RDONLY |
	    (wait_lock ? 0 : MAPSTATE_O_NOWAIT), &ms);
	if (rc == EWOULDBLOCK)
		errx(EX_TEMPFAIL, "%s: the store is open in another process "
		    "(-w waits for it)", name);
	if (rc != 0)
		fail(rc, "open");
	return (ms);
}

static const char *
kind_name(uint32_t kind)
{

	return (kind == MAPSTATE_FROZEN ? "frozen" : "live");
}

/* Verify a store; true if it passes.  quiet prints only a failure. */
static bool
verify_store(struct mapstate *ms, const char *name, bool quiet)
{
	struct mapstate_verify_report r;
	int rc;

	rc = mapstate_verify(ms, &r);
	if (rc != 0 && rc != EINTEGRITY)
		fail(rc, "verify");
	if (!quiet || rc != 0 || r.mvr_frozen_bad != 0)
		printf("%s: %s: reason %d errno %d page %ju txnid %ju; "
		    "tree pages %ju, free pages %ju, lost pages %ju, "
		    "entries %ju, frozen images failing their digest %u\n",
		    name, rc == 0 && r.mvr_frozen_bad == 0 ? "passes" :
		    "damaged", r.mvr_reason, r.mvr_errno,
		    (uintmax_t)r.mvr_pgno, (uintmax_t)r.mvr_txnid,
		    (uintmax_t)r.mvr_tree_pages, (uintmax_t)r.mvr_free_pages,
		    (uintmax_t)r.mvr_lost_pages, (uintmax_t)r.mvr_entries,
		    r.mvr_frozen_bad);
	return (rc == 0 && r.mvr_frozen_bad == 0);
}

static int
cmd_verify(void)
{
	struct mapstate *ms;
	bool ok;

	ms = open_stored(store);
	printf("%s: %s\n", store, mapstate_stored_verdict(ms));
	ok = verify_store(ms, store, false);
	(void)mapstate_close(ms);
	return (ok ? 0 : EXIT_STORE);
}

static int
cmd_stat(void)
{
	struct mapstate_table t;
	struct mapstate_stats st;
	struct mapstate *ms;
	uint64_t feat[3], entries, bytes;
	uint32_t i, n, depth;
	int rc, state;

	ms = open_stored(store);
	if ((rc = mapstate_stats(ms, &st)) != 0)
		fail(rc, "stats");
	for (i = 0; i < nitems(feat); i++)
		if ((rc = mapstate_features(ms, (int)i, &feat[i])) != 0)
			fail(rc, "features");
	printf("store %s\n", store);
	printf("verdict %s\n", mapstate_stored_verdict(ms));
	printf("features compat %#jx ro_compat %#jx incompat %#jx\n",
	    (uintmax_t)feat[MAPSTATE_F_COMPAT],
	    (uintmax_t)feat[MAPSTATE_F_RO_COMPAT],
	    (uintmax_t)feat[MAPSTATE_F_INCOMPAT]);
	printf("generation %ju file_bytes %ju pages_used %ju pages_free %ju "
	    "depth_max %u\n", (uintmax_t)st.st_generation,
	    (uintmax_t)st.st_file_bytes, (uintmax_t)st.st_pages_used,
	    (uintmax_t)st.st_pages_free, st.st_depth_max);
	printf("recovered_prev %ju weak_unordered %u crc_mismatch %ju "
	    "frozen_absent %ju\n", (uintmax_t)st.st_recovered_prev,
	    st.st_weak_unordered, (uintmax_t)st.st_crc_mismatch,
	    (uintmax_t)st.st_frozen_absent);
	n = mapstate_table_count(ms);
	for (i = 0; i < n; i++) {
		if ((rc = mapstate_table_info(ms, i, &t)) != 0 ||
		    (rc = mapstate_table_stats(ms, i, &entries, &depth,
		    &bytes)) != 0)
			fail(rc, "table");
		state = mapstate_table_state(ms, i);
		printf("table %s %s flags %#x entries %ju depth %u bytes %ju "
		    "%s\n", t.mt_name, kind_name(t.mt_kind), t.mt_flags,
		    (uintmax_t)entries, depth, (uintmax_t)bytes,
		    state == MAPSTATE_TS_OK ? "ok" : "absent");
	}
	(void)mapstate_close(ms);
	return (0);
}

static void
put_hex(const void *p, size_t len)
{
	const uint8_t *b = p;
	size_t i;

	if (len == 0) {
		putchar('-');
		return;
	}
	for (i = 0; i < len; i++)
		printf("%02x", b[i]);
}

static int
dump_record(const void *k, size_t kl, const void *v, size_t vl,
    void *arg __unused)
{

	put_hex(k, kl);
	putchar(' ');
	put_hex(v, vl);
	putchar('\n');
	return (ferror(stdout) ? EIO : 0);
}

static int
cmd_dump(void)
{
	struct mapstate_table t;
	struct mapstate_stats before, after;
	struct mapstate_view *v;
	struct mapstate *ms;
	uint64_t feat[3];
	uint8_t *src;
	size_t slen;
	uint32_t i, n;
	int rc;

	ms = open_stored(store);
	/*
	 * A store served from its previous snapshot (its latest one fails
	 * the verify) lacks the latest commit: a dump of it says so, and
	 * only with -p (L1b review 2 L-C).
	 */
	if ((rc = mapstate_stats(ms, &before)) != 0)
		fail(rc, "stats");
	if (before.st_recovered_prev != 0 && !allow_prev)
		errx(EXIT_STORE, "%s: the latest snapshot fails its verify; "
		    "the store opens on the previous one, which lacks the "
		    "last commit (-p dumps it)", store);
	if (before.st_recovered_prev != 0)
		warnx("%s: dumping the previous snapshot: the last commit is "
		    "not in this dump", store);
	n = mapstate_table_count(ms);
	for (i = 0; i < nitems(feat); i++)
		if ((rc = mapstate_features(ms, (int)i, &feat[i])) != 0)
			fail(rc, "features");
	/* Fail closed: an absent table cannot be carried over. */
	for (i = 0; i < n; i++)
		if (mapstate_table_state(ms, i) != MAPSTATE_TS_OK) {
			(void)mapstate_table_info(ms, i, &t);
			errx(EXIT_STORE, "%s: table %s is absent (stale, or "
			    "its frozen image failed its digest): a dump "
			    "would lose it", store, t.mt_name);
		}
	printf("%s\n", DUMP_MAGIC);
	printf("features %#jx %#jx %#jx\n", (uintmax_t)feat[MAPSTATE_F_COMPAT],
	    (uintmax_t)feat[MAPSTATE_F_RO_COMPAT],
	    (uintmax_t)feat[MAPSTATE_F_INCOMPAT]);
	for (i = 0; i < n; i++) {
		if ((rc = mapstate_table_info(ms, i, &t)) != 0)
			fail(rc, "table");
		printf("table %s %s %#x %u %u %u %u %ju %ju %#jx\n", t.mt_name,
		    kind_name(t.mt_kind), t.mt_flags, t.mt_key_min,
		    t.mt_key_max, t.mt_val_min, t.mt_val_max,
		    (uintmax_t)t.mt_max_entries,
		    (uintmax_t)t.mt_frozen_max_bytes, (uintmax_t)t.mt_feature);
	}
	slen = 0;
	rc = mapstate_source_get(ms, NULL, &slen);
	if (rc == ERANGE) {
		if ((src = malloc(slen)) == NULL)
			err(EX_OSERR, "malloc");
		if ((rc = mapstate_source_get(ms, src, &slen)) != 0)
			fail(rc, "source manifest");
		printf("source ");
		put_hex(src, slen);
		printf("\n");
		free(src);
	} else if (rc == 0)
		printf("source -\n");	/* recorded, and empty */
	else if (rc != ENOENT)
		fail(rc, "source manifest");

	if ((rc = mapstate_stats(ms, &before)) != 0)
		fail(rc, "stats");
	if ((rc = mapstate_view_alloc(ms, &v)) != 0)
		fail(rc, "view");
	for (i = 0; i < n; i++) {
		if ((rc = mapstate_table_info(ms, i, &t)) != 0)
			fail(rc, "table");
		printf("data %s\n", t.mt_name);
		if ((rc = mapstate_view_begin(v)) != 0)
			fail(rc, "view");
		rc = mapstate_iter(v, i, NULL, 0, dump_record, NULL);
		mapstate_view_end(v);
		if (rc != 0)
			fail(rc, t.mt_name);
	}
	mapstate_view_free(v);
	/* A record that failed its CRC is skipped by reads: refuse. */
	if ((rc = mapstate_stats(ms, &after)) != 0)
		fail(rc, "stats");
	if (after.st_crc_mismatch != before.st_crc_mismatch)
		errx(EXIT_STORE, "%s: %ju records failed their CRC: the dump "
		    "is incomplete", store,
		    (uintmax_t)(after.st_crc_mismatch -
		    before.st_crc_mismatch));
	printf("end\n");
	if (fflush(stdout) != 0 || ferror(stdout))
		err(EX_IOERR, "stdout");
	(void)mapstate_close(ms);
	return (0);
}

/* The parsed dump. */
struct ld_table {
	struct mapstate_table	 def;
	char			*name;
};

static size_t	 ld_lineno;

static void __dead2
bad_dump(const char *why)
{

	errx(EX_DATAERR, "dump line %zu: %s", ld_lineno, why);
}

/* Read a line without its newline; NULL at the end of input. */
static char *
ld_line(char **bufp, size_t *capp)
{
	ssize_t n;

	n = getline(bufp, capp, stdin);
	if (n < 0) {
		if (ferror(stdin))
			err(EX_IOERR, "stdin");
		return (NULL);
	}
	ld_lineno++;
	if (n > 0 && (*bufp)[n - 1] == '\n')
		(*bufp)[n - 1] = '\0';
	else
		bad_dump("no newline at the end");
	if (strlen(*bufp) != (size_t)n - 1)
		bad_dump("a NUL byte in a line");
	return (*bufp);
}

static int
hexval(int c)
{

	if (c >= '0' && c <= '9')
		return (c - '0');
	if (c >= 'a' && c <= 'f')
		return (c - 'a' + 10);
	return (-1);
}

/* Decode a hex field ("-" is empty) in place; its length. */
static size_t
unhex(char *s)
{
	uint8_t *out = (uint8_t *)s;
	size_t i, len;
	int hi, lo;

	if (strcmp(s, "-") == 0)
		return (0);
	len = strlen(s);
	if (len == 0 || len % 2 != 0)
		bad_dump("a field is not hex");
	for (i = 0; i < len / 2; i++) {
		hi = hexval((unsigned char)s[2 * i]);
		lo = hexval((unsigned char)s[2 * i + 1]);
		if (hi < 0 || lo < 0)
			bad_dump("a field is not hex");
		out[i] = (uint8_t)(hi << 4 | lo);
	}
	return (len / 2);
}

/*
 * A number as dump writes it, and only so (L1b review 1 L-1): a count in
 * decimal, a mask as "0" or "0x" and lower-case hex, without signs,
 * spaces or leading zeros.
 */
static uint64_t
number(const char *s, uint64_t max, bool mask)
{
	const char *d, *digits;
	char *end;
	uintmax_t v;
	int base;

	d = s;
	base = 10;
	digits = "0123456789";
	if (mask && strncmp(s, "0x", 2) == 0) {
		d = s + 2;
		base = 16;
		digits = "0123456789abcdef";
	}
	if (*d == '\0' || strspn(d, digits) != strlen(d) ||
	    (d[0] == '0' && (base == 16 || d[1] != '\0')) ||
	    (mask && base == 10 && strcmp(d, "0") != 0))
		bad_dump("a number is not written as dump writes it");
	errno = 0;
	v = strtoumax(d, &end, base);
	if (errno != 0 || *end != '\0' || v > max)
		bad_dump("a number is out of range");
	return ((uint64_t)v);
}

/* Split a line into at most n space-separated fields; their count. */
static size_t
fields(char *line, char **f, size_t n)
{
	size_t i;
	char *p;

	i = 0;
	while (i < n && (p = strsep(&line, " ")) != NULL)
		f[i++] = p;
	if (line != NULL)
		bad_dump("too many fields");
	return (i);
}

static void
ld_check(const char *what, int rc)
{

	if (rc == EINVAL || rc == EEXIST || rc == ENOSPC) {
		errx(EX_DATAERR, "dump line %zu: %s: %s (%s)", ld_lineno, what,
		    strerror(rc), mapstate_errdetail());
	}
	if (rc != 0)
		fail(rc, what);
}

/* load's staging store: its name and epoch file, while it exists. */
static char	 sname[NAME_MAX + 1], sepoch[NAME_MAX + 1];
static bool	 staged;

/* Remove a store directory load made: LMDB's two files, then it. */
static void
remove_dir(const char *name)
{
	int sfd;

	if ((sfd = openat(pfd, name, O_RDONLY | O_DIRECTORY |
	    O_CLOEXEC)) < 0)
		return;
	(void)unlinkat(sfd, "data.mdb", 0);
	(void)unlinkat(sfd, "lock.mdb", 0);
	(void)close(sfd);
	(void)unlinkat(pfd, name, AT_REMOVEDIR);
}

/*
 * At exit, a load that did not finish removes what it made: the
 * staging store, the library's ".new" build of it, its epoch file.
 */
static void
remove_staging(void)
{
	char nname[NAME_MAX + 1];

	if (!staged)
		return;
	remove_dir(sname);
	if (snprintf(nname, sizeof(nname), "%s.new", sname) <
	    (int)sizeof(nname))
		remove_dir(nname);
	(void)unlinkat(pfd, sepoch, 0);
}

static bool
exists(const char *name)
{
	struct stat sb;

	if (fstatat(pfd, name, &sb, AT_SYMLINK_NOFOLLOW) == 0)
		return (true);
	if (errno != ENOENT)
		err(EX_NOINPUT, "%s", name);
	return (false);
}

static int
cmd_load(void)
{
	char tepoch[NAME_MAX + 1];
	char *buf, *line, *f[11];
	struct mapstate_schema s;
	struct mapstate_frozen *fz;
	struct mapstate_txn *tx;
	struct ld_table *tabs;
	struct mapstate *ms;
	uint8_t *src;
	uint64_t feat[3], all;
	uint32_t ntabs, next, tid, oflags;
	size_t cap, nf, kl, vl, slen;
	bool have_src, verified;
	int rc;

	if (snprintf(sname, sizeof(sname), "%s%s", store, STAGING) >=
	    (int)sizeof(sname) ||
	    snprintf(sepoch, sizeof(sepoch), "%s%s", sname, EPOCH) >=
	    (int)sizeof(sepoch) ||
	    snprintf(tepoch, sizeof(tepoch), "%s%s", store, EPOCH) >=
	    (int)sizeof(tepoch))
		errx(EX_USAGE, "%s: the name is too long", store);
	if (exists(store) || exists(tepoch))
		errx(EX_CANTCREAT, "%s: a store or its epoch file exists; load "
		    "makes a new store only", store);
	if (exists(sname) || exists(sepoch))
		errx(EX_CANTCREAT, "%s: %s or %s is left from a load that did "
		    "not finish; remove them first", store, sname, sepoch);

	/* The header: magic, features, tables, the source manifest. */
	buf = NULL;
	cap = 0;
	if ((line = ld_line(&buf, &cap)) == NULL ||
	    strcmp(line, DUMP_MAGIC) != 0)
		bad_dump("not a mapstate dump (\"" DUMP_MAGIC "\")");
	if ((line = ld_line(&buf, &cap)) == NULL ||
	    fields(line, f, nitems(f)) != 4 || strcmp(f[0], "features") != 0)
		bad_dump("no features line");
	for (int i = 0; i < 3; i++)
		feat[i] = number(f[i + 1], UINT64_MAX, true);
	tabs = NULL;
	ntabs = 0;
	src = NULL;
	slen = 0;
	have_src = false;
	for (;;) {
		if ((line = ld_line(&buf, &cap)) == NULL)
			bad_dump("the dump ends before its data");
		nf = fields(line, f, nitems(f));
		if (strcmp(f[0], "table") == 0) {
			struct ld_table *t;

			if (nf != 11 || have_src)
				bad_dump("a bad table line");
			if (ntabs == UINT32_MAX ||
			    (tabs = reallocarray(tabs, ntabs + 1,
			    sizeof(*tabs))) == NULL)
				err(EX_OSERR, "tables");
			t = &tabs[ntabs++];
			memset(t, 0, sizeof(*t));
			if ((t->name = strdup(f[1])) == NULL)
				err(EX_OSERR, "strdup");
			t->def.mt_name = t->name;
			if (strcmp(f[2], "live") == 0)
				t->def.mt_kind = MAPSTATE_LIVE;
			else if (strcmp(f[2], "frozen") == 0)
				t->def.mt_kind = MAPSTATE_FROZEN;
			else
				bad_dump("a table kind is not live or frozen");
			t->def.mt_flags = (uint32_t)number(f[3], UINT32_MAX,
			    true);
			t->def.mt_key_min = (uint32_t)number(f[4], UINT32_MAX,
			    false);
			t->def.mt_key_max = (uint32_t)number(f[5], UINT32_MAX,
			    false);
			t->def.mt_val_min = (uint32_t)number(f[6], UINT32_MAX,
			    false);
			t->def.mt_val_max = (uint32_t)number(f[7], UINT32_MAX,
			    false);
			t->def.mt_max_entries = number(f[8], UINT64_MAX, false);
			t->def.mt_frozen_max_bytes = number(f[9], UINT64_MAX,
			    false);
			t->def.mt_feature = number(f[10], UINT64_MAX, true);
			continue;
		}
		if (strcmp(f[0], "source") == 0) {
			if (nf != 2 || have_src)
				bad_dump("a bad source line");
			slen = unhex(f[1]);
			if (slen > 0 && (src = malloc(slen)) == NULL)
				err(EX_OSERR, "malloc");
			if (slen > 0)
				memcpy(src, f[1], slen);
			have_src = true;
			continue;
		}
		if (strcmp(f[0], "data") == 0 || strcmp(f[0], "end") == 0)
			break;
		bad_dump("an unknown line");
	}

	/*
	 * The schema the dump states.  A table whose feature the store had
	 * not activated cannot be made again without activating it.
	 */
	all = feat[0] | feat[1] | feat[2];
	for (tid = 0; tid < ntabs; tid++)
		if ((tabs[tid].def.mt_feature & ~all) != 0)
			errx(EX_DATAERR, "table %s needs feature %#jx, which "
			    "the store had not activated: load cannot make "
			    "that table", tabs[tid].name,
			    (uintmax_t)tabs[tid].def.mt_feature);
	memset(&s, 0, sizeof(s));
	s.ms_name = sname;
	/*
	 * LAZY and DERIVED: load claims nothing about the dataset's sync
	 * property (no MAPSTATE_O_SYNC_CHECKED); the store is synced once,
	 * at its orderly close, before it is renamed into place.
	 */
	s.ms_flags = 0;
	s.ms_ntables = ntabs;
	if (ntabs > 0) {
		struct mapstate_table *defs;

		if ((defs = calloc(ntabs, sizeof(*defs))) == NULL)
			err(EX_OSERR, "calloc");
		for (tid = 0; tid < ntabs; tid++)
			defs[tid] = tabs[tid].def;
		s.ms_tables = defs;
	}
	s.ms_feat_compat = feat[MAPSTATE_F_COMPAT];
	s.ms_feat_ro_compat = feat[MAPSTATE_F_RO_COMPAT];
	s.ms_feat_incompat = feat[MAPSTATE_F_INCOMPAT];
	s.ms_readers = 1;
	s.ms_unclean_max = 1;
	s.ms_queue_max = 1;
	s.ms_source_max = slen;
	oflags = MAPSTATE_O_CREATE;
	if ((feat[MAPSTATE_F_RO_COMPAT] | feat[MAPSTATE_F_INCOMPAT]) != 0)
		oflags |= MAPSTATE_O_ACTIVATE;
	staged = true;
	if (atexit(remove_staging) != 0)
		err(EX_OSERR, "atexit");
	rc = mapstate_open(pfd, &s, oflags, &ms);
	if (rc == EINVAL && strstr(mapstate_errdetail(), "bad store name") !=
	    NULL)
		errx(EX_USAGE, "%s: too long for load's staging name %s and "
		    "the library's suffixes", store, sname);
	if (rc == EINVAL)
		errx(EX_DATAERR, "the dump's tables are not a valid schema: %s",
		    mapstate_errdetail());
	if (rc != 0)
		fail(rc, "create");

	/*
	 * The data: one transaction per table.  Every declared table has
	 * exactly one data section, in the order of the declarations, as
	 * dump writes them (L1b review 1 L-1).
	 */
	next = 0;
	while (strcmp(f[0], "data") == 0) {
		if (nf != 2 || next == ntabs ||
		    strcmp(f[1], tabs[next].name) != 0 ||
		    mapstate_table(ms, f[1], &tid) != 0 || tid != next)
			bad_dump("data for a table out of the declared order, "
			    "repeated, or not declared");
		next++;
		ld_check("begin", mapstate_txn_begin(ms, &tx));
		fz = NULL;
		if (tabs[tid].def.mt_kind == MAPSTATE_FROZEN)
			ld_check("frozen", mapstate_frozen_begin(tx, tid, &fz));
		for (;;) {
			if ((line = ld_line(&buf, &cap)) == NULL)
				bad_dump("the dump ends inside its data");
			nf = fields(line, f, nitems(f));
			if (strcmp(f[0], "data") == 0 ||
			    strcmp(f[0], "end") == 0)
				break;
			if (nf != 2)
				bad_dump("a record is not \"key value\"");
			kl = unhex(f[0]);
			vl = unhex(f[1]);
			if (fz != NULL)
				ld_check(tabs[tid].name, mapstate_frozen_add(fz,
				    f[0], kl, f[1], vl, 0));
			else
				ld_check(tabs[tid].name, mapstate_put(tx, tid,
				    f[0], kl, f[1], vl));
		}
		if (fz != NULL)
			ld_check("frozen", mapstate_frozen_commit(fz));
		ld_check("commit", mapstate_txn_commit(tx));
	}
	if (strcmp(f[0], "end") != 0 || nf != 1)
		bad_dump("no end line");
	if (next != ntabs)
		bad_dump("a declared table has no data section");
	if (ld_line(&buf, &cap) != NULL)
		bad_dump("lines after the end");
	if (have_src) {
		ld_check("begin", mapstate_txn_begin(ms, &tx));
		ld_check("source", mapstate_source_set(tx, src, slen));
		ld_check("commit", mapstate_txn_commit(tx));
	}
	if ((rc = mapstate_close(ms)) != 0)
		fail(rc, "close");

	/* Verify the staging store, then put it in place: data, then epoch. */
	ms = open_stored(sname);
	verified = verify_store(ms, sname, true);
	(void)mapstate_close(ms);
	if (!verified)
		errx(EXIT_STORE, "%s: the loaded store failed its verify; "
		    "nothing was put in place", store);
	/*
	 * The directory first: a store without its epoch file is refused
	 * (PRIMARY) or rebuilt (DERIVED), never taken for an empty one.
	 * From here on nothing is removed at exit.
	 */
	staged = false;
	if (renameat(pfd, sname, pfd, store) != 0)
		err(EX_CANTCREAT, "rename %s to %s (the verified store stays "
		    "as %s, with %s)", sname, store, sname, sepoch);
	/*
	 * Two renames are ordered on disk only by a sync between them (L1b
	 * review 1 M-1): without it the epoch's could reach the disk first,
	 * and a crash would leave an epoch file with no store beside it,
	 * which a consumer's create takes for an empty store.
	 */
	if (fsync(pfd) != 0)
		err(EX_IOERR, "fsync of the directory (%s is in place; %s "
		    "still to be renamed to %s)", store, sepoch, tepoch);
	if (renameat(pfd, sepoch, pfd, tepoch) != 0)
		err(EX_CANTCREAT, "rename %s to %s (rename it by hand to "
		    "finish the load)", sepoch, tepoch);
	if (fsync(pfd) != 0)
		err(EX_IOERR, "fsync of the directory");
	free(buf);
	free(src);
	return (0);
}

int
main(int argc, char *argv[])
{
	const char *cmd;
	int ch;

	while ((ch = getopt(argc, argv, "pw")) != -1) {
		switch (ch) {
		case 'p':
			allow_prev = true;
			break;
		case 'w':
			wait_lock = true;
			break;
		default:
			usage();
		}
	}
	argc -= optind;
	argv += optind;
	if (argc != 2)
		usage();
	cmd = argv[0];
	if (strcmp(cmd, "verify") != 0 && strcmp(cmd, "stat") != 0 &&
	    strcmp(cmd, "dump") != 0 && strcmp(cmd, "load") != 0)
		usage();
	if ((strcmp(cmd, "load") == 0 && wait_lock) ||
	    (strcmp(cmd, "dump") != 0 && allow_prev))
		usage();
	setup(argv[1], strcmp(cmd, "load") == 0);
	if (strcmp(cmd, "verify") == 0)
		return (cmd_verify());
	if (strcmp(cmd, "stat") == 0)
		return (cmd_stat());
	if (strcmp(cmd, "dump") == 0)
		return (cmd_dump());
	return (cmd_load());
}
