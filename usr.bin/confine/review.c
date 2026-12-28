/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * confine review and confine shell (confine-and-learning-mode.md 5.8,
 * slice CF2c handoff C4).
 *
 * review reads the sealed change set BSDConfine(8) hands over as a
 * read-only descriptor (Review) and prints a summary, the attention items,
 * the users and groups the session added or changed, then the changes
 * grouped by directory; --all adds the ephemeral names, which accept never
 * applies.  --json gives the same data.  --diff shows each named staged
 * file (every created and modified one when none is named) against the
 * host's file: text as a unified diff(1), anything else as sizes, hashes
 * and file(1)'s type.  Staged files come from the daemon one at a time
 * (ReviewOpen), read-only.
 *
 * Everything the session wrote is program-controlled text: names, diff
 * lines, file types and users-and-groups fields are printed only through
 * strvis(3) (VIS_CSTYLE | VIS_OCTAL), in the JSON output too, so a name
 * cannot carry a terminal escape or fake a review line.  libmagic reads a
 * staged file only in a child that has entered capability mode with that
 * one descriptor (5.8.3, L6).
 *
 * shell starts a session over the sealed view, read-only and with no
 * network (5.8.3): confine run with CONFINE_OPEN_F_SHELL and the base
 * session, running the caller's $SHELL (sh when unset).
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <fidl/bsd.confine.v1/c/bsd.h>
#include <fidl/bsd/runtime_c.h>
#include <getopt.h>
#include <libgen.h>
#include <magic.h>
#include <paths.h>
#include <sha256.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sysexits.h>
#include <unistd.h>
#include <vis.h>

#include "confine_changes.h"
#include "confine_cli.h"

extern char **environ;

#define	CF_VIS		(VIS_CSTYLE | VIS_OCTAL)
/* Bytes read to tell text from binary (diff(1) reads no more to decide). */
#define	CF_TEXT_PROBE	8192

static const char *const cf_state_names[] = { "running", "ended", "aborted" };

struct cf_rec {
	struct cf_change r_ch;
	char		*r_path;
	char		*r_origin;
};

struct cf_set {
	struct cf_rec	*s_v;
	size_t		 s_n, s_cap;
};

struct cf_review_call {
	bool		 done;
	int		 error;		/* transport */
	uint32_t	 status;	/* the daemon's errno */
	int		 fd;
	uint32_t	 flags;
	uint32_t	 state;
};

/* A name or a line, encoded for output; the result is static. */
static const char *
cf_enc(const char *s)
{
	static char *buf;
	static size_t cap;
	size_t need;

	need = 4 * strlen(s) + 1;
	if (need > cap) {
		free(buf);
		if ((buf = malloc(need)) == NULL)
			err(EX_OSERR, "malloc");
		cap = need;
	}
	(void)strnvis(buf, cap, s, CF_VIS | VIS_TAB | VIS_NL);
	return (buf);
}

/* A JSON string holding the vis(3) encoding of s (or null). */
static void
cf_json_str(FILE *fp, const char *s)
{
	const char *e;

	if (s == NULL) {
		fputs("null", fp);
		return;
	}
	fputc('"', fp);
	for (e = cf_enc(s); *e != '\0'; e++) {
		if (*e == '"' || *e == '\\')
			fputc('\\', fp);
		fputc(*e, fp);
	}
	fputc('"', fp);
}

static void
cf_review_cb(void *ctx, int error,
    struct bsd_confine_v1_Confine_Review_Result *v)
{
	struct cf_review_call *c = ctx;

	c->done = true;
	c->error = error;
	if (error != 0)
		return;
	if (v == NULL)
		c->error = EPROTO;
	else if (v->tag == bsd_confine_v1_Confine_Review_Result_err_tag)
		c->status = v->value.err;
	else if (v->tag == bsd_confine_v1_Confine_Review_Result_response_tag) {
		c->fd = fidl_bsd_take_fd(&v->value.response.changes);
		c->flags = v->value.response.flags;
		c->state = v->value.response.state;
	} else
		c->error = EPROTO;
}

static void
cf_review_open_cb(void *ctx, int error,
    struct bsd_confine_v1_Confine_ReviewOpen_Result *v)
{
	struct cf_review_call *c = ctx;

	c->done = true;
	c->error = error;
	if (error != 0)
		return;
	if (v == NULL)
		c->error = EPROTO;
	else if (v->tag == bsd_confine_v1_Confine_ReviewOpen_Result_err_tag)
		c->status = v->value.err;
	else if (v->tag ==
	    bsd_confine_v1_Confine_ReviewOpen_Result_response_tag)
		c->fd = fidl_bsd_take_fd(&v->value.response.file);
	else
		c->error = EPROTO;
}

/* The staged file at path, read-only; -1 with errno. */
static int
cf_staged_open(const char *sid, const char *path)
{
	struct bsd_confine_v1_ConfineReviewOpenRequest q;
	struct cf_review_call c;
	uint32_t txid;
	int error;

	memset(&c, 0, sizeof(c));
	c.fd = -1;
	q.sid = sid;
	q.sid_size = strlen(sid);
	q.path = path;
	q.path_size = strlen(path);
	error = bsd_confine_v1_Confine_ReviewOpen(cf_conn, &q,
	    cf_review_open_cb, &c, &txid);
	if (error == 0)
		error = cf_wait_flag(&c.done);
	if (error == 0)
		error = c.error != 0 ? c.error : (int)c.status;
	if (error != 0) {
		if (c.fd >= 0)
			(void)close(c.fd);
		errno = error;
		return (-1);
	}
	return (c.fd);
}

static int
cf_collect(void *arg, const struct cf_change *ch)
{
	struct cf_set *s = arg;
	struct cf_rec *r, *nv;

	if (s->s_n == s->s_cap) {
		nv = reallocarray(s->s_v, s->s_cap * 2 + 64, sizeof(*nv));
		if (nv == NULL)
			return (errno);
		s->s_v = nv;
		s->s_cap = s->s_cap * 2 + 64;
	}
	r = &s->s_v[s->s_n];
	r->r_ch = *ch;
	r->r_path = strdup(ch->ch_path);
	r->r_origin = ch->ch_origin != NULL ? strdup(ch->ch_origin) : NULL;
	if (r->r_path == NULL || (ch->ch_origin != NULL &&
	    r->r_origin == NULL)) {
		free(r->r_path);
		free(r->r_origin);
		return (ENOMEM);
	}
	r->r_ch.ch_path = r->r_path;
	r->r_ch.ch_origin = r->r_origin;
	s->s_n++;
	return (0);
}

static bool
cf_is_created(const struct cf_change *ch)
{

	return (ch->ch_kind == CF_CH_CREATED ||
	    (ch->ch_kind == CF_CH_SQLITE && !ch->ch_hasbase));
}

static bool
cf_is_modified(const struct cf_change *ch)
{

	return (ch->ch_kind == CF_CH_MODIFIED || ch->ch_kind == CF_CH_META ||
	    (ch->ch_kind == CF_CH_SQLITE && ch->ch_hasbase));
}

static bool
cf_attention(const struct cf_change *ch)
{

	/* Accept never applies an ephemeral name: no item (review 1, L4). */
	return ((ch->ch_classes & CF_AC_ATTENTION) != 0 &&
	    (ch->ch_classes & CF_AC_EPHEMERAL) == 0);
}

static bool
cf_ephemeral(const struct cf_change *ch)
{

	return ((ch->ch_classes & CF_AC_EPHEMERAL) != 0);
}

/* Class names, comma-separated, into buf. */
static void
cf_class_list(uint32_t classes, char *buf, size_t len)
{
	uint32_t bit;
	size_t o;

	buf[0] = '\0';
	o = 0;
	for (bit = 1; bit != 0 && bit <= CF_AC_ALL; bit <<= 1)
		if ((classes & bit) != 0 && o < len)
			o += snprintf(buf + o, len - o, "%s%s", o > 0 ? "," :
			    "", cf_class_name(bit));
}

/*
 * The users and groups (rev 1 5.8.2): /etc/passwd and /etc/group of the
 * host against the staged ones, as lines.  Fields are program-controlled
 * text and are only ever printed encoded.
 */
struct cf_ent {
	char	*e_name;
	char	*e_line;
	char	**e_f;		/* the fields */
	int	 e_nf;
};

struct cf_ents {
	struct cf_ent	*v;
	size_t		 n;
};

static void
cf_ents_free(struct cf_ents *es)
{
	size_t i;

	for (i = 0; i < es->n; i++) {
		free(es->v[i].e_line);
		free(es->v[i].e_f);
	}
	free(es->v);
	es->v = NULL;
	es->n = 0;
}

/* Parse a colon-separated file; comments and blank lines skipped. */
static int
cf_ents_read(FILE *fp, struct cf_ents *es)
{
	struct cf_ent *nv, *e;
	char *line, *p, *f;
	size_t cap;
	ssize_t n;
	int nf;

	line = NULL;
	cap = 0;
	while ((n = getline(&line, &cap, fp)) > 0) {
		if (line[n - 1] == '\n')
			line[--n] = '\0';
		if (line[0] == '#' || line[0] == '\0' ||
		    strlen(line) != (size_t)n)
			continue;
		if ((nv = reallocarray(es->v, es->n + 1, sizeof(*nv))) ==
		    NULL)
			goto fail;
		es->v = nv;
		e = &es->v[es->n];
		memset(e, 0, sizeof(*e));
		if ((e->e_line = strdup(line)) == NULL)
			goto fail;
		for (nf = 1, p = e->e_line; *p != '\0'; p++)
			nf += *p == ':';
		if ((e->e_f = calloc((size_t)nf, sizeof(*e->e_f))) == NULL) {
			free(e->e_line);
			goto fail;
		}
		p = e->e_line;
		while ((f = strsep(&p, ":")) != NULL)
			e->e_f[e->e_nf++] = f;
		e->e_name = e->e_f[0];
		es->n++;
	}
	free(line);
	return (ferror(fp) ? EIO : 0);
fail:
	free(line);
	return (ENOMEM);
}

static const struct cf_ent *
cf_ents_find(const struct cf_ents *es, const char *name)
{
	size_t i;

	for (i = 0; i < es->n; i++)
		if (strcmp(es->v[i].e_name, name) == 0)
			return (&es->v[i]);
	return (NULL);
}

/* Whether name is in a group's comma-separated member list (field 3). */
static bool
cf_member(const struct cf_ent *g, const char *name)
{
	const char *m, *c;
	size_t len;

	if (g->e_nf < 4)
		return (false);
	len = strlen(name);
	for (m = g->e_f[3]; *m != '\0'; m = *c == ',' ? c + 1 : c) {
		c = strchrnul(m, ',');
		if ((size_t)(c - m) == len && strncmp(m, name, len) == 0)
			return (true);
	}
	return (false);
}

struct cf_lines {
	char	**v;
	size_t	 n;
};

static void
cf_line_add(struct cf_lines *l, const char *fmt, ...) __printflike(2, 3);

static void
cf_line_add(struct cf_lines *l, const char *fmt, ...)
{
	char **nv;
	va_list ap;

	if ((nv = reallocarray(l->v, l->n + 1, sizeof(*nv))) == NULL)
		err(EX_OSERR, "malloc");
	l->v = nv;
	va_start(ap, fmt);
	if (vasprintf(&l->v[l->n], fmt, ap) < 0)
		err(EX_OSERR, "malloc");
	va_end(ap);
	l->n++;
}

/* The host's file and the staged one, both parsed; 0 or the errno. */
static int
cf_ents_pair(const char *sid, const char *path, struct cf_ents *host,
    struct cf_ents *staged)
{
	FILE *fp;
	int fd, error;

	memset(host, 0, sizeof(*host));
	memset(staged, 0, sizeof(*staged));
	if ((fd = cf_staged_open(sid, path)) < 0)
		return (errno);
	if ((fp = fdopen(fd, "r")) == NULL) {
		error = errno;
		(void)close(fd);
		return (error);
	}
	error = cf_ents_read(fp, staged);
	(void)fclose(fp);
	if (error != 0)
		return (error);
	/* The host's file as the caller may read it (both are 0644). */
	if ((fp = fopen(path, "re")) != NULL) {
		error = cf_ents_read(fp, host);
		(void)fclose(fp);
	} else if (errno != ENOENT)
		error = errno;
	return (error);
}

static void
cf_users_groups(const char *sid, const struct cf_set *set,
    struct cf_lines *out)
{
	struct cf_ents hp, sp, hg, sg;
	const struct cf_ent *a, *b;
	bool passwd, group;
	size_t i, j;
	int error;

	passwd = group = false;
	for (i = 0; i < set->s_n; i++) {
		if (!set->s_v[i].r_ch.ch_hashed)
			continue;
		passwd |= strcmp(set->s_v[i].r_path, "/etc/passwd") == 0;
		group |= strcmp(set->s_v[i].r_path, "/etc/group") == 0;
	}
	if (passwd) {
		if ((error = cf_ents_pair(sid, "/etc/passwd", &hp,
		    &sp)) != 0)
			cf_line_add(out, "/etc/passwd: %s", strerror(error));
		for (i = 0; error == 0 && i < sp.n; i++) {
			b = &sp.v[i];
			if (b->e_nf < 7)
				continue;
			a = cf_ents_find(&hp, b->e_name);
			if (a == NULL)
				cf_line_add(out, "new user %s uid %s gid %s "
				    "home %s shell %s", b->e_f[0], b->e_f[2],
				    b->e_f[3], b->e_f[5], b->e_f[6]);
			else if (strcmp(a->e_line, b->e_line) != 0)
				cf_line_add(out, "user %s changed: uid %s gid "
				    "%s home %s shell %s", b->e_f[0],
				    b->e_f[2], b->e_f[3], b->e_f[5],
				    b->e_f[6]);
		}
		for (i = 0; error == 0 && i < hp.n; i++)
			if (cf_ents_find(&sp, hp.v[i].e_name) == NULL)
				cf_line_add(out, "user %s removed",
				    hp.v[i].e_name);
		cf_ents_free(&hp);
		cf_ents_free(&sp);
	}
	if (group) {
		if ((error = cf_ents_pair(sid, "/etc/group", &hg, &sg)) != 0)
			cf_line_add(out, "/etc/group: %s", strerror(error));
		for (i = 0; error == 0 && i < sg.n; i++) {
			b = &sg.v[i];
			if (b->e_nf < 4)
				continue;
			a = cf_ents_find(&hg, b->e_name);
			if (a == NULL) {
				cf_line_add(out, "new group %s gid %s members "
				    "%s", b->e_f[0], b->e_f[2], b->e_f[3]);
				continue;
			}
			if (a->e_nf >= 3 && strcmp(a->e_f[2], b->e_f[2]) != 0)
				cf_line_add(out, "group %s gid %s (was %s)",
				    b->e_f[0], b->e_f[2], a->e_f[2]);
			/* Members added, then members removed. */
			{
				char *m, *list;

				if ((list = strdup(b->e_f[3])) == NULL)
					err(EX_OSERR, "strdup");
				for (char *p = list; (m = strsep(&p, ",")) !=
				    NULL;)
					if (*m != '\0' && !cf_member(a, m))
						cf_line_add(out, "user %s "
						    "added to group %s", m,
						    b->e_f[0]);
				free(list);
				if (a->e_nf < 4)
					continue;
				if ((list = strdup(a->e_f[3])) == NULL)
					err(EX_OSERR, "strdup");
				for (char *p = list; (m = strsep(&p, ",")) !=
				    NULL;)
					if (*m != '\0' && !cf_member(b, m))
						cf_line_add(out, "user %s "
						    "removed from group %s",
						    m, b->e_f[0]);
				free(list);
			}
		}
		for (j = 0; error == 0 && j < hg.n; j++)
			if (cf_ents_find(&sg, hg.v[j].e_name) == NULL)
				cf_line_add(out, "group %s removed",
				    hg.v[j].e_name);
		cf_ents_free(&hg);
		cf_ents_free(&sg);
	}
}

static int
cf_dir_cmp(const void *x, const void *y)
{
	const struct cf_rec *a = x, *b = y;

	return (strcmp(a->r_path, b->r_path));
}

static void
cf_print_text(const char *sid, uint32_t state, bool sealed,
    struct cf_set *set, const struct cf_lines *ug, bool all)
{
	char classes[256], dir[PATH_MAX], last[PATH_MAX];
	const struct cf_change *ch;
	size_t i, nc, nm, nd, nr, na;
	const char *slash;

	nc = nm = nd = nr = na = 0;
	for (i = 0; i < set->s_n; i++) {
		ch = &set->s_v[i].r_ch;
		if (cf_ephemeral(ch) || ch->ch_kind == CF_CH_NOTICE) {
			na += cf_attention(ch);
			continue;
		}
		nc += cf_is_created(ch);
		nm += cf_is_modified(ch);
		nd += ch->ch_kind == CF_CH_DELETED;
		nr += ch->ch_kind == CF_CH_REDIRECT;
		na += cf_attention(ch);
	}
	printf("confine: session %s (%s)%s\n", sid,
	    state < nitems(cf_state_names) ? cf_state_names[state] : "?",
	    sealed ? "" : ", NOT SEALED: it cannot be accepted");
	printf("confine: %zu created, %zu modified, %zu deleted, %zu "
	    "renamed; %zu items need attention\n", nc, nm, nd, nr, na);
	if (na > 0) {
		printf("attention:\n");
		for (i = 0; i < set->s_n; i++) {
			ch = &set->s_v[i].r_ch;
			if (!cf_attention(ch))
				continue;
			cf_class_list(ch->ch_classes & CF_AC_ATTENTION,
			    classes, sizeof(classes));
			printf("  %-8s %-16s %-9s %s\n",
			    (ch->ch_classes & CF_AC_CRITICAL) != 0 ?
			    "critical" : "warn", classes,
			    ch->ch_kind == CF_CH_NOTICE && ch->ch_origin !=
			    NULL ? ch->ch_origin :
			    cf_change_kind_name(ch->ch_kind),
			    cf_enc(ch->ch_path));
		}
	}
	if (ug->n > 0) {
		printf("users and groups:\n");
		for (i = 0; i < ug->n; i++)
			printf("  %s\n", cf_enc(ug->v[i]));
	}
	qsort(set->s_v, set->s_n, sizeof(*set->s_v), cf_dir_cmp);
	last[0] = '\0';
	for (i = 0; i < set->s_n; i++) {
		ch = &set->s_v[i].r_ch;
		if (ch->ch_kind == CF_CH_NOTICE ||
		    (cf_ephemeral(ch) && !all))
			continue;
		if ((slash = strrchr(ch->ch_path, '/')) == NULL)
			continue;	/* the reader refuses these */
		(void)snprintf(dir, sizeof(dir), "%.*s",
		    slash == ch->ch_path ? 1 : (int)(slash - ch->ch_path),
		    ch->ch_path);
		if (strcmp(dir, last) != 0) {
			if (last[0] == '\0')
				printf("changes:\n");
			printf("  %s:\n", cf_enc(dir));
			(void)strlcpy(last, dir, sizeof(last));
		}
		printf("    %-9s %s", cf_change_kind_name(ch->ch_kind),
		    cf_enc(slash + 1));
		if (ch->ch_kind == CF_CH_REDIRECT && ch->ch_origin != NULL)
			printf(" (from %s)", cf_enc(ch->ch_origin));
		if (cf_ephemeral(ch))
			printf(" (ephemeral: not applied)");
		printf("\n");
	}
}

/* The summary counts (text and JSON). */
struct cf_counts {
	size_t	created, modified, deleted, renamed, attention;
};

static void
cf_count(const struct cf_set *set, struct cf_counts *n)
{
	const struct cf_change *ch;
	size_t i;

	memset(n, 0, sizeof(*n));
	for (i = 0; i < set->s_n; i++) {
		ch = &set->s_v[i].r_ch;
		n->attention += cf_attention(ch);
		if (cf_ephemeral(ch) || ch->ch_kind == CF_CH_NOTICE)
			continue;
		n->created += cf_is_created(ch);
		n->modified += cf_is_modified(ch);
		n->deleted += ch->ch_kind == CF_CH_DELETED;
		n->renamed += ch->ch_kind == CF_CH_REDIRECT;
	}
}

static void
cf_print_json(const char *sid, uint32_t state, bool sealed,
    const struct cf_set *set, const struct cf_lines *ug, bool all)
{
	struct cf_counts cnt;
	const struct cf_change *ch;
	uint32_t bit;
	size_t i, k;
	bool first;
	char hex[65];

	printf("{\"sid\":");
	cf_json_str(stdout, sid);
	cf_count(set, &cnt);
	printf(",\"state\":\"%s\",\"sealed\":%s,\"encoding\":\"vis\","
	    "\"summary\":{\"created\":%zu,\"modified\":%zu,\"deleted\":%zu,"
	    "\"renamed\":%zu,\"attention\":%zu},\"changes\":[",
	    state < nitems(cf_state_names) ? cf_state_names[state] : "unknown",
	    sealed ? "true" : "false", cnt.created, cnt.modified, cnt.deleted,
	    cnt.renamed, cnt.attention);
	first = true;
	for (i = 0; i < set->s_n; i++) {
		ch = &set->s_v[i].r_ch;
		if (cf_ephemeral(ch) && !all)
			continue;
		printf("%s{\"kind\":\"%s\",\"path\":", first ? "" : ",",
		    cf_change_kind_name(ch->ch_kind));
		first = false;
		cf_json_str(stdout, ch->ch_path);
		printf(",\"origin\":");
		cf_json_str(stdout, ch->ch_origin);
		if (ch->ch_hashed) {
			for (k = 0; k < sizeof(ch->ch_sha256); k++)
				(void)snprintf(hex + 2 * k, 3, "%02x",
				    ch->ch_sha256[k]);
			printf(",\"sha256\":\"%s\"", hex);
		}
		if (ch->ch_hasattr)
			printf(",\"mode\":\"%04o\",\"uid\":%u,\"gid\":%u,"
			    "\"flags\":%u", (unsigned)(ch->ch_mode & ALLPERMS),
			    (unsigned)ch->ch_uid, (unsigned)ch->ch_gid,
			    (unsigned)ch->ch_flags);
		printf(",\"critical\":%s,\"classes\":[",
		    (ch->ch_classes & CF_AC_CRITICAL) != 0 ? "true" : "false");
		k = 0;
		for (bit = 1; bit != 0 && bit <= CF_AC_ALL; bit <<= 1)
			if ((ch->ch_classes & bit) != 0)
				printf("%s\"%s\"", k++ > 0 ? "," : "",
				    cf_class_name(bit));
		printf("]}");
	}
	printf("],\"users_groups\":[");
	for (i = 0; i < ug->n; i++) {
		printf("%s", i > 0 ? "," : "");
		cf_json_str(stdout, ug->v[i]);
	}
	printf("]}\n");
}

/*
 * file(1)'s type of one staged file: libmagic in a child that has loaded
 * its database, limited the descriptor to reading and entered capability
 * mode.  The answer is program-controlled text (it quotes the file).
 */
static void
cf_file_type(int fd, char *out, size_t len)
{
	cap_rights_t rights;
	const char *t;
	magic_t m;
	ssize_t n;
	size_t got;
	pid_t pid;
	int p[2], status, dn;

	(void)strlcpy(out, "unknown", len);
	if (pipe2(p, O_CLOEXEC) != 0)
		return;
	if ((pid = fork()) < 0) {
		(void)close(p[0]);
		(void)close(p[1]);
		return;
	}
	if (pid == 0) {
		/*
		 * Only the staged file (3) and the answer pipe (4) stay: not
		 * the connection to BSDConfine, the terminal or any other
		 * descriptor the CLI holds (review 1, M2).
		 */
		int a, b;

		/* Above 4 first, so neither dup2 below overwrites the other. */
		if ((a = fcntl(fd, F_DUPFD, 5)) < 0 ||
		    (b = fcntl(p[1], F_DUPFD, 5)) < 0 ||
		    (dn = open(_PATH_DEVNULL, O_RDWR)) < 0 ||
		    (dn = fcntl(dn, F_DUPFD, 5)) < 0 ||
		    dup2(a, 3) < 0 || dup2(b, 4) < 0 ||
		    dup2(dn, STDIN_FILENO) < 0 || dup2(dn, STDOUT_FILENO) < 0 ||
		    dup2(dn, STDERR_FILENO) < 0)
			_exit(1);
		closefrom(5);
		if ((m = magic_open(MAGIC_NONE)) == NULL ||
		    magic_load(m, NULL) != 0)
			_exit(1);
		if (cap_rights_limit(3, cap_rights_init(&rights, CAP_READ,
		    CAP_SEEK, CAP_FSTAT)) != 0 || cap_rights_limit(4,
		    cap_rights_init(&rights, CAP_WRITE)) != 0 ||
		    cap_rights_limit(STDIN_FILENO, cap_rights_init(&rights)) !=
		    0 || cap_rights_limit(STDOUT_FILENO,
		    cap_rights_init(&rights)) != 0 ||
		    cap_rights_limit(STDERR_FILENO, cap_rights_init(&rights)) !=
		    0 || cap_enter() != 0)
			_exit(1);
		if ((t = magic_descriptor(m, 3)) == NULL)
			_exit(1);
		(void)write(4, t, strlen(t));
		_exit(0);
	}
	(void)close(p[1]);
	got = 0;
	while (got + 1 < len && (n = read(p[0], out + got,
	    len - 1 - got)) > 0)
		got += (size_t)n;
	out[got] = '\0';
	(void)close(p[0]);
	while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
		;
	if (got == 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
		(void)strlcpy(out, "unknown", len);
}

/* Whether the first CF_TEXT_PROBE bytes hold no NUL. */
static bool
cf_is_text(int fd)
{
	char buf[CF_TEXT_PROBE];
	ssize_t n;

	n = pread(fd, buf, sizeof(buf), 0);
	return (n >= 0 && memchr(buf, '\0', (size_t)n) == NULL);
}

/* Copy all of fd, from its start, to out; 0 or the errno. */
static int
cf_copy_fd(int fd, int out)
{
	char buf[64 * 1024];
	ssize_t n, w, off;

	if (lseek(fd, 0, SEEK_SET) != 0)
		return (errno);
	for (;;) {
		if ((n = read(fd, buf, sizeof(buf))) < 0) {
			if (errno == EINTR)
				continue;
			return (errno);
		}
		if (n == 0)
			return (0);
		for (off = 0; off < n; off += w)
			if ((w = write(out, buf + off, (size_t)(n - off))) < 0) {
				if (errno != EINTR)
					return (errno);
				w = 0;
			}
	}
}

/* Copy fd to a new temporary file; its name in path. */
static int
cf_copy_tmp(int fd, char *path, size_t len)
{
	const char *tmpdir;
	int out, error;

	if ((tmpdir = getenv("TMPDIR")) == NULL || tmpdir[0] == '\0')
		tmpdir = _PATH_TMP;
	if (snprintf(path, len, "%s/confine-review.XXXXXXXX", tmpdir) >=
	    (int)len)
		return (ENAMETOOLONG);
	if ((out = mkstemp(path)) < 0)
		return (errno);
	if ((error = cf_copy_fd(fd, out)) == 0 && close(out) != 0)
		error = errno;
	else if (error != 0)
		(void)close(out);
	if (error != 0)
		(void)unlink(path);
	return (error);
}

/*
 * An anonymous copy of the staged file fd for the file(1) helper, or -1.
 * A descriptor BSDConfine hands over arrives close-on-fork, locked: the
 * copy libchannel sends is CAP_CLOFORK_LOCKED, and a receive installs the
 * sender's state (a dup keeps it too).  So a forked helper never has it
 * (its F_DUPFD was EBADF); it gets this process's own copy of the bytes.
 */
static int
cf_staged_copy(int fd)
{
	int mfd;

	if ((mfd = memfd_create("confine-review", MFD_CLOEXEC)) < 0)
		return (-1);
	if (cf_copy_fd(fd, mfd) != 0 || lseek(mfd, 0, SEEK_SET) != 0) {
		(void)close(mfd);
		return (-1);
	}
	return (mfd);
}

/*
 * diff -u of the host's file against the staged copy, every output line
 * encoded.  The host's file is read as the caller; a created name is
 * compared with /dev/null.
 */
static void
cf_diff_text(const char *path, bool created, const char *tmp)
{
	char *args[10], *line, la[PATH_MAX + 16], lb[PATH_MAX + 16];
	posix_spawn_file_actions_t fa;
	size_t cap;
	ssize_t n;
	FILE *fp;
	pid_t pid;
	int p[2], status, error;

	/* Raw here: every line diff prints is encoded below (review 1, L6). */
	(void)snprintf(la, sizeof(la), "host %s", path);
	(void)snprintf(lb, sizeof(lb), "staged %s", path);
	args[0] = __DECONST(char *, "diff");
	args[1] = __DECONST(char *, "-u");
	args[2] = __DECONST(char *, "-L");
	args[3] = la;
	args[4] = __DECONST(char *, "-L");
	args[5] = lb;
	args[6] = __DECONST(char *, "--");
	args[7] = __DECONST(char *, created ? _PATH_DEVNULL : path);
	args[8] = __DECONST(char *, tmp);
	args[9] = NULL;
	if (pipe2(p, O_CLOEXEC) != 0)
		err(EX_OSERR, "pipe");
	posix_spawn_file_actions_init(&fa);
	posix_spawn_file_actions_adddup2(&fa, p[1], STDOUT_FILENO);
	posix_spawn_file_actions_adddup2(&fa, p[1], STDERR_FILENO);
	error = posix_spawnp(&pid, "diff", &fa, NULL, args, environ);
	posix_spawn_file_actions_destroy(&fa);
	(void)close(p[1]);
	if (error != 0) {
		(void)close(p[0]);
		warnc(error, "diff");
		return;
	}
	if ((fp = fdopen(p[0], "r")) == NULL)
		err(EX_OSERR, "fdopen");
	line = NULL;
	cap = 0;
	while ((n = getline(&line, &cap, fp)) > 0) {
		if (line[n - 1] == '\n')
			line[n - 1] = '\0';
		/* The line may hold NUL bytes: encode what precedes one. */
		printf("%s\n", cf_enc(line));
	}
	free(line);
	(void)fclose(fp);
	while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
		;
	if (!WIFEXITED(status) || WEXITSTATUS(status) > 1)
		warnx("diff %s: failed", cf_enc(path));
}

static void
cf_hash_fd(int fd, char hex[65])
{
	unsigned char buf[64 * 1024], h[32];
	SHA256_CTX ctx;
	ssize_t n;
	size_t i;

	SHA256_Init(&ctx);
	if (lseek(fd, 0, SEEK_SET) == 0)
		while ((n = read(fd, buf, sizeof(buf))) > 0)
			SHA256_Update(&ctx, buf, (size_t)n);
	SHA256_Final(h, &ctx);
	for (i = 0; i < sizeof(h); i++)
		(void)snprintf(hex + 2 * i, 3, "%02x", h[i]);
}

static void
cf_diff_one(const char *sid, const struct cf_change *ch)
{
	char tmp[PATH_MAX], type[512], hhost[65], hstaged[65];
	struct stat hst, sst;
	int fd, hfd, cfd, error;
	bool created;

	created = cf_is_created(ch);
	printf("--- %s %s\n", cf_change_kind_name(ch->ch_kind),
	    cf_enc(ch->ch_path));
	if ((fd = cf_staged_open(sid, ch->ch_path)) < 0) {
		printf("    staged file: %s\n", strerror(errno));
		return;
	}
	/* The host's file: no link followed, and only a regular file (L7). */
	hfd = created ? -1 : open(ch->ch_path, O_RDONLY | O_NONBLOCK |
	    O_NOFOLLOW | O_CLOEXEC);
	if (hfd >= 0 && (fstat(hfd, &hst) != 0 || !S_ISREG(hst.st_mode))) {
		(void)close(hfd);
		hfd = -1;
		errno = EFTYPE;
	}
	if (cf_is_text(fd) && (hfd < 0 ? created : cf_is_text(hfd))) {
		if ((error = cf_copy_tmp(fd, tmp, sizeof(tmp))) != 0)
			printf("    staged copy: %s\n", strerror(error));
		else {
			cf_diff_text(ch->ch_path, created, tmp);
			(void)unlink(tmp);
		}
	} else {
		if ((cfd = cf_staged_copy(fd)) >= 0) {
			cf_file_type(cfd, type, sizeof(type));
			(void)close(cfd);
		} else
			(void)strlcpy(type, "unknown", sizeof(type));
		cf_hash_fd(fd, hstaged);
		(void)fstat(fd, &sst);
		printf("    staged: %jd bytes, sha256 %s, %s\n",
		    (intmax_t)sst.st_size, hstaged, cf_enc(type));
		if (hfd >= 0 && fstat(hfd, &hst) == 0 &&
		    S_ISREG(hst.st_mode)) {
			cf_file_type(hfd, type, sizeof(type));
			cf_hash_fd(hfd, hhost);
			printf("    host:   %jd bytes, sha256 %s, %s\n",
			    (intmax_t)hst.st_size, hhost, cf_enc(type));
		} else if (!created)
			printf("    host:   %s\n", hfd < 0 ? strerror(errno) :
			    "not a regular file");
	}
	if (hfd >= 0)
		(void)close(hfd);
	(void)close(fd);
}

static void __dead2
cf_review_usage(void)
{

	fprintf(stderr, "usage: confine review [--json] [--all] "
	    "[--diff [path ...]] session\n");
	exit(EX_USAGE);
}

int
cf_review_main(int argc, char **argv)
{
	static const struct option longopts[] = {
		{ "json",	no_argument,	NULL,	'j' },
		{ "all",	no_argument,	NULL,	'a' },
		{ "diff",	no_argument,	NULL,	'd' },
		{ NULL,		0,		NULL,	0 }
	};
	struct bsd_confine_v1_ConfineReviewRequest q;
	struct cf_review_call c;
	struct cf_lines ug;
	struct cf_set set;
	const char *sid;
	uint32_t txid;
	bool json, all, diff, sealed;
	size_t i;
	FILE *fp;
	int ch, j, error;

	json = all = diff = false;
	while ((ch = getopt_long(argc, argv, "", longopts, NULL)) != -1) {
		switch (ch) {
		case 'j':
			json = true;
			break;
		case 'a':
			all = true;
			break;
		case 'd':
			diff = true;
			break;
		default:
			cf_review_usage();
		}
	}
	argc -= optind;
	argv += optind;
	if (argc < 1 || (!diff && argc != 1) || (json && diff))
		cf_review_usage();
	sid = argv[argc - 1];
	cf_connect();
	memset(&c, 0, sizeof(c));
	c.fd = -1;
	q.sid = sid;
	q.sid_size = strlen(sid);
	error = bsd_confine_v1_Confine_Review(cf_conn, &q, cf_review_cb, &c,
	    &txid);
	if (error == 0)
		error = cf_wait_flag(&c.done);
	if (error == 0)
		error = c.error != 0 ? c.error : (int)c.status;
	if (error == EAGAIN)
		errx(1, "review %s: the session has no change set (it was not "
		    "sealed)", cf_enc(sid));
	if (error != 0)
		errc(1, error, "review %s", cf_enc(sid));
	sealed = (c.flags & CONFINE_REVIEW_F_SEALED) != 0;
	memset(&set, 0, sizeof(set));
	if ((fp = fdopen(c.fd, "r")) == NULL)
		err(1, "fdopen");
	if ((error = cf_changes_read(fp, cf_collect, &set)) != 0)
		errc(1, error, "review %s: meta/changes", cf_enc(sid));
	(void)fclose(fp);
	memset(&ug, 0, sizeof(ug));
	if (sealed)
		cf_users_groups(sid, &set, &ug);
	if (diff) {
		if (!sealed)
			errx(1, "review %s: not sealed", cf_enc(sid));
		for (i = 0; i < set.s_n; i++) {
			const struct cf_change *r = &set.s_v[i].r_ch;

			if (!r->ch_hashed)
				continue;
			if (argc == 1) {
				if (!cf_ephemeral(r) || all)
					cf_diff_one(sid, r);
				continue;
			}
			for (j = 0; j < argc - 1; j++)
				if (strcmp(argv[j], r->ch_path) == 0)
					cf_diff_one(sid, r);
		}
		return (0);
	}
	if (json)
		cf_print_json(sid, c.state, sealed, &set, &ug, all);
	else
		cf_print_text(sid, c.state, sealed, &set, &ug, all);
	return (0);
}

int
cf_shell_main(int argc, char **argv)
{
	char *cmd[2];
	const char *sh;

	if (argc != 2) {
		fprintf(stderr, "usage: confine shell session\n");
		exit(EX_USAGE);
	}
	if ((sh = getenv("SHELL")) == NULL || sh[0] != '/')
		sh = _PATH_BSHELL;
	cmd[0] = __DECONST(char *, sh);
	cmd[1] = NULL;
	return (cf_run(1, cmd, CONFINE_OPEN_F_SHELL, false, NULL, 0,
	    argv[1]));
}
