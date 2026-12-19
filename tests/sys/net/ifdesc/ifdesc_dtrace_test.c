/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * ID0 pins of network-interface-descriptors.md (section 6.1) that read
 * kernel state no system call shows, with a guest dtrace(1):
 *
 *   ID0-2   an index freed by a destroy is reused by the next interface;
 *           its generation differs.                                  kept
 *   ID0-10  the departure event on destroy, on vmove and on vnet
 *           shutdown; IFF_DYING set on destroy and shutdown-destroy, not
 *           on a vmove.                                              kept
 *   epair   pair setup and teardown probes report both interface indexes.
 *
 * The observer is one dtrace -n program per case, started after the
 * case's interfaces exist and given their names (or indexes) as macro
 * arguments, so its clauses match only them; module "kernel" is always
 * named.  It prints "armed" from BEGIN and the case waits for that line
 * before acting.  It ends on an event: the exit of a marker child the
 * case releases when it is done (proc:::exit), or, for the vnet shutdown,
 * the return of the vnet_destroy() that detached the case's interfaces.
 * Records already in its buffers are printed before it exits.
 *
 * All interfaces live in vnet jails the case creates; the ones dtrace
 * matches by name are renamed to names only this program uses.
 */

#include <sys/param.h>
#include <sys/procdesc.h>
#include <sys/socket.h>

#include <net/if.h>
#include <net/route.h>

#include <signal.h>

#include "ifdesc_test.h"

#define	IFD_DTRACE	"/usr/sbin/dtrace"
#define	IFD_LINES	64

/* ---------------------------------------------------------- observer --- */

struct ifd_obs {
	FILE	*out;
	pid_t	 dtrace;
	pid_t	 marker;
	int	 dtrace_pd;
	int	 marker_pd;
	int	 go;			/* write end: releases the marker */
	char	 line[IFD_LINES][128];
	int	 nlines;
};

/* A child that exits when the case closes its pipe: the stop event. */
static void
ifd_obs_marker(struct ifd_obs *o)
{
	int p[2];
	char c;

	ATF_REQUIRE(pipe(p) == 0);
	(void)fflush(NULL);
	/* A failed case must not leave a marker or tracer behind. */
	o->marker = pdfork(&o->marker_pd, PD_CLOEXEC);
	ATF_REQUIRE(o->marker >= 0);
	if (o->marker == 0) {
		/*
		 * Keep only the pipe: copies of the case's route sockets
		 * would hold their jails past the case's close.
		 */
		if (p[0] != 3 && dup2(p[0], 3) != 3)
			_exit(126);
		closefrom(4);
		(void)read(3, &c, 1);
		_exit(0);
	}
	close(p[0]);
	o->go = p[1];
}

/*
 * Start dtrace -q -n prog with the macro arguments args (NULL ended; $1 is
 * always the marker's pid) and wait for "armed".
 */
static void
ifd_obs_start(struct ifd_obs *o, const char *prog, const char **args)
{
	const char *argv[16];
	char pidarg[32], line[128];
	int i, n, pout[2];
	bool armed;

	memset(o, 0, sizeof(*o));
	ifd_obs_marker(o);
	snprintf(pidarg, sizeof(pidarg), "%d", (int)o->marker);
	n = 0;
	argv[n++] = "dtrace";
	argv[n++] = "-q";
	argv[n++] = "-n";
	argv[n++] = prog;
	argv[n++] = pidarg;
	for (i = 0; args != NULL && args[i] != NULL; i++) {
		ATF_REQUIRE(n < (int)nitems(argv) - 1);
		argv[n++] = args[i];
	}
	argv[n] = NULL;
	ATF_REQUIRE(pipe(pout) == 0);
	(void)fflush(NULL);
	o->dtrace = pdfork(&o->dtrace_pd, PD_CLOEXEC);
	ATF_REQUIRE(o->dtrace >= 0);
	if (o->dtrace == 0) {
		if (dup2(pout[1], STDOUT_FILENO) != STDOUT_FILENO)
			_exit(126);
		closefrom(3);
		execv(IFD_DTRACE, __DECONST(char **, argv));
		_exit(127);
	}
	close(pout[1]);
	o->out = fdopen(pout[0], "r");
	ATF_REQUIRE(o->out != NULL);
	armed = false;
	while (!armed && fgets(line, sizeof(line), o->out) != NULL)
		armed = strcmp(line, "armed\n") == 0;
	ATF_REQUIRE_MSG(armed, "dtrace exited before arming");
}

/*
 * Release the marker (if still held) and read everything until exit.
 * dtrace -q ends its output with an empty line when it exits; empty lines
 * are not records.
 */
static void
ifd_obs_collect(struct ifd_obs *o)
{
	char line[128];
	int status;

	if (o->go >= 0) {
		close(o->go);
		o->go = -1;
	}
	while (fgets(line, sizeof(line), o->out) != NULL) {
		line[strcspn(line, "\n")] = '\0';
		if (line[0] == '\0')
			continue;
		ATF_REQUIRE_MSG(o->nlines < IFD_LINES, "too many records");
		strlcpy(o->line[o->nlines++], line, sizeof(o->line[0]));
	}
	fclose(o->out);
	status = ifd_wait(o->dtrace);
	close(o->dtrace_pd);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "dtrace: status %#x", status);
	status = ifd_wait(o->marker);
	close(o->marker_pd);
	ATF_REQUIRE(WIFEXITED(status));
}

/* How many records equal want exactly. */
static int
ifd_obs_count(const struct ifd_obs *o, const char *want)
{
	int i, n;

	for (i = n = 0; i < o->nlines; i++)
		if (strcmp(o->line[i], want) == 0)
			n++;
	return (n);
}

static void
ifd_obs_dump(const struct ifd_obs *o)
{
	int i;

	for (i = 0; i < o->nlines; i++)
		printf("dtrace: %s\n", o->line[i]);
}

/* Exactly one record "fmt...", and none for the same interface otherwise. */
#define	IFD_OBS_ONE(o, ...) do {					\
	char _w[128];							\
									\
	snprintf(_w, sizeof(_w), __VA_ARGS__);				\
	ATF_CHECK_EQ_MSG(1, ifd_obs_count((o), _w),			\
	    "want exactly one \"%s\"", _w);				\
} while (0)

/*
 * The departure clauses, for the interfaces named $$2..$$4; $5 is
 * IFF_DYING.  "detach" comes from if_detach_internal() (args[1] is its
 * vmove flag), "depart" from the route socket's ifnet_departure_event
 * handler; both print whether IFF_DYING is set and whether the
 * interface's vnet is shutting down (vnet_shutdown).
 */
#define	IFD_NAMEMATCH(ifp)						\
	"(stringof(" ifp "->if_xname) == $$2 || "			\
	"stringof(" ifp "->if_xname) == $$3 || "			\
	"stringof(" ifp "->if_xname) == $$4)"

#define	IFD_DEPART_CLAUSES						\
	"BEGIN { printf(\"armed\\n\"); } "				\
	"fbt:kernel:if_detach_internal:entry "				\
	"/" IFD_NAMEMATCH("args[0]") "/ "				\
	"{ printf(\"detach %s vmove=%d dying=%d shutdown=%d\\n\", "	\
	"stringof(args[0]->if_xname), args[1], "			\
	"(args[0]->if_flags & $5) != 0, "				\
	"args[0]->if_vnet->vnet_shutdown); } "				\
	"fbt:kernel:rts_handle_ifnet_departure:entry "			\
	"/" IFD_NAMEMATCH("args[1]") "/ "				\
	"{ printf(\"depart %s dying=%d shutdown=%d\\n\", "		\
	"stringof(args[1]->if_xname), "					\
	"(args[1]->if_flags & $5) != 0, "				\
	"args[1]->if_vnet->vnet_shutdown); } "

/* ------------------------------------------------------------ ID0-2 --- */

struct c2_arg {
	struct ifd_res	*r;
};

static int
c2_create(void *arg)
{
	struct c2_arg *a = arg;
	struct ifd_res *r = a->r;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (errno);
	if ((r->err[0] = ifd_epair_create(s, r->name[0], IFNAMSIZ)) != 0)
		return (0);
	ifd_peer_name(r->name[0], r->name[1], IFNAMSIZ);
	r->err[1] = ifd_getindex(s, r->name[0], &r->val[0]);
	r->err[2] = ifd_getindex(s, r->name[1], &r->val[1]);
	return (0);
}

static int
c2_recreate(void *arg)
{
	struct c2_arg *a = arg;
	struct ifd_res *r = a->r;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (errno);
	r->err[3] = ifd_destroy(s, r->name[0]);
	r->err[4] = ifd_getflags(s, r->name[0], NULL);
	if ((r->err[5] = ifd_epair_create(s, r->name[2], IFNAMSIZ)) != 0)
		return (0);
	ifd_peer_name(r->name[2], r->name[3], IFNAMSIZ);
	r->err[6] = ifd_getindex(s, r->name[2], &r->val[2]);
	r->err[7] = ifd_getindex(s, r->name[3], &r->val[3]);
	return (0);
}

static int
pair_probe_destroy(void *arg)
{
	struct c2_arg *a = arg;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (errno);
	a->r->err[3] = ifd_destroy(s, a->r->name[0]);
	close(s);
	return (0);
}

ATF_TC_WITH_CLEANUP(epair_pair_probes);
ATF_TC_HEAD(epair_pair_probes, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "epair setup and teardown probes identify both ends");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.progs", "dtrace");
}
ATF_TC_CLEANUP(epair_pair_probes, tc)
{
	ifd_cleanup();
}
ATF_TC_BODY(epair_pair_probes, tc)
{
	char jailname[MAXHOSTNAMELEN], jidarg[16];
	struct c2_arg a;
	struct ifd_obs obs;
	const char *args[2];
	int jid;

	jid = ifd_jail(NULL, "pairprobe", 0, jailname, sizeof(jailname));
	a.r = ifd_res_new();
	(void)snprintf(jidarg, sizeof(jidarg), "%d", jid);
	args[0] = jidarg;
	args[1] = NULL;
	ifd_obs_start(&obs,
	    "BEGIN { printf(\"armed\\n\"); } "
	    "epair:::pair-setup "
	    "/curthread->td_ucred->cr_prison->pr_id == $2/ "
	    "{ printf(\"setup %d %d\\n\", (int)arg0, (int)arg1); } "
	    "epair:::pair-destroy-start "
	    "/curthread->td_ucred->cr_prison->pr_id == $2/ "
	    "{ printf(\"start %d %d\\n\", (int)arg0, (int)arg1); } "
	    "epair:::pair-destroy-done "
	    "/curthread->td_ucred->cr_prison->pr_id == $2/ "
	    "{ printf(\"done %d %d\\n\", (int)arg0, (int)arg1); } "
	    "proc:::exit /pid == $1/ { exit(0); }", args);
	ifd_run(jid, c2_create, &a);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[0], "create: %s",
	    strerror(a.r->err[0]));
	ATF_REQUIRE_EQ(0, a.r->err[1]);
	ATF_REQUIRE_EQ(0, a.r->err[2]);
	ATF_REQUIRE(a.r->val[0] > 0 && a.r->val[1] > 0 &&
	    a.r->val[0] != a.r->val[1]);
	ifd_run(jid, pair_probe_destroy, &a);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[3], "destroy: %s",
	    strerror(a.r->err[3]));
	ifd_obs_collect(&obs);
	ifd_obs_dump(&obs);
	IFD_OBS_ONE(&obs, "setup %d %d", a.r->val[0], a.r->val[1]);
	IFD_OBS_ONE(&obs, "start %d %d", a.r->val[0], a.r->val[1]);
	IFD_OBS_ONE(&obs, "done %d %d", a.r->val[0], a.r->val[1]);
}

/* The generation dtrace printed for index idx in records "<what> idx gen". */
static int
c2_gen(const struct ifd_obs *o, const char *what, int idx)
{
	char w[32];
	int gen, i, n, x;

	snprintf(w, sizeof(w), "%s %d ", what, idx);
	for (i = n = 0, gen = -1; i < o->nlines; i++) {
		if (strncmp(o->line[i], w, strlen(w)) != 0)
			continue;
		if (sscanf(o->line[i] + strlen(w), "%d", &x) == 1) {
			gen = x;
			n++;
		}
	}
	ATF_CHECK_EQ_MSG(1, n, "%d \"%s\" records", n, w);
	return (gen);
}

/*
 * The "otherfree"/"otherattach" records at an index at or below max; they
 * are listed in buf.  Returns how many.
 */
static int
c2_other(const struct ifd_obs *o, int max, char *buf, size_t len)
{
	char what[16];
	int i, idx, n;
	size_t off;

	buf[0] = '\0';
	for (i = n = 0, off = 0; i < o->nlines; i++) {
		if (sscanf(o->line[i], "%15s %d", what, &idx) != 2 ||
		    (strcmp(what, "otherfree") != 0 &&
		    strcmp(what, "otherattach") != 0) || idx > max)
			continue;
		n++;
		if (off < len)
			off += snprintf(buf + off, len - off, " %s", o->line[i]);
	}
	return (n);
}

ATF_TC_WITH_CLEANUP(id0_2_index_reuse_generation);
ATF_TC_HEAD(id0_2_index_reuse_generation, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ID0-2 (kept): the indexes a destroy frees are the next "
	    "interfaces' (lowest free slot); each slot's generation is one "
	    "more than the destroyed interface's");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.progs", "dtrace");
	/* The index table is global: no other case may create meanwhile. */
	atf_tc_set_md_var(tc, "is.exclusive", "true");
}
ATF_TC_CLEANUP(id0_2_index_reuse_generation, tc)
{
	ifd_cleanup();
}
ATF_TC_BODY(id0_2_index_reuse_generation, tc)
{
	char o[MAXHOSTNAMELEN], ia[16], ib[16], others[256];
	struct c2_arg a;
	struct ifd_obs obs;
	const char *args[3];
	int g0a, g0b, g1a, g1b, ojid, other;

	ojid = ifd_jail(NULL, "c2", 0, o, sizeof(o));
	a.r = ifd_res_new();
	ifd_run(ojid, c2_create, &a);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[0], "create: %s",
	    strerror(a.r->err[0]));
	ATF_REQUIRE_EQ(0, a.r->err[1]);
	ATF_REQUIRE_EQ(0, a.r->err[2]);
	ATF_REQUIRE(a.r->val[0] > 0 && a.r->val[1] > 0 &&
	    a.r->val[0] != a.r->val[1]);

	snprintf(ia, sizeof(ia), "%d", a.r->val[0]);
	snprintf(ib, sizeof(ib), "%d", a.r->val[1]);
	args[0] = ia;
	args[1] = ib;
	args[2] = NULL;
	/*
	 * if_free() runs at the destroy, before the slot is released;
	 * if_attach() runs for the new interface after if_alloc() took a
	 * slot.  Both print the interface's if_idxgen.
	 */
	ifd_obs_start(&obs,
	    "BEGIN { printf(\"armed\\n\"); } "
	    "fbt:kernel:if_free:entry "
	    "/args[0]->if_index == $2 || args[0]->if_index == $3/ "
	    "{ printf(\"free %d %d\\n\", args[0]->if_index, "
	    "args[0]->if_idxgen); } "
	    "fbt:kernel:if_attach:entry "
	    "/args[0]->if_index == $2 || args[0]->if_index == $3/ "
	    "{ printf(\"attach %d %d\\n\", args[0]->if_index, "
	    "args[0]->if_idxgen); } "
	    /*
	     * Any other interface freed or attached meanwhile (another
	     * stack's deferred teardown, say): a slot freed below the
	     * case's would take the new pair, so it is reported as the
	     * cause rather than read as a regression.
	     */
	    "fbt:kernel:if_free:entry "
	    "/args[0]->if_index != $2 && args[0]->if_index != $3/ "
	    "{ printf(\"otherfree %d\\n\", args[0]->if_index); } "
	    "fbt:kernel:if_attach:entry "
	    "/args[0]->if_index != $2 && args[0]->if_index != $3/ "
	    "{ printf(\"otherattach %d\\n\", args[0]->if_index); } "
	    "proc:::exit /pid == $1/ { exit(0); }", args);
	ifd_run(ojid, c2_recreate, &a);
	ifd_obs_collect(&obs);
	ifd_obs_dump(&obs);

	ATF_REQUIRE_EQ_MSG(0, a.r->err[3], "destroy: %s",
	    strerror(a.r->err[3]));
	ATF_REQUIRE_EQ(ENXIO, a.r->err[4]);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[5], "re-create: %s",
	    strerror(a.r->err[5]));
	ATF_REQUIRE_EQ(0, a.r->err[6]);
	ATF_REQUIRE_EQ(0, a.r->err[7]);
	/*
	 * Only a foreign free below the case's slots (or a foreign attach
	 * taking them) can change which slots the new pair gets.
	 */
	other = c2_other(&obs, MAX(a.r->val[0], a.r->val[1]), others,
	    sizeof(others));
	ATF_CHECK_EQ_MSG(0, other,
	    "other interfaces freed or attached at or below index %d during "
	    "the case:%s", MAX(a.r->val[0], a.r->val[1]), others);
	/* The two freed slots are the new pair's, in some order. */
	ATF_CHECK_MSG((a.r->val[2] == a.r->val[0] &&
	    a.r->val[3] == a.r->val[1]) || (a.r->val[2] == a.r->val[1] &&
	    a.r->val[3] == a.r->val[0]), "indexes %d,%d then %d,%d",
	    a.r->val[0], a.r->val[1], a.r->val[2], a.r->val[3]);

	g0a = c2_gen(&obs, "free", a.r->val[0]);
	g0b = c2_gen(&obs, "free", a.r->val[1]);
	g1a = c2_gen(&obs, "attach", a.r->val[0]);
	g1b = c2_gen(&obs, "attach", a.r->val[1]);
	ATF_CHECK_EQ_MSG((g0a + 1) & 0xffff, g1a,
	    "index %d: generation %d then %d", a.r->val[0], g0a, g1a);
	ATF_CHECK_EQ_MSG((g0b + 1) & 0xffff, g1b,
	    "index %d: generation %d then %d", a.r->val[1], g0b, g1b);
}

/* ----------------------------------------------------------- ID0-10 --- */

/*
 * The case's interface names, matched by the observer in every vnet:
 * "i<kind><pid>" and a role letter, so no other case's interfaces (an
 * earlier case's stack whose teardown is deferred) can match.
 */
enum { C10_A, C10_B, C10_LOAN, C10_C, C10_D, C10_NNAMES };

struct c10_arg {
	struct ifd_res	*r;
	int		 jid;
	char		 n[C10_NNAMES][IFNAMSIZ];
};

static void
c10_names(struct c10_arg *a, char kind)
{
	static const char role[C10_NNAMES] = { 'a', 'b', 'l', 'c', 'd' };
	int i;

	for (i = 0; i < C10_NNAMES; i++)
		ATF_REQUIRE((size_t)snprintf(a->n[i], IFNAMSIZ, "i%c%d%c",
		    kind, (int)getpid(), role[i]) < IFNAMSIZ);
}

/*
 * An epair renamed to an and bn.  Returns 0 or the errno of the first
 * failing step.
 */
static int
c10_epair(int s, const char *an, const char *bn)
{
	char a[IFNAMSIZ], b[IFNAMSIZ];
	int error;

	if ((error = ifd_epair_create(s, a, sizeof(a))) != 0)
		return (error);
	ifd_peer_name(a, b, sizeof(b));
	if ((error = ifd_rename(s, a, an)) != 0)
		return (error);
	return (ifd_rename(s, b, bn));
}

static int
c10_pair(void *arg)
{
	struct c10_arg *a = arg;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (errno);
	a->r->err[0] = c10_epair(s, a->n[C10_A], a->n[C10_B]);
	return (0);
}

static int
c10_destroy(void *arg)
{
	struct c10_arg *a = arg;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (errno);
	a->r->err[1] = ifd_destroy(s, a->n[C10_A]);
	return (0);
}

/* dtrace macro arguments $2..$5: three names to match and IFF_DYING. */
struct c10_dargs {
	char		 dying[16];
	const char	*v[5];
};

static const char **
c10_args(struct c10_dargs *d, const char *n2, const char *n3, const char *n4)
{

	snprintf(d->dying, sizeof(d->dying), "%d", IFF_DYING);
	d->v[0] = n2;
	d->v[1] = n3;
	d->v[2] = n4;
	d->v[3] = d->dying;
	d->v[4] = NULL;
	return (d->v);
}

ATF_TC_WITH_CLEANUP(id0_10_departure_destroy);
ATF_TC_HEAD(id0_10_departure_destroy, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ID0-10 (kept), destroy: RTM_IFANNOUNCE IFAN_DEPARTURE for both "
	    "epair halves on the stack's route socket; IFF_DYING set when "
	    "the departure event runs");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.progs", "dtrace");
	atf_tc_set_md_var(tc, "is.exclusive", "true");
}
ATF_TC_CLEANUP(id0_10_departure_destroy, tc)
{
	ifd_cleanup();
}
ATF_TC_BODY(id0_10_departure_destroy, tc)
{
	char o[MAXHOSTNAMELEN];
	struct c10_arg a;
	struct c10_dargs d;
	struct ifd_obs obs;
	const char *both[2];
	int ojid, rs;

	c10_names(&a, 'd');
	ojid = ifd_jail(NULL, "c10d", 0, o, sizeof(o));
	a.r = ifd_res_new();
	ifd_run(ojid, c10_pair, &a);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[0], "epair: %s",
	    strerror(a.r->err[0]));
	/* Opened after the renames: only the destroy announces departures. */
	rs = ifd_jail_socket(ojid, PF_ROUTE, SOCK_RAW, AF_UNSPEC);

	ifd_obs_start(&obs, IFD_DEPART_CLAUSES
	    "proc:::exit /pid == $1/ { exit(0); }",
	    c10_args(&d, a.n[C10_A], a.n[C10_B], a.n[C10_B]));
	ifd_run(ojid, c10_destroy, &a);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[1], "destroy: %s",
	    strerror(a.r->err[1]));
	both[0] = a.n[C10_A];
	both[1] = a.n[C10_B];
	ifd_rts_announce_all(rs, both, 2, IFAN_DEPARTURE, NULL);
	ifd_obs_collect(&obs);
	ifd_obs_dump(&obs);
	IFD_OBS_ONE(&obs, "detach %s vmove=0 dying=1 shutdown=0", a.n[C10_A]);
	IFD_OBS_ONE(&obs, "detach %s vmove=0 dying=1 shutdown=0", a.n[C10_B]);
	IFD_OBS_ONE(&obs, "depart %s dying=1 shutdown=0", a.n[C10_A]);
	IFD_OBS_ONE(&obs, "depart %s dying=1 shutdown=0", a.n[C10_B]);
	ATF_CHECK_EQ(4, obs.nlines);
	close(rs);
}

static int
c10_move(void *arg)
{
	struct c10_arg *a = arg;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (errno);
	a->r->err[1] = ifd_vmove(s, SIOCSIFVNET, a->n[C10_A], a->jid, NULL,
	    0);
	return (0);
}

ATF_TC_WITH_CLEANUP(id0_10_departure_vmove);
ATF_TC_HEAD(id0_10_departure_vmove, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ID0-10 (kept), vmove: IFAN_DEPARTURE on the source stack's route "
	    "socket, IFAN_ARRIVAL on the target's; IFF_DYING not set");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.progs", "dtrace");
	atf_tc_set_md_var(tc, "is.exclusive", "true");
}
ATF_TC_CLEANUP(id0_10_departure_vmove, tc)
{
	ifd_cleanup();
}
ATF_TC_BODY(id0_10_departure_vmove, tc)
{
	char o[MAXHOSTNAMELEN], j[MAXHOSTNAMELEN];
	struct c10_arg a;
	struct c10_dargs d;
	struct ifd_obs obs;
	int ojid, rs, rsj;

	c10_names(&a, 'v');
	ojid = ifd_jail(NULL, "c10v", 1, o, sizeof(o));
	a.jid = ifd_jail(o, "j", 0, j, sizeof(j));
	a.r = ifd_res_new();
	ifd_run(ojid, c10_pair, &a);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[0], "epair: %s",
	    strerror(a.r->err[0]));
	/* Opened after the renames: only the move announces. */
	rs = ifd_jail_socket(ojid, PF_ROUTE, SOCK_RAW, AF_UNSPEC);
	rsj = ifd_jail_socket(a.jid, PF_ROUTE, SOCK_RAW, AF_UNSPEC);

	ifd_obs_start(&obs, IFD_DEPART_CLAUSES
	    "proc:::exit /pid == $1/ { exit(0); }",
	    c10_args(&d, a.n[C10_A], a.n[C10_B], a.n[C10_B]));
	ifd_run(ojid, c10_move, &a);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[1], "SIOCSIFVNET: %s",
	    strerror(a.r->err[1]));
	ifd_rts_announce(rs, a.n[C10_A], IFAN_DEPARTURE, NULL);
	ifd_rts_announce(rsj, a.n[C10_A], IFAN_ARRIVAL, NULL);
	ifd_obs_collect(&obs);
	ifd_obs_dump(&obs);
	IFD_OBS_ONE(&obs, "detach %s vmove=1 dying=0 shutdown=0", a.n[C10_A]);
	IFD_OBS_ONE(&obs, "depart %s dying=0 shutdown=0", a.n[C10_A]);
	/* The other half stayed: no record for it. */
	ATF_CHECK_EQ(2, obs.nlines);
	close(rs);
	close(rsj);
}

/* In O: an epair; its b half renamed, its index read, loaned to J. */
static int
c10_loan(void *arg)
{
	struct c10_arg *a = arg;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (errno);
	if ((a->r->err[0] = c10_epair(s, a->n[C10_A], a->n[C10_LOAN])) != 0)
		return (0);
	a->r->err[4] = ifd_getindex(s, a->n[C10_LOAN], &a->r->val[0]);
	a->r->err[1] = ifd_vmove(s, SIOCSIFVNET, a->n[C10_LOAN], a->jid,
	    NULL, 0);
	return (0);
}

/* In J: an epair of J's own stack; the loaned half is there. */
static int
c10_jpair(void *arg)
{
	struct c10_arg *a = arg;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (errno);
	a->r->err[2] = c10_epair(s, a->n[C10_C], a->n[C10_D]);
	a->r->err[3] = ifd_getflags(s, a->n[C10_LOAN], NULL);
	return (0);
}

/* In O after the jail is gone: the loaned half by name and index. */
static int
c10_home(void *arg)
{
	struct c10_arg *a = arg;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (errno);
	a->r->err[5] = ifd_getflags(s, a->n[C10_LOAN], NULL);
	a->r->err[6] = ifd_getindex(s, a->n[C10_LOAN], &a->r->val[2]);
	return (0);
}

ATF_TC_WITH_CLEANUP(id0_10_departure_shutdown);
ATF_TC_HEAD(id0_10_departure_shutdown, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ID0-10 (kept), vnet shutdown: removing vnet jail J runs the "
	    "departure event for J's own epair (IFF_DYING set) and for the "
	    "interface loaned to J (IFF_DYING not set), which arrives home");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.progs", "dtrace");
	atf_tc_set_md_var(tc, "is.exclusive", "true");
}
ATF_TC_CLEANUP(id0_10_departure_shutdown, tc)
{
	ifd_cleanup();
}
ATF_TC_BODY(id0_10_departure_shutdown, tc)
{
	char o[MAXHOSTNAMELEN], j[MAXHOSTNAMELEN];
	struct c10_arg a;
	struct c10_dargs d;
	struct ifd_obs obs;
	int ojid, rs;

	c10_names(&a, 's');
	ojid = ifd_jail(NULL, "c10s", 1, o, sizeof(o));
	a.jid = ifd_jail(o, "j", 0, j, sizeof(j));
	a.r = ifd_res_new();
	ifd_run(ojid, c10_loan, &a);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[0], "epair in O: %s",
	    strerror(a.r->err[0]));
	ATF_REQUIRE_EQ(0, a.r->err[4]);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[1], "SIOCSIFVNET: %s",
	    strerror(a.r->err[1]));
	ifd_run(a.jid, c10_jpair, &a);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[2], "epair in J: %s",
	    strerror(a.r->err[2]));
	ATF_REQUIRE_EQ(0, a.r->err[3]);
	/*
	 * O's route socket is opened after the loan: the rename's
	 * IFAN_ARRIVAL and the move's IFAN_DEPARTURE are behind it once
	 * the route netisr has drained them (rt_dispatch() queues, and
	 * delivery matches the sockets open then), and nothing in O
	 * announces the loaned name again until the shutdown attaches it in
	 * O (if_vmove -> if_attach_internal -> ifnet_attached_event ->
	 * IFAN_ARRIVAL).  A stale arrival would carry the same index; the
	 * check by name in O (c10_home) does not depend on the drain.
	 */
	rs = ifd_jail_socket(ojid, PF_ROUTE, SOCK_RAW, AF_UNSPEC);

	/*
	 * No route socket can be open in J's stack while it shuts down (a
	 * socket's credential holds J), so the departure event is read by
	 * dtrace only.  The observer ends when the vnet_destroy() that
	 * detached J's own epair returns: the same thread runs J's whole
	 * teardown.
	 */
	ifd_obs_start(&obs, IFD_DEPART_CLAUSES
	    "fbt:kernel:if_detach_internal:entry "
	    "/stringof(args[0]->if_xname) == $$3/ { self->j = 1; } "
	    "fbt:kernel:vnet_destroy:return /self->j/ { exit(0); } "
	    "proc:::exit /pid == $1/ { printf(\"marker\\n\"); }",
	    c10_args(&d, a.n[C10_LOAN], a.n[C10_C], a.n[C10_D]));
	ATF_REQUIRE_EQ_MSG(0, jail_remove(a.jid), "jail_remove %s: %s", j,
	    strerror(errno));
	/* The loaned half comes home to O ... */
	ifd_rts_announce(rs, a.n[C10_LOAN], IFAN_ARRIVAL, &a.r->val[1]);
	ATF_CHECK_EQ_MSG(a.r->val[0], a.r->val[1],
	    "arrival index %d, index before the loan %d", a.r->val[1],
	    a.r->val[0]);
	/* ... and O finds it there by name, with the same index. */
	ifd_run(ojid, c10_home, &a);
	ATF_CHECK_EQ_MSG(0, a.r->err[5], "SIOCGIFFLAGS in O: %s",
	    strerror(a.r->err[5]));
	ATF_CHECK_EQ(0, a.r->err[6]);
	ATF_CHECK_EQ(a.r->val[0], a.r->val[2]);
	ifd_obs_collect(&obs);
	ifd_obs_dump(&obs);
	IFD_OBS_ONE(&obs, "detach %s vmove=1 dying=0 shutdown=1",
	    a.n[C10_LOAN]);
	IFD_OBS_ONE(&obs, "depart %s dying=0 shutdown=1", a.n[C10_LOAN]);
	IFD_OBS_ONE(&obs, "detach %s vmove=0 dying=1 shutdown=1", a.n[C10_C]);
	IFD_OBS_ONE(&obs, "detach %s vmove=0 dying=1 shutdown=1", a.n[C10_D]);
	IFD_OBS_ONE(&obs, "depart %s dying=1 shutdown=1", a.n[C10_C]);
	IFD_OBS_ONE(&obs, "depart %s dying=1 shutdown=1", a.n[C10_D]);
	/* The marker is released only after the arrival: it may print. */
	ATF_CHECK_EQ(6, obs.nlines - ifd_obs_count(&obs, "marker"));
	close(rs);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, id0_2_index_reuse_generation);
	ATF_TP_ADD_TC(tp, epair_pair_probes);
	ATF_TP_ADD_TC(tp, id0_10_departure_destroy);
	ATF_TP_ADD_TC(tp, id0_10_departure_vmove);
	ATF_TP_ADD_TC(tp, id0_10_departure_shutdown);
	return (atf_no_error());
}
