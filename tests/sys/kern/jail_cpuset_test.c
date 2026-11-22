/* SPDX-License-Identifier: BSD-2-Clause */
/* Disposable guest only: never changes the host/root cpuset. */
#include <sys/param.h>
#include <sys/cpuset.h>
#include <sys/jail.h>
#include <sys/procctl.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <jail.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* cpuset(2): process default is set 1; system ROOT is set 0.
 * Selecting ROOT before attach creates a private jail base, not a shared one.
 */
#define DEFAULT_CPUSET 1

static char name[80];

static cpuset_t
mask(int bits)
{
	cpuset_t m;

	CPU_ZERO(&m);
	if (bits & 1)
		CPU_SET(0, &m);
	if (bits & 2)
		CPU_SET(1, &m);
	return (m);
}

static void
transfer(int fd, void *p, size_t n, bool sending)
{
	ssize_t r;

	while (n != 0) {
		r = sending ? write(fd, p, n) : read(fd, p, n);
		if (r < 0 && errno == EINTR)
			continue;
		ATF_REQUIRE_MSG(r > 0, "pipe transfer: %s", r == 0 ?
		    "unexpected EOF" : strerror(errno));
		p = (char *)p + r;
		n -= r;
	}
}

static void
expect_mask(cpuwhich_t which, id_t id, int bits)
{
	cpuset_t got, want;

	want = mask(bits);
	ATF_REQUIRE_EQ(0, cpuset_getaffinity(CPU_LEVEL_WHICH, which, id,
	    sizeof(got), &got));
	ATF_REQUIRE_MSG(CPU_CMP(&got, &want) == 0,
	    "unexpected mask for which=%d id=%d (expected CPUs bitset %d)",
	    which, (int)id, bits);
}

static void
set_mask(int jid, int bits)
{
	cpuset_t m = mask(bits);

	ATF_REQUIRE_EQ(0, cpuset_setaffinity(CPU_LEVEL_WHICH, CPU_WHICH_JAIL,
	    jid, sizeof(m), &m));
	expect_mask(CPU_WHICH_JAIL, jid, bits);
}

/* No record exists until JAIL_CREATE has returned our new identity. */
static void
record_jail(const char *file, const char *jname, int jid)
{
	FILE *f;
	int failed;

	f = fopen(file, "wx");
	failed = f == NULL;
	if (f != NULL) {
		if (fprintf(f, "%d %s\n", jid, jname) < 0)
			failed = 1;
		if (fclose(f) != 0)
			failed = 1;
	}
	if (failed) {
		/* This call owns the newly created jail, never an EEXIST result. */
		if (jail_getid(jname) == jid && jail_remove(jid) != 0)
			fprintf(stderr, "cannot remove unrecorded owned jail %s/%d\n",
			    jname, jid);
		atf_tc_fail("cannot persist newly created jail identity");
	}
}

static void
require_absent(const char *jname)
{
	int jid, error;

	errno = 0;
	jid = jail_getid(jname);
	error = errno;
	ATF_REQUIRE_MSG(jid == -1 && error == ENOENT,
	    "refusing existing or unqueryable jail %s: jid=%d errno=%d",
	    jname, jid, error);
}

static int
setup(const atf_tc_t *tc)
{
	cpuset_t available;
	int jid;

	if (!atf_tc_get_config_var_as_bool_wd(tc, "disposable_guest", false))
		atf_tc_skip("requires explicit disposable_guest=true");
	ATF_REQUIRE_EQ(0, cpuset_getaffinity(CPU_LEVEL_CPUSET, CPU_WHICH_CPUSET,
	    DEFAULT_CPUSET, sizeof(available), &available));
	if (!CPU_ISSET(0, &available) || !CPU_ISSET(1, &available))
		atf_tc_skip("requires available CPUs 0 and 1");
	snprintf(name, sizeof(name), "atf_cpuset_%08x%08x",
	    arc4random(), arc4random());
	require_absent(name);
	jid = jail_setv(JAIL_CREATE, "name", name, "path", "/",
	    "persist", NULL, "children.max", "1", NULL);
	ATF_REQUIRE_MSG(jid > 0, "jail create: %s", jail_errmsg);
	record_jail("owned-parent", name, jid);
	set_mask(jid, 3);
	return (jid);
}

/* A missing jail is harmless; a failed query or changed JID is not. */
static int
cleanup_one(const char *file)
{
	FILE *f;
	char jname[100], extra;
	int jid, actual, error;

	f = fopen(file, "r");
	if (f == NULL)
		return (errno == ENOENT ? 0 : -1);
	if (fscanf(f, "%d %99s %c", &jid, jname, &extra) != 2 || jid <= 0) {
		fclose(f);
		return (-1);
	}
	if (fclose(f) != 0)
		return (-1);
	errno = 0;
	actual = jail_getid(jname);
	error = errno;
	if (actual == -1 && error == ENOENT)
		return (0);
	if (actual != jid) {
		fprintf(stderr, "refusing cleanup %s: owned=%d current=%d errno=%d\n",
		    jname, jid, actual, error);
		return (-1);
	}
	return (jail_remove(jid));
}

static void
cleanup(void)
{
	/* Parent removal is recursive: never proceed after uncertain child ownership. */
	ATF_REQUIRE_MSG(cleanup_one("owned-child") == 0,
	    "child cleanup refused or failed; parent retained");
	ATF_REQUIRE_MSG(cleanup_one("owned-parent") == 0,
	    "owned parent cleanup refused or failed");
}

/* Pipe replies are barriers, not sleeps; the worker reports its own thread. */
static void
run_worker(int jid, bool subset)
{
	int command[2], reply[2], status, sig;
	pid_t pid, parent = getpid();
	cpuset_t got, want, defaultmask;
	cpusetid_t defaultid;
	char c;

	ATF_REQUIRE_EQ(0, pipe(command));
	ATF_REQUIRE_EQ(0, pipe(reply));
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(command[1]);
		close(reply[0]);
		sig = SIGKILL;
		if (procctl(P_PID, 0, PROC_PDEATHSIG_CTL, &sig) != 0 ||
		    getppid() != parent)
			_exit(70);
		/* Use the process default, not system ROOT; change only this worker. */
		if (cpuset_getid(CPU_LEVEL_CPUSET, CPU_WHICH_CPUSET, DEFAULT_CPUSET,
		    &defaultid) != 0 ||
		    cpuset_getaffinity(CPU_LEVEL_CPUSET, CPU_WHICH_CPUSET,
		    DEFAULT_CPUSET, sizeof(defaultmask), &defaultmask) != 0 ||
		    cpuset_setid(CPU_WHICH_PID, -1, defaultid) != 0 ||
		    cpuset_getaffinity(CPU_LEVEL_WHICH, CPU_WHICH_TID, -1,
		    sizeof(got), &got) != 0 || CPU_CMP(&got, &defaultmask) != 0) {
			fprintf(stderr, "worker cannot establish default base/full effective "
			    "mask; inherited runner affinity is unsupported\n");
			_exit(73);
		}
		if (jail_attach(jid) != 0)
			_exit(74);
		if (subset) {
			want = mask(1);
			if (cpuset_setaffinity(CPU_LEVEL_WHICH, CPU_WHICH_TID,
			    -1, sizeof(want), &want) != 0)
				_exit(71);
		}
		for (;;) {
			if (cpuset_getaffinity(CPU_LEVEL_WHICH, CPU_WHICH_TID,
			    -1, sizeof(got), &got) != 0)
				_exit(72);
			transfer(reply[1], &got, sizeof(got), true);
			transfer(command[0], &c, 1, false);
			if (c == 'q')
				_exit(0);
		}
	}
	close(command[0]);
	close(reply[1]);
	transfer(reply[0], &got, sizeof(got), false);
	want = mask(subset ? 1 : 3);
	ATF_REQUIRE(CPU_CMP(&got, &want) == 0);
	set_mask(jid, 1);
	c = 'r';
	transfer(command[1], &c, 1, true);
	transfer(reply[0], &got, sizeof(got), false);
	want = mask(1);
	ATF_REQUIRE(CPU_CMP(&got, &want) == 0);
	set_mask(jid, 3);
	transfer(command[1], &c, 1, true);
	transfer(reply[0], &got, sizeof(got), false);
	want = mask(subset ? 1 : 3);
	ATF_REQUIRE_MSG(CPU_CMP(&got, &want) == 0,
	    "widening mismatch: shared_mask requires untouched launcher thread "
	    "affinity; a preexisting full-mask anonymous set is not observable "
	    "through getid and cannot be distinguished here from a regression");
	if (subset) {
		want = mask(2);
		errno = 0;
		ATF_REQUIRE_EQ(-1, cpuset_setaffinity(CPU_LEVEL_WHICH,
		    CPU_WHICH_JAIL, jid, sizeof(want), &want));
		ATF_REQUIRE_EQ(EDEADLK, errno);
		expect_mask(CPU_WHICH_JAIL, jid, 3);
		transfer(command[1], &c, 1, true);
		transfer(reply[0], &got, sizeof(got), false);
		want = mask(1);
		ATF_REQUIRE(CPU_CMP(&got, &want) == 0);
	}
	c = 'q';
	transfer(command[1], &c, 1, true);
	while (waitpid(pid, &status, 0) < 0) {
		ATF_REQUIRE_EQ(EINTR, errno);
	}
	ATF_REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	close(command[1]);
	close(reply[0]);
}

#define HEAD(n) ATF_TC_HEAD(n, tc) { \
	atf_tc_set_md_var(tc, "require.user", "root"); \
	atf_tc_set_md_var(tc, "timeout", "300"); }
ATF_TC_WITH_CLEANUP(shared_mask);
HEAD(shared_mask)
ATF_TC_BODY(shared_mask, tc) { run_worker(setup(tc), false); }
ATF_TC_CLEANUP(shared_mask, tc) { (void)tc; cleanup(); }
ATF_TC_WITH_CLEANUP(application_subset);
HEAD(application_subset)
ATF_TC_BODY(application_subset, tc) { run_worker(setup(tc), true); }
ATF_TC_CLEANUP(application_subset, tc) { (void)tc; cleanup(); }
ATF_TC_WITH_CLEANUP(restricted_parent);
HEAD(restricted_parent)
ATF_TC_BODY(restricted_parent, tc)
{
	char child[100];
	int parent, jid;

	parent = setup(tc);
	set_mask(parent, 2);
	snprintf(child, sizeof(child), "%s.child", name);
	require_absent(child);
	jid = jail_setv(JAIL_CREATE, "name", child, "path", "/",
	    "persist", NULL, NULL);
	ATF_REQUIRE_MSG(jid > 0, "nested jail create: %s", jail_errmsg);
	record_jail("owned-child", child, jid);
	expect_mask(CPU_WHICH_JAIL, jid, 2);
	expect_mask(CPU_WHICH_JAIL, parent, 2);
}
ATF_TC_CLEANUP(restricted_parent, tc) { (void)tc; cleanup(); }
ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, shared_mask);
	ATF_TP_ADD_TC(tp, application_subset);
	ATF_TP_ADD_TC(tp, restricted_parent);
	return (atf_no_error());
}
