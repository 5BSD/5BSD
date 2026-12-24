/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * A client's first decision-cache entry makes the hooks whose events drop
 * cached decisions live (oes_gate_client_update()).  Every OES_IOC_CACHE_ADD
 * of the client must return only once they are, including a second add that
 * races the first: otherwise a change made in the window does not drop the
 * entry.
 *
 * The test kernel's hold point debug.mac_capability.test_issuer_oes_gate_hold
 * parks the first add's gate update after it has taken sc_gate_sx and before
 * it publishes.  A second add from another thread of the same client then
 * either waits for the gate, releasing the parked update as it does (the
 * hold point's rule), or returns at once.  When it returns, it reads whether
 * VNODE_CHECK_WRITE, an invalidating hook, is live.  Nothing is timed: the
 * order is fixed by the hold point.  The case needs a test kernel and says
 * so elsewhere.
 *
 * The drop_* cases hold one entry and let a child make one change.  A change
 * whose file the kernel cannot identify, because no memory was left for the
 * event record or because the file's attributes cannot be read, has to drop
 * every entry: it may have been the entry's file.  An mprotect(2) that
 * changes no file drops none.  A namespace change anywhere on the system also
 * drops every entry, so the cases need the guest to themselves
 * (is_exclusive), and each reads the entry back just before the change.
 */

#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "test_common.h"

#define	GATE_HOLD	"debug.mac_capability.test_issuer_oes_gate_hold"
#define	ALLOC_FAIL	"debug.mac_capability.test_issuer_oes_alloc_fail"
#define	EXCLUDE_SELF	"debug.mac_capability.test_issuer_exclude_self"
#define	DROP_FILE	"cache_drop.file"
#define	DROP_MNT	"cache_drop.mnt"

static int
gate_hold(int v)
{

	return (sysctlbyname(GATE_HOLD, NULL, NULL, &v, sizeof(v)));
}

/* Is the hook named live?  -1 if security.oes.gate.hooks has no such line. */
static int
hook_live(const char *name)
{
	char *buf, *line, *p;
	size_t len;
	int live;

	len = 0;
	if (sysctlbyname("security.oes.gate.hooks", NULL, &len, NULL, 0) != 0)
		return (-1);
	buf = malloc(len + 1);
	if (buf == NULL ||
	    sysctlbyname("security.oes.gate.hooks", buf, &len, NULL, 0) != 0) {
		free(buf);
		return (-1);
	}
	buf[len] = '\0';
	live = -1;
	for (line = strtok(buf, "\n"); line != NULL; line = strtok(NULL, "\n")) {
		p = strchr(line, ' ');
		if (p == NULL || strncmp(p + 1, name, strlen(name)) != 0 ||
		    p[1 + strlen(name)] != ' ')
			continue;
		p = strstr(line, " live ");
		if (p != NULL)
			live = atoi(p + 6);
		break;
	}
	free(buf);
	return (live);
}

struct adder {
	int		fd;
	oes_cache_entry_t entry;
	int		error;
	int		write_live;	/* VNODE_CHECK_WRITE when the add returned */
};

static void *
add_entry(void *arg)
{
	struct adder *a = arg;

	a->error = ioctl(a->fd, OES_IOC_CACHE_ADD, &a->entry) == 0 ? 0 : errno;
	a->write_live = hook_live("VNODE_CHECK_WRITE");
	return (NULL);
}

/*
 * An AUTH_OPEN of a descendant, answered, gives the keys of a valid cache
 * entry for this client.
 */
static void
make_entry(int fd, const char *path, oes_cache_entry_t *e)
{
	oes_event_type_t ev = OES_EVENT_AUTH_OPEN;
	oes_response_t resp;
	test_msg_buf buf;
	pid_t pid;
	int status, f;

	ATF_REQUIRE(test_set_descendants_scope(fd) == 0);
	ATF_REQUIRE(test_set_mode(fd, OES_MODE_AUTH) == 0);
	ATF_REQUIRE(test_subscribe(fd, &ev, 1, OES_SUB_REPLACE) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		f = open(path, O_RDONLY);
		_exit(f >= 0 ? 0 : 1);
	}
	for (;;) {
		ATF_REQUIRE(test_wait_event(fd, &buf.msg, INFTIM) == 0);
		if (buf.msg.em_action != OES_ACTION_AUTH)
			continue;
		memset(&resp, 0, sizeof(resp));
		resp.er_id = buf.msg.em_id;
		resp.er_result = OES_AUTH_ALLOW;
		ATF_REQUIRE(write(fd, &resp, sizeof(resp)) ==
		    (ssize_t)sizeof(resp));
		if (buf.msg.em_event == OES_EVENT_AUTH_OPEN &&
		    buf.msg.em_process.ep_pid == pid)
			break;
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	memset(e, 0, sizeof(*e));
	e->ece_key.eck_event = OES_EVENT_AUTH_OPEN;
	e->ece_key.eck_flags = OES_CACHE_KEY_PROCESS | OES_CACHE_KEY_FILE;
	e->ece_key.eck_op_flags = buf.msg.em_event_data.open.access;
	e->ece_key.eck_process = buf.msg.em_process.ep_token;
	e->ece_key.eck_imageid = buf.msg.em_process.ep_imageid;
	e->ece_key.eck_file = buf.msg.em_event_data.open.file.ef_token;
	e->ece_result = OES_AUTH_ALLOW;
	e->ece_ttl_ms = OES_MAX_CACHE_TTL_MS;
}

ATF_TC_WITH_CLEANUP(second_add_waits_for_gate);
ATF_TC_HEAD(second_add_waits_for_gate, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A cache add racing the client's first one returns only once the "
	    "invalidating hooks are live");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(second_add_waits_for_gate, tc)
{
	struct adder a, b;
	pthread_t ta, tb;
	char path[] = "cache_gate.XXXXXX";
	int fd, f, v;
	size_t len;

	len = sizeof(v);
	if (sysctlbyname(GATE_HOLD, &v, &len, NULL, 0) != 0)
		atf_tc_skip("DEFERRED_STACK_TIER: no %s: %s (test kernels only)",
		    GATE_HOLD, strerror(errno));
	if (hook_live("VNODE_CHECK_WRITE") != 0)
		atf_tc_fail("VNODE_CHECK_WRITE is already live (%d): another "
		    "client uses the cache, so the window cannot be shown",
		    hook_live("VNODE_CHECK_WRITE"));
	f = mkstemp(path);
	ATF_REQUIRE(f >= 0);
	close(f);
	fd = test_open_oes();
	ATF_REQUIRE(fd >= 0);
	make_entry(fd, path, &a.entry);

	a.fd = b.fd = fd;
	b.entry = a.entry;
	ATF_REQUIRE_MSG(gate_hold(1) == 0, "%s: %s", GATE_HOLD,
	    strerror(errno));
	ATF_REQUIRE(pthread_create(&ta, NULL, add_entry, &a) == 0);
	/* Returns once the first add's gate update has parked. */
	ATF_REQUIRE_MSG(gate_hold(2) == 0, "waiting for the park: %s",
	    strerror(errno));
	ATF_REQUIRE(pthread_create(&tb, NULL, add_entry, &b) == 0);
	ATF_REQUIRE(pthread_join(tb, NULL) == 0);
	/* A second add that did not wait left the first one parked. */
	ATF_REQUIRE(gate_hold(0) == 0);
	ATF_REQUIRE(pthread_join(ta, NULL) == 0);

	ATF_CHECK_EQ_MSG(a.error, 0, "first add: %s", strerror(a.error));
	ATF_CHECK_EQ_MSG(b.error, 0, "second add: %s", strerror(b.error));
	ATF_CHECK_EQ_MSG(b.write_live, 1, "the second add returned while "
	    "VNODE_CHECK_WRITE was not live (%d)", b.write_live);
	ATF_CHECK_EQ(a.write_live, 1);
	close(fd);
	(void)unlink(path);
}

ATF_TC_CLEANUP(second_add_waits_for_gate, tc)
{

	/* The hold also ends with the process that armed it; say so anyway. */
	(void)gate_hold(0);
}

/*
 * A child that makes one change when told to: a one-byte write to fd, or,
 * with a mapping, an mprotect that makes it writable.
 */
struct changer {
	pid_t	pid;
	int	cmd;		/* the parent's end of the start pipe */
	int	res;		/* the parent's end of the errno pipe */
};

static int
changer_result(const struct changer *c)
{
	int error;

	ATF_REQUIRE_MSG(read(c->res, &error, sizeof(error)) ==
	    (ssize_t)sizeof(error), "the child ended without a result");
	return (error);
}

static void
changer_start(struct changer *c, int fd, void *map, bool exclude)
{
	int cmd[2], res[2], error, one;
	char go;

	ATF_REQUIRE(pipe(cmd) == 0);
	ATF_REQUIRE(pipe(res) == 0);
	c->pid = fork();
	ATF_REQUIRE(c->pid >= 0);
	if (c->pid == 0) {
		(void)close(cmd[1]);
		(void)close(res[0]);
		error = 0;
		one = 1;
		if (exclude && sysctlbyname(EXCLUDE_SELF, NULL, NULL, &one,
		    sizeof(one)) != 0)
			error = errno;
		if (write(res[1], &error, sizeof(error)) !=
		    (ssize_t)sizeof(error))
			_exit(1);
		if (read(cmd[0], &go, 1) != 1)
			_exit(1);
		error = 0;
		if (map != NULL) {
			if (mprotect(map, getpagesize(),
			    PROT_READ | PROT_WRITE) != 0)
				error = errno;
		} else if (write(fd, "x", 1) != 1)
			error = errno;
		if (write(res[1], &error, sizeof(error)) !=
		    (ssize_t)sizeof(error))
			_exit(1);
		_exit(0);
	}
	(void)close(cmd[0]);
	(void)close(res[1]);
	c->cmd = cmd[1];
	c->res = res[0];
	error = changer_result(c);
	ATF_REQUIRE_MSG(error == 0, "%s: %s", EXCLUDE_SELF, strerror(error));
}

/* Let the child make its change; its errno. */
static int
changer_go(struct changer *c)
{
	int error, status;

	ATF_REQUIRE(write(c->cmd, "g", 1) == 1);
	error = changer_result(c);
	ATF_REQUIRE(waitpid(c->pid, &status, 0) == c->pid);
	ATF_REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	(void)close(c->cmd);
	(void)close(c->res);
	return (error);
}

static struct oes_stats
drop_stats(int fd)
{
	struct oes_stats st;

	memset(&st, 0, sizeof(st));
	ATF_REQUIRE_MSG(ioctl(fd, OES_IOC_GET_STATS, &st) == 0,
	    "OES_IOC_GET_STATS: %s", strerror(errno));
	return (st);
}

/* A client holding one entry, on DROP_FILE. */
static int
drop_client(void)
{
	oes_cache_entry_t entry;
	int fd;

	fd = test_open_oes();
	ATF_REQUIRE(fd >= 0);
	make_entry(fd, DROP_FILE, &entry);
	ATF_REQUIRE_MSG(ioctl(fd, OES_IOC_CACHE_ADD, &entry) == 0,
	    "OES_IOC_CACHE_ADD: %s", strerror(errno));
	return (fd);
}

static int
drop_file(void)
{
	int f;

	f = open(DROP_FILE, O_CREAT | O_EXCL | O_RDWR, 0600);
	ATF_REQUIRE_MSG(f >= 0, "%s: %s", DROP_FILE, strerror(errno));
	return (f);
}

static int
alloc_fail_set(int pid)
{

	return (sysctlbyname(ALLOC_FAIL, NULL, NULL, &pid, sizeof(pid)));
}

static void
alloc_fail_require(void)
{
	size_t len;
	int v;

	len = sizeof(v);
	if (sysctlbyname(ALLOC_FAIL, &v, &len, NULL, 0) != 0)
		atf_tc_skip("DEFERRED_TEST_KERNEL_TIER: no %s: %s (test "
		    "kernels only)", ALLOC_FAIL, strerror(errno));
}

/* The child writes the entry's file while its records find no memory. */
static void
drop_without_record(bool exclude)
{
	struct changer c;
	struct oes_stats before, after;
	int error, f, fd;

	f = drop_file();
	changer_start(&c, f, NULL, exclude);
	fd = drop_client();
	ATF_REQUIRE_MSG(alloc_fail_set(c.pid) == 0, "%s: %s", ALLOC_FAIL,
	    strerror(errno));
	before = drop_stats(fd);
	ATF_REQUIRE_EQ_MSG(1, before.es_cache_entries, "%u entries before the "
	    "write", before.es_cache_entries);
	error = changer_go(&c);
	after = drop_stats(fd);
	ATF_REQUIRE(alloc_fail_set(0) == 0);

	ATF_CHECK_EQ_MSG(0, error, "write: %s", strerror(error));
	ATF_REQUIRE_MSG(after.es_alloc_failures > before.es_alloc_failures,
	    "the write asked for no record: nothing was tested");
	ATF_CHECK_EQ_MSG(0, after.es_cache_entries, "a write without an event "
	    "record left %u entries cached", after.es_cache_entries);
	(void)close(fd);
	(void)close(f);
}

ATF_TC_WITH_CLEANUP(drop_no_record);
ATF_TC_HEAD(drop_no_record, tc)
{
	atf_tc_set_md_var(tc, "descr", "A write whose event record cannot be "
	    "allocated still drops the cached decisions on the file");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(drop_no_record, tc)
{

	alloc_fail_require();
	drop_without_record(false);
}
ATF_TC_CLEANUP(drop_no_record, tc)
{

	(void)alloc_fail_set(0);
}

ATF_TC_WITH_CLEANUP(drop_no_record_excluded);
ATF_TC_HEAD(drop_no_record_excluded, tc)
{
	atf_tc_set_md_var(tc, "descr", "The same for a write by an excluded "
	    "process, which is never denied for it");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(drop_no_record_excluded, tc)
{
	size_t len;
	int v;

	alloc_fail_require();
	len = sizeof(v);
	if (sysctlbyname("kern.mac_capability.test_issuer", &v, &len, NULL,
	    0) != 0 || v != 1)
		atf_tc_skip("DEFERRED_STACK_TIER: %s needs "
		    "kern.mac_capability.test_issuer=1", EXCLUDE_SELF);
	drop_without_record(true);
}
ATF_TC_CLEANUP(drop_no_record_excluded, tc)
{

	(void)alloc_fail_set(0);
}

ATF_TC_WITH_CLEANUP(drop_unreadable_attributes);
ATF_TC_HEAD(drop_unreadable_attributes, tc)
{
	atf_tc_set_md_var(tc, "descr", "A change to a file whose attributes "
	    "cannot be read, one on a forcibly unmounted file system, drops "
	    "every cached decision");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(drop_unreadable_attributes, tc)
{
	struct iovec iov[] = {
		{ __DECONST(char *, "fstype"), sizeof("fstype") },
		{ __DECONST(char *, "tmpfs"), sizeof("tmpfs") },
		{ __DECONST(char *, "fspath"), sizeof("fspath") },
		{ __DECONST(char *, DROP_MNT), sizeof(DROP_MNT) },
	};
	struct changer c;
	struct oes_stats st;
	int error, f, fd;

	ATF_REQUIRE(mkdir(DROP_MNT, 0755) == 0);
	ATF_REQUIRE_MSG(nmount(iov, nitems(iov), 0) == 0, "mount tmpfs: %s",
	    strerror(errno));
	f = open(DROP_MNT "/file", O_CREAT | O_EXCL | O_RDWR, 0600);
	ATF_REQUIRE_MSG(f >= 0, "open: %s", strerror(errno));
	ATF_REQUIRE_MSG(unmount(DROP_MNT, MNT_FORCE) == 0, "unmount: %s",
	    strerror(errno));
	changer_start(&c, f, NULL, false);
	ATF_REQUIRE(close(drop_file()) == 0);
	fd = drop_client();
	st = drop_stats(fd);
	ATF_REQUIRE_EQ_MSG(1, st.es_cache_entries, "%u entries before the "
	    "write", st.es_cache_entries);

	error = changer_go(&c);
	ATF_REQUIRE_MSG(error != 0, "a write to an unmounted file worked: its "
	    "attributes could be read too");
	st = drop_stats(fd);
	ATF_CHECK_EQ_MSG(0, st.es_cache_entries, "a write to an unidentified "
	    "file left %u entries cached", st.es_cache_entries);
	(void)close(fd);
	(void)close(f);
}
ATF_TC_CLEANUP(drop_unreadable_attributes, tc)
{

	(void)unmount(DROP_MNT, MNT_FORCE);
}

ATF_TC(keep_anonymous_mprotect);
ATF_TC_HEAD(keep_anonymous_mprotect, tc)
{
	atf_tc_set_md_var(tc, "descr", "Making anonymous memory writable "
	    "changes no file and drops no cached decision");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(keep_anonymous_mprotect, tc)
{
	struct changer c;
	struct oes_stats st;
	void *map;
	int error, fd;

	map = mmap(NULL, getpagesize(), PROT_READ, MAP_ANON | MAP_PRIVATE, -1,
	    0);
	ATF_REQUIRE(map != MAP_FAILED);
	ATF_REQUIRE(close(drop_file()) == 0);
	changer_start(&c, -1, map, false);
	fd = drop_client();
	st = drop_stats(fd);
	ATF_REQUIRE_EQ_MSG(1, st.es_cache_entries, "%u entries before the "
	    "mprotect", st.es_cache_entries);

	error = changer_go(&c);
	ATF_REQUIRE_MSG(error == 0, "mprotect: %s", strerror(error));
	st = drop_stats(fd);
	ATF_CHECK_EQ_MSG(1, st.es_cache_entries, "an anonymous mprotect left "
	    "%u entries cached", st.es_cache_entries);
	(void)close(fd);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, second_add_waits_for_gate);
	ATF_TP_ADD_TC(tp, drop_no_record);
	ATF_TP_ADD_TC(tp, drop_no_record_excluded);
	ATF_TP_ADD_TC(tp, drop_unreadable_attributes);
	ATF_TP_ADD_TC(tp, keep_anonymous_mprotect);
	return (atf_no_error());
}
