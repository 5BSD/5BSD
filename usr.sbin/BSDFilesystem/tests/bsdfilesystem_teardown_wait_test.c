/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Mapped-state slice G0 (mapped-state-library.md 7.3, 7.6, 15.3) through the
 * daemon's own claim path, grant(), on a real ZFS pool:
 *
 *  - a durable claim has sync, recordsize and primarycache set on itself at
 *    creation and, where not local, at every writable open, so the provider
 *    dataset's values do not reach it;
 *  - a claim relaunched right after SIGKILL of the previous holder waits in
 *    the kernel for the last-anchor teardown (ZFD_MOUNT_F_WAIT, "zfdmtw")
 *    and gets the store, where before G0 it retried EBUSY with usleep(3).
 *
 * The relaunch case holds the teardown with the test kernel's unmount hold
 * (options VFS_TEST_HOOKS, GENERIC-TEST; elsewhere it skips with
 * DEFERRED_TEST_KERNEL_TIER) and watches the claim with a guest dtrace(1).
 * Every wait is on an event: the hold's wait sysctl, a pipe, a child's exit,
 * or the observer's output.  Residual (accepted 2026-12-21): a regression
 * that left the relaunched claim asleep anywhere but "zfdmtw" while the hold
 * is held would hang relaunch_after_kill_waits until the ATF timeout.
 */

#include <atf-c.h>

#include "../request.c"
#include "zfshandle_test_helpers.h"

#include <sys/mount.h>
#include <sys/sysctl.h>

#define	HOLD_FSID	"debug.vfs.test_unmount_hold_fsid"
#define	HOLD_WAIT	"debug.vfs.test_unmount_hold_wait"
#define	HOLD_RELEASE	"debug.vfs.test_unmount_hold_release"
/* The wait message of a ZFD_MOUNT_F_WAIT claim's sleep (zfs_handle.c). */
#define	MOUNT_WAIT_WMESG	"zfdmtw"
#define	CLAIM		"store"
#define	CONTAINER	"org.test.g0/client"

struct claim_env {
	struct bsdfilesystem_state	st;
	struct tzfs_conn		conn;
	struct bsdfilesystem_request	rq;
	char				provider[256];
	char				claim_ds[512];
};

/*
 * The provider dataset (sync=disabled, recordsize=128k, primarycache=
 * metadata: values a claim must not inherit) and a persistent claim request
 * for CLAIM, delivered mounted.
 */
static void
claim_env_init(const atf_tc_t *tc, struct claim_env *e)
{
	char ns[BSDFILESYSTEM_MAXPATH];
	int root;

	memset(e, 0, sizeof(*e));
	zht_require(tc);
	zht_pool_create(tc);
	snprintf(e->provider, sizeof(e->provider), "%s/provider", zht_pool);
	ATF_REQUIRE_EQ(0, zht_systemf("zfs create -o mountpoint=none "
	    "-o sync=disabled -o recordsize=128k -o primarycache=metadata %s",
	    e->provider));
	root = tzfs_open(e->provider, ZH_ALL_RIGHTS, ZHF_SUBTREE);
	ATF_REQUIRE_MSG(root >= 0, "tzfs_open %s: %s", e->provider,
	    strerror(errno));
	e->st.persistent_fd = e->st.ephemeral_fd = e->st.boot_fd = -1;
	e->st.lease_fd = e->st.root_fd = e->st.zfs_fd = -1;
	bsdfilesystem_config_defaults(&e->st.cfg);
	e->st.persistent_fd = root;
	strlcpy(e->st.cfg.persistent, e->provider,
	    sizeof(e->st.cfg.persistent));
	e->st.cfg.default_refquota = 0;
	strlcpy(e->conn.container, CONTAINER, sizeof(e->conn.container));
	conn_anchors_init(&e->conn);
	strlcpy(e->rq.dataset, CLAIM, sizeof(e->rq.dataset));
	e->rq.op = BSDFILESYSTEM_OP_REQUEST;
	e->rq.lifetime = BSDFILESYSTEM_PERSISTENT;
	e->rq.scope = BSDFILESYSTEM_SCOPE_UNIT;
	e->rq.rights = ZH_MOUNT;
	e->rq.deliver = BSDFILESYSTEM_DELIVER_MOUNTED;
	ATF_REQUIRE(storage_namespace_scope(e->conn.container,
	    (const char (*)[64])e->conn.groups, e->rq.scope, e->rq.group,
	    e->rq.lifetime, ns, sizeof(ns)));
	snprintf(e->claim_ds, sizeof(e->claim_ds), "%s/%s/%s", e->provider, ns,
	    CLAIM);
}

/* grant() as the daemon's worker runs it; the directory, or -1 and errno. */
static int
claim(struct claim_env *e, int *keepp)
{
	char dataset[BSDFILESYSTEM_MAXPATH];

	return (grant(&e->st, &e->conn, &e->rq, dataset, sizeof(dataset),
	    keepp));
}

/* zfs get of one property of ds: its value and source, "-" if none. */
static void
zfs_get(const char *ds, const char *prop, char *value, size_t vlen,
    char *source, size_t slen)
{
	char cmd[768], line[256], *tab;
	FILE *p;

	snprintf(cmd, sizeof(cmd), "zfs get -H -p -o value,source %s %s",
	    prop, ds);
	p = popen(cmd, "r");
	ATF_REQUIRE(p != NULL);
	ATF_REQUIRE_MSG(fgets(line, sizeof(line), p) != NULL, "%s: no output",
	    cmd);
	ATF_REQUIRE_EQ_MSG(0, pclose(p), "%s failed", cmd);
	line[strcspn(line, "\n")] = '\0';
	tab = strchr(line, '\t');
	ATF_REQUIRE_MSG(tab != NULL, "%s: \"%s\"", cmd, line);
	*tab = '\0';
	strlcpy(value, line, vlen);
	strlcpy(source, tab + 1, slen);
}

static void
check_local(const char *ds, const char *prop, const char *want)
{
	char value[64], source[64];

	zfs_get(ds, prop, value, sizeof(value), source, sizeof(source));
	ATF_CHECK_MSG(strcmp(value, want) == 0 && strcmp(source, "local") == 0,
	    "%s of the claim: %s (%s), expected %s (local)", prop, value,
	    source, want);
}

ATF_TC_WITH_CLEANUP(claim_local_properties);
ATF_TC_HEAD(claim_local_properties, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "G0-5: a durable claim has sync, recordsize and primarycache set "
	    "on itself at creation and again at a writable open; a local "
	    "value is kept");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.progs", "zpool zfs");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(claim_local_properties, tc)
{
	struct claim_env e;
	char pagesize[32];
	int dfd, keep;

	claim_env_init(tc, &e);
	dfd = claim(&e, &keep);
	ATF_REQUIRE_MSG(dfd >= 0, "claim: %s", strerror(errno));
	snprintf(pagesize, sizeof(pagesize), "%d", getpagesize());
	check_local(e.claim_ds, "sync", "standard");
	check_local(e.claim_ds, "recordsize", pagesize);
	check_local(e.claim_ds, "primarycache", "all");
	ATF_REQUIRE(close(dfd) == 0);
	ATF_REQUIRE(close(keep) == 0);

	/*
	 * An existing claim whose values were set back to inherited (as a
	 * claim made before G0 has them) gets them again at its next
	 * writable open; a value an operator set on the claim is kept.
	 */
	ATF_REQUIRE_EQ(0, zht_systemf("zfs inherit sync %s", e.claim_ds));
	ATF_REQUIRE_EQ(0, zht_systemf("zfs inherit primarycache %s",
	    e.claim_ds));
	ATF_REQUIRE_EQ(0, zht_systemf("zfs set recordsize=65536 %s",
	    e.claim_ds));
	dfd = claim(&e, &keep);
	ATF_REQUIRE_MSG(dfd >= 0, "reopen: %s", strerror(errno));
	check_local(e.claim_ds, "sync", "standard");
	check_local(e.claim_ds, "primarycache", "all");
	check_local(e.claim_ds, "recordsize", "65536");
	ATF_REQUIRE(close(dfd) == 0);
	ATF_REQUIRE(close(keep) == 0);
	close(e.st.persistent_fd);
}
ATF_TC_CLEANUP(claim_local_properties, tc)
{
	zht_pool_cleanup(tc);
}


/* One TXN_BEGIN or TXN_COMMIT of CLAIM through the daemon's version path. */
static void
txn_op(struct claim_env *e, uint32_t op, const char *version,
    struct tzfs_msg *message)
{
	struct bsdfilesystem_version_request vrq;

	memset(&vrq, 0, sizeof(vrq));
	vrq.op = op;
	vrq.lifetime = e->rq.lifetime;
	vrq.scope = e->rq.scope;
	strlcpy(vrq.dataset, CLAIM, sizeof(vrq.dataset));
	strlcpy(vrq.version, version, sizeof(vrq.version));
	memset(message, 0, sizeof(*message));
	message->reply_fd = -1;
	bsdfilesystem_serve_version(&e->st, &e->conn, &vrq, message);
	ATF_REQUIRE(message->replied);
}

ATF_TC_WITH_CLEANUP(txn_staging_local_properties);
ATF_TC_HEAD(txn_staging_local_properties, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "G0-7: a transaction's staging clone has the claim's local "
	    "properties while the consumer writes, so a file written inside "
	    "keeps the page recordsize after the commit");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.progs", "zpool zfs");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(txn_staging_local_properties, tc)
{
	struct claim_env e;
	struct tzfs_msg message;
	struct stat sb;
	char buf[4096], clone_ds[768], pagesize[32], version[64];
	char *slash;
	int dfd, fd, keep;

	claim_env_init(tc, &e);
	dfd = claim(&e, &keep);
	ATF_REQUIRE_MSG(dfd >= 0, "claim: %s", strerror(errno));
	/* The commit renames the claim, which must not be mounted. */
	ATF_REQUIRE(close(dfd) == 0);
	ATF_REQUIRE(close(keep) == 0);

	txn_op(&e, BSDFILESYSTEM_OP_TXN_BEGIN, "", &message);
	ATF_REQUIRE_EQ_MSG(0, message.reply.vrp.status, "TXN_BEGIN: %s",
	    strerror(message.reply.vrp.status));
	ATF_REQUIRE(message.reply_fd >= 0);
	strlcpy(version, message.reply.vrp.version, sizeof(version));
	strlcpy(clone_ds, e.claim_ds, sizeof(clone_ds));
	slash = strrchr(clone_ds, '/');
	ATF_REQUIRE(slash != NULL);
	snprintf(slash + 1, sizeof(clone_ds) - (slash + 1 - clone_ds), "%s",
	    version);
	/*
	 * While the consumer writes: sync=standard on the clone itself, so
	 * its fsync(2)s are not voided by the provider's sync=disabled, and
	 * the page recordsize.
	 */
	snprintf(pagesize, sizeof(pagesize), "%d", getpagesize());
	check_local(clone_ds, "sync", "standard");
	check_local(clone_ds, "recordsize", pagesize);
	check_local(clone_ds, "primarycache", "all");

	/* 64 KiB: one block under 128k records, page-sized blocks under G0. */
	fd = openat(message.reply_fd, "staged", O_CREAT | O_WRONLY, 0644);
	ATF_REQUIRE(fd >= 0);
	memset(buf, 'g', sizeof(buf));
	for (unsigned i = 0; i < 65536 / sizeof(buf); i++)
		ATF_REQUIRE(write(fd, buf, sizeof(buf)) == (ssize_t)sizeof(buf));
	ATF_REQUIRE(fsync(fd) == 0);
	ATF_REQUIRE(close(fd) == 0);
	ATF_REQUIRE(close(message.reply_fd) == 0);

	txn_op(&e, BSDFILESYSTEM_OP_TXN_COMMIT, version, &message);
	ATF_REQUIRE_EQ_MSG(0, message.reply.rp.status, "TXN_COMMIT: %s",
	    strerror(message.reply.rp.status));
	check_local(e.claim_ds, "recordsize", pagesize);
	dfd = claim(&e, &keep);
	ATF_REQUIRE_MSG(dfd >= 0, "claim after the commit: %s",
	    strerror(errno));
	ATF_REQUIRE(fstatat(dfd, "staged", &sb, 0) == 0);
	/* A ZFS file reports its own block size in st_blksize. */
	ATF_CHECK_EQ_MSG(getpagesize(), (int)sb.st_blksize, "a file written "
	    "in the transaction has %d-byte blocks after the commit",
	    (int)sb.st_blksize);
	ATF_REQUIRE(close(dfd) == 0);
	ATF_REQUIRE(close(keep) == 0);
	close(e.st.persistent_fd);
}
ATF_TC_CLEANUP(txn_staging_local_properties, tc)
{
	zht_pool_cleanup(tc);
}
static void
require_hooks(void)
{
	size_t len;

	len = 0;
	if (sysctlbyname(HOLD_FSID, NULL, &len, NULL, 0) != 0)
		atf_tc_skip("DEFERRED_TEST_KERNEL_TIER: needs the unmount hold "
		    "of the test kernel (GENERIC-TEST, %s)", HOLD_FSID);
}

static void
hold_write(const char *knob)
{
	int one = 1;

	ATF_REQUIRE_MSG(sysctlbyname(knob, NULL, NULL, &one,
	    sizeof(one)) == 0, "%s: %s", knob, strerror(errno));
}

static int
wait_exit(pid_t pid)
{
	int status;

	while (waitpid(pid, &status, 0) == -1)
		ATF_REQUIRE_MSG(errno == EINTR, "waitpid %d: %s", (int)pid,
		    strerror(errno));
	return (status);
}

/*
 * The previous instance: a child that claims the store through grant(),
 * writes "kept" in it, reports the mount's fsid and blocks until SIGKILLed.
 * The worker's leaf handle and the delivered directory are its anchors.
 */
static pid_t
holder(struct claim_env *e, fsid_t *fsid, int *blockp)
{
	struct statfs sf;
	pid_t pid;
	int block[2], out[2], dfd, fd, keep;
	char c;

	ATF_REQUIRE(pipe(block) == 0);
	ATF_REQUIRE(pipe(out) == 0);
	(void)fflush(NULL);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(block[1]);
		close(out[0]);
		dfd = claim(e, &keep);
		if (dfd < 0)
			_exit(120);
		fd = openat(dfd, "kept", O_CREAT | O_WRONLY, 0644);
		if (fd < 0 || write(fd, "held", 4) != 4 || fsync(fd) != 0 ||
		    close(fd) != 0 || fstatfs(dfd, &sf) != 0)
			_exit(121);
		if (write(out[1], &sf.f_fsid, sizeof(sf.f_fsid)) !=
		    sizeof(sf.f_fsid))
			_exit(122);
		(void)read(block[0], &c, 1);	/* until SIGKILL */
		_exit(123);
	}
	close(block[0]);
	close(out[1]);
	ATF_REQUIRE_EQ_MSG((ssize_t)sizeof(*fsid), read(out[0], fsid,
	    sizeof(*fsid)), "the first instance exited before claiming");
	close(out[0]);
	*blockp = block[1];
	return (pid);
}

struct relaunch_rep {
	int	error;		/* grant()'s errno, 0 on success */
	int	readback;	/* 0: "kept" read back */
};

/* The relaunched instance: grant() once told to, then a report. */
static pid_t
relauncher(struct claim_env *e, int *gop, int *repp)
{
	struct relaunch_rep rep;
	pid_t pid;
	int go[2], out[2], dfd, fd, keep;
	char c, data[8];

	ATF_REQUIRE(pipe(go) == 0);
	ATF_REQUIRE(pipe(out) == 0);
	(void)fflush(NULL);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(go[1]);
		close(out[0]);
		if (read(go[0], &c, 1) != 1)
			_exit(125);
		memset(&rep, 0, sizeof(rep));
		rep.readback = -1;
		dfd = claim(e, &keep);
		if (dfd < 0)
			rep.error = errno;
		else if ((fd = openat(dfd, "kept", O_RDONLY)) >= 0) {
			if (read(fd, data, sizeof(data)) == 4 &&
			    memcmp(data, "held", 4) == 0)
				rep.readback = 0;
			close(fd);
		}
		_exit(write(out[1], &rep, sizeof(rep)) == sizeof(rep) ? 0 :
		    124);
	}
	close(go[0]);
	close(out[1]);
	*gop = go[1];
	*repp = out[0];
	return (pid);
}

/*
 * A guest dtrace(1) whose clauses match only the watched pid ($1, so dtrace
 * never grabs it): "slept" at its first sleep with wmesg, "exited" at its
 * exit.  Returns once it is armed.
 */
static FILE *
observer(pid_t watched, const char *wmesg, pid_t *dtracep)
{
	char pidarg[32], script[512], line[64];
	FILE *out;
	pid_t pid;
	int pout[2];
	bool armed;

	ATF_REQUIRE(pipe(pout) == 0);
	snprintf(pidarg, sizeof(pidarg), "%d", (int)watched);
	ATF_REQUIRE((size_t)snprintf(script, sizeof(script),
	    "BEGIN { printf(\"armed\\n\"); } "
	    "sched:::sleep /pid == $1 && "
	    "stringof(curthread->td_wmesg) == \"%s\"/ "
	    "{ printf(\"slept\\n\"); exit(0); } "
	    "proc:::exit /pid == $1/ "
	    "{ printf(\"exited\\n\"); exit(0); }", wmesg) < sizeof(script));
	(void)fflush(NULL);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (dup2(pout[1], STDOUT_FILENO) != STDOUT_FILENO)
			_exit(126);
		closefrom(3);
		execl("/usr/sbin/dtrace", "dtrace", "-q", "-n", script,
		    pidarg, (char *)NULL);
		_exit(127);
	}
	close(pout[1]);
	out = fdopen(pout[0], "r");
	ATF_REQUIRE(out != NULL);
	armed = false;
	while (!armed && fgets(line, sizeof(line), out) != NULL)
		armed = strcmp(line, "armed\n") == 0;
	ATF_REQUIRE_MSG(armed, "dtrace exited before arming");
	*dtracep = pid;
	return (out);
}

/* The observer's verdict at its exit: true for the sleep. */
static bool
observed_sleep(FILE *out, pid_t dtrace)
{
	char line[64];
	int status;
	bool ended, slept;

	ended = slept = false;
	while (fgets(line, sizeof(line), out) != NULL) {
		if (strcmp(line, "\n") == 0)
			continue;
		if (strcmp(line, "slept\n") == 0)
			ended = slept = true;
		else if (strcmp(line, "exited\n") == 0)
			ended = true;
		else
			ATF_REQUIRE_MSG(false, "unexpected observer line "
			    "\"%.*s\"", (int)strcspn(line, "\n"), line);
	}
	fclose(out);
	status = wait_exit(dtrace);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "dtrace: status %#x", status);
	ATF_REQUIRE_MSG(ended, "dtrace exited with no event");
	return (slept);
}

ATF_TC_WITH_CLEANUP(relaunch_after_kill_waits);
ATF_TC_HEAD(relaunch_after_kill_waits, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "G0-6: a claim relaunched right after SIGKILL of its holder waits "
	    "for the teardown in the kernel and gets the store (no EBUSY "
	    "retries)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.progs", "dtrace zpool zfs");
	atf_tc_set_md_var(tc, "require.kmods", "dtraceall");
	atf_tc_set_md_var(tc, "is.exclusive", "true");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_BODY(relaunch_after_kill_waits, tc)
{
	struct claim_env e;
	struct relaunch_rep rep;
	fsid_t fsid;
	FILE *out;
	pid_t dtrace, first, second;
	int block, go, repfd, status;
	bool slept;

	require_hooks();
	claim_env_init(tc, &e);
	first = holder(&e, &fsid, &block);
	ATF_REQUIRE_MSG(sysctlbyname(HOLD_FSID, NULL, NULL, &fsid,
	    sizeof(fsid)) == 0, "%s: %s", HOLD_FSID, strerror(errno));
	ATF_REQUIRE(kill(first, SIGKILL) == 0);
	/* Its exit dropped the last anchor; the release's unmount is held. */
	hold_write(HOLD_WAIT);

	second = relauncher(&e, &go, &repfd);
	out = observer(second, MOUNT_WAIT_WMESG, &dtrace);
	ATF_REQUIRE(write(go, "g", 1) == 1);
	slept = observed_sleep(out, dtrace);
	hold_write(HOLD_RELEASE);
	status = wait_exit(first);
	ATF_CHECK_MSG(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
	    "the first instance: status %#x", status);
	close(block);
	status = wait_exit(second);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "the relaunched instance: status %#x", status);
	ATF_REQUIRE_EQ_MSG((ssize_t)sizeof(rep), read(repfd, &rep,
	    sizeof(rep)), "no report from the relaunched instance");
	close(repfd);
	close(go);
	ATF_CHECK_MSG(slept, "the relaunched claim did not wait in the kernel "
	    "for the teardown (claim: %s)", strerror(rep.error));
	ATF_CHECK_EQ_MSG(0, rep.error, "the relaunched claim: %s",
	    strerror(rep.error));
	ATF_CHECK_EQ_MSG(0, rep.readback, "the first instance's data was not "
	    "in the relaunched store");
	close(e.st.persistent_fd);
}
ATF_TC_CLEANUP(relaunch_after_kill_waits, tc)
{
	static const fsid_t zero;
	int one = 1;

	(void)sysctlbyname(HOLD_RELEASE, NULL, NULL, &one, sizeof(one));
	(void)sysctlbyname(HOLD_FSID, NULL, NULL, &zero, sizeof(zero));
	zht_pool_cleanup(tc);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, claim_local_properties);
	ATF_TP_ADD_TC(tp, txn_staging_local_properties);
	ATF_TP_ADD_TC(tp, relaunch_after_kill_waits);
	return (atf_no_error());
}
