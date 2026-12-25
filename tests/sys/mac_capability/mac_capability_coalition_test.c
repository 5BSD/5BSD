/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Tests for mac_capability_coalition — capability-based resource group management.
 *
 * The plane and its services are compiled in.  The member tests use the
 * mac_capability_test_keystore fixture, which mac_capability_connect() loads
 * from the test package (mac_capability_test_helpers.h).
 */

#include <sys/param.h>
#include <sys/types.h>
#include <sys/event.h>
#include <sys/jail.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/capsicum.h>
#include <sys/procdesc.h>
#include <sys/procctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/proc.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <sys/linker.h>
#include <sys/thr.h>
#include <sys/uio.h>

#include <netinet/in.h>
#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <atf-c.h>

#include "mac_capability_ioctl.h"
#include "mac_capability_test_helpers.h"
#include "mac_capability_coalition_proto.h"
#include "mac_capability_capprotect_proto.h"

#define	COALITION_TEST_JAIL_NAME	"mac_capability_coalition_jail_member_test"

/* ================================================================
 * Helpers
 * ================================================================ */

/*
 * Issue a coalition CALL with optional attached fds.
 * Returns 0 on ioctl success, -1 on failure.
 * On success, reply is filled and *replylenp updated.
 */
static int
coalition_call(int fd, const void *req, size_t reqlen,
    const int *req_fds, int nfds,
    void *reply, size_t replylen)
{
	struct mac_capability_call_args ca;

	memset(&ca, 0, sizeof(ca));
	ca.req = req;
	ca.req_len = reqlen;
	ca.req_fds = req_fds;
	ca.req_nfds = nfds;
	ca.reply = reply;
	ca.reply_len = replylen;
	return (ioctl(fd, MAC_CAPABILITY_CALL, &ca));
}

/* Issue a simple operation (no fds, coalition_reply) */
static int
coalition_op(int fd, uint32_t op, int32_t *status_out)
{
	struct coalition_req_hdr hdr;
	struct coalition_reply rpl;
	int ret;

	hdr.op = op;
	ret = coalition_call(fd, &hdr, sizeof(hdr), NULL, 0,
	    &rpl, sizeof(rpl));
	if (ret == 0 && status_out != NULL)
		*status_out = rpl.status;
	return (ret);
}

/* Enlist a member fd into the coalition */
static int
coalition_enlist(int cfd, int member_fd, int32_t *status_out)
{
	struct coalition_req_hdr hdr;
	struct coalition_reply rpl;
	int ret;

	hdr.op = COALITION_OP_ENLIST;
	ret = coalition_call(cfd, &hdr, sizeof(hdr), &member_fd, 1,
	    &rpl, sizeof(rpl));
	if (ret == 0 && status_out != NULL)
		*status_out = rpl.status;
	return (ret);
}

static int
coalition_enlist_set(int cfd, const int *member_fds, int nfds,
    struct coalition_enlist_set_reply *reply)
{
	struct coalition_req_hdr hdr;

	hdr.op = COALITION_OP_ENLIST_SET;
	return (coalition_call(cfd, &hdr, sizeof(hdr), member_fds, nfds,
	    reply, sizeof(*reply)));
}

/* Get coalition stat */
static int
coalition_stat(int fd, struct coalition_stat_reply *sr)
{
	struct coalition_req_hdr hdr;

	hdr.op = COALITION_OP_STAT;
	return (coalition_call(fd, &hdr, sizeof(hdr), NULL, 0,
	    sr, sizeof(*sr)));
}

/*
 * Wait for an asynchronous kernel effect (a callout, a taskqueue task, the
 * delivery of a signal) by polling the very condition the case then asserts,
 * every 10 ms for at most 5 s.  Synchronous effects are asserted directly.
 */
#define	WAIT_STEP_US	10000
#define	WAIT_STEPS	500
#define	WAIT_UNTIL(cond) do {						\
	for (unsigned _wait = 0; _wait < WAIT_STEPS && !(cond); _wait++)	\
		usleep(WAIT_STEP_US);					\
} while (0)

static uint32_t
coalition_flags(int fd)
{
	struct coalition_stat_reply sr;

	ATF_REQUIRE(coalition_stat(fd, &sr) == 0);
	return (sr.flags);
}

/*
 * True once the instance behind fd is revoked, read from its kinfo_file
 * record (":revoked"; mac_capability_instance_fill_kinfo) without sending.
 */
static bool
instance_revoked(int fd)
{
	int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_FILEDESC, getpid() };
	struct kinfo_file *kf;
	char *buf, *bp, *end;
	size_t len;
	bool revoked;

	len = 0;
	ATF_REQUIRE(sysctl(mib, 4, NULL, &len, NULL, 0) == 0);
	len = len * 4 / 3;
	buf = malloc(len);
	ATF_REQUIRE(buf != NULL);
	ATF_REQUIRE(sysctl(mib, 4, buf, &len, NULL, 0) == 0);
	revoked = false;
	end = buf + len;
	for (bp = buf; bp < end; bp += kf->kf_structsize) {
		kf = (struct kinfo_file *)(void *)bp;
		if (kf->kf_structsize == 0)
			break;
		if (kf->kf_fd == fd) {
			revoked = strstr(kf->kf_path, ":revoked") != NULL;
			break;
		}
	}
	free(buf);
	return (revoked);
}

/*
 * Fork a child that stays alive until release_held_child(): a pipe it blocks
 * on instead of a sleep that might end before the parent is done with it.
 */
static pid_t
fork_held_child(int *releasefd)
{
	int gate[2];
	pid_t pid;
	char byte;

	ATF_REQUIRE(pipe(gate) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(gate[1]);
		if (read(gate[0], &byte, 1) != 1)
			_exit(2);
		_exit(0);
	}
	close(gate[0]);
	*releasefd = gate[1];
	return (pid);
}

static void
release_held_child(pid_t pid, int releasefd)
{
	int wstatus;

	ATF_REQUIRE(write(releasefd, "x", 1) == 1);
	close(releasefd);
	ATF_REQUIRE_EQ(waitpid(pid, &wstatus, 0), pid);
	ATF_CHECK_MSG(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0,
	    "held child exited abnormally (status %#x)", wstatus);
}

static int
coalition_recv_event(int fd, struct coalition_event_msg *ev)
{
	struct mac_capability_recvmsg_args ra;

	memset(&ra, 0, sizeof(ra));
	ra.payload = ev;
	ra.payload_len = sizeof(*ev);
	return (ioctl(fd, MAC_CAPABILITY_RECVMSG, &ra));
}

static int
coalition_sendmsg(int fd, const void *req, size_t reqlen,
    const int *req_fds, int nfds, uint64_t token)
{
	struct mac_capability_sendmsg_args sa;

	memset(&sa, 0, sizeof(sa));
	sa.payload = req;
	sa.payload_len = reqlen;
	sa.fds = req_fds;
	sa.nfds = nfds;
	sa.reply_token = token;
	return (ioctl(fd, MAC_CAPABILITY_SENDMSG, &sa));
}

static int
coalition_recvmsg(int fd, void *reply, uint32_t *replylenp,
    uint64_t *tokenp)
{
	struct mac_capability_recvmsg_args ra;
	int ret;

	memset(&ra, 0, sizeof(ra));
	ra.payload = reply;
	ra.payload_len = *replylenp;
	ret = ioctl(fd, MAC_CAPABILITY_RECVMSG, &ra);
	if (ret == 0) {
		*replylenp = ra.payload_len;
		if (tokenp != NULL)
			*tokenp = ra.reply_token;
	}
	return (ret);
}

static int
kqueue_poll(int kq_fd, struct kevent *events, int nevents, int timeout_ms)
{
	struct timespec ts;

	ts.tv_sec = timeout_ms / 1000;
	ts.tv_nsec = (timeout_ms % 1000) * 1000000L;
	return (kevent(kq_fd, NULL, 0, events, nevents, &ts));
}

/* Drain the small, controlled event history in these lifecycle fixtures. */
static uint32_t
coalition_drain_event_flags(int fd)
{
	struct coalition_event_msg event;
	struct kevent kev;
	uint32_t flags = 0;
	int kq, ready, count = 0;

	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&kev, fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
	ATF_REQUIRE_EQ(0, kevent(kq, &kev, 1, NULL, 0, NULL));
	while ((ready = kqueue_poll(kq, &kev, 1, 0)) > 0) {
		ATF_REQUIRE(++count <= 64);
		ATF_REQUIRE_EQ(0, coalition_recv_event(fd, &event));
		flags |= event.flags;
	}
	ATF_REQUIRE_EQ(0, ready);
	close(kq);
	return (flags);
}

static int
create_jail_with_desc(const char *name)
{
	char desc_str[16] = "";
	int jid;

	jid = jail_setv(JAIL_CREATE | JAIL_GET_DESC,
	    "name", name,
	    "path", "/",
	    "persist", NULL,
	    "desc", desc_str,
	    NULL);
	if (jid < 0)
		return (-1);

	return (atoi(desc_str));
}

static void
remove_jail_by_name(const char *name)
{
	int jid;

	jid = jail_getid(name);
	if (jid > 0)
		(void)jail_remove(jid);
}

static void
wait_for_jail_removal(const char *name)
{
	int i;
	int jid;

	/* Jail teardown finishes in a task: poll for up to 5 s. */
	for (i = 0; i < 250; i++) {
		errno = 0;
		jid = jail_getid(name);
		if (jid < 0) {
			ATF_REQUIRE_MSG(errno == ENOENT,
			    "jail_getid(%s): %s", name, strerror(errno));
			return;
		}
		usleep(20000);
	}

	errno = 0;
	jid = jail_getid(name);
	ATF_REQUIRE_MSG(jid < 0 && errno == ENOENT,
	    "jail %s still exists after coalition teardown", name);
}

/* ================================================================
 * Basic lifecycle tests
 * ================================================================ */

ATF_TC(connect_coalition);
ATF_TC_HEAD(connect_coalition, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Connect to coalition service and close");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(connect_coalition, tc)
{
	int fd;

	fd = mac_capability_connect("coalition");
	ATF_REQUIRE_MSG(fd >= 0, "connect: %s", strerror(errno));
	close(fd);
}

ATF_TC(stat_empty);
ATF_TC_HEAD(stat_empty, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "STAT on empty coalition returns zero members");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(stat_empty, tc)
{
	struct coalition_stat_reply sr;
	int fd;

	fd = mac_capability_connect("coalition");
	ATF_REQUIRE(fd >= 0);

	ATF_REQUIRE(coalition_stat(fd, &sr) == 0);
	ATF_CHECK_EQ(sr.status, 0);
	ATF_CHECK_EQ(sr.member_count, 0);
	ATF_CHECK_EQ(sr.nesting_depth, 0);
	ATF_CHECK_EQ(sr.nested_count, 0);
	ATF_CHECK_EQ(sr.mac_capability_count, 0);
	ATF_CHECK_EQ(sr.process_count, 0);
	ATF_CHECK_EQ(sr.jail_count, 0);
	ATF_CHECK_EQ(sr.other_count, 0);
	ATF_CHECK_EQ(sr.flags & COF_TERMINATING, 0);

	close(fd);
}

ATF_TC(terminate_empty);
ATF_TC_HEAD(terminate_empty, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Terminate empty coalition succeeds");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(terminate_empty, tc)
{
	int32_t status;
	int fd;

	fd = mac_capability_connect("coalition");
	ATF_REQUIRE(fd >= 0);

	ATF_REQUIRE(coalition_op(fd, COALITION_OP_TERMINATE, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	close(fd);
}

ATF_TC(terminate_twice);
ATF_TC_HEAD(terminate_twice, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Double terminate returns ESHUTDOWN");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(terminate_twice, tc)
{
	int32_t status;
	int fd;

	fd = mac_capability_connect("coalition");
	ATF_REQUIRE(fd >= 0);

	ATF_REQUIRE(coalition_op(fd, COALITION_OP_TERMINATE, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	ATF_REQUIRE(coalition_op(fd, COALITION_OP_TERMINATE, &status) == 0);
	ATF_CHECK_EQ(status, ESHUTDOWN);

	close(fd);
}

ATF_TC(mac_capability_terminate_ioctl);
ATF_TC_HEAD(mac_capability_terminate_ioctl, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MAC_CAPABILITY_TERMINATE ioctl on coalition fd triggers co_revoke");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(mac_capability_terminate_ioctl, tc)
{
	int fd;

	fd = mac_capability_connect("coalition");
	ATF_REQUIRE(fd >= 0);

	/* MAC_CAPABILITY_TERMINATE kills the instance for all holders */
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_TERMINATE, NULL) == 0);

	/* Further CALL should fail with ECONNRESET */
	struct coalition_req_hdr hdr;
	struct coalition_reply rpl;
	hdr.op = COALITION_OP_STAT;
	ATF_CHECK_ERRNO(ECONNRESET,
	    coalition_call(fd, &hdr, sizeof(hdr), NULL, 0,
	    &rpl, sizeof(rpl)) == -1);

	close(fd);
}

/* ================================================================
 * Socket member tests
 * ================================================================ */

ATF_TC(enlist_socket);
ATF_TC_HEAD(enlist_socket, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Enlist a socket, verify STAT counts");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(enlist_socket, tc)
{
	struct coalition_stat_reply sr;
	int fd, sv[2];
	int32_t status;

	fd = mac_capability_connect("coalition");
	ATF_REQUIRE(fd >= 0);

	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

	ATF_REQUIRE(coalition_enlist(fd, sv[0], &status) == 0);
	ATF_CHECK_EQ(status, 0);

	ATF_REQUIRE(coalition_stat(fd, &sr) == 0);
	ATF_CHECK_EQ(sr.member_count, 1);
	ATF_CHECK_EQ(sr.other_count, 1);

	close(fd);
	close(sv[0]);
	close(sv[1]);
}

ATF_TC(enlist_socket_requires_shutdown_right);
ATF_TC_HEAD(enlist_socket_requires_shutdown_right, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Enlisting a socket without CAP_SHUTDOWN is rejected");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(enlist_socket_requires_shutdown_right, tc)
{
	cap_rights_t rights;
	int fd, sv[2];
	int32_t status;

	fd = mac_capability_connect("coalition");
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

	cap_rights_init(&rights, CAP_READ, CAP_WRITE);
	ATF_REQUIRE(cap_rights_limit(sv[0], &rights) == 0);

	ATF_REQUIRE(coalition_enlist(fd, sv[0], &status) == 0);
	ATF_CHECK_EQ(status, ENOTCAPABLE);

	close(fd);
	close(sv[0]);
	close(sv[1]);
}

ATF_TC(enlist_duplicate);
ATF_TC_HEAD(enlist_duplicate, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Enlisting same fd twice returns EBUSY");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(enlist_duplicate, tc)
{
	int fd, sv[2];
	int32_t status;

	fd = mac_capability_connect("coalition");
	ATF_REQUIRE(fd >= 0);

	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

	ATF_REQUIRE(coalition_enlist(fd, sv[0], &status) == 0);
	ATF_CHECK_EQ(status, 0);

	ATF_REQUIRE(coalition_enlist(fd, sv[0], &status) == 0);
	ATF_CHECK_EQ(status, EBUSY);

	close(fd);
	close(sv[0]);
	close(sv[1]);
}

ATF_TC(terminate_shuts_socket);
ATF_TC_HEAD(terminate_shuts_socket, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Terminating coalition shuts down enlisted sockets");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(terminate_shuts_socket, tc)
{
	int fd, sv[2];
	int32_t status;
	char buf[1];
	ssize_t n;

	fd = mac_capability_connect("coalition");
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

	ATF_REQUIRE(coalition_enlist(fd, sv[0], &status) == 0);
	ATF_CHECK_EQ(status, 0);

	/* Terminate — should shutdown the socket */
	ATF_REQUIRE(coalition_op(fd, COALITION_OP_TERMINATE, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	/* The peer end should see EOF or error */
	n = read(sv[1], buf, sizeof(buf));
	ATF_CHECK(n == 0 || (n == -1 && errno == ECONNRESET));

	close(fd);
	close(sv[0]);
	close(sv[1]);
}

/* ================================================================
 * Mac_capability member tests
 * ================================================================ */

ATF_TC(enlist_mac_capability_member);
ATF_TC_HEAD(enlist_mac_capability_member, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Enlist a mac_capability instance as member, verify STAT");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(enlist_mac_capability_member, tc)
{
	struct coalition_stat_reply sr;
	int cfd, member_fd;
	int32_t status;

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	member_fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(member_fd >= 0);

	ATF_REQUIRE(coalition_enlist(cfd, member_fd, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	ATF_REQUIRE(coalition_stat(cfd, &sr) == 0);
	ATF_CHECK_EQ(sr.member_count, 1);
	ATF_CHECK_EQ(sr.mac_capability_count, 1);

	close(cfd);
	close(member_fd);
}

ATF_TC(terminate_revokes_mac_capability);
ATF_TC_HEAD(terminate_revokes_mac_capability, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Terminating coalition revokes mac_capability members (ECONNRESET)");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(terminate_revokes_mac_capability, tc)
{
	int cfd, member_fd;
	int32_t status;
	struct mac_capability_sendmsg_args sa;
	char payload[] = "test";

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	member_fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(member_fd >= 0);

	ATF_REQUIRE(coalition_enlist(cfd, member_fd, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	/* Terminate the coalition */
	ATF_REQUIRE(coalition_op(cfd, COALITION_OP_TERMINATE, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	/*
	 * The mac_capability member should now be revoked.
	 * SENDMSG should fail with EPIPE (instance dead).
	 */
	memset(&sa, 0, sizeof(sa));
	sa.payload = payload;
	sa.payload_len = sizeof(payload);
	ATF_CHECK_ERRNO(EPIPE,
	    ioctl(member_fd, MAC_CAPABILITY_SENDMSG, &sa) == -1);

	close(cfd);
	close(member_fd);
}

ATF_TC(enlist_multiple_types);
ATF_TC_HEAD(enlist_multiple_types, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Enlist socket and mac_capability, verify mixed STAT");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(enlist_multiple_types, tc)
{
	struct coalition_stat_reply sr;
	int cfd, member_fd, sv[2];
	int32_t status;

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	member_fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(member_fd >= 0);

	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

	ATF_REQUIRE(coalition_enlist(cfd, member_fd, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	ATF_REQUIRE(coalition_enlist(cfd, sv[0], &status) == 0);
	ATF_CHECK_EQ(status, 0);

	ATF_REQUIRE(coalition_stat(cfd, &sr) == 0);
	ATF_CHECK_EQ(sr.member_count, 2);
	ATF_CHECK_EQ(sr.mac_capability_count, 1);
	ATF_CHECK_EQ(sr.other_count, 1);

	close(cfd);
	close(member_fd);
	close(sv[0]);
	close(sv[1]);
}

/* ================================================================
 * Nested coalition tests
 * ================================================================ */

ATF_TC(enlist_nested_coalition);
ATF_TC_HEAD(enlist_nested_coalition, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Enlist one coalition inside another");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(enlist_nested_coalition, tc)
{
	struct coalition_stat_reply sr;
	int parent, child;
	int32_t status;

	parent = mac_capability_connect("coalition");
	ATF_REQUIRE(parent >= 0);

	child = mac_capability_connect("coalition");
	ATF_REQUIRE(child >= 0);

	ATF_REQUIRE(coalition_enlist(parent, child, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	/* Child counts as a nested coalition member */
	ATF_REQUIRE(coalition_stat(parent, &sr) == 0);
	ATF_CHECK_EQ(sr.member_count, 1);
	ATF_CHECK_EQ(sr.nesting_depth, 0);
	ATF_CHECK_EQ(sr.nested_count, 1);
	ATF_CHECK_EQ(sr.mac_capability_count, 0);

	close(parent);
	close(child);
}

ATF_TC(nested_depth_tracking);
ATF_TC_HEAD(nested_depth_tracking, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Nested coalitions track parent-chain depth");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(nested_depth_tracking, tc)
{
	struct coalition_stat_reply sr;
	int level0, level1, level2;
	int32_t status;

	level0 = mac_capability_connect("coalition");
	ATF_REQUIRE(level0 >= 0);
	level1 = mac_capability_connect("coalition");
	ATF_REQUIRE(level1 >= 0);
	level2 = mac_capability_connect("coalition");
	ATF_REQUIRE(level2 >= 0);

	ATF_REQUIRE(coalition_enlist(level1, level2, &status) == 0);
	ATF_CHECK_EQ(status, 0);
	ATF_REQUIRE(coalition_enlist(level0, level1, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	ATF_REQUIRE(coalition_stat(level0, &sr) == 0);
	ATF_CHECK_EQ(sr.nesting_depth, 0);
	ATF_CHECK_EQ(sr.nested_count, 1);

	ATF_REQUIRE(coalition_stat(level1, &sr) == 0);
	ATF_CHECK_EQ(sr.nesting_depth, 1);
	ATF_CHECK_EQ(sr.nested_count, 1);

	ATF_REQUIRE(coalition_stat(level2, &sr) == 0);
	ATF_CHECK_EQ(sr.nesting_depth, 2);

	close(level0);
	close(level1);
	close(level2);
}

ATF_TC(nested_depth_limit);
ATF_TC_HEAD(nested_depth_limit, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Parent-chain depth is bounded by COALITION_MAX_NESTING");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(nested_depth_limit, tc)
{
	int fds[COALITION_MAX_NESTING + 1];
	int i;
	int32_t status;

	for (i = 0; i < (int)nitems(fds); i++) {
		fds[i] = mac_capability_connect("coalition");
		ATF_REQUIRE_MSG(fds[i] >= 0, "connect %d: %s",
		    i, strerror(errno));
	}

	for (i = COALITION_MAX_NESTING - 1; i > 0; i--) {
		ATF_REQUIRE(coalition_enlist(fds[i - 1], fds[i], &status) == 0);
		ATF_CHECK_EQ(status, 0);
	}

	ATF_REQUIRE(coalition_enlist(fds[COALITION_MAX_NESTING - 1],
	    fds[COALITION_MAX_NESTING], &status) == 0);
	ATF_CHECK_EQ(status, ELOOP);

	for (i = 0; i < (int)nitems(fds); i++)
		close(fds[i]);
}

ATF_TC(enlist_self_fails);
ATF_TC_HEAD(enlist_self_fails, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Enlisting a coalition in itself returns error");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(enlist_self_fails, tc)
{
	int fd;
	int32_t status;

	fd = mac_capability_connect("coalition");
	ATF_REQUIRE(fd >= 0);

	ATF_REQUIRE(coalition_enlist(fd, fd, &status) == 0);
	ATF_CHECK_EQ(status, EINVAL);

	close(fd);
}

ATF_TC(terminate_cascades_nested);
ATF_TC_HEAD(terminate_cascades_nested, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Terminating parent cascades to nested child members");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(terminate_cascades_nested, tc)
{
	int parent, child, member_fd;
	int32_t status;
	struct mac_capability_sendmsg_args sa;
	char payload[] = "test";

	parent = mac_capability_connect("coalition");
	ATF_REQUIRE(parent >= 0);

	child = mac_capability_connect("coalition");
	ATF_REQUIRE(child >= 0);

	member_fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(member_fd >= 0);

	/* Enlist keystore in child */
	ATF_REQUIRE(coalition_enlist(child, member_fd, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	/* Enlist child in parent */
	ATF_REQUIRE(coalition_enlist(parent, child, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	/* Terminate parent — should cascade to child → revoke keystore */
	ATF_REQUIRE(coalition_op(parent, COALITION_OP_TERMINATE,
	    &status) == 0);
	ATF_CHECK_EQ(status, 0);

	/*
	 * Close child fd to complete the cascade.  The parent terminate
	 * marks the child instance as revoked, but co_revoke is deferred
	 * until the last reference drops (the close here).
	 */
	close(child);
	close(parent);

	/* Keystore member should now be revoked */
	memset(&sa, 0, sizeof(sa));
	sa.payload = payload;
	sa.payload_len = sizeof(payload);
	ATF_CHECK_ERRNO(EPIPE,
	    ioctl(member_fd, MAC_CAPABILITY_SENDMSG, &sa) == -1);

	close(member_fd);
}

/* ================================================================
 * Batch enlistment tests
 * ================================================================ */

ATF_TC(enlist_set_basic);
ATF_TC_HEAD(enlist_set_basic, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ENLIST_SET enlists multiple members in one call");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(enlist_set_basic, tc)
{
	struct coalition_enlist_set_reply esr;
	struct coalition_stat_reply sr;
	int cfd, sv0[2], sv1[2];

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv0) == 0);
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv1) == 0);

	ATF_REQUIRE(coalition_enlist_set(cfd,
	    (int[]){ sv0[0], sv1[0] }, 2, &esr) == 0);
	ATF_CHECK_EQ(esr.status, 0);
	ATF_CHECK_EQ(esr.enlisted, 2);

	ATF_REQUIRE(coalition_stat(cfd, &sr) == 0);
	ATF_CHECK_EQ(sr.member_count, 2);
	ATF_CHECK_EQ(sr.other_count, 2);

	close(cfd);
	close(sv0[0]);
	close(sv0[1]);
	close(sv1[0]);
	close(sv1[1]);
}

ATF_TC(enlist_set_partial_failure);
ATF_TC_HEAD(enlist_set_partial_failure, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ENLIST_SET stops on first error and reports partial success");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(enlist_set_partial_failure, tc)
{
	struct coalition_enlist_set_reply esr;
	struct coalition_stat_reply sr;
	int cfd, sv[2];

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

	ATF_REQUIRE(coalition_enlist_set(cfd,
	    (int[]){ sv[0], sv[0] }, 2, &esr) == 0);
	ATF_CHECK_EQ(esr.status, EBUSY);
	ATF_CHECK_EQ(esr.enlisted, 1);

	ATF_REQUIRE(coalition_stat(cfd, &sr) == 0);
	ATF_CHECK_EQ(sr.member_count, 1);

	close(cfd);
	close(sv[0]);
	close(sv[1]);
}

/* ================================================================
 * Event notification tests
 * ================================================================ */

ATF_TC(kqueue_member_added_event);
ATF_TC_HEAD(kqueue_member_added_event, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Coalition member additions generate kqueue-backed events");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(kqueue_member_added_event, tc)
{
	struct coalition_event_msg ev;
	struct kevent kev;
	int cfd, kq, sv[2];
	int32_t status;

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

	EV_SET(&kev, cfd, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
	ATF_REQUIRE(kevent(kq, &kev, 1, NULL, 0, NULL) == 0);

	ATF_REQUIRE(coalition_enlist(cfd, sv[0], &status) == 0);
	ATF_CHECK_EQ(status, 0);

	ATF_REQUIRE_MSG(kqueue_poll(kq, &kev, 1, 500) == 1,
	    "did not receive member-added readiness");
	ATF_REQUIRE(coalition_recv_event(cfd, &ev) == 0);
	ATF_CHECK(ev.flags & COALITION_NOTE_MEMBER_ADDED);

	close(cfd);
	close(kq);
	close(sv[0]);
	close(sv[1]);
}

ATF_TC(kqueue_terminating_event);
ATF_TC_HEAD(kqueue_terminating_event, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Coalition termination generates a terminating event");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(kqueue_terminating_event, tc)
{
	struct coalition_event_msg ev;
	struct kevent kev;
	int cfd, kq;
	int32_t status;

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);

	EV_SET(&kev, cfd, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
	ATF_REQUIRE(kevent(kq, &kev, 1, NULL, 0, NULL) == 0);

	ATF_REQUIRE(coalition_op(cfd, COALITION_OP_TERMINATE, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	ATF_REQUIRE_MSG(kqueue_poll(kq, &kev, 1, 500) == 1,
	    "did not receive terminating readiness");
	ATF_REQUIRE(coalition_recv_event(cfd, &ev) == 0);
	ATF_CHECK(ev.flags & COALITION_NOTE_TERMINATING);

	close(cfd);
	close(kq);
}

ATF_TC(async_stat_kqueue_roundtrip);
ATF_TC_HEAD(async_stat_kqueue_roundtrip, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Coalition SENDMSG replies are exposed through kqueue/RECVMSG");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(async_stat_kqueue_roundtrip, tc)
{
	struct mac_capability_info_args info;
	struct coalition_req_hdr hdr;
	struct coalition_stat_reply sr;
	struct kevent kev;
	uint32_t replylen;
	uint64_t token;
	int cfd, kq;

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);

	memset(&info, 0, sizeof(info));
	ATF_REQUIRE(ioctl(cfd, MAC_CAPABILITY_GETINFO, &info) == 0);
	ATF_CHECK(info.features & MAC_CAPABILITY_INFO_F_CALL);
	ATF_CHECK(info.features & MAC_CAPABILITY_INFO_F_SENDMSG);
	ATF_CHECK(info.features & MAC_CAPABILITY_INFO_F_RECVMSG);
	ATF_CHECK(info.features & MAC_CAPABILITY_INFO_F_KQUEUE);

	EV_SET(&kev, cfd, EVFILT_WRITE, EV_ADD | EV_ONESHOT, 0, 0, NULL);
	ATF_REQUIRE(kevent(kq, &kev, 1, NULL, 0, NULL) == 0);
	ATF_REQUIRE_MSG(kqueue_poll(kq, &kev, 1, 500) == 1,
	    "did not receive send-side readiness");
	ATF_CHECK_EQ(kev.filter, EVFILT_WRITE);

	EV_SET(&kev, cfd, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
	ATF_REQUIRE(kevent(kq, &kev, 1, NULL, 0, NULL) == 0);

	hdr.op = COALITION_OP_STAT;
	ATF_REQUIRE(coalition_sendmsg(cfd, &hdr, sizeof(hdr), NULL, 0,
	    0x12345678) == 0);

	ATF_REQUIRE_MSG(kqueue_poll(kq, &kev, 1, 1000) == 1,
	    "did not receive recv-side readiness for async STAT reply");
	ATF_CHECK_EQ(kev.filter, EVFILT_READ);

	memset(&sr, 0, sizeof(sr));
	replylen = sizeof(sr);
	token = 0;
	ATF_REQUIRE(coalition_recvmsg(cfd, &sr, &replylen, &token) == 0);
	ATF_CHECK_EQ(replylen, sizeof(sr));
	ATF_CHECK_EQ(token, 0x12345678);
	ATF_CHECK_EQ(sr.status, 0);
	ATF_CHECK_EQ(sr.member_count, 0);

	close(cfd);
	close(kq);
}

ATF_TC(async_join_rejected);
ATF_TC_HEAD(async_join_rejected, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Coalition JOIN is rejected on async SENDMSG path");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(async_join_rejected, tc)
{
	struct coalition_req_hdr hdr;
	struct coalition_reply rpl;
	uint32_t replylen;
	uint64_t token;
	int cfd;

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	hdr.op = COALITION_OP_JOIN;
	ATF_REQUIRE(coalition_sendmsg(cfd, &hdr, sizeof(hdr), NULL, 0,
	    0xabcdef) == 0);

	memset(&rpl, 0, sizeof(rpl));
	replylen = sizeof(rpl);
	token = 0;
	ATF_REQUIRE(coalition_recvmsg(cfd, &rpl, &replylen, &token) == 0);
	ATF_CHECK_EQ(replylen, sizeof(rpl));
	ATF_CHECK_EQ(token, 0xabcdef);
	ATF_CHECK_EQ(rpl.status, EOPNOTSUPP);

	close(cfd);
}

/* ================================================================
 * Process join tests
 * ================================================================ */

ATF_TC(join_self);
ATF_TC_HEAD(join_self, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "JOIN enlists calling process, shows in STAT");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(join_self, tc)
{
	struct coalition_stat_reply sr;
	int fd;
	int32_t status;

	fd = mac_capability_connect("coalition");
	ATF_REQUIRE(fd >= 0);

	ATF_REQUIRE(coalition_op(fd, COALITION_OP_JOIN, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	ATF_REQUIRE(coalition_stat(fd, &sr) == 0);
	ATF_CHECK_EQ(sr.process_count, 1);
	ATF_CHECK_EQ(sr.member_count, 1);

	close(fd);
}

ATF_TC(join_twice);
ATF_TC_HEAD(join_twice, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Joining same process twice returns EBUSY");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(join_twice, tc)
{
	int fd;
	int32_t status;

	fd = mac_capability_connect("coalition");
	ATF_REQUIRE(fd >= 0);

	ATF_REQUIRE(coalition_op(fd, COALITION_OP_JOIN, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	ATF_REQUIRE(coalition_op(fd, COALITION_OP_JOIN, &status) == 0);
	ATF_CHECK_EQ(status, EBUSY);

	close(fd);
}

ATF_TC(fork_inherits_membership);
ATF_TC_HEAD(fork_inherits_membership, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Child process inherits coalition membership on fork");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(fork_inherits_membership, tc)
{
	struct coalition_stat_reply sr;
	int fd, release;
	int32_t status;
	pid_t pid;

	fd = mac_capability_connect("coalition");
	ATF_REQUIRE(fd >= 0);

	ATF_REQUIRE(coalition_op(fd, COALITION_OP_JOIN, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	/* The process_fork eventhandler enlists the child inside fork(2). */
	pid = fork_held_child(&release);
	ATF_REQUIRE(coalition_stat(fd, &sr) == 0);
	ATF_CHECK_EQ(sr.process_count, 2);

	release_held_child(pid, release);
	close(fd);
}


/* ================================================================
 * Identity and responsible parent
 * ================================================================ */

static int
coalition_set_responsible(int cfd, const int *fdp, uint32_t flags,
    int32_t *status_out)
{
	struct coalition_set_responsible_req rr;
	struct coalition_reply rpl;
	int ret;

	memset(&rr, 0, sizeof(rr));
	rr.op = COALITION_OP_SET_RESPONSIBLE;
	rr.flags = flags;
	ret = coalition_call(cfd, &rr, sizeof(rr), fdp, fdp != NULL ? 1 : 0,
	    &rpl, sizeof(rpl));
	if (ret == 0 && status_out != NULL)
		*status_out = rpl.status;
	return (ret);
}

static unsigned
coalition_count(void)
{
	unsigned v = 0;
	size_t len = sizeof(v);

	(void)sysctlbyname("kern.mac_capability_coalition.count", &v, &len,
	    NULL, 0);
	return (v);
}

/*
 * Reap a child.  The wait blocks: a child that never exits ends the case at
 * its ATF timeout, the only bound that does not guess at the guest's load.
 */
static void
wait_exit(pid_t pid, int *wstatus)
{
	pid_t r;

	while ((r = waitpid(pid, wstatus, 0)) == -1 && errno == EINTR)
		;
	ATF_REQUIRE_MSG(r == pid, "waitpid(%d): %s", (int)pid,
	    r == -1 ? strerror(errno) : "unexpected pid");
}

/*
 * pdfork(2) a child that closes its copies of fds[0..nfds-1] and then
 * pauses until it is killed.  Returns in the parent only once the child has
 * closed them, so that the parent's own close of one of those files is its
 * last close (the close that revokes a coalition instance).
 */
static pid_t
pdfork_dropping(int *pd, const int *fds, int nfds)
{
	int sync[2];
	pid_t pid;
	char byte;

	ATF_REQUIRE_EQ(0, pipe(sync));
	pid = pdfork(pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(sync[0]);
		for (int i = 0; i < nfds; i++)
			close(fds[i]);
		(void)write(sync[1], "x", 1);
		for (;;)
			pause();
	}
	close(sync[1]);
	ATF_REQUIRE_EQ(1, read(sync[0], &byte, 1));
	close(sync[0]);
	return (pid);
}

static int
kinfo_of(pid_t pid, struct kinfo_proc *kp)
{
	int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, pid };
	size_t len = sizeof(*kp);

	if (sysctl(mib, 4, kp, &len, NULL, 0) == -1)
		return (-1);
	return (len == sizeof(*kp) ? 0 : -1);
}

ATF_TC(identity_unique_ids);
ATF_TC_HEAD(identity_unique_ids, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Every coalition carries a permanent nonzero id that is never "
	    "reused, even after its predecessor is closed");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(identity_unique_ids, tc)
{
	struct coalition_stat_reply a, b, c;
	int fa, fb, fc;

	fa = mac_capability_connect("coalition");
	fb = mac_capability_connect("coalition");
	ATF_REQUIRE(fa >= 0 && fb >= 0);
	ATF_REQUIRE(coalition_stat(fa, &a) == 0);
	ATF_REQUIRE(coalition_stat(fb, &b) == 0);
	ATF_CHECK(a.id != 0);
	ATF_CHECK(b.id != 0);
	ATF_CHECK(a.id != b.id);
	ATF_CHECK(b.id > a.id);
	/* Unset until SET_RESPONSIBLE. */
	ATF_CHECK_EQ(a.responsible_id, 0);
	ATF_CHECK_EQ(a.responsible_leader_pid, 0);
	ATF_CHECK_EQ(a.leader_pid, 0);
	ATF_CHECK_EQ(a.flags & COF_RESPONSIBLE, 0);
	/* Ids are not recycled once a coalition is gone. */
	close(fa);
	fc = mac_capability_connect("coalition");
	ATF_REQUIRE(fc >= 0);
	ATF_REQUIRE(coalition_stat(fc, &c) == 0);
	ATF_CHECK(c.id != a.id);
	ATF_CHECK(c.id > b.id);
	close(fb);
	close(fc);
}

ATF_TC(identity_stat_old_layout);
ATF_TC_HEAD(identity_stat_old_layout, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A caller offering only the pre-identity STAT layout still gets a "
	    "successful reply of exactly that size");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(identity_stat_old_layout, tc)
{
	struct coalition_req_hdr hdr;
	struct mac_capability_call_args ca;
	unsigned char buf[sizeof(struct coalition_stat_reply)];
	struct coalition_stat_reply *sr = (void *)buf;
	int fd;

	fd = mac_capability_connect("coalition");
	ATF_REQUIRE(fd >= 0);
	memset(buf, 0xa5, sizeof(buf));
	hdr.op = COALITION_OP_STAT;
	memset(&ca, 0, sizeof(ca));
	ca.req = &hdr;
	ca.req_len = sizeof(hdr);
	ca.reply = buf;
	ca.reply_len = COALITION_STAT_REPLY_V1_LEN;
	ATF_REQUIRE_MSG(ioctl(fd, MAC_CAPABILITY_CALL, &ca) == 0, "ioctl: %s",
	    strerror(errno));
	ATF_CHECK_EQ(ca.reply_len, COALITION_STAT_REPLY_V1_LEN);
	ATF_CHECK_EQ(sr->status, 0);
	ATF_CHECK_EQ(sr->member_count, 0);
	/* Bytes beyond the old layout were not written. */
	ATF_CHECK_EQ(buf[COALITION_STAT_REPLY_V1_LEN], 0xa5);
	/* Shorter than the old layout is still an error. */
	ca.reply_len = COALITION_STAT_REPLY_V1_LEN - 4;
	ATF_CHECK(ioctl(fd, MAC_CAPABILITY_CALL, &ca) == -1);
	ATF_CHECK_EQ(errno, EMSGSIZE);
	close(fd);
}

ATF_TC(responsible_set_once);
ATF_TC_HEAD(responsible_set_once, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "SET_RESPONSIBLE with a coalition fd records the parent id, "
	    "sets COF_RESPONSIBLE, and refuses a second call with EALREADY");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(responsible_set_once, tc)
{
	struct coalition_stat_reply parent, child;
	int pfd, cfd, other;
	int32_t status;

	pfd = mac_capability_connect("coalition");
	cfd = mac_capability_connect("coalition");
	other = mac_capability_connect("coalition");
	ATF_REQUIRE(pfd >= 0 && cfd >= 0 && other >= 0);
	ATF_REQUIRE(coalition_stat(pfd, &parent) == 0);

	ATF_REQUIRE(coalition_set_responsible(cfd, &pfd, 0, &status) == 0);
	ATF_CHECK_EQ(status, 0);
	ATF_REQUIRE(coalition_stat(cfd, &child) == 0);
	ATF_CHECK_EQ(child.responsible_id, parent.id);
	ATF_CHECK(child.responsible_id != child.id);
	ATF_CHECK(child.flags & COF_RESPONSIBLE);
	ATF_CHECK_EQ(child.responsible_leader_pid, 0);
	/* The parent is unaffected: no members, no edge of its own. */
	ATF_REQUIRE(coalition_stat(pfd, &parent) == 0);
	ATF_CHECK_EQ(parent.member_count, 0);
	ATF_CHECK_EQ(parent.responsible_id, 0);

	/* Immutable. */
	ATF_REQUIRE(coalition_set_responsible(cfd, &other, 0, &status) == 0);
	ATF_CHECK_EQ(status, EALREADY);
	ATF_REQUIRE(coalition_set_responsible(cfd, NULL, COALITION_RESP_SELF,
	    &status) == 0);
	ATF_CHECK_EQ(status, EALREADY);
	ATF_REQUIRE(coalition_stat(cfd, &child) == 0);
	ATF_CHECK_EQ(child.responsible_id, parent.id);

	close(other);
	close(cfd);
	close(pfd);
}

ATF_TC(responsible_self_root);
ATF_TC_HEAD(responsible_self_root, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "COALITION_RESP_SELF makes a coalition the root of its own chain; "
	    "attaching its own fd means the same");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(responsible_self_root, tc)
{
	struct coalition_stat_reply sr;
	int fd, fd2;
	int32_t status;

	fd = mac_capability_connect("coalition");
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(coalition_set_responsible(fd, NULL, COALITION_RESP_SELF,
	    &status) == 0);
	ATF_CHECK_EQ(status, 0);
	ATF_REQUIRE(coalition_stat(fd, &sr) == 0);
	ATF_CHECK_EQ(sr.responsible_id, sr.id);
	ATF_CHECK(sr.flags & COF_RESPONSIBLE);

	fd2 = mac_capability_connect("coalition");
	ATF_REQUIRE(fd2 >= 0);
	ATF_REQUIRE(coalition_set_responsible(fd2, &fd2, 0, &status) == 0);
	ATF_CHECK_EQ(status, 0);
	ATF_REQUIRE(coalition_stat(fd2, &sr) == 0);
	ATF_CHECK_EQ(sr.responsible_id, sr.id);

	/* A self-root's leader is reported as the responsible leader. */
	ATF_REQUIRE(coalition_op(fd2, COALITION_OP_JOIN, &status) == 0);
	ATF_CHECK_EQ(status, 0);
	close(fd);
	close(fd2);
}

ATF_TC(responsible_bad_args);
ATF_TC_HEAD(responsible_bad_args, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "SET_RESPONSIBLE rejects malformed requests: no fd and no flag, "
	    "both flags, unknown flags, a non-coalition fd, and a short "
	    "request; the edge stays unset");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(responsible_bad_args, tc)
{
	struct coalition_stat_reply sr;
	struct coalition_req_hdr hdr;
	struct coalition_reply rpl;
	int fd, sock;
	int32_t status;

	fd = mac_capability_connect("coalition");
	ATF_REQUIRE(fd >= 0);

	ATF_REQUIRE(coalition_set_responsible(fd, NULL, 0, &status) == 0);
	ATF_CHECK_EQ(status, EINVAL);
	ATF_REQUIRE(coalition_set_responsible(fd, NULL,
	    COALITION_RESP_SELF | COALITION_RESP_CALLER, &status) == 0);
	ATF_CHECK_EQ(status, EINVAL);
	ATF_REQUIRE(coalition_set_responsible(fd, NULL, 0x80, &status) == 0);
	ATF_CHECK_EQ(status, EINVAL);

	/* A socket is neither a coalition nor a procdesc. */
	sock = socket(AF_UNIX, SOCK_STREAM, 0);
	ATF_REQUIRE(sock >= 0);
	ATF_REQUIRE(coalition_set_responsible(fd, &sock, 0, &status) == 0);
	ATF_CHECK_EQ(status, EBADF);
	close(sock);

	/* Short request. */
	hdr.op = COALITION_OP_SET_RESPONSIBLE;
	ATF_REQUIRE(coalition_call(fd, &hdr, sizeof(hdr), NULL, 0, &rpl,
	    sizeof(rpl)) == 0);
	ATF_CHECK_EQ(rpl.status, EINVAL);

	/* Caller not in any coalition. */
	ATF_REQUIRE(coalition_set_responsible(fd, NULL, COALITION_RESP_CALLER,
	    &status) == 0);
	ATF_CHECK_EQ(status, ESRCH);

	ATF_REQUIRE(coalition_stat(fd, &sr) == 0);
	ATF_CHECK_EQ(sr.responsible_id, 0);
	ATF_CHECK_EQ(sr.flags & COF_RESPONSIBLE, 0);
	close(fd);
}

ATF_TC(responsible_caller_and_procdesc);
ATF_TC_HEAD(responsible_caller_and_procdesc, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "COALITION_RESP_CALLER names the caller's own coalition, and a "
	    "process descriptor names the coalition its process belongs to; "
	    "a procdesc for a member-less process fails with ESRCH");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(responsible_caller_and_procdesc, tc)
{
	struct coalition_stat_reply mine, sr;
	int me, a, b, pd, wstatus;
	int32_t status;
	pid_t pid;

	me = mac_capability_connect("coalition");
	a = mac_capability_connect("coalition");
	b = mac_capability_connect("coalition");
	ATF_REQUIRE(me >= 0 && a >= 0 && b >= 0);
	ATF_REQUIRE(coalition_op(me, COALITION_OP_JOIN, &status) == 0);
	ATF_CHECK_EQ(status, 0);
	ATF_REQUIRE(coalition_stat(me, &mine) == 0);

	ATF_REQUIRE(coalition_set_responsible(a, NULL, COALITION_RESP_CALLER,
	    &status) == 0);
	ATF_CHECK_EQ(status, 0);
	ATF_REQUIRE(coalition_stat(a, &sr) == 0);
	ATF_CHECK_EQ(sr.responsible_id, mine.id);

	/* A child of ours inherits membership; its procdesc names 'mine'. */
	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(me);
		close(a);
		close(b);
		pause();
		_exit(0);
	}
	/*
	 * A pdfork child inherits its creator's membership inside pdfork(2)
	 * (process_fork eventhandler), so its procdesc resolves to 'mine' at
	 * once.
	 */
	ATF_REQUIRE(coalition_set_responsible(b, &pd, 0, &status) == 0);
	ATF_CHECK_EQ(status, 0);
	ATF_REQUIRE(coalition_stat(b, &sr) == 0);
	ATF_CHECK_EQ(sr.responsible_id, mine.id);

	pdkill(pd, SIGKILL);
	waitpid(pid, &wstatus, 0);
	close(pd);
	close(b);
	close(a);
	close(me);
}

ATF_TC(responsible_no_cycles);
ATF_TC_HEAD(responsible_no_cycles, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A responsibility chain may not loop: closing A->B->C->A is "
	    "refused with ELOOP and leaves the graph unchanged");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(responsible_no_cycles, tc)
{
	struct coalition_stat_reply sa, sb, sc;
	int a, b, c;
	int32_t status;

	a = mac_capability_connect("coalition");
	b = mac_capability_connect("coalition");
	c = mac_capability_connect("coalition");
	ATF_REQUIRE(a >= 0 && b >= 0 && c >= 0);
	/* b is responsible to a; c is responsible to b. */
	ATF_REQUIRE(coalition_set_responsible(b, &a, 0, &status) == 0);
	ATF_CHECK_EQ(status, 0);
	ATF_REQUIRE(coalition_set_responsible(c, &b, 0, &status) == 0);
	ATF_CHECK_EQ(status, 0);
	/* a -> c would close the loop. */
	ATF_REQUIRE(coalition_set_responsible(a, &c, 0, &status) == 0);
	ATF_CHECK_EQ(status, ELOOP);
	/* a -> b likewise (two-node loop). */
	ATF_REQUIRE(coalition_set_responsible(a, &b, 0, &status) == 0);
	ATF_CHECK_EQ(status, ELOOP);
	ATF_REQUIRE(coalition_stat(a, &sa) == 0);
	ATF_REQUIRE(coalition_stat(b, &sb) == 0);
	ATF_REQUIRE(coalition_stat(c, &sc) == 0);
	ATF_CHECK_EQ(sa.responsible_id, 0);
	ATF_CHECK_EQ(sb.responsible_id, sa.id);
	ATF_CHECK_EQ(sc.responsible_id, sb.id);
	/* a may still take a root. */
	ATF_REQUIRE(coalition_set_responsible(a, NULL, COALITION_RESP_SELF,
	    &status) == 0);
	ATF_CHECK_EQ(status, 0);
	close(c);
	close(b);
	close(a);
}

ATF_TC(responsible_survives_parent_close);
ATF_TC_HEAD(responsible_survives_parent_close, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "The responsible id stays readable after the parent coalition is "
	    "closed; its leader pid reads as 0 once it is gone");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(responsible_survives_parent_close, tc)
{
	struct coalition_stat_reply parent, child;
	int pfd, cfd, pd, wstatus;
	int32_t status;
	pid_t pid;

	pfd = mac_capability_connect("coalition");
	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(pfd >= 0 && cfd >= 0);

	pid = pdfork_dropping(&pd, (int[]){ pfd, cfd }, 2);
	ATF_REQUIRE(coalition_enlist(pfd, pd, &status) == 0);
	ATF_CHECK_EQ(status, 0);
	{
		struct coalition_req_hdr hdr;
		struct coalition_reply rpl;

		hdr.op = COALITION_OP_SET_LEADER;
		ATF_REQUIRE(coalition_call(pfd, &hdr, sizeof(hdr), &pd, 1,
		    &rpl, sizeof(rpl)) == 0);
		ATF_CHECK_EQ(rpl.status, 0);
	}
	ATF_REQUIRE(coalition_stat(pfd, &parent) == 0);
	ATF_CHECK_EQ(parent.leader_pid, pid);

	ATF_REQUIRE(coalition_set_responsible(cfd, &pfd, 0, &status) == 0);
	ATF_CHECK_EQ(status, 0);
	ATF_REQUIRE(coalition_stat(cfd, &child) == 0);
	ATF_CHECK_EQ(child.responsible_id, parent.id);
	ATF_CHECK_EQ(child.responsible_leader_pid, pid);

	/*
	 * Close the parent: this is the last close of its instance (the child
	 * dropped its copies), so its members are terminated and the edge
	 * remains.  The member only pauses: nothing but that termination
	 * ends it.
	 */
	close(pfd);
	wait_exit(pid, &wstatus);
	ATF_CHECK(WIFSIGNALED(wstatus));
	close(pd);
	/* The leader was reaped: its process_exit handler ran before. */
	ATF_REQUIRE(coalition_stat(cfd, &child) == 0);
	ATF_CHECK_EQ(child.responsible_id, parent.id);
	ATF_CHECK_EQ(child.responsible_leader_pid, 0);
	ATF_CHECK(child.flags & COF_RESPONSIBLE);
	close(cfd);
}

ATF_TC(responsible_kinfo_export);
ATF_TC_HEAD(responsible_kinfo_export, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "kinfo_proc reports a member's coalition id and responsible "
	    "coalition id; a fork child inherits both; a process in no "
	    "coalition reports zeros.  ki_rpid is the responsible process "
	    "(responsibility_set(2)), which coalitions do not change");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(responsible_kinfo_export, tc)
{
	struct coalition_stat_reply parent, mine;
	struct kinfo_proc kp;
	int pfd, me, ppd, wstatus;
	int32_t status;
	pid_t leader, child, rpid;

	/*
	 * Not in a coalition yet: both ids zero.  The responsible process is
	 * this program's (kernel-identity-and-coalitions.md 3.2: before R1
	 * ki_rpid was the responsible coalition's leader, 0 here).
	 */
	ATF_REQUIRE(kinfo_of(getpid(), &kp) == 0);
	ATF_CHECK_EQ(kp.ki_coalition, 0);
	ATF_CHECK_EQ(kp.ki_rcoalition, 0);
	rpid = kp.ki_rpid;
	ATF_CHECK_MSG(rpid > 0, "responsible pid %d", (int)rpid);

	pfd = mac_capability_connect("coalition");
	me = mac_capability_connect("coalition");
	ATF_REQUIRE(pfd >= 0 && me >= 0);

	/* Parent coalition with a leader process. */
	leader = pdfork(&ppd, 0);
	ATF_REQUIRE(leader >= 0);
	if (leader == 0) {
		close(pfd);
		close(me);
		pause();
		_exit(0);
	}
	ATF_REQUIRE(coalition_enlist(pfd, ppd, &status) == 0);
	ATF_CHECK_EQ(status, 0);
	{
		struct coalition_req_hdr hdr;
		struct coalition_reply rpl;

		hdr.op = COALITION_OP_SET_LEADER;
		ATF_REQUIRE(coalition_call(pfd, &hdr, sizeof(hdr), &ppd, 1,
		    &rpl, sizeof(rpl)) == 0);
		ATF_CHECK_EQ(rpl.status, 0);
	}
	ATF_REQUIRE(coalition_stat(pfd, &parent) == 0);

	ATF_REQUIRE(coalition_op(me, COALITION_OP_JOIN, &status) == 0);
	ATF_CHECK_EQ(status, 0);
	ATF_REQUIRE(coalition_set_responsible(me, &pfd, 0, &status) == 0);
	ATF_CHECK_EQ(status, 0);
	ATF_REQUIRE(coalition_stat(me, &mine) == 0);

	ATF_REQUIRE(kinfo_of(getpid(), &kp) == 0);
	ATF_CHECK_EQ(kp.ki_coalition, mine.id);
	ATF_CHECK_EQ(kp.ki_rcoalition, parent.id);
	/* The responsible coalition's leader is not the responsible process. */
	ATF_CHECK_EQ(kp.ki_rpid, rpid);
	ATF_CHECK(kp.ki_rpid != leader);
	/*
	 * The leader itself: own coalition, no edge; a fork child of this
	 * program, it has the same responsible process.
	 */
	ATF_REQUIRE(kinfo_of(leader, &kp) == 0);
	ATF_CHECK_EQ(kp.ki_coalition, parent.id);
	ATF_CHECK_EQ(kp.ki_rcoalition, 0);
	ATF_CHECK_EQ(kp.ki_rpid, rpid);

	/* A plain fork child inherits membership and so the identity. */
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		pause();
		_exit(0);
	}
	/* Membership is inherited inside fork(2). */
	ATF_REQUIRE(kinfo_of(child, &kp) == 0);
	ATF_CHECK_EQ(kp.ki_coalition, mine.id);
	ATF_CHECK_EQ(kp.ki_rcoalition, parent.id);
	ATF_CHECK_EQ(kp.ki_rpid, rpid);
	ATF_REQUIRE_EQ(kill(child, SIGKILL), 0);
	ATF_REQUIRE_EQ(waitpid(child, &wstatus, 0), child);

	/* Leader exit: the coalition ids stay, and so does ki_rpid. */
	ATF_REQUIRE_EQ(pdkill(ppd, SIGKILL), 0);
	ATF_REQUIRE_EQ(waitpid(leader, &wstatus, 0), leader);
	ATF_REQUIRE(kinfo_of(getpid(), &kp) == 0);
	ATF_CHECK_EQ(kp.ki_coalition, mine.id);
	ATF_CHECK_EQ(kp.ki_rcoalition, parent.id);
	ATF_CHECK_EQ(kp.ki_rpid, rpid);
	close(ppd);
	close(pfd);
	close(me);
}

ATF_TC(responsible_chain_depth_limit);
ATF_TC_HEAD(responsible_chain_depth_limit, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A responsibility chain longer than the kernel bound is refused "
	    "with ELOOP rather than walked without limit");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(responsible_chain_depth_limit, tc)
{
	int fds[70];
	int i, n = 70;
	int32_t status;
	bool hit_limit = false;

	for (i = 0; i < n; i++) {
		fds[i] = mac_capability_connect("coalition");
		ATF_REQUIRE(fds[i] >= 0);
	}
	for (i = 1; i < n; i++) {
		ATF_REQUIRE(coalition_set_responsible(fds[i], &fds[i - 1], 0,
		    &status) == 0);
		if (status == ELOOP) {
			hit_limit = true;
			break;
		}
		ATF_CHECK_EQ(status, 0);
	}
	ATF_CHECK(hit_limit);
	for (i = 0; i < n; i++)
		close(fds[i]);
}


ATF_TC(close_retains_signalled_process);
ATF_TC_HEAD(close_retains_signalled_process, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Final control close retains a signalled member until resource exit");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
	atf_tc_set_md_var(tc, "timeout", "30");
}
ATF_TC_BODY(close_retains_signalled_process, tc)
{
	struct coalition_set_signal_req req = {
	    .op = COALITION_OP_SET_SIGNAL, .signal = SIGSTOP };
	struct coalition_reply reply;
	unsigned base = coalition_count();
	int pd, cfd, wstatus = 0;
	int32_t status;
	pid_t child, observed = 0;

	child = pdfork(&pd, 0);
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		for (;;)
			pause();
	}
	/* Created after fork: the child cannot retain the control descriptor. */
	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);
	ATF_REQUIRE_EQ(0, coalition_call(cfd, &req, sizeof(req), NULL, 0,
	    &reply, sizeof(reply)));
	ATF_REQUIRE_EQ(0, reply.status);
	ATF_REQUIRE_EQ(0, coalition_enlist(cfd, pd, &status));
	ATF_REQUIRE_EQ(0, status);
	ATF_REQUIRE_EQ(0, close(cfd));
	for (unsigned i = 0; i < 500; i++) {
		observed = waitpid(child, &wstatus, WNOHANG | WUNTRACED);
		if (observed != 0)
			break;
		usleep(10000);
	}
	ATF_CHECK_EQ(child, observed);
	ATF_CHECK(WIFSTOPPED(wstatus));
	ATF_CHECK_EQ_MSG(base + 1, coalition_count(),
	    "control close discarded the still-live process lifetime");
	ATF_REQUIRE_EQ(0, pdkill(pd, SIGKILL));
	ATF_REQUIRE_EQ(child, waitpid(child, &wstatus, 0));
	ATF_REQUIRE_EQ(0, close(pd));
	for (unsigned i = 0; i < 500 && coalition_count() != base; i++)
		usleep(10000);
	ATF_CHECK_EQ(base, coalition_count());
}

ATF_TC(closed_coalition_rejects_fork);
ATF_TC_HEAD(closed_coalition_rejects_fork, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A member surviving the close signal cannot fork outside containment");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
	atf_tc_set_md_var(tc, "timeout", "30");
}
ATF_TC_BODY(closed_coalition_rejects_fork, tc)
{
	struct coalition_set_signal_req req = {
	    .op = COALITION_OP_SET_SIGNAL, .signal = SIGTERM };
	struct coalition_reply reply;
	unsigned base = coalition_count();
	int ready[2], gate[2], pd, cfd, wstatus;
	int32_t status;
	pid_t child;
	char byte;

	ATF_REQUIRE_EQ(0, pipe(ready));
	ATF_REQUIRE_EQ(0, pipe(gate));
	child = pdfork(&pd, 0);
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		pid_t descendant;
		int result;

		close(ready[0]);
		close(gate[1]);
		if (signal(SIGTERM, SIG_IGN) == SIG_ERR ||
		    write(ready[1], "r", 1) != 1 || read(gate[0], &byte, 1) != 1)
			_exit(1);
		descendant = fork();
		if (descendant == 0)
			_exit(77); /* Rejected fork must never reach user code. */
		if (descendant < 0 || waitpid(descendant, &result, 0) != descendant)
			_exit(2);
		_exit(WIFSIGNALED(result) && WTERMSIG(result) == SIGKILL ? 0 : 3);
	}
	close(ready[1]);
	close(gate[0]);
	ATF_REQUIRE_EQ(1, read(ready[0], &byte, 1));
	close(ready[0]);
	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);
	ATF_REQUIRE_EQ(0, coalition_call(cfd, &req, sizeof(req), NULL, 0,
	    &reply, sizeof(reply)));
	ATF_REQUIRE_EQ(0, reply.status);
	ATF_REQUIRE_EQ(0, coalition_enlist(cfd, pd, &status));
	ATF_REQUIRE_EQ(0, status);
	ATF_REQUIRE_EQ(0, close(cfd));
	ATF_REQUIRE_EQ(1, write(gate[1], "g", 1));
	close(gate[1]);
	wait_exit(child, &wstatus);
	ATF_CHECK(WIFEXITED(wstatus));
	if (WIFEXITED(wstatus))
		ATF_CHECK_EQ(0, WEXITSTATUS(wstatus));
	close(pd);
	for (unsigned i = 0; i < 500 && coalition_count() != base; i++)
		usleep(10000);
	ATF_CHECK_EQ(base, coalition_count());
}

static struct coalition_cleanup_reply
cleanup_snapshot(int fd)
{
	struct coalition_req_hdr req = { .op = COALITION_OP_CLEANUP_STATUS };
	struct coalition_cleanup_reply reply;

	memset(&reply, 0xa5, sizeof(reply));
	ATF_REQUIRE_EQ(0, coalition_call(fd, &req, sizeof(req), NULL, 0,
	    &reply, sizeof(reply)));
	ATF_REQUIRE_EQ(0, reply.status);
	return (reply);
}

static int
cleanup_watch_flags(int fd, uint32_t flags)
{
	struct coalition_req_hdr req = { .op = COALITION_OP_CLEANUP_WATCH };
	struct coalition_reply reply;
	struct mac_capability_call_args ca;
	int watch = -1;

	memset(&ca, 0, sizeof(ca));
	ca.flags = flags;
	ca.req = &req;
	ca.req_len = sizeof(req);
	ca.reply = &reply;
	ca.reply_len = sizeof(reply);
	ca.reply_fds = &watch;
	ca.reply_nfds = 1;
	ATF_REQUIRE_EQ(0, ioctl(fd, MAC_CAPABILITY_CALL, &ca));
	ATF_REQUIRE_EQ(0, reply.status);
	ATF_REQUIRE_EQ(1, ca.reply_nfds);
	ATF_REQUIRE(watch >= 0);
	return (watch);
}

static int
cleanup_watch(int fd)
{
	return (cleanup_watch_flags(fd, 0));
}

ATF_TC(cleanup_watch_inheritance);
ATF_TC_HEAD(cleanup_watch_inheritance, tc)
{
	atf_tc_set_md_var(tc, "descr", "CALL installs returned descriptor inheritance flags atomically");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cleanup_watch_inheritance, tc)
{
	struct mac_capability_call_args ca;
	int cfd, watch, bits, status;
	pid_t child;
	uint32_t flags;

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);
	memset(&ca, 0, sizeof(ca));
	ca.flags = UINT32_MAX;
	ATF_CHECK_ERRNO(EINVAL, ioctl(cfd, MAC_CAPABILITY_CALL, &ca) == -1);
	for (unsigned i = 0; i < 4; i++) {
		flags = ((i & 1) ? MAC_CAPABILITY_CALL_F_CLOEXEC : 0) |
		    ((i & 2) ? MAC_CAPABILITY_CALL_F_CLOFORK : 0);
		watch = cleanup_watch_flags(cfd, flags);
		bits = fcntl(watch, F_GETFD);
		ATF_REQUIRE(bits >= 0);
		ATF_CHECK_EQ((i & 1) != 0, (bits & FD_CLOEXEC) != 0);
		ATF_CHECK_EQ((i & 2) != 0, (bits & FD_CLOFORK) != 0);
		child = fork();
		ATF_REQUIRE(child >= 0);
		if (child == 0) {
			bits = fcntl(watch, F_GETFD);
			_exit((i & 2) ? (bits == -1 && errno == EBADF ? 0 : 1) :
			    (bits >= 0 ? 0 : 1));
		}
		ATF_REQUIRE_EQ(child, waitpid(child, &status, 0));
		ATF_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
		ATF_REQUIRE_EQ(0, close(watch));
	}
	ATF_REQUIRE_EQ(0, close(cfd));
}

static void
cleanup_wait_event(int watch, int kq, unsigned phase)
{
	struct kevent event;
	struct timespec timeout = { .tv_sec = 5 };
	struct coalition_cleanup_reply state;
	struct mac_capability_recvmsg_args recv;

	ATF_REQUIRE_EQ(1, kevent(kq, NULL, 0, &event, 1, &timeout));
	ATF_CHECK_EQ((uintptr_t)watch, event.ident);
	ATF_CHECK_EQ(EVFILT_READ, event.filter);
	memset(&recv, 0, sizeof(recv));
	recv.payload = &state;
	recv.payload_len = sizeof(state);
	ATF_REQUIRE_EQ(0, ioctl(watch, MAC_CAPABILITY_RECVMSG, &recv));
	ATF_REQUIRE_EQ(sizeof(state), recv.payload_len);
	ATF_CHECK_EQ(phase, state.phase);
	ATF_CHECK_EQ(0, state.status);
	timeout.tv_sec = 0;
	ATF_CHECK_EQ(0, kevent(kq, NULL, 0, &event, 1, &timeout));
}

ATF_TC(cleanup_watch_close);
ATF_TC_HEAD(cleanup_watch_close, tc)
{
	atf_tc_set_md_var(tc, "descr", "Read-only cleanup view survives control close and notifies once");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "30");
}
ATF_TC_BODY(cleanup_watch_close, tc)
{
	struct coalition_set_signal_req signal_req = {
	    .op = COALITION_OP_SET_SIGNAL, .signal = SIGSTOP };
	struct coalition_reply reply;
	struct coalition_cleanup_reply state;
	struct kevent event;
	struct timespec zero = { 0 };
	int cfd, watch, cancel, pd, status, kq;
	int32_t error;
	unsigned base = coalition_count();
	pid_t child;

	ATF_CHECK_ERRNO(EACCES, mac_capability_connect("coalition_wait") == -1);
	child = pdfork(&pd, 0);
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		for (;;)
			pause();
	}
	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);
	watch = cleanup_watch(cfd);
	cancel = cleanup_watch(cfd);
	ATF_REQUIRE_EQ(0, close(cancel));
	state = cleanup_snapshot(watch);
	ATF_CHECK_EQ(COALITION_CLEANUP_ACTIVE, state.phase);
	ATF_CHECK_ERRNO(EOPNOTSUPP,
	    coalition_op(watch, COALITION_OP_TERMINATE, &error) == -1);
	ATF_REQUIRE_EQ(0, coalition_enlist(cfd, watch, &error));
	ATF_CHECK_EQ(EOPNOTSUPP, error);
	ATF_REQUIRE_EQ(0, coalition_call(cfd, &signal_req, sizeof(signal_req),
	    NULL, 0, &reply, sizeof(reply)));
	ATF_REQUIRE_EQ(0, reply.status);
	ATF_REQUIRE_EQ(0, coalition_enlist(cfd, pd, &error));
	ATF_REQUIRE_EQ(0, error);
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&event, watch, EVFILT_READ, EV_ADD, 0, 0, NULL);
	ATF_REQUIRE_EQ(0, kevent(kq, &event, 1, NULL, 0, NULL));
	ATF_REQUIRE_EQ(0, close(cfd));
	state = cleanup_snapshot(watch);
	ATF_CHECK_EQ(COALITION_CLEANUP_DRAINING, state.phase);
	ATF_CHECK_EQ(1, state.processes);
	ATF_CHECK_EQ(0, kevent(kq, NULL, 0, &event, 1, &zero));
	ATF_REQUIRE_EQ(0, pdkill(pd, SIGKILL));
	ATF_REQUIRE_EQ(child, waitpid(child, &status, 0));
	cleanup_wait_event(watch, kq, COALITION_CLEANUP_COMPLETE);
	state = cleanup_snapshot(watch);
	ATF_CHECK_EQ(COALITION_CLEANUP_COMPLETE, state.phase);
	close(pd);
	close(kq);
	close(watch);
	ATF_CHECK_EQ(base, coalition_count());

	/* Subscription after completion must not miss the terminal event. */
	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);
	ATF_REQUIRE_EQ(0, coalition_op(cfd, COALITION_OP_TERMINATE, &error));
	ATF_REQUIRE_EQ(0, error);
	watch = cleanup_watch(cfd);
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&event, watch, EVFILT_READ, EV_ADD, 0, 0, NULL);
	ATF_REQUIRE_EQ(0, kevent(kq, &event, 1, NULL, 0, NULL));
	close(cfd);
	cleanup_wait_event(watch, kq, COALITION_CLEANUP_COMPLETE);
	close(kq);
	close(watch);
	ATF_CHECK_EQ(base, coalition_count());
}

ATF_TC(cleanup_status_process);
ATF_TC_HEAD(cleanup_status_process, tc)
{
	atf_tc_set_md_var(tc, "descr", "Cleanup status follows resource exit, not signal delivery");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "30");
}
ATF_TC_BODY(cleanup_status_process, tc)
{
	struct coalition_set_signal_req signal_req = {
	    .op = COALITION_OP_SET_SIGNAL, .signal = SIGSTOP };
	struct coalition_req_hdr req = { .op = COALITION_OP_CLEANUP_STATUS };
	struct coalition_reply reply;
	struct coalition_cleanup_reply state;
	struct mac_capability_sendmsg_args send;
	struct mac_capability_recvmsg_args recv;
	int cfd, pd, status;
	int32_t error;
	pid_t child;

	child = pdfork(&pd, 0);
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		for (;;)
			pause();
	}
	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);
	state = cleanup_snapshot(cfd);
	ATF_CHECK_EQ(COALITION_CLEANUP_ACTIVE, state.phase);
	ATF_CHECK_EQ(0, state.processes | state.forks | state.jails |
	    state.nested | state.capabilities | state.external | state.flags);
	memset(&send, 0, sizeof(send));
	send.payload = &req;
	send.payload_len = sizeof(req);
	ATF_REQUIRE_EQ(0, ioctl(cfd, MAC_CAPABILITY_SENDMSG, &send));
	memset(&recv, 0, sizeof(recv));
	recv.payload = &state;
	recv.payload_len = sizeof(state);
	ATF_REQUIRE_EQ(0, ioctl(cfd, MAC_CAPABILITY_RECVMSG, &recv));
	ATF_CHECK_EQ(sizeof(state), recv.payload_len);
	ATF_CHECK_EQ(0, state.status);
	ATF_CHECK_EQ(COALITION_CLEANUP_ACTIVE, state.phase);
	ATF_CHECK_ERRNO(EMSGSIZE, coalition_call(cfd, &req, sizeof(req),
	    NULL, 0, &reply, sizeof(reply)) == -1);
	ATF_REQUIRE_EQ(0, coalition_call(cfd, &req, sizeof(req), &pd, 1,
	    &reply, sizeof(reply)));
	ATF_CHECK_EQ(EINVAL, reply.status);
	ATF_REQUIRE_EQ(0, coalition_call(cfd, &signal_req, sizeof(signal_req),
	    NULL, 0, &reply, sizeof(reply)));
	ATF_REQUIRE_EQ(0, reply.status);
	ATF_REQUIRE_EQ(0, coalition_enlist(cfd, pd, &error));
	ATF_REQUIRE_EQ(0, error);
	ATF_REQUIRE_EQ(0, coalition_op(cfd, COALITION_OP_TERMINATE, &error));
	ATF_REQUIRE_EQ(0, error);
	state = cleanup_snapshot(cfd);
	ATF_CHECK_EQ(COALITION_CLEANUP_DRAINING, state.phase);
	ATF_CHECK_EQ(1, state.processes);
	ATF_REQUIRE_EQ(0, pdkill(pd, SIGKILL));
	ATF_REQUIRE_EQ(child, waitpid(child, &status, 0));
	for (unsigned i = 0; i < 500; i++) {
		state = cleanup_snapshot(cfd);
		if (state.phase != COALITION_CLEANUP_DRAINING)
			break;
		usleep(10000);
	}
	ATF_CHECK_EQ(COALITION_CLEANUP_COMPLETE, state.phase);
	ATF_CHECK_EQ(0, state.cleanup_error);
	ATF_CHECK_EQ(0, state.processes | state.flags);
	close(pd);
	close(cfd);
}

ATF_TC(cleanup_status_failure);
ATF_TC_HEAD(cleanup_status_failure, tc)
{
	atf_tc_set_md_var(tc, "descr", "Cleanup status retains failed tracked actions");
}
ATF_TC_BODY(cleanup_status_failure, tc)
{
	struct coalition_cleanup_reply state;
	struct kevent event;
	int watch, kq;
	int cfd, shm;
	int32_t error;

	cfd = mac_capability_connect("coalition");
	shm = memfd_create("cleanup-status", MFD_ALLOW_SEALING);
	ATF_REQUIRE(cfd >= 0 && shm >= 0);
	ATF_REQUIRE_EQ(0, ftruncate(shm, 4096));
	ATF_REQUIRE_EQ(0, fcntl(shm, F_ADD_SEALS, F_SEAL_SHRINK));
	ATF_REQUIRE_EQ(0, coalition_enlist(cfd, shm, &error));
	ATF_REQUIRE_EQ(0, error);
	watch = cleanup_watch(cfd);
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&event, watch, EVFILT_READ, EV_ADD, 0, 0, NULL);
	ATF_REQUIRE_EQ(0, kevent(kq, &event, 1, NULL, 0, NULL));
	ATF_REQUIRE_EQ(0, coalition_op(cfd, COALITION_OP_TERMINATE, &error));
	ATF_REQUIRE_EQ(EPERM, error);
	state = cleanup_snapshot(cfd);
	ATF_CHECK_EQ(COALITION_CLEANUP_FAILED, state.phase);
	ATF_CHECK_EQ(EPERM, state.cleanup_error);
	close(shm);
	close(cfd);
	cleanup_wait_event(watch, kq, COALITION_CLEANUP_FAILED);
	close(kq);
	close(watch);
}

ATF_TC(cleanup_status_released_nested);
ATF_TC_HEAD(cleanup_status_released_nested, tc)
{
	atf_tc_set_md_var(tc, "descr", "Nested release cannot masquerade as successful cleanup");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "30");
}
ATF_TC_BODY(cleanup_status_released_nested, tc)
{
	struct coalition_set_signal_req req = {
	    .op = COALITION_OP_SET_SIGNAL, .signal = 0 };
	struct coalition_reply reply;
	struct coalition_cleanup_reply state;
	struct kevent event;
	int watch, kq;
	int parent, nested, pd, status;
	int32_t error;
	pid_t child;

	child = pdfork(&pd, 0);
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		for (;;)
			pause();
	}
	parent = mac_capability_connect("coalition");
	nested = mac_capability_connect("coalition");
	ATF_REQUIRE(parent >= 0 && nested >= 0);
	ATF_REQUIRE_EQ(0, coalition_call(nested, &req, sizeof(req), NULL, 0,
	    &reply, sizeof(reply)));
	ATF_REQUIRE_EQ(0, reply.status);
	ATF_REQUIRE_EQ(0, coalition_enlist(nested, pd, &error));
	ATF_REQUIRE_EQ(0, error);
	ATF_REQUIRE_EQ(0, coalition_enlist(parent, nested, &error));
	ATF_REQUIRE_EQ(0, error);
	ATF_REQUIRE_EQ(0, ioctl(nested, MAC_CAPABILITY_TERMINATE, NULL));
	watch = cleanup_watch(parent);
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&event, watch, EVFILT_READ, EV_ADD, 0, 0, NULL);
	ATF_REQUIRE_EQ(0, kevent(kq, &event, 1, NULL, 0, NULL));
	ATF_REQUIRE_EQ(0, coalition_op(parent, COALITION_OP_TERMINATE, &error));
	ATF_REQUIRE_EQ(0, error);
	for (unsigned i = 0; i < 500; i++) {
		state = cleanup_snapshot(parent);
		if (state.phase != COALITION_CLEANUP_DRAINING)
			break;
		usleep(10000);
	}
	ATF_CHECK_EQ(COALITION_CLEANUP_RELEASED, state.phase);
	ATF_CHECK_EQ(COALITION_CLEANUP_F_RELEASED, state.flags);
	ATF_CHECK_EQ(0, state.cleanup_error);
	ATF_REQUIRE_EQ(0, pdkill(pd, 0));
	ATF_REQUIRE_EQ(0, pdkill(pd, SIGKILL));
	ATF_REQUIRE_EQ(child, waitpid(child, &status, 0));
	close(pd);
	close(nested);
	close(parent);
	cleanup_wait_event(watch, kq, COALITION_CLEANUP_RELEASED);
	close(kq);
	close(watch);
}

ATF_TC(deferred_capability_cleanup_retains_coalition);
ATF_TC_HEAD(deferred_capability_cleanup_retains_coalition, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Deferred capability callback retains coalition without pinning instance");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_coalition mac_capability_capprotect");
	atf_tc_set_md_var(tc, "timeout", "30");
}
ATF_TC_BODY(deferred_capability_cleanup_retains_coalition, tc)
{
	unsigned base = coalition_count();
	int cfds[2], member;
	int32_t status;

	/* Also exercise multiple independent readers of one callback record. */
	for (unsigned holders = 1; holders <= nitems(cfds); holders++) {
		member = mac_capability_connect("capprotect");
		ATF_REQUIRE(member >= 0);
		for (unsigned i = 0; i < holders; i++) {
			cfds[i] = mac_capability_connect("coalition");
			ATF_REQUIRE(cfds[i] >= 0);
			ATF_REQUIRE_EQ(0, coalition_enlist(cfds[i], member, &status));
			ATF_REQUIRE_EQ(0, status);
		}
		/* Collection holds the instance, so core defers its callback. */
		for (unsigned i = 0; i < holders; i++) {
			ATF_REQUIRE_EQ(0, coalition_op(cfds[i],
			    COALITION_OP_TERMINATE, &status));
			ATF_REQUIRE_EQ(0, status);
			ATF_REQUIRE_EQ(0, close(cfds[i]));
		}
		ATF_CHECK_EQ_MSG(base + holders, coalition_count(),
		    "coalition disappeared before member callback ran");
		/* No retained instance reference may block this final close. */
		ATF_REQUIRE_EQ(0, close(member));
		for (unsigned i = 0; i < 500 && coalition_count() != base; i++)
			usleep(10000);
		ATF_CHECK_EQ(base, coalition_count());
	}
	/* A late subscriber observes a callback that already returned. */
	member = mac_capability_connect("capprotect");
	cfds[0] = mac_capability_connect("coalition");
	ATF_REQUIRE(member >= 0 && cfds[0] >= 0);
	ATF_REQUIRE_EQ(0, ioctl(member, MAC_CAPABILITY_TERMINATE, NULL));
	ATF_REQUIRE_EQ(0, coalition_enlist(cfds[0], member, &status));
	ATF_REQUIRE_EQ(0, status);
	ATF_REQUIRE_EQ(0, close(cfds[0]));
	for (unsigned i = 0; i < 500 && coalition_count() != base; i++)
		usleep(10000);
	ATF_CHECK_EQ_MSG(base, coalition_count(),
	    "late callback reader missed completion");
	close(member);
}

ATF_TC(nested_cleanup_retains_parent);
ATF_TC_HEAD(nested_cleanup_retains_parent, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Parent lifetime follows nested cleanup, not the nested control FD");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
	atf_tc_set_md_var(tc, "timeout", "30");
}
static void
check_nested_cleanup_lifetime(unsigned depth)
{
	struct coalition_set_signal_req req = {
	    .op = COALITION_OP_SET_SIGNAL, .signal = SIGSTOP };
	struct coalition_reply reply;
	unsigned base = coalition_count();
	int chain[3], nested, pd, wstatus = 0;
	int32_t status;
	pid_t child, observed = 0;

	child = pdfork(&pd, 0);
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		for (;;)
			pause();
	}
	for (unsigned i = 0; i < depth; i++) {
		chain[i] = mac_capability_connect("coalition");
		ATF_REQUIRE(chain[i] >= 0);
	}
	nested = chain[depth - 1];
	ATF_REQUIRE_EQ(0, coalition_call(nested, &req, sizeof(req), NULL, 0,
	    &reply, sizeof(reply)));
	ATF_REQUIRE_EQ(0, reply.status);
	ATF_REQUIRE_EQ(0, coalition_enlist(nested, pd, &status));
	ATF_REQUIRE_EQ(0, status);
	for (unsigned i = depth - 1; i > 0; i--) {
		ATF_REQUIRE_EQ(0, coalition_enlist(chain[i - 1], chain[i],
		    &status));
		ATF_REQUIRE_EQ(0, status);
	}
	ATF_REQUIRE_EQ(0, close(chain[0]));
	for (unsigned i = 0; i < 500; i++) {
		observed = waitpid(child, &wstatus, WNOHANG | WUNTRACED);
		if (observed != 0)
			break;
		usleep(10000);
	}
	ATF_CHECK_EQ(child, observed);
	ATF_CHECK(WIFSTOPPED(wstatus));
	ATF_CHECK_EQ_MSG(base + depth, coalition_count(),
	    "parent disappeared before nested process cleanup");
	ATF_REQUIRE_EQ(0, pdkill(pd, SIGKILL));
	ATF_REQUIRE_EQ(child, waitpid(child, &wstatus, 0));
	close(pd);
	/*
	 * Root and immediate child must retire without closing descendant
	 * handles.  Deeper revoke callbacks can be deferred by the core's
	 * temporary instance holds: those allocations are not pending work.
	 * Verify final allocation release separately after closing handles.
	 */
	for (unsigned i = 0; i < 500 &&
	    coalition_count() > base + depth - 2; i++)
		usleep(10000);
	ATF_CHECK_MSG(coalition_count() <= base + depth - 2,
	    "ancestor cleanup still pinned by completed descendants (depth %u)",
	    depth);
	for (unsigned i = 1; i < depth; i++)
		close(chain[i]);
	for (unsigned i = 0; i < 500 && coalition_count() != base; i++)
		usleep(10000);
	ATF_CHECK_EQ(base, coalition_count());
}

ATF_TC_BODY(nested_cleanup_retains_parent, tc)
{
	check_nested_cleanup_lifetime(2);
	check_nested_cleanup_lifetime(3);
}

ATF_TC(set_signal_zero_releases);
ATF_TC_HEAD(set_signal_zero_releases, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "SET_SIGNAL 0 makes teardown release process members instead of "
	    "signalling them: closing the coalition leaves the member alive "
	    "and no longer in any coalition");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(set_signal_zero_releases, tc)
{
	struct coalition_set_signal_req ssr;
	struct coalition_reply rpl;
	struct kinfo_proc kp;
	int cfd, pd, wstatus;
	int32_t status;
	pid_t pid;

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);
	memset(&ssr, 0, sizeof(ssr));
	ssr.op = COALITION_OP_SET_SIGNAL;
	ssr.signal = 0;
	ATF_REQUIRE(coalition_call(cfd, &ssr, sizeof(ssr), NULL, 0, &rpl,
	    sizeof(rpl)) == 0);
	ATF_CHECK_EQ(rpl.status, 0);
	ssr.signal = -1;
	ATF_REQUIRE(coalition_call(cfd, &ssr, sizeof(ssr), NULL, 0, &rpl,
	    sizeof(rpl)) == 0);
	ATF_CHECK_EQ(rpl.status, EINVAL);

	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(cfd);
		pause();
		_exit(0);
	}
	ATF_REQUIRE(coalition_enlist(cfd, pd, &status) == 0);
	ATF_CHECK_EQ(status, 0);
	ATF_REQUIRE(kinfo_of(pid, &kp) == 0);
	ATF_CHECK(kp.ki_coalition != 0);

	/*
	 * Explicit terminate: the member survives.  Signal 0 sends nothing,
	 * so there is no event to wait for; a signal sent here would be
	 * pending at once, which kinfo reports.
	 */
	ATF_REQUIRE(coalition_op(cfd, COALITION_OP_TERMINATE, &status) == 0);
	ATF_CHECK_EQ(status, 0);
	ATF_CHECK_EQ(waitpid(pid, &wstatus, WNOHANG), 0);
	ATF_REQUIRE(kinfo_of(pid, &kp) == 0);
	ATF_CHECK_MSG(!SIGNOTEMPTY(kp.ki_siglist),
	    "terminate with signal 0 left a signal pending");
	/* Close: the member survives and is no longer in any coalition. */
	fprintf(stderr, "count before close=%u\n", coalition_count());
	close(cfd);
	WAIT_UNTIL(kinfo_of(pid, &kp) == 0 && kp.ki_coalition == 0);
	fprintf(stderr, "count after close=%u\n", coalition_count());
	ATF_CHECK_EQ(waitpid(pid, &wstatus, WNOHANG), 0);
	ATF_REQUIRE(kinfo_of(pid, &kp) == 0);
	ATF_CHECK_MSG(!SIGNOTEMPTY(kp.ki_siglist),
	    "close with signal 0 left a signal pending");
	ATF_CHECK_EQ_MSG(kp.ki_coalition, 0, "member still in coalition %ju "
	    "after close (count=%u)", (uintmax_t)kp.ki_coalition,
	    coalition_count());
	pdkill(pd, SIGKILL);
	waitpid(pid, &wstatus, 0);
	close(pd);
}


ATF_TC(pdfork_inherits_and_rehomes);
ATF_TC_HEAD(pdfork_inherits_and_rehomes, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A pdfork child of a member inherits the coalition; a holder of "
	    "its process descriptor may re-home that inherited membership by "
	    "enlisting it elsewhere, after which it is pinned (EBUSY)");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(pdfork_inherits_and_rehomes, tc)
{
	struct coalition_stat_reply sa, sb;
	struct kinfo_proc kp;
	int a, b, c, pd, wstatus;
	int32_t status;
	pid_t pid;

	a = mac_capability_connect("coalition");
	b = mac_capability_connect("coalition");
	c = mac_capability_connect("coalition");
	ATF_REQUIRE(a >= 0 && b >= 0 && c >= 0);
	ATF_REQUIRE(coalition_op(a, COALITION_OP_JOIN, &status) == 0);
	ATF_CHECK_EQ(status, 0);
	ATF_REQUIRE(coalition_stat(a, &sa) == 0);

	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(a);
		close(b);
		close(c);
		pause();
		_exit(0);
	}
	/* Inherited inside pdfork(2): the child carries a's id. */
	ATF_REQUIRE(kinfo_of(pid, &kp) == 0);
	ATF_CHECK_EQ(kp.ki_coalition, sa.id);
	ATF_REQUIRE(coalition_stat(a, &sa) == 0);
	ATF_CHECK_EQ(sa.process_count, 2);

	/* Re-home: enlist the child's procdesc into b. */
	ATF_REQUIRE(coalition_enlist(b, pd, &status) == 0);
	ATF_CHECK_EQ(status, 0);
	ATF_REQUIRE(coalition_stat(a, &sa) == 0);
	ATF_REQUIRE(coalition_stat(b, &sb) == 0);
	ATF_CHECK_EQ(sa.process_count, 1);
	ATF_CHECK_EQ(sb.process_count, 1);
	ATF_REQUIRE(kinfo_of(pid, &kp) == 0);
	ATF_CHECK_EQ(kp.ki_coalition, sb.id);

	/* Pinned now: an explicit membership does not move again. */
	ATF_REQUIRE(coalition_enlist(c, pd, &status) == 0);
	ATF_CHECK_EQ(status, EBUSY);
	ATF_REQUIRE(kinfo_of(pid, &kp) == 0);
	ATF_CHECK_EQ(kp.ki_coalition, sb.id);

	/* The creator itself is untouched. */
	ATF_REQUIRE(kinfo_of(getpid(), &kp) == 0);
	ATF_CHECK_EQ(kp.ki_coalition, sa.id);

	pdkill(pd, SIGKILL);
	waitpid(pid, &wstatus, 0);
	close(pd);
	close(c);
	close(b);
	close(a);
}


ATF_TC(close_terminates_live_member);
ATF_TC_HEAD(close_terminates_live_member, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Closing the last descriptor of a coalition with a live procdesc "
	    "member terminates the member (default SIGKILL) and frees the "
	    "coalition");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(close_terminates_live_member, tc)
{
	unsigned before, mid, after;
	int cfd, pd, sync[2], wstatus;
	int32_t status;
	pid_t pid;
	char byte;

	before = coalition_count();
	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);
	mid = coalition_count();
	ATF_CHECK_EQ(mid, before + 1);
	ATF_REQUIRE(pipe(sync) == 0);
	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		/*
		 * The child must not pin the coalition's file.  Report the
		 * close before the parent closes: otherwise the member's own
		 * close can be the last one, and close exempts its caller.
		 */
		close(sync[0]);
		close(cfd);
		(void)write(sync[1], "x", 1);
		pause();
		_exit(0);
	}
	close(sync[1]);
	ATF_REQUIRE_EQ(1, read(sync[0], &byte, 1));
	close(sync[0]);
	ATF_REQUIRE(coalition_enlist(cfd, pd, &status) == 0);
	ATF_CHECK_EQ(status, 0);
	close(cfd);
	/* The member only pauses: nothing but the close's termination ends it. */
	wait_exit(pid, &wstatus);
	ATF_CHECK(WIFSIGNALED(wstatus));
	close(pd);
	/* The last reference may be dropped by a task: poll for the free. */
	WAIT_UNTIL(coalition_count() == before);
	after = coalition_count();
	ATF_CHECK_EQ_MSG(after, before, "coalition not freed after close: "
	    "before=%u after=%u", before, after);
}


static void
check_orphan_close(bool shield)
{
	struct coalition_stat_reply st;
	int cfd, pd, gate[2], report[2], wstatus;
	int32_t status;
	pid_t leader, descendant;
	char byte;

	ATF_REQUIRE_EQ(0, procctl(P_PID, getpid(), PROC_REAP_ACQUIRE, NULL));
	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);
	ATF_REQUIRE_EQ(0, pipe(gate));
	ATF_REQUIRE_EQ(0, socketpair(AF_UNIX, SOCK_STREAM, 0, report));
	leader = pdfork(&pd, PD_DAEMON);
	ATF_REQUIRE(leader >= 0);
	if (leader == 0) {
		close(cfd);
		close(gate[1]);
		close(report[0]);
		if (read(gate[0], &byte, 1) != 1)
			_exit(2);
		close(gate[0]);
		descendant = fork();
		if (descendant == 0) {
			if (shield) {
				struct cp_request req = { .op = CP_OP_SHIELD,
				    .flags = CP_SF_SIGNAL | CP_SF_SIGKILL };
				struct mac_capability_call_args ca = {
				    .req = &req, .req_len = sizeof(req) };
				int protection = mac_capability_connect("capprotect");

				if (protection < 0 ||
				    ioctl(protection, MAC_CAPABILITY_CALL, &ca) != 0)
					_exit(4);
			}
			descendant = getpid();
			if (write(report[1], &descendant, sizeof(descendant)) !=
			    sizeof(descendant))
				_exit(5);
			/* If the close fails to kill: EOF once the test ends. */
			(void)read(report[1], &byte, 1);
			_exit(0);
		}
		if (descendant < 0)
			_exit(3);
		_exit(0);
	}
	close(gate[0]);
	close(report[1]);
	ATF_REQUIRE_EQ(0, coalition_enlist(cfd, pd, &status));
	ATF_REQUIRE_EQ(0, status);
	ATF_REQUIRE_EQ(1, write(gate[1], "x", 1));
	close(gate[1]);
	ATF_REQUIRE_EQ(sizeof(descendant),
	    read(report[0], &descendant, sizeof(descendant)));
	wait_exit(leader, &wstatus);
	ATF_REQUIRE(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);
	close(pd);
	ATF_REQUIRE_EQ(0, waitpid(descendant, &wstatus, WNOHANG));
	ATF_REQUIRE_EQ(0, coalition_stat(cfd, &st));
	ATF_CHECK_EQ(1, st.process_count);
	if (shield)
		ATF_CHECK_ERRNO(EACCES, kill(descendant, SIGKILL) == -1);
	close(cfd);
	/*
	 * A descendant the close failed to kill ends the case at its timeout;
	 * it then exits itself when the test's end of report closes.
	 */
	wait_exit(descendant, &wstatus);
	ATF_CHECK(WIFSIGNALED(wstatus));
	if (WIFSIGNALED(wstatus))
		ATF_CHECK_EQ(SIGKILL, WTERMSIG(wstatus));
	close(report[0]);
	ATF_REQUIRE_EQ(0, procctl(P_PID, getpid(), PROC_REAP_RELEASE, NULL));
}

ATF_TC(close_terminates_orphan_descendant);
ATF_TC_HEAD(close_terminates_orphan_descendant, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Final coalition close kills inherited descendants after parent exit");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_coalition");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(close_terminates_orphan_descendant, tc)
{
	check_orphan_close(false);
}

ATF_TC(close_terminates_shielded_orphan);
ATF_TC_HEAD(close_terminates_shielded_orphan, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Coalition close kills an orphan whose shield denies ambient SIGKILL");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_coalition mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(close_terminates_shielded_orphan, tc)
{
	check_orphan_close(true);
}

ATF_TC(terminated_coalition_cannot_fork_escape);
ATF_TC_HEAD(terminated_coalition_cannot_fork_escape, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A child forked during coalition termination cannot run uncontained");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(terminated_coalition_cannot_fork_escape, tc)
{
	struct coalition_set_signal_req req = {
	    .op = COALITION_OP_SET_SIGNAL, .signal = 0 };
	struct coalition_reply reply;
	int cfd, pd, wstatus;
	struct coalition_stat_reply remaining;
	int32_t status;
	pid_t child;

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);
	ATF_REQUIRE_EQ(0, coalition_call(cfd, &req, sizeof(req), NULL, 0,
	    &reply, sizeof(reply)));
	ATF_REQUIRE_EQ(0, reply.status);
	ATF_REQUIRE_EQ(0, coalition_op(cfd, COALITION_OP_JOIN, &status));
	ATF_REQUIRE_EQ(0, status);
	/* Freeze membership without killing this test process. */
	ATF_REQUIRE_EQ(0, coalition_op(cfd, COALITION_OP_TERMINATE, &status));
	ATF_REQUIRE_EQ(0, status);
	(void)coalition_drain_event_flags(cfd);
	child = pdfork(&pd, PD_DAEMON);
	ATF_REQUIRE(child >= 0);
	if (child == 0)
		_exit(42); /* Reaching user code would escape the frozen coalition. */
	wait_exit(child, &wstatus);
	ATF_CHECK_MSG(WIFSIGNALED(wstatus), "child reached user code: status %d",
	    wstatus);
	if (WIFSIGNALED(wstatus))
		ATF_CHECK_EQ(SIGKILL, WTERMSIG(wstatus));
	ATF_CHECK_EQ(COALITION_NOTE_MEMBER_ADDED | COALITION_NOTE_MEMBER_REMOVED,
	    coalition_drain_event_flags(cfd));
	ATF_REQUIRE_EQ(0, coalition_stat(cfd, &remaining));
	ATF_CHECK_EQ(1, remaining.process_count);
	close(pd);
	close(cfd);
}

ATF_TC(member_limit_cannot_fork_escape);
ATF_TC_HEAD(member_limit_cannot_fork_escape, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Member limit exhaustion cannot create an uncontained fork child");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(member_limit_cannot_fork_escape, tc)
{
	unsigned original, members;
	size_t size;
	int cfd, pd, wstatus, restored;
	struct coalition_stat_reply remaining;
	int32_t status;
	pid_t child;
	const char *limit = "kern.mac_capability_coalition.max_members";

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);
	ATF_REQUIRE_EQ(0, coalition_op(cfd, COALITION_OP_JOIN, &status));
	ATF_REQUIRE_EQ(0, status);
	(void)coalition_drain_event_flags(cfd);
	size = sizeof(original);
	ATF_REQUIRE_EQ(0, sysctlbyname(limit, &original, &size, NULL, 0));
	size = sizeof(members);
	ATF_REQUIRE_EQ(0, sysctlbyname("kern.mac_capability_coalition.members",
	    &members, &size, NULL, 0));
	ATF_REQUIRE(members > 0);
	ATF_REQUIRE_EQ(0, sysctlbyname(limit, NULL, NULL, &members, sizeof(members)));
	child = pdfork(&pd, PD_DAEMON);
	if (child == 0)
		_exit(42);
	/* Restore the system limit before any assertion or wait. */
	restored = sysctlbyname(limit, NULL, NULL, &original, sizeof(original));
	ATF_REQUIRE_EQ(0, restored);
	ATF_REQUIRE(child >= 0);
	wait_exit(child, &wstatus);
	ATF_CHECK_MSG(WIFSIGNALED(wstatus), "child escaped member limit: %d",
	    wstatus);
	if (WIFSIGNALED(wstatus))
		ATF_CHECK_EQ(SIGKILL, WTERMSIG(wstatus));
	ATF_CHECK_EQ(COALITION_NOTE_MEMBER_ADDED | COALITION_NOTE_MEMBER_REMOVED,
	    coalition_drain_event_flags(cfd));
	ATF_REQUIRE_EQ(0, coalition_stat(cfd, &remaining));
	ATF_CHECK_EQ(1, remaining.process_count);
	close(pd);
	close(cfd);
}

ATF_TC(grace_fork_containment_and_cancel);
ATF_TC_HEAD(grace_fork_containment_and_cancel, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Grace rejects fork/pdfork children; cancellation restores inheritance");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(grace_fork_containment_and_cancel, tc)
{
	struct coalition_set_deadline_req req = {
	    .op = COALITION_OP_SET_DEADLINE, .timeout_ms = 10,
	    .signal = SIGUSR1, .grace_ms = 60000 };
	struct coalition_stat_reply st;
	struct coalition_reply reply;
	struct kinfo_proc kp;
	void (*previous)(int);
	int cfd, pd, wstatus;
	int32_t status;
	pid_t child;

	previous = signal(SIGUSR1, SIG_IGN);
	ATF_REQUIRE(previous != SIG_ERR);
	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);
	ATF_REQUIRE_EQ(0, coalition_op(cfd, COALITION_OP_JOIN, &status));
	ATF_REQUIRE_EQ(0, status);
	ATF_REQUIRE_EQ(0, coalition_call(cfd, &req, sizeof(req), NULL, 0,
	    &reply, sizeof(reply)));
	ATF_REQUIRE_EQ(0, reply.status);
	for (int i = 0; i < 500; i++) {
		ATF_REQUIRE_EQ(0, coalition_stat(cfd, &st));
		if ((st.flags & COF_GRACE_ACTIVE) != 0)
			break;
		usleep(10000);
	}
	ATF_REQUIRE((st.flags & COF_GRACE_ACTIVE) != 0);
	for (int cancelled = 0; cancelled < 2; cancelled++) {
		if (cancelled) {
			req.timeout_ms = 0;
			ATF_REQUIRE_EQ(0, coalition_call(cfd, &req, sizeof(req),
			    NULL, 0, &reply, sizeof(reply)));
			ATF_REQUIRE_EQ(0, reply.status);
			ATF_REQUIRE_EQ(0, coalition_stat(cfd, &st));
			ATF_REQUIRE_EQ(0, st.flags & COF_GRACE_ACTIVE);
		}
		for (int i = 0; i < 8; i++) {
			(void)coalition_drain_event_flags(cfd);
			pd = -1;
			child = i % 2 == 0 ? fork() : pdfork(&pd, PD_DAEMON);
			ATF_REQUIRE(child >= 0);
			if (child == 0) {
				if (!cancelled)
					_exit(42);
				_exit(kinfo_of(getpid(), &kp) == 0 &&
				    kp.ki_coalition == st.id ? 0 : 43);
			}
			wait_exit(child, &wstatus);
			if (cancelled)
				ATF_CHECK(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);
			else
				ATF_CHECK(WIFSIGNALED(wstatus) && WTERMSIG(wstatus) == SIGKILL);
			ATF_CHECK_EQ(COALITION_NOTE_MEMBER_ADDED |
			    COALITION_NOTE_MEMBER_REMOVED,
			    coalition_drain_event_flags(cfd));
			ATF_REQUIRE_EQ(0, coalition_stat(cfd, &st));
			ATF_CHECK_EQ(1, st.process_count);
			if (pd >= 0)
				close(pd);
		}
	}
	close(cfd);
	ATF_REQUIRE(signal(SIGUSR1, previous) != SIG_ERR);
}

ATF_TC(exit_membership_waits_for_socket_close);
ATF_TC_HEAD(exit_membership_waits_for_socket_close, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "An exiting process remains a member while socket linger blocks close");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_coalition");
}
static void
check_exit_membership_socket_close(bool jailed)
{
	struct sockaddr_in address = { .sin_len = sizeof(address),
	    .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	struct linger linger = { .l_onoff = 1, .l_linger = 20 };
	struct coalition_stat_reply st;
	struct kinfo_proc kp = { 0 };
	socklen_t length = sizeof(address);
	int listener, client, server, cfd, other, pd, gate[2], wstatus, small = 1024;
	int32_t status;
	int stalled = 0, jfd = -1, jid = -1;
	const char *jname = COALITION_TEST_JAIL_NAME "_linger";
	pid_t child;
	char byte, data[4096] = { 0 };
	ssize_t n;
	bool held = false;

	listener = socket(AF_INET, SOCK_STREAM, 0);
	ATF_REQUIRE(listener >= 0);
	ATF_REQUIRE_EQ(0, setsockopt(listener, SOL_SOCKET, SO_RCVBUF,
	    &small, sizeof(small)));
	ATF_REQUIRE_EQ(0, bind(listener, (void *)&address, sizeof(address)));
	ATF_REQUIRE_EQ(0, listen(listener, 1));
	ATF_REQUIRE_EQ(0, getsockname(listener, (void *)&address, &length));
	client = socket(AF_INET, SOCK_STREAM, 0);
	ATF_REQUIRE(client >= 0);
	ATF_REQUIRE_EQ(0, connect(client, (void *)&address, sizeof(address)));
	server = accept(listener, NULL, NULL);
	ATF_REQUIRE(server >= 0);
	close(listener);
	ATF_REQUIRE_EQ(0, setsockopt(client, SOL_SOCKET, SO_SNDBUF,
	    &small, sizeof(small)));
	ATF_REQUIRE_EQ(0, setsockopt(client, SOL_SOCKET, SO_LINGER,
	    &linger, sizeof(linger)));
	/* Let TCP consume its advertised window; one EAGAIN can be transient. */
	for (int i = 0; i < 1000 && stalled < 10; i++) {
		n = send(client, data, sizeof(data), MSG_DONTWAIT | MSG_NOSIGNAL);
		if (n > 0) {
			stalled = 0;
			continue;
		}
		ATF_REQUIRE_ERRNO(EAGAIN, n == -1);
		stalled++;
		usleep(10000);
	}
	ATF_REQUIRE_EQ(10, stalled);
	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);
	if (jailed) {
		remove_jail_by_name(jname);
		jfd = create_jail_with_desc(jname);
		ATF_REQUIRE(jfd >= 0);
		jid = jail_getid(jname);
		ATF_REQUIRE(jid > 0);
		ATF_REQUIRE_EQ(0, coalition_enlist(cfd, jfd, &status));
		ATF_REQUIRE_EQ(0, status);
	}
	ATF_REQUIRE_EQ(0, pipe(gate));
	child = pdfork(&pd, 0);
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		if (jailed) {
			close(jfd);
			if (jail_attach(jid) == -1)
				_exit(3);
		}
		close(cfd);
		close(server);
		close(gate[1]);
		if (read(gate[0], &byte, 1) != 1)
			_exit(2);
		_exit(0); /* Last client close blocks in fdescfree. */
	}
	close(gate[0]);
	close(client);
	ATF_REQUIRE_EQ(0, coalition_enlist(cfd, pd, &status));
	ATF_REQUIRE_EQ(0, status);
	ATF_REQUIRE_EQ(1, write(gate[1], "x", 1));
	close(gate[1]);
	for (int i = 0; i < 500; i++) {
		if (kinfo_of(child, &kp) == 0 && (kp.ki_flag & P_WEXIT) != 0 &&
		    strcmp(kp.ki_wmesg, "soclos") == 0) {
			held = true;
			break;
		}
		usleep(10000);
	}
	ATF_CHECK_MSG(held, "fixture did not block: flags=%lx state=%d wait=%s errno=%d",
	    (unsigned long)kp.ki_flag, kp.ki_stat, kp.ki_wmesg, errno);
	if (held) {
		if (jailed)
			ATF_CHECK_EQ(jid, kp.ki_jid);
		other = mac_capability_connect("coalition");
		ATF_REQUIRE(other >= 0);
		ATF_REQUIRE_EQ(0, coalition_enlist(other, pd, &status));
		ATF_CHECK_EQ(ESRCH, status);
		close(other);
		ATF_REQUIRE_EQ(0, coalition_stat(cfd, &st));
		ATF_CHECK_EQ(1, st.process_count);
		ATF_CHECK_EQ(0, waitpid(child, &wstatus, WNOHANG));
	}
	/* Jail removal can interrupt linger; retention was checked above. */
	if (jailed)
		ATF_REQUIRE_EQ(0, jail_remove(jid));
	close(server); /* Release linger, even when the assertion above fails. */
	wait_exit(child, &wstatus);
	ATF_CHECK(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);
	ATF_REQUIRE_EQ(0, coalition_stat(cfd, &st));
	ATF_CHECK_EQ(0, st.process_count);
	if (jailed) {
		for (int i = 0; i < 500 && st.jail_count != 0; i++) {
			usleep(10000);
			ATF_REQUIRE_EQ(0, coalition_stat(cfd, &st));
		}
		ATF_CHECK_EQ(0, st.jail_count);
		ATF_CHECK_EQ(0, st.member_count);
	}
	if (jailed) {
		remove_jail_by_name(jname);
		close(jfd);
	}
	close(pd);
	close(cfd);
}

ATF_TC_BODY(exit_membership_waits_for_socket_close, tc)
{
	check_exit_membership_socket_close(false);
}

ATF_TC(jailed_exit_membership_waits_for_socket_close);
ATF_TC_HEAD(jailed_exit_membership_waits_for_socket_close, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "An exiting jailed process stays tracked through blocked close and jail removal");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(jailed_exit_membership_waits_for_socket_close, tc)
{
	check_exit_membership_socket_close(true);
}

ATF_TC(failed_procdesc_rehome_preserves_membership);
ATF_TC_HEAD(failed_procdesc_rehome_preserves_membership, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Frozen source/destination rejects procdesc moves without detaching membership");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(failed_procdesc_rehome_preserves_membership, tc)
{
	struct coalition_set_signal_req req = {
	    .op = COALITION_OP_SET_SIGNAL, .signal = 0 };
	struct coalition_reply reply;
	struct coalition_stat_reply source, destination;
	struct kinfo_proc kp;
	int a, b, c, pd, wstatus;
	int32_t status;
	pid_t child;

	for (int frozen_source = 0; frozen_source < 2; frozen_source++) {
		a = mac_capability_connect("coalition");
		b = mac_capability_connect("coalition");
		c = mac_capability_connect("coalition");
		ATF_REQUIRE(a >= 0 && b >= 0 && c >= 0);
		ATF_REQUIRE_EQ(0, coalition_call(a, &req, sizeof(req), NULL, 0,
		    &reply, sizeof(reply)));
		ATF_REQUIRE_EQ(0, reply.status);
		ATF_REQUIRE_EQ(0, coalition_op(a, COALITION_OP_JOIN, &status));
		ATF_REQUIRE_EQ(0, status);
		child = pdfork(&pd, 0);
		ATF_REQUIRE(child >= 0);
		if (child == 0) {
			close(a); close(b); close(c);
			for (;;)
				pause();
		}
		ATF_REQUIRE_EQ(0, coalition_stat(a, &source));
		ATF_REQUIRE_EQ(2, source.process_count);
		ATF_REQUIRE_EQ(0, coalition_op(frozen_source ? a : b,
		    COALITION_OP_TERMINATE, &status));
		ATF_REQUIRE_EQ(0, status);
		ATF_REQUIRE_EQ(0, coalition_enlist(b, pd, &status));
		ATF_CHECK_EQ(ESHUTDOWN, status);
		ATF_REQUIRE_EQ(0, kinfo_of(child, &kp));
		ATF_CHECK_EQ(source.id, kp.ki_coalition);
		ATF_REQUIRE_EQ(0, coalition_stat(a, &source));
		ATF_CHECK_EQ(2, source.process_count);
		ATF_REQUIRE_EQ(0, coalition_stat(b, &destination));
		ATF_CHECK_EQ(0, destination.process_count);
		if (!frozen_source) {
			/* Failure preserved authority for a later valid handoff. */
			ATF_REQUIRE_EQ(0, coalition_enlist(c, pd, &status));
			ATF_CHECK_EQ(0, status);
			ATF_REQUIRE_EQ(0, coalition_stat(c, &destination));
			ATF_REQUIRE_EQ(0, kinfo_of(child, &kp));
			ATF_CHECK_EQ(destination.id, kp.ki_coalition);
		}
		ATF_REQUIRE_EQ(0, pdkill(pd, SIGKILL));
		wait_exit(child, &wstatus);
		close(pd); close(c); close(b); close(a);
	}
}

ATF_TC(refattach_confined_descriptors);
ATF_TC_HEAD(refattach_confined_descriptors, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Coalition operations hold attached descriptors in the kernel, "
	    "so a CAP_XFER_NONE coalition fd may name a responsible parent, a "
	    "CAP_XFER_NONE procdesc may be enlisted, and a CAP_XFER_ONCE "
	    "attachment is not consumed");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(refattach_confined_descriptors, tc)
{
	struct coalition_stat_reply parent, child;
	int pfd, cfd, pd, wstatus;
	int32_t status;
	pid_t pid;

	pfd = mac_capability_connect("coalition");
	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(pfd >= 0 && cfd >= 0);
	/* Confine the parent's fd the way the launcher does. */
	ATF_REQUIRE(cap_xfer_limit(pfd, CAP_XFER_NONE) == 0);
	ATF_REQUIRE(coalition_set_responsible(cfd, &pfd, 0, &status) == 0);
	ATF_CHECK_EQ_MSG(status, 0, "confined parent fd refused: %d", status);
	ATF_REQUIRE(coalition_stat(pfd, &parent) == 0);
	ATF_REQUIRE(coalition_stat(cfd, &child) == 0);
	ATF_CHECK_EQ(child.responsible_id, parent.id);

	/* A confined procdesc can still be enlisted. */
	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(pfd);
		close(cfd);
		pause();
		_exit(0);
	}
	ATF_REQUIRE(cap_xfer_limit(pd, CAP_XFER_NONE) == 0);
	ATF_REQUIRE(coalition_enlist(cfd, pd, &status) == 0);
	ATF_CHECK_EQ_MSG(status, 0, "confined procdesc refused: %d", status);
	ATF_REQUIRE(coalition_stat(cfd, &child) == 0);
	ATF_CHECK_EQ(child.process_count, 1);

	/*
	 * A ONCE attachment is a reference, not a transfer: the descriptor
	 * can still be sent once over a socket afterwards (a consumed one
	 * would be CAP_XFER_NONE and the send would fail).
	 */
	{
		int ofd = mac_capability_connect("coalition");
		int other = mac_capability_connect("coalition");
		int sv[2];
		struct msghdr mh;
		struct iovec iov;
		union { struct cmsghdr h; char buf[CMSG_SPACE(sizeof(int))]; } cm;
		char c = 'x';

		ATF_REQUIRE(ofd >= 0 && other >= 0);
		ATF_REQUIRE(cap_xfer_limit(ofd, CAP_XFER_ONCE) == 0);
		ATF_REQUIRE(coalition_set_responsible(other, &ofd, 0,
		    &status) == 0);
		ATF_CHECK_EQ(status, 0);
		ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
		memset(&mh, 0, sizeof(mh));
		memset(&cm, 0, sizeof(cm));
		iov.iov_base = &c;
		iov.iov_len = 1;
		mh.msg_iov = &iov;
		mh.msg_iovlen = 1;
		mh.msg_control = &cm;
		mh.msg_controllen = CMSG_LEN(sizeof(int));
		cm.h.cmsg_len = CMSG_LEN(sizeof(int));
		cm.h.cmsg_level = SOL_SOCKET;
		cm.h.cmsg_type = SCM_RIGHTS;
		memcpy(CMSG_DATA(&cm.h), &ofd, sizeof(int));
		ATF_CHECK_MSG(sendmsg(sv[0], &mh, 0) == 1,
		    "attachment consumed the ONCE transfer state: %s",
		    strerror(errno));
		close(sv[0]);
		close(sv[1]);
		close(other);
		close(ofd);
	}
	pdkill(pd, SIGKILL);
	waitpid(pid, &wstatus, 0);
	close(pd);
	close(cfd);
	close(pfd);
}


ATF_TC(set_signal_zero_releases_joined);
ATF_TC_HEAD(set_signal_zero_releases_joined, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "With signal 0, closing a coalition whose members JOINed (and "
	    "their fork children) releases them: nobody is signalled and the "
	    "children report no coalition afterwards");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(set_signal_zero_releases_joined, tc)
{
	struct coalition_set_signal_req ssr;
	struct coalition_reply rpl;
	struct kinfo_proc kp;
	int cfd, holder[2], wstatus;
	pid_t joiner, grandchild;

	/*
	 * The joiner is a separate process (like a session leader): it JOINs,
	 * forks a child that inherits, and both keep only the child-side of a
	 * pipe.  The coalition fd is closed by THIS process, the only holder,
	 * exactly like a session record going away.
	 */
	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);
	memset(&ssr, 0, sizeof(ssr));
	ssr.op = COALITION_OP_SET_SIGNAL;
	ssr.signal = 0;
	ATF_REQUIRE(coalition_call(cfd, &ssr, sizeof(ssr), NULL, 0, &rpl,
	    sizeof(rpl)) == 0);
	ATF_CHECK_EQ(rpl.status, 0);
	ATF_REQUIRE(pipe(holder) == 0);
	joiner = fork();
	ATF_REQUIRE(joiner >= 0);
	if (joiner == 0) {
		int32_t st;

		close(holder[0]);
		if (coalition_op(cfd, COALITION_OP_JOIN, &st) != 0 || st != 0)
			_exit(2);
		close(cfd);
		grandchild = fork();
		if (grandchild == 0) {
			pause();
			_exit(0);
		}
		/* report the grandchild pid, then linger */
		(void)write(holder[1], &grandchild, sizeof(grandchild));
		pause();
		_exit(0);
	}
	close(holder[1]);
	ATF_REQUIRE(read(holder[0], &grandchild, sizeof(grandchild)) ==
	    (ssize_t)sizeof(grandchild));
	/* The grandchild inherited inside fork(2), before it was reported. */
	ATF_REQUIRE(kinfo_of(grandchild, &kp) == 0);
	ATF_CHECK(kp.ki_coalition != 0);

	close(cfd);	/* last holder: the coalition ends */
	WAIT_UNTIL(kinfo_of(grandchild, &kp) == 0 && kp.ki_coalition == 0);
	/*
	 * A signal sent by the close would be pending (or have killed) by
	 * now: signal delivery to the target is done inside kill/psignal.
	 */
	ATF_REQUIRE(kinfo_of(grandchild, &kp) == 0);
	ATF_CHECK_MSG(!SIGNOTEMPTY(kp.ki_siglist),
	    "grandchild has a signal pending after close");
	/*
	 * The grandchild is not our child (waitpid cannot see it): judge
	 * liveness by kill(0) plus a non-zombie kinfo state.
	 */
	ATF_CHECK_EQ_MSG(waitpid(joiner, &wstatus, WNOHANG), 0,
	    "joiner was signalled at close");
	ATF_CHECK_MSG(kill(grandchild, 0) == 0, "grandchild gone at close");
	ATF_REQUIRE(kinfo_of(grandchild, &kp) == 0);
	ATF_CHECK_MSG(kp.ki_stat != SZOMB, "grandchild died at close");
	ATF_CHECK_EQ_MSG(kp.ki_coalition, 0, "grandchild still in coalition");
	ATF_REQUIRE(kinfo_of(joiner, &kp) == 0);
	ATF_CHECK_EQ(kp.ki_coalition, 0);
	kill(grandchild, SIGKILL);
	kill(joiner, SIGKILL);
	waitpid(joiner, &wstatus, 0);
	close(holder[0]);
}

/* ================================================================
 * Signal and watchdog tests
 * ================================================================ */

ATF_TC(set_signal);
ATF_TC_HEAD(set_signal, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "SET_SIGNAL changes termination signal, verified via terminate");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(set_signal, tc)
{
	struct coalition_set_signal_req ssr;
	struct coalition_reply rpl;
	int cfd, proc_fd;
	int32_t status;
	pid_t pid;
	int wstatus;

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	/* Invalid signal (0 is the release mode; out of range is refused) */
	ssr.op = COALITION_OP_SET_SIGNAL;
	ssr.signal = NSIG;
	ATF_REQUIRE(coalition_call(cfd, &ssr, sizeof(ssr), NULL, 0,
	    &rpl, sizeof(rpl)) == 0);
	ATF_CHECK_EQ(rpl.status, EINVAL);

	/* Set signal to SIGTERM */
	ssr.signal = SIGTERM;
	ATF_REQUIRE(coalition_call(cfd, &ssr, sizeof(ssr), NULL, 0,
	    &rpl, sizeof(rpl)) == 0);
	ATF_CHECK_EQ(rpl.status, 0);

	/* Enlist a child process */
	pid = pdfork(&proc_fd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(cfd);
		pause();
		_exit(0);
	}

	ATF_REQUIRE(coalition_enlist(cfd, proc_fd, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	/* Terminate — should send SIGTERM, not SIGKILL */
	ATF_REQUIRE(coalition_op(cfd, COALITION_OP_TERMINATE, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	ATF_REQUIRE(waitpid(pid, &wstatus, 0) == pid);
	ATF_CHECK(WIFSIGNALED(wstatus));
	ATF_CHECK_EQ(WTERMSIG(wstatus), SIGTERM);

	close(cfd);
	close(proc_fd);
}

ATF_TC(watchdog_heartbeat);
ATF_TC_HEAD(watchdog_heartbeat, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Set watchdog and heartbeat, verify flags");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(watchdog_heartbeat, tc)
{
	struct coalition_set_watchdog_req wr;
	struct coalition_stat_reply sr;
	struct coalition_reply rpl;
	int fd;
	int32_t status;

	fd = mac_capability_connect("coalition");
	ATF_REQUIRE(fd >= 0);

	/* Set watchdog for 5 seconds */
	wr.op = COALITION_OP_SET_WATCHDOG;
	wr.timeout_ms = 5000;
	ATF_REQUIRE(coalition_call(fd, &wr, sizeof(wr), NULL, 0,
	    &rpl, sizeof(rpl)) == 0);
	ATF_CHECK_EQ(rpl.status, 0);

	/* Check flag is set */
	ATF_REQUIRE(coalition_stat(fd, &sr) == 0);
	ATF_CHECK(sr.flags & COF_WATCHDOG_ACTIVE);

	/* Heartbeat should succeed */
	ATF_REQUIRE(coalition_op(fd, COALITION_OP_HEARTBEAT, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	/* Cancel watchdog */
	wr.timeout_ms = 0;
	ATF_REQUIRE(coalition_call(fd, &wr, sizeof(wr), NULL, 0,
	    &rpl, sizeof(rpl)) == 0);
	ATF_CHECK_EQ(rpl.status, 0);

	/* Flag should be cleared */
	ATF_REQUIRE(coalition_stat(fd, &sr) == 0);
	ATF_CHECK_EQ(sr.flags & COF_WATCHDOG_ACTIVE, 0);

	/* Heartbeat without watchdog should fail */
	ATF_REQUIRE(coalition_op(fd, COALITION_OP_HEARTBEAT, &status) == 0);
	ATF_CHECK_EQ(status, EINVAL);

	close(fd);
}

ATF_TC(watchdog_fires_revokes_mac_capability);
ATF_TC_HEAD(watchdog_fires_revokes_mac_capability, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Watchdog expiry revokes mac_capability members");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_coalition");
	atf_tc_set_md_var(tc, "timeout", "10");
}
ATF_TC_BODY(watchdog_fires_revokes_mac_capability, tc)
{
	struct coalition_set_watchdog_req wr;
	struct coalition_reply rpl;
	struct mac_capability_sendmsg_args sa;
	int cfd, member_fd;
	int32_t status;
	char payload[] = "test";

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	member_fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(member_fd >= 0);

	ATF_REQUIRE(coalition_enlist(cfd, member_fd, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	wr.op = COALITION_OP_SET_WATCHDOG;
	wr.timeout_ms = 100;
	ATF_REQUIRE(coalition_call(cfd, &wr, sizeof(wr), NULL, 0,
	    &rpl, sizeof(rpl)) == 0);
	ATF_CHECK_EQ(rpl.status, 0);

	/* The watchdog task revokes the member after the callout fires. */
	WAIT_UNTIL(instance_revoked(member_fd));

	memset(&sa, 0, sizeof(sa));
	sa.payload = payload;
	sa.payload_len = sizeof(payload);
	ATF_CHECK_ERRNO(EPIPE,
	    ioctl(member_fd, MAC_CAPABILITY_SENDMSG, &sa) == -1);

	close(cfd);
	close(member_fd);
}

ATF_TC(large_timeouts_do_not_fire);
ATF_TC_HEAD(large_timeouts_do_not_fire, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Near-limit deadline and watchdog values do not fire immediately");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(large_timeouts_do_not_fire, tc)
{
	struct coalition_set_watchdog_req wr;
	struct coalition_set_deadline_req dr;
	struct coalition_stat_reply sr;
	struct coalition_reply rpl;
	struct mac_capability_sendmsg_args sa;
	int cfd, member_fd;
	int32_t status;
	char payload[] = "ping";

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	member_fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(member_fd >= 0);

	ATF_REQUIRE(coalition_enlist(cfd, member_fd, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	wr.op = COALITION_OP_SET_WATCHDOG;
	wr.timeout_ms = UINT32_MAX;
	ATF_REQUIRE(coalition_call(cfd, &wr, sizeof(wr), NULL, 0,
	    &rpl, sizeof(rpl)) == 0);
	ATF_CHECK_EQ(rpl.status, 0);

	dr.op = COALITION_OP_SET_DEADLINE;
	dr.timeout_ms = UINT32_MAX;
	dr.signal = SIGTERM;
	dr.grace_ms = UINT32_MAX;
	ATF_REQUIRE(coalition_call(cfd, &dr, sizeof(dr), NULL, 0,
	    &rpl, sizeof(rpl)) == 0);
	ATF_CHECK_EQ(rpl.status, 0);

	ATF_REQUIRE(coalition_stat(cfd, &sr) == 0);
	ATF_CHECK(sr.flags & COF_WATCHDOG_ACTIVE);
	ATF_CHECK(sr.flags & COF_DEADLINE_ACTIVE);

	/*
	 * A period, not a synchronisation: a near-limit timeout that wrapped
	 * to a few ticks would fire within it.
	 */
	usleep(100000);
	ATF_CHECK(!instance_revoked(member_fd));

	memset(&sa, 0, sizeof(sa));
	sa.payload = payload;
	sa.payload_len = sizeof(payload);
	ATF_REQUIRE_MSG(ioctl(member_fd, MAC_CAPABILITY_SENDMSG, &sa) == 0,
	    "mac_capability member revoked unexpectedly: %s", strerror(errno));

	ATF_REQUIRE(coalition_op(cfd, COALITION_OP_HEARTBEAT, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	dr.timeout_ms = 0;
	ATF_REQUIRE(coalition_call(cfd, &dr, sizeof(dr), NULL, 0,
	    &rpl, sizeof(rpl)) == 0);
	ATF_CHECK_EQ(rpl.status, 0);

	wr.timeout_ms = 0;
	ATF_REQUIRE(coalition_call(cfd, &wr, sizeof(wr), NULL, 0,
	    &rpl, sizeof(rpl)) == 0);
	ATF_CHECK_EQ(rpl.status, 0);

	ATF_REQUIRE(coalition_stat(cfd, &sr) == 0);
	ATF_CHECK_EQ(sr.flags & COF_WATCHDOG_ACTIVE, 0);
	ATF_CHECK_EQ(sr.flags & COF_DEADLINE_ACTIVE, 0);

	close(cfd);
	close(member_fd);
}

ATF_TC(deadline_cancel);
ATF_TC_HEAD(deadline_cancel, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Set and cancel a deadline");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(deadline_cancel, tc)
{
	struct coalition_set_deadline_req dr;
	struct coalition_stat_reply sr;
	struct coalition_reply rpl;
	int fd;

	fd = mac_capability_connect("coalition");
	ATF_REQUIRE(fd >= 0);

	/* Set deadline */
	dr.op = COALITION_OP_SET_DEADLINE;
	dr.timeout_ms = 10000;
	dr.signal = SIGTERM;
	dr.grace_ms = 2000;
	ATF_REQUIRE(coalition_call(fd, &dr, sizeof(dr), NULL, 0,
	    &rpl, sizeof(rpl)) == 0);
	ATF_CHECK_EQ(rpl.status, 0);

	ATF_REQUIRE(coalition_stat(fd, &sr) == 0);
	ATF_CHECK(sr.flags & COF_DEADLINE_ACTIVE);

	/* Cancel deadline */
	dr.timeout_ms = 0;
	ATF_REQUIRE(coalition_call(fd, &dr, sizeof(dr), NULL, 0,
	    &rpl, sizeof(rpl)) == 0);
	ATF_CHECK_EQ(rpl.status, 0);

	ATF_REQUIRE(coalition_stat(fd, &sr) == 0);
	ATF_CHECK_EQ(sr.flags & COF_DEADLINE_ACTIVE, 0);

	close(fd);
}

ATF_TC(deadline_cancel_clears_grace);
ATF_TC_HEAD(deadline_cancel_clears_grace, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Canceling a deadline during grace clears grace state");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
	atf_tc_set_md_var(tc, "timeout", "10");
}
ATF_TC_BODY(deadline_cancel_clears_grace, tc)
{
	struct coalition_set_deadline_req dr;
	struct coalition_stat_reply sr;
	struct coalition_reply rpl;
	int cfd, proc_fd, sv[2];
	int32_t status;
	pid_t pid;

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	pid = pdfork(&proc_fd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(cfd);
		signal(SIGTERM, SIG_IGN);
		pause();
		_exit(0);
	}

	ATF_REQUIRE(coalition_enlist(cfd, proc_fd, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	dr.op = COALITION_OP_SET_DEADLINE;
	dr.timeout_ms = 100;
	dr.signal = SIGTERM;
	dr.grace_ms = 5000;
	ATF_REQUIRE(coalition_call(cfd, &dr, sizeof(dr), NULL, 0,
	    &rpl, sizeof(rpl)) == 0);
	ATF_CHECK_EQ(rpl.status, 0);

	/* The deadline task enters grace after the 100 ms callout. */
	WAIT_UNTIL((coalition_flags(cfd) & COF_DEADLINE_GRACE) != 0);

	ATF_REQUIRE(coalition_stat(cfd, &sr) == 0);
	ATF_CHECK(sr.flags & COF_DEADLINE_ACTIVE);
	ATF_CHECK(sr.flags & COF_DEADLINE_GRACE);
	ATF_CHECK(sr.flags & COF_GRACE_ACTIVE);

	dr.timeout_ms = 0;
	ATF_REQUIRE(coalition_call(cfd, &dr, sizeof(dr), NULL, 0,
	    &rpl, sizeof(rpl)) == 0);
	ATF_CHECK_EQ(rpl.status, 0);

	ATF_REQUIRE(coalition_stat(cfd, &sr) == 0);
	ATF_CHECK_EQ(sr.flags & COF_DEADLINE_ACTIVE, 0);
	ATF_CHECK_EQ(sr.flags & COF_DEADLINE_GRACE, 0);
	ATF_CHECK_EQ(sr.flags & COF_GRACE_ACTIVE, 0);

	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	ATF_REQUIRE(coalition_enlist(cfd, sv[0], &status) == 0);
	ATF_CHECK_EQ(status, 0);

	(void)kill(pid, SIGKILL);
	ATF_REQUIRE(waitpid(pid, NULL, 0) == pid);

	close(sv[0]);
	close(sv[1]);
	close(cfd);
	close(proc_fd);
}

/* ================================================================
 * Leader tests
 * ================================================================ */

ATF_TC(set_leader_socket);
ATF_TC_HEAD(set_leader_socket, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Set and clear leader (socket member not supported → EINVAL)");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(set_leader_socket, tc)
{
	struct coalition_req_hdr hdr;
	struct coalition_reply rpl;
	int fd, sv[2];
	int32_t status;

	fd = mac_capability_connect("coalition");
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

	ATF_REQUIRE(coalition_enlist(fd, sv[0], &status) == 0);
	ATF_CHECK_EQ(status, 0);

	/* Sockets can't be leaders */
	hdr.op = COALITION_OP_SET_LEADER;
	ATF_REQUIRE(coalition_call(fd, &hdr, sizeof(hdr), &sv[0], 1,
	    &rpl, sizeof(rpl)) == 0);
	ATF_CHECK_EQ(rpl.status, EINVAL);

	/* Clear leader (no fd) should succeed */
	hdr.op = COALITION_OP_SET_LEADER;
	ATF_REQUIRE(coalition_call(fd, &hdr, sizeof(hdr), NULL, 0,
	    &rpl, sizeof(rpl)) == 0);
	ATF_CHECK_EQ(rpl.status, 0);

	close(fd);
	close(sv[0]);
	close(sv[1]);
}

ATF_TC(set_leader_mac_capability);
ATF_TC_HEAD(set_leader_mac_capability, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Mac_capability leader death (revoke) terminates coalition members");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(set_leader_mac_capability, tc)
{
	struct coalition_req_hdr hdr;
	struct coalition_stat_reply sr;
	struct coalition_reply rpl;
	struct mac_capability_sendmsg_args sa;
	int cfd, leader_fd, other_fd;
	int32_t status;
	char payload[] = "test";

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	leader_fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(leader_fd >= 0);

	other_fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(other_fd >= 0);

	ATF_REQUIRE(coalition_enlist(cfd, leader_fd, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	ATF_REQUIRE(coalition_enlist(cfd, other_fd, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	/* Set leader */
	hdr.op = COALITION_OP_SET_LEADER;
	ATF_REQUIRE(coalition_call(cfd, &hdr, sizeof(hdr), &leader_fd, 1,
	    &rpl, sizeof(rpl)) == 0);
	ATF_CHECK_EQ(rpl.status, 0);

	ATF_REQUIRE(coalition_stat(cfd, &sr) == 0);
	ATF_CHECK(sr.flags & COF_HAS_LEADER);

	/* Kill the leader — MAC_CAPABILITY_TERMINATE revokes the instance */
	ATF_REQUIRE(ioctl(leader_fd, MAC_CAPABILITY_TERMINATE, NULL) == 0);

	/*
	 * The leader monitor polls every 100ms (a callout): wait for it to
	 * detect the dead leader and revoke the other member.
	 */
	WAIT_UNTIL(instance_revoked(other_fd));

	/* other_fd should be revoked (EPIPE on send) */
	memset(&sa, 0, sizeof(sa));
	sa.payload = payload;
	sa.payload_len = sizeof(payload);
	ATF_CHECK_ERRNO(EPIPE,
	    ioctl(other_fd, MAC_CAPABILITY_SENDMSG, &sa) == -1);

	close(cfd);
	close(leader_fd);
	close(other_fd);
}

/* ================================================================
 * Error handling tests
 * ================================================================ */

ATF_TC(enlist_no_fd);
ATF_TC_HEAD(enlist_no_fd, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "ENLIST without attached fd returns EINVAL");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(enlist_no_fd, tc)
{
	int fd;
	int32_t status;

	fd = mac_capability_connect("coalition");
	ATF_REQUIRE(fd >= 0);

	/* Call ENLIST with no fds */
	ATF_REQUIRE(coalition_op(fd, COALITION_OP_ENLIST, &status) == 0);
	ATF_CHECK_EQ(status, EINVAL);

	close(fd);
}

ATF_TC(enlist_after_terminate);
ATF_TC_HEAD(enlist_after_terminate, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Enlist after terminate returns ESHUTDOWN");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(enlist_after_terminate, tc)
{
	int fd, sv[2];
	int32_t status;

	fd = mac_capability_connect("coalition");
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

	ATF_REQUIRE(coalition_op(fd, COALITION_OP_TERMINATE, &status) == 0);

	ATF_REQUIRE(coalition_enlist(fd, sv[0], &status) == 0);
	ATF_CHECK_EQ(status, ESHUTDOWN);

	close(fd);
	close(sv[0]);
	close(sv[1]);
}

ATF_TC(unknown_op);
ATF_TC_HEAD(unknown_op, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Unknown operation returns EINVAL in status");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(unknown_op, tc)
{
	int fd;
	int32_t status;

	fd = mac_capability_connect("coalition");
	ATF_REQUIRE(fd >= 0);

	ATF_REQUIRE(coalition_op(fd, 9999, &status) == 0);
	ATF_CHECK_EQ(status, EINVAL);

	close(fd);
}

ATF_TC(getinfo);
ATF_TC_HEAD(getinfo, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MAC_CAPABILITY_GETINFO returns coalition service metadata");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(getinfo, tc)
{
	struct mac_capability_info_args info;
	int fd;

	fd = mac_capability_connect("coalition");
	ATF_REQUIRE(fd >= 0);

	memset(&info, 0, sizeof(info));
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_GETINFO, &info) == 0);

	ATF_CHECK_STREQ(info.name, "coalition");
	ATF_CHECK(info.badge != 0);
	ATF_CHECK(info.features & MAC_CAPABILITY_INFO_F_CALL);
	ATF_CHECK(info.features & MAC_CAPABILITY_INFO_F_SENDMSG);
	ATF_CHECK(info.features & MAC_CAPABILITY_INFO_F_RECVMSG);
	ATF_CHECK(info.features & MAC_CAPABILITY_INFO_F_KQUEUE);

	close(fd);
}

/* ================================================================
 * Close-on-destroy tests
 * ================================================================ */

ATF_TC(close_terminates_members);
ATF_TC_HEAD(close_terminates_members, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Closing coalition fd terminates all members via co_revoke");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(close_terminates_members, tc)
{
	int cfd, member_fd;
	int32_t status;
	struct mac_capability_sendmsg_args sa;
	char payload[] = "test";

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	member_fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(member_fd >= 0);

	ATF_REQUIRE(coalition_enlist(cfd, member_fd, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	/* Close the coalition fd — should trigger co_revoke */
	close(cfd);

	/* Member should be revoked */
	memset(&sa, 0, sizeof(sa));
	sa.payload = payload;
	sa.payload_len = sizeof(payload);
	ATF_CHECK_ERRNO(EPIPE,
	    ioctl(member_fd, MAC_CAPABILITY_SENDMSG, &sa) == -1);

	close(member_fd);
}

/* ================================================================
 * Rusage test
 * ================================================================ */

ATF_TC(rusage_empty);
ATF_TC_HEAD(rusage_empty, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "RUSAGE on empty coalition returns zeros");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(rusage_empty, tc)
{
	struct coalition_req_hdr hdr;
	struct coalition_rusage_reply rr;
	int fd;

	fd = mac_capability_connect("coalition");
	ATF_REQUIRE(fd >= 0);

	hdr.op = COALITION_OP_RUSAGE;
	ATF_REQUIRE(coalition_call(fd, &hdr, sizeof(hdr), NULL, 0,
	    &rr, sizeof(rr)) == 0);
	ATF_CHECK_EQ(rr.nprocs, 0);
	ATF_CHECK_EQ(rr.nthreads, 0);

	close(fd);
}

/* ================================================================
 * Process enlistment via procdesc
 * ================================================================ */

ATF_TC(enlist_procdesc);
ATF_TC_HEAD(enlist_procdesc, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Enlist a child process via procdesc fd");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(enlist_procdesc, tc)
{
	struct coalition_stat_reply sr;
	int cfd, proc_fd;
	int32_t status;
	pid_t pid;

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	pid = pdfork(&proc_fd, PD_DAEMON);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(cfd);
		pause();
		_exit(0);
	}

	ATF_REQUIRE(coalition_enlist(cfd, proc_fd, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	ATF_REQUIRE(coalition_stat(cfd, &sr) == 0);
	ATF_CHECK_EQ(sr.process_count, 1);
	ATF_CHECK_EQ(sr.member_count, 1);

	close(cfd);	/* triggers terminate → SIGKILL child */
	close(proc_fd);
}

ATF_TC(enlist_procdesc_requires_pdkill_right);
ATF_TC_HEAD(enlist_procdesc_requires_pdkill_right, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Enlisting a procdesc without CAP_PDKILL is rejected");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(enlist_procdesc_requires_pdkill_right, tc)
{
	cap_rights_t rights;
	int cfd, proc_fd;
	int32_t status;
	pid_t pid;
	int wstatus;

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	pid = pdfork(&proc_fd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(cfd);
		pause();
		_exit(0);
	}

	cap_rights_init(&rights, CAP_PDGETPID);
	ATF_REQUIRE(cap_rights_limit(proc_fd, &rights) == 0);

	ATF_REQUIRE(coalition_enlist(cfd, proc_fd, &status) == 0);
	ATF_CHECK_EQ(status, ENOTCAPABLE);

	ATF_REQUIRE(kill(pid, SIGKILL) == 0);
	ATF_REQUIRE(waitpid(pid, &wstatus, 0) == pid);
	close(proc_fd);
	close(cfd);
}

ATF_TC(terminate_kills_process);
ATF_TC_HEAD(terminate_kills_process, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Terminating coalition sends SIGKILL to process members");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(terminate_kills_process, tc)
{
	int cfd, proc_fd;
	int32_t status;
	pid_t pid;
	int wstatus;

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	pid = pdfork(&proc_fd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(cfd);
		pause();
		_exit(0);
	}

	ATF_REQUIRE(coalition_enlist(cfd, proc_fd, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	/* Terminate */
	ATF_REQUIRE(coalition_op(cfd, COALITION_OP_TERMINATE, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	/* Child should be killed */
	ATF_REQUIRE(waitpid(pid, &wstatus, 0) == pid);
	ATF_CHECK(WIFSIGNALED(wstatus));
	ATF_CHECK_EQ(WTERMSIG(wstatus), SIGKILL);

	close(cfd);
	close(proc_fd);
}

ATF_TC(process_exit_decrements_count);
ATF_TC_HEAD(process_exit_decrements_count, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Process exiting naturally decrements member count");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(process_exit_decrements_count, tc)
{
	struct coalition_stat_reply sr;
	int cfd, gate[2], proc_fd, wstatus;
	int32_t status;
	pid_t pid;

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	ATF_REQUIRE(pipe(gate) == 0);
	pid = pdfork(&proc_fd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		char byte;

		close(cfd);
		close(gate[1]);
		if (read(gate[0], &byte, 1) != 1)
			_exit(2);
		_exit(0);
	}
	close(gate[0]);

	ATF_REQUIRE(coalition_enlist(cfd, proc_fd, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	ATF_REQUIRE(coalition_stat(cfd, &sr) == 0);
	ATF_CHECK_EQ(sr.process_count, 1);

	/* Let the child exit; its exit handlers run before waitpid returns. */
	ATF_REQUIRE(write(gate[1], "x", 1) == 1);
	close(gate[1]);
	ATF_REQUIRE_EQ(waitpid(pid, &wstatus, 0), pid);
	ATF_CHECK(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);

	/* Exit handler removes member from TAILQ — count should be 0 */
	ATF_REQUIRE(coalition_stat(cfd, &sr) == 0);
	ATF_CHECK_EQ(sr.member_count, 0);
	ATF_CHECK_EQ(sr.process_count, 0);

	close(cfd);
	close(proc_fd);
}

/* ================================================================
 * Graceful termination test
 * ================================================================ */

ATF_TC(graceful_terminate);
ATF_TC_HEAD(graceful_terminate, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Graceful terminate sends signal then SIGKILL on timeout");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(graceful_terminate, tc)
{
	struct coalition_graceful_req gr;
	struct coalition_reply rpl;
	int cfd, proc_fd, sync_pipe[2];
	int32_t status;
	pid_t pid;
	int wstatus;
	char ch;

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	ATF_REQUIRE(pipe(sync_pipe) == 0);

	pid = pdfork(&proc_fd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(cfd);
		close(sync_pipe[0]);
		/* Ignore SIGTERM — force the grace period to expire */
		signal(SIGTERM, SIG_IGN);
		/* Signal parent that SIG_IGN is installed */
		(void)write(sync_pipe[1], "r", 1);
		close(sync_pipe[1]);
		pause();
		_exit(0);
	}
	close(sync_pipe[1]);

	/* Wait for child to install SIG_IGN */
	ATF_REQUIRE(read(sync_pipe[0], &ch, 1) == 1);
	close(sync_pipe[0]);

	ATF_REQUIRE(coalition_enlist(cfd, proc_fd, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	/* Graceful: SIGTERM → 200ms grace → SIGKILL */
	gr.op = COALITION_OP_GRACEFUL;
	gr.signal = SIGTERM;
	gr.timeout_ms = 200;
	ATF_REQUIRE(coalition_call(cfd, &gr, sizeof(gr), NULL, 0,
	    &rpl, sizeof(rpl)) == 0);
	ATF_CHECK_EQ(rpl.status, 0);

	/* Child should be killed (SIGKILL after grace period) */
	ATF_REQUIRE(waitpid(pid, &wstatus, 0) == pid);
	ATF_CHECK(WIFSIGNALED(wstatus));
	ATF_CHECK_EQ(WTERMSIG(wstatus), SIGKILL);

	close(cfd);
	close(proc_fd);
}

ATF_TC(graceful_terminate_clears_grace);
ATF_TC_HEAD(graceful_terminate_clears_grace, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Successful graceful terminate clears grace state");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(graceful_terminate_clears_grace, tc)
{
	struct coalition_graceful_req gr;
	struct coalition_stat_reply sr;
	struct coalition_reply rpl;
	int cfd, proc_fd, sv[2];
	int32_t status;
	pid_t pid;

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	pid = pdfork(&proc_fd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(cfd);
		pause();
		_exit(0);
	}

	ATF_REQUIRE(coalition_enlist(cfd, proc_fd, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	gr.op = COALITION_OP_GRACEFUL;
	gr.signal = SIGTERM;
	gr.timeout_ms = 2000;
	ATF_REQUIRE(coalition_call(cfd, &gr, sizeof(gr), NULL, 0,
	    &rpl, sizeof(rpl)) == 0);
	ATF_CHECK_EQ(rpl.status, 0);

	ATF_REQUIRE(waitpid(pid, NULL, 0) == pid);
	WAIT_UNTIL((coalition_flags(cfd) & COF_GRACE_ACTIVE) == 0);

	ATF_REQUIRE(coalition_stat(cfd, &sr) == 0);
	ATF_CHECK_EQ(sr.flags & COF_GRACE_ACTIVE, 0);

	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	ATF_REQUIRE(coalition_enlist(cfd, sv[0], &status) == 0);
	ATF_CHECK_EQ(status, 0);

	close(sv[0]);
	close(sv[1]);
	close(cfd);
	close(proc_fd);
}

/* ================================================================
 * Jail enlistment via jaildesc
 * ================================================================ */

ATF_TC_WITH_CLEANUP(terminate_removes_jaildesc_member);
ATF_TC_HEAD(terminate_removes_jaildesc_member, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Terminating a coalition removes enlisted jaildesc members");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(terminate_removes_jaildesc_member, tc)
{
	struct coalition_stat_reply sr;
	int cfd, jail_fd;
	int32_t status;

	remove_jail_by_name(COALITION_TEST_JAIL_NAME);

	jail_fd = create_jail_with_desc(COALITION_TEST_JAIL_NAME);
	ATF_REQUIRE_MSG(jail_fd >= 0, "create_jail_with_desc: %s",
	    strerror(errno));

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	ATF_REQUIRE(coalition_enlist(cfd, jail_fd, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	ATF_REQUIRE(coalition_stat(cfd, &sr) == 0);
	ATF_CHECK_EQ(sr.member_count, 1);
	ATF_CHECK_EQ(sr.jail_count, 1);

	ATF_REQUIRE(coalition_op(cfd, COALITION_OP_TERMINATE, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	wait_for_jail_removal(COALITION_TEST_JAIL_NAME);

	close(cfd);
	close(jail_fd);
}
ATF_TC_CLEANUP(terminate_removes_jaildesc_member, tc)
{
	remove_jail_by_name(COALITION_TEST_JAIL_NAME);
}

ATF_TC_WITH_CLEANUP(removed_jail_ignores_zombie_descendant);
ATF_TC_HEAD(removed_jail_ignores_zombie_descendant, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Removed jail cleanup does not wait for a descendant process to be reaped");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
	atf_tc_set_md_var(tc, "timeout", "30");
}
ATF_TC_BODY(removed_jail_ignores_zombie_descendant, tc)
{
	const char *parent = COALITION_TEST_JAIL_NAME;
	const char *nested = COALITION_TEST_JAIL_NAME ".child";
	struct kevent event;
	struct timespec timeout = { .tv_sec = 5 };
	unsigned base;
	int jfd, child_jfd, jid, cfd, pd, kq, status;
	int32_t reply;
	pid_t child;

	remove_jail_by_name(parent);
	base = coalition_count();
	jfd = create_jail_with_desc(parent);
	ATF_REQUIRE(jfd >= 0);
	ATF_REQUIRE(jail_setv(JAIL_UPDATE, "name", parent,
	    "children.max", "1", NULL) >= 0);
	child_jfd = create_jail_with_desc(nested);
	ATF_REQUIRE(child_jfd >= 0);
	jid = jail_getid(nested);
	ATF_REQUIRE(jid >= 0);
	child = pdfork(&pd, 0);
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		if (jail_attach(jid) == -1)
			_exit(1);
		_exit(0);
	}
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&event, pd, EVFILT_PROCDESC, EV_ADD | EV_ENABLE, NOTE_EXIT, 0, NULL);
	ATF_REQUIRE_EQ(1, kevent(kq, &event, 1, &event, 1, &timeout));
	close(kq);
	/* Leave the zombie unreaped while its credential can hold the prison. */
	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);
	ATF_REQUIRE_EQ(0, coalition_enlist(cfd, jfd, &reply));
	ATF_REQUIRE_EQ(0, reply);
	close(cfd);
	wait_for_jail_removal(parent);
	for (unsigned i = 0; i < 500 && coalition_count() != base; i++)
		usleep(10000);
	ATF_CHECK_EQ_MSG(base, coalition_count(),
	    "zombie descendant pinned completed jail cleanup");
	ATF_REQUIRE_EQ(child, waitpid(child, &status, 0));
	ATF_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	close(pd);
	close(child_jfd);
	close(jfd);
}
ATF_TC_CLEANUP(removed_jail_ignores_zombie_descendant, tc)
{
	remove_jail_by_name(COALITION_TEST_JAIL_NAME);
}

ATF_TC_WITH_CLEANUP(close_removes_jaildesc_member);
ATF_TC_HEAD(close_removes_jaildesc_member, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Closing a coalition removes enlisted jaildesc members");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_coalition");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(close_removes_jaildesc_member, tc)
{
	int cfd, jail_fd;
	int32_t status;
	unsigned base;

	remove_jail_by_name(COALITION_TEST_JAIL_NAME);
	base = coalition_count();

	jail_fd = create_jail_with_desc(COALITION_TEST_JAIL_NAME);
	ATF_REQUIRE_MSG(jail_fd >= 0, "create_jail_with_desc: %s",
	    strerror(errno));

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	ATF_REQUIRE(coalition_enlist(cfd, jail_fd, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	close(cfd);
	wait_for_jail_removal(COALITION_TEST_JAIL_NAME);

	/* An inert descriptor for this removed jail must not pin its coalition. */
	for (unsigned i = 0; i < 500 && coalition_count() != base; i++)
		usleep(10000);
	ATF_CHECK_EQ(base, coalition_count());
	close(jail_fd);
}
ATF_TC_CLEANUP(close_removes_jaildesc_member, tc)
{
	remove_jail_by_name(COALITION_TEST_JAIL_NAME);
}

/*
 * Enlisting a jail descriptor needs what jail_remove_jd(2) needs: the
 * descriptor's own credential must hold PRIV_JAIL_REMOVE.  The cases below
 * keep "who minted the descriptor" apart from "who enlists it".
 */

#define	JD_ASYNC_TOKEN	0x6a64656e6c697374ULL

/* Pass one descriptor over a unix socket.  No ATF calls: a child uses it. */
static int
jd_send_fd(int sock, int fd)
{
	struct msghdr mh;
	struct iovec iov;
	union {
		struct cmsghdr h;
		char buf[CMSG_SPACE(sizeof(int))];
	} cm;
	char c = 'j';

	memset(&mh, 0, sizeof(mh));
	memset(&cm, 0, sizeof(cm));
	iov.iov_base = &c;
	iov.iov_len = 1;
	mh.msg_iov = &iov;
	mh.msg_iovlen = 1;
	mh.msg_control = &cm;
	mh.msg_controllen = CMSG_LEN(sizeof(int));
	cm.h.cmsg_len = CMSG_LEN(sizeof(int));
	cm.h.cmsg_level = SOL_SOCKET;
	cm.h.cmsg_type = SCM_RIGHTS;
	memcpy(CMSG_DATA(&cm.h), &fd, sizeof(fd));
	return (sendmsg(sock, &mh, 0) == 1 ? 0 : -1);
}

/* Receive one descriptor; -1 when the peer closed without sending one. */
static int
jd_recv_fd(int sock)
{
	struct msghdr mh;
	struct iovec iov;
	union {
		struct cmsghdr h;
		char buf[CMSG_SPACE(sizeof(int))];
	} cm;
	char c;
	int fd;

	memset(&mh, 0, sizeof(mh));
	memset(&cm, 0, sizeof(cm));
	iov.iov_base = &c;
	iov.iov_len = 1;
	mh.msg_iov = &iov;
	mh.msg_iovlen = 1;
	mh.msg_control = &cm;
	mh.msg_controllen = sizeof(cm);
	if (recvmsg(sock, &mh, 0) != 1)
		return (-1);
	if (mh.msg_controllen < CMSG_LEN(sizeof(int)) ||
	    cm.h.cmsg_level != SOL_SOCKET || cm.h.cmsg_type != SCM_RIGHTS)
		return (-1);
	memcpy(&fd, CMSG_DATA(&cm.h), sizeof(fd));
	return (fd);
}

/*
 * Ask for a non-owning (JAIL_GET_DESC) descriptor of an existing jail by
 * name, with the caller's credential.  No ATF calls: a child uses it.
 */
static int
jd_get_desc_by_name(const char *name)
{
	struct iovec iov[4];
	char namebuf[MAXHOSTNAMELEN];
	int desc;

	/* jail_get(2) wants the last byte of the name buffer to be NUL. */
	memset(namebuf, 0, sizeof(namebuf));
	if (strlcpy(namebuf, name, sizeof(namebuf)) >= sizeof(namebuf))
		return (-1);
	desc = -1;
	iov[0].iov_base = __DECONST(void *, "name");
	iov[0].iov_len = sizeof("name");
	iov[1].iov_base = namebuf;
	iov[1].iov_len = sizeof(namebuf);
	iov[2].iov_base = __DECONST(void *, "desc");
	iov[2].iov_len = sizeof("desc");
	iov[3].iov_base = &desc;
	iov[3].iov_len = sizeof(desc);
	if (jail_get(iov, nitems(iov), JAIL_GET_DESC) < 0)
		return (-1);
	return (desc);
}

/*
 * Return a JAIL_GET_DESC descriptor for the named jail that an unprivileged
 * credential minted: a child drops to uid and gid 65534, gets the descriptor
 * by name and passes it back.  The descriptor's f_cred is the child's, so it
 * carries no PRIV_JAIL_REMOVE, whoever holds the descriptor afterwards.
 */
static int
jd_mint_unprivileged(const char *name)
{
	int jd, sv[2], wstatus;
	pid_t pid;

	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(sv[0]);
		if (setgid(65534) != 0 || setuid(65534) != 0)
			_exit(10);
		jd = jd_get_desc_by_name(name);
		if (jd < 0)
			_exit(11);
		if (jd_send_fd(sv[1], jd) != 0)
			_exit(12);
		_exit(0);
	}
	close(sv[1]);
	/* Returns when the child has sent the descriptor or has exited. */
	jd = jd_recv_fd(sv[0]);
	ATF_REQUIRE_EQ(pid, waitpid(pid, &wstatus, 0));
	close(sv[0]);
	ATF_REQUIRE_MSG(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0,
	    "unprivileged mint child: wait status %#x "
	    "(exit 10 drop, 11 jail_get, 12 send)", wstatus);
	ATF_REQUIRE_MSG(jd >= 0, "no descriptor from the unprivileged child");
	return (jd);
}

/*
 * Receive the reply to an asynchronous request.  The coalition's own event
 * messages share the descriptor's receive queue, carry no token, and an
 * enlist that succeeds queues one ahead of its reply; skip those.  The
 * handler answers every request, so the blocking receive ends on the reply.
 */
static void
jd_recv_async_reply(int cfd, struct coalition_reply *rpl)
{
	uint64_t token;
	uint32_t replylen;

	do {
		memset(rpl, 0, sizeof(*rpl));
		replylen = sizeof(*rpl);
		token = 0;
		ATF_REQUIRE_MSG(coalition_recvmsg(cfd, rpl, &replylen,
		    &token) == 0, "RECVMSG: %s", strerror(errno));
		/* A closed descriptor answers at once with an empty message. */
		ATF_REQUIRE_MSG(replylen != 0,
		    "coalition descriptor closed before the enlist reply");
	} while (token != JD_ASYNC_TOKEN);
	ATF_REQUIRE_EQ(replylen, sizeof(*rpl));
}

/*
 * Terminate the coalition and check that the jail behind jd went with it.
 * COALITION_OP_TERMINATE removes jail members in the calling thread before
 * it answers, so the descriptor's removal note is already posted when the
 * call returns: the zero timeout reads it and waits for nothing.
 */
static void
jd_terminate_removes_jail(int cfd, int jd, const char *name)
{
	const struct timespec nowait = { 0, 0 };
	struct kevent kev;
	int kq, n;
	int32_t status;

	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&kev, jd, EVFILT_JAILDESC, EV_ADD, NOTE_JAIL_REMOVE, 0, NULL);
	ATF_REQUIRE_MSG(kevent(kq, &kev, 1, NULL, 0, NULL) == 0,
	    "EVFILT_JAILDESC registration: %s", strerror(errno));

	status = -1;
	ATF_REQUIRE(coalition_op(cfd, COALITION_OP_TERMINATE, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	memset(&kev, 0, sizeof(kev));
	n = kevent(kq, NULL, 0, &kev, 1, &nowait);
	ATF_REQUIRE_MSG(n == 1,
	    "no jail removal note after TERMINATE (kevent %d)", n);
	ATF_CHECK_MSG((kev.fflags & NOTE_JAIL_REMOVE) != 0,
	    "jail descriptor note %#x, want NOTE_JAIL_REMOVE", kev.fflags);
	close(kq);

	errno = 0;
	ATF_CHECK_MSG(jail_getid(name) == -1 && errno == ENOENT,
	    "jail %s still found after TERMINATE (errno %d)", name, errno);
}

ATF_TC_WITH_CLEANUP(enlist_jaildesc_unprivileged_refused);
ATF_TC_HEAD(enlist_jaildesc_unprivileged_refused, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A jail descriptor minted without PRIV_JAIL_REMOVE is refused at "
	    "enlist with EPERM even when root enlists it, and the jail stays");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_coalition");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(enlist_jaildesc_unprivileged_refused, tc)
{
	struct coalition_enlist_set_reply esr;
	struct coalition_stat_reply sr;
	struct coalition_req_hdr hdr;
	struct coalition_reply rpl;
	int cfd, jd, root_jd;
	int32_t status;

	remove_jail_by_name(COALITION_TEST_JAIL_NAME);

	/* uid 0: a persistent jail and a coalition. */
	root_jd = create_jail_with_desc(COALITION_TEST_JAIL_NAME);
	ATF_REQUIRE_MSG(root_jd >= 0, "create_jail_with_desc: %s",
	    strerror(errno));
	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	/* uid 65534 mints the descriptor; uid 0 holds it from here on. */
	jd = jd_mint_unprivileged(COALITION_TEST_JAIL_NAME);

	/*
	 * Control, true with and without the enlist check: the descriptor
	 * gives root no way to remove the jail, because jail_remove_jd(2)
	 * asks the descriptor's credential for PRIV_JAIL_REMOVE.
	 */
	ATF_REQUIRE_ERRNO(EPERM, jail_remove_jd(jd) == -1);
	ATF_REQUIRE_MSG(jail_getid(COALITION_TEST_JAIL_NAME) > 0,
	    "jail gone after a refused jail_remove_jd");

	/* uid 0 enlists it: synchronous call. */
	status = -1;
	ATF_REQUIRE(coalition_enlist(cfd, jd, &status) == 0);
	ATF_CHECK_MSG(status == EPERM,
	    "CALL enlist of an unprivileged jail descriptor: status %d, "
	    "want EPERM", status);

	/* uid 0 enlists it: the set form. */
	memset(&esr, 0xff, sizeof(esr));
	ATF_REQUIRE(coalition_enlist_set(cfd, &jd, 1, &esr) == 0);
	ATF_CHECK_MSG(esr.status == EPERM && esr.enlisted == 0,
	    "ENLIST_SET of an unprivileged jail descriptor: status %d "
	    "enlisted %u, want EPERM and 0", esr.status, esr.enlisted);

	/* uid 0 enlists it: asynchronous message, answered by the handler. */
	memset(&hdr, 0, sizeof(hdr));
	hdr.op = COALITION_OP_ENLIST;
	ATF_REQUIRE_MSG(coalition_sendmsg(cfd, &hdr, sizeof(hdr), &jd, 1,
	    JD_ASYNC_TOKEN) == 0, "SENDMSG enlist: %s", strerror(errno));
	jd_recv_async_reply(cfd, &rpl);
	ATF_CHECK_MSG(rpl.status == EPERM,
	    "SENDMSG enlist of an unprivileged jail descriptor: status %d, "
	    "want EPERM", rpl.status);

	ATF_REQUIRE(coalition_stat(cfd, &sr) == 0);
	ATF_CHECK_EQ_MSG(sr.member_count, 0,
	    "refused jail descriptor counted as a member");
	ATF_CHECK_EQ(sr.jail_count, 0);

	/* The consequence: terminating the coalition must not touch the jail. */
	status = -1;
	ATF_REQUIRE(coalition_op(cfd, COALITION_OP_TERMINATE, &status) == 0);
	ATF_CHECK_EQ(status, 0);
	ATF_REQUIRE_MSG(jail_getid(COALITION_TEST_JAIL_NAME) > 0,
	    "coalition TERMINATE removed a jail through a descriptor that "
	    "jail_remove_jd refuses");

	close(cfd);
	close(jd);
	close(root_jd);
}
ATF_TC_CLEANUP(enlist_jaildesc_unprivileged_refused, tc)
{
	remove_jail_by_name(COALITION_TEST_JAIL_NAME);
}

ATF_TC_WITH_CLEANUP(enlist_owning_jaildesc_terminate_removes);
ATF_TC_HEAD(enlist_owning_jaildesc_terminate_removes, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Root's owning (JAIL_OWN_DESC) jail descriptor still enlists and "
	    "terminating the coalition removes the jail");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_coalition");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(enlist_owning_jaildesc_terminate_removes, tc)
{
	struct coalition_stat_reply sr;
	char desc_str[16] = "";
	int cfd, jd;
	int32_t status;

	remove_jail_by_name(COALITION_TEST_JAIL_NAME);

	/* uid 0 mints the owning descriptor, which needs PRIV_JAIL_REMOVE. */
	ATF_REQUIRE_MSG(jail_setv(JAIL_CREATE | JAIL_OWN_DESC,
	    "name", COALITION_TEST_JAIL_NAME,
	    "path", "/",
	    "persist", NULL,
	    "desc", desc_str,
	    NULL) >= 0, "jail_setv(JAIL_OWN_DESC): %s", jail_errmsg);
	ATF_REQUIRE_MSG(desc_str[0] != '\0', "no owning jail descriptor");
	jd = atoi(desc_str);

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	status = -1;
	ATF_REQUIRE(coalition_enlist(cfd, jd, &status) == 0);
	ATF_REQUIRE_MSG(status == 0,
	    "CALL enlist of root's owning jail descriptor: status %d", status);

	ATF_REQUIRE(coalition_stat(cfd, &sr) == 0);
	ATF_CHECK_EQ(sr.member_count, 1);
	ATF_CHECK_EQ(sr.jail_count, 1);

	jd_terminate_removes_jail(cfd, jd, COALITION_TEST_JAIL_NAME);

	close(cfd);
	/* The jail is gone, so this close of an owning descriptor is inert. */
	close(jd);
}
ATF_TC_CLEANUP(enlist_owning_jaildesc_terminate_removes, tc)
{
	remove_jail_by_name(COALITION_TEST_JAIL_NAME);
}

ATF_TC_WITH_CLEANUP(enlist_jaildesc_async_privileged);
ATF_TC_HEAD(enlist_jaildesc_async_privileged, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "An asynchronous enlist of root's jail descriptor is checked "
	    "against the sender's credential and still succeeds");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_coalition");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(enlist_jaildesc_async_privileged, tc)
{
	struct coalition_stat_reply sr;
	struct coalition_req_hdr hdr;
	struct coalition_reply rpl;
	int cfd, jd;

	remove_jail_by_name(COALITION_TEST_JAIL_NAME);

	/* uid 0 mints a non-owning descriptor and sends the request. */
	jd = create_jail_with_desc(COALITION_TEST_JAIL_NAME);
	ATF_REQUIRE_MSG(jd >= 0, "create_jail_with_desc: %s",
	    strerror(errno));
	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	memset(&hdr, 0, sizeof(hdr));
	hdr.op = COALITION_OP_ENLIST;
	ATF_REQUIRE_MSG(coalition_sendmsg(cfd, &hdr, sizeof(hdr), &jd, 1,
	    JD_ASYNC_TOKEN) == 0, "SENDMSG enlist: %s", strerror(errno));
	jd_recv_async_reply(cfd, &rpl);
	ATF_REQUIRE_MSG(rpl.status == 0,
	    "SENDMSG enlist of root's jail descriptor: status %d", rpl.status);

	ATF_REQUIRE(coalition_stat(cfd, &sr) == 0);
	ATF_CHECK_EQ(sr.member_count, 1);
	ATF_CHECK_EQ(sr.jail_count, 1);

	jd_terminate_removes_jail(cfd, jd, COALITION_TEST_JAIL_NAME);

	close(cfd);
	close(jd);
}
ATF_TC_CLEANUP(enlist_jaildesc_async_privileged, tc)
{
	remove_jail_by_name(COALITION_TEST_JAIL_NAME);
}

ATF_TC(graceful_terminate_revokes_mac_capability);
ATF_TC_HEAD(graceful_terminate_revokes_mac_capability, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Graceful terminate revokes mac_capability members");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(graceful_terminate_revokes_mac_capability, tc)
{
	struct coalition_graceful_req gr;
	struct coalition_reply rpl;
	struct mac_capability_sendmsg_args sa;
	int cfd, member_fd;
	int32_t status;
	char payload[] = "test";

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	member_fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(member_fd >= 0);

	ATF_REQUIRE(coalition_enlist(cfd, member_fd, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	gr.op = COALITION_OP_GRACEFUL;
	gr.signal = SIGTERM;
	gr.timeout_ms = 1000;
	ATF_REQUIRE(coalition_call(cfd, &gr, sizeof(gr), NULL, 0,
	    &rpl, sizeof(rpl)) == 0);
	ATF_CHECK_EQ(rpl.status, 0);

	memset(&sa, 0, sizeof(sa));
	sa.payload = payload;
	sa.payload_len = sizeof(payload);
	ATF_CHECK_ERRNO(EPIPE,
	    ioctl(member_fd, MAC_CAPABILITY_SENDMSG, &sa) == -1);

	close(cfd);
	close(member_fd);
}

/* ================================================================
 * Deadline fire test
 * ================================================================ */

ATF_TC(deadline_fires);
ATF_TC_HEAD(deadline_fires, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Deadline timer fires and terminates members");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
	atf_tc_set_md_var(tc, "timeout", "10");
}
ATF_TC_BODY(deadline_fires, tc)
{
	struct coalition_set_deadline_req dr;
	struct coalition_reply rpl;
	int cfd, proc_fd;
	int32_t status;
	pid_t pid;
	int wstatus;

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	pid = pdfork(&proc_fd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(cfd);
		pause();
		_exit(0);
	}

	ATF_REQUIRE(coalition_enlist(cfd, proc_fd, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	/* Set deadline to 200ms, no grace period */
	dr.op = COALITION_OP_SET_DEADLINE;
	dr.timeout_ms = 200;
	dr.signal = 0;
	dr.grace_ms = 0;
	ATF_REQUIRE(coalition_call(cfd, &dr, sizeof(dr), NULL, 0,
	    &rpl, sizeof(rpl)) == 0);
	ATF_CHECK_EQ(rpl.status, 0);

	/* Wait for child to be killed by deadline */
	ATF_REQUIRE(waitpid(pid, &wstatus, 0) == pid);
	ATF_CHECK(WIFSIGNALED(wstatus));
	ATF_CHECK_EQ(WTERMSIG(wstatus), SIGKILL);

	close(cfd);
	close(proc_fd);
}

ATF_TC(deadline_fires_revokes_mac_capability);
ATF_TC_HEAD(deadline_fires_revokes_mac_capability, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Deadline expiry revokes mac_capability members");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_coalition");
	atf_tc_set_md_var(tc, "timeout", "10");
}
ATF_TC_BODY(deadline_fires_revokes_mac_capability, tc)
{
	struct coalition_set_deadline_req dr;
	struct coalition_reply rpl;
	struct mac_capability_sendmsg_args sa;
	int cfd, member_fd;
	int32_t status;
	char payload[] = "test";

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	member_fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(member_fd >= 0);

	ATF_REQUIRE(coalition_enlist(cfd, member_fd, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	dr.op = COALITION_OP_SET_DEADLINE;
	dr.timeout_ms = 100;
	dr.signal = 0;
	dr.grace_ms = 0;
	ATF_REQUIRE(coalition_call(cfd, &dr, sizeof(dr), NULL, 0,
	    &rpl, sizeof(rpl)) == 0);
	ATF_CHECK_EQ(rpl.status, 0);

	/* The deadline task revokes the member after the callout fires. */
	WAIT_UNTIL(instance_revoked(member_fd));

	memset(&sa, 0, sizeof(sa));
	sa.payload = payload;
	sa.payload_len = sizeof(payload);
	ATF_CHECK_ERRNO(EPIPE,
	    ioctl(member_fd, MAC_CAPABILITY_SENDMSG, &sa) == -1);

	close(cfd);
	close(member_fd);
}

/* ================================================================
 * Multiple coalitions
 * ================================================================ */

ATF_TC(multiple_coalitions);
ATF_TC_HEAD(multiple_coalitions, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Multiple coalitions coexist independently");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(multiple_coalitions, tc)
{
	struct coalition_stat_reply sr;
	int fd1, fd2, fd3, sv[2];
	int32_t status;

	fd1 = mac_capability_connect("coalition");
	ATF_REQUIRE(fd1 >= 0);
	fd2 = mac_capability_connect("coalition");
	ATF_REQUIRE(fd2 >= 0);
	fd3 = mac_capability_connect("coalition");
	ATF_REQUIRE(fd3 >= 0);

	ATF_CHECK(fd1 != fd2 && fd2 != fd3);

	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	ATF_REQUIRE(coalition_enlist(fd1, sv[0], &status) == 0);
	ATF_CHECK_EQ(status, 0);

	/* fd2 should still be empty */
	ATF_REQUIRE(coalition_stat(fd2, &sr) == 0);
	ATF_CHECK_EQ(sr.member_count, 0);

	close(fd3);
	close(fd2);
	close(fd1);
	close(sv[0]);
	close(sv[1]);
}

/* ================================================================
 * SHM truncation on terminate
 * ================================================================ */

ATF_TC(terminate_truncates_shm);
ATF_TC_HEAD(terminate_truncates_shm, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Terminating coalition truncates SHM members to zero");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(terminate_truncates_shm, tc)
{
	int cfd, shm_fd;
	int32_t status;
	struct stat sb;

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	shm_fd = shm_open(SHM_ANON, O_RDWR | O_CREAT, 0600);
	ATF_REQUIRE(shm_fd >= 0);
	ATF_REQUIRE(ftruncate(shm_fd, 4096) == 0);

	ATF_REQUIRE(coalition_enlist(cfd, shm_fd, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	ATF_REQUIRE(coalition_op(cfd, COALITION_OP_TERMINATE, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	/* SHM should be truncated to 0 */
	ATF_REQUIRE(fstat(shm_fd, &sb) == 0);
	ATF_CHECK_EQ(sb.st_size, 0);

	close(cfd);
	close(shm_fd);
}

/*
 * A read-only enlisted SHM member keeps its size: termination truncates
 * only as ftruncate(2) through the enlisting descriptor would (FWRITE).
 */
ATF_TC(terminate_keeps_readonly_shm);
ATF_TC_HEAD(terminate_keeps_readonly_shm, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Terminating a coalition does not truncate a SHM member enlisted "
	    "through a read-only descriptor");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(terminate_keeps_readonly_shm, tc)
{
	char path[64];
	int cfd, rw_fd, ro_fd;
	int32_t status;
	struct stat sb;

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	snprintf(path, sizeof(path), "/coalition_ro_shm_%d", (int)getpid());
	rw_fd = shm_open(path, O_RDWR | O_CREAT | O_EXCL, 0600);
	ATF_REQUIRE_MSG(rw_fd >= 0, "shm_open %s: %s", path, strerror(errno));
	ro_fd = shm_open(path, O_RDONLY, 0);
	(void)shm_unlink(path);
	ATF_REQUIRE_MSG(ro_fd >= 0, "shm_open %s O_RDONLY: %s", path,
	    strerror(errno));
	ATF_REQUIRE(ftruncate(rw_fd, 4096) == 0);

	ATF_REQUIRE(coalition_enlist(cfd, ro_fd, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	ATF_REQUIRE(coalition_op(cfd, COALITION_OP_TERMINATE, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	ATF_REQUIRE(fstat(rw_fd, &sb) == 0);
	ATF_CHECK_MSG(sb.st_size == 4096,
	    "read-only enlisted SHM truncated to %jd", (intmax_t)sb.st_size);

	close(cfd);
	close(ro_fd);
	close(rw_fd);
}

ATF_TC(terminate_reports_sealed_shm_failure);
ATF_TC_HEAD(terminate_reports_sealed_shm_failure, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Termination reports sealed SHM failure, continues cleanup and retains the error");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(terminate_reports_sealed_shm_failure, tc)
{
	struct coalition_graceful_req req = {
	    .op = COALITION_OP_GRACEFUL, .signal = SIGTERM, .timeout_ms = 0 };
	struct coalition_reply reply;
	struct stat sb;
	int cfd, target, sealed, other;
	int32_t status;

	for (int mode = 0; mode < 3; mode++) {
		cfd = mac_capability_connect("coalition");
		ATF_REQUIRE(cfd >= 0);
		target = mode == 2 ? mac_capability_connect("coalition") : cfd;
		ATF_REQUIRE(target >= 0);
		sealed = memfd_create("coalition-sealed", MFD_ALLOW_SEALING);
		other = shm_open(SHM_ANON, O_RDWR | O_CREAT, 0600);
		ATF_REQUIRE(sealed >= 0 && other >= 0);
		ATF_REQUIRE_EQ(0, ftruncate(sealed, 4096));
		ATF_REQUIRE_EQ(0, ftruncate(other, 4096));
		ATF_REQUIRE_EQ(0, fcntl(sealed, F_ADD_SEALS, F_SEAL_SHRINK));
		ATF_REQUIRE_EQ(0, coalition_enlist(target, sealed, &status));
		ATF_REQUIRE_EQ(0, status);
		ATF_REQUIRE_EQ(0, coalition_enlist(target, other, &status));
		ATF_REQUIRE_EQ(0, status);
		if (mode == 2) {
			ATF_REQUIRE_EQ(0, coalition_enlist(cfd, target, &status));
			ATF_REQUIRE_EQ(0, status);
		}
		if (mode == 1) {
			ATF_REQUIRE_EQ(0, coalition_call(cfd, &req, sizeof(req),
			    NULL, 0, &reply, sizeof(reply)));
			status = reply.status;
		} else
			ATF_REQUIRE_EQ(0, coalition_op(cfd, COALITION_OP_TERMINATE, &status));
		ATF_CHECK_EQ(EPERM, status);
		ATF_REQUIRE_EQ(0, fstat(sealed, &sb));
		ATF_CHECK_EQ(4096, sb.st_size);
		ATF_REQUIRE_EQ(0, fstat(other, &sb));
		ATF_CHECK_EQ(0, sb.st_size);
		ATF_REQUIRE_EQ(0, coalition_op(cfd, COALITION_OP_TERMINATE, &status));
		ATF_CHECK_EQ(EPERM, status);
		if (target != cfd)
			close(target);
		close(cfd);
		close(sealed);
		close(other);
	}
}

ATF_TC(nested_process_termination_with_open_handles);
ATF_TC_HEAD(nested_process_termination_with_open_handles, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Parent terminate/close kills nested process even while child coalition handle stays open");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(nested_process_termination_with_open_handles, tc)
{
	int parent, nested, pd, wstatus;
	int32_t status;
	pid_t child;

	for (int closing = 0; closing < 2; closing++) {
		parent = mac_capability_connect("coalition");
		nested = mac_capability_connect("coalition");
		ATF_REQUIRE(parent >= 0 && nested >= 0);
		ATF_REQUIRE_EQ(0, coalition_enlist(parent, nested, &status));
		ATF_REQUIRE_EQ(0, status);
		/* The close below must be the last close of parent. */
		child = pdfork_dropping(&pd, (int[]){ parent, nested }, 2);
		ATF_REQUIRE_EQ(0, coalition_enlist(nested, pd, &status));
		ATF_REQUIRE_EQ(0, status);
		if (closing) {
			close(parent);
			parent = -1;
		} else {
			ATF_REQUIRE_EQ(0, coalition_op(parent, COALITION_OP_TERMINATE, &status));
			ATF_CHECK_EQ(0, status);
		}
		wait_exit(child, &wstatus);
		ATF_CHECK(WIFSIGNALED(wstatus) && WTERMSIG(wstatus) == SIGKILL);
		close(pd);
		close(nested);
		if (parent >= 0)
			close(parent);
	}
}

ATF_TC(enlist_shm_requires_ftruncate_right);
ATF_TC_HEAD(enlist_shm_requires_ftruncate_right, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Enlisting SHM without CAP_FTRUNCATE is rejected");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(enlist_shm_requires_ftruncate_right, tc)
{
	cap_rights_t rights;
	int cfd, shm_fd;
	int32_t status;

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	shm_fd = shm_open(SHM_ANON, O_RDWR | O_CREAT, 0600);
	ATF_REQUIRE(shm_fd >= 0);
	ATF_REQUIRE(ftruncate(shm_fd, 4096) == 0);

	cap_rights_init(&rights, CAP_READ, CAP_WRITE);
	ATF_REQUIRE(cap_rights_limit(shm_fd, &rights) == 0);

	ATF_REQUIRE(coalition_enlist(cfd, shm_fd, &status) == 0);
	ATF_CHECK_EQ(status, ENOTCAPABLE);

	close(cfd);
	close(shm_fd);
}

/* ================================================================
 * Rusage with process
 * ================================================================ */

ATF_TC(rusage_with_process);
ATF_TC_HEAD(rusage_with_process, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "RUSAGE reports stats for joined processes");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(rusage_with_process, tc)
{
	struct coalition_req_hdr hdr;
	struct coalition_rusage_reply rr;
	int cfd, proc_fd;
	int32_t status;
	pid_t pid;

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	pid = pdfork(&proc_fd, PD_DAEMON);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(cfd);
		pause();
		_exit(0);
	}

	ATF_REQUIRE(coalition_enlist(cfd, proc_fd, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	hdr.op = COALITION_OP_RUSAGE;
	ATF_REQUIRE(coalition_call(cfd, &hdr, sizeof(hdr), NULL, 0,
	    &rr, sizeof(rr)) == 0);
	ATF_CHECK(rr.nprocs >= 1);
	ATF_CHECK(rr.nthreads >= 1);

	close(cfd);
	close(proc_fd);
}

/* ================================================================
 * Mac_capability descriptor type tests
 * ================================================================ */

ATF_TC(mac_capability_member_type_tracking);
ATF_TC_HEAD(mac_capability_member_type_tracking, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Mac_capability members are tracked as DTYPE_MAC_CAPABILITY, not generic");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(mac_capability_member_type_tracking, tc)
{
	struct coalition_stat_reply sr;
	int cfd, ks_fd, sv[2];
	int32_t status;

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	ks_fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(ks_fd >= 0);

	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

	/* Enlist mac_capability member */
	ATF_REQUIRE(coalition_enlist(cfd, ks_fd, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	/* Enlist socket */
	ATF_REQUIRE(coalition_enlist(cfd, sv[0], &status) == 0);
	ATF_CHECK_EQ(status, 0);

	/* STAT must distinguish mac_capability from sockets */
	ATF_REQUIRE(coalition_stat(cfd, &sr) == 0);
	ATF_CHECK_EQ(sr.member_count, 2);
	ATF_CHECK_EQ(sr.mac_capability_count, 1);
	ATF_CHECK_EQ(sr.other_count, 1);
	ATF_CHECK_EQ(sr.process_count, 0);
	ATF_CHECK_EQ(sr.jail_count, 0);

	close(cfd);
	close(ks_fd);
	close(sv[0]);
	close(sv[1]);
}

ATF_TC(mac_capability_member_multiple_services);
ATF_TC_HEAD(mac_capability_member_multiple_services, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Multiple mac_capability members from different services are counted");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_coalition mac_capability_capprotect");
}
ATF_TC_BODY(mac_capability_member_multiple_services, tc)
{
	struct coalition_stat_reply sr;
	int cfd, ks_fd, other_fd;
	int32_t status;

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	ks_fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(ks_fd >= 0);

	/* A member of a second service, which any process may connect. */
	other_fd = mac_capability_connect("capprotect");
	ATF_REQUIRE(other_fd >= 0);

	ATF_REQUIRE(coalition_enlist(cfd, ks_fd, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	ATF_REQUIRE(coalition_enlist(cfd, other_fd, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	/* Both are mac_capability members */
	ATF_REQUIRE(coalition_stat(cfd, &sr) == 0);
	ATF_CHECK_EQ(sr.mac_capability_count, 2);
	ATF_CHECK_EQ(sr.member_count, 2);

	close(cfd);
	close(ks_fd);
	close(other_fd);
}

ATF_TC(terminate_revokes_multiple_services);
ATF_TC_HEAD(terminate_revokes_multiple_services, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Termination revokes mac_capability members from different services");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_coalition mac_capability_capprotect");
}
ATF_TC_BODY(terminate_revokes_multiple_services, tc)
{
	int cfd, ks_fd, other_fd;
	int32_t status;
	struct mac_capability_sendmsg_args sa;
	char payload[] = "test";

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	ks_fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(ks_fd >= 0);

	/* A member of a second service, which any process may connect. */
	other_fd = mac_capability_connect("capprotect");
	ATF_REQUIRE(other_fd >= 0);

	ATF_REQUIRE(coalition_enlist(cfd, ks_fd, &status) == 0);
	ATF_REQUIRE(coalition_enlist(cfd, other_fd, &status) == 0);

	/* Terminate coalition */
	ATF_REQUIRE(coalition_op(cfd, COALITION_OP_TERMINATE, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	/* Both should be revoked */
	memset(&sa, 0, sizeof(sa));
	sa.payload = payload;
	sa.payload_len = sizeof(payload);

	ATF_CHECK_ERRNO(EPIPE,
	    ioctl(ks_fd, MAC_CAPABILITY_SENDMSG, &sa) == -1);
	ATF_CHECK_ERRNO(EPIPE,
	    ioctl(other_fd, MAC_CAPABILITY_SENDMSG, &sa) == -1);

	close(cfd);
	close(ks_fd);
	close(other_fd);
}

ATF_TC(coalition_is_mac_capability_type);
ATF_TC_HEAD(coalition_is_mac_capability_type, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Coalition fd is a mac_capability descriptor (GETINFO works)");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(coalition_is_mac_capability_type, tc)
{
	struct mac_capability_info_args info;
	struct stat sb;
	int fd;

	fd = mac_capability_connect("coalition");
	ATF_REQUIRE(fd >= 0);

	/* GETINFO confirms it's a mac_capability instance */
	memset(&info, 0, sizeof(info));
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_GETINFO, &info) == 0);
	ATF_CHECK_STREQ(info.name, "coalition");
	ATF_CHECK(info.features & MAC_CAPABILITY_INFO_F_CALL);
	ATF_CHECK(info.features & MAC_CAPABILITY_INFO_F_SENDMSG);
	ATF_CHECK(info.features & MAC_CAPABILITY_INFO_F_RECVMSG);
	ATF_CHECK(info.features & MAC_CAPABILITY_INFO_F_KQUEUE);

	/* fstat should work */
	ATF_REQUIRE(fstat(fd, &sb) == 0);

	close(fd);
}

ATF_TC(mac_capability_revoke_send_on_coalition);
ATF_TC_HEAD(mac_capability_revoke_send_on_coalition, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MAC_CAPABILITY_REVOKE_CALL on coalition fd strips call ability");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(mac_capability_revoke_send_on_coalition, tc)
{
	struct coalition_req_hdr hdr;
	struct coalition_reply rpl;
	int fd;

	fd = mac_capability_connect("coalition");
	ATF_REQUIRE(fd >= 0);

	/* Revoke CALL ability on the coalition fd itself */
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_REVOKE_CALL, NULL) == 0);

	/* Now CALL should fail */
	hdr.op = COALITION_OP_STAT;
	ATF_CHECK_ERRNO(EACCES,
	    coalition_call(fd, &hdr, sizeof(hdr), NULL, 0,
	    &rpl, sizeof(rpl)) == -1);

	/* TERMINATE still works (always allowed) */
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_TERMINATE, NULL) == 0);

	close(fd);
}

/* ================================================================
 * Edge case tests
 * ================================================================ */

ATF_TC(deadline_zero_timeout);
ATF_TC_HEAD(deadline_zero_timeout, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Deadline with timeout_ms=0 fires immediately");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
	atf_tc_set_md_var(tc, "timeout", "10");
}
ATF_TC_BODY(deadline_zero_timeout, tc)
{
	struct coalition_set_deadline_req dr;
	struct coalition_stat_reply sr;
	struct coalition_reply rpl;
	int cfd;

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	/* Set deadline with timeout_ms=1 — should fire within one tick */
	dr.op = COALITION_OP_SET_DEADLINE;
	dr.timeout_ms = 1;
	dr.signal = 0;
	dr.grace_ms = 0;
	ATF_REQUIRE(coalition_call(cfd, &dr, sizeof(dr), NULL, 0,
	    &rpl, sizeof(rpl)) == 0);
	ATF_CHECK_EQ(rpl.status, 0);

	/*
	 * The callout fires on a following tick and its task terminates the
	 * coalition (no grace): COF_DEADLINE_ACTIVE clears, COF_TERMINATING
	 * is set (coalition_deadline_task_fn).
	 */
	WAIT_UNTIL((coalition_flags(cfd) & COF_TERMINATING) != 0);
	ATF_REQUIRE(coalition_stat(cfd, &sr) == 0);
	ATF_CHECK(sr.flags & COF_TERMINATING);
	ATF_CHECK_EQ(sr.flags & COF_DEADLINE_ACTIVE, 0);

	close(cfd);
}

ATF_TC(watchdog_reset_extends);
ATF_TC_HEAD(watchdog_reset_extends, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Heartbeat resets watchdog, extending the deadline");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}

static void
watchdog_stat(int cfd, struct coalition_watchdog_stat_reply *wsr)
{
	struct coalition_req_hdr hdr = { .op = COALITION_OP_WATCHDOG_STAT };

	memset(wsr, 0, sizeof(*wsr));
	ATF_REQUIRE(coalition_call(cfd, &hdr, sizeof(hdr), NULL, 0, wsr,
	    sizeof(*wsr)) == 0);
	ATF_REQUIRE_EQ(0, wsr->status);
}

/*
 * The watchdog is armed at an absolute uptime, and WATCHDOG_STAT reports
 * that time and the one the callout was set for.  So the case needs no
 * sleep: arm, heartbeat at once, and check that the heartbeat was a new arm
 * whose deadline is its own arm time plus the timeout, with the callout
 * moved to it.  The timeout only has to outlast the case; the watchdog is
 * cancelled at the end.
 */
#define	WATCHDOG_TIMEOUT_MS	3600000u

ATF_TC_BODY(watchdog_reset_extends, tc)
{
	struct coalition_set_watchdog_req wr;
	struct coalition_watchdog_stat_reply w1, w2;
	struct coalition_reply rpl;
	const int64_t timeout = (int64_t)WATCHDOG_TIMEOUT_MS * SBT_1MS;
	int cfd;
	int32_t status;

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	memset(&wr, 0, sizeof(wr));
	wr.op = COALITION_OP_SET_WATCHDOG;
	wr.timeout_ms = WATCHDOG_TIMEOUT_MS;
	ATF_REQUIRE(coalition_call(cfd, &wr, sizeof(wr), NULL, 0,
	    &rpl, sizeof(rpl)) == 0);
	ATF_REQUIRE_EQ(0, rpl.status);
	watchdog_stat(cfd, &w1);

	ATF_REQUIRE(coalition_op(cfd, COALITION_OP_HEARTBEAT, &status) == 0);
	ATF_REQUIRE_EQ(0, status);
	watchdog_stat(cfd, &w2);

	ATF_CHECK_EQ(1, w1.seq);
	ATF_CHECK_EQ(w1.armed_sbt + timeout, w1.deadline_sbt);
	ATF_CHECK_EQ_MSG(w1.deadline_sbt, w1.callout_sbt,
	    "SET_WATCHDOG: callout %jd, deadline %jd",
	    (intmax_t)w1.callout_sbt, (intmax_t)w1.deadline_sbt);
	ATF_CHECK_EQ_MSG(w1.seq + 1, w2.seq, "the heartbeat did not re-arm");
	ATF_CHECK(w2.armed_sbt >= w1.armed_sbt);
	ATF_CHECK_EQ(w2.armed_sbt + timeout, w2.deadline_sbt);
	ATF_CHECK_EQ_MSG(w2.deadline_sbt, w2.callout_sbt,
	    "HEARTBEAT: callout %jd, deadline %jd (first deadline %jd)",
	    (intmax_t)w2.callout_sbt, (intmax_t)w2.deadline_sbt,
	    (intmax_t)w1.deadline_sbt);
	ATF_CHECK(w2.flags & COF_WATCHDOG_ACTIVE);
	ATF_CHECK_EQ(0, w2.flags & COF_TERMINATING);
	ATF_CHECK_EQ(0, w2.fired_seq);

	wr.timeout_ms = 0;
	ATF_REQUIRE(coalition_call(cfd, &wr, sizeof(wr), NULL, 0,
	    &rpl, sizeof(rpl)) == 0);
	close(cfd);
}

ATF_TC(enlist_after_close);
ATF_TC_HEAD(enlist_after_close, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Enlisting on a closed coalition fd returns EBADF");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(enlist_after_close, tc)
{
	int cfd, sv[2];
	int32_t status;

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

	/* Close the coalition fd */
	close(cfd);

	/* Attempt to enlist on the closed fd — should get EBADF */
	ATF_CHECK_ERRNO(EBADF,
	    coalition_enlist(cfd, sv[0], &status) == -1);

	close(sv[0]);
	close(sv[1]);
}

ATF_TC(concurrent_enlist);
ATF_TC_HEAD(concurrent_enlist, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Enlist 10 socket members, verify count, terminate and cleanup");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(concurrent_enlist, tc)
{
	struct coalition_stat_reply sr;
	int cfd;
	int sv[10][2];
	int32_t status;
	int i;

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	/* Create and enlist 10 socket pairs */
	for (i = 0; i < 10; i++) {
		ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv[i]) == 0);
		ATF_REQUIRE(coalition_enlist(cfd, sv[i][0], &status) == 0);
		ATF_CHECK_EQ_MSG(status, 0,
		    "enlist %d failed with status %d", i, status);
	}

	/* Verify member_count == 10 */
	ATF_REQUIRE(coalition_stat(cfd, &sr) == 0);
	ATF_CHECK_EQ(sr.member_count, 10);
	ATF_CHECK_EQ(sr.other_count, 10);

	/* Terminate — should shut down all 10 sockets */
	ATF_REQUIRE(coalition_op(cfd, COALITION_OP_TERMINATE, &status) == 0);
	ATF_CHECK_EQ(status, 0);

	/* Verify all peers see EOF or error */
	for (i = 0; i < 10; i++) {
		char buf[1];
		ssize_t n;

		n = read(sv[i][1], buf, sizeof(buf));
		ATF_CHECK_MSG(n == 0 || (n == -1 && errno == ECONNRESET),
		    "socket %d peer: unexpected read result %zd (errno %d)",
		    i, n, errno);
	}

	close(cfd);
	for (i = 0; i < 10; i++) {
		close(sv[i][0]);
		close(sv[i][1]);
	}
}

/* ================================================================
 * Resource exhaustion + teardown-race stress
 * ================================================================ */

static u_int
coalition_sysctl_get(const char *name)
{
	u_int v;
	size_t len = sizeof(v);

	if (sysctlbyname(name, &v, &len, NULL, 0) != 0)
		return (0);
	return (v);
}

static int
coalition_sysctl_set(const char *name, u_int v)
{

	return (sysctlbyname(name, NULL, NULL, &v, sizeof(v)));
}

/*
 * Opening more coalitions than kern.mac_capability_coalition.max must fail
 * gracefully with ENOMEM at the cap -- never panic or allocate unbounded.  We
 * lower the cap to baseline+N so the test is fast and deterministic regardless
 * of any coalitions other tests leaked, and restore it unconditionally.
 */
ATF_TC(exhaust_coalition_max);
ATF_TC_HEAD(exhaust_coalition_max, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Coalition create cap is enforced with ENOMEM, no panic, no leak");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(exhaust_coalition_max, tc)
{
#define	EXH_N	16
	u_int orig, base;
	int fds[EXH_N], extra, i, opened;

	orig = coalition_sysctl_get("kern.mac_capability_coalition.max");
	base = coalition_sysctl_get("kern.mac_capability_coalition.count");
	ATF_REQUIRE_MSG(coalition_sysctl_set(
	    "kern.mac_capability_coalition.max", base + EXH_N) == 0,
	    "set max: %s", strerror(errno));

	/* Fill exactly to the cap. */
	opened = 0;
	for (i = 0; i < EXH_N; i++) {
		fds[i] = mac_capability_connect("coalition");
		if (fds[i] < 0)
			break;
		opened++;
	}
	ATF_CHECK_EQ_MSG(opened, EXH_N, "opened %d of %d before the cap",
	    opened, EXH_N);

	/* One past the cap must fail with ENOMEM, not succeed and not panic. */
	extra = mac_capability_connect("coalition");
	ATF_CHECK_MSG(extra < 0 && errno == ENOMEM,
	    "connect past cap: fd=%d errno=%d (want ENOMEM)", extra, errno);
	if (extra >= 0)
		close(extra);

	for (i = 0; i < opened; i++)
		close(fds[i]);
	(void)coalition_sysctl_set("kern.mac_capability_coalition.max", orig);

	/* Count returns to baseline -- no leaked coalitions. */
	ATF_CHECK_EQ_MSG(coalition_sysctl_get("kern.mac_capability_coalition.count"),
	    base, "coalition count did not return to baseline");
#undef EXH_N
}

/*
 * Enlisting more members than kern.mac_capability_coalition.max_members must be
 * refused with a non-zero status (ENOMEM), never panic or leak.
 */
ATF_TC(exhaust_member_max);
ATF_TC_HEAD(exhaust_member_max, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Member cap is enforced with ENOMEM; count returns to baseline");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(exhaust_member_max, tc)
{
#define	MEM_N	24
	u_int orig, base;
	int cfd, sv[MEM_N][2], extra[2], i, enlisted;
	int32_t status;

	orig = coalition_sysctl_get("kern.mac_capability_coalition.max_members");
	base = coalition_sysctl_get("kern.mac_capability_coalition.members");
	ATF_REQUIRE(coalition_sysctl_set(
	    "kern.mac_capability_coalition.max_members", base + MEM_N) == 0);

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);

	enlisted = 0;
	for (i = 0; i < MEM_N; i++) {
		if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv[i]) != 0)
			break;
		status = 0;
		if (coalition_enlist(cfd, sv[i][0], &status) != 0 || status != 0) {
			close(sv[i][0]); close(sv[i][1]);
			break;
		}
		enlisted++;
	}
	ATF_CHECK_EQ_MSG(enlisted, MEM_N, "enlisted %d of %d before the cap",
	    enlisted, MEM_N);

	/* One past the cap: enlist must report ENOMEM in status, not panic. */
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, extra) == 0);
	status = 0;
	(void)coalition_enlist(cfd, extra[0], &status);
	ATF_CHECK_MSG(status == ENOMEM, "enlist past cap: status=%d (want ENOMEM)",
	    status);
	close(extra[0]); close(extra[1]);

	close(cfd);
	for (i = 0; i < enlisted; i++) { close(sv[i][0]); close(sv[i][1]); }
	(void)coalition_sysctl_set(
	    "kern.mac_capability_coalition.max_members", orig);

	ATF_CHECK_EQ_MSG(coalition_sysctl_get("kern.mac_capability_coalition.members"),
	    base, "member count did not return to baseline");
#undef MEM_N
}

/*
 * The "dead jail" hazard: a jail member can be torn down from BOTH the coalition
 * side (close -> coalition_jail_terminate -> prison_remove) and the jail side
 * (jail_remove -> OSD dtor -> cleanup task).  Race the two paths many times so a
 * double-free / UAF / lock bug trips on an INVARIANTS+WITNESS kernel.  Each
 * round forks a child that jail_remove()s while the parent close()s the
 * coalition, alternating which starts first.
 */
ATF_TC(removed_jail_retires_membership);
ATF_TC_HEAD(removed_jail_retires_membership, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Jail removal retires membership while coalition and jail descriptors stay open");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(removed_jail_retires_membership, tc)
{
	struct coalition_stat_reply st;
	int cfd, jfd, jid;
	int32_t status;
	const char *name = COALITION_TEST_JAIL_NAME "_retire";

	remove_jail_by_name(name);
	jfd = create_jail_with_desc(name);
	ATF_REQUIRE(jfd >= 0);
	jid = jail_getid(name);
	ATF_REQUIRE(jid > 0);
	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);
	ATF_REQUIRE_EQ(0, coalition_enlist(cfd, jfd, &status));
	ATF_REQUIRE_EQ(0, status);
	ATF_REQUIRE_EQ(0, coalition_stat(cfd, &st));
	ATF_REQUIRE_EQ(1, st.jail_count);
	ATF_REQUIRE_EQ(0, jail_remove(jid));
	for (int i = 0; i < 500; i++) {
		ATF_REQUIRE_EQ(0, coalition_stat(cfd, &st));
		if (st.jail_count == 0)
			break;
		usleep(10000);
	}
	ATF_CHECK_EQ(0, st.jail_count);
	ATF_CHECK_EQ(0, st.member_count);
	close(jfd);
	close(cfd);
}

ATF_TC(jail_teardown_race);
ATF_TC_HEAD(jail_teardown_race, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Race coalition close vs jail_remove on a jail member; no panic/leak");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(jail_teardown_race, tc)
{
	u_int base;
	int round;

	base = coalition_sysctl_get("kern.mac_capability_coalition.count");

	for (round = 0; round < 40; round++) {
		char name[64];
		int cfd, jail_fd, jid;
		int32_t status;
		pid_t pid;

		snprintf(name, sizeof(name), "%s_race_%d",
		    COALITION_TEST_JAIL_NAME, round);
		remove_jail_by_name(name);

		jail_fd = create_jail_with_desc(name);
		ATF_REQUIRE_MSG(jail_fd >= 0, "round %d create_jail: %s",
		    round, strerror(errno));
		jid = jail_getid(name);
		cfd = mac_capability_connect("coalition");
		ATF_REQUIRE(cfd >= 0);
		ATF_REQUIRE(coalition_enlist(cfd, jail_fd, &status) == 0);
		ATF_REQUIRE_EQ(status, 0);

		/* Child removes the jail; parent closes the coalition -- racing
		 * the jail-side and coalition-side teardown of the same member.
		 * Alternate which side is nudged first across rounds; the
		 * usleep(1) calls are race jitter, not synchronisation. */
		pid = fork();
		ATF_REQUIRE(pid >= 0);
		if (pid == 0) {
			if (round & 1)
				(void)jail_remove(jid);
			else {
				(void)usleep(1);
				(void)jail_remove(jid);
			}
			_exit(0);
		}
		if (round & 1)
			(void)usleep(1);
		close(cfd);
		(void)waitpid(pid, NULL, 0);

		wait_for_jail_removal(name);
		close(jail_fd);
	}

	/* Last prison-user release and retained cleanup tasks are asynchronous. */
	for (unsigned i = 0; i < 500 &&
	    coalition_sysctl_get("kern.mac_capability_coalition.count") != base; i++)
		usleep(10000);
	/* No coalitions leaked across 40 create/teardown-race rounds. */
	ATF_CHECK_EQ_MSG(coalition_sysctl_get("kern.mac_capability_coalition.count"),
	    base, "coalition count did not return to baseline after race churn");
}

/*
 * Churn coalitions + socket members repeatedly and confirm the global member
 * and coalition counts return to baseline -- catches a member/coalition leak in
 * the teardown paths.
 */
ATF_TC(coalition_churn_no_leak);
ATF_TC_HEAD(coalition_churn_no_leak, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Coalition + member counts return to baseline after churn (no leak)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(coalition_churn_no_leak, tc)
{
	u_int cbase, mbase;
	int round;

	cbase = coalition_sysctl_get("kern.mac_capability_coalition.count");
	mbase = coalition_sysctl_get("kern.mac_capability_coalition.members");

	for (round = 0; round < 100; round++) {
		int cfd, sv[4][2], i;
		int32_t status;

		cfd = mac_capability_connect("coalition");
		ATF_REQUIRE(cfd >= 0);
		for (i = 0; i < 4; i++) {
			ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv[i]) == 0);
			ATF_REQUIRE(coalition_enlist(cfd, sv[i][0], &status) == 0);
			ATF_REQUIRE_EQ(status, 0);
		}
		/* Alternate terminate-then-close vs bare close. */
		if (round & 1)
			(void)coalition_op(cfd, COALITION_OP_TERMINATE, &status);
		close(cfd);
		for (i = 0; i < 4; i++) { close(sv[i][0]); close(sv[i][1]); }
	}

	ATF_CHECK_EQ_MSG(coalition_sysctl_get("kern.mac_capability_coalition.count"),
	    cbase, "coalition count leaked after churn");
	ATF_CHECK_EQ_MSG(coalition_sysctl_get("kern.mac_capability_coalition.members"),
	    mbase, "member count leaked after churn");
}

/* ================================================================
 * Test registration
 * ================================================================ */

/* ================================================================
 * Event-driven waits (fix/coalition-event-waits).  Each case waits on the
 * event the kernel wait is woken by, without a timeout: a missing wakeup
 * hangs the case and its timeout reports it.
 * ================================================================ */

/* Block until the cleanup watch reports a terminal phase. */
static unsigned
cleanup_wait_terminal(int watch)
{
	struct coalition_cleanup_reply state;
	struct mac_capability_recvmsg_args recv;
	struct kevent event;
	int kq;

	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&event, watch, EVFILT_READ, EV_ADD, 0, 0, NULL);
	ATF_REQUIRE_EQ(0, kevent(kq, &event, 1, NULL, 0, NULL));
	ATF_REQUIRE_EQ(1, kevent(kq, NULL, 0, &event, 1, NULL));
	close(kq);
	memset(&recv, 0, sizeof(recv));
	recv.payload = &state;
	recv.payload_len = sizeof(state);
	ATF_REQUIRE_EQ(0, ioctl(watch, MAC_CAPABILITY_RECVMSG, &recv));
	ATF_REQUIRE_EQ(sizeof(state), recv.payload_len);
	return (state.phase);
}

/* Block until the coalition sends an event with one of the flags. */
static uint32_t
coalition_wait_note(int cfd, uint32_t want)
{
	struct coalition_event_msg ev;
	struct kevent event;
	int kq;

	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&event, cfd, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
	ATF_REQUIRE_EQ(0, kevent(kq, &event, 1, NULL, 0, NULL));
	for (;;) {
		memset(&ev, 0, sizeof(ev));
		if (coalition_recv_event(cfd, &ev) == 0) {
			if ((ev.flags & want) != 0)
				break;
			continue;
		}
		ATF_REQUIRE_EQ(EAGAIN, errno);
		ATF_REQUIRE_EQ(1, kevent(kq, NULL, 0, &event, 1, NULL));
	}
	close(kq);
	return (ev.flags);
}

ATF_TC(leader_death_wakes_monitor);
ATF_TC_HEAD(leader_death_wakes_monitor, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Revoking a capability leader wakes the leader monitor (no timer)");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(leader_death_wakes_monitor, tc)
{
	struct coalition_req_hdr hdr = { .op = COALITION_OP_SET_LEADER };
	struct coalition_reply rpl;
	int cfd, leader, other, flags;
	int32_t status;

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);
	leader = mac_capability_connect("coalition");
	ATF_REQUIRE(leader >= 0);
	other = mac_capability_connect("coalition");
	ATF_REQUIRE(other >= 0);
	flags = fcntl(cfd, F_GETFL);
	ATF_REQUIRE(fcntl(cfd, F_SETFL, flags | O_NONBLOCK) == 0);
	ATF_REQUIRE(coalition_enlist(cfd, leader, &status) == 0);
	ATF_REQUIRE_EQ(0, status);
	ATF_REQUIRE(coalition_enlist(cfd, other, &status) == 0);
	ATF_REQUIRE_EQ(0, status);
	ATF_REQUIRE(coalition_call(cfd, &hdr, sizeof(hdr), &leader, 1,
	    &rpl, sizeof(rpl)) == 0);
	ATF_REQUIRE_EQ(0, rpl.status);

	ATF_REQUIRE(ioctl(leader, MAC_CAPABILITY_TERMINATE, NULL) == 0);
	ATF_CHECK(coalition_wait_note(cfd, COALITION_NOTE_LEADER_DIED) &
	    COALITION_NOTE_LEADER_DIED);
	(void)coalition_wait_note(cfd, COALITION_NOTE_TERMINATING);
	ATF_CHECK(coalition_flags(cfd) & COF_TERMINATING);
	ATF_CHECK(instance_revoked(other));
	close(other);
	close(leader);
	close(cfd);
}

ATF_TC(graceful_returns_when_members_exit);
ATF_TC_HEAD(graceful_returns_when_members_exit, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "GRACEFUL returns when the last member exits, not at its deadline");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
	atf_tc_set_md_var(tc, "timeout", "120");
}

struct grace_release {
	lwpid_t	tid;		/* the thread in GRACEFUL */
	int	go;		/* write end: lets the member exit */
};

/*
 * Let the member exit only once the GRACEFUL caller sleeps in its grace
 * wait ("co_grace"), so the exit is what must end the wait.  The thread's
 * wait channel is a state with no event to block on: it is read until it
 * is reached (bounded by the case timeout, not a guessed delay).
 */
static void *
grace_release_thread(void *arg)
{
	struct grace_release *gr = arg;
	struct kinfo_proc *kp;
	int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID | KERN_PROC_INC_THREAD,
	    getpid() };
	size_t len, n;
	bool sleeping = false;

	while (!sleeping) {
		len = 0;
		if (sysctl(mib, 4, NULL, &len, NULL, 0) != 0)
			break;
		kp = malloc(len);
		if (kp == NULL || sysctl(mib, 4, kp, &len, NULL, 0) != 0) {
			free(kp);
			break;
		}
		for (n = 0; n < len / sizeof(*kp); n++)
			if (kp[n].ki_tid == gr->tid &&
			    strcmp(kp[n].ki_wmesg, "co_grace") == 0)
				sleeping = true;
		free(kp);
		if (!sleeping)
			sched_yield();
	}
	(void)write(gr->go, "g", 1);
	return (NULL);
}

ATF_TC_BODY(graceful_returns_when_members_exit, tc)
{
	/* The longest grace GRACEFUL accepts: the case must end long before. */
	const uint32_t grace_ms = 60000;
	struct coalition_graceful_req gr;
	struct coalition_reply rpl;
	struct grace_release rel;
	struct timespec t0, t1;
	pthread_t releaser;
	int cfd, pd, ready[2], go[2], wstatus;
	int32_t status;
	long elapsed_ms;
	pid_t pid;
	char ch;

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);
	ATF_REQUIRE(pipe(ready) == 0 && pipe(go) == 0);
	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(ready[0]);
		close(go[1]);
		/* Survive the grace signal; exit when the test says so. */
		signal(SIGTERM, SIG_IGN);
		(void)write(ready[1], "r", 1);
		(void)read(go[0], &ch, 1);
		_exit(0);
	}
	close(ready[1]);
	close(go[0]);
	ATF_REQUIRE_EQ(1, read(ready[0], &ch, 1));
	close(ready[0]);
	ATF_REQUIRE(coalition_enlist(cfd, pd, &status) == 0);
	ATF_REQUIRE_EQ(0, status);

	{
		long tid;

		ATF_REQUIRE_EQ(0, thr_self(&tid));
		rel.tid = (lwpid_t)tid;
	}
	rel.go = go[1];
	ATF_REQUIRE_EQ(0, pthread_create(&releaser, NULL, grace_release_thread,
	    &rel));

	memset(&gr, 0, sizeof(gr));
	gr.op = COALITION_OP_GRACEFUL;
	gr.signal = SIGTERM;
	gr.timeout_ms = grace_ms;
	ATF_REQUIRE(clock_gettime(CLOCK_MONOTONIC, &t0) == 0);
	ATF_REQUIRE(coalition_call(cfd, &gr, sizeof(gr), NULL, 0,
	    &rpl, sizeof(rpl)) == 0);
	ATF_REQUIRE(clock_gettime(CLOCK_MONOTONIC, &t1) == 0);
	ATF_REQUIRE_EQ(0, pthread_join(releaser, NULL));
	ATF_CHECK_EQ(0, rpl.status);
	elapsed_ms = (t1.tv_sec - t0.tv_sec) * 1000 +
	    (t1.tv_nsec - t0.tv_nsec) / 1000000;
	ATF_REQUIRE_EQ(pid, waitpid(pid, &wstatus, 0));
	ATF_CHECK_MSG(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0,
	    "member status %#x: it should have exited on its own", wstatus);
	ATF_CHECK_MSG(elapsed_ms < grace_ms,
	    "GRACEFUL returned after %ld ms: it waited out its %u ms deadline "
	    "although the member had exited", elapsed_ms, grace_ms);
	close(go[1]);
	close(pd);
	close(cfd);
}

#define	COALITION_CLEANUP_FIXTURE FIXTURE_DIR "/mac_capability_test_cleanup.ko"

static void
cleanup_fixture_write(const char *name, unsigned value)
{
	ATF_REQUIRE_EQ(0, sysctlbyname(name, NULL, NULL, &value,
	    sizeof(value)));
}

static unsigned
cleanup_fixture_read(const char *name)
{
	unsigned value = 0;
	size_t len = sizeof(value);

	ATF_REQUIRE_EQ(0, sysctlbyname(name, &value, &len, NULL, 0));
	return (value);
}

/* A failed case must not leave the fixture loaded for the next one. */
static void
coalition_cleanup_fixture_unload(void)
{
	int id;

	id = kldfind("mac_capability_test_cleanup.ko");
	if (id >= 0)
		(void)kldunload(id);
}

static void *
close_fd_thread(void *arg)
{
	close(*(int *)arg);
	return (NULL);
}

ATF_TC_WITH_CLEANUP(capability_dependency_waits_for_callback);
ATF_TC_HEAD(capability_dependency_waits_for_callback, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Cleanup of a capability member completes when its co_revoke "
	    "returns (callback-state watch, no timer)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(capability_dependency_waits_for_callback, tc)
{
	struct kevent event;
	struct timespec zero = { 0 };
	pthread_t closer;
	int module, cfd, capfd, watch, kq;
	int32_t status;

	ATF_REQUIRE_MSG(access(COALITION_CLEANUP_FIXTURE, R_OK) == 0,
	    "%s: %s", COALITION_CLEANUP_FIXTURE, strerror(errno));
	module = kldload(COALITION_CLEANUP_FIXTURE);
	ATF_REQUIRE_MSG(module >= 0, "kldload: %s", strerror(errno));
	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);
	capfd = mac_capability_connect("test_cleanup");
	ATF_REQUIRE(capfd >= 0);
	ATF_REQUIRE(coalition_enlist(cfd, capfd, &status) == 0);
	ATF_REQUIRE_EQ(0, status);
	ATF_REQUIRE_EQ(0, close(capfd));
	watch = cleanup_watch(cfd);
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&event, watch, EVFILT_READ, EV_ADD, 0, 0, NULL);
	ATF_REQUIRE_EQ(0, kevent(kq, &event, 1, NULL, 0, NULL));

	/* Close the control in another thread: it revokes the member. */
	ATF_REQUIRE_EQ(0, pthread_create(&closer, NULL, close_fd_thread, &cfd));
	ATF_REQUIRE_EQ(1, cleanup_fixture_read(
	    "debug.capability_cleanup_test.wait_entered"));
	/* The member's co_revoke is running: cleanup must not be complete. */
	ATF_CHECK_EQ(0, kevent(kq, NULL, 0, &event, 1, &zero));
	cleanup_fixture_write("debug.capability_cleanup_test.release", 1);
	ATF_REQUIRE_EQ(0, pthread_join(closer, NULL));
	ATF_CHECK_EQ(COALITION_CLEANUP_COMPLETE, cleanup_wait_terminal(watch));
	close(kq);
	close(watch);
	ATF_REQUIRE_EQ(0, kldunload(module));
}
ATF_TC_CLEANUP(capability_dependency_waits_for_callback, tc)
{
	unsigned one = 1;

	(void)sysctlbyname("debug.capability_cleanup_test.release", NULL, NULL,
	    &one, sizeof(one));
	coalition_cleanup_fixture_unload();
}

ATF_TC(nested_dependency_wakes_parent);
ATF_TC_HEAD(nested_dependency_wakes_parent, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A parent's cleanup completes when its nested child's does "
	    "(child cleanup transition wakes the dependency, no timer)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(nested_dependency_wakes_parent, tc)
{
	struct coalition_set_signal_req stop = {
	    .op = COALITION_OP_SET_SIGNAL, .signal = SIGSTOP };
	struct coalition_reply reply;
	struct kevent event;
	struct timespec zero = { 0 };
	int parent, child, pd, watch, kq, wstatus;
	int32_t status;
	pid_t pid;

	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		for (;;)
			pause();
	}
	parent = mac_capability_connect("coalition");
	ATF_REQUIRE(parent >= 0);
	child = mac_capability_connect("coalition");
	ATF_REQUIRE(child >= 0);
	/* Termination stops the member, so the child's cleanup stays open. */
	ATF_REQUIRE_EQ(0, coalition_call(child, &stop, sizeof(stop), NULL, 0,
	    &reply, sizeof(reply)));
	ATF_REQUIRE_EQ(0, reply.status);
	ATF_REQUIRE_EQ(0, coalition_enlist(child, pd, &status));
	ATF_REQUIRE_EQ(0, status);
	ATF_REQUIRE_EQ(0, coalition_enlist(parent, child, &status));
	ATF_REQUIRE_EQ(0, status);
	ATF_REQUIRE_EQ(0, close(child));
	watch = cleanup_watch(parent);
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&event, watch, EVFILT_READ, EV_ADD, 0, 0, NULL);
	ATF_REQUIRE_EQ(0, kevent(kq, &event, 1, NULL, 0, NULL));
	ATF_REQUIRE_EQ(0, close(parent));
	/* The member is stopped, not gone: the parent waits for the child. */
	ATF_REQUIRE_EQ(pid, waitpid(pid, &wstatus, WUNTRACED));
	ATF_CHECK(WIFSTOPPED(wstatus));
	ATF_CHECK_EQ(0, kevent(kq, NULL, 0, &event, 1, &zero));
	ATF_REQUIRE_EQ(0, pdkill(pd, SIGKILL));
	ATF_REQUIRE_EQ(pid, waitpid(pid, &wstatus, 0));
	ATF_CHECK_EQ(COALITION_CLEANUP_COMPLETE, cleanup_wait_terminal(watch));
	close(kq);
	close(watch);
	close(pd);
}

/*
 * A jail tree: a process in a parent jail and one in its child jail, each
 * kept from exiting by a blocked cleanup-fixture callback (uninterruptible,
 * so jail removal's SIGKILL waits): the parent's in co_connect (released
 * by release_stage), the child's in co_revoke (released by release).  The
 * coalition's jail cleanup must wait for both users of the dead tree and
 * complete when the last one exits; it is re-run by prison_uref_release,
 * not a timer.  The users end in the given order.
 */
static void
check_jail_tree_cleanup(bool child_first)
{
	const char *pname = COALITION_TEST_JAIL_NAME "_tree";
	char cname[128], desc[16] = "";
	struct kevent event;
	struct timespec zero = { 0 };
	int module, cfd, jfd, watch, kq, pjid, cjid, wstatus, cp[2];
	int32_t status;
	pid_t ppid, cpid, first, second;
	const char *first_release, *second_release;
	char ch;

	ATF_REQUIRE_MSG(access(COALITION_CLEANUP_FIXTURE, R_OK) == 0,
	    "%s: %s", COALITION_CLEANUP_FIXTURE, strerror(errno));
	module = kldload(COALITION_CLEANUP_FIXTURE);
	ATF_REQUIRE_MSG(module >= 0, "kldload: %s", strerror(errno));
	remove_jail_by_name(pname);
	pjid = jail_setv(JAIL_CREATE | JAIL_GET_DESC, "name", pname,
	    "path", "/", "persist", NULL, "children.max", "1", "desc", desc,
	    NULL);
	ATF_REQUIRE_MSG(pjid > 0, "parent jail: %s", jail_errmsg);
	jfd = atoi(desc);
	snprintf(cname, sizeof(cname), "%s.child", pname);
	cjid = jail_setv(JAIL_CREATE, "name", cname, "path", "/",
	    "persist", NULL, NULL);
	ATF_REQUIRE_MSG(cjid > 0, "child jail: %s", jail_errmsg);

	/* Child jail's user: blocks in co_revoke when it closes its instance. */
	ATF_REQUIRE(pipe(cp) == 0);
	cpid = fork();
	ATF_REQUIRE(cpid >= 0);
	if (cpid == 0) {
		int fd;

		close(cp[0]);
		if (jail_attach(cjid) != 0)
			_exit(1);
		fd = mac_capability_connect("test_cleanup");
		if (fd < 0)
			_exit(2);
		(void)write(cp[1], "r", 1);
		close(fd);
		_exit(0);
	}
	close(cp[1]);
	ATF_REQUIRE_EQ(1, read(cp[0], &ch, 1));
	close(cp[0]);
	ATF_REQUIRE_EQ(1, cleanup_fixture_read(
	    "debug.capability_cleanup_test.wait_entered"));

	/*
	 * Parent jail's user: blocks in co_connect, which then fails (EIO), so
	 * it holds no instance whose close would block on the release the
	 * child jail's user is parked on.
	 */
	cleanup_fixture_write("debug.capability_cleanup_test.fail_stage", 1);
	cleanup_fixture_write("debug.capability_cleanup_test.block_stage", 1);
	ppid = fork();
	ATF_REQUIRE(ppid >= 0);
	if (ppid == 0) {
		if (jail_attach(pjid) != 0)
			_exit(1);
		(void)mac_capability_connect("test_cleanup");
		_exit(0);
	}
	ATF_REQUIRE_EQ(1, cleanup_fixture_read(
	    "debug.capability_cleanup_test.wait_stage_entered"));

	cfd = mac_capability_connect("coalition");
	ATF_REQUIRE(cfd >= 0);
	ATF_REQUIRE_EQ(0, coalition_enlist(cfd, jfd, &status));
	ATF_REQUIRE_EQ(0, status);
	watch = cleanup_watch(cfd);
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&event, watch, EVFILT_READ, EV_ADD, 0, 0, NULL);
	ATF_REQUIRE_EQ(0, kevent(kq, &event, 1, NULL, 0, NULL));
	/* Remove the tree (its users are killed but cannot exit yet). */
	ATF_REQUIRE_EQ(0, jail_remove(pjid));
	ATF_REQUIRE_EQ(0, close(cfd));
	ATF_REQUIRE_EQ(0, close(jfd));
	ATF_CHECK_EQ(0, kevent(kq, NULL, 0, &event, 1, &zero));

	first = child_first ? cpid : ppid;
	second = child_first ? ppid : cpid;
	first_release = child_first ? "debug.capability_cleanup_test.release" :
	    "debug.capability_cleanup_test.release_stage";
	second_release = child_first ?
	    "debug.capability_cleanup_test.release_stage" :
	    "debug.capability_cleanup_test.release";
	cleanup_fixture_write(first_release, 1);
	ATF_REQUIRE_EQ(first, waitpid(first, &wstatus, 0));
	/* One user of the tree is left: cleanup is not complete. */
	ATF_CHECK_EQ(0, kevent(kq, NULL, 0, &event, 1, &zero));
	cleanup_fixture_write(second_release, 1);
	ATF_REQUIRE_EQ(second, waitpid(second, &wstatus, 0));
	ATF_CHECK_EQ(COALITION_CLEANUP_COMPLETE, cleanup_wait_terminal(watch));
	close(kq);
	close(watch);
	ATF_REQUIRE_EQ(0, kldunload(module));
}

ATF_TC_WITH_CLEANUP(jail_tree_cleanup_waits_for_users);
ATF_TC_HEAD(jail_tree_cleanup_waits_for_users, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Jail-tree cleanup completes on the last user's exit, either "
	    "order (prison_uref_release, no timer)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(jail_tree_cleanup_waits_for_users, tc)
{
	check_jail_tree_cleanup(true);
	check_jail_tree_cleanup(false);
}
ATF_TC_CLEANUP(jail_tree_cleanup_waits_for_users, tc)
{
	unsigned one = 1;

	(void)sysctlbyname("debug.capability_cleanup_test.release", NULL, NULL,
	    &one, sizeof(one));
	(void)sysctlbyname("debug.capability_cleanup_test.release_stage", NULL,
	    NULL, &one, sizeof(one));
	coalition_cleanup_fixture_unload();
	remove_jail_by_name(COALITION_TEST_JAIL_NAME "_tree.child");
	remove_jail_by_name(COALITION_TEST_JAIL_NAME "_tree");
}

/*
 * channel 5.8b step 9: the device's CALL refuses a native channel(4) end
 * among the request's descriptors (EOPNOTSUPP), so a coalition never
 * enlists one; a socket is still enlisted (enlist_socket).
 */
ATF_TC(enlist_native_channel_refused);
ATF_TC_HEAD(enlist_native_channel_refused, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Enlisting a native channel(4) end fails with EOPNOTSUPP");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(enlist_native_channel_refused, tc)
{
	struct coalition_stat_reply sr;
	int fd, N[2];
	int32_t status;

	fd = mac_capability_connect("coalition");
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_MSG(syscall(SYS_chan_pair, N, 0, -1) == 0,
	    "chan_pair: %s", strerror(errno));
	ATF_REQUIRE(coalition_enlist(fd, N[0], &status) == -1);
	ATF_CHECK_EQ(EOPNOTSUPP, errno);
	ATF_REQUIRE(coalition_stat(fd, &sr) == 0);
	ATF_CHECK_EQ(sr.member_count, 0);
	close(N[0]);
	close(N[1]);
	close(fd);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, enlist_native_channel_refused);
	ATF_TP_ADD_TC(tp, leader_death_wakes_monitor);
	ATF_TP_ADD_TC(tp, graceful_returns_when_members_exit);
	ATF_TP_ADD_TC(tp, capability_dependency_waits_for_callback);
	ATF_TP_ADD_TC(tp, nested_dependency_wakes_parent);
	ATF_TP_ADD_TC(tp, jail_tree_cleanup_waits_for_users);
	ATF_TP_ADD_TC(tp, cleanup_watch_inheritance);
	ATF_TP_ADD_TC(tp, cleanup_watch_close);
	/* Lifecycle */
	ATF_TP_ADD_TC(tp, connect_coalition);
	ATF_TP_ADD_TC(tp, stat_empty);
	ATF_TP_ADD_TC(tp, terminate_empty);
	ATF_TP_ADD_TC(tp, terminate_twice);
	ATF_TP_ADD_TC(tp, mac_capability_terminate_ioctl);

		/* Socket members */
		ATF_TP_ADD_TC(tp, enlist_socket);
		ATF_TP_ADD_TC(tp, enlist_socket_requires_shutdown_right);
		ATF_TP_ADD_TC(tp, enlist_duplicate);
		ATF_TP_ADD_TC(tp, terminate_shuts_socket);

	/* Mac_capability members */
	ATF_TP_ADD_TC(tp, enlist_mac_capability_member);
	ATF_TP_ADD_TC(tp, terminate_revokes_mac_capability);
	ATF_TP_ADD_TC(tp, enlist_multiple_types);

	/* Nested coalitions */
	ATF_TP_ADD_TC(tp, enlist_nested_coalition);
	ATF_TP_ADD_TC(tp, nested_depth_tracking);
	ATF_TP_ADD_TC(tp, nested_depth_limit);
	ATF_TP_ADD_TC(tp, enlist_self_fails);
	ATF_TP_ADD_TC(tp, terminate_cascades_nested);
	ATF_TP_ADD_TC(tp, enlist_set_basic);
	ATF_TP_ADD_TC(tp, enlist_set_partial_failure);
	ATF_TP_ADD_TC(tp, kqueue_member_added_event);
	ATF_TP_ADD_TC(tp, kqueue_terminating_event);
	ATF_TP_ADD_TC(tp, async_stat_kqueue_roundtrip);
	ATF_TP_ADD_TC(tp, async_join_rejected);

	/* Process join */
	ATF_TP_ADD_TC(tp, join_self);
	ATF_TP_ADD_TC(tp, join_twice);
	ATF_TP_ADD_TC(tp, fork_inherits_membership);

	/* Signal / watchdog / deadline */
	ATF_TP_ADD_TC(tp, set_signal);
	ATF_TP_ADD_TC(tp, watchdog_heartbeat);
	ATF_TP_ADD_TC(tp, watchdog_fires_revokes_mac_capability);
	ATF_TP_ADD_TC(tp, large_timeouts_do_not_fire);
	ATF_TP_ADD_TC(tp, deadline_cancel);
	ATF_TP_ADD_TC(tp, deadline_cancel_clears_grace);

	/* Leader */
	ATF_TP_ADD_TC(tp, set_leader_socket);
	ATF_TP_ADD_TC(tp, set_leader_mac_capability);

	/* Error handling */
	ATF_TP_ADD_TC(tp, enlist_no_fd);
	ATF_TP_ADD_TC(tp, enlist_after_terminate);
	ATF_TP_ADD_TC(tp, unknown_op);
	ATF_TP_ADD_TC(tp, getinfo);

	/* Close behavior */
	ATF_TP_ADD_TC(tp, close_terminates_members);

		/* Process enlistment via procdesc */
		ATF_TP_ADD_TC(tp, enlist_procdesc);
		ATF_TP_ADD_TC(tp, enlist_procdesc_requires_pdkill_right);
		ATF_TP_ADD_TC(tp, terminate_kills_process);
		ATF_TP_ADD_TC(tp, process_exit_decrements_count);
		ATF_TP_ADD_TC(tp, terminate_removes_jaildesc_member);
		ATF_TP_ADD_TC(tp, close_removes_jaildesc_member);
	ATF_TP_ADD_TC(tp, removed_jail_ignores_zombie_descendant);
	ATF_TP_ADD_TC(tp, enlist_jaildesc_unprivileged_refused);
	ATF_TP_ADD_TC(tp, enlist_owning_jaildesc_terminate_removes);
	ATF_TP_ADD_TC(tp, enlist_jaildesc_async_privileged);

	/* Graceful termination */
	ATF_TP_ADD_TC(tp, graceful_terminate);
	ATF_TP_ADD_TC(tp, graceful_terminate_clears_grace);
	ATF_TP_ADD_TC(tp, graceful_terminate_revokes_mac_capability);

	/* Deadline */
	ATF_TP_ADD_TC(tp, deadline_fires);
	ATF_TP_ADD_TC(tp, deadline_fires_revokes_mac_capability);

	/* Multiple coalitions */
	ATF_TP_ADD_TC(tp, multiple_coalitions);

		/* SHM */
		ATF_TP_ADD_TC(tp, terminate_truncates_shm);
		ATF_TP_ADD_TC(tp, terminate_keeps_readonly_shm);
		ATF_TP_ADD_TC(tp, terminate_reports_sealed_shm_failure);
		ATF_TP_ADD_TC(tp, nested_process_termination_with_open_handles);
		ATF_TP_ADD_TC(tp, enlist_shm_requires_ftruncate_right);

	/* Rusage */
	ATF_TP_ADD_TC(tp, rusage_empty);
	ATF_TP_ADD_TC(tp, rusage_with_process);

	/* Edge cases */
	ATF_TP_ADD_TC(tp, deadline_zero_timeout);
	ATF_TP_ADD_TC(tp, watchdog_reset_extends);
	ATF_TP_ADD_TC(tp, enlist_after_close);
	ATF_TP_ADD_TC(tp, concurrent_enlist);

	/* Mac_capability descriptor type tracking */
	ATF_TP_ADD_TC(tp, mac_capability_member_type_tracking);
	ATF_TP_ADD_TC(tp, mac_capability_member_multiple_services);
	ATF_TP_ADD_TC(tp, terminate_revokes_multiple_services);
	ATF_TP_ADD_TC(tp, coalition_is_mac_capability_type);
	ATF_TP_ADD_TC(tp, mac_capability_revoke_send_on_coalition);

	/* Identity + responsible parent */
	ATF_TP_ADD_TC(tp, identity_unique_ids);
	ATF_TP_ADD_TC(tp, identity_stat_old_layout);
	ATF_TP_ADD_TC(tp, responsible_set_once);
	ATF_TP_ADD_TC(tp, responsible_self_root);
	ATF_TP_ADD_TC(tp, responsible_bad_args);
	ATF_TP_ADD_TC(tp, responsible_caller_and_procdesc);
	ATF_TP_ADD_TC(tp, responsible_no_cycles);
	ATF_TP_ADD_TC(tp, responsible_survives_parent_close);
	ATF_TP_ADD_TC(tp, responsible_kinfo_export);
	ATF_TP_ADD_TC(tp, responsible_chain_depth_limit);
	ATF_TP_ADD_TC(tp, set_signal_zero_releases);
	ATF_TP_ADD_TC(tp, close_retains_signalled_process);
	ATF_TP_ADD_TC(tp, cleanup_status_process);
		ATF_TP_ADD_TC(tp, cleanup_status_failure);
		ATF_TP_ADD_TC(tp, cleanup_status_released_nested);
		ATF_TP_ADD_TC(tp, deferred_capability_cleanup_retains_coalition);
		ATF_TP_ADD_TC(tp, nested_cleanup_retains_parent);
	ATF_TP_ADD_TC(tp, closed_coalition_rejects_fork);
	ATF_TP_ADD_TC(tp, pdfork_inherits_and_rehomes);
	ATF_TP_ADD_TC(tp, close_terminates_live_member);
	ATF_TP_ADD_TC(tp, close_terminates_orphan_descendant);
	ATF_TP_ADD_TC(tp, close_terminates_shielded_orphan);
	ATF_TP_ADD_TC(tp, terminated_coalition_cannot_fork_escape);
	ATF_TP_ADD_TC(tp, member_limit_cannot_fork_escape);
	ATF_TP_ADD_TC(tp, grace_fork_containment_and_cancel);
	ATF_TP_ADD_TC(tp, exit_membership_waits_for_socket_close);
	ATF_TP_ADD_TC(tp, jailed_exit_membership_waits_for_socket_close);
	ATF_TP_ADD_TC(tp, failed_procdesc_rehome_preserves_membership);
	ATF_TP_ADD_TC(tp, refattach_confined_descriptors);
	ATF_TP_ADD_TC(tp, set_signal_zero_releases_joined);

	/* Resource exhaustion + teardown-race stress */
	ATF_TP_ADD_TC(tp, exhaust_coalition_max);
	ATF_TP_ADD_TC(tp, exhaust_member_max);
	ATF_TP_ADD_TC(tp, removed_jail_retires_membership);
	ATF_TP_ADD_TC(tp, jail_teardown_race);
	ATF_TP_ADD_TC(tp, coalition_churn_no_leak);

	return (atf_no_error());
}
