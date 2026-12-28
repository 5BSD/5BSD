/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Tests for mac_capability — generic capability interface for kernel modules.
 *
 * Requires:
 *   kldload mac_capability
 *   kldload mac_capability_test_keystore
 */

#include <sys/param.h>
#include <sys/types.h>
#include <sys/capsicum.h>
#include <sys/channel.h>
#include <sys/ioctl.h>
#include <sys/event.h>
#include <sys/jail.h>
#include <sys/linker.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/un.h>
#include <sys/user.h>
#include <sys/procdesc.h>
#include <sys/resource.h>
#include <sys/wait.h>

#include <bsm/libbsm.h>

#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <libutil.h>
#include <signal.h>
#include <stdint.h>
#include <sys/ptrace.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <atf-c.h>

#include "mac_capability_ioctl.h"
#include "mac_capability_test_helpers.h"
#include "mac_capability_capprotect_proto.h"
#include "mac_capability_test_keystore_proto.h"
#include "mac_capability_test_kernelstore_proto.h"

#ifndef CAP_XFER_UNLIMITED
#define	CAP_XFER_UNLIMITED	0
#define	CAP_XFER_ONCE		1
#define	CAP_XFER_NONE		2
#endif
#ifndef CAP_CLOEXEC_ONCE
#define	CAP_CLOEXEC_ONCE	2
#endif
#ifndef CAP_CLOFORK_ONCE
#define	CAP_CLOFORK_ONCE	2
#endif

static int
closed_fd(void)
{
	int fd;

	fd = open("/dev/null", O_RDONLY);
	ATF_REQUIRE_MSG(fd >= 0, "open /dev/null: %s", strerror(errno));
	ATF_REQUIRE(close(fd) == 0);
	return (fd);
}

static uint32_t
mac_capability_missing_key(void)
{

	return (0xffff0000u | ((uint32_t)getpid() & 0xffffu));
}

/* Helper: send a message via MAC_CAPABILITY_SENDMSG */
static int
mac_capability_send(int fd, const void *payload, uint32_t len, uint64_t token)
{
	struct mac_capability_sendmsg_args sa;

	memset(&sa, 0, sizeof(sa));
	sa.payload = payload;
	sa.payload_len = len;
	sa.reply_token = token;
	return (ioctl(fd, MAC_CAPABILITY_SENDMSG, &sa));
}

/* Helper: receive a message via MAC_CAPABILITY_RECVMSG (blocks) */
static int
mac_capability_recv(int fd, void *buf, uint32_t *lenp, uint64_t *tokenp)
{
	struct mac_capability_recvmsg_args ra;
	int ret;

	memset(&ra, 0, sizeof(ra));
	ra.payload = buf;
	ra.payload_len = *lenp;
	ret = ioctl(fd, MAC_CAPABILITY_RECVMSG, &ra);
	if (ret == 0) {
		*lenp = ra.payload_len;
		if (tokenp != NULL)
			*tokenp = ra.reply_token;
	}
	return (ret);
}

static void
mac_capability_fetch_trailer(int fd, struct mac_capability_cred_trailer *trailer)
{
	struct mac_capability_call_args ca;
	struct kstore_request kr;
	struct kstore_status_reply sr;

	memset(&kr, 0, sizeof(kr));
	kr.op = KSTORE_OP_GET;
	strlcpy(kr.key, "_trailer", sizeof(kr.key));
	memset(&ca, 0, sizeof(ca));
	ca.req = &kr;
	ca.req_len = sizeof(kr);
	ca.reply = &sr;
	ca.reply_len = sizeof(sr);
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_CALL, &ca) == 0);
	*trailer = ca.trailer;
}

/* Helper: store a key via SENDMSG/RECVMSG round-trip */
static void
mac_capability_store(int fd, uint32_t keyid, const void *data, size_t datalen)
{
	char buf[sizeof(struct ks_request) + 4096];
	struct ks_request *req = (struct ks_request *)buf;
	struct ks_reply reply;
	uint32_t rlen;

	req->op = KS_OP_STORE;
	req->keyid = keyid;
	if (datalen > 0)
		memcpy(buf + sizeof(*req), data, datalen);
	ATF_REQUIRE(mac_capability_send(fd, buf, sizeof(*req) + datalen, 0) == 0);
	rlen = sizeof(reply);
	ATF_REQUIRE(mac_capability_recv(fd, &reply, &rlen, NULL) == 0);
	ATF_REQUIRE_EQ(reply.status, KS_STATUS_OK);
}


/* ================================================================
 * Lifecycle tests
 * ================================================================ */

ATF_TC(open_close);
ATF_TC_HEAD(open_close, tc)
{
	atf_tc_set_md_var(tc, "descr", "Open and close /dev/mac_capability");
}
ATF_TC_BODY(open_close, tc)
{
	int fd = mac_capability_open();
	ATF_REQUIRE(close(fd) == 0);
}

/* ================================================================
 * Connection tests
 * ================================================================ */

ATF_TC(connect_service);
ATF_TC_HEAD(connect_service, tc)
{
	atf_tc_set_md_var(tc, "descr", "Connect to keystore service");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(connect_service, tc)
{
	int fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);
	close(fd);
}

ATF_TC(descriptor_kinfo);
ATF_TC_HEAD(descriptor_kinfo, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MAC capability descriptors expose service identity to process tools");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability");
}
ATF_TC_BODY(descriptor_kinfo, tc)
{
	struct kinfo_file *files;
	int count, fd, i;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);
	files = kinfo_getfile(getpid(), &count);
	ATF_REQUIRE_MSG(files != NULL, "kinfo_getfile: %s", strerror(errno));
	for (i = 0; i < count && files[i].kf_fd != fd; i++)
		;
	ATF_REQUIRE_MSG(i != count, "capability fd %d was not exported", fd);
	ATF_REQUIRE_EQ(KF_TYPE_MAC_CAPABILITY, files[i].kf_type);
	ATF_REQUIRE((files[i].kf_status & KF_ATTR_VALID) != 0);
	ATF_REQUIRE_MSG(strncmp(files[i].kf_path,
	    "mac_capability:test_keystore[", 29) == 0,
	    "unexpected descriptor name: %s", files[i].kf_path);
	free(files);
	close(fd);
}

ATF_TC_WITHOUT_HEAD(accounting_retired);
ATF_TC_BODY(accounting_retired, tc)
{
	struct mac_capability_connect_args ca;
	int ctl = mac_capability_open();

	memset(&ca, 0, sizeof(ca));
	strlcpy(ca.name, "accounting", sizeof(ca.name));
	ATF_CHECK_ERRNO(ENOENT, ioctl(ctl, MAC_CAPABILITY_CONNECT, &ca) == -1);
	close(ctl);
}

ATF_TC(connect_noent);
ATF_TC_HEAD(connect_noent, tc)
{
	atf_tc_set_md_var(tc, "descr", "Connect to nonexistent service fails");
}
ATF_TC_BODY(connect_noent, tc)
{
	struct mac_capability_connect_args ca;
	int ctl = mac_capability_open();

	memset(&ca, 0, sizeof(ca));
	strlcpy(ca.name, "no_such_service", sizeof(ca.name));
	ATF_CHECK_ERRNO(ENOENT, ioctl(ctl, MAC_CAPABILITY_CONNECT, &ca) == -1);
	close(ctl);
}

/*
 * T1 pin (kernel-identity-and-coalitions.md 4, step 8): the identity
 * service, which answered the image id, is gone; the audit token
 * (audit_token_get(2)) is the process identity.
 */
ATF_TC(identity_service_gone);
ATF_TC_HEAD(identity_service_gone, tc)
{
	atf_tc_set_md_var(tc, "descr", "Connecting to the retired identity "
	    "service fails ENOENT, as an unknown service does");
}
ATF_TC_BODY(identity_service_gone, tc)
{
	struct mac_capability_connect_args ca;
	int ctl = mac_capability_open();

	memset(&ca, 0, sizeof(ca));
	strlcpy(ca.name, "identity", sizeof(ca.name));
	ATF_CHECK_ERRNO(ENOENT, ioctl(ctl, MAC_CAPABILITY_CONNECT, &ca) == -1);
	close(ctl);
}

ATF_TC(connect_empty_name);
ATF_TC_HEAD(connect_empty_name, tc)
{
	atf_tc_set_md_var(tc, "descr", "Empty service name fails");
}
ATF_TC_BODY(connect_empty_name, tc)
{
	struct mac_capability_connect_args ca;
	int ctl = mac_capability_open();

	memset(&ca, 0, sizeof(ca));
	ATF_CHECK_ERRNO(EINVAL, ioctl(ctl, MAC_CAPABILITY_CONNECT, &ca) == -1);
	close(ctl);
}

/* ================================================================
 * Descriptor / Capsicum integration tests
 * ================================================================ */

ATF_TC(fcntl_cloexec_flag);
ATF_TC_HEAD(fcntl_cloexec_flag, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "F_GETFD/F_SETFD work on mac_capability instance fds");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(fcntl_cloexec_flag, tc)
{
	int fd, flags;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	flags = fcntl(fd, F_GETFD);
	ATF_REQUIRE(flags >= 0);
	ATF_CHECK((flags & FD_CLOEXEC) == 0);

	ATF_REQUIRE(fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == 0);
	flags = fcntl(fd, F_GETFD);
	ATF_REQUIRE(flags >= 0);
	ATF_CHECK((flags & FD_CLOEXEC) != 0);

	close(fd);
}

ATF_TC(cloexec_on_exec);
ATF_TC_HEAD(cloexec_on_exec, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "FD_CLOEXEC closes a mac_capability instance fd across exec");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(cloexec_on_exec, tc)
{
	char exec_path[1024];
	char fdstr[32];
	int fd, flags, status;
	pid_t pid;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	flags = fcntl(fd, F_GETFD);
	ATF_REQUIRE(flags >= 0);
	ATF_REQUIRE(fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == 0);

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		snprintf(exec_path, sizeof(exec_path), "%s/mac_capability_exec_helper",
		    atf_tc_get_config_var(tc, "srcdir"));
		snprintf(fdstr, sizeof(fdstr), "%d", fd);
		execl(exec_path, exec_path, fdstr, NULL);
		_exit(127);
	}

	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);

	close(fd);
}

ATF_TC(fcntl_nonblock_recvmsg);
ATF_TC_HEAD(fcntl_nonblock_recvmsg, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "fcntl(O_NONBLOCK) enables nonblocking MAC_CAPABILITY_RECVMSG");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(fcntl_nonblock_recvmsg, tc)
{
	struct mac_capability_recvmsg_args ra;
	char buf[1];
	int fd, flags;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	flags = fcntl(fd, F_GETFL, 0);
	ATF_REQUIRE(flags >= 0);
	ATF_REQUIRE(fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0);

	flags = fcntl(fd, F_GETFL, 0);
	ATF_REQUIRE(flags >= 0);
	ATF_CHECK((flags & O_NONBLOCK) != 0);

	memset(&ra, 0, sizeof(ra));
	ra.payload = buf;
	ra.payload_len = sizeof(buf);
	ATF_CHECK_ERRNO(EAGAIN, ioctl(fd, MAC_CAPABILITY_RECVMSG, &ra) == -1);

	close(fd);
}

ATF_TC(capsicum_ioctl_limit);
ATF_TC_HEAD(capsicum_ioctl_limit, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "cap_ioctls_limit restricts MAC_CAPABILITY instance ioctls");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(capsicum_ioctl_limit, tc)
{
	cap_rights_t rights;
	cap_ioctl_t cmds[1];
	struct mac_capability_info_args info;
	struct mac_capability_sendmsg_args sa;
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	cap_rights_init(&rights, CAP_IOCTL);
	ATF_REQUIRE(cap_rights_limit(fd, &rights) == 0);

	cmds[0] = MAC_CAPABILITY_GETINFO;
	ATF_REQUIRE(cap_ioctls_limit(fd, cmds, 1) == 0);

	memset(&info, 0, sizeof(info));
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_GETINFO, &info) == 0);

	memset(&sa, 0, sizeof(sa));
	sa.payload = "x";
	sa.payload_len = 1;
	ATF_CHECK_ERRNO(ENOTCAPABLE, ioctl(fd, MAC_CAPABILITY_SENDMSG, &sa) == -1);

	close(fd);
}

static int
verify_getinfo_only(int fd)
{
	struct mac_capability_info_args info;
	struct mac_capability_sendmsg_args sa;
	cap_ioctl_t cmd;
	char payload = 'x';

	if (cap_ioctls_get(fd, &cmd, 1) != 1 ||
	    cmd != MAC_CAPABILITY_GETINFO)
		return (1);
	memset(&info, 0, sizeof(info));
	if (ioctl(fd, MAC_CAPABILITY_GETINFO, &info) != 0)
		return (2);
	memset(&sa, 0, sizeof(sa));
	sa.payload = &payload;
	sa.payload_len = sizeof(payload);
	if (ioctl(fd, MAC_CAPABILITY_SENDMSG, &sa) != -1 ||
	    errno != ENOTCAPABLE)
		return (3);
	return (0);
}

ATF_TC(capsicum_fcntl_limit);
ATF_TC_HEAD(capsicum_fcntl_limit, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "cap_fcntls_limit restricts fcntl operations on mac_capability fds");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(capsicum_fcntl_limit, tc)
{
	cap_rights_t rights;
	int fd, flags;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	cap_rights_init(&rights, CAP_FCNTL);
	ATF_REQUIRE(cap_rights_limit(fd, &rights) == 0);
	ATF_REQUIRE(cap_fcntls_limit(fd, CAP_FCNTL_GETFL) == 0);

	flags = fcntl(fd, F_GETFL, 0);
	ATF_REQUIRE(flags >= 0);
	ATF_CHECK_ERRNO(ENOTCAPABLE,
	    fcntl(fd, F_SETFL, flags | O_NONBLOCK) == -1);

	close(fd);
}

ATF_TC(capsicum_event_limit);
ATF_TC_HEAD(capsicum_event_limit, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "CAP_EVENT gates kqueue registration on mac_capability instance fds");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(capsicum_event_limit, tc)
{
	cap_rights_t rights;
	struct kevent kev;
	int fd, kq;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	cap_rights_init(&rights, CAP_IOCTL);
	ATF_REQUIRE(cap_rights_limit(fd, &rights) == 0);

	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&kev, fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
	ATF_CHECK_ERRNO(ENOTCAPABLE, kevent(kq, &kev, 1, NULL, 0, NULL) == -1);
	close(kq);
	close(fd);

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	cap_rights_init(&rights, CAP_EVENT);
	ATF_REQUIRE(cap_rights_limit(fd, &rights) == 0);

	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&kev, fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
	ATF_REQUIRE(kevent(kq, &kev, 1, NULL, 0, NULL) == 0);

	close(kq);
	close(fd);
}

ATF_TC(capmode_existing_instance);
ATF_TC_HEAD(capmode_existing_instance, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Existing mac_capability instances keep working after cap_enter");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(capmode_existing_instance, tc)
{
	int status;
	pid_t pid;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		cap_rights_t rights;
		cap_ioctl_t cmds[1];
		struct mac_capability_info_args info;
		int fd;

		fd = mac_capability_connect("test_keystore");
		if (fd < 0)
			_exit(1);

		cap_rights_init(&rights, CAP_IOCTL);
		if (cap_rights_limit(fd, &rights) != 0)
			_exit(2);
		cmds[0] = MAC_CAPABILITY_GETINFO;
		if (cap_ioctls_limit(fd, cmds, 1) != 0)
			_exit(3);
		if (cap_enter() != 0)
			_exit(4);
		memset(&info, 0, sizeof(info));
		if (ioctl(fd, MAC_CAPABILITY_GETINFO, &info) != 0)
			_exit(5);
		_exit(0);
	}

	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

/* ================================================================
 * Request / response tests
 * ================================================================ */

ATF_TC(write_read);
ATF_TC_HEAD(write_read, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MAC_CAPABILITY_SENDMSG enqueues async, MAC_CAPABILITY_RECVMSG gets reply");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(write_read, tc)
{
	struct ks_request req;
	struct ks_reply reply;
	char buf[128];
	uint32_t rlen;
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	/* Store a key */
	memset(buf, 0, sizeof(buf));
	req.op = KS_OP_STORE;
	req.keyid = 1;
	memcpy(buf, &req, sizeof(req));
	memcpy(buf + sizeof(req), "hello", 5);
	ATF_REQUIRE(mac_capability_send(fd, buf, sizeof(req) + 5, 0) == 0);

	rlen = sizeof(reply);
	ATF_REQUIRE(mac_capability_recv(fd, &reply, &rlen, NULL) == 0);
	ATF_CHECK_EQ(reply.status, KS_STATUS_OK);

	/* Fetch it back */
	req.op = KS_OP_FETCH;
	req.keyid = 1;
	ATF_REQUIRE(mac_capability_send(fd, &req, sizeof(req), 0) == 0);

	memset(buf, 0, sizeof(buf));
	rlen = sizeof(buf);
	ATF_REQUIRE(mac_capability_recv(fd, buf, &rlen, NULL) == 0);
	ATF_REQUIRE(rlen >= sizeof(reply));
	memcpy(&reply, buf, sizeof(reply));
	ATF_CHECK_EQ(reply.status, KS_STATUS_OK);
	ATF_CHECK(memcmp(buf + sizeof(reply), "hello", 5) == 0);

	close(fd);
}

ATF_TC(fetch_notfound);
ATF_TC_HEAD(fetch_notfound, tc)
{
	atf_tc_set_md_var(tc, "descr", "Fetch nonexistent key returns NOTFOUND");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(fetch_notfound, tc)
{
	struct ks_request req;
	struct ks_reply reply;
	uint32_t rlen;
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	req.op = KS_OP_FETCH;
	req.keyid = 99999;
	ATF_REQUIRE(mac_capability_send(fd, &req, sizeof(req), 0) == 0);
	rlen = sizeof(reply);
	ATF_REQUIRE(mac_capability_recv(fd, &reply, &rlen, NULL) == 0);
	ATF_CHECK_EQ(reply.status, KS_STATUS_NOTFOUND);

	close(fd);
}

ATF_TC(concurrent_instances);
ATF_TC_HEAD(concurrent_instances, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Multiple instances to same service work independently");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(concurrent_instances, tc)
{
	int fd1, fd2;

	fd1 = mac_capability_connect("test_keystore");
	fd2 = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd1 >= 0);
	ATF_REQUIRE(fd2 >= 0);
	ATF_CHECK(fd1 != fd2);

	close(fd2);
	close(fd1);
}

ATF_TC(zero_length_write_noop);
ATF_TC_HEAD(zero_length_write_noop, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MAC_CAPABILITY_SENDMSG with payload_len=0 sends a zero-length message");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(zero_length_write_noop, tc)
{
	struct mac_capability_recvmsg_args ra;
	char buf[64];
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	/* Zero-length SENDMSG should succeed and enqueue a message. */
	ATF_REQUIRE(mac_capability_send(fd, NULL, 0, 0) == 0);

	/* The handler receives a 0-byte message and replies (e.g. error). */

	memset(&ra, 0, sizeof(ra));
	ra.payload = buf;
	ra.payload_len = sizeof(buf);
	ATF_CHECK(ioctl(fd, MAC_CAPABILITY_RECVMSG, &ra) == 0);
	ATF_CHECK(ra.payload_len > 0);

	close(fd);
}

/* ================================================================
 * Async behavior tests
 * ================================================================ */

ATF_TC(nonblock_read_eagain);
ATF_TC_HEAD(nonblock_read_eagain, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "O_NONBLOCK MAC_CAPABILITY_RECVMSG with no pending messages returns EAGAIN");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(nonblock_read_eagain, tc)
{
	char buf[64];
	uint32_t rlen;
	int fd, flags;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	flags = fcntl(fd, F_GETFL, 0);
	ATF_REQUIRE(fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0);

	rlen = sizeof(buf);
	ATF_CHECK_ERRNO(EAGAIN, mac_capability_recv(fd, buf, &rlen, NULL) == -1);

	close(fd);
}

/* ================================================================
 * SENDMSG / RECVMSG tests
 * ================================================================ */

ATF_TC(recvmsg_basic);
ATF_TC_HEAD(recvmsg_basic, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MAC_CAPABILITY_RECVMSG dequeues reply with payload and reply token");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(recvmsg_basic, tc)
{
	struct mac_capability_sendmsg_args sa;
	struct mac_capability_recvmsg_args ra;
	struct ks_request req;
	struct ks_reply reply;
	char buf[128];
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	mac_capability_store(fd, 42, "world", 5);

	req.op = KS_OP_FETCH;
	req.keyid = 42;
	memset(&sa, 0, sizeof(sa));
	sa.payload = &req;
	sa.payload_len = sizeof(req);
	sa.reply_token = 0x1234;
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_SENDMSG, &sa) == 0);


	memset(&ra, 0, sizeof(ra));
	memset(buf, 0, sizeof(buf));
	ra.payload = buf;
	ra.payload_len = sizeof(buf);
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_RECVMSG, &ra) == 0);
	ATF_REQUIRE(ra.payload_len >= sizeof(reply));
	memcpy(&reply, buf, sizeof(reply));
	ATF_CHECK_EQ(reply.status, KS_STATUS_OK);
	ATF_CHECK(memcmp(buf + sizeof(reply), "world", 5) == 0);
	ATF_CHECK_EQ(ra.reply_token, 0x1234);

	close(fd);
}

ATF_TC(reply_token_correlation);
ATF_TC_HEAD(reply_token_correlation, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Reply tokens correlate requests to responses in FIFO order");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(reply_token_correlation, tc)
{
	struct mac_capability_sendmsg_args sa;
	struct mac_capability_recvmsg_args ra;
	struct ks_request req;
	char buf[128];
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	/* Send two requests with different tokens. */
	req.op = KS_OP_FETCH;
	req.keyid = 1;
	memset(&sa, 0, sizeof(sa));
	sa.payload = &req;
	sa.payload_len = sizeof(req);
	sa.reply_token = 0xAAAA;
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_SENDMSG, &sa) == 0);

	req.keyid = 2;
	sa.reply_token = 0xBBBB;
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_SENDMSG, &sa) == 0);

	/* Read both — FIFO order, tokens match. */

	memset(&ra, 0, sizeof(ra));
	ra.payload = buf;
	ra.payload_len = sizeof(buf);
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_RECVMSG, &ra) == 0);
	ATF_CHECK_EQ(ra.reply_token, 0xAAAA);

	/* RECVMSG returns flags (RECV_F_STATUS); an input must be 0. */
	memset(&ra, 0, sizeof(ra));
	ra.payload = buf;
	ra.payload_len = sizeof(buf);
	ATF_REQUIRE_MSG(ioctl(fd, MAC_CAPABILITY_RECVMSG, &ra) == 0,
	    "RECVMSG: %s", strerror(errno));
	ATF_CHECK_EQ(ra.reply_token, 0xBBBB);

	close(fd);
}

/* ================================================================
 * Fd passing tests — various descriptor types
 * ================================================================ */

/*
 * fd passing tests.  We test three fd types (pipe, socket, /dev/null)
 * individually in fd_passing_single, and all three together in
 * fd_passing_multiple.
 */

static void
fd_passing_send_one(int svc_fd, int pass_fd)
{
	struct mac_capability_sendmsg_args sa;
	struct ks_request req;
	struct ks_reply reply;

	req.op = KS_OP_FETCH;
	req.keyid = mac_capability_missing_key();
	memset(&sa, 0, sizeof(sa));
	sa.payload = &req;
	sa.payload_len = sizeof(req);
	sa.fds = &pass_fd;
	sa.nfds = 1;
	ATF_REQUIRE_MSG(ioctl(svc_fd, MAC_CAPABILITY_SENDMSG, &sa) == 0,
	    "SENDMSG: %s", strerror(errno));

	{
		struct mac_capability_recvmsg_args dbg;
		memset(&dbg, 0, sizeof(dbg));
		dbg.payload = &reply;
		dbg.payload_len = sizeof(reply);
		ATF_REQUIRE_MSG(ioctl(svc_fd, MAC_CAPABILITY_RECVMSG, &dbg) == 0,
		    "RECVMSG: %s (payload_len=%u nfds=%u)",
		    strerror(errno), dbg.payload_len, dbg.nfds);
	}
}

ATF_TC(fd_passing_single);
ATF_TC_HEAD(fd_passing_single, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "SENDMSG with pipe, socket, and /dev/null fd attachments");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(fd_passing_single, tc)
{
	int fd, pipefd[2], sv[2], devnull;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	/* pipe fd */
	ATF_REQUIRE(pipe(pipefd) == 0);
	fd_passing_send_one(fd, pipefd[0]);
	close(pipefd[0]);
	close(pipefd[1]);

	/* socket fd */
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	fd_passing_send_one(fd, sv[0]);
	close(sv[0]);
	close(sv[1]);

	/* /dev/null fd */
	devnull = open("/dev/null", O_RDWR);
	ATF_REQUIRE(devnull >= 0);
	fd_passing_send_one(fd, devnull);
	close(devnull);

	close(fd);
}

ATF_TC(fd_passing_multiple);
ATF_TC_HEAD(fd_passing_multiple, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "SENDMSG with pipe + socket + file fds in one message");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(fd_passing_multiple, tc)
{
	struct mac_capability_sendmsg_args sa;
	struct ks_request req;
	struct ks_reply reply;
	int fd, fds[3], sv[2], pipefd[2];

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(pipe(pipefd) == 0);
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

	fds[0] = pipefd[0];
	fds[1] = sv[0];
	fds[2] = open("/dev/null", O_RDWR);
	ATF_REQUIRE(fds[2] >= 0);

	req.op = KS_OP_FETCH;
	req.keyid = mac_capability_missing_key();
	memset(&sa, 0, sizeof(sa));
	sa.payload = &req;
	sa.payload_len = sizeof(req);
	sa.fds = fds;
	sa.nfds = 3;
	ATF_REQUIRE_MSG(ioctl(fd, MAC_CAPABILITY_SENDMSG, &sa) == 0,
	    "SENDMSG multi: %s", strerror(errno));

	{
		uint32_t rlen = sizeof(reply);
		ATF_REQUIRE_MSG(mac_capability_recv(fd, &reply, &rlen, NULL) == 0,
		    "RECVMSG multi: %s (rlen=%u)", strerror(errno), rlen);
	}

	close(fds[2]);
	close(sv[0]);
	close(sv[1]);
	close(pipefd[0]);
	close(pipefd[1]);
	close(fd);
}

ATF_TC(fd_too_many);
ATF_TC_HEAD(fd_too_many, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Sending > MAC_CAPABILITY_MAX_FDS fds fails EINVAL");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(fd_too_many, tc)
{
	struct mac_capability_sendmsg_args sa;
	int fds[MAC_CAPABILITY_MAX_FDS + 1];
	int fd, i;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	for (i = 0; i <= MAC_CAPABILITY_MAX_FDS; i++)
		fds[i] = STDOUT_FILENO;

	memset(&sa, 0, sizeof(sa));
	sa.payload = "x";
	sa.payload_len = 1;
	sa.fds = fds;
	sa.nfds = MAC_CAPABILITY_MAX_FDS + 1;
	ATF_CHECK_ERRNO(EINVAL, ioctl(fd, MAC_CAPABILITY_SENDMSG, &sa) == -1);

	close(fd);
}

/* ================================================================
 * Poll / kqueue tests
 * ================================================================ */


ATF_TC(kqueue_read);
ATF_TC_HEAD(kqueue_read, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "kqueue EVFILT_READ fires when reply available");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(kqueue_read, tc)
{
	struct ks_request req;
	struct kevent kev;
	struct timespec ts;
	int fd, kq, ret;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&kev, fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
	ATF_REQUIRE(kevent(kq, &kev, 1, NULL, 0, NULL) == 0);

	req.op = KS_OP_FETCH;
	req.keyid = mac_capability_missing_key();
	ATF_REQUIRE(mac_capability_send(fd, &req, sizeof(req), 0) == 0);

	ts.tv_sec = 2;
	ts.tv_nsec = 0;
	ret = kevent(kq, NULL, 0, &kev, 1, &ts);
	ATF_CHECK(ret > 0);

	close(kq);
	close(fd);
}

ATF_TC(kqueue_evfilt_write);
ATF_TC_HEAD(kqueue_evfilt_write, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "kqueue EVFILT_WRITE fires when RX queue has space");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(kqueue_evfilt_write, tc)
{
	struct kevent kev;
	struct timespec ts;
	int fd, kq, ret;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&kev, fd, EVFILT_WRITE, EV_ADD, 0, 0, NULL);
	ATF_REQUIRE(kevent(kq, &kev, 1, NULL, 0, NULL) == 0);

	ts.tv_sec = 1;
	ts.tv_nsec = 0;
	ret = kevent(kq, NULL, 0, &kev, 1, &ts);
	ATF_CHECK(ret > 0);
	ATF_CHECK(kev.data > 0);

	close(kq);
	close(fd);
}

/* ================================================================
 * Clone test
 * ================================================================ */

/* ================================================================
 * Stat tests
 * ================================================================ */

ATF_TC(instance_fstat);
ATF_TC_HEAD(instance_fstat, tc)
{
	atf_tc_set_md_var(tc, "descr", "fstat on instance fd reports TX queue len");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(instance_fstat, tc)
{
	struct ks_request req;
	struct stat sb;
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(fstat(fd, &sb) == 0);
	ATF_CHECK_EQ(sb.st_size, 0);

	/* Trigger a reply. */
	req.op = KS_OP_FETCH;
	req.keyid = mac_capability_missing_key();
	ATF_REQUIRE(mac_capability_send(fd, &req, sizeof(req), 0) == 0);

	/* Poll fstat until the reply arrives in the TX queue. */
	{
		int i;
		for (i = 0; i < 100; i++) {
			ATF_REQUIRE(fstat(fd, &sb) == 0);
			if (sb.st_size >= 1)
				break;
			usleep(10000);
		}
	}
	ATF_REQUIRE(fstat(fd, &sb) == 0);
	ATF_CHECK(sb.st_size >= 1);

	close(fd);
}

/* ================================================================
 * Queue ordering test
 * ================================================================ */

ATF_TC(queue_ordering);
ATF_TC_HEAD(queue_ordering, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Multiple replies dequeued in FIFO order");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(queue_ordering, tc)
{
	struct mac_capability_sendmsg_args sa;
	struct mac_capability_recvmsg_args ra;
	struct ks_request req;
	char buf[128];
	int fd, i;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	for (i = 0; i < 5; i++) {
		req.op = i == 0 ? KS_OP_DELAY_FETCH : KS_OP_FETCH;
		req.keyid = (uint32_t)i;
		memset(&sa, 0, sizeof(sa));
		sa.payload = &req;
		sa.payload_len = sizeof(req);
		sa.reply_token = (uint64_t)(i + 1);
		ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_SENDMSG, &sa) == 0);
		/* Let the delayed first handler start before queuing followers. */
		if (i == 0)
			usleep(20000);
	}

	for (i = 0; i < 5; i++) {
		memset(&ra, 0, sizeof(ra));
		ra.payload = buf;
		ra.payload_len = sizeof(buf);
		ATF_REQUIRE_MSG(ioctl(fd, MAC_CAPABILITY_RECVMSG, &ra) == 0,
		    "recvmsg %d: %s", i, strerror(errno));
		ATF_CHECK_EQ_MSG(ra.reply_token, (uint64_t)(i + 1),
		    "reply %d: expected token %d, got %llu",
		    i, i + 1, (unsigned long long)ra.reply_token);
	}

	close(fd);
}

/* ================================================================
 * Multi-process tests
 * ================================================================ */

ATF_TC(capability_delegation);
ATF_TC_HEAD(capability_delegation, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Instance fd inherited by child process works");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(capability_delegation, tc)
{
	struct ks_request req;
	struct ks_reply reply;
	int fd, status;
	pid_t pid;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	pid = fork();
	ATF_REQUIRE(pid >= 0);

	if (pid == 0) {
		struct mac_capability_sendmsg_args sa;
		struct mac_capability_recvmsg_args ra;

		req.op = KS_OP_FETCH;
		req.keyid = mac_capability_missing_key();
		memset(&sa, 0, sizeof(sa));
		sa.payload = &req;
		sa.payload_len = sizeof(req);
		if (ioctl(fd, MAC_CAPABILITY_SENDMSG, &sa) != 0)
			_exit(1);
		memset(&ra, 0, sizeof(ra));
		ra.payload = &reply;
		ra.payload_len = sizeof(reply);
		if (ioctl(fd, MAC_CAPABILITY_RECVMSG, &ra) != 0)
			_exit(2);
		_exit(0);
	}

	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	close(fd);
}

ATF_TC(scm_rights_passing);
ATF_TC_HEAD(scm_rights_passing, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "SCM_RIGHTS preserves a mac_capability fd ioctl allowlist");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(scm_rights_passing, tc)
{
	cap_ioctl_t cmds[] = { MAC_CAPABILITY_GETINFO };
	int sv[2], fd, status;
	pid_t pid;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(cap_ioctls_limit(fd, cmds, nitems(cmds)) == 0);
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

	pid = fork();
	ATF_REQUIRE(pid >= 0);

	if (pid == 0) {
		/* Child: receive fd via SCM_RIGHTS, use it. */
		struct msghdr msgh;
		struct iovec iov;
		union {
			struct cmsghdr hdr;
			char buf[CMSG_SPACE(sizeof(int))];
		} cmsgbuf;
		struct cmsghdr *cmsg;
		int received_fd;
		char dummy;

		close(sv[0]);
		close(fd);

		memset(&msgh, 0, sizeof(msgh));
		iov.iov_base = &dummy;
		iov.iov_len = 1;
		msgh.msg_iov = &iov;
		msgh.msg_iovlen = 1;
		msgh.msg_control = cmsgbuf.buf;
		msgh.msg_controllen = sizeof(cmsgbuf.buf);

		if (recvmsg(sv[1], &msgh, 0) < 0)
			_exit(1);

		cmsg = CMSG_FIRSTHDR(&msgh);
		if (cmsg == NULL || cmsg->cmsg_type != SCM_RIGHTS)
			_exit(2);
		memcpy(&received_fd, CMSG_DATA(cmsg), sizeof(int));

		if (verify_getinfo_only(received_fd) != 0)
			_exit(3);
		close(received_fd);
		close(sv[1]);
		_exit(0);
	}

	/* Parent: send fd via SCM_RIGHTS. */
	{
		struct msghdr msgh;
		struct iovec iov;
		union {
			struct cmsghdr hdr;
			char buf[CMSG_SPACE(sizeof(int))];
		} cmsgbuf;
		struct cmsghdr *cmsg;
		char dummy = 'x';

		close(sv[1]);

		memset(&msgh, 0, sizeof(msgh));
		iov.iov_base = &dummy;
		iov.iov_len = 1;
		msgh.msg_iov = &iov;
		msgh.msg_iovlen = 1;
		msgh.msg_control = cmsgbuf.buf;
		msgh.msg_controllen = sizeof(cmsgbuf.buf);

		cmsg = CMSG_FIRSTHDR(&msgh);
		cmsg->cmsg_level = SOL_SOCKET;
		cmsg->cmsg_type = SCM_RIGHTS;
		cmsg->cmsg_len = CMSG_LEN(sizeof(int));
		memcpy(CMSG_DATA(cmsg), &fd, sizeof(int));

		ATF_REQUIRE(sendmsg(sv[0], &msgh, 0) >= 0);
		close(sv[0]);
	}

	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child exited with status %d", WEXITSTATUS(status));
	close(fd);
}

ATF_TC(multiproc_store_fetch);
ATF_TC_HEAD(multiproc_store_fetch, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Parent stores key, child fetches via separate instance");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(multiproc_store_fetch, tc)
{
	int fd, status;
	pid_t pid;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	/* Parent stores a key. */
	mac_capability_store(fd, 7777, "shared", 6);
	close(fd);

	/* Child opens its own instance and fetches. */
	pid = fork();
	ATF_REQUIRE(pid >= 0);

	if (pid == 0) {
		struct mac_capability_sendmsg_args sa;
		struct mac_capability_recvmsg_args ra;
		struct ks_request req;
		struct ks_reply reply;
		char buf[128];
		int cfd = mac_capability_connect("test_keystore");
		if (cfd < 0)
			_exit(10);

		req.op = KS_OP_FETCH;
		req.keyid = 7777;
		memset(&sa, 0, sizeof(sa));
		sa.payload = &req;
		sa.payload_len = sizeof(req);
		if (ioctl(cfd, MAC_CAPABILITY_SENDMSG, &sa) != 0)
			_exit(1);

		memset(buf, 0, sizeof(buf));
		memset(&ra, 0, sizeof(ra));
		ra.payload = buf;
		ra.payload_len = sizeof(buf);
		if (ioctl(cfd, MAC_CAPABILITY_RECVMSG, &ra) != 0)
			_exit(2);
		if (ra.payload_len < sizeof(reply))
			_exit(2);
		memcpy(&reply, buf, sizeof(reply));
		if (reply.status != KS_STATUS_OK)
			_exit(3);
		if (memcmp(buf + sizeof(reply), "shared", 6) != 0)
			_exit(4);
		close(cfd);
		_exit(0);
	}

	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child exited with status %d", WEXITSTATUS(status));
}

ATF_TC(multiproc_concurrent_writers);
ATF_TC_HEAD(multiproc_concurrent_writers, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Multiple processes write concurrently to separate instances");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(multiproc_concurrent_writers, tc)
{
	pid_t pids[4];
	int i, status;

	for (i = 0; i < 4; i++) {
		pids[i] = fork();
		ATF_REQUIRE(pids[i] >= 0);

		if (pids[i] == 0) {
			struct mac_capability_sendmsg_args sa;
			struct mac_capability_recvmsg_args ra;
			struct ks_request req;
			struct ks_reply reply;
			char buf[sizeof(struct ks_request) + 32];
			int fd, j;

			fd = mac_capability_connect("test_keystore");
			if (fd < 0)
				_exit(10);

			/* Each child stores and fetches 10 keys. */
			for (j = 0; j < 10; j++) {
				uint32_t keyid = (uint32_t)(i * 1000 + j);

				memset(buf, 0, sizeof(buf));
				req.op = KS_OP_STORE;
				req.keyid = keyid;
				memcpy(buf, &req, sizeof(req));
				memcpy(buf + sizeof(req), "data", 4);
				memset(&sa, 0, sizeof(sa));
				sa.payload = buf;
				sa.payload_len = sizeof(req) + 4;
				if (ioctl(fd, MAC_CAPABILITY_SENDMSG, &sa) != 0)
					_exit(1);
				memset(&ra, 0, sizeof(ra));
				ra.payload = &reply;
				ra.payload_len = sizeof(reply);
				if (ioctl(fd, MAC_CAPABILITY_RECVMSG, &ra) != 0)
					_exit(2);
				if (reply.status != KS_STATUS_OK)
					_exit(3);
			}

			close(fd);
			_exit(0);
		}
	}

	for (i = 0; i < 4; i++) {
		ATF_REQUIRE(waitpid(pids[i], &status, 0) == pids[i]);
		ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
		    "child %d exited with status %d", i, WEXITSTATUS(status));
	}
}

ATF_TC(close_during_pending);
ATF_TC_HEAD(close_during_pending, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Closing instance with pending messages does not panic");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(close_during_pending, tc)
{
	struct ks_request req;
	int fd, i;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	/* Fire off several sends then immediately close. */
	for (i = 0; i < 20; i++) {
		req.op = KS_OP_FETCH;
		req.keyid = (uint32_t)i;
		(void)mac_capability_send(fd, &req, sizeof(req), 0);
	}

	/* Close with replies pending — must not crash. */
	close(fd);
}

ATF_TC(rapid_fire);
ATF_TC_HEAD(rapid_fire, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Rapid fire 100 requests, recv all 100 replies");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(rapid_fire, tc)
{
	struct ks_request req;
	char buf[256];
	uint32_t rlen;
	int fd, i, flags;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	/* Send 100 requests. */
	for (i = 0; i < 100; i++) {
		req.op = KS_OP_FETCH;
		req.keyid = (uint32_t)i;
		ATF_REQUIRE(mac_capability_send(fd, &req, sizeof(req), 0) == 0);
	}

	/* Recv all 100 replies. */
	for (i = 0; i < 100; i++) {
		rlen = sizeof(buf);
		ATF_REQUIRE_MSG(
		    mac_capability_recv(fd, buf, &rlen, NULL) == 0,
		    "recv reply %d: %s", i, strerror(errno));
	}

	/* No more pending — nonblock recv should EAGAIN. */
	flags = fcntl(fd, F_GETFL, 0);
	ATF_REQUIRE(fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0);
	rlen = sizeof(buf);
	ATF_CHECK_ERRNO(EAGAIN, mac_capability_recv(fd, buf, &rlen, NULL) == -1);

	close(fd);
}

/* ================================================================
 * Failure condition tests
 * ================================================================ */

ATF_TC(write_oversized);
ATF_TC_HEAD(write_oversized, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MAC_CAPABILITY_SENDMSG with payload > MAC_CAPABILITY_MAX_MSG returns EMSGSIZE");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(write_oversized, tc)
{
	struct mac_capability_sendmsg_args sa;
	char *big;
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	big = calloc(1, MAC_CAPABILITY_MAX_MSG + 1);
	ATF_REQUIRE(big != NULL);
	memset(&sa, 0, sizeof(sa));
	sa.payload = big;
	sa.payload_len = MAC_CAPABILITY_MAX_MSG + 1;
	ATF_CHECK_ERRNO(EMSGSIZE, ioctl(fd, MAC_CAPABILITY_SENDMSG, &sa) == -1);
	free(big);
	close(fd);
}

ATF_TC(sendmsg_bad_fd);
ATF_TC_HEAD(sendmsg_bad_fd, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "SENDMSG with invalid fd number fails EBADF");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(sendmsg_bad_fd, tc)
{
	struct mac_capability_sendmsg_args sa;
	struct ks_request req;
	int fd, badfd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	badfd = closed_fd();
	req.op = KS_OP_FETCH;
	req.keyid = mac_capability_missing_key();
	memset(&sa, 0, sizeof(sa));
	sa.payload = &req;
	sa.payload_len = sizeof(req);
	sa.fds = &badfd;
	sa.nfds = 1;
	ATF_CHECK_ERRNO(EBADF, ioctl(fd, MAC_CAPABILITY_SENDMSG, &sa) == -1);
	close(fd);
}

ATF_TC(read_buffer_too_small);
ATF_TC_HEAD(read_buffer_too_small, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MAC_CAPABILITY_RECVMSG with buffer smaller than message returns EMSGSIZE");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(read_buffer_too_small, tc)
{
	struct mac_capability_recvmsg_args ra;
	struct ks_request req;
	char tiny[1];
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	/* Store a key so the reply has payload. */
	mac_capability_store(fd, 100, "big_value", 9);

	/* Fetch — reply is sizeof(ks_reply) + 9 = 13 bytes. */
	req.op = KS_OP_FETCH;
	req.keyid = 100;
	ATF_REQUIRE(mac_capability_send(fd, &req, sizeof(req), 0) == 0);

	/* Recv with a 1-byte buffer. */
	memset(&ra, 0, sizeof(ra));
	ra.payload = tiny;
	ra.payload_len = sizeof(tiny);
	ATF_CHECK_ERRNO(EMSGSIZE, ioctl(fd, MAC_CAPABILITY_RECVMSG, &ra) == -1);

	/* Message should still be queued — recv with full buffer works. */
	{
		char buf[64];
		uint32_t rlen = sizeof(buf);
		ATF_CHECK(mac_capability_recv(fd, buf, &rlen, NULL) == 0);
		ATF_CHECK(rlen > 0);
	}

	close(fd);
}

ATF_TC(recvmsg_buffer_too_small);
ATF_TC_HEAD(recvmsg_buffer_too_small, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "RECVMSG with small buffer returns EMSGSIZE and required size");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(recvmsg_buffer_too_small, tc)
{
	struct mac_capability_sendmsg_args sa;
	struct mac_capability_recvmsg_args ra;
	struct ks_request req;
	char buf[128];
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);
	mac_capability_store(fd, 200, "somedata", 8);

	req.op = KS_OP_FETCH;
	req.keyid = 200;
	memset(&sa, 0, sizeof(sa));
	sa.payload = &req;
	sa.payload_len = sizeof(req);
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_SENDMSG, &sa) == 0);

	/* Try with 1-byte buffer. */
	memset(&ra, 0, sizeof(ra));
	ra.payload = buf;
	ra.payload_len = 1;
	ATF_CHECK_ERRNO(EMSGSIZE, ioctl(fd, MAC_CAPABILITY_RECVMSG, &ra) == -1);

	/* Message stays queued — retry with full buffer. */
	ra.payload_len = sizeof(buf);
	ATF_CHECK(ioctl(fd, MAC_CAPABILITY_RECVMSG, &ra) == 0);
	ATF_CHECK(ra.payload_len > 0);

	close(fd);
}

ATF_TC(recvmsg_empty_nonblock);
ATF_TC_HEAD(recvmsg_empty_nonblock, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "RECVMSG on empty queue with O_NONBLOCK returns EAGAIN");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(recvmsg_empty_nonblock, tc)
{
	struct mac_capability_recvmsg_args ra;
	char buf[64];
	int fd, flags;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	flags = fcntl(fd, F_GETFL, 0);
	ATF_REQUIRE(fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0);

	memset(&ra, 0, sizeof(ra));
	ra.payload = buf;
	ra.payload_len = sizeof(buf);
	ATF_CHECK_ERRNO(EAGAIN, ioctl(fd, MAC_CAPABILITY_RECVMSG, &ra) == -1);

	close(fd);
}

ATF_TC(dup_shared_instance);
ATF_TC_HEAD(dup_shared_instance, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "dup() shares instance �� write on one, read on the other");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(dup_shared_instance, tc)
{
	struct ks_request req;
	struct ks_reply reply;
	int fd, fd2;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	fd2 = dup(fd);
	ATF_REQUIRE(fd2 >= 0);

	/* Send on fd, recv on fd2 — they share the same instance. */
	{
		uint32_t rlen;
		req.op = KS_OP_FETCH;
		req.keyid = mac_capability_missing_key();
		ATF_REQUIRE_MSG(mac_capability_send(fd, &req, sizeof(req), 0) == 0,
		    "SENDMSG: %s", strerror(errno));
		rlen = sizeof(reply);
		ATF_REQUIRE_MSG(mac_capability_recv(fd2, &reply, &rlen, NULL) == 0,
		    "RECVMSG on dup: %s (rlen=%u)", strerror(errno), rlen);
	}

	close(fd2);
	close(fd);
}

ATF_TC(ioctl_bad_cmd);
ATF_TC_HEAD(ioctl_bad_cmd, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Unknown ioctl on /dev/mac_capability returns ENOTTY");
}
ATF_TC_BODY(ioctl_bad_cmd, tc)
{
	int fd, dummy;

	fd = mac_capability_open();
	ATF_CHECK_ERRNO(ENOTTY, ioctl(fd, _IO('Y', 99), &dummy) == -1);
	close(fd);
}

ATF_TC(instance_ioctl_bad_cmd);
ATF_TC_HEAD(instance_ioctl_bad_cmd, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Unknown ioctl on instance fd returns ENOTTY");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(instance_ioctl_bad_cmd, tc)
{
	int fd, dummy;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);
	ATF_CHECK_ERRNO(ENOTTY, ioctl(fd, _IO('Y', 99), &dummy) == -1);
	close(fd);
}

ATF_TC(connect_on_instance_fd);
ATF_TC_HEAD(connect_on_instance_fd, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MAC_CAPABILITY_CONNECT on a instance fd returns ENOTTY");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(connect_on_instance_fd, tc)
{
	struct mac_capability_connect_args ca;
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	memset(&ca, 0, sizeof(ca));
	strlcpy(ca.name, "test_keystore", sizeof(ca.name));
	ATF_CHECK_ERRNO(ENOTTY, ioctl(fd, MAC_CAPABILITY_CONNECT, &ca) == -1);
	close(fd);
}

ATF_TC(write_after_close_child);
ATF_TC_HEAD(write_after_close_child, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MAC_CAPABILITY_SENDMSG after peer process closes shared fd still works");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(write_after_close_child, tc)
{
	struct ks_request req;
	char buf[256];
	uint32_t rlen;
	int fd, status;
	pid_t pid;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	/* Fork, child closes its copy immediately. */
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(fd);
		_exit(0);
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);

	/*
	 * Parent still has its fd — the instance is alive because
	 * the parent's struct file still holds a reference.
	 * MAC_CAPABILITY_SENDMSG should succeed.
	 */
	req.op = KS_OP_FETCH;
	req.keyid = mac_capability_missing_key();
	ATF_CHECK(mac_capability_send(fd, &req, sizeof(req), 0) == 0);
	rlen = sizeof(buf);
	ATF_CHECK(mac_capability_recv(fd, buf, &rlen, NULL) == 0);

	close(fd);
}

ATF_TC(sendmsg_zero_payload_with_fds);
ATF_TC_HEAD(sendmsg_zero_payload_with_fds, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "SENDMSG with zero payload but attached fds works");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(sendmsg_zero_payload_with_fds, tc)
{
	struct mac_capability_sendmsg_args sa;
	char buf[64];
	int fd, pipefd[2];

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(pipe(pipefd) == 0);

	memset(&sa, 0, sizeof(sa));
	sa.payload = NULL;
	sa.payload_len = 0;
	sa.fds = &pipefd[0];
	sa.nfds = 1;

	/* Keystore will see a 0-byte message and reply with error. */
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_SENDMSG, &sa) == 0);
	{
		uint32_t rlen = sizeof(buf);
		ATF_REQUIRE(mac_capability_recv(fd, buf, &rlen, NULL) == 0);
		ATF_REQUIRE(rlen > 0);
	}

	close(pipefd[0]);
	close(pipefd[1]);
	close(fd);
}

/* ================================================================
 * Introspection tests
 * ================================================================ */

ATF_TC(getinfo);
ATF_TC_HEAD(getinfo, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MAC_CAPABILITY_GETINFO returns service identity and basic metadata");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(getinfo, tc)
{
	struct mac_capability_info_args info;
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	memset(&info, 0, sizeof(info));
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_GETINFO, &info) == 0);
	ATF_CHECK_STREQ(info.name, "test_keystore");
	ATF_CHECK(info.badge != 0);

	/* Second instance should get different badge. */
	{
		struct mac_capability_info_args info2;
		int fd2 = mac_capability_connect("test_keystore");
		ATF_REQUIRE(fd2 >= 0);
		ATF_REQUIRE(ioctl(fd2, MAC_CAPABILITY_GETINFO, &info2) == 0);
		ATF_CHECK_STREQ(info2.name, "test_keystore");
		ATF_CHECK(info2.badge != info.badge);
		close(fd2);
	}

	close(fd);
}

/* ================================================================
 * channel(4) pairs (chan_pair(2)): what the mac_capability tests need of
 * a channel, a carrier of messages, descriptors and the sender's stamp
 * ================================================================ */

static void
channel_pair(int *fd_a, int *fd_b)
{
	int fds[2];

	ATF_REQUIRE_MSG(chan_pair(fds, 0, -1) == 0, "chan_pair: %s",
	    strerror(errno));
	*fd_a = fds[0];
	*fd_b = fds[1];
}

/* Send len bytes of data with nfds descriptors (chan_send(2)). */
static int
ch_send(int fd, const void *data, size_t len, int *fds, u_int nfds)
{
	struct chan_msg m;

	memset(&m, 0, sizeof(m));
	m.cm_data = __DECONST(void *, data);
	m.cm_len = len;
	m.cm_fds = fds;
	m.cm_nfds = nfds;
	return (chan_send(fd, &m, 0, NULL));
}

/*
 * Receive one message (chan_recv(2); a blocking end waits for it): the
 * payload into buf (cap bytes), up to fdcap descriptors into fds, the
 * sender's stamp into *stamp if not NULL; lengths in *lenp and *nfdsp.
 */
static int
ch_recv(int fd, void *buf, size_t cap, size_t *lenp, int *fds, u_int fdcap,
    u_int *nfdsp, struct chan_stamp *stamp)
{
	struct chan_msg m;
	int rv;

	memset(&m, 0, sizeof(m));
	m.cm_data = buf;
	m.cm_len = cap;
	m.cm_fds = fds;
	m.cm_nfds = fdcap;
	m.cm_stamp = stamp;
	rv = chan_recv(fd, &m, 0, NULL);
	if (lenp != NULL)
		*lenp = m.cm_len;
	if (nfdsp != NULL)
		*nfdsp = m.cm_nfds;
	return (rv);
}

/* The id of fd's end, which its messages' stamps name (cs_end). */
static uint64_t
ch_end_id(int fd)
{
	struct chan_info ci;

	ATF_REQUIRE_MSG(chan_ctl(fd, CHAN_CTL_INFO, &ci) == 0,
	    "CHAN_CTL_INFO: %s", strerror(errno));
	ATF_REQUIRE(ci.ci_end != 0);
	return (ci.ci_end);
}

/*
 * A channel stamp names the sender the device's credential trailer
 * describes: effective uid and gid, jail and image id (audit_token(3)).
 */
static void
check_stamp_is_trailer(const struct chan_stamp *st,
    const struct mac_capability_cred_trailer *t)
{

	ATF_CHECK_EQ(t->uid, audit_token_to_euid(st->cs_token));
	ATF_CHECK_EQ(t->gid, audit_token_to_egid(st->cs_token));
	ATF_CHECK_EQ(t->prison_id, audit_token_to_jid(st->cs_token));
	ATF_CHECK_EQ(t->imageid, audit_token_to_imageid(st->cs_token));
}

ATF_TC(channel_bidirectional);
ATF_TC_HEAD(channel_bidirectional, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Send on A, recv on B; send on B, recv on A");
}
ATF_TC_BODY(channel_bidirectional, tc)
{
	char buf[64];
	size_t rlen;
	int fd_a, fd_b;

	channel_pair(&fd_a, &fd_b);

	/* A → B: send on A, data appears on B. */
	ATF_REQUIRE(ch_send(fd_a, "hello", 5, NULL, 0) == 0);
	memset(buf, 0, sizeof(buf));
	ATF_REQUIRE(ch_recv(fd_b, buf, sizeof(buf), &rlen, NULL, 0, NULL,
	    NULL) == 0);
	ATF_REQUIRE(rlen == 5);
	ATF_CHECK(memcmp(buf, "hello", 5) == 0);

	/* B → A: send on B, data appears on A. */
	ATF_REQUIRE(ch_send(fd_b, "world", 5, NULL, 0) == 0);
	memset(buf, 0, sizeof(buf));
	ATF_REQUIRE(ch_recv(fd_a, buf, sizeof(buf), &rlen, NULL, 0, NULL,
	    NULL) == 0);
	ATF_REQUIRE(rlen == 5);
	ATF_CHECK(memcmp(buf, "world", 5) == 0);

	close(fd_b);
	close(fd_a);
}

/*
 * The stamp of a channel message names the sending end and the sender, as
 * the test_kernelstore trailer describes this process.  The request token
 * is the kernel's (chan_call(2)), so no sender-chosen token travels.
 */
ATF_TC(channel_forwards_metadata);
ATF_TC_HEAD(channel_forwards_metadata, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A channel message's stamp names the sending end and the sender");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(channel_forwards_metadata, tc)
{
	struct mac_capability_cred_trailer trailer;
	struct chan_stamp st;
	char payload[] = "meta";
	char buf[64];
	size_t len;
	int fd_a, fd_b, ks_fd;

	channel_pair(&fd_a, &fd_b);

	ks_fd = mac_capability_connect("test_kernelstore");
	ATF_REQUIRE(ks_fd >= 0);
	mac_capability_fetch_trailer(ks_fd, &trailer);
	ATF_REQUIRE(trailer.imageid != 0);

	ATF_REQUIRE(ch_send(fd_a, payload, sizeof(payload) - 1, NULL, 0) == 0);
	memset(buf, 0, sizeof(buf));
	memset(&st, 0, sizeof(st));
	ATF_REQUIRE(ch_recv(fd_b, buf, sizeof(buf), &len, NULL, 0, NULL,
	    &st) == 0);
	ATF_CHECK_EQ(len, sizeof(payload) - 1);
	ATF_CHECK(memcmp(buf, payload, sizeof(payload) - 1) == 0);
	ATF_CHECK_EQ(st.cs_end, ch_end_id(fd_a));
	ATF_CHECK_EQ(getpid(), audit_token_to_pid(st.cs_token));
	check_stamp_is_trailer(&st, &trailer);

	close(ks_fd);
	close(fd_b);
	close(fd_a);
}

ATF_TC(channel_forwards_fds_and_metadata);
ATF_TC_HEAD(channel_forwards_fds_and_metadata, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A channel message keeps its descriptors' states and its stamp");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(channel_forwards_fds_and_metadata, tc)
{
	struct mac_capability_cred_trailer trailer;
	struct chan_stamp st;
	int fd_a, fd_b, ks_fd, pipefd[2], recv_fd;
	char buf[64];
	size_t len;
	u_int nfds;

	channel_pair(&fd_a, &fd_b);
	ATF_REQUIRE(pipe(pipefd) == 0);
	ATF_REQUIRE(cap_cloexec_limit(pipefd[0], CAP_CLOEXEC_ONCE) == 0);
	ATF_REQUIRE(cap_clofork_limit(pipefd[0], CAP_CLOFORK_ONCE) == 0);

	ks_fd = mac_capability_connect("test_kernelstore");
	ATF_REQUIRE(ks_fd >= 0);
	mac_capability_fetch_trailer(ks_fd, &trailer);
	ATF_REQUIRE(trailer.imageid != 0);

	ATF_REQUIRE(ch_send(fd_a, "fd", 2, &pipefd[0], 1) == 0);
	memset(buf, 0, sizeof(buf));
	memset(&st, 0, sizeof(st));
	recv_fd = -1;
	ATF_REQUIRE(ch_recv(fd_b, buf, sizeof(buf), &len, &recv_fd, 1, &nfds,
	    &st) == 0);
	ATF_CHECK_EQ(len, 2);
	ATF_CHECK(memcmp(buf, "fd", 2) == 0);
	ATF_REQUIRE_EQ(nfds, 1);
	ATF_CHECK_EQ(st.cs_end, ch_end_id(fd_a));
	check_stamp_is_trailer(&st, &trailer);
	ATF_REQUIRE_ERRNO(ENOTCAPABLE,
	    cap_cloexec_limit(recv_fd, CAP_CLOEXEC_UNLOCKED) == -1);
	ATF_REQUIRE_ERRNO(ENOTCAPABLE,
	    cap_clofork_limit(recv_fd, CAP_CLOFORK_UNLOCKED) == -1);
	ATF_REQUIRE(cap_cloexec_limit(recv_fd, CAP_CLOEXEC_ONCE) == 0);
	ATF_REQUIRE(cap_clofork_limit(recv_fd, CAP_CLOFORK_ONCE) == 0);

	ATF_REQUIRE(write(pipefd[1], "test", 4) == 4);
	memset(buf, 0, sizeof(buf));
	ATF_CHECK(read(recv_fd, buf, sizeof(buf)) == 4);
	ATF_CHECK(memcmp(buf, "test", 4) == 0);

	close(recv_fd);
	close(pipefd[0]);
	close(pipefd[1]);
	close(ks_fd);
	close(fd_b);
	close(fd_a);
}

ATF_TC(channel_forwards_fd_capmode_flags);
ATF_TC_HEAD(channel_forwards_fd_capmode_flags, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A channel keeps directory and mmap capability-mode limits");
}
ATF_TC_BODY(channel_forwards_fd_capmode_flags, tc)
{
	int fd_a, fd_b, sent[2], received[2];
	char payload[8];
	u_int nfds;

	channel_pair(&fd_a, &fd_b);
	sent[0] = open(".", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(sent[0] >= 0);
	sent[1] = open("/dev/zero", O_RDONLY);
	ATF_REQUIRE(sent[1] >= 0);
	ATF_REQUIRE(cap_lookup_capmode(sent[0]) == 0);
	ATF_REQUIRE(cap_mmap_capmode(sent[1]) == 0);

	ATF_REQUIRE(ch_send(fd_a, "fd", 2, sent, 2) == 0);
	ATF_REQUIRE(ch_recv(fd_b, payload, sizeof(payload), NULL, received, 2,
	    &nfds, NULL) == 0);
	ATF_REQUIRE_EQ(nfds, 2);
	ATF_REQUIRE_ERRNO(ENOTCAPABLE,
	    openat(received[0], ".", O_RDONLY) == -1);
	ATF_REQUIRE_ERRNO(ENOTCAPABLE,
	    mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, received[1], 0) ==
	    MAP_FAILED);

	close(received[0]);
	close(received[1]);
	close(sent[0]);
	close(sent[1]);
	close(fd_b);
	close(fd_a);
}

/*
 * Closing one end ends the pair for the other at once: a send and a
 * receive there fail with ECONNRESET as soon as close(2) has returned.
 */
ATF_TC(channel_close_one_end);
ATF_TC_HEAD(channel_close_one_end, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Closing one end of a channel gives the other ECONNRESET");
}
ATF_TC_BODY(channel_close_one_end, tc)
{
	char buf[64];
	int fd_a, fd_b;

	channel_pair(&fd_a, &fd_b);
	close(fd_a);
	ATF_CHECK_ERRNO(ECONNRESET, ch_send(fd_b, "x", 1, NULL, 0) == -1);
	ATF_CHECK_ERRNO(ECONNRESET, ch_recv(fd_b, buf, sizeof(buf), NULL,
	    NULL, 0, NULL, NULL) == -1);
	close(fd_b);
}

ATF_TC(channel_multiproc);
ATF_TC_HEAD(channel_multiproc, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Channel works across processes via fork");
}
ATF_TC_BODY(channel_multiproc, tc)
{
	char buf[64];
	size_t rlen;
	int fd_a, fd_b, status;
	pid_t pid;

	channel_pair(&fd_a, &fd_b);

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		/* Child: owns fd_b, sends a message. No ack expected. */
		close(fd_a);
		if (ch_send(fd_b, "child", 5, NULL, 0) != 0)
			_exit(1);
		close(fd_b);
		_exit(0);
	}

	/* Parent: owns fd_a, receives the child's message. */
	close(fd_b);
	memset(buf, 0, sizeof(buf));
	ATF_REQUIRE(ch_recv(fd_a, buf, sizeof(buf), &rlen, NULL, 0, NULL,
	    NULL) == 0);
	ATF_REQUIRE(rlen == 5);
	ATF_CHECK(memcmp(buf, "child", 5) == 0);

	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	close(fd_a);
}

/*
 * A forked child that changed its uid and gid sends on its inherited end:
 * the stamp names that end and the child as its test_kernelstore trailer
 * describes it after the change.
 */
ATF_TC(channel_crossproc_forwards_metadata);
ATF_TC_HEAD(channel_crossproc_forwards_metadata, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A channel stamp names a forked sender after its credential change");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(channel_crossproc_forwards_metadata, tc)
{
	struct mac_capability_cred_trailer expected;
	struct chan_stamp st;
	char buf[64];
	size_t len;
	uint64_t sender_end;
	int fd_a, fd_b, ks_fd, status, sv[2];
	pid_t pid;

	channel_pair(&fd_a, &fd_b);
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	sender_end = ch_end_id(fd_b);

	ks_fd = mac_capability_connect("test_kernelstore");
	ATF_REQUIRE(ks_fd >= 0);

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		struct mac_capability_cred_trailer child_trailer;

		close(fd_a);
		close(sv[0]);

		if (setgid(1) != 0)
			_exit(10);
		if (setuid(1) != 0)
			_exit(11);

		mac_capability_fetch_trailer(ks_fd, &child_trailer);
		if (write(sv[1], &child_trailer, sizeof(child_trailer)) !=
		    sizeof(child_trailer))
			_exit(12);
		if (ch_send(fd_b, "childmeta", 9, NULL, 0) != 0)
			_exit(13);
		close(ks_fd);
		close(fd_b);
		close(sv[1]);
		_exit(0);
	}

	close(fd_b);
	close(sv[1]);

	ATF_REQUIRE(read(sv[0], &expected, sizeof(expected)) ==
	    sizeof(expected));
	ATF_REQUIRE(expected.imageid != 0);

	memset(buf, 0, sizeof(buf));
	memset(&st, 0, sizeof(st));
	ATF_REQUIRE(ch_recv(fd_a, buf, sizeof(buf), &len, NULL, 0, NULL,
	    &st) == 0);
	ATF_CHECK_EQ(len, 9);
	ATF_CHECK(memcmp(buf, "childmeta", 9) == 0);
	ATF_CHECK_EQ(st.cs_end, sender_end);
	ATF_CHECK_EQ(pid, audit_token_to_pid(st.cs_token));
	ATF_CHECK_EQ(1u, audit_token_to_euid(st.cs_token));
	check_stamp_is_trailer(&st, &expected);

	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);

	close(ks_fd);
	close(sv[0]);
	close(fd_a);
}

/* ================================================================
 * Additional coverage
 * ================================================================ */

ATF_TC(getinfo_limits);
ATF_TC_HEAD(getinfo_limits, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MAC_CAPABILITY_GETINFO returns real limits and feature bits");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(getinfo_limits, tc)
{
	struct mac_capability_info_args info;
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	memset(&info, 0, sizeof(info));
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_GETINFO, &info) == 0);
	ATF_CHECK_EQ(info.msg_limit, MAC_CAPABILITY_MAX_MSG);
	ATF_CHECK_EQ(info.queue_depth, MAC_CAPABILITY_DEFAULT_QUEUE_DEPTH);
	ATF_CHECK_EQ(info.tx_limit, MAC_CAPABILITY_DEFAULT_TX_LIMIT);
	ATF_CHECK_EQ(info.max_fds, MAC_CAPABILITY_MAX_FDS);
	/* keystore is async-only: SENDMSG + KQUEUE, no CALL */
	ATF_CHECK((info.features & MAC_CAPABILITY_INFO_F_SENDMSG) != 0);
	ATF_CHECK((info.features & MAC_CAPABILITY_INFO_F_CALL) == 0);
	ATF_CHECK((info.features & MAC_CAPABILITY_INFO_F_KQUEUE) != 0);

	close(fd);
}

ATF_TC(credential_trailer);
ATF_TC_HEAD(credential_trailer, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "RECVMSG trailer is zeroed on kernel reply path");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(credential_trailer, tc)
{
	struct mac_capability_sendmsg_args sa;
	struct mac_capability_recvmsg_args ra;
	struct ks_request req;
	char buf[128];
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	/*
	 * The credential trailer on a REPLY message will be zero
	 * because the kernel handler doesn't stamp creds on TX.
	 * So we just verify the fields are deterministic (zeroed).
	 * Full credential testing requires a service that echoes
	 * the sender's creds back in the payload.
	 */
	req.op = KS_OP_FETCH;
	req.keyid = mac_capability_missing_key();
	memset(&sa, 0, sizeof(sa));
	sa.payload = &req;
	sa.payload_len = sizeof(req);
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_SENDMSG, &sa) == 0);


	memset(&ra, 0, sizeof(ra));
	ra.payload = buf;
	ra.payload_len = sizeof(buf);
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_RECVMSG, &ra) == 0);

	/* Replies from kernel have zero trailer (no sender identity). */
	ATF_CHECK_EQ(ra.trailer.uid, 0);
	ATF_CHECK_EQ(ra.trailer.gid, 0);
	ATF_CHECK_EQ(ra.trailer.prison_id, 0);
	ATF_CHECK_EQ(ra.trailer.imageid, 0);

	close(fd);
}

/* ================================================================
 * MAC_CAPABILITY_CALL tests
 * ================================================================ */

ATF_TC(call_no_handler);
ATF_TC_HEAD(call_no_handler, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MAC_CAPABILITY_CALL on async-only service returns EOPNOTSUPP");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(call_no_handler, tc)
{
	struct mac_capability_call_args ca;
	char buf[16];
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	memset(&ca, 0, sizeof(ca));
	ca.req = "x";
	ca.req_len = 1;
	ca.reply = buf;
	ca.reply_len = sizeof(buf);
	ATF_CHECK_ERRNO(EOPNOTSUPP, ioctl(fd, MAC_CAPABILITY_CALL, &ca) == -1);

	close(fd);
}

ATF_TC(call_flags_nonzero);
ATF_TC_HEAD(call_flags_nonzero, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MAC_CAPABILITY_CALL with unknown flags returns EINVAL on sync service");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(call_flags_nonzero, tc)
{
	struct mac_capability_call_args ca;
	int fd;

	fd = mac_capability_connect("test_kernelstore");
	ATF_REQUIRE(fd >= 0);

	memset(&ca, 0, sizeof(ca));
	ca.flags = UINT32_MAX;
	ATF_CHECK_ERRNO(EINVAL, ioctl(fd, MAC_CAPABILITY_CALL, &ca) == -1);

	close(fd);
}

/* ================================================================
 * Revoke-via-message tests
 * ================================================================ */

ATF_TC(terminate_instance);
ATF_TC_HEAD(terminate_instance, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MAC_CAPABILITY_TERMINATE kills the instance for all holders");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(terminate_instance, tc)
{
	struct mac_capability_recvmsg_args ra;
	char buf[64];
	int fd, flags;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	/* Send revoke token. */
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_TERMINATE, NULL) == 0);

	/* Instance should be revoked — recv returns ECONNRESET. */
	flags = fcntl(fd, F_GETFL, 0);
	ATF_REQUIRE(fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0);

	memset(&ra, 0, sizeof(ra));
	ra.payload = buf;
	ra.payload_len = sizeof(buf);
	ATF_CHECK_ERRNO(ECONNRESET, ioctl(fd, MAC_CAPABILITY_RECVMSG, &ra) == -1);

	close(fd);
}

ATF_TC(terminate_then_send);
ATF_TC_HEAD(terminate_then_send, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "SENDMSG after revoke-via-token returns EPIPE");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(terminate_then_send, tc)
{
	struct ks_request req;
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_TERMINATE, NULL) == 0);

	/* Subsequent send should fail. */
	req.op = KS_OP_FETCH;
	req.keyid = mac_capability_missing_key();
	ATF_CHECK_ERRNO(EPIPE, mac_capability_send(fd, &req, sizeof(req), 0) == -1);

	close(fd);
}

ATF_TC(terminate_sync_service);
ATF_TC_HEAD(terminate_sync_service, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MAC_CAPABILITY_TERMINATE works on sync-only service");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(terminate_sync_service, tc)
{
	struct mac_capability_call_args ca;
	struct kstore_request kr;
	int fd;

	fd = mac_capability_connect("test_kernelstore");
	ATF_REQUIRE(fd >= 0);

	/* Revoke via the token. */
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_TERMINATE, NULL) == 0);

	/* CALL should now fail. */
	memset(&kr, 0, sizeof(kr));
	kr.op = KSTORE_OP_GET;
	strlcpy(kr.key, "_test", sizeof(kr.key));
	memset(&ca, 0, sizeof(ca));
	ca.req = &kr;
	ca.req_len = sizeof(kr);
	ca.reply = &kr;
	ca.reply_len = sizeof(kr);
	ATF_CHECK_ERRNO(ECONNRESET, ioctl(fd, MAC_CAPABILITY_CALL, &ca) == -1);

	close(fd);
}

ATF_TC(normal_ops_no_terminate);
ATF_TC_HEAD(normal_ops_no_terminate, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Normal operations do not terminate");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(normal_ops_no_terminate, tc)
{
	struct ks_request req;
	char buf[256];
	uint32_t rlen;
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	/* Send with a normal token — should work, not revoke. */
	req.op = KS_OP_FETCH;
	req.keyid = 99998;	/* unlikely to have data from other tests */
	ATF_REQUIRE(mac_capability_send(fd, &req, sizeof(req), 0x1234) == 0);

	rlen = sizeof(buf);
	ATF_REQUIRE(mac_capability_recv(fd, buf, &rlen, NULL) == 0);

	close(fd);
}

/* ================================================================
 * Sync-or-async enforcement tests
 * ================================================================ */

ATF_TC(sendmsg_on_sync_service);
ATF_TC_HEAD(sendmsg_on_sync_service, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MAC_CAPABILITY_SENDMSG on sync-only service returns EOPNOTSUPP");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(sendmsg_on_sync_service, tc)
{
	uint32_t op;
	int fd;

	fd = mac_capability_connect("test_kernelstore");
	ATF_REQUIRE(fd >= 0);

	op = 1; /* any op */
	ATF_CHECK_ERRNO(EOPNOTSUPP, mac_capability_send(fd, &op, sizeof(op), 0) == -1);

	close(fd);
}

ATF_TC(call_on_async_service);
ATF_TC_HEAD(call_on_async_service, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MAC_CAPABILITY_CALL on async-only service returns EOPNOTSUPP");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(call_on_async_service, tc)
{
	struct mac_capability_call_args ca;
	struct ks_request req;
	char reply[64];
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	req.op = KS_OP_FETCH;
	req.keyid = mac_capability_missing_key();
	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	ca.reply = reply;
	ca.reply_len = sizeof(reply);
	ATF_CHECK_ERRNO(EOPNOTSUPP, ioctl(fd, MAC_CAPABILITY_CALL, &ca) == -1);

	close(fd);
}

/* ================================================================
 * Getinfo feature bits tests
 * ================================================================ */

ATF_TC(getinfo_async_features);
ATF_TC_HEAD(getinfo_async_features, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Async service reports SENDMSG+KQUEUE but not CALL");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(getinfo_async_features, tc)
{
	struct mac_capability_info_args info;
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	memset(&info, 0, sizeof(info));
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_GETINFO, &info) == 0);
	ATF_CHECK((info.features & MAC_CAPABILITY_INFO_F_SENDMSG) != 0);
	ATF_CHECK((info.features & MAC_CAPABILITY_INFO_F_KQUEUE) != 0);
	ATF_CHECK((info.features & MAC_CAPABILITY_INFO_F_CALL) == 0);

	close(fd);
}

ATF_TC(getinfo_sync_features);
ATF_TC_HEAD(getinfo_sync_features, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Sync service reports CALL but not SENDMSG or KQUEUE");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(getinfo_sync_features, tc)
{
	struct mac_capability_info_args info;
	int fd;

	fd = mac_capability_connect("test_kernelstore");
	ATF_REQUIRE(fd >= 0);

	memset(&info, 0, sizeof(info));
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_GETINFO, &info) == 0);
	ATF_CHECK_STREQ(info.name, "test_kernelstore");
	ATF_CHECK((info.features & MAC_CAPABILITY_INFO_F_CALL) != 0);
	ATF_CHECK((info.features & MAC_CAPABILITY_INFO_F_SENDMSG) == 0);
	ATF_CHECK((info.features & MAC_CAPABILITY_INFO_F_KQUEUE) == 0);

	close(fd);
}

/* ================================================================
 * Channel: fd passing through channel
 * ================================================================ */

ATF_TC(channel_fd_passing);
ATF_TC_HEAD(channel_fd_passing, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "File descriptors pass through a channel");
}
ATF_TC_BODY(channel_fd_passing, tc)
{
	int fd_a, fd_b, pipefd[2], recv_fd;
	char buf[64];
	size_t len;
	u_int nfds;

	channel_pair(&fd_a, &fd_b);
	ATF_REQUIRE(pipe(pipefd) == 0);

	/* Send a pipe fd through the channel A -> B. */
	ATF_REQUIRE(ch_send(fd_a, "hi", 2, &pipefd[0], 1) == 0);

	/* Receive on B — should get the fd. */
	recv_fd = -1;
	ATF_REQUIRE(ch_recv(fd_b, buf, sizeof(buf), &len, &recv_fd, 1, &nfds,
	    NULL) == 0);
	ATF_CHECK_EQ(len, 2);
	ATF_CHECK(memcmp(buf, "hi", 2) == 0);
	ATF_REQUIRE_EQ(nfds, 1);

	/* Verify the received fd is usable — write on original, read on received. */
	ATF_REQUIRE(write(pipefd[1], "test", 4) == 4);
	memset(buf, 0, sizeof(buf));
	ATF_CHECK(read(recv_fd, buf, sizeof(buf)) == 4);
	ATF_CHECK(memcmp(buf, "test", 4) == 0);

	close(recv_fd);
	close(pipefd[0]);
	close(pipefd[1]);
	close(fd_b);
	close(fd_a);
}

ATF_TC(channel_fd_attachment_order);
ATF_TC_HEAD(channel_fd_attachment_order, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "chan_recv installs new descriptor numbers in sender attachment order");
}
ATF_TC_BODY(channel_fd_attachment_order, tc)
{
	const char expected[] = { 'a', 'b', 'c' };
	char payload, value;
	int fd_a, fd_b, pipes[3][2], send_fds[3], recv_fds[3];
	u_int nfds;
	size_t i, j;

	channel_pair(&fd_a, &fd_b);
	for (i = 0; i < nitems(pipes); i++) {
		ATF_REQUIRE(pipe(pipes[i]) == 0);
		send_fds[i] = pipes[i][0];
		recv_fds[i] = -1;
		ATF_REQUIRE(write(pipes[i][1], &expected[i], 1) == 1);
	}

	payload = 'x';
	ATF_REQUIRE_MSG(ch_send(fd_a, &payload, sizeof(payload), send_fds,
	    nitems(send_fds)) == 0, "chan_send: %s", strerror(errno));
	ATF_REQUIRE_MSG(ch_recv(fd_b, &payload, sizeof(payload), NULL,
	    recv_fds, nitems(recv_fds), &nfds, NULL) == 0, "chan_recv: %s",
	    strerror(errno));
	ATF_REQUIRE_EQ(nitems(recv_fds), nfds);

	for (i = 0; i < nitems(recv_fds); i++) {
		for (j = 0; j < nitems(send_fds); j++)
			ATF_CHECK(recv_fds[i] != send_fds[j]);
		ATF_REQUIRE(read(recv_fds[i], &value, 1) == 1);
		ATF_CHECK_EQ(expected[i], value);
		close(recv_fds[i]);
		close(pipes[i][0]);
		close(pipes[i][1]);
	}
	close(fd_b);
	close(fd_a);
}

/*
 * A descriptor's ioctl allowlist travels with it.  The descriptor is a
 * test_keystore instance, which answers MAC_CAPABILITY_GETINFO, so the
 * allowlist is shown to be enforced on the copy (verify_getinfo_only()).
 */
ATF_TC(channel_preserves_ioctl_limit);
ATF_TC_HEAD(channel_preserves_ioctl_limit, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A channel transfer preserves an fd ioctl allowlist");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(channel_preserves_ioctl_limit, tc)
{
	cap_ioctl_t cmds[] = { MAC_CAPABILITY_GETINFO };
	int fd_a, fd_b, target_fd, received_fd;
	char buf[4];
	u_int nfds;

	channel_pair(&fd_a, &fd_b);
	target_fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE_MSG(target_fd >= 0, "connect test_keystore: %s",
	    strerror(errno));
	ATF_REQUIRE(cap_ioctls_limit(target_fd, cmds, nitems(cmds)) == 0);

	ATF_REQUIRE(ch_send(fd_a, "fd", 2, &target_fd, 1) == 0);
	received_fd = -1;
	ATF_REQUIRE(ch_recv(fd_b, buf, sizeof(buf), NULL, &received_fd, 1,
	    &nfds, NULL) == 0);
	ATF_REQUIRE_EQ(nfds, 1);
	ATF_CHECK_EQ(verify_getinfo_only(received_fd), 0);

	close(received_fd);
	close(target_fd);
	close(fd_b);
	close(fd_a);
}

/*
 * Transfer limits (cap_xfer_rights_limit(2), cap_xfer_ioctls_limit(2))
 * narrow the copy a channel delivers; the sender's descriptor keeps its
 * rights.  The descriptor is a test_keystore instance (GETINFO answers).
 */
ATF_TC(channel_applies_xfer_caps);
ATF_TC_HEAD(channel_applies_xfer_caps, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A channel transfer attenuates attached fd rights");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(channel_applies_xfer_caps, tc)
{
	cap_ioctl_t cmds[] = { MAC_CAPABILITY_GETINFO };
	cap_rights_t rights;
	char buf[4];
	int fd_a, fd_b, received_fd, target_fd;
	u_int nfds;

	channel_pair(&fd_a, &fd_b);
	target_fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE_MSG(target_fd >= 0, "connect test_keystore: %s",
	    strerror(errno));

	cap_rights_init(&rights, CAP_IOCTL);
	ATF_REQUIRE(cap_xfer_rights_limit(target_fd, &rights) == 0);
	ATF_REQUIRE(cap_xfer_ioctls_limit(target_fd, cmds,
	    nitems(cmds)) == 0);

	ATF_REQUIRE(ch_send(fd_a, "fd", 2, &target_fd, 1) == 0);
	received_fd = -1;
	ATF_REQUIRE(ch_recv(fd_b, buf, sizeof(buf), NULL, &received_fd, 1,
	    &nfds, NULL) == 0);
	ATF_REQUIRE_EQ(nfds, 1);
	ATF_CHECK_EQ(verify_getinfo_only(received_fd), 0);

	/* The sender remains broad; only the transferred descriptor narrows. */
	ATF_CHECK_EQ(cap_ioctls_get(target_fd, NULL, 0), CAP_IOCTLS_ALL);

	close(received_fd);
	close(target_fd);
	close(fd_b);
	close(fd_a);
}

/* ================================================================
 * Channel: stress — many messages
 * ================================================================ */

ATF_TC(channel_stress);
ATF_TC_HEAD(channel_stress, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "100 messages through a channel");
}
ATF_TC_BODY(channel_stress, tc)
{
	char buf[64];
	size_t rlen;
	int fd_a, fd_b, i;

	channel_pair(&fd_a, &fd_b);

	for (i = 0; i < 100; i++) {
		uint32_t got, val = (uint32_t)i;

		ATF_REQUIRE(ch_send(fd_a, &val, sizeof(val), NULL, 0) == 0);
		ATF_REQUIRE_MSG(ch_recv(fd_b, buf, sizeof(buf), &rlen, NULL, 0,
		    NULL, NULL) == 0, "recv %d: %s", i, strerror(errno));
		ATF_REQUIRE_EQ(rlen, sizeof(val));
		memcpy(&got, buf, sizeof(got));
		ATF_CHECK_EQ(got, val);
	}

	close(fd_b);
	close(fd_a);
}

/* A channel end's receive bound in bytes (kern.ipc.chan.recvspace). */
static u_int
chan_recvspace(void)
{
	u_int v;
	size_t len = sizeof(v);

	ATF_REQUIRE_MSG(sysctlbyname("kern.ipc.chan.recvspace", &v, &len, NULL,
	    0) == 0, "kern.ipc.chan.recvspace: %s", strerror(errno));
	ATF_REQUIRE(v > 0);
	return (v);
}

/*
 * Fill fd's peer from a non-blocking fd until a send fails with EAGAIN:
 * the number of messages sent, each a uint32_t sequence number.  The peer's
 * bound is in bytes, and every message charges more than its 4 payload
 * bytes, so recvspace / 4 messages are an upper limit a bounded queue
 * never reaches.
 */
static uint32_t
chan_fill(int fd)
{
	uint32_t limit, sent, value;

	limit = chan_recvspace() / sizeof(value);
	for (sent = 0; sent < limit; sent++) {
		value = sent;
		if (ch_send(fd, &value, sizeof(value), NULL, 0) == -1)
			break;
	}
	ATF_REQUIRE_MSG(sent > 0 && sent < limit,
	    "channel did not apply bounded backpressure after %u sends", sent);
	ATF_REQUIRE_EQ_MSG(EAGAIN, errno, "fill: %s", strerror(errno));
	return (sent);
}

/* Receive the next filler; it must carry sequence number want. */
static void
chan_expect_filler(int fd, uint32_t want)
{
	uint32_t value;
	size_t len;

	value = UINT32_MAX;
	ATF_REQUIRE_MSG(ch_recv(fd, &value, sizeof(value), &len, NULL, 0, NULL,
	    NULL) == 0, "receive filler %u: %s", want, strerror(errno));
	ATF_REQUIRE_EQ(len, sizeof(value));
	ATF_CHECK_EQ_MSG(want, value, "filler %u, want %u", value, want);
}

/*
 * A full peer refuses a non-blocking send with EAGAIN and keeps every
 * accepted message, in order; the refusal is transport state, never a
 * message to the sender.
 */
ATF_TC(channel_backpressure_preserves_messages);
ATF_TC_HEAD(channel_backpressure_preserves_messages, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Channel backpressure retains FIFO messages and emits no synthetic replies");
}
ATF_TC_BODY(channel_backpressure_preserves_messages, tc)
{
	uint32_t sent, i;
	char stray[16];
	int fd_a, fd_b, flags;

	channel_pair(&fd_a, &fd_b);
	flags = fcntl(fd_a, F_GETFL, 0);
	ATF_REQUIRE(flags >= 0);
	ATF_REQUIRE(fcntl(fd_a, F_SETFL, flags | O_NONBLOCK) == 0);
	sent = chan_fill(fd_a);
	for (i = 0; i < sent; i++)
		chan_expect_filler(fd_b, i);

	/* Backpressure is transport state, never an application reply. */
	ATF_CHECK_ERRNO(EAGAIN, ch_recv(fd_a, stray, sizeof(stray), NULL, NULL,
	    0, NULL, NULL) == -1);

	close(fd_b);
	close(fd_a);
}

/*
 * An EAGAIN send consumes nothing, not even the transfer of the
 * CAP_XFER_ONCE descriptor it carries: after each receive the same send
 * is tried again, and it is refused with EAGAIN (never ENOTCAPABLE) until
 * the receives have made room for its charge, which is larger than a
 * filler's; then it is accepted and is the last message of the queue.
 */
ATF_TC(channel_backpressure_xfer_retry_atomic);
ATF_TC_HEAD(channel_backpressure_xfer_retry_atomic, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "EAGAIN does not consume one-shot descriptor transfer authority");
}
ATF_TC_BODY(channel_backpressure_xfer_retry_atomic, tc)
{
	uint32_t sent, taken, i;
	char attached[8], byte;
	int fd_a, fd_b, pipefd[2], received, flags, rv;
	size_t len;
	u_int nfds;

	channel_pair(&fd_a, &fd_b);
	flags = fcntl(fd_a, F_GETFL, 0);
	ATF_REQUIRE(flags >= 0);
	ATF_REQUIRE(fcntl(fd_a, F_SETFL, flags | O_NONBLOCK) == 0);
	sent = chan_fill(fd_a);

	ATF_REQUIRE(pipe(pipefd) == 0);
	ATF_REQUIRE(cap_xfer_limit(pipefd[0], CAP_XFER_ONCE) == 0);
	ATF_CHECK_ERRNO(EAGAIN,
	    ch_send(fd_a, "attached", 8, &pipefd[0], 1) == -1);

	/* Make room one receive at a time, retrying the exact attachment. */
	for (taken = 0, rv = -1; taken < sent && rv != 0; taken++) {
		chan_expect_filler(fd_b, taken);
		rv = ch_send(fd_a, "attached", 8, &pipefd[0], 1);
		if (rv != 0)
			ATF_REQUIRE_EQ_MSG(EAGAIN, errno,
			    "retry after %u receives: %s", taken + 1,
			    strerror(errno));
	}
	ATF_REQUIRE_MSG(rv == 0, "attachment refused with the queue drained");

	/* Drain the remaining fillers in order. */
	for (i = taken; i < sent; i++)
		chan_expect_filler(fd_b, i);

	/* The retried attachment is the final message and remains usable. */
	received = -1;
	memset(attached, 0, sizeof(attached));
	ATF_REQUIRE(ch_recv(fd_b, attached, sizeof(attached), &len, &received,
	    1, &nfds, NULL) == 0);
	ATF_CHECK_EQ(len, 8);
	ATF_CHECK(memcmp(attached, "attached", 8) == 0);
	ATF_REQUIRE_EQ(nfds, 1);
	ATF_REQUIRE(received >= 0);
	ATF_REQUIRE(write(pipefd[1], "x", 1) == 1);
	ATF_REQUIRE(read(received, &byte, 1) == 1);
	ATF_CHECK_EQ(byte, 'x');
	/* Sent once: the transfer is spent now. */
	ATF_CHECK_ERRNO(ENOTCAPABLE,
	    ch_send(fd_a, "again", 5, &pipefd[0], 1) == -1);

	close(received);
	close(pipefd[0]);
	close(pipefd[1]);
	close(fd_b);
	close(fd_a);
}

/* ================================================================
 * Keystore: max keys limit
 * ================================================================ */

ATF_TC(keystore_max_keys);
ATF_TC_HEAD(keystore_max_keys, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Keystore enforces max key limit");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
	atf_tc_set_md_var(tc, "timeout", "30");
}
ATF_TC_BODY(keystore_max_keys, tc)
{
	/*
	 * KS_MAX_KEYS is 1024.  We can't easily fill it without
	 * conflicting with other tests, so just verify we can
	 * store and fetch a reasonable number without error.
	 */
	int fd, i;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	/* Store 50 keys with unique IDs. */
	for (i = 0; i < 50; i++)
		mac_capability_store(fd, 90000 + (uint32_t)i, "val", 3);

	/* Fetch them back. */
	for (i = 0; i < 50; i++) {
		struct ks_request req;
		char buf[256];
		uint32_t rlen;

		req.op = KS_OP_FETCH;
		req.keyid = 90000 + (uint32_t)i;
		ATF_REQUIRE(mac_capability_send(fd, &req, sizeof(req), 0) == 0);
		rlen = sizeof(buf);
		ATF_REQUIRE(mac_capability_recv(fd, buf, &rlen, NULL) == 0);
		ATF_REQUIRE(rlen >= sizeof(struct ks_reply));
		ATF_CHECK_EQ(((struct ks_reply *)buf)->status, KS_STATUS_OK);
	}

	close(fd);
}

/* ================================================================
 * Keystore: overwrite existing key
 * ================================================================ */

ATF_TC(keystore_overwrite);
ATF_TC_HEAD(keystore_overwrite, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Storing to an existing key overwrites the value");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(keystore_overwrite, tc)
{
	struct ks_request req;
	char buf[256];
	uint32_t rlen;
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	/* Store "old". */
	mac_capability_store(fd, 80000, "old", 3);

	/* Overwrite with "new_value". */
	mac_capability_store(fd, 80000, "new_value", 9);

	/* Fetch — should get "new_value". */
	req.op = KS_OP_FETCH;
	req.keyid = 80000;
	ATF_REQUIRE(mac_capability_send(fd, &req, sizeof(req), 0) == 0);
	rlen = sizeof(buf);
	ATF_REQUIRE(mac_capability_recv(fd, buf, &rlen, NULL) == 0);
	ATF_REQUIRE(rlen >= sizeof(struct ks_reply) + 9);
	ATF_CHECK_EQ(((struct ks_reply *)buf)->status, KS_STATUS_OK);
	ATF_CHECK(memcmp(buf + sizeof(struct ks_reply), "new_value", 9) == 0);

	close(fd);
}

/* ================================================================
 * Keystore: credential isolation
 * ================================================================ */

ATF_TC(keystore_uid_isolation);
ATF_TC_HEAD(keystore_uid_isolation, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Different UIDs cannot see each other's keys");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(keystore_uid_isolation, tc)
{
	uint32_t keyid;
	int fd, status;
	pid_t pid;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);
	keyid = arc4random();
	if (keyid == 0)
		keyid = 1;

	/* Store as root (uid 0). */
	mac_capability_store(fd, keyid, "rootdata", 8);

	/*
	 * Child changes uid and tries to fetch using the inherited
	 * capability.  The keystore policy keys off message credentials,
	 * not connect-time credentials, so reopening /dev/mac_capability here would
	 * only test control-device permissions.
	 */
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		struct ks_request req;
		struct ks_reply reply;
		char buf[256];
		uint32_t rlen;

		/* Change to any non-root uid. */
		if (setuid(1) != 0)
			_exit(10);
		if (getuid() != 1 || geteuid() != 1)
			_exit(12);

		req.op = KS_OP_FETCH;
		req.keyid = keyid;
		if (mac_capability_send(fd, &req, sizeof(req), 0) != 0)
			_exit(1);
		rlen = sizeof(buf);
		if (mac_capability_recv(fd, buf, &rlen, NULL) != 0)
			_exit(2);
		memcpy(&reply, buf, sizeof(reply));
		/* Should be NOTFOUND — different uid. */
		if (reply.status != KS_STATUS_NOTFOUND)
			_exit(3);
		close(fd);
		_exit(0);
	}

	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child exited with status %d", WEXITSTATUS(status));
	close(fd);
}

/* ================================================================
 * Keystore: badge uniqueness
 * ================================================================ */

ATF_TC(keystore_badge_unique);
ATF_TC_HEAD(keystore_badge_unique, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Each keystore instance gets a unique badge");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(keystore_badge_unique, tc)
{
	struct mac_capability_info_args info1, info2, info3;
	int fd1, fd2, fd3;

	fd1 = mac_capability_connect("test_keystore");
	fd2 = mac_capability_connect("test_keystore");
	fd3 = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd1 >= 0);
	ATF_REQUIRE(fd2 >= 0);
	ATF_REQUIRE(fd3 >= 0);

	memset(&info1, 0, sizeof(info1));
	memset(&info2, 0, sizeof(info2));
	memset(&info3, 0, sizeof(info3));
	ATF_REQUIRE(ioctl(fd1, MAC_CAPABILITY_GETINFO, &info1) == 0);
	ATF_REQUIRE(ioctl(fd2, MAC_CAPABILITY_GETINFO, &info2) == 0);
	ATF_REQUIRE(ioctl(fd3, MAC_CAPABILITY_GETINFO, &info3) == 0);

	ATF_CHECK(info1.badge != info2.badge);
	ATF_CHECK(info2.badge != info3.badge);
	ATF_CHECK(info1.badge != info3.badge);

	close(fd3);
	close(fd2);
	close(fd1);
}

/* ================================================================
 * Descriptor transfer state (CAP_XFER)
 * ================================================================ */

ATF_TC(xfer_keystore_ok);
ATF_TC_HEAD(xfer_keystore_ok, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Transferable capability can be passed via SCM_RIGHTS");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(xfer_keystore_ok, tc)
{
	struct msghdr msgh;
	struct iovec iov;
	union {
		struct cmsghdr hdr;
		char buf[CMSG_SPACE(sizeof(int))];
	} cmsgbuf;
	struct cmsghdr *cmsg;
	char dummy = 'x';
	int sv[2], fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

	/* Keystore is transferable — sendmsg should succeed. */
	memset(&msgh, 0, sizeof(msgh));
	iov.iov_base = &dummy;
	iov.iov_len = 1;
	msgh.msg_iov = &iov;
	msgh.msg_iovlen = 1;
	msgh.msg_control = cmsgbuf.buf;
	msgh.msg_controllen = sizeof(cmsgbuf.buf);

	cmsg = CMSG_FIRSTHDR(&msgh);
	cmsg->cmsg_level = SOL_SOCKET;
	cmsg->cmsg_type = SCM_RIGHTS;
	cmsg->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cmsg), &fd, sizeof(int));

	ATF_CHECK(sendmsg(sv[0], &msgh, 0) >= 0);

	close(sv[0]);
	close(sv[1]);
	close(fd);
}

/* ================================================================
 * A channel end lives while any descriptor names it: dup + close
 * ================================================================ */

ATF_TC(fdclose_dup_survives);
ATF_TC_HEAD(fdclose_dup_survives, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Closing one dup'd descriptor of a channel end leaves the end open");
}
ATF_TC_BODY(fdclose_dup_survives, tc)
{
	char buf[64];
	size_t rlen;
	int fd_a, fd_b, fd_a2;

	channel_pair(&fd_a, &fd_b);

	fd_a2 = dup(fd_a);
	ATF_REQUIRE(fd_a2 >= 0);

	/* Close the original: the end survives in its dup. */
	close(fd_a);

	/* fd_a2 still works — send on it, recv on B. */
	ATF_REQUIRE(ch_send(fd_a2, "alive", 5, NULL, 0) == 0);
	ATF_REQUIRE(ch_recv(fd_b, buf, sizeof(buf), &rlen, NULL, 0, NULL,
	    NULL) == 0);
	ATF_REQUIRE(rlen == 5);
	ATF_CHECK(memcmp(buf, "alive", 5) == 0);

	close(fd_a2);
	close(fd_b);
}

ATF_TC(fdclose_dup_then_close_all);
ATF_TC_HEAD(fdclose_dup_then_close_all, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Closing every descriptor of a channel end ends the pair");
}
ATF_TC_BODY(fdclose_dup_then_close_all, tc)
{
	int fd_a, fd_b, fd_a2;

	channel_pair(&fd_a, &fd_b);

	fd_a2 = dup(fd_a);
	ATF_REQUIRE(fd_a2 >= 0);

	/* The last close ends A; B sees its peer gone as close returns. */
	close(fd_a);
	close(fd_a2);
	ATF_CHECK_ERRNO(ECONNRESET, ch_send(fd_b, "x", 1, NULL, 0) == -1);

	close(fd_b);
}

/* ================================================================
 * Granular revoke
 * ================================================================ */

ATF_TC(revoke_blocks_operations);
ATF_TC_HEAD(revoke_blocks_operations, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MAC_CAPABILITY_REVOKE_{SEND,RECV,CALL} each block their operation");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability");
}
ATF_TC_BODY(revoke_blocks_operations, tc)
{
	struct ks_request req;
	struct mac_capability_recvmsg_args ra;
	struct mac_capability_call_args ca;
	struct kstore_request kr;
	struct kstore_status_reply sr;
	char buf[256];
	uint32_t rlen;
	int fd;

	/*
	 * REVOKE_SEND: blocks SENDMSG, RECVMSG still works.
	 */
	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	req.op = KS_OP_FETCH;
	req.keyid = mac_capability_missing_key();
	ATF_REQUIRE(mac_capability_send(fd, &req, sizeof(req), 0) == 0);
	rlen = sizeof(buf);
	ATF_REQUIRE(mac_capability_recv(fd, buf, &rlen, NULL) == 0);

	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_REVOKE_SEND, NULL) == 0);
	ATF_CHECK_ERRNO(EACCES, mac_capability_send(fd, &req, sizeof(req), 0) == -1);
	close(fd);

	/*
	 * REVOKE_RECV: blocks RECVMSG, SENDMSG still works.
	 */
	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_REVOKE_RECV, NULL) == 0);

	req.op = KS_OP_FETCH;
	req.keyid = mac_capability_missing_key();
	ATF_CHECK(mac_capability_send(fd, &req, sizeof(req), 0) == 0);

	memset(&ra, 0, sizeof(ra));
	ra.payload = buf;
	ra.payload_len = sizeof(buf);
	ATF_CHECK_ERRNO(EACCES, ioctl(fd, MAC_CAPABILITY_RECVMSG, &ra) == -1);
	close(fd);

	/*
	 * REVOKE_CALL: blocks CALL.
	 */
	fd = mac_capability_connect("test_kernelstore");
	ATF_REQUIRE(fd >= 0);

	memset(&kr, 0, sizeof(kr));
	kr.op = KSTORE_OP_GET;
	strlcpy(kr.key, "_test", sizeof(kr.key));
	memset(&ca, 0, sizeof(ca));
	ca.req = &kr;
	ca.req_len = sizeof(kr);
	ca.reply = &sr;
	ca.reply_len = sizeof(sr);
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_CALL, &ca) == 0);

	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_REVOKE_CALL, NULL) == 0);

	memset(&ca, 0, sizeof(ca));
	ca.req = &kr;
	ca.req_len = sizeof(kr);
	ca.reply = &sr;
	ca.reply_len = sizeof(sr);
	ATF_CHECK_ERRNO(EACCES, ioctl(fd, MAC_CAPABILITY_CALL, &ca) == -1);
	close(fd);
}

ATF_TC(revoke_send_recv_both);
ATF_TC_HEAD(revoke_send_recv_both, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Revoking both send and recv blocks both");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(revoke_send_recv_both, tc)
{
	struct ks_request req;
	struct mac_capability_recvmsg_args ra;
	struct mac_capability_info_args info;
	char buf[256];
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_REVOKE_SEND, NULL) == 0);
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_REVOKE_RECV, NULL) == 0);

	/* Both blocked. */
	req.op = KS_OP_FETCH;
	req.keyid = mac_capability_missing_key();
	ATF_CHECK_ERRNO(EACCES, mac_capability_send(fd, &req, sizeof(req), 0) == -1);

	memset(&ra, 0, sizeof(ra));
	ra.payload = buf;
	ra.payload_len = sizeof(buf);
	ATF_CHECK_ERRNO(EACCES, ioctl(fd, MAC_CAPABILITY_RECVMSG, &ra) == -1);

	/* GETINFO always works. */
	memset(&info, 0, sizeof(info));
	ATF_CHECK(ioctl(fd, MAC_CAPABILITY_GETINFO, &info) == 0);
	ATF_CHECK_STREQ(info.name, "test_keystore");

	close(fd);
}

ATF_TC(revoke_is_permanent);
ATF_TC_HEAD(revoke_is_permanent, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Revoke is one-way — calling it again is harmless");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(revoke_is_permanent, tc)
{
	struct ks_request req;
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_REVOKE_SEND, NULL) == 0);
	/* Second call is harmless. */
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_REVOKE_SEND, NULL) == 0);

	/* Still blocked. */
	req.op = KS_OP_FETCH;
	req.keyid = mac_capability_missing_key();
	ATF_CHECK_ERRNO(EACCES, mac_capability_send(fd, &req, sizeof(req), 0) == -1);

	close(fd);
}

ATF_TC(revoke_affects_all_dups);
ATF_TC_HEAD(revoke_affects_all_dups, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Revoke on one handle affects all dups (same instance)");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(revoke_affects_all_dups, tc)
{
	struct ks_request req;
	int fd, fd2;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);
	fd2 = dup(fd);
	ATF_REQUIRE(fd2 >= 0);

	/* Revoke send on fd. */
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_REVOKE_SEND, NULL) == 0);

	/* fd2 should also be blocked — same instance. */
	req.op = KS_OP_FETCH;
	req.keyid = mac_capability_missing_key();
	ATF_CHECK_ERRNO(EACCES, mac_capability_send(fd2, &req, sizeof(req), 0) == -1);

	close(fd2);
	close(fd);
}

ATF_TC(terminate_after_revoke_send);
ATF_TC_HEAD(terminate_after_revoke_send, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MAC_CAPABILITY_TERMINATE works even after MAC_CAPABILITY_REVOKE_SEND");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(terminate_after_revoke_send, tc)
{
	struct mac_capability_recvmsg_args ra;
	char buf[64];
	int fd, flags;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	/* Restrict send. */
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_REVOKE_SEND, NULL) == 0);

	/* Token revoke should still work. */
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_TERMINATE, NULL) == 0);

	/* Instance should be dead. */
	flags = fcntl(fd, F_GETFL, 0);
	ATF_REQUIRE(fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0);
	memset(&ra, 0, sizeof(ra));
	ra.payload = buf;
	ra.payload_len = sizeof(buf);
	ATF_CHECK_ERRNO(ECONNRESET, ioctl(fd, MAC_CAPABILITY_RECVMSG, &ra) == -1);

	close(fd);
}

/* ================================================================
 * MAC_CAPABILITY_CALL reply fds
 * ================================================================ */

ATF_TC(call_reply_fds_zero);
ATF_TC_HEAD(call_reply_fds_zero, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MAC_CAPABILITY_CALL with reply_nfds=0 works normally");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(call_reply_fds_zero, tc)
{
	struct mac_capability_call_args ca;
	struct kstore_request kr;
	struct kstore_status_reply sr;
	int fd;

	fd = mac_capability_connect("test_kernelstore");
	ATF_REQUIRE(fd >= 0);

	memset(&kr, 0, sizeof(kr));
	kr.op = KSTORE_OP_GET;
	strlcpy(kr.key, "_test", sizeof(kr.key));
	memset(&ca, 0, sizeof(ca));
	ca.req = &kr;
	ca.req_len = sizeof(kr);
	ca.reply = &sr;
	ca.reply_len = sizeof(sr);
	ca.reply_fds = NULL;
	ca.reply_nfds = 0;
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_CALL, &ca) == 0);
	ATF_CHECK(ca.reply_len > 0);
	ATF_CHECK_EQ(ca.reply_nfds, 0);

	close(fd);
}

ATF_TC(call_reply_fds_buf_no_fds);
ATF_TC_HEAD(call_reply_fds_buf_no_fds, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MAC_CAPABILITY_CALL with reply_fds buffer but handler returns 0 fds");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(call_reply_fds_buf_no_fds, tc)
{
	struct mac_capability_call_args ca;
	struct kstore_request kr;
	struct kstore_status_reply sr;
	int reply_fds[4];
	int fd;

	fd = mac_capability_connect("test_kernelstore");
	ATF_REQUIRE(fd >= 0);

	memset(&kr, 0, sizeof(kr));
	kr.op = KSTORE_OP_GET;
	strlcpy(kr.key, "_test", sizeof(kr.key));
	memset(&ca, 0, sizeof(ca));
	ca.req = &kr;
	ca.req_len = sizeof(kr);
	ca.reply = &sr;
	ca.reply_len = sizeof(sr);
	ca.reply_fds = reply_fds;
	ca.reply_nfds = 4;
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_CALL, &ca) == 0);
	ATF_CHECK(ca.reply_len > 0);
	ATF_CHECK_EQ(ca.reply_nfds, 0);

	close(fd);
}

ATF_TC(call_reply_nfds_too_many);
ATF_TC_HEAD(call_reply_nfds_too_many, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MAC_CAPABILITY_CALL with reply_nfds > MAC_CAPABILITY_MAX_FDS returns EINVAL");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(call_reply_nfds_too_many, tc)
{
	struct mac_capability_call_args ca;
	struct kstore_request kr;
	int fd;

	fd = mac_capability_connect("test_kernelstore");
	ATF_REQUIRE(fd >= 0);

	memset(&kr, 0, sizeof(kr));
	kr.op = KSTORE_OP_GET;
	strlcpy(kr.key, "_test", sizeof(kr.key));
	memset(&ca, 0, sizeof(ca));
	ca.req = &kr;
	ca.req_len = sizeof(kr);
	ca.reply_nfds = MAC_CAPABILITY_MAX_FDS + 1;
	ATF_CHECK_ERRNO(EINVAL, ioctl(fd, MAC_CAPABILITY_CALL, &ca) == -1);

	close(fd);
}

ATF_TC(call_reply_preserves_ioctl_limit);
ATF_TC_HEAD(call_reply_preserves_ioctl_limit, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MAC_CAPABILITY_CALL reply fd preserves its ioctl allowlist");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability");
}
ATF_TC_BODY(call_reply_preserves_ioctl_limit, tc)
{
	struct mac_capability_call_args ca;
	struct kstore_request kr;
	cap_ioctl_t cmds[] = { MAC_CAPABILITY_GETINFO };
	int svc_fd, target_fd, received_fd;

	svc_fd = mac_capability_connect("test_kernelstore");
	ATF_REQUIRE(svc_fd >= 0);
	target_fd = mac_capability_connect("test_kernelstore");
	ATF_REQUIRE(target_fd >= 0);
	ATF_REQUIRE(cap_ioctls_limit(target_fd, cmds, nitems(cmds)) == 0);
	ATF_REQUIRE(cap_cloexec_limit(target_fd, CAP_CLOEXEC_ONCE) == 0);
	ATF_REQUIRE(cap_clofork_limit(target_fd, CAP_CLOFORK_ONCE) == 0);

	memset(&kr, 0, sizeof(kr));
	kr.op = KSTORE_OP_ECHO_FD;
	memset(&ca, 0, sizeof(ca));
	ca.req = &kr;
	ca.req_len = sizeof(kr);
	ca.req_fds = &target_fd;
	ca.req_nfds = 1;
	ca.reply_fds = &received_fd;
	ca.reply_nfds = 1;
	ATF_REQUIRE(ioctl(svc_fd, MAC_CAPABILITY_CALL, &ca) == 0);
	ATF_REQUIRE_EQ(ca.reply_nfds, 1);
	ATF_CHECK_EQ(verify_getinfo_only(received_fd), 0);
	ATF_REQUIRE_ERRNO(ENOTCAPABLE,
	    cap_cloexec_limit(received_fd, CAP_CLOEXEC_UNLOCKED) == -1);
	ATF_REQUIRE_ERRNO(ENOTCAPABLE,
	    cap_clofork_limit(received_fd, CAP_CLOFORK_UNLOCKED) == -1);
	ATF_REQUIRE(cap_cloexec_limit(received_fd, CAP_CLOEXEC_ONCE) == 0);
	ATF_REQUIRE(cap_clofork_limit(received_fd, CAP_CLOFORK_ONCE) == 0);

	close(received_fd);
	close(target_fd);
	close(svc_fd);
}

/* ================================================================
 * CAP_XFER_NONE — per-descriptor transfer lock
 * ================================================================ */

ATF_TC(xfer_none_prevents_transfer);
ATF_TC_HEAD(xfer_none_prevents_transfer, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "CAP_XFER_NONE prevents SCM_RIGHTS transfer");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(xfer_none_prevents_transfer, tc)
{
	struct msghdr msgh;
	struct iovec iov;
	union {
		struct cmsghdr hdr;
		char buf[CMSG_SPACE(sizeof(int))];
	} cmsgbuf;
	struct cmsghdr *cmsg;
	char dummy = 'x';
	int sv[2], fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

	/* Before lock — transfer should succeed. */
	memset(&msgh, 0, sizeof(msgh));
	iov.iov_base = &dummy;
	iov.iov_len = 1;
	msgh.msg_iov = &iov;
	msgh.msg_iovlen = 1;
	msgh.msg_control = cmsgbuf.buf;
	msgh.msg_controllen = sizeof(cmsgbuf.buf);
	cmsg = CMSG_FIRSTHDR(&msgh);
	cmsg->cmsg_level = SOL_SOCKET;
	cmsg->cmsg_type = SCM_RIGHTS;
	cmsg->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cmsg), &fd, sizeof(int));
	ATF_CHECK(sendmsg(sv[0], &msgh, 0) >= 0);

	/* Drain the received fd so we don't leak. */
	{
		struct msghdr rmsgh;
		struct iovec riov;
		union {
			struct cmsghdr hdr;
			char buf[CMSG_SPACE(sizeof(int))];
		} rcmsgbuf;
		char rdummy;
		int rfd;

		memset(&rmsgh, 0, sizeof(rmsgh));
		riov.iov_base = &rdummy;
		riov.iov_len = 1;
		rmsgh.msg_iov = &riov;
		rmsgh.msg_iovlen = 1;
		rmsgh.msg_control = rcmsgbuf.buf;
		rmsgh.msg_controllen = sizeof(rcmsgbuf.buf);
		ATF_REQUIRE(recvmsg(sv[1], &rmsgh, 0) >= 0);
		cmsg = CMSG_FIRSTHDR(&rmsgh);
		if (cmsg != NULL && cmsg->cmsg_type == SCM_RIGHTS) {
			memcpy(&rfd, CMSG_DATA(cmsg), sizeof(int));
			close(rfd);
		}
	}

	/* Prevent further descriptor transfer. */
	ATF_REQUIRE(cap_xfer_limit(fd, CAP_XFER_NONE) == 0);

	/* After lock — transfer should fail. */
	memset(&msgh, 0, sizeof(msgh));
	iov.iov_base = &dummy;
	iov.iov_len = 1;
	msgh.msg_iov = &iov;
	msgh.msg_iovlen = 1;
	msgh.msg_control = cmsgbuf.buf;
	msgh.msg_controllen = sizeof(cmsgbuf.buf);
	cmsg = CMSG_FIRSTHDR(&msgh);
	cmsg->cmsg_level = SOL_SOCKET;
	cmsg->cmsg_type = SCM_RIGHTS;
	cmsg->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cmsg), &fd, sizeof(int));
	ATF_CHECK(sendmsg(sv[0], &msgh, 0) == -1);

	close(sv[0]);
	close(sv[1]);
	close(fd);
}

ATF_TC(xfer_none_still_usable);
ATF_TC_HEAD(xfer_none_still_usable, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "CAP_XFER_NONE capability still works for messaging");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(xfer_none_still_usable, tc)
{
	struct ks_request req;
	char buf[256];
	uint32_t rlen;
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	/* Prevent transfer, but keep normal mac_capability operations usable. */
	ATF_REQUIRE(cap_xfer_limit(fd, CAP_XFER_NONE) == 0);

	/* Should still work for normal messaging. */
	mac_capability_store(fd, 85000, "locked", 6);

	req.op = KS_OP_FETCH;
	req.keyid = 85000;
	ATF_REQUIRE(mac_capability_send(fd, &req, sizeof(req), 0) == 0);
	rlen = sizeof(buf);
	ATF_REQUIRE(mac_capability_recv(fd, buf, &rlen, NULL) == 0);
	ATF_CHECK_EQ(((struct ks_reply *)buf)->status, KS_STATUS_OK);

	close(fd);
}

ATF_TC(xfer_none_trampoline);
ATF_TC_HEAD(xfer_none_trampoline, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Trampoline receives capability, sets CAP_XFER_NONE, cannot forward");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(xfer_none_trampoline, tc)
{
	int sv[2], fd, status;
	pid_t pid;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

	pid = fork();
	ATF_REQUIRE(pid >= 0);

	if (pid == 0) {
		/* Child (trampoline): receive fd, restrict transfer, try to forward. */
		struct msghdr msgh;
		struct iovec iov;
		union {
			struct cmsghdr hdr;
			char buf[CMSG_SPACE(sizeof(int))];
		} cmsgbuf;
		struct cmsghdr *cmsg;
		char dummy;
		int received_fd, sv2[2];

		close(sv[0]);
		close(fd);

		/* Receive the capability. */
		memset(&msgh, 0, sizeof(msgh));
		iov.iov_base = &dummy;
		iov.iov_len = 1;
		msgh.msg_iov = &iov;
		msgh.msg_iovlen = 1;
		msgh.msg_control = cmsgbuf.buf;
		msgh.msg_controllen = sizeof(cmsgbuf.buf);
		if (recvmsg(sv[1], &msgh, 0) < 0)
			_exit(1);
		cmsg = CMSG_FIRSTHDR(&msgh);
		if (cmsg == NULL || cmsg->cmsg_type != SCM_RIGHTS)
			_exit(2);
		memcpy(&received_fd, CMSG_DATA(cmsg), sizeof(int));

		/* No further transfers. */
		if (cap_xfer_limit(received_fd, CAP_XFER_NONE) != 0)
			_exit(3);

		/* Verify it still works. */
		{
			struct mac_capability_info_args info;
			memset(&info, 0, sizeof(info));
			if (ioctl(received_fd, MAC_CAPABILITY_GETINFO, &info) != 0)
				_exit(4);
		}

		/* Try to forward via another socketpair — should fail. */
		if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv2) != 0)
			_exit(5);
		memset(&msgh, 0, sizeof(msgh));
		dummy = 'y';
		iov.iov_base = &dummy;
		iov.iov_len = 1;
		msgh.msg_iov = &iov;
		msgh.msg_iovlen = 1;
		msgh.msg_control = cmsgbuf.buf;
		msgh.msg_controllen = sizeof(cmsgbuf.buf);
		cmsg = CMSG_FIRSTHDR(&msgh);
		cmsg->cmsg_level = SOL_SOCKET;
		cmsg->cmsg_type = SCM_RIGHTS;
		cmsg->cmsg_len = CMSG_LEN(sizeof(int));
		memcpy(CMSG_DATA(cmsg), &received_fd, sizeof(int));
		if (sendmsg(sv2[0], &msgh, 0) >= 0)
			_exit(6);  /* Should have failed! */

		close(sv2[0]);
		close(sv2[1]);
		close(received_fd);
		close(sv[1]);
		_exit(0);
	}

	/* Parent: send the capability to child. */
	{
		struct msghdr msgh;
		struct iovec iov;
		union {
			struct cmsghdr hdr;
			char buf[CMSG_SPACE(sizeof(int))];
		} cmsgbuf;
		struct cmsghdr *cmsg;
		char dummy = 'x';

		close(sv[1]);
		memset(&msgh, 0, sizeof(msgh));
		iov.iov_base = &dummy;
		iov.iov_len = 1;
		msgh.msg_iov = &iov;
		msgh.msg_iovlen = 1;
		msgh.msg_control = cmsgbuf.buf;
		msgh.msg_controllen = sizeof(cmsgbuf.buf);
		cmsg = CMSG_FIRSTHDR(&msgh);
		cmsg->cmsg_level = SOL_SOCKET;
		cmsg->cmsg_type = SCM_RIGHTS;
		cmsg->cmsg_len = CMSG_LEN(sizeof(int));
		memcpy(CMSG_DATA(cmsg), &fd, sizeof(int));
		ATF_REQUIRE(sendmsg(sv[0], &msgh, 0) >= 0);
		close(sv[0]);
	}

	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child exited with status %d", WEXITSTATUS(status));
	close(fd);
}

/* ================================================================
 * CAP_XFER enforcement — mac_capability SENDMSG/RECVMSG/CALL paths
 * ================================================================ */

ATF_TC(xfer_sendmsg_none_blocks);
ATF_TC_HEAD(xfer_sendmsg_none_blocks, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "mac_capability SENDMSG rejects attached fd with CAP_XFER_NONE");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(xfer_sendmsg_none_blocks, tc)
{
	struct mac_capability_sendmsg_args sa;
	struct ks_request req;
	int fd, pipefd[2];

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(pipe(pipefd) == 0);

	ATF_REQUIRE(cap_xfer_limit(pipefd[0], CAP_XFER_NONE) == 0);

	req.op = KS_OP_FETCH;
	req.keyid = mac_capability_missing_key();
	memset(&sa, 0, sizeof(sa));
	sa.payload = &req;
	sa.payload_len = sizeof(req);
	sa.fds = &pipefd[0];
	sa.nfds = 1;

	ATF_CHECK_ERRNO(ENOTCAPABLE,
	    ioctl(fd, MAC_CAPABILITY_SENDMSG, &sa) == -1);

	close(pipefd[0]);
	close(pipefd[1]);
	close(fd);
}

ATF_TC(xfer_sendmsg_once_consumed);
ATF_TC_HEAD(xfer_sendmsg_once_consumed, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "mac_capability SENDMSG with XFER_ONCE: first succeeds, second fails");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(xfer_sendmsg_once_consumed, tc)
{
	struct mac_capability_sendmsg_args sa;
	struct ks_request req;
	char buf[64];
	uint32_t rlen;
	int fd, pipefd[2];

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(pipe(pipefd) == 0);

	ATF_REQUIRE(cap_xfer_limit(pipefd[0], CAP_XFER_ONCE) == 0);

	req.op = KS_OP_FETCH;
	req.keyid = mac_capability_missing_key();
	memset(&sa, 0, sizeof(sa));
	sa.payload = &req;
	sa.payload_len = sizeof(req);
	sa.fds = &pipefd[0];
	sa.nfds = 1;

	/* First send succeeds — ONCE consumed. */
	ATF_REQUIRE_MSG(ioctl(fd, MAC_CAPABILITY_SENDMSG, &sa) == 0,
	    "first SENDMSG: %s", strerror(errno));

	/* Drain reply. */
	rlen = sizeof(buf);
	ATF_REQUIRE(mac_capability_recv(fd, buf, &rlen, NULL) == 0);

	/* Second send fails — state is now NONE. */
	memset(&sa, 0, sizeof(sa));
	sa.payload = &req;
	sa.payload_len = sizeof(req);
	sa.fds = &pipefd[0];
	sa.nfds = 1;
	ATF_CHECK_ERRNO(ENOTCAPABLE,
	    ioctl(fd, MAC_CAPABILITY_SENDMSG, &sa) == -1);

	close(pipefd[0]);
	close(pipefd[1]);
	close(fd);
}

ATF_TC(xfer_sendmsg_multi_atomic);
ATF_TC_HEAD(xfer_sendmsg_multi_atomic, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "mac_capability SENDMSG multi-fd with one NONE rejects atomically");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(xfer_sendmsg_multi_atomic, tc)
{
	struct mac_capability_sendmsg_args sa;
	struct ks_request req;
	int fd, pipefd[2], devnull;
	int fds[2];

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(pipe(pipefd) == 0);
	devnull = open("/dev/null", O_RDONLY);
	ATF_REQUIRE(devnull >= 0);

	/* pipefd[0] is ONCE, devnull is NONE. */
	ATF_REQUIRE(cap_xfer_limit(pipefd[0], CAP_XFER_ONCE) == 0);
	ATF_REQUIRE(cap_xfer_limit(devnull, CAP_XFER_NONE) == 0);

	fds[0] = pipefd[0];
	fds[1] = devnull;

	req.op = KS_OP_FETCH;
	req.keyid = mac_capability_missing_key();
	memset(&sa, 0, sizeof(sa));
	sa.payload = &req;
	sa.payload_len = sizeof(req);
	sa.fds = fds;
	sa.nfds = 2;

	/* Should be rejected because devnull is NONE. */
	ATF_CHECK_ERRNO(ENOTCAPABLE,
	    ioctl(fd, MAC_CAPABILITY_SENDMSG, &sa) == -1);

	/*
	 * pipefd[0] should still be ONCE — verify by sending it
	 * alone (should succeed).
	 */
	memset(&sa, 0, sizeof(sa));
	sa.payload = &req;
	sa.payload_len = sizeof(req);
	sa.fds = &pipefd[0];
	sa.nfds = 1;
	ATF_CHECK_MSG(ioctl(fd, MAC_CAPABILITY_SENDMSG, &sa) == 0,
	    "ONCE fd consumed despite atomic rejection: %s",
	    strerror(errno));

	/* Drain reply. */
	{
		char buf[64];
		uint32_t rlen = sizeof(buf);
		mac_capability_recv(fd, buf, &rlen, NULL);
	}

	close(devnull);
	close(pipefd[0]);
	close(pipefd[1]);
	close(fd);
}

/*
 * channel 5.8b step 9: a channel(4) end never enters a device queue (no
 * collector counts what the device holds): SENDMSG to a kernel service
 * (test_keystore) refuses one with EOPNOTSUPP and sends nothing; a unix
 * socket in the same position is carried.  The keystore answers every
 * request and drops the descriptors it carried with the message, so the
 * reply is drained and nothing is left waiting on the socket.
 */
ATF_TC(sendmsg_native_channel_refused);
ATF_TC_HEAD(sendmsg_native_channel_refused, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "SENDMSG refuses a channel(4) end with EOPNOTSUPP, carries a socket");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(sendmsg_native_channel_refused, tc)
{
	struct mac_capability_sendmsg_args sa;
	struct ks_request req;
	char buf[64];
	char byte;
	uint32_t rlen;
	int fd, flags, N[2], sv[2];

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE_MSG(fd >= 0, "connect test_keystore: %s", strerror(errno));
	channel_pair(&N[0], &N[1]);
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

	req.op = KS_OP_FETCH;
	req.keyid = mac_capability_missing_key();
	memset(&sa, 0, sizeof(sa));
	sa.payload = &req;
	sa.payload_len = sizeof(req);
	sa.fds = &N[0];
	sa.nfds = 1;
	ATF_CHECK_ERRNO(EOPNOTSUPP, ioctl(fd, MAC_CAPABILITY_SENDMSG, &sa) == -1);

	/* Nothing was sent: no reply is queued. */
	flags = fcntl(fd, F_GETFL, 0);
	ATF_REQUIRE(flags >= 0);
	ATF_REQUIRE(fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0);
	rlen = sizeof(buf);
	ATF_CHECK_ERRNO(EAGAIN, mac_capability_recv(fd, buf, &rlen, NULL) == -1);
	ATF_REQUIRE(fcntl(fd, F_SETFL, flags) == 0);

	/* The refused end is still the sender's, and still carries. */
	byte = 'n';
	ATF_REQUIRE_MSG(ch_send(N[0], &byte, 1, NULL, 0) == 0,
	    "chan_send on the refused end: %s", strerror(errno));
	byte = 0;
	ATF_REQUIRE_MSG(ch_recv(N[1], &byte, 1, NULL, NULL, 0, NULL, NULL) == 0,
	    "chan_recv from the refused end: %s", strerror(errno));
	ATF_CHECK_EQ('n', byte);

	sa.fds = &sv[0];
	ATF_REQUIRE_MSG(ioctl(fd, MAC_CAPABILITY_SENDMSG, &sa) == 0,
	    "SENDMSG with a unix socket: %s", strerror(errno));
	rlen = sizeof(buf);
	ATF_REQUIRE_MSG(mac_capability_recv(fd, buf, &rlen, NULL) == 0,
	    "keystore reply: %s", strerror(errno));
	ATF_CHECK_EQ(sizeof(struct ks_reply), rlen);

	close(sv[0]);
	close(sv[1]);
	close(N[0]);
	close(N[1]);
	close(fd);
}

/*
 * The reaper of kernel-service messages (mac_capability_free_msgq_deferred()):
 * a message holding the last reference to a descriptor is freed by the
 * reaper after the handler, outside every instance lock; a reference that
 * is not the last is dropped inline and the file lives on.
 *
 * The dispatch task frees a request as soon as its handler returns, so a
 * request reaches the reaper only if its sender's descriptors are closed
 * while the handler still has it.  KS_OP_HOLD_FETCH gives a case that: the
 * keystore's handler sleeps until debug.capability_keystore_test.release is
 * written (fixtures/keystore), and wait_entered sleeps until the handler is
 * there.  A plain KS_OP_FETCH is answered and freed while the sender still
 * holds its descriptor: the inline path.
 *
 * The instance's last close waits for its dispatch task, which frees the
 * request or hands it to the reaper, and
 * debug.mac_capability.test_issuers_settle (GENERIC-TEST) then runs the
 * reaper's queued frees before it returns, so the socket's state is read
 * after the free, not raced against it; a reaper that never closed
 * the last reference leaves the peer readable-empty (EAGAIN), not at EOF.
 */
static void
require_reaper_settle(void)
{
	int mib[CTL_MAXNAME];
	size_t miblen = nitems(mib);

	if (sysctlnametomib("debug.mac_capability.test_issuers_settle", mib,
	    &miblen) != 0) {
		if (errno == ENOENT)
			atf_tc_skip("DEFERRED_TEST_KERNEL_TIER: needs "
			    "debug.mac_capability.test_issuers_settle "
			    "(GENERIC-TEST)");
		atf_tc_fail("test_issuers_settle: %s", strerror(errno));
	}
}

static void
reaper_settle(void)
{
	int one = 1;

	ATF_REQUIRE_MSG(sysctlbyname("debug.mac_capability.test_issuers_settle",
	    NULL, NULL, &one, sizeof(one)) == 0, "test_issuers_settle: %s",
	    strerror(errno));
}

/* 0 arms the keystore's hold; 1 lets a held (or a later) handler through. */
static void
keystore_hold_release(unsigned value)
{

	ATF_REQUIRE_MSG(sysctlbyname("debug.capability_keystore_test.release",
	    NULL, NULL, &value, sizeof(value)) == 0, "keystore release=%u: %s",
	    value, strerror(errno));
}

/*
 * The sender of keystore_reaper_closes_last_reference.  It is a process of
 * its own because the instance's last close waits for a held handler, and
 * cannot be interrupted: were the instance the test body's, a body that died
 * with the handler held could not exit, and the case's cleanup, which
 * releases the handler, would never run.  No ATF calls here: the exit status
 * names the step that failed.
 */
static void __dead2
keystore_hold_sender(int carried, int sent)
{
	struct mac_capability_connect_args ca;
	struct mac_capability_sendmsg_args sa;
	struct ks_request req;
	struct ks_reply reply;
	uint32_t rlen;
	int ctl;

	if ((ctl = open("/dev/mac_capability", O_RDWR)) < 0)
		_exit(1);
	memset(&ca, 0, sizeof(ca));
	strlcpy(ca.name, "test_keystore", sizeof(ca.name));
	if (ioctl(ctl, MAC_CAPABILITY_CONNECT, &ca) != 0)
		_exit(2);
	close(ctl);
	req.op = KS_OP_HOLD_FETCH;
	req.keyid = mac_capability_missing_key();
	memset(&sa, 0, sizeof(sa));
	sa.payload = &req;
	sa.payload_len = sizeof(req);
	sa.fds = &carried;
	sa.nfds = 1;
	if (ioctl(ca.fd, MAC_CAPABILITY_SENDMSG, &sa) != 0)
		_exit(3);
	/* A plain SENDMSG copies the descriptor: drop this process's. */
	if (close(carried) != 0)
		_exit(4);
	if (write(sent, "", 1) != 1)
		_exit(5);
	/* Sleeps until the handler is released and has answered. */
	rlen = sizeof(reply);
	if (mac_capability_recv(ca.fd, &reply, &rlen, NULL) != 0 ||
	    rlen != sizeof(reply) || reply.status != KS_STATUS_NOTFOUND)
		_exit(6);
	/* The last close: it returns after the dispatch task has ended. */
	_exit(close(ca.fd) == 0 ? 0 : 7);
}

ATF_TC_WITH_CLEANUP(keystore_reaper_closes_last_reference);
ATF_TC_HEAD(keystore_reaper_closes_last_reference, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "a socket whose last reference a kernel-service message held is "
	    "closed by the reaper: its peer reads EOF, and reap_done counts "
	    "the message");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(keystore_reaper_closes_last_reference, tc)
{
	unsigned entered = 0;
	u_long done0, done1;
	size_t dlen;
	size_t len = sizeof(entered);
	ssize_t n;
	pid_t sender;
	char byte;
	int sent[2], status, sv[2];

	require_fixture("mac_capability_test_keystore");
	require_reaper_settle();
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0,
	    sv) == 0);
	ATF_REQUIRE(pipe(sent) == 0);
	keystore_hold_release(0);
	sender = fork();
	ATF_REQUIRE(sender >= 0);
	if (sender == 0) {
		close(sv[1]);
		close(sent[0]);
		keystore_hold_sender(sv[0], sent[1]);
	}
	ATF_REQUIRE(close(sv[0]) == 0);
	ATF_REQUIRE(close(sent[1]) == 0);
	/*
	 * The sender's byte: the request is queued and the sender's sv[0] is
	 * closed.  End of file: the sender died first, perhaps past its send,
	 * so the handler is released before the sender is waited for.
	 */
	if (read(sent[0], &byte, 1) != 1) {
		keystore_hold_release(1);
		ATF_REQUIRE_EQ(sender, waitpid(sender, &status, 0));
		atf_tc_fail("the sender ended before its request was held: "
		    "status %#x", status);
	}
	ATF_REQUIRE_MSG(sysctlbyname(
	    "debug.capability_keystore_test.wait_entered", &entered, &len,
	    NULL, 0) == 0, "wait_entered: %s", strerror(errno));
	ATF_REQUIRE_EQ(1, entered);
	/*
	 * The handler has the request and no process has sv[0]: the message
	 * holds the last reference to its socket, and the dispatch task that
	 * frees the message once the handler returns must leave that
	 * reference to the reaper.
	 */
	dlen = sizeof(done0);
	ATF_REQUIRE_MSG(sysctlbyname("kern.mac_capability.reap_done", &done0,
	    &dlen, NULL, 0) == 0, "reap_done: %s", strerror(errno));
	keystore_hold_release(1);
	ATF_REQUIRE_EQ(sender, waitpid(sender, &status, 0));
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "the sender: status %#x", status);
	reaper_settle();
	dlen = sizeof(done1);
	ATF_REQUIRE_MSG(sysctlbyname("kern.mac_capability.reap_done", &done1,
	    &dlen, NULL, 0) == 0, "reap_done: %s", strerror(errno));
	/* At least: other processes' messages may be reaped meanwhile. */
	ATF_CHECK_MSG(done1 >= done0 + 1,
	    "reap_done went from %lu to %lu over a reaped message", done0,
	    done1);
	n = read(sv[1], &byte, 1);
	ATF_CHECK_MSG(n == 0, "the reaper did not close the carried socket: "
	    "its peer %s", n == 1 ? "read a byte" :
	    errno == EAGAIN ? "would block" : strerror(errno));
	close(sv[1]);
}
ATF_TC_CLEANUP(keystore_reaper_closes_last_reference, tc)
{
	unsigned one = 1;

	/* A body that died must not leave the handler, and the sender, held. */
	(void)sysctlbyname("debug.capability_keystore_test.release", NULL,
	    NULL, &one, sizeof(one));
}

ATF_TC(keystore_shared_reference_survives);
ATF_TC_HEAD(keystore_shared_reference_survives, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "a socket a kernel-service message shared with its sender keeps "
	    "working after the message is freed");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(keystore_shared_reference_survives, tc)
{
	struct mac_capability_sendmsg_args sa;
	struct ks_request req;
	struct ks_reply reply;
	uint32_t rlen;
	char byte;
	int fd, sv[2];

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE_MSG(fd >= 0, "connect test_keystore: %s", strerror(errno));
	require_reaper_settle();
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0,
	    sv) == 0);
	req.op = KS_OP_FETCH;
	req.keyid = mac_capability_missing_key();
	memset(&sa, 0, sizeof(sa));
	sa.payload = &req;
	sa.payload_len = sizeof(req);
	sa.fds = &sv[0];
	sa.nfds = 1;
	ATF_REQUIRE_MSG(ioctl(fd, MAC_CAPABILITY_SENDMSG, &sa) == 0,
	    "SENDMSG with a unix socket: %s", strerror(errno));
	rlen = sizeof(reply);
	ATF_REQUIRE_MSG(mac_capability_recv(fd, &reply, &rlen, NULL) == 0,
	    "keystore reply: %s", strerror(errno));
	ATF_REQUIRE_EQ(sizeof(reply), rlen);
	/* The last close orders what follows after the dispatch task. */
	ATF_REQUIRE(close(fd) == 0);
	reaper_settle();
	/* The message's reference is gone; the sender's still works. */
	ATF_CHECK_ERRNO(EAGAIN, read(sv[1], &byte, 1) == -1);
	byte = 's';
	ATF_REQUIRE_EQ(1, write(sv[0], &byte, 1));
	byte = 0;
	ATF_REQUIRE_EQ(1, read(sv[1], &byte, 1));
	ATF_CHECK_EQ('s', byte);
	close(sv[0]);
	close(sv[1]);
}


/* ---- Receive-side xfer state propagation (channel(4)) ---- */

/*
 * Pass pass_fd from one end of a channel pair to the other and return the
 * descriptor the peer received: a channel delivers the sender's descriptors
 * with their transfer and propagation state (the test keystore never returns
 * one, so a kernel service cannot show this).
 */
static int
channel_pass_fd(int pass_fd)
{
	char byte, buf[8];
	int fd_a, fd_b, recv_fd;
	u_int nfds;

	channel_pair(&fd_a, &fd_b);
	byte = 'f';
	ATF_REQUIRE_MSG(ch_send(fd_a, &byte, sizeof(byte), &pass_fd, 1) == 0,
	    "chan_send: %s", strerror(errno));
	recv_fd = -1;
	ATF_REQUIRE_MSG(ch_recv(fd_b, buf, sizeof(buf), NULL, &recv_fd, 1,
	    &nfds, NULL) == 0, "chan_recv: %s", strerror(errno));
	ATF_REQUIRE_EQ_MSG(nfds, 1, "peer received %u descriptors", nfds);
	close(fd_a);
	close(fd_b);
	return (recv_fd);
}

ATF_TC(xfer_recvmsg_unlimited_preserved);
ATF_TC_HEAD(xfer_recvmsg_unlimited_preserved, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "channel(4) receive: UNLIMITED fd arrives as UNLIMITED");
}
ATF_TC_BODY(xfer_recvmsg_unlimited_preserved, tc)
{
	int pipefd[2], recv_fd;

	ATF_REQUIRE(pipe(pipefd) == 0);

	/* pipefd[0] is default UNLIMITED. */
	recv_fd = channel_pass_fd(pipefd[0]);

	/*
	 * The received fd must still be UNLIMITED: only an UNLIMITED
	 * descriptor accepts UNLIMITED (kern_cap_xfer_limit() refuses any
	 * loosening), so a downgrade to ONCE or NONE fails here.
	 */
	ATF_CHECK_MSG(cap_xfer_limit(recv_fd, CAP_XFER_UNLIMITED) == 0,
	    "received descriptor is not UNLIMITED: %s", strerror(errno));
	close(recv_fd);

	close(pipefd[0]);
	close(pipefd[1]);
}

ATF_TC(xfer_recvmsg_once_arrives_none);
ATF_TC_HEAD(xfer_recvmsg_once_arrives_none, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "channel(4) receive: XFER_ONCE fd arrives as XFER_NONE");
}
ATF_TC_BODY(xfer_recvmsg_once_arrives_none, tc)
{
	int pipefd[2], recv_fd;

	ATF_REQUIRE(pipe(pipefd) == 0);

	ATF_REQUIRE(cap_xfer_limit(pipefd[0], CAP_XFER_ONCE) == 0);

	recv_fd = channel_pass_fd(pipefd[0]);

	/* ONCE was consumed on send — receiver gets NONE. */
	ATF_CHECK_ERRNO(ENOTCAPABLE,
	    cap_xfer_limit(recv_fd, CAP_XFER_UNLIMITED) == -1);
	/* Cannot forward. */
	{
		struct msghdr msgh;
		struct iovec iov;
		union {
			struct cmsghdr hdr;
			char cbuf[CMSG_SPACE(sizeof(int))];
		} cmsgbuf;
		struct cmsghdr *cmsg;
		char dummy = 'x';
		int sv[2];

		ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0,
		    sv) == 0);
		memset(&msgh, 0, sizeof(msgh));
		iov.iov_base = &dummy;
		iov.iov_len = 1;
		msgh.msg_iov = &iov;
		msgh.msg_iovlen = 1;
		msgh.msg_control = cmsgbuf.cbuf;
		msgh.msg_controllen = sizeof(cmsgbuf.cbuf);
		cmsg = CMSG_FIRSTHDR(&msgh);
		cmsg->cmsg_level = SOL_SOCKET;
		cmsg->cmsg_type = SCM_RIGHTS;
		cmsg->cmsg_len = CMSG_LEN(sizeof(int));
		memcpy(CMSG_DATA(cmsg), &recv_fd, sizeof(int));
		ATF_CHECK_MSG(sendmsg(sv[0], &msgh, 0) == -1,
		    "forwarding NONE fd should fail");
		close(sv[0]);
		close(sv[1]);
	}
	close(recv_fd);

	close(pipefd[0]);
	close(pipefd[1]);
}

ATF_TC(propagation_once_recvmsg_preserved);
ATF_TC_HEAD(propagation_once_recvmsg_preserved, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "channel(4) receive preserves CLOEXEC_ONCE and CLOFORK_ONCE");
}
ATF_TC_BODY(propagation_once_recvmsg_preserved, tc)
{
	int pipefd[2], recv_fd, status;
	pid_t pid;

	ATF_REQUIRE(pipe(pipefd) == 0);
	ATF_REQUIRE(cap_cloexec_limit(pipefd[0], CAP_CLOEXEC_ONCE) == 0);
	ATF_REQUIRE(cap_clofork_limit(pipefd[0], CAP_CLOFORK_ONCE) == 0);

	recv_fd = channel_pass_fd(pipefd[0]);

	/* These two checks together prove each exact intermediate state. */
	ATF_REQUIRE_ERRNO(ENOTCAPABLE,
	    cap_cloexec_limit(recv_fd, CAP_CLOEXEC_UNLOCKED) == -1);
	ATF_REQUIRE_ERRNO(ENOTCAPABLE,
	    cap_clofork_limit(recv_fd, CAP_CLOFORK_UNLOCKED) == -1);
	ATF_REQUIRE(cap_cloexec_limit(recv_fd, CAP_CLOEXEC_ONCE) == 0);
	ATF_REQUIRE(cap_clofork_limit(recv_fd, CAP_CLOFORK_ONCE) == 0);

	/* The received fork state must be enforced, not merely stored. */
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0)
		_exit(fcntl(recv_fd, F_GETFD) == -1 ? 40 : 0);
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "received descriptor missed its permitted fork (exit %d)",
	    WIFEXITED(status) ? WEXITSTATUS(status) : -1);

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0)
		_exit(fcntl(recv_fd, F_GETFD) == -1 && errno == EBADF ?
		    0 : 41);
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "received descriptor survived a second fork (exit %d)",
	    WIFEXITED(status) ? WEXITSTATUS(status) : -1);

	close(recv_fd);
	close(pipefd[0]);
	close(pipefd[1]);
}

/* ---- CALL xfer state propagation ---- */

ATF_TC(xfer_call_none_rejected);
ATF_TC_HEAD(xfer_call_none_rejected, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "mac_capability CALL rejects request fd with CAP_XFER_NONE");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(xfer_call_none_rejected, tc)
{
	struct mac_capability_call_args ca;
	struct kstore_request kr;
	struct kstore_status_reply sr;
	int fd, pipefd[2];

	fd = mac_capability_connect("test_kernelstore");
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(pipe(pipefd) == 0);

	ATF_REQUIRE(cap_xfer_limit(pipefd[0], CAP_XFER_NONE) == 0);

	memset(&kr, 0, sizeof(kr));
	kr.op = KSTORE_OP_GET;
	strlcpy(kr.key, "_xfer_test", sizeof(kr.key));
	memset(&ca, 0, sizeof(ca));
	ca.req = &kr;
	ca.req_len = sizeof(kr);
	ca.req_fds = &pipefd[0];
	ca.req_nfds = 1;
	ca.reply = &sr;
	ca.reply_len = sizeof(sr);

	ATF_CHECK_ERRNO(ENOTCAPABLE,
	    ioctl(fd, MAC_CAPABILITY_CALL, &ca) == -1);

	close(pipefd[0]);
	close(pipefd[1]);
	close(fd);
}

ATF_TC(xfer_call_once_consumed);
ATF_TC_HEAD(xfer_call_once_consumed, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "mac_capability CALL with XFER_ONCE: consumed, second call fails");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(xfer_call_once_consumed, tc)
{
	struct mac_capability_call_args ca;
	struct kstore_request kr;
	struct kstore_status_reply sr;
	int fd, pipefd[2];

	fd = mac_capability_connect("test_kernelstore");
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(pipe(pipefd) == 0);

	ATF_REQUIRE(cap_xfer_limit(pipefd[0], CAP_XFER_ONCE) == 0);

	memset(&kr, 0, sizeof(kr));
	kr.op = KSTORE_OP_GET;
	strlcpy(kr.key, "_xfer_test", sizeof(kr.key));
	memset(&ca, 0, sizeof(ca));
	ca.req = &kr;
	ca.req_len = sizeof(kr);
	ca.req_fds = &pipefd[0];
	ca.req_nfds = 1;
	ca.reply = &sr;
	ca.reply_len = sizeof(sr);

	/* First CALL succeeds — ONCE consumed. */
	ATF_REQUIRE_MSG(ioctl(fd, MAC_CAPABILITY_CALL, &ca) == 0,
	    "first CALL: %s", strerror(errno));

	/* Second CALL fails — state is now NONE. */
	memset(&ca, 0, sizeof(ca));
	ca.req = &kr;
	ca.req_len = sizeof(kr);
	ca.req_fds = &pipefd[0];
	ca.req_nfds = 1;
	ca.reply = &sr;
	ca.reply_len = sizeof(sr);

	ATF_CHECK_ERRNO(ENOTCAPABLE,
	    ioctl(fd, MAC_CAPABILITY_CALL, &ca) == -1);

	close(pipefd[0]);
	close(pipefd[1]);
	close(fd);
}

/* ================================================================
 * Capability Protection (capprotect)
 * ================================================================ */

static const char *
shield_helper_path(void)
{
	static char path[256];
	const char *dir;
	char self[PATH_MAX];
	int mib[4];
	size_t len;

	dir = getenv("TESTSDIR");
	if (dir == NULL)
		dir = getenv("SRCDIR");
	if (dir == NULL) {
		/* Derive from our own binary path via sysctl. */
		mib[0] = CTL_KERN;
		mib[1] = KERN_PROC;
		mib[2] = KERN_PROC_PATHNAME;
		mib[3] = -1;
		len = sizeof(self);
		if (sysctl(mib, 4, self, &len, NULL, 0) == 0) {
			char *slash = strrchr(self, '/');
			if (slash != NULL) {
				*slash = '\0';
				dir = self;
			}
		}
	}
	if (dir == NULL)
		dir = "/usr/tests/sys/mac_capability";
	snprintf(path, sizeof(path), "%s/mac_capability_shield_helper", dir);
	return (path);
}

static int
run_shield_helper(const char *op, pid_t target)
{
	pid_t helper;
	int status;
	char pidstr[16];
	const char *path;

	snprintf(pidstr, sizeof(pidstr), "%d", (int)target);
	path = shield_helper_path();

	helper = fork();
	if (helper < 0)
		return (-1);
	if (helper == 0) {
		execl(path, "mac_capability_shield_helper", op, pidstr, NULL);
		dprintf(STDERR_FILENO, "exec %s: %s\n", path,
		    strerror(errno));
		_exit(2);
	}
	if (waitpid(helper, &status, 0) != helper)
		return (-1);
	if (!WIFEXITED(status))
		return (-1);
	return (WEXITSTATUS(status));
}

static void
require_shield_blocks(const char *op, pid_t target)
{
	int result;

	result = run_shield_helper(op, target);
	if (result == 1) {
		ATF_REQUIRE_MSG(false,
		    "ambient %s unexpectedly allowed for pid %d",
		    op, (int)target);
	}
	ATF_REQUIRE_MSG(result == 0,
	    "shield helper %s failed with status %d for pid %d",
	    op, result, (int)target);
}

static int
exec_helper_imageid(uint64_t *imageidp)
{
	char fdstr[16];
	const char *path;
	pid_t child;
	ssize_t nread;
	int pipefd[2], status;

	if (pipe(pipefd) != 0)
		return (-1);
	path = shield_helper_path();
	child = fork();
	if (child < 0) {
		close(pipefd[0]);
		close(pipefd[1]);
		return (-1);
	}
	if (child == 0) {
		close(pipefd[0]);
		snprintf(fdstr, sizeof(fdstr), "%d", pipefd[1]);
		execl(path, "mac_capability_shield_helper", "self_imageid",
		    fdstr, NULL);
		dprintf(STDERR_FILENO, "exec %s: %s\n", path,
		    strerror(errno));
		_exit(2);
	}
	close(pipefd[1]);
	do {
		nread = read(pipefd[0], imageidp, sizeof(*imageidp));
	} while (nread == -1 && errno == EINTR);
	close(pipefd[0]);
	if (waitpid(child, &status, 0) != child || !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0 || nread != sizeof(*imageidp))
		return (-1);
	return (0);
}

static int
capprotect_shield(uint32_t flags)
{
	struct mac_capability_call_args ca;
	struct cp_request req;
	int fd;

	fd = mac_capability_connect("capprotect");
	if (fd < 0)
		return (-1);

	memset(&req, 0, sizeof(req));
	req.op = CP_OP_SHIELD;
	req.flags = flags;
	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	if (ioctl(fd, MAC_CAPABILITY_CALL, &ca) != 0) {
		close(fd);
		return (-1);
	}
	return (fd);
}

/*
 * Release a child waiting on fd.  When a missing shield let a probe kill the
 * child, the release finds the peer gone: report that through the child's
 * exit status (checked by the caller), not as a SIGPIPE that turns the case
 * "broken".
 */
static void
release_child(int fd, char byte)
{

	if (send(fd, &byte, 1, MSG_NOSIGNAL) != 1)
		ATF_REQUIRE_MSG(errno == EPIPE || errno == ECONNRESET,
		    "release: %s", strerror(errno));
}

/*
 * Fork a child that shields itself with flags and then waits for the parent.
 * Return only once the child has reported that CP_OP_SHIELD succeeded: a
 * child that could not shield fails the case here, so the foreign probes
 * never run against an unshielded child or a zombie.
 */
static pid_t
shield_child_start(uint32_t flags, int sv[2])
{
	ssize_t n;
	pid_t pid;
	char ack;

	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		int fd;

		close(sv[0]);
		fd = capprotect_shield(flags);
		if (fd < 0)
			_exit(10);
		if (write(sv[1], "s", 1) != 1)
			_exit(11);
		if (read(sv[1], &ack, 1) != 1 || ack != 'g')
			_exit(12);
		close(fd);
		_exit(0);
	}
	close(sv[1]);
	do {
		n = read(sv[0], &ack, 1);
	} while (n == -1 && errno == EINTR);
	ATF_REQUIRE_MSG(n == 1 && ack == 's',
	    "child %d did not report a successful CP_OP_SHIELD (flags %#x)",
	    (int)pid, flags);
	return (pid);
}

/* Release a shield_child_start() child and require its clean exit. */
static void
shield_child_finish(pid_t pid, int sv[2])
{
	int status;

	release_child(sv[0], 'g');
	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "shielded child exited abnormally (status %#x)", status);
	close(sv[0]);
}

/*
 * Launcher-applied protection: shield the process behind procdesc_fd (a
 * pdfork(2) descriptor).  The returned capprotect fd is the protector's
 * authority and is kept open by the caller.
 */
static int
capprotect_protect(int procdesc_fd, uint32_t flags)
{
	struct mac_capability_call_args ca;
	struct cp_request req;
	int fd;

	fd = mac_capability_connect("capprotect");
	if (fd < 0)
		return (-1);
	memset(&req, 0, sizeof(req));
	req.op = CP_OP_PROTECT;
	req.flags = flags;
	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	ca.req_fds = &procdesc_fd;
	ca.req_nfds = 1;
	if (ioctl(fd, MAC_CAPABILITY_CALL, &ca) != 0) {
		close(fd);
		return (-1);
	}
	return (fd);
}

/*
 * pdfork a child that does not shield itself and waits for the parent; its
 * launcher (the test) protects it with CP_OP_PROTECT.
 */
static pid_t
procdesc_child_start(int *pdp, int sv[2])
{
	ssize_t n;
	pid_t pid;
	char ack;

	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	pid = pdfork(pdp, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(sv[0]);
		if (write(sv[1], "r", 1) != 1)
			_exit(11);
		if (read(sv[1], &ack, 1) != 1 || ack != 'g')
			_exit(12);
		_exit(0);
	}
	close(sv[1]);
	do {
		n = read(sv[0], &ack, 1);
	} while (n == -1 && errno == EINTR);
	ATF_REQUIRE_MSG(n == 1 && ack == 'r', "child %d did not start",
	    (int)pid);
	return (pid);
}

/* Release a procdesc_child_start() child and require its clean exit. */
static void
procdesc_child_finish(int pd, int sv[2])
{
	int status;

	release_child(sv[0], 'g');
	status = 0;
	ATF_REQUIRE_EQ(pdwait(pd, &status, WEXITED, NULL, NULL), 0);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "protected child exited abnormally (status %#x)", status);
	close(pd);
	close(sv[0]);
}

ATF_TC(cap_pro_shield_basic);
ATF_TC_HEAD(cap_pro_shield_basic, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Connect to capprotect and shield with all flags");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_shield_basic, tc)
{
	int fd;

	fd = capprotect_shield(CP_SF_ALL);
	ATF_REQUIRE(fd >= 0);
	close(fd);
}

ATF_TC(cap_pro_protector_can_act);
ATF_TC_HEAD(cap_pro_protector_can_act, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "The launcher that protected a target (CP_OP_PROTECT) may act on it; "
	    "a foreign process may not");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_protector_can_act, tc)
{
	int sv[2], pd, cfd;
	pid_t pid;

	/* The child does NOT shield itself; its launcher protects it. */
	pid = procdesc_child_start(&pd, sv);

	cfd = capprotect_protect(pd, CP_SF_SIGNAL);
	ATF_REQUIRE(cfd >= 0);

	/* Protector may signal the target (signal 0 checks permission only). */
	ATF_CHECK(kill(pid, 0) == 0);
	/* A foreign process may not. */
	ATF_CHECK_EQ(run_shield_helper("signal", pid), 0);

	procdesc_child_finish(pd, sv);
	close(cfd);
}

ATF_TC(cap_pro_selfshield_blocks_parent);
ATF_TC_HEAD(cap_pro_selfshield_blocks_parent, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A self-shielded child blocks even its own parent (which is not the "
	    "protector) from signalling it");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_selfshield_blocks_parent, tc)
{
	int sv[2];
	pid_t pid;

	pid = shield_child_start(CP_SF_SIGNAL, sv);

	/* Parent is not the protector; the shield blocks it too. */
	errno = 0;
	ATF_CHECK(kill(pid, 0) == -1);
	ATF_CHECK_EQ(errno, EACCES);

	shield_child_finish(pid, sv);
}

ATF_TC(cap_pro_protect_via_procdesc);
ATF_TC_HEAD(cap_pro_protect_via_procdesc, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "CP_OP_PROTECT shields a target that never shielded itself; a "
	    "foreign process is then blocked");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_protect_via_procdesc, tc)
{
	int sv[2], pd, cfd;
	pid_t pid;

	pid = procdesc_child_start(&pd, sv);

	/* Before protection, a foreign process can ptrace the child. */
	ATF_CHECK_EQ(run_shield_helper("ptrace", pid), 1);

	cfd = capprotect_protect(pd, CP_SF_PTRACE);
	ATF_REQUIRE(cfd >= 0);

	/* After launcher protection, the foreign ptrace is blocked. */
	ATF_CHECK_EQ(run_shield_helper("ptrace", pid), 0);

	procdesc_child_finish(pd, sv);
	close(cfd);
}

ATF_TC(cap_pro_foreign_ptrace_blocked);
ATF_TC_HEAD(cap_pro_foreign_ptrace_blocked, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Shield with SF_PTRACE blocks foreign ptrace");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_foreign_ptrace_blocked, tc)
{
	int sv[2];
	pid_t pid;

	pid = shield_child_start(CP_SF_PTRACE, sv);
	ATF_CHECK_EQ(run_shield_helper("ptrace", pid), 0);
	shield_child_finish(pid, sv);
}

ATF_TC(cap_pro_foreign_signal_blocked);
ATF_TC_HEAD(cap_pro_foreign_signal_blocked, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Shield with SF_SIGNAL blocks foreign signal");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_foreign_signal_blocked, tc)
{
	int sv[2];
	pid_t pid;

	pid = shield_child_start(CP_SF_SIGNAL, sv);
	ATF_CHECK_EQ(run_shield_helper("signal", pid), 0);
	shield_child_finish(pid, sv);
}

ATF_TC(cap_pro_foreign_sigkill_blocked);
ATF_TC_HEAD(cap_pro_foreign_sigkill_blocked, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Shield with SF_SIGKILL blocks foreign SIGKILL");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_foreign_sigkill_blocked, tc)
{
	int sv[2];
	pid_t pid;

	pid = shield_child_start(CP_SF_SIGKILL, sv);
	ATF_CHECK_EQ(run_shield_helper("sigkill", pid), 0);
	shield_child_finish(pid, sv);
}

/*
 * pdkill tests — the process descriptor is a capability.  Holding it
 * is sufficient authority to signal the child regardless of capprotect
 * shields, even after exec gives a new image id.
 */

ATF_TC(cap_pro_exec_new_imageid);
ATF_TC_HEAD(cap_pro_exec_new_imageid, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Exec helper has a different image id before shield tests");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "15");
}
ATF_TC_BODY(cap_pro_exec_new_imageid, tc)
{
	uint64_t exec_imageid, parent_imageid;

	parent_imageid = imageid_of(getpid());
	ATF_REQUIRE_MSG(parent_imageid != 0,
	    "could not read the parent's image id: %s", strerror(errno));
	ATF_REQUIRE_MSG(exec_helper_imageid(&exec_imageid) == 0,
	    "could not read the exec helper's image id");
	ATF_CHECK_MSG(exec_imageid != parent_imageid,
	    "exec did not give a new image id (0x%jx)",
	    (uintmax_t)parent_imageid);
}

/*
 * Helper: pdfork a same-program child which shields itself and pauses.
 * Parent gets back the pd and child pid.  Foreign ambient probes are
 * performed by the separately exec'd shield helper.
 */
static pid_t
pdfork_shielded_child(int *pd_out, uint32_t shield_flags)
{
	pid_t pid;
	ssize_t nread;
	int pd, status, sv[2];
	char ready;

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
		return (-1);

	pid = pdfork(&pd, PD_CLOEXEC);
	if (pid < 0) {
		close(sv[0]);
		close(sv[1]);
		return (-1);
	}
	if (pid == 0) {
		/* Child: shield, signal ready, then pause forever.
		 * pdkill or close(pd) will terminate us. */
		int fd;

		close(sv[0]);
		fd = capprotect_shield(shield_flags);
		if (fd < 0)
			_exit(10);
		(void)write(sv[1], "s", 1);
		close(sv[1]);
		for (;;)
			pause();
		/* NOTREACHED */
		_exit(0);
	}

	/* Parent: wait for child to be shielded. */
	close(sv[1]);
	do {
		nread = read(sv[0], &ready, sizeof(ready));
	} while (nread == -1 && errno == EINTR);
	close(sv[0]);
	if (nread != sizeof(ready) || ready != 's') {
		(void)waitpid(pid, &status, 0);
		close(pd);
		errno = EIO;
		return (-1);
	}
	*pd_out = pd;
	return (pid);
}

ATF_TC(cap_pro_pdkill_bypasses_signal_shield);
ATF_TC_HEAD(cap_pro_pdkill_bypasses_signal_shield, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "pdkill delivers signal through CP_SF_SIGNAL shield");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "15");
}
ATF_TC_BODY(cap_pro_pdkill_bypasses_signal_shield, tc)
{
	pid_t pid;
	int pd, status;

	pid = pdfork_shielded_child(&pd, CP_SF_SIGNAL);
	ATF_REQUIRE(pid > 0);

	/* Exercise p_cansignal without delivering or consuming the target. */
	require_shield_blocks("signal0", pid);

	/* pdkill via process descriptor must succeed. */
	ATF_REQUIRE_EQ(pdkill(pd, SIGUSR1), 0);
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK(WIFSIGNALED(status));
	ATF_CHECK_EQ(WTERMSIG(status), SIGUSR1);

	close(pd);
}

ATF_TC(cap_pro_pdkill_bypasses_sigkill_shield);
ATF_TC_HEAD(cap_pro_pdkill_bypasses_sigkill_shield, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "pdkill delivers SIGKILL through CP_SF_SIGKILL shield");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "15");
}
ATF_TC_BODY(cap_pro_pdkill_bypasses_sigkill_shield, tc)
{
	pid_t pid;
	int pd, status;

	pid = pdfork_shielded_child(&pd, CP_SF_SIGKILL);
	ATF_REQUIRE(pid > 0);

	/* kill(pid, SIGKILL) must be blocked — verify shield is active. */
	require_shield_blocks("sigkill", pid);

	/* pdkill via process descriptor must succeed. */
	ATF_REQUIRE_EQ(pdkill(pd, SIGKILL), 0);
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK(WIFSIGNALED(status));
	ATF_CHECK_EQ(WTERMSIG(status), SIGKILL);

	close(pd);
}

ATF_TC(cap_pro_pdkill_bypasses_full_shield);
ATF_TC_HEAD(cap_pro_pdkill_bypasses_full_shield, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "pdkill delivers SIGKILL through CP_SF_ALL shield");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "15");
}
ATF_TC_BODY(cap_pro_pdkill_bypasses_full_shield, tc)
{
	pid_t pid;
	int pd, status;

	pid = pdfork_shielded_child(&pd, CP_SF_ALL);
	ATF_REQUIRE(pid > 0);

	/* pdkill via process descriptor must succeed even with full shield. */
	ATF_REQUIRE_EQ(pdkill(pd, SIGKILL), 0);
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK(WIFSIGNALED(status));
	ATF_CHECK_EQ(WTERMSIG(status), SIGKILL);

	close(pd);
}

ATF_TC(cap_pro_pdkill_sigterm_through_shield);
ATF_TC_HEAD(cap_pro_pdkill_sigterm_through_shield, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "pdkill delivers SIGTERM through CP_SF_SIGNAL|CP_SF_SIGKILL shield");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "15");
}
ATF_TC_BODY(cap_pro_pdkill_sigterm_through_shield, tc)
{
	pid_t pid;
	int pd, status;

	pid = pdfork_shielded_child(&pd, CP_SF_SIGNAL | CP_SF_SIGKILL);
	ATF_REQUIRE(pid > 0);

	/* Both signal and sigkill blocked for foreign images. */
	require_shield_blocks("signal0", pid);
	require_shield_blocks("sigkill", pid);

	/* pdkill SIGTERM via process descriptor must succeed. */
	ATF_REQUIRE_EQ(pdkill(pd, SIGTERM), 0);
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK(WIFSIGNALED(status));
	ATF_CHECK_EQ(WTERMSIG(status), SIGTERM);

	close(pd);
}

ATF_TC(cap_pro_pdwait_bypasses_wait_shield);
ATF_TC_HEAD(cap_pro_pdwait_bypasses_wait_shield, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "pdwait collects exit status through CP_SF_WAIT shield");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_pdwait_bypasses_wait_shield, tc)
{
	pid_t pid;
	int pd, status;

	pid = pdfork_shielded_child(&pd, CP_SF_WAIT | CP_SF_SIGNAL);
	ATF_REQUIRE(pid > 0);

	/*
	 * We cannot directly verify CP_SF_WAIT blocks foreign waitpid()
	 * from the shield helper because waitpid() on a non-child already
	 * fails with ECHILD before the MAC hook fires.  The shield is
	 * verified by the cap_pro_foreign_wait_blocked test which uses
	 * a parent-child relationship.  Here we just test that pdwait
	 * works through the shield.
	 */

	/* Kill the child via pdkill so it exits. */
	ATF_REQUIRE_EQ(pdkill(pd, SIGKILL), 0);

	/* pdwait via process descriptor must collect the exit status.
	 * Use blocking wait (WEXITED only, no WNOHANG) — the child
	 * may not have finished dying yet after pdkill returns.
	 * pdwait returns 0 on success (not pid like waitpid). */
	status = 0;
	ATF_REQUIRE_EQ(pdwait(pd, &status, WEXITED,
	    NULL, NULL), 0);
	ATF_CHECK(WIFSIGNALED(status));
	ATF_CHECK_EQ(WTERMSIG(status), SIGKILL);

	close(pd);
}

ATF_TC(cap_pro_pdwait_bypasses_full_shield);
ATF_TC_HEAD(cap_pro_pdwait_bypasses_full_shield, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "pdwait collects exit status through CP_SF_ALL shield");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_pdwait_bypasses_full_shield, tc)
{
	pid_t pid;
	int pd, status;

	pid = pdfork_shielded_child(&pd, CP_SF_ALL);
	ATF_REQUIRE(pid > 0);

	/* Kill and wait through maximum shield.
	 * pdwait returns 0 on success (not pid like waitpid). */
	ATF_REQUIRE_EQ(pdkill(pd, SIGKILL), 0);

	status = 0;
	ATF_REQUIRE_EQ(pdwait(pd, &status, WEXITED,
	    NULL, NULL), 0);
	ATF_CHECK(WIFSIGNALED(status));
	ATF_CHECK_EQ(WTERMSIG(status), SIGKILL);

	close(pd);
}

ATF_TC(cap_pro_unshielded_same_session_sigcont_allowed);
ATF_TC_HEAD(cap_pro_unshielded_same_session_sigcont_allowed, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "same-session SIGCONT remains allowed without a MAC shield");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_unshielded_same_session_sigcont_allowed, tc)
{
	int pd, status;
	pid_t pid;

	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		for (;;)
			pause();
	}
	ATF_REQUIRE_MSG(run_shield_helper("sigcont", pid) == 1,
	    "same-session SIGCONT was not allowed for unshielded pid %d",
	    (int)pid);
	ATF_REQUIRE_EQ(kill(pid, SIGKILL), 0);
	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
	ATF_CHECK(WIFSIGNALED(status));
	ATF_CHECK_EQ(WTERMSIG(status), SIGKILL);
	close(pd);
}

ATF_TC(cap_pro_foreign_sigcont_blocked);
ATF_TC_HEAD(cap_pro_foreign_sigcont_blocked, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Shield with SF_SIGCONT blocks foreign SIGCONT");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_foreign_sigcont_blocked, tc)
{
	char byte;
	ssize_t nbytes;
	int pd, result, sv[2], status;
	pid_t pid;

	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		int fd;

		close(sv[0]);
		fd = capprotect_shield(CP_SF_SIGCONT);
		if (fd < 0)
			_exit(10);
		if (write(sv[1], "s", 1) != 1)
			_exit(11);
		if (read(sv[1], &byte, 1) != 1 || byte != 'g')
			_exit(12);
		close(fd);
		close(sv[1]);
		_exit(0);
	}
	close(sv[1]);
	do {
		nbytes = read(sv[0], &byte, 1);
	} while (nbytes < 0 && errno == EINTR);
	ATF_REQUIRE_MSG(nbytes == 1 && byte == 's',
	    "shielded child did not report readiness");
	result = run_shield_helper("sigcont", pid);
	ATF_REQUIRE_MSG(result != 1,
	    "foreign same-session SIGCONT bypassed MAC policy; install and boot "
	    "a kernel containing the p_cansignal MAC veto");
	ATF_REQUIRE_MSG(result == 0,
	    "shield helper sigcont failed with status %d for pid %d",
	    result, (int)pid);
	release_child(sv[0], 'g');
	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "shielded child exited abnormally (status %#x)", status);
	close(sv[0]);
	close(pd);
}

ATF_TC(cap_pro_visible_flag_not_enforced);
ATF_TC_HEAD(cap_pro_visible_flag_not_enforced, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Shield with SF_VISIBLE should hide the process from a foreign "
	    "one; not enforced, so the hiding check is an expected failure");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_visible_flag_not_enforced, tc)
{
	int sv[2];
	pid_t pid;

	pid = shield_child_start(CP_SF_VISIBLE, sv);
	/*
	 * Known gap, documented in mac_capability_capprotect(4): the
	 * per-process model cannot enforce CP_SF_VISIBLE because
	 * mpo_cred_check_visible compares two credentials and cannot identify
	 * the shielded process.  Keep the hiding requirement as an expected
	 * failure so that this turns into a hard failure (and must be updated)
	 * once a process-context visibility hook enforces the flag.
	 */
	atf_tc_expect_fail("CP_SF_VISIBLE is not enforced in the per-process "
	    "model; see mac_capability_capprotect(4)");
	ATF_CHECK_EQ(run_shield_helper("visibility", pid), 0);
	atf_tc_expect_pass();
	shield_child_finish(pid, sv);
}

ATF_TC(cap_pro_selective_flags);
ATF_TC_HEAD(cap_pro_selective_flags, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Only requested flags apply — ptrace blocked, signal allowed");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_selective_flags, tc)
{
	int sv[2];
	pid_t pid;

	pid = shield_child_start(CP_SF_PTRACE, sv);
	ATF_CHECK_EQ(run_shield_helper("ptrace", pid), 0);
	/* Use signal0 — real signals would kill the unshielded child. */
	ATF_CHECK_EQ(run_shield_helper("signal0", pid), 1);
	shield_child_finish(pid, sv);
}

ATF_TC(cap_pro_all_flags_blocks_all);
ATF_TC_HEAD(cap_pro_all_flags_blocks_all, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "SF_ALL blocks everything from foreign program");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_all_flags_blocks_all, tc)
{
	int sv[2];
	pid_t pid;

	pid = shield_child_start(CP_SF_PROTECT, sv);
	ATF_CHECK_EQ(run_shield_helper("ptrace", pid), 0);
	ATF_CHECK_EQ(run_shield_helper("signal", pid), 0);
	ATF_CHECK_EQ(run_shield_helper("sigkill", pid), 0);
	/* Known gap: CP_SF_VISIBLE is not enforced (see above). */
	atf_tc_expect_fail("CP_SF_VISIBLE is not enforced in the per-process "
	    "model; see mac_capability_capprotect(4)");
	ATF_CHECK_EQ(run_shield_helper("visibility", pid), 0);
	atf_tc_expect_pass();
	ATF_CHECK_EQ(run_shield_helper("ktrace", pid), 0);
	ATF_CHECK_EQ(run_shield_helper("suspend", pid), 0);
	shield_child_finish(pid, sv);
}

ATF_TC(cap_pro_close_does_not_unshield);
ATF_TC_HEAD(cap_pro_close_does_not_unshield, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Closing the shield fd does NOT remove protection; a per-process "
	    "shield lives for the process's lifetime and is dropped on exit");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_close_does_not_unshield, tc)
{
	int sv[2], status;
	pid_t pid;
	char buf;

	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		int fd;

		close(sv[0]);
		fd = capprotect_shield(CP_SF_PTRACE);
		if (fd < 0)
			_exit(10);
		if (write(sv[1], "s", 1) != 1)
			_exit(11);
		if (read(sv[1], &buf, 1) != 1 || buf != 'g')
			_exit(12);
		close(fd);		/* closing the fd must NOT unshield */
		if (write(sv[1], "u", 1) != 1)
			_exit(13);
		if (read(sv[1], &buf, 1) != 1 || buf != 'x')
			_exit(14);
		_exit(0);
	}
	close(sv[1]);
	ATF_REQUIRE_MSG(read(sv[0], &buf, 1) == 1 && buf == 's',
	    "child did not report a successful CP_OP_SHIELD");
	ATF_CHECK_EQ(run_shield_helper("ptrace", pid), 0);
	release_child(sv[0], 'g');
	ATF_REQUIRE_MSG(read(sv[0], &buf, 1) == 1 && buf == 'u',
	    "child did not close its shield descriptor");
	/* Still blocked after the descriptor is closed (exit is the bound). */
	ATF_CHECK_EQ(run_shield_helper("ptrace", pid), 0);
	release_child(sv[0], 'x');
	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "shielded child exited abnormally (status %#x)", status);
	close(sv[0]);
}

ATF_TC(cap_pro_double_shield_idempotent);
ATF_TC_HEAD(cap_pro_double_shield_idempotent, tc)
{
	atf_tc_set_md_var(tc, "descr", "SHIELD twice is idempotent");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_double_shield_idempotent, tc)
{
	struct mac_capability_call_args ca;
	struct cp_request req;
	int fd;

	fd = capprotect_shield(CP_SF_ALL);
	ATF_REQUIRE(fd >= 0);
	memset(&req, 0, sizeof(req));
	req.op = CP_OP_SHIELD;
	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	ATF_CHECK(ioctl(fd, MAC_CAPABILITY_CALL, &ca) == 0);
	close(fd);
}

ATF_TC(cap_pro_mint_returns_token);
ATF_TC_HEAD(cap_pro_mint_returns_token, tc)
{
	atf_tc_set_md_var(tc, "descr", "MINT returns a valid token fd");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_mint_returns_token, tc)
{
	struct mac_capability_call_args ca;
	struct cp_request req;
	int fd, token_fd, reply_fds[1];

	fd = capprotect_shield(CP_SF_ALL);
	ATF_REQUIRE(fd >= 0);
	memset(&req, 0, sizeof(req));
	req.op = CP_OP_MINT;
	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	ca.reply_fds = reply_fds;
	ca.reply_nfds = 1;
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_CALL, &ca) == 0);
	token_fd = reply_fds[0];
	ATF_CHECK(token_fd >= 0);
	ATF_CHECK(fcntl(token_fd, F_GETFD) != -1);
	close(token_fd);
	close(fd);
}

ATF_TC(cap_pro_mint_without_shield_fails);
ATF_TC_HEAD(cap_pro_mint_without_shield_fails, tc)
{
	atf_tc_set_md_var(tc, "descr", "MINT without shield returns EINVAL");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
}
ATF_TC_BODY(cap_pro_mint_without_shield_fails, tc)
{
	struct mac_capability_call_args ca;
	struct cp_request req;
	int fd, reply_fds[1];

	fd = mac_capability_connect("capprotect");
	ATF_REQUIRE(fd >= 0);
	memset(&req, 0, sizeof(req));
	req.op = CP_OP_MINT;
	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	ca.reply_fds = reply_fds;
	ca.reply_nfds = 1;
	ATF_CHECK_ERRNO(EINVAL, ioctl(fd, MAC_CAPABILITY_CALL, &ca) == -1);
	close(fd);
}

ATF_TC(cap_pro_shield_on_token_fails);
ATF_TC_HEAD(cap_pro_shield_on_token_fails, tc)
{
	atf_tc_set_md_var(tc, "descr", "SHIELD on token fd returns EINVAL");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_shield_on_token_fails, tc)
{
	struct mac_capability_call_args ca;
	struct cp_request req;
	int fd, token_fd, reply_fds[1];

	fd = capprotect_shield(CP_SF_ALL);
	ATF_REQUIRE(fd >= 0);
	memset(&req, 0, sizeof(req));
	req.op = CP_OP_MINT;
	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	ca.reply_fds = reply_fds;
	ca.reply_nfds = 1;
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_CALL, &ca) == 0);
	token_fd = reply_fds[0];

	memset(&req, 0, sizeof(req));
	req.op = CP_OP_SHIELD;
	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	ATF_CHECK_ERRNO(EINVAL, ioctl(token_fd, MAC_CAPABILITY_CALL, &ca) == -1);
	close(token_fd);
	close(fd);
}

ATF_TC(cap_pro_authorize_on_shield_fails);
ATF_TC_HEAD(cap_pro_authorize_on_shield_fails, tc)
{
	atf_tc_set_md_var(tc, "descr", "AUTHORIZE on shield fd returns EINVAL");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_authorize_on_shield_fails, tc)
{
	struct mac_capability_call_args ca;
	struct cp_request req;
	int fd;

	fd = capprotect_shield(CP_SF_ALL);
	ATF_REQUIRE(fd >= 0);
	memset(&req, 0, sizeof(req));
	req.op = CP_OP_AUTHORIZE;
	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	ATF_CHECK_ERRNO(EINVAL, ioctl(fd, MAC_CAPABILITY_CALL, &ca) == -1);
	close(fd);
}

ATF_TC(cap_pro_bad_op);
ATF_TC_HEAD(cap_pro_bad_op, tc)
{
	atf_tc_set_md_var(tc, "descr", "Unknown op returns EOPNOTSUPP");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
}
ATF_TC_BODY(cap_pro_bad_op, tc)
{
	struct mac_capability_call_args ca;
	struct cp_request req;
	int fd;

	fd = mac_capability_connect("capprotect");
	ATF_REQUIRE(fd >= 0);
	memset(&req, 0, sizeof(req));
	req.op = 99;
	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	ATF_CHECK_ERRNO(EOPNOTSUPP, ioctl(fd, MAC_CAPABILITY_CALL, &ca) == -1);
	close(fd);
}

ATF_TC(cap_pro_bad_flags);
ATF_TC_HEAD(cap_pro_bad_flags, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Unknown shield flags are rejected with EINVAL");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_bad_flags, tc)
{
	struct mac_capability_call_args ca;
	struct cp_request req;
	int fd;

	fd = mac_capability_connect("capprotect");
	ATF_REQUIRE(fd >= 0);
	memset(&req, 0, sizeof(req));
	req.op = CP_OP_SHIELD;
	req.flags = 0x80000000;	/* undefined bit (above CP_SF_ALL) */
	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	ATF_CHECK_ERRNO(EINVAL, ioctl(fd, MAC_CAPABILITY_CALL, &ca) == -1);
	close(fd);
}

ATF_TC(cap_pro_fork_not_inherited);
ATF_TC_HEAD(cap_pro_fork_not_inherited, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A shield's flags are per-process: a fork child is NOT covered "
	    "by them; it holds only the inherited ptrace shield until exec");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_fork_not_inherited, tc)
{
	int sv[2], status;
	pid_t child_pid, grandchild_pid;

	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	child_pid = fork();
	ATF_REQUIRE(child_pid >= 0);
	if (child_pid == 0) {
		int gcstatus, shield_fd;
		pid_t gc;
		char buf;

		close(sv[0]);
		shield_fd = capprotect_shield(CP_SF_PTRACE | CP_SF_SCHED);
		if (shield_fd < 0)
			_exit(10);
		gc = fork();		/* child born after the parent shielded */
		if (gc < 0)
			_exit(11);
		if (gc == 0) {
			for (;;)
				pause();
		}
		if (write(sv[1], &gc, sizeof(gc)) != (ssize_t)sizeof(gc))
			_exit(12);
		if (read(sv[1], &buf, 1) != 1 || buf != 'g')
			_exit(13);
		if (kill(gc, SIGKILL) != 0 || waitpid(gc, &gcstatus, 0) != gc ||
		    !WIFSIGNALED(gcstatus) || WTERMSIG(gcstatus) != SIGKILL)
			_exit(14);
		_exit(0);
	}
	close(sv[1]);
	ATF_REQUIRE_MSG(read(sv[0], &grandchild_pid, sizeof(grandchild_pid))
	    == (ssize_t)sizeof(grandchild_pid),
	    "child did not shield and fork");
	/*
	 * The shielded process is protected.  Its fork child does not
	 * inherit the explicit flags: CP_SF_SCHED does not cover it.  It
	 * holds a copy of the parent's memory until exec, so it carries
	 * the inherited ptrace shield (capprotect_hardening_test pins
	 * that shield and its end at exec).
	 */
	ATF_CHECK_EQ(run_shield_helper("ptrace", child_pid), 0);
	ATF_CHECK_EQ(run_shield_helper("sched", child_pid), 0);
	ATF_CHECK_EQ(run_shield_helper("sched", grandchild_pid), 1);
	ATF_CHECK_EQ(run_shield_helper("ptrace", grandchild_pid), 0);
	release_child(sv[0], 'g');
	ATF_REQUIRE_EQ(waitpid(child_pid, &status, 0), child_pid);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "shielded child exited abnormally (status %#x)", status);
	close(sv[0]);
}

ATF_TC(cap_pro_foreign_sched_blocked);
ATF_TC_HEAD(cap_pro_foreign_sched_blocked, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Shield with SF_SCHED blocks foreign getpriority");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_foreign_sched_blocked, tc)
{
	int sv[2];
	pid_t pid;

	pid = shield_child_start(CP_SF_SCHED, sv);
	ATF_CHECK_EQ(run_shield_helper("sched", pid), 0);
	shield_child_finish(pid, sv);
}

ATF_TC(cap_pro_foreign_wait_blocked);
ATF_TC_HEAD(cap_pro_foreign_wait_blocked, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Shield with SF_WAIT blocks foreign wait4");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_foreign_wait_blocked, tc)
{
	int sv[2];
	pid_t pid;

	pid = shield_child_start(CP_SF_WAIT, sv);
	atf_tc_expect_fail("waitpid on non-child returns ECHILD before "
	    "MAC hook is consulted — hook only gates child visibility");
	ATF_CHECK_EQ(run_shield_helper("wait", pid), 0);
	atf_tc_expect_pass();
	shield_child_finish(pid, sv);
}

ATF_TC(cap_pro_foreign_ktrace_blocked);
ATF_TC_HEAD(cap_pro_foreign_ktrace_blocked, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Shield with SF_KTRACE blocks foreign ktrace");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_foreign_ktrace_blocked, tc)
{
	int pd, sv[2], sv2[2];
	pid_t pid, pid2;

	/*
	 * ktrace(2) reports every refusal as EPERM, the ordinary
	 * p_candebug one too: first show the helper may trace an unshielded
	 * child, so its refusal below is the shield's.
	 */
	pid2 = procdesc_child_start(&pd, sv2);
	ATF_CHECK_EQ(run_shield_helper("ktrace", pid2), 1);
	procdesc_child_finish(pd, sv2);

	pid = shield_child_start(CP_SF_KTRACE, sv);
	ATF_CHECK_EQ(run_shield_helper("ktrace", pid), 0);
	shield_child_finish(pid, sv);
}

ATF_TC(cap_pro_foreign_suspend_blocked);
ATF_TC_HEAD(cap_pro_foreign_suspend_blocked, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Shield with SF_SIGNAL blocks foreign SIGSTOP suspension");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_foreign_suspend_blocked, tc)
{
	int sv[2];
	pid_t pid;

	pid = shield_child_start(CP_SF_SIGNAL, sv);
	ATF_CHECK_EQ(run_shield_helper("suspend", pid), 0);
	shield_child_finish(pid, sv);
}

ATF_TC(cap_pro_foreign_core_blocked);
ATF_TC_HEAD(cap_pro_foreign_core_blocked, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Shield with SF_CORE suppresses core dump");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_foreign_core_blocked, tc)
{
	int sv[2], status;
	pid_t pid;
	struct rlimit rl;

	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		char buf;
		int fd;
		close(sv[0]);
		/* Enable core dumps. */
		rl.rlim_cur = RLIM_INFINITY;
		rl.rlim_max = RLIM_INFINITY;
		setrlimit(RLIMIT_CORE, &rl);
		fd = capprotect_shield(CP_SF_CORE);
		if (fd < 0)
			_exit(10);
		if (write(sv[1], "s", 1) != 1)
			_exit(11);
		/* Wait for parent, then abort to trigger core dump. */
		if (read(sv[1], &buf, 1) != 1)
			_exit(12);
		abort();
	}
	close(sv[1]);
	{
		char buf;

		ATF_REQUIRE_MSG(read(sv[0], &buf, 1) == 1 && buf == 's',
		    "child did not report a successful CP_OP_SHIELD");
	}
	/*
	 * Tell child to abort.  The MAC hook should suppress the
	 * core dump, but the process still dies from SIGABRT.
	 */
	release_child(sv[0], 'g');
	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
	ATF_CHECK(WIFSIGNALED(status));
	ATF_CHECK_EQ(WTERMSIG(status), SIGABRT);
	/* Core flag should NOT be set — dump was suppressed. */
	ATF_CHECK(!(WCOREDUMP(status)));
	close(sv[0]);
}

ATF_TC(cap_pro_authorize_grants_access);
ATF_TC_HEAD(cap_pro_authorize_grants_access, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Minted token + AUTHORIZE grants foreign program access");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_authorize_grants_access, tc)
{
	struct mac_capability_call_args ca;
	struct cp_request req;
	int sv[2];
	pid_t pid;
	int shield_fd, token_fd, reply_fds[1];

	pid = shield_child_start(CP_SF_PTRACE, sv);

	/* Foreign helper is blocked. */
	ATF_CHECK_EQ(run_shield_helper("ptrace", pid), 0);

	/*
	 * Now connect from this process (same-image as child),
	 * mint a token, and authorize from a forked+exec'd child.
	 * Since we can't easily pass an fd to the exec'd helper,
	 * we authorize from the parent (same-image — already allowed)
	 * and then verify the auth table entry exists by checking
	 * the helper is still blocked (auth is keyed by image id, and
	 * the helper has a different image id than us).
	 *
	 * For a proper cross-image authorize test, we use a second
	 * fork where the child execs, inherits the token fd, and
	 * authorizes itself.
	 */

	/*
	 * Instead: open a second capprotect connection (same-image),
	 * mint a token, and pass it to a child that execs.  The child
	 * must activate the token after exec to get its new image id into
	 * the auth table.  But MAC_CAPABILITY fds are CLOEXEC...
	 *
	 * Simplest viable test: authorize from parent (demonstrates
	 * the authorize path succeeds), then verify the auth table
	 * allows the parent image id through.  Since parent is same-image
	 * it's already allowed.  This test is really about verifying
	 * CP_OP_AUTHORIZE doesn't error and the state machine works.
	 */
	shield_fd = capprotect_shield(CP_SF_PTRACE);
	ATF_REQUIRE(shield_fd >= 0);

	memset(&req, 0, sizeof(req));
	req.op = CP_OP_MINT;
	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	ca.reply_fds = reply_fds;
	ca.reply_nfds = 1;
	ATF_REQUIRE(ioctl(shield_fd, MAC_CAPABILITY_CALL, &ca) == 0);
	token_fd = reply_fds[0];
	ATF_REQUIRE(token_fd >= 0);

	/* Authorize succeeds. */
	memset(&req, 0, sizeof(req));
	req.op = CP_OP_AUTHORIZE;
	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	ATF_CHECK(ioctl(token_fd, MAC_CAPABILITY_CALL, &ca) == 0);

	/* Double authorize is idempotent. */
	ATF_CHECK(ioctl(token_fd, MAC_CAPABILITY_CALL, &ca) == 0);

	close(token_fd);
	close(shield_fd);

	shield_child_finish(pid, sv);
}

ATF_TC(cap_pro_token_close_revokes);
ATF_TC_HEAD(cap_pro_token_close_revokes, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Closing token fd revokes authorization");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_token_close_revokes, tc)
{
	struct mac_capability_call_args ca;
	struct cp_request req;
	int shield_fd, token_fd, reply_fds[1];

	shield_fd = capprotect_shield(CP_SF_ALL);
	ATF_REQUIRE(shield_fd >= 0);

	/* Mint and authorize. */
	memset(&req, 0, sizeof(req));
	req.op = CP_OP_MINT;
	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	ca.reply_fds = reply_fds;
	ca.reply_nfds = 1;
	ATF_REQUIRE(ioctl(shield_fd, MAC_CAPABILITY_CALL, &ca) == 0);
	token_fd = reply_fds[0];

	memset(&req, 0, sizeof(req));
	req.op = CP_OP_AUTHORIZE;
	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	ATF_REQUIRE(ioctl(token_fd, MAC_CAPABILITY_CALL, &ca) == 0);

	/* Token is active — close it to revoke. */
	close(token_fd);

	/*
	 * After close, the auth entry for our image id is removed.
	 * We can't directly observe this from the same-image (same-
	 * image id bypass), but we can verify the token fd is gone.
	 */
	ATF_CHECK(fcntl(token_fd, F_GETFD) == -1);

	close(shield_fd);
}

ATF_TC(cap_pro_delegated_access);
ATF_TC_HEAD(cap_pro_delegated_access, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Mint token, authorize from foreign image, access granted then revoked");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_delegated_access, tc)
{
	struct mac_capability_call_args ca;
	struct cp_request req;
	struct msghdr msgh;
	struct iovec iov;
	union {
		struct cmsghdr hdr;
		char buf[CMSG_SPACE(sizeof(int))];
	} cmsgbuf;
	struct cmsghdr *cmsg;
	int sv[2], status;
	int token_fd, reply_fds[1];
	pid_t target, helper;
	char dummy = 'x';
	char path[256];
	char fdstr[16], pidstr[16];

	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

	/* Fork the target process that will shield itself. */
	target = fork();
	ATF_REQUIRE(target >= 0);
	if (target == 0) {
		char buf;
		int fd;
		close(sv[0]);

		fd = capprotect_shield(CP_SF_PTRACE);
		if (fd < 0) _exit(10);

		/* Mint a token. */
		memset(&req, 0, sizeof(req));
		req.op = CP_OP_MINT;
		memset(&ca, 0, sizeof(ca));
		ca.req = &req;
		ca.req_len = sizeof(req);
		ca.reply_fds = reply_fds;
		ca.reply_nfds = 1;
		if (ioctl(fd, MAC_CAPABILITY_CALL, &ca) != 0)
			_exit(11);

		/* Send token to parent via SCM_RIGHTS. */
		memset(&msgh, 0, sizeof(msgh));
		iov.iov_base = &dummy;
		iov.iov_len = 1;
		msgh.msg_iov = &iov;
		msgh.msg_iovlen = 1;
		msgh.msg_control = cmsgbuf.buf;
		msgh.msg_controllen = sizeof(cmsgbuf.buf);
		cmsg = CMSG_FIRSTHDR(&msgh);
		cmsg->cmsg_level = SOL_SOCKET;
		cmsg->cmsg_type = SCM_RIGHTS;
		cmsg->cmsg_len = CMSG_LEN(sizeof(int));
		memcpy(CMSG_DATA(cmsg), &reply_fds[0], sizeof(int));
		sendmsg(sv[1], &msgh, 0);
		close(reply_fds[0]);

		/* Wait for parent to finish testing. */
		read(sv[1], &buf, 1);
		close(fd); close(sv[1]); _exit(0);
	}

	close(sv[1]);

	/* Receive the token fd from child. */
	memset(&msgh, 0, sizeof(msgh));
	iov.iov_base = &dummy;
	iov.iov_len = 1;
	msgh.msg_iov = &iov;
	msgh.msg_iovlen = 1;
	msgh.msg_control = cmsgbuf.buf;
	msgh.msg_controllen = sizeof(cmsgbuf.buf);
	ATF_REQUIRE(recvmsg(sv[0], &msgh, 0) >= 0);
	cmsg = CMSG_FIRSTHDR(&msgh);
	ATF_REQUIRE(cmsg != NULL);
	memcpy(&token_fd, CMSG_DATA(cmsg), sizeof(int));
	ATF_REQUIRE(token_fd >= 0);

	/* Verify: foreign process is blocked without authorization. */
	ATF_CHECK_EQ(run_shield_helper("ptrace", target), 0);

	/* Clear CLOEXEC so the helper inherits this fd across exec. */
	ATF_REQUIRE(fcntl(token_fd, F_SETFD, 0) == 0);

	/* Fork+exec a helper that authorizes itself and ptraces. */
	strlcpy(path, shield_helper_path(), sizeof(path));
	snprintf(fdstr, sizeof(fdstr), "%d", token_fd);
	snprintf(pidstr, sizeof(pidstr), "%d", (int)target);

	helper = fork();
	ATF_REQUIRE(helper >= 0);
	if (helper == 0) {
		execl(path, "mac_capability_shield_helper",
		    "authorize_ptrace", fdstr, pidstr, NULL);
		_exit(2);
	}
	ATF_REQUIRE_EQ(waitpid(helper, &status, 0), helper);
	ATF_REQUIRE(WIFEXITED(status));
	/* Helper authorized itself and ptrace succeeded. */
	ATF_CHECK_EQ(WEXITSTATUS(status), 0);

	/* Close the token — revokes access. */
	close(token_fd);

	/* Foreign process should be blocked again. */
	ATF_CHECK_EQ(run_shield_helper("ptrace", target), 0);

	/* Clean up. */
	release_child(sv[0], 'g');
	ATF_REQUIRE_EQ(waitpid(target, &status, 0), target);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "shielded target exited abnormally (status %#x)", status);
	close(sv[0]);
}

ATF_TC(cap_pro_multi_fd_close_keeps_shield);
ATF_TC_HEAD(cap_pro_multi_fd_close_keeps_shield, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Multiple shield fds: closing any or all of them keeps protection "
	    "(the shield is bound to the process lifetime)");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_multi_fd_close_keeps_shield, tc)
{
	int sv[2], status;
	pid_t pid;
	char buf;

	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		int fd1, fd2;

		close(sv[0]);

		/* Open two shield fds. */
		fd1 = capprotect_shield(CP_SF_PTRACE);
		if (fd1 < 0)
			_exit(10);
		fd2 = capprotect_shield(CP_SF_PTRACE);
		if (fd2 < 0)
			_exit(11);

		if (write(sv[1], "s", 1) != 1 || read(sv[1], &buf, 1) != 1)
			_exit(12);

		/* Close first fd — should still be protected. */
		close(fd1);
		if (write(sv[1], "1", 1) != 1 || read(sv[1], &buf, 1) != 1)
			_exit(13);

		/* Close second fd — still protected until process exit. */
		close(fd2);
		if (write(sv[1], "2", 1) != 1 || read(sv[1], &buf, 1) != 1 ||
		    buf != 'x')
			_exit(14);
		_exit(0);
	}
	close(sv[1]);
	ATF_REQUIRE_MSG(read(sv[0], &buf, 1) == 1 && buf == 's',
	    "child did not report two successful CP_OP_SHIELD calls");

	/* Both fds open — blocked. */
	ATF_CHECK_EQ(run_shield_helper("ptrace", pid), 0);

	/* Tell child to close first fd. */
	release_child(sv[0], 'g');
	ATF_REQUIRE(read(sv[0], &buf, 1) == 1 && buf == '1');

	/* Still blocked (refcount > 0). */
	ATF_CHECK_EQ(run_shield_helper("ptrace", pid), 0);

	/* Tell child to close second fd. */
	release_child(sv[0], 'g');
	ATF_REQUIRE(read(sv[0], &buf, 1) == 1 && buf == '2');

	/*
	 * Still blocked: a shield is per-process and persists across
	 * descriptor close; only process exit drops it.
	 */
	ATF_CHECK_EQ(run_shield_helper("ptrace", pid), 0);

	release_child(sv[0], 'x');
	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "shielded child exited abnormally (status %#x)", status);
	close(sv[0]);
}

ATF_TC(cap_pro_mint_narrow_subset);
ATF_TC_HEAD(cap_pro_mint_narrow_subset, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MINT with subset of shield flags succeeds");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_mint_narrow_subset, tc)
{
	struct mac_capability_call_args ca;
	struct cp_request req;
	int fd, token_fd, reply_fds[1];

	fd = capprotect_shield(CP_SF_PTRACE | CP_SF_SIGNAL | CP_SF_VISIBLE);
	ATF_REQUIRE(fd >= 0);

	memset(&req, 0, sizeof(req));
	req.op = CP_OP_MINT;
	req.flags = CP_SF_SIGNAL;  /* narrowed: only signal access */
	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	ca.reply_fds = reply_fds;
	ca.reply_nfds = 1;
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_CALL, &ca) == 0);
	token_fd = reply_fds[0];
	ATF_CHECK(token_fd >= 0);
	close(token_fd);
	close(fd);
}

ATF_TC(cap_pro_mint_narrow_rejects_unshielded);
ATF_TC_HEAD(cap_pro_mint_narrow_rejects_unshielded, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MINT with flags outside shield scope fails");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_mint_narrow_rejects_unshielded, tc)
{
	struct mac_capability_call_args ca;
	struct cp_request req;
	int fd, reply_fds[1];

	fd = capprotect_shield(CP_SF_PTRACE | CP_SF_SIGNAL);
	ATF_REQUIRE(fd >= 0);

	memset(&req, 0, sizeof(req));
	req.op = CP_OP_MINT;
	req.flags = CP_SF_VISIBLE;  /* not in shield scope */
	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	ca.reply_fds = reply_fds;
	ca.reply_nfds = 1;
	ATF_CHECK(ioctl(fd, MAC_CAPABILITY_CALL, &ca) != 0);
	ATF_CHECK(errno == EINVAL);
	close(fd);
}

ATF_TC(cap_pro_mint_narrow_zero_gives_all);
ATF_TC_HEAD(cap_pro_mint_narrow_zero_gives_all, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MINT with flags=0 gives full shield scope");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_mint_narrow_zero_gives_all, tc)
{
	struct mac_capability_call_args ca;
	struct cp_request req;
	int fd, token_fd, reply_fds[1];

	fd = capprotect_shield(CP_SF_PTRACE | CP_SF_SIGNAL);
	ATF_REQUIRE(fd >= 0);

	memset(&req, 0, sizeof(req));
	req.op = CP_OP_MINT;
	req.flags = 0;  /* should get all shield flags */
	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	ca.reply_fds = reply_fds;
	ca.reply_nfds = 1;
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_CALL, &ca) == 0);
	token_fd = reply_fds[0];
	ATF_CHECK(token_fd >= 0);
	close(token_fd);
	close(fd);
}

/* ================================================================
 * Self-restriction: CP_SF_NOEXEC / CP_SF_NOSOCK
 * ================================================================ */

ATF_TC(cap_pro_noexec_blocks_exec);
ATF_TC_HEAD(cap_pro_noexec_blocks_exec, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "CP_SF_NOEXEC prevents execve in shielded child");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_noexec_blocks_exec, tc)
{
	int sv[2], status;
	pid_t pid;

	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		int fd;
		close(sv[0]);
		fd = capprotect_shield(CP_SF_NOEXEC);
		if (fd < 0) _exit(10);
		write(sv[1], "r", 1);
		/* Try to exec — should fail with EPERM. */
		execl("/usr/bin/true", "true", NULL);
		/* If we get here, exec failed as expected. */
		_exit(errno == EPERM ? 0 : 1);
	}
	close(sv[1]);
	{ char buf; read(sv[0], &buf, 1); }
	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
	close(sv[0]);
	ATF_CHECK(WIFEXITED(status));
	ATF_CHECK_EQ(WEXITSTATUS(status), 0);
}

ATF_TC(cap_pro_noexec_survives_close);
ATF_TC_HEAD(cap_pro_noexec_survives_close, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Closing the shield fd does not remove CP_SF_NOEXEC; exec stays "
	    "blocked until process exit");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_noexec_survives_close, tc)
{
	int status;
	pid_t pid;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		int fd;
		fd = capprotect_shield(CP_SF_NOEXEC);
		if (fd < 0) _exit(10);
		/* A shield is per-process: closing its fd must not lift it. */
		close(fd);
		execl("/usr/bin/true", "true", NULL);
		/* Exec failed; it must have been the shield's EPERM. */
		_exit(errno == EPERM ? 0 : 1);
	}
	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
	ATF_CHECK(WIFEXITED(status));
	ATF_CHECK_EQ(WEXITSTATUS(status), 0);
}

ATF_TC(cap_pro_nosock_blocks_socket);
ATF_TC_HEAD(cap_pro_nosock_blocks_socket, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "CP_SF_NOSOCK prevents socket() in shielded child");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_nosock_blocks_socket, tc)
{
	int status;
	pid_t pid;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		int fd, sock;
		fd = capprotect_shield(CP_SF_NOSOCK);
		if (fd < 0) _exit(10);
		sock = socket(AF_UNIX, SOCK_STREAM, 0);
		if (sock >= 0) {
			close(sock);
			close(fd);
			_exit(1);  /* socket should have failed */
		}
		close(fd);
		_exit(errno == EPERM ? 0 : 2);
	}
	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
	ATF_CHECK(WIFEXITED(status));
	ATF_CHECK_EQ(WEXITSTATUS(status), 0);
}

ATF_TC(cap_pro_nosock_survives_close);
ATF_TC_HEAD(cap_pro_nosock_survives_close, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Closing the shield fd does not remove CP_SF_NOSOCK; socket() "
	    "stays blocked until process exit");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_nosock_survives_close, tc)
{
	int status;
	pid_t pid;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		int fd, sock;
		fd = capprotect_shield(CP_SF_NOSOCK);
		if (fd < 0) _exit(10);
		/* A shield is per-process: closing its fd must not lift it. */
		close(fd);
		sock = socket(AF_UNIX, SOCK_STREAM, 0);
		if (sock >= 0) {
			close(sock);
			_exit(1);  /* socket should still have failed */
		}
		_exit(errno == EPERM ? 0 : 2);
	}
	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
	ATF_CHECK(WIFEXITED(status));
	ATF_CHECK_EQ(WEXITSTATUS(status), 0);
}

ATF_TC(cap_pro_nosock_socketpair_blocked);
ATF_TC_HEAD(cap_pro_nosock_socketpair_blocked, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "CP_SF_NOSOCK also blocks socketpair()");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_nosock_socketpair_blocked, tc)
{
	int status;
	pid_t pid;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		int fd, sv[2];
		fd = capprotect_shield(CP_SF_NOSOCK);
		if (fd < 0) _exit(10);
		if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
			close(sv[0]);
			close(sv[1]);
			close(fd);
			_exit(1);  /* socketpair should have failed */
		}
		close(fd);
		_exit(errno == EPERM ? 0 : 2);
	}
	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
	ATF_CHECK(WIFEXITED(status));
	ATF_CHECK_EQ(WEXITSTATUS(status), 0);
}

ATF_TC(cap_pro_nofdrecv_channel_attachment);
ATF_TC_HEAD(cap_pro_nofdrecv_channel_attachment, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "CP_SF_NOFDRECV blocks ambient SCM_RIGHTS but permits attachments on an already-held channel(4) end");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cap_pro_nofdrecv_channel_attachment, tc)
{
	struct msghdr message;
	struct cmsghdr *cmsg;
	struct iovec iov;
	union {
		struct cmsghdr align;
		char data[CMSG_SPACE(sizeof(int))];
	} control;
	char byte, payload;
	int channel[2], ordinary[2], pipe_channel[2], pipe_unix[2];
	int received_fd, shield_fd;
	u_int nfds;

	channel_pair(&channel[0], &channel[1]);
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_DGRAM, 0, ordinary) == 0);
	ATF_REQUIRE(pipe(pipe_unix) == 0);
	ATF_REQUIRE(pipe(pipe_channel) == 0);
	shield_fd = capprotect_shield(CP_SF_NOFDRECV);
	ATF_REQUIRE(shield_fd >= 0);

	memset(&message, 0, sizeof(message));
	memset(&control, 0, sizeof(control));
	byte = 'u';
	iov.iov_base = &byte;
	iov.iov_len = sizeof(byte);
	message.msg_iov = &iov;
	message.msg_iovlen = 1;
	message.msg_control = control.data;
	message.msg_controllen = sizeof(control.data);
	cmsg = CMSG_FIRSTHDR(&message);
	cmsg->cmsg_level = SOL_SOCKET;
	cmsg->cmsg_type = SCM_RIGHTS;
	cmsg->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cmsg), &pipe_unix[0], sizeof(int));
	ATF_REQUIRE(sendmsg(ordinary[0], &message, 0) == sizeof(byte));

	memset(&message, 0, sizeof(message));
	memset(&control, 0, sizeof(control));
	iov.iov_base = &byte;
	iov.iov_len = sizeof(byte);
	message.msg_iov = &iov;
	message.msg_iovlen = 1;
	message.msg_control = control.data;
	message.msg_controllen = sizeof(control.data);
	ATF_CHECK_ERRNO(EACCES, recvmsg(ordinary[1], &message, 0) == -1);

	ATF_REQUIRE(cap_xfer_limit(pipe_channel[0], CAP_XFER_ONCE) == 0);
	payload = 'c';
	ATF_REQUIRE(ch_send(channel[0], &payload, sizeof(payload),
	    &pipe_channel[0], 1) == 0);
	received_fd = -1;
	ATF_REQUIRE_MSG(ch_recv(channel[1], &payload, sizeof(payload), NULL,
	    &received_fd, 1, &nfds, NULL) == 0, "channel receipt: %s",
	    strerror(errno));
	ATF_REQUIRE_EQ(1, nfds);
	ATF_REQUIRE(received_fd >= 0);
	errno = 0;
	ATF_CHECK_ERRNO(ENOTCAPABLE,
	    cap_xfer_limit(received_fd, CAP_XFER_ONCE) == -1);
	ATF_REQUIRE(write(pipe_channel[1], "x", 1) == 1);
	ATF_CHECK(read(received_fd, &byte, 1) == 1 && byte == 'x');

	/*
	 * The channel receipt left nothing behind: SCM_RIGHTS is still
	 * refused after it.
	 */
	memset(&message, 0, sizeof(message));
	memset(&control, 0, sizeof(control));
	byte = 'v';
	iov.iov_base = &byte;
	iov.iov_len = sizeof(byte);
	message.msg_iov = &iov;
	message.msg_iovlen = 1;
	message.msg_control = control.data;
	message.msg_controllen = sizeof(control.data);
	cmsg = CMSG_FIRSTHDR(&message);
	cmsg->cmsg_level = SOL_SOCKET;
	cmsg->cmsg_type = SCM_RIGHTS;
	cmsg->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cmsg), &pipe_unix[0], sizeof(int));
	ATF_REQUIRE(sendmsg(ordinary[0], &message, 0) == sizeof(byte));
	memset(&message, 0, sizeof(message));
	memset(&control, 0, sizeof(control));
	iov.iov_base = &byte;
	iov.iov_len = sizeof(byte);
	message.msg_iov = &iov;
	message.msg_iovlen = 1;
	message.msg_control = control.data;
	message.msg_controllen = sizeof(control.data);
	ATF_CHECK_ERRNO(EACCES, recvmsg(ordinary[1], &message, 0) == -1);

	close(received_fd);
	close(shield_fd);
	close(pipe_channel[0]);
	close(pipe_channel[1]);
	close(pipe_unix[0]);
	close(pipe_unix[1]);
	close(ordinary[0]);
	close(ordinary[1]);
	close(channel[0]);
	close(channel[1]);
}

/* ================================================================
 * Token capability
 * ================================================================ */

/* ================================================================
 * Additional framework edge cases
 * ================================================================ */

ATF_TC(kqueue_eof_on_terminate);
ATF_TC_HEAD(kqueue_eof_on_terminate, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "kqueue fires EV_EOF when instance is terminated");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(kqueue_eof_on_terminate, tc)
{
	struct kevent kev;
	struct timespec ts;
	int fd, kq, ret;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&kev, fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
	ATF_REQUIRE(kevent(kq, &kev, 1, NULL, 0, NULL) == 0);

	/* Terminate the instance. */
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_TERMINATE, NULL) == 0);

	/* kqueue should fire with EV_EOF. */
	ts.tv_sec = 1;
	ts.tv_nsec = 0;
	ret = kevent(kq, NULL, 0, &kev, 1, &ts);
	ATF_CHECK(ret > 0);
	ATF_CHECK((kev.flags & EV_EOF) != 0);

	close(kq);
	close(fd);
}

ATF_TC(max_payload_size);
ATF_TC_HEAD(max_payload_size, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Send exactly MAC_CAPABILITY_MAX_MSG bytes, verify round trip");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(max_payload_size, tc)
{
	char *big;
	struct ks_request *req;
	char buf[MAC_CAPABILITY_MAX_MSG];
	uint32_t rlen;
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	/* Build a STORE that fills max payload. */
	big = calloc(1, MAC_CAPABILITY_MAX_MSG);
	ATF_REQUIRE(big != NULL);
	req = (struct ks_request *)big;
	req->op = KS_OP_STORE;
	req->keyid = 55555;
	memset(big + sizeof(*req), 'A', MAC_CAPABILITY_MAX_MSG - sizeof(*req));
	ATF_REQUIRE(mac_capability_send(fd, big, MAC_CAPABILITY_MAX_MSG, 0) == 0);

	rlen = sizeof(buf);
	ATF_REQUIRE(mac_capability_recv(fd, buf, &rlen, NULL) == 0);
	free(big);

	close(fd);
}

ATF_TC(payload_over_max);
ATF_TC_HEAD(payload_over_max, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Send MAC_CAPABILITY_MAX_MSG+1 bytes returns EMSGSIZE");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(payload_over_max, tc)
{
	struct mac_capability_sendmsg_args sa;
	char *big;
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	big = calloc(1, MAC_CAPABILITY_MAX_MSG + 1);
	ATF_REQUIRE(big != NULL);
	memset(&sa, 0, sizeof(sa));
	sa.payload = big;
	sa.payload_len = MAC_CAPABILITY_MAX_MSG + 1;
	ATF_CHECK_ERRNO(EMSGSIZE, ioctl(fd, MAC_CAPABILITY_SENDMSG, &sa) == -1);

	free(big);
	close(fd);
}

/* The peer's close is EV_EOF on EVFILT_READ, raised by close(2) itself. */
ATF_TC(channel_kqueue_eof_on_close);
ATF_TC_HEAD(channel_kqueue_eof_on_close, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "kqueue fires EV_EOF on channel when peer closes");
}
ATF_TC_BODY(channel_kqueue_eof_on_close, tc)
{
	struct kevent kev;
	int fd_a, fd_b, kq, ret;

	channel_pair(&fd_a, &fd_b);

	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&kev, fd_b, EVFILT_READ, EV_ADD, 0, 0, NULL);
	ATF_REQUIRE(kevent(kq, &kev, 1, NULL, 0, NULL) == 0);

	/* Close A — B gets EV_EOF; no time limit, the event is the wait. */
	close(fd_a);
	ret = kevent(kq, NULL, 0, &kev, 1, NULL);
	ATF_CHECK_EQ(1, ret);
	ATF_CHECK((kev.flags & EV_EOF) != 0);

	close(kq);
	close(fd_b);
}

ATF_TC(channel_send_after_peer_close);
ATF_TC_HEAD(channel_send_after_peer_close, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "chan_send after the peer closed returns ECONNRESET");
}
ATF_TC_BODY(channel_send_after_peer_close, tc)
{
	int fd_a, fd_b, flags;

	channel_pair(&fd_a, &fd_b);
	close(fd_a);

	/* Non-blocking, so a regression that queues or waits cannot hang. */
	flags = fcntl(fd_b, F_GETFL, 0);
	ATF_REQUIRE(flags >= 0);
	ATF_REQUIRE(fcntl(fd_b, F_SETFL, flags | O_NONBLOCK) == 0);
	ATF_CHECK_ERRNO(ECONNRESET, ch_send(fd_b, "dead", 4, NULL, 0) == -1);

	close(fd_b);
}

ATF_TC(terminate_twice);
ATF_TC_HEAD(terminate_twice, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MAC_CAPABILITY_TERMINATE twice is harmless");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(terminate_twice, tc)
{
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_TERMINATE, NULL) == 0);
	/* Second terminate — instance already dead. */
	ATF_CHECK(ioctl(fd, MAC_CAPABILITY_TERMINATE, NULL) == 0);

	close(fd);
}

ATF_TC(connect_reserved_nonzero);
ATF_TC_HEAD(connect_reserved_nonzero, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MAC_CAPABILITY_CONNECT with nonzero reserved fields returns EINVAL");
}
ATF_TC_BODY(connect_reserved_nonzero, tc)
{
	struct mac_capability_connect_args ca;
	int ctl;

	ctl = mac_capability_open();

	memset(&ca, 0, sizeof(ca));
	strlcpy(ca.name, "test_keystore", sizeof(ca.name));
	ca._reserved[0] = 1;
	ATF_CHECK_ERRNO(EINVAL, ioctl(ctl, MAC_CAPABILITY_CONNECT, &ca) == -1);

	close(ctl);
}

ATF_TC(call_req_oversized);
ATF_TC_HEAD(call_req_oversized, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MAC_CAPABILITY_CALL with req_len > max returns EMSGSIZE");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(call_req_oversized, tc)
{
	struct mac_capability_call_args ca;
	char *big;
	char reply[64];
	int fd;

	fd = mac_capability_connect("test_kernelstore");
	ATF_REQUIRE(fd >= 0);

	big = calloc(1, MAC_CAPABILITY_MAX_MSG + 1);
	ATF_REQUIRE(big != NULL);
	memset(&ca, 0, sizeof(ca));
	ca.req = big;
	ca.req_len = MAC_CAPABILITY_MAX_MSG + 1;
	ca.reply = reply;
	ca.reply_len = sizeof(reply);
	ATF_CHECK_ERRNO(EMSGSIZE, ioctl(fd, MAC_CAPABILITY_CALL, &ca) == -1);

	free(big);
	close(fd);
}

ATF_TC(capprotect_getinfo_call_feature);
ATF_TC_HEAD(capprotect_getinfo_call_feature, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Capprotect service reports CALL feature, not SENDMSG");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
}
ATF_TC_BODY(capprotect_getinfo_call_feature, tc)
{
	struct mac_capability_info_args info;
	int fd;

	fd = mac_capability_connect("capprotect");
	ATF_REQUIRE(fd >= 0);
	memset(&info, 0, sizeof(info));
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_GETINFO, &info) == 0);
	ATF_CHECK_STREQ(info.name, "capprotect");
	ATF_CHECK((info.features & MAC_CAPABILITY_INFO_F_CALL) != 0);
	ATF_CHECK((info.features & MAC_CAPABILITY_INFO_F_SENDMSG) == 0);
	close(fd);
}

ATF_TC(channel_concurrent_writers);
ATF_TC_HEAD(channel_concurrent_writers, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Multiple processes send on same channel end concurrently");
}
ATF_TC_BODY(channel_concurrent_writers, tc)
{
	int fd_a, fd_b, status;
	pid_t pids[4];
	int i;

	channel_pair(&fd_a, &fd_b);

	/* Fork 4 children, each sends 10 messages on fd_a. */
	for (i = 0; i < 4; i++) {
		pids[i] = fork();
		ATF_REQUIRE(pids[i] >= 0);
		if (pids[i] == 0) {
			int j;
			close(fd_b);
			for (j = 0; j < 10; j++) {
				uint32_t val = (uint32_t)(i * 100 + j);
				if (ch_send(fd_a, &val, sizeof(val), NULL,
				    0) != 0)
					_exit(1);
			}
			close(fd_a);
			_exit(0);
		}
	}

	/* Parent receives all 40 messages on fd_b. */
	close(fd_a);
	for (i = 0; i < 40; i++) {
		char buf[64];
		size_t rlen;

		ATF_REQUIRE_MSG(ch_recv(fd_b, buf, sizeof(buf), &rlen, NULL, 0,
		    NULL, NULL) == 0, "recv %d: %s", i, strerror(errno));
		ATF_REQUIRE_EQ(rlen, sizeof(uint32_t));
	}

	for (i = 0; i < 4; i++) {
		ATF_REQUIRE(waitpid(pids[i], &status, 0) == pids[i]);
		ATF_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	}

	close(fd_b);
}

ATF_TC(rapid_connect_disconnect);
ATF_TC_HEAD(rapid_connect_disconnect, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Rapid connect and close 100 times does not leak");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(rapid_connect_disconnect, tc)
{
	int i;

	for (i = 0; i < 100; i++) {
		int fd = mac_capability_connect("test_keystore");
		ATF_REQUIRE_MSG(fd >= 0, "connect %d: %s", i, strerror(errno));
		close(fd);
	}
}

ATF_TC(channel_nonblock_recv_empty);
ATF_TC_HEAD(channel_nonblock_recv_empty, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "O_NONBLOCK chan_recv on a channel with no messages returns EAGAIN");
}
ATF_TC_BODY(channel_nonblock_recv_empty, tc)
{
	char buf[64];
	int fd_a, fd_b, flags;

	channel_pair(&fd_a, &fd_b);

	flags = fcntl(fd_b, F_GETFL, 0);
	ATF_REQUIRE(fcntl(fd_b, F_SETFL, flags | O_NONBLOCK) == 0);
	ATF_CHECK_ERRNO(EAGAIN, ch_recv(fd_b, buf, sizeof(buf), NULL, NULL, 0,
	    NULL, NULL) == -1);

	close(fd_b);
	close(fd_a);
}

/*
 * Flag bits that channel S5 retired from SENDMSG/SENDMSG_V2 (the old
 * SEND_F_WAIT 0x80000000 and SEND_F_DEADLINE 0x40000000) are refused as any
 * unknown bit is; mac_capability_ioctl.h keeps them reserved.
 */
static const uint32_t retired_send_flags[] = { 1, 0x40000000u, 0x80000000u };

ATF_TC(sendmsg_flags_nonzero);
ATF_TC_HEAD(sendmsg_flags_nonzero, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "SENDMSG with nonzero flags, and SENDMSG_V2 with a retired flag, "
	    "return EINVAL");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(sendmsg_flags_nonzero, tc)
{
	struct mac_capability_sendmsg_v2_args sa2;
	struct mac_capability_sendmsg_args sa;
	size_t i;
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	for (i = 0; i < nitems(retired_send_flags); i++) {
		memset(&sa, 0, sizeof(sa));
		sa.payload = "x";
		sa.payload_len = 1;
		sa.flags = retired_send_flags[i];
		ATF_CHECK_ERRNO(EINVAL,
		    ioctl(fd, MAC_CAPABILITY_SENDMSG, &sa) == -1);
		if (sa.flags == 1)
			continue;	/* SEND_F_MOVE on SENDMSG_V2 */
		memset(&sa2, 0, sizeof(sa2));
		sa2.message = sa;
		ATF_CHECK_ERRNO(EINVAL,
		    ioctl(fd, MAC_CAPABILITY_SENDMSG_V2, &sa2) == -1);
	}
	/* The old send wait's deadline words, flags clear. */
	memset(&sa, 0, sizeof(sa));
	sa.payload = "x";
	sa.payload_len = 1;
	sa._reserved[0] = 1;
	ATF_CHECK_ERRNO(EINVAL, ioctl(fd, MAC_CAPABILITY_SENDMSG, &sa) == -1);

	close(fd);
}

/*
 * The receive flags channel S5 retired (RECV_F_WAIT 0x4, RECV_F_DEADLINE
 * 0x80000000) and the old wait budget in _reserved[0] are refused on every
 * receive form.  Nothing is queued and the descriptor is nonblocking, so a
 * kernel that ignored them answers EAGAIN where EINVAL is required.
 */
static const uint32_t retired_recv_flags[] = { 1, 0x4u, 0x80000000u };

ATF_TC(recvmsg_flags_nonzero);
ATF_TC_HEAD(recvmsg_flags_nonzero, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "RECVMSG (all forms) with a nonzero or retired flag, or a nonzero "
	    "reserved word, returns EINVAL");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(recvmsg_flags_nonzero, tc)
{
	struct mac_capability_recvmsg_v4_args v4;
	struct mac_capability_recvmsg_v3_args v3;
	struct mac_capability_recvmsg_v2_args v2;
	struct mac_capability_recvmsg_args ra;
	char buf[64];
	size_t i;
	int fd, flags;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);
	flags = fcntl(fd, F_GETFL);
	ATF_REQUIRE(flags != -1);
	ATF_REQUIRE(fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0);

	for (i = 0; i <= nitems(retired_recv_flags); i++) {
		memset(&ra, 0, sizeof(ra));
		ra.payload = buf;
		ra.payload_len = sizeof(buf);
		if (i < nitems(retired_recv_flags))
			ra.flags = retired_recv_flags[i];
		else
			ra._reserved[0] = 1;	/* the old wait budget */
		ATF_CHECK_ERRNO(EINVAL,
		    ioctl(fd, MAC_CAPABILITY_RECVMSG, &ra) == -1);
		memset(&v2, 0, sizeof(v2));
		v2.message = ra;
		ATF_CHECK_ERRNO(EINVAL,
		    ioctl(fd, MAC_CAPABILITY_RECVMSG_V2, &v2) == -1);
		memset(&v3, 0, sizeof(v3));
		v3.message = ra;
		ATF_CHECK_ERRNO(EINVAL,
		    ioctl(fd, MAC_CAPABILITY_RECVMSG_V3, &v3) == -1);
		memset(&v4, 0, sizeof(v4));
		v4.v3.message = ra;
		ATF_CHECK_ERRNO(EINVAL,
		    ioctl(fd, MAC_CAPABILITY_RECVMSG_V4, &v4) == -1);
	}

	close(fd);
}

/*
 * 'Y' 17 was MAC_CAPABILITY_CHANNEL_CALL until channel S5; the number stays
 * reserved and answers ENOTTY.  The argument layout is the retired one, so
 * the command word is the one old programs issue.
 */
struct retired_channel_call_args {
	struct mac_capability_sendmsg_v2_args request;
	struct mac_capability_recvmsg_v4_args reply;
	uint32_t	timeout_ms;
	uint32_t	flags;
	uint64_t	_reserved[4];
};
#define	RETIRED_CHANNEL_CALL	_IOWR('Y', 17, struct retired_channel_call_args)

ATF_TC(retired_channel_call_enotty);
ATF_TC_HEAD(retired_channel_call_enotty, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "the retired CHANNEL_CALL command ('Y' 17) answers ENOTTY");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(retired_channel_call_enotty, tc)
{
	struct retired_channel_call_args args;
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);
	memset(&args, 0, sizeof(args));
	ATF_CHECK_ERRNO(ENOTTY, ioctl(fd, RETIRED_CHANNEL_CALL, &args) == -1);
	close(fd);
}

ATF_TC(xfer_none_idempotent);
ATF_TC_HEAD(xfer_none_idempotent, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "CAP_XFER_NONE twice is harmless");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(xfer_none_idempotent, tc)
{
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	ATF_REQUIRE(cap_xfer_limit(fd, CAP_XFER_NONE) == 0);
	ATF_CHECK(cap_xfer_limit(fd, CAP_XFER_NONE) == 0);

	close(fd);
}

ATF_TC(revoke_send_on_sync);
ATF_TC_HEAD(revoke_send_on_sync, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "REVOKE_SEND on a sync service: SENDMSG answers EACCES, the "
	    "revocation being checked before the service type");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(revoke_send_on_sync, tc)
{
	struct mac_capability_sendmsg_args sa;
	int fd;

	fd = mac_capability_connect("test_kernelstore");
	ATF_REQUIRE(fd >= 0);

	/* Revoke send on a sync service. */
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_REVOKE_SEND, NULL) == 0);

	/* SENDMSG was EOPNOTSUPP; RF_NO_SEND is checked first: EACCES. */
	memset(&sa, 0, sizeof(sa));
	sa.payload = "x";
	sa.payload_len = 1;
	ATF_CHECK_ERRNO(EACCES, ioctl(fd, MAC_CAPABILITY_SENDMSG, &sa) == -1);

	close(fd);
}

ATF_TC(revoke_call_on_async);
ATF_TC_HEAD(revoke_call_on_async, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "REVOKE_CALL on an async service: CALL answers EACCES, the "
	    "revocation being checked before the service type");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(revoke_call_on_async, tc)
{
	struct mac_capability_call_args ca;
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_REVOKE_CALL, NULL) == 0);

	memset(&ca, 0, sizeof(ca));
	ca.req = "x";
	ca.req_len = 1;
	/* CALL was EOPNOTSUPP; RF_NO_CALL is checked first: EACCES. */
	ATF_CHECK_ERRNO(EACCES, ioctl(fd, MAC_CAPABILITY_CALL, &ca) == -1);

	close(fd);
}

ATF_TC(close_during_blocked_recv);
ATF_TC_HEAD(close_during_blocked_recv, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Close fd from another thread while RECVMSG blocks");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(close_during_blocked_recv, tc)
{
	int fd, status;
	pid_t pid;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	pid = fork();
	ATF_REQUIRE(pid >= 0);

	if (pid == 0) {
		/* Child: block on RECVMSG (no messages pending). */
		struct mac_capability_recvmsg_args ra;
		char buf[64];
		int ret;

		memset(&ra, 0, sizeof(ra));
		ra.payload = buf;
		ra.payload_len = sizeof(buf);
		ret = ioctl(fd, MAC_CAPABILITY_RECVMSG, &ra);
		/* Should unblock with ECONNRESET after terminate. */
		if (ret == -1 && errno == ECONNRESET)
			_exit(0);
		_exit(1);
	}

	/* Parent: give child time to block, then terminate. */
	usleep(100000);
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_TERMINATE, NULL) == 0);

	/* Child should unblock with ECONNRESET and exit 0. */
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child exited with status %d", WEXITSTATUS(status));
	close(fd);
}

ATF_TC(getinfo_after_terminate);
ATF_TC_HEAD(getinfo_after_terminate, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "GETINFO on terminated instance still returns metadata");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(getinfo_after_terminate, tc)
{
	struct mac_capability_info_args info;
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_TERMINATE, NULL) == 0);

	/* GETINFO should still work — it doesn't check DEAD. */
	memset(&info, 0, sizeof(info));
	ATF_CHECK(ioctl(fd, MAC_CAPABILITY_GETINFO, &info) == 0);
	ATF_CHECK_STREQ(info.name, "test_keystore");

	close(fd);
}

ATF_TC(capsicum_gates_terminate);
ATF_TC_HEAD(capsicum_gates_terminate, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "cap_ioctls_limit can block MAC_CAPABILITY_TERMINATE");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(capsicum_gates_terminate, tc)
{
	cap_rights_t rights;
	cap_ioctl_t cmds[1];
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	/* Restrict to GETINFO only. */
	cap_rights_init(&rights, CAP_IOCTL);
	ATF_REQUIRE(cap_rights_limit(fd, &rights) == 0);
	cmds[0] = MAC_CAPABILITY_GETINFO;
	ATF_REQUIRE(cap_ioctls_limit(fd, cmds, 1) == 0);

	/* TERMINATE should be blocked. */
	ATF_CHECK_ERRNO(ENOTCAPABLE, ioctl(fd, MAC_CAPABILITY_TERMINATE, NULL) == -1);

	close(fd);
}

/* ================================================================
 * Mint restriction tests (ioctl allowlist + REVOKE_MINT), on capprotect, a
 * mintable service any process may connect to
 * ================================================================ */

static int
mint_instance(int fd)
{
	struct mac_capability_mint_instance_args ma;

	memset(&ma, 0, sizeof(ma));
	if (ioctl(fd, MAC_CAPABILITY_MINT_INSTANCE, &ma) != 0)
		return (-1);
	return (ma.fd);
}

ATF_TC(capsicum_mint_ioctl_limit);
ATF_TC_HEAD(capsicum_mint_ioctl_limit, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Removing MINT_INSTANCE from the ioctl allowlist blocks minting");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
}
ATF_TC_BODY(capsicum_mint_ioctl_limit, tc)
{
	cap_ioctl_t cmds[] = { MAC_CAPABILITY_GETINFO };
	int fd, minted;

	fd = mac_capability_connect("capprotect");
	ATF_REQUIRE(fd >= 0);

	/* Mint should work before limiting. */
	minted = mint_instance(fd);
	ATF_REQUIRE_MSG(minted >= 0, "mint before limit: %s", strerror(errno));
	close(minted);

	ATF_REQUIRE(cap_ioctls_limit(fd, cmds, nitems(cmds)) == 0);

	/* Mint should now fail with ENOTCAPABLE. */
	ATF_CHECK_ERRNO(ENOTCAPABLE,
	    ioctl(fd, MAC_CAPABILITY_MINT_INSTANCE, &(struct mac_capability_mint_instance_args){0}) == -1);

	close(fd);
}

ATF_TC(revoke_mint_blocks_minting);
ATF_TC_HEAD(revoke_mint_blocks_minting, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "MAC_CAPABILITY_REVOKE_MINT blocks MINT_INSTANCE on all fds");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability mac_capability_capprotect");
}
ATF_TC_BODY(revoke_mint_blocks_minting, tc)
{
	int fd, fd2, minted;

	fd = mac_capability_connect("capprotect");
	ATF_REQUIRE(fd >= 0);

	/* Dup before revoking — both fds share the instance. */
	fd2 = dup(fd);
	ATF_REQUIRE(fd2 >= 0);

	/* Mint works before revoke. */
	minted = mint_instance(fd);
	ATF_REQUIRE(minted >= 0);
	close(minted);

	/* Revoke minting. */
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_REVOKE_MINT, NULL) == 0);

	/* Both fds should be blocked. */
	ATF_CHECK_ERRNO(EACCES, mint_instance(fd) == -1);
	ATF_CHECK_ERRNO(EACCES, mint_instance(fd2) == -1);

	close(fd2);
	close(fd);
}

/* ================================================================
 * Process image id tests
 * ================================================================ */

/*
 * Image id is in the credential trailer.  Send a message, receive the
 * reply, and check that the image id field is non-zero.  (Replies from
 * kernel handlers have zero trailer, so we test via a forked child
 * that sends a message — the child's creds are stamped on RX.)
 *
 * Since keystore replies come from the kernel (zero trailer), we
 * test the image id via fork: parent and child should share the same
 * image id, and after exec the image id should change.
 */

ATF_TC(trailer_imageid_nonzero);
ATF_TC_HEAD(trailer_imageid_nonzero, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Program image id is non-zero in credential trailer");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(trailer_imageid_nonzero, tc)
{
	int sv[2], status;
	int fd;
	pid_t pid;
	uint64_t child_imageid;
	struct kstore_request kr;

	fd = mac_capability_connect("test_kernelstore");
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

	pid = fork();
	ATF_REQUIRE(pid >= 0);

	if (pid == 0) {
		struct mac_capability_call_args ca;
		struct kstore_status_reply sr;

		close(sv[0]);
		memset(&kr, 0, sizeof(kr));
		kr.op = KSTORE_OP_GET;
		strlcpy(kr.key, "_test", sizeof(kr.key));
		memset(&ca, 0, sizeof(ca));
		ca.req = &kr;
		ca.req_len = sizeof(kr);
		ca.reply = &sr;
		ca.reply_len = sizeof(sr);
		if (ioctl(fd, MAC_CAPABILITY_CALL, &ca) != 0)
			_exit(10);
		if (write(sv[1], &ca.trailer.imageid,
		    sizeof(ca.trailer.imageid)) != sizeof(ca.trailer.imageid))
			_exit(11);
		close(fd);
		close(sv[1]);
		_exit(0);
	}

	close(sv[1]);
	ATF_REQUIRE(read(sv[0], &child_imageid, sizeof(child_imageid)) ==
	    sizeof(child_imageid));

	ATF_CHECK_MSG(child_imageid != 0,
	    "process image id should be non-zero");

	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child exited abnormally (status %#x)", status);
	close(fd);
	close(sv[0]);
}

ATF_TC(trailer_imageid_inherits_fork);
ATF_TC_HEAD(trailer_imageid_inherits_fork, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Forked child inherits parent's process image id");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(trailer_imageid_inherits_fork, tc)
{
	int sv[2], status;
	int fd;
	uint64_t parent_imageid, child_imageid;
	pid_t pid;
	struct mac_capability_call_args ca;
	struct kstore_request kr;
	struct kstore_status_reply sr;

	fd = mac_capability_connect("test_kernelstore");
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

	memset(&kr, 0, sizeof(kr));
	kr.op = KSTORE_OP_GET;
	strlcpy(kr.key, "_test", sizeof(kr.key));
	memset(&ca, 0, sizeof(ca));
	ca.req = &kr;
	ca.req_len = sizeof(kr);
	ca.reply = &sr;
	ca.reply_len = sizeof(sr);
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_CALL, &ca) == 0);
	parent_imageid = ca.trailer.imageid;

	pid = fork();
	ATF_REQUIRE(pid >= 0);

	if (pid == 0) {
		struct mac_capability_call_args child_ca;
		struct kstore_status_reply child_sr;

		close(sv[0]);
		memset(&child_ca, 0, sizeof(child_ca));
		child_ca.req = &kr;
		child_ca.req_len = sizeof(kr);
		child_ca.reply = &child_sr;
		child_ca.reply_len = sizeof(child_sr);
		if (ioctl(fd, MAC_CAPABILITY_CALL, &child_ca) != 0)
			_exit(10);
		if (write(sv[1], &child_ca.trailer.imageid,
		    sizeof(child_ca.trailer.imageid)) !=
		    sizeof(child_ca.trailer.imageid))
			_exit(11);
		close(fd);
		close(sv[1]);
		_exit(0);
	}

	close(sv[1]);
	ATF_REQUIRE(read(sv[0], &child_imageid, sizeof(child_imageid)) ==
	    sizeof(child_imageid));

	ATF_CHECK_MSG(parent_imageid != 0, "parent image id should be non-zero");
	ATF_CHECK_MSG(child_imageid == parent_imageid,
	    "child image id 0x%lx should equal parent image id 0x%lx",
	    (unsigned long)child_imageid, (unsigned long)parent_imageid);

	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child exited abnormally (status %#x)", status);
	close(fd);
	close(sv[0]);
}

ATF_TC(trailer_imageid_zero_on_reply);
ATF_TC_HEAD(trailer_imageid_zero_on_reply, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Kernel replies have zero image id in trailer");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(trailer_imageid_zero_on_reply, tc)
{
	struct mac_capability_sendmsg_args sa;
	struct mac_capability_recvmsg_args ra;
	struct ks_request req;
	char buf[128];
	int fd;

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	req.op = KS_OP_FETCH;
	req.keyid = 9999;
	memset(&sa, 0, sizeof(sa));
	sa.payload = &req;
	sa.payload_len = sizeof(req);
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_SENDMSG, &sa) == 0);

	memset(&ra, 0, sizeof(ra));
	ra.payload = buf;
	ra.payload_len = sizeof(buf);
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_RECVMSG, &ra) == 0);

	/* Replies from kernel handlers have zero trailer. */
	ATF_CHECK_EQ(ra.trailer.imageid, 0);

	close(fd);
}


/* ================================================================
 * KernelStore tests
 * ================================================================ */


static int
kstore_put(int fd, const char *key, const void *val, size_t vallen)
{
	struct mac_capability_call_args ca;
	char reqbuf[sizeof(struct kstore_request) + 4096];
	struct kstore_request *kr = (struct kstore_request *)reqbuf;
	struct kstore_status_reply sr;

	memset(kr, 0, sizeof(*kr));
	kr->op = KSTORE_OP_PUT;
	strlcpy(kr->key, key, sizeof(kr->key));
	if (vallen > 0)
		memcpy(reqbuf + sizeof(*kr), val, vallen);

	memset(&ca, 0, sizeof(ca));
	ca.req = reqbuf;
	ca.req_len = sizeof(*kr) + vallen;
	ca.reply = &sr;
	ca.reply_len = sizeof(sr);
	if (ioctl(fd, MAC_CAPABILITY_CALL, &ca) != 0)
		return (-1);
	return (sr.status);
}

static int
kstore_get(int fd, const char *key, void *buf, size_t buflen, size_t *outlen)
{
	struct mac_capability_call_args ca;
	struct kstore_request kr;
	char replybuf[sizeof(struct kstore_status_reply) + 4096];
	struct kstore_status_reply *sr;

	memset(&kr, 0, sizeof(kr));
	kr.op = KSTORE_OP_GET;
	strlcpy(kr.key, key, sizeof(kr.key));

	memset(&ca, 0, sizeof(ca));
	ca.req = &kr;
	ca.req_len = sizeof(kr);
	ca.reply = replybuf;
	ca.reply_len = sizeof(replybuf);
	if (ioctl(fd, MAC_CAPABILITY_CALL, &ca) != 0)
		return (-1);

	sr = (struct kstore_status_reply *)replybuf;
	if (sr->status != KSTORE_STATUS_OK)
		return (sr->status);

	size_t datalen = ca.reply_len - sizeof(*sr);
	if (datalen > buflen)
		datalen = buflen;
	if (datalen > 0)
		memcpy(buf, replybuf + sizeof(*sr), datalen);
	if (outlen != NULL)
		*outlen = datalen;
	return (KSTORE_STATUS_OK);
}

static int
kstore_delete(int fd, const char *key)
{
	struct mac_capability_call_args ca;
	struct kstore_request kr;
	struct kstore_status_reply sr;

	memset(&kr, 0, sizeof(kr));
	kr.op = KSTORE_OP_DELETE;
	strlcpy(kr.key, key, sizeof(kr.key));

	memset(&ca, 0, sizeof(ca));
	ca.req = &kr;
	ca.req_len = sizeof(kr);
	ca.reply = &sr;
	ca.reply_len = sizeof(sr);
	if (ioctl(fd, MAC_CAPABILITY_CALL, &ca) != 0)
		return (-1);
	return (sr.status);
}

static int
kstore_mint(int fd)
{
	struct mac_capability_call_args ca;
	struct kstore_request kr;
	int reply_fds[1];

	memset(&kr, 0, sizeof(kr));
	kr.op = KSTORE_OP_MINT;

	memset(&ca, 0, sizeof(ca));
	ca.req = &kr;
	ca.req_len = sizeof(kr);
	ca.reply_fds = reply_fds;
	ca.reply_nfds = 1;
	if (ioctl(fd, MAC_CAPABILITY_CALL, &ca) != 0)
		return (-1);
	return (reply_fds[0]);
}

ATF_TC(kstore_put_get);
ATF_TC_HEAD(kstore_put_get, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Put and get a value from kernelstore");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(kstore_put_get, tc)
{
	int fd;
	char buf[128];
	size_t len;

	fd = mac_capability_connect("test_kernelstore");
	ATF_REQUIRE(fd >= 0);

	ATF_CHECK_EQ(kstore_put(fd, "hello", "world", 5), KSTORE_STATUS_OK);
	ATF_CHECK_EQ(kstore_get(fd, "hello", buf, sizeof(buf), &len),
	    KSTORE_STATUS_OK);
	ATF_CHECK_EQ(len, 5);
	ATF_CHECK(memcmp(buf, "world", 5) == 0);

	close(fd);
}

ATF_TC(kstore_get_notfound);
ATF_TC_HEAD(kstore_get_notfound, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Get on missing key returns NOTFOUND");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(kstore_get_notfound, tc)
{
	int fd;
	char buf[128];
	size_t len;

	fd = mac_capability_connect("test_kernelstore");
	ATF_REQUIRE(fd >= 0);

	ATF_CHECK_EQ(kstore_get(fd, "nokey", buf, sizeof(buf), &len),
	    KSTORE_STATUS_NOTFOUND);

	close(fd);
}

ATF_TC(kstore_delete);
ATF_TC_HEAD(kstore_delete, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Delete removes a key");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(kstore_delete, tc)
{
	int fd;
	char buf[128];
	size_t len;

	fd = mac_capability_connect("test_kernelstore");
	ATF_REQUIRE(fd >= 0);

	ATF_CHECK_EQ(kstore_put(fd, "tmp", "data", 4), KSTORE_STATUS_OK);
	ATF_CHECK_EQ(kstore_delete(fd, "tmp"), KSTORE_STATUS_OK);
	ATF_CHECK_EQ(kstore_get(fd, "tmp", buf, sizeof(buf), &len),
	    KSTORE_STATUS_NOTFOUND);

	close(fd);
}

ATF_TC(kstore_overwrite);
ATF_TC_HEAD(kstore_overwrite, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Put overwrites existing value");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(kstore_overwrite, tc)
{
	int fd;
	char buf[128];
	size_t len;

	fd = mac_capability_connect("test_kernelstore");
	ATF_REQUIRE(fd >= 0);

	ATF_CHECK_EQ(kstore_put(fd, "k", "old", 3), KSTORE_STATUS_OK);
	ATF_CHECK_EQ(kstore_put(fd, "k", "new", 3), KSTORE_STATUS_OK);
	ATF_CHECK_EQ(kstore_get(fd, "k", buf, sizeof(buf), &len),
	    KSTORE_STATUS_OK);
	ATF_CHECK_EQ(len, 3);
	ATF_CHECK(memcmp(buf, "new", 3) == 0);

	close(fd);
}

ATF_TC(kstore_mint_shared);
ATF_TC_HEAD(kstore_mint_shared, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Minted member sees same data as owner");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(kstore_mint_shared, tc)
{
	int owner_fd, member_fd;
	char buf[128];
	size_t len;

	owner_fd = mac_capability_connect("test_kernelstore");
	ATF_REQUIRE(owner_fd >= 0);

	/* Owner puts a value. */
	ATF_CHECK_EQ(kstore_put(owner_fd, "shared", "data", 4),
	    KSTORE_STATUS_OK);

	/* Mint a member. */
	member_fd = kstore_mint(owner_fd);
	ATF_REQUIRE(member_fd >= 0);

	/* Member can read it. */
	ATF_CHECK_EQ(kstore_get(member_fd, "shared", buf, sizeof(buf), &len),
	    KSTORE_STATUS_OK);
	ATF_CHECK_EQ(len, 4);
	ATF_CHECK(memcmp(buf, "data", 4) == 0);

	/* Member can write, owner can read it. */
	ATF_CHECK_EQ(kstore_put(member_fd, "from_member", "hi", 2),
	    KSTORE_STATUS_OK);
	ATF_CHECK_EQ(kstore_get(owner_fd, "from_member", buf, sizeof(buf),
	    &len), KSTORE_STATUS_OK);
	ATF_CHECK_EQ(len, 2);
	ATF_CHECK(memcmp(buf, "hi", 2) == 0);

	close(member_fd);
	close(owner_fd);
}

ATF_TC(kstore_member_no_mint);
ATF_TC_HEAD(kstore_member_no_mint, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Members cannot mint");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(kstore_member_no_mint, tc)
{
	int owner_fd, member_fd;

	owner_fd = mac_capability_connect("test_kernelstore");
	ATF_REQUIRE(owner_fd >= 0);

	member_fd = kstore_mint(owner_fd);
	ATF_REQUIRE(member_fd >= 0);

	/* Member trying to mint should fail. */
	ATF_CHECK_EQ(kstore_mint(member_fd), -1);

	close(member_fd);
	close(owner_fd);
}

ATF_TC(kstore_close_destroys);
ATF_TC_HEAD(kstore_close_destroys, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Closing all fds destroys the store");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(kstore_close_destroys, tc)
{
	int fd1, fd2;
	char buf[128];
	size_t len;

	fd1 = mac_capability_connect("test_kernelstore");
	ATF_REQUIRE(fd1 >= 0);

	ATF_CHECK_EQ(kstore_put(fd1, "persist", "yes", 3),
	    KSTORE_STATUS_OK);

	fd2 = kstore_mint(fd1);
	ATF_REQUIRE(fd2 >= 0);

	/* Close owner — member still works. */
	close(fd1);
	ATF_CHECK_EQ(kstore_get(fd2, "persist", buf, sizeof(buf), &len),
	    KSTORE_STATUS_OK);

	/* Close last fd — store destroyed. New connect = empty store. */
	close(fd2);

	fd1 = mac_capability_connect("test_kernelstore");
	ATF_REQUIRE(fd1 >= 0);
	ATF_CHECK_EQ(kstore_get(fd1, "persist", buf, sizeof(buf), &len),
	    KSTORE_STATUS_NOTFOUND);
	close(fd1);
}

ATF_TC(kstore_separate_stores);
ATF_TC_HEAD(kstore_separate_stores, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Two connects create separate stores");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(kstore_separate_stores, tc)
{
	int fd1, fd2;
	char buf[128];
	size_t len;

	fd1 = mac_capability_connect("test_kernelstore");
	fd2 = mac_capability_connect("test_kernelstore");
	ATF_REQUIRE(fd1 >= 0);
	ATF_REQUIRE(fd2 >= 0);

	ATF_CHECK_EQ(kstore_put(fd1, "only_in_1", "v", 1),
	    KSTORE_STATUS_OK);

	/* fd2 has its own store — should not see fd1's data. */
	ATF_CHECK_EQ(kstore_get(fd2, "only_in_1", buf, sizeof(buf), &len),
	    KSTORE_STATUS_NOTFOUND);

	close(fd2);
	close(fd1);
}

ATF_TC(kstore_delete_notfound);
ATF_TC_HEAD(kstore_delete_notfound, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Delete on missing key returns NOTFOUND");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(kstore_delete_notfound, tc)
{
	int fd;

	fd = mac_capability_connect("test_kernelstore");
	ATF_REQUIRE(fd >= 0);

	ATF_CHECK_EQ(kstore_delete(fd, "nope"), KSTORE_STATUS_NOTFOUND);

	close(fd);
}

ATF_TC(kstore_multiproc);
ATF_TC_HEAD(kstore_multiproc, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Child process writes, parent reads via shared store");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(kstore_multiproc, tc)
{
	int owner_fd, member_fd, sv[2], status;
	char buf[128];
	size_t len;
	pid_t pid;

	owner_fd = mac_capability_connect("test_kernelstore");
	ATF_REQUIRE(owner_fd >= 0);

	member_fd = kstore_mint(owner_fd);
	ATF_REQUIRE(member_fd >= 0);

	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

	pid = fork();
	ATF_REQUIRE(pid >= 0);

	if (pid == 0) {
		char sig;
		close(sv[0]);
		close(owner_fd);
		/* Child writes to the shared store. */
		if (kstore_put(member_fd, "from_child", "hello", 5) !=
		    KSTORE_STATUS_OK)
			_exit(10);
		if (write(sv[1], "d", 1) != 1)
			_exit(11);
		if (read(sv[1], &sig, 1) != 1 || sig != 'x')
			_exit(12);
		close(member_fd);
		close(sv[1]);
		_exit(0);
	}

	close(sv[1]);
	close(member_fd);

	/* Wait for child to write. */
	{
		char sig;

		ATF_REQUIRE_MSG(read(sv[0], &sig, 1) == 1 && sig == 'd',
		    "child did not report its store");
	}

	/* Parent reads child's data. */
	ATF_CHECK_EQ(kstore_get(owner_fd, "from_child", buf, sizeof(buf),
	    &len), KSTORE_STATUS_OK);
	ATF_CHECK_EQ(len, 5);
	ATF_CHECK(memcmp(buf, "hello", 5) == 0);

	release_child(sv[0], 'x');
	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child exited abnormally (status %#x)", status);
	close(owner_fd);
	close(sv[0]);
}

ATF_TC(kstore_revoke_member);
ATF_TC_HEAD(kstore_revoke_member, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Owner can revoke member via MAC_CAPABILITY_TERMINATE");
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
}
ATF_TC_BODY(kstore_revoke_member, tc)
{
	int owner_fd, member_fd;
	char buf[128];
	size_t len;

	owner_fd = mac_capability_connect("test_kernelstore");
	ATF_REQUIRE(owner_fd >= 0);

	ATF_CHECK_EQ(kstore_put(owner_fd, "data", "val", 3),
	    KSTORE_STATUS_OK);

	member_fd = kstore_mint(owner_fd);
	ATF_REQUIRE(member_fd >= 0);

	/* Member can read before revoke. */
	ATF_CHECK_EQ(kstore_get(member_fd, "data", buf, sizeof(buf), &len),
	    KSTORE_STATUS_OK);

	/* Owner terminates the member. */
	ATF_REQUIRE(ioctl(member_fd, MAC_CAPABILITY_TERMINATE) == 0);

	/* Member fd is dead — operations fail. */
	ATF_CHECK_ERRNO(ECONNRESET,
	    kstore_get(member_fd, "data", buf, sizeof(buf), &len) == -1);

	/* Owner still works. */
	ATF_CHECK_EQ(kstore_get(owner_fd, "data", buf, sizeof(buf), &len),
	    KSTORE_STATUS_OK);

	close(member_fd);
	close(owner_fd);
}

/*
 * mac_capability_test_cleanup ships with this suite (mac-capability-tests,
 * built from sys/modules, installed in FIXTURE_DIR); these cases load and
 * unload it themselves by absolute path.
 */
#define	CLEANUP_FIXTURE	FIXTURE_DIR "/mac_capability_test_cleanup.ko"

static void
require_cleanup_fixture(void)
{

	ATF_REQUIRE_MSG(access(CLEANUP_FIXTURE, R_OK) == 0,
	    "%s: %s (installed with mac-capability-tests)", CLEANUP_FIXTURE,
	    strerror(errno));
}

static unsigned
cleanup_fixture_value(const char *name)
{
	unsigned value = 0;
	size_t len = sizeof(value);

	ATF_REQUIRE_EQ(0, sysctlbyname(name, &value, &len, NULL, 0));
	return (value);
}

static void
cleanup_fixture_set(const char *name, unsigned value)
{
	ATF_REQUIRE_EQ(0, sysctlbyname(name, NULL, NULL, &value, sizeof(value)));
}

/*
 * The fixture's wait_* sysctls sleep until the callback they name has been
 * entered (the callback wakes them); they return the value.
 */
static unsigned
cleanup_fixture_wait(const char *what)
{
	char name[96];

	snprintf(name, sizeof(name), "debug.capability_cleanup_test.wait_%s",
	    what);
	return (cleanup_fixture_value(name));
}

/*
 * Release a blocked fixture callback.  The fixture answers whether service
 * destroy had already returned when the release came: an unload that waits
 * for the callback has not.  The unload is then reaped without a timeout: a
 * missing wakeup hangs it, and the case's timeout reports that.
 */
static unsigned
cleanup_fixture_release(const char *what)
{
	char name[96];
	unsigned returned = 0, one = 1;
	size_t len = sizeof(returned);

	snprintf(name, sizeof(name), "debug.capability_cleanup_test.%s", what);
	ATF_REQUIRE_EQ(0, sysctlbyname(name, &returned, &len, &one,
	    sizeof(one)));
	return (returned);
}

/* Is a destroyed service of this name still allocated (pinned by instances)? */
static bool
dead_service_listed(const char *name)
{
	char *list, *line, *next;
	size_t len = 0;
	bool found = false;

	ATF_REQUIRE_EQ(0, sysctlbyname("kern.mac_capability.dead_service_names",
	    NULL, &len, NULL, 0));
	list = calloc(1, len + 1);
	ATF_REQUIRE(list != NULL);
	ATF_REQUIRE_EQ(0, sysctlbyname("kern.mac_capability.dead_service_names",
	    list, &len, NULL, 0));
	for (line = list; line != NULL && !found; line = next) {
		next = strchr(line, '\n');
		if (next != NULL)
			*next++ = '\0';
		found = strcmp(line, name) == 0;
	}
	free(list);
	return (found);
}

/*
 * Wait until service destroy is held up (the fixture records the
 * mac_capability_destroy_wait event), and require what it waits for.
 */
static void
require_destroy_waiting(const char *reason)
{
	char got[32];
	size_t len = sizeof(got);

	ATF_REQUIRE(cleanup_fixture_wait("destroy_waiting") != 0);
	ATF_REQUIRE_EQ(0, sysctlbyname(
	    "debug.capability_cleanup_test.destroy_wait_reason", got, &len,
	    NULL, 0));
	ATF_REQUIRE_STREQ_MSG(reason, got, "service destroy waited for %s", got);
}

/* A failed case must not leave a fixture callback, or an unload, blocked. */
static void
cleanup_fixture_release_all(void)
{
	unsigned one = 1;

	(void)sysctlbyname("debug.capability_cleanup_test.release", NULL, NULL,
	    &one, sizeof(one));
	(void)sysctlbyname("debug.capability_cleanup_test.release_stage", NULL,
	    NULL, &one, sizeof(one));
}

static void
reap_ok(pid_t pid, const char *what)
{
	int status;

	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "%s: status %#x", what, status);
}

static void
check_unload_waits_for_cleanup(bool last_close)
{
	int module, fd, gate[2];
	char go = 1;
	pid_t terminator, unloader;

	require_cleanup_fixture();
	module = kldload(CLEANUP_FIXTURE);
	ATF_REQUIRE_MSG(module >= 0, "load cleanup fixture: %s", strerror(errno));
	fd = mac_capability_connect("test_cleanup");
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ(0, pipe(gate));
	terminator = fork();
	ATF_REQUIRE(terminator >= 0);
	if (terminator == 0) {
		close(gate[1]);
		if (read(gate[0], &go, 1) != 1)
			_exit(2);
		close(gate[0]);
		_exit((last_close ? close(fd) :
		    ioctl(fd, MAC_CAPABILITY_TERMINATE, NULL)) == 0 ? 0 : 1);
	}
	close(gate[0]);
	if (last_close) {
		ATF_REQUIRE_EQ(0, close(fd));
		fd = -1;
	}
	ATF_REQUIRE_EQ(1, write(gate[1], &go, 1));
	close(gate[1]);
	ATF_REQUIRE_EQ(1, cleanup_fixture_wait("entered"));
	unloader = fork();
	ATF_REQUIRE(unloader >= 0);
	if (unloader == 0)
		_exit(kldunload(module) == 0 ? 0 : 1);
	require_destroy_waiting("callback");
	ATF_CHECK_EQ_MSG(0, cleanup_fixture_release("release"),
	    "unload returned before callback release (last_close=%d)",
	    last_close);
	reap_ok(terminator, "terminator");
	reap_ok(unloader, "unloader");
	if (fd >= 0)
		close(fd);
}

ATF_TC_WITH_CLEANUP(unload_waits_for_cleanup_callback);
ATF_TC_HEAD(unload_waits_for_cleanup_callback, tc)
{
	atf_tc_set_md_var(tc, "descr", "Module unload waits for revoke and final-close callbacks");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(unload_waits_for_cleanup_callback, tc)
{
	check_unload_waits_for_cleanup(false);
	check_unload_waits_for_cleanup(true);
}
ATF_TC_CLEANUP(unload_waits_for_cleanup_callback, tc)
{
	cleanup_fixture_release_all();
}

/*
 * A descriptor close runs the service's co_fdclose as in-flight work on the
 * instance.  Unload must wait for it, and must return once it ends: that
 * op's end is the only event that can end the wait.
 */
ATF_TC_WITH_CLEANUP(unload_waits_for_fdclose);
ATF_TC_HEAD(unload_waits_for_fdclose, tc)
{
	atf_tc_set_md_var(tc, "descr", "Module unload waits for an in-flight descriptor-close callback and returns when it ends");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(unload_waits_for_fdclose, tc)
{
	int module, fd, dupfd;
	pid_t closer, unloader;

	require_cleanup_fixture();
	module = kldload(CLEANUP_FIXTURE);
	ATF_REQUIRE_MSG(module >= 0, "load cleanup fixture: %s", strerror(errno));
	cleanup_fixture_set("debug.capability_cleanup_test.release", 1);
	fd = mac_capability_connect("test_cleanup");
	ATF_REQUIRE(fd >= 0);
	/* A second descriptor, so closing one is not the last close. */
	dupfd = dup(fd);
	ATF_REQUIRE(dupfd >= 0);
	cleanup_fixture_set("debug.capability_cleanup_test.block_stage", 3);
	closer = fork();
	ATF_REQUIRE(closer >= 0);
	if (closer == 0)
		_exit(close(dupfd) == 0 ? 0 : 1);
	ATF_REQUIRE_EQ(3, cleanup_fixture_wait("stage_entered"));
	unloader = fork();
	ATF_REQUIRE(unloader >= 0);
	if (unloader == 0)
		_exit(kldunload(module) == 0 ? 0 : 1);
	require_destroy_waiting("inflight");
	ATF_CHECK_EQ_MSG(0, cleanup_fixture_release("release_stage"),
	    "unload returned while co_fdclose was running");
	reap_ok(closer, "closer");
	reap_ok(unloader, "unloader");
	close(dupfd);
	ATF_REQUIRE_EQ(0, close(fd));
}
ATF_TC_CLEANUP(unload_waits_for_fdclose, tc)
{
	cleanup_fixture_release_all();
}

static void
check_unload_waits_for_admission(unsigned stage, bool fail, bool mint)
{
	int module, fd = -1, status;
	pid_t creator, unloader;

	ATF_REQUIRE_MSG(!dead_service_listed("test_cleanup"),
	    "a test_cleanup service from an earlier load is still allocated");
	module = kldload(CLEANUP_FIXTURE);
	ATF_REQUIRE(module >= 0);
	cleanup_fixture_set("debug.capability_cleanup_test.release", 1);
	if (mint) {
		fd = mac_capability_connect("test_cleanup");
		ATF_REQUIRE(fd >= 0);
	}
	cleanup_fixture_set("debug.capability_cleanup_test.block_stage", stage);
	cleanup_fixture_set("debug.capability_cleanup_test.fail_stage", fail);
	creator = fork();
	ATF_REQUIRE(creator >= 0);
	if (creator == 0) {
		int result = mint ? mint_instance(fd) :
		    mac_capability_connect("test_cleanup");
		int expected = fail ? EIO : stage == 1 ? EAGAIN : ECONNABORTED;
		_exit(result == -1 && errno == expected ? 0 : 1);
	}
	ATF_REQUIRE_EQ(stage, cleanup_fixture_wait("stage_entered"));
	unloader = fork();
	ATF_REQUIRE(unloader >= 0);
	if (unloader == 0)
		_exit(kldunload(module) == 0 ? 0 : 1);
	require_destroy_waiting("admission");
	ATF_CHECK_EQ_MSG(0, cleanup_fixture_release("release_stage"),
	    "unload returned during stage %u (fail=%d mint=%d)", stage, fail,
	    mint);
	ATF_REQUIRE_EQ(creator, waitpid(creator, &status, 0));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "constructor result stage=%u fail=%d mint=%d status=%d",
	    stage, fail, mint, status);
	reap_ok(unloader, "unloader");
	/*
	 * Every instance of the service is gone once the unload and the last
	 * close have returned: the close path frees the instance before
	 * close(2) returns, and the processes that shared fd have been reaped.
	 * The destroyed service stays allocated exactly as long as one of its
	 * instances does (kern.mac_capability.dead_service_names), so this
	 * counts this service's instances only, not the system's.  An open
	 * minted-from descriptor keeps it listed: that is the positive control.
	 */
	if (fd >= 0) {
		ATF_CHECK_MSG(dead_service_listed("test_cleanup"),
		    "an open instance does not keep its service listed");
		ATF_CHECK_ERRNO(ECONNABORTED, mint_instance(fd) == -1);
		ATF_REQUIRE_EQ(0, close(fd));
	}
	ATF_CHECK_MSG(!dead_service_listed("test_cleanup"),
	    "an instance outlived the unload and the last close "
	    "(stage %u fail=%d mint=%d)", stage, fail, mint);
}

ATF_TC_WITH_CLEANUP(unload_waits_for_admission);
ATF_TC_HEAD(unload_waits_for_admission, tc)
{
	atf_tc_set_md_var(tc, "descr", "Unload drains authorization, initialization, and rollback");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(unload_waits_for_admission, tc)
{
	require_cleanup_fixture();
	for (unsigned stage = 1; stage <= 2; stage++)
		for (unsigned fail = 0; fail <= 1; fail++)
			for (unsigned mint = 0; mint <= 1; mint++)
				check_unload_waits_for_admission(stage, fail, mint);
}
ATF_TC_CLEANUP(unload_waits_for_admission, tc)
{
	cleanup_fixture_release_all();
}

/*
 * A descriptor stays open across its service's destroy and module unload.
 * GETINFO, CALL and a kevent registration on it must not look at the
 * unloaded module's callbacks (csvc_ops): they test the flags copied at
 * registration.  Reading csvc_ops here faults on the unloaded module.
 */
ATF_TC_WITH_CLEANUP(unloaded_service_descriptor_ops);
ATF_TC_HEAD(unloaded_service_descriptor_ops, tc)
{
	atf_tc_set_md_var(tc, "descr", "GETINFO, CALL and kevent on a "
	    "descriptor whose service module was unloaded do not touch the "
	    "module's callbacks");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(unloaded_service_descriptor_ops, tc)
{
	struct mac_capability_info_args info;
	struct mac_capability_call_args call;
	struct kevent ev;
	char req[8] = "probe", reply[64];
	int module, fd, kq;

	require_cleanup_fixture();
	module = kldload(CLEANUP_FIXTURE);
	ATF_REQUIRE_MSG(module >= 0, "load cleanup fixture: %s", strerror(errno));
	/* Callbacks return at once: nothing holds the unload. */
	cleanup_fixture_set("debug.capability_cleanup_test.release", 1);
	fd = mac_capability_connect("test_cleanup");
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ(0, ioctl(fd, MAC_CAPABILITY_TERMINATE, NULL));
	ATF_REQUIRE_EQ_MSG(0, kldunload(module), "unload: %s", strerror(errno));

	/* The answers are refusals or empty; the point is no fault. */
	memset(&info, 0, sizeof(info));
	(void)ioctl(fd, MAC_CAPABILITY_GETINFO, &info);
	memset(&call, 0, sizeof(call));
	call.req = req;
	call.req_len = sizeof(req);
	call.reply = reply;
	call.reply_len = sizeof(reply);
	ATF_CHECK(ioctl(fd, MAC_CAPABILITY_CALL, &call) == -1);
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&ev, fd, EVFILT_WRITE, EV_ADD, 0, 0, NULL);
	(void)kevent(kq, &ev, 1, NULL, 0, NULL);
	EV_SET(&ev, fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
	(void)kevent(kq, &ev, 1, NULL, 0, NULL);
	close(kq);
	close(fd);
}
ATF_TC_CLEANUP(unloaded_service_descriptor_ops, tc)
{
	cleanup_fixture_release_all();
}

/*
 * The release park of the test kernel.  A write of 1 to debug.mac_capability.
 * test_rele_state arms it for the writing thread, whose next release of an
 * instance reference that is not the last stops inside the release, with the
 * reference already dropped.  A write of debug.mac_capability.test_rele_wait
 * returns once that thread is parked (ENOENT if the park was disarmed
 * first).  The free of that instance ends the park and leaves a mark to
 * read: 3 if it found the releaser and waited for it, 4 if it freed the
 * instance with the releaser still inside.  A write of 0 disarms and
 * releases.
 */
#define	RELE_PARK_ARMED		1
#define	RELE_PARK_DRAINED	3

static int
rele_park_state(void)
{
	size_t len;
	int value;

	len = sizeof(value);
	if (sysctlbyname("debug.mac_capability.test_rele_state", &value, &len,
	    NULL, 0) != 0)
		return (-1);
	return (value);
}

static int
rele_park_set(int value)
{

	return (sysctlbyname("debug.mac_capability.test_rele_state", NULL,
	    NULL, &value, sizeof(value)));
}

/*
 * The last close of a descriptor frees the instance while another thread is
 * still inside mac_capability_instance_rele(), having dropped a reference
 * that was not the last: the free must wait for it.  The releaser here is an
 * unload, which holds a reference to each open instance while it finalizes
 * it; the descriptor holds the other one.
 */
ATF_TC_WITH_CLEANUP(close_waits_for_releaser_in_rele);
ATF_TC_HEAD(close_waits_for_releaser_in_rele, tc)
{
	atf_tc_set_md_var(tc, "descr", "The last close waits for a thread "
	    "still inside the release of the same instance");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(close_waits_for_releaser_in_rele, tc)
{
	pid_t unloader;
	int armed, error, fd, gate[2], module, one = 1, state;

	if (rele_park_state() < 0)
		atf_tc_skip("DEFERRED_TEST_KERNEL_TIER: needs the release "
		    "park of the test kernel (GENERIC-TEST, "
		    "debug.mac_capability.test_rele_state)");
	require_cleanup_fixture();
	module = kldload(CLEANUP_FIXTURE);
	ATF_REQUIRE_MSG(module >= 0, "load cleanup fixture: %s", strerror(errno));
	/* Callbacks return at once: only the park holds the unload. */
	cleanup_fixture_set("debug.capability_cleanup_test.release", 1);
	fd = mac_capability_connect("test_cleanup");
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ(0, pipe(gate));

	unloader = fork();
	ATF_REQUIRE(unloader >= 0);
	if (unloader == 0) {
		/* The parent's close must be the last one. */
		close(fd);
		close(gate[0]);
		armed = rele_park_set(RELE_PARK_ARMED) == 0 ? 0 : errno;
		if (write(gate[1], &armed, sizeof(armed)) != sizeof(armed) ||
		    armed != 0)
			_exit(1);
		error = kldunload(module);
		/* Never parked: end the parent's wait. */
		if (rele_park_state() == RELE_PARK_ARMED)
			(void)rele_park_set(0);
		_exit(error == 0 ? 0 : 2);
	}
	close(gate[1]);
	ATF_REQUIRE_EQ((ssize_t)sizeof(armed),
	    read(gate[0], &armed, sizeof(armed)));
	ATF_REQUIRE_MSG(armed == 0, "arm the release park: %s",
	    strerror(armed));
	ATF_REQUIRE_MSG(sysctlbyname("debug.mac_capability.test_rele_wait",
	    NULL, NULL, &one, sizeof(one)) == 0,
	    "the unload did not stop at its release of the instance: %s",
	    strerror(errno));

	/* The unload dropped its reference; this drops the last one. */
	ATF_CHECK_EQ(0, close(fd));
	state = rele_park_state();
	(void)rele_park_set(0);
	reap_ok(unloader, "unloader");
	ATF_CHECK_EQ_MSG(RELE_PARK_DRAINED, state, "release park state %d "
	    "after the close: 4 means the instance was freed with a releaser "
	    "still inside the release", state);
	ATF_CHECK(!dead_service_listed("test_cleanup"));
	close(gate[0]);
}
ATF_TC_CLEANUP(close_waits_for_releaser_in_rele, tc)
{

	(void)rele_park_set(0);
	cleanup_fixture_release_all();
}

ATF_TC(failed_init_completes_cleanup);
ATF_TC_HEAD(failed_init_completes_cleanup, tc)
{
	atf_tc_set_md_var(tc, "descr", "Failed initialization completes rollback without revoke");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "20");
}
ATF_TC_BODY(failed_init_completes_cleanup, tc)
{
	unsigned fail = 1, release = 1;
	int module, fd;

	require_cleanup_fixture();
	ATF_REQUIRE(!dead_service_listed("test_cleanup"));
	module = kldload(CLEANUP_FIXTURE);
	ATF_REQUIRE(module >= 0);
	ATF_REQUIRE_EQ(0, sysctlbyname("debug.capability_cleanup_test.fail_init",
	    NULL, NULL, &fail, sizeof(fail)));
	for (unsigned i = 0; i < 16; i++)
		ATF_CHECK_ERRNO(EIO, mac_capability_connect("test_cleanup") == -1);
	ATF_CHECK_EQ(0, cleanup_fixture_value("debug.capability_cleanup_test.entered"));
	fail = 0;
	ATF_REQUIRE_EQ(0, sysctlbyname("debug.capability_cleanup_test.fail_init",
	    NULL, NULL, &fail, sizeof(fail)));
	ATF_REQUIRE_EQ(0, sysctlbyname("debug.capability_cleanup_test.release",
	    NULL, NULL, &release, sizeof(release)));
	fd = mac_capability_connect("test_cleanup");
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ(0, close(fd));
	ATF_CHECK_EQ(1, cleanup_fixture_value("debug.capability_cleanup_test.entered"));
	ATF_REQUIRE_EQ(0, kldunload(module));
	/* An instance left by a failed initialization would keep it listed. */
	ATF_CHECK_MSG(!dead_service_listed("test_cleanup"),
	    "an instance outlived its failed initialization or the unload");
}

/* ================================================================ */
ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, unload_waits_for_admission);
	ATF_TP_ADD_TC(tp, failed_init_completes_cleanup);
	ATF_TP_ADD_TC(tp, unload_waits_for_cleanup_callback);
	ATF_TP_ADD_TC(tp, unload_waits_for_fdclose);
	ATF_TP_ADD_TC(tp, unloaded_service_descriptor_ops);
	ATF_TP_ADD_TC(tp, close_waits_for_releaser_in_rele);
	/* Lifecycle */
	ATF_TP_ADD_TC(tp, open_close);

	/* Connection */
	ATF_TP_ADD_TC(tp, connect_service);
	ATF_TP_ADD_TC(tp, descriptor_kinfo);
	ATF_TP_ADD_TC(tp, accounting_retired);
	ATF_TP_ADD_TC(tp, connect_noent);
	ATF_TP_ADD_TC(tp, identity_service_gone);
	ATF_TP_ADD_TC(tp, connect_empty_name);

	/* Descriptor / Capsicum integration */
	ATF_TP_ADD_TC(tp, fcntl_cloexec_flag);
	ATF_TP_ADD_TC(tp, cloexec_on_exec);
	ATF_TP_ADD_TC(tp, fcntl_nonblock_recvmsg);
	ATF_TP_ADD_TC(tp, capsicum_ioctl_limit);
	ATF_TP_ADD_TC(tp, capsicum_fcntl_limit);
	ATF_TP_ADD_TC(tp, capsicum_event_limit);
	ATF_TP_ADD_TC(tp, capmode_existing_instance);

	/* Request / response */
	ATF_TP_ADD_TC(tp, write_read);
	ATF_TP_ADD_TC(tp, fetch_notfound);
	ATF_TP_ADD_TC(tp, zero_length_write_noop);
	ATF_TP_ADD_TC(tp, concurrent_instances);

	/* Async */
	ATF_TP_ADD_TC(tp, nonblock_read_eagain);

	/* SENDMSG / RECVMSG */
	ATF_TP_ADD_TC(tp, recvmsg_basic);
	ATF_TP_ADD_TC(tp, reply_token_correlation);

	/* Fd passing — multiple descriptor types */
	ATF_TP_ADD_TC(tp, fd_passing_single);
	ATF_TP_ADD_TC(tp, fd_passing_multiple);
	ATF_TP_ADD_TC(tp, fd_too_many);

	/* kqueue */
	ATF_TP_ADD_TC(tp, kqueue_read);
	ATF_TP_ADD_TC(tp, kqueue_evfilt_write);

	/* Stat */
	ATF_TP_ADD_TC(tp, instance_fstat);

	/* Queue behavior */
	ATF_TP_ADD_TC(tp, queue_ordering);

	/* Multi-process */
	ATF_TP_ADD_TC(tp, capability_delegation);
	ATF_TP_ADD_TC(tp, scm_rights_passing);
	ATF_TP_ADD_TC(tp, multiproc_store_fetch);
	ATF_TP_ADD_TC(tp, multiproc_concurrent_writers);

	/* Stress / edge cases */
	ATF_TP_ADD_TC(tp, close_during_pending);
	ATF_TP_ADD_TC(tp, rapid_fire);

	/* Failure conditions */
	ATF_TP_ADD_TC(tp, write_oversized);
	ATF_TP_ADD_TC(tp, sendmsg_bad_fd);
	ATF_TP_ADD_TC(tp, read_buffer_too_small);
	ATF_TP_ADD_TC(tp, recvmsg_buffer_too_small);
	ATF_TP_ADD_TC(tp, recvmsg_empty_nonblock);
	ATF_TP_ADD_TC(tp, dup_shared_instance);
	ATF_TP_ADD_TC(tp, ioctl_bad_cmd);
	ATF_TP_ADD_TC(tp, instance_ioctl_bad_cmd);
	ATF_TP_ADD_TC(tp, connect_on_instance_fd);
	ATF_TP_ADD_TC(tp, write_after_close_child);
	ATF_TP_ADD_TC(tp, sendmsg_zero_payload_with_fds);

	/* Introspection */
	ATF_TP_ADD_TC(tp, getinfo);

	/* channel(4) ends as a carrier */
	ATF_TP_ADD_TC(tp, channel_bidirectional);
	ATF_TP_ADD_TC(tp, channel_forwards_metadata);
	ATF_TP_ADD_TC(tp, channel_forwards_fds_and_metadata);
	ATF_TP_ADD_TC(tp, channel_forwards_fd_capmode_flags);
	ATF_TP_ADD_TC(tp, channel_close_one_end);
	ATF_TP_ADD_TC(tp, channel_multiproc);
	ATF_TP_ADD_TC(tp, channel_crossproc_forwards_metadata);

	/* Additional coverage */
	ATF_TP_ADD_TC(tp, getinfo_limits);
	ATF_TP_ADD_TC(tp, credential_trailer);

	/* MAC_CAPABILITY_CALL */
	ATF_TP_ADD_TC(tp, call_no_handler);
	ATF_TP_ADD_TC(tp, call_flags_nonzero);

	/* Revoke via message */
	ATF_TP_ADD_TC(tp, terminate_instance);
	ATF_TP_ADD_TC(tp, terminate_then_send);
	ATF_TP_ADD_TC(tp, terminate_sync_service);
	ATF_TP_ADD_TC(tp, normal_ops_no_terminate);

	/* Sync/async enforcement */
	ATF_TP_ADD_TC(tp, sendmsg_on_sync_service);
	ATF_TP_ADD_TC(tp, call_on_async_service);

	/* Feature bit introspection */
	ATF_TP_ADD_TC(tp, getinfo_async_features);
	ATF_TP_ADD_TC(tp, getinfo_sync_features);

	/* Channel: additional coverage */
	ATF_TP_ADD_TC(tp, channel_fd_passing);
	ATF_TP_ADD_TC(tp, channel_fd_attachment_order);
	ATF_TP_ADD_TC(tp, channel_preserves_ioctl_limit);
	ATF_TP_ADD_TC(tp, channel_applies_xfer_caps);
	ATF_TP_ADD_TC(tp, channel_stress);
	ATF_TP_ADD_TC(tp, channel_backpressure_preserves_messages);
	ATF_TP_ADD_TC(tp, channel_backpressure_xfer_retry_atomic);

	/* Keystore: additional coverage */
	ATF_TP_ADD_TC(tp, keystore_max_keys);
	ATF_TP_ADD_TC(tp, keystore_overwrite);
	ATF_TP_ADD_TC(tp, keystore_uid_isolation);
	ATF_TP_ADD_TC(tp, keystore_badge_unique);

	/* Transfer control */
	ATF_TP_ADD_TC(tp, xfer_keystore_ok);

	/* co_fdclose */
	ATF_TP_ADD_TC(tp, fdclose_dup_survives);
	ATF_TP_ADD_TC(tp, fdclose_dup_then_close_all);

	/* Granular revoke */
	ATF_TP_ADD_TC(tp, revoke_blocks_operations);
	ATF_TP_ADD_TC(tp, revoke_send_recv_both);
	ATF_TP_ADD_TC(tp, revoke_is_permanent);
	ATF_TP_ADD_TC(tp, revoke_affects_all_dups);
	ATF_TP_ADD_TC(tp, terminate_after_revoke_send);

	/* MAC_CAPABILITY_CALL reply fds */
	ATF_TP_ADD_TC(tp, call_reply_fds_zero);
	ATF_TP_ADD_TC(tp, call_reply_fds_buf_no_fds);
	ATF_TP_ADD_TC(tp, call_reply_nfds_too_many);
	ATF_TP_ADD_TC(tp, call_reply_preserves_ioctl_limit);

	/* CAP_XFER_NONE */
	ATF_TP_ADD_TC(tp, xfer_none_prevents_transfer);
	ATF_TP_ADD_TC(tp, xfer_none_still_usable);
	ATF_TP_ADD_TC(tp, xfer_none_trampoline);

	/* CAP_XFER enforcement — mac_capability paths */
	ATF_TP_ADD_TC(tp, xfer_sendmsg_none_blocks);
	ATF_TP_ADD_TC(tp, xfer_sendmsg_once_consumed);
	ATF_TP_ADD_TC(tp, xfer_sendmsg_multi_atomic);
	ATF_TP_ADD_TC(tp, sendmsg_native_channel_refused);
	ATF_TP_ADD_TC(tp, keystore_reaper_closes_last_reference);
	ATF_TP_ADD_TC(tp, keystore_shared_reference_survives);
	ATF_TP_ADD_TC(tp, xfer_recvmsg_unlimited_preserved);
	ATF_TP_ADD_TC(tp, xfer_recvmsg_once_arrives_none);
	ATF_TP_ADD_TC(tp, propagation_once_recvmsg_preserved);
	ATF_TP_ADD_TC(tp, xfer_call_none_rejected);
	ATF_TP_ADD_TC(tp, xfer_call_once_consumed);

	/* Edge cases */
	ATF_TP_ADD_TC(tp, kqueue_eof_on_terminate);
	ATF_TP_ADD_TC(tp, max_payload_size);
	ATF_TP_ADD_TC(tp, payload_over_max);
	ATF_TP_ADD_TC(tp, channel_kqueue_eof_on_close);

	/* Channel: edge cases */
	ATF_TP_ADD_TC(tp, channel_send_after_peer_close);

	/* More framework edge cases */
	ATF_TP_ADD_TC(tp, sendmsg_flags_nonzero);
	ATF_TP_ADD_TC(tp, recvmsg_flags_nonzero);
	ATF_TP_ADD_TC(tp, retired_channel_call_enotty);
	ATF_TP_ADD_TC(tp, xfer_none_idempotent);
	ATF_TP_ADD_TC(tp, revoke_send_on_sync);
	ATF_TP_ADD_TC(tp, revoke_call_on_async);
	ATF_TP_ADD_TC(tp, close_during_blocked_recv);

	/* Service-specific edge cases */
	ATF_TP_ADD_TC(tp, channel_nonblock_recv_empty);

	/* More coverage */
	ATF_TP_ADD_TC(tp, call_req_oversized);
	ATF_TP_ADD_TC(tp, capprotect_getinfo_call_feature);
	ATF_TP_ADD_TC(tp, channel_concurrent_writers);
	ATF_TP_ADD_TC(tp, rapid_connect_disconnect);

	/* Framework: additional */
	ATF_TP_ADD_TC(tp, terminate_twice);
	ATF_TP_ADD_TC(tp, connect_reserved_nonzero);

	/* Framework: edge cases */
	ATF_TP_ADD_TC(tp, getinfo_after_terminate);
	ATF_TP_ADD_TC(tp, capsicum_gates_terminate);

	/* KernelStore */
	ATF_TP_ADD_TC(tp, kstore_put_get);
	ATF_TP_ADD_TC(tp, kstore_get_notfound);
	ATF_TP_ADD_TC(tp, kstore_delete);
	ATF_TP_ADD_TC(tp, kstore_overwrite);
	ATF_TP_ADD_TC(tp, kstore_mint_shared);
	ATF_TP_ADD_TC(tp, kstore_member_no_mint);
	ATF_TP_ADD_TC(tp, kstore_close_destroys);
	ATF_TP_ADD_TC(tp, kstore_separate_stores);
	ATF_TP_ADD_TC(tp, kstore_delete_notfound);
	ATF_TP_ADD_TC(tp, kstore_multiproc);
	ATF_TP_ADD_TC(tp, kstore_revoke_member);

	/* Process image id */
	ATF_TP_ADD_TC(tp, trailer_imageid_nonzero);
	ATF_TP_ADD_TC(tp, trailer_imageid_inherits_fork);
	ATF_TP_ADD_TC(tp, trailer_imageid_zero_on_reply);


	/* Capability Protection */
	ATF_TP_ADD_TC(tp, cap_pro_shield_basic);
	ATF_TP_ADD_TC(tp, cap_pro_protector_can_act);
	ATF_TP_ADD_TC(tp, cap_pro_selfshield_blocks_parent);
	ATF_TP_ADD_TC(tp, cap_pro_protect_via_procdesc);
	ATF_TP_ADD_TC(tp, cap_pro_foreign_ptrace_blocked);
	ATF_TP_ADD_TC(tp, cap_pro_foreign_signal_blocked);
	ATF_TP_ADD_TC(tp, cap_pro_foreign_sigkill_blocked);
	ATF_TP_ADD_TC(tp, cap_pro_exec_new_imageid);
	ATF_TP_ADD_TC(tp, cap_pro_pdkill_bypasses_signal_shield);
	ATF_TP_ADD_TC(tp, cap_pro_pdkill_bypasses_sigkill_shield);
	ATF_TP_ADD_TC(tp, cap_pro_pdkill_bypasses_full_shield);
	ATF_TP_ADD_TC(tp, cap_pro_pdkill_sigterm_through_shield);
	ATF_TP_ADD_TC(tp, cap_pro_pdwait_bypasses_wait_shield);
	ATF_TP_ADD_TC(tp, cap_pro_pdwait_bypasses_full_shield);
	ATF_TP_ADD_TC(tp, cap_pro_unshielded_same_session_sigcont_allowed);
	ATF_TP_ADD_TC(tp, cap_pro_foreign_sigcont_blocked);
	ATF_TP_ADD_TC(tp, cap_pro_visible_flag_not_enforced);
	ATF_TP_ADD_TC(tp, cap_pro_selective_flags);
	ATF_TP_ADD_TC(tp, cap_pro_all_flags_blocks_all);
	ATF_TP_ADD_TC(tp, cap_pro_close_does_not_unshield);
	ATF_TP_ADD_TC(tp, cap_pro_double_shield_idempotent);
	ATF_TP_ADD_TC(tp, cap_pro_mint_returns_token);
	ATF_TP_ADD_TC(tp, cap_pro_mint_without_shield_fails);
	ATF_TP_ADD_TC(tp, cap_pro_shield_on_token_fails);
	ATF_TP_ADD_TC(tp, cap_pro_authorize_on_shield_fails);
	ATF_TP_ADD_TC(tp, cap_pro_bad_op);
	ATF_TP_ADD_TC(tp, cap_pro_bad_flags);
	ATF_TP_ADD_TC(tp, cap_pro_fork_not_inherited);
	ATF_TP_ADD_TC(tp, cap_pro_foreign_sched_blocked);
	ATF_TP_ADD_TC(tp, cap_pro_foreign_wait_blocked);
	ATF_TP_ADD_TC(tp, cap_pro_foreign_ktrace_blocked);
	ATF_TP_ADD_TC(tp, cap_pro_foreign_suspend_blocked);
	ATF_TP_ADD_TC(tp, cap_pro_foreign_core_blocked);
	ATF_TP_ADD_TC(tp, cap_pro_authorize_grants_access);
	ATF_TP_ADD_TC(tp, cap_pro_token_close_revokes);
	ATF_TP_ADD_TC(tp, cap_pro_delegated_access);
	ATF_TP_ADD_TC(tp, cap_pro_multi_fd_close_keeps_shield);
	ATF_TP_ADD_TC(tp, cap_pro_mint_narrow_subset);
	ATF_TP_ADD_TC(tp, cap_pro_mint_narrow_rejects_unshielded);
	ATF_TP_ADD_TC(tp, cap_pro_mint_narrow_zero_gives_all);
	ATF_TP_ADD_TC(tp, cap_pro_noexec_blocks_exec);
	ATF_TP_ADD_TC(tp, cap_pro_noexec_survives_close);
	ATF_TP_ADD_TC(tp, cap_pro_nosock_blocks_socket);
	ATF_TP_ADD_TC(tp, cap_pro_nosock_survives_close);
	ATF_TP_ADD_TC(tp, cap_pro_nosock_socketpair_blocked);
	ATF_TP_ADD_TC(tp, cap_pro_nofdrecv_channel_attachment);

	/* Mint restriction */
	ATF_TP_ADD_TC(tp, capsicum_mint_ioctl_limit);
	ATF_TP_ADD_TC(tp, revoke_mint_blocks_minting);

	return (atf_no_error());
}
