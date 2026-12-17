/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * Disposable VNET checks for jail_socket.  All interfaces are created in
 * the test's jail; no existing interface or host routing state is changed.
 */
#include <sys/capsicum.h>
#include <sys/fcntl.h>
#include <sys/module.h>
#include <sys/procdesc.h>
#include <sys/time.h>
#include <arpa/inet.h>
#include <netlink/netlink.h>
#include <netlink/netlink_generic.h>

#include "ifdesc_test.h"

struct js_args {
	struct ifd_res *r;
	int jfd;
	const char *jname;
};

/* A generic-netlink reply must identify only the intended creator. */
static void
js_netlink_creator(int fd, uint32_t expected)
{
	struct {
		struct nlmsghdr hdr;
		struct genlmsghdr genl;
	} request = {
		.hdr = { .nlmsg_len = sizeof(request), .nlmsg_type = GENL_ID_CTRL,
		    .nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK },
		.genl = { .cmd = CTRL_CMD_GETFAMILY },
	};
	struct { struct nlattr attr; uint32_t val; } *a;
	union { struct cmsghdr align; char bytes[128]; } control;
	struct timeval timeout = { .tv_sec = 5 };
	char buf[4096];
	struct iovec iov = { .iov_base = buf, .iov_len = sizeof(buf) };
	struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1,
	    .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes) };
	struct cmsghdr *cmsg;
	int one = 1;

	ATF_REQUIRE_EQ(0, setsockopt(fd, SOL_NETLINK, NETLINK_MSG_INFO,
	    &one, sizeof(one)));
	ATF_REQUIRE_EQ(0, setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO,
	    &timeout, sizeof(timeout)));
	ATF_REQUIRE_EQ((ssize_t)sizeof(request),
	    send(fd, &request, sizeof(request), 0));
	ATF_REQUIRE_MSG(recvmsg(fd, &msg, 0) > 0, "netlink reply: %s",
	    strerror(errno));
	ATF_REQUIRE((msg.msg_flags & MSG_CTRUNC) == 0);
	cmsg = CMSG_FIRSTHDR(&msg);
	ATF_REQUIRE(cmsg != NULL);
	ATF_REQUIRE_EQ(SOL_NETLINK, cmsg->cmsg_level);
	ATF_REQUIRE_EQ(NETLINK_MSG_INFO, cmsg->cmsg_type);
	ATF_REQUIRE(cmsg->cmsg_len >= CMSG_LEN(sizeof(*a)));
	a = (void *)CMSG_DATA(cmsg);
	ATF_REQUIRE_EQ(NLMSGINFO_ATTR_PROCESS_ID, a->attr.nla_type);
	ATF_CHECK_EQ(expected, a->val);
}

static int
js_getdesc(const char *name)
{
	struct iovec iov[4];
	int fd;

	fd = -1;
	iov[0].iov_base = __DECONST(char *, "name");
	iov[0].iov_len = sizeof("name");
	iov[1].iov_base = __DECONST(char *, name);
	iov[1].iov_len = strlen(name) + 1;
	iov[2].iov_base = __DECONST(char *, "desc");
	iov[2].iov_len = sizeof("desc");
	iov[3].iov_base = &fd;
	iov[3].iov_len = sizeof(fd);
	ATF_REQUIRE_MSG(jail_get(iov, nitems(iov), JAIL_GET_DESC) >= 0,
	    "jail_get descriptor: %s", strerror(errno));
	ATF_REQUIRE(fd >= 0);
	return (fd);
}

static void
js_sin(struct sockaddr_in *sin, const char *address)
{

	memset(sin, 0, sizeof(*sin));
	sin->sin_len = sizeof(*sin);
	sin->sin_family = AF_INET;
	ATF_REQUIRE_EQ(1, inet_pton(AF_INET, address, &sin->sin_addr));
}

static int
js_configure(void *arg)
{
	struct js_args *a = arg;
	struct ifaliasreq ifra;
	struct ifreq ifr;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s < 0)
		return (errno);
	a->r->err[0] = ifd_epair_create(s, a->r->name[0],
	    sizeof(a->r->name[0]));
	if (a->r->err[0] != 0) {
		close(s);
		return (0);
	}
	memset(&ifra, 0, sizeof(ifra));
	strlcpy(ifra.ifra_name, a->r->name[0], sizeof(ifra.ifra_name));
	js_sin((struct sockaddr_in *)&ifra.ifra_addr, "192.0.2.42");
	js_sin((struct sockaddr_in *)&ifra.ifra_mask, "255.255.255.0");
	a->r->err[1] = IFD_ERR(ioctl(s, SIOCAIFADDR, &ifra));
	ifd_ifreq(&ifr, a->r->name[0]);
	if (ioctl(s, SIOCGIFFLAGS, &ifr) == 0) {
		ifr.ifr_flags |= IFF_UP;
		a->r->err[2] = IFD_ERR(ioctl(s, SIOCSIFFLAGS, &ifr));
	} else
		a->r->err[2] = errno;
	close(s);
	return (0);
}

static int
js_limited_child(void *arg)
{
	struct js_args *a = arg;
	cap_rights_t rights;
	int fd, state;

	/* A different-type derivation cannot inherit a narrowed ceiling. */
	cap_rights_init(&rights, CAP_JAIL_SOCKET);
	a->r->err[3] = IFD_ERR(cap_rights_limit(a->jfd, &rights));
	a->r->err[4] = IFD_ERR(cap_xfer_rights_limit(a->jfd, &rights));
	a->r->err[5] = IFD_ERR(cap_cloexec_limit(a->jfd, CAP_CLOEXEC_LOCKED));
	a->r->err[6] = IFD_ERR(cap_clofork_limit(a->jfd, CAP_CLOFORK_LOCKED));
	a->r->err[7] = IFD_ERR(cap_enter());
	fd = jail_socket(a->jfd, AF_INET, SOCK_DGRAM | SOCK_CLOEXEC |
	    SOCK_CLOFORK, 0);
	a->r->err[8] = fd < 0 ? errno : 0;
	if (fd >= 0) {
		state = -1;
		a->r->err[9] = IFD_ERR(cap_xfer_get(fd, &state));
		a->r->val[0] = state;
		state = -1;
		a->r->err[10] = IFD_ERR(cap_cloexec_get(fd, &state));
		a->r->val[1] = state;
		state = -1;
		a->r->err[11] = IFD_ERR(cap_clofork_get(fd, &state));
		a->r->val[2] = state;
		a->r->val[3] = fcntl(fd, F_GETFD);
		close(fd);
	}
	return (0);
}

static int
js_missing_right_child(void *arg)
{
	struct js_args *a = arg;
	cap_rights_t rights;
	int fd;

	cap_rights_init(&rights, CAP_FSTAT);
	a->r->err[12] = IFD_ERR(cap_rights_limit(a->jfd, &rights));
	fd = jail_socket(a->jfd, AF_INET, SOCK_DGRAM, 0);
	a->r->err[13] = fd < 0 ? errno : 0;
	if (fd >= 0)
		close(fd);
	return (0);
}

static int
js_unpriv_holder(void *arg)
{
	struct js_args *a = arg;
	int fd, error;

	error = ifd_drop_root();
	if (error != 0)
		return (error);
	fd = jail_socket(a->jfd, AF_INET, SOCK_DGRAM, 0);
	a->r->val[4] = fd < 0 ? errno : 0;
	if (fd >= 0)
		close(fd);
	fd = jail_socket(a->jfd, AF_INET, SOCK_RAW, IPPROTO_ICMP);
	a->r->val[5] = fd < 0 ? errno : 0;
	if (fd >= 0)
		close(fd);
	return (0);
}

static int
js_unpriv_minter(void *arg)
{
	struct js_args *a = arg;
	int fd, jd, error;

	error = ifd_drop_root();
	if (error != 0)
		return (error);
	jd = js_getdesc(a->jname);
	fd = jail_socket(jd, AF_INET, SOCK_DGRAM, 0);
	a->r->val[6] = fd < 0 ? errno : 0;
	if (fd >= 0)
		close(fd);
	close(jd);
	return (0);
}

IFD_TC(jail_socket_vnet,
    "jail_socket uses the target VNET and carries descriptor restrictions");
ATF_TC_BODY(jail_socket_vnet, tc)
{
	struct sockaddr_in sin;
	struct js_args a;
	struct iovec update[4];
	char name[MAXHOSTNAMELEN];
	int host, jid, fd, allow_raw;

	jid = ifd_jail(NULL, "jailsock", 0, name, sizeof(name));
	a.r = ifd_res_new();
	a.jfd = js_getdesc(name);
	a.jname = name;
	allow_raw = 1;
	update[0] = (struct iovec){ __DECONST(char *, "jid"), sizeof("jid") };
	update[1] = (struct iovec){ &jid, sizeof(jid) };
	update[2] = (struct iovec){ __DECONST(char *, "allow.raw_sockets"),
	    sizeof("allow.raw_sockets") };
	update[3] = (struct iovec){ &allow_raw, sizeof(allow_raw) };
	ATF_REQUIRE_EQ_MSG(jid, jail_set(update, nitems(update), JAIL_UPDATE),
	    "allow raw sockets: %s", strerror(errno));
	ifd_run(jid, js_configure, &a);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[0], "epair: %s", strerror(a.r->err[0]));
	ATF_REQUIRE_EQ_MSG(0, a.r->err[1], "address: %s", strerror(a.r->err[1]));
	ATF_REQUIRE_EQ_MSG(0, a.r->err[2], "up: %s", strerror(a.r->err[2]));
	js_sin(&sin, "192.0.2.42");
	fd = jail_socket(a.jfd, AF_INET, SOCK_DGRAM, 0);
	ATF_REQUIRE_MSG(fd >= 0, "jail_socket: %s", strerror(errno));
	ATF_CHECK_EQ_MSG(0, bind(fd, (struct sockaddr *)&sin, sizeof(sin)),
	    "bind target address: %s", strerror(errno));
	host = socket(AF_INET, SOCK_DGRAM, 0);
	ATF_REQUIRE(host >= 0);
	ATF_CHECK_ERRNO(EADDRNOTAVAIL,
	    bind(host, (struct sockaddr *)&sin, sizeof(sin)) == -1);
	close(host);
	close(fd);
	ATF_CHECK_ERRNO(EAFNOSUPPORT, jail_socket(a.jfd, AF_UNIX, SOCK_STREAM, 0) == -1);
	ATF_CHECK_ERRNO(EAFNOSUPPORT, jail_socket(a.jfd, PF_ROUTE, SOCK_RAW, 0) == -1);
	fd = jail_socket(a.jfd, AF_NETLINK, SOCK_RAW, NETLINK_GENERIC);
	ATF_REQUIRE_MSG(fd >= 0, "generic netlink: %s", strerror(errno));
	js_netlink_creator(fd, 0);
	close(fd);
	fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC);
	ATF_REQUIRE_MSG(fd >= 0, "generic netlink control: %s", strerror(errno));
	js_netlink_creator(fd, getpid());
	close(fd);
	ATF_CHECK_ERRNO(EBADF, jail_socket(-1, AF_INET, SOCK_DGRAM, 0) == -1);
	ifd_run(0, js_limited_child, &a);
	for (int i = 3; i <= 11; i++)
		ATF_CHECK_EQ_MSG(0, a.r->err[i], "step %d: %s", i, strerror(a.r->err[i]));
	ATF_CHECK_EQ(CAP_XFER_NONE, a.r->val[0]);
	ATF_CHECK_EQ(CAP_CLOEXEC_LOCKED, a.r->val[1]);
	ATF_CHECK_EQ(CAP_CLOFORK_LOCKED, a.r->val[2]);
	ATF_REQUIRE(a.r->val[3] >= 0);
	ATF_CHECK((a.r->val[3] & (FD_CLOEXEC | FD_CLOFORK)) ==
	    (FD_CLOEXEC | FD_CLOFORK));
	ifd_run(0, js_missing_right_child, &a);
	ATF_CHECK_EQ(0, a.r->err[12]);
	ATF_CHECK_EQ(ENOTCAPABLE, a.r->err[13]);
	a.r->val[4] = a.r->val[5] = a.r->val[6] = IFD_UNSET;
	ifd_run(0, js_unpriv_holder, &a);
	ATF_CHECK_EQ(0, a.r->val[4]);
	ATF_CHECK_EQ(EPERM, a.r->val[5]);
	ifd_run(0, js_unpriv_minter, &a);
	ATF_CHECK_EQ(EPERM, a.r->val[6]);
	close(a.jfd);
}

IFD_TC(jail_socket_dtrace,
    "jail_socket emits a completion probe for a failed lookup");
ATF_TC_BODY(jail_socket_dtrace, tc)
{
	static const char program[] =
	    "BEGIN { printf(\"armed\\n\"); } "
	    "jaildesc:::socket-done /pid == $1/ "
	    "{ printf(\"done %d %d %d %d %d\\n\", "
	    "(int)arg1, (int)arg2, (int)arg3, (int)arg4, (int)arg5); "
	    "exit(0); }";
	char line[160], pidarg[32];
	FILE *out;
	pid_t pid;
	int p[2], pd, status, jfd, jid, domain, fd, error;
	bool armed, seen;

	if (modfind("dtrace") < 0)
		atf_tc_skip("dtrace is not loaded");
	ATF_REQUIRE_EQ(0, pipe(p));
	(void)snprintf(pidarg, sizeof(pidarg), "%d", (int)getpid());
	/* Closing the process descriptor kills a stuck tracer on test failure. */
	pid = pdfork(&pd, PD_CLOEXEC);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(p[0]);
		if (dup2(p[1], STDOUT_FILENO) < 0)
			_exit(126);
		closefrom(3);
		execl("/usr/sbin/dtrace", "dtrace", "-q", "-n", program,
		    pidarg, (char *)NULL);
		_exit(127);
	}
	close(p[1]);
	out = fdopen(p[0], "r");
	ATF_REQUIRE(out != NULL);
	armed = false;
	while (fgets(line, sizeof(line), out) != NULL) {
		if (strcmp(line, "armed\n") == 0) {
			armed = true;
			break;
		}
	}
	ATF_REQUIRE_MSG(armed, "dtrace exited before arming");
	ATF_CHECK_ERRNO(EBADF, jail_socket(-1, AF_INET, SOCK_DGRAM, 0) == -1);
	seen = false;
	while (fgets(line, sizeof(line), out) != NULL) {
		if (sscanf(line, "done %d %d %d %d %d", &jfd, &jid, &domain,
		    &fd, &error) != 5)
			continue;
		seen = true;
		ATF_CHECK_EQ(-1, jfd);
		ATF_CHECK_EQ(0, jid);
		ATF_CHECK_EQ(AF_INET, domain);
		ATF_CHECK_EQ(-1, fd);
		ATF_CHECK_EQ(EBADF, error);
	}
	(void)fclose(out);
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	close(pd);
	ATF_REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	ATF_CHECK_MSG(seen, "completion probe did not fire");
}

IFD_TC(jail_socket_dtrace_success,
    "jail_socket emits start, reservation, and successful completion probes");
ATF_TC_BODY(jail_socket_dtrace_success, tc)
{
	static const char program[] =
	    "BEGIN { printf(\"armed\\n\"); } "
	    "jaildesc:::socket-start /pid == $1/ "
	    "{ printf(\"start %d %d\\n\", (int)arg1, (int)arg2); } "
	    "jaildesc:::socket-reserved /pid == $1/ "
	    "{ printf(\"reserve %d %d\\n\", (int)arg1, (int)arg2); } "
	    "jaildesc:::socket-done /pid == $1/ "
	    "{ printf(\"done %d %d %d %d\\n\", (int)arg1, (int)arg2, "
	    "(int)arg4, (int)arg5); exit(0); }";
	char line[160], pidarg[32], name[128];
	FILE *out;
	pid_t pid;
	int p[2], pd, status, jfd, jid, fd, v1, v2, v3, v4;
	int starts, reserved, done;
	bool armed;

	if (modfind("dtrace") < 0)
		atf_tc_skip("dtrace is not loaded");
	jid = ifd_jail(NULL, "jstrace", 0, name, sizeof(name));
	jfd = js_getdesc(name);
	ATF_REQUIRE_EQ(0, pipe(p));
	(void)snprintf(pidarg, sizeof(pidarg), "%d", (int)getpid());
	pid = pdfork(&pd, PD_CLOEXEC);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(p[0]);
		if (dup2(p[1], STDOUT_FILENO) < 0)
			_exit(126);
		closefrom(3);
		execl("/usr/sbin/dtrace", "dtrace", "-q", "-n", program,
		    pidarg, (char *)NULL);
		_exit(127);
	}
	close(p[1]);
	out = fdopen(p[0], "r");
	ATF_REQUIRE(out != NULL);
	armed = false;
	while (fgets(line, sizeof(line), out) != NULL) {
		if (strcmp(line, "armed\n") == 0) {
			armed = true;
			break;
		}
	}
	ATF_REQUIRE_MSG(armed, "dtrace exited before arming");
	fd = jail_socket(jfd, AF_INET, SOCK_DGRAM, 0);
	ATF_REQUIRE_MSG(fd >= 0, "jail_socket: %s", strerror(errno));
	starts = reserved = done = 0;
	while (fgets(line, sizeof(line), out) != NULL) {
		if (sscanf(line, "start %d %d", &v1, &v2) == 2) {
			starts++;
			ATF_CHECK_EQ(jfd, v1);
			ATF_CHECK_EQ(AF_INET, v2);
		} else if (sscanf(line, "reserve %d %d", &v1, &v2) == 2) {
			reserved++;
			ATF_CHECK_EQ(jfd, v1);
			ATF_CHECK_EQ(jid, v2);
		} else if (sscanf(line, "done %d %d %d %d", &v1, &v2,
		    &v3, &v4) == 4) {
			done++;
			ATF_CHECK_EQ(jfd, v1);
			ATF_CHECK_EQ(jid, v2);
			ATF_CHECK_EQ(fd, v3);
			ATF_CHECK_EQ(0, v4);
		}
	}
	(void)fclose(out);
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	close(pd);
	ATF_REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	ATF_CHECK_EQ(1, starts);
	ATF_CHECK_EQ(1, reserved);
	ATF_CHECK_EQ(1, done);
	close(fd);
	close(jfd);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, jail_socket_vnet);
	ATF_TP_ADD_TC(tp, jail_socket_dtrace);
	ATF_TP_ADD_TC(tp, jail_socket_dtrace_success);
	return (atf_no_error());
}
