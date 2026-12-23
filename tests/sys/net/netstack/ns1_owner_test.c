/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * Only the owning descriptor of vnet_create(2) removes a network-only
 * prison: jail_get(2) and jail_set(2) with JAIL_OWN_DESC, jail_remove_jd(2)
 * and coalition enlistment refuse it with EPERM; a lookup by lastjid moves on
 * to the next jail.  No process attaches to one, and jail_set(2) does not make
 * one.  Every case runs the same request on an ordinary jail as its control.
 */

#include <sys/param.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/poll.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <net/vnet_desc.h>

#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <string.h>
#include <unistd.h>

#include <atf-c.h>

#include "mac_capability_ioctl.h"
#include "mac_capability_coalition_proto.h"

#define	NS1_OWNER_JAIL	"ns1_owner_control"

#define	IOV_SET(iov, n, key, val, len) do {				\
	(iov)[(n)++] = (struct iovec){ __DECONST(char *, (key)),	\
	    sizeof(key) };						\
	(iov)[(n)++] = (struct iovec){ (val), (len) };			\
} while (0)

/* Make a network-only prison; return its owning descriptor and jid. */
static int
ns1_stack(int *jidp)
{
	struct vnet_info info;
	int fd;

	fd = (int)vnet_create(-1, VNR_INFO, 0);
	ATF_REQUIRE_MSG(fd >= 0, "vnet_create: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, ioctl(fd, VNIOC_INFO, &info));
	ATF_REQUIRE_EQ(VNI_F_NETONLY | VNI_F_OWNING, info.vni_flags);
	*jidp = info.vni_jid;
	return (fd);
}

static void
ns1_check_stack_lives(int fd)
{
	struct pollfd pfd;
	struct vnet_info info;

	ATF_CHECK_EQ(0, ioctl(fd, VNIOC_INFO, &info));
	ATF_CHECK_EQ(0, info.vni_flags & VNI_F_DYING);
	pfd = (struct pollfd){ .fd = fd, .events = POLLIN };
	ATF_CHECK(poll(&pfd, 1, 0) >= 0);
	ATF_CHECK_EQ(0, pfd.revents & POLLHUP);
}

/* Make the control jail; return a descriptor that does not own it. */
static int
ns1_control_jail(int *jidp)
{
	struct iovec iov[8];
	int desc, n;

	desc = -1;
	n = 0;
	IOV_SET(iov, n, JAIL_PARAM_NAME, __DECONST(char *, NS1_OWNER_JAIL),
	    sizeof(NS1_OWNER_JAIL));
	IOV_SET(iov, n, JAIL_PARAM_PATH, __DECONST(char *, "/"), sizeof("/"));
	IOV_SET(iov, n, JAIL_PARAM_PERSIST, NULL, 0);
	IOV_SET(iov, n, JAIL_PARAM_DESC, &desc, sizeof(desc));
	*jidp = jail_set(iov, n, JAIL_CREATE | JAIL_GET_DESC);
	ATF_REQUIRE_MSG(*jidp > 0, "create %s: %s", NS1_OWNER_JAIL,
	    strerror(errno));
	ATF_REQUIRE(desc >= 0);
	return (desc);
}

/* The control jail is removed only by the hold under test. */
static void
ns1_remove_control_jail(void)
{
	int jid;

	jid = jail_getid(NS1_OWNER_JAIL);
	if (jid > 0)
		(void)jail_remove(jid);
}

static int
ns1_watch_removal(int jail_fd)
{
	struct kevent kev;
	int kq;

	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&kev, jail_fd, EVFILT_JAILDESC, EV_ADD, NOTE_JAIL_REMOVE, 0,
	    NULL);
	ATF_REQUIRE_MSG(kevent(kq, &kev, 1, NULL, 0, NULL) == 0,
	    "watch the control jail: %s", strerror(errno));
	return (kq);
}

static void
ns1_wait_removal(int kq)
{
	struct kevent kev;

	ATF_REQUIRE_EQ(1, kevent(kq, NULL, 0, &kev, 1, NULL));
	ATF_CHECK_EQ(NOTE_JAIL_REMOVE, kev.fflags & NOTE_JAIL_REMOVE);
}

/*
 * jail_get(2) of one prison by an integer parameter (JAIL_PARAM_JID or
 * JAIL_PARAM_LASTJID).  Returns the jid and the descriptor, or -1.
 */
static int
ns1_get_by_int(const char *param, size_t paramlen, int value, int flags,
    int *descp)
{
	struct iovec iov[4];

	*descp = -1;
	iov[0] = (struct iovec){ __DECONST(char *, param), paramlen };
	iov[1] = (struct iovec){ &value, sizeof(value) };
	iov[2] = (struct iovec){ __DECONST(char *, JAIL_PARAM_DESC),
	    sizeof(JAIL_PARAM_DESC) };
	iov[3] = (struct iovec){ descp, sizeof(*descp) };
	return (jail_get(iov, nitems(iov), flags));
}

static int
ns1_get_by_name(char *name, int flags, int *descp)
{
	struct iovec iov[4];
	int n;

	*descp = -1;
	n = 0;
	IOV_SET(iov, n, JAIL_PARAM_NAME, name, strlen(name) + 1);
	IOV_SET(iov, n, JAIL_PARAM_DESC, descp, sizeof(*descp));
	return (jail_get(iov, n, flags));
}

/* The number the next descriptor gets; unchanged when nothing leaked. */
static int
ns1_next_fd(void)
{
	int fd;

	fd = open("/dev/null", O_RDONLY);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ(0, close(fd));
	return (fd);
}

/*
 * One refused jail_get(JAIL_OWN_DESC).  A descriptor handed out anyway is
 * closed, which removes the prison and shows as a dead stack.
 */
static void
ns1_check_refused(const char *how, int jid, int error, int desc, int next,
    int stack)
{

	ATF_CHECK_MSG(jid == -1 && error == EPERM,
	    "jail_get(JAIL_OWN_DESC) by %s: %d, %s", how, jid,
	    jid == -1 ? strerror(error) : "expected EPERM");
	if (jid != -1 && desc >= 0)
		ATF_REQUIRE_EQ(0, close(desc));
	ATF_CHECK_EQ_MSG(next, ns1_next_fd(), "by %s: leaked a descriptor",
	    how);
	ns1_check_stack_lives(stack);
}

ATF_TC_WITH_CLEANUP(jail_get_own_desc);
ATF_TC_HEAD(jail_get_own_desc, tc)
{
	atf_tc_set_md_var(tc, "descr", "jail_get(JAIL_OWN_DESC) refuses a "
	    "network-only prison by jid and name, and passes it by lastjid");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(jail_get_own_desc, tc)
{
	struct iovec iov[4];
	char name[MAXHOSTNAMELEN];
	int control, desc, error, jid, kq, n, next, own, ret, stack, watch;

	stack = ns1_stack(&jid);
	n = 0;
	IOV_SET(iov, n, JAIL_PARAM_JID, &jid, sizeof(jid));
	IOV_SET(iov, n, JAIL_PARAM_NAME, name, sizeof(name));
	ATF_REQUIRE_EQ(jid, jail_get(iov, n, 0));

	/* A descriptor that does not own the prison is still given. */
	ATF_REQUIRE_EQ(jid, ns1_get_by_int(JAIL_PARAM_JID,
	    sizeof(JAIL_PARAM_JID), jid, JAIL_GET_DESC, &desc));
	ATF_REQUIRE_EQ(0, close(desc));
	ns1_check_stack_lives(stack);
	next = ns1_next_fd();

	ret = ns1_get_by_int(JAIL_PARAM_JID, sizeof(JAIL_PARAM_JID), jid,
	    JAIL_OWN_DESC, &desc);
	error = errno;
	ns1_check_refused("jid", ret, error, desc, next, stack);

	/*
	 * A lookup by lastjid moves on past a prison it cannot return: it
	 * gives the jail after the stack.  Without ownership it still gives
	 * the stack.  The stack is new, so that an accepted request above
	 * does not hide this one.
	 */
	ATF_REQUIRE_EQ(0, close(stack));
	stack = ns1_stack(&jid);
	watch = ns1_control_jail(&control);
	ATF_REQUIRE_MSG(control > jid, "control jail %d is not after %d",
	    control, jid);
	kq = ns1_watch_removal(watch);
	ATF_REQUIRE_EQ(jid, ns1_get_by_int(JAIL_PARAM_LASTJID,
	    sizeof(JAIL_PARAM_LASTJID), jid - 1, JAIL_GET_DESC, &desc));
	ATF_REQUIRE_EQ(0, close(desc));
	ret = ns1_get_by_int(JAIL_PARAM_LASTJID, sizeof(JAIL_PARAM_LASTJID),
	    jid - 1, JAIL_OWN_DESC, &own);
	ATF_REQUIRE_MSG(ret == control, "jail_get(JAIL_OWN_DESC) by lastjid "
	    "%d: %d, %s (stack %d, next jail %d)", jid - 1, ret,
	    ret == -1 ? strerror(errno) : "no error", jid, control);
	ATF_REQUIRE(own >= 0);
	ATF_REQUIRE_EQ(0, close(own));
	ns1_wait_removal(kq);
	ATF_REQUIRE_EQ(0, close(kq));
	ATF_REQUIRE_EQ(0, close(watch));
	ns1_check_stack_lives(stack);

	ATF_REQUIRE_EQ(0, close(stack));
	stack = ns1_stack(&jid);
	n = 0;
	IOV_SET(iov, n, JAIL_PARAM_JID, &jid, sizeof(jid));
	IOV_SET(iov, n, JAIL_PARAM_NAME, name, sizeof(name));
	ATF_REQUIRE_EQ(jid, jail_get(iov, n, 0));
	ret = ns1_get_by_name(name, JAIL_OWN_DESC, &desc);
	error = errno;
	ns1_check_refused("name", ret, error, desc, next, stack);
	ATF_REQUIRE_EQ(0, close(stack));

	/* Control: closing an ordinary jail's owning descriptor removes it. */
	watch = ns1_control_jail(&jid);
	kq = ns1_watch_removal(watch);
	ATF_REQUIRE_EQ(jid, ns1_get_by_int(JAIL_PARAM_JID,
	    sizeof(JAIL_PARAM_JID), jid, JAIL_OWN_DESC, &own));
	ATF_REQUIRE(own >= 0);
	ATF_REQUIRE_EQ(0, close(own));
	ns1_wait_removal(kq);
}
ATF_TC_CLEANUP(jail_get_own_desc, tc)
{
	ns1_remove_control_jail();
}

ATF_TC_WITH_CLEANUP(jail_set_own_desc);
ATF_TC_HEAD(jail_set_own_desc, tc)
{
	atf_tc_set_md_var(tc, "descr", "jail_set(JAIL_UPDATE | JAIL_OWN_DESC) "
	    "refuses a network-only prison");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(jail_set_own_desc, tc)
{
	struct iovec iov[4];
	int desc, jid, kq, n, next, stack, watch;

	stack = ns1_stack(&jid);
	next = ns1_next_fd();
	desc = -1;
	n = 0;
	IOV_SET(iov, n, JAIL_PARAM_JID, &jid, sizeof(jid));
	IOV_SET(iov, n, JAIL_PARAM_DESC, &desc, sizeof(desc));
	ATF_CHECK_ERRNO(EPERM,
	    jail_set(iov, n, JAIL_UPDATE | JAIL_OWN_DESC) == -1);
	ATF_CHECK_EQ(next, ns1_next_fd());
	ns1_check_stack_lives(stack);
	ATF_REQUIRE_EQ(0, close(stack));

	/* Control: the same update of an ordinary jail gives an owner. */
	watch = ns1_control_jail(&jid);
	kq = ns1_watch_removal(watch);
	desc = -1;
	ATF_REQUIRE_EQ(jid, jail_set(iov, n, JAIL_UPDATE | JAIL_OWN_DESC));
	ATF_REQUIRE(desc >= 0);
	ATF_REQUIRE_EQ(0, close(desc));
	ns1_wait_removal(kq);
}
ATF_TC_CLEANUP(jail_set_own_desc, tc)
{
	ns1_remove_control_jail();
}

static int
ns1_coalition(void)
{
	struct mac_capability_connect_args ca;
	int ctl;

	ctl = open("/dev/mac_capability", O_RDWR | O_CLOEXEC);
	ATF_REQUIRE_MSG(ctl >= 0, "/dev/mac_capability: %s", strerror(errno));
	memset(&ca, 0, sizeof(ca));
	strlcpy(ca.name, "coalition", sizeof(ca.name));
	ATF_REQUIRE_MSG(ioctl(ctl, MAC_CAPABILITY_CONNECT, &ca) == 0,
	    "connect to the coalition service: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, close(ctl));
	return (ca.fd);
}

/* One coalition request with at most one descriptor attached. */
static void
ns1_coalition_call(int cfd, uint32_t op, int fd, void *reply,
    size_t replylen)
{
	struct mac_capability_call_args ca;
	struct coalition_req_hdr hdr;

	hdr.op = op;
	memset(&ca, 0, sizeof(ca));
	ca.req = &hdr;
	ca.req_len = sizeof(hdr);
	if (fd >= 0) {
		ca.req_fds = &fd;
		ca.req_nfds = 1;
	}
	ca.reply = reply;
	ca.reply_len = replylen;
	memset(reply, 0, replylen);
	ATF_REQUIRE_MSG(ioctl(cfd, MAC_CAPABILITY_CALL, &ca) == 0,
	    "coalition operation %u: %s", op, strerror(errno));
}

static int
ns1_enlist(int cfd, uint32_t op, int fd)
{
	struct coalition_enlist_set_reply set;
	struct coalition_reply one;

	if (op == COALITION_OP_ENLIST) {
		ns1_coalition_call(cfd, op, fd, &one, sizeof(one));
		return (one.status);
	}
	ns1_coalition_call(cfd, op, fd, &set, sizeof(set));
	ATF_CHECK_EQ(set.status == 0 ? 1u : 0u, set.enlisted);
	return (set.status);
}

/*
 * Enlist a network-only prison, then an ordinary jail, in a coalition of
 * their own and terminate it.
 */
static void
ns1_check_enlist(uint32_t op)
{
	struct coalition_reply reply;
	struct coalition_stat_reply st;
	int cfd, desc, jid, kq, stack, watch;

	stack = ns1_stack(&jid);
	ATF_REQUIRE_EQ(jid, ns1_get_by_int(JAIL_PARAM_JID,
	    sizeof(JAIL_PARAM_JID), jid, JAIL_GET_DESC, &desc));
	cfd = ns1_coalition();
	ATF_CHECK_EQ(EPERM, ns1_enlist(cfd, op, desc));
	ns1_coalition_call(cfd, COALITION_OP_STAT, -1, &st, sizeof(st));
	ATF_CHECK_EQ(0, st.status);
	ATF_CHECK_EQ(0, st.member_count);
	ATF_CHECK_EQ(0, st.jail_count);
	ns1_coalition_call(cfd, COALITION_OP_TERMINATE, -1, &reply,
	    sizeof(reply));
	ATF_CHECK_EQ(0, reply.status);
	ATF_REQUIRE_EQ(0, close(cfd));
	ns1_check_stack_lives(stack);
	ATF_REQUIRE_EQ(0, close(desc));
	ATF_REQUIRE_EQ(0, close(stack));

	/* Control: terminating the coalition removes an ordinary jail. */
	watch = ns1_control_jail(&jid);
	kq = ns1_watch_removal(watch);
	cfd = ns1_coalition();
	ATF_REQUIRE_EQ(0, ns1_enlist(cfd, op, watch));
	ns1_coalition_call(cfd, COALITION_OP_TERMINATE, -1, &reply,
	    sizeof(reply));
	ATF_REQUIRE_EQ(0, reply.status);
	ns1_wait_removal(kq);
	ATF_REQUIRE_EQ(0, close(cfd));
}

ATF_TC_WITH_CLEANUP(coalition_enlist);
ATF_TC_HEAD(coalition_enlist, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "COALITION_OP_ENLIST refuses a network-only prison");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(coalition_enlist, tc)
{
	ns1_check_enlist(COALITION_OP_ENLIST);
}
ATF_TC_CLEANUP(coalition_enlist, tc)
{
	ns1_remove_control_jail();
}

ATF_TC_WITH_CLEANUP(coalition_enlist_set);
ATF_TC_HEAD(coalition_enlist_set, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "COALITION_OP_ENLIST_SET refuses a network-only prison");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_coalition");
}
ATF_TC_BODY(coalition_enlist_set, tc)
{
	ns1_check_enlist(COALITION_OP_ENLIST_SET);
}
ATF_TC_CLEANUP(coalition_enlist_set, tc)
{
	ns1_remove_control_jail();
}

/* jail_attach_jd(2) in a child; returns its errno. */
static int
ns1_attach_jd(int desc)
{
	pid_t pid;
	int status;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0)
		_exit(jail_attach_jd(desc) == 0 ? 0 : errno);
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_REQUIRE_MSG(WIFEXITED(status), "attaching child: status %#x",
	    status);
	return (WEXITSTATUS(status));
}

ATF_TC_WITH_CLEANUP(attach_jd);
ATF_TC_HEAD(attach_jd, tc)
{
	atf_tc_set_md_var(tc, "descr", "jail_attach_jd(2) refuses a "
	    "network-only prison, as jail_attach(2) does");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(attach_jd, tc)
{
	int desc, jid, stack, watch;

	stack = ns1_stack(&jid);
	ATF_REQUIRE_EQ(jid, ns1_get_by_int(JAIL_PARAM_JID,
	    sizeof(JAIL_PARAM_JID), jid, JAIL_GET_DESC, &desc));
	ATF_CHECK_EQ(EINVAL, ns1_attach_jd(desc));
	ns1_check_stack_lives(stack);

	/* Control: the same descriptor of an ordinary jail attaches. */
	watch = ns1_control_jail(&jid);
	ATF_CHECK_EQ(0, ns1_attach_jd(watch));
}
ATF_TC_CLEANUP(attach_jd, tc)
{
	ns1_remove_control_jail();
}

ATF_TC_WITH_CLEANUP(remove_jd);
ATF_TC_HEAD(remove_jd, tc)
{
	atf_tc_set_md_var(tc, "descr", "jail_remove_jd(2) refuses a "
	    "network-only prison, as jail_remove(2) does");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(remove_jd, tc)
{
	int desc, jid, kq, stack, watch;

	stack = ns1_stack(&jid);
	ATF_REQUIRE_EQ(jid, ns1_get_by_int(JAIL_PARAM_JID,
	    sizeof(JAIL_PARAM_JID), jid, JAIL_GET_DESC, &desc));
	ATF_CHECK_ERRNO(EPERM, jail_remove_jd(desc) == -1);
	ns1_check_stack_lives(stack);

	/* Control: the same descriptor of an ordinary jail removes it. */
	watch = ns1_control_jail(&jid);
	kq = ns1_watch_removal(watch);
	ATF_REQUIRE_EQ(0, jail_remove_jd(watch));
	ns1_wait_removal(kq);
}
ATF_TC_CLEANUP(remove_jd, tc)
{
	ns1_remove_control_jail();
}

/* Refused jail_set(2) of the control jail with a caller-given "netonly". */
static void
ns1_check_set_netonly(int netonly, int flags)
{
	struct iovec iov[8];
	char errmsg[JAIL_ERRMSGLEN];
	int error, jid, n;

	errmsg[0] = '\0';
	n = 0;
	IOV_SET(iov, n, JAIL_PARAM_NAME, __DECONST(char *, NS1_OWNER_JAIL),
	    sizeof(NS1_OWNER_JAIL));
	IOV_SET(iov, n, JAIL_PARAM_PERSIST, NULL, 0);
	IOV_SET(iov, n, JAIL_PARAM_NETONLY, &netonly, sizeof(netonly));
	IOV_SET(iov, n, JAIL_PARAM_ERRMSG, errmsg, sizeof(errmsg));
	jid = jail_set(iov, n, flags);
	error = errno;
	ATF_CHECK_MSG(jid == -1 && error == EINVAL,
	    "jail_set(netonly=%d, flags %#x): %d, %s", netonly, flags, jid,
	    jid == -1 ? strerror(error) : "expected EINVAL");
	ATF_CHECK_MATCH("netonly", errmsg);
}

ATF_TC_WITH_CLEANUP(jail_set_netonly);
ATF_TC_HEAD(jail_set_netonly, tc)
{
	atf_tc_set_md_var(tc, "descr", "jail_set(2) does not take \"netonly\" "
	    "from its caller, for a new jail or an update");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(jail_set_netonly, tc)
{
	struct iovec iov[4];
	int jid, n, netonly, watch;

	for (netonly = 0; netonly <= 1; netonly++) {
		ns1_check_set_netonly(netonly, JAIL_CREATE);
		ATF_CHECK_EQ_MSG(-1, jail_getid(NS1_OWNER_JAIL),
		    "netonly=%d: the refused call left a jail", netonly);
		ns1_remove_control_jail();
	}

	/* Without the parameter the same name makes an ordinary jail. */
	watch = ns1_control_jail(&jid);
	ns1_check_set_netonly(1, JAIL_UPDATE);
	netonly = -1;
	n = 0;
	IOV_SET(iov, n, JAIL_PARAM_JID, &jid, sizeof(jid));
	IOV_SET(iov, n, JAIL_PARAM_NETONLY, &netonly, sizeof(netonly));
	ATF_REQUIRE_EQ(jid, jail_get(iov, n, 0));
	ATF_CHECK_EQ(0, netonly);
	ATF_REQUIRE_EQ(0, close(watch));
}
ATF_TC_CLEANUP(jail_set_netonly, tc)
{
	ns1_remove_control_jail();
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, jail_get_own_desc);
	ATF_TP_ADD_TC(tp, jail_set_own_desc);
	ATF_TP_ADD_TC(tp, attach_jd);
	ATF_TP_ADD_TC(tp, remove_jd);
	ATF_TP_ADD_TC(tp, jail_set_netonly);
	ATF_TP_ADD_TC(tp, coalition_enlist);
	ATF_TP_ADD_TC(tp, coalition_enlist_set);
	return (atf_no_error());
}
