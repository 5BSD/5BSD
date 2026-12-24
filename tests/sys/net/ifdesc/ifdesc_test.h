/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * Shared helpers for the ID0 pins of network-interface-descriptors.md
 * (section 6.1): today's name-addressed interface behaviour on dev.
 *
 * Isolation: every interface a case touches lives in a vnet jail the case
 * creates (named after the case and its pid, removed by the cleanup), so
 * the guest's own interfaces are never named, moved or changed.  A step
 * that must run inside a jail runs in a forked child that attaches to it
 * and reports through a shared result page; the parent makes every ATF
 * check.  Ordering is by events only: a child's exit (waitpid), a pipe
 * byte, a route-socket message, a descriptor received over a unix socket.
 * A wait that never ends is bounded by the case's ATF timeout, never by a
 * guessed delay.
 */

#ifndef _IFDESC_TEST_H_
#define	_IFDESC_TEST_H_

#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <net/if.h>
#ifndef IFD_NETLINK
#include <net/route.h>
#endif
#include <netinet/in.h>

#include <errno.h>
#include <jail.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <atf-c.h>

#define	IFD_NAMES	"ifdnames"	/* jails a case made, for cleanup */

/* Errno of a call returning -1 on failure, 0 on success. */
#define	IFD_ERR(call)	((call) == -1 ? errno : 0)

#define	IFD_TC(name, d)							\
	ATF_TC_WITH_CLEANUP(name);					\
	ATF_TC_HEAD(name, tc)						\
	{								\
		atf_tc_set_md_var(tc, "descr", d);			\
		atf_tc_set_md_var(tc, "require.user", "root");		\
	}								\
	ATF_TC_CLEANUP(name, tc)					\
	{								\
		ifd_cleanup();						\
	}

/* ------------------------------------------------------------- jails --- */

static inline void
ifd_made(const char *name)
{
	FILE *f;

	f = fopen(IFD_NAMES, "a");
	ATF_REQUIRE(f != NULL);
	fprintf(f, "%s\n", name);
	fclose(f);
}

/*
 * Remove the jails a case made, last first (children before parents);
 * no ATF calls (cleanup).  Removing a vnet jail returns the interfaces
 * loaned into it and destroys the ones its stack cloned.
 */
static inline void
ifd_cleanup(void)
{
	char names[32][MAXHOSTNAMELEN];
	FILE *f;
	int jid, n;

	f = fopen(IFD_NAMES, "r");
	if (f == NULL)
		return;
	for (n = 0; n < (int)nitems(names) &&
	    fgets(names[n], sizeof(names[n]), f) != NULL; n++)
		names[n][strcspn(names[n], "\n")] = '\0';
	fclose(f);
	while (n-- > 0) {
		jid = jail_getid(names[n]);
		if (jid > 0)
			(void)jail_remove(jid);
	}
	(void)unlink(IFD_NAMES);
}

/*
 * A persistent jail at "/" with its own network stack (vnet=new).  name
 * is relative to the case: the jail is "<name>_<pid>" under parent, or
 * at the top when parent is NULL.  childmax is its children.max.  The
 * full name is returned in full.
 */
static inline int
ifd_jail(const char *parent, const char *name, int childmax, char *full,
    size_t fulllen)
{
	struct iovec iov[16];
	char errmsg[256];
	int jid, n, vnet;

	if (parent != NULL)
		ATF_REQUIRE((size_t)snprintf(full, fulllen, "%s.%s", parent,
		    name) < fulllen);
	else
		ATF_REQUIRE((size_t)snprintf(full, fulllen, "ifd_%s_%d", name,
		    (int)getpid()) < fulllen);
	vnet = JAIL_SYS_NEW;
	n = 0;
#define	JIOV(s, l) do {							\
	iov[n].iov_base = __DECONST(char *, (s));			\
	iov[n++].iov_len = (l);						\
} while (0)
	JIOV("path", sizeof("path"));
	JIOV("/", sizeof("/"));
	JIOV("name", sizeof("name"));
	JIOV(full, strlen(full) + 1);
	JIOV("persist", sizeof("persist"));
	JIOV(NULL, 0);
	JIOV("vnet", sizeof("vnet"));
	JIOV(&vnet, sizeof(vnet));
	JIOV("children.max", sizeof("children.max"));
	JIOV(&childmax, sizeof(childmax));
	errmsg[0] = '\0';
	JIOV("errmsg", sizeof("errmsg"));
	JIOV(errmsg, sizeof(errmsg));
#undef JIOV
	ifd_made(full);
	jid = jail_set(iov, n, JAIL_CREATE);
	ATF_REQUIRE_MSG(jid > 0, "jail_set %s: %s (%s)", full,
	    strerror(errno), errmsg);
	return (jid);
}

/* ------------------------------------------------- child processes --- */

/*
 * The result page a child writes and its parent reads after waitpid:
 * errnos, integers and interface names, slot by slot.
 */
struct ifd_res {
	int	err[16];
	int	val[16];
	char	name[8][IFNAMSIZ];
};

/*
 * Marks a slot a child never reached, so the parent's checks fail: an
 * errno slot never reads as success unless a child wrote 0 there.
 */
#define	IFD_UNSET	(-1)

static inline void
ifd_res_reset(struct ifd_res *r)
{
	size_t i;

	memset(r, 0, sizeof(*r));
	for (i = 0; i < nitems(r->err); i++)
		r->err[i] = IFD_UNSET;
}

/* A shared result page, reset (every errno slot IFD_UNSET). */
static inline struct ifd_res *
ifd_res_new(void)
{
	struct ifd_res *r;

	r = mmap(NULL, sizeof(*r), PROT_READ | PROT_WRITE,
	    MAP_SHARED | MAP_ANON, -1, 0);
	ATF_REQUIRE(r != MAP_FAILED);
	ifd_res_reset(r);
	return (r);
}

/*
 * Fork a child that attaches to jid (0: stays where the parent is), runs
 * fn and exits with its result.  Returns the child's pid.
 */
static inline pid_t
ifd_spawn(int jid, int (*fn)(void *), void *arg)
{
	pid_t pid;

	(void)fflush(NULL);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (jid != 0 && jail_attach(jid) != 0)
			_exit(120);
		_exit(fn(arg));
	}
	return (pid);
}

static inline int
ifd_wait(pid_t pid)
{
	int status;

	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	return (status);
}

/* Run fn in jid to completion; the child must exit 0. */
static inline void
ifd_run(int jid, int (*fn)(void *), void *arg)
{
	int status;

	status = ifd_wait(ifd_spawn(jid, fn, arg));
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child in jail %d: status %#x", jid, status);
}

/* The unprivileged user the non-root steps run as (nobody). */
#define	IFD_NOBODY	65534

/* An MTU other than epair's default, for the change pins. */
#define	IFD_MTU		1400

/* In a child: become nobody, groups included.  0 or the errno. */
static inline int
ifd_drop_root(void)
{

	if (setgroups(0, NULL) != 0 || setgid(IFD_NOBODY) != 0 ||
	    setuid(IFD_NOBODY) != 0)
		return (errno);
	return (geteuid() == IFD_NOBODY ? 0 : EPERM);
}

/* ------------------------------------------------ interface helpers --- */

static inline void
ifd_ifreq(struct ifreq *ifr, const char *name)
{

	memset(ifr, 0, sizeof(*ifr));
	strlcpy(ifr->ifr_name, name, sizeof(ifr->ifr_name));
}

/*
 * SIOCIFCREATE2 of an epair on s: the a half's name in a (the b half is
 * the same name ending in 'b').  Returns 0 or the errno.
 */
static inline int
ifd_epair_create(int s, char *a, size_t alen)
{
	struct ifreq ifr;

	ifd_ifreq(&ifr, "epair");
	if (ioctl(s, SIOCIFCREATE2, &ifr) == -1)
		return (errno);
	strlcpy(a, ifr.ifr_name, alen);
	return (0);
}

static inline void
ifd_peer_name(const char *a, char *b, size_t blen)
{
	size_t len;

	strlcpy(b, a, blen);
	len = strlen(b);
	if (len > 0)
		b[len - 1] = 'b';
}

static inline int
ifd_destroy(int s, const char *name)
{
	struct ifreq ifr;

	ifd_ifreq(&ifr, name);
	return (IFD_ERR(ioctl(s, SIOCIFDESTROY, &ifr)));
}

static inline int
ifd_getflags(int s, const char *name, int *flagsp)
{
	struct ifreq ifr;

	ifd_ifreq(&ifr, name);
	if (ioctl(s, SIOCGIFFLAGS, &ifr) == -1)
		return (errno);
	if (flagsp != NULL)
		*flagsp = (ifr.ifr_flags & 0xffff) | (ifr.ifr_flagshigh << 16);
	return (0);
}

static inline int
ifd_getmtu(int s, const char *name, int *mtup)
{
	struct ifreq ifr;

	ifd_ifreq(&ifr, name);
	if (ioctl(s, SIOCGIFMTU, &ifr) == -1)
		return (errno);
	*mtup = ifr.ifr_mtu;
	return (0);
}

static inline int
ifd_setmtu(int s, const char *name, int mtu)
{
	struct ifreq ifr;

	ifd_ifreq(&ifr, name);
	ifr.ifr_mtu = mtu;
	return (IFD_ERR(ioctl(s, SIOCSIFMTU, &ifr)));
}

static inline int
ifd_getindex(int s, const char *name, int *indexp)
{
	struct ifreq ifr;

	ifd_ifreq(&ifr, name);
	if (ioctl(s, SIOCGIFINDEX, &ifr) == -1)
		return (errno);
	*indexp = ifr.ifr_index;
	return (0);
}

/* SIOCSIFVNET / SIOCSIFRVNET; the name the kernel reports back in out. */
static inline int
ifd_vmove(int s, u_long cmd, const char *name, int jid, char *out,
    size_t outlen)
{
	struct ifreq ifr;

	ifd_ifreq(&ifr, name);
	ifr.ifr_jid = jid;
	if (ioctl(s, cmd, &ifr) == -1)
		return (errno);
	if (out != NULL)
		strlcpy(out, ifr.ifr_name, outlen);
	return (0);
}

static inline int
ifd_rename(int s, const char *name, const char *newname)
{
	struct ifreq ifr;
	char nn[IFNAMSIZ];

	ifd_ifreq(&ifr, name);
	strlcpy(nn, newname, sizeof(nn));
	ifr.ifr_data = nn;
	return (IFD_ERR(ioctl(s, SIOCSIFNAME, &ifr)));
}

/* ----------------------------------------- descriptors across jails --- */

static inline int
ifd_send_fd(int us, int fd)
{
	struct msghdr msg;
	struct iovec iov;
	char c, cbuf[CMSG_SPACE(sizeof(int))];
	struct cmsghdr *cm;

	c = 'f';
	iov.iov_base = &c;
	iov.iov_len = 1;
	memset(&msg, 0, sizeof(msg));
	memset(cbuf, 0, sizeof(cbuf));
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cbuf;
	msg.msg_controllen = sizeof(cbuf);
	cm = CMSG_FIRSTHDR(&msg);
	cm->cmsg_level = SOL_SOCKET;
	cm->cmsg_type = SCM_RIGHTS;
	cm->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cm), &fd, sizeof(int));
	return (sendmsg(us, &msg, 0) == 1 ? 0 : -1);
}

/* Blocks until a descriptor arrives; -1 if the peer closed first. */
static inline int
ifd_recv_fd(int us)
{
	struct msghdr msg;
	struct iovec iov;
	char c, cbuf[CMSG_SPACE(sizeof(int))];
	struct cmsghdr *cm;
	int fd;

	iov.iov_base = &c;
	iov.iov_len = 1;
	memset(&msg, 0, sizeof(msg));
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cbuf;
	msg.msg_controllen = sizeof(cbuf);
	if (recvmsg(us, &msg, 0) != 1)
		return (-1);
	cm = CMSG_FIRSTHDR(&msg);
	if (cm == NULL || cm->cmsg_level != SOL_SOCKET ||
	    cm->cmsg_type != SCM_RIGHTS)
		return (-1);
	memcpy(&fd, CMSG_DATA(cm), sizeof(int));
	return (fd);
}

struct ifd_sockreq {
	int	us;		/* unix socket to send the new socket on */
	int	domain, type, proto;
};

static inline int
ifd_sock_child(void *arg)
{
	struct ifd_sockreq *q = arg;
	int s;

	s = socket(q->domain, q->type, q->proto);
	if (s == -1)
		return (errno);
	return (ifd_send_fd(q->us, s) == 0 ? 0 : 121);
}

/*
 * A socket of the given kind made inside jid (so in its network stack,
 * with its credential) and handed to the caller.  Used to read a jail's
 * route socket from the test process; never to issue an ioctl whose
 * meaning depends on the caller's jail.
 */
static inline int
ifd_jail_socket(int jid, int domain, int type, int proto)
{
	struct ifd_sockreq q;
	int sp[2], s;

	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
	q.us = sp[1];
	q.domain = domain;
	q.type = type;
	q.proto = proto;
	ifd_run(jid, ifd_sock_child, &q);
	close(sp[1]);
	s = ifd_recv_fd(sp[0]);
	close(sp[0]);
	ATF_REQUIRE_MSG(s >= 0, "no socket from jail %d", jid);
	return (s);
}

#ifndef IFD_NETLINK
/*
 * <net/route.h> and <netlink/netlink_route.h> define the same RTM_ and RTA_
 * names; a program that includes the netlink headers defines IFD_NETLINK
 * and has no route-socket helper.
 */
/* ----------------------------------------------------- route socket --- */

/*
 * Read the route socket rs until an RTM_IFANNOUNCE with ifan_what what has
 * arrived for every one of the n names, in any order; each one's index in
 * indexes[i] (may be NULL).  Other messages are skipped.  A blocking read:
 * the events or the ATF timeout end it.
 *
 * The socket sees everything its stack announced since it was opened, so a
 * caller that waits for an event must open it after the last earlier
 * announcement of the same kind for those names (a rename announces
 * IFAN_DEPARTURE of the old name and IFAN_ARRIVAL of the new one).
 */
static inline void
ifd_rts_announce_all(int rs, const char * const *names, int nnames, int what,
    int *indexes)
{
	union {
		struct rt_msghdr	rtm;
		struct if_announcemsghdr ifan;
		char			buf[2048];
	} m;
	bool seen[8];
	ssize_t n;
	int i, left;

	ATF_REQUIRE(nnames > 0 && nnames <= (int)nitems(seen));
	memset(seen, 0, sizeof(seen));
	for (left = nnames; left > 0;) {
		n = recv(rs, &m, sizeof(m), 0);
		ATF_REQUIRE_MSG(n > 0, "route socket: %s",
		    n == 0 ? "closed" : strerror(errno));
		if ((size_t)n < sizeof(m.ifan) ||
		    m.rtm.rtm_type != RTM_IFANNOUNCE ||
		    m.ifan.ifan_what != what)
			continue;
		for (i = 0; i < nnames; i++) {
			if (seen[i] ||
			    strncmp(m.ifan.ifan_name, names[i], IFNAMSIZ) != 0)
				continue;
			seen[i] = true;
			left--;
			if (indexes != NULL)
				indexes[i] = m.ifan.ifan_index;
			break;
		}
	}
}

/* One name: ifd_rts_announce_all for a single interface. */
static inline void
ifd_rts_announce(int rs, const char *name, int what, int *indexp)
{

	ifd_rts_announce_all(rs, &name, 1, what, indexp);
}

#endif /* !IFD_NETLINK */

#endif /* !_IFDESC_TEST_H_ */
