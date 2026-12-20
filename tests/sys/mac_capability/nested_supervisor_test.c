/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * NS0: kernel pins of what a parent can do with its children's service
 * lookup route on dev, written before the nested-supervisor slices
 * (nested-supervisors.md rev 1.3, section 9) change it.  Each case pins
 * real behaviour of today's kernel and passes on dev:
 *
 *   NR1 parent_route_receives_child_lookups  an unprivileged process
 *	makes a listener with chan_listen(2) and installs its connector as
 *	its child's route; the line the child's first MAC_CAP_PROCESS_GET
 *	connects waits on the parent's listener, the child's GET descriptor
 *	and its libservice lookup (a call) arrive on that one line, and the
 *	parent's CHAN_REPLY answers it (since channel S4b; before it the
 *	route was a shared channel and libservice registered a private
 *	channel over it with SVC_OP_REGISTER_LOOKUP).
 *   NR4 coalition_needs_device  the coalition service is gated only by
 *	reaching /dev/mac_capability: an unprivileged open is EACCES, root
 *	is refused too while Capsule's claim is enforced, and a held device
 *	descriptor mints a coalition whatever the caller's credentials.
 *   NR6 clear_default_set_none_no_route  since channel S4a,
 *	MAC_CAP_PROCESS_CLEAR resets the route to the default (in prison0,
 *	the system route once PID 1 has created an issuer: GET gives a line
 *	under Capsule, ENOENT under stock init), and MAC_CAP_PROCESS_SET_NONE
 *	leaves no route at all, even under the plane (on dev before S4a,
 *	CLEAR did that: channel-ipc-promotion.md 5.6.1, G2).  Since S4b a
 *	login session under the plane has no route installed: it uses the
 *	system route.
 *   NR8 route_survives_setid_exec  a route a parent installed survives a
 *	set-uid exec: same generation, and GET connects a line to the
 *	parent's listener.
 *
 * Every wait is on an event: a child's exit (waitpid, a pipe's end of
 * file, EVFILT_PROC while a line is awaited) or a message on a channel
 * (chan_recv(2) with CHAN_WAIT).  A supervising process drops its own
 * route and connector before it waits, so a child that dies early ends
 * the wait (its line ends: ECONNRESET) instead of leaving it asleep.
 */

#include <sys/param.h>
#include <sys/channel.h>
#include <sys/cap_authority.h>
#include <sys/cap_process.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <dev/mac_capability/mac_capability_ioctl.h>

#include <atf-c.h>
#include <bsm/libbsm.h>
#include <channel.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <kenv.h>
#include <libservice.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <switchboard_svc_proto.h>

#include "nested_supervisor.h"

#define	NA	(-9999)		/* a step that was not reached */
#define	ERRNO_OF(rv)	((rv) == -1 ? errno : 0)

#define	ROW(what, got, want) do {					\
	int got_ = (int)(got), want_ = (int)(want);			\
	ATF_CHECK_EQ_MSG(want_, got_, "%s: got %d (%s), pinned %d (%s)",	\
	    (what), got_, got_ > 0 ? strerror(got_) : "-", want_,	\
	    want_ > 0 ? strerror(want_) : "-");				\
} while (0)

/*
 * Run fn in a child and copy its result back over a pipe.  The parent's
 * read ends at the child's write or its exit, whichever comes first.
 */
static void
run_child(void (*fn)(const void *, void *), const void *arg, void *result,
    size_t size)
{
	ssize_t n;
	size_t got;
	pid_t pid;
	int p[2], status;

	ATF_REQUIRE(pipe2(p, O_CLOEXEC) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		(void)close(p[0]);
		fn(arg, result);
		_exit(write(p[1], result, size) == (ssize_t)size ? 0 : 70);
	}
	(void)close(p[1]);
	for (got = 0; got < size; got += (size_t)n) {
		n = read(p[0], (char *)result + got, size - got);
		if (n <= 0)
			break;
	}
	(void)close(p[0]);
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child status %#x", status);
	ATF_REQUIRE_EQ_MSG(size, got, "child reported %zu of %zu bytes", got,
	    size);
}

static void
helper_path(const atf_tc_t *tc, const char *name, char *buf, size_t len)
{

	snprintf(buf, len, "%s/%s", atf_tc_get_config_var(tc, "srcdir"),
	    name);
	ATF_REQUIRE_MSG(access(buf, X_OK) == 0, "%s: %s", buf,
	    strerror(errno));
}

/* The account the unprivileged rows run as. */
static void
unprivileged_ids(uid_t *uid, gid_t *gid)
{
	struct passwd *pw;

	pw = getpwnam("nobody");
	ATF_REQUIRE_MSG(pw != NULL, "no nobody account");
	*uid = pw->pw_uid;
	*gid = pw->pw_gid;
}

/* In a child: become uid/gid with no supplementary groups; errno or 0. */
static int
drop_to(uid_t uid, gid_t gid)
{

	if (setgroups(1, &gid) == -1 || setgid(gid) == -1 ||
	    setuid(uid) == -1)
		return (errno);
	return (0);
}

/* PID 1 is Capsule: the capability plane is on. */
static bool
plane_is_on(void)
{
	struct kinfo_proc kp;
	size_t len;
	int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, 1 };

	len = sizeof(kp);
	ATF_REQUIRE_MSG(sysctl(mib, nitems(mib), &kp, &len, NULL, 0) == 0,
	    "kern.proc.pid.1: %s", strerror(errno));
	return (strcmp(kp.ki_comm, "capsule") == 0);
}

/* PID 1 created an issuer: the system route is the default (channel(4)). */
static bool
sysroute_armed(void)
{
	int v;
	size_t len = sizeof(v);

	ATF_REQUIRE_MSG(sysctlbyname("kern.ipc.chan.sysroute_armed", &v, &len,
	    NULL, 0) == 0, "kern.ipc.chan.sysroute_armed: %s",
	    strerror(errno));
	return (v != 0);
}

/*
 * A route of the supervisor's own (channel S4b): a listener (L[0]) and its
 * connector (L[1]), which a child installs with MAC_CAP_PROCESS_SET.
 * Wait for the child's line on the listener, or for the child's exit,
 * whichever comes first (kqueue): a child that exits without connecting,
 * or before its line is accepted, ends the wait with ECHILD.  Returns the
 * accepted end, or -1 with *errp set.
 */
static int
accept_or_exit(int listener, pid_t child, struct chan_info *ci, int *errp)
{
	struct kevent kev[2], ev;
	int fd, kq;

	kq = kqueue();
	if (kq == -1)
		return (*errp = errno, -1);
	EV_SET(&kev[0], listener, EVFILT_READ, EV_ADD, 0, 0, NULL);
	EV_SET(&kev[1], child, EVFILT_PROC, EV_ADD, NOTE_EXIT, 0, NULL);
	if (kevent(kq, kev, 2, NULL, 0, NULL) == -1) {
		*errp = errno;
		(void)close(kq);
		return (-1);
	}
	for (;;) {
		if (kevent(kq, NULL, 0, &ev, 1, NULL) == -1) {
			if (errno == EINTR)
				continue;
			*errp = errno;
			break;
		}
		if (ev.filter == EVFILT_PROC) {
			*errp = ECHILD;
			break;
		}
		fd = chan_accept(listener, CHAN_CLOEXEC | CHAN_NONBLOCK, ci);
		if (fd >= 0) {
			(void)close(kq);
			/* Receives below wait with CHAN_WAIT. */
			return (fd);
		}
		if (errno != EAGAIN) {
			*errp = errno;
			break;
		}
	}
	(void)close(kq);
	return (-1);
}

/*
 * Receive one message, waiting for it with no limit: the peer's close ends
 * the wait (ECONNRESET).  *tokenp is the request token, or 0 for an event;
 * *pidp the sender's pid from the kernel stamp.
 */
static int
recv_wait(int fd, void *buf, size_t len, int *fdp, uint32_t nfds,
    struct chan_msg *out, uint64_t *tokenp, pid_t *pidp)
{
	struct chan_stamp stamp;
	struct chan_msg m;

	memset(&m, 0, sizeof(m));
	m.cm_data = buf;
	m.cm_len = len;
	m.cm_fds = fdp;
	m.cm_nfds = nfds;
	m.cm_stamp = &stamp;
	if (chan_recv(fd, &m, CHAN_WAIT, NULL) == -1)
		return (errno);
	if (tokenp != NULL)
		*tokenp = (m.cm_flags & CHAN_RF_REQUEST) != 0 ? m.cm_token : 0;
	if (pidp != NULL)
		*pidp = audit_token_to_pid(stamp.cs_token);
	m.cm_stamp = NULL;
	if (out != NULL)
		*out = m;
	return (0);
}

static int
send_reply(int fd, const void *buf, size_t len, int *fdp, uint64_t token)
{
	struct chan_msg m;

	memset(&m, 0, sizeof(m));
	m.cm_data = __DECONST(void *, buf);
	m.cm_len = len;
	m.cm_fds = fdp;
	m.cm_nfds = fdp != NULL ? 1 : 0;
	m.cm_token = token;
	return (ERRNO_OF(chan_send(fd, &m, CHAN_REPLY, NULL)));
}

/*
 * NR1.  The supervising process runs unprivileged in a child of the test:
 * it makes a listener, installs its connector as its own route, forks the
 * helper (which inherits the route through exec), then drops its own route
 * and its copy of the connector so the helper's route is the only one.
 */
struct nr1_res {
	int		drop, create, set;
	uid_t		uid;
	pid_t		child;
	int		accept;
	pid_t		line_pid;
	int		tag_recv, tag_nfds;
	pid_t		tag_pid;
	char		tag[32];
	int		lookup_recv, lookup_token;
	uint32_t	lookup_op;
	char		lookup_name[SWITCHBOARD_NAME_MAX + 1];
	int		reply_send;
	int		session_recv;
	char		session[32];
	int		child_status;
};

struct nr1_arg {
	char		helper[PATH_MAX];
	uid_t		uid;
	gid_t		gid;
};

static void
nr1_supervisor(const void *argp, void *resp)
{
	const struct nr1_arg *arg = argp;
	struct nr1_res *r = resp;
	struct chan_info ci;
	struct chan_msg m;
	struct svc_lookup_req lookup;
	struct svc_reply reply;
	uint64_t token;
	int L[2], session[2], line, pd;

	memset(r, 0, sizeof(*r));
	r->create = r->set = r->accept = r->tag_recv = NA;
	r->lookup_recv = r->reply_send = r->session_recv = NA;
	r->child_status = -1;
	r->drop = drop_to(arg->uid, arg->gid);
	r->uid = getuid();
	if (r->drop != 0)
		return;
	r->create = ERRNO_OF(chan_listen(L, CHAN_CLOEXEC, 0, -1));
	if (r->create != 0)
		return;
	r->set = ERRNO_OF(cap_process(MAC_CAP_PROCESS_SET, L[1], getuid(),
	    NULL));
	if (r->set != 0)
		return;
	r->child = fork();
	if (r->child == 0) {
		execl(arg->helper, arg->helper, NSH_MODE_LOOKUP,
		    NSH_NR1_NAME, NSH_NR1_TAG, (char *)NULL);
		_exit(NSH_EXIT_EXEC);
	}
	if (r->child == -1)
		return;
	/* The helper's route is now the only holder of the connector. */
	(void)cap_process(MAC_CAP_PROCESS_SET_NONE, -1, 0, NULL);
	(void)close(L[1]);

	/* 1. The helper's own line, which its first GET connected. */
	line = accept_or_exit(L[0], r->child, &ci, &r->accept);
	if (line < 0)
		goto out;
	r->accept = 0;
	r->line_pid = audit_token_to_pid(ci.ci_peer.cs_token);
	/* 2. What the helper sent on its MAC_CAP_PROCESS_GET descriptor. */
	r->tag_recv = recv_wait(line, r->tag, sizeof(r->tag) - 1, NULL, 0,
	    &m, NULL, &r->tag_pid);
	if (r->tag_recv == 0)
		r->tag_nfds = (int)m.cm_nfds;
	/* 3. Its libservice lookup: a call on the same line. */
	pd = -1;
	memset(&lookup, 0, sizeof(lookup));
	r->lookup_recv = recv_wait(line, &lookup, sizeof(lookup), &pd, 1, &m,
	    &token, NULL);
	if (r->lookup_recv != 0)
		goto out;
	if (m.cm_nfds != 0 && pd >= 0)
		(void)close(pd);
	r->lookup_token = token != 0;
	r->lookup_op = lookup.op;
	strlcpy(r->lookup_name, lookup.name, sizeof(r->lookup_name));
	/* 4. Answered with a session of our own. */
	if (chan_pair(session, CHAN_CLOEXEC, -1) == -1) {
		r->reply_send = errno;
		goto out;
	}
	memset(&reply, 0, sizeof(reply));
	reply.status = 0;
	r->reply_send = send_reply(line, &reply, sizeof(reply), &session[0],
	    token);
	(void)close(session[0]);
	/* 5. The helper uses the session it was given. */
	if (r->reply_send == 0)
		r->session_recv = recv_wait(session[1], r->session,
		    sizeof(r->session) - 1, NULL, 0, NULL, NULL, NULL);
out:
	(void)waitpid(r->child, &r->child_status, 0);
}

ATF_TC(parent_route_receives_child_lookups);
ATF_TC_HEAD(parent_route_receives_child_lookups, tc)
{
	atf_tc_set_md_var(tc, "descr", "NR1: an unprivileged process makes "
	    "a listener with chan_listen(2), installs its connector as its "
	    "child's route (SET, fork, exec), accepts the line the child's "
	    "first MAC_CAP_PROCESS_GET connects, and receives on it what the "
	    "child sends on its GET descriptor and the child's libservice "
	    "lookup (a call on the same line); its CHAN_REPLY answer gives "
	    "the child a working session (channel S4b)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(parent_route_receives_child_lookups, tc)
{
	struct nr1_arg arg;
	struct nr1_res r;

	helper_path(tc, "nested_supervisor_helper", arg.helper,
	    sizeof(arg.helper));
	unprivileged_ids(&arg.uid, &arg.gid);
	run_child(nr1_supervisor, &arg, &r, sizeof(r));

	printf("uid %u child %d line from pid %d; tag \"%s\" from pid %d; "
	    "lookup op %u \"%s\"; session \"%s\"; status %#x\n",
	    r.uid, (int)r.child, (int)r.line_pid, r.tag, (int)r.tag_pid,
	    r.lookup_op, r.lookup_name, r.session, r.child_status);
	ROW("drop to nobody", r.drop, 0);
	ATF_CHECK_MSG(r.uid != 0, "the supervisor runs as uid %u", r.uid);
	ROW("chan_listen", r.create, 0);
	ROW("MAC_CAP_PROCESS_SET of the connector", r.set, 0);
	ATF_REQUIRE_MSG(r.child > 0, "fork failed");
	ROW("accept the child's line", r.accept, 0);
	ATF_CHECK_EQ_MSG(r.child, r.line_pid, "the line was connected by pid "
	    "%d, the child is %d", (int)r.line_pid, (int)r.child);
	ROW("receive the GET descriptor's message", r.tag_recv, 0);
	ATF_CHECK_STREQ_MSG(NSH_NR1_TAG, r.tag, "the line carried \"%s\"",
	    r.tag);
	ATF_CHECK_EQ_MSG(r.child, r.tag_pid, "the message came from pid %d, "
	    "the child is %d", (int)r.tag_pid, (int)r.child);
	ROW("tag carries no descriptor", r.tag_nfds, 0);
	ROW("receive the child's LOOKUP on the same line", r.lookup_recv, 0);
	ROW("LOOKUP is a request", r.lookup_token, 1);
	ROW("LOOKUP op", r.lookup_op, SVC_OP_LOOKUP);
	ATF_CHECK_STREQ(NSH_NR1_NAME, r.lookup_name);
	ROW("reply with a session", r.reply_send, 0);
	ROW("receive on the session", r.session_recv, 0);
	ATF_CHECK_STREQ(NSH_NR1_SESSION, r.session);
	ATF_CHECK_MSG(WIFEXITED(r.child_status) &&
	    WEXITSTATUS(r.child_status) == 0, "helper status %#x (%s)",
	    r.child_status, nsh_exit_name(WIFEXITED(r.child_status) ?
	    WEXITSTATUS(r.child_status) : -1));
}

/*
 * NR4.  Open the device as root and as nobody; with the device held,
 * connect to the coalition service as root and as nobody.
 */
struct nr4_res {
	int	root_open, root_connect;
	int	unpriv_drop, unpriv_open;
	int	held_drop, held_connect;
};

static int
connect_service(int dev, const char *name)
{
	struct mac_capability_connect_args ca;

	memset(&ca, 0, sizeof(ca));
	strlcpy(ca.name, name, sizeof(ca.name));
	if (ioctl(dev, MAC_CAPABILITY_CONNECT, &ca) == -1)
		return (errno);
	(void)close(ca.fd);
	return (0);
}

struct nr4_arg {
	uid_t	uid;
	gid_t	gid;
};

static void
nr4_rows(const void *argp, void *resp)
{
	const struct nr4_arg *ids = argp;
	struct nr4_res *r = resp;
	pid_t pid;
	int dev, p[2], status, v[2];

	r->root_connect = r->held_drop = r->held_connect = NA;
	dev = open(NSH_DEVICE, O_RDWR | O_CLOEXEC);
	r->root_open = ERRNO_OF(dev);
	if (dev >= 0)
		r->root_connect = connect_service(dev, "coalition");

	/* A process that is nobody from the start. */
	if (pipe(p) == -1)
		return;
	pid = fork();
	if (pid == 0) {
		int fd;

		v[0] = drop_to(ids->uid, ids->gid);
		fd = open(NSH_DEVICE, O_RDWR | O_CLOEXEC);
		v[1] = v[0] != 0 ? NA : ERRNO_OF(fd);
		_exit(write(p[1], v, sizeof(v)) == sizeof(v) ? 0 : 70);
	}
	(void)close(p[1]);
	if (pid > 0 && read(p[0], v, sizeof(v)) == sizeof(v)) {
		r->unpriv_drop = v[0];
		r->unpriv_open = v[1];
	}
	(void)close(p[0]);
	if (pid > 0)
		(void)waitpid(pid, &status, 0);

	/* A process that holds root's device descriptor, then is nobody. */
	if (dev < 0 || pipe(p) == -1)
		return;
	pid = fork();
	if (pid == 0) {
		v[0] = drop_to(ids->uid, ids->gid);
		v[1] = v[0] != 0 ? NA : connect_service(dev, "coalition");
		_exit(write(p[1], v, sizeof(v)) == sizeof(v) ? 0 : 70);
	}
	(void)close(p[1]);
	if (pid > 0 && read(p[0], v, sizeof(v)) == sizeof(v)) {
		r->held_drop = v[0];
		r->held_connect = v[1];
	}
	(void)close(p[0]);
	if (pid > 0)
		(void)waitpid(pid, &status, 0);
	(void)close(dev);
}

ATF_TC(coalition_needs_device);
ATF_TC_HEAD(coalition_needs_device, tc)
{
	atf_tc_set_md_var(tc, "descr", "NR4: the coalition service is "
	    "reached only through /dev/mac_capability.  An unprivileged "
	    "open is EACCES on every tier; root is refused too (EACCES) "
	    "when the isolation policy enforces Capsule's claim on the "
	    "device (plane on, kern.mac_capability_isolation.enforce=1) and "
	    "opens it elsewhere; a held device descriptor connects to "
	    "\"coalition\" for root and for nobody alike, because "
	    "coalition_connect() reads no credentials");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(coalition_needs_device, tc)
{
	struct nr4_arg ids;
	struct nr4_res r;
	size_t len;
	int enforce, want_root;
	bool claimed, plane;

	len = sizeof(enforce);
	ATF_REQUIRE_MSG(sysctlbyname("kern.mac_capability_isolation.enforce",
	    &enforce, &len, NULL, 0) == 0,
	    "kern.mac_capability_isolation.enforce: %s", strerror(errno));
	plane = plane_is_on();
	/* Capsule claims the device at plane start; nothing else does. */
	claimed = plane && enforce != 0;
	want_root = claimed ? EACCES : 0;
	unprivileged_ids(&ids.uid, &ids.gid);
	memset(&r, 0, sizeof(r));
	run_child(nr4_rows, &ids, &r, sizeof(r));

	printf("tier: plane %s, enforce %d: root open %d connect %d; nobody "
	    "open %d; held descriptor as nobody connect %d\n",
	    plane ? "on" : "off", enforce, r.root_open, r.root_connect,
	    r.unpriv_open, r.held_connect);
	ROW("drop to nobody", r.unpriv_drop, 0);
	ROW("unprivileged open(/dev/mac_capability)", r.unpriv_open, EACCES);
	ROW("root open(/dev/mac_capability)", r.root_open, want_root);
	if (claimed) {
		ROW("root connect (not reached)", r.root_connect, NA);
		return;
	}
	ROW("root MAC_CAPABILITY_CONNECT coalition", r.root_connect, 0);
	ROW("drop to nobody with the device held", r.held_drop, 0);
	ROW("nobody MAC_CAPABILITY_CONNECT coalition on a held device",
	    r.held_connect, 0);
}

/*
 * NR6.  Install a route of the process's own, clear it (the default, the
 * system route, is left), then set none and look at what is left:
 * nothing, for the process, its fork child and an exec'd program.
 */
struct nr6_res {
	int		info0_err, present0, get0;
	int		create, set, info1_err, present1;
	uint64_t	generation1;
	int		clear, info2_err, present2;
	uint64_t	generation2;
	int		get_default, none;
	int		get, open_notify;
	int		fork_info_err, fork_present, fork_get;
	int		exec_status;
};

static void
nr6_rows(const void *argp, void *resp)
{
	const char *helper = argp;
	struct mac_cap_process_info info;
	struct nr6_res *r = resp;
	pid_t pid;
	int fd, p[2], pair[2], v[3];

	memset(r, 0, sizeof(*r));
	r->exec_status = -1;
	r->fork_info_err = r->fork_present = r->fork_get = NA;
	memset(&info, 0, sizeof(info));
	r->info0_err = ERRNO_OF(cap_process(MAC_CAP_PROCESS_INFO, -1, 0,
	    &info));
	r->present0 = (int)info.present;
	fd = cap_process(MAC_CAP_PROCESS_GET, -1, 0, NULL);
	r->get0 = ERRNO_OF(fd);
	if (fd >= 0)
		(void)close(fd);
	/* A route is a connector (channel S4b). */
	r->create = ERRNO_OF(chan_listen(pair, CHAN_CLOEXEC, 0, -1));
	if (r->create != 0)
		return;
	r->set = ERRNO_OF(cap_process(MAC_CAP_PROCESS_SET, pair[1], getuid(),
	    NULL));
	memset(&info, 0, sizeof(info));
	r->info1_err = ERRNO_OF(cap_process(MAC_CAP_PROCESS_INFO, -1, 0,
	    &info));
	r->present1 = (int)info.present;
	r->generation1 = info.generation;
	(void)close(pair[0]);
	(void)close(pair[1]);

	r->clear = ERRNO_OF(cap_process(MAC_CAP_PROCESS_CLEAR, -1, 0, NULL));
	memset(&info, 0, sizeof(info));
	r->info2_err = ERRNO_OF(cap_process(MAC_CAP_PROCESS_INFO, -1, 0,
	    &info));
	r->present2 = (int)info.present;
	r->generation2 = info.generation;
	/* The default route: the system route, prison0 and not PID 1. */
	fd = cap_process(MAC_CAP_PROCESS_GET, -1, 0, NULL);
	r->get_default = ERRNO_OF(fd);
	if (fd >= 0)
		(void)close(fd);
	r->none = ERRNO_OF(cap_process(MAC_CAP_PROCESS_SET_NONE, -1, 0,
	    NULL));
	fd = cap_process(MAC_CAP_PROCESS_GET, -1, 0, NULL);
	r->get = ERRNO_OF(fd);
	if (fd >= 0)
		(void)close(fd);
	fd = -1;
	r->open_notify = ERRNO_OF(service_open("system.Notify", &fd));
	if (fd >= 0)
		(void)close(fd);

	if (pipe(p) == -1)
		return;
	pid = fork();
	if (pid == 0) {
		memset(&info, 0, sizeof(info));
		v[0] = ERRNO_OF(cap_process(MAC_CAP_PROCESS_INFO, -1, 0,
		    &info));
		v[1] = (int)info.present;
		v[2] = ERRNO_OF(cap_process(MAC_CAP_PROCESS_GET, -1, 0, NULL));
		_exit(write(p[1], v, sizeof(v)) == sizeof(v) ? 0 : 70);
	}
	(void)close(p[1]);
	if (pid > 0 && read(p[0], v, sizeof(v)) == sizeof(v)) {
		r->fork_info_err = v[0];
		r->fork_present = v[1];
		r->fork_get = v[2];
	}
	(void)close(p[0]);
	if (pid > 0)
		(void)waitpid(pid, NULL, 0);

	pid = fork();
	if (pid == 0) {
		execl(helper, helper, NSH_MODE_NOROUTE, (char *)NULL);
		_exit(NSH_EXIT_EXEC);
	}
	if (pid > 0)
		(void)waitpid(pid, &r->exec_status, 0);
}

ATF_TC(clear_default_set_none_no_route);
ATF_TC_HEAD(clear_default_set_none_no_route, tc)
{
	atf_tc_set_md_var(tc, "descr", "NR6: MAC_CAP_PROCESS_CLEAR resets "
	    "the route to the default: INFO reports none installed "
	    "(generation advanced) and GET gives a line through the system "
	    "route once PID 1 has created an issuer, ENOENT before.  "
	    "MAC_CAP_PROCESS_SET_NONE means \"no route\": GET is "
	    "ENOENT and service_open ENOENT, for the process, its fork child "
	    "and a program it execs; under the plane the test starts with the "
	    "default system route, installed nowhere (channels S4a, S4b)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(clear_default_set_none_no_route, tc)
{
	char helper[PATH_MAX];
	struct nr6_res r;
	bool plane;

	helper_path(tc, "nested_supervisor_helper", helper, sizeof(helper));
	plane = plane_is_on();
	run_child(nr6_rows, helper, &r, sizeof(r));

	printf("plane %s: route at start %d GET %d; own route %d gen %ju; "
	    "after CLEAR %d gen %ju GET %d; after SET_NONE %d GET %d "
	    "service_open %d; fork child %d GET %d; exec status %#x\n",
	    plane ? "on" : "off", r.present0, r.get0, r.present1,
	    (uintmax_t)r.generation1, r.present2, (uintmax_t)r.generation2,
	    r.get_default, r.none, r.get, r.open_notify, r.fork_present,
	    r.fork_get, r.exec_status);
	ROW("INFO at start", r.info0_err, 0);
	/*
	 * Under the plane nothing installs a route in a login session since
	 * channel S4b: the test has the default, the system route SwitchBoard
	 * binds, and its GET connects a line through it.
	 */
	if (plane) {
		ROW("no route installed under the plane", r.present0, 0);
		ROW("GET at start under the plane (the system route)", r.get0,
		    0);
	}
	ROW("chan_listen", r.create, 0);
	ROW("SET", r.set, 0);
	ROW("INFO after SET", r.info1_err, 0);
	ROW("route present after SET", r.present1, 1);
	ROW("CLEAR", r.clear, 0);
	ROW("INFO after CLEAR", r.info2_err, 0);
	ROW("route present after CLEAR", r.present2, 0);
	ATF_CHECK_EQ_MSG(r.generation1 + 1, r.generation2,
	    "CLEAR moved the generation from %ju to %ju",
	    (uintmax_t)r.generation1, (uintmax_t)r.generation2);
	/*
	 * The system route is the default only once PID 1 has created an
	 * issuer (Capsule does; stock init does not): ENOENT before.
	 */
	ROW("GET after CLEAR (the default route)", r.get_default,
	    sysroute_armed() ? 0 : ENOENT);
	ROW("SET_NONE", r.none, 0);
	ROW("GET after SET_NONE", r.get, ENOENT);
	ROW("service_open(system.Notify) after SET_NONE", r.open_notify,
	    ENOENT);
	ROW("fork child INFO", r.fork_info_err, 0);
	ROW("fork child route present", r.fork_present, 0);
	ROW("fork child GET", r.fork_get, ENOENT);
	ATF_CHECK_MSG(WIFEXITED(r.exec_status) &&
	    WEXITSTATUS(r.exec_status) == 0, "exec'd program: status %#x "
	    "(%s)", r.exec_status, nsh_exit_name(WIFEXITED(r.exec_status) ?
	    WEXITSTATUS(r.exec_status) : -1));
}

/*
 * NR8.  As NR1, but the child execs a set-uid root program from an
 * unprivileged supervisor, so the exec changes its effective uid and
 * marks it P_SUGID.  The program reports over the line its kept route
 * connects.
 */
struct nr8_res {
	int		drop, create, set, info_err, accept;
	uid_t		uid;
	uint64_t	generation;
	pid_t		child;
	int		report_recv, report_nfds;
	pid_t		report_pid;
	struct nsh_setid_report report;
	int		child_status;
};

static void
nr8_supervisor(const void *argp, void *resp)
{
	const struct nr1_arg *arg = argp;
	struct mac_cap_process_info info;
	struct nr8_res *r = resp;
	struct chan_info ci;
	struct chan_msg m;
	int L[2], line;

	memset(r, 0, sizeof(*r));
	r->create = r->set = r->info_err = r->accept = r->report_recv = NA;
	r->child_status = -1;
	r->drop = drop_to(arg->uid, arg->gid);
	r->uid = getuid();
	if (r->drop != 0)
		return;
	r->create = ERRNO_OF(chan_listen(L, CHAN_CLOEXEC, 0, -1));
	if (r->create != 0)
		return;
	r->set = ERRNO_OF(cap_process(MAC_CAP_PROCESS_SET, L[1], getuid(),
	    NULL));
	memset(&info, 0, sizeof(info));
	r->info_err = ERRNO_OF(cap_process(MAC_CAP_PROCESS_INFO, -1, 0,
	    &info));
	r->generation = info.generation;
	if (r->set != 0 || r->info_err != 0)
		return;
	r->child = fork();
	if (r->child == 0) {
		execl(arg->helper, arg->helper, (char *)NULL);
		_exit(NSH_EXIT_EXEC);
	}
	if (r->child == -1)
		return;
	(void)cap_process(MAC_CAP_PROCESS_SET_NONE, -1, 0, NULL);
	(void)close(L[1]);
	line = accept_or_exit(L[0], r->child, &ci, &r->accept);
	if (line >= 0) {
		r->accept = 0;
		r->report_recv = recv_wait(line, &r->report,
		    sizeof(r->report), NULL, 0, &m, NULL, &r->report_pid);
		if (r->report_recv == 0) {
			r->report_nfds = (int)m.cm_nfds;
			if (m.cm_len != sizeof(r->report))
				r->report_recv = EMSGSIZE;
		}
	}
	(void)waitpid(r->child, &r->child_status, 0);
}

ATF_TC(route_survives_setid_exec);
ATF_TC_HEAD(route_survives_setid_exec, tc)
{
	atf_tc_set_md_var(tc, "descr", "NR8: an unprivileged parent installs "
	    "a route of its own; its child execs a set-uid root program "
	    "(effective uid 0, issetugid 1).  The program still has the "
	    "route: MAC_CAP_PROCESS_INFO shows the parent's generation and "
	    "its GET connects a line to the parent's listener (owner "
	    "question 4 keeps this)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(route_survives_setid_exec, tc)
{
	struct nr1_arg arg;
	struct nr8_res r;
	struct stat sb;

	helper_path(tc, "nested_supervisor_setid", arg.helper,
	    sizeof(arg.helper));
	ATF_REQUIRE(stat(arg.helper, &sb) == 0);
	ATF_REQUIRE_MSG(sb.st_uid == 0 && (sb.st_mode & S_ISUID) != 0,
	    "%s is not set-uid root (mode %o, uid %u)", arg.helper,
	    (unsigned)sb.st_mode, (unsigned)sb.st_uid);
	unprivileged_ids(&arg.uid, &arg.gid);
	run_child(nr8_supervisor, &arg, &r, sizeof(r));

	printf("supervisor uid %u gen %ju; program pid %d: issetugid %d "
	    "ruid %u euid %u present %u gen %ju GET %d; status %#x\n",
	    r.uid, (uintmax_t)r.generation, (int)r.report_pid,
	    r.report.issetugid, r.report.ruid, r.report.euid,
	    r.report.present, (uintmax_t)r.report.generation,
	    r.report.get_err, r.child_status);
	ROW("drop to nobody", r.drop, 0);
	ROW("chan_listen", r.create, 0);
	ROW("SET", r.set, 0);
	ROW("INFO", r.info_err, 0);
	ROW("accept the set-id program's line", r.accept, 0);
	ROW("receive the set-id program's report on its line",
	    r.report_recv, 0);
	ATF_REQUIRE_MSG(r.report_recv == 0, "no report: status %#x (%s)",
	    r.child_status, nsh_exit_name(WIFEXITED(r.child_status) ?
	    WEXITSTATUS(r.child_status) : -1));
	ATF_CHECK_EQ_MSG(r.child, r.report_pid, "report from pid %d, the "
	    "child is %d", (int)r.report_pid, (int)r.child);
	/* The exec really was set-id. */
	ROW("issetugid() in the program", r.report.issetugid, 1);
	ROW("effective uid", r.report.euid, 0);
	ROW("real uid", r.report.ruid, r.uid);
	ROW("program INFO", r.report.info_err, 0);
	ROW("route present after the set-id exec", r.report.present, 1);
	ATF_CHECK_EQ_MSG(r.generation, r.report.generation,
	    "generation %ju after the exec, the parent installed %ju",
	    (uintmax_t)r.report.generation, (uintmax_t)r.generation);
	ROW("program GET", r.report.get_err, 0);
	ROW("report carries no descriptor", r.report_nfds, 0);
	ATF_CHECK_MSG(WIFEXITED(r.child_status) &&
	    WEXITSTATUS(r.child_status) == 0, "program status %#x",
	    r.child_status);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, parent_route_receives_child_lookups);
	ATF_TP_ADD_TC(tp, coalition_needs_device);
	ATF_TP_ADD_TC(tp, clear_default_set_none_no_route);
	ATF_TP_ADD_TC(tp, route_survives_setid_exec);
	return (atf_no_error());
}
