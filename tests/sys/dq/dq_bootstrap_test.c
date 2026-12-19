/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * BS-0: pins of what a dq-attached process sees of its service lookup
 * route today, written before the bootstrap slices (BS-1 onward) put the
 * supervisor in front of it.  Every case records what the kernel and the
 * base libraries do now and names the slice expected to change it.
 *
 * Today DQ_IOC_ATTACH does not touch the route: the attached child keeps
 * the route it inherited (cap_process(2), MAC_CAP_PROCESS_*), connects its
 * own line through it, and resolves public names on that line exactly as
 * an unattached child does.  Since channel S4b a route is a channel(4)
 * connector, and a test process under the plane has none installed: it
 * uses the system route SwitchBoard binds.
 * Each attached row therefore has an unattached control; at BS-1 the
 * attached rows flip and the controls must not.
 *
 * Not here, and why: BS-0 (b1), (b2) and (e) need a process launched by
 * SwitchBoard as a unit (descriptor 3) and a provider's view of
 * SVC_OP_NEW_CLIENT; a kyua test program is neither.
 */

#include <sys/param.h>
#include <sys/cap_process.h>
#include <sys/channel.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <libservice.h>
#include <libservice_session.h>
#include <logcmp.h>
#include <notify.h>
#include <sysctlcmp.h>

#include "dqt.h"

#define	NA	(-9999)		/* a step that was not reached */

#define	ROW(what, got, want) do {					\
	int got_ = (int)(got), want_ = (int)(want);			\
	ATF_CHECK_EQ_MSG(want_, got_, "%s: got %d, pinned %d", (what),	\
	    got_, want_);						\
} while (0)

static int
cap_proc(int op, int fd, void *data)
{

	return (syscall(SYS_cap_process, op, fd, 0, data));
}

/*
 * The kernel slot.  The test installs a route of its own, a listener's
 * connector, so the listener is in its hands: the line the child's
 * MAC_CAP_PROCESS_GET connects waits there, and a message the child sends
 * on it arrives there and nowhere else.  The child holds its line until
 * the test has read it (the test closes its end: the child's wait ends
 * with ECONNRESET), since a line not yet accepted ends with its program.
 */
struct slot_res {
	int			 info_err, get_err, send_err, cloexec, held;
	struct mac_cap_process_info info;
};

static void
slot_child(void *arg, void *result)
{
	struct slot_res *r = result;
	struct chan_msg m;
	const char *tag = arg;
	char byte;
	int fd;

	r->send_err = r->cloexec = r->held = NA;
	r->info_err = DQT_ERRNO_OF(cap_proc(MAC_CAP_PROCESS_INFO, -1, &r->info));
	fd = cap_proc(MAC_CAP_PROCESS_GET, -1, NULL);
	r->get_err = DQT_ERRNO_OF(fd);
	if (fd == -1)
		return;
	r->cloexec = (fcntl(fd, F_GETFD) & FD_CLOEXEC) != 0;
	memset(&m, 0, sizeof(m));
	m.cm_data = __DECONST(char *, tag);
	m.cm_len = strlen(tag);
	r->send_err = DQT_ERRNO_OF(chan_send(fd, &m, CHAN_WAIT, NULL));
	if (r->send_err != 0) {
		/* A route change ends the line: the test's receive ends. */
		(void)cap_proc(MAC_CAP_PROCESS_SET_NONE, -1, NULL);
		return;
	}
	/* Hold the line until the test closes its end. */
	memset(&m, 0, sizeof(m));
	m.cm_data = &byte;
	m.cm_len = sizeof(byte);
	r->held = chan_recv(fd, &m, CHAN_WAIT, NULL) == -1 ? errno : 0;
}

/*
 * Accept the child's line and read its one message, or errno: ECHILD when
 * the child's result pipe (whose write end only the child holds) is
 * readable first, so a child that gave up is seen at once.  The test's
 * end is closed afterwards, which lets the child finish.
 */
static int
route_recv(int listener, int child_pipe, char *buf, size_t len)
{
	struct kevent kev[2], ev;
	struct chan_msg m;
	int end, error, kq;

	memset(buf, 0, len);
	kq = kqueue();
	if (kq == -1)
		return (errno);
	EV_SET(&kev[0], listener, EVFILT_READ, EV_ADD, 0, 0, NULL);
	EV_SET(&kev[1], child_pipe, EVFILT_READ, EV_ADD, 0, 0, NULL);
	end = -1;
	error = 0;
	if (kevent(kq, kev, 2, NULL, 0, NULL) == -1)
		error = errno;
	while (error == 0 && end == -1) {
		if (kevent(kq, NULL, 0, &ev, 1, NULL) == -1) {
			if (errno != EINTR)
				error = errno;
			continue;
		}
		if ((int)ev.ident == child_pipe)
			error = ECHILD;
		else if ((end = chan_accept(listener, CHAN_CLOEXEC |
		    CHAN_NONBLOCK, NULL)) == -1 && errno != EAGAIN)
			error = errno;
	}
	(void)close(kq);
	if (error != 0)
		return (error);
	memset(&m, 0, sizeof(m));
	m.cm_data = buf;
	m.cm_len = len - 1;
	error = DQT_ERRNO_OF(chan_recv(end, &m, CHAN_WAIT, NULL));
	(void)close(end);
	return (error);
}

static void
slot_check(const char *who, const struct slot_res *r,
    const struct mac_cap_process_info *mine, int recv_err, const char *buf,
    const char *tag)
{

	printf("%s: present %u identity %ju responsible %ju generation %ju "
	    "uid %u\n", who, r->info.present, (uintmax_t)r->info.uniqueid,
	    (uintmax_t)r->info.responsible_uniqueid,
	    (uintmax_t)r->info.generation, r->info.uid);
	ROW("MAC_CAP_PROCESS_INFO", r->info_err, 0);
	ROW("present", r->info.present, 1);
	ATF_CHECK_EQ_MSG(mine->generation, r->info.generation,
	    "%s: route generation %ju, the parent's is %ju", who,
	    (uintmax_t)r->info.generation, (uintmax_t)mine->generation);
	ATF_CHECK_EQ_MSG(mine->uid, r->info.uid, "%s: route uid", who);
	ROW("MAC_CAP_PROCESS_GET", r->get_err, 0);
	ROW("GET descriptor is close-on-exec", r->cloexec, 1);
	ROW("send on the GET descriptor", r->send_err, 0);
	ROW("arrives on a line at the parent's listener", recv_err, 0);
	ATF_CHECK_STREQ_MSG(tag, buf, "%s: the line carried \"%s\"", who,
	    buf);
	ROW("the line ends when the parent closes its end", r->held,
	    ECONNRESET);
}

ATF_TC(route_slot_inherited);
ATF_TC_HEAD(route_slot_inherited, tc)
{
	atf_tc_set_md_var(tc, "descr", "BS-0 (a), (c), the kernel half: a "
	    "child attached to a queue before it ran reports the route its "
	    "parent installed (present, same generation and uid), and "
	    "MAC_CAP_PROCESS_GET connects its own line through it: what it "
	    "sends arrives on a line at the parent's listener.  An "
	    "unattached child sees the same.  BS-1 replaces the attached "
	    "child's route (ENOENT or the supervisor's channel); the "
	    "unattached rows stay");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(route_slot_inherited, tc)
{
	struct dqt_ctl c;
	struct dqt_achild ach;
	struct dqt_child uch;
	struct mac_cap_process_info mine;
	struct slot_res r;
	char buf[32], tag_a[] = "attached", tag_u[] = "unattached";
	int L[2], recv_err;

	dqt_require_plane();
	/* A route of the test's own: a listener's connector (channel S4b). */
	ATF_REQUIRE_MSG(chan_listen(L, CHAN_CLOEXEC, 0, -1) == 0,
	    "chan_listen: %s", strerror(errno));
	ATF_REQUIRE_EQ_MSG(0, cap_proc(MAC_CAP_PROCESS_SET, L[1], NULL),
	    "MAC_CAP_PROCESS_SET: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, cap_proc(MAC_CAP_PROCESS_INFO, -1, &mine));
	ATF_REQUIRE_EQ(1, mine.present);

	dqt_init(&c);
	dqt_attach_spawn(&c, &ach, slot_child, tag_a);
	recv_err = route_recv(L[0], ach.pipefd, buf, sizeof(buf));
	memset(&r, 0, sizeof(r));
	dqt_attach_collect(&ach, &r, sizeof(r));
	slot_check("attached", &r, &mine, recv_err, buf, tag_a);

	dqt_spawn(&uch, slot_child, tag_u);
	recv_err = route_recv(L[0], uch.pipefd, buf, sizeof(buf));
	memset(&r, 0, sizeof(r));
	dqt_collect(&uch, &r, sizeof(r));
	slot_check("unattached", &r, &mine, recv_err, buf, tag_u);

	dqt_fini(&c);
	/* No route: since channel S4a CLEAR restores the default route. */
	ATF_CHECK_EQ(0, cap_proc(MAC_CAP_PROCESS_SET_NONE, -1, NULL));
	(void)close(L[0]);
	(void)close(L[1]);
}

/*
 * The libraries.  The child keeps the route it was born with or clears it
 * itself, then asks for a public name the way base programs do.
 */
struct lookup_res {
	int			 info_err, present, get_err;
	int			 clear;
	int			 open_notify, open_log, open_sysctl;
	int			 notify, logcmp, sysctlcmp;
	int			 info2_err, present2;
};

static int
try_open(const char *name)
{
	int error, fd;

	fd = -1;
	error = DQT_ERRNO_OF(service_open(name, &fd));
	if (fd != -1)
		(void)close(fd);
	return (error);
}

static void
lookup_child(void *arg, void *result)
{
	struct mac_cap_process_info info;
	struct lookup_res *r = result;
	struct notify_client *nc;
	struct logcmp_client *lc;
	struct sysctlcmp_client *sc;
	bool clear = *(bool *)arg;
	int fd;

	memset(&info, 0, sizeof(info));
	r->info_err = DQT_ERRNO_OF(cap_proc(MAC_CAP_PROCESS_INFO, -1, &info));
	r->present = info.present;
	fd = cap_proc(MAC_CAP_PROCESS_GET, -1, NULL);
	r->get_err = DQT_ERRNO_OF(fd);
	if (fd != -1)
		(void)close(fd);
	/* SET_NONE: CLEAR restores the default route since channel S4a. */
	r->clear = clear ? DQT_ERRNO_OF(cap_proc(MAC_CAP_PROCESS_SET_NONE, -1,
	    NULL)) : NA;

	nc = NULL;
	r->notify = DQT_ERRNO_OF(notify_client_open(&nc));
	if (nc != NULL)
		notify_client_close(nc);
	lc = NULL;
	r->logcmp = DQT_ERRNO_OF(logcmp_client_open(&lc));
	if (lc != NULL)
		logcmp_client_close(lc);
	sc = NULL;
	r->sysctlcmp = DQT_ERRNO_OF(sysctlcmp_client_open(&sc));
	if (sc != NULL)
		sysctlcmp_client_close(sc);

	r->open_notify = try_open("system.Notify");
	r->open_log = try_open("system.Log");
	r->open_sysctl = try_open("system.Sysctl");

	memset(&info, 0, sizeof(info));
	r->info2_err = DQT_ERRNO_OF(cap_proc(MAC_CAP_PROCESS_INFO, -1, &info));
	r->present2 = info.present;
}

/*
 * What each consumer returns: with the route, and with it cleared.
 *
 * notify_client_open() is 0 with the route: BSDNotify's acceptor and router
 * run with NOFDRECV and still receive client descriptors over their
 * channels (cec56341aeb).  On a kernel that refused those as ambient
 * receipt, both rows were EPIPE.
 */
struct lookup_want {
	int			 open_notify, open_log, open_sysctl;
	int			 notify, logcmp, sysctlcmp;
};
static const struct lookup_want want_route = { 0, 0, 0, 0, 0, 0 };
static const struct lookup_want want_cleared = {
	ENOENT, ENOENT, ENOENT, ENOENT, ENOENT, ENOENT
};

static void
lookup_check(const char *who, const struct lookup_res *r, bool cleared)
{
	const struct lookup_want *w = cleared ? &want_cleared : &want_route;

	printf("%s: present %d GET %d clear %d service_open %d/%d/%d clients "
	    "%d/%d/%d present after %d\n", who, r->present, r->get_err, r->clear,
	    r->open_notify, r->open_log, r->open_sysctl, r->notify,
	    r->logcmp, r->sysctlcmp, r->present2);
	ROW("MAC_CAP_PROCESS_INFO", r->info_err, 0);
	/*
	 * Since channel S4b nothing installs a route in the test's session:
	 * it has the default, the system route, so INFO reports none and GET
	 * connects a line.
	 */
	ROW("route installed at birth", r->present, 0);
	ROW("GET at birth (the system route)", r->get_err, 0);
	ROW("MAC_CAP_PROCESS_SET_NONE", r->clear, cleared ? 0 : NA);
	ROW("service_open(system.Notify)", r->open_notify, w->open_notify);
	ROW("service_open(system.Log)", r->open_log, w->open_log);
	ROW("service_open(system.Sysctl)", r->open_sysctl, w->open_sysctl);
	ROW("notify_client_open", r->notify, w->notify);
	ROW("logcmp_client_open", r->logcmp, w->logcmp);
	ROW("sysctlcmp_client_open", r->sysctlcmp, w->sysctlcmp);
	ROW("route installed afterwards", r->present2, 0);
}

static void
lookup_pair(bool clear)
{
	struct dqt_ctl c;
	struct dqt_achild ach;
	struct mac_cap_process_info mine;
	struct lookup_res r;

	int fd;

	/* A pin does not skip: without a route there is nothing to pin. */
	ATF_REQUIRE_EQ_MSG(0, cap_proc(MAC_CAP_PROCESS_INFO, -1, &mine),
	    "MAC_CAP_PROCESS_INFO: %s", strerror(errno));
	fd = cap_proc(MAC_CAP_PROCESS_GET, -1, NULL);
	ATF_REQUIRE_MSG(fd >= 0, "the test program has no service lookup "
	    "route: %s (capability plane off, or the runner set none)",
	    strerror(errno));
	(void)close(fd);

	dqt_init(&c);
	dqt_attach_spawn(&c, &ach, lookup_child, &clear);
	memset(&r, 0, sizeof(r));
	dqt_attach_collect(&ach, &r, sizeof(r));
	lookup_check("attached", &r, clear);
	dqt_fini(&c);

	memset(&r, 0, sizeof(r));
	dqt_run_child(lookup_child, &clear, &r, sizeof(r));
	lookup_check("unattached", &r, clear);
}

ATF_TC(public_lookup);
ATF_TC_HEAD(public_lookup, tc)
{
	atf_tc_set_md_var(tc, "descr", "BS-0 (a), (c), the SwitchBoard half: "
	    "a child attached before it ran resolves the public names "
	    "system.Notify, system.Log and system.Sysctl through the route "
	    "it inherited, by service_open and by the three base client "
	    "libraries, exactly as an unattached child does.  BS-1 flips "
	    "the attached rows (ENOENT, or the supervisor answers); the "
	    "unattached rows stay");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(public_lookup, tc)
{

	dqt_require_plane();
	lookup_pair(false);
}

ATF_TC(cleared_lookup);
ATF_TC_HEAD(cleared_lookup, tc)
{
	atf_tc_set_md_var(tc, "descr", "BS-0 (d): a program that removes its "
	    "own route (MAC_CAP_PROCESS_SET_NONE) gets the same answer "
	    "from service_open and from the notify, log and sysctl clients "
	    "whether it is attached or not.  This is what a confined "
	    "program sees at BS-1 when the supervisor serves no bootstrap: "
	    "the errnos recorded here are the ones base consumers must "
	    "already handle");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cleared_lookup, tc)
{

	dqt_require_plane();
	lookup_pair(true);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, route_slot_inherited);
	ATF_TP_ADD_TC(tp, public_lookup);
	ATF_TP_ADD_TC(tp, cleared_lookup);
	return (atf_no_error());
}
