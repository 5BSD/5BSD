/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <sys/types.h>
#include <sys/channel.h>
#include <sys/procdesc.h>
#include <sys/wait.h>
#include <bsm/libbsm.h>
#include <bsm/audit_token_internal.h>
#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#include <channel.h>
#include <libservice.h>
#include "fabric_spawn.h"

static bool protect_available;
static int pair_error, fork_error, harden_fail_call, token_error, kill_error, wait_error;
static unsigned pairs, forks, hardens, kills, waits, interrupted_waits;
static int ends[2], last_pd;
static uint64_t token_uniqueid;
static struct fabric_control_peer main_pin = {7, 10, 20, 0};
static struct channel_options options = CHANNEL_OPTIONS_INITIALIZER(CHANNEL_ROLE_PROVIDER);

bool
service_worker_protect_available(void) { return (protect_available); }
int
chan_pair(int *fds, int flags, int charge)
{
	pairs++; ATF_CHECK_EQ(CHAN_CLOEXEC, flags); ATF_CHECK_EQ(-1, charge);
	if (pair_error != 0) { errno = pair_error; return (-1); }
	ATF_REQUIRE_EQ(0, pipe(fds)); ends[0] = fds[0]; ends[1] = fds[1];
	return (0);
}
int
pdfork(int *pd, int flags)
{
	forks++;
	ATF_CHECK_EQ(PD_CLOEXEC | PD_NOWAITPID, flags);
	if (fork_error != 0) { errno = fork_error; return (-1); }
	*pd = dup(ends[0]); ATF_REQUIRE(*pd >= 0); last_pd = *pd;
	return (123); /* Parent path only: never creates a host process. */
}
int
service_harden_fd(int fd, unsigned flags)
{
	hardens++; ATF_CHECK_EQ(SERVICE_HARDEN_XFER_ONCE, flags); ATF_CHECK(fcntl(fd, F_GETFD) >= 0);
	ATF_CHECK_EQ(hardens == 1 ? last_pd : ends[0], fd);
	if ((int)hardens == harden_fail_call) { errno = EACCES; return (-1); }
	return (0);
}
int
audit_token_get(int pd, pid_t pid, int flags, audit_token_t *token)
{
	ATF_CHECK_EQ(last_pd, pd); ATF_CHECK_EQ(0, pid); ATF_CHECK_EQ(0, flags);
	if (token_error != 0) { errno = token_error; return (-1); }
	memset(token, 0, sizeof(*token));
	token->__at_w[AUDIT_TOKEN_W_UNIQUEID] = token_uniqueid;
	token->__at_w[AUDIT_TOKEN_W_EXECGEN] = 60;
	token->__at_w[AUDIT_TOKEN_W_PID_JID] = AUDIT_TOKEN_PAIR(123, 4);
	return (0);
}
int
pdkill(int pd, int sig)
{
	ATF_CHECK_EQ(last_pd, pd); ATF_CHECK_EQ(SIGKILL, sig); kills++;
	if (kill_error != 0) { errno = kill_error; return (-1); }
	return (0);
}
int
pdwait(int pd, int *status, int flags, struct __wrusage *usage, struct __siginfo *info)
{
	ATF_CHECK_EQ(last_pd, pd); ATF_CHECK_EQ(WEXITED, flags);
	ATF_CHECK(usage == NULL); ATF_CHECK(info == NULL); waits++;
	if (interrupted_waits != 0) { interrupted_waits--; errno = EINTR; return (-1); }
	if (wait_error != 0) { errno = wait_error; return (-1); }
	*status = 0; return (0);
}
int
channel_create(int fd __unused, const struct channel_options *opts __unused,
    struct channel **out __unused)
{
	atf_tc_fail("child branch executed in parent-only fixture"); return (-1);
}
static void
entry(struct channel *channel __unused, const struct fabric_control_peer *pin __unused,
    void *context __unused)
{
	atf_tc_fail("child entry executed in parent-only fixture");
}
static void
reset(void)
{
	protect_available = true;
	pair_error = fork_error = harden_fail_call = token_error = kill_error = wait_error = 0;
	pairs = forks = hardens = kills = waits = interrupted_waits = 0;
	ends[0] = ends[1] = last_pd = -1; token_uniqueid = 50;
}
static void
closed(int fd)
{
	ATF_CHECK_ERRNO(EBADF, fcntl(fd, F_GETFD) == -1);
}

ATF_TC_WITHOUT_HEAD(parent_success_and_stop);
ATF_TC_BODY(parent_success_and_stop, tc)
{
	struct fabric_spawned child;
	int pd, fd;
	(void)tc; reset();
	ATF_REQUIRE_EQ(0, fabric_spawn_start(&main_pin, &options, entry, NULL, &child));
	ATF_CHECK_EQ(2, hardens); closed(ends[1]);
	ATF_CHECK_EQ(7, child.peer.generation); ATF_CHECK_EQ(50, child.peer.uniqueid);
	ATF_CHECK_EQ(60, child.peer.execgen); ATF_CHECK_EQ(4, child.peer.prison);
	pd = child.pd; fd = child.control_fd;
	ATF_CHECK(fcntl(pd, F_GETFD) >= 0); ATF_CHECK(fcntl(fd, F_GETFD) >= 0);
	interrupted_waits = 1;
	ATF_REQUIRE_EQ(0, fabric_spawn_stop(&child));
	ATF_CHECK_EQ(1, kills); ATF_CHECK_EQ(2, waits); closed(pd); closed(fd);
	ATF_CHECK_EQ(-1, child.pd); ATF_CHECK_EQ(-1, child.control_fd);
	ATF_CHECK_EQ(0, child.peer.uniqueid);
	ATF_REQUIRE_EQ(0, fabric_spawn_stop(&child)); ATF_CHECK_EQ(1, kills);
}

ATF_TC_WITHOUT_HEAD(setup_failures_retain_child);
ATF_TC_BODY(setup_failures_retain_child, tc)
{
	struct fabric_spawned child;
	int error;
	(void)tc;
	for (unsigned i = 0; i < 4; i++) {
		reset();
		if (i < 2) { harden_fail_call = i + 1; error = EACCES; }
		else if (i == 2) { token_error = ESRCH; error = ESRCH; }
		else { token_uniqueid = 0; error = EPROTO; }
		ATF_CHECK_EQ(error, fabric_spawn_start(&main_pin, &options, entry, NULL, &child));
		ATF_CHECK_EQ(0, kills); ATF_CHECK_EQ(0, waits);
		ATF_CHECK(child.pd >= 0); ATF_CHECK(child.control_fd >= 0);
		ATF_CHECK(fcntl(child.pd, F_GETFD) >= 0);
		ATF_CHECK(fcntl(child.control_fd, F_GETFD) >= 0); closed(ends[1]);
		ATF_REQUIRE_EQ(0, fabric_spawn_stop(&child));
	}
}

ATF_TC_WITHOUT_HEAD(stop_failure_keeps_handles);
ATF_TC_BODY(stop_failure_keeps_handles, tc)
{
	struct fabric_spawned child;
	int pd, fd;
	(void)tc; reset();
	ATF_REQUIRE_EQ(0, fabric_spawn_start(&main_pin, &options, entry, NULL, &child));
	pd = child.pd; fd = child.control_fd;
	kill_error = EPERM;
	ATF_CHECK_EQ(EPERM, fabric_spawn_stop(&child)); ATF_CHECK_EQ(0, waits);
	ATF_CHECK_EQ(pd, child.pd); ATF_CHECK_EQ(fd, child.control_fd);
	kill_error = ESRCH; wait_error = ECHILD;
	ATF_CHECK_EQ(ECHILD, fabric_spawn_stop(&child)); ATF_CHECK_EQ(1, waits);
	ATF_CHECK(fcntl(pd, F_GETFD) >= 0); ATF_CHECK(fcntl(fd, F_GETFD) >= 0);
	wait_error = 0;
	ATF_REQUIRE_EQ(0, fabric_spawn_stop(&child)); closed(pd); closed(fd);
}

ATF_TC_WITHOUT_HEAD(prefork_failures);
ATF_TC_BODY(prefork_failures, tc)
{
	struct fabric_spawned child;
	struct channel_options invalid = options;
	(void)tc; reset();
	ATF_CHECK_EQ(EINVAL, fabric_spawn_start(NULL, &options, entry, NULL, &child));
	ATF_CHECK_EQ(EINVAL, fabric_spawn_start(&main_pin, &options, entry, NULL, NULL));
	invalid.max_queued_messages = 0;
	ATF_CHECK_EQ(EINVAL, fabric_spawn_start(&main_pin, &invalid, entry, NULL, &child));
	ATF_CHECK_EQ(0, pairs);
	protect_available = false;
	ATF_CHECK_EQ(ENOTSUP, fabric_spawn_start(&main_pin, &options, entry, NULL, &child));
	ATF_CHECK_EQ(0, pairs); protect_available = true; pair_error = EMFILE;
	ATF_CHECK_EQ(EMFILE, fabric_spawn_start(&main_pin, &options, entry, NULL, &child));
	ATF_CHECK_EQ(0, forks); pair_error = 0; fork_error = EAGAIN;
	ATF_CHECK_EQ(EAGAIN, fabric_spawn_start(&main_pin, &options, entry, NULL, &child));
	closed(ends[0]); closed(ends[1]);
	ATF_CHECK_EQ(-1, child.pd); ATF_CHECK_EQ(-1, child.control_fd);
	ATF_CHECK_EQ(EINVAL, fabric_spawn_stop(NULL));
}
ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, parent_success_and_stop);
	ATF_TP_ADD_TC(tp, setup_failures_retain_child);
	ATF_TP_ADD_TC(tp, stop_failure_keeps_handles);
	ATF_TP_ADD_TC(tp, prefork_failures);
	return (atf_no_error());
}
