/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Process-held discovery helpers.  The kernel holds the inherited route (a
 * channel(4) connector, or the system route) and the process's own line to
 * the service manager, connected at its first MAC_CAP_PROCESS_GET
 * (cap_process(2), channel-ipc-promotion.md 5.6.1); a lookup is one
 * chan_call(2) on that line.  Approved software has separate protected
 * authority, not another route.
 */

#include <sys/types.h>
#include <sys/cap_process.h>
#include <sys/cap_authority.h>
#include <sys/capsicum.h>
#include <sys/channel.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>

#include <dev/mac_capability/mac_capability_coalition_proto.h>
#include <dev/mac_capability/mac_capability_ioctl.h>

#include <capability.h>
#include <channel.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "libservice.h"
#include "libservice_session.h"
#include "service_ambient_probes.h"
#include "service_bootstrap.h"
#include "service_private.h"
#include "switchboard_svc_proto.h"

/* Probe the feature before using the new syscall on an older kernel. */
static int
process_context(int op, int fd, uid_t uid, void *data)
{
	static _Atomic int available;
	int value = 0;
	size_t len = sizeof(value);
	if (atomic_load(&available) == 0) {
		if (sysctlbyname("kern.features.cap_process", &value, &len,
			NULL, 0) < 0 ||
		    value != 1) {
			errno = ENOSYS;
			return (-1);
		}
		atomic_store(&available, 1);
	}
	return (syscall(SYS_cap_process, op, fd, uid, data));
}

/*
 * The auth_*(2) launch grant calls exist only on a kernel that reports
 * kern.features.launch_grant; an older kernel would answer them with
 * SIGSYS, so answer ENOSYS here, as process_context() does for its call.
 */
static int
launch_grant_available(void)
{
	static _Atomic int available;
	int value = 0;
	size_t len = sizeof(value);

	if (atomic_load(&available) == 0) {
		if (sysctlbyname("kern.features.launch_grant", &value, &len,
		    NULL, 0) < 0 || value != 1) {
			errno = ENOSYS;
			return (-1);
		}
		atomic_store(&available, 1);
	}
	return (0);
}

int
service_authority_install(int fd)
{
	if (launch_grant_available() == -1)
		return (-1);
	return (auth_install(fd));
}
int
service_authority_clear(void)
{
	if (launch_grant_available() == -1)
		return (-1);
	return (auth_clear());
}
int
service_authority_info(struct launch_grant_info *info)
{
	if (launch_grant_available() == -1)
		return (-1);
	return (auth_self(info));
}

int
service_process_info(struct mac_cap_process_info *info)
{
	return (process_context(MAC_CAP_PROCESS_INFO, -1, 0, info));
}

int
service_origin_export(void)
{
	return (process_context(MAC_CAP_PROCESS_ORIGIN_EXPORT, -1, 0, NULL));
}

int
service_origin_set(int token_fd)
{
	return (process_context(MAC_CAP_PROCESS_ORIGIN_SET, token_fd, 0, NULL));
}

/* An OWNED close-on-exec descriptor; caller must close it. */
static int
process_lookup_fd(void)
{
	return (process_context(MAC_CAP_PROCESS_GET, -1, 0, NULL));
}

int
service_get_ambient_lookup(void)
{
	return (process_lookup_fd());
}

/*
 * No discovery route: the explicit "no route" (MAC_CAP_PROCESS_SET_NONE),
 * which children inherit.  Since channel S4a, MAC_CAP_PROCESS_CLEAR resets
 * the route to the default, the system route, so it no longer means "none"
 * (channel-ipc-promotion.md 5.6.1).
 */
int
service_clear_ambient_lookup(void)
{
	return (process_context(MAC_CAP_PROCESS_SET_NONE, -1, 0, NULL));
}

/*
 * Install a channel(4) connector as the route (cap_process(2) SET; any other
 * descriptor is EINVAL).  The kernel slot, not this descriptor, is inherited
 * on exec, so the descriptor is made close-on-exec; its other flags
 * (FD_CLOFORK) are kept.
 */
int
service_install_ambient_lookup(int fd)
{
	int flags;

	if (fd < 0) {
		errno = EBADF;
		return (-1);
	}
	if ((flags = fcntl(fd, F_GETFD)) < 0 ||
	    fcntl(fd, F_SETFD, flags | FD_CLOEXEC) < 0)
		return (-1);
	/* Discovery is a route; the separate authority context identifies software. */
	return (process_context(MAC_CAP_PROCESS_SET, fd, 0, NULL));
}

int
service_session_join_fd(int fd)
{
	struct coalition_req_hdr request = { .op = COALITION_OP_JOIN_REHOME };
	struct coalition_reply response;
	size_t length = sizeof(response), nfds = 0;

	if (capability_kernel_call(fd, &request, sizeof(request), NULL, 0,
	    &response, &length, NULL, &nfds) == -1)
		return (-1);
	if (length != sizeof(response) || nfds != 0 ||
	    response.status < 0 || response.status > ELAST)
		return (errno = EBADMSG, -1);
	return (response.status == 0 ? 0 : (errno = response.status, -1));
}

/*
 * No step of a lookup is bounded by a clock: it ends with the service
 * manager's answer, with ECONNRESET when the line ends (the service manager
 * closed it or exited), or with EINTR when a signal whose handler was not
 * installed with SA_RESTART arrives (service_runtime(3)).
 */

/*
 * Whether fd is a channel(4) end of its own, driven by the native calls,
 * rather than a mac_capability(4) instance or an end of a transition pair
 * (which answer the device's commands): libchannel's own rule, so both
 * libraries drive a descriptor the same way.
 */
__hidden bool
service_fd_native(int fd)
{

	return (channel_fd_native(fd, NULL) == 1);
}

/*
 * A wait in the kernel that libthr does not treat as a cancellation point
 * is made one, as read(2) is: a request pending on entry is acted on before
 * the call, and one that arrives during the sleep interrupts it (SIGCANCEL
 * has no SA_RESTART) and is acted on here rather than reported as EINTR.
 * One window remains, as for any wait that is not a libthr cancellation
 * point: a request that arrives after the check and before the sleep starts
 * is seen only at the next cancellation point.
 */
static int
service_wait_done(int rv)
{

	if (rv == -1 && errno == EINTR)
		pthread_testcancel();
	return (rv);
}

/*
 * chan_call(2) on a channel(4) end, waiting with no time limit for room and
 * for the reply (the end is blocking), a cancellation point as above.  A
 * signal whose handler has SA_RESTART resumes the call in the kernel without
 * sending again; any other gives EINTR.  A reply that cannot be delivered
 * (EMFILE, a receive policy; EMSGSIZE, larger than the caller's buffers,
 * which is not an answer of the protocol: EBADMSG) ends the call.  The
 * peer's close gives ECONNRESET.
 */
__hidden int
service_wait_call(int fd, struct chan_msg *request, struct chan_msg *reply)
{
	int error;

	pthread_testcancel();
	if (service_wait_done(chan_call(fd, request, reply, 0, NULL)) == 0)
		return (0);
	error = errno;
	/* Parked with its reply, which nothing will fetch: end it. */
	if (error != EINTR && (request->cm_flags & CHAN_RF_REQUEST) != 0)
		(void)chan_ctl(fd, CHAN_CTL_CANCEL, &request->cm_token);
	errno = error == EMSGSIZE ? EBADMSG : error;
	return (-1);
}

/*
 * The process's own line (cap_process(2) GET): another descriptor for it on
 * every call, close-on-exec and close-on-fork, both locked, and not
 * transferable, so a child or a new image makes its own.  Replies are
 * matched to their calls by the kernel (chan_call(2)), so independent
 * lookups by several threads on the one line cannot take each other's
 * answers.
 */
int
service_ambient_lookup_channel(void)
{
	int error, fd;

	fd = process_lookup_fd();
	error = fd == -1 ? errno : 0;
	SERVICE_AMBIENT_PROBE_LINE(error);
	return (fd);
}

int
service_ambient_lookup_fd(void)
{
	return (service_ambient_lookup_channel());
}
