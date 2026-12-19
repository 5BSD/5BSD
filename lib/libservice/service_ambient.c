/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Process-held discovery helpers. The kernel holds the inherited channel;
 * working descriptors and private per-handle reply queues are temporary.
 * Approved software has separate protected authority, not another route.
 * Registration failure never falls back to a shared receive queue.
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

int
service_install_ambient_lookup(int fd)
{
	if (fd < 0) {
		errno = EBADF;
		return (-1);
	}
	/* The kernel slot, not this temporary descriptor, is inherited on exec.
	 */
	if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0)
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
 * Each owned lookup handle has its own reply queue. The kernel-held channel
 * is used only for one-way registration, never to receive lookup replies.
 * Failed registration is retryable and never falls back to a shared queue.
 *
 * No step is bounded by a clock: a lookup ends with switchboard's answer,
 * with ECONNRESET when the switchboard holding the private channel exits, or
 * with EINTR when a signal whose handler was not installed with SA_RESTART
 * arrives (service_runtime(3)).
 */

/*
 * Reply-token stamped on the one-way REGISTER send over a mac_capability(4)
 * route.  Must be non-zero so the kernel/libchannel dispatch routes it to
 * switchboard's lookup-channel REQUEST handler; a zero token is delivered as
 * an unsolicited EVENT and discarded.  A channel(4) route carries the
 * registration as an event (ambient_reg_send()).
 */
#define AMBIENT_REG_TOKEN 1ULL

static void
close_owned_fd(void *arg)
{
	int *fd = arg;

	if (*fd >= 0) {
		(void)close(*fd);
		*fd = -1;
	}
}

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
 * Send one message on a mac_capability(4) channel, waiting with no time
 * limit for room in its peer's queue (MAC_CAPABILITY_SEND_F_WAIT).  The
 * kernel sleeps interruptibly: a handler installed with SA_RESTART restarts
 * the send, any other gives EINTR, as write(2) on a full pipe does; like
 * write(2) it is a cancellation point.  A peer that is gone gives ECONNRESET
 * (the device says EPIPE for a send), the error the lookup's receive gives
 * for the same event.  A raw ioctl: the caller's descriptor flags are left
 * alone.
 */
__hidden int
service_channel_send_wait(int fd, struct mac_capability_sendmsg_args *send)
{

	send->flags = MAC_CAPABILITY_SEND_F_WAIT;
	pthread_testcancel();
	if (service_wait_done(ioctl(fd, MAC_CAPABILITY_SENDMSG, send)) == -1) {
		if (errno == EPIPE)
			errno = ECONNRESET;
		return (-1);
	}
	return (0);
}

/*
 * Send SVC_OP_REGISTER_LOOKUP carrying `peer_fd` over the inherited shared
 * lookup channel, one-way: only the OUTBOUND side is driven, and the ACK is
 * awaited on the PRIVATE endpoint (ambient_reg_recv_ack), never on the shared
 * channel, so the shared receive-queue race is never touched.
 *
 * On a channel(4) route it is an event, waiting for room (CHAN_WAIT) with no
 * time limit: a request would leave the kernel a call record on the shared
 * end that nothing ever answers.  On a mac_capability(4) route it is a
 * request (AMBIENT_REG_TOKEN), sent with a raw ioctl that leaves the status
 * flags of the shared file description alone.  Either way a full queue
 * (switchboard restarting, or a burst of registrations) is waited out.
 */
static bool
ambient_reg_send(int shared_fd, int peer_fd)
{
	struct svc_register_lookup_req reqmsg;
	struct mac_capability_sendmsg_args send;
	struct chan_msg m;

	memset(&reqmsg, 0, sizeof(reqmsg));
	reqmsg.op = SVC_OP_REGISTER_LOOKUP;
	reqmsg.flags = 0;
	if (service_fd_native(shared_fd)) {
		memset(&m, 0, sizeof(m));
		m.cm_data = &reqmsg;
		m.cm_len = sizeof(reqmsg);
		m.cm_fds = &peer_fd;
		m.cm_nfds = 1;
		pthread_testcancel();
		return (service_wait_done(chan_send(shared_fd, &m, CHAN_WAIT,
		    NULL)) == 0);
	}
	memset(&send, 0, sizeof(send));
	send.payload = &reqmsg;
	send.payload_len = sizeof(reqmsg);
	send.fds = &peer_fd;
	send.nfds = 1;
	/*
	 * A NON-ZERO token routes this as a REQUEST to switchboard's
	 * lookup-channel request handler; token 0 would be delivered to the
	 * (absent) event handler and silently discarded.  switchboard never
	 * replies on the shared channel for a register (it ACKs on the adopted
	 * private endpoint), so the token is never echoed and any non-zero
	 * value serves — it only selects the request dispatch path.
	 */
	send.reply_token = AMBIENT_REG_TOKEN;

	return (service_channel_send_wait(shared_fd, &send) == 0);
}

/*
 * Receive and validate switchboard's ACK on the private endpoint, a
 * channel(4) end this call made.  switchboard pushes it as an event on the
 * channel it adopted, so only this process (the sole holder of `private_fd`)
 * can read it — no shared queue, no race.  It waits with no limit (CHAN_WAIT,
 * a cancellation point as read(2) is): a refused registration closes the
 * other end (ECONNRESET), and so does the exit of the switchboard that adopted
 * it.  private_fd is borrowed.
 */
static bool
ambient_reg_recv_ack(int private_fd)
{
	struct svc_register_lookup_ack ack;
	struct chan_msg m;

	memset(&m, 0, sizeof(m));
	m.cm_data = &ack;
	m.cm_len = sizeof(ack);
	pthread_testcancel();
	if (service_wait_done(chan_recv(private_fd, &m, CHAN_WAIT, NULL)) == -1) {
		/* Larger than an ACK, or carrying descriptors: not one. */
		if (errno == EMSGSIZE)
			errno = EBADMSG;
		return (false);
	}
	if (m.cm_len != sizeof(ack) || m.cm_nfds != 0 ||
	    (m.cm_flags & (CHAN_RF_REQUEST | CHAN_RF_REPLY)) != 0 ||
	    ack.op != SVC_OP_REGISTER_LOOKUP) {
		errno = EBADMSG;
		return (false);
	}
	/* A refused registration carries switchboard's errno. */
	if (ack.status != 0) {
		errno = ack.status > 0 && ack.status <= ELAST ?
		    (int)ack.status : EBADMSG;
		return (false);
	}
	if (ack.magic != SVC_REGISTER_LOOKUP_MAGIC) {
		errno = EBADMSG;
		return (false);
	}
	return (true);
}

/*
 * Each owned handle gets a separate reply queue. Sharing a cached endpoint
 * between independent service_session objects also races within one process:
 * one session may consume and discard another session's reply token.
 * The kernel context is the only persistent reference; no hidden descriptors
 * or atfork cache state need to survive closefrom(), exec, or uid changes.
 */
struct ambient_reg_owned {
	int	shared, pair[2];
};

static void
ambient_reg_cleanup(void *arg)
{
	struct ambient_reg_owned *owned = arg;

	close_owned_fd(&owned->shared);
	close_owned_fd(&owned->pair[0]);
	close_owned_fd(&owned->pair[1]);
}

int
service_ambient_lookup_channel(void)
{
	struct ambient_reg_owned owned;
	int error, private_fd;
	bool sent, acknowledged;

	owned.shared = process_lookup_fd();
	if (owned.shared == -1)
		return (-1);
	/*
	 * Only the queued registration may hold the other end once it is
	 * sent: no child forked, and no image executed, by another thread may
	 * keep it open, or a refusal or a switchboard exit would never close
	 * the peer.  Both ends are made close-on-exec and close-on-fork in the
	 * call itself; this end, returned to the caller, is inherited by a
	 * fork as before.
	 */
	if (chan_pair(owned.pair, CHAN_CLOEXEC | CHAN_CLOFORK, -1) == -1) {
		error = errno;
		(void)close(owned.shared);
		errno = error;
		return (-1);
	}
	/* The waits below are cancellation points. */
	pthread_cleanup_push(ambient_reg_cleanup, &owned);
	if (fcntl(owned.pair[0], F_SETFD, FD_CLOEXEC) == -1)
		sent = false;
	else
		sent = ambient_reg_send(owned.shared, owned.pair[1]);
	pthread_cleanup_pop(0);
	/*
	 * The queued registration holds its own reference: drop ours now, so a
	 * refusal or a switchboard exit closes the other end and ends the wait
	 * for the ACK.
	 */
	error = errno;
	close_owned_fd(&owned.pair[1]);
	close_owned_fd(&owned.shared);
	if (sent) {
		pthread_cleanup_push(close_owned_fd, &owned.pair[0]);
		acknowledged = ambient_reg_recv_ack(owned.pair[0]);
		pthread_cleanup_pop(0);
		error = errno;
	} else
		acknowledged = false;
	private_fd = owned.pair[0];
	SERVICE_AMBIENT_PROBE_REG_RESULT(acknowledged ? 1 : 0, 0, sent ? 1 : 0,
	    acknowledged ? 1 : 0);
	if (!acknowledged) {
		(void)close(private_fd);
		errno = error != 0 ? error : EIO;
		return (-1);
	}
	return (private_fd);
}

int
service_ambient_lookup_fd(void)
{
	return (service_ambient_lookup_channel());
}
