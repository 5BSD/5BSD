/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Capsule channel protocol client.
 *
 * Sends requests to capsule over the inherited channel(4) end and receives
 * replies with attached file descriptors: chan_call(2) for an RPC, whose
 * reply the kernel matches to it, and CHAN_ASYNC_CALL requests whose
 * replies are queued for the batched release.
 */

#include <sys/param.h>
#include <sys/channel.h>

#include <dev/mac_capability/mac_capability_ioctl.h>
#include <dev/mac_capability/mac_capability_isolation_proto.h>
#include <dev/mac_capability/mac_capability_system_proto.h>

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include "switchboard.h"
#include "trace_pressure.h"



/*
 * Receive buffers for one Capsule-channel message.  SwitchBoard's event loop
 * is the only caller, so one set suffices.  A message is always received
 * whole, whatever its shape, so that a malformed one is consumed rather
 * than left at the head of the queue (chan_recv(2) keeps a message that
 * does not fit, EMSGSIZE).
 */
static char capsule_rx_payload[CHAN_MAX_MSG];
static int capsule_rx_fds[CHAN_MAX_FDS];

static void
capsule_rx_init(struct chan_msg *m)
{

	memset(m, 0, sizeof(*m));
	m->cm_data = capsule_rx_payload;
	m->cm_len = sizeof(capsule_rx_payload);
	m->cm_fds = capsule_rx_fds;
	m->cm_nfds = nitems(capsule_rx_fds);
}

static void
capsule_rx_close_fds(const struct chan_msg *m)
{
	uint32_t i;

	for (i = 0; i < m->cm_nfds; i++)
		if (capsule_rx_fds[i] >= 0)
			close(capsule_rx_fds[i]);
}

/*
 * Receive the next message on the Capsule channel, sleeping until one is
 * queued (CHAN_WAIT, on the non-blocking descriptor), with no deadline:
 * Capsule's death ends the wait with ECONNRESET.  A signal whose handler
 * does not restart system calls interrupts the wait (EINTR); it is resumed.
 */
static int
capsule_recv_wait(int fd, struct chan_msg *m)
{

	while (chan_recv(fd, m, CHAN_WAIT, NULL) == -1)
		if (errno != EINTR)
			return (-1);
	return (0);
}

/*
 * Send a request (optionally with attached descriptors) and wait for the reply.
 * On success, fills reply_fds[0..max_reply_fds-1] with received fds and returns
 * the status from capsule (0 = success, errno on failure).  Returns -1 on
 * communication error (sets errno).
 *
 * One chan_call(2) sends the request and sleeps for its reply, with no
 * deadline: Capsule's death ends the call with ECONNRESET.  The descriptor is
 * non-blocking, so a full Capsule queue fails the send with EAGAIN (nothing
 * sent) instead of blocking the event loop; the wait for the reply is a
 * sleep whatever the descriptor mode.  The kernel hands the reply
 * matching the request to this call, never to the queue, and discards any
 * other reply (closing its descriptors), so a stale or doubled reply can
 * neither wedge the channel nor answer the wrong request.  A call
 * interrupted by a signal is resumed with the same request: it is not sent
 * again.
 */
#ifndef WITH_DTRACE
#define capsule_rpc_fds_impl capsule_rpc_fds
#endif
static int
capsule_rpc_fds_impl(int channel_fd, const void *req, uint32_t reqlen,
    const int *send_fds, uint32_t send_nfds,
    int *reply_fds, int max_reply_fds, int *nfds_out)
{
	struct capsule_reply rpl;
	struct chan_msg rq, rp;
	int i, saved;

	memset(&rq, 0, sizeof(rq));
	rq.cm_data = __DECONST(void *, req);
	rq.cm_len = reqlen;
	rq.cm_fds = __DECONST(int *, send_fds);
	rq.cm_nfds = send_nfds;

	/* Initialize to -1 so caller can detect unfilled slots. */
	for (i = 0; i < max_reply_fds; i++)
		reply_fds[i] = -1;

	capsule_rx_init(&rp);
	while (chan_call(channel_fd, &rq, &rp, 0, NULL) == -1) {
		saved = errno;
		if (saved == EINTR && (rq.cm_flags & CHAN_RF_REQUEST) != 0) {
			capsule_rx_init(&rp);
			continue;
		}
		if (saved == ECONNRESET)
			syslog(LOG_ERR, "capsule_rpc: channel closed");
		else
			syslog(LOG_WARNING, "capsule_rpc: chan_call: %m");
		/* A reply that could not be delivered is not left parked. */
		if ((rq.cm_flags & CHAN_RF_REQUEST) != 0)
			(void)chan_ctl(channel_fd, CHAN_CTL_CANCEL,
			    &rq.cm_token);
		errno = saved;
		return (-1);
	}

	/*
	 * The reply wire shape is exact.  Successful descriptor-producing
	 * operations must return the requested number of fds; errors and
	 * status-only operations must return none.
	 */
	if (rp.cm_len == sizeof(rpl))
		memcpy(&rpl, capsule_rx_payload, sizeof(rpl));
	if (rp.cm_len != sizeof(rpl) ||
	    rp.cm_nfds != (uint32_t)(rpl.status == 0 ? max_reply_fds : 0)) {
		SWITCHBOARD_TRACE_CAPSULE_MALFORMED_REPLY(rp.cm_len,
		    rp.cm_nfds);
		syslog(LOG_ERR, "capsule_rpc: malformed reply (%zu bytes, %u fds)",
		    rp.cm_len, (unsigned)rp.cm_nfds);
		capsule_rx_close_fds(&rp);
		errno = EPROTO;
		return (-1);
	}
	for (i = 0; i < (int)rp.cm_nfds; i++)
		reply_fds[i] = capsule_rx_fds[i];

	if (nfds_out != NULL)
		*nfds_out = (int)rp.cm_nfds;

	return (rpl.status);
}

#ifdef WITH_DTRACE
static int
capsule_rpc_fds(int channel_fd, const void *req, uint32_t reqlen,
    const int *send_fds, uint32_t send_nfds,
    int *reply_fds, int max_reply_fds, int *nfds_out)
{
	int result, saved;

	SWITCHBOARD_TRACE_CAPSULE_RPC_START(reqlen, send_nfds, max_reply_fds);
	result = capsule_rpc_fds_impl(channel_fd, req, reqlen, send_fds,
	    send_nfds, reply_fds, max_reply_fds, nfds_out);
	saved = errno;
	SWITCHBOARD_TRACE_CAPSULE_RPC_DONE(result, result == -1 ? saved : 0);
	errno = saved;
	return (result);
}

#endif

/*
 * Send a request with no attached descriptors and wait for the reply.
 */
static int
capsule_rpc(int channel_fd, const void *req, uint32_t reqlen,
    int *reply_fds, int max_reply_fds, int *nfds_out)
{

	return (capsule_rpc_fds(channel_fd, req, reqlen, NULL, 0,
	    reply_fds, max_reply_fds, nfds_out));
}

/*
 * Fill an capsule_system_req from a gates bitmask.
 */
static void
fill_system_req(struct capsule_system_req *req, uint32_t op, uint32_t gates)
{

	memset(req, 0, sizeof(*req));
	req->op = op;
	req->gates = gates;
}

/*
 * Common status check for RPC calls that return no fds.
 * Maps capsule error status to errno; returns 0 on success, -1 on error.
 */
static int
check_status(int status)
{

	if (status < 0)
		return (-1);
	if (status != 0) {
		errno = status;
		return (-1);
	}
	return (0);
}

/*
 * Common status check for RPC calls that return a single fd.
 * Maps capsule error status to errno; returns the fd on success, -1 on error.
 */
static int
check_status_fd(int status, int fd)
{

	if (status == 0)
		return (fd);
	/*
	 * Error path.  capsule should not attach an fd alongside a non-zero
	 * status, but close one defensively rather than leak it.  status < 0
	 * is a communication error (errno already set by capsule_rpc); status
	 * > 0 is an capsule errno.
	 */
	if (fd >= 0)
		close(fd);
	if (status > 0)
		errno = status;
	return (-1);
}

/* --- Mint operations (return token fds) --- */

static int
capsule_boot_grant(int channel_fd, const char *recipient, uint32_t op)
{
	struct capsule_boot_storage_req req = { .op = op };
	int fd = -1, status;

	if (recipient == NULL || recipient[0] == '\0' ||
	    strlcpy(req.recipient, recipient, sizeof(req.recipient)) >= sizeof(req.recipient))
		return (errno = EINVAL, -1);
	status = capsule_rpc(channel_fd, &req, sizeof(req), &fd, 1, NULL);
	return (check_status_fd(status, fd));
}

int
capsule_boot_storage(int channel_fd, const char *recipient)
{
	return (capsule_boot_grant(channel_fd, recipient, CAPSULE_OP_BOOT_STORAGE));
}

int
capsule_boot_crypto(int channel_fd, const char *recipient)
{
	return (capsule_boot_grant(channel_fd, recipient, CAPSULE_OP_BOOT_CRYPTO));
}



int
capsule_mint_system(int channel_fd, uint32_t gates)
{
	struct capsule_system_req req;
	int token_fd, status;

	fill_system_req(&req, CAPSULE_OP_MINT_SYSTEM, gates);
	status = capsule_rpc(channel_fd, &req, sizeof(req), &token_fd, 1,
	    NULL);
	return (check_status_fd(status, token_fd));
}

/*
 * Mint a system gate token carrying an optional opaque OID-set payload
 * (docs/book/src/capability/system-gates.md, Phase 2).  The payload — a marshalled
 * sys_sysctl_oidset built by the caller (execute.c) from the manifest isolate
 * list — is appended verbatim after the fixed capsule_system_req header; the
 * Capsule relays it into a scoped kernel SYS_OP_CLAIM without interpreting it.
 * A NULL/zero payload is exactly capsule_mint_system() (coarse), unchanged.
 * Returns the token fd on success, -1 (errno set) on failure.
 */
int
capsule_mint_system_scoped(int channel_fd, uint32_t gates,
    const void *oid_payload, size_t payload_len)
{
	struct capsule_system_req req;
	int token_fd, status;

	if (payload_len == 0 || oid_payload == NULL)
		return (capsule_mint_system(channel_fd, gates));

	if (payload_len > CAPSULE_MINT_SYSTEM_PAYLOAD_MAX) {
		errno = EINVAL;
		return (-1);
	}

	{
		uint8_t buf[CAPSULE_MINT_SYSTEM_REQ_MAX];

		fill_system_req(&req, CAPSULE_OP_MINT_SYSTEM, gates);
		memcpy(buf, &req, sizeof(req));
		memcpy(buf + sizeof(req), oid_payload, payload_len);
		status = capsule_rpc(channel_fd, buf,
		    (uint32_t)(sizeof(req) + payload_len), &token_fd, 1, NULL);
	}
	return (check_status_fd(status, token_fd));
}

int
capsule_create_coalition(int channel_fd)
{
	struct capsule_req_hdr req;
	int cfd;
	int status;

	memset(&req, 0, sizeof(req));
	req.op = CAPSULE_OP_CREATE_COALITION;

	status = capsule_rpc(channel_fd, &req, sizeof(req), &cfd, 1, NULL);
	return (check_status_fd(status, cfd));
}

int
capsule_send_ready(int channel_fd)
{
	struct capsule_req_hdr req;
	int status;

	memset(&req, 0, sizeof(req));
	req.op = CAPSULE_OP_READY;

	status = capsule_rpc(channel_fd, &req, sizeof(req), NULL, 0, NULL);
	if (status < 0)
		return (-1);
	return (status);
}

/*
 * Relay a system lifecycle transition to capsule (docs/lifecycle-capability-
 * design.md, P4b): switchboard authorized the request over its ADMIN-gated
 * system.lifecycle capability and forwards the opcode to the spine, which is
 * PID 1 and applies it.  Returns the Capsule's status (0 = accepted).
 */
int
capsule_lifecycle(int channel_fd, uint32_t lifecycle_op)
{
	struct capsule_lifecycle_req req;
	int status;

	memset(&req, 0, sizeof(req));
	req.op = CAPSULE_OP_LIFECYCLE;
	req.lifecycle_op = lifecycle_op;

	status = capsule_rpc(channel_fd, &req, sizeof(req), NULL, 0, NULL);
	if (status < 0)
		return (-1);
	return (status);
}

/*
 * Relay a Capsule configuration reload to capsule (P4b): the reloadable half of
 * the capsule control surface, re-homed from the getpeereid socket onto the
 * Capsule channel.  Returns the Capsule's status (0 = ok).
 */
int
capsule_reload(int channel_fd)
{
	struct capsule_req_hdr req;
	int status;

	memset(&req, 0, sizeof(req));
	req.op = CAPSULE_OP_RELOAD;

	status = capsule_rpc(channel_fd, &req, sizeof(req), NULL, 0, NULL);
	if (status < 0)
		return (-1);
	return (status);
}

/*
 * Hand capsule a route to this SwitchBoard: the connector of its system
 * listener, when it is not the boot's and so cannot bind the system route
 * (startup_system_route()).  Capsule gives it to a root control client
 * (CTL_OP_LOOKUP); a PID 1 Capsule holds nothing for SwitchBoard and answers
 * ENOTSUP (channel-ipc-promotion.md S7).  connector_fd is duped across as an
 * attached descriptor; the caller retains its own copy.
 *
 * Best-effort discovery plumbing, never authority: the caller treats any
 * failure as "no route for capsule's clients" and continues.  Returns 0 on
 * success, -1 (errno set) on any communication or install failure.
 */
int
capsule_set_system_connector(int channel_fd, int connector_fd)
{
	struct capsule_req_hdr req;
	int status;

	if (connector_fd < 0) {
		errno = EBADF;
		return (-1);
	}
	memset(&req, 0, sizeof(req));
	req.op = CAPSULE_OP_SET_SYSTEM_CONNECTOR;

	status = capsule_rpc_fds(channel_fd, &req, sizeof(req), &connector_fd,
	    1, NULL, 0, NULL);
	return (check_status(status));
}

/* --- Batched release --- */

/* Release requests a manifest can send: system gates. */
#define	CAPSULE_RELEASE_KINDS	1

/*
 * Send a release message without waiting for the reply (CHAN_ASYNC_CALL: the
 * reply is queued with the token the kernel assigned).  A full Capsule
 * queue is EAGAIN, as for any send on the non-blocking descriptor.  Returns
 * the token, for capsule_release_drain(), or 0 on send failure.
 */
static uint64_t
capsule_release_send(int channel_fd, const void *req, uint32_t reqlen)
{
	struct chan_msg m;

	memset(&m, 0, sizeof(m));
	m.cm_data = __DECONST(void *, req);
	m.cm_len = reqlen;
	if (chan_send(channel_fd, &m, CHAN_ASYNC_CALL, NULL) == -1) {
		syslog(LOG_WARNING, "capsule_release_send: chan_send: %m");
		return (0);
	}
	return (m.cm_token);
}

/*
 * Wait for the replies to the release requests sent with tokens[0..n-1].
 * The kernel queues only replies to this end's requests; a message that is
 * not one of them is dropped.  Returns the number of replies received.
 */
static int
capsule_release_drain(int channel_fd, uint64_t *tokens, unsigned n)
{
	struct chan_msg m;
	unsigned drained, i;

	for (drained = 0; drained < n;) {
		capsule_rx_init(&m);
		if (capsule_recv_wait(channel_fd, &m) == -1) {
			syslog(LOG_WARNING,
			    "capsule_release_drain: chan_recv: %m");
			break;
		}
		capsule_rx_close_fds(&m);
		for (i = 0; i < n && (m.cm_flags & CHAN_RF_REPLY) != 0; i++) {
			if (tokens[i] != 0 && tokens[i] == m.cm_token) {
				tokens[i] = 0;
				drained++;
				break;
			}
		}
		if (i == n || (m.cm_flags & CHAN_RF_REPLY) == 0)
			syslog(LOG_WARNING, "capsule_release_drain: dropping "
			    "unexpected message (token %ju)",
			    (uintmax_t)m.cm_token);
	}
	return ((int)drained);
}

/*
 * Receive and drop every message already queued on the Capsule channel,
 * closing the descriptors any of them carries.  Each RPC's reply goes to its
 * call and each release's is consumed by the release, so the event loop
 * finds a queued message only if Capsule sent one unasked.  The event loop
 * calls this on EVFILT_READ: the filter is level-triggered, and a message
 * left queued would fire it again at once.  Returns the number of messages
 * dropped.
 */
int
capsule_drop_unexpected(int channel_fd)
{
	struct chan_msg m;
	int n;

	for (n = 0;; n++) {
		capsule_rx_init(&m);
		/* The descriptor is non-blocking: never sleeps. */
		if (chan_recv(channel_fd, &m, 0, NULL) == -1) {
			if (errno != EAGAIN && errno != EINTR &&
			    errno != ECONNRESET)
				syslog(LOG_WARNING,
				    "capsule_drop_unexpected: chan_recv: %m");
			break;
		}
		capsule_rx_close_fds(&m);
		syslog(LOG_WARNING, "capsule channel: dropped unexpected "
		    "message (token %ju, %u fds)", (uintmax_t)m.cm_token,
		    (unsigned)m.cm_nfds);
	}
	return (n);
}

/*
 * Release all capabilities from a manifest in one burst.
 * Sends all release messages, then waits for their replies.
 * Returns the number of releases sent.
 */
int
capsule_release_manifest(int channel_fd, const struct svc_manifest *m)
{
	uint64_t tokens[CAPSULE_RELEASE_KINDS];
	unsigned nsent;

	nsent = 0;

	if (m->cap_system != 0) {
		struct capsule_system_req req;

		fill_system_req(&req, CAPSULE_OP_RELEASE_SYSTEM,
		    m->cap_system);
		tokens[nsent] = capsule_release_send(channel_fd, &req,
		    sizeof(req));
		if (tokens[nsent] != 0)
			nsent++;
	}
	/*
	 * Storage teardown is not switchboard's concern: a storage consumer holds
	 * its own bsdfilesystem channel and its ephemeral storage is bound to that
	 * channel's lifetime (bsdfilesystem reaps orphaned leases).  switchboard neither
	 * mints nor releases storage.
	 */

	if (nsent > 0)
		capsule_release_drain(channel_fd, tokens, nsent);

	return ((int)nsent);
}
