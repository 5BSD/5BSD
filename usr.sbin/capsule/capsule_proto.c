/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * capsule channel protocol handler.
 *
 * Receives requests from switchboard over the restricted channel,
 * validates them against Capsule's claimed resource set, and
 * dispatches to mac_capability to mint tokens or create channels/coalitions.
 * Replies are sent back over the same channel with attached fds.
 */

#include <sys/types.h>
#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/channel.h>
#include <sys/event.h>
#include <sys/linker.h>
#include <sys/module.h>
#include <sys/wait.h>

#include <sys/zfshandle.h>

#include <bsm/libbsm.h>
#include <dev/mac_capability/mac_capability_ioctl.h>
#include <dev/mac_capability/mac_capability_isolation_proto.h>
#include <dev/mac_capability/mac_capability_system_proto.h>

#include <fcntl.h>

#include <arpa/inet.h>

#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include "capsule_daemon.h"
#include "capsule.h"
#include "protected_storage.h"
#include "protected_crypto.h"
#include "capsule_svc_proto.h"
#include "capsule_ctl.h"		/* struct ctl_reply for cmd_reload() */
#include "switchboard_ctl.h"		/* SWITCHBOARD_CTL_SUMMARY_MAX */
#include "commands.h"			/* cmd_reload() */
#include "mac_capability_priv.h"
#include "probes.h"
#include "capsule_proto_claims.h"
#include "req_validate.h"


static int	proto_channel_fd = -1;
static bool	switchboard_ready;
static uint64_t	switchboard_imageid;		/* set on first message */
static bool	imageid_set;

/* Per-dispatch tracking for the ipc-dispatch-done probe. */
static uint32_t dispatch_op;
static int dispatch_status;

/*
 * Receive buffers for one SwitchBoard message, received whole whatever its
 * shape: the kernel refuses a message that does not fit the caller's
 * buffers with EMSGSIZE and leaves it at the head of the queue, and the
 * channel's EVFILT_READ is level-triggered, so a fixed request-sized receive
 * would make PID 1 spin on the first oversized message and never answer the
 * requests behind it.
 */
static char proto_rx_payload[CHAN_MAX_MSG];
static int proto_rx_fds[CHAN_MAX_FDS];
/* A receive that never sleeps: CHAN_WAIT with a deadline already past. */
static const struct timespec proto_no_wait = { 0, 0 };

/*
 * SwitchBoard waits for each reply on the channel with no deadline: every
 * request is answered, or the channel ends.  When Capsule can neither answer
 * nor receive, it ends the channel the way a SwitchBoard EOF does: it closes
 * its end and kills SwitchBoard, which it then restarts (a fresh channel;
 * the dynamic claims are swept on the exit).  A receive that fails with
 * EMFILE or ENFILE (no descriptor slot for an attached descriptor) ends the
 * channel the same way: Capsule cannot take the message, and restarting
 * SwitchBoard is the acceptable outcome for a PID 1 out of descriptors.
 */
static void
proto_channel_fatal(const char *why, int error)
{

	syslog(LOG_ERR, "capsule_proto: %s: %s; ending the SwitchBoard channel",
	    why, strerror(error));
	proto_channel_fd = -1;
	bootstrap_handle_channel_eof();
}

/*
 * The reply to the request reply_token (chan_send(2) CHAN_REPLY); the end
 * is non-blocking, so it never waits.  A reply to a chan_call(2) goes to
 * SwitchBoard's parked call record.  A reply to a CHAN_ASYNC_CALL request
 * (the batched release) is queued at SwitchBoard and needs room in its
 * bound beyond the record's reservation: without it the send fails with
 * EAGAIN, the status-only retry fails the same way, and proto_reply() ends
 * the channel (SwitchBoard is lost: a reboot after READY).  That cannot
 * happen while SwitchBoard has one release in flight (its
 * CAPSULE_RELEASE_KINDS) and Capsule sends it nothing unasked; batching
 * more would make this a boot failure path, to be designed first.
 */
static int
proto_send_reply(uint64_t reply_token, struct capsule_reply *rpl, int *fds,
    int nfds)
{
	struct chan_msg m;

	if (proto_channel_fd < 0) {
		errno = EBADF;
		return (-1);
	}
	memset(&m, 0, sizeof(m));
	m.cm_data = rpl;
	m.cm_len = sizeof(*rpl);
	m.cm_token = reply_token;
	if (nfds > 0) {
		m.cm_fds = fds;
		m.cm_nfds = (uint32_t)nfds;
	}
	return (chan_send(proto_channel_fd, &m, CHAN_REPLY, NULL));
}

/*
 * Send a reply with optional attached fds.  Returns 0 when SwitchBoard was
 * sent exactly this status with these descriptors, -1 otherwise: the
 * descriptors could not be confined (an EIO status was sent instead), the
 * reply could not be sent (a status-only error was sent instead), or not
 * even that could be sent (the channel ended: SwitchBoard is killed and
 * restarted).  A caller that granted something for the reply must take it
 * back on -1, since SwitchBoard does not hold it.
 */
int
proto_reply(int status, uint64_t reply_token, int *fds, int nfds)
{
	struct capsule_reply rpl;
	int i, asked;

	/*
	 * Delegated authority descriptors cross exactly this one message edge.
	 * CAP_XFER_ONCE is consumed atomically by the send and the receiving
	 * descriptor is installed as CAP_XFER_NONE.
	 */
	asked = status;
	if (status == 0 && nfds > 0) {
		for (i = 0; i < nfds; i++) {
			if (cap_xfer_limit(fds[i], CAP_XFER_ONCE) == -1) {
				syslog(LOG_ERR,
				    "capsule_proto: confine reply fd: %m");
				status = EIO;
				fds = NULL;
				nfds = 0;
				break;
			}
		}
	}

	rpl.status = status;
	if (proto_send_reply(reply_token, &rpl, fds, nfds) == -1) {
		int error = errno;

		syslog(LOG_WARNING, "capsule_proto: reply: %s", strerror(error));
		/*
		 * Never leave the request unanswered: once more, status-only,
		 * carrying why the reply failed; if that fails too, end the
		 * channel (close it, kill and restart SwitchBoard).
		 */
		rpl.status = error;
		if (proto_send_reply(reply_token, &rpl, NULL, 0) == -1) {
			proto_channel_fatal("status-only reply failed", errno);
			return (-1);
		}
		dispatch_status = error;
		CAPSULE_PROBE_IPC_REPLY(dispatch_op, error);
		return (-1);
	}
	dispatch_status = status;
	CAPSULE_PROBE_IPC_REPLY(dispatch_op, status);
	return (status == asked ? 0 : -1);
}


/*
 * Validate that a path is within Capsule's claimed set.
 */
#include "claim_check.h"

/* Convenience wrapper using the global config. */
#define	net_is_claimed(r)	claim_net_covered(&od.cfg, (r))

static void
handle_boot_storage(const void *payload, uint32_t len, uint64_t reply_token)
{
	const struct capsule_boot_storage_req *req;
	int fd, error;

	if (!validate_boot_req(payload, len, &req, &error)) {
		proto_reply(error, reply_token, NULL, 0);
		return;
	}
	/* The exclusive, image-bound manager channel is the request authority.
	 * SwitchBoard checks verified system Core provenance before requesting. */
	switch (req->op) {
	case CAPSULE_OP_BOOT_CRYPTO:
		fd = protected_crypto_open(req->recipient);
		break;
	default: /* validate_boot_req admits only the named boot operations. */
		fd = protected_storage_derive(req->recipient);
		break;
	}
	if (fd == -1)
		proto_reply(errno, reply_token, NULL, 0);
	else {
		proto_reply(0, reply_token, &fd, 1);
		close(fd);
	}
}

static void
handle_mint_net(const void *payload, uint32_t len, uint64_t reply_token)
{
	struct ort_net_claim nc;
	int err, token_fd;
	bool claimed;

	if (!validate_net_req(payload, len, &nc, &err)) {
		proto_reply(err, reply_token, NULL, 0);
		return;
	}

	claimed = auto_claim_net(&nc, &err) == 0;
	if (!claimed && !net_is_claimed(&nc)) {
		CAPSULE_PROBE_MINT_NET(nc.port_min, nc.port_max,
		    nc.protocol, err);
		proto_reply(err, reply_token, NULL, 0);
		return;
	}

	token_fd = mac_capability_mint_net_token(&nc);
	if (token_fd == -1) {
		if (claimed)
			release_auto_claim_net(&nc);
		CAPSULE_PROBE_MINT_NET(nc.port_min, nc.port_max, nc.protocol,
		    EIO);
		proto_reply(EIO, reply_token, NULL, 0);
		return;
	}

	CAPSULE_PROBE_MINT_NET(nc.port_min, nc.port_max, nc.protocol, 0);
	/* SwitchBoard did not get the token: take back this request's claim. */
	if (proto_reply(0, reply_token, &token_fd, 1) != 0 && claimed)
		release_auto_claim_net(&nc);
	close(token_fd);
}

static void
handle_mint_vsock(const void *payload, uint32_t len, uint64_t reply_token)
{
	struct ort_vsock_claim vc;
	int err, token_fd;
	if (!validate_vsock_req(payload, len, &vc, &err)) {
		CAPSULE_PROBE_MINT_VSOCK(0, 0, 0, err);
		proto_reply(err, reply_token, NULL, 0);
		return;
	}
	if (auto_claim_vsock(&vc, &err) != 0) {
		CAPSULE_PROBE_MINT_VSOCK(vc.cid, vc.port_min, vc.port_max, err);
		proto_reply(err, reply_token, NULL, 0);
		return;
	}
	token_fd = mac_capability_mint_vsock_token(&vc);
	if (token_fd == -1) {
		release_auto_claim_vsock(&vc);
		proto_reply(EIO, reply_token, NULL, 0);
		return;
	}
	CAPSULE_PROBE_MINT_VSOCK(vc.cid, vc.port_min, vc.port_max, 0);
	/* SwitchBoard did not get the token: take back the claim. */
	if (proto_reply(0, reply_token, &token_fd, 1) != 0)
		release_auto_claim_vsock(&vc);
	close(token_fd);
}

static void
handle_mint_system(const void *payload, uint32_t len, uint64_t reply_token)
{
	const struct capsule_system_req *req;
	const void *oidset;
	size_t oidset_len;
	int token_fd, err;

	if (len < sizeof(*req)) {
		proto_reply(EINVAL, reply_token, NULL, 0);
		return;
	}
	req = payload;
	if (req->gates == 0 || (req->gates & ~SYS_GATE_ALL) != 0) {
		proto_reply(EINVAL, reply_token, NULL, 0);
		return;
	}

	/*
	 * Optional trailing opaque OID-set payload (Phase 2), detected by
	 * len > sizeof(*req).  It is only valid for a single SYS_GATE_SYSCTL
	 * token; Capsule relays the bytes into a scoped kernel claim under
	 * its own image id without interpreting them (bounds check only).
	 */
	oidset = NULL;
	oidset_len = 0;
	if (len > sizeof(*req)) {
		oidset = (const uint8_t *)payload + sizeof(*req);
		oidset_len = (size_t)len - sizeof(*req);
	}

	if (oidset_len > 0) {
		if (req->gates != SYS_GATE_SYSCTL ||
		    oidset_len > CAPSULE_MINT_SYSTEM_PAYLOAD_MAX) {
			proto_reply(EINVAL, reply_token, NULL, 0);
			return;
		}
		if (mac_capability_claim_system_sysctl(oidset, oidset_len) != 0) {
			CAPSULE_PROBE_MINT_SYSTEM(req->gates, EIO);
			proto_reply(EIO, reply_token, NULL, 0);
			return;
		}
		token_fd = mac_capability_mint_system_sysctl_token();
		if (token_fd == -1) {
			(void)mac_capability_release_system_sysctl();
			CAPSULE_PROBE_MINT_SYSTEM(req->gates, EIO);
			proto_reply(EIO, reply_token, NULL, 0);
			return;
		}
		CAPSULE_PROBE_MINT_SYSTEM(req->gates, 0);
		/* SwitchBoard did not get the token: take back the claim. */
		if (proto_reply(0, reply_token, &token_fd, 1) != 0)
			(void)mac_capability_release_system_sysctl();
		close(token_fd);
		return;
	}

	/* Coarse (historical) system-gate mint. */
	if (auto_claim_system(req->gates, &err) != 0) {
		CAPSULE_PROBE_MINT_SYSTEM(req->gates, err);
		proto_reply(err, reply_token, NULL, 0);
		return;
	}

	token_fd = mac_capability_mint_system_token(req->gates);
	if (token_fd == -1) {
		release_auto_claim_system(req->gates);
		CAPSULE_PROBE_MINT_SYSTEM(req->gates, EIO);
		proto_reply(EIO, reply_token, NULL, 0);
		return;
	}

	CAPSULE_PROBE_MINT_SYSTEM(req->gates, 0);
	/* SwitchBoard did not get the token: take back the claim. */
	if (proto_reply(0, reply_token, &token_fd, 1) != 0)
		release_auto_claim_system(req->gates);
	close(token_fd);
}

static void
handle_create_channel(uint64_t reply_token)
{
	int fds[2];

	if (mac_capability_create_channel(&fds[0], &fds[1]) == -1) {
		CAPSULE_PROBE_CHANNEL_CREATE(EIO);
		proto_reply(EIO, reply_token, NULL, 0);
		return;
	}

	CAPSULE_PROBE_CHANNEL_CREATE(0);
	proto_reply(0, reply_token, fds, 2);
	close(fds[0]);
	close(fds[1]);
}

static void
handle_create_coalition(uint64_t reply_token)
{
	int cfd;

	cfd = mac_capability_create_coalition();
	if (cfd == -1) {
		CAPSULE_PROBE_COALITION_CREATE(EIO);
		proto_reply(EIO, reply_token, NULL, 0);
		return;
	}

	CAPSULE_PROBE_COALITION_CREATE(0);
	proto_reply(0, reply_token, &cfd, 1);
	close(cfd);
}

static void
handle_ready(uint64_t reply_token)
{

	if (!switchboard_ready) {
		switchboard_ready = true;
		syslog(LOG_INFO, "capsule_proto: switchboard ready");
	}
	bootstrap_note_ready();
	proto_reply(0, reply_token, NULL, 0);
}

static void
handle_ping(uint64_t reply_token)
{

	proto_reply(0, reply_token, NULL, 0);
}

/*
 * CAPSULE_OP_SET_AMBIENT_LOOKUP (§21): switchboard forwarded a dup of its SYSTEM
 * ambient lookup channel client end so capsule can carry it into
 * interactive logins.  Takes ownership of fd (installs or closes it).
 *
 * Best-effort: a malformed request or a failed install is reported in the
 * status reply and never disturbs the event loop.  The reply carries no fds.
 */
/*
 * Apply a system lifecycle transition switchboard relayed from its ADMIN-gated
 * system.lifecycle capability (docs/book/src/plane/capsule.md, P4b).  The
 * ack is queued before the transition runs — capsule_lifecycle() only
 * *sets* the requested transition, which the state-machine loop applies after
 * this dispatch returns, so the caller's reply precedes the death sweep (same
 * ordering as the former control-socket path).
 */
static void
handle_lifecycle(const void *payload, uint32_t len, uint64_t reply_token)
{
	const struct capsule_lifecycle_req *req;
	int error;

	if (len != sizeof(*req)) {
		proto_reply(EINVAL, reply_token, NULL, 0);
		return;
	}
	req = payload;
	error = capsule_lifecycle((int)req->lifecycle_op);
	if (error == 0)
		syslog(LOG_NOTICE,
		    "capsule_proto: capability lifecycle op %u accepted",
		    req->lifecycle_op);
	proto_reply(error, reply_token, NULL, 0);
}

/*
 * Reload the Capsule configuration claims, relayed from capsulectl(8) over
 * switchboard's ADMIN-gated system.lifecycle capability (P4b) in place of the
 * getpeereid control socket.  switchboard has already authorized the caller, so
 * cmd_reload() runs with euid 0 to satisfy its transitional uid check; the
 * summary it produces is informational and dropped (the reply is status-only).
 */
static void
handle_reload(const void *payload __unused, uint32_t len, uint64_t reply_token)
{
	struct ctl_reply reply;
	char summary[SWITCHBOARD_CTL_SUMMARY_MAX];

	if (len != sizeof(struct capsule_req_hdr)) {
		proto_reply(EINVAL, reply_token, NULL, 0);
		return;
	}
	memset(&reply, 0, sizeof(reply));
	summary[0] = '\0';
	cmd_reload(0, &reply, summary, sizeof(summary));
	proto_reply((int)reply.status, reply_token, NULL, 0);
}

static void
handle_set_ambient_lookup(uint32_t len, int fd, uint64_t reply_token)
{

	if (len != sizeof(struct capsule_req_hdr) || fd < 0) {
		if (fd >= 0)
			(void)close(fd);
		proto_reply(EINVAL, reply_token, NULL, 0);
		return;
	}
	/*
	 * Capsule's own boot-long channel is the route every process holds; a
	 * SwitchBoard's own route must not replace it for later logins.
	 */
	if (bootstrap_owns_discovery()) {
		(void)close(fd);
		syslog(LOG_NOTICE, "capsule_proto: ambient lookup refused: "
		    "Capsule serves the boot discovery channel");
		proto_reply(EEXIST, reply_token, NULL, 0);
		return;
	}
	if (capsule_set_ambient_lookup(fd) == -1) {
		/* set_ambient_lookup already closed fd on failure. */
		syslog(LOG_NOTICE,
		    "capsule_proto: ambient lookup install failed: %m");
		proto_reply(errno, reply_token, NULL, 0);
		return;
	}
	syslog(LOG_INFO, "capsule_proto: ambient lookup channel installed for "
	    "interactive logins");
	proto_reply(0, reply_token, NULL, 0);
}

static void
handle_delegate_service(const void *payload, uint32_t len,
    uint64_t reply_token)
{
	const struct capsule_service_req *req;
	int error, fd;

	if (!validate_service_req(payload, len, &req, &error)) {
		CAPSULE_PROBE_SERVICE_DELEGATE("", error);
		proto_reply(error, reply_token, NULL, 0);
		return;
	}
	fd = mac_capability_connect_for_delegate(req->name);
	if (fd == -1) {
		error = errno;
		CAPSULE_PROBE_SERVICE_DELEGATE(req->name, error);
		proto_reply(error, reply_token, NULL, 0);
		return;
	}
	CAPSULE_PROBE_SERVICE_DELEGATE(req->name, 0);
	proto_reply(0, reply_token, &fd, 1);
	close(fd);
}

/* Claim/release handlers and sweep are in capsule_proto_claims.c. */

/*
 * Dispatch a single request from the channel.
 * Returns 0 if message processed, -1 on receive error (peer closed).
 */
static int
proto_dispatch_one(void)
{
	struct chan_stamp stamp;
	struct chan_msg m;
	union {
		struct capsule_boot_storage_req storage;
		struct capsule_net_req net;
		struct capsule_vsock_req vsock;
		struct capsule_system_req system;
		struct capsule_service_req service;
		struct capsule_req_hdr hdr;
		/*
		 * A scoped MINT_SYSTEM request (Phase 2) carries an opaque
		 * OID-set payload after the fixed header; size the receive
		 * buffer to the maximum so the payload is never truncated.
		 */
		uint8_t		raw[CAPSULE_MINT_SYSTEM_REQ_MAX];
	} buf;
	uint64_t rx_token, rx_imageid;
	uint32_t op, i, rx_len, rx_nfds;
	int recv_fd = -1;

	if (proto_channel_fd < 0)
		return (-1);
	memset(&m, 0, sizeof(m));
	m.cm_data = proto_rx_payload;
	m.cm_len = sizeof(proto_rx_payload);
	m.cm_fds = proto_rx_fds;
	m.cm_nfds = nitems(proto_rx_fds);
	m.cm_stamp = &stamp;

	/*
	 * Never sleep, whatever the descriptor mode: a deadline already past
	 * (the zero CLOCK_MONOTONIC time) gives ETIMEDOUT on an empty queue.
	 */
	if (chan_recv(proto_channel_fd, &m, CHAN_WAIT, &proto_no_wait) == -1) {
		if (errno == ETIMEDOUT || errno == EAGAIN)
			return (0);
		/*
		 * Any other failure leaves the request unreceived and so
		 * unanswerable: end the channel.  That includes EMFILE and
		 * ENFILE (no slot to install an attached descriptor), where a
		 * SwitchBoard restart is the acceptable outcome.
		 */
		proto_channel_fatal("chan_recv", errno);
		return (-1);
	}
	rx_len = (uint32_t)m.cm_len;
	rx_nfds = m.cm_nfds;
	rx_token = m.cm_token;
	rx_imageid = audit_token_to_imageid(stamp.cs_token);

	/*
	 * Only a request can be answered (SwitchBoard sends nothing else): an
	 * event or a reply is dropped with its descriptors.
	 */
	if ((m.cm_flags & CHAN_RF_REQUEST) == 0) {
		syslog(LOG_WARNING, "capsule_proto: dropping a message that "
		    "is not a request (%u bytes, %u fds)", rx_len, rx_nfds);
		for (i = 0; i < rx_nfds; i++)
			(void)close(proto_rx_fds[i]);
		return (0);
	}

	/*
	 * Keep at most one attached descriptor.  Only
	 * CAPSULE_OP_SET_AMBIENT_LOOKUP (§21) sends one; any other descriptor
	 * is closed rather than leaked.
	 */
	if (rx_nfds > 0)
		recv_fd = proto_rx_fds[0];
	for (i = 1; i < rx_nfds; i++)
		(void)close(proto_rx_fds[i]);

	if (rx_len > sizeof(buf)) {
		syslog(LOG_WARNING, "capsule_proto: oversized message (%u bytes)",
		    rx_len);
		if (recv_fd >= 0)
			(void)close(recv_fd);
		proto_reply(EMSGSIZE, rx_token, NULL, 0);
		return (0);
	}
	if (rx_len < sizeof(uint32_t)) {
		syslog(LOG_WARNING, "capsule_proto: short message (%u bytes)",
		    rx_len);
		if (recv_fd >= 0)
			(void)close(recv_fd);
		proto_reply(EINVAL, rx_token, NULL, 0);
		return (0);
	}
	memcpy(&buf, proto_rx_payload, rx_len);

	/* Image verification — lock to the first sender's image id. */
	if (!imageid_set) {
		switchboard_imageid = rx_imageid;
		imageid_set = true;
	} else if (rx_imageid != switchboard_imageid) {
		syslog(LOG_WARNING,
		    "capsule_proto: image id mismatch (got 0x%jx, expected 0x%jx)",
		    (uintmax_t)rx_imageid,
		    (uintmax_t)switchboard_imageid);
		CAPSULE_PROBE_IPC_IMAGEID_MISMATCH(rx_imageid,
		    switchboard_imageid);
		proto_reply(EACCES, rx_token, NULL, 0);
		if (recv_fd >= 0)
			(void)close(recv_fd);
		return (0);
	}

	memcpy(&op, &buf, sizeof(op));
	dispatch_op = op;
	dispatch_status = 0;
	CAPSULE_PROBE_IPC_RECV(op);

	{
	struct timespec ts_start, ts_end;
	uint64_t dur;

	clock_gettime(CLOCK_MONOTONIC, &ts_start);

	switch (op) {
	case CAPSULE_OP_BOOT_STORAGE:
	case CAPSULE_OP_BOOT_CRYPTO:
		handle_boot_storage(&buf, rx_len, rx_token);
		break;
	case CAPSULE_OP_MINT_NET:
		handle_mint_net(&buf, rx_len, rx_token);
		break;
	case CAPSULE_OP_MINT_VSOCK:
		handle_mint_vsock(&buf, rx_len, rx_token);
		break;
	case CAPSULE_OP_MINT_SYSTEM:
		handle_mint_system(&buf, rx_len, rx_token);
		break;
	case CAPSULE_OP_CREATE_CHANNEL:
		if (rx_len != sizeof(struct capsule_req_hdr))
			proto_reply(EINVAL, rx_token, NULL, 0);
		else
			handle_create_channel(rx_token);
		break;
	case CAPSULE_OP_CREATE_COALITION:
		if (rx_len != sizeof(struct capsule_req_hdr))
			proto_reply(EINVAL, rx_token, NULL, 0);
		else
			handle_create_coalition(rx_token);
		break;
	case CAPSULE_OP_READY:
		if (rx_len != sizeof(struct capsule_req_hdr))
			proto_reply(EINVAL, rx_token, NULL, 0);
		else
			handle_ready(rx_token);
		break;
	case CAPSULE_OP_PING:
		if (rx_len != sizeof(struct capsule_req_hdr))
			proto_reply(EINVAL, rx_token, NULL, 0);
		else
			handle_ping(rx_token);
		break;
	case CAPSULE_OP_SET_AMBIENT_LOOKUP:
		/* Consumes recv_fd (installs or closes it). */
		handle_set_ambient_lookup(rx_len, recv_fd,
		    rx_token);
		recv_fd = -1;
		break;
	case CAPSULE_OP_DELEGATE_SERVICE:
		handle_delegate_service(&buf, rx_len, rx_token);
		break;
	case CAPSULE_OP_CLAIM_NET:
		handle_claim_net(&buf, rx_len, rx_token);
		break;
	case CAPSULE_OP_CLAIM_SYSTEM:
		handle_claim_system(&buf, rx_len, rx_token);
		break;
	case CAPSULE_OP_CLAIM_VSOCK:
		handle_claim_vsock(&buf, rx_len, rx_token);
		break;
	case CAPSULE_OP_RELEASE_NET:
		handle_release_net(&buf, rx_len, rx_token);
		break;
	case CAPSULE_OP_RELEASE_SYSTEM:
		handle_release_system(&buf, rx_len, rx_token);
		break;
	case CAPSULE_OP_RELEASE_VSOCK:
		handle_release_vsock(&buf, rx_len, rx_token);
		break;
	case CAPSULE_OP_LIFECYCLE:
		handle_lifecycle(&buf, rx_len, rx_token);
		break;
	case CAPSULE_OP_RELOAD:
		handle_reload(&buf, rx_len, rx_token);
		break;
	default:
		syslog(LOG_WARNING, "capsule_proto: unknown op %u", op);
		proto_reply(ENOTSUP, rx_token, NULL, 0);
		break;
	}

	clock_gettime(CLOCK_MONOTONIC, &ts_end);
	dur = (uint64_t)(ts_end.tv_sec - ts_start.tv_sec) * 1000000000ULL +
	    (uint64_t)(ts_end.tv_nsec - ts_start.tv_nsec);
	CAPSULE_PROBE_IPC_DISPATCH_DONE(op, dispatch_status, dur);
	}

	/* Close any descriptor an op did not consume (only §21 sends one). */
	if (recv_fd >= 0)
		(void)close(recv_fd);

	return (0);
}

/*
 * Called from the event loop when EVFILT_READ fires on the channel fd.
 * Processes one message per call; kqueue re-fires if more are queued.
 */
int
capsule_proto_dispatch(void)
{

	return (proto_dispatch_one());
}

/*
 * Initialize the protocol handler.
 * channel_fd is capsule's end of the channel to switchboard.
 */
void
capsule_proto_init(int channel_fd)
{
	int flags;

	proto_channel_fd = channel_fd;
	/*
	 * Non-blocking: a reply that cannot be queued (the reply to an
	 * asynchronous request needs room in SwitchBoard's bound) fails at
	 * once, and proto_reply() ends the channel rather than putting PID 1
	 * to sleep on SwitchBoard.
	 */
	flags = fcntl(channel_fd, F_GETFL);
	if (flags == -1 ||
	    fcntl(channel_fd, F_SETFL, flags | O_NONBLOCK) == -1)
		syslog(LOG_WARNING, "capsule_proto: O_NONBLOCK: %m");
	switchboard_ready = false;
	imageid_set = false;
}

/*
 * Reset state when switchboard exits (before restart).
 */
void
capsule_proto_reset(void)
{

	/* The caller already closed the fd; prevent stale ioctl use. */
	proto_channel_fd = -1;
	sweep_dynamic_claims();
	switchboard_ready = false;
	imageid_set = false;
}

bool
capsule_proto_is_ready(void)
{

	return (switchboard_ready);
}

int
capsule_proto_fd(void)
{

	return (proto_channel_fd);
}
