/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

#ifndef _NETWORKCMP_PROTOCOL_H_
#define	_NETWORKCMP_PROTOCOL_H_

#include <sys/types.h>

#include <stdint.h>

#define	NETWORKCMP_MAGIC		0x4e434d50U	/* "NCMP" */
#define	NETWORKCMP_INTERFACE		"system.Network"
/* Same protocol; resolvable only with the system.network.admin attribute. */
#define	NETWORKCMP_ADMIN_INTERFACE	"system.Network.Admin"
/*
 * The pf(4) state-export endpoint (bsd.network.v1 NetworkPf); resolvable
 * only with the system.network.pf.read attribute.
 */
#define	NETWORKCMP_PF_INTERFACE		"system.Network.PF"
/* Fabric endpoint: admitted only to a configured unit's launched main. */
#define	NETWORKCMP_FABRIC_INTERFACE	"system.Network.Fabric"
#define	NETWORKCMP_MAX_MESSAGE		2048
#define	NETWORKCMP_NAME_MAX		253
#define	NETWORKCMP_SERVICE_MAX		32
#define	NETWORKCMP_CANONNAME_MAX	253
#define	NETWORKCMP_RESOLVE_MAX_RESULTS	32
/* Default per-label resolve ceiling granted when the `resolve` dimension is on. */
#define	NETWORKCMP_RESOLVE_DEFAULT_RESULTS	16

#define	NETWORKCMP_MSG_F_MASK		0U

#define	NETWORKCMP_FEATURE_TCP		0x00000001U
#define	NETWORKCMP_FEATURE_UDP		0x00000002U
#define	NETWORKCMP_FEATURE_IPV6		0x00000004U
#define	NETWORKCMP_FEATURE_DNS		0x00000008U
#define	NETWORKCMP_FEATURE_LISTEN	0x00000010U

/* system.Network.Fabric bsd:2 protocol-info feature bits. */
#define	NETWORKCMP_FABRIC_FEATURE_VLAN		0x00000001U
#define	NETWORKCMP_FABRIC_FEATURE_FLAT		0x00000002U
#define	NETWORKCMP_FABRIC_FEATURE_LOCAL		0x00000004U
#define	NETWORKCMP_FABRIC_FEATURE_MAC_SPOOF	0x00000008U
#define	NETWORKCMP_FABRIC_FEATURE_ARP_SPA		0x00000010U
#define	NETWORKCMP_FABRIC_FEATURE_MIGRATION	0x00000020U

#define	NETWORKCMP_FABRIC_MIGRATION_NONE	0U
#define	NETWORKCMP_FABRIC_MIGRATION_DEST	1U

#define	NETWORKCMP_RESOLVE_F_PASSIVE		0x00000001U
#define	NETWORKCMP_RESOLVE_F_CANONNAME		0x00000002U
#define	NETWORKCMP_RESOLVE_F_NUMERIC_HOST	0x00000004U
#define	NETWORKCMP_RESOLVE_F_NUMERIC_SERVICE	0x00000008U
/*
 * Address-selection flags (RFC 3493).  ADDRCONFIG retains its wire value
 * but requests using it are rejected with EOPNOTSUPP;
 * V4MAPPED and ALL are honored: an AF_INET6 resolve may return IPv4-mapped
 * IPv6 results, and with ALL both native AAAA and mapped A are returned.
 */
#define	NETWORKCMP_RESOLVE_F_ADDRCONFIG		0x00000010U
#define	NETWORKCMP_RESOLVE_F_V4MAPPED		0x00000020U
#define	NETWORKCMP_RESOLVE_F_ALL		0x00000040U
#define	NETWORKCMP_RESOLVE_F_MASK		0x0000007fU

/*
 * The protocol is a connection broker.  RESOLVE performs a bounded
 * getaddrinfo under policy and returns address results as data; CONNECT and
 * UDP perform a real socket()+connect() under policy and hand the connected,
 * rights-limited descriptor back over the session channel via SCM_RIGHTS.
 * The client owns all subsequent I/O on that descriptor.  There is no data
 * proxying and no emulated socket handle.
 *
 * Protocol space is deliberately reserved for future userspace networking
 * (listeners, protocol stacks, virtual interfaces); none of it is implemented
 * by this protocol.
 */
enum networkcmp_opcode {
	NETWORKCMP_OP_HELLO = 1,
	NETWORKCMP_OP_RESOLVE,
	NETWORKCMP_OP_CONNECT,
	NETWORKCMP_OP_UDP,
	NETWORKCMP_OP_LISTEN,
	/*
	 * system.Network.PF OpenStates: a DTrace probe argument only.  It was
	 * never a record opcode; the record validators still end at LISTEN.
	 */
	NETWORKCMP_OP_PF_STATES
};

enum networkcmp_family {
	NETWORKCMP_AF_UNSPEC = 0,
	NETWORKCMP_AF_INET4 = 1,
	NETWORKCMP_AF_INET6 = 2
};

enum networkcmp_socket_type {
	NETWORKCMP_SOCK_ANY = 0,
	NETWORKCMP_SOCK_STREAM = 1,
	NETWORKCMP_SOCK_DGRAM = 2
};

enum networkcmp_message_role {
	NETWORKCMP_MESSAGE_REQUEST = 1,
	NETWORKCMP_MESSAGE_REPLY,
	NETWORKCMP_MESSAGE_EVENT
};

struct networkcmp_msg {
	uint32_t	magic;
	uint32_t	opcode;
	uint32_t	flags;
	int32_t		status;
} __attribute__((aligned(8)));

_Static_assert(sizeof(struct networkcmp_msg) == 16,
    "networkcmp message header ABI");

struct networkcmp_endpoint {
	uint8_t		family;
	uint8_t		prefix;
	uint16_t	port;		/* host byte order */
	uint32_t	scope_id;
	uint8_t		address[16];
};

struct networkcmp_hello {
	uint32_t	features;
	uint32_t	reserved;
};

struct networkcmp_hello_reply {
	uint32_t	features;
	uint32_t	max_resolve_results;
	uint32_t	reserved;
};

/*
 * CONNECT and UDP carry a single fully-specified destination endpoint.  A
 * successful reply carries no payload; the connected descriptor is delivered
 * out of band via SCM_RIGHTS and the status field conveys the connect result.
 *
 * timeout_ms bounds a TCP CONNECT: the broker connects non-blocking and, if the
 * handshake has not completed within the deadline, closes the socket and fails
 * the request with ETIMEDOUT rather than stalling the session on an
 * unresponsive host.  0 selects the historical fully-blocking connect (kernel
 * default timeout).  UDP ignores the field — a UDP "connect" only assigns the
 * peer and never blocks.  reserved must be zero.
 */
struct networkcmp_connect_request {
	struct networkcmp_endpoint endpoint;
	uint32_t	timeout_ms;
	uint32_t	reserved;
};

/*
 * LISTEN asks bsdnetwork to bind+listen a TCP socket on the loopback address and
 * delivers the listening descriptor (narrowed to accept + the accepted-connection
 * rights) out of band via SCM_RIGHTS.  The caller accept(2)s on it directly
 * (capability-mode legal); accepted connections inherit the delivered rights.
 * The port is OS-assigned (an ephemeral loopback port), so every listener gets a
 * unique port no other label can predict or bind -- the daemon owns binding and
 * hands the socket only to the requester.  The reply carries the concrete port
 * so the caller can advertise it.  backlog 0 selects SOMAXCONN.  reserved zero.
 */
struct networkcmp_listen_request {
	uint16_t	backlog;
	uint16_t	reserved0;
	uint32_t	reserved1;
};

struct networkcmp_listen_reply {
	uint16_t	port;		/* concrete port bound (host byte order) */
	uint16_t	reserved0;
	uint32_t	reserved1;
};

/*
 * The host and service strings follow this structure, without terminators.
 * Either string may be empty, but not both.  Results are bounded by both the
 * request and NETWORKCMP_RESOLVE_MAX_RESULTS.
 */
struct networkcmp_resolve_request {
	uint32_t	host_length;
	uint32_t	service_length;
	uint32_t	family;
	uint32_t	socket_type;
	uint32_t	flags;
	uint32_t	max_results;
};

struct networkcmp_resolve_reply {
	uint32_t	result_count;
	uint32_t	canonname_length;
	uint32_t	ttl_seconds;
	uint32_t	reserved;
	/* result_count entries, then canonname_length bytes, follow. */
};

struct networkcmp_resolve_result {
	struct networkcmp_endpoint endpoint;
	uint32_t	socket_type;
	uint32_t	protocol;
};

#endif /* !_NETWORKCMP_PROTOCOL_H_ */
