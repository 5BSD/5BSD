/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

#ifndef _NETWORKCMP_H_
#define	_NETWORKCMP_H_

#include <sys/types.h>
#include <sys/socket.h>

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#include "networkcmp_protocol.h"

/* bsd.network.v1 Network wire major (networkcmp.fidl). */
#define	NETWORKCMP_WIRE_VERSION	1

struct addrinfo;
struct networkcmp_client;
struct networkcmp_fabric_client;

#define	NETWORKCMP_FABRIC_PHYSNETS_MAX	16
struct networkcmp_fabric_physnet {
	char		name[32];
	uint16_t	vlan_min;
	uint16_t	vlan_max;
};
struct networkcmp_fabric_info {
	uint32_t	features;
	size_t		nphysnets;
	struct networkcmp_fabric_physnet physnets[
	    NETWORKCMP_FABRIC_PHYSNETS_MAX];
};
enum networkcmp_fabric_port_state {
	NETWORKCMP_FABRIC_PORT_QUARANTINED = 1,
	NETWORKCMP_FABRIC_PORT_BOUND = 2,
	NETWORKCMP_FABRIC_PORT_FAILED = 3
};
struct networkcmp_fabric_port {
	enum networkcmp_fabric_port_state state;
	uint64_t	plug_gen;
	uint64_t	binding_gen;
	uint64_t	port_gen;
	int		error; /* positive errno only when state is FAILED */
};
#define NETWORKCMP_FABRIC_EVENTS_MAX 64
enum networkcmp_fabric_event_kind {
	NETWORKCMP_FABRIC_EVENT_PORT_PLUGGED = 1,
	NETWORKCMP_FABRIC_EVENT_PORT_UNPLUGGED = 2,
	NETWORKCMP_FABRIC_EVENT_PORT_DATA_OPENED = 3,
	NETWORKCMP_FABRIC_EVENT_PORT_DATA_CLOSED = 4,
	NETWORKCMP_FABRIC_EVENT_PORT_FAILED = 5,
	NETWORKCMP_FABRIC_EVENT_NETWORK_FAILED = 6,
	NETWORKCMP_FABRIC_EVENT_RECONCILED = 7,
	NETWORKCMP_FABRIC_EVENT_PORT_BOUND = 8
};
struct networkcmp_fabric_event {
	uint64_t	sequence;
	uint64_t	actor_imageid; /* audit_token(3) image ID */
	enum networkcmp_fabric_event_kind kind;
	char		port_id[37];
	char		net_id[37];
	uint64_t	plug_gen;
	uint64_t	binding_gen;
	uint64_t	port_gen;
	int		error;
};

enum networkcmp_fabric_network_type {
	NETWORKCMP_FABRIC_NETWORK_FLAT = 1,
	NETWORKCMP_FABRIC_NETWORK_VLAN = 2,
	NETWORKCMP_FABRIC_NETWORK_LOCAL = 3
};
enum networkcmp_fabric_isolation {
	NETWORKCMP_FABRIC_ISOLATION_VNET = 1,
	NETWORKCMP_FABRIC_ISOLATION_RDOMAIN = 2
};
#define NETWORKCMP_FABRIC_SNAPSHOT_PAGE_MAX 16
struct networkcmp_fabric_snapshot_network {
	char net_id[37];
	uint64_t net_gen;
	enum networkcmp_fabric_network_type type;
	char physnet[32];
	uint16_t segmentation_id;
	uint16_t mtu;
	enum networkcmp_fabric_isolation isolation;
	int error;
};
enum networkcmp_fabric_snapshot_port_state {
	NETWORKCMP_FABRIC_SNAPSHOT_EXPECTED = 0,
	NETWORKCMP_FABRIC_SNAPSHOT_QUARANTINED = 1,
	NETWORKCMP_FABRIC_SNAPSHOT_BOUND = 2,
	NETWORKCMP_FABRIC_SNAPSHOT_FAILED = 3
};
struct networkcmp_fabric_snapshot_port {
	char port_id[37];
	char net_id[37];
	char instance_uuid[37];
	enum networkcmp_fabric_snapshot_port_state state;
	uint64_t plug_gen;
	uint64_t binding_gen;
	uint64_t port_gen;
	int error;
};
struct networkcmp_fabric_snapshot {
	uint64_t snapshot_id;
	uint64_t high_watermark;
	size_t nnetworks;
	size_t nports;
	struct networkcmp_fabric_snapshot_network *networks;
	struct networkcmp_fabric_snapshot_port *ports;
};

#define NETWORKCMP_FABRIC_REMOTE_PREFIXES_MAX 256
#define NETWORKCMP_FABRIC_FIXED_IPS_MAX 64
#define NETWORKCMP_FABRIC_ALLOWED_PAIRS_MAX 64
#define NETWORKCMP_FABRIC_SECURITY_RULES_MAX 256
struct networkcmp_fabric_ip_address {
	uint8_t	family; /* 1 = IPv4, 2 = IPv6 */
	uint8_t	prefix;
	uint8_t	address[16];
};
struct networkcmp_fabric_allowed_pair {
	struct networkcmp_fabric_ip_address address;
	char	mac[18];
};
enum networkcmp_fabric_security_direction {
	NETWORKCMP_FABRIC_INGRESS = 1,
	NETWORKCMP_FABRIC_EGRESS = 2
};
enum networkcmp_fabric_ethertype {
	NETWORKCMP_FABRIC_IPV4 = 1,
	NETWORKCMP_FABRIC_IPV6 = 2
};
enum networkcmp_fabric_port_role {
	NETWORKCMP_FABRIC_PORT_ACTIVE = 1,
	NETWORKCMP_FABRIC_PORT_STANDBY = 2
};
struct networkcmp_fabric_security_rule {
	uint8_t direction;
	uint8_t ethertype;
	uint8_t protocol;
	uint16_t port_min;
	uint16_t port_max;
	char remote_prefix[65];
	char remote_group_id[37];
};
struct networkcmp_fabric_port_policy {
	char mac[18];
	const struct networkcmp_fabric_ip_address *fixed_ips;
	size_t nfixed_ips;
	const struct networkcmp_fabric_allowed_pair *allowed_pairs;
	size_t nallowed_pairs;
	const struct networkcmp_fabric_security_rule *security_rules;
	size_t nsecurity_rules;
	bool port_security;
	enum networkcmp_fabric_port_role role;
	bool admin_up;
};

/*
 * The network broker returns real, rights-limited, connected socket
 * descriptors.  A CONNECT or UDP call hands back a descriptor received via
 * SCM_RIGHTS; the caller owns all subsequent I/O (read/write/recv/send,
 * shutdown, get/setsockopt, and O_NONBLOCK through fcntl) on that descriptor.
 * The descriptor cannot bind, listen, accept, reconnect, or be re-sent.  The
 * broker never proxies application data.
 */

__BEGIN_DECLS

/* Complete capture only: failure leaves *out unchanged. Limits bound allocation.
 * No other call on this client interleaves between pages. Free with the paired
 * function. Resume Watch from high_watermark; ESTALE requires a fresh capture. */
int networkcmp_fabric_snapshot(struct networkcmp_fabric_client *,
    size_t max_networks, size_t max_ports, struct networkcmp_fabric_snapshot **out);
void networkcmp_fabric_snapshot_free(struct networkcmp_fabric_snapshot *);


int	networkcmp_client_open(struct networkcmp_client **client);
int	networkcmp_client_open_admin(struct networkcmp_client **client);
int	networkcmp_fabric_client_open(struct networkcmp_fabric_client **client);
void	networkcmp_fabric_client_close(struct networkcmp_fabric_client *client);
const struct networkcmp_hello_reply *
	networkcmp_client_limits(const struct networkcmp_client *client);
const struct networkcmp_fabric_info *
	networkcmp_fabric_client_info(const struct networkcmp_fabric_client *client);
void	networkcmp_client_close(struct networkcmp_client *client);
int	networkcmp_hello(struct networkcmp_client *,
	    struct networkcmp_hello_reply *reply);
/*
 * Policy-check and open a connected TCP socket to the destination address,
 * returning the connected descriptor in *out_fd on success.
 */
int	networkcmp_connect(struct networkcmp_client *,
	    const struct sockaddr *address, socklen_t address_length,
	    int *out_fd);
/*
 * As networkcmp_connect(), but bound the TCP handshake by timeout_ms: if the
 * connect does not complete within the deadline the broker fails the request
 * with ETIMEDOUT and delivers no descriptor.  timeout_ms == 0 is identical to
 * networkcmp_connect() (fully-blocking connect with the kernel default).
 */
int	networkcmp_connect_ex(struct networkcmp_client *,
	    const struct sockaddr *address, socklen_t address_length,
	    uint32_t timeout_ms, int *out_fd);
/*
 * Bind+listen a TCP socket on an OS-assigned loopback port and return the
 * narrowed listening descriptor in *out_fd; the concrete port bound is stored in
 * *port_out (for the caller to advertise).  The caller accept(2)s on the fd
 * itself (capability-mode legal); accepted connections inherit its rights.
 * backlog 0 selects SOMAXCONN.  Requires the label's `listen` policy.
 */
int	networkcmp_listen(struct networkcmp_client *, uint16_t backlog,
	    uint16_t *port_out, int *out_fd);
/*
 * Policy-check and open a connected UDP socket bound to the peer address,
 * returning the connected descriptor in *out_fd on success.  The datagram
 * socket accepts only send/recv to that peer.
 */
int	networkcmp_udp(struct networkcmp_client *,
	    const struct sockaddr *peer, socklen_t peer_length, int *out_fd);
int	networkcmp_resolve(struct networkcmp_client *, const char *host,
	    const char *service,
	    uint32_t family, uint32_t socket_type, uint32_t flags,
	    struct networkcmp_resolve_result *results, size_t *nresults,
	    char *canonname, size_t canonname_size, uint32_t *ttl_seconds);
int	networkcmp_getaddrinfo(struct networkcmp_client *, const char *host,
	    const char *service,
	    const struct addrinfo *hints, struct addrinfo **result);
/* Release only lists returned by networkcmp_getaddrinfo(). */
void	networkcmp_freeaddrinfo(struct addrinfo *result);

/*
 * system.Network.PF (NETWORKCMP_PF_INTERFACE; the caller's software identity
 * must hold system.network.pf.read): one short session that returns, in
 * *out_fd, a pf(4) descriptor reporting the state table of the caller's own
 * vnet.  The descriptor carries exactly CAP_READ, CAP_FSTAT and CAP_IOCTL,
 * admits only DIOCGETSTATES (struct pfioc_states of struct pfsync_state,
 * <net/pfvar.h>), no fcntls, and cannot be transferred again; the library
 * refuses anything else with EPROTO.  Independent of the process client:
 * each call opens and closes its own session.  Returns 0, or -1 with errno
 * (ENOENT when the endpoint is not resolvable for this identity, the
 * provider's errno for a refused or failed open).
 */
int	networkcmp_pf_open(int *out_fd);

/*
 * The process client must have been opened with
 * networkcmp_fabric_client_open().
 */
int	networkcmp_fabric_plug_port(struct networkcmp_fabric_client *,
	    uint64_t request_id,
	    const char *port_id, const char *instance_uuid, const char *mac,
	    uint8_t migration, uint64_t *plug_gen, char devname[16]);
int	networkcmp_fabric_unplug_port(struct networkcmp_fabric_client *,
	    uint64_t request_id, const char *port_id, uint64_t plug_gen);
int	networkcmp_fabric_get_port(struct networkcmp_fabric_client *,
	    uint64_t request_id, const char *port_id,
	    struct networkcmp_fabric_port *port);
int	networkcmp_fabric_watch(struct networkcmp_fabric_client *,
	    uint64_t after_sequence, uint32_t timeout_ms, size_t max_events,
	    struct networkcmp_fabric_event *events, size_t *nevents,
	    uint64_t *high_watermark);
int	networkcmp_fabric_open_port_data(struct networkcmp_fabric_client *,
	    uint64_t request_id, const char *instance_uuid, const char *port_id,
	    uint64_t plug_gen, int *out_fd);

int	networkcmp_fabric_ensure_network(struct networkcmp_fabric_client *,
	    uint64_t request_id, const char *net_id,
	    enum networkcmp_fabric_network_type type, const char *physnet,
	    uint16_t segmentation_id, uint16_t mtu,
	    enum networkcmp_fabric_isolation isolation, uint64_t *net_gen);
int	networkcmp_fabric_delete_network(struct networkcmp_fabric_client *,
	    uint64_t request_id, const char *net_id, uint64_t net_gen);
int	networkcmp_fabric_unbind_port(struct networkcmp_fabric_client *,
	    uint64_t request_id, const char *port_id, uint64_t port_gen);
int	networkcmp_fabric_update_remote_group(struct networkcmp_fabric_client *,
	    uint64_t request_id, const char *group_id,
	    const struct networkcmp_fabric_ip_address *prefixes, size_t nprefixes);
int	networkcmp_fabric_bind_port(struct networkcmp_fabric_client *,
	    uint64_t request_id, const char *port_id, const char *net_id,
	    uint64_t binding_gen, const struct networkcmp_fabric_port_policy *,
	    uint64_t *port_gen);
int	networkcmp_fabric_update_port_policy(struct networkcmp_fabric_client *,
	    uint64_t request_id, const char *port_id, uint64_t port_gen,
	    const struct networkcmp_fabric_port_policy *, uint64_t *new_port_gen);

__END_DECLS

#endif /* !_NETWORKCMP_H_ */
