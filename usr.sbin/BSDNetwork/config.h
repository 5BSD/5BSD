/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

#ifndef _NETWORKCMP_CONFIG_H_
#define	_NETWORKCMP_CONFIG_H_

#include <sys/types.h>
#include <sys/param.h>
#include <net/if.h>
#include <stdbool.h>
#include <stddef.h>

#include "policy.h"

/*
 * Per-client (per-LABEL) network policy configuration (N1).  Like the sibling
 * providers (bsdnotify's clients{}, traced's allow-list, bsdfilesystem's open_paths),
 * the provider owns its own policy table, keyed by the unforgeable switchboard
 * manifest label; switchboard itself stays policy-free and identity.rights is
 * consulted only for the SERVICE_RIGHTS_ADMIN bypass.
 *
 * The table is required at startup and is read through the delivered Config
 * directory descriptor, including for launches already in capability mode:
 *
 *	default {
 *		resolve = true; connect = true; udp = true;
 *		inet4 = true; inet6 = true; internal = false;
 *	}
 *	clients {
 *		"some.label" { connect = false; }
 *	}
 *
 * `default` applies to any label without a clients{} entry.  A clients{} entry
 * names only the dimensions it overrides; unnamed dimensions inherit from
 * default. Unknown/duplicate/NUL-aliased keys, external includes and invalid
 * types reject the entire input. stack/pf_stack are explicit clients-only
 * grants, separate from the inherited socket policy. Budget fields are
 * stack_max, pf_stack_per_session, clients.<label>.pf_states_max, and
 * fabric.{enabled,threads,pf_host_reserve}.
 * Fabric also accepts roles, physnets, stack_bridge, max_networks,
 * max_ports, journal_per_client and state. Runtime support and delivered
 * descriptors are checked separately before serving. Production startup refuses unavailable or
 * rejected policy; it cannot silently restore outbound grants.
 */

#define	NETWORKCMP_CONFIG_NAME		"bsdnetwork.conf"
#define	NETWORKCMP_CONFIG_LABEL_MAX	63	/* service_identity label - NUL */
#define	NETWORKCMP_CONFIG_CLIENT_MAX	256
#define	NETWORKCMP_CONFIG_FILE_MAX	(64 * 1024)

/* Initial limits from the accepted section 7.5 configuration example. */
#define NETWORKCMP_STACK_MAX_DEFAULT 4
#define NETWORKCMP_PF_SESSION_DEFAULT 4
#define NETWORKCMP_PF_HOST_RESERVE_DEFAULT 64
#define NETWORKCMP_FABRIC_NETWORKS_DEFAULT 256
#define NETWORKCMP_FABRIC_PORTS_DEFAULT 1024

/* FabricPhysnet and GetProtocolInfo wire bounds (networkcmp.fidl). */
#define NETWORKCMP_CONFIG_PHYSNET_MAX 16
#define NETWORKCMP_CONFIG_PHYSNET_NAME_MAX 31

enum networkcmp_fabric_role {
	NETWORKCMP_FABRIC_ROLE_NONE,
	NETWORKCMP_FABRIC_ROLE_AGENT,
	NETWORKCMP_FABRIC_ROLE_COMPUTE,
	NETWORKCMP_FABRIC_ROLE_HYPERVISOR
};
struct networkcmp_config_role {
	char label[NETWORKCMP_CONFIG_LABEL_MAX + 1];
	enum networkcmp_fabric_role role;
};
struct networkcmp_config_physnet {
	char name[NETWORKCMP_CONFIG_PHYSNET_NAME_MAX + 1];
	char interface[IFNAMSIZ];
	char flat_bridge[IFNAMSIZ];
	uint16_t vlan_lo, vlan_hi;
};

struct networkcmp_config_client {
	char				label[NETWORKCMP_CONFIG_LABEL_MAX + 1];
	struct networkcmp_policy	policy;
	bool stack, pf_stack; /* Explicit label grants; never inherited. */
	uint32_t pf_states_max; /* Explicit OpenStates reservation; never inherited. */
	bool pf_states_configured; /* Even explicit zero needs runtime support. */
};

struct networkcmp_config {
	/* Applies to any label without a clients{} entry. */
	struct networkcmp_policy	default_policy;
	struct networkcmp_config_client	clients[NETWORKCMP_CONFIG_CLIENT_MAX];
	size_t				nclients;
	uint32_t stack_max, pf_stack_per_session;
	uint32_t fabric_threads, pf_host_reserve;
	bool fabric_enabled;
	uint32_t max_networks, max_ports;
	uint32_t journal_per_client; /* Defaults to the resolved max_ports; explicit override is positive. */
	char stack_bridge[IFNAMSIZ];
	char fabric_state[MAXPATHLEN]; /* Storage opened through BSDFilesystem. */
	struct networkcmp_config_role roles[NETWORKCMP_CONFIG_CLIENT_MAX];
	size_t nroles;
	struct networkcmp_config_physnet physnets[NETWORKCMP_CONFIG_PHYSNET_MAX];
	size_t nphysnets;
};

/*
 * The compiled-in configuration: no per-label entries, and a default policy
 * equal to the historical non-admin grant (resolve/connect/udp over v4+v6
 * permitted, internal destinations denied).
 */
void	networkcmp_config_defaults(struct networkcmp_config *);

/*
 * Parse a configuration text into *config.  Strict: on any schema violation
 * (unknown key, wrong type, invalid or duplicate label, too many entries) the
 * whole text is rejected, -1 is returned, and *config is cleared so normal
 * sessions receive no grants. Callers must handle the error before serving.
 */
int	networkcmp_config_parse(const char *, struct networkcmp_config *);

/*
 * Load the configuration from a file, with the same open-time hardening as the
 * sibling providers (O_NOFOLLOW, regular file, trusted owner, not group/other
 * writable, size cap). This optional-path API accepts an absent file as an
 * explicit request for defaults. Every other failure clears *config and
 * returns -1. Production startup uses the required delivered-fd path instead.
 */
int	networkcmp_config_load(struct networkcmp_config *, const char *);

/*
 * As networkcmp_config_load(), but from an already-open descriptor (which it
 * takes ownership of and closes). Reads from offset zero, rejects observed
 * length/metadata changes, and applies a fully validated candidate. Used with
 * service_config_open(3) so the
 * config is read via the switchboard-delivered Config directory descriptor,
 * needing no path lookup under capability mode.
 */
int	networkcmp_config_load_fd(struct networkcmp_config *, int fd);

/*
 * The policy for a label: its clients{} entry if listed, else the default.
 * *listed (optional) reports which.  Never returns NULL for a valid config.
 */
const struct networkcmp_policy *networkcmp_config_lookup(
	    const struct networkcmp_config *, const char *, bool *listed);

/*
 * Resolve the immutable session policy: SERVICE_RIGHTS_ADMIN bypasses the
 * table and receives the full policy (including internal reach); every other
 * session receives its label's config policy.  *source (optional) names the
 * decision origin: "admin", "label", or "default".
 */
int	networkcmp_config_session_policy(const struct networkcmp_config *,
	    const char *label, service_rights_t rights,
	    struct networkcmp_policy *, const char **source);

/*
 * Validate the reservation against current kernel limits. Config threads=0
 * resolves to ncpus. Explicit pf_stack labels reserve stack units, and each
 * explicit pf_states_max adds its OpenStates allowance independently.
 * Return 0 or an errno; output is unchanged on failure. The caller must
 * revalidate if the host bound changes; this is not live-stack accounting.
 */
int networkcmp_config_pf_budget(const struct networkcmp_config *,
    uint64_t units, uint64_t bound_units_max, uint32_t ncpus,
    uint64_t *reserved);
/* Refuse Stack/Fabric or explicit OpenStates quota policy until enforced. */
int networkcmp_config_runtime_supported(const struct networkcmp_config *);

/* Configuration lookup only: a matching label does not authenticate a caller.
 * Admission must also verify launch-main identity and bind every request to
 * that process's stamped uniqueid/execgen before applying this role.
 */
enum networkcmp_fabric_role networkcmp_config_fabric_role(
    const struct networkcmp_config *, const char *label);
const struct networkcmp_config_physnet *networkcmp_config_physnet(
    const struct networkcmp_config *, const char *name);

#endif
