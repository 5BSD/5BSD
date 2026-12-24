/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

#include <sys/param.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <ucl.h>

#include "config.h"
#include "fabric_budget.h"

void
networkcmp_config_defaults(struct networkcmp_config *config)
{

	memset(config, 0, sizeof(*config));
	config->stack_max = NETWORKCMP_STACK_MAX_DEFAULT;
	config->pf_stack_per_session = NETWORKCMP_PF_SESSION_DEFAULT;
	config->pf_host_reserve = NETWORKCMP_PF_HOST_RESERVE_DEFAULT;
	config->max_networks = NETWORKCMP_FABRIC_NETWORKS_DEFAULT;
	config->max_ports = NETWORKCMP_FABRIC_PORTS_DEFAULT;
	config->journal_per_client = config->max_ports;
	/*
	 * The historical effective non-admin grant: outbound resolve, TCP
	 * connect, and connected UDP over both address families, internal
	 * destination ranges denied (the N2 SSRF default stands).
	 */
	config->default_policy.ipv4 = true;
	config->default_policy.ipv6 = true;
	config->default_policy.allow_connect = true;
	config->default_policy.allow_udp = true;
	config->default_policy.resolve = true;
	config->default_policy.allow_internal = false;
	config->default_policy.max_results = NETWORKCMP_RESOLVE_DEFAULT_RESULTS;
}

static bool
valid_client_label(const char *label, size_t length)
{
	size_t i;
	unsigned char character;

	if (label == NULL || length == 0 ||
	    length > NETWORKCMP_CONFIG_LABEL_MAX)
		return (false);
	for (i = 0; i < length; i++) {
		character = (unsigned char)label[i];
		if (!((character >= 'a' && character <= 'z') ||
		    (character >= 'A' && character <= 'Z') ||
		    (character >= '0' && character <= '9') ||
		    character == '.' || character == '_' ||
		    character == '-' || character == '/'))
			return (false);
	}
	return (true);
}

static int config_u32(const ucl_object_t *, uint32_t, uint32_t *);

/*
 * Apply one policy object onto *policy, which arrives holding the values it
 * inherits (the default policy for a clients{} entry; the compiled-in default
 * for the default{} block itself).  The schema is closed: every key must be
 * one of the known policy dimensions. Socket and stack dimensions are boolean;
 * explicit clients may also reserve a nonnegative OpenStates count.
 */
static int
parse_policy_object(const ucl_object_t *object,
    struct networkcmp_policy *policy, struct networkcmp_config_client *client)
{
	static const struct {
		const char	*key;
		size_t		 offset;
	} dimensions[] = {
		{ "resolve",	offsetof(struct networkcmp_policy, resolve) },
		{ "connect",	offsetof(struct networkcmp_policy,
				    allow_connect) },
		{ "udp",	offsetof(struct networkcmp_policy, allow_udp) },
		{ "inet4",	offsetof(struct networkcmp_policy, ipv4) },
		{ "inet6",	offsetof(struct networkcmp_policy, ipv6) },
		{ "internal",	offsetof(struct networkcmp_policy,
				    allow_internal) },
		{ "listen",	offsetof(struct networkcmp_policy,
				    allow_listen) },
	};
	const ucl_object_t *entry;
	ucl_object_iter_t iterator;
	const char *key;
	size_t i;

	if (ucl_object_type(object) != UCL_OBJECT) {
		errno = EINVAL;
		return (-1);
	}
	iterator = NULL;
	while ((entry = ucl_object_iterate(object, &iterator, true)) != NULL) {
		key = ucl_object_key(entry);
		/* A chained value means the key appears more than once. */
		if (key == NULL || strlen(key) != entry->keylen ||
		    entry->next != NULL) {
			errno = EINVAL;
			return (-1);
		}
		if (client != NULL && strcmp(key, "pf_states_max") == 0) {
			if (config_u32(entry, 0, &client->pf_states_max) == -1)
				return (-1);
			client->pf_states_configured = true;
			continue;
		}
		if (client != NULL && (strcmp(key, "stack") == 0 ||
		    strcmp(key, "pf_stack") == 0)) {
			if (ucl_object_type(entry) != UCL_BOOLEAN)
				return (errno = EINVAL, -1);
			if (strcmp(key, "stack") == 0)
				client->stack = ucl_object_toboolean(entry);
			else
				client->pf_stack = ucl_object_toboolean(entry);
			continue;
		}
		for (i = 0; i < nitems(dimensions); i++)
			if (strcmp(key, dimensions[i].key) == 0)
				break;
		if (i == nitems(dimensions) ||
		    ucl_object_type(entry) != UCL_BOOLEAN) {
			errno = EINVAL;
			return (-1);
		}
		*(bool *)(void *)((char *)policy + dimensions[i].offset) =
		    ucl_object_toboolean(entry);
	}
	/* The resolve result ceiling follows the resolve dimension. */
	policy->max_results = policy->resolve ?
	    NETWORKCMP_RESOLVE_DEFAULT_RESULTS : 0;
	return (0);
}

/* UCL integers only: booleans, strings, fractions and overflow refuse. */
static int
config_u32(const ucl_object_t *value, uint32_t minimum, uint32_t *out)
{
	int64_t number;

	if (ucl_object_type(value) != UCL_INT)
		return (errno = EINVAL, -1);
	number = ucl_object_toint(value);
	if (number < minimum || (uint64_t)number > UINT32_MAX)
		return (errno = EINVAL, -1);
	*out = (uint32_t)number;
	return (0);
}

static int
config_string(const ucl_object_t *object, char *out, size_t capacity)
{
	const char *value;
	size_t length;

	if (ucl_object_type(object) != UCL_STRING)
		return (errno = EINVAL, -1);
	value = ucl_object_tolstring(object, &length);
	if (value == NULL || length == 0 || length >= capacity ||
	    memchr(value, '\0', length) != NULL)
		return (errno = EINVAL, -1);
	memcpy(out, value, length);
	out[length] = '\0';
	return (0);
}

static int
parse_fabric_roles(const ucl_object_t *object, struct networkcmp_config *config)
{
	const ucl_object_t *entry;
	ucl_object_iter_t it = NULL;
	struct networkcmp_config_role *role;
	const char *label;
	char value[sizeof("hypervisor")];

	if (ucl_object_type(object) != UCL_OBJECT)
		return (errno = EINVAL, -1);
	while ((entry = ucl_object_iterate(object, &it, true)) != NULL) {
		label = ucl_object_key(entry);
		if (!valid_client_label(label, entry->keylen) ||
		    strlen(label) != entry->keylen || entry->next != NULL)
			return (errno = EINVAL, -1);
		if (config->nroles == NETWORKCMP_CONFIG_CLIENT_MAX)
			return (errno = E2BIG, -1);
		if (config_string(entry, value, sizeof(value)) == -1)
			return (-1);
		role = &config->roles[config->nroles];
		if (strcmp(value, "agent") == 0)
			role->role = NETWORKCMP_FABRIC_ROLE_AGENT;
		else if (strcmp(value, "compute") == 0)
			role->role = NETWORKCMP_FABRIC_ROLE_COMPUTE;
		else if (strcmp(value, "hypervisor") == 0)
			role->role = NETWORKCMP_FABRIC_ROLE_HYPERVISOR;
		else
			return (errno = EINVAL, -1);
		memcpy(role->label, label, entry->keylen + 1);
		config->nroles++;
	}
	return (0);
}

static int
parse_vlan_range(const ucl_object_t *object, uint16_t *lo, uint16_t *hi)
{
	/* Tags 0 (priority) and 4095 (reserved) are never tenant VLANs. */
	char text[sizeof("4094-4094")], *p;
	unsigned low = 0, high = 0;

	if (config_string(object, text, sizeof(text)) == -1)
		return (-1);
	p = text;
	if (*p < '0' || *p > '9')
		return (errno = EINVAL, -1);
	while (*p >= '0' && *p <= '9') {
		low = low * 10 + (*p++ - '0');
		if (low > 4094)
			return (errno = EINVAL, -1);
	}
	if (*p++ != '-' || *p < '0' || *p > '9')
		return (errno = EINVAL, -1);
	while (*p >= '0' && *p <= '9') {
		high = high * 10 + (*p++ - '0');
		if (high > 4094)
			return (errno = EINVAL, -1);
	}
	if (*p != '\0' || low == 0 || low > high)
		return (errno = EINVAL, -1);
	*lo = (uint16_t)low;
	*hi = (uint16_t)high;
	return (0);
}

static int
parse_physnet(const ucl_object_t *object, struct networkcmp_config_physnet *net)
{
	const ucl_object_t *entry;
	ucl_object_iter_t it = NULL;
	const char *key;
	bool range = false;

	if (ucl_object_type(object) != UCL_OBJECT)
		return (errno = EINVAL, -1);
	while ((entry = ucl_object_iterate(object, &it, true)) != NULL) {
		key = ucl_object_key(entry);
		if (key == NULL || strlen(key) != entry->keylen || entry->next != NULL)
			return (errno = EINVAL, -1);
		if (strcmp(key, "interface") == 0) {
			if (config_string(entry, net->interface, sizeof(net->interface)) == -1)
				return (-1);
		} else if (strcmp(key, "flat_bridge") == 0) {
			if (config_string(entry, net->flat_bridge, sizeof(net->flat_bridge)) == -1)
				return (-1);
		} else if (strcmp(key, "vlan_range") == 0) {
			if (parse_vlan_range(entry, &net->vlan_lo, &net->vlan_hi) == -1)
				return (-1);
			range = true;
		} else
			return (errno = EINVAL, -1);
	}
	/* Exactly one topology; a VLAN uplink needs an explicit tag range. */
	if (net->interface[0] != '\0') {
		if (net->flat_bridge[0] != '\0' || !range)
			return (errno = EINVAL, -1);
	} else if (net->flat_bridge[0] == '\0' || range)
		return (errno = EINVAL, -1);
	return (0);
}

static int
parse_fabric_physnets(const ucl_object_t *object, struct networkcmp_config *config)
{
	const ucl_object_t *entry;
	ucl_object_iter_t it = NULL;
	struct networkcmp_config_physnet *net;
	const char *name;

	if (ucl_object_type(object) != UCL_OBJECT)
		return (errno = EINVAL, -1);
	while ((entry = ucl_object_iterate(object, &it, true)) != NULL) {
		name = ucl_object_key(entry);
		if (name == NULL || entry->keylen == 0 ||
		    entry->keylen > NETWORKCMP_CONFIG_PHYSNET_NAME_MAX ||
		    strlen(name) != entry->keylen || entry->next != NULL)
			return (errno = EINVAL, -1);
		if (config->nphysnets == NETWORKCMP_CONFIG_PHYSNET_MAX)
			return (errno = E2BIG, -1);
		net = &config->physnets[config->nphysnets];
		memcpy(net->name, name, entry->keylen + 1);
		if (parse_physnet(entry, net) == -1)
			return (-1);
		config->nphysnets++;
	}
	return (0);
}

/* Closed Fabric schema; runtime serving is gated until handlers land. */
static int
parse_fabric_config(const ucl_object_t *object, struct networkcmp_config *config)
{
	const ucl_object_t *entry;
	ucl_object_iter_t it = NULL;
	const char *key;
	bool journal_explicit = false;

	if (ucl_object_type(object) != UCL_OBJECT)
		return (errno = EINVAL, -1);
	while ((entry = ucl_object_iterate(object, &it, true)) != NULL) {
		key = ucl_object_key(entry);
		if (key == NULL || strlen(key) != entry->keylen || entry->next != NULL)
			return (errno = EINVAL, -1);
		if (strcmp(key, "enabled") == 0) {
			if (ucl_object_type(entry) != UCL_BOOLEAN)
				return (errno = EINVAL, -1);
			config->fabric_enabled = ucl_object_toboolean(entry);
		} else if (strcmp(key, "roles") == 0) {
			if (parse_fabric_roles(entry, config) == -1)
				return (-1);
		} else if (strcmp(key, "physnets") == 0) {
			if (parse_fabric_physnets(entry, config) == -1)
				return (-1);
		} else if (strcmp(key, "stack_bridge") == 0) {
			if (config_string(entry, config->stack_bridge,
			    sizeof(config->stack_bridge)) == -1)
				return (-1);
		} else if (strcmp(key, "state") == 0) {
			if (config_string(entry, config->fabric_state,
			    sizeof(config->fabric_state)) == -1)
				return (-1);
			if (config->fabric_state[0] != '/')
				return (errno = EINVAL, -1);
		} else if (strcmp(key, "max_networks") == 0) {
			if (config_u32(entry, 1, &config->max_networks) == -1)
				return (-1);
		} else if (strcmp(key, "max_ports") == 0) {
			if (config_u32(entry, 1, &config->max_ports) == -1)
				return (-1);
		} else if (strcmp(key, "journal_per_client") == 0) {
			journal_explicit = true;
			if (config_u32(entry, 1, &config->journal_per_client) == -1)
				return (-1);
		} else if (strcmp(key, "threads") == 0) {
			if (config_u32(entry, 0, &config->fabric_threads) == -1)
				return (-1);
		} else if (strcmp(key, "pf_host_reserve") == 0) {
			if (config_u32(entry, 0, &config->pf_host_reserve) == -1)
				return (-1);
		} else
			return (errno = EINVAL, -1);
	}
	/* Resolve after all keys so object iteration order cannot affect it. */
	if (!journal_explicit)
		config->journal_per_client = config->max_ports;
	return (0);
}

static int
config_from_root(const ucl_object_t *root, struct networkcmp_config *config)
{
	const ucl_object_t *clients, *defaults, *entry, *top;
	ucl_object_iter_t iterator;
	const char *label;
	size_t length;
	bool listed;

	if (root == NULL || ucl_object_type(root) != UCL_OBJECT) {
		errno = EINVAL;
		return (-1);
	}
	/* Closed schema; operational stack/Fabric serving is gated at startup. */
	iterator = NULL;
	while ((top = ucl_object_iterate(root, &iterator, true)) != NULL) {
		const char *key = ucl_object_key(top);

		if (key == NULL || strlen(key) != top->keylen ||
		    top->next != NULL ||
		    (strcmp(key, "default") != 0 && strcmp(key, "clients") != 0 &&
		    strcmp(key, "stack_max") != 0 &&
		    strcmp(key, "pf_stack_per_session") != 0 &&
		    strcmp(key, "fabric") != 0)) {
			errno = EINVAL;
			return (-1);
		}
	}
	top = ucl_object_lookup(root, "stack_max");
	if (top != NULL && config_u32(top, 1, &config->stack_max) == -1)
		return (-1);
	top = ucl_object_lookup(root, "pf_stack_per_session");
	if (top != NULL && config_u32(top, 1, &config->pf_stack_per_session) == -1)
		return (-1);
	top = ucl_object_lookup(root, "fabric");
	if (top != NULL && parse_fabric_config(top, config) == -1)
		return (-1);
	defaults = ucl_object_lookup(root, "default");
	if (defaults != NULL &&
	    parse_policy_object(defaults, &config->default_policy, NULL) == -1)
		return (-1);
	clients = ucl_object_lookup(root, "clients");
	if (clients == NULL)
		return (0);
	if (ucl_object_type(clients) != UCL_OBJECT) {
		errno = EINVAL;
		return (-1);
	}
	iterator = NULL;
	while ((entry = ucl_object_iterate(clients, &iterator, true)) != NULL) {
		if (config->nclients == NETWORKCMP_CONFIG_CLIENT_MAX) {
			errno = E2BIG;
			return (-1);
		}
		label = ucl_object_key(entry);
		length = entry->keylen;
		if (!valid_client_label(label, length)) {
			errno = EINVAL;
			return (-1);
		}
		/*
		 * Duplicate labels are malformed.  libucl chains repeated keys
		 * onto entry->next rather than yielding them separately, so
		 * check the chain as well as the accumulated table.
		 */
		(void)networkcmp_config_lookup(config, label, &listed);
		if (listed || entry->next != NULL) {
			errno = EEXIST;
			return (-1);
		}
		/* Unspecified dimensions inherit from the default policy. */
		config->clients[config->nclients].policy =
		    config->default_policy;
		if (parse_policy_object(entry,
		    &config->clients[config->nclients].policy,
		    &config->clients[config->nclients]) == -1)
			return (-1);
		memcpy(config->clients[config->nclients].label, label,
		    length + 1);
		config->nclients++;
	}
	return (0);
}

int
networkcmp_config_parse(const char *text, struct networkcmp_config *config)
{
	struct networkcmp_config candidate;
	struct ucl_parser *parser;
	ucl_object_t *root;
	size_t length;
	int error, result;

	if (config == NULL)
		return (errno = EINVAL, -1);
	memset(config, 0, sizeof(*config));
	if (text == NULL)
		return (errno = EINVAL, -1);
	length = strnlen(text, NETWORKCMP_CONFIG_FILE_MAX + 1);
	if (length > NETWORKCMP_CONFIG_FILE_MAX)
		return (errno = EFBIG, -1);
	networkcmp_config_defaults(&candidate);
	parser = ucl_parser_new(UCL_PARSER_NO_FILEVARS |
	    UCL_PARSER_DISABLE_MACRO | UCL_PARSER_NO_IMPLICIT_ARRAYS);
	if (parser == NULL)
		return (errno = ENOMEM, -1);
	if (!ucl_parser_add_chunk_full(parser, (const unsigned char *)text,
	    length, 0, UCL_DUPLICATE_ERROR, UCL_PARSE_UCL)) {
		ucl_parser_free(parser);
		return (errno = EINVAL, -1);
	}
	root = ucl_parser_get_object(parser);
	result = config_from_root(root, &candidate);
	error = result == -1 ? (errno != 0 ? errno : EINVAL) : 0;
	ucl_object_unref(root);
	ucl_parser_free(parser);
	if (result == 0)
		*config = candidate;
	errno = error;
	return (result);
}

int
networkcmp_config_load_fd(struct networkcmp_config *config, int fd)
{
	struct stat status, after;
	struct networkcmp_config candidate;
	char *text;
	ssize_t amount;
	size_t done;
	int error, result;

	if (config == NULL) {
		if (fd >= 0)
			(void)close(fd);
		return (errno = EINVAL, -1);
	}
	memset(config, 0, sizeof(*config));
	if (fstat(fd, &status) == -1)
		goto fail;
	if (!S_ISREG(status.st_mode)) {
		errno = EINVAL;
		goto fail;
	}
	if (status.st_uid != 0 && status.st_uid != geteuid()) {
		errno = EPERM;
		goto fail;
	}
	if ((status.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
		errno = EPERM;
		goto fail;
	}
	if (status.st_size < 0 || status.st_size > NETWORKCMP_CONFIG_FILE_MAX) {
		errno = EFBIG;
		goto fail;
	}
	text = malloc(NETWORKCMP_CONFIG_FILE_MAX + 2);
	if (text == NULL)
		goto fail;
	done = 0;
	for (;;) {
		amount = pread(fd, text + done,
		    NETWORKCMP_CONFIG_FILE_MAX + 1 - done, (off_t)done);
		if (amount == -1 && errno == EINTR)
			continue;
		if (amount == -1)
			goto fail_text;
		if (amount == 0)
			break;
		done += (size_t)amount;
		if (done > NETWORKCMP_CONFIG_FILE_MAX) {
			errno = EFBIG;
			goto fail_text;
		}
	}
	if (fstat(fd, &after) == -1)
		goto fail_text;
	if (done != (size_t)status.st_size || after.st_size != status.st_size ||
	    after.st_mode != status.st_mode || after.st_uid != status.st_uid ||
	    after.st_gid != status.st_gid ||
	    timespeccmp(&after.st_mtim, &status.st_mtim, !=) ||
	    timespeccmp(&after.st_ctim, &status.st_ctim, !=)) {
		errno = EINVAL;
		goto fail_text;
	}
	(void)close(fd);
	fd = -1;
	if (memchr(text, '\0', done) != NULL) {
		errno = EINVAL;
		goto fail_text;
	}
	text[done] = '\0';
	networkcmp_config_defaults(&candidate);
	result = networkcmp_config_parse(text, &candidate);
	error = result == -1 ? errno : 0;
	free(text);
	if (result == -1) {
		memset(config, 0, sizeof(*config));
		return (errno = error, -1);
	}
	*config = candidate;
	return (0);
fail_text:
	error = errno;
	free(text);
	if (fd >= 0)
		(void)close(fd);
	memset(config, 0, sizeof(*config));
	return (errno = error, -1);
fail:
	error = errno;
	if (fd >= 0)
		(void)close(fd);
	memset(config, 0, sizeof(*config));
	return (errno = error, -1);
}

int
networkcmp_config_load(struct networkcmp_config *config, const char *path)
{
	int fd;

	if (config == NULL)
		return (errno = EINVAL, -1);
	memset(config, 0, sizeof(*config));
	if (path == NULL)
		return (errno = EINVAL, -1);
	fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
	if (fd == -1) {
		/* Optional-path API; production startup requires a delivered file. */
		if (errno == ENOENT) {
			networkcmp_config_defaults(config);
			return (0);
		}
		return (-1);
	}
	return (networkcmp_config_load_fd(config, fd));
}

const struct networkcmp_policy *
networkcmp_config_lookup(const struct networkcmp_config *config,
    const char *label, bool *listed)
{
	size_t i;

	if (listed != NULL)
		*listed = false;
	if (config == NULL)
		return (NULL);
	if (label != NULL)
		for (i = 0; i < config->nclients; i++)
			if (strcmp(config->clients[i].label, label) == 0) {
				if (listed != NULL)
					*listed = true;
				return (&config->clients[i].policy);
			}
	return (&config->default_policy);
}

int
networkcmp_config_session_policy(const struct networkcmp_config *config,
    const char *label, service_rights_t rights,
    struct networkcmp_policy *policy, const char **source)
{
	const struct networkcmp_policy *resolved;
	bool listed;

	if (config == NULL || policy == NULL) {
		errno = EINVAL;
		return (-1);
	}
	if (service_rights_allow(rights, SERVICE_RIGHTS_ADMIN)) {
		if (networkcmp_policy_from_rights(policy, rights) == -1)
			return (-1);
		if (source != NULL)
			*source = "admin";
		return (0);
	}
	resolved = networkcmp_config_lookup(config, label, &listed);
	*policy = *resolved;
	if (source != NULL)
		*source = listed ? "label" : "default";
	return (0);
}

int
networkcmp_config_pf_budget(const struct networkcmp_config *config,
    uint64_t units, uint64_t bound_units_max, uint32_t ncpus, uint64_t *reserved)
{
	uint64_t limits[NETWORKCMP_CONFIG_CLIENT_MAX], states = 0;
	uint32_t threads;
	size_t i, count = 0;

	if (config == NULL || config->nclients > NETWORKCMP_CONFIG_CLIENT_MAX ||
	    config->stack_max == 0 || config->pf_stack_per_session == 0)
		return (EINVAL);
	for (i = 0; i < config->nclients; i++) {
		if (config->clients[i].pf_stack)
			limits[count++] = config->stack_max;
		/* At most 256 uint32_t allowances: the sum fits uint64_t. */
		states += config->clients[i].pf_states_max;
	}
	threads = config->fabric_threads != 0 ? config->fabric_threads : ncpus;
	return (fabric_pf_budget(units, config->pf_host_reserve, threads,
	    bound_units_max, limits, count, states, reserved));
}

int
networkcmp_config_runtime_supported(const struct networkcmp_config *config)
{
	size_t i;

	if (config == NULL || config->nclients > NETWORKCMP_CONFIG_CLIENT_MAX)
		return (EINVAL);
	if (config->fabric_enabled)
		return (EOPNOTSUPP);
	for (i = 0; i < config->nclients; i++)
		if (config->clients[i].stack || config->clients[i].pf_stack ||
		    config->clients[i].pf_states_configured)
			return (EOPNOTSUPP);
	return (0);
}

enum networkcmp_fabric_role
networkcmp_config_fabric_role(const struct networkcmp_config *config,
    const char *label)
{
	size_t i;

	if (config == NULL || label == NULL ||
	    config->nroles > NETWORKCMP_CONFIG_CLIENT_MAX)
		return (NETWORKCMP_FABRIC_ROLE_NONE);
	for (i = 0; i < config->nroles; i++)
		if (strcmp(config->roles[i].label, label) == 0)
			return (config->roles[i].role);
	return (NETWORKCMP_FABRIC_ROLE_NONE);
}

const struct networkcmp_config_physnet *
networkcmp_config_physnet(const struct networkcmp_config *config, const char *name)
{
	size_t i;

	if (config == NULL || name == NULL ||
	    config->nphysnets > NETWORKCMP_CONFIG_PHYSNET_MAX)
		return (NULL);
	for (i = 0; i < config->nphysnets; i++)
		if (strcmp(config->physnets[i].name, name) == 0)
			return (&config->physnets[i]);
	return (NULL);
}
