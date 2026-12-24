/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * libcapbundle — UCL parsing for .cap bundle service manifests.
 */

#include <sys/types.h>
#include <sys/param.h>
#include <sys/socket.h>
#include <sys/zfshandle.h>
#include <sys/stat.h>
#include <arpa/inet.h>
#include <netinet/in.h>

#include <dev/mac_capability/mac_capability_isolation_proto.h>
#include <dev/mac_capability/mac_capability_capprotect_proto.h>

#include <errno.h>
#include <ctype.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>

#include <ucl.h>

#include "gates.h"
#include "libcapbundle_internal.h"

/*
 * Open and parse a bundle policy file (Bundle.ucl / Unit.ucl) into `parser`.
 * Always opens with O_VERIFY so that, when mac_veriexec is loaded and
 * enforcing, the kernel refuses the open unless the file has a registered
 * fingerprint -- the integrity backstop for "declaration is the grant"
 * (docs/book/src/plane/attributes.md).  When veriexec is absent, not loaded, or
 * not enforcing, O_VERIFY is a silent no-op, so this is safe on an unhardened
 * system.  Returns true iff the file opened and parsed.  libucl reads the
 * whole descriptor during add_fd_full, so the fd is closed immediately after.
 */
static bool
policy_parse_add(struct ucl_parser *parser, const char *path)
{
	int fd;
	bool ok;

	fd = open(path, O_RDONLY | O_CLOEXEC | O_VERIFY);
	if (fd == -1)
		return (false);
	ok = ucl_parser_add_fd_full(parser, fd, 0, UCL_DUPLICATE_ERROR,
	    UCL_PARSE_UCL);
	(void)close(fd);
	return (ok);
}

/* Keys accepted inside an activation.socket object (Phase 4). */
static const char *const socket_object_keys[] = { "name", "listen", "backlog",
    "mode", "owner", "group" };

/* limits{} keys and the svc_limits field each one sets. */
static const struct {
	const char *key;
	size_t off;
} limit_table[] = {
	{ "memory", offsetof(struct svc_limits, mem) },
	{ "cpu", offsetof(struct svc_limits, cpu) },
	{ "nproc", offsetof(struct svc_limits, nproc) },
	{ "nofile", offsetof(struct svc_limits, nofile) },
	{ "stack", offsetof(struct svc_limits, stack) },
	{ "fsize", offsetof(struct svc_limits, fsize) },
	{ "core", offsetof(struct svc_limits, core) },
	{ "data", offsetof(struct svc_limits, data) },
	{ "memlock", offsetof(struct svc_limits, memlock) },
	{ "rss", offsetof(struct svc_limits, rss) },
};
#define	LIMIT_FIELD(lp, i) \
	((int64_t *)(void *)((char *)(lp) + limit_table[i].off))

static bool
key_in(const char *key, const char *const *allowed, size_t nallowed)
{
	size_t i;

	for (i = 0; i < nallowed; i++)
		if (strcmp(key, allowed[i]) == 0)
			return (true);
	return (false);
}

/*
 * Match the reverse-domain syntax enforced by switchboard's name registry:
 * [A-Za-z0-9._-], at least one dot, no leading/trailing/doubled dot, shorter
 * than maxlen.  Shared by endpoint and software attribute validation.
 */
bool
capbundle_valid_service_name(const char *name, size_t maxlen)
{
	const unsigned char *p;
	size_t len;
	bool has_dot;

	len = strlen(name);
	if (len == 0 || len >= maxlen || name[0] == '.' ||
	    name[len - 1] == '.')
		return (false);
	has_dot = false;
	for (p = (const unsigned char *)name; *p != '\0'; p++) {
		if (*p == '.') {
			if (p > (const unsigned char *)name && p[-1] == '.')
				return (false);
			has_dot = true;
		} else if (!((*p >= 'a' && *p <= 'z') ||
		    (*p >= 'A' && *p <= 'Z') ||
		    (*p >= '0' && *p <= '9') || *p == '-' || *p == '_'))
			return (false);
	}
	return (has_dot);
}

static bool
valid_program_name(const char *name)
{
	const unsigned char *p;

	if (name[0] == '\0' || strcmp(name, ".") == 0 ||
	    strcmp(name, "..") == 0 || strchr(name, '/') != NULL)
		return (false);
	for (p = (const unsigned char *)name; *p != '\0'; p++)
		if (iscntrl(*p))
			return (false);
	return (true);
}

/* Unit names are stable identity components and filesystem names. */
static bool
valid_unit_name(const char *name)
{
	const unsigned char *p;
	size_t len;

	len = strlen(name);
	if (len == 0 || len > 63 || name[0] == '-' || name[len - 1] == '-')
		return (false);
	for (p = (const unsigned char *)name; *p != '\0'; p++)
		if (!((*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') ||
		    *p == '-'))
			return (false);
	return (true);
}

/*
 * A launch-constraint token (manifest `launch { responsible = [...] }`): who
 * may cause this unit to exist.  The vocabulary matches
 * svc_responsibility_name() in the switchboard, so a manifest, a log line and
 * an audit record all spell a party the same way:
 *
 *	self		the unit answers for its own existence
 *	switchboard	boot, an operator start, or rc adoption
 *	session		any login session
 *	session:uid=N	a login session of that uid
 *	bundle		any unit of this unit's own bundle
 *	<id>/<unit>	one named unit
 */
/*
 * roles = [...]: a string or an array of unique role names (SVC_ROLE_*, in
 * switchboard_manifest.h); *rolesp, when not NULL, gets their bits.
 */
static int
unit_roles(const ucl_object_t *v, uint32_t *rolesp, char *errbuf,
    size_t errlen)
{
	static const struct {
		const char	*name;
		uint32_t	 bit;
	} names[] = {
		{ "responsibility", SVC_ROLE_RESPONSIBILITY },
	};
	const ucl_object_t *e;
	ucl_object_iter_t it = NULL;
	uint32_t roles, bit;
	unsigned i;

	if (v->next != NULL || (ucl_object_type(v) != UCL_STRING &&
	    ucl_object_type(v) != UCL_ARRAY)) {
		snprintf(errbuf, errlen,
		    "roles must be one string or array of strings");
		return (-1);
	}
	roles = 0;
	while ((e = ucl_iterate_object(v, &it, true)) != NULL) {
		if (ucl_object_type(e) != UCL_STRING) {
			snprintf(errbuf, errlen, "roles entries must be strings");
			return (-1);
		}
		bit = 0;
		for (i = 0; i < nitems(names); i++)
			if (strcmp(ucl_object_tostring(e), names[i].name) == 0)
				bit = names[i].bit;
		if (bit == 0) {
			snprintf(errbuf, errlen, "roles: unknown role '%s'",
			    ucl_object_tostring(e));
			return (-1);
		}
		if ((roles & bit) != 0) {
			snprintf(errbuf, errlen, "roles contains duplicate '%s'",
			    ucl_object_tostring(e));
			return (-1);
		}
		roles |= bit;
	}
	if (rolesp != NULL)
		*rolesp = roles;
	return (0);
}

static bool
valid_responsible_token(const char *s)
{
	char buf[SWITCHBOARD_LABEL_MAX];
	const char *slash;
	size_t len;

	if (strcmp(s, "self") == 0 || strcmp(s, "switchboard") == 0 ||
	    strcmp(s, "session") == 0 || strcmp(s, "bundle") == 0)
		return (true);
	len = strlen(s);
	if (len == 0 || len >= sizeof(buf))
		return (false);
	if (strncmp(s, "session:uid=", 12) == 0) {
		const unsigned char *p = (const unsigned char *)s + 12;

		if (*p == '\0')
			return (false);
		for (; *p != '\0'; p++)
			if (*p < '0' || *p > '9')
				return (false);
		return (true);
	}
	/* Otherwise a unit label, "<bundle-id>/<unit>". */
	slash = strchr(s, '/');
	if (slash == NULL || slash == s || slash[1] == '\0' ||
	    strchr(slash + 1, '/') != NULL)
		return (false);
	memcpy(buf, s, len + 1);
	buf[slash - s] = '\0';
	return (capbundle_valid_service_name(buf, sizeof(buf)) &&
	    valid_unit_name(buf + (slash - s) + 1));
}

static int
validate_responsible_names(const ucl_object_t *v, char *errbuf, size_t errlen)
{
	const ucl_object_t *e;
	ucl_object_iter_t it = NULL;
	const char *seen[CAPBUNDLE_MAX_LAUNCH_RESPONSIBLE];
	unsigned n = 0, i;

	if (ucl_object_type(v) != UCL_STRING &&
	    ucl_object_type(v) != UCL_ARRAY) {
		snprintf(errbuf, errlen, "launch.responsible must be a string "
		    "or an array of strings");
		return (-1);
	}
	while ((e = ucl_iterate_object(v, &it, true)) != NULL) {
		const char *s;

		if (ucl_object_type(e) != UCL_STRING) {
			snprintf(errbuf, errlen,
			    "launch.responsible entries must be strings");
			return (-1);
		}
		s = ucl_object_tostring(e);
		if (!valid_responsible_token(s)) {
			snprintf(errbuf, errlen, "launch.responsible entry "
			    "\"%s\" must be \"self\", \"switchboard\", "
			    "\"session\", \"session:uid=<n>\", \"bundle\", "
			    "or a \"<bundle-id>/<unit>\" label", s);
			return (-1);
		}
		if (n >= CAPBUNDLE_MAX_LAUNCH_RESPONSIBLE) {
			snprintf(errbuf, errlen, "launch.responsible has more "
			    "than %u entries",
			    CAPBUNDLE_MAX_LAUNCH_RESPONSIBLE);
			return (-1);
		}
		for (i = 0; i < n; i++)
			if (strcmp(seen[i], s) == 0) {
				snprintf(errbuf, errlen, "launch.responsible "
				    "contains duplicate \"%s\"", s);
				return (-1);
			}
		seen[n++] = s;
	}
	/*
	 * An empty list would be ambiguous between "nobody" and "anybody".
	 * Omit the block to leave a unit unconstrained.
	 */
	if (n == 0) {
		snprintf(errbuf, errlen,
		    "launch.responsible must name at least one party");
		return (-1);
	}
	return (0);
}

/* A group-container name: a safe single component, reverse-DNS style allowed. */
static bool
valid_group_name(const char *name)
{
	const unsigned char *p;
	size_t len;

	len = strlen(name);
	if (len == 0 || len >= CAPBUNDLE_GROUP_MAX || name[0] == '-' ||
	    name[0] == '.' || name[len - 1] == '-' || name[len - 1] == '.')
		return (false);
	for (p = (const unsigned char *)name; *p != '\0'; p++)
		if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
		    (*p >= '0' && *p <= '9') || *p == '-' || *p == '.' ||
		    *p == '_'))
			return (false);
	return (true);
}

static int
validate_keys(const ucl_object_t *obj, const char *where,
    const char *const *allowed, size_t nallowed, char *errbuf, size_t errlen)
{
	const ucl_object_t *v;
	ucl_object_iter_t it;
	const char *key;

	if (obj == NULL || ucl_object_type(obj) != UCL_OBJECT) {
		snprintf(errbuf, errlen, "%s must be an object", where);
		return (-1);
	}
	it = NULL;
	while ((v = ucl_object_iterate(obj, &it, true)) != NULL) {
		key = ucl_object_key(v);
		if (key == NULL || !key_in(key, allowed, nallowed)) {
			snprintf(errbuf, errlen, "%s: unknown key '%s'", where,
			    key != NULL ? key : "");
			return (-1);
		}
	}
	return (0);
}

static int
validate_string_list(const ucl_object_t *root, const char *key, unsigned max,
    size_t maxlen, bool unique, char *errbuf, size_t errlen)
{
	const ucl_object_t *arr, *v, *prior;
	ucl_object_iter_t it;
	unsigned i, n;

	arr = ucl_object_lookup(root, key);
	if (arr == NULL)
		return (0);
	if (ucl_object_type(arr) == UCL_STRING) {
		if (ucl_object_tostring(arr)[0] == '\0' ||
		    strlen(ucl_object_tostring(arr)) >= maxlen) {
			snprintf(errbuf, errlen, "%s contains an invalid string", key);
			return (-1);
		}
		return (0);
	}
	if (ucl_object_type(arr) != UCL_ARRAY) {
		snprintf(errbuf, errlen, "%s must be a string or array", key);
		return (-1);
	}
	n = 0;
	it = NULL;
	while ((v = ucl_object_iterate(arr, &it, true)) != NULL) {
		if (++n > max) {
			snprintf(errbuf, errlen, "%s has more than %u entries", key,
			    max);
			return (-1);
		}
		if (ucl_object_type(v) != UCL_STRING ||
		    ucl_object_tostring(v)[0] == '\0' ||
		    strlen(ucl_object_tostring(v)) >= maxlen) {
			snprintf(errbuf, errlen, "%s contains an invalid string", key);
			return (-1);
		}
		if (unique) {
			for (i = 0; i + 1 < n; i++) {
				prior = ucl_array_find_index(arr, i);
				if (strcmp(ucl_object_tostring(prior),
				    ucl_object_tostring(v)) == 0) {
					snprintf(errbuf, errlen,
					    "%s contains duplicate '%s'", key,
					    ucl_object_tostring(v));
					return (-1);
				}
			}
		}
	}
	return (0);
}

/*
 * IPC attributes (docs/book/src/plane/attributes.md).
 *
 * Validate one attribute-name list under `where`: a bare string or an array
 * of strings, each a reverse-domain name bounded by SWITCHBOARD_LABEL_MAX,
 * unique, at most `max` entries. Wildcards are rejected; software attributes
 * and endpoint requirements must name their grants explicitly.
 */
static int
validate_anointment_names(const ucl_object_t *v, const char *where,
    unsigned max, char *errbuf, size_t errlen)
{
	const ucl_object_t *e, *prior;
	ucl_object_iter_t it = NULL;
	const char *name;
	unsigned i, n = 0;

	if (ucl_object_type(v) != UCL_STRING &&
	    ucl_object_type(v) != UCL_ARRAY) {
		snprintf(errbuf, errlen,
		    "%s must be a string or an array of strings", where);
		return (-1);
	}
	while ((e = ucl_iterate_object(v, &it, true)) != NULL) {
		if (++n > max) {
			snprintf(errbuf, errlen, "%s has more than %u entries",
			    where, max);
			return (-1);
		}
		if (ucl_object_type(e) != UCL_STRING) {
			snprintf(errbuf, errlen, "%s entries must be strings",
			    where);
			return (-1);
		}
		name = ucl_object_tostring(e);
		if (strcmp(name, "*") == 0) {
			snprintf(errbuf, errlen, "%s: \"*\" is not a valid name "
			    "in a bundle policy file; software attributes must be explicit", where);
			return (-1);
		}
		if (!capbundle_valid_service_name(name, SWITCHBOARD_LABEL_MAX)) {
			snprintf(errbuf, errlen,
			    "%s contains an invalid reverse-domain name '%s'",
			    where, name);
			return (-1);
		}
		for (i = 0; i + 1 < n; i++) {
			prior = ucl_array_find_index(v, i);
			if (prior != NULL &&
			    ucl_object_type(prior) == UCL_STRING &&
			    strcmp(ucl_object_tostring(prior), name) == 0) {
				snprintf(errbuf, errlen,
				    "%s contains duplicate '%s'", where, name);
				return (-1);
			}
		}
	}
	return (0);
}

/* Keys accepted inside an object-form activation.ipc entry. */
static const char *const ipc_object_keys[] = { "name", "requires" };

/*
 * The endpoint name of one activation.ipc entry: the string itself for the
 * bare-string form, the `name` member for the object form, NULL when absent
 * or not a string.
 */
static const char *
ipc_entry_name(const ucl_object_t *e)
{
	const ucl_object_t *n;

	if (ucl_object_type(e) == UCL_STRING)
		return (ucl_object_tostring(e));
	if (ucl_object_type(e) != UCL_OBJECT)
		return (NULL);
	n = ucl_object_lookup(e, "name");
	if (n == NULL || ucl_object_type(n) != UCL_STRING)
		return (NULL);
	return (ucl_object_tostring(n));
}

/*
 * activation.ipc: one name, or an array of at most CAPBUNDLE_MAX_PROVIDES
 * entries, each either a bare name (an open endpoint) or an object
 * { name; requires } whose `requires` lists the attributes a connecting
 * program must hold -- all of them -- to resolve that name.  An object with no
 * `requires` (or an empty list) is open, exactly like the bare form.  Names
 * follow the reverse-domain syntax, are unique across both forms, and may not
 * use the reserved "helper." prefix (see the comment at the helper synthesis
 * in capbundle_parse_unit_ucl()).
 */
static int
validate_ipc_list(const ucl_object_t *activation, char *errbuf, size_t errlen)
{
	const ucl_object_t *arr, *e, *req, *prior;
	ucl_object_iter_t it = NULL;
	const char *name, *pname;
	unsigned i, n = 0;

	arr = ucl_object_lookup(activation, "ipc");
	if (arr == NULL)
		return (0);
	if (ucl_object_type(arr) != UCL_STRING &&
	    ucl_object_type(arr) != UCL_ARRAY) {
		snprintf(errbuf, errlen,
		    "activation.ipc must be a string or array");
		return (-1);
	}
	while ((e = ucl_iterate_object(arr, &it, true)) != NULL) {
		if (++n > CAPBUNDLE_MAX_PROVIDES) {
			snprintf(errbuf, errlen,
			    "activation.ipc has more than %u entries",
			    CAPBUNDLE_MAX_PROVIDES);
			return (-1);
		}
		if (ucl_object_type(e) == UCL_OBJECT) {
			if (validate_keys(e, "activation.ipc entry",
			    ipc_object_keys, nitems(ipc_object_keys), errbuf,
			    errlen) != 0)
				return (-1);
			if (ucl_object_lookup(e, "name") == NULL) {
				snprintf(errbuf, errlen,
				    "activation.ipc entry is missing its name");
				return (-1);
			}
			name = ipc_entry_name(e);
			if (name == NULL) {
				snprintf(errbuf, errlen,
				    "activation.ipc entry name must be a string");
				return (-1);
			}
		} else if (ucl_object_type(e) == UCL_STRING) {
			name = ucl_object_tostring(e);
		} else {
			snprintf(errbuf, errlen, "activation.ipc entries must be "
			    "names or { name; requires } objects");
			return (-1);
		}
		if (name[0] == '\0' || strlen(name) >= SWITCHBOARD_LABEL_MAX) {
			snprintf(errbuf, errlen,
			    "activation.ipc contains an invalid string");
			return (-1);
		}
		if (strcmp(name, "*") == 0) {
			snprintf(errbuf, errlen, "activation.ipc: \"*\" is not "
			    "a valid endpoint name");
			return (-1);
		}
		if (!capbundle_valid_service_name(name, SWITCHBOARD_LABEL_MAX)) {
			snprintf(errbuf, errlen,
			    "activation.ipc contains an invalid reverse-domain name");
			return (-1);
		}
		/*
		 * The "helper." prefix is reserved for the bundle-local names
		 * that service_helper_open() reaches (synthesized from a helper
		 * unit's own label).  A unit must never publish one via
		 * activation.ipc: that would let a hostile bundle claim/register
		 * another bundle's private-helper name and impersonate or DoS it.
		 */
		if (strncmp(name, "helper.", 7) == 0) {
			snprintf(errbuf, errlen,
			    "activation.ipc must not use the reserved "
			    "\"helper.\" prefix");
			return (-1);
		}
		for (i = 0; i + 1 < n; i++) {
			prior = ucl_array_find_index(arr, i);
			pname = prior != NULL ? ipc_entry_name(prior) : NULL;
			if (pname != NULL && strcmp(pname, name) == 0) {
				snprintf(errbuf, errlen,
				    "activation.ipc contains duplicate '%s'", name);
				return (-1);
			}
		}
		if (ucl_object_type(e) == UCL_OBJECT &&
		    (req = ucl_object_lookup(e, "requires")) != NULL &&
		    validate_anointment_names(req, "activation.ipc requires",
		    CAPBUNDLE_MAX_REQUIRES, errbuf, errlen) != 0)
			return (-1);
	}
	return (0);
}

/*
 * A socket activation logical name (Phase 4): the label the listener is
 * delivered to the provider under.  Bounded and restricted to a conservative
 * label charset so it round-trips through the bootstrap capability table.
 */
static bool
socket_name_valid(const char *name)
{
	const unsigned char *p;
	size_t len;

	if (name == NULL)
		return (false);
	len = strlen(name);
	if (len == 0 || len >= SWITCHBOARD_LABEL_MAX)
		return (false);
	for (p = (const unsigned char *)name; *p != '\0'; p++)
		if (!(isalnum(*p) || *p == '.' || *p == '_' || *p == '-'))
			return (false);
	return (true);
}

/*
 * Parse an activation.socket "listen" string into an svc_activation_socket.
 * Accepted forms (Phase 4):
 *
 *   tcp:ADDR:PORT   tcp6:ADDR:PORT   udp:ADDR:PORT   udp6:ADDR:PORT
 *   unix:/abs/path
 *
 * ADDR may be "*" or empty for any (stored as an all-zero address).  For the
 * INET forms ADDR is validated with inet_pton(3) and PORT must be 1..65535.
 * The port sits after the LAST colon so IPv6 literals (which embed colons)
 * parse correctly.  Fills only the domain/socktype/addr/port/unixpath fields;
 * the caller supplies name and backlog.  Returns 0 on success, -1 with a
 * diagnostic in errbuf.
 */
static int
parse_listen_spec(const char *listen, struct svc_activation_socket *s,
    char *errbuf, size_t errlen)
{
	const char *rest, *portstr;
	char addr[INET6_ADDRSTRLEN];
	char *end;
	const char *colon;
	unsigned long port;
	size_t schemelen, addrlen;

	if (listen == NULL || listen[0] == '\0') {
		snprintf(errbuf, errlen, "activation.socket.listen is empty");
		return (-1);
	}
	rest = strchr(listen, ':');
	if (rest == NULL) {
		snprintf(errbuf, errlen,
		    "activation.socket.listen must be scheme:...");
		return (-1);
	}
	schemelen = (size_t)(rest - listen);
	rest++;
	if (schemelen == 4 && strncmp(listen, "unix", 4) == 0) {
		if (rest[0] != '/') {
			snprintf(errbuf, errlen,
			    "activation.socket unix path must be absolute");
			return (-1);
		}
		if (strlen(rest) >= sizeof(s->unixpath)) {
			snprintf(errbuf, errlen,
			    "activation.socket unix path too long (max %zu)",
			    sizeof(s->unixpath) - 1);
			return (-1);
		}
		s->domain = AF_UNIX;
		s->socktype = SOCK_STREAM;
		s->port = 0;
		memset(s->addr, 0, sizeof(s->addr));
		strlcpy(s->unixpath, rest, sizeof(s->unixpath));
		return (0);
	}
	if (schemelen == 3 && strncmp(listen, "tcp", 3) == 0) {
		s->domain = AF_INET;
		s->socktype = SOCK_STREAM;
	} else if (schemelen == 4 && strncmp(listen, "tcp6", 4) == 0) {
		s->domain = AF_INET6;
		s->socktype = SOCK_STREAM;
	} else if (schemelen == 3 && strncmp(listen, "udp", 3) == 0) {
		s->domain = AF_INET;
		s->socktype = SOCK_DGRAM;
	} else if (schemelen == 4 && strncmp(listen, "udp6", 4) == 0) {
		s->domain = AF_INET6;
		s->socktype = SOCK_DGRAM;
	} else {
		snprintf(errbuf, errlen,
		    "activation.socket.listen has an unknown scheme");
		return (-1);
	}
	s->unixpath[0] = '\0';

	/* The port follows the final colon; everything before it is ADDR. */
	colon = strrchr(rest, ':');
	if (colon == NULL) {
		snprintf(errbuf, errlen,
		    "activation.socket.listen must be scheme:ADDR:PORT");
		return (-1);
	}
	portstr = colon + 1;
	addrlen = (size_t)(colon - rest);
	if (addrlen >= sizeof(addr)) {
		snprintf(errbuf, errlen, "activation.socket address too long");
		return (-1);
	}
	memcpy(addr, rest, addrlen);
	addr[addrlen] = '\0';

	errno = 0;
	port = strtoul(portstr, &end, 10);
	if (errno != 0 || end == portstr || *end != '\0' ||
	    port < 1 || port > 65535) {
		snprintf(errbuf, errlen,
		    "activation.socket port must be 1..65535");
		return (-1);
	}
	s->port = (uint16_t)port;

	memset(s->addr, 0, sizeof(s->addr));
	if (addr[0] == '\0' || strcmp(addr, "*") == 0)
		return (0);		/* any address */
	if (s->domain == AF_INET) {
		struct in_addr in4;

		if (inet_pton(AF_INET, addr, &in4) != 1) {
			snprintf(errbuf, errlen,
			    "activation.socket has an invalid IPv4 address");
			return (-1);
		}
		memcpy(s->addr, &in4, sizeof(in4));
	} else {
		struct in6_addr in6;

		if (inet_pton(AF_INET6, addr, &in6) != 1) {
			snprintf(errbuf, errlen,
			    "activation.socket has an invalid IPv6 address");
			return (-1);
		}
		memcpy(s->addr, &in6, sizeof(in6));
	}
	return (0);
}

/*
 * Validate one activation.socket object and, on success, return its parsed
 * form in *out for the caller's duplicate-name bookkeeping.
 */
static int
validate_socket_object(const ucl_object_t *obj, const char *const *socketkeys,
    size_t nsocketkeys, struct svc_activation_socket *out, char *errbuf,
    size_t errlen)
{
	const ucl_object_t *nameobj, *listenobj, *backlogobj;
	const char *name;

	if (ucl_object_type(obj) != UCL_OBJECT) {
		snprintf(errbuf, errlen,
		    "activation.socket must be an object or array of objects");
		return (-1);
	}
	if (validate_keys(obj, "activation.socket", socketkeys, nsocketkeys,
	    errbuf, errlen) != 0)
		return (-1);
	memset(out, 0, sizeof(*out));

	nameobj = ucl_object_lookup(obj, "name");
	if (nameobj == NULL || ucl_object_type(nameobj) != UCL_STRING ||
	    !socket_name_valid(name = ucl_object_tostring(nameobj))) {
		snprintf(errbuf, errlen,
		    "activation.socket requires a valid non-empty 'name'");
		return (-1);
	}
	strlcpy(out->name, name, sizeof(out->name));

	listenobj = ucl_object_lookup(obj, "listen");
	if (listenobj == NULL || ucl_object_type(listenobj) != UCL_STRING) {
		snprintf(errbuf, errlen,
		    "activation.socket requires a 'listen' string");
		return (-1);
	}
	if (parse_listen_spec(ucl_object_tostring(listenobj), out, errbuf,
	    errlen) != 0)
		return (-1);

	out->backlog = 128;
	backlogobj = ucl_object_lookup(obj, "backlog");
	if (backlogobj != NULL) {
		if (ucl_object_type(backlogobj) != UCL_INT ||
		    ucl_object_toint(backlogobj) < 1 ||
		    ucl_object_toint(backlogobj) > 1024) {
			snprintf(errbuf, errlen,
			    "activation.socket.backlog must be 1..1024");
			return (-1);
		}
		out->backlog = (int)ucl_object_toint(backlogobj);
	}

	{
		const ucl_object_t *mo, *oo, *go;
		char *endp = NULL;
		long m;

		mo = ucl_object_lookup(obj, "mode");
		oo = ucl_object_lookup(obj, "owner");
		go = ucl_object_lookup(obj, "group");
		if ((mo != NULL || oo != NULL || go != NULL) &&
		    out->domain != AF_UNIX) {
			snprintf(errbuf, errlen, "activation.socket mode, owner "
			    "and group apply only to unix sockets");
			return (-1);
		}
		if (mo != NULL) {
			if (ucl_object_type(mo) != UCL_STRING ||
			    (m = strtol(ucl_object_tostring(mo), &endp, 8),
			    endp == ucl_object_tostring(mo) || *endp != '\0' ||
			    m < 1 || m > 0777)) {
				snprintf(errbuf, errlen, "activation.socket.mode "
				    "must be an octal string 0001..0777");
				return (-1);
			}
			out->path_mode = (int)m;
		}
		if (oo != NULL) {
			if (ucl_object_type(oo) != UCL_STRING ||
			    strlcpy(out->path_owner, ucl_object_tostring(oo),
			    sizeof(out->path_owner)) >= sizeof(out->path_owner)) {
				snprintf(errbuf, errlen,
				    "activation.socket.owner must be a short name");
				return (-1);
			}
		}
		if (go != NULL) {
			if (ucl_object_type(go) != UCL_STRING ||
			    strlcpy(out->path_group, ucl_object_tostring(go),
			    sizeof(out->path_group)) >= sizeof(out->path_group)) {
				snprintf(errbuf, errlen,
				    "activation.socket.group must be a short name");
				return (-1);
			}
		}
	}
	return (0);
}

/*
 * Validate the whole activation.socket knob: a single object or an array of
 * objects.  Enforces the per-unit socket cap and unique logical names.
 */
static int
validate_socket_block(const ucl_object_t *arr, const char *const *socketkeys,
    size_t nsocketkeys, char *errbuf, size_t errlen)
{
	struct svc_activation_socket parsed[SWITCHBOARD_MAX_ACTIVATION_SOCKETS];
	const ucl_object_t *sockobj, *it_obj;
	ucl_object_iter_t it;
	unsigned n, i;

	sockobj = ucl_object_lookup(arr, "socket");
	if (sockobj == NULL)
		return (0);

	n = 0;
	if (ucl_object_type(sockobj) == UCL_OBJECT) {
		if (validate_socket_object(sockobj, socketkeys, nsocketkeys,
		    &parsed[0], errbuf, errlen) != 0)
			return (-1);
		n = 1;
	} else if (ucl_object_type(sockobj) == UCL_ARRAY) {
		if (ucl_array_size(sockobj) == 0) {
			snprintf(errbuf, errlen,
			    "activation.socket must not be empty");
			return (-1);
		}
		it = NULL;
		while ((it_obj = ucl_object_iterate(sockobj, &it, true)) !=
		    NULL) {
			if (n >= SWITCHBOARD_MAX_ACTIVATION_SOCKETS) {
				snprintf(errbuf, errlen,
				    "activation.socket has more than %d entries",
				    SWITCHBOARD_MAX_ACTIVATION_SOCKETS);
				return (-1);
			}
			if (validate_socket_object(it_obj, socketkeys,
			    nsocketkeys, &parsed[n], errbuf, errlen) != 0)
				return (-1);
			n++;
		}
	} else {
		snprintf(errbuf, errlen,
		    "activation.socket must be an object or array of objects");
		return (-1);
	}

	for (i = 0; i < n; i++) {
		unsigned j;

		for (j = i + 1; j < n; j++)
			if (strcmp(parsed[i].name, parsed[j].name) == 0) {
				snprintf(errbuf, errlen,
				    "activation.socket has duplicate name '%s'",
				    parsed[i].name);
				return (-1);
			}
	}
	return (0);
}

/*
 * Parse a resource-limit value.  Accepts a plain integer (bytes/seconds/count)
 * or, for byte quantities, a size string with a K/M/G/T suffix ("512M").
 * Returns 0 and stores the value, or -1 (with *err) on a bad value.  A value
 * of 0 is legal (e.g. core=0 means no core dumps).
 */
static int
cap_parse_size(const ucl_object_t *o, const char *key, int64_t *out,
    char *err, size_t errlen)
{
	if (ucl_object_type(o) == UCL_INT) {
		int64_t v = ucl_object_toint(o);
		if (v < 0) {
			snprintf(err, errlen, "limits.%s must not be negative",
			    key);
			return (-1);
		}
		*out = v;
		return (0);
	}
	if (ucl_object_type(o) == UCL_STRING) {
		const char *s = ucl_object_tostring(o);
		char *endp = NULL;
		long long v;
		int shift;

		errno = 0;
		v = strtoll(s, &endp, 10);
		if (endp == s || v < 0 || errno != 0) {
			snprintf(err, errlen, "limits.%s: bad size '%s'", key, s);
			return (-1);
		}
		while (*endp == ' ')
			endp++;
		switch (*endp) {
		case 'T': case 't': shift = 4; endp++; break;
		case 'G': case 'g': shift = 3; endp++; break;
		case 'M': case 'm': shift = 2; endp++; break;
		case 'K': case 'k': shift = 1; endp++; break;
		case '\0': shift = 0; break;
		default:
			snprintf(err, errlen, "limits.%s: bad suffix in '%s'",
			    key, s);
			return (-1);
		}
		if (*endp != '\0') {
			snprintf(err, errlen, "limits.%s: trailing junk in '%s'",
			    key, s);
			return (-1);
		}
		/* Apply the 1024^shift multiplier with an overflow guard. */
		while (shift-- > 0) {
			if (v > INT64_MAX / 1024) {
				snprintf(err, errlen,
				    "limits.%s: value '%s' overflows", key, s);
				return (-1);
			}
			v *= 1024;
		}
		*out = (int64_t)v;
		return (0);
	}
	snprintf(err, errlen, "limits.%s must be an integer or size string", key);
	return (-1);
}

/*
 * Parse the "umask" key: an octal string ("0077") or an integer.  Stores a
 * mask in [0,0777].  Returns 0 or -1 (with *err).
 */
static int
cap_parse_umask(const ucl_object_t *o, int *out, char *err, size_t errlen)
{
	long v;

	if (ucl_object_type(o) == UCL_STRING) {
		const char *s = ucl_object_tostring(o);
		char *endp = NULL;

		v = strtol(s, &endp, 8);
		if (endp == s || *endp != '\0') {
			snprintf(err, errlen, "umask: bad octal '%s'", s);
			return (-1);
		}
	} else if (ucl_object_type(o) == UCL_INT) {
		v = (long)ucl_object_toint(o);
	} else {
		snprintf(err, errlen, "umask must be an octal string or integer");
		return (-1);
	}
	if (v < 0 || v > 0777) {
		snprintf(err, errlen, "umask must be in the range 0000..0777");
		return (-1);
	}
	*out = (int)v;
	return (0);
}

/*
 * Parse one limits{} entry: a value (soft == hard) or an object
 * { soft = V; hard = V; } with soft <= hard.  *soft stays SVC_LIMIT_UNSET when
 * the entry is a plain value.
 */
static int
cap_parse_limit(const ucl_object_t *o, const char *key, int64_t *hard,
    int64_t *soft, char *err, size_t errlen)
{
	static const char *const splitkeys[] = { "soft", "hard" };
	const ucl_object_t *sv, *hv;
	char sub[64];

	*soft = SVC_LIMIT_UNSET;
	if (ucl_object_type(o) != UCL_OBJECT)
		return (cap_parse_size(o, key, hard, err, errlen));
	snprintf(sub, sizeof(sub), "limits.%s", key);
	if (validate_keys(o, sub, splitkeys, nitems(splitkeys), err,
	    errlen) != 0)
		return (-1);
	sv = ucl_object_lookup(o, "soft");
	hv = ucl_object_lookup(o, "hard");
	if (sv == NULL || hv == NULL) {
		snprintf(err, errlen, "limits.%s needs both soft and hard", key);
		return (-1);
	}
	if (cap_parse_size(hv, key, hard, err, errlen) != 0 ||
	    cap_parse_size(sv, key, soft, err, errlen) != 0)
		return (-1);
	if (*soft > *hard) {
		snprintf(err, errlen, "limits.%s: soft exceeds hard", key);
		return (-1);
	}
	return (0);
}

/*
 * Parse the "level" key into SVC_BAND_*.  Returns 0 or -1 (with *err).
 */
static int
cap_parse_band(const ucl_object_t *o, int *out, char *err, size_t errlen)
{
	const char *s;

	if (ucl_object_type(o) != UCL_STRING) {
		snprintf(err, errlen, "level must be a string");
		return (-1);
	}
	s = ucl_object_tostring(o);
	if (strcmp(s, "standard") == 0)
		*out = SVC_BAND_STANDARD;
	else if (strcmp(s, "background") == 0)
		*out = SVC_BAND_BACKGROUND;
	else if (strcmp(s, "interactive") == 0)
		*out = SVC_BAND_INTERACTIVE;
	else {
		snprintf(err, errlen,
		    "level must be background, standard, or interactive");
		return (-1);
	}
	return (0);
}

/* Parse one cron field: '*' (wildcard) or a decimal in [lo,hi]. */
static int
cap_parse_cal_field(const char *tok, int lo, int hi, int *out, char *err,
    size_t errlen)
{
	char *endp = NULL;
	long v;

	if (strcmp(tok, "*") == 0) {
		*out = SVC_CAL_ANY;
		return (0);
	}
	v = strtol(tok, &endp, 10);
	if (endp == tok || *endp != '\0' || v < lo || v > hi) {
		snprintf(err, errlen, "schedule: field '%s' out of range %d..%d",
		    tok, lo, hi);
		return (-1);
	}
	*out = (int)v;
	return (0);
}

/*
 * Parse a calendar activation spec (launchd StartCalendarInterval).  Accepts a
 * cron-style 5-field string "MIN HOUR MDAY MONTH WDAY" (number or '*'), or a
 * named alias (hourly/daily/midnight/weekly/monthly/yearly).  Returns 0 filling
 * *cal, or -1 (with *err).
 */
static int
cap_parse_calendar(const char *spec, struct svc_calendar *cal, char *err,
    size_t errlen)
{
	char buf[128], *fields[5], *p, *save;
	int n;

	cal->minute = cal->hour = cal->mday = cal->month = cal->wday =
	    SVC_CAL_ANY;

	/* Named aliases. */
	if (strcmp(spec, "hourly") == 0) {
		cal->minute = 0;
		return (0);
	}
	if (strcmp(spec, "daily") == 0 || strcmp(spec, "midnight") == 0) {
		cal->minute = cal->hour = 0;
		return (0);
	}
	if (strcmp(spec, "weekly") == 0) {
		cal->minute = cal->hour = cal->wday = 0;
		return (0);
	}
	if (strcmp(spec, "monthly") == 0) {
		cal->minute = cal->hour = 0;
		cal->mday = 1;
		return (0);
	}
	if (strcmp(spec, "yearly") == 0 || strcmp(spec, "annually") == 0) {
		cal->minute = cal->hour = 0;
		cal->mday = cal->month = 1;
		return (0);
	}

	if (strlcpy(buf, spec, sizeof(buf)) >= sizeof(buf)) {
		snprintf(err, errlen, "schedule: expression too long");
		return (-1);
	}
	n = 0;
	for (p = strtok_r(buf, " \t", &save); p != NULL;
	    p = strtok_r(NULL, " \t", &save)) {
		if (n >= 5) {
			snprintf(err, errlen,
			    "schedule: expected 5 cron fields or an alias");
			return (-1);
		}
		fields[n++] = p;
	}
	if (n != 5) {
		snprintf(err, errlen,
		    "schedule: expected 5 cron fields (min hour mday month wday) "
		    "or an alias (hourly/daily/weekly/monthly)");
		return (-1);
	}
	if (cap_parse_cal_field(fields[0], 0, 59, &cal->minute, err, errlen) ||
	    cap_parse_cal_field(fields[1], 0, 23, &cal->hour, err, errlen) ||
	    cap_parse_cal_field(fields[2], 1, 31, &cal->mday, err, errlen) ||
	    cap_parse_cal_field(fields[3], 1, 12, &cal->month, err, errlen) ||
	    cap_parse_cal_field(fields[4], 0, 6, &cal->wday, err, errlen))
		return (-1);
	return (0);
}

static int
validate_unit_schema(const ucl_object_t *root, char *errbuf, size_t errlen)
{
	static const char *const top[] = {
	    "program", "activation",
	    "restart", "control", "capabilities", "user", "group",
	    "stop_timeout", "max_failures", "arguments", "environment",
	    "protect", "limits", "umask", "level", "ambient", "oom_protect",
	    "watchdog", "visible", "domain", "directories", "attributes", "holds", "launch",
	    "throttle", "nice", "protocol", "roles" };
	static const char *const watchdogkeys[] = { "interval" };
	static const char *const launchkeys[] = { "responsible" };
	static const char *const activationkeys[] = { "exec", "boot", "ipc", "timer",
	    "path", "socket", "schedule", "persistent", "queue_directory",
	    "on_mount", "helper" };
	static const char *const timerkeys[] = { "interval" };
	static const char *const pathkeys[] = { "path" };
	static const char *const limitskeys[] = { "memory", "cpu", "nproc",
	    "nofile", "stack", "fsize", "core", "data", "memlock", "rss" };
	static const char *const capkeys[] = { "system", "isolate" };
	const ucl_object_t *caps, *arr, *v, *x;
	bool exec_application = false;
	ucl_object_iter_t it;
	unsigned n;

	if (ucl_object_type(root) != UCL_OBJECT) {
		snprintf(errbuf, errlen, "manifest must be an object");
		return (-1);
	}
	if (validate_keys(root, "manifest", top, nitems(top), errbuf, errlen) != 0)
		return (-1);
	for (n = 0; n < 3; n++) {
		static const char *const strings[] = { "program", "user", "group" };
		static const size_t limits[] = { PATH_MAX, 64, 64 };
		v = ucl_object_lookup(root, strings[n]);
		if (v != NULL && (ucl_object_type(v) != UCL_STRING ||
		    ucl_object_tostring(v)[0] == '\0' ||
		    strlen(ucl_object_tostring(v)) >= limits[n])) {
			snprintf(errbuf, errlen, "%s must be a non-empty string shorter "
			    "than %zu bytes", strings[n], limits[n]);
			return (-1);
		}
	}
	v = ucl_object_lookup(root, "oom_protect");
	if (v != NULL && (v->next != NULL || ucl_object_type(v) != UCL_BOOLEAN)) {
		snprintf(errbuf, errlen, "oom_protect must be one boolean");
		return (-1);
	}
	v = ucl_object_lookup(root, "roles");
	if (v != NULL && unit_roles(v, NULL, errbuf, errlen) != 0)
		return (-1);
	/*
	 * A private helper cannot carry roles: launched for a supervised
	 * requester it would follow that requester's queue and run without
	 * them (dq-supervision-follows-responsibility.md R-D11, L8; FSB
	 * refuses such a launch instead).
	 */
	if (v != NULL) {
		const ucl_object_t *act = ucl_object_lookup(root, "activation");
		const ucl_object_t *h = act != NULL ?
		    ucl_object_lookup(act, "helper") : NULL;

		if (h != NULL && ucl_object_type(h) == UCL_BOOLEAN &&
		    ucl_object_toboolean(h)) {
			snprintf(errbuf, errlen, "roles cannot be declared by "
			    "a private helper (activation.helper)");
			return (-1);
		}
	}
	v = ucl_object_lookup(root, "protocol");
	if (v != NULL) {
		const ucl_object_t *ambient;

		if (v->next != NULL || ucl_object_type(v) != UCL_STRING ||
		    v->len != strlen(ucl_object_tostring(v)) ||
		    (strcmp(ucl_object_tostring(v), "bsdchannel") != 0 &&
		    strcmp(ucl_object_tostring(v), "unix") != 0)) {
			snprintf(errbuf, errlen, "protocol must be bsdchannel or unix");
			return (-1);
		}
		if (strcmp(ucl_object_tostring(v), "unix") == 0) {
			ambient = ucl_object_lookup(root, "ambient");
			if (ambient == NULL || ambient->next != NULL ||
			    ucl_object_type(ambient) != UCL_BOOLEAN ||
			    !ucl_object_toboolean(ambient)) {
				snprintf(errbuf, errlen, "unix protocol requires ambient = true");
				return (-1);
			}
		}
	}
	v = ucl_object_lookup(root, "program");
	if (v != NULL && !valid_program_name(ucl_object_tostring(v))) {
		snprintf(errbuf, errlen,
		    "program must be one valid name below bin/");
		return (-1);
	}
	v = ucl_object_lookup(root, "restart");
	if (v != NULL && (ucl_object_type(v) != UCL_STRING ||
	    (strcmp(ucl_object_tostring(v), "never") != 0 &&
	    strcmp(ucl_object_tostring(v), "always") != 0 &&
	    strcmp(ucl_object_tostring(v), "on-failure") != 0 &&
	    strcmp(ucl_object_tostring(v), "on-crash") != 0))) {
		snprintf(errbuf, errlen, "invalid restart policy");
		return (-1);
	}
	v = ucl_object_lookup(root, "control");
	if (v != NULL && (ucl_object_type(v) != UCL_STRING ||
	    (strcmp(ucl_object_tostring(v), "core") != 0 &&
	    strcmp(ucl_object_tostring(v), "system") != 0 &&
	    strcmp(ucl_object_tostring(v), "user") != 0))) {
		snprintf(errbuf, errlen,
		    "control must be \"core\", \"system\", or \"user\"");
		return (-1);
	}
	/*
	 * visible — the domain kinds that may resolve this unit's provides
	 * names.  An array of "user"/"system" strings (a bare string is also
	 * accepted).  "system" is always implied; listing "user" opts the unit's
	 * names into USER-domain visibility.  Absent = SYSTEM-only (the default).
	 */
	v = ucl_object_lookup(root, "visible");
	if (v != NULL) {
		const ucl_object_t *rv;
		ucl_object_iter_t rit = NULL;

		if (ucl_object_type(v) != UCL_ARRAY &&
		    ucl_object_type(v) != UCL_STRING) {
			snprintf(errbuf, errlen,
			    "visible must be a string or an array of strings");
			return (-1);
		}
		while ((rv = ucl_iterate_object(v, &rit, true)) != NULL) {
			const char *s;

			if (ucl_object_type(rv) != UCL_STRING) {
				snprintf(errbuf, errlen,
				    "visible entries must be strings");
				return (-1);
			}
			s = ucl_object_tostring(rv);
			if (strcmp(s, "user") != 0 && strcmp(s, "system") != 0) {
				snprintf(errbuf, errlen, "visible entry must be "
				    "\"user\" or \"system\", not \"%s\"", s);
				return (-1);
			}
		}
	}
	/*
	 * domain — the operating domain this unit's own lookups run in.  A single
	 * string "system" or "user"; absent defers to the bundle-class default.
	 */
	v = ucl_object_lookup(root, "domain");
	if (v != NULL && (ucl_object_type(v) != UCL_STRING ||
	    (strcmp(ucl_object_tostring(v), "system") != 0 &&
	    strcmp(ucl_object_tostring(v), "user") != 0))) {
		snprintf(errbuf, errlen,
		    "domain must be \"system\" or \"user\"");
		return (-1);
	}
	/*
	 * attributes — software attributes used when looking up endpoints
	 * (docs/book/src/plane/attributes.md).  A string or array of reverse-domain
	 * names; "*" is never legal here.  Absent = the empty set.
	 */
	v = ucl_object_lookup(root, "attributes");
	if (v != NULL && ucl_object_lookup(root, "holds") != NULL) {
		snprintf(errbuf, errlen, "attributes and legacy holds cannot be combined");
		return (-1);
	}
	/* Upgrade compatibility only: never merge two authority declarations. */
	if (v == NULL)
		v = ucl_object_lookup(root, "holds");
	if (v != NULL && validate_anointment_names(v, "attributes",
	    CAPBUNDLE_MAX_ANOINTMENTS, errbuf, errlen) != 0)
		return (-1);
	/*
	 * directories — absolute resource directories switchboard delivers as
	 * descriptors (born-in-capmode).  An array of absolute path strings, no
	 * "." / ".." traversal.
	 */
	v = ucl_object_lookup(root, "directories");
	if (v != NULL) {
		const ucl_object_t *dv;
		ucl_object_iter_t dit = NULL;
		unsigned ndir = 0;

		if (ucl_object_type(v) != UCL_ARRAY) {
			snprintf(errbuf, errlen, "directories must be an array");
			return (-1);
		}
		while ((dv = ucl_iterate_object(v, &dit, true)) != NULL) {
			const char *s;

			if (++ndir > SWITCHBOARD_MAX_RESOURCE_DIRS) {
				snprintf(errbuf, errlen, "too many directories "
				    "(max %u)", SWITCHBOARD_MAX_RESOURCE_DIRS);
				return (-1);
			}
			if (ucl_object_type(dv) != UCL_STRING) {
				snprintf(errbuf, errlen,
				    "directories entries must be strings");
				return (-1);
			}
			s = ucl_object_tostring(dv);
			if (s[0] != '/' || strstr(s, "/../") != NULL ||
			    strlen(s) >= PATH_MAX) {
				snprintf(errbuf, errlen, "directory must be an "
				    "absolute path without '..' (\"%s\")", s);
				return (-1);
			}
		}
	}
	v = ucl_object_lookup(root, "stop_timeout");
	if (v != NULL && (ucl_object_type(v) != UCL_INT ||
	    ucl_object_toint(v) < 1 || ucl_object_toint(v) > 300)) {
		snprintf(errbuf, errlen, "stop_timeout must be between 1 and 300");
		return (-1);
	}
	v = ucl_object_lookup(root, "max_failures");
	if (v != NULL && (ucl_object_type(v) != UCL_INT ||
	    ucl_object_toint(v) < 1 || ucl_object_toint(v) > 100)) {
		snprintf(errbuf, errlen, "max_failures must be between 1 and 100");
		return (-1);
	}
	v = ucl_object_lookup(root, "throttle");
	if (v != NULL && (ucl_object_type(v) != UCL_INT ||
	    ucl_object_toint(v) < 1 || ucl_object_toint(v) > 3600)) {
		snprintf(errbuf, errlen, "throttle must be between 1 and 3600");
		return (-1);
	}
	v = ucl_object_lookup(root, "nice");
	if (v != NULL && (ucl_object_type(v) != UCL_INT ||
	    ucl_object_toint(v) < -20 || ucl_object_toint(v) > 20)) {
		snprintf(errbuf, errlen, "nice must be between -20 and 20");
		return (-1);
	}

	/*
	 * watchdog{} — liveness heartbeat deadline.  An object carrying a single
	 * integer `interval` (seconds); a RUNNING unit that fails to ping within
	 * it is presumed wedged and restarted.
	 */
	/*
	 * launch { responsible = [...] } — who may cause this unit to exist,
	 * matched against the party the launcher records before it forks
	 * anything.  Absent leaves the unit unconstrained.
	 */
	v = ucl_object_lookup(root, "launch");
	if (v != NULL) {
		const ucl_object_t *resp, *act, *boot;

		if (ucl_object_type(v) != UCL_OBJECT) {
			snprintf(errbuf, errlen, "launch must be an object "
			    "with a 'responsible' string or array");
			return (-1);
		}
		if (validate_keys(v, "launch", launchkeys,
		    nitems(launchkeys), errbuf, errlen) != 0)
			return (-1);
		resp = ucl_object_lookup(v, "responsible");
		if (resp == NULL) {
			snprintf(errbuf, errlen,
			    "launch requires a 'responsible' list");
			return (-1);
		}
		if (validate_responsible_names(resp, errbuf, errlen) != 0)
			return (-1);
		/*
		 * A boot-activated unit is launched by the switchboard, so a
		 * constraint that excludes it would refuse the unit's own boot.
		 */
		act = ucl_object_lookup(root, "activation");
		boot = act != NULL ? ucl_object_lookup(act, "boot") : NULL;
		if (boot != NULL && ucl_object_type(boot) == UCL_BOOLEAN &&
		    ucl_object_toboolean(boot)) {
			const ucl_object_t *re;
			ucl_object_iter_t rit = NULL;
			bool ok = false;

			while ((re = ucl_iterate_object(resp, &rit,
			    true)) != NULL)
				if (ucl_object_type(re) == UCL_STRING &&
				    strcmp(ucl_object_tostring(re),
				    "switchboard") == 0)
					ok = true;
			if (!ok) {
				snprintf(errbuf, errlen, "a boot-activated "
				    "unit must allow \"switchboard\" in "
				    "launch.responsible");
				return (-1);
			}
		}
	}

	v = ucl_object_lookup(root, "watchdog");
	if (v != NULL) {
		const ucl_object_t *interval;

		if (ucl_object_type(v) != UCL_OBJECT) {
			snprintf(errbuf, errlen,
			    "watchdog must be an object with an integer "
			    "'interval' (seconds)");
			return (-1);
		}
		if (validate_keys(v, "watchdog", watchdogkeys,
		    nitems(watchdogkeys), errbuf, errlen) != 0)
			return (-1);
		interval = ucl_object_lookup(v, "interval");
		if (interval == NULL) {
			snprintf(errbuf, errlen,
			    "watchdog requires an 'interval' (seconds)");
			return (-1);
		}
		if (ucl_object_type(interval) != UCL_INT ||
		    ucl_object_toint(interval) < 1 ||
		    ucl_object_toint(interval) > CAPBUNDLE_MAX_WATCHDOG_INTERVAL) {
			snprintf(errbuf, errlen,
			    "watchdog.interval must be between 1 and %d seconds",
			    CAPBUNDLE_MAX_WATCHDOG_INTERVAL);
			return (-1);
		}
	}

	/*
	 * limits{} — pre-exec setrlimit ceilings.  Each present key must parse as
	 * a non-negative integer or (for byte quantities) a K/M/G/T size string.
	 */
	v = ucl_object_lookup(root, "limits");
	if (v != NULL) {
		const ucl_object_t *lv;
		unsigned li;
		int64_t scratch, scratch_soft;

		if (ucl_object_type(v) != UCL_OBJECT) {
			snprintf(errbuf, errlen, "limits must be an object");
			return (-1);
		}
		if (validate_keys(v, "limits", limitskeys, nitems(limitskeys),
		    errbuf, errlen) != 0)
			return (-1);
		for (li = 0; li < nitems(limitskeys); li++) {
			lv = ucl_object_lookup(v, limitskeys[li]);
			if (lv != NULL && cap_parse_limit(lv, limitskeys[li],
			    &scratch, &scratch_soft, errbuf, errlen) != 0)
				return (-1);
		}
	}

	/* umask — octal string or integer in 0000..0777. */
	v = ucl_object_lookup(root, "umask");
	if (v != NULL) {
		int scratch;

		if (cap_parse_umask(v, &scratch, errbuf, errlen) != 0)
			return (-1);
	}

	/* level — service level (scheduling class) name. */
	v = ucl_object_lookup(root, "level");
	if (v != NULL) {
		int scratch;

		if (cap_parse_band(v, &scratch, errbuf, errlen) != 0)
			return (-1);
	}

	if (validate_string_list(root, "arguments", SWITCHBOARD_MAX_ARGUMENTS,
	    SWITCHBOARD_ARGUMENT_MAX, false, errbuf, errlen) != 0)
		return (-1);

	arr = ucl_object_lookup(root, "activation");
	if (arr == NULL) {
		snprintf(errbuf, errlen, "manifest requires an activation object");
		return (-1);
	}
	if (validate_keys(arr, "activation", activationkeys,
	    nitems(activationkeys), errbuf, errlen) != 0)
		return (-1);
	{
		const ucl_object_t *exec = ucl_object_lookup(arr, "exec");
		static const char *const exec_activation[] = { "exec" };
		static const char *const exec_keys[] = {
		    "program", "activation", "attributes", "holds", "domain" };

		if (exec != NULL && ucl_object_type(exec) != UCL_BOOLEAN) {
			snprintf(errbuf, errlen, "activation.exec must be a boolean");
			return (-1);
		}
		exec_application = exec != NULL && ucl_object_toboolean(exec);
		if (exec_application &&
		    (validate_keys(arr, "exec activation", exec_activation,
		    nitems(exec_activation), errbuf, errlen) != 0 ||
		    validate_keys(root, "exec application", exec_keys,
		    nitems(exec_keys), errbuf, errlen) != 0))
			return (-1);
	}
	v = ucl_object_lookup(arr, "boot");
	if (v != NULL && ucl_object_type(v) != UCL_BOOLEAN) {
		snprintf(errbuf, errlen, "activation.boot must be a boolean");
		return (-1);
	}
	if (validate_ipc_list(arr, errbuf, errlen) != 0)
		return (-1);
	x = ucl_object_lookup(arr, "ipc");

	/*
	 * activation.timer — monotonic interval source (Phase 5).  Only a fixed
	 *  monotonic period, so interval must be a positive integer
	 * count of seconds.  Calendar/cron strings, persistent catch-up, and
	 * user schedules are deliberately rejected (fail closed) until their
	 * clock-change/suspend/duplicate-fire/crash semantics are specified.
	 */
	{
		const ucl_object_t *timer, *interval;

		timer = ucl_object_lookup(arr, "timer");
		if (timer != NULL) {
			if (ucl_object_type(timer) != UCL_OBJECT) {
				snprintf(errbuf, errlen,
				    "activation.timer must be an object with an "
				    "integer 'interval' (monotonic seconds)");
				return (-1);
			}
			if (validate_keys(timer, "activation.timer", timerkeys,
			    nitems(timerkeys), errbuf, errlen) != 0)
				return (-1);
			interval = ucl_object_lookup(timer, "interval");
			if (interval == NULL) {
				snprintf(errbuf, errlen,
				    "activation.timer requires an 'interval' "
				    "(monotonic seconds)");
				return (-1);
			}
			if (ucl_object_type(interval) != UCL_INT) {
				snprintf(errbuf, errlen,
				    "activation.timer.interval must be an integer "
				    "count of monotonic seconds; calendar and cron "
				    "expressions are not supported");
				return (-1);
			}
			if (ucl_object_toint(interval) < 1 ||
			    ucl_object_toint(interval) > CAPBUNDLE_MAX_TIMER_INTERVAL) {
				snprintf(errbuf, errlen,
				    "activation.timer.interval must be between 1 and "
				    "%d seconds", CAPBUNDLE_MAX_TIMER_INTERVAL);
				return (-1);
			}
		}
	}

	/*
	 * activation.path — kqueue vnode source (Phase 5).  An absolute,
	 * length-bounded path switchboard watches for change events.  Events are
	 * only hints: the consumer must re-inspect the path after activation.
	 */
	{
		const ucl_object_t *pathobj, *pv;
		const char *ps;

		pathobj = ucl_object_lookup(arr, "path");
		if (pathobj != NULL) {
			if (ucl_object_type(pathobj) != UCL_OBJECT) {
				snprintf(errbuf, errlen,
				    "activation.path must be an object with an "
				    "absolute 'path' string");
				return (-1);
			}
			if (validate_keys(pathobj, "activation.path", pathkeys,
			    nitems(pathkeys), errbuf, errlen) != 0)
				return (-1);
			pv = ucl_object_lookup(pathobj, "path");
			if (pv == NULL || ucl_object_type(pv) != UCL_STRING) {
				snprintf(errbuf, errlen,
				    "activation.path requires a 'path' string");
				return (-1);
			}
			ps = ucl_object_tostring(pv);
			if (ps[0] != '/') {
				snprintf(errbuf, errlen,
				    "activation.path.path must be absolute");
				return (-1);
			}
			if (ps[0] == '\0' || strlen(ps) >= PATH_MAX) {
				snprintf(errbuf, errlen,
				    "activation.path.path must be a non-empty "
				    "string shorter than %d bytes", PATH_MAX);
				return (-1);
			}
		}
	}

	/*
	 * activation.schedule — calendar source (launchd StartCalendarInterval).
	 * A cron-style 5-field string or a named alias; validated by parsing it.
	 * activation.persistent — anacron-style catch-up (boolean); only
	 * meaningful with a schedule.
	 */
	{
		const ucl_object_t *sched, *pers;
		struct svc_calendar caltmp;

		sched = ucl_object_lookup(arr, "schedule");
		if (sched != NULL) {
			if (ucl_object_type(sched) != UCL_STRING) {
				snprintf(errbuf, errlen,
				    "activation.schedule must be a cron string or "
				    "alias");
				return (-1);
			}
			if (cap_parse_calendar(ucl_object_tostring(sched),
			    &caltmp, errbuf, errlen) != 0)
				return (-1);
			/*
			 * A unit has one timer slot: a monotonic interval and a
			 * wall-clock schedule cannot both drive it.
			 */
			if (ucl_object_lookup(arr, "timer") != NULL) {
				snprintf(errbuf, errlen,
				    "activation.timer and activation.schedule are "
				    "mutually exclusive");
				return (-1);
			}
		}
		pers = ucl_object_lookup(arr, "persistent");
		if (pers != NULL && ucl_object_type(pers) != UCL_BOOLEAN) {
			snprintf(errbuf, errlen,
			    "activation.persistent must be a boolean");
			return (-1);
		}
		if (pers != NULL && sched == NULL) {
			snprintf(errbuf, errlen,
			    "activation.persistent requires a schedule");
			return (-1);
		}
	}

	/*
	 * activation.queue_directory — spool-drain source (launchd
	 * QueueDirectories): an absolute directory kept drained while non-empty.
	 * activation.on_mount — start on any filesystem mount (boolean).
	 */
	{
		const ucl_object_t *qd, *om;

		qd = ucl_object_lookup(arr, "queue_directory");
		if (qd != NULL) {
			const char *qs;

			if (ucl_object_type(qd) != UCL_STRING) {
				snprintf(errbuf, errlen,
				    "activation.queue_directory must be an absolute "
				    "path string");
				return (-1);
			}
			qs = ucl_object_tostring(qd);
			if (qs[0] != '/' || strlen(qs) >= PATH_MAX) {
				snprintf(errbuf, errlen,
				    "activation.queue_directory must be absolute and "
				    "shorter than %d bytes", PATH_MAX);
				return (-1);
			}
		}
		om = ucl_object_lookup(arr, "on_mount");
		if (om != NULL && ucl_object_type(om) != UCL_BOOLEAN) {
			snprintf(errbuf, errlen,
			    "activation.on_mount must be a boolean");
			return (-1);
		}
	}

	/*
	 * activation.socket — manager-owned listener source (Phase 4).  switchboard
	 * binds and holds the listening socket; the first inbound connection is
	 * the demand that launches the unit, and the listener is delivered to it
	 * by logical name.  A single object or an array of objects is accepted.
	 */
	if (validate_socket_block(arr, socket_object_keys,
	    nitems(socket_object_keys), errbuf, errlen) != 0)
		return (-1);

	{
		const ucl_object_t *helper = ucl_object_lookup(arr, "helper");

		if (helper != NULL && ucl_object_type(helper) != UCL_BOOLEAN) {
			snprintf(errbuf, errlen,
			    "activation.helper must be a boolean");
			return (-1);
		}
		/*
		 * A private helper is launched on request by a bundle sibling
		 * (service_helper_open), so it needs no other demand source and
		 * publishes no system.* ipc name.
		 */
		if (helper != NULL && ucl_object_toboolean(helper) &&
		    x != NULL) {
			snprintf(errbuf, errlen,
			    "a helper unit must not publish an ipc name");
			return (-1);
		}
		if (!exec_application &&
		    (v == NULL || !ucl_object_toboolean(v)) && x == NULL &&
		    (helper == NULL || !ucl_object_toboolean(helper)) &&
		    ucl_object_lookup(arr, "timer") == NULL &&
		    ucl_object_lookup(arr, "path") == NULL &&
		    ucl_object_lookup(arr, "socket") == NULL &&
		    ucl_object_lookup(arr, "schedule") == NULL &&
		    ucl_object_lookup(arr, "queue_directory") == NULL &&
		    ucl_object_lookup(arr, "on_mount") == NULL) {
			snprintf(errbuf, errlen,
			    "activation requires boot=true, at least one ipc "
			    "name, a timer, a path, a socket, a schedule, a "
			    "queue_directory, on_mount, helper=true, or exec=true");
			return (-1);
		}
	}
	if (x != NULL && ucl_object_type(x) == UCL_ARRAY &&
	    ucl_array_size(x) == 0) {
		snprintf(errbuf, errlen, "activation.ipc must not be empty");
		return (-1);
	}

	/* Per-entry ipc name/requires rules are enforced by validate_ipc_list(). */

	/* Arguments are deliberately an array: a scalar is too easy to mistake
	 * for shell text, and switchboard never performs shell splitting. */
	arr = ucl_object_lookup(root, "arguments");
	if (arr != NULL && ucl_object_type(arr) != UCL_ARRAY) {
		snprintf(errbuf, errlen, "arguments must be an array");
		return (-1);
	}

	arr = ucl_object_lookup(root, "environment");
	if (arr != NULL) {
		if (ucl_object_type(arr) != UCL_OBJECT) {
			snprintf(errbuf, errlen, "environment must be an object");
			return (-1);
		}
		n = 0;
		it = NULL;
		while ((v = ucl_object_iterate(arr, &it, true)) != NULL) {
			const char *key = ucl_object_key(v), *p;
			if (++n > SWITCHBOARD_MAX_ENVIRONMENT || key == NULL ||
			    key[0] == '\0' || strncmp(key, "CAPSULE_", 8) == 0 ||
			    strncmp(key, "SWITCHBOARD_", 12) == 0 ||
			    strcmp(key, "SERVICE_BOOTSTRAP_FD") == 0 ||
			    strcmp(key, "CAPABILITY_UNIT_DIR") == 0 ||
			    strcmp(key, "NETWORKCMP") == 0 ||
			    strcmp(key, "CRYPTOCMP") == 0 ||
			    strcmp(key, "LOGCMP") == 0 ||
			    strcmp(key, "TRACECMP") == 0 ||
			    strcmp(key, "NOTIFY") == 0 ||
			    ucl_object_type(v) != UCL_STRING) {
				snprintf(errbuf, errlen, "invalid environment entry");
				return (-1);
			}
			for (p = key; *p != '\0'; p++)
				if (!(isalnum((unsigned char)*p) || *p == '_') ||
				    (p == key && isdigit((unsigned char)*p))) {
					snprintf(errbuf, errlen,
					    "invalid environment name '%s'", key);
					return (-1);
				}
			if (strlen(key) + strlen(ucl_object_tostring(v)) + 2 >
			    SWITCHBOARD_ENVIRONMENT_MAX) {
				snprintf(errbuf, errlen, "environment entry '%s' is too long",
				    key);
				return (-1);
			}
		}
	}

	caps = ucl_object_lookup(root, "capabilities");
	if (caps == NULL)
		return (0);
	if (ucl_object_type(caps) != UCL_OBJECT) {
		snprintf(errbuf, errlen, "capabilities must be an object");
		return (-1);
	}
	if (validate_keys(caps, "capabilities", capkeys, nitems(capkeys),
	    errbuf, errlen) != 0)
		return (-1);

#define VALIDATE_CAP_ARRAY(name, max) do { \
	arr = ucl_object_lookup(caps, (name)); \
	if (arr != NULL && ucl_object_type(arr) != UCL_ARRAY) { \
		snprintf(errbuf, errlen, "capabilities.%s must be an array", (name)); \
		return (-1); \
	} \
	if (arr != NULL && ucl_array_size(arr) > (unsigned)(max)) { \
		snprintf(errbuf, errlen, "capabilities.%s has too many entries", (name)); \
		return (-1); \
	} \
} while (0)
	VALIDATE_CAP_ARRAY("system", nitems(gate_names));
#undef VALIDATE_CAP_ARRAY

	arr = ucl_object_lookup(caps, "system");
	it = NULL;
	n = 0;
	while (arr != NULL && (v = ucl_object_iterate(arr, &it, true)) != NULL) {
		bool found = false;
		unsigned gi;
		if (ucl_object_type(v) != UCL_STRING) {
			snprintf(errbuf, errlen, "invalid capabilities.system entry");
			return (-1);
		}
		for (gi = 0; gi < nitems(gate_names); gi++)
			if (strcmp(ucl_object_tostring(v), gate_names[gi].name) == 0)
				found = true;
		if (!found) {
			snprintf(errbuf, errlen, "unknown system gate '%s'",
			    ucl_object_tostring(v));
			return (-1);
		}
		for (unsigned i = 0; i < n; i++)
			if (strcmp(ucl_object_tostring(ucl_array_find_index(arr, i)),
			    ucl_object_tostring(v)) == 0) {
				snprintf(errbuf, errlen,
				    "duplicate system gate '%s'",
				    ucl_object_tostring(v));
				return (-1);
			}
		n++;
	}

	/*
	 * capabilities.isolate — per-OID sysctl isolation set (Phase 2).  Must be
	 * an array of non-empty, bounded strings, capped at SWITCHBOARD_MAX_SYSCTL_
	 * ISOLATE, and only meaningful alongside the "sysctl" gate.  Names are not
	 * resolved here (that is switchboard's launch-time sysctlnametomib job); this
	 * only enforces shape and the gate coupling, fail-closed.
	 */
	arr = ucl_object_lookup(caps, "isolate");
	if (arr != NULL) {
		bool sysctl_gated = false;
		const ucl_object_t *sysarr;
		ucl_object_iter_t sit;

		if (ucl_object_type(arr) != UCL_ARRAY) {
			snprintf(errbuf, errlen,
			    "capabilities.isolate must be an array");
			return (-1);
		}
		if (ucl_array_size(arr) > SWITCHBOARD_MAX_SYSCTL_ISOLATE) {
			snprintf(errbuf, errlen,
			    "capabilities.isolate has too many entries (max %u)",
			    (unsigned)SWITCHBOARD_MAX_SYSCTL_ISOLATE);
			return (-1);
		}
		sysarr = ucl_object_lookup(caps, "system");
		sit = NULL;
		while (sysarr != NULL &&
		    (v = ucl_object_iterate(sysarr, &sit, true)) != NULL) {
			if (ucl_object_type(v) == UCL_STRING &&
			    strcmp(ucl_object_tostring(v), "sysctl") == 0)
				sysctl_gated = true;
		}
		if (!sysctl_gated) {
			snprintf(errbuf, errlen, "capabilities.isolate requires "
			    "the \"sysctl\" system gate");
			return (-1);
		}
		it = NULL;
		while ((v = ucl_object_iterate(arr, &it, true)) != NULL) {
			const char *s;

			if (ucl_object_type(v) != UCL_STRING) {
				snprintf(errbuf, errlen,
				    "capabilities.isolate entries must be strings");
				return (-1);
			}
			s = ucl_object_tostring(v);
			if (s[0] == '\0') {
				snprintf(errbuf, errlen,
				    "capabilities.isolate entry must not be empty");
				return (-1);
			}
			if (strlen(s) >= SWITCHBOARD_SYSCTL_NAME_MAX) {
				snprintf(errbuf, errlen, "capabilities.isolate "
				    "OID name '%s' too long", s);
				return (-1);
			}
		}
	}

	return (0);
}

/* --- UCL parsing helpers --- */

static void
parse_string_field(const ucl_object_t *obj, const char *key,
    char *dst, size_t dstsz)
{
	const ucl_object_t *v;

	v = ucl_object_lookup(obj, key);
	if (v != NULL && ucl_object_type(v) == UCL_STRING)
		strlcpy(dst, ucl_object_tostring(v), dstsz);
}

static void
parse_string_array_n(const ucl_object_t *obj, const char *key,
    void *dst, size_t elemsz, unsigned max, unsigned *count)
{
	const ucl_object_t *arr, *elem;
	ucl_object_iter_t it;

	*count = 0;
	arr = ucl_object_lookup(obj, key);
	if (arr == NULL)
		return;

	if (ucl_object_type(arr) == UCL_STRING) {
		/* Single string, not an array. */
		const char *s = ucl_object_tostring(arr);
		if (s[0] != '\0') {
			strlcpy((char *)dst, s, elemsz);
			*count = 1;
		}
		return;
	}

	if (ucl_object_type(arr) != UCL_ARRAY)
		return;

	it = NULL;
	while (*count < max &&
	    (elem = ucl_object_iterate(arr, &it, true)) != NULL) {
		if (ucl_object_type(elem) == UCL_STRING) {
			const char *s = ucl_object_tostring(elem);
			if (s[0] == '\0')
				continue;
			strlcpy((char *)dst + (*count) * elemsz, s, elemsz);
			(*count)++;
		}
	}
}

/*
 * Record activation.ipc (already validated by validate_ipc_list()) into
 * provides[] and the parallel requires[]/nrequires[]: a bare-string entry or
 * an object without `requires` yields nrequires 0 (open endpoint).
 */
static void
parse_ipc_list(const ucl_object_t *activation, struct capbundle_service *svc)
{
	const ucl_object_t *arr, *e, *req, *r;
	ucl_object_iter_t it = NULL, rit;
	const char *name;
	unsigned i, j;

	svc->nprovides = 0;
	memset(svc->nrequires, 0, sizeof(svc->nrequires));
	arr = ucl_object_lookup(activation, "ipc");
	if (arr == NULL)
		return;
	while (svc->nprovides < CAPBUNDLE_MAX_PROVIDES &&
	    (e = ucl_iterate_object(arr, &it, true)) != NULL) {
		name = ipc_entry_name(e);
		if (name == NULL || name[0] == '\0')
			continue;
		i = svc->nprovides;
		strlcpy(svc->provides[i], name, sizeof(svc->provides[i]));
		req = ucl_object_type(e) == UCL_OBJECT ?
		    ucl_object_lookup(e, "requires") : NULL;
		rit = NULL;
		j = 0;
		while (req != NULL && j < CAPBUNDLE_MAX_REQUIRES &&
		    (r = ucl_iterate_object(req, &rit, true)) != NULL) {
			if (ucl_object_type(r) != UCL_STRING ||
			    ucl_object_tostring(r)[0] == '\0')
				continue;
			strlcpy(svc->requires[i][j], ucl_object_tostring(r),
			    sizeof(svc->requires[i][j]));
			j++;
		}
		svc->nrequires[i] = j;
		svc->nprovides++;
	}
}

static int
parse_restart_policy(const ucl_object_t *obj, const char *path)
{
	const ucl_object_t *v;
	const char *s;

	v = ucl_object_lookup(obj, "restart");
	if (v == NULL || ucl_object_type(v) != UCL_STRING)
		return (CAPBUNDLE_RESTART_NEVER);

	s = ucl_object_tostring(v);
	if (strcmp(s, "always") == 0)
		return (CAPBUNDLE_RESTART_ALWAYS);
	if (strcmp(s, "never") == 0)
		return (CAPBUNDLE_RESTART_NEVER);
	if (strcmp(s, "on-failure") == 0)
		return (CAPBUNDLE_RESTART_ON_FAILURE);
	if (strcmp(s, "on-crash") == 0)
		return (CAPBUNDLE_RESTART_ON_CRASH);
	syslog(LOG_WARNING, "capbundle %s: unknown restart policy: %s",
	    path, s);
	return (CAPBUNDLE_RESTART_NEVER);
}

/*
 * Management class (§5).  Absent key defaults to SVC_MGMT_SYSTEM, preserving
 * the historical all-system behaviour of the base bundles.  The schema
 * validator has already rejected any string other than core/system/user, so an
 * unrecognised value here can only mean the parser was invoked without that
 * validation; fail safe to the most restrictive interpretation that is still a
 * valid default (system) and log it.
 */
static int
parse_management_class(const ucl_object_t *obj, const char *path)
{
	const ucl_object_t *v;
	const char *s;

	v = ucl_object_lookup(obj, "control");
	if (v == NULL || ucl_object_type(v) != UCL_STRING)
		return (SVC_MGMT_SYSTEM);

	s = ucl_object_tostring(v);
	if (strcmp(s, "system") == 0)
		return (SVC_MGMT_SYSTEM);
	if (strcmp(s, "core") == 0)
		return (SVC_MGMT_CORE);
	if (strcmp(s, "user") == 0)
		return (SVC_MGMT_USER);
	syslog(LOG_WARNING, "capbundle %s: unknown management class: %s",
	    path, s);
	return (SVC_MGMT_SYSTEM);
}

static uint32_t
parse_cap_system(const ucl_object_t *obj, const char *path)
{
	const ucl_object_t *caps, *sys, *elem;
	ucl_object_iter_t it;
	uint32_t mask;
	unsigned gi;
	bool found;

	mask = 0;
	caps = ucl_object_lookup(obj, "capabilities");
	if (caps == NULL)
		return (0);

	sys = ucl_object_lookup(caps, "system");
	if (sys == NULL)
		return (0);

	it = NULL;
	while ((elem = ucl_object_iterate(sys, &it, true)) != NULL) {
		if (ucl_object_type(elem) != UCL_STRING)
			continue;
		const char *gate = ucl_object_tostring(elem);
		found = false;
		for (gi = 0; gi < nitems(gate_names); gi++) {
			if (strcmp(gate, gate_names[gi].name) == 0) {
				mask |= gate_names[gi].gate;
				found = true;
				break;
			}
		}
		if (!found) {
			syslog(LOG_WARNING,
			    "capbundle %s: unknown system gate: %s",
			    path, gate);
		}
	}
	return (mask);
}

/*
 * Per-OID sysctl isolation set (docs/book/src/capability/system-gates.md, Phase 2).
 *
 * Parses capabilities.isolate = ["kern.foo", ...] into svc->sysctl_isolate.
 * The list is only meaningful when the "sysctl" system gate is declared; that
 * relationship is enforced by validate_unit_schema() and again at launch, not
 * here.  Names are copied verbatim (switchboard resolves them to MIBs via
 * sysctlnametomib(3) at launch); over-long names and entries beyond the cap are
 * dropped by parse_string_array_n's bounds, matching every other list field.
 */
static void
parse_cap_sysctl_isolate(const ucl_object_t *obj, struct capbundle_service *svc)
{
	const ucl_object_t *caps;

	svc->n_sysctl_isolate = 0;
	caps = ucl_object_lookup(obj, "capabilities");
	if (caps == NULL)
		return;
	parse_string_array_n(caps, "isolate", svc->sysctl_isolate,
	    sizeof(svc->sysctl_isolate[0]), SWITCHBOARD_MAX_SYSCTL_ISOLATE,
	    &svc->n_sysctl_isolate);
}

/*
 * Launcher-applied protection policy.  A "protect" array of flag names is
 * mapped to a capprotect CP_SF_* bitmask that switchboard installs on the process
 * (by its process descriptor) at pdfork(2) time.  The group aliases "protect"
 * and "restrict" expand to the standard outward and self restriction sets; the
 * union "all" applies everything.
 */
static int
parse_protect_flags(const ucl_object_t *obj, uint32_t *out,
    char *errbuf, size_t errlen)
{
	static const struct { const char *name; uint32_t flag; } protect_names[] = {
		{ "ptrace", CP_SF_PTRACE },	{ "signal", CP_SF_SIGNAL },
		{ "visible", CP_SF_VISIBLE },	{ "wait", CP_SF_WAIT },
		{ "sigkill", CP_SF_SIGKILL },	{ "sigcont", CP_SF_SIGCONT },
		{ "sched", CP_SF_SCHED },	{ "core", CP_SF_CORE },
		{ "ktrace", CP_SF_KTRACE },	{ "noprivs", CP_SF_NOPRIVS },
		{ "nofork", CP_SF_NOFORK },	{ "noipc", CP_SF_NOIPC },
		{ "nofdrecv", CP_SF_NOFDRECV },	{ "noexec", CP_SF_NOEXEC },
		{ "nosock", CP_SF_NOSOCK },
		{ "protect", CP_SF_PROTECT },	{ "restrict", CP_SF_RESTRICT },
		{ "all", CP_SF_ALL },
	};
	const ucl_object_t *arr, *elem;
	ucl_object_iter_t it;
	uint32_t mask;
	unsigned pi;
	bool found;

	*out = 0;
	arr = ucl_object_lookup(obj, "protect");
	if (arr == NULL)
		return (0);
	if (ucl_object_type(arr) != UCL_ARRAY || arr->next != NULL) {
		snprintf(errbuf, errlen, "protect must be one array of flag names");
		return (-1);
	}
	mask = 0;
	it = NULL;
	while ((elem = ucl_object_iterate(arr, &it, true)) != NULL) {
		const char *name;

		if (ucl_object_type(elem) != UCL_STRING) {
			snprintf(errbuf, errlen, "protect entries must be strings");
			return (-1);
		}
		name = ucl_object_tostring(elem);
		found = false;
		for (pi = 0; pi < nitems(protect_names); pi++) {
			if (strcmp(name, protect_names[pi].name) == 0) {
				if ((mask & protect_names[pi].flag) != 0) {
					snprintf(errbuf, errlen,
					    "duplicate or overlapping protect flag: %s", name);
					return (-1);
				}
				mask |= protect_names[pi].flag;
				found = true;
				break;
			}
		}
		if (!found) {
			snprintf(errbuf, errlen, "unknown protect flag: %s", name);
			return (-1);
		}
	}
	*out = mask;
	return (0);
}

/*
 * A process with CP_SF_NOPRIVS gets no authority from its launch grant when
 * it executes its program (mac_capability_capprotect(4)).  Refuse a unit that
 * needs the grant here, so that it fails at install and not at launch.  A
 * unit that is not ambient starts in capability mode, where rtld(1) reaches
 * the shared libraries through the grant (auth_libdir(2)).
 */
static int
check_protect_grant(const struct capbundle_service *svc, char *errbuf,
    size_t errlen)
{
	const char *need;

	if ((svc->protect_flags & CP_SF_NOPRIVS) == 0)
		return (0);
	if (svc->management == SVC_MGMT_CORE)
		need = "a Core unit";
	else if (svc->roles != 0)
		need = "a unit with roles";
	else if (svc->nanointments != 0)
		need = "a unit with software attributes";
	else if (svc->cap_system != 0)
		need = "a unit with system capabilities";
	else if (!svc->ambient)
		need = "a unit that starts in capability mode";
	else
		return (0);
	snprintf(errbuf, errlen, "protect flag noprivs (also in restrict and "
	    "all) removes the launch grant, which %s needs", need);
	return (-1);
}

/*
 * Parse the sole bundle-level manifest.  No unit metadata is accepted here,
 * and the exact inventory is retained in declaration order.
 */
int
capbundle_parse_bundle_ucl(const char *path, struct capbundle *bundle,
    char *errbuf, size_t errlen)
{
	static const char *const keys[] = { "schema",
	    "bundle_id", "version", "sequence", "author", "publisher",
	    "units", "groups" };
	struct ucl_parser *parser;
	ucl_object_t *root;
	const ucl_object_t *v, *units, *entry;
	const ucl_object_t *groups;
	ucl_object_iter_t it;
	struct stat sb;
	unsigned i;

	if (bundle == NULL) {
		errno = EINVAL;
		return (-1);
	}
	if (stat(path, &sb) == -1 || !S_ISREG(sb.st_mode)) {
		if (errbuf != NULL)
			snprintf(errbuf, errlen, "%s: missing regular Bundle.ucl", path);
		return (-1);
	}
	if (sb.st_size == 0) {
		if (errbuf != NULL)
			snprintf(errbuf, errlen, "%s: empty document", path);
		return (-1);
	}
	if (sb.st_size > CAPBUNDLE_MAX_UCL_SIZE) {
		if (errbuf != NULL)
			snprintf(errbuf, errlen, "%s: file too large", path);
		return (-1);
	}
	parser = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS |
	    UCL_PARSER_DISABLE_MACRO | UCL_PARSER_NO_FILEVARS);
	if (parser == NULL)
		return (-1);
	if (!(bundle->signed_bundle ?
	    ucl_parser_add_chunk_full(parser, bundle->signed_bundle_text,
	    bundle->signed_bundle_size, 0, UCL_DUPLICATE_ERROR, UCL_PARSE_UCL) :
	    policy_parse_add(parser, path))) {
		if (errbuf != NULL) {
			const char *detail = ucl_parser_get_error(parser);

			snprintf(errbuf, errlen, "%s: %s", path,
			    detail != NULL ? detail : "empty or invalid document");
		}
		ucl_parser_free(parser);
		return (-1);
	}
	root = ucl_parser_get_object(parser);
	ucl_parser_free(parser);
	if (root == NULL || validate_keys(root, "Bundle.ucl", keys,
	    nitems(keys), errbuf, errlen) != 0)
		goto invalid;

	v = ucl_object_lookup(root, "schema");
	if (v == NULL || ucl_object_type(v) != UCL_STRING ||
	    strcmp(ucl_object_tostring(v), CAPBUNDLE_SCHEMA) != 0) {
		snprintf(errbuf, errlen, "schema must be '%s'", CAPBUNDLE_SCHEMA);
		goto invalid;
	}
	v = ucl_object_lookup(root, "bundle_id");
	if (v == NULL || ucl_object_type(v) != UCL_STRING ||
	    !capbundle_valid_service_name(ucl_object_tostring(v), CAPBUNDLE_ID_MAX)) {
		snprintf(errbuf, errlen,
		    "bundle_id must be a valid reverse-domain identifier");
		goto invalid;
	}
	strlcpy(bundle->bundle_id, ucl_object_tostring(v),
	    sizeof(bundle->bundle_id));
	v = ucl_object_lookup(root, "version");
	if (v == NULL || ucl_object_type(v) != UCL_STRING ||
	    ucl_object_tostring(v)[0] == '\0' ||
	    strlen(ucl_object_tostring(v)) >= sizeof(bundle->version)) {
		snprintf(errbuf, errlen, "version must be a non-empty short string");
		goto invalid;
	}
	strlcpy(bundle->version, ucl_object_tostring(v), sizeof(bundle->version));
	v = ucl_object_lookup(root, "sequence");
	if (v == NULL || ucl_object_type(v) != UCL_INT ||
	    ucl_object_toint(v) < 1) {
		snprintf(errbuf, errlen, "sequence must be a positive integer");
		goto invalid;
	}
	bundle->sequence = (uint64_t)ucl_object_toint(v);

#define COPY_OPTIONAL_STRING(key, field) do { \
	v = ucl_object_lookup(root, (key)); \
	if (v != NULL && (ucl_object_type(v) != UCL_STRING || \
	    ucl_object_tostring(v)[0] == '\0' || \
	    strlen(ucl_object_tostring(v)) >= sizeof(bundle->field))) { \
		snprintf(errbuf, errlen, "%s must be a non-empty short string", \
		    (key)); \
		goto invalid; \
	} \
	if (v != NULL) \
		strlcpy(bundle->field, ucl_object_tostring(v), \
		    sizeof(bundle->field)); \
} while (0)
	COPY_OPTIONAL_STRING("author", author);
	COPY_OPTIONAL_STRING("publisher", publisher);
#undef COPY_OPTIONAL_STRING

	/*
	 * Optional group-container membership.  Each name is a single safe
	 * component: it becomes a dataset name under Data/Shared/ and an
	 * authorization token, so it is validated as strictly as a unit name
	 * (plus '.' and '_', the conventional reverse-DNS group style).
	 */
	bundle->ngroups = 0;
	groups = ucl_object_lookup(root, "groups");
	if (groups != NULL) {
		if (ucl_object_type(groups) != UCL_ARRAY ||
		    ucl_array_size(groups) > CAPBUNDLE_MAX_GROUPS) {
			snprintf(errbuf, errlen,
			    "groups must be an array of at most %u names",
			    CAPBUNDLE_MAX_GROUPS);
			goto invalid;
		}
		it = NULL;
		while ((entry = ucl_object_iterate(groups, &it, true)) != NULL) {
			const char *gname;
			unsigned gi;

			if (ucl_object_type(entry) != UCL_STRING ||
			    !valid_group_name(gname = ucl_object_tostring(entry))) {
				snprintf(errbuf, errlen,
				    "groups contains an invalid group name");
				goto invalid;
			}
			for (gi = 0; gi < bundle->ngroups; gi++)
				if (strcmp(bundle->groups[gi], gname) == 0)
					break;
			if (gi < bundle->ngroups) {
				snprintf(errbuf, errlen,
				    "groups lists '%s' twice", gname);
				goto invalid;
			}
			(void)strlcpy(bundle->groups[bundle->ngroups++], gname,
			    CAPBUNDLE_GROUP_MAX);
		}
	}

	units = ucl_object_lookup(root, "units");
	if (units == NULL || ucl_object_type(units) != UCL_ARRAY ||
	    ucl_array_size(units) == 0 ||
	    ucl_array_size(units) > CAPBUNDLE_MAX_SERVICES) {
		snprintf(errbuf, errlen, "units must contain between 1 and %u names",
		    CAPBUNDLE_MAX_SERVICES);
		goto invalid;
	}
	it = NULL;
	while ((entry = ucl_object_iterate(units, &it, true)) != NULL) {
		const char *name;

		if (ucl_object_type(entry) != UCL_STRING ||
		    !valid_unit_name(name = ucl_object_tostring(entry))) {
			snprintf(errbuf, errlen,
			    "units contains an invalid unit name");
			goto invalid;
		}
		if (strlen(bundle->bundle_id) + 1 + strlen(name) >=
		    SWITCHBOARD_LABEL_MAX) {
			snprintf(errbuf, errlen,
			    "bundle_id and unit name produce an overlong identity");
			goto invalid;
		}
		for (i = 0; i < bundle->nunit_names; i++)
			if (strcmp(bundle->unit_names[i], name) == 0) {
				snprintf(errbuf, errlen,
				    "units contains duplicate '%s'", name);
				goto invalid;
			}
		strlcpy(bundle->unit_names[bundle->nunit_names++], name,
		    sizeof(bundle->unit_names[0]));
	}
	ucl_object_unref(root);
	return (0);

invalid:
	if (root != NULL)
		ucl_object_unref(root);
	return (-1);
}

/* Parse one Unit.ucl file declared by Bundle.ucl. */
int
capbundle_parse_unit_ucl(const char *path, const char *unit_path,
    const struct capbundle *bundle, const char *unit_name,
    struct capbundle_service *svc, char *errbuf, size_t errlen)
{
	ucl_object_t *root;
	const ucl_object_t *v, *activation;
	const char *program;
	char bin_path[PATH_MAX];

	memset(svc, 0, sizeof(*svc));

	/*
	 * Policy defaults that differ from a zeroed struct.  Unspecified rlimits
	 * inherit (SVC_LIMIT_UNSET) rather than clamp to zero; core stays 0 (the
	 * no-core default from memset).  umask_val -1 means "apply the plane
	 * default (0077)".  band 0 is SVC_BAND_STANDARD already.
	 */
	for (size_t li = 0; li < nitems(limit_table); li++) {
		if (strcmp(limit_table[li].key, "core") != 0)
			*LIMIT_FIELD(&svc->limits, li) = SVC_LIMIT_UNSET;
		*LIMIT_FIELD(&svc->soft, li) = SVC_LIMIT_UNSET;
	}
	svc->umask_val = -1;

	if (capbundle_load_unit_policy(path, unit_path, bundle, unit_name,
	    svc, &root, errbuf, errlen) < 0)
		return (-1);

	if (validate_unit_schema(root, errbuf, errlen) != 0) {
		ucl_object_unref(root);
		return (-1);
	}

	/* Program defaults to bin/<unit-name> within the unit bundle. */
	v = ucl_object_lookup(root, "program");
	program = v != NULL ? ucl_object_tostring(v) : unit_name;
	/* Reject path traversal and absolute paths in program name. */
	if (!valid_program_name(program)) {
		if (errbuf)
			snprintf(errbuf, errlen,
			    "%s: invalid program name: %s", path, program);
		ucl_object_unref(root);
		return (-1);
	}
	if (snprintf(bin_path, sizeof(bin_path), "%s/bin/%s",
	    unit_path, program) >= (int)sizeof(bin_path)) {
		if (errbuf)
			snprintf(errbuf, errlen,
			    "%s: resolved program path too long", path);
		ucl_object_unref(root);
		return (-1);
	}
	strlcpy(svc->program, bin_path, sizeof(svc->program));

	v = ucl_object_lookup(root, "arguments");
	if (v != NULL) {
		const ucl_object_t *arg;
		ucl_object_iter_t ait = NULL;
		while ((arg = ucl_object_iterate(v, &ait, true)) != NULL)
			strlcpy(svc->arguments[svc->narguments++],
			    ucl_object_tostring(arg), SWITCHBOARD_ARGUMENT_MAX);
	}
	v = ucl_object_lookup(root, "environment");
	if (v != NULL) {
		const ucl_object_t *ev;
		ucl_object_iter_t eit = NULL;
		while ((ev = ucl_object_iterate(v, &eit, true)) != NULL)
			(void)snprintf(svc->environment[svc->nenvironment++],
			    SWITCHBOARD_ENVIRONMENT_MAX, "%s=%s", ucl_object_key(ev),
			    ucl_object_tostring(ev));
	}

	/* Runtime identity is private and independent from exposed names. */
	if (snprintf(svc->label, sizeof(svc->label), "%s/%s", bundle->bundle_id,
	    unit_name) >= SWITCHBOARD_LABEL_MAX) {
		snprintf(errbuf, errlen,
		    "bundle_id and program produce an overlong runtime identity");
		ucl_object_unref(root);
		return (-1);
	}
	activation = ucl_object_lookup(root, "activation");
	v = ucl_object_lookup(activation, "boot");
	svc->activation_boot = v != NULL && ucl_object_toboolean(v);
	v = ucl_object_lookup(activation, "exec");
	svc->activation_exec = v != NULL && ucl_object_toboolean(v);
	v = ucl_object_lookup(activation, "helper");
	svc->is_helper = v != NULL && ucl_object_toboolean(v);
	parse_ipc_list(activation, svc);
	/*
	 * A private helper publishes no ipc name; synthesize a bundle-local
	 * provider name so service_helper_open() can reach it through the
	 * on-demand provider machinery, while global lookup — which rejects the
	 * reserved "helper." prefix — cannot.  The name uses the provider-name
	 * charset ([A-Za-z0-9._-], dotted), so the label's '/' becomes '.':
	 * "<bundle-id>/<unit>" -> "helper.<bundle-id>.<unit>".  Injecting it into
	 * provides[] here (rather than only when the manifest is later filled)
	 * ensures the bundle registry indexes the name so on-demand resolution
	 * finds the helper; handle_helper_open() reconstructs the identical name.
	 */
	if (svc->is_helper) {
		char *p;

		(void)snprintf(svc->provides[0], sizeof(svc->provides[0]),
		    "helper.%s", svc->label);
		for (p = svc->provides[0]; *p != '\0'; p++)
			if (*p == '/')
				*p = '.';
		svc->nprovides = 1;
		svc->nrequires[0] = 0;	/* helpers are private, never gated */
	}
	/* Anointments this unit holds; validated in validate_unit_schema(). */
	parse_string_array_n(root, ucl_object_lookup(root, "attributes") != NULL ?
	    "attributes" : "holds", svc->anointments,
	    sizeof(svc->anointments[0]), CAPBUNDLE_MAX_ANOINTMENTS,
	    &svc->nanointments);

	/* Launch constraint; shape validated in validate_unit_schema(). */
	{
		const ucl_object_t *launch = ucl_object_lookup(root, "launch");
		unsigned li;

		if (launch != NULL)
			parse_string_array_n(launch, "responsible",
			    svc->launch_responsible,
			    sizeof(svc->launch_responsible[0]),
			    CAPBUNDLE_MAX_LAUNCH_RESPONSIBLE,
			    &svc->nlaunch_responsible);
		/*
		 * A label naming this unit's own bundle must name a unit that
		 * exists in it; a typo would otherwise silently constrain the
		 * unit to a party that can never appear.  A label in another
		 * bundle is legitimate and cannot be checked here.
		 */
		for (li = 0; li < svc->nlaunch_responsible; li++) {
			const char *t = svc->launch_responsible[li];
			const char *slash = strchr(t, '/');
			size_t idlen;
			unsigned ui;
			bool found;

			if (slash == NULL)
				continue;
			idlen = (size_t)(slash - t);
			if (strlen(bundle->bundle_id) != idlen ||
			    strncmp(bundle->bundle_id, t, idlen) != 0)
				continue;
			found = false;
			for (ui = 0; ui < bundle->nunit_names; ui++)
				if (strcmp(bundle->unit_names[ui],
				    slash + 1) == 0)
					found = true;
			if (!found) {
				if (errbuf)
					snprintf(errbuf, errlen,
					    "launch.responsible names \"%s\", "
					    "which is not a unit of this bundle",
					    t);
				ucl_object_unref(root);
				return (-1);
			}
		}
	}

	/*
	 * Activation sources (Phase 5).  Validated by validate_unit_schema()
	 * above; here we only record the accepted values.
	 */
	{
		const ucl_object_t *timer, *interval, *pathobj;

		timer = ucl_object_lookup(activation, "timer");
		if (timer != NULL) {
			interval = ucl_object_lookup(timer, "interval");
			if (interval != NULL)
				svc->timer_interval_sec =
				    (unsigned)ucl_object_toint(interval);
		}
		pathobj = ucl_object_lookup(activation, "path");
		if (pathobj != NULL)
			parse_string_field(pathobj, "path", svc->activation_path,
			    sizeof(svc->activation_path));
	}

	/*
	 * Calendar / queue-directory / mount activation sources.  Validated
	 * above, so the calendar spec re-parses without error here.
	 */
	{
		const ucl_object_t *sched, *pers, *qd, *om;
		char errscratch[128];

		sched = ucl_object_lookup(activation, "schedule");
		if (sched != NULL &&
		    cap_parse_calendar(ucl_object_tostring(sched), &svc->calendar,
		    errscratch, sizeof(errscratch)) == 0) {
			svc->has_calendar = true;
			pers = ucl_object_lookup(activation, "persistent");
			svc->calendar_persistent =
			    pers != NULL && ucl_object_toboolean(pers);
		}
		qd = ucl_object_lookup(activation, "queue_directory");
		if (qd != NULL)
			(void)strlcpy(svc->queue_directory,
			    ucl_object_tostring(qd), sizeof(svc->queue_directory));
		om = ucl_object_lookup(activation, "on_mount");
		svc->activation_on_mount = om != NULL && ucl_object_toboolean(om);
	}

	/*
	 * Socket activation sources (Phase 4).  Already validated above; record
	 * the accepted single object or array.  parse_listen_spec() cannot fail
	 * here because the same string passed validation.
	 */
	{
		const ucl_object_t *sockobj, *it_obj;
		ucl_object_iter_t it;
		char errscratch[256];

		sockobj = ucl_object_lookup(activation, "socket");
		svc->nactivation_sockets = 0;
		if (sockobj != NULL && ucl_object_type(sockobj) == UCL_OBJECT) {
			(void)validate_socket_object(sockobj, socket_object_keys,
			    nitems(socket_object_keys),
			    &svc->activation_sockets[0], errscratch,
			    sizeof(errscratch));
			svc->nactivation_sockets = 1;
		} else if (sockobj != NULL &&
		    ucl_object_type(sockobj) == UCL_ARRAY) {
			it = NULL;
			while ((it_obj = ucl_object_iterate(sockobj, &it, true)) !=
			    NULL &&
			    svc->nactivation_sockets <
			    SWITCHBOARD_MAX_ACTIVATION_SOCKETS) {
				(void)validate_socket_object(it_obj, socket_object_keys,
				    nitems(socket_object_keys),
				    &svc->activation_sockets[
				    svc->nactivation_sockets], errscratch,
				    sizeof(errscratch));
				svc->nactivation_sockets++;
			}
		}
	}

	/* Restart policy */
	svc->restart = parse_restart_policy(root, path);
	{
		const ucl_object_t *op = ucl_object_lookup(root, "oom_protect");
		svc->oom_protect = op != NULL && ucl_object_toboolean(op);
	}
	/* Launch roles; validate_unit_schema() accepted them above. */
	{
		const ucl_object_t *rv = ucl_object_lookup(root, "roles");

		if (rv != NULL)
			(void)unit_roles(rv, &svc->roles, NULL, 0);
	}

	{
		const ucl_object_t *pv = ucl_object_lookup(root, "protocol");
		svc->unix_protocol = pv != NULL &&
		    strcmp(ucl_object_tostring(pv), "unix") == 0;
	}
	/* Ambient-authority (non-sandboxed) provider flag. */
	{
		const ucl_object_t *pv = ucl_object_lookup(root, "ambient");

		svc->ambient = pv != NULL && ucl_object_toboolean(pv);
	}

	/*
	 * USER-domain visibility: visible = ["user"] opts this unit's
	 * provides names into USER-domain lookup.  Absent (or "system" only) keeps
	 * the SYSTEM-only default.  Values are validated in validate_unit_schema().
	 */
	svc->user_resolvable = false;
	{
		const ucl_object_t *rb = ucl_object_lookup(root, "visible");
		const ucl_object_t *rv;
		ucl_object_iter_t rit = NULL;

		while (rb != NULL &&
		    (rv = ucl_iterate_object(rb, &rit, true)) != NULL) {
			if (ucl_object_type(rv) == UCL_STRING &&
			    strcmp(ucl_object_tostring(rv), "user") == 0)
				svc->user_resolvable = true;
		}
	}

	/*
	 * Operating-domain preference: "system"/"user" override, else DEFAULT
	 * (resolved by switchboard against the bundle class at launch).  Validated
	 * in validate_unit_schema().
	 */
	svc->domain = SVC_MANIFEST_DOMAIN_DEFAULT;
	{
		const ucl_object_t *dv = ucl_object_lookup(root, "domain");

		if (dv != NULL && ucl_object_type(dv) == UCL_STRING) {
			if (strcmp(ucl_object_tostring(dv), "system") == 0)
				svc->domain = SVC_MANIFEST_DOMAIN_SYSTEM;
			else if (strcmp(ucl_object_tostring(dv), "user") == 0)
				svc->domain = SVC_MANIFEST_DOMAIN_USER;
		}
	}

	/* Resource directories delivered as descriptors (born-in-capmode). */
	svc->nresource_dirs = 0;
	parse_string_array_n(root, "directories", svc->resource_dirs,
	    sizeof(svc->resource_dirs[0]), SWITCHBOARD_MAX_RESOURCE_DIRS,
	    &svc->nresource_dirs);

	/* Management class (§5) */
	svc->management = parse_management_class(root, path);

	/*
	 * Pre-exec process policy: limits{} / umask / band.  Validated above, so
	 * the parse helpers cannot fail here; each unset field keeps its default
	 * (limits inherited, umask -1 = plane default, band STANDARD).
	 */
	{
		const ucl_object_t *lim, *lv;
		char errscratch[128];

		lim = ucl_object_lookup(root, "limits");
		if (lim != NULL) {
			for (size_t li = 0; li < nitems(limit_table); li++)
				if ((lv = ucl_object_lookup(lim,
				    limit_table[li].key)) != NULL)
					(void)cap_parse_limit(lv,
					    limit_table[li].key,
					    LIMIT_FIELD(&svc->limits, li),
					    LIMIT_FIELD(&svc->soft, li),
					    errscratch, sizeof(errscratch));
		}
		if ((lv = ucl_object_lookup(root, "umask")) != NULL)
			(void)cap_parse_umask(lv, &svc->umask_val, errscratch,
			    sizeof(errscratch));
		if ((lv = ucl_object_lookup(root, "level")) != NULL)
			(void)cap_parse_band(lv, &svc->band, errscratch,
			    sizeof(errscratch));
		if ((lv = ucl_object_lookup(root, "nice")) != NULL) {
			svc->nice_set = true;
			svc->nice_val = (int)ucl_object_toint(lv);
		}
		if ((lv = ucl_object_lookup(root, "throttle")) != NULL)
			svc->throttle_interval =
			    (unsigned)ucl_object_toint(lv);
	}

	/* System capabilities */
	svc->cap_system = parse_cap_system(root, path);

	/* Per-OID sysctl isolation set (Phase 2). */
	parse_cap_sysctl_isolate(root, svc);

	/* Launcher-applied protection policy */
	if (parse_protect_flags(root, &svc->protect_flags, errbuf, errlen) != 0 ||
	    check_protect_grant(svc, errbuf, errlen) != 0) {
		ucl_object_unref(root);
		return (-1);
	}

	/* User/group */
	strlcpy(svc->user, SWITCHBOARD_DEFAULT_USER, sizeof(svc->user));
	strlcpy(svc->group, SWITCHBOARD_DEFAULT_GROUP, sizeof(svc->group));
	v = ucl_object_lookup(root, "user");
	if (v != NULL && ucl_object_type(v) == UCL_STRING &&
	    strlcpy(svc->user, ucl_object_tostring(v),
	    sizeof(svc->user)) >= sizeof(svc->user)) {
		if (errbuf)
			snprintf(errbuf, errlen, "%s: user too long", path);
		ucl_object_unref(root);
		return (-1);
	}
	v = ucl_object_lookup(root, "group");
	if (v != NULL && ucl_object_type(v) == UCL_STRING &&
	    strlcpy(svc->group, ucl_object_tostring(v),
	    sizeof(svc->group)) >= sizeof(svc->group)) {
		if (errbuf)
			snprintf(errbuf, errlen, "%s: group too long", path);
		ucl_object_unref(root);
		return (-1);
	}

	/* Schema validation above guarantees both lifecycle ranges. */
	v = ucl_object_lookup(root, "stop_timeout");
	if (v != NULL && ucl_object_type(v) == UCL_INT) {
		int64_t t = ucl_object_toint(v);
		if (t < 1)
			t = 1;
		else if (t > 300)
			t = 300;
		svc->stop_timeout = (int)t;
	} else
		svc->stop_timeout = 5;
	v = ucl_object_lookup(root, "max_failures");
	if (v != NULL && ucl_object_type(v) == UCL_INT) {
		int64_t mf = ucl_object_toint(v);
		if (mf < 1)
			mf = 1;
		else if (mf > 100)
			mf = 100;
		svc->max_failures = (unsigned)mf;
	} else
		svc->max_failures = 10;

	/* Liveness watchdog — schema validation above bounds the interval. */
	svc->watchdog_interval = 0;
	v = ucl_object_lookup(root, "watchdog");
	if (v != NULL && ucl_object_type(v) == UCL_OBJECT) {
		const ucl_object_t *interval = ucl_object_lookup(v, "interval");
		if (interval != NULL && ucl_object_type(interval) == UCL_INT)
			svc->watchdog_interval =
			    (unsigned)ucl_object_toint(interval);
	}

	ucl_object_unref(root);
	return (0);
}

/* Offline schema validation uses the same validator as runtime unit loading.
 * No external files, bundle identity, trust key or launch authority is used. */
int
capbundle_validate_unit_policy(const void *data, size_t size, char *errbuf,
    size_t errlen)
{
	struct ucl_parser *parser;
	ucl_object_t *root = NULL;
	char local_error[256];
	int result = -1;

	if (errbuf == NULL || errlen == 0) {
		errbuf = local_error;
		errlen = sizeof(local_error);
	}
	if (data == NULL || size == 0 || size > CAPBUNDLE_MAX_UCL_SIZE ||
	    memchr(data, 0, size) != NULL) {
		snprintf(errbuf, errlen, "policy must contain 1..%u non-NUL bytes",
		    CAPBUNDLE_MAX_UCL_SIZE);
		return (-1);
	}
	parser = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS |
	    UCL_PARSER_DISABLE_MACRO | UCL_PARSER_NO_FILEVARS);
	if (parser == NULL) {
		snprintf(errbuf, errlen, "cannot allocate policy parser");
		return (-1);
	}
	if (!ucl_parser_add_chunk_full(parser, data, size, 0,
	    UCL_DUPLICATE_ERROR, UCL_PARSE_UCL)) {
		const char *detail = ucl_parser_get_error(parser);
		snprintf(errbuf, errlen, "%s", detail != NULL ? detail : "invalid policy");
	} else if ((root = ucl_parser_get_object(parser)) == NULL) {
		snprintf(errbuf, errlen, "empty policy document");
	} else {
		result = validate_unit_schema(root, errbuf, errlen);
	}
	if (root != NULL) ucl_object_unref(root);
	ucl_parser_free(parser);
	return (result);
}
