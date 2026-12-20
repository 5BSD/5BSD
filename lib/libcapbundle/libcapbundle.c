/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * libcapbundle — parse and validate 5BSD .cap bundles.
 */

#include <sys/types.h>
#include <capimage.h>
#include <sys/stat.h>
#include <sys/param.h>

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>
#include <fcntl.h>

#include "libcapbundle_internal.h"

static int
manifest_copy(const char *src, char *dst, size_t dstsz)
{

	return (strlcpy(dst, src, dstsz) < dstsz ? 0 : -1);
}

/* --- Public API --- */
static int open_bundle(const char *, const char *, bool, bool,
    struct capbundle **, char *, size_t);

int
capbundle_open_trusted(const char *path, const char *key, bool required,
    struct capbundle **bp, char *errbuf, size_t errlen)
{
	return (open_bundle(path, key, required, false, bp, errbuf, errlen));
}

int
capbundle_open_personal(const char *path, struct capbundle **bp,
    char *errbuf, size_t errlen)
{
	return (open_bundle(path, NULL, false, true, bp, errbuf, errlen));
}


int
capbundle_open(const char *path, struct capbundle **bp,
    char *errbuf, size_t errlen)
{
	bool required;
	if (capimage_signatures_required(&required, errbuf, errlen) < 0) {
		if (bp != NULL) *bp = NULL;
		return (-1);
	}
	return (capbundle_open_trusted(path, NULL, required, bp, errbuf, errlen));
}

static int
open_bundle(const char *path, const char *key, bool required, bool personal,
    struct capbundle **bp, char *errbuf, size_t errlen)
{
	struct capbundle *b;
	struct stat sb;
	DIR *d;
	struct dirent *de;
	char units_dir[PATH_MAX];
	char unit_dir[PATH_MAX];
	char manifest_path[PATH_MAX];
	char *slash;
	size_t len;

	if (bp != NULL)
		*bp = NULL;
	if (errbuf != NULL && errlen > 0)
		errbuf[0] = '\0';
	if (path == NULL || bp == NULL) {
		errno = EINVAL;
		if (errbuf != NULL)
			snprintf(errbuf, errlen, "path and result are required");
		return (-1);
	}

	if (lstat(path, &sb) == -1 || !S_ISDIR(sb.st_mode)) {
		if (errbuf)
			snprintf(errbuf, errlen, "%s: not a directory", path);
		return (-1);
	}

	b = calloc(1, sizeof(*b));
	if (b == NULL) {
		if (errbuf)
			snprintf(errbuf, errlen, "out of memory");
		return (-1);
	}

	if (key != NULL && (b->verification_key = strdup(key)) == NULL) {
		capbundle_close(b);
		return (-1);
	}
	b->personal = personal;
	b->require_signatures = required;
	if (capbundle_check_seal(path, key, required, b,
	    errbuf, errlen) < 0) {
		capbundle_close(b);
		return (-1);
	}
	b->require_signatures |= b->signed_bundle;

	/* Derive the basename before copying into the shorter name buffer. */
	if (realpath(path, b->path) == NULL &&
	    strlcpy(b->path, path, sizeof(b->path)) >= sizeof(b->path)) {
		errno = ENAMETOOLONG;
		if (errbuf != NULL)
			snprintf(errbuf, errlen, "bundle path too long");
		capbundle_close(b);
		return (-1);
	}
	len = strlen(b->path);
	while (len > 1 && b->path[len - 1] == '/')
		b->path[--len] = '\0';
	slash = strrchr(b->path, '/');
	if (strlcpy(b->name, slash != NULL ? slash + 1 : b->path,
	    sizeof(b->name)) >= sizeof(b->name)) {
		errno = ENAMETOOLONG;
		if (errbuf != NULL)
			snprintf(errbuf, errlen, "bundle name too long");
		capbundle_close(b);
		return (-1);
	}

	if (snprintf(manifest_path, sizeof(manifest_path), "%s/Bundle.ucl",
	    b->path) >= (int)sizeof(manifest_path) ||
	    capbundle_parse_bundle_ucl(manifest_path, b, errbuf, errlen) == -1) {
		capbundle_close(b);
		return (-1);
	}
	/* The root is intentionally small and closed. */
	d = opendir(b->path);
	if (d == NULL) {
		capbundle_close(b);
		return (-1);
	}
	while ((de = readdir(d)) != NULL) {
		if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0 ||
		    strcmp(de->d_name, "Bundle.ucl") == 0 ||
		    strcmp(de->d_name, "Units") == 0 ||
		    strcmp(de->d_name, "Shared") == 0 ||
		    strcmp(de->d_name, "Signature") == 0)
			continue;
		if (errbuf != NULL)
			snprintf(errbuf, errlen, "%s: root entry is not allowed: %s",
			    b->name, de->d_name);
		closedir(d);
		capbundle_close(b);
		return (-1);
	}
	closedir(d);
	if (snprintf(units_dir, sizeof(units_dir), "%s/Units", b->path) >=
	    (int)sizeof(units_dir) || lstat(units_dir, &sb) == -1 ||
	    !S_ISDIR(sb.st_mode)) {
		if (errbuf != NULL)
			snprintf(errbuf, errlen, "%s: Units/ not found", b->name);
		capbundle_close(b);
		return (-1);
	}

	/* Parse the declared inventory in declaration order. */
	for (unsigned i = 0; i < b->nunit_names; i++) {
		if (snprintf(unit_dir, sizeof(unit_dir), "%s/%s.unit", units_dir,
		    b->unit_names[i]) >= (int)sizeof(unit_dir) ||
		    lstat(unit_dir, &sb) == -1 || !S_ISDIR(sb.st_mode)) {
			if (errbuf != NULL)
				snprintf(errbuf, errlen,
				    "%s: declared unit '%s' is missing",
				    b->name, b->unit_names[i]);
			capbundle_close(b);
			return (-1);
		}
		if (snprintf(manifest_path, sizeof(manifest_path), "%s/Unit.ucl",
		    unit_dir) >= (int)sizeof(manifest_path) ||
		    capbundle_parse_unit_ucl(manifest_path, unit_dir, b,
		    b->unit_names[i], &b->services[i], errbuf, errlen) == -1) {
			if (errbuf != NULL && errlen > 0 && errbuf[0] == '\0')
				snprintf(errbuf, errlen,
				    "%s: Unit.ucl is empty or invalid", b->unit_names[i]);
			capbundle_close(b);
			return (-1);
		}
		b->nservices++;
	}

	/* Undeclared units are an error, not silently ignored policy. */
	d = opendir(units_dir);
	if (d == NULL) {
		if (errbuf != NULL)
			snprintf(errbuf, errlen, "%s: cannot open Units/: %s",
			    b->name, strerror(errno));
		capbundle_close(b);
		return (-1);
	}
	while ((de = readdir(d)) != NULL) {
		bool found;

		if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
			continue;
		found = false;
		for (unsigned i = 0; i < b->nunit_names; i++) {
			char expected[CAPBUNDLE_NAME_MAX + 6];

			(void)snprintf(expected, sizeof(expected), "%s.unit",
			    b->unit_names[i]);
			if (strcmp(de->d_name, expected) == 0) {
				found = true;
				break;
			}
		}
		if (!found) {
			if (errbuf != NULL)
				snprintf(errbuf, errlen,
				    "%s: undeclared entry in Units/: %s",
				    b->name, de->d_name);
			closedir(d);
			capbundle_close(b);
			return (-1);
		}
	}
	closedir(d);

	*bp = b;
	return (0);
}

void
capbundle_close(struct capbundle *b)
{
	if (b != NULL) {
		struct capbundle_sealed_file *f;
		while ((f = b->sealed_files) != NULL) {
			b->sealed_files = f->next;
			free(f->path);
			free(f);
		}
		free(b->signed_bundle_text);
		free(b->verification_key);
	}
	free(b);
}

const char *
capbundle_id(const struct capbundle *b)
{

	return (b != NULL ? b->bundle_id : NULL);
}

const char *
capbundle_version(const struct capbundle *b)
{

	return (b != NULL ? b->version : NULL);
}

const char *
capbundle_author(const struct capbundle *b)
{

	return (b != NULL ? b->author : NULL);
}

const char *
capbundle_publisher(const struct capbundle *b)
{

	return (b != NULL ? b->publisher : NULL);
}

uint64_t
capbundle_sequence(const struct capbundle *b)
{

	return (b != NULL ? b->sequence : 0);
}

const char *
capbundle_path(const struct capbundle *b)
{

	return (b != NULL ? b->path : NULL);
}

const char *
capbundle_name(const struct capbundle *b)
{

	return (b != NULL ? b->name : NULL);
}

unsigned
capbundle_nservices(const struct capbundle *b)
{

	return (b != NULL ? b->nservices : 0);
}

unsigned
capbundle_ngroups(const struct capbundle *b)
{

	return (b == NULL ? 0 : b->ngroups);
}

const char *
capbundle_group(const struct capbundle *b, unsigned idx)
{

	if (b == NULL || idx >= b->ngroups)
		return (NULL);
	return (b->groups[idx]);
}

struct capbundle_service *
capbundle_service(const struct capbundle *b, unsigned idx)
{

	if (b == NULL || idx >= b->nservices)
		return (NULL);
	/* Safe: callers receive const pointer via the public API. */
	return (__DECONST(struct capbundle_service *, &b->services[idx]));
}

const char *
capbundle_svc_program(const struct capbundle_service *s)
{

	return (s != NULL ? s->program : NULL);
}

const char *
capbundle_svc_label(const struct capbundle_service *s)
{

	return (s != NULL ? s->label : NULL);
}

bool
capbundle_svc_activates_on_exec(const struct capbundle_service *s)
{
	return (s != NULL && s->activation_exec);
}

bool
capbundle_svc_activates_at_boot(const struct capbundle_service *s)
{

	return (s != NULL && s->activation_boot);
}

unsigned
capbundle_svc_nprovides(const struct capbundle_service *s)
{

	return (s != NULL ? s->nprovides : 0);
}

int
capbundle_svc_management_class(const struct capbundle_service *s)
{

	return (s != NULL ? s->management : CAPBUNDLE_MGMT_SYSTEM);
}

bool
capbundle_svc_user_resolvable(const struct capbundle_service *s)
{

	return (s != NULL && s->user_resolvable);
}

unsigned
capbundle_svc_timer_interval(const struct capbundle_service *s)
{

	return (s != NULL ? s->timer_interval_sec : 0);
}

const char *
capbundle_svc_activation_path(const struct capbundle_service *s)
{

	return (s != NULL ? s->activation_path : "");
}

unsigned
capbundle_svc_nactivation_sockets(const struct capbundle_service *s)
{

	return (s != NULL ? s->nactivation_sockets : 0);
}

bool
capbundle_svc_has_activation_source(const struct capbundle_service *s)
{

	return (s != NULL && (s->timer_interval_sec != 0 ||
	    s->activation_path[0] != '\0' || s->nactivation_sockets != 0 ||
	    s->has_calendar || s->queue_directory[0] != '\0' ||
	    s->activation_on_mount));
}

const struct svc_activation_socket *
capbundle_svc_activation_socket(const struct capbundle_service *s, unsigned i)
{

	if (s == NULL || i >= s->nactivation_sockets)
		return (NULL);
	return (&s->activation_sockets[i]);
}

const char *
capbundle_svc_provides(const struct capbundle_service *s, unsigned idx)
{

	if (s == NULL || idx >= s->nprovides)
		return (NULL);
	return (s->provides[idx]);
}

unsigned
capbundle_svc_nrequires(const struct capbundle_service *s, unsigned provides_idx)
{

	if (s == NULL || provides_idx >= s->nprovides ||
	    provides_idx >= CAPBUNDLE_MAX_PROVIDES)
		return (0);
	return (MIN(s->nrequires[provides_idx], CAPBUNDLE_MAX_REQUIRES));
}

const char *
capbundle_svc_requires(const struct capbundle_service *s, unsigned provides_idx,
    unsigned j)
{

	if (j >= capbundle_svc_nrequires(s, provides_idx))
		return (NULL);
	return (s->requires[provides_idx][j]);
}

unsigned
capbundle_svc_nlaunch_responsible(const struct capbundle_service *s)
{

	return (s != NULL ? MIN(s->nlaunch_responsible,
	    CAPBUNDLE_MAX_LAUNCH_RESPONSIBLE) : 0);
}

const char *
capbundle_svc_launch_responsible(const struct capbundle_service *s, unsigned i)
{

	if (i >= capbundle_svc_nlaunch_responsible(s))
		return (NULL);
	return (s->launch_responsible[i]);
}

unsigned
capbundle_svc_nattributes(const struct capbundle_service *s)
{

	return (s != NULL ? MIN(s->nanointments, CAPBUNDLE_MAX_ANOINTMENTS) : 0);
}

const char *
capbundle_svc_attribute(const struct capbundle_service *s, unsigned i)
{

	if (i >= capbundle_svc_nattributes(s))
		return (NULL);
	return (s->anointments[i]);
}

/* Preserve the existing library ABI during the terminology migration. */
unsigned
capbundle_svc_nanointments(const struct capbundle_service *s)
{
	return (capbundle_svc_nattributes(s));
}

const char *
capbundle_svc_anointment(const struct capbundle_service *s, unsigned i)
{
	return (capbundle_svc_attribute(s, i));
}

int
capbundle_svc_provides_index(const struct capbundle_service *s,
    const char *name)
{
	unsigned i, n;

	if (s == NULL || name == NULL)
		return (-1);
	n = MIN(s->nprovides, CAPBUNDLE_MAX_PROVIDES);
	for (i = 0; i < n; i++)
		if (strcmp(s->provides[i], name) == 0)
			return ((int)i);
	return (-1);
}

unsigned
capbundle_svc_narguments(const struct capbundle_service *s)
{
	return (s != NULL ? s->narguments : 0);
}

const char *
capbundle_svc_argument(const struct capbundle_service *s, unsigned idx)
{
	return (s != NULL && idx < s->narguments ? s->arguments[idx] : NULL);
}

unsigned
capbundle_svc_nenvironment(const struct capbundle_service *s)
{
	return (s != NULL ? s->nenvironment : 0);
}

const char *
capbundle_svc_environment(const struct capbundle_service *s, unsigned idx)
{
	return (s != NULL && idx < s->nenvironment ? s->environment[idx] :
	    NULL);
}

/*
 * Fill a svc_manifest from a bundle service.
 * This is the canonical way to populate all fields including capabilities.
 */
int
capbundle_svc_fill_manifest(const struct capbundle_service *s,
    struct svc_manifest *m)
{
	unsigned i;

	if (s == NULL || m == NULL) {
		errno = EINVAL;
		return (-1);
	}
	if (s->narguments > SWITCHBOARD_MAX_ARGUMENTS ||
	    s->nenvironment > SWITCHBOARD_MAX_ENVIRONMENT ||
	    s->nprovides > SWITCHBOARD_MAX_PROVIDES ||
	    s->nanointments > SWITCHBOARD_MAX_ANOINTMENTS ||
	    s->nlaunch_responsible > SWITCHBOARD_MAX_LAUNCH_RESPONSIBLE ||
	    s->nactivation_sockets > SWITCHBOARD_MAX_ACTIVATION_SOCKETS) {
		errno = EOVERFLOW;
		return (-1);
	}
	for (i = 0; i < s->nprovides; i++)
		if (s->nrequires[i] > SWITCHBOARD_MAX_REQUIRES) {
			errno = EOVERFLOW;
			return (-1);
		}
	memset(m, 0, sizeof(*m));

	if (manifest_copy(s->label, m->label, sizeof(m->label)) == -1 ||
	    manifest_copy(s->program, m->program, sizeof(m->program)) == -1 ||
	    manifest_copy(s->user, m->user, sizeof(m->user)) == -1 ||
	    manifest_copy(s->group, m->group, sizeof(m->group)) == -1)
		return (-1);
	m->narguments = s->narguments;
	for (i = 0; i < s->narguments; i++)
		if (manifest_copy(s->arguments[i], m->arguments[i],
		    sizeof(m->arguments[i])) == -1)
			return (-1);
	m->nenvironment = s->nenvironment;
	for (i = 0; i < s->nenvironment; i++)
		if (manifest_copy(s->environment[i], m->environment[i],
		    sizeof(m->environment[i])) == -1)
			return (-1);

	m->nprovides = s->nprovides;
	for (i = 0; i < s->nprovides && i < CAPBUNDLE_MAX_PROVIDES; i++) {
		unsigned j;

		if (manifest_copy(s->provides[i], m->provides[i],
		    sizeof(m->provides[i])) == -1)
			return (-1);
		/* IPC attributes: per-endpoint required names, in parallel. */
		m->nrequires[i] = s->nrequires[i];
		for (j = 0; j < s->nrequires[i]; j++)
			if (manifest_copy(s->requires[i][j], m->requires[i][j],
			    sizeof(m->requires[i][j])) == -1)
				return (-1);
	}
	/* IPC attributes: the names this unit holds. */
	m->nanointments = s->nanointments;
	for (i = 0; i < s->nanointments; i++)
		if (manifest_copy(s->anointments[i], m->anointments[i],
		    sizeof(m->anointments[i])) == -1)
			return (-1);

	/* Launch constraint: who may cause this unit to exist. */
	m->nlaunch_responsible = s->nlaunch_responsible;
	for (i = 0; i < s->nlaunch_responsible; i++)
		if (manifest_copy(s->launch_responsible[i],
		    m->launch_responsible[i],
		    sizeof(m->launch_responsible[i])) == -1)
			return (-1);

	m->cap_system = s->cap_system;
	/* Per-OID sysctl isolation set (Phase 2). */
	m->n_sysctl_isolate = MIN(s->n_sysctl_isolate,
	    SWITCHBOARD_MAX_SYSCTL_ISOLATE);
	for (i = 0; i < m->n_sysctl_isolate; i++)
		if (manifest_copy(s->sysctl_isolate[i], m->sysctl_isolate[i],
		    sizeof(m->sysctl_isolate[i])) == -1)
			return (-1);
	m->protect_flags = s->protect_flags;
	m->restart = s->restart;
	m->management = s->management;
	m->is_helper = s->is_helper;
	m->exec_application = s->activation_exec;
	m->user_resolvable = s->user_resolvable;
	m->domain = s->domain;
	m->nresource_dirs = MIN(s->nresource_dirs, SWITCHBOARD_MAX_RESOURCE_DIRS);
	for (i = 0; i < m->nresource_dirs; i++)
		if (manifest_copy(s->resource_dirs[i], m->resource_dirs[i],
		    sizeof(m->resource_dirs[i])) == -1)
			return (-1);
	/*
	 * A private helper's synthetic bundle-local provider name
	 * ("helper.<bundle-id>.<unit>") is injected into provides[] at parse time
	 * (see libcapbundle_parse.c) so the bundle registry indexes it; the
	 * generic provides[] copy above already carried it into the manifest.
	 */
	m->timer_interval_sec = s->timer_interval_sec;
	if (manifest_copy(s->activation_path, m->activation_path,
	    sizeof(m->activation_path)) == -1)
		return (-1);
	m->nactivation_sockets = MIN(s->nactivation_sockets,
	    SWITCHBOARD_MAX_ACTIVATION_SOCKETS);
	for (i = 0; i < m->nactivation_sockets; i++)
		m->activation_sockets[i] = s->activation_sockets[i];
	m->stop_timeout = s->stop_timeout > 0 ? s->stop_timeout : 5;
	m->max_failures = s->max_failures > 0 ? s->max_failures : 10;
	m->watchdog_interval = s->watchdog_interval;
	m->ambient = s->ambient;
	m->oom_protect = s->oom_protect;
	m->roles = s->roles;
	m->unix_protocol = s->unix_protocol;
	/* Pre-exec process policy: limits / band / umask. */
	m->limits = s->limits;
	m->soft = s->soft;
	m->nice_set = s->nice_set;
	m->nice_val = s->nice_val;
	m->throttle_interval = s->throttle_interval;
	m->band = s->band;
	m->umask_val = s->umask_val;

	/* Calendar / queue-directory / mount activation sources. */
	m->has_calendar = s->has_calendar;
	m->calendar = s->calendar;
	m->calendar_persistent = s->calendar_persistent;
	if (manifest_copy(s->queue_directory, m->queue_directory,
	    sizeof(m->queue_directory)) == -1)
		return (-1);
	m->activation_on_mount = s->activation_on_mount;

	return (0);
}

/* --- Directory Scanning --- */

static bool
bundle_name_has_suffix(const char *name)
{
	size_t len;

	len = strlen(name);
	if (len < 4)
		return (false);
	return (strcmp(name + len - 4, ".cap") == 0);
}

int
capbundle_scan_dir(const char *dirpath, capbundle_scan_cb cb, void *ctx)
{
	DIR *d;
	struct dirent *de;
	char path[PATH_MAX];
	struct capbundle *b;
	char errbuf[256];
	int ret;

	if (dirpath == NULL || cb == NULL) {
		errno = EINVAL;
		return (-1);
	}
	d = opendir(dirpath);
	if (d == NULL)
		return (-1);

	while ((de = readdir(d)) != NULL) {
		if (!bundle_name_has_suffix(de->d_name))
			continue;

		snprintf(path, sizeof(path), "%s/%s", dirpath, de->d_name);

		if (capbundle_open(path, &b, errbuf, sizeof(errbuf)) == -1) {
			syslog(LOG_WARNING, "capbundle scan: %s", errbuf);
			errno = EINVAL;
			closedir(d);
			return (-1);
		}

		ret = cb(b, ctx);
		if (ret != 0) {
			capbundle_close(b);
			closedir(d);
			return (ret);
		}
		/* Callback is responsible for closing b on success. */
	}

	closedir(d);
	return (0);
}
