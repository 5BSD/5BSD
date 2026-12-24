/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
/*
 * Issued authority registry. Routes never contain grants: each request is
 * resolved from the kernel's sender stamp. The table is confined to the
 * SwitchBoard event thread; no parser, filesystem lookup or NSS call occurs
 * during admission. Policy is resolved once, before issuing a grant.
 */
#include <sys/types.h>
#include <sys/capsicum.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/sysctl.h>
#include <sys/elf_common.h>
#include <sys/cap_authority.h>
#include <sys/event.h>
#include <sys/procdesc.h>
#include <channel.h>
#include <libcapbundle.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <syslog.h>
#include <sysexits.h>
#include <unistd.h>

#include "switchboard.h"
#include "authority.h"
#include "fd_budget.h"

#define AUTH_BUCKETS 1024
#define AUTH_MAX_RECORDS 8192
#define AUTH_PENDING_SECONDS 60

struct authority_record {
	struct authority_record *next;
	uint64_t issuer, identity;
	uid_t owner_uid; /* Installation namespace; distinct from process credentials. */
	int token;
	time_t created;
	struct svc_domain domain;
	char label[SWITCHBOARD_LABEL_MAX];
	uint64_t launch_id;
	bool application, retained;
	dev_t image_dev;
	ino_t image_ino;
	/* Only the static rc bootstrap runtime lives outside the service array. */
	struct svc_runtime *boot_owner;
	const struct svc_authority_scope *scope;
};
static struct authority_record *records[AUTH_BUCKETS];
static size_t nrecords;
static unsigned collect_bucket;

/* The channel bindings (cap_process(2) CAP_AUTH_BIND*, until slice LA3). */
static int
authority_call(int op, int fd, void *data)
{
	return (syscall(SYS_cap_process, op, fd, 0, data));
}

/* Close what a grant request holds; errno is kept. */
static void
spec_close(struct launch_grant_spec *spec)
{
	int saved = errno;

	for (unsigned i = 0; i < spec->nimages; i++)
		close(spec->image_fds[i]);
	for (unsigned i = 0; i < spec->nlibdirs; i++)
		close(spec->libdir_fds[i]);
	spec->nimages = spec->nlibdirs = 0;
	errno = saved;
}

/*
 * Only the issuer selects loader directories; no LD_* input is consulted.
 * Opens them into spec (spec_close() closes them).
 */
static int
grant_library_directories(const struct svc_manifest *m, bool private_libraries,
    struct launch_grant_spec *spec)
{
	struct stat st;
	char private[PATH_MAX], *slash;
	const char *paths[LAUNCH_GRANT_LIBDIRS_MAX] = { "/lib", "/usr/lib", NULL };

	if (strlcpy(private, m->program, sizeof(private)) >= sizeof(private))
		return (errno = ENAMETOOLONG, -1);
	slash = strrchr(private, '/');
	if (private_libraries && slash != NULL) {
		*slash = '\0';
		slash = strrchr(private, '/');
		if (slash != NULL && strcmp(slash, "/bin") == 0) {
			/* bin and lib have equal length, including their terminator. */
			memcpy(slash, "/lib", sizeof("/lib"));
			paths[2] = private;
		}
	}
	for (unsigned i = 0; i < LAUNCH_GRANT_LIBDIRS_MAX && paths[i] != NULL; i++) {
		int fd = open(paths[i], O_RDONLY | O_DIRECTORY | O_CLOEXEC |
		    O_NOFOLLOW);
		if (fd == -1) {
			if (i == 2 && errno == ENOENT)
				break;
			return (-1);
		}
		spec->libdir_fds[spec->nlibdirs++] = fd;
		if (fstat(fd, &st) == -1)
			return (-1);
		if (st.st_uid != 0 || (st.st_mode & (S_IWGRP | S_IWOTH)) != 0)
			return (errno = EPERM, -1);
	}
	return (0);
}

static int issue_record(struct svc_domain *, const struct svc_runtime *,
    const char *, const struct launch_grant_spec *, int *);
#ifndef CAPIMAGE_EXPERIMENTAL_CONSUMER
static void discard_issued(struct svc_domain *, int *);
#endif

/*
 * Is svc a Core unit: control = "core" in a root-owned System bundle?  The
 * same test as boot_storage_recipient() makes for Core storage.  A bundle
 * under /Capabilities/Apps has owner_uid (uid_t)-1 too, but is not System.
 */
bool
svc_authority_core(const struct svc_runtime *svc)
{

	return (svc->owner_uid == (uid_t)-1 &&
	    bundle_registry_is_system(svc->bundle_idx) &&
	    svc->manifest.management == SVC_MGMT_CORE);
}

/*
 * The program of a Core unit, and of any unit of a System bundle, must be
 * an ELF image.  Core: the kernel refuses an exec predicted excluded that
 * turns out to be a script (EACCES).  System: the role makes the launch
 * fail-open for OES only on the image's own pass; a #! script's
 * interpreter pass would be an ordinary exec, so a script would hold the
 * role without the meaning (oes(4), cap_process(2)).  Refuse either here,
 * and say why.
 */
static int
svc_authority_elf_image(const struct svc_runtime *svc, int image,
    const char *what)
{
	unsigned char magic[SELFMAG];

	if (pread(image, magic, sizeof(magic), 0) != (ssize_t)sizeof(magic) ||
	    memcmp(magic, ELFMAG, SELFMAG) != 0) {
		syslog(LOG_ERR, "unit %s: %s requires an ELF program",
		    svc->manifest.label, what);
		errno = ENOEXEC;
		return (-1);
	}
	return (0);
}

/*
 * A Core unit: record, truthfully, whether the image was verified against
 * the base: with mac_veriexec enforcing, the O_VERIFY open of the program
 * (and libcapbundle's of the manifest) already refused anything outside the
 * signed base manifest; without enforcement nothing distinguishes a
 * root-installed bundle from the release's, and the launch says so.
 */
static int
svc_authority_core_image(const struct svc_runtime *svc, int image)
{
	char state[64], *word, *rest;
	size_t len;
	bool enforcing = false;

	if (svc_authority_elf_image(svc, image, "control = \"core\"") == -1)
		return (-1);
	/* "loaded active enforce locked"; absent without mac_veriexec. */
	len = sizeof(state) - 1;
	if (sysctlbyname("security.mac.veriexec.state", state, &len, NULL,
	    0) == 0) {
		state[len] = '\0';
		rest = state;
		while ((word = strsep(&rest, " ")) != NULL)
			if (strcmp(word, "enforce") == 0)
				enforcing = true;
	}
	if (!enforcing)
		syslog(LOG_WARNING, "unit %s: Core role granted without "
		    "Veriexec enforcement: image not verified against the base "
		    "manifest", svc->manifest.label);
	return (0);
}

/*
 * Mint svc's unit grant into *out, recorded for domain (issue_record()):
 * pinned to its program, with the Core and System roles its bundle earns,
 * the launch roles its manifest asks for, and its library directories.  Image policy names executable objects; no
 * authentication program is special.
 */
int
svc_authority_issue_application(struct svc_domain *domain,
    const struct svc_runtime *svc, int *out)
{
	struct launch_grant_spec spec = { .version = LAUNCH_GRANT_VERSION,
	    .mode = LG_SINGLE_USE };
	const struct svc_manifest *m = &svc->manifest;
	struct stat st;
	int result = -1, saved, image_handle = -1;
	uid_t image_owner = svc->owner_uid == (uid_t)-1 ? 0 : svc->owner_uid;

	*out = -1;
	/* User-owned units receive an identity for their supervised process,
	 * never software grants from their writable manifest. Pin that image
	 * only after checking the effective confinement, and use system libraries. */
	if (svc->owner_uid != (uid_t)-1 &&
	    (svc->domain.kind != SVC_DOMAIN_USER || svc->domain.anoint.n != 0 ||
	    svc->domain.anoint.all || svc->domain.anoint.admin_rights ||
	    m->nanointments != 0 || m->cap_system != 0 || m->ambient))
		return (errno = EPERM, -1);

	/*
	 * Core units are excluded from OES and Capability Brokers by the
	 * kernel (cap_process(2) BASE EXCLUSION).  Only units of a root-owned
	 * System bundle (/Capabilities/System) may be Core: never Apps, never
	 * per-user bundles (rev 3 delta 3.4, Q15).
	 */
	if (svc_authority_core(svc))
		spec.role |= CAP_AUTH_ROLE_CORE;
	/*
	 * Every unit of a System bundle: its launch by our (excluded)
	 * pre-exec child is delivered to OES fail-open (oes(4)); Apps,
	 * per-user and rc launches are not.
	 */
	if (svc->owner_uid == (uid_t)-1 &&
	    bundle_registry_is_system(svc->bundle_idx))
		spec.role |= CAP_AUTH_ROLE_SYSTEM;
	/*
	 * Launch roles the manifest asks for (`roles`), for a unit of a
	 * root-owned System bundle only: anyone else's request refuses the
	 * launch rather than run the unit without what it declared.
	 */
	if (m->roles != 0) {
		if (svc->owner_uid != (uid_t)-1 ||
		    !bundle_registry_is_system(svc->bundle_idx)) {
			syslog(LOG_ERR, "unit %s: launch roles 0x%x need a "
			    "root-owned System bundle", m->label, m->roles);
			errno = EPERM;
			goto out;
		}
		if ((m->roles & SVC_ROLE_RESPONSIBILITY) != 0)
			spec.role |= CAP_AUTH_ROLE_RESPONSIBILITY;
	}
	spec.image_fds[0] = open(m->program,
	    O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_VERIFY);
	if (spec.image_fds[0] < 0)
		goto out;
	spec.nimages = 1;
	if (fstat(spec.image_fds[0], &st) == -1)
		goto out;
	if (!S_ISREG(st.st_mode) || st.st_uid != image_owner ||
	    (st.st_mode & (S_IWGRP | S_IWOTH)) != 0 ||
	    (st.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) == 0) {
		errno = EPERM;
		goto out;
	}
	if ((spec.role & CAP_AUTH_ROLE_CORE) != 0 &&
	    svc_authority_core_image(svc, spec.image_fds[0]) == -1)
		goto out;
	if ((spec.role & CAP_AUTH_ROLE_SYSTEM) != 0 &&
	    svc_authority_elf_image(svc, spec.image_fds[0],
	    "a System bundle unit") == -1)
		goto out;
#ifdef CAPIMAGE_EXPERIMENTAL_CONSUMER
	{
		struct capbundle *bundle = bundle_registry_get(svc->bundle_idx);
		struct capbundle_service *unit = capbundle_service(bundle, svc->bundle_svc_idx);
		if (unit == NULL || strcmp(capbundle_svc_program(unit), m->program) != 0) {
			errno = EAUTH;
			goto out;
		}
		if (capbundle_svc_prepare_image(unit, spec.image_fds[0], NULL,
		    &image_handle, NULL, 0) < 0)
			goto out;
	}
#endif
	if (grant_library_directories(m, svc->owner_uid == (uid_t)-1,
	    &spec) == -1)
		goto out;
	if (issue_record(domain, svc, NULL, &spec, out) == -1)
		goto out;
#ifndef CAPIMAGE_EXPERIMENTAL_CONSUMER
	/*
	 * Verified once the image is pinned, so that what was checked is what
	 * runs.  Nothing holds the grant yet: the launch child installs it.
	 */
	{
		struct capbundle *bundle = bundle_registry_get(svc->bundle_idx);
		struct capbundle_service *unit = capbundle_service(bundle, svc->bundle_svc_idx);
		char error[256];
		if (unit == NULL || strcmp(capbundle_svc_program(unit), m->program) != 0 ||
		    capbundle_svc_verify_image(unit, spec.image_fds[0], NULL,
		    error, sizeof(error)) < 0) {
			discard_issued(domain, out);
			goto out;
		}
	}
#endif
	result = 0;
out:
	saved = errno;
	if (image_handle >= 0) close(image_handle);
	spec_close(&spec);
	errno = saved;
	return (result);
}

static unsigned
bucket(uint64_t issuer, uint64_t identity)
{
	uint64_t value = issuer ^ identity;

	value ^= value >> 33;
	value *= UINT64_C(0xff51afd7ed558ccd);
	value ^= value >> 33;
	return ((unsigned)value & (AUTH_BUCKETS - 1));
}
static struct authority_record *
find(uint64_t issuer, uint64_t identity)
{
	struct authority_record *r;

	for (r = records[bucket(issuer, identity)]; r != NULL; r = r->next)
		if (r->issuer == issuer && r->identity == identity)
			return (r);
	return (NULL);
}
static time_t
monotonic_seconds(void)
{
	struct timespec now;

	if (clock_gettime(CLOCK_MONOTONIC, &now) == -1)
		abort();
	return (now.tv_sec);
}
static void
revoke_or_die(int grant, const char *label)
{

	if (auth_revoke(sd.authority_issuer_fd, grant) == -1) {
		int error = errno;

		/* A registry deletion cannot stand in for kernel revocation. Drop
		 * the issuer, which invalidates its entire authority tree, before
		 * terminating. Continuing could leave an untracked live token. */
		(void)close(sd.authority_issuer_fd);
		sd.authority_issuer_fd = -1;
		syslog(LOG_CRIT, "authority revocation failed for %s: %s; issuer closed",
		    label, strerror(error));
		_exit(EX_SOFTWARE);
	}
}
static void
remove_record(struct authority_record **link)
{
	struct authority_record *r = *link;

	revoke_or_die(r->token, r->label);
	*link = r->next;
	close(r->token);
	free(r);
	nrecords--;
}

/*
 * Bounded maintenance work, never a full table scan on every request.  A
 * record goes when its grant is revoked; a unit grant once it was installed
 * and only our descriptor still holds it (every holder has exited or
 * dropped it), or when it was never installed within AUTH_PENDING_SECONDS;
 * an application grant once only our descriptor holds it.
 */
void
svc_authority_collect(void)
{
	struct authority_record **link, *r;
	struct launch_grant_info info;
	time_t now = monotonic_seconds();
	unsigned i;
	bool gone;

	for (i = 0; i < 16; i++) {
		link = &records[collect_bucket++ % AUTH_BUCKETS];
		while ((r = *link) != NULL) {
			if (auth_grant_info(r->token, &info) == -1 || info.revoked)
				gone = true;
			else if (r->application || info.installed)
				gone = info.references == 1;
			else
				gone = now - r->created >= AUTH_PENDING_SECONDS;
			if (gone)
				remove_record(link);
			else
				link = &r->next;
		}
	}
}

/*
 * Mint the grant spec describes (auth_grant(2)) and record it for domain:
 * for svc's launch, or as the application registration named application.
 * The grant descriptor is returned in *out; the record keeps its own,
 * limited to CAP_FSTAT (auth_grant_info(2), auth_revoke(2), the bindings)
 * and locked against fork as the kernel already locks it against exec and
 * transfer.
 */
static int
issue_record(struct svc_domain *domain, const struct svc_runtime *svc,
    const char *application, const struct launch_grant_spec *spec, int *out)
{
	struct launch_grant_info info;
	struct authority_record *r;
	cap_rights_t rights;
	int grant, saved;
	unsigned h;

	*out = -1;
	if (sd.authority_issuer_fd < 0 || domain == NULL ||
	    (svc == NULL && application == NULL) ||
	    (svc != NULL && (application != NULL || svc->launch_id == 0)))
		return (errno = EINVAL, -1);
	svc_authority_collect();
	if (nrecords >= AUTH_MAX_RECORDS)
		return (errno = ENOSPC, -1);
	if (switchboard_fd_budget_check(2,
	    "issued authority") == -1)
		return (-1);
	r = calloc(1, sizeof(*r));
	if (r == NULL)
		return (-1);
	r->token = -1;
	grant = auth_grant(sd.authority_issuer_fd, spec);
	if (grant < 0)
		goto fail;
	if (auth_grant_info(grant, &info) == -1)
		goto fail;
	r->token = fcntl(grant, F_DUPFD_CLOEXEC, 0);
	if (r->token < 0 ||
	    cap_rights_limit(r->token, cap_rights_init(&rights, CAP_FSTAT)) == -1 ||
	    cap_clofork_limit(r->token, CAP_CLOFORK_LOCKED) == -1)
		goto fail;
	r->issuer = info.issuer;
	r->identity = info.identity;
	r->owner_uid = svc != NULL ? svc->owner_uid : (uid_t)-1;
	r->created = monotonic_seconds();
	r->domain = *domain;
	r->domain.authority_issuer = info.issuer;
	r->domain.authority_identity = info.identity;
	*domain = r->domain;
	if (svc != NULL) {
		strlcpy(r->label, svc->manifest.label, sizeof(r->label));
		r->launch_id = svc->launch_id;
	}
	if (application != NULL) {
		r->application = true;
		strlcpy(r->label, application, sizeof(r->label));
	}
	h = bucket(r->issuer, r->identity);
	r->next = records[h];
	records[h] = r;
	nrecords++;
	*out = grant;
	return (0);
fail:
	saved = errno;
	if (r->token >= 0)
		close(r->token);
	/*
	 * Revoked before the close: an LG_REGISTERED grant is in the kernel's
	 * application table from the mint on, and closing would leave it
	 * attributing its image with no descriptor left to revoke it by.
	 */
	if (grant >= 0) {
		revoke_or_die(grant, application != NULL ? application :
		    svc->manifest.label);
		close(grant);
	}
	free(r);
	return (errno = saved, -1);
}

#ifndef CAPIMAGE_EXPERIMENTAL_CONSUMER
/* Undo issue_record() for domain's grant in *out: revoked, record gone. */
static void
discard_issued(struct svc_domain *domain, int *out)
{
	struct authority_record **link;
	int saved = errno;

	link = &records[bucket(domain->authority_issuer,
	    domain->authority_identity)];
	while (*link != NULL && ((*link)->issuer != domain->authority_issuer ||
	    (*link)->identity != domain->authority_identity))
		link = &(*link)->next;
	if (*link != NULL)
		remove_record(link);
	close(*out);
	domain->authority_issuer = domain->authority_identity = 0;
	*out = -1;
	errno = saved;
}
#endif

/* Exec policies are not runtime service slots and never own provider names. */
struct application_policy {
	struct application_policy *next;
	const struct capbundle_service *unit;
	struct svc_domain domain;
	char label[SWITCHBOARD_LABEL_MAX];
	int image;
	int image_handle;
	dev_t dev;
	ino_t ino;
	struct authority_record *retained;
};

static void
remove_application_record(struct authority_record *r)
{
	struct authority_record **link = &records[bucket(r->issuer, r->identity)];

	while (*link != NULL && *link != r)
		link = &(*link)->next;
	if (*link != NULL)
		remove_record(link);
}

int
svc_authority_applications_sync(void)
{
	struct application_policy *policies = NULL, *a, *other;
	struct authority_record *r, **link;
	struct capbundle *bundle;
	struct capbundle_service *unit;
	struct svc_manifest *m;
	struct stat st;
	struct launch_grant_spec spec;
	unsigned count = 0;
	int grant, pin, error = 0, saved;

	m = calloc(1, sizeof(*m));
	if (m == NULL)
		return (-1);
	/* Validate all inputs before altering the last accepted catalogue. */
	for (unsigned bi = 0; bi < bundle_registry_count(); bi++) {
		bundle = bundle_registry_get(bi);
		if (bundle == NULL)
			continue;
		for (unsigned si = 0; si < capbundle_nservices(bundle); si++) {
			unit = capbundle_service(bundle, si);
			if (!capbundle_svc_activates_on_exec(unit))
				continue;
			/* A user's writable agent tree cannot confer software attributes. */
			if (bundle_registry_owner_uid(bi) != (uid_t)-1)
				continue; /* Personal exec remains ordinary, without grants. */
			if (++count > 4096) {
				errno = E2BIG;
				goto invalid;
			}
			memset(m, 0, sizeof(*m));
			if (capbundle_svc_fill_manifest(unit, m) == -1 ||
			    switchboard_fd_budget_check(4, "application catalogue") == -1)
				goto invalid;
			a = calloc(1, sizeof(*a));
			if (a == NULL)
				goto invalid;
			a->image = -1;
			a->image_handle = -1;
			a->unit = unit;
			a->next = policies;
			policies = a;
			strlcpy(a->label, m->label, sizeof(a->label));
			a->image = open(m->program, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_VERIFY);
			if (a->image < 0 || fstat(a->image, &st) == -1)
				goto invalid;
			if (!S_ISREG(st.st_mode) || st.st_uid != 0 ||
			    (st.st_mode & (S_IWGRP | S_IWOTH)) != 0 ||
			    (st.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) == 0) {
				errno = EPERM;
				goto invalid;
			}
			a->dev = st.st_dev;
			a->ino = st.st_ino;
			for (other = a->next; other != NULL; other = other->next) {
				if ((other->dev == a->dev && other->ino == a->ino) ||
				    strcmp(other->label, a->label) == 0) {
					errno = EEXIST;
					goto invalid;
				}
			}
			a->domain.uid = (uid_t)-1;
			a->domain.kind = m->domain == SVC_MANIFEST_DOMAIN_SYSTEM ||
			    (m->domain == SVC_MANIFEST_DOMAIN_DEFAULT &&
			    bundle_registry_is_system(bi)) ? SVC_DOMAIN_SYSTEM : SVC_DOMAIN_USER;
			svc_anoint_set_from_manifest(&a->domain.anoint, m);
		}
	}
	/* Preserve unchanged contexts and their already-bound endpoints. */
	for (unsigned h = 0; h < AUTH_BUCKETS; h++) {
		for (r = records[h]; r != NULL; r = r->next) {
			if (!r->application)
				continue;
			r->retained = false;
			for (a = policies; a != NULL; a = a->next) {
				if (strcmp(r->label, a->label) == 0 &&
				    r->image_dev == a->dev && r->image_ino == a->ino &&
				    r->domain.kind == a->domain.kind &&
				    memcmp(&r->domain.anoint, &a->domain.anoint,
				    sizeof(r->domain.anoint)) == 0) {
					r->retained = true;
					a->retained = r;
					break;
				}
			}
		}
	}
	/* Revocation precedes replacement: failure cannot preserve removed grants. */
	for (unsigned h = 0; h < AUTH_BUCKETS; h++) {
		link = &records[h];
		while ((r = *link) != NULL) {
			if (r->application && !r->retained)
				remove_record(link);
			else
				link = &r->next;
		}
	}
	for (a = policies; a != NULL; a = a->next) {
#ifdef CAPIMAGE_EXPERIMENTAL_CONSUMER
		if (capbundle_svc_prepare_image(a->unit, a->image, NULL,
		    &a->image_handle, NULL, 0) < 0) {
			error = errno;
			if (a->retained != NULL)
				remove_application_record(a->retained);
			continue;
		}
#endif
		if (a->retained != NULL) {
#ifndef CAPIMAGE_EXPERIMENTAL_CONSUMER
			char verify_error[256];
			if (capbundle_svc_verify_image(a->unit, a->image, NULL,
			    verify_error, sizeof(verify_error)) < 0) {
				error = errno;
				remove_application_record(a->retained);
			}
#endif
			if (a->image_handle >= 0) {
				close(a->image_handle);
				a->image_handle = -1;
			}
			continue;
		}
		/*
		 * The image is pinned before it is verified and stays pinned
		 * until the registration holds it: a throw-away single-use
		 * grant on it holds the text (VOP_SET_TEXT), so the bytes
		 * checked are the bytes every attributed exec runs, as when
		 * the pin, the check and the registration were three steps.
		 * The pin grant is never installed and goes with its close.
		 */
		pin = -1;
#ifndef CAPIMAGE_EXPERIMENTAL_CONSUMER
		spec = (struct launch_grant_spec){ .version = LAUNCH_GRANT_VERSION,
		    .mode = LG_SINGLE_USE, .nimages = 1,
		    .image_fds = { a->image } };
		pin = auth_grant(sd.authority_issuer_fd, &spec);
		if (pin == -1 || capbundle_svc_verify_image(a->unit, a->image,
		    NULL, NULL, 0) < 0) {
			error = errno;
			if (pin >= 0)
				close(pin);
			continue;
		}
#endif
		spec = (struct launch_grant_spec){ .version = LAUNCH_GRANT_VERSION,
		    .mode = LG_REGISTERED, .nimages = 1,
		    .image_fds = { a->image } };
		if (issue_record(&a->domain, NULL, a->label, &spec, &grant) == -1) {
			error = errno;
			if (pin >= 0)
				close(pin);
			if (a->image_handle >= 0) {
				close(a->image_handle);
				a->image_handle = -1;
			}
			continue;
		}
		if (pin >= 0)
			close(pin);
		r = find(a->domain.authority_issuer, a->domain.authority_identity);
		r->image_dev = a->dev;
		r->image_ino = a->ino;
		close(grant);
		if (a->image_handle >= 0) {
			close(a->image_handle);
			a->image_handle = -1;
		}
	}
	goto out;
invalid:
	error = errno;
out:
	saved = error;
	while ((a = policies) != NULL) {
		policies = a->next;
		if (a->image_handle >= 0)
			close(a->image_handle);
		if (a->image >= 0)
			close(a->image);
		free(a);
	}
	free(m);
	if (saved != 0) {
		if (sd.authority_issuer_fd < 0)
			syslog(LOG_CRIT, "application catalogue update failed: "
			    "no authority issuer");
		else
			syslog(LOG_ERR, "application catalogue update failed: %s",
			    strerror(saved));
		return (errno = saved, -1);
	}
	return (0);
}

int
svc_authority_resolve(const struct channel_message *request,
    struct svc_domain *domain, struct svc_runtime **svc)
{
	const struct cap_authority_stamp *stamp;
	const struct channel_process_identity *process;
	const struct channel_sender *sender;
	struct authority_record *r;
	struct svc_runtime *owner = NULL;

	/* Anonymous callers may discover public endpoints, but have no grants. */
	memset(domain, 0, sizeof(*domain));
	domain->kind = SVC_DOMAIN_USER;
	domain->uid = (uid_t)-1;
	*svc = NULL;
	stamp = channel_message_authority(request);
	if (stamp == NULL)
		return (0);
	r = find(stamp->issuer, stamp->identity);
	if (r == NULL || stamp->kind != CAP_AUTH_MANAGED ||
	    stamp->generation == 0)
		return (errno = EACCES, -1);
	if (!r->application) {
		/*
		 * The record's own launch, found by its id (unique,
		 * svc_launch_sequence): a private helper may have several
		 * instances of one label and owner
		 * (dq-supervision-follows-responsibility.md G-4).
		 */
		if (r->boot_owner != NULL)
			owner = r->boot_owner;
		else if ((owner = svc_by_launch_id(r->launch_id)) != NULL &&
		    (owner->owner_uid != r->owner_uid ||
		    strcmp(owner->manifest.label, r->label) != 0))
			owner = NULL;
		if (owner == NULL || owner->launch_id != r->launch_id)
			return (errno = EACCES, -1);
	}
	*domain = r->domain;
	process = channel_message_process(request);
	sender = channel_message_sender(request);
	domain->request_uniqueid = process != NULL ? process->uniqueid : 0;
	domain->request_imageid = sender != NULL ? sender->imageid : 0;
	*svc = owner;
	return (0);
}

/* Personal namespaces follow the kernel-observed sender credentials. */
uid_t
svc_authority_personal_uid(const struct svc_domain *domain __unused,
    const struct channel_sender *sender)
{
	return (sender != NULL ? (uid_t)sender->uid : (uid_t)-1);
}

const char *
svc_authority_label(const struct svc_domain *domain)
{
	struct authority_record *r;

	if (domain == NULL || domain->authority_identity == 0)
		return (SVC_SESSION_LABEL);
	r = find(domain->authority_issuer, domain->authority_identity);
	return (r != NULL ? r->label : SVC_SESSION_LABEL);
}

int
svc_authority_bind(const struct svc_domain *domain, int fd)
{
	struct authority_record *r;
	struct cap_authority_bind binding = { .capability_fd = fd };

	if (domain == NULL || domain->authority_identity == 0)
		return (errno = EACCES, -1);
	r = find(domain->authority_issuer, domain->authority_identity);
	if (r == NULL)
		return (errno = EACCES, -1);
	binding.token_fd = r->token;
	return (authority_call(CAP_AUTH_BIND, sd.authority_issuer_fd, &binding));
}

/* Control and future session grants name one invocation, not every execution
 * of an approved image. Missing kernel metadata never falls back to a broad
 * software binding. Ordinary provider/worker delegation uses bind() above. */
int
svc_authority_bind_invocation(const struct svc_domain *domain, int fd)
{
	struct authority_record *r;
	struct cap_authority_bind_invocation binding = { .capability_fd = fd };

	if (domain == NULL || domain->authority_identity == 0 ||
	    domain->request_uniqueid == 0 || domain->request_imageid == 0)
		return (errno = EACCES, -1);
	r = find(domain->authority_issuer, domain->authority_identity);
	if (r == NULL)
		return (errno = EACCES, -1);
	binding.token_fd = r->token;
	binding.process_uniqueid = domain->request_uniqueid;
	binding.process_imageid = domain->request_imageid;
	return (authority_call(CAP_AUTH_BIND_INVOCATION, sd.authority_issuer_fd, &binding));
}

void
svc_authority_revoke_unit(const struct svc_runtime *svc)
{
	struct authority_record **link, *r;
	unsigned h;

	for (h = 0; h < AUTH_BUCKETS; h++) {
		link = &records[h];
		while ((r = *link) != NULL) {
			if (!r->application &&
			    r->launch_id == svc->launch_id && r->owner_uid == svc->owner_uid &&
			    strcmp(r->label, svc->manifest.label) == 0)
				remove_record(link);
			else
				link = &r->next;
		}
	}
}

int
svc_authority_issue_boot(struct svc_runtime *svc, int *out)
{
	const struct svc_authority_scope *scope;
	/* The rc tree executes many images: a grant that pins none (until LA2). */
	static const struct launch_grant_spec boot_spec = {
	    .version = LAUNCH_GRANT_VERSION, .mode = LG_SINGLE_USE };
	struct authority_record *r;

	*out = -1;
	if (svc_authority_boot_policy(&svc->domain, &scope) == -1 ||
	    issue_record(&svc->domain, svc, NULL, &boot_spec, out) == -1)
		return (-1);
	r = find(svc->domain.authority_issuer, svc->domain.authority_identity);
	r->boot_owner = svc;
	r->scope = scope;
	return (0);
}
bool
svc_authority_permits(const struct svc_domain *domain, const char *name)
{
	struct authority_record *r;

	if (domain == NULL || domain->authority_identity == 0)
		return (true); /* Anonymous visibility is checked by normal admission. */
	r = find(domain->authority_issuer, domain->authority_identity);
	if (r == NULL)
		return (false);
	if (r->scope == NULL)
		return (true);
	for (unsigned i = 0; i < r->scope->count; i++)
		if (strcmp(r->scope->endpoints[i], name) == 0)
			return (true);
	return (false);
}

/*
 * Lasting grant for an adopted rc.d service (service-authority.ucl).  The
 * start command and the daemon it starts hold it for the life of this launch:
 * resolve() requires the unit's current launch_id, so a stop, restart or
 * removal of the unit ends it, and the kernel revokes it with the record.  The
 * kernel keeps it across exec only into the pinned images; exec of any other
 * image drops it in that process.  It reaches only the listed endpoints and
 * carries no attributes or administrative rights.
 */
int
svc_authority_issue_service(struct svc_runtime *svc, int *out)
{
	const struct svc_service_authority *policy;
	struct svc_domain domain = { .kind = SVC_DOMAIN_SYSTEM, .uid = (uid_t)-1 };
	struct launch_grant_spec spec = { .version = LAUNCH_GRANT_VERSION,
	    .mode = LG_SINGLE_USE };
	struct authority_record *r;
	const char *what = "image";
	int grant = -1, saved;

	*out = -1;
	policy = svc_authority_service_policy(svc->manifest.label);
	if (policy == NULL || svc->kind != SVC_KIND_RC ||
	    svc->owner_uid != (uid_t)-1)
		return (errno = ENOENT, -1);
	for (unsigned i = 0; i < policy->nimages; i++) {
		what = policy->images[i];
		spec.image_fds[i] = svc_authority_open_image(what);
		if (spec.image_fds[i] < 0)
			goto fail;
		spec.nimages++;
	}
	what = "library directories";
	if (grant_library_directories(&svc->manifest, false, &spec) == -1)
		goto fail;
	what = "grant";
	if (issue_record(&domain, svc, NULL, &spec, &grant) == -1)
		goto fail;
	/* Fail closed: a record without its scope would reach every endpoint. */
	r = find(domain.authority_issuer, domain.authority_identity);
	if (r == NULL) {
		errno = ESRCH;
		goto fail;
	}
	spec_close(&spec);
	r->scope = &policy->scope;
	syslog(LOG_NOTICE, "unit %s: lasting service authority issued "
	    "(%u endpoint(s), %u image(s))", svc->manifest.label,
	    policy->scope.count, policy->nimages);
	*out = grant;
	return (0);
fail:
	saved = errno;
	syslog(LOG_ERR, "unit %s: service authority %s: %s", svc->manifest.label,
	    what, strerror(saved));
	spec_close(&spec);
	if (grant >= 0)
		close(grant);
	svc_authority_revoke_unit(svc);
	return (errno = saved, -1);
}

/*
 * root-query.ucl, installed by authority_policy.c.  The lookup-time check uses
 * the request's resolved authority (none) and the kernel-stamped sender, never
 * the discovery channel's own metadata.
 */
static const struct svc_authority_scope *root_query_scope;

void
svc_authority_set_root_query(const struct svc_authority_scope *scope)
{

	root_query_scope = scope;
}

bool
svc_authority_root_query(const struct svc_domain *domain,
    const struct channel_sender *sender, const char *name)
{

	return (svc_authority_root_query_admits(root_query_scope,
	    domain != NULL && domain->authority_identity != 0, sender != NULL,
	    sender != NULL ? sender->uid : UINT32_MAX,
	    sender != NULL ? sender->prison_id : -1, name));
}

/*
 * root-load.ucl, installed by authority_policy.c: the same admission as
 * root-query.ucl over its own list, so the read-only and the load endpoints
 * are granted and withdrawn independently.
 */
static const struct svc_authority_scope *root_load_scope;

void
svc_authority_set_root_load(const struct svc_authority_scope *scope)
{

	root_load_scope = scope;
}

bool
svc_authority_root_load(const struct svc_domain *domain,
    const struct channel_sender *sender, const char *name)
{

	return (svc_authority_root_query_admits(root_load_scope,
	    domain != NULL && domain->authority_identity != 0, sender != NULL,
	    sender != NULL ? sender->uid : UINT32_MAX,
	    sender != NULL ? sender->prison_id : -1, name));
}
