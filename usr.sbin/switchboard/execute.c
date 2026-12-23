/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Service fork/exec for switchboard.
 *
 * Creates a channel, mints capability tokens, pdfork()s a
 * child, scrubs its environment and fds, sets credentials, and
 * exec()s the program from the manifest.  Registers the process
 * descriptor and channel on the kqueue for supervision.
 *
 * Unlike capsule, switchboard does not hold /dev/mac_capability directly.
 * Channel and coalition creation use the delegated mac_capability fd
 * (mac_cap_direct.c).  Token minting goes through Capsule
 * channel (capsule_client.c).
 */

#include "run_container_identity.h"
#include "run_container_directory.h"
#include "run_container_cleanup.h"
#include <sys/types.h>
#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/envfd.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/procdesc.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <login_cap.h>
#include <pwd.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include "oom_protect.h"

#include <dev/mac_capability/mac_capability_ioctl.h>
#include <dev/mac_capability/mac_capability_system_proto.h>	/* SYS_GATE_* */
#include <service_bootstrap.h>
#include <channel.h>
#include <libcapbundle.h>


#include "switchboard.h"
#include "nss_child.h"
#include "account_nss.h"
#include "management.h"
#include "authority.h"
#include "boot_storage.h"
#include "launch_limits.h"
#include "rc_adopt.h"
#include "fd_budget.h"
#include "switchboard_audit.h"
#include "switchboard_probes.h"

/*
 * Diagnostic log sink for launched capability units.  A born-in-capmode daemon
 * cannot reach syslogd (capsicum) and boots before the Log capability, so
 * switchboard -- root, before the child's cap_enter(2) -- opens this file and
 * hands it to the child as stdout/stderr; LOG_PERROR output (ident[pid]: msg)
 * lands here persistently with no runtime path or Log-capability dependency.
 */
#define	SWITCHBOARD_CAP_DIAG_LOG	"/var/log/capability.log"

#define	SVC_CHANNEL_FD	3	/* well-known fd for the channel */
#define	SVC_CAPPROTECT_FD	4	/* capprotect service instance */

/*
 * Main-loop-owned process incarnation counter.  A PID and service label are
 * not sufficient identity because a restarted process can eventually reuse
 * both.  Zero is reserved for a runtime that has not been launched.
 */
static uint64_t svc_launch_sequence;

/*
 * RC and oneshot commands (svc_exec_command) start from an empty environment
 * and take the login class init(8) gives /etc/rc (RESOURCE_RC in init.c).
 */
#define	SVC_COMMAND_LOGIN_CLASS	"daemon"
extern char **environ;
static char *command_environment[] = { NULL };

#define	SVC_TOKEN_BASE	6	/* after the typed bootstrap descriptor */
#define	SVC_MAX_TOKENS	SVC_LAUNCH_MAX_TOKENS
#define	SVC_INTERNAL_ENV	10	/* PATH, bootstrap, selectors, USER/HOME, NULL */
#define	SVC_MAX_ENV	(SVC_INTERNAL_ENV + SWITCHBOARD_MAX_ENVIRONMENT)
_Static_assert(SVC_CHANNEL_FD < SERVICE_BOOTSTRAP_FD,
    "service channel overlaps bootstrap descriptor");
_Static_assert(SVC_CAPPROTECT_FD < SERVICE_BOOTSTRAP_FD,
    "capprotect overlaps bootstrap descriptor");
_Static_assert(SVC_TOKEN_BASE == SERVICE_BOOTSTRAP_FD + 1,
    "token layout must follow bootstrap descriptor");
_Static_assert(SVC_MAX_TOKENS <= SERVICE_BOOTSTRAP_TOKEN_MAX,
    "bootstrap token table is too small");
_Static_assert(SWITCHBOARD_LABEL_MAX <= SERVICE_BOOTSTRAP_LABEL_MAX,
    "bootstrap label is too small");


/*
 * Marshal a manifest's per-OID sysctl isolation list into a packed
 * sys_sysctl_oidset (docs/book/src/capability/system-gates.md, Phase 2).  Each
 * `isolate` name is resolved to a MIB via sysctlnametomib(3); an unresolved
 * name is skipped with a warning (a single bad OID never fails the whole set)
 * and the set is capped at SYS_SYSCTL_MAXOIDS.  Writes the packed oidset into
 * buf, sets *outlen to its byte length, and returns the number of OIDs marshalled
 * (0 if none resolved — the caller then refuses rather than delegate coarsely).
 * buf must be at least CAPSULE_MINT_SYSTEM_PAYLOAD_MAX bytes.
 */
static unsigned
svc_marshal_sysctl_oidset(const struct svc_manifest *m, void *buf, size_t bufsz,
    size_t *outlen)
{
	struct sys_sysctl_oidset *oset = buf;
	unsigned i, n;

	*outlen = 0;
	if (bufsz < CAPSULE_MINT_SYSTEM_PAYLOAD_MAX)
		return (0);
	n = 0;
	for (i = 0; i < m->n_sysctl_isolate && n < SYS_SYSCTL_MAXOIDS; i++) {
		int mib[SYS_OID_MAXDEPTH];
		size_t depth = nitems(mib);
		size_t d;

		if (sysctlnametomib(m->sysctl_isolate[i], mib, &depth) == -1) {
			syslog(LOG_WARNING, "svc_exec %s: sysctl isolate OID "
			    "'%s' unresolved: %m; skipping", m->label,
			    m->sysctl_isolate[i]);
			continue;
		}
		oset->oids[n].depth = (uint32_t)depth;
		memset(oset->oids[n].mib, 0, sizeof(oset->oids[n].mib));
		for (d = 0; d < depth && d < SYS_OID_MAXDEPTH; d++)
			oset->oids[n].mib[d] = mib[d];
		n++;
	}
	if (n == 0)
		return (0);
	oset->noids = n;
	*outlen = sizeof(uint32_t) + (size_t)n * sizeof(struct sys_sysctl_oid);
	return (n);
}

/*
 * Create a fresh unit's per-instance runtime container under
 * /Capabilities/Run, owned by the launched service, and return an O_DIRECTORY
 * descriptor.  The container is the unit's read-write scratch/home (macOS-style
 * app container): created before exec, delivered as the "container" capability,
 * and removed on stop. Native launch supplies a scoped directory descriptor
 * and enters capability mode; a namespace is a separate explicit service.
 */
static int
svc_run_container_open(const char *label, uid_t owner, uid_t uid, gid_t gid)
{
	char leaf[NAME_MAX + 1];
	cap_rights_t rights;
	int fd, parent, saved;

	if (sb_run_container_leaf(label, owner, leaf, sizeof(leaf)) != 0)
		return (-1);
	if (mkdir(switchboard_run_dir, 0700) == -1 && errno != EEXIST)
		return (-1);
	parent = open(switchboard_run_dir,
	    O_DIRECTORY | O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (parent == -1)
		return (-1);
	fd = sb_run_container_create(parent, leaf);
	if (fd == -1) {
		saved = errno;
		(void)close(parent);
		return (errno = saved, -1);
	}
	/*
	 * Deliver with exactly the rights libservice's directory-descriptor
	 * validation expects after child setup removes launch-only FCHDIR
	 * (a read-write scratch dir whose openat(2)ed files
	 * keep GETFL|SETFL for O_APPEND), matching the former storage-directory
	 * delivery so a plain open()'s ambient rights do not fail validation.
	 */
	cap_rights_init(&rights, CAP_READ, CAP_WRITE, CAP_PREAD, CAP_PWRITE,
	    CAP_SEEK, CAP_FCNTL, CAP_FLOCK, CAP_LOOKUP, CAP_FSTAT, CAP_FSTATAT,
	    CAP_FTRUNCATE, CAP_FSYNC, CAP_CREATE, CAP_MKDIRAT, CAP_UNLINKAT,
	    CAP_RENAMEAT_SOURCE, CAP_RENAMEAT_TARGET, CAP_FCHDIR);
	if (fchown(fd, uid, gid) == -1 || fchmod(fd, 0700) == -1 ||
	    cap_rights_limit(fd, &rights) == -1 ||
	    cap_fcntls_limit(fd, CAP_FCNTL_GETFL | CAP_FCNTL_SETFL) == -1) {
		saved = errno;
		(void)close(fd);
		if (unlinkat(parent, leaf, AT_REMOVEDIR) == -1)
			syslog(LOG_ERR, "runtime cleanup: failed creation %s: %m",
			    leaf);
		(void)close(parent);
		errno = saved;
		return (-1);
	}
	(void)close(parent);
	return (fd);
}

/*
 * Prepare once, immediately before the first native launch. Root is initially
 * read-only, and rc makes runtime storage writable before requesting providers.
 * A BE cloned from a running system can contain those providers' old scratch
 * directories. Cleaning before rc silently left them behind. Never sweep after
 * native children exist, and never mark failed cleanup as successful.
 * Switchboard's single event-loop thread serializes this initialization.
 */
static int
svc_run_container_prepare(void)
{
	static bool prepared;
	int base, error, saved;

	if (prepared)
		return (0);
	if (mkdir(switchboard_run_dir, 0700) == -1 && errno != EEXIST)
		return (-1);
	base = open(switchboard_run_dir,
	    O_DIRECTORY | O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (base == -1)
		return (-1);
	error = sb_run_container_sweep_at(base);
	saved = errno;
	close(base);
	if (error == -1) {
		errno = saved;
		syslog(LOG_ERR, "runtime cleanup: sweep %s: %m",
		    switchboard_run_dir);
		return (-1);
	}
	/* The sweep also removed old markers; recreate their directory before
	 * any provider can receive its descriptor. */
	if (svc_reclaim_live_prepare() == -1)
		return (-1);
	prepared = true;
	return (0);
}

/* Remove a unit's runtime container and its contents (best effort). */
void
svc_run_container_remove(const char *label, uid_t owner)
{
	char leaf[NAME_MAX + 1];
	int base;

	base = open(switchboard_run_dir, O_DIRECTORY | O_RDONLY | O_CLOEXEC);
	if (base == -1)
		return;
	if (sb_run_container_leaf(label, owner, leaf, sizeof(leaf)) != 0) {
		(void)close(base);
		return;
	}
	if (sb_run_container_remove_at(base, leaf) == -1)
		syslog(LOG_ERR, "runtime cleanup: remove %s: %m", leaf);
	(void)close(base);
}

/*
 * Remove the run container this unit's launch created, by the instance name
 * it was created under (svc->run_container), and forget it.  Never derived
 * again from the current key, which a re-key changes (svc_rekey();
 * FSB review 1 H1).
 */
void
svc_run_container_release(struct svc_runtime *svc)
{

	if (svc->run_container[0] == '\0')
		return;
	svc_run_container_remove(svc->run_container, svc->owner_uid);
	svc->run_container[0] = '\0';
}

/*
 * Re-key a launched private helper instance to dq_gid
 * (dq-supervision-follows-responsibility.md G-3, F-3.5).  Its run container
 * keeps the name it was created under: a helper's container name is unique
 * to its launch (svc_run_container_name()), so a new instance of either key
 * never collides with it, and it is removed by that name.
 */
void
svc_rekey(struct svc_runtime *svc, uint64_t dq_gid)
{
	char before[SVC_INSTANCE_NAME_MAX];

	(void)svc_instance_name(svc, before, sizeof(before));
	svc->dq_gid = dq_gid;
	syslog(LOG_NOTICE, "responsibility: re-keyed %s to @q%ju", before,
	    (uintmax_t)dq_gid);
}

/*
 * The name a launch's run container is created under: the instance name,
 * and for a private helper also a sequence number of switchboard's own,
 * because a helper may have several instances of one name at once (a key-0
 * instance re-keyed while it runs, G-3's existing-key rule) and must never
 * share or collide with another's container (FSB review 1 H1).
 */
static void
svc_run_container_name(const struct svc_runtime *svc, char *buf, size_t len)
{
	static uint64_t helper_seq;
	char iname[SVC_INSTANCE_NAME_MAX];

	(void)svc_instance_name(svc, iname, sizeof(iname));
	if (!svc->manifest.is_helper)
		(void)strlcpy(buf, iname, len);
	else
		(void)snprintf(buf, len, "%s#%ju", iname,
		    (uintmax_t)++helper_seq);
}

/* Build the immutable descriptor bootstrap consumed by libservice. */
static int
create_service_bootstrap(const struct svc_manifest *m, unsigned ntokens,
    unsigned nservices,
    char names[][SERVICE_BOOTSTRAP_CAPABILITY_NAME_MAX],
    char types[][SERVICE_BOOTSTRAP_CAPABILITY_TYPE_MAX], bool have_capprotect)
{
	struct envfd_create_options options =
	    ENVFD_CREATE_OPTIONS_INITIALIZER(sizeof(struct service_bootstrap));
	struct service_bootstrap bootstrap;
	cap_rights_t rights;
	ssize_t written;
	int fd, error;
	unsigned i;

	options.eco_flags = ENVFD_WRITE_ONCE;
	options.eco_access = O_RDWR;
	options.eco_fdflags = FD_CLOEXEC;
	options.eco_xfer_state = CAP_XFER_NONE;
	options.eco_clofork_state = CAP_CLOFORK_ONCE;
	options.eco_cloexec_state = CAP_CLOEXEC_ONCE;
	fd = envfd_create(SERVICE_BOOTSTRAP_ENVFD_NAME, &options);
	if (fd == -1)
		return (-1);
	memset(&bootstrap, 0, sizeof(bootstrap));
	bootstrap.magic = SERVICE_BOOTSTRAP_MAGIC;
	bootstrap.header_size = offsetof(struct service_bootstrap, label);
	bootstrap.total_size = sizeof(bootstrap);
	bootstrap.flags = have_capprotect ?
	    SERVICE_BOOTSTRAP_F_CAPPROTECT : 0;
	bootstrap.channel_fd = SVC_CHANNEL_FD;
	bootstrap.capprotect_fd = have_capprotect ?
	    SVC_CAPPROTECT_FD : -1;
	bootstrap.ntokens = ntokens;
	bootstrap.ncapabilities = nservices;
	strlcpy(bootstrap.label, m->label, sizeof(bootstrap.label));
	for (i = 0; i < ntokens; i++)
		bootstrap.token_fds[i] = SVC_TOKEN_BASE + i;
	for (i = 0; i < nservices; i++) {
		bootstrap.capabilities[i].fd = SVC_TOKEN_BASE + ntokens + i;
		strlcpy(bootstrap.capabilities[i].name, names[i],
		    sizeof(bootstrap.capabilities[i].name));
		strlcpy(bootstrap.capabilities[i].type, types[i],
		    sizeof(bootstrap.capabilities[i].type));
	}
	written = write(fd, &bootstrap, sizeof(bootstrap));
	explicit_bzero(&bootstrap, sizeof(bootstrap));
	if (written != (ssize_t)sizeof(bootstrap)) {
		if (written >= 0)
			errno = EIO;
		goto fail;
	}
	cap_rights_init(&rights, CAP_READ, CAP_FSTAT, CAP_IOCTL);
	if (cap_rights_limit(fd, &rights) == -1 ||
	    cap_ioctls_limit(fd, (const unsigned long[]){ ENVFD_GETINFO },
	    1) == -1)
		goto fail;
	return (fd);

fail:
	error = errno;
	close(fd);
	errno = error;
	return (-1);
}

/*
 * Permit exactly the supervised fork and exec.  Both resulting descriptor
 * entries become locked, so neither the parent nor the new image can widen
 * propagation for a later child or program image.
 */
static int
prepare_child_descriptor(int fd)
{

	return (cap_xfer_limit(fd, CAP_XFER_NONE) == -1 ||
	    cap_clofork_limit(fd, CAP_CLOFORK_ONCE) == -1 ||
	    cap_cloexec_limit(fd, CAP_CLOEXEC_ONCE) == -1 ? -1 : 0);
}

/*
 * Confine a descriptor for the launched program but leave it fork-inheritable
 * (CAP_CLOFORK_UNLOCKED).  Used for the capprotect shield instance: a provider
 * must be able to pass it across the pdfork(2) it does per session so each
 * worker can apply its own protection policy.  CLOFORK_ONCE would survive only
 * the launch fork and then latch to LOCKED, dropping the descriptor in every
 * subsequent worker.  Transfer and exec are still confined.
 */
static int
prepare_child_descriptor_forkable(int fd)
{

	return (cap_xfer_limit(fd, CAP_XFER_NONE) == -1 ||
	    cap_cloexec_limit(fd, CAP_CLOEXEC_ONCE) == -1 ? -1 : 0);
}

static bool
manifest_has_env(const struct svc_manifest *m, const char *name)
{
	size_t n = strlen(name);
	unsigned i;
	for (i = 0; i < m->nenvironment; i++)
		if (strncmp(m->environment[i], name, n) == 0 &&
		    m->environment[i][n] == '=')
			return (true);
	return (false);
}

/*
 * Child process setup and exec.  Does not return on success.
 * All functions called here must be async-signal-safe or safe
 * in a post-fork child (no malloc, no syslog).
 */
static void __dead2
child_exec(struct svc_manifest *m, int child_channel_fd,
    int capprotect_fd, int bootstrap_fd, int route_fd, int authority_fd,
    int *token_fds, unsigned ntokens,
    int *service_fds, unsigned nservices, unsigned container_index,
    uid_t uid, gid_t gid, bool have_creds, const char *homedir,
    gid_t *groups, int ngroups, uid_t owner_uid)
{
	char user_env[128], home_env[PATH_MAX + 8];
	char unit_dir[PATH_MAX], unit_dir_env[PATH_MAX + 32];
	char config_dir_path[PATH_MAX], config_fd_env[48];
	char dir_fds_env[1024];
	char bootstrap_env[32];
	char *env[SVC_MAX_ENV];
	char *argv[SWITCHBOARD_MAX_ARGUMENTS + 2];
	int nullfd, logfd, fd, tgtfd;
	bool have_capprotect;
	bool user_owned = owner_uid != (uid_t)-1;
	unsigned i, envc;

	/* A managed context contains only this launch's manifest grants. */
	if (auth_install(authority_fd) == -1)
		_exit(126);
	/* Where switchboard started, not /var/crash (sb_launch_cwd_fd). */
	if (sb_launch_cwd_fd >= 0 && fchdir(sb_launch_cwd_fd) == -1)
		_exit(126);
	close(authority_fd);

	/*
	 * The unit's route, its listener's connector (domain_unit_route()):
	 * its processes connect their own lines through it, and descendants
	 * inherit it independently of manifest authority.
	 */
	if (service_install_ambient_lookup(route_fd) == -1)
		_exit(126);
	close(route_fd);
	tgtfd = -1;

	/*
	 * stdin from /dev/null; stdout+stderr to the capability diagnostic log.
	 * A born-in-capmode daemon cannot reach the syslogd socket (capsicum) and
	 * boots before the Log capability, so its LOG_PERROR/printf diagnostics
	 * would otherwise be lost to /dev/null.  switchboard is root here, before
	 * the child's cap_enter(2), so it opens the sink and hands it over as the
	 * child's stdout/stderr -- captured, persistent, and needing no global path
	 * or Log-capability dependency at runtime.  Fall back to /dev/null if the
	 * log cannot be opened; never fail the launch over diagnostics.  The fd (at
	 * 1/2) is inherited across fexecve and is a held descriptor the daemon can
	 * write in capability mode.
	 */
	nullfd = open("/dev/null", O_RDWR);
	if (nullfd == -1)
		_exit(126);
	logfd = open(SWITCHBOARD_CAP_DIAG_LOG,
	    O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
	if (logfd == -1)
		logfd = nullfd;
	if (dup2(nullfd, STDIN_FILENO) == -1 ||
	    dup2(logfd, STDOUT_FILENO) == -1 ||
	    dup2(logfd, STDERR_FILENO) == -1)
		_exit(126);
	if (logfd != nullfd && logfd > STDERR_FILENO)
		(void)close(logfd);
	if (nullfd > STDERR_FILENO)
		(void)close(nullfd);

	/*
	 * Remap fds into their well-known positions.  First move all
	 * source fds above the reserved range to avoid clobbering a
	 * source fd that occupies a target slot (e.g., child_channel_fd
	 * could be 5 which is SVC_TOKEN_BASE, or token_fds[0] could
	 * be 3 which is SVC_CHANNEL_FD).
	 */
	{
		int safe_base;

		safe_base = SVC_TOKEN_BASE + (int)ntokens + (int)nservices + 1;
		if (child_channel_fd < safe_base) {
			fd = fcntl(child_channel_fd, F_DUPFD, safe_base);
			if (fd == -1)
				_exit(126);
			(void)close(child_channel_fd);
			child_channel_fd = fd;
		}
		if (bootstrap_fd < safe_base) {
			fd = fcntl(bootstrap_fd, F_DUPFD, safe_base);
			if (fd == -1)
				_exit(126);
			(void)close(bootstrap_fd);
			bootstrap_fd = fd;
		}
		for (i = 0; i < ntokens; i++) {
			if (token_fds[i] < safe_base) {
				fd = fcntl(token_fds[i], F_DUPFD, safe_base);
				if (fd == -1)
					_exit(126);
				(void)close(token_fds[i]);
				token_fds[i] = fd;
			}
		}
		for (i = 0; i < nservices; i++) {
			if (service_fds[i] < safe_base) {
				fd = fcntl(service_fds[i], F_DUPFD, safe_base);
				if (fd == -1)
					_exit(126);
				(void)close(service_fds[i]);
				service_fds[i] = fd;
			}
		}
		if (capprotect_fd >= 0 && capprotect_fd < safe_base) {
			fd = fcntl(capprotect_fd, F_DUPFD, safe_base);
			if (fd == -1)
				_exit(126);
			(void)close(capprotect_fd);
			capprotect_fd = fd;
		}
	}

	/* Now safe to map into final positions. */
	if (dup2(child_channel_fd, SVC_CHANNEL_FD) == -1)
		_exit(126);
	(void)close(child_channel_fd);
	have_capprotect = capprotect_fd >= 0;
	if (capprotect_fd >= 0) {
		if (dup2(capprotect_fd, SVC_CAPPROTECT_FD) == -1)
			_exit(126);
		(void)close(capprotect_fd);
	} else {
		/*
		 * No capprotect instance for this service.  closefrom() below
		 * starts at the first token slot, so nothing else scrubs the
		 * reserved capprotect slot — close it explicitly so no fd the
		 * child happened to inherit at fd 4 survives into execve().
		 */
		(void)close(SVC_CAPPROTECT_FD);
	}
	if (dup2(bootstrap_fd, SERVICE_BOOTSTRAP_FD) == -1)
		_exit(126);
	(void)close(bootstrap_fd);

	for (i = 0; i < ntokens; i++) {
		fd = (int)(SVC_TOKEN_BASE + i);
		if (dup2(token_fds[i], fd) == -1)
			_exit(126);
		(void)close(token_fds[i]);
	}
	for (i = 0; i < nservices; i++) {
		fd = SVC_TOKEN_BASE + (int)ntokens + (int)i;
		if (dup2(service_fds[i], fd) == -1)
			_exit(126);
		(void)close(service_fds[i]);
	}

	closefrom(SVC_TOKEN_BASE + (int)ntokens + (int)nservices);

	if (fcntl(SVC_CHANNEL_FD, F_SETFD, 0) == -1)
		_exit(126);
	if (have_capprotect && fcntl(SVC_CAPPROTECT_FD, F_SETFD, 0) == -1)
		_exit(126);
	if (fcntl(SERVICE_BOOTSTRAP_FD, F_SETFD, 0) == -1)
		_exit(126);
	for (i = 0; i < ntokens; i++) {
		if (fcntl(SVC_TOKEN_BASE + (int)i, F_SETFD, 0) == -1)
			_exit(126);
	}
	for (i = 0; i < nservices; i++) {
		if (fcntl(SVC_TOKEN_BASE + (int)ntokens + (int)i,
		    F_SETFD, 0) == -1)
			_exit(126);
	}

	/* Use the exact delivered directory, then remove launch-only FCHDIR.
	 * Re-resolving its pathname could select a replacement object. */
	if (container_index >= nservices ||
	    sb_run_container_enter(SVC_TOKEN_BASE + (int)ntokens +
	    (int)container_index) == -1) {
		dprintf(STDERR_FILENO, "switchboard: runtime container: %s\n",
		    strerror(errno));
		_exit(126);
	}


	/* User-writable bundle paths must be opened with the owner's credentials,
	 * including Config/, resources, executable and runtime linker inputs. */
	if (user_owned) {
		if (svc_user_credentials_match(owner_uid, uid, have_creds) == -1 ||
		    setgroups(ngroups, groups) == -1 ||
		    setgid(gid) == -1 || setuid(uid) == -1)
			_exit(126);
		have_creds = false; /* Already dropped; do not repeat below. */
	}

	/* Build minimal environment. */
	envc = 0;
	for (i = 0; i < m->nenvironment; i++)
		env[envc++] = m->environment[i];
	if (!manifest_has_env(m, "PATH"))
		env[envc++] = __DECONST(char *,
		    "PATH=/sbin:/bin:/usr/sbin:/usr/bin");
	if (manifest_has_env(m, SERVICE_BOOTSTRAP_ENV))
		_exit(126);
	(void)snprintf(bootstrap_env, sizeof(bootstrap_env),
	    "%s=%d", SERVICE_BOOTSTRAP_ENV, SERVICE_BOOTSTRAP_FD);
	env[envc++] = bootstrap_env;
	if (strlcpy(unit_dir, m->program, sizeof(unit_dir)) >=
	    sizeof(unit_dir))
		_exit(126);
	{
		char *cursor, *marker;

		marker = NULL;
		for (cursor = unit_dir;
		    (cursor = strstr(cursor, "/bin/")) != NULL; cursor += 5)
			marker = cursor;
		if (marker == NULL || marker[5] == '\0')
			_exit(126);
		*marker = '\0';
	}
	if (manifest_has_env(m, SERVICE_UNIT_DIR_ENV) ||
	    snprintf(unit_dir_env, sizeof(unit_dir_env), "%s=%s",
	    SERVICE_UNIT_DIR_ENV, unit_dir) >= (int)sizeof(unit_dir_env))
		_exit(126);
	env[envc++] = unit_dir_env;

	/*
	 * Deliver the unit's bundle Config/ directory as a descriptor so the
	 * program can openat(2) its config files after cap_enter(2), with no
	 * path lookup.  Opt-in by the directory existing; opened after
	 * closefrom(2) without O_CLOEXEC so it survives execve(2).  A read-only
	 * directory capability; service_config_open(3) consumes it.
	 */
	if (!manifest_has_env(m, SERVICE_CONFIG_FD_ENV) &&
	    snprintf(config_dir_path, sizeof(config_dir_path), "%s/Config",
	    unit_dir) < (int)sizeof(config_dir_path)) {
		fd = open(config_dir_path, O_DIRECTORY | O_RDONLY);
		if (fd >= 0) {
			(void)snprintf(config_fd_env, sizeof(config_fd_env),
			    "%s=%d", SERVICE_CONFIG_FD_ENV, fd);
			env[envc++] = config_fd_env;
		}
	}

	/*
	 * Deliver the manifest-declared resource directories as descriptors so a
	 * born-in-capmode daemon reaches them by openat(2) — e.g. a /dev node — with
	 * no global path.  switchboard opens each here (still pre-capmode), without
	 * O_CLOEXEC so it survives the exec, and advertises "path=fd" pairs (colon
	 * separated) in CAPABILITY_DIR_FDS.  A missing directory is skipped
	 * fail-soft; service_resource_dir(3) consumes the map.
	 */
	if (m->nresource_dirs > 0 && !manifest_has_env(m, SERVICE_DIR_FDS_ENV)) {
		int off, r;
		unsigned d;

		off = snprintf(dir_fds_env, sizeof(dir_fds_env), "%s=",
		    SERVICE_DIR_FDS_ENV);
		for (d = 0; d < m->nresource_dirs && off > 0 &&
		    off < (int)sizeof(dir_fds_env); d++) {
			fd = open(m->resource_dirs[d], O_DIRECTORY | O_RDONLY);
			if (fd < 0)
				continue;
			r = snprintf(dir_fds_env + off, sizeof(dir_fds_env) - off,
			    "%s%s=%d", off > (int)strlen(SERVICE_DIR_FDS_ENV) + 1 ?
			    ":" : "", m->resource_dirs[d], fd);
			if (r > 0 && r < (int)sizeof(dir_fds_env) - off)
				off += r;
			else {
				/*
				 * The pair did not fit CAPABILITY_DIR_FDS.  fd has
				 * no O_CLOEXEC and would leak into the child
				 * unadvertised (and, since off did not advance,
				 * every later entry would too).  Close it and stop
				 * rather than deliver an unnamed directory
				 * capability.
				 */
				(void)close(fd);
				break;
			}
		}
		if (off > (int)strlen(SERVICE_DIR_FDS_ENV) + 1)
			env[envc++] = dir_fds_env;
	}

	/*
	 * Open the verified bundle program while the launcher still has access to
	 * the sealed bundle tree.  Bundle verification deliberately removes every
	 * permission bit from the bundle and unit directories; reopening the
	 * program after setuid(2) therefore fails for an unprivileged service even
	 * though the file itself is executable.  Keep only these descriptors into
	 * the credential drop and capability-mode transition.  The program still
	 * executes with the requested uid, and fexecve(2) applies that credential's
	 * execute checks to the already-open vnode.
	 */
	if (!m->ambient) {
		/*
		 * The kernel's exec-time MAC/veriexec check covers the program
		 * itself and its interpreter when fexecve(2) runs the bundle
		 * program directly.  O_VERIFY is kept as belt-and-braces: when
		 * mac_veriexec is loaded and enforcing, an unfingerprinted or
		 * tampered image already fails the open (EAUTH); when veriexec
		 * is absent or not enforcing it is a silent no-op
		 * (docs/book/src/plane/attributes.md).
		 */
		tgtfd = open(m->program, O_EXEC | O_VERIFY);
		if (tgtfd == -1)
			_exit(126);
	}

	if (m->user[0] != '\0' && !manifest_has_env(m, "USER")) {
		(void)snprintf(user_env, sizeof(user_env),
		    "USER=%s", m->user);
		env[envc++] = user_env;
	}
	if (m->user[0] != '\0' && !manifest_has_env(m, "HOME")) {
		(void)snprintf(home_env, sizeof(home_env),
		    "HOME=%s", homedir != NULL ? homedir : "/var/empty");
		env[envc++] = home_env;
	}

	env[envc] = NULL;


	/*
	 * Pre-exec resource + scheduling policy (launchd Hard/SoftResourceLimits,
	 * ProcessType, Umask).  Applied in the child while still privileged (nice
	 * reductions and hard-limit raises need root) and before exec, so the
	 * ceilings bind the program image from its first instruction.  A failure
	 * is fatal: a unit that asked to be contained must not run uncontained.
	 */
	{
		struct rlimit rl;

		static const struct {
			int	resource;
			size_t	off;
		} lim_table[] = {
			{ RLIMIT_CORE, offsetof(struct svc_limits, core) },
			{ RLIMIT_AS, offsetof(struct svc_limits, mem) },
			{ RLIMIT_CPU, offsetof(struct svc_limits, cpu) },
			{ RLIMIT_NPROC, offsetof(struct svc_limits, nproc) },
			{ RLIMIT_NOFILE, offsetof(struct svc_limits, nofile) },
			{ RLIMIT_STACK, offsetof(struct svc_limits, stack) },
			{ RLIMIT_FSIZE, offsetof(struct svc_limits, fsize) },
			{ RLIMIT_DATA, offsetof(struct svc_limits, data) },
			{ RLIMIT_MEMLOCK, offsetof(struct svc_limits, memlock) },
			{ RLIMIT_RSS, offsetof(struct svc_limits, rss) },
		};
		unsigned li;
		int nice_val;

		/*
		 * Hard ceiling from limits, soft from soft (UNSET = same as
		 * hard).  core=0 (no dumps) applies even when limits{} is
		 * omitted, because its hard field defaults to 0, not UNSET.
		 */
		for (li = 0; li < nitems(lim_table); li++) {
			int64_t hard, soft;

			memcpy(&hard, (const char *)&m->limits +
			    lim_table[li].off, sizeof(hard));
			memcpy(&soft, (const char *)&m->soft +
			    lim_table[li].off, sizeof(soft));

			if (hard == SVC_LIMIT_UNSET)
				continue;
			rl.rlim_max = (rlim_t)hard;
			rl.rlim_cur = soft == SVC_LIMIT_UNSET ? rl.rlim_max :
			    (rlim_t)soft;
			if (setrlimit(lim_table[li].resource, &rl) == -1)
				_exit(126);
		}

		/*
		 * Scheduling band → nice(2).  Background work yields (positive
		 * nice); interactive gets a modest boost (negative nice, permitted
		 * because this runs as root before the credential drop).  The boost
		 * is a privilege: startup already clamped INTERACTIVE to STANDARD
		 * for any non-system unit, so a boost only ever reaches here for a
		 * trusted bundle, and an explicit negative nice is clamped the same
		 * way at load.  FreeBSD has no base per-process I/O-priority API,
		 * so band maps to CPU nice only.  An explicit nice wins over the
		 * band's.
		 */
		nice_val = 0;
		if (m->band == SVC_BAND_BACKGROUND)
			nice_val = 10;
		else if (m->band == SVC_BAND_INTERACTIVE)
			nice_val = -5;
		if (m->nice_set)
			nice_val = m->nice_val;
		if (nice_val != 0)
			(void)setpriority(PRIO_PROCESS, 0, nice_val);

		/* File-creation mask: explicit value, else the plane default. */
		(void)umask(m->umask_val >= 0 ? (mode_t)m->umask_val : 0077);
	}

	/* Set credentials if specified.  Failures are fatal — running
	 * as root when the manifest requested an unprivileged user
	 * is a privilege escalation.  Always drop group before user;
	 * if only user is set, gid comes from the user's passwd entry. */
	if (have_creds) {
		if (setgroups(ngroups, groups) == -1)
			_exit(126);
		if (setgid(gid) == -1)
			_exit(126);
		if (setuid(uid) == -1)
			_exit(126);
	}

	/* Reset signal dispositions and unblock all signals. */
	for (i = 1; i < NSIG; i++)
		(void)signal(i, SIG_DFL);
	{
		sigset_t emptyset;
		sigemptyset(&emptyset);
		(void)sigprocmask(SIG_SETMASK, &emptyset, NULL);
	}

	argv[0] = strrchr(m->program, '/');
	if (argv[0] != NULL)
		argv[0]++;
	else
		argv[0] = m->program;
	/* Ordinary daemons may require an absolute argv[0] for re-exec. */
	if (m->unix_protocol)
		argv[0] = m->program;
	for (i = 0; i < m->narguments; i++)
		argv[i + 1] = m->arguments[i];
	argv[m->narguments + 1] = NULL;

	/*
	 * Launch model (the capability realm is "always in capability mode").
	 *
	 * An ambient-authority provider is the sparingly-used exception: it legitimately
	 * runs outside the sandbox because its work needs the global namespace and
	 * classic privilege (bsdextension's kldload, bsdsysctl's unrestricted sysctl),
	 * so it execs normally and self-manages its authority.
	 *
	 * Every other realm daemon is BORN in capability mode.  switchboard cap_enter(2)s
	 * here, then fexecve(2)s the verified bundle program directly.  The image
	 * activator loads the ELF interpreter for a capability-mode process only
	 * when PT_INTERP names the brand's own fixed rtld (kern.elf64.capmode_interp,
	 * sys/kern/imgact_elf.c), so no path the unit chose is ever resolved on its
	 * behalf; rtld then resolves the program's NEEDED libraries from the
	 * issuer-bound library directories retrieved from the kernel by openat(2),
	 * never a global path.  The daemon therefore has no un-sandboxed instant: from its first
	 * instruction it can only use the descriptors switchboard delivered.  Because
	 * the kernel execs the program itself, the process carries the program's
	 * own command name and AT_EXECPATH rather than rtld's.
	 */
	if (m->unix_protocol) {
		unsigned source, dest = 0;
		const char *const fd_vars[] = { SERVICE_BOOTSTRAP_ENV,
		    SERVICE_CONFIG_FD_ENV, SERVICE_DIR_FDS_ENV,
		    "LD_LIBRARY_PATH_FDS" };

		/* Keep ordinary environment, route, and context; discard bootstrap FDs. */
		for (source = 0; env[source] != NULL; source++) {
			bool discard = false;
			for (i = 0; i < nitems(fd_vars); i++)
				if (strncmp(env[source], fd_vars[i], strlen(fd_vars[i])) == 0 &&
				    env[source][strlen(fd_vars[i])] == '=')
					discard = true;
			if (!discard)
				env[dest++] = env[source];
		}
		env[dest] = NULL;
		closefrom(STDERR_FILENO + 1);
	}
	if (m->ambient) {
		execve(m->program, argv, env);
		_exit(127);
	}
	/* The verified target was opened above, before the credential drop,
	 * and is executed only after cap_enter(2). */
	if (cap_enter() == -1)
		_exit(126);
	fexecve(tgtfd, argv, env);
	_exit(127);
}

static int svc_exec_native(struct svc_runtime *svc, int kq);
static int svc_exec_rc(struct svc_runtime *svc, int kq);
static int svc_exec_oneshot(struct svc_runtime *svc, int kq);

/*
 * Launch a unit.  Dispatch by kind to the method that matches its
 * readiness contract and confinement.  NATIVE is the capability-service
 * path (fork -> cap mode -> minted tokens).  RC and ONESHOT run a command
 * to completion and are judged by exit status (see svc_exec_command).
 */
int
svc_exec(struct svc_runtime *svc, int kq)
{
	/* A shutdown stops units; it starts none. */
	if (sd.shutting_down) {
		errno = ESHUTDOWN;
		return (-1);
	}
	if (svc->cleanup.pending) {
		errno = EBUSY;
		return (-1);
	}
	/* Disabled after too many failures: only an operator start clears it. */
	if (svc->disabled) {
		errno = ECANCELED;
		return (-1);
	}

	if (svc->manifest.exec_application)
		return (errno = EOPNOTSUPP, -1);

	/* An async native launch is already coming up; do not start a second. */
	if (svc->launch != NULL) {
		errno = EALREADY;
		return (-1);
	}
	/*
	 * The `ambient` flag skips the born-in-capability-mode sandbox entirely:
	 * child_exec() execve()s the program by path with no cap_enter(2), and
	 * handle_ready() promotes the unit to RUNNING without it ever crossing the
	 * NOTE_CAPMODE boundary.  That is a TCB decision and MUST be honored only for a veriexec-backed base-system
	 * bundle (System/, bundle_registry_is_system) -- an application bundle under
	 * Apps/ that self-declares `ambient` must NOT be able to launch unconfined.
	 * Clear it here, once, at the single launch chokepoint before any exec or
	 * readiness path reads it, so every consumer sees the trust-gated value.
	 */
	if (svc->manifest.ambient &&
	    !bundle_registry_is_system(svc->bundle_idx)) {
		syslog(LOG_WARNING, "svc_exec %s: 'ambient' ignored -- only a "
		    "base-system bundle may skip the capability-mode sandbox",
		    svc->manifest.label);
		svc->manifest.ambient = false;
	}
	/* UNIX services receive no descriptor-based bootstrap protocol. */
	if (svc->manifest.unix_protocol &&
	    (!svc->manifest.ambient || !bundle_registry_is_system(svc->bundle_idx) ||
	    svc->manifest.nprovides != 0 || svc->manifest.cap_system != 0 ||
	    svc->manifest.n_sysctl_isolate != 0 ||
	    svc->manifest.nactivation_sockets != 0 ||
	    svc->manifest.nresource_dirs != 0 ||
	    svc->manifest.watchdog_interval != 0)) {
		syslog(LOG_ERR, "svc_exec %s: unix protocol requires a system ambient "
		    "unit without IPC publication, bootstrap capabilities, or watchdog",
		    svc->manifest.label);
		return (errno = EINVAL, -1);
	}
	switch (svc->kind) {
	case SVC_KIND_NATIVE:
		return (svc_exec_native(svc, kq));
	case SVC_KIND_RC:
		return (svc_exec_rc(svc, kq));
	case SVC_KIND_ONESHOT:
		return (svc_exec_oneshot(svc, kq));
	case SVC_KIND_TARGET:
	case SVC_KIND_TIMER:
		syslog(LOG_ERR, "svc_exec %s: unit kind %d not yet supported",
		    svc->manifest.label, svc->kind);
		errno = ENOSYS;
		return (-1);
	}
	syslog(LOG_ERR, "svc_exec %s: unknown unit kind %d",
	    svc->manifest.label, svc->kind);
	errno = EINVAL;
	return (-1);
}

/* Resolve account credentials once in the parent before acquiring launch resources. */
static int
command_resolve_creds(const struct svc_runtime *svc, uid_t *uidp, gid_t *gidp,
    gid_t *groups, int *ngroupsp, bool *have_credsp, char *home, size_t homesize)
{
	const struct svc_manifest *m = &svc->manifest;
	struct service_account_identity user;
	bool have = m->user[0] != '\0' || m->group[0] != '\0';
	const char *name = m->user[0] != '\0' ? m->user : "nobody";
	uid_t uid = 0;
	gid_t gid = 0;
	int ngroups = 0;

	if (home != NULL) home[0] = '\0';
	if (have) {
		if (account_nss_user(name, &user) == -1)
			goto fail;
		uid = user.uid;
		gid = user.gid;
		if (home != NULL && strlcpy(home, user.home, homesize) >= homesize) {
			errno = ENAMETOOLONG;
			goto fail;
		}
		if (m->group[0] != '\0' && account_nss_group(m->group, &gid) == -1)
			goto fail;
		ngroups = NGROUPS_MAX + 1;
		if (account_nss_groups(name,
		    gid, groups, &ngroups) == -1)
			goto fail;
	}
	*uidp = uid;
	*gidp = gid;
	*ngroupsp = ngroups;
	*have_credsp = have;
	return (0);
fail:
	syslog(LOG_ERR, "unit %s: account identity resolution failed: %m", m->label);
	return (-1);
}

/*
 * Launch an RC or ONESHOT unit: run argv to completion under a process
 * descriptor and judge the unit by the command's exit status.  These
 * units do NOT enter capability mode and are not long-lived children of
 * switchboard — an rc daemon daemonizes and reparents to init, so switchboard
 * supervises only the start command.  Readiness is delivered later, on
 * NOTE_EXIT, by the supervisor (RC exit 0 -> RUNNING/"started";
 * ONESHOT exit 0 -> DONE).  The child gets a clean fd table (closefrom)
 * so it never inherits switchboard's Capsule channel, kqueue, or sockets.
 */
static int
svc_exec_command(struct svc_runtime *svc, int kq, char *argv[], bool for_stop)
{
	struct svc_manifest *m = &svc->manifest;
	struct kevent kev;
	gid_t groups[NGROUPS_MAX + 1];
	uid_t uid = 0;
	gid_t gid = 0;
	int ngroups = 0;
	bool have_creds = false;
	pid_t pid;
	int pd_fd, authority_fd = -1, connector = -1, gate[2];

	/*
	 * A start launch requires the unit be stopped/done.  A stop launch
	 * (for_stop) runs the "onestop" command against a unit the caller has
	 * already moved to SVC_STATE_STOPPING, so it skips that guard; the
	 * caller is responsible for having closed any stale process descriptor.
	 */
	if (!for_stop && svc->state != SVC_STATE_STOPPED &&
	    svc->state != SVC_STATE_DONE) {
		syslog(LOG_WARNING, "unit %s: not stopped (state %d)",
		    m->label, svc->state);
		return (-1);
	}
	if (svc_user_manifest_credentials(svc) == -1)
		return (-1);
	if (command_resolve_creds(svc, &uid, &gid, groups, &ngroups,
	    &have_creds, NULL, 0) == -1) {
		SWITCHBOARD_PROBE_SVC_EXEC_FAIL(m->label, errno);
		return (-1);
	}

	if (svc_user_credentials_match(svc->owner_uid, uid, have_creds) == -1) {
		syslog(LOG_ERR, "unit %s: resolved credentials differ from bundle owner",
		    m->label);
		return (-1);
	}

	/*
	 * These units have no channel/coalition/jail.  Force the fd fields
	 * to -1 so any close-guard treats them as absent and never closes
	 * fd 0 (their calloc default).
	 */
	svc->channel_fd = -1;
	svc->coalition_fd = -1;
	svc->control_channel = NULL;

	svc->launch_id = ++svc_launch_sequence;
	if (svc->launch_id == 0)
		svc->launch_id = ++svc_launch_sequence;
	if (svc->want_console && svc_authority_issue_boot(svc, &authority_fd) == -1) {
		int saved_errno = errno;

		errno = saved_errno;
		syslog(LOG_WARNING, "rc bootstrap authority unavailable: %m");
	} else if (!svc->want_console && !for_stop && svc->rc_service_grant &&
	    svc_authority_issue_service(svc, &authority_fd) == -1) {
		/* The daemon still starts; it just cannot reach its endpoints. */
		syslog(LOG_WARNING, "unit %s: starting without its service "
		    "authority: %m", m->label);
	}
	/*
	 * The child waits on this gate until its responsible process is set
	 * (responsibility_set(2) answers EBUSY once it has executed).
	 */
	if (pipe2(gate, O_CLOEXEC) == -1) {
		syslog(LOG_ERR, "unit %s: launch gate: %m", m->label);
		SWITCHBOARD_PROBE_SVC_EXEC_FAIL(m->label, errno);
		if (authority_fd >= 0) close(authority_fd);
		svc_authority_revoke_unit(svc);
		return (-1);
	}
	/*
	 * The command's route (domain_child_route()): the system route where
	 * this SwitchBoard bound it, else its system listener's connector,
	 * duplicated here for the child to install.
	 */
	connector = domain_system_is_bound() ? -1 : domain_system_connector();
	pid = pdfork(&pd_fd, PD_CLOEXEC | PD_NOWAITPID);
	if (pid == -1) {
		syslog(LOG_ERR, "unit %s: pdfork: %m", m->label);
		SWITCHBOARD_PROBE_SVC_EXEC_FAIL(m->label, errno);
		if (connector >= 0) close(connector);
		close(gate[0]);
		close(gate[1]);
		if (authority_fd >= 0) close(authority_fd);
		svc_authority_revoke_unit(svc);
		return (-1);
	}
	if (pid == 0) {
		sigset_t mask;
		ssize_t nread;
		char go;
		int nullfd;

		if (service_authority_clear() == -1)
			_exit(126);
		/* A closed gate without 'R' is a launch switchboard gave up. */
		close(gate[1]);
		do {
			nread = read(gate[0], &go, sizeof(go));
		} while (nread == -1 && errno == EINTR);
		close(gate[0]);
		if (nread != 1 || go != 'R')
			_exit(126);
		if (authority_fd >= 0) {
			if (service_authority_install(authority_fd) == -1)
				_exit(126);
			close(authority_fd);
		}
		/* Where switchboard started, not /var/crash (sb_launch_cwd_fd). */
		if (sb_launch_cwd_fd >= 0 && fchdir(sb_launch_cwd_fd) == -1)
			_exit(126);

		/* Console units use the controlling terminal; others use /dev/null. */
		nullfd = -1;
		if (svc->want_console) {
			int cfd;

			(void)setsid();
			cfd = open("/dev/console", O_RDWR);
			if (cfd != -1) {
				(void)ioctl(cfd, TIOCSCTTY, NULL);
				if (dup2(cfd, STDIN_FILENO) == -1)
					_exit(126);
				if (dup2(cfd, STDOUT_FILENO) == -1 ||
				    dup2(cfd, STDERR_FILENO) == -1)
					_exit(126);
				if (cfd > STDERR_FILENO)
					(void)close(cfd);
			} else {
				nullfd = open("/dev/null", O_RDWR);
			}
		} else {
			nullfd = open("/dev/null", O_RDWR);
		}
		if (nullfd != -1) {
			if (dup2(nullfd, STDIN_FILENO) == -1 ||
			    dup2(nullfd, STDOUT_FILENO) == -1 ||
			    dup2(nullfd, STDERR_FILENO) == -1)
				_exit(126);
			if (nullfd > STDERR_FILENO)
				(void)close(nullfd);
		}
		/*
		 * Every command receives discovery independently of its UNIX uid.
		 * The route grants no authority: admission uses the kernel-stamped
		 * context installed above (or anonymous admission when absent).
		 */
		if (domain_child_route(connector) == -1)
			_exit(126);
		closefrom(STDERR_FILENO + 1);

		/*
		 * Run the command the way init(8) runs /etc/rc: an empty
		 * environment, then the login.conf "daemon" class's environment,
		 * priority, resource limits, login class and CPU mask
		 * (init's setprocresources(RESOURCE_RC)).  SwitchBoard's own
		 * environment (its descriptor numbers, bundle and test settings)
		 * and its raised descriptor limit are not the rc world's.
		 */
		environ = command_environment;
		{
			login_cap_t *lc;

			if ((lc = login_getclassbyname(SVC_COMMAND_LOGIN_CLASS,
			    NULL)) != NULL) {
				(void)setusercontext(lc, NULL, 0, LOGIN_SETENV |
				    LOGIN_SETPRIORITY | LOGIN_SETRESOURCES |
				    LOGIN_SETLOGINCLASS | LOGIN_SETCPUMASK);
				login_close(lc);
			}
		}

		if (svc_user_credentials_match(svc->owner_uid, uid, have_creds) == -1)
			_exit(126);
		if (have_creds) {
			if (setgroups(ngroups, groups) == -1 ||
			    setgid(gid) == -1 || setuid(uid) == -1)
				_exit(126);
		}
		/*
		 * Reset every disposition: the manager ignores the signals it
		 * consumes through kqueue, and SIG_IGN survives exec — without
		 * this, every launched service (including the rc world) is
		 * born deaf to SIGTERM.
		 */
		for (int sig = 1; sig < NSIG; sig++)
			(void)signal(sig, SIG_DFL);
		/*
		 * Match init's execute_script() for the console rc bootstrap.
		 * Its background startup jobs must survive the controlling
		 * session's exit.  Keep SIGTERM and ordinary RC service commands
		 * at their default disposition.
		 */
		if (svc->want_console) {
			(void)signal(SIGHUP, SIG_IGN);
			(void)signal(SIGTSTP, SIG_IGN);
		}
		sigemptyset(&mask);
		(void)sigprocmask(SIG_SETMASK, &mask, NULL);
		execv(argv[0], argv);
		_exit(127);
	}

	close(gate[0]);
	if (svc_responsibility_attribute(svc, pd_fd) == -1) {
		int error = errno;

		/* The child ends at the closed gate; closing pd_fd reaps it. */
		close(gate[1]);
		close(pd_fd);
		if (connector >= 0) close(connector);
		if (authority_fd >= 0) close(authority_fd);
		svc_authority_revoke_unit(svc);
		SWITCHBOARD_PROBE_SVC_EXEC_FAIL(m->label, error);
		errno = error;
		return (-1);
	}
	if (write(gate[1], "R", 1) != 1) {
		int error = errno;

		syslog(LOG_ERR, "unit %s: launch gate: %m", m->label);
		close(gate[1]);
		close(pd_fd);
		if (connector >= 0) close(connector);
		if (authority_fd >= 0) close(authority_fd);
		svc_authority_revoke_unit(svc);
		SWITCHBOARD_PROBE_SVC_EXEC_FAIL(m->label, error);
		errno = error;
		return (-1);
	}
	close(gate[1]);
	if (authority_fd >= 0) close(authority_fd);
	if (connector >= 0) close(connector);
	svc->pid = pid;
	svc->pd_fd = pd_fd;
	/*
	 * A stop command runs while the unit stays SVC_STATE_STOPPING; only a
	 * start moves it to STARTING.  The command's exit is disambiguated by
	 * svc->rc_stopping in the supervisor, not by the state alone.
	 */
	if (!for_stop)
		svc->state = SVC_STATE_STARTING;
	clock_gettime(CLOCK_MONOTONIC, &svc->last_start);
	SWITCHBOARD_PROBE_SVC_START(m->label, pid);

	/* Only NOTE_EXIT: these units never enter capability mode. */
	EV_SET(&kev, pd_fd, EVFILT_PROCDESC, EV_ADD, NOTE_EXIT, 0, svc);
	if (kevent(kq, &kev, 1, NULL, 0, NULL) == -1)
		syslog(LOG_ERR, "unit %s: procdesc register: %m", m->label);

	syslog(LOG_INFO, "unit %s: launched %s (pid %jd)",
	    m->label, argv[0], (intmax_t)pid);
	return (0);
}

/*
 * RC unit: probe the rc.d service via service(8).  The unit's label is the
 * rc.d service name.  The exit handler adopts an existing daemon or calls
 * svc_exec_rc_start() when the service is absent.
 *
 * "onestart" (not "faststart") is deliberate: the "one" prefix forces the
 * service to start regardless of its rc.conf <name>_enable rcvar.  switchboard
 * must be able to start a disabled service too.  faststart honors the rcvar
 * and would refuse it, so it cannot be used here.
 */
static int
svc_exec_rc(struct svc_runtime *svc, int kq)
{
	const char *launch[4];
	char *argv[4];
	unsigned i;
	int error;

	/*
	 * /etc/rc may already have started an adopted service: upgraded systems
	 * and explicit administrator overrides can still set <label>_enable=YES.
	 * Probe first so adoption is idempotent instead of issuing a duplicate
	 * onestart.  supervisor_command_exited() turns a successful probe into
	 * RUNNING and follows a negative probe with svc_exec_rc_start().
	 */
	/*
	 * A unit with a lasting grant (service-authority.ucl) must run under
	 * that grant.  An instance /etc/rc started holds only rc's temporary
	 * authority, which ends when rc exits, so restart it instead of adopting
	 * it (svc_exec_rc_grant_start()).  A grant is extra authority, so the
	 * unit starts only when its rcvar enables it: "service <label> enabled"
	 * runs first, without the grant, and supervisor_command_exited() starts
	 * the unit on exit 0 and leaves it stopped otherwise.
	 */
	if (svc_authority_service_policy(svc->manifest.label) != NULL) {
		rc_adopt_enabled_argv(svc->manifest.label, launch);
		for (i = 0; i < 4; i++)
			argv[i] = (char *)(uintptr_t)launch[i];
		svc->rc_checking = false;
		error = svc_exec_command(svc, kq, argv, false);
		if (error == 0)
			svc->rc_enable_probe = true;
		return (error);
	}
	rc_adopt_status_argv(svc->manifest.label, launch);
	for (i = 0; i < 4; i++)
		argv[i] = (char *)(uintptr_t)launch[i];
	error = svc_exec_command(svc, kq, argv, false);
	if (error == 0)
		svc->rc_checking = true;
	return (error);
}

/*
 * Start a unit with a lasting grant (service-authority.ucl) under that grant:
 * "onerestart" replaces an instance /etc/rc started and starts an absent one.
 * Every launch issues a fresh grant, opening and pinning the images then, so
 * restarting the unit through switchboard picks up images a base upgrade
 * replaced.
 */
int
svc_exec_rc_grant_start(struct svc_runtime *svc, int kq)
{
	const char *launch[4];
	char *argv[4];
	unsigned i;
	int error;

	rc_adopt_restart_argv(svc->manifest.label, launch);
	for (i = 0; i < 4; i++)
		argv[i] = (char *)(uintptr_t)launch[i];
	svc->rc_checking = false;
	svc->rc_enable_probe = false;
	svc->rc_service_grant = true;
	error = svc_exec_command(svc, kq, argv, false);
	svc->rc_service_grant = false;
	return (error);
}

int
svc_exec_rc_start(struct svc_runtime *svc, int kq)
{
	const char *launch[4];
	char *argv[4];
	unsigned i;

	/* Shared with rc_adopt's test so the verb ("onestart") and layout
	 * cannot drift.  execv(2) never modifies the argv strings, so casting
	 * the const builder output to the char *[] svc_exec_command wants is
	 * safe. */
	rc_adopt_launch_argv(svc->manifest.label, launch);
	for (i = 0; i < 4; i++)
		argv[i] = (char *)(uintptr_t)launch[i];
	svc->rc_checking = false;
	return (svc_exec_command(svc, kq, argv, false));
}

/*
 * RC unit stop: run "service <label> onestop", which reads the daemon's
 * pidfile and signals the real (init-reparented) process.  This is the ONLY
 * correct way to stop an adopted rc.d daemon — switchboard's process descriptor
 * refers to the long-exited "onestart" wrapper, not the daemon, so signalling
 * it does nothing.  The unit must already be in SVC_STATE_STOPPING; the caller
 * (svc_graceful_stop) has closed the stale descriptor.  The onestop command's
 * exit is delivered on NOTE_EXIT and, with svc->rc_stopping set, transitions
 * the unit to STOPPED.  Reuses svc_exec_command so onestop gets the same clean
 * fd table, a fresh process descriptor, and NOTE_EXIT registration as onestart.
 */
int
svc_exec_rc_stop(struct svc_runtime *svc, int kq)
{
	const char *launch[4];
	char *argv[4];
	unsigned i;

	/* Shared with rc_adopt's test so the verb ("onestop") and layout cannot
	 * drift.  execv(2) never modifies the argv strings. */
	rc_adopt_stop_argv(svc->manifest.label, launch);
	for (i = 0; i < 4; i++)
		argv[i] = (char *)(uintptr_t)launch[i];
	svc->rc_enable_probe = false;
	svc->rc_checking = false;
	return (svc_exec_command(svc, kq, argv, true));
}

/*
 * ONESHOT unit: run the manifest's program+arguments once to completion.
 */
static int
svc_exec_oneshot(struct svc_runtime *svc, int kq)
{
	struct svc_manifest *m = &svc->manifest;
	char *argv[SWITCHBOARD_MAX_ARGUMENTS + 2];
	unsigned i;

	if (m->program[0] != '/') {
		syslog(LOG_ERR, "unit %s: program must be absolute: %s",
		    m->label, m->program);
		return (-1);
	}
	argv[0] = m->program;
	for (i = 0; i < m->narguments && i < SWITCHBOARD_MAX_ARGUMENTS; i++)
		argv[i + 1] = m->arguments[i];
	argv[i + 1] = NULL;
	return (svc_exec_command(svc, kq, argv, false));
}

/*
 * Native-launch context.  svc_exec_native mints tokens/services/coalition
 * synchronously, snapshots every parent-held pre-fork descriptor into this heap
 * context, and then forks and execs from svc_launch_finish().  The context
 * exists only to keep that large rollback record off the stack; the launch is
 * straight-line (advance -> finish), never suspended.  All descriptors here are
 * parent-owned until the fork consumes them (or an abort closes them).
 */
struct svc_launch {
	struct svc_manifest minted;	/* released to Capsule on abort */
	struct timespec	exec_start;

	int		capsule_end;
	int		child_end;
	int		coalition_fd;
	int		capprotect_fd;

	int		token_fds[SVC_MAX_TOKENS];
	unsigned	ntokens;
	unsigned	expected_tokens;

	int		service_fds[SERVICE_BOOTSTRAP_CAPABILITY_MAX];
	char		service_names[SERVICE_BOOTSTRAP_CAPABILITY_MAX]
			    [SERVICE_BOOTSTRAP_CAPABILITY_NAME_MAX];
	char		service_types[SERVICE_BOOTSTRAP_CAPABILITY_MAX]
			    [SERVICE_BOOTSTRAP_CAPABILITY_TYPE_MAX];
	unsigned	nservices;
	unsigned	container_index;
	bool		forked;

	uid_t		uid;
	gid_t		gid;
	gid_t		groups[NGROUPS_MAX + 1];
	int		ngroups;
	bool		have_creds;
	char		homedir[PATH_MAX];
};

static void svc_launch_advance(struct svc_runtime *svc, int kq);
static void svc_launch_finish(struct svc_runtime *svc, int kq);
static void svc_launch_abort(struct svc_runtime *svc, int error, int kq);

/*
 * Resolve a native unit's operating domain (§22) — the scope switchboard applies
 * to names the unit itself looks up over its bootstrap channel (handle_lookup
 * consults svc->domain).  An explicit manifest `domain` wins; otherwise the
 * bundle class decides: a base-system bundle (under /Capabilities/System)
 * operates in the SYSTEM domain (resolves every name, as today), an application
 * bundle in the least-privilege USER domain.  System-ness is read from the
 * runtime slot's bundle origin, which startup, activation, on-demand launch,
 * and reload all preserve, even for units that provide no names.
 */
static enum svc_domain_kind
svc_native_domain(const struct svc_runtime *svc)
{
	const struct svc_manifest *m;

	m = &svc->manifest;

	if (m->domain == SVC_MANIFEST_DOMAIN_SYSTEM)
		return (SVC_DOMAIN_SYSTEM);
	if (m->domain == SVC_MANIFEST_DOMAIN_USER)
		return (SVC_DOMAIN_USER);
	/* DEFAULT follows the bundle that owns this runtime slot. */
	if (bundle_registry_is_system(svc->bundle_idx))
		return (SVC_DOMAIN_SYSTEM);
	return (SVC_DOMAIN_USER);
}

static int
svc_exec_native(struct svc_runtime *svc, int kq)
{
	/* switchboard launches on one event-loop thread.  This large rollback
	 * record must not consume the process stack. */
	static struct svc_manifest minted_manifest;
	struct svc_manifest *m;
	struct svc_launch *L;		/* heap snapshot handed to the async path */
	struct timespec exec_start;
	char homedir[PATH_MAX];
	char iname[SVC_INSTANCE_NAME_MAX];
	int capsule_end, child_end, coalition_fd, capprotect_fd;
	int token_fds[SVC_MAX_TOKENS];
	int service_fds[SERVICE_BOOTSTRAP_CAPABILITY_MAX];
	char service_names[SERVICE_BOOTSTRAP_CAPABILITY_MAX]
	    [SERVICE_BOOTSTRAP_CAPABILITY_NAME_MAX];
	char service_types[SERVICE_BOOTSTRAP_CAPABILITY_MAX]
	    [SERVICE_BOOTSTRAP_CAPABILITY_TYPE_MAX];
	unsigned container_index;
	bool container_created = false;
	unsigned ntokens, nservices, nlisteners, nboot_storage = 0, nboot_crypto = 0;
	struct capbundle *storage_bundle;
	bool storage_recipient;
	uid_t uid;
	gid_t gid;
	gid_t groups[NGROUPS_MAX + 1];
	int ngroups;
	bool have_creds;
	int saved_errno __unused = 0;	/* consumed only by the DTrace probe */
	unsigned expected_tokens, i;

	m = &svc->manifest;
	/* Resolve software discovery scope before the provider starts. */
	svc->domain.kind = svc_native_domain(svc);
	svc->domain.uid = 0;
	/* Recompute current software attributes at every launch. A user-owned
	 * agent is supervised, but its writable manifest is not grant authority.
	 * Enforce that again here so reload cannot retain a stale grant set. */
	svc_anoint_set_from_manifest(&svc->domain.anoint,
	    svc->owner_uid == (uid_t)-1 ? m : NULL);
	SWITCHBOARD_PROBE_ANOINT_SET(m->label, svc->domain.anoint.n,
	    (int)svc->domain.anoint.all, (int)svc->domain.anoint.admin_rights);
	memset(&minted_manifest, 0, sizeof(minted_manifest));
	strlcpy(minted_manifest.label, m->label, sizeof(minted_manifest.label));
	clock_gettime(CLOCK_MONOTONIC, &exec_start);

	if (svc->state != SVC_STATE_STOPPED) {
		syslog(LOG_WARNING, "svc_exec %s: not stopped (state %d)",
		    m->label, svc->state);
		return (-1);
	}

	if (svc_run_container_prepare() == -1) {
		syslog(LOG_ERR, "svc_exec %s: runtime container: %m", m->label);
		return (-1);
	}

	/* Stamp the unit's resource-ownership identity (keyed on the label). */
	(void)svc_lifecycle_identity(svc);

	if (m->program[0] != '/') {
		syslog(LOG_ERR, "svc_exec %s: program must be absolute: %s",
		    m->label, m->program);
		return (-1);
	}
	if (strstr(m->program, "/../") != NULL ||
	    strstr(m->program, "/..") == m->program + strlen(m->program) - 3) {
		syslog(LOG_ERR, "svc_exec %s: path traversal in program: %s",
		    m->label, m->program);
		return (-1);
	}
	if (access(m->program, X_OK) != 0) {
		syslog(LOG_ERR, "svc_exec %s: %s not executable: %m",
		    m->label, m->program);
		return (-1);
	}

	/*
	 * The only delegated capability left is the combined system-gate token
	 * (path and network capabilities are retired).  Check the total before
	 * acquiring any launch resources so a malformed manifest can never
	 * overrun token_fds[] or reach pdfork() partially provisioned.
	 */
	if (!svc_launch_counts_valid(m)) {
		/* Keep count validation next to the launch barrier. */
		syslog(LOG_ERR, "svc_exec %s: invalid capability counts",
		    m->label);
		return (-1);
	}
	storage_bundle = bundle_registry_get(svc->bundle_idx);
	storage_recipient = boot_storage_recipient(m,
	    storage_bundle != NULL ? capbundle_id(storage_bundle) : NULL,
	    bundle_registry_is_system(svc->bundle_idx), svc->owner_uid);
	expected_tokens = svc_launch_token_count(m);
	if (expected_tokens > SVC_MAX_TOKENS) {
		syslog(LOG_ERR, "svc_exec %s: too many capability tokens: %u",
		    m->label, expected_tokens);
		return (-1);
	}
	/*
	 * Admit the complete launch before acquiring its first descriptor.
	 * The fixed margin covers the service channel pair, coalition,
	 * capprotect lease, bootstrap envfd, process descriptor, and peak queued
	 * attachment duplicates.  Capability and named-service descriptors are
	 * added explicitly.
	 */
	/*
	 * Count the manager-owned socket-activation listeners to deliver.  Each
	 * live listen fd is dup'd into the child (switchboard keeps its own copy),
	 * so it adds one descriptor to both the fd budget and the bootstrap
	 * capability table.
	 */
	nlisteners = 0;
	for (i = 0; i < svc->nactivation_listen; i++)
		if (svc->activation_listen_fds[i] >= 0)
			nlisteners++;

	if (switchboard_fd_budget_check((size_t)expected_tokens +
	    nlisteners + (storage_recipient ? 2 : 0) +
	    14, "service launch") == -1) {
		saved_errno = errno;
		syslog(LOG_ERR,
		    "svc_exec %s: descriptor admission denied: %s",
		    m->label, strerror(saved_errno));
		SWITCHBOARD_PROBE_SVC_EXEC_FAIL(m->label, saved_errno);
		errno = saved_errno;
		return (-1);
	}

	/* Resolve credentials before fork; user bundles run as their owner. */
	if (svc_user_manifest_credentials(svc) == -1)
		return (-1);
	if (command_resolve_creds(svc, &uid, &gid, groups, &ngroups,
	    &have_creds, homedir, sizeof(homedir)) == -1)
		return (-1);
	if (svc_user_credentials_match(svc->owner_uid, uid, have_creds) == -1) {
		syslog(LOG_ERR, "svc_exec %s: resolved credentials differ from bundle owner",
		    m->label);
		return (-1);
	}

	/*
	 * Kernel-module loading is no longer switchboard's concern.  A service that
	 * needs a module self-serves it at startup via service_ensure_extension(3)
	 * over system.SystemExtension (bsdextension), exactly as it self-mints storage;
	 * switchboard neither holds kld authority nor loads modules.
	 */

	/* Create channel via Capsule. */
	if (mac_cap_create_channel(
	    &capsule_end, &child_end) == -1) {
		syslog(LOG_ERR, "svc_exec %s: failed to create channel",
		    m->label);
		SWITCHBOARD_PROBE_CAP_CHANNEL(m->label, -1);
		return (-1);
	}
	if (cap_xfer_limit(capsule_end, CAP_XFER_NONE) == -1 ||
	    cap_clofork_limit(capsule_end, CAP_CLOFORK_LOCKED) == -1 ||
	    cap_cloexec_limit(capsule_end, CAP_CLOEXEC_LOCKED) == -1 ||
	    cap_xfer_limit(child_end, CAP_XFER_NONE) == -1) {
		syslog(LOG_ERR, "svc_exec %s: channel confinement: %m",
		    m->label);
		close(capsule_end);
		close(child_end);
		return (-1);
	}
	SWITCHBOARD_PROBE_CAP_CHANNEL(m->label, 0);

	/* Create coalition via Capsule. */
	coalition_fd = mac_cap_create_coalition();
	if (coalition_fd == -1) {
		syslog(LOG_ERR, "svc_exec %s: failed to create coalition",
		    m->label);
		SWITCHBOARD_PROBE_CAP_COALITION(m->label, -1);
		close(capsule_end);
		close(child_end);
		return (-1);
	}
	if (cap_xfer_limit(coalition_fd, CAP_XFER_NONE) == -1 ||
	    cap_clofork_limit(coalition_fd, CAP_CLOFORK_LOCKED) == -1 ||
	    cap_cloexec_limit(coalition_fd, CAP_CLOEXEC_LOCKED) == -1) {
		syslog(LOG_ERR, "svc_exec %s: coalition confinement: %m",
		    m->label);
		close(capsule_end);
		close(child_end);
		close(coalition_fd);
		return (-1);
	}
	SWITCHBOARD_PROBE_CAP_COALITION(m->label, 0);

	capprotect_fd = mac_cap_mint_capprotect();
	if (capprotect_fd == -1 && errno != ENOTSUP) {
		syslog(LOG_WARNING, "svc_exec %s: capprotect mint: %m",
		    m->label);
	}
	if (capprotect_fd >= 0 &&
	    cap_xfer_limit(capprotect_fd, CAP_XFER_NONE) == -1) {
		syslog(LOG_ERR, "svc_exec %s: capprotect confinement: %m",
		    m->label);
		close(capsule_end);
		close(child_end);
		close(coalition_fd);
		close(capprotect_fd);
		return (-1);
	}

	/*
	 * Mint tokens via Capsule.  Capsule auto-claims resources
	 * not already in its manifest.  The only remaining delegated capability
	 * is the combined system-gate token; path and network capabilities have
	 * been retired, and storage is self-minted by the consumer via bsdfilesystem
	 * (system.Filesystem) outside switchboard's launch path entirely.
	 */
	{
	ntokens = 0;
	nservices = 0;

	if (m->cap_system != 0) {
		int tfd;
		/*
		 * Per-OID sysctl isolation (docs/book/src/capability/system-gates.md,
		 * Phase 2) is the one extension to the module-only delegation
		 * rule.  It is admitted ONLY in the scoped form: cap_system is
		 * exactly SYS_GATE_SYSCTL and the manifest carries a non-empty
		 * isolate list.  A bare sysctl gate (no isolate set) would be a
		 * coarse "isolate every privileged write" claim and stays
		 * refused; sysctl mixed with any other gate also stays refused
		 * (the scoped token the Capsule daemon mints is single-gate).
		 */
		/*
		 * Which system gates a unit receives is its manifest declaration
		 * (capabilities.system), not a hardcoded allowlist here.  The
		 * declaration is the grant: libcapbundle parses the Unit.ucl with
		 * O_VERIFY and switchboard opens the program with O_VERIFY, so when
		 * mac_veriexec enforces, a unit's gate set is exactly what its
		 * signed bundle declares and cannot be tampered into requesting
		 * more.  A per-OID sysctl isolation set is minted in its scoped
		 * form (a single SYS_GATE_SYSCTL token carrying the OID payload);
		 * every other declared gate is minted coarse.
		 */
		bool sysctl_scoped = (m->cap_system == SYS_GATE_SYSCTL) &&
		    m->n_sysctl_isolate > 0;

		if (sysctl_scoped) {
			uint8_t payload[CAPSULE_MINT_SYSTEM_PAYLOAD_MAX];
			size_t plen;

			if (svc_marshal_sysctl_oidset(m, payload,
			    sizeof(payload), &plen) == 0) {
				syslog(LOG_ERR, "svc_exec %s: no sysctl isolate "
				    "OID resolved; refusing coarse sysctl "
				    "delegation", m->label);
				SWITCHBOARD_PROBE_CAP_MINT(m->label, "system", -1);
				goto fail_tokens;
			}
			tfd = capsule_mint_system_scoped(
			    sd.capsule_channel_fd, m->cap_system, payload,
			    plen);
		} else {
			tfd = capsule_mint_system(sd.capsule_channel_fd,
			    m->cap_system);
		}

		if (tfd == -1) {
			syslog(LOG_ERR, "svc_exec %s: failed to mint "
			    "system token", m->label);
			SWITCHBOARD_PROBE_CAP_MINT(m->label, "system", -1);
			goto fail_tokens;
		}
		SWITCHBOARD_PROBE_CAP_MINT(m->label, "system", 0);
		token_fds[ntokens++] = tfd;
		minted_manifest.cap_system = m->cap_system;
	}
	}

	if (storage_recipient) {
		int fd = capsule_boot_storage(sd.capsule_channel_fd, m->label);

		if (fd >= 0) {
			strlcpy(service_names[nservices], "storage-root", sizeof(service_names[nservices]));
			strlcpy(service_types[nservices], "zfshandle", sizeof(service_types[nservices]));
			service_fds[nservices++] = fd;
			nboot_storage = 1;
		} else if (errno != ENOENT) {
			syslog(LOG_ERR, "svc_exec %s: boot storage grant failed: %m", m->label);
			goto fail_tokens;
		}
		if (nservices >= SERVICE_BOOTSTRAP_CAPABILITY_MAX)
			goto fail_tokens;
		fd = capsule_boot_crypto(sd.capsule_channel_fd, m->label);
		if (fd >= 0) {
			strlcpy(service_names[nservices], "crypto-control", sizeof(service_names[nservices]));
			strlcpy(service_types[nservices], "cryptoctl", sizeof(service_types[nservices]));
			service_fds[nservices++] = fd;
			nboot_crypto = 1;
		} else if (errno != ENOENT) {
			syslog(LOG_ERR, "svc_exec %s: boot crypto grant failed: %m", m->label);
			goto fail_tokens;
		}
	}

	/*
	 * Deliver the manager-owned socket-activation listeners (Phase 4) as
	 * ordinary bootstrap capabilities of type "socket", keyed by their
	 * logical name.  The listen fd is dup'd so the child receives its own
	 * copy through the same remap/dup2 machinery as every other capability
	 * fd; switchboard keeps svc->activation_listen_fds[i] open across this and
	 * every future restart, so a queued connection is never dropped.
	 */
	for (i = 0; i < svc->nactivation_listen; i++) {
		int lfd = svc->activation_listen_fds[i];
		int dfd;

		if (lfd < 0)
			continue;
		if (nservices >= SERVICE_BOOTSTRAP_CAPABILITY_MAX) {
			errno = EOVERFLOW;
			goto fail_tokens;
		}
		dfd = fcntl(lfd, F_DUPFD_CLOEXEC, 0);
		if (dfd == -1)
			goto fail_tokens;
		strlcpy(service_names[nservices], m->activation_sockets[i].name,
		    sizeof(service_names[nservices]));
		strlcpy(service_types[nservices], "socket",
		    sizeof(service_types[nservices]));
		service_fds[nservices++] = dfd;
	}

	/*
	 * Per-instance runtime container (macOS-style app container): the unit's
	 * read-write scratch/home, created before exec and delivered as the
	 * "container" capability.  Every unit gets one; it is removed on stop.
	 */
	if (nservices >= SERVICE_BOOTSTRAP_CAPABILITY_MAX) {
		errno = EOVERFLOW;
		goto fail_tokens;
	} else {
		int cfd;

		svc_run_container_name(svc, iname, sizeof(iname));
		cfd = svc_run_container_open(iname, svc->owner_uid,
		    have_creds ? uid : 0, have_creds ? gid : 0);

		if (cfd == -1) {
			syslog(LOG_ERR, "svc_exec %s: runtime container: %m",
			    m->label);
			goto fail_tokens;
		}
		strlcpy(service_names[nservices], "container",
		    sizeof(service_names[nservices]));
		strlcpy(service_types[nservices], "directory",
		    sizeof(service_types[nservices]));
		container_created = true;
		/* Removed by this name, whatever the key is then (H1). */
		(void)strlcpy(svc->run_container, iname,
		    sizeof(svc->run_container));
		container_index = nservices;
		service_fds[nservices++] = cfd;
	}

	/*
	 * This is the final all-or-nothing barrier before pdfork().  The child
	 * receives only the complete manifest token set plus the one runtime
	 * container; any missing token takes the fail_tokens cleanup path instead.
	 * (switchboard constructs no jail — a jailed unit self-confines via bsdnamespace(8);
	 * see svc_launch_finish.)
	 */
	if (ntokens != expected_tokens ||
	    nservices != nlisteners + nboot_storage + nboot_crypto + 1) {
		syslog(LOG_ERR, "svc_exec %s: incomplete capability set "
		    "(%u/%u tokens, %u/%u services)", m->label, ntokens,
		    expected_tokens, nservices,
		    nlisteners + nboot_storage + nboot_crypto + 1);
		goto fail_tokens;
	}

	/*
	 * Minting is complete.  Snapshot every parent-held pre-fork descriptor
	 * into a heap launch context, then fork and exec (svc_launch_finish).
	 * From here the descriptors are owned by the launch context, not this
	 * stack frame.
	 */
	L = calloc(1, sizeof(*L));
	if (L == NULL) {
		errno = ENOMEM;
		goto fail_tokens;
	}
	L->minted = minted_manifest;
	L->exec_start = exec_start;
	L->capsule_end = capsule_end;
	L->child_end = child_end;
	L->coalition_fd = coalition_fd;
	L->capprotect_fd = capprotect_fd;
	L->ntokens = ntokens;
	L->expected_tokens = expected_tokens;
	for (i = 0; i < ntokens; i++)
		L->token_fds[i] = token_fds[i];
	L->nservices = nservices;
	L->container_index = container_index;
	for (i = 0; i < nservices; i++) {
		L->service_fds[i] = service_fds[i];
		strlcpy(L->service_names[i], service_names[i],
		    sizeof(L->service_names[i]));
		strlcpy(L->service_types[i], service_types[i],
		    sizeof(L->service_types[i]));
	}
	L->uid = uid;
	L->gid = gid;
	L->ngroups = ngroups;
	for (i = 0; i < (unsigned)ngroups && i < nitems(L->groups); i++)
		L->groups[i] = groups[i];
	L->have_creds = have_creds;
	strlcpy(L->homedir, homedir, sizeof(L->homedir));
	svc->launch = L;
	/*
	 * Drive the launch.  It resolves synchronously (advance -> finish ->
	 * fork) and returns here already STARTING or, on failure, aborted back
	 * to STOPPED with launch cleared.  Report the outcome so callers that
	 * expect a -1 on a failed launch still get one.
	 *
	 * A born-in-capability-mode child may already be in capmode by the time
	 * svc_launch_finish() samples pdincapmode(2) right after the fork; it
	 * then drives the NOTE_CAPMODE transition synchronously, so the launch
	 * resolves to RUNNING (not STARTING) within this call.  That is a
	 * successful launch, not a failure — treat both STARTING (async
	 * readiness still pending) and RUNNING (capmode reached synchronously)
	 * as success, and report failure only when the launch actually aborted
	 * back to STOPPED.  (Without this, a small daemon that wins the
	 * cap_enter race is intermittently mis-logged as "failed to launch"
	 * even though it is fully registered and serving.)
	 */
	svc_launch_advance(svc, kq);
	if (svc->launch == NULL && svc->state != SVC_STATE_STARTING &&
	    svc->state != SVC_STATE_RUNNING) {
		errno = EIO;
		return (-1);
	}
	return (0);


fail_tokens:
	/*
	 * Capability minting is the core privilege primitive; record mint
	 * failures in the audit trail.  errno is unreliable here (the mint
	 * call sites log via syslog before jumping), so report the failure
	 * generically and rely on the text token for detail.
	 */
	switchboard_audit(AUE_SWITCHBOARD_CAP_MINT, getuid(), EIO,
	    "svc=%s capability mint failed after %u tokens", m->label, ntokens);
	capsule_release_manifest(sd.capsule_channel_fd, &minted_manifest);
	close(capsule_end);
	close(child_end);
	close(coalition_fd);
	if (capprotect_fd >= 0)
		close(capprotect_fd);
	for (i = 0; i < ntokens; i++)
		close(token_fds[i]);
	for (i = 0; i < nservices; i++)
		close(service_fds[i]);
	if (container_created)
		svc_run_container_release(svc);
	return (-1);
}

/*
 * Abandon a launch before the fork: release the minted manifest, close
 * every parent-held descriptor, and return the unit to STOPPED.  Restart
 * policy (if any) re-triggers a fresh launch later.
 */
static void
svc_launch_abort(struct svc_runtime *svc, int error, int kq __unused)
{
	struct svc_launch *L = svc->launch;
	unsigned i;

	if (L == NULL)
		return;
	syslog(LOG_ERR, "svc_exec %s: launch aborted: %s",
	    svc->manifest.label, strerror(error != 0 ? error : EIO));
	SWITCHBOARD_PROBE_SVC_EXEC_FAIL(svc->manifest.label, error);
	capsule_release_manifest(sd.capsule_channel_fd, &L->minted);
	if (L->capsule_end >= 0)
		close(L->capsule_end);
	if (L->child_end >= 0)
		close(L->child_end);
	if (L->coalition_fd >= 0)
		close(L->coalition_fd);
	if (L->capprotect_fd >= 0)
		close(L->capprotect_fd);
	for (i = 0; i < L->ntokens; i++)
		if (L->token_fds[i] >= 0)
			close(L->token_fds[i]);
	for (i = 0; i < L->nservices; i++)
		if (L->service_fds[i] >= 0)
			close(L->service_fds[i]);
	/* Post-fork cleanup waits for the coalition completion gate. */
	if (!L->forked)
		svc_run_container_release(svc);
	free(L);
	svc->launch = NULL;
	svc->pid = 0;
	svc->state = SVC_STATE_STOPPED;
}

/* Register supervision before releasing the child; consumes gate_fd.
 * Failure retains the procdesc and coalition for the cleanup completion gate. */
static int
svc_launch_release(struct svc_runtime *svc, int kq, int gate_fd)
{
	struct svc_launch *L = svc->launch;
	struct svc_manifest *m = &svc->manifest;
	struct kevent kev[3];
	int error;

	EV_SET(&kev[0], svc->pd_fd, EVFILT_PROCDESC, EV_ADD,
	    NOTE_EXIT | NOTE_EXEC | NOTE_CAPMODE, 0, svc);
	EV_SET(&kev[1], svc->coalition_fd, EVFILT_READ, EV_ADD, 0, 0, svc);
	EV_SET(&kev[2], svc->channel_fd, EVFILT_READ, EV_ADD, 0, 0, svc);
	if (kevent(kq, kev, m->unix_protocol ? 2 : 3, NULL, 0, NULL) == -1 ||
	    write(gate_fd, "R", 1) != 1) {
		error = errno != 0 ? errno : EIO;
		syslog(LOG_ERR, "svc_exec %s: launch gate or event registration: %m", m->label);
		close(gate_fd);
		svc_authority_revoke_unit(svc);
		pdkill(svc->pd_fd, SIGKILL);
		capsule_release_manifest(sd.capsule_channel_fd, &L->minted);
		if (L->capprotect_fd >= 0)
			close(L->capprotect_fd);
		free(L);
		svc->launch = NULL;
		/* The enlisted child's resource teardown may outlast SIGKILL. */
		supervisor_cleanup_failed_launch(svc);
		errno = error;
		return (-1);
	}
	close(gate_fd);
	return (0);
}

/*
 * A test pause point (dq-supervision-follows-responsibility.md F-6), honoured
 * only where switchboard_test_getenv() lets a test switch through (a test
 * kernel, or switchboard off PID 1).  For a launch of the unit
 * SWITCHBOARD_TEST_LAUNCH_GATE_LABEL names, after the child joined its
 * coalition and before its responsibility is decided and set, write one byte
 * to "<fifo>.reached" and then read one byte from <fifo>
 * (SWITCHBOARD_TEST_LAUNCH_GATE_FIFO).  It blocks switchboard's event loop by
 * design: the test does what it needs to the requester or its queue while the
 * child still waits at its launch gate, and then releases it.
 */
static void
svc_launch_gate_test_pause(const char *label)
{
	const char *want, *fifo;
	char path[PATH_MAX], byte;
	ssize_t n;
	int fd;

	want = switchboard_test_getenv("SWITCHBOARD_TEST_LAUNCH_GATE_LABEL");
	fifo = switchboard_test_getenv("SWITCHBOARD_TEST_LAUNCH_GATE_FIFO");
	if (want == NULL || fifo == NULL || strcmp(want, label) != 0)
		return;
	if (snprintf(path, sizeof(path), "%s.reached", fifo) >=
	    (int)sizeof(path)) {
		syslog(LOG_ERR, "launch gate test pause: path too long");
		return;
	}
	syslog(LOG_NOTICE, "launch gate test pause: %s waits at its gate",
	    label);
	fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd == -1 || write(fd, "r", 1) != 1) {
		syslog(LOG_ERR, "launch gate test pause: %s: %m", path);
		if (fd != -1)
			(void)close(fd);
		return;
	}
	(void)close(fd);
	fd = open(fifo, O_RDONLY | O_CLOEXEC);
	if (fd == -1) {
		syslog(LOG_ERR, "launch gate test pause: %s: %m", fifo);
		return;
	}
	do {
		n = read(fd, &byte, 1);
	} while (n == -1 && errno == EINTR);
	(void)close(fd);
	syslog(LOG_NOTICE, "launch gate test pause: %s released", label);
}

/*
 * Finalize storage delivery, confine child descriptors, and fork/exec.  The
 * tail of the native launch, operating on the launch context.  switchboard builds
 * no jail here — a jailed unit self-confines via bsdnamespace(8) (see below).
 */
static void
svc_launch_finish(struct svc_runtime *svc, int kq)
{
	struct svc_launch *L = svc->launch;
	struct svc_manifest *m = &svc->manifest;
	struct kevent kev[3];
	int bootstrap_fd = -1;
	int route_fd = -1;
	int authority_fd = -1;
	int launch_gate[2] = { -1, -1 };
	int pd_fd = -1;
	pid_t pid;
	int saved_errno = 0;
	unsigned i;
	bool trusted_system = bundle_registry_is_system(svc->bundle_idx);

	if (L->ntokens > 0)
		syslog(LOG_DEBUG, "svc_exec %s: minted %u tokens", m->label,
		    L->ntokens);

	/*
	 * switchboard does not construct jails.  A jailed unit self-confines through
	 * its library (service_enter_namespace(3)), which resolves bsdnamespace(8) by
	 * name and jail_attach_jd(2)s the process itself — the same on-demand,
	 * library-driven self-service every non-system feature uses.  switchboard
	 * only launches the unit; jails (a weak, opt-in confinement) are entirely
	 * the unit's own concern.
	 */

	if (prepare_child_descriptor(L->child_end) == -1 ||
	    (L->capprotect_fd >= 0 &&
	    prepare_child_descriptor_forkable(L->capprotect_fd) == -1))
		goto fail_prefork;
	for (i = 0; i < L->ntokens; i++)
		if (prepare_child_descriptor(L->token_fds[i]) == -1)
			goto fail_prefork;
	for (i = 0; i < L->nservices; i++) {
		int prepared;

		/*
		 * A storage directory must stay fork-inheritable: a provider
		 * that runs its storage backend in a pdfork(2)ed child (bsdlog)
		 * hands the directory to that child by inheritance.  Hardening
		 * it to CLOFORK_ONCE here latches it to CLOFORK_LOCKED after the
		 * launch fork, and the provider can no longer share it.
		 */
		if (strcmp(L->service_types[i], "directory") == 0 ||
		    strcmp(L->service_types[i], "zfshandle") == 0)
			prepared = prepare_child_descriptor_forkable(
			    L->service_fds[i]);
		else
			prepared = prepare_child_descriptor(L->service_fds[i]);
		if (prepared == -1)
			goto fail_prefork;
	}

	svc->launch_id = ++svc_launch_sequence;
	if (svc->launch_id == 0)
		svc->launch_id = ++svc_launch_sequence;
	if (domain_unit_route(svc, L->have_creds ? L->uid : getuid(),
	    &route_fd, kq) == -1)
		goto fail_prefork;
	if (svc_authority_issue_application(&svc->domain, svc,
	    &authority_fd) == -1) {
		saved_errno = errno;
		syslog(LOG_ERR, "svc_exec %s: executable authority: %m", m->label);
		goto fail_prefork;
	}
	bootstrap_fd = create_service_bootstrap(m, L->ntokens, L->nservices,
	    L->service_names, L->service_types, L->capprotect_fd >= 0);
	if (bootstrap_fd == -1) {
		saved_errno = errno;
		syslog(LOG_ERR, "svc_exec %s: bootstrap descriptor: %m",
		    m->label);
		goto fail_prefork;
	}

	/* Do not let the child run before protection and event registration. */
	if (pipe2(launch_gate, O_CLOEXEC) == -1)
		goto fail_prefork;
	pid = pdfork(&pd_fd, PD_CLOEXEC | PD_NOWAITPID);
	if (pid == -1) {
		saved_errno = errno;
		syslog(LOG_ERR, "svc_exec %s: pdfork: %m", m->label);
		goto fail_prefork;
	}
	if (pid == 0) {
		char ready;
		ssize_t nread;

		close(launch_gate[1]);
		do {
			nread = read(launch_gate[0], &ready, sizeof(ready));
		} while (nread == -1 && errno == EINTR);
		close(launch_gate[0]);
		if (nread != 1 || ready != 'R')
			_exit(126);
		/* The trusted launcher applies this to itself, before dropping
		 * credentials or entering capmode. PID-based parent scheduling
		 * is deliberately denied for protected children. */
		if (svc_oom_protect(getpid(), m->oom_protect, trusted_system) == -1) {
			syslog(LOG_ERR, "svc_exec %s: OOM protection: %m; refusing exec",
			    m->label);
			_exit(126);
		}
		child_exec(m, L->child_end, L->capprotect_fd, bootstrap_fd, route_fd, authority_fd,
		    L->token_fds, L->ntokens, L->service_fds, L->nservices,
		    L->container_index,
		    L->uid, L->gid, L->have_creds,
		    L->homedir[0] != '\0' ? L->homedir : NULL, L->groups,
		    L->ngroups, svc->owner_uid);
		/* NOTREACHED */
	}

	L->forked = true;
	close(launch_gate[0]);
	launch_gate[0] = -1;
	/* Parent: the child owns its copies now. */
	close(authority_fd);
	authority_fd = -1;
	close(route_fd);
	route_fd = -1;
	close(L->child_end);
	L->child_end = -1;
	close(bootstrap_fd);
	/*
	 * Launcher-applied protection: shield the child by its process descriptor
	 * now, while pd_fd is still transferable and before the child's program
	 * image runs.  This closes the window a self-applied shield cannot cover
	 * (the interval between fork and the new image installing its own policy)
	 * and does not depend on the child cooperating.  Must precede the pd_fd
	 * cap_xfer_limit(NONE) below, which would otherwise block the fd handoff
	 * to the capprotect instance.
	 */
	if (L->capprotect_fd >= 0 && m->protect_flags != 0) {
		if (mac_cap_protect(L->capprotect_fd, pd_fd,
		    m->protect_flags) == -1) {
			/*
			 * A unit that asked to be contained must not run
			 * uncontained: fail the launch CLOSED (as the resource-
			 * limit application does), rather than warn and proceed
			 * with the requested shield silently a no-op.  Close the
			 * fds fail_postfork expects already closed, then abort.
			 */
			saved_errno = errno;
			syslog(LOG_ERR, "svc_exec %s: launcher protect: %m; "
			    "refusing to run it unprotected", m->label);
			close(L->capprotect_fd);
			L->capprotect_fd = -1;
			for (i = 0; i < L->ntokens; i++)
				close(L->token_fds[i]);
			L->ntokens = 0;
			for (i = 0; i < L->nservices; i++)
				close(L->service_fds[i]);
			L->nservices = 0;
			goto fail_postfork;
		}
		syslog(LOG_INFO, "svc_exec %s: launcher-protected "
		    "pid %d (flags 0x%x)", m->label, (int)pid,
		    m->protect_flags);
	}
	if (L->capprotect_fd >= 0 && !m->unix_protocol) {
		close(L->capprotect_fd);
		L->capprotect_fd = -1;
	}
	for (i = 0; i < L->ntokens; i++)
		close(L->token_fds[i]);
	L->ntokens = 0;
	for (i = 0; i < L->nservices; i++)
		close(L->service_fds[i]);
	L->nservices = 0;

	/*
	 * The launch token (dq-supervision-follows-responsibility.md G-1):
	 * the child's audit token, read through our own process descriptor
	 * while the launch gate still holds it, before it runs anything of
	 * its own.  A launch whose token cannot be read fails: once
	 * supervised, its process could not be told from anybody.
	 */
	if (svc_launch_token_record(svc, pd_fd) == -1) {
		saved_errno = errno;
		syslog(LOG_ERR, "svc_exec %s: launch token: %m", m->label);
		goto fail_postfork;
	}

	if (mac_cap_coalition_enlist(L->coalition_fd, pd_fd) != 0) {
		saved_errno = errno;
		syslog(LOG_ERR, "svc_exec %s: coalition enlist: %m", m->label);
		goto fail_postfork;
	}
	/*
	 * Coalition leadership is best-effort supervision: the leader's death
	 * tears down the coalition's orphaned descendants.  The service itself is
	 * already enlisted (above) and its exit is observed directly through the
	 * process descriptor, so a failed or racy leader assignment must NOT kill
	 * an already-running, boot-critical child.  Warn and continue with
	 * slightly degraded descendant cleanup rather than aborting the launch.
	 * (Historically this goto fail_postfork intermittently killed
	 * system.Notify/bsdnotify at boot when set_leader lost a race with the
	 * freshly-forked child's kernel registration.)
	 */
	if (mac_cap_coalition_set_leader(L->coalition_fd, pd_fd) != 0)
		syslog(LOG_WARNING, "svc_exec %s: coalition set_leader "
		    "(non-fatal, descendant cleanup degraded): %m", m->label);
	svc_launch_gate_test_pause(m->label);
	/* Who this unit exists on behalf of; attribution, never fatal. */
	svc_responsibility_apply(svc, L->coalition_fd);
	/*
	 * Its responsible process, from the same decision, while the launch
	 * gate still holds the child before its exec (responsibility_set(2)
	 * answers EBUSY after it).  Fatal: see svc_responsibility_attribute().
	 */
	if (svc_responsibility_attribute(svc, pd_fd) == -1) {
		saved_errno = errno;
		goto fail_postfork;
	}
	/*
	 * A helper launched for its requester follows what the requester's
	 * supervision says, or does not run (F-3.5, G-3).
	 */
	if (svc_responsibility_verify(svc, pid) == -1) {
		saved_errno = errno;
		goto fail_postfork;
	}
	{
		cap_rights_t rights;

		cap_rights_init(&rights, CAP_PDKILL, CAP_PDGETPID, CAP_EVENT);
		if (cap_rights_limit(pd_fd, &rights) == -1 ||
		    cap_xfer_limit(pd_fd, CAP_XFER_NONE) == -1 ||
		    cap_clofork_limit(pd_fd, CAP_CLOFORK_LOCKED) == -1 ||
		    cap_cloexec_limit(pd_fd, CAP_CLOEXEC_LOCKED) == -1 ||
		    cap_clofork_limit(L->capsule_end, CAP_CLOFORK_LOCKED) == -1 ||
		    cap_cloexec_limit(L->capsule_end, CAP_CLOEXEC_LOCKED) == -1 ||
		    cap_clofork_limit(L->coalition_fd,
		    CAP_CLOFORK_LOCKED) == -1 ||
		    cap_cloexec_limit(L->coalition_fd,
		    CAP_CLOEXEC_LOCKED) == -1) {
			saved_errno = errno;
			syslog(LOG_ERR, "svc_exec %s: supervisor fd "
			    "confinement: %m", m->label);
			goto fail_postfork;
		}
	}

	if (m->unix_protocol && L->capprotect_fd >= 0) {
		cap_rights_t rights;

		if (cap_rights_limit(L->capprotect_fd,
		    cap_rights_init(&rights, CAP_FSTAT)) == -1 ||
		    cap_xfer_limit(L->capprotect_fd, CAP_XFER_NONE) == -1 ||
		    cap_clofork_limit(L->capprotect_fd, CAP_CLOFORK_LOCKED) == -1 ||
		    cap_cloexec_limit(L->capprotect_fd, CAP_CLOEXEC_LOCKED) == -1) {
			saved_errno = errno;
			goto fail_postfork;
		}
	}

	svc->pid = pid;
	svc->pd_fd = pd_fd;
	if (!m->unix_protocol && svc_channel_attach(svc, L->capsule_end) == -1) {
		saved_errno = errno;
		L->capsule_end = -1;
		syslog(LOG_ERR, "svc_exec %s: control channel: %m", m->label);
		goto fail_postfork;
	}
	if (m->unix_protocol) {
		close(L->capsule_end);
		svc->channel_fd = -1;
		svc->control_channel = NULL;
	}
	L->capsule_end = -1;
	svc->coalition_fd = L->coalition_fd;
	L->coalition_fd = -1;
	svc->state = SVC_STATE_STARTING;
	svc->protocol_ready = false;
	memset(svc->name_state, SVC_NAME_UNCLAIMED, sizeof(svc->name_state));
	memset(svc->name_claim_flags, 0, sizeof(svc->name_claim_flags));
	clock_gettime(CLOCK_MONOTONIC, &svc->last_start);

	if (svc_launch_release(svc, kq, launch_gate[1]) == -1)
		return;
	launch_gate[1] = -1;
	svc_channel_sync_events(svc, kq);

	{
		char rbuf[64] __unused, pbuf[96] __unused;
		char iname[SVC_INSTANCE_NAME_MAX];

		(void)svc_instance_name(svc, iname, sizeof(iname));
		syslog(LOG_INFO, "service %s: started pid %jd uid %ju gid %ju",
		    iname, (intmax_t)pid, (uintmax_t)L->uid,
		    (uintmax_t)L->gid);
		SWITCHBOARD_PROBE_SVC_START(m->label, pid);

		/*
		 * The responsibility token: this unit's coalition id, the id
		 * of the coalition it answers to, and who that is, and its
		 * responsible process (with a gone requester it replaced).
		 * Together with the kernel's kinfo export this is what lets an
		 * audit reader walk from a pid to the session or system that
		 * caused it.
		 */
		switchboard_audit(AUE_SWITCHBOARD_SVC_EXEC, getuid(), 0,
		    "svc=%s pid=%jd uid=%u gid=%u creds_changed=%d "
		    "coalition=%ju responsible=%ju:%s process_responsible=%s",
		    iname, (intmax_t)pid, (unsigned)L->uid,
		    (unsigned)L->gid, L->have_creds ? 1 : 0,
		    (uintmax_t)svc->coalition_id,
		    (uintmax_t)svc->responsible.parent_id,
		    svc_responsibility_name(&svc->responsible, rbuf,
		    sizeof(rbuf)),
		    svc_responsibility_process_name(&svc->responsible, pbuf,
		    sizeof(pbuf)));
	}

	{
		struct timespec exec_end;
		uint64_t dur __unused;

		clock_gettime(CLOCK_MONOTONIC, &exec_end);
		dur = (uint64_t)(exec_end.tv_sec - L->exec_start.tv_sec) *
		    1000000000ULL +
		    (uint64_t)(exec_end.tv_nsec - L->exec_start.tv_nsec);
		SWITCHBOARD_PROBE_SVC_EXEC_DONE(m->label, dur, L->ntokens);
	}

	if (m->unix_protocol && L->capprotect_fd >= 0) {
		svc->protection_lease = L->capprotect_fd;
		svc->have_protection_lease = true;
		L->capprotect_fd = -1;
	}

	/* Launch context is spent; the descriptors it carried now live on the
	 * child, svc->control_channel, and svc->coalition_fd. */
	free(L);
	svc->launch = NULL;

	switch (pdincapmode(pd_fd)) {
	case 1:
		memset(&kev[0], 0, sizeof(kev[0]));
		kev[0].filter = EVFILT_PROCDESC;
		kev[0].fflags = NOTE_CAPMODE;
		kev[0].udata = svc;
		supervisor_handle_procdesc(&kev[0]);
		break;
	case 0:
		break;
	default:
		syslog(LOG_ERR, "svc_exec %s: initial pdincapmode: %m",
		    m->label);
		break;
	}
	return;

fail_prefork:
	/* Diagnostics and descriptor cleanup must not replace the original error. */
	if (saved_errno == 0)
		saved_errno = errno;
	if (launch_gate[0] >= 0)
		close(launch_gate[0]);
	if (launch_gate[1] >= 0)
		close(launch_gate[1]);
	if (authority_fd >= 0)
		close(authority_fd);
	svc_authority_revoke_unit(svc);
	if (route_fd >= 0)
		close(route_fd);
	syslog(LOG_ERR, "svc_exec %s: launch setup: %s",
	    m->label, strerror(saved_errno));
	if (bootstrap_fd >= 0)
		close(bootstrap_fd);
	svc_launch_abort(svc, saved_errno, kq);
	return;

fail_postfork:
	if (launch_gate[1] >= 0)
		close(launch_gate[1]);
	svc_authority_revoke_unit(svc);
	SWITCHBOARD_PROBE_SVC_EXEC_FAIL(m->label, saved_errno);
	pdkill(pd_fd, SIGKILL);
	/* Preserve coalition control while disposing of the launch context. */
	svc->coalition_fd = L->coalition_fd;
	L->coalition_fd = -1;
	svc_launch_abort(svc, saved_errno, kq);
	svc->pid = pid;
	svc->pd_fd = pd_fd;
	supervisor_cleanup_failed_launch(svc);
}

/*
 * Drive the launch to the fork.  With components removed a launch is never
 * suspended: advance goes straight to the fork/exec in svc_launch_finish().
 */
static void
svc_launch_advance(struct svc_runtime *svc, int kq)
{

	if (svc->launch == NULL)
		return;
	svc_launch_finish(svc, kq);
}

void
svc_launch_cancel(struct svc_runtime *svc, int kq)
{

	if (svc->launch != NULL)
		svc_launch_abort(svc, ECANCELED, kq);
}
