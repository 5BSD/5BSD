/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * switchboard — service manager and naming registry.
 *
 * Started by capsule as its single child.  Inherits a channel to Capsule
 * (CAPSULE_CHANNEL_FD) and the delegated capability-service descriptors
 * named by the SWITCHBOARD_*_FD variables.  Scans capability bundles,
 * pdfork/execs services, and manages their lifecycle (restart, shutdown).
 *
 * Startup sequence:
 *   1. Install "no route" on itself (it serves the routes)
 *   2. Take the inherited descriptors from the environment and lock them
 *   3. Create kqueue, register the Capsule channel and signals
 *   4. Scan bundle directories
 *   5. Apply the capprotect shield
 *   6. Serve the system listener: the boot's SwitchBoard binds it to the
 *      kernel's system route (channel-ipc-promotion.md 5.6.3)
 *   7. Run /etc/rc (the boot's SwitchBoard only), then launch the boot
 *      units in parallel (no ordering)
 *   8. Send CAPSULE_OP_READY to capsule to confirm this boot converged
 *   9. Enter event loop
 */

#include <sys/cap_authority.h>
#include <sys/cap_process.h>
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/mount.h>
#include <sys/procctl.h>
#include <sys/sysctl.h>
#include <sys/syscall.h>
#include <sys/user.h>

#include <dev/mac_capability/mac_capability_capprotect_proto.h>
#include <dev/mac_capability/mac_capability_isolation_proto.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <pwd.h>
#include <paths.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include <libcapbundle.h>
#include <capability.h>

#include "switchboard.h"
#include "nss_child.h"
#include "account_nss.h"
#include "nss-helper/nss_protocol.h"
#include "authority.h"

/* The private helper wire format must accommodate the actual manifest schema.
 * Fail the build if either side grows without a coordinated protocol review. */
_Static_assert(SB_NSS_NAME_MAX == sizeof(((struct svc_manifest *)0)->user),
    "NSS user-name capacity must match the service manifest");
_Static_assert(SB_NSS_NAME_MAX == sizeof(((struct svc_manifest *)0)->group),
    "NSS group-name capacity must match the service manifest");

#define AUTHORITY_TIMER_IDENT ((uintptr_t)1 << (sizeof(uintptr_t) * 8 - 6))
#include "switchboard_audit.h"
#include "fd_budget.h"
#include "switchboard_probes.h"

struct switchboard_state sd;
int switchboard_kq;

/*
 * Whether this SwitchBoard is the boot's service manager (Capsule as PID 1
 * started it) and whether the kernel is a test kernel
 * (kern.mac_capability.test_issuer=1).  Set first thing in main().
 */
static bool switchboard_boot_manager;
static bool switchboard_test_kernel;

/*
 * Test configuration in the environment (the bundle, user and run
 * directories, the disable list, the rc switches) is honoured only where a
 * test can have set it: on a test kernel, or in a SwitchBoard that is not the
 * boot's (a test-local Capsule started it).  The boot's SwitchBoard on any
 * other kernel ignores it.
 */
const char *
switchboard_test_getenv(const char *name)
{
	const char *value;

	value = getenv(name);
	if (value != NULL && switchboard_boot_manager &&
	    !switchboard_test_kernel) {
		syslog(LOG_WARNING, "test configuration %s ignored: not a test "
		    "kernel", name);
		return (NULL);
	}
	return (value);
}

bool
switchboard_is_boot_manager(void)
{

	return (switchboard_boot_manager);
}

const char *switchboard_bundle_dir_system = SWITCHBOARD_BUNDLE_DIR_SYSTEM_DEFAULT;
const char *switchboard_bundle_dir_user = SWITCHBOARD_BUNDLE_DIR_USER_DEFAULT;
const char *switchboard_users_dir = SWITCHBOARD_USERS_DIR_DEFAULT;
const char *switchboard_run_dir = SWITCHBOARD_RUN_DIR_DEFAULT;

static void
add_signal_event(int kq, int sig)
{
	struct kevent kev;

	(void)signal(sig, SIG_IGN);
	EV_SET(&kev, sig, EVFILT_SIGNAL, EV_ADD, 0, 0, NULL);
	if (kevent(kq, &kev, 1, NULL, 0, NULL) == -1)
		syslog(LOG_CRIT, "kevent signal %d: %m", sig);
}

/*
 * Dispatch one ready kevent.  Factored out of event_loop() so the /etc/rc
 * bootstrap wait can drive the same dispatch on switchboard_kq (answering ambient
 * lookups and on-demand launches while rc runs) instead of blocking on a
 * dedicated kqueue that only sees rc's exit.
 */
static void switchboard_dispatch_one(struct kevent *kev);

void
switchboard_dispatch_event(struct kevent *kev)
{

	switchboard_dispatch_one(kev);
	/* Lines whose answer could not be sent (domain.c). */
	domain_reap_failed();
	/* Accepting paused at the budget resumes once there is room. */
	domain_accept_retry(switchboard_kq);
}

static void
switchboard_dispatch_one(struct kevent *kev)
{
	if (kev->filter == EVFILT_SIGNAL) {
		switch ((int)kev->ident) {
		case SIGTERM:
		case SIGINT:
			syslog(LOG_INFO,
			    "received signal %d, shutting down",
			    (int)kev->ident);
			sd.shutting_down = true;
			sd.running = false;
			supervisor_stop(switchboard_kq);
			break;
		case SIGHUP:
			syslog(LOG_INFO,
			    "received SIGHUP, reloading");
			supervisor_reload(switchboard_kq,
			    NULL, 0);
			break;
		}
		return;
	}

	/* Capability control connection — per-connection events. */
	if (sctl_is_conn_event(kev)) {
		sctl_conn_event(kev);
		return;
	}

	/* Programs' lines and the route listeners (domain.c), by udata tag. */
	if (domain_channel_owns_event(kev)) {
		domain_channel_event(kev, switchboard_kq);
		return;
	}

	if (kev->filter == EVFILT_READ &&
	    (int)kev->ident == sd.capsule_channel_fd) {
		if (kev->flags & EV_EOF) {
			struct kevent change;

			/* Level-triggered: report the loss once. */
			EV_SET(&change, sd.capsule_channel_fd, EVFILT_READ,
			    EV_DELETE, 0, 0, NULL);
			(void)kevent(switchboard_kq, &change, 1, NULL, 0, NULL);
			syslog(LOG_CRIT,
			    "Capsule exited, stopping all services");
			SWITCHBOARD_PROBE_CAPSULE_DISCONNECTED();
			/* Loss of the Capsule
			 * is a security-relevant integrity event. */
			switchboard_audit(AUE_SWITCHBOARD_CAPSULE,
			    getuid(), EIO,
			    "Capsule channel disconnected; "
			    "stopping all services");
			sd.shutting_down = true;
			sd.running = false;
			supervisor_stop(switchboard_kq);
		} else {
			/*
			 * Level-triggered: an unexpected message (a reply
			 * Capsule sent twice, or unasked) stays queued and
			 * fires this again until it is taken.
			 */
			(void)capsule_drop_unexpected(sd.capsule_channel_fd);
		}
		return;
	}

	/* Process descriptor events — service lifecycle. */
	if (kev->filter == EVFILT_PROCDESC) {
		supervisor_handle_procdesc(kev);
		svc_reclaim_mark_dirty();	/* the running set changed */
		return;
	}

	/* Install-root watch (container model): routed by fd before the
	 * unit path watches, whose fds are disjoint from the roots'. */
	if (kev->filter == EVFILT_VNODE &&
	    registry_watch_owns((int)kev->ident)) {
		registry_watch_event(kev, switchboard_kq);
		return;
	}

	/* Path and queue-directory (vnode) activation sources. */
	if (kev->filter == EVFILT_VNODE) {
		activation_path_event(kev, switchboard_kq);
		return;
	}

	/* Mount (EVFILT_FS) activation sources. */
	if (kev->filter == EVFILT_FS) {
		activation_mount_event(kev, switchboard_kq);
		return;
	}

	/*
	 * Socket activation sources — manager-owned listeners.  Checked before
	 * the generic EVFILT_READ channel handling so a listen fd (armed with
	 * udata=svc) is routed by fd ownership and never mistaken for a
	 * control/channel fd; the two fd sets are disjoint.
	 */
	if (kev->filter == EVFILT_READ &&
	    activation_socket_owns((int)kev->ident)) {
		activation_socket_event(kev, switchboard_kq);
		return;
	}

	/*
	 * Restart, stop-kill, on-demand, launch, and periodic activation timers.
	 */
	if (kev->filter == EVFILT_TIMER) {
		if (kev->ident == AUTHORITY_TIMER_IDENT) {
			svc_authority_collect();
		}
		else if (registry_watch_is_timer(kev->ident))
			registry_watch_timer_fire(switchboard_kq);
		else if (on_demand_is_timer(kev->ident))
			on_demand_timeout(kev->ident,
			    switchboard_kq);
		else if (activation_timer_owns(kev->ident))
			activation_timer_fire(kev->ident,
			    switchboard_kq);
		else
			supervisor_handle_timer(kev);
		return;
	}

	/* Service channel events. */
	if ((kev->filter == EVFILT_READ ||
	    kev->filter == EVFILT_WRITE) &&
	    kev->udata != NULL) {
		supervisor_handle_channel(kev);
		return;
	}
}

static void
event_loop(void)
{
	struct kevent event;
	int n;

	while (sd.running) {
		n = kevent(switchboard_kq, NULL, 0, &event, 1, NULL);
		if (n == -1) {
			if (errno == EINTR)
				continue;
			syslog(LOG_ERR, "kevent: %m");
			break;
		}

		if (n == 1) {
			switchboard_dispatch_event(&event);
			svc_reclaim_publish_if_dirty();
		}
	}
}

static void
usage(void)
{

	fprintf(stderr, "usage: switchboard\n");
	exit(1);
}

/*
 * Validate the pkgbase-installed default identity.  switchboard deliberately
 * never edits passwd or group databases during startup: installation,
 * upgrade, and rollback belong to pkgbase.
 */
static int
validate_default_identity(void)
{
	struct service_account_identity identity, *user = &identity;
	gid_t group;

	if (account_nss_user(SWITCHBOARD_DEFAULT_USER, user) == -1 ||
	    account_nss_group(SWITCHBOARD_DEFAULT_GROUP, &group) == -1)
		goto fail;

	if (user->uid == 0 || user->gid != group ||
	    strcmp(user->home, "/nonexistent") != 0 ||
	    strcmp(user->shell, "/usr/sbin/nologin") != 0) {
		errno = EPERM;
		goto fail;
	}
	syslog(LOG_INFO, "default service identity validated: %s:%s "
	    "uid=%ju gid=%ju",
	    SWITCHBOARD_DEFAULT_USER, SWITCHBOARD_DEFAULT_GROUP,
	    (uintmax_t)user->uid, (uintmax_t)group);
	SWITCHBOARD_PROBE_IDENTITY_VALIDATE(SWITCHBOARD_DEFAULT_USER,
	    SWITCHBOARD_DEFAULT_GROUP, 0);
	switchboard_audit(AUE_SWITCHBOARD_SVC_EXEC, getuid(), 0,
	    "pkgbase default identity validated user=%s group=%s uid=%ju gid=%ju",
	    SWITCHBOARD_DEFAULT_USER, SWITCHBOARD_DEFAULT_GROUP,
	    (uintmax_t)user->uid, (uintmax_t)group);
	return (0);

fail:
	SWITCHBOARD_PROBE_IDENTITY_VALIDATE(SWITCHBOARD_DEFAULT_USER,
	    SWITCHBOARD_DEFAULT_GROUP, errno != 0 ? errno : EIO);
	syslog(LOG_CRIT, "invalid pkgbase default service identity %s:%s: %m",
	    SWITCHBOARD_DEFAULT_USER, SWITCHBOARD_DEFAULT_GROUP);
	switchboard_audit(AUE_SWITCHBOARD_SVC_EXEC, getuid(),
	    errno != 0 ? errno : EIO,
	    "pkgbase default identity validation failed user=%s group=%s",
	    SWITCHBOARD_DEFAULT_USER, SWITCHBOARD_DEFAULT_GROUP);
	return (-1);
}

int
main(int argc, char *argv[])
{
	struct kevent kev;
	const char *channel_fd_str, *s;
	int ch;
	int grantcore, grantcore_error;

	/*
	 * Our launch grant leaves us set-id with no id changed, so the kernel
	 * refuses our core under kern.sugid_coredump like a setuid program's.
	 * As the service manager our core is the evidence of why the system
	 * rebooted (capsule(8)): opt in first, before anything that could
	 * crash.  Only this process: fork does not pass the opt-in to the
	 * units we start, and their exec clears it anyway.  A kernel without
	 * the verb (EINVAL), or a refusal while set-id (EPERM), is logged
	 * below and SwitchBoard runs on.
	 */
	grantcore = PROC_GRANTCORE_CTL_ENABLE;
	grantcore_error = procctl(P_PID, 0, PROC_GRANTCORE_CTL,
	    &grantcore) == -1 ? errno : 0;

	/*
	 * Capsule's Core authority only carried the Core role across this
	 * exec (P2_CAP_EXCLUDED is set now and stays until our next exec;
	 * cap_process(2) BASE EXCLUSION).  Drop it, so the children we fork
	 * carry no authority until they install their unit's: a Capability
	 * Broker attaching a parked launch child is refused by the authority
	 * debug check while the child holds ours.  rtld has already taken its
	 * library directories as descriptors.  The responsibility right the
	 * grant's CAP_AUTH_ROLE_RESPONSIBILITY gave this image at exec stays
	 * (responsibility_set(2); responsibility.c attributes helpers with
	 * it).
	 */
	if (auth_clear() == -1)
		err(1, "drop launch authority");
	{
		size_t len;
		int knob;

		len = sizeof(knob);
		switchboard_test_kernel = sysctlbyname(
		    "kern.mac_capability.test_issuer", &knob, &len, NULL,
		    0) == 0 && knob == 1;
	}
	/*
	 * LOG_CONS: during early boot switchboard runs before syslogd exists, so
	 * syslog() to /var/run/log is undeliverable; LOG_CONS makes those
	 * messages fall back to /dev/console instead of vanishing.  Essential
	 * for diagnosing a boot that wedges before convergence.
	 */
	openlog("switchboard", LOG_PID | LOG_NDELAY | LOG_PERROR | LOG_CONS,
	    LOG_DAEMON);
	/*
	 * What the kernel says we hold after the drop above: no grant
	 * (auth_self(2) ENOENT), so no child can be parked with ours
	 * (oes-core-exemption.md 1.12).  The responsibility right is not a
	 * grant and stays (kernel-identity-and-coalitions.md 3.5 D1).
	 */
	{
		struct launch_grant_info gi;
		int held;

		memset(&gi, 0, sizeof(gi));
		held = auth_self(&gi) == 0 ? 0 : errno;
		if (held == 0 && gi.mode != 0)
			syslog(LOG_ERR, "launch grant still held after "
			    "auth_clear (mode %u)", gi.mode);
		else
			syslog(LOG_INFO, "launch grant dropped (auth_self: "
			    "%s)", held != 0 ? strerror(held) : "no grant");
	}
	/*
	 * EPERM is the expected answer when we are not set-id at all (no
	 * grant: daemon-runtime, a test run off PID 1); it means something only
	 * when we are.  Any other refusal, EINVAL from an older kernel above
	 * all, is always worth a warning.
	 */
	if (grantcore_error != 0 &&
	    (grantcore_error != EPERM || issetugid() != 0))
		syslog(LOG_WARNING, "core dump opt-in (PROC_GRANTCORE_CTL) "
		    "refused: %s; a crash dumps core only as "
		    "kern.sugid_coredump allows",
		    strerror(grantcore_error));

	/*
	 * SwitchBoard serves the routes, so it has none itself (5.6.1, risk 3):
	 * a lookup it made would wait on its own line.  The explicit "no
	 * route" is inherited by every child, each of which installs its own
	 * route before exec (execute.c, nss_child.c).
	 */
	if (syscall(SYS_cap_process, MAC_CAP_PROCESS_SET_NONE, -1, 0, NULL) ==
	    -1) {
		syslog(LOG_CRIT, "cannot drop this process's route: %m");
		exit(1);
	}

	/*
	 * Started by PID 1, we must be excluded.  PID 1 never starts us
	 * without an issuer and a Core authority, and it executes the image
	 * descriptor that authority pins (fexecve), so this fails only when
	 * the kernel refused the Core role at exec.  Such a SwitchBoard must
	 * neither bring the system up half-way nor skip /etc/rc quietly: it
	 * says why on the console and exits before READY, with the status of
	 * its other start-up failures, which capsule(8) treats as a failed
	 * boot (owner decision 2026-11-26).
	 */
	if (getppid() == 1) {
		struct kinfo_proc kp;
		int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, 0 };
		size_t kplen = sizeof(kp);

		mib[3] = getpid();
		if (sysctl(mib, 4, &kp, &kplen, NULL, 0) == -1) {
			syslog(LOG_CRIT, "cannot read the Core role: %m; "
			    "refusing to start the boot");
			exit(1);
		}
		if ((kp.ki_flag2 & P2_CAP_EXCLUDED) == 0) {
			syslog(LOG_CRIT, "the Core role was refused at exec "
			    "(traced, ktraced, no_new_privs, or not the pinned "
			    "image): not excluded from OES and Capability "
			    "Brokers; refusing to start the boot");
			exit(1);
		}
		switchboard_boot_manager = true;
	}

	/* Present as "SwitchBoard" in ps/top, distinct from lowercase base daemons. */
	setproctitle("-SwitchBoard");

	memset(&sd, 0, sizeof(sd));
	sd.capsule_channel_fd = -1;
	sd.channel_svc_fd = -1;
	sd.coalition_svc_fd = -1;
	sd.capprotect_fd = -1;
	sd.authority_issuer_fd = -1;

	/* Parse arguments. */
	while ((ch = getopt(argc, argv, "")) != -1) {
		switch (ch) {
		default:
			usage();
		}
	}

	/* Inherit channel fd. */
	channel_fd_str = getenv("CAPSULE_CHANNEL_FD");
	if (channel_fd_str != NULL) {
		char *endp;
		long val;

		errno = 0;
		val = strtol(channel_fd_str, &endp, 10);
		if (errno != 0 || *endp != '\0' ||
		    val < 0 || val > INT_MAX) {
			syslog(LOG_ERR, "invalid CAPSULE_CHANNEL_FD: %s",
			    channel_fd_str);
			return (1);
		}
		sd.capsule_channel_fd = (int)val;
	} else {
		syslog(LOG_ERR, "CAPSULE_CHANNEL_FD not set");
		return (1);
	}

	/*
	 * Non-blocking so that a send to a full Capsule queue fails instead of
	 * blocking the event loop.  Replies are waited for in chan_call(2) or
	 * with CHAN_WAIT, neither of which depends on the descriptor mode.
	 */
	(void)fcntl(sd.capsule_channel_fd, F_SETFL, O_NONBLOCK);

	/* Inherit delegated service instance fds (optional). */
	{
		char *endp;
		long val;

		s = getenv("SWITCHBOARD_CHANNEL_SVC_FD");
		if (s != NULL) {
			errno = 0;
			val = strtol(s, &endp, 10);
			if (errno != 0 || *endp != '\0' ||
			    val < 0 || val > INT_MAX)
				sd.channel_svc_fd = -1;
			else
				sd.channel_svc_fd = (int)val;
		}
		s = getenv("SWITCHBOARD_COALITION_SVC_FD");
		if (s != NULL) {
			errno = 0;
			val = strtol(s, &endp, 10);
			if (errno != 0 || *endp != '\0' ||
			    val < 0 || val > INT_MAX)
				sd.coalition_svc_fd = -1;
			else
				sd.coalition_svc_fd = (int)val;
		}
		s = getenv("SWITCHBOARD_CAPPROTECT_FD");
		if (s != NULL) {
			errno = 0;
			val = strtol(s, &endp, 10);
			if (errno != 0 || *endp != '\0' ||
			    val < 0 || val > INT_MAX)
				sd.capprotect_fd = -1;
			else
				sd.capprotect_fd = (int)val;
		}
		s = getenv("SWITCHBOARD_BOOT_COMPLETE");
		sd.boot_complete = s != NULL && strcmp(s, "1") == 0;
		s = getenv("SWITCHBOARD_RC_FASTBOOT");
		sd.rc_fastboot = s != NULL && strcmp(s, "1") == 0;
		s = getenv("SWITCHBOARD_NEXT_ISSUER_ERROR");
		if (s != NULL) {
			errno = 0;
			val = strtol(s, &endp, 10);
			if (errno == 0 && *endp == '\0' && val > 0 &&
			    val <= ELAST)
				sd.next_issuer_error = (int)val;
		}
		s = getenv("SWITCHBOARD_AUTHORITY_FD");
		if (s != NULL) {
			errno = 0;
			val = strtol(s, &endp, 10);
			if (errno != 0 || *endp != '\0' ||
			    val < 0 || val > INT_MAX)
				sd.authority_issuer_fd = -1;
			else
				sd.authority_issuer_fd = (int)val;
		}
	}
	if (sd.channel_svc_fd >= 0) {
		(void)fcntl(sd.channel_svc_fd, F_SETFL, O_NONBLOCK);
		syslog(LOG_INFO, "inherited service fds: channel=%d "
		    "coalition=%d capprotect=%d authority=%d%s",
		    sd.channel_svc_fd, sd.coalition_svc_fd,
		    sd.capprotect_fd, sd.authority_issuer_fd,
		    sd.boot_complete ? " boot-complete" : "");
	}
	if (sd.coalition_svc_fd >= 0)
		(void)fcntl(sd.coalition_svc_fd, F_SETFL, O_NONBLOCK);
	/*
	 * The system's attribution root (responsibility.c).  Best-effort: without
	 * it boot-launched units root themselves, which is still walkable.
	 */
	if (svc_responsibility_root_init() == -1)
		syslog(LOG_NOTICE, "no system root coalition: %m");

	/* Test fixtures' bundle and run directories. */
	s = switchboard_test_getenv("SWITCHBOARD_BUNDLE_DIR_SYSTEM");
	if (s != NULL && s[0] != '\0')
		switchboard_bundle_dir_system = s;
	s = switchboard_test_getenv("SWITCHBOARD_BUNDLE_DIR_USER");
	if (s != NULL && s[0] != '\0')
		switchboard_bundle_dir_user = s;
	s = switchboard_test_getenv("SWITCHBOARD_USERS_DIR");
	if (s != NULL && s[0] != '\0')
		switchboard_users_dir = s;
	s = switchboard_test_getenv("SWITCHBOARD_RUN_DIR");
	if (s != NULL && *s != '\0')
		switchboard_run_dir = s;

	/*
	 * Lock down inherited descriptors.  The Capsule channel and delegate
	 * fds are for switchboard only — they must not be inherited by
	 * child services (clofork), leaked via exec (cloexec), or
	 * transferred over a channel (xfer=none).
	 */
	{
		int lockfds[] = {
			sd.capsule_channel_fd,
			sd.channel_svc_fd,
			sd.coalition_svc_fd,
			sd.capprotect_fd,
			sd.authority_issuer_fd,
		};
		for (int i = 0; i < (int)(sizeof(lockfds)/sizeof(lockfds[0])); i++) {
			if (lockfds[i] < 0)
				continue;
			if (cap_xfer_limit(lockfds[i], CAP_XFER_NONE) == -1 ||
			    cap_clofork_limit(lockfds[i],
			    CAP_CLOFORK_LOCKED) == -1 ||
			    cap_cloexec_limit(lockfds[i],
			    CAP_CLOEXEC_LOCKED) == -1) {
				syslog(LOG_ERR,
				    "failed to confine inherited fd %d: %m",
				    lockfds[i]);
				return (1);
			}
		}
	}

	svc_authority_policy_init();
	if (validate_default_identity() == -1)
		return (1);
	if (switchboard_fd_budget_raise_limit() == -1) {
		syslog(LOG_CRIT,
		    "cannot raise descriptor limit: %m");
		return (1);
	}
	if (switchboard_fd_budget_init() == -1) {
		syslog(LOG_CRIT,
		    "cannot establish descriptor emergency reserve: %m");
		return (1);
	}
	/* Lines: kern.maxproc plus the reserve and every unit's own (5.6.2). */
	(void)switchboard_fd_budget_note_lines(SWITCHBOARD_FD_EMERGENCY_RESERVE +
	    (rlim_t)SWITCHBOARD_MAX_SERVICES * SWITCHBOARD_UNIT_FDS);

	/* Create kqueue early — needed for signal handling during setup. */
	switchboard_kq = kqueue();
	if (switchboard_kq == -1) {
		syslog(LOG_ERR, "kqueue: %m");
		return (1);
	}
	if (cap_xfer_limit(switchboard_kq, CAP_XFER_NONE) == -1 ||
	    cap_clofork_limit(switchboard_kq, CAP_CLOFORK_LOCKED) == -1 ||
	    cap_cloexec_limit(switchboard_kq, CAP_CLOEXEC_LOCKED) == -1) {
		syslog(LOG_ERR, "kqueue confinement: %m");
		return (1);
	}

	/* Expire abandoned grants even when no new authentication occurs. */
	EV_SET(&kev, AUTHORITY_TIMER_IDENT, EVFILT_TIMER, EV_ADD,
	    NOTE_SECONDS, 1, NULL);
	if (kevent(switchboard_kq, &kev, 1, NULL, 0, NULL) == -1) {
		syslog(LOG_ERR, "authority maintenance timer: %m");
		return (1);
	}

	/*
	 * Register Capsule channel for read: EV_EOF means Capsule exited, and a
	 * queued message outside an RPC is unexpected and dropped.
	 */
	EV_SET(&kev, sd.capsule_channel_fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
	if (kevent(switchboard_kq, &kev, 1, NULL, 0, NULL) == -1) {
		syslog(LOG_ERR, "kevent channel: %m");
		return (1);
	}

	/* Register signals. */
	/* A client that closes early must produce EPIPE, not kill the manager. */
	(void)signal(SIGPIPE, SIG_IGN);
	add_signal_event(switchboard_kq, SIGTERM);
	add_signal_event(switchboard_kq, SIGINT);
	add_signal_event(switchboard_kq, SIGHUP);

	/* Initialize bundle registry (scan /Capabilities/System + /Capabilities). */
	if (bundle_registry_init() == -1) {
		syslog(LOG_CRIT, "bundle registry init failed — aborting");
		return (1);
	}

	if (svc_authority_applications_sync() == -1) {
		syslog(LOG_CRIT, "application catalogue init failed — aborting");
		return (1);
	}

	/*
	 * Apply the shield only after setup, but before READY or launching any
	 * service.  Ambient signal paths are blocked, including SIGKILL and
	 * SIGCONT.  Capsule retains control through the procdesc returned by
	 * pdfork(2); pdkill(2) is explicit capability authority and deliberately
	 * bypasses the ambient credential/MAC signal path.
	 *
	 * CP_SF_VISIBLE remains omitted because syslog delivery may require
	 * process visibility.  Visibility is not authority to modify switchboard.
	 */
	if (sd.capprotect_fd < 0) {
		syslog(LOG_CRIT, "capprotect descriptor not delegated");
		return (1);
	} else {
		struct cp_request cp_req;
		size_t reply_length, reply_nfds;

		memset(&cp_req, 0, sizeof(cp_req));
		cp_req.op = CP_OP_SHIELD;
		/*
		 * CP_SF_CORE stays off: Capsule reboots the system when this
		 * process dies after boot, and its core, root's alone in
		 * /var/crash, is how the cause is found (owner, 2026-11-25).
		 */
		cp_req.flags = CP_SF_PTRACE | CP_SF_SIGNAL | CP_SF_WAIT |
		    CP_SF_SIGKILL | CP_SF_SIGCONT | CP_SF_SCHED |
		    CP_SF_KTRACE;
		/*
		 * Test harnesses need to induce a manager crash to prove
		 * supervisor loss is observable; the shield otherwise denies
		 * ambient SIGKILL by design.  Only on a test kernel, as for
		 * Capsule's switchboard_test_no_sigkill.
		 */
		if (switchboard_test_kernel &&
		    getenv("SWITCHBOARD_TEST_SHIELD_NO_SIGKILL") != NULL) {
			syslog(LOG_WARNING, "TEST MODE: shield without SIGKILL "
			    "(SWITCHBOARD_TEST_SHIELD_NO_SIGKILL)");
			cp_req.flags &= ~CP_SF_SIGKILL;
		}

		reply_length = 0;
		reply_nfds = 0;
		if (capability_kernel_call(sd.capprotect_fd, &cp_req,
		    sizeof(cp_req), NULL, 0, NULL, &reply_length, NULL,
		    &reply_nfds) == -1) {
			syslog(LOG_CRIT, "capprotect shield: %m");
			return (1);
		}
		syslog(LOG_INFO, "capprotect shield active");
	}

	sd.running = true;
	syslog(LOG_INFO, "switchboard started, %u bundles registered",
	    bundle_registry_count());
	{
		char bid[40];

		/*
		 * The boot id and root coalition id let an audit reader scope
		 * every coalition= / responsible= that follows to this boot.
		 */
		switchboard_audit(AUE_SWITCHBOARD_START, getuid(), 0,
		    "switchboard started, %u bundles registered boot=%s "
		    "root_coalition=%ju", bundle_registry_count(),
		    svc_boot_id(bid, sizeof(bid)),
		    (uintmax_t)sd.root_coalition_id);
	}

	/*
	 * Serve the system listener before any unit starts, bound to the
	 * kernel's system route by the boot's SwitchBoard (startup.c).  A boot
	 * SwitchBoard that cannot bind it would leave every program's lookup
	 * waiting on an unbound route: it refuses the boot, as for its other
	 * start-up failures (capsule(8) enters single-user).
	 */
	if (startup_system_route(switchboard_kq) == -1)
		return (1);

	/* Launch system services (tier-based parallel). */
	if (startup_launch_system(switchboard_kq) != 0) {
		syslog(LOG_ERR, "startup: system service launch failed");
		/* Continue running — on-demand and reload can still work. */
	}
	if (!sd.running)
		goto shutdown;

	/*
	 * Arm timer and path activation sources (Phase 5).  These create demand
	 * for their units; a purely timer/path-activated unit gets its stopped
	 * runtime slot here, since startup only launches boot units.
	 */
	(void)activation_register_all(switchboard_kq);
	/* Watch the install roots so pkg install/remove loads/unloads units. */
	registry_watch_arm(switchboard_kq);

	/*
	 * Control is served entirely over the capability discovery plane: an
	 * admin login mints a system.switchboard / system.lifecycle channel via
	 * naming_lookup, and switchboard adopts the provider end with
	 * sctl_adopt_channel().  There is no control socket to bind.
	 */

	/*
	 * Boot has converged: /etc/rc ran and native services were launched.
	 * Tell PID 1 through the per-instance authenticated channel, rather
	 * than a pathname which a persistent root can carry across reboots.
	 * Individual service failures do not block convergence; only switchboard
	 * never reaching this point (crash or wedge) triggers PID 1 recovery.
	 */
	/*
	 * /etc/rc has mounted /var: from here on a core lands with the
	 * system's crash dumps, in savecore(8)'s default directory
	 * (kern.corefile is relative by default).  What this process starts
	 * keeps beginning in the directory it started in (/ under Capsule):
	 * sb_launch_cwd_fd, used by execute.c and nss_child.c.
	 */
	sb_launch_cwd_fd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (sb_launch_cwd_fd == -1)
		syslog(LOG_WARNING, "open .: %m; staying here, a core would "
		    "land in it");
	else if (chdir("/var/crash") == -1) {
		syslog(LOG_WARNING, "chdir /var/crash: %m; a core would land "
		    "in the start directory");
		(void)close(sb_launch_cwd_fd);
		sb_launch_cwd_fd = -1;
	}
	if (capsule_send_ready(sd.capsule_channel_fd) != 0) {
		syslog(LOG_ERR, "failed to send convergence READY to capsule");
		return (1);
	}

	event_loop();

shutdown:

	/* Graceful shutdown: ensure services are stopping.  The signal and
	 * Capsule-loss paths have already called supervisor_stop(). */
	if (!sd.shutting_down) {
		sd.shutting_down = true;
		supervisor_stop(switchboard_kq);
	}
	SWITCHBOARD_PROBE_SHUTDOWN_START(sd.nservices);
	{
		struct kevent sevent;
		struct timespec drain_start;
		int sn;

		clock_gettime(CLOCK_MONOTONIC, &drain_start);

		/*
		 * Wait for every unit to stop.  Each stop carries its own
		 * deadline: the stop-kill timer after the unit's stop_timeout,
		 * then the cleanup deadline for its coalition.  So the drain
		 * needs no bound of its own.
		 */
		while (!supervisor_is_stopped()) {
			sn = kevent(switchboard_kq, NULL, 0, &sevent, 1, NULL);
			if (sn == -1) {
				if (errno == EINTR)
					continue;
				syslog(LOG_ERR, "shutdown: kevent: %m");
				break;
			}
			if (sn == 1) {
				switchboard_dispatch_event(&sevent);
				svc_reclaim_publish_if_dirty();
			}
		}
		{
			struct timespec now;
			uint64_t dur __unused;

			clock_gettime(CLOCK_MONOTONIC, &now);
			dur = (uint64_t)(now.tv_sec - drain_start.tv_sec) *
			    1000000000ULL +
			    (uint64_t)(now.tv_nsec - drain_start.tv_nsec);
			SWITCHBOARD_PROBE_SHUTDOWN_DONE(dur);
		}
	}
	on_demand_teardown(switchboard_kq);
	domain_channel_teardown();
	supervisor_teardown_state();
	bundle_registry_teardown();
	sctl_teardown();
	switchboard_fd_budget_fini();

	syslog(LOG_INFO, "switchboard exiting");
	close(switchboard_kq);
	return (0);
}
