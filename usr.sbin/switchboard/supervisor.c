/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Service lifecycle supervisor for switchboard.
 *
 * Core lifecycle: startup, process-descriptor events, restart
 * backoff, graceful stop, and orderly shutdown.  All operations
 * integrate with the main kqueue loop.
 *
 * Hot-reload logic lives in reload.c; service channel protocol
 * dispatch lives in svc_proto.c.
 */

#include <sys/types.h>
#include <sys/param.h>
#include <sys/event.h>
#include <sys/procdesc.h>
#include <sys/wait.h>

#include <dev/mac_capability/mac_capability_ioctl.h>

#include <capability.h>
#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include "switchboard.h"
#include "switchboard_audit.h"
#include "switchboard_probes.h"
#include "switchboard_svc_proto.h"

/* Restart backoff parameters. */
#define	RESTART_MIN_UPTIME_SEC	5	/* rapid restart threshold */
#define	RESTART_MAX_DELAY_SEC	30
#define	RESTART_RESET_SEC	60	/* reset counter after stability */

/* Monotonic counters for unique timer idents.  High bit
 * distinguishes stop timers from restart timers. */
static uintptr_t timer_next_ident = 10000;
#define	STOP_TIMER_BIT	((uintptr_t)1 << (sizeof(uintptr_t) * 8 - 1))
static uintptr_t stop_timer_next_ident = STOP_TIMER_BIT;
/*
 * Idle-shutdown timers carry a distinct high bit so their idents never
 * collide with restart, stop-kill, on-demand, or async-launch timers.  Bit
 * (width-3) is unused by those ranges, so the event loop routes these to
 * supervisor_handle_timer(), which matches them per-service.
 */
#define	IDLE_TIMER_BIT	((uintptr_t)1 << (sizeof(uintptr_t) * 8 - 3))
static uintptr_t idle_timer_next_ident = IDLE_TIMER_BIT;
/*
 * Liveness-watchdog timers carry their own high bit (width-7), distinct from
 * restart (10000+), stop-kill (width-1), idle (width-3), and activation
 * (width-5) idents, so the event loop routes them to supervisor_handle_timer().
 */
#define	WATCHDOG_TIMER_BIT	((uintptr_t)1 << (sizeof(uintptr_t) * 8 - 7))
static uintptr_t watchdog_timer_next_ident = WATCHDOG_TIMER_BIT;
#define CLEANUP_TIMER_BIT ((uintptr_t)1 << (sizeof(uintptr_t) * 8 - 8))
#define CLEANUP_WAIT_SECONDS 30
static uintptr_t cleanup_timer_next_ident = CLEANUP_TIMER_BIT;


/*
 * Close all service fds and reset runtime state.
 */
static void
svc_close_fds(struct svc_runtime *svc)
{
	/* Revoke authority before dropping the process-protection lease. */
	svc_channel_close(svc);
	if (svc->have_protection_lease) {
		close(svc->protection_lease);
		svc->protection_lease = -1;
		svc->have_protection_lease = false;
	}

	if (svc->pd_fd >= 0 && !svc->cleanup.child_pending) {
		close(svc->pd_fd);
		svc->pd_fd = -1;
	}
	if (svc->coalition_fd >= 0) {
		close(svc->coalition_fd);
		svc->coalition_fd = -1;
	}

}

/*
 * Release claims for this service's capabilities.  Sends all
 * release messages in a burst, then waits on the Capsule channel for
 * their replies (Capsule's death ends the wait).
 * Capsule returns EPERM for manifest claims (harmless) and
 * decrements the refcount for dynamic ones.
 */
static void
svc_release_dynamic_claims(struct svc_runtime *svc)
{

	capsule_release_manifest(sd.capsule_channel_fd, &svc->manifest);
}

/*
 * Schedule a delayed restart via EVFILT_TIMER on the kqueue.
 */
void
schedule_restart(struct svc_runtime *svc, int kq)
{
	struct kevent kev;
	unsigned delay;

	delay = svc->restart_count * 2;
	if (delay < 1)
		delay = 1;
	if (delay > RESTART_MAX_DELAY_SEC)
		delay = RESTART_MAX_DELAY_SEC;
	if (delay < svc->manifest.throttle_interval)
		delay = svc->manifest.throttle_interval;

	syslog(LOG_INFO, "service %s: scheduling restart in %us",
	    svc->manifest.label, delay);
	SWITCHBOARD_PROBE_SVC_RESTART(svc->manifest.label, svc->restart_count);

	svc->timer_ident = timer_next_ident++;
	EV_SET(&kev, svc->timer_ident, EVFILT_TIMER,
	    EV_ADD | EV_ONESHOT, NOTE_SECONDS, delay, svc);

	if (kevent(kq, &kev, 1, NULL, 0, NULL) == -1)
		syslog(LOG_ERR, "service %s: kevent timer: %m",
		    svc->manifest.label);
	else {
		svc->restart_pending = true;
		SWITCHBOARD_PROBE_TIMEOUT_ARM(svc->manifest.label,
		    "restart", delay);
	}
}

/*
 * Restart a service now, but tolerate an exec-time failure.  A plain svc_exec()
 * that fails (fd-budget denial, calloc ENOMEM, a transient mint failure) leaves
 * the unit STOPPED with no timer armed, and since the process never started
 * there is no NOTE_EXIT to retrigger recovery — the daemon wedges silently until
 * some unrelated lookup or reload happens to relaunch it.  Count the failure
 * against the circuit breaker (so a permanently-broken exec is eventually
 * disabled instead of spinning) and otherwise arm a backoff retry, matching the
 * fail-soft/retry behaviour of the death path.
 *
 * A unit that another path has already started (it is no longer STOPPED, or
 * an asynchronous launch is in flight) needs no restart.  svc_exec() refuses
 * it, but that refusal is not an exec failure: counting it would disable a
 * running unit and mark it STOPPED behind its back.  While the unit's
 * previous coalition is still being torn down (the unit is STOPPING then)
 * the restart is not counted, or a slow teardown could disable a unit that
 * was never exec'd; it waits for that cleanup to complete, which resumes it
 * (supervisor_finish_native_exit()).  Every failed exec is counted and
 * retried after the backoff delay (schedule_restart()), whether it failed
 * before or after its fork; a failure after the fork leaves a cleanup
 * behind, which the retry then waits for as above.
 */
static void
svc_restart_now(struct svc_runtime *svc, int kq)
{

	if (sd.shutting_down)
		return;
	if (svc->cleanup.pending) {
		syslog(LOG_INFO, "service %s: previous instance still being "
		    "cleaned up; restart postponed until it completes",
		    svc->manifest.label);
		svc->cleanup.restart = true;
		return;
	}
	if (svc->state != SVC_STATE_STOPPED || svc->launch != NULL) {
		syslog(LOG_INFO, "service %s: already started (state %d); "
		    "restart dropped", svc->manifest.label, svc->state);
		return;
	}
	if (svc_exec(svc, kq) != -1)
		return;
	supervisor_exec_failed(svc, kq);
}

/*
 * Count a failed exec against the circuit breaker: disable the unit at
 * max_failures, otherwise retry it after the backoff delay.
 */
void
supervisor_exec_failed(struct svc_runtime *svc, int kq)
{

	if (++svc->restart_count >= svc->manifest.max_failures) {
		syslog(LOG_CRIT, "service %s: exec failed %u times, disabling",
		    svc->manifest.label, svc->restart_count);
		SWITCHBOARD_PROBE_SVC_DISABLED(svc->manifest.label,
		    svc->restart_count);
		svc->state = SVC_STATE_STOPPED;
		svc->disabled = true;
		on_demand_restart_check(svc->manifest.label, svc->owner_uid,
		    svc->dq_gid, kq);
		return;
	}
	syslog(LOG_WARNING, "service %s: exec failed (%u), scheduling retry",
	    svc->manifest.label, svc->restart_count);
	schedule_restart(svc, kq);
}

void
svc_cancel_restart(struct svc_runtime *svc, int kq)
{
	struct kevent kev;

	if (!svc->restart_pending || svc->timer_ident == 0)
		return;
	EV_SET(&kev, svc->timer_ident, EVFILT_TIMER, EV_DELETE, 0, 0, NULL);
	(void)kevent(kq, &kev, 1, NULL, 0, NULL);
	svc->restart_pending = false;
	svc->timer_ident = 0;
}

/*
 * Cancel a pending provider idle-shutdown timer.  No-op if none is armed.
 */
void
cancel_idle_timer(struct svc_runtime *svc, int kq)
{
	struct kevent kev;

	if (svc->idle_timer_ident == 0)
		return;
	EV_SET(&kev, svc->idle_timer_ident, EVFILT_TIMER, EV_DELETE, 0, 0, NULL);
	(void)kevent(kq, &kev, 1, NULL, 0, NULL);
	svc->idle_timer_ident = 0;
}

/*
 * Arm (or re-arm) the provider idle-shutdown timer for svc->idle_timeout_sec.
 * Re-arming resets the countdown.  No-op when no idle timeout is requested.
 */
void
arm_idle_timer(struct svc_runtime *svc, int kq)
{
	struct kevent kev;

	if (svc->idle_timeout_sec == 0)
		return;
	if (svc->idle_timeout_sec > SVC_IDLE_MAX_SECONDS) {
		syslog(LOG_ERR, "service %s: idle timeout exceeds limit",
		    svc->manifest.label);
		return;
	}
	cancel_idle_timer(svc, kq);
	svc->idle_timer_ident = idle_timer_next_ident++;
	EV_SET(&kev, svc->idle_timer_ident, EVFILT_TIMER,
	    EV_ADD | EV_ONESHOT, 0, (intptr_t)svc->idle_timeout_sec * 1000,
	    svc);
	if (kevent(kq, &kev, 1, NULL, 0, NULL) == -1) {
		syslog(LOG_ERR, "service %s: idle timer: %m",
		    svc->manifest.label);
		svc->idle_timer_ident = 0;
	} else
		SWITCHBOARD_PROBE_TIMEOUT_ARM(svc->manifest.label, "idle",
		    svc->idle_timeout_sec);
}

/*
 * Cancel a pending liveness-watchdog timer.  No-op when none is armed.
 */
void
cancel_watchdog_timer(struct svc_runtime *svc, int kq)
{
	struct kevent kev;

	if (svc->watchdog_timer_ident == 0)
		return;
	EV_SET(&kev, svc->watchdog_timer_ident, EVFILT_TIMER, EV_DELETE,
	    0, 0, NULL);
	(void)kevent(kq, &kev, 1, NULL, 0, NULL);
	svc->watchdog_timer_ident = 0;
}

/*
 * Arm (or re-arm) the liveness watchdog for manifest.watchdog_interval seconds.
 * Called when the unit reaches RUNNING and on every SVC_OP_HEARTBEAT; re-arming
 * resets the countdown.  No-op when the manifest declares no watchdog.
 */
void
arm_watchdog_timer(struct svc_runtime *svc, int kq)
{
	struct kevent kev;

	if (svc->manifest.watchdog_interval == 0)
		return;
	cancel_watchdog_timer(svc, kq);
	svc->watchdog_timer_ident = watchdog_timer_next_ident++;
	EV_SET(&kev, svc->watchdog_timer_ident, EVFILT_TIMER,
	    EV_ADD | EV_ONESHOT, NOTE_SECONDS,
	    svc->manifest.watchdog_interval, svc);
	if (kevent(kq, &kev, 1, NULL, 0, NULL) == -1) {
		syslog(LOG_ERR, "service %s: watchdog timer: %m",
		    svc->manifest.label);
		svc->watchdog_timer_ident = 0;
	} else
		SWITCHBOARD_PROBE_TIMEOUT_ARM(svc->manifest.label, "watchdog",
		    svc->manifest.watchdog_interval);
}

static void
schedule_stop_kill(struct svc_runtime *svc, int kq)
{
	struct kevent kev;

	svc->stop_timer_ident = stop_timer_next_ident++;
	EV_SET(&kev, svc->stop_timer_ident, EVFILT_TIMER,
	    EV_ADD | EV_ONESHOT, NOTE_SECONDS,
	    svc->manifest.stop_timeout, svc);

	if (kevent(kq, &kev, 1, NULL, 0, NULL) == -1)
		syslog(LOG_ERR, "service %s: stop timer: %m",
		    svc->manifest.label);
	else {
		svc->stop_kill_pending = true;
		SWITCHBOARD_PROBE_TIMEOUT_ARM(svc->manifest.label,
		    "stop-kill", (unsigned)svc->manifest.stop_timeout);
	}
}

static void
cancel_stop_timer(struct svc_runtime *svc)
{
	struct kevent kev;

	if (!svc->stop_kill_pending || svc->stop_timer_ident == 0)
		return;

	EV_SET(&kev, svc->stop_timer_ident, EVFILT_TIMER, EV_DELETE,
	    0, 0, NULL);
	(void)kevent(switchboard_kq, &kev, 1, NULL, 0, NULL);
	svc->stop_kill_pending = false;
	svc->stop_timer_ident = 0;
}

/* Drop every per-unit timer registered with this unit's address. */
void
supervisor_disarm_timers(struct svc_runtime *svc, int kq)
{

	svc_cancel_restart(svc, kq);
	cancel_stop_timer(svc);
	cancel_idle_timer(svc, kq);
	cancel_watchdog_timer(svc, kq);
}

/*
 * Post-STOPPED handling shared by every way an RC unit reaches STOPPED (a
 * clean onestop exit, an onestop launch failure, or the onestop backstop
 * timer): honour a pending remove (shutdown / switchboardctl remove) and a pending
 * reload (swap the manifest and re-exec).  A switchboardctl restart is driven
 * client-side — it stops, then retries start once the unit is STOPPED — so no
 * server-side restart_pending handling is needed here.  svc is left STOPPED on
 * entry; callers must have cleared rc_stopping and released the descriptor.
 */
static void
supervisor_rc_post_stop(struct svc_runtime *svc)
{

	if (svc->remove_pending) {
		svc_remove(svc);
		return;
	}
	if (svc->reload_pending) {
		svc->manifest = svc->pending_manifest;
		svc_slot_apply_bundle_policy(svc, svc->bundle_idx);
		memset(&svc->pending_manifest, 0, sizeof(svc->pending_manifest));
		svc->reload_pending = false;
		svc->restart_count = 0;
		if (svc_exec(svc, switchboard_kq) == -1)
			syslog(LOG_ERR, "service %s: reload re-exec failed; "
			    "left stopped", svc->manifest.label);
	}
}

/*
 * NOTE_EXIT handling for RC and ONESHOT units.  The process that exited is
 * the start (or stop) command, not a supervised daemon: an rc daemon
 * daemonizes and reparents to init, so switchboard tracks only the command's
 * result.  exit 0 => the unit started (RC -> RUNNING) or the task
 * completed (ONESHOT -> DONE); a stop command completing => STOPPED.  None
 * of the native teardown (naming, dynamic claims, on-demand, channel and
 * coalition fds) applies — these units have none of that.
 *
 * An RC unit running its "onestop" command is flagged by svc->rc_stopping;
 * that flag, not the unit state, is what tells this exit apart from an
 * onestart exit, and it drives the transition to STOPPED plus the shared
 * post-stop handling.
 */
static void
supervisor_command_exited(struct svc_runtime *svc, int exit_status)
{
	bool ok, was_stopping, rc_stopping;

	ok = WIFEXITED(exit_status) && WEXITSTATUS(exit_status) == 0;
	rc_stopping = svc->rc_stopping;
	was_stopping = (svc->state == SVC_STATE_STOPPING);

	cancel_stop_timer(svc);
	if (svc->pd_fd >= 0) {
		(void)close(svc->pd_fd);	/* EVFILT_PROCDESC auto-removed */
		svc->pd_fd = -1;
	}
	svc->pid = 0;
	/* The command is gone: its unit's activation sources may fire again. */
	activation_source_resume(svc, switchboard_kq);

	if (svc->rc_enable_probe) {
		/*
		 * "service <label> enabled" for a unit with a lasting grant:
		 * exit 0 starts it under the grant; otherwise rc.conf does not
		 * enable it and it stays stopped (not a launch failure).
		 */
		svc->rc_enable_probe = false;
		svc->state = SVC_STATE_STOPPED;
		if (!ok) {
			syslog(LOG_INFO, "rc unit %s: not enabled in rc.conf; "
			    "not started", svc->manifest.label);
			return;
		}
		if (svc_exec_rc_grant_start(svc, switchboard_kq) == -1)
			syslog(LOG_ERR, "rc unit %s: cannot launch onerestart: %m",
			    svc->manifest.label);
		return;
	}

	if (svc->rc_checking) {
		/*
		 * The initial onestatus probe makes rc adoption idempotent across
		 * upgraded images and explicit <label>_enable=YES overrides.  Exit
		 * zero means /etc/rc already started it; otherwise perform the real
		 * onestart now.  A negative probe is not a launch failure.
		 */
		svc->rc_checking = false;
		if (ok) {
			svc->state = SVC_STATE_RUNNING;
			syslog(LOG_INFO, "rc unit %s: adopted existing instance",
			    svc->manifest.label);
			return;
		}
		svc->state = SVC_STATE_STOPPED;
		if (svc_exec_rc_start(svc, switchboard_kq) == -1)
			syslog(LOG_ERR, "rc unit %s: cannot launch onestart: %m",
			    svc->manifest.label);
		return;
	}

	if (rc_stopping) {
		/* The "service <label> onestop" command completed. */
		svc->rc_stopping = false;
		svc->state = SVC_STATE_STOPPED;
		if (ok)
			syslog(LOG_INFO, "rc unit %s: stopped",
			    svc->manifest.label);
		else
			syslog(LOG_WARNING, "rc unit %s: onestop failed "
			    "(status %#x); forcing stopped",
			    svc->manifest.label, exit_status);
		supervisor_rc_post_stop(svc);
		return;
	}

	if (was_stopping) {
		svc->state = SVC_STATE_STOPPED;
		syslog(LOG_INFO, "unit %s: stopped", svc->manifest.label);
		return;
	}
	if (svc->kind == SVC_KIND_ONESHOT) {
		svc->state = ok ? SVC_STATE_DONE : SVC_STATE_STOPPED;
		if (ok)
			syslog(LOG_INFO, "oneshot %s: complete",
			    svc->manifest.label);
		else
			syslog(LOG_ERR, "oneshot %s: failed (status %#x)",
			    svc->manifest.label, exit_status);
		return;
	}
	/* RC */
	svc->state = ok ? SVC_STATE_RUNNING : SVC_STATE_STOPPED;
	if (ok)
		syslog(LOG_INFO, "rc unit %s: started", svc->manifest.label);
	else
		syslog(LOG_ERR, "rc unit %s: onestart failed (status %#x)",
		    svc->manifest.label, exit_status);
}

/* Whether the unit's restart policy restarts it after this exit status. */
static bool
supervisor_policy_restarts(const struct svc_runtime *svc, int exit_status)
{

	switch (svc->manifest.restart) {
	case SVC_RESTART_NEVER:
		return (false);
	case SVC_RESTART_ON_FAILURE:
		return (!WIFEXITED(exit_status) || WEXITSTATUS(exit_status) != 0);
	case SVC_RESTART_ON_CRASH:
		return (WIFSIGNALED(exit_status));
	case SVC_RESTART_ALWAYS:
	default:
		return (true);
	}
}

static void supervisor_native_exit_policy(struct svc_runtime *, int, bool,
    bool, bool, time_t);

/*
 * Complete native exit policy after resource teardown, then answer the
 * on-demand waiters kept for a restart (on_demand_provider_exited()) when the
 * policy brought none (on_demand_restart_check()).  The identity is copied
 * first because the policy may remove the unit.
 */
static void
supervisor_finish_native_exit(struct svc_runtime *svc, int exit_status,
    bool was_stopping, bool reload_pending, bool remove_pending,
    time_t uptime_sec)
{
	char label[SWITCHBOARD_LABEL_MAX];
	uint64_t dq_gid;
	uid_t owner_uid;

	strlcpy(label, svc->manifest.label, sizeof(label));
	owner_uid = svc->owner_uid;
	dq_gid = svc->dq_gid;
	supervisor_native_exit_policy(svc, exit_status, was_stopping,
	    reload_pending, remove_pending, uptime_sec);
	on_demand_restart_check(label, owner_uid, dq_gid, switchboard_kq);
}

/*
 * Complete native exit policy after resource teardown. Keep one continuation
 * for removal, reload, idle reactivation, and crash restart decisions so an
 * asynchronous cleanup wait can resume here without duplicating policy.
 * The caller supplies exit-time status and uptime with current stop/reload intent.
 */
static void
supervisor_native_exit_policy(struct svc_runtime *svc, int exit_status,
    bool was_stopping, bool reload_pending, bool remove_pending,
    time_t uptime_sec)
{
	char iname[SVC_INSTANCE_NAME_MAX];
	bool resume;

	/* A restart that found this cleanup pending runs now. */
	resume = svc->cleanup.restart;
	svc->cleanup.restart = false;
	svc_run_container_release(svc);
	(void)svc_instance_name(svc, iname, sizeof(iname));
	svc->state = SVC_STATE_STOPPED;
	activation_source_resume(svc, switchboard_kq);
	/*
	 * The exit itself was logged when the process went away, possibly
	 * long before its coalition's cleanup let the unit leave STOPPING.
	 * This is the line a log reader waits on to see the unit stopped:
	 * every native exit logs it, at the state change, before any restart
	 * decision below.
	 */
	syslog(LOG_INFO, "service %s: stopped", iname);

	if (was_stopping && remove_pending) {
		svc_remove(svc);
		return;
	}
	/*
	 * A keyed helper instance (dq-supervision-follows-responsibility.md
	 * F-3.7) ends with its process: never restarted by policy, kept for
	 * idle relaunch or re-executed on reload.  The next request of a
	 * requester with that key launches a fresh instance attributed to
	 * that request's sender.
	 */
	if (svc->dq_gid != 0) {
		svc_remove(svc);
		return;
	}

	if (was_stopping && reload_pending) {
		svc->manifest = svc->pending_manifest;
		svc_slot_apply_bundle_policy(svc, svc->bundle_idx);
		memset(&svc->pending_manifest, 0,
		    sizeof(svc->pending_manifest));
		svc->reload_pending = false;
		svc->restart_count = 0;
		if (svc_exec(svc, switchboard_kq) == -1)
			syslog(LOG_ERR,
			    "service %s: reload re-exec failed; "
			    "left stopped", svc->manifest.label);
		return;
	}

	/*
	 * Idle stop: the provider was gracefully stopped because it went
	 * idle.  Keep the runtime slot, its manifest, and its bundle
	 * origin so the next lookup relaunches it on demand.  Reset the
	 * slot to the same fresh, relaunchable state an on-demand launch
	 * starts from: every name_state[] entry returns to
	 * SVC_NAME_UNCLAIMED (via svc_runtime_init_fds) so the relaunched
	 * process re-claims each provides[] name from scratch.  The
	 * published names were already dropped by naming_remove_owner()
	 * above, so a lookup now misses and triggers on_demand relaunch.
	 */
	if (svc->idle_stop_pending) {
		int saved_listen[SWITCHBOARD_MAX_ACTIVATION_SOCKETS];
		unsigned saved_nlisten;
		int saved_path_fd, saved_queue_fd;
		uintptr_t saved_mount_ident;

		/*
		 * Activation sources (socket listeners, path watch, queue
		 * directory, mount watch) OUTLIVE the unit's stop cycles —
		 * they must keep firing to re-activate it on demand.
		 * svc_runtime_init_fds() would reset them all to -1/0
		 * WITHOUT closing the fds or removing their kevents (leaking
		 * the listener/queue fd and orphaning a level-triggered
		 * registration).  Snapshot and restore ALL of them across the
		 * fresh-slot reset — the queue fd and mount ident were
		 * previously dropped here, so after the first idle stop a
		 * queue_directory/on_mount unit leaked its fd and its
		 * activation went permanently dead.
		 */
		memcpy(saved_listen, svc->activation_listen_fds,
		    sizeof(saved_listen));
		saved_nlisten = svc->nactivation_listen;
		saved_path_fd = svc->activation_path_fd;
		saved_queue_fd = svc->activation_queue_fd;
		saved_mount_ident = svc->activation_mount_ident;

		svc->pid = 0;
		svc->launch_id = 0;
		svc->quiesce_pending = false;
		svc->restart_count = 0;
		svc->idle_stop_pending = false;
		svc->idle_timeout_sec = 0;
		svc_runtime_init_fds(svc);
		memcpy(svc->activation_listen_fds, saved_listen,
		    sizeof(saved_listen));
		svc->nactivation_listen = saved_nlisten;
		svc->activation_path_fd = saved_path_fd;
		svc->activation_queue_fd = saved_queue_fd;
		svc->activation_mount_ident = saved_mount_ident;
		svc->state = SVC_STATE_STOPPED;
		syslog(LOG_INFO, "service %s: stopped for idle; "
		    "reservations kept for on-demand relaunch",
		    svc->manifest.label);
		return;
	}

	/*
	 * No restart if we asked it to stop, unless a restart was waiting for
	 * this cleanup (a failed launch's teardown, for one).
	 */
	if (was_stopping) {
		if (resume) {
			syslog(LOG_INFO, "service %s: cleanup complete, "
			    "running the postponed restart",
			    svc->manifest.label);
			svc_restart_now(svc, switchboard_kq);
		}
		return;
	}

	if (!supervisor_policy_restarts(svc, exit_status))
		return;

	svc->restart_count++;

	/* Reset counter if the service ran for a while. */
	if (uptime_sec >= RESTART_RESET_SEC)
		svc->restart_count = 1;

	/* Circuit breaker: disable service after too many failures. */
	if (svc->restart_count >= svc->manifest.max_failures) {
		syslog(LOG_CRIT, "service %s: failed %u times, "
		    "disabling", svc->manifest.label,
		    svc->restart_count);
		SWITCHBOARD_PROBE_SVC_DISABLED(svc->manifest.label,
		    svc->restart_count);
		svc->state = SVC_STATE_STOPPED;
		svc->disabled = true;
		return;
	}

	/* Backoff if it died too fast. */
	if (uptime_sec < (time_t)(svc->manifest.throttle_interval != 0 ?
	    svc->manifest.throttle_interval : RESTART_MIN_UPTIME_SEC)) {
		schedule_restart(svc, switchboard_kq);
	} else {
		syslog(LOG_INFO, "service %s: restarting "
		    "(count %u)", svc->manifest.label,
		    svc->restart_count);
		svc_restart_now(svc, switchboard_kq);
	}
}

/* Register the cleanup watches: child exit, coalition, deadline. */
static int
supervisor_cleanup_arm(struct svc_runtime *svc, int kq)
{
	struct kevent event;
	int error = 0;

	if (svc->cleanup.child_pending && svc->pd_fd >= 0) {
		EV_SET(&event, svc->pd_fd, EVFILT_PROCDESC, EV_ADD,
		    NOTE_EXIT, 0, svc);
		if (kevent(kq, &event, 1, NULL, 0, NULL) == -1)
			error = errno;
	}
	if (svc->cleanup.fd >= 0) {
		EV_SET(&event, svc->cleanup.fd, EVFILT_READ, EV_ADD, 0, 0, svc);
		if (kevent(kq, &event, 1, NULL, 0, NULL) == -1)
			error = errno;
	}
	if (svc->cleanup.timer_ident != 0) {
		EV_SET(&event, svc->cleanup.timer_ident, EVFILT_TIMER,
		    EV_ADD | EV_ONESHOT, NOTE_SECONDS, CLEANUP_WAIT_SECONDS,
		    svc);
		if (kevent(kq, &event, 1, NULL, 0, NULL) == -1 && error == 0)
			error = errno;
	}
	if (error != 0) {
		svc->cleanup.error = error;
		errno = error;
		return (-1);
	}
	return (0);
}

static void
supervisor_cleanup_disarm(struct svc_runtime *svc)
{
	struct kevent event;

	if (svc->cleanup.fd >= 0) {
		close(svc->cleanup.fd);
		svc->cleanup.fd = -1;
	}
	if (svc->cleanup.timer_ident != 0) {
		EV_SET(&event, svc->cleanup.timer_ident, EVFILT_TIMER,
		    EV_DELETE, 0, 0, NULL);
		(void)kevent(switchboard_kq, &event, 1, NULL, 0, NULL);
		svc->cleanup.timer_ident = 0;
	}
}

/* Returns true if finalization ran (and may have removed/moved this slot). */
static bool
supervisor_cleanup_progress(struct svc_runtime *svc)
{
	struct capability_coalition_status state = { 0 };
	int error;

	if (svc->cleanup.coalition_complete)
		state.phase = CAPABILITY_COALITION_COMPLETE;
	else if (svc->cleanup.fd < 0)
		return (false);
	if (!svc->cleanup.coalition_complete &&
	    capability_coalition_status(svc->cleanup.fd, &state) == -1)
		error = errno;
	else if (state.phase == CAPABILITY_COALITION_COMPLETE) {
		svc->cleanup.coalition_complete = true;
		if (svc->cleanup.child_pending) {
			/* Terminal notification is level-triggered; consume its fd. */
			if (svc->cleanup.fd >= 0)
				close(svc->cleanup.fd);
			svc->cleanup.fd = -1;
			return (false);
		}
		supervisor_cleanup_disarm(svc);
		svc->cleanup.pending = false;
		svc->cleanup.error = 0;
		supervisor_finish_native_exit(svc, svc->cleanup.exit_status,
		    svc->cleanup.was_stopping || svc->reload_pending || svc->remove_pending,
		    svc->reload_pending, svc->remove_pending, svc->cleanup.uptime_sec);
		return (true);
	} else if (state.phase == CAPABILITY_COALITION_DRAINING ||
	    state.phase == CAPABILITY_COALITION_ACTIVE)
		return (false);
	else
		error = state.cleanup_error != 0 ? state.cleanup_error : EBUSY;
	svc->cleanup.error = error;
	svc->cleanup.restart = false;
	syslog(LOG_ERR, "service %s: cleanup failed: %s; the unit stays down "
	    "until an operator starts it", svc->manifest.label, strerror(error));
	supervisor_cleanup_disarm(svc);
	on_demand_restart_check(svc->manifest.label, svc->owner_uid,
	    svc->dq_gid, switchboard_kq);
	return (false);
}

/*
 * An operator starts a unit whose cleanup failed (svc_cleanup_failed()):
 * accept the failure and finish the unit's exit as a completed cleanup
 * would, so a pending removal or reload applies.  The caller has checked
 * that the previous process exited.  Returns true when that finish removed
 * the unit, which the caller must then no longer use.
 */
bool
supervisor_cleanup_acknowledge(struct svc_runtime *svc)
{
	bool removing;

	syslog(LOG_WARNING, "service %s: failed cleanup (%s) accepted by an "
	    "operator", svc->manifest.label, strerror(svc->cleanup.error));
	removing = svc->remove_pending;
	supervisor_cleanup_disarm(svc);
	svc->cleanup.pending = false;
	svc->cleanup.error = 0;
	svc->cleanup.restart = false;
	supervisor_finish_native_exit(svc, svc->cleanup.exit_status, true,
	    svc->reload_pending, removing, svc->cleanup.uptime_sec);
	return (removing);
}

void
supervisor_cleanup_event(struct svc_runtime *svc)
{
	if (svc->cleanup.pending)
		(void)supervisor_cleanup_progress(svc);
}

static void
supervisor_begin_native_cleanup(struct svc_runtime *svc, int exit_status,
    bool was_stopping)
{
	struct timespec now;
	int error;

	/* Zero uptime conservatively selects restart backoff on clock failure. */
	error = clock_gettime(CLOCK_MONOTONIC, &now) == -1 ? errno : 0;
	svc->cleanup.coalition_complete = false;
	svc->cleanup.exit_status = exit_status;
	svc->cleanup.was_stopping = was_stopping;
	svc->cleanup.uptime_sec = error == 0 ?
	    MAX(now.tv_sec - svc->last_start.tv_sec, 0) : 0;
	/* An unconfirmed launch child must never use the legacy exit shortcut. */
	if (svc->coalition_fd < 0 && !svc->cleanup.child_pending) {
		svc_close_fds(svc);
		supervisor_finish_native_exit(svc, exit_status, was_stopping,
		    svc->reload_pending, svc->remove_pending, svc->cleanup.uptime_sec);
		return;
	}
	svc->cleanup.pending = true;
	svc->cleanup.error = 0;
	svc->state = SVC_STATE_STOPPING;
	svc->cleanup.fd = capability_coalition_watch(svc->coalition_fd);
	if (svc->cleanup.fd < 0 && error == 0)
		error = errno;
	if (error == 0)
		svc->cleanup.timer_ident = ++cleanup_timer_next_ident;
	if (supervisor_cleanup_arm(svc, switchboard_kq) == -1 && error == 0)
		error = errno;
	svc_close_fds(svc);
	if (error != 0) {
		svc->cleanup.error = error;
		syslog(LOG_ERR, "service %s: cleanup observation setup: %s",
		    svc->manifest.label, strerror(error));
	}
	(void)supervisor_cleanup_progress(svc);
}

/* Keep the child descriptor until NOTE_EXIT, even if enlistment failed. */
void
supervisor_cleanup_failed_launch(struct svc_runtime *svc)
{

	svc->cleanup.child_pending = svc->pd_fd >= 0;
	on_demand_provider_failed(svc, ECONNRESET, switchboard_kq);
	on_demand_requester_gone(svc, switchboard_kq);
	naming_remove_owner(svc);
	/* Launch failures retain their existing no-automatic-restart policy. */
	supervisor_begin_native_cleanup(svc, 0, true);
}

void
supervisor_handle_procdesc(struct kevent *kev)
{
	struct svc_runtime *svc;

	svc = kev->udata;

	/* A queued exit may outlive the descriptor closed by launch rollback. */
	if (svc->cleanup.pending) {
		if (svc->cleanup.child_pending &&
		    (int)kev->ident == svc->pd_fd && (kev->fflags & NOTE_EXIT)) {
			/* Kernel emits NOTE_EXIT after process_exit_resources. */
			close(svc->pd_fd);
			svc->pd_fd = -1;
			svc->cleanup.child_pending = false;
			(void)supervisor_cleanup_progress(svc);
		}
		return;
	}

	if ((kev->fflags & NOTE_EXEC) &&
	    svc->state == SVC_STATE_STARTING) {
		/*
		 * NOTE_EXEC confirms the child has exec'd.  Capability-mode
		 * entry, observed independently through the process
		 * descriptor, is the authoritative readiness boundary.
		 */
		syslog(LOG_INFO, "service %s: exec confirmed (pid %jd)",
		    svc->manifest.label, (intmax_t)svc->pid);
		SWITCHBOARD_PROBE_SVC_EXEC(svc->manifest.label, svc->pid);
		if (svc->manifest.unix_protocol && (kev->fflags & NOTE_EXIT) == 0) {
			svc->state = SVC_STATE_RUNNING;
			syslog(LOG_INFO, "service %s: UNIX process started",
			    svc->manifest.label);
		}
	}

	if ((kev->fflags & NOTE_CAPMODE) != 0 &&
	    (kev->fflags & NOTE_EXIT) == 0 &&
	    svc->state == SVC_STATE_STARTING) {
		int in_capmode;

		in_capmode = pdincapmode(svc->pd_fd);
		if (in_capmode == 1) {
			svc->state = SVC_STATE_RUNNING;
			syslog(LOG_INFO,
			    "service %s: capability sandbox entered%s",
			    svc->manifest.label,
			    svc->protocol_ready ? ", application ready" :
			    ", application readiness pending");
			SWITCHBOARD_PROBE_SVC_CAPMODE(svc->manifest.label,
			    svc->pid, svc->protocol_ready);
			switchboard_audit(AUE_SWITCHBOARD_SVC_EXEC, getuid(), 0,
			    "svc=%s pid=%jd phase=capmode-ready "
			    "protocol_ready=%d", svc->manifest.label,
			    (intmax_t)svc->pid, svc->protocol_ready);
			/*
			 * The sandbox is live and the provider is expected to
			 * heartbeat; start the liveness watchdog (no-op unless
			 * the manifest declares one).  Arming at capmode entry
			 * — not at first heartbeat — catches a provider that
			 * hangs before its first ping.
			 */
			arm_watchdog_timer(svc, switchboard_kq);
			if (svc->protocol_ready)
				on_demand_check_ready(svc, switchboard_kq);
		} else {
			int error;

			error = in_capmode == -1 ? errno : EPROTO;
			syslog(LOG_ERR,
			    "service %s: unverified NOTE_CAPMODE: %s",
			    svc->manifest.label, strerror(error));
			SWITCHBOARD_PROBE_SVC_CAPMODE(svc->manifest.label,
			    svc->pid, -error);
			switchboard_audit(AUE_SWITCHBOARD_SVC_EXEC, getuid(), error,
			    "svc=%s pid=%jd phase=capmode-ready",
			    svc->manifest.label, (intmax_t)svc->pid);
		}
	}

	if (kev->fflags & NOTE_EXIT) {
		int was_stopping;
		int exit_status;

		exit_status = (int)kev->data;

		if (WIFEXITED(exit_status))
			syslog(LOG_INFO, "service %s: exited status %d "
			    "(pid %jd)", svc->manifest.label,
			    WEXITSTATUS(exit_status),
			    (intmax_t)svc->pid);
		else if (WIFSIGNALED(exit_status))
			syslog(LOG_WARNING, "service %s: killed by signal %d "
			    "(pid %jd)", svc->manifest.label,
			    WTERMSIG(exit_status),
			    (intmax_t)svc->pid);

		SWITCHBOARD_PROBE_SVC_EXIT(svc->manifest.label,
		    svc->pid, exit_status);

		/*
		 * RC/ONESHOT units are judged by their command's exit; they
		 * have no capability-mode daemon to supervise or tear down.
		 */
		if (svc->kind == SVC_KIND_RC ||
		    svc->kind == SVC_KIND_ONESHOT) {
			supervisor_command_exited(svc, exit_status);
			return;
		}

		was_stopping = (svc->state == SVC_STATE_STOPPING);

		cancel_stop_timer(svc);
		/*
		 * The process is gone, so any idle timer armed for it (e.g. a
		 * crash while an idle countdown was pending) is stale and must
		 * be dropped before a restart reuses this slot.
		 */
		cancel_idle_timer(svc, switchboard_kq);
		cancel_watchdog_timer(svc, switchboard_kq);
		/*
		 * Waiters for this provider wait for its restart when one
		 * may come; a stopped, removed, disabled or keyed (F-3.7)
		 * unit, or a policy that does not restart after this exit,
		 * fails them now.  The restart decision is final only after
		 * cleanup (supervisor_finish_native_exit()).
		 */
		on_demand_provider_exited(svc,
		    was_stopping ? ESHUTDOWN : ECONNRESET,
		    !was_stopping && !sd.shutting_down && svc->dq_gid == 0 &&
		    !svc->disabled && !svc->remove_pending &&
		    supervisor_policy_restarts(svc, exit_status),
		    switchboard_kq);
		on_demand_requester_gone(svc, switchboard_kq);
		naming_remove_owner(svc);

		/* Release dynamic claims for this service. */
		svc_release_dynamic_claims(svc);

		supervisor_begin_native_cleanup(svc, exit_status, was_stopping);
	}
}

void
supervisor_handle_timer(struct kevent *kev)
{
	struct svc_runtime *svc;

	svc = kev->udata;

	if (svc->cleanup.pending && kev->ident == svc->cleanup.timer_ident) {
		svc->cleanup.timer_ident = 0;
		if (supervisor_cleanup_progress(svc))
			return;
		if (svc->cleanup.error == 0)
			svc->cleanup.error = ETIMEDOUT;
		syslog(LOG_ERR, "service %s: cleanup deadline reached: %s; "
		    "replacement blocked, runtime retained", svc->manifest.label,
		    strerror(svc->cleanup.error));
		on_demand_restart_check(svc->manifest.label, svc->owner_uid,
		    svc->dq_gid, switchboard_kq);
		return;
	}

	if (svc->stop_kill_pending && kev->ident == svc->stop_timer_ident) {
		svc->stop_kill_pending = false;
		svc->stop_timer_ident = 0;
		SWITCHBOARD_PROBE_TIMEOUT_FIRE(svc->manifest.label, "stop-kill");
		/*
		 * RC-unit backstop: the "onestop" command did not finish in
		 * time.  There is no meaningful process to SIGKILL — switchboard's
		 * descriptor refers to the exited onestart wrapper, and the
		 * daemon reparented to init — so force the unit STOPPED rather
		 * than signal a dead descriptor, then run the shared post-stop
		 * handling.
		 */
		if (svc->rc_stopping) {
			syslog(LOG_WARNING, "rc unit %s: onestop timed out; "
			    "forcing stopped", svc->manifest.label);
			svc->rc_stopping = false;
			if (svc->pd_fd >= 0) {
				(void)close(svc->pd_fd);
				svc->pd_fd = -1;
			}
			svc->pid = 0;
			svc->state = SVC_STATE_STOPPED;
			supervisor_rc_post_stop(svc);
			return;
		}
		syslog(LOG_WARNING, "service %s: stop timeout, "
		    "sending SIGKILL", svc->manifest.label);
		if (svc->coalition_fd >= 0 &&
		    mac_cap_coalition_terminate(svc->coalition_fd) == -1)
			syslog(LOG_WARNING,
			    "service %s: coalition terminate: %m",
			    svc->manifest.label);
		/*
		 * Always SIGKILL the tracked process directly as well: the
		 * coalition sweep can miss a process that already left the
		 * coalition, and a coalition_terminate failure must never leave
		 * a service that ignored SIGTERM still running.
		 */
		if (svc->pd_fd >= 0)
			pdkill(svc->pd_fd, SIGKILL);
		return;
	}

	if (svc->restart_pending && kev->ident == svc->timer_ident) {
		svc->restart_pending = false;
		svc->timer_ident = 0;
		SWITCHBOARD_PROBE_TIMEOUT_FIRE(svc->manifest.label, "restart");
		if (sd.shutting_down) {
			syslog(LOG_INFO, "service %s: restart cancelled "
			    "(shutting down)", svc->manifest.label);
			on_demand_restart_check(svc->manifest.label,
			    svc->owner_uid, svc->dq_gid, switchboard_kq);
			return;
		}
		syslog(LOG_INFO, "service %s: restart timer fired",
		    svc->manifest.label);
		/* Sources a refused launch quieted may create demand again. */
		activation_source_resume(svc, switchboard_kq);
		svc_restart_now(svc, switchboard_kq);
		return;
	}

	if (svc->idle_timer_ident != 0 && kev->ident == svc->idle_timer_ident) {
		svc->idle_timer_ident = 0;
		SWITCHBOARD_PROBE_TIMEOUT_FIRE(svc->manifest.label, "idle");
		/*
		 * Only a still-running provider is idle-stopped.  If it already
		 * left RUNNING for any other reason the expiry is moot.
		 */
		if (svc->state != SVC_STATE_RUNNING)
			return;
		syslog(LOG_INFO, "service %s: idle timeout, stopping "
		    "(reservations kept for on-demand relaunch)",
		    svc->manifest.label);
		svc->idle_stop_pending = true;
		svc_graceful_stop(svc, switchboard_kq);
		return;
	}

	if (svc->watchdog_timer_ident != 0 &&
	    kev->ident == svc->watchdog_timer_ident) {
		svc->watchdog_timer_ident = 0;
		SWITCHBOARD_PROBE_TIMEOUT_FIRE(svc->manifest.label, "watchdog");
		/*
		 * A missed heartbeat only matters for a still-running provider;
		 * if it already left RUNNING the expiry is moot.
		 */
		if (svc->state != SVC_STATE_RUNNING)
			return;
		syslog(LOG_WARNING, "service %s: watchdog expired "
		    "(no heartbeat within %us), killing wedged provider",
		    svc->manifest.label, svc->manifest.watchdog_interval);
		switchboard_audit(AUE_SWITCHBOARD_SVC_EXEC, getuid(), 0,
		    "svc=%s pid=%jd phase=watchdog-expired interval=%u",
		    svc->manifest.label, (intmax_t)svc->pid,
		    svc->manifest.watchdog_interval);
		/*
		 * SIGKILL the wedged provider directly and let the normal
		 * death path (NOTE_EXIT) drive relaunch under the unit's
		 * restart policy — the same handling as any unexpected crash.
		 * The coalition sweep backs up the direct kill in case the
		 * tracked process already forked work away.
		 */
		if (svc->coalition_fd >= 0 &&
		    mac_cap_coalition_terminate(svc->coalition_fd) == -1)
			syslog(LOG_WARNING,
			    "service %s: watchdog coalition terminate: %m",
			    svc->manifest.label);
		if (svc->pd_fd >= 0)
			pdkill(svc->pd_fd, SIGKILL);
		return;
	}
}

/*
 * Stop an adopted RC unit by running "service <label> onestop".  An rc.d
 * daemon daemonizes and reparents to init, so the process descriptor switchboard
 * holds refers to the long-exited "onestart" wrapper — signalling it (as the
 * native path does) never reaches the daemon and the unit wedges in STOPPING.
 * onestop instead reads the daemon's pidfile and signals the real process.
 *
 * This path deliberately skips the native teardown entirely: no quiesce
 * (there is no control channel), no coalition action, no pdkill.  It closes
 * the stale descriptor (auto-removing its NOTE_EXIT registration) so the fresh
 * descriptor svc_exec_rc_stop installs is the only one armed, marks the unit
 * STOPPING with rc_stopping set, and arms the stop-kill timer as a backstop
 * that force-stops the unit if onestop hangs (supervisor_handle_timer treats
 * an rc_stopping backstop as force-stop, not SIGKILL).  A launch failure is
 * best-effort: the unit is forced STOPPED rather than left wedged.
 */
static void
svc_rc_graceful_stop(struct svc_runtime *svc, int kq)
{

	svc->state = SVC_STATE_STOPPING;
	cancel_idle_timer(svc, kq);
	if (svc->pd_fd >= 0) {
		(void)close(svc->pd_fd);	/* EVFILT_PROCDESC auto-removed */
		svc->pd_fd = -1;
	}
	syslog(LOG_INFO, "rc unit %s: stopping via service onestop",
	    svc->manifest.label);
	SWITCHBOARD_PROBE_SVC_STOP(svc->manifest.label, svc->pid);
	if (svc_exec_rc_stop(svc, kq) == -1) {
		syslog(LOG_ERR, "rc unit %s: onestop launch failed; "
		    "forcing stopped", svc->manifest.label);
		svc->rc_stopping = false;
		svc->pid = 0;
		svc->state = SVC_STATE_STOPPED;
		supervisor_rc_post_stop(svc);
		return;
	}
	svc->rc_stopping = true;
	schedule_stop_kill(svc, kq);
}

/*
 * Gracefully stop a single service: signal the tracked leader through its
 * process descriptor, sweep the whole coalition with the same signal, then use
 * the kqueue timer as a final SIGKILL backstop.
 */
void
svc_graceful_stop(struct svc_runtime *svc, int kq)
{
	struct svc_quiesce_msg message;

	if (svc->cleanup.pending) {
		/* A stop during crash cleanup must suppress automatic restart. */
		svc->cleanup.was_stopping = true;
		svc->cleanup.restart = false;
		return;
	}
	if (svc->state != SVC_STATE_RUNNING &&
	    svc->state != SVC_STATE_STARTING)
		return;

	/*
	 * Adopted rc.d units cannot be stopped by signalling a process
	 * descriptor; they run their own onestop command.  Cleanly separated
	 * so the native/oneshot path below is untouched.
	 */
	if (svc->kind == SVC_KIND_RC) {
		svc_rc_graceful_stop(svc, kq);
		return;
	}

	svc->state = SVC_STATE_STOPPING;
	/*
	 * Once a stop is under way any pending idle timer is moot.  The
	 * idle-fire path clears idle_timer_ident before calling in here, so
	 * this is a no-op for an idle stop and preserves idle_stop_pending.
	 */
	cancel_idle_timer(svc, kq);
	cancel_watchdog_timer(svc, kq);
	syslog(LOG_INFO, "service %s: stopping (pid %jd)",
	    svc->manifest.label, (intmax_t)svc->pid);
	SWITCHBOARD_PROBE_SVC_STOP(svc->manifest.label, svc->pid);
	schedule_stop_kill(svc, kq);
	if (svc->protocol_ready && svc->control_channel != NULL) {
		memset(&message, 0, sizeof(message));
		message.op = SVC_OP_QUIESCE;
		message.reason = sd.shutting_down ? SVC_QUIESCE_REASON_SHUTDOWN :
		    (svc->reload_pending ? SVC_QUIESCE_REASON_RELOAD :
		    (svc->idle_stop_pending ? SVC_QUIESCE_REASON_IDLE :
		    SVC_QUIESCE_REASON_STOP));
		message.deadline_ms = svc->manifest.stop_timeout * 1000;
		if (svc_channel_send_event(svc, &message, sizeof(message), NULL, 0,
		    kq) == 0) {
			svc->quiesce_pending = true;
			syslog(LOG_INFO, "service %s: quiesce requested "
			    "(reason %u deadline %ums)", svc->manifest.label,
			    message.reason, message.deadline_ms);
			SWITCHBOARD_PROBE_QUIESCE_REQUEST(svc->manifest.label,
			    message.reason, message.deadline_ms);
			return;
		}
		syslog(LOG_WARNING, "service %s: quiesce send failed: %m",
		    svc->manifest.label);
	} else
		syslog(LOG_INFO, "service %s: no quiesce channel "
		    "(protocol_ready=%d)", svc->manifest.label,
		    svc->protocol_ready);

	if (svc->pd_fd >= 0 && pdkill(svc->pd_fd, SIGTERM) == -1)
		syslog(LOG_WARNING, "service %s: process descriptor SIGTERM: %m",
		    svc->manifest.label);
	if (svc->coalition_fd >= 0 &&
	    mac_cap_coalition_graceful(svc->coalition_fd, SIGTERM,
	    (unsigned)svc->manifest.stop_timeout * 1000) == -1)
		syslog(LOG_WARNING, "service %s: coalition graceful: %m",
		    svc->manifest.label);
}

void
svc_quiesce_complete(struct svc_runtime *svc, int status, int kq)
{

	if (svc == NULL || svc->state != SVC_STATE_STOPPING ||
	    !svc->quiesce_pending)
		return;
	svc->quiesce_pending = false;
	SWITCHBOARD_PROBE_QUIESCE_COMPLETE(svc->manifest.label, status);
	/*
	 * Accepted work won the race with the idle timer.  A stop that came
	 * after the idle stop (shutdown, removal, reload) still stands.
	 */
	if (svc->idle_stop_pending && status == EBUSY && !sd.shutting_down &&
	    !svc->remove_pending && !svc->reload_pending) {
		cancel_stop_timer(svc);
		svc->idle_stop_pending = false;
		svc->idle_timeout_sec = 0;
		svc->state = SVC_STATE_RUNNING;
		arm_watchdog_timer(svc, kq);
		svc_channel_sync_events(svc, kq);
		return;
	}
	if (status != 0)
		syslog(LOG_WARNING, "service %s: quiesce completed with %s",
		    svc->manifest.label, strerror(status));
	if (svc->pd_fd >= 0 && pdkill(svc->pd_fd, SIGTERM) == -1)
		syslog(LOG_WARNING, "service %s: process descriptor SIGTERM: %m",
		    svc->manifest.label);
	if (svc->coalition_fd >= 0 &&
	    mac_cap_coalition_graceful(svc->coalition_fd, SIGTERM,
	    (unsigned)svc->manifest.stop_timeout * 1000) == -1)
		syslog(LOG_WARNING, "service %s: coalition graceful: %m",
		    svc->manifest.label);
	svc_channel_sync_events(svc, kq);
}

void
supervisor_stop(int kq)
{
	unsigned i;

	if (sd.services == NULL || sd.nservices == 0)
		return;

	syslog(LOG_INFO, "supervisor: stopping %u services", sd.nservices);

	/* Stop in reverse load order (units carry no dependency order).
	 * Units already stopped, done or waiting for a restart timer are
	 * removed now; the others are stopped and removed once they exit. */
	for (i = sd.nservices; i > 0; i--) {
		struct svc_runtime *svc = sd.services[i - 1];

		/* Cancel any pending restart timer. */
		if (svc->restart_pending && svc->timer_ident != 0) {
			struct kevent kev;
			EV_SET(&kev, svc->timer_ident, EVFILT_TIMER,
			    EV_DELETE, 0, 0, NULL);
			(void)kevent(kq, &kev, 1, NULL, 0, NULL);
			svc->restart_pending = false;
		}

		if (svc->state == SVC_STATE_STOPPED ||
		    svc->state == SVC_STATE_DONE) {
			svc_remove(svc);
			continue;
		}

		svc->remove_pending = true;
		svc_graceful_stop(svc, kq);
	}
}

/*
 * True once no unit has a stop still to come: every unit is stopped or done,
 * or waits on a cleanup that cannot complete (its observation failed or its
 * deadline passed).  Units that are stopped but not removed (a unit loaded
 * during the shutdown) need no wait.
 */
bool
supervisor_is_stopped(void)
{
	struct svc_runtime *svc;
	unsigned i;

	for (i = 0; i < sd.nservices; i++) {
		svc = sd.services[i];
		if (svc->cleanup.pending) {
			if (svc->cleanup.error == 0)
				return (false);
			continue;
		}
		if (svc->state != SVC_STATE_STOPPED &&
		    svc->state != SVC_STATE_DONE)
			return (false);
	}
	return (true);
}

void
supervisor_teardown_state(void)
{
	unsigned i;

	for (i = 0; i < sd.nservices; i++)
		free(sd.services[i]);
	free(sd.services);
	sd.services = NULL;
	sd.nservices = 0;
	syslog(LOG_INFO, "supervisor: all services stopped");
}
