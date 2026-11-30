/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Capsule lifecycle-op decision logic.
 *
 * capsule_lifecycle_apply() (capsule.c) translates an authenticated lifecycle
 * request switchboard relayed (CTL_OP_*) into howto/Reboot/requested_transition on
 * the PID-1 state machine.  The pure op -> action mapping — which is identical
 * to the retired signal mapping (init behavior audit §14) and is
 * current-state-sensitive — is factored out here so it is unit-testable without
 * the file-static globals or the state-function pointers.  capsule_lifecycle()'s
 * PID-1 guard is likewise expressed as a pure predicate.  Behavior-preserving
 * extraction: the caller applies the returned action verbatim.
 */
#ifndef CAPSULE_LIFECYCLE_H
#define CAPSULE_LIFECYCLE_H

#include <sys/reboot.h>

#include <limits.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>

#include "capsule_ctl.h"	/* CTL_OP_* */

/*
 * Which state-machine transition a lifecycle op requests.  NONE means the op
 * leaves requested_transition untouched (its guard state was not satisfied, or
 * the op is unknown).  The DEATH/DEATH_SINGLE split is the "full teardown vs
 * minimal teardown" choice the caller resolves from the current state.
 */
enum capsule_lc_trans {
	CAPSULE_LC_NONE = 0,
	CAPSULE_LC_DEATH,
	CAPSULE_LC_DEATH_SINGLE,
	CAPSULE_LC_REROOT,
	CAPSULE_LC_CLEAN_TTYS,
	CAPSULE_LC_CATATONIA,
};

/*
 * The decision for one lifecycle op.  howto/reboot are applied only when their
 * set_* flag is true (SINGLE clears Reboot but must not touch howto; REROOT and
 * the tty ops touch neither).  valid is false for an unrecognized op, for which
 * the caller logs and does nothing.
 */
struct capsule_lc_action {
	bool	valid;
	bool	set_howto;
	int	howto;
	bool	set_reboot;
	bool	reboot;
	enum capsule_lc_trans trans;
};

/*
 * Decide the action for op.  to_death is true when the current state runs the
 * full death path (read_ttys/multi_user/clean_ttys/catatonia); catatonia_ok is
 * true when the current state accepts a catatonia request (runcom/read_ttys/
 * clean_ttys/multi_user/catatonia).  Both are computed by the caller from
 * current_state.  Mirrors capsule_lifecycle_apply()'s switch exactly.
 */
static inline struct capsule_lc_action
capsule_lifecycle_decide(int op, bool to_death, bool catatonia_ok)
{
	struct capsule_lc_action a;

	a.valid = true;
	a.set_howto = false;
	a.howto = 0;
	a.set_reboot = false;
	a.reboot = false;
	a.trans = CAPSULE_LC_NONE;

	switch (op) {
	case CTL_OP_POWEROFF:
		a.set_howto = true;
		a.howto = RB_HALT | RB_POWEROFF;
		a.set_reboot = true;
		a.reboot = true;
		a.trans = to_death ? CAPSULE_LC_DEATH : CAPSULE_LC_DEATH_SINGLE;
		break;
	case CTL_OP_HALT:
		a.set_howto = true;
		a.howto = RB_HALT;
		a.set_reboot = true;
		a.reboot = true;
		a.trans = to_death ? CAPSULE_LC_DEATH : CAPSULE_LC_DEATH_SINGLE;
		break;
	case CTL_OP_POWERCYCLE:
		a.set_howto = true;
		a.howto = RB_POWERCYCLE;
		a.set_reboot = true;
		a.reboot = true;
		a.trans = to_death ? CAPSULE_LC_DEATH : CAPSULE_LC_DEATH_SINGLE;
		break;
	case CTL_OP_REBOOT:
		a.set_howto = true;
		a.howto = RB_AUTOBOOT;
		a.set_reboot = true;
		a.reboot = true;
		a.trans = to_death ? CAPSULE_LC_DEATH : CAPSULE_LC_DEATH_SINGLE;
		break;
	case CTL_OP_SINGLE:
		a.set_reboot = true;
		a.reboot = false;
		a.trans = to_death ? CAPSULE_LC_DEATH : CAPSULE_LC_DEATH_SINGLE;
		break;
	case CTL_OP_REROOT:
		a.trans = CAPSULE_LC_REROOT;
		break;
	case CTL_OP_RESCAN:
		if (to_death)
			a.trans = CAPSULE_LC_CLEAN_TTYS;
		break;
	case CTL_OP_CATATONIA:
		if (catatonia_ok)
			a.trans = CAPSULE_LC_CATATONIA;
		break;
	default:
		a.valid = false;
		break;
	}
	return (a);
}

/*
 * The lifecycle op a signal to PID 1 requests, or 0 for none.  Only a
 * signal the kernel generated (si_code SI_KERNEL) requests anything: those
 * are what shutdown_nice(9) sends to init(8) for the ACPI power button, a
 * critical temperature, the console's halt, power-off and reboot keys, and
 * a hypervisor's shutdown request, mapped as init(8) maps them.  A signal
 * sent by kill(2), sigqueue(2) or thr_kill(2), root's included, requests
 * nothing.  The kernel also stamps SI_KERNEL on signals userland arranges
 * through it: an RCTL signal action on PID 1 (rctl(8), root only), and
 * pdkill(2) given a process descriptor for PID 1 (none exists).  Those are
 * honoured as init(8) honours them; they give root nothing that reboot(2)
 * and capsulectl(8) do not.
 */
static inline int
capsule_lifecycle_signal_op(int sig, int code)
{

	if (code != SI_KERNEL)
		return (0);
	switch (sig) {
	case SIGUSR2:
		return (CTL_OP_POWEROFF);
	case SIGUSR1:
		return (CTL_OP_HALT);
	case SIGWINCH:
		return (CTL_OP_POWERCYCLE);
	case SIGINT:
		return (CTL_OP_REBOOT);
	default:
		return (0);
	}
}

/*
 * capsule_lifecycle() only drives a transition when Capsule is PID 1: a
 * plane-free boot runs stock init and has no lifecycle authority here.
 */
static inline bool
capsule_lifecycle_permits(pid_t pid)
{

	return (pid == 1);
}

/*
 * A shutdown signal is caught in signal context but applied in PID 1's main
 * context.  The main context can be inside capsule_lifecycle_apply() for a
 * request SwitchBoard relayed when the signal arrives, and an apply from the
 * handler would interleave with it, leaving howto, Reboot and the requested
 * transition from different requests.  So transition_handler() only posts
 * the signal here, and the wait loops, which the same signal wakes through
 * EVFILT_SIGNAL or EINTR, take it and apply it.
 *
 * Each slot is one lock-free atomic int, posted with a store and taken with
 * an exchange: lock-free atomics are async-signal-safe (C11 7.14.1.1), and a
 * take reads and clears in one step, so a signal posted while the main context
 * takes the previous one is never lost.  A plain sig_atomic_t read followed
 * by a separate clear could lose it.  As with init(8)'s assignments, the
 * latest request wins.
 */
_Static_assert(ATOMIC_INT_LOCK_FREE == 2,
    "the posted lifecycle signal must be lock-free to be signal-safe");

struct capsule_lc_posted {
	atomic_int	honoured;	/* latest honoured signal, 0 for none */
	atomic_int	refused;	/* latest refused signal, traced */
};

/* Signal context: post sig, which arrived with si_code code. */
static inline void
capsule_lc_post(struct capsule_lc_posted *p, int sig, int code)
{

	if (capsule_lifecycle_signal_op(sig, code) != 0)
		atomic_store(&p->honoured, sig);
	else
		atomic_store(&p->refused, sig);
}

/* Main context: the signal posted in slot, 0 for none, clearing it. */
static inline int
capsule_lc_take(atomic_int *slot)
{

	return (atomic_exchange(slot, 0));
}

/*
 * What PID 1 or the daemon personality does when its SwitchBoard exits
 * (bootstrap_teardown_and_restart()).
 */
enum capsule_sb_exit {
	CAPSULE_SB_EXIT_STOPPED,	/* the world stop asked for this exit */
	CAPSULE_SB_EXIT_TRANSITION,	/* an accepted transition's world stop */
	CAPSULE_SB_EXIT_FAILED_BOOT,	/* lost before READY: single-user */
	CAPSULE_SB_EXIT_REBOOT,		/* lost after READY: fatal, reboot */
	CAPSULE_SB_EXIT_LOOP,		/* lost after READY, limit reached */
	CAPSULE_SB_EXIT_RESTART,	/* the daemon personality's restart */
};

/*
 * shutting_down: capsule_world_stop() has stopped SwitchBoard.
 * stop_pending: PID 1 has accepted a transition that stops the world
 * (death, death_single, reroot) and has not reached capsule_world_stop().
 * boot_complete: SwitchBoard sent READY.
 *
 * As PID 1 SwitchBoard is never restarted (owner decision 2026-11-25: its
 * loss is fatal to the running system, as launchd's or systemd's is).  With a
 * world-stopping transition pending the exit is part of that transition: the
 * transition goes on and finds SwitchBoard stopped.  Restarting is the daemon
 * personality's policy only.
 */
static inline enum capsule_sb_exit
capsule_sb_exit_decide(bool pid1, bool shutting_down, bool stop_pending,
    bool boot_complete)
{

	if (shutting_down)
		return (CAPSULE_SB_EXIT_STOPPED);
	if (!pid1)
		return (CAPSULE_SB_EXIT_RESTART);
	if (stop_pending)
		return (CAPSULE_SB_EXIT_TRANSITION);
	return (boot_complete ? CAPSULE_SB_EXIT_REBOOT :
	    CAPSULE_SB_EXIT_FAILED_BOOT);
}

/*
 * The crash-loop guard (owner decision 2026-11-29).  A SwitchBoard that is
 * lost after READY the same way every boot would reboot the machine
 * forever, so PID 1 counts those losses across boots (loss_guard.h): every
 * orderly stop clears the count, and the loss that brings it to limit
 * enters single-user, which asks for root's password, instead of rebooting
 * again.  losses is the stored count before this loss; counted is false
 * when it could not be read, and an uncounted loss reboots, as every loss
 * after READY did before the guard.  *nextp is the count to store,
 * saturating.
 */
static inline enum capsule_sb_exit
capsule_sb_loss_decide(bool counted, unsigned losses, unsigned limit,
    unsigned *nextp)
{

	*nextp = losses == UINT_MAX ? UINT_MAX : losses + 1;
	if (!counted)
		return (CAPSULE_SB_EXIT_REBOOT);
	return (*nextp >= limit ? CAPSULE_SB_EXIT_LOOP :
	    CAPSULE_SB_EXIT_REBOOT);
}

/*
 * Which world stops clear the stored loss count.  Every PID 1 world stop
 * does (an operator's or the kernel's shutdown, single-user or reroot, a
 * failed boot, the guard's own single-user) except those of the reboot
 * PID 1 requests after a counted loss.  That reboot stops the world more
 * than once (death() and then death_single() each do), so the keep lasts
 * until the next SwitchBoard start, which begins a new boot attempt.
 */
struct capsule_loss_keep {
	bool	counted;	/* a counted loss's reboot is in progress */
};

/* A loss was counted and PID 1 reboots for it. */
static inline void
capsule_loss_keep_counted(struct capsule_loss_keep *k)
{

	k->counted = true;
}

/* A SwitchBoard start: a new boot attempt. */
static inline void
capsule_loss_keep_start(struct capsule_loss_keep *k)
{

	k->counted = false;
}

/* Whether this world stop clears the count. */
static inline bool
capsule_loss_keep_stop_clears(const struct capsule_loss_keep *k, bool pid1)
{

	return (pid1 && !k->counted);
}

#endif /* CAPSULE_LIFECYCLE_H */
