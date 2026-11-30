/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Unit tests for the Capsule lifecycle-op decision logic
 * (capsule_lifecycle.h): the pure CTL_OP_* -> (howto, Reboot, transition)
 * mapping extracted from capsule_lifecycle_apply(), the signal mapping of
 * transition_handler(), the signal post and take between the handler and
 * the main context, the SwitchBoard exit decision of
 * bootstrap_teardown_and_restart(), plus the PID-1 guard predicate from
 * capsule_lifecycle().
 */
#include <sys/param.h>
#include <sys/reboot.h>

#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>

#include <atf-c.h>

#include "capsule_ctl.h"
#include "capsule_lifecycle.h"

/*
 * The four reboot ops (poweroff/halt/powercycle/reboot) set howto and Reboot
 * and pick death vs death_single from the current state's teardown depth.
 */
ATF_TC_WITHOUT_HEAD(reboot_ops_set_howto_and_death);
ATF_TC_BODY(reboot_ops_set_howto_and_death, tc)
{
	struct capsule_lc_action a;

	/* to_death=true => full death path. */
	a = capsule_lifecycle_decide(CTL_OP_POWEROFF, true, true);
	ATF_CHECK(a.valid);
	ATF_CHECK(a.set_howto);
	ATF_CHECK_EQ(RB_HALT | RB_POWEROFF, a.howto);
	ATF_CHECK(a.set_reboot && a.reboot);
	ATF_CHECK_EQ(CAPSULE_LC_DEATH, a.trans);

	a = capsule_lifecycle_decide(CTL_OP_HALT, true, true);
	ATF_CHECK_EQ(RB_HALT, a.howto);
	ATF_CHECK_EQ(CAPSULE_LC_DEATH, a.trans);

	a = capsule_lifecycle_decide(CTL_OP_POWERCYCLE, true, true);
	ATF_CHECK_EQ(RB_POWERCYCLE, a.howto);
	ATF_CHECK_EQ(CAPSULE_LC_DEATH, a.trans);

	a = capsule_lifecycle_decide(CTL_OP_REBOOT, true, true);
	ATF_CHECK_EQ(RB_AUTOBOOT, a.howto);
	ATF_CHECK(a.set_reboot && a.reboot);
	ATF_CHECK_EQ(CAPSULE_LC_DEATH, a.trans);

	/* to_death=false => minimal teardown (death_single), same howto. */
	a = capsule_lifecycle_decide(CTL_OP_REBOOT, false, false);
	ATF_CHECK_EQ(RB_AUTOBOOT, a.howto);
	ATF_CHECK_EQ(CAPSULE_LC_DEATH_SINGLE, a.trans);
}

/*
 * SINGLE clears Reboot but must NOT set howto (leaves the field the caller
 * owns untouched), and picks death vs death_single like the reboot ops.
 */
ATF_TC_WITHOUT_HEAD(single_clears_reboot_keeps_howto);
ATF_TC_BODY(single_clears_reboot_keeps_howto, tc)
{
	struct capsule_lc_action a;

	a = capsule_lifecycle_decide(CTL_OP_SINGLE, true, true);
	ATF_CHECK(a.valid);
	ATF_CHECK_MSG(!a.set_howto, "SINGLE must not touch howto");
	ATF_CHECK(a.set_reboot);
	ATF_CHECK_MSG(!a.reboot, "SINGLE must clear Reboot");
	ATF_CHECK_EQ(CAPSULE_LC_DEATH, a.trans);

	a = capsule_lifecycle_decide(CTL_OP_SINGLE, false, false);
	ATF_CHECK(!a.set_howto);
	ATF_CHECK(a.set_reboot && !a.reboot);
	ATF_CHECK_EQ(CAPSULE_LC_DEATH_SINGLE, a.trans);
}

/* REROOT requests the reroot transition and touches neither howto nor Reboot. */
ATF_TC_WITHOUT_HEAD(reroot_touches_nothing_else);
ATF_TC_BODY(reroot_touches_nothing_else, tc)
{
	struct capsule_lc_action a;

	a = capsule_lifecycle_decide(CTL_OP_REROOT, true, true);
	ATF_CHECK(a.valid);
	ATF_CHECK(!a.set_howto);
	ATF_CHECK(!a.set_reboot);
	ATF_CHECK_EQ(CAPSULE_LC_REROOT, a.trans);
}

/* RESCAN maps to clean_ttys only from a to_death state; otherwise no-op. */
ATF_TC_WITHOUT_HEAD(rescan_is_state_gated);
ATF_TC_BODY(rescan_is_state_gated, tc)
{
	struct capsule_lc_action a;

	a = capsule_lifecycle_decide(CTL_OP_RESCAN, true, true);
	ATF_CHECK(a.valid);
	ATF_CHECK_EQ(CAPSULE_LC_CLEAN_TTYS, a.trans);

	a = capsule_lifecycle_decide(CTL_OP_RESCAN, false, false);
	ATF_CHECK(a.valid);
	ATF_CHECK_EQ_MSG(CAPSULE_LC_NONE, a.trans,
	    "RESCAN outside a to_death state must be a no-op");
}

/* CATATONIA maps to catatonia only when the current state accepts it. */
ATF_TC_WITHOUT_HEAD(catatonia_is_state_gated);
ATF_TC_BODY(catatonia_is_state_gated, tc)
{
	struct capsule_lc_action a;

	a = capsule_lifecycle_decide(CTL_OP_CATATONIA, false, true);
	ATF_CHECK(a.valid);
	ATF_CHECK_EQ(CAPSULE_LC_CATATONIA, a.trans);

	a = capsule_lifecycle_decide(CTL_OP_CATATONIA, false, false);
	ATF_CHECK(a.valid);
	ATF_CHECK_EQ_MSG(CAPSULE_LC_NONE, a.trans,
	    "CATATONIA from a non-accepting state must be a no-op");
}

/* An unknown op is flagged invalid and changes nothing. */
ATF_TC_WITHOUT_HEAD(unknown_op_is_invalid);
ATF_TC_BODY(unknown_op_is_invalid, tc)
{
	struct capsule_lc_action a;

	a = capsule_lifecycle_decide(0x7fffffff, true, true);
	ATF_CHECK_MSG(!a.valid, "an unrecognized op must be invalid");
	ATF_CHECK(!a.set_howto);
	ATF_CHECK(!a.set_reboot);
	ATF_CHECK_EQ(CAPSULE_LC_NONE, a.trans);
}

/* The PID-1 guard: only pid 1 may drive a lifecycle transition. */
ATF_TC_WITHOUT_HEAD(lifecycle_permits_only_pid1);
ATF_TC_BODY(lifecycle_permits_only_pid1, tc)
{

	ATF_CHECK(capsule_lifecycle_permits(1));
	ATF_CHECK(!capsule_lifecycle_permits(0));
	ATF_CHECK(!capsule_lifecycle_permits(2));
	ATF_CHECK(!capsule_lifecycle_permits(getpid()));
}

/*
 * A kernel shutdown request (shutdown_nice(9): SIGUSR2, SIGWINCH, SIGUSR1,
 * SIGINT with SI_KERNEL) maps as init(8) maps it, and the op it gives
 * decides as the matching capsulectl request does.
 */
ATF_TC_WITHOUT_HEAD(kernel_shutdown_signals_map_as_init);
ATF_TC_BODY(kernel_shutdown_signals_map_as_init, tc)
{
	struct capsule_lc_action a;

	ATF_CHECK_EQ(CTL_OP_POWEROFF,
	    capsule_lifecycle_signal_op(SIGUSR2, SI_KERNEL));
	ATF_CHECK_EQ(CTL_OP_POWERCYCLE,
	    capsule_lifecycle_signal_op(SIGWINCH, SI_KERNEL));
	ATF_CHECK_EQ(CTL_OP_HALT,
	    capsule_lifecycle_signal_op(SIGUSR1, SI_KERNEL));
	ATF_CHECK_EQ(CTL_OP_REBOOT,
	    capsule_lifecycle_signal_op(SIGINT, SI_KERNEL));

	a = capsule_lifecycle_decide(
	    capsule_lifecycle_signal_op(SIGUSR2, SI_KERNEL), true, true);
	ATF_CHECK(a.valid);
	ATF_CHECK_EQ(RB_HALT | RB_POWEROFF, a.howto);
	ATF_CHECK(a.set_reboot && a.reboot);
	ATF_CHECK_EQ(CAPSULE_LC_DEATH, a.trans);
}

/*
 * No signal userland sends with kill(2), sigqueue(2) or thr_kill(2)
 * requests a transition, whatever the signal.  (Kernel-originated signals
 * carry SI_KERNEL, including those root arranges through an RCTL signal
 * action; capsule(8).)
 */
ATF_TC_WITHOUT_HEAD(user_signals_request_nothing);
ATF_TC_BODY(user_signals_request_nothing, tc)
{
	static const int codes[] = { SI_USER, SI_QUEUE, SI_LWP, SI_NOINFO };
	static const int sigs[] = { SIGHUP, SIGINT, SIGEMT, SIGTERM, SIGTSTP,
	    SIGUSR1, SIGUSR2, SIGWINCH };
	unsigned i, j;

	for (i = 0; i < nitems(sigs); i++) {
		for (j = 0; j < nitems(codes); j++)
			ATF_CHECK_EQ_MSG(0,
			    capsule_lifecycle_signal_op(sigs[i], codes[j]),
			    "signal %d with si_code %#x", sigs[i], codes[j]);
	}
	ATF_CHECK_EQ(0, capsule_lifecycle_signal_op(SIGHUP, SI_KERNEL));
	ATF_CHECK_EQ(0, capsule_lifecycle_signal_op(SIGTERM, SI_KERNEL));
	ATF_CHECK_EQ(0, capsule_lifecycle_signal_op(SIGTSTP, SI_KERNEL));
	ATF_CHECK_EQ(0, capsule_lifecycle_signal_op(SIGEMT, SI_KERNEL));
	ATF_CHECK_EQ(0, capsule_lifecycle_signal_op(SIGCHLD, SI_KERNEL));
}

/*
 * A shutdown signal is posted for the main context, not applied in the
 * handler (capsule_lc_post()).  An honoured one is taken once, and the
 * take clears it; a refused one goes to its own slot for the trace and
 * requests nothing.
 */
ATF_TC_WITHOUT_HEAD(posted_signal_taken_once);
ATF_TC_BODY(posted_signal_taken_once, tc)
{
	struct capsule_lc_posted p;

	atomic_init(&p.honoured, 0);
	atomic_init(&p.refused, 0);
	capsule_lc_post(&p, SIGUSR2, SI_KERNEL);
	ATF_CHECK_EQ(0, capsule_lc_take(&p.refused));
	ATF_CHECK_EQ(SIGUSR2, capsule_lc_take(&p.honoured));
	ATF_CHECK_EQ_MSG(0, capsule_lc_take(&p.honoured),
	    "a take must clear the posted signal");

	capsule_lc_post(&p, SIGINT, SI_USER);
	ATF_CHECK_EQ(0, capsule_lc_take(&p.honoured));
	ATF_CHECK_EQ(SIGINT, capsule_lc_take(&p.refused));
	ATF_CHECK_EQ(0, capsule_lc_take(&p.refused));

	/* As with init(8)'s assignments, the latest request wins. */
	capsule_lc_post(&p, SIGUSR1, SI_KERNEL);
	capsule_lc_post(&p, SIGINT, SI_KERNEL);
	ATF_CHECK_EQ(SIGINT, capsule_lc_take(&p.honoured));
}

static struct capsule_lc_posted handler_posted;

static void
post_handler(int sig, siginfo_t *si, void *ctx __unused)
{

	capsule_lc_post(&handler_posted, sig, si->si_code);
}

/*
 * The post runs in a real SA_SIGINFO handler, as transition_handler() does,
 * and leaves the signal for the main context.  raise(3) sends SI_USER (or
 * SI_LWP), which only the kernel's own requests are not: it lands in the
 * refused slot.
 */
ATF_TC_WITHOUT_HEAD(posted_from_signal_handler);
ATF_TC_BODY(posted_from_signal_handler, tc)
{
	struct sigaction sa;

	atomic_init(&handler_posted.honoured, 0);
	atomic_init(&handler_posted.refused, 0);
	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = post_handler;
	sa.sa_flags = SA_SIGINFO;
	sigfillset(&sa.sa_mask);
	ATF_REQUIRE(sigaction(SIGUSR2, &sa, NULL) == 0);
	ATF_REQUIRE(raise(SIGUSR2) == 0);
	ATF_CHECK_EQ(0, capsule_lc_take(&handler_posted.honoured));
	ATF_CHECK_EQ(SIGUSR2, capsule_lc_take(&handler_posted.refused));
}

/*
 * As PID 1 a SwitchBoard exit never takes the daemon personality's restart
 * policy (owner decision 2026-11-25), with or without a world-stopping
 * transition pending: before READY it fails the boot, after READY it
 * reboots, and during an accepted transition it belongs to that transition.
 * On fix/capsule-pid1 (ee26c53626a) a pending transition before
 * capsule_world_stop() sent PID 1 to the restart policy.
 */
ATF_TC_WITHOUT_HEAD(sb_exit_pid1_never_restarts);
ATF_TC_BODY(sb_exit_pid1_never_restarts, tc)
{
	unsigned m;
	bool shutting_down, stop_pending, boot_complete;

	for (m = 0; m < 8; m++) {
		shutting_down = (m & 1) != 0;
		stop_pending = (m & 2) != 0;
		boot_complete = (m & 4) != 0;
		ATF_CHECK_MSG(capsule_sb_exit_decide(true, shutting_down,
		    stop_pending, boot_complete) != CAPSULE_SB_EXIT_RESTART,
		    "PID 1 restarts SwitchBoard: shutting_down %d stop_pending "
		    "%d boot_complete %d", shutting_down, stop_pending,
		    boot_complete);
	}
	ATF_CHECK_EQ(CAPSULE_SB_EXIT_TRANSITION,
	    capsule_sb_exit_decide(true, false, true, false));
	ATF_CHECK_EQ(CAPSULE_SB_EXIT_TRANSITION,
	    capsule_sb_exit_decide(true, false, true, true));
	ATF_CHECK_EQ(CAPSULE_SB_EXIT_FAILED_BOOT,
	    capsule_sb_exit_decide(true, false, false, false));
	ATF_CHECK_EQ(CAPSULE_SB_EXIT_REBOOT,
	    capsule_sb_exit_decide(true, false, false, true));
	ATF_CHECK_EQ(CAPSULE_SB_EXIT_STOPPED,
	    capsule_sb_exit_decide(true, true, true, true));
}

/*
 * The daemon personality keeps its restart policy, except for the exit its
 * own stop asked for.
 */
ATF_TC_WITHOUT_HEAD(sb_exit_daemon_restarts);
ATF_TC_BODY(sb_exit_daemon_restarts, tc)
{

	ATF_CHECK_EQ(CAPSULE_SB_EXIT_RESTART,
	    capsule_sb_exit_decide(false, false, false, false));
	ATF_CHECK_EQ(CAPSULE_SB_EXIT_RESTART,
	    capsule_sb_exit_decide(false, false, false, true));
	ATF_CHECK_EQ(CAPSULE_SB_EXIT_STOPPED,
	    capsule_sb_exit_decide(false, true, false, true));
}

/*
 * The crash-loop guard (owner decision 2026-11-29): the loss after READY
 * that brings the count in a row to the limit stops the loop; every earlier
 * one reboots, and so does a loss that could not be counted, as every loss
 * after READY did before the guard.
 */
ATF_TC_WITHOUT_HEAD(sb_loss_limit_stops_loop);
ATF_TC_BODY(sb_loss_limit_stops_loop, tc)
{
	unsigned next;

	ATF_CHECK_EQ(CAPSULE_SB_EXIT_REBOOT,
	    capsule_sb_loss_decide(true, 0, 3, &next));
	ATF_CHECK_EQ(1, next);
	ATF_CHECK_EQ(CAPSULE_SB_EXIT_REBOOT,
	    capsule_sb_loss_decide(true, 1, 3, &next));
	ATF_CHECK_EQ(2, next);
	ATF_CHECK_EQ(CAPSULE_SB_EXIT_LOOP,
	    capsule_sb_loss_decide(true, 2, 3, &next));
	ATF_CHECK_EQ(3, next);
	/* A count left above a lowered limit stops at the next loss. */
	ATF_CHECK_EQ(CAPSULE_SB_EXIT_LOOP,
	    capsule_sb_loss_decide(true, 7, 3, &next));
	/* A limit of 1 stops at the first loss. */
	ATF_CHECK_EQ(CAPSULE_SB_EXIT_LOOP,
	    capsule_sb_loss_decide(true, 0, 1, &next));
	/* The count saturates. */
	ATF_CHECK_EQ(CAPSULE_SB_EXIT_LOOP,
	    capsule_sb_loss_decide(true, UINT_MAX, UINT_MAX, &next));
	ATF_CHECK_EQ(UINT_MAX, next);
	ATF_CHECK_EQ(CAPSULE_SB_EXIT_REBOOT,
	    capsule_sb_loss_decide(true, UINT_MAX - 2, UINT_MAX, &next));
	/* Uncounted: reboot whatever the stored value or the limit. */
	ATF_CHECK_EQ(CAPSULE_SB_EXIT_REBOOT,
	    capsule_sb_loss_decide(false, 2, 3, &next));
	ATF_CHECK_EQ(CAPSULE_SB_EXIT_REBOOT,
	    capsule_sb_loss_decide(false, 0, 1, &next));
}

/*
 * The reboot after a counted loss keeps the count through each of its world
 * stops (death() and death_single() both stop the world; fix/capsule-crash-
 * loop round 1 cleared it at the second), until the next SwitchBoard start;
 * every other PID 1 world stop clears it, and the daemon personality keeps
 * no count.
 */
ATF_TC_WITHOUT_HEAD(sb_loss_keep_through_reboot_stops);
ATF_TC_BODY(sb_loss_keep_through_reboot_stops, tc)
{
	struct capsule_loss_keep k = { .counted = false };

	ATF_CHECK(capsule_loss_keep_stop_clears(&k, true));
	ATF_CHECK(!capsule_loss_keep_stop_clears(&k, false));
	capsule_loss_keep_counted(&k);
	ATF_CHECK(!capsule_loss_keep_stop_clears(&k, true));
	ATF_CHECK(!capsule_loss_keep_stop_clears(&k, true));
	capsule_loss_keep_start(&k);
	ATF_CHECK(capsule_loss_keep_stop_clears(&k, true));
	ATF_CHECK(capsule_loss_keep_stop_clears(&k, true));
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, reboot_ops_set_howto_and_death);
	ATF_TP_ADD_TC(tp, single_clears_reboot_keeps_howto);
	ATF_TP_ADD_TC(tp, reroot_touches_nothing_else);
	ATF_TP_ADD_TC(tp, rescan_is_state_gated);
	ATF_TP_ADD_TC(tp, catatonia_is_state_gated);
	ATF_TP_ADD_TC(tp, unknown_op_is_invalid);
	ATF_TP_ADD_TC(tp, lifecycle_permits_only_pid1);
	ATF_TP_ADD_TC(tp, kernel_shutdown_signals_map_as_init);
	ATF_TP_ADD_TC(tp, user_signals_request_nothing);
	ATF_TP_ADD_TC(tp, posted_signal_taken_once);
	ATF_TP_ADD_TC(tp, posted_from_signal_handler);
	ATF_TP_ADD_TC(tp, sb_exit_pid1_never_restarts);
	ATF_TP_ADD_TC(tp, sb_exit_daemon_restarts);
	ATF_TP_ADD_TC(tp, sb_loss_limit_stops_loop);
	ATF_TP_ADD_TC(tp, sb_loss_keep_through_reboot_stops);
	return (atf_no_error());
}
