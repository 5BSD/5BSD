#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
#
# Scheduler pins, slice S0: the DTrace sched provider.  The probes are
# declared and mostly fired by the shim and the instance (sched_shim.c,
# sched_ule.c); scripts in the tree and in the field depend on them.  A new
# instance has to fire the same probes at the same points, with the same
# arguments.  See sched_pins.h and
# /home/koryheard/5bsd-designs/sched-s0-pins.md.
#
# Per probe: on-cpu and off-cpu fire for the target when it switches in and
# out; enqueue and dequeue fire with the target's lwpsinfo and psinfo in
# args[0] and args[1] when it is made runnable and chosen; change-pri fires
# when its priority changes; load-change fires on a run queue's load change.
# remain-cpu, surrender and lend-pri are reported, not asserted: they fire
# only on the paths that keep the same thread (sched_switch), preempt it, or
# lend, which a user process cannot make happen on demand under TCG.
#

require_sched_provider()
{
	kldstat -q -m dtrace || atf_skip "DEFERRED_GUEST_SETUP: the dtrace" \
	    "module is not loaded; boot with dtraceall_load=YES"
	if ! dtrace -l -P sched > probes.list 2>&1; then
		# The sched provider's probes carry psinfo.d types (struct thread,
		# struct proc): without kernel CTF in the stage dtrace cannot
		# resolve them, which breaks every provider that uses psinfo.d.
		# That is a stage without usable CTF, not a missing provider.
		if grep -q "failed to resolve type" probes.list; then
			atf_skip "DEFERRED_GUEST_SETUP: no usable kernel CTF in" \
			    "the stage (dtrace -l -P sched: $(head -n 3 probes.list))"
		fi
		atf_fail "dtrace -l -P sched failed: $(cat probes.list)"
	fi
}

# counts MODE: run the helper under dtrace; leaves "name count" in counts.MODE
counts()
{
	local mode=$1 cpu

	cpu=$(( $(sysctl -n hw.ncpu) - 1 ))
	dtrace -q -n '
sched:::on-cpu /pid == $target/ { @c["on-cpu"] = count(); }
sched:::off-cpu /pid == $target/ { @c["off-cpu"] = count(); }
sched:::remain-cpu /pid == $target/ { @c["remain-cpu"] = count(); }
sched:::enqueue /args[1]->pr_pid == $target/ { @c["enqueue"] = count(); }
sched:::dequeue /args[1]->pr_pid == $target/ { @c["dequeue"] = count(); }
sched:::change-pri /args[1]->pr_pid == $target/ { @c["change-pri"] = count(); }
sched:::surrender /args[1]->pr_pid == $target/ { @c["surrender"] = count(); }
sched:::lend-pri /args[1]->pr_pid == $target/ { @c["lend-pri"] = count(); }
sched:::load-change { @c["load-change"] = count(); }
END { printa("%s %@d\n", @c); }' \
	    -c "$(atf_get_srcdir)/sched_pins_helper $mode $cpu" \
	    > counts.$mode 2> dtrace.$mode.err ||
	    atf_fail "dtrace failed: $(cat dtrace.$mode.err)"
	echo "== $mode" ; cat counts.$mode
}

# get MODE NAME: the count of probe NAME, 0 if it never fired
get()
{
	local v

	v=$(awk -v n="$2" '$1 == n { print $2 }' counts.$1)
	echo "${v:-0}"
}

atf_test_case probes_fire
probes_fire_head()
{
	atf_set descr "class: must-keep.  The sched provider's probes on-cpu, off-cpu, enqueue, dequeue and change-pri fire at least ten times for a process that sleeps twenty times and changes its nice value (filtered to that process by pid), and load-change fires at least once (it names no process); the provider lists the nine probes change-pri, dequeue, enqueue, lend-pri, load-change, off-cpu, on-cpu, remain-cpu and surrender.  catches: an instance that drops a probe or fires it with another argument layout (the predicates read args[1]->pr_pid).  control: the same script on a process that never sleeps (spin) fires enqueue and dequeue far fewer times than the sleeper, so the counts follow the behaviour."
	atf_set require.user root
	atf_set timeout 300
}
probes_fire_body()
{
	local m n

	require_sched_provider
	for n in change-pri dequeue enqueue lend-pri load-change off-cpu on-cpu remain-cpu surrender; do
		grep -q "sched.*[[:space:]]$n\$" probes.list ||
		    atf_fail "the provider has no probe $n: $(cat probes.list)"
	done
	counts sleep
	counts spin
	for n in on-cpu off-cpu enqueue dequeue change-pri; do
		m=$(get sleep $n)
		[ "$m" -ge 10 ] || atf_fail "$n fired $m times for the sleeper, want at least 10"
	done
	# load-change carries no process: it fires for any run queue change on
	# any CPU while the target lives, so a count says nothing about the
	# target.  It is only required to be wired (fires at least once).
	m=$(get sleep load-change)
	[ "$m" -ge 1 ] || atf_fail "load-change never fired while the sleeper ran"
	# control: the spinner sleeps never; it is made runnable and chosen far less
	for n in enqueue dequeue; do
		m=$(get spin $n)
		[ "$m" -lt "$(( $(get sleep $n) / 2 ))" ] ||
		    atf_fail "control: $n fired $m times for a process that never sleeps, as often as for the sleeper ($(get sleep $n)): the counts do not follow the behaviour"
	done
}

atf_init_test_cases()
{
	atf_add_test_case probes_fire
}
