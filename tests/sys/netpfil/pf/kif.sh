#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# The lifetime of an interface's kif against packets in pf_test().
#
# pf_test() reads the packet's kif (ifp->if_pf_kif) without PF_LOCK, in the
# net epoch of the packet path, and uses it until it returns.  An interface
# that is renamed (or leaves) meanwhile takes its kif off pf's table: the
# kif must stay allocated until the packet's net epoch is over, no state
# may refer to it, and a reader of its pfik_ifp must allow NULL
# (contrib/openbsd-pf/sys/net/pf_if.c and pf.c, "5BSD: kif epoch").
#
# The cases stop a packet in pf_test() with the packet pause of the test
# kernel (GENERIC-TEST, options PF_TEST_HOOKS; elsewhere they skip
# DEFERRED_TEST_KERNEL_TIER) and rename the interface while it is stopped.
# A rename, unlike a destroy, does not wait for the net epoch
# (if_detach_internal() runs NET_EPOCH_WAIT() before the departure event,
# so a stopped packet would hold a destroy back), and reaches the same free
# in pfi_kif_unref().
#
#   rename_under_packet         stops before pf_counters_inc().  A kernel
#                               that frees the kif at once is caught by the
#                               counter write: with DEBUG_MEMGUARD and
#                               vm.memguard.desc="pf" it faults; without
#                               memguard it lands in freed memory, which
#                               INVARIANTS reports only when that memory is
#                               next allocated.
#   ifbound_state_under_rename  stops before PF_LOCK: no if-bound state may
#                               be created on the unlinked kif
#                               (pf_state_insert() refuses it, counted as
#                               state-insert; a kernel without the refusal
#                               fails pfi_kif_ref()'s assertion).
#   urpf_under_rename           stops an inbound packet before PF_LOCK; a
#                               urpf-failed rule then reads the stale kif's
#                               pfik_ifp, NULL after the rename
#                               (pf_routable_ifp()).

. $(atf_get_srcdir)/utils.subr

PAUSE=debug.pf.test_pause

pause_present()
{
	sysctl -n ${PAUSE}_wait > /dev/null 2>&1 ||
	    atf_skip "DEFERRED_TEST_KERNEL_TIER: needs the pf packet pause (options PF_TEST_HOOKS, GENERIC-TEST)"
}

# pause_arm IFNAME POINT PID: the point (0 before counting, 1 before
# PF_LOCK) and the sending process (0: any thread) first, the name last.
pause_arm()
{
	atf_check -o ignore sysctl ${PAUSE}_point=$2 ${PAUSE}_pid=$3 \
	    ${PAUSE}_ifname=$1
}

# pause_wait SENDER: return once a packet is stopped; fail if SENDER exits
# first without one having reached the point.
pause_wait()
{
	sysctl ${PAUSE}_wait=1 > /dev/null 2>&1 &
	waiter=$!
	pwait -o $1 ${waiter}
	if [ "$(sysctl -n ${PAUSE}_wait)" != 1 ]; then
		kill ${waiter}
		wait ${waiter}
		atf_fail "no packet reached the pause point"
	fi
	wait ${waiter}
}

# gated COMMAND...: start COMMAND in the background, held until "go" is
# written to the fifo "gate".  It is exec'd (and jexec execs its command),
# so ${gated} is the pid of the process that sends.
gated()
{
	mkfifo gate
	( read go < gate; exec "$@" ) > /dev/null 2>&1 &
	gated=$!
}

state_inserts()
{
	jexec alcatraz pfctl -si | awk '$1 == "state-insert" { print $2 }'
}

# One epair, the b half in the jail alcatraz with pf enabled.
setup_jail()
{
	pft_init

	epair=$(vnet_mkepair)
	ifconfig ${epair}a 192.0.2.1/24 up
	vnet_mkjail alcatraz ${epair}b
	# No IPv6 on the jail side: no neighbor discovery or MLD of its own.
	jexec alcatraz ifconfig ${epair}b inet6 ifdisabled
	jexec alcatraz ifconfig ${epair}b 192.0.2.2/24 up
	jexec alcatraz pfctl -e
	pft_set_rules alcatraz "pass"
	# The path works, and the address is resolved before any pause.
	atf_check -s exit:0 -o ignore jexec alcatraz ping -c 1 192.0.2.1
}

# A packet left stopped holds the net epoch: let it go before the
# interfaces are destroyed (a destroy waits for the epoch).
pause_cleanup()
{
	sysctl ${PAUSE}_ifname= > /dev/null 2>&1
	if [ "$(sysctl -n ${PAUSE}_wait 2> /dev/null)" = 1 ]; then
		sysctl ${PAUSE}_release=1 > /dev/null 2>&1
	fi
	sysctl ${PAUSE}_point=0 ${PAUSE}_pid=0 > /dev/null 2>&1
	pft_cleanup
}

atf_test_case "rename_under_packet" "cleanup"
rename_under_packet_head()
{
	atf_set descr 'Rename an interface while a packet on it is between its kif read and pf_counters_inc()'
	atf_set require.user root
}

rename_under_packet_body()
{
	pause_present
	setup_jail

	gated jexec alcatraz ping -c 1 192.0.2.1
	pause_arm ${epair}b 0 ${gated}
	echo go > gate
	pause_wait ${gated}

	# The old name's kif leaves pf's table while the packet holds it.
	vnet_ifrename_jail alcatraz ${epair}b ${epair}r
	atf_check -o ignore sysctl ${PAUSE}_release=1

	# The packet has counted; the sender may wait for its reply.
	kill ${gated} 2> /dev/null
	wait ${gated}

	# pf goes on filtering on the interface under its new name.
	atf_check -o match:"^${epair}r" jexec alcatraz pfctl -s Interfaces -i ${epair}r
	atf_check -s exit:0 -o ignore jexec alcatraz ping -c 1 192.0.2.1
}

rename_under_packet_cleanup()
{
	pause_cleanup
}

atf_test_case "ifbound_state_under_rename" "cleanup"
ifbound_state_under_rename_head()
{
	atf_set descr 'A packet whose interface is renamed before PF_LOCK creates no if-bound state on the old kif'
	atf_set require.user root
}

ifbound_state_under_rename_body()
{
	pause_present
	setup_jail

	# This flushes the states: none may hold the old kif, or the rename
	# would not unlink it.
	pft_set_rules alcatraz "set state-policy if-bound" "pass inet"
	before=$(state_inserts)

	gated jexec alcatraz ping -c 1 192.0.2.1
	pause_arm ${epair}b 1 ${gated}
	echo go > gate
	pause_wait ${gated}
	vnet_ifrename_jail alcatraz ${epair}b ${epair}r
	atf_check -o ignore sysctl ${PAUSE}_release=1
	kill ${gated} 2> /dev/null
	wait ${gated}

	# The stopped packet's state was refused, and none names the old kif.
	after=$(state_inserts)
	[ "${after}" -eq $((before + 1)) ] ||
	    atf_fail "state-insert counter ${before} -> ${after}, expected one refusal"
	atf_check -o not-match:"^${epair}b " jexec alcatraz pfctl -ss

	# Under the new name a packet creates its state on the new kif.
	atf_check -s exit:0 -o ignore jexec alcatraz ping -c 1 192.0.2.1
	atf_check -o match:"^${epair}r " jexec alcatraz pfctl -ss
}

ifbound_state_under_rename_cleanup()
{
	pause_cleanup
}

atf_test_case "urpf_under_rename" "cleanup"
urpf_under_rename_head()
{
	atf_set descr 'A urpf-failed rule on a packet whose interface is renamed before PF_LOCK'
	atf_set require.user root
}

urpf_under_rename_body()
{
	pause_present
	setup_jail

	# Every packet is filtered (no state); urpf is checked inbound.
	pft_set_rules alcatraz "pass no state" "block in from urpf-failed"
	atf_check -s exit:0 -o ignore ping -c 1 192.0.2.2

	# epair's task delivers the inbound packet, not the sender's thread:
	# any thread takes the point (the jail side sends nothing itself).
	gated ping -c 1 192.0.2.2
	pause_arm ${epair}b 1 0
	echo go > gate
	pause_wait ${gated}
	vnet_ifrename_jail alcatraz ${epair}b ${epair}r
	atf_check -o ignore sysctl ${PAUSE}_release=1
	kill ${gated} 2> /dev/null
	wait ${gated}

	# Under the new name the urpf check passes again.
	atf_check -s exit:0 -o ignore ping -c 1 192.0.2.2
}

urpf_under_rename_cleanup()
{
	pause_cleanup
}

atf_init_test_cases()
{
	atf_add_test_case "rename_under_packet"
	atf_add_test_case "ifbound_state_under_rename"
	atf_add_test_case "urpf_under_rename"
}
