#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# The lifetime of the rule, anchor rule and ruleset a packet matched,
# against a ruleset change while the packet is still in pf_test().
#
# pf_test() matches a packet under PF_LOCK and then, after PF_UNLOCK(),
# goes on using what it matched: the rule's scrub, priority, queue, delay
# and divert settings, pflog (the rule, the anchor rule and the name of the
# matched ruleset's anchor) and the rule, anchor rule and table counters.
# OpenBSD relies on its NET_LOCK to keep a ruleset commit away meanwhile;
# 5BSD's packet path takes no NET_LOCK, and runs inside the net epoch.  A
# rule or anchor that a change removes must stay allocated until the
# packet's net epoch is over, while what the rule held (its tables) goes at
# once (contrib/openbsd-pf/sys/net/pf_ioctl.c, pf_ruleset.c, pf_table.c,
# "5BSD: rule epoch").
#
# The cases stop a packet in pf_test() with the packet pause of the test
# kernel (GENERIC-TEST, options PF_TEST_HOOKS; elsewhere they skip
# DEFERRED_TEST_KERNEL_TIER) at debug.pf.test_pause_point 2, just after
# filtering and PF_UNLOCK(), change the ruleset while it is stopped and
# let it go:
#
#   commit_under_packet        a stateless rule using a table is replaced
#                              by a ruleset commit (DIOCXCOMMIT): the rule
#                              is freed and its table destroyed.  A kernel
#                              that frees the rule at once is caught by the
#                              packet's next read of it: with DEBUG_MEMGUARD
#                              and vm.memguard.desc="pfrule" it faults.  The
#                              removed rule's table pointer is NULL by then
#                              (pf_tbladdr_remove()), which the packet's
#                              table counter update must allow.
#   anchor_flush_under_packet  a packet with IP options dropped by a rule in
#                              the anchor a/b (reached through "anchor a/*")
#                              is logged after PF_UNLOCK() with the name of
#                              its ruleset's anchor; flushing a/b frees the
#                              rule and the anchor.  With vm.memguard.desc=
#                              "pfrule" a kernel that frees the rule at once
#                              faults; with "pfanchor", one that frees the
#                              anchor at once.

. $(atf_get_srcdir)/utils.subr

PAUSE=debug.pf.test_pause
# debug.pf.test_pause_point: after filtering and PF_UNLOCK()
UNLOCKED=2

pause_present()
{
	sysctl -n ${PAUSE}_wait > /dev/null 2>&1 ||
	    atf_skip "DEFERRED_TEST_KERNEL_TIER: needs the pf packet pause (options PF_TEST_HOOKS, GENERIC-TEST)"
	# A kernel whose pause has no point 2 refuses it.
	sysctl ${PAUSE}_point=${UNLOCKED} > /dev/null 2>&1 ||
	    atf_fail "the pf packet pause has no point ${UNLOCKED}"
	sysctl ${PAUSE}_point=0 > /dev/null
}

# pause_arm IFNAME PID: point 2 and the sending process first, the name
# last.
pause_arm()
{
	atf_check -o ignore sysctl ${PAUSE}_point=${UNLOCKED} ${PAUSE}_pid=$2 \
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

# Packets pflog0 in the jail has logged.
pflog_packets()
{
	jexec alcatraz netstat -n -I pflog0 | awk 'NR == 2 { print $(NF - 2) }'
}

atf_test_case "commit_under_packet" "cleanup"
commit_under_packet_head()
{
	atf_set descr 'Replace the stateless rule (with a table) a packet matched while the packet is after PF_UNLOCK()'
	atf_set require.user root
}

commit_under_packet_body()
{
	pause_present
	setup_jail

	# Every packet is filtered by this rule (no state).
	pft_set_rules alcatraz "table <t> { 192.0.2.0/24 }" \
	    "pass from <t> no state"
	atf_check -s exit:0 -o ignore jexec alcatraz ping -c 1 192.0.2.1

	gated jexec alcatraz ping -c 1 192.0.2.1
	pause_arm ${epair}b ${gated}
	echo go > gate
	pause_wait ${gated}

	# A commit (no flush) replaces the rule; the table goes with it,
	# while the packet still holds the rule.
	pft_set_rules noflush alcatraz "pass"
	atf_check -o empty jexec alcatraz pfctl -s Tables
	atf_check -o ignore sysctl ${PAUSE}_release=1

	# The packet has passed; the sender may wait for its reply.
	kill ${gated} 2> /dev/null
	wait ${gated}

	# pf goes on filtering with the new ruleset.
	atf_check -o match:"^pass all" jexec alcatraz pfctl -s rules
	atf_check -s exit:0 -o ignore jexec alcatraz ping -c 1 192.0.2.1
}

commit_under_packet_cleanup()
{
	pause_cleanup
}

atf_test_case "anchor_flush_under_packet" "cleanup"
anchor_flush_under_packet_head()
{
	atf_set descr 'Flush the anchor whose rule dropped a packet while the packet is after PF_UNLOCK(), before pflog'
	atf_set require.user root
}

anchor_flush_under_packet_body()
{
	pause_present
	setup_jail
	if ! jexec alcatraz ifconfig pflog0 create up > /dev/null 2>&1; then
		atf_skip "This test requires pflog"
	fi

	# A packet with IP options meets a pass rule without allow-opts in
	# a/b: it is dropped and logged (PF_LOG_FORCE) after PF_UNLOCK(),
	# with the anchor rule "a/*" and the ruleset of a/b.
	pft_set_rules alcatraz 'anchor "a/*"'
	echo "pass" | atf_check jexec alcatraz pfctl -a a/b -f -
	atf_check -o match:"^  a/b$" jexec alcatraz pfctl -a a -s Anchors
	logged=$(pflog_packets)

	gated jexec alcatraz ping -R -c 1 192.0.2.1
	pause_arm ${epair}b ${gated}
	echo go > gate
	pause_wait ${gated}

	# Flushing a/b frees its rule and, empty and unreferenced, the anchor.
	atf_check -e ignore jexec alcatraz pfctl -a a/b -F rules
	atf_check -o not-match:"a/b" jexec alcatraz pfctl -a a -s Anchors
	atf_check -o ignore sysctl ${PAUSE}_release=1

	# The packet was dropped: the sender waits for a reply in vain.
	kill ${gated} 2> /dev/null
	wait ${gated}

	# It was logged once, with its ruleset's name read after the flush.
	[ "$(pflog_packets)" -eq $((logged + 1)) ] ||
	    atf_fail "pflog0 packets ${logged} -> $(pflog_packets), expected one more"

	# No rule is left under a/*: packets pass.
	atf_check -s exit:0 -o ignore jexec alcatraz ping -c 1 192.0.2.1
}

anchor_flush_under_packet_cleanup()
{
	pause_cleanup
}

atf_init_test_cases()
{
	atf_add_test_case "commit_under_packet"
	atf_add_test_case "anchor_flush_under_packet"
}
