# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard
#
# Controls for pf_find_state()'s use of an inpcb's cached state key (commit
# 3f225b1a9f1).  These cases do NOT discriminate that change: all of them
# also pass with the change reverted (run8 stage J, 2026-12-06, 3/3 passed,
# vmrun8-J.log).  With a floating keep-state ruleset a reply matched against
# another peer's state is still a valid keep-state match and is not blocked.
# The pin for 3f225b1a9f1 is udp_state_cond_test (9/9 pass with the change,
# 9/9 fail with it reverted, run8 stages I and J).  These cases keep the
# observable behaviour (one state per client socket, answers reach the right
# peer) from regressing.
. $(atf_get_srcdir)/../../../common/vnet.subr

inpcb_topology()
{
	vnet_init
	kldstat -q -m pf || atf_skip "pf is not loaded"
	e1=$(vnet_mkepair)
	e2=$(vnet_mkepair)
	vnet_mkjail pfsrv ${e1}b ${e2}b
	vnet_mkjail pfpeera ${e1}a
	vnet_mkjail pfpeerb ${e2}a
	jexec pfsrv ifconfig ${e1}b inet 192.0.2.2/30 up
	jexec pfsrv ifconfig ${e2}b inet 198.51.100.2/30 up
	jexec pfpeera ifconfig ${e1}a inet 192.0.2.1/30 up
	jexec pfpeerb ifconfig ${e2}a inet 198.51.100.1/30 up
	printf '%s\n' \
	    'block all' \
	    'pass in proto { udp tcp } from any to any port 5000 keep state' |
	    atf_check -s exit:0 -o ignore -e ignore jexec pfsrv pfctl -f -
	atf_check -s exit:0 -o ignore -e ignore jexec pfsrv pfctl -e
	helper=$(atf_get_srcdir)/inpcb_state_key.py
}

wait_ready()
{
	n=0
	until grep -q ready $1; do
		n=$((n + 1))
		[ $n -lt 100 ] || atf_fail "server did not start"
		sleep 0.1
	done
}

# Control, not a pin: the server answers the peer it just heard from, so the
# state key cached on the socket is always the right one and the case also
# passes on a kernel without the pf_find_state change.
atf_test_case udp_unconnected_two_peers cleanup
udp_unconnected_two_peers_head()
{
	atf_set descr 'Control: one unconnected UDP socket answers two peers in turn'
	atf_set require.user root
	atf_set require.progs python3.12
}
udp_unconnected_two_peers_body()
{
	inpcb_topology
	jexec pfsrv python3.12 $helper serve-udp 4 > server.out 2>&1 &
	wait_ready server.out
	# Alternate peers so the cached key from the first flow is stale for
	# the second, then valid again.
	atf_check -s exit:0 jexec pfpeera python3.12 $helper udp 192.0.2.2 a1
	atf_check -s exit:0 jexec pfpeerb python3.12 $helper udp 198.51.100.2 b1
	atf_check -s exit:0 jexec pfpeera python3.12 $helper udp 192.0.2.2 a2
	atf_check -s exit:0 jexec pfpeerb python3.12 $helper udp 198.51.100.2 b2
	wait
	# Each client run is a new socket with its own ephemeral port, so the
	# four exchanges are four flows, each with its own state.  Every reply
	# above only passed because it found its own flow's state.
	jexec pfsrv pfctl -ss > states.out
	atf_check -s exit:0 -o inline:'4\n' sh -c "grep -c 'udp.*:5000' states.out"
}
udp_unconnected_two_peers_cleanup() { vnet_cleanup; }

# Control, not a pin.  The server hears both peers before it answers either,
# so the state key cached on its socket belongs to the last peer heard and the
# first answer goes to the other flow.  Without the pf_find_state change that
# answer still finds a valid keep-state state, so this case also passes on the
# reverted kernel (run8 stage J).
atf_test_case udp_reply_to_earlier_peer cleanup
udp_reply_to_earlier_peer_head()
{
	atf_set descr 'An unconnected UDP socket answers a peer other than the last it heard'
	atf_set require.user root
	atf_set require.progs python3.12
}
udp_reply_to_earlier_peer_body()
{
	inpcb_topology
	jexec pfsrv python3.12 $helper serve-udp-batch 2 > server.out 2>&1 &
	wait_ready server.out
	jexec pfpeera python3.12 $helper udp 192.0.2.2 a1 > clienta.out 2>&1 &
	pa=$!
	jexec pfpeerb python3.12 $helper udp 198.51.100.2 b1 > clientb.out 2>&1 &
	pb=$!
	wait $pa
	ra=$?
	wait $pb
	rb=$?
	wait
	[ $ra -eq 0 ] || atf_fail "peer a got no reply: $(cat clienta.out)"
	[ $rb -eq 0 ] || atf_fail "peer b got no reply: $(cat clientb.out)"
}
udp_reply_to_earlier_peer_cleanup() { vnet_cleanup; }

atf_test_case tcp_control cleanup
tcp_control_head()
{
	atf_set descr 'TCP through the same rules is unaffected (control)'
	atf_set require.user root
	atf_set require.progs python3.12
}
tcp_control_body()
{
	inpcb_topology
	jexec pfsrv python3.12 $helper serve-tcp 2 > server.out 2>&1 &
	wait_ready server.out
	atf_check -s exit:0 jexec pfpeera python3.12 $helper tcp 192.0.2.2 a1
	atf_check -s exit:0 jexec pfpeerb python3.12 $helper tcp 198.51.100.2 b1
	wait
}
tcp_control_cleanup() { vnet_cleanup; }

atf_init_test_cases()
{
	atf_add_test_case udp_unconnected_two_peers
	atf_add_test_case udp_reply_to_earlier_peer
	atf_add_test_case tcp_control
}
