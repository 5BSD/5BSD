#
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
#
# NS0-10, NS0-11 and NS0-12 (network-stacks-and-broker.md section 13):
# bridge member filtering and learning as dev has them.  Each case builds
# its own vnet jails: a "router" jail holding the bridge and its members,
# and one jail per station on the far side of each epair.  Nothing in the
# host vnet changes.  OC-1 (member link-layer input filtering, learning off,
# static entries) is expected to flip NS0-10 and NS0-12; see the Makefile.

. $(atf_get_srcdir)/../../netpfil/pf/utils.subr

FRAME=$(atf_get_srcdir)/ns0_frame

# The pings below bound their own waits with -t 5, on the success path
# too: under heavy host load a late reply fails the case (ping exit 2),
# which the evidence check reads as load, not as a regression.

# ns0_station jail if address: an IPv4 station with IPv6 disabled, so the
# only frames it sends are the ones a case asks for.
ns0_station()
{
	jexec $1 ifconfig $2 inet6 ifdisabled -auto_linklocal
	jexec $1 ifconfig $2 inet $3/24 up
}

# ns0_mac var jail if: set var to the interface's link-layer address.
# 5BSD's ifconfig prints it as "lladdr"; FreeBSD's prints "ether".  The
# helpers here set variables instead of printing, so that none of them runs
# in a command substitution, where atf_fail would end only the subshell.
ns0_mac()
{
	_mac=$(jexec $2 ifconfig $3 |
	    awk '$1 == "lladdr" || $1 == "ether" { print $2; exit }')
	[ -n "${_mac}" ] || atf_fail "no link-layer address for $3 in $2"
	eval "$1=\${_mac}"
}

# ns0_rules jail rule...: load exactly these rules into the jail's pf.
ns0_rules()
{
	_j=$1
	shift
	printf '%s\n' "$@" | jexec ${_j} pfctl -q -f - ||
	    atf_fail "pfctl rejected the rules in ${_j}"
	jexec ${_j} pfctl -q -e 2>/dev/null
	jexec ${_j} pfctl -si | grep -q '^Status: Enabled' ||
	    atf_fail "pf is not enabled in ${_j}"
}

# ns0_label_packets jail label: set ns0_packets to the packet counter of
# the rule with that label (ether and IP rules both).  A label that no
# loaded rule carries fails the case.
ns0_label_packets()
{
	ns0_packets=$({ jexec $1 pfctl -vvs ethernet; jexec $1 pfctl -vvs rules; } |
	    awk -v l="label \"$2\"" '
		index($0, l) { want = 1; next }
		want && /Packets:/ {
			for (i = 1; i <= NF; i++)
				if ($i == "Packets:") { print $(i + 1); exit }
		}')
	[ -n "${ns0_packets}" ] ||
	    atf_fail "no packet counter for a rule labelled $2 in $1"
}

# ns0_watch_start jail if stop count [dstmac]: start the frame watcher in
# the background and return once it is attached (it writes "ready" to
# descriptor 3; an early exit closes the FIFO and the read sees EOF).
ns0_watch_start()
{
	rm -f watch.fifo watch.out
	mkfifo watch.fifo
	jexec "$@" 3>watch.fifo > watch.out 2>watch.err &
	ns0_watch_pid=$!
	read _ready < watch.fifo
	[ "${_ready}" = ready ] ||
	    atf_fail "frame watcher did not attach: $(tr "\n" " " < watch.err)"
}

# ns0_watch_count: wait for the watcher to see its stop frame and set
# ns0_count to how many counted frames came before it.
ns0_watch_count()
{
	wait ${ns0_watch_pid} ||
	    atf_fail "frame watcher failed: $(tr "\n" " " < watch.err)"
	ns0_count=$(awk '$1 == "count" { print $2 }' watch.out)
	[ -n "${ns0_count}" ] || atf_fail "frame watcher reported no count"
}

ns0_bridge_setup()
{
	vnet_init
	[ -c /dev/pf ] || atf_skip "This test requires pf"
	[ -c /dev/bpf ] || atf_skip "This test requires bpf"
	left=$(vnet_mkepair)
	right=$(vnet_mkepair)
	bridge=$(vnet_mkbridge)
	vnet_mkjail ns0_router ${left}a ${right}a ${bridge}
	vnet_mkjail ns0_left ${left}b
	vnet_mkjail ns0_right ${right}b
	jexec ns0_router ifconfig ${left}a inet6 ifdisabled -auto_linklocal up
	jexec ns0_router ifconfig ${right}a inet6 ifdisabled -auto_linklocal up
	jexec ns0_router ifconfig ${bridge} inet6 ifdisabled -auto_linklocal
	jexec ns0_router ifconfig ${bridge} addm ${left}a addm ${right}a up
	ns0_station ns0_left ${left}b 192.0.2.1
	ns0_station ns0_right ${right}b 192.0.2.2
	# Member filtering only: pfil(9) on the bridge interface and the
	# bridge's own link-layer output hook stay off.
	atf_check -s exit:0 -o ignore jexec ns0_router sysctl net.link.bridge.pfil_member=1
	atf_check -s exit:0 -o ignore jexec ns0_router sysctl net.link.bridge.pfil_bridge=0
	atf_check -s exit:0 -o ignore jexec ns0_router sysctl net.link.bridge.pfil_layer2=0
}

atf_test_case ns0_10_member_ether_rule_not_evaluated cleanup
ns0_10_member_ether_rule_not_evaluated_head()
{
	atf_set descr 'NS0-10: an ether rule on a bridge member filters no forwarded frame; it sees only the local copy of a broadcast'
	atf_set require.user root
}
ns0_10_member_ether_rule_not_evaluated_body()
{
	ns0_bridge_setup
	ns0_rules ns0_router \
	    "ether block drop in quick on ${left}a label ns0-10-member" \
	    'ether pass all' 'pass all no state'
	# The left station's ARP request (broadcast) and its echo request
	# (unicast) both enter the bridge on the member the rule names, and
	# both are bridged although the rule blocks: the ping and the ARP
	# entry succeed.  The only link-layer input hook is the pfil call in
	# ether_demux() (if_ethersubr.c), which a frame reaches only when
	# bridge_input() returns it for local delivery.  A forwarded frame
	# never gets there: bridge_forward() runs the link hook only outward,
	# and only with pfil_layer2=1 (bridge_pfil()).
	atf_check -s exit:0 -o ignore jexec ns0_left ping -c 1 -t 5 192.0.2.2
	atf_check -s exit:0 -o match:"192.0.2.2.*expires" \
	    jexec ns0_left arp -n 192.0.2.2
	# For a broadcast, bridge_input() forwards a copy and returns the
	# original, still received on the member, for local processing; that
	# original passes ether_demux() on the member, where the rule counts
	# and drops it.  So each ARP request is counted once (one, or more if
	# the station retransmitted under load) and still reaches the right
	# station.  FreeBSD main has the same bridge_input()/ether_demux()
	# code; this is not a 5BSD change.
	ns0_label_packets ns0_router ns0-10-member
	[ "${ns0_packets}" -ge 1 ] ||
	    atf_fail "the member's ether rule saw no ARP request (${ns0_packets} packets)"
	arp_packets=${ns0_packets}
	# A unicast frame for another station is forwarded and never handed
	# up, so the rule does not see it: with ARP resolved on both stations
	# a second ping is only the bridged echo request (on the member) and
	# reply (on the other member), and the counter stays where it was.
	atf_check -s exit:0 -o ignore jexec ns0_left ping -c 1 -t 5 192.0.2.2
	ns0_label_packets ns0_router ns0-10-member
	[ "${ns0_packets}" = "${arp_packets}" ] ||
	    atf_fail "the member's ether rule saw a bridged unicast frame (${arp_packets} to ${ns0_packets} packets)"
	# Control: the same rule acts on the interface once it is not a
	# member, so it was loaded and matches this traffic.  The watcher on
	# the interface sees the marker only after the epair's queue has run
	# the IPv4 frame ahead of it through ether_demux() and the rule.
	jexec ns0_router ifconfig ${bridge} deletem ${left}a
	ns0_mac lmac ns0_left ${left}b
	ns0_watch_start ns0_router ${FRAME} watch ${left}a 88b6 0800
	atf_check -s exit:0 jexec ns0_left ${FRAME} send ${left}b ${lmac} \
	    ff:ff:ff:ff:ff:ff 0800
	atf_check -s exit:0 jexec ns0_left ${FRAME} send ${left}b ${lmac} \
	    ff:ff:ff:ff:ff:ff 88b6
	ns0_watch_count
	ns0_label_packets ns0_router ns0-10-member
	[ "${ns0_packets}" -gt "${arp_packets}" ] ||
	    atf_fail "control: rule on a non-member counted no new packet (${arp_packets} to ${ns0_packets})"
}
ns0_10_member_ether_rule_not_evaluated_cleanup()
{
	vnet_cleanup
}

# ns0_11_send: inject one 0x88b5 frame and then an IPv4 frame from the left
# station; the right station's watcher stops at the IPv4 frame, and
# ns0_count is how many 0x88b5 frames came first.
ns0_11_send()
{
	ns0_mac lmac ns0_left ${left}b
	ns0_watch_start ns0_right ${FRAME} watch ${right}b 0800 88b5
	jexec ns0_left ${FRAME} send ${left}b ${lmac} ff:ff:ff:ff:ff:ff 88b5 &&
	    jexec ns0_left ${FRAME} send ${left}b ${lmac} ff:ff:ff:ff:ff:ff 0800 ||
	    { kill ${ns0_watch_pid}; atf_fail "cannot send frames"; }
	ns0_watch_count
}

atf_test_case ns0_11_non_ip_with_onlyip_off cleanup
ns0_11_non_ip_with_onlyip_off_head()
{
	atf_set descr 'NS0-11: with pfil_onlyip=0 a non-IP frame from a member is bridged; with 1 it is dropped'
	atf_set require.user root
}
ns0_11_non_ip_with_onlyip_off_body()
{
	# Under options RSS an IPv4 stop frame can overtake a non-IP frame
	# on epair(4) (rss_soft_m2cpuid_v4 versus bucket 0).
	if [ "$(sysctl -n kern.features.rss 2>/dev/null)" = 1 ]; then
		atf_skip "the stop frame needs a kernel without options RSS"
	fi
	ns0_bridge_setup
	ns0_rules ns0_router 'ether pass all' 'pass all no state'
	# The stop frame needs a working bridge: prove it first.
	atf_check -s exit:0 -o ignore jexec ns0_left ping -c 1 -t 5 192.0.2.2
	atf_check -s exit:0 -o ignore jexec ns0_router sysctl net.link.bridge.pfil_onlyip=0
	ns0_11_send
	[ "${ns0_count}" = 1 ] ||
	    atf_fail "pfil_onlyip=0: expected 1 non-IP frame bridged, saw ${ns0_count}"
	# Control: dev's default drops it.
	atf_check -s exit:0 -o ignore jexec ns0_router sysctl net.link.bridge.pfil_onlyip=1
	ns0_11_send
	[ "${ns0_count}" = 0 ] ||
	    atf_fail "pfil_onlyip=1: expected the non-IP frame dropped, saw ${ns0_count}"
}
ns0_11_non_ip_with_onlyip_off_cleanup()
{
	vnet_cleanup
}

atf_test_case ns0_12_learning_before_ip_filter cleanup
ns0_12_learning_before_ip_filter_head()
{
	atf_set descr 'NS0-12: a forged source MAC whose IP is dropped is still learned, and unicast follows it'
	atf_set require.user root
}
ns0_12_learning_before_ip_filter_body()
{
	ns0_bridge_setup
	# A third member for the sender; left is the forger, right the victim.
	third=$(vnet_mkepair)
	ifconfig ${third}a vnet ns0_router
	vnet_mkjail ns0_sender ${third}b
	jexec ns0_router ifconfig ${third}a inet6 ifdisabled -auto_linklocal up
	jexec ns0_router ifconfig ${bridge} addm ${third}a
	ns0_station ns0_sender ${third}b 192.0.2.4
	# Non-IP marker frames must cross the bridge.
	atf_check -s exit:0 -o ignore jexec ns0_router sysctl net.link.bridge.pfil_onlyip=0
	ns0_rules ns0_router 'ether pass all' 'pass all no state' \
	    "block drop in quick on ${left}a inet from 192.0.2.99 label ns0-12-forged"
	ns0_mac lmac ns0_left ${left}b
	ns0_mac vmac ns0_right ${right}b
	# The victim is learned on its own member, and the sender resolves it.
	atf_check -s exit:0 -o ignore jexec ns0_sender ping -c 1 -t 5 192.0.2.2
	atf_check -s exit:0 -o match:"${vmac}.*${right}a" \
	    jexec ns0_router ifconfig ${bridge} addr
	# The forger sends an IPv4 frame with the victim's source MAC.
	atf_check -s exit:0 jexec ns0_left ${FRAME} send ${left}b ${vmac} \
	    ff:ff:ff:ff:ff:ff 0800
	# The marker trails the forged frame through the same queues; once it
	# reaches the victim the bridge has processed the forged frame.
	ns0_watch_start ns0_right ${FRAME} watch ${right}b 88b6 88b6
	atf_check -s exit:0 jexec ns0_left ${FRAME} send ${left}b ${lmac} \
	    ff:ff:ff:ff:ff:ff 88b6
	ns0_watch_count
	ns0_label_packets ns0_router ns0-12-forged
	[ "${ns0_packets}" -gt 0 ] ||
	    atf_fail "the IP rule did not drop the forged frame (${ns0_packets} packets)"
	atf_check -s exit:0 -o match:"${vmac}.*${left}a" \
	    jexec ns0_router ifconfig ${bridge} addr
	# Unicast for the victim now goes to the forger's member.
	ns0_mac smac ns0_sender ${third}b
	ns0_watch_start ns0_left ${FRAME} watch ${left}b 88b6 0800 ${vmac}
	atf_check -s exit:0 jexec ns0_sender ${FRAME} send ${third}b ${smac} \
	    ${vmac} 0800
	atf_check -s exit:0 jexec ns0_sender ${FRAME} send ${third}b ${smac} \
	    ${lmac} 88b6
	ns0_watch_count
	[ "${ns0_count}" -ge 1 ] ||
	    atf_fail "unicast for the victim did not reach the forger's member (${ns0_count})"
}
ns0_12_learning_before_ip_filter_cleanup()
{
	vnet_cleanup
}

atf_init_test_cases()
{
	atf_add_test_case ns0_10_member_ether_rule_not_evaluated
	atf_add_test_case ns0_11_non_ip_with_onlyip_off
	atf_add_test_case ns0_12_learning_before_ip_filter
}
