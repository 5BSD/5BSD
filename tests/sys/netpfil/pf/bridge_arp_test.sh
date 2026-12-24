# SPDX-License-Identifier: BSD-2-Clause
# Bridge member output must apply ether rules to ARP before IP filtering.
. $(atf_get_srcdir)/utils.subr

atf_test_case arp_egress cleanup
arp_egress_head()
{
	atf_set descr 'bridge member ether output filters ARP and IP-only filtering still passes it'
	atf_set require.user root
}
arp_egress_body()
{
	vnet_init
	[ -c /dev/pf ] || atf_skip "This test requires PF"
	left=$(vnet_mkepair)
	right=$(vnet_mkepair)
	bridge=$(vnet_mkbridge)
	vnet_mkjail arp_router ${left}a ${right}a ${bridge}
	vnet_mkjail arp_source ${left}b
	atf_check -s exit:0 -o ignore -e ignore jail -m name=arp_source allow.raw_sockets=1
	vnet_mkjail arp_target ${right}b
	jexec arp_router ifconfig ${left}a up
	jexec arp_router ifconfig ${right}a up
	jexec arp_router ifconfig ${bridge} addm ${left}a addm ${right}a up
	jexec arp_source ifconfig ${left}b inet 192.0.2.1/24 up
	jexec arp_target ifconfig ${right}b inet 192.0.2.2/24 up
	jexec arp_router sysctl net.link.bridge.pfil_member=1
	jexec arp_router sysctl net.link.bridge.pfil_bridge=0
	jexec arp_router sysctl net.link.bridge.pfil_layer2=0
	pft_set_rules arp_router "ether block drop out quick on ${right}a proto 0x0806 label arp-deny" 'ether pass all' 'pass all no state'
	atf_check -s exit:0 -o ignore -e ignore jexec arp_router pfctl -e
	atf_check -s exit:0 -o ignore -e ignore jexec arp_source ping -c 1 -t 20 192.0.2.2
	atf_check -s exit:0 -o ignore jexec arp_source arp -d 192.0.2.2
	jexec arp_router sysctl net.link.bridge.pfil_layer2=1
	# The rule was loaded before the baseline; verify its counter before the
	# fresh lookup and compare with the counter after the denied request.
	jexec arp_router pfctl -vvs ethernet > arp-before
	atf_check -s exit:0 -o match:'Packets: *0([[:space:]]|$)' sh -c 'sed -n '\''/label "arp-deny"/{n;p;}'\'' arp-before'
	atf_check -s not-exit:0 -o ignore -e ignore jexec arp_source ping -c 1 -t 20 192.0.2.2
	jexec arp_router pfctl -vvs ethernet > arp-after
	atf_check -s exit:0 -o match:'Packets: *[1-9][0-9]*' sh -c 'sed -n '\''/label "arp-deny"/{n;p;}'\'' arp-after'
	pft_set_rules arp_router 'ether pass all' 'pass all no state'
	# Failed resolution can leave an incomplete entry. Deleting it is best
	# effort; the pass below proves a new usable resolution.
	jexec arp_source arp -d 192.0.2.2 >/dev/null 2>&1 || true
	atf_check -s exit:0 -o ignore -e ignore jexec arp_source ping -c 1 -t 20 192.0.2.2
}
arp_egress_cleanup() { vnet_cleanup; }

atf_test_case arp_ingress_before_learning cleanup
arp_ingress_before_learning_head()
{
	atf_set descr 'bridge member ether input filters ARP before MAC learning'
	atf_set require.user root
}
arp_ingress_before_learning_body()
{
	vnet_init
	[ -c /dev/pf ] || atf_skip "This test requires PF"
	left=$(vnet_mkepair)
	right=$(vnet_mkepair)
	bridge=$(vnet_mkbridge)
	vnet_mkjail arp_router ${left}a ${right}a ${bridge}
	vnet_mkjail arp_source ${left}b
	vnet_mkjail arp_target ${right}b
	atf_check -s exit:0 -o ignore -e ignore jail -m name=arp_source allow.raw_sockets=1
	jexec arp_router ifconfig ${left}a up
	jexec arp_router ifconfig ${right}a up
	jexec arp_router ifconfig ${bridge} addm ${left}a addm ${right}a up
	jexec arp_source ifconfig ${left}b inet 192.0.2.1/24 up
	jexec arp_target ifconfig ${right}b inet 192.0.2.2/24 up
	mac=$(jexec arp_source ifconfig ${left}b | awk '/ether / { print $2 }')
	jexec arp_router sysctl net.link.bridge.pfil_member=0
	jexec arp_router sysctl net.link.bridge.pfil_bridge=0
	jexec arp_router sysctl net.link.bridge.pfil_layer2=0
	jexec arp_router sysctl net.link.bridge.pfil_member_l2=1
	jexec arp_router sysctl net.link.bridge.pfil_onlyip=1
	pft_set_rules arp_router "ether block drop in quick on ${left}a proto 0x0806 label arp-ingress-deny" 'ether pass all' 'pass all no state'
	atf_check -s exit:0 -o ignore -e ignore jexec arp_router pfctl -e
	atf_check -s not-exit:0 -o ignore -e ignore jexec arp_source ping -c 1 -t 20 192.0.2.2
	jexec arp_router pfctl -vvs ethernet > arp-ingress
	atf_check -s exit:0 -o match:'Packets: *[1-9][0-9]*' sh -c 'sed -n '\''/label "arp-ingress-deny"/{n;p;}'\'' arp-ingress'
	jexec arp_router ifconfig ${bridge} addr > bridge-addrs
	atf_check -s exit:1 -o ignore grep -i -- "$mac" bridge-addrs
	pft_set_rules arp_router 'ether pass all' 'pass all no state'
	jexec arp_source arp -d 192.0.2.2 >/dev/null 2>&1 || true
	atf_check -s exit:0 -o ignore -e ignore jexec arp_source ping -c 1 -t 20 192.0.2.2
}
arp_ingress_before_learning_cleanup() { vnet_cleanup; }

atf_init_test_cases()
{
	atf_add_test_case arp_egress
	atf_add_test_case arp_ingress_before_learning
}
