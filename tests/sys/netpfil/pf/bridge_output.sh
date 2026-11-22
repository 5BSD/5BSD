# SPDX-License-Identifier: BSD-2-Clause
# Local and routed output must reach the selected member's outbound PF hook.
. $(atf_get_srcdir)/utils.subr

bridge_output_check()
{
	path=$1
	flood=$2
	pft_init
	left=$(vnet_mkepair)
	right=$(vnet_mkepair)
	input=$(vnet_mkepair)
	bridge=$(vnet_mkbridge)
	vnet_mkjail router ${left}a ${right}a ${input}a ${bridge}
	vnet_mkjail left ${left}b
	vnet_mkjail right ${right}b
	vnet_mkjail source ${input}b
	jexec router sysctl -n net.link.bridge.pfil_local_phys_out >/dev/null ||
	    atf_skip 'kernel lacks local member output filtering'
	atf_check -o inline:'0\n' jexec router sysctl -n net.link.bridge.pfil_local_phys_out
	jexec router ifconfig ${left}a up
	jexec router ifconfig ${right}a up
	jexec router ifconfig ${bridge} addm ${left}a addm ${right}a up
	jexec left ifconfig ${left}b inet 192.0.2.3/24 up
	jexec right ifconfig ${right}b inet 192.0.2.2/24 up
	if [ "$path" = member ]; then
		jexec router ifconfig ${left}a inet 192.0.2.1/24
	else
		jexec router ifconfig ${bridge} inet 192.0.2.1/24
	fi
	jexec router ifconfig ${input}a inet 198.51.100.1/24 up
	jexec source ifconfig ${input}b inet 198.51.100.2/24 up
	jexec source route add default 198.51.100.1
	jexec right route add default 192.0.2.1
	jexec router sysctl net.inet.ip.forwarding=1
	jexec router sysctl net.link.bridge.pfil_member=1
	jexec router sysctl net.link.bridge.pfil_bridge=0
	jexec router sysctl net.link.bridge.pfil_local_phys=1
	origin=router
	[ "$path" = routed ] && origin=source
	mac=$(jexec right ifconfig ${right}b | awk '/^[[:space:]]*(ether|lladdr) / {print $2; exit}')
	[ -n "$mac" ] || atf_fail 'missing destination MAC'
	jexec router arp -s 192.0.2.2 "$mac"
	jexec router pfctl -e
	pft_set_rules router 'pass all no state' \
	    "block out quick on ${right}a inet proto icmp to 192.0.2.2 label member-right" \
	    "block out quick on ${left}a inet proto icmp to 192.0.2.2 label member-left"
	# With the default, these packets bypass the member hook.
	atf_check -s exit:0 -o ignore jexec "$origin" ping -c 1 -t 20 192.0.2.2
	jexec router sysctl net.link.bridge.pfil_local_phys_out=1
	if [ "$flood" = yes ]; then
		# Static ARP prevents a new ARP exchange from relearning the FDB.
		jexec router ifconfig ${bridge} flushall
	fi
	atf_check -s exit:2 -o ignore jexec "$origin" ping -c 1 -t 5 192.0.2.2
	count=$(jexec router pfctl -s labels | awk '$1 == "member-right" {print $3}')
	[ "${count:-0}" -gt 0 ] || atf_fail 'destination member did not block output'
	if [ "$flood" = yes ]; then
		count=$(jexec router pfctl -s labels | awk '$1 == "member-left" {print $3}')
		[ "${count:-0}" -gt 0 ] || atf_fail 'second flooded copy bypassed member filter'
	fi
	# A positive control after the denial also verifies surviving mbuf ownership.
	pft_set_rules router 'pass all no state'
	atf_check -s exit:0 -o ignore jexec "$origin" ping -c 1 -t 20 192.0.2.2
}

atf_test_case bridge_known cleanup
bridge_known_head()
{
	atf_set descr 'bridge output filters each known unicast member'
	atf_set require.user root
	atf_set timeout 300
}
bridge_known_body()
{
	bridge_output_check bridge no
}
bridge_known_cleanup()
{
	pft_cleanup
}

atf_test_case bridge_flood cleanup
bridge_flood_head()
{
	atf_set descr 'bridge output filters each flooded member'
	atf_set require.user root
	atf_set timeout 300
}
bridge_flood_body()
{
	bridge_output_check bridge yes
}
bridge_flood_cleanup()
{
	pft_cleanup
}

atf_test_case member_known cleanup
member_known_head()
{
	atf_set descr 'member output filters each known unicast member'
	atf_set require.user root
	atf_set timeout 300
}
member_known_body()
{
	bridge_output_check member no
}
member_known_cleanup()
{
	pft_cleanup
}

atf_test_case member_flood cleanup
member_flood_head()
{
	atf_set descr 'member output filters each flooded member'
	atf_set require.user root
	atf_set timeout 300
}
member_flood_body()
{
	bridge_output_check member yes
}
member_flood_cleanup()
{
	pft_cleanup
}

atf_test_case routed_known cleanup
routed_known_head()
{
	atf_set descr 'routed output filters each known unicast member'
	atf_set require.user root
	atf_set timeout 300
}
routed_known_body()
{
	bridge_output_check routed no
}
routed_known_cleanup()
{
	pft_cleanup
}

atf_test_case routed_flood cleanup
routed_flood_head()
{
	atf_set descr 'routed output filters each flooded member'
	atf_set require.user root
	atf_set timeout 300
}
routed_flood_body()
{
	bridge_output_check routed yes
}
routed_flood_cleanup()
{
	pft_cleanup
}

atf_init_test_cases()
{
	atf_add_test_case bridge_known
	atf_add_test_case bridge_flood
	atf_add_test_case member_known
	atf_add_test_case member_flood
	atf_add_test_case routed_known
	atf_add_test_case routed_flood
}
