# SPDX-License-Identifier: BSD-2-Clause
# Local and routed output must reach the selected member's outbound PF hook.
. $(atf_get_srcdir)/utils.subr

bridge_output_check()
{
	path=$1
	flood=$2
	family=${3:-inet}
	if [ "$family" = inet6 ]; then
		afopts='inet6 -ifdisabled no_dad'
		left_addr=2001:db8:67::3/64
		right_addr=2001:db8:67::2/64
		gateway=2001:db8:67::1
		gateway_addr=$gateway/64
		input_addr=2001:db8:68::1/64
		source_addr=2001:db8:68::2/64
		input_gateway=2001:db8:68::1
		destination=2001:db8:67::2
		forwarding=net.inet6.ip6.forwarding
		ping_family=-6
		protocol=icmp6
		echo_type='icmp6-type echoreq'
	else
		afopts=inet
		left_addr=192.0.2.3/24
		right_addr=192.0.2.2/24
		gateway=192.0.2.1
		gateway_addr=$gateway/24
		input_addr=198.51.100.1/24
		source_addr=198.51.100.2/24
		input_gateway=198.51.100.1
		destination=192.0.2.2
		forwarding=net.inet.ip.forwarding
		ping_family=-4
		protocol=icmp
		echo_type='icmp-type echoreq'
	fi
	pft_init
	left=$(vnet_mkepair)
	right=$(vnet_mkepair)
	spare=$(vnet_mkepair)
	input=$(vnet_mkepair)
	bridge=$(vnet_mkbridge)
	vnet_mkjail router ${left}a ${right}a ${spare}a ${input}a ${bridge}
	vnet_mkjail left ${left}b
	vnet_mkjail right ${right}b
	vnet_mkjail spare ${spare}b
	vnet_mkjail source ${input}b
	jexec router sysctl -n net.link.bridge.pfil_local_phys_out >/dev/null ||
	    atf_skip 'kernel lacks local member output filtering'
	atf_check -o inline:'0\n' jexec router sysctl -n net.link.bridge.pfil_local_phys_out
	jexec router ifconfig ${left}a up
	jexec router ifconfig ${right}a up
	jexec router ifconfig ${spare}a up
	jexec spare ifconfig ${spare}b up
	jexec router ifconfig ${bridge} addm ${left}a addm ${right}a addm ${spare}a up
	jexec left ifconfig ${left}b $afopts $left_addr up
	jexec right ifconfig ${right}b $afopts $right_addr up
	if [ "$path" = member ]; then
		jexec router ifconfig ${left}a $afopts $gateway_addr
	else
		jexec router ifconfig ${bridge} $afopts $gateway_addr
	fi
	jexec router ifconfig ${input}a $afopts $input_addr up
	jexec source ifconfig ${input}b $afopts $source_addr up
	jexec source route add -$family default $input_gateway
	jexec right route add -$family default $gateway
	jexec router sysctl $forwarding=1
	jexec router sysctl net.link.bridge.pfil_member=1
	jexec router sysctl net.link.bridge.pfil_bridge=0
	jexec router sysctl net.link.bridge.pfil_local_phys=1
	origin=router
	[ "$path" = routed ] && origin=source
	mac=$(jexec right ifconfig ${right}b | awk '/^[[:space:]]*(ether|lladdr) / {print $2; exit}')
	[ -n "$mac" ] || atf_fail 'missing destination MAC'
	if [ "$family" = inet6 ]; then
		jexec router ndp -s "$destination" "$mac"
		if [ "$path" = member ]; then
			# This member-output fixture deliberately uses static adjacency.
			# Multicast NS is received locally on righta/bridge, not on
			# lefta, which owns the gateway. This is not an NDP test.
			gateway_mac=$(jexec router ifconfig ${left}a | awk '/^[[:space:]]*(ether|lladdr) / {print $2; exit}')
			[ -n "$gateway_mac" ] || atf_fail 'missing member gateway MAC'
			atf_check -s exit:0 -o ignore jexec right ndp -s "$gateway" "$gateway_mac"
		fi
	else
		jexec router arp -s "$destination" "$mac"
	fi
	jexec router pfctl -e
	# The original L3 member (left) must pass: it is filtered before
	# bridge_output too. Right and spare isolate the new member hooks.
	pft_set_rules router 'pass all no state' \
	    "block out quick on ${right}a $family proto $protocol to $destination $echo_type label member-right" \
	    "block out quick on ${spare}a $family proto $protocol to $destination $echo_type label member-spare"
	# With the default, these packets bypass the member hook.
	atf_check -s exit:0 -o ignore jexec "$origin" ping $ping_family -c 1 -t 20 "$destination"
	jexec router sysctl net.link.bridge.pfil_local_phys_out=1
	if [ "$flood" = yes ]; then
		# Static neighbor state avoids discovery, and disabling source
		# learning on the destination member prevents unsolicited IPv6
		# neighbor traffic from repopulating the FDB between flush and test.
		jexec router ifconfig ${bridge} -learn ${right}a
		jexec router ifconfig ${bridge} flushall
		atf_check -s exit:0 -o not-match:"$mac" \
		    jexec router ifconfig ${bridge} addr
	else
		atf_check -s exit:0 -o ignore \
		    jexec router ifconfig ${bridge} static ${right}a "$mac"
		atf_check -s exit:0 -o match:"$mac Vlan0 ${right}a 0 flags=1<STATIC>" \
		    jexec router ifconfig ${bridge} addr
	fi
	atf_check -s exit:2 -o ignore jexec "$origin" ping $ping_family -c 1 -t 5 "$destination"
	count=$(jexec router pfctl -s labels | awk '$1 == "member-right" {print $3}')
	[ "${count:-0}" -gt 0 ] || atf_fail 'destination member did not block output'
	if [ "$flood" = yes ]; then
		count=$(jexec router pfctl -s labels | awk '$1 == "member-spare" {print $3}')
		[ "${count:-0}" -gt 0 ] || atf_fail 'second flooded copy bypassed member filter'
	fi
	# A positive control after the denial also verifies surviving mbuf ownership.
	pft_set_rules router 'pass all no state'
	atf_check -s exit:0 -o ignore jexec "$origin" ping $ping_family -c 1 -t 20 "$destination"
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

atf_test_case bridge_known_v6 cleanup
bridge_known_v6_head()
{
	atf_set descr 'IPv6 bridge output filters each known unicast member'
	atf_set require.user root
	atf_set timeout 300
}
bridge_known_v6_body()
{
	bridge_output_check bridge no inet6
}
bridge_known_v6_cleanup()
{
	pft_cleanup
}

atf_test_case bridge_flood_v6 cleanup
bridge_flood_v6_head()
{
	atf_set descr 'IPv6 bridge output filters each flooded member'
	atf_set require.user root
	atf_set timeout 300
}
bridge_flood_v6_body()
{
	bridge_output_check bridge yes inet6
}
bridge_flood_v6_cleanup()
{
	pft_cleanup
}

atf_test_case member_known_v6 cleanup
member_known_v6_head()
{
	atf_set descr 'IPv6 member output filters each known unicast member'
	atf_set require.user root
	atf_set timeout 300
}
member_known_v6_body()
{
	bridge_output_check member no inet6
}
member_known_v6_cleanup()
{
	pft_cleanup
}

atf_test_case member_flood_v6 cleanup
member_flood_v6_head()
{
	atf_set descr 'IPv6 member output filters each flooded member'
	atf_set require.user root
	atf_set timeout 300
}
member_flood_v6_body()
{
	bridge_output_check member yes inet6
}
member_flood_v6_cleanup()
{
	pft_cleanup
}

atf_test_case routed_known_v6 cleanup
routed_known_v6_head()
{
	atf_set descr 'IPv6 routed output filters each known unicast member'
	atf_set require.user root
	atf_set timeout 300
}
routed_known_v6_body()
{
	bridge_output_check routed no inet6
}
routed_known_v6_cleanup()
{
	pft_cleanup
}

atf_test_case routed_flood_v6 cleanup
routed_flood_v6_head()
{
	atf_set descr 'IPv6 routed output filters each flooded member'
	atf_set require.user root
	atf_set timeout 300
}
routed_flood_v6_body()
{
	bridge_output_check routed yes inet6
}
routed_flood_v6_cleanup()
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
	atf_add_test_case bridge_known_v6
	atf_add_test_case bridge_flood_v6
	atf_add_test_case member_known_v6
	atf_add_test_case member_flood_v6
	atf_add_test_case routed_known_v6
	atf_add_test_case routed_flood_v6
}
