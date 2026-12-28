#
# Copyright (c) 2026 Kory Heard
#
# SPDX-License-Identifier: BSD-2-Clause
#

#
# mac_portacl reads the port of a bind(2) address.  The hook sees the
# caller's address before the protocol does, and only the bytes the caller
# passed are the caller's.  An address too short to hold the port names no
# port: the policy leaves it to the protocol, which refuses it with EINVAL.
#
# The policy is set to enforce every port, including port 0, with no rule,
# so that a policy that reads a port from beyond the caller's bytes refuses
# the bind with EACCES whatever it finds there.
#

save_sysctl()
{
	echo "$1=$(sysctl -n "$1")" >> saved_sysctls
}

atf_test_case short_sockaddr cleanup
short_sockaddr_head()
{
	atf_set "descr" "A bind address too short to hold the port gets the protocol's EINVAL"
	atf_set "require.user" "root"
	atf_set "require.kmods" "mac_portacl"
}
short_sockaddr_body()
{
	local bind len proto

	bind=$(atf_get_srcdir)/bind
	: > saved_sysctls
	for oid in rules port_high autoport_exempt suser_exempt enabled; do
		save_sysctl security.mac.portacl.${oid}
	done
	atf_check -o ignore sysctl security.mac.portacl.rules= \
	    security.mac.portacl.port_high=65535 \
	    security.mac.portacl.autoport_exempt=0 \
	    security.mac.portacl.suser_exempt=0 \
	    security.mac.portacl.enabled=1

	for proto in tcp udp; do
		# The policy is in force for a complete address.
		atf_check -s exit:1 -o inline:"bind_error: permission denied.\n" \
		    su -m nobody -c "${bind} 2 127.0.0.1 ${proto} 18490"
		atf_check -s exit:1 -o inline:"bind_error: permission denied.\n" \
		    su -m nobody -c "${bind} 28 ::1 ${proto} 18490"
		for len in 2 3; do
			atf_check -s exit:1 \
			    -o inline:"bind error: Invalid argument\n" \
			    su -m nobody -c "${bind} 2 127.0.0.1 ${proto} 18490 ${len}"
			atf_check -s exit:1 \
			    -o inline:"bind error: Invalid argument\n" \
			    su -m nobody -c "${bind} 28 ::1 ${proto} 18490 ${len}"
		done
	done
}
short_sockaddr_cleanup()
{
	local line

	[ -f saved_sysctls ] || return 0
	while read line; do
		sysctl "${line}" > /dev/null
	done < saved_sysctls
}

atf_init_test_cases()
{
	atf_add_test_case short_sockaddr
}
