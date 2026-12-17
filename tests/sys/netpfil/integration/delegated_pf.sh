# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard
# Baseline for a VNET-bound PF descriptor delegated to a sandboxed process.

. $(atf_get_srcdir)/integration.subr

atf_test_case transaction cleanup
transaction_head()
{
	atf_set descr 'An attenuated PF fd lets an unprivileged capability-mode child commit a rule in a bound VNET'
	atf_set require.user root
	atf_set is.exclusive true
}
transaction_body()
{
	vnet_init
	[ -c /dev/pf ] || atf_skip "pf is unavailable"
	ep=$(vnet_mkepair)
	vnet_mkjail one ${ep}a
	vnet_mkjail two ${ep}b
	jexec one ifconfig ${ep}a 192.0.2.1/24 up
	jexec two ifconfig ${ep}b 192.0.2.2/24 up
	jexec one pfctl -e >/dev/null 2>&1
	jexec two pfctl -e >/dev/null 2>&1
	pft_set_rules one 'pass'
	pft_set_rules two 'pass'
	atf_check -s exit:0 -o ignore jexec two ping -c 1 -t 3 192.0.2.1
	# Clear the pass state, so the next ping tests the new rule.
	atf_check -s exit:0 -o ignore -e ignore jexec one pfctl -Fs
	jid=$(jls -j one jid) || atf_fail 'cannot find target jail'
	atf_check -s exit:0 -o inline:'delegated transaction passed\n' \
	    "$(atf_get_srcdir)/pf_delegated" "${jid}"
	atf_check -s exit:0 -o match:'block.*in.*inet.*icmp' \
	    -e ignore jexec one pfctl -sr
	atf_check -s exit:0 -o match:'pass' -e ignore jexec two pfctl -sr
	atf_check -s exit:2 -o ignore -e ignore \
	    jexec two ping -c 1 -t 3 192.0.2.1
}
transaction_cleanup()
{
	vnet_cleanup
}

atf_init_test_cases()
{
	atf_add_test_case transaction
}
