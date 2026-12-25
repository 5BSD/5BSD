#
# SPDX-License-Identifier: BSD-2-Clause
#
# mac_do(4) is loaded at boot only and is never unloaded on 5BSD (owner
# decision 2026-12-23, locking audit item 25): its init and destroy sleep,
# which the MAC framework's writer lock forbids once booted.
#

atf_test_case unload_refused
unload_refused_head()
{
	atf_set descr "kldunload of mac_do fails with EBUSY and the policy stays loaded"
}
unload_refused_body()
{
	atf_check -s not-exit:0 -o empty -e match:"Device busy" \
	    kldunload mac_do
	atf_check -s exit:0 -o ignore kldstat -q -m mac_do
	atf_check -s exit:0 -o ignore sysctl security.mac.do.enabled
}

atf_init_test_cases()
{
	atf_add_test_case unload_refused
}
