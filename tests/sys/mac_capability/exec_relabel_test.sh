#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# T1 pin (kernel-identity-and-coalitions.md 4, step 7): no MAC policy keeps
# an identity of its own that it rotates at exec.  The capability nonce
# label (the mac_capability_nonce provider and the policy's exec relabel
# hooks) is gone; the image id is the credential's cr_imageid, assigned by
# exec itself (audit_token(3)).  OES keeps its relabel hook for the exec
# path and scope markers only, and its exec id generator is gone.
#

# require_modules MODULE...: skip unless dtrace and the provider modules are
# loaded (the plane refuses a late kldload).
require_modules()
{
	for m in dtrace "$@"; do
		kldstat -q -m "$m" || atf_skip "DEFERRED_GUEST_SETUP: the $m" \
		    "module is not loaded; boot with dtraceall_load=YES"
	done
}

# no_probe DESCRIPTION: dtrace lists no probe for it.  dtrace(1) -l exits 0
# with only the header when nothing matches, so the verdict is its "No probe
# matches description" diagnostic, not its exit status.
no_probe()
{
	dtrace -l -n "$1" > probes.out 2>&1
	if ! grep -q "No probe matches description" probes.out; then
		cat probes.out >&2
		atf_fail "probes still match $1"
	fi
}

atf_test_case exec_relabel_policies_gone
exec_relabel_policies_gone_head()
{
	atf_set descr "The removed capability nonce label's provider and exec" \
	    "relabel hooks, and OES's exec id generator, are gone"
	atf_set require.user root
	atf_set require.progs dtrace
}
exec_relabel_policies_gone_body()
{
	require_modules sdt fbt
	# The controls: fbt sees the label policy's other hooks, and SDT
	# lists the capability plane's other providers, so a "no match"
	# below is an answer and not an empty listing.
	atf_check -s exit:0 -o match:"mac_capability_cred_copy_label" \
	    -e ignore dtrace -l -n 'fbt:kernel:mac_capability_cred_copy_label:entry'
	atf_check -s exit:0 -o match:"mac_capability_isolation" \
	    -e ignore dtrace -l -P mac_capability_isolation
	no_probe 'mac_capability_nonce:::'
	no_probe 'fbt:kernel:mac_capability_execve_will_relabel:entry'
	no_probe 'fbt:kernel:mac_capability_execve_relabel:entry'
	no_probe 'fbt:kernel:mac_capability_proc_nonce:entry'
	no_probe 'fbt:kernel:oes_cred_get_exec_id:entry'
	no_probe 'fbt:kernel:oes_proc_get_exec_id:entry'
}

atf_init_test_cases()
{
	atf_add_test_case exec_relabel_policies_gone
}
