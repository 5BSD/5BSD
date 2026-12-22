#
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
#
# NS1 pins that read kernel state with a guest dtrace(1) (dtrace, fbt and
# sdt are in GENERIC): NS1-16's mint copy and NS1-7's refusal before the
# handler and the handler's stack.  Each run traces only its own helper.

HELPER=$(atf_get_srcdir)/ns1_helper

# Probe clauses scoped to the helper's VNIOC_SYSCTL ioctl: libc's own
# sysctl(3) calls (name lookups write the name2oid node) stay out.
NS1_IN_ENTRY='fbt::vnetdesc_ioctl:entry /pid == $target/ { self->in = 1; }'
NS1_IN_RETURN='fbt::vnetdesc_ioctl:return /self->in/ { self->in = 0; }'

ns1_require_dtrace()
{
	command -v dtrace >/dev/null 2>&1 || atf_skip "dtrace is not installed"
}

atf_test_case mint_checks_on_copy
mint_checks_on_copy_head()
{
	atf_set descr 'NS1-16: ifnet_create checks PRIV_NET_IFCREATE on the mint copy, not td_ucred'
	atf_set require.user root
}
mint_checks_on_copy_body()
{
	ns1_require_dtrace
	atf_check -s exit:0 -o save:root.out -e ignore dtrace -q \
	    -n 'ifdesc::mint:check /pid == $target/ { printf("copy %d\n", arg0 != arg1); }' \
	    -c "${HELPER} ifcreate"
	atf_check -o match:'^errno 0$' cat root.out
	atf_check -o match:'^copy 1$' cat root.out
	# A non-root caller is refused at the PRIV_NET_IFCREATE position,
	# after the same probe.
	atf_check -s exit:0 -o save:nobody.out -e ignore dtrace -q \
	    -n 'ifdesc::mint:check /pid == $target/ { printf("copy %d\n", arg0 != arg1); }' \
	    -c "${HELPER} ifcreate-nobody"
	atf_check -o match:"^errno $(errno_of EPERM)\$" cat nobody.out
	atf_check -o match:'^copy 1$' cat nobody.out
}

# errno_of NAME: the number of an errno name, from the system header.
errno_of()
{
	awk -v n="$1" '$1 == "#define" && $2 == n { print $3; exit }' \
	    /usr/include/sys/errno.h
}

atf_test_case sysctl_refused_before_handler
sysctl_refused_before_handler_head()
{
	atf_set descr 'NS1-7: a non-VNET OID is refused before its handler; a VNET one runs in the stack'
	atf_set require.user root
}
sysctl_refused_before_handler_body()
{
	ns1_require_dtrace
	# sysctl:::write fires in the handler path of every write.
	atf_check -s exit:0 -o save:host.out -e ignore dtrace -q \
	    -n "${NS1_IN_ENTRY}" -n "${NS1_IN_RETURN}" \
	    -n 'sysctl:::write /self->in/ { printf("write %s\n", stringof(args[0])); }' \
	    -c "${HELPER} sysctl-hostname"
	atf_check -o match:"^errno $(errno_of EPERM)\$" cat host.out
	atf_check -s exit:1 grep -q '^write ' host.out
	# The VNET write reaches its handler, under the stack's vnet.
	atf_check -s exit:0 -o save:vnet.out -e ignore dtrace -q \
	    -n "${NS1_IN_ENTRY}" -n "${NS1_IN_RETURN}" \
	    -n 'sysctl:::write /self->in/ { printf("write %s\n", stringof(args[0])); }' \
	    -n 'fbt::sysctl_handle_int:entry /self->in/ { printf("vnet0 %d\n", curthread->td_vnet == `vnet0); }' \
	    -c "${HELPER} sysctl-pfil"
	atf_check -o match:'^errno 0$' cat vnet.out
	atf_check -o match:'^write pfil_member$' cat vnet.out
	atf_check -o match:'^vnet0 0$' cat vnet.out
	atf_check -s exit:1 grep -q '^vnet0 1$' vnet.out
}

atf_init_test_cases()
{
	atf_add_test_case mint_checks_on_copy
	atf_add_test_case sysctl_refused_before_handler
}
