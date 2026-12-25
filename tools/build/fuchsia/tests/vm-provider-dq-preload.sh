#!/bin/sh
# The dq suites' modules: with sys/dq, or a program under it, among the
# suites, vm-provider.sh preloads imgact_binmisc and dtraceall, which the
# plane would refuse to load late and without which those suites fail.
# sys/mac_capability and its cap_exclusion_test also get filemon (T1);
# sys/mac and the mac_do programs get mac_do, which loads at boot only
# (mac_do(4)); the lists add up.  Other suites get nothing extra.  Runs the
# actual block of vm-provider.sh.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM

sed -n '/^dq_loader=$/,/^# end of dq_loader$/p' "$root/vm-provider.sh" > "$work/dq.sh"
grep -q imgact_binmisc_load "$work/dq.sh"
loader() {
	env -i PATH="$PATH" suites="$1" sh -c ". '$work/dq.sh'; printf '%s\n' \"\$dq_loader\""
}
for s in "sys" "sys/dq" "sys/dq lib/libdq" "lib/libdq sys/dq" \
    "sys/dq/dq_resolve_test" "sys/dq/dq_resolve_test:attached_kernel_paths"; do
	loader "$s" | grep -qx 'imgact_binmisc_load="YES"' ||
	    { echo "FAIL: no imgact_binmisc for \"$s\""; exit 1; }
	loader "$s" | grep -qx 'dtraceall_load="YES"' ||
	    { echo "FAIL: no dtraceall for \"$s\""; exit 1; }
done
for s in "sys/mac_capability/authority_issuer_probe_test" \
    "sys/mac_capability/authority_test_issuer_anchor_test:anchor" \
    "sys/mac_capability/channel_contract_test" "lib/libservice" \
    "lib/libservice/service_ambient_test:full_route_signal_eintr" \
    "lib/libservice/session_wait_test" "sys/security/mac_abac" \
    "sys/security/mac_abac/label_command_test:setlabel_suspended"; do
	[ "$(loader "$s")" = 'dtraceall_load="YES"' ] ||
	    { echo "FAIL: no dtraceall alone for \"$s\""; exit 1; }
done
both='dtraceall_load="YES"
filemon_load="YES"'
for s in "sys/mac_capability" "sys/mac_capability/cap_exclusion_test" \
    "sys/mac_capability/cap_exclusion_test:t1c_filemon_excluded_child"; do
	[ "$(loader "$s")" = "$both" ] ||
	    { echo "FAIL: not dtraceall and filemon for \"$s\""; exit 1; }
done
all='imgact_binmisc_load="YES"
dtraceall_load="YES"
filemon_load="YES"'
[ "$(loader "sys/mac_capability/cap_exclusion_test sys/dq/dq_attach_test")" = "$all" ] ||
    { echo "FAIL: dq and cap_exclusion modules do not add up"; exit 1; }
for s in "sys/mac" "sys/mac/do" "sys/mac/do/regression" \
    "sys/mac/mac_do_lifecycle_test" "sys/mac/mac_do_node_test" \
    "sys/mac/mac_do_node_test:node_set_cred_mac_do_not_armed"; do
	[ "$(loader "$s")" = 'mac_do_load="YES"' ] ||
	    { echo "FAIL: no mac_do alone for \"$s\""; exit 1; }
done
[ "$(loader "sys")" = "$all
mac_do_load=\"YES\"" ] ||
    { echo "FAIL: a run of all of sys does not get every module"; exit 1; }
for s in "sys/file" "lib/libdq" "sys/dq_regress" "usr.sbin/BSDTime" \
    "lib/libservice/runtime_test" \
    "sys/mac_capability/mac_capability_test" "sys/vfs" \
    "sys/security/mac_abac/label_pin_test" \
    "sys/vfs/ufs_suspend_atime"; do
	[ -z "$(loader "$s")" ] ||
	    { echo "FAIL: dq modules for \"$s\""; exit 1; }
done
# Written to the image's loader.conf ahead of LOADER_EXTRA.
grep -q '^\[ -z "\$dq_loader" \] || printf .*"\$x/loader.conf"$' "$root/vm-provider.sh"
echo 'PASS the dq suites get imgact_binmisc and dtraceall, the issuer-decision probe programs and the sched:::sleep tests dtraceall, sys/mac_capability and cap_exclusion_test dtraceall and filemon, sys/mac and the mac_do programs mac_do, all of sys all four, the lists add up, others nothing'
