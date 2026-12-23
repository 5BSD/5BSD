# Run the suite in disposable QEMU guests with
# tools/build/fuchsia/vm-provider.sh (plane-on tier, and PLANE_OFF=1 for the
# enforced tier; docs/book/src/develop/testing.md).  The fixture services the
# keystore/kernelstore cases require are built from sys/modules and shipped in
# this package; see fixtures/README.
.include <src.opts.mk>

PACKAGE=	mac-capability-tests
TESTSDIR=	${TESTSBASE}/sys/mac_capability
SCRIPTSDIR=	${TESTSDIR}

ATF_TESTS_C+=	mac_capability_test
ATF_TESTS_C+=	mac_capability_coalition_test
NO_SHARED.mac_capability_coalition_test= yes
ATF_TESTS_C+=	mac_capability_isolation_test
ATF_TESTS_C+=	mac_capability_capsicum_test
ATF_TESTS_C+=	mac_capability_node_test
ATF_TESTS_C+=	mac_capability_accounting_test
ATF_TESTS_C+=	mac_capability_accounting_racct_test
ATF_TESTS_C+=	mac_capability_jail_lock_order_test
LIBADD.mac_capability_jail_lock_order_test+=	jail
TEST_METADATA.mac_capability_jail_lock_order_test+=	is_exclusive="true"
ATF_TESTS_C+=	mac_capability_procdesc_test
ATF_TESTS_C+=	authority_test_issuer_test
# relaxed_issuer waits on the global count of live test issuers; other
# cases of this program create test issuers.
TEST_METADATA.authority_test_issuer_test+=	is_exclusive="true"
# Base exclusion (oes-core-exemption.md): pins and mechanics.  Its issuer
# cases need the stack tier (test issuers); its PID 1 and switchboard cases
# run on every tier.
ATF_TESTS_C+=	cap_exclusion_test
TEST_METADATA.cap_exclusion_test+=	is_exclusive="true"
LIBADD.cap_exclusion_test+=	util dq
CFLAGS.cap_exclusion_test+=	-I${SRCTOP}/lib/libdq
PROGS+=		cap_exclusion_helper
NO_SHARED.cap_exclusion_helper=	yes
# dq(4)'s exec guard bind (the execguard mode).
CFLAGS.cap_exclusion_helper+=	-I${SRCTOP}/sys
# The core of a process set-id only by a software authority and its opt-in,
# procctl(2) PROC_GRANTCORE_CTL (stack tier: test issuers; sets
# kern.sugid_coredump).
ATF_TESTS_C+=	authority_coredump_test
TEST_METADATA.authority_coredump_test+=	is_exclusive="true"
PROGS+=		authcore_helper
ATF_TESTS_C+=	authority_test_issuer_anchor_test
LIBADD.authority_test_issuer_anchor_test+=	pthread
LIBADD.mac_capability_channel_test+=	pthread
ATF_TESTS_C+=	authority_issuer_probe_test
PROGS+=		authority_issuer_helper
ATF_TESTS_C+=	mac_capability_mount_test
ATF_TESTS_C+=	mac_capability_system_test
ATF_TESTS_C+=	mac_ntpd_delegate_test
# These programs change or assert on global state, so run each alone (ATF
# test cases cannot carry is_exclusive; it is program metadata):
# - system: SYSCTL/SETTIME/KLDLOAD gate claims deny every other image id;
# - mac_ntpd_delegate: probes the live clock gate and mac_ntpd sysctls;
# - channel: ordering_mixed_paths toggles kern.mac_capability.direct_delivery;
# - coalition: cases assert on kern.mac_capability_coalition.count;
# - isolation: wildcard and overlapping net/vsock claims fail with EBUSY
#   across image ids.
TEST_METADATA.mac_capability_system_test+=	is_exclusive="true"
TEST_METADATA.mac_ntpd_delegate_test+=	is_exclusive="true"
TEST_METADATA.mac_capability_channel_test+=	is_exclusive="true"
TEST_METADATA.mac_capability_coalition_test+=	is_exclusive="true"
TEST_METADATA.mac_capability_isolation_test+=	is_exclusive="true"
ATF_TESTS_C+=	mac_capability_channel_test
# The channel contract pinned before the channel promotion
# (channel-ipc-promotion.md, S0): regression pins and fails-before pins.
# Its dtrace cases need dtraceall preloaded (vm-provider.sh does it); one
# case toggles kern.mac_capability.direct_delivery, so it runs alone.
ATF_TESTS_C+=	channel_contract_test
CFLAGS.channel_contract_test+=	-I${SRCTOP}/lib/libchannel
LIBADD.channel_contract_test+=	channel jail pthread
TEST_METADATA.channel_contract_test+=	is_exclusive="true"
# Nested-supervisor pins on dev (nested-supervisors.md, slice NS0): the
# route a parent installs in its children, CLEAR, the coalition gate, and a
# set-uid exec under a parent's route.  It creates a coalition (the
# coalition cases assert on the global count) and changes uids: run alone.
# nested_supervisor_setid is set-uid root: the set-id exec NR8 makes.
ATF_TESTS_C+=	nested_supervisor_test
CFLAGS.nested_supervisor_test+=	-I${SRCTOP}/lib/libchannel \
				-I${SRCTOP}/lib/libcapsulert \
				-I${SRCTOP}/lib/libservice
LIBADD.nested_supervisor_test+=	bsm channel service
TEST_METADATA.nested_supervisor_test+=	is_exclusive="true"
PROGS+=		nested_supervisor_helper nested_supervisor_setid
CFLAGS.nested_supervisor_helper+=	-I${SRCTOP}/lib/libservice
LIBADD.nested_supervisor_helper+=	service
BINMODE.nested_supervisor_setid=	4555
PROGS+=		mac_capability_exec_helper
PROGS+=		mac_capability_channel_helper
PROGS+=		mac_capability_isolation_helper
PROGS+=		mac_capability_shield_helper
# Debug and inspect answers for protected processes, and DTrace against
# them (dtrace-under-shield-minimal design).  The fixture carries a USDT
# provider; the agent plays the protector, prober and tracer as a separate
# process; the ADDDOF helper registers DOF for another process, and the
# fasttrap helper makes pid-provider probes without libdtrace.  The DTrace
# cases need dtraceall preloaded: the plane refuses a late kldload.
ATF_TESTS_C+=	capprotect_debug_pins_test
TEST_METADATA.capprotect_debug_pins_test+=	is_exclusive="true"
CFLAGS.capprotect_debug_pins_test+=	-I${SRCTOP}/tests/sys/security/oes
LIBADD.capprotect_debug_pins_test+=	jail
ATF_TESTS_SH+=	capprotect_dtrace_test
TEST_METADATA.capprotect_dtrace_test+=	is_exclusive="true"
ATF_TESTS_SH+=	capprotect_live_plane_test
TEST_METADATA.capprotect_live_plane_test+=	is_exclusive="true"
PROGS+=		capprotect_usdt_helper capprotect_protector_helper \
		capprotect_adddof_helper capprotect_fasttrap_helper
SRCS.capprotect_usdt_helper=	capprotect_usdt_helper.c
.if ${MK_DTRACE} != "no"
SRCS.capprotect_usdt_helper+=	capprotect_usdt_helper_provider.d
CFLAGS.capprotect_usdt_helper+=	-DWITH_DTRACE
LIBADD.capprotect_usdt_helper+=	elf
LIBADD.capprotect_usdt_helper+=	pthread
.endif
# CP_SF_NOPRIVS as a credential property (global-privileges GP2): binds
# reserved ports and claims the reboot gate, global.
ATF_TESTS_C+=	capprotect_noprivs_test
TEST_METADATA.capprotect_noprivs_test+=	is_exclusive="true"
LIBADD.capprotect_noprivs_test+=	pthread
# GP2-10: set-user-ID root; prints the IDs it runs with.
PROGS+=		capprotect_noprivs_ids
BINMODE.capprotect_noprivs_ids=	4555
# The ptrace shield and a shielded process's children, and shielding a
# traced process (shield-hardening design).  The fixture shares or copies
# its memory with children; capprotect_protector_helper is the agent.
ATF_TESTS_C+=	capprotect_hardening_test
TEST_METADATA.capprotect_hardening_test+=	is_exclusive="true"
PROGS+=		capprotect_share_helper
# T0a pins (kernel-identity-and-coalitions.md 2.4): what claims, gates,
# invocation bindings and the authority debug rule admit across fork and
# exec, through observable answers only.  System gate claims and test
# issuers are global, so the program runs alone; its binding and debug cases
# need the stack tier, its access answers the enforced tier.
ATF_TESTS_C+=	identity_semantics_test
TEST_METADATA.identity_semantics_test+=	is_exclusive="true"
CFLAGS.identity_semantics_test+=	-I${SRCTOP}/lib/libchannel
LIBADD.identity_semantics_test+=	channel
PROGS+=		identity_semantics_helper
# T1 pin (kernel-identity-and-coalitions.md 4): no MAC policy rotates an
# identity of its own at exec (fbt and sdt, from dtraceall).
ATF_TESTS_SH+=	exec_relabel_test
# Launch authority pins (launch-authority-reshape.md, sections 1 and 3;
# LA0, rewritten by LA1): mint, descriptor, install once, exec pin, role,
# revoke, library directories, auth_self, bound ends and stamp, against a test
# issuer (the stack tier; DEFERRED_STACK_TIER elsewhere).  Test issuers are
# global, so the program runs alone.  launch_authority_helper is the image
# the grants pin and the other image; static, since the exec of a pinned
# image is a set-id exec whose loader takes the issuer's library
# directories, and these grants have none.
ATF_TESTS_C+=	launch_authority_pins_test
TEST_METADATA.launch_authority_pins_test+=	is_exclusive="true"
CFLAGS.launch_authority_pins_test+=	-I${SRCTOP}/lib/libchannel
LIBADD.launch_authority_pins_test+=	channel util
PROGS+=		launch_authority_helper
NO_SHARED.launch_authority_helper=	yes
ATF_TESTS_SH+=	process_context_test
PROGS+=		process_context_helper process_context_edge_helper \
		process_context_ipc_helper
.for helper in process_context_helper process_context_edge_helper process_context_ipc_helper
CFLAGS.${helper}+=	-I${SRCTOP}/sys -I${SRCTOP}/lib/libchannel
LIBADD.${helper}+=	channel capability pthread
.endfor
# authority_boot_helper runs only as PID 1 in an isolated VM image.
PROGS+= authority_boot_helper authority_session_helper
PROGS+= authority_loader_helper
FILES+= authority-inject.so
FILESDIR= ${TESTSDIR}
CLEANFILES+= authority-inject.so
authority-inject.so: ${.CURDIR}/authority_preload_helper.c
	${CC} ${CFLAGS} ${LDFLAGS} -shared -fPIC -o ${.TARGET} ${.ALLSRC}
all: authority-inject.so
CFLAGS.authority_boot_helper+= -I${SRCTOP}/sys -I${SRCTOP}/lib/libchannel -I${SRCTOP}/lib/libcapability
LIBADD.authority_boot_helper+= channel capability pthread
NO_SHARED.authority_boot_helper= yes
.PATH: ${SRCTOP}/usr.sbin/switchboard ${SRCTOP}/usr.sbin/switchboard/nss-helper
SRCS.authority_boot_helper= authority_boot_helper.c nss_exchange.c nss_child.c nss_protocol.c
CFLAGS.authority_boot_helper+= -I${SRCTOP}/usr.sbin/switchboard

CFLAGS.authority_session_helper+= -I${SRCTOP}/sys -I${SRCTOP}/lib/libservice
CFLAGS.authority_session_helper+= -I${SRCTOP}/lib/libcapsulert
LIBADD.authority_session_helper+= service
BINDIR=		${TESTSDIR}

CFLAGS+=	-I${SRCTOP}/sys -I${SRCTOP}/sys/dev/mac_capability
CFLAGS+=	-I${.CURDIR}/fixtures/include
LIBADD.mac_capability_test+=	jail
LIBADD.mac_capability_test+=	util
LIBADD.mac_capability_coalition_test+=	jail pthread
LIBADD.mac_capability_isolation_test+=	jail
LIBADD.mac_capability_isolation_helper+=	jail

SUBDIR+=	usdtlib

.include <bsd.test.mk>
