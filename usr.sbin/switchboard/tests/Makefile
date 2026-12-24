.include <src.opts.mk>

PACKAGE=	switchboard-tests
TESTSDIR=	${TESTSBASE}/usr.sbin/switchboard

.PATH: ${SRCTOP}/usr.sbin/capsule/tests
.PATH: ${SRCTOP}/lib/libservice/tests
.PATH: ${SRCTOP}/usr.sbin/switchboard

.PATH: ${SRCTOP}/usr.sbin/switchboard/nss-helper
ATF_TESTS_C+= nss_integration_test
SRCS.nss_integration_test= nss_integration_test.c nss_exchange.c nss_child.c nss_protocol.c
PROGS+= nss_isolation_probe
SRCS.nss_isolation_probe= nss_isolation_probe.c nss_main.c nss_protocol.c
BINDIR.nss_isolation_probe= ${TESTSDIR}
MAN.nss_isolation_probe=
CFLAGS+= -I${SRCTOP}/usr.sbin/switchboard/nss-helper

ATF_TESTS_C+= account_nss_test
SRCS.account_nss_test= account_nss_test.c nss_protocol.c

ATF_TESTS_C+= nss_exchange_test
SRCS.nss_exchange_test= nss_exchange_test.c nss_protocol.c
CFLAGS.nss_exchange_test+= -I${SRCTOP}/sys -I${SRCTOP}/usr.sbin/switchboard

ATF_TESTS_C+= nss_child_test
CFLAGS.nss_child_test+= -I${SRCTOP}/sys

ATF_TESTS_C+= nss_helper_test
SRCS.nss_helper_test= nss_helper_test.c nss_protocol.c
CFLAGS.nss_helper_test+= -I${SRCTOP}/usr.sbin/switchboard



ATF_TESTS_C+= run_container_cleanup_test
SRCS.run_container_cleanup_test= run_container_cleanup_test.c run_container_cleanup.c
CFLAGS.run_container_cleanup_test+= -I${SRCTOP}/usr.sbin/switchboard

ATF_TESTS_C+= run_container_directory_test
CFLAGS.run_container_directory_test.c+= -I${SRCTOP}/usr.sbin/switchboard

ATF_TESTS_C+= run_container_identity_test
CFLAGS.run_container_identity_test.c+= -I${SRCTOP}/usr.sbin/switchboard
LIBADD.run_container_identity_test+= md

ATF_TESTS_SH+=	switchboard_naming_test
ATF_TESTS_SH+=	switchboard_svc_test
ATF_TESTS_SH+=	launch_policy_test
ATF_TESTS_SH+=	switchboard_integration_test
ATF_TESTS_SH+=	switchboard_dynamic_claims_test
ATF_TESTS_SH+=	bundle_integration_test
ATF_TESTS_SH+=	helper_integration_test
ATF_TESTS_SH+=	responsibility_launch_test
ATF_TESTS_SH+=	service_reachability_test
ATF_TESTS_SH+=	shipped_manifest_policy_test

# A test-local Capsule claims /dev/mac_capability through
# mac_capability_isolation, which hides the node from every other process,
# and only one stack can hold the claim.  Programs that start such a stack or
# open the device directly must not run concurrently with each other or with
# other device users.
TEST_METADATA.switchboard_naming_test+=	is_exclusive="true"
TEST_METADATA.switchboard_svc_test+=	is_exclusive="true"
TEST_METADATA.launch_policy_test+=	is_exclusive="true"
TEST_METADATA.switchboard_integration_test+=	is_exclusive="true"
TEST_METADATA.switchboard_dynamic_claims_test+=	is_exclusive="true"
TEST_METADATA.bundle_integration_test+=	is_exclusive="true"
TEST_METADATA.helper_integration_test+=	is_exclusive="true"
TEST_METADATA.responsibility_launch_test+=	is_exclusive="true"
TEST_METADATA.on_demand_test+=	is_exclusive="true"
# SwitchBoard init pins (switchboard-init-rescope.md, slice SR0), run
# against the system SwitchBoard of a plane-on guest after a full boot:
# rc units, sshd and interfaces (rc_units_boot_test) and logins (getty_test,
# on a pseudo-terminal rc_pin_pty.py holds).  They change the guest and restore it,
# so they run alone.  rc_pin_fixture and rc_pin_daemon are the test daemon of
# libexec/rc/tests (installed here too: a routed script must sit in a
# root-owned directory chain); rc_pin_dhcpd.py plays the DHCP server on a
# tap interface.  rc_units_reroot_test.sh is the matching vm-provider.sh
# EXTRA_SCRIPT of the reroot harness; it is not a Kyua program.
ATF_TESTS_SH+=	rc_units_boot_test
ATF_TESTS_SH+=	getty_test
TEST_METADATA.rc_units_boot_test+=	is_exclusive="true"
TEST_METADATA.getty_test+=	is_exclusive="true"
.PATH: ${SRCTOP}/libexec/rc/tests
PROGS+=		rc_pin_daemon
LIBADD.rc_pin_daemon+=	util
${PACKAGE}FILES+=	rc_pin_fixture rc_units_helpers.sh rc_pin_dhcpd.py rc_pin_pty.py rc_pin_waituntil.py \
		rc_pin_login
${PACKAGE}FILESMODE_rc_pin_login=	0555
${PACKAGE}FILESMODE_rc_pin_fixture=	0555
# Nested-supervisor pins on dev (nested-supervisors.md, slice NS0).
# subset_test runs as a plain program against the system SwitchBoard of a
# plane-on guest (its provider pin, against a stand-in, on every tier);
# subset_stack_test starts a test-local stack whose units are subset_unit,
# so it runs on the stack tier and alone, as the other stack programs do.
ATF_TESTS_C+=	subset_test
CFLAGS.subset_test+=	-I${SRCTOP}/lib/libchannel -I${SRCTOP}/lib/libservice
LIBADD.subset_test+=	service channel
ATF_TESTS_SH+=	subset_stack_test
TEST_METADATA.subset_stack_test+=	is_exclusive="true"
PROGS+=		subset_unit
CFLAGS.subset_unit+=	-I${SRCTOP}/lib/libchannel -I${SRCTOP}/lib/libservice
LIBADD.subset_unit+=	service channel
# LA0 pins (launch-authority-reshape.md, section 3): what the end a unit is
# handed allows once the unit executes another image, and the
# invocation-bound control end.  The unit is subset_unit (requester-exec);
# launch_authority_probe is the other image, static because units are born
# in capability mode.  Stack tier, alone, as subset_stack_test.
ATF_TESTS_SH+=	launch_authority_stack_test
TEST_METADATA.launch_authority_stack_test+=	is_exclusive="true"
PROGS+=		launch_authority_probe
CFLAGS.launch_authority_probe+=	-I${SRCTOP}/sys
NO_SHARED.launch_authority_probe=	yes
# Accept-mode manifest pins (SR5's mode), libcapbundle only.
ATF_TESTS_C+=	accept_mode_test
LIBADD.accept_mode_test+=	capbundle ucl

# IPC anointment observability contract: probes, the shipped DTrace script
# and the bsdinstruments profile clauses (staged source greps; dtrace -e parse).
ATF_TESTS_SH+=	anoint_observability_test
ATF_TESTS_SH_SED_anoint_observability_test+= \
	-e 's,@MK_DTRACE@,${MK_DTRACE},g'

${PACKAGE}FILES+=	test_helpers.sh
${PACKAGE}FILES+=	capd_test_harness.sh
${PACKAGE}FILES+=	CapabilityKyuafile
${PACKAGE}FILES+=	run_capsule_switchboard_capability_tests.sh
${PACKAGE}FILESMODE_run_capsule_switchboard_capability_tests.sh=	0555

# ATF shell programs execute from the object directory before installation.
# Keep their shared harnesses beside them so raw object-tree test runs are as
# reliable as installed /usr/tests runs.
.if ${.OBJDIR} != ${.CURDIR}
${.OBJDIR}/test_helpers.sh: ${.CURDIR}/test_helpers.sh
	${CP} ${.ALLSRC} ${.TARGET}

${.OBJDIR}/capd_test_harness.sh: \
    ${SRCTOP}/usr.sbin/capsule/tests/capd_test_harness.sh
	${CP} ${.ALLSRC} ${.TARGET}

all: ${.OBJDIR}/test_helpers.sh ${.OBJDIR}/capd_test_harness.sh
CLEANFILES+=	test_helpers.sh capd_test_harness.sh
.endif

PROGS+=		capd_test_guardian
# capd_test_harness.sh waits on file events with it.
PROGS+=		capd_wait_file
PROGS+=		capd_lookup_exec
PROGS+=		capd_service_fixture
PROGS+=		capd_protocol_fixture
PROGS+=		service_probe
PROGS+=		prebind_init
ATF_TESTS_C+=	activation_test
ATF_TESTS_C+=	domain_test
SRCS.domain_test= domain_test.c
ATF_TESTS_C+=	anoint_test
SRCS.anoint_test= anoint_test.c
ATF_TESTS_C+=	reclaim_publish_test
LIBADD.reclaim_publish_test+= md
ATF_TESTS_C+=	on_demand_test
ATF_TESTS_C+=	fd_budget_test
ATF_TESTS_C+=	launch_limits_test
ATF_TESTS_C+=	oom_protect_test
ATF_TESTS_C+=	restart_name_test
ATF_TESTS_C+=	manifest_compare_test
ATF_TESTS_C+=	management_enforce_test
ATF_TESTS_C+=	responsibility_test
# FSB (dq-supervision-follows-responsibility.md G-1, F-3.4): the launch
# token and the role-carrying rule of unit_token.c, linked alone with the
# dq(4) status read and the latch stubbed in the test (SB-10, SB-8u).
ATF_TESTS_C+=	unit_token_test
SRCS.unit_token_test=	unit_token_test.c unit_token.c
CFLAGS.unit_token_test+=	-I${SRCTOP}/usr.sbin/switchboard -I${SRCTOP}/sys
CFLAGS.unit_token_test+=	-I${SRCTOP}/lib/libcapbundle
CFLAGS.unit_token_test+=	-I${SRCTOP}/lib/libcapsulert
LIBADD.unit_token_test+=	bsm
ATF_TESTS_C+=	fsb_unit_test
SRCS.fsb_unit_test=	fsb_unit_test.c unit_token.c
CFLAGS.fsb_unit_test+=	-I${SRCTOP}/usr.sbin/switchboard -I${SRCTOP}/sys
CFLAGS.fsb_unit_test+=	-I${SRCTOP}/lib/libcapbundle
CFLAGS.fsb_unit_test+=	-I${SRCTOP}/lib/libcapsulert
LIBADD.fsb_unit_test+=	bsm
# FSB stack pins (SB-1 to SB-20 as the design amends them): a dq(4)
# controller, a status reader and the exec guard; alone, as the other stack
# programs.
ATF_TESTS_SH+=	fsb_test
TEST_METADATA.fsb_test+=	is_exclusive="true"
PROGS+=		fsb_supervisor
CFLAGS.fsb_supervisor+=	-I${SRCTOP}/lib/libdq -I${SRCTOP}/sys
LIBADD.fsb_supervisor+=	dq bsm
PROGS+=		fsb_dqstatus
# Reads PROC_DQ_STATUS as a role holder: a pinned, set-id exec of a copy.
NO_SHARED.fsb_dqstatus=	yes
PROGS+=		fsb_guard
CFLAGS.fsb_guard+=	-I${SRCTOP}/lib/libdq -I${SRCTOP}/sys
LIBADD.fsb_guard+=	dq
ATF_TESTS_C+=	bundle_selection_test
ATF_TESTS_C+=	rc_ingest_test
# capsule_client_test drives the channel RPC client (capsule_client.c,
# mac_capability_direct.c) over real capability channels with a forked
# stand-in Capsule.
ATF_TESTS_C+=	capsule_client_test
# Its stand-in Capsule shares the plane's state: exclusive, as above.
TEST_METADATA.capsule_client_test+=	is_exclusive="true"
SRCS.capsule_client_test=	capsule_client_test.c capsule_client.c \
				mac_capability_direct.c
CFLAGS.capsule_client_test+=	-I${SRCTOP}/lib/libcapability
LIBADD.capsule_client_test+=	capability channel
# registry_watch_test drives the install-root watch through a real kqueue with
# the supervisor stubbed (container model: pkg install/remove loads/unloads).
ATF_TESTS_C+=	registry_watch_test
SRCS.registry_watch_test=	registry_watch_test.c registry_watch.c
# bundle_registry_test drives the registry's scan policy on real bundle
# directories (root: trusted_tree requires root-owned roots).
ATF_TESTS_C+=	bundle_registry_test
SRCS.bundle_registry_test=	bundle_registry_test.c bundle_registry.c bundle_selection.c
LIBADD.bundle_registry_test=	capbundle ucl
ATF_TESTS_C+=	rc_adopt_test
ATF_TESTS_C+=	activation_calendar_test
ATF_TESTS_C+=	sctl_gate_test
BINDIR=		${TESTSDIR}

# rc_ingest.c is compiled into BOTH rc_ingest_test and rc_adopt_test.  A source
# shared by more than one test program is built once with the common CFLAGS —
# the per-program CFLAGS.<prog> do not reach a shared object — so the include
# paths rc_ingest.c needs (switchboard_manifest.h in libcapbundle, which pulls in
# capsulert.h from libcapsulert) must be global.
CFLAGS+=	-I${SRCTOP}/lib/libcapbundle
CFLAGS+=	-I${SRCTOP}/lib/libcapsulert
# management.c is now shared by management_enforce_test and sctl_gate_test; a
# source in more than one test program builds once with the common CFLAGS (the
# per-program CFLAGS.<prog> do not reach a shared object), so the include paths
# management.c needs (switchboard.h + management.h in the switchboard dir, and the
# kernel headers switchboard.h pulls in) must be global.
CFLAGS+=	-I${SRCTOP}/usr.sbin/switchboard
CFLAGS+=	-I${SRCTOP}/sys

# A source shared by more than one test program -- rc_ingest.c, management.c,
# bundle_selection.c and activation_calendar.c below -- is compiled once, by a
# rule that does NOT generate a dependfile: the compile line carries no -MD, so
# make keeps no record of which headers that object was built from and will
# never rebuild it when one of them changes.
#
# A stale shared object still links cleanly, and the way it fails afterwards
# looks nothing like a build problem.  When a struct in one of these headers
# grows, the shared object goes on reading fields at the offsets they had when
# it was last compiled while the test program that links it reads them at the
# current ones, so a test hands the shared code a value and the shared code
# acts on a different field entirely.  That cost a long debugging session:
# management.c had an object three days old, so the management-class gate read
# the class 516 bytes away from where the test wrote it, decided every CORE
# unit was an ordinary system unit, and reported that CORE units may be stopped
# by an operator -- with correct source, correct flags, and a correct-looking
# disassembly.
#
# Depend on the headers explicitly so that cannot happen again.  The globs
# over-approximate, which only ever costs a rebuild.
SWITCHBOARD_SHARED_HDRS= \
	${SRCTOP}/usr.sbin/switchboard/*.h \
	${SRCTOP}/usr.sbin/switchboard/nss-helper/*.h \
	${SRCTOP}/lib/libcapbundle/*.h \
	${SRCTOP}/lib/libcapsulert/*.h

rc_ingest.o rc_ingest.pieo \
management.o management.pieo \
bundle_selection.o bundle_selection.pieo \
activation_calendar.o activation_calendar.pieo \
account_nss.o account_nss.pieo nss_exchange.o nss_exchange.pieo \
nss_child.o nss_child.pieo nss_protocol.o nss_protocol.pieo: ${SWITCHBOARD_SHARED_HDRS}

# rc_ingest_test compiles the parser directly (pure logic, no daemon deps).
# rc_ingest.c comes from the switchboard source dir via .PATH above; referencing
# it by basename keeps its object in the objdir (an absolute ${SRCTOP} path in
# SRCS would place the object inside $SRCTOP, which objdir builds forbid).
SRCS.rc_ingest_test=	rc_ingest_test.c rc_ingest.c
CFLAGS.rc_ingest_test+=	-I${SRCTOP}/usr.sbin/switchboard
CFLAGS.rc_ingest_test+=	-I${SRCTOP}/lib/libcapbundle

# rc_adopt_test compiles the adoption selection + unit-building logic directly
# (pure logic, no daemon event loop).  --gc-sections drops rc_adopt_register(),
# the only function that touches sd.services/svc_by_label, so the unit needs no
# daemon objects to link.  rc_adopt.c and rc_ingest.c come from the switchboard
# source dir via the .PATH above; referencing them by basename keeps their
# objects in the objdir.
SRCS.rc_adopt_test=	rc_adopt_test.c rc_adopt.c rc_ingest.c
CFLAGS.rc_adopt_test+=	-I${SRCTOP}/usr.sbin/switchboard
CFLAGS.rc_adopt_test+=	-I${SRCTOP}/lib/libcapbundle
CFLAGS.rc_adopt_test+=	-I${SRCTOP}/lib/libcapsulert
CFLAGS.rc_adopt_test+=	-I${SRCTOP}/sys
CFLAGS.rc_adopt_test+=	-ffunction-sections -fdata-sections
LDFLAGS.rc_adopt_test+=	-Wl,--gc-sections

# activation_calendar_test compiles the pure calendar math directly (no daemon
# event loop or kqueue).  activation_calendar.c comes from the switchboard source
# dir via the .PATH above; referencing it by basename keeps its object in the
# objdir.
SRCS.activation_calendar_test=	activation_calendar_test.c activation_calendar.c
CFLAGS.activation_calendar_test+=	-I${SRCTOP}/usr.sbin/switchboard
CFLAGS.activation_calendar_test+=	-I${SRCTOP}/lib/libcapbundle
CFLAGS.activation_calendar_test+=	-I${SRCTOP}/lib/libcapsulert

# ambient_hygiene_test exercises the pure launch-hygiene predicate in
# ambient_hygiene.h (SEC-1 regression) — header-only, no daemon objects.
SRCS.ambient_hygiene_test=	ambient_hygiene_test.c
CFLAGS.ambient_hygiene_test+=	-I${SRCTOP}/usr.sbin/switchboard

# sctl_gate_test exercises the pure control-plane authorization predicates
# (sctl_gate.h) plus the management-class gate (management.c, shared with
# management_enforce_test — its include paths are global, above).  No daemon
# event loop.  management.c comes from the switchboard source dir via .PATH.
SRCS.sctl_gate_test=	sctl_gate_test.c management.c
CFLAGS.sctl_gate_test+=	-I${SRCTOP}/usr.sbin/switchboard
CFLAGS.sctl_gate_test+=	-I${SRCTOP}/lib/libcapbundle
CFLAGS.sctl_gate_test+=	-I${SRCTOP}/lib/libcapsulert
CFLAGS.sctl_gate_test+=	-I${SRCTOP}/sys

# opcode-band invariants from switchboard_svc_proto.h.  No daemon objects.


# capd_lookup_exec (from capsule/tests): switchboardctl against the private stack.
CFLAGS.capd_lookup_exec+=	-I${SRCTOP}/lib/libcapsulert
CFLAGS.capd_lookup_exec+=	-I${SRCTOP}/lib/libservice
LIBADD.capd_lookup_exec+=	service
CFLAGS.capd_protocol_fixture+=	-I${SRCTOP}/lib/libcapsulert
CFLAGS.capd_protocol_fixture+=	-I${SRCTOP}/lib/libservice
LIBADD.capd_protocol_fixture+=	service channel capability

LIBADD.capd_service_fixture+=	capability channel service pthread
CFLAGS.capd_service_fixture+=	-I${SRCTOP}/lib/libcapability
CFLAGS.capd_service_fixture+=	-I${SRCTOP}/lib/libchannel
CFLAGS.capd_service_fixture+=	-I${SRCTOP}/lib/libservice
CFLAGS.capd_service_fixture+=	-I${SRCTOP}/lib/libcapsulert
CFLAGS.capd_service_fixture+=	-I${SRCTOP}/sys

# prebind_init: the plane-on PID 1 fixture of
# service_reachability_test:prebind_lookup_answered (vm-provider.sh INIT_PATH).
CFLAGS.prebind_init+=		-I${SRCTOP}/lib/libcapsulert
CFLAGS.prebind_init+=		-I${SRCTOP}/sys
# service_probe: the ambient-reachability helper for service_reachability_test.
LIBADD.service_probe+=		service channel pthread
CFLAGS.service_probe+=		-I${SRCTOP}/lib/libservice
CFLAGS.service_probe+=		-I${SRCTOP}/lib/libchannel
CFLAGS.service_probe+=		-I${SRCTOP}/lib/libcapsulert
CFLAGS.service_probe+=		-I${SRCTOP}/sys


# activation_test.c #includes ../activation.c inline; that now calls into the
# calendar math, so activation_calendar.c is linked alongside (by basename via
# .PATH).  --gc-sections drops the unreferenced daemon-state functions.
SRCS.activation_test=	activation_test.c activation_calendar.c
CFLAGS.activation_test+=	-I${SRCTOP}/usr.sbin/switchboard
CFLAGS.activation_test+=	-I${SRCTOP}/lib/libcapbundle
CFLAGS.activation_test+=	-I${SRCTOP}/lib/libchannel
CFLAGS.activation_test+=	-I${SRCTOP}/lib/libcapsulert
CFLAGS.activation_test+=	-I${SRCTOP}/lib/libservice
CFLAGS.activation_test+=	-I${SRCTOP}/lib/libcapability
CFLAGS.activation_test+=	-I${SRCTOP}/sys
CFLAGS.activation_test+=	-ffunction-sections -fdata-sections
LDFLAGS.activation_test+=	-Wl,--gc-sections
LIBADD.activation_test+=	capbundle ucl
NO_SHARED.activation_test=	yes
CFLAGS.domain_test+=		-I${SRCTOP}/lib/libcapbundle
CFLAGS.domain_test+=		-I${SRCTOP}/lib/libchannel
CFLAGS.domain_test+=		-I${SRCTOP}/lib/libcapsulert
CFLAGS.domain_test+=		-I${SRCTOP}/lib/libservice
CFLAGS.domain_test+=		-I${SRCTOP}/usr.sbin/switchboard
CFLAGS.domain_test+=		-I${SRCTOP}/sys
CFLAGS.domain_test+=		-ffunction-sections -fdata-sections
LDFLAGS.domain_test+=		-Wl,--gc-sections
# domain.c/naming.c reach libchannel; the line cases play SwitchBoard's event
# loop and their clients use libservice routes; libbsm reads a line's peer pid.
LIBADD.domain_test+=		channel service pthread capsulert bsm
# anoint_test.c #includes ../anoint.c, ../domain.c and ../naming.c inline (the
# same trick as domain_test) to drive the IPC-anointment match, the session-set
# plumbing and the grant identity without a live switchboard.  USE_BSM_AUDIT is
# defined so the refusal path calls switchboard_audit(), which the test stubs
# to capture the record; no libbsm is linked.
CFLAGS.anoint_test+=		-I${SRCTOP}/lib/libcapbundle
CFLAGS.anoint_test+=		-I${SRCTOP}/lib/libchannel
CFLAGS.anoint_test+=		-I${SRCTOP}/lib/libcapsulert
CFLAGS.anoint_test+=		-I${SRCTOP}/lib/libservice
CFLAGS.anoint_test+=		-I${SRCTOP}/usr.sbin/switchboard
CFLAGS.anoint_test+=		-I${SRCTOP}/sys
CFLAGS.anoint_test+=		-DUSE_BSM_AUDIT
CFLAGS.anoint_test+=		-ffunction-sections -fdata-sections
LDFLAGS.anoint_test+=		-Wl,--gc-sections
LIBADD.anoint_test+=		channel service pthread capsulert
CFLAGS.on_demand_test+=		-I${SRCTOP}/lib/libcapability
CFLAGS.on_demand_test+=		-I${SRCTOP}/lib/libcapbundle
CFLAGS.on_demand_test+=		-I${SRCTOP}/lib/libchannel
CFLAGS.on_demand_test+=		-I${SRCTOP}/lib/libcapsulert
CFLAGS.on_demand_test+=		-I${SRCTOP}/lib/libservice
CFLAGS.on_demand_test+=		-I${SRCTOP}/sys
CFLAGS.on_demand_test+=		-ffunction-sections -fdata-sections
LDFLAGS.on_demand_test+=	-Wl,--gc-sections
# The idle-shutdown cases pull supervisor.c + svc_proto.c into the unit, which
# reach libchannel and (in the mac_capability-gated case) a provider thread.
LIBADD.on_demand_test+=		channel pthread capability bsm
CFLAGS.fd_budget_test+=	-I${SRCTOP}/sys
CFLAGS.launch_limits_test+=	-I${SRCTOP}/usr.sbin/switchboard
CFLAGS.launch_limits_test+=	-I${SRCTOP}/lib/libcapbundle
CFLAGS.launch_limits_test+=	-I${SRCTOP}/lib/libcapsulert
CFLAGS.launch_limits_test+=	-I${SRCTOP}/lib/libservice
CFLAGS.launch_limits_test+=	-I${SRCTOP}/sys
CFLAGS.restart_name_test+=	-I${SRCTOP}/usr.sbin/switchboard
CFLAGS.restart_name_test+=	-I${SRCTOP}/lib/libcapbundle
CFLAGS.restart_name_test+=	-I${SRCTOP}/lib/libcapsulert
CFLAGS.restart_name_test+=	-I${SRCTOP}/lib/libservice
CFLAGS.restart_name_test+=	-I${SRCTOP}/sys
SRCS.manifest_compare_test=	manifest_compare_test.c manifest_compare.c
CFLAGS.manifest_compare_test+=	-I${SRCTOP}/usr.sbin/switchboard
CFLAGS.manifest_compare_test+=	-I${SRCTOP}/lib/libcapbundle
CFLAGS.manifest_compare_test+=	-I${SRCTOP}/lib/libcapsulert
CFLAGS.manifest_compare_test+=	-I${SRCTOP}/sys
# management_enforce_test compiles management.c directly (pure class logic, no
# daemon event loop).  management.c comes from the switchboard source dir via the
# .PATH above; referencing it by basename keeps its object in the objdir.
SRCS.management_enforce_test=	management_enforce_test.c management.c
# responsibility_test: the responsible-parent decision, with the kernel
# coalition calls and the session accessors stubbed in the test, and the
# responsible process (responsibility_set(2) and the request's stamp
# stubbed; the token reads are real).  procctl(2) is the real one except in
# the verify_* cases, which choose the child's PROC_DQ_STATUS answer.
SRCS.responsibility_test=	responsibility_test.c responsibility.c
CFLAGS.responsibility_test+=	-I${SRCTOP}/lib/libchannel
LIBADD.responsibility_test+=	bsm
CFLAGS.management_enforce_test+=	-I${SRCTOP}/usr.sbin/switchboard
CFLAGS.management_enforce_test+=	-I${SRCTOP}/lib/libcapbundle
CFLAGS.management_enforce_test+=	-I${SRCTOP}/lib/libcapsulert
CFLAGS.management_enforce_test+=	-I${SRCTOP}/sys
SRCS.bundle_selection_test=	bundle_selection_test.c bundle_selection.c
CFLAGS.bundle_selection_test+=	-I${SRCTOP}/usr.sbin/switchboard

LIBADD.capd_service_fixture+= capsulert


ATF_TESTS_C+= boot_authority_test
SRCS.boot_authority_test= boot_authority_test.c boot_authority.c
CFLAGS.boot_authority_test+= -I${SRCTOP}/usr.sbin/switchboard \
    -I${SRCTOP}/lib/libcapbundle -I${SRCTOP}/lib/libcapsulert \
    -I${SRCTOP}/contrib/libucl/include -I${SRCTOP}/sys
LIBADD.boot_authority_test+= capbundle ucl

# anoint_observability_test and shipped_manifest_policy_test read these source
# files.  Install them beneath ${TESTSDIR}/srctree so the installed tests do
# not depend on the build machine's source tree.  The shipped manifest
# inventory is collected with the same find(1) expression the test applies.
SRCTREE_FILES=	cddl/usr.sbin/bsdinstruments/profiles/capability-services.d \
		share/dtrace/Makefile \
		share/dtrace/switchboard-anoint \
		usr.sbin/switchboard/anoint.c \
		usr.sbin/switchboard/domain.c \
		usr.sbin/switchboard/execute.c \
		usr.sbin/switchboard/naming.c \
		usr.sbin/switchboard/on_demand.c \
		usr.sbin/switchboard/reload.c \
		usr.sbin/switchboard/svc_proto.c \
		usr.sbin/switchboard/switchboard.h \
		usr.sbin/switchboard/switchboard_probes.h \
		usr.sbin/switchboard/switchboard_provider.d
SRCTREE_MANIFESTS!=	cd ${SRCTOP} && find usr.sbin -type f \
		    \( -path '*/capbundle/*.ucl' -o \
		    -path '*/bluetooth/BSDBluetooth/blued.ucl' \) \
		    ! -name Bundle.ucl | sort
SRCTREE_FILES+=	${SRCTREE_MANIFESTS}
# shipped_manifest_policy_test checks that each Core unit is a compiled
# program (base exclusion refuses a Core #! script): their Makefiles.
SRCTREE_FILES+=	usr.sbin/BSDAudit/Makefile usr.sbin/BSDCrypto/Makefile \
		usr.sbin/BSDExtension/Makefile usr.sbin/BSDFilesystem/Makefile \
		usr.sbin/BSDLog/Makefile usr.sbin/BSDPower/Makefile \
		usr.sbin/BSDSysctl/Makefile usr.sbin/BSDTime/Makefile
.include "${SRCTOP}/tests/srctree.mk"

ATF_TESTS_C+= cleanup_status_test
CFLAGS.cleanup_status_test+= -I${SRCTOP}/usr.sbin/switchboard \
    -I${SRCTOP}/lib/libchannel -I${SRCTOP}/lib/libcapsulert \
    -I${SRCTOP}/lib/libservice -I${SRCTOP}/sys \
    -ffunction-sections -fdata-sections
LDFLAGS.cleanup_status_test+= -Wl,--gc-sections
NO_SHARED.cleanup_status_test= yes


ATF_TESTS_C+= launch_gate_test
SRCS.launch_gate_test= launch_gate_test.c run_container_cleanup.c
CFLAGS.launch_gate_test+= -I${SRCTOP}/sys -I${SRCTOP}/lib/libcapsulert -I${SRCTOP}/lib/libcapbundle -I${SRCTOP}/lib/libcapability -I${SRCTOP}/lib/libchannel -I${SRCTOP}/lib/libservice -I${SRCTOP}/contrib/libucl/include -ffunction-sections -fdata-sections
LDFLAGS.launch_gate_test+= -Wl,--gc-sections
NO_SHARED.launch_gate_test= yes
LIBADD.launch_gate_test+= md util

# UID namespace regressions use real private registry/runtime functions.
PLAIN_TESTS_C+= scope_registry_test scope_runtime_test scope_identity_contract_test scope_storage_test scope_cli_test
CFLAGS.scope_cli_test+= -I${SRCTOP}/lib/libcapsulert -I${SRCTOP}/lib/libchannel -I${SRCTOP}/lib/libcapability -I${SRCTOP}/lib/libservice -ffunction-sections -fdata-sections
LDFLAGS.scope_cli_test+= -Wl,--gc-sections
CFLAGS.scope_storage_test+= -I${SRCTOP}/usr.sbin/switchboard
LIBADD.scope_storage_test= md
SRCS.scope_registry_test= scope_registry_test.c bundle_selection.c
LIBADD.scope_registry_test= capbundle ucl
CFLAGS.scope_registry_test+= -I${SRCTOP}/usr.sbin/switchboard
CFLAGS.scope_runtime_test+= -I${SRCTOP}/usr.sbin/switchboard \
    -I${SRCTOP}/lib/libchannel -I${SRCTOP}/lib/libservice \
    -I${SRCTOP}/lib/libcapability -I${SRCTOP}/contrib/libucl/include \
    -ffunction-sections -fdata-sections -Wno-unused-function
LDFLAGS.scope_runtime_test+= -Wl,--gc-sections

# Compile the gated consumer locally; never enable it in the running broker.
PLAIN_TESTS_C+= verified_handle_consumer_test
.PATH: ${SRCTOP}/lib/libcapimage ${SRCTOP}/lib/libcapbundle
SRCS.verified_handle_consumer_test= verified_handle_consumer_test.c \
    capimage.c libcapbundle_sign.c authority.c
CFLAGS.verified_handle_consumer_test+= -DCAPIMAGE_EXPERIMENTAL_CONSUMER \
    -I${SRCTOP}/usr.sbin/switchboard -I${SRCTOP}/lib/libcapimage \
    -I${SRCTOP}/lib/libcapbundle -I${SRCTOP}/lib/libcapsulert \
    -I${SRCTOP}/lib/libchannel -I${SRCTOP}/lib/libcapability \
    -I${SRCTOP}/lib/libservice -I${SRCTOP}/contrib/libucl/include \
    -I${SRCTOP}/sys -ffunction-sections -fdata-sections
LDFLAGS.verified_handle_consumer_test+= -Wl,--gc-sections \
    -Wl,--wrap=mac_syscall -Wl,--wrap=auth_grant \
    -Wl,--wrap=auth_grant_info -Wl,--wrap=auth_revoke
LIBADD.verified_handle_consumer_test= crypto md ucl


# Shared test objects use common flags.
CFLAGS+= -I${SRCTOP}/contrib/libucl/include -ffunction-sections -fdata-sections

# Control start can resolve dormant units through the bundle catalogue.
.for test in scope_runtime_test cleanup_status_test
CFLAGS.${test}+= -I${SRCTOP}/lib/libcapbundle
LIBADD.${test}+= capbundle ucl
NO_SHARED.${test}= yes

.endfor

ATF_TESTS_C+= boot_storage_test
CFLAGS.boot_storage_test+= -I${SRCTOP}/usr.sbin/switchboard -I${SRCTOP}/lib/libcapbundle
NO_SHARED.boot_storage_test= yes


# Exercise actual worker-record ownership using real descriptors; kernel
# admission and lifecycle semantics remain covered by separate VM gates.
ATF_TESTS_C+= worker_cleanup_test
CFLAGS.worker_cleanup_test+= -I${SRCTOP}/usr.sbin/switchboard \
    -I${SRCTOP}/lib/libchannel -I${SRCTOP}/lib/libcapsulert \
    -I${SRCTOP}/lib/libcapbundle -I${SRCTOP}/lib/libservice \
    -I${SRCTOP}/contrib/libucl/include -I${SRCTOP}/sys \
    -ffunction-sections -fdata-sections
LDFLAGS.worker_cleanup_test+= -Wl,--gc-sections
LIBADD.worker_cleanup_test= channel capsulert
NO_SHARED.worker_cleanup_test= yes


# Account resolution now shares the isolated NSS backend. Keep full link
# dependencies for tests that compile identity/management source directly.
SRCS.scope_runtime_test= scope_runtime_test.c
.for test in activation_test management_enforce_test sctl_gate_test scope_runtime_test
SRCS.${test}+= account_nss.c nss_exchange.c nss_child.c nss_protocol.c
.endfor

.include <bsd.test.mk>
