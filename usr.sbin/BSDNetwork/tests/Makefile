ATF_TESTS_C+= fabric_inventory_server_test
NO_SHARED.fabric_inventory_server_test= yes

ATF_TESTS_C+= fabric_inventory_scan_test
NO_SHARED.fabric_inventory_scan_test= yes

ATF_TESTS_C+= fabric_inventory_test
CFLAGS.fabric_inventory_test+= -I${SRCTOP}/sys -I${SRCTOP}/lib/libchannel
NO_SHARED.fabric_inventory_test= yes

ATF_TESTS_C+= fabric_keeper_inspect_test
CFLAGS.fabric_keeper_inspect_test+= -I${SRCTOP}/sys
NO_SHARED.fabric_keeper_inspect_test= yes

ATF_TESTS_C+= fabric_pool_test
SRCS.fabric_pool_test= fabric_pool_test.c fabric_pool.c fabric_queue.c
CFLAGS.fabric_pool_test+= -I${SRCTOP}/sys
LIBADD.fabric_pool_test= pthread
LDFLAGS.fabric_pool_test+= -Wl,--wrap=pthread_create

ATF_TESTS_C+= fabric_queue_test
SRCS.fabric_queue_test= fabric_queue_test.c fabric_queue.c

ATF_TESTS_C+= fabric_store_mapstate_test
SRCS.fabric_store_mapstate_test= fabric_store_mapstate_test.c fabric_store.c fabric_snapshot.c
CFLAGS.fabric_store_mapstate_test+= -I${SRCTOP}/lib/libmapstate -I${SRCTOP}/sys
LIBADD.fabric_store_mapstate_test= mapstate
NO_SHARED.fabric_store_mapstate_test= yes

ATF_TESTS_C+= fabric_store_test
SRCS.fabric_store_test= fabric_store_test.c fabric_store.c fabric_snapshot.c
CFLAGS.fabric_store_test+= -I${SRCTOP}/lib/libmapstate -I${SRCTOP}/sys

ATF_TESTS_C+= fabric_keeper_test
SRCS.fabric_keeper_test= fabric_keeper_test.c fabric_keeper.c fabric_keeper_wire.c
CFLAGS.fabric_keeper_test+= -I${SRCTOP}/lib/libchannel -I${SRCTOP}/sys

ATF_TESTS_C+=	fabric_budget_test
SRCS.fabric_budget_test= fabric_budget_test.c fabric_budget.c

PACKAGE=	bsdnetwork-tests
TESTSDIR=	${TESTSBASE}/usr.sbin/BSDNetwork
# Production bindings for objects shared between programs (built with the
# global flags); next_peer uses its own bsd:2 bindings.
.if !defined(PROG) || ${PROG} != "next_peer"
CFLAGS+=	-I${FIDLGEN.networkcmp} -I${SRCTOP}/lib/libfidl/include
.endif

.PATH: ${.CURDIR}/..

CFLAGS+=	-I${.CURDIR}/..
CFLAGS+=	-I${SRCTOP}/lib/libnetworkcmp
CFLAGS+=	-I${SRCTOP}/lib/libfilesystemcmp
CFLAGS+=	-I${SRCTOP}/lib/libfidl/include
CFLAGS+=	-I${SRCTOP}/lib/libservice
CFLAGS+=	-I${SRCTOP}/contrib/libucl/include

ATF_TESTS_SH+=	bundle_test
ATF_TESTS_SH_SED_bundle_test+=	-e 's,@MK_DTRACE@,${MK_DTRACE},g'

ATF_TESTS_C+=	fabric_snapshot_test
SRCS.fabric_snapshot_test= fabric_snapshot_test.c fabric_snapshot.c fabric_snapshot_wire.c
NO_SHARED.fabric_snapshot_test= yes
CFLAGS.fabric_snapshot_test+= -DFABRIC_SNAPSHOT_TESTING

ATF_TESTS_C+= fabric_snapshot_transport_test
SRCS.fabric_snapshot_transport_test= fabric_snapshot_transport_test.c \
    fabric_snapshot.c fabric_snapshot_wire.c
CFLAGS.fabric_snapshot_transport_test+= -I${SRCTOP}/sys
LIBADD.fabric_snapshot_transport_test= networkcmp fidl_bsd channel
NO_SHARED.fabric_snapshot_transport_test= yes

ATF_TESTS_C+=	policy_test
SRCS.policy_test=	policy_test.c policy.c

ATF_TESTS_C+=	resolver_test
SRCS.resolver_test=	resolver_test.c
LIBADD.resolver_test=	filesystemcmp service

# Actual recovery code, broker-open mock, real fork/Capsicum and descriptor I/O.
ATF_TESTS_C+=	resolver_recovery_test
CFLAGS.resolver_recovery_test+= -ffunction-sections -fdata-sections
LDFLAGS.resolver_recovery_test+= -Wl,--gc-sections

ATF_TESTS_C+= config_budget_test
SRCS.config_budget_test= config_budget_test.c config.c policy.c fabric_budget.c
CFLAGS.config_budget_test+= -I${SRCTOP}/sys
LIBADD.config_budget_test= ucl

ATF_TESTS_C+= fabric_limits_test
SRCS.fabric_limits_test= fabric_limits_test.c fabric_limits.c config.c policy.c fabric_budget.c
CFLAGS.fabric_limits_test+= -I${SRCTOP}/sys -I${SRCTOP}/lib/libsysctlcmp
LIBADD.fabric_limits_test= ucl

ATF_TESTS_C+=	config_test
SRCS.config_test=	config_test.c config.c fabric_budget.c policy.c
CFLAGS.config_test+=	-I${SRCTOP}/sys
LIBADD.config_test=	ucl

ATF_TESTS_C+=	provider_test
SRCS.provider_test=	provider_test.c networkcmp.c config.c fabric_budget.c policy.c resolver.c
CFLAGS.provider_test+=	-DNETWORKCMP_TESTING
CFLAGS.provider_test+=	-I${SRCTOP}/lib/libauditcmp
CFLAGS.provider_test+=	-I${SRCTOP}/lib/libchannel
CFLAGS.provider_test+=	-I${SRCTOP}/lib/libnetworkcmp
CFLAGS.provider_test+=	-I${SRCTOP}/lib/libservice
CFLAGS.provider_test+=	-I${SRCTOP}/contrib/libucl/include
CFLAGS.provider_test+=	-I${SRCTOP}/sys
LIBADD.provider_test=	auditcmp channel fidl_bsd networkcmp pthread filesystemcmp service ucl
NO_SHARED.provider_test=	yes

# The shell contract cases read these source files.  Install them beneath
# ${TESTSDIR}/srctree so the installed tests do not depend on the build
# machine's source tree.
SRCTREE_FILES=	usr.sbin/BSDFilesystem/bsdfilesystem.ucl \
		usr.sbin/BSDNetwork/capbundle/bsdnetwork.conf \
		usr.sbin/BSDNetwork/bsdnetwork_provider.d \
		usr.sbin/BSDNetwork/networkcmp.c \
		usr.sbin/BSDNetwork/resolver.c
.include "${SRCTOP}/tests/srctree.mk"

ATF_TESTS_C+= state_test
CFLAGS.state_test+= -I${SRCTOP}/lib/libchannel -I${SRCTOP}/lib/libnotify
CFLAGS.state_test+= -I${SRCTOP}/lib/libsysctlcmp -I${SRCTOP}/sys
LIBADD.state_test+= networkcmp fidl_bsd notify channel filesystemcmp service pthread
NO_SHARED.state_test= yes

ATF_TESTS_C+= state_plane_test
CFLAGS.state_plane_test+= -I${SRCTOP}/lib/libchannel -I${SRCTOP}/lib/libnotify
CFLAGS.state_plane_test+= -I${SRCTOP}/lib/libsysctlcmp -I${SRCTOP}/sys
LIBADD.state_plane_test+= networkcmp fidl_bsd notify channel filesystemcmp service pthread
NO_SHARED.state_plane_test= yes

ATF_TESTS_C+= state_sampler_test
CFLAGS.state_sampler_test+= -I${SRCTOP}/lib/libchannel -I${SRCTOP}/lib/libnotify
CFLAGS.state_sampler_test+= -I${SRCTOP}/lib/libsysctlcmp -I${SRCTOP}/sys
LIBADD.state_sampler_test+= networkcmp fidl_bsd notify channel filesystemcmp service pthread
NO_SHARED.state_sampler_test= yes

ATF_TESTS_C+= coalesce_test
SRCS.coalesce_test= coalesce_test.c config.c fabric_budget.c policy.c resolver.c
CFLAGS.coalesce_test+= -I${SRCTOP}/lib/libauditcmp -I${SRCTOP}/lib/libchannel
CFLAGS.coalesce_test+= -I${SRCTOP}/lib/liblogcmp -I${SRCTOP}/sys
LIBADD.coalesce_test+= auditcmp channel fidl_bsd networkcmp pthread filesystemcmp service ucl
NO_SHARED.coalesce_test= yes

ATF_TESTS_C+= connect_deadline_test
SRCS.connect_deadline_test= connect_deadline_test.c config.c fabric_budget.c policy.c resolver.c
CFLAGS.connect_deadline_test+= -I${SRCTOP}/lib/libauditcmp -I${SRCTOP}/lib/libchannel
CFLAGS.connect_deadline_test+= -I${SRCTOP}/lib/liblogcmp -I${SRCTOP}/sys
LIBADD.connect_deadline_test+= auditcmp channel fidl_bsd networkcmp pthread filesystemcmp service ucl
NO_SHARED.connect_deadline_test= yes


# Actual admission logic and real procdesc teardown; unused daemon paths drop.
ATF_TESTS_C+= worker_test
SRCS.worker_test= worker_test.c service_runtime.c session_budget.c
.PATH: ${SRCTOP}/lib/libservice
CFLAGS.worker_test+= ${CFLAGS.provider_test:N-DNETWORKCMP_TESTING} \
    -I${SRCTOP}/lib/liblogcmp -I${SRCTOP}/lib/libnotify \
    -I${SRCTOP}/lib/libsysctlcmp -ffunction-sections -fdata-sections
LIBADD.worker_test+= filesystemcmp service
LDFLAGS.worker_test+= -Wl,--gc-sections
NO_SHARED.worker_test= yes

# The state reactor runs over real capability channels (plane-on tier).
TEST_METADATA.state_test+= required_user="root"

# Schema evolution: the real bsd:1 client and provider paired with next_peer,
# built from evolution/networkcmp_next.fidl at bsd:2 (its own bindings).
ATF_TESTS_C+= evolution_test
SRCS.evolution_test= evolution_test.c evolution_test_provider.c config.c fabric_budget.c policy.c resolver.c
CFLAGS.evolution_test+= ${CFLAGS.provider_test}
LIBADD.evolution_test= ${LIBADD.provider_test}
NO_SHARED.evolution_test= yes
TEST_METADATA.evolution_test+= timeout="120"

# system.Network.PF: the real worker (pf_session.c) over a real channel,
# driven by the real networkcmp_pf_open() (its source, with discovery
# replaced by the test channel) and by the generated NetworkPf bindings.
ATF_TESTS_C+= pf_test
SRCS.pf_test= pf_test.c pf_session.c
CFLAGS.pf_test+= ${CFLAGS.provider_test:N-DNETWORKCMP_TESTING}
LIBADD.pf_test= ${LIBADD.provider_test}
NO_SHARED.pf_test= yes
TEST_METADATA.pf_test+= timeout="120"

PROGS+= next_peer
BINDIR_next_peer= ${TESTSDIR}
MAN.next_peer=
SRCS.next_peer= next_peer.c ${FIDLGEN_SRCS.networkcmp_next}
CFLAGS.next_peer+= -I${FIDLGEN.networkcmp_next}
CXXSTD.next_peer= c++20
LIBADD.next_peer= fidl_bsd channel cplusplus
NO_SHARED.next_peer= yes
WARNS.next_peer= 0
.include "${SRCTOP}/lib/libfidl/runtime-includes.mk"

# VM latency probe (tools/build/fuchsia/daemon_bench.h, vm-daemons.sh);
# libchannel is linked shared so its USDT request probes reach dtrace -c.
PROGS+= latency_bench
BINDIR_latency_bench= ${TESTSDIR}
MAN.latency_bench=
SRCS.latency_bench= latency_bench.c latency_bench_provider.c config.c fabric_budget.c policy.c resolver.c
CFLAGS.latency_bench+= ${CFLAGS.provider_test} -I${SRCTOP}/lib/libnetworkcmp \
	-I${SRCTOP}/tools/build/fuchsia
LIBADD.latency_bench= auditcmp channel fidl_bsd networkcmp pthread filesystemcmp service ucl

# Production bindings for everything except next_peer.
.for t in provider_test state_test state_plane_test state_sampler_test \
    coalesce_test connect_deadline_test worker_test evolution_test pf_test \
    latency_bench
CFLAGS.${t}+= -I${FIDLGEN.networkcmp}
.endfor

# Static tests embed upstream codec code.
FILESGROUPS+= FIDL_NOTICE
FIDL_NOTICE= ${SRCTOP}/contrib/fuchsia/LICENSE ${SRCTOP}/contrib/fuchsia/PATENTS
FIDL_NOTICEDIR= /usr/share/licenses/bsdnetwork-tests/fuchsia

# Record the package license ancestor as well as the notice directory.
DIRS+= FIDL_NOTICEPARENT
FIDL_NOTICEPARENT= ${FIDL_NOTICEDIR:H}
FIDL_NOTICEPARENTTAGS= ${FIDL_NOTICEDIRTAGS}

# Bindings generated at build time (fidl-bindings.mk).
FIDL_BINDINGS+=	networkcmp
FIDL_SCHEMAS.networkcmp=	lib/libfidl/tests/zx.fidl \
	lib/libnetworkcmp/networkcmp.fidl
FIDL_LIBRARY.networkcmp=	bsd.network.v1
FIDL_AVAILABLE=	bsd:2
FIDL_BINDINGS+=	networkcmp_next
FIDL_SCHEMAS.networkcmp_next=	lib/libfidl/tests/zx.fidl \
	usr.sbin/BSDNetwork/tests/evolution/networkcmp_next.fidl
FIDL_LIBRARY.networkcmp_next=	bsd.network.v1
FIDL_FLAGS.networkcmp_next=	--available bsd:2
.include "${SRCTOP}/lib/libfidl/fidl-bindings.mk"

.PATH: ${.CURDIR}/evolution

# freebsd_test_suite/capability_tier.h: skips that name their VM tier.
CFLAGS+=	-I${SRCTOP}/tests


ATF_TESTS_C+= fabric_admission_test
SRCS.fabric_admission_test= fabric_admission_test.c fabric_admission.c fabric_request.c fabric_broker_identity.c
CFLAGS.fabric_admission_test+= -I${SRCTOP}/sys -I${SRCTOP}/lib/libchannel
LIBADD.fabric_admission_test= bsm
NO_SHARED.fabric_admission_test= yes

ATF_TESTS_C+= fabric_dispatch_test
SRCS.fabric_dispatch_test= fabric_dispatch_test.c fabric_dispatch.c
NO_SHARED.fabric_dispatch_test= yes

ATF_TESTS_C+= fabric_session_test
SRCS.fabric_session_test= fabric_session_test.c fabric_session.c fabric_sessions.c
NO_SHARED.fabric_session_test= yes

ATF_TESTS_C+= session_budget_test
SRCS.session_budget_test= session_budget_test.c session_budget.c
NO_SHARED.session_budget_test= yes

ATF_TESTS_C+= fabric_control_test
SRCS.fabric_control_test= fabric_control_test.c
CFLAGS.fabric_control_test+= -I${SRCTOP}/lib/libchannel -I${SRCTOP}/sys
LIBADD.fabric_control_test= bsm
NO_SHARED.fabric_control_test= yes

ATF_TESTS_C+= fabric_handoffs_test
SRCS.fabric_handoffs_test= fabric_handoffs_test.c fabric_handoffs.c session_budget.c fabric_admission.c fabric_broker_identity.c
CFLAGS.fabric_handoffs_test+= -I${SRCTOP}/sys
LIBADD.fabric_handoffs_test= bsm
NO_SHARED.fabric_handoffs_test= yes

# Pure reactor transitions; discard the uncalled process entry point.
ATF_TESTS_C+= fabric_worker_test
SRCS.fabric_worker_test= fabric_worker_test.c
CFLAGS.fabric_worker_test+= -I${SRCTOP}/lib/libchannel -I${SRCTOP}/sys -ffunction-sections -fdata-sections
LDFLAGS.fabric_worker_test+= -Wl,--gc-sections
NO_SHARED.fabric_worker_test= yes

ATF_TESTS_C+= fabric_spawn_test
SRCS.fabric_spawn_test= fabric_spawn_test.c fabric_spawn.c
CFLAGS.fabric_spawn_test+= -I${SRCTOP}/lib/libchannel -I${SRCTOP}/sys
LIBADD.fabric_spawn_test= bsm
NO_SHARED.fabric_spawn_test= yes

# Pure spawner protocol/reactor helpers; process entry is linker-discarded.
ATF_TESTS_C+= fabric_spawner_test
SRCS.fabric_spawner_test= fabric_spawner_test.c
CFLAGS.fabric_spawner_test+= -I${SRCTOP}/lib/libchannel -I${SRCTOP}/sys -ffunction-sections -fdata-sections
LDFLAGS.fabric_spawner_test+= -Wl,--gc-sections
LIBADD.fabric_spawner_test= bsm
NO_SHARED.fabric_spawner_test= yes

ATF_TESTS_C+= fabric_supervisor_test
SRCS.fabric_supervisor_test= fabric_supervisor_test.c
CFLAGS.fabric_supervisor_test+= -I${SRCTOP}/lib/libchannel -I${SRCTOP}/sys
LIBADD.fabric_supervisor_test= bsm
NO_SHARED.fabric_supervisor_test= yes

.include <bsd.test.mk>
