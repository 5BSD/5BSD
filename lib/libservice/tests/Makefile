PACKAGE=	libservice-tests
TESTSDIR=	${TESTSBASE}/lib/libservice
NO_SHARED=	no
NO_SHARED.capd_test_guardian=	yes
NO_SHARED.libservice_api_test=	yes
NO_SHARED.service_ambient_test=	yes
NO_SHARED.software_identity_test=	yes

.PATH: ${SRCTOP}/usr.sbin/capsule/tests

ATF_TESTS_C+= bootstrap_test
CFLAGS.bootstrap_test+= -I${SRCTOP}/lib/libservice -I${SRCTOP}/lib/libchannel
LIBADD.bootstrap_test+= channel pthread
NO_SHARED.bootstrap_test= yes

ATF_TESTS_C+= runtime_test
SRCS.runtime_test= runtime_test.c service_runtime.c
CFLAGS.runtime_test+= -I${SRCTOP}/lib/libservice -I${SRCTOP}/lib/libchannel
LIBADD.runtime_test+= channel pthread
NO_SHARED.runtime_test= yes

ATF_TESTS_SH+=	libservice_test
ATF_TESTS_SH+=	worker_contract_test
.PATH: ${SRCTOP}/usr.sbin/switchboard
SRCS.libservice_api_test= libservice_api_test.c
CFLAGS.libservice_api_test+= -I${SRCTOP}/usr.sbin/switchboard
ATF_TESTS_C+=	libservice_api_test
ATF_TESTS_C+=	service_ambient_test
ATF_TESTS_C+=	session_wait_test
# The session end's own bound (S3 review 1 M1, L2): public calls only,
# linked dynamically, so it also runs against a libservice without the
# native backend (a stage of dev).
ATF_TESTS_C+=	session_bound_test
.PATH: ${SRCTOP}/lib/libservice
ATF_TESTS_C+=	software_identity_test

# service_requester_supervised(3) (dq-supervision-follows-responsibility.md
# G-5, SB-17): needs dq(4), and debug.dq.unverified_open=1 on a test kernel.
ATF_TESTS_C+=	requester_supervised_test
CFLAGS.requester_supervised_test+= -I${SRCTOP}/lib/libservice -I${SRCTOP}/lib/libdq
LIBADD.requester_supervised_test+= service dq bsm

# A test-local Capsule claims /dev/mac_capability through
# mac_capability_isolation, which hides the node from every other process,
# and only one stack can hold the claim.  Programs that start such a stack or
# open the device directly must not run concurrently with each other or with
# other device users.
TEST_METADATA.libservice_test+=	is_exclusive="true"
TEST_METADATA.software_identity_test+=	is_exclusive="true"

PROGS+=		capd_service_fixture
PROGS+=		capd_test_guardian
# capd_test_harness.sh waits on file events with it.
PROGS+=		capd_wait_file
BINDIR=		${TESTSDIR}

LIBADD.capd_service_fixture+=	service
LIBADD.capd_service_fixture+=	channel
LIBADD.capd_service_fixture+=	capability
LIBADD.capd_service_fixture+=	pthread
LIBADD.libservice_api_test+=	filesystemcmp
LIBADD.libservice_api_test+=	trustedzfs
LIBADD.libservice_api_test+=	service
LIBADD.libservice_api_test+=	channel
LIBADD.service_ambient_test+=	service
LIBADD.service_ambient_test+=	channel
LIBADD.service_ambient_test+=	capability
LIBADD.service_ambient_test+=	pthread
CFLAGS.service_ambient_test+=	-I${SRCTOP}/lib/libservice
CFLAGS.service_ambient_test+=	-I${SRCTOP}/lib/libchannel
CFLAGS.service_ambient_test+=	-I${SRCTOP}/lib/libcapsulert
CFLAGS.service_ambient_test+=	-I${SRCTOP}/sys
CFLAGS.service_ambient_test+=	-I${SRCTOP}/tests/sys/mac_capability
LIBADD.session_wait_test+=	service
LIBADD.session_wait_test+=	channel
LIBADD.session_wait_test+=	pthread
CFLAGS.session_wait_test+=	-I${SRCTOP}/lib/libservice
CFLAGS.session_wait_test+=	-I${SRCTOP}/lib/libchannel
CFLAGS.session_wait_test+=	-I${SRCTOP}/sys
CFLAGS.session_wait_test+=	-I${SRCTOP}/tests/sys/mac_capability
LIBADD.session_bound_test+=	service
LIBADD.session_bound_test+=	channel
LIBADD.session_bound_test+=	pthread
CFLAGS.session_bound_test+=	-I${SRCTOP}/lib/libservice
CFLAGS.session_bound_test+=	-I${SRCTOP}/lib/libchannel
CFLAGS.session_bound_test+=	-I${SRCTOP}/sys
CFLAGS.session_bound_test+=	-I${SRCTOP}/tests/sys/mac_capability
CFLAGS.capd_service_fixture+=	-I${SRCTOP}/lib/libservice
CFLAGS.capd_service_fixture+=	-I${SRCTOP}/lib/libchannel
CFLAGS.capd_service_fixture+=	-I${SRCTOP}/lib/libcapability
CFLAGS.capd_service_fixture+=	-I${SRCTOP}/lib/libcapsulert
CFLAGS.capd_service_fixture+=	-I${SRCTOP}/sys
CFLAGS.libservice_api_test+=	-I${SRCTOP}/lib/libservice
CFLAGS.libservice_api_test+=	-I${SRCTOP}/lib/libfilesystemcmp
CFLAGS.libservice_api_test+=	-I${SRCTOP}/lib/libchannel
CFLAGS.libservice_api_test+=	-I${SRCTOP}/lib/libcapsulert
CFLAGS.libservice_api_test+=	-I${SRCTOP}/sys


# Kernel sender identity and ABI layout, plus a live channel round trip.
LIBADD.software_identity_test+=	service
LIBADD.software_identity_test+=	channel
CFLAGS.software_identity_test+=	-I${SRCTOP}/lib/libservice
CFLAGS.software_identity_test+=	-I${SRCTOP}/lib/libchannel
CFLAGS.software_identity_test+=	-I${SRCTOP}/lib/libcapsulert
CFLAGS.software_identity_test+=	-I${SRCTOP}/sys


${PACKAGE}FILES+=	capd_test_harness.sh

# worker_contract_test checks every usr.sbin/BSD* provider that pdforks
# workers.  Select those sources here and install them beneath
# ${TESTSDIR}/srctree so the installed test does not depend on the build
# machine's source tree.
SRCTREE_FILES!=	cd ${SRCTOP} && find usr.sbin -path '*/tests' -prune -o \
		    -path 'usr.sbin/BSD*' -name '*.c' -type f -exec \
		    grep -lE '=[[:space:]]*pdfork\(' {} + | sort
.include "${SRCTOP}/tests/srctree.mk"


all:
	${INSTALL} -m 0444 \
	    ${SRCTOP}/usr.sbin/capsule/tests/capd_test_harness.sh ${.OBJDIR}/

LIBADD.capd_service_fixture+= capsulert

ATF_TESTS_C+= client_deadline_test
CFLAGS.client_deadline_test+= -I${SRCTOP}/lib/libservice \
    -I${SRCTOP}/lib/libchannel -I${SRCTOP}/lib/libcapsulert \
    -I${SRCTOP}/usr.sbin/switchboard -I${SRCTOP}/sys \
    -ffunction-sections -fdata-sections
LDFLAGS.client_deadline_test+= -Wl,--gc-sections
LIBADD.client_deadline_test+= pthread
NO_SHARED.client_deadline_test= yes

.include <bsd.test.mk>
