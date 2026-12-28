#
# bsdexecguard(8)'s core driven in the test process: the test is the guard
# (guard.c and policy.c built in, no main()), Brokers are the example
# exec_broker over real channels, and the execs it decides are real.
# Binding a guard and minting tokens as root need a test kernel with test
# access (dq(4) TEST KERNELS): the cases skip elsewhere with
# DEFERRED_KNOB_TIER.
#
PACKAGE=	dq-tests
TESTSDIR=	${TESTSBASE}/usr.sbin/BSDExecGuard

ATF_TESTS_C+=	guard_test
SRCS.guard_test=	guard_test.c guard.c policy.c store.c
CFLAGS.guard_test+=	-DBSDEXECGUARD_TESTING
LIBADD.guard_test+=	execguard dq service channel ucl fidl_bsd jail pthread \
			mapstate md
# Every exec in the guest is posted to the case's guard while it runs.
TEST_METADATA.guard_test+=	is_exclusive="true"

# The compiled policy (store.c, mapped-state-library.md 10, slice G1):
# needs no dq(4) queue, so it runs on every tier.
ATF_TESTS_C+=	guard_store_test
SRCS.guard_store_test=	guard_store_test.c policy.c store.c
CFLAGS.guard_store_test+=	-DBSDEXECGUARD_TESTING
LIBADD.guard_store_test+=	ucl mapstate md

# A guard killed during execs and started again (G1, rev 1 15.3): the
# guard core in a child, on the knob tier as guard_test.
ATF_TESTS_C+=	execguard_restart_test
SRCS.execguard_restart_test=	execguard_restart_test.c guard.c policy.c \
			store.c
CFLAGS.execguard_restart_test+=	-DBSDEXECGUARD_TESTING
LIBADD.execguard_restart_test+=	execguard dq service channel ucl fidl_bsd \
			jail pthread mapstate md
TEST_METADATA.execguard_restart_test+=	is_exclusive="true"

# The store across a power cut on UFS (g_vcache, test kernel), ZFS checksum
# errors and boot environments (ZFS root): G1, 15.4.  libmapstate's
# g_vcache helpers.
ATF_TESTS_C+=	guard_crash_test
SRCS.guard_crash_test=	guard_crash_test.c policy.c store.c
CFLAGS.guard_crash_test+=	-DBSDEXECGUARD_TESTING \
			-I${SRCTOP}/lib/libmapstate/tests \
			-I${SRCTOP}/contrib/lmdb
LIBADD.guard_crash_test+=	ucl mapstate md geom
TEST_METADATA.guard_crash_test+=	is_exclusive="true"

CFLAGS+=	-I${SRCTOP}/usr.sbin/BSDExecGuard
CFLAGS+=	-I${SRCTOP}/lib/libexecguard -I${FIDLGEN.execguard}
CFLAGS+=	-I${SRCTOP}/lib/libdq -I${SRCTOP}/sys
CFLAGS+=	-I${SRCTOP}/lib/libservice -I${SRCTOP}/lib/libchannel
CFLAGS+=	-I${SRCTOP}/contrib/libucl/include
CFLAGS+=	-I${SRCTOP}/lib/libmapstate
.include "${SRCTOP}/lib/libfidl/runtime-includes.mk"

.PATH:		${SRCTOP}/usr.sbin/BSDExecGuard
.PATH:		${SRCTOP}/share/examples/dq
.PATH:		${SRCTOP}/tests/sys/dq

# The example Broker, and the image the decided execs run.
PROGS+=		exec_broker eg_image
SRCS.exec_broker=	exec_broker.c
LIBADD.exec_broker=	execguard dq
SRCS.eg_image=	dq_execpin_helper.c
.for _p in exec_broker eg_image
MAN.${_p}=
BINDIR.${_p}=	${TESTSDIR}
.endfor

WARNS?=		6

FIDL_BINDINGS+=	execguard
FIDL_SCHEMAS.execguard=	lib/libfidl/tests/zx.fidl \
			lib/libexecguard/execguard.fidl
FIDL_LIBRARY.execguard=	bsd.execguard.v1
.include "${SRCTOP}/lib/libfidl/fidl-bindings.mk"

.include <bsd.test.mk>
