# SPDX-License-Identifier: BSD-2-Clause
#
# mapstatectl(8) tests (mapped-state library slice L1b).  They make stores
# with libmapstate and run the installed /usr/sbin/mapstatectl on them, in
# a guest (tools/build/fuchsia/vm-provider.sh), never on the build host.
# The ZFS case skips with DEFERRED_ZFS_ROOT_TIER off a ZFS root.

.include <bsd.compiler.mk>

PACKAGE=	mapstate-tests

CFLAGS+=	-I${SRCTOP}/lib/libmapstate -I${SRCTOP}/lib/libmapstate/tests \
		-I${SRCTOP}/contrib/lmdb

ATF_TESTS_C=	mapstatectl_test
# The cases again against mapstatectl built under ASAN and UBSAN (san/).
# The sanitized tier needs the compiler's ASAN and UBSAN runtimes, which
# lib/libclang_rt builds for these targets only (L1c review 2 L2-1).  The
# upstream guard, ${COMPILER_FEATURES:Masan} (lib/libc/tests/gen), never
# holds: bsd.compiler.mk sets no "asan" feature, so it is not used here.
.if ${COMPILER_TYPE} == "clang" && \
    (${MACHINE_CPUARCH} == "aarch64" || ${MACHINE_CPUARCH} == "amd64" || \
    ${MACHINE_CPUARCH} == "i386" || ${MACHINE_CPUARCH} == "riscv" || \
    ${MACHINE_ARCH} == "powerpc64" || ${MACHINE_ARCH} == "powerpc64le")
TESTS_SUBDIRS+=	san
.endif
LIBADD+=	mapstate lmdb
# load_power_loss_zfs (slice T0): g_vcache, through libgeom's gctl.
LIBADD+=	geom

WARNS?=		6

.include <bsd.test.mk>
