# SPDX-License-Identifier: BSD-2-Clause
#
# libmapstate tests (mapped-state library slices L1a and L1c): the unit
# tests, the open ladder under a shim that enforces "no write before the
# verify passes", concurrency and the group-commit writer, capability
# mode, the NetBSD cdb code as libmapstate builds it; crash injection at
# every write step, kills, crash-state images, the bounded fuzzer, the
# model test, the golden stores, ZFS checksum errors and the soak, and
# (san/) the fuzzer under ASAN and UBSAN.  They run in a guest
# (tools/build/fuchsia/vm-provider.sh), never on the build host.

.include <bsd.compiler.mk>

PACKAGE=	mapstate-tests
TESTSDIR=	${TESTSBASE}/lib/libmapstate

LMDB=		${SRCTOP}/contrib/lmdb
CDB=		${SRCTOP}/contrib/netbsd-cdb

CFLAGS+=	-I${.CURDIR:H} -I${LMDB}

ATF_TESTS_C=	mapstate_basic_test \
		mapstate_capsicum_test \
		mapstate_concurrency_test \
		mapstate_ladder_test \
		cdb_test \
		mapstate_crash_test \
		mapstate_crashstate_test \
		mapstate_kill_test \
		mapstate_fuzz_test \
		mapstate_model_test \
		mapstate_compat_test \
		mapstate_zinject_test \
		mapstate_soak_test \
		mapstate_vcache_test
LIBADD+=	mapstate lmdb
LIBADD.mapstate_concurrency_test+= pthread
LIBADD.mapstate_soak_test+= pthread
# Slice T0: g_vcache, through libgeom's gctl.
LIBADD.mapstate_vcache_test+= geom

# Slice L1c (design 13.3-13.8): the crash tests link the counted
# fault-injection shim (mapstate_fi.c) into the program; libmapstate_fi/
# builds it as a shared object for mapstatectl(8)'s tests to preload.
SRCS.mapstate_crash_test= mapstate_crash_test.c mapstate_fi.c
SRCS.mapstate_crashstate_test= mapstate_crashstate_test.c mapstate_fi.c
SUBDIR+=	libmapstate_fi

# The fuzz cases again, sanitized (design 13.5; san/Makefile).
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

# mapstate_golden: makes the golden stores of files/ (run once, by hand,
# in a guest; not a test of the suite).
PROGS+=		mapstate_golden
BINDIR_mapstate_golden=	${TESTSDIR}
MAN.mapstate_golden=
LIBADD.mapstate_golden+= atf_c

# The golden stores (13.8), never replaced: their data files, epoch files
# and mapstatectl(8) dumps.
FILESGROUPS+=	GOLDEN
GOLDENPACKAGE=	${PACKAGE}
GOLDENDIR=	${TESTSDIR}/files
GOLDEN=		files/l1-full.data.mdb files/l1-full.epoch \
		files/l1-full.dump \
		files/l1-feat.data.mdb files/l1-feat.epoch \
		files/l1-feat.dump

# cdb_test compiles the cdb sources itself, with libmapstate's shims.
.PATH:		${CDB}/common/lib/libc/cdb \
		${CDB}/common/lib/libc/stdlib \
		${CDB}/lib/libc/cdb
SRCS.cdb_test=	cdb_test.c cdbr.c cdbw.c mi_vector_hash.c
CFLAGS.cdb_test.c+= -I${.CURDIR:H}/cdb -I${CDB}/include -I${CDB}/sys/sys \
		-DHAVE_NBTOOL_CONFIG_H=1
.for _s in cdbr.c cdbw.c mi_vector_hash.c
CFLAGS.${_s}+=	-I${.CURDIR:H}/cdb -I${CDB}/include -I${CDB}/sys/sys \
		-DHAVE_NBTOOL_CONFIG_H=1
CWARNFLAGS.${_s}+= -Wno-cast-align -Wno-unused-parameter
.endfor

WARNS?=		6

.include <bsd.test.mk>
