# SPDX-License-Identifier: BSD-2-Clause
#
# The sanitized tier of mapstatectl(8) (mapped-state design 13.5, slice
# L1c review 1 M-4): mapstatectl compiled together with libmapstate, LMDB
# and the NetBSD cdb code under AddressSanitizer and
# UndefinedBehaviorSanitizer, installed beside its tests in
# /usr/tests/usr.sbin/mapstatectl/san, and mapstatectl_test run against
# it.  The cases that preload the fault-injection shim are left out: the
# sanitizer's own interceptors of write(2) and its relatives would come
# before the shim's.  A report aborts the tool (san_options.c), which the
# cases count as a fault.  Run in a guest.

PACKAGE=	mapstate-tests
TESTSDIR=	${TESTSBASE}/usr.sbin/mapstatectl/san

.include <bsd.compiler.mk>

# The sanitizer runtime is staged in the target sysroot's Clang resource
# directory.  The compiler's default cross-target lookup uses a triple-named
# directory, which does not match the in-tree FreeBSD runtime layout.
.include "${SRCTOP}/lib/libclang_rt/compiler-rt-vars.mk"

LMS=		${SRCTOP}/lib/libmapstate
LMDB=		${SRCTOP}/contrib/lmdb
CDB=		${SRCTOP}/contrib/netbsd-cdb
.PATH:		${.CURDIR:H} ${SRCTOP}/usr.sbin/mapstatectl \
		${LMS}/tests/san ${LMS} ${LMDB} \
		${CDB}/common/lib/libc/cdb \
		${CDB}/common/lib/libc/stdlib \
		${CDB}/lib/libc/cdb

ATF_TESTS_C=	mapstatectl_test
CFLAGS.mapstatectl_test+= -I${LMS} -I${LMS}/tests -I${LMDB} \
		-DCTL=\"${TESTSDIR}/mapstatectl\" -DCTL_SANITIZED
LIBADD.mapstatectl_test+= mapstate lmdb
WARNS.mapstatectl_test?= 6

PROGS+=		mapstatectl
BINDIR.mapstatectl= ${TESTSDIR}
MAN.mapstatectl=
SRCS.mapstatectl= mapstatectl.c san_options.c \
		mapstate.c mapstate_frozen.c mapstate_meta.c mapstate_txn.c \
		mapstate_util.c mapstate_writer.c \
		cdbr.c cdbw.c mi_vector_hash.c \
		mdb.c midl.c
# Not alignment: LMDB reads its sub-pages and node headers unaligned
# where the CPU allows it (MISALIGNED_OK, contrib/lmdb/mdb.c).
SANITIZE=	-fsanitize=address,undefined -fno-sanitize=alignment \
		-fno-sanitize-recover=all -fno-omit-frame-pointer
# The runtime's cap_ioctls_get(2) interceptor returns int (san_options.c).
CFLAGS.mapstatectl+= -Dcap_ioctls_get=san_cap_ioctls_get
CFLAGS.mapstatectl+= -I${LMS} -I${LMS}/cdb -I${LMDB} \
		-I${CDB}/include -I${CDB}/sys/sys -DHAVE_NBTOOL_CONFIG_H=1 \
		-DMDB_USE_POSIX_MUTEX=1 -DMDB_USE_ROBUST=1 ${SANITIZE}
LDFLAGS.mapstatectl+= ${SANITIZE} ${SANITIZER_LDFLAGS}
LIBADD.mapstatectl+= md pthread
# LMDB and the cdb code build at their own warning levels.
WARNS.mapstatectl?= 2

.include <bsd.test.mk>
