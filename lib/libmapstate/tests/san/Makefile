# SPDX-License-Identifier: BSD-2-Clause
#
# The sanitized fuzzing tier of mapped-state design 13.5 (slice L1c,
# review 1 M-4): mapstate_fuzz_test compiled together with libmapstate,
# LMDB and the NetBSD cdb code under AddressSanitizer and
# UndefinedBehaviorSanitizer, so a read out of bounds in the code under
# test is reported even where it lands in mapped memory.  A report aborts
# the process (san_options.c), which the cases count as a fault.
# Installed in /usr/tests/lib/libmapstate/san; run in a guest.

PACKAGE=	mapstate-tests

.include <bsd.compiler.mk>
.include "${SRCTOP}/lib/libclang_rt/compiler-rt-vars.mk"
TESTSDIR=	${TESTSBASE}/lib/libmapstate/san

LMS=		${SRCTOP}/lib/libmapstate
LMDB=		${SRCTOP}/contrib/lmdb
CDB=		${SRCTOP}/contrib/netbsd-cdb
.PATH:		${.CURDIR:H} ${LMS} ${LMDB} \
		${CDB}/common/lib/libc/cdb \
		${CDB}/common/lib/libc/stdlib \
		${CDB}/lib/libc/cdb

ATF_TESTS_C=	mapstate_fuzz_test
SRCS.mapstate_fuzz_test= mapstate_fuzz_test.c san_options.c \
		mapstate.c mapstate_frozen.c mapstate_meta.c mapstate_txn.c \
		mapstate_util.c mapstate_writer.c \
		cdbr.c cdbw.c mi_vector_hash.c \
		mdb.c midl.c
CFLAGS+=	-I${.CURDIR:H} -I${LMS} -I${LMS}/cdb -I${LMDB} \
		-I${CDB}/include -I${CDB}/sys/sys -DHAVE_NBTOOL_CONFIG_H=1 \
		-DMDB_USE_POSIX_MUTEX=1 -DMDB_USE_ROBUST=1
# Not alignment: LMDB reads its sub-pages and node headers unaligned
# where the CPU allows it (MISALIGNED_OK, contrib/lmdb/mdb.c).
SANITIZE=	-fsanitize=address,undefined -fno-sanitize=alignment \
		-fno-sanitize-recover=all -fno-omit-frame-pointer
CFLAGS+=	${SANITIZE}
LDFLAGS+=	${SANITIZE} ${SANITIZER_LDFLAGS}
LIBADD+=	md pthread
# LMDB and the cdb code build at their own warning levels (lib/liblmdb,
# lib/libmapstate); the tier keeps the lowest of them.
WARNS?=		2

.include <bsd.test.mk>
