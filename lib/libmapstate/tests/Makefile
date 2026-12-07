# SPDX-License-Identifier: BSD-2-Clause
#
# libmapstate tests (mapped-state library slice L1a): the unit tests, the
# open ladder under a shim that enforces "no write before the verify
# passes", concurrency and the group-commit writer, capability mode, and
# the NetBSD cdb code as libmapstate builds it.  They run in a guest
# (tools/build/fuchsia/vm-provider.sh), never on the build host.

PACKAGE=	mapstate-tests
TESTSDIR=	${TESTSBASE}/lib/libmapstate

LMDB=		${SRCTOP}/contrib/lmdb
CDB=		${SRCTOP}/contrib/netbsd-cdb

CFLAGS+=	-I${.CURDIR:H} -I${LMDB}

ATF_TESTS_C=	mapstate_basic_test \
		mapstate_capsicum_test \
		mapstate_concurrency_test \
		mapstate_ladder_test \
		cdb_test
LIBADD+=	mapstate lmdb
LIBADD.mapstate_concurrency_test+= pthread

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
