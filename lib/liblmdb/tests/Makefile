# SPDX-License-Identifier: BSD-2-Clause
#
# libprivatelmdb tests (mapped-state library slice L0): the pins of the local
# open-by-descriptor and pread verifier patches, and LMDB's own test
# programs checked by the verifier.  They run in a guest
# (tools/build/fuchsia/vm-provider.sh), never on the build host.

PACKAGE=	mapstate-tests
TESTSDIR=	${TESTSBASE}/lib/liblmdb

LMDB=		${SRCTOP}/contrib/lmdb
CFLAGS+=	-I${LMDB}
LIBADD+=	lmdb

ATF_TESTS_C=	lmdb_open_test \
		lmdb_verify_test
LIBADD.lmdb_open_test+=	pthread
ATF_TESTS_SH=	lmdb_upstream_test

# lmdb_verify: both snapshots of a data file, for the shell tests.
PROGS+=		lmdb_verify
BINDIR_lmdb_verify=	${TESTSDIR}
MAN.lmdb_verify=

# LMDB's own test programs, as upstream's Makefile builds them (mtest6 is
# not: it needs a MDB_DEBUG build).
.PATH:		${LMDB}
.for _p in mtest mtest2 mtest3 mtest4 mtest5
PROGS+=		${_p}
BINDIR_${_p}=	${TESTSDIR}
MAN.${_p}=
# Upstream code, built with upstream's warnings (-W -Wall).
WARNS.${_p}=	2
.endfor

WARNS?=		6

.include <bsd.test.mk>
