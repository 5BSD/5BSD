# SPDX-License-Identifier: BSD-2-Clause
#
# mapstatectl(8) tests (mapped-state library slice L1b).  They make stores
# with libmapstate and run the installed /usr/sbin/mapstatectl on them, in
# a guest (tools/build/fuchsia/vm-provider.sh), never on the build host.
# The ZFS case skips with DEFERRED_ZFS_ROOT_TIER off a ZFS root.

PACKAGE=	mapstate-tests

CFLAGS+=	-I${SRCTOP}/lib/libmapstate -I${SRCTOP}/lib/libmapstate/tests \
		-I${SRCTOP}/contrib/lmdb

ATF_TESTS_C=	mapstatectl_test
# The cases again against mapstatectl built under ASAN and UBSAN (san/).
TESTS_SUBDIRS+=	san
LIBADD+=	mapstate lmdb

WARNS?=		6

.include <bsd.test.mk>
