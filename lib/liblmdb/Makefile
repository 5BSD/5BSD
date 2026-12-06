# SPDX-License-Identifier: BSD-2-Clause
#
# LMDB (contrib/lmdb), the Lightning Memory-Mapped Database, as the private
# shared library libprivatelmdb.so.1 for the mapped-state library.  No header
# is installed: the LMDB ABI is not part of the base system's API, and
# in-tree consumers compile with -I${SRCTOP}/contrib/lmdb.
# contrib/lmdb/FREEBSD-upgrade lists the build configuration and the local
# changes.

.include <src.opts.mk>

LMDB=		${SRCTOP}/contrib/lmdb

PACKAGE=	mapstate
LIB=		lmdb
PRIVATELIB=	yes
# Upstream's soname, liblmdb.so.1 (contrib/lmdb Makefile LIBVER)
SHLIB_MAJOR=	1
LIBADD=		pthread

.PATH:		${LMDB}
SRCS=		mdb.c midl.c

# Robust process-shared mutexes in the lock file, as mdb.c chooses for
# FreeBSD; stated so that a change upstream cannot switch the lock type.
CFLAGS+=	-I${LMDB} \
		-DMDB_USE_POSIX_MUTEX=1 \
		-DMDB_USE_ROBUST=1
# Upstream builds with -W -Wall; its exported internals have no prototypes
# and it does arithmetic on void pointers, which WARNS=3 refuses.
WARNS?=		2

# The OpenLDAP Public License asks binary distributions to carry it.
FILESGROUPS+=	LMDB_LICENSES
LMDB_LICENSES=	${LMDB}/LICENSE ${LMDB}/COPYRIGHT
LMDB_LICENSESDIR= /usr/share/licenses/lmdb

HAS_TESTS=
SUBDIR.${MK_TESTS}+= tests

.include <bsd.lib.mk>
