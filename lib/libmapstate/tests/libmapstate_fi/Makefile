# SPDX-License-Identifier: BSD-2-Clause
#
# libmapstate_fi.so: the counted fault-injection shim of mapstate_fi.h,
# built to be preloaded (LD_PRELOAD) into mapstatectl(8) by its tests
# (mapped-state slice L1c).  Test-only: installed in the tests directory,
# never in a base library directory.

PACKAGE=	mapstate-tests
SHLIB_NAME=	libmapstate_fi.so
LIBDIR=		${TESTSBASE}/lib/libmapstate
SRCS=		mapstate_fi.c
.PATH:		${.CURDIR:H}
CFLAGS+=	-DFI_PRELOAD -I${.CURDIR:H}
MAN=
WARNS?=		6

.include <bsd.lib.mk>
