# SPDX-License-Identifier: BSD-2-Clause
#
# mapstatectl(8): verify, report, dump and load a libmapstate store
# (mapped-state library slice L1b).

.include <src.opts.mk>

PACKAGE=	mapstate
PROG=		mapstatectl
MAN=		mapstatectl.8
LIBADD=		mapstate
WARNS?=		6

HAS_TESTS=
SUBDIR.${MK_TESTS}+= tests

.include <bsd.prog.mk>
