#
# bsdexecguard(8): the reference exec guard (capability-broker-rules.md
# 4.22).  Started by switchboard(8) before rc as a Core unit once the boot
# integration lands; until then it is run by its tests.
#
.include <src.opts.mk>

PACKAGE=	dq
PROG=		bsdexecguard
MAN=		bsdexecguard.8 execguard.ucl.5
SRCS=		bsdexecguard.c guard.c policy.c store.c

CFLAGS+=	-I${SRCTOP}/lib/libexecguard -I${FIDLGEN.execguard}
CFLAGS+=	-I${SRCTOP}/lib/libdq -I${SRCTOP}/sys
CFLAGS+=	-I${SRCTOP}/lib/libservice -I${SRCTOP}/lib/libchannel
CFLAGS+=	-I${SRCTOP}/contrib/libucl/include
CFLAGS+=	-I${SRCTOP}/lib/libmapstate -I${SRCTOP}/lib/libfilesystemcmp
.include "${SRCTOP}/lib/libfidl/runtime-includes.mk"
LIBADD=		execguard dq service channel ucl fidl_bsd jail pthread \
		mapstate filesystemcmp md
WARNS?=		6

HAS_TESTS=
SUBDIR.${MK_TESTS}+=	tests

# The generated bsd.execguard.v1 C header (types only; the library has
# the code).
FIDL_BINDINGS+=	execguard
FIDL_SCHEMAS.execguard=	lib/libfidl/tests/zx.fidl \
			lib/libexecguard/execguard.fidl
FIDL_LIBRARY.execguard=	bsd.execguard.v1
.include "${SRCTOP}/lib/libfidl/fidl-bindings.mk"

.include <bsd.prog.mk>
