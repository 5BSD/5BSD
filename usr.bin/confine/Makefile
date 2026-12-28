#
# confine(1): run a command in a confine session (BSDConfine(8)).
#
.include <src.opts.mk>

PACKAGE=	confine
PROG=		confine
SRCS=		confine.c review.c
MAN=		confine.1
CFLAGS+=	-I${SRCTOP}/lib/libconfine -I${FIDLGEN.confine}
CFLAGS+=	-I${SRCTOP}/lib/libservice -I${SRCTOP}/lib/libchannel
.include "${SRCTOP}/lib/libfidl/runtime-includes.mk"
LIBADD=		confine fidl_bsd service channel bsm magic md
WARNS?=		6

# The generated bsd.confine.v1 C header (types only; libconfine has the
# code).
FIDL_BINDINGS+=	confine
FIDL_SCHEMAS.confine=	lib/libfidl/tests/zx.fidl \
			lib/libconfine/confine.fidl
FIDL_LIBRARY.confine=	bsd.confine.v1
.include "${SRCTOP}/lib/libfidl/fidl-bindings.mk"

.include <bsd.prog.mk>
