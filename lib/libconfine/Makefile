#
# libconfine: the confine(1) / BSDConfine(8) protocol (org.5bsd.Confine,
# bsd.confine.v1).  A private library: its generated bindings are the only
# code; confine(1) is the client and BSDConfine(8) the server.
#
.include <src.opts.mk>

PACKAGE=	confine
LIB=		confine
PRIVATELIB=	yes
SHLIB_MAJOR=	1
SRCS=		${FIDLGEN_SRCS.confine}
# The change set and its attention classes (5.8, CF2c): C, beside the
# generated C++ bindings.
SRCS+=		changes.c review.c
CFLAGS.review.c+=	-I${SRCTOP}/contrib/libucl/include
CXXSTD=		c++20
CFLAGS+=	-I${FIDLGEN.confine}
.include "../libfidl/runtime-includes.mk"
LIBADD=		fidl_bsd cplusplus ucl
WARNS?=		0

FILESGROUPS+=	CONFINE_SCHEMA
CONFINE_SCHEMA=	confine.fidl
CONFINE_SCHEMADIR=	/usr/share/fidl
CONFINE_SCHEMAPACKAGE=	confine

# Bindings generated at build time (fidl-bindings.mk).
FIDL_BINDINGS+=	confine
FIDL_SCHEMAS.confine=	lib/libfidl/tests/zx.fidl \
			lib/libconfine/confine.fidl
FIDL_LIBRARY.confine=	bsd.confine.v1
.include "${SRCTOP}/lib/libfidl/fidl-bindings.mk"

HAS_TESTS=
SUBDIR.${MK_TESTS}+=	tests

.include <bsd.lib.mk>
