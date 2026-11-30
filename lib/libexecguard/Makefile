#
# libexecguard: a Capability Broker's registration with the exec guard
# (system.ExecGuard.Broker, bsd.execguard.v1).
#
.include <src.opts.mk>

PACKAGE=	dq
LIB=		execguard
SHLIB_MAJOR=	1
SRCS=		execguard.c ${FIDLGEN_SRCS.execguard}
INCS=		execguard.h
MAN=		libexecguard.3
MLINKS+=	libexecguard.3 execguard_broker_register.3 \
		libexecguard.3 execguard_broker_register_session.3 \
		libexecguard.3 execguard_broker_deregister.3 \
		libexecguard.3 execguard_registration_fd.3 \
		libexecguard.3 execguard_registration_close.3
CXXSTD=		c++20
CFLAGS+=	-I${FIDLGEN.execguard} -I${SRCTOP}/lib/libservice
.include "../libfidl/runtime-includes.mk"
LIBADD=		service fidl_bsd cplusplus
STATIC_CFLAGS+=	${PICFLAG}
WARNS?=		0

FILESGROUPS+=	EXECGUARD_SCHEMA
EXECGUARD_SCHEMA=	execguard.fidl
EXECGUARD_SCHEMADIR=	/usr/share/fidl
EXECGUARD_SCHEMAPACKAGE=	dq

# Bindings generated at build time (fidl-bindings.mk).
FIDL_BINDINGS+=	execguard
FIDL_SCHEMAS.execguard=	lib/libfidl/tests/zx.fidl \
			lib/libexecguard/execguard.fidl
FIDL_LIBRARY.execguard=	bsd.execguard.v1
.include "${SRCTOP}/lib/libfidl/fidl-bindings.mk"

.include <bsd.lib.mk>
