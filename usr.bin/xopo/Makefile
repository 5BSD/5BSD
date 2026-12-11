.include <src.opts.mk>

LIBXOSRC=	${SRCTOP}/contrib/libxo

.PATH:
.PATH:	${LIBXOSRC}/xopo

PROG=	xopo
MAN=	xopo.1

# XXX For xoversion.h
CFLAGS+=-I${LIBXOSRC}/libxo

# XXX For xo_config.h
CFLAGS+=-I${SRCTOP}/lib/libxo/libxo

LIBADD=	xo util

CWARNFLAGS+=	-Wno-error=unused-but-set-variable

.include <bsd.prog.mk>
