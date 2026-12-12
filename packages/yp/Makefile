WORLDPACKAGE=	yp
SUBPACKAGES=	dbg dev lib man
COMPAT_PKGS=	dbg dev lib

# Rebuilding the sample YP database requires bmake; base can omit it.
.if ${MK_MAKE} != "no"
PKG_DEPS.yp+=	bmake
.endif

.include <bsd.pkg.mk>
