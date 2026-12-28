WORLDPACKAGE=	confine
PKG_SETS=	minimal
SUBPACKAGES=	dbg dev man
PKG_LICENSES=	BSD2CLAUSE
PKG_LICENSELOGIC= multi

PKG_DEPS.confine+=	clibs dq libservice libchannel libfidl libucl \
			libmagic switchboard zfs runtime
UCLSRC=		${SRCTOP}/release/packages/ucl/confine-all.ucl

.include <bsd.pkg.mk>
