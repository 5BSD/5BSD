#
# confine(1) and BSDConfine(8) in a guest with the plane on (slice CF2a).
#
PACKAGE=	confine-tests
TESTSDIR=	${TESTSBASE}/usr.sbin/BSDConfine

ATF_TESTS_SH=	confine_test
# Each case makes and removes the staging root and restarts the daemon.
TEST_METADATA.confine_test+=	is_exclusive="true"

PROGS=		confine_helper
BINDIR=		${TESTSDIR}
MAN=
CFLAGS+=	-I${SRCTOP}/lib/libconfine -I${FIDLGEN.confine}
CFLAGS+=	-I${SRCTOP}/lib/libservice -I${SRCTOP}/lib/libchannel
.include "${SRCTOP}/lib/libfidl/runtime-includes.mk"
LIBADD.confine_helper+=	confine fidl_bsd service channel util bsm rt
WARNS?=		6

FIDL_BINDINGS+=	confine
FIDL_SCHEMAS.confine=	lib/libfidl/tests/zx.fidl \
			lib/libconfine/confine.fidl
FIDL_LIBRARY.confine=	bsd.confine.v1
.include "${SRCTOP}/lib/libfidl/fidl-bindings.mk"

.include <bsd.test.mk>
