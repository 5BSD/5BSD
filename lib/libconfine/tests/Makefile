#
# libconfine's change-set format and attention classes
# (confine-and-learning-mode.md 5.8, slice CF2c).  No privilege; they run
# in a guest (tools/build/fuchsia/vm-provider.sh), never on the build host.
#
PACKAGE=	confine-tests
TESTSDIR=	${TESTSBASE}/lib/libconfine

ATF_TESTS_C=	changes_test
CFLAGS+=	-I${.CURDIR:H} -I${SRCTOP}/contrib/libucl/include
LIBADD+=	confine ucl
WARNS?=		6

.include <bsd.test.mk>
