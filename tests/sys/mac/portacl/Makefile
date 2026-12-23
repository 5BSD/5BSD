PACKAGE=	tests

TESTSDIR=	${TESTSBASE}/sys/mac/portacl
BINDIR= 	${TESTSDIR}

${PACKAGE}FILES+=	misc.sh

PROGS+=   bind
TAP_TESTS_SH+=	nobody_test
TAP_TESTS_SH+=	root_test

ATF_TESTS_SH+=	short_sockaddr_test
TEST_METADATA.short_sockaddr_test+=	is_exclusive="true"

.for t in ${TAP_TESTS_SH}
TEST_METADATA.$t+=	required_kmods="mac_portacl"
TEST_METADATA.$t+=	required_user="root"
TEST_METADATA.$t+=	timeout="600"
TEST_METADATA.$t+=	is_exclusive="true"
.endfor

.include <bsd.test.mk>
