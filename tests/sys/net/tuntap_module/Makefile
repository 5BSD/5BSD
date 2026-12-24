PACKAGE=	tests
TESTSDIR=	${TESTSBASE}/sys/net/tuntap_module
ATF_TESTS_C+=	module_lifetime_test
CFLAGS.module_lifetime_test+=	-I${SRCTOP}/sys
TEST_METADATA.module_lifetime_test+=	is_exclusive="true"
.include <bsd.test.mk>
