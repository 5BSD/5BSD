PACKAGE=	tests

TESTSDIR=	${TESTSBASE}/sys/net/netstack

ATF_TESTS_C+=	ns0_pins_test
ATF_TESTS_C+=	ns1_vnet_desc_test
LIBADD.ns1_vnet_desc_test= jail sys
CFLAGS.ns1_vnet_desc_test+=	-I${SRCTOP}/sys

ATF_TESTS_C+=	ns4_pf_desc_test
CFLAGS.ns4_pf_desc_test+=	-I${SRCTOP}/sys/netpfil/openbsd-pf/user
CFLAGS.ns4_pf_desc_test+=	-I${SRCTOP}/contrib/openbsd-pf/sys -I${SRCTOP}/sys
CFLAGS.ns4_pf_desc_test+=	-include ${SRCTOP}/sys/netpfil/openbsd-pf/user/openbsd_compat.h

LIBADD+=	jail

.include <bsd.test.mk>
