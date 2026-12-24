PACKAGE=	tests
WARNS?=		1

TESTSDIR=       ${TESTSBASE}/sys/netlink

ATF_TESTS_C+=	netlink_socket
ATF_TESTS_C+=	test_snl test_snl_generic
ATF_TESTS_C+=	test_rtnl_gre
ATF_TESTS_C+=	test_rtnl_gif
ATF_TESTS_C+=	test_rtnl_route
# Requests of a process without privilege (capprotect CP_SF_NOPRIVS; GP2).
ATF_TESTS_C+=	test_rtnl_noprivs
CFLAGS.test_rtnl_noprivs+=	-I${SRCTOP}/sys/dev/mac_capability
LIBADD.test_rtnl_noprivs+=	jail
TEST_METADATA.test_rtnl_noprivs+=	is_exclusive="true"
ATF_TESTS_PYTEST +=	test_nl_core.py
ATF_TESTS_PYTEST +=	test_rtnl_iface.py
ATF_TESTS_PYTEST +=	test_rtnl_ifaddr.py
ATF_TESTS_PYTEST +=	test_rtnl_neigh.py
ATF_TESTS_PYTEST +=	test_rtnl_route.py
ATF_TESTS_PYTEST +=	test_netlink_message_writer.py

CFLAGS+=	-I${.CURDIR:H:H:H}

.include <bsd.test.mk>
