PACKAGE=	tests

TESTSDIR=	${TESTSBASE}/sys/net/ifdesc

# Network interfaces by descriptor (network-interface-descriptors.md).
# ID0 (section 6.1): today's name-addressed behaviour, pinned on dev.
# Every case makes its own vnet jails and touches only the interfaces it
# creates in them.
ATF_TESTS_C+=	ifdesc_pins_test
# ID0-6 and Q8 on netlink (its headers and <net/route.h> do not mix).
ATF_TESTS_C+=	ifdesc_netlink_test
# ID0-2 and ID0-10 read kernel state with a guest dtrace(1); dtrace, fbt,
# sdt and systrace are in GENERIC (no module to preload).
ATF_TESTS_C+=	ifdesc_dtrace_test
# A held socket keeps its removed VNET and loaned interface alive.
ATF_TESTS_C+=	vnet_lifetime_test
ATF_TESTS_C+=	jail_socket_test
# ID1 (section 6.2): interface descriptors, ifnet_open(2) and ifnet_derive(2).
ATF_TESTS_C+=	ifdesc_id1_test
# ID2 (section 6.2): ifnet_create(2), owning descriptors, the pair peer,
# moves and destroys by descriptor.  The park cases need the test kernel
# (GENERIC-TEST, options IFDESC_TEST_HOOKS) and skip elsewhere.
ATF_TESTS_C+=	ifdesc_id2_test
# ID3 (section 3, pin ID-10): the capability-mode allowlist of ifioctl.
# ID3 also flips ID0-1 (ifdesc_pins_test) and adds the Q8 netlink case
# (ifdesc_netlink_test).
ATF_TESTS_C+=	ifdesc_id3_test
# The rtsold slice (Q9): rtsold(8) changes its interfaces in capability mode
# through descriptors minted before it enters capability mode.
ATF_TESTS_SH+=	ifdesc_rtsold_test
ATF_TESTS_C+=	ifdesc_cp1_test

LIBADD+=	jail pthread util

# The capprotect service's request (mac_capability_capprotect_proto.h).
CFLAGS.ifdesc_cp1_test+=	-I${SRCTOP}/sys/dev/mac_capability

.include <bsd.test.mk>
