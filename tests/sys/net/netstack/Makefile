PACKAGE=	tests

TESTSDIR=	${TESTSBASE}/sys/net/netstack
BINDIR=		${TESTSDIR}

# Network stacks by descriptor (network-stacks-and-broker.md, section 13).
# NS0: today's name-addressed behaviour, pinned on dev.  Every case makes
# its own vnet jails and touches only the interfaces it creates in them.
# Kept (K) or flipped (F) by the later slices:
#   NS0-1  non-vnet jail open("/dev/pf") EPERM			K
#   NS0-2  jailed SIOCSIFVNET resolves the jid in its prison	K
#   NS0-3  jail IPv4 restriction refuses a foreign bind		K
#   NS0-4  jail_socket netlink route change: root passes the
#	   privilege check, nobody EPERM				K
#   NS0-5  bridge addm by name: lo EINVAL, other bridge's member
#	   EBUSY, second member's MTU set to the first's		K (NS3's
#	   descriptor path answers the same errnos)
#   NS0-6  SIOCSETVLAN on a moved vlan EPERM			K
#   NS0-7  SIOCSLAGGPORT/SIOCSLAGGDELPORT by name			K
#   NS0-8  second open("/dev/tapN") EBUSY			K (NS5's data
#	   descriptors are exclusive the same way)
#   NS0-9  DIOCBINDJAIL scope and second-bind EBUSY: pinned by
#	   sys/netpfil/integration/delegated_pf:transaction		K
#   NS0-10 ether rule on a member filters no forwarded frame (it	F by OC-1
#	   sees only a broadcast's local-delivery copy)		item 1
#	   where pfil_member_l2=1 (default 0 keeps it)
#   NS0-11 pfil_onlyip=0 bridges non-IP frames from a member	K (OC-1
#	   item 2 keeps pfil_onlyip's meaning)
#   NS0-12 a forged source MAC dropped by an IP rule is learned	K on dev's
#	   defaults; the fabric's configuration flips it for tap members
#	   (learning off, IFBIF_LEARNING, plus static entries, OC-1 item 4)
ATF_TESTS_C+=	ns0_pins_test
# NS1: network-only prisons and the vnet descriptor (vnet_create(2)).
ATF_TESTS_C+=	ns1_vnet_desc_test
# What a socket made into a stack carries: NS1-9, NS1-11 and NS1-14.
ATF_TESTS_C+=	ns1_rehome_test
# Only the owning descriptor of vnet_create(2) removes a network-only prison.
ATF_TESTS_C+=	ns1_owner_test
CFLAGS.ns1_owner_test+=	-I${SRCTOP}/sys -I${SRCTOP}/sys/dev/mac_capability
# Its cases share one fixed jail name; run them one at a time.
TEST_METADATA.ns1_owner_test+=	is_exclusive="true"
# vnet_create(2) against a sibling thread (GENERIC-TEST park points).
ATF_TESTS_C+=	ns1_race_test
# The park state is the whole system's; run it alone.
TEST_METADATA.ns1_race_test+=	is_exclusive="true"
# NS1 pins that read kernel state with a guest dtrace(1); ns1_helper runs
# one operation per trace.
ATF_TESTS_SH+=	ns1_probes_test
ATF_TESTS_SH+=	ns0_bridge_test
# Its cases share fixed jail names; run them one at a time.
TEST_METADATA.ns0_bridge_test+=	is_exclusive="true"

# The Linux per-VNET unit allocator outlives the vnet's lagg (needs
# linux_common and lagg: GENERIC-TEST with linux64.ko preloaded).
ATF_TESTS_C+=	linux_eth_unit_test

# Writes and watches raw frames for ns0_bridge_test.
PROGS+=		ns0_frame
MAN.ns0_frame=
PROGS+=		ns1_helper
MAN.ns1_helper=

LIBADD.ns0_pins_test+=	jail
LIBADD.linux_eth_unit_test+=	jail
LIBADD.ns1_vnet_desc_test+=	jail
LIBADD.ns1_rehome_test+=	jail
LIBADD.ns1_owner_test+=	jail
LIBADD.ns1_race_test+=	jail pthread

.include <bsd.test.mk>
