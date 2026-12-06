# 5BSD glue for the OpenBSD PF regress corpus in contrib/openbsd-pf.
# The corpus is installed beneath ${TESTSDIR}/srctree (tests/srctree.mk) so
# installed tests do not depend on the build machine's source tree.

PACKAGE=	tests
TESTSDIR=	${TESTSBASE}/sys/netpfil/pf/openbsd

ATF_TESTS_SH+=	openbsd_regress
# A VNET jail: pf refuses /dev/pf in other jails.
TEST_METADATA.openbsd_regress+=	execenv="jail" \
				execenv_jail_params="vnet allow.raw_sockets allow.read_msgbuf" \
				required_user="root" \
				is_exclusive="true"

# Per-vnet OpenBSD PF instances (5BSD).
ATF_TESTS_SH+=	vnet_test
TEST_METADATA.vnet_test+=	required_user="root" \
				is_exclusive="true"

# Optional extra PF pass before local IPv4/IPv6 delivery.
ATF_TESTS_SH+=	local_delivery_test
${PACKAGE}FILES+=	local_loopback_tcp.py
${PACKAGE}FILES+=	local_loopback_udp.py
TEST_METADATA.local_delivery_test+= required_user="root" is_exclusive="true"

# Transparent proxying with divert-to (TCP and UDP, IPv4 and IPv6).
ATF_TESTS_SH+=	divert_test
TEST_METADATA.divert_test+=	required_user="root" \
				required_programs="python3" \
				is_exclusive="true"
${PACKAGE}FILES+=	tproxy.py

# authpf(8) sessions load and remove their rules.
ATF_TESTS_SH+=	authpf_test
TEST_METADATA.authpf_test+=	required_user="root" \
				is_exclusive="true"

# ftp-proxy(8) on a NAT router, passive and active (+ ftpd.py).
ATF_TESTS_SH+=	ftpproxy_test
TEST_METADATA.ftpproxy_test+=	required_user="root" \
				required_programs="python3" \
				is_exclusive="true"
${PACKAGE}FILES+=	ftpd.py
${PACKAGE}FILESMODE_ftpd.py=	0555

# pfsync(4) between two firewalls (vnet jails): sync and failover.
ATF_TESTS_SH+=	pfsync_test
TEST_METADATA.pfsync_test+=	required_user="root" \
				required_programs="python3" \
				is_exclusive="true"

# Sync-interface and VNET destruction must retire asynchronous PF work.
ATF_TESTS_SH+=	pfsync_lifecycle_test
TEST_METADATA.pfsync_lifecycle_test+= execenv="" execenv_jail_params="" \
				required_user="root" is_exclusive="true"

# 5BSD extension: the "jail" rule option.
ATF_TESTS_SH+=	jail_test
TEST_METADATA.jail_test+=	required_user="root" \
				is_exclusive="true"
${PACKAGE}FILESMODE_tproxy.py=	0555

# Exact ownership-scoped conditional UDP state deletion (5BSD ABI V1).
ATF_TESTS_SH+= udp_state_cond_test
TEST_METADATA.udp_state_cond_test+= execenv="" execenv_jail_params="" \
    required_user="root" is_exclusive="true" \
    required_programs="python3.12"
PROGS+= udp_state_cond
# The only PROGS here: install the helper beside the ATF script, not in /usr/bin.
BINDIR= ${TESTSDIR}
MAN.udp_state_cond=
CFLAGS.udp_state_cond+= -I${SRCTOP}/sys/netpfil/openbsd-pf/user
CFLAGS.udp_state_cond+= -I${SRCTOP}/contrib/openbsd-pf/sys
CFLAGS.udp_state_cond+= -include ${SRCTOP}/sys/netpfil/openbsd-pf/user/openbsd_compat.h
${PACKAGE}FILES+= udp_state_cond_fixture.py
${PACKAGE}FILESMODE_udp_state_cond_fixture.py= 0555
# Offline source and fixture checks, run by hand (no kernel or /dev/pf).
${PACKAGE}FILES+= check_udp_state_cond_source.py test_udp_state_cond_fixture.py
${PACKAGE}FILESMODE_check_udp_state_cond_source.py= 0555
${PACKAGE}FILESMODE_test_udp_state_cond_fixture.py= 0555

SRCTREE_FILES!=	cd ${SRCTOP} && find contrib/openbsd-pf -type f \
		    ! -name README.5BSD | sort

# bmake-adapted copy of OpenBSD's bsd.regress.mk (see bsd.regress.mk.sed).
FILESGROUPS+=	REGRESSMK
REGRESSMK=	bsd.regress.mk
REGRESSMKDIR=	${TESTSDIR}/mk
REGRESSMKPACKAGE=	${PACKAGE}
CLEANFILES+=	bsd.regress.mk
bsd.regress.mk: ${SRCTOP}/contrib/openbsd-pf/share/mk/bsd.regress.mk \
    ${.CURDIR}/bsd.regress.mk.sed
	sed -f ${.CURDIR}/bsd.regress.mk.sed \
	    ${SRCTOP}/contrib/openbsd-pf/share/mk/bsd.regress.mk > ${.TARGET}

# pf_find_state() must not reuse an inpcb's cached state key for another flow
# (one unconnected UDP socket answering two peers; TCP control).
ATF_TESTS_SH+= inpcb_state_key_test
TEST_METADATA.inpcb_state_key_test+= execenv="" execenv_jail_params="" \
    required_user="root" is_exclusive="true" \
    required_programs="python3.12"
${PACKAGE}FILES+= inpcb_state_key.py
${PACKAGE}FILESMODE_inpcb_state_key.py= 0555

.include "${SRCTOP}/tests/srctree.mk"
.include <bsd.test.mk>
