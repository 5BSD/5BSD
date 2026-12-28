TESTSDIR=	${TESTSBASE}/sys/audit

ATF_TESTS_C=	file-attribute-access
ATF_TESTS_C+=	file-attribute-modify
ATF_TESTS_C+=	file-create
ATF_TESTS_C+=	file-delete
ATF_TESTS_C+=	file-close
ATF_TESTS_C+=	file-write
ATF_TESTS_C+=	file-read
ATF_TESTS_C+=	open
ATF_TESTS_C+=	ioctl
ATF_TESTS_C+=	network
ATF_TESTS_C+=	inter-process
ATF_TESTS_C+=	administrative
ATF_TESTS_C+=	process-control
ATF_TESTS_C+=	miscellaneous
# The procident token of kernel records (audit_token(3)).
ATF_TESTS_C+=	procident
# The boot record that begins every trail file (libauditd, 5BSD).
ATF_TESTS_C+=	trail_boot_id
# DescriptorQueue served starts (dq(4) stage 1c-iii-b): skips without /dev/dq.
ATF_TESTS_C+=	dq_served
# Launch authority calls leave records (AUE_AUTH_*).
ATF_TESTS_C+=	launch_authority
ATF_TESTS_C+=	channel
# mount_anon(2) records (AUE_MOUNT_ANON): a nullfs view names its lower.
ATF_TESTS_C+=	mount_anon
# jail_socket(2) records (AUE_JAIL_SOCKET): the descriptor and the socket.
ATF_TESTS_C+=	jail_socket
# VNET descriptor records (AUE_VNET_CREATE, AUE_VNET_OPEN).
ATF_TESTS_C+=	vnet_desc
# Global operations (GP5): system service perform ops, kenv(2),
# mac_syscall(2), rctl_add_rule(2) and rctl_remove_rule(2).
ATF_TESTS_C+=	gate_ops

SRCS.file-attribute-access+=	file-attribute-access.c
SRCS.file-attribute-access+=	utils.c
SRCS.file-attribute-modify+=	file-attribute-modify.c
SRCS.file-attribute-modify+=	utils.c
SRCS.file-create+=	file-create.c
SRCS.file-create+=	utils.c
SRCS.file-delete+=	file-delete.c
SRCS.file-delete+=	utils.c
SRCS.file-close+=	file-close.c
SRCS.file-close+=	utils.c
SRCS.file-write+=	file-write.c
SRCS.file-write+=	utils.c
SRCS.file-read+=	file-read.c
SRCS.file-read+=	utils.c
SRCS.open+=		open.c
SRCS.open+=		utils.c
SRCS.ioctl+=		ioctl.c
SRCS.ioctl+=		utils.c
SRCS.network+=		network.c
SRCS.network+=		utils.c
SRCS.inter-process+=		inter-process.c
SRCS.inter-process+=		utils.c
SRCS.administrative+=		administrative.c
SRCS.administrative+=		utils.c
SRCS.process-control+=		process-control.c
SRCS.process-control+=		utils.c
SRCS.miscellaneous+=		miscellaneous.c
SRCS.miscellaneous+=		utils.c
SRCS.procident+=		procident.c
SRCS.procident+=		utils.c
SRCS.trail_boot_id+=		trail_boot_id.c
SRCS.launch_authority+=		launch_authority.c
SRCS.launch_authority+=		utils.c
SRCS.channel+=		channel.c
SRCS.channel+=		utils.c
SRCS.mount_anon+=		mount_anon.c
SRCS.mount_anon+=		utils.c
SRCS.jail_socket+=		jail_socket.c
SRCS.jail_socket+=		utils.c
SRCS.vnet_desc+=		vnet_desc.c
SRCS.vnet_desc+=		utils.c
SRCS.gate_ops+=		gate_ops.c
SRCS.gate_ops+=		utils.c
CFLAGS.gate_ops.c+=		-I${SRCTOP}/sys/dev/mac_capability
SRCS.dq_served+=		dq_served.c
SRCS.dq_served+=		utils.c
CFLAGS.dq_served.c+=		-I${SRCTOP}/sys -I${SRCTOP}/lib/libdq
LIBADD.dq_served+=		dq pthread

TEST_METADATA+= timeout="30"
TEST_METADATA+= required_user="root"
# Only one process can be auditing, if we attempt to run these tests in parallel
# some of them will fail to start auditing.
# TODO: it would be nice to be able to run them in parallel with other non-audit
# tests using some internal form of synchronization.
# TODO: In addititon to test failures, running in parallel can trigger a kernel
# panic: https://bugs.freebsd.org/bugzilla/show_bug.cgi?id=253616
TEST_METADATA+= is_exclusive="true"
TEST_METADATA+=	required_files="/etc/rc.d/auditd /dev/auditpipe"

MK_PIE:=	no	# XXX libprivateauditd.a is not PIE
LDFLAGS+=	-lbsm -lutil
OPENBSMDIR=${SRCTOP}/contrib/openbsm
CFLAGS+=	-I${OPENBSMDIR}
LDADD+=	${LIBAUDITD}

CFLAGS.process-control.c+=	-I${SRCTOP}/tests

.include <bsd.test.mk>
