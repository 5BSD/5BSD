PACKAGE=	tests

TESTSDIR=	${TESTSBASE}/sys/vfs/anon

# Anonymous mounts (anonymous-mounts-tmpfs-nullfs.md).  GENERIC has ZFS,
# tmpfs and nullfs; AP-Z3 needs dtraceall and the unionfs cases unionfs,
# which the plane refuses to load late: run the suite with
#   LOADER_EXTRA='dtraceall_load="YES"
#   unionfs_load="YES"'
# (the cases declare require.kmods, so a guest without them is not clean).
ATF_TESTS_C+=	anon_pins_test
# mount_anon(2) with tmpfs (AM1).
ATF_TESTS_C+=	mount_anon_test
ATF_TESTS_SH+=	anon_dtrace_test
LIBADD.mount_anon_test+=	jail
# mount_anon(2) with nullfs (AM2).
ATF_TESTS_C+=	mount_anon_nullfs_test
# The last anchor's release beside a competing unmount, and orphans (r1);
# claims that wait for a last-anchor teardown (mapped-state G0).
# The races need the unmount hold of the test kernel (GENERIC-TEST,
# options VFS_TEST_HOOKS); elsewhere they skip DEFERRED_TEST_KERNEL_TIER.
ATF_TESTS_C+=	anon_release_test
# They mount, unmount, change vfs sysctls and read system-wide events.
TEST_METADATA+=	is_exclusive="true"
# AM-Z (AM3): holds anchors across a reboot(2) without the world stop, for a
# guest shutdown script (vm-provider SHUTDOWN_SCRIPT; anon_hold.c).  Not a
# test program: kyua never runs it.
PROGS+=		anon_hold
SRCS.anon_hold=	anon_hold.c
LIBADD.anon_hold=	trustedzfs
MAN.anon_hold=
BINDIR.anon_hold=	${TESTSDIR}

# <sys/zfshandle.h> and <security/oes/oes.h> for standalone builds.
CFLAGS+=	-I${SRCTOP}/sys
CFLAGS+=	-I${SRCTOP}/lib/libtrustedzfs
CFLAGS+=	-I${SRCTOP}/tests/sys/zfshandle
CFLAGS+=	-I${SRCTOP}/tests/sys/security/oes
LIBADD.anon_pins_test+=	trustedzfs
LIBADD.anon_release_test+=	trustedzfs

.include <bsd.test.mk>
