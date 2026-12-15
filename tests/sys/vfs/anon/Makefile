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
LIBADD.mount_anon_test+=	jail
# mount_anon(2) with nullfs (AM2).
ATF_TESTS_C+=	mount_anon_nullfs_test
# They mount, unmount, change vfs sysctls and read system-wide events.
TEST_METADATA+=	is_exclusive="true"

# <sys/zfshandle.h> and <security/oes/oes.h> for standalone builds.
CFLAGS+=	-I${SRCTOP}/sys
CFLAGS+=	-I${SRCTOP}/lib/libtrustedzfs
CFLAGS+=	-I${SRCTOP}/tests/sys/zfshandle
CFLAGS+=	-I${SRCTOP}/tests/sys/security/oes
LIBADD.anon_pins_test+=	trustedzfs

.include <bsd.test.mk>
