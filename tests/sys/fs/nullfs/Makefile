PACKAGE=	tests

TESTSDIR=	${TESTSBASE}/sys/fs/nullfs
BINDIR=		${TESTSDIR}

# Read-only nullfs: what it refuses and what reaches the lower file system
# (confine pins CF0-4 and CF0-24), and privlocks (K1).
ATF_TESTS_SH+=	nullfs_ro_test
# Mounts nullfs, md(4) and UFS, and takes locks on files it creates: alone.
TEST_METADATA.nullfs_ro_test+=	is_exclusive="true"

PROGS+=		nullfs_ro_helper
SRCS.nullfs_ro_helper=	nullfs_ro_helper.c
MAN.nullfs_ro_helper=

WARNS?=		6

.include <bsd.test.mk>
