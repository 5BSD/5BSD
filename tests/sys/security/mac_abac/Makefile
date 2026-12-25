PACKAGE=	mac-abac-tests
TESTSDIR=	${TESTSBASE}/sys/security/mac_abac

ATF_TESTS_SH+=	smoke_test
ATF_TESTS_C+=	parser_test
ATF_TESTS_C+=	kernel_test
ATF_TESTS_C+=	mprotect_test
ATF_TESTS_C+=	compound_op_test
ATF_TESTS_C+=	signal_context_test
ATF_TESTS_C+=	idle_pin_test
ATF_TESTS_C+=	idle_test
ATF_TESTS_C+=	label_pin_test
ATF_TESTS_C+=	lazy_label_test
ATF_TESTS_C+=	label_command_test
ATF_TESTS_SH+=	sentinel_pin_test

SRCS.parser_test=	parser_test.c parse_line.c
.PATH: ${SRCTOP}/usr.sbin/mac_abacd

CFLAGS+=	-I${SRCTOP}/sys
CFLAGS+=	-I${SRCTOP}/usr.sbin/mac_abacd

TEST_METADATA.smoke_test+=	required_user="root"
TEST_METADATA.smoke_test+=	required_kmods="mac_abac"
TEST_METADATA.smoke_test+=	is_exclusive="true"
TEST_METADATA.kernel_test+=	required_user="root"
TEST_METADATA.kernel_test+=	required_kmods="mac_abac"
TEST_METADATA.kernel_test+=	is_exclusive="true"

# mprotect_test switches the mode to enforcing, so it must not overlap other
# tests; its rules carry a subject label unique to the test process.
TEST_METADATA.mprotect_test+=	required_user="root"
TEST_METADATA.mprotect_test+=	required_kmods="mac_abac"
TEST_METADATA.mprotect_test+=	is_exclusive="true"

# compound_op_test switches the mode to enforcing; its rules name a label only
# its own forked child carries.
TEST_METADATA.compound_op_test+=	required_user="root"
TEST_METADATA.compound_op_test+=	required_kmods="mac_abac"
TEST_METADATA.compound_op_test+=	is_exclusive="true"

TEST_METADATA.signal_context_test+=	required_user="root"
TEST_METADATA.signal_context_test+=	required_kmods="mac_abac"
TEST_METADATA.signal_context_test+=	is_exclusive="true"

# idle_pin_test and idle_test switch the mode to enforcing; their rules name
# labels only their own workers and files carry.
TEST_METADATA.idle_pin_test+=	required_user="root"
TEST_METADATA.idle_pin_test+=	required_kmods="mac_abac"
TEST_METADATA.idle_pin_test+=	is_exclusive="true"
TEST_METADATA.idle_test+=	required_user="root"
TEST_METADATA.idle_test+=	required_kmods="mac_abac"
TEST_METADATA.idle_test+=	is_exclusive="true"
LIBADD.idle_test+=	pthread
TEST_METADATA.label_pin_test+=	required_user="root"
TEST_METADATA.label_pin_test+=	required_kmods="mac_abac"
TEST_METADATA.label_pin_test+=	is_exclusive="true"
# lazy_label_test switches the mode to enforcing, counts label loads system-wide
# and makes a file system on md(4).
TEST_METADATA.lazy_label_test+=	required_user="root"
TEST_METADATA.lazy_label_test+=	required_kmods="mac_abac"
TEST_METADATA.lazy_label_test+=	is_exclusive="true"
LIBADD.lazy_label_test+=	pthread
# sentinel_pin_test switches the mode to enforcing with one rule naming a
# label only its own files carry; it makes file systems on md(4).
TEST_METADATA.sentinel_pin_test+=	required_user="root"
TEST_METADATA.sentinel_pin_test+=	required_kmods="mac_abac"
TEST_METADATA.sentinel_pin_test+=	is_exclusive="true"
# label_command_test makes file systems on md(4); each case names the modules
# it needs beside mac_abac.
TEST_METADATA.label_command_test+=	required_user="root"
TEST_METADATA.label_command_test+=	required_kmods="mac_abac"
TEST_METADATA.label_command_test+=	is_exclusive="true"
LIBADD.label_command_test+=	memstat
# sleep_watch.h, whose dtrace(1) needs dtraceall.
CFLAGS.label_command_test+=	-I${SRCTOP}/tests/sys/mac_capability

.include <bsd.test.mk>
