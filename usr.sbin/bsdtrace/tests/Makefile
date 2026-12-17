.include <src.opts.mk>

PACKAGE=	bsdtrace-tests

ATF_TESTS_SH=	bsdtrace_test sample_test
PROGS+=		snapshot_write_test meta_writer_test hwt_status_test snapshot_range_test callchain_runtime_test tsc_concurrency_test target_row_concurrency_test thread_runtime_test capture_dispatch_test cpu_filter_api_test lbr_runtime_test sample_fixture ibs_runtime_test sample_lifecycle_test sample_gap_test pmclog_runtime_test amd_legacy_intr_test mapping_snapshot_test
BINDIR=		${TESTSDIR}
.PATH: ${.CURDIR}/..
SRCS.sample_fixture= sample_fixture.c sample_options.c
LIBADD.sample_fixture= pthread
CFLAGS+= -I${.CURDIR}/..
SRCS.sample_lifecycle_test= sample_lifecycle_test.c sample_options.c
MAN.snapshot_write_test=
MAN.meta_writer_test=
MAN.hwt_status_test=
MAN.snapshot_range_test=
MAN.callchain_runtime_test=
MAN.mapping_snapshot_test=
MAN.amd_legacy_intr_test=
MAN.pmclog_runtime_test=
MAN.sample_gap_test=
MAN.sample_lifecycle_test=
CFLAGS+= -I${SRCTOP}/lib/libpmc
MAN.cpu_filter_api_test=
LIBADD.cpu_filter_api_test= pmc
LDFLAGS.cpu_filter_api_test+= -Wl,--export-dynamic-symbol=syscall -Wl,--export-dynamic-symbol=modfind -Wl,--export-dynamic-symbol=modstat
MAN.lbr_runtime_test=
LIBADD.tsc_concurrency_test= pthread
LIBADD.target_row_concurrency_test= pthread
MAN.target_row_concurrency_test=
MAN.tsc_concurrency_test=
MAN.thread_runtime_test=
MAN.ibs_runtime_test=
SRCS.capture_dispatch_test= capture_dispatch_test.c sample_options.c
MAN.capture_dispatch_test=
MAN.sample_fixture=
CFLAGS+=	-I${SRCTOP}/sys

.include <bsd.test.mk>
