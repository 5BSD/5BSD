TESTSDIR=	${TESTSBASE}/sys/kern/execve

BINDIR=		${TESTSDIR}

MAN=

ATF_TESTS_C+=	fexecve_test
# pre_execve()'s single-threading against an exiting sibling, no guard.
ATF_TESTS_C+=	execve_thread_test
LIBADD.execve_thread_test+=	pthread
ATF_TESTS_SH+=	execve_test

PROGS+=		good_aout
PROGS+=		execve_helper
PROGS+=		execve_argc_helper
PROGS+=		execve_thread_helper

LDFLAGS.goodaout+=	-static

CLEANFILES+=	empty
CLEANFILES+=	sparse_aout
CLEANFILES+=	trunc_aout

SCRIPTS+=	bad_interp_len
SCRIPTS+=	dev_null_script
SCRIPTS+=	empty
SCRIPTS+=	good_script
SCRIPTS+=	non_exist_shell
SCRIPTS+=	script_arg
SCRIPTS+=	script_arg_nospace
SCRIPTS+=	sparse_aout
SCRIPTS+=	trunc_aout

empty:
	@touch $@

sparse_aout:
	@truncate -s 20480 $@

trunc_aout:
	@truncate -s 16 $@

.include <bsd.test.mk>
