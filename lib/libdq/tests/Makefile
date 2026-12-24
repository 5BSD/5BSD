#
# libdq tests: the record walkers and typed accessors (no device), and
# dq_serve_file() answering every stage 1b-i event from a backing file
# (needs the dq(4) device and root; fails without /dev/dq).
# libdq_link_test links neither libdq nor libthr: it loads libdq.so.1 with
# dlopen(3) to check that the library records its own dependencies.
#
PACKAGE=	dq-tests
TESTSDIR=	${TESTSBASE}/lib/libdq

ATF_TESTS_C=	libdq_test \
		libdq_link_test \
		libdq_overlay_test

# libdq_overlay_test: the overlay of confine (CF1), in a session laid out
# as confine lays it out; its helper prints KERN_PROC_PATHNAME and writes
# the ELF images of the Linux brand cases.
PROGS=		libdq_overlay_helper
BINDIR=		${TESTSDIR}
# Static: capability_mode fexecve()s it, where rtld could open nothing.
NO_SHARED.libdq_overlay_helper=	yes
LIBADD.libdq_overlay_test=	dq execinfo md pthread

CFLAGS+=	-I${SRCTOP}/sys -I${.CURDIR}/..
LIBADD.libdq_test=	dq pthread

WARNS?=		6

# The queue access checks and the controller thread of the dq test
# support library: its sources, not its archive, because lib/ and tests/
# are built in parallel.
.PATH:		${SRCTOP}/tests/sys/dq/libdqtest
SRCS.libdq_test=	libdq_test.c dqt_access.c dqt_server.c
CFLAGS.libdq_test+=	-I${SRCTOP}/tests/sys/dq/libdqtest
# capsule_plane.h: Capsule's plane-free boot decision (dqt_require_plane).
CFLAGS.libdq_test+=	-I${SRCTOP}/usr.sbin/capsule

.include <bsd.test.mk>
