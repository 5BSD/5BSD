ATF_TESTS_C=	ctf_lookup_test

CFLAGS+=	-DIN_BASE
CFLAGS+=	-I${ZFSTOP}/include
CFLAGS+=	-I${ZFSTOP}/lib/libspl/include/
CFLAGS+=	-I${ZFSTOP}/lib/libspl/include/os/freebsd
CFLAGS+=	-include ${ZFSTOP}/include/os/freebsd/spl/sys/ccompile.h
CFLAGS+=	-DHAVE_ISSETUGID
CFLAGS+=	-I${SRCTOP}/sys/cddl/compat/opensolaris \
		-I${SRCTOP}/cddl/compat/opensolaris/include \
		-I${SRCTOP}/cddl/contrib/opensolaris/head \
		-I${SRCTOP}/cddl/contrib/opensolaris/common/ctf \
		-I${SRCTOP}/cddl/contrib/opensolaris/lib/libctf/common \
		-I${SRCTOP}/sys/cddl/contrib/opensolaris/uts/common

LIBADD+=	ctf

.include <bsd.test.mk>
