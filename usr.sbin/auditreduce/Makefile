#
#

.include <src.opts.mk>

OPENBSMDIR=${SRCTOP}/contrib/openbsm
.PATH: ${OPENBSMDIR}/bin/auditreduce

CFLAGS+=	-I${OPENBSMDIR}

PACKAGE=audit
PROG=	auditreduce
MAN=	auditreduce.1

LIBADD=	bsm

WARNS?=	3

HAS_TESTS=
SUBDIR.${MK_TESTS}+= tests

.include <bsd.prog.mk>
