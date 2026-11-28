# The static second-phase reroot program that reroot() writes into tmpfs
# (sbin/reroot_seed, the one init(8) embeds), built here because sbin and
# usr.sbin build in parallel.  Not installed: capsule embeds it.
.PATH:	${SRCTOP}/sbin/reroot_seed

PROG=	reroot_seed
MAN=
NO_SHARED=	YES
INTERNALPROG=	YES

.include <bsd.prog.mk>
