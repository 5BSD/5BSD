.include <bsd.own.mk>

# origin_dlopen (unix-illusion rev 8 4, C13 review 1 M1): a program whose
# library comes only from $ORIGIN/../lib, installed as <dir>/bin with the
# library in <dir>/lib.
PROG=		origin_helper
BINDIR=		${TESTSBASE}/libexec/rtld-elf/origin/bin

WARNS?=		3
LDFLAGS+=	-L${.OBJDIR}/../libdqorigin -Wl,-z,origin \
		-Wl,-rpath,'$$ORIGIN/../lib'
DPADD+=		-ldqorigin
LDADD+=		-ldqorigin

MAN=

.include <bsd.prog.mk>
