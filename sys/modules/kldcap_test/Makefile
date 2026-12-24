# Test-only empty module for tests/sys/kern/kld_capmode_test.  It installs
# beside the test program, off the kernel module path, so a kldload by name
# never finds it; the test loads it by absolute path.  It travels with the
# tests package, never with a kernel package.

.PATH: ${SRCTOP}/tests/sys/kern/kldcap

PACKAGE=	tests
KMODDIR=	/usr/tests/sys/kern
NO_XREF=	yes

KMOD=	kldcap
SRCS=	kldcap.c

# A kernel stage has no /usr/tests: create the directories the module and its
# debug file install in.
beforeinstall: _kldcap_dirs
_kldcap_dirs: .PHONY
	${INSTALL} -d -T ${KMODTAGS} -o root -g wheel -m 0755 \
	    ${DESTDIR}${KMODDIR}
	${INSTALL} -d -T ${KMODDBGTAGS} -o root -g wheel -m 0755 \
	    ${DESTDIR}${KERN_DEBUGDIR}${KMODDIR}

.include <bsd.kmod.mk>
