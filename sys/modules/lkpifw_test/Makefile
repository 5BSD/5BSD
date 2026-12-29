# Test-only LinuxKPI module for tests/sys/kern/lkpi_firmware_test: it makes
# request_firmware_nowait(THIS_MODULE, ...) calls from a KLD, as LinuxKPI
# driver modules do.  It installs beside the test program, off the kernel
# module path, so a kldload by name never finds it; the test loads it by
# absolute path.  It travels with the tests package, never with a kernel
# package.

.PATH: ${SRCTOP}/tests/sys/kern/lkpifw

PACKAGE=	tests
KMODDIR=	/usr/tests/sys/kern
NO_XREF=	yes

KMOD=	lkpifw
SRCS=	lkpifw.c
SRCS+=	${LINUXKPI_GENSRCS}

CFLAGS+=	${LINUXKPI_INCLUDES}

# A kernel stage has no /usr/tests: create the directories the module and its
# debug file install in.
beforeinstall: _lkpifw_dirs
_lkpifw_dirs: .PHONY
	${INSTALL} -d -T ${KMODTAGS} -o root -g wheel -m 0755 \
	    ${DESTDIR}${KMODDIR}
	${INSTALL} -d -T ${KMODDBGTAGS} -o root -g wheel -m 0755 \
	    ${DESTDIR}${KERN_DEBUGDIR}${KMODDIR}

.include <bsd.kmod.mk>
