KMOD=	lkpi_xe_test
SRCS=	lkpi_xe_test.c lkpi_xe_test_headers.c lkpi_xe_test_pci.c \
	${LINUXKPI_GENSRCS} bus_if.h device_if.h pci_if.h
CFLAGS+= ${LINUXKPI_INCLUDES} -I${.CURDIR} -DCONFIG_PM -DLINUXKPI_VERSION=73000

# LKPI_XE_RED=1: built against the headers of 64b07efbc3e; LKPI_XE_RED=2:
# against those of ceae55a0961 (see lkpi_xe_test.h).  Neither tree's headers
# pass the version-gate probes, so those are green-only; a red build of them
# is a compile error, which is their red result.
.if defined(LKPI_XE_RED) && ${LKPI_XE_RED} == 1
CFLAGS+= -DLKPI_XE_TEST_RED -DLKPI_XE_TEST_NO_PCI_WARN
.else
SRCS+=	lkpi_xe_test_sysfs.c lkpi_xe_test_debug.c
.if defined(LKPI_XE_RED)
CFLAGS+= -DLKPI_XE_TEST_RED2
.endif
.endif

# One translation unit per consumer class of the LINUXKPI_VERSION gates.
.if !defined(LKPI_XE_RED) || defined(LKPI_XE_GATES)
.for v in none 61200 61700 70000 73000
SRCS+=	lkpi_xe_gate_${v}.c
CLEANFILES+= lkpi_xe_gate_${v}.c
lkpi_xe_gate_${v}.c: lkpi_xe_test_gates.h
	( echo '#undef LINUXKPI_VERSION'; \
	  [ ${v} = none ] || echo '#define LINUXKPI_VERSION ${v}'; \
	  echo '#define LKPI_GATE_FN lkpi_xe_gate_${v}'; \
	  echo '#include "lkpi_xe_test_gates.h"' ) > ${.TARGET}
.endfor
.endif

.include <bsd.kmod.mk>
