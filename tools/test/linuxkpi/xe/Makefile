KMOD=	lkpi_xe_test
SRCS=	lkpi_xe_test.c lkpi_xe_test_headers.c lkpi_xe_test_pci.c \
	${LINUXKPI_GENSRCS} bus_if.h device_if.h pci_if.h
CFLAGS+= ${LINUXKPI_INCLUDES} -DCONFIG_PM -DLINUXKPI_VERSION=73000
.include <bsd.kmod.mk>
