/* Public domain */

#ifndef _LINUXKPI_LINUX_CPER_H_
#define _LINUXKPI_LINUX_CPER_H_

#include <linux/types.h>

/*
 * Error Severity field of the Common Platform Error Record header:
 * UEFI Specification 2.10, Appendix N, section N.2.1 "Record Header",
 * byte offset 12, four bytes (0 Recoverable, 1 Fatal, 2 Corrected,
 * 3 Informational).
 * These are firmware ABI values.
 */
enum {
	CPER_SEV_RECOVERABLE = 0,
	CPER_SEV_FATAL = 1,
	CPER_SEV_CORRECTED = 2,
	CPER_SEV_INFORMATIONAL = 3,
};

#endif /* _LINUXKPI_LINUX_CPER_H_ */
