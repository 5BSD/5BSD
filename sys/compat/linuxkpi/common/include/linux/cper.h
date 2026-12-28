/* Public domain */

#ifndef _LINUXKPI_LINUX_CPER_H_
#define _LINUXKPI_LINUX_CPER_H_

#include <linux/types.h>

enum {
	CPER_SEV_INFORMATIONAL,
	CPER_SEV_CORRECTED,
	CPER_SEV_RECOVERABLE,
	CPER_SEV_FATAL,
};

#endif /* _LINUXKPI_LINUX_CPER_H_ */
