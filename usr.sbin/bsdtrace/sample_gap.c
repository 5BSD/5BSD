/* SPDX-License-Identifier: BSD-2-Clause */
#include <sys/types.h>
#include <sys/pmc.h>
#include <sys/pmclog.h>

#include <err.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>

#include "bsdtrace.h"

/* Insert the system-wide uncertainty before the terminal CLOSELOG record. */
int
sample_mark_system_gap(int fd, uint32_t reason)
{
	struct pmclog_header close_record;
	struct pmclog_sample_gap gap;
	const char *p;
	off_t end, tail;
	size_t n;
	ssize_t count;
	int saved;

	if (reason != PMCLOG_GAP_IBS_UNATTRIBUTED &&
	    reason != PMCLOG_GAP_SYSTEM_LOSS) {
		errno = EINVAL;
		return (-1);
	}
	end = lseek(fd, 0, SEEK_END);
	if (end < 0)
		return (-1);
	if (end < (off_t)sizeof(close_record)) {
		errno = EINVAL;
		return (-1);
	}
	tail = end - sizeof(close_record);
	for (n = 0; n < sizeof(close_record); ) {
		count = pread(fd, (char *)&close_record + n,
		    sizeof(close_record) - n, tail + n);
		if (count < 0 && errno == EINTR)
			continue;
		if (count <= 0) {
			if (count == 0)
				errno = EIO;
			goto invalidate;
		}
		n += count;
	}
	if (!PMCLOG_HEADER_CHECK_MAGIC(close_record.pl_header) ||
	    PMCLOG_HEADER_TO_TYPE(close_record.pl_header) != PMCLOG_TYPE_CLOSELOG ||
	    PMCLOG_HEADER_TO_LENGTH(close_record.pl_header) != sizeof(close_record)) {
		errno = EINVAL;
		goto invalidate;
	}
	memset(&gap, 0, sizeof(gap));
	gap.pl_header = (PMCLOG_HEADER_MAGIC << 24) |
	    (PMCLOG_TYPE_SAMPLE_GAP << 16) | sizeof(gap);
	gap.pl_spare = close_record.pl_spare;
	gap.pl_tsc = close_record.pl_tsc;
	gap.pl_pmcid = PMC_ID_INVALID;
	gap.pl_reasons = reason;
	p = (const char *)&gap;
	for (n = 0; n < sizeof(gap); ) {
		count = pwrite(fd, p + n, sizeof(gap) - n, tail + n);
		if (count < 0 && errno == EINTR)
			continue;
		if (count <= 0) {
			if (count == 0)
				errno = EIO;
			goto invalidate;
		}
		n += count;
	}
	p = (const char *)&close_record;
	for (n = 0; n < sizeof(close_record); ) {
		count = pwrite(fd, p + n, sizeof(close_record) - n,
		    tail + sizeof(gap) + n);
		if (count < 0 && errno == EINTR)
			continue;
		if (count <= 0) {
			if (count == 0)
				errno = EIO;
			goto invalidate;
		}
		n += count;
	}
	return (0);

invalidate:
	saved = errno;
	if (ftruncate(fd, tail) != 0)
		warn("could not invalidate sample log after gap-record failure");
	errno = saved;
	return (-1);
}
