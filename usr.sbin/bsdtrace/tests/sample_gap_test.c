/* SPDX-License-Identifier: BSD-2-Clause */
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/pmc.h>
#include <sys/pmclog.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static int fail_write, write_calls, interrupt_write;
static ssize_t
mock_pwrite(int fd, const void *buf, size_t len, off_t offset)
{
	write_calls++;
	if (interrupt_write && write_calls == 1) {
		errno = EINTR;
		return (-1);
	}
	if (write_calls == fail_write) {
		errno = ENOSPC;
		return (-1);
	}
	return (pwrite(fd, buf, len, offset));
}
#define pwrite mock_pwrite
#include "../sample_gap.c"
#undef pwrite

int
main(int argc, char **argv)
{
	char path[] = "/tmp/bsdtrace-gap.XXXXXXXX";
	struct pmclog_header close_record = {0}, got;
	struct pmclog_sample_gap gap;
	struct stat st;
	int fd;
	uint32_t reason;

	if (argc == 2) {
		fd = open(argv[1], O_RDWR);
		if (fd < 0 || sample_publish_log(fd) != 0 || close(fd) != 0) {
			perror("publish test log");
			return (1);
		}
		return (0);
	}
	assert(argc == 1);
	fd = mkstemp(path);
	assert(fd >= 0);
	assert(unlink(path) == 0);
	close_record.pl_header = (PMCLOG_HEADER_MAGIC << 24) |
	    (PMCLOG_TYPE_CLOSELOG << 16) | sizeof(close_record);
	close_record.pl_tsc = 123;
	for (int scenario = 0; scenario < 5; scenario++) {
		fail_write = scenario < 3 ? scenario : 0;
		interrupt_write = scenario == 3;
		reason = scenario == 4 ? PMCLOG_GAP_IBS_UNATTRIBUTED :
		    PMCLOG_GAP_SYSTEM_LOSS;
		assert(ftruncate(fd, 0) == 0);
		assert(pwrite(fd, "data", 4, 0) == 4);
		assert(pwrite(fd, &close_record, sizeof(close_record), 4) == sizeof(close_record));
		write_calls = 0;
		if (fail_write != 0) {
			assert(sample_mark_system_gap(fd, reason) == -1);
			assert(errno == ENOSPC);
			assert(fstat(fd, &st) == 0 && st.st_size == 4);
			continue;
		}
		assert(sample_mark_system_gap(fd, reason) == 0);
		assert(pread(fd, &gap, sizeof(gap), 4) == sizeof(gap));
		assert(PMCLOG_HEADER_TO_TYPE(gap.pl_header) == PMCLOG_TYPE_SAMPLE_GAP);
		assert(gap.pl_pmcid == PMC_ID_INVALID);
		assert(gap.pl_reasons == reason);
		assert(gap.pl_tsc == close_record.pl_tsc);
		assert(pread(fd, &got, sizeof(got), 4 + sizeof(gap)) == sizeof(got));
		assert(got.pl_header == close_record.pl_header);
	}
	/* Two distinct system-wide reasons retain separate records before CLOSELOG. */
	assert(ftruncate(fd, 0) == 0);
	assert(pwrite(fd, "data", 4, 0) == 4);
	assert(pwrite(fd, &close_record, sizeof(close_record), 4) == sizeof(close_record));
	fail_write = interrupt_write = write_calls = 0;
	assert(sample_mark_system_gap(fd, PMCLOG_GAP_SYSTEM_LOSS) == 0);
	assert(sample_mark_system_gap(fd, PMCLOG_GAP_IBS_UNATTRIBUTED) == 0);
	assert(pread(fd, &gap, sizeof(gap), 4) == sizeof(gap));
	assert(gap.pl_reasons == PMCLOG_GAP_SYSTEM_LOSS);
	assert(pread(fd, &gap, sizeof(gap), 4 + sizeof(gap)) == sizeof(gap));
	assert(gap.pl_reasons == PMCLOG_GAP_IBS_UNATTRIBUTED);
	assert(pread(fd, &got, sizeof(got), 4 + 2 * sizeof(gap)) == sizeof(got));
	assert(got.pl_header == close_record.pl_header);
	/* A failed second insertion removes CLOSELOG, preventing publication. */
	assert(ftruncate(fd, 0) == 0);
	assert(pwrite(fd, "data", 4, 0) == 4);
	assert(pwrite(fd, &close_record, sizeof(close_record), 4) == sizeof(close_record));
	fail_write = interrupt_write = write_calls = 0;
	assert(sample_mark_system_gap(fd, PMCLOG_GAP_SYSTEM_LOSS) == 0);
	write_calls = 0; fail_write = 2;
	assert(sample_mark_system_gap(fd, PMCLOG_GAP_IBS_UNATTRIBUTED) == -1);
	assert(errno == ENOSPC);
	assert(fstat(fd, &st) == 0 && st.st_size == 4 + (off_t)sizeof(gap));
	fail_write = 0;
	assert(sample_mark_system_gap(fd, PMCLOG_GAP_THREAD_STATE) == -1);
	assert(errno == EINVAL);
	/* Until the single magic byte is published, every reader rejects INIT. */
	for (int scenario = 0; scenario < 5; scenario++) {
		struct pmclog_header init = {0}, observed;
		init.pl_header = (PMCLOG_TYPE_INITIALIZE << 16) |
		    sizeof(struct pmclog_initialize);
		assert(ftruncate(fd, 0) == 0);
		assert(pwrite(fd, &init, sizeof(init), 0) == sizeof(init));
		if (scenario != 4)
			assert(pwrite(fd, &close_record, sizeof(close_record),
			    sizeof(struct pmclog_initialize)) == sizeof(close_record));
		fail_write = scenario == 1 ? 1 : 0;
		interrupt_write = scenario == 2;
		write_calls = 0;
		if (scenario == 3) {
			init.pl_header |= 1;
			assert(pwrite(fd, &init, sizeof(init), 0) == sizeof(init));
		}
		int rc = sample_publish_log(fd);
		assert(rc == (scenario == 1 || scenario == 3 || scenario == 4 ? -1 : 0));
		assert(pread(fd, &observed, sizeof(observed), 0) == sizeof(observed));
		assert(PMCLOG_HEADER_CHECK_MAGIC(observed.pl_header) ==
		    (scenario == 0 || scenario == 2));
		if (scenario == 1) assert(errno == ENOSPC);
	}
	assert(close(fd) == 0);
	puts("Sample gap writer checks passed");
	return (0);
}
