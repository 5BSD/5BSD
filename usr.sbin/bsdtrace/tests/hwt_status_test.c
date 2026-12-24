/* SPDX-License-Identifier: BSD-2-Clause */
#include <stdarg.h>
#include <assert.h>
#include <errno.h>
#include <string.h>

#define ioctl mock_ioctl
#include "../hwt_status.c"
#undef ioctl

static int scenario;

int
mock_ioctl(int fd, unsigned long request, ...)
{
	struct hwt_pause_ack *ack;
	struct hwt_pause_mode *mode;
	struct hwt_status *status;
	void *arg;
	va_list ap;

	assert(fd == 9);
	va_start(ap, request);
	arg = va_arg(ap, void *);
	va_end(ap);
	if (request == HWT_IOC_PAUSE_PRECISE) {
		mode = arg;
		assert(mode->version == HWT_PAUSE_MODE_VERSION &&
		    mode->reserved == 0);
		if (scenario == 1) {
			errno = ENOTTY;
			return (-1);
		}
		if (scenario != 2)
			mode->reserved = HWT_PAUSE_MODE_READY;
		return (0);
	}
	if (request == HWT_IOC_PAUSE_ACK) {
		ack = arg;
		assert(ack->token == 42 && ack->thread_id == 7 &&
		    ack->reserved == 0);
		if (scenario == 3) {
			errno = ESTALE;
			return (-1);
		}
		if (scenario == 4) {
			errno = EIO;
			return (-1);
		}
		return (0);
	}
	assert(request == HWT_IOC_STATUS);
	status = arg;
	if (scenario == 1) {
		errno = ENOTTY;
		return (-1);
	}
	if (scenario == 2)
		return (0); /* An old kernel that accepts unknown commands. */
	status->version = HWT_STATUS_VERSION;
	if (scenario == 3) {
		status->error = EBUSY;
		status->thread_id = 7;
	}
	return (0);
}

int
main(void)
{
	struct hwt_ctx ctx;
	struct bsdtrace_record record;

	memset(&ctx, 0, sizeof(ctx));
	ctx.ctx_fd = 9;
	assert(hwt_ctx_check_status(&ctx) == 0 && !ctx.capture_failed);
	scenario = 1;
	assert(hwt_ctx_check_status(&ctx) == -1 && errno == ENOTTY &&
	    ctx.capture_failed && ctx.status_warned);
	memset(&ctx, 0, sizeof(ctx));
	ctx.ctx_fd = 9;
	scenario = 2;
	assert(hwt_ctx_check_status(&ctx) == -1 && errno == EOPNOTSUPP &&
	    ctx.capture_failed);
	memset(&ctx, 0, sizeof(ctx));
	ctx.ctx_fd = 9;
	scenario = 3;
	assert(hwt_ctx_check_status(&ctx) == -1 && errno == EBUSY &&
	    ctx.capture_failed);

	memset(&ctx, 0, sizeof(ctx));
	ctx.ctx_fd = 9;
	scenario = 1;
	assert(hwt_ctx_enable_precise_pause(&ctx) == -1 &&
	    errno == ENOTTY && !ctx.precise_pause);
	scenario = 2;
	assert(hwt_ctx_enable_precise_pause(&ctx) == -1 &&
	    errno == EOPNOTSUPP && !ctx.precise_pause);
	scenario = 0;
	assert(hwt_ctx_enable_precise_pause(&ctx) == 0 && ctx.precise_pause);
	memset(&record, 0, sizeof(record));
	record.pause_token = 42;
	record.pause_thread_id = 7;
	assert(hwt_ctx_ack_record(&ctx, &record) == 0);
	scenario = 3;
	assert(hwt_ctx_ack_record(&ctx, &record) == 0 && !ctx.capture_failed);
	scenario = 4;
	assert(hwt_ctx_ack_record(&ctx, &record) == -1 && ctx.capture_failed);
	record.pause_token = 0;
	assert(hwt_ctx_ack_record(&ctx, &record) == 0);
	return (0);
}
