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
	struct hwt_status *status;
	va_list ap;

	assert(fd == 9 && request == HWT_IOC_STATUS);
	va_start(ap, request);
	status = va_arg(ap, struct hwt_status *);
	va_end(ap);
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
	return (0);
}
