/* SPDX-License-Identifier: BSD-2-Clause */
#include <sys/types.h>
#include <sys/ioctl.h>
#include <err.h>
#include <errno.h>
#include <string.h>

#include "bsdtrace.h"

int
hwt_ctx_check_status(struct hwt_ctx *ctx)
{
	struct hwt_status status;
	int error;

	memset(&status, 0, sizeof(status));
	if (ioctl(ctx->ctx_fd, HWT_IOC_STATUS, &status) != 0) {
		error = errno;
		if (!ctx->status_warned)
			warn("cannot query HWT capture status");
		ctx->status_warned = true;
		ctx->capture_failed = true;
		errno = error;
		return (-1);
	}
	if (status.version != HWT_STATUS_VERSION) {
		if (!ctx->status_warned)
			warnx("kernel does not provide the required HWT status interface");
		ctx->status_warned = true;
		ctx->capture_failed = true;
		errno = EOPNOTSUPP;
		return (-1);
	}
	if (status.error != 0) {
		if (!ctx->status_warned) {
			if (status.thread_id >= 0)
				warnx("HWT thread %d could not be traced: %s",
				    status.thread_id, strerror(status.error));
			else
				warnx("an HWT thread could not be traced: %s",
				    strerror(status.error));
		}
		ctx->status_warned = true;
		ctx->capture_failed = true;
		errno = status.error;
		return (-1);
	}
	return (0);
}

