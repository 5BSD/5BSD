/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Lutz Bichler <lutz.bichler@gmail.com>
 */

#ifndef LINUXKPI_ASM_VIDEO_H_
#define LINUXKPI_ASM_VIDEO_H_

#include <linux/kernel.h>

struct device;

static inline bool
video_is_primary_device(struct device *dev)
{

	/* Not implemented: every device is reported as the primary one. */
	pr_warn_once("%s is not implemented!\n", __func__);
	return (true);
}

#endif /* LINUXKPI_ASM_VIDEO_H_ */
