/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * g_vcache: a test-only GEOM class that models a drive's volatile write
 * cache (mapped-state design 13.3, slice T0).  Built only into a test
 * kernel (options GEOM_VCACHE_TEST, a row of sys/conf/test-options).
 */

#ifndef _G_VCACHE_H_
#define	_G_VCACHE_H_

#include <sys/ioccom.h>

#define	G_VCACHE_CLASS_NAME	"VCACHE"
#define	G_VCACHE_VERSION	1
#define	G_VCACHE_SUFFIX		".vcache"

/*
 * gctl verbs (class VCACHE, "version" G_VCACHE_VERSION, "nargs" and
 * "arg0" the provider or geom name):
 *	create		"size": the cache's capacity in bytes (a multiple of
 *			the sector size, at least one sector);
 *	destroy		"force";
 *	cut		"mode" "drop" or "reorder", "seed" for reorder;
 *	rearm		ends a cut;
 *	passthrough	"on": 1 write-through, 0 write-back;
 *	hold		"on": 1 the worker takes no request (verbs still run;
 *			a cut fails the queue), 0 it takes them again.
 *
 * The provider's ioctl G_VCACHE_IOC_WAITQ (an int n >= 1) sleeps until n
 * requests are queued; ENXIO if the geom stops first, EINTR on a signal.
 */
#define	G_VCACHE_IOC_WAITQ	_IOW('V', 1, int)

#endif /* !_G_VCACHE_H_ */
