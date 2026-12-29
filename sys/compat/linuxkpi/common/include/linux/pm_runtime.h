/*
 * Copyright (c) 2026 The FreeBSD Foundation
 *
 * Portions of this software were developed by Björn Zeeb
 * under sponsorship from the FreeBSD Foundation.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#ifndef _LINUXKPI_LINUX_PM_RUNTIME_H_
#define _LINUXKPI_LINUX_PM_RUNTIME_H_

#include <linux/kernel.h>	/* pr_debug */
#include <linux/device.h>
#include <linux/pm.h>

/*
 * Return values, where needed, are based on the !CONFIG_PM/!CONFIG_PM_SLEEP
 * assumption given we currently do not support anything in here.
 * Several values used to be hard coded in the previous implementation
 * with the assumption that CONFIG_PM was set for the driver to compile
 * and returned appropriate values as needed for drm-kmod.  They were restored
 * inline leaving the TODO logging available as the implementation itself is
 * still missing as are any non-trivial dev->power bits in LinuxKPI.
 */

/*
 * 5BSD: opt-in accounting on top of the stubs, for a driver that calls
 * lkpi_pm_runtime_init_active() on its device; every other device keeps the
 * stubs in this file unchanged.
 *
 * The usage count is kept as Linux keeps it and the device starts
 * RPM_ACTIVE with one reference, which the driver drops.  LinuxKPI never
 * suspends a device at run time: there is no autosuspend timer, no idle
 * callback and no implicit wake, so a reference does not power anything up,
 * and the count dropping to zero does not power anything down.  The count
 * never refuses a system sleep either; see linux_pci_suspend() for how the
 * status and the count behave across one.
 */
#define SET_RUNTIME_PM_OPS(RUNTIME_SUSPEND, RUNTIME_RESUME, RUNTIME_IDLE) \
	.runtime_suspend = RUNTIME_SUSPEND, \
	.runtime_resume = RUNTIME_RESUME, \
	.runtime_idle = RUNTIME_IDLE,

static inline void
lkpi_pm_runtime_init_active(struct device *dev)
{
	atomic_set(&dev->power.usage_count, 1);
	dev->power.runtime_status = RPM_ACTIVE;
	dev->power.lkpi_track_runtime = true;
}

/*
 * Take a reference if the device is active; with "allow_idle" also when
 * nobody else holds one.  Returns 1 with the reference held, otherwise 0.
 */
static inline int
lkpi_pm_runtime_tryget(struct device *dev, bool allow_idle)
{
	if (allow_idle)
		atomic_inc(&dev->power.usage_count);
	else if (!atomic_inc_not_zero(&dev->power.usage_count))
		return (0);
	if (READ_ONCE(dev->power.runtime_status) == RPM_ACTIVE)
		return (1);
	atomic_dec(&dev->power.usage_count);
	return (0);
}

static inline void
pm_runtime_enable(struct device *dev __unused)
{
	pr_debug("%s TODO\n", __func__);
}

static inline void
pm_runtime_disable(struct device *dev __unused)
{
	pr_debug("%s TODO\n", __func__);
}

static inline void
pm_runtime_allow(struct device *dev __unused)
{
	pr_debug("%s TODO\n", __func__);
}

static inline void
pm_runtime_forbid(struct device *dev __unused)
{
	pr_debug("%s TODO\n", __func__);
}


static inline void
pm_runtime_mark_last_busy(struct device *dev __unused)
{
	pr_debug("%s TODO\n", __func__);
}

static inline void
pm_runtime_get_noresume(struct device *dev __unused)
{
	if (dev->power.lkpi_track_runtime)
		atomic_inc(&dev->power.usage_count);
	pr_debug("%s TODO\n", __func__);
}

static inline void
pm_runtime_put_noidle(struct device *dev __unused)
{
	if (dev->power.lkpi_track_runtime)
		(void)atomic_dec_if_positive(&dev->power.usage_count);
	pr_debug("%s TODO\n", __func__);
}

static inline bool
pm_runtime_suspended(struct device *dev __unused)
{
	if (dev->power.lkpi_track_runtime)
		return (READ_ONCE(dev->power.runtime_status) == RPM_SUSPENDED);
	pr_debug("%s TODO\n", __func__);
	return (false);
}

static inline int
pm_runtime_autosuspend(struct device *dev)
{
	pm_runtime_mark_last_busy(dev);
	pr_debug("%s TODO\n", __func__);
	return (-ENOSYS);
}

static inline void
pm_runtime_use_autosuspend(struct device *dev __unused)
{
	pr_debug("%s TODO\n", __func__);
}

static inline void
pm_runtime_dont_use_autosuspend(struct device *dev __unused)
{
	pr_debug("%s TODO\n", __func__);
}

static inline void
pm_runtime_set_autosuspend_delay(struct device *dev __unused, int delay __unused)
{
	pr_debug("%s TODO\n", __func__);
}

static inline int
pm_runtime_put_autosuspend(struct device *dev)
{
	if (dev->power.lkpi_track_runtime)
		pm_runtime_put_noidle(dev);
	pm_runtime_mark_last_busy(dev);
	pr_debug("%s TODO\n", __func__);
	return (-ENOSYS);
}

static inline int
pm_runtime_set_active(struct device *dev __unused)
{
	pr_debug("%s TODO\n", __func__);
	return (0);
}

static inline void
pm_runtime_put(struct device *dev __unused)
{
	if (dev->power.lkpi_track_runtime)
		pm_runtime_put_noidle(dev);
	pr_debug("%s TODO\n", __func__);
}

static inline int
pm_runtime_resume(struct device *dev __unused)
{
	if (dev->power.lkpi_track_runtime)
		return (READ_ONCE(dev->power.runtime_status) == RPM_ACTIVE ?
		    1 : -EAGAIN);
	pr_debug("%s TODO\n", __func__);
	return (1);
}

static inline int
pm_runtime_get_sync(struct device *dev __unused)
{
	if (dev->power.lkpi_track_runtime) {
		/* Like Linux, get_sync keeps the reference on error. */
		pm_runtime_get_noresume(dev);
		return (pm_runtime_resume(dev));
	}
	pr_debug("%s TODO\n", __func__);
#ifdef CONFIG_PM
	return (0);
#else
	return (1);
#endif
}

static inline int
pm_runtime_get_if_in_use(struct device *dev __unused)
{
	if (dev->power.lkpi_track_runtime)
		return (lkpi_pm_runtime_tryget(dev, false));
	pr_debug("%s TODO\n", __func__);
#ifdef CONFIG_PM
	return (1);
#else
	return (-EINVAL);
#endif
}

#if defined(LINUXKPI_VERSION) && LINUXKPI_VERSION < 60900
static inline int
pm_runtime_get_if_active(struct device *dev __unused, bool x __unused)
#else
static inline int
pm_runtime_get_if_active(struct device *dev __unused)
#endif
{
	if (dev->power.lkpi_track_runtime)
#if defined(LINUXKPI_VERSION) && LINUXKPI_VERSION < 60900
		return (lkpi_pm_runtime_tryget(dev, x));
#else
		return (lkpi_pm_runtime_tryget(dev, true));
#endif
	pr_debug("%s TODO\n", __func__);
#ifdef CONFIG_PM
	return (1);
#else
	return (-EINVAL);
#endif

}

static inline int
pm_runtime_resume_and_get(struct device *dev __unused)
{
	if (dev->power.lkpi_track_runtime)
		return (lkpi_pm_runtime_tryget(dev, true) ? 0 : -EAGAIN);
	pr_debug("%s TODO\n", __func__);
#ifdef CONFIG_PM
	return (0);
#else
	return (1);
#endif
}

#endif	/* _LINUXKPI_LINUX_PM_RUNTIME_H_ */
