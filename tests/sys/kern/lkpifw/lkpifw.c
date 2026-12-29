/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * lkpifw: a test module for tests/sys/kern/lkpi_firmware_test.  It asks
 * for a firmware image the way a LinuxKPI driver module does,
 * request_firmware_nowait(THIS_MODULE, ...) from a KLD, and records what
 * its callback received.
 *
 *   debug.lkpifw_test.request	write a firmware name: the request is made
 *				and the write returns once the callback has
 *				run and taskqueue_thread is idle (the task
 *				has freed its state); an error the request
 *				returns is the write's error
 *   debug.lkpifw_test.calls	callbacks run for the last request
 *   debug.lkpifw_test.dev_refs	the device's reference count seen by the
 *				callback (the device has no bus async hooks,
 *				as a PCI device)
 *   debug.lkpifw_test.loaded	1 if the callback received an image
 *   debug.lkpifw_test.size	the image's size in bytes
 *   debug.lkpifw_test.sum	the sum of the image's bytes
 *
 * The requests are serialised by the sysctl handler's lock.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/bus.h>
#include <sys/kernel.h>
#include <sys/module.h>
#include <sys/sx.h>
#include <sys/sysctl.h>
#include <sys/taskqueue.h>

#include <linux/compat.h>
#include <linux/completion.h>
#include <linux/device.h>
#include <linux/firmware.h>
#include <linux/kref.h>
#include <linux/module.h>
#include <linux/sched.h>

static struct sx lkpifw_lock;
static device_t lkpifw_bsddev;
static struct device lkpifw_dev;
static struct completion lkpifw_done;
static int lkpifw_calls;
static int lkpifw_dev_refs;
static int lkpifw_loaded;
static u_long lkpifw_size;
static u_long lkpifw_sum;

static void
lkpifw_dev_release(struct device *dev __unused)
{
}

static void
lkpifw_cont(const struct firmware *fw, void *ctx __unused)
{
	size_t i;

	lkpifw_calls++;
	lkpifw_dev_refs = kref_read(&lkpifw_dev.kobj.kref);
	lkpifw_loaded = fw != NULL;
	lkpifw_size = 0;
	lkpifw_sum = 0;
	if (fw != NULL) {
		lkpifw_size = fw->size;
		for (i = 0; i < fw->size; i++)
			lkpifw_sum += fw->data[i];
		release_firmware(fw);
	}
	complete(&lkpifw_done);
}

static int
lkpifw_request_sysctl(SYSCTL_HANDLER_ARGS)
{
	char name[128];
	int error;

	name[0] = '\0';
	error = sysctl_handle_string(oidp, name, sizeof(name), req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	if (name[0] == '\0')
		return (EINVAL);

	linux_set_current(curthread);
	sx_xlock(&lkpifw_lock);
	lkpifw_calls = 0;
	lkpifw_dev_refs = 0;
	lkpifw_loaded = 0;
	lkpifw_size = 0;
	lkpifw_sum = 0;
	reinit_completion(&lkpifw_done);
	error = request_firmware_nowait(THIS_MODULE, true, name, &lkpifw_dev,
	    GFP_KERNEL, NULL, lkpifw_cont);
	if (error == 0) {
		wait_for_completion(&lkpifw_done);
		/*
		 * The task still runs after the callback returns (it frees its
		 * state): wait for it, so the KLD can be unloaded at once and
		 * its reference count read settled.
		 */
		taskqueue_quiesce(taskqueue_thread);
	}
	sx_xunlock(&lkpifw_lock);
	return (-error);
}

static SYSCTL_NODE(_debug, OID_AUTO, lkpifw_test, CTLFLAG_RD | CTLFLAG_MPSAFE,
    0, "LinuxKPI firmware request test (tests/sys/kern/lkpi_firmware_test)");
SYSCTL_PROC(_debug_lkpifw_test, OID_AUTO, request,
    CTLTYPE_STRING | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    lkpifw_request_sysctl, "A", "Request this firmware image (nowait)");
SYSCTL_INT(_debug_lkpifw_test, OID_AUTO, calls, CTLFLAG_RD, &lkpifw_calls,
    0, "Callbacks run for the last request");
SYSCTL_INT(_debug_lkpifw_test, OID_AUTO, dev_refs, CTLFLAG_RD,
    &lkpifw_dev_refs, 0, "Device reference count seen by the last callback");
SYSCTL_INT(_debug_lkpifw_test, OID_AUTO, loaded, CTLFLAG_RD, &lkpifw_loaded,
    0, "The last callback received an image");
SYSCTL_ULONG(_debug_lkpifw_test, OID_AUTO, size, CTLFLAG_RD, &lkpifw_size,
    0, "Size of the last image received");
SYSCTL_ULONG(_debug_lkpifw_test, OID_AUTO, sum, CTLFLAG_RD, &lkpifw_sum,
    0, "Sum of the bytes of the last image received");

static int
lkpifw_modevent(module_t mod __unused, int type, void *arg __unused)
{
	int error;

	switch (type) {
	case MOD_LOAD:
		sx_init(&lkpifw_lock, "lkpifw");
		init_completion(&lkpifw_done);
		bus_topo_lock();
		lkpifw_bsddev = device_add_child(root_bus, "lkpifw",
		    DEVICE_UNIT_ANY);
		bus_topo_unlock();
		if (lkpifw_bsddev == NULL) {
			sx_destroy(&lkpifw_lock);
			return (ENXIO);
		}
		kobject_init(&lkpifw_dev.kobj, &linux_dev_ktype);
		lkpifw_dev.release = lkpifw_dev_release;
		lkpifw_dev.bsddev = lkpifw_bsddev;
		return (0);
	case MOD_UNLOAD:
		/* A pending request holds this module; see the test. */
		bus_topo_lock();
		error = device_delete_child(root_bus, lkpifw_bsddev);
		bus_topo_unlock();
		if (error != 0)
			return (error);
		sx_destroy(&lkpifw_lock);
		return (0);
	default:
		return (EOPNOTSUPP);
	}
}

static moduledata_t lkpifw_mod = {
	"lkpifw",
	lkpifw_modevent,
	NULL,
};

DECLARE_MODULE(lkpifw, lkpifw_mod, SI_SUB_DRIVERS, SI_ORDER_ANY);
MODULE_VERSION(lkpifw, 1);
MODULE_DEPEND(lkpifw, linuxkpi, 1, 1, 1);
