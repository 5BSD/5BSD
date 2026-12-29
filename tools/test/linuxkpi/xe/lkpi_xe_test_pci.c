/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * LinuxKPI PCI, power, I2C and memory-type cases of the Xe preparation.
 *
 * Run in an isolated bhyve guest, never on a host.  The guest needs
 * - "-s N,dummy" (bhyve built with PCI_EMUL_TEST): vendor 0x10dd, device 1,
 *   an I/O BAR 0 and two 32-bit memory BARs 1 and 2, no PCI Express
 *   capability;
 * - one PCI Express device for the pcie_capability_read_dword() case, for
 *   example "-s N,nvme,ram=16" or "-s N,xhci".  Without one that case prints
 *   "LKPI PCI SKIP pcie_dword" and is not evidence.
 *
 * Each case says which behaviour of 64b07efbc3e makes it fail ("red"), or
 * that it only pins behaviour that both sides have.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/bus.h>
#include <sys/kernel.h>
#include <sys/malloc.h>
#include <sys/module.h>

#include <vm/vm.h>
#include <vm/vm_extern.h>
#include <vm/vm_kern.h>

#include <dev/pci/pcireg.h>
#include <dev/pci/pcivar.h>

#include <linux/device.h>
#include <linux/i2c.h>
#include <linux/io.h>
#include <linux/pci.h>
#include <linux/pm_runtime.h>

#include <asm/set_memory.h>

#include "lkpi_xe_test.h"

/* The lkpi_iic driver of linuxkpi.ko; it has no header. */
extern driver_t lkpi_iic_driver;

/* bhyve -s N,dummy. */
static const struct pci_device_id ids[] = {
	{ PCI_DEVICE(0x10dd, 0x0001) }, { }
};

static struct i2c_adapter test_adapter;
static struct device i2c_owner;
static int probes, removes;
static bool fail_pm;
static bool have_iic;
static int cb_get;

static int
count_mmio(struct pci_dev *pdev)
{
	struct pci_mmio_region *mmio;
	int n;

	n = 0;
	TAILQ_FOREACH(mmio, &pdev->mmio, next)
		n++;
	return (n);
}

static int
pm_usage(struct pci_dev *pdev)
{
	return (atomic_read(&pdev->dev.power.usage_count));
}

/*
 * The driver's own callbacks take a reference, as Xe's do.  The result is
 * checked by the caller of DEVICE_SUSPEND() and DEVICE_RESUME().
 */
static int
dummy_pm(struct device *dev)
{
	cb_get = pm_runtime_get_if_active(dev);
	if (cb_get == 1)
		pm_runtime_put(dev);
	return (fail_pm ? -EIO : 0);
}

static const struct dev_pm_ops dummy_pm_ops = {
	.suspend = dummy_pm,
	.resume = dummy_pm,
};

/*
 * System sleep against the opt-in runtime PM accounting.
 *
 * What this does: it calls the device_suspend and device_resume methods of
 * the attached dummy device directly, which is the path a real suspend takes
 * through the PCI bus for this device.  What it does not show: a real S3 or
 * S4 transition, the PCI power state changes around the methods, the order
 * against other devices, or the Xe driver's own references.
 *
 * Red on 64b07efbc3e: the first DEVICE_SUSPEND() returns EBUSY because the
 * probe reference is held; the failed-resume check then also differs (the
 * device stayed RPM_SUSPENDED for good).
 */
static int
test_system_sleep(struct pci_dev *pdev)
{
	device_t bsddev = pdev->dev.bsddev;
	struct device *dev = &pdev->dev;
	int error = 0;

	lkpi_pm_runtime_init_active(dev);
	LKPI_CHECK(pm_usage(pdev) == 1);

	/* A held reference does not refuse the sleep. */
	cb_get = -1;
	LKPI_CHECK(DEVICE_SUSPEND(bsddev) == 0);
	/* The driver's own get in its suspend callback succeeded. */
	LKPI_CHECK(cb_get == 1);
	/* Asleep: the driver's reference and the PM core's one. */
	LKPI_CHECK(pm_runtime_suspended(dev));
	LKPI_CHECK(pm_usage(pdev) == 2);
	LKPI_CHECK(pm_runtime_get_if_active(dev) == 0);
	LKPI_CHECK(pm_runtime_resume_and_get(dev) == -EAGAIN);
	LKPI_CHECK(pm_usage(pdev) == 2);
	cb_get = -1;
	LKPI_CHECK(DEVICE_RESUME(bsddev) == 0);
	LKPI_CHECK(cb_get == 1);
	LKPI_CHECK(!pm_runtime_suspended(dev));
	LKPI_CHECK(dev->power.runtime_status == RPM_ACTIVE);
	LKPI_CHECK(pm_usage(pdev) == 1);

	/* A suspend the driver refuses leaves the device active. */
	fail_pm = true;
	LKPI_CHECK(DEVICE_SUSPEND(bsddev) == EIO);
	fail_pm = false;
	LKPI_CHECK(dev->power.runtime_status == RPM_ACTIVE);
	LKPI_CHECK(pm_usage(pdev) == 1);

	/* A failed resume does not leave it suspended for good. */
	LKPI_CHECK(DEVICE_SUSPEND(bsddev) == 0);
	fail_pm = true;
	LKPI_CHECK(DEVICE_RESUME(bsddev) == EIO);
	fail_pm = false;
	LKPI_CHECK(!pm_runtime_suspended(dev));
	LKPI_CHECK(pm_usage(pdev) == 1);
	LKPI_CHECK(pm_runtime_resume_and_get(dev) == 0);
	pm_runtime_put(dev);
	LKPI_CHECK(pm_usage(pdev) == 1);

	/* A resume with no suspend before it takes no reference away. */
	LKPI_CHECK(DEVICE_RESUME(bsddev) == 0);
	LKPI_CHECK(pm_usage(pdev) == 1);

	/* With no reference held the count is zero again after the sleep. */
	pm_runtime_put(dev);
	LKPI_CHECK(pm_usage(pdev) == 0);
	LKPI_CHECK(DEVICE_SUSPEND(bsddev) == 0);
	LKPI_CHECK(pm_usage(pdev) == 1);
	LKPI_CHECK(DEVICE_RESUME(bsddev) == 0);
	LKPI_CHECK(pm_usage(pdev) == 0);
out:
	fail_pm = false;
	return (error);
}

/*
 * I2C adapters under the dummy device.
 *
 * First round: no lkpi_iic driver is registered for this parent, as for any
 * parent that is not a drmn or drm device.  Red on 64b07efbc3e:
 * devm_i2c_add_adapter() returns -ENXIO there; dev a64902bf707 returned 0
 * and so does the fix, without leaving an unattached child.
 *
 * Second round: lkpi_iic attaches (the caller registered it for the test
 * driver's devclass).  The adapter is owned by a device that is not the PCI
 * device, and it goes away when that owner's devres list runs.  Both sides
 * pass this part; it pins the release path that the fix moved onto
 * devm_add_action_or_reset().
 */
static int
test_i2c(struct pci_dev *pdev)
{
	device_t bsddev = pdev->dev.bsddev;
	device_t child;
	int error = 0;

	memset(&test_adapter, 0, sizeof(test_adapter));
	test_adapter.dev.parent = &pdev->dev;
	/* No name: refused. */
	LKPI_CHECK(devm_i2c_add_adapter(&pdev->dev, &test_adapter) == -EINVAL);
	strlcpy(test_adapter.name, "lkpi-test", sizeof(test_adapter.name));
	if (!have_iic) {
		LKPI_CHECK(devm_i2c_add_adapter(&pdev->dev, &test_adapter) ==
		    0);
		LKPI_CHECK(device_find_child(bsddev, "lkpi_iic",
		    DEVICE_UNIT_ANY) == NULL);
		/* The managed removal at detach finds nothing to remove. */
		goto out;
	}
	LKPI_CHECK(devm_i2c_add_adapter(&i2c_owner, &test_adapter) == 0);
	child = device_find_child(bsddev, "lkpi_iic", DEVICE_UNIT_ANY);
	LKPI_CHECK(child != NULL && device_is_attached(child));
	LKPI_CHECK(!list_empty(&i2c_owner.devres_head));
	/* The owner's managed resources go: so does the adapter's child. */
	lkpi_devres_release_free_list(&i2c_owner);
	LKPI_CHECK(list_empty(&i2c_owner.devres_head));
	LKPI_CHECK(device_find_child(bsddev, "lkpi_iic", DEVICE_UNIT_ANY) ==
	    NULL);
	/* A plain add and delete pair. */
	LKPI_CHECK(i2c_add_adapter(&test_adapter) == 0);
	LKPI_CHECK(device_find_child(bsddev, "lkpi_iic", DEVICE_UNIT_ANY) !=
	    NULL);
	LKPI_CHECK(i2c_del_adapter(&test_adapter) == 0);
	LKPI_CHECK(device_find_child(bsddev, "lkpi_iic", DEVICE_UNIT_ANY) ==
	    NULL);
out:
	if (error != 0 && have_iic) {
		/* Leave no child behind on a failed check. */
		lkpi_devres_release_free_list(&i2c_owner);
		(void)i2c_del_adapter(&test_adapter);
	}
	return (error);
}

/*
 * BAR bookkeeping.  Every pci_iomap*() is a mapping of its own, as in Linux:
 * two mappings and one unmap leave the BAR mapped and usable.  Both sides
 * pass this function; dev a64902bf707 released the BAR at the first unmap.
 * The part that differs is at the end of probe_dummy().
 */
static int
test_bar(struct pci_dev *pdev)
{
	void *addr, *dup;
	void **table;
	int error = 0;

	LKPI_CHECK(pcim_enable_device(pdev) == 0);
	LKPI_CHECK(pcim_iomap_regions(pdev, 1U << 30, "invalid") == -EINVAL);

	/* Map twice, unmap once. */
	LKPI_CHECK(count_mmio(pdev) == 0);
	addr = pci_iomap(pdev, 1, 0);
	LKPI_CHECK(addr != NULL);
	dup = pci_iomap(pdev, 1, 0);
	LKPI_CHECK(dup == addr);
	LKPI_CHECK(count_mmio(pdev) == 2);
	pci_iounmap(pdev, addr);
	LKPI_CHECK(count_mmio(pdev) == 1);
	/* The second mapping is still there to be read through. */
	(void)readl(dup);
	pci_iounmap(pdev, dup);
	LKPI_CHECK(TAILQ_EMPTY(&pdev->mmio));
	/* One unmap too many is ignored. */
	pci_iounmap(pdev, dup);
	LKPI_CHECK(TAILQ_EMPTY(&pdev->mmio));

	/* A requested region and its mappings, released in either order. */
	LKPI_CHECK(pci_request_region(pdev, 1, "test") == 0);
	addr = pci_iomap(pdev, 1, 0);
	LKPI_CHECK(addr != NULL);
	dup = pci_iomap_range(pdev, 1, 4, 4);
	LKPI_CHECK(dup == (char *)addr + 4);
	LKPI_CHECK(pci_iomap_range(pdev, 1, pci_resource_len(pdev, 1), 1) ==
	    NULL);
	LKPI_CHECK(count_mmio(pdev) == 3);
	pci_release_region(pdev, 1);
	pci_iounmap(pdev, dup);
	LKPI_CHECK(count_mmio(pdev) == 1);
	(void)readl(addr);
	pci_iounmap(pdev, addr);
	LKPI_CHECK(TAILQ_EMPTY(&pdev->mmio));

	/* Managed mappings, with the resource form in the second round. */
	pdev->want_iomap_res = probes != 0;
	addr = pcim_iomap(pdev, 2, 0);
	LKPI_CHECK(addr != NULL);
	table = pcim_iomap_table(pdev);
	LKPI_CHECK(table != NULL && table[2] == addr);
	LKPI_CHECK(pcim_iomap_regions(pdev, (1U << 1) | (1U << 2),
	    "rollback") < 0);
	LKPI_CHECK(table[1] == NULL && table[2] == addr);
	LKPI_CHECK(pcim_iomap_regions(pdev, (1U << 1), "retry") == 0);
	LKPI_CHECK(table[1] != NULL);
out:
	return (error);
}

static int
probe_dummy(struct pci_dev *pdev, const struct pci_device_id *id __unused)
{
	int error;

	/*
	 * pci_WARN() hands its arguments to the format.  Red on 64b07efbc3e
	 * at build time: the arguments arrived as one string literal, which
	 * -Wformat refuses for %d.  To build this file against that tree for
	 * the run-time cases, define LKPI_XE_TEST_NO_PCI_WARN.
	 */
#ifndef LKPI_XE_TEST_NO_PCI_WARN
	if (pci_WARN(pdev, false, "probe %d of %s\n", probes, "dummy"))
		return (-EINVAL);
#endif

	error = 0;
	if (!lkpi_xe_test_skip("pci_system_sleep"))
		error = test_system_sleep(pdev);
	if (error == 0 && !lkpi_xe_test_skip("pci_i2c"))
		error = test_i2c(pdev);
	if (error == 0 && !lkpi_xe_test_skip("pci_bar"))
		error = test_bar(pdev);
	if (error != 0)
		return (-error);

	/*
	 * Leave BAR 1 mapped once more than it is unmapped, as a driver with
	 * that imbalance would.  When the device is released, LinuxKPI drops
	 * the record and releases the BAR with the last one.  This has no
	 * return value to check; the console shows it.  On 64b07efbc3e the
	 * record is leaked and the lines are
	 *   "... driver did not clean up; leaking mmio resources" and, from
	 *   pci(4), "Device leaked memory resources".
	 * With the fix the only line is
	 *   "... driver did not clean up; releasing its mmio resources".
	 */
	printf("LKPI PCI NOTE: one \"driver did not clean up; releasing its "
	    "mmio resources\" line is expected next; \"leaked\" is not\n");
	if (pci_iomap(pdev, 1, 0) == NULL) {
		printf("LKPI FAIL %s:%d: extra mapping of BAR 1\n", __FILE__,
		    __LINE__);
		return (-EINVAL);
	}
	probes++;
	return (0);
}

static void
remove_dummy(struct pci_dev *pdev __unused)
{
	removes++;
}

static struct pci_driver test_driver = {
	.name = "lkpitest",
	.id_table = ids,
	.probe = probe_dummy,
	.driver.pm = &dummy_pm_ops,
	.remove = remove_dummy,
};

/*
 * One registration round: the dummy device attaches and runs the probe
 * cases; the checked unregistration refuses while it is attached.
 */
static int
test_round(int round)
{
	int error = 0, rv;

	rv = pci_register_driver(&test_driver);
	if (rv != 0) {
		printf("LKPI FAIL %s:%d: pci_register_driver %d\n", __FILE__,
		    __LINE__, rv);
		return (-rv);
	}
	rv = linux_pci_unregister_driver_checked(&test_driver);
	if (rv == 0) {
		/* Nothing attached: no dummy device, or a failed probe. */
		printf("LKPI FAIL %s:%d: the dummy PCI device (bhyve "
		    "-s N,dummy) did not attach in round %d\n", __FILE__,
		    __LINE__, round);
		return (ENXIO);
	}
	/* Only the dummy driver permits an unconditional detach. */
	pci_unregister_driver(&test_driver);
	LKPI_CHECK(rv == EBUSY);
	LKPI_CHECK(probes == round && removes == round);
out:
	return (error);
}

/*
 * A driver that is not registered must not keep its module from unloading.
 *
 * What this does: it puts a struct pci_driver into the two states a failed
 * registration leaves (the node never linked: linux_pci_register_driver()
 * returned before touching it; the node linked and unlinked again: newbus
 * rejected the driver) and calls the checked unregistration.  What it does
 * not show: a real rejection by newbus, which devclass_add_driver() only
 * produces for an invalid pass and cannot be provoked from here.
 *
 * Red on 64b07efbc3e: both calls return ENXIO, on every call.
 */
static int
test_unregistered(void)
{
	static struct pci_driver never = { .name = "lkpinever" };
	static struct pci_driver rejected = { .name = "lkpirejected" };
	int error = 0;

	LKPI_CHECK(linux_pci_unregister_driver_checked(&never) == 0);
	INIT_LIST_HEAD(&rejected.node);
	LKPI_CHECK(linux_pci_unregister_driver_checked(&rejected) == 0);
	/* And again after a successful checked unregistration. */
	LKPI_CHECK(linux_pci_unregister_driver_checked(&rejected) == 0);
out:
	return (error);
}

/*
 * set_memory_wc() and set_memory_uc() on two pages of kernel memory.
 *
 * This only pins that the calls succeed, keep the contents and can be
 * undone.  The defect of 64b07efbc3e (the cache flush received an end
 * address where it takes a length, so it covered nothing) has no effect a
 * test can see, and with the fix the flush runs only on CPUs with
 * self-snoop.  Both sides pass.
 */
static int
test_set_memory(void)
{
	const int npages = 2;
	unsigned long addr;
	uint32_t *p;
	size_t i;
	int error = 0;

	p = kmem_malloc(npages * PAGE_SIZE, M_WAITOK | M_ZERO);
	addr = (unsigned long)p;
	for (i = 0; i < npages * PAGE_SIZE / sizeof(*p); i++)
		p[i] = 0x5bd00000 + i;
	LKPI_CHECK(set_memory_wc(addr, npages) == 0);
	for (i = 0; i < npages * PAGE_SIZE / sizeof(*p); i++)
		LKPI_CHECK(p[i] == 0x5bd00000 + i);
	LKPI_CHECK(set_memory_wb(addr, npages) == 0);
	LKPI_CHECK(set_memory_uc(addr, npages) == 0);
	for (i = 0; i < npages * PAGE_SIZE / sizeof(*p); i++)
		LKPI_CHECK(p[i] == 0x5bd00000 + i);
out:
	/* Never hand memory back with a memory type other than write-back. */
	if (set_memory_wb(addr, npages) != 0) {
		printf("LKPI FAIL %s:%d: set_memory_wb; leaking %d pages\n",
		    __FILE__, __LINE__, npages);
		return (error != 0 ? error : EINVAL);
	}
	kmem_free(p, npages * PAGE_SIZE);
	return (error);
}

/*
 * pcie_capability_read_dword() refuses an offset that is not 4-aligned.
 *
 * Needs a PCI Express device, which the dummy device is not: without the
 * capability every read is refused before the alignment matters.
 *
 * Red on 64b07efbc3e: the read at PCI_EXP_FLAGS (offset 2) returns 0 and
 * reads four bytes across two registers.
 */
static int
test_pcie_dword(void)
{
	struct pci_dev *pdev;
	devclass_t dc;
	device_t *buses, *devs, found;
	uint32_t val;
	int error = 0, i, j, nbuses, ndevs, reg;

	found = NULL;
	bus_topo_lock();
	dc = devclass_find("pci");
	if (dc != NULL && devclass_get_devices(dc, &buses, &nbuses) == 0) {
		for (i = 0; i < nbuses && found == NULL; i++) {
			if (device_get_children(buses[i], &devs, &ndevs) != 0)
				continue;
			for (j = 0; j < ndevs && found == NULL; j++) {
				if (pci_find_cap(devs[j], PCIY_EXPRESS,
				    &reg) == 0)
					found = devs[j];
			}
			free(devs, M_TEMP);
		}
		free(buses, M_TEMP);
	}
	bus_topo_unlock();
	if (found == NULL) {
		printf("LKPI PCI SKIP pcie_dword: no PCI Express device in "
		    "this guest (add -s N,nvme,ram=16 or -s N,xhci)\n");
		return (0);
	}
	pdev = lkpinew_pci_dev(found);
	LKPI_CHECK(pdev != NULL);
	val = 0xffffffff;
	LKPI_CHECK(pcie_capability_read_dword(pdev, PCI_EXP_DEVCAP, &val) ==
	    0);
	val = 0xffffffff;
	LKPI_CHECK(pcie_capability_read_dword(pdev, PCI_EXP_FLAGS, &val) ==
	    -EINVAL);
	LKPI_CHECK(val == 0);
	printf("LKPI PCI pcie_dword CHECKED on %s\n",
	    device_get_nameunit(found));
out:
	if (pdev != NULL)
		pci_dev_put(pdev);
	return (error);
}

int
lkpi_xe_test_pci(void)
{
	devclass_t dc;
	int error;
	bool iic_added;

	iic_added = false;
	probes = removes = 0;
	have_iic = false;
	memset(&i2c_owner, 0, sizeof(i2c_owner));
	spin_lock_init(&i2c_owner.devres_lock);
	INIT_LIST_HEAD(&i2c_owner.devres_head);

	error = 0;
	if (!lkpi_xe_test_skip("pci_unregistered"))
		error = test_unregistered();
	if (error == 0 && !lkpi_xe_test_skip("pci_set_memory"))
		error = test_set_memory();
	if (error == 0 && !lkpi_xe_test_skip("pci_pcie_dword"))
		error = test_pcie_dword();
	if (error == 0)
		error = test_round(1);
	if (error == 0) {
		/*
		 * Let lkpi_iic attach under the test driver's devices, as it
		 * does under drmn and drm devices.
		 */
		bus_topo_lock();
		dc = devclass_find("lkpitest");
		if (dc == NULL)
			error = ENXIO;
		else
			error = devclass_add_driver(dc, &lkpi_iic_driver,
			    BUS_PASS_DEFAULT, NULL);
		bus_topo_unlock();
		if (error != 0)
			printf("LKPI FAIL %s:%d: lkpi_iic for lkpitest: %d\n",
			    __FILE__, __LINE__, error);
		else
			iic_added = true;
	}
	if (error == 0) {
		have_iic = true;
		error = test_round(2);
	}
	if (iic_added) {
		bus_topo_lock();
		(void)devclass_delete_driver(devclass_find("lkpitest"),
		    &lkpi_iic_driver);
		bus_topo_unlock();
	}
	lkpi_devres_release_free_list(&i2c_owner);
	spin_lock_destroy(&i2c_owner.devres_lock);
	if (error == 0)
		printf("LKPI PCI TEST PASS\n");
	return (error);
}
