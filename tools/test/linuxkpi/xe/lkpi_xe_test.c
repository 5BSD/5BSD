/* SPDX-License-Identifier: BSD-2-Clause */
/* Run in an isolated guest. No GPU or PCI attachment required. */
#include <sys/param.h>
#include <sys/kernel.h>
#include <sys/module.h>
#include <sys/proc.h>
#include <sys/sched.h>
#include <linux/bitmap.h>
#include <linux/cleanup.h>
#include <linux/pci.h>
#include <linux/i2c.h>
#include <linux/mempool.h>
#include <linux/pm_runtime.h>
#include <linux/workqueue.h>
#include <linux/xarray.h>

static int releases;

static void
test_put(struct device *dev)
{
	releases++;
	if (!IS_ERR_OR_NULL(dev))
		pm_runtime_put(dev);
}

DEFINE_GUARD(test_pm, struct device *, pm_runtime_get_noresume(_T), test_put(_T))
DEFINE_GUARD_COND(test_pm, _ioctl, pm_runtime_resume_and_get(_T), _RET >= 0)

static int
guarded_ioctl(struct device *dev)
{
	ACQUIRE(test_pm_ioctl, pm)(dev);
	return (ACQUIRE_ERR(test_pm_ioctl, &pm));
}

static atomic_t hits;
static struct device testdev;
static struct delayed_work dwork;
static struct work_struct work;

static void
count_work(struct work_struct *w __unused)
{
	atomic_inc(&hits);
}

/* Race an independent producer against synchronous disable and flush. */
static struct work_struct producer;
static atomic_t stop, started;

static void
produce(struct work_struct *w __unused)
{
	atomic_set(&started, 1);
	while (!atomic_read(&stop)) {
		schedule_work(&work);
		schedule_delayed_work(&dwork, 0);
		kern_yield(PRI_USER);
	}
}

static int
stress(void)
{
	int error, count;

	INIT_WORK(&producer, produce);
	if (!queue_work(system_long_wq, &producer))
		return (EINVAL);
	error = ETIMEDOUT;
	for (int i = 0; i < 100 && !atomic_read(&started); i++)
		pause("xe_start", 1);
	if (atomic_read(&started)) {
		error = 0;
		for (int i = 0; i != 1000; i++) {
			if ((i & 1) == 0)
				cancel_work(&work);
			else
				cancel_work_sync(&work);
			disable_work_sync(&work);
			disable_delayed_work_sync(&dwork);
			count = atomic_read(&hits);
			kern_yield(PRI_USER);
			if (count != atomic_read(&hits) || schedule_work(&work) ||
			    schedule_delayed_work(&dwork, 0))
				error = EINVAL;
			enable_work(&work);
			enable_delayed_work(&dwork);
			if (error)
				break;
			kern_yield(PRI_USER);
			flush_delayed_work(&dwork);
		}
	}
	atomic_set(&stop, 1);
	flush_work(&producer);
	return (error);
}

#define CHECK(e) do { if (!(e)) { \
	printf("LKPI FAIL line %d: %s\n", __LINE__, #e); \
	error = EINVAL; goto out; } } while (0)

/* bhyve -s 5,dummy provides two independent memory BARs. */
static const struct pci_device_id ids[] = {
	{ PCI_DEVICE(0x10dd, 0x0001) }, { }
};
static struct i2c_adapter test_adapter;
static int probes, removes;
static bool fail_pm;

static int
dummy_pm(struct device *dev)
{
	return (fail_pm ? -EIO : 0);
}

static const struct dev_pm_ops dummy_pm_ops = {
	.suspend = dummy_pm,
	.resume = dummy_pm,
};

static int
probe_dummy(struct pci_dev *pdev, const struct pci_device_id *id)
{
	void *addr, *dup;
	void **table;
	int error = 0;

	test_adapter.dev.parent = &pdev->dev;
	CHECK(devm_i2c_add_adapter(&pdev->dev, &test_adapter) == -EINVAL);
	/* The dummy PCI device has no lkpi_iic child driver. */
	strlcpy(test_adapter.name, "lkpi-test", sizeof(test_adapter.name));
	CHECK(devm_i2c_add_adapter(&pdev->dev, &test_adapter) == -ENXIO);
	CHECK(device_find_child(pdev->dev.bsddev, "lkpi_iic", -1) == NULL);
	test_adapter.name[0] = '\0';
	lkpi_pm_runtime_init_active(&pdev->dev);
	CHECK(DEVICE_SUSPEND(pdev->dev.bsddev) == EBUSY);
	pm_runtime_put(&pdev->dev);
	fail_pm = true;
	CHECK(DEVICE_SUSPEND(pdev->dev.bsddev) == EIO);
	CHECK(pdev->dev.power.runtime_status == RPM_ACTIVE);
	fail_pm = false;
	CHECK(DEVICE_SUSPEND(pdev->dev.bsddev) == 0);
	CHECK(pm_runtime_suspended(&pdev->dev));
	CHECK(pm_runtime_resume_and_get(&pdev->dev) == -EAGAIN);
	fail_pm = true;
	CHECK(DEVICE_RESUME(pdev->dev.bsddev) == EIO);
	CHECK(pm_runtime_suspended(&pdev->dev));
	fail_pm = false;
	CHECK(DEVICE_RESUME(pdev->dev.bsddev) == 0);
	CHECK(pm_runtime_resume_and_get(&pdev->dev) == 0);
	pm_runtime_put(&pdev->dev);
	CHECK(pcim_enable_device(pdev) == 0);
	CHECK(pcim_iomap_regions(pdev, 1U << 30, "invalid") == -EINVAL);
	CHECK(pci_request_region(pdev, 1, "test") == 0);
	addr = pci_iomap(pdev, 1, 0);
	CHECK(addr != NULL);
	dup = pci_iomap_range(pdev, 1, 4, 4);
	CHECK(dup == (char *)addr + 4);
	CHECK(pci_iomap_range(pdev, 1, pci_resource_len(pdev, 1), 1) == NULL);
	pci_release_region(pdev, 1);
	pci_iounmap(pdev, dup);
	pci_iounmap(pdev, addr);
	CHECK(TAILQ_EMPTY(&pdev->mmio));
	pdev->want_iomap_res = probes != 0;
	addr = pcim_iomap(pdev, 2, 0);
	CHECK(addr != NULL);
	table = pcim_iomap_table(pdev);
	CHECK(table != NULL && table[2] == addr);
	CHECK(pcim_iomap_regions(pdev, (1U << 1) | (1U << 2), "rollback") < 0);
	CHECK(table[1] == NULL && table[2] == addr);
	CHECK(pcim_iomap_regions(pdev, (1U << 1), "retry") == 0);
	CHECK(table[1] != NULL);
	probes++;
out:
	return (-error);
}

static void
remove_dummy(struct pci_dev *pdev)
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

static int
test_pci(void)
{
	int error;

	for (int i = 1; i <= 2; i++) {
		error = pci_register_driver(&test_driver);
		if (error != 0)
			return (-error);
		error = linux_pci_unregister_driver_checked(&test_driver);
		if (error == 0)
			return (ENXIO);
		/* Only the dummy driver permits an unconditional detach. */
		pci_unregister_driver(&test_driver);
		if (error != EBUSY || probes != i || removes != i)
			return (EINVAL);
	}
	printf("LKPI PCI TEST PASS\n");
	return (0);
}

static int
test_event(module_t mod, int event, void *arg)
{
	struct xarray xa;
	struct device *dev = &testdev;
	void *outbuf[4] = { NULL, NULL, NULL, &xa };
	void *zero = xa_mk_value(0), *one = xa_mk_value(1);
	unsigned long index, bits[4] = { 1, 2, 4, 8 }, other[2] = { 0, 0 };
	uint32_t id, cursor;
	mempool_t pool = { 0 };
	int error = 0;

	if (event != MOD_LOAD)
		return (0);
	linux_set_current(curthread);
	xa_init_flags(&xa, XA_FLAGS_ALLOC1);
	INIT_WORK(&work, count_work);
	INIT_DELAYED_WORK(&dwork, count_work);
	/* A shift beyond the bitmap must not overwrite either sentinel. */
	bitmap_shift_left(bits + 1, bits + 1, 3 * BITS_PER_LONG, BITS_PER_LONG);
	CHECK(bits[0] == 1 && bits[1] == 0 && bits[2] == 4 && bits[3] == 8);
	bits[1] = 2;
	bitmap_shift_right(bits + 1, bits + 1, 2 * BITS_PER_LONG, BITS_PER_LONG);
	CHECK(bits[0] == 1 && bits[1] == 0 && bits[2] == 4);
	bitmap_shift_left(bits, bits, BITS_PER_LONG + 1, 2 * BITS_PER_LONG);
	CHECK(bits[0] == 0 && bits[1] == 2);
	bitmap_shift_right(bits, bits, BITS_PER_LONG + 1, 2 * BITS_PER_LONG);
	CHECK(bits[0] == 1 && bits[1] == 0);
	bitmap_write(bits, 0xd7, BITS_PER_LONG - 4, 8);
	CHECK(bitmap_read(bits, BITS_PER_LONG - 4, 8) == 0xd7);
	CHECK(bitmap_read(bits, BITS_PER_LONG, BITS_PER_LONG) == 0xd);
	bitmap_set_value8(other, 0x1ff, 0);
	CHECK(other[0] == 0xff);
	bitmap_zero(other, 2 * BITS_PER_LONG);
	other[1] = BIT(BITS_PER_LONG - 2);
	CHECK(bitmap_weighted_or(bits, other, other, 2 * BITS_PER_LONG - 1) == 1);
	CHECK(bits[1] == other[1]);
	printf("LKPI BITMAP TEST PASS\n");
	CHECK(xa_insert(&xa, 1, zero, GFP_KERNEL) == 0);
	CHECK(radix_tree_tag_set(&xa.xa_head, 1, 1) == zero);
	CHECK(xa_insert(&xa, 7, NULL, GFP_KERNEL) == 0);
	CHECK(xa_insert(&xa, 4097, one, GFP_KERNEL) == 0);
	CHECK(xa_insert(&xa, UINT_MAX, &xa, GFP_KERNEL) == 0);
	CHECK(radix_tree_tag_set(&xa.xa_head, UINT_MAX, 1) == &xa);
	CHECK(xa_extract(&xa, outbuf, 1, UINT_MAX, 2, XA_PRESENT) == 2);
	CHECK(outbuf[0] == zero && outbuf[1] == one && outbuf[2] == NULL);
	CHECK(xa_extract(&xa, outbuf, 0, UINT_MAX, 3, 1) == 2);
	CHECK(outbuf[0] == zero && outbuf[1] == &xa && outbuf[3] == &xa);
	CHECK(xa_extract(&xa, outbuf, 2, 4096, 3, XA_PRESENT) == 0);
	CHECK(xa_extract(&xa, outbuf, 0, UINT_MAX, 0, XA_PRESENT) == 0);
	CHECK(radix_tree_tag_clear(&xa.xa_head, 1, 1) == zero);
	index = 0;
	CHECK(xa_find(&xa, &index, UINT_MAX, 1) == &xa && index == UINT_MAX);
	CHECK(xa_erase(&xa, UINT_MAX) == &xa);
	CHECK(!radix_tree_tagged(&xa.xa_head, 1));
	CHECK(xa_cmpxchg(&xa, 1, one, NULL, GFP_KERNEL) == zero);
	CHECK(xa_cmpxchg(&xa, 1, zero, NULL, GFP_KERNEL) == zero);
	CHECK(xa_insert(&xa, 1, one, GFP_KERNEL) == 0);
	cursor = 4;
	CHECK(xa_alloc_cyclic(&xa, &id, one, XA_LIMIT(2, 4), &cursor,
	    GFP_KERNEL) == 0 && id == 4 && cursor == 5);
	CHECK(xa_alloc_cyclic(&xa, &id, one, XA_LIMIT(2, 4), &cursor,
	    GFP_KERNEL) == 1 && id == 2 && cursor == 3);
	CHECK(xa_alloc(&xa, &id, one, XA_LIMIT(3, 3), GFP_KERNEL) == 0);
	CHECK(xa_alloc_cyclic(&xa, &id, one, XA_LIMIT(2, 4), &cursor,
	    GFP_KERNEL) == -EBUSY && cursor == 3);
	CHECK(xa_alloc(&xa, &id, one, XA_LIMIT(UINT_MAX, UINT_MAX),
	    GFP_KERNEL) == 0 && id == UINT_MAX);
	CHECK(xa_alloc(&xa, &id, one, XA_LIMIT(UINT_MAX, UINT_MAX),
	    GFP_KERNEL) == -EBUSY);
	/* AMDGPU clears a stale owner but reserves the PASID until fence completion. */
	CHECK(xa_store(&xa, 3, NULL, GFP_KERNEL) == one);
	CHECK(xa_load(&xa, 3) == NULL);
	CHECK(xa_cmpxchg(&xa, 3, NULL, one, GFP_KERNEL) == NULL);
	CHECK(xa_load(&xa, 3) == NULL);
	CHECK(xa_alloc(&xa, &id, one, XA_LIMIT(3, 3), GFP_KERNEL) == -EBUSY);
	xa_erase(&xa, 3);
	CHECK(xa_alloc(&xa, &id, one, XA_LIMIT(3, 3), GFP_KERNEL) == 0);
	xa_destroy(&xa);
	cursor = UINT_MAX;
	CHECK(xa_alloc_cyclic(&xa, &id, one, xa_limit_32b, &cursor,
	    GFP_KERNEL) == 0 && id == UINT_MAX && cursor == 0);
	CHECK(xa_alloc_cyclic(&xa, &id, one, xa_limit_32b, &cursor,
	    GFP_KERNEL) == 1 && id == 1 && cursor == 2);
	CHECK(linux_mempool_init_kmalloc_pool(&pool, 2, 16) == 0);
	mempool_exit(&pool);
	mempool_exit(&pool);
	lkpi_pm_runtime_init_active(dev);
	pm_runtime_put(dev);
	CHECK(pm_runtime_get_if_in_use(dev) == 0);
	CHECK(pm_runtime_get_if_active(dev) == 1);
	CHECK(pm_runtime_get_if_in_use(dev) == 1);
	CHECK(atomic_read(&dev->power.usage_count) == 2);
	pm_runtime_put(dev);
	pm_runtime_put_noidle(dev);
	dev->power.runtime_status = RPM_SUSPENDED;
	CHECK(pm_runtime_get_if_active(dev) == 0);
	CHECK(pm_runtime_resume_and_get(dev) < 0);
	CHECK(guarded_ioctl(dev) == -EAGAIN && releases == 0);
	CHECK(atomic_read(&dev->power.usage_count) == 0);
	dev->power.runtime_status = RPM_ACTIVE;
	CHECK(guarded_ioctl(dev) == 0 && releases == 1);
	CHECK(atomic_read(&dev->power.usage_count) == 0);
	CHECK(pm_runtime_resume_and_get(dev) == 0);
	CHECK(atomic_read(&dev->power.usage_count) == 1);
	pm_runtime_put(dev);
	disable_work_sync(&work);
	disable_work_sync(&work);
	CHECK(!schedule_work(&work) && !enable_work(&work));
	CHECK(!schedule_work(&work) && enable_work(&work));
	CHECK(!enable_work(&work) && schedule_work(&work));
	flush_work(&work);
	CHECK(atomic_read(&hits) == 1);
	CHECK(schedule_delayed_work(&dwork, 30 * hz));
	CHECK(disable_delayed_work_sync(&dwork));
	CHECK(!schedule_delayed_work(&dwork, 0));
	CHECK(enable_delayed_work(&dwork) && schedule_delayed_work(&dwork, 30 * hz));
	flush_delayed_work(&dwork);
	CHECK(atomic_read(&hits) == 2);
	CHECK(stress() == 0);
	CHECK(test_pci() == 0);
out:
	cancel_work_sync(&work);
	cancel_delayed_work_sync(&dwork);
	mtx_destroy(&dwork.timer.mtx);
	xa_destroy(&xa);
	mtx_destroy(&xa.xa_lock);
	if (error == 0)
		printf("LKPI XE TEST PASS\n");
	return (error);
}

static moduledata_t testmod = { "lkpi_xe_test", test_event, NULL };
DECLARE_MODULE(lkpi_xe_test, testmod, SI_SUB_DRIVERS, SI_ORDER_ANY);
MODULE_DEPEND(lkpi_xe_test, linuxkpi, 1, 1, 1);
