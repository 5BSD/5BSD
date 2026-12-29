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
 * LinuxKPI sysfs binary attributes through the sysctl tree, the group
 * update call, and lindebugfs symbolic links and lookups.
 *
 * The attributes hang below sys.device.lkpi_xe_test and are read and
 * written with kernel_sysctlbyname(), the path sysctl(8) takes.
 *
 * Red on ceae55a0961: a write never reached a driver whole (the new value
 * had to be a page long and was handed over with offset 4096), which is
 * the first check to fail there; a write without a write bit or a handler
 * reported success (later checks of the same function, so that red run
 * does not reach them); and sysfs_update_group() left the group behind
 * after sysfs_remove_group() (its own function).  The read side, the
 * handlers set through read_new/write_new and the absence of a NULL call
 * pin what ceae55a0961 already did.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/proc.h>
#include <sys/sysctl.h>

#include <linux/debugfs.h>
#include <linux/device.h>
#include <linux/kobject.h>
#include <linux/sysfs.h>

#include "lkpi_xe_test.h"

#define	TS_NODE	"sys.device.lkpi_xe_test"

static struct kobject ts_kobj;
static int ts_reads, ts_writes;
static loff_t ts_read_off, ts_write_off;
static size_t ts_read_count, ts_write_count;
static char ts_stored[16];

static void
ts_release(struct kobject *kobj __unused)
{
}

static const struct kobj_type ts_ktype = {
	.release = ts_release,
	.sysfs_ops = &kobj_sysfs_ops,
};

/* The module is built for a LINUXKPI_VERSION with the const prototypes. */
static ssize_t
ts_read(struct linux_file *file __unused, struct kobject *kobj __unused,
    const struct bin_attribute *attr, char *buf, loff_t off, size_t count)
{
	ts_reads++;
	ts_read_off = off;
	ts_read_count = count;
	strlcpy(buf, attr->attr.name, count);
	return (strlen(buf) + 1);
}

static ssize_t
ts_write(struct linux_file *file __unused, struct kobject *kobj __unused,
    const struct bin_attribute *attr __unused, char *buf, loff_t off,
    size_t count)
{
	ts_writes++;
	ts_write_off = off;
	ts_write_count = count;
	memset(ts_stored, 0, sizeof(ts_stored));
	memcpy(ts_stored, buf, MIN(count, sizeof(ts_stored)));
	return (count);
}

/* The four macros, and attributes filled in by hand. */
#define	ts_ro_read	ts_read
#define	ts_wo_write	ts_write
#define	ts_rw_read	ts_read
#define	ts_rw_write	ts_write
static BIN_ATTR_RO(ts_ro, 16)
static BIN_ATTR_WO(ts_wo, 16)
static BIN_ATTR_WR(ts_rw, 16)
static BIN_ATTR(ts_plain, 0600, ts_read, ts_write, 16)
/* Handlers in the 6.13 members. */
static struct bin_attribute ts_new = {
	.attr = { .name = "ts_new", .mode = 0644 },
	.read_new = ts_read,
	.write_new = ts_write,
};
/* Mode bits with no handler behind them, and handlers with no mode bits. */
static struct bin_attribute ts_empty = {
	.attr = { .name = "ts_empty", .mode = 0644 },
};
static struct bin_attribute ts_nomode = {
	.attr = { .name = "ts_nomode", .mode = 0 },
	.read = ts_read,
	.write = ts_write,
};

static struct bin_attribute *const ts_all[] = {
	&bin_attr_ts_ro, &bin_attr_ts_wo, &bin_attr_ts_rw, &bin_attr_ts_plain,
	&ts_new, &ts_empty, &ts_nomode,
};

/* A named group with one of each kind, for sysfs_update_group(). */
static ssize_t
ts_show(struct kobject *kobj __unused, struct kobj_attribute *attr __unused,
    char *buf)
{
	return (sysfs_emit(buf, "shown\n"));
}

static struct kobj_attribute ts_text = __ATTR(ts_text, 0444, ts_show, NULL);
static struct attribute *ts_group_attrs[] = { &ts_text.attr, NULL };
static struct bin_attribute ts_gbin = {
	.attr = { .name = "ts_gbin", .mode = 0444 },
	.read = ts_read,
};
static const struct bin_attribute *const ts_group_bins[] = { &ts_gbin, NULL };
static const struct attribute_group ts_group = {
	.name = "ts_group",
	.attrs = ts_group_attrs,
	.bin_attrs = ts_group_bins,
};

/* One sysctl request.  "old" is a page; returns the native errno. */
static int
ts_sysctl(const char *leaf, char *old, size_t *oldlen, const char *new,
    size_t newlen)
{
	char name[96];
	size_t len;
	int error;

	snprintf(name, sizeof(name), TS_NODE ".%s", leaf);
	len = PAGE_SIZE;
	if (old != NULL)
		memset(old, 0xee, PAGE_SIZE);
	error = kernel_sysctlbyname(curthread, name, old,
	    old != NULL ? &len : NULL, __DECONST(char *, new), newlen, NULL,
	    0);
	if (oldlen != NULL)
		*oldlen = len;
	return (error);
}

static int
test_bin_attrs(char *page)
{
	size_t len;
	u_int i;
	int error = 0;

	for (i = 0; i < nitems(ts_all); i++)
		LKPI_CHECK(sysfs_create_bin_file(&ts_kobj, ts_all[i]) == 0);

	/* Read-only: the handler gets offset 0 and a page. */
	ts_reads = ts_writes = 0;
	LKPI_CHECK(ts_sysctl("ts_ro", page, &len, NULL, 0) == 0);
	LKPI_CHECK(ts_reads == 1 && ts_read_off == 0 &&
	    ts_read_count == PAGE_SIZE);
	LKPI_CHECK(len == PAGE_SIZE && strcmp(page, "ts_ro") == 0 &&
	    page[PAGE_SIZE - 1] == 0);
	/* A length query needs no buffer. */
	LKPI_CHECK(ts_sysctl("ts_ro", NULL, NULL, NULL, 0) == 0);

	/*
	 * Write-only: no read handler is called (it is NULL), the old
	 * value reads as zeroes, and the new value arrives whole.
	 */
	ts_reads = ts_writes = 0;
	LKPI_CHECK(ts_sysctl("ts_wo", page, &len, NULL, 0) == 0);
	LKPI_CHECK(ts_reads == 0 && len == PAGE_SIZE && page[0] == 0 &&
	    page[PAGE_SIZE - 1] == 0);
	LKPI_CHECK(ts_sysctl("ts_wo", NULL, NULL, "hello", 5) == 0);
	LKPI_CHECK(ts_writes == 1 && ts_write_off == 0 &&
	    ts_write_count == 5 && memcmp(ts_stored, "hello", 6) == 0);
	/* As sysctl(8) writes: old value asked for in the same request. */
	LKPI_CHECK(ts_sysctl("ts_wo", page, &len, "again!", 6) == 0);
	LKPI_CHECK(ts_writes == 2 && ts_write_count == 6 &&
	    memcmp(ts_stored, "again!", 7) == 0 && ts_reads == 0);

	/* Read-write, from both macros and from the 6.13 members. */
	ts_reads = ts_writes = 0;
	LKPI_CHECK(ts_sysctl("ts_rw", page, &len, "rw", 2) == 0);
	LKPI_CHECK(ts_reads == 1 && ts_writes == 1 && ts_write_off == 0 &&
	    ts_write_count == 2 && strcmp(page, "ts_rw") == 0 &&
	    memcmp(ts_stored, "rw", 3) == 0);
	LKPI_CHECK(ts_sysctl("ts_plain", page, &len, "plain", 5) == 0);
	LKPI_CHECK(ts_reads == 2 && ts_writes == 2 &&
	    strcmp(page, "ts_plain") == 0 && memcmp(ts_stored, "plain", 6) == 0);
	LKPI_CHECK(ts_sysctl("ts_new", page, &len, "new", 3) == 0);
	LKPI_CHECK(ts_reads == 3 && ts_writes == 3 &&
	    strcmp(page, "ts_new") == 0 && memcmp(ts_stored, "new", 4) == 0);
	/* A whole page is the most a write may carry. */
	memset(page, 'p', PAGE_SIZE);
	LKPI_CHECK(ts_sysctl("ts_rw", NULL, NULL, page, PAGE_SIZE) == 0);
	LKPI_CHECK(ts_writes == 4 && ts_write_count == PAGE_SIZE);

	/* Mode bits without handlers: zeroes, and a refused write. */
	ts_reads = ts_writes = 0;
	LKPI_CHECK(ts_sysctl("ts_empty", page, &len, NULL, 0) == 0);
	LKPI_CHECK(page[0] == 0 && len == PAGE_SIZE);
	LKPI_CHECK(ts_sysctl("ts_empty", NULL, NULL, "x", 1) == EIO);
	/* Handlers without mode bits are not called. */
	LKPI_CHECK(ts_sysctl("ts_nomode", page, &len, NULL, 0) == 0);
	LKPI_CHECK(page[0] == 0);
	LKPI_CHECK(ts_sysctl("ts_nomode", NULL, NULL, "x", 1) == EPERM);
	/*
	 * A write to the read-only attribute is refused by the handler (the
	 * sysctl node is read-write whatever the mode says).
	 */
	LKPI_CHECK(ts_sysctl("ts_ro", NULL, NULL, "x", 1) == EPERM);
	/* That request read ts_ro (every request does); nothing was written. */
	LKPI_CHECK(ts_reads == 1 && ts_writes == 0);
out:
	for (i = 0; i < nitems(ts_all); i++)
		sysfs_remove_bin_file(&ts_kobj, ts_all[i]);
	if (error == 0 && ts_sysctl("ts_ro", NULL, NULL, NULL, 0) != ENOENT) {
		printf("LKPI FAIL %s: ts_ro still there\n", __func__);
		error = EINVAL;
	}
	return (error);
}

static int
test_update_group(char *page)
{
	size_t len;
	int error = 0;

	LKPI_CHECK(sysfs_create_group(&ts_kobj, &ts_group) == 0);
	LKPI_CHECK(ts_sysctl("ts_group.ts_gbin", page, &len, NULL, 0) == 0);
	LKPI_CHECK(strcmp(page, "ts_gbin") == 0);
	/* Twice, as a driver that re-evaluates visibility does. */
	LKPI_CHECK(sysfs_update_group(&ts_kobj, &ts_group) == 0);
	LKPI_CHECK(sysfs_update_group(&ts_kobj, &ts_group) == 0);
	LKPI_CHECK(ts_sysctl("ts_group.ts_gbin", page, &len, NULL, 0) == 0);
	LKPI_CHECK(ts_sysctl("ts_group.ts_text", page, &len, NULL, 0) == 0);
	LKPI_CHECK(strncmp(page, "shown", 5) == 0);
out:
	/* One removal takes the group away, however often it was updated. */
	sysfs_remove_group(&ts_kobj, &ts_group);
	if (ts_sysctl("ts_group.ts_gbin", NULL, NULL, NULL, 0) != ENOENT) {
		printf("LKPI FAIL %s:%d: the group outlives its removal\n",
		    __FILE__, __LINE__);
		error = EINVAL;
		/* Take the extra references down as well. */
		sysfs_remove_group(&ts_kobj, &ts_group);
		sysfs_remove_group(&ts_kobj, &ts_group);
	}
	return (error);
}

/*
 * lindebugfs: a symbolic link is created, found again by name, and goes
 * with its directory; NULL names are refused.  Both sides pass: this pins
 * the 5BSD NULL tests and upstream's link handling, which the round-1 fix
 * merged, and nothing in it can fail for a defect that fix removed.  The
 * link's target is not read back here (that takes a mounted debugfs).
 */
static int
test_debugfs(void)
{
	struct dentry *dir, *link;
	int error = 0;

	link = NULL;
	dir = debugfs_create_dir("lkpi_xe_test", NULL);
	LKPI_CHECK(dir != NULL);
	LKPI_CHECK(debugfs_lookup("lkpi_xe_test", NULL) == dir);
	LKPI_CHECK(debugfs_create_symlink(NULL, dir, "target") == NULL);
	LKPI_CHECK(debugfs_create_symlink("nodest", dir, NULL) == NULL);
	link = debugfs_create_symlink("link", dir, "target");
	LKPI_CHECK(link != NULL);
	LKPI_CHECK(debugfs_lookup("link", dir) == link);
	LKPI_CHECK(debugfs_lookup("nodest", dir) == NULL);
	LKPI_CHECK(debugfs_lookup("missing", dir) == NULL);
	LKPI_CHECK(debugfs_lookup(NULL, dir) == NULL);
out:
	if (dir != NULL) {
		debugfs_remove_recursive(dir);
		if (debugfs_lookup("lkpi_xe_test", NULL) != NULL) {
			printf("LKPI FAIL %s: directory not removed\n",
			    __func__);
			error = EINVAL;
		}
	}
	return (error);
}

int
lkpi_xe_test_sysfs(void)
{
	char *page;
	int error, e;

	memset(&ts_kobj, 0, sizeof(ts_kobj));
	error = -kobject_init_and_add(&ts_kobj, &ts_ktype,
	    &linux_root_device.kobj, "lkpi_xe_test");
	if (error != 0) {
		printf("LKPI FAIL %s: kobject_init_and_add %d\n", __func__,
		    error);
		return (error);
	}
	page = malloc(PAGE_SIZE, M_TEMP, M_WAITOK);
	/* Run them all, so that one run reports every failing case. */
	error = test_bin_attrs(page);
	e = test_update_group(page);
	if (error == 0)
		error = e;
	e = test_debugfs();
	if (error == 0)
		error = e;
	free(page, M_TEMP);
	kobject_put(&ts_kobj);
	if (error == 0)
		printf("LKPI SYSFS TEST PASS\n");
	return (error);
}
