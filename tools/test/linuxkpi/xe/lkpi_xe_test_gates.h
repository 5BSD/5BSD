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
 * Compile probe for the LINUXKPI_VERSION gates the Xe preparation added.
 *
 * This is the whole body of a translation unit.  The Makefile generates one
 * small .c file per version (none, 61200, 61700, 70000, 73000) that sets
 * LINUXKPI_VERSION, defines LKPI_GATE_FN, and includes this file; each
 * consumer class thereby sees the headers as it would.  Nothing here runs:
 * a wrong gate is a compile error, in the unit of the version it is wrong
 * for.
 *
 * What each gate must give:
 *                                   none  61200  61700  70000  73000
 * bin_attribute handlers const       no    no     yes    yes    yes
 * attribute_group.bin_attrs const    no    no     yes    yes    yes
 * attribute_group.is_bin_visible     yes   yes    yes    yes    yes
 * vfs_mmap()                         no    no     yes    yes    yes
 * call_mmap()                        yes   yes    yes    yes    yes
 * str_up_down()                      no    no     yes    yes    yes
 * dmem_cgroup_register_region(init)  no    no     no     no     yes
 */

#include <sys/param.h>
#include <sys/systm.h>

#include <linux/cgroup_dmem.h>
#include <linux/fs.h>
#include <linux/string_choices.h>
#include <linux/sysfs.h>

#if defined(LINUXKPI_VERSION) && LINUXKPI_VERSION >= 61700
#define	LKPI_GATE_CONST	const
#else
#define	LKPI_GATE_CONST
/*
 * These must not exist below 6.17 (6.13 for str_up_down): a declaration of
 * our own with another type collides with one the headers made.
 */
struct lkpi_gate_absent;
extern struct lkpi_gate_absent vfs_mmap;
#if !defined(LINUXKPI_VERSION) || LINUXKPI_VERSION < 61300
extern struct lkpi_gate_absent str_up_down;
#endif
#endif

typedef ssize_t lkpi_gate_bin_handler_t(struct linux_file *, struct kobject *,
    LKPI_GATE_CONST struct bin_attribute *, char *, loff_t, size_t);
typedef mode_t lkpi_gate_bin_visible_t(struct kobject *,
    LKPI_GATE_CONST struct bin_attribute *, int);

_Static_assert(__builtin_types_compatible_p(
    __typeof(((struct bin_attribute *)0)->read), lkpi_gate_bin_handler_t *),
    "bin_attribute.read prototype for this LINUXKPI_VERSION");
_Static_assert(__builtin_types_compatible_p(
    __typeof(((struct bin_attribute *)0)->write), lkpi_gate_bin_handler_t *),
    "bin_attribute.write prototype for this LINUXKPI_VERSION");
_Static_assert(__builtin_types_compatible_p(
    __typeof(((struct attribute_group *)0)->is_bin_visible),
    lkpi_gate_bin_visible_t *),
    "attribute_group.is_bin_visible for this LINUXKPI_VERSION");
_Static_assert(__builtin_types_compatible_p(
    __typeof(((struct attribute_group *)0)->bin_attrs),
    LKPI_GATE_CONST struct bin_attribute *LKPI_GATE_CONST *),
    "attribute_group.bin_attrs for this LINUXKPI_VERSION");

static lkpi_gate_bin_handler_t lkpi_gate_read;
static lkpi_gate_bin_visible_t lkpi_gate_visible;

static ssize_t
lkpi_gate_read(struct linux_file *file __unused, struct kobject *kobj __unused,
    LKPI_GATE_CONST struct bin_attribute *attr __unused, char *buf __unused,
    loff_t off __unused, size_t count __unused)
{
	return (0);
}

static mode_t
lkpi_gate_visible(struct kobject *kobj __unused,
    LKPI_GATE_CONST struct bin_attribute *attr, int n __unused)
{
	return (attr->attr.mode);
}

/* The initialiser macros take a handler of this version's prototype. */
#define	lkpi_gate_ro_read	lkpi_gate_read
static LKPI_GATE_CONST BIN_ATTR_RO(lkpi_gate_ro, 0)
static LKPI_GATE_CONST BIN_ATTR(lkpi_gate_plain, 0444, lkpi_gate_read, NULL, 0)
static LKPI_GATE_CONST struct bin_attribute *LKPI_GATE_CONST
    lkpi_gate_bins[] = { &bin_attr_lkpi_gate_ro, &bin_attr_lkpi_gate_plain,
    NULL };
static const struct attribute_group lkpi_gate_group = {
	.bin_attrs = lkpi_gate_bins,
	.is_bin_visible = lkpi_gate_visible,
};

int	LKPI_GATE_FN(struct linux_file *, struct vm_area_struct *);

int
LKPI_GATE_FN(struct linux_file *file, struct vm_area_struct *vma)
{
	struct dmem_cgroup_region *region;
	const char *s;

	if (file == NULL)
		return (lkpi_gate_group.bin_attrs[0] != NULL);
	s = str_read_write(true);
#if defined(LINUXKPI_VERSION) && LINUXKPI_VERSION >= 61300
	s = str_up_down(s != NULL);
#endif
#if defined(LINUXKPI_VERSION) && LINUXKPI_VERSION >= 73000
	region = dmem_cgroup_register_region(
	    (const struct dmem_cgroup_init *)NULL, "%s", s);
#else
	region = dmem_cgroup_register_region((uint64_t)PAGE_SIZE, "%s", s);
#endif
	dmem_cgroup_unregister_region(region);
#if defined(LINUXKPI_VERSION) && LINUXKPI_VERSION >= 61700
	return (vfs_mmap(file, vma));
#else
	return (call_mmap(file, vma));
#endif
}
