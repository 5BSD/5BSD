/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef __unused
#define __unused __attribute__((unused))
#endif
#ifndef __DECONST
#define __DECONST(t, p) ((t)(uintptr_t)(p))
#endif
#define M_LKPI_FW 0
#define M_WAITOK 1
#define M_ZERO 2
#define GFP_KERNEL 0
#define FIRMWARE_GET_NOWARN 0
#define KASSERT(condition, message) assert(condition)
#define device_printf(...) ((void)0)
#define linux_set_current(td) ((void)(td))
#define curthread NULL
typedef unsigned gfp_t;
struct device {
 int refs; void *bsddev;
 int (*bsd_async_get)(struct device *);
 void (*bsd_async_put)(struct device *);
};
struct module { int unused; };
/*
 * The requesting KLD.  The request takes no reference on it, as FreeBSD
 * main does: its count stays 1 throughout.  THIS_MODULE is the value an
 * amd64 KLD passes, which R_X86_64_32S truncates so that it names no linker
 * file.  The linker mocks below serve sources older than
 * fix/iwlwifi-firmware-load, whose module hold makes this fixture fail at
 * its first THIS_MODULE request; the current source uses none of them.
 */
struct linker_file { int refs; };
typedef struct linker_file *linker_file_t;
static struct linker_file module = { .refs = 1 };
static struct module truncated_this_module;
#define THIS_MODULE (&truncated_this_module)
static int async_refs, async_error, unbinds;
static bool unbind_requested;
static __unused int linker_file_foreach(int (*fn)(linker_file_t, void *), void *arg) {
 return fn(&module, arg);
}
static __unused int linker_release_module(void *name, void *version, linker_file_t file) {
 (void)name; (void)version; assert(file->refs > 1); file->refs--; return 0;
}
static int async_get(struct device *dev) {
 (void)dev;
 if (async_error) return async_error;
 async_refs++; return 0;
}
static void async_put(struct device *dev) {
 (void)dev; assert(async_refs > 0 && module.refs == 1);
 if (--async_refs == 0 && unbind_requested) { unbinds++; unbind_requested = false; }
}
struct firmware { const void *data; size_t datasize; };
struct linuxkpi_firmware { const struct firmware *fbdfw; const uint8_t *data; size_t size; };
struct task { void (*fn)(void *, int); void *arg; };
struct lkpi_fw_task {
	struct task fw_task;
	gfp_t gfp;
	char *fw_name;
	struct device *dev;
	bool dev_held;
	linker_file_t module;
	void *drv;
	void (*cont)(const struct linuxkpi_firmware *, void *);
};
static unsigned allocations, callbacks;
static int enqueue_error;
static bool present;
static struct task *queued;
static const char expected[] = "brcm/brcmfmac43455-sdio.raspberrypi,4-model-b.bin";
static const char *lookup_name;
static const struct firmware firmware = { .data = "firmware", .datasize = 8 };
static const struct linuxkpi_firmware *delivered;
static void *alloc(size_t n) { void *p = calloc(1, n); assert(p); allocations++; return p; }
static void dealloc(void *p) { if (p) { assert(allocations > 0); allocations--; free(p); } }
static char *dupstr(const char *s) { char *p = alloc(strlen(s) + 1); strcpy(p, s); return p; }
#define malloc(n, type, flags) alloc(n)
#define free(p, type) dealloc(p)
#define strdup(s, type) dupstr(s)
#define kstrdup_const(s, gfp) dupstr(s)
#define kfree_const(p) dealloc(__DECONST(void *, p))
#define TASK_INIT(t, pri, f, a) do { (t)->fn = (f); (t)->arg = (a); } while (0)
#define taskqueue_thread NULL
static int taskqueue_enqueue(void *q, struct task *t) {
	(void)q;
	if (enqueue_error) return enqueue_error;
	assert(queued == NULL); queued = t; return 0;
}
static struct device *get_device(struct device *d) { d->refs++; return d; }
static void put_device(struct device *d) { assert(--d->refs >= 1); }
static const struct firmware *firmware_get_flags(const char *name, uint32_t flags) {
	(void)flags;
	return present && strcmp(name, lookup_name != NULL ? lookup_name : expected) == 0 ? &firmware : NULL;
}
/* _linuxkpi_request_firmware() releases its wrapper on a failed lookup. */
#define FIRMWARE_UNLOAD 1
static void firmware_put(const struct firmware *f, int flags) { (void)f; (void)flags; }
#include "sdt_test.h"
#include "power_functions.h"
static void callback(const struct linuxkpi_firmware *fw, void *arg) {
	struct device *dev = arg;
	assert(sdt_count >= 3);
	assert(strcmp(sdt_events[sdt_count - 1].name, "callback__start") == 0);
	assert(sdt_events[sdt_count - 1].args[0] == (uintptr_t)dev);
	assert(strcmp((const char *)sdt_events[sdt_count - 1].args[1], expected) == 0);
	assert(sdt_events[sdt_count - 1].args[2] == (fw != NULL));
	/*
	 * The device is held over the callback only on a bus with deferred
	 * unbind (SDIO's async hooks); PCI keeps upstream's no reference, or
	 * its detach fails EBUSY in this window.
	 */
	assert(dev->refs == (dev->bsd_async_get != NULL ? 2 : 1));
	callbacks++; delivered = fw;
}
static void failing_callback(const struct linuxkpi_firmware *fw, void *arg) {
 assert(fw == NULL); assert(async_refs == 1 && module.refs == 1);
 unbind_requested = true;
 assert(unbinds == 0);
 callback(fw, arg);
}
static void chained_callback(const struct linuxkpi_firmware *fw, void *arg) {
 assert(fw == NULL && async_refs == 1 && module.refs == 1);
 assert(linuxkpi_request_firmware_nowait(THIS_MODULE, true,
     expected, arg, GFP_KERNEL, arg, failing_callback) == 0);
 assert(async_refs == 2 && module.refs == 1);
}
static void freeing_callback(const struct linuxkpi_firmware *fw, void *arg) {
 callback(fw, arg);
 dealloc(__DECONST(void *, fw));
}
static void run_queued(void) {
	struct task *t = queued;
	assert(t != NULL); queued = NULL; t->fn(t->arg, 1);
}
int main(void) {
	struct device dev = { .refs = 1 };
	char *name = dupstr(expected);
	present = true;
	assert(linuxkpi_request_firmware_nowait(NULL, true, name, &dev,
	    GFP_KERNEL, &dev, callback) == 0);
	assert(dev.refs == 1);
	memset(name, 'x', strlen(name)); dealloc(name);
	run_queued();
	assert(sdt_count == 4);
	assert(strcmp(sdt_events[0].name, "request__start") == 0);
	assert(strcmp(sdt_events[1].name, "request__done") == 0);
	assert(sdt_events[1].args[2] == 0 && sdt_events[1].args[3] == 8);
	assert(strcmp(sdt_events[3].name, "callback__done") == 0);
	assert(callbacks == 1 && delivered && delivered->size == 8);
	assert(memcmp(delivered->data, "firmware", 8) == 0);
	dealloc(__DECONST(void *, delivered));
	assert(dev.refs == 1 && allocations == 0);
	/* A failed load must allow brcmfmac's NULL-based filename fallback. */
	present = false;
	assert(linuxkpi_request_firmware_nowait(NULL, true, expected, &dev,
	    GFP_KERNEL, &dev, callback) == 0);
	run_queued();
	assert(callbacks == 2 && delivered == NULL);
	assert(sdt_count == 8 && (int)sdt_events[5].args[2] == -ENOENT);
	assert(sdt_events[5].args[3] == 0);
	assert(dev.refs == 1 && allocations == 0);
	/* Failed submission must neither call back nor retain the request. */
	enqueue_error = EBUSY;
	assert(linuxkpi_request_firmware_nowait(NULL, true, expected, &dev,
	    GFP_KERNEL, &dev, callback) == -EBUSY);
	assert(queued == NULL && callbacks == 2 && dev.refs == 1 && allocations == 0);
	assert(linuxkpi_request_firmware_nowait(NULL, true, NULL, &dev,
	    GFP_KERNEL, &dev, callback) == -EINVAL);
	/* Retain both code and bus-private state through failure callback return. */
 enqueue_error = 0;
 dev.bsd_async_get = async_get; dev.bsd_async_put = async_put;
 assert(linuxkpi_request_firmware_nowait(THIS_MODULE, true,
     expected, &dev, GFP_KERNEL, &dev, failing_callback) == 0);
 /* The bus-private reference (SDIO's unload veto) is held; the KLD is not. */
 assert(module.refs == 1 && async_refs == 1);
 run_queued();
 assert(module.refs == 1 && async_refs == 0 && unbinds == 1);
 assert(allocations == 0 && dev.refs == 1);
 /* A fallback queued by the callback inherits uninterrupted protection. */
 unbinds = 0;
 assert(linuxkpi_request_firmware_nowait(THIS_MODULE, true,
     expected, &dev, GFP_KERNEL, &dev, chained_callback) == 0);
 run_queued();
 assert(module.refs == 1 && async_refs == 1 && queued != NULL);
 run_queued();
 assert(module.refs == 1 && async_refs == 0 && unbinds == 1 && allocations == 0);
 /* Submission failures release every acquired reference, exactly once. */
 enqueue_error = EBUSY;
 assert(linuxkpi_request_firmware_nowait(THIS_MODULE, true,
     expected, &dev, GFP_KERNEL, &dev, callback) == -EBUSY);
 assert(module.refs == 1 && async_refs == 0 && allocations == 0);
 async_error = -ENODEV;
 assert(linuxkpi_request_firmware_nowait(THIS_MODULE, true,
     expected, &dev, GFP_KERNEL, &dev, callback) == -ENODEV);
 assert(module.refs == 1 && async_refs == 0 && allocations == 0 && dev.refs == 1);
 /* A request with no callback runs and releases its references (main). */
 async_error = enqueue_error = 0;
 unsigned before = callbacks;
 assert(linuxkpi_request_firmware_nowait(THIS_MODULE, true,
     expected, &dev, GFP_KERNEL, &dev, NULL) == 0);
 assert(queued != NULL && dev.refs == 2 && async_refs == 1);
 run_queued();
 assert(callbacks == before && module.refs == 1 && async_refs == 0 &&
     allocations == 0 && dev.refs == 1);
 /* callback__done must not dereference firmware released by the callback. */
 present = true;
 sdt_count = 0;
 assert(linuxkpi_request_firmware_nowait(THIS_MODULE, true,
     expected, &dev, GFP_KERNEL, &dev, freeing_callback) == 0);
 run_queued();
 assert(sdt_count == 4 && strcmp(sdt_events[3].name, "callback__done") == 0);
 assert(allocations == 0 && dev.refs == 1 && module.refs == 1);
 /* Every supported native name fallback returns a held firmware object. */
 const char *aliases[]={"radio.bin", "brcm_radio.bin", "brcm_radio_bin"};
 for (unsigned i=0;i<3;i++) {
  lookup_name=aliases[i];
  const struct linuxkpi_firmware *fw=NULL;
  assert(_linuxkpi_request_firmware("brcm/radio.bin",&fw,&dev,GFP_KERNEL,false)==0);
  assert(fw && fw->size==8);dealloc(__DECONST(void *,fw));
  assert(allocations==0 && dev.refs==1);
 }
 lookup_name="brcm_radio_test_bin";
 const struct linuxkpi_firmware *fw=NULL;
 assert(_linuxkpi_request_firmware("brcm/radio-test.bin",&fw,&dev,GFP_KERNEL,false)==0);
 dealloc(__DECONST(void *,fw));lookup_name=NULL;
 fw=(void *)1;
 assert(_linuxkpi_request_firmware(NULL,&fw,&dev,GFP_KERNEL,false)==-EINVAL && fw==NULL);
 assert(_linuxkpi_request_firmware(expected,NULL,&dev,GFP_KERNEL,false)==-EINVAL);
 assert(_linuxkpi_request_firmware(expected,&fw,NULL,GFP_KERNEL,false)==-EINVAL && fw==NULL);
 assert(allocations==0);
 puts("PASS: firmware filename/device/module ownership, deferred unbind, missing firmware and submission failures");
	return 0;
}
