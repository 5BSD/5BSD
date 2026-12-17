/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2023-2025 Ruslan Bukin <br@bsdpad.com>
 *
 * This work was supported by Innovate UK project 105694, "Digital Security
 * by Design (DSbD) Technology Platform Prototype".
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

/* Hardware Trace (HWT) framework. */

#include <sys/param.h>
#include <sys/proc.h>
#include <sys/malloc.h>
#include <sys/mman.h>
#include <sys/refcount.h>
#include <sys/hwt.h>

#include <dev/hwt/hwt_hook.h>
#include <dev/hwt/hwt_context.h>
#include <dev/hwt/hwt_contexthash.h>
#include <dev/hwt/hwt_config.h>
#include <dev/hwt/hwt_thread.h>
#include <dev/hwt/hwt_owner.h>
#include <dev/hwt/hwt_backend.h>
#include <dev/hwt/hwt_record.h>
#include <dev/hwt/hwt_vm.h>

#define	HWT_DEBUG
#undef	HWT_DEBUG

#ifdef	HWT_DEBUG
#define	dprintf(fmt, ...)	printf(fmt, ##__VA_ARGS__)
#else
#define	dprintf(fmt, ...)
#endif

static void
hwt_switch_in(struct thread *td)
{
	struct hwt_context *ctx;
	struct hwt_thread *thr;
	struct proc *p;
	uint64_t generation;
	int cpu_id, error;

	p = td->td_proc;

	cpu_id = PCPU_GET(cpuid);

	ctx = hwt_contexthash_lookup(p);
	if (ctx == NULL)
		return;

	if (atomic_load_acq_int(&ctx->state) != CTX_STATE_RUNNING) {
		hwt_ctx_put(ctx);
		return;
	}

	thr = hwt_thread_lookup(ctx, td);
	if (thr == NULL) {
		hwt_ctx_note_failure(ctx, ENOENT, -1);
		hwt_ctx_put(ctx);
		return;
	}

	dprintf("%s: thr %p index %d tid %d on cpu_id %d\n", __func__, thr,
	    thr->thread_id, td->td_tid, cpu_id);

	generation = atomic_load_acq_64(&ctx->run_generation);
	error = hwt_backend_configure(ctx, cpu_id, thr->thread_id);
	if (error == 0) {
		hwt_backend_enable(ctx, cpu_id);
		thr->enabled_cpu = cpu_id;
		thr->enabled_generation = generation;
	} else {
		thr->enabled_generation = 0;
		hwt_ctx_note_failure(ctx, error, thr->thread_id);
	}

	hwt_ctx_put(ctx);
}

static void
hwt_switch_out(struct thread *td)
{
	struct hwt_context *ctx;
	struct hwt_thread *thr;
	struct proc *p;
	int cpu_id;

	p = td->td_proc;

	cpu_id = PCPU_GET(cpuid);

	ctx = hwt_contexthash_lookup(p);
	if (ctx == NULL)
		return;

	if (atomic_load_acq_int(&ctx->state) == CTX_STATE_STOPPED) {
		hwt_ctx_put(ctx);
		return;
	}
	thr = hwt_thread_lookup(ctx, td);
	if (thr == NULL) {
		hwt_ctx_put(ctx);
		return;
	}

	dprintf("%s: thr %p index %d tid %d on cpu_id %d\n", __func__, thr,
	    thr->thread_id, td->td_tid, cpu_id);

	if (thr->enabled_generation ==
	    atomic_load_acq_64(&ctx->run_generation) &&
	    thr->enabled_cpu == cpu_id) {
		hwt_backend_disable(ctx, cpu_id);
		thr->enabled_generation = 0;
	}

	hwt_ctx_put(ctx);
}

static void
hwt_hook_thread_exit(struct thread *td)
{
	struct hwt_context *ctx;
	struct hwt_thread *thr;
	struct proc *p;
	int cpu_id;

	p = td->td_proc;

	cpu_id = PCPU_GET(cpuid);

	ctx = hwt_contexthash_lookup(p);
	if (ctx == NULL)
		return;

	thr = hwt_thread_lookup(ctx, td);
	if (thr == NULL) {
		hwt_ctx_put(ctx);
		return;
	}

	thr->state = HWT_THREAD_STATE_EXITED;

	dprintf("%s: thr %p index %d tid %d on cpu_id %d\n", __func__, thr,
	    thr->thread_id, td->td_tid, cpu_id);

	if (atomic_load_acq_int(&ctx->state) != CTX_STATE_STOPPED &&
	    thr->enabled_generation ==
	    atomic_load_acq_64(&ctx->run_generation) &&
	    thr->enabled_cpu == cpu_id) {
		hwt_backend_disable(ctx, cpu_id);
		thr->enabled_generation = 0;
	}

	hwt_ctx_put(ctx);
}

static void
hwt_hook_mmap(struct thread *td, struct hwt_record_entry *record)
{
	struct hwt_record_entry *entry;
	struct hwt_context *ctx;
	struct hwt_thread *thr;

	/* Path cloning can sleep, so do it before taking the thread lock. */
	entry = hwt_record_clone(record, M_WAITOK | M_ZERO);
	if (entry == NULL)
		return;
	ctx = hwt_contexthash_lookup(td->td_proc);
	if (ctx == NULL) {
		hwt_record_entry_free(entry);
		return;
	}
	thr = hwt_thread_lookup(ctx, td);
	if (thr == NULL || !ctx->pause_on_mmap) {
		hwt_record_publish(ctx, entry);
		hwt_ctx_put(ctx);
		return;
	}

	refcount_acquire(&thr->refcnt);
	/*
	 * Publish while holding the sleep interlock.  The wake ioctl and
	 * teardown take the same lock, so a wake for this record cannot
	 * pass between publication and msleep's atomic unlock.
	 */
	HWT_THR_LOCK(thr);
	if (atomic_load_acq_int(&ctx->precise_pause) != 0) {
		if (thr->pause_token == UINT64_MAX) {
			hwt_ctx_note_failure(ctx, EOVERFLOW, thr->thread_id);
			hwt_record_publish(ctx, entry);
			hwt_ctx_put(ctx);
		} else {
			entry->pause_token = ++thr->pause_token;
			entry->pause_thread_id = thr->thread_id;
			thr->pause_pending = true;
			hwt_record_publish(ctx, entry);
			hwt_ctx_put(ctx);
			while (thr->pause_pending) {
				if (msleep(thr, &thr->mtx, PCATCH,
				    "hwt-mmap", 0) != 0)
					break;
			}
			thr->pause_pending = false;
		}
	} else {
		hwt_record_publish(ctx, entry);
		hwt_ctx_put(ctx);
		msleep(thr, &thr->mtx, PCATCH, "hwt-mmap", 0);
	}
	HWT_THR_UNLOCK(thr);
	if (refcount_release(&thr->refcnt))
		hwt_thread_free(thr);
}

static int
hwt_hook_thread_create(struct thread *td)
{
	struct hwt_record_entry *entry;
	struct hwt_context *ctx;
	struct hwt_thread *thr;
	char path[MAXPATHLEN];
	size_t bufsize;
	uint64_t generation;
	struct proc *p;
	int thread_id, kva_req;
	int error;

	p = td->td_proc;

	/* Step 1. Get CTX and collect information needed. */
	ctx = hwt_contexthash_lookup(p);
	if (ctx == NULL)
		return (ENXIO);
	generation = ctx->generation;
	thread_id = atomic_fetchadd_int(&ctx->thread_counter, 1);
	bufsize = ctx->bufsize;
	kva_req = ctx->hwt_backend->kva_req;
	sprintf(path, "hwt_%d_%d", ctx->ident, thread_id);
	hwt_ctx_put(ctx);

	/* Step 2. Allocate some memory without holding ctx ref. */
	/* Publish the device only after the original context is revalidated. */
	error = hwt_thread_alloc(&thr, bufsize, kva_req);
	if (error) {
		printf("%s: could not allocate thread, error %d\n",
		    __func__, error);
		ctx = hwt_contexthash_lookup(p);
		if (ctx != NULL) {
			if (ctx->generation == generation)
				hwt_ctx_note_failure(ctx, error, thread_id);
			hwt_ctx_put(ctx);
		}
		return (error);
	}

	entry = hwt_record_entry_alloc();
	entry->record_type = HWT_RECORD_THREAD_CREATE;
	entry->thread_id = thread_id;

	/* Step 3. Get CTX once again. */
	ctx = hwt_contexthash_lookup(p);
	if (ctx == NULL || ctx->generation != generation) {
		if (ctx != NULL)
			hwt_ctx_put(ctx);
		hwt_record_entry_free(entry);
		hwt_thread_free(thr);
		return (ENXIO);
	}
	/* The backend uses the trace ID while initializing its buffer. */
	thr->thread_id = thread_id;
	error = hwt_backend_thread_alloc(ctx, thr);
	if (error != 0) {
		dprintf("%s: failed to allocate backend thread data\n",
			    __func__);
		hwt_ctx_note_failure(ctx, error, thread_id);
		hwt_record_entry_free(entry);
		hwt_thread_free(thr);
		hwt_ctx_put(ctx);
		return (error);
	}

	thr->vm->ctx = ctx;
	thr->ctx = ctx;
	thr->backend = ctx->hwt_backend;
	hwt_backend_hold(thr->backend);
	thr->td = td;

	error = hwt_vm_create_cdev(thr->vm, path);
	if (error != 0) {
		hwt_ctx_note_failure(ctx, error, thread_id);
		hwt_record_entry_free(entry);
		hwt_thread_free(thr);
		hwt_ctx_put(ctx);
		return (error);
	}

	HWT_CTX_LOCK(ctx);
	hwt_thread_insert(ctx, thr, entry);
	HWT_CTX_UNLOCK(ctx);

	/* Notify userspace. */
	hwt_record_wakeup(ctx);

	hwt_ctx_put(ctx);

	return (0);
}

static void
hwt_hook_handler(struct thread *td, int func, void *arg)
{
	struct proc *p;

	p = td->td_proc;
	if ((p->p_flag2 & P2_HWT) == 0)
		return;

	switch (func) {
	case HWT_SWITCH_IN:
		hwt_switch_in(td);
		break;
	case HWT_SWITCH_OUT:
		hwt_switch_out(td);
		break;
	case HWT_THREAD_CREATE:
		hwt_hook_thread_create(td);
		break;
	case HWT_THREAD_SET_NAME:
		/* TODO. */
		break;
	case HWT_THREAD_EXIT:
		hwt_hook_thread_exit(td);
		break;
	case HWT_EXEC:
	case HWT_MMAP:
		hwt_hook_mmap(td, arg);
		break;
	case HWT_RECORD:
		hwt_record_td(td, arg, M_WAITOK | M_ZERO);
		break;
	};
}

void
hwt_hook_load(void)
{

	hwt_hook = hwt_hook_handler;
}

void
hwt_hook_unload(void)
{

	hwt_hook = NULL;
}
