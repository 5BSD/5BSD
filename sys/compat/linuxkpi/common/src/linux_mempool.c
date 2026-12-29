/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Lutz Bichler (Lutz.Bichler@gmail.com)
 * Copyright (c) 2026 Kory Heard
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice unmodified, this list of conditions, and the following
 *    disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/lock.h>
#include <sys/mutex.h>

#include <linux/errno.h>
#include <linux/gfp.h>
#include <linux/mempool.h>
#include <linux/slab.h>

mempool_t *
linux_mempool_create(int min_nr, mempool_alloc_t alloc_fn,
    mempool_free_t free_fn, void *data)
{
	mempool_t *pool;
	int error;

	pool = kmalloc(sizeof(mempool_t), GFP_KERNEL);
	if (pool == NULL)
		return (NULL);

	error = linux_mempool_init(pool, min_nr, alloc_fn, free_fn, data);
	if (error != 0) {
		kfree(pool);
		return (NULL);
	}

	return (pool);
}

/*
 * On failure the pool is left such that mempool_exit() does nothing: no
 * lock is initialised and elements is NULL.
 *
 * The pool's memory need not be zeroed: mempool_create() passes a fresh
 * kmalloc() block, and callers embed pools in structures and on the stack.
 * MTX_NEW tells mtx_init() not to look for an earlier lock in whatever the
 * memory holds, as spin_lock_init() and mutex_init() do.
 */
int
linux_mempool_init(mempool_t *pool, int min_nr, mempool_alloc_t alloc_fn,
    mempool_free_t free_fn, void *data)
{
	int i;

	pool->elements = NULL;
	if (min_nr < 0)
		return (-EINVAL);
	pool->min_nr = min_nr;
	pool->alloc_fn = alloc_fn;
	pool->free_fn = free_fn;
	pool->data = data;
	pool->cur_nr = 0;
	pool->waiters = 0;
	pool->gen = 0;

	/* A non-NULL array marks the pool initialised, also for min_nr 0. */
	pool->elements = kmalloc_array(MAX(min_nr, 1), sizeof(void *),
	    GFP_KERNEL);
	if (pool->elements == NULL)
		return (-ENOMEM);

	for (i = 0; i < min_nr; i++) {
		pool->elements[i] = alloc_fn(GFP_KERNEL, pool->data);
		if (pool->elements[i] == NULL) {
			/* Free already allocated elements. */
			while (--i >= 0)
				free_fn(pool->elements[i], pool->data);
			kfree(pool->elements);
			pool->elements = NULL;
			pool->cur_nr = 0;
			return (-ENOMEM);
		}
		pool->cur_nr++;
	}
	mtx_init(&pool->lock, "lkpi mempool", NULL, MTX_DEF | MTX_NEW);

	return (0);
}

void
linux_mempool_exit(mempool_t *pool)
{
	int i;

	if (pool->elements == NULL)
		return;
	/*
	 * Nobody may be asleep in mempool_alloc() on a pool that is torn
	 * down (a caller error in Linux as well).  Look under the lock, so
	 * that a sleeper that is just arriving is seen.
	 */
	mtx_lock(&pool->lock);
	KASSERT(pool->waiters == 0,
	    ("%s: pool %p has %u sleeping allocations", __func__, pool,
	    pool->waiters));
	mtx_unlock(&pool->lock);
	mtx_destroy(&pool->lock);
	for (i = 0; i < pool->cur_nr; i++)
		pool->free_fn(pool->elements[i], pool->data);

	kfree(pool->elements);
	pool->elements = NULL;
	pool->cur_nr = 0;
}

void
linux_mempool_destroy(mempool_t *pool)
{
	if (pool == NULL)
		return;

	linux_mempool_exit(pool);
	kfree(pool);
}

static void *
linux_mempool_kmalloc(gfp_t mask, void *data)
{
	size_t size = (size_t)(unsigned long)data;

	return (kmalloc(size, mask));
}

static void
linux_mempool_kfree(void *element, void *data __unused)
{
	kfree(element);
}

mempool_t *
linux_mempool_create_kmalloc_pool(int min_nr, size_t size)
{
	return (linux_mempool_create(min_nr, linux_mempool_kmalloc,
	    linux_mempool_kfree, (void *)(unsigned long)size));
}

int
linux_mempool_init_kmalloc_pool(mempool_t *pool, int min_nr, size_t size)
{
	return (linux_mempool_init(pool, min_nr, linux_mempool_kmalloc,
	    linux_mempool_kfree, (void *)(unsigned long)size));
}

bool
linux_mempool_initialized(mempool_t *pool)
{
	return (pool != NULL && pool->elements != NULL);
}

/*
 * Allocate an element: from the allocator if it has one, else from the
 * reserve.  If both are empty and the gfp mask allows sleeping, wait until
 * a mempool_free() on this pool has completed and try again; such a call
 * does not return NULL.  A mask that does not allow sleeping gets NULL.
 *
 * The wait is on mempool_free() only.  Every free either refills the
 * reserve or returns memory to the allocator, and bumps pool->gen under
 * the pool lock after it has done so.  The generation is sampled before
 * the allocator is tried, so a free that completes at any time after the
 * sample is seen under the lock and the sleep is skipped: no wakeup is
 * lost, and nothing is polled.
 *
 * Differences from Linux, both deliberate:
 * - Linux also wakes a sleeping caller every few seconds to try the
 *   allocator again.  Here nothing wakes it but a mempool_free() on this
 *   pool.  A caller therefore sleeps for good if the allocator fails while
 *   no element of this pool is outstanding and none is in reserve (a pool
 *   with min_nr 0, or an allocator with a budget of its own that other
 *   users exhaust); Linux would recover once the allocator did.
 * - The allocator is called with the caller's mask unchanged, so a
 *   kmalloc pool asked with GFP_KERNEL sleeps in the VM and reaches for
 *   its reserve only if that fails.
 */
void *
linux_mempool_alloc(mempool_t *pool, gfp_t flags)
{
	void *res;
	unsigned int gen;

	mtx_lock(&pool->lock);
	for (;;) {
		gen = pool->gen;
		mtx_unlock(&pool->lock);

		res = pool->alloc_fn(flags, pool->data);
		if (res != NULL)
			return (res);

		mtx_lock(&pool->lock);
		if (pool->cur_nr > 0) {
			res = pool->elements[--pool->cur_nr];
			break;
		}
		if (!gfpflags_allow_blocking(flags))
			break;
		if (pool->gen == gen) {
			pool->waiters++;
			mtx_sleep(pool, &pool->lock, 0, "lkpimp", 0);
			pool->waiters--;
		}
	}
	mtx_unlock(&pool->lock);
	return (res);
}

void *
linux_mempool_alloc_preallocated(mempool_t *pool)
{
	void *res;

	res = NULL;

	mtx_lock(&pool->lock);
	if (pool->cur_nr > 0)
		res = pool->elements[--pool->cur_nr];
	mtx_unlock(&pool->lock);

	return (res);
}

void
linux_mempool_free(void *element, mempool_t *pool)
{
	bool wake;

	if (element == NULL)
		return;

	mtx_lock(&pool->lock);
	if (pool->cur_nr < pool->min_nr) {
		pool->elements[pool->cur_nr++] = element;
		element = NULL;
	} else {
		/*
		 * The reserve is full.  Return the element to the allocator
		 * first, so that a waiter that sees the new generation finds
		 * the memory there.
		 */
		mtx_unlock(&pool->lock);
		pool->free_fn(element, pool->data);
		mtx_lock(&pool->lock);
	}
	pool->gen++;
	wake = pool->waiters != 0;
	mtx_unlock(&pool->lock);
	if (wake)
		wakeup(pool);
}
