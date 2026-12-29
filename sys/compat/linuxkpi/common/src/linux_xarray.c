/*-
 * Copyright (c) 2020 Mellanox Technologies, Ltd.
 * All rights reserved.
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

#include <sys/cdefs.h>
#include <linux/xarray.h>

#include <vm/vm_pageout.h>

/*
 * A reserved index looks empty to xa_load(), but cannot be allocated.
 * Use a private, aligned address so xa_mk_value(0) remains a valid entry.
 */
/* Remember an exact 32-bit cursor wrap until the next successful allocation. */
#define	LKPI_XA_ALLOC_WRAPPED	(1U << 31)
static long xa_reserved;
#define	NULL_VALUE	((void *)&xa_reserved)

/*
 * This function removes the element at the given index and returns
 * the pointer to the removed element, if any.
 */
void *
__xa_erase(struct xarray *xa, uint32_t index)
{
	void *retval;

	XA_ASSERT_LOCKED(xa);

	retval = radix_tree_delete(&xa->xa_head, index);
	if (retval == NULL_VALUE)
		retval = NULL;

	return (retval);
}

void *
xa_erase(struct xarray *xa, uint32_t index)
{
	void *retval;

	xa_lock(xa);
	retval = __xa_erase(xa, index);
	xa_unlock(xa);

	return (retval);
}

/*
 * This function returns the element pointer at the given index. A
 * value of NULL is returned if the element does not exist.
 */
static inline void *
__xa_load(struct xarray *xa, uint32_t index)
{
	void *retval;

	retval = radix_tree_lookup(&xa->xa_head, index);
	if (retval == NULL_VALUE)
		retval = NULL;

	return (retval);
}

void *
xa_load(struct xarray *xa, uint32_t index)
{
	void *retval;

	xa_lock(xa);
	retval = __xa_load(xa, index);
	xa_unlock(xa);

	return (retval);
}

/*
 * This is an internal function used to sleep until more memory
 * becomes available.
 */
static void
xa_vm_wait_locked(struct xarray *xa)
{
	xa_unlock(xa);
	vm_wait(NULL);
	xa_lock(xa);
}

/*
 * Search the inclusive range without wrapping UINT_MAX or changing the
 * caller's output on failure.  Insertion can drop the lock to wait for RAM.
 */
int
__xa_alloc(struct xarray *xa, uint32_t *pindex, void *ptr, struct xa_limit limit,
    gfp_t gfp)
{
	uint32_t index;
	int error;

	XA_ASSERT_LOCKED(xa);
	index = limit.min;
	if (index == 0 && (xa->xa_flags & XA_FLAGS_ALLOC1) != 0)
		index = 1;
	if (index > limit.max)
		return (-EBUSY);
	for (;;) {
		error = __xa_insert(xa, index, ptr, gfp);
		if (error == 0)
			*pindex = index;
		if (error != -EBUSY)
			return (error);
		if (index == limit.max)
			return (-EBUSY);
		index++;
	}
}

int
xa_alloc(struct xarray *xa, uint32_t *pindex, void *ptr, struct xa_limit limit, gfp_t gfp)
{
	int retval;

	xa_lock(xa);
	retval = __xa_alloc(xa, pindex, ptr, limit, gfp);
	xa_unlock(xa);

	return (retval);
}

/* Xe uses the next cursor to avoid immediately recycling address-space IDs. */
int
__xa_alloc_cyclic(struct xarray *xa, uint32_t *pindex, void *ptr,
    struct xa_limit limit, uint32_t *pnext_index, gfp_t gfp)
{
	uint32_t start;
	int error;
	bool wrapped;

	XA_ASSERT_LOCKED(xa);
	start = MAX(limit.min, *pnext_index);
	wrapped = start > limit.max;
	if (wrapped)
		start = limit.min;
	error = __xa_alloc(xa, pindex, ptr, XA_LIMIT(start, limit.max), gfp);
	if (error == -EBUSY && start > limit.min) {
		wrapped = true;
		error = __xa_alloc(xa, pindex, ptr,
		    XA_LIMIT(limit.min, start - 1), gfp);
	}
	if (error != 0)
		return (error);
	if ((xa->xa_flags & LKPI_XA_ALLOC_WRAPPED) != 0) {
		xa->xa_flags &= ~LKPI_XA_ALLOC_WRAPPED;
		wrapped = true;
	}
	*pnext_index = *pindex + 1;
	if (*pnext_index == 0)
		xa->xa_flags |= LKPI_XA_ALLOC_WRAPPED;
	return (wrapped ? 1 : 0);
}

int
xa_alloc_cyclic(struct xarray *xa, uint32_t *pindex, void *ptr, struct xa_limit limit,
    uint32_t *pnext_index, gfp_t gfp)
{
	int retval;

	xa_lock(xa);
	retval = __xa_alloc_cyclic(xa, pindex, ptr, limit, pnext_index, gfp);
	xa_unlock(xa);

	return (retval);
}

int
xa_alloc_cyclic_irq(struct xarray *xa, uint32_t *pindex, void *ptr,
    struct xa_limit limit, uint32_t *pnext_index, gfp_t gfp)
{
	int retval;

	xa_lock_irq(xa);
	retval = __xa_alloc_cyclic(xa, pindex, ptr, limit, pnext_index, gfp);
	xa_unlock_irq(xa);

	return (retval);
}

/*
 * This function tries to insert an element at the given index. The
 * "gfp" argument basically decides of this function can sleep or not
 * trying to allocate internal memory for its radix tree.  The
 * function returns an error code upon failure. Typical error codes
 * are element exists (-EBUSY) or out of memory (-ENOMEM).
 */
int
__xa_insert(struct xarray *xa, uint32_t index, void *ptr, gfp_t gfp)
{
	int retval;

	XA_ASSERT_LOCKED(xa);
	if (ptr == NULL)
		ptr = NULL_VALUE;
retry:
	retval = radix_tree_insert(&xa->xa_head, index, ptr);

	switch (retval) {
	case -EEXIST:
		return (-EBUSY);
	case -ENOMEM:
		if (likely(gfp & M_WAITOK)) {
			xa_vm_wait_locked(xa);
			goto retry;
		}
		break;
	default:
		break;
	}
	return (retval);
}

int
xa_insert(struct xarray *xa, uint32_t index, void *ptr, gfp_t gfp)
{
	int retval;

	xa_lock(xa);
	retval = __xa_insert(xa, index, ptr, gfp);
	xa_unlock(xa);

	return (retval);
}

/*
 * This function updates the element at the given index and returns a
 * pointer to the old element. The "gfp" argument basically decides of
 * this function can sleep or not trying to allocate internal memory
 * for its radix tree. The function returns an XA_ERROR() pointer code
 * upon failure. Code using this function must always check if the
 * return value is an XA_ERROR() code before using the returned value.
 */
void *
__xa_store(struct xarray *xa, uint32_t index, void *ptr, gfp_t gfp)
{
	int retval;

	XA_ASSERT_LOCKED(xa);
	if (ptr == NULL) {
		/* Allocating arrays retain the ID until an explicit erase. */
		if ((xa->xa_flags & (XA_FLAGS_ALLOC | XA_FLAGS_ALLOC1)) == 0)
			return (__xa_erase(xa, index));
		ptr = NULL_VALUE;
	}
retry:
	retval = radix_tree_store(&xa->xa_head, index, &ptr);

	switch (retval) {
	case 0:
		if (ptr == NULL_VALUE)
			ptr = NULL;
		break;
	case -ENOMEM:
		if (likely(gfp & M_WAITOK)) {
			xa_vm_wait_locked(xa);
			goto retry;
		}
		ptr = XA_ERROR(retval);
		break;
	default:
		ptr = XA_ERROR(retval);
		break;
	}
	return (ptr);
}

void *
xa_store(struct xarray *xa, uint32_t index, void *ptr, gfp_t gfp)
{
	void *retval;

	xa_lock(xa);
	retval = __xa_store(xa, index, ptr, gfp);
	xa_unlock(xa);

	return (retval);
}

/*
 * This function initialize an xarray structure.
 */
void
xa_init_flags(struct xarray *xa, uint32_t flags)
{
	memset(xa, 0, sizeof(*xa));

	mtx_init(&xa->xa_lock, "lkpi-xarray", NULL, MTX_DEF | MTX_RECURSE);
	xa->xa_head.gfp_mask = GFP_NOWAIT;
	xa->xa_flags = flags;
}

/*
 * Free entries while keeping the array available for reuse.
 */
void
xa_destroy(struct xarray *xa)
{
	struct radix_tree_iter iter;
	void **ppslot;

	xa_lock(xa);
	radix_tree_for_each_slot(ppslot, &xa->xa_head, &iter, 0)
		radix_tree_iter_delete(&xa->xa_head, &iter, ppslot);
	xa->xa_flags &= ~LKPI_XA_ALLOC_WRAPPED;
	xa_unlock(xa);

	/*
	 * The mutex initialized in `xa_init_flags()` is not destroyed here on
	 * purpose. The reason is that on Linux, the xarray remains usable
	 * after a call to `xa_destroy()`. For instance the i915 DRM driver
	 * relies on that during the initialixation of its GuC. Basically,
	 * `xa_destroy()` "resets" the structure to zero but doesn't really
	 * destroy it.
	 */
}

/*
 * This function checks if an xarray is empty or not.
 * It returns true if empty, else false.
 */
bool
__xa_empty(struct xarray *xa)
{
	struct radix_tree_iter iter = {};
	void **temp;

	XA_ASSERT_LOCKED(xa);

	return (!radix_tree_iter_find(&xa->xa_head, &iter, &temp, 0));
}

bool
xa_empty(struct xarray *xa)
{
	bool retval;

	xa_lock(xa);
	retval = __xa_empty(xa);
	xa_unlock(xa);

	return (retval);
}

/*
 * This function returns the next valid xarray entry based on the
 * index given by "pindex". The valued pointed to by "pindex" is
 * updated before return.
 */
static void *
xa_find_locked(struct xarray *xa, unsigned long *index, unsigned long max,
    xa_mark_t filter)
{
	struct radix_tree_iter iter = { .index = *index };
	void **slot;
	int flags;

	XA_ASSERT_LOCKED(xa);
	if (filter != XA_PRESENT && filter >= RADIX_TREE_MAX_TAGS)
		return (NULL);
	flags = filter == XA_PRESENT ? 0 : RADIX_TREE_ITER_TAGGED | filter;
	while (iter.index <= max &&
	    radix_tree_iter_find(&xa->xa_head, &iter, &slot, flags)) {
		if (iter.index > max)
			break;
		if (*slot != NULL_VALUE) {
			*index = iter.index;
			return (*slot);
		}
		if (iter.index == max)
			break;
		iter.index++;
	}
	return (NULL);
}

void *
__xa_next(struct xarray *xa, unsigned long *pindex, bool not_first)
{
	unsigned long index = *pindex;
	void *entry;

	if (not_first && ++index == 0)
		return (NULL);
	entry = xa_find_locked(xa, &index, ULONG_MAX, XA_PRESENT);
	if (entry != NULL)
		*pindex = index;
	return (entry);
}

void *
xa_next(struct xarray *xa, unsigned long *pindex, bool not_first)
{
	void *retval;

	xa_lock(xa);
	retval = __xa_next(xa, pindex, not_first);
	xa_unlock(xa);

	return (retval);
}

void *
xa_find(struct xarray *xa, unsigned long *index, unsigned long max,
    xa_mark_t filter)
{
	void *entry;

	xa_lock(xa);
	entry = xa_find_locked(xa, index, max, filter);
	xa_unlock(xa);
	return (entry);
}

unsigned int
xa_extract(struct xarray *xa, void **ptr, unsigned long start,
    unsigned long end, unsigned int n, xa_mark_t mark)
{
	unsigned int copied;
	void *entry;

	xa_lock(xa);
	for (copied = 0; copied < n; start++) {
		entry = xa_find_locked(xa, &start, end, mark);
		if (entry == NULL)
			break;
		ptr[copied++] = entry;
		if (start == end)
			break;
	}
	xa_unlock(xa);
	return (copied);
}

void *
xa_cmpxchg(struct xarray *xa, unsigned long index, void *old, void *new,
    gfp_t gfp)
{
	void *cur;

	if (index > UINT_MAX)
		return (XA_ERROR(-E2BIG));
	xa_lock(xa);
	for (;;) {
		/* A reserved ID is hidden from readers but is not vacant. */
		cur = radix_tree_lookup(&xa->xa_head, index);
		if (cur == NULL_VALUE) {
			cur = NULL;
			break;
		}
		if (cur != old)
			break;
		if (new == NULL) {
			cur = __xa_erase(xa, index);
			break;
		}
		/* A memory wait drops the lock. Repeat the comparison too. */
		cur = __xa_store(xa, index, new, GFP_NOWAIT);
		if (cur != XA_ERROR(-ENOMEM) || (gfp & M_WAITOK) == 0)
			break;
		xa_vm_wait_locked(xa);
	}
	xa_unlock(xa);
	return (cur);
}
