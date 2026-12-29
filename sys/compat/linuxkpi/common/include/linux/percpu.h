/*
 * Copyright (c) 2026 Lutz Bichler
 * Copyright (c) 2026 Kory Heard
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#ifndef _LINUXKPI_LINUX_PERCPU_H_
#define _LINUXKPI_LINUX_PERCPU_H_

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/pcpu.h>

/*
 * Dynamically allocated per-CPU memory.
 *
 * The pointer alloc_percpu() returns is a handle, not an address: it is
 * turned into the address of one CPU's copy only by per_cpu_ptr() and its
 * relatives.  Every copy starts zeroed.  There is a copy for each CPU id up
 * to mp_maxid, present or not.
 *
 * A handle stands for CPU 0's copy, and so does the handle plus any offset
 * inside the object: per_cpu_ptr(&handle->member, cpu) is the address of
 * that member in the CPU's copy, for objects of every size.  The offset may
 * be the object's size (one past the end).  Nothing else is a handle; in
 * particular the address per_cpu_ptr() returned is not.
 *
 * Objects that fit (see linux_percpu.c) come from UMA per-CPU zones.  The
 * handle is what uma_zalloc_pcpu(9) returns, displaced past a small header,
 * and per_cpu_ptr() is zpcpu_get_cpu(9) on it.  A larger object is one
 * block of memory with the copies at a stride of its own, and its handle is
 * the address of the first copy, encoded the way zpcpu handles are, so that
 * no bit of the handle is a tag.  per_cpu_ptr() tells the two apart by
 * address: it compares against the bounds of all large blocks, which are
 * zero until the first large object exists, and only an address inside
 * them is looked up in linux_percpu.c.
 *
 * Cost.  For a small object per_cpu_ptr() is zpcpu_get_cpu() plus two loads
 * of read-mostly variables and two compares.  For a large object, and for a
 * small one whose address happens to lie between two large blocks, it is a
 * function call that takes a spin mutex and searches a tree of the large
 * blocks; that path does not scale across CPUs and is meant for the rare
 * object of more than half a page.
 */
extern uintptr_t lkpi_percpu_large_lo, lkpi_percpu_large_hi;

void	*lkpi_alloc_percpu(size_t size, size_t align);
void	lkpi_free_percpu(void *handle);
void	*lkpi_percpu_ptr_slow(uintptr_t addr, int cpu);

/* The address CPU 0's copy would have if the handle were a zpcpu handle. */
#define	lkpi_percpu_addr(handle)					\
	((uintptr_t)zpcpu_offset_to_base(__DECONST(void *, (handle))))

#define	__alloc_percpu(size, align)					\
	lkpi_alloc_percpu((size), (align))
#define	alloc_percpu(type)						\
	((type *)lkpi_alloc_percpu(sizeof(type), __alignof__(type)))
#define	free_percpu(ptr)						\
	lkpi_free_percpu(__DECONST(void *, (ptr)))

#define	per_cpu_ptr(ptr, cpu) ({					\
	__typeof(ptr) lkpi_pcpu_ = (ptr);				\
	uintptr_t lkpi_pcpu_addr_ = lkpi_percpu_addr(lkpi_pcpu_);	\
	__predict_false(lkpi_pcpu_addr_ >= lkpi_percpu_large_lo &&	\
	    lkpi_pcpu_addr_ < lkpi_percpu_large_hi) ?			\
	    (__typeof(ptr))lkpi_percpu_ptr_slow(lkpi_pcpu_addr_, (cpu)) : \
	    zpcpu_get_cpu(lkpi_pcpu_, (cpu));				\
})

/* The caller must not be able to migrate (pinned or in a critical section). */
#define	this_cpu_ptr(ptr)	per_cpu_ptr((ptr), curcpu)
#define	raw_cpu_ptr(ptr)	per_cpu_ptr((ptr), curcpu)

#define	get_cpu_ptr(ptr) ({						\
	critical_enter();						\
	per_cpu_ptr((ptr), curcpu);					\
})

#define	put_cpu_ptr(ptr) do {						\
	(void)(ptr);							\
	critical_exit();						\
} while (0)

#endif /* _LINUXKPI_LINUX_PERCPU_H_ */
