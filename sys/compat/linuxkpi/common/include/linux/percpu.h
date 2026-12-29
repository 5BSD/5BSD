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
 * Objects that fit (see linux_percpu.c) come from UMA per-CPU zones and the
 * handle is what uma_zalloc_pcpu(9) returns, displaced past a small header;
 * per_cpu_ptr() is then zpcpu_get_cpu(9), with no memory reference.  Larger
 * objects have a handle with LKPI_PERCPU_LARGE set, and per_cpu_ptr() calls
 * into linux_percpu.c for them.
 */
#define	LKPI_PERCPU_LARGE	((uintptr_t)1)

void	*lkpi_alloc_percpu(size_t size, size_t align);
void	lkpi_free_percpu(void *handle);
void	*lkpi_percpu_large_ptr(void *handle, int cpu);

#define	__alloc_percpu(size, align)					\
	lkpi_alloc_percpu((size), (align))
#define	alloc_percpu(type)						\
	((type *)lkpi_alloc_percpu(sizeof(type), __alignof__(type)))
#define	free_percpu(ptr)						\
	lkpi_free_percpu(__DECONST(void *, (ptr)))

#define	per_cpu_ptr(ptr, cpu) ({					\
	__typeof(ptr) lkpi_pcpu_ = (ptr);				\
	((uintptr_t)lkpi_pcpu_ & LKPI_PERCPU_LARGE) != 0 ?		\
	    (__typeof(ptr))lkpi_percpu_large_ptr(			\
	    __DECONST(void *, lkpi_pcpu_), (cpu)) :			\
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
