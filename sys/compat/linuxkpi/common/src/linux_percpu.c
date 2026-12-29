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
#include <sys/kernel.h>
#include <sys/malloc.h>
#include <sys/pcpu.h>
#include <sys/smp.h>

#include <vm/uma.h>

#include <linux/percpu.h>

/*
 * Per-CPU memory for LinuxKPI on UMA per-CPU zones.
 *
 * Small path.  An allocation is one item of a UMA_ZONE_PCPU zone, which has a
 * copy of the item for each CPU, UMA_PCPU_ALLOC_SIZE apart.  free_percpu()
 * is given only the handle, so each item starts with a header word, kept in
 * CPU 0's copy, that names the zone and the distance from the item to the
 * data.  The handle is the item's zpcpu pointer plus that distance, so
 * zpcpu_get_cpu() on the handle yields a CPU's data directly.
 *
 * Zones.  The system's pcpu-16, pcpu-32 and pcpu-64 zones serve what fits
 * them; they align to a pointer only.  Above that, and for stricter
 * alignment, there is a private zone per power-of-two size from
 * LKPI_PERCPU_MIN_CLASS to LKPI_PERCPU_MAX_CLASS whose items are aligned to
 * their own size.  The largest class is half a page: UMA_ZONE_PCPU items
 * must fit one page including any redzone a sanitiser adds.
 *
 * Large path.  Anything else (more than LKPI_PERCPU_MAX_CLASS including the
 * header, or aligned more strictly than that) is one malloc(9) block with
 * the copies at a fixed stride, described by a small record.  The handle is
 * the record's address with LKPI_PERCPU_LARGE set.  The block is not placed
 * per NUMA domain, unlike the small path.
 *
 * Either way an allocation costs no per-CPU pointer array.
 */

static MALLOC_DEFINE(M_LKPI_PCPU, "lkpipcpu", "LinuxKPI large per-CPU memory");

#define	LKPI_PERCPU_MIN_CLASS	16
#define	LKPI_PERCPU_MAX_CLASS	(PAGE_SIZE / 2)

/* Header word: (distance from item to data) << 8 | zone index. */
#define	LKPI_PERCPU_HDR_SHIFT	8
#define	LKPI_PERCPU_HDR_ZONE	((1 << LKPI_PERCPU_HDR_SHIFT) - 1)

struct lkpi_percpu_zone {
	uma_zone_t	zone;
	size_t		size;
	size_t		align;		/* guaranteed item alignment */
	bool		private;
	char		name[16];
};

struct lkpi_percpu_large {
	void		*mem;
	size_t		stride;
};

/* Three system zones and one private zone per class; 32 is ample. */
static struct lkpi_percpu_zone lkpi_percpu_zones[32];
static u_int lkpi_percpu_nzones;

static void
lkpi_percpu_add_zone(uma_zone_t zone, size_t size, size_t align)
{
	struct lkpi_percpu_zone *pz;

	MPASS(lkpi_percpu_nzones < nitems(lkpi_percpu_zones));
	pz = &lkpi_percpu_zones[lkpi_percpu_nzones++];
	pz->size = size;
	pz->align = align;
	if (zone != NULL) {
		pz->zone = zone;
		return;
	}
	pz->private = true;
	snprintf(pz->name, sizeof(pz->name), "lkpi-pcpu-%zu", size);
	pz->zone = uma_zcreate(pz->name, size, NULL, NULL, NULL, NULL,
	    align - 1, UMA_ZONE_PCPU);
}

static void
lkpi_percpu_init(void *arg __unused)
{
	size_t size;

	/* Ordered by size, and at equal size the system zone first. */
	lkpi_percpu_add_zone(pcpu_zone_16, 16, sizeof(void *));
	lkpi_percpu_add_zone(pcpu_zone_32, 32, sizeof(void *));
	lkpi_percpu_add_zone(pcpu_zone_64, 64, sizeof(void *));
	for (size = LKPI_PERCPU_MIN_CLASS; size <= LKPI_PERCPU_MAX_CLASS;
	    size <<= 1)
		lkpi_percpu_add_zone(NULL, size, size);
}
/* The pcpu-N zones are created at SI_SUB_COUNTER, SI_ORDER_FIRST. */
SYSINIT(lkpi_percpu, SI_SUB_COUNTER, SI_ORDER_ANY, lkpi_percpu_init, NULL);

static void
lkpi_percpu_uninit(void *arg __unused)
{
	u_int i;

	for (i = 0; i < lkpi_percpu_nzones; i++) {
		if (lkpi_percpu_zones[i].private)
			uma_zdestroy(lkpi_percpu_zones[i].zone);
	}
	lkpi_percpu_nzones = 0;
}
SYSUNINIT(lkpi_percpu, SI_SUB_COUNTER, SI_ORDER_ANY, lkpi_percpu_uninit, NULL);

/*
 * The smallest zone that holds total bytes at the given alignment.  The
 * table is short and allocation is not a fast path, so search it.
 */
static int
lkpi_percpu_find_zone(size_t total, size_t align)
{
	const struct lkpi_percpu_zone *pz;
	int best;
	u_int i;

	best = -1;
	for (i = 0; i < lkpi_percpu_nzones; i++) {
		pz = &lkpi_percpu_zones[i];
		if (pz->size < total || pz->align < align)
			continue;
		if (best == -1 || pz->size < lkpi_percpu_zones[best].size)
			best = i;
	}
	return (best);
}

static void *
lkpi_alloc_percpu_large(size_t size, size_t align)
{
	struct lkpi_percpu_large *large;
	size_t ncpus;

	align = MAX(align, CACHE_LINE_SIZE);
	ncpus = (size_t)mp_maxid + 1;
	if (size > SIZE_MAX - align || roundup2(size, align) > SIZE_MAX / ncpus)
		return (NULL);
	large = malloc(sizeof(*large), M_LKPI_PCPU, M_WAITOK);
	large->stride = roundup2(size, align);
	large->mem = malloc_aligned(large->stride * ncpus, align, M_LKPI_PCPU,
	    M_WAITOK | M_ZERO);
	MPASS(((uintptr_t)large & LKPI_PERCPU_LARGE) == 0);
	return ((void *)((uintptr_t)large | LKPI_PERCPU_LARGE));
}

void *
lkpi_percpu_large_ptr(void *handle, int cpu)
{
	struct lkpi_percpu_large *large;

	MPASS(((uintptr_t)handle & LKPI_PERCPU_LARGE) != 0);
	MPASS(cpu >= 0 && cpu <= mp_maxid);
	large = (void *)((uintptr_t)handle & ~LKPI_PERCPU_LARGE);
	return ((char *)large->mem + large->stride * cpu);
}

/*
 * Returns a handle for per_cpu_ptr(), or NULL for a request that cannot be
 * met (zero size, an alignment that is not a power of two or is larger than
 * a page, a size that overflows).  May sleep.
 */
void *
lkpi_alloc_percpu(size_t size, size_t align)
{
	uintptr_t *hdr;
	void *item, *handle;
	size_t off;
	int idx;

	if (size == 0 || align == 0 || !powerof2(align) || align > PAGE_SIZE)
		return (NULL);

	/* The header word sits directly below the data. */
	off = roundup2(sizeof(*hdr), align);
	idx = size <= LKPI_PERCPU_MAX_CLASS ?
	    lkpi_percpu_find_zone(off + size, align) : -1;
	if (idx == -1)
		return (lkpi_alloc_percpu_large(size, align));

	item = uma_zalloc_pcpu(lkpi_percpu_zones[idx].zone, M_WAITOK | M_ZERO);
	handle = (char *)item + off;
	MPASS(((uintptr_t)handle & LKPI_PERCPU_LARGE) == 0);
	hdr = zpcpu_get_cpu((uintptr_t *)handle - 1, 0);
	*hdr = (off << LKPI_PERCPU_HDR_SHIFT) | idx;
	return (handle);
}

void
lkpi_free_percpu(void *handle)
{
	struct lkpi_percpu_large *large;
	uintptr_t *hdr;
	size_t off;
	u_int idx;

	if (handle == NULL)
		return;
	if (((uintptr_t)handle & LKPI_PERCPU_LARGE) != 0) {
		large = (void *)((uintptr_t)handle & ~LKPI_PERCPU_LARGE);
		free(large->mem, M_LKPI_PCPU);
		free(large, M_LKPI_PCPU);
		return;
	}
	hdr = zpcpu_get_cpu((uintptr_t *)handle - 1, 0);
	off = *hdr >> LKPI_PERCPU_HDR_SHIFT;
	idx = *hdr & LKPI_PERCPU_HDR_ZONE;
	MPASS(idx < lkpi_percpu_nzones);
	MPASS(off >= sizeof(*hdr) && off <= PAGE_SIZE);
	uma_zfree_pcpu(lkpi_percpu_zones[idx].zone, (char *)handle - off);
}
