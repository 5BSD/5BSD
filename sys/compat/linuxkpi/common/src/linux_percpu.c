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
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/pcpu.h>
#include <sys/smp.h>
#include <sys/tree.h>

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
 * the copies at a fixed stride.  The handle is the address of CPU 0's copy
 * in zpcpu form, with no tag bit, so that a handle plus an offset into the
 * object is still recognised; see "Large objects" below for how
 * per_cpu_ptr() finds the stride.  The block is not placed per NUMA domain,
 * unlike the small path.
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

/*
 * Large objects.
 *
 * One malloc(9) block holds the copies "stride" bytes apart, CPU 0's first.
 * The stride is larger than the object, so that the address one past the end
 * of CPU 0's copy still belongs to CPU 0's slot.  The blocks are kept in a
 * tree ordered by address under a spin mutex: per_cpu_ptr() may be called
 * with preemption disabled or from an interrupt thread, where nothing else
 * can be taken, and it finds the block that holds the address it was given.
 *
 * lkpi_percpu_large_lo and lkpi_percpu_large_hi bound the first slots of all
 * blocks that ever existed.  They only ever widen, and each is widened
 * before the allocation that needs it returns its handle, so a reader that
 * has a handle sees bounds that include it whichever order it reads the two
 * in.  An address inside the bounds that is in no block is a small-object
 * handle and is answered as such.
 */
struct lkpi_percpu_large {
	RB_ENTRY(lkpi_percpu_large) link;
	uintptr_t	base;		/* CPU 0's copy */
	size_t		size;		/* of the object */
	size_t		stride;
};

static int
lkpi_percpu_large_cmp(const struct lkpi_percpu_large *a,
    const struct lkpi_percpu_large *b)
{
	return (a->base < b->base ? -1 : a->base > b->base);
}

RB_HEAD(lkpi_percpu_tree, lkpi_percpu_large);
RB_GENERATE_STATIC(lkpi_percpu_tree, lkpi_percpu_large, link,
    lkpi_percpu_large_cmp);

static struct lkpi_percpu_tree lkpi_percpu_larges =
    RB_INITIALIZER(&lkpi_percpu_larges);
static struct mtx lkpi_percpu_large_mtx;
MTX_SYSINIT(lkpi_percpu_large, &lkpi_percpu_large_mtx, "lkpi percpu large",
    MTX_SPIN);

uintptr_t lkpi_percpu_large_lo __read_mostly;
uintptr_t lkpi_percpu_large_hi __read_mostly;

/* The block whose first slot holds addr, or NULL.  Needs the mutex. */
static struct lkpi_percpu_large *
lkpi_percpu_large_find(uintptr_t addr)
{
	struct lkpi_percpu_large *large, *floor;

	floor = NULL;
	large = RB_ROOT(&lkpi_percpu_larges);
	while (large != NULL) {
		if (addr < large->base) {
			large = RB_LEFT(large, link);
		} else {
			floor = large;
			large = RB_RIGHT(large, link);
		}
	}
	if (floor == NULL)
		return (NULL);
	if (addr - floor->base <= floor->size)
		return (floor);
	/*
	 * Inside the block but past CPU 0's copy: the address of some CPU's
	 * copy, or of the padding, was passed where a handle belongs.  There
	 * is no right answer to give, and a wrong one corrupts memory.
	 */
	if (addr - floor->base < floor->stride * ((size_t)mp_maxid + 1))
		panic("per_cpu_ptr: %#jx is not a handle (large object at "
		    "%#jx, size %zu, stride %zu)", (uintmax_t)addr,
		    (uintmax_t)floor->base, floor->size, floor->stride);
	return (NULL);
}

static void *
lkpi_alloc_percpu_large(size_t size, size_t align)
{
	struct lkpi_percpu_large *large;
	size_t ncpus, stride;
	uintptr_t end;

	align = MAX(align, CACHE_LINE_SIZE);
	ncpus = (size_t)mp_maxid + 1;
	if (size > SIZE_MAX - align)
		return (NULL);
	stride = roundup2(size + 1, align);
	if (stride > SIZE_MAX / ncpus)
		return (NULL);
	large = malloc(sizeof(*large), M_LKPI_PCPU, M_WAITOK);
	large->size = size;
	large->stride = stride;
	large->base = (uintptr_t)malloc_aligned(stride * ncpus, align,
	    M_LKPI_PCPU, M_WAITOK | M_ZERO);
	end = large->base + stride;

	mtx_lock_spin(&lkpi_percpu_large_mtx);
	if (lkpi_percpu_large_lo == lkpi_percpu_large_hi) {
		/* The first one.  "hi" last: until then nothing matches. */
		atomic_store_rel_ptr(&lkpi_percpu_large_lo, large->base);
		atomic_store_rel_ptr(&lkpi_percpu_large_hi, end);
	} else {
		if (large->base < lkpi_percpu_large_lo)
			atomic_store_rel_ptr(&lkpi_percpu_large_lo,
			    large->base);
		if (end > lkpi_percpu_large_hi)
			atomic_store_rel_ptr(&lkpi_percpu_large_hi, end);
	}
	RB_INSERT(lkpi_percpu_tree, &lkpi_percpu_larges, large);
	mtx_unlock_spin(&lkpi_percpu_large_mtx);

	return (zpcpu_base_to_offset((void *)large->base));
}

/*
 * per_cpu_ptr() for an address inside the bounds of the large blocks: a
 * large object's handle (plus an offset into the object), or a small
 * object's that happens to lie there.
 */
void *
lkpi_percpu_ptr_slow(uintptr_t addr, int cpu)
{
	struct lkpi_percpu_large *large;
	size_t stride;

	MPASS(cpu >= 0 && cpu <= mp_maxid);
	mtx_lock_spin(&lkpi_percpu_large_mtx);
	large = lkpi_percpu_large_find(addr);
	stride = large != NULL ? large->stride : UMA_PCPU_ALLOC_SIZE;
	mtx_unlock_spin(&lkpi_percpu_large_mtx);
	return ((void *)(addr + stride * cpu));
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
	hdr = zpcpu_get_cpu((uintptr_t *)handle - 1, 0);
	*hdr = (off << LKPI_PERCPU_HDR_SHIFT) | idx;
	return (handle);
}

/* The handle must be the one lkpi_alloc_percpu() returned, with no offset. */
void
lkpi_free_percpu(void *handle)
{
	struct lkpi_percpu_large *large;
	uintptr_t *hdr, addr;
	size_t off;
	u_int idx;

	if (handle == NULL)
		return;
	addr = lkpi_percpu_addr(handle);
	if (addr >= lkpi_percpu_large_lo && addr < lkpi_percpu_large_hi) {
		mtx_lock_spin(&lkpi_percpu_large_mtx);
		large = lkpi_percpu_large_find(addr);
		if (large != NULL) {
			KASSERT(large->base == addr,
			    ("%s: %p is inside a large object, not its handle",
			    __func__, handle));
			RB_REMOVE(lkpi_percpu_tree, &lkpi_percpu_larges,
			    large);
		}
		mtx_unlock_spin(&lkpi_percpu_large_mtx);
		if (large != NULL) {
			free((void *)large->base, M_LKPI_PCPU);
			free(large, M_LKPI_PCPU);
			return;
		}
	}
	hdr = zpcpu_get_cpu((uintptr_t *)handle - 1, 0);
	off = *hdr >> LKPI_PERCPU_HDR_SHIFT;
	idx = *hdr & LKPI_PERCPU_HDR_ZONE;
	MPASS(idx < lkpi_percpu_nzones);
	MPASS(off >= sizeof(*hdr) && off <= PAGE_SIZE);
	uma_zfree_pcpu(lkpi_percpu_zones[idx].zone, (char *)handle - off);
}
