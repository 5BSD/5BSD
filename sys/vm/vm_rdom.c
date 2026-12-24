/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 */

/*
 * Resource domains and the VM system (rdom(4), slice E4a;
 * rdom-e4-memory-vm-integration.md).
 *
 * An object created for anonymous memory is owned by one domain, the owner of
 * the address space that made it (vm_object.vm_rdom, a counted pin).  The
 * owner pays for the resident pages of the object: a page is charged
 * PAGE_SIZE in the domain's counted memory (rdom_mem_add(), every level up to
 * the root, each validated against its limit) when it is kept, and the
 * charge is given back when the page leaves the object or the object dies.
 * Which pages are charged is recorded on the page: PGA_RDOMCHG, an atomic
 * page flag set only here, so no object lock is taken to set or read it
 * where the page is busied.  The object keeps a tally of its marked pages
 * (rdom_pages), which is what is given back in bulk when it dies, and which
 * the domain's counter can be compared with (the test kernel's walk).
 *
 * The rules, for every function below:
 *
 *  - A marked page is in an object with an owner, has charged PAGE_SIZE to
 *    it and is counted once in the object's rdom_pages.
 *  - Only vm_page_rdom_mark() sets the mark (the charge having been made),
 *    only vm_page_rdom_removed() and the bulk end of an object clear it.
 *  - rdom_pages is zero when the object is destroyed.
 *
 * A page whose object has no owner (an address space of a process in no
 * domain, a kernel object, a file) costs one pointer test at each place and
 * nothing else.
 */

#include "opt_rdom.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/rdom.h>
#include <sys/rwlock.h>
#include <sys/sx.h>
#include <sys/syslog.h>

#include <machine/atomic.h>

#include <vm/vm.h>
#include <vm/vm_param.h>
#include <vm/pmap.h>
#include <vm/vm_map.h>
#include <vm/vm_object.h>
#include <vm/vm_page.h>
#include <vm/vm_pager.h>
#include <vm/vm_radix.h>
#include <vm/vm_extern.h>

#ifdef RDOM_FAULT_INJECTION
#include <sys/rdom_faultinj.h>
#endif

static int vm_rdom_add(struct rdom *owner, uint64_t n);

/*
 * Layout (V0): the tally sits in the padding after resident_page_count, the
 * owner is the last field; a page is 88 bytes.  LP64 architectures only.
 */
#ifdef __LP64__
_Static_assert(offsetof(struct vm_object, rdom_pages) ==
    offsetof(struct vm_object, resident_page_count) + sizeof(int),
    "rdom_pages is not in the padding after resident_page_count");
_Static_assert(offsetof(struct vm_object, vm_rdom) + sizeof(void *) ==
    sizeof(struct vm_object), "vm_rdom is not the last field");
_Static_assert(sizeof(struct vm_page) == 88, "struct vm_page size changed");
#endif
_Static_assert(PGA_RDOMCHG == 0x0400 && (PGA_RDOMCHG & (PGA_SWAP_SPACE |
    PGA_SWAP_FREE | PGA_NOSYNC | PGA_QUEUE_STATE_MASK | PGA_WRITEABLE |
    PGA_REFERENCED | PGA_PMAP_PRIV1)) == 0, "PGA_RDOMCHG collides");

/*
 * Give a newly created swap or physical pager object its owner.  The object
 * is private to the caller; `owner` is borrowed (NULL or the root: no owner),
 * the object takes its own pin.  The only physical objects that are owned are
 * the OBJT_PHYS objects of POSIX SHM_LARGEPAGE shared memory: their charge is
 * held in the object's rdom_pages tally without per-page marks.  A System V
 * segment made while kern.ipc.shm_use_phys is set is a physical object with
 * no owner.
 */
void
vm_object_set_rdom(vm_object_t object, struct rdom *owner)
{

	KASSERT(object->vm_rdom == NULL && object->rdom_pages == 0,
	    ("%s: object %p already owned", __func__, object));
	KASSERT(((object->flags & (OBJ_SWAP | OBJ_POPULATE | OBJ_UNMANAGED |
	    OBJ_FICTITIOUS)) == OBJ_SWAP) || (object->type == OBJT_PHYS &&
	    (object->flags & OBJ_POSIXSHM) != 0),
	    ("%s: object %p cannot be owned, flags %#x", __func__, object,
	    object->flags));
	object->vm_rdom = rdom_mem_pin(owner);
}

/*
 * Give a new pager object to the domain of the process that creates it.
 * Read and pin the membership while PROC_LOCK protects p_rdom; a concurrent
 * join can therefore leave the object with the old (ancestor) owner, which
 * is the same transition rule as vmspace ownership.
 */
void
vm_object_set_rdom_current(vm_object_t object)
{
	struct proc *p;
	struct rdom *owner;

	p = curthread->td_proc;
	if (p == NULL || (p->p_flag & P_SYSTEM) != 0) {
		vm_object_set_rdom(object, NULL);
		return;
	}
	PROC_LOCK(p);
	owner = p->p_rdom;
	vm_object_set_rdom(object, owner);
	PROC_UNLOCK(p);
}

/*
 * A charge of `bytes` to the owner of the object that no page carries yet
 * (a POSIX SHM_LARGEPAGE run before its contiguous allocation): refused with
 * an errno at a limit.  The caller either commits it to the tally
 * (vm_object_rdom_phys_commit()) or gives it back with
 * vm_object_rdom_uncharge() when the allocation fails.
 */
int
vm_object_rdom_charge(vm_object_t object, uint64_t bytes)
{

	if (object->vm_rdom == NULL || bytes == 0)
		return (0);
	return (vm_rdom_add(object->vm_rdom, bytes));
}

void
vm_object_rdom_uncharge(vm_object_t object, uint64_t bytes)
{

	/* The red twin of the undo after a failed allocation. */
	if (RDOM_MUT_VM(RDOM_MUT_VM_NO_UNWIND))
		return;
	if (object->vm_rdom != NULL && bytes != 0)
		(void)rdom_mem_sub(object->vm_rdom, bytes);
}

void
vm_object_rdom_phys_commit(vm_object_t object, uint64_t bytes)
{
	u_int pages;

	KASSERT(object->type == OBJT_PHYS,
	    ("%s: object %p is not a physical pager", __func__, object));
	if (object->vm_rdom == NULL || bytes == 0)
		return;
	pages = atop(bytes);
	KASSERT(pages <= UINT_MAX - object->rdom_pages,
	    ("%s: object %p rdom page tally overflow", __func__, object));
	atomic_add_int(&object->rdom_pages, pages);
}

void
vm_object_rdom_phys_destroy(vm_object_t object)
{
	struct rdom *owner;
	u_int pages;

	VM_OBJECT_ASSERT_WLOCKED(object);
	/* phys_pager_dealloc() changes the type before calling the dtor. */
	KASSERT(object->type == OBJT_DEAD,
	    ("%s: object %p is not being destroyed", __func__, object));
	owner = object->vm_rdom;
	pages = object->rdom_pages;
	if (owner == NULL) {
		KASSERT(pages == 0, ("%s: object %p has no owner and %u pages",
		    __func__, object, pages));
		return;
	}
	if (!RDOM_MUT_VM(RDOM_MUT_VM_SUB_SKIPPED) && pages != 0)
		(void)rdom_mem_sub(owner, (uint64_t)pages * PAGE_SIZE);
	object->rdom_pages = 0;
	object->vm_rdom = NULL;
	rdom_mem_unpin(owner);
}

/*
 * The object dies (vm_object_destroy()): nothing is charged any more.  A
 * tally that is not zero is an accounting bug of the VM: with INVARIANTS a
 * panic, otherwise counted as a misuse and given back, so the domain's books
 * are right again whatever happened.
 */
void
vm_object_rdom_destroy(vm_object_t object)
{
	struct rdom *owner;
	u_int left;

	owner = object->vm_rdom;
	if (owner == NULL) {
		KASSERT(object->rdom_pages == 0,
		    ("object %p: %u charged pages, no owner", object,
		    object->rdom_pages));
		return;
	}
	left = object->rdom_pages;
	if (left != 0 && !RDOM_MUT_VM(RDOM_MUT_VM_DETECT_OFF)) {
		if (rdom_mem_misuse_note()) {
			KASSERT(0, ("object %p destroyed with %u charged pages",
			    object, left));
			log(LOG_ERR, "rdom: object %p destroyed with %u charged "
			    "pages: returned\n", object, left);
		}
		(void)rdom_mem_sub(owner, (uint64_t)left * PAGE_SIZE);
		object->rdom_pages = 0;
	} else if (left != 0) {
		/*
		 * The test kernel's mutation: the imbalance is not noticed and
		 * not given back (the books stay wrong); the object is freed
		 * with a clean tally so the zone's own assertion holds.
		 */
		object->rdom_pages = 0;
	}
	object->vm_rdom = NULL;
	rdom_mem_unpin(owner);
}

/*
 * Would the owner chain of the object take one more page now?  An
 * unowned object always would.  Advisory: the charge decides.  Called only
 * where a caller that failed to allocate a page asks again whether to retry
 * (vm_page_grab_valid_iter()), never for the placeholder of a fault.
 */
bool
vm_object_rdom_room(vm_object_t object)
{

	if (__predict_true(object->vm_rdom == NULL))
		return (true);
	return (rdom_mem_has_room(object->vm_rdom, PAGE_SIZE));
}

/*
 * Charge `n` bytes to the owner of the object, refusing at a limit.  The
 * test kernel's mutation turns the limit off.
 */
static int
vm_rdom_add(struct rdom *owner, uint64_t n)
{

	if (RDOM_MUT_VM(RDOM_MUT_VM_NO_LIMIT_CHECK)) {
		rdom_mem_add_force(owner, n);
		return (0);
	}
	return (rdom_mem_add(owner, n));
}

/*
 * Mark the page as charged: the charge for it has been made by the caller.
 * The page is in an owned object, busied (or private) and not marked.
 */
void
vm_page_rdom_mark(vm_page_t m)
{
	vm_object_t object;

	object = m->object;
	KASSERT(object != NULL && object->vm_rdom != NULL,
	    ("%s: page %p is in no owned object", __func__, m));
	KASSERT((m->a.flags & PGA_RDOMCHG) == 0,
	    ("%s: page %p is already marked", __func__, m));
	vm_page_aflag_set(m, PGA_RDOMCHG);
	atomic_add_int(&object->rdom_pages, 1);
}

/*
 * Charge a page of an owned object that is being kept and mark it.  ENOMEM:
 * a limit refused it, nothing is charged or marked.
 */
int
vm_page_rdom_charge_new(vm_page_t m)
{
	int error;

	error = vm_rdom_add(m->object->vm_rdom, PAGE_SIZE);
	if (error != 0)
		return (error);
	vm_page_rdom_mark(m);
	return (0);
}

/*
 * Charge and mark a page that must be kept whatever the limits say: a page
 * that has been brought in already (a fault that read it from swap into the
 * first object, which cannot happen at a limit: limits and swap exclude each
 * other).  The overshoot is counted by the domain (mem_overcommit).
 */
void
vm_page_rdom_force(vm_page_t m)
{

	rdom_mem_add_force(m->object->vm_rdom, PAGE_SIZE);
	vm_page_rdom_mark(m);
}

/*
 * A charged page leaves the object (vm_page_remove_radixdone()), which is
 * write locked, the page busied.  keepcharge: the page goes on into another
 * object of the same owner (a rename, vm_page_rdom_moved() follows), so the
 * mark and the charge stay with the page; otherwise the mark is cleared and
 * the charge given back.
 */
void
vm_page_rdom_removed(vm_page_t m, vm_object_t object, bool keepcharge)
{

	KASSERT(object->vm_rdom != NULL && object->rdom_pages > 0,
	    ("%s: page %p marked in object %p with %u charged pages", __func__,
	    m, object, object->rdom_pages));
	atomic_subtract_int(&object->rdom_pages, 1);
	if (keepcharge)
		return;
	vm_page_aflag_clear(m, PGA_RDOMCHG);
	if (RDOM_MUT_VM(RDOM_MUT_VM_SUB_SKIPPED))
		return;
	(void)rdom_mem_sub(object->vm_rdom, PAGE_SIZE);
}

/*
 * The page that vm_page_rdom_removed(keepcharge) took out of an object is in
 * `to` now: count it there.  Same owner: the domain is not touched.
 */
void
vm_page_rdom_moved(vm_page_t m, vm_object_t to)
{

	KASSERT((m->a.flags & PGA_RDOMCHG) != 0 && to->vm_rdom != NULL,
	    ("%s: page %p is not charged or object %p is not owned", __func__,
	    m, to));
	atomic_add_int(&to->rdom_pages, 1);
}

/*
 * The allocation primitives of an owned object: charge a page before the
 * page is allocated.  true: charged (the caller marks the page, or gives the
 * charge back with vm_page_rdom_unwind()).  false: refused.
 * VM_ALLOC_RDOM_FORCE charges whatever the limits say.
 */
bool
vm_page_rdom_credit(vm_object_t object, int req)
{

	if ((req & VM_ALLOC_RDOM_FORCE) != 0) {
		rdom_mem_add_force(object->vm_rdom, PAGE_SIZE);
		return (true);
	}
	return (vm_rdom_add(object->vm_rdom, PAGE_SIZE) == 0);
}

void
vm_page_rdom_unwind(vm_object_t object)
{

	if (RDOM_MUT_VM(RDOM_MUT_VM_NO_UNWIND))
		return;
	(void)rdom_mem_sub(object->vm_rdom, PAGE_SIZE);
}

/*
 * The end of an object: n of its resident pages were marked and were freed
 * together by vm_object_terminate_pages().  The tally and the domain's
 * counter drop once for all of them.
 */
void
vm_object_rdom_terminated(vm_object_t object, u_int n)
{

	if (n == 0)
		return;
	KASSERT(object->vm_rdom != NULL && object->rdom_pages >= n,
	    ("%s: object %p: %u marked pages freed, %u charged", __func__,
	    object, n, object->rdom_pages));
	atomic_subtract_int(&object->rdom_pages, n);
	if (!RDOM_MUT_VM(RDOM_MUT_VM_SUB_SKIPPED))
		(void)rdom_mem_sub(object->vm_rdom, (uint64_t)n * PAGE_SIZE);
}

/*
 * Charge one page to the owner of the object, refusing at a limit, without a
 * page to mark yet (the first object's page of a rename in a fault, which is
 * marked after the move).  vm_page_rdom_mark() follows.
 */
int
vm_object_rdom_add(vm_object_t object)
{

	return (vm_rdom_add(object->vm_rdom, PAGE_SIZE));
}

/*
 * Wired copies (vm_fault_copy_entry()) allocate pages in a loop, holding
 * locks, and cannot be refused in the middle: the caller charges the bytes of
 * all the pages it is going to copy before it starts (a refusal is ENOMEM for
 * the fork or the mprotect), and each page copied takes its page out of the
 * credit.  What is left is given back.  The owners are the owners of the
 * objects the pages go to, at most RDOM_CREDIT_OWNERS of them for one call.
 */
int
vm_rdom_credit_add(struct vm_rdom_credit *c, struct rdom *owner, uint64_t bytes)
{
	u_int i;
	int error;

	if (owner == NULL || bytes == 0 ||
	    RDOM_MUT_VM(RDOM_MUT_VM_PREFLIGHT_OFF))
		return (0);
	for (i = 0; i < c->n; i++)
		if (c->owner[i] == owner)
			break;
	if (i == c->n) {
		if (c->n == nitems(c->owner))
			return (ENOMEM);
		c->owner[c->n] = owner;
		c->bytes[c->n] = 0;
		c->n++;
	}
	error = vm_rdom_add(owner, bytes);
	if (error != 0)
		return (error);
	c->bytes[i] += bytes;
	return (0);
}

/* Does the credit still hold the charge of a page of `owner`? */
bool
vm_rdom_credit_has(struct vm_rdom_credit *c, struct rdom *owner)
{
	u_int i;

	if (c == NULL)
		return (false);
	for (i = 0; i < c->n; i++)
		if (c->owner[i] == owner && c->bytes[i] >= PAGE_SIZE)
			return (true);
	return (false);
}

/* Take the charge of one page of `owner` out of the credit. */
void
vm_rdom_credit_take(struct vm_rdom_credit *c, struct rdom *owner)
{
	u_int i;

	for (i = 0; i < c->n; i++)
		if (c->owner[i] == owner && c->bytes[i] >= PAGE_SIZE) {
			c->bytes[i] -= PAGE_SIZE;
			return;
		}
	KASSERT(0, ("%s: no credit for owner %p", __func__, owner));
}

/* Give back what the credit still holds. */
void
vm_rdom_credit_release(struct vm_rdom_credit *c)
{
	u_int i;

	for (i = 0; i < c->n; i++) {
		if (c->bytes[i] != 0)
			(void)rdom_mem_sub(c->owner[i], c->bytes[i]);
		c->bytes[i] = 0;
	}
	c->n = 0;
}

/*
 * The number of pages vm_fault_copy_entry() allocates for the entry of `map`
 * and the owner that pays for them: a copy into a new object (a fork, an
 * entry that needs a copy) takes every page of the range; an upgrade in place
 * takes only the pages the object does not have itself.
 */
uint64_t
vm_rdom_copy_pages(vm_map_t map, vm_map_entry_t entry, bool upgrade,
    struct rdom **ownerp)
{
	struct pctrie_iter pages;
	vm_object_t object;
	vm_page_t m;
	vm_pindex_t start, end;
	uint64_t npages;

	npages = atop(entry->end - entry->start);
	object = entry->object.vm_object;
	if (!upgrade || object == NULL ||
	    (entry->eflags & MAP_ENTRY_NEEDS_COPY) != 0) {
		*ownerp = vm_map_owner(map);
		return (npages);
	}
	*ownerp = object->vm_rdom;
	if (object->vm_rdom == NULL)
		return (0);
	start = OFF_TO_IDX(entry->offset);
	end = start + npages;
	VM_OBJECT_RLOCK(object);
	vm_page_iter_limit_init(&pages, object, end);
	VM_RADIX_FOREACH_FROM(m, &pages, start)
		npages--;
	VM_OBJECT_RUNLOCK(object);
	return (npages);
}

/*
 * The vmspace follows its process into a domain (rdom_join(2), jail
 * attach).  The owner of the objects an address space makes is the domain of
 * the process that made it, fixed when the vmspace is made (an exec) and
 * changed here only: the commit of a move (rdom_move_commit()) schedules
 * TDA_RDOMVM on every thread of the process, and the first one to return to
 * user mode takes the pin of the new domain in the vmspace under the map
 * lock.  No lock of the move is held, so no edge from the jail or domain
 * locks to a map lock exists.  Objects made between the commit and the sync
 * belong to the old domain, an ancestor of the new one (a process only
 * deepens), whose books are exact.
 *
 * A vmspace that other processes use (vfork, rfork(RFMEM), Linux CLONE_VM)
 * keeps its owner for as long as it is shared: the other processes did not
 * move.  Whether it is shared is found by looking at the processes, which
 * is slow and happens once per move; a reference count would count the
 * transient holders (ps(1), a debugger) too.
 */
static bool
vm_rdom_vmspace_shared(struct vmspace *vm, struct proc *self)
{
	struct proc *p;
	bool shared;

	shared = false;
	sx_slock(&allproc_lock);
	FOREACH_PROC_IN_SYSTEM(p) {
		if (p == self || p->p_state == PRS_NEW)
			continue;
		shared = atomic_load_ptr(&p->p_vmspace) == vm;
		if (shared)
			break;
	}
	sx_sunlock(&allproc_lock);
	return (shared);
}

static void
ast_rdomvm(struct thread *td, int ast __unused)
{
	struct proc *p;
	struct vmspace *vm;
	struct rdom *old, *rd;

	p = td->td_proc;
	/*
	 * The thread is running in its process: its vmspace cannot be
	 * replaced under it (an exec first stops every other thread, and this
	 * one is not at a place where it can be stopped).
	 */
	vm = p->p_vmspace;
	rd = (struct rdom *)atomic_load_acq_ptr((volatile uintptr_t *)&p->p_rdom);
	if (rd == NULL || vm == NULL || vm == &vmspace0 ||
	    atomic_load_ptr(&vm->vm_rdom) == rd)
		return;
	if (vm_rdom_vmspace_shared(vm, p))
		return;
	old = NULL;
	vm_map_lock(&vm->vm_map);
	if (vm->vm_rdom != rd)
		old = vmspace_set_owner(vm, rd);
	vm_map_unlock(&vm->vm_map);
	rdom_mem_unpin(old);
}

/*
 * The commit of a move of p into a new domain: every thread of p
 * synchronises its vmspace at its next return to user mode.  PROC_LOCK(p).
 */
void
vm_rdom_process_moved(struct proc *p)
{
	struct thread *td;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	FOREACH_THREAD_IN_PROC(p, td) {
		thread_lock(td);
		ast_sched_locked(td, TDA_RDOMVM);
		thread_unlock(td);
	}
}

static void
vm_rdom_init(void *dummy __unused)
{

	ast_register(TDA_RDOMVM, ASTR_ASTF_REQUIRED, 0, ast_rdomvm);
}
SYSINIT(vm_rdom, SI_SUB_KICK_SCHEDULER, SI_ORDER_ANY, vm_rdom_init, NULL);
