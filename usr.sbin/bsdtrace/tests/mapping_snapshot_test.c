/* SPDX-License-Identifier: BSD-2-Clause */
/* Exercise the production map walker with injected pathname lookup races. */
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <sys/types.h>
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define VREG 1
#define M_TEMP 0
#define MAP_ENTRY_IS_SUB_MAP 1
#define VM_PROT_EXECUTE 4
#define PMC_PO_MAP_EXT 1
#define PMCDBG2(...) ((void)0)
#define PMCDBG3(...) ((void)0)
#define VM_OBJECT_RLOCK(o) ((void)(o))
#define VM_OBJECT_RUNLOCK(o) ((void)(o))
#define free(p, type) ((void)(p))
struct vnode { int v_type; char *name; int refs; };
struct vm_object { struct vm_object *backing_object; uint64_t backing_object_offset; struct vnode *vp; };
struct vm_map_entry {
 unsigned eflags, protection; uint64_t start, end, offset;
 struct { struct vm_object *vm_object; } object;
 struct vm_map_entry *next;
};
typedef uint64_t vm_offset_t;
typedef struct vm_object *vm_object_t;
typedef struct vm_map_entry *vm_map_entry_t;
struct vm_map { struct vm_map_entry header; unsigned timestamp; bool locked; };
typedef struct vm_map *vm_map_t;
struct vmspace { struct vm_map vm_map; };
struct proc { int p_pid; struct vmspace *vm; };
struct pmc_owner { unsigned po_flags; };
static struct vmspace space;
static struct vm_map_entry region, region2;
static char name_a[] = "old", name_b[] = "new";
static struct vnode vnode_a = { VREG, name_a, 0 }, vnode_b = { VREG, name_b, 0 };
static struct vm_object object_a = { NULL, 0, &vnode_a }, object_b = { NULL, 0, &vnode_b };
static int mode, lookups, emissions, drops, releases;
static const char *emitted;
static struct vmspace *vmspace_acquire_ref(struct proc *p) { return p->vm; }
static void vmspace_free(struct vmspace *v) { assert(!v->vm_map.locked); }
static void vm_map_lock_read(vm_map_t m) { assert(!m->locked); m->locked = true; }
static void vm_map_unlock_read(vm_map_t m) { assert(m->locked); m->locked = false; }
static vm_map_entry_t vm_map_entry_succ(vm_map_entry_t e) { return e->next; }
#define VM_MAP_ENTRY_FOREACH(e, m) for ((e) = (m)->header.next; (e) != &(m)->header; (e) = vm_map_entry_succ(e))
static int vm_map_lookup_entry(vm_map_t m, vm_offset_t address, vm_map_entry_t *out)
{
 vm_map_entry_t e, previous = &m->header;
 assert(m->locked);
 for (e = m->header.next; e != &m->header; e = e->next) {
  if (address < e->start) break;
  if (address < e->end) { *out = e; return 1; }
  previous = e;
 }
 *out = previous; return 0;
}
static struct vnode *vm_object_vnode(vm_object_t o) { return o->vp; }
static void vref(struct vnode *v) { assert(!space.vm_map.locked); v->refs++; }
static void vrele(struct vnode *v)
{
 assert(!space.vm_map.locked && v->refs > 0); v->refs--; releases++;
 if (mode == 4 && releases == 1) {
  space.vm_map.header.next = &space.vm_map.header;
  space.vm_map.timestamp++;
 }
}
static void pmc_getfilename(struct vnode *v, char **name, char **freepath)
{
 assert(!space.vm_map.locked && v->refs > 0); *name = v->name; *freepath = NULL;
 lookups++;
 if ((mode == 1 && lookups == 1) || ((mode == 3 || mode == 6) && lookups <= 4)) {
  region.object.vm_object = region.object.vm_object == &object_a ? &object_b : &object_a;
  space.vm_map.timestamp++;
 } else if ((mode == 2 || mode == 5) && lookups == 1) {
  space.vm_map.header.next = mode == 5 ? &region2 : &space.vm_map.header;
  space.vm_map.timestamp++;
 }
}
static void pmclog_process_map_in_ext(struct pmc_owner *po, int pid, uint64_t start,
    uint64_t end, uint64_t offset, const char *name)
{
 (void)po; assert(space.vm_map.locked && pid == 42 && offset == 0);
 assert((start == 0x1000 && end == 0x2000) || (start == 0x2000 && end == 0x3000) ||
     (start == 0x3000 && end == 0x4000));
 emissions++; emitted = name;
}
static void pmclog_process_dropnotify(struct pmc_owner *po)
{ (void)po; assert(space.vm_map.locked); drops++; }
#include <dev/hwpmc/hwpmc_mapping_snapshot.h>

int
main(void)
{
 struct proc p = { 42, &space }; struct pmc_owner owner = { PMC_PO_MAP_EXT };
 for (mode = 0; mode <= 8; mode++) {
  memset(&space, 0, sizeof(space)); memset(&region, 0, sizeof(region));
  region.start = 0x1000; region.end = 0x2000; region.protection = VM_PROT_EXECUTE;
  region.object.vm_object = &object_a; region.next = &space.vm_map.header;
  memset(&region2, 0, sizeof(region2));
  region2.start = 0x3000; region2.end = 0x4000; region2.protection = VM_PROT_EXECUTE;
  region2.object.vm_object = &object_b; region2.next = &space.vm_map.header;
  if (mode == 5 || mode == 6 || mode == 7 || mode == 8) region.next = &region2;
  if (mode == 7 || mode == 8) {
   region2.start = 0x2000; region2.end = 0x3000; region2.object.vm_object = &object_a;
  }
  owner.po_flags = mode == 7 ? 0 : PMC_PO_MAP_EXT;
  space.vm_map.header.next = &region;
  lookups = emissions = drops = releases = 0; emitted = NULL;
  pmc_log_process_mappings(&owner, &p);
  assert(vnode_a.refs == 0 && vnode_b.refs == 0 && !space.vm_map.locked);
  if (mode == 0 || mode == 4) assert(emissions == 1 && !strcmp(emitted, "old") && drops == 0);
  if (mode == 1) assert(emissions == 1 && !strcmp(emitted, "new") && lookups == 2 && drops == 0);
  if (mode == 2) assert(emissions == 0 && drops == 0);
  if (mode == 3) assert(emissions == 0 && lookups == 4 && drops == 1);
  if (mode == 5) assert(emissions == 1 && !strcmp(emitted, "new") && lookups == 2 && drops == 0);
  if (mode == 6) assert(emissions == 1 && !strcmp(emitted, "new") && lookups == 5 && drops == 1);
  if (mode == 7) assert(emissions == 1 && lookups == 1 && drops == 0);
  if (mode == 8) assert(emissions == 2 && lookups == 2 && drops == 0);
 }
 puts("Mapping snapshot race checks passed");
 return 0;
}
