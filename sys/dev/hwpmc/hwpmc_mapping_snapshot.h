/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2003-2008 Joseph Koshy
 * Copyright (c) 2007 The FreeBSD Foundation
 * Copyright (c) 2018 Matthew Macy
 * All rights reserved.
 *
 * Portions of this software were developed by A. Joseph Koshy under
 * sponsorship from the FreeBSD Foundation and Google, Inc.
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

#ifndef _DEV_HWPMC_MAPPING_SNAPSHOT_H_
#define _DEV_HWPMC_MAPPING_SNAPSHOT_H_

static void
pmc_log_process_mappings(struct pmc_owner *po, struct proc *p)
{
	vm_map_t map;
	vm_map_entry_t entry;
	vm_object_t obj, lobj, tobj;
	vm_offset_t last_end;
	vm_offset_t start_addr;
	uint64_t file_offset;
	bool offset_valid, snapshot_stable;
	struct vnode *vp, *last_vp;
	struct vmspace *vm;
	char *fullpath, *freepath;
	u_int last_timestamp, snapshot_retries;

	last_vp = NULL;
	last_end = (vm_offset_t)0;
	snapshot_retries = 0;
	fullpath = freepath = NULL;

	if ((vm = vmspace_acquire_ref(p)) == NULL)
		return;

	map = &vm->vm_map;
	vm_map_lock_read(map);
	VM_MAP_ENTRY_FOREACH(entry, map) {
retry_snapshot_entry:
		if (entry == NULL) {
			PMCDBG2(LOG,OPS,2, "hwpmc: vm_map entry unexpectedly "
			    "NULL! pid=%d vm_map=%p\n", p->p_pid, map);
			break;
		}

		/*
		 * We only care about executable map entries.
		 */
		if ((entry->eflags & MAP_ENTRY_IS_SUB_MAP) != 0 ||
		    (entry->protection & VM_PROT_EXECUTE) == 0 ||
		    entry->object.vm_object == NULL) {
			continue;
		}

		obj = entry->object.vm_object;
		VM_OBJECT_RLOCK(obj);

		/*
		 * Walk the backing_object list to find the base (non-shadowed)
		 * vm_object.
		 */
		file_offset = entry->offset;
		offset_valid = true;
		for (lobj = tobj = obj; tobj != NULL;
		    tobj = tobj->backing_object) {
			if (tobj != obj)
				VM_OBJECT_RLOCK(tobj);
			if (file_offset > UINT64_MAX - tobj->backing_object_offset)
				offset_valid = false;
			else
				file_offset += tobj->backing_object_offset;
			if (lobj != obj)
				VM_OBJECT_RUNLOCK(lobj);
			lobj = tobj;
		}

		/*
		 * At this point lobj is the base vm_object and it is locked.
		 */
		if (lobj == NULL) {
			PMCDBG3(LOG,OPS,2,
			    "hwpmc: lobj unexpectedly NULL! pid=%d "
			    "vm_map=%p vm_obj=%p\n", p->p_pid, map, obj);
			VM_OBJECT_RUNLOCK(obj);
			continue;
		}

		vp = vm_object_vnode(lobj);
		if (vp == NULL) {
			if (lobj != obj)
				VM_OBJECT_RUNLOCK(lobj);
			VM_OBJECT_RUNLOCK(obj);
			continue;
		}

		/*
		 * Skip contiguous regions that point to the same vnode, so we
		 * don't emit redundant legacy MAP-IN directives. Extended logs must
		 * retain each entry's range and offset, even for the same vnode.
		 */
		if ((po->po_flags & PMC_PO_MAP_EXT) == 0 &&
		    entry->start == last_end && vp == last_vp) {
			last_end = entry->end;
			if (lobj != obj)
				VM_OBJECT_RUNLOCK(lobj);
			VM_OBJECT_RUNLOCK(obj);
			continue;
		}

		/*
		 * We don't want to keep the proc's vm_map or this vm_object
		 * locked while we walk the pathname, since vn_fullpath() can
		 * sleep.  However, if we drop the lock, it's possible for
		 * concurrent activity to modify the vm_map list.  To protect
		 * against this, we save the vm_map timestamp before we release
		 * the lock, and check it after we reacquire the lock below.
		 */
		offset_valid = offset_valid && vp->v_type == VREG;
		start_addr = entry->start;
		last_end = entry->end;
		last_timestamp = map->timestamp;
		vm_map_unlock_read(map);

		vref(vp);
		if (lobj != obj)
			VM_OBJECT_RUNLOCK(lobj);
		VM_OBJECT_RUNLOCK(obj);

		freepath = NULL;
		pmc_getfilename(vp, &fullpath, &freepath);

		/*
		 * Publish only while the map is locked and still matches the
		 * snapshot used for this path and geometry.  Like the existing
		 * munmap hook, this log operation does not sleep.
		 */
		vm_map_lock_read(map);
		snapshot_stable = map->timestamp == last_timestamp;
		if (snapshot_stable)
			pmclog_process_map_in_ext(po, p->p_pid, start_addr,
			    offset_valid ? last_end : start_addr, file_offset, fullpath);
		vm_map_unlock_read(map);

		/* Vnode release and path cleanup may sleep; keep them outside the map lock. */
		vrele(vp);
		if (freepath != NULL)
			free(freepath, M_TEMP);

		vm_map_lock_read(map);
		if (!snapshot_stable) {
			/* Revisit a replacement at the same address, but bound churn. */
			last_vp = NULL;
			if (++snapshot_retries <= 3) {
				if (vm_map_lookup_entry(map, start_addr, &entry))
					goto retry_snapshot_entry;
				/* The foreach increment advances past the predecessor. */
				snapshot_retries = 0;
			} else {
				/* Do not silently describe an incomplete mapping snapshot. */
				pmclog_process_dropnotify(po);
				(void)vm_map_lookup_entry(map, last_end - 1, &entry);
				snapshot_retries = 0;
			}
		} else {
			snapshot_retries = 0;
			last_vp = vp;
			if (map->timestamp != last_timestamp) {
				last_vp = NULL;
				(void)vm_map_lookup_entry(map, last_end - 1, &entry);
			}
		}
	}

	vm_map_unlock_read(map);
	vmspace_free(vm);
	return;
}


#endif
