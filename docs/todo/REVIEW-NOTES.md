# Kernel review of four unlanded series (base 09d91cdfb5)

Read-only review. Nothing was built or run. Line numbers refer to each worktree's HEAD at the time of the review.

Note for the picker-up: this review was written before the last commits of each series. The patch
sets in this folder include follow-up commits that appear to answer H1, M1, M2 and Low 3 (rdom
"per-CPU charge stocks", which now carries the reworked drain), M3 (libprocstat "keep FreeBSD's ABI of
procstat_getfiles()"), M4 (coalition "require PRIV_MAXFILES to enlist a member that is not a process"),
Low 1 and 4 to 5 (rdom "E4a-1b review 2"), Low 2 ("correct the ifdesc probe comment"), Low 6 and 7
("record cap_xfer_rights_limit's descriptor before validation") and several test-quality items. Check
each finding against the patches before treating it as open; M5 has no follow-up.

## Landing order and conflicts

Files that more than one series touches:
- UPDATING (coalition, mac-do): both add an entry at line 27. The textual conflict is trivial; keep the entries in date order.
- tools/build/bazel/{amd64,arm64}_generic_kernel_inputs.bzl and sys/dev/mac_capability/BUILD.bazel (coalition, mac-do, and descriptor for BUILD.bazel only): the mac-do hunks (drop identity/channel, add mac_do) and the coalition hunks (drop accounting) touch adjacent lines, so they conflict. The descriptor hunk is at the end of BUILD.bazel and merges cleanly.
- share/man/man4/mac_capability.4 (coalition, descriptor): both edit .Dd at line 23 and the SEE ALSO block at about line 909, so they conflict.
- share/dtrace/mac_capability-denials (coalition, descriptor): different hunks, merges cleanly.
- tests/sys/kern/Makefile (coalition, descriptor): different hunks, merges cleanly.
- rdom does not overlap the others.

Order:
1. mac-do. It repairs the broken Bazel catalogs and adds the check script.
2. coalition-removal. Resolve the catalog, BUILD.bazel and UPDATING conflicts, then rerun kernel-inputs-catalog-check.py.
3. descriptor-tooling. Resolve the man page conflicts.
4. rdom. The E4a-1b commits and the docs can land at any time. Hold S1a (f09a0eedbd) until H1 is fixed and M1 and M2 are decided.

## Findings by severity

### H1 (rdom S1a): a drain can lose a domain reference, so the domain is never freed
- Where: sys/kern/kern_rdom.c:1799, and 1815-1870 (the rel[RDOM_STOCK_SLOTS*8] collection loop).
- Mechanism:
  - The detach drain collects s->rs_detached[] at most 32 entries at a time, and drops rdom_drain_mtx between batches.
  - During that window a put on that CPU can refill the emptied slot i.
  - A second detach drain (another retire, or a fault-injection repair) can then run its IPI handler, which sets rs_detached[i] = rd. That write overwrites an entry the first drain has not yet collected.
- Consequence: that stock_refs count is never released. The domain stays allocated forever, counts in max_per_uid and in its prison's domain count, and keeps nlimited raised.
- When it happens: more than 32 detached slots, i.e. a domain stocked on 9 or more CPUs, combined with two concurrent detach drains. This is ordinary on a large machine.
- Fix:
  - Collect every detached entry while holding the mutex. Detach callers hold no locks, so the drain can malloc((mp_maxid+1)*RDOM_STOCK_SLOTS pointers, M_WAITOK) before it takes the mutex, then release the entries after unlocking.
  - Also have the handler KASSERT(s->rs_detached[i] == NULL).
  - Add a test with more than 8 CPUs and two concurrent retires.

### M1 (rdom S1a): every report and every refusal sends IPIs, under one machine-wide mutex
- Where: kern_rdom.c:930 (RDOM_INFO), 969 (RDOM_NEXT, on every call), 1919 (refusal), and 1825 (all_cpus).
- What happens:
  - Every RDOM_INFO call, and every RDOM_NEXT step, runs smp_rendezvous on each CPU that holds any stock pages, whichever domain those pages belong to.
  - Every refusal interrupts every CPU.
  - All of these are serialized by rdom_drain_mtx.
- Why it matters: a domain running at its limit generates one machine-wide IPI round per refused page. A monitoring loop over N domains costs N rendezvous rounds.
- For comparison, Linux memcg coalesces drains (one drainer at a time, others skip) and keeps statistics reads off the synchronous drain.
- Fix:
  - Build the CPU map from the CPUs whose slots hold a domain under the top. A racing put is the same transient as an in-flight batch, so this keeps the guarantee.
  - Coalesce concurrent drains: when a drain of a covering top is already running, wait for it instead of starting another.
  - Ratelimit refusals: skip the IPI when no stock under the top holds pages, which needs a per-top count.
  - Consider letting RDOM_NEXT flush once per walk rather than once per step.

### M2 (rdom S1a with E4a-1b): stocks make the advisory room test pessimistic
- Where: vm_page.c:4933 (vm_page_alloc_refused) and kern_rdom.c:2028 (rdom_mem_has_room, which reads mem_charged including stocked pages).
- What happens: vm_page_grab_pages (vm_page.c:5475), vm_page_grab_valid_iter and sendfile_short_grab call the room test after an allocation fails. With stocks, a domain within about ncpu*2*stock_mem pages of its limit sees "no room" even when the failure was a shortage of free pages.
- Consequence: a short grab is returned where a retry was due. sendfile returns ENOSPC, execve returns EIO, and grab_valid returns VM_PAGER_AGAIN.
- Exposure today: limits are settable only through the test driver for now, so this is latent.
- Fix:
  - Preferred: have the allocation report why it refused (for example a VM_ALLOC flag or an out-parameter), and drop the after-the-fact room test.
  - Otherwise: subtract the stocked pages in has_room, or drain the stocks before answering "no room".

### M3 (descriptor-tooling): the libprocstat ABI change is not announced, and three new numbers fall in FreeBSD's range
- Where: lib/libprocstat/libprocstat.h:75-93.
- What changed:
  - Nine PS_FST_TYPE_* values move to 128 and up.
  - TIMERFD, JAILDESC and NTSYNC take 17-19.
- Problems:
  - libprocstat.so.1 is not bumped and there is no UPDATING entry. Ports compiled against the old header misreport types at runtime.
  - The commit message says only procstat and fstat consume these values, but third-party programs can include libprocstat.h.
  - 17-19 sit inside FreeBSD's PS_FST range for types that FreeBSD owns (timerfd, jaildesc). That recreates the collision the renumbering was meant to avoid. NTSYNC is a 5BSD type and belongs at 128 or above. (DTYPE_NTSYNC=17 and KF_TYPE_NTSYNC=17 were already like that before this series.)
- Fix:
  - Add an UPDATING entry and a note for the ports rebuild.
  - Check upstream FreeBSD's assignments before claiming 17-19, or defer them.
  - Move NTSYNC to 128 or above.

### M4 (coalition A): removing the member cap leaves held files with no per-user bound
- Where: mac_capability_coalition.c, around coalition_enlist (line 1065).
- The commit's claim that members are "bounded by kern.maxfiles" is a global bound, not a per-user one. Decide the per-user or per-domain bound (rdom `FILES_MAX`, slice S3, or an interim per-user limit) before this lands, and correct the commit message.

### M5 (mac-do): the Bazel producer targets are unverified, and the new check is not wired in
- The commit admits that the producer targets and header closures were never analysed by Bazel.
- kernel-inputs-catalog-check.py does not run from any make or CI target, so the catalogs will drift again.
- Fix: hook the check into an existing check target, or into the Bazel kernel test.

### Low
1. kern_sendfile.c:398 has a code comment that cites an internal owner-question process ("Kubernetes 9"). Upstream would not take that. Replace it with a technical rationale.
2. if_desc.c:147: the comment says close's arg1 is the rights ("as above"), but the probe passes owning (line 554). ifnet-observe already prints owning correctly. Fix the comment.
3. kern_rdom.c:1613: stock_mem has no bound. At kern_rdom.c:1734, 2*batch can overflow a u_int, and ptoa(batch) can be huge. Lowering stock_slots strands the upper slots, which keep their stock_refs and pages until a retire. Fix: bound stock_mem with a SYSCTL_PROC, and do a detach drain when stock_slots is lowered.
4. vm_rdom.c:166: overflow of the u_int rdom_pages tally (SHM_LARGEPAGE) is only KASSERTed. Without INVARIANTS it wraps silently and under-subtracts at destroy. It needs more than 16 TiB, but shm_dotruncate_largepage should refuse before charging.
5. tmpfs_subr.c:705: files created through nfsd are charged to nfsd's domain. rdom.4 should say so.
6. sys_capability.c: cap_xfer_rights_limit records AUDIT_ARG_FD and RIGHTS only after validation, so EINVAL records carry no fd. Move AUDIT_ARG_FD to the top, as ioctls and fcntls do.
7. audit_kevents.h: 43999 is the last number of the 439xx block. Record where the next 5BSD block starts.

### Test quality
- rdom S1a:
  - st1-st4 all have red twins that should fail for the right reason.
  - Missing: eviction (more than 4 domains on one CPU), stock_slots and stock_mem changes, concurrency between stock_off and put, has_room with stocks, and H1.
  - st1's 64-page slack may flake on hosts with many CPUs.
- rdom E4a-1b:
  - p25c/rp25c is a good twin.
  - p23/p24/p26/p27/p28/p30 are positive-only. There is no mutation for "grab_pages does not stop at a refused page", which would hang; it could be twinned with a timeout.
- descriptor-tooling:
  - descriptor_dtrace_test probes_fire races on "sleep 2". Use a readiness handshake.
  - There is no test for the hup or Linux perf probes, and no red twins.
  - The audit tests pair success and failure only partly, and cap_process_failure does not check the op/fd tokens.
- coalition:
  - many_members_fork is a reasonable replacement test.
  - The capsule negative case for "accounting" is good.

## What looks right
- E4a-1b:
  - Owners are assigned at creation under PROC_LOCK.
  - SysV ownership tests the object type, not the sysctl.
  - SHM_LARGEPAGE charges before allocating, uncharges on failure, and does the WAITFAIL sleep outside the charge.
  - The vm_object_rdom_phys_destroy ordering (type set to OBJT_DEAD first) is correct.
  - The grab_pages refusal break also fixes a livelock that already existed in tmpfs at its size limit.
  - The zero_partial forced charge is backed by the swap interlock and an assertion.
  - The sendfile prefix and *sbytes handling is right, and sendfile.2 and rdom.4 agree with it.
- S1a:
  - The exactness argument (slots changed only with interrupts disabled, drained by IPI) is sound.
  - Eviction returns the pages before it drops the count.
  - Reclaim invariants are kept, and quiet/counted failcnt is handled correctly.
  - The cache-line split with malloc_aligned is correct.
- coalition:
  - The removal is clean, and op 11 is retired rather than reused.
  - The jail OSD comment is corrected.
  - The racct comment is fixed, ObsoleteFiles is updated, and the capsule allow-list is narrowed with a test.
- descriptor-tooling:
  - The kernel changes are minimal.
  - kinfo is zeroed by the caller.
  - The Linux pidfd fdinfo matches Linux's format.
  - syscalls.master, init_sysent.c and sysproto.h are consistent.
  - The BSM token cases are right.
- mac-do:
  - MAC_DO is in GENERIC with no default rules.
  - The test adapts to a compiled-in policy versus a module.
  - The documentation examples are accurate: a gid= rule also matches supplementary groups.

