# rdom design review: is it doable, and does Linux or Darwin do it this way?

Reviewer: rdom-precedent worker, 2026-12-26. Input: `/usr/obj/5BSD-work/agents/rdom-coverage/DESIGN.md` (owner
accepted D1-D20; S0 is in progress). This is research only: nothing was built or run.

**Sources.** Every claim about Linux or xnu below was read in the source, and each cites path:line:
- Linux tag **v7.4** (commit 87b69755cf), at `src/linux/`
- xnu tag **xnu-12377.121.6** (ac9718fb1a), at `src/xnu/`
- systemd main @7a26ac1a16, at `src/systemd/`
- AOSP lmkd main @767ae2336a, at `src/lmkd/`

All paths are under `/usr/obj/5BSD-work/agents/rdom-precedent/`. 5BSD citations are for `/usr/src` branch `dev` at
09d91cdfb5, the same revision DESIGN.md uses. `src/INDEX.md` lists, topic by topic, the paths in both trees that
the implementation worker needs. **[I]** marks the few statements that come from memory and not from the trees
(history, mostly).

**Licence.** Linux is GPL-2.0, xnu is APSL-2.0, systemd is LGPL-2.1+ and lmkd is Apache-2.0. Not one line of
theirs may enter BSD-2-Clause 5BSD. The excerpts below are short quotations for review. The C sketches are new code
written from the idea, using 5BSD names. Each technique carries a "reimplement from the idea" note naming its file
and function. Constants (64 pages, 2 s, 5 ms) are design facts and may be reused.

---

## 0. Summary (one page)

**Doable? Yes.** Each part of the program has a working counterpart in Linux, in xnu, or in both. A few
mechanisms must change so that we do not repeat failures they already had. Two parts of the design have no
precedent in either kernel; both are flagged below, with a fallback.

**Where the design has strong precedent:**
- **Per-CPU charge stock in front of a hierarchical counter.** Linux `memcg_stock` uses 64 pages
  (`mm/memcontrol.c:2087-2200`, `include/linux/memcontrol.h:356`). xnu has per-CPU ledger "tabs" (`ledger.c:107`,
  `:1068`).
  - xnu settles every CPU **synchronously**, with an IPI and a wait for the ack (`ledger.c:1733-1798`). That is
    direct precedent for our "drain before refusing" (DESIGN 5.2, step 3). Linux's drain is asynchronous and
    best effort (`memcontrol.c:2368-2410`).
- **Throttling CPU at return to user mode.** Linux v7.4 now throttles CFS bandwidth at return to user through
  task_work (`kernel/sched/fair.c:6895-6945`, `:7102-7115`), so a throttled task no longer holds kernel locks.
  - ULE's quota already parks at return to user (kern_rdom_cpu.c:764), so our scheduler shape is where mainline
    Linux ended up.
  - xnu's ledger blocks a thread at its AST for CPU limits (`ledger.c:1825-1975`).
- **memory.high penalty.** Quadratic in the overage, clamped to 2 s, taken at return to user. Precedent:
  `memcontrol.c:2482-2701`, `include/linux/resume_user_mode.h:59`.
- **Charging swap per group, refusing a page-out when the group's swap limit is reached, separate swap.max.**
  Precedent: `mm/swapfile.c:1843`, `memcontrol.c:6021-6060`.
- **Group OOM kill.** Precedent: `oom_kill.c:1033-1046`, `memcontrol.c:2018-2062`.
- **Jetsam-like bands with kill reasons.** Precedent: `bsd/sys/kern_memorystatus.h:47-83`, `:272-287`.
- **PSI with triggers.** Precedent: `kernel/sched/psi.c`.
- **Rolling up dead members into the parent's billing totals.** xnu does it for coalitions
  (`coalition.c:628-665`, `:740-810`).
- **The delegation boundary as CAP_RDOM_LIMIT (D6).** This is exactly cgroup v2's rule (`cgroup-v2.rst:549-557`).

**What must change (details in section 10):**
1. **Domain reclaim and `min`/`low` protection (DESIGN 4.6, 7.3).**
   - Linux works because every memcg has its own LRU per node (`include/linux/memcontrol.h:85-104`). Reclaim walks
     groups, not pages (`vmscan.c:6385-6460`), and it scales protection *proportionally*, not as a yes/no switch
     (`vmscan.c:2600-2655`).
   - FreeBSD has global page queues per NUMA domain. "Skip protected pages in the global scan" has no precedent,
     and the scan can spin over pages it may not take.
   - **Change:** keep the owned-object walk for domain reclaim (FreeBSD's own precedent is
     `vm_swapout_map_deactivate_pages`, vm_swapout.c:234). For protection, use scaling plus a skip budget plus a
     low-retry pass, and measure. Plan per-domain page queues as the real fix (new slice S5b2).
2. **Overcommitted `min`/`low` must not be refused with EINVAL** (DESIGN 7.3). Linux distributes the protection
   proportionally (`page_counter.c:358-451`, `cgroup-v2.rst:1348-1353`). An EINVAL breaks delegation, because the
   tenant cannot see its siblings.
3. **OOM in the charge path needs forward-progress rules** (DESIGN 4.6 step 3, 8.2). Linux's own comment says the
   in-charge OOM kill is safe only because a reaper frees the victim's memory without the victim's help
   (`memcontrol-v1.c:1080-1105`). Add:
   - at most one victim in flight per domain (`oom_kill.c:316-321`)
   - dying members do not loop: they fail fast (`memcontrol.c:2774-2778`, `:2816`)
   - a bounded wait, then refuse
   - an "rdom reaper" (slice S8)
4. **I/O throttling must not sleep at the issue point while holding vnode or buf locks** (DESIGN 6.2).
   - Linux issues metadata and swap I/O as root and charges it back (`block/blk-cgroup.h:232-247`). It delays the
     task at return to user (`blk-cgroup.c:2003-2060`, `resume_user_mode.h:60`).
   - FreeBSD already does the same for softdep (`ffs_softdep.c:13981`, `:13985-14010`).
   - **Change:** charge at issue, sleep at an AST (`TDA_RDOMIO`).
5. **The exactness contract must name its exceptions.** Linux documents that `memory.max` "may go over the limit
   temporarily" (`cgroup-v2.rst:1413-1415`). It force-charges for PF_MEMALLOC, __GFP_NOFAIL and migration
   (`memcontrol.c:2756`, `:2841-2849`, `:5667-5679`). 5BSD already has forced charges (`rdom_mem_add_force`,
   kern_rdom.c:1537). "0 bytes over the limit" (DESIGN 0, 5.2, 15.2) must read: "0 bytes from refusable charges;
   forced charges are counted in `mem_overcommit`."
6. **Stock details** (DESIGN 5.2):
   - several cached domains per CPU, as Linux has 7 (`memcontrol.c:2073-2090`)
   - Linux's "retry the exact amount without a batch" (`:2746`) instead of the batch formula that shrinks near
     the limit
   - the shared counter on its own cache line (`page_counter.h:12-18`)
7. **PSI triggers** (DESIGN 7.4):
   - holders without host authority get windows only in multiples of the 2 s period (`psi.c:1371-1375`)
   - fine windows need a polling worker
   - aggregate with Linux's per-CPU non-idle weighting (`psi.c:110-127`), not "any thread stalled"
8. **Compression (D11).**
   - Linux zswap needs a swap slot for every compressed page (`page_io.c:238` runs after `folio_alloc_swap`,
     `vmscan.c:1386`). On a 2 GB swap host, zswap can therefore hold at most 2 GB of pages.
   - Darwin charges compressed pages at full size to the footprint (`pmap_x86_common.c:1903-1932`).
   - This *strengthens* D11 (a zram-like device first). The zswap tier (9.2b) as designed (slot charged only at
     write-back) has no precedent. It needs its own slot-less index, which is new work.
9. **The OOM daemon (8.4) needs what oomd and lmkd learned:**
   - a post-kill delay of 15 s (`oomd-manager.h:33`)
   - kill only when there is reclaim activity (`oomd-manager.c:596-603`)
   - one kill per round
   - waiting while a kill is pending (`lmkd.cpp:2791`)
   - a per-domain pages-scanned counter
   - kill-and-reap (`lmkd/reaper.cpp:113-125`)
10. **Missing knobs that both Linux and Darwin users depend on:**
    - `RDOM_RECLAIM` (proactive reclaim, `memory.reclaim`, `cgroup-v2.rst:1436`)
    - `SWAP_HIGH`
    - local event counters next to the hierarchical ones (`memory.events.local`)
    - reparenting or a bound for retired domains still pinned by charges (Linux `memcg_reparent_objcgs`,
      memcontrol.c:294)

**Without precedent in either kernel** (keep them, test them hard):
- (a) Synchronous all-CPU drain *with no early refusal ever*. xnu has the synchronous settle, but its limits are
  soft callbacks. Linux allows early refusal.
- (b) Owner-pays tmpfs/shm "creator" charging. Linux charges whoever faults the page first
  (`cgroup-v2.rst:2003-2006`).
- (c) Irrevocable membership.
- (d) SIGBUS as an option on reaching the limit. Linux reclaims and then OOM-kills; Darwin kills.

(c) is a deliberate strength. (b) is defensible. (a) is doable with the xnu technique. (d) is an option, not the
default (D5 is already "kill").

**Owner decisions that change** (section 12): D5 gains rules for the victim in flight and the reaper. D11 is
strengthened. D16 gains "over `high`/soft first" (Darwin HIGHWATER). D19 gains the window rule for unprivileged
triggers. **New D21-D25:** per-domain page queues, reaping, the I/O AST, rctl as a front end, and reparenting
retired domains. **rctl syntax:** accept it as a translating front end in `rdom(8)` and in compat mode, with
explicit errors and notes for every rule it cannot map (section 9).

---

## 1. Memory charging

### 1.1 Linux: page_counter + memcg_stock

**Counter.** `page_counter_try_charge()` walks to the root with `atomic_long_add_return`. A level that ends over
its `max` undoes itself (`page_counter.c:139-197`). The comment admits this costs exactness:

> "Charge speculatively to avoid an expensive CAS. If a bigger charge fails, it might falsely lock out a racing
> smaller charge and send it into reclaim early" (`page_counter.c:150-154`).

`usage` sits alone on a cache line (`include/linux/page_counter.h:12-18`).

**Stock.**
- `struct memcg_stock_pcp` holds up to `NR_MEMCG_STOCK` = 7 (memcg, nr_pages) pairs per CPU, sized to one cache line
  (`memcontrol.c:2073-2090`).
- `consume_stock()` is a local trylock plus a subtract (`:2159-2195`).
- `try_charge_memcg()` order:
  1. stock (`:2725`)
  2. try a 64-page batch, and if it fails, retry with the exact amount (`:2745-2747`)
  3. reclaim (`:2782`)
  4. drain the stocks, once (`:2789-2792`)
  5. retry up to MAX_RECLAIM_RETRIES
  6. memcg OOM (`:2824`)
  7. force or ENOMEM (`:2833-2849`)
- **The drain runs after reclaim, not before.** It is asynchronous: `drain_all_stock()` only queues work on the
  other CPUs (`:2368-2410`), behind a trylocked mutex (`:2373`). Linux can therefore refuse, or OOM-kill, while
  other CPUs still hold pre-charged pages. The early-refusal error is bounded by ncpu × 64 pages.

**Uncharge.** Page frees go straight to the counter, batched per memcg (`uncharge_batch`, `:5497`). Only kernel
memory and sockets refill the stock on free (`:3210`, `:5836`).

**Ownership.**
- A folio keeps its charge on migration (`mem_cgroup_migrate`, `:5696`).
- A replaced folio is force-charged (`:5639-5690`).
- A dead memcg's charges move to the parent through `obj_cgroup` indirection, so dead groups do not pile up
  (`memcg_reparent_objcgs`, `:294-326`; `struct obj_cgroup`, `memcontrol.h:179-189`).

**Kernel memory.**
- Opt-in per cache (`SLAB_ACCOUNT`, `slab.h:201-207`) or per call (`__GFP_ACCOUNT`, `gfp_types.h:137-144`). Users
  are task, signal and mm structures (`kernel/fork.c:853`, `:3166-3185`).
- Byte-granular per-CPU `obj_stock_pcp` (`memcontrol.c:2112-2140`, `:3409`, `:3595-3640`).
- Sockets charge the memcg directly (`mem_cgroup_sk_charge`, `:5804`).

**Statistics.** Per-CPU, flushed every 2 s, or on read once more than 64 × ncpu updates are pending
(`memcontrol.c:735-841`). Only groups on an "updated" list are folded (`kernel/cgroup/rstat.c:129`, `:291`, `:410`).

### 1.2 xnu: ledgers and tabs

**Entries.** A ledger entry is credit, debit, limit, period and flags (`ledger.c:142-161`).
- Limits are **not refusals**. Crossing one sets an AST (`le_check_callback`, `:796-830`), and the callback runs at
  return to user.
- For `phys_footprint` the callback is `task_footprint_exceeded` (`task.c:7406-7480`). It raises EXC_RESOURCE,
  then memorystatus kills if the limit is fatal.
- It first drains the deferred-reclaim ring to make sure the task is really over (`task.c:7451-7462`).

**Hot path.** "Scalable" entries use a per-CPU tab (`ledger.c:95-121`).
- `le_tab_credit` accumulates locally (`:1068-1105`).
- It merges when the projected balance, `balance + delta × ncpu`, would cross a limit or a peak
  (`le_should_settle`, `:840-880`).
- That projection is exactly the "fall back to exact near the limit" idea.
- The tab follows the address space: `ledger_tab_open` at pmap switch (`osfmk/arm/pmap/pmap.c:4797`,
  `x86_64/pmap.c:2719`).
- `ledger_tab_settle` IPIs every CPU whose tab is open on this ledger and **spins until each acknowledges**
  (`ledger.c:1733-1800`).

**What is charged.**
- `phys_footprint` = internal + compressed + iokit + purgeable non-volatile + page tables (`arm/pmap/pmap.c:3305-3313`).
- Compressed pages are charged at PAGE_SIZE (`i386/pmap_x86_common.c:1903-1932`).
- Ledgers are per task, with no hierarchy.
- Coalitions sum live tasks plus a ledger of dead ones (`coalition.c:182-230`, `:628-665`, `:740-810`). This is
  read-time summing, as DESIGN 17.3 already notes.

### 1.3 What it means for rdom (5.2)

Confirmed: a per-CPU stock in front of an exact hierarchical counter, with a synchronous drain before refusal. The
drain has xnu precedent in `ledger_tab_settle`. Our CAS walk (`rdom_mem_charge_chain`, kern_rdom.c:1318-1349) is
*stricter* than Linux's speculative add (no false lockout). Keep it, because it runs only once per batch.

**Changes:**
1. **Retry without a batch, not the shrinking formula** (Linux `:2745-2747`). Try `batch + n`. If any level
   refuses, try `n` alone. Only then drain. It is simpler than `min(B, (max-usage)/(2·ncpu))` and gives the same
   "no early refusal from our own batch".
2. **Several slots per CPU** (Linux 7, `:2076`). One slot (DESIGN `struct rdom_stock { rd; units[] }`) flushes and
   refills on every switch between threads of two domains on one CPU. That is the common container-host case.
3. **Cache-line layout.** Put `mem_charged` alone on a cache line. Today `struct rdom` keeps `mem_limit`,
   `mem_charged`, `mem_committed` and `mem_counted` next to each other (kern_rdom.c:206-210), and each charge does
   two or three atomics per level (`rdom_mem_charge_chain` plus `rdom_mem_counted_commit`, kern_rdom.c:1518).
   Linux pads `usage` (`page_counter.h:12-18`).
4. **Uncharge of pages: straight to the counter, batched per object** (as `vm_object_rdom_terminated`, vm_rdom.c:287,
   already does). Refill the stock on free only for counts (files, sockets).
5. **Retired domains pinned by charges** (an object that outlives its members). Linux reparents (`:294-326`).
   rdom keeps the struct until the last pin (rdom.h:399-411). Add a bound and a stat (`kern.rdom.retired_pinned`),
   and keep reparenting as a later option (D25). The charges are already in every ancestor, so only the struct
   leaks, and billing stays correct.
6. **Kernel objects in bytes (D18):** keep it out of scope. When it comes, Linux's opt-in per zone or per call is
   the model: `UMA_ZONE_RDOM` plus `M_RDOM`/`UMA_RDOM` per call, with a byte stock.

**5BSD code: where it goes.** The hot hook is `vm_rdom_add()` (vm_rdom.c:160-168). It is called by
`vm_page_rdom_credit()` (vm_rdom.c:262), from the allocation primitive (vm_page.c:2192), and by
`vm_page_rdom_charge_new()` (vm_rdom.c:193), from the fault (vm_fault.c:1219, 1991, 2027). New code, written from
the idea (Linux `consume_stock`/`try_charge_memcg`, xnu `le_tab_credit`/`ledger_tab_settle`; reimplement):

```c
/* sys/kern/kern_rdom_stock.c (new) */
#define	RDOM_STOCK_SLOTS	4		/* Linux uses 7 per 64-byte line */
struct rdom_stock {
	struct rdom	*rs_rd[RDOM_STOCK_SLOTS];	/* pinned (rd->charges) */
	uint32_t	 rs_units[RDOM_STOCK_SLOTS];	/* pages pre-charged */
	u_int		 rs_gen;			/* drain generation seen */
	u_int		 rs_flush;			/* remote asked a flush */
} __aligned(CACHE_LINE_SIZE);
DPCPU_DEFINE_STATIC(struct rdom_stock, rdom_mem_stock);

static u_int rdom_stock_batch = 64;		/* kern.rdom.stock.mem */

int
rdom_mem_add(struct rdom *rd, uint64_t n)	/* replaces kern_rdom.c:1525 */
{
	if (rd == NULL || rd == &root_domain)
		return (0);
	if (__predict_true(n == PAGE_SIZE) && rdom_stock_take(rd, 1))
		return (0);			/* no atomic, no shared line */
	return (rdom_mem_add_slow(rd, n));
}

static int
rdom_mem_add_slow(struct rdom *rd, uint64_t n)
{
	uint64_t b = (uint64_t)rdom_stock_batch * PAGE_SIZE;

	/* 1. batch + n: on success the batch goes to this CPU's stock. */
	if (rdom_mem_charge_chain(rd, rdom_mem_top(rd), b + n, NULL) == 0) {
		rdom_mem_counted_commit(rd, rdom_mem_top(rd), b + n);
		rdom_stock_put(rd, b / PAGE_SIZE);	/* may evict a slot */
		return (0);
	}
	/* 2. n alone (Linux memcontrol.c:2745-2747). */
	if (rdom_mem_add_seen(rd, n, NULL) == 0)
		return (0);
	/* 3. Synchronous drain of every stock at or below the refusing
	 * level (xnu ledger.c:1733-1798), then one exact retry. */
	rdom_stock_drain_sync(rd);
	return (rdom_mem_add_seen(rd, n, NULL));	/* ENOMEM: caller reclaims */
}
```

`rdom_stock_drain_sync()`:
- `smp_rendezvous_cpus()` on the CPUs whose `rs_rd[]` holds a descendant of the refusing level; the handler
  uncharges its slots.
- Or set `rs_flush` and IPI, then spin for the ack, as xnu does.

Callers hold a VM object write lock (vm_rdom.c:226 states the lock context). An IPI-and-wait under a sleepable
rwlock is allowed, because rendezvous does not sleep, but it is slow. That is acceptable only in the refusal path.
Run it with interrupts enabled, as xnu asserts (`ledger.c:1743`). The stock is touched only between
`critical_enter()` and `critical_exit()`, so the rendezvous handler sees a consistent slot.

---

## 2. Memory limits: max, high, min/low, swap, reclaim

### 2.1 memory.high

Linux:
- On a successful charge, if any level is over `high`, the task records `memcg_nr_pages_over_high` and is
  flagged for return to user (`memcontrol.c:2870-2908`).
- If more than one batch is pending, it reclaims synchronously right away (`:2917-2921`).
- At return to user (`resume_user_mode.h:59`), `__mem_cgroup_handle_over_high` (`:2618-2705`) does this:
  - reclaims over the worst level (`reclaim_high`, `:2434-2459`, inside `psi_memstall_enter`)
  - computes the penalty `overage² × HZ >> (20+14)`, scaled by this task's share
    `nr_pages / MEMCG_CHARGE_BATCH` (`:2582-2611`), plus the same for `swap.high`
  - clamps it to 2 s (`:2482`, `:2671`)
  - skips the sleep if it is ≤ 10 ms (`:2679`)
  - retries reclaim while reclaim makes progress
  - sleeps killable (`:2701`)
- Docs: "never invokes the OOM killer and under extreme conditions the limit may be breached"
  (`cgroup-v2.rst:1389-1391`). "memory.high is the main mechanism" (`:1952-1955`).

xnu: soft footprint limits produce a simulated crash (EXC_RESOURCE, non-fatal). Processes over their soft limit are
the first jetsam victims under pressure (HIGHWATER, `kern_memorystatus_policy.c:363-367`; `doc/vm/memorystatus_kills.md`).

**rdom 7.1 is confirmed. Add:**
- the task share factor
- the 10 ms floor
- "retry reclaim while it progresses"
- synchronous reclaim when more than one batch is pending
- a killable sleep (the AST runs before TDA_SIG, proc.h:515-520, so the sleep must be `PCATCH`-interruptible by
  SIGKILL)
- `SWAP_HIGH`

5BSD:

```c
/* sys/sys/proc.h, after TDA_RDOMVM (proc.h:516) */
	TDA_RDOMMEM,	/* rdom: reclaim/penalty over MEMORY_HIGH */
	TDA_RDOMIO,	/* rdom: I/O debt sleep (section 5) */
/* struct thread: u_int td_rdom_overhigh; (pages charged while over high) */

/* in rdom_mem_add_slow() after a successful batch: */
	if (__predict_false(rdom_over_high(rd))) {
		curthread->td_rdom_overhigh += rdom_stock_batch;
		ast_sched(curthread, TDA_RDOMMEM);
	}
/* sys/kern/kern_rdom_mem.c (new): ast_rdommem(td, tda) = reclaim (2.4) then
 * pause_sig("rdomhi", penalty) with penalty from rdom_high_delay(); written
 * from the idea of calculate_high_delay(), not its text. */
```

### 2.2 memory.max and the action

Linux: reclaim, then drain, then retry ×N, then group OOM (section 3), then ENOMEM or force (`:2708-2850`).
`memory.max` written below usage reclaims, and `O_NONBLOCK` makes the writer skip the reclaim
(`cgroup-v2.rst:1424-1428`). Darwin: the hard footprint limit kills synchronously on the faulting thread
(PERPROCESSLIMIT, `memorystatus_kills.md`).

**rdom 7.2 / D5 is confirmed.** SIGBUS (REFUSE) has no precedent, but it is useful for sandboxes as an option.
Add `RDOM_POLICY_NONBLOCK` for 11.1's lowering: set the limit, then let members reclaim at their next charge.

### 2.3 min/low protection

Linux:
- `propagate_protected_usage` keeps the children's protected usage at the parent (`page_counter.c:22-48`).
- `effective_protection` scales an overcommitted protection by `protected × parent_effective / siblings_protected`
  (`:358-451`), which the docs describe at `cgroup-v2.rst:1348-1353`.
- Reclaim skips groups under `emin` and, in the first pass, groups under `elow` (`vmscan.c:6420-6437`).
- Above protection it scales the scan by `scan − scan × protection / (usage+1)`, so that protection is not a cliff
  (`vmscan.c:2600-2655`).
- If anything was skipped for `low` and nothing could be reclaimed, it retries with low ignored (`vmscan.c:6838-6843`).
- All of this depends on per-memcg LRU lists (`memcontrol.h:85-104`): protected memory is never even looked at.

xnu: bands are kill priority only. There is no protection.

**rdom 7.3:**
- **Change 1:** no EINVAL for overcommit. Store the setting and compute an effective value with the proportional
  rule (written from the idea). A tenant cannot see its siblings (11.5), so it cannot avoid an EINVAL that depends
  on them.
- **Change 2:** the mechanism. In FreeBSD's global inactive scan, skipping protected pages requeues them
  (vm_pageout.c:1505-1520 is where the object is locked). A queue that is mostly protected burns CPU and can make
  `vm_pageout_mightbe_oom` (vm_pageout.c:1830) vote OOM while unprotected memory exists elsewhere.

```c
/* sys/vm/vm_pageout.c, vm_pageout_scan_inactive(), after the object is locked (~:1520) */
		if (__predict_false(object->vm_rdom != NULL) &&
		    rdom_reclaim_protected(object->vm_rdom, &ss)) {
			ss.rdom_skipped++;	/* counts toward a low-retry pass */
			goto reinsert;
		}
/* rdom_reclaim_protected(): true if usage <= emin; if usage <= elow and the
 * pass is the first; otherwise true with probability protection/usage
 * (Linux's proportional scaling, applied per page because we have no per-domain
 * list).  A per-pass skip budget (e.g. 4 x page_shortage) stops the scan from
 * spinning; when the budget runs out, the pass is a "low retry" (Linux
 * vmscan.c:6838) and ignores low. */
```

  - **Flag (no precedent):** per-page probabilistic protection in a global queue. Gate S5b on a measurement:
    the scan cost, and OOM votes with 90 % of memory protected.
  - The proper fix is per-domain page queues: `struct vm_pagequeue` per (vm_domain, rdom) for owned objects, and
    the page daemon iterating over domains as `shrink_node_memcgs` does. That is a large VM change. New D21 and
    slice S5b2.
- **Effective values:** compute them top-down during the scan (Linux calls `mem_cgroup_calculate_protection`
  inside the walk, `vmscan.c:6420`), not at set time. Cache them per pass.

### 2.4 Domain-local reclaim (DESIGN 4.6)

- Linux: `try_to_free_mem_cgroup_pages` reclaims the group's own LRU in the charging task (direct reclaim).
- FreeBSD has no direct reclaim. Allocators `vm_wait` for the page daemon. The only per-owner reclaim is the RSS
  path, `vm_swapout_map_deactivate_pages` (vm_swapout.c:234-289), which deactivates pages and leaves laundering to
  the daemon.
- The page daemon runs only under host shortage, so a domain at its `max` on an idle host would wait forever.

**rdom 4.6, change:** the domain's reclaim must launder by itself:

```c
/* sys/vm/vm_rdom_reclaim.c (new) */
struct vm_rdom_objs {			/* per domain, in struct rdom */
	struct mtx	 lock;
	TAILQ_HEAD(, vm_object) objs;	/* owned OBJT_SWAP objects */
	vm_object_t	 cursor;	/* round-robin, like Linux's reclaim_iter */
};
/* vm_object: TAILQ_ENTRY(vm_object) rdom_link; added in vm_object_set_rdom()
 * (vm_rdom.c:87) and removed in vm_object_rdom_destroy() (vm_rdom.c:106). */

u_long	vm_rdom_reclaim(struct rdom *rd, u_long target, int flags);
/* No VM lock held on entry (as vm_wait).  For each object from the cursor:
 * VM_OBJECT_WLOCK; for its pages in pindex order:
 *  - skip wired/busy;
 *  - MADV_FREE'd clean pages (PGA_NOSYNC not dirty): free;
 *  - referenced (pmap_ts_referenced > 0 or PGA_REFERENCED): clear, skip once
 *    (a second-chance clock, so hot pages survive);
 *  - clean: vm_page_free after pmap_remove_all;
 *  - dirty anon, swap allowed (SWAP_MAX and host): gather a run and
 *    vm_pageout_flush() (vm_pageout.c:475, exported) with VM_PAGER_PUT_SYNC
 *    when RDOM_RECLAIM_SYNC, else async and wait on the object's paging count.
 * Stop at target; return pages freed.  Called from: the fault path after a
 * refusal (vm_fault drops locks and restarts, as after vm_wait), ast_rdommem,
 * RDOM_RECLAIM (2.5), and rdom_mem_set_limit() with RDOM_POLICY_RECLAIM. */
```

- **Flag:** an object walk does not follow LRU order. The second-chance check reduces the harm. Per-domain queues
  (D21) fix it.
- Reclaim is one at a time per domain: the "reclaiming" flag of DESIGN 4.6. Linux does not serialize; many direct
  reclaimers run at once. Ours avoids herding at the cost of waiting, so charge that wait to PSI memory.

### 2.5 Missing: proactive reclaim and local events

- `memory.reclaim` (`cgroup-v2.rst:1436-1469`) is what user-space "senpai" or TMO agents use to shrink idle
  tenants. Add knob/ioctl `RDOM_RECLAIM {fd, bytes, flags}` → `vm_rdom_reclaim()`, returning EAGAIN if it falls
  short, as Linux does.
- Linux has both hierarchical `memory.events` and `memory.events.local` (`:1499-1550`, `:1548`). The design has
  only hierarchical events. Add local counters to `rdom_res_state` (11.2).
- Event set to mirror: low, high, max, oom, oom_kill, oom_group_kill, sock_throttled (`:1513-1547`).

### 2.6 Swap (DESIGN 4.5, D3)

Linux:
- The swap slot is charged after allocation, in `folio_alloc_swap` (`swapfile.c:1843`).
- `__mem_cgroup_try_charge_swap` charges `memcg->swap`. On failure the folio leaves the swap cache and the page-out
  fails with ENOMEM (`memcontrol.c:6021-6060`, `swapfile.c:1843-1859`).
- The charged group's id is kept **per slot** (`mm/swap_table.h:312-345`), because a slot can outlive its memcg.
- `memsw` (memory+swap) exists only in v1 (`do_memsw_account`, `memcontrol.c:2733-2741`).
- `swap.high` is a "point of no return" throttle (`cgroup-v2.rst:1851-1865`).

**rdom 4.5 is confirmed, with a simpler owner record.** FreeBSD swap blocks hang off the object (`swblk` in the
object's pctrie), and the object's owner is fixed for life (vm_object.c:1826 refuses to collapse across owners).
So no per-slot id is needed:

```c
/* sys/vm/swap_pager.c */
/* swp_pager_meta_build() (:2234), when a new block is stored for object:  */
	if (object->vm_rdom != NULL) {
		if (rdom_swap_add(object->vm_rdom, PAGE_SIZE) != 0)
			return (ENOSPC_RDOM);	/* putpages skips the page; stays resident */
		atomic_add_int(&object->rdom_swpages, 1);
	}
/* every free path with an object in hand: swp_pager_meta_free() (:2439),
 * swp_pager_meta_free_all() (:2505), swap_pager_copy() (:1234) and
 * swp_pager_meta_transfer() (:2360) (same owner by the collapse rule, so a
 * transfer moves the tally, not the charge): rdom_swap_sub(owner, n). */
```

`swp_pager_freeswapspace()` (`:1069`) has no object, so do the uncharge in the callers above, as the
`swp_pager_update_freerange` callers do. The swap charge is a count with a stock, using the same engine.

---

## 3. OOM

### 3.1 Linux

- Badness = RSS + swap entries + page tables, plus `oom_score_adj` scaled to totalpages (`oom_kill.c:199-235`).
- If a selected victim is still dying, selection **aborts** rather than killing a second one, unless the victim is
  `MMF_OOM_SKIP` (`:316-321`).
- An exiting victim gets reserves and the reaper (`:1013-1021`).
- Group kill takes the highest ancestor with `oom.group` up to the OOMing memcg (`memcontrol.c:2018-2062`;
  `oom_kill.c:1033-1046`). Tasks at -1000 are spared (`cgroup-v2.rst:1491-1492`).
- The memcg OOM runs under the global `oom_lock` and rechecks the margin after taking it (`memcontrol.c:1956-1983`).
- The **reaper** unmaps a victim's private anonymous memory from another thread, at most 10 attempts, 2 s after
  the kill (`oom_kill.c:506-623`, `:678-690`).
  - It is what makes the in-charge OOM safe: "in-kernel OOM killer allows for an async victim memory reclaim
    (oom_reaper) and that means that we are not solely relying on the oom victim to make a forward progress"
    (`memcontrol-v1.c:1092-1095`).
  - cgroup v1's `oom_kill_disable` had to defer the sleep to the end of the fault "when all locks are released"
    (`:1084-1091`). This is the lesson of the v1 OOM deadlocks.
- In the charge path, a victim whose mm is already reaped fails fast (`memcontrol.c:2774-2778`), and a dying task
  stops looping after one OOM (`:2816`).

### 3.2 xnu

- One memorystatus thread (`doc/vm/memorystatus.md`, "Threads"). Its note: "we tried to parallelize jetsam to speed
  it up, but this effort was unsuccessful".
- Bands 0-210 (`kern_memorystatus.h:47-83`).
- Policy in `memorystatus_pick_action` (`kern_memorystatus_policy.c:312-415`):
  1. low swap
  2. compressor space
  3. **processes over their soft limit first (HIGHWATER)**
  4. idle exit when below the idle threshold
  5. aggressive jetsam against "false idle" relaunch loops
  6. kill by band, LRU within a band
- Kill reasons: `kern_memorystatus.h:272-287`.
- Lessons in the docs:
  - the band lists sit under the global `proc_list_mlock`, called "bad for scalability" (`memorystatus.md`, "Jetsam Bands")
  - kill-relaunch storms (PROCTHRASHING)
  - no-paging-space kills limited to one process every 5 s
  - sustained-pressure kills pause 500 ms
  - caches are dumped before foreground-band kills (`memorystatus.md`, "Dumping Caches")
- Control requires root or the `com.apple.private.memorystatus` entitlement (`kern_memorystatus.c:9266`).

### 3.3 Changes for rdom (4.6 step 3, 7.2, 8.2, 8.3)

```c
/* in struct rdom */
	struct proc	*rd_oom_victim;	/* in flight, held with PHOLD; NULL if none */
	sbintime_t	 rd_oom_since;
/* rdom_oom_domain(rd, reason):
 *  1. if rd_oom_victim != NULL and it has not exited: do not pick another; if
 *     now - rd_oom_since < kern.rdom.oom.wait (default 1 s) return EAGAIN (the
 *     charger restarts its fault after a pause), else return ENOMEM (refuse:
 *     SIGBUS/ENOMEM/ENOSPC) — never loop forever (Linux memcontrol.c:2816);
 *  2. pick: highest band-adjusted charged size among members, skipping
 *     P_PROTECTED, P_WEXIT, P_SYSTEM; group mode: RDOM_KILL on the topmost
 *     ancestor with OOM_GROUP set up to rd (Linux memcontrol.c:2040-2056);
 *  3. killproc(); record reason; rd_oom_victim = p; queue the reaper (S8).
 * A thread that is itself a victim (P_WEXIT or SIGKILL pending) never enters
 * reclaim or OOM: its charge fails at once (Linux memcontrol.c:2774). */
```

- **rdom reaper** (new D22, slice S8), written from the idea of `oom_reaper`. 2 s after a kill, if the victim has
  not reached `exit1()` → `vmspace_exit()`, a kernel thread does this:
  - takes `vm_map_trylock_read()` on the victim's map
  - for each entry whose object is owned OBJT_SWAP with `ref_count == 1` and not wired: `pmap_remove()` the
    range, then `vm_object_page_remove()` the pages
  - marks the vmspace unstable, so that a later fault by the victim gets SIGKILL semantics
  - stops after 10 tries

  This needs a careful VM review. It is what Linux needed to make OOM-in-charge safe.
- **Host OOM (8.3):**
  - Insert Darwin's step "domains over their `MEMORY_HIGH` (soft) first, in band order" before the band walk.
  - Keep a single OOM thread (Darwin's lesson).
  - Before killing any band ≥ 128, call `EVENTHANDLER_INVOKE(vm_lowmem)` and `uma_reclaim(UMA_RECLAIM_DRAIN_CPU)`
    (Darwin "dump caches").
- **Bands:** keep 0-255 (D16). Darwin uses 0-210 with named levels. Provide named constants
  (`RDOM_BAND_IDLE 0`, `BACKGROUND 32`, `DEFAULT 128`, `CRITICAL 224`).
- **Scalability:** bands live on domains, not on processes, so there is no global per-process band list (Darwin's
  `proc_list_mlock` lesson).

---

## 4. Pressure (PSI) and the user-space OOM daemon

### 4.1 Linux PSI

**Model** (`psi.c:20-130`):
- SOME = some tasks delayed. FULL = delayed tasks and no productive ones.
- With several CPUs: `threads = min(nonidle, ncpu)`. Per-CPU times are weighted by each CPU's non-idle time
  (`:110-127`).

**Cost:**
- Every enqueue, dequeue and switch calls `psi_group_change` for *each ancestor group* (`:791-878`, `:904-1000`).
  `psi_task_switch` stops at the common ancestor (`:932-945`).
- Per-group PSI can be switched off with `cgroup.pressure` = 0 (`cgroup-v2.rst:1066-1072`).
- Averages are computed every 2 s with fixed-point EMA (`:161-164`, `:349-359`).

**Triggers** (`:1330-1420`):
- "some|full threshold window", window ≤ 10 s.
- **Unprivileged triggers only with windows in multiples of 2 s, so no RT polling thread is created** (`:1371-1375`).
- Privileged triggers spawn a poll worker running at window/10 (`:1398-1410`).

### 4.2 Darwin

Darwin uses **levels**, not stall time:
- `vm_pressure_response` (`osfmk/vm/vm_pageout.c:5262-5330`) moves normal → warning → critical on free-page
  thresholds.
- Thrashing comes from separate detectors: compressor decompressions per 10 ms (`vm_compressor.c:2657-2740`) and
  the phantom cache for file refaults.
- The health check combines them (`kern_memorystatus_policy.c:80-135`).

### 4.3 Daemons

**systemd-oomd:**
- Polls every 1 s (`oomd-manager.h:15`).
- Acts when memory "full" avg10 > limit (default 60 %) for 30 s (`:25-26`; `oomd-util.c:105`, `:684`).
- **Only if the target had reclaim activity in the last 30 s** (`oomd-manager.c:596-603`).
- Picks the candidate with the highest pgscan rate (`oomd-util.c:130-145`, `:586-615`).
- Kills one per round, then waits **15 s** because "pressure counters are lagging … kill storm"
  (`oomd-manager.c:578-585`, `oomd-manager.h:33`).
- Swap: kills the biggest swap user at ≥ 90 % swap used (`oomd-manager.h:27`).
- Opt-outs: xattrs `user.oomd_avoid` and `user.oomd_omit` (`oomd-util.c:198-210`).

**lmkd:**
- PSI triggers some 70 ms/1 s and full 700 ms/1 s, then polls at 10-100 ms (`lmkd.cpp:135-170`).
- Thrashing comes from workingset refaults.
- **Skips while a kill is pending** (`lmkd.cpp:2791-2795`).
- Kills with `pidfd_send_signal` and then `process_mrelease` (user-space-triggered reaping, `reaper.cpp:46-125`).

### 4.4 Changes for rdom (7.4, 8.4)

- **7.4 aggregation:** state counts per CPU per domain, plus Linux's non-idle weighting (reimplement from the model
  comment).
  - Q5 (runq timestamp in ULE): `sched_ule_add` (sched_ule.c:2917) and the switch hook (:2350) are the points. A
    `td_rdom_runq_ts` field in `td_rdomcpu` (rdom.h:414+) costs one store.
  - PSI_ENABLE per domain = Linux `cgroup.pressure`. That confirms D19.
- **Trigger rule (D19 addendum):**
  - A trigger from a descriptor without host authority (no CAP_RDOM_LIMIT on an ancestor of the root's child) must
    use a window that is a multiple of `kern.rdom.psi.period_ms` and is evaluated in the period callout.
  - Windows < period need host authority and run a per-domain poll callout at window/10, stopped when idle.
  - One event per window.
- **Counters the daemon needs** (add to 7.9 and 11.2):
  - `mem_scan` (pages scanned by domain or host reclaim in owned objects)
  - `mem_refault` (swap-ins of recently paged-out pages)
  - the PSI totals
- **Daemon policy (8.4), adopt:**
  - poll at 1 s plus kqueue triggers
  - require scan activity
  - one kill per round
  - a post-kill quiet period (default 15 s)
  - skip while a victim is in flight (procdesc + EVFILT_PROC NOTE_EXIT on the victim)
  - opt-out flags per unit
  - `RDOM_KILL` with `RDOM_KILL_REAP` to start the reaper at once (lmkd `process_mrelease`)
  - relaunch-storm detection in switchboard's restart backoff (Darwin PROCTHRASHING)

---

## 5. I/O

### 5.1 Linux

- **blk-throttle** (`io.max`): per group and device. Allowed bytes are computed over 100 ms slices
  (`blk-throttle.c:24`, `:768-830`). Unused allowance is carried over on a config change (`:712-765`). Bios wait on
  a pending timer.
- **Priority inversion:** "In order to avoid priority inversions we sometimes need to issue a bio as if it were
  attached to the root blkg, and then backcharge" for `REQ_META | REQ_SWAP` (`block/blk-cgroup.h:232-247`).
- The accumulated delay is paid at return to user (`blkcg_schedule_throttle`, `blk-cgroup.c:2037-2060`;
  `blkcg_maybe_throttle_current`, `:2003-2035`; `resume_user_mode.h:60`).
- **iocost:** proportional weights on a modeled device-time cost, because "different IO patterns easily lead to
  multiple orders of magnitude variations" in bps/iops (`blk-iocost.c:7-35`).
- **iolatency:** latency targets. Docs: `cgroup-v2.rst:2050-2212`, `:2342`.

### 5.2 xnu

Per-task I/O policy tiers (IOPOL) and an I/O rate ledger callback (`task.c:311-312`). No per-device byte limits.

### 5.3 Changes for rdom (6.1, 6.2)

- **Never sleep at issue while holding fs locks.** Charge tokens at issue (debt allowed). If the bucket is
  negative, set `td_rdom_iodebt` and `ast_sched(td, TDA_RDOMIO)`. Sleep in the AST until the debt is repaid. Two
  cases, matching Linux:
  - Synchronous reads with no fs lock held (physio, kern_physio.c:115) may sleep in place.
  - Metadata (`B_META`-like buffers from UFS: `bp->b_flags` has no meta flag, so use the caller's `BA_METAONLY`/
    `IO_EXT` paths or vnode type VDIR) and swap/pageout (`swp_pager_strategy`) are **charged as debt but never
    delayed**.
- FreeBSD precedent for the same pattern: softdep schedules `TDA_UFS` and does its work in
  `softdep_ast_cleanup_proc` (ffs_softdep.c:13981, :13985-14010).

```c
/* sys/kern/kern_rdom_io.c (new) */
struct rdom_iobucket {			/* per (domain, device, dir) */
	uint64_t	rib_rate_bps, rib_rate_iops, rib_burst;
	int64_t		rib_tokens_b, rib_tokens_io;	/* may go negative = debt */
	sbintime_t	rib_last;
};
void	rdom_io_charge(struct thread *td, struct rdom *rd, dev_t dev,
	    int dir, size_t bytes, int flags);	/* RDOM_IO_NODELAY for meta/swap */
static void ast_rdomio(struct thread *td, int tda);	/* sleeps the debt off */
/* Call sites: next to racct_add_buf() in vfs_bio.c (:2211, :2284, :2388),
 * vfs_cluster.c (:251, :313), physio (kern_physio.c:115), vnode fault
 * (vm_fault.c:2155), ZFS zfs_racct.c (:31-58).  GEOM tag for stats only:
 * bio owner at g_io_request (geom_io.c:502). */
```

- Weights (6.3, D8): iocost shows that bps/iops-based weights do not work across devices. If GEOM weights come,
  they need a cost model (seek or random base cost plus size cost). Keep D8 "no weights in v1".

---

## 6. CPU

### 6.1 Linux CFS bandwidth

- Global runtime per group, refilled by a timer up to `quota + burst` (`fair.c:6789-6804`).
- Per-CPU `cfs_rq` takes a 5 ms slice (`:131`, `:6813-6838`).
- A slack timer returns unused runtime above 1 ms after 5 ms (`:7485-7590`).
- An exhausted `cfs_rq` adds a task_work that throttles each task **at return to user**
  (`throttle_cfs_rq_work`, `:6895-6940`; `task_throttle_setup_work`, `:7102-7115`; `throttle_cfs_rq`, `:7151-7200`).
- [I] The known problems were:
  - throttling inside the kernel while holding locks, which is now solved by the user-return throttle
  - quota stranded in per-CPU slices on many-CPU hosts, which the slack timer addresses
  - bursty workloads throttled despite a low average, which `cpu.max.burst` addresses
- `cpu.weight` 1-10000 is implemented by hierarchical scheduling entities (`cgroup-v2.rst:1184-1213`).
- `cpu.idle` (`:1280`).

### 6.2 xnu

- **CPU limits:** a ledger entry with REFILL and BLOCK. The thread blocks in `ledger_ast` until the refill
  (`ledger.c:774-793`, `:1940-1975`, blocking at `:1953`). The same shape as our park.
- **Group fairness:** the Clutch scheduler. Thread groups have their own runqueues inside each QoS bucket. Groups
  are picked by an interactivity score and decayed CPU use, explicitly "a variation of the FreeBSD ULE scheduler"
  at the thread-group level (`doc/scheduler/sched_clutch_edge.md:66-91`).

### 6.3 For rdom

- ULE quota (5.5) is confirmed. It already parks at user return and returns unused credit (kern_rdom_cpu.c:393-436).
- Add burst as designed. Raise the nest limit (D20).
- D7 (weighted bandwidth controller first) stays: it reuses E2 and has no scheduler rewrite risk.
- xnu Clutch shows that a hierarchical group level fits **inside a ULE-like scheduler** (D7 option b). Note it as
  the precedent for a later "ULE group runqueue" slice, which is less of a rewrite than CFS.
- **Watch the slice stranding:** per-thread credit (rdc_draw_lvl `cap`) × many threads on many CPUs can strand
  quota exactly as CFS slices did. Measure the credit size against quota/ncpu, and shrink credit near exhaustion
  (as xnu's settle projection does).

---

## 7. Counts

- **Linux pids:** an atomic add per level, then compare and undo, returning EAGAIN (`pids.c:166-198`).
  - It counts tasks, which includes threads.
  - **Migration charges unconditionally**, so `pids.current > pids.max` is allowed (`pids.c:200-230`;
    `cgroup-v2.rst:2497-2500`).
  - Events: max and forkfail, both local and hierarchical (`pids.c:243-275`).
- **rdom 3.2:** PIDS_MAX plus THREADS_MAX is finer than Linux, which is fine.
  - Refusing join/attach with EAGAIN is stricter than Linux. Keep it, because membership is irrevocable and a
    refused join keeps the invariant. Document the difference.
  - No stock for pids, as designed.
- **Files:** Linux has no fd-count controller. Kernel objects are charged in bytes instead, through
  caches created with `SLAB_ACCOUNT` (for example `kernel/fork.c:853`, `:3166-3185`; `fs/` was not fetched). FILES_MAX by file object is an rdom addition.
  It is cheap and needed because `kern.maxfiles` is global. Keep it.

---

## 8. Delegation and API

- **cgroup v2:**
  - "the delegatee shouldn't be allowed to write" its own resource files (`cgroup-v2.rst:549-557`)
  - containment: no moving processes in or out of the delegated subtree (`:572-632`)
  - `nsdelegate` (`:187`)
  - `cgroup.events` populated/frozen, with inotify notifications (`:421-440`, `:955`)
  - `cgroup.max.descendants`/`max.depth` (`:967-974`)
  - "Organize Once and Control": migration is expensive and charges do not move (`:617-632`, `:1994-2006`)
- **xnu:** `memorystatus_control` requires root or an entitlement (`kern_memorystatus.c:9227-9270`).
- **rdom 11.5:**
  - CAP_RDOM_LIMIT is exactly cgroup v2's rule, done with capabilities.
  - Irrevocable membership is stronger containment than v2's write-access rule.
  - EVFILT_RDOM `NOTE_RDOM_EMPTY` matches `populated`. Add `NOTE_RDOM_FROZEN` when FREEZE lands.
  - DOMAINS_MAX matches `max.descendants`. Add a depth limit (`DEPTH_MAX`) for nested tenants.
- **PSI trigger privilege** (section 4.4) is the one place where Linux needed a separate privilege check. Mirror it
  with "host authority".

---

## 9. rctl syntax as a front end

**Question:** should rdom accept `subject:subject-id:resource:action=amount[/per]` (rctl.8:97-162; rc.d/rctl feeds
`/etc/rctl.conf` to `rctl -a`) as a front end?

**Recommendation: yes.** Make it a translator in user space (`rdom(8) rctl-import` and `rctl -a` in compat mode,
DESIGN 10.4), with three outcomes per rule: *mapped*, *mapped with a semantic note*, *refused with a reason*. Do not
put a second parser in the kernel: compat mode (10.4) receives the already-parsed `struct rctl_rule`
(kern_rctl.c:1157) and only needs the mapping table.

| rctl rule | rdom | Outcome |
|---|---|---|
| `jail:J:maxproc:deny=N` | PIDS_MAX=N on J's own domain | **1:1** |
| `jail:J:nthr:deny=N`, `pseudoterminals`, `nmsgq`, `msgqqueued`, `msgqsize`, `nsem`, `nshm`, `memorylocked`, `coredumpsize` | the matching count or bytes knob | **1:1** |
| `jail:J:memoryuse:deny=N` | MEMORY_MAX=N, OOM_ACTION=REFUSE | **note**: exact charged anon/tmpfs/shm vs sampled RSS that includes file pages (vm_swapout.c:367-381) |
| `jail:J:memoryuse:sigkill=N` | MEMORY_MAX=N, OOM_ACTION=KILL, GROUP=0 | **note**: rctl signals the offending process; rdom kills the largest member. Offer `--group` to get GROUP=1 (DESIGN 10.3 maps to GROUP=1; the front end should default to the rctl meaning) |
| `jail:J:memoryuse:sig<other>=N`, `log`, `devctl` | MEMORY_HIGH=N + event → devd (`system=RDOM`) | **note**: becomes a notification at the threshold, not a signal; signal delivery needs switchboard policy |
| `jail:J:pcpu:deny=P` | CPU_BANDWIDTH quota = P/100 × period (default period 100 ms) | **note**: exact per period vs sampled decaying %; P > 100 means several CPUs and maps the same way |
| `jail:J:cputime:sigxcpu=S` | CPU_TOTAL_MAX=S, action SIGXCPU | **note**: rdom sends the signal to the group |
| `jail:J:wallclock:sigkill=S` | DEADLINE | **1:1** in effect |
| `jail:J:readbps:throttle=R` (and writebps/iops) | IO_MAX with "any device" | **note**: token bucket vs decaying average; enforced at the return-to-user AST |
| `jail:J:swapuse:deny=N` | SWAP_MAX=N | **note**: slots used vs reservation (swap_pager.c:308-421) |
| `jail:J:openfiles:deny=N` | FILES_MAX=N | **note**: open file objects vs fd-table size |
| `jail:J:vmemoryuse`, `datasize`, `stacksize`, `nsemop`, `shmsize` | none (stays rctl) | **refused for rdom**, rule kept in rctl (`shmsize` is covered by memory; say so) |
| any `…/process` per-modifier | none | **refused**: needs one domain per process (rdomexec); suggest rlimits or `rdomexec -f` |
| `user:U:…`, `loginclass:C:…` | per-user/per-class domains (D12) | **refused before D12** with "needs login.conf rdom-path (D12)"; after D12, maps to the domain `users/%u` or `classes/%c` |
| `process:PID:…` | the process's domain only if it is alone in it | **refused** unless `--create` (make a domain and move PID: irrevocable, so ask) |
| `jail:J` where J has no **own** domain (inherited binding, kern_jail.c:2427) | — | **refused** with "jail J shares its parent's domain; set rdom.key in jail.conf". Compat mode leaves the rule to rctl |
| `jail:J` not running yet (rctl keeps rules by name) | applied when J is created | jail(8) applies pending rules after `rdom_prison_bind` |
| `deny` on cputime/wallclock/io | rctl itself rejects it (rctl.8:202-210) | same error |

**Error and warning format** (stable, machine-readable, one line per rule; libxo for JSON). The tool exits 0 if
every rule was mapped or noted, 2 if any was refused (refused rules stay in rctl):

```
rdom: rctl.conf:12: jail:www:memoryuse:deny=4G: mapped (note: rdom charges anonymous, tmpfs and shm memory exactly; rctl sampled RSS including file pages)
rdom: rctl.conf:13: jail:www:vmemoryuse:deny=8G: not mapped (address-space limit; kept as an rctl rule)
rdom: rctl.conf:14: user:alice:maxproc:deny=200: not mapped (per-user domains need login.conf rdom-path, D12)
```

**Work saved:**
- Existing `/etc/rctl.conf` files, jail.conf `exec.prestart` rctl lines, Bastille/iocage templates and ocijail's
  `rss_rule` (patch-ocijail_resource.h:36) keep working while the enforcement moves to rdom.
- Users learn one syntax.
- Tools that run `rctl -a` need no change in R1-R2.
- The cost is one mapping table, shared by `rdom(8)` and compat mode (`sys/kern/rdom_rctl_map.c`, data only), plus
  tests per row.

**Precedent:** neither Linux nor Darwin translates old limit syntaxes. systemd translates its own unit properties
to cgroup files (MemoryMax=, CPUQuota= as a percentage). Its `CPUQuota=` percentage form is the model for `pcpu`.

New decision D24: accept the rctl syntax as a translating front end, never as a second enforcement path.

---

## 10. Concrete edits to DESIGN.md

| Section | Edit |
|---|---|
| Header | Replace each [I] in 5.1, 7.1, 7.3, 7.4, 8.3, 9.1, 12 with the citations from this review (Linux v7.4, xnu-12377.121.6) |
| 0 / 5.2 / 15.2 | "never an overshoot": add "for refusable charges; forced charges (rdom_mem_add_force) are counted in mem_overcommit, as Linux documents for memory.max (cgroup-v2.rst:1413-1415)". 15.2 asserts `peak ≤ L + overcommit_bytes`, with overcommit 0 in the test workload |
| 5.1 Linux | Correct: the drain comes **after** reclaim and is asynchronous (memcontrol.c:2782-2792, 2368-2410). Uncharge of pages does not refill the stock (only kernel memory and sockets, :3210, :5836). The stock has 7 slots per CPU (:2076) |
| 5.1 Darwin | Correct: ledgers have per-CPU tabs with synchronous IPI settle (ledger.c:107, 1068, 1733-1798). Limits are callbacks at AST (796-830), not refusals |
| 5.2 | Use the 1.3 sketch: several slots, batch-then-exact retry, the xnu-style synchronous drain, the counter on its own cache line, page uncharge straight to the counter |
| 4.3 tmpfs row | Correct the Linux note: Linux charges to the cgroup that *instantiates* the page, not deterministically (cgroup-v2.rst:1994-2006). "Creator" is our own choice; mark it "no precedent, deliberate" |
| 4.5 | Add the swap charge sketch (2.6): charge in swp_pager_meta_build, uncharge in the object-holding free paths, transfer within the owner at meta_transfer/copy; add SWAP_HIGH |
| 4.6 | Replace with 2.4: own laundering (vm_pageout_flush), a second-chance object walk, a round-robin cursor, one reclaimer per domain with PSI time, the OOM forward-progress rules of 3.3 |
| 4.7 | Add "a dying member's charge fails at once" and the victim-in-flight wait |
| 6.1/6.2 | Throttle by debt plus TDA_RDOMIO; meta/swap NODELAY (Linux blk-cgroup.h:232-247; FreeBSD TDA_UFS precedent) |
| 7.1 | Add the task-share factor, the 10 ms floor, retry while progressing, synchronous reclaim above one batch, killable sleep, SWAP_HIGH |
| 7.2 | Add RDOM_POLICY_NONBLOCK; OOM_GROUP takes the topmost ancestor with the flag up to the OOMing domain |
| 7.3 | Remove the EINVAL; use proportional effective protection; the mechanism is the skip budget plus probabilistic scaling plus a low-retry pass; flag "no precedent" and add D21 (per-domain queues) |
| 7.4 | Linux non-idle weighting; trigger window rule; poll callout for fine windows; counters mem_scan and mem_refault |
| 7.8 | RDOM_KILL flag RDOM_KILL_REAP |
| 7.9/11.2 | Add local event counters, mem_scan, mem_refault, retired_pinned |
| 7.11 | sysctls `kern.rdom.oom.wait`, `kern.rdom.oom.reap_delay_ms`, `kern.rdom.psi.min_window_unpriv` |
| 8.3 | Insert "domains over MEMORY_HIGH first" (Darwin HIGHWATER); a single OOM thread; vm_lowmem plus uma drain before band ≥ 128 kills; named band constants |
| 8.4 | Add the oomd/lmkd rules (4.4) |
| 9.1 | Correct: zswap needs a swap slot per page (page_io.c:238 after folio_alloc_swap); compressed bytes are charged to memory and checked against zswap.max (memcontrol.c:6297-6360); the pool is capped at max_pool_percent 20 % with a 90 % accept threshold (zswap.c:113-118); Darwin counts compressed pages at full size in the footprint (pmap_x86_common.c:1903-1932); zero-filled pages are not stored (page_io.c:226) |
| 9.2(b) | Mark "slot charged only at write-back" as **no precedent**: it needs a slot-less compressed index, which is new work; on this host zswap-with-slots is capped at 2 GB |
| 9.3/D11 | Strengthened: zram-like first; add zero-page elision in swap_pager_putpages (cheap, Linux precedent) |
| 10.3 | `memoryuse:sigkill` → GROUP=0 by default in the translator (rctl signals one process) |
| 11.1 | Add knobs 16 SWAP_HIGH, 17 RECLAIM (an op), 32 DEPTH_MAX; flags NONBLOCK, RECLAIM |
| 11.3 | `NOTE_RDOM_FROZEN` later |
| 11.5 | Cite cgroup-v2.rst:549-557 (confirmed); trigger privilege rule |
| 12 table | Darwin CPU weight: "Clutch thread-group scheduling (no weights)"; Darwin memory high: "soft footprint limit = EXC_RESOURCE + first jetsam victim"; Linux files: "kmem bytes, opt-in SLAB_ACCOUNT" |
| 17 | Add the alternative "per-domain page queues (Linux lruvec)" as the long-term protection mechanism (D21) |
| 18 | Q5 answered (2.4/4.4); new Q9: reaper safety in FreeBSD's VM (map lock order vs exit1) |
| 19 | D21-D25 (section 12) |
| 20 (not published) | — |

### Edits to the slice plan (DESIGN 16)

| Slice | Change |
|---|---|
| S1a | Use the 1.3 stock design. Its review point is "drain protocol" with the xnu settle as the reference. Add a cache-line split of `struct rdom` counters and a benchmark of the slot count (1 vs 4) on the alternating-domain switch case |
| S2b | Add the zero-page elision (optional) and SWAP_HIGH |
| S2c | Split into **S2c1** reclaim (object list, laundering, NONBLOCK and RECLAIM ops) and **S2c2** OOM action (victim in flight, fail-fast for the dying, group-ancestor rule, RDOM_KILL). The reaper is **S8a**, but S2e (the flip) must not ship with KILL as the default until S8a exists **or** the bounded wait-then-refuse is proven by a test where the victim blocks in the kernel |
| S5a | Add the trigger privilege rule, poll callout, mem_scan/mem_refault |
| S5b | Gate on a scan-cost measurement; add **S5b2** per-domain page queues (owner D21), post-v1 |
| S6a | Debt plus TDA_RDOMIO, meta/swap NODELAY; review "no sleep with vnode lock held" with WITNESS |
| S7 | Shares the rctl mapping table with `rdom(8) rctl-import` (D24) |
| S8 | **S8a** reaper (VM review), **S8b** host OOM bands with HIGH-first, **S8c** switchboard daemon with oomd/lmkd rules |
| S9 | zram-like GEOM device only; the zswap tier waits for a slot-less index design |

---

## 11. Known failures elsewhere and how the design avoids them

| Failure (where) | Design status after this review |
|---|---|
| memcg OOM deadlock: v1 OOM waited inside the charge path holding fs/mm locks (memcontrol-v1.c:1084-1091) | reclaim and OOM run with no VM lock (4.6 already); victim in flight, fail-fast for the dying, bounded wait, reaper (3.3) |
| a dying victim's charge loops forever (memcontrol.c:2774-2778, 2816) | dying members fail at once |
| killing a second victim while the first is still exiting (oom_kill.c:316-321) | rd_oom_victim |
| zombie (dead) memcgs pinned by page charges (memcontrol.c:294-326) | bound + stat, reparenting later (D25) |
| CFS throttling in kernel mode, lock holders throttled (fixed by fair.c:6895-7115) | ULE parks at user return (already) |
| CFS quota stranding across many CPUs (fair.c:7485-7590 slack) | measure credit size vs quota/ncpu (6.3) |
| memory.high made too lenient or too harsh (delay clamp, 10 ms floor, task share; memcontrol.c:2582-2701) | adopted (7.1) |
| protection as a cliff (vmscan.c:2610-2640 comment) | proportional scaling (7.3) |
| overcommitted protection (page_counter.c:358-451) | proportional, no EINVAL |
| PSI: unprivileged triggers spawned RT poll threads (psi.c:1371-1375) | window rule (4.4) |
| oomd kill storms from lagging averages (oomd-manager.c:578-585) | quiet period, one kill per round |
| killing without reclaim activity does not help (oomd-manager.c:596-603) | require mem_scan activity |
| jetsam global band lock (memorystatus.md) | bands on domains |
| jetsam false-idle relaunch storms (memorystatus_kills.md) | switchboard restart backoff + storm detection |
| parallel jetsam failed (memorystatus.md) | single OOM thread |
| cgroup v1: several hierarchies, memsw | not copied (DESIGN 12, confirmed: memsw only under do_memsw_account) |
| I/O priority inversion with metadata/swap (blk-cgroup.h:232-247) | NODELAY + debt (5.3) |
| zram: memory charged to nobody, static size | documented as host memory (D11) |
| zswap capacity bound by swap size | stated (9.1 edit) |

---

## 12. Owner decisions that change

- **D3** (swap model): unchanged. Add SWAP_HIGH (Linux `memory.swap.high`) as a knob, default unlimited.
- **D5** (action at max): unchanged default (reclaim then kill). It now includes victim-in-flight, fail-fast for
  the dying, and bounded wait-then-refuse. KILL becomes the default at S2e only if S8a (reaper) is in **or** the
  blocked-victim test passes.
- **D11** (compression): strengthened. zram-like first. The zswap tier needs a slot-less index (new work, no
  precedent) or accepts a 2 GB cap on this host.
- **D16** (bands): add the HIGH-first step (Darwin HIGHWATER) and named constants.
- **D19** (PSI): add the window rule for triggers without host authority.
- **New D21:** per-domain page queues (Linux lruvec model) as the long-term mechanism for protection and domain
  reclaim. v1 ships the object walk and the skip budget. *Recommended: yes, after S5b is measured.*
- **New D22:** an rdom reaper (from the idea of Linux oom_reaper / process_mrelease). *Recommended: yes (S8a).*
- **New D23:** I/O limits enforced by debt at a return-to-user AST, never by sleeping at issue with fs locks held;
  metadata and swap I/O are never delayed. *Recommended: yes.*
- **New D24:** rctl rule syntax accepted as a translating front end (rdom(8) and compat mode), with explicit
  per-rule outcomes. *Recommended: yes.*
- **New D25:** retired domains held by charges: bound + stat now, reparenting (Linux objcg model) later.
  *Recommended: bound now.*
- **D7, D8, D12, D18:** confirmed. Clutch (xnu) is noted as the precedent for a later ULE group level.

---

## 13. Decisions grounded in our code

Added 12-26 at the owner's request. **Settled by the owner:** tmpfs/shm are charged to the creator in v1. That fits
dev's per-object owner:
- `vm_object.rdom_pages` and `vm_object.vm_rdom` (vm_object.h:117, :181)
- the page carries only the flag `PGA_RDOMCHG` (vm_page.h:395)

Per-page ownership waits for D21.

Two worktrees were read:
- `/usr/src` dev at 09d91cdfb5
- the rdom-impl worktree `/usr/obj/5BSD-work/agents/rdom-impl/src` at 50f70be83b: E4a-1b rebased on dev, five
  commits 36518a06b0..50f70be83b; it adds `vm_object_set_rdom_current`, `vm_object_rdom_charge/uncharge` and
  `vm_object_rdom_phys_*` to vm_object.h:437-442

"Cost" uses one scale. S < 300 lines, M 300-1000, L 1000-2500, XL > 2500 or a redesign of a core VM structure.
Each estimate includes tests (the RED twin plus ATF plus a guest script, per RULES.md).

A fact several decisions depend on: `struct vm_page` is asserted at 88 bytes (vm_rdom.c:75). On amd64 its fields
add up to 84 bytes (vm_page.h:217-249, with `struct md_page` from amd64/include/pmap.h:306-310 at 24 bytes and
`vm_page_bits_t` uint8_t), so **4 bytes of tail padding** are free. This is computed from the field sizes, not
compiled. A 32-bit per-page field would fit on amd64 without growing the page array, but not on every
architecture or page size (vm_page.h:196-205).

### 13.1 D21: per-domain page queues

**What exists:**
- A page's queue is computed from its physical NUMA domain and its 8-bit `a.queue` index:
  `_vm_page_pagequeue()` returns `&vm_pagequeue_domain(m)->vmd_pagequeues[queue]` (vm_page.c:3768-3779).
- Queue operations run without the object lock, through batch queues (vm_page.c:3826-4100).
- Pages are dequeued lazily (PGA_DEQUEUE), so a page can still sit in a queue after it has left its object.
- The page daemon scans per vm_domain (vm_pageout.c:1171, :1425).
- Linux: a `struct lruvec` per memcg per node (memcontrol.h:85-104). Reclaim iterates groups
  (vmscan.c:6385-6460).

**Options:**

| Option | What changes | Per-page state | Hot path | Risk | Cost |
|---|---|---|---|---|---|
| (a) Skip in the global scan (section 2.3 of this review) | vm_pageout_scan_inactive/active: one test after the object lock (vm_pageout.c:~1520) + `rdom_reclaim_protected()` | none | one pointer test per scanned page of an owned object | scan spinning; early OOM votes (Private R-P3) unless budgeted | **S** |
| (b) Per-domain queue sets, derived from the object owner | `struct vm_pagequeue` sets per (vm_domain, rdom); `_vm_page_pagequeue()` becomes "owner's set or the domain's"; page daemon iterates sets | none, **but** the queue must be known after the page leaves its object (lazy dequeue), so the owner must be readable without `m->object`: practically a per-page index | a lookup per queue op (enqueue, requeue, dequeue: frequent) | races between rename/free and lazy dequeue; every batch-queue path; memory per set (PQ_COUNT × ndomains × cacheline) | **XL** |
| (c) Per-domain queue sets with a per-page set index in the amd64 padding | as (b), plus `uint32_t m->rdq` set at enqueue | 4 bytes (amd64 only; elsewhere the page grows) | as (b) | as (b), plus portability | **XL** |
| (d) Owned-object list + second-chance walk (section 2.4) for domain reclaim; (a) for host protection | per-domain object list (vm_object TAILQ link) | none | list insert/remove at object create/destroy only | not LRU-ordered | **M** (already in S2c1) |

**Recommendation:** ship (d) + (a) in v1, and gate (a) on the scan-cost test of S5b. Keep (b)/(c) as D21 only if
the measurement fails: protected memory above roughly half of RAM, or tenants with large hot working sets that the
object walk evicts. Per-page first-toucher ownership belongs with (c), because only (c) adds a per-page field. If
D21 is ever done, put the owner and the queue set in the same 4 bytes.

### 13.2 D22: the rdom reaper

**What exists:**
- `vm_pageout_oom` walks allproc and calls `killproc` (vm_pageout.c:1954-2094). There is no reaping.
- A killed process frees memory only when it reaches `exit1` → `vmspace_exit`.
- FreeBSD already has a BSD-licensed pattern for touching another process's map from a daemon:
  `vm_swapout_map_deactivate_pages()` (vm_swapout.c:234-289): `vm_map_trylock_read`, then per object
  `VM_OBJECT_TRYRLOCK`, then deactivate.
- Linux `__oom_reap_task_mm` (oom_kill.c:506-545) zaps only private anonymous VMAs, from the far end of the
  address space, and gives up after 10 tries (`:595-623`).

**Options:**

| Option | What changes | Per-object/page state | Hot path | Risk | Cost |
|---|---|---|---|---|---|
| (a) Bounded wait, then refuse (section 3.3) | `rd_oom_victim`, `rd_oom_since` in struct rdom; one check in the domain OOM path | none | none (OOM path only) | a blocked victim keeps its memory; chargers get SIGBUS/ENOMEM after the wait | **S** |
| (b) Reaper thread modelled on vm_swapout.c:234 | new `vm_rdom_reap(struct proc *)`: trylock the map read-locked; for each entry whose object is owned OBJT_SWAP, `ref_count == 1`, not wired, not a submap: object wlock, `pmap_remove()` the entry's range, `vm_object_page_remove()`, then the swap blocks (`swap_pager_freespace`); mark the vmspace (new flag) so a later fault by the victim fails | one vmspace flag | none | **races with the victim's own fault** (victim refaults zero-fill: harmless because it is dying and SIGKILL is pending, but must never return to user mode: check P_WEXIT/SIGKILL in the fault path when the flag is set); COW-shared objects skipped; shm/tmpfs not reaped (owned by the creator, by design) | **M** (~400 lines + VM review + WITNESS run) |
| (c) User-triggered reap (`RDOM_KILL_REAP`, lmkd's process_mrelease) | (b), plus an ioctl flag | same | none | same as (b) | (b) + **S** |

**Recommendation:** do (a) in S2c2 (it is required before KILL becomes the default). Do (b)+(c) in S8a. The
reaper does not make memory accounting harder: reaped pages leave owned objects through the existing
`vm_page_rdom_removed()` path (vm_rdom.c:226).

### 13.3 D23: I/O limits by debt at a return-to-user AST

**What exists:**
- racct already counts I/O at issue (`racct_add_buf`: vfs_bio.c:2211, :2284, :2388; vfs_cluster.c:251, :313;
  physio kern_physio.c:115; vm_fault.c:2155; zfs_racct.c:31-58).
- racct already throttles at an AST: `racct_proc_throttle()` → `ast_sched_locked(td, TDA_RACCT)`
  (kern_racct.c:1012-1037, AST registered at :1311).
- softdep defers its work to `TDA_UFS` (ffs_softdep.c:13981-14010).
- Linux: `blkcg_schedule_throttle` and `blkcg_maybe_throttle_current` (blk-cgroup.c:2003-2060).

**Options:**

| Option | What changes | State | Hot path | Risk | Cost |
|---|---|---|---|---|---|
| (a) Sleep at issue (DESIGN 6.2 as written) | bucket check at each racct site | bucket per (domain, dev) | one atomic per bucket level per I/O | sleeping while holding vnode/buf locks stalls other tenants | M |
| (b) Debt + `TDA_RDOMIO` | the same sites charge (debt allowed), set `td->td_rdom_iodebt`, `ast_sched(td, TDA_RDOMIO)`; `ast_rdomio()` sleeps until the bucket is non-negative; kernel threads (bufdaemon, syncer, ZFS txg) charge the buffer's owner and never sleep | bucket per (domain, dev); one `uint64_t` in struct thread; a buf owner (`b_rdom`) only for delayed writes (later, 6.4) | as (a) | delayed writes attributed to the flusher until `b_rdom` exists (same as racct today, DESIGN 2.1 #22) | **M** |
| (c) Reuse racct's throttle | none new | — | — | sampled semantics, global lock (P4) | rejected |

**Recommendation:** (b). It costs the same as (a) and never sleeps holding a lock. "Device" in v1 is the mount's provider or
pool, plus an "any device" bucket. That is enough for the rctl front end (D24) and for poudriere and agent
staging datasets.

### 13.4 D24: rctl syntax as a front end

**What exists:**
- rctl(8) sends the rule string to the kernel. The parser is `rctl_string_to_rule()` (kern_rctl.c:1157); the
  syntax is in rctl.8:97-162.
- rc.d/rctl pipes `/etc/rctl.conf` to `rctl -a` (libexec/rc/rc.d/rctl).
- The jail binding that compat mode needs is `rdom_prison_bind` (kern_jail.c:2427-2428).

**Options:**

| Option | What changes | Cost |
|---|---|---|
| (a) Translator in user space only (`rdom(8) rctl-import`, dry-run by default) | a small parser + the mapping table of section 9 + messages | **S** |
| (b) (a) + kernel compat mode (DESIGN 10.4) | hook in the rctl rule-add path: for a jail rule on a jail with its own domain, set the knob and mark the rule `RCTL_RULE_DELEGATED`; `rctl_enforce` skips delegated rules; remember `rd_compat_value` | **M** (it touches rctl's locking: rules are added under `rctl_lock`; the knob set takes `rdom_lock`, so define the order rctl → rdom) |
| (c) A second kernel parser in rdom | — | rejected (two grammars) |

**Recommendation:** (a) in S1c (it needs only the knobs that exist at the time and reports the rest as "not yet
supported"). (b) in S7, sharing one mapping table, `sys/kern/rdom_rctl_map.c`, data only, also compiled into
rdom(8).

### 13.5 D25: retired domains held by charges

**What exists:**
- A retired domain stays allocated while `RDOM_REFS` is non-zero, and that includes `charges`
  (kern_rdom.c:228-231).
- Every owned object holds a pin (vm_rdom.c:87-97).
- A domain keeps its creator's quota until it is freed: `chgrdomcnt(..., -1)` runs only at free
  (kern_rdom.c:494-503).
- **So the bound already exists.** Pinned retired domains count against `kern.rdom.max` (16384),
  `max_per_uid` (1024) and `max_per_prison` (256) (kern_rdom.c:264-266). A tenant that leaks pinned domains
  exhausts its own quota, not the host's.
- Linux reparents a dead memcg's objcg and LRU to the parent (memcontrol.c:294-326).

**Options:**

| Option | What changes | Risk | Cost |
|---|---|---|---|
| (a) Stat only: `kern.rdom.retired_pinned` and the pinned bytes in `RDOM_INFO2` | a counter | none | **S** |
| (b) Reparent | needs the owned-object list (13.1 d). For each object: wlock, swap `vm_rdom` to the parent's pin, move the object's `rdom_pages` from the child's `mem_counted` to the parent's (`mem_committed` already includes them, rdom.h:366-368 conservation rule), unpin the child | lock order (object lock, then a domain's object-list lock, under rdom_lock?); a concurrent charge on the object while its owner changes (needs the object wlock, which every charge site holds: vm_rdom.c:226 states the locks); a billing record must be emitted before the move | **M** after S2c1 |

**Recommendation:** (a) now. (b) only if the retired-pinned stat shows real accumulation (long-lived shm/tmpfs of
dead tenants). Owner-pays-forever is also the honest billing answer: the creator keeps paying until the object
dies.

### 13.6 D3 (changed): swap accounting, plus SWAP_HIGH

**What exists:**
- Swap blocks hang off the object: `swp_pager_meta_build()` runs under the object wlock (swap_pager.c:2234-2245)
  and is called from:
  - reserve :1206
  - putpages :1695
  - transfer :2389, :2415
- Every free path collects blocks into a `struct page_range` with the object in hand:
  - reserve :1209-1212
  - `swap_pager_unswapped` :1416
  - putpages :1698-1770
  - swapoff :1948-2103
  - transfer :2401-2428
  - meta_free :2466-2480
  - free_all :2505-2514
- The owner is fixed per object, and collapse refuses across owners (vm_object.c:1826).
- The exclusion to be removed is in swap_pager.c:2765-2811 and kern_rdom.c:1751-1898.
- Linux needs a per-slot memcg id (swap_table.h:312-345) because it charges pages, not objects.

**Options:**

| Option | What changes | State | Hot path | Risk | Cost |
|---|---|---|---|---|---|
| (a) Per-object swap tally (recommended) | new `u_int rdom_swpages` in vm_object (beside `rdom_pages`; check the padding assert at vm_rdom.c:70-74); charge at the two building calls that store a new block for an owned object; uncharge in the free paths through a `struct page_range` field `nowned` (count blocks of owned objects as they are added in `swp_pager_update_freerange`, uncharge `range->owner` in `swp_pager_freeswapspace` callers); transfer moves the tally only | one counter per object | one stock take per page-out (page-out is already a slow path) | a missed free path leaks a swap charge → add the tally to the test kernel's walk (`rdom_faultinj_mem_repair` style) and to the object-destroy assertion (vm_rdom.c:106-138 pattern) | **M** |
| (b) Per-slot owner id (Linux) | a 16- or 32-bit owner per swap block in `swblk` or the blist | 2-4 bytes per slot | same | cross-object moves are rare here, so this buys nothing | M-L, rejected |
| (c) Keep the exclusion | none | — | — | no limits on this host | rejected (D3 stands) |

**SWAP_HIGH:** one more field in the swap counter, plus the penalty term in `ast_rdommem` (section 2.1). Cost
**S**.

**Recommendation:** (a) + SWAP_HIGH in S2b. The swapoff page-in (`swp_pager_force_pagein`) must use a forced
charge for domains at their limit. That is counted in `mem_overcommit` and documented in swapon.8 and rdom.4.

### 13.7 D5 (changed): action at the limit, with forward progress

**What exists:**
- A refused fault becomes SIGBUS BUS_OOMERR (vm_fault.c:297-329). Wired pre-charges fail with ENOMEM
  (vm_rdom.c:312-344). 1b's tmpfs/shm return ENOSPC (rdom-impl 138712a250, 0312006b7b).
- There is no member list, only the `members` count (kern_rdom.c:204).
- Per-process size is `vm_pageout_oom_pagecount()`, a map walk (vm_pageout.c:1920).

**Options for victim selection:**

| Option | What changes | Cost |
|---|---|---|
| (a) allproc walk filtered by `p->p_rdom` within the subtree (as vm_pageout_oom already walks allproc, vm_pageout.c:2001), size = sum of `rdom_pages` of owned objects in its map (a variant of `vm_pageout_oom_pagecount`) | none per process | **S-M**; O(nprocs) per domain OOM, acceptable (OOM is rare; Linux scans the group's tasks too) |
| (b) Per-domain member list (needed by RDOM_KILL anyway, DESIGN 7.8) | a `LIST_ENTRY` in struct proc, under a per-domain lock, maintained at fork/exit/join | **M**; also serves group kill and freeze |

**Recommendation:**
- (b), because RDOM_KILL needs it anyway and it keeps the kill atomic with fork through the "killing" flag.
- Add victim-in-flight, fail-fast for the dying, and bounded wait-then-refuse (13.2 a). Cost **S**.
- The default KILL+GROUP for containers at S2e stays as decided, conditional on 13.2 (a) being in and tested with
  a victim blocked in the kernel.
- REFUSE keeps today's code paths unchanged.

### 13.8 D11 (changed): compression

**What exists:**
- md(4) has `MD_COMPRESS`, but it only collapses sectors made of one repeated byte (dev/md/md.c:713-730). It is
  not real compression.
- The kernel has zstd (sys/contrib/zstd, used by geom_uzip for read-only decompression,
  sys/geom/uzip/g_uzip_zstd.c). LZ4 exists only inside the ZFS module (contrib/openzfs/module/zfs/lz4_zfs.c).
- [I] FreeBSD documentation warns against swapping onto a ZFS zvol under memory pressure (deadlock), so "zvol
  with compression=lz4 as swap" is not a fix.
- Linux zram: a compressed RAM block device with no memcg charge (drivers/block/zram). zswap needs a slot per page
  (page_io.c:238).
- Darwin charges compressed pages at full size (pmap_x86_common.c:1903-1932).

**Options:**

| Option | What changes | Accounting | Cost |
|---|---|---|---|
| (a) Zero-page elision in the swap pager | `swap_pager_putpages`: a zero-filled page gets a slot marked "zero" in its swblk and no I/O; swap-in zero-fills (Linux zeromap, page_io.c:226-236) | the slot is still charged (honest: it can be written later) | **S-M** (a flag in swblk metadata; touches getpages/putpages) |
| (b) GEOM class "gzram": a compressed RAM disk usable as swap | new geom class: a fixed sector map, a UMA-backed pool, zstd (fast level) from sys/contrib/zstd, a pool cap, a stat; `swapon /dev/gzram0` | pool is host memory (documented); domains pay swap slots as on any device | **M-L** (~1500 lines, its own tests; no VM change) |
| (c) zswap-like tier in the pager with a slot-less index | new compressed index per object, LRU write-back, per-domain zswap counter | compressed bytes charged to memory | **XL**, no precedent for the slot-less part |

**Recommendation:** (a) then (b) in S9. (c) only with new evidence. On this host, (b) sized at 4-8 GB with a
2-4× ratio is the relief the owner asked for. It works for builds with no rdom at all, which also makes it a good
upstream candidate.

### 13.9 D16 (changed): OOM bands

**What exists:**
- `vm_pageout_oom` picks the biggest process, skipping P_PROTECTED/P_SYSTEM/P_WEXIT (vm_pageout.c:1954-2094).
- `procctl(PROC_SPROTECT)` is what switchboard uses (usr.sbin/switchboard/oom_protect.c).
- `RDOM_KNOB_OOM_BAND` does not exist yet.

**Options:**

| Option | What changes | Cost |
|---|---|---|
| (a) Domain band only: `uint8_t oom_band` in struct rdom (inherited minimum over the chain at read time); `vm_pageout_oom` compares (band, over-HIGH, size) instead of size | **S**: one comparison function in the existing allproc loop; the chain walk is bounded by depth |
| (b) (a) + per-process band (`procctl(PROC_RDOM_OOM_BAND)`, `p_oom_band` in struct proc) | **S-M**: a new procctl, a proc field, fork inheritance |
| (c) Darwin-style band lists | **M+**, and Darwin calls its global list lock bad for scalability | rejected |

**Recommendation:** (a) in S8b, with the HIGH-first step and named constants. (b) only when a user needs ordering
within one domain. switchboard units each get their own domain, so (a) covers them.

### 13.10 D19 (changed): PSI

**What exists:**
- `cpu_throttled_ns` for quota domains (rdom.h:136).
- ULE hook points: `sched_ule_add` (sched_ule.c:2917), `sched_ule_switch` (:2332, rdom hook at :2350),
  `sched_ule_sleep` (:2496), `sched_ule_wakeup` (:2517).
- Memory stall points:
  - `vm_wait_domain`/`vm_wait_doms` (vm_page.c:3584-3660)
  - the swap-in sleep "swread" (swap_pager.c:1542)
  - domain reclaim (new)
  - the high penalty (new)
- I/O stall points: `bwait`/`biowait`, and the D23 AST.
- There is no runq timestamp. Q5: it needs a field in the thread's rdom state (rdom.h:414+).

**Options:**

| Option | What changes | Hot path | Cost |
|---|---|---|---|
| (a) Cumulative stall counters only: per-domain leaf `counter(9)` for memstall_ns, iowait_ns, runqwait_ns, plus nonidle_ns; the 2 s callout computes rates; triggers compare a rate over the window | stamp/close at the stall points and runq enqueue/switch-in, only for threads in PSI-enabled domains | one timestamp + one per-CPU add per stall edge | **M** |
| (b) Full Linux model: per-CPU per-domain task-state counts, SOME/FULL time accumulated at every state change, walked over ancestors with PSI enabled | every enqueue/dequeue/switch of a thread in a PSI-enabled domain, × ancestors | **L** (and the scheduler review) |

**Recommendation:** (a) first. It gives the daemon what oomd actually reads (memory pressure plus scan activity)
and what lmkd needs (stall rate over a window), and the trigger window rule falls out naturally (evaluated in the
period callout). Move to (b) only if "full" semantics prove necessary. (a) can report an approximate SOME as
stall_ns / (nonidle_ns × min(nthreads, ncpu)).

### 13.11 Summary of grounded costs

| Decision | Recommended now | Cost | Slice |
|---|---|---|---|
| tmpfs/shm (decided) | creator pays, per object | done in 1b | S2a |
| D21 | object walk + budgeted skip; queues only if the measurement fails | M + S (XL deferred) | S2c1, S5b |
| D22 | bounded wait now, reaper later | S, then M | S2c2, S8a |
| D23 | debt + TDA_RDOMIO | M | S6a |
| D24 | user-space translator, then compat mode | S, then M | S1c, S7 |
| D25 | stat (the bound already exists) | S | S4 |
| D3 | per-object swap tally + SWAP_HIGH | M + S | S2b |
| D5 | member list + forward-progress rules | M + S | S2c2 |
| D11 | zero-page elision, then a gzram GEOM class | S-M, then M-L | S9 |
| D16 | domain band in vm_pageout_oom | S | S8b |
| D19 | cumulative stall counters | M | S5a |

---

## 15. Edge cases and cohesion

Added 12-26 at the owner's request: read DESIGN.md and this review together as one design. The 5BSD citations are
for dev at 09d91cdfb5 unless marked "impl". "impl" means the rdom-impl worktree, including its S1a working note
`/usr/obj/5BSD-work/agents/rdom-impl/tmp/S1a-design.txt`.

### 15.1 Consistency check: contradictions and the fix for each

| # | Where | Contradiction | Fix (edit) |
|---|---|---|---|
| C1 | DESIGN 5.2, REVIEW 1.3, impl S1a note | Batch size. DESIGN shrinks the batch near the limit; REVIEW proposes "batch, then exact"; S1a does both (shrinking batch, then retry with batch 0, then a two-round drain guarded by `stock_off`/`stock_gen`). Slot count: REVIEW says several per CPU, S1a says one per resource | **S1a's protocol is canonical** (it is the strictest and is already specified). DESIGN 5.2 points to it. Slots: one per resource in S1a, plus a benchmark of the alternating-domain switch case; several slots only if that benchmark loses more than 2 % (5.6 budget) |
| C2 | DESIGN 7.3 vs REVIEW 2.3 / section 13 | EINVAL on overcommitted `min` | Removed (accepted): proportional effective protection |
| C3 | DESIGN 10.3 vs REVIEW 9 | `memoryuse:sigkill` maps to GROUP=1 vs GROUP=0 | GROUP=0 in both the translator and kernel compat mode (it is rctl's meaning); `--group` and the native knob give GROUP=1 |
| C4 | DESIGN 7.8 vs 11.5 / D6 | RDOM_KILL needs CONFIGURE "or a new CAP_RDOM_SIGNAL" vs "one right only" | CONFIGURE on the domain or an ancestor; **no** CAP_RDOM_SIGNAL. Delete the alternative in 7.8 |
| C5 | REVIEW 10 (knob 17 RECLAIM) vs REVIEW 2.5 (ioctl) | Reclaim is an operation, not a stored knob | A separate ioctl `RDOM_RECLAIM` (`_IOWR('R', 207, struct rdom_reclaim)`); knob 17 is not assigned |
| C6 | DESIGN 16 critical path vs delegation | S1b (CAP_RDOM_LIMIT) is listed "in parallel", but a memory limit is only meaningful once the holder of a delegated domain cannot change it | **S1b is a hard prerequisite of S2e** (the flip) and of every new knob's feature bit |
| C7 | DESIGN 7.4 / D19 vs REVIEW 13.10 | Full PSI model vs cumulative counters first | Counters first (accepted). Knob 71 PSI_TRIGGER keeps its ABI (resource, some/full, threshold, window). "full" is computed from the counters approximation until the full model exists, and documented as such |
| C8 | DESIGN 9.2(a) vs REVIEW 13.8 | "md with compression if one exists upstream". md's MD_COMPRESS only collapses sectors of one repeated byte (dev/md/md.c:713-730) | 9.2(a) becomes the new gzram GEOM class (REVIEW 13.8 b) |
| C9 | DESIGN 3.2 swapuse row vs REVIEW 13.6 | Charge site `swp_pager_getswapspace` (no object there) vs `swp_pager_meta_build` (object locked) | Use meta_build and the object-holding free paths (13.6) |
| C10 | DESIGN 4.6 vs REVIEW 2.4 | Reuse `vm_swapout_map_deactivate_pages` (deactivate only) vs own laundering | Own laundering with `vm_pageout_flush` (accepted) |
| C11 | DESIGN 6.2 vs D23 | Sleep before issue vs debt at an AST | D23 (accepted) |
| C12 | DESIGN 14.1 | "`swap` → SWAP_MAX (limit − memory)". In OCI, `memory.swap` is memory+swap and −1 means unlimited | SWAP_MAX = `swap` − `limit` when both are set; unlimited for −1; 0 when `swap == limit` |
| C13 | DESIGN 7.9 | `mem_byte_seconds` in uint64 bytes × seconds wraps: 32 GiB × 1 year ≈ 1.1e18 (ceiling 1.8e19), so a 1 TiB domain wraps in about 6 months | Unit **page-seconds** (4 KiB pages) or KiB-seconds; `swap_page_seconds` likewise |
| C14 | DESIGN 5.6 / 15.2 vs REVIEW 0 item 5 | "0 bytes overshoot" vs forced charges | `peak ≤ L + overcommit_bytes` (accepted) |
| C15 | DESIGN 8.4 vs REVIEW 4.4 | Daemon policy without the oomd/lmkd rules | Accepted rules added |
| C16 | DESIGN 11.3 `NOTE_RDOM_EMPTY` vs the retire modes being designed | "Empty" is defined nowhere | Define it once (15.2 glossary) and use it for NOTE_RDOM_EMPTY, RDOM_RETIRE only-if-empty and auto-retire |
| C17 | DESIGN 16 S2e vs REVIEW 13.7 | KILL default needs the bounded wait | S2e gate: S2c2 with the bounded wait **and** the blocked-victim test |
| C18 | DESIGN 14.4 "the session gets it without LIMIT" vs 7.8 kill rights | A session without LIMIT but with CONFIGURE can RDOM_KILL its own domain | Intended (a tenant may kill its own subtree). State it in 11.5 |
| C19 | DESIGN 11.2 RDOM_SELF vs 13 "a tenant cannot observe others" | RDOM_SELF shows the effective minimum over ancestors, which reveals one number about the parent | Acceptable and intended (runtimes need it). Document that it reveals the parent's effective limit, never its usage |

No other contradictions were found between the decisions (D1-D25), the slices (S0-S11 as amended), the ABI
(11.1-11.4) and the tools (7.10, 14.x).

### 15.2 Glossary (one meaning each, used everywhere)

| Term | Meaning (source) |
|---|---|
| **ALIVE** | registered under its parent; can be opened by key, can get children, jails and members (rdom.4:169-170, kern_rdom.c:184) |
| **RETIRED** | no longer openable by key and gets no new children, jail bindings or members by join. Existing members, their children, jails and descriptors stay. The key can be created again (rdom.4:136-150, :203-210) |
| **freed** (DEAD) | the struct goes away when `RDOM_REFS` is 0: prisons + handles + children + members + charges, plus stock pins (impl S1a: `stock_refs`) (kern_rdom.c:184, :228-231, :469-483) |
| **member** | a process whose `p_rdom` is the domain. It is counted until waited for, zombies included (rdom.4 Membership) |
| **empty** | **new definition:** no member in the subtree (zombies included until reaped) **and** no jail bound in the subtree. Charges held by objects and open descriptors do not make a domain non-empty |
| **charge** | usage counted against a limit at this domain and at every ancestor below the root, all or nothing (kern_rdom.c:1318-1349). *Committed* = held by an owner. *Forced* = made whatever the limit, counted in `mem_overcommit` |
| **reservation** (token) | a charge made before the action and committed or cancelled after it (rdom.h:273-330). Used for multi-page pre-charges and across sleeps |
| **stock** | pages pre-charged at every level and cached per CPU for one domain. Included in usage. Drained before any refusal (impl S1a) |
| **debt** | I/O tokens or CPU time used beyond the allowance, repaid by sleeping at return to user (TDA_RDOMIO, TDA_RDOMCPU) |
| **limit (max)** | a refusing bound; the action follows (REFUSE or KILL) |
| **high** | a non-refusing bound: reclaim plus a penalty at return to user |
| **protection (min/low)** | a bound below which host reclaim does not take (min) or takes last (low); effective values are distributed proportionally |
| **band** | host OOM order of a domain, 0-255, lowest killed first; named constants; the daemon is 255 |
| **pressure** | stall time per resource and domain (counters first, PSI model later); trigger = rate over a window |
| **owner** | the domain charged for an object's pages: fixed when the object is created (creator pays) |

### 15.3 Edge cases and the answer for each

| # | Case | What happens / answer (grounded) | v1 status |
|---|---|---|---|
| E1 | **Uncharged kernel memory** outside the domain's charge: socket buffers, pipes, kqueue, UMA zones, mbufs | 5BSD already has **per-uid** rlimits for these: RLIMIT_SBSIZE, RLIMIT_KQUEUES, RLIMIT_UMTXP, RLIMIT_PIPEBUF, RLIMIT_NPTS (sys/resource.h:110-117), enforced at `chgsbsize`/`chgkqcnt`/`chgumtxcnt`/`chgpipecnt` (kern_resource.c; callers in uipc_sockbuf.c, kern_event.c, kern_umtx.c, sys_pipe.c). They are per uid, and **jail root is uid 0 on the host**, so tenants running as root share the host's bucket. mbufs are bounded only globally (nmbclusters), pipe KVA by `kern.ipc.maxpipekva` (sys_pipe.c:51) | **S3 change:** add per-domain counts at the same `chg*` call sites: `SBSIZE_MAX` (bytes), `PIPEBUF_MAX` (bytes), `KQUEUES_MAX`, `UMTXP_MAX`, plus SOCKETS_MAX/FILES_MAX. These are exact and cheap and bound most of the bypass. Remaining in v1: mbufs in flight, vnodes, page tables, UMA zones without a count (documented in rdom.4, Private P3) |
| E2 | **File mmap and page cache** (not charged, D4) | A tenant can fill the page cache or ARC by reading files. That memory is reclaimable by the host, so it is a noisy-neighbour effect (it evicts others' cache), not exhaustion. Dirty pages are bounded globally (vfs dirty buffer limits) and per tenant by D23 I/O debt. MAP_SHARED of tmpfs files is charged (1b owner). MAP_PRIVATE written pages are charged (COW shadow) | Documented. Per-tenant page-cache charging comes only with D21 (c) |
| E3 | **mlock / wired memory** | Wired pages are charged when they become resident (E4a) and cannot be reclaimed; domain reclaim skips wired pages. They are bounded by MEMORY_LOCKED_MAX (S2d), `vm.max_user_wired` (vm_mmap.c:1184) and RLIMIT_MEMLOCK. A domain whose usage is all wired cannot reclaim: the action fires (REFUSE/KILL) | OK; test "all-wired domain at max" in S2d |
| E4 | **bhyve guest memory** | Unowned today (vmm_mem.c:242; rdom_sites.txt). S2d gives it an owner. A refused EPT fault must end the VM cleanly (Q3). `bhyve -S` pre-charges at wiring (ENOMEM at create) | S2d; Q3 open |
| E5 | **Fork bombs** | PIDS_MAX/THREADS_MAX refuse at fork (S3; `rdom_member_inherit` made fallible next to `racct_proc_fork`, kern_fork.c:1278). Memory of each child's COW faults is charged to the child's own vmspace owner (E4a) | S3 |
| E6 | **vfork / RFMEM** | A shared vmspace stays with the parent's owner; a moved process waits until the vmspace is no longer shared (vm_rdom.c:442-459). PIDS counts the vfork child | OK |
| E7 | **exec, setuid** | exec gives the new vmspace the process's domain (kern_exec.c:1576-1580). setuid does not change the domain (rdom.4: "set-user-ID programs included"), so a setuid helper inside a tenant runs under the tenant's limits. Intended: limits follow the tenant, not the uid | OK |
| E8 | **ptrace** | A debugger writing the target's memory (proc_rwmem) faults pages of the target's objects: charged to the **target's** owner, refused with EFAULT to the debugger at the limit (kernel access, rdom.4) | Document; test in S2c1 |
| E9 | **Core dumps** | The core writer reads the process's pages. Swapped pages are swapped in and charged to the owner; at the limit the read fails and the core is truncated. The file written is page cache (not charged). CORE_MAX bounds the size (S3). A process killed by domain OOM should not dump core by default (SIGKILL does not) | Document; CORE_MAX in S3 |
| E10 | **Signals and stop/continue** of throttled processes | The CPU park sleeps with `sleepq_wait_sig` and leaves on a pending TDA_SIG/TDA_SUSPEND (kern_rdom_cpu.c:795-850). The memory-high and I/O-debt ASTs **must copy that pattern**: interruptible, SIGSTOP stops, SIGKILL ends. A stopped process keeps its charges; RDOM_KILL's SIGKILL continues stopped processes (FreeBSD SIGKILL semantics) | S2c1 and S6a requirement |
| E11 | **A throttled thread holding locks** (priority inversion) | Kernel locks: none are held, because CPU park, memory-high penalty and I/O debt all wait at return to user (TDA_* run after the syscall). The domain's own reclaim runs in the fault path with no VM lock. For read/write on UFS and ZFS, **user pages are faulted without the vnode lock** by vn_io_fault (vfs_vnops.c:1050-1080, :2549-2621; MNTK_NO_IOPF set by ffs_vfsops.c:1159 and zfs_vfsops.c:1337). tmpfs does not set it, so a tmpfs read's copyout fault (and its reclaim) runs under the tmpfs vnode lock: bound it by **not laundering synchronously for kernel-access faults** (free clean pages only, else refuse with EFAULT/ENOSPC). User-space locks (pthread mutexes, process-shared umtx) held by a parked thread delay only threads that share that lock; across domains this needs shared memory between tenants, which is the tenants' choice. Linux has the same property | S2c1 rule: "kernel-access fault → no synchronous laundering" |
| E12 | **Realtime / idle classes** | A thread in a quota chain cannot switch to a non-timeshare class: `rdom_cpu_class_ok` refuses it (kern_rdom_cpu.c:1186-1199), and rtprio needs PRIV_SCHED_RTPRIO (kern_resource.c:391). Joining a quota domain with a non-timeshare thread is refused (`rdom_cpu_member_ok_locked`). The weight controller (S5c) inherits this gate | OK; S5c keeps the gate |
| E13 | **Kernel threads and system processes** in the root domain | Nothing is charged for the root (vm_rdom.c:31-33). P_SYSTEM is exempt from the class gate. Work done for a tenant by kernel threads (nfsd, aio daemons, ZFS txg, bufdaemon) is not charged to the tenant except I/O by buffer owner later (6.4). Documented, like Linux's kernel threads | Document |
| E14 | **NUMA** | Limits are global per domain, not per NUMA node (as Linux memcg). Stocks are per CPU, the counter global. Domain reclaim walks objects regardless of node. A NUMA-local shortage is host pressure (page daemon per vm_domain), not a domain event | OK |
| E15 | **Memory hot-plug** | FreeBSD has no runtime memory hot-remove; physmem is fixed after boot. The protection distribution uses physmem − `kern.rdom.min_reserve` at compute time, so a future hot-plug only changes the input | OK |
| E16 | **CPU offline / hot-plug** | Stocks of a CPU that stops running stay charged. The S1a drain targets CPUs whose stock word has pages through `smp_rendezvous_cpus`, which reaches only started CPUs. **Add:** on a CPU going offline (or at suspend), flush its stock from the CPU itself (an event handler) | S1a addendum |
| E17 | **Suspend/resume and time** | Quota periods, token buckets and PSI use uptime (sbinuptime). After resume: token buckets cap refill at `burst` (no burst of credit); quota rollover handles missed periods; PSI must age missed periods as Linux does (psi.c:534-545). **DEADLINE** counts uptime (suspended time excluded), documented; billing `wallclock_ns` records both uptime and realtime start/end | S4/S5a addendum |
| E18 | **Jail removal** | A jail's binding is a reference (`prisons`). Removing the jail drops it once the prison dies, and processes still in the dying jail stay members until they exit. The domain is freed when every reference is gone (rdom.4:146-150) | OK |
| E19 | **VNET teardown** | Sockets will hold a pin on their owner domain (`so_rdom`, S6b). VNET teardown closes the vnet's sockets, which releases the pins. A socket that outlives the jail (passed by descriptor) keeps the domain allocated: counted in `retired_pinned` (D25) | S6b: the pin is released in `sofree` |
| E20 | **Retire while members run** | Allowed; members continue and stay limited (rdom.4:208-210). Teardown order for runtimes: `RDOM_KILL` → wait for `NOTE_RDOM_EMPTY` → `RDOM_RETIRE` (or auto-retire) | Document in rdom.4 and the ocijail and poudriere slices |
| E21 | **Auto-retire owned-domain mode** (being designed by rdom-impl) | Proposal for coherence: the domain retires when its **owner descriptor** (the one returned by RDOM_OPEN with a new flag `RDOM_OWNED`) is closed. Retire also flushes and detaches stocks (impl S1a note, lines 48-50). It does not kill: a caller that wants "kill on close" sets `RDOM_OWNED_KILL`, which does RDOM_KILL then retire (procdesc-like). Must define: descriptors passed to other processes are not owners (only the first); fork does not duplicate ownership (as pdfork's PD_DAEMON semantics) | S1b ABI |
| E22 | **RDOM_RETIRE only-if-empty** | `RDOM_RETIRE_IFEMPTY`: under `rdom_lock`, check "empty" (15.2) over the subtree and set RETIRED atomically, else EBUSY. It must exclude a concurrent fork: fork inherits even into a retired domain (rdom.4:208), so the check must hold the lock that `rdom_member_inherit` takes, or the inherit path must see RETIRED+IFEMPTY and fail (with S3's fallible inherit). Simpler: count members per subtree only at retire time with a walk under the lock (bounded by `kern.rdom.max`) | S1b with S3's fallible inherit |
| E23 | **ZFS ARC pressure vs domain reclaim** | A domain at its limit reclaims its own pages, which does not change host free memory, so the ARC does not shrink (DESIGN 4.4, correct). When the host is short, the ARC shrinks on `vm_lowmem`. Under host pressure, the host OOM should run `vm_lowmem` before killing bands ≥ 128 (REVIEW 3.3). ARC memory is never charged (D4) | OK |
| E24 | **swapoff with charged swap** | swapoff pages slots back in (`swap_pager_swapoff_object`, swap_pager.c:1984). Each page-in becomes a **forced** memory charge (counted in `mem_overcommit`), and the slot's swap charge is released in the same path (13.6). Domains end above `max`: their next charges reclaim, and with no swap left the action fires. swapoff must not fail because of domain limits | S2b test: swapoff with domains at max |
| E25 | **Crash dumps and kvm(3) readers** | `struct rdom` and the stock are kernel-private; tools use sysctl and descriptors, not kvm. Postmortem: add a kgdb macro or `show rdom` DDB command that prints the tree, counters and stocks (no struct ABI promise). `kinfo_proc.ki_rdom` already exists (user.h:222) | S1c: a DDB `show rdom` |
| E26 | **Linux compat processes** | Linux fork/clone go through the same inherit path (rdom.4 Membership; linux_fork.c:345, :431 for threads). memfd_create is uipc_shm (1b owner). Linux binaries see the read-only cgroup v2 view (D14) from RDOM_SELF; writes are refused | OK; D14 needs S1b |
| E27 | **DTrace / OES / devctl / kqueue event storms** under pressure | DTrace probes cost nothing unless enabled. kqueue notes are edge-triggered with counters (11.3). OES `RDOM_LIMIT_HIT` is rate-limited (11.4). **Rule to add:** no event emission may allocate or sleep in the charge or OOM path. Events go into a fixed per-domain ring drained by a taskqueue, with `events_dropped` counted. Audit records are built from the taskqueue | S4/S8 rule |
| E28 | **The OOM daemon itself** | It must not be killed or starved. Run switchboard's daemon in the **root domain** (no limits, never charged), with P_PROTECTED (oom_protect.c) and `mlockall(MCL_CURRENT\|MCL_FUTURE)` with preallocated buffers. Its kqueue on domain descriptors needs no allocation per event. If it ever lives in a domain, that domain gets band 255, MEMORY_MIN for its working set, no max, no CPU quota. The kernel's domain-local and host OOM stay the last resort | S8c |
| E29 | **Billing counters: wrap, overflow, reset at boot** | ns counters wrap after 584 years; bytes after 16 EiB: fine. Byte-seconds wraps (C13): use page-seconds. Counters are per domain lifetime and never reset; a boot starts new domains with new ids, and the boot identity (rdom.h:64-93) is in every record, so a billing daemon joins records by (boot, id) and never subtracts across boots. Domains alive at shutdown: emit end-of-life records from a `shutdown_pre_sync` handler | S4 |
| E30 | **Domain at max during exit** | Exiting processes free memory and must never be refused for it. `vmspace_exit` only uncharges. A dying member's page-in (core dump) fails fast (REVIEW 3.3) | OK |
| E31 | **Limit lowered below usage while members run** | EBUSY by default (rdom_mem_set_limit); with RDOM_POLICY_RECLAIM the setter reclaims; with NONBLOCK members reclaim at their next charge (REVIEW 2.2) | OK |
| E32 | **Retired domain's stock pins** | Already handled: retire flushes and detaches stocks, and a retired domain is never stocked again (impl S1a note, lines 29, 48-50) | OK |

### 15.4 Changes to the slices from this pass

| Slice | Change |
|---|---|
| S1a | Flush a CPU's stock at CPU offline and at suspend (E16). C1: S1a's protocol is canonical, plus the alternating-switch benchmark |
| S1b | Hard prerequisite of S2e (C6). Adds `RDOM_OWNED` / `RDOM_OWNED_KILL` (E21), `RDOM_RETIRE_IFEMPTY` (E22), the "empty" definition (C16) and the RDOM_RECLAIM ioctl number (C5) |
| S1c | DDB `show rdom` (E25) |
| S2b | swapoff test with domains at max; forced charges on swapoff page-in (E24) |
| S2c1 | No synchronous laundering for kernel-access faults (E11); interruptible AST sleeps (E10); ptrace test (E8) |
| S2c2 / S2e | KILL default gated on the bounded wait and the blocked-victim test (C17) |
| S2d | All-wired-domain test (E3) |
| S3 | Per-domain SBSIZE/PIPEBUF/KQUEUES/UMTXP counts at the `chg*` sites (E1); fallible inherit used by RETIRE_IFEMPTY (E22) |
| S4 | Page-seconds unit (C13); boot identity in records and end-of-life at shutdown (E29); non-allocating event ring (E27); DEADLINE uses uptime (E17) |
| S5a | Missed-period ageing after resume (E17) |
| S6b | Socket pin released in `sofree`; passed sockets counted in `retired_pinned` (E19) |
| S8c | Daemon in the root domain, protected, mlocked (E28) |
| S10 (ocijail) | SWAP_MAX = swap − limit (C12); teardown order KILL → EMPTY → RETIRE (E20) |
| DESIGN 7.8 / 11.5 | Delete CAP_RDOM_SIGNAL (C4); state that a tenant may kill its own domain (C18) |
| DESIGN 11.2 | RDOM_SELF reveals the parent's effective limit only (C19) |

---

