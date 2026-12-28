# rdom: a production multi-tenant resource subsystem

Design for the owner and for the implementing agent on this machine (the E4a memory work moves here, 12-26).
Read-only research; nothing was built or run. Every claim about existing code is marked **[V]** (read, with file:line,
in `/usr/src` branch `dev` at 09d91cdfb5 unless another revision is named) or **[I]** (inferred, or from
knowledge of Linux/Darwin/FreeBSD outside this tree). Line numbers are for that revision.

Contents
- 0. Summary for the owner (one page)
- 1. State of the code: what charges today, what is on the branches, what the host runs
- 2. Inventory: racct/rctl today
- 3. Coverage: each resource in rdom, charge points, exactness, failure behaviour
- 4. Memory in depth
- 5. Fast charging and the performance budget
- 6. Rates and I/O; network
- 7. Multi-tenant features, full specification
- 8. OOM: domain-local reclaim and kill, bands, user-space daemon, switchboard
- 9. Memory compression
- 10. Coexistence with rctl/racct, mapping, compatibility, retirement of rctl
- 11. API and ABI
- 12. Comparison with Linux cgroup v2 and Darwin
- 13. Suitability for multi-tenant hosting
- 14. Users and every program to change
- 15. Testing plan
- 16. Staged implementation plan
- 17. Alternatives considered
- 18. Open questions
- 19. Owner decisions (numbered)

---

## 0. Summary for the owner

**Where we are.** rdom already does two things well: an exact, nested CPU bandwidth quota (cgroup `cpu.max`)
and an exact, hierarchical memory *counter*. Anonymous memory is **already charged in dev**. E4a-1a was merged on 12-15
(merge f20cc248c8 "Merge kern/rdom-e4a-split"), and the running host kernel has it too (`kern.rdom.mem_unclassified`
exists, `kern.rdom.features=9`). The "nothing charges yet" sentence in rdom.4:21, rdom.h:14-15, rdom.h:113-118 and
kern_rdom.c:1017-1021 is stale. What does not exist yet is a memory *limit* that users can set (the knob returns
EOPNOTSUPP, kern_rdom.c:1012-1022), and every other resource. E4a-1b (owners for tmpfs, POSIX shm/memfd, SysV shm,
large pages) is reviewed once. It lives only as the parent of two RED test twins in `archive/ports-kernel-2026-12-24`:
it is in neither dev nor `origin/ports-kernel/2026-12-24`.

**What racct/rctl is.** It covers 25 resources (racct.h:51-76) and acts with deny/log/devctl/signal/throttle
(rctl.h:105-141). It counts under one global mutex (kern_racct.c:84). CPU, wallclock, %CPU and RSS are *sampled* once a
second by `racctd` and `vm_daemon` (kern_racct.c:1222-1279, vm_swapout.c:300-412), so limits on them overshoot by up to a
second of usage. Counts (procs, threads, ptys, SysV objects, swap reservation, mlock, vmem) are exact at the event.

**The program.** Make rdom the one resource subsystem, cgroup v2 class, then retire rctl:
1. **Fast exact charging core** (section 5): per-resource hierarchical counters (Linux `page_counter`). The hot path
   charges from a per-CPU stock (Linux `memcg_stock`), at the cost of one critical section and a per-CPU subtract.
   Refusal is exact: the stocks are drained before the kernel says no, so there is never an overshoot and never an early
   refusal. Monotone statistics are kept per CPU on the leaf only and summed when read (Linux rstat). Today's E4a
   charge does an atomic compare-and-set on every level for every page (kern_rdom.c:1319-1349); that becomes the slow
   path only.
2. **Coverage** (section 3), in slices: memory limit + swap accounting (lifting the swap/limit exclusion that makes a
   limit impossible on this 2 GB-swap host), pids/threads, open files, ptys/SysV/POSIX IPC, mlock, core size, a CPU
   usage counter for every domain, I/O rate limits, a domain deadline, kernel-object counts.
3. **Multi-tenant features** (section 7): `memory.high`-style throttling, `min`/`low` protection, per-domain pressure
   (PSI) with kqueue/OES triggers, CPU and I/O weights, group OOM kill, billing-grade accounting export, a `rdom(8)` tool,
   and columns in top/ps/procstat/jls/systat.
4. **OOM** (section 8): a domain over its limit reclaims and, by policy, kills *inside itself*. Host OOM chooses by
   domain bands (Darwin jetsam) and protection before size. A user-space daemon in switchboard acts on pressure
   before the kernel's last resort. Every kill has a reason and an OES/audit record.
5. **Coexistence and retirement** (section 10): both run on the same process. rdom is checked first, and its
   charge is rolled back if racct then denies. An rctl jail rule can be expressed through the jail's domain (compat mode). There are four
   stages to retiring rctl, with a list of what must exist before it can go.
6. **Compression** (section 9): a zswap-style compressed tier in front of the swap pager, charged per domain. It helps
   the 32 GB/2 GB hosts, but only after swap accounting. Recommended as a later slice, not now.

**Order of work** (section 16): S1 fast core, then S2 memory limit on (1b merged, knob flip, swap accounting, domain
reclaim, `high`, group OOM), with tools from the start. Counts (S3), stats/billing (S4) and pressure/protection
(S5) follow, then I/O (S6), rctl compat (S7), OOM daemon (S8), compression (S9) and retirement (S10). Each slice
ships with ATF tests, bhyve guest tests on dev kernels and a benchmark. It is committed to local `dev` only after guest
evidence.

**Immediate relief for poudriere** (32 GB RAM, 2 GB swap, hangs when builders overrun memory). Stock poudriere does
**not** use rctl: `MAX_MEMORY` becomes `limits -v` (per-process RLIMIT_VMEM) on every jexec
(/usr/local/share/poudriere/common.sh:658-667) **[V]**. A builder of many processes, or one that fills its tmpfs
(`USE_TMPFS=data` in poudriere.conf:10 **[V]**), is not bounded. The interim is an rctl jail rule on `memoryuse`
with `deny`/`sigkill`. It is sampled, so it can overshoot, and it does not see tmpfs. The real fix is S2: one domain per
builder with a memory limit that charges anonymous memory and tmpfs, plus swap accounting. See 14.2.

**Decisions needed** (full list in section 19): D1 E4a-1b merge path; D2 the memory-limit flip and its
prerequisites; D3 swap model (memory+swap like Linux `memory.swap.max`, or keep the exclusion); D4 page cache/ARC
policy (not charged, recommended); D5 default on-limit action (refuse with SIGBUS, today; or reclaim then OOM kill in
the domain, recommended); D6 a new right CAP_RDOM_LIMIT for a domain's own knobs; D7 CPU weight approach; D8 I/O
control layer; D9 rctl compat mode default; D10 rctl retirement stages and dates; D11 compression; D12 per-user
domains to replace rctl `user:`/`loginclass:` subjects; D13 benchmark host (bare metal vs guest); D14 Linux
cgroupfs view; D15 billing record format; D16 OOM bands ABI; D17 where the OOM daemon lives (switchboard).

---

## 1. State of the code

### 1.1 What charges today in dev (resolved)

| Piece | In dev? | Evidence | Status |
|---|---|---|---|
| E0a/E0b identity, membership, jails | yes | kern_jail.c:1169-1172, 2427-2428, 3466 **[V]**; kern_fork.c:518-520 **[V]** | merged, reviewed (branch names in the tag message) |
| E1 memory counter (tokens) | yes | rdom.h:296-329, kern_rdom.c:1351-1460 **[V]** | merged |
| E2/E2N CPU bandwidth, nested | yes | kern_rdom_cpu.c:567-1180 **[V]**; host `kern.rdom.features=9` = CPU_BANDWIDTH\|CPU_NESTED (rdom.h:46,56) **[V]** | merged, enforced, advertised |
| E4-0 counted interface | yes | rdom.h:405-411, kern_rdom.c:1482-1615 **[V]** | merged |
| **E4a-1a VM charging** | **yes** | merge f20cc248c8 (2026-12-15) **[V]**; sys/vm/vm_rdom.c (512 lines) **[V]**; vm_fault.c:297-329, 1162-1220, 1477-1508, 1990 **[V]**; kern_exec.c:1576-1580 **[V]**; swap_pager.c:2765-2811 **[V]**; site table sys/vm/rdom_sites.txt **[V]** | merged. **It charges.** Every anonymous page of an owned object is charged to the owner domain, exactly, in every kernel. The limit can be set only by the test driver (RDOM_FAULT_INJECTION). The knob returns EOPNOTSUPP (kern_rdom.c:1012-1022) and RDOM_CAP_MEMORY is not advertised (kern_rdom.c:279) |
| E4a-1b owners for tmpfs, POSIX shm/memfd, SysV shm, SHM_LARGEPAGE | **no** | commits aed758bbae, 9604512f96 (review 1 fixes H1/H2/L1-L6), 29ac16544b (tests C7) **[V]**; not an ancestor of dev or of origin/ports-kernel/2026-12-24 (`git merge-base --is-ancestor`) **[V]** | written, review 1 addressed, no re-review commit seen |
| E4a "flip" (knob on, RDOM_CAP_MEMORY) | no | aed758bbae message: "the flip (design C8, section 9.2) is a separate, owner-held step" **[V]** | not written |

So "rdom memory": the counter moves (`mem_counted`, `mem_committed` and those of every ancestor) for every process
in a domain. Nothing can *limit* it outside a test kernel.

**Stale text to fix in the first slice** (doc-only, **[V]**): rdom.4:21 ("which nothing charges yet"), rdom.h:14-15
("Version 1 enforces nothing; ... RDOM_CAP_* stays 0"), rdom.h:103 (`capabilities` "always 0", but kern_rdom.c:650
fills `rdom_features`), rdom.h:113-118 ("Nothing charges them before the VM integration (E4): they read 0"), and
kern_rdom.c:1017-1021 (comment "nothing charges it before the VM integration"). The real reason the knob is refused is
coverage (rdom.4 "RDOM_POLICY" item: "a limit that is accepted must be a limit that is enforced").

### 1.2 The branches in `archive/ports-kernel-2026-12-24`

The tag object (tagger 2026-12-24) has a merge commit whose parents include these **[V]** (`git show -s --format=%P`):

| Ref (from the tag message) | Commit | What | Merge? |
|---|---|---|---|
| kern/rdom-e4a | 4e11fea8daa | pre-split E4a (15 commits not in dev: review 1, M2 coalescing refusal, M3 MADV_FREE, re-review R1). Its rdom/VM content equals dev's: `git diff 4e11fea8daa dev` over vm_rdom.c, kern_rdom.c, vm_fault.c, vm_object.c, vm_page.c, swap_pager.c, rdom.h, rdom.4 differs only by an unrelated hwpmc hunk in vm_map.c **[V]** | nothing to merge; the split branch carried it |
| red/rdom-e4a-1b-h1 | 0c85334d19f | RED: `vm_page_grab_pages` retries a refused page again (undoes the H1 fix) | **never**, test twin |
| red/rdom-e4a-1b-h2 | 15e079d2320 | RED: `vm_page_grab_zero_partial` through the valve again (undoes H2) | **never**, test twin |
| (parent of both REDs) | 29ac16544b | **the E4a-1b code itself** (aed758bbae..29ac16544b) | yes, after re-review (D1) |
| red/rctl-fractional-cpu | 75621b457b3 | RED: fractional-CPU kernel change reverted, tests kept | never |
| fix/rctl-ancestor-limits | 8231e11328 + e255278363e | rctl: ancestor jail rules re-linked on credential rebuild (nested jails ran unlimited) | not in dev **[V]**; yes (it is a correctness fix for the coexistence period) |
| fix/rctl-fractional-cpu | 5644081c45 + d02b4ae5359 | rctl: fractional `pcpu` limits, serialized rule administration | not in dev **[V]**; yes |

**Discrepancy:** the tag message lists `kern/rdom-e4a-1b 07a0b1ba0a6` as "already contained in
ports-kernel/2026-12-24", but that object does not exist in `/usr/src`, and 29ac16544b is not an ancestor of
`origin/ports-kernel/2026-12-24` **[V]**. Either the 1b branch tip was rebased (07a0b1ba0a6 is a rebased copy pushed elsewhere),
or the message is wrong. The implementer must take 1b from 29ac16544b and diff it against any 07a0b1ba0a6 that turns up
(open question Q1).

The E4 design documents named in the code (`rdom-e4-memory-vm-integration.md`, `rdom-e1-memory-counter.md`, cited at
vm_rdom.c:9 and rdom.h:332, 365) are **not in the src tree** (`git ls-tree` finds only docs/book/src/operations/rdomains.md,
which is routing domains) **[V]**. They are on the kernel machine. The implementer should ask for them (Q2).

### 1.3 The running host kernel

`uname -v`: `5BSD 16.0-CURRENT #2 n288907-9307a53fe730: Thu Dec 24 08:34:06 UTC 2026 ... /usr/obj/usr/obj/5BSD-image-src/...` **[V]**.
Commit 9307a53fe730 is not in `/usr/src` (built from an image tree no longer present) **[V]**. It has E4a-1a:
`kern.rdom.mem_unclassified`, `mem_overcommit`, `mem_misuse` and `nlimited` all exist and read 0 **[V]**.
`kern.rdom.features=9` **[V]**, so no memory limit. `kern.rdom.count=0`, so no domains in use on the host now **[V]**.
Host: hw.physmem 34052284416, one 2 GB swap partition (swapinfo), `vfs.zfs.arc.max` 8 GiB **[V]**.

### 1.4 Review state

| Piece | Reviewed |
|---|---|
| E1, E2, E2N, E4-0, E4a-1a | yes: review rounds visible in commit titles (e.g. 5573186ae1 "review 1", 4e11fea8daa "re-review"), merged by the kernel machine |
| E4a-1b | review 1 addressed (9604512f96, 29ac16544b); **no re-review seen** |
| rctl ancestor limits, fractional CPU | written with RED twins; not merged |
| Everything in this design | not written |

---

## 2. Inventory: racct and rctl today

5BSD specifics: racct cannot be turned off, `racct_enable` is always true (kern_racct.c:69-75) **[V]**. Every racct
update takes the single global `racct_lock` (kern_racct.c:84, racct.h:161-165) **[V]**. Usage is kept for the process
and added to the credential's containers: the uid, **every prison up the parent chain** and the login class
(kern_racct.c:476-487) **[V]**. rctl rules attach to process/user/loginclass/jail subjects (rctl.h:95-100) **[V]**.

### 2.1 Resources

Flags from kern_racct.c:137-187 **[V]**: R reclaimable, I inheritable, D deniable, S sloppy (freed by cred), Y decaying,
M stored in millionths.

| # | rctl name | racct id (racct.h) | Flags | Accounting point today | Exact or sampled |
|---|---|---|---|---|---|
| 0 | cputime | RACCT_CPU (52) | M | `racct_settime_locked()` sets it from `rux_runtime`, called by racctd every second (kern_racct.c:540-563, 1246) **[V]** | **sampled 1 s**; not deniable, so the actions are signals/log/devctl |
| 1 | datasize | RACCT_DATA (53) | R I D | `racct_set` at exec (imgact_elf.c:1078) and brk (vm_unix.c:143-215) **[V]** | exact at the event |
| 2 | stacksize | RACCT_STACK (54) | R I D | stack growth (vm_map.c:5357, 5483) **[V]** | exact |
| 3 | coredumpsize | RACCT_CORE (55) | D | `racct_add` before the core is written (imgact_elf.c:1867) **[V]** | exact (deny = no core) |
| 4 | memoryuse | RACCT_RSS (56) | R | `vm_daemon` sets the RSS and pages out above it, every `vm_daemon_timeout` = hz when racct is on (vm_swapout.c:300-307, 373-412) **[V]** | **sampled 1 s**; "deny" is enforced by paging out (deactivate up to 1/4 RSS per pass, vm_swapout.c:386-400) **[V]**, not by refusing |
| 5 | memorylocked | RACCT_MEMLOCK (57) | R D | mlock/mlockall/munlock (vm_mmap.c:1197-1380), mmap MAP_WIRED-future (vm_mmap.c:1650), stack (vm_map.c:5390) **[V]** | exact |
| 6 | maxproc | RACCT_NPROC (58) | R D | `racct_proc_fork()` (kern_fork.c:1278; kern_racct.c:816) and exit (kern_exit.c:1197) **[V]** | exact |
| 7 | openfiles | RACCT_NOFILE (59) | R I D | **the size of the fd table**, not open files: `racct_set_unlocked(NOFILE, newd+1)` / `allocfd` on growth (kern_descrip.c:1240-1256, 2676-2683) **[V]** | exact for table size; a process with a shared table is counted once per process |
| 8 | vmemoryuse | RACCT_VMEM (60) | R I D | mmap/brk/stack/exec (vm_mmap.c:1639, vm_unix.c:149, vm_map.c:5409, 5476, imgact_elf.c:1080) **[V]** | exact |
| 9 | pseudoterminals | RACCT_NPTS (61) | R D S | pts allocation (tty_pts.c:865), release by cred (tty_pts.c:832) **[V]** | exact |
| 10 | swapuse | RACCT_SWAP (62) | R D S | **swap reservation** (overcommit accounting), `swap_reserve_by_cred()` (swap_pager.c:308-316, 353, 372, 421) **[V]** | exact for reservation; it is not swap actually used |
| 11 | nthr | RACCT_NTHR (63) | R D | thr_new (kern_thr.c:229, 304, 405), thread exit (kern_exit.c:396), Linux clone (linux_fork.c:345, 431) **[V]** | exact |
| 12 | msgqqueued | RACCT_MSGQQUEUED (64) | R D S | msgsnd (sysv_msg.c:822), rcv (1100), rm (400, 1344) **[V]** | exact |
| 13 | msgqsize | RACCT_MSGQSIZE (65) | R D S | msgsnd (sysv_msg.c:828) **[V]** | exact |
| 14 | nmsgq | RACCT_NMSGQ (66) | R D S | msgget (sysv_msg.c:703) **[V]** | exact |
| 15 | nsem | RACCT_NSEM (67) | R D S | semget (sysv_sem.c:1042), rm (558) **[V]** | exact |
| 16 | nsemop | RACCT_NSEMOP (68) | R I D | compared per call: `nsops > racct_get_available(NSEMOP)` returns E2BIG (sysv_sem.c:1170-1178) **[V]** | a per-call cap, not a count |
| 17 | nshm | RACCT_NSHM (69) | R D S | shmget (sysv_shm.c:759), rm (281) **[V]** | exact |
| 18 | shmsize | RACCT_SHMSIZE (70) | R D S | shmget (sysv_shm.c:766) **[V]** | exact |
| 19 | wallclock | RACCT_WALLCLOCK (71) | M | racctd (kern_racct.c:558-561) **[V]** | **sampled 1 s** |
| 20 | pcpu | RACCT_PCTCPU (72) | Y D M | racctd computes it and throttles a process over its rule (kern_racct.c:1246-1271) **[V]** | **sampled + decaying**; throttle by `racct_proc_throttle` (kern_racct.c:1012-1040) **[V]** |
| 21 | readbps | RACCT_READBPS (73) | Y | `racct_add_buf` (vfs_bio.c:2211, 2284; vfs_cluster.c:251, 313; ufs_bmap.c:138; ext2_bmap.c:180), physio (kern_physio.c:115), vnode fault (vm_fault.c:2159), ZFS (zfs_racct.c:31-42) **[V]** | counted at issue, **decayed by racctd**; enforcement = throttle only |
| 22 | writebps | RACCT_WRITEBPS (74) | Y | vfs_bio.c:2388, physio, vm_fault.c:2155, ZFS dmu write (zfs_racct.c:48-58; dmu.c:588) **[V]** | same; buffered writes are charged at bwrite in the writer's context or, for delayed writes, in whoever flushes **[I]** |
| 23 | readiops | RACCT_READIOPS (75) | Y | as readbps | same |
| 24 | writeiops | RACCT_WRITEIOPS (76) | Y | as writebps | same |

Other racct users: `mac_capability_accounting.c` uses racct_add/set/sub as a generic counter service
(mac_capability_accounting.c:47-216) **[V]**. It must keep working until it is ported (14.12).

### 2.2 rctl actions

From rctl.h:105-141 and kern_rctl.c:501-690 **[V]**:
- **deny**: `rctl_enforce` returns an error that racct_add/racct_set pass up when the resource is deniable
  (kern_racct.c:425-430) **[V]**. The caller maps it to its own errno: EAGAIN for fork **[I]**, EMFILE for fds
  (kern_descrip.c:1251-1253) **[V]**, ENOMEM for map growth **[I]**, E2BIG for semop **[V]**.
- **log**: once per rule per process (rrl_exceeded), rate-limited (kern_rctl.c:535-572) **[V]**.
- **devctl**: devd notification, rate-limited by `kern.racct.rctl.devctl_rate_limit` (kern_rctl.c:95, 573-600) **[V]**.
- **signals**: any signal from SIGHUP to SIGTHR, sent once per exceedance (kern_rctl.c:675-690) **[V]**.
- **throttle**: put the process to sleep for a time proportional to its usage over the limit, squared by the
  container's excess (kern_rctl.c:602-673; tunables throttle_min/max/pct/pct2 at kern_rctl.c:100-137) **[V]**.
  It is used for the decaying I/O rates and pcpu.

Subjects: process, user, loginclass, jail (rctl.h:95-100) **[V]**. A per-subject usage is a racct container
(prison_racct by jail *name*, loginclass, uidinfo). "/jail" or "/user" in a rule picks the container a process rule
counts against.

---

## 3. Coverage: each resource in rdom

### 3.1 Principles

1. **Charge at the point of use, refuse at the event.** A resource that a call allocates is charged before the call
   commits. If any level of the domain chain refuses, the call fails with its natural errno, and nothing is
   charged anywhere (all or nothing, as `rdom_mem_charge_chain` already does, kern_rdom.c:1319-1349 **[V]**).
2. **Hierarchical and inclusive.** A charge counts at the domain and at every ancestor up to (not including) the root.
   The effective limit is the minimum along the chain. A child can never use more than its parent allows,
   whatever its own setting (as `mem_committed` today, rdom.h:361-368 **[V]**).
3. **Owner pays, not the toucher, for objects that outlive a call.** Charge the domain that created the object.
   This is E4a's rule for VM objects (vm_rdom.c:11-16 **[V]**) and 1b's for tmpfs/shm (aed758bbae message **[V]**).
   It applies equally to files, sockets, SysV objects and ptys. Passing a descriptor to another domain does not move
   the charge.
4. **Measured, not refused, only where refusal has no meaning**: rates over time (bytes/s) and percentages.
   These are enforced by *delay* (token buckets, the CPU quota), never by an error.
5. **Two counter kinds** (section 5): *limited gauges* (usage that can be limited: memory, pids, files) are charged
   hierarchically, with per-CPU stocks. *Monotone statistics* (CPU ns, bytes read, faults) are per-CPU leaf counters
   summed over the subtree when read.
6. **Nothing is charged for the root domain.** A process in no domain costs one pointer test, the property E4a already
   has (vm_rdom.c:31-33 **[V]**).

### 3.2 Per resource

"Point" lists where rdom charges (C) and uncharges (U). Errno is what the caller returns.

| racct resource | rdom? | rdom knob / stat | Charge / uncharge points | Exact? | On the limit |
|---|---|---|---|---|---|
| cputime | **yes, stat for every domain** | `cpu_usage_ns` (exists only for quota domains, rdom.h:132 **[V]**) | C: `mi_switch()`, where `td_runtime` is updated, plus a per-CPU leaf add when `p_rdom != NULL` **[I]**; read: sum over the subtree | exact (ns, cumulative) | a cumulative cap is "deadline-like": optional knob `cpu.total_max`, action SIGXCPU then SIGKILL to the group (as RLIMIT_CPU) |
| pcpu | **yes, replaced** | `RDOM_KNOB_CPU_BANDWIDTH` (exists) | ULE switch hooks (kern_rdom_cpu.c:567-680 **[V]**) | exact per period, measured overshoot `cpu_overdraw_max_ns` (rdom.h:137 **[V]**) | throttle (park at user return) |
| wallclock | **yes, as a domain deadline** | `RDOM_KNOB_DEADLINE` (new): monotonic ns from now | callout per domain | exact to timer resolution | domain action (default group SIGKILL); event `RDOM_EV_DEADLINE` |
| datasize / stacksize / vmemoryuse | **no new knob** (address space, not memory) | — | — | — | stays rctl/rlimit. Address-space limits do not protect the host; resident memory does. Report `vm_size` sums in stats only |
| memoryuse | **yes, replaced and different** | `RDOM_KNOB_MEMORY` (max), new `MEMORY_HIGH`, `MEMORY_LOW`, `MEMORY_MIN` | E4a page charge (vm_rdom.c:192-270, vm_fault.c:1162-1220 **[V]**) + 1b owners + section 4 | exact | reclaim in the domain, then the action (D5): SIGBUS BUS_OOMERR for a fault (vm_fault.c:297-329 **[V]**), ENOMEM for a syscall, ENOSPC for a tmpfs/shm write (aed758bbae **[V]**), or a domain OOM kill |
| memorylocked | **yes** | `MEMORY_LOCKED_MAX` (new) | C at `vm_map_wire()` success paths where racct sets MEMLOCK (vm_mmap.c:1197, 1259, 1650; vm_unix.c:159) **[V]**; U at unwire/exit (vm_map.c:424-428 reset **[V]**) | exact | ENOMEM (mlock), EAGAIN for mlockall **[I]** |
| maxproc | **yes** | `PIDS_MAX` (new) | C: make `rdom_member_inherit()` (kern_fork.c:518-520 **[V]**) fallible and call it before the fork commits, next to `racct_proc_fork()` (kern_fork.c:1278 **[V]**); also on join/attach (`rdom_move_prepare`, rdom.h:263 **[V]**). U: `rdom_member_release()` at reap (kern_exit.c:1225-1229 **[V]**) | exact; counts zombies as `members` does (rdom.4 "Membership") | EAGAIN for fork; EAGAIN for join/attach |
| nthr | **yes** | `THREADS_MAX` (new) | C: thr_new (next to kern_thr.c:229), fork's first thread, Linux clone (linux_fork.c:345); U: thread exit (kern_exit.c:396, kern_thr.c:405) **[V]** | exact | EAGAIN (thr_new / pthread_create) |
| openfiles | **yes, changed meaning** | `FILES_MAX` (new): open file objects owned by the domain | C: `falloc_noinstall()` (file creation) charges the creator's domain; U: the last `fdrop` frees it **[I]**; per-CPU stock (opens are hot) | exact count of `struct file` | ENFILE/EMFILE at open/socket/pipe/kqueue/accept. Protects `kern.maxfiles`, the real multi-tenant risk. racct's table-size metric (kern_descrip.c:1240-1256 **[V]**) stays in rctl |
| pseudoterminals | **yes** | `PTYS_MAX` (new) | C next to tty_pts.c:865; U at pts free (tty_pts.c:832) **[V]**; owner = creator's domain, kept on the pts softc | exact | EAGAIN (posix_openpt) |
| swapuse | **yes, changed meaning** | `SWAP_MAX` (new): swap slots actually used | C/U in the swap pager when a page of an owned object gets/loses a slot (swp_pager_getswapspace, swap_pager.c:962; frees) **[I]**; see 4.5 | exact | a page-out of that domain's page is refused; the page stays resident (and charged), so the domain's own reclaim moves on |
| msgqqueued, msgqsize, nmsgq, nsem, nshm, shmsize | **yes, as IPC counts** | `IPC_MSGQ_MAX`, `IPC_MSG_BYTES_MAX`, `IPC_SEM_MAX`, `IPC_SHM_MAX` (counts); shm *bytes* are memory (1b charges SysV shm pages to the creator) | C/U next to each racct call (sysv_msg.c:703, 822, 828, 1100, 400; sysv_sem.c:1042, 558; sysv_shm.c:759, 766, 281 **[V]**); owner kept on the kernel object (the `cred` already stored there) | exact | ENOSPC (msgget/semget/shmget, as the global limits), EAGAIN for msgsnd (IPC_NOWAIT) or block **[I]** |
| nsemop | **no** | — | per-call cap, not a resource | — | stays in rctl |
| coredumpsize | **yes (cheap)** | `CORE_MAX` (new) | check before the write (imgact_elf.c:1867 **[V]**) | exact | no core (as RLIMIT_CORE) |
| readbps/writebps/readiops/writeiops | **yes, rate** | `IO_MAX` per device (section 6) | token bucket at the issue points racct uses (2.1 #21-24), plus GEOM tagging | rate: exact over the bucket window, enforced by delay | throttle (sleep before issue / at return) |
| (new) kernel objects | **yes** | `SOCKETS_MAX`, `KQUEUES_MAX`, `PIPE_BYTES_MAX`, `VNODES`? (stat only) | `socreate`, `kqueue`, pipe buffer alloc **[I]** | exact | ENOBUFS/EMFILE |
| (new) children domains | exists in part | `kern.rdom.max_per_prison`, `max_per_uid` (rdom.4 "Limits" **[V]**) | — | exact | EDQUOT. Add `DOMAINS_MAX` per domain for nested tenants |

### 3.3 Slices of coverage

- **C-mem**: memory max/high/low/min, swap, locked (section 4). Biggest; first.
- **C-count**: pids, threads, files, ptys, IPC, sockets, kqueues, core (cheap; one generic count engine, 5.4).
- **C-cpu**: usage stat for every domain, weight (7.5), cumulative cap, deadline.
- **C-io**: I/O rates and later weights (section 6).
- **C-net**: socket-buffer memory charge, a pf match on the domain (6.5).

---

## 4. Memory in depth

### 4.1 How E4a charges (from the code)

- **Owner.** An object made for anonymous memory (OBJT_SWAP from a map: private mappings, COW shadows of file mappings,
  stacks) gets an owner, a counted pin on the domain of the address space (`vm_object_set_rdom`, vm_rdom.c:86-97 **[V]**).
  The address space's owner is fixed at exec (kern_exec.c:1576-1580 **[V]**). It moves with a join/attach at the
  thread's next return to user mode (`ast_rdomvm`, vm_rdom.c:461-487 **[V]**), unless the vmspace is shared (vfork,
  RFMEM: vm_rdom.c:442-459 **[V]**, an allproc scan per move).
- **Charge.** PAGE_SIZE per resident page *kept* in an owned object: zero-fill, COW copy, wired copy, swap-in
  (`vm_page_rdom_charge_new`, vm_rdom.c:192-202; fault sites vm_fault.c:1218-1220, 1990-1991 **[V]**). The page carries
  PGA_RDOMCHG and the object a tally `rdom_pages` (vm_rdom.c:17-21, 77-79 **[V]**). A read that finds the page in a
  backing object is not charged (rdom.4 "Memory in the virtual-memory system").
- **Uncharge.** When the page leaves the object (vm_rdom.c:226-239), in bulk when the object terminates
  (vm_rdom.c:287-298), and any remainder at destroy, counted as misuse (vm_rdom.c:105-138) **[V]**.
- **Refusal.** The fault ends KERN_RESOURCE_SHORTAGE, the trap posts SIGBUS/BUS_OOMERR, counted once in `mem_oomerr` or
  `mem_oomerr_foreign` (vm_fault.c:297-329 **[V]**). Wired copies (fork with wired memory, mprotect) pre-charge the
  whole range and fail with ENOMEM (vm_rdom.c:312-344 **[V]**). A kernel access fails with EFAULT.
- **Allocation sites**: classified in sys/vm/rdom_sites.txt (exits / loops / library / unowned) and checked by
  tools/rdom/vmsites.sh **[V]**. An unclassified forced charge counts `kern.rdom.mem_unclassified` (kern_rdom.c:1680-1694 **[V]**).
- **Swap exclusion.** A limit and swap exclude each other both ways (kern_rdom.c:1751-1898, swap_pager.c:2765-2811 **[V]**):
  "without swap, a page that is resident is a page that is charged".
- **1b (not in dev)**: tmpfs files, POSIX shm/SHM_ANON/memfd and SysV segments are owned by the creating domain
  (`vm_object_set_rdom_current`). A tmpfs/shm write at the limit fails ENOSPC, a fault SIGBUS. SHM_LARGEPAGE is charged
  per large page with an object-lifetime tally. sendfile of a hole at the limit returns ENOSPC (H1). Truncation of a
  swapped page forces its charge (H2) (aed758bbae, 9604512f96 messages **[V]**).

### 4.2 What is left before a memory limit can be offered

| Gap | Why it matters | Plan |
|---|---|---|
| 1b not merged | a pod's tmpfs `emptyDir`, `/dev/shm` and memfd are unbounded | merge 29ac16544b after re-review (D1) |
| swap/limit exclusion | **this host has swap**, so no limit could be set on it. Most production hosts have swap | 4.5: charge swap slots per domain, then lift the exclusion |
| no reclaim, only refusal | a domain at its limit with clean or freeable pages (MADV_FREE, inactive) is refused instead of reclaiming them (rdom.4: "a limit does not reclaim") | 4.6: domain-local reclaim |
| MADV_FREE/DONTNEED pages stay charged | Go and jemalloc purge with them and reach limits early (rdom.4 documents it) | 4.6: reclaim frees them first; optionally uncharge MADV_FREE pages at madvise and recharge on reuse (Linux keeps them charged too and reclaims lazily **[I]**) |
| bhyve guest memory unowned | vmm_mem.c:242 allocates OBJT_SWAP outside a map **[V]**, listed unowned in rdom_sites.txt:22-24 **[V]** | 4.8 |
| kernel memory per tenant (sockets, pipes, kqueues, vnodes, page tables) | kernel memory a tenant uses through objects, not pages, is not charged to it | v1: count limits (C-count). v2: per-domain charge of socket buffers and pipe buffers in bytes. v3 (maybe): UMA object accounting like Linux objcg (5.3) |
| page tables | Linux charges them (memory.stat pagetables) **[I]** | stat first, charge in v2 |
| per-CPU charge cost | an atomic CAS per level per page (kern_rdom.c:1319-1349 **[V]**) | section 5 |
| no `high`, `low`, `min`, events, PSI | multi-tenant control | section 7 |

### 4.3 Who pays: the cases

| Memory | Who pays (proposal) | Reason |
|---|---|---|
| private anonymous, COW copies, stacks | the owner of the address space (E4a) | done |
| tmpfs files | the domain that created the file (1b). A writer in another domain charges the creator (aed758bbae test p23 **[V]**) | matches Kubernetes `emptyDir` memory medium and Linux shmem charging to the first toucher **[I]**. "Creator" is more predictable than "first toucher" |
| POSIX shm, memfd, SysV shm | creator (1b) | same |
| shared COW after fork | the page belongs to one object; it is charged once, to that object's owner. A child in another domain that writes gets its own copy charged to its own owner (E4a) | no double count |
| file pages (page cache, UFS) | **not charged** (D4) | shared by everyone, reclaimable, and charging them first-toucher (Linux) causes surprising cross-tenant charges. They show up as host pressure, which the host's own reclaim handles. Dirty pages are bounded by the I/O throttle (section 6) |
| ZFS ARC | **not charged** (D4) | the ARC is kernel memory (abd/UMA), not VM pages of a vnode object **[I]**, with its own self-sizing (`arc.max` 8 GiB here **[V]**). Tenancy for ZFS is dataset quotas + I/O limits + ARC per-dataset `primarycache` settings **[I]** |
| mmap of a file, MAP_SHARED | not charged (a vnode object) | as page cache |
| mmap of a file, MAP_PRIVATE, written | the COW shadow is anonymous and charged (E4a) | done |
| wired memory (mlock) | charged as memory (E4a charges a page when it is made resident for the wiring) + counted in `memory.locked` | wired pages cannot be reclaimed, so the reclaim must skip them, and `locked` bounds them separately |
| bhyve guest RAM | the bhyve process's domain (4.8) | the VM is one tenant |
| md(4) swap disks, cuse | unowned (rdom_sites.txt **[V]**); md swap disks charged to the domain that created them, v2 | rare in tenants |
| kernel allocations on behalf of a tenant | counts first, bytes later (4.2) | |

### 4.4 Interaction with ZFS ARC and the page daemon

The ARC shrinks under `vm_lowmem` and through its own `arc_available_memory` view of free pages **[I]**. A domain
limit does not change free host memory, so the ARC is unaffected until the host itself is short. One interaction
matters: a domain at its limit that reclaims its own anonymous pages to swap (4.6) does not free host memory for the
ARC. That is correct: tenant limits are not host reclaim.

The host page daemon stays unchanged for host pressure. Section 8 adds domain awareness to its OOM choice and makes
`low`/`min` protection a weight in its inactive-queue scan (7.3).

### 4.5 Swap: charge slots, then lift the exclusion

Design (D3, recommended: separate `memory.max` and `swap.max`, as Linux cgroup v2 does **[I]**):
- A page of an owned object that is paged out: the memory charge is given back when the page leaves the object
  (already, vm_rdom.c:226-239 **[V]**). The swap slot assigned to it in `swap_pager_putpages`/`swp_pager_getswapspace`
  (swap_pager.c:962, 1634 **[V]**) is charged to the object's owner's `swap` counter (bytes, hierarchical).
  It is uncharged when the slot is freed (swp_pager_freeswapspace) **[I]**.
- Swap-in charges memory again (E4a already forces this charge, vm_rdom.c:204-216, because "limits and swap exclude
  each other" **[V]**). With swap allowed, the swap-in becomes a normal charge. At the memory limit it reclaims first,
  then refuses (SIGBUS) or OOM-kills by policy.
- `swap.max` refusal: the page-out of that page is skipped (the page stays resident and charged). The domain then
  reaches `memory.max`, and its reclaim moves on to other pages or the action fires.
- `rdom_swapon_begin/end` (kern_rdom.c:1868-1898 **[V]**) and the nlimited interlock are removed in the same slice, with
  the forced charge in vm_rdom.c:211-216 and the H2 forced charge turned into normal charges.
- RACCT_SWAP (reservation) stays as is for rctl. The two count different things: a reservation versus slots used.
- Combined `memory+swap` (Linux v1 memsw) is not offered: v2 dropped it for good reasons **[I]**.

### 4.6 Domain-local reclaim

When a charge would exceed `max` (after the stock drain of 5.2):
1. **Reclaim in the domain.** Take N pages (the shortfall, at least 32) from objects the domain owns. Each domain keeps
   a list of its owned objects (linked from `vm_object.vm_rdom`'s pin, under a per-domain lock; the list is added).
   Walk inactive pages of those objects first, then active ones: clean pages are freed, dirty anonymous pages are
   laundered to swap (if `swap.max` and the host allow), MADV_FREE pages are freed at once. This reuses the
   page-out primitives of vm_pageout.c/vm_swapout.c (`vm_swapout_map_deactivate_pages`, vm_swapout.c:369-371 **[V]**,
   does this per map for RLIMIT_RSS today) **[I]**.
2. **Retry the charge.** Bounded: at most `kern.rdom.reclaim_retries` (default 3) rounds, with no sleep while holding the
   object lock. A fault drops its locks and restarts, as `vm_fault` does after `vm_wait` **[I]**.
3. **The action** (D5): refuse (today's SIGBUS/ENOMEM/ENOSPC) or a domain OOM kill (section 8). A kill is followed by a
   retry, because the victim's pages are uncharged as it exits.

Locking: reclaim runs in the faulting thread, holding no VM object lock and no map lock (as `vm_wait` does). It takes
the domain's object list lock, then each object's lock. It never takes another domain's locks. A domain that is
reclaiming marks itself (atomic flag) so that concurrent chargers wait on it (with PSI time charged, 7.4) instead of
all scanning.

### 4.7 "Out of memory" lands inside the domain

| Situation | Today (dev) | With this design |
|---|---|---|
| user fault over the domain limit | SIGBUS BUS_OOMERR (test kernels only) | reclaim, then the action: SIGBUS or a domain OOM kill (`oom.group` kills the whole domain) |
| syscall needs pages (read into anon buffer = copyout fault) | EFAULT (rdom.4) | reclaim, then EFAULT/ENOMEM; the domain OOM kill is never chosen from a kernel access (the victim could be the caller holding locks) |
| tmpfs/shm write | ENOSPC (1b) | reclaim (tmpfs pages can go to swap), then ENOSPC |
| fork with wired memory / mlock | ENOMEM pre-charge | same (wired pages are not reclaimable) |
| host out of memory | `vm_pageout_oom` kills the largest process host-wide (vm_pageout.c:1954-2094 **[V]**) | domain-aware choice (8.2): bands, then domains over their `low`, then size; group kill if the domain asks |

### 4.8 bhyve guest memory

`vm_alloc_memseg` → `vmm_mem.c:242` `vm_object_allocate(OBJT_SWAP, ...)` **[V]**. Give the object an owner with the 1b
helper (`vm_object_set_rdom_current`, the bhyve process's domain) and classify the site as owned. Guest pages are
charged on the host fault that backs them (EPT fault into the object), so a guest that never touches its RAM costs
nothing. With `bhyve -S` (wired) they are pre-charged at wiring (ENOMEM at VM creation). Refusal inside a guest
fault cannot become SIGBUS to the guest. The vCPU thread's fault fails, and bhyve must treat it like a host OOM for
that VM: an exit with a clear reason (bhyve's EPT fault path returns an error **[I]**; to be checked in vmm). A guest
should therefore be sized within its domain (domain max = guest RAM + bhyve overhead + device buffers). Memory
ballooning (virtio-balloon) gives memory back as uncharges.

---

## 5. Fast charging and the performance budget

### 5.1 What others do

- **Linux memcg** **[I]**: `page_counter` per cgroup per resource (usage, max, high, low, min, watermark, failcnt) and
  `page_counter_try_charge()` walking up the hierarchy with atomic adds. The hot path avoids it: `memcg_stock_pcp`, a
  per-CPU cache of pre-charged pages for one memcg (batch MEMCG_CHARGE_BATCH = 64 pages). A charge that the stock covers
  is a local decrement with interrupts off. A refill charges 64 pages at once up the hierarchy. When a limit is hit,
  `drain_all_stock()` returns other CPUs' stocks before reclaim. Uncharge is batched (`uncharge_gather`) and stock
  refills on free. Slab objects are charged in bytes through `obj_cgroup` with a per-CPU `obj_stock`. Statistics are
  per-CPU deltas propagated lazily up the tree by `rstat` (flushed on read or periodically), so updates do not walk the tree.
- **Linux CFS bandwidth** **[I]**: a global runtime pool per task group, refilled each period by an hrtimer. Each
  per-CPU `cfs_rq` takes a local slice (`sched_cfs_bandwidth_slice_us`, default 5 ms) and runs from it without global
  locking. A slack timer returns unused runtime. An exhausted `cfs_rq` is throttled (dequeued with its hierarchy) and
  unthrottled by distribution at refill. `cpu.max.burst` allows saving unused quota.
- **Darwin ledgers** **[I]**: each task has a ledger (an array of entries: credit, debit, limit, refill period, flags,
  callbacks). Updates are atomic adds on the task's own entry, so there is no hierarchy walk; coalition totals are
  computed by summing task ledgers (and the ledgers of dead tasks). Limits fire a callback (e.g. EXC_RESOURCE for CPU
  or memory, jetsam for footprint). Memory "phys_footprint" is a ledger fed by the pmap/VM.
- **FreeBSD** **[I]**: `counter(9)` (per-CPU uint64, `counter_u64_add` is a single non-atomic per-CPU add, fetch sums
  all CPUs). UMA per-CPU caches (buckets) make allocation local. `vm_domain` free counts use per-CPU caches. racct
  uses a global mutex (kern_racct.c:84 **[V]**), which is exactly what not to copy.

### 5.2 rdom charging core (design)

```
struct rdom_ctr {                 /* one per limited resource per domain */
    uint64_t usage;               /* atomic; includes pre-charged stocks */
    uint64_t max, high;           /* RDOM_UNLIMITED = UINT64_MAX */
    uint64_t low, min;            /* protection (memory only) */
    uint64_t peak;                /* watermark */
    uint64_t failcnt, events[RDOM_EVT_N];
};
struct rdom_stock {               /* per CPU, DPCPU */
    struct rdom *rd;              /* domain cached (holds a pin) */
    uint32_t     units[RDOM_RES_STOCKED]; /* pre-charged units per resource */
};
```

Charge(rd, res, n):
1. `critical_enter()`. If `stock.rd == rd` and `stock.units[res] >= n`: subtract, `critical_exit()`, done.
   **Common case: no atomic, no shared cache line.**
2. Otherwise flush the stock to its domain (an uncharge of the cached units), then charge `batch(res, rd)` + n
   up the chain with the existing all-or-nothing CAS walk (kern_rdom.c:1319-1349 **[V]**), and keep the batch in the stock.
3. If the walk refuses: **drain all stocks of rd and its descendants** (an `smp_rendezvous` to the CPUs whose stock holds
   a domain at or under the refusing level, or a per-CPU generation bump that the next charge on that CPU honours plus a
   synchronous pull of the stocks' units through an atomic swap on each CPU's slot) and retry once without a batch.
   Only then reclaim (4.6) or refuse.

Exactness: usage includes stocks, and a stock is charged against every limit, so **usage never exceeds max**, with no
overshoot ever. Refusal happens only after the drain, so a request that fits under the limit with no stock held
anywhere succeeds: **no early refusal**. Batches shrink near the limit:
`batch = min(B_res, (max - usage) / (2 * mp_ncpus))`, falling to 0 within `2 * ncpus * B` of the limit, where every
charge goes to the counter. Reports subtract stocks (`usage - Σ stocks`, an O(ncpu) read) so `mem_committed` stays exact
at quiescence, as rdom.4 promises today.

Uncharge(rd, res, n): if `stock.rd == rd`, add to the stock. Beyond `2 * B_res`, give back the excess to the
counter. Otherwise uncharge the chain directly. Exit and object destruction uncharge in bulk.

Batch sizes (tunable `kern.rdom.stock.<res>`): memory 64 pages, files 32, pids/threads 0 (forks are slow anyway and
exact counts are visible), I/O tokens per bucket (6.2).

Where the token API (E1, rdom.h:296-329) stays: the reserve/commit/cancel token remains for multi-page pre-charges
(the wired-copy credit, vm_rdom.c:312-344 **[V]**) and for callers that must hold a reservation across a sleep.

### 5.3 Statistics and kernel objects

- Monotone stats (CPU ns, faults, I/O bytes/ops, pressure ns, OOM events): one `counter(9)` per domain per stat,
  updated on the leaf only, summed over the subtree when read (`RDOM_INFO` walks the children under the tree's sx/
  read lock). Retired children's totals are added to the parent when they are freed (as Linux rstat and Darwin
  coalitions do) so a parent's totals never go back.
- Kernel object accounting in bytes (v3, optional): a UMA zone flag `UMA_ZONE_RDOM` that charges `uk_size` per item to
  the current domain through a per-CPU byte stock (Linux objcg) and records the owner in a per-slab or per-item tag.
  Only for zones that tenants can grow without bound (sockets, pipes, kqueue knotes, vnodes?). Large. Count limits cover
  the same risk at first.

### 5.4 Count engine

pids, threads, files, ptys, IPC and sockets use the same `rdom_ctr`, with a stock where it pays (files, sockets) and
none where exact counts matter more (pids). One function pair, `rdom_res_charge(rd, res, n)` /
`rdom_res_uncharge(rd, res, n)`, sits next to the existing racct call at each site (3.2).

### 5.5 Scheduler side: ULE quota vs CFS bandwidth

Today's ULE quota (kern_rdom_cpu.c) already has the CFS shape **[V]**: a thread draws a credit (`lv_credit`, a slice)
from each level's budget while running (rdc_draw_lvl, :357), charges at switch out (:567), returns unused credit (:393,
:421), parks at user return when the budget is gone (ast_rdomcpu, :764) and is woken at the period rollover (:874, :930).
Differences from CFS **[I]**:
- CFS throttles a whole `cfs_rq` (all of a group's tasks on a CPU) at once; ULE parks threads one by one at user
  return. Kernel time to the next user return is debt (rdom.4 "CPU bandwidth").
- No burst. `cpu.max.burst` needs a third value; the v1 policy struct has one reserved word (rdom.h:192-200 **[V]**), so it uses the
  v2 struct (11.1).
- No weight. See 7.5.
- Cost of nesting per switch is not measured (rdom.4 says so).

### 5.6 Performance budget (targets, to be measured)

| Benchmark | Measure | Budget vs a kernel without the slice |
|---|---|---|
| anon page-fault microbenchmark (touch N pages, 1 and ncpu threads; will-it-scale page_fault1/2 style) | faults/s | no domain: ≤ 0.5%; process in a domain with no limit: ≤ 2%; with a limit far away: ≤ 2%; within 2·ncpu·batch of the limit: reported, not budgeted |
| fork+exit+wait loop, 1 and ncpu | ops/s | ≤ 2% in a domain |
| open/close loop (files counter) | ops/s | ≤ 2% |
| context switch (pipe ping-pong, 2 threads) with/without a CPU quota | switches/s | no quota: ≤ 0.5% (one load, rdom.h:443-448 **[V]**); with quota: measured, target ≤ 5% |
| buildworld -j ncpu in a domain with a memory limit above need | wall time | ≤ 1% |
| poudriere bulk of 50 fixed ports, one domain per builder | wall time | ≤ 1% |
| pgbench (PostgreSQL, scale 100, ncpu clients) in a jail bound to a domain | tps | ≤ 1% |
| fio randread/randwrite 4k, with an IO_MAX far above the device | IOPS | ≤ 1% |
| memory exactness: N threads fault together against a limit | max(usage) - limit | **0 bytes** (and racct memoryuse for comparison: overshoot measured) |

Benchmarks run in bhyve guests with pinned vCPUs and no other load. The numbers are compared only within one run
series, with A/B kernels booted alternately (5 runs each, median and spread). A guest on a loaded host is not a performance
result (rdom.4 says this of the E2 numbers). D13: whether to measure on bare metal before the memory flip.

---

## 6. Rates and I/O; network

### 6.1 Where I/O can be attributed

| Path | Context at issue | racct today | rdom |
|---|---|---|---|
| read(2) on UFS through the buffer cache | the reader, synchronous (`bread` → vfs_bio.c:2284; clustering vfs_cluster.c:251, 313) **[V]** | counted, throttled after the fact | token bucket charged **before** the I/O is issued, sleeping the reader if the bucket is empty |
| write(2) on UFS, synchronous (`bwrite`, vfs_bio.c:2388) **[V]** | the writer | counted | same |
| write(2) on UFS, delayed (`bdwrite`/`bawrite`) | the writer dirties; bufdaemon/syncer issues **[I]** | charged to whoever issues **[I]** | charge **dirty bytes** to the writer's bucket at dirtying (`bdwrite` and `vfs_bio_set_valid`-type paths), and tag the buf with the owner (`b_rdom`, new field) so GEOM statistics attribute the eventual I/O |
| ZFS read miss | the reader (`arc_read` → zfs_racct_read, arc.c:6328) **[V]** | counted | bucket before `zio` issue. ARC hits cost no tokens |
| ZFS write | the writer at `dmu_write*` (dmu.c:588, 2002) **[V]**; the txg sync thread issues later **[I]** | counted at dmu (logical bytes) | bucket at dmu time, which is logical bytes and the natural throttle point (ZFS already delays writers in `dmu_tx_delay` **[I]**) |
| physio (raw disk, `/dev/da*`) | the caller (kern_physio.c:115-122) **[V]** | counted | bucket before issue |
| page-in of a file mapping | the faulting thread (vm_fault.c:2155-2161) **[V]** | counted | bucket before the pager read |
| swap I/O of a domain's pages | the pager or the domain's own reclaim | not counted | counted to the owner (stat); not throttled in v1 (throttling swap-out under host pressure deadlocks reclaim) |
| aio, sendfile | kernel threads | partly **[I]** | v2 |

### 6.2 Token buckets (`IO_MAX`)

Knob `RDOM_KNOB_IO_MAX`: one entry per (device, direction, unit): `{dev_t or ZFS pool guid, rbps, wbps, riops, wiops,
burst}`. This is Linux `io.max` with `MAJ:MIN rbps= wbps= riops= wiops=` **[I]**. The device is resolved at the issue
point (the vnode's mount → GEOM provider or ZFS pool). A bucket per (domain, device) is hierarchical: a charge takes
tokens at every level that has a bucket for the device. The sleep is the longest wait of any level. Buckets refill
continuously (tokens = rate × elapsed, capped at burst; default burst = rate × 100 ms).

Exactness: over any window W, bytes issued ≤ rate × W + burst, per level. That is exact to the bucket definition,
unlike racct's decaying average (kern_racct.c:1235-1240 **[V]**), which allows a burst of unbounded size before the
throttle starts. The throttle is a sleep in the issuing thread (interruptible by fatal signals), with PSI I/O time
charged (7.4).

A per-CPU stock does not pay here: buckets are per device and the rate of charges is the rate of I/O calls. One atomic
add per bucket level per call is cheap next to an I/O.

### 6.3 Weights (`IO_WEIGHT`)

Proportional sharing needs a scheduler where requests queue. FreeBSD removed geom_sched in 13.0 **[I]**, and ZFS's
vdev queue has its own classes. Options (D8): (a) no I/O weights in v1 (recommended): limits and the PSI signal give the
operator control; (b) a GEOM class "gsched2" for UFS/raw disks doing weighted deficit round robin by `bio` owner (tag
from `b_rdom`/curthread at `g_io_request`, geom_io.c:502 **[V]**, using a `bio` spare such as `bio_spare1`, bio.h:116
**[V]**); (c) ZFS: a weight in the vdev queue's async write class per objset owner. That is a ZFS change and goes upstream
first. Linux equivalents: `io.weight` with BFQ or iocost, `io.latency` **[I]**.

### 6.4 Write-back attribution, later

The buffer gets an owner at dirtying (`b_rdom` pin). bufdaemon and syncer then account the flushed bytes to the owner
(stat), and the dirty-bytes charge (6.1) is the throttle. That is the shape of Linux `balance_dirty_pages` with cgroup
writeback **[I]**. ZFS needs the same in the dbuf layer: an upstream conversation, so the ZFS slice is late.

### 6.5 Network

5BSD's packet filter is OpenBSD pf with dummynet glue (sys/netpfil/openbsd-pf/pf_dummynet.c), per-VNET pf quotas
(pf_quota.c header) and rules that match a jail by name (pf_jail.c) **[V]**. Bandwidth shaping belongs to pf queues
or dummynet on a jail's vnet or epair. rdom should not grow a second traffic shaper. rdom adds three things:
1. **Socket ownership**: `so_rdom` set at `socreate` from the creating thread's domain (a pin). This enables
   (2) and (3), and gives per-domain stats `net_tx_bytes`/`net_rx_bytes` at `sosend`/`soreceive` (leaf counters).
2. **A pf match `rdom <id> [subtree]`**, like `jail <name>` in pf_jail.c, so pf queues can shape a domain that is not a
   vnet jail (an agent sandbox in a host vnet). The id is resolved on rule load and the rule matches sockets whose owner
   is at or below it.
3. **Socket-buffer memory charge** (v2): `sbreserve` charges the owner's memory counter in bytes, so a tenant
   cannot pin host mbufs with full receive buffers. The refusal is the existing `sbreserve` failure path (ENOBUFS) **[I]**.
4. **Counts**: `SOCKETS_MAX` (3.2).

---

## 7. Multi-tenant features (specification)

All knobs below are `RDOM_POLICY` v2 entries (11.1). All are hierarchical. A child's value takes effect only within
its parent's.

### 7.1 `MEMORY_HIGH` (throttle before the wall)

Semantics (Linux `memory.high` **[I]**): above `high`, a charging thread is (a) made to reclaim in its domain for the
excess (4.6) and (b) if usage stays above `high`, delayed at its return to user mode by a penalty that grows with the
excess. Linux uses up to 2 s per return, proportional to (usage − high)/high squared **[I]**. The thread sleeps in the
same AST slot as the CPU park (TDA_RDOMCPU, proc.h:515 **[V]**, or a new TDA_RDOMMEM). The penalty is PSI memory time.
`high` never refuses and never kills. Event `RDOM_EV_MEM_HIGH` counts entries. Default unlimited.

### 7.2 `MEMORY_MAX` (the wall)

The existing knob (rdom.h:61). On exceed: drain stocks, reclaim, then the action in `MEMORY_OOM_ACTION`:
`REFUSE` (SIGBUS BUS_OOMERR / ENOMEM / ENOSPC as today) or `KILL` (domain OOM: one victim, the largest in the domain
by charged memory, with band rules 8.3), and `MEMORY_OOM_GROUP` (kill every process of the domain and its
descendants, Linux `memory.oom.group` **[I]**). Recommended default for a pod/container: KILL + GROUP for containers
(Kubernetes semantics), REFUSE for agent sandboxes that want to handle SIGBUS (D5).

### 7.3 `MEMORY_MIN` / `MEMORY_LOW` (protection)

Semantics (Linux **[I]**): under host pressure the page daemon does not reclaim from a domain below its `min` (hard)
and reclaims from domains below `low` only when no unprotected memory is left. Effective protection is distributed
down the tree: a child's effective `low` = min(own `low`, parent's effective `low` × child's share of the parent's protected
usage). So a tenant who raises a child's protection cannot take more than its parent was given: protection is
safe to delegate.

FreeBSD mechanics **[I]**: the page daemon scans per-NUMA-domain inactive/active queues (vm_pageout.c), not per object
owner. Implementation: when scanning a page whose object has an owner that is under its effective `min`, skip it
(requeue). Under `low`, skip it on the first pass of a shortage and take it on the second (the scan already counts
passes; it uses `vm_pageout_oom_seq`, vm_pageout.c:189 **[V]**, for OOM votes). The cost is one pointer test and one
comparison per scanned page of an owned object. `min` on the root's children must sum to less than physical memory
minus a reserve. RDOM_POLICY refuses with EINVAL when the sum of siblings' `min` exceeds the parent's effective `min`
(the host's: physmem − `kern.rdom.min_reserve`).

### 7.4 Pressure stall information (PSI) per domain

Definitions (Linux PSI **[I]**): for CPU, memory and I/O, "some" = share of wall time during which at least one
non-idle thread of the domain was stalled on that resource; "full" = during which all non-idle threads were stalled
(memory and I/O only). Reported as avg10/avg60/avg300 (percent) and total (µs).

Design:
- **Stall points** (start/stop a stall on the thread, flag in `td_rdomstall`): memory: `vm_wait*` in the fault and
  allocation paths, domain reclaim (4.6), the `high` penalty (7.1), swap-in wait. CPU: time runnable but not running (runq
  wait: stamp at `sched_add`, close at switch in), plus quota park time (already measured as `cpu_throttled_ns`,
  rdom.h:136 **[V]**). I/O: `bwait`/`biowait`, zio wait for a read, the I/O throttle sleep (6.2).
- **Aggregation**: per-CPU per-domain state counts (`nr_running`, `nr_memstall`, `nr_iowait`) as in Linux
  `psi_group_cpu`, updated at the stall start/stop and at sleep/wakeup of threads in a domain. Per-CPU time-in-state
  accumulates at each change. A callout every 2 s folds the per-CPU times into the domain's averages (fixed-point EMA,
  as loadavg). Hierarchy: a state change is applied at each ancestor level that has PSI enabled (`PSI_ENABLE` knob,
  default on for domains with any limit, off otherwise, to bound the cost to 0 for plain domains).
- Cost: a few per-CPU adds at sleep/wakeup for threads in PSI-enabled domains only.
- **Triggers**: `RDOM_KNOB_PSI_TRIGGER {resource, some|full, threshold_us, window_us}` (Linux: "some 150000 1000000"
  **[I]**). When the stall time within the window exceeds the threshold, a kqueue event fires on the domain descriptor
  (11.3) and an OES notify event (11.4), rate-limited to one per window.
- A **host** PSI (root domain) is also kept: it is what switchboard's daemon watches for host decisions.

### 7.5 CPU weight (`CPU_WEIGHT`, knob 2, today EOPNOTSUPP, kern_rdom.c:1012-1022 **[V]**)

Need: under contention, sibling domains share CPU in proportion to weights (Linux `cpu.weight` 1..10000, default 100
**[I]**). ULE has no hierarchical fair share **[I]**. Options (D7):
- (a) **Weighted bandwidth controller (recommended for v1)**: each period, for siblings with weights under a parent,
  compute shares from demand. Demand is measured from the previous period's usage plus throttled time. When the CPUs are
  contended (sum of demand > capacity), give each domain a dynamic quota = capacity × weight / Σ active weights
  (work-conserving: idle share is redistributed). Without contention, set no dynamic quota. This reuses the E2 machinery
  (credits, parking), adds a kernel callout per parent with weighted children, and is exact to the period. Cost: one
  extra level in the quota chain for weighted domains (counts against RDOM_CPU_NEST_MAX, rdom.h:209 **[V]**; raise it to 8).
- (b) Hierarchical fair-share runqueues in ULE (CFS-like). This is a scheduler rewrite.
- (c) Map weight to ULE nice. It is not group-aware and is wrong for many-thread domains.

### 7.6 I/O weight

Section 6.3 (D8).

### 7.7 Count limits

pids, threads, files, ptys, IPC, sockets, kqueues, core (3.2), with events `RDOM_EV_<RES>_MAX` counting refusals.

### 7.8 Group kill and freeze

- `RDOM_KILL {fd, signal, flags}`: deliver a signal to every member of the domain and its descendants, atomically with
  respect to fork. A process forked during the kill is caught: set a domain "killing" flag that fork checks, as Linux
  `cgroup.kill` does **[I]**. Needs CAP_RDOM_CONFIGURE (or a new CAP_RDOM_SIGNAL, D6). The implementation walks members by a
  per-domain member list (to be added; today only a count exists, rdom.h:109 **[V]**).
- `RDOM_FREEZE {fd, on}`: stop every member (SIGSTOP-like, not visible as a signal to the process), as Linux
  `cgroup.freeze` **[I]**. Useful for checkpoint, for OOM decisions without races, and for agent "pause". Later slice.

### 7.9 Accounting export for billing

Counters (all cumulative, monotone, never reset while the domain lives; a parent includes its dead children):
`cpu_user_ns`, `cpu_sys_ns`, `cpu_throttled_ns`, `mem_byte_seconds` (integral of committed memory; updated at every change of the
shared counter, so the error is bounded by ncpu × batch × time and documented), `mem_peak`, `swap_byte_seconds`,
`io_rbytes/wbytes/rios/wios` per device, `net_tx/rx_bytes`, `pids_peak`, `oom_kills`, `oom_group_kills`, `mem_high_events`,
`mem_max_events`, `psi_*_total_us`, `faults_major/minor`, `wallclock_ns` (domain age).

Export:
- `RDOM_INFO`/`RDOM_NEXT` v2 (11.2) with all fields, for a descriptor holder.
- `kern.rdom.stat` sysctl: a binary array of `struct rdom_state_v2` for the domains under the caller's jail's domain
  (the host sees all), for monitoring without descriptors.
- `rdom(8) stat [-j|--libxo json] [-r] [-i interval]` prints them, with deltas per interval.
- **End-of-life record**: when a domain is freed, its final counters go out as an OES notify `RDOM_EXIT` and as an audit
  record (AUE_RDOM_EXIT), like acct(2) for processes. A billing daemon (`rdomacctd`, or switchboard's) writes one JSON
  line per domain end plus one per interval, with `{boot, id, key path, jail, start, end, counters}` (D15). The history
  lives in user space (rotated files or a TSDB); the kernel keeps no history beyond live and recently freed domains.
- Prometheus: a node_exporter collector or a `rdom(8) export --prometheus` text output (14.10).

### 7.10 Observability

| Tool | Change |
|---|---|
| `rdom(8)` (new) | `list` (tree with key path, id, jail, members), `stat`, `top` (domains sorted by CPU/memory/IO/PSI), `set <path> knob=value`, `kill`, `freeze`, `watch` (kqueue events), `export`. Uses descriptors, `kern.rdom.stat` and the libxo formats |
| `ps -o rdom` | exists (keyword.c, ki_rdom user.h:222 **[V]**). Add `-o rdompath` |
| `top` | `-R` mode: per-domain lines (CPU %, RES charged, SWAP, PSI some avg10); column RDOM in process mode |
| `procstat` | `procstat rdom <pid>`: domain chain, effective limits, usage. (procstat already knows rdom descriptors in `-f`, procstat_files.c **[V]** grep) |
| `jls` | `rdom_id` exists as a jail parameter (kern_jail.c:5695 **[V]**). Add `jls -v` columns for memory/CPU usage via the domain |
| `systat` | `-rdom` view: domains with usage bars and pressure |
| `rctl(8)` | `rctl -u jail:x` also prints the domain's equivalent usage when the jail has its own domain (10.4) |
| DTrace | `rdom:::mem-refuse` exists (kern_rdom.c:1332 **[V]**); add `res-refuse`, `reclaim-start/done`, `oom-kill`, `psi-trigger`, `io-throttle` |

### 7.11 Tunables, options, man pages

- sysctl (RW): `kern.rdom.stock.{mem,files,sockets}`, `kern.rdom.reclaim_retries`, `kern.rdom.psi.enable` (default 1),
  `kern.rdom.psi.period_ms` (2000), `kern.rdom.min_reserve`, `kern.rdom.oom.host_policy` (`size`|`band`), `kern.rdom.io.default_burst_ms`.
- loader: `kern.rdom.max` (exists), `kern.rdom.psi.enable`, `kern.rdom.cpu_nest_max`.
- options: none new for production. The fault-injection option RDOM_FAULT_INJECTION exists (rdom.h:476-481 **[V]**) and gains
  stock/reclaim/PSI pause points.
- man pages: rdom.4 (rewrite the memory sections, add every knob, events, the v2 ABI), new rdom.8, rdom_join.2
  (exists), rctl.8 (SEE ALSO rdom; compat mode; deprecation notes), rctl.4? (none today **[I]**), tuning.7 (memory
  limits and swap, PSI), jail.8 (rdom parameters with examples), login.conf.5 (per-class domain, 14.7), top.1, procstat.1, jls.8, systat.1, ps.1, sendfile.2 (1b ENOSPC), mlock.2, swapon.8 (the interlock disappears).

---

## 8. OOM: domain-local first, the host as last resort

### 8.1 Today

`vm_pageout_mightbe_oom` votes across NUMA domains after `vm_pageout_oom_seq` (12) failed passes
(vm_pageout.c:133, 189, 1830 **[V]**). `vm_pageout_oom` (vm_pageout.c:1954) walks all processes (vm_pageout.c:2001),
skips P_PROTECTED/P_SYSTEM/P_WEXIT (vm_pageout.c:2008), sizes each by `vm_pageout_oom_pagecount` (vm_pageout.c:1920, 2054)
and `killproc`s the biggest (vm_pageout.c:2094) **[V]**. Protection is `procctl(PROC_SPROTECT)`, which switchboard sets
for trusted system units (usr.sbin/switchboard/oom_protect.c **[V]**).

### 8.2 Domain-local OOM

Section 4.6/7.2: a domain at `max` reclaims, then acts on its own processes. The host never sees it. The victim is the
member process with the largest charged memory (sum of its owned objects' `rdom_pages`; needs a per-vmspace charged
tally, which the per-object tally makes cheap to compute by walking the map), skipping P_PROTECTED unless every member
is protected, adjusted by the per-process band (8.3). With `oom.group` the whole domain subtree is killed through `RDOM_KILL`.

### 8.3 Bands (after Darwin jetsam)

Darwin memorystatus **[I]**: each process has a jetsam priority band (0 idle ... 210 critical; IDLE, BACKGROUND,
FOREGROUND, AUDIO, ... ). Under pressure the kernel kills from the lowest band up, within a band by size or LRU. Idle-exit
processes ("clean" daemons) go first. Per-process memory limits come in active/inactive pairs, fatal or soft.
`memorystatus_control()` sets bands and limits. Kills carry a reason (JETSAM_REASON_MEMORY_HIGHWATER, VMPAGESHORTAGE,
VNODE, PERPROCESSLIMIT, IDLE_EXIT, ZONE_MAP_EXHAUSTION, VMCOMPRESSOR_THRASHING/SPACE_SHORTAGE, LOWSWAP, ...).

rdom version:
- `RDOM_KNOB_OOM_BAND` on a domain (0..255, default 128): the host OOM picks from the lowest band first. Inside a domain, a
  per-process band via `procctl(PROC_RDOM_OOM_BAND)` (new) orders victims among members. P_PROTECTED stays as "never,
  unless nothing else".
- Host OOM order: (1) lowest band; (2) within it, domains whose usage is above their effective `low`, ordered by excess
  over `low` (Linux reclaim protection logic applied to the kill **[I]**); (3) within the chosen domain, its own rule
  (largest member, or the group). Processes in no domain are band 128 with no protection, which is today's behaviour.
  Switch: `kern.rdom.oom.host_policy=size` restores the stock choice.
- **Kill reasons** (`enum rdom_kill_reason`): DOMAIN_MAX, DOMAIN_MAX_GROUP, HOST_SHORTAGE, HOST_SWAP_EXHAUSTED,
  DEADLINE, USER_DAEMON (pressure policy), ADMIN. They are recorded in the killed process's exit status siginfo
  (`si_code`), in the domain's `oom_kills` counters, in an OES notify `RDOM_OOM_KILL {domain, pid, reason, charged bytes}`,
  in an audit record, and in a devctl notification `system=RDOM type=OOM` for devd.

### 8.4 User-space OOM daemon, integrated with switchboard

Model: systemd-oomd (acts on PSI and swap use per cgroup, kills whole cgroups), Android lmkd (PSI-driven, by oom_adj
bands), Darwin's memorystatus thread (the policy is in the kernel, informed by launchd's bands) **[I]**.

Design: the daemon is a switchboard component (`switchboard` already supervises units, knows their restart policy and
manifests; docs/book/src/plane/switchboard.md:123-133 **[V]**). Proposal:
- Each unit gets its own domain (switchboard creates it under `switchboard/<unit>` with its manifest's limits: memory
  max/high/low, CPU, pids, band). switchboard holds the descriptors, so it holds the authority.
- It subscribes to PSI triggers (7.4) on the root and on each unit's domain via kqueue, and to OES `RDOM_OOM_KILL`.
- Policy (per manifest: `oom.policy = restart|stop|ignore`, `oom.band`): when host memory "full" pressure > X% over
  10 s, or swap free < Y%, it picks the unit domain with the lowest band and the largest excess over `low`. It kills the
  domain (`RDOM_KILL`, reason USER_DAEMON), records the reason and applies the unit's restart policy with backoff.
- It runs with OOM protection (P_PROTECTED, its own band 255) and mlocks its working set, so it can act under pressure.
- The kernel's domain-local and host OOM stay as the last resort when the daemon is slow or dead.
- ocijail/CRI-O: the kubelet does its own eviction by QoS (14.4). The daemon must not fight it: units managed by the
  container runtime are marked `oom.policy=kernel`, and the daemon leaves them to the kubelet and the kernel.

---

## 9. Memory compression

### 9.1 What exists elsewhere **[I]**

- **Darwin VM compressor**: anonymous pages are compressed (WKdm, LZ4) into segments in RAM before any swap; segments are
  swapped as units. The compressor is part of the pageout path. The memorystatus band logic accounts compressed
  memory in the process footprint, and jetsam reasons include compressor thrashing and space shortage.
- **Linux zswap**: a compressed cache in front of a swap device (frontswap hook in the swap-out path). Pages go to a
  zsmalloc pool, with LRU write-back to the real swap device when the pool is full. Since 5.19 it is charged to the
  memcg (`memory.zswap.current`, `memory.zswap.max`).
- **Linux zram**: a compressed RAM block device used as a swap device. It is simple, but the memory is charged
  to nobody (or the kernel), the size is static, and with a disk swap behind it there is LRU inversion.

### 9.2 Fit with FreeBSD

FreeBSD's swap pager writes pages to swap devices through `swap_pager_putpages`/`swp_pager_strategy`
(swap_pager.c:1634 **[V]**). Two ways in:
- (a) **zram-like**: an md(4)/GEOM class that compresses blocks into a RAM pool, configured as a swap device. It needs no VM
  change. Accounting: the pool is kernel memory and not per domain. With rdom swap charging (4.5), a domain's swapped
  pages count as `swap` even though they occupy (compressed) RAM. That is honest only if the pool is sized and
  host-reserved. Cost: small. It is the quick win for a 2 GB-swap host.
- (b) **zswap-like tier in the swap pager**: on put, try to compress into a pool; on success the slot is a "compressed
  slot" (a flag in the swblk metadata); write-back to the disk device happens when the pool exceeds its size, in LRU
  order. Accounting: charge the compressed bytes to the owner's memory counter (or a separate `zswap` counter with
  `ZSWAP_MAX`, as Linux) and the slot to `swap` only on write-back. Cost: medium-large; touches the hottest pager code.

### 9.3 Does it help here?

32 GB RAM, 2 GB swap, poudriere builds: compiler and linker anonymous memory typically compresses 2-4× with LZ4
**[I]**, so 4 GB of compressed pool could hold 8-16 GB of cold build memory. It helps the "hang under memory
pressure" case only when the overload is moderate and the pages are cold. It does not replace per-builder limits:
a runaway LTO link fills any pool. CPU cost: about 1-3 µs per 4 KiB page per direction with LZ4 on a modern core
**[I]**, small next to a disk write.

**Recommendation** (D11): first per-domain limits and swap accounting (S2). Then (a) as an optional, separately sized
swap device (a small GEOM class, or md with compression if one exists upstream), documented as host memory. Only if (a)
proves useful, (b) as a later slice with per-domain `zswap` charging. Darwin-style "always compress before swap"
is not worth its complexity for servers.

---

## 10. Coexistence with rctl/racct, and the path to retiring rctl

### 10.1 Both on the same process

- **Independent books.** racct keeps per-process/uid/jail/loginclass usage under `racct_lock` (kern_racct.c:84, 476-487
  **[V]**). rdom keeps per-domain counters. Neither reads the other's numbers. There is no double counting in either
  set of books, but the *same event* is counted in both, by design.
- **Order at a shared site** (fork, thr_new, pts, SysV, mlock, core, swap): `rdom_res_charge()` first (no global lock,
  per-CPU fast path), then `racct_add()`. If racct denies, rdom uncharges and the call fails with racct's errno. If rdom
  denies, racct is never called. Reason: the cheap exact check first, and no racct lock taken for a request that fails anyway.
- **Different metrics with the same name**: rctl `memoryuse` is sampled RSS of each process's vmspace, all resident
  pages including file and shared pages (vm_swapout.c:367-381 **[V]**). rdom memory is the exact charge of owned
  anonymous/tmpfs/shm pages. A jail with both may see rctl act on file pages that rdom does not charge, and rdom refuse
  tmpfs that rctl does not see. Document it in rctl.8 and rdom.4. `openfiles` (table size vs file objects) and `swapuse`
  (reservation vs slots) differ the same way.
- **Throttles together**: the rctl pcpu throttle (`racct_proc_throttle`, kern_racct.c:1012 **[V]**, TDA_RACCT) and the rdom
  CPU park (TDA_RDOMCPU) are different ASTs. Both may apply; the tighter wins in effect. No change is needed.

### 10.2 Why racct keeps sampling, and where rdom replaces it

racct's design charges per process and *sets* gauges from the outside (`racct_set` of RSS by vm_daemon, CPU by
racctd). Turning those into event charges would change rctl's semantics for every existing rule (RSS including file
pages, per-process limits that sum to a user). rctl users depend on those semantics, and FreeBSD compatibility means
keeping them. So racct stays sampled for `cputime`, `wallclock`, `pcpu`, `memoryuse` and the decaying I/O rates. rdom
replaces those uses with exact mechanisms: CPU quota and usage counter for cputime/pcpu, the deadline for wallclock,
charged memory with reclaim for memoryuse, token buckets for I/O rates.

### 10.3 Mapping table: rctl rule → rdom knob

| rctl rule (jail subject, deny unless noted) | rdom | Same semantics? |
|---|---|---|
| `memoryuse:deny=N` | MEMORY_MAX=N, OOM_ACTION=REFUSE | **no**: exact charged anon/tmpfs/shm vs sampled RSS |
| `memoryuse:sigkill=N` (ocijail's `rss_rule`, patch-ocijail_resource.h:36 **[V]**) | MEMORY_MAX=N, OOM_ACTION=KILL, GROUP=1 | closer to the intent ("kill the container") |
| `vmemoryuse`, `datasize`, `stacksize` | none (stays in rctl/rlimits) | — |
| `memorylocked` | MEMORY_LOCKED_MAX | yes |
| `swapuse` | SWAP_MAX | **no** (slots vs reservation) |
| `maxproc` | PIDS_MAX | yes (rdom counts zombies, like the member count) |
| `nthr` | THREADS_MAX | yes |
| `openfiles` | FILES_MAX | **no** (file objects vs table size) |
| `pseudoterminals` | PTYS_MAX | yes |
| `nmsgq/msgqqueued/msgqsize/nsem/nshm` | IPC_* | yes |
| `shmsize` | memory (1b) | covered by memory |
| `nsemop` | none | — |
| `coredumpsize` | CORE_MAX | yes |
| `pcpu:deny=P` (throttle) | CPU_BANDWIDTH quota = P% × period | exact vs sampled |
| `cputime:sigxcpu=S` | CPU_TOTAL_MAX + action | exact |
| `wallclock:sigkill=S` | DEADLINE | exact |
| `readbps/writebps/readiops/writeiops:throttle=R` | IO_MAX (per device; "all devices" form = one bucket for any device) | token bucket vs decaying average |
| actions `log`, `devctl` | events (11.3) → devd via devctl `system=RDOM` | equivalent |
| signal actions on a non-deniable resource | event + `rdom(8) watch`/switchboard policy | user-space |
| subjects `user:`, `loginclass:` | per-user / per-class domains (14.7, D12) | needs the login integration |
| subject `process:` | a domain for that process (rdomexec) | yes, but heavier |

### 10.4 Compatibility mode: rctl jail rules through the jail's domain

`kern.racct.rctl.rdom_compat` (D9; default 0 in stage 1, 1 in stage 2):
- When a rule with subject `jail:NAME` is added and the jail is bound to **its own** domain (bound explicitly, not
  inherited from its parent; the binding is known from `rdom_prison_bind`, kern_jail.c:2427-2428 **[V]**), and the
  (resource, action) pair is in the "yes"/"closer" rows of 10.3, the kernel also sets the domain knob and marks the rctl
  rule `RCTL_RULE_DELEGATED`. `rctl_enforce` skips a delegated rule, so there is no double enforcement, and racct still
  counts, so `rctl -u` works.
- If the domain already has a knob set by a descriptor holder, the tighter one wins. The rctl-set value is remembered
  (`rd_compat_value`), and removing the rule clears only what it set.
- `rctl -l` shows delegated rules with a suffix `(rdom <id>)`, and `rctl -u jail:x` adds the domain's exact usage
  lines.
- Rules that cannot be mapped keep working as rctl rules.

### 10.5 Retirement stages

| Stage | What | Gate (must exist first) |
|---|---|---|
| R0 (now) | both; merge the rctl fixes (ancestor limits, fractional pcpu) | — |
| R1 | rdom covers memory (S2), counts (S3), CPU usage/deadline (S4); compat mode available, off by default; ocijail, poudriere and the jail.conf integration use rdom directly | S1-S4 merged with guest evidence |
| R2 | compat **on** by default; `rctl -a` of a mappable jail rule prints a notice "enforced by rdom"; rctl.8 marked "legacy"; I/O limits in rdom (S6) | S6, S7; tools (rdom(8), top/ps/procstat) |
| R3 | per-user/loginclass domains (pam/login.conf, D12); rctl user/loginclass rules covered; `racct_enable` may be false again (revert the "always on" of kern_racct.c:69-75) and racct sampling stops when no rctl rule exists; mac_capability_accounting ported off racct | 14.7, 14.12 |
| R4 | rctl removed from GENERIC; kept as a module for one release; rctl(8) prints the equivalent rdom(8) command and exits non-zero for unmapped rules | a full release cycle at R3 |

Prerequisites for R4 in one list: every "yes/no-but-replaced" row of 10.3 implemented; log/devctl equivalents; per-user and
per-class subjects; per-process limits via rdomexec or rlimits; I/O throttle; tools; FreeBSD-compat note (third-party
software that calls `rctl_add_rule`, e.g. upstream ocijail and Bastille **[I]**, must have moved).

---

## 11. API and ABI

### 11.1 RDOM_POLICY v2

The v1 struct has `knob, value, value2, reserved[1]` (rdom.h:192-200 **[V]**) and its version/size checks
(kern_rdom.c:1001-1003 **[V]**). Keep v1 unchanged (CPU bandwidth, the memory knob) and add a v2 request:

```c
#define RDOM_POLICY_VERSION2	2
struct rdom_policy2 {
	uint32_t	version;	/* 2 */
	uint32_t	size;		/* sizeof(struct rdom_policy2) */
	int32_t		fd;
	uint32_t	knob;		/* RDOM_KNOB_* */
	uint32_t	flags;		/* RDOM_POLICY_GET: read back, no change */
	uint32_t	nvalues;	/* values used, rest zero */
	uint64_t	values[6];	/* knob-specific, see the table */
	uint64_t	device;		/* IO_* knobs: dev_t or pool guid; else 0 */
	uint64_t	reserved[4];
};
_Static_assert(sizeof(struct rdom_policy2) == 112, "rdom_policy2 ABI");
#define RDOM_POLICY2	_IOWR('R', 206, struct rdom_policy2)
```

| Knob | values[] |
|---|---|
| 1 CPU_BANDWIDTH | quota ns, period ns, burst ns |
| 2 CPU_WEIGHT | weight 1..10000 |
| 3 MEMORY (max) | bytes |
| 10 MEMORY_HIGH / 11 MEMORY_LOW / 12 MEMORY_MIN | bytes |
| 13 MEMORY_OOM | action (REFUSE, KILL), group (0/1) |
| 14 MEMORY_LOCKED_MAX / 15 SWAP_MAX | bytes |
| 20 PIDS_MAX / 21 THREADS_MAX / 22 FILES_MAX / 23 PTYS_MAX / 24 SOCKETS_MAX / 25 KQUEUES_MAX / 26 CORE_MAX / 27 IPC_MSGQ_MAX / 28 IPC_MSG_BYTES_MAX / 29 IPC_SEM_MAX / 30 IPC_SHM_MAX / 31 DOMAINS_MAX | count or bytes |
| 40 IO_MAX | rbps, wbps, riops, wiops, burst ms (device in `device`) |
| 41 IO_WEIGHT | weight |
| 50 DEADLINE | ns from now (0 clears), action |
| 51 CPU_TOTAL_MAX | ns, action |
| 60 OOM_BAND | 0..255 |
| 70 PSI_ENABLE | 0/1 |
| 71 PSI_TRIGGER | resource, some/full, threshold µs, window µs, trigger id (out) |

Each knob is advertised by a feature bit in `kern.rdom.features`/`rdom_state.capabilities` (rdom.h:45-56 **[V]**); a bit is set
only when enforcement is complete (the rule the memory knob follows today). Lowering a limit below usage: memory keeps
EBUSY (rdom_mem_set_limit, rdom.h:322-329 **[V]**) **or**, with flag `RDOM_POLICY_RECLAIM`, reclaims down to it and
returns EBUSY only if it cannot (Linux reclaims on a lowered memory.max **[I]**). Counts: a limit below usage is
accepted and refuses new charges (Linux pids.max does the same **[I]**).

### 11.2 Observe/report

`struct rdom_state` is embedded by value in `rdom_info`/`rdom_next` (rdom.h:152-183 **[V]**). Growing it changes their sizes.
Add `RDOM_INFO2`/`RDOM_NEXT2` with `struct rdom_state2` = v1 fields + `struct rdom_res_state res[RDOM_RES_N]` (usage,
max, high, low, min, peak, failcnt, events) + the billing counters of 7.9 + PSI (some/full avg10/60/300 ×1000, totals) +
`oom_kills`, `last_kill_reason`. Fixed size, `_Static_assert` on size and offsets, reserved tail of 64 bytes.
Also `RDOM_SELF` (no descriptor, no right): the effective limits (min over the chain) and usage of the caller's own
domain, for runtimes that size heaps (Go GOMEMLIMIT, JVM, jemalloc). It is restricted to the caller's own chain and shows
ancestors only as the effective minimum.

### 11.3 kqueue events

`rdom_fileops.fo_kqfilter` is `invfo_kqfilter` today (kern_rdom.c:295 **[V]**). Add `EVFILT_RDOM` (next free, after
EVFILT_CRYPTODESC −17, event.h:52 **[V]**) on a domain descriptor (needs CAP_RDOM_OBSERVE + CAP_EVENT). fflags:
`NOTE_RDOM_MEM_HIGH`, `NOTE_RDOM_MEM_MAX`, `NOTE_RDOM_OOM_KILL`, `NOTE_RDOM_RES_MAX` (any count limit), `NOTE_RDOM_PSI`
(a trigger fired; data = trigger id), `NOTE_RDOM_DEADLINE`, `NOTE_RDOM_EMPTY` (last member gone: what Linux
`cgroup.events populated` gives), `NOTE_RDOM_RETIRED`. Edge-triggered, with event counters in `data`.

### 11.4 OES events

OES has AUTH (sleepable) and NOTIFY event lists (sys/security/oes/oes.h:35-55 **[V]**). Add NOTIFY events:
`RDOM_CREATE`, `RDOM_RETIRE`, `RDOM_EXIT` (final counters), `RDOM_POLICY` (who changed which knob, old → new),
`RDOM_LIMIT_HIT` (rate-limited), `RDOM_OOM_KILL` (domain, pid, reason, charged bytes), `RDOM_PSI_TRIGGER`.
Possibly an AUTH event `RDOM_POLICY_AUTH` so a security agent can veto limit raises (D6 alternative). These feed the
custody record of OWNER-DIRECTION point 3 (who limited or killed which agent).

### 11.5 Rights and delegation

Rights today: CONFIGURE, OBSERVE, ATTACH, DELETE (capsicum.h:378-384 **[V]**). RDOM_POLICY needs CONFIGURE on the
descriptor that names the domain (kern_rdom.c:1004 **[V]**), and RDOM_OPEN gives the child "every right, whatever the
parent descriptor carries" (rdom.4 RDOM_OPEN). Hierarchical limits make raising a *child's* knob harmless: it can
never exceed its parent. The open question is the domain's *own* knobs: whoever was handed a domain with CONFIGURE (so
it can make children) can today also change that domain's own policy.

Proposal (D6): a new right **CAP_RDOM_LIMIT**, needed to set or clear the knobs of the domain the descriptor names.
- RDOM_OPEN/RDOM_ROOT return descriptors with LIMIT (no change for current users).
- A host that delegates domain D to a tenant passes D with `cap_rights_limit(CONFIGURE|OBSERVE|ATTACH)`, without
  LIMIT. The tenant can create children and set *their* limits (their descriptors carry LIMIT), but cannot touch D's own.
  That is cgroup v2's delegation boundary (a delegatee cannot write its own cgroup's resource files **[I]**).
- No raise/lower split is needed: lowering one's own limit is harmless but is not a use case worth a right, protection (`min`/`low`) and
  weights are capped by the parent's distribution (7.3, 7.5), and hard limits by the chain minimum.
- `RDOM_KILL`/`FREEZE`: CONFIGURE on the domain or an ancestor (a tenant may kill its own subtree, including D).
- Bits: CAPRIGHT index 1 has the RDOM bits at 0x0001..0x0002 << 48 and 0x4..0x8 << 44 (capsicum.h:378-384 **[V]**). One more
  bit there widens CAP_ALL again (rdom.4 BUGS) **[I]**.

Delegation invariant (tested, 15.4): a process holding any descriptor of D without LIMIT can never cause any charge
in D's subtree to exceed D's own limits, and cannot observe or change siblings of D (descriptors reach only their own
subtree; rdom.4 RDOM_ROOT).

---

## 12. Comparison with Linux cgroup v2 and Darwin

| Feature | Linux cgroup v2 **[I]** | Darwin **[I]** | rdom today **[V]** | rdom after this program |
|---|---|---|---|---|
| hierarchy/tree | yes, filesystem, "no internal processes" rule | coalitions (flat, resource + jetsam types) | tree, descriptors with Capsicum rights; processes only deepen (rdom.4 Membership) | same |
| membership irrevocable | no (root can migrate) | no | **yes** (cannot leave, even root) | same: a better containment property |
| object identity | path/inode | coalition id | 64-bit ids never reused per boot, boot identity (rdom.h:64-93) | same |
| authority model | file permissions + nsdelegate | entitlements | **capabilities on descriptors** | + CAP_RDOM_LIMIT |
| CPU max | cpu.max (+burst) | ledger CPU limit + EXC_RESOURCE | exact nested quota, measured overshoot | + burst |
| CPU weight | cpu.weight, cpu.idle | QoS tiers (task_policy) | none (EOPNOTSUPP) | weighted controller (7.5) |
| memory max | memory.max with reclaim + OOM | per-process footprint limits (jetsam) | counter charging anon; limit only in tests; no reclaim | max + reclaim + action |
| memory high | yes | soft limits (non-fatal) | no | yes |
| memory min/low | yes | bands give a priority, not protection | no | yes |
| swap | memory.swap.max, zswap.max | compressor + swap | exclusion with limits | swap.max; zswap later |
| OOM group | memory.oom.group | coalition kill | no | yes |
| pressure | PSI + triggers (poll) | memorystatus levels, `DISPATCH_SOURCE_TYPE_MEMORYPRESSURE` | no | PSI per domain + kqueue/OES |
| pids | pids.max | no (per-user proc limit) | members count, no limit | PIDS_MAX, THREADS_MAX |
| files/kernel objects | no direct limit (kmem charged in bytes) | ledgers for some | no | counts; bytes later |
| io | io.max, io.weight, io.latency | I/O throttle tiers (IOPOL) | no | io.max; weight later |
| network | via eBPF / net_cls (v1) | NECP | no | socket owner + pf match |
| programmable policy | eBPF (device, sock, sysctl hooks) | none | MAC hook `rdom_check_join` (rdom.4) | MAC hooks on policy changes; no BPF |
| accounting | memory.stat, cpu.stat, io.stat | ledgers, coalition stats | mem counters, cpu.stat-like | billing counters + end-of-life records |
| exactness of limits | page_counter exact; stocks; memory.high is soft | ledgers exact per task | **exact counter, exact refusal; CPU overshoot measured** | exact with stocks, documented bounds |
| freezing | cgroup.freeze | freezer | no | later |
| kill | cgroup.kill | — | no | RDOM_KILL |

**What rdom does better**: irrevocable membership (a process cannot escape its limits, even as root, rdom.4
Membership); capability descriptors instead of filesystem permissions, which pass cleanly to jails and sandboxes;
measured CPU overshoot published (`cpu_overdraw_max_ns`); owner-pays memory with a site table that is checked against the
tree (rdom_sites.txt, vmsites.sh); exactness as a stated contract.

**What it lacks and should add** (all in slices): memory.high, min/low, PSI, group OOM and kill, weights (CPU now, I/O
later), pids, swap with limits, freeze, accounting export, an admin tool.

**Not to copy**: cgroup v1 multiple hierarchies; memsw; per-thread cgroups (Linux "threaded" mode) unless a
use case appears; eBPF as a policy engine (MAC + switchboard covers it).

---

## 13. Suitability for multi-tenant hosting

| Requirement | Today | Needed (slice) |
|---|---|---|
| exact per-tenant usage counters | CPU (quota domains only), memory counter (anon only) | all resources + billing counters (S4) |
| export format, history | none | JSON lines + Prometheus + OES end-of-life (S4, D15) |
| a tenant cannot exceed its share | CPU yes; memory no (no limit); everything else no | S2, S3, S6 |
| a tenant cannot observe others | descriptors reach only their subtree (rdom.4); ids are global but carry no data | `kern.rdom.stat` filtered by jail (S4) |
| noisy neighbour: CPU | quota only | weights (S5) |
| noisy neighbour: memory | none | max/high/low/min + host OOM by bands (S2, S5, S8) |
| noisy neighbour: I/O | rctl throttle (sampled) | IO_MAX (S6), weights later |
| noisy neighbour: kernel objects | global limits | counts (S3), bytes later |
| noisy neighbour: network | pf per vnet, pf quotas | socket owner + pf `rdom` match (S6b) |
| delegation to tenant admins | create children below a descriptor; jail root can create (PRIV_RDOM_CREATE) | CAP_RDOM_LIMIT boundary (S1b) |
| auditability | DTrace member probes, no audit events for policy | OES/audit for policy, kills, exits (S4) |
| host protection | host OOM picks largest process | bands + protection (S8) |
| per-tenant VMs | bhyve unowned | S2c |

**Before 5BSD can be sold as a multi-tenant host**: S1, S2 (memory with swap), S3 (counts), S4 (billing + audit),
S5 (PSI + CPU weight + protection) and S8 (OOM policy) at minimum, plus the delegation right and the authority items
in compose.md (R-F1 to R-F3) closed. I/O limits (S6) are needed for shared-disk hosts. NVMe-per-tenant or ZFS dataset quotas can stand in at first.

---

## 14. Users and every program to change

### 14.1 Kubernetes: CRI-O and ocijail

Today ocijail applies CPU quota/period through the domain (patch-ocijail_update_resources.h, E5-1) and rejects any
non-empty `memory` section ("unsupported OCI create resource"). An experimental RSS limit is an rctl rule
`jail:<name>:memoryuse:sigkill=N/jail` from the annotation `io.5bsd.resources.rss.max` (patch-ocijail_resource.h:14-46)
**[V]**. Changes:
- `linux.resources.memory.limit` → MEMORY_MAX + OOM KILL GROUP on the container's domain; `reservation` → MEMORY_LOW;
  `swap` → SWAP_MAX (limit − memory); `disableOOMKiller` → OOM_ACTION=REFUSE.
- `pids.limit` → PIDS_MAX; `cpu.shares` → CPU_WEIGHT (`weight = 1 + ((shares − 2) × 9999) / 262142`, the runc/crun
  formula **[I]**); `blockIO.throttle*` → IO_MAX.
- Pod domain = parent with the pod's limits (Burstable/Guaranteed); BestEffort pods get a low OOM band. The kubelet's
  QoS classes map to OOM bands: Guaranteed 200, Burstable 128, BestEffort 32.
- Eviction: CRI-O's `ContainerStats` reads `RDOM_INFO2`. Its working set is the memory usage as charged: file pages are not
  charged (D4), so there is no "inactive file" share to subtract, as Linux does. And the kubelet's memory pressure signal can come from host PSI.
- Remove the rctl RSS annotation path once MEMORY_MAX is on (R1).
- ocijail `features` output advertises memory/pids/io from `kern.rdom.features`.

### 14.2 poudriere

Builders: one domain per builder jail (`poudriere/<build>/<builder N>`), created by poudriere at jail start. It is
bound with `jail -c ... rdom_fd=` (or `rdomexec -f` for the jexec'd processes). Limits:
- `MAX_MEMORY` → MEMORY_MAX for the builder (all processes **and** its tmpfs, once 1b is in), OOM KILL GROUP of the
  build's process tree (the build fails with a recorded "OOM" reason rather than hanging the host).
- `MAX_FILES` → FILES_MAX; `PARALLEL_JOBS` × per-builder CPU quota optional; `MAX_MEMORY_<pkg>` per package works as
  today by setting the domain's limit before the build.
- A parent domain `poudriere/<build>` with MEMORY_MAX = host RAM − reserve, so the sum of builders cannot hang the host.
  `MEMORY_HIGH` slightly below it makes builders slow down before kills.
- Interim (today, before S2): an rctl `jail:<builder>:memoryuse:sigkill=N` rule set from a poudriere hook. It is
  sampled (1 s), does not see tmpfs, and the kill hits one process. Better than nothing; document its limits.
- Upstream poudriere: send the rdom support as an optional backend (`USE_RDOM=yes`), keeping `limits -v` for FreeBSD.

### 14.3 bhyve

Charge guest memory (4.8). `vm-bhyve`/BSDConfine/agent VMs create a domain per VM, set MEMORY_MAX = guest RAM + overhead
and CPU quota = vCPUs × period, and run bhyve with `rdomexec -f`. bhyve reports an out-of-memory exit with the domain's
reason. Virtio-balloon gives memory back.

### 14.4 Agent sandboxes ("own OS per agent", kernel-identity-design/DESIGN.md 10B)

The sandbox is a Capslock session whose resource line is "its own rdom (rdom.h:81-94)" and whose table row says
"scheduling, CPU, memory: rdom limits (jail) or VM size" (kernel-identity-design/DESIGN.md 10B.1 **[V]**). For that to be
true: MEMORY_MAX + OOM GROUP (an agent's process tree is one unit), PIDS_MAX (fork bombs), FILES_MAX/SOCKETS_MAX,
DEADLINE (a session's maximum time), CPU quota, IO_MAX on its staging dataset, and the end-of-life record carrying
the session id. That is the per-agent cost line of the custody chain (OWNER-DIRECTION points 3 and 6). The supervisor holds
the domain with LIMIT; the session gets it without LIMIT (11.5).

### 14.5 switchboard

A domain per unit (8.4); manifest fields `limits{}` gain `memory_max`, `memory_high`, `memory_low`, `cpu_quota`, `cpu_weight`,
`pids_max`, `oom_band`, `oom_policy` (today `limits{}` maps to setrlimit, switchboard.md:162 **[V]**). `switchboardctl
status` shows the unit's domain usage. It hosts the OOM daemon (8.4) and the billing writer (7.9).

### 14.6 jail(8), jail.conf, rc.d

`jail.conf`: `rdom.key = "jails/www"; rdom.memory.max = 4G; rdom.pids.max = 2000; ...`. jail(8) creates or opens the domain
(as root, RDOM_ROOT + RDOM_OPEN with RDOM_CREATE), sets the knobs, and passes `rdom_fd`. `rc.d/jail` follows. rc.conf
`<svc>_rdom_memory_max` for rc.d services through a `rdomexec`-style wrapper in rc.subr (`_rdom_wrap`).

### 14.7 Login classes and per-user domains

`login.conf` capabilities `rdom-memory-max`, `rdom-pids-max`, ... and `rdom-path=users/%u`. `setusercontext(LOGIN_SETRDOM)`
in libutil joins (creating if absent) the user's domain at login, as systemd's user slices. This replaces rctl `user:` and
`loginclass:` subjects (D12). The root user's sessions stay in the root domain.

### 14.8 top/ps/procstat/systat/jls

Section 7.10.

### 14.9 Linux compat

Linux programs read `/sys/fs/cgroup/memory.max`, `cpu.max` and `/proc/self/cgroup` to size themselves (JVM container support,
Go `GOMAXPROCS` libraries, .NET) **[I]**. 5BSD has no linprocfs/procfs (RULES.md) **[V]**, but linsysfs exists **[I]**. Offer
(D14) a read-only cgroup v2 view in linsysfs: `/sys/fs/cgroup/{memory.max,memory.current,cpu.max,pids.max,memory.events}`
of the caller's domain (from RDOM_SELF). No writes.

### 14.10 Monitoring

A node_exporter collector `rdom` (patch to the port, or upstream once the ABI is stable) exporting
`rdom_memory_bytes{id,path}`, `rdom_cpu_seconds_total`, `rdom_pressure_*`, `rdom_oom_kills_total`, ... A port-local
patch is acceptable meanwhile; `rdom(8) export --prometheus` is the zero-dependency alternative.

### 14.11 rctl(8)

Compat mode output (10.4), deprecation notices (R2), and in R4 the translation helper.

### 14.12 mac_capability accounting

It uses racct as a counter store (mac_capability_accounting.c:47-216 **[V]**). Before R3 it moves to its own counters
or to rdom's count engine.

---

## 15. Testing plan

Existing suites to extend: tests/sys/kern/rdom_mem_vm_test.c (E4a, cases p1..p25 incl. 1b) and the rdom ATF tests,
tests/sys/rctl/inheritance_test.c (on the rctl fix branch), ocijail's rdom-conformance/rdom-runtime tests
(sysutils/ocijail/files/tests/) **[V]**. The fault-injection kernel (RDOM_FAULT_INJECTION) with its pause points (rdom.h:487-502
**[V]**) and mutation switches (`debug.rdom.vm_mutate`) is the model: every new check gets a mutation that turns it off,
and a test that fails under that mutation (a negative control, as OWNER-DIRECTION point 5 asks).

### 15.1 Per knob (ATF, in a guest)

For each knob: set/get; EINVAL ranges; EOPNOTSUPP while the feature bit is 0; refusal at exactly limit+1 (count
resources: limit N allows N, refuses N+1 with the documented errno); uncharge returns to 0 after the last process exits;
hierarchy (a child's own limit higher than the parent's: the parent binds); retired domain books (counters go to the
parent's totals); `failcnt`/events counted once.

### 15.2 Exactness vs racct

- Memory: 4·ncpu threads fault concurrently in a domain with MEMORY_MAX = L: assert `peak ≤ L` exactly, from
  `mem_peak` and from a DTrace sum of charges. The same workload under rctl `memoryuse:deny=L`: record the RSS overshoot
  (expected up to a second of faulting, kern_racct.c/vm_swapout.c sampling). The test *reports* racct's overshoot and *asserts* rdom's zero.
- Stocks: refusal happens only when `usage_without_stocks + n > L` (force stocks on all CPUs, then ask for exactly the
  remaining room from one CPU: must succeed).
- pids: fork bomb against PIDS_MAX=N: never N+1 members.
- I/O: dd with IO_MAX=10 MB/s over 10 s: bytes ≤ 10 MB/s × 10 s + burst; racct `readbps:throttle` for comparison.
- CPU: existing E2 tests.

### 15.3 Nesting

Depth 4 trees with limits at alternating levels; protection distribution (7.3) with siblings over/under; PSI totals of a
parent ≥ each child; weights shares within ±5% over 10 periods under contention.

### 15.4 Delegation

A descriptor without CAP_RDOM_LIMIT: RDOM_POLICY on its own domain → ENOTCAPABLE; on a child it creates → allowed; the
child's limit above the parent's → effective parent's. A jailed process with a delegated descriptor cannot open the root
(EPERM, ECAPMODE) or reach siblings. The `min` sum check (EINVAL).

### 15.5 Coexistence with rctl

Same process under an rctl jail rule and a domain limit for each shared resource: order (rdom refusal → racct counter
unchanged; racct refusal → rdom counter back to its value); compat mode: a delegated rule is not enforced twice
(DTrace counts one refusal); `rctl -u` and `rdom stat` both correct; removing the rule clears only its value.

### 15.6 Stress and lifetime

- Memory limit with swap: a process at MEMORY_MAX pages out its own pages (swap counter rises, memory stays ≤ L) and
  continues; SWAP_MAX reached → the action.
- Domain OOM group kill while the domain forks continuously (the kill flag catches new children).
- Retire with charges held (objects outliving processes: shm, tmpfs), then free when the last object dies (the misuse
  counters stay 0).
- 1000 domains × fault/fork churn for 30 min under INVARIANTS + WITNESS: no LOR, no misuse, counters balanced at
  quiescence (the test kernel's walk, rdom_faultinj_mem_repair-style check).
- Host OOM with bands: the low band domain dies first; P_PROTECTED survives.
- PSI: a memory hog in domain A raises A's memory pressure, not B's.

### 15.7 Guest tests and benchmarks

Each slice: bhyve guests on this machine booted with the slice's dev kernel (and a RED twin kernel for the negative
controls). Scripts follow the guest-script model of RULES.md (pass/fail counters, last line NAME_GUEST pass= fail=). Benchmarks of 5.6 run in a separate guest series with A/B
kernels. Results are recorded in the slice's evidence file before the commit to dev.

---

## 16. Staged implementation plan

For the implementing agent on this machine. Rules: one slice per branch off local `dev`; ATF + guest evidence +
benchmark numbers in the slice's REPORT; review (self + an independent reviewer agent reading only the diff) before the commit
to local src `dev`; RED twins for every new check (never merged); docs (rdom.4 etc.) in the same commit as the behaviour.

| Slice | Content | Depends | Size (rough) | Tests | Review point |
|---|---|---|---|---|---|
| **S0** | stale-text fixes (1.1); merge the rctl fixes (ancestor limits, fractional pcpu) after a re-test | — | S (docs) + merge | rctl inheritance_test | small |
| **S1a** | charging core: `rdom_ctr`, per-CPU stocks, drain-on-refusal, leaf counter(9) stats; E4a's `rdom_mem_add/sub` reimplemented on it (same contract, rdom.h:350-411) | S0 | L (≈1500 lines + tests) | exactness, stock drain, misuse, the existing E1/E4a suites unchanged; page-fault benchmark | design review of the drain protocol before coding |
| **S1b** | ABI v2 (RDOM_POLICY2, RDOM_INFO2/NEXT2, RDOM_SELF), CAP_RDOM_LIMIT, EVFILT_RDOM skeleton | S1a | M | ABI static asserts, delegation tests | ABI review (owner D6) |
| **S1c** | `rdom(8)` tool (list/stat/set/watch), rdom.8 | S1b | M | tool tests | — |
| **S2a** | merge E4a-1b (29ac16544b) after re-review | S0 | merge + review | its p23-p25 + C7 | re-review |
| **S2b** | swap accounting (slots per owner), lift the swap/limit exclusion | S1a, S2a | L | swap tests 15.6 | VM review |
| **S2c** | domain-local reclaim (owned-object lists, reclaim loop), `MEMORY_HIGH` penalty, OOM action + group kill (RDOM_KILL), member list | S2b | XL | 15.6, 15.2 | VM + locking review (WITNESS run) |
| **S2d** | bhyve memory owner; MEMORY_LOCKED_MAX | S2c | M | bhyve guest-in-guest test if nested works, else vmm ATF | — |
| **S2e** | **the flip**: RDOM_KNOB_MEMORY accepted, RDOM_CAP_MEMORY advertised | S2a-d, D2 | S | full suite + benchmarks | **owner** |
| **S3** | count engine: pids, threads, files, ptys, IPC, sockets, kqueues, core, domains | S1a | M-L | 15.1 per knob | — |
| **S4** | billing counters, CPU usage for every domain, `kern.rdom.stat`, OES events, audit records, end-of-life record, deadline, cpu.total_max | S1a, S1b | L | 7.9 counters vs DTrace sums | OES ABI review |
| **S5a** | PSI per domain + triggers (kqueue/OES) | S1b | L | 15.6 PSI | scheduler hook review |
| **S5b** | MEMORY_LOW/MIN in the page daemon | S2c | M | protection tests | VM review |
| **S5c** | CPU weight controller | S1b | M-L | 15.3 | scheduler review |
| **S6a** | IO_MAX token buckets at the issue points (UFS, physio, fault, ZFS dmu/arc) | S1b | L | 15.2 I/O | ZFS-touching parts flagged for upstream |
| **S6b** | socket owner, pf `rdom` match, socket-buffer charge | S1a | M | pf tests | net review |
| **S7** | rctl compat mode + rctl(8)/top/ps/procstat/jls/systat changes | S2e, S3, S4 | M | 15.5 | — |
| **S8** | host OOM by bands/protection, kill reasons, switchboard OOM daemon, unit domains | S2c, S5a, S4 | L | 15.6 bands; switchboard tests | owner (D16, D17) |
| **S9** | compression (9.3 option a), then maybe b | S2b | M / XL | — | owner (D11) |
| **S10** | ports: ocijail/CRI-O memory+pids+io, poudriere backend, jail.conf, login.conf/pam, linsysfs cgroup view, node_exporter collector | per feature | M each | ocijail conformance, poudriere guest bulk | port review |
| **S11** | rctl retirement stages R2-R4 | S7, S10 | S each | — | owner (D10) |

Critical path to "memory limits usable on this host": S0 → S1a → S2a → S2b → S2c → S2e (with S1b/S1c in parallel).
Poudriere's real fix lands with S10 after S2e.

---

## 17. Alternatives considered

1. **Extend racct/rctl instead of rdom** (make racct exact, add hierarchy). Rejected: racct's global lock
   (kern_racct.c:84), per-process + per-cred double books, sampled gauges with fixed semantics, and name-based jail
   containers. Making it exact changes rctl semantics for existing users. rdom already has exact hierarchical books and
   capability authority.
2. **Charge without per-CPU stocks** (today's CAS walk). Rejected for the hot paths (cache-line contention on shared
   domains at high fault rates **[I]**). Kept as the slow path.
3. **Per-process ledgers summed on read** (Darwin). Exact and cheap to update, but limits must be checked against a sum
   over all members at each charge, or after the fact. Rejected for limits, adopted for statistics (leaf counters).
4. **Charge file pages first-toucher** (Linux). Rejected for v1 (D4): ZFS-first systems keep data in the ARC, not in VM
   pages, and charging UFS page cache to tenants gives surprising cross-tenant charges.
5. **Keep the swap/limit exclusion forever.** Rejected: most hosts have swap, including this one.
6. **CPU weight by a hierarchical CFS-like ULE.** Deferred (D7): large; the weighted controller first.
7. **I/O control only in pf/GEOM schedulers.** Partially adopted: weights later in GEOM; limits at the issue points
   where the owner is known.
8. **Kernel OOM policy only** (no daemon). Rejected: user space has the context (units, restart policy, tenants).
   The kernel stays the last resort.

---

## 18. Open questions

- Q1. Where is `kern/rdom-e4a-1b 07a0b1ba0a6` (tag message) and does it differ from 29ac16544b?
- Q2. The E1/E4 design documents (`rdom-e1-memory-counter.md`, `rdom-e4-memory-vm-integration.md`, "design C8, section
  9.2" for the flip): are they on the kernel machine? Copy them into this machine's work tree.
- Q3. Is the vCPU fault path in vmm able to report a domain refusal to bhyve cleanly (4.8)? Needs reading vmm's EPT
  fault code.
- Q4. Exact errno for each count refusal where POSIX allows several (EAGAIN vs ENOMEM for fork; ENFILE vs EMFILE for files).
- Q5. PSI CPU "some" via runq wait: does ULE have a cheap enqueue timestamp, or does it need a new field in td_sched?
- Q6. `kern.rdom.stat` visibility inside nested jails: filter by the caller's prison's domain subtree. Is that enough
  for tenants of tenants?
- Q7. bhyve snapshot/restore with charged guest memory: restore charges at fault time, or all at once?
- Q8. The owner's preference for the bands numbering (Darwin-like 0-210 with names, or 0-255).

---

## 19. Owner decisions

- **D1.** Merge E4a-1b (29ac16544b) into dev after one re-review on this machine. *Recommended: yes.*
- **D2.** The memory-limit flip (S2e) only after 1b, swap accounting, domain reclaim, `high` and the OOM action (S2a-d)
  are in and benchmarked. *Recommended: yes; no partial flip.*
- **D3.** Swap model: separate `memory.max` + `swap.max` (Linux v2), dropping the exclusion. *Recommended.* Alternative:
  keep the exclusion (limits only on swapless hosts).
- **D4.** File page cache and ZFS ARC are not charged to domains in v1. *Recommended.*
- **D5.** Default action at MEMORY_MAX: reclaim, then OOM kill in the domain (group for containers), with REFUSE (SIGBUS)
  as an option. *Recommended.* Today's design is refuse-only.
- **D6.** Add CAP_RDOM_LIMIT for a domain's own knobs (delegation boundary). *Recommended.* (One right; no raise/lower split.)
- **D7.** CPU weight via the weighted bandwidth controller (7.5a) first. *Recommended.*
- **D8.** I/O: token-bucket limits at the issue points in v1; weights later (GEOM class / ZFS upstream). *Recommended.*
- **D9.** rctl compat mode: available in R1 (off), default on in R2. *Recommended.*
- **D10.** rctl retirement stages R0-R4 as in 10.5, with R4 not before one release cycle after R3.
- **D11.** Compression: after S2b, the zram-like swap device first; zswap tier only if justified. *Recommended.*
- **D12.** Per-user/per-class domains through login.conf + setusercontext, to replace rctl user/loginclass subjects.
- **D13.** Benchmarks: bhyve guests for regressions; bare-metal measurement on the owner's host before S2e?
  *Recommended: yes, one controlled bare-metal run, done by the coordinator.*
- **D14.** Read-only cgroup v2 view in linsysfs for Linux binaries. *Recommended: yes, small.*
- **D15.** Billing record format: JSON lines (one per domain end + per interval) + OES/audit. *Recommended.*
- **D16.** OOM bands ABI: a domain knob 0-255 + per-process procctl. Host OOM policy default `band`.
- **D17.** The user-space OOM daemon lives in switchboard (per-unit domains). *Recommended.*
- **D18.** Kernel object bytes accounting (objcg-like UMA charging) is out of scope until counts prove insufficient.
- **D19.** PSI on by default for domains with any limit (cost bounded), off for plain domains.
- **D20.** Raise RDOM_CPU_NEST_MAX from 4 to 8 (needed for pod > container > weight levels).

---

