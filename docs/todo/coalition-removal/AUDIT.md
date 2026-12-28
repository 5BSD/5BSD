# Coalition resource controls: audit, removal plan, and rdom/jail/coalition consistency

Date 2026-12-26. Tree: /usr/src, branch `dev`, HEAD 09d91cdfb5. Read-only audit; nothing was built or tested.
[V] = read in the source. [I] = inferred. Paths are relative to /usr/src unless they start with /usr/obj.
DESIGN = /usr/obj/5BSD-work/agents/rdom-coverage/DESIGN.md; REVIEW = /usr/obj/5BSD-work/agents/rdom-precedent/REVIEW.md.

Owner direction (relayed by main): no backward compatibility is needed. The plan deletes ioctls/ops, sysctls and struct
fields outright, with no stubs, and lists every user to update plus the tests that prove the rest still works.

## 0. Answer

Yes, three resource-control or accounting features still exist, and all three can be removed now:

1. **Global coalition caps**: `kern.mac_capability_coalition.max` (1024) and `.max_members` (8192), enforced by
   `coalition_check_limits()` at enlist and join, at connect, and in fork, where a child that goes over the cap is
   **SIGKILLed after fork has already succeeded**
   (mac_capability_coalition.c:320-338, 839-851, 1133-1138, 1440-1445, 2854-2860, 2890-2897, 3303-3311 [V]).
2. **`COALITION_OP_RUSAGE`** (op 11): a live sum of `kinfo_proc` usage over the direct process members
   (mac_capability_coalition_proto.h:33, 274-291; mac_capability_coalition.c:3918-3995 [V]).
3. **The `accounting` capability service** (`mac_capability_accounting`). It is a root-only front end that charges
   arbitrary racct counters and adds rctl rules on any process. It is **not part of coalitions**, but it is documented
   in the same chapter ("Coalitions and Accounting", docs/book/src/capability/coalitions-and-accounting.md:1-10 [V])
   and is most likely the "resource controls" the owner remembers (mac_capability_accounting.c:103-475 [V]).

Nothing outside tests and docs uses any of the three. There are no users in libcapability, libcapsulert, libcapbundle,
libservice, libchannel, switchboard, capsule, dq, kvm, or /usr/ports (section 3). The only references outside tests are
name allow-lists for "accounting" (capsule, libservice) and DTrace scripts.

Everything else in coalitions is grouping, lifecycle, or attribution, and must stay (section 2b).

On "are rdoms, jails and coalitions correct together?" (section 6): each one is internally consistent, and there are
no leaks across them. But **nothing relates them**. A process can be in coalition A, domain D and jail J, where these
belong to three different units. Lateral coalition moves (rehome) and the fact that jail attach ignores coalitions make
this common, not exotic. Recommendation: **keep two objects, but define the relationship in the kernel**. Bind a
coalition to at most one domain. A process admitted to a bound coalition is also deepened into that domain, in the same
commit, or the admission fails. Group kill and deadline then live in one place each (coalition), not two. Two
documentation claims are wrong today (section 6.6).

## 1. Inventory: every resource-control or accounting feature in coalitions and next to them

| # | Feature | What it does | Evidence |
|---|---|---|---|
| F1 | `kern.mac_capability_coalition.max` (RW, default 1024) | `coalition_connect()` refuses a new coalition with ENOMEM when `coalition_count >= max`. Soft: it races | mac_capability_coalition.c:325, 333-335, 3303-3311 [V] |
| F2 | `kern.mac_capability_coalition.max_members` (RW, default 8192) | A global total of members across **all** coalitions (processes, jails, sockets, shm, capabilities, nested) | :326, 336-338 [V] |
| F3 | `coalition_check_limits()` | Returns ENOMEM when `coalition_total_members >= max_members` | :839-851 [V] |
| F3a | enlist path | ENOMEM, probe `deny("enlist-limit")` | :1133-1138 [V] |
| F3b | join path | ENOMEM, probe `deny("join-limit")` | :1440-1445 [V] |
| F3c | fork path | `rejected = true`, `log(LOG_WARNING, "fork child killed by member limit")`, probe `deny("fork-limit")`. The child is still published as a member, then `proc_wkilled` + `kern_psignal(SIGKILL)` | :2847-2860, 2890-2897 [V] |
| F4 | `kern.mac_capability_coalition.count` / `.members` (RD) | Live totals. **Not** a control: `count` also guards module unload (:4211-4215 [V]), and tests use both as leak checks | :330-332, 339-341 [V] |
| F5 | `COALITION_OP_RUSAGE` = 11, `struct coalition_rusage_reply` | Sums nprocs, nthreads, RSS, VSZ, user/sys µs, inblock/oublock, maj/minflt over **direct, live, procdesc-type** members, using `fill_kinfo_proc()`. Skips zombies and exiting processes (so dead members' usage is lost) and skips nested coalitions | proto.h:33, 274-291; .c:3918-3995 (zombie skip :3965-3970, fill_kinfo_proc :3971) [V]; reply union member in `coalition_handler` :4026 [V] |
| F6 | `mac_capability_accounting` service "accounting" | `ACCT_OP_CHARGE/RELEASE/SET` call `racct_add/sub/set` on a target process named by an attached procdesc (or on the caller). `ACCT_OP_ADD/REMOVE_RULE` add or remove a process-subject rctl rule. `ACCT_OP_GET_RULES` lists them. Connect needs `PRIV_ACCT`. SDT provider `mac_capability_acct` (`state`, `deny`). Compiled into every kernel (`standard`) and also built as a module | mac_capability_accounting.c:34-37, 103-235, 277-355, 360-405, 412-475, 478-489, 499-533 [V]; mac_capability_accounting_proto.h:15-79 [V]; sys/conf/files:5254 [V]; sys/modules/mac_capability_accounting/Makefile:4-5 [V] |
| — | Not resource control (listed so they are not mistaken for it) | `COALITION_MAX_NESTING` 16 and the responsible-chain depth are structural bounds (proto.h:330; .c:888-961 [V]). DEADLINE, WATCHDOG, GRACEFUL and LEADER are lifecycle (section 2b). CLEANUP_STATUS counters count cleanup dependencies, not resources (proto.h:62-78 [V]) | |
| — | Adjacent, out of scope | `mac_capability_node` has per-process `NODE_OP_RUSAGE`, `GET/SET_RLIMIT` and `GET_RACCT` (mac_capability_node_proto.h:18-21; mac_capability_node.c:225-242 [V]). These are per-process inspection, not group control. `GET_RACCT` should follow rctl retirement (DESIGN 10.5) | |
| — | Adjacent, out of scope | switchboard manifest `limits{}` are per-process setrlimit values (lib/libcapbundle/switchboard_manifest.h:119-148, 304-309 [V]). DESIGN 14.5 moves them to the unit's domain | |

There are no CPU, memory, quota, or ledger controls inside coalitions apart from F1 to F5. mac_capability_coalition.c
contains no racct, rctl or rdom calls (grep for `rdom` in sys/dev/mac_capability/*.c returns nothing [V]).

## 2. Classification

### (a) Resource controls that duplicate rdom (or existing kernel limits) and can be removed

**F1, F2, F3 (global caps and the fork SIGKILL path).**
- They protect nothing that is not already bounded. Every member pins a kernel object that has its own limit [I]:
  - A process member is one per process, bounded by `kern.maxproc` / RLIMIT_NPROC / rctl `maxproc`.
  - An fd-type member (jail, socket, shm, capability, nested coalition) is held with `fhold()` (.c:1140 [V]; jail
    :552 [V]), so it stays counted in the global open-file count until its last `fdrop`, bounded by `kern.maxfiles`.
  - A coalition is a capability instance reached through a descriptor or a nested-member file reference, so it is
    bounded the same way.
- They are global, not per tenant. One busy coalition that fills 8192 members makes **every other coalition's** forks
  be SIGKILLed after fork returns, with only a log line (.c:2854-2860, 2890-2897 [V]). On a host where every
  switchboard unit runs in a coalition, one unit's growth then decides whether other units can fork: a global cap where
  a per-unit limit is wanted [I].
- The per-tenant version belongs in rdom: `PIDS_MAX`, `FILES_MAX` and the count engine (DESIGN 3.2 rows maxproc and
  openfiles; 7.7; slice **S3**). Coalition counts themselves (`DOMAINS_MAX`, DESIGN 3.2 last row; `kern.rdom.max_per_*`
  in rdom.4 "Limits") show the right shape: per domain, and refused **before** fork commits, with EAGAIN. DESIGN 3.2
  says rdom will make `rdom_member_inherit()` fallible next to `racct_proc_fork()`. That is the correct design; the
  kill-after-fork in F3c is the workaround it replaces.
- Interim replacement until S3: `kern.maxproc` and `kern.maxfiles` (global), and RLIMIT_NPROC or an rctl `maxproc` rule
  (per user or jail).

**F6 (accounting service), as a resource control.**
- Its rule operations (ADD/REMOVE/GET_RULES) are a second door into rctl for process subjects. rctl is being retired in
  favour of rdom knobs (DESIGN 10.3-10.5, slices **S7** and **S11**).
- Its charge operations let a root holder invent usage with no real resource behind it (racct_add of an arbitrary
  amount; .c:103-235 [V]). Under rdom that has no equivalent, and should not.
- DESIGN 14.12 plans to *port* it to rdom counters before R3. With no users (section 3) and no compatibility to keep,
  **delete it instead**: update DESIGN 2.1 (line 200-201) and 14.12.

### (b) Grouping, lifecycle and security features coalitions need regardless (keep)

| Feature | Why it stays | Evidence |
|---|---|---|
| Membership: ENLIST, ENLIST_SET, JOIN, JOIN_REHOME, fork inheritance, the procdesc pin | The unit's identity and its kill set. They cover jails, sockets, shm and capabilities, which rdom does not group | proto.h:23-42; .c:2804-2898 [V] |
| TERMINATE, SET_SIGNAL, GRACEFUL, close terminates members, fork containment during terminate or grace | Group stop with fork-race safety. rdom has no member list (rdom.h:95-109 has a count only [V]; DESIGN 7.8) | .c:2182-2260, 2847-2853 [V] |
| SET_DEADLINE, SET_WATCHDOG, HEARTBEAT, WATCHDOG_STAT | Lifecycle timers used by switchboard | proto.h:28-30, 47 [V]; 8 and 4 users of the op names in userland and tests (op-name count) [V] |
| SET_LEADER | Leader-death termination | .c:2727, 2790 [V] |
| SET_RESPONSIBLE, `co_id`, `ki_coalition` / `ki_rcoalition` | Attestation facts. Used by dq(4) tickets and exec events (sys/dev/dq/dq_exec.c:481-482, 1509-1511 [V]), kinfo (sys/kern/kern_proc.c:1232-1236 [V]; sys/sys/user.h:229-230 [V]), `ps -o coal/rcoal` (bin/ps/keyword.c:79, 172 [V]), `pkill -C` (bin/pkill/pkill.c:516-520 [V]), top (usr.bin/top/machine.c:60, 489 [V]), procstat coalition (usr.bin/procstat/procstat_coalition.c [V]) | |
| CLEANUP_STATUS, CLEANUP_WATCH, the `coalition_wait` service | Restart barrier for supervisors (switchboard cleanup_status_test) | proto.h:38-78 [V] |
| Events (`COALITION_NOTE_*`), STAT, SDT probes other than the three limit `deny` reasons | Observability of lifecycle | proto.h:309-323; .c:96-133 [V] |
| `count` / `members` read-only sysctls | Leak and churn checks in tests (coalition_test.c:1253, 5772-5867 [V]); module unload guard | .c:330-341, 4211 [V] |

### (c) Accounting that should move to rdom

**F5, COALITION_OP_RUSAGE.**
- It is observation, not billing. It loses dead members (zombie skip at .c:3965-3970 [V]) and ignores nested
  coalitions. REVIEW 49-50 and 200 note that Darwin coalitions keep a ledger of dead tasks, which this does not.
- The billing-grade home is rdom: monotone per-domain counters that roll up dead children (DESIGN 5.3; 7.9;
  slice **S4**). Today `RDOM_INFO` already reports `cpu_usage_ns` (for quota domains) and the memory counters
  (sys/sys/rdom.h:95-140 [V]).
- Until S4, users can get **exactly** what RUSAGE gave, with no kernel op: sum `kinfo_proc.ki_rusage`, `ki_rssize`
  and the rest over the processes whose `ki_coalition` equals the coalition id. RUSAGE reads the same
  `fill_kinfo_proc()` (.c:3971 [V]), and `ki_coalition` is filled for every process member (kern_proc.c:1232-1236 [V];
  `coalition_proc_info` .c:3272-3278 [V]).
- No program does this today, because nothing uses RUSAGE.

**F4** stays as is (not accounting of resources).

## 3. Users of each feature (whole tree plus /usr/ports)

Searches: `rg` over lib libexec sbin usr.sbin usr.bin bin tests share cddl docs etc tools sys, and `git grep` over the
whole tree; `rg` over /usr/ports excluding work dirs. Ports: **no hits** for `COALITION_OP_`, `mac_capability_coalition`,
`ACCT_OP_` or `coalition_rusage` [V].

| Feature | Code users | Tests | Docs, man, DTrace |
|---|---|---|---|
| F1 `max` | none | coalition_test.c:5599-5650 `exhaust_coalition_max` (TP_ADD :6563) [V] | mac_capability_coalition.4:624-626 [V]; docs/book/src/appendix/syscalls-and-sysctls.md:115 [V]; docs/book/src/capability/coalitions-and-accounting.md:88-99 [V]; docs/book/src/compat/jails.md:63 [V]; docs/5bsd-inventory.md:125 [V] |
| F2/F3 `max_members`, limit checks, fork kill | none | coalition_test.c:2778-2827 `member_limit_cannot_fork_escape` (TP_ADD :6554); :5653-5710 `exhaust_member_max` (TP_ADD :6564) [V] | man4 :594 ("or member-limit exhaustion"), :600, :627-631, :775-776 (ENOMEM) [V]; syscalls-and-sysctls.md:116 [V]; coalitions-and-accounting.md:91-98 [V]; jails.md:63 [V]; 5bsd-inventory.md:125 [V]. The DTrace scripts print the `deny` reason generically (share/dtrace/mac_capability-denials) [V], so no edit is needed |
| F5 RUSAGE | none (libcapability, libcapsulert, libcapbundle, libservice, libchannel, switchboard, capsule, dq, kvm, procstat, top: 0 hits) [V] | coalition_test.c:3895-3935 `rusage_empty`, :5140-5190 `rusage_with_process` (TP_ADD :6514-6515) [V] | man4 :470-489 [V]; coalitions-and-accounting.md:53, 287-292 [V]; .c header :34 [V]; proto.h:274-291 [V] |
| F6 accounting | **no daemon or library calls it** (coalitions-and-accounting.md:247-251 says so too [V]). Name allow-lists only: usr.sbin/capsule/req_validate.h:73 [V]; lib/libservice/libservice.c:199 [V] (redundant: the generic token rule at :202-210 would accept the name anyway [V]) | tests/sys/mac_capability/mac_capability_accounting_test.c, mac_capability_accounting_racct_test.c, Makefile:18-19 [V]; tests/sys/dq_regress/procnet/procnet_outside_test.c:36, 581-594, 612-645 (connect + GET_RULES probe) [V]; usr.sbin/capsule/tests/req_validate_test.c:84 [V]; lib/libservice/tests/capd_service_fixture.c:1336 (`capability-services` scenario) [V] | share/man/man4/mac_capability_accounting.4, man4/Makefile:106, man4/BUILD.bazel:277, mac_capability.4:399-403, 915 [V]; share/dtrace/mac_capability-denials:77-82, mac_capability-summary:42, 122 [V]; docs: coalitions-and-accounting.md:1-10, 209-251, 296-311; capability/mac-capability.md:36, 338; appendix/man-index.md:107; mac_capability-architecture.md:838, 904; descriptor-addressing-ledger.md:47; develop/testing.md:435; 5bsd-inventory.md:142 [V]; tools/build/fuchsia/vm-provider.sh:59 [V] |
| F6 build | sys/conf/files:5254 [V]; sys/modules/mac_capability_accounting/{Makefile,BUILD.bazel} [V]; sys/dev/mac_capability/BUILD.bazel:22, 53 [V]; tools/build/bazel/amd64_generic_kernel_inputs.bzl:2028 and arm64_generic_kernel_inputs.bzl:1501 (generated inputs: regenerate, do not hand-edit [I]) | | |

kvm_proc.c only mentions that coalition identity is not readable from a core (lib/libkvm/kvm_proc.c:398-399 [V]). That
is not affected.

## 4. Removal plan (no stubs, by owner direction)

Each slice is one commit to `dev`. The slices are independent and can land in any order. Suggested order: A, B, C, D.

### Slice A: remove the global caps and the fork-limit kill (F1 to F3)

Kernel, sys/dev/mac_capability/mac_capability_coalition.c:
- Delete `coalition_max`, `coalition_max_members` and both RW SYSCTL_UINTs (:325-326, 333-338). Rewrite the comment at
  :320-324 to describe the remaining read-only counters.
- Delete `coalition_check_limits()` (:835-851) and its three calls with their `deny` probes (:1133-1138, :1440-1445,
  :2854-2860 including the `log()` line).
- In `coalition_process_fork`, `rejected` keeps only the CLOSING/TERMINATING/GRACE test (:2852-2853). Rewrite the
  comment at :2847-2851, which talks about the soft member limit.
- `coalition_connect` (:3303-3315) shrinks to the badge return.
- Keep `count`, `members`, `coalition_total_members` and the unload guard.

ABI impact: the sysctl names `kern.mac_capability_coalition.max` and `.max_members` disappear. ENOMEM from
connect/enlist/join is no longer possible: member allocation is `M_WAITOK` (.c:1143, 1447, 2840 [V]). There is no ioctl,
op number or struct change.

Users switch to: `kern.maxproc` and `kern.maxfiles` for global bounds; RLIMIT_NPROC or rctl `maxproc` today, then rdom
`PIDS_MAX` and `FILES_MAX` (DESIGN 3.2, 7.7, S3) for per-tenant bounds.

Tests:
- Delete `member_limit_cannot_fork_escape`, `exhaust_coalition_max`, `exhaust_member_max` and their TP_ADD lines.
- Keep, as proof that containment still holds: `terminated_coalition_cannot_fork_escape` (:2732),
  `grace_fork_containment_and_cancel` (:2829), `closed_coalition_rejects_fork` (:1875), `fork_inherits_membership`
  (:1195), `pdfork_inherits_and_rehomes` (:2503), and the churn and leak cases that read `count`/`members`
  (:5760-5870).
- Add: `sysctlbyname("kern.mac_capability_coalition.max_members")` fails with ENOENT. Add: forking well past 8192 is
  impractical in ATF, so instead assert that a coalition with many members (for example 64 joins plus forks) never sees
  a SIGKILLed child [I].

Man page mac_capability_coalition.4:
- Remove the `max` and `max_members` entries (:624-631).
- Drop "or member-limit exhaustion" (:594) and the sentence at :600.
- Remove the `ENOMEM` error entry (:775-776).
- Change `.Nd` (:11) from "capability-based resource group management" to "process and resource group lifecycle", so
  it no longer suggests resource control.

Docs: coalitions-and-accounting.md "Limits" (:88-99); syscalls-and-sysctls.md:115-116; compat/jails.md:63 (also see
6.6); 5bsd-inventory.md:125.

### Slice B: remove COALITION_OP_RUSAGE (F5)

- proto.h: delete `COALITION_OP_RUSAGE` (:33) and the comment and struct at :274-291. Leave the line
  `/* 11: retired (was RUSAGE); never reuse */` as op-number hygiene. It is documentation, not a stub: the op falls
  through to `default: status = EINVAL` (.c:3997-3999 [V]).
- .c: delete the header line :34, the case :3918-3995, and the union member `crr` in `coalition_handler` (:4026).
- Man: delete :470-489.
- Tests: delete `rusage_empty` and `rusage_with_process` and their TP_ADD lines (:6514-6515). Add
  `retired_op_11_is_einval`.
- Docs: coalitions-and-accounting.md:53 (op table row) and :287-292 (the "aggregate view" paragraph). Point instead to
  `ki_coalition` sums now and to rdom stats (DESIGN 7.9, S4).

ABI: op 11 and `struct coalition_rusage_reply` are gone. The async reply union shrinks, but it is kernel-internal.
Users: none to update.

### Slice C: remove the accounting service (F6)

Delete:
- sys/dev/mac_capability/mac_capability_accounting.c and mac_capability_accounting_proto.h
- sys/conf/files:5254
- sys/modules/mac_capability_accounting/
- sys/dev/mac_capability/BUILD.bazel:22, 53
- regenerate tools/build/bazel/*_kernel_inputs.bzl
- share/man/man4/mac_capability_accounting.4, man4/Makefile:106, man4/BUILD.bazel:277, mac_capability.4:399-403 and
  the `.Xr` at :915 (and the matching MLINKS or obsolete-files entry if any [I]: add it to ObsoleteFiles.inc for the
  installed man page and module)
- tests/sys/mac_capability/mac_capability_accounting_test.c and mac_capability_accounting_racct_test.c, Makefile:18-19
  (and tests BUILD if listed [I])

Update:
- tests/sys/dq_regress/procnet/procnet_outside_test.c: drop the accounting probe (:36, 581-594, 612-645). Keep the
  other services' probes.
- usr.sbin/capsule/req_validate.h:73 and tests/req_validate_test.c:84: remove "accounting" from the valid set. Add it
  to the *invalid* list so the test proves the change.
- lib/libservice/libservice.c:199 and tests/capd_service_fixture.c:1336: drop the name.
- share/dtrace/mac_capability-denials:77-82 and mac_capability-summary:42, 122: drop the `mac_capability_acct` clauses.
  A dtrace script naming a missing provider fails to compile [I], so this edit is required, not cosmetic.
- Docs listed in section 3, and tools/build/fuchsia/vm-provider.sh:59.
- DESIGN 2.1 (line 200-201) and 14.12: change "port it" to "removed".

ABI: service name "accounting", `ACCT_OP_*` 1-6, all `acct_*` structs, the SDT provider `mac_capability_acct`, and the
module `mac_capability_accounting` are all gone.

Users switch to: rctl(8) / rctl_add_rule(2) for process rules until R4, then rdom knobs. Inventing usage with
charge/release has no replacement, by design.

Proof tests: capsule req_validate_test, libservice capd fixture, procnet_outside_test, mac_capability_node_test (the
remaining racct reader), and the whole mac_capability suite. The kernel must still link without the file.

### Slice D: documentation truth (no code)

- mac_capability_coalition.c:287 says "Jail OSD for fork inheritance". The OSD is not used at fork (6.6). Rename the
  comment to "Jail OSD: membership back-pointer and cleanup".
- docs/book/src/compat/jails.md:63: delete "Jail membership is inherited across fork through the same OSD, so a
  process forked inside an enlisted jail is accounted to the coalition".
- coalitions-and-accounting.md:95-98: the text says a fork over the limit leaves the child outside the coalition. The
  code kills it (.c:2854-2897). Slice A deletes the passage anyway.

### What runs after A to C to prove the remaining coalition functions

- tests/sys/mac_capability/mac_capability_coalition_test (whole program; it is exclusive by Makefile comment :56)
- usr.sbin/switchboard/tests: cleanup_status_test, responsibility_test, launch_gate_test, domain_test, rc_adopt_test
- usr.sbin/capsule/tests: capsule_bootstrap_test.sh, req_validate_test
- lib/libservice/tests
- usr.bin/procstat/tests/procstat_test.sh (coalition view)
- the dq_regress suite (coalition ids in tickets)
- a kernel build with and without the module directory

## 5. ABI summary

| Removed | Kind | Slice |
|---|---|---|
| `kern.mac_capability_coalition.max`, `.max_members` | sysctl | A |
| ENOMEM from coalition connect, enlist, join; SIGKILL-after-fork for limit; DTrace `deny` reasons `enlist-limit`, `join-limit`, `fork-limit` | behaviour | A |
| `COALITION_OP_RUSAGE` (11), `struct coalition_rusage_reply` | wire op and struct | B |
| service `accounting`, `ACCT_OP_*` 1-6, `acct_charge_request`, `acct_rule_request`, `acct_get_rules_request`, `acct_reply`, `acct_rule_entry`, `acct_rules_reply`, `ACCT_STATUS_*`, `ACCT_RULE_*`, SDT `mac_capability_acct`, module `mac_capability_accounting` | service, wire, DTrace, module | C |

There are no ioctl numbers in /dev/mac_capability itself to change: coalition ops travel inside MAC_CAPABILITY_CALL
payloads [V header :20-35]. No stubs.

## 6. Are rdoms, jails and coalitions correct together?

### 6.1 What each one is

| | rdom | jail | coalition |
|---|---|---|---|
| Holds processes | `p->p_rdom` pointer plus a **count** `members` (no list) (rdom.h:95-109 [V]; kern_fork.c:518-520 [V]) | `p_ucred->cr_prison`, `pr_proclist` | a member list plus a global proc hash, **one coalition per process** (.c:2756-2764 comment [V]; hash :853-880 [V]) |
| Other members | child domains, bound jails (`prisons`), descriptors (`handles`) | child jails | jails, sockets, shm, capability instances, nested coalitions (man4 :27-29, :95-106 [V]) |
| How a process enters | fork inheritance; `rdom_join(2)`; jail attach to a bound jail (rdom.4 Membership :170-195 [V]) | jail_attach, jail_set(JAIL_ATTACH), fork | fork inheritance (.c:2804-2898 [V]); ENLIST of a procdesc (may **rehome** an inherited membership); JOIN; JOIN_REHOME |
| Direction of moves | only deeper; never to an ancestor, a sibling or another tree, even for root (rdom.4 :196-205 [V]; `rdom_move_decide` kern_rdom.c:1908-1920 [V]) | only into a child jail | **lateral** to any coalition the caller can address (man4 :103-106 [V]; fork comment .c:2812-2820 [V]) |
| Process leaves | at **reap** (kern_exit.c:1223-1229 [V]); zombies and open procdescs hold it (rdom.4 :221-226 [V]) | at exit or reap | at `process_exit_resources`, after fd table and vmspace release, **before** reap (.c:2734-2790 [V]); or on close or release of the coalition |
| Object goes away | ALIVE until RDOM_RETIRE; freed when no jail binding, descriptor, child or member remains (rdom.4 :146-157, :167-169 [V]) | removal, then last reference | instance close or revoke; cleanup records outlive it (man4 :48-73 [V]) |
| Jail relation | a jail is **bound once** to a domain via `rdom_fd`, only while empty; it lasts the jail's life (rdom.4 Jails :257-290 [V]; `rdom_prison_bind` kern_rdom.c:2196-2252 [V]) | — | a jail can be a **member**; terminating the coalition removes the jail (prison_remove); the coalition holds `prison_hold` (.c:538-583 [V]) |
| Authority | Capsicum rights on rdom descriptors (rdom.4 :24-45 [V]) | jail privileges and jaildescs | mac_capability service minted by capsule (.c:4169-4172 MINTABLE [V]) |

### 6.2 Inconsistent combinations that are possible today (all [V] by construction; none is checked)

1. **Coalition A, domain D, unrelated.** mac_capability_coalition.c has no rdom reference, and kern_rdom.c has no
   coalition reference (grep [V]). After a lateral rehome (ENLIST procdesc / JOIN_REHOME) the process is in the
   consumer's coalition but still in the factory's domain, because rdom cannot move laterally (kern_rdom.c:1916-1919
   [V]). Lifecycle follows the coalition; resource charging follows the factory. This is the launcher pattern the fork
   comment endorses (.c:2812-2820 [V]).
2. **Jail J (bound to domain D_J) is a member of coalition A, while processes inside J are members of coalition B.**
   The coalition module registers only `prison_uref_release`, `process_fork`, `process_exit` and
   `process_exit_resources` handlers (.c:4132-4156 [V]). There is no jail-attach hook, and `coalition_process_fork`
   looks only at the parent's process membership (.c:2821-2830 [V]), never at the jail OSD. So a process attaching to
   J keeps coalition B. jail_attach does deepen its domain to D_J (kern_jail.c:3466, 3536 [V]). Result: jail = J,
   domain = D_J, coalition = B. Terminating A then kills B's processes through prison_remove. This is by design
   (enlisting a jail needs jail-remove privilege, man4 :108-127 [V]), but it is surprising.
3. **Zombie window.** Between resource-exit and reap, `ki_coalition` reads 0 (the hash entry is gone) while `ki_rdom`
   still names the domain and the domain still counts the process (rdom.4 :221-226 [V]). A supervisor that waits for
   coalition CLEANUP_STATUS COMPLETE and then RETIREs the domain will see the domain stay alive until the zombies are
   reaped. rdom.4 documents this ("the last process to be reaped frees it"), so it is not a bug, but it is a
   cross-object ordering rule that nobody states [I].
4. **Coalition released, domain kept.** Signal-zero release or close detaches unsignalled members (man4 :52-55 [V]):
   the process belongs to no coalition but stays in its domain for life. That is correct for both models.

### 6.3 Races and leaks across the three

- **No shared locks and no cross-references, so no lock-order hazards between rdom and coalition today** [V by grep].
- Jail plus rdom: binding requires an empty jail with no child jails (kern_rdom.c:2219-2224 [V]). Coalition jail
  enlist requires a live jail (.c:566-572 [V]). They do not interact.
- Coalition `prison_hold` (.c:577-579 [V]) delays the prison's last free, and therefore `rdom_prison_release`
  (kern_jail.c:4217 [V]). A retired domain bound to an enlisted jail is freed only after the coalition's jail cleanup
  drops its hold (cleanup waits for user refs to drain, .c:648-760 [V]). That is a held reference, not a leak: if the
  coalition's cleanup completes, the domain is freed [I]. If the holder leaks the coalition instance, the jail and the
  domain stay, which is the expected consequence.
- rdom fork inheritance cannot fail today (kern_rdom.c:1054-1062 [V]). Coalition fork inheritance publishes the member
  before the kill (.c:2862-2897 [V]). So neither can leave a live child outside its parent's group. After S3 makes rdom
  inherit fallible, the order in do_fork must be: rdom check (fallible, before commit), then coalition publish (cannot
  fail after commit). Otherwise a refused fork could leave a coalition reservation (`co_pending_forks`, .c:2832-2836 [V])
  half-done [I].

### 6.4 Duplication that DESIGN would add

- **Group kill.** DESIGN 7.8 `RDOM_KILL` (needs a new per-domain member list, slice S2c) and the 8.4 OOM daemon would
  kill a unit "by domain". The unit already has a coalition with fork-safe TERMINATE, GRACEFUL, cleanup status, and
  coverage of jails, sockets and nested coalitions. Two kill paths with different member sets (cases 6.2.1 and 6.2.2)
  will kill different process sets for the same unit [I].
- **Deadline.** DESIGN 3.2 (wallclock row) and S4 add `RDOM_KNOB_DEADLINE`, while `COALITION_OP_SET_DEADLINE` already
  exists, with grace and a signal (proto.h:160-165 [V]).
- **Aggregate usage.** RUSAGE (removed by slice B) against rdom stats: resolved by this plan.

### 6.5 Unify or keep separate? Recommendation: separate objects, defined relationship

Unifying (one object, as cgroup v2, or Darwin coalitions with ledgers) conflicts with two invariants, each necessary in
its own role:
- rdom's "only deeper, never leave" rule is what makes a limit unescapable (rdom.4 :196-205; kern_rdom.c:1908-1920 [V]).
  The coalition launcher pattern needs lateral rehome (.c:2812-2820 [V]). One object cannot have both.
- Coalition members include jails, sockets, shm and capabilities. These are lifecycle targets, not resource
  principals. rdom membership is processes, and jails by binding. Authority models differ too: Capsicum rights on
  rdom descriptors against minted mac_capability instances.

Defined relationship (proposal; owner decision):
1. **Binding.** Add `COALITION_OP_SET_DOMAIN {rdom fd with CAP_RDOM_ATTACH}`, set once, like SET_RESPONSIBLE. A process
   admitted to a bound coalition (enlist, join, rehome) is deepened into that domain in the same commit, using the
   existing `rdom_move_prepare`/`commit`/`abort` (kern_rdom.c:1929-2023 [V]). If rdom refuses (EPERM, ESTALE, a CPU
   class conflict), the admission fails and the old membership is kept. Fork needs nothing new: both objects already
   inherit from the parent. Lock order: co_sx → hash lock → PROC_LOCK, with rdom_lock taken inside prepare only [I].
   This removes case 6.2.1 for bound coalitions. A system factory runs in the root domain, so deepening a worker into
   the consumer's domain is allowed (rdom_move_decide :1916-1918 [V]).
2. **Jail.** When a jail is enlisted in a bound coalition, require that the jail's domain be the coalition's domain or
   below it. That makes case 6.2.2's domain consistent; coalition-per-process can still differ, by design.
3. **One kill path, one deadline.** User-space group kill and deadline stay in coalitions. The switchboard OOM daemon
   (DESIGN 8.4) terminates the unit's **coalition**. `RDOM_KILL` remains only for the kernel's domain-local OOM action,
   where no supervisor is involved (S2c). Drop `RDOM_KNOB_DEADLINE` from DESIGN 3.2 and S4, or define it as "terminate
   the bound coalition" [I].
4. **Observation.** STAT reports the bound domain id; `RDOM_INFO` needs nothing new. Each unit gets one coalition
   bound to one domain, created together by switchboard (DESIGN 14.5).
5. **Docs.** rdom.4 and mac_capability_coalition.4 each get a short section on the other: who charges (rdom), who stops
   (coalition), and the zombie ordering in 6.2.3.

### 6.6 Wrong documentation found while checking

- docs/book/src/compat/jails.md:63 claims that processes forked inside an enlisted jail inherit the jail's coalition
  through the OSD. There is no such code. `coalition_process_fork` uses only the parent's proc-hash entry
  (.c:2821-2830 [V]), and `osd_jail_get` is called only at :568, :594 and :3098 (set, set-member, close cleanup) [V].
  The comment at .c:287 is stale for the same reason. The same doc line also describes the caps that slice A removes.
- docs/book/src/capability/coalitions-and-accounting.md:95-98 says an over-limit fork child "is left outside the
  coalition". The code SIGKILLs it (.c:2854-2897 [V]).

