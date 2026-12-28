# rdom, jails and coalitions as composable object capabilities (DESIGN, revision 1)

Date 2026-12-26. Tree: /usr/src, branch `dev`, HEAD 09d91cdfb5. This is a read-only design: nothing was built or tested.
- [V] means read in the source at the cited line.
- [I] means inferred.
- Paths are relative to /usr/src unless they start with /usr/obj.

Short names for the inputs:
- AUDIT = /usr/obj/5BSD-work/agents/coalition-audit/AUDIT.md
- RDESIGN = /usr/obj/5BSD-work/agents/rdom-coverage/DESIGN.md
- REVIEW = /usr/obj/5BSD-work/agents/rdom-precedent/REVIEW.md
- LIFE = /usr/obj/5BSD-work/agents/rdom-impl/tmp/LIFECYCLE-design.txt
- KID = /usr/obj/5BSD-work/agents/kernel-identity-design/DESIGN.md
- CAM = docs/capability-authority-model.md

The owner gave two directions:
- 12-26: "Keep all three as capabilities such that you can apply one to each other." Keep three objects. Do not merge
  them, and do not settle for the one-way binding in AUDIT 6.5.
- Later: "Maybe our design should be rethought from an object capability perspective." That is the frame of this
  whole document (section 1), not an appendix.

The coalition resource controls (the caps, op 11 and the accounting service) are assumed already removed (AUDIT 4,
slices A-C).

---

## 0. Summary for the owner

**The frame.** Authority comes only from a reference you hold. The kernel rejects any operation whose authority would
come from something else:
- a uid or a privilege;
- a global name or number (jid, jail name, domain id, coalition id, pid);
- the caller's position, such as "my own coalition".

Each of the three objects is a descriptor with rights:
- **rdom**: Capsicum rights, mostly in place.
- **jail**: a jail descriptor with Capsicum rights, but today every use is *also* gated by a privilege check on the
  opener's credential.
- **coalition**: a mac_capability instance with **no per-operation rights**. Any holder can do everything.

"Applying one object to another" always has the same shape. The target **stores a reference** to the applied object
and takes on that object's job for its own contents:
- a domain applied to a jail or a coalition limits their processes;
- a jail or a domain applied to a coalition (as members) is torn down by it;
- each object nests in its own kind.

Each such operation needs a right on **both** sides. Its mutability (set once, while empty, or changeable) follows from
one rule: **a process's domain changes only by the process's own act or at its birth.** Section 4 gives the matrix.

**One job per object** (section 7):
- rdom = resources, limits and accounting, plus the kernel's OOM action inside a domain;
- jail = isolation (namespaces, network, filesystem root);
- coalition = lifecycle: group stop, deadline, watchdog, grace period, signal, leader, cleanup barrier and attribution.

rdom must **not** add:
- `RDOM_KNOB_DEADLINE`;
- a user-space group kill (`RDOM_KILL` as a supervisor tool);
- `RDOM_OWNED_KILL`;
- a freeze for supervisors.

Each of these is a coalition job, or it becomes one by composition: put the domain's owner descriptor into the
coalition.

**What the ocap audit found** (section 3). Most rdom operations are clean. The exceptions:
- creation authority comes from a privilege and from per-uid and per-jail counts;
- `RDOM_ROOT` is a privilege door;
- the rights of a child descriptor from `RDOM_OPEN` should derive from the parent descriptor's (R-F3).

For jails:
- every jail-descriptor use re-checks a privilege of the opener's credential;
- creating a child jail through a descriptor needs **no** right on that descriptor, only the caller's ambient
  privilege.

For coalitions:
- all-or-nothing instances;
- nesting a coalition and enlisting a capability member need no right on the member;
- a lateral rehome takes a process out of another coalition without any authority over that coalition.

Each finding comes with an ocap-clean fix and a cost.

**What the ocap view unifies** (section 10):
1. **One attenuation verb.** `cap_rights_limit` for all three. The recommended form gives coalition operations
   Capsicum rights; per-instance facets are the alternative.
2. **One revocation mechanism.** The grant lease (`grant_rv`, KID 5.8) is a kernel caretaker that works for any
   descriptor. A composition edge keeps the lease of the reference that made it (a membrane). Each object's own
   destroy operation (retire, remove, terminate) is destruction of the object, not revocation of a reference.
3. **One "owning reference" concept.** It already exists three times: `JDF_OWNING`, the coalition control instance,
   and the proposed `RDOM_OWNED`. Teardown of a unit is then *closing one descriptor*, because the others were passed
   into it.
4. **Grant holder bindings bind to objects, not ids.** Grant mint takes a descriptor, and the kernel compares objects.
   Ids remain facts in records.
5. **Keeping a reference across invocations.** ocijail and CRI-O must stop re-deriving authority through `RDOM_ROOT`
   plus a key path. They should inherit a parent-domain descriptor, or redeem an object grant held by a keeper.

The ocap precedents relied on (section 1.3): Capsicum, seL4, KeyKOS/EROS, Fuchsia and CloudABI.

**Size.** About 9 kernel slices (S to M each) and 4 userland slices (section 12). **26 owner decisions** are numbered
in section 13. The recommended path keeps every existing ABI that has users, except where a decision says otherwise.

---

## 1. The object-capability frame

### 1.1 Principles, stated as kernel rules

| # | Principle | Rule the kernel enforces in this design |
|---|---|---|
| P1 | **Authority only through held references** | An operation names its objects by descriptors held by the caller. The right it needs is checked on *that* descriptor (rdom.4:27-29 [V] already states this for rdom). |
| P2 | **No ambient authority** | No decision above the mint boundary reads uid, a privilege, jail membership, or "the caller's coalition/domain" to *grant*. POSIX checks remain only as the substrate (CAM 8 [V]), and MAC hooks may only *deny* (defence in depth). |
| P3 | **Designation equals authority** | No API accepts a global identifier (jid, jail name, domain id, coalition id, pid) as the designation of an object to act on. Identifiers are *facts*: they are reported, compared as checks (`expected_id`, rdom.4:104-108 [V]) and logged. Names are allowed only *relative to a held reference*: a key under a domain descriptor, as with `openat` beneath a directory descriptor. |
| P4 | **Attenuation by derivation** | Every derived reference (a dup, a child object, a facet, a lease) has rights ⊆ its source's, or a documented, monotone function of them that never exceeds the source's authority. |
| P5 | **Delegation by passing** | Authority moves only by passing descriptors: SCM_RIGHTS, channels, mac_capability attachments, or inheritance at fork or exec under cap_clofork/cap_cloexec. `cap_xfer` limits who may pass further. |
| P6 | **Revocation by caretakers or membranes** | Withdrawing authority acts on a revocable forwarder the grantor kept (a grant lease), never on a global lookup ("kill every fd naming domain 7"). Everything reached *through* a revocable reference is revocable with it, including references stored in other objects (composition edges). |
| P7 | **Confinement** | A confined program receives all its authority at birth as descriptors and can obtain no more by name. Capability mode is the enforcement; CloudABI is the model. |
| P8 | **Least authority** | Each holder gets only the rights for its job. Examples: a heartbeat-only coalition reference for a workload; an observe-only domain reference for a monitor. |
| P9 | **Destruction is not revocation** | Retire, remove and terminate destroy or fence the *object* for everyone. Revocation withdraws *one holder's* reference. The two are separate operations with separate rights. |

### 1.2 The mint boundary

As CAM 1 [V] says, a pure system still needs exactly one seam where authority is created. For these three objects
the seam is **capsule (PID 1) at boot**:
- it opens the root domain;
- it holds the jail factory (prison0's descriptor, section 3.2 J-F1);
- it holds the coalition service.

It delegates these to switchboard, and switchboard delegates them to units. Every other privilege check on these
objects becomes either:
- (a) a mint-time check, done once when a descriptor is created, after which the descriptor's rights *are* the
  authority; or
- (b) removed.

### 1.3 Precedent relied on

| System | Design relied on here | Where it is used |
|---|---|---|
| **Capsicum** (Watson, Anderson, Laurie, Kennaway, USENIX Security 2010; FreeBSD capsicum(4), cap_rights_limit(2), pdfork(2)) | Rights on descriptors, monotone narrowing, capability mode removes global namespaces, process descriptors as owning references. Capsicum has **no revocation** | rights model for all three objects (3, 8); procdesc as the model owning reference (10.3) |
| **seL4** (seL4 Reference Manual: capability derivation tree, `Mint`, `Revoke`, untyped memory and `Retype`, badged endpoints) | Derived capabilities carry rights ⊆ the source; `Revoke` removes every capability derived from one, including copies stored in other objects; kernel memory is allocated only by retyping an *untyped* capability you hold, so allocation authority and quota are a capability | P4; membrane edges (10.2); per-parent child quota instead of per-uid counts (3.1 R-F2); badges correspond to the coalition facet or rights word |
| **KeyKOS / EROS** (Hardy, "KeyKOS Architecture", 1985; Shapiro et al., "EROS: a fast capability system", SOSP 1999) | **Space banks**: storage authority and quota by key, hierarchical; destroying a bank destroys what was bought from it. **Meters**: CPU time authority by key, hierarchical, with parent meters bounding children. **Factories/constructors** certify that a yield is confined | rdom is a meter plus space bank (CPU quota and memory limit by descriptor, hierarchical); owned-domain retire is bank destruction; the agent sandbox is a factory yield (9.3) |
| **Fuchsia / Zircon** (zircon handles and rights; `zx_handle_duplicate`/`zx_handle_replace` take a rights mask that can only shrink; jobs: `zx_task_kill` on a job kills its tree; process creation needs a job handle with `ZX_RIGHT_MANAGE_PROCESS`; privileged operations need a *resource* handle, never a uid) | Rights shrink on duplicate; the lifecycle tree (job) is separate from memory attribution; privileged kernel operations need a held resource object | coalition = job-like lifecycle tree; `RDOM_ROOT` becomes a held root handle from capsule (3.1 R-F1) |
| **CloudABI** (Nuxi, 2016; Capsicum-based, no global namespaces, all authority passed at start as descriptors) | Programs are born with their descriptors and cannot open by global name | units and sandboxes receive their coalition, domain and jail references at launch, never by name (9) |
| **Robust Composition** (M. S. Miller, PhD thesis, Johns Hopkins 2006: caretaker, membrane, facets); Redell 1974 (revocable forwarder) | Revocation by a forwarder the grantor keeps; a membrane wraps everything passed through it; facets are attenuated views of one object | grant leases as caretakers; composition edges inherit leases (membrane); coalition facets (10.1) |
| **Linux clone3 `CLONE_INTO_CGROUP`** (Linux 5.7) | A child is created directly in a group named by a descriptor, so there is no window between fork and the move | optional "born into" spawn attribute (8.6, D20) |

Note the counter-example: Linux cgroup v2 delegates authority by **file ownership** (a uid), which is ambient. rdom
already improves on it (rdom.4:42-48 [V]: nothing needs a privileged opener).

---

## 2. The three objects as capabilities today

| | rdom | jail | coalition |
|---|---|---|---|
| Kernel object | `struct rdom` (kern_rdom.c:182-232 [V]) | `struct prison` | `struct coalition` (mac_capability_coalition.c:~190-200 [V]) |
| Reference type | `DTYPE_RDOM` descriptor from `/dev/rdom` ioctls | `DTYPE_JAILDESC` (jaildesc.h:55-61 [V]) | `DTYPE_MAC_CAPABILITY` instance of service "coalition" (.c:4169-4172 [V]) |
| Rights | `CAP_RDOM_CONFIGURE`, `_OBSERVE`, `_ATTACH`, `_DELETE` (capsicum.h:378-384 [V]) | `CAP_JAIL_ATTACH`, `_REMOVE`, `_SET`, `_VNET`, `_SOCKET`, `_IFMOVE` (capsicum.h:352-358, 387-390 [V]) | none per operation. Only transport: `MAC_CAPABILITY_REVOKE_SEND/RECV/CALL/MINT`, `cap_ioctls_limit` (mac_capability.4 "Capability control" [V]). One facet exists: `CLEANUP_WATCH` (proto.h:39-42 [V]) |
| Owning reference | none (proposed `RDOM_OWNED`, LIFE (1)) | `JDF_OWNING`: closing removes the jail (jaildesc.h:76 [V]) | the control instance: closing starts cleanup (man4 DESCRIPTION [V]) |
| Destroy operation | `RDOM_RETIRE` (fence, recursive) | `jail_remove_jd` | `TERMINATE` / `GRACEFUL` |
| Nesting | children by key under a parent (immutable chain) | child jails | nested coalition member, single parent (`co_nesting_depth != 0` → EBUSY, .c:1328-1339 [V]) |
| Events | `EVFILT_RDOM` planned (RDESIGN 11.3; LIFE (4)) | `EVFILT_JAILDESC` notes REMOVE/ATTACH/CHILD (kern_jaildesc.c:354-400 [V]) | RECVMSG `COALITION_NOTE_*` (proto.h:309-323 [V]) |

---

## 3. Ocap audit of every existing operation

Verdicts:
- **clean**: authority from a held reference only.
- **hybrid**: a held reference *and* an ambient check.
- **ambient**: no held reference grants it.
- **narrow**: the result should carry fewer rights than it does; the fix column says how.

### 3.1 rdom

| Op | Authority today | Verdict | Ocap-clean form |
|---|---|---|---|
| open `/dev/rdom` | world-accessible; `CAP_IOCTL` on the device descriptor (rdom.4:50-58 [V]) | **clean**: the device is a system-call surface that holds no authority | keep |
| `RDOM_ROOT` | `PRIV_RDOM_CREATE`; EPERM jailed, ECAPMODE (kern_rdom.c:745-748 [V]; rdom.4:69-78 [V]) | **ambient** (a privilege door to the global root) | **R-F1**: the root descriptor is minted once, to capsule (PID 1) at boot, like `auth_issuer` (KID 1.1 [V]), and delegated from there. `RDOM_ROOT` then answers EPERM to anyone but PID 1, except that a test kernel keeps the privilege path. D1 |
| `RDOM_OPEN` (open by key) | `CAP_RDOM_CONFIGURE` on the parent (rdom.4:79-87 [V]) | **clean** (the name is relative to a held reference) | keep |
| `RDOM_OPEN` + `RDOM_CREATE` | parent `CONFIGURE` **and** `PRIV_RDOM_CREATE` (kern_rdom.c:794 [V]), charged to the creator's real uid or top jail (`kern.rdom.max_per_uid` / `max_per_prison`, kern_rdom.c:72-86 [V]; rdom.4:709-722 [V]) | **hybrid** (privilege, plus quota keyed by identity) | **R-F2**: creation authority is parent `CONFIGURE` alone. The quota becomes a per-parent child budget (`DOMAINS_MAX` on the parent, RDESIGN 3.2 last row), set by a holder with `CAP_RDOM_LIMIT` on the parent: a space bank or seL4 untyped. `kern.rdom.max` stays as a kernel safety bound (a resource, not authority). D2 |
| result rights of `RDOM_OPEN` | as rdom.4:89-98 documents [V] | **narrow** | **R-F3**: child rights = parent rights ∩ ALL, plus `CAP_RDOM_LIMIT` iff the parent carries `CONFIGURE` (the children's knobs are the parent holder's to set, RDESIGN 11.5). A leased parent gives a leased child (KID 5.8 table [V]: "RDOM_OPEN children inherit the lease"). D3 |
| `RDOM_INFO`, `RDOM_NEXT` | `CAP_RDOM_OBSERVE` (rdom.4:116-134 [V]) | **clean** | keep |
| `RDOM_RETIRE` | `CAP_RDOM_DELETE` plus an id match (rdom.4:135-148 [V]) | **clean** (the id is a check) | keep. It is destruction (P9) |
| `RDOM_POLICY` | `CAP_RDOM_CONFIGURE` (kern_rdom.c:996-1040 [V]) | clean but coarse: one right covers both configuration and limits | add `CAP_RDOM_LIMIT` (RDESIGN 11.5, D6 there; REVIEW C6 makes it a hard prerequisite) |
| `rdom_join(2)` | `CAP_RDOM_ATTACH` on the descriptor; acts on the caller only; MAC `rdom_check_join` may deny (kern_rdom.c:2054-2140 [V]) | **clean** (a self act with a held reference) | keep |
| jail attach deepening | the jail's stored binding (kern_jail.c:3462-3468 [V]) | **clean** (the authority is the stored ATTACH reference, see 4.2) | keep |
| `ki_rdom`, `ps -o rdom` | global ids readable by anyone who sees the process (rdom.4:226-236 [V]) | clean (facts, not designation) | keep. Rule P3: no API may accept them as designation |
| `kern.rdom.max_per_uid`, `max_per_prison`, `max` | root sysctls | **ambient** (identity-keyed quota) | `max_per_*` go with R-F2. `max` stays (kernel bound) |
| `RDOM_FAULT_INJECTION` test driver | test option only | n/a | keep |

### 3.2 jail

| Op | Authority today | Verdict | Ocap-clean form |
|---|---|---|---|
| `jail_set`/`jail_get` by jid or name; `jail_attach(jid)`; `jail_remove(jid)` | `PRIV_JAIL_SET/ATTACH/REMOVE` of the caller (kern_jail.c:1231-1237 [V]), with the target named by a global jid or name | **ambient** (upstream ABI) | keep as the POSIX substrate, refused in capability mode (it is already). New 5BSD code never uses it (P3) |
| `jaildesc_alloc` (`JAIL_GET_DESC`/`JAIL_OWN_DESC`) | `JAIL_OWN_DESC` needs `PRIV_JAIL_REMOVE` at creation; the file is FWRITE only if the opener has `PRIV_JAIL_SET` (kern_jaildesc.c:160-187 [V]) | **clean at mint** | **J-F2**: mint the Capsicum rights from those privileges here, once: SET if PRIV_JAIL_SET, REMOVE if PRIV_JAIL_REMOVE, ATTACH if PRIV_JAIL_ATTACH. An unprivileged `JAIL_GET_DESC` gets no action rights (only observe/kqueue) |
| `jail_set(JAIL_USE_DESC)`, `jail_attach_jd`, `jail_remove_jd` | `CAP_JAIL_SET/ATTACH/REMOVE` on the descriptor **and** `priv_check_cred(fp->f_cred, PRIV_JAIL_*)` at every use (kern_jail.c:1632-1640, 3281-3287, 3386-3393 [V]) | **hybrid** | after J-F2, drop the use-time `priv_check_cred` (the rights already encode it). MAC hooks stay as deny-only. Upstream divergence: D4 |
| `jail_set(JAIL_AT_DESC)` (create a child under a descriptor) | `jaildesc_find(..., &cap_no_rights, ...)` (kern_jail.c:1196-1203 [V]) plus the caller's `PRIV_JAIL_SET` (:1231) | **ambient** (the descriptor only designates) | **J-F1**: require a new right `CAP_JAIL_CREATE` (or reuse `CAP_JAIL_SET`) on the parent descriptor, and no caller privilege. Capsule gets a prison0 descriptor with CREATE at boot (the jail factory). D5 |
| `rdom_fd` in jail_set | `CAP_RDOM_ATTACH` on the domain descriptor (kern_jail.c:1167-1175 [V]) | **clean** on the rdom side | keep (4.2) |
| vnet, ifmove, socket rights | `CAP_JAIL_VNET/SOCKET/IFMOVE` | **clean** | keep |
| `JDF_OWNING` close removes the jail | owning descriptor (kern_jaildesc.c:266-300 [V]) | **clean** (an owning reference, like procdesc) | keep. It is the model for 10.3 |

### 3.3 coalition

| Op | Authority today | Verdict | Ocap-clean form |
|---|---|---|---|
| obtain a coalition | `/dev/mac_capability` mode 0600 plus `MAC_CAPABILITY_CONNECT` by service name (mac_capability.4 [V]); capsule mints; switchboard holds the service descriptor and calls `MINT_INSTANCE` (usr.sbin/switchboard/mac_capability_direct.c:95-114 [V]) | **clean at mint** (PID 1 is the seam, CAM 1) | keep |
| `MINT_INSTANCE` from an instance | any holder of a mintable instance gets a new, unrelated coalition (.c:4171 `MINTABLE` [V]) | clean but broad: a unit's coalition reference is also a coalition factory | holders that pass instances call `REVOKE_MINT` first. Better: the factory right lives only on the service descriptor (D8) |
| every operation | none: any holder may TERMINATE, ENLIST, SET_DEADLINE … (`coalition_call_cred` receives no rights of the invoking descriptor, .c:3338-3380 [V]) | clean but **not least authority** | **C-F1**: per-operation rights (10.1, D6) |
| `ENLIST` procdesc | `CAP_PDKILL` on the procdesc (.c:476-494 [V]) | **clean** (kill authority ⊇ group-kill authority) | keep |
| `ENLIST` procdesc that **rehomes** an inherited membership | PDKILL on the process (fork comment .c:2812-2820 [V]) | **narrow**: should also need authority over the source | **C-F2**: a lateral rehome by a third party needs authority over the source as well: a source reference with ENLIST or TERMINATE rights attached as a second descriptor. Otherwise EBUSY. A self rehome (`JOIN_REHOME`) is a self act and stays clean. D9 |
| `ENLIST` jaildesc | `CAP_JAIL_REMOVE` **and** `priv_check_cred(fp->f_cred, PRIV_JAIL_REMOVE)` **and** MAC remove (.c:1196-1215 [V]) | **hybrid** | after J-F2, `CAP_JAIL_REMOVE` alone (MAC stays deny-only) |
| `ENLIST` socket, shm | `CAP_SHUTDOWN`, `CAP_FTRUNCATE` (.c:487-490 [V]) | **clean** | keep |
| `ENLIST` mac_capability instance | default case (.c:491-492 [V]); termination revokes the instance (.c:2028, 3064 [V]) | **narrow** [I] | require that the descriptor permits `MAC_CAPABILITY_TERMINATE` (ioctl allowlist) |
| `ENLIST` nested coalition | terminating the parent terminates the child (man4 TERMINATE [V]) | **narrow** (enlisting should need termination rights on the child) | require `CAP_COAL_TERMINATE` on the child reference (after C-F1) |
| `JOIN` | holds the instance; acts on the caller (.c:1434-1490 [V]) | **clean** | keep (bound case: 4.3) |
| `SET_LEADER` procdesc | no right on the procdesc | clean enough (it affects only this coalition; it learns that the process died) | require `CAP_PDWAIT` (D-minor, in D9) |
| `SET_RESPONSIBLE` fd or `COALITION_RESP_CALLER` | a held coalition or procdesc reference, or "the caller's own coalition" (proto.h:248-271 [V]) | fd form **clean**; `RESP_CALLER` is self-designation (attribution, not authority) | keep. Attribution edges are facts |
| `STAT`, `CLEANUP_STATUS`, `CLEANUP_WATCH` | instance; `CLEANUP_WATCH` yields an observe-only facet that cannot mint, mutate or be enlisted (man4 [V]) | **clean**. `CLEANUP_WATCH` is the existing precedent for facets | generalise (10.1) |
| `ki_coalition`, `ps -o coal`, `pkill -C <id>` | ids are facts; pkill then uses kill(2) with POSIX authority (bin/pkill/pkill.c:516-520 [V]) | clean (designation is not authority; kill(2) is the substrate) | keep |
| credential trailer (uid, gid, jid, imageid) | stamped by the kernel on every message (mac_capability.4 "Credential trailer" [V]) | facts. **Clean only if services never authorise by them** (CAM 4) | keep. The rule applies to every service |

### 3.4 Verdict

rdom is the closest to ocap. The rdom gaps are:
- creation authority (R-F2);
- the root door (R-F1);
- child rights derived from the parent (R-F3).

Jails are hybrid because of the upstream design: a descriptor carries its opener's credential, and authority =
rights ∩ that credential's privileges. Coalitions are ocap at the object level but have no attenuation. Every fix
above is local.

---

## 4. Composition operations

### 4.1 What "apply X to Y" means

**Applying X to Y** means that Y stores a reference to X and takes on X's job for Y's contents. Three kinds of stored
reference exist:

| Kind | Meaning | Stored as | Example |
|---|---|---|---|
| **placement** | Y's processes are placed in X and limited by it | a count or file reference on the domain | domain → jail, domain → coalition |
| **teardown** | Y destroys X when Y is torn down | a member record holding X's descriptor file | jail → coalition, domain-owner → coalition, coalition → coalition |
| **nesting** | X is a child of Y of the same kind; the parent's job bounds the child's | parent pointer (immutable) | rdom → rdom, jail → jail, coalition → coalition |

References point **toward** the resource object and **down** the nesting tree. rdom holds no back reference to jails
or coalitions, only counts (kern_rdom.c header :25-30 [V]). So composition can never create a reference cycle across
kinds.

### 4.2 The matrix (rights on both sides, mutability, why)

"Holder side" is the reference being applied; "target side" is the reference being changed.

| # | Operation | Applied reference and right | Target reference and right | Mutability | Why |
|---|---|---|---|---|---|
| A1 | **bind domain → jail** (exists) `jail_set(rdom_fd=)` | rdom, `CAP_RDOM_ATTACH` | jaildesc `CAP_JAIL_SET` (today plus `PRIV_JAIL_SET`) | **set once, while empty**: no process and no child jail (EBUSY); the domain must be ≤ the parent jail's domain (EPERM); explicit bind to a retired domain ENOENT (kern_rdom.c:2196-2252 [V]; rdom.4:257-310 [V]) | "Every process in the jail is in the domain or below" (rdom.4:223-224 [V]) can be true from the start only if nobody is inside. Rebinding a populated jail would need moving other processes (forbidden, I6) or sideways moves (forbidden by rdom). The binding gives every jail attacher a derived ATTACH on the domain: binding *delegates* attach authority to the jail |
| A2 | **bind domain → coalition** (new) `COALITION_OP_BIND_DOMAIN` | rdom, `CAP_RDOM_ATTACH` | coalition `CAP_COAL_BIND` (after C-F1; until then, the instance) | **set once** (EALREADY), **while empty** of process, jail and nested members (EBUSY), not terminating (ESHUTDOWN), domain ALIVE (ESTALE), and ≤ the effective domain of the parent coalition if nested (EXDEV) | Same reasoning as A1: the invariant I2 must hold from the first admission. Set once like `SET_RESPONSIBLE` (proto.h:257 [V]) |
| A3 | **enlist jail → coalition** (exists) `ENLIST jaildesc` | jaildesc `CAP_JAIL_REMOVE` (today plus the f_cred privilege) | coalition `CAP_COAL_ENLIST` | **changeable**: added at any time while the jail is alive; leaves when the jail is removed. New check when the coalition has an effective domain: the jail must be **explicitly bound** (`pr_rdom_bound`) to a domain ≤ that domain (EXDEV) | Teardown authority is the jail's REMOVE right, stored. The domain check keeps I3. Requiring an explicit binding makes it final (A1 is set once) |
| A4 | **admit process → coalition** (exists: ENLIST procdesc, JOIN, JOIN_REHOME, fork) | procdesc `CAP_PDKILL` (ENLIST) or self | coalition `CAP_COAL_ENLIST` or `CAP_COAL_JOIN` | changeable. In a bound coalition: **self admission deepens** the caller into the domain; **ENLIST procdesc requires the target to be at or below the domain already** (EXDEV); fork inherits (nothing new) | I6: a process's domain changes only by its own act or at birth. Remote moves are not supported by rdom: CPU accounting relies on the mover's own single-threading (kern_rdom_cpu.c:1240-1245 [V]; join single-threads, kern_rdom.c:2088-2105 [V]) |
| A5 | **domain owner → coalition** (new use of A2 or of ENLIST) | the `RDOM_OWNED` owner file (LIFE (1)) passed as the A2 descriptor | as A2 | as A2 | Composition by passing: when the coalition drops the file, the owner close auto-retires the domain (L4). This replaces `RDOM_OWNED_KILL` (7.2) |
| A6 | **owning jaildesc → coalition** (exists, as A3 with a `JAIL_OWN_DESC` file) | `JDF_OWNING` jaildesc with REMOVE | coalition ENLIST | as A3 | The jail goes away at terminate (prison_remove) and also when the coalition drops the last reference to the owning file |
| N1 | **nest domain** (exists) `RDOM_OPEN|RDOM_CREATE` | parent `CAP_RDOM_CONFIGURE` (after R-F2, no privilege) | n/a (creates) | the parent chain is immutable | Hierarchical limits rely on a fixed chain |
| N2 | **nest jail** (exists) | parent jaildesc (after J-F1 `CAP_JAIL_CREATE`) | n/a | immutable parent; the child's domain ≤ the parent's (rdom_prison_bind EPERM [V]) | — |
| N3 | **nest coalition** (exists) `ENLIST coalition` | child coalition reference with `CAP_COAL_TERMINATE` (new) | parent `CAP_COAL_ENLIST` | changeable while not terminating; single parent (EBUSY); depth ≤ 16 and no cycle (ELOOP) (.c:1328-1360, 896-926 [V]). New: eff_dom(child) ≤ eff_dom(parent) (EXDEV, I4) | A parent's terminate kills the child, so the enlister must hold kill authority on the child (P4) |

**Not offered, and why:**
- **coalition → domain as a kill path** ("terminate everything in domain D"). rdom keeps no member list for
  supervisors, and kill is not its job. The supervisor terminates the coalition.
- **jail → coalition as forced placement** ("put all coalition members in jail J"). A jail attach is a self act by
  design (rdom.4:185-190 [V]). Members enter a jail by their own call, or by being born in it.
- **coalition → jail adoption** ("a process attaching to an enlisted jail joins that coalition"). Optional; see D10.
  It would close AUDIT 6.2.2. The C holder already has REMOVE authority over J, so adoption adds only the authority to
  send non-kill signals.

### 4.3 How a bound admission runs

This is `coalition_join` (.c:1434-1490 [V]) extended. The order keeps the rule "nothing changed on failure" and adds
no new lock nesting:

1. `thread_single(p, SINGLE_BOUNDARY)` if the process has threads (as in `sys_rdom_join`, kern_rdom.c:2088-2105 [V]).
2. `rdom_move_prepare(p, eff_dom(C), &rm)`. It returns EPERM (not comparable, mapped to **EXDEV** at the coalition
   API, D11), ESTALE (retired), or EPERM from the CPU-class gate. It takes `rdom_lock` as a leaf and holds no
   coalition lock (kern_rdom.c:1929-1965 [V]).
3. `sx_xlock(co_sx)`. Check `COF_TERMINATING|GRACE|CLOSING` (ESHUTDOWN), then the hash lookup (EBUSY) under the hash
   read lock.
4. `PROC_LOCK(p)`; `rdom_cpu_member_ok_locked`; `rdom_move_commit`; `PROC_UNLOCK`. The process is single-threaded and
   co_sx is held, so nothing can fail after this step.
5. Insert into the hash under its write lock, then publish the member.
6. `sx_xunlock`; `rdom_move_done(old)`; `thread_single_end`.

On any failure before step 4, `rdom_move_abort`.

`JOIN_REHOME` is the same, with the source coalition locked as today. `ENLIST` of a procdesc in a bound coalition
does not move. Under co_sx and `PROC_LOCK(target)` it checks `rdom_contains(eff_dom(C), target->p_rdom)` and returns
EXDEV otherwise.

**The launcher pattern** (AUDIT 6.2.1). A system factory hands a worker that runs in the root domain to a consumer's
bound coalition. Under A4 that ENLIST answers EXDEV. The worker must join itself: the factory passes it the
consumer's coalition reference with `CAP_COAL_JOIN`, or an rdom reference. That is the honest ocap answer: the
worker's resources move only with its own act. If a real user needs a third-party move, D12 offers a *deferred self
move*: a pending domain applied by the target at its next return to user mode (an AST, like `TDA_RDOMCPU`). It costs
**M**. No such user was found: `JOIN_REHOME` is used only by session join, lib/libservice/service_ambient.c:164-177
[V], which is a self act.

---

## 5. Invariants, enforced at each operation

eff_dom(C) is defined as:
- C's bound domain, if C is bound;
- otherwise eff_dom(parent(C)), if C is nested;
- otherwise none.

`≤` means "at or below" in the domain tree; the root is above everything.

| # | Invariant | Enforced at | Error when violated |
|---|---|---|---|
| I1 | Every process in jail J is in dom(J) or below | A1 (bind only while empty); jail attach deepens (kern_jail.c:3462-3468 [V]); rdom moves are deeper only | EBUSY (bind), EPERM / ESTALE (attach) [V] |
| I2 | Every **live** process member of C (before `process_exit_resources`) is in eff_dom(C) or below | A2 (while empty); A4 self admission deepens; ENLIST procdesc requires containment; N3 requires I4; fork inherits both from one parent; `rdom_join` and jail attach only deepen | EBUSY (A2), **EXDEV** (not comparable, D11), ESTALE (retired), EPERM (CPU class) |
| I3 | Every jail member J of C with eff_dom(C) has an explicit binding with dom(J) ≤ eff_dom(C) | A3 | EXDEV |
| I4 | eff_dom(child) ≤ eff_dom(parent) for nested coalitions. An unbound child that has process or jail members cannot be nested under a coalition with a domain | N3; A2 on a nested coalition | EXDEV |
| I5 | Each binding is made once | A1 (`pr_rdom_bound`), A2 (`co_rdom != NULL`) | EBUSY (A1, as today), EALREADY (A2) |
| I6 | A process's domain changes only by its own call (`rdom_join`, jail attach, coalition self admission) or at its birth | every path: no API moves another process | EXDEV (ENLIST procdesc not contained) |
| I7 | Admission into anything that would deepen into a retired domain is fenced | `rdom_move_prepare` (kern_rdom.c:1953-1957 [V]) for all of join, attach and coalition admission | **ESTALE** everywhere. Today an explicit jail bind to a retired domain returns ENOENT (kern_rdom.c:2234 [V]); align it to ESTALE (D13) |
| I8 | rdom holds no reference to a jail or coalition object (counts only); coalitions and jails hold references to domains | design rule; reviewed per slice | n/a (no cycles, so no lifetime deadlock) |
| I9 | Lifecycle actions on processes (signal, group stop, deadline, watchdog, grace) are coalition operations. rdom's only kill is the kernel's in-domain OOM action | API surface (section 7) | n/a |
| I10 | Fork: the rdom check (fallible after RDESIGN S3) runs before the coalition publish (which cannot fail after commit) | do_fork order (AUDIT 6.3 [I]) | EAGAIN from fork, with no coalition reservation left half-done |
| I11 | A composition edge made through a leased reference is checked against the lease at every use (membrane, 10.2) | A1 at jail attach; A2 at admission; A3/A6 at terminate | EACCES (revoked), ESTALE (expired), as fget does (KID 5.8 [V]) |
| I12 | Lock order: `allprison_lock → rdom_lock` (existing, kern_rdom.c:40-61 [V]); `co_sx → coalition_proc_hash_lock`; `PROC_LOCK` never inside the hash lock in the new paths; `rdom_lock` is a leaf taken only inside rdom functions | 4.3; WITNESS in tests | panic under WITNESS |

**The zombie window** (AUDIT 6.2.3). It is not an inconsistency. It is an ordering rule, and it is now stated:
- a process leaves C at `process_exit_resources`, before it is reaped (.c:2734-2790 [V]);
- it leaves its domain only at reap (rdom.4:215-217 [V]).

So "C cleanup COMPLETE" implies that every C process has passed resource exit. "Domain empty" (REVIEW 15.2) also
implies they were reaped. Supervisors reap through their procdescs between the two (9.1 teardown).

---

## 6. Lifecycle when composed

### 6.1 Who holds what

| Holder → held | Reference | Dropped when | Source |
|---|---|---|---|
| process → domain | `p_rdom` member count | reap | kern_exit.c:1223-1229 [V] via AUDIT |
| process → coalition | proc hash entry and member | `process_exit_resources`, or coalition release | .c:2734-2790 [V] |
| process → jail | `cr_prison` | exit / credential free | — |
| jail → domain | `rd->prisons` | the prison's last free (`rdom_prison_release`) | kern_rdom.c:2268-2303 [V] |
| coalition → jail | `prison_hold` and the jaildesc file (`fhold`) | jail cleanup task after the user references drain | .c:1140, 1193, 648-760 [V] |
| coalition → member file | `fhold` | member removal | .c:1140 [V] |
| **coalition → domain (new)** | `fhold` of the bound rdom file, which counts in `rd->handles` (and in `owner_files` if it is the owner file) | **the earlier of**: cleanup reaching a terminal phase (COMPLETE/FAILED/RELEASED), or coalition free. Not at close: admissions must stay fenced while members drain | new |
| domain → creator jail | pointer without a reference, cleared by the jail's last free | — | kern_rdom.c:72-86 [V] |

### 6.2 What happens when one object goes first

The definitions used are REVIEW 15.2's **empty** (no member in the subtree, zombies included, and no jail bound in
the subtree) and LIFE's owned and if-empty modes.

| # | Event | Effect on the others | Why it is consistent |
|---|---|---|---|
| L1 | **Retire D** while it is bound to a live coalition C and a live jail J | D becomes RETIRED. New admissions into C that deepen get ESTALE; attaches to J that deepen get ESTALE (rdom.4:300-310 [V]); members run on, still limited. D is freed after C drops its file (6.1), J is freed, and the last member is reaped. **C is not terminated and J is not removed**: rdom does not do lifecycle (I9). A supervisor that wants "retire ⇒ stop" watches `NOTE_RDOM_RETIRED` and terminates C | retire is a fence on the object (P9) |
| L2 | **Remove J** while it is enlisted in C | prison_remove kills J's processes. C's jail membership retires asynchronously and its cleanup counter tracks the drain (man4 ENLIST [V]). J's binding to D is dropped at the prison's last free, so D may become empty. C keeps its other members and its domain | the existing coalition jail cleanup (.c:648-760 [V]) |
| L3 | **Terminate C** whose members' domain D is shared (a pod domain, or several coalitions bound to one D) | Only C's members are signalled. D is untouched. C drops its D file at the terminal cleanup phase. If C held D's **owner** file (A5), the owner close auto-retires D (LIFE (1)). Retire is safe even while other members remain: it fences, it does not kill. For a shared D the owner is the pod or sandbox holder, never a container coalition, so terminating one container never retires the pod domain | ownership is passed explicitly; nothing is inferred |
| L4 | **The owner descriptor of D closes** (held directly, or by C under A5) | As LIFE (1): with `prisons == 0`, retire in the same `rdom_lock` section; otherwise at the last binding release. Then L1 applies | — |
| L5 | **C is closed with signal 0** (release) | Members are detached and stay in D for life (AUDIT 6.2.4). C drops D at free | — |
| L6 | **J removed while D was retired first** | J holds D through `prisons` until its last free (kern_rdom.c:57-60 [V]) | — |
| L7 | **D retired, then RETIRE_IFEMPTY of the parent** | EBUSY while any J is bound or any member in the subtree is unreaped (LIFE (2)). Coalition file references do not count, because charges and descriptors do not make a domain non-empty (REVIEW 15.2) | the "empty" definition is used once, everywhere |
| L8 | **A nested child coalition terminates; the parent lives** | The parent's nested cleanup dependency tracks it (man4 DESCRIPTION [V]). The child drops its own D file. The parent's binding is unaffected | — |

**Teardown recipe** (documented in both man pages):
1. TERMINATE or GRACEFUL the coalition.
2. Wait for CLEANUP_WATCH to report COMPLETE.
3. Reap through procdescs.
4. Wait for `NOTE_RDOM_EMPTY`.
5. RETIRE, or let the owner close do it.

REVIEW E20's "RDOM_KILL → EMPTY → RETIRE" becomes "coalition TERMINATE → CLEANUP COMPLETE → reap → EMPTY → RETIRE".

---

## 7. Roles

### 7.1 One job per object, checked against the code

| Job | Owner | Evidence | Notes |
|---|---|---|---|
| Limits, charging, accounting, statistics and billing | **rdom** | rdom.4 Memory counter, CPU bandwidth [V]; RDESIGN 7.9 | coalition RUSAGE removed (AUDIT B) |
| Kernel OOM inside a domain (victim choice, `oom.group`) | **rdom** | RDESIGN 8.2, REVIEW 13.2 | the kernel's own action, with no supervisor |
| Host OOM order (bands) | **rdom** | RDESIGN 8.3 | — |
| Per-tenant counts (pids, files, domains) | **rdom** | RDESIGN 3.2, 7.7 | replaces the global coalition caps (AUDIT A) |
| Namespaces, root, vnet, devfs, hostname, credentials | **jail** | jail(8) | — |
| Removal of the jail's processes | **jail** (its own destructor) | prison_remove | coalitions *compose* it (A3), they do not duplicate it |
| Group stop (signal, terminate, grace), fork containment during stop | **coalition** | .c:2156-2260, 2847-2853 [V] | — |
| Deadline, watchdog, heartbeat, leader death | **coalition** | proto.h:28-31, 160-210 [V] | — |
| Cleanup barrier (CLEANUP_STATUS/WATCH) | **coalition** | proto.h:38-78 [V] | — |
| Attribution (responsible chain, `ki_coalition`) | **coalition** | proto.h:248-271; kern_proc.c:1232-1236 [V] via AUDIT | facts for attestation (KID 4) |

### 7.2 What rdom must not add

| Proposed in | Item | Instead |
|---|---|---|
| RDESIGN 3.2 wallclock row, S4; REVIEW E17 | `RDOM_KNOB_DEADLINE` | `COALITION_OP_SET_DEADLINE` (proto.h:160-165 [V]). Billing still records the wall-clock start and end (RDESIGN 7.9) |
| RDESIGN 7.8, 8.4; REVIEW C4/C18 | `RDOM_KILL` as a user operation, and the OOM daemon "kills the domain" | The daemon terminates the unit's **coalition** (it holds it; switchboard does). The kernel's in-domain OOM with `oom.group` keeps an internal subtree kill (needs the member list, S2c). Offer **no** user ioctl, or keep it test-only (D14) |
| LIFE (1) | `RDOM_OWNED_KILL` | Pass the owner file into a coalition (A5). The coalition kills, then the owner close retires |
| RDESIGN 7.8 | `RDOM_FREEZE` for supervisors | If wanted, `COALITION_OP_FREEZE` (lifecycle). An rdom-internal freeze only for the kernel OOM decision (D15) |
| RDESIGN 14.12 | port the accounting service | deleted (AUDIT C) |

### 7.3 What coalition must not add

No limits, counts or charges (AUDIT A/B removed them). No domain moves of other processes (I6).

---

## 8. API sketches

### 8.1 Coalition rights (C-F1). Recommended: Capsicum rights (D6)

There are 18 free bits in index 1 (`CAP_UNUSED1_26..43`, capsicum.h:396-413 [V]). This proposal uses six of them,
allocated downward from `CAP_UNUSED1_43` (bits 43 to 38) under the 5BSD rule that local rights grow downward
(capsicum.h:345-347 [V]). `CAP_ALL1` (capsicum.h:393 [V]) must be widened to include them.

```c
/* Coalition operations (mac_capability_coalition(4)), on a coalition instance. */
#define	CAP_COAL_OBSERVE	CAPRIGHT(1, 0x0000040000000000ULL) /* STAT, WATCHDOG_STAT, CLEANUP_STATUS, CLEANUP_WATCH */
#define	CAP_COAL_ENLIST		CAPRIGHT(1, 0x0000020000000000ULL) /* ENLIST, ENLIST_SET */
#define	CAP_COAL_JOIN		CAPRIGHT(1, 0x0000010000000000ULL) /* JOIN, JOIN_REHOME (self only) */
#define	CAP_COAL_TERMINATE	CAPRIGHT(1, 0x0000008000000000ULL) /* TERMINATE, GRACEFUL; needed on a child to nest it */
#define	CAP_COAL_POLICY		CAPRIGHT(1, 0x0000004000000000ULL) /* SET_SIGNAL, SET_DEADLINE, SET_WATCHDOG, SET_LEADER, SET_RESPONSIBLE */
#define	CAP_COAL_HEARTBEAT	CAPRIGHT(1, 0x0000002000000000ULL) /* HEARTBEAT only */
/* BIND_DOMAIN uses CAP_COAL_POLICY|CAP_COAL_ENLIST (no seventh bit). */
```

Plumbing [I]:
- mac_capability passes the invoking descriptor's `cap_rights_t` to the service: a new `rights` argument to
  `call_cred`, and captured at `SENDMSG` for the async path.
- The coalition handler checks each op's right (ENOTCAPABLE).
- `CAP_ALL` widens again (rdom.4 BUGS [V]).

Ownership:
- Only the **owning** reference (the instance as minted) starts cleanup on close.
- A narrowed duplicate is still the same file, so dup semantics are unchanged.
- Facets made by `cap_rights_limit` on a dup share the file. Closing the *owning file* is what counts, as with
  `JDF_OWNING` today.

**Alternative (D6-b): facets.** `COALITION_OP_DERIVE` (1002) returns a new non-owning instance with a rights word,
generalising `CLEANUP_WATCH`. This spends no Capsicum bits. But grant leases (`grant_open(rights)`, KID 5.8) and
`cap_xfer` ceilings could not narrow it, because they work on `cap_rights_t`. That is the reason for the
recommendation.

### 8.2 `COALITION_OP_BIND_DOMAIN` (A2)

```c
#define	COALITION_OP_BIND_DOMAIN	1001	/* 5BSD high block (proto.h:43-47) */

/*
 * req_fds[0] = rdom descriptor with CAP_RDOM_ATTACH (an RDOM_OWNED owner
 * file makes the coalition the domain's owner: dropping it retires it).
 * Set once (EALREADY), only while the coalition has no process, jail or
 * nested member (EBUSY), not terminating (ESHUTDOWN), domain ALIVE (ESTALE),
 * and at or below the parent coalition's effective domain (EXDEV).
 * The descriptor is held by the kernel and never delivered onward, so
 * CAP_XFER_NONE descriptors may be attached (as for SET_RESPONSIBLE).
 */
struct coalition_bind_domain_req {
	uint32_t	op;		/* COALITION_OP_BIND_DOMAIN */
	uint32_t	version;	/* 1 */
	uint32_t	size;		/* sizeof(struct coalition_bind_domain_req) */
	uint32_t	flags;		/* 0; reserved */
	uint64_t	expected_rdom_id; /* 0, or ESTALE unless the fd names it */
	uint64_t	reserved[2];	/* 0 */
};
_Static_assert(sizeof(struct coalition_bind_domain_req) == 40, "abi");
/* reply: struct coalition_reply */
```

STAT grows an appended block. Callers that offer the full size get it (proto.h:217-219 [V] rule):

```c
	/* --- composition extension (V3) --- */
	uint64_t	rdom_id;	/* bound domain, 0 = none */
	uint64_t	eff_rdom_id;	/* effective domain (own or inherited), 0 = none */
	uint32_t	rdom_flags;	/* COALITION_RDOM_BOUND, _INHERITED, _OWNER, _LEASED */
	uint32_t	_pad;
#define	COALITION_STAT_REPLY_V2_LEN	offsetof(struct coalition_stat_reply, rdom_id)
```

New note: `COALITION_NOTE_ADMIT_REFUSED 0x0100`, rate-limited. It tells a supervisor that an admission was refused
for its domain (EXDEV or ESTALE). `COALITION_NOTE_ALL` becomes 0x01ff.

### 8.3 Kernel interface exported by kern_rdom.c for the coalition module

```c
struct rdom *rdom_file_domain(struct file *fp);	/* fp from rdom_fd_get(); NULL: root */
bool	rdom_contains(struct rdom *anc, struct rdom *rd);	/* rd at or below anc; NULL = root */
struct rdom *rdom_proc_domain(struct proc *p);	/* PROC_LOCK held */
struct rdom *rdom_prison_domain(struct prison *pr);	/* allprison_lock held; NULL = root */
bool	rdom_prison_bound(struct prison *pr);	/* explicit binding (pr_rdom_bound) */
/* existing: rdom_move_prepare/commit/done/abort, rdom_id (kern_rdom.c:1674) */
```

rdom is always compiled in (only fault injection is an option, sys/conf/options:706-708 [V]), so the module needs no
stub.

### 8.4 rdom changes (R-F1..R-F3) and S1b items this design depends on

- **R-F3.** `RDOM_OPEN` result rights = `rights(parent) ∪ (CONFIGURE(parent) ? CAP_RDOM_LIMIT : 0)`. This is a
  behaviour change of rdom.4:89-98. ocijail opens from `RDOM_ROOT` (all rights), so it is unaffected [I].
- **R-F2.** `RDOM_KNOB_DOMAINS_MAX` (a child budget) on the parent, set with LIMIT. `PRIV_RDOM_CREATE` and
  `max_per_*` are removed. Errors: EDQUOT at the parent's budget, ENOSPC at `kern.rdom.max`.
- **R-F1.** `RDOM_ROOT` for PID 1 only (plus the test-kernel tunable). Everyone else gets a delegated descriptor.
- From LIFE: `RDOM_OWNED` (owner file), `RDOM_RETIRE_IFEMPTY`, `EVFILT_RDOM` (`NOTE_RDOM_RETIRED`, `NOTE_RDOM_EMPTY`,
  `NOTE_RDOM_UNPINNED`). Owner semantics must count *files*, so a file held by a coalition keeps ownership (LIFE (1)
  already says "any reference to the owner file").

### 8.5 Jail changes (J-F1, J-F2)

- `jaildesc_alloc` mints `fde` rights from the opener's privileges (3.2). The use sites drop `priv_check_cred(f_cred)`.
- `CAP_JAIL_CREATE` (one bit) for `JAIL_AT_DESC`. Capsule receives a prison0 descriptor at boot. Whether prison0
  descriptors are allowed at all is D5.

### 8.6 Optional: born into (D20)

```c
/* posix_spawnattr / pdfork extension: the child is born in these objects. */
struct spawn_into {
	uint32_t version, size;
	int32_t  rdom_fd;	/* CAP_RDOM_ATTACH, or -1 */
	int32_t  coal_fd;	/* CAP_COAL_JOIN, or -1 */
	int32_t  jail_fd;	/* CAP_JAIL_ATTACH, or -1 */
	uint32_t flags, reserved[3];
};
int pdfork_into(int *fdp, int pdflags, const struct spawn_into *si);
```

This is Linux `CLONE_INTO_CGROUP` for all three objects. It removes the "fork then join" window and the launch-gate
choreography in switchboard. Cost: **M** (fork hooks for coalition and jail, and rdom's fallible inherit from S3).
Not needed for correctness: every invariant holds without it.

### 8.7 Events and OES

- kqueue: `EVFILT_RDOM` (LIFE (4)), `EVFILT_JAILDESC` (exists), coalition RECVMSG notes (8.2).
- OES NOTIFY, appended to the table: `COMPOSE_BIND` {kind = jail|coalition, target id, rdom id, actor stamp}, and
  `COMPOSE_ENLIST_JAIL` {coalition id, jail serial, actor}. These record custody: who placed which unit in which
  domain. Ids appear in records only (P3).

---

## 9. Building a unit, a pod and an agent sandbox

### 9.1 switchboard unit (one coalition, one domain, optionally one jail)

Today: switchboard mints a coalition, confines it `CAP_XFER_NONE`/`CLOFORK_LOCKED`/`CLOEXEC_LOCKED`, enlists the child
procdesc, sets leader and responsible (usr.sbin/switchboard/execute.c:1702-1719, 2314-2330 [V]). It builds no
domain, and it builds no jail: a jailed unit self-confines through bsdnamespace(8) (execute.c:2150-2154 [V]).

New sequence. switchboard holds `D_sb` = the `switchboard/` domain, delegated by capsule:
1. `RDOM_OPEN(D_sb, "<unit>", RDOM_CREATE|RDOM_OWNED)` gives `d_own`. Set the manifest limits with `RDOM_POLICY` on
   `d_own` (RDESIGN 14.5).
2. `co = mint_instance()`. Confine it as today.
3. `BIND_DOMAIN(co, d_own)`. Then **close `d_own`**: the coalition is now the domain's owner. Keep
   `d_obs = cap_rights_limit(dup(d_own), OBSERVE|EVENT)` before closing, for status and PSI.
4. pdfork the child. In the child, before exec: `JOIN(co)` (self admission deepens into the domain, 4.3). Or pass an
   rdom reference and call `rdom_join`, then the parent ENLISTs the procdesc: the target is contained, so no EXDEV.
   With D20: `pdfork_into(rdom=d_own, coal=co)`.
5. Jailed unit (optional): bsdnamespace creates the jail. To keep I3, the jail is bound with `rdom_fd` = the unit's
   domain or a child of it. switchboard enlists an owning jaildesc in `co` if it wants the jail removed at terminate
   (A3/A6).
6. Stop or restart: GRACEFUL on `co` → CLEANUP_WATCH COMPLETE → reap → `NOTE_RDOM_EMPTY` on `d_obs`. Closing `co`
   drops the owner file, so the domain retires (L3/L4).

The OOM daemon (RDESIGN 8.4) acts on `co` (TERMINATE, with the reason recorded), never on the domain. The unit
process holds **no** reference to `co`. If its manifest declares a watchdog, it gets a `CAP_COAL_HEARTBEAT`-only
duplicate (P8).

### 9.2 ocijail / CRI-O pod

Today ocijail is a new process per verb. It re-derives its authority each time with `RDOM_ROOT` (privilege) plus a
key path `5bsd-cri/<pod>/<ctr>` and `expected_id` stored in state.json
(/usr/ports/sysutils/ocijail/files/rdom/rdom_runtime.h:49-66 [V]). Under P2/P3 that is ambient: a stored global name
redeemed with a privilege.

Ocap-clean shape:
- **CRI-O** (long-lived) receives from capsule or switchboard a descriptor for `5bsd-cri/` with
  CONFIGURE|OBSERVE|ATTACH|DELETE and no LIMIT on that domain itself.
- **Pod sandbox.** CRI-O creates `pod/<uid>` (`RDOM_OWNED`) with the pod limits. It holds the owner file for the
  pod's life, plus a pod coalition (via the conmon or infra holder) bound to the pod domain.
- **Container.** CRI-O passes ocijail an inherited descriptor: `OCIJAIL_RDOM_FD=<n>`, the pod domain narrowed to
  CONFIGURE|ATTACH|OBSERVE|DELETE. ocijail creates `ctr/<id>` under it, binds the container jail with `rdom_fd`
  (A1, set once while empty), and records the key and id. Later verbs (`state`, `delete`) re-open **by key under the
  inherited descriptor** with `expected_id`. That is a name relative to a held reference (clean), with
  `RDOM_RETIRE_IFEMPTY` at delete (LIFE (2)).
- **Per-container coalition** (optional). conmon holds one bound to the container domain, for group stop and the
  OCI kill semantics.
- **Upstream fallback.** Without the inherited descriptor, ocijail keeps the `RDOM_ROOT` path on a host that allows
  it (until D1 closes it). Report it in `ocijail features`.

KID 5.8 offers a further step. A keeper (capsule) holds an **object grant** whose object is the pod-domain file.
ocijail redeems the grant with `grant_open`, which gives a leased descriptor (D19). That is a sturdy reference without
a global name.

### 9.3 Agent sandbox ("own OS per agent", KID 10B)

The supervisor (BSDConfine or Capslock, KID 10A.10) builds the following, in KeyKOS factory terms (confinement by
construction):
1. `d = RDOM_OPEN(D_agents, session, CREATE|OWNED)`. Set the limits: memory, pids, CPU and I/O (RDESIGN 14.4).
2. `co` = a coalition with a deadline (the session's maximum time, replacing RDOM DEADLINE) and a watchdog if the
   supervisor heartbeats. `BIND_DOMAIN(co, d)`; close `d` (`co` is the owner); keep an OBSERVE duplicate.
3. `j = jail_set(JAIL_CREATE|JAIL_OWN_DESC, rdom_fd=<child of d or d>, vnet)` (session.c:413-432 [V] already uses
   `JAIL_OWN_DESC`). `ENLIST(co, j)` (I3 holds: explicit binding ≤ d). Close the supervisor's own copy of `j` only if
   the supervisor does not need jail operations afterwards.
4. Start the agent with `pdfork_into(rdom=d-child, coal=co, jail=j)` (D20), or with the self-joins. The agent holds
   **none** of these references (KID 0 principle: we do not control the agent).
5. Boundary crossings are grants held by the supervisor or gateway (KID 10B.3). Their holder binding names the
   sandbox **by reference**: mint with `GB_COALITION` given the coalition descriptor, not an id (10.4).
6. End: the deadline fires, the supervisor closes `co`, or the watchdog fires. Then TERMINATE kills the processes and
   removes the owning jail (A6), cleanup completes, and the owner file is dropped, so the domain retires. One close
   tears down the whole sandbox, because the other references were *passed into* the coalition.

For a VM: the bhyve process is the coalition's leader and the domain's only member (RDESIGN 14.3). The same recipe
applies without step 3.

---

## 10. The related designs, seen as ocap

### 10.1 One attenuation model

- rdom and jail already attenuate with `cap_rights_limit`. Coalitions join them under D6 (Capsicum bits).
- `cap_xfer` ceilings (mac_capability.4 "File descriptor passing" [V]) then narrow all three in transit.
- `grant_open(rights)` (KID 5.8) narrows all three when it materialises a descriptor.
- Derivation rules are monotone everywhere: R-F3 for children; `CAP_COAL_TERMINATE` is needed to nest; leased
  parents give leased children.
- The launch grant's "no narrowing" (KID 5.2 [V]) is the one exception. It stays deliberately, because exec grants
  are not delegable.

### 10.2 One revocation mechanism

- **Revocation of a reference** = the grant lease (`fc_lease` → `grant_rv`, KID 5.8). It is a kernel caretaker that
  fits every descriptor type, so rdom, jail and coalition need no revocation of their own.
- **Membrane rule (new, I11).** A composition operation given a leased descriptor stores the lease with the edge:
  - `pr_rdom_lease` for A1;
  - `co_rdom_lease` for A2;
  - `cm_lease` for A3/A6 and N3.

  Each use checks the lease (one walk of at most 8 levels, KID 5.1 [V]):
  - jail attach: EACCES, and the attach is refused;
  - coalition admission: EACCES;
  - coalition terminate of a jail whose REMOVE lease is revoked: the member is dropped without removal, and this is
    reported in the cleanup `cleanup_error`.

  Without this rule, revoking a supervisor's leased domain reference would not stop the jails and coalitions it had
  already bound from admitting new members. That is the gap seL4's derivation tree closes by deleting stored copies
  (D18). Cost: **S-M**. The prison and the coalition each get one pointer, and `grant_rv` must be visible to
  kern_jail.c and the module.
- **Destruction** (retire, remove, terminate) stays per type (P9).
- **mac_capability's own "revoke transitively everything minted"** (mac_capability.4 "attenuate/revoke" [V]) and the
  launch issuer's revocation (KID 1.1) both become `grant_rv` users (KID GR5 already proposes it for launch). That
  gives one revocation tree for the system (D17).

### 10.3 One "owning reference" concept

| Object | Owning reference | Closing it |
|---|---|---|
| process | procdesc (pdfork) | kills, unless PD_DAEMON |
| jail | `JAIL_OWN_DESC` / `JDF_OWNING` | removes the jail |
| coalition | the minted control instance | starts cleanup (terminate or release per the signal) |
| rdom | `RDOM_OWNED` (LIFE (1)) | retires the domain (fence; members drain) |

Rules shared by all four:
- ownership is given at birth only;
- it follows the *file* (dup, fork and passing share it);
- non-owning duplicates are made by narrowing rights.

Composition by passing works because each composed object takes the owning file: closing the outermost owner
cascades.

### 10.4 Grants and attestation (KID 4, 5)

- **Holder bindings by reference.** `GB_JAIL`, `GB_RDOM` and `GB_COALITION` today compare serials or ids
  (KID 5.5 [V]: `gb_jail_serial`, `gb_rdom_id`, `gb_coalition`). Under P3, `grant_mint` takes a descriptor for each:
  - a jaildesc (any right), an rdom descriptor with OBSERVE, a coalition descriptor with OBSERVE;
  - the kernel keeps a weak object identity: pointer plus serial, never a reference that pins the object;
  - at use it compares the subject's current object, or containment for rdom (`rdom_contains`).

  The ids remain in `grant_info` and OES as facts. Holding an OBSERVE reference becomes the authority to *name* the
  principal, so nobody can bind a grant to a sandbox they cannot see. (D16.)
- **Attestation records** (`WA_F_JAILED|RDOM|COALITION`) are facts about the subject, delivered to holders of a
  procdesc or channel peer reference (KID 4.6 [V]: `WLA_T_PROCDESC` needs `CAP_PDGETPID`). That is already ocap: the
  record is obtained through a held reference.
- **Object grants as sturdy references** for rdom, jail and coalition descriptors (KID 5.8 table lists rdom and
  jail). Add coalition: the materialised descriptor is the same file with a lease (D19).

### 10.5 Launch authority and switchboard

- The issuer stays the PID 1 mint seam (KID 1.1 [V]). Launch grants could reference the unit's composition: a launch
  grant could carry "this image runs only in coalition C". KID's holder binding by reference (10.4) does that without
  a new field.
- switchboard is the unit **factory**. It holds the owning references of every unit and gives each unit only what its
  manifest declares:
  - a heartbeat duplicate;
  - service channels;
  - optionally an OBSERVE domain duplicate, for runtimes that read their own limits (RDOM_SELF, REVIEW C19).

  The capsule → switchboard delegation adds `D_sb` (rdom) and, under D5, a jail factory descriptor.

---

## 11. Tests (ATF; guest runs per RULES; nothing was run here)

Files:
- `tests/sys/kern/rdom_compose_test.c` (new);
- `tests/sys/mac_capability/mac_capability_coalition_test.c` (extend);
- `tests/sys/kern/jaildesc_cap_test.c` (extend);
- `tests/sys/kern/rdom_test.c` (extend).

**Per operation, positive cases:**

| Test | Checks |
|---|---|
| `bind_domain_basic` | BIND, then JOIN deepens: `ki_rdom` == domain; STAT shows `rdom_id` and BOUND |
| `bind_domain_owner_retires` | BIND with an `RDOM_OWNED` file; close the owner copy; terminate the coalition; after cleanup, RDOM_INFO through an OBSERVE duplicate shows RETIRED |
| `enlist_contained_procdesc` | child `rdom_join`s first; ENLIST procdesc succeeds |
| `enlist_jail_bound_below` | jail bound to a child of the domain; ENLIST ok |
| `nest_bound_child_below` | child bound to a subdomain, nested under a bound parent: ok |
| `nest_unbound_empty_child_inherits` | unbound empty child nested; a JOIN on the child deepens into the parent's domain (`eff_rdom_id`) |
| `fork_in_bound_coalition` | children inherit both; I2 holds over 64 forks |
| `rehome_self_deepens` | JOIN_REHOME from an unbound coalition into a bound one deepens |

**Negative cases (one per invariant and error):**

| Test | Expect |
|---|---|
| `bind_twice` | EALREADY |
| `bind_nonempty_process` / `_jail` / `_nested` | EBUSY |
| `bind_terminating` | ESHUTDOWN |
| `bind_retired_domain` | ESTALE; `expected_rdom_id` mismatch ESTALE |
| `bind_without_attach_right` | ENOTCAPABLE |
| `bind_nested_outside_parent_domain` | EXDEV |
| `join_sibling_domain` (process in a sibling domain JOINs) | EXDEV; old membership kept; `ki_rdom` unchanged |
| `join_retired` | ESTALE, nothing changed |
| `join_rt_thread_quota` | EPERM (CPU class gate) |
| `enlist_uncontained_procdesc` | EXDEV; the target's coalition and domain unchanged |
| `enlist_unbound_jail_into_bound` | EXDEV |
| `enlist_jail_outside_domain` | EXDEV |
| `nest_child_without_terminate_right` | ENOTCAPABLE |
| `nest_unbound_populated_child_under_bound` | EXDEV |
| `capmember_without_terminate_ioctl` | ENOTCAPABLE (capability-member check) |
| `rehome_thirdparty_without_source_ref` | EBUSY (C-F2) |
| `coal_rights_each_op` | each op with only the other rights: ENOTCAPABLE; with the right: ok (a table-driven loop over all ops) |
| `heartbeat_only_cannot_terminate` | ENOTCAPABLE |
| `rdom_open_child_rights_subset` | parent OBSERVE|CONFIGURE (no DELETE/ATTACH): child has no DELETE/ATTACH (RDOM_RETIRE ENOTCAPABLE; `rdom_join` ENOTCAPABLE) and does have LIMIT |
| `rdom_create_no_priv_needed` | an unprivileged holder of CONFIGURE creates under its budget; EDQUOT past `DOMAINS_MAX` |
| `rdom_root_not_pid1` | EPERM (non-test kernel) |
| `jaildesc_unpriv_has_no_action_rights` | `JAIL_GET_DESC` by an unprivileged process: `jail_remove_jd` ENOTCAPABLE (not EPERM) |
| `jail_at_desc_requires_create` | ENOTCAPABLE without `CAP_JAIL_CREATE` |
| `jail_bind_retired_estale` | ESTALE (after D13) |

**Lifecycle and races** (with WITNESS and INVARIANTS; under `RDOM_FAULT_INJECTION` pause points where they exist):

| Test | Expect |
|---|---|
| `retire_bound_domain_live_coalition` | admissions ESTALE; members keep running; the domain is freed only after cleanup plus reap (`kern.rdom.count` back to baseline) |
| `remove_enlisted_jail` | coalition jail counter drains; the domain's `prisons` goes to 0; coalition alive |
| `terminate_shared_domain` | two coalitions bound to one domain; terminating one leaves the other's members and the domain alive |
| `zombie_window_order` | CLEANUP COMPLETE while zombies are unreaped: the domain is not EMPTY; after the reap, `NOTE_RDOM_EMPTY` |
| `join_vs_terminate_race` | 1000 iterations: either joined and then signalled, or ESHUTDOWN with the domain unchanged |
| `join_vs_retire_race` | either joined before the retire, or ESTALE; never a member of a retired domain by admission |
| `bind_vs_enlist_race` | never a bound coalition with an uncontained member |
| `membrane_revoke_bound_domain` | bind with a leased rdom descriptor; revoke the grant; JOIN → EACCES; jail attach → EACCES |
| `leak_check` | `kern.mac_capability_coalition.count`, `kern.rdom.count` and `handles` return to baseline after 10k bind and terminate cycles |

**Userland:**
- switchboard `domain_test`: a unit gets its own domain; restart re-creates it; the old one is RETIRED and freed.
- ocijail `rdom-runtime` with an inherited descriptor and no `RDOM_ROOT`.
- BSDConfine: one close tears down the jail, the processes and the domain.

---

## 12. Implementation slices

Sizes follow REVIEW 13: S < 300 lines, M 300-1000, L 1000-2500, each including tests. Areas in flight:
- **rdom-impl** is changing kern_rdom.c (S1a stock; S1b ABI: OWNED, IFEMPTY, EVFILT_RDOM, LIMIT).
- **coalition-removal** is changing mac_capability_coalition.c (AUDIT slices A-D).

The slices below are ordered to avoid conflicts with both.

| Slice | Content | Size | Area / worker | Depends on |
|---|---|---|---|---|
| **K1** | kern_rdom.c exports (8.3); `rdom_contains`; ESTALE for explicit bind to retired (D13) | S | kern_rdom.c: **after rdom-impl S1b lands**, by rdom-impl or in coordination with it | S1b |
| **K2** | R-F3 child rights subset; `CAP_RDOM_LIMIT` already in S1b | S | kern_rdom.c, rdom.4 (rdom-impl) | S1b |
| **K3** | R-F2 creation by CONFIGURE plus `DOMAINS_MAX`; remove `PRIV_RDOM_CREATE` and `max_per_*` | M | kern_rdom.c, rdom.4, ocijail tests (rdom-impl) | S1b, S3 count engine |
| **K4** | R-F1 `RDOM_ROOT` PID 1 only; capsule opens the root at boot and delegates `switchboard/` | S kernel + S capsule | kern_rdom.c; usr.sbin/capsule | D1 |
| **K5** | Coalition Capsicum rights (C-F1): capsicum.h bits; mac_capability passes invoking rights; the coalition handler checks per op; the nest and capability-member checks (P4); C-F2 rehome rule | M | sys/dev/mac_capability (core plus coalition): **after coalition-removal slices A-B** land | D6, D9 |
| **K6** | `COALITION_OP_BIND_DOMAIN`, eff_dom, bound admission (4.3), STAT V3, I2-I4 checks, the domain file dropped at the terminal phase, `NOTE_ADMIT_REFUSED` | M (~600) | mac_capability_coalition.c, proto.h, man4 (after K1, K5) | K1 |
| **K7** | J-F2 mint-time jaildesc rights and use-site `priv_check_cred` removal; J-F1 `CAP_JAIL_CREATE`; coalition jail enlist drops `priv_check_cred` | M | kern_jaildesc.c, kern_jail.c, jail.2, mac_capability_coalition.c | D4, D5 |
| **K8** | Membrane: leases on composition edges (I11) | S-M | kern_jail.c, kern_rdom.c, coalition | KID GR slices (grant_rv) |
| **K9** | Optional `pdfork_into` (D20) | M | kern_fork.c, coalition and jail hooks | S3 fallible inherit |
| **U1** | switchboard unit domain (9.1): OWNED domain, BIND, child self-join, heartbeat duplicate, OOM daemon on the coalition | M | usr.sbin/switchboard | K6, S1b |
| **U2** | ocijail inherited parent descriptor, IFEMPTY delete, `features`; CRI-O holder | M | /usr/ports sysutils/ocijail, CRI-O port patches | K2, S1b |
| **U3** | BSDConfine agent recipe (9.3) | S-M | usr.sbin/BSDConfine | K6 |
| **U4** | Docs: rdom.4 and mac_capability_coalition.4 sections on each other (AUDIT 6.5 item 5); jail.2 rights; RDESIGN 3.2/7.8/8.4/14.5 edits (7.2); LIFE drop `RDOM_OWNED_KILL` | S | docs, man pages | — |

Critical path: S1b → K1 → K6 → U1. K5 can proceed in parallel after coalition-removal A-B.

---

## 13. Owner decisions (numbered)

1. **D1 Root door.** `RDOM_ROOT` only for PID 1, with every other holder getting a delegated descriptor (R-F1).
   Recommended: yes. ocijail keeps a fallback until U2 lands.
2. **D2 Creation authority.** Replace `PRIV_RDOM_CREATE` and the per-uid and per-jail counts with parent `CONFIGURE`
   plus a per-parent `DOMAINS_MAX` budget (space-bank model). Recommended: yes, in K3.
3. **D3 Child rights.** `RDOM_OPEN` children get the parent's rights (plus LIMIT if CONFIGURE), not every right.
   Recommended: yes. This changes documented behaviour (rdom.4:89-98).
4. **D4 Jail descriptors.** Mint rights from privileges at creation and drop the use-time `priv_check_cred`. This
   diverges from upstream FreeBSD jail-descriptor semantics. Recommended: yes for 5BSD, and offer the change upstream
   as a Capsicum improvement.
5. **D5 Jail factory.** Add `CAP_JAIL_CREATE` for `JAIL_AT_DESC`, and give capsule a prison0 descriptor at boot.
   Recommended: yes for the right; the prison0 descriptor as a second step.
6. **D6 Coalition rights.** (a) Six Capsicum bits (recommended: one attenuation model, leases and xfer ceilings work),
   or (b) facets via `COALITION_OP_DERIVE` (no bits).
7. **D7 Owning reference.** Only the minted coalition instance starts cleanup on close. Narrowed duplicates share
   the file, so this is "the owning file". Recommended: confirm the existing behaviour and document it in all four
   types (10.3).
8. **D8 Mint scope.** Move the coalition factory right to the service descriptor only. Instances stop being
   mintable, or units always receive `REVOKE_MINT` instances. Recommended: the latter now, the former later.
9. **D9 Third-party rehome.** Require authority over the source coalition (C-F2) and `CAP_PDWAIT` for SET_LEADER.
   Recommended: yes. The only rehome user is a self act.
10. **D10 Adoption.** Should a process attaching to a jail enlisted in C become a member of C (closing AUDIT 6.2.2)?
    Recommended: no for now. Keep it as a per-membership flag if a user appears.
11. **D11 Errno for a domain refusal at coalition admission.** EXDEV (distinct from coalition EPERM) versus EPERM
    (rdom's). Recommended: EXDEV.
12. **D12 Remote moves.** Keep "a domain changes only by self act or birth" (I6), with EXDEV for uncontained ENLIST.
    The deferred self move (an AST) is available if a launcher needs it. Recommended: I6 now, no deferred move.
13. **D13 Retired errno.** Make the explicit jail bind to a retired domain ESTALE (today ENOENT). Recommended: yes.
14. **D14 RDOM_KILL.** No user ioctl. The kernel in-domain OOM group kill is internal, and supervisors use coalition
    TERMINATE. Recommended: yes (it supersedes REVIEW C4/C18 and RDESIGN 7.8/8.4 as written).
15. **D15 Freeze.** A coalition operation if wanted; rdom-internal only for the OOM decision. Recommended: defer.
16. **D16 Grant holder bindings by reference.** Mint takes descriptors, not ids (10.4). Recommended: yes, folded
    into the KID GR slices.
17. **D17 One revocation tree.** mac_capability mint revocation and launch issuer revocation move onto `grant_rv`.
    Recommended: yes, as a direction; the schedule follows KID GR5.
18. **D18 Membrane edges.** Composition edges keep the lease of the reference that made them (I11). Recommended:
    yes (K8).
19. **D19 Sturdy references.** Object grants held by a keeper (capsule) for runtimes such as ocijail, versus
    inherited descriptors only. Recommended: inherited descriptors now (U2), object grants when GR lands.
20. **D20 Born into.** `pdfork_into` with rdom, coalition and jail descriptors (Linux CLONE_INTO_CGROUP).
    Recommended: yes, after S3; not blocking.
21. **D21 Domain file drop point.** The coalition drops its bound domain file at the terminal cleanup phase, not at
    close. Recommended: yes (6.1).
22. **D22 Jail binding required for a bound coalition.** Enlisting a jail into a bound coalition requires an
    explicit, final binding (I3). Recommended: yes.
23. **D23 Unbound nested children** inherit the parent's effective domain, and populated unbound children cannot be
    nested under a bound parent (I4). Recommended: yes.
24. **D24 Drop `RDOM_KNOB_DEADLINE`** from RDESIGN 3.2 and S4, and `RDOM_OWNED_KILL` from LIFE. Recommended: yes.
25. **D25 switchboard builds a domain per unit** and gives units no coalition reference except an optional heartbeat
    duplicate. Recommended: yes (U1).
26. **D26 Coalition notes.** Add `COALITION_NOTE_ADMIT_REFUSED`, and the OES `COMPOSE_*` events. Recommended: yes,
    rate-limited.

---

