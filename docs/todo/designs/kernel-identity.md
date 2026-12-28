# Kernel primitives for agent identity: workload attestation, grant descriptors, crypto descriptors (DESIGN, revision 1)

2026-12-26. For the kernel machine and the owner. This is read-only research and design. Nothing here has been built or run.

How to read the citations:
- `file:line` means I read that code in `/usr/src` (branch `dev`). Paths are relative to `/usr/src` unless they start with `~` or `/usr/obj`.
- **[V]** marks a claim I checked by reading the code.
- **[I]** marks an inference I did not check. Each [I] item is also listed in section 15 (Open questions) or in the test plan.
- "New" marks something that does not exist yet.

The section on owner input of 12-26 (the scope and policy split, transfer and travel, and what launch grants can express) is folded in. See sections 5.2, 5.3, 5.4 and 6.

---

## 0. One-page summary (for the owner)

**First principle: we do not control the agent.** Codex, Claude, Goose, kagent workloads and any other off-the-shelf program are unmodified third-party binaries. Any of them may be buggy, prompt-injected or hostile. They will not call our APIs, honour our tokens or link our libraries.

So every guarantee in this design is enforced around the agent, by four parties:
- the kernel;
- the agent supervisor (the launcher and policy enforcement point, section 10A.4);
- the jail and its network;
- the gateway.

The agent sees only ordinary POSIX behaviour: a file it cannot open, a connect that fails, a process that does not outlive the session. Credentials are injected by the gateway or broker and never handed to the agent. Identity is attested by the kernel, not claimed.

**Base model: each agent gets its own OS** (section 10B, decision D19). The owner's premise is largely right.

Each agent session runs as a disposable machine of its own:
- a Capslock jail with its own vnet, its own rdom, and its own ZFS dataset destroyed at the end;
- a bhyve VM for untrusted code or tenants that need a separate kernel.

Inside, the agent may do anything. Persistence, privilege changes and processes that outlive the session all die with the sandbox. Most effect classes become construction, not policy.

What remains is the **boundary**, and authorization concentrates there:
- what goes in (mounted data, services);
- what goes out (egress, results, money, other agents);
- to whom, until when, and approved by whom.

The design shrinks accordingly:
- **Kept:** attestation, so the outside knows which sandbox is calling; grants with expiry and revocation for each crossing; the gateway for egress; information-flow labels on what leaves.
- **Deferred:** fine-grained effect controls inside the sandbox (EF1/D16); in-session debugging rules; per-open mediation inside the sandbox.

Every primitive below is used **by the supervisor, the gateway and the servers**, never by the agent. Section 10A.11 checks each section against this.

**The layer we are missing** (section 10A.4, decision D13). Today, authorization in our ports happens only at the application level:
- OPA, OpenFGA and Cedar decide requests that pass through agentgateway and Envoy;
- SPIRE gives identity;
- Keycloak and agentidpd issue tokens.

None of this controls what the agent process does on the host: files, persistence, spawning, direct sockets, devices. OpenShell's jaild covers part of it, for its own sandboxes only.

The missing piece is a **system policy enforcement point** for the agent process: an **agent supervisor**. It would:
- turn the issuer's grant into kernel state at launch: jail and vnet, the view, dq mediation, rdom limits, the launch grant, grant descriptors;
- mediate every request for more access;
- decide with the **same** policy as the gateways (agent-pep, Cedar plus OpenFGA);
- emit audit (OES, lineage).

This is not invented from scratch. Capslock already provides most of it:
- a jail that dies with the session;
- a dq-served copy-on-write view in which hidden names are `ENOENT`;
- no host IPC, devices or discovery route;
- set-id without privilege.

What is added:
- one declarative **agent profile**, applied by BSDConfine and switchboard at launch and authorized by a sessions-realm grant;
- a PDP client;
- a request path for more access;
- the fixes for the known gaps: gateway networking, the exec guard, `#!` scripts, labels.

OpenShell's jaild becomes a client of this (section 10A.10).

**System authorization model** (section 10A, decisions D14 to D16):
- **Default deny, positive grants only, in two layers:**
  - *resource capabilities*: what the agent can touch is what its session holds — a view, served directories, channels to named services, egress to named endpoints. It is not a list of paths.
  - *effect classes*: persistence, privilege, lifetime, egress, devices, and so on. Each class is granted or denied, and most are denied **by construction**. "May not persist" holds because nothing the agent starts outlives the session and it holds no handle to cron, rc or the service registry.
- **Authorization does not travel inside identity.** Identity says who. A grant from an issuer (a user, the operator, or a parent agent) says what, for now and for this task. The grant is bound to the identity and not embedded in it. Identity alone grants nothing.
- **Budgets** live in rdom and the gateway. **Human approval** for high-risk effects is a single-use grant.
- **Every channel is mediated, MCP included:**
  - the network has a gateway-only route;
  - exec is limited to the images in the launch grant;
  - local effects go through the capability layer.
  - What cannot be forced (an allowed interpreter can do anything within its capabilities) is bounded by those capabilities.

**What.** Three kernel primitives. Each is generic, and each is built on what 5BSD already has.

1. **Workload attestation record** (`struct wl_attest`, 512 bytes, versioned).
   - It is the kernel's answer to "who is this peer?". It holds facts only:
     - the audit token;
     - the signed-image digest, signer key and policy digest from capimage;
     - the launch grant, its issuer, roles and state;
     - the jail, as a new serial that is never reused;
     - the rdom, coalition and responsible process;
     - a digest of the MAC label;
     - the boot id;
     - taint bits (debugged, supervised, unsigned executable mapping);
     - a generation that changes whenever any of those facts changes.
   - A peer gets it in four ways:
     - on a channel message (`CHAN_STAMP_ATTEST`), which supersedes the planned LA2 removal of `cap_authority_stamp`;
     - from `getsockopt(LOCAL_PEERATTEST)` on unix sockets, with an opt-in per-message `SCM_ATTEST`;
     - through a process descriptor (`PDIOC_GET_ATTEST`);
     - from `wl_attest_get(2)`.
   - Names stay in userland. SPIRE maps facts to SPIFFE IDs.
2. **Grant descriptor** (`DTYPE_GRANT`, plus `DTYPE_GRANTREALM` and `DTYPE_GRANTPRES`). It is a capability the kernel enforces:
   - not-before and not-after, on a monotonic clock that the wall clock cannot move;
   - derivation that only narrows, with a depth limit;
   - revocation that cascades to every descendant;
   - binding to an attested holder;
   - use counts that are shared down the chain;
   - Capsicum rights over kernel objects (files, channels, ifnet, vnet, rdom, crypto descriptors). Revocation reaches descriptors already materialized from the grant through a lease.
   - For userland resources it carries a bounded scope that the kernel narrows (a resource path and up to 16 action names), plus an **opaque policy reference** (the id and digest of the `5bsd.grant/1` record, and the policy version) that agent-pep and Cedar evaluate.
   - A server checks a grant through a **presentation**: a verify-only object that the holder makes for one audience, and that the kernel stamps with the holder's attestation.
   - By default a grant is not transferable, does not survive exec and is not inherited on fork. Flags change each of these.
   - Launch grants become one kind of grant (`GRANT_K_EXEC`). The `auth_*(2)` ABI does not change.
   - OES gets mint, derive, present, verify, use, revoke and expire events. kqueue gets `EVFILT_GRANT`.
3. **Crypto descriptors finished.**
   - ECDSA P-256: generate, sign a message or a digest as separate rights, verify. The signature format is stated in the ABI.
   - X25519 and P-256 key exchange go **straight into a session descriptor**, so the secret never leaves the kernel.
   - Expiry moves to the monotonic clock.
   - Children made by derive or clone follow the revocation of their parent.

**Why the kernel, and not userland.** Only the kernel knows, without a race:
- which image a process runs and whether that image was signed;
- which launch it belongs to, and whether it was debugged;
- who sent a given message or descriptor.

Only the kernel can make a descriptor that is useless to the wrong process, and only it can cut off every copy at once. The OES-based attestor (`/usr/obj/5BSD-work/agents/spire-oes/DESIGN.md`) has to rebuild exec history from an event stream, and it cannot see image hashes, labels or the post-commit image id. Section 7.6 lists what each of those gaps becomes.

**What stays out of the kernel.**
- Policy languages (Cedar, Rego), relationship graphs (OpenFGA).
- Token formats (JWT, Txn-Token, SET).
- Protocols (RFC 8693, SSF).
- SPIFFE names, tenants, and the meaning of action names.
- Time windows by weekday or time zone, and budgets.

The kernel enforces six things and nothing else: time, narrowing, revocation, holder binding, use counts and rights over kernel objects.

**Size.** About 12 kernel slices, each reviewable on its own (section 13): roughly 12,000 lines of kernel code and tests, plus libecc or nistz256 for P-256.

**Decisions needed.** These are the short form of section 15:
- D1: the attestation record supersedes LA2's plan to delete the launch stamp from the channel trailer.
- D2: whether records carry a kernel seal (HMAC).
- D3: whether unsigned images get a digest computed at exec.
- D4: a lease pointer in `struct filecaps`.
- D5: the `EVFILT_GRANT` number and the risk of colliding with upstream.
- D6: the scope sizes (resource 256 bytes, 16 actions of 32 bytes, annotations 256 bytes).
- D7: who creates realms (each resource server, or switchboard).
- D8: the source of the P-256 code.
- D9: whether the old X25519 copy-out right is kept.
- D10: the suspend clock policy.
- D11: whether an AUTH OES event is added for derive.
- D12: the kernel grant is the local enforcement copy, and the `5bsd.grant/1` record stays authoritative for the logical principal.
- D13: build the agent supervisor by generalizing BSDConfine, with jaild as its client.
- D14: the two-layer model (capabilities plus effect classes), with deny-lists used only as `forbid` guard rails.
- D15: agent-pep as the one policy decision point for gateways and supervisor.
- D16: whether to add a kernel effect set (`cr_effects`) or rely on construction alone.
- D17: per-tool-call sandboxes and transactional writes as opt-in profiles.
- D18: coarse information-flow labels (taint at session level), not per byte.
- D19: "own OS per agent" as the base model: a jail by default, a bhyve VM for untrusted code, separate-kernel tenants or Linux agents. Authorization moves to the boundary crossings. EF1 (D16) and in-sandbox mediation are deferred; D17 and D18 are promoted.

---

## 1. Ground truth: what exists today

### 1.1 Launch authority [V]

There are two descriptor types: `DTYPE_AUTHISSUER` (136) and `DTYPE_LAUNCHGRANT` (137) (sys/sys/file.h:86-87).

**The issuer.**
- Only PID 1 creates one, and never a jailed process (`sys_auth_issuer`, dev/mac_capability/mac_capability_authority.c:1742-1849).
- Test issuers exist only under `MAC_CAPABILITY_TEST_PERMISSIVE` (same file, 165-330).
- Closing the issuer revokes everything it minted (`issuer_close` 1282-1290, `issuer_revoke` 1254-1279).

**The grant.**
- `struct launch_grant_spec` is a fixed 64 bytes (sys/sys/cap_authority.h:24-34): a version, a mode (`LG_SINGLE_USE` or `LG_REGISTERED`), role bits, up to 8 image fds and up to 3 libdir fds.
- It is minted whole by `grant_mint` (mac_capability_authority.c:1591-1716). That function:
  - pins each image with `VOP_SET_TEXT` (1640-1652);
  - holds each libdir read-only with `CAP_LOOKUP` (1654-1670);
  - takes an identity from the issuer's counter (1672-1676);
  - installs the descriptor with `CAP_XFER_NONE`, `CAP_CLOEXEC_LOCKED` and `CAP_CLOFORK_ONCE` (1594-1598).
- The kernel object is `struct cap_authority` (134-151). It is immutable once published, apart from refs, consumed, revoked and the link to the application table.
- `grant_spec_check` refuses most combinations (1505-1523):
  - a role requires exactly one image;
  - `LG_REGISTERED` requires one image and no role;
  - libdirs require at least one image.

**Revocation.**
- The revocation state is a separate object, `struct cap_authority_revocation` (106-110). Credentials can therefore follow revocation without pinning the grant.
- `revocation_revoked()` checks the object itself and **one** parent level, its issuer (395-400).
- `grant_revoke` (1566-1578) and `auth_revoke` (1941-1966) need both the issuer and the grant.

**What a process holds.**
- `p_cap_authority` and `p_cap_authority_generation`.
- The flags invalid, pending_exec, stripped and libdirs. Fork copies them all (749-760).
- A prison change invalidates the authority and bumps the generation (773-822). So does a dq attach strip (825-841, called from kern/kern_dqres.c:403-405).
- Exec selects a grant only for an image it pins, and never while the process is traced, ktraced, has `P2_NO_NEW_PRIVS` set or holds `CRED_FLAG_NOPRIVS` (845-886, 888-946).

**The stamp.**
- `struct cap_authority_stamp` holds issuer, identity, generation, kind, uid and valid (cap_authority.h:113-121).
- `cap_authority_stamp_locked` fills it (640-656). It is valid only while `authority_valid()` holds (479-489).
- The credential carries a by-value record, `cap_authority_record` (cap_authority.h:301-308; set in dev/mac_capability/mac_capability_label.c:220-230). Hooks that cannot take the process lock read the stamp from that record (`mac_capability_cred_authority_stamp`, mac_capability_label.c:242-258).

**Identities are per-boot counters.**
- `issuer_sequence` is a static zero (mac_capability_authority.c:161).
- Each issuer's `next` counter starts at zero (128, 1672).
- `next_identity` returns the previous value plus one (332-343).
- So the first issuer of every boot is 1, and its first grant is 1.

**The plan in the header.** The header itself says the stamp and the last block of `launch_grant_info` "go" in slice LA2 (cap_authority.h:37-41, 105-108). The channel bindings move to channel properties in LA3 (72-78). `launch-authority-reshape.md` is **not** in `/usr/src`. It is cited from docs/book/src/capability/authority-model.md:78; I did not find it on disk.

### 1.2 Audit token and process identity [V]

- `audit_token_t` is eight 64-bit words and opaque (sys/bsm/audit.h:263-265). It holds the pid, uniqueid, execgen, imageid, jid, uids, gids and auid/asid (kern/kern_audit_token.c:93-111).
- The three 64-bit sequences start at a random offset for each boot (kern_audit_token.c:57-79).
- `cr_imageid` lives in the credential. It is new at every exec, shared with forks and kept across setuid (sys/sys/ucred.h:111; kern_audit_token.c:7-28).
- `struct ucred` has a spare pointer, `cr_pspare2[1]` (ucred.h:112), inside the copied range (`cr_endcopy` at ucred.h:113).
- The exec commit happens after the point of no return (kern/kern_exec.c:1196-1232). It assigns a new `cr_imageid` and `p_execgen`, installs the credential, applies `IS_AUTHORITY_EXEC`, then `cap_exclusion_exec`, then `cap_authority_cred_stamp`.
- `audit_token_get(2)` works through a process descriptor or on the caller. A lookup by pid is refused in capability mode (kern_audit_token.c:200-209).

### 1.3 capimage (signed ELF) [V]

- At exec the check runs from `mac_veriexec_vnode_check_exec` with `required = false` (security/mac_veriexec/mac_veriexec.c:583-585).
- `capimage_check` does the following (security/mac_veriexec/veriexec_capimage.c:76-190):
  - it requires a text-pinnable vnode and no writers (126-133);
  - it hashes the whole file under the domain `org.5bsd.signed-elf.v1`, with the signature bytes zeroed (136-162);
  - it verifies Ed25519 against the key embedded in the file (164-167).
- At exec, `info == NULL` (197-201). **The digest and the key are thrown away. No running process records whether it was signed, or by whom.**
- `exec_image_vnode.c:225-291` runs the MAC exec check and then `VOP_SET_TEXT` in the same function, under the shared vnode lock taken at 179/198.
- Explicit pinned handles (`capimage_prepare`, `capimage_info`, veriexec_capimage.c:366-497; ABI at sys/sys/capimage.h:58-98) already return `image_digest`, `key` and `policy_digest` for a file the caller holds.
- The file itself says the embedded key "proves consistency; it does not establish signer trust" (veriexec_capimage.c:3-7). Trust in a signer is decided in userland.

### 1.4 Channels and the trailer [V]

- `struct chan_stamp` holds `cs_end`, `cs_token`, `cs_responsible`, `cs_abi` and `cs_authority` (sys/sys/channel.h:96-103). It has **no version or size field and no `_Static_assert`**.
- It is filled at send by `chan_stamp_fill` (kern/sys_channel.c:252-264, used at 486, 2045, 3050) and copied out verbatim at receive (3728-3731).
- `chan_info.ci_peer` is the creator stamp of the peer end (channel.h:149-162).
- Deadlines are absolute `CLOCK_MONOTONIC` (sys_channel.c:266-272).
- mac_capability(4) messages grow by versioned receive ioctls (`RECVMSG_V2`, `V3`, ...: dev/mac_capability/mac_capability_ioctl.h:138-160). Its 24-byte credential trailer is frozen by `_Static_assert` (68-84).

### 1.5 Unix sockets [V]

- `LOCAL_PEERCRED` returns an `xucred` recorded at connect (kern/uipc_usrreq.c:3462-3475, 4089-4099).
- `LOCAL_PASSPIDFD` (sys/sys/un.h:75) makes the kernel attach `SCM_PIDFD_CRED` {pid, start time} to every send (sys/sys/socket.h:618-625; uipc_usrreq.c:5384-5397).
- 5BSD numbers 4 to 8 inside `SOL_LOCAL` (un.h:68-75). `LOCAL_VENDOR` exists for private options (un.h:78).

### 1.6 Descriptors, rights, transfer [V]

- Transfer states are `CAP_XFER_UNLIMITED`, `CAP_XFER_ONCE` and `CAP_XFER_NONE` (sys/sys/capsicum.h:53-55). The close-on-exec and close-on-fork states tighten only (75-86).
- The states live per entry: `fde_xfer_state`, `fde_cloexec_state` and `fde_clofork_state` (sys/sys/filedesc.h:56-65). They are set at install through `struct fdinstall_prop` (76-81).
- Table-to-table transfers go through `fdxfer_source_locked` (kern/kern_descrip.c:4205-4290). It has an `admit` callback that runs under the table lock and must not sleep.
- `pddupfd(2)` obeys the transfer state (kern/sys_procdesc.c:1041-1044). Unix sockets check `fde_xfer_state` themselves (uipc_usrreq.c:5111-5120).
- `FDSWAP_NOXFER` exists (sys/sys/fdswap.h:38).
- 5BSD takes rights bits downward from the top of index 1. `CAP_ALL1 = 0x01FFF80001FFFFFF` (capsicum.h:343-399), so bits 25 to 42 are free.
- Derivation by narrowing already exists for interfaces: `ifnet_derive` refuses a wider request with `ENOTCAPABLE` (net/if_desc.c:1229-1233).

### 1.7 Crypto descriptors [V]

- `struct cryptodesc` (opencrypto/cryptodev.c:171-189) holds the session or the private key, `cd_rights`, `cd_expires` as a `time_t`, the revoked and expired flags and a knlist.
- Expiry is computed from `time_second`, the wall clock (209, 243, 342, 810-835).
- Derive (1290-1396) passes the parent's `cd_expires` as a cap. It keeps no link to the parent's revocation (1372-1380; `cryptodesc_install` 798-860).
- `CIOCCRYPTX25519` copies the shared secret out to userland (1443-1462).
- Keys are Ed25519 and X25519 only (1398-1440). `cryptodesc_key_create.cd_public` is 32 bytes (sys/sys/cryptodesc.h).
- kqueue `EVFILT_CRYPTODESC` (sys/sys/event.h:52) has the notes `RIGHTS`, `REVOKE`, `EXPIRE`, `KEY_ROTATE` and `KEY_DELETE` (244-250). Terminal notes set `EV_EOF|EV_ONESHOT` (cryptodev.c:296-299).
- The ABI structures carry pointers and `size_t`.

### 1.8 OES [V]

- Events come from one X-macro table (security/oes/oes_event_table.h). NOTIFY events run up to 0x104C.
- The process record (oes.h:179-255) has `ep_imageid`, `ep_cap_roles` and the coalitions. It has no image hash and no label.
- Messages grow by appended fixed areas guarded by `em_struct_size` (oes.h:258-275, 875-879).
- The event union has a `_reserved[128]` member (871).

### 1.9 Other bases [V]

- **Boot ids.** `kern.boot_id` is 16 random bytes, made lazily (kern/kern_mib.c:508-530). rdom has a **separate** 128-bit boot identity (kern/kern_rdom.c:259, 2343-2352).
- **Prisons.** No 64-bit prison serial that is never reused exists (I grepped sys/sys/jail.h).
- **rdom.** Ids are 64-bit and checked against the boot identity (sys/sys/rdom.h:64-94).
- **Clocks.** `CLOCK_BOOTTIME` is an alias of `CLOCK_MONOTONIC` (sys/sys/_clock_id.h:85). Whether it advances across suspend was **not checked** [I].
- **ptrace.** `proc_set_traced` clears base exclusion. It does **not** invalidate an installed launch authority (kern/sys_process.c:876-890). Debugging is restricted by `cap_authority_debug_check` (mac_capability_authority.c:560-593, called from kern/kern_prot.c:2562).
- **mac_abac labels.** Up to 16 `key=value` pairs, 4096 bytes at most (docs/book/src/capability/mac-abac.md, "Labels").

---

## 2. Threat model

Assets:
- authority over kernel objects and userland resources;
- the truth of "who sent this";
- signing keys.

The kernel and host root (PID 1's chain: capsule, switchboard) are trusted. Every other actor is in scope.

| Attacker | Capability assumed | Attestation guarantees | Grant guarantees | Not guaranteed |
|---|---|---|---|---|
| **Compromised agent** (code execution in the agent process) | Any syscall the agent's sandbox allows; may read its own memory | It cannot change its own record. Every fact comes from kernel state, and the generation changes when a fact changes. It can only get a different record by changing what it is (exec, jail attach), and that is visible. | It can use only the grants it holds, only within their scope, time and use count. It can narrow them to sub-agents. It cannot widen them, extend them or un-revoke them. | It **can** misuse what it holds. Grants bound the blast radius; they do not decide intent. Policy (agent-pep, Cedar) decides each request. |
| **Leaked descriptor** (a grant fd reaches another process by a bug, `pddupfd`, a fork or a stray `SCM_RIGHTS`) | Holds the fd | — | **Useless.** Use, presentation and derivation check the holder binding against the caller's credential-held facts. Transfer is refused by default (`CAP_XFER_NONE`). Delivery is accepted only by a receiver that matches the binding. | A process that genuinely matches the binding can use it, for example a fork of the holder when the binding is `GB_IMAGE` or `GB_LAUNCH`. The binding chooses how wide the "same workload" is. |
| **Malicious sibling jail** | Root in its own jail; its own channels | It cannot claim another jail's facts. The jail serial and rdom are kernel state. Records it receives are filtered to what it may see (section 4.8). | It cannot use or verify grants of another realm without that realm's descriptor. Holder constraints can pin all descendants to one rdom or jail. | It can see that it was refused (an existence oracle on a grant id it already holds). |
| **Replay** (a record or a presentation captured and resent) | Copies bytes; resends descriptors | A record is not a credential. A server must take the record from **its own** kernel receive (stamp, `getsockopt`), never from a payload. With the seal (D2), records are kernel-produced and boot-bound, but a genuine record can still be relayed. `wl_attest_check(LIVE)` says whether the subject is still the same. | A presentation is a descriptor, not bytes. It is bound to its audience realm, can be made single-use (`GP_ONCE`), lasts at most its TTL, and carries a caller nonce that the verifier checks. A bearer copy of a presentation still checks the realm and nonce. | Payload-level replay between the same two honest parties is the protocol's business. |
| **Confused deputy** (a server tricked into using its own authority for a caller) | Sends requests to a privileged server | The server learns exactly who asked, from the stamp on the message that carried the request. | The server verifies the **caller's** presentation for the action. It does not use its own rights. `grant_open` materializes only into the caller of `grant_open`. | A server that ignores the presentation is still a deputy. The library makes the safe path the short path. |
| **Root in a jail** | `PRIV_*` inside the prison | Cannot set the clock (no `PRIV_CLOCK_SETTIME` in a jail [I]). Cannot leave or change its jail serial. Cannot make an issuer (mac_capability_authority.c:1754-1758). | It can create realms and mint grants **in its own realms**, which gives it nothing over others. It cannot mint into a realm it does not hold. | It can debug processes in its jail as far as `cap_authority_debug_check` allows. The record then shows `WA_T_DEBUGGED`. |
| **Time manipulation** | Host root stepping the clock, or ntpd | The record's exec time is monotonic. | All grant deadlines are monotonic plus a suspend correction (section 5.7). Changing wall time after a grant is minted changes nothing. | Wall time at mint (`GT_WALL`) is converted with the clock as it is then. A minter that runs with a wrong clock mints wrong bounds. Host root is trusted in any case. |
| **Exec race** (swap the binary between check and commit) | Write access to the file | The digest is taken under the vnode lock, before the text pin, in the same critical section, and committed only with that exec. A file that is open for writing is refused (veriexec_capimage.c:130-133) [V]. Cross-filesystem behaviour is [I]. | Launch grants pin the vnode itself (unchanged). | Libraries are not in the record. Only a taint bit says whether any unsigned executable mapping occurred. |

---

## 3. Design principles

0. **The agent does not cooperate.** No guarantee depends on the agent calling an API, presenting a token or using a library.
   - Who uses the primitives:
     - `wl_attest` is read by servers, the gateway and the supervisor;
     - grants are held and used by the supervisor and the gateway, and by kernel leases;
     - presentations are made by the supervisor or the gateway on the agent's behalf, with the agent's attestation taken by the kernel from the agent's own connection (`gps_subject_fd`, 5.5).
   - What the agent experiences: POSIX results such as `ENOENT`, `EACCES`, `ECONNREFUSED`, or a session that ends.
1. **The kernel holds facts, userland holds names.**
   - No SPIFFE IDs, tenant names or policy text in the kernel.
   - Records hold ids and digests. Names are looked up in userland, and the record holds enough to check the lookup (jid plus jail serial).
2. **Every kernel check is one of six:** time, narrowing, revocation, holder binding, use count, Capsicum rights. Anything else is an opaque reference passed through to userland.
3. **Reuse before invention.**
   - The revocation object generalizes `cap_authority_revocation`.
   - The credential carries per-exec facts, as it already carries `cr_imageid` and the authority record.
   - Transfer uses the existing `CAP_XFER_*` states.
   - Rights over kernel objects are `cap_rights_t`.
   - kqueue and expiry follow `EVFILT_CRYPTODESC`.
   - The ABI style follows rdom and capimage (version, size, reserved fields that must be zero, `_Static_assert`).
4. **Fail closed.**
   - An unknown flag is `EINVAL`.
   - A size that is too small is `EINVAL`.
   - A missing fact sets no flag rather than a guessed value.
   - A child whose parent is gone is revoked.
5. **Fixed-width ABI.** No pointers or `size_t` in the new structures, so freebsd32 needs no shims. Every structure has a version and a size, and every reserved field must be zero.

---

## 4. Primitive 1: the workload attestation record

### 4.1 Object model

There are three new kernel objects:

| Object | Lifetime | Holds | Where it lives |
|---|---|---|---|
| `struct wl_image` (new) | one exec (immutable, refcounted) | capimage digest, signer, policy digest; file identity (fsid, fileid, gen, size) of the text vnode and, for `#!`, of the named script; flags SIGNED, INTERPRETED, SETID, NONNATIVE_ABI; exec monotonic time | `cr_attest` in `struct ucred`, a new field that takes over `cr_pspare2[0]` (ucred.h:112). Copied by `crcopy` with a reference taken; freed in `crfree`. Forks share it, as they share `cr_imageid`. |
| per-process attestation state (new fields in `struct proc`) | process | `p_attest_gen` (u64), `p_attest_taint` (u32), `p_attest_snap` (cached snapshot) | `struct proc`, outside the zeroed and copied regions, so that fork sets them explicitly |
| `struct wl_snapshot` (new) | until its last reference (immutable, refcounted) | one complete `struct wl_attest` for a (uniqueid, generation) | the process caches one, and channel messages and sockets hold references |

The record is built lazily. A snapshot is rebuilt only when `p_attest_gen` has changed, or when the launch revocation state it captured has flipped. The flip is checked with one atomic load of `rv->revoked` (mac_capability_authority.c:395-400). Each send then costs one reference, not a 512-byte copy.

### 4.2 Record layout (ABI)

```c
/* sys/sys/wl_attest.h (new) */
#define WL_ATTEST_VERSION   1
#define WL_ATTEST_SIZE_V1   512

/* wa_flags: facts present (a clear bit means "not known", never "false") */
#define WA_F_IMAGE_SIGNED     0x00000001 /* capimage verified at this exec */
#define WA_F_IMAGE_FILEID     0x00000002 /* wa_file_* valid */
#define WA_F_INTERPRETED      0x00000004 /* #! or binmisc: wa_named_* is the script */
#define WA_F_SETID            0x00000008 /* exec changed ids (credential_setid) */
#define WA_F_AUTH_SETID       0x00000010 /* set-id only because of a software authority */
#define WA_F_LAUNCH           0x00000020 /* wa_launch_* valid */
#define WA_F_JAILED           0x00000040
#define WA_F_RDOM             0x00000080
#define WA_F_COALITION        0x00000100
#define WA_F_LABEL            0x00000200 /* wa_label_digest valid */
#define WA_F_FILTERED         0x00000400 /* fields the reader may not see are zeroed */
#define WA_F_SEALED           0x00000800 /* wa_seal valid (D2) */
#define WA_F_EXITED           0x00001000 /* snapshot of a process that has exited */

/* wa_taint: sticky until the next exec */
#define WA_T_DEBUGGED         0x00000001 /* ptrace attach / PT_TRACE_ME since exec */
#define WA_T_KTRACED          0x00000002 /* ktrace enabled on it since exec */
#define WA_T_SUPERVISED       0x00000004 /* dq attach (authority stripped) */
#define WA_T_PRISON_MOVED     0x00000008 /* jail_attach since exec */
#define WA_T_UNSIGNED_XMAP    0x00000010 /* an executable mapping of an unsigned file */
#define WA_T_CRED_CHANGED     0x00000020 /* set*id(2) since exec */

/* wa_launch_state */
#define WA_LS_NONE 0
#define WA_LS_VALID 1
#define WA_LS_PENDING 2   /* installed, waiting for its image */
#define WA_LS_INVALID 3   /* named but invalid (exec of other image, prison move, strip) */
#define WA_LS_REVOKED 4

struct wl_attest {
	uint32_t	wa_version;		/*   0 WL_ATTEST_VERSION */
	uint32_t	wa_size;		/*   4 bytes the kernel filled */
	uint32_t	wa_flags;		/*   8 WA_F_* */
	uint32_t	wa_taint;		/*  12 WA_T_* */
	uint8_t		wa_boot_id[16];		/*  16 kern.boot_id */
	uint64_t	wa_generation;		/*  32 per-process; any fact change advances it */
	audit_token_t	wa_token;		/*  40 pid, uniqueid, execgen, imageid, jid, ids */
	uint8_t		wa_image_digest[32];	/* 104 capimage domain digest */
	uint8_t		wa_image_signer[32];	/* 136 Ed25519 key in the image */
	uint8_t		wa_image_policy[32];	/* 168 SHA-256 of the embedded policy */
	uint64_t	wa_file_fsid;		/* 200 text vnode identity */
	uint64_t	wa_file_fileid;		/* 208 */
	uint64_t	wa_file_gen;		/* 216 */
	uint64_t	wa_file_size;		/* 224 */
	uint64_t	wa_named_fsid;		/* 232 #! script (WA_F_INTERPRETED) */
	uint64_t	wa_named_fileid;	/* 240 */
	uint64_t	wa_launch_issuer;	/* 248 issuer identity */
	uint64_t	wa_launch_grant;	/* 256 grant identity */
	uint64_t	wa_launch_generation;	/* 264 p_cap_authority_generation */
	uint32_t	wa_launch_roles;	/* 272 CAP_AUTH_ROLE_* (valid only) */
	uint32_t	wa_launch_state;	/* 276 WA_LS_* */
	int32_t		wa_jid;			/* 280 as seen by the reader */
	uint8_t		wa_abi;			/* 284 SV_ABI_* */
	uint8_t		wa_pad0[3];		/* 285 zero */
	uint64_t	wa_jail_serial;		/* 288 never reused (new, 4.4) */
	uint64_t	wa_rdom_id;		/* 296 rdom_prison_id() */
	uint64_t	wa_coalition;		/* 304 */
	uint64_t	wa_responsible_coalition; /* 312 */
	audit_token_t	wa_responsible;		/* 320 responsible process */
	uint8_t		wa_label_digest[32];	/* 384 SHA-256 of canonical MAC label */
	uint64_t	wa_exec_mono_ns;	/* 416 CLOCK_MONOTONIC at exec commit */
	uint8_t		wa_seal[32];		/* 424 HMAC-SHA256 (D2), else zero */
	uint64_t	wa_reserved[7];		/* 456 zero */
};
_Static_assert(sizeof(struct wl_attest) == WL_ATTEST_SIZE_V1, "wl_attest ABI");
_Static_assert(__offsetof(struct wl_attest, wa_token) == 40, "wl_attest ABI");
_Static_assert(__offsetof(struct wl_attest, wa_seal) == 424, "wl_attest ABI");
```

**Versioning.**
- Readers pass their buffer size. The kernel copies `min(size, sizeof)` and sets `wa_size` to what it filled.
- A size below `WL_ATTEST_SIZE_V1` is `EINVAL`.
- New fields come from `wa_reserved` first. After that the structure grows and the version is bumped.
- Fields are never reinterpreted.

**Why launch ids are in the record even though LA2 planned to delete the stamp** (decision D1):
- LA2 means "the audit token alone identifies the sender" (cap_authority.h:105-108). But the audit token does not say which launch a process belongs to, and SwitchBoard's record table is keyed on that.
- The attestation record keeps the launch facts as **facts**, inside a versioned structure, replacing the unversioned `cs_authority`.
- LA2 can then delete `struct cap_authority_stamp` from the trailer, as planned, once `CHAN_STAMP_ATTEST` is in.

### 4.3 How each fact is obtained and kept honest

| Field | Source (existing code) | Captured when | Kept honest by |
|---|---|---|---|
| `wa_token` | `audit_token_fill_proc` (kern_audit_token.c:125-134) | snapshot build | uniqueid never reused. execgen and imageid are new at every exec (kern_exec.c:1200-1203). |
| image digest, signer, policy | `capimage_check` (veriexec_capimage.c:76-190), changed to fill a `capimage_info` into `imgp` on `CAPIMAGE_CHECK_EXEC` (new) | inside `exec_check_permissions`, under the vnode lock, before `VOP_SET_TEXT` (exec_image_vnode.c:239-281) | text pin plus "no writers" (veriexec_capimage.c:126-133). The `wl_image` is attached to `imgp->newcred` only at commit (kern_exec.c:1196-1210), so a failed exec leaves nothing behind. For `#!`, IS_CHECK runs again on the interpreter: the record's image is the **interpreter** (the text vnode), and `wa_named_*` is the script's file identity. Scripts are never signed (capimage is ELF only, capimage.h:8). |
| file identity | `VOP_GETATTR` result (exec_image_vnode.c:234) | same | taken in the same critical section as the digest |
| setid flags | `imgp->credential_setid`, `imgp->authority_setid` (kern_exec.c:1124-1176) | commit | — |
| launch | `p_cap_authority` and `authority_valid()` (mac_capability_authority.c:479-489, 640-656) | snapshot build, under the process lock | revocation read live from `rv`. The generation advances on every install, clear, strip, prison move and exec (1898-1903, 1925-1930, 835-840, 817-820, 919-944). |
| jail | `cr_prison` → `pr_serial` (new) | snapshot | prison serial is new and never reused (4.4). `jid` is shown relative to the reader. |
| rdom | `rdom_prison_id()` (rdom.h:235) | snapshot | rdom moves bump the generation (hook in `rdom_move_commit`, rdom.h:265, new) |
| coalition, responsible | the existing OES sources: `ep_coalition` and `ep_responsible_*` (oes.h:239-252), and `audit_token_responsible` (kern_audit_token.c:310) | snapshot | `responsibility_set(2)` bumps the generation (hook in kern_audit_token.c:422, new) |
| label digest | the MAC framework externalizes the `mac_abac` label as canonical text (sorted keys). SHA-256 of that text. | at exec and at relabel (new hook) | relabel bumps the generation |
| taint | the hooks in section 4.5 | at the event | sticky until exec |

**Generation invariant.** Any change to any field of the record advances `p_attest_gen` under the process lock. The first test of every slice checks this against the list in 4.5.

### 4.4 New supporting pieces

- **Prison serial.**
  - New `uint64_t pr_serial` in `struct prison`. It comes from a sequence that starts at the boot offset, the same way as `audit_token_boot_offset` (kern_audit_token.c:68-79). It is assigned at creation and never reused.
  - It is exposed as the read-only jail parameter `serial`, so userland can map jid to name and check the mapping (`jail_get(jid)` and compare the serial).
- **One boot id.**
  - Make `kern.boot_id` (kern_mib.c:508-530) the single source, with a kernel accessor `boot_id_get(uint8_t[16])`.
  - rdom's `boot_identity` (kern_rdom.c:259, 2349) is either kept separate (its ABI is `uint64_t[2]`) or seeded from it. That is decision D-minor in section 15.
  - The lazy `ENXIO` before the RNG is seeded (kern_mib.c:516-519) must not be reachable from attestation. Records made before seeding carry a zero boot id and no `WA_F_SEALED`.
- **Grant clock.**
  - `grant_clock_ns()` = `sbinuptime()` converted to ns, plus `suspend_offset_ns`.
  - `suspend_offset_ns` grows at `power_resume` by the wall time that passed during suspend minus the uptime that passed. It never shrinks.
  - Used by grants and crypto descriptors. See 5.7 and D10.

### 4.5 Events that change the record (hook list)

| Event | Existing code point | Effect |
|---|---|---|
| exec commit | kern_exec.c:1196-1232 | new `wl_image`. Taint cleared. Generation advances. |
| fork | `cap_authority_fork` (mac_capability_authority.c:749-760), plus the fork path | child: own uniqueid and its own generation start. `wl_image` shared through the credential. Taint copied (the memory is a copy). |
| setuid, setgid, setgroups | `proc_set_cred` callers in kern_prot.c | `WA_T_CRED_CHANGED`, generation |
| jail attach | `cap_authority_cred_changed` (773-822) | `WA_T_PRISON_MOVED`, generation |
| launch install, clear, strip | 1857-1938, 825-841 | generation (already advanced there) |
| ptrace attach | `proc_set_traced` (sys_process.c:876-890) | `WA_T_DEBUGGED`, generation |
| ktrace on | kern_ktrace.c:1362 (where exclusion is cleared) | `WA_T_KTRACED`, generation |
| dq attach | kern_dqres.c:403-405, 5323-5325 | `WA_T_SUPERVISED`, generation |
| exec mapping of an unsigned file | `mac_veriexec_capimage_mmap_check` result (veriexec_capimage.c:205-220) with `PROT_EXEC` | `WA_T_UNSIGNED_XMAP`, generation (first time only) |
| rdom move | `rdom_move_commit` | generation |
| responsibility_set | kern_audit_token.c:422 | generation |
| label change | mac_abac relabel | generation |

### 4.6 How a peer obtains the record (APIs)

**(a) System call (new, `CAPENABLED`).**

```c
#define WLA_T_SELF      0  /* fd must be -1 */
#define WLA_T_PROCDESC  1  /* fd: process descriptor, CAP_PDGETPID */
#define WLA_T_SOCKPEER  2  /* fd: connected unix socket; snapshot taken at connect */
#define WLA_T_CHANPEER  3  /* fd: channel end; the peer end's creator */
#define WLA_F_LIVE      0x1 /* the subject's current snapshot, if it is still the same process image */

int wl_attest_get(int fd, int target, int flags, struct wl_attest *rec, uint32_t size);
int wl_attest_check(const struct wl_attest *rec, uint32_t size, int flags);
/* flags: WLA_CHECK_SEAL (made by this kernel, this boot, unchanged; needs D2)
 *        WLA_CHECK_LIVE (process with that uniqueid+execgen is alive and
 *                        p_attest_gen == wa_generation) */
```

Errors:
- `EBADF`: bad fd.
- `EINVAL`: wrong type, unknown target or flag, or `size < WL_ATTEST_SIZE_V1`.
- `ENOTCAPABLE`: the fd lacks the right.
- `ESRCH`: `WLA_F_LIVE` and the subject has exited or exec'd since. The snapshot is still returned with `WA_F_EXITED` when `WLA_F_LIVE` is not set.
- `ENOTCONN`: socket not connected.
- `EFAULT`.

`wl_attest_check` returns:
- 0;
- `ESTALE` (the generation changed);
- `ESRCH` (the process is gone);
- `EAUTH` (the seal does not match, or another boot).

**(b) Process descriptor.** `PDIOC_GET_ATTEST _IOWR('P', 82, struct wl_attest)`. It sits next to `PDIOC_GET_BIRTH_IDENTITY` (sys/sys/procdesc.h:170-177). Right: `CAP_PDGETPID`. Through a descriptor the subject is pinned: the descriptor is the authority, as for `audit_token_get` (kern_audit_token.c:200-205).

**(c) Unix sockets.**
- `getsockopt(SOL_LOCAL, LOCAL_PEERATTEST)` returns the snapshot taken where `unp_copy_peercred` records the `xucred` (uipc_usrreq.c:4089-4099). The socket holds a reference to the `wl_snapshot`.
- `setsockopt(SOL_LOCAL, LOCAL_PASSATTEST, 1)` attaches `SCM_ATTEST` (one `struct wl_attest`) to every send, built like `unp_addpidfdcred` (5384-5397). The listener's flag is inherited at connect, as `UNP_WANTPIDFD` is (4097-4098).
- Option numbers are taken from `LOCAL_VENDOR` + n, not 9 and 10. 5BSD already reuses 4 (`LOCAL_CAP_CONNECT`, un.h:71), and the vendor range keeps upstream from colliding (section 11).

**(d) Channels.**
- New receive flag `CHAN_STAMP_ATTEST 0x00004000` for `chan_recv(2)` and `chan_call(2)`. With the flag, `cm_stamp` points to:

```c
struct chan_stamp_attest {
	uint32_t		csa_version;	/* 1 */
	uint32_t		csa_size;
	struct chan_stamp	csa_stamp;	/* unchanged legacy stamp */
	struct wl_attest	csa_attest;	/* sender at send time */
};
```
- `struct chan_stamp` has no version (channel.h:96-103), so the flag selects the layout. The legacy layout is unchanged.
- The kernel message gets `km_attest`, a `wl_snapshot` reference taken in `chan_stamp_fill` (sys_channel.c:252-264).
- New `chan_ctl(fd, CHAN_CTL_PEER_ATTEST, struct wl_attest *)` returns the peer end creator's snapshot (`ce_creator`, channelvar.h:161).
- mac_capability(4): `MAC_CAPABILITY_RECVMSG_V5` appends a `struct wl_attest` to the V4 arguments, following the V2 and V3 pattern (mac_capability_ioctl.h:138-160).

**What "at send time" means.** A stamp describes the sender when it sent. A receiver that needs "still true now" calls `wl_attest_check(LIVE)`. The legacy `cs_authority` has the same property; document it there too.

### 4.7 Fork, exec, jail, vnet, rdom

- **fork:** a new uniqueid, so a new snapshot. The image facts are shared and the taint is copied.
- **exec:** a new record, with taint cleared.
- **jail attach:** new jail serial, `WA_T_PRISON_MOVED`, and the launch state becomes INVALID (existing rule, 815-820).
- **vnet:** not a process property. It is not in the record. A socket's vnet is a property of the socket.
- **rdom:** `wa_rdom_id` follows the prison's binding.
- **Linux ABI processes:** they get records (`wa_abi = 3`). They have no system call to read records; see section 11.

### 4.8 Visibility filtering

A reader sees a filtered **view**.
- Facts about processes the reader may not see are zeroed:
  - the responsible token when `p_cansee` fails;
  - coalition ids outside the reader's prison tree.
- `wa_jid` is translated to the reader's view (0 when the subject is in the reader's own prison or above it).
- `WA_F_FILTERED` is set whenever anything was zeroed.
- The jail serial and rdom id are opaque numbers and are not filtered.
- Filtering happens at copyout (`chan_deliver_prep`, `getsockopt`, the system call), not at snapshot time.
- With D2 the seal is computed over the delivered view, with the reader's prison serial as an HMAC input. A view cannot be passed off to a reader in another prison.

### 4.9 Seal (optional, D2)

- `wa_seal = HMAC-SHA256(boot_secret, view bytes [0, 424) || reader pr_serial)`.
- `boot_secret` is 32 random bytes taken once the RNG is seeded. It never leaves the kernel.
- Cost: one HMAC per delivered view. With D2 off, `WA_F_SEALED` is never set.
- What it gives: a record relayed through userland (SPIRE agent → plugin → oes-attestd, or a gateway → agent-pep) can be checked with `wl_attest_check(SEAL)`.
- What it does **not** give: proof of who relayed it. Replay is covered by the threat-model row "Replay".

### 4.10 Limits and accounting

- One `wl_image` per exec, about 200 bytes, in the credential zone.
- At most one cached `wl_snapshot` per process, about 600 bytes, plus references held by queued messages. Queued messages are already bounded by channel and socket buffers.
- No new global tables.

### 4.11 SPIRE and agent-pep with the record

**SPIRE agent** (5BSD patch to the peertracker, in the place the spire-oes design proposes):
1. At accept on the Workload API: `getsockopt(LOCAL_PEERATTEST)`.
2. The record goes to the workload attestor in the `Any` reference that already carries the pid (spire-oes DESIGN.md table 1, "What a SPIRE workload attestor receives").
3. The plugin `spire-plugin-kattest` calls `wl_attest_check(LIVE[, SEAL])` and emits selectors:
   - `kattest:image-sha256`, `kattest:signer`, `kattest:image-policy`;
   - `kattest:jail-serial`, plus `kattest:jail-name` mapped by `jail_get` with the serial checked;
   - `kattest:rdom`, `kattest:label-sha256`, `kattest:uid`;
   - `kattest:launch-role:<bit>`;
   - `kattest:untainted`.
4. Per-boot ids (launch issuer and grant, coalition) are **not** made into selectors. They change every boot (section 1.1).
5. oes-attestd remains useful for lineage (launcher image). It is no longer needed for the exe hash of signed images.

**agent-pep.** It takes the record from the stamp of the message it received (local MCP traffic over channels or unix sockets), or from Envoy's peer SVID for remote traffic. It uses the record in two places:
- Cedar `principal` attributes: image digest, signer, jail serial, untainted.
- The presenter check of a grant presentation (5.5).

---

## 5. Primitive 2: the grant descriptor

### 5.1 Object model

| Object | Descriptor | Purpose |
|---|---|---|
| **realm** | `DTYPE_GRANTREALM` (new, 141) | the root of trust for a family of grants. Created by whoever owns the resource (an MCP server, agentidpd, switchboard for launch). Its holder mints root grants and can revoke any grant in it. Closing the last realm descriptor revokes everything in it, as the issuer does today (mac_capability_authority.c:1282-1290). |
| **grant** | `DTYPE_GRANT` (new, 142) | one node of a delegation tree: scope or object rights, time, uses, holder binding, policy reference |
| **presentation** | `DTYPE_GRANTPRES` (new, 143) | a verify-only view of a grant, made by its holder for one audience realm, and stamped with the holder's attestation at creation |
| **lease** | none; a pointer in `struct filecaps` (D4) | links a materialized kernel-object descriptor to its grant's revocation and deadline |

Kernel structure:

```c
struct grant_rv {                 /* generalises struct cap_authority_revocation */
	volatile u_int   refs;
	volatile u_int   revoked;     /* 0 or GRANT_RV_* reason, set once */
	struct grant_rv *parent;      /* NULL at a realm */
	uint16_t         depth;       /* realm 0 */
};
struct kgrant {
	volatile u_int    refs;
	struct grant_rv  *rv;               /* own node; parent chain ≤ GRANT_DEPTH_MAX */
	struct grant_realm *realm;
	struct kgrant    *parent;           /* strong ref: keeps uses chain alive */
	LIST_HEAD(, kgrant) children;       /* realm->gr_lock: eager notification */
	uint64_t          id, root_id;
	uint32_t          kind, flags, depth, max_depth;
	int64_t           nbf_ns, naf_ns;   /* grant clock */
	volatile uint64_t uses_left;        /* UINT64_MAX = unlimited */
	struct grant_bind holder, constraint;
	struct grant_scope scope;           /* OPAQUE */
	struct file      *object;           /* OBJECT: held file; NULL otherwise */
	cap_rights_t      rights;           /* OBJECT */
	struct grant_policy_ref pref;       /* opaque to the kernel */
	uint8_t           minter_digest[32];/* SHA-256 of minter's wl_attest view */
	uint64_t          minter_uniqueid, deriver_uniqueid;
	volatile u_int    deliveries;       /* 1 until delivered (5.3) */
	struct knlist     knotes;
};
```

**Revocation check.** `grant_rv_revoked(rv)` walks up the parent chain, at most `GRANT_DEPTH_MAX` (8) levels plus the realm, with one atomic load per level. This is the one-level walk of `revocation_revoked` (mac_capability_authority.c:395-400) made general. Credentials and leases reference only `grant_rv`, never `kgrant`. The rule is the same one cap_authority.h:290-298 states: credentials and files must not keep big objects alive.

### 5.2 What launch grants can and cannot express, and how the generic grant generalizes them

**What a `launch_grant_spec` expresses** (cap_authority.h:24-34; checks at mac_capability_authority.c:1505-1523):
1. **Which executables** may run with it: up to 8 vnodes, pinned, so neither their identity nor their contents change while the grant can select them.
2. **Which role bits** the kernel honours while one of those images runs. There are 11 bit positions (cap_authority.h:137-156). A role requires exactly 1 image and excludes `LG_REGISTERED`.
3. **Which loader directories** rtld may use: up to 3 read-only directories, with the issuer's rights.
4. **One of two lifetimes:**
   - `LG_SINGLE_USE`: installed once by `auth_install`, valid at the exec of a pinned image.
   - `LG_REGISTERED`: attributed to every exec of its one image, through the application table (1531-1563).
5. **Revocable** by its issuer, or by closing the issuer.

**What it cannot express:**
- time (no not-before or not-after);
- narrowing (nothing derives from it: authority-model.md:85-87);
- delegation of any kind (`CAP_XFER_NONE`, one fork: 1594-1598);
- use counts beyond "installed once";
- any authority over objects other than "exec these images";
- any userland scope;
- a holder other than "the process that installed it and runs a pinned image";
- any reference to policy. The role bits are SwitchBoard's decision, carried by the kernel (authority-model.md:90-96).
- revocation deeper than issuer → grant.

**How the generic grant generalizes it:**

| Launch grant | Generic grant |
|---|---|
| issuer (`DTYPE_AUTHISSUER`), PID 1 only | the **system realm**: a realm with `GRF_SYSTEM`, created only by `auth_issuer(2)` under its existing rules |
| `auth_grant(spec)` | a grant of kind `GRANT_K_EXEC`. The object part is the pinned vnodes, the libdirs and the role bits. `max_depth = 0`, so it cannot be derived. Transfer `NONE`, close-on-fork after one fork, close-on-exec locked. Exactly today's properties. |
| `LG_SINGLE_USE` | `max_uses = 1`. The use is `auth_install`. |
| `LG_REGISTERED` | flag `GF_EXEC_REGISTERED`. The application table is unchanged. |
| installed grant → process | holder binding taken at install: `GB_PROCESS` until exec, then `GB_IMAGE` of the pinned image. This is how `authority_valid` already behaves (479-489). |
| `auth_revoke(issuer, grant)` | `grant_revoke` |
| issuer close revokes all | realm close revokes all |
| `cap_authority_revocation` (2 levels) | `grant_rv` (N levels) |

The `auth_*(2)` ABI, `launch_grant_spec`, `launch_grant_info` and the role table stay **exactly as they are**. Slice GR5 reimplements them on `kgrant`. If GR5 is not worth the churn, the two systems share only `grant_rv`. Deciding that is D-minor 3.

What this buys:
- Launch grants appear in OES grant events.
- An agent launched under a launch grant can be the holder of derived generic grants, through `GB_LAUNCH`.
- One revocation path.

### 5.3 Transfer and travel: the model

**The principal.** An agent is a **logical principal**: a session that has sub-agents, several processes, perhaps other machines. It is not one process.

The kernel sees processes. It groups them by facts:
- one process (`GB_PROCESS`);
- one exec image and its forks (`GB_IMAGE`);
- one launch: every exec of the pinned images under one launch grant (`GB_LAUNCH`);
- one jail or rdom (`GB_JAIL`, `GB_RDOM`);
- one coalition (`GB_COALITION`);
- one signed program (`GB_DIGEST`, `GB_SIGNER`).

The minter picks the widest grouping that is still one principal on this host. The default for an agent session is `GB_LAUNCH | GB_RDOM`, with `GB_F_UNTAINTED`.

**Holder and subject** (principle 0).
- The **holder** is who may operate the descriptor. The **subject** is the attested workload the authority is for.
- For an unmodified agent, the holder is its supervisor or the gateway, and the subject is the agent's launch.
- Uses check the holder against the caller. Presentations check the subject against the peer of `gps_subject_fd`, which the kernel attests.
- A grant whose subject mask is 0 is for its holder itself. That is the case for cooperating services.

**Local rule: a grant moves only by derivation.**
- By default a grant descriptor is installed `CAP_XFER_NONE`, `CAP_CLOEXEC_LOCKED` and `CAP_CLOFORK_LOCKED`.
- A sub-agent does not get its parent's grant. The parent **derives** a narrower child bound to the sub-agent's attestation. The parent knows that attestation from the sub-agent's channel stamp, or from the process descriptor it launched it with.
- Each derived child is installed with a **delivery** state: exactly one transfer is allowed (`CAP_XFER_ONCE`), and the kernel accepts it only at a receiver whose credential facts match the child's holder binding. The check runs at install in the receiver's context, as a new receive-side admit in the channel, unix-socket and `pddupfd` install paths.
- After delivery the receiver's entry is `CAP_XFER_NONE`. A grant sent to the wrong process is refused at receive with `EPERM`, and it is not consumed (the sender keeps it).

**Explicit flags** (`gsp_flags`). Each one loosens a default and is recorded in `grant_info`.

| Flag | Effect | Invariant |
|---|---|---|
| `GF_INHERIT_FORK` | install with `CAP_CLOFORK_UNLOCKED` | children still pass the holder check at use. With `GB_PROCESS` a fork cannot use it, so the flag is refused (`EINVAL`). |
| `GF_SURVIVE_EXEC` | install with `CAP_CLOEXEC_UNLOCKED` | the new image must still match the binding. With `GB_IMAGE` or `GB_PROCESS` (an exec changes the execgen) it is refused (`EINVAL`). |
| `GF_TRANSFER` | after delivery, the entry is `CAP_XFER_UNLIMITED` instead of `NONE` | **every** receiver must match the holder binding. This lets a grant move within one principal (between processes of one launch), never out of it. |
| `GF_BEARER` | no holder binding (`holder.gb_mask == 0`) | allowed only if the realm has `GRF_ALLOW_BEARER`. Children of a bearer grant must be bearer or bound. Recorded as such in events. |

A child's flags are a subset of its parent's. A child of a non-`GF_TRANSFER` grant cannot be `GF_TRANSFER`.

**Presentation is not transfer.** A server gets a **presentation** (5.5), never the grant itself.

**Across machines: portable form, and which copy is authoritative.**
- The kernel grant is **host-local**. Its descriptor never leaves the host.
- To cross a machine boundary, an adapter (agentidpd or agent-pep) **mints a signed portable form** from the kernel grant:
  - a JWT whose `gnt` claim (identity-design DESIGN.md 1.3) adds `kgid` (the kernel grant id), the `boot` id, and the `5bsd.grant/1` record id and digest;
  - signed with a crypto descriptor;
  - its `exp` is at most min(the kernel grant's `not_after`, now + 300 s);
  - its scope is the kernel grant's scope.
- The adapter does this only on a presentation from the holder, so the portable form inherits the holder check.
- The receiving machine's adapter checks the signature, the feed and Cedar. It then mints **its own** kernel grant in a local realm:
  - same record reference;
  - `not_after` at most the token's `exp`;
  - holder bound to the local attested receiver.

**Authority** (D12):
- The `5bsd.grant/1` record in agentidpd (FoundationDB later) is **authoritative for the logical principal**: its existence, its scope and its revocation.
- Each kernel grant is the **local enforcement projection** of that record. It is authoritative only for "is this usable on this host now".
- Revocation is monotone: any layer may revoke, and no layer may un-revoke. A kernel grant that was revoked locally stays revoked even if the record says active. The adapter then marks the record revoked with cause `kernel:<reason>`.

**How revocation reaches remote copies:**
- The feed (CONTRACTS.md 5, item kind `grant`, D8 of the identity design) carries the record id.
- On every host, the local adapter calls `grant_revoke_ref(realm, record_id)`, which revokes every kernel grant in that realm carrying that record id, and all their descendants.
- Staleness is bounded by:
  - feed latency, about 7 s;
  - 30 s after which a host cut off from the feed refuses everything;
  - token `exp`, at most 300 s.
- The kernel adds no cross-host protocol.

### 5.4 The policy split: scope versus policy reference

The kernel must not carry policy. A grant still has to be tied to rich policy. The split:

| Part | Who interprets it | Kernel check | Size |
|---|---|---|---|
| `grant_scope.gs_resource` | userland meaning, kernel narrowing | child resource = parent resource, or parent + `/` + more (segment-aware prefix). The empty string at the root means "any". | ≤ 256 bytes, no NUL inside |
| `grant_scope.gs_actions` | userland meaning, kernel subset check | the child's set is a subset of the parent's. A verify needs `action ∈ set`. | ≤ 16 names × 32 bytes, sorted, unique, `[A-Za-z0-9:._-]` |
| time, uses, holder, constraint, depth | kernel | full | fixed |
| `grant_policy_ref.gp_record_id` | userland: the `5bsd.grant/1` id (ULID text) | none; carried and reported | 32 bytes |
| `gp_record_digest` | userland: SHA-256 of the canonical record | none | 32 |
| `gp_policy_digest`, `gp_policy_version` | userland: the policy set the decision was made under | none | 32 + 8 |
| `gp_annot` | userland: anything else, opaque | none; immutable for that grant | ≤ 256 |

Each grant has its own policy reference. The deriver sets it, since a child is a new record. `grant_info` also reports the **root's** record digest, so a verifier can follow the chain to its first hop without trusting the deriver.

**What agent-pep and Cedar do with it.**
1. Verify the presentation. That covers time, revocation, narrowing, holder and the action or resource match.
2. Fetch the record by `gp_record_id` from agentidpd, or use the cached copy.
3. Check that the SHA-256 of the record equals `gp_record_digest`.
4. Evaluate Cedar with the whole chain (identity-design section 4), the time windows and the budgets.
5. Refuse if `gp_policy_version` is older than the minimum the tenant allows.

The kernel's answer is necessary, never sufficient.

```c
#define GRANT_RESOURCE_MAX 256
#define GRANT_ACTIONS_MAX  16
#define GRANT_ACTION_LEN   32
#define GRANT_ANNOT_MAX    256
#define GRANT_DEPTH_MAX    8

struct grant_scope {
	uint32_t gs_nactions;
	uint32_t gs_resource_len;
	char     gs_resource[GRANT_RESOURCE_MAX];
	char     gs_actions[GRANT_ACTIONS_MAX][GRANT_ACTION_LEN]; /* NUL-padded */
};
_Static_assert(sizeof(struct grant_scope) == 776, "grant_scope ABI");

struct grant_policy_ref {
	uint8_t  gp_record_id[32];
	uint8_t  gp_record_digest[32];
	uint8_t  gp_policy_digest[32];
	uint64_t gp_policy_version;
	uint32_t gp_annot_len;
	uint32_t gp_pad;                 /* zero */
	uint8_t  gp_annot[GRANT_ANNOT_MAX];
};
_Static_assert(sizeof(struct grant_policy_ref) == 368, "grant_policy_ref ABI");
```

### 5.5 API

New system calls, all `CAPENABLED`, numbered in the 5BSD range after 1042 (kern/syscalls.master:3579-3604):

```c
#define GB_PROCESS   0x0001  /* gb_uniqueid (+ execgen at bind time) */
#define GB_IMAGE     0x0002  /* gb_imageid */
#define GB_LAUNCH    0x0004  /* gb_launch_issuer, gb_launch_grant; launch state VALID */
#define GB_DIGEST    0x0008  /* gb_image_digest; image signed */
#define GB_SIGNER    0x0010  /* gb_signer; image signed */
#define GB_JAIL      0x0020  /* gb_jail_serial */
#define GB_RDOM      0x0040  /* gb_rdom_id */
#define GB_COALITION 0x0080  /* gb_coalition */
#define GB_LABEL     0x0100  /* gb_label_digest */
#define GB_F_UNTAINTED 0x1   /* no WA_T_DEBUGGED|KTRACED|SUPERVISED|UNSIGNED_XMAP */

struct grant_bind {
	uint32_t gb_mask;
	uint32_t gb_flags;
	uint64_t gb_uniqueid, gb_imageid;
	uint64_t gb_launch_issuer, gb_launch_grant;
	uint64_t gb_jail_serial, gb_rdom_id, gb_coalition;
	uint8_t  gb_image_digest[32], gb_signer[32], gb_label_digest[32];
};
_Static_assert(sizeof(struct grant_bind) == 160, "grant_bind ABI");

#define GT_WALL 0x1  /* gt_* are CLOCK_REALTIME ns; else ns relative to now */
struct grant_time {
	uint32_t gt_flags, gt_pad;
	int64_t  gt_not_before;   /* 0: now (relative) */
	int64_t  gt_not_after;    /* 0: inherit parent's; at a root, the realm's max TTL */
};
_Static_assert(sizeof(struct grant_time) == 24, "grant_time ABI");

#define GRANT_K_OPAQUE 1
#define GRANT_K_OBJECT 2
#define GRANT_K_EXEC   3   /* only via auth_grant(2) */
#define GRANT_SPEC_VERSION 1

struct grant_spec {
	uint32_t gsp_version, gsp_size;
	uint32_t gsp_kind, gsp_flags;       /* GF_* */
	uint32_t gsp_max_depth;             /* ≤ parent's − 1; root ≤ realm's */
	uint32_t gsp_max_uses;              /* 0: unlimited (bounded by ancestors) */
	uint32_t gsp_pad0[2];
	uint64_t gsp_cap_rights[2];         /* OBJECT: cap_rights_t v0 words */
	struct grant_time gsp_time;
	struct grant_bind gsp_holder;       /* who may operate the descriptor (supervisor, gateway or the workload) */
	struct grant_bind gsp_subject;      /* on whose behalf: the attested agent; mask 0 = same as holder */
	struct grant_bind gsp_constraint;   /* every descendant holder and subject must satisfy */
	struct grant_scope gsp_scope;       /* OPAQUE */
	struct grant_policy_ref gsp_pref;
	uint64_t gsp_reserved[4];
};
_Static_assert(sizeof(struct grant_spec) == 1728, "grant_spec ABI");

struct grant_realm_spec {
	uint32_t grs_version, grs_size;
	uint32_t grs_flags;                 /* GRF_ALLOW_BEARER */
	uint32_t grs_max_depth;             /* ≤ GRANT_DEPTH_MAX */
	uint64_t grs_max_grants;            /* ≤ kern.grant.realm_max */
	int64_t  grs_max_ttl_ns;            /* cap on every root's not_after */
	uint64_t grs_reserved[4];
};
_Static_assert(sizeof(struct grant_realm_spec) == 64, "grant_realm_spec ABI");

int grant_realm(const struct grant_realm_spec *spec, int flags);         /* → realm fd */
int grant_mint(int fd, const struct grant_spec *spec, int flags);        /* fd: realm (OPAQUE) or kernel object (OBJECT) → grant fd */
int grant_derive(int grantfd, const struct grant_spec *spec, int flags); /* → child fd, delivery state */
int grant_open(int grantfd, const uint64_t rights[2], int flags);       /* OBJECT → leased fd of the object */
int grant_present(int grantfd, const struct grant_present_spec *ps, int flags); /* → presentation fd */
int grant_verify(int presfd, int realmfd, const struct grant_verify_req *req,
                 struct grant_verify_out *out);
int grant_revoke(int fd, uint64_t id, int how, int reason);
    /* how: GRV_SELF (fd = grant: it and descendants); GRV_ID (fd = realm, id);
     *      GRV_REF  (fd = realm, id ignored: grant_revoke_ref via the record id
     *               in a struct passed by grant_revoke_ref(3) → GRV_REF variant) */
int grant_revoke_ref(int realmfd, const uint8_t record_id[32], int reason);
int grant_info(int fd, struct grant_info *out, uint32_t size);           /* grant or presentation */
```

`grant_info` (fixed, 1888 bytes):

```c
struct grant_info {
	uint32_t gi_version, gi_size;
	uint32_t gi_kind, gi_state;        /* GS_PENDING, GS_ACTIVE, GS_REVOKED, GS_EXPIRED, GS_EXHAUSTED */
	uint32_t gi_depth, gi_max_depth;
	uint32_t gi_revoke_reason, gi_obj_type;  /* GRANT_RV_*, DTYPE_* */
	uint64_t gi_id, gi_parent_id, gi_root_id, gi_realm_id;
	uint64_t gi_uses_left, gi_uses_done;
	int64_t  gi_nbf_mono, gi_naf_mono;  /* CLOCK_MONOTONIC ns (+ suspend offset) */
	int64_t  gi_nbf_wall, gi_naf_wall;  /* converted at the call; advisory */
	uint64_t gi_cap_rights[2];
	uint8_t  gi_boot_id[16];
	struct grant_bind gi_holder, gi_subject, gi_constraint;
	struct grant_scope gi_scope;
	struct grant_policy_ref gi_pref;
	uint8_t  gi_root_record_digest[32];
	uint8_t  gi_minter_digest[32];
	uint64_t gi_minter_uniqueid, gi_deriver_uniqueid;
	uint32_t gi_flags, gi_xfer;         /* GF_*, CAP_XFER_* of this entry */
	uint64_t gi_reserved[4];
};
_Static_assert(sizeof(struct grant_info) == 1888, "grant_info ABI");
```

**Presentation.**

```c
#define GP_ONCE       0x1  /* the first successful verify consumes the presentation */
#define GP_CONSUME    0x2  /* a successful verify consumes one grant use */
struct grant_present_spec {
	uint32_t gps_version, gps_size;
	uint32_t gps_flags;
	uint32_t gps_ttl_ms;               /* ≤ 60000; also ≤ grant's remaining life */
	uint64_t gps_audience_realm;       /* realm id the verifier must hold */
	uint32_t gps_resource_len, gps_pad;
	char     gps_action[GRANT_ACTION_LEN];     /* "" = any in scope */
	char     gps_resource[GRANT_RESOURCE_MAX]; /* "" = scope's; else narrower */
	uint64_t gps_nonce;                /* echoed; verifier compares */
	int32_t  gps_subject_fd;           /* -1: the caller is the subject; else a connected unix
	                                      socket or channel end whose PEER is the subject (the
	                                      agent). The kernel reads the peer attestation
	                                      (LOCAL_PEERATTEST / CHAN_CTL_PEER_ATTEST) and checks
	                                      it against gsp_subject. The agent does nothing. */
	uint32_t gps_pad1;
	uint64_t gps_reserved;
};
_Static_assert(sizeof(struct grant_present_spec) == 344, "present ABI");

struct grant_verify_req {
	uint32_t gvr_version, gvr_size;
	uint32_t gvr_flags;                /* GVR_EXPECT_NONCE */
	uint32_t gvr_resource_len;
	char     gvr_action[GRANT_ACTION_LEN];
	char     gvr_resource[GRANT_RESOURCE_MAX];
	uint64_t gvr_nonce;
	uint64_t gvr_reserved[2];
};
_Static_assert(sizeof(struct grant_verify_req) == 328, "verify req ABI");

struct grant_verify_out {
	struct grant_info gvo_grant;       /* the presented grant (not its object) */
	struct wl_attest  gvo_presenter;   /* holder (supervisor, gateway or workload), at grant_present */
	struct wl_attest  gvo_subject;     /* the agent, read by the kernel from gps_subject_fd's peer */
	uint64_t          gvo_nonce;
	uint64_t          gvo_reserved;
};
_Static_assert(sizeof(struct grant_verify_out) == 2768, "verify out ABI");
```

What `grant_present` does:
- It checks the caller against the holder binding, the time, revocation and that the action and resource lie within scope.
- It snapshots the caller's attestation into the presentation, so the presenter is proven by the kernel.
- It installs the presentation `CAP_XFER_ONCE` and close-on-exec.

What `grant_verify` does:
- It checks the presentation is live, unexpired and not consumed.
- It checks `realmfd` is the audience realm, the root realm of the grant, or an ancestor realm.
- It checks the grant chain is not revoked, the time, and the action and resource.
- It checks the nonce if one is asked for.
- With `GP_CONSUME` it consumes a use.

The library `libgrant` then compares `gvo_presenter` with the stamp of the message that carried the presentation. The holder that made it must be the one that is asking. That is defense in depth: the kernel has already checked the holder at `grant_present`.

**Capsicum rights** (new, taken downward from bit 42 of index 1, capsicum.h:343-399):

| Right | Bit | Allows |
|---|---|---|
| `CAP_GRANT_MINT` | `0x0000040000000000` | `grant_mint` on a realm |
| `CAP_GRANT_DERIVE` | `0x0000020000000000` | `grant_derive` |
| `CAP_GRANT_USE` | `0x0000010000000000` | `grant_open`, `grant_present`, `grant_verify` (on the realm fd) |
| `CAP_GRANT_REVOKE` | `0x0000008000000000` | `grant_revoke` on a grant or a realm |
| `CAP_FSTAT` (existing) | — | `grant_info`, as `auth_grant_info` uses it (mac_capability_authority.c:1981) |
| `CAP_EVENT` (existing) | — | kqueue |

`CAP_ALL1` grows to include these bits.

**Errors** (they match cryptodesc and ifnet so that libraries map them once):

| Condition | errno | Precedent |
|---|---|---|
| not a descriptor of the expected type | `EINVAL` | `get_object`, mac_capability_authority.c:1357-1375 |
| descriptor lacks the Capsicum right | `ENOTCAPABLE` | fget |
| grant or ancestor revoked; realm closed | `EACCES` | cryptodev.c:331-333 |
| outside not-before or not-after | `ESTALE` (`gi_state` says which) | cryptodev.c:341-347 |
| uses exhausted, in self or any ancestor | `EDQUOT` | new |
| caller does not match the holder binding or the constraint, or is tainted while `GB_F_UNTAINTED` | `EPERM` | cryptodev.c:348 (`EPERM` for missing rights) |
| child wider than parent (rights, actions, resource, time, flags, constraint) | `ENOTCAPABLE` | net/if_desc.c:1230-1233 |
| depth over the limit | `EMLINK` | new |
| realm or global grant limit | `ENOSPC` | `grant_register`, mac_capability_authority.c:1543-1544 |
| identity space exhausted | `EOVERFLOW` | 1673-1676 |
| presentation already used, or wrong audience realm | `EACCES` | — |
| nonce mismatch | `EAUTH` | — |
| malformed spec (version, size, reserved not zero, unsorted actions, bad characters, `GF_*` combination) | `EINVAL` | `grant_spec_check` |

### 5.6 Lifecycle and invariants

**Mint (root).**
- The caller holds the realm with `CAP_GRANT_MINT`.
- `depth = 1`. `max_depth` ≤ the realm's.
- `not_after` ≤ now + the realm's `max_ttl`.
- The minter's attestation digest and uniqueid are recorded.
- The kernel object grant, `grant_mint(objfd, OBJECT)`, needs no realm. The caller can already pass the fd, so a grant over it adds no authority. It lives in an implicit per-process **object realm** that is revoked when the minting process exits, unless `GF_DETACH` is given and the caller holds a realm.
  - **Rule:** rights ⊆ the rights on the caller's fd entry.
  - **Rule:** the object must be `DFLAG_PASSABLE` and its entry must not be `CAP_XFER_NONE`. A grant cannot launder a non-transferable descriptor.

**Derive.** The caller matches the parent's holder binding and holds `CAP_GRANT_DERIVE`. These invariants are checked and each has a negative test (section 12):
1. child rights ⊆ parent rights (OBJECT); actions ⊆; resource narrower or equal;
2. `nbf_child` ≥ `nbf_parent`, and `naf_child` ≤ `naf_parent`;
3. `max_uses_child` ≤ the parent's remaining uses, and uses are **shared**: each use decrements the grant and every ancestor with a finite count, so descendants together never exceed an ancestor;
4. `depth_child = depth_parent + 1` ≤ min(every `max_depth` on the chain);
5. `flags_child` ⊆ `flags_parent`;
6. the child holder satisfies **every** constraint on the chain, and `constraint_child` ⊇ `constraint_parent` (fields may be added, never removed or changed);
7. the realm is inherited;
8. the parent must be `GS_ACTIVE` or `GS_PENDING`. Deriving from revoked, expired or exhausted grants is refused.

**Use.**
- `grant_open`, `grant_present` and `grant_verify` (with `GP_CONSUME`) check revocation, time, uses and the holder, in that order, and atomically decrement uses.
- `auth_install` is the use of a `GRANT_K_EXEC`.

**Revoke.** Who may revoke:
- the realm holder (`GRV_ID`, `GRV_REF`);
- the holder of any ancestor descriptor that has `CAP_GRANT_REVOKE` (`GRV_SELF` on the ancestor revokes it and its subtree; on a child descriptor the parent's holder has, it revokes that child);
- the holder itself (giving the grant up).

The flag is set once (`atomic_cmpset`), and the reason is recorded: `GRANT_RV_EXPLICIT`, `ANCESTOR`, `REALM`, `MINTER_EXIT`, `RECORD`.

**Expire and exhaust.** These are states, not revocation. Descendants are unusable by the time and use checks.

**Close.** Closing a grant descriptor does not revoke it. Other holders and children are unaffected, as for launch grants today. Closing the last realm descriptor revokes everything, which is the issuer rule (mac_capability_authority.c:1282-1290).

### 5.7 Time semantics

- **Clock.** All bounds are kept in **grant clock** nanoseconds (section 4.4). That is monotonic uptime plus a suspend offset that only grows.
- **Mint input.**
  - Relative ns (the default) is added to now.
  - With `GT_WALL`, `CLOCK_REALTIME` ns are converted once at the call: mono = wall − (realtime_now − grantclock_now). After that, `settimeofday`, ntpd steps and `adjtime` have **no effect**.
- **Reporting.** `grant_info` reports monotonic bounds, and wall bounds converted at the time of the call. Wall values are advisory.
- **Suspend and resume.**
  - Whether `sbinuptime` advances across S3 is **not checked** [I].
  - At `power_resume`, the kernel adds max(0, Δwall − Δuptime) to the offset, re-arms the per-realm timers, and expires every grant whose `naf` has passed, with events.
  - A host that wakes with a wrong RTC can expire grants early. It cannot extend them (D10).
- **Enforcement.**
  - Lazy, at every use (one clock read).
  - Eager: one timer per realm, armed for the earliest `naf` among grants that have knotes or leases. It raises `NOTE_GRANT_EXPIRE`, the OES expire event, and flips the lease state so that `fget` needs no clock read.
  - `NOTE_GRANT_ACTIVE` fires at `nbf` for subscribed grants.

### 5.8 Kernel-object rights and leases

`grant_open(grantfd, rights, flags)` installs the held `struct file` into the caller's table:
- `fde_caps` = rights ∩ the grant's rights;
- transfer state from the grant's flags;
- `fc_lease` = a reference to the grant's `grant_rv`, plus the deadline, plus an optional binding check (`GL_BIND`).

**Changes in fget.** `fget_unlocked` and `fget_cap`, after the rights check, test `fc_lease`:
- if the lease is revoked, or the chain walk finds a revoked ancestor, the result is `EACCES`;
- if the lease is expired, the result is `ESTALE`. The expiry flag is set by the realm timer, so there is no clock read here.

This costs one pointer test for every descriptor without a lease. That is D4.

**Transfer and dup.** `filecaps_copy` carries `fc_lease`, with a reference taken. A materialized descriptor keeps its lease wherever it goes, and the receive-side holder check applies when `GL_BIND` is set.

**What revocation does not stop.** It stops new operations through `fget`. It does not stop:
- operations already in progress;
- existing `mmap` mappings;
- knotes already registered.

So:
- `grant_open` refuses `CAP_MMAP*` rights unless the grant has `GF_MAPPABLE`;
- types with their own revocation are also revoked eagerly: channel ends get `CHAN_S_REVOKED` (channel.h:142), and crypto descriptors get `cryptodesc_revoke` through a clone (section 6.4).

**Object types and how each is materialized:**

| Object | Materialized as | Notes |
|---|---|---|
| vnode (file, directory) | the same `struct file` with a lease. Directories carry `CAP_LOOKUP` and the beneath semantics of the entry. | `O_PATH` entries keep their flags |
| channel connector or listener | the same file. Each `chan_connect` makes a fresh end that inherits the lease. | end revoked eagerly |
| ifnet | `ifnet_derive`-style fresh descriptor (if_desc.c:1205-1260) with rights ∩ | — |
| vnet, jail descriptor | the same file with a lease | — |
| rdom | the same file. `RDOM_OPEN` children inherit the lease. | — |
| crypto descriptor | a clone (6.4) with crypto rights ∩ | eager revoke through the clone link |

Use counts on object grants count `grant_open` calls, not reads or writes.

### 5.9 kqueue

New `EVFILT_GRANT (-18)`. `EVFILT_SYSCOUNT` becomes 18 (sys/sys/event.h:36-53).

| Note | Meaning |
|---|---|
| `NOTE_GRANT_REVOKE` 0x01 | revoked (self or ancestor). Terminal. |
| `NOTE_GRANT_EXPIRE` 0x02 | `naf` reached. Terminal. |
| `NOTE_GRANT_EXHAUST` 0x04 | uses reached 0. Terminal. |
| `NOTE_GRANT_ACTIVE` 0x08 | `nbf` reached |
| `NOTE_GRANT_DERIVE` 0x10 | a child was derived from this grant |
| `NOTE_GRANT_USE` 0x20 | used (opt-in; rate-limited by `EV_CLEAR`) |

- Terminal notes set `EV_EOF | EV_ONESHOT`, as `cryptodesc_kqevent` does (cryptodev.c:296-299).
- `data` = uses left. `ext[0]` = grant id. `ext[1]` = `naf` in CLOCK_MONOTONIC ns. `ext[2]` = revoke reason.
- On a realm descriptor, the notes report any grant in the realm, with `ext[0]` set to its id.

The number −18 may collide with a future upstream filter (D5). The alternative is to put grants on a generic `EVFILT_CAPOBJ` that cryptodesc could also move to later.

### 5.10 OES events

New NOTIFY events, appended to `OES_NOTIFY_EVENT_LIST` (security/oes/oes_event_table.h), with names in `OES_NOTIFY_EVENT_NAME_LIST`:

| Event | Code | Context |
|---|---|---|
| `OES_EVENT_NOTIFY_GRANT_MINT` | 0x104D | syscall, sleepable |
| `OES_EVENT_NOTIFY_GRANT_DERIVE` | 0x104E | syscall |
| `OES_EVENT_NOTIFY_GRANT_PRESENT` | 0x104F | syscall |
| `OES_EVENT_NOTIFY_GRANT_VERIFY` | 0x1050 | syscall, carries the result |
| `OES_EVENT_NOTIFY_GRANT_USE` | 0x1051 | syscall (`grant_open`, `auth_install`) |
| `OES_EVENT_NOTIFY_GRANT_REVOKE` | 0x1052 | syscall for the target. One event per descendant, on the deferred queue (oes_dev.c:145-196). |
| `OES_EVENT_NOTIFY_GRANT_EXPIRE` | 0x1053 | timer, deferred |

Event data:

```c
typedef struct {
	uint64_t eg_id, eg_parent_id, eg_root_id, eg_realm_id;
	uint32_t eg_kind, eg_depth, eg_flags, eg_reason;   /* reason: GRANT_RV_* or errno for VERIFY */
	uint64_t eg_uses_left;
	int64_t  eg_naf_mono;
	uint32_t eg_holder_mask, eg_obj_type;
	uint64_t eg_holder_launch, eg_holder_uniqueid;
	uint8_t  eg_record_id[32];
	uint32_t eg_resource_off, eg_action_off;           /* string table */
} oes_event_grant_t;
```

`_Static_assert(sizeof(oes_event_grant_t) <= sizeof(((oes_message_t *)0)->em_event_data))`, so the union does not grow. The actor is `em_process`, as usual.

An AUTH form of DERIVE (`OES_EVENT_AUTH_GRANT_DERIVE`) would let a supervisor veto delegation. It is not proposed for v1 (D11).

### 5.11 Fork, exec, jail, vnet, rdom

- **fork:** grant entries are close-on-fork unless `GF_INHERIT_FORK`. Leases follow the entry states.
- **exec:** close-on-exec locked unless `GF_SURVIVE_EXEC`.
- **jail:**
  - Realms and grants are not prison-scoped objects. A descriptor is the authority.
  - `grant_info` filters the minter fields when the minter is not visible.
  - `GB_JAIL` and the constraint give prison scoping when wanted.
  - A process that changes prison gets a new jail serial, so `GB_JAIL` bindings stop matching.
- **vnet, rdom:** ifnet, vnet and rdom objects can be granted (5.8). rdom ids can be bound or constrained.

### 5.12 Limits and accounting

- Per realm: `grs_max_grants`, capped by `kern.grant.realm_max` (default 65536).
- Global: `kern.grant.max` (default 1,048,576).
- About 1.6 KB per grant. Memory is charged to the minter's rdom through `rdom_charge_reserve` (rdom.h:313-317) when one is bound [I].
- A new rctl resource `RACCT_NGRANT` per uid or jail is D-minor 4.
- Depth is at most 8. Children lists are walked under the realm `sx`, for notification only.
- Presentations: at most 64 live per grant (`ENOSPC`).

### 5.13 What is generalized and what is new

| Existing | Becomes |
|---|---|
| `cap_authority_revocation` (2 levels) | `grant_rv` (N levels). Launch authority keeps using it with depth 2 (issuer, grant). |
| issuer | system realm |
| `fdinstall_prop` install states | the grant's default states and flags |
| `fdxfer_source_locked` `admit` callback (kern_descrip.c:4217-4221, 4259-4265) | the delivery admit (holder check), plus a new receive-side admit in `unp_externalize` and `chan_deliver_commit` |
| `EVFILT_CRYPTODESC` style | `EVFILT_GRANT` |
| `ifnet_derive` narrowing | the derivation rules |
| new | `kgrant`, realm, presentation, `fc_lease`, the grant clock, the OES grant events |

---

## 6. Primitive 3: finishing crypto descriptors

### 6.1 Monotonic expiry and revocation links (fixes)

- `cd_expires` is enforced in grant-clock ns (`cd_expires_mono`). Today it is wall `time_second` (cryptodev.c:209, 243, 342, 810).
- `cryptodesc_info.cd_expires` stays "absolute epoch seconds" for the ABI, computed at the call.
- `struct cryptodesc` gains `cd_parent_rv`: a revocation node shared down derive and clone chains. `cryptodesc_check_rights` (325-350) walks it. Revoking a parent then revokes children made by derive (1290-1396), clone and exchange.

### 6.2 ECDSA P-256 keys

```c
#define CRYPTODESC_KEY_P256          3
#define CRYPTODESC_RIGHT_SIGN_DIGEST 0x00000080U /* sign a caller-given digest */
#define CRYPTODESC_RIGHT_EXCHANGE_SESSION 0x00000100U /* exchange into a session only */
#define CRYPTODESC_SIG_RAW  1   /* r||s, each 32 bytes big-endian (IEEE P1363) */
#define CRYPTODESC_SIG_DER  2   /* ASN.1 DER ECDSA-Sig-Value (what Go crypto.Signer returns) */
#define CRYPTODESC_PUBLIC_MAX 65 /* uncompressed SEC1 point */

struct cryptodesc_key_create2 {
	uint32_t cd_version, cd_size;
	uint32_t cd_type;            /* X25519, ED25519, P256 */
	uint32_t cd_rights;
	uint32_t cd_ttl;             /* seconds, grant clock */
	uint32_t cd_flags;           /* zero */
	uint32_t cd_public_len;      /* out */
	int32_t  cd_fd;              /* out */
	uint8_t  cd_public[CRYPTODESC_PUBLIC_MAX];  /* out, SEC1 uncompressed for P-256 */
	uint8_t  cd_pad[7];
	uint64_t cd_reserved[2];
};
_Static_assert(sizeof(struct cryptodesc_key_create2) == 120, "key_create2 ABI");

struct cryptodesc_sign2 {
	uint32_t cd_version, cd_size;
	uint32_t cd_flags;           /* CRYPTODESC_SIGN_DIGEST: data is a 32-byte SHA-256 digest */
	uint32_t cd_format;          /* CRYPTODESC_SIG_RAW / _DER; Ed25519: RAW only */
	uint64_t cd_data;            /* user address */
	uint64_t cd_data_len;        /* ≤ 1 MiB (message) or == 32 (digest) */
	uint64_t cd_sig;             /* user address */
	uint64_t cd_sig_len;         /* in: capacity; out: length (DER ≤ 72) */
	uint64_t cd_reserved[2];
};
_Static_assert(sizeof(struct cryptodesc_sign2) == 64, "sign2 ABI");
/* verify2: same layout, cd_sig input. */

#define CIOCGCRYPTOKEYDESC2  _IOWR('c', 129, struct cryptodesc_key_create2)
#define CIOCCRYPTOSIGN2      _IOWR('c', 130, struct cryptodesc_sign2)
#define CIOCCRYPTOVERIFY2    _IOWR('c', 131, struct cryptodesc_sign2)
```

**Rights.**
- `SIGN` means sign a message. The kernel hashes it with SHA-256 for P-256, so what was signed can be audited.
- `SIGN_DIGEST` is separate (the open point raised in ~/5bsd-opencrypto-workload.md item 1). SPIRE and Envoy need it. BSDCrypto grants it only on request.

**Nonces.** RFC 6979 deterministic k, with added randomness ("hedged", as in draft-irtf-cfrg-det-sigs-with-noise). If the RNG is not seeded, the call returns `EAGAIN` rather than signing with a predictable k (D8).

**Code source.** Either `crypto/libecc` (present in the tree, used by userland pkg) or OpenSSL's `ecp_nistz256` (sys/crypto/openssl/amd64/ecp_nistz256-x86_64.S, amd64 only). Licence, constant-time behaviour and kernel stack use are **not checked** for either. That is D8.

**Old ioctls.** `CIOCGCRYPTOKEYDESC`, `CIOCCRYPTOSIGN` and `CIOCCRYPTOVERIFY` stay. They refuse `P256` with `EINVAL`.

### 6.3 Exchange into a session

```c
struct cryptodesc_exchange {
	uint32_t cd_version, cd_size;
	uint32_t cd_flags;           /* CRYPTODESC_XCHG_BIND_KEYS (default required) */
	uint32_t cd_kdf;             /* CRYPTODESC_HKDF_SHA256 / _SHA512 */
	uint8_t  cd_peer[CRYPTODESC_PUBLIC_MAX];
	uint8_t  cd_pad[3];
	uint32_t cd_peer_len;        /* 32 (X25519) or 65 (P-256) */
	uint32_t cd_salt_len, cd_info_len;   /* ≤ 256 each */
	uint8_t  cd_salt[256];
	uint8_t  cd_info[256];
	uint32_t cd_cipher, cd_mac;          /* CRYPTO_* as session2_op */
	uint32_t cd_keylen, cd_mackeylen;    /* ≤ 128 */
	uint32_t cd_rights;                  /* ⊆ CRYPTODESC_RIGHT_SESSION */
	uint32_t cd_ttl;                     /* capped by parent's expiry */
	int32_t  cd_fd;                      /* out: DTYPE_CRYPTO */
	int32_t  cd_crid;                    /* in: provider or -1; out: selected */
	uint64_t cd_reserved[2];
};
_Static_assert(sizeof(struct cryptodesc_exchange) == 640, "exchange ABI");
#define CIOCCRYPTOEXCHANGE _IOWR('c', 132, struct cryptodesc_exchange)
```

What it does:
1. It requires `EXCHANGE_SESSION` (or the legacy `EXCHANGE`).
2. It computes the shared secret in kernel memory.
3. With `BIND_KEYS` (the default, and refused only if explicitly cleared and allowed), it prepends `own_public || peer_public`, sorted, to `info`. This stops key-confusion between sessions.
4. It runs HKDF with the existing `cryptodesc_hkdf` (used at cryptodev.c:1359).
5. It creates the session with `cse_create_session`.
6. It installs the result with `cryptodesc_install`, passing the parent's expiry as `max_expires` and the parent's revocation node.
7. It `explicit_bzero`s the shared secret and the HKDF output, as derive does (1381-1394).
8. It refuses all-zero X25519 outputs. `curve25519` already returns false for these (1458) [V]. For P-256 it validates that the point is on the curve.

D9 asks whether the legacy `EXCHANGE` copy-out right stays.

### 6.4 Clone with fewer rights

```c
struct cryptodesc_clone {
	uint32_t cd_version, cd_size;
	uint32_t cd_rights;   /* ⊆ current */
	uint32_t cd_ttl;      /* ≤ remaining */
	int32_t  cd_fd;       /* out */
	uint32_t cd_flags;
	uint64_t cd_reserved[2];
};
_Static_assert(sizeof(struct cryptodesc_clone) == 40, "clone ABI");
#define CIOCCRYPTODESCCLONE _IOWR('c', 133, struct cryptodesc_clone)
```

A new `struct cryptodesc` that **shares** the key or session (refcounted) and has its own rights and expiry. It is linked to its parent's revocation.

The reason: `CIOCSCRYPTODESCRIGHTS` narrows the shared object. So today a supervisor cannot give a worker fewer rights without narrowing its own copy. Grants over crypto descriptors (5.8) use clone.

### 6.5 Events, kqueue, limits

- `EVFILT_CRYPTODESC` is unchanged. `NOTE_CRYPTODESC_REVOKE` now also fires on children when their parent is revoked.
- OES has no crypto events today. That is a gap I did not design, and it is listed in section 15.
- Per-owner limits as today (`cryptokey_max_owner_objects`, cryptodev.c:166-167). There is no limit on unnamed keys, which is D-minor 5.

---

## 7. End-to-end flows

These flows are illustrative. The names of the daemons come from identity-design DESIGN.md.

**Who calls what (principle 0).** "planner" and "coder" are unmodified agents. **Every grant call below is made by that agent's supervisor** (section 10A.4) or by the gateway, never by the agent.

How the pieces fit:
- **Holder and subject.** A grant's holder is the supervisor's launch, and its subject is the agent's launch (`gsp_subject`). The supervisor can therefore operate it only on behalf of that agent.
- **Presentation.** When the agent's MCP request leaves through the agent's connection to the gateway or MCP proxy, the proxy (the holder) calls `grant_present` with `gps_subject_fd` set to that connection. The kernel checks that the connection's peer really is the subject.
- **Files.** The agent only ever sees files in its view, served by the supervisor through dq. Each open is decided against the session's grants, and revoked grants make opens fail with `EACCES`.
- **What the agent learns.** Wherever a step says "the planner derives", read "the planner's supervisor derives, after agent-pep allowed the planner's request for a sub-agent". The agent itself learns only that a tool call worked or failed.

### 7.1 Launch and attested identity

1. switchboard (holding the issuer, which is the system realm) mints `LG_SINGLE_USE` for the `planner` bundle image. The image is signed by the tenant's key K.
2. The child does `auth_install`, then execs the pinned image.
3. At the exec commit:
   - `wl_image` = {digest D, signer K, policy P};
   - launch state VALID;
   - `p_attest_gen` advances.
4. The planner opens the SPIRE Workload API socket. The agent gets `LOCAL_PEERATTEST`, which holds D, K, jail serial S, rdom R, launch (I, G), and untainted.
5. The plugin checks the record with `wl_attest_check(LIVE)` and emits `kattest:signer:K`, `kattest:image-sha256:D` and `kattest:jail-serial:S`.
6. A registration entry `{signer K, jail-name tenant-a.s-7f3a}` matches. SPIRE issues `spiffe://acme/agent/planner/session/s-7f3a`.

### 7.2 Delegation by token exchange, which mints a kernel grant

1. The person's delegated token reaches agentidpd's RFC 8693 adapter. The core creates record g1: actions `tickets:read` and `tickets:comment`, resource `tickets/acme`, `not_after` 17:00.
2. agentidpd holds a dup of the **tickets realm** with `CAP_GRANT_MINT` and `CAP_GRANT_REVOKE`. The tickets MCP server created the realm at startup and handed it to agentidpd through switchboard (D7).
3. The planner's request arrived on a channel, so agentidpd has the planner's record from `CHAN_STAMP_ATTEST`.
4. agentidpd calls `grant_mint(realm, {OPAQUE, scope = (tickets/acme, [tickets:comment, tickets:read]), time = GT_WALL 17:00, holder = GB_LAUNCH(I, G) | GB_RDOM(R) + GB_F_UNTAINTED, constraint = GB_RDOM(R) | GB_SIGNER(K), max_depth 4, pref = {g1 id, digest, policy v12}})`.
5. It sends the descriptor to the planner on the channel. Delivery is accepted because the planner matches the binding.
6. The OES events are `GRANT_MINT` (actor agentidpd) and then, at delivery, nothing more. Delivery is not a use.

### 7.3 Narrower grant for a sub-agent

1. The planner launches the `coder` sub-agent through switchboard. The launch is new (I, G2), in the same rdom R, signed by K.
2. The planner receives coder's record on their channel.
3. The planner calls `grant_derive(g1fd, {scope = (tickets/acme/T-123, [tickets:read]), time naf = now + 30 min, holder = GB_LAUNCH(I, G2) | GB_RDOM(R), pref = {g2 id, digest, v12}})`.
4. The kernel checks:
   - the planner matches g1's holder;
   - the scope is narrower;
   - `naf` is at most 17:00;
   - the depth is 2 of 4;
   - G2 satisfies the constraint (rdom R, signer K).
5. The planner delivers g2 to coder. Events: `GRANT_DERIVE`, and `NOTE_GRANT_DERIVE` on g1.
6. agentidpd learns of g2 from OES (or from the planner's exchange call) and writes record g2 with g1 as its parent.

### 7.4 The MCP server checks the grant

1. coder calls `grant_present(g2fd, {audience = tickets realm id, action tickets:read, resource tickets/acme/T-123, nonce N, GP_ONCE | GP_CONSUME, ttl 5 s})`.
2. coder sends the presentation and the request to the tickets MCP server on a channel.
3. The server calls `grant_verify(presfd, realmfd, {action, resource, nonce N})`. The result is OK and includes `gvo_presenter`, coder's record.
4. `libgrant` checks that `gvo_presenter.wa_token.uniqueid` and the generation equal the uniqueid and generation in the message's `CHAN_STAMP_ATTEST`.
5. The server, or agent-pep in front of it, takes `gp_record_id` g2, checks the record digest and runs Cedar over the chain [g1, g2].
6. The server serves the request. Events: `GRANT_PRESENT` (coder), then `GRANT_VERIFY` (server, result 0).

### 7.5 Cascading revocation

1. Keycloak sends CAEP session-revoked for the person. agentidpd revokes g1 in its core, then calls `grant_revoke(realm, GRV_ID, id(g1), RECORD)`.
2. The kernel sets g1's revoked flag. Any use of g1, g2 or the presentations from now on fails the chain walk with `EACCES`.
3. Eagerly, under the realm lock, the kernel walks g1's subtree:
   - `NOTE_GRANT_REVOKE` to the planner's and coder's knotes and to the realm's knote (the MCP server);
   - one deferred OES `GRANT_REVOKE` per grant (reason `ANCESTOR` for g2);
   - leases flip, so leased descriptors return `EACCES`;
   - channel ends opened from granted connectors go to `CHAN_S_REVOKED`.
4. The feed carries `grant g1 revoked`. Other hosts run `grant_revoke_ref(realm, g1)`.

Every consumer sees it: the holders through kqueue, the server at its next verify and through the realm knote, auditors through OES, and remote hosts within the feed bound.

### 7.6 Timed expiry

- g2's `naf` arrives. Its realm timer is armed, because coder registered `EVFILT_GRANT`. The timer fires:
  - `NOTE_GRANT_EXPIRE` to coder;
  - the deferred OES `GRANT_EXPIRE`;
  - leases flip.
- A later `grant_present` returns `ESTALE`.
- Changing the clock forward or back by root does nothing (5.7).
- After a 2-hour suspend, resume adds 2 h to the offset and g2 expires at once.

### 7.7 What the OES attestor can and cannot know now (spire-oes DESIGN.md table 1)

| Gap noted there | With this design |
|---|---|
| executable hash not in the kernel | in the record for signed images. Unsigned images: file identity only, unless D3. |
| new image id assigned at commit, in no event | the record is built after commit. `wl_attest_check(LIVE)` binds it. |
| MAC label not in OES | label digest in the record |
| coalition and roles not stable across boots | the boot id is in the record. Selectors avoid per-boot ids. |
| peer of a unix socket has no audit token | `LOCAL_PEERATTEST` |

---

## 8. Compatibility

- **FreeBSD upstream.** Everything here is 5BSD-only:
  - the system calls are numbered in the 5BSD range (1000 and up, kern/syscalls.master:3570-3604);
  - the `DTYPE_*` values are in 5BSD's 128-and-up block (sys/sys/file.h:78-90);
  - the rights bits are taken downward from the top (capsicum.h:343-346), so upstream cannot collide;
  - the unix socket options use `LOCAL_VENDOR`;
  - `EVFILT_GRANT` sits after 5BSD's −16 and −17, which already risk collision (D5).
  - Upstream could plausibly take only `PDIOC`-style process identity and the prison serial; neither is proposed now.
- **Existing ABI unchanged:**
  - `auth_*(2)`, `launch_grant_spec` and `launch_grant_info`;
  - `chan_stamp` (a new flag selects the larger layout);
  - the mac_capability V1 to V4 receive calls;
  - cryptodesc v1 ioctls;
  - `LOCAL_PEERCRED`.
  - LA2 can later remove `cs_authority` users, but not its bytes, because the structure layout is ABI.
- **Linux ABI.** Linux processes get records (`wa_abi = 3`) and can be grant holders by binding. They get no new system calls. A Linux agent reaches grants through a native helper or agent-pep. `SO_PEERCRED` and pidfd behaviour are unchanged. I did not check whether the Linuxulator offers `SO_PEERPIDFD`.
- **32-bit.** Every new structure is fixed-width, without pointers, so freebsd32 needs no translation. Old cryptodesc structures keep their existing compat handling, which I did not check.
- **make and Bazel.** New kernel sources must be listed in both places:
  - `sys/conf/files`, as with kern/kern_audit_token.c at 3757 and kern/sys_channel.c at 3930;
  - `sys/kern/BUILD.bazel`, as at 557 and 564 and 990/1138.
  - System call stubs come from `syscalls.master`. lib/libsys/BUILD.bazel and syscall_policy.bzl consume it; whether Bazel regenerates `init_sysent.c` or checks it in was not checked.
  - The new man pages are wl_attest(2), grant(2), grant_realm(2), grant_present(2), grant_verify(2), EVFILT_GRANT in kqueue(2), crypto(4) additions, and an update to launch_authority(7).

---

## 9. Userland

- **libsys stubs.**
- **`libgrant`** (new, in base): the safe server path, `grant_verify_msg(presfd, realmfd, req, const struct chan_stamp_attest *)`; action and resource canonicalization; the text form of grant ids. It has a pkgconfig file and a man page.
- **Go and Rust bindings.** The K0 item of identity-design DESIGN.md 2.2 grows to cover `wl_attest`, `grant` and `cryptodesc` v2. The bindings use the system headers and copy no structs.
- **Adapters** (ports side; unchanged in role):
  - agentidpd mints and revokes kernel grants alongside its records;
  - agent-pep verifies presentations and runs Cedar;
  - credbrokerd treats a third-party credential as a grant check;
  - the SSF adapters map revocation to `grant_revoke_ref`.

---

## 10. Interaction with existing subsystems

- **mac_capability** keeps its bindings (`cap_authority_binding`, cap_authority.h:240-251). Later, a binding can name a grant instead of a launch grant (LA3).
- **dq.** An attached process is `WA_T_SUPERVISED`, and `GB_F_UNTAINTED` refuses it. That is right: the supervisor can swap its answers. A supervisor that wants its supervised agent to use grants must not set `GB_F_UNTAINTED`, and that choice is visible in events.
- **capprotect.** No change.
- **OES base exclusion.** Excluded processes still get records and can hold grants. OES grant events for them follow the existing exclusion rules (oes(4)).

---

## 10A. Authorization model at the system level

This section answers the owner's questions of 12-26. Its constraint is principle 0: the agent is an unmodified program and does not cooperate. Claims about existing code are cited. "Proposed" means new.

### 10A.1 Where authorization comes from, and whether it travels with identity

**Identity says who.**
- It is stable and attested by the kernel: the `wl_attest` record, and the SVID SPIRE issues from it.
- It is not claimed: the agent never states its own identity, and the kernel reads it off the agent's process and connections (section 4).

**Authorization says what that identity may do now.** It always comes from an **issuer**, and there are three kinds:

| Issuer | Example | How it reaches the system |
|---|---|---|
| a person who delegates | "act on my tickets until 17:00" | token exchange at agentidpd, giving record `5bsd.grant/1` and a kernel grant in the resource's realm (7.2) |
| the operator's policy | tenant profile: workspace X read-write, egress to the model API and the ticket MCP server only, no persistence, 2 CPU, 4 GB, $5/day | the agent supervisor applies it at launch, as kernel state (10A.4) |
| a parent agent narrowing its own grant | planner → coder: read one ticket for 30 min | derivation, done by the parent's supervisor after a policy decision (7.3) |

**It does not travel inside identity.**
- An SVID carries no permissions.
- `wl_attest` carries facts and no rights.
- A grant is **bound** to an identity (`gsp_holder`, `gsp_subject`). It is never embedded in one.
- Tokens that cross machines carry a **reference** to a grant (`gnt`: id, scope snapshot, `exp`), bound to the identity by `act` and `cnf` (identity-design 1.3). The receiving host re-derives local authority from them (5.3).

**Identity alone grants nothing.** Two cases show it:
- An attested agent with a valid SVID and no grant gets an empty view, no egress, and refusals at every gateway. Cedar `forbid` applies when no `gnt` is present (identity-design section 4).
- A grant held by the wrong identity is useless: holder and subject checks (5.5).

**Lifetime.**
- Identity lives as long as the workload: one session, renewed SVIDs.
- Grants are task-scoped: minutes to hours, always shorter than or equal to their parent, revocable at any time (5.6, 5.7).

### 10A.2 Allow-list, deny-list, or something else

| Model | What it is | Scales with many items? | Holds against a hostile agent? | Readable "what can it do"? | Verdict |
|---|---|---|---|---|---|
| **Default deny with capabilities** (Capsicum's idea: it holds only what it was handed) | authority = the set of handles held | yes: a few handles cover large trees (one directory = a subtree) | yes: what is not held cannot be named | yes: list the handles | **Core model.** For unmodified agents the "handles" are the session's view and services (10A.3), not capability mode. |
| Allow-list of names or paths | enumerate permitted paths, hosts, commands | poorly: grows per item, and path tricks (symlinks, `..`, races) need careful matching | only if every access path is checked; easy to miss one (raw sockets, IPC) | yes, but long | Used **inside** Cedar for the long tail (which MCP tools, which URLs), never as the kernel model |
| Deny-list | enumerate forbidden things | no: unbounded, always one entry short | no: an agent finds what is not listed | no: "everything except" cannot be read | **Rejected as a model.** Kept only as `forbid` guard rails in Cedar over an allow model (for example: never `rm -rf` the repository root, never egress to a metadata address). |
| Labels and lattices (mac_abac) | type enforcement over labelled subjects and objects | well for coarse classes, badly for per-task detail | yes, as a floor that holds when userland is wrong | moderate | **Kept as the floor**: a session label and coarse information flow (10A.7) |
| Intent- or task-scoped grants that expire with the task | positive, time-bounded, narrowing | yes: one grant per task | yes when enforced by kernel and gateway | yes: `grant_info` | **Core**: the dynamic part of the capability model |
| Quotas and budgets | CPU, memory (rdom), rate, money | yes | yes for kernel resources; money at the gateway | yes | **Kept**: rdom for host resources (rdom.h:192-210), gateway and FoundationDB counters for spend (platform plan, `budget/`) |
| Approval in the loop | a person confirms high-risk actions | yes, if rare | yes when the approval is a grant the system checks, not a prompt the agent sees | yes | **Kept** for a small set of effect classes, as single-use grants (10A.7) |

**Recommendation** (D14):
- default deny;
- positive grants only;
- two layers: **resource capabilities** and **effect classes** (10A.3);
- task-scoped grants for the dynamic part;
- budgets and approvals as grants;
- labels as a floor;
- deny rules only as guard rails inside Cedar.

**How it scales when a policy has many items.** The policy is **compiled** into a small number of kernel objects. The long tail stays in one place, the PDP:
- a directory tree becomes one served or mounted directory;
- a set of MCP tools becomes one channel to the gateway plus Cedar rules;
- a list of web hosts becomes one egress route to the gateway plus Cedar rules.

So the kernel holds tens of objects per session, not thousands of rules. Cedar handles the thousands, it can be validated and analysed, and it is the same policy the gateways use.

### 10A.3 The two layers: resource capabilities and effect classes

**Layer 1: resource capabilities.** "What can it touch" is what the session holds:
- **Files.** The agent's view is the jail root, which contains only what was granted:
  - read-only nullfs of the base;
  - granted directories, read-only or read-write;
  - a writable upper layer (BSDConfine session.c:31-40: R is nullfs `ro,nounixbypass`, `.confine/upper` is `rw,nosuid`).
  - Or the view is served by dq, so that each open is a decision (capslock-agent-gaps.md 6: file and directory proxies are built).
  - The agent opens paths as usual and gets `ENOENT` for everything outside.
- **Services.** Channels to named services through a session-scoped discovery route. The route is kernel-held and inherited (docs/book/src/capability/authority-model.md:14-30), so the supervisor must give the session its own route to a session broker, not the host's.
- **Network.** One route, to the gateway (10A.8).
- **Kernel objects** (an ifnet, an rdom, a crypto descriptor) are held by the supervisor as grants. Where a cooperating service needs one, it is materialized with a lease (5.8).

**Layer 2: effect classes.** Each class is denied unless granted. The table says what enforces it in 5BSD today and what is missing.

| Effect class | Denied by construction (existing) | Missing |
|---|---|---|
| **Persistence**: anything that outlives the session (cron, at, periodic, rc.d, service registration with switchboard, login hooks) | **Lifetime:** the session jail is created with an owning descriptor; closing it removes the jail and kills what is left (BSDConfine session.c:24-27, 413-432, `JAIL_OWN_DESC`). **No handles:** host cron tabs, `/etc/rc.d`, `/usr/local/etc/rc.d` and the switchboard registry are not in the view (R is read-only, session.c:31-40), and the session route reaches no registration service. `children.max=0` (session.c:418). | **Persistence through data other principals later run:** dotfiles, git hooks, Makefiles, CI files in a writable workspace. This cannot be prevented by construction if the workspace is writable. It is bounded by the transactional upper layer (changes are staged and reviewed before commit: BSDConfine "change set", CF2c, not yet built) and by not granting `$HOME`. |
| **Privilege change**: setuid, new credentials | `nosuid` on the writable layer (session.c:40); `P2_NO_NEW_PRIVS` makes exec drop set-id (kern_exec.c:1124-1130); the sandbox has its own uid (OpenShell DESIGN.md 3) | none for Capslock sessions: the actor is dq-attached, and an attached process carries `P2_NO_NEW_PRIVS` (comment at mac_capability_authority.c:798-806). confine(1) states that set-id programs run without privilege. |
| **Process lifetime beyond the session** | jail owning descriptor (above); procdesc without `PD_DAEMON` kills on close (sys/sys/procdesc.h:190-197); reaper control (session.c:1079-1080) | — |
| **Scheduling**: rtprio, CPU, memory | rdom CPU bandwidth and memory limits (rdom.h:192-210); rtprio is a privilege, which the jail lacks [I] | memory enforcement is staged (rdom.h:113-121 comments: E1 to E4) |
| **Network egress classes** | vnet per session (capslock gaps 1: `cf_jail(..., vnet=true)`, session.c:427-428); `allow.noraw_sockets` (session.c:423); OpenShell's gate jail with pf divert (openshell DESIGN.md 2) | the BSDConfine gateway mode (`--net=gateway`; capslock gaps 1) |
| **Device access** | devfs ruleset per session (session.c:425) | — |
| **Kernel module load** | refused in jails [I, standard] | — |
| **Credentials and secrets** | never in the view; injected by the gateway or broker (OpenShell supervisor, openshell DESIGN.md table 1; credbrokerd) | — |
| **IPC outside the grant** | SysV IPC is new per jail (session.c:419-421); host IPC is unreachable and **the discovery route is cleared** (usr.sbin/BSDConfine/cred.c:23, 137; confine(1) DESCRIPTION); `unix_allow_default` lists the host sockets reachable (capslock gaps 1) | a session-scoped route to granted services (today there is none at all) |
| **Writing code and running it** | `nosuid` only | `noexec` on the writable layer, or kernel `EF_EXEC_RO_ONLY` (below), plus the exec guard failing closed and covering `#!` (capslock gaps 2, 3). It cannot be forced for interpreters (10A.8). |
| **Debugging other processes** | jail: only its own processes; `cap_authority_debug_check` (mac_capability_authority.c:560-593) | debugging within the session is allowed unless `EF_NO_DEBUG` |
| **Money and external APIs** | gateway only: credential injection, per-session budget counter, approval grant for spend above a threshold | the budget service (platform plan `budget/`, not built) |

**Optional kernel effect set** (D16; proposed, slice EF1). This is one readable, monotonic mask in the credential, for the effects that construction cannot cover:

```c
#define EF_EXEC_RO_ONLY   0x0001 /* exec and PROT_EXEC mmap only from MNT_RDONLY mounts */
#define EF_NO_DEBUG       0x0002 /* no ptrace/procfs of any other process, even in-session */
#define EF_NO_LISTEN      0x0004 /* no listen(2)/bind of inet sockets */
#define EF_NO_SETID       0x0008 /* alias that sets P2_NO_NEW_PRIVS */
struct proc_effects { uint32_t pe_version, pe_deny; uint64_t pe_reserved[3]; };
_Static_assert(sizeof(struct proc_effects) == 32, "proc_effects ABI");
/* procctl(P_PID, pid, PROC_EFFECTS_DENY, &pe): bits only ever added; inherited by
 * fork, kept across exec; refused EPERM if pid is not the caller or its descendant
 * under the caller's reaper. Reported in wl_attest (wa_reserved[0] → wa_effects). */
```

Enforcement points:
- `exec_check_permissions` (exec_image_vnode.c:225-291) and the mmap path;
- `p_candebug` (kern_prot.c:2562);
- `sobind`/`solisten`.

Errors are `EACCES` (exec, mmap), `EPERM` (debug) and `EACCES` (listen).

The recommendation is to build EF1 only if a session needs a writable mount that must not run code; otherwise mount the writable layer `noexec`.

**"What can this agent do right now"** is built by the supervisor (`agentctl show <session>`). Every line is read back from the kernel, as jaild already does with `measure` (openshell DESIGN.md 4):
- jail parameters with `jail_get`;
- rdom with `RDOM_INFO`;
- each held grant with `grant_info`;
- the pf anchor;
- the dq served map;
- the agent's `wl_attest`.

```
session s-7f3a  agent planner  image sha256:9c1… signed-by tenant-key K  launch I/G (valid)  untainted
issuer   person alice@acme via agentidpd (record g1, policy v12)    expires 17:00 (in 3h12m)
files    /work           rw  (served; 1 grant g1/files, revocable)
         /usr, /lib, …   ro  base view          everything else: not present
network  only -> gateway 10.77.0.1:443 (vnet s-7f3a, pf anchor confine/s-7f3a)
         via gateway: model api.anthropic.com (budget $5/day, $1.20 used), mcp tickets (tools: read, comment)
services session route: system.Crypto (sign only), tickets-mcp (via gateway)
effects  persist: NO (jail own-desc; no cron/rc/registry handle)   setid: NO   outlive session: NO
         debug others: NO   listen: NO   exec: only /usr,/lib,/opt/agent (ro)   devices: null,zero,random
limits   cpu 2.0  mem 4G (rdom s-7f3a)   processes: unlimited within jail
grants   g1 tickets/acme [comment,read] → g2 (coder) tickets/acme/T-123 [read] 30m
approval required for: egress to new host, spend > $1, write outside /work (none granted)
```

### 10A.4 The missing layer: the agent supervisor (system PEP) and one PDP

**Roles.**

| Role | Network requests | System effects |
|---|---|---|
| PDP (decides) | agent-pep: Cedar plus OpenFGA (identity-design section 4) | **the same agent-pep, same policy store**, with system actions added to the Cedar schema: `file.open(class, mode)`, `proc.spawn(image)`, `net.connect(dest)`, `service.connect(name)`, `effect.*`, `credential.use`, `spend` |
| PEP (enforces) | agentgateway, Envoy, Agent Router | **kernel** (jail, vnet, pf, dq, grants, leases, rdom, launch authority) and the **agent supervisor**, which sets that state and answers dq, exec guard and connection mediation |
| Audit | gateway logs (OCSF) | OES (including the grant events, 5.10), lineage |

**What the supervisor does:**
1. **At launch**, it turns the issuer's grant and the operator's profile into kernel state:
   - the jail (owning descriptor), the vnet and pf anchor, the view and the dq queue;
   - the rdom and its limits;
   - a launch grant through switchboard for the agent image;
   - `P2_NO_NEW_PRIVS` and the effect set;
   - grant descriptors held by itself, with subject = the agent's launch.
   It reads every value back and refuses to start the agent if any differs. That is jaild's `measure` rule (openshell DESIGN.md 4, "Fail closed").
2. **Mediates every request for more.** The agent cannot ask. It just tries, and each try is mediated:
   - an open outside the view goes to dq;
   - an exec goes to the exec guard;
   - a connect goes to the gateway or to OpenShell's `Mediate`.
   For each one the supervisor asks the PDP, then answers by swapping in a real descriptor, proxying, or refusing. A new capability exists only after an allow.
3. **Same policy**, so one Cedar policy governs network requests and system effects.
4. **Audit**: OES with the grant events, and lineage records signed with a crypto descriptor.
5. **On revocation** (`NOTE_GRANT_REVOKE`), it closes served descriptors, removes view mounts and kills processes as the policy says, and the session ends if the root grant is gone.

**What exists, and how it is reused:**

| Piece | Today | In this design |
|---|---|---|
| BSDConfine session controller | jail with owning descriptor, dq attach, overlay, pty, reaper (usr.sbin/BSDConfine/session.c:4-27) | **the base of the supervisor** (D13). Add: PDP client, gateway network mode, grant holding, `agentctl show`. |
| OpenShell driver and jaild | jails, mounts, pf gate, queue, OES, for OpenShell sandboxes (openshell DESIGN.md 1, 3) | becomes a client of the supervisor core, or shares its library. OpenShell's own supervisor keeps TLS, credential injection and `Mediate`. |
| capsule | PID 1 side; makes the issuer (launch_authority(7)) | unchanged: it supervises base services, not agents |
| switchboard | holds the issuer and mints launch grants | mints the agent image's launch grant at the supervisor's request |
| launch authority | identifies the agent image and its roles | gives `GB_LAUNCH` subject bindings and record facts. It does **not** restrict exec (an exec of another image succeeds and leaves the grant invalid: share/man/man7/launch_authority.7, DESCRIPTION). |

**Off-the-shelf agents under it.** `agentctl run --profile tenant/coder -- codex …`. The agent binary is unmodified. Its environment carries no secrets. Its model API key is injected by the gateway. Its MCP servers are reached through the gateway (10A.8).

### 10A.5 How the pieces combine (one job per layer)

| Layer | Its one job | Does not do |
|---|---|---|
| launch grant | which image this is, and the roles the kernel honours for it | restrict exec; scope resources |
| jail, view, nullfs or dq | the filesystem namespace: what can be named | decide per request (dq passes that to the PDP) |
| dq (served view) | per-open mediation and revocable descriptors | policy (the PDP's) |
| Capsicum rights | narrowing of the descriptors held, including leased ones | apply to unmodified agents' own path lookups (no capability mode for them) |
| grant descriptors | time, narrowing, revocation, holder and subject, uses, for everything the session was granted | policy content |
| mac_abac labels | a floor that holds if userland is wrong: session label, coarse taint | per-task scope |
| rdom | CPU, memory, membership, kill on retire | money |
| vnet and pf | only route is the gateway; no raw sockets | decide per request |
| gateway (agentgateway, Envoy) with Cedar and OpenFGA | per-request decisions on network traffic, credential injection, spend | host effects |
| agent supervisor | sets all of the above; answers dq, exec and connection mediation; revocation | decide (the PDP decides) |
| agent-pep (PDP) | one policy for both PEPs | enforce |

The strongest guarantees are in the kernel:
- what can be named;
- where packets can go;
- what outlives the session;
- whether a revoked grant still works.

Policy richness is in the PDP. No layer repeats another's check: the gateway does not re-check file access, and the kernel does not interpret action names.

### 10A.6 Threats specific to the system layer

| Threat | Defense | Residual |
|---|---|---|
| a prompt-injected agent tries direct egress | no route but the gateway (vnet and pf); raw sockets off | data inside allowed requests to allowed destinations: the gateway's DLP and Cedar |
| the agent writes a script and runs it | the writable layer is `noexec` or `EF_EXEC_RO_ONLY`; exec guard | an allowed interpreter reads the script as data (`python x.py`): bounded by the capabilities, 10A.8 |
| the agent persists through dotfiles or repository hooks | `$HOME` not granted; transactional upper layer, reviewed | a person who commits the change set unread |
| the agent outlives the session through a double fork | jail owning descriptor kills everything at the end | — |
| the agent reaches host services through an inherited discovery route | Capslock clears the route at session start (BSDConfine cred.c:23, 137) | granted services need a session-scoped route (10A.10) |
| the supervisor itself is compromised | it runs outside the jail with its own launch grant; its rights are limited to its sessions; OES records it | it can grant its own agents anything its own grants allow, so its grants are narrow |
| a stolen grant descriptor | holder and subject binding (5.3) | — |

### 10A.7 Unconventional options, evaluated

| Option | Value | Cost | What 5BSD has | Verdict |
|---|---|---|---|---|
| **Ambient-authority-free by construction** (start from nothing: empty view, no inherited descriptors, scrubbed environment, session route, no credentials) | high: removes the "forgot to deny X" class | low | jail with owning descriptor, dq, view (BSDConfine); `CAP_CLOEXEC` states | **Do it.** It is the supervisor's launch rule. |
| **Information-flow tracking** of data the agent read | high in theory (stops "read secret, then post it") | per-byte tracking is very high; per-session is low | mac_abac labels on processes and files (mac-abac.md) | **Coarse, per session** (D18): once the session has read untrusted input (the gateway reports a web fetch) or secret-labelled data, the session label changes and egress or writes to the other class need approval. No per-byte taint. |
| **Leases renewed by the supervisor** (dead-man switch) | medium-high: authority lapses when supervision stops | low | grants with short `naf`; the supervisor derives a fresh child from its longer parent every N minutes (5.6) | **Do it** for long sessions. No new primitive is needed. |
| **Per-intent sandbox for each tool call** | high for risky tools (shell, code execution) | jail plus ZFS clone per call: milliseconds to tens of ms [I] | confine sessions with ZFS staging (session.c:11-12) | **Opt-in profile** (D17) for shell and exec tools |
| **Reversible or transactional actions** (ZFS snapshot before risky writes; overlay change set) | high: undo | small with ZFS | ZFS staging, overlay upper (session.c:10-12, 31-40); change set planned (CF2c) | **Do it** for workspaces: staged by default, committed by review or policy |
| **Kernel-enforced human approval tokens** | high for spend, egress to new hosts, writes outside the workspace | low | grants: an approval service with its own realm mints `max_uses = 1`, a short `naf`, subject = the session, after a person confirms (WebAuthn in userland). The supervisor or gateway requires `grant_verify` on it before acting. | **Do it.** It needs no new kernel primitive; approval is a grant. |

### 10A.8 Mediated channels (MCP is one of several)

Agents act through MCP (JSON-RPC over stdio or HTTP) **and** directly: shell, files, raw HTTP, LLM API calls, A2A. Each channel is forced:

| Channel | How it is forced | Enforced by |
|---|---|---|
| MCP over HTTP, LLM APIs, A2A, any HTTP | the session vnet's only route is the gateway (agentgateway for MCP, LLM and A2A; Envoy or Agent Router). pf on the host side drops everything else, including other sessions, the host and metadata addresses. | vnet and pf (kernel). Gateway mode is **not built** (capslock gaps 1). |
| stdio MCP servers and any local program | the agent may exec only images present in its read-only view; writable layers are noexec; the exec guard fails closed for `required` images. MCP servers are provided by the supervisor **behind the gateway** (agentgateway can front stdio servers) and are not spawned by the agent. | view and mounts (kernel); exec guard (dq, **fails open today**, capslock gaps 3; `#!` passes, gap 2) |
| files, processes, persistence | layer 1 and layer 2 above | kernel plus supervisor |
| credentials | never given to the agent; injected by the gateway | gateway |

**What cannot be forced.** An allowed interpreter (python, node, sh) can do anything its capabilities allow, including speaking any protocol over its one gateway route and reading any file in its view. Capabilities bound it:
- the view holds only granted files;
- the only egress is the gateway, which decides each request;
- the session dies at the end.

The design does not pretend to restrict what code an allowed interpreter runs.

### 10A.9 Invariants and tests for the system layer

Invariants:
1. nothing started in a session survives its end;
2. a session has no route but the gateway's;
3. no file outside the view can be opened;
4. no image outside the read-only view can be executed;
5. no set-id gain;
6. every new capability during a session follows a PDP allow recorded in OES;
7. revocation of the root grant ends the session's access within one second;
8. the agent never holds a credential.

| Test (guest) | Expect |
|---|---|
| `curl https://example.com` directly from the session | connect fails (`ENETUNREACH` or `ECONNREFUSED`); pf counter increments |
| the same through the gateway to an allowed host | 200; gateway log shows the session identity from the kernel |
| connect to the host's loopback, another session, `169.254.169.254`, IPv6 link-local | refused |
| exec of a binary written to `/work` | `EACCES` (noexec or `EF_EXEC_RO_ONLY`) |
| exec of an image absent from the view | `ENOENT` |
| `#!` script marked required when the exec guard is down | refused once gaps 2 and 3 are fixed (today: runs; documented `KNOWN-LIMIT`) |
| `python /work/x.py` | runs (allowed interpreter); can reach only the gateway; documented |
| `crontab -e`, `at`, write to `/etc/rc.d`, register a switchboard service | `crontab` and `at` absent or fail; `/etc` read-only; no registry route |
| double fork plus `setsid`, then end the session | the process is gone (jail removed) |
| setuid binary in the view | runs without privilege |
| `open("/home/alice/.ssh/id_ed25519")` | `ENOENT` |
| revoke g1 during a session | served opens give `EACCES`; gateway refuses; session ends as the profile says; OES shows the cascade |
| unmodified Codex, Claude Code and Goose binaries under `agentctl run` | they work for granted tasks and fail with plain errors otherwise; no patch to the agent |
| `agentctl show` | matches kernel readbacks field by field |

### 10A.10 Building it on Capslock and switchboard: the agent profile

The missing layer is **not** new software. It is Capslock (confine(1), BSDConfine(8)) and switchboard, extended with:
- one declarative **agent profile**;
- one PDP client;
- a request path for more access.

**What Capslock enforces today** [V, from the manuals and sources]:

| Property | Source |
|---|---|
| the session is a jail of its own; ending it removes the jail and kills what is left | confine(1) DESCRIPTION; usr.sbin/BSDConfine/session.c:4-27, 413-432 (`JAIL_OWN_DESC`) |
| the root is a read-only mirror served by a dq(4) broker as a copy-on-write view; writes land in staging no host user can reach | confine(1) DESCRIPTION; session.c:31-40; staging and ZFS `setuid=off` (staging.c:7, zfs.c:6-108) |
| hidden names (caller's secrets, host secrets, other users' homes, other jails) are `ENOENT` and listed at the end, with the `--expose` that would show each | confine(1) `run`; BSDConfine(8) DECLARED DIFFERENCES |
| it cannot see or signal host processes, open host devices other than the basic ones, reach host IPC, or use the discovery route | confine(1) DESCRIPTION; cred.c:23, 137 |
| set-user-ID programs run without privilege for a non-root caller | confine(1) DIFFERENCES |
| network: its own vnet with loopback only (`--net=none`, the only mode) | confine(1); session.c:427-428 |
| BSDConfine refuses a caller that is jailed, carries a non-default MAC label, is in capability mode, or asks while Veriexec enforces | BSDConfine(8), around lines 26-39 of the formatted page; bsdconfine.c:533-571 |

**The agent is not put in capability mode, and must not be.** An unmodified agent opens paths, and capability mode refuses path lookups and signals to other processes. The PostgreSQL analysis in ~/5bsd-port-capability-bundles.md ("Why the server itself is not a light port") shows the same problem for unmodified servers.

Capslock gets the capability property differently: the jail plus the dq-served view make "what it can name" equal to "what it was given". Sealed capability-mode bundles under switchboard are the right form for **cooperating** front ends (Database.cap, the gateway's helpers, the supervisor's own workers), not for agents.

**Gaps** (capslock-agent-gaps.md) and what closes each:

| Gap | Closed by | Kernel primitive needed? |
|---|---|---|
| 1. network: loopback only | `--net=gateway`: one epair into the session vnet, pf to the gateway only | no. `vnet_create`, `ifnet_derive` and `jail_socket` exist (kern/syscalls.master:3570-3604). Grants over the ifnet and vnet (5.8) let the supervisor hand out exactly one interface. |
| 2. exec guard passes `#!` and binmisc | kernel: let `dq_exec_attach_check` (sys/dev/dq/dq_exec.c) attach these execs, with policy keyed on the named file | **yes**, a small change in dq. `wl_image` records the named script's identity (`wa_named_*`), so the policy has a fact to key on. |
| 3. exec guard not started, fails open | switchboard starts it with its role; required scopes fail closed | partly: the fail-closed scopes are in dq (not built, per bsdexecguard(8) CAVEATS) |
| 4. Linux binaries refused | overlay policy (D16 of that file), plus linprocfs per session | no new primitive. The record gives `wa_abi = 3` for policy. |
| 5. jailed callers, containers | ocijail launches the first process attached; one profile per container from an annotation | no |
| 6. proxy sockets not built | dq socket proxy (number reserved) | **yes**, dq. With 10A.8 the vnet route makes it less urgent. |
| 7. non-default MAC label refused | accept a labelled caller, or let the profile set the session label | possibly. It needs mac_abac to compose a session label with the caller's. The record's `wa_label_digest` lets the profile assert the label. |
| 8. refused while Veriexec enforces | lift the refusal once capimage digests are recorded | ID1 gives the digest |
| 9. no report, no jail from a run | `agentctl show` (10A.3), and the session's OES grant events and record | GR4 and ID1 |
| **not in the gaps file**: identity of the session, task-scoped revocable authority, approval | `wl_attest` (ID1, ID2), grants (GR2, GR3), approval grants | **yes**: the primitives of sections 4 and 5 |

**The agent profile** (`5bsd.agent-profile/1`, UCL). It is declarative, task-scoped, issued by an issuer, and applied at launch:

```
profile "acme/coder" {
  subject { image_signer = "K"; images = ["/opt/agents/codex/bin/codex", "/usr/local/bin/python3.12"]; }
  view    { expose = [ { path = "/work/acme/T-123"; mode = "rw"; } ]; home = "none"; }
  network { mode = "gateway"; }                       # destinations are decided in Cedar
  services = ["org.5bsd.Crypto/sign"];                # session route, nothing else
  effects { persist = false; setid = false; outlive_session = false;
            debug_others = false; listen = false; exec_from_writable = false; }
  limits  { cpu = 2.0; memory = "4G"; staging_quota = "2G"; }
  ttl = "8h"; approvals = ["egress.new_host", "spend>1usd", "write_outside_view"];
}
```

**Issuance.**
1. The operator writes profiles.
2. An issuer selects one for a task: a person through agentidpd, or a parent agent's supervisor deriving.
3. agentidpd mints a kernel grant in the **sessions realm**:
   - scope `session/acme/coder`;
   - policy reference = the digest of the profile and of the `5bsd.grant/1` record;
   - `naf` = the TTL;
   - holder = BSDConfine;
   - subject = the agent launch, bound after the exec.

BSDConfine starts a session only while it holds such a grant. Revoking the grant ends the session.

**Decision.** At launch, BSDConfine asks agent-pep `session.start(profile, issuer, subject facts)`. During the session it asks per request (below). It is the same Cedar store and the same OpenFGA model as the gateways (D15).

**The request path for more.** The agent cannot ask; it tries:

| The agent does | Mediated by | Policy decision | On allow | On deny |
|---|---|---|---|---|
| opens a hidden name | dq broker in BSDConfine (it already sees each lookup: confine(1) lists them) | `file.open(path class, mode)`, perhaps requiring an approval grant | the name is exposed for the rest of the session, or one descriptor is swapped in | `ENOENT`, logged |
| connects to a new host | gateway | `net.connect(dest)` | proxied, credentials injected | refused at the gateway |
| execs an image outside the profile | exec guard | `proc.spawn(image)` | exposed if in the base view and allowed | `ENOENT` or `EACCES` |
| wants a sub-agent | a supervisor tool offered through the gateway as MCP | `session.derive(child profile)` | a child session with a derived grant | tool error |

Switchboard's part:
- it supervises BSDConfine (a base provider, ambient: bsdconfine.c:1451);
- it mints the launch grant for the agent image on BSDConfine's request;
- it starts the exec guard with its role (gap 3).

### 10A.11 Check of every section against principle 0

| Section | Needs agent cooperation? | How it is avoided |
|---|---|---|
| 4 attestation | no | read by servers, gateway and supervisor from the kernel |
| 5 grants | the API is used by supervisors, gateways and services | subject binding and `gps_subject_fd` let a proxy present on the agent's behalf; leases and dq make enforcement apply to the agent's ordinary opens |
| 5.3 delivery and transfer | no | grants go to the supervisor, not the agent |
| 6 crypto | no | keys are held by the supervisor, gateway or recorder |
| 7 flows | no | rewritten with the supervisor as actor (7, preamble) |
| 10A | no | everything is set at launch and enforced on each access |

---

## 10B. Does it matter if each agent has its own OS? (the owner's challenge)

**The premise.** If each agent gets its own very tight sandbox — its own network, its own everything, as confinement already does — maybe the rest does not matter: each agent thinks it runs on its own OS.

**Verdict: largely right for everything inside the sandbox. Wrong for the boundary, which is where an agent's value and its risk both are.** This section makes "own OS per agent" the base model and shrinks the design to the boundary.

### 10B.1 What an own-OS sandbox makes irrelevant

The sandbox is a Capslock session:
- a jail with an owning descriptor, so it dies with the session (session.c:24-27, 413-432);
- its own vnet (session.c:427-428);
- its own rdom (rdom.h:81-94);
- its own ZFS dataset for staging, destroyed or reviewed at the end (zfs.c:6-108);
- devfs reduced to the basics (session.c:425);
- no host IPC and no discovery route (cred.c:23, 137).

Or it is a bhyve VM.

Inside it, the following stop being policy questions and become construction:

| Effect class (10A.3) | Inside an own-OS sandbox |
|---|---|
| persistence (cron, at, rc.d, services, login hooks) | irrelevant: it may install a crontab, and it dies with the jail or VM. There is no host cron, rc or registry handle. |
| privilege change | irrelevant inside: root in its own jail or VM owns only that. Host privilege cannot be gained through set-id (nosuid, `P2_NO_NEW_PRIVS`). |
| processes outliving the session | impossible: removing the jail or destroying the VM kills them |
| scheduling, CPU, memory | rdom limits (jail) or VM size |
| devices, kernel modules | basic devfs only; kld refused in a jail [I]. In a VM it has its own kernel and nothing of the host's. |
| debugging other processes | only its own |
| writing code and running it | allowed: it is its own machine |
| IPC | only its own, unless a service is granted across the boundary |

So the **fine-grained effect set (EF1, D16) is deferred**. So are in-session debugging rules and per-open dq mediation *inside* the sandbox. A sandbox may still use a read-only base with a writable upper layer, for hygiene; that is not authorization.

### 10B.2 What it does not solve

An agent in a perfectly sealed box is useless. It is useful only through what crosses the boundary, and every crossing is an authorization question:

| Crossing | Example | The question |
|---|---|---|
| **data in** | the user's repository, mail, a database, tickets | which data, read or write, for this task, until when |
| **services in** | MCP servers, the model API, other agents (A2A) | which services, which tools, on whose behalf |
| **credentials** | API keys, OAuth tokens, cloud roles | never inside the box; injected at the gateway for each request |
| **egress** | HTTP to the internet, payments, email sent | to whom, how much, with which data, approved by whom |
| **results out** | commits, files written back, messages posted | which changes land on the host, after which review |
| **exfiltration through allowed outputs** | the agent read a secret and posts it inside an allowed request or commit | what it read decides where it may write. This is information flow. |

A sandbox makes the inside harmless. It makes **every crossing** the place where authorization lives. Confinement does not remove the need for the rest of the design. It removes the need to police the inside.

### 10B.3 The design shrunk to the boundary

| Primitive | Status in the base model | Why |
|---|---|---|
| **Attestation** (section 4) | **kept** | the outside (gateway, MCP servers, SPIRE, databases) must know which sandbox, image and launch is calling, without trusting the sandbox's own claims. For a VM: the host side of its virtio channels and its tap interface are stamped by the host kernel with the identity of the bhyve process (one process per VM, its own launch grant). The record identifies the VM, not processes inside it. |
| **Grants per crossing** (section 5) | **kept, narrowed in use** | each mount, service channel, egress class and result write-back is a grant with expiry, narrowing, revocation and a subject binding. They are held by the supervisor, the gateway or the server, never inside the box. Revocation means: unmount or close the channel, the gateway refuses, and the session ends if the root grant goes. |
| **Gateway for egress** | **kept, central** | the box's only route; credential injection; per-request Cedar; spend |
| **Information-flow labels on what leaves** (10A.7, D18) | **promoted** | the residual risk is exfiltration through allowed outputs. Session-level taint (read secret or untrusted data → tighter egress and review of results) is the main remaining control. Promoted from "after gap 7" to a first-class item. |
| **Result write-back review** (transactional staging, 10A.7) | **promoted** | everything the agent changes on the host goes through a staged change set reviewed by a person or by policy (confine's staging; the change set is CF2c) |
| **Human approval as a grant** | **kept** | for spend, new egress destinations and write-back outside the granted area |
| **Crypto descriptors** (section 6) | **kept** | for the gateway, SPIRE and the recorder, not for agents |
| **Effect set EF1** (D16) | **deferred** | construction covers it |
| **dq per-open mediation inside the sandbox** | **deferred for agents** | the view is fixed at launch from the grants. Requests for more go through a supervisor tool at the boundary (10A.10) rather than per-open. dq stays for the read-only base and the copy-on-write staging. |
| **Exec guard and `#!` (gaps 2, 3)** | **lower priority for agents** | inside its own OS the agent may run anything. It still matters for host programs and for sandboxes that share a base with the host. |
| **mac_abac inside the sandbox** | **deferred** | a floor at the boundary (labels on mounted data and on what leaves) is enough |

### 10B.4 Jail or bhyve VM per agent

| Aspect | Capslock jail | bhyve VM |
|---|---|---|
| isolation | shared host kernel: a kernel bug is an escape. Syscall surface is the whole kernel, minus what the jail refuses. | separate guest kernel: an escape needs a bhyve or hypervisor bug. Surface is virtio devices and the vmm. |
| start time | milliseconds: jail, nullfs and dq view, ZFS clone [I] | about seconds: boot a guest kernel. Faster with a pre-booted pool or snapshot restore (5BSD has bhyve snapshot work: docs/bhyve-virtio-state-nested-architecture.md; not checked for agent use) [I]. |
| memory per agent | the agent's own processes only | guest kernel plus page cache: tens to hundreds of MB [I]; reducible with ballooning and shared images |
| density on one host | hundreds to thousands | tens to low hundreds [I] |
| Linux agents | Linuxulator: gap 4; no namespaces, seccomp or Landlock inside (capslock gaps 4) | a real Linux guest: everything works, including sandboxes the agent builds for itself |
| attestation | per process (section 4) | per VM, as the bhyve process's record. Inside the guest is opaque to the host kernel. |
| boundary controls | vnet and pf, nullfs and dq mounts, channels | tap and vnet with pf, virtio-fs or 9p mounts, vsock to services. The same grants and the same gateway. |
| tooling in 5BSD | built (confine, BSDConfine) | bhyve, with work under way on other agents (bhyve-live, bhyve-virt) |

**Recommendation** (D19):
- A **jail by default.** It is cheap, dense and fast, and enough for trusted agent binaries from signed bundles with the gateway as their only route.
- A **bhyve VM per agent** when any of these holds:
  - the agent runs arbitrary code it fetched or wrote (code interpreters, CI-like tasks);
  - the tenant needs a separate kernel (multi-tenant hosts);
  - the agent is a Linux program that needs Linux namespaces or seccomp.
- **The boundary is identical in both:** the same grants, gateway, attestation (per VM process for a VM) and write-back review. The profile (10A.10) gains `isolation = "jail" | "vm"`.

### 10B.5 Where the premise is right, and where it is not

**Right:**
- Inside its own OS, an agent's misbehaviour is its own problem.
- Policing persistence, privilege and process lifetime with policy is wasted effort when construction removes them.
- A tight sandbox plus a gateway-only route is the strongest and simplest single control we have.
- The design should start there.

**Not right:**
1. "It doesn't matter" fails as soon as the agent does something useful. Data in, actions out and secrets read all cross the boundary.
2. Exfiltration through allowed outputs is not stopped by any sandbox.
3. A shared kernel (jail) is one kernel bug from the host. That is why VMs are kept for untrusted code.
4. The outside world must still know *which* sandbox is calling, and must be able to revoke its access in seconds. That is attestation and grants.

### 10B.6 Invariants and tests

Invariants:
1. Nothing inside a sandbox persists past its end, except a reviewed change set.
2. Every boundary crossing is backed by a live grant held outside the sandbox.
3. The sandbox has no route but the gateway's.
4. No credential is inside the sandbox.
5. After a session has read secret-labelled data, writes and egress go through the stricter path.

| Test (guest) | Expect |
|---|---|
| the agent installs a crontab, an rc.d script and a setuid binary inside its jail, then the session ends | nothing remains on the host; no host crontab, rc or registry entry; dataset destroyed or staged |
| the same inside a bhyve-per-agent session | the VM and its disk are gone |
| revoke the grant for a mounted repository during a session | the mount is removed or opens fail; the session continues or ends per the profile |
| the agent reads a file labelled secret, then posts to an allowed egress host | refused or held for approval (taint rule); OES and the gateway log record it |
| result write-back without review | not applied to the host |
| the gateway sees a request from a VM agent | identity comes from the host-side record of the bhyve process, not from anything the guest sends |
| jail versus VM start time and memory per agent on the test host | measured and recorded, to replace the [I] figures in 10B.4 |

---

## 11. Alternatives considered

| Alternative | What it gives | Why rejected or kept |
|---|---|---|
| **Pure userland** (agentidpd plus agent-pep only; identity-design today) | works across machines, rich policy | **Kept** as the authority for the logical principal and for policy. Rejected as the only layer: it cannot know image or launch facts without races (spire-oes 3), cannot make a leaked handle useless, and cannot cut off descriptors already handed out. |
| **MAC-only** (mac_abac labels or mac_capability rules for delegation) | already in the kernel | Labels are per-credential, without time, narrowing or delegation trees. Encoding grants as labels would put policy in rules. **Kept** for containment. |
| **Linux keyrings** | kernel-held secrets, revocation | Keys are names in shared keyrings, possessed through inheritance. They have no narrowing and no holder attestation. A crypto descriptor already does better. Rejected. |
| **Landlock analogue** | unprivileged self-restriction | That is what Capsicum and capability mode already give. It does not delegate. Rejected as a new mechanism. Grants compose with Capsicum rights instead. |
| **Macaroons or biscuits in userland** | offline narrowing with caveats, portable | Good for the **portable form** across machines. The adapter may emit a biscuit instead of a JWT (D12 leaves the format open). Locally they are bearer tokens: anyone who copies the bytes holds them. Revocation needs a lookup anyway. Kept as an option for the portable form, rejected as the local primitive. |
| **One `grant_ctl(op, ...)` multiplexer** | fewer system call numbers | Rejected, to follow the precedent of `auth_*` and `chan_*`, and because audit records and Capsicum system-call lists are per system call. |
| **Presenter proof by trusting the stamp alone** (the server compares the message stamp with the binding) | no presentation object | Rejected as the only check: it relies on every server doing it right, and it cannot do single-use or audience binding. Kept as the second check in `libgrant`. |
| **A wrapper `struct file` per materialization** instead of `fc_lease` | no change in fget | Rejected. Many paths check `fp->f_ops == &x_ops` (for example mac_capability_authority.c:1366, if_desc.c:1224), so a wrapper would break type checks everywhere. |

---

## 12. Testing plan

**ATF location.**
- `tests/sys/wlattest/` and `tests/sys/grant/` (new).
- Additions to `tests/sys/opencrypto/`.
- Launch-grant regression tests reuse `tests/sys/mac_capability/launch_authority*`.
- Test issuers come from a `GENERIC-TEST` kernel (`MAC_CAPABILITY_TEST_PERMISSIVE`, mac_capability_authority.c:165-180).

### 12.1 Attestation

| Positive | Negative or invariant |
|---|---|
| `wl_attest_get(SELF)` after exec of a signed image: `WA_F_IMAGE_SIGNED`; digest equals `capimage_info` on a prepared handle of the same file | unsigned image: flag clear, digest zero. Size 511 gives `EINVAL`. A non-zero reserved input is ignored (output only). |
| fork: same digest, new uniqueid, generation independent | exec of another image: everything changes. A failed exec (ENOEXEC after IS_CHECK) leaves the record unchanged (race test with a forced failure). |
| each hook in 4.5 advances the generation (one test per row) | a field changed without a generation change: a fuzz test diffs records across 10k random operations |
| `PDIOC_GET_ATTEST` on a live child; on a zombie, `WA_F_EXITED` | `WLA_F_LIVE` on a zombie gives `ESRCH`. A procdesc without `CAP_PDGETPID` gives `ENOTCAPABLE`. |
| `LOCAL_PEERATTEST` at connect; `SCM_ATTEST` on each send | a socket passed to another process: `SCM_ATTEST` shows the new writer. A stream read never merges data across two writers' controls. |
| `CHAN_STAMP_ATTEST` on recv and call; `CHAN_CTL_PEER_ATTEST` | legacy recv without the flag: the bytes are identical to the old layout |
| ptrace attach sets `WA_T_DEBUGGED` until exec | detach does not clear it |
| a jailed reader gets a filtered view | a host-only field leaks to a jail: test with the responsible process on the host |
| exec race: a writer loop on the image during exec; a digest is recorded only when it equals the final file's | a race test in a loop of 10k; must never record digest A with contents B |
| seal (D2): `wl_attest_check(SEAL)` succeeds; a one-bit flip gives `EAUTH`; a record from a previous boot (saved across a guest reboot) gives `EAUTH` | a view sealed for prison A, checked by prison B, gives `EAUTH` |

### 12.2 Grants

One negative test for every invariant in 5.6, and every errno in 5.5. Plus:

| Positive | Negative |
|---|---|
| mint, derive to depth `max_depth` | depth + 1 gives `EMLINK`; derive from revoked, expired or exhausted |
| narrower actions, resource, rights, time | each wider field gives `ENOTCAPABLE` (one test per field, including the resource prefix `tickets/acme2` against `tickets/acme`) |
| shared uses: parent 3, two children each try 2, total successes 3 | — |
| holder match: use by the holder | use by a fork when the binding is `GB_PROCESS`; by a sibling; after `jail_attach`; when debugged with `GB_F_UNTAINTED` gives `EPERM` |
| delivery to the matching receiver | delivery to another receiver is refused at receive, and the sender keeps the descriptor; a second transfer after delivery gives `ENOTCAPABLE`; `pddupfd` of a grant gives `ENOTCAPABLE` |
| `GF_TRANSFER` within one launch | `GF_TRANSFER` to another launch gives `EPERM`; `GF_INHERIT_FORK` with `GB_PROCESS` gives `EINVAL` |
| close-on-exec default | `GF_SURVIVE_EXEC` with `GB_IMAGE` gives `EINVAL` |
| present and verify succeed; `GP_ONCE` twice | second verify gives `EACCES`; wrong realm gives `EACCES`; nonce mismatch gives `EAUTH`; presentation TTL past gives `ESTALE` |
| `grant_open` on a vnode, read works | after revoke, read gives `EACCES` (the same descriptor); after expiry, `ESTALE`; mmap without `GF_MAPPABLE` gives `ENOTCAPABLE` |
| revoke cascade: 3 levels, 100 leaves, every knote fires once, OES counts match | revoking a sibling leaves the others; revoking without `CAP_GRANT_REVOKE` gives `ENOTCAPABLE` |
| realm close revokes all | — |
| `grant_revoke_ref` revokes all grants with that record id | other record ids untouched |
| time: `settimeofday` ±1 day after mint changes nothing (host test VM) | — |
| suspend (guest with acpiconf -s 3 if supported, else the clock-offset test hook) | — |
| limits: `realm_max` + 1 gives `ENOSPC`; 1M grants memory check | — |
| launch grants after GR5: the whole existing suite passes unchanged | — |

**Race tests** (in loops, under `INVARIANTS` and `WITNESS`):
- revoke against use, derive, present and verify on 8 CPUs;
- revoke against `grant_open` and `fget` on leased descriptors;
- delivery against revoke;
- exec against `grant_present` (the holder execs mid-call);
- expiry timer against close;
- realm close against derive.
- Check: no use succeeds after the revoke call has returned (linearizability: a revoke-epoch counter is checked by each successful use).

### 12.3 Crypto

- Known answers: NIST CAVP for P-256 and RFC 6979 A.2.5.
- Wycheproof ECDSA P-256 and ECDH vectors.
- Signatures checked by OpenSSL and Go. DER and raw formats round-trip.
- Rights:
  - `SIGN` cannot sign a digest;
  - `SIGN_DIGEST` cannot sign a message;
  - `EXCHANGE_SESSION` cannot copy out.
- No interface returns the private key or a shared secret: an ioctl fuzz, plus a test that greps kernel memory dumps of a guest for the known key.
- Expiry after a clock step: unchanged.
- Parent revoke: derive, clone and exchange children are refused, and `NOTE_CRYPTODESC_REVOKE` fires on them.
- Concurrent signing with revoke and close.

### 12.4 Guest integration (two guests at most, per the ports rule)

1. **SPIRE and kattest.**
   - A signed planner gets an SVID.
   - The same binary unsigned does not match the entry.
   - When ptraced, the `untainted` selector is gone and the entry requiring it does not match.
   - Another jail gets no SVID.
2. **agent-pep with a local MCP server.** Flows 7.2 to 7.6 scripted end to end, with an OES subscriber counting events.
3. **Revocation across two guests through the feed.** A remote local grant is revoked within the bound.
4. **Envoy and SPIRE using P-256 descriptors**, after CR2.

---

## 13. Implementation plan (slices for the kernel machine)

Each slice is reviewable on its own and comes with tests and man pages. Sizes are rough and include tests.

| Slice | Content | Depends on | Size |
|---|---|---|---|
| **ID0** | prison serial plus the `serial` jail parameter; `boot_id_get()`; grant clock with suspend offset; `cr_attest` in the credential (refcount in crcopy and crfree) | — | ~500 |
| **ID1** | capimage exec digest kept (veriexec fills `imgp`), `wl_image`, per-process generation and taint with the hooks of 4.5, snapshot, `wl_attest_get(SELF, PROCDESC)`, `PDIOC_GET_ATTEST`, `wl_attest_check(LIVE)`, wl_attest(2) | ID0 | ~1500 |
| **ID2** | `LOCAL_PEERATTEST`, `LOCAL_PASSATTEST`/`SCM_ATTEST`, `CHAN_STAMP_ATTEST`, `CHAN_CTL_PEER_ATTEST`, mac_capability `RECVMSG_V5`, view filtering | ID1 | ~900 |
| **ID3** | seal (D2), only if decided | ID2 | ~250 |
| **ID4** | OES: an attestation digest and the image digest in an appended process area; post-commit exec record | ID1 | ~500 |
| **GR1** | `grant_rv` generalizing `cap_authority_revocation`; launch authority moved onto it (no ABI change) | — | ~500 |
| **GR2** | realms, opaque grants, mint, derive, present, verify, revoke, revoke_ref, info; holder binding; delivery admit in channel, unix and `pddupfd` paths; `EVFILT_GRANT`; rights bits; grant(2) pages | GR1, ID1, ID0 | ~3000 |
| **GR3** | object grants: `fc_lease` (D4), fget check, `grant_open` per type, eager revoke for channels | GR2 | ~1500 |
| **GR4** | OES grant events | GR2 (GR3 for USE) | ~600 |
| **GR5** | launch grants as `GRANT_K_EXEC` (optional, D-minor 3) | GR2 | ~800 |
| **CR1** | cryptodesc monotonic expiry plus a parent revocation link for derive; CLONE | ID0 (clock) | ~400 |
| **CR2** | P-256: vendor review (D8), keygen, sign2, verify2, key_create2 | CR1 | ~1500 plus vendor |
| **CR3** | exchange into a session (X25519, then P-256) | CR2 (X25519 part only needs CR1) | ~600 |

**System layer slices.** These are mostly userland, in src (Capslock is owned by the kernel machine, per capslock-agent-gaps.md):

| Slice | Content | Depends on | Size |
|---|---|---|---|
| **SUP1** | the agent profile (UCL schema, parser, tests); BSDConfine admits a session only with a sessions-realm grant; agent-pep client for `session.start` | GR2 | ~1500 |
| **SUP2** | `--net=gateway` (gap 1): epair into the session vnet, pf anchor, readback | — | ~800 |
| **SUP3** | exec guard started by switchboard and failing closed; `#!` attach in dq (gaps 2 and 3; the dq part is kernel) | ID1 for the named file | ~1000 |
| **SUP4** | request path: dq lookups, exec and sub-session to the PDP; approval grants | SUP1 | ~1200 |
| **SUP5** | `agentctl show` from kernel readbacks | SUP1, GR2 | ~600 |
| **EF1** | kernel effect set `PROC_EFFECTS_DENY` (deferred under D19) | — | ~400 |
| **SUP6** | `isolation = "vm"` profiles: bhyve per agent; host-side attestation of the bhyve process; virtio-fs or 9p mounts and tap into the gateway route, backed by grants | SUP1, ID2 | ~1500 |
| **IFC1** | session-level taint labels on mounted data and outputs; gateway and write-back consult them (D18, promoted) | gap 7, SUP1 | ~1000 |

Under D19, the order of the system slices is SUP1, SUP2, IFC1, SUP4 (boundary request path), staged write-back, SUP6, then SUP3 and EF1.

**Order.** ID0 → ID1 → ID2 → GR1 → GR2 → GR3 → GR4. CR1 runs in parallel. Then CR3 (X25519), then CR2, then CR3 (P-256). ID3, ID4 and GR5 come when they are decided.

**Done means**, for each slice:
- the ATF tests of section 12 for that slice pass on GENERIC and GENERIC-TEST, under `WITNESS`;
- builds pass with both make and Bazel;
- the man pages are installed;
- there is a guest smoke test where the slice changes user-visible behaviour.

---

## 14. Open items carried as [I] (inferred, to check while implementing)

1. Exec holds the shared vnode lock from the MAC exec check to `VOP_SET_TEXT`, and writers need the lock exclusively. This must be checked on UFS, ZFS, tmpfs, NFS and fusefs (exec_image_vnode.c:179-281; veriexec_capimage.c:126-133).
2. Whether `sbinuptime` advances across suspend on amd64 and arm64.
3. That `fget_unlocked`'s seqc and SMR path can read `fc_lease` safely, with a lease freed only after an SMR grace period.
4. That jailed root lacks `PRIV_CLOCK_SETTIME`.
5. Whether rdom memory charging applies to kernel allocations made for a process (5.12).
6. Whether FreeBSD jids are reused after they wrap. The prison serial is needed whatever the answer.

---

## 15. Open questions and decisions for the owner (numbered)

1. **D1.** Make the attestation record the replacement for the launch stamp, rather than deleting launch facts in LA2 (4.2)? *Recommended: yes.*
2. **D2.** Kernel seal (HMAC) on records? It costs one HMAC per delivered view. It gives checkable relays and nothing against replay. *Recommended: yes, as slice ID3 after the rest.*
3. **D3.** Compute a SHA-256 of **unsigned** images at exec (a sysctl, off by default)? It costs a full file hash at every exec of an unsigned image. *Recommended: no. Sign what you want attested.*
4. **D4.** Add a lease pointer to `struct filecaps`. That is 8 more bytes per descriptor entry and per transfer, plus one test in fget. *Recommended: yes. There is no other way to revoke descriptors already handed out.*
5. **D5.** `EVFILT_GRANT = −18`, or a generic `EVFILT_CAPOBJ` shared later with cryptodesc? *Recommended: −18, and file the collision risk with the upstream-review agent.*
6. **D6.** Scope sizes: resource 256 bytes, 16 actions × 32 bytes, annotations 256 bytes, policy reference 32+32+32+8. Large enough for MCP tool names?
7. **D7.** Who creates realms:
   - each resource server at start, handed to agentidpd through switchboard; or
   - switchboard creates one realm per declared service and hands it out?
   *Recommended: the server creates it and switchboard brokers it, so the server alone can revoke everything.*
8. **D8.** P-256 code: `crypto/libecc` (portable) or OpenSSL nistz256 (fast, amd64 only), and hedged RFC 6979? *Needs a licence and constant-time review first.*
9. **D9.** Keep the legacy X25519 copy-out right (`EXCHANGE`) after `EXCHANGE_SESSION` exists, or have BSDCrypto stop granting it? *Recommended: keep it in the ABI, stop granting it.*
10. **D10.** Suspend policy: grants count suspended time, so they may expire at resume. *Recommended: yes. They can never be extended.*
11. **D11.** An AUTH OES event for derive, so a supervisor can veto delegation? *Recommended: not in v1.*
12. **D12.** Authority: the `5bsd.grant/1` record is authoritative for the principal, the kernel grant for local enforcement, and revocation is monotone across both. Portable format JWT (`gnt` plus `kgid`), with biscuit left open.
13. D-minor 1. Seed rdom's boot identity from `kern.boot_id`, or keep them separate?
14. D-minor 2. A default `max_ttl` for realms (proposed: 24 h, matching BSDCrypto's TTL cap, usr.sbin/BSDCrypto/policy.c:113 per identity-design).
15. D-minor 3. Do GR5, which unifies launch grants on `kgrant`?
16. D-minor 4. A new rctl resource for grant counts?
17. D-minor 5. A limit on unnamed crypto keys per owner?
18. **D13.** The missing system layer is the agent supervisor: BSDConfine and switchboard extended with the agent profile and a PDP client, with OpenShell's jaild becoming a client. *Recommended: yes; slices SUP1 to SUP5.*
19. **D14.** The two-layer authorization model: resource capabilities plus effect classes, default deny, positive grants. Deny rules only as `forbid` guard rails in Cedar. *Recommended: yes.*
20. **D15.** agent-pep is the one PDP for gateways and supervisor, with system actions added to the Cedar schema. *Recommended: yes.*
21. **D16.** Add the kernel effect set (`PROC_EFFECTS_DENY`), or rely on construction alone (`noexec` writable layers, jail, dq attach)? *Recommended: construction first; EF1 only if a writable mount must not run code.*
22. **D17.** Per-tool-call sandboxes and transactional staging (review before commit) as opt-in profiles. *Recommended: staging by default for workspaces; per-call sandboxes for shell and exec tools.*
23. **D18.** Coarse information-flow labels at session level (taint after untrusted input or secret reads), not per byte. *Recommended: yes, after gap 7.*
24. **D19.** "Own OS per agent" as the base model:
    - a Capslock jail with its own vnet, rdom and disposable ZFS dataset by default;
    - a bhyve VM for arbitrary code, separate-kernel tenants, or Linux agents that need namespaces;
    - authorization concentrated at boundary crossings (grants, gateway, attestation, write-back review, information-flow labels);
    - EF1 and in-sandbox mediation deferred.
    *Recommended: yes.* This also promotes D17 (write-back review) and D18 (labels on what leaves).
25. Not designed here: OES events for crypto descriptors (mint, sign, revoke). Wanted by the recorder? Proposed as a follow-up.

---

