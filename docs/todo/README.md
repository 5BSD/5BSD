# docs/todo/

Designs, plans and unlanded patch series that are not ports work, put here so that
another machine can pick them up.  Nothing in this folder is built or installed.
Each item names its state:

- **design**: written, waiting for decisions; no code yet.
- **in progress**: code exists as a patch series in this folder; not yet proven in a
  guest and not landed.
- **later**: requested, not started.

Where a document cites `agents/<name>/...` or `~/...`, that is a working directory on
the ports machine; the files that matter are copied here.  Paths of the form
`file.c:123` refer to `dev` at 09d91cdfb5 (2026-12-25) unless the document says
otherwise.  Sections that were not suitable for a public tree have been left out;
where a document now skips a section number, that is why.

## Index

| Item | State | Files | What a picker-up needs |
|---|---|---|---|
| rdom: production multi-tenant resource domains (rctl parity with exact charging, per-CPU charging, memory high/low/min, swap, PSI, CPU and I/O weights, group OOM, billing, rctl retirement) | in progress | `rdom/DESIGN.md`, `rdom/REVIEW.md` (review against Linux memcg and Darwin ledgers; its section 13 and 15 decisions amend DESIGN), `rdom/LIFECYCLE-design.txt`, `rdom/SLICE-PLAN.txt`, `rdom/patches/` (9 commits on 09d91cdfb5) | Patches: S0 docs, S2a (E4a-1b owners for tmpfs, POSIX/memfd, SysV shm, SHM_LARGEPAGE) with two review rounds, and S1a (per-CPU charge stocks, `b760892320` here; earlier notes call it `f09a0eedbd`).  None is guest-proven.  Next: S1b (ABI v2, `CAP_RDOM_LIMIT`, owned domains, `RDOM_RETIRE_IFEMPTY`, `EVFILT_RDOM`), a hard prerequisite of the memory-limit flip S2e.  Lands last of the four series (see `patches/README.md`) |
| Coalition resource-control removal | in progress | `coalition-removal/AUDIT.md`, `patches/2-coalition-removal/` | Slices A to D written: global caps, `COALITION_OP_RUSAGE` and the accounting service removed; `PRIV_MAXFILES` to enlist a non-process member; docs corrected.  Applies on top of `patches/1-mac-do/`.  Not guest-proven.  Section 6 of the audit (rdom, jails and coalitions together) feeds the compose design |
| mac_do(4) in GENERIC, Bazel kernel catalogs repaired | in progress | `patches/1-mac-do/` | Lands first.  Not guest-proven.  Wire `kernel-inputs-catalog-check.py` into a check target (review M5).  Afterwards `tools/build/fuchsia/vm-provider.sh` should stop adding `mac_do_load` when mac_do is compiled in |
| Descriptor tooling: procstat, fstat, kdump, truss, DTrace, audit, man pages for every 5BSD descriptor type | in progress | `designs/descriptor-tooling-audit.md`, `patches/3-descriptor-tooling/` (29 commits) | All userland and kernel slices written; not guest-proven.  Conflicts with coalition-removal in `mac_capability.4` and the Bazel files, so resolve after it.  The lsof port is ports work |
| Review of the four series above | reference | `REVIEW-NOTES.md` | Findings by severity and the landing order.  Written before the last commit of each series; check each finding against the patches |
| rdom, jails and coalitions as composable object capabilities | design | `designs/compose.md` | 26 decisions (section 13) for the owner; implementation slices in section 12 depend on coalition-removal slices A-B and rdom S1b |
| Kernel primitives for agent identity: workload attestation record, grant descriptor, finished crypto descriptors, system authorization layer, "own OS per agent" | design | `designs/kernel-identity.md` | Decisions D1-D19 (section 15); slices in section 13 |
| Agent identity platform in userland (token exchange, transaction tokens, Shared Signals, credential brokering) | design | `designs/identity.md` | Decisions D2, D4, D5, D7, D8; product requirements still to come.  First code item: Go and Rust bindings for crypto descriptors.  Mostly ports work; kept here because it fixes what the kernel primitives must offer |
| OpenCrypto for service and agent identities: ECDSA P-256 sign over a digest, exchange into a session, library, multi-signer speed | later | `designs/opencrypto-workload.md` | Kernel work; `designs/kernel-identity.md` section 6 gives the ABI sketch |
| confine: resume and exec sessions, review and accept, ZFS clone views, per-session network, jail state capture, profiles, learning mode | later | `designs/confine.md` | About 36 slices and 44 decisions.  Suggested start: speed fixes F0-F2 and the ZFS clone view (Z1, Z3).  Needs `confine-and-learning-mode.md` rev 3.3, which is not in this tree |
| Kernel requests from the ports work | later | `kernel-requests.md` | Small, separate items, each with where it was found |

## Landing order of the patch series

mac-do, coalition-removal, descriptor-tooling, rdom.  See `patches/README.md`.
