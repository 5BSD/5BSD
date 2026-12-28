# confine: what it must become (DESIGN, revision 1, phase 1)

2026-12-26. Worker: confine. Read from `/usr/src` at `dev` 09d91cdfb5. **Nothing here was run** (no builds or binaries on the
host). `[V]` = read in source or manual, cited. `[I]` = inferred, to be checked when implementing. "Proposed" = new.

Sources read: usr.bin/confine (confine.1, confine.c), usr.sbin/BSDConfine (all of it, BSDConfine.8, confine.ucl.5),
lib/libconfine/confine.fidl, lib/libdq (libdq.h, libdq_overlay*.c), share/man/man4/dq.4, rdom.h, rdom.4,
mac_capability_coalition.4, vnet_create.2, jail_socket.2, mount_anon.2, sys/sys/socket.h; ~/capslock-agent-gaps.md;
kernel-identity-design/DESIGN.md 10, 10A, 10B; compose-design/DESIGN.md 6, 9, 12, 13; rdom-coverage/DESIGN.md 14.4;
openshell/DESIGN.md; security/spire/README.5BSD. The design file the code cites, `confine-and-learning-mode.md`
rev 3.3 (slices CF1 .. CF6), is **not on this host**; the code names CF2c (change set, review), CF3 (journal), CF5 (profiles),
CF6 (network) as planned. Where this design meets those names it keeps them. Ask the kernel machine for that file before
phase 2 so that nothing here contradicts a decision already made there (decision 1).

---

## 0. Summary for the owner

**What confine is today** [V]. `confine -- cmd` asks BSDConfine(8) (root, switchboard unit) for a *session*: a jail created by
owning descriptor (session.c:381-436), its own vnet with loopback only (session.c:428), whose root R is a read-only nullfs
mirror of the host; a dq(4) controller in BSDConfine serves the root as a copy-on-write view (libdq overlay), writes land in
`<staging_root>/<sid>/upper` (a ZFS dataset of its own on ZFS), namespace changes are made by an *actor* with the caller's
credential, hidden names (caller's secrets, host secrets, other homes, other jails) are ENOENT and listed at the end. The
session ends when its first process exits (or the last, `--wait-all`); its staging is kept until `confine reject`. Commands:
run, list, stop, reject. Review/accept, resume, profiles, network and learning are not built.

**Answers to the owner's three questions** (details in sections 2 and 4):

1. *Can a new process start in a session after the first one wrote its changes?* **No, today** [V]: confine.fidl has
   Open/Wait/Signal/Stop/Reject/List only, and Open always makes a new staging tree (session.c:810-873, `mkdirat(sid)`).
   Proposed: two commands. `confine exec SID -- cmd` enters a **running** session (same view, same queue, same staging);
   `confine run --resume SID -- cmd` starts a new **run** on an ended session's staging, recreating the same view from the
   header. Both: same caller credential only, one controller per staging at a time (exclusive lock), hidden-name policy
   re-applied. The pieces exist: `dq_overlay_reconcile()` already reopens an index left by a crash (libdq_overlay_index.c:21-24),
   and dq(4) *served jails* (`dq.supervised`, `DQ_IOC_JAIL_BIND` with a served root, dq.4 "Served jails") attach every
   process that enters a jail, which is exactly "enter".
2. *Does user space serve every read and write?* **No: data I/O is already in the kernel; every path lookup and every
   directory operation is not** [V]. A regular file is answered `DQ_RESOLVE_REAL` with its path in R
   (libdq_overlay.c:3299-3354), so read, write, mmap and fsync on the open file go to nullfs and the host file system with no
   user-space step. But (i) *every* lookup of a session process (open, stat, access, exec, readlink, unlink, ...) is posted to
   the controller, walked again in user space, then walked a second time by the kernel on the REAL path: dq.4 says an attached
   process "never takes the lockless fast path, so every lookup is consulted", and standing rules never decide "a lookup ...
   under a served root" (formatted dq.4 lines 1777-1779, 2918-2920); (ii) directories are always served objects ("TO6:
   directories are never REAL", libdq_overlay.c:1047): each `getdirentries`, each `fstat` of a directory descriptor
   (`DQ_CACHE_NONE`, libdq.c:177), each lookup relative to a directory descriptor and each close is a round trip;
   (iii) the first write-class open of a host file copies it (a block clone on ZFS) **and reads all of it again to hash it**
   in user space, then fsyncs (libdq_overlay_copy.c:59-79, 391-403); (iv) every mkdir, unlink, rename, symlink goes through the
   actor process plus one or two `fsync` of directories and an index group commit (libdq_overlay.c:2116, 2260, 2485). Compiles
   are lookup- and rename-heavy, so they pay (i), (ii) and (iv); large sequential reads do not. Section 2 gives the cost model,
   the benchmark to measure it, and five changes that move the hot paths into the kernel.
3. *Resume with a fixed base.* Yes: take a ZFS snapshot of each host dataset the session reaches (lazily, at first reach,
   recorded in the header) and mirror the snapshot, not the live mount, as the lower layer. A resumed run then sees exactly
   the base its copy-ups were made against; drift is detected and shown at review/accept as conflicts (host changed *and*
   session changed), with `--rebase` to move to the current host. Space, cleanup and the privacy cost (a snapshot retains
   other users' deleted data) are in 4.4; it is an owner decision whether this is the default (decision 6).

**Priorities** (section 3; each with code touched, API, tests, size):

| # | Improvement | Why this place | Size |
|---|---|---|---|
| 0 | **Measure and fix the hot paths** (attr cache on served dirs, no hash on the copy-up path, benchmark) | cheap, and every later item rides on it | S + S + S |
| 1 | **(a) Review and accept** with snapshot-before-apply and undo; **resume and enter**; snapshot base | the owner's current focus; the staged change set exists in libdq but no command shows it | M + M-L + M-L + M |
| 2 | **(c) Network: gateway relay** (session keeps loopback only; a kernel-spliced relay to the gateway); transparent capture later | gap 1 of capslock-agent-gaps: no agent works without it | M (relay), L (transparent) |
| 3 | **(b) Declared views**: only listed paths, ro / rw-live / rw-staged | OpenShell and agents need it; it is also the fast path (lookups decided in the kernel) | M-L + M |
| 4 | **(d) Lifecycle and limits**: rdom per session, owned session handle, deadline; coalition when K6 lands | OpenShell's rctl replacement; "close one descriptor ends everything" | S-M now, S-M later |
| 5 | **(g) Profile file** applied at start | turns 1-4 into one declarative input | M |
| 6 | **(h) Unmodified Codex, Claude Code, Goose end to end** | the proof: guest tests with the real ports | M |
| 7 | **(e) Session identity** (SPIRE selector, gateway header, OES record) | boundary crossings need it; most is records and hooks | S-M |
| 8 | **(f) Learning mode** and report | needs 1, 2, 5 to be useful | M-L |
| 9 | **OpenShell jaild on confine** | jaild's `create` becomes a confine client | M (ports side) + S (run_as) |

About 20 slices (section 6), 6 for stateful workspaces (4A.6) and 10 for ZFS, networking and capture (4B.4, two of them small kernel items), ~19,000-22,000 lines with tests. 44 owner decisions (sections 8, 4A.7, 4B.5). On ZFS hosts the clone view (4B.1) replaces the overlay and removes most of the user-space cost of section 2. Coordination: none of the slices touches
kern_rdom.c, rdom.h, VM, mac_capability_coalition.c, libprocstat/procstat/fstat/sysdecode/truss/kdump. One optional kernel
item (F4, standing rules under a served root) touches sys/dev/dq; it is gated on measurement (decision 4).

---

## 1. Ground truth (what exists, with citations)

| Piece | Where | Notes |
|---|---|---|
| CLI | usr.bin/confine/confine.c (907 lines), confine.1 | run/list/stop/reject; pty relay; `--expose`, `--wait-all`, `--net=none`, `-q` |
| Protocol | lib/libconfine/confine.fidl | `OpenRequest.net` ("0 none, the only mode before CF6") and `OpenRequest.profile` ("CF5") already reserved; FLAGS only WAIT_ALL (confine_proto.h:14-17) |
| Daemon | usr.sbin/BSDConfine/bsdconfine.c | admission by audit token (cf_admit, :456); same uid or root for every per-session request (cf_may, :169-175); restart marks running sessions aborted (cf_recover, :1348-1405) |
| Controller | session.c | staging tree, mounts, two jails (session and actor) by owning descriptor, queue, overlay, actor, signaller, mounter, installer; one kqueue; teardown order (session.c:1-50, 1110-1403) |
| Jail parameters | session.c:381-436 | persist, enforce_statfs=2, children.max=0, new SysV namespaces, noraw_sockets, nomount, nochflags, devfs ruleset, vnet (session jail only) |
| Staging | staging.c, zfs.c, session.c:810-873 | `<root>/<sid>/{session.ucl,meta,journal,upper,skel,root}`; on ZFS `upper` is dataset `<staging-ds>/<sid>` setuid=off, created and destroyed by spawning zfs(8) (zfs.c:9-16 says libzfs_core headers clash with the FIDL include path) |
| Overlay | lib/libdq/libdq_overlay*.c (~7,900 lines) | lower = host "/", upper = staging; walk in user space; index = append-only log with group commit (libdq_overlay_index.c:7-24); copy pool on kern.smp.cpus threads (libdq_overlay_copy.c:19-24) |
| **Change set** | libdq.h:913-939, `dq_overlay_changes()` libdq_overlay.c:4456 | CREATED / MODIFIED / DELETED / META / REDIRECT / NOTICE, with the base identity (dev, ino, gen, size, mtime, ctime, mode, owner, flags, SHA-256 of the copy). A copy equal to its base is not a change (TO7). **No caller in BSDConfine.** |
| Policy | overlay_glue.c | hidden classes by fnmatch(3) per name; readability asked of the actor (:405-408); notices for hidden and flagged names; allowed host sockets by hard link |
| Tests | usr.sbin/BSDConfine/tests/confine_test.sh (43 cases, exclusive), confine_helper.c; tests/sys/dq (many) | guest only (plane on) |

Kernel facilities this design uses, all present on `dev` [V]: `jail_socket(2)` (a socket in a jail's vnet from outside),
`SO_SPLICE` (sys/sys/socket.h:183), `vnet_create(2)`/`vnet_open(2)` with `VNR_*` rights, `ifnet_create`/`ifnet_derive`
(lib/libsys/ifnet.2), `mount_anon(2)` and trustedzfs(3) `tzfs_mount()` (mounts with no path, alive as long as their
anchor), jail parameter `rdom_fd` (kern_jail.c:1169-1172), rdom `RDOM_KNOB_CPU_BANDWIDTH` (memory knob staged, rdom.h:113-121),
coalition `COALITION_OP_ENLIST`, `SET_DEADLINE`, `TERMINATE` (mac_capability_coalition.4), dq(4) served jails and standing
rules.

---

## 2. Owner question 2: which operations go through user space

### 2.1 Operation by operation [V unless marked]

| Operation in the session | Path | User-space steps | Cite |
|---|---|---|---|
| any path lookup (open, stat, lstat, access, readlink, exec image, chdir, unlink, rename, mkdir, bind, connect by name, xattr by name) | kernel posts `DQ_OP_RESOLVE`; a controller worker wakes, walks the view path over upper and lower with `fstatat`/`openat` per component (a cache of the last walked path), asks the policy per name reached, replies; for a file, the reply is `DQ_RESOLVE_REAL` and the **kernel walks the real path in R again** | 1 round trip + N user `fstatat`s + policy (fnmatch over ~30 patterns per name) + a second kernel walk | dq.4 (formatted 1777-1779: no lockless path, every lookup consulted); libdq_overlay.c:3570-3720 (ovl_resolve_event), :765 (ovl_walk); dq.4 "DQ_RESOLVE_REAL" |
| lookups that miss (ENOENT): compiler `-I` probing, PATH search, dynamic linker search | same; answered with an errno | 1 round trip + walk | as above |
| read, write, pread, mmap, fsync, ftruncate, sendfile on an **open regular file** | the descriptor is a real nullfs vnode over upper or the host file system | **none** | libdq_overlay.c:3354, :3299-3330 (`ovl_reply_real`) |
| open of a directory (opendir, `O_DIRECTORY`, `O_SEARCH`) | answered with a **served** directory object (minted, `DQ_KIND_DIR`) | 1 round trip + mint + identity computed in user space | libdq_overlay.c:1047-1090 ("directories are never REAL") |
| `getdirentries` (readdir) | `DQ_OP_READDIR` on the served object; merged listing of upper and lower built in user space, policy per entry | 1 round trip per buffer | libdq_overlay.c:3851-3855, :3758 |
| `fstat` of a directory descriptor | `DQ_OP_GETATTR` (the directory policy is `DQ_CACHE_NONE`) | 1 round trip each | libdq.c:173-188, libdq_overlay.c:1033-1045, :3856-3862 |
| `*at()` relative to a directory descriptor, and relative lookups from the working directory | a served start: always posted | 1 round trip each | dq.4 "Starts" |
| close of a directory descriptor | `DQ_EVENTS_CLOSE` record | 1 record, no reply | libdq_overlay.c:1037 |
| first write-class open (`O_WRONLY`, `O_RDWR`, `O_TRUNC`, a lock) of a host file | **copy-up** on a copy thread: `copy_file_range` into a temporary (a block clone on ZFS within one pool), then **SHA-256 of the whole copy read back with `pread`**, `fsync` of the copy, metadata, rename into place, index intent and commit; the requester waits (no deadline) | whole-file read + fsync + 2 index records | libdq_overlay_copy.c:1-25, 59-79, 327-403 |
| create of a regular file (`O_CREAT`, new name) | parents copied up if needed, then REAL into upper: the **kernel** creates | 1 round trip | libdq_overlay.c:3301-3325 |
| mkdir, mknod, mkfifo, symlink | actor (a second process, SEQPACKET socket) makes it; `fsync` of the upper directory | 2 round trips (kernel→controller→actor) + fsync | libdq_overlay.c:2063-2125 |
| unlink, rmdir, rename, link | actor; placeholders and whiteouts recorded in the index (group commit fsync); `fsync` of one or two directories | as above + index fsync | libdq_overlay.c:2230-2270, 2460-2505, 2900-2925; index :482-521 |
| chmod/chown/utimes of a host file | copy-up first (as above), then REAL | copy-up | libdq_overlay.c:3439 |
| exec | image lookup consulted; the ELF header is read in user space for the Linux check (`ovl_check_exec`) | 1 round trip + small read | libdq_overlay.c:3344-3346 |
| socket creation, connect by address | socket(2) posts with `DQ_START_NONE` and is passed | 1 round trip per socket | libdq_overlay.c:3596-3601 |

**Conclusion.** Data I/O never goes through user space. The cost is per *name* and per *directory operation*, and per
*first write* of a host file. Large-file reads and writes run at nullfs speed; compiles, `git status`, `find`, package
managers and test runners, which do many lookups, misses, directory scans and renames, pay a round trip and a user-space walk
for each, plus fsyncs for each namespace change.

### 2.2 Cost model (to be measured, not guessed)

Per lookup, today: 2 context switches (requester sleeps, worker wakes via kqueue), `read` of the event, a user walk of up
to N components (each `fstatat` on upper and lower unless cached), policy calls, one reply ioctl, the requester wakes, the
kernel walks the REAL path through nullfs. Native: one namei, usually from the name cache without locks. Expected ratio
10x-50x per lookup [I]. Per namespace change: the above plus a socket round trip to the actor plus 1-3 fsync calls; on ZFS
an fsync is a ZIL commit, ~0.1-few ms on SSD [I], which dominates.

### 2.3 Measurement (slice F0, guest job, before any optimisation)

`tools/confine-bench` (a small C program plus a sh driver, run as root and as a user, host versus session):
- micro: `stat` of an existing 5-component path ×100k; `stat` miss ×100k; open+close ro ×100k; opendir+readdir+closedir of a
  1,000-entry directory ×1k; `fstatat(dirfd)` ×100k; create+write 4 KiB+close ×10k in upper; mkdir/rmdir ×10k; rename ×10k;
  1 GiB sequential read of a host file and of an upper file; 1 GiB write; first `O_RDWR` open of a 1 GiB host file (copy-up).
- macro: `make -j4` of a mid-size C tree (lua or `usr.bin/` subset from the staged source), `git status` on a 50k-file tree,
  `find /usr/share -type f | wc -l`, `pkg info`.
- instrumentation: the dq SDT probes `dq:::resolve-post` and `dq:::resolve-reply` (sys/dev/dq/dq_dev.c:75-81) give a latency
  histogram per operation with dtrace; `kern.dq` counters give the number of consultations.
- output: one table (ops/s and ratio) in the job log, committed as evidence with the slice that changes the number.

### 2.4 Keeping the hot paths in the kernel (proposed, in order of value per cost)

| # | Change | What it removes | Code | Size |
|---|---|---|---|---|
| F1 | Served directories with `DQ_CACHE_ATTR` and an attribute push when the directory changes in the view (dq.4 "the data cache", `DQ_PUSH_INVALIDATE`) | the round trip of every `fstat` of a directory descriptor | libdq_overlay.c (`ovl_dir_policy`, the notes path `ovl_notes`) | S |
| F2 | No hash on the copy-up path: record the base identity only; compute "copy equal to base" (TO7) at review time, where it is needed. With a snapshot base (4.4) the base is immutable and needs no hash at all | a whole-file read per first write | libdq_overlay_copy.c:398-403, the change set (`ovl_copy_identical`, libdq_overlay.c ~4310) | S |
| F3 | **Declared views** (3.3): the jail root is real mounts; dq is attached with a *real* root and standing rules, so lookups in declared paths are decided in the kernel (standing rules decide class-1 lookups without posting, dq.4 "Standing rules") | every lookup and every directory round trip for agent workloads | BSDConfine (new view.c), no kernel change | in 3.3 |
| F4 | Kernel: allow standing **REAL-prefix** rules under a served root, for read-class operations: "view subtree X resolves to real subtree R/X". The controller installs them for subtrees the session cannot change (no upper nodes, no hidden names, caller cannot write: e.g. /usr, /lib, /usr/local/lib for a non-root caller) and deletes the covering rule (a rendezvous, dq.4 "Changes") before any mutation under it | most lookups of host-mode sessions (headers, libraries, binaries) | sys/dev/dq (standing rules), libdq, libdq_overlay.c | M kernel; **gated on F0 numbers** (decision 4) |
| F5 | Durability per session: `durability = "strict"` (today) or `"session"`: no directory fsync per mutation and index group commit only at run end; a controller crash then marks the staging *unclean*: reviewable (reconcile) but not resumable | 1-3 fsyncs per namespace change | libdq_overlay.c, libdq_overlay_index.c (a flag in `dq_overlay_layout`) | S-M (decision 5) |

What stays in user space by design: the policy decision for names that need one (hidden classes, learning records) and the
mutations that must carry the caller's credential (the actor). With F3 the agent case avoids both except on misses.

---

## 3. The improvements, in priority order

Format of each: **exists / missing / design / API and CLI / tests / size / files**. Sizes as in compose-design 12:
S < 300 lines, M 300-1000, L 1000-2500, tests included.

### 3.0 Hot paths (F0, F1, F2; F4 and F5 by decision)

See 2.3 and 2.4. F0 first, so every later slice reports its effect. ATF: `confine_test.sh` gains `dir_attr_cached`
(fstat of a directory changes after a create in it, through the push), `copyup_unhashed` (change set still drops an
unmodified copy). Files: libdq_overlay.c, libdq_overlay_copy.c, a new tools/confine-bench.

### 3.1 (a) Review and accept (CF2c)

**Exists.** The staged change set with base identities and notices (`dq_overlay_changes`, libdq.h:913-939). Staging kept
until `confine reject` (bsdconfine.c `cf_reject`). Upper on its own ZFS dataset (zfs.c). A `journal` directory owned by the
session uid, reserved for CF3 (session.c:832-835).

**Missing.** Any command that shows the change set or applies it; a way to read the change set without a live controller
(`dq_overlay_changes` needs an overlay, which needs a queue); conflict detection against the host; snapshot and undo.

**Design.**
- *Offline read.* libdq gains `dq_overlay_open_staging(upperfd, metafd, flags)`: an overlay with no queue, read-only
  (`DQ_OVERLAY_F_READONLY`), which loads and reconciles the index and serves only `dq_overlay_changes` and a new
  `dq_overlay_change_fd(o, path, which, &fd)` (open the upper node, or the base node, `O_RDONLY | O_NOFOLLOW`).
- *Who computes.* The daemon forks a **reviewer** through the spawner (as `CF_SPAWN_REJECT` is forked today,
  bsdconfine.h:126-131): root, unjailed, single-threaded, no network; it opens the staging, computes the change set, checks
  each change against the host (below) and streams records back.
- *Conflict check* per change: the host node now at the path, opened with `O_NOFOLLOW` beneath `/` one component at a time,
  versus the recorded base: same (dev, ino, gen), same size, mtime and ctime. Differences: **conflict** (host changed it
  too), **gone** (host deleted it), **taken** (a created name now exists on the host). With a snapshot base (4.4) the base
  node is read from the snapshot and the host node compared to it by content when the identity differs.
- *Showing content.* The client runs with the caller's credential and cannot read staging (root 0700). The reviewer sends
  read-only descriptors (SCM_RIGHTS over the FIDL handle field) of the staged node and of the base node; confine(1) runs
  `diff -u /dev/fd/N /dev/fd/M` (or `$CONFINE_DIFF`). Nothing is copied out of staging, and no descriptor grants more than
  the caller already had: the upper node is the caller's own file, the base node is opened by the **applier**-style child
  with the caller's credential, so a host file the caller may not read is reported "unreadable", not sent.
- *Accept.* The daemon forks an **applier**: unjailed, with the session's credential (`cf_cred_post`, no privilege), so the
  kernel decides every host write exactly as for the caller outside the session; accept never writes with more authority than
  the session had, even when root accepts a user's session. It receives the staged nodes as descriptors from a root parent
  (which alone can open staging), and applies with `*at()` calls beneath a descriptor of `/`, never following a link:
  1. pre-check every selected change (conflict check above); any conflict refuses the whole accept unless `--force` or the
     conflicting paths are left out; nothing is written before this passes;
  2. snapshot: for each ZFS dataset the selected paths live on, one `zfs snapshot ds1@confine-<sid>-a<N> ds2@...` (one command,
     atomic across the datasets of a pool) by the root parent; a path on a non-ZFS file system is accepted only with
     `--no-undo` (decision 8);
  3. journal `meta/accept-<N>` (root-only): intent per change, then commit; directories first, then files (each written to a
     temporary in the target directory and `renameat` over the name, so each file is replaced atomically), redirects
     (renames), metadata, deletions last;
  4. on any failure, the applied part is undone from the snapshot (step 5) and the accept fails as a whole.
  Atomicity, stated exactly: all-or-nothing against failure (pre-check, journal, undo); per file atomic against concurrent
  readers; **not** one atomic step for observers of several files (impossible on a live file system without rollback).
- *Undo.* `confine undo SID [N]` restores each path accept N wrote from its snapshot (`.zfs/snapshot/...`, by the applier
  with the caller's credential), after checking that the host node is still what accept wrote (else conflict). `zfs rollback`
  is never used: it would destroy unrelated later changes.
- *Partial reject.* `confine reject SID path...` drops staged changes for paths: offline overlay mutation (remove the upper
  node, clear the index entry), done by the reviewer. Whole-session reject stays as today.
- *After accept.* Accepted changes are removed from staging (the session's view then shows the host's new state); the
  session stays resumable. Snapshots kept per decision 9.
- Notices (hidden names looked up, flagged reads, Linux refused, unrepresentable metadata) are shown first in review.
  Set-id bits, devices and FIFOs in the change set are refused at accept (upper is nosuid; mknod needs privilege anyway).

**API.** confine.fidl wire major 1 gains (additive): `Changes(sid, paths) -> stream of Change{kind, path, origin, notice,
base, staged, conflict, fds}`; `Accept(sid, selection, flags{FORCE, NO_UNDO, DRY_RUN}) -> (accept_id, results)`;
`Undo(sid, accept_id)`; `RejectPaths(sid, paths)`.

**CLI.**
```
confine diff SID [-u] [--json] [path ...]     # changes, conflicts, notices; -u: content diffs
confine accept SID [--all | path ...] [--dry-run] [--force] [--no-undo]
confine undo SID [accept-id]
confine reject SID [path ...]
```

**Tests** (ATF, guest): change kinds each shown; diff content; accept applies and the host file has the session's content
and the caller's owner; accept as root of a user's session writes as the user (a file only root may write is refused);
conflict (host edits the file during the session) refuses the accept and writes nothing; `--force`; failure midway (a test
hook makes the 3rd change fail) leaves the host as before; undo restores; undo refuses when the host changed after accept;
symlink planted on the host path between check and apply is not followed; set-id file refused; non-ZFS path refused without
`--no-undo`.

**Size.** R1 (offline open, Changes, `confine diff`): M (~900). R2 (applier, snapshot, journal, accept, undo, partial
reject): L (~1,600).

**Files.** lib/libdq/libdq.h, libdq_overlay.c, libdq_overlay_index.c (offline open); lib/libconfine/confine.fidl,
confine_proto.h; usr.sbin/BSDConfine/{bsdconfine.c, spawner.c, new review.c, new apply.c, zfs.c, staging.c, bsdconfine.h,
BSDConfine.8}; usr.bin/confine/{confine.c, confine.1}; tests.

### 3.2 (c) Network beyond none (CF6)

**Exists.** Own vnet per session, loopback only, raw sockets off (session.c:423, 428). `OpenRequest.net` reserved. Allowed host
Unix sockets by hard link (`unix_allow_default`).

**Missing.** Any route out. capslock-agent-gaps 1: "Agent cannot reach a model, tool or gateway over IP".

**Design: N1, the gateway relay (recommended first).** The session keeps **loopback only**: no epair, no address plan, no
route, no pf, nothing to misconfigure. The controller creates, from outside, a listening TCP socket **inside the session's
vnet** on 127.0.0.1:3128 (and ::1) with `jail_socket(jd, ...)` (jail_socket.2: "creates a socket in a prison's VNET, selected
by jfd"; the session jail descriptor is the controller's). For each accepted connection, the controller connects to the
gateway endpoint from confine.ucl (a host TCP address, normally agentgateway or Envoy on host loopback), writes a PROXY
protocol v2 header carrying the session id (and later the SPIFFE id, 3.7), then splices both directions in the kernel with
`SO_SPLICE` (socket.h:183): no byte of payload passes through user space. The session's environment gets `HTTPS_PROXY`,
`HTTP_PROXY`, `ALL_PROXY` = `http://127.0.0.1:3128`, `NO_PROXY=localhost,127.0.0.1,::1`. DNS: none. The view presents a
`/etc/resolv.conf` with no name server (the overlay answers that one name with a file in the session skeleton), so a program
that ignores the proxy fails fast with an ordinary resolver error, and DNS is not an exfiltration path. The gateway resolves
names and decides each CONNECT (Cedar, credential injection, budgets). The controller reads the CONNECT line before splicing
(peek, not consume) to record the destination for the session record and learning mode.
- Who can reach what: the session can reach 127.0.0.1:3128 only; the relay can reach only the configured gateway; no host
  address is in the session's stack. Other sessions are other vnets.
- Lifetime: the listener dies with the jail; splices are torn down when either side closes or the controller exits.

**N2, transparent capture (later, for programs that ignore proxy variables and for OpenShell's `Mediate`).** Same relay,
plus a pf instance in the session vnet (the controller holds a vnet descriptor with `VNR_PF`, vnet_create.2) with `rdr` of
every outbound TCP connection and UDP/53 to the relay's loopback listeners, a default route to lo0 so connects do not fail
with ENETUNREACH, and the original destination taken from pf's state (DIOCNATLOOK) [I: how the controller issues pf ioctls
against another vnet through the descriptor is to be checked; vnet_create.2 lists VNR_PF but I did not find the ioctl path].
DNS queries relayed to the gateway's DNS (agentgateway does not serve DNS [I]; an Envoy `dns_filter` or unbound restricted to
answer, never recurse to the internet). IPv6 and link-local: the session vnet has no non-loopback address, so there is nothing
to block; metadata addresses (169.254.169.254) are the gateway's to refuse.

**N3, attached interface (only if an owner needs raw IP).** epair by `ifnet_create`, one end moved into the session vnet, the
other into a network-only gate prison (`vnet_create`), pf in the gate allowing only the gateway. Not recommended: it is the
OpenShell design, more moving parts, and N1/N2 give the same reachability.

**API.** `OpenRequest.net`: 0 none (default), 1 relay (N1), 2 capture (N2). confine.ucl:
```
gateway { address = "127.0.0.1:15001"; proxy_protocol = true; }   # unset: relay refused
```
**CLI.** `--net=none|gateway|capture`.

**Tests** (guest; a stub gateway = a small TCP echo/HTTP CONNECT server started by the test): `fetch` through the proxy reaches
the stub and the stub sees the PROXY header with the session id; direct `connect` to the host's address fails (ENETUNREACH);
`getaddrinfo("example.org")` fails; `ifconfig` in the session shows lo0 only; a session cannot reach another session's relay;
killing the session closes the spliced connection; with no `gateway` configured, `--net=gateway` is refused at Open.
Throughput check: 1 GiB through the relay at near loopback speed (the splice), controller CPU near zero.

**Size.** N1: M (~700). N2: L. **Files.** session.c (listener, relay loop in the controller's kqueue), new net.c,
overlay_glue.c (resolv.conf substitute), config.c, confine.ucl.5, confine.1, BSDConfine.8, tests.

### 3.3 (b) Declared views

**Exists.** Only the whole-host view, with hidden classes and `--expose` (up to 64 subtrees shown that would be hidden).

**Missing.** A view that holds only listed paths, as OpenShell gives (read_only, read_write, include_workdir) and as KID 10A.3
describes ("the agent's view is the jail root, which contains only what was granted").

**Design.** `view = "host"` (today) or `view = "declared"`:
- Jail root: a `mount_anon(2)` tmpfs, read-only after the skeleton is made, or the existing read-only `skel` nullfs (the
  latter keeps the R layout and its seal order; decision 11), holding only the directories needed as mount points.
- **Base set**: read-only nullfs of the system directories a program needs to run: /bin, /sbin, /lib, /libexec, /usr/bin,
  /usr/lib, /usr/libexec, /usr/share, /usr/local (or a listed subset), and from /etc only a fixed list (resolv.conf from the
  network mode, hosts, passwd/group, ssl, localtime, nsswitch.conf, libmap.conf, login.conf.db, services, protocols). The base
  set is a named list in confine.ucl (`base_set`), so the admin decides it once.
- **Declared paths**, each `{path, mode}`: `ro` (read-only nullfs), `rw` (read-write nullfs: **live**, writes reach the host
  at once, the kernel deciding with the caller's credential), `staged` (writes staged and reviewed): on ZFS a clone of a
  snapshot of the path's dataset, mounted with no path (trustedzfs `tzfs_mount`, mount_anon.2) and the subdirectory nullfs-
  mounted at the path; the change set is `zfs diff snapshot clone` limited to the path, mapped onto the same Change records as
  3.1, and accepted by the same applier. On UFS, `staged` is refused in this mode (use `view = "host"`).
- `$HOME`: `home = "none" | "skeleton" | "ro" | "staged"`; "skeleton" = an empty staged home with the caller's dotfiles copied
  in only if listed (`home_files = [".gitconfig"]`). Agents' own state directories (`~/.codex`, `~/.claude`, `~/.config/goose`)
  are declared paths.
- **dq in declared mode**: the session is attached with a *real* root (no served root), `DQ_ATTACH_F_NODIRS`, and standing
  rules: PASS (subtree) for each declared path and the base set, so those lookups are decided in the kernel; everything else
  posts and is answered ENOENT and recorded (the refusals OpenShell's record wants, and the misses learning mode wants). The
  hidden classes still apply inside declared paths by ERRNO rules generated from the patterns that fall under them (a pattern
  with wildcards under a declared path makes that subtree post instead of PASS) [I: check that ERRNO subtree rules compose
  with PASS subtree rules by longest match, dq.4 "Ancestors" suggests ranking by path].
- Mount events: nullfs mounts are made by the mounter child before the installer runs; nothing is mounted lazily in declared
  mode (no other host mount is reachable).

**API.** `OpenRequest` gains `view uint32` and `paths vector<ViewPath{path, mode}>:64` (additive). **CLI.**
`--view=declared --ro PATH --rw PATH --staged PATH --home=none|skeleton|ro|staged` (repeatable), or from a profile (3.5).

**Tests.** Only declared names exist (`ls /` shows the base set and the declared paths); `/home/other` ENOENT and recorded;
`ro` write is EROFS; `rw` write appears on the host at once; `staged` write does not, appears in `confine diff`, is applied by
accept; a symlink inside a declared path pointing outside resolves to ENOENT (the target is not in the jail root); a hidden
pattern under a declared path still hides; standing-rule counters show declared lookups not posted (F3 effect, with F0's
benchmark rerun in declared mode).

**Size.** V1 (declared ro/rw, base set, standing rules): M-L (~1,300). V2 (staged by ZFS clone, zfs diff to Change records):
M (~800). **Files.** new view.c, session.c (mount order, attach flags), mirror.c (unchanged for host mode), zfs.c (snapshot,
clone, diff), config.c (`base_set`), review.c (V2 changes), confine.1, BSDConfine.8, confine.ucl.5, tests.

### 3.4 (d) Lifecycle, limits, owned handle

**Exists.** Jail by owning descriptor: closing it removes the jail and kills what is left (session.c:433, 1356-1362). The
controller's process descriptor is held by the daemon; a controller that dies takes its jails with it (BSDConfine.8
Failures). No limits beyond the caller's rlimits and login class. No deadline (the daemon arms no timer, TA5,
bsdconfine.c:9-11).

**Missing.** CPU and memory limits per session; a session handle whose close ends the session (today the client going away
only hangs it up, session.c:1060-1074); a maximum time; group kill as a coalition (compose-design 9.3).

**Design, now (L1).**
- rdom: at startup the daemon opens its own domain `confine/` (`RDOM_ROOT` + `RDOM_OPEN` with `RDOM_CREATE`; the daemon is
  root and unjailed) and holds it. Per session, the controller opens child `confine/<sid>` with the limits set **before** the
  jail exists (`RDOM_POLICY`, `RDOM_KNOB_CPU_BANDWIDTH`, quota = cpu × period, period 100 ms; memory when
  `RDOM_KNOB_MEMORY` stops answering EOPNOTSUPP), and passes the domain to `jail_set` as `rdom_fd` in `cf_jail`
  (kern_jail.c:1169). Limits go on the per-session child, which the session never holds: the session holds no rdom descriptor at all. Teardown: after
  the reap, `RDOM_RETIRE`; `cf_recover` retires children whose session is not running. Fail closed: a session that asks for a
  limit the kernel cannot enforce (`kern.rdom.features` lacks the bit, or not ULE) is refused at Open.
- Owned handle: `OPEN_F_OWNED`. The session's lifetime is tied to the client's connection: when the connection closes, the
  daemon sends `CF_CTL_STOP` instead of `CF_CTL_HANGUP`. For API clients (jaild, agent supervisors) that hold the connection
  as their "owning descriptor".
- Deadline: `--timeout DURATION`. Interim: the controller (not the daemon) arms one `EVFILT_TIMER` in its kqueue and stops the
  session when it fires; TA5 was written for the daemon's single thread [I: confirm with the CF design file] (decision 13).

**Design, when compose-design K6 lands (L2, = compose-design U3).** Coalition per session: mint, `SET_DEADLINE` (replaces the
interim timer), `BIND_DOMAIN(co, d)` and close `d` (the coalition owns the domain), `ENLIST(co, jail owning descriptor)`; the
controller holds `co`; the Open reply can return a narrowed duplicate (`CAP_COAL_OBSERVE`, or TERMINATE for an owning client)
as the session handle. One close tears down jail, processes and domain.

**API.** `OpenRequest` gains `limits{cpu_millis, memory_bytes, timeout_ms}` and `OPEN_F_OWNED`. **CLI.** `--cpu 2.0
--memory 4G --timeout 8h`.

**Tests.** A CPU burner in a session with `--cpu 0.5` gets about half a CPU (control: without); `jls -j confine_<sid> rdom_id`
is the session's domain and is retired after the end; Open refused when the knob is unsupported (a test kernel without the
feature); owned client killed → session aborted, staging kept; timeout fires and the session ends aborted with reason
"timeout".

**Size.** L1: S-M (~500). L2: S-M (~400) after K6. **Files.** session.c (`cf_jail`, kqueue), new limits.c, bsdconfine.c
(owned, recover sweep), confine.fidl, confine.c, man pages, tests.

### 3.5 (g) Profile file (CF5)

**Exists.** `OpenRequest.profile` reserved. Nothing parses one.

**Design.** A profile is a UCL file, schema `org.5bsd.confine-profile/1`, a subset of KID's `5bsd.agent-profile/1` (10A.10)
that confine can enforce now; fields it cannot enforce yet are refused, not ignored:
```
schema = "org.5bsd.confine-profile/1";
name = "acme/coder";
view { mode = "declared"; base = "default";
       paths = [ { path = "/work/acme"; mode = "staged"; }, { path = "~/.codex"; mode = "staged"; } ];
       home = "skeleton"; home_files = [".gitconfig"]; expose = []; }
network { mode = "gateway"; }
limits { cpu = 2.0; memory = "4G"; timeout = "8h"; }
environment { drop = ["OPENAI_API_KEY", "ANTHROPIC_API_KEY"]; set { NODE_USE_ENV_PROXY = "1"; } }
lifecycle { wait_all = true; owned = false; }
review { accept = "manual"; }          # "manual" only in this version
```
- Where: admin profiles in `/etc/confine/profiles/NAME.ucl` (root-owned, by name); a user may pass a path to a profile they own.
  A user profile can only express what the user could ask on the command line; keys that widen (extra allowed host sockets,
  `mirror_include`, a non-default gateway) are admin-only and refused in a user profile.
- Applied by the daemon at Open, merged with command-line options (command line may narrow, never widen an admin profile:
  decision 15); the profile's SHA-256 and name are recorded in the session header and shown by `confine show`.
- `confine profile check FILE` validates without running.

**Tests.** Unknown key refused; admin-only key in a user profile refused; profile applied (view, net, limits all read back);
command line narrowing accepted and widening refused; digest in the header.

**Size.** M (~700). **Files.** new profile.c, config.c, bsdconfine.c (`cf_open`), confine.c, new confine-profile.5,
examples in share/examples/confine/.

### 3.6 (h) Unmodified agents end to end

**Exists.** Native ports: misc/codex 0.177.1 (Rust), misc/goose-cli 1.63.0 (Rust), misc/claude-code 2.1.337 (Node) [V,
their Makefiles]. net/agentgateway 1.8.1 (AGW-4 132/132, 5bsd-status.md:43).

**What breaks today, and what fixes it.**

| Need | Today | Fixed by |
|---|---|---|
| reach the model API | loopback only | N1 relay + gateway; API key injected by the gateway, never in the session's environment (profile `environment.drop`) |
| proxy honoured | Codex and Goose use reqwest, which reads `HTTPS_PROXY` [I]; Claude Code reads `HTTPS_PROXY` [I]; plain Node `fetch` needs `NODE_USE_ENV_PROXY=1` [I] | N1 environment; profile `environment.set` |
| TLS to the gateway | CONNECT passes TLS through; credential injection needs the gateway to terminate TLS | gateway in intercept mode with a session CA: the view adds the CA to `/etc/ssl/cert.pem` by substitution and sets `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS` (decision 17) |
| state across runs (login, history, settings) | each run is a new staging | resume (4.2) or `staged` declared paths |
| own sandboxes | Codex uses Landlock/seatbelt, Claude Code bubblewrap/seatbelt; none exists here | run them with their sandbox off; confine is the sandbox (document per agent) |
| terminal UI | pty relay exists | — |
| git over ssh | `SSH_AUTH_SOCK` dropped | intended; HTTPS through the gateway |
| results back to the repository | staging only | review/accept (3.1) |

**Deliverable.** `share/examples/confine/profiles/{codex,claude-code,goose}.ucl`, a section "Running coding agents" in
confine.1, and one guest job per agent: install the port's package, start agentgateway with a **mock model backend** (a small
HTTP server answering the provider's chat API with a canned tool call: "write hello.c and run cc"), run the agent
non-interactively (`codex exec`, `goose run -t`, `claude -p`) under its profile, then assert: the mock saw requests carrying the
session id; `confine diff` lists hello.c; direct egress failed; accept applies it.

**Size.** M (~600, mostly test harness and profiles). Depends on 3.1, 3.2, 3.5 (and 3.3 for declared profiles).

### 3.7 (e) Session identity and record

**Exists.** The session jail is named `confine_<sid>` with a 128-bit random sid (session.c:1167-1172). SPIRE's agent can
attest callers by `unix:jail:<name>` with `jailed_callers = "qualify"` (spire README.5BSD "Jails", "Carrying an agent session's
id"). The header session.ucl records uid, state, command, dataset, expose list.

**Design (I1).**
- **Record**: the header gains jid, jail name, start and end times, the caller's audit token (pid, uniqueid, image id), the
  responsible process, rdom id, profile name and digest, view and network mode, gateway destinations (from the relay), the
  OES event id range of the session's lifetime (first and last event id read from oes(4) at start and end [I: the API to read
  the current event id is to be checked]), and the accept history. `confine show SID [--json]` prints it, read back from the
  kernel where live (jail_get, RDOM_INFO), as jaild's `measure` does (openshell DESIGN 4).
- **SPIRE**: BSDConfine holds no SPIRE credential. A configured hook (`session_hook = "/usr/local/libexec/confine-spire"`,
  admin only) is run by the daemon, unjailed, as a configured user, with the record as JSON on stdin at start (before the first
  process runs, so the entry exists when the agent asks) and at end; the shipped example creates and deletes the entry
  `spiffe://<td>/agent/<profile>/session/<sid>` with selector `unix:jail:confine_<sid>`. The SPIRE agent's public socket is
  reachable through `unix_allow_default` (already supported). A hook that fails refuses the session when the profile says
  `identity.required = true`.
- **Gateway**: the relay's PROXY v2 header carries the session id and the SPIFFE id as TLVs, so the gateway knows the session
  from the host, not from anything the session sends. Later, `wl_attest` (KID ID1) replaces the header with a kernel record.
- **OES**: the session's processes are all in jail `confine_<sid>`, so a jail-scoped OES client selects them; the record holds
  the event id range. Lineage: lineaged's `-j JAIL` point is "jail built, no process yet" (openshell DESIGN 5), which is
  session.c before the installer's go (a hook point next to the SPIRE hook).

**Size.** S-M (~500). **Files.** staging.c (header v2), session.c, bsdconfine.c (hook), net.c (TLVs), new confine-show in
confine.c, man pages.

### 3.8 (f) Learning mode and report (CF3)

**Exists.** The controller sees every lookup with operation and flags; notices; the hidden-names list at the end.

**Design (LM1).**
- `confine run --learn` (host view only: declared views decide most lookups in the kernel and would not see them). The
  controller aggregates, in memory, per (path, class): read, write, create, delete, exec, list, connect-unix, bind; per exec:
  image path, SHA-256, interpreter, ABI; per relay connection: destination host:port; per hidden or refused name. It writes
  `meta/learn.ucl` (root 0600, outside anything the session can reach) at the end of each run; resumed runs merge.
- `confine report SID [--json]`: programs (tree from responsibility and exec records), files by class with secrets and hidden
  names first, network destinations, refusals, and what the report cannot see (descriptors received over sockets, code that
  did not run).
- `confine profile SID > p.ucl`: a *proposed* profile: directories collapsed by a rule (a directory with more than K entries
  touched becomes one path; reads under the base set fold into `base`), writes become `staged`, destinations listed as a comment
  for the gateway's policy. Never includes hidden or flagged names, never applied automatically (capslock-agent-gaps 9 "Rules to
  keep it honest").

**Size.** M-L (~1,200). **Files.** new learn.c, overlay_glue.c (record hook in the policy callback), session.c, confine.c.

### 3.9 Smaller items found while reading

- `confine list` shows no space used: add the staging dataset's `used` and the snapshots it holds (4.4).
- Root `jexec` into `confine_<sid>` today places an **unattached** process in the jail (it sees R itself). Binding the session
  jail as a served jail (4.3) closes it as a side effect (dq.4 Served jails: "a bound jail never holds an unattached process").

---

## 4. Owner questions 1 and 3: enter, resume, fixed base

### 4.1 Terms

A **workspace** is one staging tree (`<staging_root>/<sid>`): upper, index, header. A **run** is one controller with one jail
over it. Today workspace = run. Proposed: a workspace has runs `1..N`; only one is live at a time.

### 4.2 Resume an ended workspace: `confine run --resume SID -- cmd`

- **Who**: the caller's uid must equal the workspace's uid **and** the caller's credential must be the same as the recorded
  one in the parts that decide access: gid, groups, login class, MAC label (cf_admit already reads all of them, bsdconfine.c:456).
  Root may resume only root's workspaces; to work on a user's workspace root uses review/accept/reject, never run (decision 18).
  Otherwise EPERM with the field that differs.
- **State**: ended or aborted (not running, not being reviewed or accepted); an *unclean* workspace (F5) is refused.
- **Lock**: the controller takes `flock(LOCK_EX | LOCK_NB)` on `meta/index` before opening the overlay and holds it for the
  run; review/accept/reject take it too. EBUSY otherwise. One live controller per workspace, always: the overlay's in-memory
  state (index map, object table, directory locks, the single index appender) cannot be shared (libdq_overlay_index.c:14-19).
- **Integrity**: staging is root 0700 and reachable by no host user (BSDConfine.8); on ZFS each run ends with
  `zfs snapshot <ds>@run-<N>`, and resume checks that the dataset's `written@run-<N>` is 0 (nothing touched the workspace
  between runs) else refuses (decision 19). The index is reconciled (`dq_overlay_reconcile`, existing).
- **Same view**: the header records every option that shapes the view: expose list (already, session.c:976-983), view mode
  and declared paths, network mode, profile digest, base snapshots (4.4), environment drop list, interpreters. Resume reuses
  them exactly. Changing one needs an explicit option (`--expose` adds, `--unexpose` removes) and is recorded per run. The
  configuration's hidden classes are those of today's confine.ucl: if they became stricter, a name visible in run 1 is hidden
  in run 2, also for its copied-up node (the policy judges the host name `n_lpath`, libdq.h:842-849), so a secret copied up
  under `--expose` in run 1 is not shown in run 2 without the same `--expose`.
- **Header v2**: `runs = [{n, start, end, how, status, command, options}]`, `state` gains `idle` (ended, resumable).
  `confine list` shows workspaces with their run count.

### 4.3 Enter a running session: `confine exec SID -- cmd`

- Today the session jail admits whoever root `jexec`s and the installer is attached explicitly
  (`dq_attach_starts_flags`, session.c:1268). Proposed: create the session jail with `dq.supervised=1` and bind it with
  `DQ_IOC_JAIL_BIND` and `djb_rootfd` = the overlay's root before the installer enters (dq.4 Served jails). Every entrant is then
  attached with the served root; `DQ_JAIL_ENTER` records tell the controller who came in. The installer enters by
  `jail_attach_jd` as today and is attached by the kernel instead of by the controller.
  [I: the binding requires "no child jails" for a served root; children.max=0 already holds. The actor jail is a sibling, not
  a child. To check: E4 refuses an entrant that already has a served root, so the installer must not be attached before
  entering; it is not.]
- A new process needs a single-threaded forker (the controller is multi-threaded once the overlay runs; M13). The controller
  forks a **launcher** before its threads start, next to the signaller: unjailed, root, single-threaded; on request from the
  controller it forks an installer that runs `cf_cred_pre`, enters the jail, `cf_cred_post` and execs, as `cf_installer_main`
  does (session.c:613-680).
- **Who**: as resume: same uid and same access credential; the new caller's audit token becomes the responsible process of
  the new process (responsibility_set, as for the first).
- **Lifetime**: a session started with `--wait-all` (or profile `lifecycle.wait_all`) lives while any process lives; without
  it, the first process's exit ends the session and kills entered processes (as today). `exec` into a session that is ending
  fails with ESRCH.
- **Terminal**: the entering client's descriptors, with a pty of its own if one is a terminal (the same code as Open).
- **Protocol**: `Exec(sid, argv, env, cwd, token, fd0..fd2) -> Started` and `Wait` per process id.

### 4.4 A fixed base: snapshots as the lower layer

**The problem.** A copy-up records the host node it was made from; a whiteout hides a host name; a redirect moves a host
directory. If the host changes between runs (or during one), the view combines a staged file made from version 1 with host
neighbours at version 2: an overlay over a moved lower layer. Today only accept's conflict check would notice (libdq_overlay_copy.c:254-257
names it).

**Design: `base = "snapshot"`.**
- When the session first reaches a host mount (the existing lazy mirror point, `cf_mirror_ensure`, mirror.c), and the mount is a
  ZFS dataset, the controller takes `zfs snapshot <ds>@confine-<sid>` (root, by the mounter's parent) and mirrors
  `<mountpoint>/.zfs/snapshot/confine-<sid>` (read-only by nature) instead of the live mount; R itself (the root dataset) is
  snapshotted before the first process runs. Non-ZFS mounts (tmpfs, devfs, UFS) stay live and are listed in the header as
  `live_bases` so review can warn.
- The header records `bases = [{mountpoint, dataset, snapshot, guid, createtxg}]`. A resumed run mirrors the same snapshots, so
  it sees exactly what run 1 saw.
- The lower layer is then immutable: the copy-up base needs no hash (F2), and the change set compares against an unchanging
  base.
- **Drift at review**: for each change, compare the snapshot's node with the live host node (identity, then content): equal =
  clean; different = **conflict** (changed on both sides) or **host-only** (host changed a name the session did not touch:
  nothing to do, shown on request with `confine diff --drift`).
- **Rebase**: `confine rebase SID` (or `run --resume --rebase`): takes new snapshots, and for each staged change checks the new
  base: unchanged base → the change moves over; changed base → conflict, reported, the staged node kept as `path` and the
  workspace marked "has conflicts" until each is resolved (`confine resolve SID path --take-session|--take-host`). Rebase is
  offline (reviewer child), under the workspace lock.
- **Space and cleanup.** A snapshot costs nothing at creation and then holds every block the host frees afterwards on that
  dataset: space = host churn since the session started. Bounds in confine.ucl: `base_snapshot_max_age` (default 7 days) after
  which the workspace must rebase or is marked expired (review and accept still work against the live host, resume does not);
  `base_snapshot_max_bytes` per uid. `confine list -v` shows `written` per snapshot. Snapshots are destroyed at reject, at
  expiry, and when no workspace references them (refcount in the header of each workspace; `cf_recover` collects orphans named
  `confine-*`). Accept snapshots (3.1) are separate (`confine-<sid>-a<N>`, decision 9).
- **Privacy cost (to weigh).** A snapshot of `/home` retains other users' deleted files while it lives, and `zfs list -t
  snapshot` shows that a session exists. Mitigation: snapshot only datasets the session reaches; never snapshot a dataset that
  holds only hidden names for this caller (other_homes) unless `--expose`d; short max age. This is why decision 6 asks whether
  snapshot is the default.
- Cost of `zfs snapshot`: a transaction group sync, tens of milliseconds to seconds under load [I]; the lookup that first reaches
  a dataset waits for it. R's snapshot is taken during setup.

### 4.5 Review and accept after several runs

The change set is always cumulative: upper versus base. With ZFS, each run's end snapshot `@run-<N>` of the upper dataset
gives per-run views: `confine diff SID --run N` = `zfs diff @run-(N-1) @run-N` mapped to Change records (which runs touched a
file is shown as a column). Accept applies the cumulative state of selected paths; there is no partial accept "of run 2 only"
(it would need replay; decision 20). After accept, the accepted paths leave staging, so the next run starts from the host's new
state for those paths.

### 4.6 Branches (optional)

`confine run --from SID` = a new workspace whose upper is a ZFS clone of `@run-<N>` of SID's upper plus a copy of the index,
same bases: parallel agents from one starting point, each with its own review. Cheap on ZFS, refused elsewhere. (decision 21)

### 4.7 Tests for 4.x

Resume sees run 1's files and deletions; resume as another user EPERM; resume while running EBUSY; resume after the dataset was
modified between runs refused; `exec` into a running `--wait-all` session sees the same staged files and its writes are in the
same change set; `exec` by another uid EPERM; root `jexec` into a session is attached (lookups of a hidden name ENOENT); with
`base=snapshot`, a host edit after the start is invisible inside the session and in a resumed run, and is a conflict at
accept; rebase moves an untouched change and reports a both-sides change; snapshots are destroyed at reject; expiry blocks
resume and not review.

**Sizes.** R3 (header v2, resume, lock, run snapshots): M (~900). R3b (served jail binding, launcher, `exec`): M (~800).
R4 (snapshot base, drift, rebase, cleanup): L (~1,300).

---

## 4A. Stateful containers: a session as base + recorded delta (owner framing, 12-26)

**The model.** A workspace (4.1) is a value: **base** (the snapshot ids of 4.4, or for declared views the snapshot each clone
came from) + **delta** (upper and its index, or the clones) + **header** (options, runs) + **record** (3.7, the learning log,
the read log below). Everything a later step needs is in those four, so a workspace can be stored, described, analysed,
resumed (4.2), branched (4A.1), moved (4A.2) and merged into the host (accept, 3.1) or into another workspace (4A.1). It is a
*file-system* state, not a machine state (4A.5).

### 4A.1 Branch, compare, merge

- `confine branch SID [NAME]` gives a new workspace SID2: on ZFS, `zfs snapshot <upper>@branch-<n>` and `zfs clone` it as
  SID2's upper; the index file copied under the workspace lock (it is append-only, so a copy at the snapshot point is
  consistent); same bases; header with `parent = {sid, run, snapshot}`. Two runs from one state, each with its own review.
  Non-ZFS staging: refused (decision 25).
- `confine compare SID1 SID2`: both change sets relative to their common base (same `bases` required), classified per path:
  only in 1, only in 2, same in both (content equal), different (both changed). Content diffs as `confine diff -u`.
- `confine merge SRC DST [path...]`: offline, under both locks: SRC's changes since the common ancestor applied to DST's upper,
  with accept's pre-check rules (a path changed in both since the branch point is a conflict, never resolved silently), by a
  reviewer child that writes only into DST's upper as DST's owner, so no authority beyond the two sessions. Merge into the host
  is accept.
- Cost: branch is O(1) space on ZFS until the branches diverge.

### 4A.2 Export and import as a signed bundle

- `confine export SID -o FILE [--with-base]`, made by the reviewer child and written to a descriptor the client passes (so the
  file lands where the caller may write): a pax stream of
  1. `manifest.ucl`: format `org.5bsd.confine-bundle/1`, sid, header, the bases as `{dataset, snapshot, guid, createtxg}`, host
     identity (hostid, 5BSD version), profile and digest, runs, the record, and the SHA-256 of each member;
  2. the delta: on ZFS a raw `zfs send` of the upper dataset's last run snapshot (properties such as setuid=off travel) plus the
     index; on UFS a pax archive of upper with ACLs and extended attributes plus the index;
  3. with `--with-base`, `zfs send` of each base snapshot (large: for archives, not for moving between hosts built from one
     image);
  4. `signature`: a detached signature over `manifest.ucl`, which pins every member by hash. Key: the daemon's confine signing
     key, as a crypto descriptor once KID section 6 lands, until then an Ed25519 key in `/etc/confine/bundle.key` through libcrypto
     (decision 26). The signature says "this host's BSDConfine produced this workspace", not that its content is good.
- `confine import FILE`: verify the signature against `bundle_trust` keys in confine.ucl and every member hash; refuse set-id
  files and devices in the delta; `zfs receive` into a new workspace under the staging root (never a path the bundle names);
  owner mapped to the **importing caller**, never the bundle's uid (decision 27). Bases: if the target has snapshots with the
  same guids (a fleet from one image), the workspace is resumable as is; else it is imported **detached**: reviewable and
  acceptable with every change checked against the target's live host (3.1 conflict rules), resumable only after `confine
  rebase` (decision 28).
- `confine export --record-only`: manifest and record without the delta, as the session's evidence for archiving.

### 4A.3 Analysis view

`confine analyze SID [--json]` joins four sources, all recorded outside the session:

| Question | Source | Exists? |
|---|---|---|
| what changed | the change set (3.1), per run (4.5) | change set yes (libdq); per run with R3 |
| what was read | a **read log**: the controller records each lookup that resolved to an existing file for a read-class open or an exec (path, run, first time, count) in `meta/reads.log` (root 0600), bounded by `read_log_max` with a count of the rest; one append per first lookup of a name, repeats counted in memory | no; shares LM1's code path |
| which process did what | OES events of jail `confine_<sid>` in the record's event-id range (3.7); process tree from responsibility and exec events | OES yes; the join is new |
| what left through the gateway | the relay's per-connection log (destination, bytes each way, start, end) and the gateway's request log (method, host, path, decision, bytes, credential injected) joined by the session id in the PROXY header | with N1 and I1 |

Output: a timeline per process and a summary (files written; files read by class, hidden and secret first; programs run;
destinations; refusals). Printed with it, what it cannot show: the content of reads (names only), intermediate writes later
overwritten in the session (final state only, unless the path was inspected, 4A.4), traffic inside TLS the gateway did not
terminate.

### 4A.4 Inspection mode: chosen paths answered by proxy

**Mechanism** [V, dq.4 DESCRIPTION]: answering a lookup with `DQ_RESOLVE_FD` gives the requester a **served file**, a struct
file with no vnode whose read, write, attribute calls, fsync, locks and space calls become events the controller answers.
libdq's `dq_serve_file()` already answers those events from a real backing descriptor (libdq.h:618-660). For an inspected path
the overlay opens the real node (upper, or lower; a write-class open copies up first as today) as the backing file and answers
each event from it after the inspection policy has seen it.

**Per operation the policy can**: log (process, operation, offset, length, optionally a hash), deny (an errno), substitute
(serve a placeholder file, for example OpenShell-style `openshell:resolve:` placeholders that the gateway resolves, openshell
DESIGN 1), or filter (serve transformed bytes on read, such as a redacted credential line; never on write, since the session
would then not hold what it wrote).

**Cost.** Every read and write on an inspected descriptor is one round trip carrying at most `kern.dq.max_io` bytes (131072
on this host): a 1 MiB read is 8 round trips and a copy through the controller. With `DQ_CACHE_DATA` a reread of cached pages
posts nothing (dq.4 "The data cache"), so "log the first read of each page" is cheap, but rereads are then not seen; log mode
`every` turns the data cache off. mmap of a served file is page-served [I: check the served-file mmap policy]. Everything not
inspected stays REAL and kernel-direct (2.1). Inspection is for small sensitive files (secrets, credentials, tokens, configs),
not for trees an agent builds in.

**Policy language**, in the profile (3.5), with the fnmatch(3) FNM_PATHNAME patterns of confine.ucl's classes; first match wins:
```
inspect = [
  { match = "~/.aws/credentials";   action = "substitute"; with = "/etc/confine/placeholders/aws-credentials"; },
  { match = "*/.env";               action = "log";  content = "sha256"; },
  { match = "/etc/ssh/ssh_config";  action = "log"; },
  { match = "~/.config/*/token*";   action = "deny"; errno = "EACCES"; },
  { match = "/work/*/secrets/*";    action = "filter"; filter = "redact-keys"; },   # named, built-in filters only
];
```
Inspected names appear in the analysis view with each operation. In the host view every lookup reaches the controller already;
in a declared view, an inspected pattern turns its subtree's standing rule from PASS to "post", so its lookups reach the
controller.

**Tests.** A read of an inspected file is logged with offset and length; a denied path is EACCES; a substituted file shows the
placeholder; a write to an inspected file is logged and is in the change set; 1 MiB read throughput inspected versus REAL (F0
extension); a file next to an inspected one generates no events (counter unchanged).

### 4A.5 Honest limits

- **Process memory and kernel state are not captured.** A workspace holds files only. Running processes, open sockets, pipes,
  ptys, timers, SysV IPC and the jail's network state end with the run; 5BSD has no process checkpoint/restore (nothing like
  CRIU). Resume starts *new* processes on the saved files; an agent resumes only as far as it keeps its own state in files (A1
  checks this per agent).
- **For full machine state**, use the VM isolation mode (KID 10B.4, D19): one bhyve VM per agent with bhyve checkpoint and suspend
  (`bhyvectl --checkpoint`, `--suspend`, usr.sbin/bhyvectl/bhyvectl.8; built only with `MK_BHYVE_SNAPSHOT`, off by default,
  docs/bhyve-virtio-state-nested-architecture.md:136-151) and its disk as a ZFS volume whose snapshots play base and delta. A
  separate design (profile `isolation = "vm"`), not in these slices (decision 32).
- **Actions outside the file system are not reversible.** Network calls, API requests, messages, spending happen when they
  happen. They are recorded (relay and gateway logs, 4A.3) and can be gated *before* they happen (gateway policy, approval
  grants, KID 10A.7), never undone by reject or undo. Writes to live `rw` declared paths are immediate too and not in the delta.
- **Records are as complete as their sources**: the read log covers lookups the controller saw (not reads through descriptors
  held before or received over a socket); OES covers what OES reports; a program may act differently when watched.
- **Bundles carry files and records, not trust**: the signature proves where a bundle was made; an import is reviewed like any
  session.

### 4A.6 Slices

| Slice | Content | Size | Depends |
|---|---|---|---|
| S1 | branch, compare | M | R3 (ZFS run snapshots) |
| S2 | merge workspace into workspace | M | S1, R2 (pre-check) |
| S3 | export, import, signing, detached import | L | R3, R4 (bases) |
| S4 | read log, `confine analyze` (OES, relay and gateway joins) | M-L | LM1's code path, N1, I1 |
| S5 | inspection: served files from a backing descriptor; log, deny, substitute; profile rules | L | P1, F0 |
| S5b | named built-in filters | M | S5 |

Placement in the section 6 order: S1 with R4, S4 with LM1, S5 after P1, then S3 and S2.

### 4A.7 Decisions (continuing section 8)

25. **Branch on ZFS only** (no deep copy on UFS). Recommended: yes.
26. **Bundle signing**: an Ed25519 file key now, a crypto descriptor when KID section 6 lands. Recommended: yes.
27. **Import maps the owner to the importer**; a bundle's uid is never applied. Recommended: yes.
28. **Detached import** (bases not on the target): reviewable and acceptable; resumable only after rebase. Recommended: yes.
29. **Read log**: on in learning mode, opt-in otherwise. Recommended: yes.
30. **Inspection actions** in the first version: log, deny, substitute; filter later. Recommended: yes.
31. **Inspection log content**: names, offsets, lengths and SHA-256 by default; raw bytes only with an explicit per-rule cap
    (they may be secrets). Recommended: yes.
32. **Machine-state capture** belongs to a VM isolation mode designed separately; no process checkpoint work in confine.
    Recommended: yes. (4B.3 adds *observation* of process state, which is not checkpointing.)

---

## 4B. ZFS, networking and jail state capture (owner, 12-26)

### 4B.1 ZFS end to end: let ZFS do what it already does

**The key change: a clone view in place of the overlay on ZFS hosts.** Today the lower layer is the live host and the upper
layer is a separate dataset holding copied-up files; libdq's index records whiteouts, redirects and base identities, and every
lookup is walked in user space (section 2). On a ZFS host, all of that is what a **clone** already does at block level:

- At session start (one `zfs snapshot -r` per pool, or an atomic `zfs program` channel program that snapshots and clones in one
  transaction group [I: zfs program availability in base to check]) every host dataset the view needs is snapshotted as
  `@confine-<sid>` and cloned **read-write** into `<pool>/confine/<sid>/<n>` (`mountpoint=none`, `setuid=off`, `devices=off`,
  `exec` per profile), mounted with no path (trustedzfs `tzfs_mount`, mount_anon.2) and nullfs-mounted into R at the dataset's
  place. Non-ZFS host mounts (tmpfs /tmp, /dev) are replaced by session-own mounts (a fresh tmpfs, the session devfs).
- Writes go straight to the clone, at kernel speed: no copy-up (a 1 GiB file modified in one block costs one block), no actor,
  no fsync per mutation, no user-space walk. Deletions and renames are real. Hard links, xattrs, ACLs are kept exactly.
- dq stays attached with a **real** root, for what only a controller can do: hidden names (standing ERRNO rules; a glob pattern
  makes its directory post), learning and read logs (post and answer PASS: one round trip, no user walk, the kernel walks once),
  inspection (4A.4).
- Base = the origin snapshots: fixed by construction (4.4 falls out for free). Resume = mount the same clones. Branch =
  snapshot the clones and clone again (4A.1). Bundle = `zfs send -i @confine-<sid> clone@run-N`, an incremental stream from the
  base (4A.2), received on another host as a clone of its own copy of the base (same guid).
- The libdq overlay stays for non-ZFS hosts and for staging that cannot be in the dataset's pool (decision 33).

**zfs diff as the change-set source.** `zfs diff <origin@confine-sid> <clone>` lists `+` created, `-` removed, `M` modified,
`R` renamed, per file, with `-F` the type. Exact for: which names were created, removed, renamed, and which inodes changed.
**Not exact**, so the change set adds a check per entry:
- `M` does not say content versus metadata: compare size and content (block-level compare of the two versions, cheap for
  unchanged blocks) and stat fields to classify MODIFIED versus META;
- a file rewritten to identical content is still `M`: dropped by the content compare (TO7 semantics);
- a directory is `M` whenever an entry changes: reported only if its own attributes changed;
- a rename reported `R` in one diff may be a remove and create when the inode was replaced: shown as what it is;
- hard links show as the inode with several names; accept treats each name;
- needs both datasets in one lineage (clone of the snapshot): fine for clones, not usable between the live host and anything.
In overlay mode, `zfs diff upper@run-(N-1) upper@run-N` gives per-run changes *of upper* only; whiteouts and redirects still come
from the index.

**What our index must still keep.**
- Clone mode: nothing for the view. The workspace keeps only the header (bases with guids and createtxg, clone names, runs,
  options) and the record (reads, notices, hidden names, inspection log, relay log). The libdq index is not used.
- Overlay mode (non-ZFS): as today: whiteouts, redirects, base identities, copy-up and mutation intents.

**Quotas and reservations.** Each workspace is a parent dataset `<pool>/confine/<sid>` with `quota` (all its clones, run
snapshots and children; a clone's charge is only the blocks written since its origin) and optionally `reservation` for
guaranteed space; `confine.ucl`: `workspace_quota` default and `uid_quota` (a per-uid parent `<pool>/confine/u<uid>` with a
quota caps all of a user's workspaces). Relation to rdom: rdom limits CPU and memory (and later I/O bandwidth: rdom-coverage
14.4 lists `IO_MAX on its staging dataset`, not built); **disk space is ZFS's**, not rdom's. The session sees ENOSPC/EDQUOT at
the quota, as on the host. Base snapshots are charged to the host datasets, not the workspace (decision 36).

**Encryption.** Overlay mode: the upper dataset can be created with its own key (`encryption=on`, `keyformat=raw`, key from
the daemon through stdin of zfs(8) or libzfs_core), held in daemon memory while the workspace is mounted, stored wrapped in the
header with a key the host holds (a crypto descriptor once KID 6 lands); `confine reject` destroys the key first: crypto-erase.
Clone mode: a clone inherits its origin's encryption root; whether `zfs change-key` can make a clone its own encryption root
is [I] (to check in OpenZFS before promising per-workspace keys there). Bundles: `zfs send --raw` keeps blocks encrypted, so an
archive never holds plaintext (decision 37).

**Holds.** Every snapshot a workspace references gets a user hold `zfs hold confine-<sid> <snap>`: base snapshots in overlay
mode, run and branch snapshots, accept snapshots (3.1). An admin `zfs destroy` then fails with "dataset is busy" instead of
breaking a workspace; holds are released at reject, expiry or when the last referencing workspace goes. (Clones already pin
their origin; the hold makes the reference explicit and visible in `zfs holds`.) `cf_recover` releases holds named
`confine-<sid>` whose workspace no longer exists.

**libzfs_core instead of spawning zfs(8).** zfs.c spawns zfs(8) because "the FIDL runtime's include path puts the kernel tree's
sys/ ahead of OpenZFS's libspl types" (zfs.c:9-16). Clone mode issues many more ZFS operations per session (snapshot, clone,
hold, diff, send). Fix the cause: build the ZFS part as a separate object (a small `libcfzfs` or a separate .c compiled with
OpenZFS include paths only and no FIDL headers), exposing the few calls BSDConfine needs (lzc_snapshot, lzc_clone, lzc_hold,
lzc_release, lzc_destroy, lzc_send/receive); `zfs diff` stays a spawned `zfs diff -FH` (libzfs, not libzfs_core) (decision 38).

**Sizes.** Z1 clone view (snapshot, clone, anon mounts, real-root attach with standing rules, zfs diff change set): L.
Z2 quotas, holds, encryption (overlay mode): M. Z3 libzfs_core object: S-M. Z1 replaces R4 on ZFS hosts and simplifies V2,
S1, S3.

### 4B.2 Each session its own network, one way for every sandbox

**Principle (shared with k8s-net and openstack-tenant).** Every sandbox has its **own VNET**, always (confine already does:
session.c:428). Policy never lives in the sandbox's own stack (it is untrusted); it lives on the **host end of the sandbox's
epair**, in the host-side vnet, one pf anchor per host end. That is k8s-net 2.2 ("Pods are untrusted, so rules must not live in
the pod's own vnet ... interface-scoped rules cannot be bypassed by forging an address, antispoofing one rule per pod ... fail
closed if `pfil_member`/`pfil_local_phys` is 0") and openstack-tenant's VNET jails with an epair per port (DESIGN 2.1, 1). confine
adopts the same layout instead of inventing a third.

**confine's two attachment modes over the same own VNET:**

| Mode | What the session has | Egress control | When |
|---|---|---|---|
| `relay` (N1, 3.2) | loopback only; a listener placed in its vnet by `jail_socket` and kernel-spliced to the gateway | no L3 path exists | default for agents: nothing to misconfigure |
| `attached` (replaces N3) | own address (IPv4 /31 point-to-point or a bridge address, IPv6 ULA), its own routes (default via the host end) and its own pf rules on the host end | host-side anchor `confine/<sid>`: antispoof; pass to the gateway's address and ports (TCP, and UDP/TCP 53 to the gateway's DNS); block everything else, including the host, other sessions and metadata addresses | programs that need real IP (no proxy support), OpenShell's capture, a service the agent must expose to the gateway |

**Attached mode, mechanics.**
- Interfaces by descriptor: the controller creates an epair with `ifnet_create("epair", ...)` (lib/libsys/ifnet.2), moves end b
  into the session vnet (`VNR_IFMOVE` on the session's vnet descriptor, vnet_create.2) and configures it there through the vnet
  descriptor (address, route), never running ifconfig(8) as root [I: the exact ioctls through the descriptor to check in ifnet.2].
- Host end: in **point-to-point** form (recommended for confine: no L2 shared between sessions, no ARP or ND between them) the host
  end gets the /31 peer address and the host routes the session's /31 to it; in **bridge** form the host end joins bridge
  `confine0`, the k8s-net layout exactly, with its two sysctls (decision 39).
- Addresses from `network { prefix4 = "10.77.0.0/16"; prefix6 = "fd77::/48"; }` in confine.ucl, one /31 and one /64 per session,
  recorded in the header; released at the end.
- Gateway: agentgateway (or Envoy) listens on the host's address of the confine network; DNS answered there by a resolver that
  forwards only for the gateway's allow-list (a separate decision of the gateway's policy).
- pf: the controller loads `confine/<sid>` with `pfctl -a confine/<sid> -f -` semantics (one transaction) through /dev/pf
  (DIOCXBEGIN/DIOCXCOMMIT); refuses to start the session if the anchor point `confine/*` is absent from the main ruleset or pf
  is disabled (fail closed, as kube-pfnet). Removed at the end and swept by `cf_recover`.
- Forwarding: only the session's /31 to the gateway address is reachable; `net.inet.ip.forwarding` may stay 0 when the gateway is
  a local address (no routing needed); if forwarding is on for other reasons, the anchor's block rules still hold.

**One way to give a sandbox its own network.** A small shared C library, `libsbnet` (proposed, lib/libsbnet), with three calls
used by BSDConfine, jaild and (through a cgo wrapper or the CNI plugin) kube-pfnet's `pfnet-gate`:
`sbnet_attach(vnet_fd, spec, &att)` (epair by descriptor, move, address, route, host end in ptp or bridge form),
`sbnet_anchor_load(att, anchor, rules)` (one transaction), `sbnet_detach(att)`. Anchor naming convention:
`<owner>/<sandbox>` (`confine/<sid>`, `kube-netpol/<ifname>`, `openshell/<tenant>/<session>`), all under one main-ruleset hook.
k8s-net keeps its CNI bridge plugin for pods (Kubernetes semantics) and uses the same anchor placement; openstack-tenant keeps
OVS ports, with the same rule "policy on the host end". The shared part is the convention and the fail-closed checks; the
library is for C consumers (decision 40). Coordination: k8s-net and openstack-tenant owners review the convention before any
code (no shared files are touched by confine).

**Size.** NA1 attached mode (ptp form, anchor, address plan): M-L. NA2 libsbnet split out and adopted by jaild: M.

### 4B.3 Capturing a jail's state, for observation (not restart)

**Goal.** "We don't need to restart them, but understand the jail's state": at one consistent moment, a description of every
process in the session and of its files, memory (optionally), sockets, limits and workspace, as one signed bundle that
`confine analyze` reads and that two captures can be diffed with.

**What already exists** [V]:

| Need | Existing tool | Cite |
|---|---|---|
| per-process files, vm map, threads, kernel stacks, credentials, signals, rlimits, rusage, args, environment, auxv, binary, cwd | procstat(1) and libprocstat(3) (`-f -v -t -k -s -i -j -l -r -c -e -x -b`, all as `-a` or per pid; libxo JSON); args, environment and auxv need only `p_caninspect` | usr.bin/procstat/procstat.1 |
| memory image | gcore(1) `-k` uses `PT_COREDUMP` (the kernel's core writer); `struct ptrace_coredump` has `pc_limit` (size cap) and `PC_COMPRESS` | usr.bin/gcore/gcore.1:67-76; sys/sys/ptrace.h:236-246 |
| stop all session processes | the controller is the session's reaper (`PROC_REAP_ACQUIRE`, session.c:1157); `PROC_REAP_KILL` signals the whole subtree and repeats until no new descendant appears (fork race handled: `reap_kill_subtree_once`, `P2_REAPKILLED`) | sys/kern/kern_procctl.c:539-600 |
| sockets of the jail | sockstat(1) `-j` (descriptors to sockets); but TCP/UDP pcb lists are per vnet and the host reads only its own | usr.bin/sockstat/sockstat.1:93; netinet/tcp_subr.c:2710 |
| read another vnet's sysctls from outside | `VNIOC_SYSCTL` on the session's vnet descriptor, **only** for leaves flagged `CTLFLAG_VNET` with a standard handler or `CTLFLAG_VNETDESC`; `net.inet.tcp.pcblist` is neither (CTLTYPE_OPAQUE, own handler) | vnet_create.2; kern_sysctl.c:2346-2368; tcp_subr.c:2710-2713 |
| pf states of the session | `pfctl -s states` filtered by the host end interface (host vnet: attached mode) | pf in host vnet |
| rdom usage | `RDOM_INFO` (struct rdom_state: members, CPU, memory counters) | rdom.h |
| coalition membership | `COALITION_OP_STAT` (when sessions have coalitions, L2) | mac_capability_coalition.4 |
| what happened over time | OES event-id range (3.7); DTrace for ad hoc | oes(4) |
| VM mode | bhyve checkpoint/suspend (`bhyvectl --checkpoint/--suspend`) when built with `MK_BHYVE_SNAPSHOT` | bhyvectl.8; docs/bhyve-virtio-state-nested-architecture.md:136-151 |
| not applicable | savecore(8) (kernel crash dumps), kvm(3) on a live kernel (needs /dev/mem; sysctl gives what we need) | — |

**Design: `confine capture SID [--memory[=CAP]] [-o FILE]`**, done by the controller (it holds the jail descriptor, the vnet
descriptor and is the reaper), with a capture child for the heavy parts:
1. **Freeze**: stop every session process (below), wait until all report stopped (`PROC_REAP_STATUS` / kinfo `ki_stat`).
2. **Workspace**: `zfs snapshot` of the clones (clone mode) or the upper dataset (overlay mode) as `@capture-<n>`, under a hold.
   While frozen nothing in the session writes, so files and processes describe the same moment (dirty data is in the
   snapshot because a snapshot commits the transaction group; MAP_SHARED pages not yet written back are included only if ZFS
   has them [I: check page-cache coherence for mmap writes on ZFS]).
3. **Processes**: for each pid from `PROC_REAP_GETPIDS` (excluding the controller's helpers, as `cf_reaped` does, session.c:1076):
   the libprocstat calls behind `procstat -a` (files with descriptor-tooling-impl's per-type details when they land, vm map,
   threads, kstacks, credentials, signals, rlimits, rusage, args and environment), written as libxo JSON. With `--memory`, a
   `PT_ATTACH` + `PT_COREDUMP` with `pc_limit` = the cap (default 256 MiB per process, total cap configurable) and
   `PC_COMPRESS`, then `PT_DETACH` without a signal; a process over the cap is listed as skipped. Environment and memory may hold
   secrets: they are captured only with `--memory` / `--env` and only into a bundle encrypted to the caller (decision 43).
4. **Network**: sockets from the descriptor lists (step 3) plus TCP/UDP connection states of the session vnet, read through
   `VNIOC_SYSCTL` once the pcblist leaves are reviewed and flagged `CTLFLAG_VNETDESC` (kernel item K-C2 below); in attached
   mode also the pf states and counters of anchor `confine/<sid>`; in relay mode the relay's open connections.
5. **Limits and lifecycle**: `RDOM_INFO` of the session domain; coalition `STAT` (when L2); jail parameters by `jail_get`.
6. **Record**: OES event id at the capture moment; the header; a manifest with a hash per member; signature as 4A.2.
7. **Thaw**.

**Freeze: user space first, kernel freeze as the minimal kernel change.**
- *User-space freeze* (works today): `procctl(P_PID, controller, PROC_REAP_KILL, {SIGSTOP, REAPER_KILL_SUBTREE})`, then
  `SIGCONT` the same way. Fork-race safe (kern_procctl.c:539-600). **Limits**: it is visible to the session: parents get SIGCHLD
  with `CLD_STOPPED`/`CLD_CONTINUED` and `wait(WUNTRACED|WCONTINUED)` reports it; a job-control shell on the session pty prints
  "Stopped"/"Continued" and may change the terminal's foreground group; a program that catches SIGCONT runs its handler; a process
  already stopped by the session itself is continued by our SIGCONT (we would record and skip those). For short captures of
  agents this is acceptable and needs no kernel change.
- *Kernel freeze* (K-C1, minimal): `procctl(P_PID, reaper, PROC_REAP_FREEZE / PROC_REAP_THAW, &args)`: for every descendant of
  the reaper, the same suspension `stop_all_proc()` uses for system suspend (`thread_single(p, SINGLE_ALLPROC)`,
  kern_proc.c:3119-3196): threads stop at the user boundary with no signal, no wait status and no SIGCHLD, so nothing in the
  session can observe it except time; plus a per-process "frozen" flag checked at fork so a child created during the freeze
  starts suspended; THAW releases exactly the processes FREEZE suspended. Why user space cannot: every user-space stop is
  either a signal (observable by design, interacts with job control) or ptrace (P_TRACED is observable, one tracer per process,
  conflicts with a debugger the session runs, and reparents wait semantics). Scope: kern_procctl.c and kern_proc.c (a new
  procctl command, ~200 lines with tests). It does not touch kern_rdom.c, VM or the coalition module. A coalition FREEZE was
  deferred by compose-design (D15); if it lands later, capture uses it and K-C1 stays as the reaper form for non-coalition users.
  [I: threads asleep uninterruptibly in a dq consultation must be woken by the controller's answer before they suspend; the
  controller keeps answering during the freeze, so they reach the boundary.]
- *K-C2*: flag `net.inet.tcp.pcblist`, `net.inet.udp.pcblist` (and `net.inet.raw.pcblist`, `net.local.*.pcblist` if useful)
  `CTLFLAG_VNETDESC` after review that they decide no authority from the caller's descriptor (kern_sysctl.c:2346 asks exactly that
  review). One line each plus a test. Fallback without it: the signaller, which already lives in the session jail, reads them in
  its own vnet and sends them back (no kernel change, more code in a hardened helper).

**A general jail capture tool.** The mechanics do not depend on confine: `jcapture -j JAIL` (proposed, usr.sbin/jcapture) for
any jail (OpenShell sandboxes, ocijail containers), freezing by jail rather than by reaper, needs K-C1 in a jail form
(`JAIL_FREEZE` on a jail descriptor with `CAP_JAIL_SET`, iterating the prison's processes; the fork check is the prison's flag).
Recommended order: confine's reaper form first (it needs no new authority: the controller already reaps and kills these
processes), the jail form when a second user exists (decision 44).

**Analysis of captures.** `confine analyze SID --capture A [--capture B]`: per process (matched by pid and start time):
appeared, exited, image changed (exec), descriptors opened and closed (by type and target), connections opened and closed,
memory growth (vm map sizes, RSS), thread count, rusage deltas, rdom counter deltas; workspace changes between the two capture
snapshots by `zfs diff` (exact in lineage, 4B.1); OES events between the two capture ids.

**Limits.** A capture is an observation, never a restart: nothing is restored from it (4A.5). Kernel-internal state (in-flight
I/O, socket buffers' content, pf state internals beyond what pfctl shows, kqueue registrations beyond procstat's view) is not
captured. Memory images are as good as PT_COREDUMP's (no pages of devices; `PC_ALL` adds non-dumpable entries, off by default).

**Tests.** Capture of a session with a forking burner: every process present, none missed or running during the snapshot
(fork during freeze starts suspended with K-C1; with the user-space form, the repeat loop catches it); a job-control shell in the
session sees nothing with K-C1 and sees "Stopped" with the user-space form (documents the difference); memory cap skips a large
process; TCP connections of the session listed (K-C2) and absent without it (fallback path tested); two captures diffed show a
new file and a new connection; a capture of an ended session refused.

**Sizes.** C1 capture, user-space freeze, bundle: M-L. C2 capture analysis and diff: M. K-C1 kernel freeze (reaper form): S-M,
kernel. K-C2 pcblist flags: S, kernel. C3 jcapture general tool and jail-form freeze: M (later).

### 4B.4 Slices (add to section 6)

| Slice | Content | Size | Depends |
|---|---|---|---|
| Z3 | ZFS calls through a separate libzfs_core object | S-M | — |
| Z1 | clone view (ZFS host): snapshot, clone, anon mounts, real-root attach, zfs-diff change set | L | Z3, R1 |
| Z2 | quotas, holds, per-workspace encryption (overlay mode), raw send | M | Z1 |
| NA1 | attached network mode (epair by descriptor, ptp, anchor, address plan) | M-L | N1 |
| NA2 | libsbnet shared with jaild (and the convention with k8s-net, openstack-tenant) | M | NA1 |
| C1 | `confine capture` (user-space freeze), signed bundle | M-L | L1, I1 |
| C2 | capture analysis and diff | M | C1, S4 |
| K-C1 | kernel: reaper freeze/thaw (procctl) | S-M | decision 41 |
| K-C2 | kernel: pcblist leaves `CTLFLAG_VNETDESC` | S | decision 42 |
| C3 | `jcapture` for any jail, jail-form freeze | M | K-C1 |

Order: Z3 and Z1 right after R1 (they replace R4 and shorten R3, V2, S1, S3 on ZFS); NA1 after N1; C1 after L1 and I1; the two
kernel items only on decision. Kernel files touched by K-C1 (kern_procctl.c, kern_proc.c, procctl.2) and K-C2 (tcp_subr.c,
udp_usrreq.c) belong to none of the agents in flight; main to confirm before Phase 2.

### 4B.5 Decisions (continuing)

33. **Clone view is the default on ZFS hosts**; the libdq overlay stays for non-ZFS hosts and cross-pool cases. Recommended: yes.
34. **zfs diff plus a per-entry check** is the change-set source in clone mode. Recommended: yes.
35. **Workspace datasets**: `<pool>/confine/<sid>` per pool used, with per-workspace `quota` and a per-uid parent quota.
    Recommended: yes.
36. **Disk space is limited by ZFS quotas, not rdom**; rdom I/O bandwidth when it exists. Recommended: yes.
37. **Encryption**: per-workspace keys in overlay mode, raw sends for bundles; clone-mode keys only if `change-key` on clones is
    confirmed. Recommended: yes.
38. **Use libzfs_core** through a separate object instead of spawning zfs(8) (fix the include clash at its cause).
    Recommended: yes.
39. **Attached network in point-to-point form** for confine (bridge form available for k8s compatibility). Recommended: yes.
40. **One convention for sandbox networks** (own VNET, epair, policy on the host end, one anchor per sandbox, fail closed) shared
    with k8s-net and openstack-tenant, plus `libsbnet` for C consumers. Recommended: yes, after their review.
41. **Kernel freeze (K-C1)** in reaper form. Recommended: yes, small; ship C1 first with the user-space freeze.
42. **pcblist leaves readable through a vnet descriptor (K-C2)**. Recommended: yes, after the review kern_sysctl.c asks for.
43. **Secrets in captures**: environment and memory only on request and only into a bundle encrypted to the caller.
    Recommended: yes.
44. **General `jcapture`** with a jail-form freeze when a second user (OpenShell, ocijail) asks. Recommended: later.

---

## 5. OpenShell's jaild on confine

openshell DESIGN 3 gives jaild's two reasons not to use confine: "OpenShell gives a set of paths and a network that must be
held for a decision, and confine gives a view of the whole host with no network". Mapping after this design:

| jaild does (openshell DESIGN 2-4, 8) | confine after this design |
|---|---|
| jail root = tmpfs with nullfs of listed paths, ro or rw | declared view (3.3), `ro` / `rw` (live) |
| `hard_requirement` / `best_effort` path | per path `required = true/false` (missing path: refuse / leave out and record) |
| own uid per sandbox from a range | **new `run_as`** for root callers: uid/gid from `run_as_ranges` in confine.ucl, never a uid with an account (S) |
| gate jail, pf divert of TCP and DNS, each connection held for the supervisor's `Mediate` | N2 capture, with the relay's upstream being a Unix socket the **client** passes at Open (`egress_fd`): each captured connection is handed to the supervisor (SCM_RIGHTS of the accepted socket, or spliced to a connection it accepts) with the original destination; the supervisor decides |
| rctl, then rdom | L1 rdom; rctl items with no rdom equivalent (maxproc, openfiles) stay with jaild until rdom has them |
| queue refusals as the record | declared-mode misses recorded; a `Watch(sid)` stream of refusals and hidden names to the client |
| kill on supervisor death | `OPEN_F_OWNED` (closing the connection stops the session); later the coalition handle |
| `measure` read-back, fail closed | `confine show --json` from kernel read-backs (3.7); Open refuses what it cannot enforce |
| jail name `openshell-TENANT-SESSION`, `meta` | `jail_label` option for root callers: the jail is named `confine_<label>` with the label validated (letters, digits, `-`, `_`), recorded |
| OES custody, lineage point | 3.7 record and hook point |

jaild's `create` becomes: build a confine Open request (declared paths, run_as, net=capture with egress_fd, limits, owned,
label), keep the connection as the sandbox's owner, call `show` to measure, answer the driver. jaild keeps the driver protocol,
tenancy checks and policy translation; it drops its jail, mount, pf and queue code. Port-side work, M, after V1, N2, L1 and
run_as. jaild is root and unjailed, so cf_admit admits it.

---

## 6. Slices, order, files, coordination

| Slice | Content | Size | Files (all under /usr/src) | Depends |
|---|---|---|---|---|
| F0 | benchmark tool and guest job | S | tools/confine-bench (new) | — |
| F1 | attribute cache on served directories | S | lib/libdq/libdq_overlay.c | F0 |
| F2 | no hash on copy-up path | S | lib/libdq/libdq_overlay_copy.c, libdq_overlay.c | F0 |
| R1 | offline overlay open, Changes, `confine diff` | M | libdq, libconfine, BSDConfine (review.c), confine | — |
| R2 | applier, accept, snapshot, journal, undo, partial reject | L | BSDConfine (apply.c, zfs.c, spawner.c), confine | R1 |
| R3 | header v2, resume, workspace lock, run snapshots | M | BSDConfine (staging.c, session.c, bsdconfine.c), confine | R1 |
| R3b | served-jail binding, launcher, `confine exec` | M | BSDConfine (session.c), libconfine, confine | R3 |
| R4 | snapshot base, drift, rebase, cleanup | L | BSDConfine (mirror.c, zfs.c, review.c) | R2, R3 |
| N1 | gateway relay | M | BSDConfine (net.c, session.c, overlay_glue.c, config.c) | — |
| V1 | declared views ro/rw, base set, standing rules | M-L | BSDConfine (view.c, session.c, config.c) | — |
| V2 | staged declared paths by ZFS clone | M | BSDConfine (view.c, zfs.c, review.c) | V1, R2 |
| L1 | rdom per session, owned, timeout | S-M | BSDConfine (limits.c, session.c, bsdconfine.c) | — |
| P1 | profiles | M | BSDConfine (profile.c), confine, confine-profile.5 | V1, N1, L1 |
| I1 | record, `show`, hook, PROXY TLVs | S-M | BSDConfine, confine | N1 |
| A1 | agents end to end (guest), example profiles | M | share/examples/confine, tests | R2, N1, P1 |
| LM1 | learning, report, proposed profile | M-L | BSDConfine (learn.c), confine | R3, N1 |
| N2 | transparent capture, egress_fd | L | BSDConfine (net.c) | N1 |
| RA1 | run_as, jail_label, Watch (for jaild) | S-M | BSDConfine, libconfine | V1 |
| L2 | coalition per session | S-M | BSDConfine | compose K6 |
| F4 | standing REAL rules under a served root | M (kernel) | sys/dev/dq, libdq | F0 numbers, decision 4 |

Proposed order: F0, F1, F2, R1, R2, N1, R3, R3b, V1, L1, P1, A1, R4, I1, V2, LM1, RA1, N2, L2, F4.

Coordination: none of these touch kern_rdom.c, rdom.h, VM (rdom-impl), mac_capability_coalition.c (coalition-removal),
libprocstat/procstat/fstat/sysdecode/truss/kdump (descriptor-tooling-impl). L1 *uses* the rdom ioctls as they are on `dev`;
if rdom-impl S1b changes `RDOM_OPEN` (OWNED, IFEMPTY), L1 follows it. F4 is the only kernel slice (sys/dev/dq); nobody listed is
in dq. Every slice keeps the existing 43 confine tests passing.

**Phase 2 mechanics** (after go-ahead): worktree `git -C /usr/src worktree add --detach /usr/obj/5BSD-work/agents/confine/src dev`;
jobs in `agents/confine/jobs/` modelled on rdom-impl/jobs: `build.sh` (under `lockf -k jobs/.build.lock`) builds lib/libdq,
lib/libconfine, usr.sbin/BSDConfine, usr.bin/confine and their tests with `MAKEOBJDIRPREFIX` in my directory, overlays them on a
hard-linked copy of the shared test stage (as rdom-impl's build.sh does for the kernel), `guest-confine.sh` runs kyua on
`usr.sbin/BSDConfine` plus `tests/sys/dq` overlay cases and prints `CONFINE_GUEST pass= fail= skip=`; one job queued in QUEUE2
at a time, waited for in the background. Commits FreeBSD style, one subject each, trailer only
`Co-Authored-By: Claude <noreply@anthropic.com>`; main lands them after guest evidence.

---

## 7. Tests (summary)

ATF cases are added to usr.sbin/BSDConfine/tests/confine_test.sh (exclusive, guest only, as today) with helpers in
confine_helper.c; libdq offline-open cases in lib/libdq/tests. Each slice lists its cases above; each refusal is tested next
to its success (wrong uid, busy workspace, conflicting host change, unsupported limit, missing gateway, admin-only profile key).
Guest jobs: per slice, plus A1's three agent runs, plus F0's benchmark table. A failing test is fixed at its cause.

---

## 8. Owner decisions (numbered)

1. **The CF design file.** Get `confine-and-learning-mode.md` rev 3.3 from the kernel machine and reconcile before phase 2.
   Recommended: yes; this design keeps its slice names.
2. **Priority order** as in section 0 (hot paths, review/accept and resume, network relay, declared views, lifecycle, profiles,
   agents, identity, learning, jaild). Recommended: yes.
3. **Resume and enter as first-class** (workspace with runs; `run --resume`, `exec`). Recommended: yes.
4. **F4 kernel change** (standing REAL rules under a served root) only if F0 shows lookups dominate host-mode workloads after
   F1, F2 and declared views. Recommended: decide on the numbers.
5. **Durability option** `session` (no per-mutation fsync; a crash makes the workspace reviewable but not resumable).
   Recommended: yes, default `strict`.
6. **Snapshot base default.** `base = "snapshot"` by default on ZFS hosts, or opt-in. Recommended: default for `--resume`-able
   workspaces created by profiles, opt-in on the command line, because of the space and privacy cost (4.4).
7. **Accept writes with the session's credential**, never root's, even when root accepts. Recommended: yes.
8. **Accept to non-ZFS paths** only with `--no-undo`. Recommended: yes.
9. **Accept snapshots retention**: keep the last N per workspace (default 3) and destroy at reject. Recommended: yes.
10. **Network N1 first** (loopback-only session, kernel-spliced relay, explicit proxy variables, no DNS), N2 capture later, N3 not
    built. Recommended: yes.
11. **Declared-view root**: the existing read-only `skel` nullfs (keeps R's layout and seal order) rather than an anonymous tmpfs.
    Recommended: skel.
12. **Declared `staged` paths on UFS**: refused (use host view). Recommended: yes.
13. **Interim deadline** by one `EVFILT_TIMER` in the controller (not the daemon) until coalitions carry deadlines.
    Recommended: yes, if TA5 is about the daemon only.
14. **rdom domain layout** `confine/<sid>` under the root, held by the daemon; per-uid parent `confine/u<uid>/` with a user cap
    later. Recommended: flat now, per-uid when an admin asks.
15. **Profiles**: admin profiles by name may widen within admin-only keys; user profiles and the command line may only narrow.
    Recommended: yes.
16. **Profile schema** is a strict subset of KID `5bsd.agent-profile/1`; unknown or unenforceable keys refused. Recommended: yes.
17. **TLS interception** for credential injection: session CA added to the view by substitution, only when the profile asks.
    Recommended: yes, off by default.
18. **Root and users' workspaces**: root may review, accept (as the user) and reject, but not run, resume or enter.
    Recommended: yes.
19. **Workspace integrity between runs**: refuse resume if the upper dataset changed since the run's end snapshot.
    Recommended: yes.
20. **No per-run partial accept** (accept is of cumulative paths). Recommended: yes.
21. **Branches** (`run --from`). Recommended: yes, after R4; ZFS only.
22. **SPIRE by hook** (BSDConfine holds no SPIRE credential; a configured program creates and deletes entries).
    Recommended: yes.
23. **run_as and jail_label for root callers** (OpenShell). Recommended: yes, uid ranges from confine.ucl only.
24. **Learning mode in host view only**, never auto-applied, secrets never in a proposed profile. Recommended: yes.

---

## 9. What I did not check

- The CF design file (not on the host).
- Whether ERRNO and PASS standing rules compose by longest match as 3.3 needs; how pf ioctls reach another vnet through a
  `VNR_PF` descriptor (N2); the oes(4) call that reads the current event id (3.7).
- Whether ZFS snapshot files keep the live file's inode number and generation (assumed for the drift check; if not, the check
  compares content).
- Proxy behaviour of the three agents' HTTP stacks (A1 tests it).
- All cost figures (F0 measures them).

