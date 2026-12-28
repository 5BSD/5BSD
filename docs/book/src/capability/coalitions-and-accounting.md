# Coalitions and Accounting

A coalition is a group of kernel resources, processes first among them,
held under one `mac_capability` instance so that they live and die
together. 5BSD has it because a supervisor that launches a sandboxed unit
needs a handle that outlives PIDs, survives the unit forking helpers, and
cannot be argued with: closing the coalition kills everything in it. The
accounting service beside it exposes racct(4) and rctl(8) through the same
descriptor discipline. This chapter covers both, the manifest `limits`
block that switchboard applies at launch, and what those limits do and do
not promise.

## What a coalition is

A coalition is not a new descriptor type. It is an instance of the
`coalition` kernel service ([the framework chapter](mac-capability.md)),
reached by `MAC_CAPABILITY_CALL` or asynchronously by `MAC_CAPABILITY_SENDMSG`,
with state-change notifications on `MAC_CAPABILITY_RECVMSG`. Members are
enlisted by attaching their descriptors to the request, never by number,
and enlisting requires already holding the right that a teardown would
exercise, so the coalition can never perform a release its enlister could
not have performed alone:

| Member type | Right required to enlist | What termination does |
|---|---|---|
| `DTYPE_PROCDESC` | `CAP_PDKILL` | delivers the coalition's signal (default `SIGKILL`) |
| `DTYPE_JAILDESC` | `CAP_JAIL_REMOVE` | `prison_remove()` |
| `DTYPE_MAC_CAPABILITY` | (instance held) | revokes the instance; a coalition-backed instance is a nested coalition |
| `DTYPE_SOCKET` | `CAP_SHUTDOWN` | `soshutdown(SHUT_RDWR)` |
| `DTYPE_SHM` | `CAP_FTRUNCATE` | (member released) |

Nesting is bounded at sixteen levels (`COALITION_MAX_NESTING`) and cycles
are rejected at enlist time with `ELOOP`. A process may belong to one
coalition; `COALITION_OP_JOIN` lets the caller enlist itself without a
descriptor, and because it needs the caller's process context it is
call-only.

The operations, from `sys/dev/mac_capability/mac_capability_coalition_proto.h`:

| Operation | Effect |
|---|---|
| `ENLIST`, `ENLIST_SET` | add one member, or several in one call (stops at the first error) |
| `JOIN` | the caller joins (only before its first exec, and only if it is in no coalition) |
| `TERMINATE` | signal every process, remove every jail, shut down every socket, revoke every instance |
| `GRACEFUL` | stop taking members, deliver a signal, wait `timeout_ms`, then terminate (`SIGKILL` to survivors) |
| `SET_SIGNAL` | choose the termination signal (1 to `NSIG - 1`; 0, once "release", is `EINVAL`) |
| `SET_DEADLINE` | time-bounded lifetime: signal at `timeout_ms`, optional grace, then `SIGKILL` |
| `SET_LEADER` | name a member process (or jail, or instance) whose end terminates the whole coalition |
| `SET_RESPONSIBLE` | record, once, the coalition this one exists on behalf of (see below) |
| `STAT` | member counts by type, flags (`COF_*`), signal, nesting depth, the permanent id, the responsible id, both leader pids |
| `RUSAGE` | aggregate RSS, VSZ, CPU time, faults and block I/O of live members, plus the usage of members already reaped; zombie and started/exited counts |

The watchdog operations (`SET_WATCHDOG`, `HEARTBEAT`, `WATCHDOG_STAT`) and
`JOIN_REHOME` are retired: their numbers answer `EINVAL` and are never
reused.

Notifications carry a `COALITION_NOTE_*` bitmask: `MEMBER_ADDED`,
`MEMBER_REMOVED`, `TERMINATING`, `TERMINATED`, `LEADER_DIED`,
`DEADLINE_FIRED`, `GRACE_STARTED`. Once termination is requested
(`TERMINATE`, `GRACEFUL`, a deadline, the leader's exit or the last close)
the coalition takes no member again: enlist and join answer `ESHUTDOWN`,
and a member's `fork(2)` fails with `EAGAIN`. Errors come back as raw errno
values in the reply's `status` field; the man page lists them.

## Fork, pdfork and jails

Membership follows the process family, and process membership lives in the
base system (`sys/kern/kern_coalition.c`, `sys/sys/coalition.h`): `fork(2)`
admits a member's fork only while its coalition takes members and links the
child into it at the point the child becomes visible, so a unit that forks
or pdforks helpers keeps them under its supervisor's handle and its identity
without any cooperation. A process belongs to one coalition for life: from
that fork, or from an enlist of its descriptor or a `JOIN` made before its
first exec, until it is reaped. Nothing moves it to another coalition
(enlisting a member, or a process that has exec'd, is `EBUSY`), and a zombie
stays a member, visible in `ki_coalition`, until its parent waits for it.
The launcher itself is in no coalition, so the units it pdforks start
unbound and are enlisted into their fresh coalition before their exec.

A jail is held while it is a member: enlisting a jail descriptor takes a
`prison_hold()` and refuses a prison that is no longer valid. On
termination the service takes `allprison_lock` and calls `prison_remove()`
only if the prison is still alive. When a jail dies on its own, a per-prison
OSD slot points back at the membership and a deferred task removes the
member outside the prison locks, fires `MEMBER_REMOVED`, and, if the jail
was the leader, terminates the coalition. That deferral is what keeps
jail death and coalition teardown from freeing under each other; the
inventory records the one use-after-free found in this path as fixed in
44fb4ada4b0b, and the churn and jail-death-race tests in
`tests/sys/mac_capability/mac_capability_coalition_test.c` exercise it.

## Limits

Two sysctls bound the whole facility, and both are soft:
`kern.mac_capability_coalition.max` (default `kern.maxproc`, one coalition
for every possible process) and `kern.mac_capability_coalition.max_members`
(default 8192 non-process members across all coalitions); zero disables
either. Process members are bounded by `kern.maxproc` and `RLIMIT_NPROC`,
not by `max_members`; a per-coalition process cap is the RCTL `coalition`
subject of slice C2. Concurrent connect and enlist can overshoot by the
number of racing callers, which is why they are documented as best effort.
`kern.mac_capability_coalition.count` and `.members` report the live
totals.

## How the plane uses coalitions

switchboard creates one coalition per native unit before it forks the
unit. It mints the instance on the coalition service descriptor capsule
delegated to it at startup, or asks capsule for one
(`CAPSULE_OP_CREATE_COALITION`) when it holds none
(`usr.sbin/switchboard/mac_capability_direct.c`), and immediately confines
the descriptor to itself with `cap_xfer_limit(CAP_XFER_NONE)`,
`cap_clofork_limit(CAP_CLOFORK_LOCKED)` and
`cap_cloexec_limit(CAP_CLOEXEC_LOCKED)` (`usr.sbin/switchboard/execute.c`).
After `pdfork(2)` it enlists the unit's process descriptor and names it the
leader, so the unit's death tears down whatever it forked. Stopping a unit
is `pdkill(SIGTERM)` on the leader plus `COALITION_OP_GRACEFUL` with
`SIGTERM` and the manifest's `stop_timeout`, then `TERMINATE` for anything
that ignored it (`usr.sbin/switchboard/supervisor.c`). capsule's own wrappers in
`usr.sbin/capsule/mac_capability_coal.c` cover enlist, set-leader,
set-deadline and terminate.

## Identity and responsibility

Every coalition carries a permanent 64-bit id, assigned when it is created
and never reused while the kernel runs. Across boots the id restarts, so
the switchboard pairs it with the kernel's boot id (`kern.boot_id`) in its
start audit record and in the tree header; a durable name for the thing
behind a coalition is the unit label or the session's uid, not the number. It is the stable name for a unit:
pids recycle and the unit's own process may fork helpers, but the coalition
id names the whole launch. `STAT` reports it, and the kernel exports it for
every member process as `ki_coalition` in `kinfo_proc`, so `ps -o coal`
and `procstat coalition` print it without any plane call.

A coalition may also record, once, its responsible parent: the coalition
on whose behalf it exists (`SET_RESPONSIBLE`, attaching the parent's
coalition or process descriptor, or naming the caller's own coalition, or
itself). This is the answer to "who caused this?", which the process tree
cannot give because switchboard is the fork parent of everything it
launches. The edge is attribution only. It never changes membership,
signals, nesting or lifetime; it cannot be changed after it is set; a chain
cannot loop and is bounded in length; and it survives the parent's
termination, pinning only the parent's record, so a chain can be walked
from any live process to its origin long after the origin exited. macOS
has the same concept as launchd's responsible process, which its endpoint
security and consent subsystems attribute to rather than to launchd.

switchboard decides the parent from the launch context, following the
[management model](../plane/management-model.md):

| Launched how | Responsible parent |
|---|---|
| a private helper opened by a unit | the requesting unit |
| a per-user unit requested by a unit with the same owner | the requesting unit |
| a per-user unit activated from its owner's login session | the session |
| a shared `system`/`core` provider activated on demand by any client | itself (a client that touched `system.Crypto` first does not own it) |
| boot, an operator `start`, or an adopted rc service | switchboard's own root coalition |

The root coalition is a member-less, self-rooted coalition switchboard
mints at startup, so every chain that does not end in a session or a
self-rooted provider ends at the system. A login session is a coalition
too. Forked shells and programs inherit membership. Closing a coalition
always terminates its processes: a background job left in a login's
coalition dies when that coalition is closed at logout, even under
`nohup(1)` (a deliberate difference from other Unix systems, stated in
`mac_capability_coalition(4)` CAVEATS); a job that must outlive the session
is started as a switchboard unit. Coalition membership is attribution, not
authority.

What consumes it: `switchboardctl services` prints `coal=` and `resp=` per
unit and `switchboardctl tree` draws the chains; `ps -o coal,rcoal,rpid`
and `procstat coalition` read the kinfo export; every switchboard launch
audit record carries `coalition=` and `responsible=`; and OES stamps
`ep_coalition` and `ep_responsible_coalition` into each event's process
record. The responsible *process* is separate from the coalitions: the
kernel keeps it per process (`responsibility_set(2)`), `ps -o rpid` and
`ki_rpid` report its pid, and OES carries its audit token in
`ep_responsible_token` (with `ep_responsible_pid`), the analogue of
EndpointSecurity's responsible audit token. rc-adopted and oneshot units have no coalition
today, so they show no identity.

switchboard sets the responsible process of every unit it starts, after
`pdfork(2)` and before the child executes, from the same decision as the
coalition edge (kernel identity slice R2):

| Launched how | Responsible process |
|---|---|
| a private helper opened by a unit | the process that sent the request (its audit token from the channel stamp) |
| a per-user unit requested by a unit with the same owner | itself |
| a shared `system`/`core` provider, or any unit started from a login session | itself |
| boot, an operator `start`, an rc or oneshot unit | switchboard |

A requester that is gone when its helper starts cannot be verified, so the
kernel refuses it (`ESRCH`); on the first launch for that request
switchboard then attributes the helper to itself and names the requester in
its launch audit record, unless the requester was last seen supervised by a
dq(4) queue (or never seen): that launch fails, as does a restart of the
helper. Capsule makes each getty responsible for itself before it executes,
so a login and everything it starts answer to that login. Capsule puts
`CAP_AUTH_ROLE_RESPONSIBILITY` into switchboard's launch grant; the right it
gives the image at exec, which attributing to a third process needs, stays
after switchboard drops the grant at start-up. A unit gets the role only when its
manifest asks for it (`roles = ["responsibility"]`) and it
belongs to a root-owned System bundle, as BSDConfine does for its
sessions. The `cap_process(2)` origin calls that once carried a separate
attribution are gone.

The manifest `watchdog { interval }` key is implemented by switchboard over
the unit's service channel with `service_heartbeat(3)`; the coalition's own
kernel watchdog is retired (time-limited processes use a deadline, and RCTL
once slice C2 lands).

## The accounting service

The `accounting` service (`mac_capability_accounting(4)`) is a
capability-shaped front end to racct and rctl. Connecting requires
`PRIV_ACCT`, which under the stock priv(9) rules means root; this is one
of the transitional uid gates listed in
[The Authority Model](authority-model.md). Every operation targets the
process named by an attached process descriptor, or the caller when none
is attached.

| Operation | Kernel primitive | Notes |
|---|---|---|
| `ACCT_OP_CHARGE` | `racct_add()` | any `RACCT_*` resource up to `RACCT_MAX`; `ACCT_STATUS_DENIED` when a limit would be exceeded, or when the process would hold more than about 4.6e13, the bound that keeps the sums of a user, jail and login class from overflowing; an amount above `INT64_MAX` is `EINVAL` |
| `ACCT_OP_RELEASE` | `racct_sub()` | refused for resources that are not droppable (`RACCT_CAN_DROP`), and for those the kernel takes back itself by the amount it charged (`RACCT_NPROC`, `RACCT_NTHR`, `RACCT_NPTS`, `RACCT_SWAP`, `RACCT_MSGQQUEUED`, `RACCT_MSGQSIZE`, `RACCT_NMSGQ`, `RACCT_NSEM`, `RACCT_NSHM`, `RACCT_SHMSIZE`); the amount is clamped to current usage so a delegated holder cannot drive the counter negative |
| `ACCT_OP_SET` | `racct_set()` | absolute value, with the same bound as a charge; it cannot lower the resources a release is refused for, nor `RACCT_CPU` or `RACCT_WALLCLOCK`; a value above `INT64_MAX` is `EINVAL` |
| `ACCT_OP_ADD_RULE`, `ACCT_OP_REMOVE_RULE` | `rctl_rule_add()` / `_remove()` | actions `ACCT_RULE_DENY`, `LOG`, `THROTTLE`, `SIGNAL` (with a signal number), on a `RACCT_*` resource and a threshold; a threshold above `INT64_MAX` answers `ACCT_STATUS_ERR` |
| `ACCT_OP_GET_RULES` | rule walk | up to `ACCT_MAX_RULES` (16) entries |

The bound covers what callers of the service charge. The kernel's own
charges are refused only where a counter must stay exact and could not hold
the sum. Virtual memory is not refused: it counts address space, so an
ordinary user could otherwise fill the host's counter with guard mappings and
make every `mmap(2)` and `fork(2)` fail. Its counters stop at `INT64_MAX`
instead, and can undercount until the use they count has dropped to zero. For
a container that is never empty, such as the host, that can be the next boot.

The resources it charges are therefore whatever racct(4) counts: CPU
time, RSS, swap, memory locked, file descriptors, processes, and the rest
of the `RACCT_*` set. A kernel built without `RACCT` or `RCTL` answers
`ACCT_STATUS_ERR`; 5BSD kernels build with both on by default, and resource
accounting cannot be disabled at boot: the `RACCT_DEFAULT_TO_DISABLED`
option is gone and a `kern.racct.enable=0` tunable is ignored with a
console notice, so rctl rules are always effective. Related read-only views live in the `node`
service: `NODE_OP_GET_RACCT` reads one counter with its limit and headroom,
`NODE_OP_GET_RLIMIT`/`SET_RLIMIT` read and set one rlimit, and
`NODE_OP_RUSAGE` reads live usage, all through an attached process
descriptor.

No shipped daemon drives the accounting service today. libservice(3)
recognises `accounting` as a capability name a launcher may deliver, and
the ATF program `mac_capability_accounting_test.c` proves the operations,
but neither switchboard nor any provider charges or sets rules through it.
Its DTrace provider is `mac_capability_acct` (`state`, `deny`).

## Manifest limits

Resource ceilings for a unit are declared in its `Unit.ucl`
(`switchboard(5)`, [Bundles and Manifests](../plane/bundles-and-manifests.md)):

```ucl
limits {
    memory = "512M";    # RLIMIT_AS, bytes; K/M/G/T suffixes are powers of 1024
    cpu    = 3600;      # RLIMIT_CPU, seconds
    nproc  = 64;        # RLIMIT_NPROC
    nofile = 1024;      # RLIMIT_NOFILE
    stack  = "8M";      # RLIMIT_STACK
    fsize  = "1G";      # RLIMIT_FSIZE
    core   = 0;         # RLIMIT_CORE; the default even when limits {} is absent
}
umask = "0077";         # default
level = "standard";     # background | standard | interactive
```

`lib/libcapbundle/libcapbundle_parse.c` accepts an integer or a size string
per key, rejects negatives, unknown suffixes and trailing text, and stores
`SVC_LIMIT_UNSET` for anything omitted. switchboard applies the block in
the child after `pdfork(2)` and before the credential drop and `fexecve(2)`
(`execute.c`): each present value becomes both the soft and the hard limit
through `setrlimit(2)`, `core` is always set (zero unless overridden),
`level` maps to `nice` +10 for `background` and -5 for `interactive`, and
`umask` defaults to 0077. A failure to apply any of them is fatal to the
launch: a unit that asked to be contained is never run uncontained. The
`interactive` boost is honoured only for a base-system bundle; application
and per-user-agent units are clamped to `standard`
([The Management Model](../plane/management-model.md)).

## Memory is a limit, not a grant

`limits.memory` is `RLIMIT_AS`: a ceiling on one process's address space.
It does not reserve memory, it does not measure resident set size, it is
not shared across the processes of a coalition, and nothing enforces it
against the unit's forked children beyond their inheriting the same
per-process rlimit. The same is true of every key in the block: they are
the classic setrlimit(2) ceilings, applied early and made unraisable. A
unit that wants an aggregate view can read `COALITION_OP_RUSAGE`, which
reports summed RSS and VSZ across its process members, but that is
observation, not enforcement. Group-wide enforcement is what rctl(8) rules
are for, and the plane does not create any from the manifest; an operator
who needs a per-unit memory cap that survives forking must add an rctl
rule, or a supervisor must use the accounting service, today.

## Tests and status

`tests/sys/mac_capability/mac_capability_coalition_test.c` covers enlist by
type, nesting and cycle rejection, deadline, watchdog, leader death,
graceful termination, fork inheritance, jail members, limit exhaustion,
permanent ids, the responsible edge (set-once, self-root, caller and
procdesc naming, cycle and depth refusal, survival of the parent's close),
the kinfo export, and the release signal;
`usr.sbin/switchboard/tests/responsibility_test.c` pins the parent decision
against the management model;
`mac_capability_accounting_test.c` covers charge, release, set and rules;
`lib/libcapbundle/tests` pins the `limits` parser. The coalition and
accounting services are shipped and static. Open items: the coalition
watchdog has no plane user, the accounting service has no plane user, and
manifest limits remain per-process rlimits with no racct-backed group cap.
