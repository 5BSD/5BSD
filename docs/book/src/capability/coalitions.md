# Coalitions

A coalition gives a supervisor one handle for the lifetime of a unit and
its helpers. The handle survives forks and the exit of the original process.
Closing it starts teardown of the members.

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
| `DTYPE_PGRPDESC`, `DTYPE_SESSDESC` | `CAP_JOB_TERMINATE` | signal current members subject to the enlisting credentials |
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
| `SET_LEADER` | select an enlisted leader. For a group or session use a `JOBDESC_OWN` handle. Final owner close or job destruction terminates the coalition. Only the job identity is retained |
| `SET_RESPONSIBLE` | record, once, the coalition this one exists on behalf of (see below) |
| `STAT` | member counts by type, flags (`COF_*`), signal, nesting depth, the permanent id, the responsible id, both leader pids |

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

Enlisting a group or session targets its current members at signal delivery.
A process that leaves before delivery escapes that signal. Job enlistment
does not give each process a coalition identity or a tracked cleanup record.
Graceful shutdown may wait until the deadline to recheck job members.
Use explicit process membership for fork inheritance and cleanup tracking.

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

## Coalition and member counts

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

## Tests and status

`tests/sys/mac_capability/mac_capability_coalition_test.c` covers enlist by
type, nesting and cycle rejection, deadline, watchdog, leader death,
graceful termination, fork inheritance, jail members, limit exhaustion,
permanent ids, the responsible edge (set-once, self-root, caller and
procdesc naming, cycle and depth refusal, survival of the parent's close),
the kinfo export, and the release signal;
`usr.sbin/switchboard/tests/responsibility_test.c` pins the parent decision
against the management model.
