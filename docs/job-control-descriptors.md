# Job control with process group and session descriptors

See jobdesc(2), tcgetpgrpd(3) and rights(4). Existing applications stay unchanged.

## Scope

Add two file types, DTYPE_PGRPDESC and DTYPE_SESSDESC. A process
descriptor names a process, a group descriptor names one process group,
and a session descriptor names one POSIX session. A tty descriptor still
names the terminal. All operations below are available in Capsicum.
No new entry point takes a PID, PGID or SID as a target. Existing numeric
interfaces and the mac_capability node ABI stay unchanged.

Use the process descriptor conventions in sys/sys/procdesc.h and
sys/kern/sys_procdesc.c. Return new descriptors close-on-exec. Support
duplication, fork inheritance and SCM_RIGHTS with normal rights limits.
Creation with flags zero and all lookups produce non-owning handles.
Use JOBDESC_OWN at creation to tie termination to the last file reference.
Duplicates, inherited copies and SCM_RIGHTS messages share this lifetime.
Limiting rights on a duplicate cannot detach it from that lifetime. Give
observers a fresh lookup. Last owner close requests SIGKILL for current
members using creator credentials. This can include the caller. Processes
that have left or cannot be signalled may survive. Close does not wait or reap.

With CAP_EVENT use EVFILT_PROCDESC and NOTE_EXIT. Destruction produces
EV_EOF and zero data, including for late registration. Poll reports POLLHUP.
The object can outlive its leader and its owner.

CAP_JOB_TERMINATE permits enlistment in a coalition. The coalition holds
the identity and enlisting credentials. SET_LEADER requires an enlisted
owner. Final owner close or object destruction schedules coalition teardown.
Membership alone never makes a job a leader.

## Public API

Each integer argument named pd, pgd, sd or tty is a real descriptor.
The kernel checks its type and rights. No magic negative fd or zero PID.
A self-only call needs no target. In capability mode pdself supplies a
process descriptor when an operation does take a target. Use pdfork for
children. Neither opening a procdesc by number nor converting a handle
back into a number is part of this interface.

| Call | Result and existing behavior | Required input rights |
| --- | --- | --- |
| `pdgetpgrp(pd)` | Snapshot the process's current group as an inspection handle, like getpgid | pd has CAP_PDGETPID |
| `pdgetsid(pd)` | Snapshot the process's session as an inspection handle, like getsid | pd has CAP_PDGETPID |
| `pgdgetid(pgd)`, `sdgetid(sd)` | Read the captured PGID or SID for display | handle has CAP_PDGETPID |
| `pgdcreate(pd, flags)` | Like setpgid(target, target). Make self or an eligible child a group leader and return the new group handle | pd has CAP_PDSETPGRP |
| `pdsetpgid(pd, pgd)` | Like setpgid(target, group). Move self or an eligible child to an existing group | pd has CAP_PDSETPGRP and pgd has CAP_PGJOIN |
| `sdcreate(flags)` | Like setsid(). Create a session for the caller and return its handle | self only, same checks as setsid |
| `pgdkill(pgd, sig)` | Like killpg, including signal zero. Check each member | pgd has CAP_PDKILL |
| `pgdwait(pgd, status, options, wrusage, info)` | wait6 with P_PGID for eligible children | pgd has CAP_PDWAIT |
| `sdwait(sd, status, options, wrusage, info)` | wait6 with P_SID for eligible children | sd has CAP_PDWAIT |
| `tcgetpgrpd(tty)` | Return the foreground group handle | tty has CAP_IOCTL and permits the new get-group command |
| `tcsetpgrpd(tty, pgd)` | Like tcsetpgrp, including background SIGTTOU behavior | tty permits the new set-group ioctl and pgd has CAP_PGFOREGROUND |
| `tcgetsidd(tty)` | Like tcgetsid. Return an inspection handle for the controlling session | tty permits the new get-session ioctl |
| `tcsetsidd(tty, sd)` | Like tcsetsid. Verify the caller's own session, then apply the existing TIOCSCTTY checks | tty permits the new set-session ioctl and sd has CAP_PDGETPID |

All tty calls require CAP_IOCTL and the specific command under
cap_ioctls_limit. Use libc wrappers around tty ioctls. Numeric ioctl
allowlists do not authorize the new commands. The session argument to
tcsetsidd is an identity check only. It cannot select a foreign session
or substitute for permission on the tty. There is no join-session or
signal-session operation. The two get-ID wrappers can share one typed
kernel implementation. No generic command multiplexer is needed.

## Rights and derivation

Reuse CAP_PDGETPID, CAP_PDKILL and CAP_PDWAIT on the new descriptor
types. Allocate four independent new rights in sys/sys/capsicum.h.
CAP_PDSETPGRP authorizes changing the target process's group, CAP_PGJOIN
authorizes using a group as the destination, and CAP_PGFOREGROUND
authorizes selecting a group on a tty. Neither end alone authorizes a
two-descriptor operation. Update the rights masks, names and tests.
Rights below describe job operations only. Generic fd rights such as
CAP_FSTAT do not grant job control.

| Source | Maximum job rights on the result |
| --- | --- |
| pdgetpgrp, pdgetsid, tcgetsidd | CAP_PDGETPID only |
| pgdcreate, newly created group | CAP_PDGETPID, CAP_PDKILL, CAP_PDWAIT, CAP_PGJOIN, CAP_PGFOREGROUND, CAP_JOB_TERMINATE |
| sdcreate | CAP_PDGETPID, CAP_PDWAIT, CAP_JOB_TERMINATE |
| tcgetpgrpd | CAP_PDGETPID and CAP_PGFOREGROUND only. Allows restoration of a previously foreground group |

An inspection descriptor never turns into a control descriptor. No right on
a single existing member, including CAP_PDKILL, implies permission to signal
its entire group. The only ways to obtain a signaling handle are to create
a new group or receive an existing handle. If the target already leads its
group, pgdcreate returns EALREADY without issuing authority. Keep the idempotent same-group operation in pdsetpgid.

For process descriptors, make CAP_PDSETPGRP available on pdfork and its
fork variants for the parent, and on pdself for the caller. Clear it on
pdopenpid and pdopentoken. Audit each filecaps_fill path, including
spawn and duplication. Never populate a new group handle with all rights.
Check rights at use, even outside capability mode. Preserve cap_rights_limit
and transfer restrictions. Reject missing rights with ENOTCAPABLE, bad
fds with EBADF and wrong descriptor types with EINVAL.

## Delegation boundary

The producer creates a group or session, duplicates its descriptor, limits
the duplicate with cap_rights_limit(2), and passes it to a client. A
client receiving only CAP_PDKILL can signal that one group subject to
normal per-member checks. It cannot change membership or select the
foreground group. An inspection-only descriptor cannot be upgraded by
duplication or transfer. A client receiving CAP_PDWAIT can wait only for
its own eligible children. Sending a descriptor does not transfer
parenthood or the controlling terminal.

No application conversion or broker is included. A future service can
hand out the descriptors it owns. Version one has no privileged lookup
of arbitrary existing groups or sessions. Numeric identifiers are for
display only. Use a standalone PTY harness for the job-control tests.

## Lifetime and implementation

Each live object owns one reference to a lazily attached identity record.
Every open file description and each active operation holds a reference.
The record caches the ID and type. It holds no reference back to the live
object. pgdelete and the final sess_release drop the object's reference.
The record survives while files are open, without delaying ID reuse.

The process tree lock protects attachment and identity comparison.
A group lookup uses its cached PGID to find a candidate and verifies the
record itself before acting. Wait compares records in both the child and
orphan scans, including rescans. An old handle cannot match a new group
even when the same process leads both in succession.

Creation reserves a file slot before changing membership. The ordinary
setpgid, setsid, killpg, wait6 and tty checks still apply. The node
service keeps its self-only setters and numeric GET_PGRP.

## Verification

Run `sys/kern/jobdesc_test` with the matching kernel, libsys and libc.
The cases cover membership, leader exit, group reuse, child waits,
Capsicum limits, transferred handles and PTY handoff. A procdesc can
hold a zombie reference after waitpid. Release it before waiting for
group destruction. Tests race registration with destruction, repeat
add/delete, check filtered and late events, replace coalition leaders,
and exercise graceful shutdown and forced escalation. Job membership
does not pin individual processes or confer process coalition identity.
Graceful shutdown may wait until the deadline to recheck live members. The existing numeric baseline lives
in tests/sys/dq_regress/procnet/procnet_boundary_test.c.
