# Capsule, PID 1

Capsule is 5BSD's PID 1. It is the `capsule(8)` binary installed as
`/sbin/capsule`, running its init personality: a port of `init(8)`'s state
machine with one extra state that brings up the capability plane. 5BSD has it
because the plane needs a root of authority that exists before any service
does. Capsule claims the `mac_capability` control device and the configured
system gates exclusively, shields itself with capprotect, and starts exactly
one child, [switchboard](switchboard.md), which runs everything else.

Capsule deliberately does less than launchd. It does not read manifests, does
not launch services, and does not run `/etc/rc`. It is the spine: lifecycle
authority (reboot, halt, single-user, reroot), capability minting for
switchboard, orphan reaping, and `/etc/ttys` getty management.

## OOM and kill protection

The essential memory-notification path has two separate protections:

| Process | Exclusion from kernel OOM victim selection |
|---|---|
| Capsule as PID 1 | The kernel explicitly skips PID 1, independently of `P_PROTECTED`. |
| Capsule as a normal supervisor | Production startup sets `P_PROTECTED` through `PROC_SPROTECT`; failure prevents startup. `-T` test mode skips this step. |
| Switchboard | Capsule sets `P_PROTECTED` before executing the supervisor. |
| BSDMemory, BSDNotify, BSDSysctl | Their trusted system manifests request `oom_protect = true`; Switchboard sets `P_PROTECTED` before releasing the launch gate. |

These processes are therefore excluded from the normal kernel OOM victim
selector once the corresponding protection is established. The grants do not
propagate to ordinary forked children. A service's exemption survives exec and
credential changes. Applications cannot obtain it by claiming a system label,
control class or discovery domain: the launcher checks trusted registry origin.

Capsule's mandatory signal shields and the other four processes' shipped
shields also block unauthorized external signals, including `SIGKILL`.
Ordinary UNIX root credentials alone do not bypass the shields. Explicitly
authorized supervisors retain lifecycle control, so planned shutdown and
restart remain possible.

OOM exclusion does not reserve RAM or prevent allocation failures, fatal
faults, resource-limit termination or kernel panic. It is not a promise that a
process can never terminate. The privileged lifecycle and real OOM tests for
the new launch policy remain VM acceptance gates; source implementation alone
does not establish that the running image has the policy installed.

## The boot spine

The loader picks PID 1 from `init_path`. The capsule package installs
`/boot/loader.conf.d/capsule-loader.conf`:

```sh
init_path="/sbin/capsule:/sbin/init:/sbin/init.bak:/rescue/init"
```

The stock `/sbin/init` stays installed as the executable fallback and as the
recovery init. Setting `init_path="/sbin/init"` at the loader prompt boots the
classic init and rc with no plane at all.

There is a second, softer escape hatch. The loader tunable `capability_plane`
is read by Capsule through `kenv(2)` before any plane state is built
(`usr.sbin/capsule/capsule.c`, `capsule_plane.h`). If it is `NO`, `off`
(either case-insensitive) or the exact digit `0`, Capsule logs
`capability_plane=NO: handing PID 1 to /sbin/init (plane-free boot)` and
`execv`s `/sbin/init`, forwarding `-s` when the kernel asked for single user.
The kernel, GENERIC's compiled-in mac_capability framework and every preloaded
module still load; only the plane supervisor stays down. This is how the
`/dev/mac_capability` device tests run: they need to open the control device
without a live switchboard owning it. If the exec fails, Capsule falls through
and boots the plane, so PID 1 is never left dead.

```sh
# at the loader prompt, one boot only
set capability_plane="NO"
boot
```

## Two halves, two tools

| Role | Process | Tool | Owns |
|---|---|---|---|
| Spine | `capsule` (PID 1) | capsulectl(8) | reboot, halt, poweroff, powercycle, single-user, reroot, ttys rescan, catatonia; capability minting; reaping; getty sessions; switchboard supervision |
| Service manager | `/usr/libexec/switchboard` | switchboardctl(8) | bundle registry, unit lifecycle, activation, name resolution, `/etc/rc` |

Lifecycle authority sits below the service manager on purpose: shutdown tears
switchboard down, so switchboard cannot be the thing that owns shutdown. When
switchboard dies, the spine survives and restarts it; when Capsule dies, the
kernel panics as it would for any PID 1 exit, which is why every exit path in
`capsule.c` is a logged emergency followed by a deliberate reboot or recovery.

## Boot: converge or recover

The init state machine keeps the stock names. `single_user` and `runcom` are
unchanged in shape, but `runcom` no longer runs `/etc/rc`; it hands straight
to the added state:

```text
single_user -> runcom -> establish_capsule -> read_ttys -> multi_user
                              |
                              +- capsule_engine_start():
                              |    load /etc/capsule.conf
                              |    verify PID 1 is the real-init reaper
                              |    mac_capability_setup(): claim the device,
                              |      network claims, system gates, shield
                              |    bootstrap_start(): pdfork(2) switchboard
                              +- capsule_await_convergence():
                              |    wait for CAPSULE_OP_READY on the channel
                              +- failure: single_user (recovery shell)
```

switchboard runs `/etc/rc` as a oneshot, then launches the native boot units and sends `CAPSULE_OP_READY` over its per-instance channel
(`usr.sbin/switchboard/switchboard.c`). Only then does Capsule read
`/etc/ttys` and start gettys. There is no clock on this wait: `/etc/rc` has no
knowable duration, and init historically waited forever. Recovery is
triggered only when switchboard permanently fails before convergence, meaning
its restart circuit breaker trips (below). A wedged-but-alive switchboard
hangs boot exactly as a wedged `/etc/rc` hung init before.

switchboard waits for each Capsule reply on that channel with no deadline, so
Capsule keeps one rule: every request is answered, or the channel ends. A
malformed request (too short, too large, extra descriptors) gets an error
status. A reply that cannot be sent is retried once as a status-only error
carrying the send errno; when not even that can be sent, or Capsule cannot
receive a message at all (including `EMFILE`/`ENFILE` while installing an
attached descriptor), Capsule closes its end and kills switchboard, which it
then restarts with a fresh channel, as after any switchboard exit. Anything a
request had claimed for a reply that switchboard never received is released.

Two compatibility invariants carry over from init: PID 1 is already the
real-init reaper (Capsule verifies `PROC_REAP_STATUS` rather than acquiring
it), and `init_exec` is ignored because it is the hook that led the kernel to
this program in the first place. SysV runlevels (`init 0`, `init 6`) are not
accepted; the stock `/sbin/init` remains for that.

Shutdown mirrors boot: revoke ttys, run `/etc/rc.shutdown` while switchboard is
still available (its rc adapters may need it), stop the capability world
through switchboard's process descriptor (SIGTERM, then SIGKILL if it has not
exited within `kern.init_shutdown_timeout` seconds, the bound init(8) gives
`/etc/rc.shutdown`, timed on the monotonic clock; after SIGKILL Capsule waits
another `DEATH_WATCH` (10) seconds, init(8)'s bound for its own SIGKILL
sweep, and a switchboard asleep where SIGKILL does not reach it, a hard NFS
mount say, is logged with its pid and wait channel ("switchboard (pid N)
would not die 10 seconds after SIGKILL") and left behind; while it lives, a
boot attempt from single-user refuses to start a second one, and once it has
exited, also while the single-user shell ran, the next attempt boots), global
SIGTERM and SIGKILL sweep, `/etc/rc.final`, `reboot(2)`.

## What Capsule holds

Capsule reads `/etc/capsule.conf` (UCL, optional, defaults compiled in). A
file it rejects (an empty `service_manager` included), or a boot crypto or
storage policy it cannot apply, ends the boot in single-user with the reason
on the console (`Capsule: configuration rejected: /etc/capsule.conf:
<reason>; entering single-user`), as every failure before the boot
converges does.  That single-user shell asks for root's password whatever
/etc/ttys says about the console, so a tampered configuration does not buy
an unauthenticated shell; with root's password locked or unknown, recovery
is installation media. The file is read again when the shell exits (^D),
and that boot fails the same way if a claim of the new file cannot be
acquired or an old one cannot be released.
The keys that matter to PID 1:

| Key | Meaning | Default |
|---|---|---|
| `service_manager` | first child | `/usr/libexec/switchboard` |
| `service_manager_loss_limit` | losses after READY in a row that enter single-user instead of rebooting (1 or more) | 3 |
| `service_manager_cores` | service manager cores kept in /var/crash (1 or more) | 3 |
| `integrity { ptrace, signal, sigkill, sigcont, visible, wait, sched, core, ktrace }` | capprotect flags on Capsule | ptrace, signal, sigkill, sigcont, wait, sched, ktrace on; visible, core off |
| `claims.network[] { port, protocol, direction, domain, address }` | exclusive endpoint claims (at most 32) | empty |
| `claims.system[]` | system gates Capsule claims: `kldload`, `kldunload`, `reboot`, `swapon`, `swapoff`, `sysctl`, `kenv`, `kenv_read`, `acct`, `audit`, `settime`, `jail` (`lib/libcapbundle/gates.h`) | empty |
| `pidfile`, `control_socket`, `control_socket_mode` | daemon-personality only | see capsule.conf(5) |

`signal`, `sigkill` and `sigcont` cannot be turned off. `/dev/mac_capability`
is always claimed; it is the only path Capsule claims, because file access is
brokered at runtime by [BSDFilesystem](../providers/filesystem.md), not
pre-claimed. Claims listed in the file are policy claims: immortal, surviving
switchboard restarts. Anything switchboard asks Capsule to mint that is not
pre-declared becomes a dynamic, reference-counted claim, released from the
kernel when its count reaches zero and swept entirely when switchboard exits.

The system gates are the interesting half. Once Capsule claims a gate, the
gated operation is denied to every process, root included, unless the process
presents a token Capsule minted. Capsule mints those tokens only over its
channel to switchboard, and switchboard delivers them only to a unit whose
verified manifest declares them (see
[Bundles and Manifests](bundles-and-manifests.md#capabilities) and
[System Gates](../capability/system-gates.md)). PID 1 loads no kernel code:
`kldload` is brokered by [BSDExtension](../providers/extension.md), which holds
that gate.

## The control ABI

Classic init is administered by unauthenticated signals to PID 1. Capsule
retires that ABI. The design record is
`docs/book/src/plane/capsule.md`; the shipped shape is a held capability,
not a socket. The opcodes are the ones in `lib/libcapsulert/capsule_ctl.h`:

| capsulectl verb | Opcode | Effect |
|---|---|---|
| `reboot` | `CTL_OP_REBOOT` | reboot(2) `RB_AUTOBOOT` after the full death path |
| `halt` | `CTL_OP_HALT` | `RB_HALT` |
| `poweroff` | `CTL_OP_POWEROFF` | `RB_HALT|RB_POWEROFF` |
| `powercycle` | `CTL_OP_POWERCYCLE` | `RB_POWERCYCLE` |
| `single` | `CTL_OP_SINGLE` | shutdown to single-user |
| `reroot` | `CTL_OP_REROOT` | `RB_REROOT`, through the static reroot seed (`sbin/reroot_seed`) as in init(8) |
| `rescan` | `CTL_OP_RESCAN` | reread `/etc/ttys` (was SIGHUP) |
| `catatonia` | `CTL_OP_CATATONIA` | stop new logins (was SIGTSTP) |
| `status` | `CTL_OP_STATUS` | spine reachability and unit count |
| `reload` | `CTL_OP_RELOAD` | reload claims from `/etc/capsule.conf` |

The path a request takes (`usr.sbin/capsulectl/capsulectl.c`,
`usr.sbin/switchboard/sctl.c`, `usr.sbin/capsule/capsule_proto.c`):

```text
capsulectl reboot
  -> service_open("system.lifecycle")          ambient lookup channel
  -> switchboard: sctl_rights_is_admin()?      EPERM if not
  -> capsule_lifecycle(channel, CTL_OP_REBOOT) CAPSULE_OP_LIFECYCLE on the
                                               per-instance Capsule channel
  -> capsule_lifecycle_apply(): requested_transition = death
  -> multi_user() kqueue loop returns; death -> death_single -> reboot(2)
```

`system.lifecycle` is a name SwitchBoard serves itself. Control admission
requires attributed software. Mutating operations additionally require the
`system.switchboard.admin` attribute and the corresponding held right. Neither
UNIX root nor membership in wheel supplies that authority. Managed services
and ordinary exec clients use the same software-authorization boundary.
`status` and `reload` are answered by SwitchBoard from what it already tracks:

```text
# capsulectl status
Capsule: reachable (spine, PID 1)
control plane: capability (system.lifecycle)
services loaded: 23
```

`reboot(8)`, `halt(8)` and `shutdown(8)` call `/usr/sbin/capsulectl` first
(`sbin/reboot/reboot.c`, `reboot_request()`) so an ordinary reboot gets the
service-ordered shutdown. If capsulectl is unavailable or refuses, they fall
back to the stock SIGTERM/SIGKILL sweep and `reboot(2)`; `reboot -q` skips
straight to the kernel escape. The fast paths (`fasthalt`, `-o`) use
`capsulectl catatonia` and `capsulectl single` with signal fallbacks.

The separate daemon personality (`/usr/sbin/capsule` not running as PID 1)
still opens the root-only control socket named in `capsule.conf`
(`usr.sbin/capsule/main.c`, `control.c`), which is what the test harness
drives. PID 1 never opens it: `capsule_engine_start()` does not call
`ctl_setup()`. With `lookup_route_export = true;` in its configuration, a
daemon also answers `CTL_OP_LOOKUP`: it hands a root client the discovery
route its own SwitchBoard minted. The route carries no authority. The
switchboard tests that drive a private stack with `switchboardctl` are wired
to this route; they run once the GENERIC-TEST issuer tier exists, and until
then they skip for want of a unit issuer. As PID 1 the key has no effect, and
Capsule prints a notice on the console at boot when it is set.

## Lifecycle signals

The default integrity flags, `CP_SF_SIGKILL` and `CP_SF_SIGCONT` among them,
go on at engine start. Once the mac_capability device is up, and before
`/etc/rc` runs, Capsule adds `CP_SF_SIGNAL` over itself
(`capsule_assert_signal_shield()`, `apply_signal_shield()` in
`usr.sbin/capsule/mac_capability_claims.c`), and asserts it again after
convergence. A userland
`kill(1, SIG*)` from any other process is denied by the kernel. Because the MAC
signal shield cannot bind root the same way, the legacy transition signals
(`SIGHUP`, `SIGINT`, `SIGEMT`, `SIGTERM`, `SIGTSTP`, `SIGUSR1`, `SIGUSR2`,
`SIGWINCH`) are also caught by a handler (`transition_handler()`) that
changes no state for a signal sent with `kill(2)`, `sigqueue(2)` or
`thr_kill(2)` (`si_code` other than `SI_KERNEL`); it records a boottrace
entry. Both doors are closed to those calls. Root keeps the `reboot(2)`
authority the kernel already grants it, and what it can arrange through the
kernel below.

The kernel's own shutdown requests are honoured. `shutdown_nice(9)` signals
PID 1 for the ACPI power button and a critical ACPI temperature, the
console's halt, power-off and reboot keys, and a Xen or Hyper-V guest
shutdown request; the shield does not apply to signals the kernel generates,
and they carry `SI_KERNEL`. That marks a kernel-originated signal, not an
unrequested one: root can also have the kernel send one, through an RCTL
signal action on PID 1 (`rctl -a process:1:openfiles:sigusr2=1` powers the
system off) or through `pdkill(2)` on a process descriptor for PID 1, of
which none exists. init(8) receives the same signals, and they give root
nothing that `reboot(2)` and `capsulectl` do not. Capsule maps
them as init(8) does: `SIGUSR2` powers off, `SIGUSR1` halts, `SIGWINCH`
power-cycles and `SIGINT` reboots, each through the same death path as the
`capsulectl` request (`capsule_lifecycle_signal_op()` in
`usr.sbin/capsule/capsule_lifecycle.h`). The handler applies nothing: it
posts the signal in a lock-free atomic slot (`capsule_lc_post()`), and the
wait loop the signal wakes takes it and applies it in PID 1's main context,
where `capsulectl` requests are applied too, so a power-button press during a
`capsulectl` reboot cannot leave a request mixed from the two. The kqueue wait
loops (convergence, multi-user) also watch these signals with `EVFILT_SIGNAL`,
so a request that arrives just before such a loop blocks still wakes it; the
loops that wait in `waitpid(2)` (single-user, a script) are woken by the
signal's `EINTR` and keep init(8)'s window between their check and the wait.
`SIGCHLD` reaping, `SIGALRM` shutdown timeouts, and `pdkill(2)` through the
switchboard process descriptor keep working under the full shield. `init N`
(telinit) is a signal path and silently no-ops under Capsule.

`SIGABRT`, `SIGSEGV` and the other disaster signals reboot deliberately
rather than exiting, because a PID 1 exit panics the kernel.

## What happens when switchboard exits

switchboard is started with `pdfork(2)`; the descriptor is limited to
supervision rights and confined against transfer and inheritance, so holding
it is the only explicit signal authority over switchboard. Its exit is the
single source of truth for lifecycle (`usr.sbin/capsule/bootstrap.c`,
`bootstrap_teardown_and_restart()`):

| Condition | Action |
|---|---|
| Capsule is PID 1 and a kernel shutdown request (power button, say) arrived as switchboard exited | no restart: `bootstrap: switchboard killed by signal N during the requested transition` (also on the console); that shutdown goes on |
| the boot had not converged, Capsule is PID 1 and no such request arrived | no restart: `Capsule: switchboard killed by signal N before the boot converged; entering single-user`; that single-user asks for root's password whatever /etc/ttys says (as for every failed boot) |
| the boot had converged, Capsule is PID 1 and no such request arrived | fatal: `bootstrap: switchboard killed by signal N after boot; rebooting` (or `exited with status N`), then the ordinary reboot path (death sweep, `/etc/rc.shutdown`, `/etc/rc.final`, `reboot(2)`), which reaches only what runs outside switchboard's tree: the kernel has already killed the units with it; the rows below are the daemon personality's |
| switchboard ran at least 5 s (`BOOTSTRAP_MIN_UPTIME`) | crash counter reset, immediate restart |
| died within 5 s | delay `1 << (count - 1)` s, capped at 30 s (`BOOTSTRAP_MAX_DELAY`) |
| 10 consecutive fast failures (`BOOTSTRAP_MAX_FAILURES`) | circuit breaker trips; `bootstrap: switchboard failed 10 times, giving up` |
| Capsule is shutting down | no restart |
| no authority issuer for the start (`auth_issuer(2)` failed) | no restart, not counted; `no authority issuer: <reason>`; PID 1 enters single-user (at first boot: recovery; no `/etc/rc`, so no fsck, has run in that boot, and the rc after the single-user shell runs without `autoboot`: run fsck(8) from that shell) |
| the boot had converged (a SwitchBoard reported READY) | the restart gets `SWITCHBOARD_BOOT_COMPLETE=1` and does not run `/etc/rc` again (`startup: restart after boot: /etc/rc not replayed`) |
| the world was stopped (shutdown, single-user) since | the next start runs `/etc/rc` again, without `autoboot` after single-user (`SWITCHBOARD_RC_FASTBOOT=1`), as init does |

Each start is handed its own authority issuer. Capsule creates the next start's
issuer in advance and holds it unused, close-on-fork and not transferable; if
that create fails, `capsulectl status` reports "next authority issuer: none
(<reason>)" and the next start makes one create of its own.

Every dynamic claim is swept from the kernel when switchboard exits; policy
claims survive. Because each unit's coalition descriptor is held by the
switchboard instance that launched it, those descriptors close as switchboard
dies and the units are terminated with it. The replacement switchboard rescans
the registry and relaunches boot units, and every provider begins with all of
its names unclaimed. Since channel S4b Capsule holds no discovery route for
the boot: getty, login sessions and rc daemons use the kernel's system route,
which the boot's switchboard binds before it starts any unit, so nobody
installs it. A switchboard that is not the boot's (a test or daemon-personality
Capsule's) cannot bind it and hands Capsule its system listener's connector
(`CAPSULE_OP_SET_SYSTEM_CONNECTOR`), which Capsule gives to a root control
client (`CTL_OP_LOOKUP`); a PID 1 Capsule refuses that hand-over (`ENOTSUP`)
and, since channel S7, holds nothing for switchboard: no discovery descriptor
and no channel factory (switchboard makes its channel pairs with
`chan_pair(2)`). The single-user shell, and the scripts Capsule runs after a
failed boot, run with no route (`SET_NONE`): the route Capsule's issuer armed
may be unbound then.
See [Discovery and the Lookup Channel](discovery-and-lookup.md).

As PID 1, Capsule never restarts switchboard: before convergence its loss is
a failed boot (single-user, authenticated), after it a reboot, and with a
kernel shutdown request arriving at the same moment part of that shutdown
(the first three rows). A switchboard that dies before READY in the boot
after that reboot ends in single-user, but one that reaches READY and is
lost again every boot would reboot the machine forever. So PID 1 counts the
losses after READY across boots in `/var/crash/service_manager.losses`
(written only after READY, when /etc/rc has mounted /var), and the loss that
makes `service_manager_loss_limit` (default 3; capsule.conf(5)) in a row
enters single-user, which asks for root's password as after a failed boot,
instead of rebooting again. Every orderly stop removes the count: an
operator's reboot, halt, power-off, single-user or reroot, a kernel
shutdown request, a failed boot, and the guard's own single-user, so the
operator who leaves that shell without a fix gets the same number of
attempts again. A stop that does not pass through Capsule keeps the count:
`reboot -q`, `halt -q`, reboot(8)'s fallback to reboot(2), a panic, a
watchdog, a power loss, so losses months apart with only such stops between
them add up. A failed boot before /etc/rc has made a root that holds /var
writable cannot remove the count (EROFS, logged). The count needs a
persistent /var/crash: with a tmpfs or memory-disk /var every boot reads an
empty count and the machine loops at "loss 1 of 3" as it would without the
guard. A count that cannot be read or written (no /var/crash, a
read-only /var) is said on the console, and that loss reboots as before.
Each loss also keeps switchboard's core: PID 1 renames
`/var/crash/switchboard.core` to `switchboard.core.0` and keeps the newest
`service_manager_cores` (default 3), so every crash of a loop leaves its
own (`switchboard.core.gz.0` or `.zst.0` with `kern.compress_user_cores`;
`(fexecv).core.0` when the kernel's command name is "(fexecv)"; a core-dumped
exit whose core is not found there, a custom `kern.corefile`, is logged). The
restart policy is the daemon personality's. `Capsule engine started; switchboard pid N` in the
log marks each successful start.

## Coexistence with rc

A mixed system is a designed operating mode, not a transition failure.
switchboard owns `/etc/rc` (it runs `/bin/sh /etc/rc autoboot` once, on the
console) and launches native boot units before and concurrently with it; a
non-zero rc exit is logged but does not block convergence. Everything the
FreeBSD Handbook says about rc.conf layering, rcorder and service(8) still
holds for rc-owned daemons. What moved out of rc: Capsule itself (there is no
`rc.d/capsule`), lifecycle signalling of PID 1, module loading, and every
native capability service. The details, including the curated adoption list,
are in [Switchboard](switchboard.md#rc-adoption) and
[rc and service(8)](../compat/rc-and-service.md).

## Observability

Capsule carries a `capsule` USDT provider with lifecycle, claim, mint, IPC and
bootstrap probes; capsule(8) lists them. `dtrace -n 'capsule*:::bootstrap-*'`
shows switchboard starts, exits and scheduled restarts. Boot progress is also
written through `BOOTTRACE`, so `boottrace(8)` output shows `awaiting
switchboard convergence` and `switchboard converged`.

## Status and limits

The lifecycle, minting, shield and plane-free paths are shipped and covered by
`usr.sbin/capsule/tests` (boot, bootstrap, init, lifecycle, plane and request
validation tests, plus VM boot runners). Two things to know before relying on
it. First, Capsule does not pet a hardware watchdog: a wedged-but-alive PID 1
is covered only by `reboot -q`, ddb and platform watchdogs, a deliberate
decision recorded in the design document. Second, capsule.conf(5) and
capsule(8) still document the control socket and its `CTL_OP_SHUTDOWN`,
`CTL_OP_STATUS` and `CTL_OP_RELOAD` opcodes as if they applied to PID 1; they
apply to the daemon personality only, and the reboot man page text that says
capsulectl "sits beside" the stock tools predates `reboot(8)`'s delegation.
Follow the code paths named above.

Reference: capsule(8), capsule.conf(5), capsulectl(8),
`docs/book/src/plane/capsule.md`.
