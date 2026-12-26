# Supervision

Supervision puts each capability a program is about to acquire to a
Descriptor Broker, a user process, before the kernel acts on it. A supervised
program is *attached* to the Broker's queue. Every name it resolves and every
socket it creates is posted to the queue and waits for the Broker's answer.
The same is true of everything the program forks, executes, or has started
on its behalf. The program still sees Unix: the system calls, results and
errors of an unsupervised run, apart from the answers the Broker chooses and
the differences dq(4) declares.

[Descriptor Servers](descriptor-servers.md) explains the queue and the
answers. This chapter covers how programs come under a Broker and the
features built on that. The overview page is dq_supervision(7), and dq(4) is
the reference.

The family (attachment, standing rules, served jails, the exec guard and
[confine](confine.md)) is to be renamed Capslock; the names here are the
ones the system installs today.

## Attaching a program

A Broker attaches a process with `DQ_IOC_ATTACH` (`dq_attach()` in libdq(3)),
which takes a process descriptor. The target must be a process that has not
executed an image since it was forked, that the Broker could debug, and that
has its own descriptor table and working-directory state. In practice it is
the Broker's own `pdfork(2)`ed child that waits for a word from its parent before it calls
`execve(2)`, so that its exec and everything after it are consulted. The
example `/usr/share/examples/dq/dqpass.c` does exactly that:

```c
if ((q = dq_open()) == -1)
	err(1, "dq_open");
if (pipe2(go, O_CLOEXEC) == -1)
	err(1, "pipe2");
if ((pid = pdfork(&pd, PD_CLOEXEC)) == -1)
	err(1, "pdfork");
if (pid == 0) {
	close(go[1]);
	if (read(go[0], &b, 1) != 1)	/* wait until attached */
		_exit(126);
	execvp(argv[0], argv);
	_exit(127);
}
close(go[0]);
if (dq_attach(q, pd) == -1)
	err(1, "dq_attach");
if (write(go[1], "g", 1) != 1)		/* now exec */
	err(1, "write");
```

There is no detach. Every child of an attached process is attached to the
same queue, whichever call creates it: `fork(2)`, `vfork(2)`,
`posix_spawn(3)`, `rfork(2)`, `pdfork(2)` and the Linux `clone()`.

An attach covers what the target does after it commits. A lookup or a fork
that is already under way finishes unattached, which is why the child must
wait.

## What is posted

Each path-taking system call posts one `DQ_OP_RESOLVE` event, in one of three
classes:

| Class | Lookups |
|---|---|
| `DQ_RCLASS_USER` | the process's own paths: open, stat, access, readlink, realpath, unlink, rmdir, rename and link (one event with both paths), symlink, mkdir, mknod, mkfifo, the attribute and truncate calls, execve, chdir, chroot, the extended attribute and ACL calls, revoke, and `AF_UNIX` bind, connect and datagram sendto; also `socket(2)` and `socketpair(2)`, with no path |
| `DQ_RCLASS_KCONSUMER` | paths the process names for the kernel to use: `ktrace(2)` and `acct(2)` files, swap devices, mount points and mount path options, quota files, jail paths |
| `DQ_RCLASS_KERNEL` | the lookups the kernel makes for the process: a script's `#!` interpreter and an ELF image's run-time linker |

The symbolic links the process's own lookups follow are consulted too. What
never reaches a lookup posts nothing: capability-mode refusals, the kernel's
own lookups for itself (modules, firmware), and the file-handle calls that
take no name. The event carries the errno set of the system call, so the
Broker can only answer an error the program could have received anyway.

Each lookup waits for its answer within `kern.dq.default_deadline_ms`, or
without a deadline on a queue with `DQ_QF_NODEADLINE`. A kernel consumer's
and the kernel's own lookups wait at most `kern.dq.kernel_deadline_ms`. A
missed deadline fails the lookup with `EIO`.

## What an attached process cannot do

An attached process gains no privilege. The attach sets no-new-privileges,
visible through `procctl(2)` `PROC_NO_NEW_PRIVS_STATUS`, inherited and never
cleared:

- a set-user-ID or set-group-ID image runs with the unchanged credential;
- an exec that would change the MAC label is refused with `EACCES`;
- `setcred(2)`, `jail_attach(2)` and the authority's install are refused
  with `EPERM` (served jails make two exceptions, below);
- no core is dumped;
- any launch grant the process held is taken out of use
  (launch_authority(7), [The Authority Model](authority-model.md)), apart
  from its library directories, so that a capability-mode program attached at its exec can
  still load its libraries.

Processes the kernel excludes from supervision (process 1, switchboard(8)
and the Core units) are never attached, and a Broker is never asked about
them.

## Failing closed

When the Broker's queue dies, because the Broker exited or executed, every
waiting and later lookup of its attached processes fails with `EIO`, and
`socket(2)` and `socketpair(2)` with `EACCES`. An attached process never
reaches the real namespace unconsulted. The processes are not killed: they
keep the descriptors they hold, and only new acquisitions fail.

## Standing rules

Most lookups get the same answer every time. A standing rule
(`DQ_IOC_STANDING_ADD`, `dq_standing_add()`) answers them without an event.
A rule names:

- a root directory, by descriptor, or the Broker's own root;
- an absolute, normalized path under it, matched exactly or, with
  `DQ_STANDING_F_SUBTREE`, with every name beneath it, a whole component at a
  time;
- the operations it covers; opens are read-class unless the rule says
  `DQ_STANDING_F_OPEN_WRITE`;
- the answer: `DQ_STANDING_PASS`, `DQ_STANDING_ERRNO` with an errno, or
  `DQ_STANDING_ASK`, which posts the event after all and so carves an
  exception out of a shorter rule.

The longest matching path decides; an event no rule fits is posted. A name
with a `..` component is never matched, and a relative name is never passed,
so a pass is never made from a guess. A rule may carry an answer block, so that an open it
passes installs a narrowed descriptor. A queue holds at most 128 rules.

`dqpass -r` adds subtree pass rules for reads:

```sh
# cc -o dqpass /usr/share/examples/dq/dqpass.c -ldq
# ./dqpass sh -c 'ls /usr/bin | wc -l'
# ./dqpass -r /usr -r /lib sh -c 'ls /usr/bin | wc -l'
```

The report on the standard error counts the lookups by operation and class,
and in the second run the reads under `/usr` and `/lib` as standing passes.

## A served root and working directory

An attach can give the process a served directory of the Broker as its root
and working directory (`dq_attach_starts()`). Every lookup from a served
directory is posted and never passes unchanged: the Broker answers each name
with a served object, a real path or an error. libdq(3) builds two Brokers
on this. `dq_serve_tree()` serves a real tree under a presented root, and an
overlay serves a copy-on-write view of the host over a staging directory.
The overlay is what [confine](confine.md) runs.

## Served jails

A jail can be served as a whole. A jail created with `dq.supervised=1`
(jail(8)) admits nobody until a Broker binds it with `DQ_IOC_JAIL_BIND`
(`dq_jail_bind()`). From then on, every process that comes to be in the jail,
or in any jail created beneath it, is attached to that Broker's queue. A jail
and the jails beneath it must be empty to be bound, so processes already in a
jail are never adopted. The read-only parameter `dq.state` is 0 for a jail
that is neither supervised nor bound, 1 while a supervised jail waits, 2 when
bound, and 3 when its Broker has gone.

`dqjailctl(8)` starts such a jail from `jail.conf(5)`. It hands the jail's
descriptor to the Broker over a socket, waits until the Broker has bound it,
and only then lets `exec.start` run. If the Broker is absent or refuses,
`exec.created` fails and jail(8) removes the jail before anything has run in
it:

```sh
# cc -o dqjail /usr/share/examples/dq/dqjail.c -ldq -ljail
# ./dqjail -s /var/run/dqjail.sock &
# cat /etc/jail.conf
web {
	path = /jails/web;
	persist;
	dq.supervised = 1;
	exec.created = "/usr/sbin/dqjailctl bind-wait web";
	exec.start = "sh /etc/rc";
}
# jail -c web
```

Two exceptions to the attached-process rules come with served jails: an
attached process may enter a jail beneath its own that is bound to its own
queue, and an entrant of a jail bound with `DQ_JAIL_F_SETID` may run set-id
images and call `setcred(2)`.

## Supervision follows responsibility

A supervised program must not escape its Broker by having another program
start work for it. Every process records a *responsible process*
(`responsibility_set(2)`; see [The Authority Model](authority-model.md)).
When a launcher that is not supervised, such as switchboard(8) starting a
helper on request, names an attached process as the responsible process of a
new process before that process's first exec, the new process *follows* the
queue: it is attached at the commit of that exec, just before its old image
is torn down. Until then it is "launched": it can still change its
credentials and install a launch grant for the image it will run.

A follow is sticky and cannot be moved to another queue. The exec of a
launched process fails, and leaves the process unchanged, when the queue is
closing (`EACCES`), when the process has opened a queue itself, or when the
attach could not be made (`EPERM` or `EACCES`). The `kern.dq.follow`
counters record each refusal.

## Control of other processes

An attached process may control only processes attached to its own queue, or
about to follow it. Control is every route that changes another process's
execution or memory, or takes its objects: `ptrace(2)`, memory access, the
`procctl(2)` control requests, writes of another process's resource limits,
`pddupfd(2)`, the DTrace pid provider, a hwpmc(4) attach, and their Linux
counterparts. Any other target is refused with `EPERM`, counted in
`kern.dq.control.refused`. Inspection (`procstat(1)`, `fstat(1)`,
`ktrace(2)`) is not restricted, and signals follow the ordinary rules.

## The exec guard

Attachment covers programs a Broker starts or is handed. The exec guard
decides which unattached programs are handed to a Broker in the first place.

One queue on the host may be bound as the exec guard queue
(`DQ_IOC_EXECGUARD_BIND`). Its owner must be an unjailed process that the
kernel excludes from supervision and that runs the image of a launch grant
with the exec guard role. While Veriexec enforces, that image must also have
a checked fingerprint. On a test kernel, root may bind instead. While a
guard is bound, every exec is decided in this order:

1. an exec that leaves the process excluded (Core) runs;
2. on a test kernel booted with `security.execguard.enforce=0`, it runs;
3. an attached or launched process's exec runs; its own Broker decided the
   path, and decides the exec too when its queue has `DQ_QF_EXECDECIDE`;
4. the first exec of a child of the guard runs, unless the image is set-id;
5. an exec in a jail the guard does not watch runs;
6. while the guard is only prepared or is dying, the exec runs and is
   logged;
7. otherwise it is held and posted to the guard, which answers
   `DQ_EXEC_PASS`, `DQ_EXEC_DENY` (`EACCES` or `EPERM`), or `DQ_EXEC_ATTACH`
   with a Broker's exec attach token: the process is attached to that
   Broker's queue at this exec.

Each held exec has one deadline (`security.execguard.deadline_ms`) for its
wait for room and for the decision. Held execs are capped in all
(`security.execguard.hold_max`, at most half the exec-arguments pool), per
user (`hold_max_uid`), per jail tree (`hold_max_prison`) and for the host
(`hold_max_host`), so that the execs that are not held, Core included, always
find room.

The reference guard is bsdexecguard(8), configured by execguard.ucl(5).
Programs declare in `policy.d` files whether they must (`required`), may
(`optional`) or must never (`never`) run under a Broker, and a local
declaration may only add or narrow. A Broker mints an exec attach token for
its own queue and registers it with the guard through libexecguard(3);
`/usr/share/examples/dq/exec_broker.c` is a complete one. In this version
the guard decides alone (`consult = "never"`), and switchboard(8) does not
yet grant the exec guard role, so bsdexecguard binds only on a test kernel.

## Exec decisions of attached processes

Without more, a Broker sees an attached process's exec only as the lookup of
its path, and `fexecve(2)` not at all. A queue with `DQ_QF_EXECDECIDE`
(`dq_queue_execdecide()`) also decides the execs themselves, after the image
has been found and read and after the exec's own errors: each is a
`DQ_OP_EXEC_DECIDE` event answered `DQ_EXEC_PASS` or `DQ_EXEC_DENY`. An exec whose deciding
Broker has died fails closed: `EIO` for an attached process, `EACCES` for a
launched one.

## Tools

| Tool | What it does | Where |
|---|---|---|
| confine(1) | runs a command in a reviewable, copy-on-write view of the host under a Broker of its own | [confine](confine.md) |
| dqjailctl(8) | starts a served jail from jail.conf(5) | package `jail` |
| bsdexecguard(8) | the reference exec guard | package `dq` |
| `dqpass` | attaches a command and passes every lookup, counting them: an oracle for whether a program behaves the same supervised | `/usr/share/examples/dq/dqpass.c` |
| `dqswap` | answers opens with a pass, a served descriptor or a substitute | `/usr/share/examples/dq/dqswap.c` |
| `dqjail` | the Broker side of a served jail | `/usr/share/examples/dq/dqjail.c` |
| `exec_broker` | a Broker that registers with the exec guard | `/usr/share/examples/dq/exec_broker.c` |

The examples are sources. Each builds with `-ldq`, `dqswap` and `dqjail` also
with `-ljail`, and `exec_broker` with `-lexecguard`.

## What supervision is not

Supervision decides names, sockets and execs. It is not a sandbox. Nothing
is posted for:

- descriptors the process held before it was attached, or receives over a
  socket (`SCM_RIGHTS`), and the I/O made on them;
- the addresses an allowed socket connects, binds or sends to: only
  `AF_UNIX` names are consulted, so an `AF_INET` or `AF_INET6` socket, once
  the Broker has let it be created, reaches any address;
- sockets derived from a consulted one (`accept(2)`);
- `fexecve(2)`, unless the queue decides execs (`DQ_QF_EXECDECIDE`);
- the file-handle calls that take no name, such as `fhopen(2)`.

An attached process also may signal the processes the ordinary rules let it
signal, reads the sysctls it could read, and outside a jail shares System V
and POSIX named IPC with the host. A program that must not reach the host is also put in a jail; a served
jail does both at once.

Supervision fails closed for attached and launched processes. The exec guard
fails open: while no guard is bound, or while the guard is only prepared or
is dying, execs run without a decision.

A Broker decides everything its processes resolve, so a compromised Broker
can hand them anything it can reach itself. Run Brokers with the least they
need. A Broker may give up root after it opens its queue, and keeps serving.

## Read next

- [Descriptor Servers](descriptor-servers.md) for the answers.
- [confine](confine.md) for a product built on supervision.
- dq(4): "Attachment and resolution", "Standing rules", "Served jails",
  "Supervision follows responsibility", "The exec guard", "Exec decisions".
