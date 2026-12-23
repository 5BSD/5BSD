# Descriptor Servers

A file descriptor in 5BSD is the authority to act on an object. Descriptor
Servers let a user process decide what that object is. The process holding
the descriptor sees a regular file, a directory or a symbolic link, and
every call it makes behaves as it would on one: `fstat(2)` reports an
identity, `read(2)` returns bytes, `flock(2)` locks, `mmap(2)` maps, and
each fails with the errors a file would give. Behind the descriptor, a
second process, the Descriptor Broker, answers each of those operations.
The same mechanism lets the Broker decide what every name a supervised
program looks up resolves to: a real file, a file it serves, another file
of its choosing, or an error. [Supervision](supervision.md) covers that
second use.

The design goal is transparency. A program run against served objects must
not need to change, and must not be able to tell, except through a short
list of declared differences. The rule behind the design is that the Broker
decides and the kernel executes: the Broker never sees the requester's
memory, and the kernel keeps every lock and permission check it would make
for a real file.

This chapter explains the model. The reference for every answer is
dq(4), the library is libdq(3), and the overview page is
descriptor_servers(7). The design record, with its decisions, is
[DescriptorQueue design record](descriptor-queue.md).

## Names

The owner named the concepts after the code was written, so the two sets of
names differ. The concept names are used in prose; the identifiers are what
the system installs today.

| Concept | Today in the code and manuals | Planned |
|---|---|---|
| Descriptor Servers, the mechanism | DescriptorQueue, the dq(4) device, `/dev/dq`, `DQ_*`, libdq(3) | `dsrv`: `/dev/dsrv`, libdsrv, `DSRV_*` |
| Descriptor Broker, the process that answers | the *controller* (dq(4), libdq(3)) | Descriptor Broker |
| Descriptor Substitution, the swap answer | `DQ_RESOLVE_SWAP`, "swap" | Descriptor Substitution |
| Boundary rights, a descriptor's transfer, exec and fork states | `CAP_XFER_*`, `CAP_CLOEXEC_*`, `CAP_CLOFORK_*` | to be decided by the owner |
| the whole supervision family | dq, the exec guard, served jails, confine | Capslock |

The rename to `dsrv` and to Capslock is one planned pass with no
compatibility names. It has not been made.

## The parts

| Part | What it is |
|---|---|
| queue | One open of `/dev/dq`. The kernel posts events on it; the Broker reads them with `read(2)` and answers with `ioctl(2)`. Only the process that opened it may use it, and its descriptor is closed in every child and at every exec. |
| Descriptor Broker | The process that owns a queue. Opening `/dev/dq` needs `PRIV_DRIVER`. |
| requester | A process that holds a served descriptor, or whose lookups are posted to a queue. |
| served object | A file (`DQ_KIND_FILE`), directory (`DQ_KIND_DIR`) or symbolic link (`DQ_KIND_SYMLINK`) minted on a queue. Its descriptor is a `struct file` with its own operations and no vnode. |
| identity | What `fstat(2)`, `fstatfs(2)` and `fpathconf(2)` report, and the path: chosen by the Broker, usually copied from a real file with `dq_ident_from_stat()`. |
| policy | Per object: what is an event, what is refused, what is cached, the deadline, the Capsicum rights of the descriptor. |
| event | A record for one operation: the operation, the object, the requesting process, thread, credential and jail, and the operation's arguments or written bytes. |
| reply | The Broker's answer to an event by its id, in any order: an errno or the result. |

## Serving a file

The smallest Broker reads a file into memory, blanks out a word, mints an
object that presents the real file's identity, and forks a child that
reads it. It is installed as `/usr/share/examples/dq/dqserve.c`:

```sh
# printf 'user=alice\npassword=hunter2\n' > /tmp/creds
# cc -o dqserve /usr/share/examples/dq/dqserve.c -ldq
# ./dqserve /tmp/creds hunter2
user=alice
password=*******
```

The child's `fstat(2)` shows `/tmp/creds`; each of its `read(2)` calls is a
`DQ_OP_READ` event that the Broker answers from its copy. With `-w` the same
program serves the real file writable: the child appends, locks, syncs and
writes through a shared mapping, and the Broker applies each event to the
file with `dq_serve_file()`.

What each operation on a served file becomes:

| Requester's call | On the queue |
|---|---|
| `fstat(2)`, `fstatfs(2)`, `fpathconf(2)`, `F_KINFO` | answered from the identity; `DQ_OP_GETATTR` only when the policy asks for it |
| `read(2)`, `pread(2)`, `readv(2)` | `DQ_OP_READ`, unless the policy caches data (`DQ_CACHE_DATA`) |
| `write(2)` and its relatives | `DQ_OP_WRITE`, on an object minted writable whose policy makes writes events; `EBADF` on a read-only one, as on a real file |
| `fchmod(2)`, `fchown(2)`, `futimens(2)`, `fchflags(2)`, `ftruncate(2)` | `DQ_OP_SETATTR`, after the kernel's own ownership and privilege checks |
| `fsync(2)`, `fdatasync(2)` | `DQ_OP_FSYNC` when writes are events |
| `posix_fallocate(2)`, `fspacectl(2)` | `DQ_OP_FALLOCATE`, `DQ_OP_FSPACECTL` |
| `fcntl(2)` locks, `flock(2)` | `DQ_OP_LOCK`, and `DQ_OP_UNLOCK_ALL` at the last close |
| `ioctl(2)` commands a regular file does not answer itself | `DQ_OP_IOCTL`, when the policy asks |
| page faults, `msync(2)`, `sendfile(2)` | `DQ_OP_READ_ASYNC`, `DQ_OP_WRITE_ASYNC` page operations |
| `getdirentries(2)` on a served directory | `DQ_OP_READDIR` |
| the last close | `DQ_OP_CLOSE` when asked; `DQ_OP_RELEASE` later if mappings outlived it |

An operation waits for its reply within a deadline: the policy's, which may
be none, by default `kern.dq.default_deadline_ms`. A missed deadline fails
the operation with `EIO` and posts `DQ_OP_INTERRUPT`. A blocking lock waits
as it would on a real file.

The Broker can also push to the kernel: a new identity (`DQ_IOC_SETIDENT`),
invalidated pages, and `kqueue(2)` notes. It can revoke an object
(`DQ_IOC_REVOKE`), after which every operation fails with `EIO` while
`fstat(2)` keeps answering from the frozen identity. When the Broker exits,
its queue dies and every object it served is revoked.

A requester receives a served descriptor in one of two ways: by inheritance
(the Broker mints, then forks, and the child holds the object but never the
queue), or as the answer to one of its own lookups when it is supervised.
A minted descriptor cannot be sent over a socket (`CAP_XFER_NONE`), and a
process that holds the queue is refused every operation on the queue's
objects that would post an event, with `EDEADLK`, so a Broker can never
wait on itself.

## The Broker's answers

For a supervised program, the kernel posts a `DQ_OP_RESOLVE` event for every
name the program resolves and every socket it creates, before it acts. The
event names the operation, the path text the program passed, the start
directory, the open flags, and the set of errnos the system call can
return. The answers:

| Answer | Effect | Use it when |
|---|---|---|
| `DQ_RESOLVE_PASS` | the lookup proceeds unchanged | the Broker does not need to decide |
| an errno | the system call fails with it; nothing is created or changed | a name must not be reached |
| `DQ_RESOLVE_FD` | the Broker mints an object in the reply; the requester's open returns its descriptor | every later operation must be seen or decided, the bytes are computed, or the Broker must be able to revoke it |
| `DQ_RESOLVE_SWAP` | Descriptor Substitution: the requester's open returns one of the Broker's own open files | the program should get a real file at full speed, but not the one it named |
| `DQ_RESOLVE_REAL`, `DQ_RESOLVE_REALP` | the name is resolved again at a real path the Broker gives; `REALP` keeps a restricted lookup's restriction | a name should mean another real path |
| `DQ_RESOLVE_ATTR`, `DQ_RESOLVE_LINK`, `DQ_RESOLVE_OK` | the Broker answers a `stat(2)`, a `readlink(2)`, or a namespace change it made itself | the Broker owns the namespace, as an overlay does |

An event publishes the answers it accepts (`drs_accept`); `DQ_RESOLVE_PASS`
and an errno are always among them. A Broker can answer in advance with
standing rules ([Supervision](supervision.md)).

## Descriptor Substitution

A substituted file is the Broker's open file exactly as it is: the same
`struct file`, with the credential the Broker's thread had when it opened
it, and the rights of the Broker's descriptor, limited by its transfer
ceiling. It is what passing a descriptor over a socket does. The kernel
still checks the requester's MAC policy and file permission on the object,
and the file must present as the requester's open would have produced it:
the same access mode and status flags, offset zero, no locks of its own.
Otherwise the reply fails, mostly with `EFTYPE`, and the Broker can answer
again.

Two consequences follow. First, once the open returns, nothing the requester
does with the file reaches the Broker: it cannot be revoked, and it keeps
working after the Broker exits. Serve the file instead when that matters.
Second, a write through the file is judged by the Broker's credential where a
file system consults it: on ufs whether a write clears the set-user-ID and
set-group-ID bits, whether reserved blocks may be used and whether quota
limits apply; on tmpfs and ZFS whether a write clears the set-ID bits. A
Broker that runs as root should open substitutes as the requester's user,
as `/usr/share/examples/dq/dqswap.c` does.

## Boundary rights on answers

A Broker narrows what an installed descriptor may do and where it may go
with an answer block (`DQ_RR_F_LIMITS` on a reply, `dq_limits_*()` in
libdq(3)): the Capsicum rights, the `fcntl(2)` and `ioctl(2)` limits, the
transfer ceiling, and the transfer, close-on-exec and close-on-fork states.
These per-descriptor states are what 5BSD calls the Boundary rights
([Descriptor and Process Protections](descriptor-protections.md)). An answer
block can only narrow. `dqswap -r` uses one to hand over a substitute that
is read-only, can never be sent, and survives one exec only.

## What a requester can tell

Very little, by design. Three rules keep the illusion:

- **Errors are the system call's.** The errnos a Broker may answer for an
  operation are the set a FreeBSD kernel can return for that system call,
  generated from a cited audit of the file systems
  (`sys/dev/dq/dq_errsets_audit.txt`, `<dev/dq/dq_errsets.h>`). Any other
  errno reaches the requester as `EIO` and is counted, so a Broker's mistake
  cannot, for example, make `write(2)` raise `SIGPIPE`.
- **Replies are validated.** A reply of the wrong shape for its event is
  `EINVAL` to the Broker, and the event stays in flight.
- **Differences are declared.** dq(4) lists every answer that differs from a
  real file in its DECLARED DIFFERENCES and READ-ONLY OBJECTS sections, for
  example that ACL and extended attribute calls on a served descriptor
  answer `EOPNOTSUPP`, and that a served file cannot be executed.

## Observation and tracing

- `DQ_IOC_MINT_OBSERVER` gives a read-only descriptor that receives a copy of
  every event and reply on a queue, with the written and read bytes removed
  unless asked for.
- The `dq.observe` service of mac_capability(4) lists the system's queues and
  objects, metadata only.
- The `dq` DTrace provider fires on queue open and close, mint, revoke, and
  every event posted, delivered, answered, interrupted or past its deadline;
  dq(4) lists every probe and its arguments.
- `DQ_IOC_GET_STATS2` and the `kern.dq` sysctls report counts, including
  replies refused for a wrong errno (`ds2_bad_replies`).

## Writing a Broker

libdq(3) wraps the device; its functions are thin and pass the kernel's
errnos through. The calls most Brokers need:

| Task | Calls |
|---|---|
| open a queue | `dq_open()` |
| make an identity | `dq_ident_from_stat()`, `dq_policy_default()` |
| mint | `dq_mint_file()`, `dq_mint_file_flags()`, `dq_mint_dir()` |
| read and dispatch events | `dq_read_events()`, `dq_event_first()`, `dq_event_next()`, `dq_dispatch()` |
| answer an object event | `dq_reply()`, `dq_reply_write()`, `dq_reply_lock()`, `dq_serve_file()` |
| answer a lookup | `dq_reply_resolve_pass()`, `dq_reply_resolve_errno()`, `dq_reply_resolve_fd()`, `dq_reply_resolve_swap()`, `dq_reply_resolve_real()` |
| serve a whole tree | `dq_serve_tree()`, or an overlay with `dq_overlay_create()` |
| revoke, push | `dq_revoke()`, `dq_set_ident()`, `dq_push_invalidate()` |

The examples in `/usr/share/examples/dq` are complete programs: `dqserve.c`
serves a file, `dqswap.c` answers opens three ways side by side, `dqpass.c`
supervises a command, `dqjail.c` supervises a jail and `exec_broker.c`
registers with the exec guard. Each builds with `-ldq`.

## Security

- A Broker sees every byte written to the objects it serves and decides
  every byte read; the requester cannot tell. That is why opening
  `/dev/dq` needs `PRIV_DRIVER`. Trust a Broker as far as the files it
  serves.
- Served objects fail closed: when the Broker dies they answer `EIO`. A
  substituted file does not, because it is a real file the requester now
  holds.
- A Broker that does not answer delays each requester until the deadline.

## Read next

- [Supervision](supervision.md): attaching programs, standing rules, served
  jails, the exec guard.
- [confine](confine.md): a complete product built on both.
- dq(4) for every rule; libdq(3) for every function.
