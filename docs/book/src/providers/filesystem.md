# system.Filesystem (BSDFilesystem)

BSDFilesystem is the storage broker of the capability plane. It holds the
ZFS pool behind `/Capabilities`, mints a rights-limited TrustedZFS dataset
handle for each claim a unit makes at runtime, mounts stores that sandboxed
consumers cannot mount themselves, and reaps the storage of bundles that are
gone. 5BSD has it because a unit born in capability mode cannot name a path,
and because the alternative, declaring storage in a manifest and letting
the service manager hand it out, put a resource-granting role into
switchboard that belongs in a daemon with exactly one job.

## What it brokers

The kernel side is TrustedZFS: a new descriptor type, `DTYPE_ZFSHANDLE`
(130 in `sys/sys/file.h`), minted on `/dev/zfs` with `ZFS_IOC_DATASET_OPEN`
or `ZFS_IOC_POOL_OPEN`. A handle pins a dataset or pool by guid, so it
follows a rename and fails visibly after a destroy; it carries a rights mask
fixed at mint (nineteen `ZH_*` bits in `sys/sys/zfshandle.h`, with
`ZH_PROPS_READ` and `ZH_EVENT` implicit) and flags (`ZHF_SUBTREE`,
`ZHF_SEND_ONCE`, `ZHF_SEND_CONSUME`); and it only narrows, through
`ZFD_DERIVE` and `ZFD_OPENAT`. Its verbs (`ZFD_*` 0x01 to 0x25, `ZPD_*` for
pools) drive the existing DSL paths. The verb that matters here is
`ZFD_MOUNT`: it mounts the dataset with no covered vnode and returns a
directory descriptor. The filesystem is fully functional through that
descriptor and unreachable by path; `vn_fullpath` reports nothing. Every
handle and every root dirfd is an anchor, and the last anchor unmounts.
libtrustedzfs (trustedzfs(3), `-ltrustedzfs`) wraps the ioctls as
`tzfs_open`, `tzfs_derive`, `tzfs_mount`, `tzfs_snapshot`, `tzfs_send`,
`tzfs_pool_open_fd` and about forty others, plus `tzfs_limit_*_ioctls`
profiles for `cap_ioctls_limit(2)`.

BSDFilesystem is the only program that mints from the pool root. At startup
it reads `/Capabilities/Config/bsdfilesystem.ucl` (tzfs.conf(5)), opens the
pool handle through the delivered `/dev` and `/`, provisions
`<pool>/Capabilities/Data` and `<pool>/Capabilities/ephemeral`, and enters
capability mode. Every request is then served from retained handles, and
the caller's dataset subtree is derived from the channel label switchboard
stamped: a caller can only ever create, open, stat, version or destroy
storage under its own bundle. The label is the address and it is never a
wire argument.

Durable storage lands in the container layout that [Containers and
Storage](../plane/containers-and-storage.md) describes:
`Data/<bundle>/<unit>/{persistent,cache}`, `Data/<bundle>/shared` for the
bundle's units, and `Data/Shared/<group>` for a cross-bundle group the
bundle declares membership in. A reconcile pass at boot and every
`reclaim_interval` seconds compares those containers against the installed
bundles and the `/Capabilities/Run/live` markers and destroys the container
of a bundle that is neither installed nor running, snapshots included. A
container whose snapshot is pinned by a clone outside it fails that pass
with `EEXIST`, is logged, and is retried on every later pass. The same
timer reaps abandoned transaction staging clones older than
`staging_idle_grace`.

## Unit

| Field | Value |
|---|---|
| Wire name | `system.Filesystem` |
| Bundle | `/Capabilities/System/Filesystem.cap` (`bundle_id = "system.Filesystem"`) |
| Program | `Units/bsdfilesystem.unit/bin/BSDFilesystem` |
| Unit name | `bsdfilesystem` |
| Activation | `boot = true`, `ipc = ["system.Filesystem"]` |
| User | `root` (pool-root mint only; no other provider runs as root for storage) |
| Launch mode | born in capability mode; `directories = ["/dev", "/"]` |
| Declared gates | none |
| Visible | `["user"]` (login sessions may resolve it) |
| Control | `core` |
| Restart | `on-failure` |
| Protect | `ptrace`, `signal`, `wait`, `sigkill`, `sigcont`, `sched`, `core`, `ktrace` |
| Limits | `nofile = 4096`, `nproc = 128`, `core = 0`; `umask = "0022"` |

The daemon takes `-c config` to read a different configuration file; a
missing file is not an error. It writes `/var/run/BSDFilesystem.ready` once
serving begins.

## Wire operations

The provider and its clients use `lib/libfilesystemcmp/filesystemcmp.fidl`,
library `bsd.filesystem.v1`, with generated C bindings over native capability
channels (see [FIDL and Capability IPC](../develop/fidl.md)). The schema
installs as `/usr/share/fidl/filesystemcmp.fidl` and imports
`/usr/share/fidl/zx.fidl` for descriptors. A session calls `GetProtocolInfo`
first. No payload carries an identity: every claim-addressed method resolves
the claim under the caller's own container, path opens follow the label's
policy, and a store takes the kernel-stamped credentials of the sending
process. The provider rebuilds each request in its legacy record shape
(`lib/libcapsulert/bsdfilesystem_proto.h`, which keeps the constants and the
records) and decides it exactly as before, so the field rules, limits and
errors below are unchanged; the historical opcode numbers are listed for the
probes and logs.

| Method (op) | Request | Reply | Errors |
|---|---|---|---|
| `Request` (1) | dataset key, `ZH_*` rights, `ZHF_*` flags, lifetime, deliver shape, scope, group, quota, owner uid/gid | resolved dataset name + descriptor: dataset handle, or a mounted dirfd for `DELIVER_MOUNTED`, read-only for `DELIVER_MOUNTED_RO` | `EINVAL` (quota below 1 MiB, bad name), `EPERM` (group not a declared membership), `ENXIO` (no pool) |
| `Release` (2) | dataset | empty | idempotent; a missing lease claim is success |
| `Ping` (4) | empty | empty | none |
| `BeginSession` (5) | session id | empty | none |
| `Open` (6) | absolute path, `BSDFILESYSTEM_OPEN_*` rights, `is_dir` | rights-limited descriptor | `EACCES` (label not granted the path), `ENOENT` |
| `Destroy` (7) | claim (dataset, lifetime PERSISTENT or CACHE, scope, group) | empty | `ENOENT` (absent; not idempotent) |
| `List` (8) | scope, group, cursor | up to 32 entries (name, used, refquota, lifetime), `next_cursor` | none; an empty namespace lists empty |
| `StatClaim` (9) | claim | used, refquota, available | `ENOENT` |
| `SetQuota` (10) | claim, quota bytes (0 clears) | empty | `EINVAL` (below floor), `ENOENT` |
| `Snapshot` (11) | claim | assigned version id | `ENOENT`; at most 256 snapshots per claim |
| `ListVersions` (12) | claim, cursor | up to 32 version ids, `next_cursor` | `ENOENT` |
| `Rollback` (13) | claim, version | empty | `EBUSY` (claim still mounted or held), `EINVAL` (reserved version shape), `ENOENT` |
| `OpenVersion` (14) | claim, version | read-only mounted dirfd of a clone | `ENXIO` (no BeginSession), `ENOENT` |
| `TxnBegin` (15) | claim | txn id + writable dirfd of a staging clone | `ENOENT` |
| `TxnCommit` (16) | claim, txn id | empty | `EBUSY` (claim mounted elsewhere), `EINVAL`, `ENOENT` |
| `TxnAbort` (17) | claim, txn id | empty | `ENOENT` |
| `Unmount` (18) | claim | empty | idempotent |

A method before negotiation, an unknown method, a malformed, truncated or
oversized frame, a pre-FIDL record or an attached descriptor closes the
session without a reply; a name with an embedded NUL is `EINVAL` and keeps
it. Delivered descriptors keep the limits the provider set (one transfer, the
PF descriptor granted to BSDNetwork excepted, one more fork); the FIDL
transport preserves that state (`fidl_bsd_connection_preserve_sent_inheritance()`).
The `bsd.filesystem.v1` ordinals and layouts are a compatibility contract;
`usr.sbin/BSDFilesystem/tests/evolution/filesystemcmp_next.fidl` is the same
schema at `bsd:1` and adds a method at `bsd:2` for the pairing test.

Lifetimes are `BSDFILESYSTEM_PERSISTENT` (0), `CACHE` (1), `BOOT` (2) and
`LEASE` (3); scopes are `UNIT`, `SHARED` and `GROUP`. ROLLBACK discards
every snapshot newer than the target, as `zfs rollback -r` does. A
transaction snapshots the claim, clones it read-write as a sibling, and on
commit promotes the clone and renames it over the claim, whole subtree, all
or nothing; the caller must unmount its own claim first or the swap is
`EBUSY`. Version ids of the shape `v<hex>` and names of the shape
`del-<version>` are reserved for the broker's transients and rejected as
caller input.

A durable (`PERSISTENT` or `CACHE`) claim carries `sync=standard`,
`recordsize` equal to the page size and `primarycache=all` set on itself, so
the values of the datasets above it never reach it by inheritance. They are
set when the claim is created and again, where not set on the claim, at
every writable open (a claim made before they existed, or reset to
inherited, is repaired; an administrator's own value is kept); a
transaction's staging clone gets them at `TxnBegin`, before the caller
writes into it, and again at `TxnCommit`. A `recordsize` change applies only
to blocks written after it. A failure fails the open. Ephemeral claims keep
the configured `ephemeral.sync` of their parent. A mounted claim that meets
the store's last-anchor teardown (a unit relaunched right after its
previous instance let go) waits for it in the kernel
(`tzfs_mount_wait(3)`) instead of failing `EBUSY`.

## Client library

There are three layers. Consumers use the libfilesystemcmp storage API
(`<filesystemcmp.h>`, `-lfilesystemcmp`, libfilesystemcmp(3); the calls moved
out of libservice in October 2026 with the same names), which is the only one
that applies the container model. It keeps one process-wide session, opened
and negotiated on first use; a timeout, transport failure or malformed reply
drops it and the next call opens a fresh one, and a forked child opens its
own:

| Group | Functions (`<filesystemcmp.h>`, `-lfilesystemcmp`) |
|---|---|
| Claims | `service_storage_open`, `_open_quota`, `_open_cache`, `_open_shared`, `_open_shared_readonly`, `_open_env`, `_open_group` |
| Reclaim | `service_storage_destroy`, `_destroy_cache`, `_destroy_shared`, `_destroy_group` |
| Enumeration and usage | `service_storage_list`, `_list_shared`, `_list_group`, `service_storage_stat`, `service_storage_set_quota` |
| Versions | `service_storage_snapshot`, `_list_versions`, `_rollback`, `_open_version` |
| Transactions | `service_storage_txn_begin`, `_txn_commit`, `_txn_abort`, and `service_storage_release` (+ `_cache`, `_shared`, `_group`) to drop the mount anchor first |
| Isolated opens | `service_open_config`, `service_open_isolated`, `service_resource_dir` |

libbsdfilesystem (`<bsdfilesystem.h>`, `-lbsdfilesystem`, libbsdfilesystem(3))
is the thin owner of a session for tool authors who want the raw request
shape: `bsdfilesystem_connect`, `_adopt`, `_close`, `_request`,
`_request_quota`, `_release`, `_destroy`, `_ping`, `_begin_session`, and
`bsdfilesystem_mount_dir` to turn a handle into a dirfd. libtrustedzfs
(`<trustedzfs.h>`) drives a handle once you hold one.

A unit that keeps a database in its persistent container and takes a
snapshot before an upgrade:

```c
#include <err.h>
#include <fcntl.h>
#include <unistd.h>
#include <filesystemcmp.h>

static void
upgrade_store(struct service_context *ctx)
{
        char version[SERVICE_STORAGE_VERSION_MAX];
        int dirfd, fd;

        if (service_storage_open(ctx, "db", &dirfd) != 0)
                err(1, "system.Filesystem: db");
        if (service_storage_snapshot(ctx, "db", version,
            sizeof(version)) != 0)
                err(1, "snapshot");
        fd = openat(dirfd, "schema", O_RDWR | O_CREAT, 0600);
        if (fd < 0)
                err(1, "schema");
        /* ... migrate ... */
        close(fd);
        close(dirfd);
}
```

Link with `-lfilesystemcmp`. The `dirfd` is a mounted anonymous directory: it
works with `openat(2)`, `fstatat(2)` and `mmap(2)` and has no path.

## Command-line tool

tzfsctl(8) is a probe, not an administration tool. It resolves
`system.Filesystem` over the caller's ambient lookup channel, issues one
request and exits, closing (and so unmounting) anything it obtained.

```
# tzfsctl ping
ok
# tzfsctl request -l lease -r mount,props_read -m scratch
granted zroot/Capabilities/ephemeral/... (lifetime=3)
mounted (dirfd 4)
# tzfsctl release scratch
released scratch
```

`-l` is `persistent`, `cache`, `boot` or `lease` (default `lease`); `-r`
is a comma-separated `ZH_*` list without the prefix (`mount,snapshot`, or
`all`); `-m` mounts the handle and prints the descriptor number. There is
no list, stat, version or transaction verb.

## Policy

Authority is the channel label, so most of the policy is structural: a
caller cannot name another label's storage and there is no wire field that
would let it try. Group scope is the exception, and it is enforced twice:
switchboard stamps the bundle's declared `groups` on the connection and the
daemon refuses an undeclared group with `EPERM`.

The configuration file `/Capabilities/Config/bsdfilesystem.ucl`
(tzfs.conf(5)) is the operator surface:

| Key | Meaning | Default |
|---|---|---|
| `pool` | pool backing `/Capabilities`; the installer's `tzfspool` writes it | `zroot` |
| `roots.base`, `.persistent`, `.ephemeral`, `.mountpoint` | dataset roots | `<pool>/Capabilities`, `<base>/Data`, `<base>/ephemeral`, `/Capabilities` |
| `ephemeral.sync` | `sync` property of ephemeral datasets | `disabled` |
| `default_refquota` | per-claim ceiling when a request passes 0 | `1gb` |
| `reclaim_interval` | seconds between reconcile passes (10 to 86400) | 300 |
| `staging_idle_grace` | age before an abandoned transaction clone is reaped (1 to 86400) | 300 |
| `open_paths` | isolated-open grants | empty (deny all) |

`open_paths` is the default-deny policy behind OPEN and
`service_open_isolated(3)`. Each entry names an exact `label`, one absolute
`path`, a `rights` array from `read`, `write`, `exec`, `lookup`, `ioctl`,
and an optional `prefix` that matches one trailing device-unit component
(`/dev/vhid` covers `/dev/vhid3`, never a subdirectory). The shipped policy
in `usr.sbin/BSDFilesystem/bsdfilesystem.ucl` grants BSDNetwork read access to
`/etc/resolv.conf`, the installer resolver target, `/etc/hosts` and
`/etc/services`; and
BSDBluetooth the `/dev/vhid` family. There is no admin bypass: an admin
session's `SERVICE_RIGHTS_ADMIN` bit does not widen storage or open_paths.
Compiled bounds cap the damage a client can do: 32 claims per connection,
64 per namespace, 256 snapshots per claim, 32 `open_paths` entries, 4096
workers, and a destroy depth of 64.

## OpenEndpointSecurity clients

BSDFilesystem also publishes `system.OES`, restricted to the `system.oes`
software attribute. The requesting program declares the attribute in its
approved unit `.ucl`:

```ucl
attributes = ["system.oes"];
```

Use `oes_client_create_brokered()` from `liboes` to discover the endpoint and
obtain an owned client. The broker speaks `bsd.oes.v1`
(`lib/liboes/oes_broker.fidl`, installed as `/usr/share/fidl/oes_broker.fidl`):
`GetProtocolInfo`, then one `OpenNotify` per session, whose reply carries the
descriptor; anything else closes the session. It returns `NULL` with `errno` on failure and never
falls back to opening `/dev/oes`. Discovery and delivery share a five-second
budget, bounded further by an existing caller budget. Destroy the client with
`oes_client_destroy()` when finished.

The delivered descriptor supports NOTIFY subscriptions, event reads, and
mode, scope, subscription and statistics queries. AUTH subscriptions, mode or
scope changes, writes, and onward descriptor transfer are denied. Event scope
is global; the kernel's original opener is the factory worker. This factory
does not provide recipient-scoped descendant monitoring. The descriptor stays
usable after the factory session closes and is released on its last close.

Each factory session serves one request and expires after five seconds.
Admission allows at most 64 concurrent factory sessions and four per client
label; the kernel separately limits outstanding OES clients. Across ordinary
Filesystem and OES factories combined, one authenticated label may hold at most
64 workers, within the global 4096-worker limit. Ordinary
filesystem opens reject `/dev/oes` and its device aliases.

The private four-core VM tests cover real factory restrictions, delivery to a
recipient with UID/GID 65534 and no supplementary groups, and public `liboes`
subscription/query/destruction after factory closure. The combined
`tools/test/oes-admission` fixture also boots real PID1 Capsule and SwitchBoard:
an approved non-root managed unit and approved ordinary application succeed;
missing attributes, the wrong-case attribute, root without the attribute, an
unapproved registered application, and an unregistered executable are denied.
A provider-readiness barrier prevents provider startup failure from passing as
policy denial. This uses an OES-only provider with the production factory code;
it does not qualify the installed Filesystem daemon's ZFS storage backend.
See `BSDFilesystem(8)` and `liboes(3)` for the API and ownership contracts.

## Worker shutdown

The provider refuses graceful quiesce while admission workers remain. When its
accept loop exits, it kills and reaps those workers before releasing provider
ownership or acknowledging successful shutdown. Failed teardown prevents a
success acknowledgement. Interrupted waits are retried, including when worker
watch registration fails. The separate storage reaper is not an admission worker.

## Tests

| Suite | Location | Installed under | What it proves |
|---|---|---|---|
| `namespace_test` (60 cases), `provider_test` | `usr.sbin/BSDFilesystem/tests` | `/usr/tests/usr.sbin/BSDFilesystem` | label-to-dataset derivation, name validation, reserved version shapes, group scoping; the real `bsd.filesystem.v1` worker over a channel with the generated client (bundleless Destroy and embedded NUL are `EINVAL`, List without a pool is `ENXIO`, Ping succeeds) and hand-built frames (before negotiation, unknown method, missing body, trailing bytes, truncated header, pre-FIDL record, attached descriptor) that close the session |
| `evolution_test` | `usr.sbin/BSDFilesystem/tests` | `/usr/tests/usr.sbin/BSDFilesystem` | the `bsd:1` libfilesystemcmp client against a `bsd:2` peer, and a `bsd:2` client against the real `bsd:1` worker |
| `oes_session_test`, `oes_handoff_test` | `usr.sbin/BSDFilesystem/tests` | `/usr/tests/usr.sbin/BSDFilesystem` | the `bsd.oes.v1` broker session: negotiation required, one grant per session, factory errors without a descriptor, malformed frames refused; the real factory's restricted descriptor delivered to root and non-root recipients |
| `quota_test`, `lifecycle_test` | `usr.sbin/BSDFilesystem/tests` | `/usr/tests/usr.sbin/BSDFilesystem` | admission boundaries, real child teardown, busy-quiesce refusal with isolated provider callbacks |
| `bsdfilesystem_teardown_wait_test` | `usr.sbin/BSDFilesystem/tests` | `/usr/tests/usr.sbin/BSDFilesystem` | real ZFS through `grant()`: claim-local properties at creation, reopen and in a transaction; a relaunch after SIGKILL of the holder waits for the teardown (GENERIC-TEST unmount hold, dtrace) |
| `bsdfilesystem_test` (18) | `lib/libbsdfilesystem/tests` | `/usr/tests/lib/libbsdfilesystem` | the client's request building, reply validation and fd handling against a scripted transport |
| `trustedzfs_capsicum_test` (27) | `lib/libtrustedzfs/tests` | `/usr/tests/lib/libtrustedzfs` | `tzfs_*` verbs and ioctl-limit profiles under `cap_enter(2)` |
| ten `zfshandle_*_test` programs | `tests/sys/zfshandle` | `/usr/tests/sys/zfshandle` | kernel rights, derive, pinning, anonymous mounts, pool handles, negative and hardening cases |
| `tzfsctl_test.sh` | `usr.sbin/tzfsctl/tests` | `/usr/tests/usr.sbin/tzfsctl` | the tool against `fake_bsdfilesystem` |

The kernel and provider suites need a live pool and a real plane; run them
in the VM runner described in [Testing](../develop/testing.md), for example
`kyua test -k /usr/tests/usr.sbin/BSDFilesystem/Kyuafile`. Two programs
under `tests/sys/tzfs` are present but disabled pending a fake service
harness. Packages: `5BSD-tzfs-tests`, `5BSD-libtrustedzfs-tests`.

## Status and gaps

Shipped: the handle model, anonymous and shared anonymous mounts, the
broker with all seventeen methods over FIDL `bsd.filesystem.v1` (October
2026; unit attributes, visibility, policy and OES admission are unchanged by
the migration, and the provider ships with libfilesystemcmp,
libbsdfilesystem and liboes), the container model and reconcile, quotas,
versions and transactions, and the installer path that writes the pool into
`bsdfilesystem.ucl`. The inventory's scorecard records BSDFilesystem as the
least-tested TCB component by test-to-code ratio. tzfsctl(8) exposes only
`ping`, `request` and `release`, and its manual page still says the tool
"connects the daemon socket", which stopped being true with the socket-free
rewrite. The ZFS MAC hooks (`mpo_zfs_check_*`) are enforcement points with
no production policy behind them. Two DoS-hardening findings from the
storage review (uncapped staging clones and snapshot counts outside the
per-claim bound) remain open. The retired "flavors" and installation-ledger
features must not be read back into this design.
