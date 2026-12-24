# System Calls and Sysctls

What a developer or operator meets at the kernel boundary that FreeBSD does
not have: the native system calls 5BSD adds, the upstream calls it lets a
sandboxed process make, every new sysctl knob and counter, the new MAC
policy entry points, and the new constants in the public headers. Every
row was taken from the tree at HEAD against the baseline `bc301fee4cb`.

## Native system calls

The syscall table is `sys/kern/syscalls.master`. 5BSD introduces one new
flag: a `CAPREQUIRED` syscall is legal only inside capability mode and
returns `ENOTCAPABLE` outside it (`SYF_CAPREQUIRED` in `sys/sys/sysent.h`;
it implies `CAPENABLED`). Today one call carries it.

### New calls

| Number | Name | Flags | Manual page | What it does |
|---|---|---|---|---|
| 1000 | `cap_xfer_limit(fd, state)` | CAPENABLED | cap_xfer_limit(2) | Sets a descriptor's transfer state: unlimited, once, or never; monotone |
| 1001 | `cap_cloexec_limit(fd, state)` | CAPENABLED | cap_cloexec_limit(2) | Forces close-on-exec regardless of `FD_CLOEXEC`: unlocked, locked, or survive one exec |
| 1002 | `cap_clofork_limit(fd, state)` | CAPENABLED | cap_clofork_limit(2) | Forces close-on-fork the same way |
| 1003 | `cap_xfer_rights_limit(fd, rights)` | CAPENABLED | cap_xfer_rights_limit(2) | Sets the rights ceiling a descriptor carries when it is passed |
| 1004 | `cap_xfer_ioctls_limit(fd, cmds, ncmds)` | CAPENABLED | cap_xfer_rights_limit(2) | Sets the ioctl ceiling applied on transfer |
| 1005 | `cap_xfer_fcntls_limit(fd, fcntlrights)` | CAPENABLED | cap_xfer_rights_limit(2) | Sets the fcntl ceiling applied on transfer |
| 1006 | `pdself(fdp, flags)` | CAPREQUIRED | pdself(2) | Returns a process descriptor for the calling process (`PDF_SELF`); only from capability mode |
| 1007 | `pdcmp(fd1, fd2, result)` | CAPENABLED | pdcmp(2) | Tells whether two process descriptors name the same process |
| 1008 | `pdincapmode(fd)` | CAPENABLED | pdincapmode(2) | Reports whether the process behind a descriptor is in capability mode |
| 1009 | `cap_mmap_capmode(fd)` | CAPENABLED | cap_mmap_capmode(2) | Marks a descriptor so that mmap on it requires capability mode; one-way |
| 1010 | `cap_lookup_capmode(fd)` | CAPENABLED | cap_lookup_capmode(2) | Marks a directory descriptor so that `*at()` lookups through it require capability mode; one-way |
| 1011 | `cap_process(op, fd, uid, data)` | CAPENABLED | cap_process(2) | Manages the calling process's kernel-held discovery context (`MAC_CAP_PROCESS_SET`, `GET`, `CLEAR`, `INFO`) (operations 5 and 6, the origin calls, were removed in kernel identity slice R2 and are `EINVAL`: launchers attribute with `responsibility_set(2)`); declared in `<sys/cap_process.h>`, implemented in `sys/dev/mac_capability/mac_capability_process.c`. Until slice LA3 it also carries the two channel bindings `CAP_AUTH_BIND` and `CAP_AUTH_BIND_INVOCATION` (`<sys/cap_authority.h>`); its other authority operations, 10-15, 17-21 and 23-26, were replaced by 1015-1022 and are refused (`EINVAL`) |
| 1015 | `auth_issuer(flags)` | CAPENABLED | auth_issuer(2) | Creates the launch authority issuer (`DTYPE_AUTHISSUER`); PID 1 only (test issuers on a test kernel); `<sys/cap_authority.h>`, `sys/dev/mac_capability/mac_capability_authority.c` |
| 1016 | `auth_grant(issuer_fd, spec)` | CAPENABLED | auth_grant(2) | Mints a launch grant (`DTYPE_LAUNCHGRANT`) whole from `struct launch_grant_spec`: mode, roles, pinned images, library directories; close-on-exec locked, crosses one fork, never transferable |
| 1017 | `auth_install(grant_fd)` | CAPENABLED | auth_grant(2) | Installs a single-use grant into the caller, once (`EALREADY`) |
| 1018 | `auth_revoke(issuer_fd, grant_fd)` | CAPENABLED | auth_grant(2) | Revokes a grant the issuer minted |
| 1019 | `auth_grant_info(grant_fd, info)` | CAPENABLED | auth_grant(2) | Describes a grant descriptor |
| 1020 | `auth_self(info)` | CAPENABLED | auth_grant(2) | Describes the caller's grant; `ENOENT` without one |
| 1021 | `auth_clear()` | CAPENABLED | auth_grant(2) | Removes the caller's grant |
| 1022 | `auth_libdir(index)` | CAPENABLED | auth_grant(2) | A descriptor of a library directory of the caller's valid grant, as rtld reads them |
| 1023 | `responsibility_set(pd, resp, flags)` | CAPENABLED | responsibility_set(2) | Makes a process that has not executed since its fork (the caller, or a process descriptor's with `CAP_PDKILL`) responsible for itself, or attributes it to the caller or, with `CAP_AUTH_ROLE_RESPONSIBILITY`, to any process an audit token names; `<bsm/audit.h>`, `sys/kern/kern_audit_token.c` |
| 1024 | `chan_pair(fds, flags, charge_fd)` | CAPENABLED | chan_pair(2) | A connected pair of channel ends (`DTYPE_CHANNEL`, channel(4)); each end's bound reserved against `RLIMIT_SBSIZE`; `charge_fd` names a bootstrap connection whose client pays; `<sys/channel.h>`, `sys/kern/sys_channel.c` |
| 1025 | `chan_listen(fds, flags, cookie, backlog)` | CAPENABLED | chan_listen(2) | A listener and its connector |
| 1026 | `chan_connect(connector, flags)` | CAPENABLED | chan_listen(2) | A new pair through a connector, one end returned, the other queued on the listener |
| 1027 | `chan_accept(listener, flags, peer)` | CAPENABLED | chan_listen(2) | The oldest pending connection, with its description |
| 1028 | `chan_send(fd, msg, flags, deadline)` | CAPENABLED | chan_send(2) | Sends a message with descriptors (validate, then commit); events, async requests, replies |
| 1029 | `chan_recv(fd, msg, flags, deadline)` | CAPENABLED | chan_send(2) | Receives the head message with its kernel stamp; EMSGSIZE reports the sizes |
| 1030 | `chan_call(fd, request, reply, flags, deadline)` | CAPENABLED | chan_call(2) | A request and its reply through a kernel call record; SA_RESTART resumes, never resends |
| 1031 | `chan_ctl(fd, op, arg)` | CAPENABLED | chan_ctl(2) | `CHAN_CTL_INFO`, `CHAN_CTL_SHUTDOWN`, `CHAN_CTL_CANCEL` |
| dynamic | `mac_capability_channel_create(int fds[2])` | CAPENABLED | none | A `SYSCALL_MODULE` in `sys/dev/mac_capability/mac_capability_channel.c`; returns a self-owned channel pair; `lib/libchannel/channel_syscall.c` finds the number with `modfind("sys/mac_capability_channel_create")` |

Numbers 1000 to 1011 (twelve calls) belong to the capability core, 1012 to
1014 to the audit token (audit_token_get(2), pdopentoken(2)), 1015 to
1022 to launch authority (auth_issuer(2), auth_grant(2)), 1023 to the
responsible process (responsibility_set(2)) and 1024 to 1031 to channels
(channel(4)).
5BSD-local calls start at 1000 so that FreeBSD, which allocates upward
(its newest calls are 603 `pdopenpid` and 604 `pddupfd`), cannot collide
with them; everything below 1000 is left to FreeBSD.
Their libsys stubs are exported at `5BSD_1.0` (`lib/libsys/Symbol.sys.map`;
the version is defined in `lib/libc/Versions.def`), never at an `FBSD_*`
version, so a program that uses one fails to start on FreeBSD with
"version 5BSD_1.0 required" rather than with a missing symbol.  The libsys
build refuses a call from 1000 up that is not exported there
(`lib/libsys/check-5bsd-versions.awk`).

### Upstream calls flipped to CAPENABLED

These existed before and were forbidden in capability mode. 5BSD marks them
`CAPENABLED` so that a daemon born in capability mode can make them; the
mac_capability system service then decides, from a held claim, whether the
call succeeds. See [System Gates](../capability/system-gates.md).

| Number | Name | Gate that decides |
|---|---|---|
| 55 | `reboot` | `SYS_GATE_REBOOT` |
| 306 | `kldfind` | none (enumeration is open) |
| 307 | `kldnext` | none |
| 308 | `kldstat` | none (the `KLDSTAT` gate was retired) |
| 309 | `kldfirstmod` | none |
| 445 | `audit` | `SYS_GATE_AUDIT` |
| 597 | `jail_attach_jd` | `SYS_GATE_JAIL` with `CAP_JAIL_ATTACH` on the descriptor |
| 598 | `jail_remove_jd` | `SYS_GATE_JAIL` with `CAP_JAIL_REMOVE` on the descriptor |

`kldload` (304), `kldunload` (305) and `kldunloadf` (444) were in this table
until 2026-12-22. They are `STD` again, as upstream: in capability mode they
return `ECAPMODE` at the system call boundary. A program in capability mode
loads or unloads a module only through the system service's perform
operations (`SYS_OP_KLDLOAD`, `SYS_OP_KLDUNLOAD`), which need a held
`SYS_GATE_KLDLOAD` or `SYS_GATE_KLDUNLOAD` claim or authorization. The
read-only queries (306-309) stay enabled because DTrace enumerates modules.

Separately, `bind` and `connect` on INET sockets now work from capability
mode through `bindat` and `connectat` with a real descriptor, because
`sobindat()` and `soconnectat()` fall back to the protocol's plain bind and
connect when it has no `*at` form (`sys/kern/uipc_socket.c`).

## New sysctl nodes and knobs

Flags: RD is read-only, RW is writable at run time, RDTUN is settable only
from `loader.conf`, RWTUN is both. Counters are 64-bit and read-only.
Per-device `dev.*` statistics added by the VirtIO drivers are summarised at
the end rather than listed one by one.

### kern.

| Name | Type | Default | Purpose | File |
|---|---|---|---|---|
| `kern.mac_capability.services` | counter | | Registered kernel services | `sys/dev/mac_capability/mac_capability_core.c` |
| `kern.mac_capability.instances` | counter | | Active service instances | same |
| `kern.mac_capability.service_names` | string RD | | Newline-separated registered service names | same |
| `kern.mac_capability.dead_service_names` | string RD | | Destroyed services still kept allocated by open instances | same |
| `kern.mac_capability.service_details` | string RD | | Services with flags, limits and instance counts | same |
| `kern.mac_capability.direct_delivery` | int RW, tunable | 1 | Forwarding services (the channel bearer) deliver straight to the peer queue when nothing earlier is queued; 0 forces the taskqueue path | `sys/dev/mac_capability/mac_capability_dev.c` |
| `kern.mac_capability_capprotect.max_auth` | uint RDTUN | 4096 | Cap on outstanding capprotect authorizations (0 = unlimited) | `mac_capability_capprotect.c` |
| `kern.mac_capability_capprotect.auth_count` | uint RD | | Current authorizations | same |
| `kern.mac_capability_coalition.count` | uint RD | | Active coalitions | `mac_capability_coalition.c` |
| `kern.mac_capability_coalition.max` | uint RW | 1024 | Maximum coalitions (0 = unlimited) | same |
| `kern.mac_capability_coalition.max_members` | uint RW | 8192 | Maximum members across all coalitions (0 = unlimited) | same |
| `kern.mac_capability_coalition.members` | uint RD | | Members across all coalitions | same |
| `kern.mac_capability_isolation.max_auth` | uint RDTUN | 4096 | Cap on outstanding isolation tokens (0 = unlimited) | `mac_capability_isolation.c` |
| `kern.mac_capability_isolation.auth_count` | uint RD | | Current tokens | same |
| `kern.mac_capability_isolation.enforce` | int RDTUN | 1 | 0 traces resource-access denials instead of enforcing them; ownership denials stay enforced | same |
| `kern.mac_capability_system.max_auth` | uint RW | 4096 | Cap on outstanding gate authorizations across all image ids (0 = unlimited) | `mac_capability_system.c` |
| `kern.mac_capability_system.auth_count` | uint RD | | Current gate authorizations | same |
| `kern.ipc.chan.recvspace` | uint RW | 65536 | Bound of each channel end's queue in bytes of charge, for ends made later; unix(4) SOCK_SEQPACKET's receive space by default, never below `kern.ipc.chan.max_charge` | `sys/kern/sys_channel.c` |
| `kern.ipc.chan.max_charge` | uint RD | | Charge of the largest channel message | same |
| `kern.elf64.capmode_interp`, `kern.elf32.capmode_interp` | bool RWTUN | 1 | Let a capability-mode exec load the brand's own ELF interpreter | `sys/kern/imgact_elf.c` |
| `kern.envfd.max_objects` | ulong RWTUN | 16384 | System-wide envfd objects (0 = unlimited) | `sys/kern/kern_envfd.c` |
| `kern.envfd.max_bytes` | ulong RWTUN | 64 MiB | System-wide envfd kernel bytes (0 = unlimited) | same |
| `kern.envfd.max_user_objects` | ulong RWTUN | 1024 | Objects per real uid | same |
| `kern.envfd.max_user_bytes` | ulong RWTUN | 16 MiB | Bytes per real uid | same |
| `kern.envfd.max_value_size` | ulong RWTUN | 1 MiB | Largest single value | same |
| `kern.envfd.objects`, `kern.envfd.bytes` | ulong RD | | Current object count and bytes | same |
| `kern.vsock.guest_cid` | u64 RD | | This machine's guest CID | `sys/kern/uipc_vsock.c` |
| `kern.vsock.cur_connections` | uint RD | | Connected vsock PCBs | same |
| `kern.vsock.max_connections` | uint RW | 16384 | Connected PCBs allowed | same |
| `kern.vsock.max_connections_per_cid` | uint RW | 1024 | Connected PCBs per remote CID (0 = unlimited) | same |
| `kern.vsock.buf_default` | uint RW | 256 KiB | Buffer size for new sockets | same |
| `kern.vsock.buf_min`, `kern.vsock.buf_max` | uint RW | 128, 256 KiB | Bounds on the buffer size | same |
| `kern.vsock.seqpacket_frag_max` | uint RW | 256 | SEQPACKET fragments before RST (0 = unlimited) | same |
| `kern.vsock.tx_packets`, `.tx_bytes`, `.tx_drops`, `.rx_packets`, `.rx_bytes`, `.rx_drops`, `.connections` | counter | | Traffic and connection counters | same |
| `kern.vsock.pcblist` | opaque RD | | Active PCBs for sockstat | same |
| `kern.vsock.userspace_providers` | uint RD | | Attached `/dev/vsock` transport providers | `sys/kern/uipc_vsock_user.c` |
| `kern.crypto.cryptokey_max_objects` | uint RW | 16384 | Named volatile keys system-wide | `sys/opencrypto/cryptodev.c` |
| `kern.crypto.cryptokey_max_owner_objects` | uint RW | 1024 | Named keys per owner label | same |
| `kern.crypto.cryptokey_objects` | uint RD | | Current named keys | same |

### security.

| Name | Type | Default | Purpose | File |
|---|---|---|---|---|
| `security.mac.mac_abac.enabled` | int RW | 1 | Module on or off | `sys/security/mac_abac/mac_abac.c` |
| `security.mac.mac_abac.mode` | int RW | 1 | 0 disabled, 1 permissive (log only), 2 enforcing | same |
| `security.mac.mac_abac.default_policy` | int RW | 0 | Verdict when no rule matches: 0 allow, otherwise deny (`EACCES`) | `abac_rules.c` |
| `security.mac.mac_abac.log_level` | int RW | 2 | Logging verbosity (2 = admin actions) | `mac_abac.c` |
| `security.mac.mac_abac.locked` | int RD | 0 | 1 once locked until reboot: no rule or mode changes | same |
| `security.mac.mac_abac.extattr_name` | string RDTUN | `mac_abac` | Name of the system-namespace extended attribute that stores vnode labels | same |
| `security.mac.mac_abac.rule_count` | int RD | | Active rules | `abac_rules.c` |
| `security.mac.mac_abac.checks`, `.allowed`, `.denied` | u64 RD | | Access-check counters | same |
| `security.mac.mac_abac.labels_read`, `.labels_default`, `.labels_allocated`, `.labels_freed`, `.parse_errors` | u64 RD | | Label counters | `mac_abac.c`, `abac_label.c` |
| `security.mac.test_hooks.counter.<hook>`, `security.mac.test_hooks.deny.<hook>` | int RD, int RW | 0 | Per-hook invocation counter and deny toggle; test module `mac_test_hooks.ko` only | `sys/security/mac_test_hooks/mac_test_hooks.c` |
| `security.oes.debug` | int RW | 0 | Debug output | `sys/security/oes/oes_dev.c` |
| `security.oes.default_deadline_ms` | int RW | 30000 | How long an AUTH client may take before its deadline is missed | same |
| `security.oes.default_deadline_miss_mode` | int RW | 0 | 0 fail-open, 1 fail-closed on a missed deadline | same |
| `security.oes.auth_fail_closed` | int RW | 0 | Deny when the AUTH queue is full | same |
| `security.oes.require_auth_clients` | int RW | 0 | Deny AUTH-hooked operations when no client is subscribed | same |
| `security.oes.default_queue_size` | int RW | 1024 | Events per client | same |
| `security.oes.max_clients` | int RW | 64 | Concurrent clients | same |
| `security.oes.cache_max_entries` | int RW | 1024 | Decision cache size | same |
| `security.oes.default_muted_paths`, `.default_muted_paths_literal` | string RW | empty | Path mutes applied to new clients (`oeslogger -n` clears them) | same |

### vfs.

| Name | Type | Default | Purpose | File |
|---|---|---|---|---|
| `vfs.inotify.paths` | uint RD | | Retained open-path identities | `sys/kern/vfs_inotify.c` |
| `vfs.inotify.parents` | uint RD | | Retained parent-directory identities | same |
| `vfs.zfs.trustedzfs.enum_max_entries` | int RDTUN | 16384 | Bound on entries one `ZFD_LIST_*` enumeration may return | `sys/contrib/openzfs/module/os/freebsd/zfs/zfs_handle.c` |

### hw.

| Name | Type | Default | Purpose | File |
|---|---|---|---|---|
| `hw.vmm.vmx.nested` | int RDTUN | 0 | Permit explicitly configured guests to use nested VMX (with `x86.nested_vmx` per VM) | `sys/amd64/vmm/intel/vmx.c` |
| `hw.vmm.vmx.nested_vpid` | int RDTUN | 0 | Expose nested VPID and INVVPID for live qualification; requires `nested` | same |
| `hw.vmm.svm.nested` | int RDTUN | 1 | Host policy permitting nested SVM for guests that opt in with `x86.nested_svm` (0 refuses it host-wide) | `sys/amd64/vmm/amd/svm.c` |
| `hw.vmm.pvclock.enabled` | int RDTUN | 0 | Advertise and service the KVM paravirtual clock | `sys/amd64/vmm/io/vpvclock.c` |
| `hw.virtio_iommu.enable` | int RDTUN | 0 | Attach to virtio-iommu devices; the driver does not provide busdma translation | `sys/dev/virtio/iommu/virtio_iommu.c` |
| `hw.virtio_mem.allow_plug` | int RDTUN | 0 | Issue PLUG requests toward the requested size; plugged memory is not onlined | `sys/dev/virtio/mem/virtio_mem.c` |

Per-device nodes under `dev.<driver>.<unit>`: `vtblk` gains
`write_zeroes_delete` (RW) and `num_queues`; `vtscsi` gains `num_queues`;
`vtballoon` gains `poisoned` and `free_page_hint_reported`; `vtiommu` gains
`attach_reqs`, `detach_reqs`, `map_reqs`, `unmap_reqs`, `probe_reqs` and
`faults`; `vtmem` gains `block_size`, `region_size`, `usable_region_size`,
`requested_size`, `plugged_size` and `plugged_blocks`; `vtrtc` gains
`alarm_time_ns` (RW), `alarm_count` and `alarm_observed_time_ns`; `vtnet`
receive statistics gain `hash` and `hash_invalid`; `vtfs` reports its
`tag`.

### net.

| Name | Type | Default | Purpose | File |
|---|---|---|---|---|
| `net.bluetooth.iso.rtx_timeout` | int RW | 60 | ISO retransmission timeout in seconds | `sys/netgraph/bluetooth/common/ng_bluetooth.c` |
| `net.bluetooth.iso.sockets.seq.debug_level` | uint RW | warn | Debug level of SEQPACKET ISO sockets | `sys/netgraph/bluetooth/socket/ng_btsocket_iso.c` |
| `net.bluetooth.iso.sockets.seq.queue_len`, `.queue_maxlen`, `.queue_drops` | uint RD | | Input queue state | same |

### Other prefixes

| Name | Type | Default | Purpose | File |
|---|---|---|---|---|
| `compat.linux.aio.max_wired_pages` | ulong RWTUN | 65536 | Pages Linux legacy AIO rings may wire | `sys/compat/linux/linux_aio.c` |
| `compat.linux.aio.wired_pages` | ulong RD | | Pages wired right now | same |
| `vm.stats.swap.discard_once`, `.discard_pages`, `.discard_errors` | counter | | Swap discard activity (Linux `swapon` discard policies) | `sys/vm/swap_pager.c` |

## New MAC policy entry points

`sys/security/mac/mac_policy.h` gains 65 members of `struct
mac_policy_ops`; three of them (`mpo_mount_check_mount`, `_update`,
`_unmount`) replace 5BSD's early mount hooks with upstream's richer
signatures, so 62 are net new. Each has a matching `mac_*()` entry in
`mac_framework.h` and a call site listed in `docs/macf-new-hooks.md`.
`mac_test` implements all of them; `mac_test_hooks.ko`
counts and can deny them. See [Policy Points](../capability/policy-points.md).

| Group | Count | Hooks |
|---|---|---|
| vnode change notification | 13 | `vnode_notify_create`, `_open`, `_rename`, `_unlink`, `_link`, `_truncate`, `_setmode`, `_setowner`, `_setflags`, `_setextattr`, `_deleteextattr`, `_setacl`, `_setutimes` |
| process | 9 | `proc_check_core`, `_fork`, `_mmap_anon`, `_mprotect`, `_ktrace`, `_suspend`, `_syscall`; `proc_notify_exec_complete`, `_exit` |
| ZFS administration | 8 | `zfs_check_send`, `_receive`, `_dataset_destroy`, `_pool_destroy`, `_pool_export`, `_key_load`, `_key_unload`, `_key_change` |
| virtual machines (vmm) | 7 | `vmm_check_create`, `_destroy`, `_reinit`, `_alloc_memseg`, `_mem_access`, `_memseg_access`, `_passthrough` |
| file descriptors | 6 | `file_check_inherit`, `_receive`, `_dup`, `_ioctl`, `_mmap`; `file_notify_close` |
| mount | 6 | `mount_check_snapshot_create`, `_delete`, `_revert` (new); `mount_check_mount`, `_update`, `_unmount` (re-declared) |
| vnode checks | 4 | `vnode_check_close`, `_truncate`, `_uipc_bind`, `_uipc_connect` |
| vsock providers | 4 | `vsock_provider_init_label`, `_destroy_label`, `_check_attach`, `_check_access` |
| exec relabel | 2 | `vnode_execve_will_relabel`, `vnode_execve_relabel` |
| rctl | 2 | `rctl_check_add_rule`, `_remove_rule` |
| kld | 1 | `kld_check_unload` |
| sockets | 1 | `socket_check_setsockopt` |
| system | 1 | `system_check_kas_info` |
| pseudo-terminals | 1 | `pts_check_open` |

The framework itself also gains FPFLAG fast paths on seven hot hooks, a
per-policy `mac_framework:::policy-decision` DTrace probe, and
`MAC_MAX_SLOTS` raised from 4 to 7.

## New constants

### procctl(2)

No new `PROC_*` commands. `sys/sys/procctl.h` is unchanged;
`sys/kern/kern_procctl.c` gains a `procctl` SDT provider (`cmd`, `deny`,
and one probe per command). Process control from the plane goes through
the node service described in mac_capability_node(4) instead.

### Capsicum rights and descriptor states

`sys/sys/capsicum.h`:

| Constant | Meaning |
|---|---|
| `CAP_JAIL_ATTACH`, `CAP_JAIL_REMOVE`, `CAP_JAIL_SET` | Rights on a jail descriptor for `jail_attach_jd`, `jail_remove_jd`, `jail_set` |
| `CAP_TIMERFD_GETTIME`, `CAP_TIMERFD_SETTIME` | Rights on a timerfd |
| `CAP_FCNTL_READAHEAD` | Right to `F_READAHEAD` |
| `CAP_POSIX_FADVISE` | Right to `posix_fadvise` |
| `CAP_XFER_UNLIMITED`, `CAP_XFER_ONCE`, `CAP_XFER_NONE` | States for `cap_xfer_limit(2)` |
| `CAP_CLOEXEC_UNLOCKED`, `CAP_CLOEXEC_LOCKED`, `CAP_CLOEXEC_ONCE` | States for `cap_cloexec_limit(2)` |
| `CAP_CLOFORK_UNLOCKED`, `CAP_CLOFORK_LOCKED`, `CAP_CLOFORK_ONCE` | States for `cap_clofork_limit(2)` |

`CAP_ALL1` widens to cover the new bits. `sys/sys/filedesc.h` adds the
per-descriptor flags `UF_MMAP_CAPMODE` and `UF_LOOKUP_CAPMODE` set by the
two `cap_*_capmode` calls; `<capsicum_helpers.h>` wraps them as
`caph_mmap_capmode()` and `caph_lookup_capmode()`. `sys/sys/sysent.h`
adds `SYF_CAPREQUIRED`; `sys/sys/procdesc.h` adds `PDF_SELF`.

### kqueue(2)

`sys/sys/event.h`:

| Constant | Meaning |
|---|---|
| `EVFILT_ENVFD` (-16) | Readiness on an envfd; notes `NOTE_ENVFD_WRITE`, `NOTE_ENVFD_SEALED` |
| `EVFILT_CRYPTODESC` (-17) | Events on a crypto descriptor; notes `NOTE_CRYPTODESC_RIGHTS`, `_REVOKE`, `_EXPIRE`, `_KEY_ROTATE`, `_KEY_DELETE` |
| `NOTE_CAPMODE`, `NOTE_JAILED`, `NOTE_SETUID`, `NOTE_CHROOT` | `EVFILT_PROCDESC` lifecycle notes (`NOTE_PCTRLMASK` widened to `0xff000000`) |

### Descriptor types

`sys/sys/file.h`: `DTYPE_MAC_CAPABILITY` (128), `DTYPE_ENVFD` (129),
`DTYPE_ZFSHANDLE` (130), `DTYPE_LINUXPIDFD` (131), `DTYPE_LINUXSIGNALFD`
(132), `DTYPE_LINUXPERF` (133). `sys/sys/user.h` adds the matching `kinfo_file`
types `KF_TYPE_MAC_CAPABILITY` (128), `KF_TYPE_ENVFD` (129) and
`KF_TYPE_ZFSHANDLE` (130), which libprocstat and fstat know; a Linux pidfd
reports as `KF_TYPE_PROCDESC`, and a Linux signalfd or perf descriptor as
`KF_TYPE_UNKNOWN`.

### Sockets

| Header | Constant | Meaning |
|---|---|---|
| `sys/sys/un.h` | `LOCAL_CAP_CONNECT` (4) | Require the peer to be in capability mode to connect and to send descriptors |
| | `LOCAL_CAPMODE_SERVER` (6) | Require the server to be in capability mode |
| | `LOCAL_CAP_REQ` (7) | Require capability mode to use this end |
| | `SUN_ABSTRACT_MAXLEN` (110) | Linux abstract-namespace name length |
| `sys/sys/socket.h` | `AF_VSOCK`, `PF_VSOCK` (64) | The vsock domain, above FreeBSD's families; `AF_MAX` is 65, one past it |
| | `SOCKCRED2_VERSION` (1) | `sockcred2` now carries `sc_capmode` |

### Files, processes and tracing

| Header | Constant | Meaning |
|---|---|---|
| `sys/sys/fcntl.h` | `F_OFD_GETLK` (25), `F_OFD_SETLK` (26), `F_OFD_SETLKW` (27) | Open-file-description locks |
| | `F_SEAL_FUTURE_WRITE` | No new shared writable mappings on a sealed memfd |
| `sys/sys/wait.h` | `WLINUXALL` | Wait for both kinds of children (Linux `__WALL`) |
| `sys/sys/ptrace.h` | `PTRACE_EXIT` | Stop before process teardown; `PT_KERN_*` are kernel-internal Linux ptrace requests |
