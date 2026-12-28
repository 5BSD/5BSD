# Kernel and base requests from the ports work

Small items found while porting.  None is started.  "Evidence on the ports machine"
means a probe or report exists there; ask for it before starting.

| Request | Detail | Needed by |
|---|---|---|
| Fabric provider for OpenStack networking | `libnetworkcmp` in `dev` has no `networkcmp_fabric_*` (ensure_network, bind_port, unbind_port, update_remote_group, update_port_policy, watch, snapshot, ...) that `openstack/py-networking-5bsd` calls.  An earlier branch, `openstack/fabric-provider` (90639ab3d1a), is unfinished work of several weeks.  Until it lands, OpenStack uses upstream ML2/OVS | OpenStack networking without OVS |
| VNET-aware vxlan(4) | A per-VNET cloner (as `if_geneve.c` does with `VNET_SYSINIT`) and `PRIV_NET_VXLAN` in `prison_priv_check()`, so that Kubernetes nodes in VNET jails can use VXLAN | Kubernetes nodes in jails using VXLAN |
| vmm builds without `BHYVE_SNAPSHOT` | `vm_set_tsc_offset()` is defined in `sys/amd64/vmm/vmm.c` only under `options BHYVE_SNAPSHOT`, but `svm.c` calls it always, so a kernel configuration without `BHYVE_SNAPSHOT` builds a `vmm.ko` that cannot load | any time |
| Atomic retire-if-empty for rdom | `RDOM_RETIRE` with a flag that refuses with EBUSY while the subtree has members or bound jails, so a user-space owner can release an empty domain without racing a concurrent join.  ocijail uses a directory lock meanwhile.  Now part of rdom slice S1b (`rdom/LIFECYCLE-design.txt` (2)) | ocijail |
| SIGCHLD when zombies pass to the next reaper | When a reaper (procctl `PROC_REAP_ACQUIRE`) exits, its zombie children are handed to the next reaper without a SIGCHLD to it, so a waiting supervisor does not learn of them.  Confirmed by a probe; evidence and a proposed fix on the ports machine | container runtimes and supervisors |
| rdom count limits for kernel objects | Per-domain counts for kernel objects that today have only a global or a per-uid bound (for example the mac_capability instance limit, 1024, `mac_capability_core.c:453`, and the per-uid kernel buffer limits, which jail root shares with host root).  Part of rdom slice S3 (`rdom/DESIGN.md` 3.2, 7.7) | multi-tenant hosts |
| Bazel userland drift | `//sys/dev/mac_capability:channel_headers` still names the removed `mac_capability_channel_proto.h` (capsule and about ten provider tests use it); `share/man/man4/BUILD.bazel` lists the removed `mac_capability_channel.4` and `mac_capability_identity.4`.  Not verified with a Bazel build | Bazel builds of userland |
| `vm-provider.sh` and a compiled-in mac_do | `tools/build/fuchsia/vm-provider.sh` adds `mac_do_load` even when mac_do is in the kernel; drop it once the mac-do series lands | after `patches/1-mac-do/` |
| procstat and dq-served objects | Decide whether objects served by dq show a "served" marker in procstat or stay invisible (recommended: invisible) | descriptor tooling |
| Own version and vendor fields in os-release | 5BSD's own fields instead of the inherited ones | release |
| OpenCrypto for identities | See `designs/opencrypto-workload.md` | SPIRE and Envoy keys in crypto descriptors |
| `confine-and-learning-mode.md` rev 3.3 | The confine design (`designs/confine.md`) builds on slice names from this document, which is not in this tree; publish it or send it with the confine work | confine |

## Host hard hang under Envoy network unit tests

A host hard hang has been seen while Envoy's network unit tests run on a 5BSD host.
It is under investigation in bhyve guests; no cause is established yet.
