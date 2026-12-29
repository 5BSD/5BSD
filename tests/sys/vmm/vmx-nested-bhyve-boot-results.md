# Intel nested bhyve boot results

The required L2 boot for this qualification is 5BSD under a 5BSD/bhyve L1. The Alpine L2 results below provide additional coverage. Linux/KVM as L1 previously reached userspace and initialized KVM.

On 2026-12-28, an Intel Core Ultra 7 258V booted the following L2 workloads under a 5BSD bhyve L1. The physical host and L1 both used the installed 5BSD kernel at image revision `40f51c890adc` with the Intel VMM patch at `eaad4540f06e`. Both module images had SHA-256 `fc2cc6e94bda1e533be3531ac5f1320b2c7cd2f028c9f84cb76427f7c0d2fcf4`. Nested VPID was off. The L1 kernel matched its installed bhyve userland.

| L2 guest | vCPUs at each layer | Elapsed | Guest evidence |
| --- | ---: | ---: | --- |
| 5BSD | 1 | 52 s | Disk copy and timer passed |
| Alpine 3.23.8 | 1 | 75 s | Userspace marker on the proof disk |
| 5BSD | 2 | 59 s | Two CPUs reported, disk copy and timer passed |
| Alpine 3.23.8 | 2 | 90 s | Two CPUs activated, userspace marker on the proof disk |

Times include L1 launch, L2 boot, and shutdown. The four runs were sequential. Each recorded a clean guest poweroff and passed its checks. Alpine reported kernel `6.18.60-0-virt`. The harness restored the stock host module and both nested tunables to zero. AMD regression coverage, concurrent guests, checkpoint/restore, and VPID-on operation require separate evidence.

At the time of these runs, the separate physical laptop boot hang was still under investigation. The verbose console last showed a successful ACPI D0 transition for I2C4.TPD0. A boot with I²C HID probing disabled stopped at the same visible line, and Ctrl+Alt+Esc produced no visible debugger prompt. No stack trace identifies the blocked code. The four passes above used the installed laptop kernel with a temporary patched VMM module.

## Rebased module retest

Both the physical Intel host and the 5BSD/bhyve L1 ran the module built from revision `f6dfb18d298` (SHA-256 `e1467a5181e58fa9faef980385b2582690f520029324fc8b6b5248efbe1bc629`) with the installed kernel and nested VPID off. The 5BSD L2 disk and timer checks passed at one vCPU in 49 seconds and at two vCPUs in 58 seconds, measured from L1 launch through shutdown. Each guest reported the requested CPU count. Both layers powered off cleanly, all VM devices were removed, and the host restored its stock VMM.

## Installed host kernel retest

On the same Intel laptop, the installed GENERIC kernel at `44f86d8cac89` booted to userspace with the BE201 attached and Wi-Fi associated. This build includes the LinuxKPI firmware fix merged in `5e447a7a82a`. The earlier hang produced no stack trace, so this successful boot does not establish its cause.

The physical host used its packaged `/boot/kernel/vmm.ko` (SHA-256 `db174ebf787560d381fc70449c73f7f394b67a2fa69169480e5efa375c99a7a4`). The 5BSD/bhyve L1 used the same guest image and VMM module as the rebased module retest. Nested VPID was off.

| vCPUs at each layer | Elapsed | 5BSD L2 result |
| --- | ---: | --- |
| 1 | 50 s | Reached userspace, passed the disk and timer checks, emitted the success marker, and powered off cleanly. |
| 2 | 54 s | Reached userspace and reported two CPUs. The console showed the copy and checksum comparison after the timed sleep, followed by clean poweroff. The harness returned failure because the final success marker was absent from the captured console. |

After the two-vCPU run, the two 65,536-byte files extracted from the L2 disk image compared byte for byte. Both runs measured from L1 launch through shutdown. The host restored both nested VMX settings to zero. The previously recorded Linux/KVM L1 result used the earlier host kernel.
