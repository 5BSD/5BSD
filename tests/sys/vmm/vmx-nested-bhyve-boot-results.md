# Intel nested bhyve boot results

The required guest is 5BSD L2 under each of two L1 hypervisors: 5BSD/bhyve and Linux/KVM. The table records the bhyve runs, including additional Alpine guest coverage. Linux/KVM reached L1 userspace, but its previous run stopped during an Alpine L2 attempt before it launched 5BSD. The Linux/KVM to 5BSD result is pending.

On 2026-12-28, an Intel Core Ultra 7 258V booted the following L2 workloads under a 5BSD bhyve L1. The physical host and L1 both used the installed 5BSD kernel at image revision `40f51c890adc` with the Intel VMM patch at `eaad4540f06e`. Both module images had SHA-256 `fc2cc6e94bda1e533be3531ac5f1320b2c7cd2f028c9f84cb76427f7c0d2fcf4`. Nested VPID was off. The L1 kernel matched its installed bhyve userland.

| L2 guest | vCPUs at each layer | Elapsed | Guest evidence |
| --- | ---: | ---: | --- |
| 5BSD | 1 | 52 s | Disk copy and timer passed |
| Alpine 3.23.8 | 1 | 75 s | Userspace marker on the proof disk |
| 5BSD | 2 | 59 s | Two CPUs reported, disk copy and timer passed |
| Alpine 3.23.8 | 2 | 90 s | Two CPUs activated, userspace marker on the proof disk |

Times include L1 launch, L2 boot, and shutdown. The four runs were sequential. Each recorded a clean guest poweroff and passed its checks. Alpine reported kernel `6.18.60-0-virt`. The harness restored the stock host module and both nested tunables to zero. AMD regression coverage, concurrent guests, checkpoint/restore, and VPID-on operation require separate evidence.

The separate physical laptop boot hang remains open. The verbose console last showed a successful ACPI D0 transition for I2C4.TPD0. A boot with I²C HID probing disabled stopped at the same visible line, and Ctrl+Alt+Esc produced no visible debugger prompt. No stack trace identifies the blocked code. The four passes above used the installed laptop kernel with a temporary patched VMM module.
