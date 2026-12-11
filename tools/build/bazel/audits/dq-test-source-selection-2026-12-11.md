# DescriptorQueue test Make selection audit (2026-12-11)

This is a source and profile inventory and initial Bazel declaration for the
DQ suite. The Make source selection below is exact, but the new Bazel targets
have not yet passed analysis, compilation, archive construction, or package
parity. The existing `tests/sys/dq/libdqtest/BUILD.bazel` target `:support`
remains the two-source support used by `lib/libdq/tests`; the new `:dqtest`
target models the full seven-source library required by `/usr/tests/sys/dq`.

## Make-selected outputs

With explicit `MACHINE=amd64 MACHINE_ARCH=amd64 TARGET=amd64 TARGET_ARCH=amd64`
and `MACHINE=arm64 MACHINE_ARCH=aarch64 TARGET=arm64 TARGET_ARCH=aarch64`,
`make -V` reports the same 56 `ATF_TESTS_C`, six `ATF_TESTS_SH`, 68 native
`PROGS` (the 56 C tests plus 12 helper/utility programs), subdirectory
`libdqtest`, package `dq-tests`, and test directory `/usr/tests/sys/dq`.
There is no architecture gate on these native test programs. Shell suite
wrappers and every declared program/helper install in the same test directory.
The Makefile also adds `dqpass.expected`, `dqtree.expected`,
`dq_errsets.expected`, `dq_suites.subr`, and `dq_hang.subr` as package files.

The exact C ATF selections are `dq_identity_test`, `dq_read_test`,
`dq_stage1a_test`, `dq_lifecycle_test`, `dq_concurrency_test`,
`dq_deadline_test`, `dq_observer_test`, `dq_observe_test`,
`dq_negative_test`, `dq_oes_test`, `dq_write_test`, `dq_setattr_test`,
`dq_fsync_test`, `dq_lock_test`, `dq_ioctl_test`, `dq_note_test`,
`dq_group_test`, `dq_kqueue_oracle_test`, `dq_mac_test`, `dq_mmap_test`,
`dq_sendfile_test`, `dq_cache_test`, `dq_async_test`, `dq_attach_test`,
`dq_resolve_test`, `dq_socket_test`, `dq_served_test`, `dq_start_test`,
`dq_tree_oracle_test`, `dq_cwd_test`, `dq_getcwd_test`, `dq_kclass_test`,
`dq_exec_test`, `dq_launch_test`, `dq_bootstrap_test`,
`dq_legitimacy_test`, `dq_owner_test`, `dq_swap_test`,
`dq_restricted_test`, `dq_standing_test`, `dq_ptrace_test`,
`dq_execpin_test`, `dq_present_test`, `dq_execguard_test`, `dq_abi_test`,
`dq_confine_pins_test`, `dq_realp_test`, `dq_jailscope_pins_test`,
`dq_jail_test`, `dq_fullpath_under_test`, `dq_follow_pins_test`,
`dq_fdlimits_pins_test`, `dq_fdlimits_test`, `dq_execdecide_test`,
`dq_follow_test`, and `dq_control_test`. The six shell selections are
`dq_dtrace_test`, `dq_testopen_test`, `dq_oracle_test`,
`dq_tree_suites_test`, `dq_tree_hang_loop`, and `dq_dqswap_test`.

The twelve additional native programs are `dqpass`, `dq_hangwatch`,
`dqswap`, `dqtree`, `dq_exec_helper`, `dq_execpin_helper`,
`dq_confine_helper`, `dq_jailscope_helper`, `dq_follow_helper`,
`dq_owner_helper`, `dq_legitimacy_helper`, and `dq_sockprog`.

A further 13 freestanding foreign-ABI executables are generated as package
files only when `MACHINE_ARCH=amd64`, `COMPILER_TYPE=clang`, and
`LINKER_TYPE=lld`: eleven x86-64 Linux images and two i386 images (one
FreeBSD, one Linux). The foreign programs use `-nostdlib -static`, the local
`dq_linux.h`, and the explicit clang target; they are not normal native
`PROGS`. The x86-64 Linux names are `dq_owner_linux`, `dq_opath_linux`,
`dq_swap_linux`, `dq_legitimacy_linux`, `dq_standing_linux`,
`dq_execguard_linux`, `dq_mmap_linux`, `dq_confine_linux`,
`dq_realp_linux`, `dq_follow_linux`, and `dq_control_linux`; the i386 names
are `dq_legitimacy_ilp32_freebsd` and `dq_legitimacy_ilp32_linux`. ARM64
selection excludes all thirteen.

## Source and dependency shape

Each of the 56 C ATF programs links the private `dqtest` support archive;
that archive is built from `dqt_access.c`, `dqt_fd.c`, `dqt_harness.c`,
`dqt_server.c`, `dqt_sleepwatch.c`, `dqt_sysctl.c`, and `dqt_tree.c`. The suite
adds source include roots for `sys`, `lib/libdq`, and `libdqtest`, plus
specialized roots for `lib/liboes`, `lib/libservice`, Capsule support,
`lib/libnotify`, `lib/liblogcmp`, `lib/libsysctlcmp`, `tests/sys/kern`, and
`lib/libcapability`.

Common link dependencies are `dq`, `pthread`, and `util`, in addition to
ATF-C and `dqtest`. Per-target dependencies add `oes`, `notify`, `logcmp`,
`sysctlcmp`, `service`, `jail`, `capability`, and `memstat`. The native helper
programs include `dqpass`, `dq_hangwatch`, `dqswap`, and `dqtree` from this
suite or `share/examples/dq`, plus the exec, exec-pin, confinement,
jailscope, follow, owner, legitimacy, and socket helpers.

The shell wrappers rely on shared `.subr` files and staged test executables;
`dq_oracle_test` and `dq_tree_suites_test` also have explicit 7200-second
Kyua timeouts. Many tests carry `is_exclusive=true` because they change
host-wide sysctls, tracing, jails, mounts, or global DQ state. A complete
Bazel archive must preserve that metadata, wrapper/helper/data payloads, and
AMD64-only foreign images, and must remain fail-closed until both profiles
have fresh archive verification.

The new `tests/sys/dq/BUILD.bazel` declares the native and foreign targets,
the Kyuafile and data entries, and the `dq-tests` installation archive;
`tests/BUILD.bazel` includes that archive in the fail-closed candidates. It
also adds only the source visibility needed for Make's `responsibility_pins.h`
and the two `share/examples/dq` C sources. These declarations still require
analysis and output qualification.

## Qualification status

The maintained build-bsd SDK gate is still pending fresh staged headers. The
recent `tests/sys/capsicum` Make probe stopped on a missing current
`sys/channel.h` in the host include tree, so DQ compilation and Bazel
qualification are deferred until the active world build supplies fresh
verified SDK inputs. No standalone Bazel invocation or old archive receipt is
being used to qualify these declarations.
