# Kqueue test integration (2026-12-11)

The current `tests/sys/kqueue/Makefile` selects six root ATF programs:
`kqueue_fork`, `kqueue_peek_signal`, `proc1_test`, `proc3_test`, `sig_test`,
and `vnode_test`. The last four compile the corresponding
`contrib/netbsd-tests/kernel/kqueue/t_*.c`, use `h_macros.h`, and link the
PIE `libnetbsd` archive. `proc2_test` is explicitly disabled by Make because
it violates the `NOTE_TRACKERR` invariant. The root Kyuafile includes
`libkqueue/Kyuafile`; the child Makefile selects the plain
`kqueue_test` from `main.c`, `read.c`, `timer.c`, `vnode.c`, `proc.c`,
`signal.c`, and `user.c`.

The Bazel integration declares these six ATF programs and the child plain
program, their separate installation archives, the root Kyua include, and
the four imported NetBSD sources/header visibility. Both archive labels are
included in the fail-closed installation candidate set.

## Make reference status

Fresh AMD64 and ARM64 object directories were used under
`/usr/obj/usr/src/qual-kqueue-final-20261211`. AMD64 built all six root
programs. The separate child Make builds succeeded on both architectures;
`file(1)` identified their `kqueue_test` outputs as x86-64 and AArch64 PIE
executables respectively. Root Kyuafiles were generated for both profiles
and are byte-identical, with the six ATF registrations and child include.

The ARM64 root build could not compile `kqueue_fork.c` against the existing
`/usr/obj/usr/src/arm64.aarch64/tmp` headers: `sys/user.h` reaches `sys/proc.h`,
which references `audit_token_t`, but the staged `<bsm/audit.h>` is older than
the current source header and does not define that type. This is a stale
SDK/header qualification blocker, not a test BUILD change. The full ARM64
root Make build and both Bazel archives remain unqualified pending a fresh
SDK staged through maintained `build-bsd` inputs. No Bazel archive parity is
claimed by this report.
