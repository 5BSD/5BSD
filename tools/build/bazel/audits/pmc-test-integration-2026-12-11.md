# PMC test integration (2026-12-11)

The current Make profile selects seven common ATF programs in both
architectures: `pmc_api_test`, `pmc_credexec_test`, `pmc_detach_test`,
`pmc_exec_test`, `pmc_lifecycle_test`, `pmc_log_test`, and `pmc_wrap_test`.
AMD64 also selects `pmc_exterr_test`, which requires root. The detach test
additionally links pthread; all programs link libpmc. The Bazel declarations
reflect the AMD64-only program, its required-user metadata, the pthread
dependency, and the libpmc/ATF dependencies. The archive is an installation
candidate.

For direct cross-Make qualification, `TARGET` and `TARGET_ARCH` are not
enough: the test Makefile gates the AMD-only test on `MACHINE_ARCH`. The
corrected profile commands also set `MACHINE=arm64 MACHINE_ARCH=aarch64`
(and the AMD64 equivalents).

Fresh explicit-machine Make builds under
`/usr/obj/usr/src/qual-pmc-profile-20261211` built all eight AMD64
executables. The ARM64 profile generated the expected seven-program
Kyuafile, with no `pmc_exterr_test`, but compilation stopped because the
existing ARM64 staged `<sys/proc.h>` uses `audit_token_t` while its staged
`<bsm/audit.h>` does not define it. This is the known stale SDK/header issue;
the corrected profile does not select the AMD-only test. Bazel archive
analysis and parity remain pending a fresh SDK receipt through maintained
`build-bsd`.
