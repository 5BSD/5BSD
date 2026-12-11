# Gate for making Bazel the production default

Status as of 2026-12-11: Bazel is available through the maintained
`build-bsd --build-backend=bazel` path, and its `build` action now routes through
the receipt-bound package workflow. The frontend default remains `bsd-make`.
Keep that default until the gates below pass on both AMD64 and ARM64.

## Evidence in hand

The retained native qualification captures show successful package-target
execution:

- `bazel-revival-amd64-system-packages-20261211-r4`: target
  `//:amd64_system_packages`, 907 output files including 453 package archives.
- `bazel-revival-arm64-system-packages-20261211-r9`: target
  `//:arm64_system_packages`, 883 output files including 441 package archives.

Both receipts have `status=passed`, but `test_execution=none` and an empty test
selection. Their declared limitations say the SDK was Make-built and that they
do not establish world/kernel/bootstrap qualification, package parity,
installation, publication, or performance. These are package-graph build
receipts, not end-to-end production package workflow results.

AMD64 has a stronger package comparison: the default 445 Bazel archives have
complete matching Make manifests and independent inspection against the same
captured native installation corpus. The comparison does not establish that a
separate Make `buildworld` produced those payload bytes. The qualification
explicitly leaves independent Make-world byte comparison open. ARM64 has no
equivalent complete Make package comparison. Its maintained hardware profile is
`no-hardware-ports`; native ARM64 port builds are not part of the current Bazel
workflow.

## Required gates before changing the default

1. Run the maintained `build-bsd build --build-backend=bazel` workflow from a
   finalized source-provenance receipt on AMD64 and ARM64, with production
   malloc and the standard `/usr/obj` roots. Keep both runs as candidates until
   accepted. Verify the package and GENERIC kernel artifacts, all malloc and
   kernel-option checks, AMD64 ports inputs where selected, hardware checks,
   repository provenance, and combined publication. Confirm that the Bazel
   branch skips Make base `packages`; Make may continue to orchestrate ports and
   publication.
2. Build independent Make controls from the same source revision and effective
   options: production `buildworld`, kernel, and staged installation under
   `/usr/obj`. Compare the complete installed file set and contents, including
   generated files, ELF metadata, links, modes, ownership, flags, and directory
   policy, against the Bazel-produced package payloads for both architectures.
   Compare every selected package manifest with no ignored fields, using an
   explicit matched epoch. The AMD64 same-corpus comparison does not satisfy
   this gate; ARM64 needs the full comparison too.
3. Run the selected base and kernel tests on both architectures, then qualify
   package solver, fresh install, reinstall, upgrade-state preservation, boot,
   and service startup using the Bazel-produced kernel and packages. A Make-built
   kernel or init in the VM is not evidence for this gate.
4. Qualify the bootstrap and execution SDK path without relying on a Make-built
   base-world SDK. Verify clean builds and the required cache, reproducibility,
   resource, and failure-reporting behavior from fresh object roots.
5. Only after those results pass, switch the frontend default and update tests
   and manuals. Repeat the full maintained build and publication checks with no
   explicit backend override; verify the base producer is Bazel and Make is used
   only for the selected ports and maintained publication integration.

No package installation or host reboot is part of these gates. They qualify
artifacts and disposable VM behavior only; repository `latest` advances only
after the existing complete-publication and provenance checks pass.

## Relevant implementation and evidence

- `usr.sbin/bsd-build/build-bsd.c`: Bazel package input generation and workflow
  dispatch; Bazel `build` aliases `packages` while explicit `world` and `kernel`
  remain compile-only.
- `usr.sbin/bsd-build/bazel-package-workflow.py`: source receipt, package and
  kernel binding, Bazel base repository, then maintained hardware/publication
  targets.
- `release/Makefile.hardware`: with `BAZEL_BASE_REPOSITORY` set, checks the
  Bazel base repository and skips Make `packages`; remaining Make targets check
  and build hardware packages and publish the combined repository.
- `WORLD-PACKAGE-INSPECTION-QUALIFICATION.md`: AMD64 matched-epoch comparison
  and its explicit independent-world limitation.
- Captured receipts and artifact manifests are under
  `/usr/obj/usr/src/bazel-revival-{amd64,arm64}-system-packages-*`.
