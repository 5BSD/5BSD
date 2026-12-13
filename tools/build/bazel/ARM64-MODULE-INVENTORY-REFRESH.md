# ARM64 module inventory refresh (2026-12-13)

This refresh supersedes the conservative declaration counts and missing-BUILD
claim in the Dec 10 r4 inventory note in `COMPLETION-PLAN.md`. It used the
captured ARM64 GENERIC configuration from
`/usr/obj/usr/src/bazel-revival-arm64-config-snapshot-20261210-r1/captured-config`
with empty source, make, and environment configuration overrides.

The maintained recursive Make inventory selected 635 leaf modules. All 635
have an ARM64 Bazel module declaration and a `BUILD.bazel` file; there were no
inventory errors. The parser recognized a direct module macro for 584 leaves;
the other 51 use indirect/computed forms, so direct-macro recognition is not a
provider completeness test. The earlier three absent BUILD files (`if_axa`,
`dpaa2`, and `felix`) have since been added and have focused build evidence in
the completion ledger.

The exact JSON result is retained at
`/usr/obj/usr/src/build-runs/arm64-module-inventory-current-20261213/module-inventory.json`
(SHA-256 `df1595944670af24877d0b63538b0bbdd332f8beb99073ea01d7ac66383f60f5`).
It was generated with:

```sh
/usr/local/bin/python3.12 /usr/src/tools/build/bazel/module_inventory.py \
  --src /usr/src --target arm64 --target-arch aarch64 \
  --kernel-build-dir /usr/obj/usr/src/bazel-revival-arm64-config-snapshot-20261210-r1/captured-config \
  --src-conf /dev/null --make-conf /dev/null --source-env-conf /dev/null \
  --jobs 16 \
  --output /usr/obj/usr/src/build-runs/arm64-module-inventory-current-20261213/module-inventory.json
```

At capture time `/usr/src` was at HEAD
`938640f2b4fd5f7e2dd1b5cedf3d5fd4199436d4` with a dirty worktree, including
modified module BUILD files. This is evidence about that then-current source
tree and saved configuration, not a clean-HEAD source digest. The inventory
proves Make selection and declaration/BUILD-file presence only; it does not
prove Bazel target analysis, compilation, aggregate staging, package parity,
runtime behavior, or publication.
