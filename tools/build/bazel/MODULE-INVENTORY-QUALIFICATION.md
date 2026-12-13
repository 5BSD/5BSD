# Module declaration inventory correction (2026-11-03)

## Defect and correction

A BUILD file can contain only headers. Directory presence therefore failed to
identify the missing ZFS loadable module, even though separate OpenZFS built-in
kernel objects exist. The earlier generic-macro regular expression also omitted
firmware module producers and could match comments or unrelated module names.

module_inventory.py now parses BUILD syntax as data without executing it. It
counts literal top-level module calls whose module name equals the selected
Make KMOD and whose producer is loaded from the maintained generic or firmware
module helper. Loaded aliases are recognized. Headers, comments, string content,
unrelated module names and identically named helpers from unrelated files do
not count. Parse failures make the audit incomplete rather than contributing
coverage. No per-module exception list or copied inventory is introduced.

Format 3 retains the generic-only direct_module_macro fields and adds explicit
amd64_module_declarations plus selected_with/without_amd64_module_declaration.
These are source declaration counts. They do not resolve arbitrary Starlark
expressions, prove configured target analysis, cover cross-architecture macros,
or prove successful builds/loading. Unsupported declaration forms remain gaps.
Complete means the Make traversal completed without inventory errors, not that
the modules or migration are complete.

## Verification

Twelve unit tests pass directly, including real BSD Make parent-export/source
context tests and the header-only, commented, wrong-name, loaded-alias, unrelated
helper and malformed-source regressions. The registered Bazel target
//tools/build/bazel:module_inventory_test also passes through the maintained
format-5 backend, with one reported target and no reported skips.

Before the ZFS migration, a fresh recursive original Make inventory with all
sixteen query workers found
729 selected amd64 GENERIC leaves and 729 BUILD files, but only 728 recognized
module producers: 690 generic and 38 firmware. ZFS was the sole missing producer. The subsequent
[ZFS native migration](ZFS-MODULE-QUALIFICATION.md) closes that gap, with a fresh
729/729 declaration inventory under
/usr/obj/usr/src/bazel-zfs-module-selected-declarations-20261103/amd64.json.

Evidence:
- /usr/obj/usr/src/bazel-current-module-declarations-20261103/amd64.json
- /usr/obj/usr/src/bazel-module-inventory-test-r1-20261103/receipt.json
- /usr/obj/usr/src/bazel-module-inventory-test-r1-20261103-inputs/inputs.json

This changes audit reporting only. No build-bsd input, backend build contract,
installation, signing, security policy or publication behavior changes; no
frontend-C or manual interface update is required. Make remains the production
default. BIP stays excluded.


## Architecture product-label candidates (2026-12-13)

The inventory now emits format 4 (or format 5 with Make leaf-policy data) and
reports conservative per-architecture Bazel product-label candidates when a
selected source KMOD has exactly one recognized literal module producer. An
unresolved status means no unique source candidate was found. These labels are
not verified by Bazel analysis, provider inspection, package membership, or
build execution, and they do not implement Make selectors. They are inputs to
the maintained selector resolver. The resolver binds the selected target's
`.src_opts`, generated `opt*.h` option files, architecture, selector values,
Make inventory, and resulting product labels into the Bazel source-graph input
and qualification receipt. Product graph coverage and package parity remain
unqualified; absent root products fail closed during analysis.
The module inventory test suite passes all 18 cases, including candidates for
three real FireWire BUILD declarations.

## `ALL_MODULES` nested producer traversal (2026-12-13)

The selector-aware traversal now carries `ALL_MODULES` into every nested Make
query. This matches recursive Make command-line propagation and is required by
nested producers in `khelp`, `cc`, `tcp`, `netgraph`, and other module families;
the other three selectors remain root-only because the maintained root Makefile
applies them while constructing its `SUBDIR` list. All 18 inventory unit tests
pass with a regression asserting this boundary.

Fresh real Make traversals with `ALL_MODULES=yes` completed without traversal
errors for both architectures: 740 AMD64 leaves and 640 ARM64 leaves. Each leaf
has a unique source-macro candidate for its architecture (740/740 and 640/640).
These are still candidates: the run did not configure-check every target,
verify membership in the aggregate Bazel roots, build the products, or compare
the resulting pkgbase payloads. The authoritative JSON reports and hashes are
recorded in
[`AMD64-ARM64-MODULE-CANDIDATE-INVENTORY.md`](AMD64-ARM64-MODULE-CANDIDATE-INVENTORY.md).
