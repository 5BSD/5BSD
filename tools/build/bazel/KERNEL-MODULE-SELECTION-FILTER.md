# Typed kernel module selection filter

The kernel module set provider now preserves both its complete declared
`available_members` and its filtered `members`. The internal
`kernel_module_selection_enabled` and `kernel_module_products` settings select
exact source labels at analysis time, and the aggregate AMD64/ARM64 module
installations reject requested products that are absent from their declared
provider graph. The resulting installation manifest and payload contain only
selected module products. With selection disabled, existing default membership
is preserved; an enabled empty product list produces an empty module payload.

The analysis tests cover default and filtered membership, payload narrowing,
explicit empty selection, and missing-label rejection. All 20
`kernel_module_context` analysis tests passed in an isolated workspace.

The maintained `build-bsd` frontend now passes module selectors to
`build_bsd_inputs.py`. That helper resolves them through the recursive Make
inventory, maps every selected leaf to one architecture-specific product
candidate, and stores the complete inventory and exact selector values in the
source-graph input. The qualification backend verifies the selector record,
current `.src_opts`, and generated `opt*.h` bytes, binds those files across the
Bazel run, and records the selector evidence in its receipt. The frontend
leaves selection disabled when no selector is requested.

This is wired but not yet fully qualified: the aggregate root must analyze all
selected products, and AMD64/ARM64 package manifests still need parity checks
for default selection, overrides, extras, exclusions, and `ALL_MODULES`
alternate producers. Missing Make mappings and products absent from the
declared architecture root fail closed during input generation or Bazel
analysis.
