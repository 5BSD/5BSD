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

This is the package-graph filtering boundary only. `build-bsd` and its
qualification backend do not yet resolve the Make selectors or pass these
settings. Root Make traversal, architecture/config-aware product mapping,
`MODULES_EXTRA` and `ALL_MODULES` alternate-producer coverage, receipt binding,
and AMD64/ARM64 selector-package qualification remain required before any
selector is accepted by the maintained frontend. Until that wiring is complete,
the settings default off and selector requests remain rejected.
