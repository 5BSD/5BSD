# SPDX-License-Identifier: BSD-2-Clause
"""Reconcile explicit linker order with the complete declared object inventory."""


def ordered_objects(files, names):
    if not names:
        return files
    if len(names) != len(depset(names).to_list()):
        fail("duplicate name in explicit object order")
    if any([not name or name in [".", ".."] or "/" in name or "\\" in name for name in names]):
        fail("explicit object order requires basenames")
    indexed = {}
    logical_indexed = {}
    for file in files:
        # Keep the actual rules_cc name and Make's logical .o spelling. This
        # lets module inventories use Make order while explicit callers can
        # still select a .pic.o artifact by its real basename.
        basename = file.basename
        if basename in indexed:
            fail("ambiguous object basename: " + basename)
        indexed[basename] = file
        logical_name = basename
        if basename.endswith(".pic.o"):
            logical_name = basename[:-len(".pic.o")] + ".o"
        if logical_name in logical_indexed:
            fail("ambiguous object basename: " + logical_name)
        logical_indexed[logical_name] = file
    if sorted(indexed.keys()) == sorted(names):
        return [indexed[name] for name in names]
    if sorted(logical_indexed.keys()) == sorted(names):
        return [logical_indexed[name] for name in names]
    fail("explicit object order must cover the complete object inventory; found " + str(sorted(indexed.keys())) + ", expected " + str(sorted(names)))
