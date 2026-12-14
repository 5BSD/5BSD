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
    for file in files:
        # rules_cc names a position-independent object "name.pic.o". Keep the
        # source-level order contract in Make's "name.o" spelling while
        # preserving the actual PIC file passed to the linker.
        name = file.basename
        if name.endswith(".pic.o"):
            name = name[:-len(".pic.o")] + ".o"
        if name in indexed:
            fail("ambiguous object basename: " + name)
        indexed[name] = file
    if sorted(indexed) != sorted(names):
        fail("explicit object order must cover the complete object inventory; found " + str(sorted(indexed.keys())) + ", expected " + str(sorted(names)))
    return [indexed[name] for name in names]
