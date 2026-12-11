# SPDX-License-Identifier: BSD-2-Clause
"""Check source-identity archives preserve repeated Make member names/order."""

import os
import pathlib
import subprocess


def find_runfile(name):
    root = pathlib.Path(os.environ["TEST_SRCDIR"])
    matches = [path for path in root.rglob(name) if path.is_file()]
    if len(matches) != 1:
        raise AssertionError(f"expected one runfile named {name}, found {matches}")
    return matches[0]


archive = find_runfile("libduplicate_members.pic.a")
archiver = find_runfile("llvm-ar")
members = subprocess.check_output([str(archiver), "t", str(archive)], text=True).splitlines()
if members != ["item.pico", "item.pico"]:
    raise AssertionError(f"unexpected archive members/order: {members}")
