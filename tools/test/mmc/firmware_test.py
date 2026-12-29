#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard
"""Check asynchronous firmware ownership and failure semantics."""
import sys
sys.dont_write_bytecode = True
from power_test import run_test

if __name__ == "__main__":
    # linuxkpi_release_firmware: _linuxkpi_request_firmware frees its
    # wrapper with it.  lkpi_fw_module_hold/put exist only in sources older
    # than fix/iwlwifi-firmware-load (optional), so the fixture still runs
    # there and fails at its assertion instead of at compile time.
    run_test("firmware_test.c", [
        ("sys/compat/linuxkpi/common/src/linux_firmware.c", *entry)
        for entry in [
            ("void", "linuxkpi_release_firmware"),
            ("static int", "lkpi_fw_module_hold", True),
            ("static void", "lkpi_fw_module_put", True),
            ("static int", "_linuxkpi_request_firmware"),
            ("static void", "lkpi_fw_task"),
            ("int", "linuxkpi_request_firmware_nowait"),
        ]
    ])
