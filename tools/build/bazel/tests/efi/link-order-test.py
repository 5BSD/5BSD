# SPDX-License-Identifier: BSD-2-Clause
"""Check that post-input linker options reach the declared boot link."""
import argparse
from pathlib import Path
import subprocess
import unittest

parser = argparse.ArgumentParser()
parser.add_argument("--image", required=True, type=Path)
parser.add_argument("--nm", required=True, type=Path)
args, remaining = parser.parse_known_args()
import sys
sys.argv[1:] = remaining


class LinkOrder(unittest.TestCase):
    def test_trailing_defsym_is_applied(self):
        result = subprocess.run([str(args.nm), "--defined-only", str(args.image)],
                                check=True, capture_output=True, text=True,
                                env={"LC_ALL": "C"})
        self.assertRegex(result.stdout, r"\b0000000000005a17\s+.*VMM_TEST_TRAILING_OPTION\b")


if __name__ == "__main__":
    unittest.main()
