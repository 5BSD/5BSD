import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest import mock

src = Path(__file__).parents[3]
workflow_path = src / "usr.sbin/bsd-build/bazel-package-workflow.py"
spec = importlib.util.spec_from_file_location("workflow", workflow_path)
workflow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(workflow)

class StopAfterPreflight(Exception):
    pass

class Arm64IdentityProfile(unittest.TestCase):
    def test_profile_passes_preflight_and_selects_aarch64_qualification(self):
        profile = src / "release/tools/hardware-ports.aarch64-identity"
        self.assertEqual(workflow.hardware_profile_backend(profile), "kernel-identity-only")
        with tempfile.TemporaryDirectory(dir="/usr/obj") as temporary:
            root = Path(temporary)
            inputs = root / "inputs.json"
            ports_support_inputs = root / "ports-support-inputs.json"
            inputs.write_text("{}")
            ports_support_inputs.write_text("{}")
            argv = ["bazel-package-workflow.py", "--src", str(src), "--obj", str(root),
                    "--objtop", "/usr/obj/usr/src/arm64.aarch64", "--bazel", "/usr/bin/true",
                    "--inputs", str(inputs), "--ports-support-inputs", str(ports_support_inputs),
                    "--arch", "aarch64", "--jobs", "1", "--hardware-profile", str(profile),
                    "--hardware-backend", "kernel-identity-only", "--source-receipt", str(root / "source.json")]
            def stop_after_package_qualification(command):
                if "--source-receipt" in command:
                    raise StopAfterPreflight
            with mock.patch.object(workflow.sys, "argv", argv), \
                 mock.patch.object(workflow, "run", side_effect=stop_after_package_qualification) as run, \
                 self.assertRaises(StopAfterPreflight):
                workflow.main()
            self.assertEqual(run.call_count, 1)
            command = run.call_args.args[0]
            self.assertIn("--source-receipt", command)
            self.assertIn("--target-arch", command)
            self.assertIn("aarch64", command)

if __name__ == "__main__":
    unittest.main()
