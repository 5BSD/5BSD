#!/usr/local/bin/python3.12
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard
"""Qualify, import, and publish a Bazel package set with maintained helpers.

Hardware publication uses the maintained identity and ports checks. On
AMD64, Bazel also captures a deterministic KERNBUILDDIR bundle from the
configuration tree and GENERIC kernel, then binds it to the kernel package
before package import. It supplies generated kernel inputs to native ports;
Make still orchestrates system-packages and hardware publication.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

from importlib.machinery import SourceFileLoader


PACKAGE_IMPORTER = SourceFileLoader(
    "bazel_package_import",
    str(Path(__file__).with_name("bazel-package-import.py"))).load_module()


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def maintained_system_packages_command(*, src, jobs, objtop, arch, abi, repository_root,
                                       complete, base_repository, import_record,
                                       repo_manifest, hardware_repo, hardware_profile,
                                       hardware_backend, ports, kernel_build, hardware_work, pkg,
                                       source_receipt, ports_support_package, ports_support_record, allow_debug=False,
                                       signing_key=None):
    target, target_arch = (("amd64", "amd64") if arch == "amd64"
                           else ("arm64", "aarch64"))
    command = ["/usr/bin/make", "-C", str(src), "-j", str(jobs),
               "TARGET=" + target, "TARGET_ARCH=" + target_arch,
               "KERNCONF=GENERIC", "HARDWARE_ABI=" + abi,
               "REPODIR=" + str(repository_root),
               "PUBLISH_REPODIR=" + str(repository_root),
               "COMPLETE_REPOSITORY=" + str(complete),
               "BAZEL_BASE_REPOSITORY=" + str(base_repository),
               "BAZEL_IMPORT_RECORD=" + str(import_record),
               "BAZEL_REPO_MANIFEST=" + str(repo_manifest),
               "HARDWARE_REPO=" + str(hardware_repo),
               "HARDWARE_WORKDIR=" + str(hardware_work),
               "HARDWARE_PORT_LIST=" + str(hardware_profile),
               "HARDWARE_BACKEND=" + hardware_backend,
               "PORTSDIR=" + str(ports),
               "DISTDIR=" + str(ports / "distfiles"),
               "KERNBUILDDIR=" + str(kernel_build), "PKG_CMD=" + str(pkg),
               "BUILD_BSD_SOURCE_RECEIPT=" + str(source_receipt),
               "BAZEL_PORTS_SUPPORT_PACKAGE=" + str(ports_support_package),
               "BAZEL_PORTS_SUPPORT_RECORD=" + str(ports_support_record),
               "PUBLISH_ADVANCE_LATEST=no"]
    if allow_debug:
        command.append("ALLOW_DEBUG_MALLOC=yes")
    if signing_key:
        command.append("HARDWARE_SIGNING_KEY=" + str(signing_key))
    command.append("system-packages")
    return tuple(command)


def maintained_system_packages_environment(*, objtop, base=None):
    """Set MAKEOBJDIRPREFIX through the environment, as /usr/src requires."""
    environment = dict(os.environ if base is None else base)
    environment["MAKEOBJDIRPREFIX"] = str(Path(objtop).parent)
    return environment


def verify_source_package_inputs(qualification, manifest_path, receipt_path, arch):
    provenance = SourceFileLoader(
        "build_bsd_source_provenance",
        str(Path(__file__).with_name("source-provenance.py"))).load_module()
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    if receipt.get("source_tree_stable") is not True:
        raise SystemExit("source provenance receipt is not finalized and stable")
    binding = provenance.source_state_binding(receipt)
    qualification_receipt = json.loads((qualification / "receipt.json").read_text(encoding="utf-8"))
    captured_receipt_hash = qualification_receipt.get("input_sha256", {}).get(str(receipt_path.resolve()))
    target_label, target_directory, _ = {
        "amd64": ("//:amd64_system_packages_with_kernel_identity", "amd64_system_packages", "amd64"),
        "aarch64": ("//:arm64_system_packages_with_kernel_identity", "arm64_system_packages", "aarch64"),
    }[arch]
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    selected = [entry for entry in manifest.get("targets", [])
                if isinstance(entry, dict) and isinstance(entry.get("target"), dict) and
                entry["target"].get("label") == target_label]
    if len(selected) != 1:
        raise SystemExit("Bazel artifact manifest lacks exactly one selected system package target")
    capture = qualification / "artifacts"
    results = {}
    expected_names = {"src-source-inputs.json", "src-sys-source-inputs.json"}
    for output in selected[0].get("outputs", []):
        if not isinstance(output, dict) or not isinstance(output.get("name"), str):
            continue
        name = output["name"]
        if not name.endswith("-source-inputs.json"):
            continue
        if not name.startswith("bazel-out/freebsd-opt/bin/" + target_directory + "/"):
            raise SystemExit("source inventory output is outside selected package target")
        basename = Path(name).name
        if basename not in expected_names or basename in results:
            raise SystemExit("unexpected or duplicate source inventory output: " + basename)
        payload_path = PACKAGE_IMPORTER._contained_file(capture, output.get("file"), "source inventory")
        payload = json.loads(payload_path.read_text(encoding="utf-8"))
        if (payload.get("format") != 1 or payload.get("scope") != "git-tracked source package inputs" or
                payload.get("source_binding_sha256") != binding or
                payload.get("source_receipt_sha256") != captured_receipt_hash):
            raise SystemExit("Bazel source inventory is not bound to the finalized source receipt")
        digest = hashlib.sha256(payload_path.read_bytes()).hexdigest()
        if (output.get("sha256") != digest or
                output.get("size") != payload_path.stat().st_size):
            raise SystemExit("Bazel source inventory output differs from the artifact manifest")
        results[payload.get("package")] = payload
    if set(results) != {"src", "src-sys"}:
        raise SystemExit("Bazel system package target must emit both source inventories")
    return results


def run(argv, *, env=None):
    print("+", " ".join(map(str, argv)), flush=True)
    subprocess.run(list(map(str, argv)), check=True, env=env)


def _target_outputs(manifest, label):
    rows = [entry for entry in manifest.get("targets", [])
            if isinstance(entry, dict) and isinstance(entry.get("target"), dict) and
            entry["target"].get("label") == label]
    if len(rows) != 1 or not isinstance(rows[0].get("outputs"), list):
        raise SystemExit("Bazel artifact manifest lacks exactly one target: " + label)
    return rows[0]["outputs"]


def hardware_profile_backend(profile_path, source_root):
    """Read the maintained profile grammar and return its selected backend."""
    helper_path = Path(source_root) / "release/scripts/native-hardware.py"
    spec = importlib.util.spec_from_file_location("native_hardware_profile", helper_path)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    origins = helper.parse_profile(Path(profile_path).read_bytes())
    return "kernel-identity-only" if origins is None else "native-ports"


def verify_ports_support_package(qualification, arch, source_receipt, source_binding, output, pkg_tool):
    """Copy the one receipt-bound bmake package into private hardware staging."""
    qualification = Path(qualification)
    receipt_path = qualification / "receipt.json"
    manifest_path = qualification / "artifacts/manifest.json"
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    manifest_bytes = manifest_path.read_bytes()
    manifest = json.loads(manifest_bytes)
    target = "//:ports_bmake_packages"
    binding = receipt.get("artifacts", {})
    if (receipt.get("status") != "passed" or receipt.get("target_kind") != "userland" or
            receipt.get("target_architecture") != arch or receipt.get("targets") != [target] or
            binding.get("manifest") != "artifacts/manifest.json" or
            binding.get("sha256") != hashlib.sha256(manifest_bytes).hexdigest()):
        raise SystemExit("ports-support receipt is not bound to the selected package target")
    source_receipt = Path(source_receipt).resolve(strict=True)
    source_hash = hashlib.sha256(source_receipt.read_bytes()).hexdigest()
    captured = receipt.get("input_sha256", {}).get(str(source_receipt))
    if captured != source_hash:
        raise SystemExit("ports-support receipt did not capture the finalized source receipt")
    outputs = _target_outputs(manifest, target)
    packages = {}
    for row in outputs:
        if not isinstance(row, dict) or not str(row.get("name", "")).endswith(".pkg"):
            continue
        name = row["name"]
        if not name.startswith("bazel-out/freebsd-opt/bin/ports_bmake_packages/"):
            raise SystemExit("ports-support archive is outside the declared aggregate")
        source = PACKAGE_IMPORTER._contained_file(qualification / "artifacts", row.get("file"),
                                                   "ports-support package")
        digest = sha256_file(source)
        if row.get("sha256") != digest or row.get("size") != source.stat().st_size:
            raise SystemExit("ports-support archive differs from artifact manifest")
        metadata = PACKAGE_IMPORTER._pkg_metadata(pkg_tool, source)
        name = metadata.get("name")
        if name not in ("5BSD-bmake", "5BSD-bmake-dbg"):
            raise SystemExit("ports-support target emitted an unexpected package: " + str(name))
        if metadata.get("abi", "").split(":")[-1] != arch:
            raise SystemExit("ports-support target must emit the selected architecture's 5BSD-bmake")
        version = metadata.get("annotations", {}).get("FreeBSD_version")
        if version != source_binding["freebsd_version"]:
            raise SystemExit("bmake package OS version differs from source receipt")
        if name in packages:
            raise SystemExit("ports-support target emitted a duplicate package: " + name)
        packages[name] = (source, row, metadata)
    if "5BSD-bmake" not in packages:
        raise SystemExit("ports-support target did not emit the selected 5BSD-bmake package")
    source, row, metadata = packages["5BSD-bmake"]
    output = Path(output)
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    destination = output / Path(row["name"]).name
    shutil.copyfile(source, destination, follow_symlinks=False)
    if sha256_file(destination) != row["sha256"]:
        raise SystemExit("copied bmake package differs from receipt-bound archive")
    record = {"target": target, "architecture": arch,
              "qualification_receipt": str(receipt_path.resolve()),
              "artifact_manifest": str(manifest_path.resolve()),
              "captured_artifact": str(source.resolve()),
              "source_receipt": str(source_receipt),
              "qualification_receipt_sha256": hashlib.sha256(receipt_path.read_bytes()).hexdigest(),
              "artifact_manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
              "source_receipt_sha256": source_hash, "file": destination.name,
              "sha256": row["sha256"], "size": row["size"],
              "qualified_packages": [
                  {"name": name, "sha256": package_row["sha256"],
                   "size": package_row["size"]}
                  for name, (_, package_row, _) in sorted(packages.items())],
              "name": metadata["name"], "version": metadata["version"]}
    (output / "ports-support.json").write_text(json.dumps(record, sort_keys=True, indent=2) + "\n")
    return destination, record


def verify_kernel_artifact(qualification, arch):
    """Return the captured GENERIC KERNBUILDDIR bundle from its bound receipt."""
    qualification = Path(qualification)
    receipt_path = qualification / "receipt.json"
    manifest_path = qualification / "artifacts/manifest.json"
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    manifest_bytes = manifest_path.read_bytes()
    manifest = json.loads(manifest_bytes)
    binding = receipt.get("artifacts", {})
    if (binding.get("manifest") != "artifacts/manifest.json" or
            binding.get("sha256") != hashlib.sha256(manifest_bytes).hexdigest()):
        raise SystemExit("kernel artifact manifest is not hash-bound by its receipt")
    if arch not in PACKAGE_IMPORTER.KERNEL_TREE_OUTPUTS:
        raise SystemExit("Bazel kernel packages are declared only for AMD64 and ARM64")
    identity_target, _, _ = PACKAGE_IMPORTER.TARGETS[arch]
    if (receipt.get("status") != "passed" or receipt.get("target_kind") != "userland" or
            receipt.get("target_architecture") != arch or
            receipt.get("targets") != [identity_target]):
        raise SystemExit("package qualification receipt does not name the GENERIC identity target")
    outputs = [row for row in _target_outputs(manifest, identity_target)
               if isinstance(row, dict) and isinstance(row.get("name"), str) and
               PACKAGE_IMPORTER._is_kernel_tree_output(row["name"], arch)]
    if len(outputs) != 1:
        raise SystemExit("GENERIC target must emit exactly one expected kernel artifact")
    output = outputs[0]
    source = PACKAGE_IMPORTER._contained_file(qualification / "artifacts", output.get("file"),
                                               "captured GENERIC kernel artifact")
    digest = sha256_file(source)
    if output.get("sha256") != digest or output.get("size") != source.stat().st_size:
        raise SystemExit("captured GENERIC artifact differs from its artifact manifest")
    return source, digest


def verify_kernel_package_binding(package_qualification, kernel_qualification, arch,
                                  output_tree, source_root):
    """Extract the package configuration's kernel tree after exact identity verification."""
    kernel_artifact, artifact_digest = verify_kernel_artifact(kernel_qualification, arch)
    package_qualification = Path(package_qualification)
    receipt_path = package_qualification / "receipt.json"
    manifest_path = package_qualification / "artifacts/manifest.json"
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    manifest_bytes = manifest_path.read_bytes()
    manifest = json.loads(manifest_bytes)
    binding = receipt.get("artifacts", {})
    if (receipt.get("status") != "passed" or
            binding.get("manifest") != "artifacts/manifest.json" or
            binding.get("sha256") != hashlib.sha256(manifest_bytes).hexdigest()):
        raise SystemExit("package artifact manifest is not hash-bound by its receipt")
    package_target, package_dir, _ = PACKAGE_IMPORTER.TARGETS[arch]
    if (receipt.get("target_kind") != "userland" or
            receipt.get("target_architecture") != arch or
            receipt.get("targets") != [package_target]):
        raise SystemExit("package qualification receipt does not name the selected system target")
    rows = PACKAGE_IMPORTER._selected_packages(
        package_qualification, receipt, manifest, arch, package_target, package_dir)
    # The aggregate also publishes a separate debug-symbol package.  It has
    # the same prefix, but only the non-debug GENERIC package contains the
    # bootable kernel whose identity must match the qualified kernel tree.
    kernel_packages = [row for row in rows
                       if row[0].startswith("5BSD-kernel-generic-") and
                       not row[0].startswith("5BSD-kernel-generic-dbg-")]
    if len(kernel_packages) != 1:
        raise SystemExit("Bazel package target must emit exactly one GENERIC kernel package")
    package = kernel_packages[0][1]
    # pkg archives preserve absolute install paths. Some tar implementations
    # normalize those to ./boot/kernel/kernel when creating test fixtures.
    extracted = None
    for member in ("/boot/kernel/kernel", "./boot/kernel/kernel"):
        extracted = subprocess.run(["/usr/bin/tar", "-xOf", str(package), member],
                                   check=False, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE)
        if extracted.returncode == 0 and extracted.stdout:
            break
    if extracted.returncode or not extracted.stdout:
        raise SystemExit("cannot extract kernel from Bazel GENERIC package")
    package_digest = hashlib.sha256(extracted.stdout).hexdigest()
    output_tree = Path(output_tree)
    if output_tree.exists() or output_tree.is_symlink():
        raise SystemExit("fresh KERNBUILDDIR output path required")
    output_tree.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".bazel-kernbuild-", dir=output_tree.parent) as temporary:
        stage = Path(temporary) / "tree"
        try:
            from kernel_build_tree import extract as extract_kernel_build_tree
        except ImportError:
            helper_path = Path(source_root) / "tools/build/bazel/kernel_build_tree.py"
            spec = importlib.util.spec_from_file_location("kernel_build_tree", helper_path)
            helper = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(helper)
            extract_kernel_build_tree = helper.extract
        tree_kernel_digest = extract_kernel_build_tree(
            kernel_artifact, stage, expected_sha256=artifact_digest,
            architecture=arch)
        bundle_digest = artifact_digest
        if tree_kernel_digest != package_digest:
            raise SystemExit("Bazel GENERIC KERNBUILDDIR kernel does not match the kernel package")
        identity = {
            "format": 1, "status": "verified", "architecture": arch,
            "target": ("//sys/amd64/conf:generic_kernel_build_tree" if arch == "amd64"
                       else "//sys/arm64/conf:generic_kernel_build_tree"),
            "artifact_sha256": bundle_digest,
            "kernel_sha256": tree_kernel_digest,
            "kernel_qualification_receipt_sha256": hashlib.sha256(
                receipt_path.read_bytes()).hexdigest(),
            "package_qualification_receipt_sha256": hashlib.sha256(receipt_path.read_bytes()).hexdigest(),
            "package_archive_sha256": kernel_packages[0][2],
            "scope": "Bazel config-generated KERNBUILDDIR plus GENERIC kernel; Make system-packages orchestrates native ports",
        }
        (stage / "kernel-identity.json").write_text(
            json.dumps(identity, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        os.replace(stage, output_tree)
    return output_tree

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--src", type=Path, required=True)
    parser.add_argument("--obj", type=Path, required=True)
    parser.add_argument("--objtop", type=Path, required=True)
    parser.add_argument("--bazel", type=Path, required=True)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--ports-support-inputs", type=Path, required=True)
    parser.add_argument("--arch", choices=("amd64", "aarch64"), required=True)
    parser.add_argument("--jobs", type=int, required=True)
    parser.add_argument("--pkg", type=Path, default=Path("/usr/local/sbin/pkg-static"))
    parser.add_argument("--ports", type=Path, default=Path("/usr/obj/5BSD-ports"))
    parser.add_argument("--publish-repository", type=Path,
                        default=Path("/usr/obj/usr/src/repo"))
    parser.add_argument("--hardware-profile", type=Path, required=True)
    parser.add_argument("--hardware-backend", choices=("native-ports", "kernel-identity-only"), required=True)
    parser.add_argument("--allow-debug-publication", action="store_true")
    parser.add_argument("--source-receipt", type=Path, required=True)
    parser.add_argument("--advance-latest", choices=("yes", "no"), default="yes")
    parser.add_argument("--signing-key", type=Path)
    args = parser.parse_args()

    src, obj = args.src.resolve(strict=True), args.obj.resolve(strict=True)
    object_root = Path("/usr/obj").resolve(strict=True)
    if not obj.is_relative_to(object_root) or obj == object_root:
        parser.error("--obj must be a fresh run directory below /usr/obj")
    if not args.inputs.is_file() or args.inputs.is_symlink():
        parser.error("--inputs must be a regular file")
    if not args.ports_support_inputs.is_file() or args.ports_support_inputs.is_symlink():
        parser.error("--ports-support-inputs must be a regular file")
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    try:
        selected_backend = hardware_profile_backend(args.hardware_profile, src)
    except (OSError, ValueError) as exc:
        parser.error("cannot validate hardware profile: " + str(exc))
    if selected_backend != args.hardware_backend:
        parser.error("hardware profile selects " + selected_backend +
                     ", not the requested " + args.hardware_backend + " backend")
    expected_profile = {
        ("amd64", "kernel-identity-only"): src / "release/tools/hardware-ports.amd64-identity",
        ("amd64", "native-ports"): src / "release/tools/hardware-ports.amd64",
        ("aarch64", "kernel-identity-only"): src / "release/tools/hardware-ports.aarch64-identity",
        ("aarch64", "native-ports"): src / "release/tools/hardware-ports.aarch64",
    }
    if (args.arch, args.hardware_backend) not in expected_profile:
        parser.error("no maintained profile for the selected architecture and hardware backend")
    expected_profile = expected_profile[(args.arch, args.hardware_backend)]
    if args.hardware_profile.resolve(strict=True) != expected_profile.resolve(strict=True):
        parser.error("Bazel package action requires the maintained profile for its selected hardware backend")
    qualify = obj / "bazel-packages"
    ports_support_qualify = obj / "bazel-ports-support"
    ports_support_stage = obj / "bazel-ports-support-package"
    kernel_build = obj / "bazel-kernel-build-tree"
    candidate = obj / "bazel-package-candidate"
    hardware_repo = obj / "bazel-package-candidate.hardware"
    if any(path.exists() or path.is_symlink() for path in
           (qualify, ports_support_qualify, ports_support_stage, kernel_build, candidate, hardware_repo)):
        parser.error("qualification and candidate paths must be fresh")
    run(("/usr/local/bin/python3.12", src / "tools/build/bazel/native-qualify.py",
         "--src", src, "--objtop", args.objtop, "--bazel", args.bazel,
         "--output", qualify, "--jobs", args.jobs, "--inputs", args.inputs,
         "--target-arch", args.arch, "--source-receipt", args.source_receipt))

    run(("/usr/local/bin/python3.12", src / "usr.sbin/bsd-build/source-provenance.py",
         "finalize", "--receipt", args.source_receipt, "--source", src))
    source_package_inventories = verify_source_package_inputs(
        qualify, qualify / "artifacts/manifest.json", args.source_receipt, args.arch)
    param_h = (src / "sys/sys/param.h").read_text(encoding="ascii")
    versions = re.findall(r"(?m)^\s*#\s*define\s+__FreeBSD_version\s+([0-9]+)\s*$", param_h)
    if len(versions) != 1:
        raise SystemExit("source sys/sys/param.h does not declare exactly one numeric __FreeBSD_version")
    source_binding = {
        "freebsd_version": versions[0],
        "receipt_sha256": hashlib.sha256(args.source_receipt.read_bytes()).hexdigest(),
    }

    run(("/usr/local/bin/python3.12", src / "tools/build/bazel/native-qualify.py",
         "--src", src, "--objtop", args.objtop, "--bazel", args.bazel,
         "--output", ports_support_qualify, "--jobs", args.jobs,
         "--inputs", args.ports_support_inputs, "--target-arch", args.arch,
         "--source-receipt", args.source_receipt))
    ports_support_package, ports_support_record = verify_ports_support_package(
        ports_support_qualify, args.arch, args.source_receipt, source_binding,
        ports_support_stage, args.pkg)

    kernel_build = verify_kernel_package_binding(qualify, qualify, args.arch,
                                                 obj / "bazel-kernel-build-tree", src)
    importer = PACKAGE_IMPORTER
    result = importer.import_packages(qualify / "receipt.json",
                                      qualify / "artifacts/manifest.json",
                                      candidate, pkg_tool=args.pkg,
                                      object_root=object_root,
                                      source_binding=source_binding)
    imported_by_name = {record["name"]: record for record in result["packages"]}
    for package in ("src", "src-sys"):
        record = imported_by_name.get("5BSD-" + package)
        inventory = source_package_inventories[package]
        if record is None or inventory.get("package_archive_sha256") != record["sha256"]:
            raise SystemExit("imported source package differs from its source inventory: " + package)
    if args.hardware_backend == "native-ports":
        package_names = {record["name"] for record in result["packages"]}
        missing = {"5BSD-src", "5BSD-src-sys"} - package_names
        if missing:
            raise SystemExit("native-hardware ports require Bazel source package artifacts "
                             "5BSD-src and 5BSD-src-sys; absent: " + ", ".join(sorted(missing)))
    if source_binding["freebsd_version"] != result["pkg_freebsd_version"]:
        raise SystemExit("package FreeBSD_version differs from the qualified source version")
    if args.allow_debug_publication and args.advance_latest != "no":
        raise SystemExit("debug-malloc test publication must not advance latest")
    version = result["package_version"]
    if not version or any(char not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._+-" for char in version):
        raise SystemExit("unsafe package version for publication path")
    abi = result["abi"]
    base_repository = obj / "bazel-base-repository" / abi / "latest-built"
    base_repository.parent.mkdir(mode=0o700, parents=True, exist_ok=False)
    base_repository.mkdir(mode=0o700)
    records = []
    for package in result["packages"]:
        source = candidate / package["file"]
        destination = base_repository / package["file"]
        shutil.copyfile(source, destination, follow_symlinks=False)
        payload = destination.read_bytes()
        digest = hashlib.sha256(payload).hexdigest()
        if len(payload) != package["size"] or digest != package["sha256"]:
            raise SystemExit("base repository copy changed package bytes: " + package["file"])
        records.append({"file": package["file"], "size": len(payload), "sha256": digest})
    run((args.pkg, "repo", "-q", base_repository))
    catalogues = []
    for entry in sorted(base_repository.iterdir()):
        mode = entry.lstat().st_mode
        if not stat.S_ISREG(mode):
            raise SystemExit("pkg repo produced an unexpected non-regular entry: " + entry.name)
        if entry.suffix != ".pkg":
            payload = entry.read_bytes()
            catalogues.append({"file": entry.name, "size": len(payload),
                               "sha256": hashlib.sha256(payload).hexdigest()})
    if not catalogues:
        raise SystemExit("pkg repo did not produce a repository catalogue")
    (obj / "bazel-base-repository.json").write_text(
        json.dumps({"abi": abi, "package_version": result["package_version"],
                    "packages": records, "catalogues": catalogues},
                   sort_keys=True, indent=2) + "\n", encoding="utf-8")
    repository_root = args.publish_repository
    if not repository_root.is_absolute():
        raise SystemExit("publication repository must be absolute")
    repository_root = repository_root.resolve(strict=False)
    if (not repository_root.is_relative_to(object_root) or repository_root == object_root or
            repository_root == src or src in repository_root.parents):
        raise SystemExit("publication repository must be a separate path under /usr/obj")
    repository_root.mkdir(mode=0o755, parents=True, exist_ok=True)
    if repository_root.is_symlink() or not repository_root.is_dir():
        raise SystemExit("publication repository root must be a regular directory")
    complete = repository_root / abi / (version + ".complete")
    if complete.exists() or complete.is_symlink():
        raise SystemExit("complete repository already exists: " + str(complete))

    # Keep the Bazel producer behind the same maintained targets used by the
    # Make package path. system-packages serializes publication, performs the
    # hardware preflight/build and publication checks, and signs only the
    # package repository when requested. PUBLISH_ADVANCE_LATEST=no keeps this
    # run as a candidate until provenance has been checked below.
    make_args = maintained_system_packages_command(
        src=src, jobs=args.jobs, objtop=args.objtop, arch=args.arch, abi=abi,
        repository_root=repository_root, complete=complete,
        base_repository=base_repository, import_record=candidate / "import.json",
        repo_manifest=obj / "bazel-base-repository.json", hardware_repo=hardware_repo,
        hardware_profile=args.hardware_profile, hardware_backend=args.hardware_backend,
        ports=args.ports, kernel_build=kernel_build, hardware_work=obj / "hardware-work",
        pkg=args.pkg,
        source_receipt=args.source_receipt,
        ports_support_package=ports_support_package,
        ports_support_record=ports_support_stage / "ports-support.json",
        allow_debug=args.allow_debug_publication, signing_key=args.signing_key)
    run(make_args, env=maintained_system_packages_environment(objtop=args.objtop))
    if not complete.is_dir() or complete.is_symlink():
        raise SystemExit("maintained system-packages target did not create the complete repository")
    run(("/usr/local/bin/python3.12", src / "usr.sbin/bsd-build/source-provenance.py",
         "check", "--receipt", args.source_receipt, "--source", src))
    if args.advance_latest == "yes":
        latest = complete.parent / "latest"
        if latest.exists() and not latest.is_symlink():
            raise SystemExit("refusing to replace a non-symlink latest path")
        temporary = complete.parent / (".latest-bazel-" + str(os.getpid()))
        temporary.symlink_to(complete.name)
        os.replace(temporary, latest)



if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.CalledProcessError, ValueError) as exc:
        raise SystemExit(str(exc))
