#!/usr/local/bin/python3.12
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard
"""Qualify, import, and publish a Bazel package set with maintained helpers.

The currently complete hardware integration is ARM64's identity-only profile.
AMD64 port publication remains gated until Bazel supplies source packages and
a matching kernel build tree.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys

from importlib.machinery import SourceFileLoader


def verify_source_package_inputs(qualification, manifest_path, receipt_path, arch):
    provenance = SourceFileLoader(
        "build_bsd_source_provenance",
        str(Path(__file__).with_name("source-provenance.py"))).load_module()
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    if receipt.get("source_tree_stable") is not True:
        raise SystemExit("source provenance receipt is not finalized and stable")
    binding = provenance.source_state_binding(receipt)
    qualification_receipt = json.loads((qualification / "receipt.json").read_text(encoding="utf-8"))
    captured_receipt_hash = qualification_receipt.get("inputs", {}).get(str(receipt_path.resolve()))
    target_label, target_directory, _ = {
        "amd64": ("//:amd64_system_packages", "amd64_system_packages", "amd64"),
        "aarch64": ("//:arm64_system_packages", "arm64_system_packages", "aarch64"),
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
        payload_path = importer._contained_file(capture, output.get("file"), "source inventory")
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


def run(argv):
    print("+", " ".join(map(str, argv)), flush=True)
    subprocess.run(list(map(str, argv)), check=True)


def acquire_package_lock(repository_root):
    """Hold the same fcntl record lock as Makefile.hardware's lockf wrapper."""
    repository_root.mkdir(mode=0o755, parents=True, exist_ok=True)
    if repository_root.is_symlink() or not repository_root.is_dir():
        raise SystemExit("publication repository root must be a regular directory")
    lock_path = repository_root / ".packages-build.lock"
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise SystemExit("package publication lock must be a regular file")
    fcntl.lockf(fd, fcntl.LOCK_EX)
    return fd


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--src", type=Path, required=True)
    parser.add_argument("--obj", type=Path, required=True)
    parser.add_argument("--objtop", type=Path, required=True)
    parser.add_argument("--bazel", type=Path, required=True)
    parser.add_argument("--inputs", type=Path, required=True)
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
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    qualify = obj / "bazel-packages"
    candidate = obj / "bazel-package-candidate"
    hardware_repo = obj / "bazel-package-candidate.hardware"
    if any(path.exists() or path.is_symlink() for path in
           (qualify, candidate, hardware_repo)):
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

    importer = SourceFileLoader(
        "bazel_package_import",
        str(src / "usr.sbin/bsd-build/bazel-package-import.py")).load_module()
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
        if result["target_architecture"] != "amd64":
            raise SystemExit("native-ports Bazel publication is currently supported only on AMD64")
        package_names = {record["name"] for record in result["packages"]}
        missing = {"5BSD-src", "5BSD-src-sys"} - package_names
        if missing:
            raise SystemExit("AMD64 native-hardware ports require Bazel source package artifacts "
                             "5BSD-src and 5BSD-src-sys; absent: " + ", ".join(sorted(missing)))
        raise SystemExit("AMD64 native-hardware ports also require a Bazel-generated KERNBUILDDIR "
                         "whose kernel matches the imported kernel package; that artifact is not "
                         "yet in the native-qualify contract")
    identity_profile = {
        "amd64": src / "release/tools/hardware-ports.amd64-identity",
        "aarch64": src / "release/tools/hardware-ports.aarch64",
    }.get(result["target_architecture"])
    if (args.hardware_backend != "kernel-identity-only" or identity_profile is None or
            args.hardware_profile.resolve(strict=True) != identity_profile.resolve(strict=True)):
        raise SystemExit("Bazel package action requires the maintained target-specific identity-only profile")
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
    repository_root.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    package_lock_fd = acquire_package_lock(repository_root)
    complete = repository_root / abi / (version + ".complete")
    if complete.exists() or complete.is_symlink():
        raise SystemExit("complete repository already exists: " + str(complete))
    check_malloc = src / "release/scripts/check-malloc-production.sh"
    check_test = src / "release/scripts/check-test-kernel.sh"
    check_mandatory = src / "release/scripts/check-mandatory-kernel.sh"
    native_hardware = src / "release/scripts/native-hardware.py"
    hardware_packages = src / "release/scripts/hardware-packages.py"
    malloc_args = ["/bin/sh", check_malloc]
    if args.allow_debug_publication:
        malloc_args.append("-a")
    run(tuple(malloc_args + ["-r", str(base_repository)]))
    run(("/bin/sh", check_test, "-r", base_repository))
    run(("/bin/sh", check_mandatory, "-r", base_repository))
    hardware_args = ("/usr/local/bin/python3.12", native_hardware,
                     "--base", base_repository,
                     "--kernel-build", candidate / "kernel-identity",
                     "--ports", args.ports, "--profile", args.hardware_profile,
                     "--work", obj / "hardware-work", "--output", hardware_repo,
                     "--distfiles", args.ports / "distfiles", "--pkg", args.pkg,
                     "--expect-backend", args.hardware_backend)
    run(hardware_args + ("--check",))
    run(hardware_args)
    run(hardware_args + ("--check",))
    run(("/bin/sh", check_test, "-r", base_repository, "-r", hardware_repo))
    run(("/bin/sh", check_mandatory, "-r", base_repository, "-r", hardware_repo))
    malloc_args = ["/bin/sh", check_malloc]
    if args.allow_debug_publication:
        malloc_args.append("-a")
    run(tuple(malloc_args + ["-r", str(base_repository)]))
    publish = ["/usr/local/bin/python3.12", hardware_packages, "publish",
               "--repository", hardware_repo, "--base-repository", base_repository,
               "--output", complete, "--pkg", args.pkg, "--no-latest"]
    if args.signing_key:
        publish += ["--signing-key", args.signing_key]
    run(publish)
    run(("/usr/local/bin/python3.12", src / "usr.sbin/bsd-build/source-provenance.py",
         "check", "--receipt", args.source_receipt, "--source", src))
    run(("/usr/local/bin/python3.12", src / "usr.sbin/bsd-build/package-repository-provenance.py",
         "--bazel-base-repository", base_repository,
         "--import-record", candidate / "import.json",
         "--repo-manifest", obj / "bazel-base-repository.json",
         "--complete-repository", complete,
         "--source-receipt", args.source_receipt))
    # Recheck immediately before atomically advancing the channel pointer. The
    # package lock is still held, and publication was verified with --no-latest.
    run(("/usr/local/bin/python3.12", src / "usr.sbin/bsd-build/source-provenance.py",
         "check", "--receipt", args.source_receipt, "--source", src))
    if args.advance_latest == "yes":
        latest = complete.parent / "latest"
        if latest.exists() and not latest.is_symlink():
            raise SystemExit("refusing to replace a non-symlink latest path")
        temporary = complete.parent / (".latest-bazel-" + str(os.getpid()))
        temporary.symlink_to(complete.name)
        os.replace(temporary, latest)
    os.close(package_lock_fd)


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.CalledProcessError, ValueError) as exc:
        raise SystemExit(str(exc))
