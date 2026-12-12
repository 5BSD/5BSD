#!/usr/local/bin/python3.12
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard
"""Import receipt-bound Bazel base packages into a fresh candidate directory.

This only stages a verified package set. It does not update `latest`,
`latest-built`, a repository catalogue, or an installed system.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys


TARGETS = {
    "amd64": ("//:amd64_system_packages_with_kernel_identity", "amd64_system_packages", "amd64"),
    "aarch64": ("//:arm64_system_packages_with_kernel_identity", "arm64_system_packages", "aarch64"),
}
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
KERNEL_TREE_OUTPUTS = {
    "amd64": "sys/amd64/conf/generic_kernel_build_tree.tar",
    "aarch64": "sys/arm64/conf/generic_kernel_build_tree.tar",
}


def _is_kernel_tree_output(name, arch):
    """Match only the selected architecture's kernel-platform output path."""
    suffix = re.escape(KERNEL_TREE_OUTPUTS[arch])
    return re.fullmatch(
        r"bazel-out/freebsd-opt-ST-[0-9a-f]{12}/bin/" + suffix, name) is not None


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key: " + key)
        result[key] = value
    return result


def _json_bytes(data, what):
    try:
        return json.loads(data, object_pairs_hook=_unique_object,
                          parse_constant=lambda value: (_ for _ in ()).throw(
                              ValueError("invalid JSON constant: " + value)))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("invalid " + what + " JSON") from exc


def _digest_bytes(data):
    return hashlib.sha256(data).hexdigest()


def _digest_file(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _read_regular(path, what):
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        raise ValueError("missing " + what + ": " + str(path)) from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(what + " must be a regular non-symlink file: " + str(path))
        with os.fdopen(fd, "rb", closefd=False) as stream:
            return stream.read()
    finally:
        os.close(fd)


def _reject_symlink_components(path):
    path = Path(os.path.abspath(path))
    current = Path(path.anchor)
    for component in path.parts[1:]:
        current = current / component
        try:
            mode = current.lstat().st_mode
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(mode):
            raise ValueError("path contains a symlink: " + str(current))


def _safe_relative(value, what):
    if (not isinstance(value, str) or not value or value.startswith("/") or
            "\\" in value or any(ord(char) < 32 or ord(char) == 127 for char in value) or
            any(part in ("", ".", "..") for part in value.split("/"))):
        raise ValueError("invalid relative " + what)
    return Path(value)


def _contained_file(root, relative, what):
    path = root / _safe_relative(relative, what)
    # lstat the leaf and every traversed directory so no symlink can redirect
    # the artifact lookup outside the receipt's capture.
    current = root
    for component in _safe_relative(relative, what).parts:
        current = current / component
        mode = current.lstat().st_mode
        if current != path and not stat.S_ISDIR(mode):
            raise ValueError(what + " path contains a non-directory component")
        if stat.S_ISLNK(mode):
            raise ValueError(what + " path contains a symlink")
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError(what + " is not a regular file")
    if not path.resolve(strict=True).is_relative_to(root.resolve(strict=True)):
        raise ValueError(what + " escapes its capture")
    return path


def _pkg_metadata(pkg_tool, package):
    proc = subprocess.run([str(pkg_tool), "info", "-F", str(package), "--raw",
                           "--raw-format", "json"], check=False,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, encoding="utf-8")
    if proc.returncode:
        raise ValueError("pkg could not read package metadata: " + package.name +
                         (": " + proc.stderr.strip() if proc.stderr.strip() else ""))
    meta = _json_bytes(proc.stdout, "pkg metadata")
    if not isinstance(meta, dict):
        raise ValueError("pkg metadata must be a JSON object: " + package.name)
    return meta


def _selected_packages(qualification, receipt, manifest, arch, target_label,
                       target_directory):
    if type(manifest.get("format")) is not int or manifest["format"] != 1:
        raise ValueError("unsupported Bazel artifact manifest format")
    target_entries = [entry for entry in manifest.get("targets", [])
                      if isinstance(entry, dict) and
                      isinstance(entry.get("target"), dict) and
                      entry["target"].get("label") == target_label]
    if len(target_entries) != 1:
        raise ValueError("artifact manifest must contain exactly one selected target")
    outputs = target_entries[0].get("outputs")
    if not isinstance(outputs, list) or not outputs:
        raise ValueError("selected target has no output inventory")
    capture = qualification / "artifacts"
    rows = []
    seen_outputs, seen_files, seen_basenames = set(), set(), set()
    expected_dir = "bazel-out/freebsd-opt/bin/" + target_directory + "/"
    for output in outputs:
        if not isinstance(output, dict):
            raise ValueError("malformed artifact output")
        name = output.get("name")
        if (not isinstance(name, str) or
                (not name.startswith(expected_dir) and
                 not _is_kernel_tree_output(name, arch))):
            raise ValueError("artifact output does not belong to selected package target")
        if name in seen_outputs:
            raise ValueError("duplicate artifact output name: " + name)
        seen_outputs.add(name)
        if not name.endswith(".pkg"):
            continue  # The aggregate also emits its package-plan JSON files.
        basename = name[len(expected_dir):]
        if not basename or "/" in basename or basename in seen_basenames:
            raise ValueError("duplicate or non-flat package output name")
        seen_basenames.add(basename)
        relative = _safe_relative(output.get("file"), "captured package path")
        if str(relative) in seen_files:
            raise ValueError("duplicate captured package payload")
        seen_files.add(str(relative))
        source = _contained_file(capture, str(relative), "captured package")
        expected_hash = output.get("sha256")
        size = output.get("size")
        if (not isinstance(expected_hash, str) or not SHA256.fullmatch(expected_hash) or
                type(size) is not int or size < 0):
            raise ValueError("invalid package hash/size in artifact manifest")
        # Do the expensive payload check before pkg parses the archive. This
        # keeps metadata inspection receipt-bound even if a capture was changed
        # after the manifest was written.
        if source.stat().st_size != size or _digest_file(source) != expected_hash:
            raise ValueError("captured package content mismatch: " + basename)
        rows.append((basename, source, expected_hash, size))
    if not rows:
        raise ValueError("selected target contains no package archives")
    return rows


def _validate_metadata(rows, pkg_tool, arch):
    expected_cpu = {"amd64": "amd64", "aarch64": "aarch64"}[arch]
    names, versions = set(), set()
    validated = []
    abi_release = None
    for basename, source, expected_hash, size in rows:
        meta = _pkg_metadata(pkg_tool, source)
        name, version = meta.get("name"), meta.get("version")
        abi, package_arch = meta.get("abi"), meta.get("arch")
        if not all(isinstance(value, str) and value for value in
                   (name, version, abi, package_arch)):
            raise ValueError("package lacks name/version/ABI/architecture metadata: " + basename)
        if name in names:
            raise ValueError("duplicate package metadata name: " + name)
        names.add(name)
        versions.add(version)
        if basename != name + "-" + version + ".pkg":
            raise ValueError("package filename disagrees with its metadata: " + basename)
        match = re.fullmatch(r"FreeBSD:([0-9]+):([A-Za-z0-9_.-]+)", abi)
        if not match or match.group(2) != expected_cpu:
            raise ValueError("package ABI does not match receipt architecture: " + basename)
        release = match.group(1)
        expected_pkg_arch = ("freebsd:" + release + ":x86:64" if arch == "amd64"
                             else "freebsd:" + release + ":aarch64:64")
        if package_arch != expected_pkg_arch:
            raise ValueError("package architecture metadata disagrees with ABI: " + basename)
        if abi_release is not None and abi_release != release:
            raise ValueError("package set contains different ABI releases")
        abi_release = release
        annotations = meta.get("annotations", {})
        freebsd_version = annotations.get("FreeBSD_version") if isinstance(annotations, dict) else None
        if not isinstance(freebsd_version, str) or not re.fullmatch(r"[0-9]+", freebsd_version):
            raise ValueError("package lacks numeric FreeBSD_version annotation: " + basename)
        validated.append((basename, source, expected_hash, size, name, version, abi,
                          freebsd_version, meta.get("files", {})))
    if len(versions) != 1:
        raise ValueError("package set contains inconsistent versions")
    source_versions = {record[7] for record in validated}
    if len(source_versions) != 1:
        raise ValueError("package set contains inconsistent FreeBSD_version annotations")
    return validated


def import_packages(receipt_path, manifest_path, candidate, *, pkg_tool,
                    object_root=Path("/usr/obj"), tar_tool=Path("/usr/bin/tar"),
                    source_binding=None):
    """Validate and stage one exact system-packages target.

    `object_root` is injectable only to keep filesystem tests isolated; the CLI
    fixes it to /usr/obj.
    """
    object_root = Path(object_root).resolve(strict=True)
    receipt_path, manifest_path = Path(receipt_path), Path(manifest_path)
    if not receipt_path.is_absolute() or not manifest_path.is_absolute():
        raise ValueError("absolute receipt and manifest paths required")
    _reject_symlink_components(receipt_path)
    _reject_symlink_components(manifest_path)
    qualification = receipt_path.parent.resolve(strict=True)
    if not qualification.is_relative_to(object_root):
        raise ValueError("qualification receipt must be under /usr/obj")
    if receipt_path.name != "receipt.json" or receipt_path.resolve(strict=True) != qualification / "receipt.json":
        raise ValueError("receipt must be the qualification root's receipt.json")
    artifacts = qualification / "artifacts"
    if artifacts.is_symlink() or not artifacts.is_dir():
        raise ValueError("regular artifacts capture directory required")
    if manifest_path.resolve(strict=True) != artifacts / "manifest.json":
        raise ValueError("manifest must be artifacts/manifest.json beside the receipt")
    manifest_file = _read_regular(manifest_path, "artifact manifest")
    receipt_file = _read_regular(receipt_path, "qualification receipt")
    receipt = _json_bytes(receipt_file, "qualification receipt")
    if not isinstance(receipt, dict) or receipt.get("status") != "passed":
        raise ValueError("successful native qualification receipt required")
    arch = receipt.get("target_architecture")
    if arch not in TARGETS:
        raise ValueError("only amd64 and aarch64 system-package targets are accepted")
    target_label, target_directory, _ = TARGETS[arch]
    if receipt.get("target_kind") != "userland" or receipt.get("targets") != [target_label]:
        raise ValueError("receipt must name exactly the selected system-packages target")
    artifact_binding = receipt.get("artifacts")
    if (not isinstance(artifact_binding, dict) or
            artifact_binding.get("manifest") != "artifacts/manifest.json" or
            artifact_binding.get("sha256") != _digest_bytes(manifest_file)):
        raise ValueError("artifact manifest is not hash-bound by the receipt")
    manifest = _json_bytes(manifest_file, "artifact manifest")
    rows = _selected_packages(qualification, receipt, manifest, arch,
                              target_label, target_directory)
    candidate = Path(candidate)
    if not candidate.is_absolute():
        raise ValueError("absolute candidate directory under /usr/obj required")
    _reject_symlink_components(candidate.parent)
    parent = candidate.parent.resolve(strict=True)
    candidate = parent / candidate.name
    if (not candidate.is_relative_to(object_root) or candidate == object_root or
            candidate == qualification or candidate.is_relative_to(qualification) or
            qualification.is_relative_to(candidate)):
        raise ValueError("candidate must be a separate path under /usr/obj")
    if candidate.exists() or candidate.is_symlink():
        raise ValueError("fresh candidate directory required")
    if not candidate.name or candidate.name in (".", ".."):
        raise ValueError("invalid candidate directory name")
    packages = _validate_metadata(rows, pkg_tool, arch)
    if source_binding is not None:
        source_version = source_binding.get("freebsd_version")
        source_receipt_sha256 = source_binding.get("receipt_sha256")
        if (not isinstance(source_version, str) or
                not re.fullmatch(r"[0-9]+", source_version) or
                not isinstance(source_receipt_sha256, str) or
                not SHA256.fullmatch(source_receipt_sha256)):
            raise ValueError("invalid source OSVERSION binding")
        if any(record[7] != source_version for record in packages):
            raise ValueError("package FreeBSD_version annotation disagrees with source __FreeBSD_version")

    # Rebind both metadata files after package inspection, before creating any
    # destination. Package payload hashes are checked again during copying.
    if (_digest_bytes(_read_regular(receipt_path, "qualification receipt")) !=
            _digest_bytes(receipt_file) or
            _digest_bytes(_read_regular(manifest_path, "artifact manifest")) !=
            _digest_bytes(manifest_file)):
        raise ValueError("qualification metadata changed during import")
    candidate.mkdir(mode=0o700)
    try:
        records = []
        kernel_rows = []
        for basename, source, expected_hash, size, name, version, abi, freebsd_version, files in packages:
            dest = candidate / basename
            source_fd = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            try:
                source_stat = os.fstat(source_fd)
                if not stat.S_ISREG(source_stat.st_mode) or source_stat.st_size != size:
                    raise ValueError("source package changed after validation: " + basename)
                digest = hashlib.sha256()
                with os.fdopen(source_fd, "rb", closefd=False) as src, dest.open("xb") as dst:
                    while True:
                        block = src.read(1024 * 1024)
                        if not block:
                            break
                        digest.update(block)
                        dst.write(block)
                    dst.flush()
                    os.fsync(dst.fileno())
            finally:
                os.close(source_fd)
            if digest.hexdigest() != expected_hash or dest.stat().st_size != size:
                raise ValueError("copied package hash/size mismatch: " + basename)
            has_kernel = isinstance(files, dict) and "/boot/kernel/kernel" in files
            if has_kernel:
                kernel_rows.append(dest)
            records.append({"file": basename, "name": name,
                            "version": version, "abi": abi,
                            "freebsd_version": freebsd_version,
                            "contains_kernel": has_kernel,
                            "size": size, "sha256": expected_hash})
        if len(kernel_rows) != 1:
            raise ValueError("system package set must contain exactly one kernel package")
        kernel_identity = candidate / "kernel-identity"
        kernel_identity.mkdir(mode=0o700)
        kernel_output = kernel_identity / "kernel"
        extraction = subprocess.run([str(tar_tool), "-xOf", str(kernel_rows[0]),
                                     "/boot/kernel/kernel"], check=False,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if extraction.returncode or not extraction.stdout:
            raise ValueError("cannot extract the package kernel identity")
        kernel_output.write_bytes(extraction.stdout)
        kernel_hash = _digest_bytes(extraction.stdout)
        receipt_out = {
            "status": "staged",
            "scope": "receipt-bound Bazel system package candidate; not publication or installation",
            "qualification_receipt_sha256": _digest_bytes(receipt_file),
            "artifact_manifest_sha256": _digest_bytes(manifest_file),
            "target": target_label,
            "target_architecture": arch,
            "abi": packages[0][6],
            "package_version": packages[0][5],
            "pkg_freebsd_version": packages[0][7],
            "source_osversion_binding": ({
                "status": "verified against source provenance",
                "source_receipt_sha256": source_binding["receipt_sha256"],
                "source_sys_sys_param_h_freebsd_version": source_binding["freebsd_version"],
                "meaning": "all package FreeBSD_version annotations match __FreeBSD_version in the source tree after source-provenance.py check",
            } if source_binding else {
                "status": "unverified",
                "meaning": "FreeBSD_version is uniform across the captured package set, but no source provenance binding was supplied",
            }),
            "kernel_identity": {"path": "kernel-identity/kernel", "sha256": kernel_hash},
            "package_count": len(records),
            "packages": records,
            "latest_advanced": False,
            "installed": False,
        }
        out = candidate / "import.json"
        with out.open("x", encoding="utf-8") as stream:
            json.dump(receipt_out, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        return receipt_out
    except Exception:
        shutil.rmtree(candidate)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--pkg", type=Path, default=Path("/usr/sbin/pkg"))
    args = parser.parse_args()
    result = import_packages(args.receipt, args.manifest, args.candidate,
                             pkg_tool=args.pkg, object_root=Path("/usr/obj"))
    print(str(args.candidate / "import.json"))
    print("staged", result["package_count"], "packages for", result["target"])


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        raise SystemExit(str(exc))
