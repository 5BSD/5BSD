#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard
"""Create and safely extract a deterministic Bazel KERNBUILDDIR bundle."""
import argparse
import hashlib
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import tarfile


MAX_FILES = 200000
MAX_BYTES = 4 * 1024 * 1024 * 1024
REQUIRED_PATHS = (
    "opt_global.h", "opt_platform.h", "config.c", "env.c", "hints.c",
    "kernel",
)
ARCH_SYMLINKS = {
    "amd64": {
    "machine": "/usr/src/sys/amd64/include",
    "x86": "/usr/src/sys/x86/include",
    "i386": "/usr/src/sys/i386/include",
    },
    "aarch64": {
        "machine": "/usr/src/sys/arm64/include",
    },
}


def _sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _relative(name):
    path = PurePosixPath(name)
    if (not name or path.is_absolute() or "\\" in name or str(path) != name or
            any(part in ("", ".", "..") for part in path.parts)):
        raise ValueError("unsafe kernel build tree path: " + repr(name))
    return path


def _link_target(member, target, architecture):
    if not target or "\\" in target or any(ord(c) < 32 or ord(c) == 127 for c in target):
        raise ValueError("unsafe kernel build tree symlink target")
    if target.startswith("/"):
        if ARCH_SYMLINKS.get(architecture, {}).get(str(member)) != target:
            raise ValueError("absolute kernel build tree symlink is not a Make kernel include alias")
        return
    raise ValueError("relative kernel build tree symlink is not part of the AMD64 Make contract")


def _sandbox_materialized_target(path, target):
    """Resolve a processwrapper input link to its matching execroot artifact."""
    parts = Path(path).absolute().parts
    for index, part in enumerate(parts):
        if (part == "sandbox" and index + 5 < len(parts) and
                parts[index + 1] in ("processwrapper-sandbox", "linux-sandbox") and
                parts[index + 3:index + 5] == ("execroot", "_main")):
            artifact_root = Path(*parts[:index]) / "execroot" / "_main"
            artifact = artifact_root.joinpath(*parts[index + 5:])
            if Path(target) == artifact and artifact.is_file() and not artifact.is_symlink():
                return artifact
            return None
    return None


def _tar_info(name, mode, kind, size=0, linkname=""):
    info = tarfile.TarInfo(name)
    info.uid = 0
    info.gid = 0
    info.uname = "root"
    info.gname = "wheel"
    info.mtime = 0
    info.mode = mode & 0o755
    info.type = kind
    info.size = size
    info.linkname = linkname
    return info


def create(tree, kernel, output, architecture="amd64"):
    tree = Path(tree)
    kernel = Path(kernel)
    output = Path(output)
    if architecture not in ARCH_SYMLINKS:
        raise ValueError("unsupported kernel build tree architecture")
    if not tree.is_dir() or not kernel.is_file():
        raise ValueError("config tree and kernel binary must be regular Bazel inputs")
    records = []
    total = 0
    for root, dirs, files in os.walk(tree, topdown=True, followlinks=False):
        dirs.sort()
        files.sort()
        root_path = Path(root)
        for name in list(dirs):
            path = root_path / name
            if path.is_symlink():
                dirs.remove(name)
                records.append((path, path.relative_to(tree).as_posix()))
            else:
                records.append((path, path.relative_to(tree).as_posix()))
        for name in files:
            path = root_path / name
            records.append((path, path.relative_to(tree).as_posix()))
    if any(name == "kernel" for _, name in records):
        raise ValueError("config-generated tree collides with kernel output")
    records.append((kernel, "kernel"))
    if len(records) > MAX_FILES:
        raise ValueError("kernel build tree exceeds file-count bound")
    with tarfile.open(output, "w", format=tarfile.USTAR_FORMAT) as archive:
        for path, name in sorted(records, key=lambda row: row[1]):
            relative = _relative(name)
            st = path.lstat()
            if stat.S_ISDIR(st.st_mode):
                archive.addfile(_tar_info(str(relative) + "/", st.st_mode, tarfile.DIRTYPE))
            elif stat.S_ISLNK(st.st_mode):
                target = os.readlink(path)
                if target.startswith("/") and ARCH_SYMLINKS.get(architecture, {}).get(str(relative)) == target:
                    archive.addfile(_tar_info(str(relative), st.st_mode, tarfile.SYMTYPE,
                                              linkname=target))
                else:
                    materialized = _sandbox_materialized_target(path, target)
                    if materialized is None:
                        _link_target(relative, target, architecture)
                    materialized_stat = materialized.stat()
                    total += materialized_stat.st_size
                    if total > MAX_BYTES:
                        raise ValueError("kernel build tree exceeds byte bound")
                    info = _tar_info(str(relative), materialized_stat.st_mode,
                                     tarfile.REGTYPE, materialized_stat.st_size)
                    with materialized.open("rb") as stream:
                        archive.addfile(info, stream)
            elif stat.S_ISREG(st.st_mode):
                total += st.st_size
                if total > MAX_BYTES:
                    raise ValueError("kernel build tree exceeds byte bound")
                with path.open("rb") as stream:
                    archive.addfile(_tar_info(str(relative), st.st_mode, tarfile.REGTYPE,
                                              size=st.st_size), stream)
            else:
                raise ValueError("unsupported kernel build tree input type: " + str(path))
    return _sha256_file(output)


def extract(archive_path, destination, *, expected_sha256=None, architecture="amd64"):
    archive_path = Path(archive_path)
    destination = Path(destination)
    if architecture not in ARCH_SYMLINKS:
        raise ValueError("unsupported kernel build tree architecture")
    if expected_sha256 is not None:
        digest = _sha256_file(archive_path)
        if digest != expected_sha256:
            raise ValueError("kernel build tree archive hash mismatch")
    if destination.exists() or destination.is_symlink():
        raise ValueError("fresh kernel build tree destination required")
    destination.mkdir(mode=0o700, parents=True)
    seen = set()
    total = 0
    try:
        with tarfile.open(archive_path, "r|") as source:
            count = 0
            for member in source:
                count += 1
                if count > MAX_FILES:
                    raise ValueError("kernel build tree exceeds file-count bound")
                if member.isdir():
                    if not member.name.endswith("/") or member.name.endswith("//"):
                        raise ValueError("malformed kernel build tree directory name")
                    member_name = member.name[:-1]
                else:
                    member_name = member.name
                relative = _relative(member_name)
                name = str(relative)
                if name in seen:
                    raise ValueError("duplicate kernel build tree path: " + name)
                seen.add(name)
                target = destination.joinpath(*relative.parts)
                current = destination
                for part in relative.parts[:-1]:
                    current = current / part
                    if current.is_symlink():
                        raise ValueError("kernel build tree path traverses a symlink")
                    if not current.exists():
                        current.mkdir(mode=0o700)
                    elif not current.is_dir():
                        raise ValueError("kernel build tree path traverses a non-directory")
                mode = member.mode & 0o755
                if member.isdir():
                    if target.exists():
                        if target.is_symlink() or not target.is_dir():
                            raise ValueError("kernel build tree directory collides with an entry")
                    else:
                        target.mkdir(mode=mode or 0o755)
                elif member.issym():
                    _link_target(relative, member.linkname, architecture)
                    os.symlink(member.linkname, target)
                elif member.isreg():
                    total += member.size
                    if total > MAX_BYTES:
                        raise ValueError("kernel build tree exceeds byte bound")
                    stream = source.extractfile(member)
                    if stream is None:
                        raise ValueError("kernel build tree file has no payload")
                    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                                 getattr(os, "O_NOFOLLOW", 0), mode or 0o444)
                    with os.fdopen(fd, "wb") as output:
                        shutil.copyfileobj(stream, output)
                        output.flush()
                        os.fsync(output.fileno())
                    os.chmod(target, mode or 0o444)
                else:
                    raise ValueError("unsupported kernel build tree archive member")
        kernel = destination / "kernel"
        if not kernel.is_file() or kernel.is_symlink():
            raise ValueError("kernel build tree lacks a regular kernel binary")
        missing = [name for name in REQUIRED_PATHS
                   if not (destination / name).is_file() or
                   (destination / name).is_symlink()]
        if missing:
            raise ValueError("kernel build tree lacks required Make inputs: " +
                             ", ".join(missing))
        return _sha256_file(kernel)
    except Exception:
        shutil.rmtree(destination, ignore_errors=True)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    bundle = sub.add_parser("create")
    bundle.add_argument("tree", type=Path)
    bundle.add_argument("kernel", type=Path)
    bundle.add_argument("output", type=Path)
    bundle.add_argument("--arch", choices=tuple(ARCH_SYMLINKS), default="amd64")
    unpack = sub.add_parser("extract")
    unpack.add_argument("archive", type=Path)
    unpack.add_argument("destination", type=Path)
    unpack.add_argument("--sha256")
    unpack.add_argument("--arch", choices=tuple(ARCH_SYMLINKS), default="amd64")
    args = parser.parse_args()
    if args.command == "create":
        print(create(args.tree, args.kernel, args.output, args.arch))
    else:
        print(extract(args.archive, args.destination, expected_sha256=args.sha256,
                      architecture=args.arch))


if __name__ == "__main__":
    main()
