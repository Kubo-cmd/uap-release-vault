#!/usr/bin/env python3
"""Offline integrity verifier for this append-only release vault."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import tarfile


class VerificationError(RuntimeError):
    pass


HEX64 = re.compile(r"^[0-9a-f]{64}$")
PORTABLE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
MAX_JSON_BYTES = 1024 * 1024


def _snapshot(value: os.stat_result) -> tuple:
    return (
        value.st_dev,
        value.st_ino,
        value.st_mode,
        value.st_nlink,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
    )


def _open_held(path: Path) -> int:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise VerificationError(f"cannot open regular file: {path.name}") from exc
    before = os.fstat(descriptor)
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        os.close(descriptor)
        raise VerificationError(f"not a single-link regular file: {path.name}")
    return descriptor


def _confirm_stable(path: Path, descriptor: int, before: os.stat_result) -> None:
    after = os.fstat(descriptor)
    try:
        pathname = os.stat(path, follow_symlinks=False)
    except OSError as exc:
        raise VerificationError(f"file changed while reading: {path.name}") from exc
    if _snapshot(before) != _snapshot(after):
        raise VerificationError(f"file changed while reading: {path.name}")
    if (pathname.st_dev, pathname.st_ino) != (before.st_dev, before.st_ino):
        raise VerificationError(f"file replaced while reading: {path.name}")


def digest(path: Path) -> tuple[str, int]:
    descriptor = _open_held(path)
    try:
        before = os.fstat(descriptor)
        value = hashlib.sha256()
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            value.update(chunk)
        _confirm_stable(path, descriptor, before)
        return value.hexdigest(), before.st_size
    except OSError as exc:
        raise VerificationError(f"cannot hash file: {path.name}") from exc
    finally:
        os.close(descriptor)


def read_held(path: Path, limit: int = MAX_JSON_BYTES) -> bytes:
    descriptor = _open_held(path)
    try:
        before = os.fstat(descriptor)
        if before.st_size > limit:
            raise VerificationError(f"file exceeds size limit: {path.name}")
        chunks = []
        total = 0
        while True:
            chunk = os.read(descriptor, min(65536, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                raise VerificationError(f"file exceeds size limit: {path.name}")
        _confirm_stable(path, descriptor, before)
        return b"".join(chunks)
    except OSError as exc:
        raise VerificationError(f"cannot read file: {path.name}") from exc
    finally:
        os.close(descriptor)


def load_json(path: Path) -> dict:
    def reject_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise VerificationError(f"duplicate JSON key in {path.name}: {key}")
            result[key] = value
        return result

    def reject_constant(value):
        raise VerificationError(f"non-finite JSON value in {path.name}: {value}")

    try:
        text = read_held(path).decode("utf-8")
        value = json.loads(
            text,
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise VerificationError(f"cannot parse {path.name}") from exc
    if not isinstance(value, dict):
        raise VerificationError(f"{path.name} must contain a JSON object")
    return value


def require_regular(root: Path, relative: str) -> Path:
    if not isinstance(relative, str) or not relative or relative != os.path.basename(relative):
        raise VerificationError("artifact paths must be root-level filenames")
    if "/" in relative or "\\" in relative or relative in {".", ".."}:
        raise VerificationError("invalid artifact path")
    candidate = root / relative
    try:
        value = candidate.lstat()
    except OSError as exc:
        raise VerificationError(f"missing artifact: {relative}") from exc
    if not stat.S_ISREG(value.st_mode) or value.st_nlink != 1:
        raise VerificationError(f"artifact is not a single-link regular file: {relative}")
    if candidate.resolve().parent != root.resolve():
        raise VerificationError(f"artifact escapes vault root: {relative}")
    return candidate


def verify_tar(path: Path, expected_count: int) -> None:
    try:
        with tarfile.open(path, "r:gz") as archive:
            members = archive.getmembers()
    except (OSError, tarfile.TarError) as exc:
        raise VerificationError("release archive is unreadable") from exc
    names = [member.name for member in members]
    if len(names) != len(set(names)):
        raise VerificationError("release archive contains duplicate member names")
    regular = 0
    roots = set()
    for member in members:
        pure = PurePosixPath(member.name)
        if pure.is_absolute() or ".." in pure.parts or not pure.parts:
            raise VerificationError("release archive contains an unsafe path")
        roots.add(pure.parts[0])
        if member.isfile():
            regular += 1
        elif not member.isdir():
            raise VerificationError("release archive contains a non-regular member")
    if len(roots) != 1:
        raise VerificationError("release archive must have one top-level directory")
    if regular != expected_count:
        raise VerificationError(
            f"release archive regular-file count mismatch: {regular} != {expected_count}"
        )


def verify(root: Path) -> dict:
    root = root.resolve()
    manifest = load_json(require_regular(root, "VAULT.json"))
    required_manifest_keys = {
        "schema", "vault_mode", "project", "release", "canonical_tag", "artifacts"
    }
    if set(manifest) != required_manifest_keys:
        raise VerificationError("vault manifest keys are invalid")
    if manifest["schema"] != "lyta-release-vault/v1":
        raise VerificationError("unsupported vault schema")
    if manifest["vault_mode"] != "append-only":
        raise VerificationError("vault must declare append-only mode")
    project = manifest["project"]
    release = manifest["release"]
    canonical_tag = manifest["canonical_tag"]
    if not isinstance(project, str) or not PORTABLE_ID.fullmatch(project):
        raise VerificationError("invalid project identifier")
    if not isinstance(release, str) or not PORTABLE_ID.fullmatch(release):
        raise VerificationError("invalid release identifier")
    if canonical_tag != f"v{release}":
        raise VerificationError("canonical tag does not match release")
    artifacts = manifest["artifacts"]
    if not isinstance(artifacts, list) or not artifacts:
        raise VerificationError("vault must list artifacts")

    paths = []
    observed = {}
    folded = set()
    for record in artifacts:
        if not isinstance(record, dict) or set(record) != {"path", "size", "sha256"}:
            raise VerificationError("invalid artifact record")
        relative = record["path"]
        if not isinstance(relative, str):
            raise VerificationError("artifact path must be a string")
        try:
            relative.encode("ascii")
        except UnicodeEncodeError as exc:
            raise VerificationError("artifact path must be ASCII") from exc
        path = require_regular(root, relative)
        if relative in observed:
            raise VerificationError(f"duplicate artifact record: {relative}")
        folded_name = relative.casefold()
        if folded_name in folded:
            raise VerificationError(f"case-folding artifact collision: {relative}")
        folded.add(folded_name)
        size = record["size"]
        expected_digest = record["sha256"]
        if type(size) is not int or size < 0:
            raise VerificationError(f"invalid artifact size: {relative}")
        if not isinstance(expected_digest, str) or not HEX64.fullmatch(expected_digest):
            raise VerificationError(f"invalid artifact SHA-256: {relative}")
        actual, actual_size = digest(path)
        if actual_size != size:
            raise VerificationError(f"size mismatch: {relative}")
        if actual != expected_digest:
            raise VerificationError(f"SHA-256 mismatch: {relative}")
        observed[relative] = actual
        paths.append(relative)
    if paths != sorted(paths):
        raise VerificationError("artifact records must be sorted by filename")

    prefix = f"{project}-{release}"
    unlisted = sorted(
        path.name for path in root.iterdir()
        if path.name.startswith(prefix) and path.name not in observed
    )
    if unlisted:
        raise VerificationError(f"unlisted release artifact: {unlisted[0]}")

    archive_name = f"{prefix}.tar.gz"
    sidecar_name = f"{archive_name}.sha256"
    seal_name = f"{prefix}.release-seal.json"
    relic_name = f"{prefix}.relic.json"
    receipt_name = f"{prefix}.publication-receipt.json"
    required = {archive_name, sidecar_name, seal_name, relic_name, receipt_name}
    if set(observed) != required:
        raise VerificationError("vault release member set is incomplete or unexpected")

    expected_sidecar = f"{observed[archive_name]}  {archive_name}\n".encode("ascii")
    if read_held(root / sidecar_name) != expected_sidecar:
        raise VerificationError("checksum sidecar does not exactly bind the archive")

    seal = load_json(root / seal_name)
    artifact = seal.get("artifact")
    if seal.get("schema") != "lyta-local-release-seal/v1" or not isinstance(artifact, dict):
        raise VerificationError("release seal schema is invalid")
    if artifact.get("archive_filename") != archive_name:
        raise VerificationError("release seal names a different archive")
    if artifact.get("archive_sha256") != observed[archive_name]:
        raise VerificationError("release seal archive digest mismatch")
    regular_count = artifact.get("archive_regular_files")
    if type(regular_count) is not int or regular_count < 1:
        raise VerificationError("release seal file count is invalid")
    verify_tar(root / archive_name, regular_count)
    relic = seal.get("relic")
    if not isinstance(relic, dict) or relic.get("filename") != relic_name:
        raise VerificationError("release seal relic binding is invalid")
    if relic.get("sha256") != observed[relic_name]:
        raise VerificationError("release seal relic digest mismatch")

    receipt = load_json(root / receipt_name)
    if receipt.get("schema") != "lyta-publication-receipt/v1":
        raise VerificationError("publication receipt schema is invalid")
    receipt_release = receipt.get("release")
    if not isinstance(receipt_release, dict) or receipt_release.get("tag") != canonical_tag:
        raise VerificationError("publication receipt tag mismatch")
    verified_assets = receipt.get("verified_assets")
    if not isinstance(verified_assets, list):
        raise VerificationError("publication receipt assets are invalid")
    bound = {}
    for entry in verified_assets:
        if not isinstance(entry, dict) or set(entry) != {"filename", "sha256"}:
            raise VerificationError("invalid publication receipt asset")
        name = entry["filename"]
        if not isinstance(name, str) or name in bound:
            raise VerificationError("duplicate or invalid publication receipt asset")
        bound[name] = entry["sha256"]
    expected_bound = required - {receipt_name}
    if set(bound) != expected_bound:
        raise VerificationError("publication receipt asset set mismatch")
    for name in expected_bound:
        if bound[name] != observed[name]:
            raise VerificationError(f"publication receipt digest mismatch: {name}")

    return {
        "ok": True,
        "project": project,
        "release": release,
        "artifacts": len(observed),
        "archive_regular_files": regular_count,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", nargs="?", type=Path, default=Path(__file__).resolve().parent)
    args = parser.parse_args(argv)
    try:
        result = verify(args.root)
    except VerificationError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
