#!/usr/bin/env python3
"""Offline integrity verifier for this append-only release vault."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import sys
import tarfile


class VerificationError(RuntimeError):
    pass


def load_json(path: Path) -> dict:
    def reject_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise VerificationError(f"duplicate JSON key in {path.name}: {key}")
            result[key] = value
        return result

    try:
        value = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=reject_duplicates)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise VerificationError(f"cannot parse {path.name}") from exc
    if not isinstance(value, dict):
        raise VerificationError(f"{path.name} must contain a JSON object")
    return value


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def require_regular(root: Path, relative: str) -> Path:
    candidate = root / relative
    try:
        stat = candidate.lstat()
    except OSError as exc:
        raise VerificationError(f"missing artifact: {relative}") from exc
    if not candidate.is_file() or candidate.is_symlink():
        raise VerificationError(f"artifact is not a regular file: {relative}")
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
    if manifest.get("schema") != "lyta-release-vault/v1":
        raise VerificationError("unsupported vault schema")
    if manifest.get("vault_mode") != "append-only":
        raise VerificationError("vault must declare append-only mode")
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        raise VerificationError("vault must list artifacts")

    observed = {}
    for record in artifacts:
        if not isinstance(record, dict) or set(record) != {"path", "size", "sha256"}:
            raise VerificationError("invalid artifact record")
        relative = record["path"]
        if not isinstance(relative, str) or Path(relative).name != relative:
            raise VerificationError("artifact paths must be root-level filenames")
        if relative in observed:
            raise VerificationError(f"duplicate artifact record: {relative}")
        path = require_regular(root, relative)
        if not isinstance(record["size"], int) or path.stat().st_size != record["size"]:
            raise VerificationError(f"size mismatch: {relative}")
        actual = digest(path)
        if actual != record["sha256"]:
            raise VerificationError(f"SHA-256 mismatch: {relative}")
        observed[relative] = actual

    prefix = f"{manifest.get('project')}-{manifest.get('release')}"
    unlisted = sorted(
        path.name for path in root.iterdir()
        if path.is_file() and path.name.startswith(prefix) and path.name not in observed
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

    expected_sidecar = f"{observed[archive_name]}  {archive_name}\n"
    if (root / sidecar_name).read_text(encoding="ascii") != expected_sidecar:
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
    if not isinstance(regular_count, int) or regular_count < 1:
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
    release = receipt.get("release")
    if not isinstance(release, dict) or release.get("tag") != manifest.get("canonical_tag"):
        raise VerificationError("publication receipt tag mismatch")
    verified_assets = receipt.get("verified_assets")
    if not isinstance(verified_assets, list):
        raise VerificationError("publication receipt assets are invalid")
    bound = {}
    for entry in verified_assets:
        if not isinstance(entry, dict) or set(entry) != {"filename", "sha256"}:
            raise VerificationError("invalid publication receipt asset")
        name = entry["filename"]
        if name in bound:
            raise VerificationError("duplicate publication receipt asset")
        bound[name] = entry["sha256"]
    expected_bound = required - {receipt_name}
    if set(bound) != expected_bound:
        raise VerificationError("publication receipt asset set mismatch")
    for name in expected_bound:
        if bound[name] != observed[name]:
            raise VerificationError(f"publication receipt digest mismatch: {name}")

    return {
        "ok": True,
        "project": manifest["project"],
        "release": manifest["release"],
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
