#!/usr/bin/env python3
"""Offline integrity verifier for this append-only release vault."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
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
CANONICAL_GITHUB_OWNER = "Kubo-cmd"
CANONICAL_BINDING_SIGILS = {
    ("uap-intake-validator", "0.1.0"): "UAP-VALIDATION-v0.1.0-889D6910C9ABD679",
}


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


def load_json_bytes(data: bytes, name: str) -> dict:
    def reject_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise VerificationError(f"duplicate JSON key in {name}: {key}")
            result[key] = value
        return result

    def reject_constant(value):
        raise VerificationError(f"non-finite JSON value in {name}: {value}")

    try:
        text = data.decode("utf-8")
        value = json.loads(
            text,
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise VerificationError(f"cannot parse {name}") from exc
    if not isinstance(value, dict):
        raise VerificationError(f"{name} must contain a JSON object")
    return value


def load_json(path: Path) -> dict:
    return load_json_bytes(read_held(path), path.name)


def require_keys(value, keys: set[str], label: str) -> dict:
    if not isinstance(value, dict) or set(value) != keys:
        raise VerificationError(f"{label} keys are invalid")
    return value


def require_bool_fields(value: dict, keys: set[str], label: str) -> None:
    for key in keys:
        if type(value[key]) is not bool:
            raise VerificationError(f"{label} field is not boolean: {key}")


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


def verify_tar(path: Path, expected_digest: str, expected_count: int) -> None:
    descriptor = _open_held(path)
    try:
        before = os.fstat(descriptor)
        value = hashlib.sha256()
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            value.update(chunk)
        if value.hexdigest() != expected_digest:
            raise VerificationError("release archive changed before inspection")
        os.lseek(descriptor, 0, os.SEEK_SET)
        with os.fdopen(os.dup(descriptor), "rb") as stream:
            with tarfile.open(fileobj=stream, mode="r:gz") as archive:
                members = archive.getmembers()
        _confirm_stable(path, descriptor, before)
    except VerificationError:
        raise
    except (OSError, tarfile.TarError) as exc:
        raise VerificationError("release archive is unreadable") from exc
    finally:
        os.close(descriptor)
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


def validate_seal(seal: dict, project: str, release: str, archive_name: str) -> tuple[dict, dict]:
    require_keys(seal, {
        "schema", "seal_version", "created_utc", "scope", "artifact",
        "scientific_scope", "frozen_holdout", "verification", "council",
        "relic", "external_actions",
    }, "release seal")
    if seal["schema"] != "lyta-local-release-seal/v1":
        raise VerificationError("release seal schema is invalid")
    if seal["seal_version"] != "1.0.0" or seal["scope"] != "local_release_readiness_only" or not isinstance(seal["created_utc"], str):
        raise VerificationError("release seal metadata is invalid")
    artifact = require_keys(seal["artifact"], {
        "name", "version", "source_commit", "archive_filename", "archive_sha256",
        "archive_regular_files", "tracked_regular_files",
    }, "release seal artifact")
    if artifact["name"] != project or artifact["version"] != release:
        raise VerificationError("release seal identity mismatch")
    if artifact["archive_filename"] != archive_name:
        raise VerificationError("release seal names a different archive")
    if not isinstance(artifact["source_commit"], str) or not re.fullmatch(r"[0-9a-f]{40}", artifact["source_commit"]):
        raise VerificationError("release seal source commit is invalid")
    for key in ("archive_regular_files", "tracked_regular_files"):
        if type(artifact[key]) is not int or artifact[key] < 1:
            raise VerificationError(f"release seal file count is invalid: {key}")
    if artifact["archive_regular_files"] != artifact["tracked_regular_files"]:
        raise VerificationError("release seal file counts disagree")

    scientific = require_keys(seal["scientific_scope"], {
        "classification", "does_not_prove_or_disprove_sightings",
        "does_not_identify_objects_or_explain_events",
        "does_not_claim_field_or_population_validation",
        "does_not_claim_universal_95_percent_coverage", "evaluation_basis",
    }, "release seal scientific scope")
    require_bool_fields(scientific, {
        "does_not_prove_or_disprove_sightings", "does_not_identify_objects_or_explain_events",
        "does_not_claim_field_or_population_validation",
        "does_not_claim_universal_95_percent_coverage",
    }, "release seal scientific scope")
    if not all(scientific[key] for key in scientific if key.startswith("does_not_")):
        raise VerificationError("release seal scientific non-claims are invalid")
    if not isinstance(scientific["classification"], str) or scientific["evaluation_basis"] != "fixed synthetic evaluation distribution":
        raise VerificationError("release seal scientific basis is invalid")
    frozen = require_keys(seal["frozen_holdout"], {
        "decision", "council_inferential_status", "append_only", "rerun_performed",
        "rerun_or_reinterpretation_authorized",
    }, "release seal frozen holdout")
    require_bool_fields(frozen, {"append_only", "rerun_performed", "rerun_or_reinterpretation_authorized"}, "release seal frozen holdout")
    if frozen["decision"] != "NOT_COUNCIL_CONFORMANT" or frozen["council_inferential_status"] != "UNDETERMINED":
        raise VerificationError("release seal frozen status is invalid")
    if frozen["append_only"] is not True or frozen["rerun_performed"] is not False or frozen["rerun_or_reinterpretation_authorized"] is not False:
        raise VerificationError("release seal frozen controls are invalid")

    verification = require_keys(seal["verification"], {
        "canonical_runtime_tests", "direct_api_scope_mutation_probe", "legacy_alias_mutation_probe",
        "frozen_evidence_lifecycle_tests", "read_only_frozen_verifier",
        "deterministic_archive_rebuild", "source_archive_closure", "unsafe_archive_members",
        "changed_file_security_scan", "repository_state",
    }, "release seal verification")
    if type(verification["unsafe_archive_members"]) is not int or verification["unsafe_archive_members"] != 0:
        raise VerificationError("release seal unsafe-member count is invalid")
    expected_verification = {
        "canonical_runtime_tests": "PASS",
        "direct_api_scope_mutation_probe": "PASS_FAILS_CLOSED",
        "legacy_alias_mutation_probe": "PASS_FAILS_CLOSED",
        "frozen_evidence_lifecycle_tests": "PASS",
        "read_only_frozen_verifier": "PASS",
        "deterministic_archive_rebuild": "PASS",
        "source_archive_closure": f"{artifact['archive_regular_files']}/{artifact['tracked_regular_files']}_EXACT",
        "unsafe_archive_members": 0,
        "changed_file_security_scan": "CLEAN",
        "repository_state": "ONE_COMMIT_CLEAN_NO_REMOTE",
    }
    if verification != expected_verification:
        raise VerificationError("release seal verification claims are invalid")

    council = require_keys(seal["council"], {
        "delegation_id", "independent_review_workstreams", "votes", "unanimous",
        "dissent", "stale_prior_candidate",
    }, "release seal council")
    if type(council["independent_review_workstreams"]) is not int or council["independent_review_workstreams"] < 1:
        raise VerificationError("release seal council workstream count is invalid")
    if type(council["unanimous"]) is not bool or not isinstance(council["dissent"], list):
        raise VerificationError("release seal council result is invalid")
    if council["unanimous"] is not True or council["dissent"] != [] or not isinstance(council["delegation_id"], str):
        raise VerificationError("release seal council disposition is invalid")
    if not isinstance(council["votes"], list) or len(council["votes"]) != council["independent_review_workstreams"]:
        raise VerificationError("release seal council votes are invalid")
    for vote in council["votes"]:
        require_keys(vote, {"workstream", "vote"}, "release seal council vote")
        if not isinstance(vote["workstream"], str) or vote["vote"] != "APPROVE":
            raise VerificationError("release seal council vote is invalid")
    stale = require_keys(council["stale_prior_candidate"], {"source_commit", "archive_sha256", "status"}, "release seal stale candidate")
    if not isinstance(stale["source_commit"], str) or not re.fullmatch(r"[0-9a-f]{40}", stale["source_commit"]):
        raise VerificationError("release seal stale source commit is invalid")
    if not isinstance(stale["archive_sha256"], str) or not HEX64.fullmatch(stale["archive_sha256"]) or stale["status"] != "STALE_FOR_LIVE_CANDIDATE":
        raise VerificationError("release seal stale candidate binding is invalid")

    relic = require_keys(seal["relic"], {"filename", "sha256", "sigil", "binding_sigil"}, "release seal relic")
    if not isinstance(relic["sha256"], str) or not HEX64.fullmatch(relic["sha256"]):
        raise VerificationError("release seal relic digest is invalid")
    if not isinstance(relic["sigil"], str) or not isinstance(relic["binding_sigil"], str):
        raise VerificationError("release seal relic sigils are invalid")
    expected_binding_sigil = CANONICAL_BINDING_SIGILS.get((project, release))
    if expected_binding_sigil is None or relic["binding_sigil"] != expected_binding_sigil:
        raise VerificationError("release seal binding sigil is invalid")
    external = require_keys(seal["external_actions"], {
        "repository_created", "pushed", "published", "deployed", "submission_performed", "status",
    }, "release seal external actions")
    require_bool_fields(external, {"repository_created", "pushed", "published", "deployed", "submission_performed"}, "release seal external actions")
    if any(external[key] for key in ("repository_created", "pushed", "published", "deployed", "submission_performed")) or external["status"] != "USER_GATED_NOT_PERFORMED":
        raise VerificationError("release seal external-action state is invalid")
    return artifact, relic


def validate_receipt(receipt: dict, project: str, canonical_tag: str, source_commit: str) -> list:
    require_keys(receipt, {
        "schema", "receipt_version", "published_at_utc", "repository", "release",
        "verified_assets", "verification", "prepublication_seal_note", "sigil",
    }, "publication receipt")
    if receipt["schema"] != "lyta-publication-receipt/v1":
        raise VerificationError("publication receipt schema is invalid")
    if receipt["receipt_version"] != "1.0.0" or not isinstance(receipt["published_at_utc"], str):
        raise VerificationError("publication receipt metadata is invalid")
    if not isinstance(receipt["prepublication_seal_note"], str) or not isinstance(receipt["sigil"], str):
        raise VerificationError("publication receipt witness metadata is invalid")
    repository = require_keys(receipt["repository"], {"url", "visibility", "default_branch", "source_commit"}, "publication receipt repository")
    if repository["source_commit"] != source_commit or repository["visibility"] != "PUBLIC" or repository["default_branch"] != "main":
        raise VerificationError("publication receipt repository binding is invalid")
    expected_repository_url = f"https://github.com/{CANONICAL_GITHUB_OWNER}/{project}"
    if repository["url"] != expected_repository_url:
        raise VerificationError("publication receipt repository URL is invalid")
    release_record = require_keys(receipt["release"], {"tag", "url", "draft", "prerelease"}, "publication receipt release")
    require_bool_fields(release_record, {"draft", "prerelease"}, "publication receipt release")
    if release_record["tag"] != canonical_tag or release_record["draft"] or release_record["prerelease"]:
        raise VerificationError("publication receipt release state is invalid")
    expected_release_url = f"{expected_repository_url}/releases/tag/{canonical_tag}"
    if release_record["url"] != expected_release_url:
        raise VerificationError("publication receipt release URL is invalid")
    verification = require_keys(receipt["verification"], {
        "remote_branch_matches_source_commit", "remote_tag_matches_source_commit",
        "downloaded_assets_match_local_bytes", "checksum_sidecar_passed_after_download",
    }, "publication receipt verification")
    require_bool_fields(verification, set(verification), "publication receipt verification")
    if not all(verification.values()):
        raise VerificationError("publication receipt verification is not affirmative")
    if not isinstance(receipt["verified_assets"], list):
        raise VerificationError("publication receipt assets are invalid")
    return receipt["verified_assets"]


def validate_relic(value: dict, project: str, release: str, archive_digest: str, seal_relic: dict) -> None:
    require_keys(value, {"name", "sigil", "timestamp", "version"}, "relic")
    if value["name"] != f"{project}-v{release}-{archive_digest[:8]}":
        raise VerificationError("relic name binding is invalid")
    if value["sigil"] != seal_relic["sigil"]:
        raise VerificationError("relic sigil binding is invalid")
    if type(value["timestamp"]) not in {int, float} or not math.isfinite(value["timestamp"]):
        raise VerificationError("relic timestamp is invalid")
    if not isinstance(value["version"], str) or not PORTABLE_ID.fullmatch(value["version"]):
        raise VerificationError("relic version is invalid")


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
    artifact_bytes = {}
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
        if relative.endswith(".json"):
            data = read_held(path)
            actual = hashlib.sha256(data).hexdigest()
            actual_size = len(data)
            artifact_bytes[relative] = data
        else:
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

    seal = load_json_bytes(artifact_bytes[seal_name], seal_name)
    artifact, relic_binding = validate_seal(seal, project, release, archive_name)
    if artifact["archive_sha256"] != observed[archive_name]:
        raise VerificationError("release seal archive digest mismatch")
    regular_count = artifact["archive_regular_files"]
    verify_tar(root / archive_name, observed[archive_name], regular_count)
    if relic_binding["filename"] != relic_name:
        raise VerificationError("release seal relic binding is invalid")
    if relic_binding["sha256"] != observed[relic_name]:
        raise VerificationError("release seal relic digest mismatch")
    relic = load_json_bytes(artifact_bytes[relic_name], relic_name)
    validate_relic(relic, project, release, observed[archive_name], relic_binding)

    receipt = load_json_bytes(artifact_bytes[receipt_name], receipt_name)
    verified_assets = validate_receipt(receipt, project, canonical_tag, artifact["source_commit"])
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
