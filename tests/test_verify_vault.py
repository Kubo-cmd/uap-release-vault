import hashlib
import json
import os
from pathlib import Path
from unittest import mock
import shutil
import tempfile
import unittest

import verify_vault


ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = "uap-intake-validator-0.1.0.tar.gz"
RECEIPT = "uap-intake-validator-0.1.0.publication-receipt.json"


class VaultVerificationTests(unittest.TestCase):
    def copy_vault(self, destination: Path) -> None:
        for path in ROOT.iterdir():
            if path.is_file():
                shutil.copy2(path, destination / path.name)

    def load_manifest(self, root: Path) -> dict:
        return json.loads((root / "VAULT.json").read_text())

    def save_manifest(self, root: Path, manifest: dict) -> None:
        (root / "VAULT.json").write_text(json.dumps(manifest))

    def test_canonical_vault_passes(self):
        result = verify_vault.verify(ROOT)
        self.assertTrue(result["ok"])
        self.assertEqual(result["artifacts"], 5)
        self.assertEqual(result["archive_regular_files"], 28)

    def test_same_size_archive_mutation_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.copy_vault(root)
            archive = root / ARCHIVE
            data = bytearray(archive.read_bytes())
            data[-1] ^= 1
            archive.write_bytes(data)
            with self.assertRaisesRegex(verify_vault.VerificationError, "SHA-256 mismatch"):
                verify_vault.verify(root)

    def test_unlisted_prefixed_artifact_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.copy_vault(root)
            (root / "uap-intake-validator-0.1.0.extra.json").write_text("{}\n")
            with self.assertRaisesRegex(verify_vault.VerificationError, "unlisted"):
                verify_vault.verify(root)

    def test_sidecar_rebinding_fails_even_with_updated_manifest(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.copy_vault(root)
            sidecar = root / f"{ARCHIVE}.sha256"
            sidecar.write_text("0" * 64 + f"  {ARCHIVE}\n")
            manifest = self.load_manifest(root)
            for record in manifest["artifacts"]:
                if record["path"] == sidecar.name:
                    record["size"] = sidecar.stat().st_size
                    record["sha256"] = hashlib.sha256(sidecar.read_bytes()).hexdigest()
            self.save_manifest(root, manifest)
            with self.assertRaisesRegex(verify_vault.VerificationError, "sidecar"):
                verify_vault.verify(root)

    def test_duplicate_json_key_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.copy_vault(root)
            path = root / "VAULT.json"
            text = path.read_text()
            path.write_text(text[:-2] + ',\n  "schema": "lyta-release-vault/v1"\n}\n')
            with self.assertRaisesRegex(verify_vault.VerificationError, "duplicate JSON key"):
                verify_vault.verify(root)

    def test_unknown_manifest_key_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.copy_vault(root)
            manifest = self.load_manifest(root)
            manifest["mutable_note"] = "not bound"
            self.save_manifest(root, manifest)
            with self.assertRaisesRegex(verify_vault.VerificationError, "manifest keys"):
                verify_vault.verify(root)

    def test_boolean_size_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.copy_vault(root)
            manifest = self.load_manifest(root)
            manifest["artifacts"][0]["size"] = True
            self.save_manifest(root, manifest)
            with self.assertRaisesRegex(verify_vault.VerificationError, "invalid artifact size"):
                verify_vault.verify(root)

    def test_malformed_digest_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.copy_vault(root)
            manifest = self.load_manifest(root)
            manifest["artifacts"][0]["sha256"] = "A" * 64
            self.save_manifest(root, manifest)
            with self.assertRaisesRegex(verify_vault.VerificationError, "invalid artifact SHA-256"):
                verify_vault.verify(root)

    def test_symlinked_artifact_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.copy_vault(root)
            receipt = root / RECEIPT
            target = root / "target"
            receipt.rename(target)
            receipt.symlink_to(target.name)
            with self.assertRaisesRegex(verify_vault.VerificationError, "regular file"):
                verify_vault.verify(root)

    def test_casefold_collision_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.copy_vault(root)
            duplicate = RECEIPT.upper()
            if not (root / duplicate).exists():
                shutil.copy2(root / RECEIPT, root / duplicate)
            manifest = self.load_manifest(root)
            original = manifest["artifacts"][0].copy()
            original["path"] = duplicate
            manifest["artifacts"].insert(1, original)
            self.save_manifest(root, manifest)
            with self.assertRaisesRegex(verify_vault.VerificationError, "case-folding"):
                verify_vault.verify(root)

    def test_mutation_during_hashing_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.copy_vault(root)
            archive = root / ARCHIVE
            real_read = os.read
            changed = False
            archive_identity = (archive.stat().st_dev, archive.stat().st_ino)

            def racing_read(descriptor, amount):
                nonlocal changed
                chunk = real_read(descriptor, amount)
                current = os.fstat(descriptor)
                is_archive = (current.st_dev, current.st_ino) == archive_identity
                if chunk and is_archive and not changed:
                    changed = True
                    with archive.open("r+b") as stream:
                        first = stream.read(1)
                        stream.seek(0)
                        stream.write(bytes([first[0] ^ 1]))
                        stream.flush()
                        os.fsync(stream.fileno())
                return chunk

            with mock.patch.object(verify_vault.os, "read", side_effect=racing_read):
                with self.assertRaisesRegex(verify_vault.VerificationError, "changed while reading"):
                    verify_vault.verify(root)


if __name__ == "__main__":
    unittest.main()
