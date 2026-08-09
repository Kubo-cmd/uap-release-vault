import json
from pathlib import Path
import shutil
import tempfile
import unittest

import verify_vault


ROOT = Path(__file__).resolve().parents[1]


class VaultVerificationTests(unittest.TestCase):
    def copy_vault(self, destination: Path) -> None:
        for path in ROOT.iterdir():
            if path.is_file():
                shutil.copy2(path, destination / path.name)

    def test_canonical_vault_passes(self):
        result = verify_vault.verify(ROOT)
        self.assertTrue(result["ok"])
        self.assertEqual(result["artifacts"], 5)
        self.assertEqual(result["archive_regular_files"], 28)

    def test_mutated_archive_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.copy_vault(root)
            archive = root / "uap-intake-validator-0.1.0.tar.gz"
            archive.write_bytes(archive.read_bytes() + b"mutation")
            with self.assertRaisesRegex(verify_vault.VerificationError, "size mismatch"):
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
            sidecar = root / "uap-intake-validator-0.1.0.tar.gz.sha256"
            sidecar.write_text("0" * 64 + "  uap-intake-validator-0.1.0.tar.gz\n")
            manifest_path = root / "VAULT.json"
            manifest = json.loads(manifest_path.read_text())
            for record in manifest["artifacts"]:
                if record["path"] == sidecar.name:
                    import hashlib
                    record["size"] = sidecar.stat().st_size
                    record["sha256"] = hashlib.sha256(sidecar.read_bytes()).hexdigest()
            manifest_path.write_text(json.dumps(manifest))
            with self.assertRaisesRegex(verify_vault.VerificationError, "sidecar"):
                verify_vault.verify(root)


if __name__ == "__main__":
    unittest.main()
