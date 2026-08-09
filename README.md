# releases

Artifact vault: cryptographically-sealed release artifacts for LYTA-published
software. Append-only. Each release ships a tarball, its SHA-256, a release
seal, a relic, and a publication receipt.

## Contents

### uap-intake-validator 0.1.0

- `uap-intake-validator-0.1.0.tar.gz` — source archive (28 regular files)
- `uap-intake-validator-0.1.0.tar.gz.sha256` — archive digest
- `uap-intake-validator-0.1.0.release-seal.json` — local-release-readiness seal
  (schema `lyta-local-release-seal/v1`); binds archive SHA-256
  `819617449af7122350db0f88ffef3adf0b0c0cad65ceaa8a426c0e8ab347ff9e`
- `uap-intake-validator-0.1.0.relic.json` — relic marker
- `uap-intake-validator-0.1.0.publication-receipt.json` — publication receipt
  (schema `lyta-publication-receipt/v1`); binds the GitHub repo, tag v0.1.0,
  and per-asset digests

## Verify

```bash
shasum -a 256 -c uap-intake-validator-0.1.0.tar.gz.sha256
# then compare the archive digest against release-seal.json and
# publication-receipt.json — all three must agree.
```

## Related

- Source: https://github.com/Kubo-cmd/uap-intake-validator
- Working tree / status record: https://github.com/Kubo-cmd/uap-witness-validator

Scientific scope (from the seal): experimental, simulation-evaluated,
open-source validation and research tool. Does not prove or disprove sightings;
does not identify objects or explain events; no field or population validation
claimed; no universal 95% coverage claim.
