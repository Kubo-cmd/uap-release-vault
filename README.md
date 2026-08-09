# UAP Release Vault — Verify frozen releases

## Start here

This project has three connected repositories. Choose the one that matches what
you want to do:

| Goal | Repository | What is there |
|---|---|---|
| Run or inspect the research software | **[UAP Intake Validator](https://github.com/Kubo-cmd/uap-intake-validator)** | Canonical code, tests, methodology, and scientific evidence |
| Understand the current status and its history | **[UAP Witness Ledger](https://github.com/Kubo-cmd/uap-witness-validator)** | Solver-free append-only status records and exact evidence hashes |
| Verify or recover the frozen release | **[UAP Release Vault](https://github.com/Kubo-cmd/releases)** | Frozen release files, checksums, seals, receipts, and offline verification |

Recommended flow: **1. Run the software → 2. Read the status history → 3. Verify
the frozen release.** The three repositories are connected by release names,
versions, commits, and SHA-256 hashes, but each has one distinct job.

This repository is the independent, append-only recovery mirror for published LYTA software artifacts. It is not an application source tree and it is not a replacement for GitHub's Releases page.

## Why it exists

A release attached to its source repository can be replaced or removed. This vault stores the same frozen bytes in a separate Git history and binds them with a machine-readable manifest. That gives each release a second recovery path and makes accidental drift detectable.

The boundary is intentionally honest: both repositories currently share one hosting account, so this protects against accidental source-repository changes and loss of release attachments—not full account compromise.

## Current release

`uap-intake-validator` v0.1.0 is complete and frozen here as five artifacts:

- source archive
- SHA-256 sidecar
- local-readiness release seal
- relic marker
- publication receipt

The working software, methodology, tests, and scientific evidence remain in the public repository named `uap-intake-validator`. The append-only status history lives in `uap-witness-validator`.

## Verify offline

Python 3.9+ and the standard library are sufficient:

```bash
python3 verify_vault.py
python3 -m unittest discover -s tests -v
```

The verifier checks:

- exact artifact member set, sizes, and SHA-256 digests from `VAULT.json`
- checksum-sidecar syntax and archive binding
- release-seal bindings to the archive and relic
- publication-receipt bindings to every independently listed asset
- archive path safety, member uniqueness, one-root layout, and regular-file count
- absence of unlisted files using the same release prefix

Any mismatch exits nonzero.

## Append-only contract

Published artifact bytes are never rewritten. A future release receives new filenames and a new manifest entry or manifest version. Corrections are additive records that identify the superseded statement; they do not silently replace historical bytes.

## Repository roles

| Repository | Responsibility |
|---|---|
| `uap-intake-validator` | Canonical software and scientific evidence |
| `uap-witness-validator` | Solver-free status and evidence ledger |
| `releases` | Frozen artifact recovery and integrity verification |

This separation is useful only because each repository has one non-overlapping job.
