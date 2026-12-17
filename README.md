# Release Evidence Gate

**Version 0.1.0 · MIT License · Copyright (c) 2026 Anthony Beckner**

Stage only explicitly approved JSON test evidence before a GitHub Actions artifact upload. Catch changed upload paths, unexpected evidence fields and selected credential patterns before they leave a controlled checkout.

This is a small extraction and redesign of existing private CI evidence controls. It is intended for repositories that generate compact, machine-readable test results. It is not a universal privacy filter, workflow security analyzer or network sandbox.

## Quick start

Requires Python 3.11+ on a POSIX host with no-follow directory-descriptor support. Linux and Intel macOS were tested for this release. Windows staging is intentionally unsupported.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/python -B -m unittest discover -s tests -v
.venv/bin/evidence-gate check-workflows
.venv/bin/python -B scripts/demo.py
```

The demo copies invented evidence and an illustrative workflow into a temporary directory, validates the upload policy, and stages one JSON file. It does not upload anything or modify an authenticated service.

## Real usage

1. Write an `evidence-policy.json` based on `examples/demo/evidence-policy.json`.
2. Generate only the declared evidence files in the profile's source directory.
3. Run both commands in the same controlled checkout before artifact upload:

```bash
evidence-gate check-workflows
evidence-gate stage --profile ci
```

Optional `--root` and `--policy` arguments go **before** the command:

```bash
evidence-gate --root /absolute/checkout --policy governance/evidence-policy.json stage --profile ci
```

Exit 0 means these checks passed. Any nonzero exit must block the upload. Do not use `continue-on-error`, `if: always()` or a separate successful job to bypass a failed stage. The checker validates upload configuration, not the correctness of that surrounding control flow; review it separately. Use the exact file paths from the receipt and matching policy. Do not run another generator or allow unrelated writers to modify staged files between validation and upload.

Staging creates `artifacts/upload/<profile>` once, with restrictive permissions. It refuses existing directories, symlinks, hardlinked inputs, missing/extra files, oversized files, unknown fields, invalid scalar values and recognized credential patterns. It does not delete old output or silently reuse a previous stage. Start a fresh checkout or have a human inspect and deliberately remove an old candidate directory before retrying.

The receipt includes staged filenames, byte counts and SHA-256 hashes. It is not a signature, provenance attestation or proof that the reported checks were actually run.

## Supported schema

This project uses a deliberately small schema language, **not full JSON Schema**. Every object field is required; undeclared fields are rejected. Supported values are objects, bounded arrays, bounded nonnegative integers, booleans, enumerated strings, lowercase SHA-256 hashes and lowercase 40-character Git object IDs. Arbitrary free text is not supported. See [policy reference](docs/POLICY.md).

The workflow checker structurally parses plain, quoted and flow-style YAML. It rejects duplicate keys, aliases, anchors, explicit tags, excessively nested documents, local actions and reusable workflow jobs. It checks direct `actions/upload-artifact` steps for a full SHA pin, exact literal paths, retention, no overwrite and no hidden files. Other remote actions and shell commands can upload data independently; those are outside this check.

## Project boundaries

- No private production app, migrations, business evidence, credentials or private repository history is included.
- All bundled data is synthetic; no usage, adoption or contributor counts are claimed.
- The package has not been published to PyPI.
- A new public project does not establish adoption or eligibility for third-party programs.

See [security and trust boundaries](SECURITY.md), [provenance](docs/PROVENANCE.md) and [MIT license](LICENSE).
