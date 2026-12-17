# Changelog

## 0.1.0 — 2026-12-17

- Replace destructive staging with descriptor-relative reads and exclusive new output.
- Reject symlinks, hardlinked inputs, source/stage overlap and retries into existing output.
- Require fixed evidence fields and constrained scalar schemas.
- Add bounded structural YAML parsing and exact direct-upload policy checks.
- Add synthetic examples and regression tests for the review findings.
- Package a CLI with a pinned YAML dependency and minimal proposed CI.

MIT license approved by Anthony Beckner. Initial public release; no external adoption or security certification claimed.
