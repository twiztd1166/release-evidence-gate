# Policy reference

The root object has exactly `schemaVersion`, `maxEvidenceBytes`, `profiles`, and `workflowUploads`. Version is integer 1. The per-file evidence limit is 1–1,048,576 bytes. The per-stage total cap is 10 MiB. Policy and workflow inputs are capped at 256 KiB. Policy keys, filenames and paths are literal, not expressions/globs.

Each profile has `sourceDirectory`, `stageDirectory` and `files`. Paths are repository-relative plain components. The stage is exactly `artifacts/upload/<profile>`; overlapping source/stage paths are forbidden. All declared files are required and no extras are allowed in the source directory. Evidence filenames end in `.json` and contain no directories.

`files` maps filenames to schemas. Supported schemas:

| Type | Required fields | Meaning |
| --- | --- | --- |
| object | `type`, `properties` | All properties required; no extras |
| array | `type`, `items`, `maxItems` | At most 1,000 items |
| string | `type`, `enum` | One of 1–100 explicit strings, each at most 100 characters |
| string | `type`, `format` | `sha256` or `git-sha`, lowercase hexadecimal |
| integer | `type`, `minimum`, `maximum` | Nonnegative JSON integers within fixed bounds; boolean is not integer |
| boolean | `type` | JSON true/false only |

Unknown schema fields/types are rejected. The language intentionally has no optional properties, arbitrary text, regular expressions supplied by users, references, URLs, executable code or external schema fetches.

`workflowUploads` maps `.github/workflows/<name>.yml` or `.yaml` to `{ "profile": "ci", "retentionDays": 7 }`. Each declared workflow must have exactly one direct upload step with paths matching the profile's file order. Retention is 1–90 days. An undeclared upload step fails. With no governed uploads, use `{}`.

Example files are under `examples/demo`. Their nested workflow is a syntax fixture, not an end-to-end usable upload pipeline. Real consumers must add test generation, check/stage commands and verified failure gating before uploading.
