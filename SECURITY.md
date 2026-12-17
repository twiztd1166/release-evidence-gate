# Security and trust boundaries

This tool helps reduce accidental leakage of a narrow class of JSON evidence. It is not a security boundary against arbitrary malicious workflows, privileged users or concurrent writers.

## Trusted inputs

The operator chooses and controls the repository root, policy, tool installation and upload workflow. Ancestors of the selected root, the filesystem/mount configuration and the host kernel are trusted. Run in a dedicated checkout with no concurrent writers. Do not let an untrusted PR replace the gate, policy or workflow and then run it with privileged credentials. Protect those files with independent review in the consumer repository.

## Checked inputs

Policy and evidence use bounded strict JSON: duplicate keys and non-finite constants are rejected. Evidence must match required fixed fields and a restricted scalar schema. File reads are descriptor-relative, no-follow, bounded, regular-file-only and single-link-only. Before staging, inputs are read into validated buffers; output is a new exclusive directory and new exclusive files. The tool never deletes existing stage directories.

Workflow YAML uses a safe structural loader and rejects duplicate keys, explicit tags, anchors/aliases, excessive nesting and oversized files. These restrictions intentionally reject some otherwise valid workflows. YAML 1.1 boolean resolution is used by PyYAML; no claims are made about full GitHub YAML semantic parity.

## Limits

- Credential regexes are incomplete. Personal/business data can be encoded into allowed numeric, hash or enumerated fields, or written into a trusted policy. Schema acceptance is not privacy certification.
- No proof of test truth, Git commit existence, SHA action ownership, source originality, artifact signature or file authenticity is supplied.
- No network sandbox, general secret scan, dependency vulnerability audit, shell-expression checker or full action-trust checker is included.
- Only direct `actions/upload-artifact` steps are governed. Shell uploads and other remote actions may send data. The checker does not prove that staging gates an upload's execution or that staged bytes remain unchanged afterward.
- No protection is claimed against mount manipulation, root access, malicious concurrent rename/mutation, or hostile processes with write access to the checkout. No adversarial concurrency qualification was performed.
- An I/O failure during writing can leave a partial output directory. A failure has no success receipt; block upload, preserve the directory for inspection and use a clean checkout. Existing output is never automatically removed.
- Baseline regression tests passed on Linux and Intel macOS with Python 3.12.16. Windows staging fails closed.

## Reporting

Use the repository's Security tab to check whether private vulnerability reporting is available. If it is unavailable, open an issue requesting a private contact channel without including vulnerability details. Never post live credentials, customer data or exploit details in a public issue.
