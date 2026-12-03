# Enterprise roadmap

This roadmap deliberately separates shipped controls from capabilities that require further architecture and security review.

## Shipped in the current codebase

- Offline Windows desktop vault with no telemetry or cloud dependency.
- Chunked AES-256-GCM authenticated encryption and PBKDF2-HMAC-SHA-256 key derivation.
- Encrypted filenames and folder structure.
- Full-vault authentication before any restore output is created.
- Hidden staging extraction, final folder publication after successful restore, and fail-closed cleanup.
- Non-destructive password rotation by creating a separately encrypted vault.
- Strict path validation, reparse-point rejection, bounded entries/data, regression tests, Windows x64/ARM64 build pipeline, vulnerability scanning and CodeQL workflow.

## In-progress foundation

- TPM key-envelope groundwork on the experimental branch: random 256-bit DEK wrapped by a non-exportable per-workspace key in the Microsoft Platform Crypto Provider, plus independent recovery-passphrase wrapping. Windows TPM readiness self-test is exposed in the desktop app. This is not yet a mounted filesystem or complete workspace manager.

## Next security milestones

1. Independent cryptographic and application security review; remediation tracked as release blockers.
2. Windows Hello and TPM-backed device unlock using Windows platform cryptography, with a separately documented recovery path.
3. Recovery key and multiple recipient key wrapping, with offline recovery testing and clear loss-of-key warnings.
4. Windows ACL hardening for vault, staging, and restore destinations, including race-resistant handle-based path operations.
5. Transparent mounted vault only after a threat model and driver strategy are approved; likely requires a well-maintained filesystem provider such as WinFsp and careful update/signing operations.
6. Signed installer and signed binaries, reproducible build evidence, SBOM, provenance attestations, and a documented release channel.
7. Optional enterprise policy and audit integration only with a clear local-first/privacy model; no filenames, passwords, or file contents in audit events.

## Explicitly not claimed

WINDLOCK is not currently FIPS validated, Common Criteria certified, SOC 2 compliant, centrally managed, endpoint DLP, ransomware protection, or an independently audited cryptographic product. No compliance or certification claim should be made without the relevant external assessment.
