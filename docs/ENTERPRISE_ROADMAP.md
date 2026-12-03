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

## In-progress experimental workspace branch

The draft branch enterprise/tpm-workspace-foundation now contains:
- TPM-backed workspace key wrapping and independent recovery-passphrase wrapping.
- Encrypted namespace manifest and authenticated 64-KiB file blocks.
- Per-file random keys, encrypted metadata, atomic per-block replacement and missing-block corruption detection.
- WinFsp user-mode filesystem adapter and desktop create/mount/recovery/rebind/lock controls.
- A 1-TiB per-workspace capacity ceiling and explicit cleanup of open file-key buffers at unmount.

This feature is still draft-only and must pass the current Windows CI and a physical TPM + separately installed WinFsp smoke test before merge. Its current mount security boundary is single-user/current-user ACL, not multi-user policy. The existing stable .wlk archive remains unchanged.

## Next security milestones

1. Independent cryptographic and application security review; remediation tracked as release blockers.
2. Windows Hello PIN/biometric and TPM-backed unlock UX, with a separately tested recovery path (the current TPM KSP binding is not Windows Hello authentication).
3. Persistent per-file NTFS ACL and owner/group semantics inside the encrypted manifest, rather than silently accepting security mutations.
4. Crash-consistent multi-block write transactions, journal/recovery, and forced-termination tests; current block replacements are individually atomic, not a multi-block transaction.
5. Installer and service lifecycle for WinFsp, signed binaries, reproducible build evidence, SBOM, provenance attestations, and a documented release channel.
6. Optional enterprise policy and audit integration only with a clear local-first/privacy model; no filenames, passwords, or file contents in audit events.
7. Independent penetration test and cryptographic review before any enterprise-security assurance claim.

## Explicitly not claimed

WINDLOCK is not currently FIPS validated, Common Criteria certified, SOC 2 compliant, centrally managed, endpoint DLP, ransomware protection, or an independently audited cryptographic product. No compliance or certification claim should be made without the relevant external assessment.
