# Changelog

## 0.2.0 — Security hardening milestone

- Authenticate the entire vault and validate its entries before creating restore output.
- Extract into a hidden staging folder and publish the restored folder only after successful completion.
- Add non-destructive password rotation that writes a new vault and never overwrites the original.
- Expand regression tests for late corruption, truncation, rotation, encrypted metadata, and unsafe Windows paths.
- Add Windows x64 and ARM64 self-contained builds with SHA-256 manifests.
- Add CodeQL, dependency vulnerability checks, Dependabot, pinned GitHub Actions, warnings-as-errors, and a least-privilege Windows manifest.
- Add threat model, security test plan, enterprise roadmap, contribution guidance, and repository hardening guidance.

## 0.1.0 — Initial vault implementation

- Local Windows file and folder vault.
- AES-256-GCM chunk encryption and PBKDF2-HMAC-SHA-256 password derivation.
- Create, verify, and restore WLK vaults.
- Initial Windows x64 build workflow and regression tests.
