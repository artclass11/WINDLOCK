# Security test plan

Automated tests run on Windows in GitHub Actions.

## Required regression cases

- Round-trip file and folder restore across multiple authenticated encryption chunks.
- Restore empty files and empty directories.
- Reject an incorrect password and leave no restore output.
- Detect ciphertext modification.
- Detect corruption of the final authenticated record before creating restore output.
- Detect truncation before creating restore output.
- Rotate a password into a separate vault; confirm the original still opens only with its original password.
- Reject traversal paths, absolute/drive paths, Windows alternate-data-stream syntax, reserved device names, invalid Windows filename characters, duplicate paths, and malformed path components.
- Confirm vault filenames and directory names are not visible in the raw vault bytes.
- Reject passwords below the minimum length.

## Manual release checks

- Test on a clean Windows 10/11 x64 VM and a Windows ARM64 device when available.
- Confirm create, verify, restore, and password rotation with a representative large dataset.
- Confirm recovery from insufficient disk space and interrupted operations.
- Verify original vaults remain unchanged after failed password rotations.
- Verify artifacts are downloaded from the expected GitHub Actions workflow and compare published checksums when provided.
- Inspect Windows Defender/SmartScreen behavior and test installer/app signing separately.

## Fuzzing and external review

Before claiming enterprise security assurance, add a parser fuzzing job and commission an independent review of the cryptographic format, password policy, Windows path/ACL behavior, concurrency races, and release pipeline. Automated regression tests are necessary but are not a substitute for cryptographic audit or penetration testing.
