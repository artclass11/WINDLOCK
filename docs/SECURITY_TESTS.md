# Security test plan

Automated regression tests run on Windows in GitHub Actions. The test executable prints an individual PASS/FAIL result for each case and returns a non-zero exit code if any test fails.

## Automated archive-vault regression cases

- Round-trip nested files, folders, empty files and empty directories across multiple authenticated encryption chunks.
- Confirm source paths and filenames are not visible in the raw vault bytes.
- Reject an incorrect password and leave no restore output.
- Detect ciphertext modification.
- Detect corruption of the final authenticated record before creating restore output.
- Detect truncation before creating restore output.
- Rotate a password into a separate vault; confirm the original remains valid only with its original password and the rotated vault only with its new password.
- Reject traversal paths, absolute/drive paths, Windows alternate-data-stream syntax, reserved device names, invalid Windows filename characters, duplicate paths and malformed path components.
- Reject passwords below the configured minimum.

## Automated experimental workspace regression cases

- Wrap and recover a random workspace key with an independent recovery passphrase.
- Reject an incorrect recovery passphrase, modified recovery ciphertext and a recovery envelope bound to another workspace ID.
- Open and read a workspace using the independent recovery envelope without requiring a TPM in the test runner.
- Round-trip files through authenticated encrypted random-access blocks.
- Confirm directory/file names are not exposed in the raw encrypted manifest.
- Confirm sparse gaps and length extensions read as encrypted zero-filled data.
- Confirm truncate-then-extend does not reveal bytes from the previous file tail.
- Confirm rename and delete operations are persisted across reopen.
- Reject a missing expected encrypted block.
- Reject a modified encrypted block ciphertext through AES-GCM authentication.
- Reject a modified encrypted manifest through AES-GCM authentication.

The automated recovery-envelope tests deliberately use opaque TPM ciphertext. They validate the recovery and file-store logic without claiming that GitHub's hosted runner has a physical TPM or that the TPM provider was exercised.

## Manual Windows release and mount checks

Run on a clean, physical Windows 10/11 device with a supported TPM and separately installed WinFsp runtime/driver. Do not mark the mounted-workspace feature production-ready until the checks below have been recorded:

1. Install the official WinFsp release and reboot if its installer requests it. Confirm the driver/runtime is present; WINDLOCK does not install drivers.
2. Launch the exact x64 or ARM64 artifact matching the device and record its SHA-256 against the workflow manifest.
3. Run **Check TPM readiness** and capture the displayed result.
4. Create a new TPM workspace with a separately stored recovery passphrase. Close and reopen WINDLOCK.
5. Mount using TPM; create, read, overwrite, append, resize, rename and delete representative files and directories.
6. Lock/unmount, close WINDLOCK and restart Windows. Mount the same workspace again using TPM and verify the test files.
7. Unmount, then mount using the recovery passphrase. Verify the same files and confirm a wrong recovery passphrase is rejected.
8. Run **Rebind TPM (recovery)** on a replacement/test Windows profile or device where the old TPM binding is unavailable. Verify both the newly bound TPM unlock and the independent recovery unlock.
9. Exercise an application exit and a Windows sign-out/restart while mounted; confirm data is flushed and the volume is no longer exposed after lock.
10. Record Windows build, device architecture, TPM readiness, WinFsp version, WINDLOCK artifact SHA-256, test outcomes and any driver/runtime errors.

Also test archive create, verify, restore and password rotation on clean x64 and ARM64 devices when available. Confirm failed authentication and interrupted restore/rotation leave no published partial output. Verify independent backups by restoring from them.

## Remaining security assurance work

- Add journaled or copy-on-write transaction semantics for multi-block updates, with forced-termination and power-loss recovery tests. Atomic replacement of each 64-KiB block does not make a multi-block write transaction crash-atomic.
- Add concurrency/race tests for simultaneous file operations, open handles, directory rename and unmount.
- Add parser fuzzing and malformed manifest/block corpus tests.
- Review Windows ACL, ownership, reparse-point, path and filesystem callback behavior on physical Windows.
- Commission an independent review of the cryptographic format, TPM key lifecycle, recovery/rebind process, concurrency and release pipeline.

Automated regression tests are necessary but are not a substitute for physical-device testing, cryptographic audit or penetration testing. No compliance certification or independent security audit is claimed.
