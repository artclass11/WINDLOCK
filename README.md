# WINDLOCK

**A local-first Windows file and folder vault.**

WINDLOCK turns selected files and folders into a password-protected `.wlk` vault. It uses chunked AES-256-GCM authenticated encryption with a PBKDF2-HMAC-SHA-256 key derived from your password. The app is designed to work offline and does not include telemetry, analytics, accounts, cloud upload, or advertising.

> **Important:** WINDLOCK creates an encrypted copy. It does not hide or encrypt the original source files in place, and it does not delete them. After creating a vault, verify that you can restore it before deciding what to do with the originals. Ordinary deletion is not guaranteed secure erasure, especially on SSDs, synced folders, snapshots, or backed-up devices.

## What it does

- Create a single encrypted vault from one or more files and folders.
- Restore into a new folder without overwriting existing files. WINDLOCK authenticates the complete vault before writing any restored plaintext.
- Rotate a vault password by re-encrypting into a separate new vault; the original is never overwritten.
- Verify a vault by authenticating and parsing all its contents without extracting them.
- Authenticate every encrypted data chunk; altered or truncated vaults fail closed.
- Keep filenames and folder structure inside the encrypted payload.
- Reject unsafe archive paths, Windows device names, reparse points, duplicate entries, and excessive entry counts.
- Work entirely on the local PC. Network access is not required.

## Security design

- AES-256-GCM, 16-byte authentication tags, unique per-chunk nonces.
- PBKDF2-HMAC-SHA-256 with 600,000 iterations and a fresh 128-bit random salt per vault.
- A versioned binary format with authenticated chunk sequence numbers, lengths, and a final authenticated end marker.
- No password storage or password recovery. Losing the password means the vault cannot be recovered.
- No plaintext archive staging file: data is serialized and encrypted as a stream.
- Newly created and password-rotated vaults are re-opened and fully authenticated before final publication.
- Restores use a two-pass flow: full authentication first, then extraction into a hidden staging directory that is renamed into view only after success.
- Password rotation re-encrypts to a new output file and leaves the original vault unchanged.

The app cannot protect files that remain outside the vault, defend against malware or a keylogger on an already-compromised PC, prevent screenshots or copies after restoration, or guarantee forensic secure deletion. Use BitLocker/device encryption as an additional layer for the whole Windows device, keep independent backups, and use a unique strong password.

## Build from source

Requirements: Windows 10/11 and the .NET 10 SDK.

```powershell
dotnet build src/WINDLOCK.App/WINDLOCK.App.csproj -c Release -warnaserror
dotnet run --project tests/WINDLOCK.Tests/WINDLOCK.Tests.csproj -c Release
dotnet publish src/WINDLOCK.App/WINDLOCK.App.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -o publish/win-x64
dotnet publish src/WINDLOCK.App/WINDLOCK.App.csproj -c Release -r win-arm64 --self-contained true -p:PublishSingleFile=true -o publish/win-arm64
```

GitHub Actions builds and tests on Windows, checks for vulnerable NuGet dependencies, and publishes self-contained Windows x64 and ARM64 executables as workflow artifacts, each with a SHA-256 checksum manifest.

## Use

1. Launch WINDLOCK.
2. Add files and/or folders.
3. Enter a strong password (at least 16 characters) and confirm it.
4. Choose **Create encrypted vault** and save the `.wlk` file somewhere outside the selected source folders.
5. Use **Verify vault** to authenticate and inspect the vault without restoring it.
6. Use **Restore vault** to write the contents into a new folder.
7. To rotate a password, enter the current password, the new password twice, then select **Rotate password → new vault**. Verify the new vault before you retire the original.

Keep the password and at least one independent backup of the vault. Do not store your only copy of the password inside the vault it unlocks.

## Format and compatibility

The current format version is 1. The format is intentionally documented in [docs/FORMAT.md](docs/FORMAT.md). Future versions must retain an explicit version check and must never silently downgrade authentication.

## License

MIT. See [LICENSE](LICENSE).


## Enterprise hardening status

WINDLOCK is an open-source local security application, not a centrally managed enterprise endpoint product. It does not provide Active Directory/Entra policy, multi-user key escrow, Windows Hello PIN/biometric unlock, installer signing, tamper-proof central audit, or compliance certification. The mounted-workspace feature is currently in a draft pull request and is not part of the stable main-branch release. See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), [docs/SECURITY_TESTS.md](docs/SECURITY_TESTS.md), [docs/OPERATIONS.md](docs/OPERATIONS.md), and [docs/ENTERPRISE_ROADMAP.md](docs/ENTERPRISE_ROADMAP.md). Releases are not code-signed unless a release explicitly says otherwise. The first public version has not undergone an independent penetration test or cryptographic audit.


## Experimental TPM-backed encrypted workspace

The draft branch `enterprise/tpm-workspace-foundation` now contains an optional mounted-workspace implementation, built separately from the existing .wlk archive:

- Random 256-bit workspace key wrapped by a non-exportable RSA key in the Windows Microsoft Platform Crypto Provider (TPM KSP).
- Independent 16-character-minimum recovery passphrase using PBKDF2-HMAC-SHA-256 (1,200,000 iterations) and AES-256-GCM.
- Encrypted workspace manifest; file and directory names stay inside authenticated encrypted metadata.
- Per-file random data keys and authenticated 64-KiB encrypted blocks, with atomic block replacement and a 1-TiB workspace capacity limit.
- Optional WinFsp user-mode filesystem adapter with create/read/write/resize/rename/delete/list/flush operations.
- Desktop actions to create a TPM workspace, mount using TPM, mount using recovery, rebind a replacement device's TPM key, and lock/unmount.

**Prerequisites:** Windows with a working TPM and Microsoft's Platform Crypto Provider for TPM operations, plus the separately installed WinFsp runtime and signed driver for mounting. WINDLOCK does not download or silently install a system driver. The experimental adapter uses a current-user security descriptor and does not yet persist per-file ACLs; it is not a DLP or multi-user access-control system.

The .wlk archive remains password-based and compatible with the original workflow. Keep independent backups and verify recovery before storing important data. The mount provider still requires physical Windows + TPM + WinFsp integration testing and independent security review; the draft PR must pass current Windows CI before merge.
