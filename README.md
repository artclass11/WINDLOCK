# WINDLOCK

**A local-first Windows file and folder vault.**

WINDLOCK turns selected files and folders into a password-protected `.wlk` vault. It uses chunked AES-256-GCM authenticated encryption with a PBKDF2-HMAC-SHA-256 key derived from your password. The app is designed to work offline and does not include telemetry, analytics, accounts, cloud upload, or advertising.

> **Important:** WINDLOCK creates an encrypted copy. It does not hide or encrypt the original source files in place, and it does not delete them. After creating a vault, verify that you can restore it before deciding what to do with the originals. Ordinary deletion is not guaranteed secure erasure, especially on SSDs, synced folders, snapshots, or backed-up devices.

## What it does

- Create a single encrypted vault from one or more files and folders.
- Restore into a new folder without overwriting existing files.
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
- Restores are written to a newly created directory. On an error, WINDLOCK removes the partial restore directory.

The app cannot protect files that remain outside the vault, defend against malware or a keylogger on an already-compromised PC, prevent screenshots or copies after restoration, or guarantee forensic secure deletion. Use BitLocker/device encryption as an additional layer for the whole Windows device, keep independent backups, and use a unique strong password.

## Build from source

Requirements: Windows 10/11 and the .NET 10 SDK.

```powershell
dotnet build src/WINDLOCK.App/WINDLOCK.App.csproj -c Release
dotnet run --project tests/WINDLOCK.Tests/WINDLOCK.Tests.csproj -c Release
dotnet publish src/WINDLOCK.App/WINDLOCK.App.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -o publish/win-x64
```

The GitHub Actions workflow builds and tests on Windows and publishes a self-contained Windows x64 executable as a workflow artifact.

## Use

1. Launch WINDLOCK.
2. Add files and/or folders.
3. Enter a strong password (at least 12 characters) and confirm it.
4. Choose **Create encrypted vault** and save the `.wlk` file somewhere outside the selected source folders.
5. Use **Verify vault** to authenticate and inspect the vault without restoring it.
6. Use **Restore vault** to write the contents into a new folder.

Keep the password and at least one independent backup of the vault. Do not store your only copy of the password inside the vault it unlocks.

## Format and compatibility

The current format version is 1. The format is intentionally documented in [docs/FORMAT.md](docs/FORMAT.md). Future versions must retain an explicit version check and must never silently downgrade authentication.

## License

MIT. See [LICENSE](LICENSE).
