# WINDLOCK

<div align="center">

**Private files. Locked locally.**

Create password-protected file and folder vaults on Windows.

[![Download WINDLOCK for Windows x64](https://img.shields.io/badge/Download-Windows%20x64-1F6FEB?style=for-the-badge)](https://github.com/artclass11/WINDLOCK/releases/download/continuous/WINDLOCK.exe)

**[Windows ARM64](https://github.com/artclass11/WINDLOCK/releases/download/continuous/WINDLOCK-ARM64.exe)** · [Download page](https://artclass11.github.io/WINDLOCK/) · [All releases](https://github.com/artclass11/WINDLOCK/releases)

</div>

---

WINDLOCK is a free, open-source Windows app for creating local, password-protected `.wlk` vaults. It works offline and has no account, cloud upload, subscription or telemetry.

### Use it

1. Download and open `WINDLOCK.exe`.
2. Select the files or folders you want to protect.
3. Create a vault with a strong password.
4. Verify the vault and keep a separate backup.

### Security

- AES-256-GCM authenticated encryption.
- PBKDF2-HMAC-SHA-256 password derivation.
- Filenames and folder structure are encrypted.
- The complete vault is authenticated before restore output is published.

**Important:** WINDLOCK creates an encrypted copy. It does not encrypt files in place or delete the originals. Your password cannot be recovered if lost. Keep an independent backup. The Windows executable is currently unsigned, so Windows may display an unknown-publisher warning. Verify the published SHA-256 checksum before opening it.

[Source code](https://github.com/artclass11/WINDLOCK) · [Security notes](docs/THREAT_MODEL.md) · [License: MIT](LICENSE)
