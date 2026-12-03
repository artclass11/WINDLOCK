# WINDLOCK — Windows File Vault

A local, offline Windows application for password-protected file and folder vaults.

<p align="center">
<a href="https://github.com/artclass11/WINDLOCK/archive/refs/heads/main.zip"><img alt="Download Source ZIP" src="https://img.shields.io/badge/Download-Source%20ZIP-1F6FEB?style=for-the-badge"></a>
<a href="https://github.com/artclass11/WINDLOCK/releases/download/continuous/WINDLOCK.exe"><img alt="Download Windows x64" src="https://img.shields.io/badge/Download-Windows%20x64-1F6FEB?style=for-the-badge"></a>
<a href="https://github.com/artclass11/WINDLOCK/releases/download/continuous/WINDLOCK-ARM64.exe"><img alt="Download Windows ARM64" src="https://img.shields.io/badge/Download-Windows%20ARM64-1F6FEB?style=for-the-badge"></a>
<a href="https://github.com/artclass11/WINDLOCK/releases/download/continuous/SHA256SUMS.txt"><img alt="Verify SHA-256 Checksums" src="https://img.shields.io/badge/Verify-SHA-256%20Checksums-4B5563?style=for-the-badge"></a>
<a href="https://artclass11.github.io/WINDLOCK/"><img alt="Open Download Page" src="https://img.shields.io/badge/Open-Download%20Page-0F766E?style=for-the-badge"></a>
<a href="https://www.instagram.com/amormagics/"><img alt="Contact Instagram" src="https://img.shields.io/badge/Contact-Instagram-C13584?style=for-the-badge"></a>
</p>

**Status:** Downloadable Windows x64 and ARM64 builds are available. The executables are currently unsigned; verify the SHA-256 checksum and keep a separate backup.

The source ZIP contains project files, not a prebuilt installer. Platform download buttons point directly to the release assets listed above.

**Interested in acquiring, licensing or partnering on this project?** [Contact @amormagics on Instagram](https://www.instagram.com/amormagics/).

## Project documentation

<details>
<summary>Open full setup instructions, technical documentation and project details</summary>

# WINDLOCK

<div align="center">

**Private files. Locked locally.**

Create password-protected file and folder vaults on Windows.

[![Download WINDLOCK for Windows x64](https://img.shields.io/badge/Download-Windows%20x64-1F6FEB?style=for-the-badge)](https://github.com/artclass11/WINDLOCK/releases/download/continuous/WINDLOCK.exe)

**[Windows ARM64](https://github.com/artclass11/WINDLOCK/releases/download/continuous/WINDLOCK-ARM64.exe)** · [All releases](https://github.com/artclass11/WINDLOCK/releases)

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


</details>
