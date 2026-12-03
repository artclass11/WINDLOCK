# TPM-backed workspace key envelope

This document describes the groundwork for a future mounted encrypted workspace. It does not imply that a mounted drive is already implemented.

## Architecture

- A workspace uses a random 256-bit data-encryption key (DEK), not a password-derived file key.
- The DEK is wrapped by a per-workspace 2048-bit RSA key stored in the Windows Microsoft Platform Crypto Provider (TPM KSP).
- The TPM private key is created with export disabled and is used with RSA-OAEP-SHA-256.
- The same DEK is also wrapped by an independent recovery passphrase using PBKDF2-HMAC-SHA-256 (1,200,000 iterations) and AES-256-GCM. This enables recovery on another machine after the user has the recovery password and workspace data.
- The JSON envelope stores only wrapped key bytes, salts/nonces, algorithm identifiers, version and a random workspace identifier. Filenames and file contents must remain in encrypted workspace metadata/blob storage.

## Device binding and recovery

The TPM binding is specific to the TPM-backed key store on the creating Windows device/profile. Moving the encrypted workspace data alone does not move the TPM private key. Use the independent recovery passphrase to unlock on a replacement device and create a new TPM binding there.

Recovery passwords must be at least 16 characters, should be unique, and must be held separately from the encrypted workspace. Losing both TPM access and recovery password makes the workspace unrecoverable.

The TPM key is a key-wrapping key, not the workspace data key. The 256-bit DEK exists in application memory while the workspace is unlocked. Lock/unmount must flush changes, reject new requests, release file handles, zero cached plaintext/DEK buffers, then complete unmount.

## Operational requirements

- Windows with a working TPM 2.0 and Microsoft's Platform Crypto Provider.
- TpmKeyProtector.TryProbe must succeed before offering TPM enrollment.
- Keep a tested recovery process. Do not silently fall back to software keys if the TPM is unavailable.
- Never delete the old TPM binding until the new recovery/TPM envelope has been validated.
- A TPM key deletion does not erase existing workspace backups or plaintext copies.

## Mounted filesystem integration

The next layer uses WinFsp's .NET binding (winfsp.net) for a Windows user-mode filesystem. The WinFsp installer provides the signed driver and runtime files; it must be installed separately on the target PC. The application must check the installed version and architecture before mounting, must never download or silently install a driver, and must unmount/flush on lock/shutdown.

WinFsp is open source and documents GPLv3 with a special exception for Free/Libre and Open Source Software. Check the precise package and redistribution license before bundling its managed assembly or installer in an official WINDLOCK distribution. The mounted filesystem and encrypted backing store must be separately tested for Windows semantics, crash consistency, ACLs, rename/delete, concurrent handles, memory pressure, and forced process termination.

## Current implementation boundary

This branch adds TPM-backed wrapping and recovery-envelope primitives with regression tests for the password-recovery path. The Windows application also exposes a manual TPM readiness self-test. It does not yet expose a mount command, a writable virtual drive, an installer, or a TPM-only unlock UI.
