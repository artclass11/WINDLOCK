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

## Encrypted workspace backing store

The draft branch includes a local workspace store with:
- AES-256-GCM encrypted manifest for paths, directory metadata, timestamps and per-file key envelopes.
- Independent random per-file keys wrapped with the workspace key.
- 64-KiB authenticated block records. AAD binds each block to workspace ID, file ID, format version and block index.
- Same-volume temp write, flush-to-disk, and replacement for each modified block.
- Zero-filled encrypted blocks for sparse writes and extensions; missing expected blocks fail as corruption rather than reading as zeros.
- 100,000-entry and 1-TiB per-file/workspace safety limits.
- Explicit file-handle key clearing, including tracked open file descriptors during unmount.

The manifest reveals no plaintext names. Object IDs and block counts still reveal some coarse storage structure (for example approximate workspace size).

## Mounted filesystem integration

The draft branch includes a WinFsp .NET adapter (winfsp.net) and a mount lifecycle wrapper. It maps WinFsp file operations onto the authenticated workspace store. The WinFsp installer provides the signed driver and runtime files and must be installed separately on the target PC. WINDLOCK never downloads or silently installs a driver. The mount uses an explicit current-user security descriptor; persistent per-file ACL storage is not implemented and SetSecurity is denied rather than pretending ACL updates are stored.

WinFsp is open source and documents GPLv3 with a special exception for Free/Libre and Open Source Software. Review the exact package and redistribution license before bundling its managed assembly or installer in an official WINDLOCK distribution. The mounted filesystem and encrypted backing store still require physical Windows/TPM/WinFsp integration testing for crash consistency, rename/delete, concurrent handles, memory pressure, forced process termination, shutdown and OS-level security semantics.

## Device migration

WorkspaceProvisioner.RebindTpmFromRecoveryPassword authenticates the recovery passphrase, checks whether the existing TPM binding already works, and otherwise creates a new per-workspace TPM key on the current Windows device. It verifies both TPM and recovery unlock paths before atomically replacing the envelope. If the operation fails before publication, it removes the newly enrolled TPM key where possible; the recovery envelope remains the independent recovery route.

## Current implementation boundary

The experimental branch includes TPM key protection, recovery wrapping, encrypted block storage, a WinFsp mount adapter, and desktop create/mount/recovery/rebind/lock controls. This does not mean the feature is already independently audited or production certified. The WinFsp driver must be installed separately, and real TPM plus WinFsp hardware smoke tests remain required before merging the draft PR.
