# WINDLOCK operational guide

## Before placing important data in a vault

1. Use a unique, high-entropy passphrase (prefer several unrelated words or a password-manager generated secret).
2. Store the password separately from the vault. WINDLOCK cannot reset or recover it.
3. Save the vault in a directory protected by appropriate NTFS permissions.
4. Keep at least one independent backup on a separate device or storage system.
5. Run Verify vault after copying, syncing, or backing up a vault.
6. Perform a restore test before treating a vault as your only copy.

## Restoring files

WINDLOCK first authenticates and parses the complete vault without creating restore output. It then reads and authenticates the vault again while writing to a hidden staging directory. The final restored folder is exposed only after the extraction pass succeeds.

Choose a destination whose NTFS permissions are appropriate for the sensitivity of the restored data. Hidden staging is an operational convenience, not an access-control boundary against another process running as the same Windows user. A power loss or forced process termination may leave a staging directory; inspect and remove stale .windlock-staging-* directories only after confirming no WINDLOCK operation is still active.

## Password rotation

Password rotation requires the current password and creates a new vault under a new password. The original remains untouched. After the new vault is created:

1. Verify the new vault with the new password.
2. Keep both versions until a restore test succeeds.
3. Update the independently stored password record.
4. Retire old copies according to your organization's retention and data-remanence policy.

WINDLOCK's password rotation re-encrypts the entire payload. It does not change the original vault password in place.

## Device and account controls

For sensitive data, also enable BitLocker/device encryption, keep Windows and Defender updated, use a standard user account for everyday work, and apply least-privilege NTFS permissions. Use managed endpoint protection and backups according to your organizational policy.

## Data-remanence limits

Deleting the source after making a vault is a separate decision and is not performed by WINDLOCK. Ordinary deletion is not guaranteed secure erasure, especially on SSDs, synced folders, snapshots, journaled filesystems, and backup media. Do not describe Windows file deletion as secure wipe.

## Compatibility

The current documented vault format is version 1. Keep the original application available until all vaults have been migrated and verified after any future format change.


## Experimental TPM workspace

The experimental desktop workspace actions are available from the enterprise/tpm-workspace-foundation draft branch:

1. Install the supported WinFsp Windows driver/runtime separately from its official installer. Restart WINDLOCK after installation. WINDLOCK will not download, run, or install drivers for you.
2. Confirm TPM support using Check TPM readiness.
3. Choose Create TPM workspace and provide a separate recovery passphrase of at least 16 characters. Keep it outside the workspace.
4. Choose Mount workspace (TPM) to unlock on the original device, or Mount workspace (recovery) on a replacement device.
5. After recovery unlock on a replacement device, choose Rebind TPM (recovery) to enroll a new device-bound key. This action verifies both TPM and recovery unlock paths before publishing the replacement key envelope.
6. Use **Lock / unmount workspace** before shutting down, removing storage, or backing up the workspace directory. Only copy the workspace folder while WINDLOCK is fully unmounted and closed; never treat a live mounted workspace folder as a consistent backup.

### Physical smoke-test record

Before relying on the experimental mount for important data, perform these checks on a physical Windows device with the supported TPM provider and WinFsp installed:

- Create a TPM workspace, close and restart WINDLOCK, and mount it again using TPM.
- Create, read, overwrite, append, resize, rename and delete files; test nested directories and a representative large file.
- Lock/unmount and restart Windows, then remount and verify the data.
- Unlock with the recovery passphrase, verify a deliberately incorrect passphrase is rejected, and test TPM rebind on a replacement/test device or Windows profile.
- Confirm both TPM and recovery unlock work after rebind, then lock/unmount and verify the virtual drive is no longer present.
- Record the device architecture, Windows build, TPM readiness result, WinFsp version, artifact SHA-256 and outcomes.

The GitHub-hosted automated workflow does not prove that a physical TPM or WinFsp driver was exercised. Multi-block writes are not yet crash-atomic; keep independent, versioned backups and do not use this experimental workspace as the only copy of important data.

The virtual drive requires the WinFsp driver and a working Microsoft Platform Crypto Provider for TPM unlock. The recovery path does not require the original TPM. Keep the workspace folder and recovery passphrase backed up separately. The experimental mount is currently single-user/current-user scoped; per-file ACL persistence is not implemented. Do not rely on it as the only copy of critical data until physical hardware testing and independent review are complete.
