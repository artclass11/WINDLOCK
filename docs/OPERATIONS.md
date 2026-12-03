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
