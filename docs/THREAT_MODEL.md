# WINDLOCK threat model

## Product security objective

Protect the confidentiality and integrity of files after they have been serialized into a WINDLOCK vault. A valid password is required to authenticate and decrypt vault content. Vault paths and filenames are inside the encrypted payload rather than the plaintext header.

## Assets

- File contents and metadata serialized into the vault.
- Vault password and derived encryption key material while an operation is running.
- Original vault integrity during verify, restore, and password rotation.
- Restored plaintext while it is being written to the user's selected destination.

## Trust boundaries and controls

| Boundary | Control |
|---|---|
| Password to encryption key | PBKDF2-HMAC-SHA-256, per-vault random salt, fixed documented iteration count |
| Plaintext to vault | AES-256-GCM, independent authenticated chunks, sequence-bound nonces and authenticated terminal record |
| Vault input to restore paths | Strict UTF-8, relative-path validation, traversal/device-name/alternate-stream/invalid-character rejection, entry and size limits |
| Untrusted/corrupt vault to disk | Entire vault is authenticated and parsed before a staging directory is created; extraction is performed a second time |
| Password rotation | Re-encrypts into a distinct output file, authenticates the completed temporary vault before publication, and never overwrites the original vault |
| Vault publication | Completed temporary vault is reopened and fully authenticated before it is moved to the final path |
| Temporary files | Temporary vaults contain encrypted data only and are best-effort deleted on failure |
| Application privacy | No product telemetry, account, cloud upload, or network requirement in the app |

## Assumptions

- The Windows operating system, current user session, filesystem, and .NET runtime are not already compromised.
- Users obtain the application from the official repository/release channel and verify its provenance.
- Users choose a high-entropy unique password, protect it independently, and maintain separate backups.
- The destination filesystem behaves according to Windows file and directory semantics.

## Out of scope

WINDLOCK does not protect plaintext originals before vault creation or after restore. It is not a secure-erasure tool. It cannot defend against keyloggers, memory scraping by an administrator/kernel attacker, malware running as the same user, malicious filesystem filter drivers, a compromised OS, physical coercion, screen capture, or copying after files are restored. A hidden staging directory is not a security boundary against another process running as the same user.

The experimental draft branch includes a WinFsp-mounted encrypted workspace, but this remains a single-user workspace prototype. WINDLOCK is not a DLP agent, endpoint security platform, multi-user enterprise key-management service, or identity-provider integration.

## Known engineering risks

- .NET strings and runtime copies of passwords cannot be reliably zeroed. Byte buffers and derived-key arrays are zeroed where practical.
- Managed path checks do not fully eliminate all filesystem time-of-check/time-of-use races against a hostile process able to modify directories concurrently. The product must not be used as a defense against a local administrator or same-user attacker controlling the restore destination.
- File and directory ACLs are inherited from the selected destination. Users should choose a destination with appropriate Windows permissions and BitLocker/device encryption.
- Vault format version 1 binds the header into every chunk's authenticated data. Password rotation therefore re-encrypts the complete vault rather than simply changing a key wrapper.
- The mounted workspace stores per-file keys in wrapped form and clears open per-file keys during unmount, but no independent cryptographic review or penetration test has been completed.
- The WinFsp adapter disables persistent ACLs and denies SetSecurity. It currently relies on a current-user security descriptor and does not implement Windows per-file ACL/owner semantics.
- Workspace block replacement is atomic per block; a multi-block write is not yet a single crash-atomic transaction. Journaled recovery and forced process termination testing are still required.
- The mounted branch has not yet been tested on physical TPM hardware or a machine with the separately installed WinFsp driver.

## Deployment guidance

Use a supported, patched Windows 10/11 device; enable BitLocker/device encryption; use a dedicated standard user account; protect the vault directory with NTFS ACLs; keep a separate backup; and test restore regularly. Do not store the only copy of a password or recovery information inside the vault.
