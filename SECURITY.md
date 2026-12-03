# Security policy

WINDLOCK handles sensitive local files. Please do not publish vault contents, passwords, private keys, or other sensitive data in an issue.

## Reporting a vulnerability

Report suspected security defects privately through GitHub's **Report a vulnerability** feature for this repository, where available. Include the affected version/commit, Windows version, reproduction steps, and impact. Avoid attaching real personal data; use synthetic test files.

## Security boundaries

WINDLOCK protects data after it has been placed into an encrypted vault. It does not encrypt source files in place, securely erase originals, protect a compromised Windows session, defend against keyloggers, or stop a person who can access files after they are restored. Password loss is unrecoverable. Users should keep independent backups and use Windows device encryption as an additional layer.
