## Change summary

<!-- What changed and why? -->

## Security impact

- [ ] No change to encryption, vault format, key handling, or restore paths.
- [ ] Vault format change is versioned and documented in docs/FORMAT.md.
- [ ] No passwords, keys, filenames, or file content are written to logs.
- [ ] Error paths fail closed and preserve the original vault.
- [ ] Tests cover malformed input, tampering, truncation, and recovery behavior where relevant.

## Compatibility and validation

- [ ] Existing version-1 vault compatibility is preserved.
- [ ] dotnet build src/WINDLOCK.Core/WINDLOCK.Core.csproj -c Release -warnaserror passes.
- [ ] dotnet run --project tests/WINDLOCK.Tests/WINDLOCK.Tests.csproj -c Release passes.
- [ ] Windows desktop app builds without warnings.
- [ ] Threat model, security test plan, and user documentation were updated as needed.

## Manual test evidence

<!-- Include test platform, architecture, and scenarios. Never attach real user vaults or private files. -->
