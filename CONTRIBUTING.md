# Contributing

## Development

- Target Windows 10/11 and .NET 10.
- Keep the application local-first. Do not add telemetry, analytics, account requirements, or cloud upload without an explicit product and privacy review.
- Do not add third-party dependencies without documenting the reason, license, maintenance status, and supply-chain impact.
- Never log passwords, keys, file contents, or plaintext paths.
- Preserve compatibility for existing vault versions. New formats require explicit versioning, format documentation, and tests for old-vault reading.
- Fail closed on malformed data, authentication errors, unsupported format versions, path validation failures, and incomplete writes.
- Do not overwrite a user's existing vault or restored files.
- Keep tests deterministic and use generated synthetic data only.

## Validation before a pull request

~~~powershell
dotnet build src/WINDLOCK.Core/WINDLOCK.Core.csproj -c Release -warnaserror
dotnet run --project tests/WINDLOCK.Tests/WINDLOCK.Tests.csproj -c Release
dotnet build src/WINDLOCK.App/WINDLOCK.App.csproj -c Release -warnaserror
~~~

A change to the vault format must update `docs/FORMAT.md`, add backward-compatibility tests, and include a security rationale in the pull request description.

## Security issues

Do not file publicly disclosed vulnerabilities with real vaults, passwords, or private data. Follow [SECURITY.md](SECURITY.md).
