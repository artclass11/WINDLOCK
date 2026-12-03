# GitHub repository hardening

The repository includes CODEOWNERS, pull-request CI, CodeQL analysis, and Dependabot. These files do not automatically enforce review or branch restrictions. Repository rules must be enabled in GitHub settings by an administrator.

## Recommended main-branch rules

In Settings → Rules → Rulesets, create an active branch ruleset targeting main and enable:

- Require a pull request before merging.
- Require at least one approval; require CODEOWNERS review.
- Dismiss stale approvals when new commits are pushed.
- Require conversation resolution.
- Require status checks: Windows secure build and tests / build-test-publish and CodeQL security analysis / Analyze C# code.
- Require branches to be up to date before merging.
- Block force pushes and branch deletion.
- Do not allow bypass for routine maintainers; keep emergency bypass limited to repository owners and documented.

For a solo-maintained project, one CODEOWNERS approval is operationally awkward. A practical alternative is required CI + no force-push + PR-based merges, with owner review for security-related changes.

## Release controls

- Publish only from a successful main build or a reviewed release tag.
- Verify the architecture-specific artifact and its SHA-256 manifest.
- Sign the installer and executable with an organization-controlled code-signing certificate before calling a binary an official enterprise release.
- Keep signing keys outside the repository and outside ordinary workflow logs.
- Retain a written release note, supported Windows version list, build commit SHA, and rollback instructions.

**Current limitation:** The available GitHub connection could write repository files and read workflow results, but it could not read or configure branch protection/rulesets. No branch protection or required-review rule is claimed as enabled by this change.
