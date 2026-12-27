---
name: changes-writing
description: Write commit messages, pull request titles and descriptions, changelogs, GitHub release notes, and NuGet PackageReleaseNotes. Use when committing, opening or updating a PR, or preparing notes for a release.
---

# Writing about changes

## Release notes

Describe what changed for the user of the project. Read the whole diff since the last release, not only the commit titles.

- One bullet per change, starting with `Added`, `Fixed`, `Updated`, `Changed`, `Renamed`, `Deprecated`, or `Removed`. No period at the end.
- Name the affected API, command, or setting in backticks and say the practical effect.
- Big additions first, then changes, then fixes.
- Explain in a nested bullet when one line isn't enough.
- Skip refactoring, tests, and CI unless users notice them.
- A tiny release can have two bullets. Don't pad it.

```md
- **Renamed `My.Xml` to `My.Server`**. Update package references and namespaces
- Added `GetRecordsAsync` to read records of multiple accounts at once
- Added `Retries` to the config (default: `10`)
  - The app stops with an error when all of them fail
- Fixed memory spikes when opening a file with an incorrect key
- Updated to .NET 11
```

| Instead of | Write |
| --- | --- |
| Various bug fixes and improvements | Fixed the unsaved filter after a restart |
| Refactored the token handling logic | Fixed sign-in failing when the token expires during a request |

With several packages, give each one a `### My.Package 1.2.0` heading. Link issues and credit contributors, like "(by Name)".

In a project file, keep `PackageReleaseNotes` bullets at column zero and escape `<`, `>`, and `&`. Check the result with `dotnet msbuild -getProperty:PackageReleaseNotes`.

```xml
<PackageReleaseNotes>
- Added `ExampleClient`
- Fixed parsing of `&lt;value&gt;` responses
</PackageReleaseNotes>
```

## Commits

Short imperative title, capitalized, no period, no `feat:` prefix. One change per commit. Add a body only when the reason isn't obvious.

```text
Add folder cleanup
Fix failed token refresh to use saved credentials
Split scripting into worker project
Update deps
```

Write `Fix default port in readme` instead of `Update README.md` or `Fixes`.

No agent attribution in commits or pull requests, such as `Co-Authored-By: Claude` or "Generated with Claude Code", even when your tool adds it by default. Keep `Co-Authored-By` for people.

## Pull requests

Title a feature PR like a commit (`Add MCP server`), and a release PR with its version (`2.10.0`). The description of a release PR is its release notes. For other PRs, say what changes for the user, why, and how it was tested, in a few lines.
