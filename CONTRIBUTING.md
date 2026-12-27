# Contributing

Start with [Build](README.md#build) and [Testing](README.md#testing) in the README. What the extension is meant to do, and why, is in [PLAN.md](PLAN.md).

The commands here are for Linux and macOS. On Windows, use `.\gradlew` in place of `sh gradlew`.

## Formatting

**CI fails on unformatted code.** Format it before you push:

```sh
sh gradlew spotlessApply   # format everything
sh gradlew spotlessCheck   # verify only
```

Spotless runs the Eclipse formatter with Ghidra's own profile ([config/eclipse](config/eclipse)), so the code reads like the Ghidra API it calls: tabs, 100 columns, `else`/`catch` on a new line. It leaves comments and string literals alone, so wrap those yourself at 100 columns.

To format the same way in your editor, use [GhidraEclipseFormatter.xml](config/eclipse/GhidraEclipseFormatter.xml):

- Eclipse imports it directly
- IntelliJ needs the *Eclipse Code Formatter* plugin
- VS Code takes it in `java.format.settings.url`

## Conventions

The formatter can't enforce these, but the code follows them:

- Tool groups and helpers are `final` classes with static methods. Use records for data, and keep things package-private unless another package needs them.
- Errors the client sees are `ToolException`s that say what to do next, such as which argument or setting to change.
- Modify programs only through `Writes`, so each edit is one `MCP: …` undo step and rolls back on failure.
- Never block the Swing thread, check `monitor.checkCancelled()` in long loops, and restore the interrupt flag after catching `InterruptedException`.
- Use `toLowerCase(Locale.ROOT)`, never the version without arguments.
- Log through `Msg` or log4j, never `System.out`.
- Don't use `var`, and don't swallow an exception without a comment saying why.
- MCP tool and argument names are `snake_case`.
- Javadoc public types and say *why* in comments, especially around Ghidra workarounds.
- Every client gets the tool list in every session, so keep descriptions short. `ToolCatalogTest` fails when the list gets too long.

## Tests in more detail

Unit tests (`*Test`) need no program. Integration tests (`*IT`) run a real headless Ghidra, go through the tool interface (JSON in, JSON out), and are skipped when their fixture isn't built.

The two kinds of fixtures cover different things:

- **MSVC + PDB** (`build-msvc.bat`) builds v1 and v2 for x64, and v1 for x86. Most integration tests use it.
- **ELF + DWARF** (`build-dwarf.sh`) builds v1 and v2, and an i386 v1 when the toolchain can. The DWARF, pipeline, and cross-architecture tests use it.

To read what the tools return for the fixtures, run `sh gradlew test -Pdump`. The output is written to `build/it-ghidra/`.

The smoke test installs a built zip into a throwaway Ghidra, then checks the MCP connection and program discovery over HTTP:

```sh
bash ci/smoke-test.sh <ghidra-dir> <zip> <fixture-v1>
```

Add a second fixture at the end to check version tracking. For the MSVC fixtures, set `SMOKE_DEBUG=pdb`.

## CI

- [ci.yml](.github/workflows/ci.yml) runs on pushes to `main` and on pull requests, with read-only permissions. It builds, tests, and smoke-tests on Ubuntu for each supported Ghidra, and on Windows with the MSVC fixtures.
- [release.yml](.github/workflows/release.yml) runs on `v*` tags or by hand. It reruns all of CI, then publishes exactly the zips that passed.
- [ghidra-watch.yml](.github/workflows/ghidra-watch.yml) checks each week for a newer Ghidra and opens an issue, since the extension has to match it exactly.

## Releasing

Releases are [immutable](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases). **Once a release is published, its files can't change and its tag can never be used again.** This needs **Settings → General → Releases → Enable release immutability**, once per repository.

1. Set `extVersion` in `gradle.properties`, for example to `0.1.1`, and push the commit.
2. Open **Actions → release** and use **Run workflow** on that branch. Once CI passes, it creates the tag `v0.1.1` on that commit and publishes the release.

Anyone can verify a download:

```sh
gh release verify-asset v0.1.1 BangerGhidraMCP-0.1.1-ghidra_12.2.zip
```
