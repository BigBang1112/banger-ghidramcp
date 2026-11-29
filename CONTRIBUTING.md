# Contributing

Start with [Build](README.md#build) and [Testing](README.md#testing) in the README.

## Formatting

Formatting is automatic, so it never comes up in review. CI fails on unformatted code.

```sh
gradlew spotlessApply   # format everything
gradlew spotlessCheck   # verify only
```

Spotless runs the Eclipse formatter with **Ghidra's own profile** ([config/eclipse](config/eclipse)), so the code reads like the Ghidra API it calls: tabs, 100 columns, `else`/`catch` on a new line. It leaves comments and string literals alone, so wrap those yourself at 100 columns.

To format the same way in your editor, point it at [GhidraEclipseFormatter.xml](config/eclipse/GhidraEclipseFormatter.xml): Eclipse imports it directly, IntelliJ through the *Eclipse Code Formatter* plugin, and VS Code through `java.format.settings.url`.

## Conventions

The formatter can't enforce these, but the code follows them:

- Tool groups and helpers are `final` classes with static methods. Use records for data, and keep visibility package-private unless another package needs it.
- Errors the client sees are `ToolException`s that say what to do next (which argument, which setting), not "invalid input".
- Modify programs only through `Writes`, so each edit is one `MCP: …` undo step and rolls back on failure.
- Never block the Swing thread, check `monitor.checkCancelled()` in long loops, and restore the interrupt flag after catching `InterruptedException`.
- Use `toLowerCase(Locale.ROOT)`, never the no-argument form, and log through `Msg` or log4j, not `System.out`.
- Don't use `var`, and don't swallow an exception without a comment saying why.
- MCP tool and argument names are `snake_case`.
- Javadoc public types and say *why* in comments, especially around Ghidra workarounds.
- Unit tests (`*Test`) need no program. Integration tests (`*IT`) run a real headless Ghidra, go through the tool interface (JSON in, JSON out), and skip when their fixture isn't built.

## Tests in more detail

The two fixture flavors cover different things:

- **MSVC + PDB** (`build-msvc.bat`) builds v1 and v2 for x64 plus v1 for x86, and every integration test uses it.
- **ELF + DWARF** (`build-dwarf.sh`) builds v1 and v2 plus an i386 v1 when the toolchain can. The DWARF, pipeline and cross-architecture tests use it.

`gradlew test -Pdump` writes tool output to `build/it-ghidra/`. `ci/smoke-test.sh <ghidra-dir> <zip> <v1> <v2>` installs a built zip into a throwaway Ghidra and drives it over HTTP.

## CI

- [ci.yml](.github/workflows/ci.yml) runs on pushes to `main` and on pull requests, with read-only permissions. It builds, tests and smoke-tests on Ubuntu for each supported Ghidra, and on Windows with the MSVC fixtures.
- [release.yml](.github/workflows/release.yml) runs on `v*` tags. It reruns all of CI, then publishes exactly the zips that passed.
- [ghidra-watch.yml](.github/workflows/ghidra-watch.yml) opens an issue each week when a newer Ghidra is out, since extensions must match it exactly.

## Releasing

Releases are [immutable](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases): once published, assets can't change and the tag can never be reused. So first turn on **Settings → General → Releases → Enable release immutability** (once per repository).

1. Set `extVersion` in `gradle.properties`, for example `0.1.0`.
2. Commit and push the tag `v0.1.0`. **It must match `extVersion`**: a wrong immutable tag can't be fixed.

The workflow publishes one release with `SHA256SUMS`, then verifies that it came out immutable. If it didn't (the setting was off), it turns the release back into a draft and fails. Turn the setting on and re-run.

Anyone can verify a download with `gh release verify-asset v0.1.0 BangerGhidraMCP-0.1.0-ghidra_12.2.zip`.
