# Contributing

See [Build from source](README.md#build-from-source) for the toolchain and the test fixtures.

## Formatting

Formatting is automatic, so it never has to come up in review.

```
gradlew spotlessApply   # format everything
gradlew spotlessCheck   # verify only (CI runs this; it is also part of gradlew check)
```

[Spotless](https://github.com/diffplug/spotless) runs the Eclipse JDT formatter with **Ghidra's own profile**, so this code reads like the Ghidra API it calls:

- Tabs for indentation (shown 4 wide), lines up to 100 columns.
- Wrapped lines continue two tabs in. Binary operators such as `+` and `&&` end the line; they don't start the next one.
- `else`, `catch` and `finally` go on a new line after the closing `}`.
- Imports: static first, then `java`, `javax`, `org`, `com`, then everything else, each group sorted. No wildcards and no unused imports.

The profile is [config/eclipse/GhidraEclipseFormatter.xml](config/eclipse/GhidraEclipseFormatter.xml), copied unchanged from Ghidra 12.2's `support/eclipse`. It is a copy because the profile changes between Ghidra releases, and CI builds against two of them. The few local deviations are in [banger-overrides.properties](config/eclipse/banger-overrides.properties). Today that is only one: text blocks keep the indentation you give them.

The profile leaves comments alone. Wrap comments and Javadoc yourself at 100 columns. Long string literals are never split for you either: break them with `+`.

**IDE setup.** Eclipse: import the profile under *Java → Code Style → Formatter*. IntelliJ: install *Eclipse Code Formatter* (or *Adapter for Eclipse Code Formatter*) and point it at the same file. VS Code (Java extension): set `"java.format.settings.url": "config/eclipse/GhidraEclipseFormatter.xml"`. [.editorconfig](.editorconfig) covers the basics in any editor. Whatever your editor does, `spotlessApply` has the final say.

## Coding conventions

The formatter can't enforce these. They come from Ghidra's conventions and from *Effective Java* (Bloch, 3rd ed.), and the code mostly follows them already. Keep it that way.

### Structure

- **Small, final, stateless classes.** Tool groups and helpers are `public final class X` with a private constructor and static methods. Prefer composition to inheritance, and make a class extensible only when Ghidra requires it (plugins, correlator factories).
- **Use records for data.** Use a `record` for an immutable value with several fields (`ToolDef`, `ToolDef.Hints`), not a class with getters, and validate in the compact constructor.
- **Keep visibility minimal.** Package-private by default; `public` only for what another package uses.
- **Prefer immutable collections.** Return `List.of(...)` or `.toList()` when callers must not modify the result. Use `LinkedHashMap` for JSON output so the field order is stable.
- **Use modern Java where it reads better.** Switch expressions (`case X ->`), text blocks for long prose, pattern matching for `instanceof`. Don't use `var` here: the Ghidra types are long, but naming them helps the reader.

### Errors

- **Tell the caller what to do.** Throw `ToolException` with a message the MCP client can act on, such as which argument was wrong or which setting to change. Don't just say "invalid input". It reaches the model as a tool error, not a stack trace.
- **Don't swallow exceptions silently.** When you really do mean to ignore one (cleanup, best-effort close), say so in a comment in the empty `catch`.
- **Restore the interrupt flag.** After catching `InterruptedException`, call `Thread.currentThread().interrupt()` before throwing or returning.
- **Catch narrowly** when you can. A broad `catch (Exception e)` belongs at boundaries: the tool dispatcher, background jobs, and cleanup.

### Ghidra specifics

- **Modify programs only through `Writes`.** It opens a transaction labelled `MCP: <label>`, so each edit is one undo step the user can see, and it rolls back on failure.
- **Respect the task monitor.** Long loops over functions, symbols or matches should check `monitor.checkCancelled()`.
- **Don't block the Swing thread.** UI access goes through `Swing.runNow` / `Swing.runLater`; analysis and decompilation never run on the EDT.
- **Use Ghidra's logging,** not `System.out` / `printStackTrace` (`Msg` or log4j). `ghidra_scripts` may `println`.
- **Be locale-safe.** `toLowerCase(Locale.ROOT)` and `toUpperCase(Locale.ROOT)`, never the no-argument forms: Ghidra's launcher forces `en_US`, but a JVM started some other way may not, and in Turkish `"fixed".toUpperCase()` is `FİXED`.

### Comments and naming

- **Javadoc every public type** and every non-obvious public method. Say *why* and what the contract is; skip what the signature already says. A one-line `/** ... */` is fine.
- **Make comments explain decisions,** especially workarounds for Ghidra behavior. See the comments in `build.gradle` for the tone: what happens, and why it has to be this way.
- **Names:** `UpperCamelCase` types, `lowerCamelCase` members, `UPPER_SNAKE_CASE` constants. MCP tool and argument names are `snake_case` because that is what clients see.

### Tests

- **Unit tests** (`*Test`) don't need a program. **Integration tests** (`*IT`) run a real headless Ghidra against the fixtures and must skip, not fail, when their fixture isn't built.
- **Test behavior through the tool interface** (JSON in, JSON out) instead of private helpers, so refactoring doesn't break the tests.
