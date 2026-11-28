# BangerGhidraMCP

An MCP server that runs **inside Ghidra**, so AI assistants such as Claude Code can work with the programs in your project. It is built for binaries with symbols (PDB/DWARF) and for high-quality version tracking between builds.

- Installs in one step: one zip, no Python bridge, no separate process.
- Speaks both MCP protocol generations (2025-11-25 and earlier, and the stateless 2026-07-28 revision) on one URL.
- Listens on `127.0.0.1` only and rejects browser origins and foreign `Host` headers.

> Status: milestones M0–M7 done (read tools, edits, UI context, manual and automatic version tracking, patch-diff and quality reports, CI, version tracking between 64-bit and 32-bit builds). Not yet released. See [PLAN.md](PLAN.md) for the roadmap.

## Requirements

- Ghidra **12.2** (JDK 25) or **12.1.x** (JDK 21)
- The zip built for exactly your Ghidra version. Ghidra only loads extensions built for its own version. To use another patch release, build one yourself; see [Build from source](#build-from-source).

## Install

1. Download `BangerGhidraMCP-<version>-ghidra_<your Ghidra version>.zip` from Releases.
2. In Ghidra, open **File → Install Extensions**, click **+**, choose the zip, and restart Ghidra.
3. Open a program in **CodeBrowser**. When Ghidra says it found new plugins, tick **BangerMCP**.
4. The status bar shows `BangerMCP: listening on http://127.0.0.1:8790/mcp`.

## Connect a client

Claude Code:

```
claude mcp add --transport http banger-ghidra http://127.0.0.1:8790/mcp
```

For other clients, **Tools → BangerMCP → Copy MCP Client JSON** copies an entry like this:

```json
{ "mcpServers": { "banger-ghidra": { "type": "http", "url": "http://127.0.0.1:8790/mcp" } } }
```

## Configuration

Settings live under **Edit → Tool Options → BangerMCP**. They're stored application-wide, so every tool and session shares them.

| Setting | Default | Notes |
|---|---|---|
| Port | `8790` | The `BANGER_MCP_PORT` environment variable overrides it. Changing it restarts the server. |
| Start Automatically | on | Off means you start the server from the BangerMCP window. |
| Allow Write Operations | on | Rename, comments, signatures, types. Takes effect on the next call. |
| Allow Destructive Operations | off | Operations that overwrite information, such as `set_data_type` with `force`. |
| Require Bearer Token | off | Clients must send `Authorization: Bearer <token>`. A token is generated, and the copy-command buttons include it. |

## Headless

```
analyzeHeadless <projectDir> <projectName> -process <program> -noanalysis -readOnly ^
    -postScript BangerMcpServe.java port=8790
```

The script serves until you press Ctrl+C. Optional arguments:
- `seconds=N` stops after N seconds.
- `writes=false` turns off edits.
- `destructive=true` allows destructive operations.
- `token=<secret>` requires a bearer token.

Without `-readOnly`, edits are kept only if you call `save_program`. The `shutdown` tool stops a headless server cleanly.

## Tools

Every tool that takes `target` accepts a symbol name (`main`, `ns::Class::method`, or a mangled name like `?scale@fixture@@YANN@Z`) or an address (`0x140001000`). `program` is a project path from `list_programs` and defaults to the active program. Lists are paged with `limit` and `cursor`.

| Group | Tool | Purpose |
|---|---|---|
| Project | `ping` | Checks the server is reachable; returns versions and the project name |
| | `list_programs` | Programs in the project: path, open state, language, compiler, format |
| | `program_info` | Format, language, image base, hashes, memory blocks, PDB/DWARF state |
| | `open_program` | Opens a project file for use by the other tools |
| | `symbol_coverage` | How well symbolized a program is: names by source, signatures, line info, and a verdict |
| Symbols | `search_symbols` | Searches functions, labels, mangled names, classes and namespaces |
| | `get_symbol` | Every symbol, function and data item at one location |
| | `list_namespaces` | Namespaces and classes with member counts, or the members of one |
| Functions | `list_functions` | Filter by name, namespace, size or default names |
| | `get_function` | Signature, parameters, locals, thunk target, source file:line, callers and callees |
| | `decompile` | C output, cached, paged, optionally with per-line addresses |
| | `disassemble` | Listing with labels, comments and resolved reference names |
| | `xrefs` | References to and from a function, data item or address |
| | `call_graph` | Callers and/or callees to a depth |
| | `source_lines` | Address ↔ `file:line` both ways, from DWARF/PDB line tables |
| Data | `search_types` / `get_type` | Data types as C-like definitions with field offsets |
| | `search_strings` | Defined strings with the functions that reference them |
| Context | `current_location` | What the user is looking at: address, function, decompiler token, selection |
| | `goto` | Moves the user's listing and decompiler view to a target |
| Edits | `rename` | Functions, labels, globals, namespaces and classes; `ns::name` moves into a namespace |
| | `set_comment` | Plate, EOL, pre, post or repeatable comments |
| | `set_signature` | Applies a C prototype: parameter names, types, return type, calling convention |
| | `set_variable` | Renames or retypes a decompiler local or parameter (`uVar1` → `checksum`) |
| | `set_data_type` | Applies a type at an address (`force` clears conflicts; destructive) |
| | `define_types` | Adds structs, unions, enums and typedefs from C declarations |
| | `batch_annotate` | Several edits as one all-or-nothing undo step |
| | `undo` | Undoes the last edit, but only if MCP made it |
| | `save_program` | Saves a program, needed when it isn't open in a Ghidra window |

Every edit runs in its own transaction labelled `MCP: …`, so it shows up as one step in Ghidra's undo history.

### Version tracking

Version tracking matches an older, annotated build (the *source*) against a newer one (the *destination*) and carries your names, comments and types over to the new build. Sessions are ordinary project files, so you can open the same session in Ghidra's Version Tracking tool and watch matches appear.

| Tool | Purpose |
|---|---|
| `vt_create_session` / `vt_list_sessions` / `vt_session_info` | Manage sessions (`vt_session_info` opens one from the project) |
| `vt_list_correlators` | All of Ghidra's matchers (symbol name, exact bytes/instructions/mnemonics, data, references, duplicates, similar names, BSim) with their options |
| `vt_run_correlator` | Runs one as a background job; skips already-accepted functions by default |
| `vt_matches` | Matches with scores; filter by status, type, correlator, score, name |
| `vt_match_detail` | Decompiler diff of both sides (a pure rename counts as identical), every correlator's score, competing matches, markup items |
| `vt_set_status` | `accept`, `reject` or `clear` by match id or filter. Accepting an id no correlator proposed creates a manual match. Clearing by filter is destructive. |
| `vt_apply_markup` | Transfers names, signatures, comments, labels and data types; by default it keeps real names already in the destination |
| `vt_save_session` | Saves the session and the destination program |
| `job_status` / `job_cancel` | Background jobs (`wait_seconds` avoids polling; without `job_id`, lists jobs) |

**Automatic, symbols-first** (recommended for builds with PDB or DWARF):

| Tool | Purpose |
|---|---|
| `vt_preflight` | Both analyzed? Destination writable? How well is each side symbolized? Different architectures (picks the cross-arch profile)? |
| `vt_run_pipeline` | One call. Creates the session if you pass `source` and `destination`, then runs the steps below. |
| `vt_diff_report` | Patch diff as Markdown or JSON (details below) |
| `vt_quality_report` | How trustworthy is non-name evidence here? Replays exact bytes, instructions, mnemonics and data blind, and scores them against the names by size; also audits a session's accepted matches against the names |
| `vt_port_types` | Copies structs, unions, typedefs and enums to the destination, re-laid out for its pointer size (see below) |
| `vt_unmatched` | Functions with no accepted match, each with ranked candidates and reasons (correlator proposals, call-graph position, similar names, size) |

The steps `vt_run_pipeline` runs, in order:
1. Exact mangled names.
2. Normalized symbol names, ignoring per-build lambda and anonymous-namespace hashes and scope or clone ordinals.
3. Exact bytes, instructions and mnemonics.
4. Vtable slots (vtables paired by RTTI class name, slot *i* to slot *i*) and functions referencing the same rare strings.
5. Exact data.
6. References.
7. Implied matches.
8. BSim similarity proposals. These are never auto-accepted; they show up as reasons in `vt_unmatched` and count as evidence in conflict resolution.
9. Conflict resolution.

Byte and reference matches are only accepted when the names don't contradict them, or when the pair clearly looks like a rename. Everything else is left for you to review.

`vt_diff_report` labels every matched function:
- **identical**: same bytes;
- **relocated_only**: only addresses moved;
- **codegen_only**: same decompiled logic;
- **changed**: ranked by size of change, with calls and strings added or removed and signature changes.

It also lists functions that exist in only one build, and renamed functions.

The four custom correlators (*BangerMCP: Exact Mangled Name Match*, *Normalized Symbol Name Match*, *VTable Slot Match* and *String Reference Match*) also show up in Ghidra's own Version Tracking tool. The normalization rules are in [normalization-rules.json](src/main/resources/banger/mcp/vt/normalization-rules.json).

**Between 64-bit and 32-bit builds** (for example x86-64 and x86 builds of one game): `vt_run_pipeline` notices the different languages and skips the byte, instruction and mnemonic steps. MSVC mangled names are compared without `__ptr64` and calling conventions, so overloads still pair up. The vtable and string steps don't use function names, so they also help with stripped builds that keep RTTI. `vt_diff_report` calls a pair **consistent** (same calls and strings through the matches) or **changed** instead of comparing code. `vt_apply_markup` keeps the destination's calling conventions and ports the types that signatures and data use. `vt_port_types` does the same for any type: `struct { void *p; int n; }` is 16 bytes on x86-64 and 8 on x86, with `n` at offset 8 and 4 respectively. It reports every field that moved and flags pointer-sized unknown fields (`undefined8`).

**Manual:** `vt_run_correlator` with "Exact Symbol Name Match", then "Exact Function Bytes Match". Review with `vt_matches`, then use `vt_set_status` and `vt_apply_markup`.

Version tracking writes into the destination, so it can't be read-only. When headless, run without `-readOnly`.

The **Window → BangerMCP** panel (also under **Tools → BangerMCP → Status...**) shows the endpoint, tool and call counts, and has buttons to copy client configuration or restart the server.

## Build from source

```
set GHIDRA_INSTALL_DIR=C:\path\to\ghidra_12.2_PUBLIC
gradlew buildExtension      # -> dist/BangerGhidraMCP-<version>-ghidra_<that version>.zip
gradlew test
```

The integration tests start a real headless Ghidra in the test JVM and analyze two versions of a small C++ program ([fixture.cpp](test-fixtures/symbols/fixture.cpp)); v2 changes, adds and renames functions. There are two flavors, and each test class skips when its flavor isn't built:
- **MSVC PE + PDB:** `test-fixtures\symbols\build-msvc.bat` (needs Visual Studio with C++ tools, found automatically with vswhere). Builds v1 and v2 for x64, plus v1 for 32-bit x86 for the cross-architecture tests. Used by all integration tests.
- **ELF + DWARF:** `sh test-fixtures/symbols/build-dwarf.sh` (uses g++, clang++ or `zig c++`). Also builds an i386 v1 when it can (zig, or g++ with g++-multilib). Used by the DWARF read tests, the version tracking pipeline tests and the cross-architecture tests.

`gradlew test -Pdump` also writes tool output to `build/it-ghidra/tool-dump.txt` and `vt-dump.txt`.

`ci/smoke-test.sh <ghidra-dir> <zip> <v1> <v2>` installs a built zip into a throwaway Ghidra settings folder and drives a headless server over HTTP. It runs on Linux and on Git Bash for Windows.

## CI

Two workflows, kept apart so that only tag pushes can write anything:
- [ci.yml](.github/workflows/ci.yml) runs on every push to `main` and every pull request, with read-only permissions. On Ubuntu, for each Ghidra in the matrix (12.2 on JDK 25 and 12.1.4 on JDK 21), it downloads Ghidra (checking its SHA-256), builds the DWARF fixtures with g++, runs the tests, runs the install smoke test, and uploads the zip as an artifact.
  A second job, on Windows, builds the MSVC + PDB fixtures, runs the integration tests that need them, and runs the smoke test on that PE + PDB pair.
- [release.yml](.github/workflows/release.yml) runs only when a `v*` tag is pushed. It runs the whole of `ci.yml` first (as a reusable workflow, in the same run), then publishes the zips that just passed as one immutable release (see below). [ghidra-watch.yml](.github/workflows/ghidra-watch.yml) opens an issue each week when a newer Ghidra is out, because extensions must match the Ghidra version exactly.

### Releasing (immutable releases)

Releases are [immutable](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases): once published, a release's assets can't be changed or deleted, and its tag can never be moved or reused. GitHub also attaches a signed release attestation.

One-time setup: turn on **Settings → General → Releases → Enable release immutability**, or run `gh api -X PUT repos/OWNER/REPO/immutable-releases`. This only affects releases published afterwards.

The workflow can't read this setting beforehand, because its token isn't an admin token. Instead it checks every release right after publishing. If a release came out mutable (because the setting is off), it turns it back into a draft within seconds and fails. Turn the setting on and re-run the workflow.

To release:
1. Set `extVersion` in `gradle.properties` (for example `1.0.0`).
2. Commit, then push the tag `v1.0.0`. The tag must match `extVersion`, because a wrong immutable tag can't be fixed later.

`release.yml` then does the following, in order:
1. Runs the full CI for every Ghidra version in the matrix.
2. Gathers all zips and writes `SHA256SUMS`.
3. Refuses if this tag is already published.
4. Creates a **draft** with every asset attached, and checks the list.
5. Publishes it once.
6. Verifies `immutable: true` with `gh release verify` and `gh release verify-asset`. If the release isn't immutable, it's turned back into a draft.

Anyone can check a download with `gh release verify-asset v1.0.0 BangerGhidraMCP-1.0.0-ghidra_12.2.zip`.

Gradle must run on the JDK that version of Ghidra needs (25 for 12.2, 21 for 12.1). Third-party libraries (MCP SDK, Jetty, Jackson, Reactor) are relocated under `banger.shaded.*`, so they cannot clash with other extensions.

## License

MIT
