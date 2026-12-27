# BangerGhidraMCP

BangerGhidraMCP is a Ghidra extension that lets AI assistants read and annotate the programs in your Ghidra project. It's written in Java and runs an MCP server inside Ghidra, so there's no Python bridge or separate process to set up.

It works best with binaries that come with symbols, and with several builds of the same program. Names, comments and types you've worked out in one build can be carried over to the next with version tracking.

## Navigation

- [Features](#features)
- [Installation](#installation)
- [Settings](#settings)
- [Headless mode](#headless-mode)
- [Tools](#tools)
- [Version tracking](#version-tracking)
- [Build](#build)
- [Testing](#testing)
- [License](#license)

## Features

- Decompile, disassemble, and follow references by symbol name or address
- Rename, comment, retype, and define types, with several edits applied as one step
- Every edit is one undo step in Ghidra, labelled `MCP: …`, and the `undo` tool only reverts edits made through MCP
- Version tracking that matches by symbol names first, also between 64-bit and 32-bit builds of the same program
- Patch diff between two builds
- Small tool list, with 18 tools in the GUI and 17 in headless mode. The version tracking tools load on demand
- Listens on `127.0.0.1` only and rejects requests from browsers, with an optional bearer token
- Works with MCP clients of both protocol generations (2025-11-25 and the stateless 2026-07-28) on one URL

## Installation

**The extension has to be built for your exact Ghidra version.** Releases have a zip for Ghidra 12.2 (needs JDK 25) and 12.1.4 (needs JDK 21). For another 12.1 patch, [build it yourself](#build).

1. Download `BangerGhidraMCP-<version>-ghidra_<your Ghidra version>.zip` from [Releases](https://github.com/BigBang1112/banger-ghidramcp/releases).
2. In Ghidra, open **File → Install Extensions**, click **+**, and pick the zip.
3. Restart Ghidra.

The server now starts together with Ghidra and listens on `http://127.0.0.1:8790/mcp`, even with only the project window open.

### Add the plugin to CodeBrowser

This step is optional. Open a program in **CodeBrowser** and tick **BangerMCP** when Ghidra says it found new plugins. You get the status bar, the **Tools → BangerMCP** menu, and the settings, and the assistant can see where you are in the program. To get the menu and settings in the project window too, tick **BangerMCP** under **File → Configure** there.

### Connect a client

For Claude Code, run:

```sh
claude mcp add --transport http banger-ghidra http://127.0.0.1:8790/mcp
```

For other clients, **Tools → BangerMCP → Copy MCP Client JSON** copies a ready-made `mcpServers` entry. It includes the token if you require one, so be careful where you paste it.

### Check the connection

Open **Tools → BangerMCP → Status...** and click **Test connection**. The window also shows the endpoint and the current project. The test can pass with no project open, but most tools need one.

To check it from a shell, send an MCP initialization request:

```sh
curl -sS -i --max-time 5 http://127.0.0.1:8790/mcp \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  --data '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"connection-check","version":"1"}}}'
```

A working server answers with HTTP `200` and `banger-ghidra` in `result.serverInfo.name`. HTTP `401` means the token is missing or wrong. Add `-H "Authorization: Bearer $BANGER_MCP_TOKEN"` with the token set in your shell.

## Settings

Settings are in **Edit → Tool Options → BangerMCP** and are shared by every Ghidra window.

- `Port` - TCP port on `127.0.0.1` (default: `8790`). The `BANGER_MCP_PORT` environment variable overrides it
- `Start Automatically` - Start the server together with Ghidra (default: on)
- `Allow Write Operations` - Allow renames, comments, signatures, types, and other edits (default: on)
- `Allow Destructive Operations` - Allow edits that overwrite existing information, such as `set_data_type` with `force` (default: off)
- `Require Bearer Token` - Refuse clients without the token, which keeps out other programs on your computer (default: off)
- `Bearer Token` - The token to require. Generated for you when it's required and empty

## Headless mode

Install the extension first, then run Ghidra's `support/analyzeHeadless`:

```sh
analyzeHeadless <projectDir> <projectName> -process <program> -noanalysis \
    -postScript BangerMcpServe.java port=8790
```

The server runs until you press Ctrl+C or a client calls `shutdown`. On Windows, separate arguments with a space (`port 8790`), because `analyzeHeadless.bat` splits them at `=`.

- `port` - TCP port on `127.0.0.1` (default: `8790`, or `BANGER_MCP_PORT`)
- `seconds` - Stop after this many seconds (default: `0`, never)
- `writes` - Allow edits (default: `true`)
- `destructive` - Allow edits that overwrite existing information (default: `false`)
- `token` - Bearer token that clients have to send (default: none)

**Edits are only kept after `save_program`.** Add `-readOnly` to leave the project untouched. Version tracking writes into the destination program, so it doesn't work with `-readOnly`.

## Tools

The client gets the full description of each tool, so this is just the overview.

- **Programs:** `list_programs`, `program_info` (also says how much of the program is named)
- **Symbols and functions:** `search_symbols`, `list_functions`, `get_function`, `decompile`, `disassemble`, `xrefs`
- **Strings and types:** `search_strings`, `get_type` (a full name shows the definition, part of a name lists what matches)
- **Memory:** `read_memory` (hex, integers, or pointers with what they point at), `search_memory` (byte patterns with `??` wildcards, or text)
- **UI:** `current_location` (what you're looking at), `goto`. Only in the GUI
- **Edits:** `batch_annotate`, `undo`, `save_program`
- **Version tracking:** `version_tracking`, which loads and runs the [version tracking tools](#version-tracking)
- **Server:** `shutdown`. Only in headless mode

### Pick a program

`program` is a path from `list_programs` and defaults to the active program. `target` takes a symbol name (`main`, `ns::Class::method`, or mangled) or an address (`0x140001000`).

`list_programs` also returns a `project_id`. Pass it as `expected_project`, especially with edits, and the call is refused if Ghidra has switched to another project in the meantime. After a switch, call `list_programs` again without a cursor.

### Edit a program

`batch_annotate` takes one or more `rename`, `set_comment`, `set_signature`, `set_variable`, `set_data_type`, and `define_types` edits. When one of them fails, none are applied. A single comment looks like this:

```json
{
  "program": "/game.exe",
  "operations": [
    { "tool": "set_comment", "args": { "target": "main", "comment": "Program entry" } }
  ]
}
```

`rename`, `set_signature`, and `set_variable` take a `source` (default: `user_defined`). Use `imported` or `analysis` when repairing names that came from symbols or another build.

`rename` splits a qualified name at every `::` outside template arguments. For a name that contains `::` itself, pass the `namespace` separately.

## Version tracking

Version tracking matches an annotated older build (the *source*) against a newer one (the *destination*) and carries your work over. Both have to be analyzed programs in the same project.

These tools aren't in the client's tool list from the start. Call `version_tracking` without arguments to get them with their argument schemas, then run one with `tool` and `args`:

```json
{ "tool": "vt_run_pipeline", "args": { "source": "/game_v1.exe", "destination": "/game_v2.exe" } }
```

1. `vt_preflight` checks that both programs are ready and how well they're symbolized.
2. `vt_run_pipeline` matches the functions and data. It goes by names first, then by bytes, vtable slots, rare strings, data, and references. Matches without name evidence are accepted only when the names don't contradict them.
3. `vt_unmatched` lists the functions that are left, with ranked candidates.
4. `vt_apply_markup` copies names, signatures, comments, labels, and data types to the destination.
5. `vt_diff_report` gives you a patch diff, with every matched function marked as identical, relocated, codegen-only, or changed.
6. `vt_save_session` saves the session and the destination program.

Longer operations return a `job_id`. Check it with `job_status`, or stop it with `job_cancel`.

For everything else, there are `vt_quality_report`, `vt_port_types`, `vt_list_sessions`, `vt_create_session`, `vt_session_info`, `vt_list_correlators`, `vt_run_correlator`, `vt_matches`, `vt_match_detail`, and `vt_set_status`.

Sessions are ordinary project files, so you can open the same session in Ghidra's Version Tracking tool and watch the matches come in. The extension's own correlators show up there too, with a `BangerMCP:` prefix.

### Between 64-bit and 32-bit builds

Between x86-64 and x86, the pipeline skips the byte and instruction comparison and keeps the destination's calling conventions. `vt_port_types` copies structures and recalculates their layout for the other pointer size. Labels inside functions aren't carried over, and `vt_diff_report` only compares calls and strings.

## Build

Install the JDK your Ghidra needs (25 for 12.2, 21 for 12.1) and set `GHIDRA_INSTALL_DIR` to the folder of that Ghidra. Then run this from the repository root:

```sh
sh gradlew buildExtension
```

On Windows, use `.\gradlew` in place of `sh gradlew`, here and in the commands below.

The zip lands in `dist/` as `BangerGhidraMCP-<version>-ghidra_<that version>.zip`. Third-party libraries (MCP SDK, Jetty, Jackson) are moved under `banger.shaded.*`, so they can't clash with other extensions.

## Testing

```sh
sh gradlew test
```

The integration tests start a real headless Ghidra and analyze two versions of a small C++ program, [fixture.cpp](test-fixtures/symbols/fixture.cpp). **Build the fixtures first, or those tests are skipped:**

- MSVC PE + PDB: `test-fixtures\symbols\build-msvc.bat` (needs Visual Studio with C++ tools)
- ELF + DWARF: `sh test-fixtures/symbols/build-dwarf.sh` (needs g++, clang++, or `zig c++`)

Code style, CI, and the release process are in [CONTRIBUTING.md](CONTRIBUTING.md).

## License

BangerGhidraMCP is licensed under [MIT](LICENSE).
