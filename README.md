# BangerGhidraMCP

BangerGhidraMCP is an MCP server that allows AI assistants to read and annotate the programs in your Ghidra project.

It is designed for binaries that come with symbols and for version tracking between builds, so the names, comments and types you've worked out easily carry over to the next build.

- Simple to install, no Python bridge, no separate process
- Small tool list, with 18 tools in the GUI and 17 in headless mode. The version tracking tools load on demand.
- Every edit is one undo step in Ghidra, labelled `MCP: …`, and `undo` only ever reverts MCP's own edits
- Symbols-first version tracking pipeline, also between 64-bit and 32-bit builds of the same program
- Listens on `127.0.0.1` only, rejects browser origins, optional bearer token
- Speaks both MCP protocol generations (2025-11-25 and the stateless 2026-07-28) on one URL

## Installation

Needs Ghidra **12.2** (JDK 25) or **12.1.x** (JDK 21). Ghidra only loads extensions built for its exact version, so download the matching zip. For any other version, [build it yourself](#build).

1. Download `BangerGhidraMCP-<version>-ghidra_<your Ghidra version>.zip` from [Releases](https://github.com/BigBang1112/banger-ghidramcp/releases).
2. In Ghidra, open **File → Install Extensions**, click **+**, pick the zip and restart Ghidra.

The server now starts with Ghidra and listens on `http://127.0.0.1:8790/mcp`, even with only the project window open.

Optionally, open a program in **CodeBrowser** and tick **BangerMCP** when Ghidra says it found new plugins. That adds the status bar, the **Tools → BangerMCP** menu and the settings, and lets the assistant see where you are (`current_location`). To get the same in the project window, tick it under **File → Configure** there.

### Connecting a client

Claude Code:

```sh
claude mcp add --transport http banger-ghidra http://127.0.0.1:8790/mcp
```

For other clients, **Tools → BangerMCP → Copy MCP Client JSON** copies a ready-made `mcpServers` entry, including the token if you require one.

### Checking the connection

Open **Tools → BangerMCP → Status** and choose **Test connection**. The status shows the endpoint and the current project. A connection can pass while Ghidra has no project open. Use **Copy endpoint** to use the same URL in another client.

From a shell, send an MCP initialization request to the URL shown in the status window or headless startup output:

```sh
curl -sS -i --max-time 5 http://127.0.0.1:8790/mcp \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  --data '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"connection-check","version":"1"}}}'
```

Look for HTTP `200` and `result.serverInfo.name` equal to `banger-ghidra`. If the server requires authentication, add `-H "Authorization: Bearer $BANGER_MCP_TOKEN"` with the token set in your shell. HTTP `401` means the credentials are missing or rejected.

### Settings

Settings are in **Edit → Tool Options → BangerMCP** and are shared by every Ghidra window:

- **Port** (`8790`): the `BANGER_MCP_PORT` environment variable overrides it
- **Start Automatically** (on): start the server when Ghidra starts
- **Allow Write Operations** (on): renames, comments, signatures, types
- **Allow Destructive Operations** (off): anything that overwrites existing information, such as `set_data_type` with `force`
- **Require Bearer Token** (off): a token is generated for you, and the copy buttons include it

### Headless

```sh
analyzeHeadless <projectDir> <projectName> -process <program> -noanalysis \
    -postScript BangerMcpServe.java port=8790
```

It serves until Ctrl+C or until a client calls `shutdown`. Optional arguments are `seconds=N`, `writes=false`, `destructive=true` and `token=<secret>`.

Add `-readOnly` to leave the project untouched. Without it, edits are kept once you call `save_program`. Version tracking writes into the destination program, so it needs `-readOnly` off.

## Tools

Every `target` takes a symbol name (`main`, `ns::Class::method`, or mangled), or an address (`0x140001000`). `program` is a path from `list_programs` and defaults to the active program. Each tool's full description is shown to the client, so this is just the overview.

When targeting a program explicitly, take its path and the `project_id` from `list_programs`. Pass them as `program` and `expected_project` on program-scoped calls, especially edits. If Ghidra switches projects, call `list_programs` again and check which project and program you intend to use. Restart inventory paging without a cursor after a switch or server restart.

- **Programs:** `list_programs`, `program_info` (also says how much of the program is named)
- **Symbols and functions:** `search_symbols`, `list_functions`, `get_function`, `decompile`, `disassemble`, `xrefs`
- **Strings and types:** `search_strings`, `get_type` (a full name shows the definition, part of a name lists what matches)
- **Memory:** `read_memory` (hex, integers, or pointers with what they point at), `search_memory` (byte patterns with `??` wildcards, or text)
- **UI:** `current_location` (what you're looking at), `goto`. Only in the GUI
- **Edits:** `batch_annotate` (all-or-nothing), `undo`, `save_program`
- **Version tracking:** `version_tracking`, which loads and runs the [version tracking tools](#version-tracking)
- **Server:** `shutdown`. Only in headless mode

`batch_annotate` takes one or more `rename`, `set_comment`, `set_signature`, `set_variable`, `set_data_type` and `define_types` edits. A single comment looks like this:

```json
{
  "program": "/game.exe",
  "operations": [
    { "tool": "set_comment", "args": { "target": "main", "comment": "Program entry" } }
  ]
}
```

`rename`, `set_signature` and `set_variable` take `source` (`user_defined` by default, or `imported`/`analysis` when repairing what symbols or a port brought in). `rename` splits qualified names only at `::` outside template arguments, and takes `namespace` for names that contain `::` themselves.

### Version tracking

Version tracking matches an annotated older build (the *source*) against a newer one (the *destination*) and carries your work over. For builds with symbols, one `vt_run_pipeline` call does most of it. It pairs functions by exact and normalized mangled names first, then by bytes, vtable slots, rare strings, data and references, and accepts a non-name match only when the names don't contradict it. Whatever is left shows up in `vt_unmatched` with ranked candidates. `vt_diff_report` then gives you a patch diff with every function labelled identical, relocated, codegen-only or changed.

Between x86-64 and x86 builds, the pipeline skips byte comparison, keeps the destination's calling conventions, and `vt_port_types` re-lays out structures for the other pointer size.

These tools aren't in the client's tool list from the start. Calling `version_tracking` without arguments returns them with their argument schemas, and after that the same tool runs them:

```json
{ "tool": "vt_run_pipeline", "args": { "source": "/game_v1.exe", "destination": "/game_v2.exe" } }
```

- **Pipeline and reports:** `vt_preflight`, `vt_run_pipeline`, `vt_diff_report`, `vt_quality_report`, `vt_unmatched`, `vt_port_types`
- **Manual work:** `vt_list_sessions`, `vt_create_session`, `vt_session_info`, `vt_list_correlators`, `vt_run_correlator`, `vt_matches`, `vt_match_detail`, `vt_set_status`, `vt_apply_markup`, `vt_save_session`
- **Jobs:** `job_status`, `job_cancel` for operations that take longer than one call

Sessions are ordinary project files, so you can open the same session in Ghidra's Version Tracking tool and watch the matches come in. The four custom correlators show up there too.

## Build

Needs the JDK your Ghidra needs (25 for 12.2, 21 for 12.1) and `GHIDRA_INSTALL_DIR` pointing at that Ghidra:

```sh
gradlew buildExtension
```

The zip lands in `dist/` as `BangerGhidraMCP-<version>-ghidra_<that version>.zip`. Third-party libraries (MCP SDK, Jetty, Jackson) are relocated under `banger.shaded.*`, so they can't clash with other extensions.

## Testing

```sh
gradlew test
```

The integration tests start a real headless Ghidra and analyze two versions of a small C++ program, [fixture.cpp](test-fixtures/symbols/fixture.cpp). Build the fixtures first, or those tests skip:

- MSVC PE + PDB: `test-fixtures\symbols\build-msvc.bat` (needs Visual Studio with C++ tools)
- ELF + DWARF: `sh test-fixtures/symbols/build-dwarf.sh` (g++, clang++ or `zig c++`)

Code style, CI and the release process are in [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Licensed under the [MIT License](LICENSE).
