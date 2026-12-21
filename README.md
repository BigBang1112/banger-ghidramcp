# BangerGhidraMCP

BangerGhidraMCP is an MCP server that allows AI assistants to read and annotate the programs in your Ghidra project.

It is designed for binaries that come with symbols and for version tracking between builds, so the names, comments and types you've worked out easily carry over to the next build.

- Simple to install, no Python bridge, no separate process
- Core is the default catalog, with 13 tools in the GUI and 12 in headless mode. Select Version Tracking or Full for specialized workflows.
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
- **Tool Profile** (`core`): select the catalog advertised to clients. A saved selection takes precedence over the default. A change restarts the server.
- **Allow Write Operations** (on): renames, comments, signatures, types
- **Allow Destructive Operations** (off): anything that overwrites existing information, such as `set_data_type` with `force`
- **Allow Script Execution** (off): `run_script`, which runs Ghidra scripts the assistant writes. A script can do anything Ghidra can, including reading and writing your files, so turn this on only for clients you trust
- **Require Bearer Token** (off): a token is generated for you, and the copy buttons include it

### Headless

```sh
analyzeHeadless <projectDir> <projectName> -process <program> -noanalysis \
    -postScript BangerMcpServe.java port=8790
```

It serves Core until Ctrl+C or until a client calls `shutdown`. Optional arguments are `seconds=N`, `writes=false`, `destructive=true`, `scripts=true`, `token=<secret>` and `profile=<name>`.

Add `-readOnly` to leave the project untouched. Without it, edits are kept once you call `save_program`. Version tracking writes into the destination program, so it needs `-readOnly` off.

## Tools

The profiles share the same MCP endpoint. Reconnect your client after a profile change to refresh its tool list.

| Profile | Tools |
| --- | --- |
| `core` (default) | Program discovery, symbol and function lookup, decompilation, disassembly, references, annotation batches, undo, and save. In the GUI it also includes `current_location` and `goto`. |
| `version-tracking` | The core catalog plus Version Tracking and job status and cancellation. |
| `full` | The 59-tool catalog documented below. |

Core and Version Tracking expose ordinary edits through `batch_annotate`, including single-edit batches. For example, a comment uses `operations: [{"tool":"set_comment","args":{"target":"main","comment":"Program entry"}}]` along with the outer `program` and `expected_project` arguments. To keep calling standalone edits or other Full tools, select **Full** in the Tool Profile setting or pass `profile=full` to the headless script.

Every `target` takes a symbol name (`main`, `ns::Class::method`, or mangled), or an address (`0x140001000`). `program` is a path from `list_programs` and defaults to the active program. Each tool's full description is shown to the client, so this is just the overview.

When targeting a program explicitly, take its path and the `project_id` from `list_programs`. Pass them as `program` and `expected_project` on program-scoped calls, especially edits. If Ghidra switches projects, call `list_programs` again and check which project and program you intend to use. Restart inventory paging without a cursor after a switch or server restart.

### Full catalog

- **Project:** `ping`, `list_programs`, `program_info`, `open_program`, `symbol_coverage` (how far to trust the names)
- **Symbols:** `search_symbols`, `get_symbol`, `list_namespaces`
- **Functions:** `list_functions`, `get_function`, `decompile`, `disassemble`, `xrefs`, `call_graph`, `source_lines`
- **Data:** `search_types`, `get_type`, `search_strings`
- **Memory:** `read_memory` (hex, values, or pointers with what they point at), `search_memory` (byte patterns with `??` wildcards, or text), `get_vtable` (a class's virtual functions, MSVC or Itanium)
- **UI:** `current_location` (what you're looking at), `goto`
- **Edits:** `rename`, `set_comment`, `set_signature`, `set_variable`, `set_data_type`, `define_types`, `batch_annotate` (all-or-nothing), `undo`, `save_program`. `rename`, `set_signature` and `set_variable` take `source` (`user_defined` by default, or `imported`/`analysis` when repairing what symbols or a port brought in); `rename` splits qualified names only at `::` outside template arguments, and takes `namespace` for names that contain `::` themselves
- **Repairs after a symbol port:** `demangle` runs Ghidra's demangler on functions still named by a mangled name, including ones with imported signatures that Ghidra's Demangler analyzer skips, and keeps their signatures; `resolve_type_conflicts` merges `<name>.conflict` type copies back into one type (destructive), keeping the most defined layout and flagging the ones to check
- **Functions and bookmarks:** `create_function` (a missed function start; carves it out of the function it was inside), `delete_function` (destructive; a non-default name stays as a label), `list_bookmarks`, `set_bookmark`, `delete_bookmark`. All of them except `list_bookmarks` also work inside `batch_annotate`
- **Version tracking:** `vt_preflight`, `vt_run_pipeline`, `vt_diff_report`, `vt_quality_report`, `vt_unmatched`, `vt_port_types`, plus the manual tools `vt_create_session`, `vt_run_correlator`, `vt_matches`, `vt_match_detail`, `vt_set_status`, `vt_apply_markup`, `vt_save_session` and friends
- **Scripts:** `run_script` runs Java against a program: a few statements for `run()`, a whole `GhidraScript` class, or a script from Ghidra's script directories by name. Output comes back as the result, program changes are one undo step that rolls back if the script throws, and `dry_run` rolls them back anyway. Off unless **Allow Script Execution** is on
- **Server:** `job_status`, `job_cancel`, `shutdown` (headless only)

### Version tracking

Version tracking matches an annotated older build (the *source*) against a newer one (the *destination*) and carries your work over. For builds with symbols, one `vt_run_pipeline` call does most of it. It pairs functions by exact and normalized mangled names first, then by bytes, vtable slots, rare strings, data and references, and accepts a non-name match only when the names don't contradict it. Whatever is left shows up in `vt_unmatched` with ranked candidates. `vt_diff_report` then gives you a patch diff with every function labelled identical, relocated, codegen-only or changed.

Between x86-64 and x86 builds, the pipeline skips byte comparison, keeps the destination's calling conventions, and `vt_port_types` re-lays out structures for the other pointer size.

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
