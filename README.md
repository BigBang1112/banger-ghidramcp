# BangerGhidraMCP

An MCP server that runs **inside Ghidra**, so AI assistants such as Claude Code can work with the programs in your project. It is built for binaries with symbols (PDB/DWARF) and for high-quality version tracking between builds.

- Installs in one step: one zip, no Python bridge, no separate process.
- Speaks both MCP protocol generations (2025-11-25 and earlier, and the stateless 2026-07-28 revision) on one URL.
- Listens on `127.0.0.1` only and rejects browser origins and foreign `Host` headers.

> Status: early development (milestone M1, read-only tools). See [PLAN.md](PLAN.md) for the roadmap.

## Requirements

- Ghidra **12.2**
- JDK **25**, which Ghidra 12.2 already requires

## Install

1. Download `BangerGhidraMCP-<version>-ghidra_12.2.zip` from Releases.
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

| Setting | How |
|---|---|
| Port (default `8790`) | Set the `BANGER_MCP_PORT` environment variable, or the `BangerMCP.port` Ghidra preference, then use **Tools → BangerMCP → Restart Server** |

## Headless

```
analyzeHeadless <projectDir> <projectName> -process <program> -noanalysis -readOnly ^
    -postScript BangerMcpServe.java port=8790
```

The script serves until you press Ctrl+C. Add `seconds=N` to stop after N seconds.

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

The **Window → BangerMCP** panel (also under **Tools → BangerMCP → Status...**) shows the endpoint, tool and call counts, and has buttons to copy client configuration or restart the server.

## Build from source

```
set GHIDRA_INSTALL_DIR=C:\path\to\ghidra_12.2_PUBLIC
gradlew buildExtension      # -> dist/BangerGhidraMCP-<version>-ghidra_12.2.zip
gradlew test
```

The integration tests start a real headless Ghidra in the test JVM and analyze `test-fixtures/symbols/fixture.exe`, a small C++ program with a PDB. Build that fixture first with `test-fixtures\symbols\build-msvc.bat` (needs Visual Studio); without it the integration tests are skipped. `gradlew test -Pdump` also writes every tool's output to `build/it-ghidra/tool-dump.txt`.

Gradle must run on JDK 25. Third-party libraries (MCP SDK, Jetty, Jackson, Reactor) are relocated under `banger.shaded.*`, so they cannot clash with other extensions.

## License

MIT
