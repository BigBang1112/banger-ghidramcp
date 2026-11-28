# BangerGhidraMCP

An MCP server that runs **inside Ghidra**, so AI assistants such as Claude Code can work with the programs in your project. It is built for binaries with symbols (PDB/DWARF) and for high-quality version tracking between builds.

- Installs in one step: one zip, no Python bridge, no separate process.
- Speaks both MCP protocol generations (2025-11-25 and earlier, and the stateless 2026-07-28 revision) on one URL.
- Listens on `127.0.0.1` only and rejects browser origins and foreign `Host` headers.

> Status: early development (milestone M0). See [PLAN.md](PLAN.md) for the roadmap.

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

## Tools (so far)

| Tool | Purpose |
|---|---|
| `ping` | Checks the server is reachable; returns the extension and Ghidra versions and the project name |
| `list_programs` | Lists the programs in the project with path, open state, language, compiler and format. Paged. |

## Build from source

```
set GHIDRA_INSTALL_DIR=C:\path\to\ghidra_12.2_PUBLIC
gradlew buildExtension      # -> dist/BangerGhidraMCP-<version>-ghidra_12.2.zip
gradlew test
```

Gradle must run on JDK 25. Third-party libraries (MCP SDK, Jetty, Jackson, Reactor) are relocated under `banger.shaded.*`, so they cannot clash with other extensions.

## License

MIT
