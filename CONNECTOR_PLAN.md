# BangerGhidraMCP connector plan

Make BangerGhidraMCP the local connection between MCP clients and a running Ghidra session. The default installation should make it easy to connect, identify the project and program, inspect code, and apply ordinary annotations. Version Tracking and other specialized workflows should be enabled when needed.

## Starting point

The extension already starts an in-process server from the GUI or `BangerMcpServe.java`. Both use `McpServerHost` and serve two MCP protocol generations on the same loopback `/mcp` endpoint. `GhidraEnv` and `ProgramResolver` handle GUI and headless program access, and `ToolRegistry` applies shared invocation policy. Build on those boundaries. [Server assembly](src/main/java/banger/mcp/BangerMcp.java) · [HTTP host](src/main/java/banger/mcp/server/McpServerHost.java) · [Headless entry point](ghidra_scripts/BangerMcpServe.java)

Today, `BangerMcp` registers all 59 tools together, including tools unavailable in the current environment or blocked by policy. Its server instructions describe several specialist workflows. The install smoke test uses a Version Tracking pipeline to prove that the server works. These are the first places to separate connectivity from workflow. [Server assembly](src/main/java/banger/mcp/BangerMcp.java) · [Install smoke test](ci/smoke-test.sh)

## Connector responsibilities

1. **Start and reconnect reliably.** Keep one listener per Ghidra JVM and the existing `127.0.0.1:8790/mcp` default. Serialize start, stop, and restart on a background lifecycle worker. Publish `starting`, `listening`, `stopped`, or `failed` with the actual bound URL and a short error when relevant. On a port conflict, show the configured port and how to change it. Support multiple Ghidra processes through explicit port configuration and show which project each endpoint currently serves.
2. **Make setup verifiable.** Use one connection snapshot for the GUI status, copied endpoint and client configuration, and headless startup output. Include the server version, configured profile, and whether authentication is required. Add a **Test connection** action and a documented command-line equivalent that check the published endpoint through MCP. Distinguish an unreachable endpoint, missing or rejected credentials, protocol mismatch, and a working connection with no project open. Use the same endpoint for diagnostics. Keep bearer tokens out of routine status, logs, and diagnostics. Include a token in a copied configuration only through an explicit export action.
3. **Make the target unambiguous.** Use `ProgramResolver` for project-relative paths and lightweight program inventory. Show a distinct state for no project, no active program, and unavailable GUI navigation. Have scoped results identify the actual program path. Add a project context identifier to discovery and an `expected_project` precondition for mutations so a stale request can detect a project switch even if both projects contain the same path. Bind each request to the project it resolves against, and invalidate project-scoped cursors when that project closes. Preserve existing project cleanup and Ghidra transaction behavior.
4. **Report capabilities at the right level.** Build a fixed catalog at startup for the selected profile and environment. Advertise GUI navigation where it can be used, and distinguish unavailable capabilities from a temporarily inactive CodeBrowser. Keep live write and destructive policy checks in `ToolRegistry` and evaluate policy inside composite operations. First verify protocol-level `ping` against both adapters. Pilot MCP resources for read-only project context only if supported clients surface them reliably, with `list_programs` and `program_info` available to tool-only clients. Use short server instructions that point clients to the current project and available capabilities.

## Proposed tool surface

Target **13 default tools in GUI mode**, with GUI-only tools omitted in headless mode. Keep existing names and schemas for these operations where practical. Add project context fields compatibly and document any schema changes that require migration.

| Capability | Default tools |
| --- | --- |
| Find the program | `list_programs`, `program_info` |
| Follow the Ghidra UI | `current_location`, `goto` |
| Find code in symbolized and stripped programs | `search_symbols`, `list_functions`, `get_function` |
| Inspect code | `decompile`, `disassemble`, `xrefs` |
| Edit and persist annotations | `batch_annotate`, `undo`, `save_program` |

| Existing surface | Proposed treatment |
| --- | --- |
| `ping` | Move reachability to MCP ping once both adapters pass compatibility checks. Move context to program discovery and running job details to the workflow that owns those jobs. Keep the tool during migration. |
| `open_program` | Deprecate the explicit tool. Verify that `program_info` resolves project paths on demand and covers the existing path-validation use case. |
| `shutdown` | Move stopping to GUI controls and headless process supervision. Keep the headless tool until existing scripts and the Windows and Linux smoke tests have a verified replacement. Omit it from GUI discovery in the meantime. |
| `run_script` | Remove from the connector after the compatibility window. Remove the associated settings and headless flag when the old profile is retired. |
| `rename`, `set_comment`, `set_signature`, `set_variable`, `set_data_type`, `define_types` | Keep these as explicitly supported `batch_annotate` operations, including single-edit batches. Reuse the same implementations, transaction labels, and per-operation permission checks. Decouple batch dispatch from public tool registration before removing the individual endpoints. |
| `vt_*`, `job_status`, `job_cancel` | Move to an opt-in Version Tracking profile on the same endpoint. Keep persisted Ghidra VT sessions usable, and verify Ghidra’s native custom correlator discovery independently of the MCP profile. |
| Other symbol, function and data queries, raw memory and vtables, listing edits, and repairs | Keep in the temporary `full` profile. Review downstream callers before retirement. Retain operations with a demonstrated recurring need in a single opt-in advanced analysis profile. Keep specialist listing operations out of the default batch schema and dispatch. |

Use the existing registry for explicit profile composition in `BangerMcp`. Start with packages in the current extension ZIP. Keep Jetty and both protocol adapters independent of workflow code. Each profile registers typed operations and uses the existing `GhidraContext` for project-scoped services and cleanup. Ghidra’s existing write and destructive settings continue to govern invocation.

## Delivery order

| Milestone | Work and exit criteria |
| --- | --- |
| 1. Establish a connection baseline | Extend `McpServerHostTest` to cover the actual connection and discovery exchange for both protocol generations. Add a connector install smoke path that starts from the packaged ZIP, discovers a fixture program, calls one read tool, and stops cleanly. Keep the existing VT smoke coverage as a separate workflow. Record which real client versions and copied configurations were verified. |
| 2. Improve setup and lifecycle | Implement the connection snapshot, background lifecycle transitions, and diagnostic checks in the GUI and headless entry points. Verify that a GUI with only the project window can start the server, that a client reconnects after restart, and that a port collision and a failed authentication produce actionable errors. |
| 3. Stabilize project targeting | Reuse the existing project switch tests and cover two projects with the same program path, a stale mutation precondition, and stale cursors. Verify that headless discovery and GUI navigation report their scope accurately. Document the client flow from project discovery to an explicit program target. |
| 4. Introduce the smaller catalog | Ship `core` as an opt-in preview for one release. Keep `full` as the upgrade path and add Version Tracking as a selectable profile. Add catalog assertions for both transports and environments. Verify that symbolized and stripped programs remain discoverable, and that one-edit batches retain transaction, undo, and authorization behavior. |
| 5. Switch the default and remove dead code | Make `core` the default for new installs after verification. Migrate existing installations to explicit `full` selection for a documented release window. Publish a tool migration table and headless examples. Remove the temporary profile, unused handlers, and obsolete settings once downstream callers have a migration path and the connector and VT smoke tests pass independently. |

## Release checks

- Start from a clean extension install and connect from at least two real MCP clients. Record the client versions, the copyable configuration each used, and whether token-enabled connections worked. Verify both bundled protocol adapters through automated tests on the supported Ghidra build matrix.
- Exercise GUI and headless startup, restart with the same URL, a second instance on a different configured port, and workspace changes while clients stay connected. Verify loopback binding, Host and Origin checks, and authentication on both adapters with the existing security tests.
- Confirm the default catalog size through `tools/list` and run the core inspect and annotate flow on the existing fixtures. Verify project switching with identical program paths, batch rollback, undo, and save. Run the existing VT fixture workflow only when its profile is selected.
- Update the README to lead with install, connect, check status, and select a program. Put the optional workflow instructions after the connection guide.
