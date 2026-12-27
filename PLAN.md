# Plan

BangerGhidraMCP is a Ghidra extension that runs an MCP server inside Ghidra. This file keeps the decisions behind it and what is still open. How to use it is in the [README](README.md).

The code refers to the numbered sections, so keep the numbers when editing.

## 1. Goals

- **Simple install.** One zip through **File → Install Extensions**, and the server starts with Ghidra.
- **Symbols first.** Every tool that takes an address also takes a symbol name. Results say where a name came from (symbols, analysis, or the user).
- **Good version tracking.** Two builds of the same program are matched by names first, and the matches can be measured.
- **Small context.** Few tools, short descriptions, compact JSON, and paged results.
- **Safe by default.** Local connections only, every edit can be undone, and overwriting existing information is off.

Out of scope are debugging, Ghidra Server workflows, access from other computers, and managing BSim databases.

## 2. Platform

| Component | Version | Why |
| --- | --- | --- |
| Ghidra | 12.2 and the newest 12.1 patch | Ghidra needs an exact version match, so CI builds one zip for each |
| JDK | 25 for Ghidra 12.2, 21 for 12.1 | Required by Ghidra |
| MCP Java SDK | 2.2.0 | Has the older server and the stateless one for MCP 2026-07-28 |
| Jetty | 12.1 | Runs the SDK's servlets inside Ghidra |

The same sources compile for both Ghidra versions.

## 3. Architecture

| Package | Contents |
| --- | --- |
| `plugin` | Start with Ghidra, settings, menu, status window, connection check |
| `server` | HTTP host, protocol adapters, tool registry, paging. No Ghidra dependencies |
| `ghidra` | Finding programs and symbols, decompiler pool, transactions, jobs |
| `tools` | The MCP tools |
| `vt` | Pipeline, correlators, diff and quality reports, type porting |

- **One server per Ghidra process.** `BangerMcpInitializer` starts it with Ghidra. `BangerMcpPlugin` only adds the user interface, and all its instances share the server through `McpServerManager`. Several CodeBrowser windows can't fight over the port.
- **Start and stop in the background.** They run one at a time on a worker, so they can't overlap or freeze the window. A port conflict is reported with the port and what to change.
- **A connection you can test.** **Test connection** does a real MCP handshake. It tells apart an unreachable server, a missing or wrong token, and another server on the same port. The status window and startup output never show the token.
- **Calls bound to a project.** Two projects can have a program with the same path, so a call with `expected_project` is refused after a project switch. Cursors of the program list stop working too.
- **Permissions checked on every call.** This includes each edit in `batch_annotate` and each tool that `version_tracking` runs. A change in the settings applies right away.
- **Two protocols on one URL.** `ProtocolRouter` sends each request to the modern or the legacy adapter. Tools are defined once in `ToolRegistry`, so changes in the SDK stay inside the adapters.
- **Shaded dependencies.** Extensions share a classpath with Ghidra and each other. All libraries are moved under `banger.shaded.*`.
- **Own transactions.** Ghidra's `withTransaction` commits even when the callback throws, and a nested transaction joins the outer one. `Writes` rolls back on failure and runs edits to the same program one after another.
- **Jobs for long work.** Correlators and reports return a `job_id`, because some clients give up on a call after 60 seconds.
- **Cached decompilation.** `DecompilerPool` keys results by the program's modification number, so an edit invalidates them.

## 4. Tools

There is one tool list, described in the [README](README.md#tools). Every client gets it in every session, so `ToolCatalogTest` limits its size. Shorten a description or drop a tool before raising that limit, and add a tool only when it's needed repeatedly.

- **Edits are one tool.** `batch_annotate` covers every kind of annotation, also a single one.
- **Version tracking loads on demand.** `version_tracking` returns its 18 tools when it's called without arguments, then runs them. They are never added to the client's tool list, because the stateless transport for MCP 2025-11-25 and earlier can't announce that the list has changed.

## 5. Tests

- Unit tests cover name normalization, paging, the protocols, and the settings.
- Integration tests run the tools against a small C++ program built as PE + PDB and ELF + DWARF, each in two versions and for 64-bit and 32-bit.
- The smoke test installs the built zip into a clean Ghidra and calls it over HTTP.

The pipeline tests compare the accepted function matches with the symbol names. **They fail on a single wrong match**, or when fewer than 95% of the pairs are found.

## 6. Version tracking

Symbols make matching easier, but comparing names alone still goes wrong. Compilers put build-specific parts into names, several functions can share one address, and renamed functions have no counterpart.

### 6.1 Pipeline

`vt_run_pipeline` runs these steps in order. Each correlator step is one match set in Ghidra's Version Tracking tool and one undo step.

| Step | Evidence | Accepted when |
| --- | --- | --- |
| `mangled_names` | Same mangled name | The pair is unique |
| `normalized_names` | Same name after [normalization](#62-name-normalization) | The pair is unique |
| `exact_bytes`, `exact_instructions` | Same code | Unique, and the names don't contradict it |
| `exact_mnemonics` | Same mnemonics | Unique, and the names agree |
| `vtable_slots` | Same slot in vtables of the same class | Unique, and the names don't contradict it |
| `string_references` | Same rare strings | A string used by one function on each side anchors the pair, and the names don't contradict it |
| `exact_data` | Same data | Unique, and the names don't contradict it |
| `references` | Same functions and data referenced | Similarity is at least `0.8`, and the names don't contradict it |
| `implied` | Votes from accepted matches | At least 2 votes, no competing match, and the names don't contradict it |
| `bsim_candidates` | BSim similarity | Never, these are only proposals for `vt_unmatched` |
| `conflicts` | Number of correlators that proposed a pair | One pair has more than the others, at least 2, and the names don't contradict it |

Between architectures, the byte, instruction, and mnemonic steps are skipped. MSVC names are then compared without `__ptr64` and calling conventions.

Ghidra's default names, such as `FUN_` and `DAT_`, never count as evidence.

### 6.2 Name normalization

The rules are in [normalization-rules.json](src/main/resources/banger/mcp/vt/normalization-rules.json), so a new one doesn't need a code change. They remove the parts that change between builds:

- Hashes and numbers of anonymous namespaces
- Lambda and unnamed type numbers
- MSVC scope numbers of static locals
- GCC clone suffixes

When identical functions are folded into one address, all of its names are compared.

### 6.3 Change classes

`vt_diff_report` puts every accepted function pair into one class, with the cheapest test first:

| Class | Meaning |
| --- | --- |
| `identical` | Same bytes |
| `relocated_only` | Same instructions, only addresses differ |
| `codegen_only` | Different instructions, but the same decompiled code once compiler-chosen names and addresses are masked |
| `consistent` | Only between architectures, the calls and strings match |
| `changed` | The logic differs. Ranked by the size of the change |

A changed signature is reported next to the class.

### 6.4 Measuring quality

With symbols on both sides, the names are close to the truth. `vt_quality_report` repeats byte, instruction, mnemonic, and data matching without looking at names, then scores the result against them. It reports precision and recall by function size. With a session, it also lists accepted matches that contradict the names.

Results of the pipeline on the test programs, measured when each part was finished:

| Pair | Correct matches | Wrong |
| --- | --- | --- |
| MSVC x64, v1 to v2 | 74 of 74 | 0 |
| ELF x86-64, v1 to v2 | 470 of 470 | 0 |
| MSVC x64 to x86 | 71 of 71 | 0 |
| ELF x86-64 to i386 | 441 of 441 | 0 |

The test program is small, so expect lower numbers on real ones.

## 7. Open

- Carry over labels inside functions between architectures. It needs to pair instructions of two instruction sets.
- Connect at least two real MCP clients to a clean install, with and without a token, and write down their versions.
- Check by hand in the GUI: starting with only the project window open, reconnecting after a restart, and a second Ghidra on another port.
- Run the official MCP conformance scenarios against the server.
- Add a real-world test pair, such as two versions of zlib.
- Offer MCP resources, if enough clients show them. The tools cover the same data for now.
- Add a screenshot or GIF to the README.
