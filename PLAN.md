# BangerGhidraMCP: Plan

A Ghidra extension that installs in one step and runs an **MCP server inside Ghidra**. It is built for:

1. **Symbolized builds**: programs with PDB, DWARF or exported symbols. The tools look things up by symbol name first and treat addresses as the fallback.
2. **High-quality version tracking (VT)**: matching and diffing two builds of the same software, using symbols as the strongest evidence.

Status: **M6 done** (2026-11-28); all milestones are complete except a published release, because nothing is committed yet by choice. M6 added 12.1.x support, BSim proposals and a Windows CI job. 47 tools. Quality report, unmatched-function suggestions with manual matches, DWARF fixtures and tests, an install smoke test, and CI workflows. Some tools were merged to save model context. MCP resources are deferred.

---

## 1. Target platform (checked 2026-11-28)

| Component | Version | Notes |
|---|---|---|
| Ghidra | **12.2** (released 2026-10-22) | `application.java.min=25`, `application.gradle.min=9.1` |
| JDK | **25** | Required by Ghidra 12.2 to run and to compile against it |
| Gradle | **9.1+** | Minimum for Ghidra 12.2's `buildExtension.gradle` |
| MCP Java SDK | **2.2.0** (`io.modelcontextprotocol.sdk:mcp`, released 2026-11-16) | Has the legacy server plus the new stateless `io.modelcontextprotocol.modern` server for spec **2026-07-28** |
| HTTP container | Embedded Jetty 12 (Jakarta Servlet 6) | Bundled in the extension and shaded (relocated) |

**Version policy:** Ghidra only loads an extension cleanly when the extension's `version` matches the running Ghidra version exactly. CI therefore builds **one zip per supported Ghidra release**. v1 supported 12.2 only. Since M6 the matrix also builds the newest 12.1 patch (12.1.4, JDK 21). The same sources compile and pass all tests against 12.1.3 unchanged.

---

## 2. Design goals

| Goal | What it means in practice |
|---|---|
| **Very simple install** | Download one zip, use *File → Install Extensions*, restart, tick one plugin. No Python bridge, no separate process, no pip or npm. |
| **Zero-config connect** | The server starts automatically on `http://127.0.0.1:8790/mcp`. A status window shows a ready-to-paste client command. |
| **Symbols-first tools** | Every tool accepts a symbol name (mangled or demangled, qualified or not) wherever it accepts an address. Results show symbol provenance (PDB, DWARF, analysis, user, default). |
| **High-quality VT** | A "symbols-first" correlation pipeline with normalization of unstable compiler-generated names, conflict resolution, change classification, and a diff report that is useful for patch analysis. |
| **LLM-friendly output** | Bounded output, cursor paging, and stable compact JSON. A small set of well-described tools instead of 80 tiny ones. |
| **Safe by default** | Binds to localhost only, validates the `Origin` header, and keeps destructive operations behind an option. Every write runs in a Ghidra transaction, so the user can undo it. |

Non-goals for v1: debugger integration, Ghidra Server multi-user workflows, remote (non-localhost) access, and BSim database administration.

---

## 3. User experience

### Install (GUI)
1. Download `BangerGhidraMCP-<ext-ver>-ghidra_12.2.zip` from GitHub Releases.
2. In Ghidra, open **File → Install Extensions → `+`**, select the zip, and restart Ghidra.
3. Open any program in **CodeBrowser**. Ghidra asks to configure the newly found plugins; tick **BangerMCP**. (Ghidra only shows this prompt in tools such as CodeBrowser, never in the project window. Power users can also add the plugin to the project window via *File → Configure* so the server runs without CodeBrowser.)
4. The server starts. **Window → BangerMCP Status** shows:
   - URL, state (running/stopped) and the connected request count
   - copy buttons for client configs, for example:
     ```
     claude mcp add --transport http ghidra http://127.0.0.1:8790/mcp
     ```
     plus JSON snippets for other MCP clients.
   - start, stop and restart buttons

### Headless
```
analyzeHeadless <projDir> <projName> -process -noanalysis \
    -postScript BangerMcpServe.java port=8790
```
The script blocks and serves every program in the project until it is stopped with `Ctrl+C` or the `shutdown` tool. This allows CI and batch VT without a GUI.

### Settings (Edit → Tool Options → BangerMCP; stored application-wide in Ghidra preferences)
- Port (default `8790`; can be overridden with the env var `BANGER_MCP_PORT`)
- Auto-start (default on)
- Allow write operations (default **on** for annotations such as rename, comment and retype)
- Allow destructive operations (default **off**: delete, clear and bulk reject)
- Optional bearer token (default off; when enabled it is generated and shown in the status window)
- Maximum output size per tool result (default about 40 KB, after which paging takes over)

---

## 4. Architecture

```
┌──────────────────────── Ghidra JVM ────────────────────────────────┐
│                                                                     │
│  CodeBrowser tool(s) and/or FrontEnd (project window)               │
│  ┌──────────────────────────┐  ┌──────────────────────────┐         │
│  │ BangerMcpPlugin          │  │ BangerMcpPlugin          │  ...    │
│  │  - menu: copy cmd, status│  │  - current program/addr  │         │
│  └───────────┬──────────────┘  └───────────┬──────────────┘         │
│              └──── attach/detach ──────────┘                        │
│  ┌───────────▼──────────────────────────────────────────────────┐   │
│  │ McpServerManager (JVM-wide, ref-counted, owns lifecycle)     │   │
│  └───────────┬──────────────────────────────────────────────────┘   │
│  ┌───────────▼──────────────────────────────────────────────────┐   │
│  │ McpServerHost (no Ghidra deps; also used by headless script) │   │
│  │   Jetty 12 ── /mcp ── ProtocolRouter                         │   │
│  │                        ├─ ModernAdapter (spec 2026-07-28)     │   │
│  │                        └─ LegacyAdapter (2025-xx, stateless)  │   │
│  │   ToolRegistry (transport-agnostic tool definitions)         │   │
│  └───────────┬──────────────────────────────────────────────────┘   │
│              │                                                      │
│  ┌───────────▼──────────────────────────────────────────────────┐   │
│  │ Ghidra services layer                                        │   │
│  │  ProgramResolver  · SymbolResolver · DecompilerPool          │   │
│  │  TxRunner (transactions + undo labels) · JobManager (async)  │   │
│  │  VtEngine (sessions, pipeline, classifier, reports)          │   │
│  └──────────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────┘
```

### Key decisions

1. **One server per JVM, owned by `McpServerManager`.** `BangerMcpPlugin` is an `ApplicationLevelPlugin`, so it can be enabled in CodeBrowser, in the project window (FrontEnd), or in both. Every enabled instance attaches to the same manager, and the server runs while at least one is attached. This means:
   - installation uses Ghidra's automatic "new plugins found" prompt, which only appears in tools such as CodeBrowser; checked in the 12.2 sources, `FrontEndTool` never shows it;
   - tools can open any program in the project (`DomainFile.getDomainObject` with their own consumer), which VT needs because VT always involves two programs;
   - several CodeBrowser windows never fight over the port.

   *(Revised during M0. The original plan put the server in a FrontEnd-only plugin, but that would have required a manual *File → Configure* step.)*

2. **Both protocol generations are served on a single endpoint.** The SDK's modern server rejects a legacy `initialize`, so a small `ProtocolRouter` inspects the `MCP-Protocol-Version` header and the JSON-RPC method. It routes 2026-07-28 traffic to the modern stateless server and older traffic to the legacy stateless server (`McpStatelessSyncServer` with `HttpServletStatelessServerTransport`). Tools are defined once in `ToolRegistry`, and each adapter maps them to its SDK API. This keeps the extension working with old and new clients, and it isolates churn in the modern API, which the SDK says may change before 3.0.

3. **Dependencies are shaded.** The MCP SDK, Jackson, Jetty and Reactor are packed into one relocated jar (`banger.shaded.*`) under `lib/`. Extensions share a classpath with Ghidra and with other extensions, so shading avoids version clashes with Jackson or Jetty jars on that classpath.

4. **Threading model:**
   - Reads run on Jetty worker threads under Ghidra's program locking. Programs are thread-safe for reads.
   - Writes go through `TxRunner`, which wraps each in `program.withTransaction("MCP: <tool>", ...)` so every MCP edit can be undone with its own label.
   - Nothing blocks the Swing EDT. UI navigation uses `Swing.runLater`.
   - `DecompilerPool` keeps a bounded pool of `DecompInterface` objects per program, plus an LRU cache keyed by (program, function entry, modification number).

5. **Long operations run as jobs.** VT correlators and full-program reports return a `job_id` right away. The client then checks `job_status` (progress, current step, partial results) or calls `job_cancel`. Each job runs as a Ghidra `Task` with a `TaskMonitor`, so it also appears in the GUI. This avoids HTTP timeouts and works the same under both protocol generations.

6. **Output discipline.** Every list tool has `limit` and `cursor` parameters. Large text (decompilation, diffs) is truncated at the configured size, with a `next_cursor` to fetch more. Addresses are always `0x`-prefixed hex strings and are always paired with a symbol name.

---

## 5. Tool surface (v1)

About 25 tools in a few groups. Every tool that takes a location accepts `target`, which can be a symbol name, a qualified name (`ns::Class::method`), a mangled name, or an address. Every tool takes `program` (the project path or name of an open program) and defaults to the active program.

### 5.1 Project and program
| Tool | Purpose |
|---|---|
| `list_programs` | Open programs plus project files (path, language, compiler, analyzed?, has symbols?) |
| `program_info` | Image base, format, compiler, hashes, analysis state, and **symbol provenance summary** (PDB loaded? DWARF? count of functions by `SourceType`) |
| `open_program` | Open a project file for MCP use without a UI |
| `symbol_coverage` | Quality report: % of functions with real names, default-named functions, thunks, missing signatures. Use it to decide whether a build counts as symbolized. |

### 5.2 Symbols-first navigation
| Tool | Purpose |
|---|---|
| `search_symbols` | Regex or glob over names (mangled and demangled), with filters for namespace, symbol type, source and external. Paged. |
| `get_symbol` | Full details for one symbol, including all names at that address |
| `list_functions` | Filters: name, namespace or class, size, `has_default_name`, `is_thunk`, source. Paged. |
| `list_namespaces` | Namespace and class tree from PDB or DWARF (classes, methods, vtables) |
| `get_function` | Signature, calling convention, parameters and locals with storage, tags, **source file:line** (from Ghidra's source-file manager when DWARF or PDB line info exists), and caller and callee counts |
| `decompile` | C output with optional line-to-address map. Cached. |
| `disassemble` | Listing for a function or address range |
| `xrefs` | References to and from a target, with symbolized endpoints |
| `call_graph` | Callers and callees to depth N, with a node cap |
| `search_types` / `get_type` | Data types (PDB and DWARF types are rich), as full struct, union or enum definitions in C syntax |
| `search_strings` | Defined strings, each with the functions that reference it |
| `source_lines` | Map address ↔ `file:line` both ways for symbolized builds |

### 5.3 Annotation (writes, each in its own transaction)
As built in M2:
- `rename` covers functions, labels, globals, namespaces and classes. A qualified name moves the symbol into that namespace.
- `set_comment`, and `set_signature`, which takes a C prototype.
- `set_variable` renames or retypes decompiler locals and parameters.
- `set_data_type` (with `force` gated as destructive), and `define_types`, which parses C declarations; the plan's `create_struct_from_c` became this.
- `batch_annotate` applies several edits all-or-nothing, as one undo entry.
- `undo` only undoes MCP-made changes, and `save_program` saves.

Transactions roll back on failure. Ghidra's own `withTransaction(callback)` commits even on an exception. Two other places hold a long-lived transaction that swallows nested ones, and both are handled: `GhidraScript.execute` (the headless script ends it) and `GhidraProject` (the tests reopen programs).

### 5.4 Version tracking
| Tool | Purpose |
|---|---|
| `vt_preflight` | Checks a source and destination pair: same language, both analyzed, symbol coverage on each side, and warnings (for example "destination has no PDB: symbol correlator will be weak") |
| `vt_create_session` / `vt_list_sessions` / `vt_session_info` | Manage `VTSession` objects in the project (`vt_open_session` was merged into `vt_session_info` in M5) |
| `vt_run_pipeline` | **Job.** Runs a named pipeline (`symbols-first` by default, see §6) with thresholds and an auto-accept policy |
| `vt_run_correlator` | **Job.** Runs a single correlator for expert use |
| `vt_matches` | Lists and filters matches by status, correlator, score, confidence, match type, change class, or name |
| `vt_match_detail` | Both functions side by side, a unified **decompiler diff**, an instruction diff, score breakdown, and competing matches |
| `vt_set_status` (`accept` / `reject` / `clear`) | By match ID or by filter. Accepting an unknown pair creates a manual match. Clearing by filter is destructive. (These were three tools before M5.) |
| `vt_apply_markup` | Ports names, signatures, comments, data types, labels and parameter names from source to destination, with configurable apply options |
| `vt_unmatched` | Unmatched functions or data on either side, with ranked **candidate suggestions** |
| `vt_diff_report` | **Job.** A patch-diff summary: identical, unchanged-after-normalization, changed (ranked by change size), added, removed, renamed. Output as Markdown or JSON. |
| `vt_quality_report` | Uses symbol names as ground truth to measure how well each non-symbol correlator agreed with them (see §6.4) |

### 5.5 Utility
`job_status`, `job_cancel`, `current_location` (from CodeBrowser, if the tool plugin is enabled), `goto` (navigates the UI), and `shutdown` (headless only).

Optional MCP **resources**: `ghidra://program/{name}/info`, `.../functions`, `.../strings`, and `vt://session/{name}/report`. Tools stay the primary interface because client support for resources varies.

---

## 6. High-quality version tracking design

Symbolized builds make VT easier than stripped binaries, but naive name matching still goes wrong in predictable ways. The pipeline exists to handle those cases.

### 6.1 The `symbols-first` pipeline
Steps run in order. Each step only considers items that earlier steps left unmatched, except where noted.

| # | Step | Correlator | Policy |
|---|---|---|---|
| 0 | Preflight | Built-in checks | Abort or warn on a language mismatch or an unanalyzed program |
| 1 | **Exact mangled-name match** | Custom `MangledNameCorrelator` | Unique 1:1 matches are auto-accepted. Most precise, because mangled names encode the signature, so overloads are told apart. |
| 2 | **Normalized symbol match** | Custom `NormalizedSymbolNameCorrelator` (§6.2) | 1:1 matches are auto-accepted. 1:N matches are left as candidates for step 6. |
| 3 | Exact function bytes / instructions / mnemonics | Ghidra built-ins | Auto-accept when 1:1 and the names are not in conflict |
| 4 | Duplicate function match | Ghidra built-in | Candidates only |
| 5 | Exact and similar data match | Ghidra built-ins | Auto-accept exact 1:1 |
| 6 | **Reference-based** (combined function and data references) | Ghidra built-in | Accept above a score threshold *and* only when it agrees with neighborhood evidence |
| 7 | **Implied matches** | VT implied-match feature fed by accepted matches | Accept if the vote count reaches *k* (default 2) |
| 8 | Similar symbol name | Ghidra built-in | Candidates only, used for renamed functions |
| 9 | Conflict resolution | Custom | One-to-many → best combined evidence wins: symbol > bytes > refs > implied. The losers are rejected with a reason. |
| 10 | Change classification | Custom (§6.3) | Runs over every accepted function match |

Steps 1 and 2 are custom `VTProgramCorrelatorFactory` extension points. They appear in Ghidra's own VT GUI as well, so users gain from them even without MCP.

### 6.2 Name normalization for unstable compiler names
Rules that strip parts of a name that change between builds even when the code does not:
- MSVC anonymous namespaces: `?A0x1b2c3d4e` → `?A0x*`; GCC and Clang: `(anonymous namespace)` and `_GLOBAL__N_1`.
- Lambda and closure ordinals: `<lambda_3>`, `$_7`, `{lambda()#2}` → ordinal-free, then resolved by signature and references.
- Compiler-generated local labels and thunks: `$LN12`, `__thunk_*`, `_ZThn*` adjustor thunks are matched through their target.
- Static-local guards and dynamic initializers: `` `dynamic initializer for 'x'' ``, `$S1`, `_GLOBAL__sub_I_*`.
- Template instantiations: compared on the canonical demangled form.
- **Identical COMDAT folding (ICF):** many symbols at one address. All names count as a set, and the match is made on set overlap.
- Ghidra default names (`FUN_`, `DAT_`, `LAB_`, `thunk_FUN_`) are **never** treated as symbol evidence.

Normalization rules live in a data file (`normalization-rules.json`) so they can be extended without code changes. Each rule has unit tests.

### 6.3 Change classification (per accepted match)
| Class | Test |
|---|---|
| `identical` | Same bytes |
| `relocated-only` | Bytes differ only in address or relocation operands (instructions compared with operands normalized) |
| `codegen-only` | Different instructions but the same normalized decompiler output (P-code or decompiled C hash with variable names and constants masked) |
| `changed` | Decompiler output differs. Scored by diff size and by changed calls, constants and branches. |
| `signature-changed` | Parameter or return type, or calling convention, differs |

`vt_diff_report` ranks `changed` functions by score. For each one it shows the changed callees and string or constant deltas, which is the core output for patch analysis.

### 6.4 Measuring quality
In symbolized builds, function names give **near-ground-truth**. `vt_quality_report`:
- runs the non-symbol correlators (steps 3–8) blind;
- compares their proposals against the symbol-based matches;
- reports precision and recall per correlator and per score bucket, so thresholds can be tuned from evidence.

This also lets us regression-test the pipeline in CI (§8).

---

## 7. Repository layout

```
BangerGhidraMCP/
├─ PLAN.md
├─ README.md                      # install in 4 steps + client snippets
├─ LICENSE                        # MIT
├─ extension.properties           # name, description, author, version=@extversion@
├─ Module.manifest
├─ build.gradle                   # applies Ghidra's buildExtension.gradle + shadow
├─ settings.gradle
├─ gradle.properties              # GHIDRA_INSTALL_DIR (or env var)
├─ data/
│  └─ normalization-rules.json
├─ ghidra_scripts/
│  └─ BangerMcpServe.java         # headless entry point
├─ src/main/java/banger/mcp/
│  ├─ BangerMcp.java  (assembles tool groups + server)
│  ├─ plugin/    BangerMcpPlugin, McpServerManager, McpStatusProvider, McpOptions
│  ├─ server/    McpServerHost, ProtocolRouter, ModernAdapter, LegacyAdapter,
│  │             ToolRegistry, ToolDef, OriginFilter, TokenFilter
│  ├─ ghidra/    ProgramResolver, SymbolResolver, DecompilerPool, TxRunner, JobManager, Paging
│  ├─ tools/     ProgramTools, SymbolTools, FunctionTools, DecompileTools, XrefTools,
│  │             TypeTools, AnnotateTools, VtTools, JobTools
│  └─ vt/        SymbolsFirstPipeline, MangledNameCorrelatorFactory,
│                NormalizedSymbolNameCorrelatorFactory, NameNormalizer,
│                ConflictResolver, ChangeClassifier, DiffReport, QualityReport
├─ src/test/java/...              # unit + Ghidra headless integration tests
├─ test-fixtures/                 # sources + build scripts for VT fixture pairs
└─ .github/workflows/
   ├─ ci.yml                      # build + test + smoke over supported Ghidra versions (also called by release.yml)
   ├─ release.yml                 # v* tag: runs ci.yml, then publishes one immutable release
   └─ ghidra-watch.yml            # weekly: open an issue when a new Ghidra release appears
```

---

## 8. Testing strategy

| Level | What |
|---|---|
| Unit | `NameNormalizer` rules, paging and truncation, `ProtocolRouter` routing, `ChangeClassifier` on synthetic inputs |
| Ghidra integration | `AbstractGhidraHeadlessIntegrationTest` with `ProgramBuilder` programs: symbol resolution, decompile, writes and undo |
| MCP end-to-end | Start `McpServerHost` headless and call it with the SDK's **legacy and modern clients**; snapshot-test the tool list and the result shapes |
| Protocol conformance | Run the official MCP server conformance scenarios against `/mcp` |
| VT golden tests | Fixture pairs built in CI with DWARF debug info: (a) a small C++ project, v1 vs v2 with known edits, built with Clang and GCC; (b) zlib 1.3 vs 1.3.1. Assert precision/recall thresholds and expected `changed` functions. MSVC+PDB fixtures come later (M6). |
| Install smoke | CI downloads Ghidra 12.2, installs the built zip into `Extensions/`, runs headless `BangerMcpServe.java`, and checks `list_programs` |

---

## 9. Milestones

| M | Deliverable | Done when |
|---|---|---|
| **M0: Skeleton** ✅ | Gradle build on Ghidra 12.2 / JDK 25, shaded deps, plugin starts Jetty, `ping` + `list_programs`, headless script | Done: SDK legacy and modern clients pass end-to-end tests; headless smoke test in real Ghidra 12.2 passes. GUI install with Claude Code not yet verified by hand. |
| **M1: Core read tools** ✅ | §5.1, §5.2, paging, decompiler pool and cache, status window with copy snippets | Done: 21 integration tests pass in an in-process headless Ghidra on an MSVC+PDB fixture, including concurrent decompiles; all 18 tools verified over HTTP in headless Ghidra 12.2. Status window not yet checked by hand in the GUI. |
| **M2: Writes and context** ✅ | §5.3, tool plugin (current location, goto), options panel, Origin and token filters | Done: 15 write integration tests (undo, all-or-nothing batches, policy gates, decompiler variable edits); undo, rollback, token and policy verified over HTTP in headless Ghidra 12.2. GUI-only parts (current_location, goto, options panel) not yet checked by hand. |
| **M3: VT foundation** ✅ | Session tools, built-in correlators as jobs, `vt_matches`, `vt_match_detail`, accept/reject, markup apply | Done: an 8-step v1→v2 workflow test (annotate, correlate, review, accept, transfer markup, undo, save, reopen) passes, and the VT flow was verified over HTTP in headless Ghidra 12.2. Learned: Ghidra's markup apply ignores its action argument and reads only options, so the action is converted into options; session and destination share one undo history (undo names get an `<object>: ` prefix). |
| **M4: Symbols-first VT** ✅ | Custom correlators, normalizer, pipeline, conflict resolver, change classifier, `vt_diff_report` | Done on the MSVC+PDB fixture pair: **100% precision, 100% recall** (74/74 function pairs, 0 wrong), measured against ground truth computed independently from the PDB names plus the known rename. The diff report finds exactly the 3 changed functions, the 1 added function and the 1 rename, with no false "changed". Verified in headless Ghidra 12.2 with the built zip (custom correlators discovered from the shaded jar). Caveat: one small fixture; DWARF and larger real-world pairs are M5/M6. |
| **M5: Quality and polish** ✅ (no release) | `vt_quality_report`, `vt_unmatched` suggestions, headless script, MCP resources, README with GIF | Done: quality report (blind replay of bytes/instructions/mnemonics/data against name truth, by size, plus a session audit), `vt_unmatched` with call-graph, proposal and name evidence, manual matches, the headless `shutdown` tool, ELF+DWARF fixtures (built with zig locally, g++ in CI), the DWARF pipeline at **100% precision and recall over 470 function pairs**, the install smoke test (passes locally against the built zip), CI and an **immutable-release** workflow, and the weekly Ghidra watcher. The release job runs once all builds finish. It checks the tag against `extVersion`, attaches every asset to a draft, publishes once, and verifies the release attestation. It never leaves a mutable release published. Not done: **CI has never run** (no commits or remote by choice); **no v1.0.0** (needs a tag); MCP resources deferred (tools cover the same data; client support varies); no GIF. |
| **M6 (stretch)** ✅ | Optional BSim-backed suggestions for unmatched functions; MSVC+PDB VT fixtures (Windows CI runner); a 12.1.x build in the matrix | Done. **Ghidra 12.1.x:** the same sources pass all 80 tests and the install smoke test on 12.1.3 with JDK 21, and the matrix gained 12.1.4. **BSim:** a proposals-only `bsim_candidates` pipeline step (87 proposals on the MSVC pair, 504 on DWARF, under 7 s); precision and recall stay at 100%, and `vt_unmatched` cites BSim as a reason. **Windows CI:** a job builds the MSVC+PDB fixtures (Visual Studio found with vswhere), runs the MSVC-only tests and smoke-tests a PE+PDB pair. It passed on GitHub in its first run. |
| **M7: 64-bit ↔ 32-bit** ✅ | Version tracking across x86-64 and x86: cross-arch preflight and pipeline profile, vtable-slot and string-reference correlators, architecture-neutral mangled-name keys, `vt_port_types` (re-layout for the pointer size), cross-arch markup (calling conventions kept, types ported), consistent/changed diff classes | Done on two cross-arch fixture pairs. **MSVC x64 → x86 (PDB):** pipeline 71/71 pairs, 0 wrong. **ELF x86-64 → i386 (DWARF, Itanium vtables):** pipeline 441/441, 0 wrong. Run alone, the vtable and string correlators make no wrong matches on either pair (vtables: 11 and 256 confirmed). Type porting turns `{ void *p; int n; }` from 16 into 8 bytes, for C-parsed, PDB and DWARF structs. Fixed on the way: Ghidra returns forced-apply options as a copy for most markup types, so forced signature replacement never took effect before. Not done: label markup inside functions across architectures (needs an instruction-level address correlator between instruction sets). CI installs g++-multilib for the i386 fixture; not yet run on GitHub. |

---

## 10. Risks and mitigations

| Risk | Mitigation |
|---|---|
| The SDK's modern API may change before 3.0 | Tools are defined only in `ToolRegistry`, behind thin adapters. Pin the SDK version and upgrade deliberately. |
| Clients split between legacy and 2026-07-28 protocols | `ProtocolRouter` serves both on one URL |
| Dependency clashes on Ghidra's classpath | Shade and relocate everything. The CI install smoke test runs with other popular extensions present. |
| VT internals (`ghidra.feature.vt.*`) change between Ghidra releases | CI matrix against each supported release, plus the weekly release watcher. VT access is wrapped in `VtEngine`. |
| Ghidra rejects or warns on an extension version mismatch | One zip per Ghidra version; the release names include the Ghidra version |
| Deadlocks between the EDT and program locks | No EDT work on request threads; UI calls use `Swing.runLater` only |
| Huge outputs overflow LLM context | Hard byte caps, cursors, and `summary` modes on report tools |
| Local security: DNS rebinding, other local processes | Bind to 127.0.0.1, strict `Origin` check, optional bearer token, destructive ops off by default |
| Port clash with other Ghidra MCP servers already installed | Default port 8790 (not 8080 or 8089); the port is configurable; a clear error appears in the status window |

---

## 11. Decisions (resolved 2026-11-28)

1. **Names:** the zip is `BangerGhidraMCP` and the MCP server name is `banger-ghidra`.
2. **Version support:** v1 supports Ghidra 12.2 only (extended to 12.1.x in M6).
3. **Write defaults:** annotation writes are **on** by default. Destructive operations stay off.
4. **Fixture toolchains:** DWARF fixtures (Clang/GCC on Linux CI) are enough for v1. MSVC/PDB fixtures are deferred to the M6 stretch.
5. **License:** MIT.
