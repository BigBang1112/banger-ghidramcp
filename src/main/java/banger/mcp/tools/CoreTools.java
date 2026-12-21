package banger.mcp.tools;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import banger.mcp.ghidra.Fmt;
import banger.mcp.ghidra.GhidraContext;
import banger.mcp.ghidra.Jobs;
import banger.mcp.ghidra.ProgramResolver.ProjectScope;
import banger.mcp.server.Page;
import banger.mcp.server.Schema;
import banger.mcp.server.ServerInfo;
import banger.mcp.server.ToolArgs;
import banger.mcp.server.ToolDef;
import banger.mcp.server.ToolException;
import banger.mcp.server.ToolRegistry;
import banger.mcp.server.ToolResult;
import ghidra.framework.Application;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainFolder;
import ghidra.framework.model.Project;
import ghidra.framework.options.Options;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.sourcemap.SourceFileManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.util.GhidraProgramUtilities;

/** Server health, program inventory and the "how good are the symbols" report. */
public final class CoreTools {

	private CoreTools() {
	}

	public static void register(ToolRegistry registry, GhidraContext ctx) {
		registry.register(new ToolDef("ping", "Ping",
			"Checks that the Ghidra MCP server is reachable. Returns the extension and Ghidra " +
				"versions, the active project name, and the background jobs still running.",
			Schema.empty(), ToolDef.Hints.READ_ONLY, args -> ping(ctx)));

		registry.register(new ToolDef("shutdown", "Shut down headless server",
			"Stops a headless server (started with the BangerMcpServe.java script) after this " +
				"reply. Unsaved changes are lost; call save_program or vt_save_session first. Not " +
				"available in the Ghidra GUI.",
			Schema.empty(), ToolDef.Hints.SERVER_CONTROL, args -> {
				if (!ctx.env().requestShutdown()) {
					throw new ToolException(
						"shutdown only works for headless servers; in Ghidra use " +
							"Tools > BangerMCP or disable the plugin.");
				}
				return ToolResult.json(Map.of("stopping", true));
			}));

		registry.register(new ToolDef("list_programs", "List programs",
			"Lists the programs (binaries: executables, libraries, firmware) in the user's " +
				"Ghidra project, including ones that are not open. A good first call for any " +
				"decompilation or reverse engineering task: they are already loaded, so no file " +
				"path is needed. Each entry has the project path (use it as the 'program' " +
				"argument of other tools), whether it is open, and its language and compiler. " +
				"Use project_id as expected_project on follow-up calls. active_program is the " +
				"current GUI program's path, or null. Paged.",
			Match.args(Schema.object(), "the project path")
					.bool("open_only", "Only list programs that are open. Default false.")
					.paging(100)
					.build(),
			ToolDef.Hints.READ_ONLY, args -> listPrograms(ctx, args)));

		registry.register(new ToolDef("program_info", "Program info",
			"Summary of one program: format, language, compiler, image base, hashes, memory " +
				"blocks, analysis state, and whether debug info (PDB or DWARF) was applied. " +
				"Call symbol_coverage to judge symbol quality in detail.",
			Schema.object().program().build(),
			ToolDef.Hints.READ_ONLY, args -> programInfo(ctx.program(args))));

		registry.register(new ToolDef("open_program", "Open program",
			"Opens a program from the project for use by other tools without opening it in a " +
				"Ghidra window. Other tools open programs on demand anyway; use this to check a " +
				"path or to keep a program loaded.",
			Schema.object()
					.string("path", "Project path or file name, from list_programs.")
					.required("path")
					.build(),
			ToolDef.Hints.READ_ONLY, args -> {
				Program p = ctx.programs().resolve(args.requireString("path"));
				return programInfo(p);
			}));

		registry.register(new ToolDef("symbol_coverage", "Symbol coverage",
			"Measures how well a program is symbolized: how many functions have real names " +
				"(by source: imported from PDB/DWARF/exports, analysis, user) versus default " +
				"FUN_ names, how many have signatures and source-line info, and gives a verdict " +
				"(symbolized / partial / stripped). Use it first to decide how far to trust names.",
			Schema.object().program().build(),
			ToolDef.Hints.READ_ONLY, args -> ToolResult.json(coverage(ctx.program(args)))));
	}

	private static ToolResult ping(GhidraContext ctx) {
		ProjectScope scope = ctx.programs().projectScope();
		Project project = scope.project();
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("server", ServerInfo.NAME);
		out.put("extension_version", ServerInfo.extensionVersion());
		out.put("ghidra_version", Application.getApplicationVersion());
		out.put("project", project == null ? null : project.getName());
		out.put("project_id", scope.id());
		// So a client that hears nothing for a while can see the server is busy, not hung.
		List<Map<String, Object>> running = new ArrayList<>();
		for (Jobs.Job j : ctx.jobs().list()) {
			if (j.isRunning()) {
				Map<String, Object> d = new LinkedHashMap<>();
				d.put("job_id", j.id());
				d.put("name", j.name());
				d.put("activity", j.activity());
				d.put("elapsed_seconds", j.elapsedSeconds());
				running.add(d);
			}
		}
		out.put("running_jobs", running);
		return ToolResult.json(out);
	}

	private static ToolResult listPrograms(GhidraContext ctx, ToolArgs args) {
		ProjectScope scope = ctx.programs().projectScope();
		Project project = scope.project();
		if (project == null) {
			throw new ToolException("No Ghidra project is open. Open a project in Ghidra first.");
		}
		var matcher = Match.from(args);
		boolean openOnly = args.bool("open_only", false);

		Set<String> openPaths = new HashSet<>();
		List<Program> open = ctx.programs().openPrograms(scope.id());
		for (Program p : open) {
			openPaths.add(p.getDomainFile().getPathname());
		}

		List<DomainFile> files = new ArrayList<>();
		collectPrograms(project.getProjectData().getRootFolder(), files);
		files.sort(Comparator.comparing(DomainFile::getPathname));

		List<Map<String, Object>> rows = new ArrayList<>();
		for (DomainFile df : files) {
			String path = df.getPathname();
			boolean isOpen = openPaths.contains(path);
			if ((openOnly && !isOpen) || !matcher.test(path)) {
				continue;
			}
			Map<String, String> meta = df.getMetadata();
			Map<String, Object> row = new LinkedHashMap<>();
			row.put("path", path);
			row.put("name", df.getName());
			row.put("open", isOpen);
			row.put("language", meta.get("Language ID"));
			row.put("compiler", meta.get("Compiler ID"));
			row.put("format", meta.get("Executable Format"));
			rows.add(row);
		}
		Program active = ctx.env().activeProgram();
		Map<String, Object> context = new LinkedHashMap<>();
		context.put("project", project.getName());
		context.put("project_id", scope.id());
		context.put("active_program", active != null && !active.isClosed() && open.contains(active)
				? active.getDomainFile().getPathname()
				: null);
		return ToolResult.json(Page.ofProject("programs", rows, args, context, scope.id()));
	}

	private static void collectPrograms(DomainFolder folder, List<DomainFile> out) {
		for (DomainFile df : folder.getFiles()) {
			if (Program.class.isAssignableFrom(df.getDomainObjectClass())) {
				out.add(df);
			}
		}
		for (DomainFolder sub : folder.getFolders()) {
			collectPrograms(sub, out);
		}
	}

	static ToolResult programInfo(Program p) {
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("name", p.getName());
		out.put("path", p.getDomainFile().getPathname());
		out.put("format", p.getExecutableFormat());
		out.put("language", p.getLanguageID().getIdAsString());
		out.put("compiler", p.getCompilerSpec().getCompilerSpecID().getIdAsString());
		out.put("processor", p.getLanguage().getProcessor().toString());
		out.put("endian", p.getLanguage().isBigEndian() ? "big" : "little");
		out.put("pointer_size", p.getDefaultPointerSize());
		out.put("image_base", Fmt.addr(p.getImageBase()));
		out.put("executable_path", p.getExecutablePath());
		out.put("md5", p.getExecutableMD5());
		out.put("sha256", p.getExecutableSHA256());
		out.put("analyzed", GhidraProgramUtilities.isAnalyzed(p));
		out.putAll(debugInfo(p));
		int external = 0;
		for (Function f : p.getFunctionManager().getExternalFunctions()) {
			external++;
		}
		out.put("functions", p.getFunctionManager().getFunctionCount() - external);
		out.put("external_functions", external);
		out.put("symbols", p.getSymbolTable().getNumSymbols());

		List<Map<String, Object>> blocks = new ArrayList<>();
		for (MemoryBlock b : p.getMemory().getBlocks()) {
			Map<String, Object> m = new LinkedHashMap<>();
			m.put("name", b.getName());
			m.put("start", Fmt.addr(b.getStart()));
			m.put("size", b.getSize());
			m.put("perms",
				(b.isRead() ? "r" : "-") + (b.isWrite() ? "w" : "-") + (b.isExecute() ? "x" : "-"));
			if (!b.isInitialized()) {
				m.put("initialized", false);
			}
			blocks.add(m);
		}
		out.put("memory_blocks", blocks);
		return ToolResult.json(out);
	}

	/** Memory blocks that hold only linker-generated call stubs (ELF PLT, Mach-O stubs, ...) or import placeholders (the EXTERNAL block Ghidra creates for ELF imports). */
	private static final java.util.Set<String> STUB_BLOCKS =
		java.util.Set.of(".plt", ".plt.got", ".plt.sec",
			".iplt", ".plt.bnd", "__stubs", "__stub_helper", "__auth_stubs", ".MIPS.stubs",
			".glink", "EXTERNAL");

	static boolean isLinkerStub(Program p, Function f) {
		MemoryBlock b = p.getMemory().getBlock(f.getEntryPoint());
		return b != null && STUB_BLOCKS.contains(b.getName());
	}

	/** Debug-info flags recorded by Ghidra's PDB and DWARF analyzers. */
	static Map<String, Object> debugInfo(Program p) {
		Options info = p.getOptions(Program.PROGRAM_INFO);
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("pdb_loaded", info.getBoolean("PDB Loaded", false));
		m.put("dwarf_loaded", info.getBoolean("DWARF Loaded", false));
		String pdbFile = info.getString("PDB File", null);
		if (pdbFile != null) {
			m.put("pdb_file", pdbFile);
		}
		m.put("source_files", p.getSourceFileManager().getMappedSourceFiles().size());
		return m;
	}

	/** Symbol quality figures for one program (also used by version tracking preflight). */
	public static Map<String, Object> coverage(Program p) {
		SourceFileManager sfm = p.getSourceFileManager();
		Map<SourceType, Integer> bySource = new EnumMap<>(SourceType.class);
		int total = 0, thunks = 0, withSignature = 0, withLines = 0, stubs = 0;
		List<Map<String, Object>> unnamed = new ArrayList<>();
		for (Function f : p.getFunctionManager().getFunctions(true)) {
			// Linker stubs (e.g. lazy-binding PLT entries) never have names to recover; they
			// would make a fully symbolized ELF look half named.
			if (isLinkerStub(p, f)) {
				stubs++;
				continue;
			}
			total++;
			// A thunk's name is derived from its target (source "default"), so the target's
			// name is what counts; imports are named by the import table.
			SourceType source = f.getSymbol().getSource();
			if (f.isThunk()) {
				thunks++;
				Function target = f.getThunkedFunction(true);
				if (target != null) {
					source =
						target.isExternal() && target.getSymbol().getSource() == SourceType.DEFAULT
								? SourceType.IMPORTED
								: target.getSymbol().getSource();
				}
			}
			bySource.merge(source, 1, Integer::sum);
			if (source == SourceType.DEFAULT && unnamed.size() < 10) {
				Map<String, Object> u = Fmt.funcRef(f);
				MemoryBlock b = p.getMemory().getBlock(f.getEntryPoint());
				u.put("block", b == null ? null : b.getName());
				unnamed.add(u);
			}
			if (f.getSignatureSource() != SourceType.DEFAULT) {
				withSignature++;
			}
			if (sfm.intersectsSourceMapEntry(f.getBody())) {
				withLines++;
			}
		}
		int named = total - bySource.getOrDefault(SourceType.DEFAULT, 0);
		int fromDebugOrExports = bySource.getOrDefault(SourceType.IMPORTED, 0);
		Map<String, Object> debug = debugInfo(p);
		boolean hasDebug = (Boolean) debug.get("pdb_loaded") || (Boolean) debug.get("dwarf_loaded");
		double namedRatio = total == 0 ? 0 : (double) named / total;

		String verdict;
		List<String> notes = new ArrayList<>();
		if (namedRatio >= 0.8 && hasDebug) {
			verdict = "symbolized";
		}
		else if (namedRatio >= 0.3 || hasDebug) {
			verdict = "partial";
		}
		else {
			verdict = "stripped";
		}
		if (!hasDebug) {
			notes.add(
				"No PDB or DWARF was applied; names come from exports, symbol tables or analysis only.");
		}
		if (!GhidraProgramUtilities.isAnalyzed(p)) {
			notes.add("The program has not been auto-analyzed; function counts are incomplete.");
		}
		if (withLines == 0 && hasDebug) {
			notes.add("No source-line mapping is present; source_lines will return nothing.");
		}

		Map<String, Object> sources = new LinkedHashMap<>();
		for (SourceType s : SourceType.values()) {
			sources.put(Fmt.source(s), bySource.getOrDefault(s, 0));
		}
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("program", p.getName());
		out.put("verdict", verdict);
		out.put("functions", total);
		out.put("named_functions", named);
		out.put("named_ratio", Math.round(namedRatio * 1000) / 1000.0);
		out.put("names_from_debug_or_exports", fromDebugOrExports);
		out.put("names_by_source", sources);
		out.put("thunks", thunks);
		out.put("linker_stubs_excluded", stubs);
		out.put("default_named_examples", unnamed);
		out.put("with_signature", withSignature);
		out.put("with_source_lines", withLines);
		out.putAll(debug);
		out.put("notes", notes);
		return out;
	}
}
