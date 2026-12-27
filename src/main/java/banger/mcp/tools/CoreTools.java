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
import banger.mcp.ghidra.ProgramResolver.ProjectScope;
import banger.mcp.server.Page;
import banger.mcp.server.Schema;
import banger.mcp.server.ToolArgs;
import banger.mcp.server.ToolDef;
import banger.mcp.server.ToolException;
import banger.mcp.server.ToolRegistry;
import banger.mcp.server.ToolResult;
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

/** Program inventory, headless shutdown and the symbol quality figures VT preflight reports. */
public final class CoreTools {

	private CoreTools() {
	}

	public static void register(ToolRegistry registry, GhidraContext ctx) {
		if (!ctx.env().hasUserInterface()) {
			registry.register(new ToolDef("shutdown", "Shut down headless server",
				"Stops this server. Unsaved changes are lost; call save_program, or " +
					"vt_save_session through version_tracking, first.",
				Schema.empty(), ToolDef.Hints.SERVER_CONTROL, args -> {
					if (!ctx.env().requestShutdown()) {
						throw new ToolException(
							"This server cannot be stopped by a client. Stop it " +
								"where it was started.");
					}
					return ToolResult.json(Map.of("stopping", true));
				}));
		}

		registry.register(new ToolDef("list_programs", "List programs",
			"Lists the programs (binaries) in the user's Ghidra project, open or not, with the " +
				"active one. Call it first for any decompilation or reverse engineering task.",
			Match.args(Schema.object(), "the project path")
					.bool("open_only", "Default false.")
					.paging(100)
					.build(),
			ToolDef.Hints.READ_ONLY, args -> listPrograms(ctx, args)));

		registry.register(new ToolDef("program_info", "Program info",
			"Format, language, compiler, hashes, memory blocks, debug info (PDB or DWARF), and " +
				"how much of the program is named (symbolized, partial or stripped).",
			Schema.object().program().build(),
			ToolDef.Hints.READ_ONLY, args -> programInfo(ctx.program(args))));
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
		out.putAll(naming(p));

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

	/**
	 * Where a function's name comes from. A thunk's name is derived from its target (source
	 * "default"), so the target's name is what counts; imports are named by the import table.
	 */
	private static SourceType nameSource(Function f) {
		Function target = f.isThunk() ? f.getThunkedFunction(true) : null;
		if (target == null) {
			return f.getSymbol().getSource();
		}
		SourceType source = target.getSymbol().getSource();
		return target.isExternal() && source == SourceType.DEFAULT ? SourceType.IMPORTED : source;
	}

	private static String verdict(double namedRatio, boolean hasDebug) {
		if (namedRatio >= 0.8 && hasDebug) {
			return "symbolized";
		}
		return namedRatio >= 0.3 || hasDebug ? "partial" : "stripped";
	}

	private static double round(double ratio) {
		return Math.round(ratio * 1000) / 1000.0;
	}

	/** The verdict of {@link #coverage} without its slower signature and source-line counts. */
	private static Map<String, Object> naming(Program p) {
		int total = 0, named = 0;
		for (Function f : p.getFunctionManager().getFunctions(true)) {
			if (!isLinkerStub(p, f)) {
				total++;
				if (nameSource(f) != SourceType.DEFAULT) {
					named++;
				}
			}
		}
		double ratio = total == 0 ? 0 : (double) named / total;
		Map<String, Object> debug = debugInfo(p);
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("named_functions", named);
		m.put("named_ratio", round(ratio));
		m.put("verdict", verdict(ratio, (Boolean) debug.get("pdb_loaded") ||
			(Boolean) debug.get("dwarf_loaded")));
		return m;
	}

	/** Symbol quality figures for one program, for version tracking preflight. */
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
			if (f.isThunk()) {
				thunks++;
			}
			SourceType source = nameSource(f);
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

		List<String> notes = new ArrayList<>();
		if (!hasDebug) {
			notes.add(
				"No PDB or DWARF was applied; names come from exports, symbol tables or analysis only.");
		}
		if (!GhidraProgramUtilities.isAnalyzed(p)) {
			notes.add("The program has not been auto-analyzed; function counts are incomplete.");
		}
		if (withLines == 0 && hasDebug) {
			notes.add("No source-line mapping is present.");
		}

		Map<String, Object> sources = new LinkedHashMap<>();
		for (SourceType s : SourceType.values()) {
			sources.put(Fmt.source(s), bySource.getOrDefault(s, 0));
		}
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("program", p.getName());
		out.put("verdict", verdict(namedRatio, hasDebug));
		out.put("functions", total);
		out.put("named_functions", named);
		out.put("named_ratio", round(namedRatio));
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
