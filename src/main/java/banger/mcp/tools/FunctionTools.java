package banger.mcp.tools;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Predicate;

import banger.mcp.ghidra.DecompilerPool.Decompiled;
import banger.mcp.ghidra.Fmt;
import banger.mcp.ghidra.GhidraContext;
import banger.mcp.ghidra.Targets;
import banger.mcp.server.Page;
import banger.mcp.server.Schema;
import banger.mcp.server.ToolArgs;
import banger.mcp.server.ToolDef;
import banger.mcp.server.ToolException;
import banger.mcp.server.ToolRegistry;
import banger.mcp.server.ToolResult;
import ghidra.program.database.sourcemap.SourceFile;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionTag;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.sourcemap.SourceFileManager;
import ghidra.program.model.sourcemap.SourceMapEntry;
import ghidra.program.model.sourcemap.SourceMapEntryIterator;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.task.TaskMonitor;

/** Function listing, details, decompilation, disassembly, references and call graphs. */
public final class FunctionTools {

	private static final int DEFAULT_DECOMPILE_LINES = 400;
	private static final int DEFAULT_INSTRUCTIONS = 300;
	private static final int MAX_INSTRUCTIONS = 3000;
	private static final int RELATED_LIMIT = 50;
	private static final int MAX_RELATED = 500;
	/** Most targets one get_function or decompile call accepts. */
	static final int MAX_BATCH = 50;
	private static final int BATCH_DECOMPILE_LINES = 60;
	private static final int BATCH_TIMEOUT_SECONDS = 15;
	private static final com.google.gson.Gson GSON = new com.google.gson.Gson();
	/**
	 * A decompile batch stops starting functions after this long and lists the rest, so the
	 * call returns before clients give up on it (some do after 60 seconds).
	 */
	static final long BATCH_TIME_BUDGET_MILLIS = 40_000;
	/** Decompilers per program in {@link banger.mcp.ghidra.DecompilerPool}. */
	private static final int BATCH_WORKERS = 2;

	private FunctionTools() {
	}

	public static void register(ToolRegistry registry, GhidraContext ctx) {
		registry.register(new ToolDef("list_functions", "List functions",
			"Lists functions with qualified name, entry address, size and name source. Filter by " +
				"name, namespace/class, size, or default (FUN_) names. Paged.",
			Match.args(Schema.object().program(), "qualified function names")
					.string("namespace",
						"Only functions in this namespace or class (qualified, e.g. 'fixture::Circle'), including nested ones.")
					.integer("min_size", "Minimum body size in bytes.")
					.integer("max_size", "Maximum body size in bytes.")
					.bool("default_names_only",
						"Only functions still named FUN_... (unrecovered names).")
					.bool("include_thunks", "Include thunks. Default true.")
					.bool("include_external",
						"Include external (imported) functions. Default false.")
					.bool("include_signature", "Add each function's prototype. Default false.")
					.choice("sort", "Order of results. Default address.", "address", "name", "size")
					.paging(100)
					.build(),
			ToolDef.Hints.READ_ONLY, args -> listFunctions(ctx.program(args), args)));

		registry.register(new ToolDef("get_function", "Get function",
			"Details of one function in a binary: signature, calling convention, parameters and " +
				"locals with storage, thunk target, tags, comment, source file:line (when line " +
				"info exists), and its callers and callees. Pair it with decompile to work out " +
				"what a function does. Several functions at once with 'targets'; 'brief' keeps " +
				"only name, signature, size, callers and callees.",
			Schema.object()
					.program()
					.targets("Function to describe (or any address inside it)", MAX_BATCH)
					.bool("brief",
						"Only name, signature, size, callers and callees. Default false.")
					.integer("max_related", "Callers and callees listed (each still counted in " +
						"full): default " + RELATED_LIMIT + ", 0-" + MAX_RELATED + ".")
					.build(),
			ToolDef.Hints.READ_ONLY, args -> getFunctions(ctx.program(args), args)));

		registry.register(new ToolDef("decompile", "Decompile",
			"Decompiles a function of a binary to C pseudocode with Ghidra's decompiler. The " +
				"tool for any decompilation, reverse engineering or 'what does this function " +
				"do' question. Takes a function name or an address; current_location gives the " +
				"function the user is looking at. Results are cached until the program changes. " +
				"Long output is split into pages of lines; pass next_cursor back as 'cursor'. " +
				"Set with_addresses to prefix each line with the lowest address it maps to. " +
				"'targets' decompiles several functions in one call (the first max_lines of " +
				"each; cursor then does not apply), for example to skim or compare many.",
			Schema.object()
					.program()
					.targets("Function to decompile (or any address inside it)", MAX_BATCH)
					.bool("with_addresses", "Prefix lines with their address. Default false.")
					.integer("max_lines",
						"Lines per page (default " + DEFAULT_DECOMPILE_LINES + "; with targets, " +
							"lines per function, default " + BATCH_DECOMPILE_LINES + ").")
					.string("cursor", "next_cursor from a previous call.")
					.integer("timeout_seconds", "Decompiler timeout per function (default 60; " +
						"with targets " + BATCH_TIMEOUT_SECONDS + ").")
					.build(),
			ToolDef.Hints.READ_ONLY, args -> decompile(ctx, ctx.program(args), args)));

		registry.register(new ToolDef("disassemble", "Disassemble",
			"Disassembly (assembly / machine code instructions) of a binary, with labels, " +
				"comments and resolved names. If target is a function, lists its body; otherwise " +
				"lists 'count' instructions from the address. Paged by cursor. For readable " +
				"logic, decompile is usually better.",
			Schema.object()
					.program()
					.target("Function or address to disassemble")
					.integer("count",
						"Instructions per page (default " + DEFAULT_INSTRUCTIONS + ", max " +
							MAX_INSTRUCTIONS + ").")
					.bool("include_bytes", "Show instruction bytes. Default false.")
					.string("cursor", "next_cursor from a previous call.")
					.build(),
			ToolDef.Hints.READ_ONLY, args -> disassemble(ctx.program(args), args)));

		registry.register(new ToolDef("xrefs", "Cross references",
			"References to and/or from a target. For a function, 'to' means callers and other " +
				"references to its entry; 'from' means everything its body references (calls, " +
				"data, strings), excluding jumps within the function. Paged.",
			Schema.object()
					.program()
					.target("Function, data or address")
					.choice("direction", "Which references. Default to.", "to", "from", "both")
					.paging(100)
					.build(),
			ToolDef.Hints.READ_ONLY, args -> xrefs(ctx.program(args), args)));

		registry.register(new ToolDef("call_graph", "Call graph",
			"Callers and/or callees of a function, breadth-first to a depth, as nodes and edges.",
			Schema.object()
					.program()
					.target("Root function")
					.choice("direction", "Default callees.", "callees", "callers", "both")
					.integer("depth", "Levels to expand (default 2, max 6).")
					.integer("max_nodes", "Stop after this many nodes (default 150, max 1000).")
					.build(),
			ToolDef.Hints.READ_ONLY, args -> callGraph(ctx.program(args), args)));

		registry.register(new ToolDef("source_lines", "Source lines",
			"Maps between addresses and source file:line using debug line info (DWARF or PDB). " +
				"Pass 'target' (function or address) for its lines; or 'file' (+ 'line', optional " +
				"'line_end') for the addresses of those lines; or nothing to list source files.",
			Schema.object()
					.program()
					.string("target", "Function or address to map to source lines.")
					.string("file", "Source file path or a suffix of it, e.g. 'fixture.cpp'.")
					.integer("line", "Line number in 'file'.")
					.integer("line_end", "Last line of a range (default: same as 'line').")
					.paging(200)
					.build(),
			ToolDef.Hints.READ_ONLY, args -> sourceLines(ctx.program(args), args)));
	}

	// -------------------------------------------------------------------------------------------
	// list_functions

	private static ToolResult listFunctions(Program p, ToolArgs args) {
		Predicate<String> match = Match.from(args);
		String ns = args.string("namespace", null);
		int minSize = args.integer("min_size", 0);
		int maxSize = args.integer("max_size", Integer.MAX_VALUE);
		boolean defaultOnly = args.bool("default_names_only", false);
		boolean thunks = args.bool("include_thunks", true);
		boolean external = args.bool("include_external", false);
		boolean signature = args.bool("include_signature", false);

		List<Function> fs = new ArrayList<>();
		p.getFunctionManager().getFunctions(true).forEach(fs::add);
		if (external) {
			p.getFunctionManager().getExternalFunctions().forEach(fs::add);
		}
		List<Function> kept = new ArrayList<>();
		for (Function f : fs) {
			long size = f.getBody().getNumAddresses();
			String q = f.getName(true);
			if ((!thunks && f.isThunk()) || size < minSize || size > maxSize) {
				continue;
			}
			if (defaultOnly && f.getSymbol().getSource() != SourceType.DEFAULT) {
				continue;
			}
			if (ns != null && !ns.isBlank() && !q.startsWith(ns.trim() + "::")) {
				continue;
			}
			if (match.test(q)) {
				kept.add(f);
			}
		}
		switch (args.string("sort", "address")) {
			case "name" -> kept.sort(Comparator.comparing((Function f) -> f.getName(true)));
			case "size" -> kept.sort(
				Comparator.comparingLong((Function f) -> f.getBody().getNumAddresses()).reversed());
			default -> {
				// already in address order
			}
		}
		List<Map<String, Object>> rows = new ArrayList<>(kept.size());
		for (Function f : kept) {
			Map<String, Object> row = Fmt.funcRef(f);
			row.put("size", f.getBody().getNumAddresses());
			row.put("source", Fmt.source(f.getSymbol().getSource()));
			if (f.isThunk()) {
				row.put("thunk", true);
			}
			if (f.isExternal()) {
				row.put("external", true);
			}
			if (signature) {
				row.put("signature", f.getPrototypeString(false, false));
			}
			rows.add(row);
		}
		return ToolResult.json(Page.of("functions", rows, args, Map.of()));
	}

	// -------------------------------------------------------------------------------------------
	// get_function

	private static ToolResult getFunctions(Program p, ToolArgs args) {
		boolean brief = args.bool("brief", false);
		int maxRelated = Math.clamp(args.integer("max_related", RELATED_LIMIT), 0, MAX_RELATED);
		if (!args.isBatch()) {
			Function f = Targets.resolveFunction(p, args.requireString("target"));
			return ToolResult.json(describe(p, f, brief, maxRelated));
		}
		List<Map<String, Object>> functions = new ArrayList<>();
		List<Map<String, Object>> errors = new ArrayList<>();
		List<String> notIncluded = new ArrayList<>();
		int chars = 0;
		for (String t : args.targets(MAX_BATCH)) {
			if (!notIncluded.isEmpty()) {
				notIncluded.add(t);
				continue;
			}
			try {
				Map<String, Object> d = new LinkedHashMap<>();
				d.put("target", t);
				d.putAll(describe(p, Targets.resolveFunction(p, t), brief, maxRelated));
				int len = GSON.toJson(d).length() + 1;
				if (chars + len > Page.MAX_PAGE_CHARS && !functions.isEmpty()) {
					notIncluded.add(t);
					continue;
				}
				chars += len;
				functions.add(d);
			}
			catch (ToolException e) {
				errors.add(Map.of("target", t, "error", e.getMessage()));
			}
		}
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("functions", functions);
		if (!errors.isEmpty()) {
			out.put("errors", errors);
		}
		if (!notIncluded.isEmpty()) {
			out.put("not_included", notIncluded);
			out.put("next", "The result reached its size limit. Call again with these " +
				"targets, or with brief or a smaller max_related.");
		}
		return ToolResult.json(out);
	}

	private static Map<String, Object> describe(Program p, Function f, boolean brief,
			int maxRelated) {
		Map<String, Object> out = Fmt.funcRef(f);
		Symbol s = f.getSymbol();
		out.put("source", Fmt.source(s.getSource()));
		out.put("signature", f.getPrototypeString(false, false));
		if (brief) {
			out.put("size", f.getBody().getNumAddresses());
			out.put("callers", related(f.getCallingFunctions(TaskMonitor.DUMMY), maxRelated));
			out.put("callees", related(f.getCalledFunctions(TaskMonitor.DUMMY), maxRelated));
			return out;
		}
		out.put("signature_source", Fmt.source(f.getSignatureSource()));
		out.put("calling_convention", f.getCallingConventionName());
		out.put("return_type", f.getReturnType().getDisplayName());
		out.put("size", f.getBody().getNumAddresses());
		out.put("namespace", f.getParentNamespace().getName(true));
		List<String> aliases = new ArrayList<>();
		if (!f.isExternal()) {
			for (Symbol other : p.getSymbolTable().getSymbols(f.getEntryPoint())) {
				if (!other.equals(s)) {
					aliases.add(other.getName(true));
				}
			}
		}
		if (!aliases.isEmpty()) {
			out.put("other_names", aliases);
		}

		List<Map<String, Object>> params = new ArrayList<>();
		for (Parameter prm : f.getParameters()) {
			params.add(variable(prm));
		}
		out.put("parameters", params);
		List<Map<String, Object>> locals = new ArrayList<>();
		for (Variable v : f.getLocalVariables()) {
			locals.add(variable(v));
		}
		out.put("locals", locals);

		if (f.isThunk()) {
			Function t = f.getThunkedFunction(true);
			if (t != null) {
				out.put("thunk_target", Fmt.funcRef(t));
			}
		}
		if (f.isExternal()) {
			out.put("external", true);
			if (f.getExternalLocation() != null) {
				out.put("library", f.getExternalLocation().getLibraryName());
			}
		}
		List<String> flags = new ArrayList<>();
		if (f.hasVarArgs()) {
			flags.add("varargs");
		}
		if (f.hasNoReturn()) {
			flags.add("noreturn");
		}
		if (f.isInline()) {
			flags.add("inline");
		}
		if (!flags.isEmpty()) {
			out.put("flags", flags);
		}
		Set<FunctionTag> tags = f.getTags();
		if (!tags.isEmpty()) {
			out.put("tags", tags.stream().map(FunctionTag::getName).sorted().toList());
		}
		if (f.getComment() != null) {
			out.put("comment", f.getComment());
		}
		String plate =
			f.isExternal() ? null : p.getListing().getComment(CommentType.PLATE, f.getEntryPoint());
		if (plate != null) {
			out.put("plate_comment", plate);
		}

		if (!f.isExternal()) {
			List<SourceMapEntry> entries =
				p.getSourceFileManager().getSourceMapEntries(f.getEntryPoint());
			if (!entries.isEmpty()) {
				SourceMapEntry e = entries.get(0);
				out.put("source_location", e.getSourceFile().getPath() + ":" + e.getLineNumber());
			}
		}
		out.put("callers", related(f.getCallingFunctions(TaskMonitor.DUMMY), maxRelated));
		out.put("callees", related(f.getCalledFunctions(TaskMonitor.DUMMY), maxRelated));
		return out;
	}

	private static Map<String, Object> variable(Variable v) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("name", v.getName());
		m.put("type", v.getDataType().getDisplayName());
		m.put("storage", v.getVariableStorage().toString());
		m.put("source", Fmt.source(v.getSource()));
		return m;
	}

	private static Map<String, Object> related(Set<Function> fs, int limit) {
		List<Function> sorted = new ArrayList<>(fs);
		sorted.sort(Comparator.comparing(Function::getEntryPoint));
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("count", sorted.size());
		m.put("functions", sorted.stream().limit(limit).map(Fmt::funcRef).toList());
		return m;
	}

	// -------------------------------------------------------------------------------------------
	// decompile

	private static ToolResult decompile(GhidraContext ctx, Program p, ToolArgs args)
			throws InterruptedException {
		if (args.isBatch()) {
			return decompileBatch(ctx, p, args);
		}
		Function f = Targets.resolveFunction(p, args.requireString("target"));
		Decompiled d =
			ctx.decompilers().decompile(f, Math.clamp(args.integer("timeout_seconds", 60), 5, 600));
		boolean withAddresses = args.bool("with_addresses", false);
		int maxLines = Math.clamp(args.integer("max_lines", DEFAULT_DECOMPILE_LINES), 10, 5000);
		int start = Page.decode(args.string("cursor", null));
		if (start > d.lines().size()) {
			throw new ToolException(
				"Cursor is past the end of the output; start again without a cursor.");
		}
		StringBuilder sb = new StringBuilder();
		int end = render(sb, f, d, start, maxLines, withAddresses);
		if (end < d.lines().size()) {
			sb.append("// next_cursor: ").append(end).append('\n');
		}
		return ToolResult.text(sb.toString());
	}

	/**
	 * Decompiles several functions, two at a time (the decompilers a program has), and returns
	 * the first lines of each. Stops starting new ones when the time or size budget is used up,
	 * and lists those at the end, so the caller can ask for them again.
	 */
	private static ToolResult decompileBatch(GhidraContext ctx, Program p, ToolArgs args)
			throws InterruptedException {
		if (args.has("cursor")) {
			throw new ToolException("cursor works with a single 'target' only. Decompile that " +
				"function on its own to read further.");
		}
		List<String> targets = args.targets(MAX_BATCH);
		int timeout = Math.clamp(args.integer("timeout_seconds", BATCH_TIMEOUT_SECONDS), 5, 600);
		boolean withAddresses = args.bool("with_addresses", false);
		int maxLines = Math.clamp(args.integer("max_lines", BATCH_DECOMPILE_LINES), 1, 5000);
		String[] parts = new String[targets.size()];
		long deadline = System.currentTimeMillis() + BATCH_TIME_BUDGET_MILLIS;
		AtomicInteger next = new AtomicInteger();
		Runnable worker = () -> {
			for (int i; (i = next.getAndIncrement()) < parts.length;) {
				if (System.currentTimeMillis() > deadline) {
					continue; // left null: not included
				}
				String t = targets.get(i);
				try {
					Function f = Targets.resolveFunction(p, t);
					StringBuilder sb = new StringBuilder();
					render(sb, f, ctx.decompilers().decompile(f, timeout), 0, maxLines,
						withAddresses);
					parts[i] = sb.toString();
				}
				catch (ToolException e) {
					parts[i] = "// " + t + ": " + e.getMessage() + "\n";
				}
				catch (RuntimeException e) {
					parts[i] = "// " + t + ": internal error: " + e + "\n";
				}
			}
		};
		List<Thread> threads = new ArrayList<>();
		for (int w = 0; w < Math.min(BATCH_WORKERS, parts.length); w++) {
			Thread th = new Thread(worker, "BangerMCP-decompile");
			th.setDaemon(true);
			th.start();
			threads.add(th);
		}
		for (Thread th : threads) {
			th.join();
		}

		StringBuilder out = new StringBuilder();
		List<String> notIncluded = new ArrayList<>();
		for (int i = 0; i < parts.length; i++) {
			String part = parts[i];
			if (part == null || !notIncluded.isEmpty() ||
				(out.length() + part.length() > Page.MAX_PAGE_CHARS && out.length() > 0)) {
				notIncluded.add(targets.get(i));
				continue;
			}
			out.append(part).append('\n');
		}
		if (!notIncluded.isEmpty()) {
			out.append("// Not included (time or size limit of one call); call again with " +
				"targets: ").append(GSON.toJson(notIncluded)).append('\n');
		}
		return ToolResult.text(out.toString());
	}

	/**
	 * Appends a header and lines [start, start + maxLines) of a decompilation.
	 *
	 * @return the index after the last line written
	 */
	private static int render(StringBuilder sb, Function f, Decompiled d, int start,
			int maxLines, boolean withAddresses) {
		List<String> lines = d.lines();
		int end = Math.min(lines.size(), start + maxLines);
		sb.append("// ").append(Fmt.qualified(f)).append(" @ ").append(Fmt.addr(f.getEntryPoint()));
		if (start > 0 || end < lines.size()) {
			sb.append("  (lines ")
					.append(start + 1)
					.append('-')
					.append(end)
					.append(" of ")
					.append(lines.size())
					.append(')');
		}
		sb.append('\n');
		for (int i = start; i < end; i++) {
			if (withAddresses) {
				Address a = d.lineAddresses().get(i);
				String col = a == null ? "" : Fmt.addr(a);
				sb.append(String.format("%-14s| ", col));
			}
			sb.append(lines.get(i)).append('\n');
		}
		return end;
	}

	// -------------------------------------------------------------------------------------------
	// disassemble

	private static ToolResult disassemble(Program p, ToolArgs args) {
		String target = args.requireString("target");
		int count = Math.clamp(args.integer("count", DEFAULT_INSTRUCTIONS), 1, MAX_INSTRUCTIONS);
		boolean bytes = args.bool("include_bytes", false);
		Listing listing = p.getListing();

		String cursor = args.string("cursor", null);
		Address cursorAddr = cursor == null ? null : Targets.parseAddress(p, cursor);
		if (cursor != null && cursorAddr == null) {
			throw new ToolException("Invalid cursor '" + cursor + "'.");
		}
		Targets.Located loc = Targets.locate(p, target);
		Function f = loc.function() != null && !loc.function().isExternal() ? loc.function() : null;
		if (loc.function() != null && loc.function().isExternal()) {
			throw new ToolException(Fmt.qualified(loc.function()) +
				" is an external (imported) function; it has no code.");
		}
		Address start = cursorAddr != null ? cursorAddr : loc.address();

		InstructionIterator it = f != null
				? listing.getInstructions(
					f.getBody().intersectRange(start, f.getBody().getMaxAddress()), true)
				: listing.getInstructions(start, true);
		StringBuilder sb = new StringBuilder();
		sb.append("; ")
				.append(f != null ? Fmt.qualified(f) + " @ " + Fmt.addr(f.getEntryPoint())
						: "from " + Fmt.addr(start))
				.append('\n');
		int n = 0;
		Address next = null;
		while (it.hasNext()) {
			Instruction ins = it.next();
			if (n == count) {
				next = ins.getAddress();
				break;
			}
			appendInstruction(p, sb, ins, bytes);
			n++;
		}
		if (n == 0) {
			sb.append("; no instructions at ")
					.append(Fmt.addr(start))
					.append(" (not disassembled, or data)\n");
		}
		if (next != null) {
			sb.append("; next_cursor: ").append(Fmt.addr(next)).append('\n');
		}
		return ToolResult.text(sb.toString());
	}

	private static void appendInstruction(Program p, StringBuilder sb, Instruction ins,
			boolean bytes) {
		Address a = ins.getAddress();
		Symbol primary = p.getSymbolTable().getPrimarySymbol(a);
		if (primary != null && !primary.isDynamic()) {
			sb.append(primary.getName(true)).append(":\n");
		}
		String pre = ins.getComment(CommentType.PRE);
		if (pre != null) {
			for (String line : pre.split("\n")) {
				sb.append("    ; ").append(line).append('\n');
			}
		}
		sb.append("  ").append(String.format("%-14s", Fmt.addr(a)));
		if (bytes) {
			try {
				StringBuilder hex = new StringBuilder();
				for (byte b : ins.getBytes()) {
					hex.append(String.format("%02x", b));
				}
				sb.append(String.format("%-22s", hex));
			}
			catch (ghidra.program.model.mem.MemoryAccessException e) {
				sb.append(String.format("%-22s", "??"));
			}
		}
		sb.append(ins.toString());
		StringBuilder annot = new StringBuilder();
		for (Reference r : ins.getReferencesFrom()) {
			if (r.getReferenceType().isFallthrough()) {
				continue;
			}
			Symbol to = p.getSymbolTable().getPrimarySymbol(r.getToAddress());
			if (to != null && !to.isDynamic()) {
				annot.append(annot.isEmpty() ? "" : ", ").append(to.getName(true));
			}
		}
		String eol = ins.getComment(CommentType.EOL);
		if (eol != null) {
			annot.append(annot.isEmpty() ? "" : "  ").append(eol.replace('\n', ' '));
		}
		if (!annot.isEmpty()) {
			sb.append("    ; ").append(annot);
		}
		sb.append('\n');
	}

	// -------------------------------------------------------------------------------------------
	// xrefs

	private static ToolResult xrefs(Program p, ToolArgs args) {
		String target = args.requireString("target");
		String direction = args.string("direction", "to").toLowerCase(Locale.ROOT);
		ReferenceManager rm = p.getReferenceManager();
		List<Map<String, Object>> rows = new ArrayList<>();

		if (!direction.equals("to") && !direction.equals("from") && !direction.equals("both")) {
			throw new ToolException("direction must be to, from or both.");
		}
		Targets.Located loc = Targets.locate(p, target);
		Function func = loc.function();
		Address addr = loc.address();

		if (direction.equals("to") || direction.equals("both")) {
			for (Reference r : rm.getReferencesTo(addr)) {
				rows.add(refRow(p, r, "to"));
			}
		}
		if (direction.equals("from") || direction.equals("both")) {
			if (func != null && !func.isExternal()) {
				AddressSetView body = func.getBody();
				for (Instruction ins : p.getListing().getInstructions(body, true)) {
					for (Reference r : ins.getReferencesFrom()) {
						RefType t = r.getReferenceType();
						if (t.isFallthrough() ||
							(t.isFlow() && !t.isCall() && body.contains(r.getToAddress()))) {
							continue;
						}
						rows.add(refRow(p, r, "from"));
					}
				}
			}
			else {
				for (Reference r : rm.getReferencesFrom(addr)) {
					rows.add(refRow(p, r, "from"));
				}
			}
		}
		Map<String, Object> extras = new LinkedHashMap<>();
		extras.put("target", func != null ? Fmt.qualified(func) : target);
		extras.put("address", Fmt.addr(addr));
		return ToolResult.json(Page.of("references", rows, args, extras));
	}

	private static Map<String, Object> refRow(Program p, Reference r, String direction) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("direction", direction);
		m.put("from", Fmt.addr(r.getFromAddress()));
		Function fromF = p.getFunctionManager().getFunctionContaining(r.getFromAddress());
		if (fromF != null) {
			m.put("from_function", Fmt.qualified(fromF));
		}
		m.put("to", Fmt.addr(r.getToAddress()));
		Symbol to = p.getSymbolTable().getPrimarySymbol(r.getToAddress());
		if (to != null) {
			m.put("to_symbol", to.getName(true));
		}
		m.put("type", r.getReferenceType().getName());
		return m;
	}

	// -------------------------------------------------------------------------------------------
	// call_graph

	private static ToolResult callGraph(Program p, ToolArgs args) {
		Function root = Targets.resolveFunction(p, args.requireString("target"));
		String direction = args.string("direction", "callees");
		int depth = Math.clamp(args.integer("depth", 2), 1, 6);
		int maxNodes = Math.clamp(args.integer("max_nodes", 150), 1, 1000);
		boolean down = direction.equals("callees") || direction.equals("both");
		boolean up = direction.equals("callers") || direction.equals("both");
		if (!down && !up) {
			throw new ToolException("direction must be callees, callers or both.");
		}

		Map<Function, Integer> level = new LinkedHashMap<>();
		Set<List<String>> edges = new LinkedHashSet<>();
		Deque<Function> queue = new ArrayDeque<>();
		level.put(root, 0);
		queue.add(root);
		boolean truncated = false;
		while (!queue.isEmpty()) {
			Function f = queue.poll();
			int d = level.get(f);
			if (d >= depth) {
				continue;
			}
			List<Function[]> pairs = new ArrayList<>();
			if (down) {
				sorted(f.getCalledFunctions(TaskMonitor.DUMMY))
						.forEach(c -> pairs.add(new Function[] { f, c, c }));
			}
			if (up) {
				sorted(f.getCallingFunctions(TaskMonitor.DUMMY))
						.forEach(c -> pairs.add(new Function[] { c, f, c }));
			}
			for (Function[] pr : pairs) {
				Function next = pr[2];
				if (!level.containsKey(next)) {
					if (level.size() >= maxNodes) {
						truncated = true;
						continue;
					}
					level.put(next, d + 1);
					queue.add(next);
				}
				edges.add(List.of(Fmt.qualified(pr[0]), Fmt.qualified(pr[1])));
			}
		}
		List<Map<String, Object>> nodes = new ArrayList<>();
		level.forEach((fn, d) -> {
			Map<String, Object> n = Fmt.funcRef(fn);
			n.put("depth", d);
			if (fn.isExternal()) {
				n.put("external", true);
			}
			nodes.add(n);
		});
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("root", Fmt.qualified(root));
		out.put("direction", direction);
		out.put("nodes", nodes);
		out.put("edges", edges);
		out.put("truncated", truncated);
		return ToolResult.json(out);
	}

	private static List<Function> sorted(Set<Function> fs) {
		List<Function> l = new ArrayList<>(fs);
		l.sort(Comparator.comparing(Function::getEntryPoint));
		return l;
	}

	// -------------------------------------------------------------------------------------------
	// source_lines

	private static ToolResult sourceLines(Program p, ToolArgs args) {
		SourceFileManager sfm = p.getSourceFileManager();
		String target = args.string("target", null);
		String file = args.string("file", null);

		if (target != null && !target.isBlank()) {
			return linesForTarget(p, sfm, target, args);
		}
		if (file != null && !file.isBlank()) {
			return addressesForLines(p, sfm, file, args);
		}
		List<Map<String, Object>> rows = new ArrayList<>();
		for (SourceFile sf : sfm.getMappedSourceFiles()) {
			Map<String, Object> m = new LinkedHashMap<>();
			m.put("path", sf.getPath());
			m.put("entries", sfm.getSourceMapEntries(sf).size());
			rows.add(m);
		}
		rows.sort(Comparator.comparing(r -> (String) r.get("path")));
		if (rows.isEmpty()) {
			return ToolResult.text("No source-line information in " + p.getName() +
				" (no DWARF/PDB line tables were applied).");
		}
		return ToolResult.json(Page.of("source_files", rows, args, Map.of(), 200));
	}

	private static ToolResult linesForTarget(Program p, SourceFileManager sfm, String target,
			ToolArgs args) {
		Function f = null;
		try {
			f = Targets.resolveFunction(p, target);
		}
		catch (ToolException e) {
			// not a function: treat as a plain address below
		}
		List<Map<String, Object>> rows = new ArrayList<>();
		if (f != null && !f.isExternal()) {
			AddressSetView body = f.getBody();
			// line -> first address, per file
			Map<String, TreeMap<Integer, Address>> byFile = new TreeMap<>();
			SourceMapEntryIterator it = sfm.getSourceMapEntryIterator(body.getMinAddress(), true);
			while (it.hasNext()) {
				SourceMapEntry e = it.next();
				if (e.getBaseAddress().compareTo(body.getMaxAddress()) > 0) {
					break;
				}
				if (!body.contains(e.getBaseAddress())) {
					continue;
				}
				byFile.computeIfAbsent(e.getSourceFile().getPath(), k -> new TreeMap<>())
						.merge(e.getLineNumber(), e.getBaseAddress(),
							(a, b) -> a.compareTo(b) <= 0 ? a : b);
			}
			byFile.forEach((path, lines) -> lines.forEach((line, a) -> {
				Map<String, Object> m = new LinkedHashMap<>();
				m.put("file", path);
				m.put("line", line);
				m.put("address", Fmt.addr(a));
				rows.add(m);
			}));
			Map<String, Object> extras = new LinkedHashMap<>();
			extras.put("function", Fmt.qualified(f));
			return ToolResult.json(Page.of("lines", rows, args, extras, 200));
		}
		Address a = Targets.resolveAddress(p, target);
		for (SourceMapEntry e : sfm.getSourceMapEntries(a)) {
			Map<String, Object> m = new LinkedHashMap<>();
			m.put("file", e.getSourceFile().getPath());
			m.put("line", e.getLineNumber());
			m.put("address", Fmt.addr(e.getBaseAddress()));
			m.put("length", e.getLength());
			rows.add(m);
		}
		return ToolResult.json(Page.of("lines", rows, args, Map.of("address", Fmt.addr(a)), 200));
	}

	private static ToolResult addressesForLines(Program p, SourceFileManager sfm, String file,
			ToolArgs args) {
		String needle = file.replace('\\', '/').toLowerCase(Locale.ROOT);
		List<SourceFile> files = sfm.getMappedSourceFiles()
				.stream()
				.filter(
					sf -> sf.getPath().replace('\\', '/').toLowerCase(Locale.ROOT).endsWith(needle))
				.toList();
		if (files.isEmpty()) {
			throw new ToolException("No mapped source file ends with '" + file +
				"'. Call source_lines without arguments to list them.");
		}
		int line = args.integer("line", -1);
		int lineEnd = args.integer("line_end", line);
		List<Map<String, Object>> rows = new ArrayList<>();
		for (SourceFile sf : files) {
			List<SourceMapEntry> entries = line < 0 ? sfm.getSourceMapEntries(sf)
					: sfm.getSourceMapEntries(sf, line, Math.max(line, lineEnd));
			for (SourceMapEntry e : entries) {
				Map<String, Object> m = new LinkedHashMap<>();
				m.put("file", sf.getPath());
				m.put("line", e.getLineNumber());
				m.put("address", Fmt.addr(e.getBaseAddress()));
				m.put("length", e.getLength());
				Function fn = p.getFunctionManager().getFunctionContaining(e.getBaseAddress());
				if (fn != null) {
					m.put("function", Fmt.qualified(fn));
				}
				rows.add(m);
			}
		}
		rows.sort(Comparator.comparing((Map<String, Object> r) -> (String) r.get("file"))
				.thenComparing(r -> (Integer) r.get("line")));
		return ToolResult.json(Page.of("lines", rows, args, Map.of(), 200));
	}
}
