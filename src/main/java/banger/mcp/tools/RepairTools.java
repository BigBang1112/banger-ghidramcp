package banger.mcp.tools;

import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import banger.mcp.ghidra.Fmt;
import banger.mcp.ghidra.GhidraContext;
import banger.mcp.ghidra.Jobs;
import banger.mcp.ghidra.Targets;
import banger.mcp.ghidra.Writes;
import banger.mcp.server.Schema;
import banger.mcp.server.ToolArgs;
import banger.mcp.server.ToolDef;
import banger.mcp.server.ToolException;
import banger.mcp.server.ToolRegistry;
import banger.mcp.server.ToolResult;
import ghidra.app.cmd.label.SetLabelPrimaryCmd;
import ghidra.app.util.demangler.DemangledException;
import ghidra.app.util.demangler.DemangledObject;
import ghidra.app.util.demangler.Demangler;
import ghidra.app.util.demangler.DemanglerOptions;
import ghidra.app.util.demangler.MangledContext;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.DataTypePath;
import ghidra.program.model.data.Enum;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.data.Union;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolType;
import ghidra.program.model.symbol.SymbolUtilities;
import ghidra.util.classfinder.ClassSearcher;
import ghidra.util.task.TaskMonitor;

/**
 * Repairs after importing or porting symbols: names left mangled, and data types that Ghidra
 * duplicated as {@code .conflict} copies. Each run is a job and one "MCP: ..." undo step.
 */
public final class RepairTools {

	/** How many examples, failures and flagged types a result lists. */
	private static final int LISTED = 50;
	private static final int MAX_TARGETS = 1000;
	private static final Pattern CONFLICT = Pattern.compile("^(.+)\\.conflict\\d*$");
	private static final Pattern CONFLICT_SUFFIX = Pattern.compile("\\.conflict\\d*");

	private RepairTools() {
	}

	public static void register(ToolRegistry registry, GhidraContext ctx) {
		registry.register(new ToolDef("demangle", "Demangle symbols",
			"Demangles C++ names (MSVC '?name@Class@@...', Itanium '_Z...') with Ghidra's own " +
				"demangler, as its Demangler analyzer does: a function named by its mangled name " +
				"gets the readable name in its namespace or class (e.g. " +
				"'?SetFrameAt@SHmsLightMapCacheSmall@@QEAAX...' becomes " +
				"'SHmsLightMapCacheSmall::SetFrameAt'), and the mangled name stays as a second " +
				"label. Unlike the analyzer it also handles functions whose signature is already " +
				"set (from symbols or a version tracking port), which the analyzer skips, and " +
				"it keeps their signatures unless apply_signature is true. Default: every " +
				"function still named by a mangled name. scope=all also takes mangled labels " +
				"that are not a function's name, as the analyzer does (that can create functions " +
				"there); or give targets. Runs as a job; one undo step.",
			Schema.object()
					.program()
					.array("targets",
						"Only these: symbols or addresses (up to " + MAX_TARGETS + "); every " +
							"mangled name at each is demangled.",
						Map.of("type", "string"))
					.choice("scope", "Without targets: 'functions' (default), functions whose " +
						"name is mangled; 'all', every mangled symbol.", "functions", "all")
					.bool("apply_signature",
						"Also apply the parameter types, return type and calling convention the " +
							"mangled name encodes, where the signature is not user-defined. " +
							"Default false: signatures stay as they are.")
					.bool("dry_run", "Report what would change, then roll it back. Default false.")
					.integer("wait_seconds", Jobs.WAIT_DOC)
					.build(),
			ToolDef.Hints.WRITE, args -> demangle(ctx, args)));

		registry.register(new ToolDef("resolve_type_conflicts", "Merge .conflict data types",
			"Merges data types that Ghidra duplicated as '<name>.conflict' (an import or a " +
				"version tracking port brought a type whose name already existed with another " +
				"layout) back into one type. Every use of a dropped copy (signatures, " +
				"variables, data, fields of other types, pointers) then refers to the kept one, " +
				"which takes the plain name. keep=most_defined (default) keeps the copy with the " +
				"most defined fields, so an empty placeholder (as the demangler creates) loses " +
				"to a real layout; keep=original or keep=conflict decides the same way for " +
				"every type. Covers structures, unions, enums, typedefs and function definitions (the one with the most parameters wins). Pass types or " +
				"category to merge only some, and dry_run to see the decisions first. Types " +
				"flagged 'check' dropped a copy with fields of its own: compare the two. " +
				"Destructive: needs 'Allow Destructive Operations'; undo reverts it. Runs as a " +
				"job; one undo step.",
			Schema.object()
					.program()
					.array("types",
						"Only these: type names or paths, either the plain one or a .conflict " +
							"copy, e.g. 'CPlugTree' or '/Demangler/CPlugTree.conflict'.",
						Map.of("type", "string"))
					.string("category",
						"Only types in this category or below, e.g. '/Demangler'.")
					.choice("keep", "Which copy survives (default most_defined).",
						"most_defined", "original", "conflict")
					.bool("dry_run", "Report the decisions without changing anything.")
					.integer("wait_seconds", Jobs.WAIT_DOC)
					.build(),
			ToolDef.Hints.DESTRUCTIVE, args -> resolveConflicts(ctx, args)));
	}

	// -------------------------------------------------------------------------------------------
	// demangle

	private static ToolResult demangle(GhidraContext ctx, ToolArgs args) throws Exception {
		Program p = ctx.program(args);
		String scope = args.string("scope", "functions").trim().toLowerCase(Locale.ROOT);
		if (!scope.equals("functions") && !scope.equals("all")) {
			throw new ToolException("Unknown scope '" + scope + "'. Use functions or all.");
		}
		List<String> targets = args.strings("targets");
		if (targets.size() > MAX_TARGETS) {
			throw new ToolException("At most " + MAX_TARGETS + " targets per call, got " +
				targets.size() + ". Split them, or leave targets out to demangle everything.");
		}
		List<Address> at = new ArrayList<>();
		for (String t : targets) {
			at.add(Targets.locate(p, t).address());
		}
		List<Demangler> demanglers = new ArrayList<>();
		for (Demangler d : ClassSearcher.getInstances(Demangler.class)) {
			if (d.canDemangle(p)) {
				demanglers.add(d);
			}
		}
		if (demanglers.isEmpty()) {
			throw new ToolException("No Ghidra demangler handles " + p.getName() + " (" +
				p.getExecutableFormat() + ", " + p.getCompilerSpec().getCompilerSpecID() + ").");
		}
		boolean all = scope.equals("all");
		boolean applySignature = args.bool("apply_signature", false);
		boolean dryRun = args.bool("dry_run", false);
		Jobs.Job job = ctx.jobs()
				.submit("demangle " + p.getName(), monitor -> runDemangle(p, demanglers, at, all,
					applySignature, dryRun, monitor));
		int wait = Jobs.waitSeconds(args.integer("wait_seconds", Jobs.DEFAULT_WAIT_SECONDS));
		return ToolResult.json(ctx.jobs().await(job.id(), wait).describe());
	}

	/** MSVC '?...', or Itanium '_Z' + nested name, length, local or substitution. */
	private static final Pattern ITANIUM = Pattern.compile("^_{1,2}Z[NLSTZ0-9].*");

	static boolean looksMangled(String name) {
		return name.startsWith("?") || ITANIUM.matcher(name).matches();
	}

	/** A symbol the analyzer would consider: named, global, not external, mangled. */
	private static boolean eligible(Symbol s) {
		SymbolType t = s.getSymbolType();
		return (t == SymbolType.FUNCTION || t == SymbolType.LABEL) && !s.isExternal() &&
			s.getSource() != SourceType.DEFAULT && s.getParentNamespace().isGlobal() &&
			looksMangled(s.getName());
	}

	private static List<Symbol> candidates(Program p, List<Address> at, boolean all,
			TaskMonitor monitor) throws Exception {
		SymbolTable st = p.getSymbolTable();
		List<Symbol> out = new ArrayList<>();
		if (!at.isEmpty()) {
			for (Address a : at) {
				for (Symbol s : st.getSymbols(a)) {
					if (eligible(s)) {
						out.add(s);
					}
				}
			}
		}
		else if (all) {
			for (Symbol s : st.getAllSymbols(true)) {
				monitor.checkCancelled();
				if (eligible(s)) {
					out.add(s);
				}
			}
		}
		else {
			for (Function f : p.getFunctionManager().getFunctions(true)) {
				monitor.checkCancelled();
				if (!f.isThunk() && eligible(f.getSymbol())) {
					out.add(f.getSymbol());
				}
			}
		}
		// As the analyzer: the primary name at an address first, then its other labels.
		out.sort(Comparator.comparing(Symbol::getAddress)
				.thenComparing(s -> s.isPrimary() ? 0 : 1));
		return out;
	}

	private static Map<String, Object> runDemangle(Program p, List<Demangler> demanglers,
			List<Address> at, boolean all, boolean applySignature, boolean dryRun,
			TaskMonitor monitor) throws Exception {
		monitor.setMessage("finding mangled names");
		List<Symbol> found = candidates(p, at, all, monitor);
		if (found.isEmpty()) {
			Map<String, Object> none = new LinkedHashMap<>();
			none.put("program", p.getDomainFile().getPathname());
			none.put("candidates", 0);
			none.put("note", at.isEmpty() ? "No " + (all ? "symbol" : "function") +
				" in the program has a mangled name." : "No mangled name at the targets.");
			return none;
		}
		DemanglerOptions options = new DemanglerOptions();
		options.setApplySignature(applySignature);
		options.setApplyCallingConvention(applySignature);
		options.setDoDisassembly(false);
		options.setDemangleOnlyKnownPatterns(false);

		SymbolTable st = p.getSymbolTable();
		List<Map<String, Object>> examples = new ArrayList<>();
		List<Map<String, Object>> failures = new ArrayList<>();
		int[] n = new int[4]; // renamed, labels only, made primary, failed
		String label = "demangle " + found.size() + " symbols";
		monitor.initialize(found.size());
		monitor.setMessage(label);
		Writes.run(p, label, !dryRun, () -> {
			for (Symbol sym : found) {
				monitor.checkCancelled();
				monitor.incrementProgress(1);
				if (sym.isDeleted() || !looksMangled(sym.getName())) {
					continue; // renamed by an earlier one at the same address
				}
				Address a = sym.getAddress();
				String mangled = SymbolUtilities.getCleanSymbolName(sym.getName(), a);
				boolean primary = sym.isPrimary();
				String before = primaryName(st, a);
				Symbol beforeSym = st.getPrimarySymbol(a);
				String beforeSimple = beforeSym.getName();
				Namespace beforeNs = beforeSym.getParentNamespace();
				DemangledObject d = demangleOne(demanglers, p, mangled, a);
				String error = null;
				if (d == null) {
					error = "not a name the demanglers understand";
				}
				else {
					setPrimary(d, primary);
					try {
						if (!d.applyTo(p, a, options, monitor)) {
							error = d.getErrorMessage() != null ? d.getErrorMessage()
									: "Ghidra could not apply it";
						}
					}
					catch (Exception e) {
						error = e.getMessage() != null ? e.getMessage()
								: e.getClass().getSimpleName();
					}
				}
				if (error != null) {
					n[3]++;
					if (failures.size() < LISTED) {
						failures.add(Map.of("address", Fmt.addr(a), "name", sym.getName(),
							"reason", error));
					}
					continue;
				}
				// Ghidra adds the readable name but keeps the mangled one primary when the
				// signature is user-defined. Here the readable name is the point.
				if (primary && primaryName(st, a).equals(before) &&
					makePrimary(p, st, a, d.getName())) {
					n[2]++;
				}
				// Ghidra before 12.2 makes every demangled name primary. A second label must
				// not take the place of the name the address already has.
				if (!primary && !primaryName(st, a).equals(before)) {
					new SetLabelPrimaryCmd(a, beforeSimple, beforeNs).applyTo(p);
				}
				String after = primaryName(st, a);
				if (!after.equals(before)) {
					n[0]++;
					if (examples.size() < LISTED) {
						Map<String, Object> e = new LinkedHashMap<>();
						e.put("address", Fmt.addr(a));
						e.put("old", before);
						e.put("new", after);
						examples.add(e);
					}
				}
				else {
					n[1]++;
				}
			}
			return null;
		});
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("program", p.getDomainFile().getPathname());
		out.put("candidates", found.size());
		out.put("renamed", n[0]);
		out.put("labels_only", n[1]);
		out.put("made_primary", n[2]);
		out.put("failed", n[3]);
		out.put(dryRun ? "would_rename" : "examples", examples);
		out.put("failures", failures);
		out.put("signatures_applied", applySignature);
		out.put("dry_run", dryRun);
		out.put("undo", dryRun ? null : Writes.TX_PREFIX + label);
		return out;
	}

	/** DemangledObject.setPrimary, which Ghidra has since 12.2; null before. */
	private static final Method SET_PRIMARY = setPrimaryMethod();

	private static Method setPrimaryMethod() {
		try {
			return DemangledObject.class.getMethod("setPrimary", boolean.class);
		}
		catch (NoSuchMethodException e) {
			return null;
		}
	}

	/** Tells Ghidra whether the name being demangled is the primary one at its address. */
	private static void setPrimary(DemangledObject d, boolean primary) throws Exception {
		if (SET_PRIMARY != null) {
			SET_PRIMARY.invoke(d, primary);
		}
	}

	private static String primaryName(SymbolTable st, Address a) {
		Symbol s = st.getPrimarySymbol(a);
		return s == null ? "" : s.getName(true);
	}

	/**
	 * Demangles with the program's demanglers. MSVC names whose pointer qualifiers say 64-bit
	 * fail against a 32-bit program's context, though they demangle fine without it, so a
	 * failure is retried without the program.
	 */
	private static DemangledObject demangleOne(List<Demangler> demanglers, Program p,
			String mangled, Address a) {
		for (Program context : new Program[] { p, null }) {
			for (Demangler d : demanglers) {
				try {
					MangledContext mc = d.createMangledContext(mangled, null, context, a);
					DemangledObject o = d.demangle(mc);
					if (o != null) {
						return o;
					}
				}
				catch (DemangledException | RuntimeException e) {
					// try the next one
				}
			}
		}
		return null;
	}

	/** Makes the label named {@code name} at {@code a} primary; false if there is none. */
	private static boolean makePrimary(Program p, SymbolTable st, Address a, String name) {
		for (Symbol s : st.getSymbols(a)) {
			if (!s.isPrimary() && s.getSymbolType() == SymbolType.LABEL &&
				s.getName().equals(name)) {
				return new SetLabelPrimaryCmd(a, s.getName(), s.getParentNamespace()).applyTo(p);
			}
		}
		return false;
	}

	// -------------------------------------------------------------------------------------------
	// resolve_type_conflicts

	/** The plain type and its .conflict copies, at one path. */
	private static final class Group {
		final CategoryPath category;
		final String name;
		final List<DataType> conflicts = new ArrayList<>();

		Group(CategoryPath category, String name) {
			this.category = category;
			this.name = name;
		}

		String path() {
			return new DataTypePath(category, name).getPath();
		}
	}

	private static ToolResult resolveConflicts(GhidraContext ctx, ToolArgs args)
			throws Exception {
		Program p = ctx.program(args);
		String keep = args.string("keep", "most_defined").trim().toLowerCase(Locale.ROOT);
		if (!List.of("most_defined", "original", "conflict").contains(keep)) {
			throw new ToolException(
				"Unknown keep '" + keep + "'. Use most_defined, original or conflict.");
		}
		List<String> only = args.strings("types");
		String category = args.string("category", null);
		boolean dryRun = args.bool("dry_run", false);
		Jobs.Job job = ctx.jobs()
				.submit("resolve type conflicts in " + p.getName(),
					monitor -> runConflicts(p, only, category, keep, dryRun, monitor));
		int wait = Jobs.waitSeconds(args.integer("wait_seconds", Jobs.DEFAULT_WAIT_SECONDS));
		return ToolResult.json(ctx.jobs().await(job.id(), wait).describe());
	}

	/** The kinds a .conflict copy is merged for; pointers and arrays follow their target. */
	private static String kind(DataType dt) {
		if (dt instanceof Structure) {
			return "struct";
		}
		if (dt instanceof Union) {
			return "union";
		}
		if (dt instanceof Enum) {
			return "enum";
		}
		if (dt instanceof TypeDef) {
			return "typedef";
		}
		if (dt instanceof FunctionDefinition) {
			return "function definition";
		}
		return null;
	}

	/** How much of a type is defined: fields (or values), then size. */
	private static long[] content(DataType dt) {
		if (dt instanceof Structure s) {
			return s.isNotYetDefined() ? new long[] { -1, 0 }
					: new long[] { s.getNumDefinedComponents(), s.getLength() };
		}
		if (dt instanceof Union u) {
			return new long[] { u.getNumComponents(), u.getLength() };
		}
		if (dt instanceof Enum e) {
			return new long[] { e.getCount(), e.getLength() };
		}
		if (dt instanceof TypeDef t) {
			DataType base = t.getBaseDataType();
			boolean known =
				base != null && base != DataType.DEFAULT && !Undefined.isUndefined(base);
			return new long[] { known ? 1 : 0, t.getLength() };
		}
		if (dt instanceof FunctionDefinition f) {
			// Parameters, and a known return type; a prototype has no size.
			DataType r = f.getReturnType();
			boolean known = r != null && r != DataType.DEFAULT && !Undefined.isUndefined(r);
			return new long[] { f.getArguments().length + (known ? 1 : 0), 0 };
		}
		return new long[] { 0, dt.getLength() };
	}

	/** A function definition's prototype without its own name, types by plain name. */
	private static String prototype(FunctionDefinition f) {
		StringBuilder b = new StringBuilder(f.getReturnType().getName()).append('(');
		for (var arg : f.getArguments()) {
			b.append(arg.getDataType().getName()).append(',');
		}
		b.append(f.hasVarArgs() ? "..." : "").append(')').append(f.getCallingConventionName());
		return CONFLICT_SUFFIX.matcher(b).replaceAll("");
	}

	private static int compareContent(DataType a, DataType b) {
		long[] x = content(a);
		long[] y = content(b);
		return x[0] != y[0] ? Long.compare(x[0], y[0]) : Long.compare(x[1], y[1]);
	}

	private static boolean matches(Group g, List<String> only) {
		if (only.isEmpty()) {
			return true;
		}
		for (String o : only) {
			if (o.equals(g.name) || o.equals(g.path())) {
				return true;
			}
			for (DataType c : g.conflicts) {
				if (o.equals(c.getName()) || o.equals(c.getPathName())) {
					return true;
				}
			}
		}
		return false;
	}

	private static Map<String, Object> describe(DataType dt) {
		long[] c = content(dt);
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("path", dt.getPathName());
		m.put("size", dt.getLength());
		m.put("fields", Math.max(0, c[0]));
		return m;
	}

	private static Map<String, Object> runConflicts(Program p, List<String> only,
			String category, String keep, boolean dryRun, TaskMonitor monitor) throws Exception {
		DataTypeManager dtm = p.getDataTypeManager();
		int pointerSize = p.getDefaultPointerSize();
		monitor.setMessage("finding .conflict types");
		Map<String, Group> groups = new TreeMap<>();
		for (Iterator<DataType> it = dtm.getAllDataTypes(); it.hasNext();) {
			monitor.checkCancelled();
			DataType dt = it.next();
			Matcher m = CONFLICT.matcher(dt.getName());
			if (!m.matches() || kind(dt) == null) {
				continue;
			}
			CategoryPath cat = dt.getCategoryPath();
			if (category != null && !category.isBlank() &&
				!(cat.getPath() + "/").startsWith(category.endsWith("/") ? category
						: category + "/")) {
				continue;
			}
			String base = m.group(1);
			groups.computeIfAbsent(new DataTypePath(cat, base).getPath(),
				k -> new Group(cat, base)).conflicts.add(dt);
		}
		groups.values().removeIf(g -> !matches(g, only));

		List<Map<String, Object>> merged = new ArrayList<>();
		List<Map<String, Object>> checks = new ArrayList<>();
		List<Map<String, Object>> failures = new ArrayList<>();
		int[] n = new int[5]; // merged, kept original, kept copy, renamed only, flagged
		String label = "merge " + groups.size() + " .conflict types";
		monitor.initialize(groups.size());
		monitor.setMessage(label);
		Writes.run(p, label, !dryRun, () -> {
			for (Group g : groups.values()) {
				monitor.checkCancelled();
				monitor.incrementProgress(1);
				DataType original = dtm.getDataType(g.category, g.name);
				String kind = kind(g.conflicts.get(0));
				List<DataType> members = new ArrayList<>();
				if (original != null) {
					members.add(original);
				}
				members.addAll(g.conflicts);
				if (members.stream().anyMatch(d -> !kind.equals(kind(d)))) {
					failures.add(Map.of("type", g.path(), "reason", "the copies are not all " +
						kind + "s: " + members.stream().map(DataType::getPathName).toList()));
					continue;
				}
				DataType best = g.conflicts.stream()
						.max(RepairTools::compareContent)
						.orElseThrow();
				DataType winner = switch (keep) {
					case "original" -> original != null ? original : best;
					case "conflict" -> best;
					default -> original != null && compareContent(original, best) >= 0
							? original
							: best;
				};
				Map<String, Object> row = new LinkedHashMap<>();
				row.put("type", g.path());
				row.put("kept", describe(winner));
				List<Map<String, Object>> dropped = new ArrayList<>();
				boolean check = false;
				for (DataType d : members) {
					if (d == winner) {
						continue;
					}
					dropped.add(describe(d));
					// Worth a look only if the dropped copy knew something: more than the
					// single pointer-sized field (a vtable pointer) a stub for a class has.
					long fields = content(d)[0];
					boolean stub = fields == 1 && d.getLength() <= pointerSize;
					if (d instanceof FunctionDefinition fd) {
						// Same counts can still be other types: compare the prototypes.
						if (!prototype(fd).equals(prototype((FunctionDefinition) winner))) {
							check = true;
						}
					}
					else if (fields > 0 && !stub && compareContent(d, winner) != 0) {
						check = true;
					}
				}
				row.put("dropped", dropped);
				if (check) {
					row.put("check", true);
				}
				try {
					for (DataType d : members) {
						if (d != winner) {
							dtm.replaceDataType(d, winner, false);
						}
					}
					if (!winner.getName().equals(g.name)) {
						winner.setName(g.name);
					}
				}
				catch (Exception e) {
					failures.add(Map.of("type", g.path(), "reason",
						e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName()));
					continue;
				}
				n[0]++;
				if (original == null) {
					n[3]++;
				}
				else if (winner == original) {
					n[1]++;
				}
				else {
					n[2]++;
				}
				if (check) {
					n[4]++;
					if (checks.size() < LISTED) {
						checks.add(row);
					}
				}
				if (merged.size() < LISTED) {
					merged.add(row);
				}
			}
			return null;
		});
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("program", p.getDomainFile().getPathname());
		out.put("types", groups.size());
		out.put(dryRun ? "would_merge" : "merged", n[0]);
		out.put("kept_original", n[1]);
		out.put("kept_conflict_copy", n[2]);
		out.put("renamed_only", n[3]);
		out.put("to_check", n[4]);
		out.put("check", checks);
		out.put("examples", merged);
		out.put("failures", failures);
		out.put("dry_run", dryRun);
		out.put("undo", dryRun || n[0] == 0 ? null : Writes.TX_PREFIX + label);
		return out;
	}
}
