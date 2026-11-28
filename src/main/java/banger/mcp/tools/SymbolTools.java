package banger.mcp.tools;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;
import java.util.stream.Collectors;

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
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolType;

/** Symbol search and lookup, the entry point for symbolized binaries. */
public final class SymbolTools {

	private static final Map<String, SymbolType> TYPES = Map.of(
		"function", SymbolType.FUNCTION,
		"label", SymbolType.LABEL,
		"class", SymbolType.CLASS,
		"namespace", SymbolType.NAMESPACE,
		"library", SymbolType.LIBRARY,
		"parameter", SymbolType.PARAMETER,
		"local", SymbolType.LOCAL_VAR,
		"global_var", SymbolType.GLOBAL_VAR);

	private SymbolTools() {
	}

	public static void register(ToolRegistry registry, GhidraContext ctx) {
		registry.register(new ToolDef("search_symbols", "Search symbols",
			"Searches the symbol table by name. Matches both the simple name and the qualified " +
				"name (ns::Class::method). Covers functions, labels (including data and mangled " +
				"names), classes, namespaces and external imports. Paged.",
			Match.args(Schema.object().program(), "symbol names")
					.string("types", "Comma-separated symbol types to include: function, label, " +
						"class, namespace, library, global_var. Default: all of these.")
					.string("source",
						"Only symbols from this source: imported (PDB/DWARF/exports), " +
							"analysis, user_defined, or default.")
					.bool("include_external", "Include external (imported) symbols. Default true.")
					.paging(100)
					.build(),
			ToolDef.Hints.READ_ONLY, args -> searchSymbols(ctx.program(args), args)));

		registry.register(new ToolDef("get_symbol", "Get symbol",
			"Everything known about one location: all symbols there (primary first), the " +
				"containing function, the defined data, and the number of references to it.",
			Schema.object().program().target("Symbol or address to look up").build(),
			ToolDef.Hints.READ_ONLY,
			args -> getSymbol(ctx.program(args), args.requireString("target"))));

		registry.register(new ToolDef("list_namespaces", "List namespaces",
			"Lists namespaces and classes (from PDB/DWARF or demangling) with member counts. " +
				"Pass 'namespace' to list the direct members of one namespace or class instead. Paged.",
			Match.args(Schema.object().program(), "qualified namespace names")
					.string("namespace",
						"Qualified namespace or class whose members to list, e.g. 'fixture::Rectangle'.")
					.bool("classes_only", "Only list classes. Default false.")
					.paging(100)
					.build(),
			ToolDef.Hints.READ_ONLY, args -> listNamespaces(ctx.program(args), args)));
	}

	private static ToolResult searchSymbols(Program p, ToolArgs args) {
		Predicate<String> match = Match.from(args);
		Set<SymbolType> types = parseTypes(args.string("types", null));
		String source = args.string("source", null);
		boolean includeExternal = args.bool("include_external", true);

		List<Map<String, Object>> rows = new ArrayList<>();
		// getAllSymbols walks the address index, which has no entries for namespaces and
		// classes, so those are collected from the namespace tree first.
		List<Symbol> candidates = new ArrayList<>(namespaceSymbols(p));
		p.getSymbolTable().getAllSymbols(false).forEach(candidates::add);
		for (Symbol s : candidates) {
			if (!types.contains(s.getSymbolType()) || (!includeExternal && s.isExternal())) {
				continue;
			}
			if (source != null &&
				!Fmt.source(s.getSource()).equals(source.toLowerCase(Locale.ROOT))) {
				continue;
			}
			if (match.test(s.getName()) || match.test(s.getName(true))) {
				rows.add(Targets.symbolRow(s));
			}
		}
		return ToolResult.json(Page.of("symbols", rows, args, Map.of()));
	}

	private static Set<SymbolType> parseTypes(String csv) {
		if (csv == null || csv.isBlank()) {
			return Set.of(SymbolType.FUNCTION, SymbolType.LABEL, SymbolType.CLASS,
				SymbolType.NAMESPACE, SymbolType.LIBRARY, SymbolType.GLOBAL_VAR);
		}
		return java.util.Arrays.stream(csv.split(","))
				.map(String::trim)
				.filter(t -> !t.isEmpty())
				.map(t -> {
					SymbolType st = TYPES.get(t.toLowerCase(Locale.ROOT));
					if (st == null) {
						throw new ToolException("Unknown symbol type '" + t + "'. Use: " +
							String.join(", ", TYPES.keySet()));
					}
					return st;
				})
				.collect(Collectors.toSet());
	}

	private static ToolResult getSymbol(Program p, String target) {
		Address a = Targets.resolveAddress(p, target);
		SymbolTable st = p.getSymbolTable();
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("address", Fmt.addr(a));

		List<Map<String, Object>> symbols = new ArrayList<>();
		Symbol[] at = st.getSymbols(a);
		java.util.Arrays.sort(at, Comparator.comparing((Symbol s) -> !s.isPrimary()));
		for (Symbol s : at) {
			Map<String, Object> row = Targets.symbolRow(s);
			row.put("namespace", s.getParentNamespace().getName(true));
			symbols.add(row);
		}
		out.put("symbols", symbols);

		Function f = p.getFunctionManager().getFunctionContaining(a);
		if (f != null) {
			Map<String, Object> fn = Fmt.funcRef(f);
			fn.put("offset", a.subtract(f.getEntryPoint()));
			out.put("function", fn);
		}
		Data d = p.getListing().getDefinedDataContaining(a);
		if (d != null) {
			Map<String, Object> data = new LinkedHashMap<>();
			data.put("address", Fmt.addr(d.getAddress()));
			data.put("type", d.getDataType().getDisplayName());
			data.put("length", d.getLength());
			data.put("value", Fmt.clip(d.getDefaultValueRepresentation(), 200));
			out.put("data", data);
		}
		out.put("references_to", p.getReferenceManager().getReferenceCountTo(a));
		return ToolResult.json(out);
	}

	private static ToolResult listNamespaces(Program p, ToolArgs args) {
		SymbolTable st = p.getSymbolTable();
		String nsName = args.string("namespace", null);
		if (nsName != null && !nsName.isBlank()) {
			return listMembers(p, st, nsName.trim(), args);
		}
		Predicate<String> match = Match.from(args);
		boolean classesOnly = args.bool("classes_only", false);
		List<Map<String, Object>> rows = new ArrayList<>();
		for (Symbol s : namespaceSymbols(p)) {
			SymbolType t = s.getSymbolType();
			boolean isNs = t == SymbolType.CLASS || (!classesOnly && (t == SymbolType.NAMESPACE));
			if (!isNs || s.isExternal() || !match.test(s.getName(true))) {
				continue;
			}
			int functions = 0, other = 0;
			for (Symbol c : st.getChildren(s)) {
				if (c.getSymbolType() == SymbolType.FUNCTION) {
					functions++;
				}
				else {
					other++;
				}
			}
			Map<String, Object> row = new LinkedHashMap<>();
			row.put("name", s.getName(true));
			row.put("kind", t == SymbolType.CLASS ? "class" : "namespace");
			row.put("functions", functions);
			row.put("other_members", other);
			rows.add(row);
		}
		rows.sort(Comparator.comparing(r -> (String) r.get("name")));
		return ToolResult.json(Page.of("namespaces", rows, args, Map.of()));
	}

	/** All namespace, class and library symbols, found by walking down from the global namespace. */
	static List<Symbol> namespaceSymbols(Program p) {
		SymbolTable st = p.getSymbolTable();
		List<Symbol> out = new ArrayList<>();
		java.util.Deque<Symbol> todo = new java.util.ArrayDeque<>();
		todo.add(p.getGlobalNamespace().getSymbol());
		while (!todo.isEmpty()) {
			for (Symbol c : st.getChildren(todo.poll())) {
				SymbolType t = c.getSymbolType();
				if (t == SymbolType.NAMESPACE || t == SymbolType.CLASS || t == SymbolType.LIBRARY) {
					out.add(c);
					todo.add(c);
				}
			}
		}
		return out;
	}

	private static ToolResult listMembers(Program p, SymbolTable st, String nsName, ToolArgs args) {
		Symbol ns = Targets.findSymbols(p, nsName)
				.stream()
				.filter(s -> s.getObject() instanceof Namespace &&
					s.getSymbolType() != SymbolType.FUNCTION)
				.findFirst()
				.orElseThrow(() -> new ToolException("No namespace or class '" + nsName +
					"'. Use list_namespaces without 'namespace' to see them."));
		Predicate<String> match = Match.from(args);
		List<Map<String, Object>> rows = new ArrayList<>();
		for (Symbol c : st.getChildren(ns)) {
			if (match.test(c.getName())) {
				rows.add(Targets.symbolRow(c));
			}
		}
		rows.sort(Comparator.comparing(r -> (String) r.get("name")));
		return ToolResult
				.json(Page.of("members", rows, args, Map.of("namespace", ns.getName(true))));
	}
}
