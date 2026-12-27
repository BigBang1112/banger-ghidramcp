package banger.mcp.tools;

import java.util.ArrayList;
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
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolType;

/** Symbol search, the entry point for symbolized binaries. */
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
}
