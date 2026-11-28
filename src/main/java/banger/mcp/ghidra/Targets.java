package banger.mcp.ghidra;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import banger.mcp.server.ToolException;
import ghidra.app.util.NamespaceUtils;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolType;

/**
 * Resolves the {@code target} argument: a symbol name (plain, qualified {@code ns::Class::m},
 * or mangled) or an address ({@code 0x140001000}, {@code 140001000}, {@code ram:140001000}).
 * Symbols win over addresses, so a function named {@code deadbeef} is still found by name.
 */
public final class Targets {

	private static final Pattern HEX = Pattern.compile("(?i)(0x)?[0-9a-f]+");
	private static final int MAX_CANDIDATES = 10;

	private Targets() {
	}

	/** Parses an address, or returns null if {@code text} is not one. */
	public static Address parseAddress(Program program, String text) {
		if (text == null) {
			return null;
		}
		String t = text.trim();
		AddressFactory af = program.getAddressFactory();
		if (t.contains(":") && !t.contains("::")) {
			String[] parts = t.split(":", 2);
			String offset =
				parts[1].startsWith("0x") || parts[1].startsWith("0X") ? parts[1].substring(2)
						: parts[1];
			return af.getAddress(parts[0] + ":" + offset);
		}
		if (!HEX.matcher(t).matches()) {
			return null;
		}
		String hex = t.regionMatches(true, 0, "0x", 0, 2) ? t.substring(2) : t;
		try {
			return af.getDefaultAddressSpace().getAddress(Long.parseUnsignedLong(hex, 16));
		}
		catch (NumberFormatException | ghidra.program.model.address.AddressOutOfBoundsException e) {
			return null;
		}
	}

	/** Address of a target: a symbol's address or a parsed address. */
	public static Address resolveAddress(Program program, String target) {
		List<Symbol> symbols = findSymbols(program, target);
		if (!symbols.isEmpty()) {
			return pickOne(target, symbols).getAddress();
		}
		Address a = parseAddress(program, target);
		if (a == null) {
			throw notFound(program, target);
		}
		return a;
	}

	/**
	 * A located target: its address, and the function when the target names a function or is
	 * exactly a function entry. Unlike {@link #resolveFunction}, an address or label inside a
	 * function does not become that function.
	 */
	public record Located(Address address, Function function, Symbol symbol) {}

	/** @return the location; {@code symbol} is set when the target was a name */
	public static Located locate(Program program, String target) {
		List<Symbol> symbols = findSymbols(program, target);
		if (!symbols.isEmpty()) {
			Symbol s = pickOne(target, symbols);
			Function f = s.getObject() instanceof Function fn ? fn : null;
			return new Located(s.getAddress(), f, s);
		}
		Address a = parseAddress(program, target);
		if (a == null) {
			throw notFound(program, target);
		}
		return new Located(a, program.getFunctionManager().getFunctionAt(a), null);
	}

	/** The function a target names, starts at, or contains. */
	public static Function resolveFunction(Program program, String target) {
		FunctionManager fm = program.getFunctionManager();
		List<Symbol> symbols = findSymbols(program, target);
		List<Symbol> functions = symbols.stream()
				.filter(s -> s.getSymbolType() == SymbolType.FUNCTION)
				.toList();
		if (!functions.isEmpty()) {
			Symbol s = pickOne(target, functions);
			Function f = (Function) s.getObject();
			if (f != null) {
				return f;
			}
		}
		Address a = !symbols.isEmpty() ? pickOne(target, symbols).getAddress()
				: parseAddress(program, target);
		if (a == null) {
			throw notFound(program, target);
		}
		Function f = fm.getFunctionAt(a);
		if (f == null) {
			f = fm.getFunctionContaining(a);
		}
		if (f == null) {
			throw new ToolException("No function at or containing " + Fmt.addr(a) + " ('" + target +
				"'). Use list_functions or search_symbols to find one.");
		}
		return f;
	}

	/** Symbols matching a name: exact simple name in any namespace, or a qualified path. */
	public static List<Symbol> findSymbols(Program program, String name) {
		if (name == null || name.isBlank()) {
			throw new ToolException("Missing required argument 'target'.");
		}
		String n = name.trim();
		SymbolTable st = program.getSymbolTable();
		Set<Symbol> found = new LinkedHashSet<>();
		if (n.contains("::")) {
			found.addAll(NamespaceUtils.getSymbols(n, program));
		}
		st.getSymbols(n).forEach(found::add);
		if (found.isEmpty() && n.contains("::")) {
			// Last resort: compare full qualified names (handles templates and odd namespaces).
			String last = n.substring(n.lastIndexOf("::") + 2);
			st.getSymbols(last).forEach(s -> {
				if (s.getName(true).equals(n)) {
					found.add(s);
				}
			});
		}
		List<Symbol> list = new ArrayList<>(found);
		list.sort(Comparator.comparing((Symbol s) -> s.getSymbolType() != SymbolType.FUNCTION)
				.thenComparing(s -> !s.isPrimary())
				.thenComparing(Symbol::getAddress));
		return list;
	}

	/** One symbol, or an error listing the candidates when they are at different addresses. */
	private static Symbol pickOne(String target, List<Symbol> all) {
		// A name can be both a function and a namespace (e.g. a function that owns a lambda
		// class). Prefer functions, then anything with a memory address.
		List<Symbol> symbols =
			all.stream().filter(s -> s.getSymbolType() == SymbolType.FUNCTION).toList();
		if (symbols.isEmpty()) {
			symbols = all.stream()
					.filter(
						s -> s.getAddress().isMemoryAddress() || s.getAddress().isExternalAddress())
					.toList();
		}
		if (symbols.isEmpty()) {
			symbols = all;
		}
		Symbol first = symbols.get(0);
		boolean sameAddress =
			symbols.stream().allMatch(s -> s.getAddress().equals(first.getAddress()));
		if (sameAddress) {
			return first;
		}
		StringBuilder sb = new StringBuilder("'" + target + "' is ambiguous; it matches " +
			symbols.size() + " symbols. Pass one of these addresses as the target instead:");
		for (Symbol s : symbols.subList(0, Math.min(MAX_CANDIDATES, symbols.size()))) {
			sb.append("\n  ")
					.append(Fmt.addr(s.getAddress()))
					.append("  ")
					.append(s.getName(true))
					.append(" (")
					.append(s.getSymbolType())
					.append(')');
		}
		if (symbols.size() > MAX_CANDIDATES) {
			sb.append("\n  ...");
		}
		throw new ToolException(sb.toString());
	}

	private static ToolException notFound(Program program, String target) {
		return new ToolException("No symbol or address '" + target + "' in " + program.getName() +
			". Names are case-sensitive; try search_symbols with a substring.");
	}

	/** Small description of a symbol for results. */
	public static Map<String, Object> symbolRow(Symbol s) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("name", s.getName(true));
		m.put("type", s.getSymbolType().toString());
		m.put("address", Fmt.addr(s.getAddress()));
		m.put("source", Fmt.source(s.getSource()));
		if (!s.isPrimary()) {
			m.put("primary", false);
		}
		if (s.isExternal()) {
			m.put("external", true);
		}
		return m;
	}
}
