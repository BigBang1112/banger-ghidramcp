package banger.mcp.ghidra;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;

/** Output conventions shared by all tools. */
public final class Fmt {

	private Fmt() {
	}

	/**
	 * Addresses in loaded memory are {@code 0x}-prefixed hex ({@code 0x140001000}); other spaces
	 * keep their space name ({@code EXTERNAL:00000010}, {@code Stack[-0x18]}). {@link Targets}
	 * parses both forms back.
	 */
	public static String addr(Address a) {
		if (a == null || a == Address.NO_ADDRESS) {
			return null; // namespaces and classes have no address
		}
		AddressSpace space = a.getAddressSpace();
		if (space.isLoadedMemorySpace() && !space.isOverlaySpace()) {
			return "0x" + Long.toHexString(a.getOffset());
		}
		return a.toString(true);
	}

	/** Lower-case source name: default, analysis, imported, user_defined. */
	public static String source(SourceType s) {
		return s == null ? null : s.name().toLowerCase(Locale.ROOT);
	}

	/** Qualified name ({@code ns::Class::method}); global symbols have no prefix. */
	public static String qualified(Symbol s) {
		return s == null ? null : s.getName(true);
	}

	public static String qualified(Function f) {
		return f == null ? null : f.getName(true);
	}

	/** Compact one-line function reference used inside other results. */
	public static Map<String, Object> funcRef(Function f) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("name", qualified(f));
		m.put("address", addr(f.getEntryPoint()));
		return m;
	}

	/** Trims long strings for list views. */
	public static String clip(String s, int max) {
		if (s == null || s.length() <= max) {
			return s;
		}
		return s.substring(0, max) + "…";
	}
}
