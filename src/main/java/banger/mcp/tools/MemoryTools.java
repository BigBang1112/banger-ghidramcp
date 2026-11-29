package banger.mcp.tools;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import banger.mcp.ghidra.Fmt;
import banger.mcp.ghidra.GhidraContext;
import banger.mcp.ghidra.Targets;
import banger.mcp.server.Schema;
import banger.mcp.server.ToolArgs;
import banger.mcp.server.ToolDef;
import banger.mcp.server.ToolException;
import banger.mcp.server.ToolRegistry;
import banger.mcp.server.ToolResult;
import banger.mcp.vt.VTables;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolType;
import ghidra.util.DataConverter;
import ghidra.util.task.TaskMonitor;

/** Raw memory: reading bytes and values, searching byte patterns and text, and vtables. */
public final class MemoryTools {

	private static final int DEFAULT_READ = 256;
	private static final int MAX_READ = 4096;
	private static final int DEFAULT_HITS = 100;
	private static final int MAX_HITS = 1000;
	private static final int MAX_LABELS = 50;
	private static final int MAX_SLOTS_SHOWN = 512;

	private MemoryTools() {
	}

	public static void register(ToolRegistry registry, GhidraContext ctx) {
		registry.register(new ToolDef("read_memory", "Read memory",
			"Reads bytes at an address: a hex dump with ASCII, or values of one size (u8..u64, " +
				"in the program's byte order), or 'pointers', which names what each pointer " +
				"points at (function tables, vtables, string tables). Stops at the end of the " +
				"memory block; pass next_cursor back as 'cursor' to read on.",
			Schema.object()
					.program()
					.target("Address or symbol to read from")
					.integer("length",
						"Bytes to read (default " + DEFAULT_READ + ", max " + MAX_READ + ").")
					.choice("as", "How to show the bytes. Default hex.", "hex", "u8", "u16",
						"u32", "u64", "pointers")
					.string("cursor", "next_cursor from a previous call.")
					.build(),
			ToolDef.Hints.READ_ONLY, args -> readMemory(ctx.program(args), args)));

		registry.register(new ToolDef("search_memory", "Search memory",
			"Finds a byte pattern or a text in initialized memory, e.g. a magic constant, an " +
				"instruction sequence or a string that is not defined as data. Pass either " +
				"'bytes' (hex, '??' matches any byte: '48 8b ?? 24') or 'text'. Each hit shows " +
				"the block, the function or data it is in, and how often that is referenced.",
			Schema.object()
					.program()
					.string("bytes", "Hex byte pattern; spaces optional; '??' is a wildcard byte.")
					.string("text", "Text to find, encoded as 'encoding'.")
					.choice("encoding", "Encoding of 'text'. Default utf8 (which covers ASCII).",
						"utf8", "utf16")
					.string("block",
						"Only search this memory block, e.g. '.rdata' (see program_info).")
					.integer("max_results",
						"Hits per page (default " + DEFAULT_HITS + ", max " + MAX_HITS + ").")
					.string("cursor", "next_cursor from a previous call.")
					.build(),
			ToolDef.Hints.READ_ONLY, args -> searchMemory(ctx.program(args), args)));

		registry.register(new ToolDef("get_vtable", "Get vtable",
			"The virtual function table(s) of a C++ class: each slot's index, offset and the " +
				"function it points at, with pure virtual slots marked. Pass a class " +
				"('fixture::Circle', every vtable it has under multiple inheritance) or a " +
				"vtable's symbol or address. Works with MSVC (RTTI or PDB) and Itanium " +
				"(GCC/Clang) vtables.",
			Schema.object()
					.program()
					.target("Class, or vtable symbol or address")
					.build(),
			ToolDef.Hints.READ_ONLY,
			args -> getVtable(ctx.program(args), args.requireString("target"))));
	}

	// -------------------------------------------------------------------------------------------
	// read_memory

	private static ToolResult readMemory(Program p, ToolArgs args) {
		String target = args.requireString("target");
		String cursor = args.string("cursor", null);
		Address start;
		if (cursor != null) {
			start = Targets.parseAddress(p, cursor);
			if (start == null) {
				throw new ToolException("Invalid cursor '" + cursor + "'.");
			}
		}
		else {
			start = Targets.resolveAddress(p, target);
		}
		String as = args.string("as", "hex").toLowerCase(Locale.ROOT);
		int size = switch (as) {
			case "hex", "u8" -> 1;
			case "u16" -> 2;
			case "u32" -> 4;
			case "u64" -> 8;
			case "pointers" -> p.getDefaultPointerSize();
			default -> throw new ToolException(
				"'as' must be hex, u8, u16, u32, u64 or pointers.");
		};

		Memory mem = p.getMemory();
		MemoryBlock block = mem.getBlock(start);
		if (block == null) {
			throw new ToolException(Fmt.addr(start) + " is not in any memory block of " +
				p.getName() + ". program_info lists the blocks.");
		}
		if (!block.isInitialized()) {
			throw new ToolException(Fmt.addr(start) + " is in " + block.getName() +
				", which is uninitialized (like .bss): it has no bytes in the file.");
		}
		long inBlock = block.getEnd().subtract(start) + 1;
		int n = (int) Math.min(Math.clamp(args.integer("length", DEFAULT_READ), 1, MAX_READ),
			inBlock);
		n -= n % size;
		if (n == 0) {
			throw new ToolException("Fewer than " + size + " bytes are left in " +
				block.getName() + " at " + Fmt.addr(start) + ".");
		}
		byte[] buf = new byte[n];
		try {
			n = mem.getBytes(start, buf);
		}
		catch (MemoryAccessException e) {
			throw new ToolException("Cannot read " + Fmt.addr(start) + ": " + e.getMessage());
		}
		n -= n % size;

		StringBuilder sb = new StringBuilder();
		sb.append("; ")
				.append(Fmt.addr(start))
				.append(" in ")
				.append(block.getName())
				.append(" (")
				.append(perms(block))
				.append("), ")
				.append(n)
				.append(" bytes");
		String here = describe(p, start);
		if (here != null) {
			sb.append(", at ").append(here);
		}
		sb.append('\n');
		if (as.equals("hex")) {
			hexDump(sb, start, buf, n);
		}
		else if (as.equals("pointers")) {
			pointers(sb, p, start, n);
		}
		else {
			values(sb, p, start, buf, n, size);
		}
		labels(sb, p, start, n);

		Address next = null;
		try {
			next = n < inBlock ? start.add(n) : nextInitializedBlock(mem, block);
		}
		catch (RuntimeException e) {
			// end of the address space: nothing to read on
		}
		if (next != null) {
			sb.append("; next_cursor: ").append(Fmt.addr(next)).append('\n');
		}
		return ToolResult.text(sb.toString());
	}

	private static String perms(MemoryBlock b) {
		return (b.isRead() ? "r" : "-") + (b.isWrite() ? "w" : "-") + (b.isExecute() ? "x" : "-");
	}

	private static Address nextInitializedBlock(Memory mem, MemoryBlock current) {
		for (MemoryBlock b : mem.getBlocks()) {
			if (b.isInitialized() && b.getStart().compareTo(current.getEnd()) > 0) {
				return b.getStart();
			}
		}
		return null;
	}

	private static void hexDump(StringBuilder sb, Address start, byte[] buf, int n) {
		HexFormat hex = HexFormat.of();
		for (int line = 0; line < n; line += 16) {
			sb.append(String.format("%-14s", Fmt.addr(start.add(line))));
			StringBuilder ascii = new StringBuilder();
			for (int i = 0; i < 16; i++) {
				if (line + i < n) {
					byte b = buf[line + i];
					sb.append(hex.toHexDigits(b)).append(' ');
					ascii.append(b >= 0x20 && b < 0x7f ? (char) b : '.');
				}
				else {
					sb.append("   ");
				}
				if (i == 7) {
					sb.append(' ');
				}
			}
			sb.append(" |").append(ascii).append("|\n");
		}
	}

	private static void values(StringBuilder sb, Program p, Address start, byte[] buf, int n,
			int size) {
		DataConverter dc = DataConverter.getInstance(p.getLanguage().isBigEndian());
		int perLine = Math.max(1, 16 / size);
		for (int i = 0; i < n; i += size) {
			if ((i / size) % perLine == 0) {
				if (i > 0) {
					sb.append('\n');
				}
				sb.append(String.format("%-14s", Fmt.addr(start.add(i))));
			}
			long v = dc.getValue(buf, i, size);
			sb.append(String.format("0x%0" + (size * 2) + "x ", v));
		}
		sb.append('\n');
	}

	private static void pointers(StringBuilder sb, Program p, Address start, int n) {
		int ptr = p.getDefaultPointerSize();
		Memory mem = p.getMemory();
		DataConverter dc = DataConverter.getInstance(p.getLanguage().isBigEndian());
		byte[] one = new byte[ptr];
		for (int i = 0; i < n; i += ptr) {
			Address slot = start.add(i);
			sb.append(String.format("%-14s", Fmt.addr(slot)));
			long v;
			try {
				mem.getBytes(slot, one);
				v = dc.getValue(one, ptr);
			}
			catch (MemoryAccessException e) {
				sb.append("??\n");
				continue;
			}
			sb.append(String.format("0x%0" + (ptr * 2) + "x", v));
			Address to = VTables.pointer(p, slot);
			String name = to == null ? null : describe(p, to);
			if (v == 0) {
				sb.append("  null");
			}
			else if (name != null) {
				sb.append("  ").append(name);
			}
			sb.append('\n');
		}
	}

	/** Non-default symbols inside the range, so tables and arrays can be read in context. */
	private static void labels(StringBuilder sb, Program p, Address start, int n) {
		if (n <= 1) {
			return;
		}
		List<String> found = new ArrayList<>();
		boolean more = false;
		for (Symbol s : p.getSymbolTable()
				.getPrimarySymbolIterator(new AddressSet(start, start.add(n - 1)), true)) {
			if (s.isDynamic() || s.getAddress().equals(start)) {
				continue;
			}
			if (found.size() == MAX_LABELS) {
				more = true;
				break;
			}
			found.add(Fmt.addr(s.getAddress()) + "  " + s.getName(true));
		}
		if (!found.isEmpty()) {
			sb.append("; symbols in range:\n");
			found.forEach(f -> sb.append(";   ").append(f).append('\n'));
			if (more) {
				sb.append(";   ...\n");
			}
		}
	}

	/**
	 * What is at an address: a symbol, a function plus offset, or defined data plus offset.
	 * Null when there is nothing with a name.
	 */
	private static String describe(Program p, Address a) {
		Function f = p.getFunctionManager().getFunctionContaining(a);
		if (f != null) {
			Symbol s = p.getSymbolTable().getPrimarySymbol(a);
			return s != null && !s.isDynamic() ? s.getName(true)
					: withOffset(Fmt.qualified(f), a.subtract(f.getEntryPoint()));
		}
		Data d = p.getListing().getDataContaining(a);
		Address base = d != null ? d.getAddress() : a;
		// The address's own label first, else the label of the data item it is in.
		Symbol own = p.getSymbolTable().getPrimarySymbol(a);
		Symbol l = own != null && !own.isDynamic() ? own
				: p.getSymbolTable().getPrimarySymbol(base);
		String name = l == null || l.isDynamic() ? null
				: withOffset(l.getName(true), a.subtract(l.getAddress()));
		// String labels (s_..., anon_var...) say little: always show the text too.
		if (d != null && d.hasStringValue()) {
			String text = "\"" + Fmt.clip(String.valueOf(d.getValue()).replace("\n", "\\n"), 60) +
				"\"";
			return name == null ? withOffset(text, a.subtract(base)) : name + " = " + text;
		}
		return name;
	}

	private static String withOffset(String name, long offset) {
		return offset == 0 ? name : name + "+0x" + Long.toHexString(offset);
	}

	// -------------------------------------------------------------------------------------------
	// search_memory

	private static ToolResult searchMemory(Program p, ToolArgs args) {
		String hexArg = args.string("bytes", null);
		String text = args.string("text", null);
		boolean hasHex = hexArg != null && !hexArg.isBlank();
		boolean hasText = text != null && !text.isEmpty();
		if (hasHex == hasText) {
			throw new ToolException("Pass either 'bytes' (a hex pattern) or 'text', not both.");
		}
		byte[] pattern;
		byte[] mask;
		if (hasHex) {
			byte[][] pm = parsePattern(hexArg);
			pattern = pm[0];
			mask = pm[1];
		}
		else {
			pattern = text.getBytes(encoding(p, args.string("encoding", "utf8")));
			mask = null;
		}

		Memory mem = p.getMemory();
		AddressSetView scope = mem.getLoadedAndInitializedAddressSet();
		String blockName = args.string("block", null);
		if (blockName != null && !blockName.isBlank()) {
			MemoryBlock b = mem.getBlock(blockName.trim());
			if (b == null) {
				List<String> names = new ArrayList<>();
				for (MemoryBlock mb : mem.getBlocks()) {
					names.add(mb.getName());
				}
				throw new ToolException("No memory block '" + blockName + "'. Blocks: " +
					String.join(", ", names));
			}
			scope = scope.intersect(new AddressSet(b.getStart(), b.getEnd()));
		}
		String cursor = args.string("cursor", null);
		if (cursor != null) {
			Address from = Targets.parseAddress(p, cursor);
			if (from == null) {
				throw new ToolException("Invalid cursor '" + cursor + "'.");
			}
			scope = scope.isEmpty() || from.compareTo(scope.getMaxAddress()) > 0
					? new AddressSet()
					: scope.intersectRange(from, scope.getMaxAddress());
		}
		int max = Math.clamp(args.integer("max_results", DEFAULT_HITS), 1, MAX_HITS);

		List<Map<String, Object>> hits = new ArrayList<>();
		Address next = null;
		search: for (AddressRange r : scope.getAddressRanges()) {
			Address from = r.getMinAddress();
			while (from != null && from.compareTo(r.getMaxAddress()) <= 0) {
				Address hit = mem.findBytes(from, r.getMaxAddress(), pattern, mask, true,
					TaskMonitor.DUMMY);
				if (hit == null) {
					break;
				}
				if (hits.size() == max) {
					next = hit;
					break search;
				}
				hits.add(hitRow(p, hit));
				from = hit.next();
			}
		}
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("pattern", hexPattern(pattern, mask));
		out.put("matches", hits);
		out.put("next_cursor", next == null ? null : Fmt.addr(next));
		return ToolResult.json(out);
	}

	/** Parses "48 8b ?? 24" (or "488b??24") into bytes and a mask (0 for wildcards). */
	static byte[][] parsePattern(String text) {
		String t = text.replaceAll("\\s+", "");
		if (t.regionMatches(true, 0, "0x", 0, 2)) {
			t = t.substring(2);
		}
		if (t.isEmpty() || t.length() % 2 != 0) {
			throw new ToolException("'bytes' must be pairs of hex digits or '??', e.g. " +
				"'48 8b ?? 24'; got '" + text + "'.");
		}
		int n = t.length() / 2;
		byte[] bytes = new byte[n];
		byte[] mask = new byte[n];
		boolean fixed = false;
		for (int i = 0; i < n; i++) {
			String pair = t.substring(2 * i, 2 * i + 2);
			if (pair.equals("??")) {
				continue; // bytes[i] = 0, mask[i] = 0
			}
			try {
				bytes[i] = (byte) Integer.parseInt(pair, 16);
			}
			catch (NumberFormatException e) {
				throw new ToolException("'" + pair + "' in 'bytes' is not a hex byte or '??'.");
			}
			mask[i] = (byte) 0xff;
			fixed = true;
		}
		if (!fixed) {
			throw new ToolException("'bytes' needs at least one byte that is not '??'.");
		}
		return new byte[][] { bytes, mask };
	}

	private static Charset encoding(Program p, String name) {
		return switch (name.toLowerCase(Locale.ROOT)) {
			case "utf8", "ascii" -> StandardCharsets.UTF_8;
			case "utf16" -> p.getLanguage().isBigEndian() ? StandardCharsets.UTF_16BE
					: StandardCharsets.UTF_16LE;
			default -> throw new ToolException("'encoding' must be utf8 or utf16.");
		};
	}

	private static String hexPattern(byte[] pattern, byte[] mask) {
		HexFormat hex = HexFormat.of();
		StringBuilder sb = new StringBuilder();
		for (int i = 0; i < pattern.length; i++) {
			if (i > 0) {
				sb.append(' ');
			}
			sb.append(mask != null && mask[i] == 0 ? "??" : hex.toHexDigits(pattern[i]));
		}
		return sb.toString();
	}

	private static Map<String, Object> hitRow(Program p, Address hit) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("address", Fmt.addr(hit));
		MemoryBlock b = p.getMemory().getBlock(hit);
		m.put("block", b == null ? null : b.getName());
		Function f = p.getFunctionManager().getFunctionContaining(hit);
		if (f != null) {
			m.put("function", withOffset(Fmt.qualified(f), hit.subtract(f.getEntryPoint())));
			return m;
		}
		Data d = p.getListing().getDataContaining(hit);
		Address item = d != null ? d.getAddress() : hit;
		if (d != null) {
			String where = describe(p, hit);
			m.put("data", (where != null ? where : Fmt.addr(item)) + " (" +
				d.getDataType().getDisplayName() + ")");
		}
		int refs = p.getReferenceManager().getReferenceCountTo(item);
		if (refs > 0) {
			m.put("references", refs);
		}
		return m;
	}

	// -------------------------------------------------------------------------------------------
	// get_vtable

	private static ToolResult getVtable(Program p, String target) {
		SymbolTable st = p.getSymbolTable();
		List<VTables.VTable> tables = new ArrayList<>();
		Namespace cls = null;
		for (Symbol s : Targets.findSymbols(p, target)) {
			if ((s.getSymbolType() == SymbolType.CLASS ||
				s.getSymbolType() == SymbolType.NAMESPACE) &&
				s.getObject() instanceof Namespace n) {
				cls = n;
				break;
			}
		}
		if (cls != null) {
			// PDB and RTTI can both name one vtable: one entry per address, the longer name.
			Map<Address, Symbol> vts = new java.util.TreeMap<>();
			for (Symbol s : st.getSymbols(cls)) {
				if (VTables.isVTableName(s.getName()) && s.getAddress().isMemoryAddress()) {
					vts.merge(s.getAddress(), s,
						(a, b) -> a.getName().length() >= b.getName().length() ? a : b);
				}
			}
			for (Symbol s : vts.values()) {
				tables.add(VTables.at(p, s.getAddress(), s.getName(true),
					VTables.isItaniumName(s.getName())));
			}
			if (tables.isEmpty()) {
				throw new ToolException(cls.getName(true) + " has no vtable symbol (no virtual " +
					"methods, or no RTTI/debug info named it). If you know where it is, pass its " +
					"address; search_symbols with query 'vftable' or 'vtable' lists named ones.");
			}
		}
		else {
			Address a = Targets.resolveAddress(p, target);
			Symbol named = null;
			for (Symbol s : st.getSymbols(a)) {
				if (VTables.isVTableName(s.getName())) {
					named = s;
					break;
				}
			}
			// An unnamed address is read as MSVC-style: slot 0 at the address itself.
			tables.add(VTables.at(p, a, named == null ? Fmt.addr(a) : named.getName(true),
				named != null && VTables.isItaniumName(named.getName())));
		}

		List<Map<String, Object>> out = new ArrayList<>();
		for (VTables.VTable t : tables) {
			out.add(vtableRow(p, t));
		}
		Map<String, Object> result = new LinkedHashMap<>();
		if (cls != null) {
			result.put("class", cls.getName(true));
		}
		result.put("vtables", out);
		return ToolResult.json(result);
	}

	private static Map<String, Object> vtableRow(Program p, VTables.VTable t) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("vtable", t.key());
		m.put("address", Fmt.addr(t.address()));
		m.put("layout", t.itanium() ? "itanium" : "msvc");
		if (t.itanium()) {
			try {
				long top = t.pointerSize() == 8 ? p.getMemory().getLong(t.address())
						: p.getMemory().getInt(t.address());
				m.put("offset_to_top", top);
			}
			catch (MemoryAccessException e) {
				// header not readable: leave it out
			}
		}
		m.put("slot_count", t.slots().size());
		List<Map<String, Object>> slots = new ArrayList<>();
		for (int i = 0; i < t.slots().size() && i < MAX_SLOTS_SHOWN; i++) {
			Map<String, Object> s = new LinkedHashMap<>();
			long offset = (long) i * t.pointerSize();
			s.put("index", i);
			s.put("offset", "0x" + Long.toHexString(offset));
			Function f = t.slots().get(i);
			if (f != null) {
				s.put("function", Fmt.qualified(f));
				s.put("address", Fmt.addr(f.getEntryPoint()));
				String name = f.getName();
				if (name.contains("purecall") || name.contains("__cxa_pure_virtual")) {
					s.put("pure", true);
				}
			}
			else {
				Address to = VTables.pointer(p, t.firstSlot().add(offset));
				s.put("function", null);
				s.put("points_to", to == null ? null : Fmt.addr(to));
			}
			slots.add(s);
		}
		m.put("slots", slots);
		return m;
	}
}
