package banger.mcp.vt;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.regex.Pattern;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Finds C++ vtables by their symbols (MSVC RTTI or PDB {@code vftable}, Itanium {@code vtable})
 * and reads their slots. Used by the vtable correlator and by the get_vtable tool.
 */
public final class VTables {

	/**
	 * One vtable.
	 *
	 * @param address     where the vtable symbol is
	 * @param key         class identity, the same in every build (plus "#n" for repeats)
	 * @param firstSlot   address of slot 0 (after offset-to-top and typeinfo for Itanium)
	 * @param slots       slot targets; null where a slot does not point at a function
	 * @param pointerSize slot size in bytes
	 * @param itanium     Itanium (GCC/Clang) layout rather than MSVC
	 */
	public record VTable(Address address, String key, Address firstSlot, List<Function> slots,
			int pointerSize, boolean itanium) {

		/** Size in bytes, as reported for a data match. */
		public int length() {
			return Math.max(1, slots.size()) * pointerSize;
		}
	}

	/** MSVC "vftable" (RTTI and PDB spellings, including "{for `Base'}"), Itanium "vtable". */
	private static final Pattern MSVC = Pattern.compile("^`?vftable'?(?:\\{for .*\\}|_for_.*)?$");
	private static final Pattern ITANIUM = Pattern.compile("^(?:vtable|_ZTV.*)$");
	private static final int MAX_SLOTS = 2048;

	private VTables() {
	}

	/** True if {@code name} (a simple symbol name) names a vtable. */
	public static boolean isVTableName(String name) {
		return MSVC.matcher(name).matches() || ITANIUM.matcher(name).matches();
	}

	/** True if {@code name} names an Itanium vtable (which starts with two header words). */
	public static boolean isItaniumName(String name) {
		return !MSVC.matcher(name).matches() && ITANIUM.matcher(name).matches();
	}

	/** Finds the vtables of a program, keyed by class (plus an ordinal for repeats). */
	public static List<VTable> find(Program p, TaskMonitor monitor) throws CancelledException {
		NameNormalizer nn = NameNormalizer.get();
		Map<Address, String> found = new LinkedHashMap<>();
		Map<Address, Boolean> itanium = new HashMap<>();
		SymbolIterator it = p.getSymbolTable().getAllSymbols(false);
		while (it.hasNext()) {
			monitor.checkCancelled();
			Symbol s = it.next();
			String n = s.getName();
			boolean ms = MSVC.matcher(n).matches();
			boolean gnu = !ms && ITANIUM.matcher(n).matches();
			if (!ms && !gnu || s.getAddress().isExternalAddress() ||
				!s.getAddress().isMemoryAddress()) {
				continue;
			}
			String key = gnu && n.startsWith("_ZTV") ? n.substring(4)
					: nn.normalize(s.getParentNamespace().getName(true)) + "::" +
						n.replace("`", "").replace("'", "");
			// Prefer the longest (most specific) key at an address, e.g. PDB over RTTI spelling.
			found.merge(s.getAddress(), key, (a, b) -> a.length() >= b.length() ? a : b);
			itanium.put(s.getAddress(), gnu);
		}
		// Repeated keys (several vtables of one class under multiple inheritance) keep their order.
		Map<String, Integer> ordinal = new HashMap<>();
		List<VTable> out = new ArrayList<>();
		for (Address a : new TreeSet<>(found.keySet())) {
			String key = found.get(a);
			int n = ordinal.merge(key, 1, Integer::sum);
			VTable t = at(p, a, n == 1 ? key : key + "#" + n, itanium.get(a));
			if (!t.slots().isEmpty()) {
				out.add(t);
			}
		}
		return out;
	}

	/**
	 * Reads the vtable at {@code vt}. Its length comes from the array Ghidra's RTTI analysis
	 * defines there; without one, slots are read until something else starts or a slot stops
	 * pointing at code.
	 */
	public static VTable at(Program p, Address vt, String key, boolean itanium) {
		int ptr = p.getDefaultPointerSize();
		Memory mem = p.getMemory();
		Address start = vt;
		int count = -1;
		try {
			if (itanium) {
				start = vt.add(2L * ptr); // offset-to-top, typeinfo
			}
			else {
				// Ghidra's RTTI analysis defines the vftable as an array of exactly its slots.
				Data d = p.getListing().getDataAt(vt);
				if (d != null && (d.isArray() || d.isPointer()) && d.getLength() % ptr == 0 &&
					d.getLength() > 0) {
					count = d.getLength() / ptr;
				}
			}
		}
		catch (Exception e) {
			return new VTable(vt, key, vt, List.of(), ptr, itanium);
		}
		List<Function> out = new ArrayList<>();
		for (int i = 0; i < (count < 0 ? MAX_SLOTS : count); i++) {
			Address slot;
			try {
				slot = start.add((long) i * ptr);
			}
			catch (Exception e) {
				break;
			}
			if (count < 0 && i > 0 && endsHere(p, slot)) {
				break;
			}
			Address target = pointer(p, slot);
			MemoryBlock b = target == null ? null : mem.getBlock(target);
			if (b == null ||
				!b.isExecute() && p.getFunctionManager().getFunctionAt(target) == null) {
				if (count < 0) {
					break; // walked past the end
				}
				out.add(null);
				continue;
			}
			Function f = p.getFunctionManager().getFunctionAt(target);
			if (f != null && f.isThunk()) {
				Function t = f.getThunkedFunction(true);
				f = t == null || t.isExternal() ? f : t;
			}
			out.add(f);
		}
		return new VTable(vt, key, start, out, ptr, itanium);
	}

	/** While walking: another labelled item starts here. */
	private static boolean endsHere(Program p, Address a) {
		for (Symbol s : p.getSymbolTable().getSymbols(a)) {
			if (!s.isDynamic()) {
				return true;
			}
		}
		return false;
	}

	/** The pointer stored at {@code a}, or null if it is zero or points outside memory. */
	public static Address pointer(Program p, Address a) {
		int ptr = p.getDefaultPointerSize();
		Memory mem = p.getMemory();
		try {
			long v = ptr == 8 ? mem.getLong(a) : ptr == 4 ? mem.getInt(a) & 0xffffffffL : -1;
			if (v <= 0) {
				return null;
			}
			Address t = p.getAddressFactory().getDefaultAddressSpace().getAddress(v);
			return mem.contains(t) ? t : null;
		}
		catch (MemoryAccessException | RuntimeException e) {
			return null;
		}
	}
}
