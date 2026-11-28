package banger.mcp.vt;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.regex.Pattern;

import ghidra.feature.vt.api.main.VTAssociationType;
import ghidra.feature.vt.api.main.VTMatchInfo;
import ghidra.feature.vt.api.main.VTMatchSet;
import ghidra.feature.vt.api.main.VTProgramCorrelator;
import ghidra.feature.vt.api.main.VTScore;
import ghidra.feature.vt.api.util.VTAbstractProgramCorrelator;
import ghidra.feature.vt.api.util.VTAbstractProgramCorrelatorFactory;
import ghidra.feature.vt.api.util.VTOptions;
import ghidra.framework.options.ToolOptions;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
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
 * Matches virtual functions through vtables. Vtables are paired by their class name (RTTI or
 * debug info, which is the same in every build and on every architecture); slot i of a vtable
 * is then slot i of its counterpart. Each vtable votes for its slot pairs. A function that two
 * vtables map to different counterparts (identical-code folding differs between builds, or a
 * shared stub such as _purecall) is dropped. The vtables themselves are reported as data
 * matches. Never compares code, so it works across instruction sets and on stripped builds
 * that keep RTTI.
 */
public class BangerVTableSlotProgramCorrelatorFactory extends VTAbstractProgramCorrelatorFactory {

	public static final String NAME = "BangerMCP: VTable Slot Match";

	static final String INCLUDE_DATA = "Include Vtables As Data";
	static final String ALLOW_DIFFERENT_LENGTHS = "Allow Different Slot Counts";

	@Override
	public String getName() {
		return NAME;
	}

	@Override
	public String getDescription() {
		return "Pairs vtables by class name (MSVC RTTI 'vftable', Itanium 'vtable') and matches " +
			"the functions in the same slots. Works across architectures (x86-64 and x86) and " +
			"on stripped builds with RTTI. Functions that different vtables disagree on are " +
			"dropped. Confidence is the number of vtables voting for the pair.";
	}

	@Override
	public int getPriority() {
		return 37;
	}

	@Override
	public VTOptions createDefaultOptions() {
		VTOptions o = new VTOptions(NAME);
		o.setBoolean(INCLUDE_DATA, true);
		o.setBoolean(ALLOW_DIFFERENT_LENGTHS, false);
		return o;
	}

	@Override
	protected VTProgramCorrelator doCreateCorrelator(Program src, AddressSetView srcSet,
			Program dst,
			AddressSetView dstSet, VTOptions options) {
		return new Correlator(src, srcSet, dst, dstSet, options);
	}

	/** One vtable: its address, identity key and slot targets (null where not a function). */
	record VTable(Address address, String key, List<Function> slots, int pointerSize) {
		int length() {
			return Math.max(1, slots.size()) * pointerSize;
		}
	}

	/** MSVC "vftable" (RTTI and PDB spellings, including "{for `Base'}"), Itanium "vtable". */
	private static final Pattern MSVC = Pattern.compile("^`?vftable'?(?:\\{for .*\\}|_for_.*)?$");
	private static final Pattern ITANIUM = Pattern.compile("^(?:vtable|_ZTV.*)$");
	private static final int MAX_SLOTS = 2048;

	/** Finds the vtables of a program, keyed by class (plus an ordinal for repeats). */
	static List<VTable> vtables(Program p, TaskMonitor monitor) throws CancelledException {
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
			List<Function> slots = slots(p, a, itanium.get(a));
			if (!slots.isEmpty()) {
				out.add(
					new VTable(a, n == 1 ? key : key + "#" + n, slots, p.getDefaultPointerSize()));
			}
		}
		return out;
	}

	private static List<Function> slots(Program p, Address vt, boolean itanium) {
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
			return List.of();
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
			Address target = pointerAt(p, mem, slot, ptr);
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
		return out;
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

	private static Address pointerAt(Program p, Memory mem, Address a, int ptr) {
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

	static final class Correlator extends VTAbstractProgramCorrelator {
		Correlator(Program src, AddressSetView srcSet, Program dst, AddressSetView dstSet,
				ToolOptions options) {
			super(src, srcSet, dst, dstSet, options);
		}

		@Override
		public String getName() {
			return NAME;
		}

		@Override
		protected void doCorrelate(VTMatchSet matchSet, TaskMonitor monitor)
				throws CancelledException {
			boolean data = getOptions().getBoolean(INCLUDE_DATA, true);
			boolean allowDifferent = getOptions().getBoolean(ALLOW_DIFFERENT_LENGTHS, false);
			monitor.setMessage("Finding source vtables");
			List<VTable> srcTables = vtables(getSourceProgram(), monitor);
			monitor.setMessage("Finding destination vtables");
			Map<String, VTable> dstByKey = new HashMap<>();
			for (VTable t : vtables(getDestinationProgram(), monitor)) {
				dstByKey.put(t.key(), t);
			}

			Map<Function, Map<Function, Integer>> votes = new LinkedHashMap<>();
			Map<Function, Map<Function, Integer>> reverse = new HashMap<>();
			monitor.initialize(srcTables.size());
			for (VTable s : srcTables) {
				monitor.checkCancelled();
				monitor.incrementProgress(1);
				VTable d = dstByKey.get(s.key());
				if (d == null || (!allowDifferent && d.slots().size() != s.slots().size())) {
					continue;
				}
				if (data && getSourceAddressSet().contains(s.address()) &&
					getDestinationAddressSet().contains(d.address())) {
					matchSet.addMatch(
						info(matchSet, s.address(), s.length(), d.address(), d.length(),
							VTAssociationType.DATA, 1.0, 10.0));
				}
				// With different counts only the common prefix (inherited slots) is compared.
				int n = Math.min(s.slots().size(), d.slots().size());
				for (int i = 0; i < n; i++) {
					Function sf = s.slots().get(i);
					Function df = d.slots().get(i);
					if (sf == null || df == null || sf.isExternal() || df.isExternal()) {
						continue;
					}
					votes.computeIfAbsent(sf, k -> new HashMap<>()).merge(df, 1, Integer::sum);
					reverse.computeIfAbsent(df, k -> new HashMap<>()).merge(sf, 1, Integer::sum);
				}
			}

			for (Map.Entry<Function, Map<Function, Integer>> e : votes.entrySet()) {
				Function sf = e.getKey();
				if (e.getValue().size() != 1) {
					continue; // vtables disagree about this function
				}
				Map.Entry<Function, Integer> only = e.getValue().entrySet().iterator().next();
				Function df = only.getKey();
				if (reverse.get(df).size() != 1) {
					continue;
				}
				if (!getSourceAddressSet().contains(sf.getEntryPoint()) ||
					!getDestinationAddressSet().contains(df.getEntryPoint())) {
					continue;
				}
				matchSet.addMatch(
					info(matchSet, sf.getEntryPoint(), (int) sf.getBody().getNumAddresses(),
						df.getEntryPoint(), (int) df.getBody().getNumAddresses(),
						VTAssociationType.FUNCTION, 1.0,
						only.getValue()));
			}
		}

		private static VTMatchInfo info(VTMatchSet set, Address s, int sLen, Address d, int dLen,
				VTAssociationType type, double similarity, double confidence) {
			VTMatchInfo m = new VTMatchInfo(set);
			m.setSimilarityScore(new VTScore(similarity));
			m.setConfidenceScore(new VTScore(confidence));
			m.setSourceAddress(s);
			m.setDestinationAddress(d);
			m.setSourceLength(sLen);
			m.setDestinationLength(dLen);
			m.setAssociationType(type);
			m.setTag(null);
			return m;
		}
	}
}
