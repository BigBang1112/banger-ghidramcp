package banger.mcp.vt;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.feature.vt.api.main.VTAssociationType;
import ghidra.feature.vt.api.main.VTMatchInfo;
import ghidra.feature.vt.api.main.VTMatchSet;
import ghidra.feature.vt.api.main.VTScore;
import ghidra.feature.vt.api.util.VTAbstractProgramCorrelator;
import ghidra.framework.options.ToolOptions;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Matches functions and data by name evidence: each location gets a set of keys (derived from
 * all its non-default symbols), and locations whose key sets intersect are matched. Subclasses
 * choose the keys.
 */
abstract class SymbolEvidenceCorrelator extends VTAbstractProgramCorrelator {

	static final String INCLUDE_DATA = "Include Data";
	static final String MAX_CANDIDATES = "Maximum Candidates";

	/** A function entry or data start with the keys that identify it. */
	record Location(Address address, VTAssociationType type, Set<String> keys, int length) {}

	protected final NameNormalizer normalizer = NameNormalizer.get();

	SymbolEvidenceCorrelator(Program src, AddressSetView srcSet, Program dst, AddressSetView dstSet,
			ToolOptions options) {
		super(src, srcSet, dst, dstSet, options);
	}

	/** Identity keys for one symbol, or none. */
	protected abstract Set<String> keys(Symbol s);

	/** Whether ambiguous (1:N) candidates are reported too, with lower confidence. */
	protected abstract boolean reportAmbiguous();

	@Override
	protected void doCorrelate(VTMatchSet matchSet, TaskMonitor monitor) throws CancelledException {
		boolean data = getOptions().getBoolean(INCLUDE_DATA, true);
		int maxCandidates = getOptions().getInt(MAX_CANDIDATES, 4);
		monitor.setMessage("Indexing source symbols");
		List<Location> src = index(getSourceProgram(), getSourceAddressSet(), data, monitor);
		monitor.setMessage("Indexing destination symbols");
		List<Location> dst =
			index(getDestinationProgram(), getDestinationAddressSet(), data, monitor);

		Map<String, List<Location>> dstByKey = byKey(dst);
		Map<String, List<Location>> srcByKey = byKey(src);
		monitor.initialize(src.size());
		monitor.setMessage("Matching names");
		for (Location s : src) {
			monitor.incrementProgress(1);
			Set<Location> candidates = new LinkedHashSet<>();
			for (String k : s.keys()) {
				for (Location d : dstByKey.getOrDefault(k, List.of())) {
					if (d.type() == s.type()) {
						candidates.add(d);
					}
				}
			}
			if (candidates.isEmpty()) {
				continue;
			}
			if (candidates.size() == 1) {
				Location d = candidates.iterator().next();
				// Unique the other way too? (another source location may claim the same keys)
				int reverse = reverseCount(d, srcByKey, s.type());
				if (reverse == 1) {
					matchSet.addMatch(info(matchSet, s, d, 10.0));
					continue;
				}
				if (reportAmbiguous() && reverse <= maxCandidates) {
					matchSet.addMatch(info(matchSet, s, d, 10.0 / reverse));
				}
				continue;
			}
			if (reportAmbiguous() && candidates.size() <= maxCandidates) {
				for (Location d : candidates) {
					matchSet.addMatch(info(matchSet, s, d, 10.0 / candidates.size()));
				}
			}
		}
	}

	private static int reverseCount(Location d, Map<String, List<Location>> srcByKey,
			VTAssociationType type) {
		Set<Address> seen = new LinkedHashSet<>();
		for (String k : d.keys()) {
			for (Location s : srcByKey.getOrDefault(k, List.of())) {
				if (s.type() == type) {
					seen.add(s.address());
				}
			}
		}
		return seen.size();
	}

	private static Map<String, List<Location>> byKey(List<Location> locs) {
		Map<String, List<Location>> m = new HashMap<>();
		for (Location l : locs) {
			for (String k : l.keys()) {
				m.computeIfAbsent(k, x -> new ArrayList<>()).add(l);
			}
		}
		return m;
	}

	private List<Location> index(Program p, AddressSetView set, boolean data, TaskMonitor monitor)
			throws CancelledException {
		Map<Address, Location> out = new LinkedHashMap<>();
		for (Function f : p.getFunctionManager().getFunctions(set, true)) {
			monitor.checkCancelled();
			if (f.isExternal() || f.isThunk()) {
				continue;
			}
			Set<String> keys = keysAt(p, f.getEntryPoint());
			if (!keys.isEmpty()) {
				out.put(f.getEntryPoint(),
					new Location(f.getEntryPoint(), VTAssociationType.FUNCTION, keys,
						(int) f.getBody().getNumAddresses()));
			}
		}
		if (data) {
			DataIterator it = p.getListing().getDefinedData(set, true);
			while (it.hasNext()) {
				monitor.checkCancelled();
				Data d = it.next();
				if (out.containsKey(d.getAddress())) {
					continue;
				}
				Set<String> keys = keysAt(p, d.getAddress());
				if (!keys.isEmpty()) {
					out.put(d.getAddress(),
						new Location(d.getAddress(), VTAssociationType.DATA, keys, d.getLength()));
				}
			}
		}
		return new ArrayList<>(out.values());
	}

	private Set<String> keysAt(Program p, Address a) {
		Set<String> keys = new LinkedHashSet<>();
		for (Symbol s : p.getSymbolTable().getSymbols(a)) {
			if (normalizer.isEvidence(s)) {
				keys.addAll(keys(s));
			}
		}
		return keys;
	}

	private static VTMatchInfo info(VTMatchSet set, Location s, Location d, double confidence) {
		VTMatchInfo m = new VTMatchInfo(set);
		m.setSimilarityScore(new VTScore(1.0));
		m.setConfidenceScore(new VTScore(confidence));
		m.setSourceAddress(s.address());
		m.setDestinationAddress(d.address());
		m.setSourceLength(s.length());
		m.setDestinationLength(d.length());
		m.setAssociationType(s.type());
		m.setTag(null);
		return m;
	}
}
