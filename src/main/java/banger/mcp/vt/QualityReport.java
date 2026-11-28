package banger.mcp.vt;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import banger.mcp.ghidra.Fmt;
import ghidra.app.plugin.match.ExactBytesFunctionHasher;
import ghidra.app.plugin.match.ExactInstructionsFunctionHasher;
import ghidra.app.plugin.match.ExactMnemonicsFunctionHasher;
import ghidra.app.plugin.match.FunctionHasher;
import ghidra.app.plugin.match.MatchData;
import ghidra.app.plugin.match.MatchFunctions;
import ghidra.app.plugin.match.MatchFunctions.MatchedFunctions;
import ghidra.app.plugin.match.MatchedData;
import ghidra.feature.vt.api.db.VTSessionDB;
import ghidra.feature.vt.api.main.VTAssociation;
import ghidra.feature.vt.api.main.VTAssociationStatus;
import ghidra.feature.vt.api.main.VTAssociationType;
import ghidra.feature.vt.api.main.VTMatch;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * How trustworthy is each kind of non-name evidence for this pair of builds (PLAN.md
 * section 6.4)? In symbolized builds, names are near-ground-truth, so byte, instruction,
 * mnemonic and data matching are replayed blind (with Ghidra's matching primitives, no
 * session needed) and scored against the names, by function size. With a session, the
 * accepted matches are audited against the names as well.
 */
public final class QualityReport {

	/** Pairs both sides agree on by unique normalized name. */
	record Truth(Map<Address, Address> fwd, Map<Address, Address> inv) {}

	private static final String[] BUCKETS =
		{ "tiny (<16 bytes)", "small (16-63)", "medium (64-255)", "large (256+)" };

	private QualityReport() {
	}

	public static Map<String, Object> build(Program src, Program dst, VTSessionDB session,
			TaskMonitor monitor)
			throws CancelledException {
		monitor.setMessage("Building name ground truth");
		Truth ft = truth(functionNames(src, monitor), functionNames(dst, monitor));
		Truth dt = truth(dataNames(src, monitor), dataNames(dst, monitor));

		Map<String, Object> evidence = new LinkedHashMap<>();
		AddressSetView sa = src.getMemory().getLoadedAndInitializedAddressSet();
		AddressSetView da = dst.getMemory().getLoadedAndInitializedAddressSet();
		Object[][] hashers = { { "exact_bytes", ExactBytesFunctionHasher.INSTANCE },
			{ "exact_instructions", ExactInstructionsFunctionHasher.INSTANCE },
			{ "exact_mnemonics", ExactMnemonicsFunctionHasher.INSTANCE } };
		for (Object[] h : hashers) {
			monitor.setMessage("Replaying " + h[0]);
			FunctionHasher hasher = (FunctionHasher) h[1];
			List<MatchedFunctions> matches;
			synchronized (hasher) { // Ghidra's hasher singletons share one digest
				matches = MatchFunctions.matchFunctions(src, sa, dst, da, 1, true, false, hasher,
					monitor);
			}
			Score score = new Score(ft);
			for (MatchedFunctions m : matches) {
				Function a = src.getFunctionManager().getFunctionAt(m.getAFunctionAddress());
				Function b = dst.getFunctionManager().getFunctionAt(m.getBFunctionAddress());
				if (a == null || b == null || a.isThunk() || b.isThunk()) {
					continue;
				}
				long size = Math.min(a.getBody().getNumAddresses(), b.getBody().getNumAddresses());
				score.add(m.getAFunctionAddress(), m.getBFunctionAddress(), bucket(size));
			}
			evidence.put((String) h[0], score.toMap());
		}
		monitor.setMessage("Replaying exact_data");
		Score data = new Score(dt);
		for (MatchedData m : MatchData.matchData(src, sa, dst, da, 4, 1 << 16, 1, true, true, false,
			monitor)) {
			Data a = src.getListing().getDataAt(m.getADataAddress());
			data.add(m.getADataAddress(), m.getBDataAddress(),
				bucket(a == null ? 0 : a.getLength()));
		}
		evidence.put("exact_data", data.toMap());

		Map<String, Object> out = new LinkedHashMap<>();
		out.put("source", src.getDomainFile().getPathname());
		out.put("destination", dst.getDomainFile().getPathname());
		Map<String, Object> truth = new LinkedHashMap<>();
		truth.put("function_pairs", ft.fwd().size());
		truth.put("data_pairs", dt.fwd().size());
		truth.put("note", "Pairs whose normalized name is unique in both programs. Precision is " +
			"measured only where a side has such a name; other proposals count as unverifiable.");
		out.put("ground_truth", truth);
		out.put("evidence", evidence);
		if (session != null) {
			out.put("session_audit", audit(session, ft));
		}
		out.put("recommendations", recommendations(evidence, ft));
		return out;
	}

	// -------------------------------------------------------------------------------------------

	private static final class Score {
		final Truth t;
		int tp, fp, unknown;
		final int[][] buckets = new int[BUCKETS.length][2];

		Score(Truth t) {
			this.t = t;
		}

		void add(Address a, Address b, int bucket) {
			if (b.equals(t.fwd().get(a))) {
				tp++;
				buckets[bucket][0]++;
			}
			else if (t.fwd().containsKey(a) || t.inv().containsKey(b)) {
				fp++;
				buckets[bucket][1]++;
			}
			else {
				unknown++;
			}
		}

		Map<String, Object> toMap() {
			Map<String, Object> m = new LinkedHashMap<>();
			m.put("proposals", tp + fp + unknown);
			m.put("correct", tp);
			m.put("wrong", fp);
			m.put("unverifiable", unknown);
			m.put("precision", ratio(tp, tp + fp));
			m.put("recall_of_named", ratio(tp, t.fwd().size()));
			Map<String, Object> b = new LinkedHashMap<>();
			for (int i = 0; i < BUCKETS.length; i++) {
				if (buckets[i][0] + buckets[i][1] > 0) {
					Map<String, Object> x = new LinkedHashMap<>();
					x.put("correct", buckets[i][0]);
					x.put("wrong", buckets[i][1]);
					x.put("precision", ratio(buckets[i][0], buckets[i][0] + buckets[i][1]));
					b.put(BUCKETS[i], x);
				}
			}
			m.put("by_size", b);
			return m;
		}
	}

	private static Double ratio(int a, int b) {
		return b == 0 ? null : Math.round(1000.0 * a / b) / 1000.0;
	}

	private static int bucket(long size) {
		return size < 16 ? 0 : size < 64 ? 1 : size < 256 ? 2 : 3;
	}

	// -------------------------------------------------------------------------------------------

	private static Map<String, List<Address>> functionNames(Program p, TaskMonitor monitor)
			throws CancelledException {
		NameNormalizer n = NameNormalizer.get();
		Map<String, List<Address>> m = new HashMap<>();
		for (Function f : p.getFunctionManager().getFunctions(true)) {
			monitor.checkCancelled();
			if (!f.isThunk()) {
				for (String name : n.namesAt(p, f.getEntryPoint())) {
					m.computeIfAbsent(name, k -> new ArrayList<>()).add(f.getEntryPoint());
				}
			}
		}
		return m;
	}

	private static Map<String, List<Address>> dataNames(Program p, TaskMonitor monitor)
			throws CancelledException {
		NameNormalizer n = NameNormalizer.get();
		Map<String, List<Address>> m = new HashMap<>();
		DataIterator it = p.getListing().getDefinedData(true);
		while (it.hasNext()) {
			monitor.checkCancelled();
			Data d = it.next();
			for (String name : n.namesAt(p, d.getAddress())) {
				m.computeIfAbsent(name, k -> new ArrayList<>()).add(d.getAddress());
			}
		}
		return m;
	}

	/** Pairs from names unique on both sides; an address claimed by conflicting names is dropped. */
	static Truth truth(Map<String, List<Address>> a, Map<String, List<Address>> b) {
		Map<Address, Address> fwd = new HashMap<>();
		Set<Address> conflicted = new HashSet<>();
		for (Map.Entry<String, List<Address>> e : a.entrySet()) {
			List<Address> other = b.get(e.getKey());
			if (e.getValue().size() != 1 || other == null || other.size() != 1) {
				continue;
			}
			Address x = e.getValue().get(0);
			Address y = other.get(0);
			Address prev = fwd.putIfAbsent(x, y);
			if (prev != null && !prev.equals(y)) {
				conflicted.add(x);
			}
		}
		conflicted.forEach(fwd::remove);
		Map<Address, Address> inv = new HashMap<>();
		Set<Address> dupTargets = new HashSet<>();
		fwd.forEach((x, y) -> {
			if (inv.putIfAbsent(y, x) != null) {
				dupTargets.add(y);
			}
		});
		if (!dupTargets.isEmpty()) {
			fwd.values().removeIf(dupTargets::contains);
			dupTargets.forEach(inv::remove);
		}
		return new Truth(fwd, inv);
	}

	private static Map<String, Object> audit(VTSessionDB s, Truth ft) {
		int agree = 0, unverifiable = 0;
		List<Map<String, Object>> contradictions = new ArrayList<>();
		for (VTAssociation a : s.getAssociationManager().getAssociations()) {
			if (a.getStatus() != VTAssociationStatus.ACCEPTED ||
				a.getType() != VTAssociationType.FUNCTION) {
				continue;
			}
			Address x = a.getSourceAddress();
			Address y = a.getDestinationAddress();
			if (y.equals(ft.fwd().get(x))) {
				agree++;
			}
			else if (ft.fwd().containsKey(x) || ft.inv().containsKey(y)) {
				Map<String, Object> c = new LinkedHashMap<>();
				c.put("match", VtOps.id(a));
				c.put("source", VtOps.name(s.getSourceProgram(), x));
				c.put("destination", VtOps.name(s.getDestinationProgram(), y));
				Address expected = ft.fwd().get(x);
				if (expected != null) {
					c.put("names_say_source_matches",
						VtOps.name(s.getDestinationProgram(), expected) + " @ " +
							Fmt.addr(expected));
				}
				List<String> by = new ArrayList<>();
				for (VTMatch m : s.getMatches(a)) {
					by.add(m.getMatchSet().getProgramCorrelatorInfo().getName());
				}
				c.put("proposed_by", by);
				if (contradictions.size() < 50) {
					contradictions.add(c);
				}
			}
			else {
				unverifiable++;
			}
		}
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("accepted_functions_agreeing_with_names", agree);
		m.put("accepted_functions_contradicting_names", contradictions.size());
		m.put("accepted_functions_unverifiable", unverifiable);
		m.put("contradictions", contradictions);
		return m;
	}

	@SuppressWarnings("unchecked")
	private static List<String> recommendations(Map<String, Object> evidence, Truth ft) {
		List<String> out = new ArrayList<>();
		if (ft.fwd().size() < 20) {
			out.add("Few functions have names in both builds (" + ft.fwd().size() + "), so these " +
				"figures are rough estimates.");
		}
		for (Map.Entry<String, Object> e : evidence.entrySet()) {
			Map<String, Object> ev = (Map<String, Object>) e.getValue();
			Map<String, Object> buckets = (Map<String, Object>) ev.get("by_size");
			for (Map.Entry<String, Object> b : buckets.entrySet()) {
				Map<String, Object> x = (Map<String, Object>) b.getValue();
				int n = (int) x.get("correct") + (int) x.get("wrong");
				Double p = (Double) x.get("precision");
				if (n >= 5 && p != null && p < 0.95) {
					out.add(e.getKey() + " is unreliable for " + b.getKey() +
						" items in this pair (precision " +
						p + " over " + n +
						"): review such matches by hand rather than auto-accepting.");
				}
			}
		}
		if (out.isEmpty()) {
			out.add("No evidence type fell below 95% precision where it could be checked.");
		}
		return out;
	}
}
