package banger.mcp.vt;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import banger.mcp.ghidra.Fmt;
import ghidra.feature.vt.api.db.VTSessionDB;
import ghidra.feature.vt.api.main.VTAssociation;
import ghidra.feature.vt.api.main.VTAssociationStatus;
import ghidra.feature.vt.api.main.VTAssociationType;
import ghidra.feature.vt.api.main.VTMatch;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

/**
 * Functions without an accepted match on one side, each with ranked candidates on the other
 * side. Evidence: correlator proposals already in the session, call-graph position (called
 * from / calling counterparts of accepted matches), name similarity, and size.
 */
public final class UnmatchedSuggestions {

	private UnmatchedSuggestions() {
	}

	/** One direction of the session: from = side with unmatched functions, to = the other. */
	private record Side(Program from, Program to, Map<Address, Address> map,
			Map<Address, Address> back,
			boolean fromIsSource) {}

	public static List<Map<String, Object>> build(VTSessionDB s, boolean source, int perFunction,
			TaskMonitor monitor) {
		Map<Address, Address> fwd = new HashMap<>();
		Map<Address, Address> inv = new HashMap<>();
		for (VTAssociation a : s.getAssociationManager().getAssociations()) {
			if (a.getStatus() == VTAssociationStatus.ACCEPTED &&
				a.getType() == VTAssociationType.FUNCTION) {
				fwd.put(a.getSourceAddress(), a.getDestinationAddress());
				inv.put(a.getDestinationAddress(), a.getSourceAddress());
			}
		}
		Side side =
			source ? new Side(s.getSourceProgram(), s.getDestinationProgram(), fwd, inv, true)
					: new Side(s.getDestinationProgram(), s.getSourceProgram(), inv, fwd, false);
		Set<Address> unmatchedTo = new HashSet<>();
		for (Function f : side.to().getFunctionManager().getFunctions(true)) {
			if (!f.isThunk() && !side.back().containsKey(f.getEntryPoint())) {
				unmatchedTo.add(f.getEntryPoint());
			}
		}

		List<Map<String, Object>> rows = new ArrayList<>();
		for (Function f : side.from().getFunctionManager().getFunctions(true)) {
			if (f.isThunk() || side.map().containsKey(f.getEntryPoint())) {
				continue;
			}
			Map<Address, Candidate> cands = new LinkedHashMap<>();
			proposals(s, f, side, unmatchedTo, cands);
			callGraph(f, side, unmatchedTo, cands, monitor);
			names(f, side, unmatchedTo, cands);
			List<Candidate> top = new ArrayList<>(cands.values());
			for (Candidate c : top) {
				c.sizeBonus(f);
			}
			top.sort(Comparator.comparingDouble((Candidate c) -> -c.score));
			Map<String, Object> row = Fmt.funcRef(f);
			row.put("size", f.getBody().getNumAddresses());
			List<Map<String, Object>> list = new ArrayList<>();
			for (Candidate c : top.subList(0, Math.min(perFunction, top.size()))) {
				list.add(c.toMap(side));
			}
			row.put("candidates", list);
			rows.add(row);
		}
		rows.sort(Comparator.comparingLong((Map<String, Object> r) -> -(long) r.get("size")));
		return rows;
	}

	private static final class Candidate {
		final Function f;
		double score;
		final Set<String> reasons = new LinkedHashSet<>();

		Candidate(Function f) {
			this.f = f;
		}

		void add(double s, String reason) {
			score += s;
			reasons.add(reason);
		}

		void sizeBonus(Function other) {
			long a = other.getBody().getNumAddresses();
			long b = f.getBody().getNumAddresses();
			score += (double) Math.min(a, b) / Math.max(1, Math.max(a, b)); // tie-break only
		}

		Map<String, Object> toMap(Side side) {
			Map<String, Object> m = Fmt.funcRef(f);
			m.put("size", f.getBody().getNumAddresses());
			m.put("score", Math.round(score * 100) / 100.0);
			m.put("reasons", reasons);
			return m;
		}
	}

	private static Candidate cand(Map<Address, Candidate> m, Program p, Address a) {
		return m.computeIfAbsent(a, k -> new Candidate(p.getFunctionManager().getFunctionAt(k)));
	}

	/** Matches correlators already proposed for this function but nobody accepted. */
	private static void proposals(VTSessionDB s, Function f, Side side, Set<Address> unmatchedTo,
			Map<Address, Candidate> c) {
		var mgr = s.getAssociationManager();
		var related =
			side.fromIsSource() ? mgr.getRelatedAssociationsBySourceAddress(f.getEntryPoint())
					: mgr.getRelatedAssociationsByDestinationAddress(f.getEntryPoint());
		for (VTAssociation a : related) {
			Address other = side.fromIsSource() ? a.getDestinationAddress() : a.getSourceAddress();
			if (a.getType() != VTAssociationType.FUNCTION || !unmatchedTo.contains(other) ||
				a.getStatus() == VTAssociationStatus.REJECTED) {
				continue;
			}
			for (VTMatch m : s.getMatches(a)) {
				cand(c, side.to(), other).add(4 * m.getSimilarityScore().getScore(),
					"proposed by " + m.getMatchSet().getProgramCorrelatorInfo().getName());
			}
		}
	}

	/** Functions in the same call-graph position: called by / calling counterparts of matches. */
	private static void callGraph(Function f, Side side, Set<Address> unmatchedTo,
			Map<Address, Candidate> c,
			TaskMonitor monitor) {
		for (Function caller : f.getCallingFunctions(monitor)) {
			Address mapped = side.map().get(caller.getEntryPoint());
			Function counterpart =
				mapped == null ? null : side.to().getFunctionManager().getFunctionAt(mapped);
			if (counterpart == null) {
				continue;
			}
			for (Function callee : counterpart.getCalledFunctions(monitor)) {
				if (unmatchedTo.contains(callee.getEntryPoint())) {
					cand(c, side.to(), callee.getEntryPoint()).add(3,
						"called from " + counterpart.getName(true) + " (counterpart of caller " +
							caller.getName(true) + ")");
				}
			}
		}
		for (Function callee : f.getCalledFunctions(monitor)) {
			Address mapped = side.map().get(callee.getEntryPoint());
			Function counterpart =
				mapped == null ? null : side.to().getFunctionManager().getFunctionAt(mapped);
			if (counterpart == null) {
				continue;
			}
			for (Function caller : counterpart.getCallingFunctions(monitor)) {
				if (unmatchedTo.contains(caller.getEntryPoint())) {
					cand(c, side.to(), caller.getEntryPoint()).add(2,
						"calls " + counterpart.getName(true));
				}
			}
		}
	}

	/** Token overlap of names, for renames like parse_header -> parse_packet_header. */
	private static void names(Function f, Side side, Set<Address> unmatchedTo,
			Map<Address, Candidate> c) {
		NameNormalizer n = NameNormalizer.get();
		if (!n.isEvidence(f.getSymbol())) {
			return;
		}
		Set<String> a = tokens(f.getName());
		if (a.isEmpty()) {
			return;
		}
		for (Address other : unmatchedTo) {
			Function g = side.to().getFunctionManager().getFunctionAt(other);
			if (g == null || !n.isEvidence(g.getSymbol())) {
				continue;
			}
			Set<String> b = tokens(g.getName());
			Set<String> inter = new HashSet<>(a);
			inter.retainAll(b);
			if (inter.isEmpty()) {
				continue;
			}
			Set<String> union = new HashSet<>(a);
			union.addAll(b);
			double j = (double) inter.size() / union.size();
			if (j >= 0.3) {
				cand(c, side.to(), other).add(2 * j,
					"similar name (" + Math.round(j * 100) + "% shared words)");
			}
		}
	}

	static Set<String> tokens(String name) {
		String spaced =
			name.replaceAll("([a-z0-9])([A-Z])", "$1 $2").replaceAll("[^A-Za-z0-9]+", " ");
		Set<String> out = new LinkedHashSet<>();
		for (String t : spaced.toLowerCase(Locale.ROOT).trim().split(" +")) {
			if (t.length() > 1) {
				out.add(t);
			}
		}
		return out.isEmpty() ? Set.of() : out;
	}
}
