package banger.mcp.vt;

import java.util.ArrayList;
import java.util.Collection;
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
import ghidra.feature.vt.api.main.VTAssociationManager;
import ghidra.feature.vt.api.main.VTAssociationStatus;
import ghidra.feature.vt.api.main.VTAssociationType;
import ghidra.feature.vt.api.main.VTMatch;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Functions without an accepted match on one side, each with ranked candidates on the other
 * side. Evidence: correlator proposals already in the session, call-graph position (called
 * from / calling counterparts of accepted matches), name similarity, and size.
 * <p>
 * Built for sessions with 100k+ functions per side: names are compared through a word index
 * instead of pairwise, call-graph lookups of counterparts are computed once, and the result
 * holds addresses only. Names are looked up when a page is rendered.
 */
public final class UnmatchedSuggestions {

	/**
	 * A word in more names than this (get, set, init, ...) does not find name candidates by
	 * itself; it still counts when comparing names found through rarer words.
	 */
	static final int MAX_NAMES_PER_WORD = 1000;
	private static final double MIN_NAME_SIMILARITY = 0.3;

	private UnmatchedSuggestions() {
	}

	public record Candidate(Address address, long size, double score, List<String> reasons) {}

	public record Row(Address address, long size, List<Candidate> candidates) {}

	/**
	 * The suggestions for one side of a session.
	 *
	 * @param stamp the session's and both programs' modification numbers when it was built
	 */
	public static final class Result {
		public final boolean source;
		public final int perFunction;
		public final List<Row> rows;
		public final String stamp;
		public final long builtAt = System.currentTimeMillis();
		private List<Row> withCandidates;

		Result(boolean source, int perFunction, List<Row> rows, String stamp) {
			this.source = source;
			this.perFunction = perFunction;
			this.rows = rows;
			this.stamp = stamp;
		}

		public synchronized List<Row> withCandidates() {
			if (withCandidates == null) {
				withCandidates = rows.stream().filter(r -> !r.candidates().isEmpty()).toList();
			}
			return withCandidates;
		}
	}

	/** Changes whenever the session or either program changes. */
	public static String stamp(VTSessionDB s) {
		return s.getModificationNumber() + ":" + s.getSourceProgram().getModificationNumber() +
			":" + s.getDestinationProgram().getModificationNumber();
	}

	/** One direction of the session: from = side with unmatched functions, to = the other. */
	private record Side(Program from, Program to, Map<Address, Address> map,
			Map<Address, Address> back, boolean fromIsSource) {}

	public static Result build(VTSessionDB s, boolean source, int perFunction,
			TaskMonitor monitor) throws CancelledException {
		String stamp = stamp(s);
		monitor.setMessage("Reading accepted matches");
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

		monitor.setMessage("Indexing the other build's unmatched functions");
		Set<Address> unmatchedTo = new HashSet<>();
		NameIndex names = new NameIndex();
		for (Function f : side.to().getFunctionManager().getFunctions(true)) {
			monitor.checkCancelled();
			if (!f.isThunk() && !side.back().containsKey(f.getEntryPoint())) {
				unmatchedTo.add(f.getEntryPoint());
				names.add(f);
			}
		}

		FunctionManager fromFm = side.from().getFunctionManager();
		monitor.initialize(fromFm.getFunctionCount());
		monitor.setMessage("Ranking candidates for unmatched functions");
		CallGraph counterparts = new CallGraph(monitor);
		List<Row> rows = new ArrayList<>();
		for (Function f : fromFm.getFunctions(true)) {
			monitor.increment();
			if (f.isThunk() || side.map().containsKey(f.getEntryPoint())) {
				continue;
			}
			Map<Address, Cand> cands = new LinkedHashMap<>();
			proposals(s, f, side, unmatchedTo, cands);
			callGraph(f, side, unmatchedTo, cands, counterparts, monitor);
			names.candidates(f, cands);
			List<Cand> top = new ArrayList<>(cands.values());
			long size = f.getBody().getNumAddresses();
			for (Cand c : top) {
				c.sizeBonus(size, side.to());
			}
			top.sort(Comparator.comparingDouble((Cand c) -> -c.score)
					.thenComparing(c -> c.address));
			List<Candidate> keep = new ArrayList<>();
			for (Cand c : top.subList(0, Math.min(perFunction, top.size()))) {
				keep.add(c.freeze());
			}
			rows.add(new Row(f.getEntryPoint(), size, List.copyOf(keep)));
		}
		rows.sort(Comparator.comparingLong((Row r) -> -r.size()).thenComparing(Row::address));
		return new Result(source, perFunction, List.copyOf(rows), stamp);
	}

	/**
	 * A row as JSON. Functions matched since the result was built are marked: the row with
	 * {@code now_matched_to}, a candidate with {@code now_matched}.
	 */
	public static Map<String, Object> render(VTSessionDB s, Result r, Row row) {
		Program from = r.source ? s.getSourceProgram() : s.getDestinationProgram();
		Program to = r.source ? s.getDestinationProgram() : s.getSourceProgram();
		VTAssociationManager mgr = s.getAssociationManager();
		Map<String, Object> m = ref(from, row.address());
		m.put("size", row.size());
		Address now = acceptedCounterpart(mgr, row.address(), r.source);
		if (now != null) {
			m.put("now_matched_to", Fmt.addr(now));
		}
		List<Map<String, Object>> list = new ArrayList<>();
		for (Candidate c : row.candidates()) {
			Map<String, Object> cm = ref(to, c.address());
			cm.put("size", c.size());
			cm.put("score", Math.round(c.score() * 100) / 100.0);
			cm.put("reasons", c.reasons());
			if (acceptedCounterpart(mgr, c.address(), !r.source) != null) {
				cm.put("now_matched", true);
			}
			list.add(cm);
		}
		m.put("candidates", list);
		return m;
	}

	private static Map<String, Object> ref(Program p, Address a) {
		Function f = p.getFunctionManager().getFunctionAt(a);
		if (f != null) {
			return Fmt.funcRef(f);
		}
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("name", null);
		m.put("address", Fmt.addr(a));
		return m;
	}

	/** The other side of an accepted function match of {@code a}, or null. */
	private static Address acceptedCounterpart(VTAssociationManager mgr, Address a,
			boolean isSource) {
		Collection<VTAssociation> related = isSource ? mgr.getRelatedAssociationsBySourceAddress(a)
				: mgr.getRelatedAssociationsByDestinationAddress(a);
		for (VTAssociation x : related) {
			if (x.getStatus() == VTAssociationStatus.ACCEPTED &&
				x.getType() == VTAssociationType.FUNCTION &&
				(isSource ? x.getSourceAddress() : x.getDestinationAddress()).equals(a)) {
				return isSource ? x.getDestinationAddress() : x.getSourceAddress();
			}
		}
		return null;
	}

	private static final class Cand {
		final Address address;
		double score;
		final Set<String> reasons = new LinkedHashSet<>();
		long size = -1;

		Cand(Address address) {
			this.address = address;
		}

		void add(double s, String reason) {
			score += s;
			reasons.add(reason);
		}

		void sizeBonus(long other, Program p) {
			Function f = p.getFunctionManager().getFunctionAt(address);
			size = f == null ? 0 : f.getBody().getNumAddresses();
			score += (double) Math.min(other, size) / Math.max(1, Math.max(other, size)); // tie-break only
		}

		Candidate freeze() {
			return new Candidate(address, size, score, List.copyOf(reasons));
		}
	}

	private static Cand cand(Map<Address, Cand> m, Address a) {
		return m.computeIfAbsent(a, Cand::new);
	}

	/** Matches correlators already proposed for this function but nobody accepted. */
	private static void proposals(VTSessionDB s, Function f, Side side, Set<Address> unmatchedTo,
			Map<Address, Cand> c) {
		VTAssociationManager mgr = s.getAssociationManager();
		Collection<VTAssociation> related =
			side.fromIsSource() ? mgr.getRelatedAssociationsBySourceAddress(f.getEntryPoint())
					: mgr.getRelatedAssociationsByDestinationAddress(f.getEntryPoint());
		for (VTAssociation a : related) {
			Address other = side.fromIsSource() ? a.getDestinationAddress() : a.getSourceAddress();
			if (a.getType() != VTAssociationType.FUNCTION || !unmatchedTo.contains(other) ||
				a.getStatus() == VTAssociationStatus.REJECTED) {
				continue;
			}
			for (VTMatch m : s.getMatches(a)) {
				cand(c, other).add(4 * m.getSimilarityScore().getScore(),
					"proposed by " + m.getMatchSet().getProgramCorrelatorInfo().getName());
			}
		}
	}

	/**
	 * Callers and callees of counterpart functions, computed once per build: a counterpart
	 * that calls hundreds of unmatched functions is looked at for each of them.
	 */
	private static final class CallGraph {
		private final TaskMonitor monitor;
		private final Map<Function, Set<Function>> callers = new HashMap<>();
		private final Map<Function, Set<Function>> callees = new HashMap<>();

		CallGraph(TaskMonitor monitor) {
			this.monitor = monitor;
		}

		Set<Function> callers(Function f) {
			return callers.computeIfAbsent(f, k -> k.getCallingFunctions(monitor));
		}

		Set<Function> callees(Function f) {
			return callees.computeIfAbsent(f, k -> k.getCalledFunctions(monitor));
		}
	}

	/** Functions in the same call-graph position: called by / calling counterparts of matches. */
	private static void callGraph(Function f, Side side, Set<Address> unmatchedTo,
			Map<Address, Cand> c, CallGraph counterparts, TaskMonitor monitor)
			throws CancelledException {
		FunctionManager toFm = side.to().getFunctionManager();
		for (Function caller : f.getCallingFunctions(monitor)) {
			monitor.checkCancelled();
			Address mapped = side.map().get(caller.getEntryPoint());
			Function counterpart = mapped == null ? null : toFm.getFunctionAt(mapped);
			if (counterpart == null) {
				continue;
			}
			for (Function callee : counterparts.callees(counterpart)) {
				if (unmatchedTo.contains(callee.getEntryPoint())) {
					cand(c, callee.getEntryPoint()).add(3,
						"called from " + counterpart.getName(true) + " (counterpart of caller " +
							caller.getName(true) + ")");
				}
			}
		}
		for (Function callee : f.getCalledFunctions(monitor)) {
			monitor.checkCancelled();
			Address mapped = side.map().get(callee.getEntryPoint());
			Function counterpart = mapped == null ? null : toFm.getFunctionAt(mapped);
			if (counterpart == null) {
				continue;
			}
			for (Function caller : counterparts.callers(counterpart)) {
				if (unmatchedTo.contains(caller.getEntryPoint())) {
					cand(c, caller.getEntryPoint()).add(2, "calls " + counterpart.getName(true));
				}
			}
		}
	}

	/**
	 * Word overlap of names, for renames like parse_header -> parse_packet_header. Candidates
	 * are found through an index from word to names, then scored by the share of words in
	 * common (Jaccard).
	 */
	static final class NameIndex {
		private final NameNormalizer normalizer = NameNormalizer.get();
		private final Map<Address, Set<String>> words = new HashMap<>();
		private final Map<String, List<Address>> byWord = new HashMap<>();

		void add(Function f) {
			if (!normalizer.isEvidence(f.getSymbol())) {
				return;
			}
			Set<String> w = tokens(f.getName());
			if (w.isEmpty()) {
				return;
			}
			words.put(f.getEntryPoint(), w);
			for (String t : w) {
				byWord.computeIfAbsent(t, k -> new ArrayList<>()).add(f.getEntryPoint());
			}
		}

		void candidates(Function f, Map<Address, Cand> c) {
			if (!normalizer.isEvidence(f.getSymbol())) {
				return;
			}
			Set<String> a = tokens(f.getName());
			Set<Address> found = new HashSet<>();
			for (String t : a) {
				List<Address> hits = byWord.get(t);
				if (hits != null && hits.size() <= MAX_NAMES_PER_WORD) {
					found.addAll(hits);
				}
			}
			for (Address other : found) {
				Set<String> b = words.get(other);
				int common = 0;
				for (String t : a) {
					if (b.contains(t)) {
						common++;
					}
				}
				double j = (double) common / (a.size() + b.size() - common);
				if (j >= MIN_NAME_SIMILARITY) {
					cand(c, other).add(2 * j,
						"similar name (" + Math.round(j * 100) + "% shared words)");
				}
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
