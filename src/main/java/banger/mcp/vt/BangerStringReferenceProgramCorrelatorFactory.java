package banger.mcp.vt;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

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
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Matches functions by the rare strings they reference. A string referenced by exactly one
 * function in each build anchors that pair; a pair is reported when all of both functions'
 * anchors agree and their rare-string sets overlap well. Functions without anchors but with
 * near-identical rare-string sets (Jaccard similarity) are reported with low confidence, as
 * proposals. Strings are compared by value (narrow and wide alike), so this works across
 * instruction sets and on stripped builds.
 */
public class BangerStringReferenceProgramCorrelatorFactory
		extends VTAbstractProgramCorrelatorFactory {

	public static final String NAME = "BangerMCP: String Reference Match";

	static final String MAX_USES = "Maximum Functions Per String";
	static final String MIN_LENGTH = "Minimum String Length";
	static final String MIN_ANCHOR_SIMILARITY = "Minimum Anchored Similarity";
	static final String MIN_PROPOSAL_SIMILARITY = "Minimum Proposal Similarity";
	static final String MAX_SIZE_RATIO = "Maximum Size Ratio";

	/** Anchored matches have confidence at least this; proposals stay below 1. */
	public static final double ANCHORED_CONFIDENCE = 2.0;

	@Override
	public String getName() {
		return NAME;
	}

	@Override
	public String getDescription() {
		return "Matches functions referencing the same rare strings (used by few functions in " +
			"each build). A string used by exactly one function on each side anchors the pair " +
			"(confidence 2 + anchors); near-identical rare-string sets without anchors are " +
			"proposals (confidence below 1). Works across architectures and on stripped builds.";
	}

	@Override
	public int getPriority() {
		return 38;
	}

	@Override
	public VTOptions createDefaultOptions() {
		VTOptions o = new VTOptions(NAME);
		o.setInt(MAX_USES, 3);
		o.setInt(MIN_LENGTH, 4);
		o.setDouble(MIN_ANCHOR_SIMILARITY, 0.5);
		o.setDouble(MIN_PROPOSAL_SIMILARITY, 0.8);
		o.setDouble(MAX_SIZE_RATIO, 4.0);
		return o;
	}

	@Override
	protected VTProgramCorrelator doCreateCorrelator(Program src, AddressSetView srcSet,
			Program dst,
			AddressSetView dstSet, VTOptions options) {
		return new Correlator(src, srcSet, dst, dstSet, options);
	}

	/** Strings referenced directly (or through one pointer) by each function of a program. */
	static Map<Function, Set<String>> stringsByFunction(Program p, int minLength,
			TaskMonitor monitor)
			throws CancelledException {
		Map<Function, Set<String>> out = new LinkedHashMap<>();
		Listing listing = p.getListing();
		for (Function f : p.getFunctionManager().getFunctions(true)) {
			monitor.checkCancelled();
			if (f.isThunk() || f.isExternal()) {
				continue;
			}
			Set<String> strings = new HashSet<>();
			for (Instruction ins : listing.getInstructions(f.getBody(), true)) {
				for (Reference r : ins.getReferencesFrom()) {
					String v = stringAt(listing, r.getToAddress(), 1);
					if (v != null && v.length() >= minLength) {
						strings.add(v);
					}
				}
			}
			if (!strings.isEmpty()) {
				out.put(f, strings);
			}
		}
		return out;
	}

	private static String stringAt(Listing listing, Address a, int depth) {
		if (!a.isMemoryAddress()) {
			return null;
		}
		Data d = listing.getDataAt(a);
		if (d == null) {
			return null;
		}
		if (d.hasStringValue()) {
			return StringDataInstance.getStringDataInstance(d).getStringValue();
		}
		if (depth > 0 && d.isPointer() && d.getValue() instanceof Address target) {
			return stringAt(listing, target, depth - 1);
		}
		return null;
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
			int maxUses = getOptions().getInt(MAX_USES, 3);
			int minLength = getOptions().getInt(MIN_LENGTH, 4);
			double minAnchored = getOptions().getDouble(MIN_ANCHOR_SIMILARITY, 0.5);
			double minProposal = getOptions().getDouble(MIN_PROPOSAL_SIMILARITY, 0.8);
			double maxRatio = getOptions().getDouble(MAX_SIZE_RATIO, 4.0);

			monitor.setMessage("Collecting source string references");
			Map<Function, Set<String>> srcAll =
				stringsByFunction(getSourceProgram(), minLength, monitor);
			monitor.setMessage("Collecting destination string references");
			Map<Function, Set<String>> dstAll =
				stringsByFunction(getDestinationProgram(), minLength, monitor);

			// Users per string over whole programs: rarity is a property of the build.
			Map<String, List<Function>> srcUsers = users(srcAll);
			Map<String, List<Function>> dstUsers = users(dstAll);
			Set<String> rare = new HashSet<>();
			for (Map.Entry<String, List<Function>> e : srcUsers.entrySet()) {
				List<Function> d = dstUsers.get(e.getKey());
				if (d != null && e.getValue().size() <= maxUses && d.size() <= maxUses) {
					rare.add(e.getKey());
				}
			}
			Map<Function, Set<String>> srcRare = restrict(srcAll, rare, getSourceAddressSet());
			Map<Function, Set<String>> dstRare = restrict(dstAll, rare, getDestinationAddressSet());

			// Anchors: strings with exactly one user on each side.
			Map<Function, Map<Function, Integer>> anchors = new HashMap<>();
			Map<Function, Map<Function, Integer>> reverse = new HashMap<>();
			for (String str : rare) {
				List<Function> s = srcUsers.get(str);
				List<Function> d = dstUsers.get(str);
				if (s.size() == 1 && d.size() == 1) {
					anchors.computeIfAbsent(s.get(0), k -> new HashMap<>())
							.merge(d.get(0), 1, Integer::sum);
					reverse.computeIfAbsent(d.get(0), k -> new HashMap<>())
							.merge(s.get(0), 1, Integer::sum);
				}
			}

			monitor.initialize(srcRare.size());
			monitor.setMessage("Matching string references");
			Set<Function> anchoredDst = new HashSet<>();
			List<Function> unanchored = new ArrayList<>();
			for (Map.Entry<Function, Set<String>> e : srcRare.entrySet()) {
				monitor.checkCancelled();
				monitor.incrementProgress(1);
				Function sf = e.getKey();
				Map<Function, Integer> a = anchors.get(sf);
				if (a == null) {
					unanchored.add(sf);
					continue;
				}
				if (a.size() != 1) {
					continue; // anchors point at different functions: inlining differs
				}
				Map.Entry<Function, Integer> only = a.entrySet().iterator().next();
				Function df = only.getKey();
				if (reverse.get(df).size() != 1 || !dstRare.containsKey(df) ||
					!sizesAgree(sf, df, maxRatio)) {
					continue;
				}
				double j = jaccard(e.getValue(), dstRare.get(df));
				if (j >= minAnchored) {
					anchoredDst.add(df);
					matchSet.addMatch(
						info(matchSet, sf, df, j, ANCHORED_CONFIDENCE + only.getValue()));
				}
			}

			// Proposals: near-identical rare sets, best both ways, no anchors on either side.
			Map<String, List<Function>> dstByString = users(dstRare);
			Map<String, List<Function>> srcByString = users(srcRare);
			for (Function sf : unanchored) {
				monitor.checkCancelled();
				Set<String> ss = srcRare.get(sf);
				if (ss.size() < 2) {
					continue;
				}
				Function df = best(sf, ss, dstByString, dstRare, anchoredDst);
				if (df == null || reverse.containsKey(df) || !sizesAgree(sf, df, maxRatio)) {
					continue;
				}
				Set<String> ds = dstRare.get(df);
				double j = jaccard(ss, ds);
				if (j >= minProposal && intersection(ss, ds) >= 2 &&
					sf.equals(best(df, ds, srcByString, srcRare, Set.of()))) {
					matchSet.addMatch(info(matchSet, sf, df, j, j * 0.99));
				}
			}
		}

		/** The uniquely most similar candidate, or null on a tie. */
		private static Function best(Function f, Set<String> strings,
				Map<String, List<Function>> otherByString,
				Map<Function, Set<String>> otherRare, Set<Function> exclude) {
			Set<Function> candidates = new HashSet<>();
			for (String s : strings) {
				candidates.addAll(otherByString.getOrDefault(s, List.of()));
			}
			Function best = null;
			double bestJ = -1;
			boolean tie = false;
			for (Function c : candidates) {
				if (exclude.contains(c)) {
					continue;
				}
				double j = jaccard(strings, otherRare.get(c));
				if (j > bestJ) {
					best = c;
					bestJ = j;
					tie = false;
				}
				else if (j == bestJ) {
					tie = true;
				}
			}
			return tie ? null : best;
		}

		private static Map<String, List<Function>> users(Map<Function, Set<String>> byFunction) {
			Map<String, List<Function>> out = new HashMap<>();
			byFunction.forEach(
				(f, ss) -> ss.forEach(s -> out.computeIfAbsent(s, k -> new ArrayList<>()).add(f)));
			return out;
		}

		private static Map<Function, Set<String>> restrict(Map<Function, Set<String>> all,
				Set<String> rare,
				AddressSetView set) {
			Map<Function, Set<String>> out = new LinkedHashMap<>();
			all.forEach((f, ss) -> {
				if (!set.contains(f.getEntryPoint())) {
					return;
				}
				Set<String> r = new HashSet<>(ss);
				r.retainAll(rare);
				if (!r.isEmpty()) {
					out.put(f, r);
				}
			});
			return out;
		}

		private static int intersection(Set<String> a, Set<String> b) {
			int n = 0;
			for (String s : a) {
				if (b.contains(s)) {
					n++;
				}
			}
			return n;
		}

		static double jaccard(Set<String> a, Set<String> b) {
			int i = intersection(a, b);
			int u = a.size() + b.size() - i;
			return u == 0 ? 0 : (double) i / u;
		}

		private static boolean sizesAgree(Function a, Function b, double maxRatio) {
			double x = a.getBody().getNumAddresses();
			double y = b.getBody().getNumAddresses();
			return x > 0 && y > 0 && Math.max(x, y) / Math.min(x, y) <= maxRatio;
		}

		private static VTMatchInfo info(VTMatchSet set, Function s, Function d, double similarity,
				double confidence) {
			VTMatchInfo m = new VTMatchInfo(set);
			m.setSimilarityScore(new VTScore(similarity));
			m.setConfidenceScore(new VTScore(confidence));
			m.setSourceAddress(s.getEntryPoint());
			m.setDestinationAddress(d.getEntryPoint());
			m.setSourceLength((int) s.getBody().getNumAddresses());
			m.setDestinationLength((int) d.getBody().getNumAddresses());
			m.setAssociationType(VTAssociationType.FUNCTION);
			m.setTag(null);
			return m;
		}
	}
}
