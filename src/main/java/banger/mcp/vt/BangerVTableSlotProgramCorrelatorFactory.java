package banger.mcp.vt;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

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
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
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
			List<VTables.VTable> srcTables = VTables.find(getSourceProgram(), monitor);
			monitor.setMessage("Finding destination vtables");
			Map<String, VTables.VTable> dstByKey = new HashMap<>();
			for (VTables.VTable t : VTables.find(getDestinationProgram(), monitor)) {
				dstByKey.put(t.key(), t);
			}

			Map<Function, Map<Function, Integer>> votes = new LinkedHashMap<>();
			Map<Function, Map<Function, Integer>> reverse = new HashMap<>();
			monitor.initialize(srcTables.size());
			for (VTables.VTable s : srcTables) {
				monitor.checkCancelled();
				monitor.incrementProgress(1);
				VTables.VTable d = dstByKey.get(s.key());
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
