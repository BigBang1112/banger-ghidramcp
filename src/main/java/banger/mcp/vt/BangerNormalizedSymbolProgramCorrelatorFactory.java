package banger.mcp.vt;

import java.util.Set;

import ghidra.feature.vt.api.main.VTProgramCorrelator;
import ghidra.feature.vt.api.util.VTAbstractProgramCorrelatorFactory;
import ghidra.feature.vt.api.util.VTOptions;
import ghidra.framework.options.ToolOptions;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Symbol;

/**
 * Match on qualified symbol names after normalization (lambda ids, scope ordinals, clone
 * suffixes...), using every non-default name at a location, so aliases from identical code
 * folding count too. Unique matches get full confidence; up to "Maximum Candidates" ambiguous
 * candidates are reported with lower confidence for conflict resolution.
 */
public class BangerNormalizedSymbolProgramCorrelatorFactory
		extends VTAbstractProgramCorrelatorFactory {

	public static final String NAME = "BangerMCP: Normalized Symbol Name Match";

	@Override
	public String getName() {
		return NAME;
	}

	@Override
	public String getDescription() {
		return "Matches functions and data by qualified symbol name after removing " +
			"compiler-generated parts that change between builds (lambda ids, anonymous " +
			"namespace hashes, scope and clone ordinals). Considers all names at an address. " +
			"Unique matches get confidence 10; ambiguous ones lower confidence.";
	}

	@Override
	public int getPriority() {
		return 36;
	}

	@Override
	public VTOptions createDefaultOptions() {
		VTOptions o = new VTOptions(NAME);
		o.setBoolean(SymbolEvidenceCorrelator.INCLUDE_DATA, true);
		o.setInt(SymbolEvidenceCorrelator.MAX_CANDIDATES, 4);
		return o;
	}

	@Override
	protected VTProgramCorrelator doCreateCorrelator(Program src, AddressSetView srcSet,
			Program dst,
			AddressSetView dstSet, VTOptions options) {
		return new Correlator(src, srcSet, dst, dstSet, options);
	}

	static final class Correlator extends SymbolEvidenceCorrelator {
		Correlator(Program src, AddressSetView srcSet, Program dst, AddressSetView dstSet,
				ToolOptions options) {
			super(src, srcSet, dst, dstSet, options);
		}

		@Override
		protected Set<String> keys(Symbol s) {
			String n = s.getName();
			if (NameNormalizer.isMangled(n)) {
				return Set.of(); // the mangled correlator handles these
			}
			return Set.of(normalizer.normalize(s.getName(true)));
		}

		@Override
		protected boolean reportAmbiguous() {
			return true;
		}

		@Override
		public String getName() {
			return NAME;
		}
	}
}
