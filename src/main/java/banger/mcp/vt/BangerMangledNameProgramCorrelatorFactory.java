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
 * Exact match on mangled names (MSVC "?..." / Itanium "_Z..."), after removing per-build
 * hashes. Mangled names encode the full signature, so overloads that share a demangled name
 * are told apart. Only unique 1:1 matches are reported. The class name suffix makes Ghidra
 * discover it as a correlator, so it also appears in Ghidra's Version Tracking tool.
 */
public class BangerMangledNameProgramCorrelatorFactory extends VTAbstractProgramCorrelatorFactory {

	public static final String NAME = "BangerMCP: Exact Mangled Name Match";

	@Override
	public String getName() {
		return NAME;
	}

	@Override
	public String getDescription() {
		return "Matches functions and data whose mangled (signature-encoding) names are " +
			"identical after removing per-build hashes such as MSVC anonymous-namespace ids. " +
			"Tells overloads apart. Reports only unique 1:1 matches.";
	}

	@Override
	public int getPriority() {
		return 35; // just before Ghidra's Exact Symbol Name Match (40)
	}

	@Override
	public VTOptions createDefaultOptions() {
		VTOptions o = new VTOptions(NAME);
		o.setBoolean(SymbolEvidenceCorrelator.INCLUDE_DATA, true);
		return o;
	}

	@Override
	protected VTProgramCorrelator doCreateCorrelator(Program src, AddressSetView srcSet, Program dst,
			AddressSetView dstSet, VTOptions options) {
		return new Correlator(src, srcSet, dst, dstSet, options);
	}

	static final class Correlator extends SymbolEvidenceCorrelator {
		Correlator(Program src, AddressSetView srcSet, Program dst, AddressSetView dstSet, ToolOptions options) {
			super(src, srcSet, dst, dstSet, options);
		}

		@Override
		protected Set<String> keys(Symbol s) {
			String n = s.getName();
			return NameNormalizer.isMangled(n) ? Set.of(normalizer.normalize(n)) : Set.of();
		}

		@Override
		protected boolean reportAmbiguous() {
			return false;
		}

		@Override
		public String getName() {
			return NAME;
		}
	}
}
