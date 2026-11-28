package banger.mcp.vt;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import ghidra.app.util.demangler.DemangledObject;
import ghidra.app.util.demangler.Demangler;
import ghidra.app.util.demangler.MangledContext;
import ghidra.feature.vt.api.main.VTProgramCorrelator;
import ghidra.feature.vt.api.util.VTAbstractProgramCorrelatorFactory;
import ghidra.feature.vt.api.util.VTOptions;
import ghidra.framework.options.ToolOptions;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.classfinder.ClassSearcher;

/**
 * Exact match on mangled names (MSVC "?..." / Itanium "_Z..."), after removing per-build
 * hashes. Mangled names encode the full signature, so overloads that share a demangled name
 * are told apart. Only unique 1:1 matches are reported. The class name suffix makes Ghidra
 * discover it as a correlator, so it also appears in Ghidra's Version Tracking tool.
 * <p>
 * With "Cross Architecture Keys", MSVC names are compared by their demangled signature without
 * the parts that differ between x86-64 and x86 for the same declaration ({@code __ptr64} and
 * calling conventions), so overloads still match across architectures.
 */
public class BangerMangledNameProgramCorrelatorFactory extends VTAbstractProgramCorrelatorFactory {

	public static final String NAME = "BangerMCP: Exact Mangled Name Match";
	public static final String CROSS_ARCH = "Cross Architecture Keys";

	private static final Pattern ARCH_PARTS = Pattern.compile(
		"\\b(?:__ptr64|__ptr32|__cdecl|__stdcall|__thiscall|__fastcall|__vectorcall|__clrcall)\\b");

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
		o.setBoolean(CROSS_ARCH, false);
		return o;
	}

	@Override
	protected VTProgramCorrelator doCreateCorrelator(Program src, AddressSetView srcSet,
			Program dst,
			AddressSetView dstSet, VTOptions options) {
		return new Correlator(src, srcSet, dst, dstSet, options);
	}

	/**
	 * The architecture-neutral form of an MSVC mangled name: its demangled signature without
	 * pointer-size qualifiers and calling conventions. Null if it does not demangle.
	 */
	public static String crossArchKey(Program p, String mangled, List<Demangler> demanglers) {
		for (Demangler d : demanglers) {
			try {
				MangledContext ctx = d.createMangledContext(mangled, null, p, null);
				DemangledObject o = d.demangle(ctx);
				if (o != null) {
					String sig = ARCH_PARTS.matcher(o.getSignature(false)).replaceAll(" ");
					return "x:" + sig.replaceAll("\\s+", " ")
							.replace(" ,", ",")
							.replace("( ", "(")
							.replace(" )", ")")
							.strip();
				}
			}
			catch (Exception e) {
				// not this demangler's format
			}
		}
		return null;
	}

	public static List<Demangler> demanglers(Program p) {
		return ClassSearcher.getInstances(Demangler.class)
				.stream()
				.filter(d -> d.canDemangle(p))
				.toList();
	}

	static final class Correlator extends SymbolEvidenceCorrelator {
		private final boolean crossArch;
		private final Map<Program, List<Demangler>> demanglers = new HashMap<>();

		Correlator(Program src, AddressSetView srcSet, Program dst, AddressSetView dstSet,
				ToolOptions options) {
			super(src, srcSet, dst, dstSet, options);
			crossArch = options.getBoolean(CROSS_ARCH, false);
		}

		@Override
		protected Set<String> keys(Symbol s) {
			String n = s.getName();
			if (!NameNormalizer.isMangled(n)) {
				return Set.of();
			}
			if (crossArch && n.startsWith("?")) {
				Program p = s.getProgram();
				String k = crossArchKey(p, n, demanglers.computeIfAbsent(p,
					BangerMangledNameProgramCorrelatorFactory::demanglers));
				if (k != null) {
					return Set.of(normalizer.normalize(k));
				}
			}
			return Set.of(normalizer.normalize(n));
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
