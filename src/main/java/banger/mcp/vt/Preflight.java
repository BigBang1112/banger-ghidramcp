package banger.mcp.vt;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import banger.mcp.tools.CoreTools;
import ghidra.program.model.listing.Program;
import ghidra.program.util.GhidraProgramUtilities;

/** Checks that two programs can be version-tracked well, and says what to expect. */
public final class Preflight {

	private Preflight() {
	}

	public static Map<String, Object> check(Program src, Program dst) {
		List<String> errors = new ArrayList<>();
		List<String> warnings = new ArrayList<>();
		boolean crossArch = isCrossArchitecture(src, dst);
		if (crossArch) {
			warnings.add("Different architectures (" + src.getLanguageID() + " vs " +
				dst.getLanguageID() +
				"): byte, instruction and mnemonic matching cannot work, so the pipeline uses its " +
				"cross-architecture profile (names, vtable slots, strings, data, references). " +
				"Calling conventions are not transferred, and data types need vt_port_types when " +
				"pointer sizes differ.");
		}
		else if (!src.getCompilerSpec()
				.getCompilerSpecID()
				.equals(dst.getCompilerSpec().getCompilerSpecID())) {
			warnings.add(
				"Different compiler specs (" + src.getCompilerSpec().getCompilerSpecID() + " vs " +
					dst.getCompilerSpec().getCompilerSpecID() +
					"); signatures may not transfer cleanly.");
		}
		for (Program p : List.of(src, dst)) {
			if (!GhidraProgramUtilities.isAnalyzed(p)) {
				errors.add(p.getName() + " has not been auto-analyzed; run analysis first.");
			}
		}
		Map<String, Object> sc = CoreTools.coverage(src);
		Map<String, Object> dc = CoreTools.coverage(dst);
		String sv = (String) sc.get("verdict");
		String dv = (String) dc.get("verdict");
		if (!"symbolized".equals(dv)) {
			warnings.add(
				"The destination is " + dv + ": name-based correlators will find fewer matches, " +
					"and byte/reference correlators will do more of the work.");
		}
		if (!"symbolized".equals(sv)) {
			warnings.add("The source is " + sv + ": there is less name evidence to match on.");
		}
		boolean srcDebug = (Boolean) sc.get("pdb_loaded") || (Boolean) sc.get("dwarf_loaded");
		boolean dstDebug = (Boolean) dc.get("pdb_loaded") || (Boolean) dc.get("dwarf_loaded");
		if (srcDebug != dstDebug) {
			warnings.add(
				"Only one side has debug info applied; expect names that exist on one side only.");
		}
		if (!dst.canSave() || dst.getDomainFile().isReadOnly()) {
			errors.add("The destination is read-only; markup cannot be applied to it.");
		}
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("ok", errors.isEmpty());
		out.put("cross_architecture", crossArch);
		out.put("profile", crossArch ? "cross_arch" : "same_arch");
		out.put("evidence", crossArch
				? List.of("names", "vtable_slots", "string_references", "exact_data", "references",
					"implied", "bsim")
				: List.of("names", "exact_bytes", "exact_instructions", "exact_mnemonics",
					"vtable_slots",
					"string_references", "exact_data", "references", "implied", "bsim"));
		out.put("errors", errors);
		out.put("warnings", warnings);
		out.put("source", summary(src, sc));
		out.put("destination", summary(dst, dc));
		return out;
	}

	/**
	 * Different instruction sets (x86-64 vs x86, or different processors): code comparison is
	 * meaningless, but names, strings, RTTI and data still match.
	 */
	public static boolean isCrossArchitecture(Program src, Program dst) {
		return !src.getLanguageID().equals(dst.getLanguageID());
	}

	private static Map<String, Object> summary(Program p, Map<String, Object> cov) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("program", p.getDomainFile().getPathname());
		m.put("language", p.getLanguageID().getIdAsString());
		m.put("pointer_size", p.getDefaultPointerSize());
		m.put("verdict", cov.get("verdict"));
		m.put("functions", cov.get("functions"));
		m.put("named_ratio", cov.get("named_ratio"));
		m.put("pdb_loaded", cov.get("pdb_loaded"));
		m.put("dwarf_loaded", cov.get("dwarf_loaded"));
		return m;
	}
}
