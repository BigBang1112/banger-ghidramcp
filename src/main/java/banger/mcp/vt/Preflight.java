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
		if (!src.getLanguageID().equals(dst.getLanguageID())) {
			errors.add("Different languages: " + src.getLanguageID() + " vs " + dst.getLanguageID() +
				". Version tracking needs the same processor and variant.");
		}
		if (!src.getCompilerSpec().getCompilerSpecID().equals(dst.getCompilerSpec().getCompilerSpecID())) {
			warnings.add("Different compiler specs (" + src.getCompilerSpec().getCompilerSpecID() + " vs " +
				dst.getCompilerSpec().getCompilerSpecID() + "); signatures may not transfer cleanly.");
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
			warnings.add("The destination is " + dv + ": name-based correlators will find fewer matches, " +
				"and byte/reference correlators will do more of the work.");
		}
		if (!"symbolized".equals(sv)) {
			warnings.add("The source is " + sv + ": there is less name evidence to match on.");
		}
		boolean srcDebug = (Boolean) sc.get("pdb_loaded") || (Boolean) sc.get("dwarf_loaded");
		boolean dstDebug = (Boolean) dc.get("pdb_loaded") || (Boolean) dc.get("dwarf_loaded");
		if (srcDebug != dstDebug) {
			warnings.add("Only one side has debug info applied; expect names that exist on one side only.");
		}
		if (!dst.canSave() || dst.getDomainFile().isReadOnly()) {
			errors.add("The destination is read-only; markup cannot be applied to it.");
		}
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("ok", errors.isEmpty());
		out.put("errors", errors);
		out.put("warnings", warnings);
		out.put("source", summary(src, sc));
		out.put("destination", summary(dst, dc));
		return out;
	}

	private static Map<String, Object> summary(Program p, Map<String, Object> cov) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("program", p.getDomainFile().getPathname());
		m.put("language", p.getLanguageID().getIdAsString());
		m.put("verdict", cov.get("verdict"));
		m.put("functions", cov.get("functions"));
		m.put("named_ratio", cov.get("named_ratio"));
		m.put("pdb_loaded", cov.get("pdb_loaded"));
		m.put("dwarf_loaded", cov.get("dwarf_loaded"));
		return m;
	}
}
