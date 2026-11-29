package banger.mcp.vt;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import banger.mcp.ghidra.DecompilerPool;
import banger.mcp.ghidra.Fmt;
import ghidra.feature.vt.api.db.VTSessionDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Patch-diff summary of a version tracking session (PLAN.md section 6.3): every accepted
 * function pair classified, changed functions ranked by size of change, plus functions only
 * in one build and renamed functions.
 */
public final class DiffReport {

	public record Options(boolean includeThunks, int maxChanged, int maxListed,
			boolean includeDiffs) {
		public static final Options DEFAULTS = new Options(false, 50, 200, false);
	}

	private DiffReport() {
	}

	public static Map<String, Object> build(VTSessionDB s, DecompilerPool pool, Options opt,
			TaskMonitor monitor)
			throws CancelledException {
		Program src = s.getSourceProgram();
		Program dst = s.getDestinationProgram();
		ChangeClassifier cls = new ChangeClassifier(s, pool);
		Map<Address, Address> pairs = cls.acceptedFunctions();

		Map<ChangeClassifier.Kind, Integer> counts = new EnumMap<>(ChangeClassifier.Kind.class);
		for (ChangeClassifier.Kind k : ChangeClassifier.Kind.values()) {
			counts.put(k, 0);
		}
		List<Map<String, Object>> changed = new ArrayList<>();
		List<Map<String, Object>> renamed = new ArrayList<>();
		int signatureChanged = 0;
		monitor.initialize(pairs.size());
		monitor.setMessage("Classifying " + pairs.size() + " matched functions");
		for (Map.Entry<Address, Address> e : pairs.entrySet()) {
			monitor.checkCancelled();
			monitor.incrementProgress(1);
			Function sf = src.getFunctionManager().getFunctionAt(e.getKey());
			Function df = dst.getFunctionManager().getFunctionAt(e.getValue());
			if (sf == null || df == null || sf.isExternal() || df.isExternal() ||
				(!opt.includeThunks() && (sf.isThunk() || df.isThunk()))) {
				continue;
			}
			NameNormalizer nn = NameNormalizer.get();
			// A rename needs real names on both sides (FUN_x -> FUN_y is just a move).
			if (nn.isEvidence(sf.getSymbol()) && nn.isEvidence(df.getSymbol()) &&
				!nn.normalize(sf.getName(true)).equals(nn.normalize(df.getName(true)))) {
				Map<String, Object> r = new LinkedHashMap<>();
				r.put("source", sf.getName(true));
				r.put("destination", df.getName(true));
				renamed.add(r);
			}
			ChangeClassifier.Result res;
			try {
				res = cls.classify(sf, df, monitor);
			}
			catch (CancelledException ce) {
				throw ce;
			}
			catch (Exception ex) {
				// e.g. decompiler timeout: report as changed so it gets a human look
				Map<String, Object> d = new LinkedHashMap<>();
				d.put("note", "could not classify: " + ex.getMessage());
				res = new ChangeClassifier.Result(ChangeClassifier.Kind.CHANGED, d);
			}
			counts.merge(res.kind(), 1, Integer::sum);
			if (res.kind() == ChangeClassifier.Kind.CHANGED) {
				Map<String, Object> row = new LinkedHashMap<>();
				row.put("match", Fmt.addr(e.getKey()) + "->" + Fmt.addr(e.getValue()));
				row.put("source", sf.getName(true));
				row.put("destination", df.getName(true));
				row.put("size",
					sf.getBody().getNumAddresses() + "->" + df.getBody().getNumAddresses());
				row.putAll(res.detail());
				if (Boolean.TRUE.equals(res.detail().get("signature_changed"))) {
					signatureChanged++;
				}
				changed.add(row);
			}
		}
		changed.sort(Comparator.comparingInt((Map<String, Object> r) -> -score(r)));
		if (!opt.includeDiffs()) {
			changed.forEach(r -> r.remove("diff"));
		}

		List<Map<String, Object>> removed = unmatched(src, new HashSet<>(pairs.keySet()), opt);
		List<Map<String, Object>> added = unmatched(dst, new HashSet<>(pairs.values()), opt);

		Map<String, Object> summary = new LinkedHashMap<>();
		summary.put("matched", pairs.size());
		counts.forEach((k, v) -> {
			// Each profile reports only the classes it can produce.
			boolean crossKind = k == ChangeClassifier.Kind.CONSISTENT;
			boolean codeKind =
				k != ChangeClassifier.Kind.CONSISTENT && k != ChangeClassifier.Kind.CHANGED;
			if (cls.crossArchitecture() ? !codeKind : !crossKind) {
				summary.put(k.key(), v);
			}
		});
		summary.put("signature_changed", signatureChanged);
		summary.put("renamed", renamed.size());
		summary.put("only_in_source", removed.size());
		summary.put("only_in_destination", added.size());

		Map<String, Object> out = new LinkedHashMap<>();
		out.put("session", s.getDomainFile().getPathname());
		out.put("source", src.getDomainFile().getPathname());
		out.put("destination", dst.getDomainFile().getPathname());
		if (cls.crossArchitecture()) {
			out.put("cross_architecture", true);
			out.put("note", "Different architectures: code is not compared. Matched pairs are " +
				"consistent (same calls and strings through the matches) or changed.");
		}
		out.put("summary", summary);
		out.put("changed", cap(changed, opt.maxChanged()));
		out.put("only_in_destination", cap(added, opt.maxListed()));
		out.put("only_in_source", cap(removed, opt.maxListed()));
		out.put("renamed", cap(renamed, opt.maxListed()));
		return out;
	}

	/** Bigger logic changes first; signature and call changes weigh extra. */
	private static int score(Map<String, Object> r) {
		int s = (int) r.getOrDefault("lines_added", 0) + (int) r.getOrDefault("lines_removed", 0);
		if (Boolean.TRUE.equals(r.get("signature_changed"))) {
			s += 5;
		}
		s += 3 * (sizeOf(r.get("calls_added")) + sizeOf(r.get("calls_removed")));
		s += 2 * (sizeOf(r.get("strings_added")) + sizeOf(r.get("strings_removed")));
		return s;
	}

	private static int sizeOf(Object o) {
		return o instanceof Set<?> set ? set.size() : 0;
	}

	private static List<Map<String, Object>> unmatched(Program p, Set<Address> matched,
			Options opt) {
		List<Map<String, Object>> out = new ArrayList<>();
		for (Function f : p.getFunctionManager().getFunctions(true)) {
			if (matched.contains(f.getEntryPoint()) || (!opt.includeThunks() && f.isThunk())) {
				continue;
			}
			Map<String, Object> m = Fmt.funcRef(f);
			m.put("size", f.getBody().getNumAddresses());
			out.add(m);
		}
		out.sort(Comparator.comparingLong((Map<String, Object> m) -> -(long) m.get("size")));
		return out;
	}

	private static <T> List<T> cap(List<T> list, int max) {
		return list.size() > max ? new ArrayList<>(list.subList(0, max)) : list;
	}

	/** Markdown rendering for people (and models that prefer prose). */
	@SuppressWarnings("unchecked")
	public static String markdown(Map<String, Object> r) {
		Map<String, Object> s = (Map<String, Object>) r.get("summary");
		StringBuilder sb = new StringBuilder();
		sb.append("# Patch diff: ")
				.append(r.get("source"))
				.append(" → ")
				.append(r.get("destination"))
				.append("\n\n");
		if (Boolean.TRUE.equals(r.get("cross_architecture"))) {
			sb.append(r.get("note")).append("\n\n");
			sb.append(
				"| Matched | Consistent | Changed | Renamed | Only in source | Only in destination |\n");
			sb.append("|---|---|---|---|---|---|\n");
			sb.append("| ")
					.append(s.get("matched"))
					.append(" | ")
					.append(s.get("consistent"))
					.append(" | ")
					.append(s.get("changed"))
					.append(" | ")
					.append(s.get("renamed"))
					.append(" | ")
					.append(s.get("only_in_source"))
					.append(" | ")
					.append(s.get("only_in_destination"))
					.append(" |\n\n");
		}
		else {
			sb.append(
				"| Matched | Identical | Relocated only | Codegen only | Changed | Signature changed | Renamed | Only in source | Only in destination |\n");
			sb.append("|---|---|---|---|---|---|---|---|---|\n");
			sb.append("| ")
					.append(s.get("matched"))
					.append(" | ")
					.append(s.get("identical"))
					.append(" | ")
					.append(s.get("relocated_only"))
					.append(" | ")
					.append(s.get("codegen_only"))
					.append(" | ")
					.append(s.get("changed"))
					.append(" | ")
					.append(s.get("signature_changed"))
					.append(" | ")
					.append(s.get("renamed"))
					.append(" | ")
					.append(s.get("only_in_source"))
					.append(" | ")
					.append(s.get("only_in_destination"))
					.append(" |\n\n");
		}

		List<Map<String, Object>> changed = (List<Map<String, Object>>) r.get("changed");
		if (!changed.isEmpty()) {
			sb.append("## Changed functions (largest change first)\n\n");
			for (Map<String, Object> c : changed) {
				sb.append("- **").append(c.get("destination")).append("**");
				if (!c.get("source").equals(c.get("destination"))) {
					sb.append(" (was ").append(c.get("source")).append(")");
				}
				sb.append(" `")
						.append(c.get("match"))
						.append("` size ")
						.append(c.get("size"))
						.append(", +")
						.append(c.getOrDefault("lines_added", 0))
						.append("/-")
						.append(c.getOrDefault("lines_removed", 0))
						.append(" lines");
				if (Boolean.TRUE.equals(c.get("signature_changed"))) {
					sb.append(", signature `")
							.append(c.get("source_signature"))
							.append("` → `")
							.append(c.get("destination_signature"))
							.append('`');
				}
				appendSet(sb, "calls added", c.get("calls_added"));
				appendSet(sb, "calls removed", c.get("calls_removed"));
				appendSet(sb, "strings added", c.get("strings_added"));
				appendSet(sb, "strings removed", c.get("strings_removed"));
				sb.append('\n');
			}
			sb.append('\n');
		}
		// Neutral wording: the source may be the newer build (tracking backwards).
		list(sb, "Only in the destination (" + r.get("destination") + ")",
			(List<Map<String, Object>>) r.get("only_in_destination"));
		list(sb, "Only in the source (" + r.get("source") + ")",
			(List<Map<String, Object>>) r.get("only_in_source"));
		List<Map<String, Object>> renamed = (List<Map<String, Object>>) r.get("renamed");
		if (!renamed.isEmpty()) {
			sb.append("## Renamed\n\n");
			for (Map<String, Object> m : renamed) {
				sb.append("- ")
						.append(m.get("source"))
						.append(" → ")
						.append(m.get("destination"))
						.append('\n');
			}
			sb.append('\n');
		}
		sb.append("Use vt_match_detail with a match id for the full decompiler diff.\n");
		return sb.toString();
	}

	private static void appendSet(StringBuilder sb, String label, Object o) {
		if (o instanceof Set<?> set && !set.isEmpty()) {
			sb.append("; ").append(label).append(": ");
			int i = 0;
			for (Object x : set) {
				sb.append(i++ == 0 ? "" : ", ").append('`').append(x).append('`');
			}
		}
	}

	private static void list(StringBuilder sb, String title, List<Map<String, Object>> rows) {
		if (rows.isEmpty()) {
			return;
		}
		sb.append("## ").append(title).append("\n\n");
		for (Map<String, Object> m : rows) {
			sb.append("- ")
					.append(m.get("name"))
					.append(" `")
					.append(m.get("address"))
					.append("` (")
					.append(m.get("size"))
					.append(" bytes)\n");
		}
		sb.append('\n');
	}
}
