package banger.mcp.vt;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import banger.mcp.ghidra.DecompilerPool;
import banger.mcp.ghidra.Fmt;
import ghidra.app.plugin.match.ExactBytesFunctionHasher;
import ghidra.app.plugin.match.ExactInstructionsFunctionHasher;
import ghidra.app.plugin.match.FunctionHasher;
import ghidra.feature.vt.api.db.VTSessionDB;
import ghidra.feature.vt.api.main.VTAssociation;
import ghidra.feature.vt.api.main.VTAssociationStatus;
import ghidra.feature.vt.api.main.VTAssociationType;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Says how a matched function pair differs (PLAN.md section 6.3), cheapest test first:
 * <ul>
 * <li>{@code identical}: same bytes</li>
 * <li>{@code relocated_only}: same instructions; only address/reference operands differ</li>
 * <li>{@code codegen_only}: different instructions, same decompiled C after masking
 * compiler-chosen names (uVar1, local_18), address-like constants and default labels, and
 * after mapping the source's names to the destination's for renamed matches</li>
 * <li>{@code changed}: the decompiled logic differs, with line counts, call and string deltas</li>
 * </ul>
 */
public final class ChangeClassifier {

	public enum Kind {
		IDENTICAL, RELOCATED_ONLY, CODEGEN_ONLY, CONSISTENT, CHANGED;

		public String key() {
			return name().toLowerCase(Locale.ROOT);
		}
	}

	public record Result(Kind kind, Map<String, Object> detail) {}

	private static final List<Map.Entry<Pattern, String>> MASKS = List.of(
		Map.entry(Pattern.compile("\\b[a-z]{0,5}Var\\d+\\b"), "VAR"),
		Map.entry(Pattern.compile("\\blocal_[0-9a-f]+(?:_[0-9a-f]+)?\\b"), "LOCAL"),
		Map.entry(Pattern.compile("\\b(?:extraout|in|unaff)_[A-Za-z0-9_]+\\b"), "REG"),
		Map.entry(Pattern.compile(
			"\\b(?:DAT|PTR|LAB|FUN|SUB|UNK|BYTE|WORD|DWORD|QWORD|switchD|caseD|thunk_FUN)_[0-9A-Za-z_]+\\b"),
			"SYM"),
		Map.entry(Pattern.compile("\\b[su]_[A-Za-z0-9_]*_[0-9a-f]{6,}\\b"), "STR"),
		Map.entry(Pattern.compile("\\b0x[0-9a-fA-F]{7,16}\\b"), "ADDR"));

	private final VTSessionDB session;
	private final DecompilerPool decompilers;
	private final Program src;
	private final Program dst;
	private final Map<Address, Address> accepted = new HashMap<>();
	private final Map<String, String> renames = new LinkedHashMap<>();
	private Pattern renamePattern;
	private final boolean crossArch;

	public ChangeClassifier(VTSessionDB session, DecompilerPool decompilers) {
		this.session = session;
		this.decompilers = decompilers;
		this.src = session.getSourceProgram();
		this.dst = session.getDestinationProgram();
		this.crossArch = Preflight.isCrossArchitecture(src, dst);
		for (VTAssociation a : session.getAssociationManager().getAssociations()) {
			if (a.getStatus() != VTAssociationStatus.ACCEPTED ||
				a.getType() != VTAssociationType.FUNCTION) {
				continue;
			}
			accepted.put(a.getSourceAddress(), a.getDestinationAddress());
			Function sf = src.getFunctionManager().getFunctionAt(a.getSourceAddress());
			Function df = dst.getFunctionManager().getFunctionAt(a.getDestinationAddress());
			if (sf != null && df != null && !sf.getName().equals(df.getName())) {
				renames.put(sf.getName(), df.getName());
			}
		}
		if (!renames.isEmpty()) {
			StringBuilder alt = new StringBuilder();
			for (String n : renames.keySet()) {
				alt.append(alt.isEmpty() ? "" : "|").append(Pattern.quote(n));
			}
			renamePattern = Pattern.compile("(?<![A-Za-z0-9_])(" + alt + ")(?![A-Za-z0-9_])");
		}
	}

	public Map<Address, Address> acceptedFunctions() {
		return accepted;
	}

	/** Builds for different instruction sets: code is not compared, only calls and strings. */
	public boolean crossArchitecture() {
		return crossArch;
	}

	public Result classify(Function sf, Function df, TaskMonitor monitor)
			throws CancelledException {
		Map<String, Object> d = new LinkedHashMap<>();
		if (crossArch) {
			// Instructions, constants and offsets all differ by pointer size; what the function
			// calls and which strings it uses do not.
			calls(sf, df, d, monitor);
			strings(sf, df, d, CROSS_ARCH_MIN_STRING);
			return new Result(d.isEmpty() ? Kind.CONSISTENT : Kind.CHANGED, d);
		}
		boolean sameSize = sf.getBody().getNumAddresses() == df.getBody().getNumAddresses();
		if (sameSize && hash(ExactBytesFunctionHasher.INSTANCE, sf,
			monitor) == hash(ExactBytesFunctionHasher.INSTANCE, df, monitor)) {
			return new Result(Kind.IDENTICAL, d);
		}
		if (hash(ExactInstructionsFunctionHasher.INSTANCE, sf,
			monitor) == hash(ExactInstructionsFunctionHasher.INSTANCE, df, monitor)) {
			return new Result(Kind.RELOCATED_ONLY, d);
		}
		List<String> a = normalize(decompilers.decompile(sf, 60).lines(), true);
		List<String> b = normalize(decompilers.decompile(df, 60).lines(), false);
		boolean sigChanged = !mapNames(sf.getPrototypeString(false, false))
				.equals(df.getPrototypeString(false, false));
		if (a.equals(b) && !sigChanged) {
			return new Result(Kind.CODEGEN_ONLY, d);
		}
		LineDiff.Result diff = LineDiff.diff(a, b, "source " + Fmt.qualified(sf),
			"destination " + Fmt.qualified(df), 2);
		d.put("lines_added", diff.added());
		d.put("lines_removed", diff.removed());
		if (sigChanged) {
			d.put("signature_changed", true);
			d.put("source_signature", sf.getPrototypeString(false, false));
			d.put("destination_signature", df.getPrototypeString(false, false));
		}
		calls(sf, df, d, monitor);
		strings(sf, df, d);
		d.put("diff", diff.unified());
		return new Result(Kind.CHANGED, d);
	}

	private static long hash(FunctionHasher h, Function f, TaskMonitor monitor)
			throws CancelledException {
		synchronized (h) { // Ghidra's hasher singletons share one digest
			return h.hash(f, monitor);
		}
	}

	private String mapNames(String text) {
		if (renamePattern == null) {
			return text;
		}
		Matcher m = renamePattern.matcher(text);
		StringBuilder sb = new StringBuilder();
		while (m.find()) {
			m.appendReplacement(sb, Matcher.quoteReplacement(renames.get(m.group(1))));
		}
		m.appendTail(sb);
		return sb.toString();
	}

	private List<String> normalize(List<String> lines, boolean source) {
		List<String> out = new ArrayList<>(lines.size());
		for (String l : lines) {
			String n = source ? mapNames(l) : l;
			for (Map.Entry<Pattern, String> mask : MASKS) {
				n = mask.getKey().matcher(n).replaceAll(mask.getValue());
			}
			n = n.strip();
			if (!n.isEmpty()) {
				out.add(n);
			}
		}
		return out;
	}

	/**
	 * Calls added/removed, comparing callees through the accepted matches. Thunks (import
	 * stubs) are resolved to what they call, and imports are compared by name, so a stub that
	 * merely moved is not reported.
	 */
	private void calls(Function sf, Function df, Map<String, Object> d, TaskMonitor monitor) {
		Map<Address, Function> dstCallees = new HashMap<>();
		for (Function c : df.getCalledFunctions(monitor)) {
			Function r = resolve(c);
			if (!isCodegenHelper(r)) {
				dstCallees.put(r.getEntryPoint(), r);
			}
		}
		Set<String> removed = new TreeSet<>();
		List<Function> unmappedSrc = new ArrayList<>();
		Set<Address> mappedDst = new java.util.HashSet<>();
		for (Function c : sf.getCalledFunctions(monitor)) {
			Function r = resolve(c);
			if (isCodegenHelper(r)) {
				continue;
			}
			Address mapped =
				r.isExternal() ? externalCounterpart(r) : accepted.get(r.getEntryPoint());
			if (mapped == null && c != r) {
				mapped = accepted.get(c.getEntryPoint()); // thunk matched directly
				if (mapped != null) {
					Function dstThunk = dst.getFunctionManager().getFunctionAt(mapped);
					mapped = dstThunk == null ? mapped : resolve(dstThunk).getEntryPoint();
				}
			}
			if (mapped != null && dstCallees.containsKey(mapped)) {
				mappedDst.add(mapped);
			}
			else {
				unmappedSrc.add(r);
			}
		}
		// Not matched (imports, unmatched library code): same name counts as the same callee.
		// The key ignores x86 C decoration (_name, _name@8) and the import library namespace.
		Map<String, Address> dstByName = new HashMap<>();
		dstCallees.forEach((addr, f) -> {
			if (!mappedDst.contains(addr)) {
				dstByName.putIfAbsent(calleeKey(f), addr);
			}
		});
		for (Function r : unmappedSrc) {
			Address byName = dstByName.remove(calleeKey(r));
			if (byName != null) {
				mappedDst.add(byName);
			}
			else {
				removed.add(r.getName(true));
			}
		}
		Set<String> added = new TreeSet<>();
		dstCallees.forEach((addr, f) -> {
			if (!mappedDst.contains(addr)) {
				added.add(f.getName(true));
			}
		});
		if (!added.isEmpty()) {
			d.put("calls_added", added);
		}
		if (!removed.isEmpty()) {
			d.put("calls_removed", removed);
		}
	}

	/**
	 * Name key for callees without a match: ignores x86 C decoration (_name, _name@8) and the
	 * local stack-protector wrapper that 32-bit PIC code calls instead of __stack_chk_fail.
	 */
	private static final Pattern DECORATION =
		Pattern.compile("^_+|@\\d+$|(?<=stack_chk_fail)_local$");

	/** Calls that only exist because of the instruction set, e.g. i386 PIC base-register thunks. */
	private static final Pattern CODEGEN_HELPER =
		Pattern.compile("^__(?:x86|i686)\\.get_pc_thunk\\.[a-z]+$");

	private static String calleeKey(Function f) {
		return DECORATION.matcher(f.getName()).replaceAll("");
	}

	private static boolean isCodegenHelper(Function f) {
		return CODEGEN_HELPER.matcher(f.getName()).matches();
	}

	private static Function resolve(Function f) {
		if (f.isThunk()) {
			Function t = f.getThunkedFunction(true);
			if (t != null) {
				return t;
			}
		}
		return f;
	}

	/** External functions are matched by name. */
	private Address externalCounterpart(Function ext) {
		for (Function f : dst.getFunctionManager().getExternalFunctions()) {
			if (f.getName().equals(ext.getName())) {
				return f.getEntryPoint();
			}
		}
		return null;
	}

	/**
	 * Across architectures, short literals (up to 16 bytes) are not compared: one compiler loads
	 * them from data while another stores them as immediates, e.g. an inlined strncpy.
	 */
	private static final int CROSS_ARCH_MIN_STRING = 17;

	private static void strings(Function sf, Function df, Map<String, Object> d) {
		strings(sf, df, d, 0);
	}

	private static void strings(Function sf, Function df, Map<String, Object> d, int minLength) {
		Set<String> a = stringsUsed(sf);
		Set<String> b = stringsUsed(df);
		a.removeIf(x -> x.length() < minLength);
		b.removeIf(x -> x.length() < minLength);
		Set<String> added = new TreeSet<>(b);
		added.removeAll(a);
		Set<String> removed = new TreeSet<>(a);
		removed.removeAll(b);
		if (!added.isEmpty()) {
			d.put("strings_added", added);
		}
		if (!removed.isEmpty()) {
			d.put("strings_removed", removed);
		}
	}

	private static Set<String> stringsUsed(Function f) {
		Set<String> out = new TreeSet<>();
		Program p = f.getProgram();
		for (Instruction ins : p.getListing().getInstructions(f.getBody(), true)) {
			for (Reference r : ins.getReferencesFrom()) {
				Data data = p.getListing().getDataAt(r.getToAddress());
				if (data != null && data.hasStringValue()) {
					String v = StringDataInstance.getStringDataInstance(data).getStringValue();
					if (v != null) {
						out.add(Fmt.clip(v, 120));
					}
				}
			}
		}
		return out;
	}

	VTSessionDB session() {
		return session;
	}
}
