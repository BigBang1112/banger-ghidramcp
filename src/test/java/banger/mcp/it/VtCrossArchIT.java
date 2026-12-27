package banger.mcp.it;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import banger.mcp.ghidra.Fmt;
import banger.mcp.vt.BangerMangledNameProgramCorrelatorFactory;
import banger.mcp.vt.NameNormalizer;
import ghidra.app.util.demangler.Demangler;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Symbol;

/**
 * Version tracking from the x64 build of the fixture to its 32-bit x86 build (same source,
 * MSVC + PDB). Ground truth comes from the PDB names. The vtable and string correlators never
 * look at function names, so each is checked alone for 100% precision; then the cross-arch
 * pipeline profile must be precise and complete.
 */
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class VtCrossArchIT {

	private static final String X64 = "xa_v1.exe";
	private static final String X86 = "xa_v2.exe";
	private static GhidraFixture.Session s;
	private static Map<String, String> truth;
	private static Map<String, String> inverse;

	@BeforeAll
	static void setUp() throws Exception {
		assumeTrue(GhidraFixture.Flavor.MSVC_CROSS.available(),
			"x86 MSVC fixture not built (build-msvc.bat)");
		s = GhidraFixture.get().pair("xa", GhidraFixture.Flavor.MSVC_CROSS);
		truth = truth(program(X64), program(X86));
		inverse = new HashMap<>();
		truth.forEach((k, v) -> inverse.put(v, k));
	}

	private static Program program(String name) {
		return s.context.programs().resolve(name);
	}

	private static JsonObject obj(String tool, Map<String, Object> args) {
		return s.json(tool, args).getAsJsonObject();
	}

	private static JsonObject finished(JsonObject job) {
		if (!"done".equals(job.get("state").getAsString())) {
			job = obj("job_status",
				Map.of("job_id", job.get("job_id").getAsString(), "wait_seconds", 60));
		}
		assertEquals("done", job.get("state").getAsString(), job.toString());
		return job.getAsJsonObject("result");
	}

	@Test
	@Order(1)
	void preflightSelectsTheCrossArchProfile() {
		JsonObject r = obj("vt_preflight", Map.of("source", X64, "destination", X86));
		assertTrue(r.get("ok").getAsBoolean(), r.toString());
		assertTrue(r.get("cross_architecture").getAsBoolean(), r.toString());
		assertEquals("cross_arch", r.get("profile").getAsString());
		assertEquals(8, r.getAsJsonObject("source").get("pointer_size").getAsInt());
		assertEquals(4, r.getAsJsonObject("destination").get("pointer_size").getAsInt());
		assertTrue(r.get("warnings").toString().contains("Different architectures"), r.toString());
	}

	@Test
	@Order(2)
	void vtableSlotsAlone() {
		obj("vt_create_session", Map.of("source", X64, "destination", X86, "name", "xa_vtables"));
		JsonObject run = finished(obj("vt_run_correlator", Map.of("session", "xa_vtables",
			"correlator", "VTable Slot Match", "wait_seconds", 60)));
		assertTrue(run.get("matches").getAsInt() > 0, run.toString());
		List<String> matched = checkPrecision("xa_vtables", "VTable Slot");
		// (Shape is abstract and never constructed, so MSVC emits no vtable for it.)
		for (String m : List.of("fixture::Rectangle::area", "fixture::Rectangle::kind",
			"fixture::Circle::area",
			"fixture::Circle::kind", "fixture::Rectangle::`scalar_deleting_destructor'",
			"fixture::Circle::`scalar_deleting_destructor'")) {
			assertTrue(matched.contains(m), m + " not matched by vtable slots: " + matched);
		}
		// The vtables themselves are data matches.
		JsonObject data =
			obj("vt_matches", Map.of("session", "xa_vtables", "type", "data", "limit", 100));
		assertTrue(data.toString().contains("vftable"), data.toString());
	}

	@Test
	@Order(3)
	void stringReferencesAlone() {
		obj("vt_create_session", Map.of("source", X64, "destination", X86, "name", "xa_strings"));
		finished(obj("vt_run_correlator",
			Map.of("session", "xa_strings", "correlator", "String Reference Match",
				"wait_seconds", 60)));
		List<String> matched = checkPrecision("xa_strings", "String Reference");
		for (String m : List.of("fixture::parse_packet", "fixture::sum_nodes", "main")) {
			assertTrue(matched.contains(m), m + " not matched by strings: " + matched);
		}
	}

	@Test
	@Order(4)
	void mangledNamesMatchAcrossArchitectures() {
		obj("vt_create_session", Map.of("source", X64, "destination", X86, "name", "xa_mangled"));
		finished(obj("vt_run_correlator",
			Map.of("session", "xa_mangled", "correlator", "Exact Mangled Name Match",
				"options", Map.of(BangerMangledNameProgramCorrelatorFactory.CROSS_ARCH, true),
				"wait_seconds", 60)));
		List<String> matched = checkPrecision("xa_mangled", "Mangled");
		// Overloads differ only in their signatures, which are mangled differently on x64 and x86.
		long scales = matched.stream().filter(n -> n.equals("fixture::scale")).count();
		assertEquals(2, scales, matched.toString());
	}

	@Test
	@Order(5)
	void crossArchPipelineIsPreciseAndComplete() {
		JsonObject r = finished(obj("vt_run_pipeline", Map.of("source", X64, "destination", X86,
			"name", "xa_session", "bsim", false, "wait_seconds", 60)));
		System.out.println("xa pipeline steps: " + r.get("steps"));
		assertEquals("cross_arch", r.get("profile").getAsString());
		Set<String> steps = new HashSet<>();
		r.getAsJsonArray("steps")
				.forEach(e -> steps.add(e.getAsJsonObject().get("step").getAsString()));
		assertFalse(steps.contains("exact_bytes") || steps.contains("exact_instructions"),
			steps.toString());
		assertTrue(steps.contains("vtable_slots") && steps.contains("string_references"),
			steps.toString());

		JsonArray accepted =
			all("xa_session", Map.of("status", "accepted", "type", "function", "unique", true));
		int correct = 0;
		List<String> wrong = new ArrayList<>();
		for (JsonElement e : accepted) {
			String[] m = e.getAsJsonObject().get("match").getAsString().split("->");
			if (m[1].equals(truth.get(m[0]))) {
				correct++;
			}
			else if (truth.containsKey(m[0]) || inverse.containsKey(m[1])) {
				wrong.add(e.toString());
			}
		}
		double recall = (double) correct / truth.size();
		System.out.println(
			"xa pipeline: truth=" + truth.size() + " accepted=" + accepted.size() + " correct=" +
				correct + " wrong=" + wrong.size() + " recall=" + recall);
		assertTrue(wrong.isEmpty(), "wrong matches accepted: " + wrong);
		assertTrue(recall >= 0.95, "recall " + recall + " (" + correct + "/" + truth.size() + ")");
	}

	@Test
	@Order(6)
	void diffReportComparesCallsAndStringsOnly() {
		JsonObject r =
			finished(obj("vt_diff_report", Map.of("session", "xa_session", "format", "json",
				"wait_seconds", 60)));
		JsonObject summary = r.getAsJsonObject("summary");
		System.out.println("xa diff summary: " + summary + " changed: " +
			Fmt.clip(r.get("changed").toString(), 2000));
		assertTrue(r.get("cross_architecture").getAsBoolean(), r.toString());
		assertFalse(summary.has("identical") || summary.has("codegen_only"), summary.toString());
		assertTrue(summary.get("consistent").getAsInt() > 0, summary.toString());
		String changed = r.getAsJsonArray("changed").toString();
		for (String f : List.of("fixture::checksum", "fixture::parse_packet",
			"fixture::sum_nodes")) {
			assertFalse(changed.contains("\"" + f + "\""), f + " reported as changed: " + changed);
		}
		String md = s.call("vt_diff_report", Map.of("session", "xa_session", "wait_seconds", 60));
		assertTrue(md.contains("| Consistent |"), md);
	}

	@Test
	@Order(7)
	void markupTransfersNamesButNotCallingConventions() {
		obj("rename", Map.of("program", X64, "target", "fixture::sum_nodes", "new_name",
			"fixture::sum_list"));
		obj("set_comment", Map.of("program", X64, "target", "fixture::sum_list", "comment",
			"Sums a linked list (x64 notes)"));
		Function before = function(program(X86), "fixture::sum_nodes");
		String convention = before.getCallingConventionName();
		String match = obj("vt_matches",
			Map.of("session", "xa_session", "query", "sum_list", "status", "accepted",
				"type", "function")).getAsJsonArray("matches")
						.get(0)
						.getAsJsonObject()
						.get("match")
						.getAsString();
		JsonObject r = obj("vt_apply_markup",
			Map.of("session", "xa_session", "matches", List.of(match), "mode", "replace"));
		System.out.println("xa markup: " + r);
		Function after = function(program(X86), "fixture::sum_list");
		assertEquals(before.getEntryPoint(), after.getEntryPoint());
		assertEquals(convention, after.getCallingConventionName(),
			"calling convention must stay the x86 one");
		assertTrue(String.valueOf(after.getComment()).contains("x64 notes") ||
			String.valueOf(after.getProgram()
					.getListing()
					.getComment(ghidra.program.model.listing.CommentType.PLATE,
						after.getEntryPoint()))
					.contains("x64 notes"),
			"comment transferred");
	}

	@Test
	@Order(8)
	void portTypesRecomputesLayoutForThePointerSize() {
		obj("define_types", Map.of("program", X64, "c_code",
			"struct PortMe { void *p; int n; };\n" +
				"struct PortOuter { int tag; struct PortMe inner; struct PortMe *link; };"));
		JsonObject r =
			obj("vt_port_types", Map.of("session", "xa_session", "types", List.of("PortOuter")));
		System.out.println("xa port: " + r);
		Map<String, JsonObject> byName = new HashMap<>();
		r.getAsJsonArray("composites").forEach(e -> {
			String path = e.getAsJsonObject().get("type").getAsString();
			byName.put(path.substring(path.lastIndexOf('/') + 1), e.getAsJsonObject());
		});
		assertEquals("16 -> 8", byName.get("PortMe").get("size").getAsString(), r.toString());
		assertTrue(byName.get("PortMe").get("fields_moved").toString().contains("n 0x8 -> 0x4"),
			r.toString());
		assertEquals("32 -> 16", byName.get("PortOuter").get("size").getAsString(), r.toString());
		String moved = byName.get("PortOuter").get("fields_moved").toString();
		assertTrue(moved.contains("inner 0x8 -> 0x4") && moved.contains("link 0x18 -> 0xc"), moved);
		Program x86 = s.context.programs().resolve(X86);
		assertEquals("n",
			GhidraFixture.structure(x86, "PortMe").getComponentAt(4).getFieldName());

		// Types the destination already has (from its PDB) are kept; a dry run touches nothing.
		JsonObject kept =
			obj("vt_port_types", Map.of("session", "xa_session", "types", List.of("/PortMe")));
		assertTrue(kept.get("kept_existing").toString().contains("PortMe"), kept.toString());
		JsonObject dry =
			obj("vt_port_types", Map.of("session", "xa_session", "types", List.of("PortOuter"),
				"overwrite", true, "dry_run", true));
		assertEquals(2, dry.getAsJsonArray("composites").size(), dry.toString());

		// PDB structures are not packed (explicit offsets): re-laid out the same way.
		JsonObject node =
			obj("vt_port_types", Map.of("session", "xa_session", "types", List.of("Node"),
				"overwrite", true, "dry_run", true));
		System.out.println("xa port Node: " + node);
		JsonObject n = node.getAsJsonArray("composites").get(0).getAsJsonObject();
		// The destination's own Node (under its own PDB category) is the one updated.
		assertTrue(n.get("type").getAsString().startsWith("/fixture_x86.pdb/"), node.toString());
		assertEquals("16 -> 8", n.get("size").getAsString(), node.toString());
		assertTrue(n.get("fields_moved").toString().contains("value 0x8 -> 0x4"), node.toString());
		assertFalse(n.has("check"), node.toString());
	}

	@Test
	@Order(9)
	void signatureMarkupPortsItsTypes() {
		obj("define_types", Map.of("program", X64, "c_code",
			"struct ListHead { struct ListHead *next; int count; void *data; };"));
		obj("set_signature", Map.of("program", X64, "target", "fixture::sum_list",
			"signature", "int sum_list(ListHead *head)"));
		Function before = function(program(X86), "fixture::sum_list");
		String convention = before.getCallingConventionName();
		String match = obj("vt_matches",
			Map.of("session", "xa_session", "query", "sum_list", "status", "accepted",
				"type", "function")).getAsJsonArray("matches")
						.get(0)
						.getAsJsonObject()
						.get("match")
						.getAsString();
		JsonObject r =
			obj("vt_apply_markup", Map.of("session", "xa_session", "matches", List.of(match),
				"markup", "function_signature"));
		System.out.println("xa signature markup: " + r);
		assertEquals(1, r.getAsJsonObject("applied").get("function_signature").getAsInt(),
			r.toString());
		Function after = function(program(X86), "fixture::sum_list");
		assertTrue(after.getPrototypeString(false, false).contains("ListHead *"),
			after.getPrototypeString(false, false));
		assertEquals(convention, after.getCallingConventionName());
		ghidra.program.model.data.DataType t = after.getParameter(0).getDataType();
		ghidra.program.model.data.DataType head =
			((ghidra.program.model.data.Pointer) t).getDataType();
		assertEquals(4, t.getLength());
		assertEquals(12, head.getLength(), "ListHead laid out for 32-bit");
	}

	@Test
	@Order(10)
	void dataTypeMarkupComparesPortedTypes() {
		// A pointer-sized global, matched 8 bytes -> 4 bytes.
		JsonObject row = null;
		for (JsonElement e : all("xa_session", Map.of("type", "data", "status", "accepted"))) {
			if (e.getAsJsonObject().get("length").getAsString().equals("8/4")) {
				row = e.getAsJsonObject();
				break;
			}
		}
		assertTrue(row != null, "no 8/4 data match in xa_session");
		String match = row.get("match").getAsString();
		String[] at = match.split("->");
		Program x64 = program(X64);
		Program x86 = program(X86);
		ghidra.program.model.address.Address sa =
			x64.getAddressFactory().getAddress(at[0]);
		ghidra.program.model.address.Address da =
			x86.getAddressFactory().getAddress(at[1]);
		Map<String, Object> args =
			Map.of("session", "xa_session", "matches", List.of(match), "markup", "data_type");

		// Both pointers: the same type once ported, so nothing to apply and no problem.
		put(x64, sa, ghidra.program.model.data.PointerDataType.dataType);
		put(x86, da, ghidra.program.model.data.PointerDataType.dataType);
		JsonObject same = obj("vt_apply_markup", args);
		assertFalse(same.getAsJsonObject("applied").has("data_type"), same.toString());
		assertEquals(0, same.getAsJsonArray("problems").size(), same.toString());

		// Another defined type at the destination is replaced by the ported pointer.
		put(x86, da, ghidra.program.model.data.UnsignedIntegerDataType.dataType);
		JsonObject replaced = obj("vt_apply_markup", args);
		assertEquals(1, replaced.getAsJsonObject("applied").get("data_type").getAsInt(),
			replaced.toString());
		ghidra.program.model.listing.Data d = x86.getListing().getDataAt(da);
		assertTrue(d.getDataType() instanceof ghidra.program.model.data.Pointer, d.toString());
		assertEquals(4, d.getLength());

		// An undefined source type says nothing: not applied, not a problem.
		put(x64, sa, ghidra.program.model.data.Undefined8DataType.dataType);
		put(x86, da, ghidra.program.model.data.UnsignedIntegerDataType.dataType);
		JsonObject undefined = obj("vt_apply_markup", args);
		assertFalse(undefined.getAsJsonObject("applied").has("data_type"), undefined.toString());
		assertEquals(0, undefined.getAsJsonArray("problems").size(), undefined.toString());
		assertTrue(x86.getListing()
				.getDataAt(da)
				.getDataType() instanceof ghidra.program.model.data.UnsignedIntegerDataType);
	}

	@Test
	@Order(11)
	void replaceDefaultOnlyKeepsWhatSomeoneChose() {
		obj("set_signature", Map.of("program", X64, "target", "fixture::sum_list",
			"signature", "int sum_list(ListHead *head, int limit)"));
		obj("set_comment", Map.of("program", X64, "target", "fixture::sum_list", "comment",
			"Sums a linked list (newer x64 notes)"));
		String match = obj("vt_matches",
			Map.of("session", "xa_session", "query", "sum_list", "status", "accepted",
				"type", "function")).getAsJsonArray("matches")
						.get(0)
						.getAsJsonObject()
						.get("match")
						.getAsString();
		Map<String, Object> args = Map.of("session", "xa_session", "matches", List.of(match),
			"markup", "function_signature,plate_comment", "mode", "replace_default_only");
		Program x86 = program(X86);
		Function f = function(x86, "fixture::sum_list");
		String signature = f.getPrototypeString(false, false);
		String plate = String.valueOf(f.getComment());

		// The x86 signature is user-defined (applied by the previous test) and the function has a
		// plate comment: neither kind has a replace-default-only of its own in Ghidra, and
		// neither may fall back to replacing.
		JsonObject kept = obj("vt_apply_markup", args);
		System.out.println("xa default-only, chosen: " + kept);
		assertFalse(kept.getAsJsonObject("applied").has("function_signature"), kept.toString());
		assertFalse(kept.getAsJsonObject("applied").has("plate_comment"), kept.toString());
		assertEquals(signature, f.getPrototypeString(false, false));
		assertEquals(plate, String.valueOf(f.getComment()));

		// A signature guessed by analysis is filled in, its types ported.
		banger.mcp.ghidra.Writes.run(x86, "test: analysis signature", () -> {
			f.setSignatureSource(ghidra.program.model.symbol.SourceType.ANALYSIS);
			return null;
		});
		JsonObject filled = obj("vt_apply_markup", args);
		System.out.println("xa default-only, analysis: " + filled);
		assertEquals(1, filled.getAsJsonObject("applied").get("function_signature").getAsInt(),
			filled.toString());
		assertTrue(f.getPrototypeString(false, false).contains("limit"),
			f.getPrototypeString(false, false));
		assertEquals(4, f.getParameter(0).getDataType().getLength());
		assertEquals(plate, String.valueOf(f.getComment()));
	}

	/**
	 * A method ported to a 32-bit function that analysis marked __fastcall (as it often does
	 * for MSVC methods): the formal signature leaves 'this' out, so under __fastcall the first
	 * parameter would take its place. It becomes __thiscall. A signature whose parameters do
	 * not take the bytes the function pops is reported, not applied.
	 */
	@Test
	@Order(12)
	void methodsKeepThisAndMustFitTheStack() {
		Program x86 = program(X86);
		Function area = function(x86, "fixture::Rectangle::area");
		String addr = "0x" + area.getEntryPoint();
		String match = null;
		for (var e : obj("vt_matches", Map.of("session", "xa_session", "query", "Rectangle::area",
			"status", "accepted", "type", "function")).getAsJsonArray("matches")) {
			JsonObject o = e.getAsJsonObject();
			if (o.get("source").getAsString().equals("fixture::Rectangle::area")) {
				match = o.get("match").getAsString();
			}
		}
		assertTrue(match != null, "accepted match for Rectangle::area");
		obj("set_signature",
			Map.of("program", X86, "target", addr, "calling_convention", "__fastcall"));
		assertEquals("__fastcall", area.getCallingConventionName());

		JsonObject r = obj("vt_apply_markup", Map.of("session", "xa_session", "matches",
			List.of(match), "markup", "function_signature"));
		assertEquals(1, r.getAsJsonObject("applied").get("function_signature").getAsInt(),
			r.toString());
		assertEquals("__thiscall", area.getCallingConventionName());
		assertEquals(1, area.getParameterCount(), area.getPrototypeString(false, false));
		assertTrue(area.getParameter(0).isAutoParameter(), "this");
		assertEquals(4, area.getParameter(0).getDataType().getLength());

		// The x64 build gets a parameter the x86 one does not have: ret pops nothing.
		obj("set_signature", Map.of("program", X64, "target", "fixture::Rectangle::area",
			"signature", "double area(int extra)"));
		JsonObject bad = obj("vt_apply_markup", Map.of("session", "xa_session", "matches",
			List.of(match), "markup", "function_signature"));
		assertFalse(bad.getAsJsonObject("applied").has("function_signature"), bad.toString());
		assertTrue(bad.getAsJsonArray("problems").toString().contains("do not fit"),
			bad.toString());
		assertEquals(1, area.getParameterCount(), area.getPrototypeString(false, false));
	}

	private static void put(Program p, ghidra.program.model.address.Address a,
			ghidra.program.model.data.DataType t) {
		banger.mcp.ghidra.Writes.run(p, "test data type",
			() -> ghidra.program.model.data.DataUtilities
					.createData(p, a, t, -1,
						ghidra.program.model.data.DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA));
	}

	private static Function function(Program p, String qualified) {
		for (Function f : p.getFunctionManager().getFunctions(true)) {
			if (f.getName(true).equals(qualified)) {
				return f;
			}
		}
		throw new AssertionError(qualified + " not in " + p.getName());
	}

	/**
	 * Every function match from the correlator (accepted or not) must agree with the names.
	 * Returns the destination names confirmed (repeated for overloads).
	 */
	private static List<String> checkPrecision(String session, String correlator) {
		JsonArray rows = all(session, Map.of("type", "function", "correlator", correlator));
		List<String> wrong = new ArrayList<>();
		List<String> names = new ArrayList<>();
		for (JsonElement e : rows) {
			JsonObject row = e.getAsJsonObject();
			String[] m = row.get("match").getAsString().split("->");
			if (m[1].equals(truth.get(m[0]))) {
				names.add(row.get("destination").getAsString());
			}
			else if (truth.containsKey(m[0]) || inverse.containsKey(m[1])) {
				wrong.add(row.toString());
			}
		}
		System.out.println(
			"xa " + correlator + ": " + rows.size() + " matches, " + names.size() + " confirmed, " +
				wrong.size() + " wrong");
		assertTrue(wrong.isEmpty(), correlator + " wrong matches: " + wrong);
		return names;
	}

	private static JsonArray all(String session, Map<String, Object> filter) {
		JsonArray out = new JsonArray();
		String cursor = "0";
		while (cursor != null) {
			Map<String, Object> args = new HashMap<>(filter);
			args.put("session", session);
			args.put("limit", 1000);
			args.put("cursor", cursor);
			JsonObject page = obj("vt_matches", args);
			out.addAll(page.getAsJsonArray("matches"));
			cursor =
				page.get("next_cursor").isJsonNull() ? null : page.get("next_cursor").getAsString();
		}
		return out;
	}

	/**
	 * Address pairs of functions with the same normalized name in both builds; overloads are
	 * paired by their architecture-neutral demangled signatures.
	 */
	private static Map<String, String> truth(Program a, Program b) {
		NameNormalizer n = NameNormalizer.get();
		Map<String, List<Function>> dst = byName(b, n);
		Map<String, String> out = new HashMap<>();
		byName(a, n).forEach((name, fs) -> {
			List<Function> other = dst.get(name);
			if (fs.size() == 1 && other != null && other.size() == 1) {
				out.put(Fmt.addr(fs.get(0).getEntryPoint()),
					Fmt.addr(other.get(0).getEntryPoint()));
			}
		});
		Map<String, String> bySig = new HashMap<>();
		List<Demangler> db = BangerMangledNameProgramCorrelatorFactory.demanglers(b);
		for (Symbol sb : b.getSymbolTable().getAllSymbols(false)) {
			if (sb.getName().startsWith("?") && sb.getName().contains("scale") &&
				b.getFunctionManager().getFunctionAt(sb.getAddress()) != null) {
				bySig.put(
					BangerMangledNameProgramCorrelatorFactory.crossArchKey(b, sb.getName(), db),
					Fmt.addr(sb.getAddress()));
			}
		}
		List<Demangler> da = BangerMangledNameProgramCorrelatorFactory.demanglers(a);
		for (Symbol sa : a.getSymbolTable().getAllSymbols(false)) {
			if (sa.getName().startsWith("?") && sa.getName().contains("scale") &&
				a.getFunctionManager().getFunctionAt(sa.getAddress()) != null) {
				String d = bySig.get(
					BangerMangledNameProgramCorrelatorFactory.crossArchKey(a, sa.getName(), da));
				if (d != null) {
					out.put(Fmt.addr(sa.getAddress()), d);
				}
			}
		}
		return out;
	}

	private static Map<String, List<Function>> byName(Program p, NameNormalizer n) {
		Map<String, List<Function>> m = new HashMap<>();
		for (Function f : p.getFunctionManager().getFunctions(true)) {
			if (!f.isThunk() && n.isEvidence(f.getSymbol())) {
				m.computeIfAbsent(n.normalize(f.getName(true)), k -> new ArrayList<>()).add(f);
			}
		}
		return m;
	}
}
