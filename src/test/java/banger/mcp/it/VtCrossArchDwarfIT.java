package banger.mcp.it;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import banger.mcp.ghidra.Fmt;
import banger.mcp.vt.NameNormalizer;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Symbol;

/**
 * Version tracking from the x86-64 ELF + DWARF build of the fixture to its 32-bit i386 build:
 * Itanium vtables, DWARF types and GCC/Clang names across architectures. Ground truth comes
 * from the DWARF names; Itanium mangled names are the same on both architectures, so they
 * pair the overloads.
 */
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class VtCrossArchDwarfIT {

	private static final String X64 = "xd_v1.exe";
	private static final String X86 = "xd_v2.exe";
	private static GhidraFixture.Session s;
	private static Map<String, String> truth;
	private static Map<String, String> inverse;

	@BeforeAll
	static void setUp() throws Exception {
		assumeTrue(GhidraFixture.Flavor.DWARF_CROSS.available(),
			"i386 DWARF fixture not built (build-dwarf.sh)");
		s = GhidraFixture.get().pair("xd", GhidraFixture.Flavor.DWARF_CROSS);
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
		assertEquals(4, r.getAsJsonObject("destination").get("pointer_size").getAsInt());
	}

	@Test
	@Order(2)
	void vtableAndStringCorrelatorsAlone() {
		obj("vt_create_session",
			Map.of("source", X64, "destination", X86, "name", "xd_structural"));
		for (String correlator : List.of("VTable Slot Match", "String Reference Match")) {
			finished(obj("vt_run_correlator",
				Map.of("session", "xd_structural", "correlator", correlator,
					"wait_seconds", 60)));
		}
		List<String> vt = checkPrecision("xd_structural", "VTable Slot Match");
		for (String m : List.of("fixture::Rectangle::area", "fixture::Rectangle::kind",
			"fixture::Circle::area",
			"fixture::Circle::kind")) {
			assertTrue(vt.contains(m), m + " not matched by vtable slots: " + vt);
		}
		List<String> str = checkPrecision("xd_structural", "String Reference Match");
		for (String m : List.of("fixture::parse_packet", "fixture::sum_nodes")) {
			assertTrue(str.contains(m), m + " not matched by strings: " + str);
		}
	}

	@Test
	@Order(3)
	void crossArchPipelineIsPreciseAndComplete() {
		JsonObject r = finished(obj("vt_run_pipeline", Map.of("source", X64, "destination", X86,
			"name", "xd_session", "bsim", false, "wait_seconds", 60)));
		System.out.println("xd pipeline steps: " + r.get("steps"));
		assertEquals("cross_arch", r.get("profile").getAsString());
		JsonArray accepted =
			all("xd_session", Map.of("status", "accepted", "type", "function", "unique", true));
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
			"xd pipeline: truth=" + truth.size() + " accepted=" + accepted.size() + " correct=" +
				correct + " wrong=" + wrong.size() + " recall=" + recall);
		assertTrue(wrong.isEmpty(), "wrong matches accepted: " + Fmt.clip(wrong.toString(), 3000));
		assertTrue(recall >= 0.95, "recall " + recall + " (" + correct + "/" + truth.size() + ")");
	}

	@Test
	@Order(4)
	void diffReportAndTypePorting() {
		JsonObject r =
			finished(obj("vt_diff_report", Map.of("session", "xd_session", "format", "json",
				"wait_seconds", 60)));
		JsonObject summary = r.getAsJsonObject("summary");
		System.out.println("xd diff summary: " + summary);
		assertTrue(r.get("cross_architecture").getAsBoolean());
		assertTrue(summary.get("consistent").getAsInt() > 0, summary.toString());
		String changed = r.getAsJsonArray("changed").toString();
		r.getAsJsonArray("changed").forEach(e -> {
			if (e.toString().contains("fixture::")) {
				System.out.println("xd changed: " + e);
			}
		});
		for (String f : List.of("fixture::checksum", "fixture::parse_packet",
			"fixture::sum_nodes")) {
			assertFalse(changed.contains("\"" + f + "\""),
				f + " reported as changed: " + Fmt.clip(changed, 3000));
		}

		// DWARF structures: re-laid out for 32-bit like PDB ones.
		JsonObject node = obj("vt_port_types",
			Map.of("session", "xd_session", "types", List.of("/DWARF/fixture.cpp/fixture/Node"),
				"overwrite", true, "dry_run", true));
		System.out.println("xd port Node: " + node);
		JsonObject n = node.getAsJsonArray("composites").get(0).getAsJsonObject();
		assertEquals("16 -> 8", n.get("size").getAsString(), node.toString());
		assertTrue(n.get("fields_moved").toString().contains("value 0x8 -> 0x4"), node.toString());
	}

	/** Every function match from the correlator must agree with the names; returns those confirmed. */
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
			"xd " + correlator + ": " + rows.size() + " matches, " + names.size() + " confirmed, " +
				wrong.size() + " wrong");
		assertTrue(wrong.isEmpty(),
			correlator + " wrong matches: " + Fmt.clip(wrong.toString(), 3000));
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

	/** Same normalized name in both builds; overloads paired by their (architecture-neutral) mangled names. */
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
		for (Symbol sa : a.getSymbolTable().getAllSymbols(false)) {
			if (sa.getName().startsWith("_ZN7fixture5scale") &&
				a.getFunctionManager().getFunctionAt(sa.getAddress()) != null) {
				for (Symbol sb : b.getSymbolTable().getSymbols(sa.getName())) {
					out.put(Fmt.addr(sa.getAddress()), Fmt.addr(sb.getAddress()));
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
