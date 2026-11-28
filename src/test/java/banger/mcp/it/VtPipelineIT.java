package banger.mcp.it;

import static org.junit.jupiter.api.Assertions.assertEquals;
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

/**
 * Symbols-first auto version tracking v1 -> v2 against ground truth taken from the PDB names:
 * every function present in both builds under the same (normalized) name, plus the one known
 * rename (pick_color -> choose_color). Precision must be 100%, recall at least 95%.
 */
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class VtPipelineIT {

	private static GhidraFixture.Session s;

	@BeforeAll
	static void setUp() throws Exception {
		assumeTrue(GhidraFixture.fixtureAvailable(), "fixture not built");
		s = GhidraFixture.get().pair("ap");
	}

	private static JsonObject obj(String tool, Map<String, Object> args) {
		return s.json(tool, args).getAsJsonObject();
	}

	@Test
	@Order(1)
	void preflightPasses() {
		JsonObject r = obj("vt_preflight", Map.of("source", "ap_v1.exe", "destination", "ap_v2.exe"));
		assertTrue(r.get("ok").getAsBoolean(), r.toString());
		assertEquals("symbolized", r.getAsJsonObject("destination").get("verdict").getAsString());
	}

	@Test
	@Order(2)
	void customCorrelatorsAreDiscoverable() {
		String list = obj("vt_list_correlators", Map.of()).toString();
		assertTrue(list.contains("BangerMCP: Exact Mangled Name Match"), list);
		assertTrue(list.contains("BangerMCP: Normalized Symbol Name Match"), list);
	}

	@Test
	@Order(3)
	void pipelineIsPreciseAndCompleteOnFunctions() {
		JsonObject job = obj("vt_run_pipeline", Map.of("source", "ap_v1.exe", "destination", "ap_v2.exe",
			"name", "ap_session", "wait_seconds", 60));
		assertEquals("done", job.get("state").getAsString(), job.toString());
		JsonObject result = job.getAsJsonObject("result");
		assertTrue(result.getAsJsonArray("steps").size() >= 8, result.toString());

		Program v1 = s.context.programs().resolve("ap_v1.exe");
		Program v2 = s.context.programs().resolve("ap_v2.exe");
		Map<String, String> truth = truth(v1, v2);
		Map<String, String> inverse = new HashMap<>();
		truth.forEach((k, v) -> inverse.put(v, k));

		JsonArray accepted = obj("vt_matches", Map.of("session", "ap_session", "status", "accepted",
			"type", "function", "unique", true, "limit", 1000)).getAsJsonArray("matches");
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
		System.out.println("pipeline: truth=" + truth.size() + " accepted=" + accepted.size() + " correct=" + correct +
			" wrong=" + wrong.size() + " recall=" + recall);
		assertTrue(wrong.isEmpty(), "wrong matches accepted: " + wrong);
		assertTrue(recall >= 0.95, "recall " + recall + " (" + correct + "/" + truth.size() + ")");
		// The renamed function must be among them, found by its bytes.
		assertEquals(fn(v2, "fixture::choose_color"), truth.get(fn(v1, "fixture::pick_color")));
		assertTrue(accepted.toString().contains("fixture::choose_color"));
	}

	@Test
	@Order(4)
	void diffReportFindsTheRealChanges() {
		JsonObject job = obj("vt_diff_report", Map.of("session", "ap_session", "format", "json", "wait_seconds", 60));
		assertEquals("done", job.get("state").getAsString(), job.toString());
		JsonObject r = job.getAsJsonObject("result");
		JsonObject summary = r.getAsJsonObject("summary");
		System.out.println("diff summary: " + summary);
		assertTrue(summary.get("identical").getAsInt() + summary.get("relocated_only").getAsInt() > 40, summary.toString());

		Map<String, JsonObject> changed = new HashMap<>();
		r.getAsJsonArray("changed").forEach(e -> changed.put(e.getAsJsonObject().get("destination").getAsString(), e.getAsJsonObject()));
		assertTrue(changed.containsKey("fixture::checksum"), changed.keySet().toString());
		assertTrue(changed.containsKey("fixture::parse_packet"), changed.keySet().toString());
		assertTrue(changed.containsKey("main"), changed.keySet().toString());
		assertTrue(changed.get("main").get("calls_added").toString().contains("fixture::validate_packet"), changed.get("main").toString());
		assertTrue(changed.get("fixture::parse_packet").get("strings_added").toString().contains("parse_packet: reserved version"));
		// A thunk (import stub) that only moved is not a call change.
		assertTrue(!changed.get("fixture::parse_packet").has("calls_added"), changed.get("fixture::parse_packet").toString());
		// Unchanged code must not be reported as changed.
		assertTrue(!changed.containsKey("fixture::choose_color") && !changed.containsKey("fixture::scale"), changed.keySet().toString());

		assertTrue(r.getAsJsonArray("only_in_destination").toString().contains("fixture::validate_packet"));
		assertTrue(r.getAsJsonArray("renamed").toString().contains("fixture::choose_color"));
	}

	@Test
	@Order(5)
	void diffReportAsMarkdown() {
		String md = s.call("vt_diff_report", Map.of("session", "ap_session", "wait_seconds", 60));
		assertTrue(md.startsWith("# Patch diff"), md);
		assertTrue(md.contains("fixture::validate_packet") && md.contains("## Changed functions"), md);
	}

	/** Address pairs (as "0x..") of functions with the same normalized name in both builds. */
	private static Map<String, String> truth(Program a, Program b) {
		NameNormalizer n = NameNormalizer.get();
		Map<String, List<Function>> byName = new HashMap<>();
		for (Function f : b.getFunctionManager().getFunctions(true)) {
			if (!f.isThunk() && n.isEvidence(f.getSymbol())) {
				byName.computeIfAbsent(n.normalize(f.getName(true)), k -> new ArrayList<>()).add(f);
			}
		}
		Map<String, List<Function>> srcByName = new HashMap<>();
		for (Function f : a.getFunctionManager().getFunctions(true)) {
			if (!f.isThunk() && n.isEvidence(f.getSymbol())) {
				srcByName.computeIfAbsent(n.normalize(f.getName(true)), k -> new ArrayList<>()).add(f);
			}
		}
		Map<String, String> truth = new HashMap<>();
		srcByName.forEach((name, fs) -> {
			List<Function> other = byName.get(name);
			if (fs.size() == 1 && other != null && other.size() == 1) {
				truth.put(Fmt.addr(fs.get(0).getEntryPoint()), Fmt.addr(other.get(0).getEntryPoint()));
			}
		});
		// Overloads share a demangled name; pair them by their mangled names.
		pairOverloads(a, b, "fixture::scale", truth);
		truth.put(fn(a, "fixture::pick_color"), fn(b, "fixture::choose_color"));
		return truth;
	}

	private static void pairOverloads(Program a, Program b, String name, Map<String, String> truth) {
		for (ghidra.program.model.symbol.Symbol sa : a.getSymbolTable().getAllSymbols(false)) {
			if (sa.getName().startsWith("?scale@fixture@@")) {
				for (ghidra.program.model.symbol.Symbol sb : b.getSymbolTable().getSymbols(sa.getName())) {
					truth.put(Fmt.addr(sa.getAddress()), Fmt.addr(sb.getAddress()));
				}
			}
		}
	}

	private static String fn(Program p, String qualified) {
		for (Function f : p.getFunctionManager().getFunctions(true)) {
			if (f.getName(true).equals(qualified)) {
				return Fmt.addr(f.getEntryPoint());
			}
		}
		throw new AssertionError(qualified + " not in " + p.getName());
	}
}
