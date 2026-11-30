package banger.mcp.it;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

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
 * Symbols-first auto version tracking v1 -> v2 against ground truth taken from the debug-info
 * names: every function present in both builds under the same (normalized) name, overloads
 * paired by mangled name, plus the one known rename (pick_color -> choose_color). Precision
 * must be 100% and recall at least 95%. Subclasses pick the build flavor (PDB or DWARF).
 */
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
abstract class VtPipelineChecks {

	protected abstract GhidraFixture.Session session();

	protected abstract String prefix();

	private String v1() {
		return prefix() + "_v1.exe";
	}

	private String v2() {
		return prefix() + "_v2.exe";
	}

	private String sessionName() {
		return prefix() + "_session";
	}

	private JsonObject obj(String tool, Map<String, Object> args) {
		return session().json(tool, args).getAsJsonObject();
	}

	@Test
	@Order(1)
	void preflightPasses() {
		JsonObject r = obj("vt_preflight", Map.of("source", v1(), "destination", v2()));
		assertTrue(r.get("ok").getAsBoolean(), r.toString());
		assertEquals("symbolized", r.getAsJsonObject("destination").get("verdict").getAsString(),
			r.toString());
	}

	@Test
	@Order(2)
	void customCorrelatorsAreDiscoverable() {
		String list = obj("vt_list_correlators", Map.of()).toString();
		assertTrue(list.contains("BangerMCP: Exact Mangled Name Match"), list);
		assertTrue(list.contains("BangerMCP: Normalized Symbol Name Match"), list);
		assertTrue(list.contains("BangerMCP: VTable Slot Match"), list);
		assertTrue(list.contains("BangerMCP: String Reference Match"), list);
	}

	@Test
	@Order(3)
	void pipelineIsPreciseAndCompleteOnFunctions() {
		JsonObject job = obj("vt_run_pipeline", Map.of("source", v1(), "destination", v2(),
			"name", sessionName(), "wait_seconds", 60));
		if (!"done".equals(job.get("state").getAsString())) {
			job = obj("job_status",
				Map.of("job_id", job.get("job_id").getAsString(), "wait_seconds", 60));
		}
		assertEquals("done", job.get("state").getAsString(), job.toString());
		System.out.println(
			prefix() + " pipeline steps: " + job.getAsJsonObject("result").get("steps"));
		JsonObject bsim = null;
		for (JsonElement e : job.getAsJsonObject("result").getAsJsonArray("steps")) {
			if ("bsim_candidates".equals(e.getAsJsonObject().get("step").getAsString())) {
				bsim = e.getAsJsonObject();
			}
		}
		assertTrue(bsim != null && !bsim.has("error") && bsim.get("matches").getAsInt() > 0,
			"BSim step: " + bsim);

		Program a = session().context.programs().resolve(v1());
		Program b = session().context.programs().resolve(v2());
		Map<String, String> truth = truth(a, b);
		JsonArray accepted = acceptedFunctions(sessionName());
		assertPreciseAndComplete("pipeline", accepted, truth);
		assertEquals(fn(b, "fixture::choose_color"), truth.get(fn(a, "fixture::pick_color")));
		assertTrue(accepted.toString().contains("fixture::choose_color"), "rename found");
	}

	/** Every unique accepted function match of a session. */
	private JsonArray acceptedFunctions(String session) {
		JsonArray accepted = new JsonArray();
		String cursor = "0";
		while (cursor != null) {
			JsonObject page = obj("vt_matches", Map.of("session", session, "status", "accepted",
				"type", "function", "unique", true, "limit", 1000, "cursor", cursor));
			accepted.addAll(page.getAsJsonArray("matches"));
			cursor =
				page.get("next_cursor").isJsonNull() ? null : page.get("next_cursor").getAsString();
		}
		return accepted;
	}

	/**
	 * No accepted match contradicts {@code truth} (source address -> destination address), and
	 * at least 95% of the truth pairs were accepted.
	 */
	private void assertPreciseAndComplete(String label, JsonArray accepted,
			Map<String, String> truth) {
		Map<String, String> inverse = new HashMap<>();
		truth.forEach((k, v) -> inverse.put(v, k));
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
		System.out.println(prefix() + " " + label + ": truth=" + truth.size() + " accepted=" +
			accepted.size() + " correct=" + correct + " wrong=" + wrong.size() + " recall=" +
			recall);
		assertTrue(wrong.isEmpty(), "wrong matches accepted: " + wrong);
		assertTrue(recall >= 0.95, "recall " + recall + " (" + correct + "/" + truth.size() + ")");
	}

	@Test
	@Order(4)
	void diffReportFindsTheRealChanges() {
		JsonObject job = obj("vt_diff_report",
			Map.of("session", sessionName(), "format", "json", "wait_seconds", 60));
		if (!"done".equals(job.get("state").getAsString())) {
			job = obj("job_status",
				Map.of("job_id", job.get("job_id").getAsString(), "wait_seconds", 60));
		}
		assertEquals("done", job.get("state").getAsString(), job.toString());
		JsonObject r = job.getAsJsonObject("result");
		System.out.println(prefix() + " diff summary: " + r.getAsJsonObject("summary"));
		System.out.println(prefix() + " renamed sample: " +
			Fmt.clip(r.getAsJsonArray("renamed").toString(), 1500));

		Map<String, JsonObject> changed = new HashMap<>();
		r.getAsJsonArray("changed")
				.forEach(e -> changed.put(e.getAsJsonObject().get("destination").getAsString(),
					e.getAsJsonObject()));
		assertTrue(changed.containsKey("fixture::checksum"), changed.keySet().toString());
		assertTrue(changed.containsKey("fixture::parse_packet"), changed.keySet().toString());
		assertTrue(changed.containsKey("main"), changed.keySet().toString());
		assertTrue(changed.get("main").toString().contains("fixture::validate_packet"),
			changed.get("main").toString());
		assertTrue(changed.get("fixture::parse_packet")
				.get("strings_added")
				.toString()
				.contains("parse_packet: reserved version"));
		assertTrue(
			!changed.containsKey("fixture::choose_color") && !changed.containsKey("fixture::scale"),
			changed.keySet().toString());
		assertTrue(r.getAsJsonArray("only_in_destination")
				.toString()
				.contains("fixture::validate_packet"));
		assertTrue(r.getAsJsonArray("renamed").toString().contains("fixture::choose_color"));
	}

	@Test
	@Order(5)
	void qualityReportAuditsTheSession() {
		JsonObject job =
			obj("vt_quality_report", Map.of("session", sessionName(), "wait_seconds", 60));
		if (!"done".equals(job.get("state").getAsString())) {
			job = obj("job_status",
				Map.of("job_id", job.get("job_id").getAsString(), "wait_seconds", 60));
		}
		assertEquals("done", job.get("state").getAsString(), job.toString());
		JsonObject r = job.getAsJsonObject("result");
		System.out.println(prefix() + " quality: " + r.getAsJsonObject("evidence") + " " +
			r.get("recommendations"));
		// Sizes depend on the toolchain (static libc++ with zig: ~1000 functions; g++: ~40).
		assertTrue(r.getAsJsonObject("ground_truth").get("function_pairs").getAsInt() >= 10,
			r.toString());
		JsonObject bytes = r.getAsJsonObject("evidence").getAsJsonObject("exact_bytes");
		assertTrue(bytes.get("correct").getAsInt() > 0, bytes.toString());
		assertEquals(0,
			r.getAsJsonObject("session_audit")
					.get("accepted_functions_contradicting_names")
					.getAsInt(),
			r.getAsJsonObject("session_audit").toString());
	}

	@Test
	@Order(6)
	void unmatchedSuggestionsAndManualMatches() {
		// The new function has no counterpart.
		JsonObject dst = obj("vt_unmatched",
			Map.of("session", sessionName(), "side", "destination", "limit", 500));
		assertTrue(dst.toString().contains("fixture::validate_packet"), dst.toString());

		// Undo the rename match: the suggestions must find it again, from the bytes correlator's proposal.
		String rename = renameMatch();
		obj("vt_set_status",
			Map.of("session", sessionName(), "action", "clear", "matches", List.of(rename)));
		JsonObject again = obj("vt_unmatched",
			Map.of("session", sessionName(), "side", "destination", "limit", 500));
		JsonObject row = rowFor(again.getAsJsonArray("unmatched"), "fixture::choose_color");
		JsonObject best = row.getAsJsonArray("candidates").get(0).getAsJsonObject();
		assertEquals("fixture::pick_color", best.get("name").getAsString(), row.toString());
		assertTrue(best.get("reasons").toString().contains("Exact Function Bytes Match"),
			best.toString());
		// BSim, run by the pipeline, independently proposes the same pair.
		assertTrue(best.get("reasons").toString().contains("BSim Function Matching"),
			best.toString());
		assertEquals(1, obj("vt_set_status", Map.of("session", sessionName(), "action", "accept",
			"matches",
			List.of(best.get("address").getAsString() + "->" + row.get("address").getAsString())))
					.get("accepted")
					.getAsInt());

		// Paging on (cursor) keeps the list as computed and marks what was matched meanwhile;
		// a new listing (no cursor) is computed afresh.
		JsonObject paged = obj("vt_unmatched", Map.of("session", sessionName(), "side",
			"destination", "limit", 500, "cursor", "0"));
		assertTrue(paged.has("changed_since"), paged.toString());
		assertEquals(best.get("address").getAsString(),
			rowFor(paged.getAsJsonArray("unmatched"), "fixture::choose_color").get("now_matched_to")
					.getAsString());
		JsonObject fresh = obj("vt_unmatched",
			Map.of("session", sessionName(), "side", "destination", "limit", 500));
		assertFalse(fresh.toString().contains("\"fixture::choose_color\""), fresh.toString());
		JsonObject withCandidates = obj("vt_unmatched", Map.of("session", sessionName(), "side",
			"destination", "limit", 500, "with_candidates", true));
		for (JsonElement e : withCandidates.getAsJsonArray("unmatched")) {
			assertFalse(e.getAsJsonObject().getAsJsonArray("candidates").isEmpty(), e.toString());
		}
		assertTrue(withCandidates.get("total").getAsInt() <= fresh.get("total").getAsInt());

		// A list computed in the background, not fetched yet: the manual match below changes
		// the session before it is fetched.
		Map<String, Object> unseen = Map.of("session", sessionName(), "side", "source",
			"candidates", 2, "limit", 500, "wait_seconds", 0);
		JsonObject started = obj("vt_unmatched", unseen);
		assumeTrue(started.has("job_id"), "computed before the call returned: " + started);
		obj("job_status",
			Map.of("job_id", started.get("job_id").getAsString(), "wait_seconds", 60));

		// An id nobody proposed becomes a manual match.
		Program a = session().context.programs().resolve(v1());
		Program b = session().context.programs().resolve(v2());
		// (main is already matched, so accepting is blocked, but the manual match is created.)
		String manual = fn(a, "main") + "->" + fn(b, "fixture::validate_packet");
		obj("vt_set_status",
			Map.of("session", sessionName(), "action", "accept", "matches", List.of(manual)));
		assertTrue(
			obj("vt_matches", Map.of("session", sessionName(), "correlator", "Manual")).get("total")
					.getAsInt() >= 1);

		// Its first fetch returns it, marked as older than the session, instead of throwing the
		// computation away; the next listing is computed afresh.
		JsonObject first = obj("vt_unmatched", unseen);
		assertTrue(first.has("unmatched") && first.has("changed_since"), first.toString());
		Map<String, Object> waiting = new HashMap<>(unseen);
		waiting.put("wait_seconds", 25);
		JsonObject next = obj("vt_unmatched", waiting);
		assertTrue(next.has("unmatched") && !next.has("changed_since"), next.toString());
	}

	/** The code-independent correlators, alone on a fresh session: never wrong, and they find something. */
	@Test
	@Order(7)
	void vtableAndStringCorrelatorsArePrecise() {
		Program a = session().context.programs().resolve(v1());
		Program b = session().context.programs().resolve(v2());
		Map<String, String> truth = truth(a, b);
		Map<String, String> inverse = new HashMap<>();
		truth.forEach((k, v) -> inverse.put(v, k));
		String name = prefix() + "_structural";
		obj("vt_create_session", Map.of("source", v1(), "destination", v2(), "name", name));
		for (String correlator : List.of("VTable Slot Match", "String Reference Match")) {
			JsonObject job = obj("vt_run_correlator",
				Map.of("session", name, "correlator", correlator, "wait_seconds", 60));
			assertEquals("done", job.get("state").getAsString(), job.toString());
			JsonArray rows = obj("vt_matches",
				Map.of("session", name, "correlator", correlator, "type", "function",
					"limit", 1000)).getAsJsonArray("matches");
			int correct = 0;
			List<String> wrong = new ArrayList<>();
			for (JsonElement e : rows) {
				String[] m = e.getAsJsonObject().get("match").getAsString().split("->");
				if (m[1].equals(truth.get(m[0]))) {
					correct++;
				}
				else if (truth.containsKey(m[0]) || inverse.containsKey(m[1])) {
					wrong.add(e.toString());
				}
			}
			System.out.println(prefix() + " " + correlator + ": " + rows.size() + " matches, " +
				correct + " confirmed");
			assertTrue(wrong.isEmpty(), correlator + " wrong: " + wrong);
			assertTrue(correct > 0, correlator + " found nothing: " + rows);
		}
		String vt = obj("vt_matches",
			Map.of("session", name, "correlator", "VTable Slot Match", "type", "function",
				"limit", 1000)).toString();
		assertTrue(vt.contains("fixture::Circle::area") && vt.contains("fixture::Rectangle::kind"),
			vt);
	}

	private String renameMatch() {
		JsonArray rows = obj("vt_matches",
			Map.of("session", sessionName(), "query", "choose_color", "status", "accepted",
				"type", "function")).getAsJsonArray("matches");
		return rows.get(0).getAsJsonObject().get("match").getAsString();
	}

	/**
	 * Backwards: the newer build is the source, e.g. to carry names into an older build. The
	 * same pairs must come out, the other way round, and the report must not call the source
	 * the old build.
	 */
	@Test
	@Order(8)
	void pipelineRunsBackwardsFromTheNewerBuild() {
		String name = prefix() + "_backwards";
		JsonObject job = obj("vt_run_pipeline", Map.of("source", v2(), "destination", v1(),
			"name", name, "wait_seconds", 60));
		if (!"done".equals(job.get("state").getAsString())) {
			job = obj("job_status",
				Map.of("job_id", job.get("job_id").getAsString(), "wait_seconds", 60));
		}
		assertEquals("done", job.get("state").getAsString(), job.toString());

		Program a = session().context.programs().resolve(v1());
		Program b = session().context.programs().resolve(v2());
		Map<String, String> truth = new HashMap<>();
		truth(a, b).forEach((older, newer) -> truth.put(newer, older));
		JsonArray accepted = acceptedFunctions(name);
		assertPreciseAndComplete("backwards pipeline", accepted, truth);
		String rename = fn(b, "fixture::choose_color") + "->" + fn(a, "fixture::pick_color");
		assertTrue(accepted.toString().contains(rename), "rename found backwards: " + rename);

		// validate_packet exists only in v2, which is the source here.
		String md = session().call("vt_diff_report", Map.of("session", name, "wait_seconds", 60));
		String heading = "## Only in the source (/" + v2() + ")";
		int at = md.indexOf(heading);
		assertTrue(at >= 0, "no '" + heading + "' in:\n" + md);
		int end = md.indexOf("\n## ", at + heading.length());
		String section = md.substring(at, end < 0 ? md.length() : end);
		assertTrue(section.contains("fixture::validate_packet"), section);
		assertTrue(!md.contains("new build") && !md.contains("old build"), md);
	}

	private static JsonObject rowFor(JsonArray rows, String name) {
		for (JsonElement e : rows) {
			if (name.equals(e.getAsJsonObject().get("name").getAsString())) {
				return e.getAsJsonObject();
			}
		}
		throw new AssertionError(name + " not unmatched: " + rows);
	}

	/** Address pairs of functions with the same normalized name in both builds. */
	private static Map<String, String> truth(Program a, Program b) {
		NameNormalizer n = NameNormalizer.get();
		Map<String, List<Function>> dst = byName(b, n);
		Map<String, String> truth = new HashMap<>();
		byName(a, n).forEach((name, fs) -> {
			List<Function> other = dst.get(name);
			if (fs.size() == 1 && other != null && other.size() == 1) {
				truth.put(Fmt.addr(fs.get(0).getEntryPoint()),
					Fmt.addr(other.get(0).getEntryPoint()));
			}
		});
		// Overloads share a demangled name; pair them by their mangled names.
		for (Symbol sa : a.getSymbolTable().getAllSymbols(false)) {
			if (NameNormalizer.isMangled(sa.getName()) && sa.getName().contains("scale") &&
				a.getFunctionManager().getFunctionAt(sa.getAddress()) != null) {
				for (Symbol sb : b.getSymbolTable().getSymbols(sa.getName())) {
					truth.put(Fmt.addr(sa.getAddress()), Fmt.addr(sb.getAddress()));
				}
			}
		}
		truth.put(fn(a, "fixture::pick_color"), fn(b, "fixture::choose_color"));
		return truth;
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

	static String fn(Program p, String qualified) {
		for (Function f : p.getFunctionManager().getFunctions(true)) {
			if (f.getName(true).equals(qualified)) {
				return Fmt.addr(f.getEntryPoint());
			}
		}
		throw new AssertionError(qualified + " not in " + p.getName());
	}
}
