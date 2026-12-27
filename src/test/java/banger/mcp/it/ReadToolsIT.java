package banger.mcp.it;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import banger.mcp.server.ToolResult;
import banger.mcp.tools.CoreTools;

/** The M1 read tools against a real PDB-symbolized MSVC build. */
class ReadToolsIT {

	private static GhidraFixture g;

	@BeforeAll
	static void setUp() throws Exception {
		assumeTrue(GhidraFixture.fixtureAvailable(),
			"fixture not built: run test-fixtures/symbols/build-msvc.bat");
		g = GhidraFixture.get();
	}

	private static JsonObject obj(String tool, Map<String, Object> args) {
		return g.json(tool, args).getAsJsonObject();
	}

	/** 1-based line of the first line in fixture.cpp containing {@code text}. */
	private static int lineOf(String text) {
		try {
			List<String> lines = java.nio.file.Files.readAllLines(
				GhidraFixture.fixtureExe().toPath().resolveSibling("fixture.cpp"));
			for (int i = 0; i < lines.size(); i++) {
				if (lines.get(i).contains(text)) {
					return i + 1;
				}
			}
		}
		catch (java.io.IOException e) {
			throw new AssertionError(e);
		}
		throw new AssertionError("not in fixture.cpp: " + text);
	}

	private static List<String> names(JsonArray rows) {
		List<String> out = new ArrayList<>();
		for (JsonElement e : rows) {
			out.add(e.getAsJsonObject().get("name").getAsString());
		}
		return out;
	}

	@Test
	void listProgramsShowsTheFixture() {
		// The test project is shared with other test classes, so look the row up.
		JsonObject r = obj("list_programs", Map.of("query", "/fixture.exe", "mode", "exact"));
		JsonObject row = r.getAsJsonArray("programs").get(0).getAsJsonObject();
		assertEquals("/fixture.exe", row.get("path").getAsString());
		assertTrue(row.get("open").getAsBoolean());
	}

	@Test
	void programInfoReportsPdb() {
		JsonObject r = obj("program_info", Map.of("program", "fixture.exe"));
		assertTrue(r.get("pdb_loaded").getAsBoolean());
		assertEquals("0x140000000", r.get("image_base").getAsString());
		assertTrue(r.get("functions").getAsInt() > 50);
		assertEquals("symbolized", r.get("verdict").getAsString(), r.toString());
		Map<String, Object> full = CoreTools.coverage(g.read().program);
		assertEquals(full.get("named_ratio"), r.get("named_ratio").getAsDouble());
	}

	@Test
	void symbolCoverageSaysSymbolized() {
		Map<String, Object> r = CoreTools.coverage(g.read().program);
		assertEquals("symbolized", r.get("verdict"), r.toString());
		assertTrue((Integer) r.get("with_source_lines") > 0, r.toString());
	}

	@Test
	void listFunctionsFiltersByNamespace() {
		JsonObject r =
			obj("list_functions", Map.of("namespace", "fixture::Circle", "sort", "name"));
		List<String> fns = names(r.getAsJsonArray("functions"));
		assertTrue(fns.contains("fixture::Circle::area"), fns.toString());
		assertTrue(fns.contains("fixture::Circle::kind"), fns.toString());
		assertTrue(fns.stream().allMatch(n -> n.startsWith("fixture::Circle::")), fns.toString());
	}

	@Test
	void pagingWalksAllFunctions() {
		JsonObject first = obj("list_functions", Map.of("limit", 10));
		int total = first.get("total").getAsInt();
		int seen = first.getAsJsonArray("functions").size();
		String cursor = first.get("next_cursor").getAsString();
		while (cursor != null) {
			JsonObject page = obj("list_functions", Map.of("limit", 50, "cursor", cursor));
			seen += page.getAsJsonArray("functions").size();
			cursor =
				page.get("next_cursor").isJsonNull() ? null : page.get("next_cursor").getAsString();
		}
		assertEquals(total, seen);
	}

	@Test
	void searchSymbolsFindsOverloadsAndMangledNames() {
		JsonObject r = obj("search_symbols", Map.of("query", "scale"));
		List<String> found = names(r.getAsJsonArray("symbols"));
		assertEquals(2, found.stream().filter("fixture::scale"::equals).count(), found.toString());
		assertTrue(found.contains("?scale@fixture@@YAHH@Z"), found.toString());
	}

	@Test
	void ambiguousOverloadExplainsTheChoices() {
		ToolResult r = g.callRaw("get_function", Map.of("target", "fixture::scale"));
		assertTrue(r.isError());
		assertTrue(r.text().contains("ambiguous") && r.text().contains("0x"), r.text());
	}

	@Test
	void mangledNameResolvesToTheOverload() {
		JsonObject r = obj("get_function", Map.of("target", "?scale@fixture@@YANN@Z"));
		assertEquals("fixture::scale", r.get("name").getAsString());
		assertTrue(r.get("signature").getAsString().contains("double"), r.toString());
	}

	@Test
	void getFunctionHasSignatureCallersAndSource() {
		JsonObject r = obj("get_function", Map.of("target", "fixture::parse_packet"));
		assertEquals(3, r.getAsJsonArray("parameters").size());
		assertEquals("imported", r.get("signature_source").getAsString());
		int line = lineOf("NOINLINE bool parse_packet");
		assertTrue(r.get("source_location").getAsString().endsWith("fixture.cpp:" + line),
			r.toString());
		assertTrue(
			names(r.getAsJsonObject("callers").getAsJsonArray("functions")).contains("main"));
	}

	@Test
	void addressTargetsWork() {
		String addr =
			obj("get_function", Map.of("target", "fixture::checksum")).get("address").getAsString();
		JsonObject byAddr = obj("get_function", Map.of("target", addr));
		assertEquals("fixture::checksum", byAddr.get("name").getAsString());
		String noPrefix = addr.substring(2);
		assertEquals("fixture::checksum",
			obj("get_function", Map.of("target", noPrefix)).get("name").getAsString());
	}

	@Test
	void decompileShowsStructFieldsAndPages() {
		String all = g.call("decompile", Map.of("target", "fixture::parse_packet"));
		assertTrue(all.contains("0x42414e47"), all);
		assertTrue(all.contains("->payload_length"), all);
		String page =
			g.call("decompile", Map.of("target", "fixture::parse_packet", "max_lines", 10));
		assertTrue(page.contains("next_cursor: 10"), page);
		String withAddr =
			g.call("decompile", Map.of("target", "fixture::parse_packet", "with_addresses", true));
		assertTrue(withAddr.contains("0x1400010d0") ||
			withAddr.matches("(?s).*0x14000[0-9a-f]{4}\\s+\\|.*"), withAddr);
	}

	@Test
	void decompileSeveralTargetsInOneCall() {
		String text = g.call("decompile", Map.of("targets",
			List.of("fixture::parse_packet", "fixture::checksum", "no_such_function"),
			"max_lines", 3));
		int pp = text.indexOf("// fixture::parse_packet @ ");
		int cs = text.indexOf("// fixture::checksum @ ");
		assertTrue(pp >= 0 && cs > pp, "both functions, in the order asked: " + text);
		assertTrue(text.contains("(lines 1-3 of "), text);
		assertTrue(text.contains("// no_such_function: "),
			"unknown target reported inline: " + text);
		assertFalse(text.contains("next_cursor"), text);

		ToolResult withCursor = g.callRaw("decompile",
			Map.of("targets", List.of("fixture::checksum"), "cursor", "3"));
		assertTrue(withCursor.isError(), withCursor.text());
		ToolResult tooMany = g.callRaw("decompile",
			Map.of("targets", java.util.Collections.nCopies(51, "fixture::checksum")));
		assertTrue(tooMany.isError() && tooMany.text().contains("At most 50"), tooMany.text());
	}

	@Test
	void getFunctionSeveralTargetsBrief() {
		JsonObject r = obj("get_function", Map.of("targets",
			List.of("fixture::parse_packet", "fixture::checksum", "no_such_function"), "brief",
			true, "max_related", 1));
		JsonArray fs = r.getAsJsonArray("functions");
		assertEquals(2, fs.size(), r.toString());
		JsonObject pp = fs.get(0).getAsJsonObject();
		assertEquals("fixture::parse_packet", pp.get("target").getAsString());
		assertEquals("fixture::parse_packet", pp.get("name").getAsString());
		assertFalse(pp.has("locals") || pp.has("parameters"), "brief: " + pp);
		assertTrue(pp.getAsJsonObject("callers").getAsJsonArray("functions").size() <= 1,
			pp.toString());
		assertEquals("no_such_function",
			r.getAsJsonArray("errors").get(0).getAsJsonObject().get("target").getAsString());
	}

	@Test
	void disassembleListsTheFunction() {
		String text =
			g.call("disassemble", Map.of("target", "fixture::checksum", "include_bytes", true));
		assertTrue(text.contains("fixture::checksum:"), text);
		assertTrue(text.contains("RET"), text);
	}

	@Test
	void xrefsToGlobalAndFromFunction() {
		JsonObject to = obj("xrefs", Map.of("target", "fixture::g_counter"));
		List<String> from = new ArrayList<>();
		to.getAsJsonArray("references")
				.forEach(e -> from.add(e.getAsJsonObject().get("from_function").getAsString()));
		assertTrue(from.contains("fixture::parse_packet"), from.toString());

		JsonObject out =
			obj("xrefs", Map.of("target", "fixture::parse_packet", "direction", "from"));
		String s = out.toString();
		assertTrue(s.contains("strncpy") && s.contains("fixture::g_counter"), s);
	}

	@Test
	void searchSymbolsListsClasses() {
		JsonObject r = obj("search_symbols", Map.of("query", "fixture", "types", "class"));
		List<String> classes = names(r.getAsJsonArray("symbols"));
		assertTrue(
			classes.containsAll(List.of("fixture::Circle", "fixture::Rectangle", "fixture::Shape")),
			classes.toString());
	}

	@Test
	void getTypeShowsOneTypeAndListsPartialMatches() {
		String def = g.call("get_type", Map.of("name", "Packet"));
		assertTrue(def.contains("struct Packet"), def);
		assertTrue(def.contains("/* 0x0018 */ int payload_length"), def);

		JsonObject r = obj("get_type", Map.of("name", "packe"));
		JsonArray types = r.getAsJsonArray("types");
		assertTrue(types.size() > 1, r.toString());
		boolean listed = false;
		for (JsonElement e : types) {
			String path = e.getAsJsonObject().get("path").getAsString();
			assertFalse(path.contains("*"), "pointers only repeat their type: " + path);
			listed |= path.endsWith("/Packet");
		}
		assertTrue(listed, r.toString());

		ToolResult none = g.callRaw("get_type", Map.of("name", "NoSuchTypeAnywhere"));
		assertTrue(none.isError() && none.text().contains("NoSuchTypeAnywhere"), none.text());
	}

	@Test
	void stringsWithReferencingFunctions() {
		JsonObject r = obj("search_strings", Map.of("query", "bad magic"));
		JsonObject s = r.getAsJsonArray("strings").get(0).getAsJsonObject();
		assertEquals("parse_packet: bad magic", s.get("value").getAsString());
		assertEquals("fixture::parse_packet",
			s.getAsJsonArray("referenced_by").get(0).getAsString());
	}

	@Test
	void concurrentDecompilesShareThePool() throws Exception {
		JsonArray fns = obj("list_functions", Map.of("namespace", "fixture", "limit", 1000))
				.getAsJsonArray("functions");
		List<String> targets = new ArrayList<>();
		fns.forEach(e -> targets.add(e.getAsJsonObject().get("address").getAsString()));
		var pool = java.util.concurrent.Executors.newFixedThreadPool(8);
		try {
			List<java.util.concurrent.Future<ToolResult>> results = new ArrayList<>();
			for (int round = 0; round < 3; round++) {
				for (String t : targets) {
					results.add(pool.submit(() -> g.callRaw("decompile", Map.of("target", t))));
				}
			}
			for (var f : results) {
				ToolResult r = f.get(120, java.util.concurrent.TimeUnit.SECONDS);
				assertFalse(r.isError(), r.text());
			}
		}
		finally {
			pool.shutdownNow();
		}
	}

	@Test
	void unknownTargetIsAHelpfulError() {
		ToolResult r = g.callRaw("decompile", Map.of("target", "no_such_function"));
		assertTrue(r.isError());
		assertTrue(r.text().contains("search_symbols"), r.text());
	}
}
