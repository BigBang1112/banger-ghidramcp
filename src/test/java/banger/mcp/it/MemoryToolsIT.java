package banger.mcp.it;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.util.Map;

import org.junit.jupiter.api.Test;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import banger.mcp.server.ToolResult;

/** read_memory and search_memory on both fixture flavors. */
class MemoryToolsIT {

	private static final String BANNER = "BangerGhidraMCP fixture banner";

	private static GhidraFixture.Session session(GhidraFixture.Flavor flavor) throws Exception {
		assumeTrue(flavor.available(), flavor + " fixture not built: see test-fixtures/symbols");
		return GhidraFixture.get().single("memory_" + flavor.name().toLowerCase(), flavor);
	}

	private static JsonObject obj(GhidraFixture.Session s, String tool, Map<String, Object> args) {
		return s.json(tool, args).getAsJsonObject();
	}

	// -------------------------------------------------------------------------------------------

	@Test
	void msvcTextSearchAndHexRead() throws Exception {
		textSearchAndHexRead(session(GhidraFixture.Flavor.MSVC));
	}

	@Test
	void dwarfTextSearchAndHexRead() throws Exception {
		textSearchAndHexRead(session(GhidraFixture.Flavor.DWARF));
	}

	private static void textSearchAndHexRead(GhidraFixture.Session s) {
		JsonObject r = obj(s, "search_memory", Map.of("text", BANNER));
		System.out.println("search text: " + r);
		JsonArray hits = r.getAsJsonArray("matches");
		assertEquals(1, hits.size(), r.toString());
		JsonObject hit = hits.get(0).getAsJsonObject();
		assertTrue(hit.get("data").getAsString().contains(BANNER), hit.toString());

		String dump = s.call("read_memory",
			Map.of("target", hit.get("address").getAsString(), "length", 32));
		System.out.println(dump);
		assertTrue(dump.contains("|" + BANNER.substring(0, 16) + "|"), dump);
		assertTrue(dump.contains("; next_cursor: "), dump);
	}

	@Test
	void msvcPointerToTheBanner() throws Exception {
		GhidraFixture.Session s = session(GhidraFixture.Flavor.MSVC);
		String out = s.call("read_memory",
			Map.of("target", "fixture::g_banner", "as", "pointers", "length", 8));
		System.out.println(out);
		assertTrue(out.contains("\"" + BANNER + "\""), out);
	}

	@Test
	void msvcBytePatternWithWildcardFindsTheMagicCompare() throws Exception {
		GhidraFixture.Session s = session(GhidraFixture.Flavor.MSVC);
		// 0x42414e47 ('BANG') little-endian, one byte wildcarded.
		JsonObject r = obj(s, "search_memory", Map.of("bytes", "47 4e ?? 42", "block", ".text"));
		System.out.println("search bytes: " + r);
		assertEquals("47 4e ?? 42", r.get("pattern").getAsString());
		assertTrue(r.toString().contains("fixture::parse_packet"), r.toString());
	}

	@Test
	void searchPagesWithACursor() throws Exception {
		GhidraFixture.Session s = session(GhidraFixture.Flavor.MSVC);
		// A common byte pair: there are far more hits than one page.
		JsonObject first = obj(s, "search_memory", Map.of("bytes", "00 00", "limit", 3));
		assertEquals(3, first.getAsJsonArray("matches").size());
		String cursor = first.get("next_cursor").getAsString();
		JsonObject second = obj(s, "search_memory",
			Map.of("bytes", "00 00", "limit", 3, "cursor", cursor));
		assertEquals(cursor, second.getAsJsonArray("matches")
				.get(0)
				.getAsJsonObject()
				.get("address")
				.getAsString());
	}

	@Test
	void badArgumentsAreExplained() throws Exception {
		GhidraFixture.Session s = session(GhidraFixture.Flavor.MSVC);
		ToolResult both =
			s.callRaw("search_memory", Map.of("bytes", "47", "text", "x"));
		assertTrue(both.isError() && both.text().contains("not both"), both.text());
		ToolResult odd = s.callRaw("search_memory", Map.of("bytes", "47 4"));
		assertTrue(odd.isError() && odd.text().contains("pairs of hex digits"), odd.text());
		ToolResult wild = s.callRaw("search_memory", Map.of("bytes", "?? ??"));
		assertTrue(wild.isError() && wild.text().contains("not '??'"), wild.text());
		ToolResult as = s.callRaw("read_memory", Map.of("target", "main", "as", "u128"));
		assertTrue(as.isError(), as.text());
	}

	/** The slots of a vtable are readable as pointers, given its symbol's address. */
	@Test
	void msvcVtableSlotsAsPointers() throws Exception {
		GhidraFixture.Session s = session(GhidraFixture.Flavor.MSVC);
		String address = null;
		for (JsonElement e : obj(s, "search_symbols", Map.of("query", "fixture::Circle::.*vftable",
			"mode", "regex", "types", "label")).getAsJsonArray("symbols")) {
			address = e.getAsJsonObject().get("address").getAsString();
		}
		assertNotNull(address, "no vftable symbol for fixture::Circle");
		String ptrs = s.call("read_memory",
			Map.of("target", address, "as", "pointers", "length", 24));
		assertTrue(ptrs.contains("fixture::Circle::area") && ptrs.contains("fixture::Circle::kind"),
			ptrs);
	}
}
