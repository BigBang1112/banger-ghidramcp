package banger.mcp.it;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import banger.mcp.server.ToolResult;

/** read_memory, search_memory and get_vtable on both fixture flavors. */
class MemoryToolsIT {

	private static final String BANNER = "BangerGhidraMCP fixture banner";

	private static GhidraFixture.Session session(GhidraFixture.Flavor flavor) throws Exception {
		assumeTrue(flavor.available(), flavor + " fixture not built: see test-fixtures/symbols");
		return GhidraFixture.get().single("memory_" + flavor.name().toLowerCase(), flavor);
	}

	private static JsonObject obj(GhidraFixture.Session s, String tool, Map<String, Object> args) {
		return s.json(tool, args).getAsJsonObject();
	}

	private static List<String> slotFunctions(JsonObject vtable) {
		List<String> out = new ArrayList<>();
		for (JsonElement e : vtable.getAsJsonArray("slots")) {
			JsonElement f = e.getAsJsonObject().get("function");
			out.add(f.isJsonNull() ? null : f.getAsString());
		}
		return out;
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
		JsonObject first = obj(s, "search_memory", Map.of("bytes", "00 00", "max_results", 3));
		assertEquals(3, first.getAsJsonArray("matches").size());
		String cursor = first.get("next_cursor").getAsString();
		JsonObject second = obj(s, "search_memory",
			Map.of("bytes", "00 00", "max_results", 3, "cursor", cursor));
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

	// -------------------------------------------------------------------------------------------

	@Test
	void msvcVtableOfAClass() throws Exception {
		GhidraFixture.Session s = session(GhidraFixture.Flavor.MSVC);
		JsonObject r = obj(s, "get_vtable", Map.of("target", "fixture::Circle"));
		System.out.println("msvc vtable: " + r);
		JsonArray tables = r.getAsJsonArray("vtables");
		assertEquals(1, tables.size(), "one vftable, listed once even if PDB and RTTI name it");
		JsonObject vt = tables.get(0).getAsJsonObject();
		assertEquals("msvc", vt.get("layout").getAsString());
		List<String> fs = slotFunctions(vt);
		assertEquals(3, fs.size(), fs.toString()); // destructor, area, kind
		assertEquals("fixture::Circle::area", fs.get(1));
		assertEquals("fixture::Circle::kind", fs.get(2));

		// The same table by its address, and the slots read as pointers.
		String address = vt.get("address").getAsString();
		JsonObject byAddress = obj(s, "get_vtable", Map.of("target", address));
		assertEquals(fs, slotFunctions(
			byAddress.getAsJsonArray("vtables").get(0).getAsJsonObject()));
		String ptrs = s.call("read_memory",
			Map.of("target", address, "as", "pointers", "length", 24));
		System.out.println(ptrs);
		assertTrue(ptrs.contains("fixture::Circle::area") && ptrs.contains("fixture::Circle::kind"),
			ptrs);
	}

	@Test
	void dwarfVtableOfAClass() throws Exception {
		GhidraFixture.Session s = session(GhidraFixture.Flavor.DWARF);
		JsonObject r = obj(s, "get_vtable", Map.of("target", "fixture::Circle"));
		System.out.println("itanium vtable: " + r);
		JsonObject vt = r.getAsJsonArray("vtables").get(0).getAsJsonObject();
		assertEquals("itanium", vt.get("layout").getAsString());
		assertEquals(0, vt.get("offset_to_top").getAsLong());
		List<String> fs = slotFunctions(vt);
		assertTrue(fs.contains("fixture::Circle::area") && fs.contains("fixture::Circle::kind"),
			fs.toString());
	}

	@Test
	void aClassWithoutVirtualsIsExplained() throws Exception {
		GhidraFixture.Session s = session(GhidraFixture.Flavor.MSVC);
		ToolResult r = s.callRaw("get_vtable", Map.of("target", "fixture"));
		assertTrue(r.isError() && r.text().contains("no vtable symbol"), r.text());
	}
}
