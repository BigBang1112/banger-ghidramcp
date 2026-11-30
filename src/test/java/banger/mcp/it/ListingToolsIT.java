package banger.mcp.it;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import banger.mcp.server.ToolResult;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;

/**
 * create_function, delete_function and the bookmark tools, on the writable fixture. Every test
 * undoes its edits, so the other write tests see the program unchanged.
 */
class ListingToolsIT {

	private static GhidraFixture.Session s;

	@BeforeAll
	static void setUp() throws Exception {
		assumeTrue(GhidraFixture.fixtureAvailable(),
			"fixture not built: run test-fixtures/symbols/build-msvc.bat");
		s = GhidraFixture.get().writable();
	}

	@AfterEach
	void resetPolicy() {
		s.policy.writes = true;
		s.policy.destructive = false;
	}

	private static JsonObject obj(String tool, Map<String, Object> args) {
		return s.json(tool, args).getAsJsonObject();
	}

	private static void assertError(ToolResult r, String expectedFragment) {
		assertTrue(r.isError(), "expected an error, got: " + r.text());
		assertTrue(r.text().contains(expectedFragment), r.text());
	}

	private static void undo(String expectedPrefix) {
		JsonObject u = obj("undo", Map.of());
		assertTrue(u.get("undone").getAsString().startsWith("MCP: " + expectedPrefix),
			u.toString());
	}

	private static Function sumNodes() {
		List<Function> fs = new ArrayList<>();
		s.program.getFunctionManager().getFunctions(true).forEach(f -> {
			if (f.getName(true).equals("fixture::sum_nodes")) {
				fs.add(f);
			}
		});
		assertEquals(1, fs.size(), "fixture::sum_nodes");
		return fs.get(0);
	}

	@Test
	void deleteNeedsTheDestructiveSwitchAndKeepsTheName() {
		Function f = sumNodes();
		String entry = "0x" + Long.toHexString(f.getEntryPoint().getOffset());
		assertError(s.callRaw("delete_function", Map.of("target", "fixture::sum_nodes")),
			"Allow Destructive Operations");

		s.policy.destructive = true;
		JsonObject d = obj("delete_function", Map.of("target", "fixture::sum_nodes"));
		assertEquals("fixture::sum_nodes", d.get("deleted").getAsString());
		assertEquals("fixture::sum_nodes", d.get("label_kept").getAsString(), d.toString());
		assertNull(s.program.getFunctionManager().getFunctionAt(f.getEntryPoint()));

		// The missed-function case: create it again at the entry. The kept label names it.
		JsonObject c = obj("create_function", Map.of("target", entry));
		assertEquals("fixture::sum_nodes", c.get("name").getAsString(), c.toString());
		assertEquals(entry, c.get("address").getAsString());
		assertTrue(c.get("split_from").isJsonNull(), c.toString());

		undo("create function at " + entry);
		undo("delete function fixture::sum_nodes");
		assertEquals("fixture::sum_nodes", sumNodes().getName(true));
	}

	@Test
	void deleteRefusesAnAddressInsideAFunction() {
		s.policy.destructive = true;
		Function f = sumNodes();
		Address inside = f.getBody().getMaxAddress();
		assertError(s.callRaw("delete_function",
			Map.of("target", "0x" + Long.toHexString(inside.getOffset()))),
			"it is inside fixture::sum_nodes");
	}

	@Test
	void createInsideAFunctionSplitsIt() {
		Function f = sumNodes();
		long before = f.getBody().getNumAddresses();
		List<Instruction> body = new ArrayList<>();
		s.program.getListing().getInstructions(f.getBody(), true).forEach(body::add);
		Address mid = body.get(body.size() / 2).getAddress();
		String at = "0x" + Long.toHexString(mid.getOffset());

		JsonObject c = obj("create_function",
			Map.of("target", at, "name", "fixture::split::tail_part"));
		assertEquals("fixture::split::tail_part", c.get("name").getAsString(), c.toString());
		JsonObject split = c.getAsJsonObject("split_from");
		assertEquals("fixture::sum_nodes", split.get("name").getAsString());
		assertEquals(before, split.get("body_addresses_before").getAsLong());
		assertTrue(split.get("body_addresses_after").getAsLong() < before, split.toString());

		assertError(s.callRaw("create_function", Map.of("target", at)), "already starts");

		undo("create function at " + at);
		assertEquals(before, sumNodes().getBody().getNumAddresses());
		assertNull(s.program.getFunctionManager().getFunctionAt(mid));
	}

	@Test
	void createRefusesData() {
		String str = obj("search_strings", Map.of("query", "buffer too small"))
				.getAsJsonArray("strings")
				.get(0)
				.getAsJsonObject()
				.get("address")
				.getAsString();
		assertError(s.callRaw("create_function", Map.of("target", str)), "holds data");
	}

	@Test
	void bookmarksRoundTrip() {
		JsonObject b = obj("set_bookmark", Map.of("target", "fixture::sum_nodes", "comment",
			"check the null case", "category", "MCP review"));
		assertEquals("Note", b.get("type").getAsString());
		assertTrue(b.get("replaced_comment").isJsonNull());

		// Same type and category: the comment is replaced, not a second bookmark.
		JsonObject again = obj("set_bookmark", Map.of("target", "fixture::sum_nodes",
			"comment", "null case is fine", "category", "MCP review"));
		assertEquals("check the null case", again.get("replaced_comment").getAsString());
		obj("set_bookmark", Map.of("target", "fixture::sum_nodes", "comment", "look here",
			"type", "warning"));

		JsonObject list = obj("list_bookmarks", Map.of("category", "mcp review"));
		JsonArray rows = list.getAsJsonArray("bookmarks");
		assertEquals(1, rows.size(), list.toString());
		JsonObject row = rows.get(0).getAsJsonObject();
		assertEquals("null case is fine", row.get("comment").getAsString());
		assertEquals("fixture::sum_nodes", row.get("function").getAsString());
		assertTrue(list.getAsJsonObject("counts_by_type").get("Note").getAsInt() >= 1,
			list.toString());

		JsonObject here = obj("list_bookmarks", Map.of("target", "fixture::sum_nodes"));
		assertEquals(2, here.get("total").getAsInt(), here.toString());
		assertEquals(1,
			obj("list_bookmarks", Map.of("type", "WARNING", "query", "LOOK")).get("total")
					.getAsInt());
		assertError(s.callRaw("list_bookmarks", Map.of("type", "nope")),
			"Unknown bookmark type");

		assertError(s.callRaw("delete_bookmark",
			Map.of("target", "fixture::sum_nodes", "type", "Error")), "Bookmarks there");
		JsonObject del = obj("delete_bookmark",
			Map.of("target", "fixture::sum_nodes", "type", "note"));
		assertEquals(1, del.getAsJsonArray("deleted").size(), del.toString());
		assertEquals(1,
			obj("list_bookmarks", Map.of("target", "fixture::sum_nodes")).get("total")
					.getAsInt());

		undo("delete 1 bookmark");
		undo("bookmark");
		undo("bookmark");
		undo("bookmark");
		assertEquals(0,
			obj("list_bookmarks", Map.of("target", "fixture::sum_nodes")).get("total")
					.getAsInt());
	}

	@Test
	void batchCanCreateAndBookmarkTogether() {
		Function f = sumNodes();
		List<Instruction> body = new ArrayList<>();
		s.program.getListing().getInstructions(f.getBody(), true).forEach(body::add);
		String at = "0x" + Long.toHexString(body.get(body.size() / 2).getAddress().getOffset());

		obj("batch_annotate", Map.of("description", "split and flag", "operations", List.of(
			Map.of("tool", "create_function", "args", Map.of("target", at)),
			Map.of("tool", "set_bookmark",
				"args", Map.of("target", at, "comment", "split from sum_nodes")))));
		assertTrue(s.program.getFunctionManager()
				.getFunctionAt(body.get(body.size() / 2).getAddress()) != null);

		undo("split and flag");
		assertEquals(0, obj("list_bookmarks", Map.of("target", at)).get("total").getAsInt());
	}
}
