package banger.mcp.it;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import banger.mcp.server.ToolResult;
import ghidra.program.model.listing.CommentType;

/** The M2 write tools, on a separate writable copy of the fixture. */
class WriteToolsIT {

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

	private static String fnName(String target) {
		return obj("get_function", Map.of("target", target)).get("name").getAsString();
	}

	private static void assertError(ToolResult r, String expectedFragment) {
		assertTrue(r.isError(), "expected an error, got: " + r.text());
		assertTrue(r.text().contains(expectedFragment), r.text());
	}

	@Test
	void renameFunctionShowsUpEverywhereAndUndoes() {
		JsonObject r = obj("rename",
			Map.of("target", "fixture::checksum", "new_name", "fixture::compute_checksum"));
		assertEquals("fixture::checksum", r.get("old_name").getAsString());
		String addr = r.get("address").getAsString();
		assertEquals("fixture::compute_checksum", fnName(addr));
		assertTrue(s.call("decompile", Map.of("target", "main")).contains("compute_checksum"));

		JsonObject u = obj("undo", Map.of());
		assertTrue(u.get("undone").getAsString().startsWith("MCP: rename fixture::checksum"),
			u.toString());
		assertEquals("fixture::checksum", fnName(addr));
	}

	@Test
	void renameIntoANewNamespace() {
		obj("rename", Map.of("target", "fixture::pick_color", "new_name", "fixture::colors::pick"));
		JsonObject ns = obj("list_namespaces", Map.of("query", "fixture::colors"));
		assertEquals(1, ns.get("total").getAsInt(), ns.toString());
		assertEquals("fixture::colors::pick", fnName("fixture::colors::pick"));
	}

	@Test
	void renameStringLabel() {
		String addr = obj("search_strings", Map.of("query", "buffer too small"))
				.getAsJsonArray("strings")
				.get(0)
				.getAsJsonObject()
				.get("address")
				.getAsString();
		obj("rename", Map.of("target", addr, "new_name", "msg_too_small"));
		assertEquals(addr,
			obj("get_symbol", Map.of("target", "msg_too_small")).get("address").getAsString());
	}

	@Test
	void commentsPlateAndEol() {
		obj("set_comment",
			Map.of("target", "fixture::parse_packet", "comment", "Parses the wire header."));
		assertEquals("Parses the wire header.",
			obj("get_function", Map.of("target", "fixture::parse_packet")).get("plate_comment")
					.getAsString());

		String entry = obj("get_function", Map.of("target", "fixture::apply_twice")).get("address")
				.getAsString();
		obj("set_comment",
			Map.of("target", entry, "comment", "calls the lambda twice", "type", "eol"));
		assertTrue(s.call("disassemble", Map.of("target", "fixture::apply_twice"))
				.contains("calls the lambda twice"));

		obj("set_comment", Map.of("target", entry, "comment", "", "type", "eol"));
		assertFalse(s.call("disassemble", Map.of("target", "fixture::apply_twice"))
				.contains("calls the lambda twice"));
	}

	@Test
	void setSignatureAppliesNamesAndTypes() {
		JsonObject r = obj("set_signature",
			Map.of("target", "fixture::checksum", "signature", "int checksum(Packet *pkt)"));
		assertTrue(r.get("signature").getAsString().contains("Packet * pkt"), r.toString());
		JsonArray params =
			obj("get_function", Map.of("target", "fixture::checksum")).getAsJsonArray("parameters");
		assertEquals("pkt", params.get(0).getAsJsonObject().get("name").getAsString());
		assertTrue(s.call("decompile", Map.of("target", "fixture::checksum")).contains("pkt->"));
	}

	private static void undo(String expectedPrefix) {
		JsonObject u = obj("undo", Map.of());
		assertTrue(u.get("undone").getAsString().startsWith("MCP: " + expectedPrefix),
			u.toString());
	}

	@Test
	void renameKeepsTemplateArgumentsTogether() {
		// A demangled destructor of a template class: only the '::' outside '<>' separates.
		String dtor = "Buf<fixture::Packet>::~Buf<fixture::Packet>";
		JsonObject r = obj("rename", Map.of("target", "fixture::checksum", "new_name", dtor));
		String addr = r.get("address").getAsString();
		assertEquals(dtor, r.get("new_name").getAsString(), r.toString());
		assertEquals("Buf<fixture::Packet>",
			obj("get_function", Map.of("target", addr)).get("namespace").getAsString());
		undo("rename fixture::checksum");

		// A name that itself holds '::' outside '<>': 'namespace' says where it goes.
		String init = "`dynamic_initializer_for_'Holder::s_Instance''";
		JsonObject g = obj("rename",
			Map.of("target", "fixture::checksum", "new_name", init, "namespace", ""));
		assertEquals(init, g.get("new_name").getAsString(), g.toString());
		assertEquals(init, fnName(addr));
		undo("rename fixture::checksum");

		obj("rename", Map.of("target", addr, "new_name", "probe", "namespace",
			"Buf<fixture::Packet>"));
		assertEquals("Buf<fixture::Packet>::probe", fnName(addr));
		undo("rename fixture::checksum");
		assertEquals("fixture::checksum", fnName(addr));
	}

	@Test
	void editsCanBeMarkedAsImported() {
		String addr = obj("rename", Map.of("target", "fixture::checksum", "new_name",
			"fixture::checksum2", "source", "imported")).get("address").getAsString();
		assertEquals("imported",
			obj("get_function", Map.of("target", addr)).get("source").getAsString());
		undo("rename fixture::checksum");

		obj("set_signature", Map.of("target", addr, "signature", "int checksum(Packet *pkt)",
			"source", "imported"));
		JsonObject f = obj("get_function", Map.of("target", addr));
		assertEquals("imported", f.get("signature_source").getAsString(), f.toString());
		undo("set signature");
		obj("set_signature", Map.of("target", addr, "signature", "int checksum(Packet *pkt)"));
		assertEquals("user_defined", obj("get_function", Map.of("target", addr))
				.get("signature_source")
				.getAsString());
		undo("set signature");

		assertError(s.callRaw("rename",
			Map.of("target", addr, "new_name", "x", "source", "pdb")), "Unknown source 'pdb'");
	}

	@Test
	void badSignatureIsExplained() {
		assertError(
			s.callRaw("set_signature",
				Map.of("target", "fixture::checksum", "signature", "int checksum(NoSuchType *p)")),
			"NoSuchType");
	}

	@Test
	void setVariableRenamesLocalsAndParameters() {
		String before = s.call("decompile", Map.of("target", "fixture::parse_packet"));
		assertTrue(before.contains("_Str"), before);
		obj("set_variable",
			Map.of("target", "fixture::parse_packet", "variable", "_Str", "new_name", "message"));
		obj("set_variable",
			Map.of("target", "fixture::parse_packet", "variable", "param_2", "new_name", "length"));
		String after = s.call("decompile", Map.of("target", "fixture::parse_packet"));
		assertTrue(after.contains("message") && !after.contains("_Str"), after);
		assertTrue(after.contains("int length"), after);
	}

	@Test
	void setVariableRetypes() {
		obj("set_variable",
			Map.of("target", "fixture::parse_packet", "variable", "param_1", "type", "char *"));
		assertTrue(obj("get_function", Map.of("target", "fixture::parse_packet")).toString()
				.contains("char *"));
	}

	@Test
	void unknownVariableListsTheRealOnes() {
		assertError(
			s.callRaw("set_variable",
				Map.of("target", "fixture::checksum", "variable", "nope", "new_name", "x")),
			"Variables:");
	}

	@Test
	void defineTypesThenApplyThem() {
		JsonObject t = obj("define_types", Map.of("c_code",
			"struct BangerHdr { unsigned int magic; unsigned short ver; unsigned short flags; };"));
		assertTrue(t.toString().contains("BangerHdr"), t.toString());
		assertTrue(
			s.call("get_type", Map.of("name", "BangerHdr")).contains("/* 0x0004 */ ushort ver"));

		// Retyping in place is allowed; growing over neighbouring data needs force (destructive).
		JsonObject u = obj("set_data_type", Map.of("target", "fixture::g_counter", "type", "uint"));
		assertEquals("uint", u.get("type").getAsString());
		assertError(
			s.callRaw("set_data_type",
				Map.of("target", "fixture::g_counter", "type", "BangerHdr", "force", true)),
			"destructive operations are disabled");
	}

	@Test
	void batchIsAllOrNothingAndOneUndoStep() {
		ToolResult failed = s.callRaw("batch_annotate", Map.of("operations", List.of(
			Map.of("tool", "rename", "args",
				Map.of("target", "fixture::Circle::area", "new_name", "fixture::Circle::surface")),
			Map.of("tool", "rename", "args",
				Map.of("target", "no_such_symbol", "new_name", "x")))));
		assertError(failed, "Operation 1 (rename) failed, so no edits were applied");
		assertEquals("fixture::Circle::area", fnName("fixture::Circle::area"));

		obj("batch_annotate", Map.of("description", "name shape methods", "operations", List.of(
			Map.of("tool", "rename", "args",
				Map.of("target", "fixture::Circle::area", "new_name", "fixture::Circle::surface")),
			Map.of("tool", "set_comment", "args",
				Map.of("target", "fixture::Circle::surface", "comment", "pi r^2")))));
		assertEquals("fixture::Circle::surface", fnName("fixture::Circle::surface"));

		JsonObject u = obj("undo", Map.of());
		assertEquals("MCP: name shape methods", u.get("undone").getAsString());
		assertEquals("fixture::Circle::area", fnName("fixture::Circle::area"));
	}

	@Test
	void undoNeverTouchesUserEdits() {
		s.program.withTransaction("User edit", () -> s.program.getListing()
				.setComment(s.program.getImageBase(), CommentType.PLATE, "mine"));
		assertError(s.callRaw("undo", Map.of()), "was not made through MCP");
	}

	@Test
	void writesCanBeDisabled() {
		s.policy.writes = false;
		assertError(s.callRaw("rename", Map.of("target", "main", "new_name", "entry_main")),
			"write operations are disabled");
		assertFalse(s.callRaw("get_function", Map.of("target", "main")).isError(),
			"reads still work");
	}

	@Test
	void saveProgram() {
		obj("set_comment", Map.of("target", "main", "comment", "program entry"));
		JsonObject r = obj("save_program", Map.of());
		assertTrue(r.get("saved").getAsBoolean(), r.toString());
		assertFalse(s.program.isChanged());
	}

	@Test
	void currentLocationIsUnavailableHeadless() {
		assertError(s.callRaw("current_location", Map.of()), "headless");
		assertError(s.callRaw("goto", Map.of("target", "main")), "headless");
	}
}
