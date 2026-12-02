package banger.mcp.it;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import banger.mcp.server.ToolResult;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.ParameterDefinitionImpl;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Symbol;

/**
 * demangle and resolve_type_conflicts on the writable fixture: the two repairs a symbol port
 * needs. Every test undoes its edits.
 */
class RepairToolsIT {

	/** What MSVC names fixture::sum_nodes(fixture::Node *). */
	private static final String MANGLED = "?sum_nodes@fixture@@YAHPEAUNode@1@@Z";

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

	/** The result of a tool that runs as a job, which must have finished. */
	private static JsonObject job(String tool, Map<String, Object> args) {
		JsonObject j = obj(tool, args);
		assertEquals("done", j.get("state").getAsString(), j.toString());
		return j.getAsJsonObject("result");
	}

	private static void undo(String expectedPrefix) {
		JsonObject u = obj("undo", Map.of());
		assertTrue(u.get("undone").getAsString().startsWith("MCP: " + expectedPrefix),
			u.toString());
	}

	private static void assertError(ToolResult r, String expectedFragment) {
		assertTrue(r.isError(), "expected an error, got: " + r.text());
		assertTrue(r.text().contains(expectedFragment), r.text());
	}

	private static Function sumNodes() {
		List<Function> fs = new ArrayList<>();
		s.program.getFunctionManager().getFunctions(true).forEach(f -> {
			if (f.getName().equals("sum_nodes") || f.getName().equals(MANGLED)) {
				fs.add(f);
			}
		});
		assertEquals(1, fs.size(), "sum_nodes");
		return fs.get(0);
	}

	/** Names sum_nodes by its mangled name, as a label-first port did. */
	private static String mangleSumNodes() {
		Function f = sumNodes();
		String entry = "0x" + Long.toHexString(f.getEntryPoint().getOffset());
		obj("rename", Map.of("target", entry, "new_name", MANGLED, "namespace", "", "source",
			"imported"));
		assertEquals(MANGLED, f.getName(true));
		return entry;
	}

	@Test
	void demangleRestoresTheNameAndKeepsTheSignature() {
		Function f = sumNodes();
		String proto = f.getPrototypeString(false, false);
		String entry = mangleSumNodes();

		// The default scope finds it; a dry run changes nothing.
		JsonObject dry = job("demangle", Map.of("dry_run", true));
		assertTrue(dry.get("candidates").getAsInt() >= 1, dry.toString());
		boolean listed = false;
		for (JsonElement e : dry.getAsJsonArray("would_rename")) {
			JsonObject o = e.getAsJsonObject();
			if (o.get("address").getAsString().equals(entry)) {
				assertEquals("fixture::sum_nodes", o.get("new").getAsString(), o.toString());
				listed = true;
			}
		}
		assertTrue(listed, dry.toString());
		assertEquals(MANGLED, f.getName(true));

		JsonObject r = job("demangle", Map.of("targets", List.of(entry)));
		assertEquals(1, r.get("renamed").getAsInt(), r.toString());
		assertEquals("fixture::sum_nodes", f.getName(true));
		assertEquals(proto, f.getPrototypeString(false, false), "the signature is kept");
		boolean kept = false;
		for (Symbol sym : s.program.getSymbolTable().getSymbols(f.getEntryPoint())) {
			if (sym.getName().equals(MANGLED)) {
				assertFalse(sym.isPrimary());
				kept = true;
			}
		}
		assertTrue(kept, "the mangled name stays as a label");

		// The PDB's own mangled label at the entry is a candidate too; it only adds a label.
		undo("demangle ");
		undo("rename");
		assertEquals("fixture::sum_nodes", f.getName(true));
	}

	@Test
	void aUserDefinedSignatureDoesNotKeepTheMangledName() {
		Function f = sumNodes();
		String entry = "0x" + Long.toHexString(f.getEntryPoint().getOffset());
		// Ghidra's demangler would only add a label here: the signature is the analyst's.
		obj("set_signature",
			Map.of("target", entry, "signature", f.getPrototypeString(false, false)));
		mangleSumNodes();

		JsonObject r = job("demangle", Map.of("targets", List.of(entry)));
		assertEquals(1, r.get("renamed").getAsInt(), r.toString());
		assertEquals(1, r.get("made_primary").getAsInt(), r.toString());
		assertEquals("fixture::sum_nodes", f.getName(true));

		undo("demangle");
		undo("rename");
		undo("set signature");
	}

	@Test
	void conflictCopiesMergeIntoOneType() throws Exception {
		DataTypeManager dtm = s.program.getDataTypeManager();
		CategoryPath cat = new CategoryPath("/repair_it");
		int tx = s.program.startTransaction("test: conflicting types");
		try {
			StructureDataType small = new StructureDataType(cat, "Thing", 0, dtm);
			small.add(CharDataType.dataType, "c", null);
			small.add(CharDataType.dataType, "d", null);
			DataType original = dtm.addDataType(small, DataTypeConflictHandler.DEFAULT_HANDLER);
			StructureDataType full = new StructureDataType(cat, "Thing", 0, dtm);
			full.add(IntegerDataType.dataType, "a", null);
			full.add(IntegerDataType.dataType, "b", null);
			DataType copy = dtm.addDataType(full, DataTypeConflictHandler.DEFAULT_HANDLER);
			assertEquals("Thing.conflict", copy.getName());
			StructureDataType holder = new StructureDataType(cat, "Holder", 0, dtm);
			holder.add(new PointerDataType(original, dtm), "first", null);
			holder.add(new PointerDataType(copy, dtm), "second", null);
			dtm.addDataType(holder, DataTypeConflictHandler.DEFAULT_HANDLER);
		}
		finally {
			s.program.endTransaction(tx, true);
		}

		Map<String, Object> args = Map.of("category", "/repair_it");
		assertError(s.callRaw("resolve_type_conflicts", args), "Allow Destructive Operations");
		s.policy.destructive = true;

		JsonObject dry =
			job("resolve_type_conflicts", Map.of("category", "/repair_it", "dry_run", true));
		assertEquals(1, dry.get("would_merge").getAsInt(), dry.toString());
		JsonObject row = dry.getAsJsonArray("check").get(0).getAsJsonObject();
		assertEquals("/repair_it/Thing.conflict",
			row.getAsJsonObject("kept").get("path").getAsString(), row.toString());
		assertTrue(row.get("check").getAsBoolean(), "the dropped copy had a field");
		assertTrue(dtm.getDataType(cat, "Thing.conflict") != null, "a dry run changes nothing");

		JsonObject r = job("resolve_type_conflicts", args);
		assertEquals(1, r.get("merged").getAsInt(), r.toString());
		assertEquals(1, r.get("kept_conflict_copy").getAsInt(), r.toString());
		Structure thing = (Structure) dtm.getDataType(cat, "Thing");
		assertEquals(2, thing.getNumDefinedComponents(), "the fuller layout is kept");
		assertNull(dtm.getDataType(cat, "Thing.conflict"));
		Structure holder = (Structure) dtm.getDataType(cat, "Holder");
		assertEquals("Thing *", holder.getComponent(0).getDataType().getName());
		assertEquals("Thing *", holder.getComponent(1).getDataType().getName());

		undo("merge 1 .conflict types");
		assertTrue(dtm.getDataType(cat, "Thing.conflict") != null);
		s.program.undo(); // the test's own setup
		assertNull(dtm.getDataType(cat, "Holder"));
	}

	@Test
	void conflictFunctionDefinitionsMerge() throws Exception {
		DataTypeManager dtm = s.program.getDataTypeManager();
		CategoryPath cat = new CategoryPath("/repair_it_fn");
		int tx = s.program.startTransaction("test: conflicting function definitions");
		try {
			FunctionDefinitionDataType one = new FunctionDefinitionDataType(cat, "Callback", dtm);
			one.setReturnType(IntegerDataType.dataType);
			one.setArguments(new ParameterDefinitionImpl("x", IntegerDataType.dataType, null));
			DataType original = dtm.addDataType(one, DataTypeConflictHandler.DEFAULT_HANDLER);
			FunctionDefinitionDataType two = new FunctionDefinitionDataType(cat, "Callback", dtm);
			two.setReturnType(IntegerDataType.dataType);
			two.setArguments(new ParameterDefinitionImpl("x", IntegerDataType.dataType, null),
				new ParameterDefinitionImpl("arg", new PointerDataType(dtm), null));
			DataType copy = dtm.addDataType(two, DataTypeConflictHandler.DEFAULT_HANDLER);
			assertEquals("Callback.conflict", copy.getName());
			// A copy whose original is gone only takes the plain name back.
			FunctionDefinitionDataType lone =
				new FunctionDefinitionDataType(cat, "Lone.conflict", dtm);
			dtm.addDataType(lone, DataTypeConflictHandler.DEFAULT_HANDLER);
			StructureDataType holder = new StructureDataType(cat, "Holder", 0, dtm);
			holder.add(new PointerDataType(original, dtm), "first", null);
			holder.add(new PointerDataType(copy, dtm), "second", null);
			dtm.addDataType(holder, DataTypeConflictHandler.DEFAULT_HANDLER);
		}
		finally {
			s.program.endTransaction(tx, true);
		}
		s.policy.destructive = true;

		JsonObject r = job("resolve_type_conflicts", Map.of("category", "/repair_it_fn"));
		assertEquals(2, r.get("merged").getAsInt(), r.toString());
		assertEquals(1, r.get("renamed_only").getAsInt(), r.toString());
		assertEquals(1, r.get("to_check").getAsInt(), "the prototypes differ: " + r);
		FunctionDefinition cb = (FunctionDefinition) dtm.getDataType(cat, "Callback");
		assertEquals(2, cb.getArguments().length, "the one with more parameters is kept");
		assertNull(dtm.getDataType(cat, "Callback.conflict"));
		assertTrue(dtm.getDataType(cat, "Lone") != null, r.toString());
		Structure holder = (Structure) dtm.getDataType(cat, "Holder");
		assertEquals("Callback *", holder.getComponent(0).getDataType().getName());
		assertEquals("Callback *", holder.getComponent(1).getDataType().getName());

		undo("merge 2 .conflict types");
		s.program.undo(); // the test's own setup
		assertNull(dtm.getDataType(cat, "Holder"));
	}
}
