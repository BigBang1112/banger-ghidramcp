package banger.mcp.it;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import banger.mcp.ghidra.Writes;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.Enum;
import ghidra.program.model.data.EnumDataType;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.data.TypedefDataType;
import ghidra.program.model.listing.Program;

/**
 * vt_port_types when the destination already has a different kind of type at the ported path.
 * Without overwrite the destination's type must survive, and the collision must be reported.
 */
class TypePortCollisionIT {

	private static GhidraFixture.Session s;
	private static Program src;
	private static Program dst;

	@BeforeAll
	static void setUp() throws Exception {
		GhidraFixture.Flavor flavor = GhidraFixture.Flavor.MSVC.available()
				? GhidraFixture.Flavor.MSVC
				: GhidraFixture.Flavor.DWARF;
		assumeTrue(flavor.available(), "no fixture built: see test-fixtures/symbols");
		s = GhidraFixture.get().pair("collide", flavor);
		src = s.program;
		dst = s.context.env().openPrograms().get(1);
	}

	@AfterEach
	void resetPolicy() {
		s.policy.destructive = false;
	}

	private static DataType add(Program p, DataType t) {
		return Writes.run(p, "test type " + t.getName(),
			() -> p.getDataTypeManager().resolve(t, DataTypeConflictHandler.REPLACE_HANDLER));
	}

	private static Structure struct(Program p, String name) {
		StructureDataType st = new StructureDataType(CategoryPath.ROOT, name, 0,
			p.getDataTypeManager());
		st.add(IntegerDataType.dataType, "a", null);
		st.add(IntegerDataType.dataType, "b", null);
		return st;
	}

	private static Enum enumOf(Program p, String name) {
		EnumDataType e = new EnumDataType(CategoryPath.ROOT, name, 4, p.getDataTypeManager());
		e.add("ONE", 1);
		return e;
	}

	private static JsonObject port(String type, boolean overwrite) {
		return s.json("vt_port_types", Map.of("source", src.getDomainFile().getPathname(),
			"destination", dst.getDomainFile().getPathname(), "types", List.of(type),
			"overwrite", overwrite)).getAsJsonObject();
	}

	private static DataType inDst(String path) {
		return dst.getDataTypeManager().getDataType(path);
	}

	@Test
	void aStructDoesNotReplaceAnEnumAtItsPath() {
		add(src, struct(src, "CollideS"));
		add(dst, enumOf(dst, "CollideS"));

		JsonObject r = port("/CollideS", false);

		assertTrue(inDst("/CollideS") instanceof Enum, "the destination enum is kept: " + r);
		JsonArray collisions = r.getAsJsonArray("collisions");
		assertEquals(1, collisions.size(), r.toString());
		JsonObject c = collisions.get(0).getAsJsonObject();
		assertEquals("/CollideS", c.get("path").getAsString());
		assertEquals("enum", c.get("destination_kind").getAsString());
		assertEquals("struct", c.get("source_kind").getAsString());
		String as = c.get("ported_as").getAsString();
		assertTrue(as.startsWith("/CollideS.conflict"), as);
		DataType ported = inDst(as);
		assertTrue(ported instanceof Structure st && st.getNumDefinedComponents() == 2,
			"the struct is still ported, under the conflict name: " + ported);
	}

	@Test
	void aTypedefDoesNotReplaceAStructAtItsPath() {
		DataTypeManager sdtm = src.getDataTypeManager();
		add(src, new TypedefDataType(CategoryPath.ROOT, "CollideT", IntegerDataType.dataType,
			sdtm));
		add(dst, struct(dst, "CollideT"));

		JsonObject r = port("/CollideT", false);

		assertTrue(inDst("/CollideT") instanceof Structure, "the destination struct is kept: " + r);
		JsonObject c = r.getAsJsonArray("collisions").get(0).getAsJsonObject();
		assertEquals("struct", c.get("destination_kind").getAsString(), r.toString());
		assertEquals("typedef", c.get("source_kind").getAsString(), r.toString());
		assertTrue(inDst(c.get("ported_as").getAsString()) instanceof TypeDef, r.toString());
	}

	@Test
	void aTypeOfTheSameKindIsKeptWithoutACollision() {
		add(src, struct(src, "CollideSame"));
		add(dst, struct(dst, "CollideSame"));

		JsonObject r = port("/CollideSame", false);

		assertEquals(0, r.getAsJsonArray("collisions").size(), r.toString());
		assertTrue(r.get("kept_existing").toString().contains("/CollideSame"), r.toString());
	}

	@Test
	void overwriteStillReplacesTheOtherKind() {
		add(src, struct(src, "CollideO"));
		add(dst, enumOf(dst, "CollideO"));
		s.policy.destructive = true;

		JsonObject r = port("/CollideO", true);

		assertTrue(inDst("/CollideO") instanceof Structure, "overwrite replaces the enum: " + r);
		assertEquals(0, r.getAsJsonArray("collisions").size(), r.toString());
	}
}
