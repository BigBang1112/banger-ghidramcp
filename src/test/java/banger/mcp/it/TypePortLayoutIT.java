package banger.mcp.it;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import banger.mcp.ghidra.Writes;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.listing.Program;

/**
 * vt_port_types from x86-64 to x86 on structures that are not plain natural layouts: partly
 * recovered classes (undefined bytes between known fields), containers embedding them, pragma
 * pack layouts, and non-packed (PDB-style) structures nested by value. A field whose x86 offset
 * cannot be known must not be ported at an invented offset.
 */
class TypePortLayoutIT {

	private static GhidraFixture.Session s;
	private static Program src;
	private static Program dst;

	@BeforeAll
	static void setUp() throws Exception {
		assumeTrue(GhidraFixture.Flavor.MSVC_CROSS.available(),
			"no x86 fixture built: see test-fixtures/symbols");
		s = GhidraFixture.get().pair("layout", GhidraFixture.Flavor.MSVC_CROSS);
		src = s.program;
		dst = s.context.env().openPrograms().get(1);
		assertEquals(8, src.getDataTypeManager().getDataOrganization().getPointerSize());
		assertEquals(4, dst.getDataTypeManager().getDataOrganization().getPointerSize());
	}

	/** A non-packed source structure of the given length with fields at explicit offsets. */
	private static Structure fixed(String name, int length, Object... offsetTypeName) {
		DataTypeManager sdtm = src.getDataTypeManager();
		StructureDataType st = new StructureDataType(CategoryPath.ROOT, name, length, sdtm);
		for (int i = 0; i < offsetTypeName.length; i += 3) {
			DataType t = (DataType) offsetTypeName[i + 1];
			st.replaceAtOffset((Integer) offsetTypeName[i], t, t.getLength(),
				(String) offsetTypeName[i + 2], null);
		}
		return (Structure) Writes.run(src, "test type " + name,
			() -> sdtm.resolve(st, DataTypeConflictHandler.REPLACE_HANDLER));
	}

	private static DataType ptr() {
		return new PointerDataType(VoidDataType.dataType, -1, src.getDataTypeManager());
	}

	private static JsonObject port(String type) {
		return s.json("vt_port_types", Map.of("source", src.getDomainFile().getPathname(),
			"destination", dst.getDomainFile().getPathname(), "types", List.of(type)))
				.getAsJsonObject();
	}

	private static JsonObject composite(JsonObject r, String path) {
		for (JsonElement e : r.getAsJsonArray("composites")) {
			if (e.getAsJsonObject().get("type").getAsString().equals(path)) {
				return e.getAsJsonObject();
			}
		}
		throw new AssertionError("no composite " + path + " in " + r);
	}

	private static Structure inDst(String path) {
		return (Structure) dst.getDataTypeManager().getDataType(path);
	}

	@Test
	void aPartlyRecoveredClassKeepsOnlyTheFieldsBeforeTheFirstGap() {
		// vftable and a at their natural offsets; b after 0x10 undefined bytes; c after b.
		fixed("SparseA", 0x40, 0, ptr(), "vftable", 8, ptr(), "a", 0x20,
			IntegerDataType.dataType, "b", 0x28, ptr(), "c");

		JsonObject r = port("/SparseA");

		Structure d = inDst("/SparseA");
		assertEquals(2, d.getNumDefinedComponents(), r.toString());
		assertEquals("a", d.getComponentAt(4).getFieldName(), r.toString());
		JsonObject c = composite(r, "/SparseA");
		assertTrue(c.get("partial").getAsBoolean(), c.toString());
		assertEquals(2, c.get("fields_not_ported").getAsInt(), c.toString());
		String check = c.get("check").toString();
		assertTrue(check.contains("only the first 2 of 4") && check.contains("b is at 0x20"),
			check);
	}

	@Test
	void aContainerStopsAfterAPartialStructEmbeddedByValue() {
		Structure sparse = fixed("SparseB", 0x40, 0, ptr(), "vftable", 0x20, ptr(), "late");
		// x at 0, s at 8 (SparseB aligns to 8 through its pointers), y after it.
		fixed("HolderB", 0x50, 0, IntegerDataType.dataType, "x", 8, sparse, "s", 0x48,
			IntegerDataType.dataType, "y");

		JsonObject r = port("/HolderB");

		Structure d = inDst("/HolderB");
		assertEquals(2, d.getNumDefinedComponents(), r.toString());
		assertEquals("s", d.getComponentAt(4).getFieldName(), r.toString());
		JsonObject c = composite(r, "/HolderB");
		assertTrue(c.get("partial").getAsBoolean(), c.toString());
		String check = c.get("check").toString();
		assertTrue(check.contains("s embeds SparseB"), check);
	}

	@Test
	void aPragmaPackLayoutIsPortedWithTheSamePacking() {
		fixed("Pack1", 13, 0, CharDataType.dataType, "c", 1, ptr(), "p", 9,
			IntegerDataType.dataType, "n");

		JsonObject r = port("/Pack1");

		Structure d = inDst("/Pack1");
		assertEquals(3, d.getNumDefinedComponents(), r.toString());
		assertEquals("p", d.getComponentAt(1).getFieldName(), r.toString());
		assertEquals("n", d.getComponentAt(5).getFieldName(), r.toString());
		assertEquals(9, d.getLength(), r.toString());
		JsonObject c = composite(r, "/Pack1");
		assertFalse(c.has("partial"), c.toString());
		assertTrue(c.get("check").toString().contains("pack(1)"), c.toString());
	}

	@Test
	void aNonPackedStructNestedByValueIsNotMistakenForAGap() {
		// PDB-style: Ghidra aligns a non-packed struct to 1, but InnerD sits at 8 naturally.
		Structure inner = fixed("InnerD", 16, 0, ptr(), "p", 8, IntegerDataType.dataType, "n");
		fixed("OuterD", 24, 0, IntegerDataType.dataType, "a", 8, inner, "in");

		JsonObject r = port("/OuterD");

		Structure d = inDst("/OuterD");
		assertEquals(2, d.getNumDefinedComponents(), r.toString());
		assertEquals("in", d.getComponentAt(4).getFieldName(), r.toString());
		assertEquals(12, d.getLength(), r.toString());
		JsonObject c = composite(r, "/OuterD");
		assertFalse(c.has("partial") || c.has("check"), c.toString());
	}

	@Test
	void undefinedBytesAfterTheLastFieldMakeTheSizeALowerBound() {
		fixed("TailE", 0x20, 0, ptr(), "p");

		JsonObject r = port("/TailE");

		assertEquals(1, inDst("/TailE").getNumDefinedComponents(), r.toString());
		JsonObject c = composite(r, "/TailE");
		assertTrue(c.get("partial").getAsBoolean(), c.toString());
		assertEquals(0, c.get("fields_not_ported").getAsInt(), c.toString());
		assertTrue(c.get("check").toString().contains("lower bound"), c.toString());
	}
}
