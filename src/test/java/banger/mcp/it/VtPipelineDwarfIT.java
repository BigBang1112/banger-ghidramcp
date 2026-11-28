package banger.mcp.it;

import static org.junit.jupiter.api.Assumptions.assumeTrue;

import org.junit.jupiter.api.BeforeAll;

/** Symbols-first VT on the ELF + DWARF fixture pair (GCC/Clang/zig). */
class VtPipelineDwarfIT extends VtPipelineChecks {

	private static GhidraFixture.Session s;

	@BeforeAll
	static void setUp() throws Exception {
		assumeTrue(GhidraFixture.Flavor.DWARF.available(),
			"DWARF fixture not built (build-dwarf.sh)");
		s = GhidraFixture.get().pair("dw", GhidraFixture.Flavor.DWARF);
	}

	@Override
	protected GhidraFixture.Session session() {
		return s;
	}

	@Override
	protected String prefix() {
		return "dw";
	}
}
