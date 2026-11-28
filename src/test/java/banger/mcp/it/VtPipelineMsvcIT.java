package banger.mcp.it;

import static org.junit.jupiter.api.Assumptions.assumeTrue;

import org.junit.jupiter.api.BeforeAll;

/** Symbols-first VT on the MSVC PE + PDB fixture pair. */
class VtPipelineMsvcIT extends VtPipelineChecks {

	private static GhidraFixture.Session s;

	@BeforeAll
	static void setUp() throws Exception {
		assumeTrue(GhidraFixture.Flavor.MSVC.available(),
			"MSVC fixture not built (build-msvc.bat)");
		s = GhidraFixture.get().pair("ap", GhidraFixture.Flavor.MSVC);
	}

	@Override
	protected GhidraFixture.Session session() {
		return s;
	}

	@Override
	protected String prefix() {
		return "ap";
	}
}
