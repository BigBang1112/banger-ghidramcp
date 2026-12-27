package banger.mcp.it;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.util.Map;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.google.gson.JsonObject;

import banger.mcp.tools.CoreTools;

/** The read tools on an ELF + DWARF build: debug info flags, line tables, classes, types. */
class DwarfReadIT {

	private static GhidraFixture.Session s;

	@BeforeAll
	static void setUp() throws Exception {
		assumeTrue(GhidraFixture.Flavor.DWARF.available(),
			"DWARF fixture not built (build-dwarf.sh)");
		s = GhidraFixture.get().single("dwarf_read", GhidraFixture.Flavor.DWARF);
	}

	private static JsonObject obj(String tool, Map<String, Object> args) {
		return s.json(tool, args).getAsJsonObject();
	}

	@Test
	void dwarfIsReportedAndSymbolized() {
		JsonObject info = obj("program_info", Map.of());
		assertTrue(info.get("dwarf_loaded").getAsBoolean(), info.toString());
		assertEquals("Executable and Linking Format (ELF)", info.get("format").getAsString());
		// The message shows default-named examples if a toolchain adds unnamed functions.
		Map<String, Object> cov = CoreTools.coverage(s.program);
		assertEquals("symbolized", cov.get("verdict"), cov.toString());
	}

	@Test
	void sourceLocationFromDwarf() {
		JsonObject fn = obj("get_function", Map.of("target", "fixture::checksum"));
		assertTrue(fn.get("source_location").getAsString().contains("fixture.cpp:"), fn.toString());
	}

	@Test
	void classesAndTypes() {
		String ns = obj("search_symbols",
			Map.of("query", "fixture", "types", "class", "limit", 200)).toString();
		assertTrue(ns.contains("fixture::Circle") && ns.contains("fixture::Rectangle"), ns);
		String packet = GhidraFixture.structure(s.program, "Packet").toString();
		assertTrue(packet.contains("payload_length"), packet);
		assertTrue(
			s.call("decompile", Map.of("target", "fixture::parse_packet")).contains("0x42414e47"));
	}
}
