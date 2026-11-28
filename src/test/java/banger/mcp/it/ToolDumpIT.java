package banger.mcp.it;

import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;

import org.junit.jupiter.api.Test;

/**
 * Writes every tool's output for the fixture to build/it-ghidra/tool-dump.txt. Not an
 * assertion test: it is for reviewing what the model sees. Run with -Pdump.
 */
class ToolDumpIT {

	@Test
	void dump() throws Exception {
		assumeTrue(Boolean.getBoolean("banger.dump"), "set -Pdump to write the tool dump");
		assumeTrue(GhidraFixture.fixtureAvailable(), "fixture not built");
		GhidraFixture g = GhidraFixture.get();
		Map<String, Map<String, Object>> calls = new LinkedHashMap<>();
		calls.put("program_info", Map.of());
		calls.put("symbol_coverage", Map.of());
		calls.put("list_functions", Map.of("query", "fixture"));
		calls.put("search_symbols", Map.of("query", "scale"));
		calls.put("list_namespaces", Map.of("query", "fixture"));
		calls.put("list_namespaces ", Map.of("namespace", "fixture::Rectangle"));
		calls.put("search_symbols ", Map.of("query", "Rectangle", "types", "class,namespace"));
		calls.put("get_function", Map.of("target", "fixture::parse_packet"));
		calls.put("decompile", Map.of("target", "fixture::parse_packet", "with_addresses", true));
		calls.put("disassemble", Map.of("target", "fixture::checksum", "count", 30));
		calls.put("xrefs", Map.of("target", "fixture::g_counter", "direction", "to"));
		calls.put("call_graph", Map.of("target", "main", "depth", 2));
		calls.put("source_lines", Map.of("target", "fixture::checksum"));
		calls.put("search_types", Map.of("query", "Packet"));
		calls.put("get_type", Map.of("name", "Packet"));
		calls.put("search_strings", Map.of("query", "parse_packet"));
		StringBuilder sb = new StringBuilder();
		calls.forEach((tool, args) -> {
			sb.append("===== ").append(tool).append(' ').append(args).append('\n');
			// Map keys may carry trailing spaces to call one tool twice.
			sb.append(g.callRaw(tool.trim(), args).text()).append("\n\n");
		});
		Path out = Path.of("build", "it-ghidra", "tool-dump.txt");
		Files.writeString(out, sb.toString());
		System.out.println("Wrote " + out.toAbsolutePath());
	}
}
