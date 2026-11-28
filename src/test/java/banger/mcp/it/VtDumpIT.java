package banger.mcp.it;

import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;

import org.junit.jupiter.api.Test;

/** Writes version tracking tool output to build/it-ghidra/vt-dump.txt. Run with -Pdump. */
class VtDumpIT {

	@Test
	void dump() throws Exception {
		assumeTrue(Boolean.getBoolean("banger.dump"), "set -Pdump to write the dump");
		assumeTrue(GhidraFixture.fixtureAvailable(), "fixture not built");
		GhidraFixture.Session g = GhidraFixture.get().versionPair();
		Map<String, Map<String, Object>> calls = new LinkedHashMap<>();
		calls.put("vt_list_correlators", Map.of());
		calls.put("vt_create_session", Map.of("source", "vt_v1.exe", "destination", "vt_v2.exe", "name", "dump_session"));
		calls.put("vt_run_correlator", Map.of("correlator", "Exact Symbol Name Match"));
		calls.put("vt_run_correlator ", Map.of("correlator", "Exact Function Bytes Match"));
		calls.put("vt_session_info", Map.of());
		calls.put("vt_matches", Map.of("type", "function", "query", "fixture", "unique", true));
		StringBuilder sb = new StringBuilder();
		calls.forEach((tool, args) -> {
			sb.append("===== ").append(tool).append(' ').append(args).append('\n');
			sb.append(g.callRaw(tool.trim(), args).text()).append("\n\n");
		});
		Path out = Path.of("build", "it-ghidra", "vt-dump.txt");
		Files.writeString(out, sb.toString());
	}
}
