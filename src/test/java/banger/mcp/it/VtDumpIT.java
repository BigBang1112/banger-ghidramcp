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
		GhidraFixture.Session g = GhidraFixture.get().pair("dumpvt");
		Map<String, Map<String, Object>> calls = new LinkedHashMap<>();
		for (String prog : new String[] { "dumpvt_v1.exe", "dumpvt_v2.exe" }) {
			calls.put(
				"search_symbols" + " ".repeat(prog.length() % 7 + (prog.contains("2") ? 1 : 0)),
				Map.of("program", prog, "query", "lambda|A0x|anonymous|`|\\$", "mode", "regex",
					"limit", 60));
		}
		calls.put("vt_list_correlators", Map.of());
		calls.put("vt_create_session", Map.of("source", "dumpvt_v1.exe", "destination",
			"dumpvt_v2.exe", "name", "dump_session"));
		calls.put("vt_run_correlator", Map.of("correlator", "Exact Symbol Name Match"));
		calls.put("vt_run_correlator ", Map.of("correlator", "Exact Function Bytes Match"));
		calls.put("vt_session_info", Map.of());
		calls.put("vt_matches", Map.of("type", "function", "query", "fixture", "unique", true));
		StringBuilder sb = new StringBuilder();
		calls.forEach((tool, args) -> {
			sb.append("===== ").append(tool).append(' ').append(args).append('\n');
			sb.append(g.callRaw(tool.trim(), args).text()).append("\n\n");
		});
		GhidraFixture.Session p = GhidraFixture.get().pair("dump");
		sb.append("===== vt_run_pipeline\n")
				.append(p.call("vt_run_pipeline",
					Map.of("source", "dump_v1.exe", "destination", "dump_v2.exe", "wait_seconds",
						60)))
				.append("\n\n");
		sb.append("===== vt_diff_report (markdown)\n")
				.append(p.call("vt_diff_report", Map.of("wait_seconds", 60)))
				.append("\n");
		Path out = Path.of("build", "it-ghidra", "vt-dump.txt");
		Files.writeString(out, sb.toString());
	}
}
