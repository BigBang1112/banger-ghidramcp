package banger.mcp.it;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.google.gson.JsonObject;

import banger.mcp.server.ToolResult;

/** run_script on a writable copy of the fixture: inline Java, named scripts, undo, rollback. */
class ScriptToolsIT {

	private static GhidraFixture.Session s;

	@BeforeAll
	static void setUp() throws Exception {
		assumeTrue(GhidraFixture.fixtureAvailable(),
			"fixture not built: run test-fixtures/symbols/build-msvc.bat");
		s = GhidraFixture.get().writable();
	}

	@BeforeEach
	void allowScripts() {
		s.policy.scripts = true;
	}

	@AfterEach
	void resetPolicy() {
		s.policy.writes = true;
		s.policy.destructive = false;
		s.policy.scripts = false;
	}

	/** Runs the script and waits for its job to end; returns the final job status. */
	private static JsonObject run(Map<String, Object> args) {
		JsonObject job = s.json("run_script", args).getAsJsonObject();
		for (int i = 0; i < 20 && "running".equals(job.get("state").getAsString()); i++) {
			job = s.json("job_status",
				Map.of("job_id", job.get("job_id").getAsString(), "wait_seconds", 25))
					.getAsJsonObject();
		}
		return job;
	}

	private static JsonObject done(Map<String, Object> args) {
		JsonObject job = run(args);
		assertEquals("done", job.get("state").getAsString(), job.toString());
		return job.getAsJsonObject("result");
	}

	private static boolean hasLabel(String name) {
		return s.program.getSymbolTable().getSymbols(name).hasNext();
	}

	@Test
	void disabledUnlessTheUserAllowsScripts() {
		s.policy.scripts = false;
		ToolResult r = s.callRaw("run_script", Map.of("source", "println(\"hi\");"));
		assertTrue(r.isError(), r.text());
		assertTrue(r.text().contains("Allow Script Execution"), r.text());
	}

	@Test
	void snippetSeesTheTargetAndPrints() {
		JsonObject r = done(Map.of("target", "fixture::checksum", "source",
			"Function f = getFunctionAt(currentAddress);\nprintln(\"fn=\" + f.getName(true));"));
		assertTrue(r.get("output").getAsString().contains("fn=fixture::checksum"), r.toString());
		assertFalse(r.get("modified").getAsBoolean(), r.toString());
		assertFalse(r.has("undo"), r.toString());
	}

	@Test
	void snippetMayImportMore() {
		JsonObject r = done(Map.of("source",
			"import java.util.stream.Collectors;\n\nprintln(List.of(\"a\", \"b\").stream()" +
				".collect(Collectors.joining(\"+\")));"));
		assertTrue(r.get("output").getAsString().contains("a+b"), r.toString());
	}

	@Test
	void changesAreOneUndoStep() {
		JsonObject r = done(Map.of("target", "main", "source",
			"createLabel(currentAddress, \"mcp_script_label\", true);"));
		assertTrue(r.get("modified").getAsBoolean(), r.toString());
		assertTrue(hasLabel("mcp_script_label"));

		JsonObject u = s.json("undo", Map.of()).getAsJsonObject();
		assertTrue(u.get("undone").getAsString().startsWith("MCP: run_script McpScript"),
			u.toString());
		assertFalse(hasLabel("mcp_script_label"));
	}

	@Test
	void aFailingScriptIsRolledBack() {
		JsonObject job = run(Map.of("target", "main", "source",
			"createLabel(currentAddress, \"mcp_script_failed\", true);\n" +
				"println(\"before\");\nthrow new IllegalStateException(\"boom\");"));
		assertEquals("failed", job.get("state").getAsString(), job.toString());
		String error = job.get("error").getAsString();
		assertTrue(error.contains("boom") && error.contains("rolled back"), error);
		assertTrue(error.contains("IllegalStateException"), error);
		assertTrue(error.contains("before"), "output so far: " + error);
		assertTrue(error.contains("snippet starts at line"), error);
		assertFalse(hasLabel("mcp_script_failed"));
	}

	@Test
	void dryRunRollsBack() {
		JsonObject r = done(Map.of("target", "main", "dry_run", true, "source",
			"createLabel(currentAddress, \"mcp_script_dry\", true);"));
		assertTrue(r.get("would_modify").getAsBoolean(), r.toString());
		assertFalse(r.get("modified").getAsBoolean(), r.toString());
		assertFalse(hasLabel("mcp_script_dry"));
	}

	@Test
	void compileErrorsAreReported() {
		JsonObject job = run(Map.of("source", "int x = ;"));
		assertEquals("failed", job.get("state").getAsString(), job.toString());
		String error = job.get("error").getAsString();
		assertTrue(error.contains("could not be compiled"), error);
		assertTrue(error.contains("snippet starts at line"), error);
	}

	@Test
	void wholeClassGetsItsArguments() {
		String source = """
			import ghidra.app.script.GhidraScript;

			public class ArgsScript extends GhidraScript {
				@Override
				protected void run() throws Exception {
					String first = askString("first", "value");
					println("args=" + String.join(",", getScriptArgs()) + " first=" + first);
				}
			}
			""";
		Map<String, Object> args = new HashMap<>();
		args.put("source", source);
		args.put("args", List.of("a", "b"));
		JsonObject r = done(args);
		assertEquals("ArgsScript.java", r.get("script").getAsString());
		assertTrue(r.get("output").getAsString().contains("args=a,b first=a"), r.toString());
	}

	@Test
	void runsAScriptFromGhidrasScriptDirectories() {
		JsonObject r = done(Map.of("script", "HelloWorldScript"));
		assertEquals("HelloWorldScript.java", r.get("script").getAsString());
		assertTrue(r.get("output").getAsString().contains("Hello World"), r.toString());
	}

	@Test
	void unknownScriptNamesSaySo() {
		JsonObject job = run(Map.of("script", "NoSuchScript.java"));
		assertEquals("failed", job.get("state").getAsString(), job.toString());
		assertTrue(job.get("error").getAsString().contains("No script named"), job.toString());
	}

	@Test
	void needsExactlyOneOfSourceAndScript() {
		ToolResult r = s.callRaw("run_script", Map.of());
		assertTrue(r.isError() && r.text().contains("exactly one"), r.text());
	}
}
