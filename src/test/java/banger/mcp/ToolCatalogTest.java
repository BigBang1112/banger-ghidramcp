package banger.mcp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Test;

import com.google.gson.Gson;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import banger.mcp.ghidra.FixedGhidraEnv;
import banger.mcp.ghidra.GhidraContext;
import banger.mcp.ghidra.GuiGhidraEnv;
import banger.mcp.server.McpServerHost;
import banger.mcp.server.ToolDef;
import banger.mcp.server.ToolPolicy;
import banger.mcp.server.ToolRegistry;
import banger.mcp.server.ToolResult;
import banger.mcp.vt.VtSessions;
import io.modelcontextprotocol.client.McpClient;
import io.modelcontextprotocol.client.McpSyncClient;
import io.modelcontextprotocol.client.transport.HttpClientStreamableHttpTransport;
import io.modelcontextprotocol.modern.client.transport.HttpClientMcpTransport;
import io.modelcontextprotocol.spec.McpSchema;

class ToolCatalogTest {

	private static final int MAX_CATALOG_CHARS = 16_000;
	private static final Set<String> CORE =
		Set.of("list_programs", "program_info", "search_symbols", "list_functions", "get_function",
			"decompile", "disassemble", "xrefs", "batch_annotate", "undo", "save_program",
			"search_strings", "get_type", "read_memory", "search_memory", "version_tracking");
	private static final Set<String> LAZY = Set.of("vt_list_sessions", "vt_create_session",
		"vt_session_info", "vt_list_correlators", "vt_run_correlator", "vt_matches",
		"vt_match_detail", "vt_set_status", "vt_apply_markup", "vt_save_session", "vt_preflight",
		"vt_run_pipeline", "vt_diff_report", "vt_quality_report", "vt_port_types", "vt_unmatched",
		"job_status", "job_cancel");

	private static Set<String> with(String... names) {
		Set<String> all = new HashSet<>(CORE);
		all.addAll(List.of(names));
		return all;
	}

	private static ToolResult versionTracking(ToolRegistry registry, Map<String, Object> args) {
		return registry.invoke(registry.find("version_tracking"), args);
	}

	@Test
	void guiServesCoreWithNavigation() {
		try (GhidraContext ctx = new GhidraContext(new GuiGhidraEnv())) {
			assertEquals(with("goto", "current_location"), BangerMcp.tools(ctx)
					.list()
					.stream()
					.map(ToolDef::name)
					.collect(Collectors.toSet()));
		}
	}

	/** Every client pays for the tool list in every session, so it has a budget. */
	@Test
	void theToolListStaysSmall() {
		try (GhidraContext ctx = new GhidraContext(new GuiGhidraEnv())) {
			int total = 0;
			for (ToolDef tool : BangerMcp.tools(ctx).list()) {
				int chars = new Gson().toJson(Map.of("name", tool.name(), "title", tool.title(),
					"description", tool.description(), "inputSchema", tool.inputSchema())).length();
				System.out.println(tool.name() + " " + chars);
				total += chars;
			}
			System.out.println("total " + total);
			assertTrue(total <= MAX_CATALOG_CHARS, "the tool list has " + total +
				" characters. Shorten descriptions or drop a tool before raising the budget.");
		}
	}

	@Test
	void bothTransportsServeTheSameHeadlessCatalogAndLoadVersionTracking() throws Exception {
		BangerMcp.Server server =
			BangerMcp.createServer(new FixedGhidraEnv(null, List.of()), 0, null, null);
		server.start();
		try {
			HttpClientStreamableHttpTransport transport = HttpClientStreamableHttpTransport
					.builder("http://" + McpServerHost.LOOPBACK + ":" + server.host().port())
					.endpoint(McpServerHost.ENDPOINT)
					.build();
			try (McpSyncClient client = McpClient.sync(transport).build()) {
				client.initialize();
				assertEquals(with("shutdown"), client.listTools()
						.tools()
						.stream()
						.map(McpSchema.Tool::name)
						.collect(Collectors.toSet()));
				McpSchema.CallToolResult loaded = client.callTool(
					McpSchema.CallToolRequest.builder("version_tracking")
							.arguments(Map.of())
							.build());
				assertTrue(((McpSchema.TextContent) loaded.content().get(0)).text()
						.contains("vt_run_pipeline"));
			}
			io.modelcontextprotocol.modern.client.McpSyncClient modern =
				io.modelcontextprotocol.modern.client.McpClient.sync(
					HttpClientMcpTransport.builder(server.host().endpoint().toString()).build())
						.build();
			assertEquals(with("shutdown"), modern.listTools()
					.list()
					.tools()
					.stream()
					.map(io.modelcontextprotocol.modern.McpSchema.Tool::name)
					.collect(Collectors.toSet()));
		}
		finally {
			server.stop();
		}
	}

	@Test
	void versionTrackingListsItsToolsWithSchemas() {
		try (GhidraContext ctx = new GhidraContext(new FixedGhidraEnv(null, List.of()))) {
			ToolResult r = versionTracking(BangerMcp.tools(ctx), Map.of());
			assertFalse(r.isError(), r.text());
			Set<String> names = new HashSet<>();
			for (JsonElement e : JsonParser.parseString(r.text())
					.getAsJsonObject()
					.getAsJsonArray("tools")) {
				JsonObject tool = e.getAsJsonObject();
				names.add(tool.get("tool").getAsString());
				assertFalse(tool.get("description").getAsString().isBlank());
				assertEquals("object",
					tool.getAsJsonObject("input_schema").get("type").getAsString());
			}
			assertEquals(LAZY, names);
			assertEquals(null, ctx.existingService(VtSessions.class),
				"listing the tools opens nothing");
		}
	}

	@Test
	void versionTrackingRunsToolsAndExplainsMistakes() {
		try (GhidraContext ctx = new GhidraContext(new FixedGhidraEnv(null, List.of()))) {
			ToolRegistry registry = BangerMcp.tools(ctx);
			ToolResult jobs = versionTracking(registry, Map.of("tool", "job_status"));
			assertFalse(jobs.isError(), jobs.text());
			assertTrue(jobs.text().contains("jobs"), jobs.text());

			ToolResult unknown = versionTracking(registry, Map.of("tool", "vt_nope"));
			assertTrue(unknown.isError() && unknown.text().contains("vt_run_pipeline"),
				unknown.text());
			ToolResult core = versionTracking(registry, Map.of("tool", "decompile"));
			assertTrue(core.isError(), core.text());
			ToolResult noTool = versionTracking(registry, Map.of("args", Map.of()));
			assertTrue(noTool.isError() && noTool.text().contains("'tool'"), noTool.text());
			ToolResult badArgs =
				versionTracking(registry, Map.of("tool", "job_status", "args", "job-1"));
			assertTrue(badArgs.isError() && badArgs.text().contains("must be an object"),
				badArgs.text());
		}
	}

	/** Each tool answers to the live policy, not the entry that runs it. */
	@Test
	void writesOffBlocksVersionTrackingEditsButNotReads() {
		try (GhidraContext ctx = new GhidraContext(new FixedGhidraEnv(null, List.of()))) {
			ToolRegistry registry = BangerMcp.tools(ctx);
			assertFalse(versionTracking(registry, Map.of("tool", "job_status")).isError());
			registry.policy(new ToolPolicy() {
				@Override
				public boolean allowWrites() {
					return false;
				}

				@Override
				public boolean allowDestructive() {
					return false;
				}
			});
			assertFalse(versionTracking(registry, Map.of("tool", "job_status")).isError());
			ToolResult edit = versionTracking(registry, Map.of("tool", "vt_run_pipeline"));
			assertTrue(edit.isError() && edit.text().contains("write operations are disabled"),
				edit.text());
		}
	}
}
