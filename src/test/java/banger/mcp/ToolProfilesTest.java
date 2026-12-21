package banger.mcp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import banger.mcp.ghidra.FixedGhidraEnv;
import banger.mcp.ghidra.GhidraContext;
import banger.mcp.ghidra.GuiGhidraEnv;
import banger.mcp.server.McpServerHost;
import banger.mcp.server.ToolDef;
import io.modelcontextprotocol.client.McpClient;
import io.modelcontextprotocol.client.McpSyncClient;
import io.modelcontextprotocol.client.transport.HttpClientStreamableHttpTransport;
import io.modelcontextprotocol.modern.client.transport.HttpClientMcpTransport;
import io.modelcontextprotocol.spec.McpSchema;

class ToolProfilesTest {

	private static final Set<String> CORE =
		Set.of("list_programs", "program_info", "search_symbols",
			"list_functions", "get_function", "decompile", "disassemble", "xrefs", "batch_annotate",
			"undo", "save_program");

	@Test
	void guiDefaultsToCoreWithNavigation() {
		try (GhidraContext ctx = new GhidraContext(new GuiGhidraEnv())) {
			Set<String> gui = new HashSet<>(CORE);
			gui.addAll(List.of("goto", "current_location"));
			assertEquals(gui, BangerMcp.tools(ctx)
					.list()
					.stream()
					.map(ToolDef::name)
					.collect(Collectors.toSet()));
		}
	}

	@Test
	void headlessServerDefaultsToCore() throws Exception {
		assertHeadlessCatalog(BangerMcp.createServer(new FixedGhidraEnv(null, List.of()), 0,
			null, null), ToolProfile.CORE);
	}

	@ParameterizedTest
	@EnumSource(ToolProfile.class)
	void bothTransportsPublishTheSelectedHeadlessCatalog(ToolProfile profile) throws Exception {
		assertHeadlessCatalog(BangerMcp.createServer(new FixedGhidraEnv(null, List.of()), 0,
			null, null, profile), profile);
	}

	private static void assertHeadlessCatalog(BangerMcp.Server server, ToolProfile profile)
			throws Exception {
		server.start();
		try {
			String base = "http://" + McpServerHost.LOOPBACK + ":" + server.host().port();
			HttpClientStreamableHttpTransport transport =
				HttpClientStreamableHttpTransport.builder(base)
						.endpoint(McpServerHost.ENDPOINT)
						.build();
			Set<String> legacy;
			try (McpSyncClient client = McpClient.sync(transport).build()) {
				client.initialize();
				legacy = client.listTools()
						.tools()
						.stream()
						.map(McpSchema.Tool::name)
						.collect(Collectors.toSet());
			}
			io.modelcontextprotocol.modern.client.McpSyncClient modern =
				io.modelcontextprotocol.modern.client.McpClient.sync(
					HttpClientMcpTransport.builder(server.host().endpoint().toString()).build())
						.build();
			assertEquals(legacy, modern.listTools()
					.list()
					.tools()
					.stream()
					.map(io.modelcontextprotocol.modern.McpSchema.Tool::name)
					.collect(Collectors.toSet()));
			assertTrue(legacy.containsAll(CORE));
			assertTrue(legacy.contains("shutdown"));
			if (profile == ToolProfile.FULL) {
				assertEquals(59, legacy.size());
				assertTrue(
					legacy.containsAll(List.of("current_location", "run_script", "set_comment")));
			}
			else {
				Set<String> extra = new HashSet<>(legacy);
				extra.removeAll(CORE);
				extra.remove("shutdown");
				if (profile == ToolProfile.CORE) {
					assertTrue(extra.isEmpty(), extra.toString());
				}
				else {
					assertTrue(
						extra.containsAll(List.of("job_status", "job_cancel", "vt_run_pipeline")));
					assertFalse(extra.stream()
							.anyMatch(name -> !name.startsWith("vt_") &&
								!name.startsWith("job_")));
				}
			}
		}
		finally {
			server.stop();
		}
	}
}
