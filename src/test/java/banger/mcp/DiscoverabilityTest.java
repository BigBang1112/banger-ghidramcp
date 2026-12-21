package banger.mcp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Locale;

import org.junit.jupiter.api.Test;

import banger.mcp.ghidra.FixedGhidraEnv;
import banger.mcp.ghidra.GhidraContext;
import banger.mcp.ghidra.GuiGhidraEnv;
import banger.mcp.server.McpServerHost;
import banger.mcp.server.ServerInfo;
import banger.mcp.server.ToolRegistry;
import io.modelcontextprotocol.client.McpClient;
import io.modelcontextprotocol.client.McpSyncClient;
import io.modelcontextprotocol.client.transport.HttpClientStreamableHttpTransport;
import io.modelcontextprotocol.spec.McpSchema;

/**
 * A client should pick this server when a prompt only says "decompile this" or "reverse
 * engineer that". Clients decide from the server's instructions and description, and some
 * (Claude Code) load tools by searching their names and descriptions for keywords. So those
 * texts must keep the words people use.
 */
class DiscoverabilityTest {

	private static void assertMentions(String what, String text, List<String> words) {
		String t = text.toLowerCase(Locale.ROOT);
		for (String w : words) {
			assertTrue(t.contains(w), what + " should mention '" + w + "':\n" + text);
		}
	}

	@Test
	void serverSaysWhatItIsFor() {
		List<String> words = List.of("decompil", "disassembl", "reverse engineer", "binar");
		assertMentions("instructions", BangerMcp.INSTRUCTIONS, words);
		assertMentions("description", ServerInfo.DESCRIPTION, words);
		assertMentions("title", ServerInfo.TITLE, List.of("ghidra", "decompiler"));
		// The prompt need not name a file: the binaries are already in the Ghidra project.
		assertMentions("instructions", BangerMcp.INSTRUCTIONS, List.of("no file path"));
	}

	@Test
	void theRealServerSendsItsIdentity() throws Exception {
		BangerMcp.Server server = BangerMcp.createServer(new FixedGhidraEnv(null, List.of()), 0,
			null, null);
		server.start();
		try {
			HttpClientStreamableHttpTransport transport = HttpClientStreamableHttpTransport
					.builder("http://" + McpServerHost.LOOPBACK + ":" + server.host().port())
					.endpoint(McpServerHost.ENDPOINT)
					.build();
			try (McpSyncClient client = McpClient.sync(transport).build()) {
				McpSchema.InitializeResult init = client.initialize();
				List<String> words = List.of("decompil", "disassembl", "reverse engineer", "binar");
				assertEquals(ServerInfo.TITLE, init.serverInfo().title());
				assertMentions("description", init.serverInfo().description(), words);
				assertMentions("instructions", init.instructions(), words);
				assertMentions("instructions", init.instructions(), List.of("no file path"));
			}
		}
		finally {
			server.stop();
		}
	}

	@Test
	void entryPointToolsUseTheWordsOfARequest() {
		try (GhidraContext ctx = new GhidraContext(new GuiGhidraEnv())) {
			ToolRegistry r = BangerMcp.tools(ctx);
			assertMentions("decompile", r.find("decompile").description(),
				List.of("decompil", "reverse engineering", "what does this function do"));
			assertMentions("disassemble", r.find("disassemble").description(),
				List.of("disassembly", "assembly", "binary"));
			assertMentions("list_programs", r.find("list_programs").description(),
				List.of("decompilation", "reverse engineering", "binaries"));
			assertMentions("current_location", r.find("current_location").description(),
				List.of("decompile"));
		}
	}
}
