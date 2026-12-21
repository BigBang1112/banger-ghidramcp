package banger.mcp.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import io.modelcontextprotocol.client.transport.HttpClientStreamableHttpTransport;
import io.modelcontextprotocol.modern.client.transport.HttpClientMcpTransport;
import io.modelcontextprotocol.spec.McpSchema;

/** End-to-end: real HTTP server, real SDK clients for both protocol generations. */
class McpServerHostTest {

	private static McpServerHost host;

	@BeforeAll
	static void startServer() throws Exception {
		ToolRegistry registry = new ToolRegistry()
				.register(new ToolDef("echo", "Echo", "Echoes 'text'.",
					Schema.object().string("text", "Text to echo").required("text").build(),
					ToolDef.Hints.READ_ONLY, args -> ToolResult.text(args.requireString("text"))))
				.register(new ToolDef("fail", "Fail", "Always fails.", Schema.empty(),
					ToolDef.Hints.READ_ONLY, args -> {
						throw new ToolException("nope");
					}));
		host = new McpServerHost(registry,
			new ServerInfo("test", "1.0", "test server", "Test title", "Test description"), 0);
		host.start();
	}

	@AfterAll
	static void stopServer() {
		host.stop();
	}

	private static String base() {
		return "http://" + McpServerHost.LOOPBACK + ":" + host.port();
	}

	@Test
	void legacyClientListsAndCallsTools() {
		var transport = HttpClientStreamableHttpTransport.builder(base())
				.endpoint(McpServerHost.ENDPOINT)
				.build();
		try (var client = io.modelcontextprotocol.client.McpClient.sync(transport).build()) {
			client.initialize();
			assertNotNull(client.ping());
			List<String> names =
				client.listTools().tools().stream().map(McpSchema.Tool::name).toList();
			assertEquals(List.of("echo", "fail"), names);

			McpSchema.CallToolResult ok = client.callTool(
				McpSchema.CallToolRequest.builder("echo").arguments(Map.of("text", "hi")).build());
			assertFalse(Boolean.TRUE.equals(ok.isError()));
			assertEquals("hi", ((McpSchema.TextContent) ok.content().get(0)).text());

			McpSchema.CallToolResult err = client.callTool(
				McpSchema.CallToolRequest.builder("fail").arguments(Map.of()).build());
			assertTrue(err.isError());
			assertEquals("nope", ((McpSchema.TextContent) err.content().get(0)).text());
		}
	}

	/** Clients choose a server for a task from its identity and instructions. */
	@Test
	void serverIdentityReachesClients() {
		var transport = HttpClientStreamableHttpTransport.builder(base())
				.endpoint(McpServerHost.ENDPOINT)
				.build();
		try (var client = io.modelcontextprotocol.client.McpClient.sync(transport).build()) {
			McpSchema.InitializeResult init = client.initialize();
			assertEquals("Test title", init.serverInfo().title());
			assertEquals("Test description", init.serverInfo().description());
			assertEquals("test server", init.instructions());
		}
		// The 2026-07-28 discover result has no server info, only the instructions.
		var modern = io.modelcontextprotocol.modern.client.McpClient
				.sync(HttpClientMcpTransport.builder(base() + McpServerHost.ENDPOINT).build())
				.build();
		assertEquals("test server", modern.discover().instructions());
	}

	@Test
	void modernClientListsAndCallsTools() {
		var transport = HttpClientMcpTransport.builder(base() + McpServerHost.ENDPOINT).build();
		var client = io.modelcontextprotocol.modern.client.McpClient.sync(transport).build();
		assertEquals("test server", client.discover().instructions());
		List<String> names = client.listTools()
				.list()
				.tools()
				.stream()
				.map(io.modelcontextprotocol.modern.McpSchema.Tool::name)
				.toList();
		assertEquals(List.of("echo", "fail"), names);

		var ok = client.tool("echo").arguments(Map.of("text", "hello")).call();
		assertFalse(Boolean.TRUE.equals(ok.isError()));
		assertEquals("hello",
			((io.modelcontextprotocol.modern.McpSchema.TextContent) ok.content().get(0)).text());
	}

	@Test
	void browserOriginIsRejected() throws Exception {
		HttpRequest req = HttpRequest.newBuilder(URI.create(base() + McpServerHost.ENDPOINT))
				.header("Content-Type", "application/json")
				.header("Accept", "application/json, text/event-stream")
				.header("Origin", "http://evil.example")
				.POST(HttpRequest.BodyPublishers.ofString(
					"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}"))
				.build();
		HttpResponse<String> resp =
			HttpClient.newHttpClient().send(req, HttpResponse.BodyHandlers.ofString());
		assertEquals(403, resp.statusCode());
	}

	@Test
	void bearerTokenIsEnforced() throws Exception {
		McpServerHost secured =
			new McpServerHost(new ToolRegistry(), new ServerInfo("t", "1", "t"), 0)
					.bearerToken("s3cret");
		secured.start();
		try {
			String url =
				"http://" + McpServerHost.LOOPBACK + ":" + secured.port() + McpServerHost.ENDPOINT;
			HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url))
					.header("Content-Type", "application/json")
					.header("Accept", "application/json, text/event-stream")
					.POST(HttpRequest.BodyPublishers
							.ofString("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}"));
			HttpClient http = HttpClient.newHttpClient();
			assertEquals(401,
				http.send(b.build(), HttpResponse.BodyHandlers.ofString()).statusCode());
			assertEquals(401, http.send(b.copy().header("Authorization", "Bearer wrong").build(),
				HttpResponse.BodyHandlers.ofString()).statusCode());
			assertEquals(200, http.send(b.copy().header("Authorization", "Bearer s3cret").build(),
				HttpResponse.BodyHandlers.ofString()).statusCode());
		}
		finally {
			secured.stop();
		}
	}

	@Test
	void foreignHostHeaderIsRejected() throws Exception {
		// java.net.http does not allow overriding Host, so speak raw HTTP/1.1.
		String body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}";
		try (Socket s = new Socket(McpServerHost.LOOPBACK, host.port())) {
			OutputStream out = s.getOutputStream();
			out.write(("POST /mcp HTTP/1.1\r\nHost: attacker.example:" + host.port() + "\r\n" +
				"Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n" +
				"Content-Length: " + body.length() + "\r\nConnection: close\r\n\r\n" + body)
						.getBytes(StandardCharsets.US_ASCII));
			out.flush();
			String status = new BufferedReader(
				new InputStreamReader(s.getInputStream(), StandardCharsets.US_ASCII)).readLine();
			assertTrue(status.contains(" 421 "), status);
		}
	}
}
