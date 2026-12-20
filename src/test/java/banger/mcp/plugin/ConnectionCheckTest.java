package banger.mcp.plugin;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.net.URI;

import org.junit.jupiter.api.Test;

import banger.mcp.plugin.ConnectionCheck.Result;
import banger.mcp.server.McpServerHost;
import banger.mcp.server.ServerInfo;
import banger.mcp.server.ToolRegistry;

class ConnectionCheckTest {

	@Test
	void distinguishesSuccessfulHandshakeFromAuthenticationAndReachabilityFailures()
			throws Exception {
		String token = "test-token";
		McpServerHost host = new McpServerHost(new ToolRegistry(),
			new ServerInfo(ServerInfo.NAME, "1", ""), 0).bearerToken(token);
		host.start();
		URI endpoint = host.endpoint();
		try {
			assertEquals(Result.CONNECTED, ConnectionCheck.check(endpoint, token));
			assertEquals(Result.AUTH_REQUIRED, ConnectionCheck.check(endpoint, null));
			assertEquals(Result.AUTH_REJECTED, ConnectionCheck.check(endpoint, "wrong-token"));
			assertEquals(Result.INVALID_TOKEN, ConnectionCheck.check(endpoint, "bad\ntoken"));
		}
		finally {
			host.stop();
		}
		assertEquals(Result.UNREACHABLE, ConnectionCheck.check(endpoint, token));
	}

	@Test
	void distinguishesAnUnexpectedEndpointFromAnotherMcpServer() throws Exception {
		McpServerHost host =
			new McpServerHost(new ToolRegistry(), new ServerInfo("other", "1", ""), 0);
		host.start();
		try {
			assertEquals(Result.WRONG_SERVER, ConnectionCheck.check(host.endpoint(), null));
			assertEquals(Result.PROTOCOL_ERROR,
				ConnectionCheck.check(host.endpoint().resolve("/"), null));
		}
		finally {
			host.stop();
		}
	}
}
