package banger.mcp.server;

import java.util.List;

import io.modelcontextprotocol.server.McpServer;
import io.modelcontextprotocol.server.McpStatelessServerFeatures;
import io.modelcontextprotocol.server.McpStatelessSyncServer;
import io.modelcontextprotocol.server.transport.HttpServletStatelessServerTransport;
import io.modelcontextprotocol.server.transport.ServerHttpHeaderValidator;
import io.modelcontextprotocol.spec.McpSchema;

/**
 * Serves the tool registry to clients speaking MCP 2025-11-25 and earlier, using the SDK's
 * stateless Streamable HTTP transport (no sessions, POST only).
 */
final class LegacyAdapter implements AutoCloseable {

	private final HttpServletStatelessServerTransport servlet;
	private final McpStatelessSyncServer server;

	LegacyAdapter(ToolRegistry registry, ServerInfo info, String endpoint,
			ServerHttpHeaderValidator headerValidator) {
		this.servlet = HttpServletStatelessServerTransport.builder()
				.messageEndpoint(endpoint)
				.httpHeaderValidator(headerValidator)
				.build();

		List<McpStatelessServerFeatures.SyncToolSpecification> tools = registry.list()
				.stream()
				.map(tool -> McpStatelessServerFeatures.SyncToolSpecification.builder()
						.tool(toSchema(tool))
						.callHandler(
							(ctx, request) -> toResult(registry.invoke(tool, request.arguments())))
						.build())
				.toList();

		this.server = McpServer.sync(servlet)
				.serverInfo(McpSchema.Implementation.builder(info.name(), info.version())
						.title(info.title())
						.description(info.description())
						.build())
				.instructions(info.instructions())
				.capabilities(McpSchema.ServerCapabilities.builder().tools(false).build())
				.tools(tools)
				.build();
	}

	HttpServletStatelessServerTransport servlet() {
		return servlet;
	}

	private static McpSchema.Tool toSchema(ToolDef tool) {
		ToolDef.Hints h = tool.hints();
		return McpSchema.Tool.builder(tool.name(), tool.inputSchema())
				.title(tool.title())
				.description(tool.description())
				.annotations(new McpSchema.ToolAnnotations(tool.title(), h.readOnly(),
					h.destructive(), h.idempotent(), false, null))
				.build();
	}

	private static McpSchema.CallToolResult toResult(ToolResult result) {
		return McpSchema.CallToolResult.builder()
				.addTextContent(result.text())
				.isError(result.isError())
				.build();
	}

	@Override
	public void close() {
		server.close();
	}
}
