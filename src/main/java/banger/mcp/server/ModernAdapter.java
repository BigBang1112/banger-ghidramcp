package banger.mcp.server;

import java.util.List;

import io.modelcontextprotocol.modern.McpSchema.CallToolResult;
import io.modelcontextprotocol.modern.McpSchema.Implementation;
import io.modelcontextprotocol.modern.McpSchema.TextContent;
import io.modelcontextprotocol.modern.McpSchema.Tool;
import io.modelcontextprotocol.modern.McpSchema.ToolAnnotations;
import io.modelcontextprotocol.modern.server.McpRequestContext;
import io.modelcontextprotocol.modern.server.McpServer;
import io.modelcontextprotocol.modern.server.McpSyncResponse;
import io.modelcontextprotocol.modern.server.feature.McpSyncTool;
import io.modelcontextprotocol.modern.server.feature.McpSyncToolRepository;
import io.modelcontextprotocol.modern.server.feature.ToolsFeature;
import io.modelcontextprotocol.modern.server.feature.ToolsPage;
import io.modelcontextprotocol.modern.server.transport.HttpServletMcpTransport;
import io.modelcontextprotocol.server.transport.ServerHttpHeaderValidator;

/**
 * Serves the tool registry to clients speaking the stateless MCP 2026-07-28 revision.
 *
 * <p>The SDK marks this API as subject to change before 3.0, so all use of it stays in this class.
 */
final class ModernAdapter implements AutoCloseable {

	private final HttpServletMcpTransport servlet;

	ModernAdapter(ToolRegistry registry, ServerInfo info, String endpoint,
			ServerHttpHeaderValidator headerValidator) {
		McpServer server = McpServer.builder()
				.serverInfo(Implementation.builder(info.name(), info.version())
						.title(info.title())
						.description(info.description())
						.build())
				.instructions(info.instructions())
				.feature(ToolsFeature.ofSync(new Repository(registry)))
				.build();
		this.servlet = HttpServletMcpTransport.builder(server)
				.endpoint(endpoint)
				.httpHeaderValidator(headerValidator)
				.build();
	}

	HttpServletMcpTransport servlet() {
		return servlet;
	}

	@Override
	public void close() {
		servlet.closeGracefully();
	}

	private static final class Repository implements McpSyncToolRepository {

		private final ToolRegistry registry;

		Repository(ToolRegistry registry) {
			this.registry = registry;
		}

		@Override
		public ToolsPage list(McpRequestContext ctx, String cursor) {
			// The catalog is small and fixed; no cursor is ever handed out.
			return ToolsPage.of(registry.list().stream().map(Repository::toSchema).toList());
		}

		@Override
		public McpSyncTool find(McpRequestContext ctx, String name) {
			ToolDef tool = registry.find(name);
			if (tool == null) {
				return null;
			}
			return McpSyncTool.of(toSchema(tool), (c, request) -> {
				ToolResult result = registry.invoke(tool, request.arguments());
				return McpSyncResponse.result(CallToolResult.builder()
						.content(List.of(TextContent.builder(result.text()).build()))
						.isError(result.isError())
						.build());
			});
		}

		private static Tool toSchema(ToolDef tool) {
			ToolDef.Hints h = tool.hints();
			return Tool.builder(tool.name(), tool.inputSchema())
					.title(tool.title())
					.description(tool.description())
					.annotations(new ToolAnnotations(tool.title(), h.readOnly(), h.destructive(),
						h.idempotent(), false))
					.build();
		}
	}
}
