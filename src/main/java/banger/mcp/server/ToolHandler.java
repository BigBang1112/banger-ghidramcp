package banger.mcp.server;

/** Implementation of a single MCP tool. */
@FunctionalInterface
public interface ToolHandler {

	/**
	 * Runs the tool.
	 *
	 * @param args the call arguments
	 * @return the result
	 * @throws ToolException for errors the model should see and can act on
	 * @throws Exception     for unexpected failures (reported as an internal tool error)
	 */
	ToolResult call(ToolArgs args) throws Exception;
}
