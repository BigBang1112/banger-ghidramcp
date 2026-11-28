package banger.mcp.server;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/** The set of tools served by the MCP server, plus the shared invocation path. */
public final class ToolRegistry {

	private static final Logger LOG = LogManager.getLogger(ToolRegistry.class);

	private final Map<String, ToolDef> tools = new LinkedHashMap<>();

	public synchronized ToolRegistry register(ToolDef tool) {
		if (tools.putIfAbsent(tool.name(), tool) != null) {
			throw new IllegalArgumentException("Duplicate tool: " + tool.name());
		}
		return this;
	}

	public synchronized List<ToolDef> list() {
		return new ArrayList<>(tools.values());
	}

	public synchronized ToolDef find(String name) {
		return tools.get(name);
	}

	/** Runs a tool and converts every failure into an error result; never throws. */
	public ToolResult invoke(ToolDef tool, Map<String, Object> arguments) {
		try {
			ToolResult result = tool.handler().call(new ToolArgs(arguments));
			return result == null ? ToolResult.text("") : result;
		}
		catch (ToolException e) {
			return ToolResult.error(e.getMessage());
		}
		catch (Exception | LinkageError e) {
			LOG.error("Tool '" + tool.name() + "' failed", e);
			return ToolResult.error("Internal error in tool '" + tool.name() + "': " +
				e.getClass().getSimpleName() + (e.getMessage() == null ? "" : ": " + e.getMessage()));
		}
	}
}
