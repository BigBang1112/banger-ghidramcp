package banger.mcp.server;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Predicate;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/** The set of tools served by the MCP server, plus the shared invocation path. */
public final class ToolRegistry {

	private static final Logger LOG = LogManager.getLogger(ToolRegistry.class);

	private final Map<String, ToolDef> tools = new LinkedHashMap<>();
	private final Predicate<String> advertised;

	public ToolRegistry() {
		this(name -> true);
	}

	/** Creates a registry that registers only tools accepted by the selected catalog. */
	public ToolRegistry(Predicate<String> advertised) {
		this.advertised = advertised;
	}

	public synchronized ToolRegistry register(ToolDef tool) {
		if (advertised.test(tool.name()) && tools.putIfAbsent(tool.name(), tool) != null) {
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

	/** Safety net only; tools page their own output well below this. */
	static final int MAX_RESULT_CHARS = 200_000;

	private final AtomicLong calls = new AtomicLong();
	private volatile ToolPolicy policy = ToolPolicy.DEFAULT;

	public ToolRegistry policy(ToolPolicy p) {
		this.policy = p == null ? ToolPolicy.DEFAULT : p;
		return this;
	}

	public ToolPolicy policy() {
		return policy;
	}

	/** Number of tool calls served so far. */
	public long callCount() {
		return calls.get();
	}

	/** Runs a tool and converts every failure into an error result; never throws. */
	public ToolResult invoke(ToolDef tool, Map<String, Object> arguments) {
		calls.incrementAndGet();
		try {
			policy.check(tool);
			ToolResult result = tool.handler().call(new ToolArgs(arguments));
			if (result == null) {
				return ToolResult.text("");
			}
			if (result.text().length() > MAX_RESULT_CHARS) {
				return new ToolResult(result.text().substring(0, MAX_RESULT_CHARS) +
					"\n[truncated: result exceeded " + MAX_RESULT_CHARS +
					" characters; narrow the request or use limit/cursor]", result.isError());
			}
			return result;
		}
		catch (ToolException e) {
			return ToolResult.error(e.getMessage());
		}
		catch (Exception | LinkageError e) {
			LOG.error("Tool '" + tool.name() + "' failed", e);
			return ToolResult.error("Internal error in tool '" + tool.name() + "': " +
				e.getClass().getSimpleName() +
				(e.getMessage() == null ? "" : ": " + e.getMessage()));
		}
	}
}
