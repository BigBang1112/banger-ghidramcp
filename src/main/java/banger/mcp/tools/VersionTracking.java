package banger.mcp.tools;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import banger.mcp.ghidra.GhidraContext;
import banger.mcp.server.Schema;
import banger.mcp.server.ToolArgs;
import banger.mcp.server.ToolDef;
import banger.mcp.server.ToolException;
import banger.mcp.server.ToolRegistry;
import banger.mcp.server.ToolResult;

/**
 * The Version Tracking tools behind one entry, version_tracking. Clients load them by calling it
 * without arguments, so their schemas cost nothing in sessions that never compare builds.
 *
 * <p>The tools are not added to the server's own list instead, because the stateless transport
 * for MCP 2025-11-25 and earlier cannot tell a connected client that the list changed.
 */
public final class VersionTracking {

	static final String NAME = "version_tracking";

	/**
	 * Not read-only, so clients ask before calling it, but it edits nothing itself: with writes
	 * off, the tools that only read must still run. Each tool's own hints are checked when it is
	 * called.
	 */
	private static final ToolDef.Hints HINTS = new ToolDef.Hints(false, false, false, false);

	private final GhidraContext ctx;
	/** Created on first use, which also keeps the version tracking classes unloaded until then. */
	private ToolRegistry tools;

	private VersionTracking(GhidraContext ctx) {
		this.ctx = ctx;
	}

	public static void register(ToolRegistry registry, GhidraContext ctx) {
		VersionTracking vt = new VersionTracking(ctx);
		registry.register(new ToolDef(NAME, "Version Tracking",
			"Compares two builds of a program: matches functions of an older, annotated build " +
				"against a newer one, ports names, comments, signatures and types, and reports a " +
				"patch diff. Call it without arguments to load the available tools (vt_*, " +
				"job_status, job_cancel) with their descriptions and argument schemas. Then pass " +
				"'tool' and 'args' to run one.",
			Schema.object()
					.string("tool", "Tool to run, e.g. 'vt_run_pipeline'. Omit to list the tools.")
					.anyObject("args", "Arguments of that tool, following its input_schema.")
					.build(),
			HINTS, args -> vt.call(registry, args)));
	}

	private synchronized ToolRegistry tools() {
		if (tools == null) {
			ToolRegistry r = new ToolRegistry();
			VtTools.register(r, ctx);
			VtPipelineTools.register(r, ctx);
			JobTools.register(r, ctx);
			tools = r;
		}
		return tools;
	}

	private ToolResult call(ToolRegistry registry, ToolArgs args) {
		ToolRegistry vt = tools();
		String name = args.string("tool", "").trim();
		Object raw = args.asMap().get("args");
		if (name.isEmpty()) {
			if (raw != null) {
				throw new ToolException(
					"Pass 'tool' along with 'args', or neither to list the tools.");
			}
			return list(vt);
		}
		ToolDef tool = vt.find(name);
		if (tool == null) {
			throw new ToolException("No Version Tracking tool '" + name + "'. Available: " +
				String.join(", ", vt.list().stream().map(ToolDef::name).toList()) + ".");
		}
		if (raw != null && !(raw instanceof Map)) {
			throw new ToolException("'args' must be an object with the arguments of " + name + ".");
		}
		@SuppressWarnings("unchecked")
		Map<String, Object> toolArgs = raw == null ? Map.of() : (Map<String, Object>) raw;
		// The outer registry's policy is the live one.
		return vt.policy(registry.policy()).invoke(tool, toolArgs);
	}

	private static ToolResult list(ToolRegistry vt) {
		List<Map<String, Object>> rows = new ArrayList<>();
		for (ToolDef tool : vt.list()) {
			Map<String, Object> row = new LinkedHashMap<>();
			row.put("tool", tool.name());
			row.put("description", tool.description());
			row.put("read_only", tool.hints().readOnly());
			row.put("input_schema", tool.inputSchema());
			rows.add(row);
		}
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("usage", "Call " + NAME +
			" with 'tool' and 'args'. Start with vt_preflight, then " +
			"vt_run_pipeline. Long operations return a job_id: poll job_status until it is done.");
		out.put("tools", rows);
		return ToolResult.json(out);
	}
}
