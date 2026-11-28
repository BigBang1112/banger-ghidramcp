package banger.mcp.tools;

import java.util.List;
import java.util.Map;

import banger.mcp.ghidra.GhidraContext;
import banger.mcp.ghidra.Jobs;
import banger.mcp.server.Schema;
import banger.mcp.server.ToolDef;
import banger.mcp.server.ToolRegistry;
import banger.mcp.server.ToolResult;

/** Status and control of background jobs started by long-running tools. */
public final class JobTools {

	private JobTools() {
	}

	public static void register(ToolRegistry registry, GhidraContext ctx) {
		registry.register(new ToolDef("job_status", "Job status",
			"Progress of a background job (state running/done/failed/cancelled, message, " +
				"progress) and, once done, its result. Pass wait_seconds to wait for completion " +
				"instead of polling. Without job_id, lists recent jobs.",
			Schema.object()
					.string("job_id", "Id returned by the tool that started the job.")
					.integer("wait_seconds",
						"Wait up to this long for the job to finish (0-60, default 0).")
					.build(),
			ToolDef.Hints.READ_ONLY, args -> {
				if (!args.has("job_id")) {
					List<Map<String, Object>> rows = ctx.jobs().list().stream().map(j -> {
						Map<String, Object> d = j.describe();
						d.remove("result"); // keep the listing short
						return d;
					}).toList();
					return ToolResult.json(Map.of("jobs", rows));
				}
				int wait = Math.clamp(args.integer("wait_seconds", 0), 0, 60);
				Jobs.Job j = ctx.jobs().await(args.requireString("job_id"), wait);
				return ToolResult.json(j.describe());
			}));

		registry.register(new ToolDef("job_cancel", "Cancel job",
			"Asks a running job to stop. Work already committed stays.",
			Schema.object().string("job_id", "The job to cancel.").required("job_id").build(),
			new ToolDef.Hints(true, false, true), args -> {
				ctx.jobs().cancel(args.requireString("job_id"));
				return ToolResult.json(ctx.jobs().get(args.requireString("job_id")).describe());
			}));
	}
}
