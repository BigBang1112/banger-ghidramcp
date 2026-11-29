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
			"Progress of a background job (state running/cancelling/done/failed/cancelled, " +
				"message, progress, current step) and, once done, its result. Pass wait_seconds " +
				"to wait for completion, and call again while it is still running: version " +
				"tracking jobs can take many minutes. seconds_since_activity is how long ago the " +
				"job last reported; a job is not stuck just because its message stays the same. " +
				"Without job_id, lists recent jobs.",
			Schema.object()
					.string("job_id", "Id returned by the tool that started the job.")
					.integer("wait_seconds",
						"Wait up to this long for the job to finish (0-" + Jobs.MAX_WAIT_SECONDS +
							", default 0).")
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
				int wait = Jobs.waitSeconds(args.integer("wait_seconds", 0));
				Jobs.Job j = ctx.jobs().await(args.requireString("job_id"), wait);
				return ToolResult.json(j.describe());
			}));

		registry.register(new ToolDef("job_cancel", "Cancel job",
			"Asks a running job to stop. It reports state cancelling until it reaches its next " +
				"check, then cancelled. Work already committed stays: for vt_run_pipeline, every " +
				"finished step; the step in progress is rolled back.",
			Schema.object().string("job_id", "The job to cancel.").required("job_id").build(),
			new ToolDef.Hints(true, false, true), args -> {
				ctx.jobs().cancel(args.requireString("job_id"));
				return ToolResult.json(ctx.jobs().get(args.requireString("job_id")).describe());
			}));
	}
}
