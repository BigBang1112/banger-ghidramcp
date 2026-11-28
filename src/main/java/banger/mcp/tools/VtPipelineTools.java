package banger.mcp.tools;

import java.util.LinkedHashMap;
import java.util.Map;

import banger.mcp.ghidra.GhidraContext;
import banger.mcp.ghidra.Jobs;
import banger.mcp.server.Schema;
import banger.mcp.server.ToolArgs;
import banger.mcp.server.ToolDef;
import banger.mcp.server.ToolException;
import banger.mcp.server.ToolRegistry;
import banger.mcp.server.ToolResult;
import banger.mcp.vt.DiffReport;
import banger.mcp.vt.Preflight;
import banger.mcp.vt.SymbolsFirstPipeline;
import banger.mcp.vt.VtSessions;
import ghidra.feature.vt.api.db.VTSessionDB;
import ghidra.program.model.listing.Program;

/** Automatic, symbols-first version tracking and the patch-diff report. */
public final class VtPipelineTools {

	private VtPipelineTools() {
	}

	public static void register(ToolRegistry registry, GhidraContext ctx) {
		registry.register(new ToolDef("vt_preflight", "VT preflight",
			"Checks whether two programs can be version-tracked well before starting: same " +
				"language, both analyzed, writable destination, and how well each is " +
				"symbolized. Pass a session, or source and destination.",
			Schema.object()
					.string("session", "An existing session.")
					.string("source", "Source program (instead of session).")
					.string("destination", "Destination program (instead of session).")
					.build(),
			ToolDef.Hints.READ_ONLY, args -> {
				Program[] p = programs(ctx, args);
				return ToolResult.json(Preflight.check(p[0], p[1]));
			}));

		registry.register(new ToolDef("vt_run_pipeline", "Run symbols-first auto VT",
			"Automatic version tracking tuned for builds with symbols. In order: exact mangled " +
				"names, normalized symbol names (ignoring per-build lambda/namespace hashes), " +
				"exact bytes, exact instructions, exact mnemonics, exact data, references, " +
				"implied matches, then conflict resolution. Byte and reference matches are only " +
				"auto-accepted when the names do not contradict them (or look like a rename). " +
				"Everything else is left for review. Pass a session, or source and destination " +
				"to create one. Runs as a job.",
			Schema.object()
					.string("session", "Existing session to extend.")
					.string("source", "Source (old, annotated) program, to create a new session.")
					.string("destination", "Destination (new) program, to create a new session.")
					.string("name", "Name for a new session.")
					.bool("include_data", "Also match data (globals, strings, tables). Default true.")
					.string("min_reference_similarity", "Minimum score to accept a reference-based match (default 0.8).")
					.integer("min_implied_votes", "Accepted matches that must imply a match before it is accepted (default 2).")
					.bool("auto_accept", "Accept confident matches (default true). False only proposes them.")
					.integer("wait_seconds", "Wait up to this long for the job (0-60, default 45).")
					.build(),
			ToolDef.Hints.WRITE, args -> runPipeline(ctx, args)));

		registry.register(new ToolDef("vt_diff_report", "Patch-diff report",
			"Summarizes what changed between the session's builds: accepted function pairs " +
				"classified as identical, relocated_only (only addresses moved), codegen_only " +
				"(same logic, different instructions) or changed. Changed functions are ranked by " +
				"size of change, with calls and strings added/removed and signature changes. Also " +
				"lists functions only in one build and renamed functions. Runs as a job.",
			Schema.object()
					.string("session", "Session (default: the only open one).")
					.choice("format", "markdown (default) or json.", "markdown", "json")
					.integer("max_changed", "How many changed functions to detail (default 50).")
					.bool("include_diffs", "Include each changed function's normalized decompiler diff (json only, default false).")
					.bool("include_thunks", "Count thunks too (default false).")
					.integer("wait_seconds", "Wait up to this long for the job (0-60, default 45).")
					.build(),
			ToolDef.Hints.READ_ONLY, args -> diffReport(ctx, args)));
	}

	private static Program[] programs(GhidraContext ctx, ToolArgs args) {
		if (args.has("session")) {
			VTSessionDB s = VtTools.sessions(ctx).resolve(args.string("session", null));
			return new Program[] { s.getSourceProgram(), s.getDestinationProgram() };
		}
		if (args.has("source") && args.has("destination")) {
			return new Program[] { ctx.programs().resolve(args.requireString("source")),
				ctx.programs().resolve(args.requireString("destination")) };
		}
		VTSessionDB s = VtTools.sessions(ctx).resolve(null);
		return new Program[] { s.getSourceProgram(), s.getDestinationProgram() };
	}

	private static ToolResult runPipeline(GhidraContext ctx, ToolArgs args) throws Exception {
		VtSessions sessions = VtTools.sessions(ctx);
		VTSessionDB s;
		if (!args.has("session") && args.has("source") && args.has("destination")) {
			Program src = ctx.programs().resolve(args.requireString("source"));
			Program dst = ctx.programs().resolve(args.requireString("destination"));
			String name = args.string("name", strip(src.getName()) + "_to_" + strip(dst.getName()));
			s = sessions.create(name, "/", src, dst);
		}
		else {
			s = sessions.resolve(args.string("session", null));
		}
		double minRef;
		try {
			minRef = Double.parseDouble(args.string("min_reference_similarity", "0.8"));
		}
		catch (NumberFormatException e) {
			throw new ToolException("min_reference_similarity must be a number.");
		}
		SymbolsFirstPipeline.Options opt = new SymbolsFirstPipeline.Options(args.bool("include_data", true),
			minRef, Math.max(1, args.integer("min_implied_votes", 2)), args.bool("auto_accept", true));
		VTSessionDB session = s;
		Jobs.Job job = ctx.jobs().submit("vt_run_pipeline: " + s.getName(),
			monitor -> new SymbolsFirstPipeline(session, opt).run(monitor));
		return ToolResult.json(ctx.jobs().await(job.id(), Math.clamp(args.integer("wait_seconds", 45), 0, 60)).describe());
	}

	private static ToolResult diffReport(GhidraContext ctx, ToolArgs args) throws Exception {
		VTSessionDB s = VtTools.sessions(ctx).resolve(args.string("session", null));
		boolean markdown = !"json".equals(args.string("format", "markdown"));
		DiffReport.Options opt = new DiffReport.Options(args.bool("include_thunks", false),
			Math.clamp(args.integer("max_changed", 50), 1, 1000), 200,
			!markdown && args.bool("include_diffs", false));
		Jobs.Job job = ctx.jobs().submit("vt_diff_report: " + s.getName(), monitor -> {
			Map<String, Object> report = DiffReport.build(s, ctx.decompilers(), opt, monitor);
			if (!markdown) {
				return report;
			}
			Map<String, Object> out = new LinkedHashMap<>();
			out.put("summary", report.get("summary"));
			out.put("markdown", DiffReport.markdown(report));
			return out;
		});
		Jobs.Job done = ctx.jobs().await(job.id(), Math.clamp(args.integer("wait_seconds", 45), 0, 60));
		if (markdown && done.state() == Jobs.State.DONE && done.result() instanceof Map<?, ?> r) {
			// Plain markdown reads better than JSON-escaped markdown.
			return ToolResult.text(String.valueOf(r.get("markdown")));
		}
		return ToolResult.json(done.describe());
	}

	private static String strip(String n) {
		int dot = n.lastIndexOf('.');
		return dot > 0 ? n.substring(0, dot) : n;
	}
}
