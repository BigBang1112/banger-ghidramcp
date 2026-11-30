package banger.mcp.tools;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import banger.mcp.ghidra.GhidraContext;
import banger.mcp.ghidra.Jobs;
import banger.mcp.ghidra.Writes;
import banger.mcp.server.Page;
import banger.mcp.server.Schema;
import banger.mcp.server.ToolArgs;
import banger.mcp.server.ToolDef;
import banger.mcp.server.ToolException;
import banger.mcp.server.ToolRegistry;
import banger.mcp.server.ToolResult;
import banger.mcp.vt.DiffReport;
import banger.mcp.vt.Preflight;
import banger.mcp.vt.QualityReport;
import banger.mcp.vt.SymbolsFirstPipeline;
import banger.mcp.vt.TypePorter;
import banger.mcp.vt.UnmatchedCache;
import banger.mcp.vt.UnmatchedSuggestions;
import banger.mcp.vt.VtSessions;
import ghidra.feature.vt.api.db.VTSessionDB;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.Program;

/** Automatic, symbols-first version tracking and the patch-diff report. */
public final class VtPipelineTools {

	private VtPipelineTools() {
	}

	public static void register(ToolRegistry registry, GhidraContext ctx) {
		registry.register(new ToolDef("vt_preflight", "VT preflight",
			"Checks whether two programs can be version-tracked well before starting: both " +
				"analyzed, writable destination, how well each is symbolized, and whether they are " +
				"different architectures (for example x86-64 and x86), which selects the " +
				"cross-architecture profile. Pass a session, or source and destination.",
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
				"exact bytes, exact instructions, exact mnemonics, vtable slots, rare string " +
				"references, exact data, references, implied matches, BSim similarity proposals, " +
				"then conflict resolution. Code, vtable and reference matches are only " +
				"auto-accepted when the names do not contradict them (or look like a rename). " +
				"Between architectures (x86-64 and x86, detected automatically) the byte, " +
				"instruction and mnemonic steps are skipped and MSVC mangled names are compared " +
				"without __ptr64 and calling conventions. Everything else is left for review. " +
				"Pass a session, or source and destination to create one. Runs as a job.",
			Schema.object()
					.string("session", "Existing session to extend.")
					.string("source", "Source (old, annotated) program, to create a new session.")
					.string("destination", "Destination (new) program, to create a new session.")
					.string("name", "Name for a new session.")
					.bool("include_data",
						"Also match data (globals, strings, tables). Default true.")
					.string("min_reference_similarity",
						"Minimum score to accept a reference-based match (default 0.8).")
					.integer("min_implied_votes",
						"Accepted matches that must imply a match before it is accepted (default 2).")
					.bool("auto_accept",
						"Accept confident matches (default true). False only proposes them.")
					.bool("bsim",
						"Add BSim similarity proposals for review (never auto-accepted; default true).")
					.choice("profile",
						"auto (default: cross_arch when the languages differ), same_arch or cross_arch.",
						"auto", "same_arch", "cross_arch")
					.integer("wait_seconds", Jobs.WAIT_DOC)
					.build(),
			ToolDef.Hints.WRITE, args -> runPipeline(ctx, args)));

		registry.register(new ToolDef("vt_diff_report", "Patch-diff report",
			"Summarizes what changed between the session's builds: accepted function pairs " +
				"classified as identical, relocated_only (only addresses moved), codegen_only " +
				"(same logic, different instructions) or changed. Changed functions are ranked by " +
				"size of change, with calls and strings added/removed and signature changes. Also " +
				"lists functions only in one build and renamed functions. Between architectures, " +
				"code is not compared: pairs are consistent (same calls and strings through the " +
				"matches) or changed. Runs as a job.",
			Schema.object()
					.string("session", "Session (default: the only open one).")
					.choice("format", "markdown (default) or json.", "markdown", "json")
					.integer("max_changed", "How many changed functions to detail (default 50).")
					.bool("include_diffs",
						"Include each changed function's normalized decompiler diff (json only, default false).")
					.bool("include_thunks", "Count thunks too (default false).")
					.integer("wait_seconds", Jobs.WAIT_DOC)
					.build(),
			ToolDef.Hints.READ_ONLY, args -> diffReport(ctx, args)));

		registry.register(new ToolDef("vt_quality_report", "VT quality report",
			"How trustworthy is each kind of non-name evidence for this pair of builds? Uses the " +
				"symbol names as ground truth, replays exact bytes / instructions / mnemonics / data " +
				"matching blind, and reports precision and recall by function size. With a session, " +
				"also lists accepted matches that contradict the names. Use it to decide what to " +
				"auto-accept and what to review. Runs as a job.",
			Schema.object()
					.string("session", "Session to audit (its programs are evaluated).")
					.string("source", "Source program (instead of session).")
					.string("destination", "Destination program (instead of session).")
					.integer("wait_seconds", Jobs.WAIT_DOC)
					.build(),
			ToolDef.Hints.READ_ONLY, args -> {
				VTSessionDB s =
					args.has("session") || !(args.has("source") && args.has("destination"))
							? VtTools.sessions(ctx).resolve(args.string("session", null))
							: null;
				Program[] p =
					s != null ? new Program[] { s.getSourceProgram(), s.getDestinationProgram() }
							: programs(ctx, args);
				Jobs.Job job = ctx.jobs()
						.submit("vt_quality_report",
							monitor -> QualityReport.build(p[0], p[1], s, monitor));
				return ToolResult.json(ctx.jobs()
						.await(job.id(),
							Jobs.waitSeconds(
								args.integer("wait_seconds", Jobs.DEFAULT_WAIT_SECONDS)))
						.describe());
			}));

		registry.register(new ToolDef("vt_port_types", "Port data types",
			"Copies structures, unions, typedefs and enums from the source program to the " +
				"destination and recomputes their layout for the destination's pointer size and " +
				"alignment, for version tracking between x86-64 and x86 (Ghidra's copy keeps byte " +
				"offsets, which breaks every struct with a pointer in it). Fields are kept in order; " +
				"pointers become destination-sized; nested and pointed-to types are ported too. " +
				"A #pragma pack layout is ported with the same packing. A struct with undefined " +
				"bytes between its fields (a partly recovered class) keeps only the fields before " +
				"the first gap, since what follows has no known offset on the destination: it is " +
				"reported as partial with fields_not_ported, and its size is a lower bound. " +
				"Reports each composite's size and moved fields, and flags pointer-sized unknown " +
				"fields. Types that already exist in the " +
				"destination are kept unless overwrite is set. A different kind of type at the " +
				"same path (an enum where a struct is ported) is kept too: the ported type is " +
				"added as '<name>.conflict' and listed under collisions. Use dry_run to see the " +
				"result first.",
			Schema.object()
					.string("session",
						"Session whose programs to use (default: the only open one).")
					.string("source", "Source program (instead of session).")
					.string("destination", "Destination program (instead of session).")
					.array("types", "Type names or full paths ('/fixture.pdb/fixture/Packet').",
						Map.of("type", "string"))
					.string("category",
						"Instead of types: every composite, typedef and enum in this source category.")
					.bool("recursive", "With category: include subcategories (default true).")
					.bool("overwrite",
						"Replace types that already exist in the destination (destructive; default false).")
					.bool("dry_run", "Compute and report, then roll back (default false).")
					.build(),
			ToolDef.Hints.WRITE, args -> portTypes(ctx, args)));

		registry.register(new ToolDef("vt_unmatched", "Unmatched functions",
			"Functions with no accepted match, largest first, each with ranked candidates from the " +
				"other build and the reasons: proposals from correlators, call-graph position " +
				"(called from the counterpart of its caller, or calling the counterpart of its " +
				"callee), similar names, and size. Accept a candidate with vt_set_status " +
				"{action: accept, matches: [\"<source>-><destination>\"]}. Paged. Large sessions " +
				"take a while to compute: that runs as a job, and the call returns its job_id " +
				"if it is not done in wait_seconds; call vt_unmatched again with the same " +
				"arguments when it is. The list is kept while you page through it with cursor; " +
				"rows matched meanwhile are marked now_matched_to, candidates matched elsewhere " +
				"now_matched. The first call after a computation finishes returns its result even " +
				"if the session changed meanwhile; after that, a call without cursor recomputes " +
				"it if the session changed.",
			Schema.object()
					.string("session", "Session (default: the only open one).")
					.choice("side",
						"Which build's unmatched functions. Default destination (what is new).",
						"destination", "source")
					.integer("candidates", "Candidates per function (default 3, max 10).")
					.bool("with_candidates",
						"Only functions that have at least one candidate (default false).")
					.integer("wait_seconds", Jobs.WAIT_DOC)
					.paging(50)
					.build(),
			ToolDef.Hints.READ_ONLY, args -> unmatched(ctx, args)));
	}

	private static ToolResult unmatched(GhidraContext ctx, ToolArgs args) throws Exception {
		VTSessionDB s = VtTools.sessions(ctx).resolve(args.string("session", null));
		boolean source = "source".equals(args.string("side", "destination"));
		int perFunction = Math.clamp(args.integer("candidates", 3), 1, 10);
		UnmatchedCache cache = ctx.service(UnmatchedCache.class, UnmatchedCache::new);
		String key = UnmatchedCache.key(source, perFunction);
		// Continuing a listing (cursor) keeps it as it was; starting one wants it current.
		boolean continuing = args.has("cursor");
		Jobs.Job job;
		synchronized (cache) {
			UnmatchedSuggestions.Result r = cache.result(s, key);
			if (r != null && (continuing || !cache.delivered(s, key) ||
				r.stamp.equals(UnmatchedSuggestions.stamp(s)))) {
				cache.markDelivered(s, key);
				return ToolResult.json(unmatchedPage(s, r, args));
			}
			job = cache.running(s, key);
			if (job == null) {
				job = ctx.jobs().submit("vt_unmatched", monitor -> {
					UnmatchedSuggestions.Result built =
						UnmatchedSuggestions.build(s, source, perFunction, monitor);
					cache.put(s, key, built);
					Map<String, Object> done = new LinkedHashMap<>();
					done.put("unmatched", built.rows.size());
					done.put("with_candidates", built.withCandidates().size());
					done.put("next", "Call vt_unmatched again with the same arguments.");
					return done;
				});
				cache.running(s, key, job);
			}
		}
		job = ctx.jobs()
				.await(job.id(),
					Jobs.waitSeconds(args.integer("wait_seconds", Jobs.DEFAULT_WAIT_SECONDS)));
		UnmatchedSuggestions.Result r = cache.result(s, key);
		if (job.state() == Jobs.State.DONE && r != null) {
			cache.markDelivered(s, key);
			return ToolResult.json(unmatchedPage(s, r, args));
		}
		Map<String, Object> status = job.describe();
		if (job.isRunning()) {
			status.put("then", "When job_status says done, call vt_unmatched again with the " +
				"same arguments.");
		}
		return ToolResult.json(status);
	}

	private static Map<String, Object> unmatchedPage(VTSessionDB s, UnmatchedSuggestions.Result r,
			ToolArgs args) {
		List<UnmatchedSuggestions.Row> rows =
			args.bool("with_candidates", false) ? r.withCandidates() : r.rows;
		Map<String, Object> extras = new LinkedHashMap<>();
		extras.put("side", r.source ? "source" : "destination");
		extras.put("computed_seconds_ago", (System.currentTimeMillis() - r.builtAt) / 1000);
		if (!r.stamp.equals(UnmatchedSuggestions.stamp(s))) {
			extras.put("changed_since", "The session changed since this list was computed. " +
				"Call without cursor to recompute it.");
		}
		return Page.of("unmatched", rows.size(),
			i -> UnmatchedSuggestions.render(s, r, rows.get(i)), args, extras, 50);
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
		SymbolsFirstPipeline.Options opt =
			new SymbolsFirstPipeline.Options(args.bool("include_data", true),
				minRef, Math.max(1, args.integer("min_implied_votes", 2)),
				args.bool("auto_accept", true),
				args.bool("bsim", true),
				SymbolsFirstPipeline.Profile.parse(args.string("profile", "auto")));
		VTSessionDB session = s;
		Jobs.Job job = ctx.jobs()
				.submit("vt_run_pipeline: " + s.getName(),
					monitor -> new SymbolsFirstPipeline(session, opt).run(monitor));
		return ToolResult.json(ctx.jobs()
				.await(job.id(),
					Jobs.waitSeconds(args.integer("wait_seconds", Jobs.DEFAULT_WAIT_SECONDS)))
				.describe());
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
		Jobs.Job done =
			ctx.jobs()
					.await(job.id(),
						Jobs.waitSeconds(args.integer("wait_seconds", Jobs.DEFAULT_WAIT_SECONDS)));
		if (markdown && done.state() == Jobs.State.DONE && done.result() instanceof Map<?, ?> r) {
			// Plain markdown reads better than JSON-escaped markdown.
			return ToolResult.text(String.valueOf(r.get("markdown")));
		}
		return ToolResult.json(done.describe());
	}

	private static ToolResult portTypes(GhidraContext ctx, ToolArgs args) {
		Program[] p = programs(ctx, args);
		boolean overwrite = args.bool("overwrite", false);
		boolean dryRun = args.bool("dry_run", false);
		if (overwrite && !dryRun) {
			ctx.policy().requireDestructive("vt_port_types with overwrite");
		}
		TypePorter porter = new TypePorter(p[0], p[1], overwrite);
		List<DataType> roots;
		if (args.asMap().get("types") instanceof List<?> names && !names.isEmpty()) {
			roots = porter.find(names.stream().map(String::valueOf).toList());
		}
		else if (args.has("category")) {
			roots = porter.inCategory(args.requireString("category"), args.bool("recursive", true));
		}
		else {
			throw new ToolException("Pass types (names or paths) or a category.");
		}
		Program dst = p[1];
		// A dry run ports for real and then rolls back, so the report matches a real run.
		return Writes.run(dst, "port " + roots.size() + " types from " + p[0].getName(), !dryRun,
			() -> {
				Map<String, Object> out = new LinkedHashMap<>();
				out.put("source", p[0].getDomainFile().getPathname());
				out.put("destination", dst.getDomainFile().getPathname());
				out.put("dry_run", dryRun);
				out.putAll(porter.port(roots));
				return ToolResult.json(out);
			});
	}

	private static String strip(String n) {
		int dot = n.lastIndexOf('.');
		return dot > 0 ? n.substring(0, dot) : n;
	}
}
