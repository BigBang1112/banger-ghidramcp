package banger.mcp.tools;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;

import banger.mcp.ghidra.DecompilerPool.Decompiled;
import banger.mcp.ghidra.Fmt;
import banger.mcp.ghidra.GhidraContext;
import banger.mcp.ghidra.Jobs;
import banger.mcp.ghidra.Targets;
import banger.mcp.ghidra.Writes;
import banger.mcp.server.Page;
import banger.mcp.server.Schema;
import banger.mcp.server.ToolArgs;
import banger.mcp.server.ToolDef;
import banger.mcp.server.ToolException;
import banger.mcp.server.ToolRegistry;
import banger.mcp.server.ToolResult;
import banger.mcp.vt.CrossArchMarkup;
import banger.mcp.vt.LineDiff;
import banger.mcp.vt.Preflight;
import banger.mcp.vt.VtOps;
import banger.mcp.vt.VtSessions;
import ghidra.feature.vt.api.db.VTSessionDB;
import ghidra.feature.vt.api.main.VTAssociation;
import ghidra.feature.vt.api.main.VTAssociationManager;
import ghidra.feature.vt.api.main.VTAssociationStatus;
import ghidra.feature.vt.api.main.VTAssociationType;
import ghidra.feature.vt.api.main.VTMarkupItem;
import ghidra.feature.vt.api.main.VTMarkupItemApplyActionType;
import ghidra.feature.vt.api.main.VTMatch;
import ghidra.feature.vt.api.main.VTMatchSet;
import ghidra.feature.vt.api.main.VTProgramCorrelator;
import ghidra.feature.vt.api.main.VTProgramCorrelatorFactory;
import ghidra.feature.vt.api.markuptype.DataTypeMarkupType;
import ghidra.feature.vt.api.markuptype.EolCommentMarkupType;
import ghidra.feature.vt.api.markuptype.FunctionNameMarkupType;
import ghidra.feature.vt.api.markuptype.FunctionSignatureMarkupType;
import ghidra.feature.vt.api.markuptype.LabelMarkupType;
import ghidra.feature.vt.api.markuptype.PlateCommentMarkupType;
import ghidra.feature.vt.api.markuptype.PostCommentMarkupType;
import ghidra.feature.vt.api.markuptype.PreCommentMarkupType;
import ghidra.feature.vt.api.markuptype.RepeatableCommentMarkupType;
import ghidra.feature.vt.api.markuptype.VTMarkupType;
import ghidra.feature.vt.api.util.VTOptions;
import ghidra.feature.vt.gui.plugin.AddressCorrelatorManager;
import ghidra.feature.vt.gui.util.VTMatchApplyChoices;
import ghidra.feature.vt.gui.util.VTOptionDefines;
import ghidra.framework.model.DomainFile;
import ghidra.framework.options.OptionType;
import ghidra.framework.options.ToolOptions;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.classfinder.ClassSearcher;
import ghidra.util.task.TaskMonitor;

/**
 * Version tracking over MCP: sessions, correlators (as background jobs), match review,
 * accept/reject and markup transfer from the source (annotated) program to the destination.
 */
public final class VtTools {

	private static final int MAX_BULK = 5000;

	private VtTools() {
	}

	static VtSessions sessions(GhidraContext ctx) {
		return ctx.service(VtSessions.class, () -> new VtSessions(ctx));
	}

	private static Schema session(Schema s) {
		return s.string("session",
			"Version tracking session (project path or name). Defaults to the only open session.");
	}

	private static Schema matchSelection(Schema s) {
		return s.array("matches", "Match ids 'source->destination' as returned by vt_matches.",
			Map.of("type", "string"))
				.anyObject("filter", "Instead of 'matches': select by the vt_matches filters " +
					"(status, type, correlator, min_similarity, min_confidence, query).");
	}

	public static void register(ToolRegistry registry, GhidraContext ctx) {
		registry.register(new ToolDef("vt_list_sessions", "List VT sessions",
			"Version tracking sessions in the project, and which are open in this server.",
			Schema.empty(), ToolDef.Hints.READ_ONLY, args -> listSessions(ctx)));

		registry.register(new ToolDef("vt_create_session", "Create VT session",
			"Creates a version tracking session that matches 'source' (the older, annotated " +
				"build) against 'destination' (the newer build that receives the markup), and " +
				"saves it in the project. Both must be analyzed programs in the project.",
			Schema.object()
					.string("source", "Source program (project path or name).")
					.string("destination", "Destination program (project path or name).")
					.string("name", "Session name (default '<source>_to_<destination>').")
					.string("folder", "Project folder for the session (default '/').")
					.required("source", "destination")
					.build(),
			ToolDef.Hints.WRITE, args -> createSession(ctx, args)));

		registry.register(new ToolDef("vt_session_info", "VT session info",
			"Opens a session from the project if needed, and returns its source, destination, " +
				"match sets (one per correlator run) and association counts by status.",
			session(Schema.object()).build(),
			ToolDef.Hints.READ_ONLY,
			args -> ToolResult.json(info(sessions(ctx).resolve(args.string("session", null))))));

		registry.register(new ToolDef("vt_list_correlators", "List correlators",
			"Available match algorithms with their options. Typical order for symbolized builds: " +
				"'Exact Symbol Name Match', 'Exact Function Bytes Match', 'Exact Function " +
				"Instructions Match', 'Exact Data Match', then reference-based correlators.",
			Schema.empty(), ToolDef.Hints.READ_ONLY, args -> listCorrelators()));

		registry.register(new ToolDef("vt_run_correlator", "Run correlator",
			"Runs one correlator over the session as a background job and stores its matches as a " +
				"new match set. By default functions and data already in accepted matches are " +
				"skipped. Returns a job_id; pass wait_seconds to wait for the result.",
			session(Schema.object())
					.string("correlator",
						"Correlator name from vt_list_correlators (case-insensitive; a unique substring works).")
					.anyObject("options",
						"Correlator options to override, by name, e.g. {\"Minimum Function Size\": 10}.")
					.bool("exclude_accepted",
						"Skip functions/data already accepted (default true).")
					.integer("wait_seconds", Jobs.WAIT_DOC)
					.required("correlator")
					.build(),
			ToolDef.Hints.WRITE, args -> runCorrelator(ctx, args)));

		registry.register(new ToolDef("vt_matches", "List matches",
			"Lists matches with similarity and confidence scores. Filter by status " +
				"(available/accepted/rejected/blocked), type (function/data), correlator, minimum " +
				"scores, or a name substring. Match ids 'source->destination' are used by the " +
				"other vt_ tools. Paged.",
			filters(session(Schema.object()))
					.choice("sort", "Default similarity (highest first).", "similarity",
						"confidence", "source_address")
					.bool("unique",
						"One row per source/destination pair, keeping the best-scored correlator (default false).")
					.paging(100)
					.build(),
			ToolDef.Hints.READ_ONLY, args -> matches(ctx, args)));

		registry.register(new ToolDef("vt_match_detail", "Match detail",
			"One match in depth: both sides' names and signatures, a unified diff of the two " +
				"decompilations (functions) or both data types (data), scores from every " +
				"correlator that proposed it, competing matches for either side, and its markup items.",
			session(Schema.object())
					.string("match", "Match id 'source->destination'.")
					.integer("diff_context", "Unchanged lines around each change (default 3).")
					.required("match")
					.build(),
			ToolDef.Hints.READ_ONLY, args -> matchDetail(ctx, args)));

		registry.register(new ToolDef("vt_set_status", "Accept, reject or clear matches",
			"action=accept: accepts matches (this blocks competing matches for the same source or " +
				"destination; markup is not transferred, use vt_apply_markup). A 'source->destination' " +
				"id that no correlator proposed is created as a manual match, e.g. from a " +
				"vt_unmatched suggestion. action=reject: marks matches as wrong. action=clear: back " +
				"to available (matches with applied markup must be unapplied first); clearing by " +
				"filter is destructive.",
			matchSelection(session(Schema.object()))
					.choice("action", "What to do.", "accept", "reject", "clear")
					.required("action")
					.build(),
			ToolDef.Hints.WRITE, args -> {
				String action = args.requireString("action").toLowerCase(Locale.ROOT);
				if (!Set.of("accept", "reject", "clear").contains(action)) {
					throw new ToolException("action must be accept, reject or clear.");
				}
				if (action.equals("clear") && args.has("filter")) {
					ctx.policy().requireDestructive("vt_set_status clear with a filter");
				}
				return setStatus(ctx, args, action);
			}));

		registry.register(new ToolDef("vt_apply_markup", "Apply markup",
			"Transfers annotations from source to destination for the selected matches: names, " +
				"signatures, comments, labels and data types. Available matches are accepted first. " +
				"Without 'matches' or 'filter', applies to all accepted matches. A selection of " +
				"more than " + MAX_BULK +
				" matches is applied in slices: pass first = 0, then the " +
				"returned next_first, until it is absent.",
			matchSelection(session(Schema.object()))
					.integer("first",
						"Apply only the slice of the selection (ordered by source address) that " +
							"starts at this index, " + MAX_BULK + " matches at most.")
					.string("markup", "Comma-separated kinds: function_name, function_signature, " +
						"plate_comment, pre_comment, eol_comment, post_comment, repeatable_comment, " +
						"comments (all five), labels, data_type, or all. Default: all.")
					.choice("mode",
						"How to combine with what the destination already has. Default " +
							"replace_default_only for names/labels (keep real names already there), " +
							"add for comments, replace for signatures and types. " +
							"replace_default_only fills only what nobody chose: default names and " +
							"labels, signatures that are default or from analysis (not user-defined " +
							"or imported), undefined data and empty comments.",
						"default", "replace", "replace_default_only", "add")
					.bool("use_source_namespace",
						"Move renamed functions into the source's namespace (default true).")
					.bool("reapply",
						"Apply again markup that was applied before, so that what the source " +
							"gained since (a better name, signature or type) reaches the " +
							"destination; without it such items are skipped. Each item is first " +
							"unapplied, which restores the destination's value from before the " +
							"first apply, and then applied with the source's current value, " +
							"replacing it whatever the mode (the destination held what version " +
							"tracking put there). Changes made to those destinations since the " +
							"first apply are lost. Default false.")
					.anyObject("destinations",
						"Where markup goes when it cannot be found automatically (listed under " +
							"problems): {\"<source address>\": \"<destination address or " +
							"symbol>\"}. Applies to the selected markup kinds and is stored " +
							"with the session.")
					.build(),
			ToolDef.Hints.WRITE, args -> applyMarkup(ctx, args)));

		registry.register(new ToolDef("vt_save_session", "Save VT session",
			"Saves the session and its destination program (which holds applied markup).",
			session(Schema.object()).build(),
			ToolDef.Hints.WRITE,
			args -> saveSession(sessions(ctx).resolve(args.string("session", null)))));
	}

	// -------------------------------------------------------------------------------------------
	// sessions

	private static ToolResult listSessions(GhidraContext ctx) {
		VtSessions vs = sessions(ctx);
		List<Map<String, Object>> rows = new ArrayList<>();
		for (DomainFile df : vs.projectSessions()) {
			Map<String, Object> m = new LinkedHashMap<>();
			m.put("path", df.getPathname());
			m.put("open", vs.isOpen(df.getPathname()));
			rows.add(m);
		}
		return ToolResult.json(Map.of("sessions", rows));
	}

	private static ToolResult createSession(GhidraContext ctx, ToolArgs args) {
		Program src = ctx.programs().resolve(args.requireString("source"));
		Program dst = ctx.programs().resolve(args.requireString("destination"));
		String name = args.string("name", strip(src.getName()) + "_to_" + strip(dst.getName()));
		VTSessionDB s = sessions(ctx).create(name, args.string("folder", "/"), src, dst);
		return ToolResult.json(info(s));
	}

	private static String strip(String n) {
		int dot = n.lastIndexOf('.');
		return dot > 0 ? n.substring(0, dot) : n;
	}

	static Map<String, Object> info(VTSessionDB s) {
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("session", s.getDomainFile().getPathname());
		out.put("source", s.getSourceProgram().getDomainFile().getPathname());
		out.put("destination", s.getDestinationProgram().getDomainFile().getPathname());
		List<Map<String, Object>> sets = new ArrayList<>();
		for (VTMatchSet ms : s.getMatchSets()) {
			if (ms.getMatchCount() == 0 &&
				(ms == s.getManualMatchSet() || ms == s.getImpliedMatchSet())) {
				continue;
			}
			Map<String, Object> m = new LinkedHashMap<>();
			m.put("id", ms.getID());
			m.put("correlator", ms.getProgramCorrelatorInfo().getName());
			m.put("matches", ms.getMatchCount());
			sets.add(m);
		}
		out.put("match_sets", sets);
		Map<String, Integer> byStatus = new LinkedHashMap<>();
		for (VTAssociationStatus st : VTAssociationStatus.values()) {
			byStatus.put(st.name().toLowerCase(Locale.ROOT), 0);
		}
		int acceptedFunctions = 0;
		for (VTAssociation a : s.getAssociationManager().getAssociations()) {
			byStatus.merge(a.getStatus().name().toLowerCase(Locale.ROOT), 1, Integer::sum);
			if (a.getStatus() == VTAssociationStatus.ACCEPTED &&
				a.getType() == VTAssociationType.FUNCTION) {
				acceptedFunctions++;
			}
		}
		out.put("associations", byStatus);
		out.put("accepted_functions", acceptedFunctions);
		out.put("source_functions", s.getSourceProgram().getFunctionManager().getFunctionCount());
		out.put("destination_functions",
			s.getDestinationProgram().getFunctionManager().getFunctionCount());
		return out;
	}

	private static ToolResult saveSession(VTSessionDB s) {
		// The session and its destination share transactions; save neither mid-edit.
		Writes.exclusive(s, "Save", () -> {
			s.save();
			Program dst = s.getDestinationProgram();
			if (dst.isChanged() && dst.getDomainFile().canSave()) {
				dst.save("BangerMCP version tracking", TaskMonitor.DUMMY);
			}
			return null;
		});
		return ToolResult.json(Map.of("saved", s.getDomainFile().getPathname()));
	}

	// -------------------------------------------------------------------------------------------
	// correlators

	private static List<VTProgramCorrelatorFactory> factories() {
		List<VTProgramCorrelatorFactory> list =
			new ArrayList<>(ClassSearcher.getInstances(VTProgramCorrelatorFactory.class));
		list.sort(Comparator.comparingInt(VTProgramCorrelatorFactory::getPriority)
				.thenComparing(VTProgramCorrelatorFactory::getName));
		return list;
	}

	private static ToolResult listCorrelators() {
		List<Map<String, Object>> rows = new ArrayList<>();
		for (VTProgramCorrelatorFactory f : factories()) {
			Map<String, Object> m = new LinkedHashMap<>();
			m.put("name", f.getName());
			m.put("description", f.getDescription());
			VTOptions opts = f.createDefaultOptions();
			if (opts != null && !opts.getOptionNames().isEmpty()) {
				Map<String, Object> o = new LinkedHashMap<>();
				for (String n : opts.getOptionNames()) {
					Object v = opts.getObject(n, null);
					o.put(n, v == null ? null : v.toString());
				}
				m.put("options", o);
			}
			rows.add(m);
		}
		return ToolResult.json(Map.of("correlators", rows));
	}

	private static VTProgramCorrelatorFactory factory(String name) {
		List<VTProgramCorrelatorFactory> all = factories();
		for (VTProgramCorrelatorFactory f : all) {
			if (f.getName().equalsIgnoreCase(name.trim())) {
				return f;
			}
		}
		String lower = name.trim().toLowerCase(Locale.ROOT);
		List<VTProgramCorrelatorFactory> hits = all.stream()
				.filter(f -> f.getName().toLowerCase(Locale.ROOT).contains(lower))
				.toList();
		if (hits.size() == 1) {
			return hits.get(0);
		}
		throw new ToolException(
			(hits.isEmpty() ? "No correlator '" : "Ambiguous correlator '") + name +
				"'. Choose one of: " + String.join(", ", (hits.isEmpty() ? all : hits).stream()
						.map(VTProgramCorrelatorFactory::getName)
						.toList()));
	}

	@SuppressWarnings("unchecked")
	private static ToolResult runCorrelator(GhidraContext ctx, ToolArgs args) throws Exception {
		VTSessionDB s = sessions(ctx).resolve(args.string("session", null));
		VTProgramCorrelatorFactory f = factory(args.requireString("correlator"));
		VTOptions opts = f.createDefaultOptions();
		if (args.asMap().get("options") instanceof Map<?, ?> overrides) {
			applyOptions(opts, (Map<String, Object>) overrides);
		}
		boolean excludeAccepted = args.bool("exclude_accepted", true);
		Program src = s.getSourceProgram();
		Program dst = s.getDestinationProgram();

		Jobs.Job job = ctx.jobs().submit("vt_run_correlator: " + f.getName(), monitor -> {
			AddressSet srcSet = new AddressSet(src.getMemory().getLoadedAndInitializedAddressSet());
			AddressSet dstSet = new AddressSet(dst.getMemory().getLoadedAndInitializedAddressSet());
			if (excludeAccepted) {
				excludeAccepted(s, srcSet, dstSet);
			}
			return Writes.run(s, "run correlator " + f.getName(), () -> {
				VTProgramCorrelator c = f.createCorrelator(src, srcSet, dst, dstSet, opts);
				VTMatchSet ms = c.correlate(s, monitor);
				Map<String, Object> r = new LinkedHashMap<>();
				r.put("correlator", f.getName());
				r.put("match_set_id", ms.getID());
				r.put("matches", ms.getMatchCount());
				r.put("next",
					"List them with vt_matches {\"correlator\": \"" + f.getName() + "\"}.");
				return r;
			});
		});
		int wait = Jobs.waitSeconds(args.integer("wait_seconds", Jobs.DEFAULT_WAIT_SECONDS));
		return ToolResult.json(ctx.jobs().await(job.id(), wait).describe());
	}

	private static void applyOptions(VTOptions opts, Map<String, Object> overrides) {
		for (Map.Entry<String, Object> e : overrides.entrySet()) {
			String n = e.getKey();
			if (!opts.contains(n)) {
				throw new ToolException("Unknown option '" + n + "'. Options: " +
					String.join(", ", opts.getOptionNames()));
			}
			OptionType t = opts.getType(n);
			String v = String.valueOf(e.getValue());
			try {
				switch (t) {
					case INT_TYPE -> opts.setInt(n, (int) Double.parseDouble(v));
					case LONG_TYPE -> opts.setLong(n, (long) Double.parseDouble(v));
					case DOUBLE_TYPE -> opts.setDouble(n, Double.parseDouble(v));
					case FLOAT_TYPE -> opts.setFloat(n, Float.parseFloat(v));
					case BOOLEAN_TYPE -> opts.setBoolean(n, Boolean.parseBoolean(v));
					case STRING_TYPE -> opts.setString(n, v);
					default -> throw new ToolException(
						"Option '" + n + "' has type " + t + ", which cannot be set over MCP.");
				}
			}
			catch (NumberFormatException ex) {
				throw new ToolException("Option '" + n + "' needs a number, got '" + v + "'.");
			}
		}
	}

	/** Removes function bodies / data of accepted associations from the sets to correlate. */
	private static void excludeAccepted(VTSessionDB s, AddressSet srcSet, AddressSet dstSet) {
		Program src = s.getSourceProgram();
		Program dst = s.getDestinationProgram();
		for (VTAssociation a : s.getAssociationManager().getAssociations()) {
			if (a.getStatus() != VTAssociationStatus.ACCEPTED) {
				continue;
			}
			srcSet.delete(extent(src, a.getSourceAddress(), a.getType()));
			dstSet.delete(extent(dst, a.getDestinationAddress(), a.getType()));
		}
	}

	private static AddressSet extent(Program p, Address a, VTAssociationType type) {
		if (type == VTAssociationType.FUNCTION) {
			Function f = p.getFunctionManager().getFunctionAt(a);
			if (f != null) {
				return new AddressSet(f.getBody());
			}
		}
		Data d = p.getListing().getDataAt(a);
		if (d != null) {
			return new AddressSet(d.getMinAddress(), d.getMaxAddress());
		}
		return new AddressSet(a);
	}

	// -------------------------------------------------------------------------------------------
	// matches

	private static Schema filters(Schema s) {
		return s.choice("status", "Only matches whose association has this status.", "available",
			"accepted", "rejected", "blocked")
				.choice("type", "Only function or data matches.", "function", "data")
				.string("correlator", "Only matches from this correlator (name substring).")
				.string("min_similarity", "Minimum similarity score (0-1, e.g. 0.9).")
				.string("min_confidence", "Minimum confidence score.")
				.string("query", "Substring of the source or destination name (case-insensitive).");
	}

	/** A match as listed by vt_matches, with the predicate inputs precomputed. */
	private record Row(VTMatch match, String sourceName, String destName) {}

	private static List<Row> select(VTSessionDB s, Map<String, Object> filter) {
		ToolArgs f = new ToolArgs(filter);
		String status = f.string("status", null);
		String type = f.string("type", null);
		String corr = f.string("correlator", null);
		double minSim = number(f.string("min_similarity", null), "min_similarity");
		double minConf = number(f.string("min_confidence", null), "min_confidence");
		String q = f.string("query", null);
		Predicate<String> nameMatch = q == null || q.isBlank() ? n -> true
				: n -> n != null && n.toLowerCase(Locale.ROOT).contains(q.toLowerCase(Locale.ROOT));
		Program src = s.getSourceProgram();
		Program dst = s.getDestinationProgram();
		List<Row> rows = new ArrayList<>();
		for (VTMatchSet ms : s.getMatchSets()) {
			String cname = ms.getProgramCorrelatorInfo().getName();
			if (corr != null &&
				!cname.toLowerCase(Locale.ROOT).contains(corr.toLowerCase(Locale.ROOT))) {
				continue;
			}
			for (VTMatch m : ms.getMatches()) {
				VTAssociation a = m.getAssociation();
				if (status != null && !a.getStatus().name().equalsIgnoreCase(status)) {
					continue;
				}
				if (type != null && !a.getType().name().equalsIgnoreCase(type)) {
					continue;
				}
				if (score(m.getSimilarityScore()) < minSim ||
					score(m.getConfidenceScore()) < minConf) {
					continue;
				}
				String sn = name(src, a.getSourceAddress());
				String dn = name(dst, a.getDestinationAddress());
				if (nameMatch.test(sn) || nameMatch.test(dn)) {
					rows.add(new Row(m, sn, dn));
				}
			}
		}
		return rows;
	}

	private static double number(String v, String what) {
		if (v == null || v.isBlank()) {
			return Double.NEGATIVE_INFINITY;
		}
		try {
			return Double.parseDouble(v.trim());
		}
		catch (NumberFormatException e) {
			throw new ToolException(what + " must be a number.");
		}
	}

	private static double score(ghidra.feature.vt.api.main.VTScore s) {
		return s == null ? 0 : s.getScore();
	}

	private static String name(Program p, Address a) {
		Function f = p.getFunctionManager().getFunctionAt(a);
		if (f != null) {
			return f.getName(true);
		}
		Symbol s = p.getSymbolTable().getPrimarySymbol(a);
		return s == null ? null : s.getName(true);
	}

	static String id(VTAssociation a) {
		return Fmt.addr(a.getSourceAddress()) + "->" + Fmt.addr(a.getDestinationAddress());
	}

	private static ToolResult matches(GhidraContext ctx, ToolArgs args) {
		VTSessionDB s = sessions(ctx).resolve(args.string("session", null));
		List<Row> rows = select(s, args.asMap());
		String sort = args.string("sort", "similarity");
		Comparator<Row> cmp = switch (sort) {
			case "confidence" -> Comparator
					.comparingDouble((Row r) -> score(r.match().getConfidenceScore()))
					.reversed();
			case "source_address" -> Comparator.comparing((Row r) -> r.match().getSourceAddress());
			default -> Comparator.comparingDouble((Row r) -> score(r.match().getSimilarityScore()))
					.reversed();
		};
		rows.sort(cmp.thenComparing(r -> r.match().getSourceAddress()));
		if (args.bool("unique", false)) {
			Map<VTAssociation, Row> best = new LinkedHashMap<>();
			for (Row r : rows) {
				best.putIfAbsent(r.match().getAssociation(), r);
			}
			rows = new ArrayList<>(best.values());
		}
		List<Map<String, Object>> out = new ArrayList<>(rows.size());
		for (Row r : rows) {
			VTMatch m = r.match();
			VTAssociation a = m.getAssociation();
			Map<String, Object> row = new LinkedHashMap<>();
			row.put("match", id(a));
			row.put("correlator", m.getMatchSet().getProgramCorrelatorInfo().getName());
			row.put("type", a.getType().name().toLowerCase(Locale.ROOT));
			row.put("status", a.getStatus().name().toLowerCase(Locale.ROOT));
			row.put("source", r.sourceName());
			row.put("destination", r.destName());
			row.put("similarity", round(score(m.getSimilarityScore())));
			row.put("confidence", round(score(m.getConfidenceScore())));
			row.put("length", m.getSourceLength() + "/" + m.getDestinationLength());
			if (a.getStatus() == VTAssociationStatus.ACCEPTED) {
				row.put("markup_applied", a.getMarkupStatus().hasAppliedMarkup());
			}
			out.add(row);
		}
		return ToolResult.json(
			Page.of("matches", out, args, Map.of("session", s.getDomainFile().getPathname())));
	}

	private static double round(double v) {
		return Math.round(v * 1000) / 1000.0;
	}

	private static VTAssociation association(VTSessionDB s, String matchId) {
		return association(s, matchId, false);
	}

	/**
	 * @param createManual create a manual match when no correlator proposed the pair (must be
	 *                     called inside a session transaction)
	 */
	private static VTAssociation association(VTSessionDB s, String matchId, boolean createManual) {
		String[] parts = matchId.split("->");
		if (parts.length != 2) {
			throw new ToolException(
				"Match ids look like '0x140001080->0x140001080' (source->destination), got '" +
					matchId + "'.");
		}
		Address sa = Targets.parseAddress(s.getSourceProgram(), parts[0].trim());
		Address da = Targets.parseAddress(s.getDestinationProgram(), parts[1].trim());
		if (sa == null || da == null) {
			throw new ToolException("Bad addresses in match id '" + matchId + "'.");
		}
		VTAssociation a = s.getAssociationManager().getAssociation(sa, da);
		if (a == null && createManual) {
			a = manualMatch(s, sa, da);
		}
		if (a == null) {
			throw new ToolException(
				"No match " + matchId + " in this session. Use vt_matches to list them, " +
					"or accept it with vt_set_status to create it as a manual match.");
		}
		return a;
	}

	/** Adds a manual match for two functions (or two data items) to the session. */
	private static VTAssociation manualMatch(VTSessionDB s, Address sa, Address da) {
		Program src = s.getSourceProgram();
		Program dst = s.getDestinationProgram();
		ghidra.feature.vt.api.main.VTMatchInfo info =
			new ghidra.feature.vt.api.main.VTMatchInfo(s.getManualMatchSet());
		Function sf = src.getFunctionManager().getFunctionAt(sa);
		Function df = dst.getFunctionManager().getFunctionAt(da);
		if (sf != null && df != null) {
			info.setAssociationType(VTAssociationType.FUNCTION);
			info.setSourceLength((int) sf.getBody().getNumAddresses());
			info.setDestinationLength((int) df.getBody().getNumAddresses());
		}
		else {
			Data sd = src.getListing().getDataAt(sa);
			Data dd = dst.getListing().getDataAt(da);
			if (sd == null || dd == null) {
				throw new ToolException(
					"A manual match needs two function entry points or two defined data items; " +
						Fmt.addr(sa) + " and " + Fmt.addr(da) + " are neither.");
			}
			info.setAssociationType(VTAssociationType.DATA);
			info.setSourceLength(sd.getLength());
			info.setDestinationLength(dd.getLength());
		}
		info.setSourceAddress(sa);
		info.setDestinationAddress(da);
		info.setSimilarityScore(new ghidra.feature.vt.api.main.VTScore(1.0));
		info.setConfidenceScore(new ghidra.feature.vt.api.main.VTScore(1.0));
		info.setTag(null);
		return s.getManualMatchSet().addMatch(info).getAssociation();
	}

	private static ToolResult matchDetail(GhidraContext ctx, ToolArgs args) throws Exception {
		VTSessionDB s = sessions(ctx).resolve(args.string("session", null));
		VTAssociation a = association(s, args.requireString("match"));
		Program src = s.getSourceProgram();
		Program dst = s.getDestinationProgram();
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("match", id(a));
		out.put("type", a.getType().name().toLowerCase(Locale.ROOT));
		out.put("status", a.getStatus().name().toLowerCase(Locale.ROOT));
		out.put("source", name(src, a.getSourceAddress()));
		out.put("destination", name(dst, a.getDestinationAddress()));

		List<Map<String, Object>> scores = new ArrayList<>();
		for (VTMatch m : s.getMatches(a)) {
			Map<String, Object> sc = new LinkedHashMap<>();
			sc.put("correlator", m.getMatchSet().getProgramCorrelatorInfo().getName());
			sc.put("similarity", round(score(m.getSimilarityScore())));
			sc.put("confidence", round(score(m.getConfidenceScore())));
			scores.add(sc);
		}
		out.put("proposed_by", scores);

		List<Map<String, Object>> competing = new ArrayList<>();
		VTAssociationManager mgr = s.getAssociationManager();
		for (VTAssociation other : mgr.getRelatedAssociationsBySourceAndDestinationAddress(
			a.getSourceAddress(), a.getDestinationAddress())) {
			if (other.equals(a)) {
				continue;
			}
			Map<String, Object> c = new LinkedHashMap<>();
			c.put("match", id(other));
			c.put("status", other.getStatus().name().toLowerCase(Locale.ROOT));
			c.put("source", name(src, other.getSourceAddress()));
			c.put("destination", name(dst, other.getDestinationAddress()));
			competing.add(c);
		}
		out.put("competing", competing);

		if (a.getType() == VTAssociationType.FUNCTION) {
			Function sf = src.getFunctionManager().getFunctionAt(a.getSourceAddress());
			Function df = dst.getFunctionManager().getFunctionAt(a.getDestinationAddress());
			if (sf != null && df != null) {
				out.put("source_signature", sf.getPrototypeString(false, false));
				out.put("destination_signature", df.getPrototypeString(false, false));
				out.put("size",
					sf.getBody().getNumAddresses() + "/" + df.getBody().getNumAddresses());
				Decompiled ds = ctx.decompilers().decompile(sf, 60);
				Decompiled dd = ctx.decompilers().decompile(df, 60);
				// A rename is not a code change: diff the source as if it had the destination's name.
				List<String> srcLines = ds.lines();
				if (!sf.getName().equals(df.getName())) {
					out.put("renamed", true);
					java.util.regex.Pattern own = java.util.regex.Pattern.compile(
						"(?<![A-Za-z0-9_])" + java.util.regex.Pattern.quote(sf.getName()) +
							"(?![A-Za-z0-9_])");
					String replacement = java.util.regex.Matcher.quoteReplacement(df.getName());
					srcLines =
						srcLines.stream().map(l -> own.matcher(l).replaceAll(replacement)).toList();
				}
				LineDiff.Result diff = LineDiff.diff(srcLines, dd.lines(),
					"source " + Fmt.qualified(sf), "destination " + Fmt.qualified(df),
					Math.clamp(args.integer("diff_context", 3), 0, 20));
				out.put("decompiled_identical", diff.identical());
				out.put("lines_added", diff.added());
				out.put("lines_removed", diff.removed());
				if (!diff.identical()) {
					out.put("diff", diff.unified());
				}
			}
		}
		else {
			Data sd = src.getListing().getDataAt(a.getSourceAddress());
			Data dd = dst.getListing().getDataAt(a.getDestinationAddress());
			out.put("source_data",
				sd == null ? null
						: sd.getDataType().getDisplayName() + " = " +
							Fmt.clip(sd.getDefaultValueRepresentation(), 200));
			out.put("destination_data",
				dd == null ? null
						: dd.getDataType().getDisplayName() + " = " +
							Fmt.clip(dd.getDefaultValueRepresentation(), 200));
		}

		List<Map<String, Object>> markup = new ArrayList<>();
		AddressCorrelatorManager correlators = new AddressCorrelatorManager(() -> s);
		for (VTMarkupItem item : VtOps.markupItems(a, correlators, TaskMonitor.DUMMY)) {
			Map<String, Object> mi = new LinkedHashMap<>();
			mi.put("kind", kindName(item.getMarkupType()));
			mi.put("status", item.getStatus().getDescription());
			mi.put("source_address", Fmt.addr(item.getSourceAddress()));
			Address dest = VtOps.destination(item);
			mi.put("destination_address", dest == null ? null : Fmt.addr(dest));
			if (dest != null) {
				mi.put("destination_source", item.getDestinationAddressSource());
			}
			mi.put("source_value", item.getSourceValue() == null ? null
					: Fmt.clip(item.getSourceValue().getDisplayString(), 200));
			mi.put("destination_value", item.getCurrentDestinationValue() == null ? null
					: Fmt.clip(item.getCurrentDestinationValue().getDisplayString(), 200));
			markup.add(mi);
		}
		out.put("markup", markup);
		return ToolResult.json(out);
	}

	// -------------------------------------------------------------------------------------------
	// status changes and markup

	@SuppressWarnings("unchecked")
	private static List<VTAssociation> chosen(VTSessionDB s, ToolArgs args,
			boolean defaultAllAccepted) {
		return chosen(s, args, defaultAllAccepted, false);
	}

	private static List<VTAssociation> chosen(VTSessionDB s, ToolArgs args,
			boolean defaultAllAccepted,
			boolean createManual) {
		return selection(s, args, defaultAllAccepted, createManual, true);
	}

	@SuppressWarnings("unchecked")
	private static List<VTAssociation> selection(VTSessionDB s, ToolArgs args,
			boolean defaultAllAccepted, boolean createManual, boolean bounded) {
		Object ids = args.asMap().get("matches");
		Object filter = args.asMap().get("filter");
		Set<VTAssociation> out = new LinkedHashSet<>();
		if (ids instanceof List<?> list && !list.isEmpty()) {
			for (Object o : list) {
				out.add(association(s, String.valueOf(o), createManual));
			}
		}
		else if (filter instanceof Map<?, ?> f) {
			for (Row r : select(s, (Map<String, Object>) f)) {
				out.add(r.match().getAssociation());
			}
		}
		else if (defaultAllAccepted) {
			for (VTAssociation a : s.getAssociationManager().getAssociations()) {
				if (a.getStatus() == VTAssociationStatus.ACCEPTED) {
					out.add(a);
				}
			}
		}
		else {
			throw new ToolException("Pass 'matches' (ids from vt_matches) or 'filter'.");
		}
		if (bounded && out.size() > MAX_BULK) {
			throw new ToolException(
				"Selection has " + out.size() + " matches; narrow it below " + MAX_BULK + ".");
		}
		return new ArrayList<>(out);
	}

	/** One slice of a selection, and where the next one starts (null after the last). */
	private record Slice(List<VTAssociation> items, int total, Integer nextFirst) {}

	/**
	 * Like {@link #chosen}, but with 'first' a selection of any size is cut into slices of
	 * {@link #MAX_BULK}, ordered by source then destination address so that the slices neither
	 * overlap nor miss a match while the selection itself does not change.
	 */
	private static Slice slice(VTSessionDB s, ToolArgs args) {
		Integer first = args.has("first") ? args.integer("first", 0) : null;
		if (first == null) {
			try {
				List<VTAssociation> all = chosen(s, args, true);
				return new Slice(all, all.size(), null);
			}
			catch (ToolException e) {
				throw new ToolException(e.getMessage()
						.replace("; narrow it below " + MAX_BULK,
							"; apply it in slices with first = 0, " + MAX_BULK +
								", ... (each result " +
								"gives next_first), or narrow it below " + MAX_BULK));
			}
		}
		if (first < 0) {
			throw new ToolException("first must be 0 or more.");
		}
		List<VTAssociation> all = selection(s, args, true, false, false);
		all.sort(Comparator.comparing(VTAssociation::getSourceAddress)
				.thenComparing(VTAssociation::getDestinationAddress));
		int from = Math.min(first, all.size());
		int to = Math.min(from + MAX_BULK, all.size());
		return new Slice(new ArrayList<>(all.subList(from, to)), all.size(),
			to < all.size() ? to : null);
	}

	private static ToolResult setStatus(GhidraContext ctx, ToolArgs args, String action) {
		VTSessionDB s = sessions(ctx).resolve(args.string("session", null));
		List<Map<String, Object>> failed = new ArrayList<>();
		int[] done = { 0 };
		Writes.run(s, action + " matches", () -> {
			// Inside the transaction: accepting an unknown pair creates a manual match.
			List<VTAssociation> sel = chosen(s, args, false, action.equals("accept"));
			for (VTAssociation a : sel) {
				try {
					switch (action) {
						case "accept" -> {
							if (a.getStatus() != VTAssociationStatus.ACCEPTED) {
								a.setAccepted();
							}
						}
						case "reject" -> a.setRejected();
						default -> a.clearStatus();
					}
					done[0]++;
				}
				catch (Exception e) {
					failed.add(Map.of("match", id(a), "reason", String.valueOf(e.getMessage())));
				}
			}
			return null;
		});
		Map<String, Object> out = new LinkedHashMap<>();
		out.put(action.equals("clear") ? "cleared" : action + "ed", done[0]);
		out.put("failed", failed);
		return ToolResult.json(out);
	}

	private static final Map<String, List<VTMarkupType>> KINDS = new LinkedHashMap<>();
	static {
		KINDS.put("function_name", List.of(FunctionNameMarkupType.INSTANCE));
		KINDS.put("function_signature", List.of(FunctionSignatureMarkupType.INSTANCE));
		KINDS.put("plate_comment", List.of(PlateCommentMarkupType.INSTANCE));
		KINDS.put("pre_comment", List.of(PreCommentMarkupType.INSTANCE));
		KINDS.put("eol_comment", List.of(EolCommentMarkupType.INSTANCE));
		KINDS.put("post_comment", List.of(PostCommentMarkupType.INSTANCE));
		KINDS.put("repeatable_comment", List.of(RepeatableCommentMarkupType.INSTANCE));
		KINDS.put("labels", List.of(LabelMarkupType.INSTANCE));
		KINDS.put("data_type", List.of(DataTypeMarkupType.INSTANCE));
		KINDS.put("comments",
			List.of(PlateCommentMarkupType.INSTANCE, PreCommentMarkupType.INSTANCE,
				EolCommentMarkupType.INSTANCE, PostCommentMarkupType.INSTANCE,
				RepeatableCommentMarkupType.INSTANCE));
	}

	private static String kindName(VTMarkupType t) {
		for (Map.Entry<String, List<VTMarkupType>> e : KINDS.entrySet()) {
			if (e.getValue().size() == 1 && e.getValue().get(0) == t) {
				return e.getKey();
			}
		}
		return t.getDisplayName();
	}

	private static Set<VTMarkupType> kinds(String csv) {
		Set<VTMarkupType> out = new LinkedHashSet<>();
		if (csv == null || csv.isBlank() || csv.trim().equals("all")) {
			KINDS.values().forEach(out::addAll);
			return out;
		}
		for (String k : csv.split(",")) {
			List<VTMarkupType> t = KINDS.get(k.trim().toLowerCase(Locale.ROOT));
			if (t == null) {
				throw new ToolException("Unknown markup kind '" + k.trim() + "'. Use: " +
					String.join(", ", KINDS.keySet()) + ", all.");
			}
			out.addAll(t);
		}
		return out;
	}

	private static boolean isComment(VTMarkupType t) {
		return KINDS.get("comments").contains(t);
	}

	private static VTMarkupItemApplyActionType action(String mode, VTMarkupType t) {
		return switch (mode) {
			case "replace" -> VTMarkupItemApplyActionType.REPLACE;
			case "replace_default_only" -> VTMarkupItemApplyActionType.REPLACE_DEFAULT_ONLY;
			case "add" -> VTMarkupItemApplyActionType.ADD;
			default -> {
				if (isComment(t)) {
					yield VTMarkupItemApplyActionType.ADD;
				}
				if (t == FunctionNameMarkupType.INSTANCE || t == LabelMarkupType.INSTANCE) {
					yield VTMarkupItemApplyActionType.REPLACE_DEFAULT_ONLY;
				}
				yield VTMarkupItemApplyActionType.REPLACE;
			}
		};
	}

	/**
	 * Ghidra's markup apply ignores the action argument and reads everything from options
	 * ("now everything is options-based", MarkupItemImpl). Empty options mean defaults such as
	 * "add as primary" for function names, so the action is converted into options here.
	 * Ghidra is inconsistent about how: the function name and label types mutate their
	 * argument (and return a copy of the previous state), all other types return a modified
	 * copy. Both are handled.
	 * <p>
	 * Calling conventions are only copied between programs of the same language: x86-64
	 * {@code __fastcall} means nothing on x86, so across architectures the destination keeps
	 * its own.
	 */
	static ToolOptions applyOptions(VTMarkupType t, VTMarkupItemApplyActionType act,
			boolean sourceNamespace) {
		ToolOptions opts = new ToolOptions("BangerMCP VT apply");
		ghidra.framework.options.Options returned =
			t.convertOptionsToForceApplyOfMarkupItem(act, opts);
		if (opts.getOptionNames().isEmpty() && returned instanceof ToolOptions copy) {
			opts = copy; // the type changed a copy, not its argument
		}
		opts.setBoolean(VTOptionDefines.USE_NAMESPACE_FUNCTIONS, sourceNamespace);
		opts.setEnum(VTOptionDefines.CALLING_CONVENTION,
			VTMatchApplyChoices.CallingConventionChoices.SAME_LANGUAGE);
		return opts;
	}

	/** The 'destinations' argument: source address to destination address. */
	private static Map<Address, Address> destinations(VTSessionDB s, ToolArgs args) {
		Object arg = args.asMap().get("destinations");
		if (arg == null) {
			return Map.of();
		}
		if (!(arg instanceof Map<?, ?> m)) {
			throw new ToolException("destinations must be an object: {\"<source address>\": " +
				"\"<destination address>\"}.");
		}
		Map<Address, Address> out = new LinkedHashMap<>();
		for (Map.Entry<?, ?> e : m.entrySet()) {
			Address from =
				Targets.locate(s.getSourceProgram(), String.valueOf(e.getKey())).address();
			Address to =
				Targets.locate(s.getDestinationProgram(), String.valueOf(e.getValue())).address();
			out.put(from, to);
		}
		return out;
	}

	private static ToolResult applyMarkup(GhidraContext ctx, ToolArgs args) {
		VTSessionDB s = sessions(ctx).resolve(args.string("session", null));
		Slice slice = slice(s, args);
		List<VTAssociation> sel = slice.items();
		Set<VTMarkupType> kinds = kinds(args.string("markup", null));
		String mode = args.string("mode", "default").toLowerCase(Locale.ROOT);
		boolean sourceNamespace = args.bool("use_source_namespace", true);
		boolean reapply = args.bool("reapply", false);
		Map<String, Integer> applied = new LinkedHashMap<>();
		List<Map<String, Object>> problems = new ArrayList<>();
		int[] counts = { 0, 0, 0, 0 }; // accepted now, skipped items, matches touched, reapplied
		// Across architectures, signatures and data types go through the type porter.
		CrossArchMarkup cross =
			Preflight.isCrossArchitecture(s.getSourceProgram(), s.getDestinationProgram())
					? new CrossArchMarkup(s.getSourceProgram(), s.getDestinationProgram())
					: null;
		AddressCorrelatorManager correlators = new AddressCorrelatorManager(() -> s);
		Map<Address, Address> explicit = destinations(s, args);
		Writes.run(s, "apply markup to " + sel.size() + " matches", () -> {
			for (VTAssociation a : sel) {
				VTAssociationStatus st = a.getStatus();
				if (st == VTAssociationStatus.REJECTED || st == VTAssociationStatus.BLOCKED) {
					problems.add(Map.of("match", id(a), "reason",
						"match is " + st.name().toLowerCase(Locale.ROOT)));
					continue;
				}
				if (st == VTAssociationStatus.AVAILABLE) {
					try {
						a.setAccepted();
						counts[0]++;
					}
					catch (Exception e) {
						problems.add(
							Map.of("match", id(a), "reason", "cannot accept: " + e.getMessage()));
						continue;
					}
				}
				counts[2]++;
				List<VTMarkupItem> items = new ArrayList<>(
					VtOps.markupItems(a, correlators, kinds, explicit, TaskMonitor.DUMMY));
				// The function name first. A label at the entry applied before it takes the
				// default FUN_ name's place (the label "replaces the default"), and the function
				// name is then declined as no longer default: binaries ported from a PDB build
				// ended up named by their mangled labels.
				items.sort(Comparator.comparingInt(
					i -> i.getMarkupType() == FunctionNameMarkupType.INSTANCE ? 0 : 1));
				for (VTMarkupItem item : items) {
					VTMarkupType t = item.getMarkupType();
					if (!kinds.contains(t)) {
						continue;
					}
					boolean again = reapply && item.canUnapply();
					if (!item.canApply() && !again) {
						counts[1]++; // already applied, identical, or nothing to apply
						continue;
					}
					if (VtOps.destination(item) == null) {
						// Applying would only fail, and mark the item failed in the session.
						Map<String, Object> p = new LinkedHashMap<>();
						p.put("match", id(a));
						p.put("kind", kindName(t));
						p.put("source_address", Fmt.addr(item.getSourceAddress()));
						p.put("destination_range", VtOps.destinationRange(a));
						p.put("reason", "no destination address: nothing in the matched " +
							(a.getType() == VTAssociationType.FUNCTION ? "function" : "data") +
							" corresponds to the source address. Compare the two (decompile or " +
							"disassemble), then call vt_apply_markup again with destinations " +
							"{\"" + Fmt.addr(item.getSourceAddress()) + "\": \"<address in " +
							"destination_range>\"}.");
						problems.add(p);
						continue;
					}
					VTMarkupItemApplyActionType act = action(mode, t);
					boolean crossPath =
						cross != null && (t == FunctionSignatureMarkupType.INSTANCE ||
							t == DataTypeMarkupType.INSTANCE);
					if (again && act == VTMarkupItemApplyActionType.REPLACE_DEFAULT_ONLY) {
						// The destination holds version tracking's value, not someone's choice,
						// so it is replaced whatever the mode.
						act = VTMarkupItemApplyActionType.REPLACE;
					}
					if (again && !crossPath) {
						// Ghidra applies an item once: take back what it applied, then apply the
						// source's current value. (The cross-architecture path does not go by
						// the item's status, and may refuse a signature: it is not unapplied,
						// so a refusal leaves the destination as it was.)
						Address dest = item.getDestinationAddress();
						try {
							item.unapply();
						}
						catch (Exception e) {
							problems.add(Map.of("match", id(a), "kind", kindName(t), "reason",
								"cannot unapply for reapply: " + e.getMessage()));
							continue;
						}
						if (item.getDestinationAddress() == null && dest != null) {
							item.setDefaultDestinationAddress(dest, "reapply"); // reset by unapply
						}
						if (!item.canApply()) {
							counts[1]++; // the restored value already equals the source's
							continue;
						}
					}
					if (act == VTMarkupItemApplyActionType.REPLACE_DEFAULT_ONLY &&
						(crossPath || !item.supportsApplyAction(act))) {
						// Ghidra has no replace-default-only for this kind (signatures, comments),
						// or the cross-architecture path applies it itself: decide here, then
						// replace. Never fall back to replacing what someone chose.
						if (!VtOps.destinationIsDefault(item)) {
							counts[1]++;
							continue;
						}
						act = VTMarkupItemApplyActionType.REPLACE;
					}
					if (!item.supportsApplyAction(act)) {
						act = item.supportsApplyAction(VTMarkupItemApplyActionType.REPLACE)
								? VTMarkupItemApplyActionType.REPLACE
								: null;
					}
					if (act == null) {
						counts[1]++;
						continue;
					}
					if (crossPath) {
						try {
							if (t == FunctionSignatureMarkupType.INSTANCE) {
								cross.signature(a);
							}
							else if (!cross.dataType(a)) {
								counts[1]++; // same type once ported, or nothing to apply
								continue;
							}
							applied.merge(kindName(t), 1, Integer::sum);
							counts[3] += again ? 1 : 0;
						}
						catch (Exception e) {
							problems.add(Map.of("match", id(a), "kind", kindName(t), "reason",
								String.valueOf(e.getMessage())));
						}
						continue;
					}
					try {
						item.apply(act, applyOptions(t, act, sourceNamespace));
						if (item.getStatus().isUnappliable()) { // ADDED or REPLACED
							applied.merge(kindName(t), 1, Integer::sum);
							counts[3] += again ? 1 : 0;
						}
						else {
							counts[1]++; // declined, e.g. replace_default_only on a real name
						}
					}
					catch (Exception e) {
						problems.add(Map.of("match", id(a), "kind", kindName(t), "reason",
							String.valueOf(e.getMessage()) + (again
									? " (reapply: the earlier apply was taken back, so the " +
										"destination has its value from before it)"
									: "")));
					}
				}
			}
			return null;
		});
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("matches", counts[2]);
		if (args.has("first")) {
			out.put("selection_total", slice.total());
			out.put("first", args.integer("first", 0));
			if (slice.nextFirst() != null) {
				out.put("next_first", slice.nextFirst());
			}
		}
		out.put("newly_accepted", counts[0]);
		out.put("applied", applied);
		out.put("skipped_items", counts[1]);
		if (reapply) {
			out.put("reapplied", counts[3]);
		}
		if (cross != null) {
			out.put("cross_architecture", true);
			// Every ported composite is listed by vt_port_types; here only the ones to look at.
			List<Map<String, Object>> types = cross.porter().composites();
			List<Map<String, Object>> flagged =
				types.stream().filter(m -> m.containsKey("check")).toList();
			out.put("types_ported", types.size());
			out.put("types_to_check", flagged.size() > 50 ? flagged.subList(0, 50) : flagged);
			if (flagged.size() > 50) {
				out.put("types_to_check_total", flagged.size());
			}
			if (!cross.porter().collisions().isEmpty()) {
				out.put("type_collisions", cross.porter().collisions());
			}
		}
		out.put("problems", problems.size() > 50 ? problems.subList(0, 50) : problems);
		if (problems.size() > 50) {
			out.put("problems_total", problems.size());
		}
		out.put("next", slice.nextFirst() != null
				? "Call again with first = " + slice.nextFirst() +
					" for the next slice; save with " +
					"vt_save_session to keep the destination changes."
				: "Save with vt_save_session to keep the destination changes.");
		return ToolResult.json(out);
	}
}
