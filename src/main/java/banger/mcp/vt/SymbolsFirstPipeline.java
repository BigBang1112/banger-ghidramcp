package banger.mcp.vt;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.BiPredicate;

import banger.mcp.ghidra.Jobs;
import banger.mcp.ghidra.Writes;
import banger.mcp.server.ToolException;
import ghidra.feature.vt.api.BSimProgramCorrelatorFactory;
import ghidra.feature.vt.api.correlator.program.CombinedFunctionAndDataReferenceProgramCorrelatorFactory;
import ghidra.feature.vt.api.correlator.program.ExactDataMatchProgramCorrelatorFactory;
import ghidra.feature.vt.api.correlator.program.ExactMatchBytesProgramCorrelatorFactory;
import ghidra.feature.vt.api.correlator.program.ExactMatchInstructionsProgramCorrelatorFactory;
import ghidra.feature.vt.api.correlator.program.ExactMatchMnemonicsProgramCorrelatorFactory;
import ghidra.feature.vt.api.db.VTSessionDB;
import ghidra.feature.vt.api.main.VTAssociation;
import ghidra.feature.vt.api.main.VTAssociationStatus;
import ghidra.feature.vt.api.main.VTAssociationType;
import ghidra.feature.vt.api.main.VTMatch;
import ghidra.feature.vt.api.main.VTMatchSet;
import ghidra.feature.vt.api.main.VTProgramCorrelatorFactory;
import ghidra.feature.vt.api.util.VTOptions;
import ghidra.feature.vt.gui.plugin.AddressCorrelatorManager;
import ghidra.feature.vt.gui.util.ImpliedMatchUtils;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * The symbols-first auto version tracking pipeline (PLAN.md section 6.1). Name evidence goes
 * first because builds with symbols make it near-certain; byte, instruction and reference
 * evidence then fills the gaps, but is only auto-accepted when the names do not contradict
 * it. Each step is one correlator run (one match set, visible in Ghidra's VT tool) and one
 * undo step.
 */
public final class SymbolsFirstPipeline {

	/** Which evidence applies: same instruction set, or across architectures (x86-64 / x86). */
	public enum Profile {
		AUTO, SAME_ARCH, CROSS_ARCH;

		public String key() {
			return name().toLowerCase(Locale.ROOT);
		}

		public static Profile parse(String s) {
			try {
				return valueOf(s.toUpperCase(Locale.ROOT));
			}
			catch (IllegalArgumentException e) {
				throw new ToolException("profile must be auto, same_arch or cross_arch.");
			}
		}
	}

	public record Options(boolean includeData, double minReferenceSimilarity, int minImpliedVotes,
			boolean autoAccept, boolean bsim, Profile profile) {
		public static final Options DEFAULTS = new Options(true, 0.8, 2, true, true, Profile.AUTO);
	}

	private final VTSessionDB s;
	private final Options opt;
	private final Program src;
	private final Program dst;
	private VtOps.NameIndex srcNames;
	private VtOps.NameIndex dstNames;
	private final List<Map<String, Object>> steps = new ArrayList<>();
	/** Names of the steps this run will take, in order. */
	private final List<String> plan = new ArrayList<>();
	private TaskMonitor monitor = TaskMonitor.DUMMY;

	public SymbolsFirstPipeline(VTSessionDB session, Options options) {
		this.s = session;
		this.opt = options;
		this.src = session.getSourceProgram();
		this.dst = session.getDestinationProgram();
	}

	public Map<String, Object> run(TaskMonitor monitor) throws CancelledException {
		long t0 = System.currentTimeMillis();
		Map<String, Object> pre = Preflight.check(src, dst);
		if (!(Boolean) pre.get("ok")) {
			throw new ToolException("Preflight failed: " + pre.get("errors"));
		}
		Profile profile = opt.profile() != Profile.AUTO ? opt.profile()
				: Preflight.isCrossArchitecture(src, dst) ? Profile.CROSS_ARCH : Profile.SAME_ARCH;
		boolean cross = profile == Profile.CROSS_ARCH;
		this.monitor = monitor;
		plan.addAll(List.of("mangled_names", "normalized_names"));
		if (!cross) {
			plan.addAll(List.of("exact_bytes", "exact_instructions", "exact_mnemonics"));
		}
		plan.addAll(List.of("vtable_slots", "string_references"));
		if (opt.includeData()) {
			plan.add("exact_data");
		}
		plan.addAll(List.of("references", "implied"));
		if (opt.bsim()) {
			plan.add("bsim_candidates");
		}
		plan.add("conflicts");
		Jobs.detail(monitor, "steps_planned", List.copyOf(plan));
		monitor.setMessage("Indexing names");
		srcNames = new VtOps.NameIndex(src, monitor);
		dstNames = new VtOps.NameIndex(dst, monitor);

		// 1-2: names. Mangled names are exact signatures; normalized names cover the rest.
		// Across architectures, MSVC names are compared without __ptr64 and calling conventions.
		BangerMangledNameProgramCorrelatorFactory mangled =
			new BangerMangledNameProgramCorrelatorFactory();
		VTOptions mangledOpts = mangled.createDefaultOptions();
		mangledOpts.setBoolean(BangerMangledNameProgramCorrelatorFactory.CROSS_ARCH, cross);
		step("mangled_names", mangled, mangledOpts, (m, a) -> true, monitor);
		step("normalized_names", new BangerNormalizedSymbolProgramCorrelatorFactory(),
			(m, a) -> m.getConfidenceScore().getScore() >= 10.0, monitor);

		BiPredicate<VTMatch, VTAssociation> compatible = (m, a) -> compatible(a);
		if (!cross) {
			// 3: identical code. A different name is accepted only if it looks like a rename.
			step("exact_bytes", new ExactMatchBytesProgramCorrelatorFactory(), compatible, monitor);
			step("exact_instructions", new ExactMatchInstructionsProgramCorrelatorFactory(),
				compatible, monitor);
			// Mnemonic-only equality is weaker: require agreeing names.
			step("exact_mnemonics", new ExactMatchMnemonicsProgramCorrelatorFactory(),
				(m, a) -> agree(a), monitor);
		}

		// 4: code-independent structure: vtable slots, then functions anchored by rare strings.
		step("vtable_slots", new BangerVTableSlotProgramCorrelatorFactory(), compatible, monitor);
		step("string_references", new BangerStringReferenceProgramCorrelatorFactory(),
			(m, a) -> m.getConfidenceScore()
					.getScore() >= BangerStringReferenceProgramCorrelatorFactory.ANCHORED_CONFIDENCE &&
				compatible(a),
			monitor);

		// 5: data with identical bytes.
		if (opt.includeData()) {
			step("exact_data", new ExactDataMatchProgramCorrelatorFactory(), compatible, monitor);
		}

		// 6: reference structure around already accepted matches.
		step("references", new CombinedFunctionAndDataReferenceProgramCorrelatorFactory(),
			(m, a) -> m.getSimilarityScore().getScore() >= opt.minReferenceSimilarity() &&
				compatible(a),
			monitor);

		// 7: implied matches voted for by accepted function matches.
		implied(monitor);

		// 8: BSim feature-vector similarity, seeded by the accepted matches. Proposals only:
		// they show up in vt_unmatched and count as evidence when resolving conflicts.
		bsim(monitor);

		// 9: ambiguous name candidates: take the one most correlators agree on.
		resolveConflicts(monitor);

		Map<String, Object> out = new LinkedHashMap<>();
		out.put("session", s.getDomainFile().getPathname());
		out.put("profile", profile.key());
		out.put("preflight_warnings", pre.get("warnings"));
		out.put("steps", steps);
		out.put("accepted_functions", count(VTAssociationType.FUNCTION));
		out.put("accepted_data", count(VTAssociationType.DATA));
		out.put("source_functions", functions(src));
		out.put("destination_functions", functions(dst));
		out.put("elapsed_seconds", Math.round((System.currentTimeMillis() - t0) / 100.0) / 10.0);
		out.put("next",
			"Review with vt_matches {\"status\": \"available\"}; transfer annotations with " +
				"vt_apply_markup; summarize changes with vt_diff_report.");
		return out;
	}

	private void step(String name, VTProgramCorrelatorFactory f,
			BiPredicate<VTMatch, VTAssociation> accept,
			TaskMonitor monitor) throws CancelledException {
		step(name, f, null, accept, monitor);
	}

	private void step(String name, VTProgramCorrelatorFactory f, VTOptions opts,
			BiPredicate<VTMatch, VTAssociation> accept, TaskMonitor monitor)
			throws CancelledException {
		String label = begin(name, f.getName(), monitor);
		long t = System.currentTimeMillis();
		int[] counts = new int[2];
		Writes.run(s, "pipeline " + name, () -> {
			VTMatchSet ms = VtOps.correlate(s, f, opts, true, monitor);
			counts[0] = ms.getMatchCount();
			if (opt.autoAccept()) {
				List<VTMatch> matches = new ArrayList<>(ms.getMatches());
				matches.sort(
					Comparator.comparingDouble((VTMatch m) -> -m.getConfidenceScore().getScore())
							.thenComparing(VTMatch::getSourceAddress));
				Map<Address, Integer> perSource = new HashMap<>();
				Map<Address, Integer> perDest = new HashMap<>();
				for (VTMatch m : matches) {
					perSource.merge(m.getSourceAddress(), 1, Integer::sum);
					perDest.merge(m.getDestinationAddress(), 1, Integer::sum);
				}
				for (VTMatch m : matches) {
					VTAssociation a = m.getAssociation();
					boolean unique = perSource.get(m.getSourceAddress()) == 1 &&
						perDest.get(m.getDestinationAddress()) == 1;
					if (unique && a.getStatus() == VTAssociationStatus.AVAILABLE &&
						accept.test(m, a)) {
						counts[1] += tryAccept(a);
					}
				}
			}
			committing(label, monitor);
			return null;
		});
		record(name, f.getName(), counts[0], counts[1], t);
	}

	private void implied(TaskMonitor monitor) throws CancelledException {
		String label = begin("implied", "voting", monitor);
		long t = System.currentTimeMillis();
		int[] counts = new int[2];
		Writes.run(s, "pipeline implied", () -> {
			AddressCorrelatorManager corr = new AddressCorrelatorManager(() -> s);
			List<VTAssociation> accepted = new ArrayList<>();
			for (VTAssociation a : s.getAssociationManager().getAssociations()) {
				if (a.getStatus() == VTAssociationStatus.ACCEPTED &&
					a.getType() == VTAssociationType.FUNCTION) {
					accepted.add(a);
				}
			}
			// One vote per accepted function pair: report it, the step can take minutes.
			monitor.initialize(accepted.size());
			for (VTAssociation a : accepted) {
				monitor.checkCancelled();
				Function sf = src.getFunctionManager().getFunctionAt(a.getSourceAddress());
				Function df = dst.getFunctionManager().getFunctionAt(a.getDestinationAddress());
				if (sf != null && df != null) {
					ImpliedMatchUtils.updateImpliedMatchForAcceptedAssocation(sf, df, s, corr,
						monitor);
				}
				monitor.incrementProgress(1);
			}
			monitor.setMessage(label + ": accepting");
			VTMatchSet implied = s.getImpliedMatchSet();
			counts[0] = implied.getMatchCount();
			if (opt.autoAccept()) {
				for (VTMatch m : new ArrayList<>(implied.getMatches())) {
					VTAssociation a = m.getAssociation();
					if (a.getStatus() == VTAssociationStatus.AVAILABLE &&
						a.getVoteCount() >= opt.minImpliedVotes() &&
						uncontested(a) && compatible(a)) {
						counts[1] += tryAccept(a);
					}
				}
			}
			committing(label, monitor);
			return null;
		});
		record("implied", "Implied Match (votes >= " + opt.minImpliedVotes() + ")", counts[0],
			counts[1], t);
	}

	private void bsim(TaskMonitor monitor) throws CancelledException {
		if (!opt.bsim()) {
			return;
		}
		String label = begin("bsim_candidates", "proposals for what is left", monitor);
		long t = System.currentTimeMillis();
		int[] counts = new int[1];
		BSimProgramCorrelatorFactory f = new BSimProgramCorrelatorFactory();
		try {
			Writes.run(s, "pipeline bsim", () -> {
				// Whole programs: BSim needs the accepted functions as seeds for its neighborhoods.
				VTMatchSet ms = VtOps.correlate(s, f, null, false, monitor);
				counts[0] = ms.getMatchCount();
				committing(label, monitor);
				return null;
			});
			record("bsim_candidates", f.getName() + " (proposals only)", counts[0], 0, t);
		}
		catch (ToolException e) {
			if (monitor.isCancelled()) {
				throw new CancelledException();
			}
			record("bsim_candidates", f.getName() + " (proposals only)", 0, 0, t);
			steps.get(steps.size() - 1).put("error", e.getMessage());
			publishSteps();
		}
	}

	private void resolveConflicts(TaskMonitor monitor) throws CancelledException {
		String label = begin("conflicts", "conflict resolution", monitor);
		long t = System.currentTimeMillis();
		int[] counts = new int[2];
		if (!opt.autoAccept()) {
			record("conflicts", "(conflict resolution)", 0, 0, t);
			return;
		}
		Writes.run(s, "pipeline conflicts", () -> {
			Map<Address, List<VTAssociation>> bySource = new HashMap<>();
			for (VTAssociation a : s.getAssociationManager().getAssociations()) {
				if (a.getStatus() == VTAssociationStatus.AVAILABLE) {
					bySource.computeIfAbsent(a.getSourceAddress(), k -> new ArrayList<>()).add(a);
				}
			}
			for (List<VTAssociation> group : bySource.values()) {
				if (group.size() < 2) {
					continue;
				}
				counts[0]++;
				// Evidence = how many correlators proposed the pair; ties are left for review.
				group.sort(Comparator.comparingInt((VTAssociation a) -> -s.getMatches(a).size()));
				int best = s.getMatches(group.get(0)).size();
				int second = s.getMatches(group.get(1)).size();
				if (best >= 2 && best > second && compatible(group.get(0))) {
					counts[1] += tryAccept(group.get(0));
				}
			}
			committing(label, monitor);
			return null;
		});
		record("conflicts", "(conflict resolution)", counts[0], counts[1], t);
	}

	private int tryAccept(VTAssociation a) {
		try {
			a.setAccepted();
			return 1;
		}
		catch (Exception e) {
			return 0; // blocked by an accepted competitor
		}
	}

	/** No accepted or other available association competes for either side. */
	private boolean uncontested(VTAssociation a) {
		for (VTAssociation other : s.getAssociationManager()
				.getRelatedAssociationsBySourceAndDestinationAddress(a.getSourceAddress(),
					a.getDestinationAddress())) {
			if (!other.equals(a) && other.getStatus() != VTAssociationStatus.REJECTED) {
				return false;
			}
		}
		return true;
	}

	private boolean compatible(VTAssociation a) {
		return VtOps.namesCompatible(srcNames.at(a.getSourceAddress()),
			dstNames.at(a.getDestinationAddress()),
			srcNames, dstNames);
	}

	private boolean agree(VTAssociation a) {
		return VtOps.namesAgree(srcNames.at(a.getSourceAddress()),
			dstNames.at(a.getDestinationAddress()));
	}

	private void record(String step, String correlator, int matches, int accepted, long t0) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("step", step);
		m.put("correlator", correlator);
		m.put("matches", matches);
		m.put("accepted", accepted);
		m.put("seconds", Math.round((System.currentTimeMillis() - t0) / 100.0) / 10.0);
		steps.add(m);
		publishSteps();
	}

	/**
	 * Starts a planned step: job_status shows it as step i of n. Returns its label for the
	 * monitor messages of the step.
	 */
	private String begin(String name, String what, TaskMonitor monitor)
			throws CancelledException {
		monitor.checkCancelled();
		int index = plan.indexOf(name) + 1;
		String label = "Step " + index + "/" + plan.size() + " " + name;
		monitor.setMessage(label + ": " + what);
		Jobs.detail(monitor, "step", name);
		Jobs.detail(monitor, "step_index", index);
		Jobs.detail(monitor, "step_count", plan.size());
		return label;
	}

	/**
	 * The step's work is done and its transaction is about to commit, which for a big step
	 * can take a while without reporting anything.
	 */
	private static void committing(String label, TaskMonitor monitor) {
		monitor.setMessage(label + ": committing");
	}

	/** Lets job_status show the finished steps while the pipeline still runs. */
	private void publishSteps() {
		Jobs.detail(monitor, "steps_done", steps.stream().map(LinkedHashMap::new).toList());
	}

	private int count(VTAssociationType type) {
		int n = 0;
		for (VTAssociation a : s.getAssociationManager().getAssociations()) {
			if (a.getStatus() == VTAssociationStatus.ACCEPTED && a.getType() == type) {
				n++;
			}
		}
		return n;
	}

	private static int functions(Program p) {
		int n = 0;
		for (Function f : p.getFunctionManager().getFunctions(true)) {
			if (!f.isThunk()) {
				n++;
			}
		}
		return n;
	}
}
