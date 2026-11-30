package banger.mcp.vt;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeSet;

import generic.cache.CachingPool;
import generic.cache.CountingBasicFactory;
import generic.concurrent.ConcurrentQ;
import generic.concurrent.ConcurrentQBuilder;
import generic.concurrent.GThreadPool;
import generic.concurrent.QCallback;
import generic.concurrent.QResult;
import generic.jar.ResourceFile;
import generic.lsh.KandL;
import generic.lsh.LSHMemoryModel;
import generic.lsh.Partition;
import generic.lsh.vector.HashEntry;
import generic.lsh.vector.LSHVector;
import generic.lsh.vector.LSHVectorFactory;
import generic.lsh.vector.VectorCompare;
import generic.lsh.vector.WeightedLSHCosineVectorFactory;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileException;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.parallel.ParallelDecompiler;
import ghidra.app.decompiler.signature.SignatureResult;
import ghidra.feature.vt.api.BSimProgramCorrelatorFactory;
import ghidra.feature.vt.api.FunctionNode;
import ghidra.feature.vt.api.FunctionNodeContainer;
import ghidra.feature.vt.api.FunctionPair;
import ghidra.feature.vt.api.NamespaceNeighborhood;
import ghidra.feature.vt.api.NeighborGenerator;
import ghidra.feature.vt.api.NeighborGenerator.NeighborhoodPair;
import ghidra.feature.vt.api.PotentialPair;
import ghidra.feature.vt.api.main.VTAssociation;
import ghidra.feature.vt.api.main.VTAssociationStatus;
import ghidra.feature.vt.api.main.VTAssociationType;
import ghidra.feature.vt.api.main.VTMatchSet;
import ghidra.feature.vt.api.main.VTProgramCorrelator;
import ghidra.feature.vt.api.main.VTProgramCorrelatorAddressRestrictionPreference;
import ghidra.feature.vt.api.util.VTAbstractProgramCorrelator;
import ghidra.feature.vt.api.util.VTAbstractProgramCorrelatorFactory;
import ghidra.feature.vt.api.util.VTFunctionSizeUtil;
import ghidra.feature.vt.api.util.VTOptions;
import ghidra.features.bsim.query.GenSignatures;
import ghidra.framework.options.ToolOptions;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.CompilerSpec.EvaluationModelType;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.lang.PrototypeModel;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidra.util.xml.SpecXmlUtils;
import ghidra.xml.NonThreadedXmlPullParserImpl;
import ghidra.xml.XmlPullParser;

/**
 * Ghidra's BSim function matching with bounded memory, for programs with tens of thousands of
 * functions. The algorithm and scores are Ghidra's ({@code BSimProgramCorrelator} and
 * {@code BSimProgramCorrelatorMatching}, Apache License 2.0): feature vectors from the
 * decompiler, LSH binning to find similar pairs, unique high-confidence pairs and accepted
 * matches as seeds, then growth through call-graph neighborhoods.
 *
 * <p>Ghidra's version keeps every source/destination pair above 0.5 similarity. Clusters of
 * near-identical small functions (getters, stubs, destructors) make that quadratic: 10,000
 * similar functions on each side are 100 million pairs, tens of gigabytes. This version differs
 * in two ways:
 * <ul>
 * <li>Functions already in an accepted match are left out of the all-pairs search. The
 * algorithm discards their candidates anyway once it accepts them; they only contribute the
 * edge to their accepted partner, which is compared directly.</li>
 * <li>Each destination function keeps only its best {@value #MAX_CANDIDATES_DEFAULT}
 * candidates (option {@value #MAX_CANDIDATES}). Ties, common for identical small functions,
 * prefer the candidate at the closest relative position in the program, because builds keep
 * most of their function order. Neighborhood growth still compares small neighborhoods
 * directly, so a dropped candidate can come back there.</li>
 * </ul>
 * Accepted functions are never proposed for a different counterpart.
 */
public class BangerBSimProgramCorrelatorFactory extends VTAbstractProgramCorrelatorFactory {

	public static final String NAME = "BangerMCP: BSim Function Matching";

	static final String MAX_CANDIDATES = "Maximum Candidates per Function";
	static final int MAX_CANDIDATES_DEFAULT = 16;

	@Override
	public String getName() {
		return NAME;
	}

	@Override
	public String getDescription() {
		return "Ghidra's BSim function matching (data-flow feature vectors grown through the " +
			"call graph) with bounded memory: accepted functions are left out of the all-pairs " +
			"search and each function keeps at most " + MAX_CANDIDATES_DEFAULT +
			" candidates. Use it instead of '" + BSimProgramCorrelatorFactory.NAME +
			"' on large programs.";
	}

	@Override
	public int getPriority() {
		return 51;
	}

	@Override
	public VTProgramCorrelatorAddressRestrictionPreference getAddressRestrictionPreference() {
		return VTProgramCorrelatorAddressRestrictionPreference.RESTRICTION_NOT_ALLOWED;
	}

	@Override
	public VTOptions createDefaultOptions() {
		VTOptions o = new VTOptions(NAME);
		o.setEnum(BSimProgramCorrelatorFactory.MEMORY_MODEL,
			BSimProgramCorrelatorFactory.MEMORY_MODEL_DEFAULT);
		o.setDouble(BSimProgramCorrelatorFactory.SEED_CONF_THRESHOLD,
			BSimProgramCorrelatorFactory.SEED_CONF_THRESHOLD_DEFAULT);
		o.setDouble(BSimProgramCorrelatorFactory.IMPLICATION_THRESHOLD,
			BSimProgramCorrelatorFactory.IMPLICATION_THRESHOLD_DEFAULT);
		o.setBoolean(BSimProgramCorrelatorFactory.USE_ACCEPTED_MATCHES_AS_SEEDS,
			BSimProgramCorrelatorFactory.USE_ACCEPTED_MATCHES_AS_SEEDS_DEFAULT);
		o.setInt(MAX_CANDIDATES, MAX_CANDIDATES_DEFAULT);
		return o;
	}

	@Override
	protected VTProgramCorrelator doCreateCorrelator(Program src, AddressSetView srcSet,
			Program dst, AddressSetView dstSet, VTOptions options) {
		return new Correlator(src, srcSet, dst, dstSet, options);
	}

	static final class Correlator extends VTAbstractProgramCorrelator {
		private static final int TIMEOUT = 60;
		private static final double SIMILARITY_THRESHOLD = 0.5;

		private final LSHVectorFactory vectorFactory = new WeightedLSHCosineVectorFactory();

		Correlator(Program src, AddressSetView srcSet, Program dst, AddressSetView dstSet,
				ToolOptions options) {
			super(src, srcSet, dst, dstSet, options);
		}

		@Override
		public String getName() {
			return NAME;
		}

		@Override
		protected void doCorrelate(VTMatchSet matchSet, TaskMonitor monitor)
				throws CancelledException {
			ToolOptions o = getOptions();
			LSHMemoryModel model = o.getEnum(BSimProgramCorrelatorFactory.MEMORY_MODEL,
				BSimProgramCorrelatorFactory.MEMORY_MODEL_DEFAULT);
			double seedConf = o.getDouble(BSimProgramCorrelatorFactory.SEED_CONF_THRESHOLD,
				BSimProgramCorrelatorFactory.SEED_CONF_THRESHOLD_DEFAULT);
			double impConf = o.getDouble(BSimProgramCorrelatorFactory.IMPLICATION_THRESHOLD,
				BSimProgramCorrelatorFactory.IMPLICATION_THRESHOLD_DEFAULT);
			boolean acceptedSeeds =
				o.getBoolean(BSimProgramCorrelatorFactory.USE_ACCEPTED_MATCHES_AS_SEEDS,
					BSimProgramCorrelatorFactory.USE_ACCEPTED_MATCHES_AS_SEEDS_DEFAULT);
			int maxCandidates = Math.max(1, o.getInt(MAX_CANDIDATES, MAX_CANDIDATES_DEFAULT));

			try {
				LanguageID id1 = getSourceProgram().getLanguageID();
				LanguageID id2 = getDestinationProgram().getLanguageID();
				ResourceFile weights = GenSignatures.getWeightsFile(id1, id2);
				if (weights == null) {
					throw new IllegalStateException("BSim cannot compare " +
						id1.getIdAsString() + " with " + id2.getIdAsString() +
						": the architectures are too different.");
				}
				// Constant pool languages (Dalvik, JVM): namespaces are reliable and calls are
				// references, not absolute addresses.
				boolean cpool = weights.getName().contains("cpool");
				try (InputStream in = weights.getInputStream()) {
					XmlPullParser parser = new NonThreadedXmlPullParserImpl(in,
						"Vector weights parser", SpecXmlUtils.getXmlHandler(), false);
					vectorFactory.readWeights(parser);
				}

				monitor.setMessage("BSim: feature vectors of source functions");
				FunctionNodeContainer srcNodes = new FunctionNodeContainer(getSourceProgram(),
					nodes(getSourceProgram(), getSourceAddressSet(), cpool, monitor));
				monitor.setMessage("BSim: feature vectors of destination functions");
				FunctionNodeContainer dstNodes =
					new FunctionNodeContainer(getDestinationProgram(),
						nodes(getDestinationProgram(), getDestinationAddressSet(), cpool,
							monitor));

				Matching m = new Matching(srcNodes, dstNodes, vectorFactory, seedConf, impConf,
					cpool, model, maxCandidates);
				m.markAccepted(matchSet, acceptedSeeds, monitor);
				m.discoverPotentialMatches(monitor);
				if (!m.chooseSeeds(monitor)) {
					Msg.info(this, "BSim found no seeds");
				}
				List<FunctionPair> result = m.doMatching(monitor);

				monitor.setMessage("BSim: adding matches");
				monitor.initialize(result.size());
				for (FunctionPair p : result) {
					monitor.checkCancelled();
					matchSet.addMatch(p.getMatch(matchSet));
					monitor.incrementProgress(1);
				}
			}
			catch (CancelledException e) {
				throw e;
			}
			catch (InterruptedException e) {
				Thread.currentThread().interrupt();
				CancelledException c = new CancelledException();
				c.initCause(e);
				throw c;
			}
			catch (RuntimeException e) {
				throw e;
			}
			catch (Exception e) {
				throw new IllegalStateException("BSim failed: " + e.getMessage(), e);
			}
		}

		private List<FunctionNode> nodes(Program program, AddressSetView set, boolean callRefs,
				TaskMonitor monitor) throws Exception {
			monitor.checkCancelled();
			CachingPool<DecompInterface> pool =
				new CachingPool<>(new DecompilerFactory(program, vectorFactory.getSettings()));
			List<FunctionNode> out;
			try {
				AddressSetView functions =
					VTFunctionSizeUtil.minimumSizeFunctionFilter(program, set, 0, monitor);
				out = ParallelDecompiler.decompileFunctions(
					new VectorCallback(pool, vectorFactory, callRefs), program, functions,
					monitor);
			}
			finally {
				pool.dispose();
			}
			out = new ArrayList<>(out);
			// Every external function gets the same vector: only the call graph tells them apart.
			LSHVector external = vectorFactory.buildVector(new int[] { 0xfade5eed });
			FunctionIterator it = program.getFunctionManager().getExternalFunctions();
			while (it.hasNext()) {
				monitor.checkCancelled();
				out.add(new FunctionNode(it.next(), external, new ArrayList<>()));
			}
			return out;
		}
	}

	/** The matching stages of Ghidra's BSimProgramCorrelatorMatching, with bounded memory. */
	static final class Matching {
		private final FunctionNodeContainer srcNodes;
		private final FunctionNodeContainer dstNodes;
		private final LSHVectorFactory vectorFactory;
		private double seedConf;
		private final double impConf;
		private final boolean namespaces;
		private final LSHMemoryModel model;
		private final int maxCandidates;

		/** Relative position (0..1) of every node in its program's address order. */
		private final Map<FunctionNode, Double> position = new HashMap<>();
		private final Set<FunctionPair> seeds = new LinkedHashSet<>();
		private List<FunctionPair> discovered = new ArrayList<>();
		private final TreeSet<PotentialPair> implications = new TreeSet<>();
		private final List<FunctionPair> matches = new ArrayList<>();

		Matching(FunctionNodeContainer srcNodes, FunctionNodeContainer dstNodes,
				LSHVectorFactory vectorFactory, double seedConf, double impConf,
				boolean namespaces, LSHMemoryModel model, int maxCandidates) {
			this.srcNodes = srcNodes;
			this.dstNodes = dstNodes;
			this.vectorFactory = vectorFactory;
			this.seedConf = seedConf;
			this.impConf = impConf;
			this.namespaces = namespaces;
			this.model = model;
			this.maxCandidates = maxCandidates;
			positions(srcNodes);
			positions(dstNodes);
		}

		private void positions(FunctionNodeContainer c) {
			double n = Math.max(1, c.size());
			int i = 0;
			for (Iterator<FunctionNode> it = c.iterator(); it.hasNext(); i++) {
				position.put(it.next(), i / n);
			}
		}

		/**
		 * Functions in accepted matches are taken: they are left out of the search and never
		 * proposed elsewhere. With accepted seeds, each accepted pair similar enough for BSim
		 * (similarity 0.5, as Ghidra's binning requires) becomes a seed.
		 */
		void markAccepted(VTMatchSet matchSet, boolean asSeeds, TaskMonitor monitor)
				throws CancelledException {
			monitor.setMessage("BSim: accepted matches");
			Collection<VTAssociation> all =
				matchSet.getSession().getAssociationManager().getAssociations();
			monitor.initialize(all.size());
			VectorCompare cmp = new VectorCompare();
			for (VTAssociation a : all) {
				monitor.checkCancelled();
				monitor.incrementProgress(1);
				if (a.getType() != VTAssociationType.FUNCTION ||
					a.getStatus() != VTAssociationStatus.ACCEPTED) {
					continue;
				}
				FunctionNode sn = srcNodes.get(a.getSourceAddress());
				FunctionNode dn = dstNodes.get(a.getDestinationAddress());
				if (sn != null) {
					sn.setAcceptedMatch(true);
				}
				if (dn != null) {
					dn.setAcceptedMatch(true);
				}
				if (!asSeeds || sn == null || dn == null || sn.getVector() == null ||
					dn.getVector() == null) {
					continue;
				}
				double sim = sn.getVector().compare(dn.getVector(), cmp);
				if (sim < Correlator.SIMILARITY_THRESHOLD) {
					continue;
				}
				FunctionPair p =
					new FunctionPair(sn, dn, sim, vectorFactory.calculateSignificance(cmp));
				sn.addAssociate(dn, p);
				dn.addAssociate(sn, p);
				seeds.add(p);
			}
		}

		private static boolean searchable(FunctionNode n) {
			return n != null && !n.isAcceptedMatch() && n.getVector() != null;
		}

		/** LSH lookup over the free source functions, then exact scores for each free destination. */
		void discoverPotentialMatches(TaskMonitor monitor) throws Exception {
			Binning binning = new Binning(model);
			monitor.setMessage("BSim: binning source functions");
			monitor.initialize(srcNodes.size());
			for (Iterator<FunctionNode> it = srcNodes.iterator(); it.hasNext();) {
				monitor.checkCancelled();
				monitor.incrementProgress(1);
				FunctionNode n = it.next();
				if (searchable(n)) {
					binning.add(n);
				}
			}
			List<FunctionNode> queries = new ArrayList<>();
			for (Iterator<FunctionNode> it = dstNodes.iterator(); it.hasNext();) {
				FunctionNode n = it.next();
				if (searchable(n)) {
					queries.add(n);
				}
			}

			monitor.setMessage("BSim: scoring candidate pairs");
			monitor.initialize(queries.size());
			GThreadPool pool = GThreadPool.getPrivateThreadPool("BangerBSimMatching");
			ConcurrentQ<FunctionNode, List<FunctionPair>> queue =
				new ConcurrentQBuilder<FunctionNode, List<FunctionPair>>().setThreadPool(pool)
						.setCollectResults(true)
						.setMonitor(monitor)
						.build(new CandidateCallback(binning));
			queue.add(queries);
			Collection<QResult<FunctionNode, List<FunctionPair>>> results;
			try {
				results = queue.waitForResults();
			}
			finally {
				queue.dispose();
			}
			for (QResult<FunctionNode, List<FunctionPair>> r : results) {
				monitor.checkCancelled();
				List<FunctionPair> pairs = r.getResult();
				if (pairs == null) {
					continue;
				}
				for (FunctionPair p : pairs) {
					p.getSourceNode().addAssociate(p.getDestNode(), p);
					p.getDestNode().addAssociate(p.getSourceNode(), p);
					discovered.add(p);
				}
			}
		}

		private final class CandidateCallback
				implements QCallback<FunctionNode, List<FunctionPair>> {
			private final Binning binning;

			CandidateCallback(Binning binning) {
				this.binning = binning;
			}

			@Override
			public List<FunctionPair> process(FunctionNode query, TaskMonitor monitor)
					throws Exception {
				monitor.checkCancelled();
				VectorCompare cmp = new VectorCompare();
				List<FunctionPair> found = new ArrayList<>();
				for (FunctionNode cand : binning.lookup(query)) {
					monitor.checkCancelled();
					double sim = cand.getVector().compare(query.getVector(), cmp);
					if (sim >= Correlator.SIMILARITY_THRESHOLD) {
						found.add(new FunctionPair(cand, query, sim,
							vectorFactory.calculateSignificance(cmp)));
					}
				}
				if (found.size() > maxCandidates) {
					double at = position.get(query);
					found.sort(Comparator
							.comparingDouble((FunctionPair p) -> -p.getConfResult())
							.thenComparingDouble(
								p -> Math.abs(position.get(p.getSourceNode()) - at))
							.thenComparing(p -> p.getSourceNode().getAddress()));
					found = new ArrayList<>(found.subList(0, maxCandidates));
				}
				monitor.incrementProgress(1);
				return found;
			}
		}

		/**
		 * Ghidra's seed selection: rounds accept the pairs without a competitor and drop
		 * contested pairs whose child count or size ratio is below a threshold that tightens
		 * each round. The accepted pairs above the seed confidence become seeds.
		 */
		boolean chooseSeeds(TaskMonitor monitor) throws CancelledException {
			monitor.setMessage("BSim: choosing seeds");
			List<FunctionPair> finalPairs = new ArrayList<>();
			Set<FunctionNode> matchedSrc = new HashSet<>();
			Set<FunctionNode> matchedDst = new HashSet<>();
			Map<FunctionNode, List<FunctionPair>> bySrc = new HashMap<>();
			Map<FunctionNode, List<FunctionPair>> byDst = new HashMap<>();
			List<FunctionPair> current = discovered;
			discovered = null;
			index(current, bySrc, byDst);

			int keep = current.size();
			boolean changed = keep > 0;
			double ratio = .5;
			while (changed) {
				monitor.checkCancelled();
				monitor.initialize(current.size());
				List<FunctionPair> held = new ArrayList<>();
				for (FunctionPair p : current) {
					monitor.checkCancelled();
					monitor.incrementProgress(1);
					FunctionNode s = p.getSourceNode();
					FunctionNode d = p.getDestNode();
					if (bySrc.get(s).size() == 1 && byDst.get(d).size() == 1) {
						finalPairs.add(p);
						matchedSrc.add(s);
						matchedDst.add(d);
					}
					else if (!matchedSrc.contains(s) && !matchedDst.contains(d)) {
						int sk = s.getChildren().size();
						int dk = d.getChildren().size();
						int max = Math.max(sk, dk);
						double childRatio = max == 0 ? 0 : (double) Math.min(sk, dk) / max;
						double len = (double) s.getLen() / d.getLen();
						double lenRatio = Math.min(len, 1 / len);
						if (lenRatio > ratio && childRatio > ratio) {
							held.add(p);
						}
					}
				}
				changed = keep != current.size();
				keep = held.size();
				current = held;
				bySrc.clear();
				byDst.clear();
				index(current, bySrc, byDst);
				ratio = (2 + ratio) / 3;
			}
			if (!finalPairs.isEmpty()) {
				finalPairs.sort(
					Comparator.comparingDouble((FunctionPair p) -> -p.getConfResult()));
				double best = finalPairs.get(0).getConfResult();
				if (best < seedConf) {
					Msg.warn(this, "BSim seed confidence " + seedConf + " is above every " +
						"candidate; using " + best);
					seedConf = best;
				}
				for (FunctionPair p : finalPairs) {
					if (p.getConfResult() < seedConf) {
						break;
					}
					seeds.add(p);
				}
			}
			return !seeds.isEmpty();
		}

		private static void index(List<FunctionPair> pairs,
				Map<FunctionNode, List<FunctionPair>> bySrc,
				Map<FunctionNode, List<FunctionPair>> byDst) {
			for (FunctionPair p : pairs) {
				bySrc.computeIfAbsent(p.getSourceNode(), k -> new ArrayList<>(1)).add(p);
				byDst.computeIfAbsent(p.getDestNode(), k -> new ArrayList<>(1)).add(p);
			}
		}

		private void accept(FunctionPair p) {
			FunctionNode s = p.getSourceNode();
			FunctionNode d = p.getDestNode();
			s.setAcceptedMatch(true);
			d.setAcceptedMatch(true);
			matches.add(p);
			for (Iterator<Map.Entry<FunctionNode, FunctionPair>> it =
				s.getAssociateIterator(); it.hasNext();) {
				it.next().getKey().removeAssociate(s);
			}
			for (Iterator<Map.Entry<FunctionNode, FunctionPair>> it =
				d.getAssociateIterator(); it.hasNext();) {
				it.next().getKey().removeAssociate(d);
			}
			s.clearAssociates();
			d.clearAssociates();
		}

		private NeighborGenerator[] generators(int round) {
			List<NeighborGenerator> g = new ArrayList<>();
			g.add(new NeighborGenerator.Children(vectorFactory, impConf));
			g.add(new NeighborGenerator.Parents(vectorFactory, impConf));
			if (round > 0) {
				g.add(new NeighborGenerator.GrandChildren(vectorFactory, impConf));
				g.add(new NeighborGenerator.Siblings(vectorFactory, impConf));
				g.add(new NeighborGenerator.Spouses(vectorFactory, impConf));
				g.add(new NeighborGenerator.GrandParents(vectorFactory, impConf));
			}
			if (namespaces) {
				g.add(new NamespaceNeighborhood(vectorFactory, impConf,
					srcNodes, dstNodes));
			}
			return g.toArray(NeighborGenerator[]::new);
		}

		/** Grows the seeds through call-graph neighborhoods, best implication first. */
		List<FunctionPair> doMatching(TaskMonitor monitor) throws CancelledException {
			for (int round = 0; round < 2; round++) {
				monitor.checkCancelled();
				NeighborGenerator[] gens = generators(round);
				monitor.setMessage("BSim: matching round " + (round + 1));
				if (round == 0) {
					monitor.initialize(seeds.size());
					for (FunctionPair p : seeds) {
						monitor.checkCancelled();
						monitor.incrementProgress(1);
						accept(p);
						offer(analyze(p, gens));
					}
					seeds.clear();
				}
				else {
					implications.clear();
					monitor.initialize(matches.size());
					for (FunctionPair p : new ArrayList<>(matches)) {
						monitor.checkCancelled();
						monitor.incrementProgress(1);
						offer(analyze(p, gens));
					}
				}
				monitor.setMessage("BSim: gathering matches, round " + (round + 1));
				int maxSize = implications.size();
				monitor.initialize(maxSize + 1);
				while (!implications.isEmpty()) {
					monitor.checkCancelled();
					int size = implications.size();
					if (size > maxSize) {
						maxSize = size;
						monitor.setMaximum(maxSize + 1);
					}
					monitor.setProgress(maxSize - size + 1);
					PotentialPair best = implications.pollLast();
					FunctionPair bridge = best.getSource().findEdge(best.getDestination());
					if (bridge != null) {
						accept(bridge);
						offer(analyze(bridge, gens));
					}
					// The pair that implied this one proposes its next best.
					offer(analyze(best.getOrigin(), gens));
					if (implications.isEmpty() || implications.last().getScore() < impConf) {
						break;
					}
				}
			}

			// Hole patching: matched functions with exactly one caller each pair their callers.
			monitor.setMessage("BSim: patching holes");
			monitor.initialize(matches.size());
			VectorCompare cmp = new VectorCompare();
			for (FunctionPair p : new ArrayList<>(matches)) {
				monitor.checkCancelled();
				monitor.incrementProgress(1);
				Set<FunctionNode> sps = p.getSourceNode().getParents();
				Set<FunctionNode> dps = p.getDestNode().getParents();
				if (sps.size() != 1 || dps.size() != 1) {
					continue;
				}
				FunctionNode sp = sps.iterator().next();
				FunctionNode dp = dps.iterator().next();
				if (sp.findEdge(dp) == null && !sp.isAcceptedMatch() && !dp.isAcceptedMatch() &&
					sp.getVector() != null && dp.getVector() != null) {
					double sim = sp.getVector().compare(dp.getVector(), cmp);
					accept(new FunctionPair(sp, dp, sim, vectorFactory.calculateSignificance(cmp)));
				}
			}
			return matches;
		}

		private void offer(PotentialPair p) {
			if (p != null) {
				implications.add(p);
			}
		}

		private PotentialPair analyze(FunctionPair pair, NeighborGenerator[] gens) {
			FunctionNode s = pair.getSourceNode();
			FunctionNode d = pair.getDestNode();
			double conf = pair.getConfResult();
			double bestScore = 0;
			PotentialPair best = null;
			for (NeighborGenerator g : gens) {
				NeighborhoodPair n = g.generate(s, d);
				PotentialPair fwd = bestNeighbor(n.srcNeighbors, n.destNeighbors, conf);
				if (fwd.getScore() > bestScore) {
					bestScore = fwd.getScore();
					best = fwd;
				}
				PotentialPair back = bestNeighbor(n.destNeighbors, n.srcNeighbors, conf);
				if (back.getScore() > bestScore) {
					back.swap(); // built with the destination side first
					bestScore = back.getScore();
					best = back;
				}
			}
			if (best != null) {
				best.setOrigin(pair);
			}
			return best;
		}

		private static double adjust(double conf, FunctionNode a, FunctionNode b) {
			int kids = b.getChildren().size();
			double r = kids == 0 ? 0 : (double) a.getChildren().size() / kids;
			double kidRatio = Math.min(r, 1 / r);
			int rents = b.getParents().size();
			r = rents == 0 ? 0 : (double) a.getParents().size() / rents;
			double rentRatio = Math.min(r, 1 / r);
			r = (double) a.getLen() / b.getLen();
			double lenRatio = Math.min(r, 1 / r);
			return 0.25 * conf * lenRatio * (1 + kidRatio) * (1 + rentRatio);
		}

		private static PotentialPair bestNeighbor(Set<FunctionNode> as, Set<FunctionNode> bs,
				double conf) {
			List<PotentialPair> candidates = new ArrayList<>();
			PotentialPair best = new PotentialPair(null, null, 0.0);
			int bestCount = 0;
			for (FunctionNode rel : as) {
				if (rel.isAcceptedMatch()) {
					continue;
				}
				double bestAdjusted = 0;
				double sum = 0;
				double bestOriginal = 0;
				FunctionNode bestAssoc = null;
				for (Iterator<Map.Entry<FunctionNode, FunctionPair>> it =
					rel.getAssociateIterator(); it.hasNext();) {
					Map.Entry<FunctionNode, FunctionPair> e = it.next();
					if (!bs.contains(e.getKey())) {
						continue;
					}
					double value = e.getValue().getConfResult();
					double adjusted = adjust(value, rel, e.getKey());
					sum += adjusted;
					if (adjusted >= bestAdjusted) {
						bestAdjusted = adjusted;
						bestAssoc = e.getKey();
						bestOriginal = value;
					}
				}
				if (sum > 0) {
					double score = bs.size() * (bestOriginal + conf) * bestAdjusted / sum;
					PotentialPair p = new PotentialPair(rel, bestAssoc, score);
					candidates.add(p);
					if (score > best.getScore()) {
						best = p;
						bestCount = 1;
					}
					else if (score == best.getScore()) {
						bestCount++;
					}
				}
			}
			if (bestCount == 0 || best.getScore() == 0) {
				return new PotentialPair(null, null, 0.0);
			}
			return bestCount == 1 ? best : firstUnconflicted(candidates);
		}

		/** Among equal scores, best first, the first pair whose ends no other pair shares. */
		private static PotentialPair firstUnconflicted(List<PotentialPair> pairs) {
			pairs.sort(null);
			int last = pairs.size() - 1;
			while (last >= 0) {
				double score = pairs.get(last).getScore();
				int first = last - 1;
				while (first >= 0 && pairs.get(first).getScore() >= score) {
					first--;
				}
				for (int i = first + 1; i <= last; i++) {
					PotentialPair p = pairs.get(i);
					boolean free = true;
					for (int j = first + 1; j <= last && free; j++) {
						PotentialPair q = pairs.get(j);
						free = i == j ||
							(p.getSource() != q.getSource() &&
								p.getDestination() != q.getDestination());
					}
					if (free) {
						return p;
					}
				}
				last = first;
			}
			return new PotentialPair(null, null, 0.0);
		}
	}

	/** LSH binning (Ghidra's BinningSystem): L binnings of k random hyperplanes each. */
	static final class Binning {
		private final int[][] identities;
		private final List<Map<Integer, List<FunctionNode>>> bins = new ArrayList<>();

		Binning(LSHMemoryModel model) {
			int k = model.getK();
			int l = KandL.memoryModelToL(model);
			identities = new int[l][k];
			Random random = new Random(23);
			for (int i = 0; i < l; i++) {
				for (int j = 0; j < k; j++) {
					identities[i][j] = random.nextInt();
				}
				bins.add(new HashMap<>());
			}
		}

		void add(FunctionNode n) {
			HashEntry[] entries = n.getVector().getEntries();
			for (int i = 0; i < identities.length; i++) {
				bins.get(i)
						.computeIfAbsent(Partition.hash(identities[i], entries),
							k -> new ArrayList<>(2))
						.add(n);
			}
		}

		Set<FunctionNode> lookup(FunctionNode n) {
			HashEntry[] entries = n.getVector().getEntries();
			Set<FunctionNode> out = new HashSet<>();
			for (int i = 0; i < identities.length; i++) {
				List<FunctionNode> bin = bins.get(i).get(Partition.hash(identities[i], entries));
				if (bin != null) {
					out.addAll(bin);
				}
			}
			return out;
		}
	}

	private static final class DecompilerFactory extends CountingBasicFactory<DecompInterface> {
		private final Program program;
		private final int settings;

		DecompilerFactory(Program program, int settings) {
			this.program = program;
			this.settings = settings;
		}

		@Override
		public DecompInterface doCreate(int itemNumber) throws IOException {
			DecompileOptions options = new DecompileOptions();
			options.setNoCastPrint(true);
			try {
				PrototypeModel model = program.getCompilerSpec()
						.getPrototypeEvaluationModel(EvaluationModelType.EVAL_CURRENT);
				options.setProtoEvalModel(model.getName());
			}
			catch (Exception e) {
				Msg.warn(BangerBSimProgramCorrelatorFactory.class,
					"BSim: no prototype evaluation model: " + e.getMessage());
			}
			options.setDefaultTimeout(Correlator.TIMEOUT);
			DecompInterface d = new DecompInterface();
			d.setOptions(options);
			d.setSignatureSettings(settings);
			if (!d.openProgram(program)) {
				throw new IOException(d.getLastMessage());
			}
			return d;
		}

		@Override
		public void doDispose(DecompInterface d) {
			d.dispose();
		}
	}

	private static final class VectorCallback implements QCallback<Function, FunctionNode> {
		private final CachingPool<DecompInterface> pool;
		private final LSHVectorFactory vectorFactory;
		private final boolean callRefs;

		VectorCallback(CachingPool<DecompInterface> pool, LSHVectorFactory vectorFactory,
				boolean callRefs) {
			this.pool = pool;
			this.vectorFactory = vectorFactory;
			this.callRefs = callRefs;
		}

		@Override
		public FunctionNode process(Function f, TaskMonitor monitor) throws Exception {
			monitor.checkCancelled();
			DecompInterface d = pool.get();
			try {
				SignatureResult sig = d.generateSignatures(f, !callRefs, Correlator.TIMEOUT,
					monitor);
				LSHVector vec = null;
				ArrayList<Address> calls = new ArrayList<>();
				if (sig != null) {
					vec = vectorFactory.buildVector(sig.features);
					if (callRefs) {
						calls = callsByReference(f, monitor);
					}
					else if (sig.calllist != null) {
						calls = sig.calllist;
					}
				}
				else if (d.getLastMessage() != null &&
					d.getLastMessage().startsWith("Bad command")) {
					throw new DecompileException(NAME, d.getLastMessage());
				}
				return new FunctionNode(f, vec, calls);
			}
			finally {
				pool.release(d);
			}
		}

		private static ArrayList<Address> callsByReference(Function f, TaskMonitor monitor)
				throws CancelledException {
			ArrayList<Address> out = new ArrayList<>();
			var refs = f.getProgram().getReferenceManager();
			for (Address a : f.getBody().getAddresses(true)) {
				monitor.checkCancelled();
				for (var r : refs.getReferencesFrom(a)) {
					if (r.getReferenceType().isCall()) {
						out.add(r.getToAddress());
					}
				}
			}
			return out;
		}
	}
}
