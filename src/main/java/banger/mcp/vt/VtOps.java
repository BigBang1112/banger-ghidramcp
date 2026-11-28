package banger.mcp.vt;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import banger.mcp.ghidra.Fmt;
import ghidra.feature.vt.api.db.VTSessionDB;
import ghidra.feature.vt.api.main.VTAssociation;
import ghidra.feature.vt.api.main.VTAssociationStatus;
import ghidra.feature.vt.api.main.VTAssociationType;
import ghidra.feature.vt.api.main.VTMatchSet;
import ghidra.feature.vt.api.main.VTProgramCorrelator;
import ghidra.feature.vt.api.main.VTProgramCorrelatorFactory;
import ghidra.feature.vt.api.util.VTOptions;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Version tracking helpers shared by the vt_ tools, the pipeline and the diff report. */
public final class VtOps {

	private VtOps() {
	}

	public static String id(VTAssociation a) {
		return Fmt.addr(a.getSourceAddress()) + "->" + Fmt.addr(a.getDestinationAddress());
	}

	/** Display name of the function or primary symbol at an address. */
	public static String name(Program p, Address a) {
		Function f = p.getFunctionManager().getFunctionAt(a);
		if (f != null) {
			return f.getName(true);
		}
		Symbol s = p.getSymbolTable().getPrimarySymbol(a);
		return s == null ? null : s.getName(true);
	}

	/**
	 * Runs a correlator over everything not yet in an accepted match. Must be called inside a
	 * session transaction.
	 */
	public static VTMatchSet correlate(VTSessionDB s, VTProgramCorrelatorFactory f, VTOptions opts,
			boolean excludeAccepted, TaskMonitor monitor) throws CancelledException {
		Program src = s.getSourceProgram();
		Program dst = s.getDestinationProgram();
		AddressSet srcSet = new AddressSet(src.getMemory().getLoadedAndInitializedAddressSet());
		AddressSet dstSet = new AddressSet(dst.getMemory().getLoadedAndInitializedAddressSet());
		if (excludeAccepted) {
			for (VTAssociation a : s.getAssociationManager().getAssociations()) {
				if (a.getStatus() == VTAssociationStatus.ACCEPTED) {
					srcSet.delete(extent(src, a.getSourceAddress(), a.getType()));
					dstSet.delete(extent(dst, a.getDestinationAddress(), a.getType()));
				}
			}
		}
		VTProgramCorrelator c = f.createCorrelator(src, srcSet, dst, dstSet,
			opts != null ? opts : f.createDefaultOptions());
		return c.correlate(s, monitor);
	}

	static AddressSet extent(Program p, Address a, VTAssociationType type) {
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

	/**
	 * The normalized name evidence of every function and named data item, plus the set of all
	 * those names: used to decide whether two differently named locations are a rename.
	 */
	public static final class NameIndex {
		final Map<Address, Set<String>> byAddress = new HashMap<>();
		final Set<String> all = new HashSet<>();

		public NameIndex(Program p, TaskMonitor monitor) throws CancelledException {
			NameNormalizer n = NameNormalizer.get();
			for (Function f : p.getFunctionManager().getFunctions(true)) {
				monitor.checkCancelled();
				add(f.getEntryPoint(), n.namesAt(p, f.getEntryPoint()));
			}
			DataIterator it = p.getListing().getDefinedData(true);
			while (it.hasNext()) {
				monitor.checkCancelled();
				Data d = it.next();
				if (d.getPrimarySymbol() != null && !d.getPrimarySymbol().isDynamic()) {
					add(d.getAddress(), n.namesAt(p, d.getAddress()));
				}
			}
		}

		private void add(Address a, Set<String> names) {
			if (!names.isEmpty()) {
				byAddress.put(a, names);
				all.addAll(names);
			}
		}

		public Set<String> at(Address a) {
			return byAddress.getOrDefault(a, Set.of());
		}
	}

	/** Names agree: they share a normalized name, or a side has no name evidence. */
	public static boolean namesAgree(Set<String> s, Set<String> d) {
		if (s.isEmpty() || d.isEmpty()) {
			return true;
		}
		for (String n : s) {
			if (d.contains(n)) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Names agree, or the pair looks like a rename: none of the source's names exist anywhere in
	 * the destination and none of the destination's names exist anywhere in the source.
	 */
	public static boolean namesCompatible(Set<String> s, Set<String> d, NameIndex srcIdx,
			NameIndex dstIdx) {
		if (namesAgree(s, d)) {
			return true;
		}
		for (String n : s) {
			if (dstIdx.all.contains(n)) {
				return false;
			}
		}
		for (String n : d) {
			if (srcIdx.all.contains(n)) {
				return false;
			}
		}
		return true;
	}
}
