package banger.mcp.vt;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import banger.mcp.ghidra.Fmt;
import ghidra.feature.vt.api.db.VTSessionDB;
import ghidra.feature.vt.api.main.VTAssociation;
import ghidra.feature.vt.api.main.VTAssociationStatus;
import ghidra.feature.vt.api.main.VTAssociationType;
import ghidra.feature.vt.api.main.VTMarkupItem;
import ghidra.feature.vt.api.main.VTMarkupItemConsideredStatus;
import ghidra.feature.vt.api.main.VTMarkupItemStatus;
import ghidra.feature.vt.api.main.VTMatchSet;
import ghidra.feature.vt.api.main.VTProgramCorrelator;
import ghidra.feature.vt.api.main.VTProgramCorrelatorFactory;
import ghidra.feature.vt.api.main.VTSession;
import ghidra.feature.vt.api.markuptype.DataTypeMarkupType;
import ghidra.feature.vt.api.markuptype.FunctionSignatureMarkupType;
import ghidra.feature.vt.api.markuptype.LabelMarkupType;
import ghidra.feature.vt.api.markuptype.VTMarkupType;
import ghidra.feature.vt.api.util.Stringable;
import ghidra.feature.vt.api.util.VTOptions;
import ghidra.feature.vt.gui.plugin.AddressCorrelatorManager;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.util.AddressCorrelation;
import ghidra.program.util.AddressCorrelationRange;
import ghidra.program.util.ProgramLocation;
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
	 * The markup items of a match, each with a destination address where one can be found.
	 * {@link VTAssociation#getMarkupItems} leaves the destination empty for items whose type
	 * does not fix it (labels, most comments); applying those fails with "Cannot apply a markup
	 * item without first setting the destination address". Ghidra's version tracking window
	 * fills them in by correlating the source address inside the matched function or data,
	 * and so does this. An item at the match's own source address (a label on the function's
	 * entry or the data's start) goes to the match's destination address: the match says so,
	 * whatever the correlator makes of the code. Where the correlator finds nothing, a label
	 * goes to the symbol of the same name in the matched destination function or data, and
	 * an item in data, or in a function of unchanged size whose instruction there is the
	 * same, keeps its offset. The addresses are transient defaults: nothing is written to the
	 * session.
	 *
	 * @param selected markup types being applied. Their items are reset if an earlier apply
	 *            failed (Ghidra stores "Apply Failed" and will not apply such an item again), and
	 *            they take the addresses in {@code explicit}. Both write to the session, so they
	 *            need a transaction. Empty for none.
	 * @param explicit destination addresses given by the caller, by source address; they win
	 *            over everything else and are stored with the session, as when the user sets
	 *            one in Ghidra's version tracking window
	 */
	public static Collection<VTMarkupItem> markupItems(VTAssociation a,
			AddressCorrelatorManager correlators, Set<VTMarkupType> selected,
			Map<Address, Address> explicit, TaskMonitor monitor) throws CancelledException {
		Collection<VTMarkupItem> items = a.getMarkupItems(monitor);
		AddressCorrelation correlation = null;
		boolean looked = false;
		for (VTMarkupItem item : items) {
			boolean chosen = selected.contains(item.getMarkupType());
			if (chosen && item.getStatus() == VTMarkupItemStatus.FAILED_APPLY) {
				// As Ghidra's "clear match" does; it also drops a stored destination address.
				item.setConsidered(VTMarkupItemConsideredStatus.UNCONSIDERED);
			}
			if (item.getSourceAddress() == null || item.canUnapply()) {
				continue;
			}
			Address given = chosen ? explicit.get(item.getSourceAddress()) : null;
			if (given != null) {
				item.setDestinationAddress(given);
				continue;
			}
			if (destination(item) != null) {
				continue;
			}
			if (item.getSourceAddress().equals(a.getSourceAddress())) {
				item.setDefaultDestinationAddress(a.getDestinationAddress(), "match");
				continue;
			}
			if (!looked) {
				correlation = correlation(a, correlators);
				looked = true;
			}
			AddressCorrelationRange range = correlation == null ? null
					: correlation.getCorrelatedDestinationRange(item.getSourceAddress(), monitor);
			if (range != null) {
				item.setDefaultDestinationAddress(range.getMinAddress(),
					range.getCorrelatorName());
				continue;
			}
			Address byName = item.getMarkupType() == LabelMarkupType.INSTANCE
					? sameNamedLabel(a, item.getSourceAddress())
					: null;
			if (byName != null) {
				item.setDefaultDestinationAddress(byName, "same label name");
				continue;
			}
			Address byAnchor = fromAnchor(a, correlation, item.getSourceAddress(), monitor);
			if (byAnchor != null) {
				item.setDefaultDestinationAddress(byAnchor, "nearest correlated instruction");
				continue;
			}
			Address byOffset = sameOffset(a, item.getSourceAddress());
			if (byOffset != null) {
				item.setDefaultDestinationAddress(byOffset, "same offset");
			}
		}
		return items;
	}

	/** The markup items of a match for display: no writes, nothing given by the caller. */
	public static Collection<VTMarkupItem> markupItems(VTAssociation a,
			AddressCorrelatorManager correlators, TaskMonitor monitor) throws CancelledException {
		return markupItems(a, correlators, Set.of(), Map.of(), monitor);
	}

	/**
	 * Where a label at {@code srcAddr} already exists, by name, in the matched destination
	 * function or data: one address only, else null.
	 */
	private static Address sameNamedLabel(VTAssociation a, Address srcAddr) {
		Program src = a.getSession().getSourceProgram();
		Program dst = a.getSession().getDestinationProgram();
		AddressSet scope = extent(dst, a.getDestinationAddress(), a.getType());
		Address found = null;
		for (Symbol sym : src.getSymbolTable().getSymbols(srcAddr)) {
			if (sym.isDynamic()) {
				continue;
			}
			for (Symbol d : dst.getSymbolTable().getSymbols(sym.getName())) {
				if (!scope.contains(d.getAddress())) {
					continue;
				}
				if (found != null && !found.equals(d.getAddress())) {
					return null; // ambiguous
				}
				found = d.getAddress();
			}
		}
		return found;
	}

	/** How far back {@link #fromAnchor} looks for an instruction it can place. */
	private static final int MAX_ANCHOR_DISTANCE = 16;

	/**
	 * For an instruction the correlator cannot place: the nearest instruction before it that
	 * is placed (by the correlator, or the entry by the match), then as many instructions
	 * forward in the destination. Every instruction on the way, the anchor included, must have
	 * the same mnemonic on both sides, so changed code yields null rather than a guess.
	 */
	private static Address fromAnchor(VTAssociation a, AddressCorrelation correlation,
			Address srcAddr, TaskMonitor monitor) throws CancelledException {
		if (a.getType() != VTAssociationType.FUNCTION) {
			return null;
		}
		Program src = a.getSession().getSourceProgram();
		Program dst = a.getSession().getDestinationProgram();
		Function sf = src.getFunctionManager().getFunctionAt(a.getSourceAddress());
		Function df = dst.getFunctionManager().getFunctionAt(a.getDestinationAddress());
		Instruction cur = src.getListing().getInstructionAt(srcAddr);
		if (sf == null || df == null || cur == null) {
			return null;
		}
		List<String> path = new ArrayList<>(); // mnemonics after the anchor, up to srcAddr
		for (int i = 0; i < MAX_ANCHOR_DISTANCE; i++) {
			path.add(0, cur.getMnemonicString());
			Instruction prev = src.getListing().getInstructionBefore(cur.getAddress());
			if (prev == null || !sf.getBody().contains(prev.getAddress())) {
				return null;
			}
			Address anchor = null;
			if (prev.getAddress().equals(a.getSourceAddress())) {
				anchor = a.getDestinationAddress();
			}
			else if (correlation != null) {
				AddressCorrelationRange r =
					correlation.getCorrelatedDestinationRange(prev.getAddress(), monitor);
				anchor = r == null ? null : r.getMinAddress();
			}
			if (anchor != null) {
				Instruction d = dst.getListing().getInstructionAt(anchor);
				if (d == null || !d.getMnemonicString().equals(prev.getMnemonicString())) {
					return null;
				}
				for (String mnemonic : path) {
					d = dst.getListing().getInstructionAfter(d.getAddress());
					if (d == null || !df.getBody().contains(d.getAddress()) ||
						!d.getMnemonicString().equals(mnemonic)) {
						return null;
					}
				}
				return d.getAddress();
			}
			cur = prev;
		}
		return null;
	}

	/**
	 * The same offset from the match's start, when that is safe: inside the destination data,
	 * or in a function whose size is unchanged and whose instruction there is the same.
	 */
	private static Address sameOffset(VTAssociation a, Address srcAddr) {
		Program src = a.getSession().getSourceProgram();
		Program dst = a.getSession().getDestinationProgram();
		long offset = srcAddr.subtract(a.getSourceAddress());
		if (offset <= 0) {
			return null;
		}
		Address candidate;
		try {
			candidate = a.getDestinationAddress().addNoWrap(offset);
		}
		catch (AddressOverflowException e) {
			return null;
		}
		if (a.getType() == VTAssociationType.DATA) {
			Data dd = dst.getListing().getDataAt(a.getDestinationAddress());
			return dd != null && offset < dd.getLength() ? candidate : null;
		}
		Function sf = src.getFunctionManager().getFunctionAt(a.getSourceAddress());
		Function df = dst.getFunctionManager().getFunctionAt(a.getDestinationAddress());
		if (sf == null || df == null ||
			sf.getBody().getNumAddresses() != df.getBody().getNumAddresses() ||
			!df.getBody().contains(candidate)) {
			return null;
		}
		Instruction si = src.getListing().getInstructionAt(srcAddr);
		Instruction di = dst.getListing().getInstructionAt(candidate);
		return si != null && di != null && si.getLength() == di.getLength() &&
			si.getMnemonicString().equals(di.getMnemonicString()) ? candidate : null;
	}

	/** "min-max" of the matched destination function or data, for messages. */
	public static String destinationRange(VTAssociation a) {
		AddressSet set =
			extent(a.getSession().getDestinationProgram(), a.getDestinationAddress(), a.getType());
		return Fmt.addr(set.getMinAddress()) + "-" + Fmt.addr(set.getMaxAddress());
	}

	/** The item's destination address, or null if it has none yet. */
	public static Address destination(VTMarkupItem item) {
		ProgramLocation loc = item.getDestinationLocation();
		return loc == null ? null : loc.getAddress();
	}

	/**
	 * Whether the destination of a markup item still holds only what nobody chose, for the
	 * "replace default only" mode where Ghidra has no such action (signatures and comments) or
	 * where the cross-architecture path applies markup itself (signatures and data types):
	 * <ul>
	 * <li>a signature that is default or was guessed by analysis (not user-defined or imported),
	 * <li>no defined data, or only undefined bytes,
	 * <li>no comment.
	 * </ul>
	 * Other kinds have Ghidra's own replace-default-only and are not decided here.
	 */
	public static boolean destinationIsDefault(VTMarkupItem item) {
		VTAssociation a = item.getAssociation();
		Program dst = a.getSession().getDestinationProgram();
		VTMarkupType t = item.getMarkupType();
		if (t == FunctionSignatureMarkupType.INSTANCE) {
			Function f = dst.getFunctionManager().getFunctionAt(a.getDestinationAddress());
			if (f == null) {
				return false;
			}
			SourceType s = f.getSignatureSource();
			return s == SourceType.DEFAULT || s == SourceType.ANALYSIS;
		}
		if (t == DataTypeMarkupType.INSTANCE) {
			Address at = destination(item);
			Data d = dst.getListing().getDataAt(at != null ? at : a.getDestinationAddress());
			return d == null || !d.isDefined() || Undefined.isUndefined(d.getDataType());
		}
		Stringable current = item.getCurrentDestinationValue();
		String text = current == null ? null : current.getDisplayString();
		return text == null || text.isBlank();
	}

	private static AddressCorrelation correlation(VTAssociation a,
			AddressCorrelatorManager correlators) {
		VTSession s = a.getSession();
		Program src = s.getSourceProgram();
		Program dst = s.getDestinationProgram();
		if (a.getType() == VTAssociationType.FUNCTION) {
			Function sf = src.getFunctionManager().getFunctionAt(a.getSourceAddress());
			Function df = dst.getFunctionManager().getFunctionAt(a.getDestinationAddress());
			return sf == null || df == null ? null : correlators.getCorrelator(sf, df);
		}
		Data sd = src.getListing().getDataAt(a.getSourceAddress());
		Data dd = dst.getListing().getDataAt(a.getDestinationAddress());
		return sd == null || dd == null ? null : correlators.getCorrelator(sd, dd);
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
