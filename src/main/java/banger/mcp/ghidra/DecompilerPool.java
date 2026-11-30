package banger.mcp.ghidra;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

import banger.mcp.server.ToolException;
import ghidra.app.decompiler.ClangLine;
import ghidra.app.decompiler.ClangToken;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.component.DecompilerUtils;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.util.task.TaskMonitor;

/**
 * Bounded pool of {@link DecompInterface}s per program plus an LRU cache of results keyed by
 * function entry and program modification number, so repeated requests are free and edits
 * invalidate naturally.
 */
public final class DecompilerPool implements AutoCloseable {

	/** Decompiled function as lines, with the lowest address each line maps to (may be null). */
	public record Decompiled(String signature, List<String> lines, List<Address> lineAddresses) {}

	private static final int PER_PROGRAM = 2;
	private static final int CACHE_SIZE = 256;

	/**
	 * Cache key. Programs compare by identity (DomainObjects do not override equals), so two
	 * programs never share entries, which a key built from their hash codes could not promise.
	 */
	private record Key(Program program, long modification, Address entry) {}

	private final Map<Program, Slot> slots = new IdentityHashMap<>();
	private final Map<Key, Decompiled> cache = new LinkedHashMap<>(64, 0.75f, true) {
		@Override
		protected boolean removeEldestEntry(Map.Entry<Key, Decompiled> e) {
			return size() > CACHE_SIZE;
		}
	};

	private static final class Slot {
		final Semaphore permits = new Semaphore(PER_PROGRAM);
		final Deque<DecompInterface> idle = new ArrayDeque<>();
		final List<DecompInterface> all = new ArrayList<>();
	}

	public Decompiled decompile(Function f, int timeoutSeconds) {
		Program program = f.getProgram();
		Key key = new Key(program, program.getModificationNumber(), f.getEntryPoint());
		synchronized (cache) {
			Decompiled hit = cache.get(key);
			if (hit != null) {
				return hit;
			}
		}
		Decompiled d = toLines(run(f, timeoutSeconds));
		synchronized (cache) {
			cache.put(key, d);
		}
		return d;
	}

	/** A fresh (uncached) decompilation, for edits that need the decompiler's variables. */
	public HighFunction highFunction(Function f, int timeoutSeconds) {
		HighFunction hf = run(f, timeoutSeconds).getHighFunction();
		if (hf == null) {
			throw new ToolException(
				"The decompiler produced no variable model for " + Fmt.qualified(f) + ".");
		}
		return hf;
	}

	private DecompileResults run(Function f, int timeoutSeconds) {
		if (f.isExternal()) {
			throw new ToolException(Fmt.qualified(f) + " is an external (imported) function; " +
				"there is no code to decompile.");
		}
		Program program = f.getProgram();
		Slot slot = slot(program);
		DecompInterface ifc = acquire(slot, program);
		try {
			DecompileResults r;
			try {
				r = ifc.decompileFunction(f, timeoutSeconds, TaskMonitor.DUMMY);
			}
			catch (RuntimeException e) {
				// The decompiler process may be in any state now: do not hand it out again.
				discard(slot, ifc);
				ifc = null;
				throw e;
			}
			if (r == null || !r.decompileCompleted() || r.getDecompiledFunction() == null) {
				String msg = r == null ? ifc.getLastMessage() : r.getErrorMessage();
				if (r != null && r.isTimedOut()) {
					msg = "timed out after " + timeoutSeconds + "s";
				}
				// A crashed or timed-out decompiler process cannot be reused.
				discard(slot, ifc);
				ifc = null;
				throw new ToolException("Decompilation of " + Fmt.qualified(f) + " failed: " + msg);
			}
			return r;
		}
		finally {
			if (ifc != null) {
				release(slot, ifc);
			}
		}
	}

	private static Decompiled toLines(DecompileResults r) {
		List<String> lines = new ArrayList<>();
		List<Address> addrs = new ArrayList<>();
		if (r.getCCodeMarkup() != null) {
			for (ClangLine line : DecompilerUtils.toLines(r.getCCodeMarkup())) {
				StringBuilder sb = new StringBuilder(line.getIndentString());
				Address min = null;
				for (ClangToken t : line.getAllTokens()) {
					sb.append(t.getText());
					Address a = t.getMinAddress();
					if (a != null && (min == null || a.compareTo(min) < 0)) {
						min = a;
					}
				}
				lines.add(sb.toString());
				addrs.add(min);
			}
		}
		else {
			for (String s : r.getDecompiledFunction().getC().split("\n", -1)) {
				lines.add(s);
				addrs.add(null);
			}
		}
		return new Decompiled(r.getDecompiledFunction().getSignature(), lines, addrs);
	}

	private synchronized Slot slot(Program program) {
		dropClosed();
		return slots.computeIfAbsent(program, p -> new Slot());
	}

	/** Disposes the decompilers and cached results of programs that were closed meanwhile. */
	public synchronized void dropClosed() {
		slots.entrySet().removeIf(e -> {
			if (e.getKey().isClosed()) {
				e.getValue().all.forEach(DecompInterface::dispose);
				return true;
			}
			return false;
		});
		synchronized (cache) {
			cache.keySet().removeIf(k -> k.program().isClosed());
		}
	}

	private static DecompInterface acquire(Slot slot, Program program) {
		try {
			if (!slot.permits.tryAcquire(120, TimeUnit.SECONDS)) {
				throw new ToolException("All decompilers are busy; try again shortly.");
			}
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new ToolException("Interrupted while waiting for a decompiler.");
		}
		synchronized (slot) {
			DecompInterface ifc = slot.idle.poll();
			if (ifc != null) {
				return ifc;
			}
		}
		DecompInterface ifc = null;
		try {
			ifc = new DecompInterface();
			DecompileOptions options = new DecompileOptions();
			options.grabFromProgram(program);
			ifc.setOptions(options);
			ifc.toggleCCode(true);
			ifc.toggleSyntaxTree(true);
			ifc.setSimplificationStyle("decompile");
			if (!ifc.openProgram(program)) {
				throw new ToolException("The decompiler could not start: " + ifc.getLastMessage());
			}
		}
		catch (RuntimeException e) {
			// Give the permit back, or every failed start would leave one fewer decompiler.
			if (ifc != null) {
				ifc.dispose();
			}
			slot.permits.release();
			throw e;
		}
		synchronized (slot) {
			slot.all.add(ifc);
		}
		return ifc;
	}

	private static void release(Slot slot, DecompInterface ifc) {
		synchronized (slot) {
			slot.idle.push(ifc);
		}
		slot.permits.release();
	}

	private static void discard(Slot slot, DecompInterface ifc) {
		synchronized (slot) {
			slot.all.remove(ifc);
		}
		ifc.dispose();
		slot.permits.release();
	}

	@Override
	public synchronized void close() {
		for (Slot s : slots.values()) {
			synchronized (s) {
				s.all.forEach(DecompInterface::dispose);
				s.all.clear();
				s.idle.clear();
			}
		}
		slots.clear();
		synchronized (cache) {
			cache.clear();
		}
	}
}
