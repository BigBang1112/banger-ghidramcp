package banger.mcp.ghidra;

import java.awt.EventQueue;
import java.lang.ref.WeakReference;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;
import java.util.regex.Pattern;

import banger.mcp.server.ToolException;
import banger.mcp.vt.AcceptedCacheWarmup;
import ghidra.feature.vt.api.db.VTSessionDB;
import ghidra.framework.model.DomainObject;
import ghidra.framework.model.TransactionInfo;
import ghidra.framework.model.TransactionInfo.Status;

/**
 * Runs program modifications in a Ghidra transaction named {@code "MCP: <label>"}, so each MCP
 * edit is one undo step the user can see and revert. A failure rolls the transaction back.
 *
 * <p>Ghidra's {@code withTransaction(callback)} commits even when the callback throws; this
 * does not.
 *
 * <h2>Concurrency</h2>
 * Ghidra has one open transaction per domain object, and {@code startTransaction} while one is
 * open <em>joins</em> it: both callers' changes commit or roll back together, and become one undo
 * step. Domain objects with synchronized undo (a version tracking session and its destination
 * program) share a single transaction between them. Requests arrive on several threads, so
 * without coordination a failed batch could roll back another request that already reported
 * success. Therefore:
 * <ul>
 * <li>MCP writes take a lock on every object in the transaction group, so two MCP writes that
 * would share a transaction run one after the other. A call made from inside {@link #run} on
 * the same thread (a batch running its operations) joins the outer transaction on purpose.
 * <li>An object a running job has written to stays the job's until the job ends. Other writes
 * to it fail at once, with a message naming the job, rather than waiting.
 * <li>A write never joins a transaction someone else opened (a Ghidra UI action, auto-analysis,
 * a script). It waits for that transaction to end first.
 * <li>If someone joins an MCP transaction while it is open, and their part fails, the whole
 * transaction rolls back. The write then reports that instead of success.
 * </ul>
 * Waiting is bounded by {@value #DEFAULT_WAIT_MILLIS} ms (system property
 * {@value #WAIT_PROPERTY}). After that the call fails with a "busy" error that names what is
 * holding the program, and the client can retry.
 */
public final class Writes {

	public static final String TX_PREFIX = "MCP: ";

	public static final String WAIT_PROPERTY = "banger.mcp.writeWaitMillis";
	static final long DEFAULT_WAIT_MILLIS = 30_000;
	private static final long POLL_MILLIS = 20;

	@FunctionalInterface
	public interface Body<T> {
		T run() throws Exception;
	}

	/** One lock per domain object; a write locks all objects that share its transaction. */
	private static final class Gate {
		final long order = NEXT_ORDER.getAndIncrement();
		final ReentrantLock lock = new ReentrantLock(true);
		/** What the outermost holder is doing, for the "busy" message of a waiting writer. */
		volatile String activity;
		/**
		 * The job that last wrote here. It keeps the object until it ends, also between its
		 * steps, so other writers are refused at once instead of slipping in between steps or
		 * waiting until the client gives up on the call.
		 */
		volatile WeakReference<Jobs.Job> job;

		Jobs.Job runningJob() {
			WeakReference<Jobs.Job> ref = job;
			Jobs.Job j = ref == null ? null : ref.get();
			return j != null && j.isRunning() ? j : null;
		}
	}

	private static final AtomicLong NEXT_ORDER = new AtomicLong();
	/** Domain objects use identity equality, so a WeakHashMap is an identity map here. */
	private static final Map<DomainObject, Gate> GATES = new WeakHashMap<>();

	private Writes() {
	}

	/**
	 * True if an undo step was made by MCP. Domain objects with synchronized undo (a version
	 * tracking session and its destination program) report one line per object, each
	 * prefixed with the object's name: {@code "it_session: MCP: apply markup ..."}.
	 */
	public static boolean isMcpUndoName(String undoName) {
		if (undoName == null || undoName.isBlank()) {
			return false;
		}
		for (String line : undoName.split("\n")) {
			String l = line.trim();
			if (l.isEmpty()) {
				continue;
			}
			if (!l.startsWith(TX_PREFIX) &&
				!l.matches("^[^:]+: " + Pattern.quote(TX_PREFIX) + ".*")) {
				return false;
			}
		}
		return true;
	}

	/** Runs {@code body} in its own transaction and commits it if the body returns. */
	public static <T> T run(DomainObject obj, String label, Body<T> body) {
		return run(obj, label, true, body);
	}

	/**
	 * Runs {@code body} in its own transaction.
	 *
	 * @param keep false to roll the changes back even when the body succeeds (a dry run)
	 */
	public static <T> T run(DomainObject obj, String label, boolean keep, Body<T> body) {
		String description = TX_PREFIX + label;
		long deadline = deadline();
		List<Gate> held = lockGroup(obj, description, deadline);
		try {
			// Called from inside one of our own transactions on this thread: join it on purpose.
			boolean nested = isNested(held) && obj.getCurrentTransactionInfo() != null;
			int tx = nested ? obj.startTransaction(description) : begin(obj, description, deadline);
			TransactionInfo info = obj.getCurrentTransactionInfo();
			boolean ok = false;
			T result;
			try {
				warmVersionTracking(obj);
				result = body.run();
				ok = true;
			}
			catch (ToolException e) {
				throw e;
			}
			catch (Exception e) {
				throw new ToolException(label + " failed: " + message(e), e);
			}
			finally {
				if (!ok) {
					obj.endTransaction(tx, false);
				}
			}
			boolean committed = obj.endTransaction(tx, keep);
			if (keep && !committed && !nested) {
				awaitCommit(obj, info, label);
			}
			return result;
		}
		finally {
			unlock(held);
		}
	}

	/**
	 * Runs {@code body} with no transaction open on {@code obj} and no MCP write running on it,
	 * for operations that must not interleave with edits: undo, redo and save.
	 */
	public static <T> T exclusive(DomainObject obj, String what, Body<T> body) {
		long deadline = deadline();
		List<Gate> held = lockGroup(obj, what, deadline);
		try {
			if (!isNested(held)) {
				awaitIdle(obj, deadline);
			}
			return body.run();
		}
		catch (ToolException e) {
			throw e;
		}
		catch (Exception e) {
			throw new ToolException(what + " failed: " + message(e), e);
		}
		finally {
			unlock(held);
		}
	}

	// ---------------------------------------------------------------------------------------
	// Locks

	private static long deadline() {
		// Never block the Swing thread: there a busy program fails at once. (Not
		// Swing.isSwingThread(): in headless mode that is true on every thread.)
		long wait = EventQueue.isDispatchThread() ? 0
				: Long.getLong(WAIT_PROPERTY, DEFAULT_WAIT_MILLIS);
		return System.currentTimeMillis() + Math.max(0, wait);
	}

	private static synchronized Gate gate(DomainObject obj) {
		return GATES.computeIfAbsent(obj, o -> new Gate());
	}

	/** The objects that share {@code obj}'s transactions: itself plus any synchronized ones. */
	private static Set<DomainObject> group(DomainObject obj) {
		Set<DomainObject> group = Collections.newSetFromMap(new IdentityHashMap<>());
		group.add(obj);
		DomainObject[] synced = obj.getSynchronizedDomainObjects();
		if (synced != null) {
			Collections.addAll(group, synced);
		}
		return group;
	}

	/**
	 * Locks every object in the group, in a fixed order so that two writers cannot deadlock.
	 * The group can change while we wait (a version tracking session being opened), so it is
	 * checked again once all locks are held.
	 */
	private static List<Gate> lockGroup(DomainObject obj, String activity, long deadline) {
		while (true) {
			Set<DomainObject> group = group(obj);
			List<Gate> gates = new ArrayList<>(group.stream().map(Writes::gate).toList());
			gates.sort(Comparator.comparingLong(g -> g.order));
			List<Gate> held = new ArrayList<>();
			boolean done = false;
			try {
				Jobs.Job self = Jobs.current();
				for (Gate g : gates) {
					Jobs.Job owner = g.runningJob();
					if (owner != null && owner != self) {
						throw busy(obj, owner);
					}
					long left = Math.max(0, deadline - System.currentTimeMillis());
					if (!g.lock.tryLock(left, TimeUnit.MILLISECONDS)) {
						owner = g.runningJob();
						throw owner != null && owner != self ? busy(obj, owner)
								: busy(obj, g.activity);
					}
					held.add(g);
					if (g.lock.getHoldCount() == 1) {
						g.activity = activity;
						g.job = self == null ? null : new WeakReference<>(self);
					}
				}
				if (group.equals(group(obj))) {
					done = true;
					return held;
				}
			}
			catch (InterruptedException e) {
				Thread.currentThread().interrupt();
				throw new ToolException(
					"Interrupted while waiting to modify " + obj.getName() + ".");
			}
			finally {
				if (!done) {
					unlock(held);
				}
			}
		}
	}

	/**
	 * A version tracking session in the transaction group may need its accepted-association
	 * cache reloaded first, or the write can deadlock inside Ghidra. See
	 * {@link AcceptedCacheWarmup}.
	 */
	private static void warmVersionTracking(DomainObject obj) {
		for (DomainObject o : group(obj)) {
			if (o instanceof VTSessionDB session) {
				AcceptedCacheWarmup.warm(session);
			}
		}
	}

	private static boolean isNested(List<Gate> held) {
		return held.stream().allMatch(g -> g.lock.getHoldCount() > 1);
	}

	private static void unlock(List<Gate> held) {
		for (int i = held.size() - 1; i >= 0; i--) {
			Gate g = held.get(i);
			if (g.lock.getHoldCount() == 1) {
				g.activity = null;
			}
			g.lock.unlock();
		}
	}

	// ---------------------------------------------------------------------------------------
	// Transactions

	/** Starts a transaction that only this call takes part in, waiting out anyone else's. */
	private static int begin(DomainObject obj, String description, long deadline) {
		while (true) {
			awaitIdle(obj, deadline);
			int tx = obj.startTransaction(description);
			if (isOnlyEntry(obj.getCurrentTransactionInfo(), description)) {
				return tx;
			}
			// Someone else started a transaction between the check and ours, so we joined it.
			// Nothing was changed yet: step out without affecting it, and wait again.
			String other = obj.getCurrentTransactionInfo().getDescription();
			obj.endTransaction(tx, true);
			if (System.currentTimeMillis() >= deadline) {
				throw busy(obj, other);
			}
			sleep(obj);
		}
	}

	/**
	 * True if {@code description} opened the transaction and is the only part of it. Ghidra
	 * describes a transaction by its first part, and a synchronized one by one
	 * {@code "<object name>: <first part>"} line per object that has a part in it.
	 */
	private static boolean isOnlyEntry(TransactionInfo info, String description) {
		if (info == null ||
			info.getOpenSubTransactions().stream().filter(Writes::isRealPart).count() != 1) {
			return false;
		}
		String d = info.getDescription();
		return d != null && !d.contains("\n") &&
			(d.equals(description) || d.endsWith(": " + description));
	}

	/**
	 * A synchronized transaction holds an unnamed part open on every object in the group for
	 * as long as it lasts, listed as {@code "<object name>: "}. Those are not participants.
	 */
	private static boolean isRealPart(String part) {
		return part != null && !part.isBlank() && !part.endsWith(": ");
	}

	private static void awaitIdle(DomainObject obj, long deadline) {
		TransactionInfo open;
		while ((open = obj.getCurrentTransactionInfo()) != null) {
			if (System.currentTimeMillis() >= deadline) {
				throw busy(obj, open.getDescription());
			}
			sleep(obj);
		}
	}

	/**
	 * Our part of the transaction ended, but someone joined it and is still inside, or already
	 * made it fail. The changes are final only when the whole transaction commits.
	 */
	private static void awaitCommit(DomainObject obj, TransactionInfo info, String label) {
		long deadline = deadline();
		while (true) {
			Status status = info.getStatus();
			if (status == Status.COMMITTED) {
				return;
			}
			if (status == Status.ABORTED || status == Status.NOT_DONE_BUT_ABORTED) {
				throw new ToolException(label + " was rolled back: another change to " +
					obj.getName() + " joined the same transaction and failed or was cancelled. " +
					"Nothing was applied; try again.");
			}
			if (System.currentTimeMillis() >= deadline) {
				throw new ToolException(label + " is applied but not final yet: it shares an " +
					"open transaction on " + obj.getName() + " with " +
					info.getOpenSubTransactions().stream().filter(Writes::isRealPart).toList() +
					", and is rolled back if that fails.");
			}
			sleep(obj);
		}
	}

	private static void sleep(DomainObject obj) {
		try {
			Thread.sleep(POLL_MILLIS);
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new ToolException("Interrupted while waiting to modify " + obj.getName() + ".");
		}
	}

	private static ToolException busy(DomainObject obj, String activity) {
		String what = activity == null || activity.isBlank() ? "another change"
				: "'" + activity.replace('\n', ' ') + "'";
		return new ToolException(obj.getName() + " is busy with " + what +
			", so this change was not made. Try again when it has finished.");
	}

	/** The object belongs to a running job: say which, and how to wait for it or stop it. */
	private static ToolException busy(DomainObject obj, Jobs.Job job) {
		return new ToolException(obj.getName() + " is being changed by " + job.id() + " (" +
			job.name() + ", " + job.activity() + ", running for " +
			Math.round(job.elapsedSeconds()) + " s), so this change was not made. Wait for " +
			"it with version_tracking {\"tool\": \"job_status\", \"args\": {\"job_id\": \"" +
			job.id() + "\", \"wait_seconds\": " + Jobs.MAX_WAIT_SECONDS +
			"}} and try again when it is done, or stop it with " +
			"its job_cancel tool.");
	}

	private static String message(Throwable e) {
		String m = e.getMessage();
		return m == null || m.isBlank() ? e.getClass().getSimpleName() : m;
	}
}
