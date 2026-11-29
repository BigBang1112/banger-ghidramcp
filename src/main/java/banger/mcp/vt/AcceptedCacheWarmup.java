package banger.mcp.vt;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.concurrent.locks.ReentrantReadWriteLock;

import ghidra.feature.vt.api.db.AssociationDatabaseManager;
import ghidra.feature.vt.api.db.VTSessionDB;
import ghidra.util.Msg;
import ghidra.util.task.TaskMonitor;

/**
 * Works around a self-deadlock in Ghidra's version tracking database (seen in Ghidra 12.2).
 * <p>
 * {@code AssociationDatabaseManager} keeps a cache of accepted associations. Rolling back,
 * undoing or redoing a transaction on the session marks it invalid. The destination
 * program's transactions are synchronized with the session, so a rolled-back edit there
 * counts too. The next {@code isBlocked} check reloads the cache while holding the session's
 * <em>read</em> lock, and each accepted association it finds takes the <em>write</em> lock.
 * A {@link java.util.concurrent.locks.ReentrantReadWriteLock} cannot upgrade, so the thread
 * waits on itself forever. Every later reader queues behind it: the Version Tracking window,
 * other MCP calls and saving. Ghidra has to be killed, and unsaved work is lost.
 * {@code isBlocked} runs whenever an association is created (a correlator adding matches, a
 * manual match) and when a status is cleared.
 * <p>
 * {@link #warm} reloads the cache while holding the write lock. There, the nested lock calls
 * are reentrant, so the reload cannot deadlock, and later {@code isBlocked} calls find the
 * cache valid. Undo, redo and rollback cannot happen while a transaction is open, so calling
 * this at the start of an MCP transaction on the session keeps the cache valid for the rest
 * of that transaction.
 * <p>
 * Before 12.2, {@link ghidra.util.Lock} was a plain reentrant lock, and the reload cannot
 * deadlock. This class does nothing there, and only uses the read/write lock API through
 * {@link ReentrantReadWriteLock}, so it compiles against both.
 */
public final class AcceptedCacheWarmup {

	private static final Field CACHE;
	private static final Field INVALID;
	private static final Method LOAD;
	static {
		Field cache = null;
		Field invalid = null;
		Method load = null;
		try {
			if (!ReentrantReadWriteLock.class.isAssignableFrom(ghidra.util.Lock.class)) {
				throw new NoSuchMethodException("ghidra.util.Lock is not a read/write lock");
			}
			cache = AssociationDatabaseManager.class.getDeclaredField("acceptedStatusCache");
			cache.setAccessible(true);
			Class<?> type = cache.getType();
			invalid = type.getDeclaredField("invalid");
			invalid.setAccessible(true);
			load = type.getDeclaredMethod("doLoadAcceptedAssociations", TaskMonitor.class);
			load.setAccessible(true);
		}
		catch (ReflectiveOperationException | RuntimeException e) {
			// A Ghidra version without the bug, or one that changed this code. Nothing to warm.
			cache = null;
			invalid = null;
			load = null;
		}
		CACHE = cache;
		INVALID = invalid;
		LOAD = load;
	}

	private AcceptedCacheWarmup() {
	}

	/** True if this Ghidra version has the deadlock this class works around. */
	public static boolean applies() {
		return LOAD != null;
	}

	/** True if the session's accepted-association cache must be reloaded before use. */
	public static boolean isInvalid(VTSessionDB session) {
		if (LOAD == null) {
			return false;
		}
		try {
			return (boolean) INVALID.get(CACHE.get(session.getAssociationManagerDBM()));
		}
		catch (ReflectiveOperationException e) {
			return false;
		}
	}

	/**
	 * Reloads the session's accepted-association cache if it is invalid. Does nothing if this
	 * thread holds the session's read lock without its write lock: taking the write lock then
	 * would cause the deadlock this class prevents.
	 */
	public static void warm(VTSessionDB session) {
		if (!isInvalid(session)) {
			return;
		}
		Object sessionLock = session.getLock();
		if (!(sessionLock instanceof ReentrantReadWriteLock lock) ||
			(lock.getReadHoldCount() > 0 && !lock.isWriteLockedByCurrentThread())) {
			return;
		}
		lock.writeLock().lock();
		try {
			Object cache = CACHE.get(session.getAssociationManagerDBM());
			if ((boolean) INVALID.get(cache)) {
				LOAD.invoke(cache, TaskMonitor.DUMMY);
			}
		}
		catch (ReflectiveOperationException e) {
			Msg.warn(AcceptedCacheWarmup.class,
				"Could not reload the accepted associations of " + session.getName(), e);
		}
		finally {
			lock.writeLock().unlock();
		}
	}
}
