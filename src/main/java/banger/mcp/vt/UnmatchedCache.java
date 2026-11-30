package banger.mcp.vt;

import java.util.HashMap;
import java.util.Map;
import java.util.WeakHashMap;

import banger.mcp.ghidra.Jobs;
import banger.mcp.ghidra.ProjectScoped;
import ghidra.feature.vt.api.db.VTSessionDB;
import ghidra.framework.model.Project;

/**
 * vt_unmatched results per session, side and candidate count, so that paging through them
 * does not rebuild them, plus the job that builds one while it runs. Sessions are compared by
 * identity, like everywhere else; a closed session's entries are ignored.
 */
public final class UnmatchedCache implements AutoCloseable, ProjectScoped {

	private static final class Entry {
		UnmatchedSuggestions.Result result;
		/** The result has been returned to a caller at least once. */
		boolean delivered;
		Jobs.Job job;
	}

	private final Map<VTSessionDB, Map<String, Entry>> entries = new WeakHashMap<>();

	public static String key(boolean source, int perFunction) {
		return (source ? "source" : "destination") + ":" + perFunction;
	}

	private Entry entry(VTSessionDB s, String key) {
		return entries.computeIfAbsent(s, k -> new HashMap<>())
				.computeIfAbsent(key, k -> new Entry());
	}

	public synchronized UnmatchedSuggestions.Result result(VTSessionDB s, String key) {
		return s.isClosed() ? null : entry(s, key).result;
	}

	public synchronized void put(VTSessionDB s, String key, UnmatchedSuggestions.Result r) {
		Entry e = entry(s, key);
		e.result = r;
		e.delivered = false;
	}

	/**
	 * True once the current result has been returned. A result nobody has seen yet is returned
	 * even if the session changed while it was built (it can take most of an hour on a large
	 * session, and the caller may well accept matches meanwhile): rebuilding it then would
	 * throw that work away, and the rows matched meanwhile are marked anyway.
	 */
	public synchronized boolean delivered(VTSessionDB s, String key) {
		return entry(s, key).delivered;
	}

	public synchronized void markDelivered(VTSessionDB s, String key) {
		entry(s, key).delivered = true;
	}

	/** The job building this result, if one is still running. */
	public synchronized Jobs.Job running(VTSessionDB s, String key) {
		Jobs.Job j = entry(s, key).job;
		return j != null && j.isRunning() ? j : null;
	}

	public synchronized void running(VTSessionDB s, String key, Jobs.Job job) {
		entry(s, key).job = job;
	}

	@Override
	public synchronized void projectClosed(Project project) {
		entries.clear();
	}

	@Override
	public synchronized void close() {
		entries.clear();
	}
}
