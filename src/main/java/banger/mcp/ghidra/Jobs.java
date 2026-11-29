package banger.mcp.ghidra;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import banger.mcp.server.ToolException;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;

/**
 * Background jobs for long operations (correlators, reports). A tool starts a job and returns
 * its id at once; job_status reports progress and, when done, the result. This keeps HTTP
 * requests short and works the same for every MCP protocol version.
 */
public final class Jobs implements AutoCloseable {

	private static final Logger LOG = LogManager.getLogger(Jobs.class);
	private static final int KEEP_FINISHED = 50;

	/**
	 * Longest a tool call waits for a job. Some MCP clients give up on a tool call after 60
	 * seconds and report the server as unresponsive, so waits stay well below that and the
	 * caller polls again.
	 */
	public static final int MAX_WAIT_SECONDS = 25;
	/** How long a tool that starts a job waits for it by default. */
	public static final int DEFAULT_WAIT_SECONDS = 20;
	/** Description of the wait_seconds argument of tools that start a job. */
	public static final String WAIT_DOC = "Wait up to this long for the job (0-" +
		MAX_WAIT_SECONDS + ", default " + DEFAULT_WAIT_SECONDS + "). If it is still running, " +
		"poll job_status with the returned job_id.";

	/** The job whose work runs on the current thread, if any. */
	private static final ThreadLocal<Job> CURRENT = new ThreadLocal<>();

	public enum State {
		RUNNING, DONE, FAILED, CANCELLED
	}

	@FunctionalInterface
	public interface Work {
		Object run(TaskMonitor monitor) throws Exception;
	}

	/**
	 * Records what Ghidra code reports through the monitor, and when it last did so. Running
	 * code checks its monitor often, so the time since the last call tells a slow job from a
	 * stuck one.
	 */
	public static final class Monitor extends TaskMonitorAdapter {
		private volatile String message = "";
		private volatile long progress;
		private volatile long maximum;
		private volatile long lastActivity = System.currentTimeMillis();
		/** Live state the job publishes (current step, steps done), shown while it runs. */
		private final Map<String, Object> details = new LinkedHashMap<>();

		Monitor() {
			super(true);
		}

		private void touch() {
			lastActivity = System.currentTimeMillis();
		}

		synchronized void detail(String key, Object value) {
			details.put(key, value);
			touch();
		}

		synchronized Map<String, Object> details() {
			return new LinkedHashMap<>(details);
		}

		/** Whether a cancel was requested; unlike isCancelled, not counted as activity. */
		boolean cancelRequested() {
			return super.isCancelled();
		}

		@Override
		public boolean isCancelled() {
			touch();
			return super.isCancelled();
		}

		@Override
		public void checkCancelled() throws CancelledException {
			touch();
			super.checkCancelled();
		}

		@Override
		public void setMessage(String m) {
			message = m == null ? "" : m;
			touch();
		}

		@Override
		public String getMessage() {
			return message;
		}

		@Override
		public void setProgress(long value) {
			progress = value;
			touch();
		}

		@Override
		public void incrementProgress(long amount) {
			progress += amount;
			touch();
		}

		@Override
		public long getProgress() {
			return progress;
		}

		@Override
		public void initialize(long max) {
			maximum = max;
			progress = 0;
			touch();
		}

		@Override
		public void setMaximum(long max) {
			maximum = max;
			touch();
		}

		@Override
		public long getMaximum() {
			return maximum;
		}
	}

	public static final class Job {
		final String id;
		final String name;
		final Monitor monitor = new Monitor();
		final long started = System.currentTimeMillis();
		volatile State state = State.RUNNING;
		volatile Object result;
		volatile String error;
		volatile long finished;
		Future<?> future;

		Job(String id, String name) {
			this.id = id;
			this.name = name;
		}

		public String id() {
			return id;
		}

		public State state() {
			return state;
		}

		public Object result() {
			return result;
		}

		public String name() {
			return name;
		}

		public boolean isRunning() {
			return state == State.RUNNING;
		}

		public double elapsedSeconds() {
			long end = finished > 0 ? finished : System.currentTimeMillis();
			return Math.round((end - started) / 100.0) / 10.0;
		}

		/** What the job is doing now: its current step if it reports one, else its message. */
		public String activity() {
			Object step = monitor.details().get("step");
			return step != null ? "step " + step : monitor.getMessage();
		}

		/**
		 * Status for job_status: always id/name/state/elapsed, then progress or result. A
		 * running job whose cancel was requested reports state "cancelling" until it stops.
		 */
		public Map<String, Object> describe() {
			Map<String, Object> m = new LinkedHashMap<>();
			m.put("job_id", id);
			m.put("name", name);
			boolean cancelling = state == State.RUNNING && monitor.cancelRequested();
			m.put("state", cancelling ? "cancelling" : state.name().toLowerCase(Locale.ROOT));
			m.put("elapsed_seconds", elapsedSeconds());
			if (state == State.RUNNING) {
				m.put("message", monitor.getMessage());
				if (monitor.getMaximum() > 0) {
					m.put("progress", monitor.getProgress() + "/" + monitor.getMaximum());
				}
				m.put("seconds_since_activity",
					Math.round((System.currentTimeMillis() - monitor.lastActivity) / 100.0) / 10.0);
				m.putAll(monitor.details());
				m.put("next", cancelling
						? "Stopping at its next check; the step in progress is rolled back, " +
							"finished steps stay. Poll job_status until the state is cancelled."
						: "Still working. Call job_status again with wait_seconds (up to " +
							MAX_WAIT_SECONDS + "). Long steps are normal, and committing a " +
							"large step can show no activity for a minute or more.");
			}
			if (error != null) {
				m.put("error", error);
			}
			if (result != null) {
				m.put("result", result);
			}
			return m;
		}
	}

	private final ExecutorService executor = Executors.newFixedThreadPool(2, r -> {
		Thread t = new Thread(r, "BangerMCP-job");
		t.setDaemon(true);
		return t;
	});
	private final Map<String, Job> jobs = new LinkedHashMap<>();
	private final AtomicInteger counter = new AtomicInteger();

	public synchronized Job submit(String name, Work work) {
		Job job = new Job("job-" + counter.incrementAndGet(), name);
		jobs.put(job.id, job);
		trim();
		job.future = executor.submit(() -> {
			CURRENT.set(job);
			try {
				job.result = work.run(job.monitor);
				job.state = job.monitor.isCancelled() ? State.CANCELLED : State.DONE;
			}
			catch (CancelledException e) {
				job.state = State.CANCELLED;
			}
			catch (Throwable e) {
				job.state = job.monitor.isCancelled() ? State.CANCELLED : State.FAILED;
				job.error = e instanceof ToolException ? e.getMessage()
						: e.getClass().getSimpleName() + ": " + e.getMessage();
				if (!(e instanceof ToolException)) {
					LOG.error("BangerMCP job " + job.name + " failed", e);
				}
			}
			finally {
				CURRENT.remove();
				job.finished = System.currentTimeMillis();
				synchronized (job) {
					job.notifyAll();
				}
			}
		});
		return job;
	}

	/** The job whose work runs on this thread, or null for an ordinary request. */
	public static Job current() {
		return CURRENT.get();
	}

	/**
	 * Publishes live state of the job that owns {@code monitor}, which job_status shows while it
	 * runs. Does nothing for other monitors, so the same code also runs outside a job.
	 */
	public static void detail(TaskMonitor monitor, String key, Object value) {
		if (monitor instanceof Monitor m) {
			m.detail(key, value);
		}
	}

	/** A requested wait, limited to {@link #MAX_WAIT_SECONDS}. */
	public static int waitSeconds(int requested) {
		return Math.clamp(requested, 0, MAX_WAIT_SECONDS);
	}

	public synchronized Job get(String id) {
		Job j = jobs.get(id);
		if (j == null) {
			throw new ToolException("No job '" + id + "'. Finished jobs are kept for a while " +
				"only, and none survive a Ghidra restart; call job_status without job_id to " +
				"list them.");
		}
		return j;
	}

	/** Waits up to {@code seconds} for the job to finish. */
	public Job await(String id, int seconds) throws InterruptedException {
		Job j = get(id);
		long deadline = System.currentTimeMillis() + seconds * 1000L;
		synchronized (j) {
			while (j.state == State.RUNNING) {
				long left = deadline - System.currentTimeMillis();
				if (left <= 0) {
					break;
				}
				j.wait(left);
			}
		}
		return j;
	}

	public void cancel(String id) {
		get(id).monitor.cancel();
	}

	public synchronized List<Job> list() {
		return new ArrayList<>(jobs.values());
	}

	private void trim() {
		long finished = jobs.values().stream().filter(j -> j.state != State.RUNNING).count();
		var it = jobs.values().iterator();
		while (finished > KEEP_FINISHED && it.hasNext()) {
			if (it.next().state != State.RUNNING) {
				it.remove();
				finished--;
			}
		}
	}

	@Override
	public void close() {
		for (Job j : list()) {
			j.monitor.cancel();
		}
		executor.shutdownNow();
		try {
			executor.awaitTermination(10, TimeUnit.SECONDS);
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
		}
	}
}
