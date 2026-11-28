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

	public enum State {
		RUNNING, DONE, FAILED, CANCELLED
	}

	@FunctionalInterface
	public interface Work {
		Object run(TaskMonitor monitor) throws Exception;
	}

	/** Records what Ghidra code reports through the monitor. */
	public static final class Monitor extends TaskMonitorAdapter {
		private volatile String message = "";
		private volatile long progress;
		private volatile long maximum;

		Monitor() {
			super(true);
		}

		@Override
		public void setMessage(String m) {
			message = m == null ? "" : m;
		}

		@Override
		public String getMessage() {
			return message;
		}

		@Override
		public void setProgress(long value) {
			progress = value;
		}

		@Override
		public void incrementProgress(long amount) {
			progress += amount;
		}

		@Override
		public long getProgress() {
			return progress;
		}

		@Override
		public void initialize(long max) {
			maximum = max;
			progress = 0;
		}

		@Override
		public void setMaximum(long max) {
			maximum = max;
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

		/** Status for job_status: always id/name/state/elapsed, then progress or result. */
		public Map<String, Object> describe() {
			Map<String, Object> m = new LinkedHashMap<>();
			m.put("job_id", id);
			m.put("name", name);
			m.put("state", state.name().toLowerCase(Locale.ROOT));
			long end = finished > 0 ? finished : System.currentTimeMillis();
			m.put("elapsed_seconds", Math.round((end - started) / 100.0) / 10.0);
			if (state == State.RUNNING) {
				m.put("message", monitor.getMessage());
				if (monitor.getMaximum() > 0) {
					m.put("progress", monitor.getProgress() + "/" + monitor.getMaximum());
				}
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
				job.finished = System.currentTimeMillis();
				synchronized (job) {
					job.notifyAll();
				}
			}
		});
		return job;
	}

	public synchronized Job get(String id) {
		Job j = jobs.get(id);
		if (j == null) {
			throw new ToolException(
				"No job '" + id + "'. Finished jobs are kept for a while only; see list_jobs.");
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
