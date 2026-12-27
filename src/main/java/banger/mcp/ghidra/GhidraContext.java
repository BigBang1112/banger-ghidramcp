package banger.mcp.ghidra;

import java.util.List;

import banger.mcp.server.ToolArgs;
import banger.mcp.server.ToolPolicy;
import ghidra.framework.model.Project;
import ghidra.program.model.listing.Program;

/** Shared services handed to every tool group; closed when the server stops. */
public final class GhidraContext implements AutoCloseable {

	private final ProgramResolver programs;
	private final DecompilerPool decompilers = new DecompilerPool();
	private final Jobs jobs = new Jobs();
	private final java.util.Map<Class<?>, AutoCloseable> extensions =
		new java.util.LinkedHashMap<>();
	private volatile ToolPolicy policy = ToolPolicy.DEFAULT;

	public GhidraContext(GhidraEnv env) {
		this.programs = new ProgramResolver(env);
	}

	public ToolPolicy policy() {
		return policy;
	}

	public void policy(ToolPolicy p) {
		this.policy = p == null ? ToolPolicy.DEFAULT : p;
	}

	public GhidraEnv env() {
		return programs.env();
	}

	public ProgramResolver programs() {
		return programs;
	}

	public DecompilerPool decompilers() {
		return decompilers;
	}

	public Jobs jobs() {
		return jobs;
	}

	/**
	 * A per-server service owned by a tool group (e.g. open VT sessions), created on first use
	 * and closed with the context.
	 */
	@SuppressWarnings("unchecked")
	public synchronized <T extends AutoCloseable> T service(Class<T> type,
			java.util.function.Supplier<T> create) {
		return (T) extensions.computeIfAbsent(type, k -> create.get());
	}

	/** The service if something already created it, else null. */
	public synchronized <T extends AutoCloseable> T existingService(Class<T> type) {
		return type.cast(extensions.get(type));
	}

	/** The program named by the standard {@code program} argument. */
	public Program program(ToolArgs args) {
		return programs.resolve(args.string("program", null),
			args.string("expected_project", null));
	}

	/**
	 * Releases everything the server opened from {@code project}, which has just closed. Each
	 * cache also notices a project switch on its next lookup; this only frees things sooner.
	 */
	public void projectClosed(Project project) {
		List<AutoCloseable> services;
		synchronized (this) {
			services = List.copyOf(extensions.values());
		}
		// Sessions first: they hold their source and destination programs open.
		for (AutoCloseable c : services) {
			if (c instanceof ProjectScoped scoped) {
				scoped.projectClosed(project);
			}
		}
		programs.projectClosed(project);
		decompilers.dropClosed();
	}

	@Override
	public void close() {
		jobs.close(); // stop work before releasing what it uses
		synchronized (this) {
			for (AutoCloseable c : extensions.values()) {
				try {
					c.close();
				}
				catch (Exception e) {
					// keep closing the rest
				}
			}
			extensions.clear();
		}
		decompilers.close();
		programs.close();
	}
}
