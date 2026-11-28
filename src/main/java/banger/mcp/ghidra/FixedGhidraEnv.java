package banger.mcp.ghidra;

import java.util.List;
import java.util.Objects;
import java.util.concurrent.CopyOnWriteArrayList;

import ghidra.framework.model.Project;
import ghidra.program.model.listing.Program;

/** {@link GhidraEnv} for headless use: a fixed project and an explicit set of open programs. */
public final class FixedGhidraEnv implements GhidraEnv {

	private final Project project;
	private final List<Program> programs = new CopyOnWriteArrayList<>();
	private final boolean shutdownAllowed;
	private volatile boolean shutdownRequested;

	public FixedGhidraEnv(Project project, List<Program> programs) {
		this(project, programs, false);
	}

	/** @param shutdownAllowed whether the shutdown tool may stop this server (headless script) */
	public FixedGhidraEnv(Project project, List<Program> programs, boolean shutdownAllowed) {
		this.project = project;
		this.shutdownAllowed = shutdownAllowed;
		programs.stream().filter(Objects::nonNull).forEach(this.programs::add);
	}

	@Override
	public Project project() {
		return project;
	}

	@Override
	public List<Program> openPrograms() {
		return List.copyOf(programs);
	}

	@Override
	public boolean requestShutdown() {
		if (shutdownAllowed) {
			shutdownRequested = true;
		}
		return shutdownAllowed;
	}

	public boolean shutdownRequested() {
		return shutdownRequested;
	}
}
