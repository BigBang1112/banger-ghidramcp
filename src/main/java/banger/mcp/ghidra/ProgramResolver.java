package banger.mcp.ghidra;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import banger.mcp.server.ToolException;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainFolder;
import ghidra.framework.model.DomainObject;
import ghidra.framework.model.Project;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

/**
 * Resolves the {@code program} argument to a {@link Program}. Programs that are not open in any
 * tool are opened on demand with this resolver as consumer and released by {@link #close()}.
 */
public final class ProgramResolver implements AutoCloseable {

	private final GhidraEnv env;
	private final Map<String, Program> opened = new LinkedHashMap<>();

	public ProgramResolver(GhidraEnv env) {
		this.env = env;
	}

	public GhidraEnv env() {
		return env;
	}

	/**
	 * @param name project path ({@code /folder/prog.exe}) or file name; null for the default
	 *             (the active program, else the only open program)
	 */
	public synchronized Program resolve(String name) {
		if (name == null || name.isBlank()) {
			return defaultProgram();
		}
		String n = name.trim();
		for (Program p : openPrograms()) {
			if (matches(p.getDomainFile(), n)) {
				return p;
			}
		}
		return open(findFile(n));
	}

	/** Programs open in tools plus those opened by this resolver. */
	public synchronized List<Program> openPrograms() {
		dropClosed();
		List<Program> all = new ArrayList<>(env.openPrograms());
		for (Program p : opened.values()) {
			if (all.stream().noneMatch(o -> o == p)) {
				all.add(p);
			}
		}
		return all;
	}

	/** Opens (or returns) a project file as a program. */
	public synchronized Program open(DomainFile df) {
		dropClosed();
		for (Program p : openPrograms()) {
			if (p.getDomainFile().getPathname().equals(df.getPathname())) {
				return p;
			}
		}
		if (!Program.class.isAssignableFrom(df.getDomainObjectClass())) {
			throw new ToolException("'" + df.getPathname() + "' is not a program.");
		}
		try {
			DomainObject obj = df.getDomainObject(this, false, false, TaskMonitor.DUMMY);
			Program p = (Program) obj;
			opened.put(df.getPathname(), p);
			return p;
		}
		catch (Exception e) {
			throw new ToolException("Could not open '" + df.getPathname() + "': " + e.getMessage(),
				e);
		}
	}

	private Program defaultProgram() {
		Program active = env.activeProgram();
		if (active != null && !active.isClosed()) {
			return active;
		}
		List<Program> open = openPrograms();
		if (open.size() == 1) {
			return open.get(0);
		}
		if (open.isEmpty()) {
			throw new ToolException("No program is open. Pass 'program' (a project path from " +
				"list_programs), or open one in Ghidra.");
		}
		StringBuilder sb =
			new StringBuilder("Several programs are open; pass 'program' as one of:");
		open.forEach(p -> sb.append("\n  ").append(p.getDomainFile().getPathname()));
		throw new ToolException(sb.toString());
	}

	private DomainFile findFile(String name) {
		Project project = env.project();
		if (project == null) {
			throw new ToolException("No Ghidra project is open.");
		}
		DomainFile byPath = name.startsWith("/") ? project.getProjectData().getFile(name) : null;
		if (byPath != null) {
			return byPath;
		}
		List<DomainFile> hits = new ArrayList<>();
		collect(project.getProjectData().getRootFolder(), name, hits);
		if (hits.size() == 1) {
			return hits.get(0);
		}
		if (hits.isEmpty()) {
			throw new ToolException("No program '" + name + "' in project " + project.getName() +
				". Use list_programs to see the available paths.");
		}
		StringBuilder sb =
			new StringBuilder("'" + name + "' matches several programs; pass the full path:");
		hits.forEach(df -> sb.append("\n  ").append(df.getPathname()));
		throw new ToolException(sb.toString());
	}

	private static void collect(DomainFolder folder, String name, List<DomainFile> out) {
		for (DomainFile df : folder.getFiles()) {
			if (matches(df, name) && Program.class.isAssignableFrom(df.getDomainObjectClass())) {
				out.add(df);
			}
		}
		for (DomainFolder sub : folder.getFolders()) {
			collect(sub, name, out);
		}
	}

	private static boolean matches(DomainFile df, String name) {
		return df.getPathname().equalsIgnoreCase(name) || df.getName().equalsIgnoreCase(name);
	}

	private void dropClosed() {
		opened.values().removeIf(Program::isClosed);
	}

	@Override
	public synchronized void close() {
		for (Program p : opened.values()) {
			if (!p.isClosed()) {
				p.release(this);
			}
		}
		opened.clear();
	}
}
