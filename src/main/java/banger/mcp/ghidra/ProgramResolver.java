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
 *
 * <p>Those programs belong to the project that was active when they were opened. When the
 * active project changes (the GUI server outlives a project switch), they are released before
 * the next lookup, so a request never reaches a program of the previous project.
 */
public final class ProgramResolver implements AutoCloseable, ProjectScoped {

	private final GhidraEnv env;
	private final Map<String, Program> opened = new LinkedHashMap<>();
	/** The project {@link #opened} came from. */
	private Project scope;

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
		// A path names one program. A bare file name may match several (two builds of
		// game.exe in different folders), and picking one of them would edit the wrong one.
		List<DomainFile> byName = new ArrayList<>();
		Program only = null;
		for (Program p : openPrograms()) {
			DomainFile df = p.getDomainFile();
			if (df.getPathname().equalsIgnoreCase(n)) {
				return p;
			}
			if (df.getName().equalsIgnoreCase(n)) {
				byName.add(df);
				only = p;
			}
		}
		if (byName.size() > 1) {
			throw ambiguous(n, byName);
		}
		return only != null ? only : open(findFile(n));
	}

	/** Programs open in tools plus those opened by this resolver. */
	public synchronized List<Program> openPrograms() {
		syncProject();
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
		Project project = requireProject();
		if (!belongsTo(df, project)) {
			throw new ToolException("'" + df.getPathname() + "' is not in the active project " +
				project.getName() + ".");
		}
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
		List<Program> open = openPrograms();
		Program active = env.activeProgram();
		// Only a program that is still open now: the last UI context can outlive its project.
		if (active != null && !active.isClosed() && open.stream().anyMatch(p -> p == active)) {
			return active;
		}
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

	private Project requireProject() {
		Project project = env.project();
		if (project == null || project.isClosed()) {
			throw new ToolException("No Ghidra project is open.");
		}
		return project;
	}

	/** True if {@code df} is a file of {@code project} (not of another project or a view). */
	public static boolean belongsTo(DomainFile df, Project project) {
		return project != null && project.getProjectLocator().equals(df.getProjectLocator());
	}

	private DomainFile findFile(String name) {
		Project project = requireProject();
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
		throw ambiguous(name, hits);
	}

	private static ToolException ambiguous(String name, List<DomainFile> hits) {
		StringBuilder sb =
			new StringBuilder("'" + name + "' matches several programs; pass the full path:");
		hits.stream()
				.map(DomainFile::getPathname)
				.sorted()
				.forEach(path -> sb.append("\n  ").append(path));
		return new ToolException(sb.toString());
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

	/** Releases the programs of a previous project; called before every use of {@link #opened}. */
	private void syncProject() {
		Project now = env.project();
		if (now != scope || (scope != null && scope.isClosed())) {
			releaseAll();
			scope = now;
		}
	}

	@Override
	public synchronized void projectClosed(Project project) {
		if (scope == project) {
			releaseAll();
			scope = null;
		}
	}

	private void releaseAll() {
		for (Program p : opened.values()) {
			if (!p.isClosed()) {
				p.release(this);
			}
		}
		opened.clear();
	}

	@Override
	public synchronized void close() {
		releaseAll();
	}
}
