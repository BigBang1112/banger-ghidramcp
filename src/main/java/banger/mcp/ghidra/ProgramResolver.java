package banger.mcp.ghidra;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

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

	/** The active project and its identity for the current server and open-project lifetime. */
	public record ProjectScope(Project project, String id) {}

	private static final ProjectScope NO_PROJECT = new ProjectScope(null, null);
	private final GhidraEnv env;
	private final Map<String, Program> opened = new LinkedHashMap<>();
	/** The project {@link #opened} came from. */
	private ProjectScope scope = NO_PROJECT;

	public ProgramResolver(GhidraEnv env) {
		this.env = env;
	}

	public GhidraEnv env() {
		return env;
	}

	/** Captures the active project and its discovery identifier together. */
	public synchronized ProjectScope projectScope() {
		Project project = env.project();
		if (project != null && project.isClosed()) {
			project = null;
		}
		if (scope.project() != project) {
			releaseAll();
			scope = project == null ? NO_PROJECT
					: new ProjectScope(project, UUID.randomUUID().toString());
		}
		return scope;
	}

	/**
	 * @param name project path ({@code /folder/prog.exe}) or file name; null for the default
	 *             (the active program, else the only open program)
	 */
	public synchronized Program resolve(String name) {
		return resolve(name, null);
	}

	/** Resolves the name in the active project, with an optional discovery identifier. */
	public synchronized Program resolve(String name, String expectedProject) {
		ProjectScope current = requireScope(expectedProject);
		List<Program> open = openPrograms(current, expectedProject != null);
		if (name == null || name.isBlank()) {
			return defaultProgram(current, open);
		}
		String n = name.trim();
		// A path names one program. A bare file name may match several (two builds of
		// game.exe in different folders), and picking one of them would edit the wrong one.
		List<DomainFile> byName = new ArrayList<>();
		Program only = null;
		for (Program p : open) {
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
		return only != null ? only : open(findFile(n, current.project()), current, open);
	}

	/** Programs open in tools plus those opened by this resolver. */
	public synchronized List<Program> openPrograms() {
		return openPrograms(projectScope(), false);
	}

	/** Open programs belonging to the project identified by discovery. */
	public synchronized List<Program> openPrograms(String expectedProject) {
		return openPrograms(requireScope(expectedProject), true);
	}

	private List<Program> openPrograms(ProjectScope current, boolean projectOnly) {
		dropClosed();
		List<Program> all = new ArrayList<>();
		for (Program p : env.openPrograms()) {
			if (!p.isClosed() &&
				(!projectOnly || belongsTo(p.getDomainFile(), current.project()))) {
				all.add(p);
			}
		}
		checkCurrent(current);
		for (Program p : opened.values()) {
			if (all.stream().noneMatch(o -> o == p)) {
				all.add(p);
			}
		}
		return all;
	}

	/** Opens (or returns) a project file as a program. */
	public synchronized Program open(DomainFile df) {
		ProjectScope current = projectScope();
		return open(df, current, openPrograms(current, true));
	}

	private Program open(DomainFile df, ProjectScope current, List<Program> open) {
		Project project = requireProject(current.project());
		if (!belongsTo(df, project)) {
			throw new ToolException("'" + df.getPathname() + "' is not in the active project " +
				project.getName() + ".");
		}
		for (Program p : open) {
			DomainFile openedFile = p.getDomainFile();
			if (belongsTo(openedFile, project) &&
				df.getPathname().equals(openedFile.getPathname())) {
				return p;
			}
		}
		if (!Program.class.isAssignableFrom(df.getDomainObjectClass())) {
			throw new ToolException("'" + df.getPathname() + "' is not a program.");
		}
		checkCurrent(current);
		Program program;
		try {
			DomainObject obj = df.getDomainObject(this, false, false, TaskMonitor.DUMMY);
			program = (Program) obj;
		}
		catch (Exception e) {
			throw new ToolException("Could not open '" + df.getPathname() + "': " + e.getMessage(),
				e);
		}
		opened.put(df.getPathname(), program);
		checkCurrent(current);
		return program;
	}

	private Program defaultProgram(ProjectScope current, List<Program> open) {
		Program active = env.activeProgram();
		checkCurrent(current);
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

	private static Project requireProject(Project project) {
		if (project == null || project.isClosed()) {
			throw new ToolException("No Ghidra project is open.");
		}
		return project;
	}

	/** True if {@code df} is a file of {@code project} (not of another project or a view). */
	public static boolean belongsTo(DomainFile df, Project project) {
		return project != null && df != null &&
			project.getProjectLocator().equals(df.getProjectLocator());
	}

	private static DomainFile findFile(String name, Project captured) {
		Project project = requireProject(captured);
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

	private ProjectScope requireScope(String expectedProject) {
		ProjectScope current = projectScope();
		if (expectedProject != null && !expectedProject.equals(current.id())) {
			throw projectChanged();
		}
		return current;
	}

	private void checkCurrent(ProjectScope current) {
		if (projectScope() != current) {
			throw projectChanged();
		}
	}

	private static ToolException projectChanged() {
		return new ToolException("The active Ghidra project changed. Call list_programs again " +
			"before retrying with the desired program and current project_id.");
	}

	@Override
	public synchronized void projectClosed(Project project) {
		if (scope.project() == project) {
			releaseAll();
			scope = NO_PROJECT;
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
		scope = NO_PROJECT;
	}
}
