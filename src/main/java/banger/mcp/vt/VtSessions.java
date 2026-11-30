package banger.mcp.vt;

import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import banger.mcp.ghidra.GhidraContext;
import banger.mcp.ghidra.ProgramResolver;
import banger.mcp.ghidra.ProjectScoped;
import banger.mcp.server.ToolException;
import ghidra.feature.vt.api.db.VTAssociationDB;
import ghidra.feature.vt.api.db.VTSessionDB;
import ghidra.feature.vt.api.main.VTAssociation;
import ghidra.feature.vt.api.main.VTSession;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainFolder;
import ghidra.framework.model.DomainObjectEvent;
import ghidra.framework.model.DomainObjectListener;
import ghidra.framework.model.Project;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.task.TaskMonitor;

/**
 * Version tracking sessions this server has open, with itself as consumer. Sessions live in
 * the project, so the user can open the same session in Ghidra's Version Tracking tool and
 * see the server's work (Ghidra shares one instance between consumers).
 *
 * <p>Sessions are scoped to the project that was active when they were opened, like
 * {@link ProgramResolver}: after a project switch they are released before the next lookup,
 * because the next project may well have a session with the same path.
 */
public final class VtSessions implements AutoCloseable, ProjectScoped {

	private final GhidraContext ctx;
	private final Map<String, VTSessionDB> open = new LinkedHashMap<>();
	/**
	 * Sessions restored by an undo or redo since their markup items were last refreshed. Ghidra
	 * keeps each association's markup items in memory and, since its database objects refresh
	 * lazily, an undo no longer drops them: an association would go on reporting markup as
	 * applied that the undo removed, and markup applied again would be skipped as done.
	 */
	private final Set<VTSessionDB> restored = ConcurrentHashMap.newKeySet();
	private final DomainObjectListener restoreListener = ev -> {
		if (ev.contains(DomainObjectEvent.RESTORED) && ev.getSource() instanceof VTSessionDB s) {
			restored.add(s);
		}
	};
	/** The project {@link #open} came from. */
	private Project scope;

	public VtSessions(GhidraContext ctx) {
		this.ctx = ctx;
	}

	/** Session by project path or name; null picks the only open one. */
	public synchronized VTSessionDB resolve(String name) {
		return fresh(lookup(name));
	}

	/**
	 * Marks the open sessions that track {@code p} as restored. The undo tool calls this right
	 * after an undo: the session's own restore event arrives later, on another thread, and the
	 * next call must not see markup the undo removed.
	 */
	public synchronized void restored(Program p) {
		for (VTSessionDB s : open.values()) {
			if (!s.isClosed() &&
				(s.getDestinationProgram() == p || s.getSourceProgram() == p)) {
				restored.add(s);
			}
		}
	}

	/**
	 * {@code VTAssociationDB.setInvalid()}, which also drops the association's markup items. It
	 * is looked up by name because the class declaring it changed between Ghidra versions
	 * ({@code DatabaseObject} before 12.2, {@code DbObject} since), and this extension builds
	 * against both. Null if a Ghidra version no longer has it.
	 */
	private static final Method SET_INVALID = setInvalid();

	private static Method setInvalid() {
		try {
			return VTAssociationDB.class.getMethod("setInvalid");
		}
		catch (NoSuchMethodException e) {
			return null;
		}
	}

	/** Drops the cached markup items of a session restored since they were read. */
	private VTSessionDB fresh(VTSessionDB s) {
		if (restored.remove(s) && SET_INVALID != null) {
			try {
				for (VTAssociation a : s.getAssociationManager().getAssociations()) {
					if (a instanceof VTAssociationDB) {
						SET_INVALID.invoke(a);
					}
				}
			}
			catch (ReflectiveOperationException e) {
				Msg.warn(this, "Could not refresh the markup items of " + s.getName() +
					" after an undo: " + e.getMessage());
			}
		}
		return s;
	}

	private VTSessionDB lookup(String name) {
		syncProject();
		dropClosed();
		if (name == null || name.isBlank()) {
			if (open.size() == 1) {
				return open.values().iterator().next();
			}
			throw new ToolException(open.isEmpty()
					? "No version tracking session is open. Pass 'session' (a path from " +
						"vt_list_sessions) to open one, or create one with vt_create_session."
					: "Several sessions are open; pass 'session' as one of: " +
						String.join(", ", open.keySet()));
		}
		String n = name.trim();
		for (Map.Entry<String, VTSessionDB> e : open.entrySet()) {
			if (e.getKey().equalsIgnoreCase(n) || e.getValue().getName().equalsIgnoreCase(n)) {
				return e.getValue();
			}
		}
		return open(find(n));
	}

	public synchronized VTSessionDB open(DomainFile df) {
		syncProject();
		Project project = project();
		if (!ProgramResolver.belongsTo(df, project)) {
			throw new ToolException("'" + df.getPathname() + "' is not in the active project " +
				project.getName() + ".");
		}
		VTSessionDB existing = open.get(df.getPathname());
		if (existing != null && !existing.isClosed()) {
			return fresh(existing);
		}
		try {
			VTSessionDB s = (VTSessionDB) df.getDomainObject(this, true, false, TaskMonitor.DUMMY);
			track(df.getPathname(), s);
			return s;
		}
		catch (Exception e) {
			throw new ToolException(
				"Could not open session " + df.getPathname() + ": " + e.getMessage(), e);
		}
	}

	/** Creates a session and stores it in the project. */
	public synchronized VTSessionDB create(String name, String folderPath, Program source,
			Program destination) {
		syncProject();
		if (source == destination) {
			throw new ToolException("Source and destination must be different programs.");
		}
		if (!destination.canSave() || destination.getDomainFile().isReadOnly()) {
			throw new ToolException(
				"The destination program " + destination.getDomainFile().getPathname() +
					" is read-only; version tracking writes markup into it.");
		}
		DomainFolder folder = folder(folderPath);
		if (folder.getFile(name) != null) {
			throw new ToolException(
				"A file named '" + name + "' already exists in " + folder.getPathname() +
					". Pick another name, or use that session by passing it as 'session'.");
		}
		VTSessionDB session = null;
		try {
			session = new VTSessionDB(name, source, destination, this);
			DomainFile df = folder.createFile(name, session, TaskMonitor.DUMMY);
			track(df.getPathname(), session);
			return session;
		}
		catch (ToolException e) {
			throw e;
		}
		catch (Exception e) {
			if (session != null) {
				session.release(this);
			}
			throw new ToolException("Could not create session: " + e.getMessage(), e);
		}
	}

	/** Every session file in the project. */
	public List<DomainFile> projectSessions() {
		List<DomainFile> out = new ArrayList<>();
		collect(project().getProjectData().getRootFolder(), out);
		out.sort(Comparator.comparing(DomainFile::getPathname));
		return out;
	}

	public synchronized boolean isOpen(String path) {
		syncProject();
		VTSessionDB s = open.get(path);
		return s != null && !s.isClosed();
	}

	public synchronized void close(VTSessionDB s) {
		open.values().remove(s);
		untrack(s);
	}

	private void track(String path, VTSessionDB s) {
		open.put(path, s);
		s.addListener(restoreListener);
	}

	/** Stops listening to a session and releases it. */
	private void untrack(VTSessionDB s) {
		restored.remove(s);
		if (!s.isClosed()) {
			s.removeListener(restoreListener);
			s.release(this);
		}
	}

	private DomainFile find(String name) {
		Project p = project();
		DomainFile byPath = name.startsWith("/") ? p.getProjectData().getFile(name) : null;
		if (byPath != null && isSession(byPath)) {
			return byPath;
		}
		List<DomainFile> hits = projectSessions().stream()
				.filter(df -> df.getName().equalsIgnoreCase(name) ||
					df.getPathname().equalsIgnoreCase(name))
				.toList();
		if (hits.size() == 1) {
			return hits.get(0);
		}
		if (hits.isEmpty()) {
			throw new ToolException(
				"No version tracking session '" + name + "'. Use vt_list_sessions.");
		}
		throw new ToolException("'" + name + "' matches several sessions; pass the full path: " +
			String.join(", ", hits.stream().map(DomainFile::getPathname).toList()));
	}

	private DomainFolder folder(String path) {
		DomainFolder root = project().getProjectData().getRootFolder();
		if (path == null || path.isBlank() || path.equals("/")) {
			return root;
		}
		DomainFolder f = root;
		for (String part : path.split("/")) {
			if (part.isBlank()) {
				continue;
			}
			DomainFolder next = f.getFolder(part);
			try {
				f = next != null ? next : f.createFolder(part);
			}
			catch (Exception e) {
				throw new ToolException("Cannot create folder " + path + ": " + e.getMessage());
			}
		}
		return f;
	}

	private Project project() {
		Project p = ctx.env().project();
		if (p == null || p.isClosed()) {
			throw new ToolException("No Ghidra project is open.");
		}
		return p;
	}

	private static void collect(DomainFolder folder, List<DomainFile> out) {
		for (DomainFile df : folder.getFiles()) {
			if (isSession(df)) {
				out.add(df);
			}
		}
		for (DomainFolder sub : folder.getFolders()) {
			collect(sub, out);
		}
	}

	private static boolean isSession(DomainFile df) {
		return VTSession.class.isAssignableFrom(df.getDomainObjectClass());
	}

	private void dropClosed() {
		open.values().removeIf(VTSessionDB::isClosed);
		restored.removeIf(VTSessionDB::isClosed);
	}

	/** Releases the sessions of a previous project; called before every use of {@link #open}. */
	private void syncProject() {
		Project now = ctx.env().project();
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
		for (VTSessionDB s : open.values()) {
			untrack(s);
		}
		open.clear();
		restored.clear();
	}

	@Override
	public synchronized void close() {
		releaseAll();
	}
}
