package banger.mcp.vt;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import banger.mcp.ghidra.GhidraContext;
import banger.mcp.server.ToolException;
import ghidra.feature.vt.api.db.VTSessionDB;
import ghidra.feature.vt.api.main.VTSession;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainFolder;
import ghidra.framework.model.Project;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

/**
 * Version tracking sessions this server has open, with itself as consumer. Sessions live in
 * the project, so the user can open the same session in Ghidra's Version Tracking tool and
 * see the server's work (Ghidra shares one instance between consumers).
 */
public final class VtSessions implements AutoCloseable {

	private final GhidraContext ctx;
	private final Map<String, VTSessionDB> open = new LinkedHashMap<>();

	public VtSessions(GhidraContext ctx) {
		this.ctx = ctx;
	}

	/** Session by project path or name; null picks the only open one. */
	public synchronized VTSessionDB resolve(String name) {
		dropClosed();
		if (name == null || name.isBlank()) {
			if (open.size() == 1) {
				return open.values().iterator().next();
			}
			throw new ToolException(open.isEmpty()
					? "No version tracking session is open. Use vt_create_session or vt_open_session."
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
		VTSessionDB existing = open.get(df.getPathname());
		if (existing != null && !existing.isClosed()) {
			return existing;
		}
		try {
			VTSessionDB s = (VTSessionDB) df.getDomainObject(this, true, false, TaskMonitor.DUMMY);
			open.put(df.getPathname(), s);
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
					". Pick another name or open it with vt_open_session.");
		}
		VTSessionDB session = null;
		try {
			session = new VTSessionDB(name, source, destination, this);
			DomainFile df = folder.createFile(name, session, TaskMonitor.DUMMY);
			open.put(df.getPathname(), session);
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
		VTSessionDB s = open.get(path);
		return s != null && !s.isClosed();
	}

	public synchronized void close(VTSessionDB s) {
		open.values().remove(s);
		if (!s.isClosed()) {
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
		if (p == null) {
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
	}

	@Override
	public synchronized void close() {
		for (VTSessionDB s : open.values()) {
			if (!s.isClosed()) {
				s.release(this);
			}
		}
		open.clear();
	}
}
