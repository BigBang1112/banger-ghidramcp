package banger.mcp.plugin;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;

import banger.mcp.BangerMcp;
import banger.mcp.ghidra.GhidraEnv;
import banger.mcp.ghidra.GuiGhidraEnv;
import banger.mcp.server.McpServerHost;
import banger.mcp.server.ToolPolicy;
import ghidra.framework.main.AppInfo;
import ghidra.framework.main.FrontEndTool;
import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectListener;
import ghidra.util.Msg;
import ghidra.util.Swing;
import ghidra.util.exception.AssertException;

/**
 * Owns the one MCP server of this Ghidra instance. The server runs while at least one client
 * is attached: Ghidra itself from startup ({@link BangerMcpInitializer}), so it needs no tool
 * open, plus every tool that enables {@link BangerMcpPlugin} (for the status bar, status
 * window and the user's location). Also the live {@link ToolPolicy}: write/destructive
 * switches apply without a restart.
 */
public final class McpServerManager implements ToolPolicy {

	private static final McpServerManager INSTANCE = new McpServerManager();

	/** The client that stands for Ghidra itself; never detached. */
	private static final Object APPLICATION = new Object() {
		@Override
		public String toString() {
			return "Ghidra";
		}
	};

	/** Releases what the server opened from a project when the project window closes it. */
	private final ProjectListener projectListener = new ProjectListener() {
		@Override
		public void projectOpened(Project project) {
			// Nothing to do: the resolvers scope themselves to the active project.
		}

		@Override
		public void projectClosed(Project project) {
			McpServerManager.this.projectClosed(project);
		}
	};

	private final Set<Object> clients = new LinkedHashSet<>();
	private final List<Consumer<String>> statusListeners = new ArrayList<>();
	private final List<Runnable> settingsListeners = new ArrayList<>();
	private final GhidraEnv env = new GuiGhidraEnv();
	private volatile Settings settings = Settings.load().withTokenIfNeeded();
	private BangerMcp.Server server;
	private String status = "BangerMCP: stopped";
	private String lastError;
	private long callsBeforeRestart;

	private McpServerManager() {
	}

	public static McpServerManager get() {
		return INSTANCE;
	}

	public Settings settings() {
		return settings;
	}

	@Override
	public boolean allowWrites() {
		return settings.allowWrites();
	}

	@Override
	public boolean allowDestructive() {
		return settings.allowDestructive();
	}

	@Override
	public boolean allowScripts() {
		return settings.allowScripts();
	}

	/**
	 * Changes the shared settings. {@code change} gets the current settings and returns them
	 * with the fields the user edited, so an edit in one window never reverts what another
	 * window set (each window's options are only a copy). Every window is told afterwards, to
	 * show the result.
	 *
	 * <p>A port or token change restarts a running server; the write, destructive and script
	 * switches take effect on the next call.
	 */
	public void update(UnaryOperator<Settings> change) {
		List<Runnable> notify;
		synchronized (this) {
			Settings old = settings;
			Settings s = change.apply(old).withTokenIfNeeded();
			if (s.equals(old)) {
				return;
			}
			settings = s;
			s.save();
			boolean restart = s.effectivePort() != old.effectivePort() ||
				!Objects.equals(s.effectiveToken(), old.effectiveToken());
			if (server != null && restart) {
				restart();
			}
			else if (server == null && s.autoStart() && !old.autoStart() && !clients.isEmpty()) {
				startAsync();
			}
			else {
				setStatus(status); // refresh listeners (e.g. status window)
			}
			notify = List.copyOf(settingsListeners);
		}
		// Outside the lock: windows read settings() themselves, so they always show the latest.
		notify.forEach(Runnable::run);
	}

	/** Called after every settings change, on the changing thread. */
	public synchronized void addSettingsListener(Runnable l) {
		settingsListeners.add(l);
	}

	public synchronized void removeSettingsListener(Runnable l) {
		settingsListeners.remove(l);
	}

	/**
	 * Keeps the server running for as long as Ghidra runs, with or without tools open, and
	 * starts it now if Start Automatically is on. Called once, at startup in the GUI.
	 */
	public void startWithApplication() {
		attach(APPLICATION, status -> {
			// no status bar of its own; tools with the plugin show the status
		});
		watchProjects();
	}

	/**
	 * Registers {@link #projectListener} with the project window. Initializers run before the
	 * project window exists, so this waits for it on a background thread.
	 */
	private void watchProjects() {
		Thread t = new Thread(() -> {
			try {
				FrontEndTool frontEnd;
				while ((frontEnd = frontEndTool()) == null) {
					Thread.sleep(500);
				}
				FrontEndTool fe = frontEnd;
				Swing.runLater(() -> fe.addProjectListener(projectListener));
			}
			catch (InterruptedException e) {
				Thread.currentThread().interrupt();
			}
			catch (RuntimeException e) {
				// Ghidra shows uncaught exceptions as an error dialog. Without the listener the
				// resolvers still notice a project switch on their next lookup.
				Msg.warn(this, "BangerMCP: not watching project switches", e);
			}
		}, "BangerMCP-watch-projects");
		t.setDaemon(true);
		t.start();
	}

	/** The project window, or null while Ghidra is still starting it (or headless). */
	public static FrontEndTool frontEndTool() {
		try {
			return AppInfo.getFrontEndTool();
		}
		catch (AssertException e) {
			return null; // AppInfo throws instead of returning null until the window exists
		}
	}

	/** Registers a client (Ghidra itself, or a plugin instance); starts the server for the first. */
	public synchronized void attach(Object client, Consumer<String> statusListener) {
		statusListeners.add(statusListener);
		statusListener.accept(status);
		if (clients.add(client) && clients.size() == 1 && settings.autoStart()) {
			startAsync();
		}
	}

	/** Unregisters a plugin instance; stops the server when it was the last one. */
	public synchronized void detach(Object client, Consumer<String> statusListener) {
		statusListeners.remove(statusListener);
		if (clients.remove(client) && clients.isEmpty()) {
			stop();
		}
	}

	public synchronized boolean isRunning() {
		return server != null && server.host().isRunning();
	}

	/** The endpoint URL clients should connect to. */
	public synchronized String endpoint() {
		return server != null ? server.host().endpoint().toString()
				: "http://" + McpServerHost.LOOPBACK + ":" + settings.effectivePort() +
					McpServerHost.ENDPOINT;
	}

	/** Tool calls served since Ghidra started. */
	public synchronized long callCount() {
		return callsBeforeRestart + (server == null ? 0 : server.registry().callCount());
	}

	public synchronized int toolCount() {
		return server == null ? 0 : server.registry().list().size();
	}

	public synchronized String lastError() {
		return lastError;
	}

	public synchronized String status() {
		return status;
	}

	public synchronized void restart() {
		stop();
		startAsync();
	}

	public synchronized void stop() {
		if (server != null) {
			callsBeforeRestart += server.registry().callCount();
			server.stop();
			server = null;
		}
		setStatus("BangerMCP: stopped");
	}

	public synchronized void start() {
		startAsync();
	}

	/**
	 * The server survives a project switch; release what it opened from the closed project.
	 * Runs off the calling (Swing) thread, since a request may hold the resolvers for a while.
	 */
	public synchronized void projectClosed(Project project) {
		BangerMcp.Server srv = server;
		if (srv == null) {
			return;
		}
		Thread t = new Thread(() -> srv.projectClosed(project), "BangerMCP-project-closed");
		t.setDaemon(true);
		t.start();
	}

	/** Starts the server off the calling (usually Swing) thread. */
	private void startAsync() {
		Thread t = new Thread(this::doStart, "BangerMCP-start");
		t.setDaemon(true);
		t.start();
	}

	private void doStart() {
		int port;
		Exception failure;
		synchronized (this) {
			if (server != null || clients.isEmpty()) {
				return;
			}
			Settings s = settings;
			port = s.effectivePort();
			BangerMcp.Server srv = BangerMcp.createServer(env, port, this, s.effectiveToken());
			try {
				srv.start();
				server = srv;
				lastError = null;
				setStatus("BangerMCP: listening on " + srv.host().endpoint());
				return;
			}
			catch (Exception e) {
				failure = e;
				lastError = e.getMessage();
				setStatus("BangerMCP: failed to start (" + e.getMessage() + ")");
			}
		}
		// Outside the lock: the dialog waits on the Swing thread, which may call back into us.
		Msg.showError(this, null, "BangerMCP could not start",
			"The MCP server could not start on port " + port + ":\n" + failure.getMessage() +
				"\n\nChange the port in Edit > Tool Options > BangerMCP (or set the " +
				Settings.PORT_ENV + " environment variable).",
			failure);
	}

	private void setStatus(String s) {
		status = s;
		for (Consumer<String> l : List.copyOf(statusListeners)) {
			l.accept(s);
		}
	}
}
