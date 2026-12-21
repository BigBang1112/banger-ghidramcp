package banger.mcp.plugin;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;

import banger.mcp.BangerMcp;
import banger.mcp.ToolProfile;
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

	private static final McpServerManager INSTANCE =
		new McpServerManager(new GuiGhidraEnv(), Settings.load().withTokenIfNeeded());

	enum State {
		STARTING, LISTENING, STOPPING, STOPPED, FAILED
	}

	record ConnectionStatus(State state, String endpoint, String project, boolean tokenRequired,
			ToolProfile profile, int toolCount, long callCount, String error, long revision) {}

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
	private final GhidraEnv env;
	private final ExecutorService lifecycle = Executors.newSingleThreadExecutor(task -> {
		Thread thread = new Thread(task, "BangerMCP-lifecycle");
		thread.setDaemon(true);
		return thread;
	});
	private volatile Settings settings;
	private BangerMcp.Server server;
	private State state = State.STOPPED;
	private String lastError;
	private long callsBeforeRestart;
	private long lifecycleRequest;

	McpServerManager(GhidraEnv env, Settings settings) {
		this.env = env;
		this.settings = settings;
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
	 * <p>A port, token or profile change restarts a running server; the write, destructive and script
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
				!Objects.equals(s.effectiveToken(), old.effectiveToken()) ||
				s.profile() != old.profile();
			if (restart && (state == State.STARTING || state == State.LISTENING ||
				state == State.FAILED)) {
				restart();
			}
			else if (s.autoStart() && !old.autoStart()) {
				start();
			}
			else {
				publishStatus();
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
		statusListener.accept(status());
		if (clients.add(client) && clients.size() == 1 && settings.autoStart()) {
			start();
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
		return state == State.LISTENING;
	}

	/** The endpoint URL clients should connect to. */
	public synchronized String endpoint() {
		return state == State.LISTENING ? server.host().endpoint().toString()
				: "http://" + McpServerHost.LOOPBACK + ":" + settings.effectivePort() +
					McpServerHost.ENDPOINT;
	}

	synchronized ConnectionStatus connectionStatus() {
		int toolCount = isRunning() ? server.registry().list().size() : 0;
		long callCount = callsBeforeRestart + (server == null ? 0 : server.registry().callCount());
		Project project = env.project();
		String projectName = project == null || project.isClosed() ? null : project.getName();
		return new ConnectionStatus(state, endpoint(), projectName,
			settings.effectiveToken() != null, settings.profile(),
			toolCount, callCount, lastError, lifecycleRequest);
	}

	synchronized CompletableFuture<ConnectionCheck.Result> testConnection(long revision) {
		if (!isRunning() || lifecycleRequest != revision) {
			return CompletableFuture.completedFuture(ConnectionCheck.Result.SERVER_CHANGED);
		}
		// Capture the bound URL and credentials together before a settings change can restart it.
		URI uri = server.host().endpoint();
		String token = settings.effectiveToken();
		return CompletableFuture.supplyAsync(() -> ConnectionCheck.check(uri, token));
	}

	public synchronized String status() {
		return "BangerMCP: " + state.name().toLowerCase(Locale.ROOT) +
			switch (state) {
				case LISTENING -> " on " + endpoint();
				case FAILED -> " to start (" + lastError + ")";
				default -> "";
			};
	}

	public synchronized void restart() {
		if (!clients.isEmpty()) {
			requestLifecycle(true);
		}
	}

	public synchronized void stop() {
		if (state != State.STOPPED && state != State.STOPPING) {
			requestLifecycle(false);
		}
	}

	public synchronized void start() {
		if (state != State.LISTENING && state != State.STARTING) {
			restart();
		}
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

	/** Called under the manager lock. The worker performs all network and shutdown work. */
	private void requestLifecycle(boolean start) {
		long request = ++lifecycleRequest;
		state = start ? State.STARTING : State.STOPPING;
		lastError = null;
		lifecycle.execute(() -> applyLifecycle(request, start));
		publishStatus();
	}

	private void applyLifecycle(long request, boolean start) {
		BangerMcp.Server previous;
		synchronized (this) {
			if (request != lifecycleRequest) {
				return;
			}
			previous = server;
		}
		if (previous != null) {
			try {
				previous.stop();
			}
			catch (RuntimeException e) {
				Msg.error(this, "BangerMCP could not release server resources", e);
			}
			finally {
				synchronized (this) {
					callsBeforeRestart += previous.registry().callCount();
					server = null;
				}
			}
		}
		Settings current;
		synchronized (this) {
			if (request != lifecycleRequest) {
				return;
			}
			if (!start) {
				state = State.STOPPED;
				publishStatus();
				return;
			}
			current = settings;
		}
		startServer(request, current);
	}

	private void startServer(long request, Settings current) {
		int port = current.effectivePort();
		BangerMcp.Server candidate;
		try {
			candidate = BangerMcp.createServer(env, port, this, current.effectiveToken(),
				current.profile());
			candidate.start();
		}
		catch (Exception | LinkageError e) {
			String error = Objects.toString(e.getMessage(), e.getClass().getSimpleName());
			synchronized (this) {
				if (request != lifecycleRequest) {
					return;
				}
				state = State.FAILED;
				lastError = error;
				publishStatus();
			}
			Swing.runLater(() -> {
				synchronized (this) {
					if (request != lifecycleRequest) {
						return;
					}
				}
				Msg.showError(this, null, "BangerMCP could not start",
					"The MCP server could not start on port " + port + ".\n" + error +
						"\n\nCheck Edit > Tool Options > BangerMCP or " + Settings.PORT_ENV + ".",
					e);
			});
			return;
		}
		synchronized (this) {
			// If a newer request arrived during startup, its worker task will stop this server.
			server = candidate;
			if (request == lifecycleRequest) {
				state = State.LISTENING;
				publishStatus();
			}
		}
	}

	private void publishStatus() {
		String text = status();
		for (Consumer<String> l : List.copyOf(statusListeners)) {
			l.accept(text);
		}
	}
}
