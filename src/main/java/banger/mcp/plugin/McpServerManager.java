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
import ghidra.framework.model.Project;
import ghidra.util.Msg;

/**
 * Owns the one MCP server of this Ghidra instance. Every tool that enables
 * {@link BangerMcpPlugin} attaches here; the server runs while at least one is attached.
 * Also the live {@link ToolPolicy}: write/destructive switches apply without a restart.
 */
public final class McpServerManager implements ToolPolicy {

	private static final McpServerManager INSTANCE = new McpServerManager();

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

	/**
	 * Changes the shared settings. {@code change} gets the current settings and returns them
	 * with the fields the user edited, so an edit in one window never reverts what another
	 * window set (each window's options are only a copy). Every window is told afterwards, to
	 * show the result.
	 *
	 * <p>A port or token change restarts a running server; write and destructive switches take
	 * effect on the next call.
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

	/** Registers a plugin instance; starts the server when it is the first one. */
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
