package banger.mcp.plugin;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;

import banger.mcp.BangerMcp;
import banger.mcp.ghidra.GhidraEnv;
import banger.mcp.ghidra.GuiGhidraEnv;
import banger.mcp.server.McpServerHost;
import ghidra.framework.preferences.Preferences;
import ghidra.util.Msg;

/**
 * Owns the one MCP server of this Ghidra instance. Every tool that enables
 * {@link BangerMcpPlugin} attaches here; the server runs while at least one is attached.
 */
public final class McpServerManager {

	public static final int DEFAULT_PORT = BangerMcp.DEFAULT_PORT;
	public static final String PORT_ENV = "BANGER_MCP_PORT";
	public static final String PORT_PREFERENCE = "BangerMCP.port";

	private static final McpServerManager INSTANCE = new McpServerManager();

	private final Set<Object> clients = new LinkedHashSet<>();
	private final List<Consumer<String>> statusListeners = new ArrayList<>();
	private final GhidraEnv env = new GuiGhidraEnv();
	private McpServerHost host;
	private String status = "BangerMCP: stopped";

	private McpServerManager() {
	}

	public static McpServerManager get() {
		return INSTANCE;
	}

	/** Registers a plugin instance; starts the server when it is the first one. */
	public synchronized void attach(Object client, Consumer<String> statusListener) {
		statusListeners.add(statusListener);
		statusListener.accept(status);
		if (clients.add(client) && clients.size() == 1) {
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
		return host != null && host.isRunning();
	}

	/** The endpoint URL clients should connect to. */
	public synchronized String endpoint() {
		return host != null ? host.endpoint().toString()
				: "http://" + McpServerHost.LOOPBACK + ":" + configuredPort() + McpServerHost.ENDPOINT;
	}

	public synchronized void restart() {
		stop();
		startAsync();
	}

	public synchronized void stop() {
		if (host != null) {
			host.stop();
			host = null;
		}
		setStatus("BangerMCP: stopped");
	}

	/** Starts the server off the calling (usually Swing) thread. */
	private void startAsync() {
		Thread t = new Thread(this::start, "BangerMCP-start");
		t.setDaemon(true);
		t.start();
	}

	private void start() {
		int port = configuredPort();
		Exception failure;
		synchronized (this) {
			if (host != null || clients.isEmpty()) {
				return;
			}
			McpServerHost h = BangerMcp.createServer(env, port);
			try {
				h.start();
				host = h;
				setStatus("BangerMCP: listening on " + h.endpoint());
				return;
			}
			catch (Exception e) {
				failure = e;
				setStatus("BangerMCP: failed to start (" + e.getMessage() + ")");
			}
		}
		// Outside the lock: the dialog waits on the Swing thread, which may call back into us.
		Msg.showError(this, null, "BangerMCP could not start",
			"The MCP server could not start on port " + port + ":\n" + failure.getMessage() +
				"\n\nSet a different port with the " + PORT_ENV + " environment variable" +
				" or the '" + PORT_PREFERENCE + "' preference, then use Tools > BangerMCP > Restart Server.",
			failure);
	}

	private void setStatus(String s) {
		status = s;
		for (Consumer<String> l : List.copyOf(statusListeners)) {
			l.accept(s);
		}
	}

	/** Port from the environment, then Ghidra preferences, then the default. */
	public static int configuredPort() {
		Integer p = parsePort(System.getenv(PORT_ENV));
		if (p == null) {
			p = parsePort(Preferences.getProperty(PORT_PREFERENCE));
		}
		return p == null ? DEFAULT_PORT : p;
	}

	private static Integer parsePort(String s) {
		if (s == null || s.isBlank()) {
			return null;
		}
		try {
			int v = Integer.parseInt(s.trim());
			return v > 0 && v < 65536 ? v : null;
		}
		catch (NumberFormatException e) {
			return null;
		}
	}
}
