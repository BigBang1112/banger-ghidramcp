package banger.mcp.plugin;

import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.datatransfer.StringSelection;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JPanel;
import javax.swing.Timer;

import banger.mcp.plugin.McpServerManager.ConnectionStatus;
import banger.mcp.plugin.McpServerManager.State;
import banger.mcp.server.ServerInfo;
import docking.ComponentProvider;
import docking.WindowPosition;
import docking.dnd.GClipboard;
import docking.widgets.label.GDLabel;
import docking.widgets.label.GLabel;
import ghidra.framework.plugintool.PluginTool;
import ghidra.util.Swing;

/** Small window showing the server state with one-click client setup. */
final class McpStatusProvider extends ComponentProvider {

	private final JPanel panel = new JPanel(new BorderLayout());
	private final GDLabel state = new GDLabel();
	private final GDLabel endpoint = new GDLabel();
	private final GDLabel project = new GDLabel();
	private final GDLabel tools = new GDLabel();
	private final GDLabel calls = new GDLabel();
	private final GDLabel error = new GDLabel();
	private final GDLabel access = new GDLabel();
	private final GDLabel diagnostic = new GDLabel();
	private final JButton startStop = new JButton();
	private final JButton testConnection = new JButton("Test connection");
	private final Timer refresh = new Timer(1000, e -> update());
	private CompletableFuture<ConnectionCheck.Result> probe;
	private long diagnosticRevision = -1;

	McpStatusProvider(PluginTool tool, String owner) {
		super(tool, "BangerMCP", owner);
		setTitle("BangerMCP");
		setWindowMenuGroup("BangerMCP");
		setDefaultWindowPosition(WindowPosition.WINDOW);
		build();
	}

	private void build() {
		JPanel grid = new JPanel(new GridBagLayout());
		grid.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
		addRow(grid, 0, "Server:", state);
		addRow(grid, 1, "Endpoint:", endpoint);
		addRow(grid, 2, "Project:", project);
		addRow(grid, 3, "Connection check:", diagnostic);
		addRow(grid, 4, "Last error:", error);
		addRow(grid, 5, "Tools:", tools);
		addRow(grid, 6, "Calls served:", calls);
		addRow(grid, 7, "Access:", access);

		JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT));
		JButton copyEndpoint = new JButton("Copy endpoint");
		copyEndpoint.addActionListener(e -> copy(McpServerManager.get().endpoint()));
		JButton copyClaude = new JButton("Copy Claude Code command");
		copyClaude.addActionListener(e -> copy(BangerMcpPlugin.claudeCommand()));
		JButton copyJson = new JButton("Copy client JSON");
		copyJson.addActionListener(e -> copy(BangerMcpPlugin.clientJson()));
		testConnection.addActionListener(e -> testConnection());
		JButton restart = new JButton("Restart");
		restart.addActionListener(e -> {
			McpServerManager.get().restart();
			update();
		});
		startStop.addActionListener(e -> {
			McpServerManager m = McpServerManager.get();
			if (m.isRunning()) {
				m.stop();
			}
			else {
				m.start();
			}
			update();
		});
		buttons.add(copyEndpoint);
		buttons.add(copyClaude);
		buttons.add(copyJson);
		buttons.add(testConnection);
		buttons.add(restart);
		buttons.add(startStop);

		panel.add(grid, BorderLayout.CENTER);
		panel.add(buttons, BorderLayout.SOUTH);
		update();
	}

	private static void addRow(JPanel grid, int row, String label, JComponent value) {
		GridBagConstraints c = new GridBagConstraints();
		c.gridy = row;
		c.anchor = GridBagConstraints.WEST;
		c.insets = new Insets(2, 0, 2, 12);
		grid.add(new GLabel(label), c);
		c.gridx = 1;
		c.weightx = 1;
		c.fill = GridBagConstraints.HORIZONTAL;
		grid.add(value, c);
	}

	private void copy(String text) {
		GClipboard.getSystemClipboard().setContents(new StringSelection(text), null);
		getTool().setStatusInfo("BangerMCP: copied to clipboard");
	}

	private void testConnection() {
		CompletableFuture<ConnectionCheck.Result> pending =
			McpServerManager.get().testConnection(diagnosticRevision);
		probe = pending;
		diagnostic.setText("Checking…");
		testConnection.setEnabled(false);
		pending.whenComplete((result, error) -> Swing.runLater(() -> {
			update();
			if (pending == probe) {
				probe = null;
				diagnostic.setText(error == null ? result.message() : "Connection check failed.");
				testConnection.setEnabled(true);
			}
		}));
	}

	private void update() {
		McpServerManager m = McpServerManager.get();
		ConnectionStatus connection = m.connectionStatus();
		State lifecycle = connection.state();
		state.setText(lifecycle.name().toLowerCase(Locale.ROOT) + "   (" + ServerInfo.NAME + " " +
			ServerInfo.extensionVersion() + ")");
		endpoint.setText(connection.endpoint());
		project.setText(connection.project() == null ? "No project open" : connection.project());
		if (diagnosticRevision != connection.revision()) {
			diagnosticRevision = connection.revision();
			probe = null;
			diagnostic.setText("—");
		}
		testConnection.setEnabled(lifecycle == State.LISTENING && probe == null);
		tools.setText(connection.toolCount() + " (" + connection.profile().id() + ")");
		calls.setText(Long.toString(connection.callCount()));
		String err = connection.error();
		error.setText(err == null ? "none" : err);
		Settings s = m.settings();
		access.setText("writes " + (s.allowWrites() ? "on" : "off") + ", destructive " +
			(s.allowDestructive() ? "on" : "off") + ", scripts " +
			(s.allowScripts() ? "on" : "off") + ", token " +
			(connection.tokenRequired() ? "required" : "off") +
			"   (Edit > Tool Options > BangerMCP)");
		startStop.setText(lifecycle == State.LISTENING ? "Stop" : "Start");
		startStop.setEnabled(lifecycle != State.STARTING && lifecycle != State.STOPPING);
	}

	@Override
	public void componentShown() {
		update();
		refresh.start();
	}

	@Override
	public void componentHidden() {
		refresh.stop();
	}

	void dispose() {
		refresh.stop();
		probe = null;
	}

	@Override
	public JComponent getComponent() {
		return panel;
	}
}
