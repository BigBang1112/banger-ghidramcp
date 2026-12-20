package banger.mcp.plugin;

import java.awt.datatransfer.StringSelection;
import java.util.function.Consumer;

import banger.mcp.ToolProfile;
import banger.mcp.ghidra.UiContext;
import banger.mcp.server.ServerInfo;
import docking.action.builder.ActionBuilder;
import docking.dnd.GClipboard;
import ghidra.MiscellaneousPluginPackage;
import ghidra.app.plugin.PluginCategoryNames;
import ghidra.app.plugin.ProgramPlugin;
import ghidra.framework.main.ApplicationLevelPlugin;
import ghidra.framework.options.OptionsChangeListener;
import ghidra.framework.options.ToolOptions;
import ghidra.framework.plugintool.PluginInfo;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.program.model.listing.Program;
import ghidra.program.util.ProgramLocation;
import ghidra.program.util.ProgramSelection;
import ghidra.util.HelpLocation;
import ghidra.util.Swing;

/**
 * The BangerMCP user interface in a tool: status bar, status window, menu actions and options,
 * and it tells the server where the user is (current_location). The server itself starts with
 * Ghidra ({@link BangerMcpInitializer}) and runs without this plugin. Can be added to
 * CodeBrowser (Ghidra offers it after the extension is installed) and/or the project window;
 * all instances share one server.
 */
//@formatter:off
@PluginInfo(
	status = PluginStatus.RELEASED,
	packageName = MiscellaneousPluginPackage.NAME,
	category = PluginCategoryNames.COMMON,
	shortDescription = "BangerMCP server",
	description = "Runs an MCP server on http://127.0.0.1:8790/mcp so AI assistants can work with " +
		"the programs in this project. Built for binaries with symbols and for version tracking."
)
//@formatter:on
public class BangerMcpPlugin extends ProgramPlugin
		implements ApplicationLevelPlugin, OptionsChangeListener {

	static final String OPTIONS = "BangerMCP";
	static final String O_PORT = "Port";
	static final String O_PROFILE = "Tool Profile";
	static final String O_AUTOSTART = "Start Automatically";
	static final String O_WRITES = "Allow Write Operations";
	static final String O_DESTRUCTIVE = "Allow Destructive Operations";
	static final String O_SCRIPTS = "Allow Script Execution";
	static final String O_REQUIRE_TOKEN = "Require Bearer Token";
	static final String O_TOKEN = "Bearer Token";

	private static final String MENU = "BangerMCP";

	private final Consumer<String> statusListener = this::showStatus;
	private McpStatusProvider statusProvider;
	private ToolOptions options;
	/** Runs on any thread; the options are updated on the Swing thread. */
	private final Runnable settingsListener = () -> Swing.runLater(this::showSettings);
	/** True while this window copies the shared settings into its options. */
	private boolean showingSettings;

	public BangerMcpPlugin(PluginTool tool) {
		super(tool);
	}

	@Override
	protected void init() {
		super.init();
		statusProvider = new McpStatusProvider(tool, getName());
		tool.addComponentProvider(statusProvider, false);
		createActions();
		registerOptions();
		McpServerManager.get().addSettingsListener(settingsListener);
		McpServerManager.get().attach(this, statusListener);
	}

	@Override
	protected void dispose() {
		UiContext.clear(tool);
		McpServerManager.get().removeSettingsListener(settingsListener);
		if (options != null) {
			options.removeOptionsChangeListener(this);
			options = null;
		}
		McpServerManager.get().detach(this, statusListener);
		if (statusProvider != null) {
			statusProvider.dispose();
			tool.removeComponentProvider(statusProvider);
		}
		super.dispose();
	}

	// ---------------------------------------------------------------------------------------
	// Where the user is (listing and decompiler both report through these)

	@Override
	protected void locationChanged(ProgramLocation loc) {
		publish();
	}

	@Override
	protected void selectionChanged(ProgramSelection sel) {
		publish();
	}

	@Override
	protected void programActivated(Program program) {
		publish();
	}

	@Override
	protected void programDeactivated(Program program) {
		UiContext.clear(tool);
	}

	private void publish() {
		if (currentProgram != null) {
			UiContext.publish(new UiContext(tool, currentProgram, currentLocation, currentSelection,
				System.currentTimeMillis()));
		}
	}

	// ---------------------------------------------------------------------------------------
	// Options (Edit > Tool Options > BangerMCP), persisted application-wide by Settings

	private void registerOptions() {
		options = tool.getOptions(OPTIONS);
		HelpLocation help = new HelpLocation("BangerMCP", "Options");
		options.registerOption(O_PORT, Settings.DEFAULTS.port(), help,
			"TCP port on 127.0.0.1. The " + Settings.PORT_ENV +
				" environment variable overrides it.");
		options.registerOption(O_AUTOSTART, Settings.DEFAULTS.autoStart(), help,
			"Start the server when Ghidra starts. It runs without CodeBrowser or any tool open.");
		options.registerOption(O_PROFILE, Settings.DEFAULTS.profile(), help,
			"Choose core (default), full, or version-tracking. Changing the catalog restarts the server.");
		options.registerOption(O_WRITES, Settings.DEFAULTS.allowWrites(), help,
			"Allow tools that modify programs (rename, comments, types...). Every edit can be undone.");
		options.registerOption(O_DESTRUCTIVE, Settings.DEFAULTS.allowDestructive(), help,
			"Allow operations that remove or overwrite information, such as clearing conflicting data.");
		options.registerOption(O_SCRIPTS, Settings.DEFAULTS.allowScripts(), help,
			"Allow run_script, which runs Ghidra scripts written by the assistant. A script can do " +
				"anything Ghidra can, including reading and writing your files, so only turn this " +
				"on for clients you trust. Program changes are still one undo step.");
		options.registerOption(O_REQUIRE_TOKEN, Settings.DEFAULTS.requireToken(), help,
			"Require clients to send 'Authorization: Bearer <token>'. Protects against other local programs.");
		options.registerOption(O_TOKEN, "", help,
			"The bearer token. Generated automatically when required and empty.");
		showSettings(); // the stored (application-wide) values, not this tool's saved copy
		options.addOptionsChangeListener(this);
	}

	/**
	 * Copies the shared settings into this window's options. Each window has its own copy, so
	 * this runs in every window whenever the settings change, wherever they were changed.
	 */
	private void showSettings() {
		ToolOptions opts = options;
		if (opts == null) {
			return; // disposed
		}
		Settings s = McpServerManager.get().settings();
		// Ghidra notifies listeners on every set, changed or not: ignore our own updates.
		showingSettings = true;
		try {
			if (opts.getInt(O_PORT, -1) != s.port()) {
				opts.setInt(O_PORT, s.port());
			}
			if (opts.getEnum(O_PROFILE, Settings.DEFAULTS.profile()) != s.profile()) {
				opts.setEnum(O_PROFILE, s.profile());
			}
			setIfDifferent(opts, O_AUTOSTART, s.autoStart());
			setIfDifferent(opts, O_WRITES, s.allowWrites());
			setIfDifferent(opts, O_DESTRUCTIVE, s.allowDestructive());
			setIfDifferent(opts, O_SCRIPTS, s.allowScripts());
			setIfDifferent(opts, O_REQUIRE_TOKEN, s.requireToken());
			if (!s.token().equals(opts.getString(O_TOKEN, ""))) {
				opts.setString(O_TOKEN, s.token());
			}
		}
		finally {
			showingSettings = false;
		}
	}

	private static void setIfDifferent(ToolOptions opts, String name, boolean value) {
		if (opts.getBoolean(name, !value) != value) {
			opts.setBoolean(name, value);
		}
	}

	@Override
	public void optionsChanged(ToolOptions opts, String name, Object oldValue, Object newValue) {
		if (showingSettings) {
			return;
		}
		// Only the field the user changed: the rest of this window's copy may be stale.
		McpServerManager.get().update(s -> withOption(s, name, newValue));
	}

	/** {@code s} with option {@code name} set to {@code value}; unchanged for other options. */
	static Settings withOption(Settings s, String name, Object value) {
		return switch (name) {
			case O_PORT -> value instanceof Integer port ? s.withPort(port) : s;
			case O_PROFILE -> value instanceof ToolProfile p ? s.withProfile(p) : s;
			case O_AUTOSTART -> value instanceof Boolean b ? s.withAutoStart(b) : s;
			case O_WRITES -> value instanceof Boolean b ? s.withAllowWrites(b) : s;
			case O_DESTRUCTIVE -> value instanceof Boolean b ? s.withAllowDestructive(b) : s;
			case O_SCRIPTS -> value instanceof Boolean b ? s.withAllowScripts(b) : s;
			case O_REQUIRE_TOKEN -> value instanceof Boolean b ? s.withRequireToken(b) : s;
			case O_TOKEN -> value instanceof String t ? s.withToken(t) : s;
			default -> s;
		};
	}

	// ---------------------------------------------------------------------------------------

	private void createActions() {
		new ActionBuilder("BangerMCP Copy Claude Code Command", getName())
				.menuPath("Tools", MENU, "Copy Claude Code Command")
				.menuGroup(MENU, "1")
				.description("Copies the 'claude mcp add' command for this server to the clipboard")
				.onAction(c -> copy(claudeCommand()))
				.buildAndInstall(tool);

		new ActionBuilder("BangerMCP Copy Client JSON", getName())
				.menuPath("Tools", MENU, "Copy MCP Client JSON")
				.menuGroup(MENU, "2")
				.description(
					"Copies an mcpServers JSON entry for MCP clients that use config files")
				.onAction(c -> copy(clientJson()))
				.buildAndInstall(tool);

		new ActionBuilder("BangerMCP Restart", getName())
				.menuPath("Tools", MENU, "Restart Server")
				.menuGroup(MENU, "3")
				.onAction(c -> McpServerManager.get().restart())
				.buildAndInstall(tool);

		new ActionBuilder("BangerMCP Status", getName())
				.menuPath("Tools", MENU, "Status...")
				.menuGroup(MENU, "4")
				.onAction(c -> tool.showComponentProvider(statusProvider, true))
				.buildAndInstall(tool);
	}

	static String claudeCommand() {
		McpServerManager m = McpServerManager.get();
		String token = m.settings().effectiveToken();
		return "claude mcp add --transport http " + ServerInfo.NAME + " " + m.endpoint() +
			(token == null ? "" : " --header \"Authorization: Bearer " + token + "\"");
	}

	static String clientJson() {
		McpServerManager m = McpServerManager.get();
		String token = m.settings().effectiveToken();
		String headers = token == null ? ""
				: ", \"headers\": { \"Authorization\": \"Bearer " + token + "\" }";
		return """
			{
			  "mcpServers": {
			    "%s": { "type": "http", "url": "%s"%s }
			  }
			}""".formatted(ServerInfo.NAME, m.endpoint(), headers);
	}

	private void copy(String text) {
		GClipboard.getSystemClipboard().setContents(new StringSelection(text), null);
		tool.setStatusInfo("BangerMCP: copied to clipboard");
	}

	private void showStatus(String status) {
		Swing.runLater(() -> tool.setStatusInfo(status));
	}
}
