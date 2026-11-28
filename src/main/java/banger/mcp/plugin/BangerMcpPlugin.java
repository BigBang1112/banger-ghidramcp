package banger.mcp.plugin;

import java.awt.datatransfer.StringSelection;
import java.util.function.Consumer;

import banger.mcp.server.ServerInfo;
import docking.action.builder.ActionBuilder;
import docking.dnd.GClipboard;
import ghidra.MiscellaneousPluginPackage;
import ghidra.app.plugin.PluginCategoryNames;
import ghidra.framework.main.ApplicationLevelPlugin;
import ghidra.framework.plugintool.Plugin;
import ghidra.framework.plugintool.PluginInfo;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.util.Msg;
import ghidra.util.Swing;

/**
 * Runs the BangerMCP server while enabled. Can be added to CodeBrowser (Ghidra offers it
 * automatically after the extension is installed) and/or the project window; all instances
 * share one server.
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
public class BangerMcpPlugin extends Plugin implements ApplicationLevelPlugin {

	private static final String MENU = "BangerMCP";

	private final Consumer<String> statusListener = this::showStatus;

	public BangerMcpPlugin(PluginTool tool) {
		super(tool);
	}

	@Override
	protected void init() {
		super.init();
		createActions();
		McpServerManager.get().attach(this, statusListener);
	}

	@Override
	protected void dispose() {
		McpServerManager.get().detach(this, statusListener);
		super.dispose();
	}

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
				.description("Copies an mcpServers JSON entry for MCP clients that use config files")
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
				.onAction(c -> showStatusDialog())
				.buildAndInstall(tool);
	}

	static String claudeCommand() {
		return "claude mcp add --transport http " + ServerInfo.NAME + " " +
			McpServerManager.get().endpoint();
	}

	static String clientJson() {
		return """
			{
			  "mcpServers": {
			    "%s": { "type": "http", "url": "%s" }
			  }
			}""".formatted(ServerInfo.NAME, McpServerManager.get().endpoint());
	}

	private void copy(String text) {
		GClipboard.getSystemClipboard().setContents(new StringSelection(text), null);
		tool.setStatusInfo("BangerMCP: copied to clipboard");
	}

	private void showStatus(String status) {
		Swing.runLater(() -> tool.setStatusInfo(status));
	}

	private void showStatusDialog() {
		McpServerManager m = McpServerManager.get();
		Msg.showInfo(this, tool.getToolFrame(), "BangerMCP",
			(m.isRunning() ? "Running" : "Stopped") + "\n\nEndpoint: " + m.endpoint() +
				"\nExtension version: " + ServerInfo.extensionVersion() +
				"\n\nClaude Code:\n" + claudeCommand());
	}
}
