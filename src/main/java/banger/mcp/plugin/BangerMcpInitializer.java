package banger.mcp.plugin;

import ghidra.framework.ModuleInitializer;
import ghidra.util.Msg;
import ghidra.util.SystemUtilities;

/**
 * Starts the MCP server with Ghidra itself, so it is available from the project window alone,
 * without a CodeBrowser (or any tool with {@link BangerMcpPlugin}) open. Ghidra finds this
 * class by its name suffix and runs it once at startup, after class searching.
 */
public class BangerMcpInitializer implements ModuleInitializer {

	@Override
	public void run() {
		// Headless (analyzeHeadless, scripts, tests) serves through BangerMcpServe.java instead,
		// and only when asked to.
		if (SystemUtilities.isInHeadlessMode()) {
			return;
		}
		try {
			McpServerManager.get().startWithApplication();
		}
		catch (Throwable t) {
			// Ghidra exits when an initializer throws: never let the server stop Ghidra starting.
			Msg.error(this, "BangerMCP could not start with Ghidra", t);
		}
	}

	@Override
	public String getName() {
		return "BangerMCP";
	}
}
