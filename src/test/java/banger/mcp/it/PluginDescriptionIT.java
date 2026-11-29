package banger.mcp.it;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import org.junit.jupiter.api.Test;

import banger.mcp.plugin.BangerMcpInitializer;
import banger.mcp.plugin.BangerMcpPlugin;
import banger.mcp.plugin.McpServerManager;
import ghidra.framework.ModuleInitializer;
import ghidra.framework.main.ApplicationLevelPlugin;
import ghidra.framework.plugintool.util.PluginDescription;
import ghidra.util.classfinder.ClassSearcher;

/**
 * Ghidra reads the plugin's annotation to list it in "new plugins found" and Configure; a bad
 * annotation silently hides the plugin. Needs an initialized Ghidra, which the fixture provides.
 */
class PluginDescriptionIT {

	@Test
	void pluginIsDescribable() throws Exception {
		assumeTrue(GhidraFixture.anyAvailable(), "no fixture built");
		GhidraFixture.get();
		PluginDescription d = PluginDescription.getPluginDescription(BangerMcpPlugin.class);
		assertEquals("BangerMCP server", d.getShortDescription());
		assertEquals("Miscellaneous", d.getPluginPackage().getName());
		assertTrue(ApplicationLevelPlugin.class.isAssignableFrom(BangerMcpPlugin.class),
			"must be enableable in the project window too");
	}

	/**
	 * The server starts with Ghidra, without CodeBrowser, through an initializer that Ghidra
	 * finds by class search. Headless Ghidra (this fixture, analyzeHeadless) must not start it.
	 */
	@Test
	void serverStartsWithGhidraButNeverHeadless() throws Exception {
		assumeTrue(GhidraFixture.anyAvailable(), "no fixture built");
		GhidraFixture.get();
		assertTrue(
			ClassSearcher.getInstances(ModuleInitializer.class)
					.stream()
					.anyMatch(i -> i instanceof BangerMcpInitializer),
			"Ghidra's class search must find BangerMcpInitializer, or the server never starts");
		// Ghidra already ran it during the fixture's (headless) startup; run it again anyway.
		new BangerMcpInitializer().run();
		assertFalse(McpServerManager.get().isRunning(), "headless Ghidra started a server");
	}

	/**
	 * At GUI startup the server waits for the project window. AppInfo throws instead of
	 * returning null until that window exists, and an uncaught throw pops up an error dialog.
	 * There is never a project window headless, so this is the same moment.
	 */
	@Test
	void noProjectWindowYetIsNotAnError() throws Exception {
		assumeTrue(GhidraFixture.anyAvailable(), "no fixture built");
		GhidraFixture.get();
		assertNull(McpServerManager.frontEndTool());
	}
}
