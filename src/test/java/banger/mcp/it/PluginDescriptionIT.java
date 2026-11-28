package banger.mcp.it;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import org.junit.jupiter.api.Test;

import banger.mcp.plugin.BangerMcpPlugin;
import ghidra.framework.main.ApplicationLevelPlugin;
import ghidra.framework.plugintool.util.PluginDescription;

/**
 * Ghidra reads the plugin's annotation to list it in "new plugins found" and Configure; a bad
 * annotation silently hides the plugin. Needs an initialized Ghidra, which the fixture provides.
 */
class PluginDescriptionIT {

	@Test
	void pluginIsDescribable() throws Exception {
		assumeTrue(GhidraFixture.fixtureAvailable(), "fixture not built");
		GhidraFixture.get();
		PluginDescription d = PluginDescription.getPluginDescription(BangerMcpPlugin.class);
		assertEquals("BangerMCP server", d.getShortDescription());
		assertEquals("Miscellaneous", d.getPluginPackage().getName());
		assertTrue(ApplicationLevelPlugin.class.isAssignableFrom(BangerMcpPlugin.class),
			"must be enableable in the project window too");
	}
}
