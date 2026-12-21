package banger.mcp.plugin;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

import org.junit.jupiter.api.Test;

import banger.mcp.ToolProfile;

/**
 * Each Ghidra window holds its own copy of the BangerMCP options. A change in one window must
 * only touch the field that changed, or a stale copy would revert another window's settings.
 */
class SettingsMergeTest {

	private static final Settings SHARED = Settings.DEFAULTS;

	@Test
	void aStaleWindowChangingThePortKeepsTheTokenRequirementAndWriteSwitch() {
		// Window B turned the token requirement on and writes off...
		Settings shared = BangerMcpPlugin.withOption(
			BangerMcpPlugin.withOption(SHARED, BangerMcpPlugin.O_REQUIRE_TOKEN, true),
			BangerMcpPlugin.O_WRITES, false);
		// ...then window A, whose copy still says "token off, writes on", changes the port.
		Settings after = BangerMcpPlugin.withOption(shared, BangerMcpPlugin.O_PORT, 9000);

		assertEquals(9000, after.port());
		assertEquals(true, after.requireToken(), "the token requirement must not be reverted");
		assertEquals(false, after.allowWrites(), "the write switch must not be reverted");
	}

	@Test
	void eachOptionSetsOnlyItsField() {
		assertEquals(SHARED.withPort(1234),
			BangerMcpPlugin.withOption(SHARED, BangerMcpPlugin.O_PORT, 1234));
		assertEquals(SHARED.withProfile(ToolProfile.FULL),
			BangerMcpPlugin.withOption(SHARED, BangerMcpPlugin.O_PROFILE, ToolProfile.FULL));
		assertEquals(SHARED.withAutoStart(false),
			BangerMcpPlugin.withOption(SHARED, BangerMcpPlugin.O_AUTOSTART, false));
		assertEquals(SHARED.withAllowWrites(false),
			BangerMcpPlugin.withOption(SHARED, BangerMcpPlugin.O_WRITES, false));
		assertEquals(SHARED.withAllowDestructive(true),
			BangerMcpPlugin.withOption(SHARED, BangerMcpPlugin.O_DESTRUCTIVE, true));
		assertEquals(SHARED.withAllowScripts(true),
			BangerMcpPlugin.withOption(SHARED, BangerMcpPlugin.O_SCRIPTS, true));
		assertEquals(SHARED.withRequireToken(true),
			BangerMcpPlugin.withOption(SHARED, BangerMcpPlugin.O_REQUIRE_TOKEN, true));
		assertEquals(SHARED.withToken("abc"),
			BangerMcpPlugin.withOption(SHARED, BangerMcpPlugin.O_TOKEN, "abc"));
	}

	@Test
	void unknownOptionsAndWrongTypesChangeNothing() {
		assertSame(SHARED, BangerMcpPlugin.withOption(SHARED, "Something Else", true));
		assertSame(SHARED, BangerMcpPlugin.withOption(SHARED, BangerMcpPlugin.O_PORT, "9000"));
		assertSame(SHARED, BangerMcpPlugin.withOption(SHARED, BangerMcpPlugin.O_WRITES, null));
	}
}
