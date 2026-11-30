package banger.mcp.server;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;

import org.junit.jupiter.api.Test;

class ToolPolicyTest {

	private static ToolDef tool(String name, ToolDef.Hints hints) {
		return new ToolDef(name, name, name, Schema.empty(), hints, args -> ToolResult.text("ok"));
	}

	private static ToolPolicy policy(boolean writes, boolean destructive) {
		return policy(writes, destructive, false);
	}

	private static ToolPolicy policy(boolean writes, boolean destructive, boolean scripts) {
		return new ToolPolicy() {
			@Override
			public boolean allowWrites() {
				return writes;
			}

			@Override
			public boolean allowDestructive() {
				return destructive;
			}

			@Override
			public boolean allowScripts() {
				return scripts;
			}
		};
	}

	@Test
	void defaultAllowsWritesButNotDestructive() {
		ToolRegistry r = new ToolRegistry();
		assertFalse(r.invoke(tool("w", ToolDef.Hints.WRITE), Map.of()).isError());
		ToolResult d = r.invoke(tool("d", ToolDef.Hints.DESTRUCTIVE), Map.of());
		assertTrue(d.isError() && d.text().contains("destructive operations are disabled"),
			d.text());
	}

	@Test
	void writesOffBlocksEveryNonReadTool() {
		ToolRegistry r = new ToolRegistry().policy(policy(false, true));
		assertFalse(r.invoke(tool("r", ToolDef.Hints.READ_ONLY), Map.of()).isError());
		assertTrue(r.invoke(tool("w", ToolDef.Hints.WRITE), Map.of()).isError());
		assertTrue(r.invoke(tool("d", ToolDef.Hints.DESTRUCTIVE), Map.of()).isError());
	}

	@Test
	void serverControlWorksWithWritesOff() {
		// e.g. shutdown of a headless server started with writes=false
		ToolRegistry r = new ToolRegistry().policy(policy(false, false));
		ToolResult c = r.invoke(tool("c", ToolDef.Hints.SERVER_CONTROL), Map.of());
		assertFalse(c.isError(), c.text());
		assertFalse(ToolDef.Hints.SERVER_CONTROL.readOnly(), "clients should still confirm it");
	}

	@Test
	void scriptsNeedTheirOwnSwitchAndWrites() {
		ToolDef script = tool("s", ToolDef.Hints.SCRIPT);
		// Off by default, even when everything else is allowed.
		ToolResult off = new ToolRegistry().policy(policy(true, true)).invoke(script, Map.of());
		assertTrue(off.isError() && off.text().contains("Allow Script Execution"), off.text());
		assertTrue(new ToolRegistry().invoke(script, Map.of()).isError(), "default policy");

		ToolResult noWrites =
			new ToolRegistry().policy(policy(false, false, true)).invoke(script, Map.of());
		assertTrue(noWrites.isError() && noWrites.text().contains("write"), noWrites.text());

		// The script switch covers destructive edits; the destructive switch is not needed.
		assertFalse(new ToolRegistry().policy(policy(true, false, true))
				.invoke(script, Map.of())
				.isError());
		assertTrue(ToolDef.Hints.SCRIPT.destructive(), "clients should be told it is dangerous");
		assertTrue(ToolPolicy.ALLOW_ALL.allowScripts());
		assertFalse(ToolPolicy.DEFAULT.allowScripts());
	}
}
