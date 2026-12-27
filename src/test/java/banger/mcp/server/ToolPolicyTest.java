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
		return new ToolPolicy() {
			@Override
			public boolean allowWrites() {
				return writes;
			}

			@Override
			public boolean allowDestructive() {
				return destructive;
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
}
