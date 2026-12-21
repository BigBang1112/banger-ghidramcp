package banger.mcp;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import banger.mcp.ghidra.FixedGhidraEnv;
import banger.mcp.ghidra.GhidraContext;
import banger.mcp.server.ToolPolicy;
import banger.mcp.server.ToolRegistry;
import banger.mcp.server.ToolResult;

/** A headless server started with writes=false must still stop through the shutdown tool. */
class ShutdownPolicyTest {

	private static final ToolPolicy READ_ONLY_SERVER = new ToolPolicy() {
		@Override
		public boolean allowWrites() {
			return false;
		}

		@Override
		public boolean allowDestructive() {
			return false;
		}
	};

	@Test
	void shutdownWorksWithWritesOff() {
		FixedGhidraEnv env = new FixedGhidraEnv(null, List.of(), true);
		try (GhidraContext ctx = new GhidraContext(env)) {
			ctx.policy(READ_ONLY_SERVER);
			ToolRegistry registry = BangerMcp.tools(ctx);

			ToolResult r = registry.invoke(registry.find("shutdown"), Map.of());
			assertFalse(r.isError(), r.text());
			assertTrue(env.shutdownRequested());

			// Program edits stay blocked by the same policy.
			ToolResult edit = registry.invoke(registry.find("batch_annotate"), Map.of("operations",
				List.of(
					Map.of("tool", "rename", "args", Map.of("target", "main", "new_name", "x")))));
			assertTrue(edit.isError() && edit.text().contains("write operations are disabled"),
				edit.text());
		}
	}
}
