package banger.mcp.server;

/**
 * Which kinds of tools may run. Checked centrally by {@link ToolRegistry} from each tool's
 * {@link ToolDef.Hints}; tools that are only sometimes destructive call
 * {@link #requireDestructive(String)} themselves.
 */
public interface ToolPolicy {

	boolean allowWrites();

	boolean allowDestructive();

	ToolPolicy ALLOW_ALL = new ToolPolicy() {
		@Override
		public boolean allowWrites() {
			return true;
		}

		@Override
		public boolean allowDestructive() {
			return true;
		}
	};

	/** Writes allowed, destructive operations not: the default for new installs. */
	ToolPolicy DEFAULT = new ToolPolicy() {
		@Override
		public boolean allowWrites() {
			return true;
		}

		@Override
		public boolean allowDestructive() {
			return false;
		}
	};

	default void check(ToolDef tool) {
		if (tool.hints().editsPrograms() && !allowWrites()) {
			throw new ToolException("'" + tool.name() + "' modifies the program, and write " +
				"operations are disabled in BangerMCP settings (Edit > Tool Options > BangerMCP).");
		}
		if (tool.hints().destructive()) {
			requireDestructive("'" + tool.name() + "'");
		}
	}

	default void requireDestructive(String what) {
		if (!allowDestructive()) {
			throw new ToolException(what + " can remove or overwrite existing information, and " +
				"destructive operations are disabled in BangerMCP settings " +
				"(Edit > Tool Options > BangerMCP > Allow Destructive Operations).");
		}
	}
}
