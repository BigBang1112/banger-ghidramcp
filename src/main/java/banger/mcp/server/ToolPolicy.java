package banger.mcp.server;

/**
 * Which kinds of tools may run. Checked centrally by {@link ToolRegistry} from each tool's
 * {@link ToolDef.Hints}; tools that are only sometimes destructive call
 * {@link #requireDestructive(String)} themselves.
 */
public interface ToolPolicy {

	boolean allowWrites();

	boolean allowDestructive();

	/**
	 * Whether tools may run Ghidra scripts. A script is arbitrary code with the user's rights,
	 * beyond what the write and destructive switches can limit, so it has a switch of its own
	 * and is off unless a policy turns it on.
	 */
	default boolean allowScripts() {
		return false;
	}

	ToolPolicy ALLOW_ALL = new ToolPolicy() {
		@Override
		public boolean allowWrites() {
			return true;
		}

		@Override
		public boolean allowDestructive() {
			return true;
		}

		@Override
		public boolean allowScripts() {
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
		check(tool.name(), tool.hints());
	}

	/** Applies the same policy to an operation nested within a tool call. */
	default void check(String toolName, ToolDef.Hints hints) {
		// Checked first: a client that turns writes on would otherwise only then learn that
		// scripts are off too.
		if (hints.runsScripts()) {
			requireScripts("'" + toolName + "'");
		}
		if (hints.editsPrograms() && !allowWrites()) {
			throw new ToolException("'" + toolName + "' modifies the program, and write " +
				"operations are disabled in BangerMCP settings (Edit > Tool Options > BangerMCP).");
		}
		// Scripts can do anything, so their own switch already covers destructive edits.
		if (hints.destructive() && !hints.runsScripts()) {
			requireDestructive("'" + toolName + "'");
		}
	}

	default void requireScripts(String what) {
		if (!allowScripts()) {
			throw new ToolException(what + " runs a Ghidra script, which can do anything Ghidra " +
				"can, and script execution is disabled in BangerMCP settings (Edit > Tool " +
				"Options > BangerMCP > Allow Script Execution; headless: scripts=true). Ask the " +
				"user to turn it on, or use the dedicated tools instead.");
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
