package banger.mcp.server;

import java.util.Map;
import java.util.Objects;

/**
 * A transport-agnostic MCP tool definition. Both protocol adapters (legacy and 2026-07-28) are
 * generated from these, so every tool is written exactly once.
 *
 * @param name        tool name (snake_case)
 * @param title       short human readable title
 * @param description description for the model: what the tool does and when to use it
 * @param inputSchema JSON schema of the arguments object
 * @param hints       behavioral hints advertised to clients
 * @param handler     the implementation
 */
public record ToolDef(String name, String title, String description,
		Map<String, Object> inputSchema, Hints hints, ToolHandler handler) {

	public ToolDef {
		Objects.requireNonNull(name, "name");
		Objects.requireNonNull(description, "description");
		Objects.requireNonNull(inputSchema, "inputSchema");
		Objects.requireNonNull(handler, "handler");
		hints = hints == null ? Hints.READ_ONLY : hints;
	}

	/**
	 * Behavioral hints, mapped to MCP tool annotations.
	 *
	 * @param readOnly    the tool never modifies a program or project
	 * @param destructive the tool may remove or overwrite information
	 * @param idempotent    repeating the call with the same arguments has no further effect
	 * @param editsPrograms the tool changes programs or sessions, so the "Allow Write
	 *                      Operations" setting applies to it. Not advertised to clients.
	 */
	public record Hints(boolean readOnly, boolean destructive, boolean idempotent,
			boolean editsPrograms) {
		public static final Hints READ_ONLY = new Hints(true, false, true);
		public static final Hints WRITE = new Hints(false, false, false);
		public static final Hints DESTRUCTIVE = new Hints(false, true, false);
		/**
		 * Controls the server itself (e.g. shutdown): not read-only, so clients ask before
		 * calling it, but no program is edited, so it works with writes disabled.
		 */
		public static final Hints SERVER_CONTROL = new Hints(false, false, true, false);

		public Hints {
			if (readOnly && editsPrograms) {
				throw new IllegalArgumentException("A read-only tool cannot edit programs.");
			}
		}

		/** Hints for a tool that edits programs exactly when it is not read-only. */
		public Hints(boolean readOnly, boolean destructive, boolean idempotent) {
			this(readOnly, destructive, idempotent, !readOnly);
		}
	}
}
