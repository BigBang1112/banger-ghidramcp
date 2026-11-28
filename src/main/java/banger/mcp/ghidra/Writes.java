package banger.mcp.ghidra;

import banger.mcp.server.ToolException;
import ghidra.framework.model.DomainObject;

/**
 * Runs program modifications in a Ghidra transaction named {@code "MCP: <label>"}, so each MCP
 * edit is one undo step the user can see and revert. A failure rolls the transaction back.
 *
 * <p>Ghidra's {@code withTransaction(callback)} commits even when the callback throws; this
 * does not.
 */
public final class Writes {

	public static final String TX_PREFIX = "MCP: ";

	@FunctionalInterface
	public interface Body<T> {
		T run() throws Exception;
	}

	private Writes() {
	}

	/**
	 * True if an undo step was made by MCP. Domain objects with synchronized undo (a version
	 * tracking session and its destination program) report one line per object, each
	 * prefixed with the object's name: {@code "it_session: MCP: apply markup ..."}.
	 */
	public static boolean isMcpUndoName(String undoName) {
		if (undoName == null || undoName.isBlank()) {
			return false;
		}
		for (String line : undoName.split("\n")) {
			String l = line.trim();
			if (l.isEmpty()) {
				continue;
			}
			if (!l.startsWith(TX_PREFIX) &&
				!l.matches("^[^:]+: " + java.util.regex.Pattern.quote(TX_PREFIX) + ".*")) {
				return false;
			}
		}
		return true;
	}

	public static <T> T run(DomainObject program, String label, Body<T> body) {
		int tx = program.startTransaction(TX_PREFIX + label);
		boolean ok = false;
		try {
			T result = body.run();
			ok = true;
			return result;
		}
		catch (ToolException e) {
			throw e;
		}
		catch (RuntimeException e) {
			throw new ToolException(label + " failed: " + message(e), e);
		}
		catch (Exception e) {
			throw new ToolException(label + " failed: " + message(e), e);
		}
		finally {
			program.endTransaction(tx, ok);
		}
	}

	private static String message(Throwable e) {
		String m = e.getMessage();
		return m == null || m.isBlank() ? e.getClass().getSimpleName() : m;
	}
}
