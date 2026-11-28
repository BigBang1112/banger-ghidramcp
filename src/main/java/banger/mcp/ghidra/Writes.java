package banger.mcp.ghidra;

import banger.mcp.server.ToolException;
import ghidra.program.model.listing.Program;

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

	public static <T> T run(Program program, String label, Body<T> body) {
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
