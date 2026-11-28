package banger.mcp.ghidra;

import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.listing.Program;
import ghidra.program.util.ProgramLocation;
import ghidra.program.util.ProgramSelection;

/**
 * What the user last looked at in a Ghidra tool: the program, cursor location (from the
 * listing or the decompiler) and selection.
 */
public record UiContext(PluginTool tool, Program program, ProgramLocation location,
		ProgramSelection selection, long timestampMillis) {

	private static volatile UiContext latest;

	/** Called by the plugin on every location/selection/program change in its tool. */
	public static void publish(UiContext c) {
		latest = c;
	}

	/** Clears the context if it belongs to {@code tool} (tool closing or program closed). */
	public static void clear(PluginTool tool) {
		UiContext c = latest;
		if (c != null && c.tool() == tool) {
			latest = null;
		}
	}

	/** The most recent context, or null if none or its program was closed. */
	public static UiContext latest() {
		UiContext c = latest;
		return c == null || c.program() == null || c.program().isClosed() ? null : c;
	}
}
