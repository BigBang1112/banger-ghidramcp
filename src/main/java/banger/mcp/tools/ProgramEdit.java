package banger.mcp.tools;

import banger.mcp.ghidra.GhidraContext;
import banger.mcp.server.ToolArgs;
import banger.mcp.server.ToolDef;
import banger.mcp.server.ToolResult;
import ghidra.program.model.listing.Program;

/** An edit that can run directly on the program already selected for an annotation batch. */
record ProgramEdit(String name, ToolDef.Hints hints, Handler handler) {

	@FunctionalInterface
	interface Handler {
		ToolResult apply(GhidraContext ctx, Program program, ToolArgs args);
	}
}
