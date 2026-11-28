package banger.mcp.ghidra;

import java.util.List;

import ghidra.framework.model.Project;
import ghidra.program.model.listing.Program;

/**
 * What the tools can see of the running Ghidra: the project and the programs open in it.
 * The GUI and headless modes each provide their own implementation.
 */
public interface GhidraEnv {

	/** The active project, or null if none is open. */
	Project project();

	/** Programs currently open in any tool, without duplicates. */
	List<Program> openPrograms();

	/** The program the user is looking at, or null if unknown. */
	default Program activeProgram() {
		return null;
	}
}
