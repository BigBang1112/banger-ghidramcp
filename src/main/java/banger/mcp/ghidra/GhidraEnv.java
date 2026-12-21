package banger.mcp.ghidra;

import java.util.List;

import ghidra.framework.model.Project;
import ghidra.program.model.address.Address;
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

	/** Whether GUI navigation can become available when a program is open in CodeBrowser. */
	default boolean hasUserInterface() {
		return false;
	}

	/** The program the user is looking at, or null if unknown. */
	default Program activeProgram() {
		return null;
	}

	/** Where the user is in the UI, or null (always null headless). */
	default UiContext uiContext() {
		return null;
	}

	/**
	 * Moves a tool showing {@code program} to {@code address}.
	 *
	 * @return false if no tool can navigate (e.g. headless)
	 */
	default boolean goTo(Program program, Address address) {
		return false;
	}

	/**
	 * Asks a headless server to stop. Returns false where that is not supported (in the GUI
	 * the server's life follows the plugin).
	 */
	default boolean requestShutdown() {
		return false;
	}
}
