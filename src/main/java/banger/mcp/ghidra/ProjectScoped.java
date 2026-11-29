package banger.mcp.ghidra;

import ghidra.framework.model.Project;

/**
 * A cache of objects opened from one Ghidra project. In the GUI the server outlives a project
 * switch, so such a cache must not serve the previous project's objects to the next one.
 *
 * <p>Implementations check the active project themselves on every lookup and release what
 * they hold when it changed, so they are correct without this callback. The callback only
 * releases earlier: a closing project is disposed once nothing holds its files open.
 */
public interface ProjectScoped {

	/** Releases everything opened from {@code project}, which has just closed. */
	void projectClosed(Project project);
}
