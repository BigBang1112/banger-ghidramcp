package banger.mcp.ghidra;

import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;

import docking.DockingWindowManager;
import ghidra.app.services.ProgramManager;
import ghidra.framework.main.AppInfo;
import ghidra.framework.model.Project;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.listing.Program;

/** {@link GhidraEnv} for the Ghidra GUI: the active project and every running tool. */
public final class GuiGhidraEnv implements GhidraEnv {

	@Override
	public Project project() {
		return AppInfo.getActiveProject();
	}

	@Override
	public List<Program> openPrograms() {
		Project project = project();
		if (project == null) {
			return List.of();
		}
		Map<Program, Boolean> seen = new IdentityHashMap<>();
		List<Program> result = new ArrayList<>();
		for (PluginTool tool : project.getToolServices().getRunningTools()) {
			ProgramManager pm = tool.getService(ProgramManager.class);
			if (pm == null) {
				continue;
			}
			for (Program p : pm.getAllOpenPrograms()) {
				if (seen.put(p, Boolean.TRUE) == null) {
					result.add(p);
				}
			}
		}
		return result;
	}

	@Override
	public Program activeProgram() {
		DockingWindowManager dwm = DockingWindowManager.getActiveInstance();
		if (dwm == null || !(dwm.getTool() instanceof PluginTool tool)) {
			return null;
		}
		ProgramManager pm = tool.getService(ProgramManager.class);
		return pm == null ? null : pm.getCurrentProgram();
	}
}
