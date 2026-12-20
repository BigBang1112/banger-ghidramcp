package banger.mcp.ghidra;

import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;

import docking.DockingWindowManager;
import ghidra.app.services.GoToService;
import ghidra.app.services.ProgramManager;
import ghidra.framework.main.AppInfo;
import ghidra.framework.model.Project;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.util.Swing;

/** {@link GhidraEnv} for the Ghidra GUI: the active project and every running tool. */
public final class GuiGhidraEnv implements GhidraEnv {

	@Override
	public boolean hasUserInterface() {
		return true;
	}

	@Override
	public Project project() {
		return AppInfo.getActiveProject();
	}

	@Override
	public List<Program> openPrograms() {
		Map<Program, Boolean> seen = new IdentityHashMap<>();
		List<Program> result = new ArrayList<>();
		for (PluginTool tool : runningTools()) {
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
		// Prefer the focused window; fall back to where the user last clicked.
		DockingWindowManager dwm = DockingWindowManager.getActiveInstance();
		if (dwm != null && dwm.getTool() instanceof PluginTool tool) {
			ProgramManager pm = tool.getService(ProgramManager.class);
			if (pm != null && pm.getCurrentProgram() != null) {
				return pm.getCurrentProgram();
			}
		}
		UiContext c = UiContext.latest();
		return c == null ? null : c.program();
	}

	@Override
	public UiContext uiContext() {
		return UiContext.latest();
	}

	@Override
	public boolean goTo(Program program, Address address) {
		PluginTool tool = toolShowing(program);
		if (tool == null) {
			return false;
		}
		GoToService gts = tool.getService(GoToService.class);
		if (gts == null) {
			return false;
		}
		return Swing.runNow(() -> {
			ProgramManager pm = tool.getService(ProgramManager.class);
			if (pm != null && pm.getCurrentProgram() != program) {
				pm.setCurrentProgram(program);
			}
			boolean ok = gts.goTo(address, program);
			tool.toFront();
			return ok;
		});
	}

	/** The tool the user last used for {@code program}, else any tool that has it open. */
	private PluginTool toolShowing(Program program) {
		UiContext c = UiContext.latest();
		if (c != null && c.program() == program) {
			return c.tool();
		}
		for (PluginTool tool : runningTools()) {
			ProgramManager pm = tool.getService(ProgramManager.class);
			if (pm != null && List.of(pm.getAllOpenPrograms()).contains(program)) {
				return tool;
			}
		}
		return null;
	}

	private List<PluginTool> runningTools() {
		Project project = project();
		return project == null ? List.of() : List.of(project.getToolServices().getRunningTools());
	}
}
