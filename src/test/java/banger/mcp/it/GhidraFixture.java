package banger.mcp.it;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import com.google.gson.JsonElement;
import com.google.gson.JsonParser;

import banger.mcp.BangerMcp;
import banger.mcp.ghidra.FixedGhidraEnv;
import banger.mcp.ghidra.GhidraContext;
import banger.mcp.server.ToolDef;
import banger.mcp.server.ToolRegistry;
import banger.mcp.server.ToolResult;
import ghidra.GhidraApplicationLayout;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.script.GhidraScriptUtil;
import ghidra.base.project.GhidraProject;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.program.model.listing.Program;
import ghidra.program.util.GhidraProgramUtilities;
import ghidra.util.task.TaskMonitor;

/**
 * A real headless Ghidra with the MSVC fixture imported and analyzed (PDB applied), shared by
 * all integration tests in the JVM. Starting it costs ~20-40 s, so it is created once.
 */
final class GhidraFixture {

	private static GhidraFixture instance;
	private static Throwable failure;

	final GhidraProject project;
	final Program program;
	final GhidraContext context;
	final ToolRegistry registry;

	static boolean fixtureAvailable() {
		return fixtureExe().isFile() && new File(fixtureExe().getParentFile(), "fixture.pdb").isFile();
	}

	static File fixtureExe() {
		return new File(System.getProperty("fixture.dir", "test-fixtures/symbols"), "fixture.exe");
	}

	static synchronized GhidraFixture get() throws Exception {
		if (failure != null) {
			throw new IllegalStateException("Ghidra fixture failed to start earlier", failure);
		}
		if (instance == null) {
			try {
				instance = new GhidraFixture();
			}
			catch (Throwable t) {
				failure = t;
				throw t;
			}
		}
		return instance;
	}

	@SuppressWarnings("removal") // importProgram(File): ProgramLoader is the replacement, more ceremony for a test
	private GhidraFixture() throws Exception {
		Path work = Files.createDirectories(Path.of("build", "it-ghidra"));
		// Keep Ghidra's user settings out of the developer's real profile.
		System.setProperty("application.settingsdir", work.resolve("settings").toAbsolutePath().toString());
		if (!Application.isInitialized()) {
			HeadlessGhidraApplicationConfiguration config = new HeadlessGhidraApplicationConfiguration();
			config.setInitializeLogging(false);
			Application.initializeApplication(
				new GhidraApplicationLayout(new File(System.getProperty("ghidra.install.dir"))), config);
		}

		Path projectDir = Files.createDirectories(work.resolve("projects"));
		project = GhidraProject.createProject(projectDir.toAbsolutePath().toString(),
			"it_" + ProcessHandle.current().pid(), true);
		// Analyzers that run scripts need the OSGi bundle host, as in analyzeHeadless.
		GhidraScriptUtil.acquireBundleHostReference();
		Program p = project.importProgram(fixtureExe());
		int tx = p.startTransaction("Analysis");
		try {
			AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(p);
			mgr.initializeOptions();
			mgr.reAnalyzeAll(null);
			mgr.startAnalysis(TaskMonitor.DUMMY);
			GhidraProgramUtilities.markProgramAnalyzed(p);
		}
		finally {
			p.endTransaction(tx, true);
		}
		project.saveAs(p, "/", "fixture.exe", true);
		program = p;
		context = new GhidraContext(new FixedGhidraEnv(project.getProject(), List.of(p)));
		registry = BangerMcp.tools(context);
	}

	/** Calls a tool; fails the test on an error result. */
	String call(String tool, Map<String, Object> args) {
		ToolResult r = callRaw(tool, args);
		if (r.isError()) {
			throw new AssertionError(tool + " failed: " + r.text());
		}
		return r.text();
	}

	ToolResult callRaw(String tool, Map<String, Object> args) {
		ToolDef def = registry.find(tool);
		if (def == null) {
			throw new AssertionError("No tool " + tool);
		}
		return registry.invoke(def, args);
	}

	JsonElement json(String tool, Map<String, Object> args) {
		return JsonParser.parseString(call(tool, args));
	}
}
