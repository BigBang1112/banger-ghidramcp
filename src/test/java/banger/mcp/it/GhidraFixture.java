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
import banger.mcp.server.ToolPolicy;
import banger.mcp.server.ToolRegistry;
import banger.mcp.server.ToolResult;
import ghidra.GhidraApplicationLayout;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.script.GhidraScriptUtil;
import ghidra.base.project.GhidraProject;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.framework.model.DomainFile;
import ghidra.program.model.listing.Program;
import ghidra.program.util.GhidraProgramUtilities;
import ghidra.util.task.TaskMonitor;

/**
 * A real headless Ghidra with the MSVC fixture imported and analyzed (PDB applied), shared by
 * all integration tests in the JVM. Starting it costs ~10-20 s, so it is created once.
 * {@link #read()} is for tests that only read; {@link #writable()} is a separate copy of the
 * program for tests that edit it.
 */
final class GhidraFixture {

	/** A program plus the tool registry serving it. */
	static final class Session {
		final Program program;
		final GhidraContext context;
		final ToolRegistry registry;
		final MutablePolicy policy = new MutablePolicy();

		Session(GhidraProject project, Program... programs) {
			this.program = programs[0];
			this.context = new GhidraContext(new FixedGhidraEnv(project.getProject(), List.of(programs)));
			context.policy(policy);
			this.registry = BangerMcp.tools(context);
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

	/** Policy the tests can flip; defaults match a fresh install. */
	static final class MutablePolicy implements ToolPolicy {
		volatile boolean writes = true;
		volatile boolean destructive = false;

		@Override
		public boolean allowWrites() {
			return writes;
		}

		@Override
		public boolean allowDestructive() {
			return destructive;
		}
	}

	private static GhidraFixture instance;
	private static Throwable failure;

	private final GhidraProject project;
	private final Session read;
	private Session writable;
	private final java.util.Map<String, Session> pairs = new java.util.HashMap<>();

	static boolean fixtureAvailable() {
		File dir = fixtureExe().getParentFile();
		return fixtureExe().isFile() && new File(dir, "fixture.pdb").isFile() &&
			new File(dir, "fixture_v2.exe").isFile() && new File(dir, "fixture_v2.pdb").isFile();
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
		read = new Session(project, importAnalyzed(fixtureExe(), "fixture.exe"));
	}

	Session read() {
		return read;
	}

	synchronized Session writable() throws Exception {
		if (writable == null) {
			writable = new Session(project, importAnalyzed(fixtureExe(), "fixture_rw.exe"));
		}
		return writable;
	}

	/** v1 ("/vt_v1.exe") and v2 ("/vt_v2.exe") of the fixture, for version tracking. */
	Session versionPair() throws Exception {
		return pair("vt");
	}

	/** A separate v1/v2 pair ("/<prefix>_v1.exe", "/<prefix>_v2.exe") so tests do not share edits. */
	synchronized Session pair(String prefix) throws Exception {
		Session s = pairs.get(prefix);
		if (s == null) {
			File v2 = new File(fixtureExe().getParentFile(), "fixture_v2.exe");
			s = new Session(project, importAnalyzed(fixtureExe(), prefix + "_v1.exe"),
				importAnalyzed(v2, prefix + "_v2.exe"));
			pairs.put(prefix, s);
		}
		return s;
	}

	@SuppressWarnings("removal") // importProgram(File): ProgramLoader is the replacement, more ceremony for a test
	private Program importAnalyzed(File file, String name) throws Exception {
		Program p = project.importProgram(file);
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
		project.saveAs(p, "/", name, true);
		// GhidraProject keeps a transaction open on programs it manages, which would swallow
		// every MCP transaction (no undo steps, no rollback, no save). Release it and reopen
		// the saved file the way the server opens project files.
		DomainFile df = p.getDomainFile();
		project.close(p);
		return (Program) df.getDomainObject(this, false, false, TaskMonitor.DUMMY);
	}

	// Shortcuts to the read-only session, used by ReadToolsIT and ToolDumpIT.

	String call(String tool, Map<String, Object> args) {
		return read.call(tool, args);
	}

	ToolResult callRaw(String tool, Map<String, Object> args) {
		return read.callRaw(tool, args);
	}

	JsonElement json(String tool, Map<String, Object> args) {
		return read.json(tool, args);
	}
}
