package banger.mcp.tools;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReentrantLock;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import banger.mcp.ghidra.GhidraContext;
import banger.mcp.ghidra.Jobs;
import banger.mcp.ghidra.Targets;
import banger.mcp.ghidra.UiContext;
import banger.mcp.ghidra.Writes;
import banger.mcp.server.Schema;
import banger.mcp.server.ToolArgs;
import banger.mcp.server.ToolDef;
import banger.mcp.server.ToolException;
import banger.mcp.server.ToolRegistry;
import banger.mcp.server.ToolResult;
import generic.jar.ResourceFile;
import ghidra.app.plugin.core.osgi.BundleHost;
import ghidra.app.plugin.core.osgi.GhidraSourceBundle;
import ghidra.app.script.GhidraScript;
import ghidra.app.script.GhidraScriptProvider;
import ghidra.app.script.GhidraScriptUtil;
import ghidra.app.script.GhidraState;
import ghidra.app.script.JavaScriptProvider;
import ghidra.app.script.ScriptControls;
import ghidra.app.script.UnsupportedScriptProvider;
import ghidra.framework.Application;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.listing.Program;
import ghidra.program.util.ProgramLocation;
import ghidra.program.util.ProgramSelection;
import ghidra.util.task.TaskMonitor;

/**
 * run_script: runs a Ghidra script, either Java source sent by the client or a script from
 * Ghidra's script directories. It covers whatever the dedicated tools do not. Scripts run as a
 * job, and their program changes are one "MCP: run_script ..." undo step that rolls back when
 * the script fails. Allowed only when the "Allow Script Execution" setting is on.
 */
public final class ScriptTools {

	/** Output kept for the result; the rest is counted but dropped. */
	static final int MAX_OUTPUT_CHARS = 100_000;
	/** Last part of the output that job_status shows while the script runs. */
	private static final int TAIL_CHARS = 2_000;

	private static final Pattern PUBLIC_CLASS =
		Pattern.compile("\\bpublic\\s+(?:final\\s+|abstract\\s+)*class\\s+([A-Za-z_$][\\w$]*)");
	private static final Pattern EXTENDS_SCRIPT =
		Pattern.compile(
			"\\bclass\\s+[A-Za-z_$][\\w$]*\\s+extends\\s+(?:[\\w.]+\\.)?GhidraScript\\b");
	private static final Pattern IMPORT_LINE =
		Pattern.compile("^\\s*import\\s+(static\\s+)?[\\w.]+(\\.\\*)?\\s*;\\s*$");

	/** Imports of a wrapped snippet: the types most scripts use, without name clashes. */
	private static final List<String> SNIPPET_IMPORTS = List.of("java.util.*",
		"ghidra.app.script.GhidraScript", "ghidra.program.model.address.*",
		"ghidra.program.model.data.*", "ghidra.program.model.listing.*",
		"ghidra.program.model.mem.*", "ghidra.program.model.symbol.*");

	private ScriptTools() {
	}

	public static void register(ToolRegistry registry, GhidraContext ctx) {
		registry.register(new ToolDef("run_script", "Run Ghidra script",
			"Runs a Ghidra script against a program, for anything the other tools do not cover " +
				"(bulk edits, custom searches, analyses, exports). Pass Java in 'source': either " +
				"statements for the body of GhidraScript.run(), or a whole file with a public " +
				"class extending GhidraScript. The body form already imports java.util.* and " +
				"ghidra.program.model.{address,data,listing,mem,symbol}.*; put more imports on " +
				"its first lines. The full FlatProgramAPI is available (currentProgram, " +
				"currentAddress, monitor, getFunctionAt, createLabel, ...), and println output is " +
				"returned. Or pass 'script' to run a script from Ghidra's script directories by " +
				"name, e.g. 'HelloWorldScript.java'. ask* calls take their answers from 'args' in " +
				"order; never let a script ask more, or Ghidra shows a dialog and the job waits " +
				"for the user. Runs as a job: if it is still running, poll job_status. Program " +
				"changes are one undo step ('MCP: run_script ...'), rolled back if the script " +
				"throws; dry_run rolls them back anyway. Changes outside the program (files, " +
				"other programs) are not undone. Needs 'Allow Script Execution' in BangerMCP " +
				"settings, which is off by default.",
			Schema.object()
					.program()
					.string("source",
						"Java source: statements for the body of run(), or a whole .java file " +
							"with a public class extending GhidraScript. Give this or 'script'.")
					.string("script",
						"Name of a script in Ghidra's script directories, e.g. " +
							"'HelloWorldScript.java' (.java assumed without an extension). " +
							"Give this or 'source'.")
					.array("args", "Script arguments: getScriptArgs(), and the answers to " +
						"ask* calls, in order.", Map.of("type", "string"))
					.string("target",
						"Sets currentAddress/currentLocation: a symbol name or an address like " +
							"'0x140001000'. Default: where the user is in Ghidra, if they are " +
							"looking at this program, else none.")
					.bool("dry_run",
						"Roll back the script's changes to the program after it runs, to see " +
							"what it would do. Default false.")
					.integer("wait_seconds", Jobs.WAIT_DOC)
					.build(),
			ToolDef.Hints.SCRIPT, args -> runScript(ctx, args)));
	}

	private static ToolResult runScript(GhidraContext ctx, ToolArgs args) throws Exception {
		String source = args.string("source", null);
		String scriptName = args.string("script", null);
		boolean hasSource = source != null && !source.isBlank();
		boolean hasName = scriptName != null && !scriptName.isBlank();
		if (hasSource == hasName) {
			throw new ToolException("Give exactly one of 'source' (Java code to run) and " +
				"'script' (the name of a script in Ghidra's script directories).");
		}
		Program program = ctx.program(args);
		List<String> scriptArgs = args.strings("args");
		boolean dryRun = args.bool("dry_run", false);

		UiContext ui = ctx.env().uiContext();
		boolean userHere = ui != null && ui.program() == program;
		ProgramLocation location;
		ProgramSelection selection = null;
		if (args.has("target")) {
			location = new ProgramLocation(program,
				Targets.resolveAddress(program, args.requireString("target")));
		}
		else {
			location = userHere ? ui.location() : null;
			selection = userHere ? ui.selection() : null;
		}
		PluginTool tool = userHere ? ui.tool() : null;
		GhidraState state = new GhidraState(tool, ctx.env().project(), program, location,
			selection, null);

		ScriptHost host = ctx.service(ScriptHost.class, ScriptHost::new);
		Script prepared = hasSource ? Script.fromSource(source, host.nextClassName())
				: Script.named(scriptName.trim());
		Jobs.Job job = ctx.jobs()
				.submit("run_script: " + prepared.displayName(),
					monitor -> host.run(prepared, program, state, scriptArgs, dryRun, monitor));
		int wait = Jobs.waitSeconds(args.integer("wait_seconds", Jobs.DEFAULT_WAIT_SECONDS));
		return ToolResult.json(ctx.jobs().await(job.id(), wait).describe());
	}

	/**
	 * What to run: inline source (written to the scratch bundle) or a script file that already
	 * is in one of Ghidra's script directories.
	 *
	 * @param fileName      the .java file name for inline source, else null
	 * @param code          the source to write, else null
	 * @param name          the script name to look up, else null
	 * @param snippetOffset lines the wrapper adds before a snippet's first line, or -1
	 */
	record Script(String fileName, String code, String name, int snippetOffset) {

		String displayName() {
			return name != null ? name : fileName;
		}

		static Script named(String name) {
			String n = name.contains(".") ? name : name + ".java";
			return new Script(null, null, n, -1);
		}

		/** A whole file is used as is; statements are wrapped into a run() method. */
		static Script fromSource(String source, String generatedClass) {
			if (EXTENDS_SCRIPT.matcher(source).find()) {
				Matcher m = PUBLIC_CLASS.matcher(source);
				if (!m.find()) {
					throw new ToolException("The source declares a GhidraScript class but no " +
						"public one. Make the script class 'public class Name extends " +
						"GhidraScript', or send only the statements of run().");
				}
				return new Script(m.group(1) + ".java", source, null, -1);
			}
			List<String> imports = new ArrayList<>();
			List<String> body = new ArrayList<>();
			boolean header = true;
			for (String line : source.split("\\R", -1)) {
				if (header && (line.isBlank() || IMPORT_LINE.matcher(line).matches())) {
					if (!line.isBlank()) {
						imports.add(line.trim());
					}
					continue;
				}
				header = false;
				body.add(line);
			}
			StringBuilder sb = new StringBuilder();
			for (String i : SNIPPET_IMPORTS) {
				sb.append("import ").append(i).append(";\n");
			}
			for (String i : imports) {
				sb.append(i).append('\n');
			}
			sb.append("\npublic class ")
					.append(generatedClass)
					.append(" extends GhidraScript {\n")
					.append("\t@Override\n")
					.append("\tprotected void run() throws Exception {\n");
			int offset = (int) sb.chars().filter(c -> c == '\n').count();
			for (String line : body) {
				sb.append(line).append('\n');
			}
			sb.append("\t}\n}\n");
			return new Script(generatedClass + ".java", sb.toString(), null, offset);
		}
	}

	/**
	 * Runs scripts for one server. Holds a reference to Ghidra's OSGi bundle host, which
	 * compiles Java scripts, for as long as the server runs: without one (no CodeBrowser open)
	 * there is no host, and Ghidra would stop the shared host when the last CodeBrowser closes.
	 * Inline source goes into a scratch directory that is a script bundle only while a script
	 * from it runs, so it never shows up in the user's Bundle Manager or saved tool state.
	 */
	static final class ScriptHost implements AutoCloseable {

		/** One script at a time: they share the scratch bundle. */
		private final ReentrantLock lock = new ReentrantLock();
		private final AtomicInteger counter = new AtomicInteger();
		private final BundleHost bundleHost;
		private final Path scratch;

		ScriptHost() {
			bundleHost = GhidraScriptUtil.acquireBundleHostReference();
			// Fixed per user, so its compiled classes reuse one directory rather than a new
			// one per Ghidra session.
			scratch = Application.getUserTempDirectory().toPath().resolve("banger-mcp-scripts");
		}

		String nextClassName() {
			return "McpScript" + counter.incrementAndGet();
		}

		Object run(Script s, Program program, GhidraState state, List<String> scriptArgs,
				boolean dryRun, TaskMonitor monitor) throws Exception {
			Output out = new Output(monitor);
			PrintWriter writer = new PrintWriter(out, true);
			monitor.setMessage("waiting for another script to finish");
			lock.lockInterruptibly();
			GhidraSourceBundle scratchBundle = null;
			String scriptClass = null;
			try {
				monitor.setMessage("compiling " + s.displayName());
				ResourceFile file;
				GhidraScriptProvider provider;
				if (s.code() != null) {
					Files.createDirectories(scratch);
					clearScratch();
					Path p = scratch.resolve(s.fileName());
					Files.writeString(p, s.code(), StandardCharsets.UTF_8);
					file = new ResourceFile(p.toFile());
					scratchBundle = (GhidraSourceBundle) bundleHost
							.add(new ResourceFile(scratch.toFile()), true, false);
					scratchBundle.clean(); // never run classes left from an earlier run
					provider = new JavaScriptProvider();
				}
				else {
					file = GhidraScriptUtil.findScriptByName(s.name());
					if (file == null) {
						throw new ToolException("No script named '" + s.name() + "' in " +
							"Ghidra's script directories (" + scriptDirs() + "). Send the code " +
							"in 'source' instead.");
					}
					provider = providerFor(file);
				}
				GhidraScript script;
				try {
					script = provider.getScriptInstance(file, writer);
				}
				catch (Exception e) {
					throw failure("could not be compiled or loaded", s, e, out, null);
				}
				scriptClass = script.getClass().getName();
				script.setScriptArgs(scriptArgs.toArray(String[]::new));

				monitor.setMessage("running " + s.displayName());
				ScriptControls controls = new ScriptControls(writer, writer, monitor);
				long[] mods = new long[2];
				try {
					Writes.run(program, "run_script " + s.displayName(), !dryRun, () -> {
						mods[0] = program.getModificationNumber();
						script.execute(state, controls);
						mods[1] = program.getModificationNumber();
						return null;
					});
				}
				catch (ToolException e) {
					if (e.getCause() == null) {
						throw e; // from Writes itself, e.g. the program is busy: nothing ran
					}
					throw failure("failed, and its changes to " + program.getName() +
						" were rolled back", s, e.getCause(), out, scriptClass);
				}
				writer.flush();
				Map<String, Object> r = new LinkedHashMap<>();
				r.put("script", s.displayName());
				r.put("program", program.getDomainFile().getPathname());
				boolean changed = mods[1] != mods[0];
				r.put("modified", changed && !dryRun);
				if (dryRun) {
					r.put("dry_run", true);
					r.put("would_modify", changed);
				}
				else if (changed) {
					r.put("undo", "One undo step, 'MCP: run_script " + s.displayName() +
						"'; the undo tool reverts it.");
				}
				r.put("output", out.text());
				if (out.truncated()) {
					r.put("output_truncated", "Kept the first " + MAX_OUTPUT_CHARS + " of " +
						out.total() + " characters.");
				}
				return r;
			}
			finally {
				if (scratchBundle != null) {
					dropScratchBundle(scratchBundle);
				}
				lock.unlock();
			}
		}

		/**
		 * The provider for a script file. Java gets a fresh provider: Ghidra caches its
		 * providers, and a cached Java provider keeps the bundle host it was created with even
		 * after Ghidra replaced it (all CodeBrowsers closed, then one opened again).
		 */
		private static GhidraScriptProvider providerFor(ResourceFile file) {
			if (file.getName().toLowerCase(Locale.ROOT).endsWith(".java")) {
				return new JavaScriptProvider();
			}
			GhidraScriptProvider p = GhidraScriptUtil.getProvider(file);
			if (p == null || p instanceof UnsupportedScriptProvider) {
				throw new ToolException("Ghidra cannot run '" + file.getName() + "' here: no " +
					"script provider for it is available (Python needs Ghidra started with " +
					"PyGhidra). Java scripts always work.");
			}
			return p;
		}

		private static String scriptDirs() {
			List<String> dirs = GhidraScriptUtil.getEnabledScriptSourceDirectories()
					.stream()
					.map(ResourceFile::getAbsolutePath)
					.toList();
			return dirs.size() <= 6 ? String.join(", ", dirs)
					: String.join(", ", dirs.subList(0, 6)) + " and " + (dirs.size() - 6) +
						" more";
		}

		/** Sources left by a run that did not finish cleanly would be compiled again. */
		private void clearScratch() throws IOException {
			try (DirectoryStream<Path> files = Files.newDirectoryStream(scratch, "*.java")) {
				for (Path f : files) {
					Files.deleteIfExists(f);
				}
			}
		}

		private void dropScratchBundle(GhidraSourceBundle bundle) {
			try {
				clearScratch();
			}
			catch (IOException e) {
				// The next run clears it again before writing its own file.
			}
			bundle.clean(); // unloads the classes
			bundleHost.remove(bundle);
		}

		@Override
		public void close() {
			GhidraScriptUtil.releaseBundleHostReference();
		}
	}

	/**
	 * The error for a failed script: what happened, the frames of the script itself, and the
	 * output so far (which includes compiler errors).
	 */
	private static ToolException failure(String what, Script s, Throwable e, Output out,
			String scriptClass) {
		StringBuilder sb = new StringBuilder();
		sb.append("Script ").append(s.displayName()).append(' ').append(what).append(": ");
		Throwable root = e;
		while (root.getCause() != null && root.getCause() != root &&
			(root instanceof ToolException || root.getMessage() == null)) {
			root = root.getCause();
		}
		sb.append(root.getClass().getName());
		if (root.getMessage() != null) {
			sb.append(": ").append(root.getMessage());
		}
		if (scriptClass != null) {
			for (StackTraceElement f : root.getStackTrace()) {
				String c = f.getClassName();
				if (c.equals(scriptClass) || c.startsWith(scriptClass + "$")) {
					sb.append("\n\tat ").append(f);
				}
			}
		}
		if (s.snippetOffset() >= 0) {
			sb.append("\nLine numbers are in the generated ")
					.append(s.fileName())
					.append(", where the snippet starts at line ")
					.append(s.snippetOffset() + 1)
					.append('.');
		}
		String text = out.text();
		if (!text.isBlank()) {
			sb.append("\nOutput:\n").append(text);
		}
		return new ToolException(sb.toString(), e);
	}

	/**
	 * Collects the script's output up to {@link #MAX_OUTPUT_CHARS}, and publishes its tail to
	 * job_status while the script runs.
	 */
	static final class Output extends Writer {
		private final StringBuilder kept = new StringBuilder();
		private final StringWriter tail = new StringWriter();
		private final TaskMonitor monitor;
		private long total;

		Output(TaskMonitor monitor) {
			this.monitor = monitor;
		}

		@Override
		public synchronized void write(char[] buf, int off, int len) {
			total += len;
			int room = MAX_OUTPUT_CHARS - kept.length();
			if (room > 0) {
				kept.append(buf, off, Math.min(room, len));
			}
			tail.write(buf, off, len);
			StringBuffer t = tail.getBuffer();
			if (t.length() > 2 * TAIL_CHARS) {
				t.delete(0, t.length() - TAIL_CHARS);
			}
		}

		@Override
		public synchronized void flush() {
			StringBuffer t = tail.getBuffer();
			String shown = t.length() > TAIL_CHARS ? t.substring(t.length() - TAIL_CHARS)
					: t.toString();
			Jobs.detail(monitor, "output_tail", shown);
		}

		@Override
		public void close() {
			flush();
		}

		synchronized String text() {
			return kept.toString();
		}

		synchronized boolean truncated() {
			return total > kept.length();
		}

		synchronized long total() {
			return total;
		}
	}
}
