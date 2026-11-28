package banger.mcp.tools;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

import banger.mcp.ghidra.GhidraEnv;
import banger.mcp.server.Page;
import banger.mcp.server.Schema;
import banger.mcp.server.ServerInfo;
import banger.mcp.server.ToolArgs;
import banger.mcp.server.ToolDef;
import banger.mcp.server.ToolException;
import banger.mcp.server.ToolRegistry;
import banger.mcp.server.ToolResult;
import ghidra.framework.Application;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainFolder;
import ghidra.framework.model.Project;
import ghidra.program.model.listing.Program;

/** Milestone 0 tools: server health and the program inventory. */
public final class CoreTools {

	private CoreTools() {
	}

	public static void register(ToolRegistry registry, GhidraEnv env) {
		registry.register(new ToolDef("ping", "Ping",
			"Checks that the Ghidra MCP server is reachable. Returns the extension and Ghidra " +
				"versions and the active project name.",
			Schema.empty(), ToolDef.Hints.READ_ONLY, args -> ping(env)));

		registry.register(new ToolDef("list_programs", "List programs",
			"Lists the programs in the active Ghidra project, including ones that are not open. " +
				"Each entry has the project path (use it as the 'program' argument of other tools), " +
				"whether it is open, and its language and compiler. Paged.",
			Schema.object()
					.string("name_pattern", "Optional regular expression matched against the project path (case-insensitive).")
					.bool("open_only", "Only list programs that are open in a tool. Default false.")
					.integer("limit", "Maximum entries to return (default 100, max 1000).")
					.string("cursor", "next_cursor from a previous call, to get the next page.")
					.build(),
			ToolDef.Hints.READ_ONLY, args -> listPrograms(env, args)));
	}

	private static ToolResult ping(GhidraEnv env) {
		Project project = env.project();
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("server", ServerInfo.NAME);
		out.put("extension_version", ServerInfo.extensionVersion());
		out.put("ghidra_version", Application.getApplicationVersion());
		out.put("project", project == null ? null : project.getName());
		return ToolResult.json(out);
	}

	private static ToolResult listPrograms(GhidraEnv env, ToolArgs args) {
		Project project = env.project();
		if (project == null) {
			throw new ToolException("No Ghidra project is open. Open a project in Ghidra first.");
		}
		Pattern pattern = compile(args.string("name_pattern", null));
		boolean openOnly = args.bool("open_only", false);

		Set<String> openPaths = new HashSet<>();
		for (Program p : env.openPrograms()) {
			openPaths.add(p.getDomainFile().getPathname());
		}

		List<DomainFile> files = new ArrayList<>();
		collectPrograms(project.getProjectData().getRootFolder(), files);
		files.sort(Comparator.comparing(DomainFile::getPathname));

		List<Map<String, Object>> rows = new ArrayList<>();
		for (DomainFile df : files) {
			String path = df.getPathname();
			boolean isOpen = openPaths.contains(path);
			if ((openOnly && !isOpen) || (pattern != null && !pattern.matcher(path).find())) {
				continue;
			}
			Map<String, String> meta = df.getMetadata();
			Map<String, Object> row = new LinkedHashMap<>();
			row.put("path", path);
			row.put("name", df.getName());
			row.put("open", isOpen);
			row.put("language", meta.get("Language ID"));
			row.put("compiler", meta.get("Compiler ID"));
			row.put("format", meta.get("Executable Format"));
			rows.add(row);
		}
		return ToolResult.json(Page.of("programs", rows, args, Map.of("project", project.getName())));
	}

	private static void collectPrograms(DomainFolder folder, List<DomainFile> out) {
		for (DomainFile df : folder.getFiles()) {
			if (Program.class.isAssignableFrom(df.getDomainObjectClass())) {
				out.add(df);
			}
		}
		for (DomainFolder sub : folder.getFolders()) {
			collectPrograms(sub, out);
		}
	}

	private static Pattern compile(String regex) {
		if (regex == null || regex.isBlank()) {
			return null;
		}
		try {
			return Pattern.compile(regex, Pattern.CASE_INSENSITIVE);
		}
		catch (PatternSyntaxException e) {
			throw new ToolException("Invalid name_pattern regex: " + e.getDescription());
		}
	}
}
