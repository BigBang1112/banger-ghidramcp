package banger.mcp;

import java.util.Set;

import banger.mcp.ghidra.GhidraContext;
import banger.mcp.ghidra.GhidraEnv;
import banger.mcp.server.McpServerHost;
import banger.mcp.server.ServerInfo;
import banger.mcp.server.ToolPolicy;
import banger.mcp.server.ToolRegistry;
import banger.mcp.tools.ContextTools;
import banger.mcp.tools.CoreTools;
import banger.mcp.tools.DataTools;
import banger.mcp.tools.FunctionTools;
import banger.mcp.tools.JobTools;
import banger.mcp.tools.ListingTools;
import banger.mcp.tools.MemoryTools;
import banger.mcp.tools.RepairTools;
import banger.mcp.tools.ScriptTools;
import banger.mcp.tools.SymbolTools;
import banger.mcp.tools.VtPipelineTools;
import banger.mcp.tools.VtTools;
import banger.mcp.tools.WriteTools;
import ghidra.framework.model.Project;

/** Assembles the server: every tool group, wired to a {@link GhidraEnv}. */
public final class BangerMcp {

	public static final int DEFAULT_PORT = 8790;

	static final String INSTRUCTIONS = """
		Use this server for any decompiling, decompilation, disassembly or reverse \
		engineering of compiled code: executables, DLLs, shared libraries, firmware (PE .exe \
		and .dll, ELF .so, Mach-O), and questions like "what does this function do" about a \
		binary. It runs inside Ghidra on the user's open project, so no file path, upload or \
		setup is needed: the binaries are already loaded and analyzed. Prefer it over \
		reading raw bytes or running command-line disassemblers.
		It is strongest on binaries with symbols (PDB/DWARF) and on version tracking between \
		builds.
		Workflow: list_programs -> symbol_coverage (how much to trust names) -> search_symbols / \
		list_functions -> get_function / decompile / xrefs. current_location tells you what \
		the user is looking at. read_memory and search_memory work on raw bytes (tables, \
		constants, undefined strings); get_vtable lists a C++ class's virtual functions.
		Every tool that takes 'target' accepts a symbol name (plain, ns::qualified, or mangled) \
		or an address like 0x140001000. 'program' is a project path from list_programs and \
		defaults to the active program. Pass project_id as expected_project to guard follow-up \
		calls against a project switch. Lists are paged: pass next_cursor back as 'cursor'.
		Edits (rename, set_comment, set_signature, set_variable, set_data_type, define_types, \
		create_function, delete_function, set_bookmark, delete_bookmark) are each one undo step labelled 'MCP: ...'; use batch_annotate for many related edits \
		and undo to revert your own last edit. Pass source=imported when repairing what \
		symbols or a port brought in. After porting symbols, demangle fixes functions still \
		named by mangled names and resolve_type_conflicts merges '.conflict' type copies. \
		Programs not open in a Ghidra window need \
		save_program to keep changes. For anything the tools do not cover, run_script runs \
		Java against a program if the user has allowed scripts.
		Long operations (vt_run_pipeline, vt_run_correlator, reports) run as jobs and can take \
		many minutes on large binaries. Poll job_status with wait_seconds; a job whose \
		message stays the same is still working while seconds_since_activity stays low. While \
		a job runs, the programs and session it writes to refuse other edits with an error \
		naming the job: wait for it or job_cancel it, then retry. ping lists running jobs. \
		The server's tools are the only way to inspect it; there is no need to look at the \
		Ghidra process, its threads or its files.""";

	private static final Set<String> CORE_TOOLS = Set.of("list_programs", "program_info",
		"search_symbols", "list_functions", "get_function", "decompile", "disassemble", "xrefs",
		"batch_annotate", "undo", "save_program");
	private static final Set<String> GUI_TOOLS = Set.of("current_location", "goto");
	private static final String CORE_INSTRUCTIONS = """
		Use this connector to reverse engineer binaries in the open Ghidra project. It runs \
		inside Ghidra, so no file path or upload is needed. Inspect functions, decompile, \
		disassemble, follow cross-references, and annotate programs.
		Start with list_programs to get a program path and its project_id. Use them as 'program' \
		and 'expected_project' on follow-up calls. Targets accept an address or symbol name. \
		For paged results, pass next_cursor unchanged as 'cursor'. Use batch_annotate for edits, \
		undo to undo an MCP edit, and save_program to keep changes.""";
	private static final String VT_INSTRUCTIONS = """
		For Version Tracking, use vt_preflight to check the source and destination, and \
		vt_run_pipeline to correlate them. Monitor long operations with job_status and use \
		job_cancel if needed.""";

	private BangerMcp() {
	}

	/** A running server and the Ghidra resources it holds. */
	public static final class Server {
		private final McpServerHost host;
		private final GhidraContext context;

		Server(McpServerHost host, GhidraContext context) {
			this.host = host;
			this.context = context;
		}

		public McpServerHost host() {
			return host;
		}

		public ToolRegistry registry() {
			return host.registry();
		}

		public void start() throws Exception {
			try {
				host.start();
			}
			catch (Exception e) {
				context.close();
				throw e;
			}
		}

		public void stop() {
			host.stop();
			context.close();
		}

		/** Releases what this server opened from {@code project}, which has just closed. */
		public void projectClosed(Project project) {
			context.projectClosed(project);
		}
	}

	public static ToolRegistry tools(GhidraContext ctx) {
		return tools(ctx, ToolProfile.DEFAULT);
	}

	/** Assembles the catalog for the selected profile and environment. */
	public static ToolRegistry tools(GhidraContext ctx, ToolProfile profile) {
		boolean full = profile == ToolProfile.FULL;
		boolean gui = ctx.env().hasUserInterface();
		boolean versionTracking = profile != ToolProfile.CORE;
		ToolRegistry registry = new ToolRegistry(name -> full || CORE_TOOLS.contains(name) ||
			(gui ? GUI_TOOLS.contains(name) : name.equals("shutdown")) ||
			(versionTracking && (name.startsWith("vt_") || name.startsWith("job_"))))
					.policy(ctx.policy());
		CoreTools.register(registry, ctx);
		if (gui || full) {
			ContextTools.register(registry, ctx);
		}
		SymbolTools.register(registry, ctx);
		FunctionTools.register(registry, ctx);
		if (full) {
			DataTools.register(registry, ctx);
			MemoryTools.register(registry, ctx);
		}
		WriteTools.register(registry, ctx, profile);
		if (full) {
			ListingTools.register(registry, ctx);
			RepairTools.register(registry, ctx);
		}
		if (versionTracking) {
			JobTools.register(registry, ctx);
		}
		if (full) {
			ScriptTools.register(registry, ctx);
		}
		if (versionTracking) {
			VtTools.register(registry, ctx);
			VtPipelineTools.register(registry, ctx);
		}
		return registry;
	}

	/**
	 * @param policy      which tools may run; consulted on every call, so it may change live
	 * @param bearerToken required bearer token, or null
	 */
	public static Server createServer(GhidraEnv env, int port, ToolPolicy policy,
			String bearerToken) {
		return createServer(env, port, policy, bearerToken, ToolProfile.DEFAULT);
	}

	/** Creates the connector with a fixed tool catalog for the lifetime of the listener. */
	public static Server createServer(GhidraEnv env, int port, ToolPolicy policy,
			String bearerToken, ToolProfile profile) {
		GhidraContext ctx = new GhidraContext(env);
		ctx.policy(policy);
		String instructions = switch (profile) {
			case FULL -> INSTRUCTIONS;
			case CORE -> CORE_INSTRUCTIONS;
			case VERSION_TRACKING -> CORE_INSTRUCTIONS + "\n" + VT_INSTRUCTIONS;
		};
		McpServerHost host = new McpServerHost(tools(ctx, profile),
			new ServerInfo(ServerInfo.NAME, ServerInfo.extensionVersion(), instructions,
				ServerInfo.TITLE, profile == ToolProfile.CORE
						? "Decompile, disassemble and reverse engineer binaries in the open Ghidra project."
						: ServerInfo.DESCRIPTION),
			port)
					.bearerToken(bearerToken);
		return new Server(host, ctx);
	}
}
