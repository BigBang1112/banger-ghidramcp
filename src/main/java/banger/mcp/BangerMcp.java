package banger.mcp;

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
import banger.mcp.tools.MemoryTools;
import banger.mcp.tools.SymbolTools;
import banger.mcp.tools.VersionTracking;
import banger.mcp.tools.WriteTools;
import ghidra.framework.model.Project;

/** Assembles the server: every tool group, wired to a {@link GhidraEnv}. */
public final class BangerMcp {

	public static final int DEFAULT_PORT = 8790;

	static final String INSTRUCTIONS = """
		Use this connector to reverse engineer binaries in the open Ghidra project. It runs \
		inside Ghidra, so no file path or upload is needed. Decompile, disassemble, \
		follow cross-references, look up symbols, strings, types and memory, and annotate programs.
		Start with list_programs to get a program path and its project_id. Use them as 'program' \
		and 'expected_project' on follow-up calls. Targets accept an address or symbol name. \
		For paged results, pass next_cursor unchanged as 'cursor'. Use batch_annotate for edits, \
		undo to undo an MCP edit, and save_program to keep changes.
		To compare two builds of a program, or to carry names, comments and types from one \
		build to another, call version_tracking without arguments. It loads the Version \
		Tracking tools (vt_*, job_status, job_cancel), which then run through it.""";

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

	/**
	 * Assembles the tools for the environment: navigation in the GUI, shutdown when headless,
	 * and the Version Tracking tools behind one entry that loads them on demand.
	 */
	public static ToolRegistry tools(GhidraContext ctx) {
		ToolRegistry registry = new ToolRegistry().policy(ctx.policy());
		CoreTools.register(registry, ctx);
		if (ctx.env().hasUserInterface()) {
			ContextTools.register(registry, ctx);
		}
		SymbolTools.register(registry, ctx);
		FunctionTools.register(registry, ctx);
		DataTools.register(registry, ctx);
		MemoryTools.register(registry, ctx);
		WriteTools.register(registry, ctx);
		VersionTracking.register(registry, ctx);
		return registry;
	}

	/**
	 * @param policy      which tools may run; consulted on every call, so it may change live
	 * @param bearerToken required bearer token, or null
	 */
	public static Server createServer(GhidraEnv env, int port, ToolPolicy policy,
			String bearerToken) {
		GhidraContext ctx = new GhidraContext(env);
		ctx.policy(policy);
		McpServerHost host = new McpServerHost(tools(ctx),
			new ServerInfo(ServerInfo.NAME, ServerInfo.extensionVersion(), INSTRUCTIONS,
				ServerInfo.TITLE, ServerInfo.DESCRIPTION),
			port)
					.bearerToken(bearerToken);
		return new Server(host, ctx);
	}
}
