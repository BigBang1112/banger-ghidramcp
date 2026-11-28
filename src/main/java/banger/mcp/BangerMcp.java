package banger.mcp;

import banger.mcp.ghidra.GhidraContext;
import banger.mcp.ghidra.GhidraEnv;
import banger.mcp.server.McpServerHost;
import banger.mcp.server.ServerInfo;
import banger.mcp.server.ToolRegistry;
import banger.mcp.tools.CoreTools;
import banger.mcp.tools.DataTools;
import banger.mcp.tools.FunctionTools;
import banger.mcp.tools.SymbolTools;

/** Assembles the server: every tool group, wired to a {@link GhidraEnv}. */
public final class BangerMcp {

	public static final int DEFAULT_PORT = 8790;

	static final String INSTRUCTIONS = """
		Ghidra reverse engineering server (BangerGhidraMCP), focused on binaries that have \
		symbols (PDB/DWARF) and on version tracking between builds.
		Workflow: list_programs -> symbol_coverage (how much to trust names) -> search_symbols / \
		list_functions -> get_function / decompile / xrefs.
		Every tool that takes 'target' accepts a symbol name (plain, ns::qualified, or mangled) \
		or an address like 0x140001000. 'program' is a project path from list_programs and \
		defaults to the active program. Lists are paged: pass next_cursor back as 'cursor'.""";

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
	}

	public static ToolRegistry tools(GhidraContext ctx) {
		ToolRegistry registry = new ToolRegistry();
		CoreTools.register(registry, ctx);
		SymbolTools.register(registry, ctx);
		FunctionTools.register(registry, ctx);
		DataTools.register(registry, ctx);
		return registry;
	}

	public static Server createServer(GhidraEnv env, int port) {
		GhidraContext ctx = new GhidraContext(env);
		McpServerHost host = new McpServerHost(tools(ctx),
			new ServerInfo(ServerInfo.NAME, ServerInfo.extensionVersion(), INSTRUCTIONS), port);
		return new Server(host, ctx);
	}
}
