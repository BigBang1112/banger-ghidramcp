package banger.mcp;

import banger.mcp.ghidra.GhidraEnv;
import banger.mcp.server.McpServerHost;
import banger.mcp.server.ServerInfo;
import banger.mcp.server.ToolRegistry;
import banger.mcp.tools.CoreTools;

/** Assembles the server: every tool group, wired to a {@link GhidraEnv}. */
public final class BangerMcp {

	public static final int DEFAULT_PORT = 8790;

	static final String INSTRUCTIONS = """
		Ghidra reverse engineering server (BangerGhidraMCP), focused on binaries that have \
		symbols (PDB/DWARF) and on version tracking between builds.
		Start with list_programs to see the project. Pass the program's project path as the \
		'program' argument of other tools. Lists are paged: pass next_cursor back as 'cursor'.""";

	private BangerMcp() {
	}

	public static ToolRegistry tools(GhidraEnv env) {
		ToolRegistry registry = new ToolRegistry();
		CoreTools.register(registry, env);
		return registry;
	}

	public static McpServerHost createServer(GhidraEnv env, int port) {
		return new McpServerHost(tools(env),
			new ServerInfo(ServerInfo.NAME, ServerInfo.extensionVersion(), INSTRUCTIONS), port);
	}
}
