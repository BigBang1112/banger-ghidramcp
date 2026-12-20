// Runs the BangerMCP server headlessly until the script is cancelled (Ctrl+C) or a time limit.
//
// Usage:
//   analyzeHeadless <projectDir> <projectName> -process <program> -noanalysis \
//       -postScript BangerMcpServe.java [port=8790] [seconds=0] [writes=true] \
//       [destructive=false] [scripts=false] [token=<secret>] [profile=core]
//
//   port         TCP port on 127.0.0.1 (default 8790, or the BANGER_MCP_PORT environment variable)
//   seconds      stop after this many seconds; 0 (default) serves until cancelled
//   writes       allow tools that modify programs (default true). Add -readOnly to
//                analyzeHeadless to keep the project unchanged anyway.
//   destructive  allow operations that remove or overwrite information (default false)
//   scripts      allow run_script, which runs Ghidra scripts sent by the client (default false)
//   token        require "Authorization: Bearer <token>" from clients
//   profile      tool catalog: core (default), full, or version-tracking
//
// Windows .bat launchers split arguments at '=', so "port 8790" works as well as "port=8790".
// With -process, the script runs once per program; name a single program to serve once.
//@category BangerMCP
//@runtime Java

import java.util.ArrayList;
import java.util.List;

import banger.mcp.BangerMcp;
import banger.mcp.ToolProfile;
import banger.mcp.ghidra.FixedGhidraEnv;
import banger.mcp.server.ServerInfo;
import banger.mcp.server.ToolPolicy;
import ghidra.app.script.GhidraScript;
import ghidra.framework.model.Project;
import ghidra.program.model.listing.Program;

public class BangerMcpServe extends GhidraScript {

	@Override
	protected void run() throws Exception {
		// GhidraScript wraps run() in one transaction on currentProgram. While that stays open,
		// every MCP edit would nest inside it: no undo steps and no rollback of failed batches.
		end(true);

		int port = BangerMcp.DEFAULT_PORT;
		String envPort = System.getenv("BANGER_MCP_PORT");
		if (envPort != null && !envPort.isBlank()) {
			port = Integer.parseInt(envPort.trim());
		}
		long seconds = 0;
		boolean writes = true;
		boolean destructive = false;
		boolean scripts = false;
		String token = null;
		ToolProfile profile = ToolProfile.DEFAULT;

		String[] args = getScriptArgs();
		for (int i = 0; i < args.length; i++) {
			String key;
			String value;
			int eq = args[i].indexOf('=');
			if (eq >= 0) {
				key = args[i].substring(0, eq);
				value = args[i].substring(eq + 1);
			}
			else if (i + 1 < args.length) {
				key = args[i];
				value = args[++i];
			}
			else {
				throw new IllegalArgumentException("Missing value for argument: " + args[i]);
			}
			switch (key.trim()) {
				case "port" -> port = Integer.parseInt(value.trim());
				case "seconds" -> seconds = Long.parseLong(value.trim());
				case "writes" -> writes = Boolean.parseBoolean(value.trim());
				case "destructive" -> destructive = Boolean.parseBoolean(value.trim());
				case "scripts" -> scripts = Boolean.parseBoolean(value.trim());
				case "token" -> token = value.trim();
				case "profile" -> profile = ToolProfile.parse(value);
				default -> throw new IllegalArgumentException("Unknown argument: " + key);
			}
		}

		boolean w = writes;
		boolean d = destructive;
		boolean sc = scripts;
		ToolPolicy policy = new ToolPolicy() {
			@Override
			public boolean allowWrites() {
				return w;
			}

			@Override
			public boolean allowDestructive() {
				return d;
			}

			@Override
			public boolean allowScripts() {
				return sc;
			}
		};

		List<Program> programs = new ArrayList<>();
		if (currentProgram != null) {
			programs.add(currentProgram);
		}
		Project project = state.getProject();
		FixedGhidraEnv env = new FixedGhidraEnv(project, programs, true);
		BangerMcp.Server server = BangerMcp.createServer(env, port, policy, token, profile);
		server.start();
		println("BangerMCP listening on " + server.host().endpoint() + " (" +
			ServerInfo.extensionVersion() + ", " + profile.id() + ", " +
			server.registry().list().size() +
			" tools, writes " + (w ? "on" : "off") +
			", destructive " + (d ? "on" : "off") + ", scripts " + (sc ? "on" : "off") +
			(token != null && !token.isBlank() ? ", bearer token required" : ", no bearer token") +
			") | " + (project == null ? "No project open" : "Project " + project.getName()));

		long deadline = seconds > 0 ? System.currentTimeMillis() + seconds * 1000 : Long.MAX_VALUE;
		try {
			while (!monitor.isCancelled() && !env.shutdownRequested() &&
				System.currentTimeMillis() < deadline) {
				Thread.sleep(250);
			}
			if (env.shutdownRequested()) {
				Thread.sleep(500); // let the shutdown reply reach the client
			}
		}
		finally {
			server.stop();
			println("BangerMCP stopped");
		}
	}
}
