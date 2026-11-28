// Runs the BangerMCP server headlessly until the script is cancelled (Ctrl+C) or a time limit.
//
// Usage:
//   analyzeHeadless <projectDir> <projectName> -process -noanalysis -readOnly \
//       -postScript BangerMcpServe.java [port=8790] [seconds=0]
//
//   port     TCP port on 127.0.0.1 (default 8790, or the BANGER_MCP_PORT environment variable)
//   seconds  stop after this many seconds; 0 (default) serves until cancelled
//
// Note: with -process, the script runs once per program; give a single program name after
// -process to serve just once.
//@category BangerMCP
//@runtime Java

import java.util.ArrayList;
import java.util.List;

import banger.mcp.BangerMcp;
import banger.mcp.ghidra.FixedGhidraEnv;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Program;

public class BangerMcpServe extends GhidraScript {

	@Override
	protected void run() throws Exception {
		int port = BangerMcp.DEFAULT_PORT;
		String envPort = System.getenv("BANGER_MCP_PORT");
		if (envPort != null && !envPort.isBlank()) {
			port = Integer.parseInt(envPort.trim());
		}
		long seconds = 0;
		// Accept "key=value" and "key value": Windows .bat launchers split arguments at '='.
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
				default -> throw new IllegalArgumentException("Unknown argument: " + key);
			}
		}

		List<Program> programs = new ArrayList<>();
		if (currentProgram != null) {
			programs.add(currentProgram);
		}
		BangerMcp.Server server =
			BangerMcp.createServer(new FixedGhidraEnv(state.getProject(), programs), port);
		server.start();
		println("BangerMCP listening on " + server.host().endpoint() + " (" +
			server.registry().list().size() + " tools)");

		long deadline = seconds > 0 ? System.currentTimeMillis() + seconds * 1000 : Long.MAX_VALUE;
		try {
			while (!monitor.isCancelled() && System.currentTimeMillis() < deadline) {
				Thread.sleep(250);
			}
		}
		finally {
			server.stop();
			println("BangerMCP stopped");
		}
	}
}
