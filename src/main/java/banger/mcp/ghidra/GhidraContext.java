package banger.mcp.ghidra;

import banger.mcp.server.ToolArgs;
import banger.mcp.server.ToolPolicy;
import ghidra.program.model.listing.Program;

/** Shared services handed to every tool group; closed when the server stops. */
public final class GhidraContext implements AutoCloseable {

	private final ProgramResolver programs;
	private final DecompilerPool decompilers = new DecompilerPool();
	private volatile ToolPolicy policy = ToolPolicy.DEFAULT;

	public GhidraContext(GhidraEnv env) {
		this.programs = new ProgramResolver(env);
	}

	public ToolPolicy policy() {
		return policy;
	}

	public void policy(ToolPolicy p) {
		this.policy = p == null ? ToolPolicy.DEFAULT : p;
	}

	public GhidraEnv env() {
		return programs.env();
	}

	public ProgramResolver programs() {
		return programs;
	}

	public DecompilerPool decompilers() {
		return decompilers;
	}

	/** The program named by the standard {@code program} argument. */
	public Program program(ToolArgs args) {
		return programs.resolve(args.string("program", null));
	}

	@Override
	public void close() {
		decompilers.close();
		programs.close();
	}
}
