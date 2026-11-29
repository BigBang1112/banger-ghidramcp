package banger.mcp.server;

import java.io.IOException;
import java.io.InputStream;
import java.util.Properties;

/**
 * Identity of the server as advertised to MCP clients.
 *
 * @param name         server name
 * @param version      extension version
 * @param instructions instructions for the model, sent on initialize / discover
 * @param title        human-readable name clients show in their server lists, or null
 * @param description  one line on what the server is for, or null
 */
public record ServerInfo(String name, String version, String instructions, String title,
		String description) {

	public static final String NAME = "banger-ghidra";

	public static final String TITLE = "Ghidra decompiler (BangerGhidraMCP)";

	/**
	 * What the server is for, in the words people use when they ask: clients and models use
	 * it to decide which server a task belongs to.
	 */
	public static final String DESCRIPTION = "Decompile, disassemble and reverse engineer " +
		"binaries (executables, DLLs, shared libraries, firmware) with Ghidra: decompilation " +
		"to C, functions, symbols, cross references, types, memory, and version tracking " +
		"between builds.";

	public ServerInfo(String name, String version, String instructions) {
		this(name, version, instructions, null, null);
	}

	/** Version of this extension, from the build. */
	public static String extensionVersion() {
		Properties p = new Properties();
		try (InputStream in =
			ServerInfo.class.getResourceAsStream("/banger/mcp/build.properties")) {
			if (in != null) {
				p.load(in);
			}
		}
		catch (IOException e) {
			// fall through to the default
		}
		String v = p.getProperty("version");
		return v == null || v.startsWith("$") ? "dev" : v;
	}
}
