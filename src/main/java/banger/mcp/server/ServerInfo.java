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
 */
public record ServerInfo(String name, String version, String instructions) {

	public static final String NAME = "banger-ghidra";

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
