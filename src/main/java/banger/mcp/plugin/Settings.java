package banger.mcp.plugin;

import java.security.SecureRandom;
import java.util.Base64;

import banger.mcp.BangerMcp;
import ghidra.framework.preferences.Preferences;

/**
 * Server settings, stored in Ghidra's application-wide preferences so every tool and every
 * session sees the same values. The {@value #PORT_ENV} environment variable overrides the port.
 */
public record Settings(int port, boolean autoStart, boolean allowWrites, boolean allowDestructive,
		boolean allowScripts, boolean requireToken, String token) {

	public static final String PORT_ENV = "BANGER_MCP_PORT";

	static final String P_PORT = "BangerMCP.port";
	static final String P_AUTOSTART = "BangerMCP.autoStart";
	static final String P_WRITES = "BangerMCP.allowWrites";
	static final String P_DESTRUCTIVE = "BangerMCP.allowDestructive";
	static final String P_SCRIPTS = "BangerMCP.allowScripts";
	static final String P_REQUIRE_TOKEN = "BangerMCP.requireToken";
	static final String P_TOKEN = "BangerMCP.token";

	public static final Settings DEFAULTS =
		new Settings(BangerMcp.DEFAULT_PORT, true, true, false, false, false, "");

	public static Settings load() {
		return new Settings(
			intPref(P_PORT, DEFAULTS.port()),
			boolPref(P_AUTOSTART, DEFAULTS.autoStart()),
			boolPref(P_WRITES, DEFAULTS.allowWrites()),
			boolPref(P_DESTRUCTIVE, DEFAULTS.allowDestructive()),
			boolPref(P_SCRIPTS, DEFAULTS.allowScripts()),
			boolPref(P_REQUIRE_TOKEN, DEFAULTS.requireToken()),
			Preferences.getProperty(P_TOKEN, ""));
	}

	public void save() {
		Preferences.setProperty(P_PORT, Integer.toString(port));
		Preferences.setProperty(P_AUTOSTART, Boolean.toString(autoStart));
		Preferences.setProperty(P_WRITES, Boolean.toString(allowWrites));
		Preferences.setProperty(P_DESTRUCTIVE, Boolean.toString(allowDestructive));
		Preferences.setProperty(P_SCRIPTS, Boolean.toString(allowScripts));
		Preferences.setProperty(P_REQUIRE_TOKEN, Boolean.toString(requireToken));
		Preferences.setProperty(P_TOKEN, token == null ? "" : token);
		Preferences.store();
	}

	// One field changed, the rest kept: windows apply only what the user edited.

	public Settings withPort(int p) {
		return new Settings(p, autoStart, allowWrites, allowDestructive, allowScripts,
			requireToken, token);
	}

	public Settings withAutoStart(boolean b) {
		return new Settings(port, b, allowWrites, allowDestructive, allowScripts, requireToken,
			token);
	}

	public Settings withAllowWrites(boolean b) {
		return new Settings(port, autoStart, b, allowDestructive, allowScripts, requireToken,
			token);
	}

	public Settings withAllowDestructive(boolean b) {
		return new Settings(port, autoStart, allowWrites, b, allowScripts, requireToken, token);
	}

	public Settings withAllowScripts(boolean b) {
		return new Settings(port, autoStart, allowWrites, allowDestructive, b, requireToken,
			token);
	}

	public Settings withRequireToken(boolean b) {
		return new Settings(port, autoStart, allowWrites, allowDestructive, allowScripts, b,
			token);
	}

	public Settings withToken(String t) {
		return new Settings(port, autoStart, allowWrites, allowDestructive, allowScripts,
			requireToken, t == null ? "" : t);
	}

	/** The port actually used: the environment variable wins over the stored setting. */
	public int effectivePort() {
		Integer env = parsePort(System.getenv(PORT_ENV));
		return env != null ? env : port;
	}

	/** The bearer token clients must send, or null when not required. */
	public String effectiveToken() {
		return requireToken && token != null && !token.isBlank() ? token : null;
	}

	/** A copy with a fresh random token if one is required but missing. */
	public Settings withTokenIfNeeded() {
		if (requireToken && (token == null || token.isBlank())) {
			return new Settings(port, autoStart, allowWrites, allowDestructive, allowScripts, true,
				newToken());
		}
		return this;
	}

	static String newToken() {
		byte[] b = new byte[24];
		new SecureRandom().nextBytes(b);
		return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
	}

	private static int intPref(String key, int def) {
		Integer v = parsePort(Preferences.getProperty(key));
		return v == null ? def : v;
	}

	private static boolean boolPref(String key, boolean def) {
		String v = Preferences.getProperty(key);
		return v == null ? def : Boolean.parseBoolean(v.trim());
	}

	static Integer parsePort(String s) {
		if (s == null || s.isBlank()) {
			return null;
		}
		try {
			int v = Integer.parseInt(s.trim());
			return v > 0 && v < 65536 ? v : null;
		}
		catch (NumberFormatException e) {
			return null;
		}
	}
}
