package banger.mcp;

import java.util.Locale;

/** The tool catalog advertised by a running connector. */
public enum ToolProfile {
	FULL, CORE, VERSION_TRACKING;

	/** The catalog used when no profile has been selected. */
	public static final ToolProfile DEFAULT = CORE;

	/** The spelling used in preferences, headless arguments and connection status. */
	public String id() {
		return name().toLowerCase(Locale.ROOT).replace('_', '-');
	}

	/** Parses a profile identifier from configuration. */
	public static ToolProfile parse(String id) {
		for (ToolProfile profile : values()) {
			if (profile.id().equalsIgnoreCase(id.trim())) {
				return profile;
			}
		}
		throw new IllegalArgumentException("Unknown tool profile '" + id +
			"'. Use full, core, or version-tracking.");
	}

	@Override
	public String toString() {
		return id();
	}
}
