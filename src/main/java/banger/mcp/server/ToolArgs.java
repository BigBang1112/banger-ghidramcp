package banger.mcp.server;

import java.util.Collections;
import java.util.Map;

/** Typed, forgiving access to tool call arguments. */
public final class ToolArgs {

	private final Map<String, Object> values;

	public ToolArgs(Map<String, Object> values) {
		this.values = values == null ? Collections.emptyMap() : values;
	}

	public Map<String, Object> asMap() {
		return values;
	}

	public boolean has(String name) {
		return values.get(name) != null;
	}

	public String string(String name, String defaultValue) {
		Object v = values.get(name);
		return v == null ? defaultValue : v.toString();
	}

	public String requireString(String name) {
		String v = string(name, null);
		if (v == null || v.isBlank()) {
			throw new ToolException("Missing required argument '" + name + "'.");
		}
		return v;
	}

	public int integer(String name, int defaultValue) {
		Object v = values.get(name);
		if (v == null) {
			return defaultValue;
		}
		if (v instanceof Number n) {
			return n.intValue();
		}
		try {
			return Integer.parseInt(v.toString().trim());
		}
		catch (NumberFormatException e) {
			throw new ToolException("Argument '" + name + "' must be an integer, got '" + v + "'.");
		}
	}

	public boolean bool(String name, boolean defaultValue) {
		Object v = values.get(name);
		if (v == null) {
			return defaultValue;
		}
		if (v instanceof Boolean b) {
			return b;
		}
		return Boolean.parseBoolean(v.toString().trim());
	}
}
