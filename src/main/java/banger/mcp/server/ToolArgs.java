package banger.mcp.server;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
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

	/** A list of strings; a single string counts as a list of one. Empty when absent. */
	public List<String> strings(String name) {
		Object v = values.get(name);
		if (v == null) {
			return List.of();
		}
		if (v instanceof List<?> list) {
			List<String> out = new ArrayList<>(list.size());
			for (Object o : list) {
				if (o != null && !o.toString().isBlank()) {
					out.add(o.toString().trim());
				}
			}
			return out;
		}
		return v.toString().isBlank() ? List.of() : List.of(v.toString().trim());
	}

	/**
	 * The targets of a tool that takes {@code target} or {@code targets} (see
	 * {@link Schema#targets}): 'targets' if given, else the single 'target'.
	 */
	public List<String> targets(int max) {
		List<String> list = strings("targets");
		if (list.isEmpty()) {
			return List.of(requireString("target"));
		}
		if (list.size() > max) {
			throw new ToolException("At most " + max + " targets per call, got " + list.size() +
				". Split them into several calls.");
		}
		return list;
	}

	/** True if the call names several targets through {@code targets}. */
	public boolean isBatch() {
		return !strings("targets").isEmpty();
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
