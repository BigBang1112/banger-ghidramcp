package banger.mcp.server;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Tiny builder for JSON schemas of tool arguments. */
public final class Schema {

	private final Map<String, Object> properties = new LinkedHashMap<>();
	private final List<String> required = new ArrayList<>();

	private Schema() {
	}

	public static Schema object() {
		return new Schema();
	}

	/** An object schema with no properties. */
	public static Map<String, Object> empty() {
		return object().build();
	}

	public Schema string(String name, String description) {
		return prop(name, "string", description);
	}

	public Schema integer(String name, String description) {
		return prop(name, "integer", description);
	}

	public Schema bool(String name, String description) {
		return prop(name, "boolean", description);
	}

	public Schema required(String... names) {
		required.addAll(List.of(names));
		return this;
	}

	private Schema prop(String name, String type, String description) {
		Map<String, Object> p = new LinkedHashMap<>();
		p.put("type", type);
		if (description != null) {
			p.put("description", description);
		}
		properties.put(name, p);
		return this;
	}

	public Map<String, Object> build() {
		Map<String, Object> schema = new LinkedHashMap<>();
		schema.put("type", "object");
		schema.put("properties", new LinkedHashMap<>(properties));
		if (!required.isEmpty()) {
			schema.put("required", List.copyOf(required));
		}
		return schema;
	}
}
