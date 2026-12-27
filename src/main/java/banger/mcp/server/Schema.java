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

	/** An array whose items follow {@code itemSchema}. */
	public Schema array(String name, String description, Map<String, Object> itemSchema) {
		prop(name, "array", description);
		@SuppressWarnings("unchecked")
		Map<String, Object> p = (Map<String, Object>) properties.get(name);
		p.put("items", itemSchema);
		return this;
	}

	/** An object with arbitrary properties. */
	public Schema anyObject(String name, String description) {
		return prop(name, "object", description);
	}

	/** A string restricted to {@code values}. */
	public Schema choice(String name, String description, String... values) {
		prop(name, "string", description);
		@SuppressWarnings("unchecked")
		Map<String, Object> p = (Map<String, Object>) properties.get(name);
		p.put("enum", List.of(values));
		return this;
	}

	/** The standard optional {@code program} argument. */
	public Schema program() {
		return string("program",
			"Program path from list_programs. Default: the active or only open one.")
					.string("expected_project",
						"project_id from list_programs. Refuses the call after a project switch.");
	}

	private static final String TARGET_FORMS = ": symbol name (plain, qualified or mangled) " +
		"or address (0x...).";

	/** The standard required {@code target} argument. */
	public Schema target(String what) {
		string("target", what + TARGET_FORMS);
		return required("target");
	}

	/** The standard {@code target} argument, or up to {@code max} of them in {@code targets}. */
	public Schema targets(String what, int max) {
		string("target", what + TARGET_FORMS + " Or use 'targets'.");
		return array("targets", "Up to " + max + " targets in one call. Prefer this to " +
			"many parallel calls.",
			Map.of("type", "string"));
	}

	/** The standard {@code limit} and {@code cursor} paging arguments. */
	public Schema paging(int defaultLimit) {
		integer("limit", "Entries per page (default " + defaultLimit + ", max " + Page.MAX_LIMIT +
			").");
		return cursor();
	}

	/** The standard {@code cursor} argument. */
	public Schema cursor() {
		return string("cursor", "next_cursor from the previous page.");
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
