package banger.mcp.server;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

/**
 * Result of a tool call: a text payload (usually compact JSON) and an error flag.
 *
 * @param text    the content returned to the client
 * @param isError true when the call failed
 */
public record ToolResult(String text, boolean isError) {

	private static final Gson GSON =
		new GsonBuilder().disableHtmlEscaping().serializeNulls().create();

	public static ToolResult text(String text) {
		return new ToolResult(text, false);
	}

	/** Serializes {@code value} (maps, lists, records, primitives) as compact JSON. */
	public static ToolResult json(Object value) {
		return new ToolResult(GSON.toJson(value), false);
	}

	public static ToolResult error(String message) {
		return new ToolResult(message, true);
	}
}
