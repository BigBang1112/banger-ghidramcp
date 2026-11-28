package banger.mcp.server;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Cursor paging over an in-memory list. The cursor is an opaque string the client passes back
 * unchanged; today it encodes an offset.
 */
public final class Page {

	public static final int DEFAULT_LIMIT = 100;
	public static final int MAX_LIMIT = 1000;

	private Page() {
	}

	/**
	 * Slices {@code items} and wraps the slice as {@code {<key>: [...], total, next_cursor}}.
	 *
	 * @param key    name of the list in the result
	 * @param items  the full, deterministically ordered list
	 * @param args   tool arguments; reads {@code limit} and {@code cursor}
	 * @param extras extra top-level fields placed before the list (may be empty)
	 */
	public static Map<String, Object> of(String key, List<?> items, ToolArgs args,
			Map<String, Object> extras) {
		return of(key, items, args, extras, DEFAULT_LIMIT);
	}

	public static Map<String, Object> of(String key, List<?> items, ToolArgs args,
			Map<String, Object> extras, int defaultLimit) {
		int limit = Math.clamp(args.integer("limit", defaultLimit), 1, MAX_LIMIT);
		int offset = decode(args.string("cursor", null));
		if (offset > items.size()) {
			throw new ToolException(
				"Cursor is past the end of the list; start again without a cursor.");
		}
		int end = Math.min(items.size(), offset + limit);
		// Stop early rather than exceed the size budget: a cut-off JSON result is unusable.
		int chars = 0;
		for (int i = offset; i < end; i++) {
			chars += GSON.toJson(items.get(i)).length() + 1;
			if (chars > MAX_PAGE_CHARS && i > offset) {
				end = i;
				break;
			}
		}

		Map<String, Object> out = new LinkedHashMap<>(extras);
		out.put("total", items.size());
		out.put(key, items.subList(offset, end));
		out.put("next_cursor", end < items.size() ? Integer.toString(end) : null);
		return out;
	}

	/** Size budget per page, well below ToolRegistry's hard cap. */
	static final int MAX_PAGE_CHARS = 120_000;

	private static final com.google.gson.Gson GSON = new com.google.gson.Gson();

	/** Decodes an offset cursor (0 when absent). */
	public static int decode(String cursor) {
		if (cursor == null || cursor.isBlank()) {
			return 0;
		}
		try {
			int v = Integer.parseInt(cursor.trim());
			if (v >= 0) {
				return v;
			}
		}
		catch (NumberFormatException e) {
			// fall through
		}
		throw new ToolException(
			"Invalid cursor '" + cursor + "'; pass back the next_cursor value unchanged.");
	}
}
