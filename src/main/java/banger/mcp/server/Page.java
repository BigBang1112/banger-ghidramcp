package banger.mcp.server;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.IntFunction;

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
		return of(key, items.size(), items::get, args, extras, defaultLimit);
	}

	/** Pages an inventory whose cursors are valid only within the given project scope. */
	public static Map<String, Object> ofProject(String key, List<?> items, ToolArgs args,
			Map<String, Object> extras, String projectId) {
		return of(key, items.size(), items::get, args, extras, DEFAULT_LIMIT, projectId + ":");
	}

	/**
	 * Like {@link #of(String, List, ToolArgs, Map, int)}, but only the items on the page are
	 * produced, by {@code item}: for long lists whose entries are expensive to render.
	 */
	public static Map<String, Object> of(String key, int total, IntFunction<?> item,
			ToolArgs args, Map<String, Object> extras, int defaultLimit) {
		return of(key, total, item, args, extras, defaultLimit, "");
	}

	private static Map<String, Object> of(String key, int total, IntFunction<?> item,
			ToolArgs args, Map<String, Object> extras, int defaultLimit, String cursorPrefix) {
		int limit = Math.clamp(args.integer("limit", defaultLimit), 1, MAX_LIMIT);
		String cursor = args.string("cursor", "");
		if (!cursor.isBlank() && !cursor.startsWith(cursorPrefix)) {
			throw new ToolException(
				"This program inventory cursor is from a different project or " +
					"server run. Call list_programs again without a cursor.");
		}
		int offset = cursor.isBlank() ? 0 : decode(cursor.substring(cursorPrefix.length()));
		if (offset > total) {
			throw new ToolException(
				"Cursor is past the end of the list; start again without a cursor.");
		}
		int end = Math.min(total, offset + limit);
		// Stop early rather than exceed the size budget: a cut-off JSON result is unusable.
		List<Object> page = new ArrayList<>();
		int chars = 0;
		for (int i = offset; i < end; i++) {
			Object o = item.apply(i);
			chars += GSON.toJson(o).length() + 1;
			if (chars > MAX_PAGE_CHARS && i > offset) {
				end = i;
				break;
			}
			page.add(o);
		}

		Map<String, Object> out = new LinkedHashMap<>(extras);
		out.put("total", total);
		out.put(key, page);
		out.put("next_cursor", end < total ? cursorPrefix + end : null);
		return out;
	}

	/** Size budget per page, so that one result can't fill the client's context. */
	public static final int MAX_PAGE_CHARS = 60_000;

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
