package banger.mcp.tools;

import java.util.Locale;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

import banger.mcp.server.Schema;
import banger.mcp.server.ToolArgs;
import banger.mcp.server.ToolException;

/** Name matching shared by the search tools: {@code query} + {@code mode}. */
final class Match {

	static final String QUERY = "query";
	static final String MODE = "mode";

	private Match() {
	}

	/** Adds the standard {@code query}/{@code mode} arguments. */
	static Schema args(Schema s, String what) {
		return s.string(QUERY, "Text to look for in " + what + ". Omit to match everything.")
				.choice(MODE, "How 'query' matches: 'substring' (default, case-insensitive), " +
					"'exact' (case-sensitive), or 'regex' (Java regex, case-insensitive, " +
					"searched anywhere in the name).", "substring", "exact", "regex");
	}

	/** Predicate over names; accepts everything when no query is given. */
	static Predicate<String> from(ToolArgs args) {
		String q = args.string(QUERY, null);
		if (q == null || q.isEmpty()) {
			return s -> true;
		}
		String mode = args.string(MODE, "substring");
		return switch (mode) {
			case "exact" -> s -> s != null && s.equals(q);
			case "regex" -> {
				try {
					Pattern p = Pattern.compile(q, Pattern.CASE_INSENSITIVE);
					yield s -> s != null && p.matcher(s).find();
				}
				catch (PatternSyntaxException e) {
					throw new ToolException("Invalid regex in 'query': " + e.getDescription());
				}
			}
			case "substring" -> {
				String lq = q.toLowerCase(Locale.ROOT);
				yield s -> s != null && s.toLowerCase(Locale.ROOT).contains(lq);
			}
			default -> throw new ToolException(
				"Unknown mode '" + mode + "'; use substring, exact or regex.");
		};
	}
}
