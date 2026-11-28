package banger.mcp.vt;

import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolType;

/**
 * Canonical form of symbol names for comparing two builds. Removes the parts of
 * compiler-generated names that change from build to build (MSVC anonymous-namespace hashes,
 * lambda ids, scope ordinals, clone suffixes...) and recognises names that carry no identity
 * (Ghidra defaults, section labels). Rules come from {@code normalization-rules.json}.
 */
public final class NameNormalizer {

	private record Rule(String name, Pattern pattern, String replacement) {}

	private static final NameNormalizer DEFAULT = load();

	private final List<Rule> rules;
	private final List<String> ignoredPrefixes;
	private final List<Pattern> ignoredPatterns;

	private NameNormalizer(List<Rule> rules, List<String> ignoredPrefixes,
			List<Pattern> ignoredPatterns) {
		this.rules = rules;
		this.ignoredPrefixes = ignoredPrefixes;
		this.ignoredPatterns = ignoredPatterns;
	}

	public static NameNormalizer get() {
		return DEFAULT;
	}

	/** Canonical form of a (qualified or mangled) name. */
	public String normalize(String name) {
		String n = name;
		for (Rule r : rules) {
			n = r.pattern().matcher(n).replaceAll(r.replacement());
		}
		return n;
	}

	/** True for names that identify nothing across builds (FUN_..., section labels, ...). */
	public boolean isIgnored(String simpleName) {
		for (String p : ignoredPrefixes) {
			if (simpleName.startsWith(p)) {
				return true;
			}
		}
		for (Pattern p : ignoredPatterns) {
			if (p.matcher(simpleName).find()) {
				return true;
			}
		}
		return false;
	}

	/** True if a symbol's name can serve as identity evidence. */
	public boolean isEvidence(Symbol s) {
		return s != null && !s.isDynamic() && s.getSource() != SourceType.DEFAULT &&
			!isIgnored(s.getName());
	}

	/**
	 * Normalized names of every evidence symbol at a location: the primary and any aliases
	 * (mangled labels, identical-code-folding aliases).
	 */
	public Set<String> namesAt(Program p, ghidra.program.model.address.Address a) {
		Set<String> out = new LinkedHashSet<>();
		for (Symbol s : p.getSymbolTable().getSymbols(a)) {
			if (isEvidence(s) && s.getSymbolType() != SymbolType.PARAMETER &&
				s.getSymbolType() != SymbolType.LOCAL_VAR) {
				out.add(normalize(s.getName(true)));
			}
		}
		return out;
	}

	/** True for MSVC ("?...") and Itanium ("_Z...") mangled names. */
	public static boolean isMangled(String name) {
		return (name.startsWith("?") && name.length() > 2 && !name.startsWith("??_C@")) ||
			name.startsWith("_Z") || name.startsWith("__Z");
	}

	private static NameNormalizer load() {
		try (InputStream in =
			NameNormalizer.class.getResourceAsStream("/banger/mcp/vt/normalization-rules.json")) {
			if (in == null) {
				throw new IllegalStateException(
					"normalization-rules.json missing from the extension jar");
			}
			return parse(new InputStreamReader(in, StandardCharsets.UTF_8));
		}
		catch (Exception e) {
			throw new IllegalStateException("Cannot load normalization rules: " + e.getMessage(),
				e);
		}
	}

	static NameNormalizer parse(Reader json) {
		JsonObject root = JsonParser.parseReader(json).getAsJsonObject();
		List<Rule> rules = new ArrayList<>();
		for (JsonElement e : root.getAsJsonArray("rules")) {
			JsonObject r = e.getAsJsonObject();
			rules.add(new Rule(r.get("name").getAsString(),
				Pattern.compile(r.get("pattern").getAsString()),
				r.get("replacement").getAsString()));
		}
		List<String> prefixes = new ArrayList<>();
		JsonArray ip = root.getAsJsonArray("ignored_prefixes");
		if (ip != null) {
			ip.forEach(x -> prefixes.add(x.getAsString()));
		}
		List<Pattern> patterns = new ArrayList<>();
		JsonArray ipat = root.getAsJsonArray("ignored_patterns");
		if (ipat != null) {
			ipat.forEach(x -> patterns.add(Pattern.compile(x.getAsString())));
		}
		return new NameNormalizer(rules, prefixes, patterns);
	}
}
