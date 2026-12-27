package banger.mcp.tools;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;

import banger.mcp.ghidra.Fmt;
import banger.mcp.ghidra.GhidraContext;
import banger.mcp.server.Page;
import banger.mcp.server.Schema;
import banger.mcp.server.ToolArgs;
import banger.mcp.server.ToolDef;
import banger.mcp.server.ToolException;
import banger.mcp.server.ToolRegistry;
import banger.mcp.server.ToolResult;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.BuiltInDataType;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.Enum;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.data.Union;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;

/** Data types (PDB/DWARF types are rich) and defined strings. */
public final class DataTools {

	private static final int MAX_STRING_REFS = 5;
	private static final int MAX_STRING_CHARS = 200;
	private static final int MIN_LISTED_LENGTH = 4;
	private static final int DEFINITION_LINES = 300;

	private DataTools() {
	}

	public static void register(ToolRegistry registry, GhidraContext ctx) {
		registry.register(new ToolDef("search_strings", "Search strings",
			"Finds defined strings by their text, with the functions that reference each one.",
			Match.args(Schema.object().program(), "the string text").paging(100).build(),
			ToolDef.Hints.READ_ONLY, args -> searchStrings(ctx.program(args), args)));

		registry.register(new ToolDef("get_type", "Get data type",
			"Shows a struct, union, enum, typedef or function type in C syntax with field " +
				"offsets. A partial name lists the types it matches.",
			Schema.object()
					.program()
					.string("name", "Type name, part of one, or a path like '/fixture/Packet'.")
					.cursor()
					.required("name")
					.build(),
			ToolDef.Hints.READ_ONLY, args -> getType(ctx.program(args), args)));
	}

	// -------------------------------------------------------------------------------------------

	private static ToolResult getType(Program p, ToolArgs args) {
		String name = args.requireString("name");
		DataTypeManager dtm = p.getDataTypeManager();
		String n = name.trim().replaceFirst("^(struct|union|enum|typedef)\\s+", "");
		Set<DataType> found = new LinkedHashSet<>();
		if (n.startsWith("/")) {
			DataType dt = dtm.getDataType(n);
			if (dt != null) {
				found.add(dt);
			}
		}
		else {
			List<DataType> exact = new ArrayList<>();
			dtm.findDataTypes(n, exact);
			found.addAll(exact);
		}
		if (found.isEmpty()) {
			String part = n.toLowerCase(Locale.ROOT);
			Iterator<DataType> it = dtm.getAllDataTypes();
			while (it.hasNext()) {
				DataType dt = it.next();
				// Pointers and arrays only repeat the type they are made of.
				if (dt instanceof BuiltInDataType || dt instanceof Pointer || dt instanceof Array) {
					continue;
				}
				String in = part.contains("/") ? dt.getPathName() : dt.getName();
				if (in.toLowerCase(Locale.ROOT).contains(part)) {
					found.add(dt);
				}
			}
		}
		if (found.isEmpty()) {
			throw new ToolException("No data type has '" + name + "' in its name.");
		}
		if (found.size() == 1) {
			return definition(found.iterator().next(), args);
		}
		List<Map<String, Object>> rows = new ArrayList<>();
		for (DataType dt : found) {
			Map<String, Object> m = new LinkedHashMap<>();
			m.put("path", dt.getPathName());
			m.put("kind", kind(dt));
			m.put("size", dt.getLength());
			rows.add(m);
		}
		rows.sort(Comparator.comparing(r -> (String) r.get("path")));
		return ToolResult.json(Page.of("types", rows, args, Map.of()));
	}

	/** One page of a definition: enums and structures can have thousands of lines. */
	private static ToolResult definition(DataType dt, ToolArgs args) {
		List<String> lines = define(dt).lines().toList();
		int from = Page.decode(args.string("cursor", null));
		if (from >= lines.size()) {
			throw new ToolException("Cursor is past the end; start again without a cursor.");
		}
		int to = Math.min(lines.size(), from + DEFINITION_LINES);
		String text = String.join("\n", lines.subList(from, to)) + "\n";
		return ToolResult.text(to < lines.size() ? text + "// next_cursor: " + to + "\n" : text);
	}

	private static String kind(DataType dt) {
		return switch (dt) {
			case Structure s -> "struct";
			case Union u -> "union";
			case Enum e -> "enum";
			case TypeDef t -> "typedef";
			case FunctionDefinition f -> "function";
			default -> "other";
		};
	}

	/** C-like definition with offsets, readable by both people and models. */
	static String define(DataType dt) {
		StringBuilder sb = new StringBuilder();
		sb.append("// ")
				.append(dt.getPathName())
				.append("  size=0x")
				.append(Integer.toHexString(Math.max(dt.getLength(), 0)));
		if (dt.getDescription() != null && !dt.getDescription().isBlank()) {
			sb.append("  ").append(dt.getDescription().replace('\n', ' '));
		}
		sb.append('\n');
		if (dt instanceof Composite c) {
			sb.append(c instanceof Union ? "union " : "struct ")
					.append(dt.getName())
					.append(" {\n");
			for (DataTypeComponent comp : c.getDefinedComponents()) {
				sb.append(String.format("    /* 0x%04x */ ", comp.getOffset()));
				String field =
					comp.getFieldName() != null ? comp.getFieldName() : comp.getDefaultFieldName();
				DataType ct = comp.getDataType();
				if (ct instanceof Array arr) {
					sb.append(arr.getDataType().getDisplayName())
							.append(' ')
							.append(field)
							.append('[')
							.append(arr.getNumElements())
							.append(']');
				}
				else if (comp.isBitFieldComponent()) {
					sb.append(ct.getDisplayName()).append(' ').append(field);
				}
				else {
					sb.append(ct.getDisplayName()).append(' ').append(field);
				}
				sb.append(";  // size 0x").append(Integer.toHexString(comp.getLength()));
				if (comp.getComment() != null) {
					sb.append("  ").append(comp.getComment().replace('\n', ' '));
				}
				sb.append('\n');
			}
			sb.append("};\n");
		}
		else if (dt instanceof Enum e) {
			sb.append("enum ").append(dt.getName()).append(" {\n");
			long[] values = e.getValues();
			java.util.Arrays.sort(values);
			for (long v : values) {
				for (String nm : e.getNames(v)) {
					sb.append("    ")
							.append(nm)
							.append(" = 0x")
							.append(Long.toHexString(v))
							.append(",\n");
				}
			}
			sb.append("};\n");
		}
		else if (dt instanceof TypeDef td) {
			sb.append("typedef ")
					.append(td.getDataType().getDisplayName())
					.append(' ')
					.append(dt.getName())
					.append(";\n");
		}
		else if (dt instanceof FunctionDefinition fd) {
			sb.append("typedef ").append(fd.getPrototypeString()).append(";\n");
		}
		else {
			sb.append(dt.getDisplayName()).append('\n');
		}
		return sb.toString();
	}

	// -------------------------------------------------------------------------------------------

	private static ToolResult searchStrings(Program p, ToolArgs args) {
		Predicate<String> match = Match.from(args);
		// Very short strings are mostly noise when listing everything.
		int minLength = args.has(Match.QUERY) ? 1 : MIN_LISTED_LENGTH;
		List<Data> found = new ArrayList<>();
		DataIterator it = p.getListing().getDefinedData(true);
		while (it.hasNext()) {
			Data d = it.next();
			String value = d.hasStringValue() ? text(d) : null;
			if (value != null && value.length() >= minLength && match.test(value)) {
				found.add(d);
			}
		}
		return ToolResult.json(Page.of("strings", found.size(), i -> stringRow(p, found.get(i)),
			args, Map.of(), Page.DEFAULT_LIMIT));
	}

	private static String text(Data d) {
		return StringDataInstance.getStringDataInstance(d).getStringValue();
	}

	private static Map<String, Object> stringRow(Program p, Data d) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("address", Fmt.addr(d.getAddress()));
		m.put("value", Fmt.clip(text(d), MAX_STRING_CHARS));
		Set<String> fns = new LinkedHashSet<>();
		int refs = 0;
		for (Reference r : p.getReferenceManager().getReferencesTo(d.getAddress())) {
			refs++;
			Function f = p.getFunctionManager().getFunctionContaining(r.getFromAddress());
			if (f != null && fns.size() < MAX_STRING_REFS) {
				fns.add(f.getName(true));
			}
		}
		m.put("ref_count", refs);
		m.put("referenced_by", fns);
		return m;
	}
}
