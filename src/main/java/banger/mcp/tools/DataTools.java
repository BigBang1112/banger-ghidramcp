package banger.mcp.tools;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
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

	private DataTools() {
	}

	public static void register(ToolRegistry registry, GhidraContext ctx) {
		registry.register(new ToolDef("search_types", "Search data types",
			"Searches the program's data types (structures, unions, enums, typedefs, function " +
				"definitions) by name. Built-in primitive types are skipped. Paged.",
			Match.args(Schema.object().program(), "type names")
					.choice("kind", "Only this kind. Default all.", "struct", "union", "enum",
						"typedef", "function", "pointer", "array", "other")
					.string("category",
						"Only types whose category path starts with this, e.g. '/fixture'.")
					.paging(100)
					.build(),
			ToolDef.Hints.READ_ONLY, args -> searchTypes(ctx.program(args), args)));

		registry.register(new ToolDef("get_type", "Get data type",
			"Full definition of a data type in C-like syntax with field offsets and sizes. " +
				"Accepts a full path ('/fixture/Packet') or a bare name ('Packet').",
			Schema.object()
					.program()
					.string("name", "Type name or full category path.")
					.required("name")
					.build(),
			ToolDef.Hints.READ_ONLY,
			args -> getType(ctx.program(args), args.requireString("name"))));

		registry.register(new ToolDef("search_strings", "Search strings",
			"Searches defined strings, returning address, value and the functions that " +
				"reference each one. Paged.",
			Match.args(Schema.object().program(), "the string value")
					.integer("min_length", "Minimum string length (default 4).")
					.paging(100)
					.build(),
			ToolDef.Hints.READ_ONLY, args -> searchStrings(ctx.program(args), args)));
	}

	// -------------------------------------------------------------------------------------------

	private static ToolResult searchTypes(Program p, ToolArgs args) {
		Predicate<String> match = Match.from(args);
		String kind = args.string("kind", null);
		String category = args.string("category", null);
		List<Map<String, Object>> rows = new ArrayList<>();
		Iterator<DataType> it = p.getDataTypeManager().getAllDataTypes();
		while (it.hasNext()) {
			DataType dt = it.next();
			if (dt instanceof BuiltInDataType) {
				continue;
			}
			String k = kind(dt);
			if (kind != null && !kind.equals(k)) {
				continue;
			}
			if (category != null && !dt.getCategoryPath().getPath().startsWith(category)) {
				continue;
			}
			if (!match.test(dt.getName()) && !match.test(dt.getPathName())) {
				continue;
			}
			Map<String, Object> m = new LinkedHashMap<>();
			m.put("name", dt.getName());
			m.put("path", dt.getPathName());
			m.put("kind", k);
			m.put("size", dt.getLength());
			rows.add(m);
		}
		rows.sort(Comparator.comparing(r -> (String) r.get("path")));
		return ToolResult.json(Page.of("types", rows, args, Map.of()));
	}

	static String kind(DataType dt) {
		if (dt instanceof Structure) {
			return "struct";
		}
		if (dt instanceof Union) {
			return "union";
		}
		if (dt instanceof Enum) {
			return "enum";
		}
		if (dt instanceof TypeDef) {
			return "typedef";
		}
		if (dt instanceof FunctionDefinition) {
			return "function";
		}
		if (dt instanceof Pointer) {
			return "pointer";
		}
		if (dt instanceof Array) {
			return "array";
		}
		return "other";
	}

	// -------------------------------------------------------------------------------------------

	private static ToolResult getType(Program p, String name) {
		DataTypeManager dtm = p.getDataTypeManager();
		String n = name.trim().replaceFirst("^(struct|union|enum|typedef)\\s+", "");
		DataType dt = null;
		if (n.startsWith("/")) {
			dt = dtm.getDataType(n);
		}
		if (dt == null) {
			List<DataType> found = new ArrayList<>();
			dtm.findDataTypes(n, found);
			Set<DataType> unique = new LinkedHashSet<>(found);
			if (unique.size() > 1) {
				StringBuilder sb =
					new StringBuilder("'" + name + "' matches several types; pass the full path:");
				unique.forEach(d -> sb.append("\n  ").append(d.getPathName()));
				throw new ToolException(sb.toString());
			}
			dt = unique.isEmpty() ? null : unique.iterator().next();
		}
		if (dt == null) {
			throw new ToolException("No data type '" + name + "'. Use search_types to find it.");
		}
		return ToolResult.text(define(dt));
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
		int minLength = args.integer("min_length", 4);
		List<Map<String, Object>> rows = new ArrayList<>();
		DataIterator it = p.getListing().getDefinedData(true);
		while (it.hasNext()) {
			Data d = it.next();
			if (!d.hasStringValue()) {
				continue;
			}
			String value = StringDataInstance.getStringDataInstance(d).getStringValue();
			if (value == null || value.length() < minLength || !match.test(value)) {
				continue;
			}
			Map<String, Object> m = new LinkedHashMap<>();
			m.put("address", Fmt.addr(d.getAddress()));
			m.put("value", Fmt.clip(value, 300));
			m.put("type", d.getDataType().getName());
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
			rows.add(m);
		}
		return ToolResult.json(Page.of("strings", rows, args, Map.of()));
	}
}
