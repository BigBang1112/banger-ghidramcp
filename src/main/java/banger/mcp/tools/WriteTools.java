package banger.mcp.tools;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.MatchResult;
import java.util.regex.Pattern;

import banger.mcp.ToolProfile;
import banger.mcp.ghidra.Fmt;
import banger.mcp.ghidra.GhidraContext;
import banger.mcp.ghidra.Targets;
import banger.mcp.ghidra.Types;
import banger.mcp.ghidra.Writes;
import banger.mcp.server.Schema;
import banger.mcp.server.ToolArgs;
import banger.mcp.server.ToolDef;
import banger.mcp.server.ToolException;
import banger.mcp.server.ToolRegistry;
import banger.mcp.server.ToolResult;
import ghidra.app.cmd.function.ApplyFunctionSignatureCmd;
import ghidra.app.util.SymbolPathParser;
import ghidra.app.util.cparser.C.CParser;
import ghidra.app.util.parser.FunctionSignatureParser;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.lang.PrototypeModel;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.HighFunctionDBUtil.ReturnCommitOption;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.LocalSymbolMap;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolType;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

/**
 * Annotation tools. Every edit runs in its own "MCP: ..." transaction, so it is one undo step
 * in Ghidra and can be reverted with the undo tool.
 */
public final class WriteTools {

	private static final ProgramEdit RENAME = new ProgramEdit("rename", ToolDef.Hints.WRITE,
		(ctx, program, args) -> rename(program, args));
	private static final ProgramEdit SET_COMMENT =
		new ProgramEdit("set_comment", ToolDef.Hints.WRITE,
			(ctx, program, args) -> setComment(program, args));
	private static final ProgramEdit SET_SIGNATURE =
		new ProgramEdit("set_signature", ToolDef.Hints.WRITE,
			(ctx, program, args) -> setSignature(program, args));
	private static final ProgramEdit SET_VARIABLE =
		new ProgramEdit("set_variable", ToolDef.Hints.WRITE,
			WriteTools::setVariable);
	private static final ProgramEdit SET_DATA_TYPE =
		new ProgramEdit("set_data_type", ToolDef.Hints.WRITE,
			WriteTools::setDataType);
	private static final ProgramEdit DEFINE_TYPES =
		new ProgramEdit("define_types", ToolDef.Hints.WRITE,
			(ctx, program, args) -> defineTypes(program, args.requireString("c_code")));
	private static final List<ProgramEdit> ANNOTATIONS = List.of(RENAME, SET_COMMENT, SET_SIGNATURE,
		SET_VARIABLE, SET_DATA_TYPE, DEFINE_TYPES);
	private static final List<ProgramEdit> LISTING_EDITS = List.of(ListingTools.CREATE_FUNCTION,
		ListingTools.DELETE_FUNCTION, ListingTools.SET_BOOKMARK, ListingTools.DELETE_BOOKMARK);

	private record BatchOperation(ProgramEdit edit, ToolArgs args) {}

	/** Values of the 'source' argument of the edit tools. */
	static final String[] SOURCES = { "user_defined", "imported", "analysis" };
	static final String SOURCE_DOC = "Where the edit is recorded as coming from (default " +
		"user_defined: a hand-made edit). Use imported when repairing what symbols or a port " +
		"brought in, so it stays marked as such: Ghidra's analyzers and vt_apply_markup " +
		"treat user_defined names and signatures as the analyst's own and leave them alone.";

	private WriteTools() {
	}

	/** The 'source' argument. */
	static SourceType source(ToolArgs args) {
		String s = args.string("source", "user_defined").trim().toLowerCase(Locale.ROOT);
		return switch (s) {
			case "user_defined", "user" -> SourceType.USER_DEFINED;
			case "imported" -> SourceType.IMPORTED;
			case "analysis" -> SourceType.ANALYSIS;
			default -> throw new ToolException(
				"Unknown source '" + s + "'. Use: " + String.join(", ", SOURCES) + ".");
		};
	}

	/**
	 * The namespace at {@code path} under the global namespace, creating what is missing. Each
	 * element is one namespace name, used as is (no further splitting at '::'). Existing
	 * classes and namespaces are reused; a function of the same name is not used as one.
	 */
	static Namespace namespaces(Program p, List<String> path, SourceType source)
			throws DuplicateNameException, InvalidInputException {
		SymbolTable st = p.getSymbolTable();
		Namespace ns = p.getGlobalNamespace();
		for (String name : path) {
			Namespace next = null;
			for (Symbol s : st.getSymbols(name, ns)) {
				SymbolType t = s.getSymbolType();
				if (t == SymbolType.NAMESPACE || t == SymbolType.CLASS || t == SymbolType.LIBRARY) {
					next = (Namespace) s.getObject();
					break;
				}
			}
			ns = next != null ? next : st.createNameSpace(ns, name, source);
		}
		return ns;
	}

	private static List<ToolDef> annotationTools(GhidraContext ctx) {
		ToolDef rename = RENAME.tool(ctx, "Rename",
			"Renames a function, label, global variable, namespace or class. If the address has " +
				"only a default name (DAT_/LAB_), a label is created. A qualified new name " +
				"('ns::Class::name') also moves the symbol into that namespace, creating it if " +
				"needed; '::' inside template arguments does not split " +
				"('CFastBuffer<Gm::GmVec3>::~CFastBuffer<Gm::GmVec3>' is a destructor in class " +
				"CFastBuffer<Gm::GmVec3>). For a name that itself contains '::' outside '<>', " +
				"such as a demangled `dynamic_initializer_for_'X::y'', pass 'namespace': then " +
				"new_name is used as is. For decompiler locals and parameters use set_variable.",
			Schema.object()
					.program()
					.target("Symbol or address to rename")
					.string("new_name", "The new name, optionally qualified with '::'.")
					.string("namespace",
						"Namespace or class to put the symbol in ('ns::Class'; empty for the " +
							"global namespace). When given, new_name is not split at '::'.")
					.choice("source", SOURCE_DOC, SOURCES)
					.required("new_name")
					.build());

		ToolDef comment = SET_COMMENT.tool(ctx, "Set comment",
			"Sets or clears a comment. Default type: 'plate' at a function entry, else 'eol'. " +
				"An empty comment removes it.",
			Schema.object()
					.program()
					.target("Address or symbol to comment")
					.string("comment", "Comment text; empty to remove.")
					.choice("type", "Comment type.", "eol", "pre", "post", "plate", "repeatable")
					.required("comment")
					.build());

		ToolDef signature = SET_SIGNATURE.tool(ctx, "Set function signature",
			"Sets a function's prototype from C, e.g. 'int checksum(Packet *pkt, int len)', " +
				"and/or its calling convention. Parameter names and types and the return type " +
				"are applied; the function name in the text is ignored (use rename). A calling " +
				"convention can be written in the prototype ('int __thiscall " +
				"Shape::area(Shape *this)') or passed alone as calling_convention to change " +
				"only that. It must be one the program's compiler defines (Windows x86 and " +
				"x86-64: __cdecl, __stdcall, __fastcall, __thiscall); an unknown one is " +
				"refused with the list of valid ones.",
			Schema.object()
					.program()
					.target("Function to change")
					.string("signature",
						"C function prototype, optionally with a calling convention. Optional " +
							"when calling_convention is given.")
					.string("calling_convention",
						"Calling convention to set, e.g. '__stdcall' or '__thiscall'; " +
							"'default' for the compiler's default.")
					.choice("source", SOURCE_DOC, SOURCES)
					.build());

		ToolDef variable = SET_VARIABLE.tool(ctx, "Rename or retype a variable",
			"Renames and/or retypes a local variable or parameter as shown in the decompiler " +
				"output (e.g. 'uVar1', 'param_2', 'local_18'). Use names exactly as decompile prints them.",
			Schema.object()
					.program()
					.target("Function containing the variable")
					.string("variable", "Current variable name from the decompiler output.")
					.string("new_name", "New name (optional if only changing the type).")
					.string("type",
						"New data type, e.g. 'uint', 'Packet *', 'char[16]' (optional).")
					.choice("source", SOURCE_DOC, SOURCES)
					.required("variable")
					.build());

		ToolDef dataType = SET_DATA_TYPE.tool(ctx, "Set data type",
			"Applies a data type at an address (e.g. make a global a 'Packet' or 'char[32]'). " +
				"Replaces a data item that starts there; fails if it would overlap other defined " +
				"data unless force=true (destructive: clears the conflicting items).",
			Schema.object()
					.program()
					.target("Address or data symbol")
					.string("type",
						"Data type expression, e.g. 'uint', 'Packet', 'char *', 'byte[16]'.")
					.bool("force",
						"Clear any conflicting data. Destructive; disabled unless allowed in settings.")
					.required("type")
					.build());

		ToolDef defineTypes = DEFINE_TYPES.tool(ctx, "Define data types from C",
			"Adds structures, unions, enums and typedefs to the program from C declarations, e.g. " +
				"'struct Header { uint magic; ushort version; };'. Types already in the program " +
				"can be referenced. Returns the created type paths.",
			Schema.object()
					.program()
					.string("c_code", "One or more C type declarations.")
					.required("c_code")
					.build());
		return List.of(rename, comment, signature, variable, dataType, defineTypes);
	}

	/** Registers annotation and persistence operations for a tool profile. */
	public static void register(ToolRegistry registry, GhidraContext ctx, ToolProfile profile) {
		Map<String, ProgramEdit> batchEdits = new LinkedHashMap<>();
		ANNOTATIONS.forEach(edit -> batchEdits.put(edit.name(), edit));
		List<ToolDef> annotations = annotationTools(ctx);
		Map<String, Object> operationSchema;
		if (profile == ToolProfile.FULL) {
			annotations.forEach(registry::register);
			LISTING_EDITS.forEach(edit -> batchEdits.put(edit.name(), edit));
			operationSchema = Schema.object()
					.string("tool", "Edit to apply.")
					.anyObject("args", "Arguments for the edit. The batch selects the program.")
					.required("tool", "args")
					.build();
		}
		else {
			// These profiles expose only the batch tool, so describe each edit's arguments there.
			operationSchema =
				Map.of("oneOf", annotations.stream().map(WriteTools::batchSchema).toList());
		}
		registry.register(new ToolDef("batch_annotate", "Batch annotate",
			"Applies several edits as ONE undo step, all-or-nothing: if any edit fails, none are " +
				"kept. All operations apply to 'program'. Supported edits: " +
				String.join(", ", batchEdits.keySet()) + ".",
			Schema.object()
					.program()
					.array("operations", "The edits, in order.", operationSchema)
					.string("description", "Optional label for the undo step.")
					.required("operations")
					.build(),
			ToolDef.Hints.WRITE, args -> batch(registry, ctx, args, batchEdits)));

		registry.register(new ToolDef("undo", "Undo last MCP edit",
			"Undoes the most recent change to the program, but only if it was made through MCP " +
				"(its undo label starts with 'MCP:'). Changes the user made in Ghidra are never undone.",
			Schema.object().program().build(),
			ToolDef.Hints.WRITE,
			args -> undo(ctx, ctx.program(args), profile != ToolProfile.CORE)));

		registry.register(new ToolDef("save_program", "Save program",
			"Saves the program to the project. Needed for programs that are not open in a Ghidra " +
				"window, whose changes are otherwise lost when the server stops. Note: this also " +
				"saves any unsaved changes the user made in Ghidra.",
			Schema.object()
					.program()
					.string("description", "Optional save comment.")
					.build(),
			ToolDef.Hints.WRITE, args -> save(ctx.program(args), args)));
	}

	private static Map<String, Object> batchSchema(ToolDef annotation) {
		Map<String, Object> args = new LinkedHashMap<>(annotation.inputSchema());
		Map<?, ?> properties = new LinkedHashMap<>((Map<?, ?>) args.get("properties"));
		properties.remove("program");
		properties.remove("expected_project");
		args.put("properties", properties);
		return Map.of("type", "object", "description", annotation.description(), "properties",
			Map.of("tool", Map.of("type", "string", "enum", List.of(annotation.name())), "args",
				args),
			"required", List.of("tool", "args"));
	}

	// -------------------------------------------------------------------------------------------

	private static ToolResult rename(Program p, ToolArgs args) {
		String target = args.requireString("target");
		String newName = args.requireString("new_name").trim();
		SourceType source = source(args);
		// The namespace path and the simple name. Without 'namespace', the new name is split as
		// Ghidra splits symbol paths: at '::' outside template arguments.
		List<String> path;
		String simple;
		boolean moves;
		if (args.asMap().containsKey("namespace")) {
			String nsArg = args.string("namespace", "").trim();
			path = nsArg.isEmpty() || nsArg.equals("::") ? List.of()
					: SymbolPathParser.parse(nsArg);
			simple = newName;
			moves = true;
		}
		else {
			List<String> parts = SymbolPathParser.parse(newName);
			path = parts.subList(0, parts.size() - 1);
			simple = parts.get(parts.size() - 1);
			moves = !path.isEmpty();
		}
		Targets.Located loc = Targets.locate(p, target);
		SymbolTable st = p.getSymbolTable();
		Symbol sym = loc.function() != null ? loc.function().getSymbol()
				: loc.symbol() != null ? loc.symbol() : st.getPrimarySymbol(loc.address());
		String oldName = sym == null ? null : sym.getName(true);

		Symbol result =
			Writes.run(p, "rename " + (oldName != null ? oldName : Fmt.addr(loc.address())) +
				" to " + newName, () -> {
					Namespace ns = moves ? namespaces(p, path, source)
							: sym != null ? sym.getParentNamespace() : p.getGlobalNamespace();
					if (sym == null || sym.isDynamic()) {
						Symbol label = st.createLabel(loc.address(), simple, ns, source);
						label.setPrimary();
						return label;
					}
					sym.setNameAndNamespace(simple, ns, source);
					return sym;
				});
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("old_name", oldName);
		out.put("new_name", result.getName(true));
		out.put("type", result.getSymbolType().toString());
		out.put("address", Fmt.addr(result.getAddress()));
		return ToolResult.json(out);
	}

	private static ToolResult setComment(Program p, ToolArgs args) {
		Targets.Located loc = Targets.locate(p, args.requireString("target"));
		String text = args.string("comment", "");
		String typeName = args.string("type", null);
		CommentType type;
		if (typeName == null) {
			boolean atEntry =
				loc.function() != null && loc.function().getEntryPoint().equals(loc.address());
			type = atEntry ? CommentType.PLATE : CommentType.EOL;
		}
		else {
			type = switch (typeName.toLowerCase(Locale.ROOT)) {
				case "eol" -> CommentType.EOL;
				case "pre" -> CommentType.PRE;
				case "post" -> CommentType.POST;
				case "plate" -> CommentType.PLATE;
				case "repeatable" -> CommentType.REPEATABLE;
				default -> throw new ToolException("Unknown comment type '" + typeName + "'.");
			};
		}
		Address a = loc.address();
		if (!a.isMemoryAddress()) {
			throw new ToolException(
				"Comments need a memory address; '" + args.string("target", "") + "' has none.");
		}
		String value = text.isEmpty() ? null : text;
		Writes.run(p, (value == null ? "clear " : "set ") + type.name().toLowerCase(Locale.ROOT) +
			" comment at " + Fmt.addr(a), () -> {
				p.getListing().setComment(a, type, value);
				return null;
			});
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("address", Fmt.addr(a));
		out.put("type", type.name().toLowerCase(Locale.ROOT));
		out.put("comment", value);
		return ToolResult.json(out);
	}

	private static ToolResult setSignature(Program p, ToolArgs args) {
		Function f = Targets.resolveFunction(p, args.requireString("target"));
		String text = args.string("signature", null);
		String ccArg = args.string("calling_convention", null);
		boolean hasText = text != null && !text.isBlank();
		if (!hasText && (ccArg == null || ccArg.isBlank())) {
			throw new ToolException("Pass 'signature', 'calling_convention', or both.");
		}
		String cc = ccArg == null || ccArg.isBlank() ? null : convention(p, ccArg.trim());
		FunctionDefinitionDataType def = null;
		if (hasText) {
			// Ghidra's signature parser knows no calling conventions: it would read
			// "int __thiscall" as the return type. Take the convention out first.
			Prototype proto = splitConvention(p, text);
			if (proto.convention() != null) {
				if (cc != null && !cc.equals(proto.convention())) {
					throw new ToolException("The signature says " + proto.convention() +
						" but calling_convention is " + cc + "; pass only one.");
				}
				cc = proto.convention();
			}
			try {
				def = new FunctionSignatureParser(p.getDataTypeManager(), null)
						.parse(f.getSignature(), proto.text());
			}
			catch (Exception e) {
				throw new ToolException("Cannot parse signature '" + text + "': " + e.getMessage());
			}
		}
		FunctionDefinitionDataType parsed = def;
		String convention = cc;
		SourceType source = source(args);
		Writes.run(p, "set signature of " + Fmt.qualified(f), () -> {
			if (parsed == null) {
				f.setCallingConvention(convention); // the convention only, nothing else
				return null;
			}
			if (convention != null) {
				parsed.setCallingConvention(convention);
			}
			ApplyFunctionSignatureCmd cmd = new ApplyFunctionSignatureCmd(f.getEntryPoint(),
				parsed, source, convention == null, false,
				DataTypeConflictHandler.DEFAULT_HANDLER,
				ghidra.app.cmd.function.FunctionRenameOption.NO_CHANGE);
			if (!cmd.applyTo(p, TaskMonitor.DUMMY)) {
				throw new ToolException("Could not apply signature: " + cmd.getStatusMsg());
			}
			return null;
		});
		Map<String, Object> out = Fmt.funcRef(f);
		out.put("signature", f.getPrototypeString(false, false));
		out.put("calling_convention", f.getCallingConventionName());
		return ToolResult.json(out);
	}

	/** A prototype with its calling convention taken out (null when it named none). */
	record Prototype(String text, String convention) {}

	/** Words that are calling conventions on some compiler, defined for this program or not. */
	private static final Pattern CONVENTION_WORD = Pattern.compile(
		"(?i)_*(cdecl|stdcall|fastcall|thiscall|vectorcall|pascal|clrcall|regcall|syscall)");
	private static final Pattern WORD = Pattern.compile("[A-Za-z_]\\w*");

	/**
	 * Takes a calling convention out of the words before '(' (the last one is the function's
	 * name, never a convention): 'int __thiscall Shape::area(Shape *this)'.
	 */
	static Prototype splitConvention(Program p, String text) {
		int paren = text.indexOf('(');
		if (paren < 0) {
			return new Prototype(text, null);
		}
		String head = text.substring(0, paren);
		List<MatchResult> words = WORD.matcher(head).results().toList();
		for (int i = 0; i < words.size() - 1; i++) {
			MatchResult w = words.get(i);
			String known = knownConvention(p, w.group());
			if (known != null) {
				return new Prototype(head.substring(0, w.start()) + head.substring(w.end()) +
					text.substring(paren), known);
			}
			if (CONVENTION_WORD.matcher(w.group()).matches()) {
				throw unknownConvention(p, w.group());
			}
		}
		return new Prototype(text, null);
	}

	/** The program's name for a calling convention ('stdcall' finds '__stdcall'), or null. */
	private static String knownConvention(Program p, String name) {
		for (PrototypeModel m : p.getCompilerSpec().getCallingConventions()) {
			if (m.getName().equals(name) || m.getName().equals("__" + name)) {
				return m.getName();
			}
		}
		return null;
	}

	/** A calling convention of the program, or 'default' for its compiler's default. */
	private static String convention(Program p, String name) {
		if (name.equalsIgnoreCase("default")) {
			return p.getCompilerSpec().getDefaultCallingConvention().getName();
		}
		String known = knownConvention(p, name);
		if (known == null) {
			throw unknownConvention(p, name);
		}
		return known;
	}

	private static ToolException unknownConvention(Program p, String name) {
		List<String> names = new ArrayList<>();
		for (PrototypeModel m : p.getCompilerSpec().getCallingConventions()) {
			names.add(m.getName());
		}
		return new ToolException("'" + name + "' is not a calling convention of " +
			p.getDomainFile().getPathname() +
			" (" + p.getLanguageID() + "). It has: " + String.join(", ", names) +
			"; or pass 'default'.");
	}

	private static ToolResult setVariable(GhidraContext ctx, Program p, ToolArgs args) {
		Function f = Targets.resolveFunction(p, args.requireString("target"));
		String varName = args.requireString("variable");
		String newName = args.string("new_name", null);
		String typeText = args.string("type", null);
		if ((newName == null || newName.isBlank()) && (typeText == null || typeText.isBlank())) {
			throw new ToolException("Pass new_name, type, or both.");
		}
		HighFunction hf = ctx.decompilers().highFunction(f, 60);
		LocalSymbolMap map = hf.getLocalSymbolMap();
		HighSymbol hs = null;
		List<String> available = new ArrayList<>();
		for (Iterator<HighSymbol> it = map.getSymbols(); it.hasNext();) {
			HighSymbol s = it.next();
			available.add(s.getName());
			if (s.getName().equals(varName)) {
				hs = s;
			}
		}
		if (hs == null) {
			throw new ToolException("No variable '" + varName + "' in " + Fmt.qualified(f) +
				". Variables: " + String.join(", ", available));
		}
		DataType dt = typeText == null || typeText.isBlank() ? null : Types.parse(p, typeText);
		HighSymbol target = hs;
		String finalName = newName == null || newName.isBlank() ? null : newName.trim();
		SourceType source = source(args);
		Writes.run(p, "update variable " + varName + " in " + Fmt.qualified(f), () -> {
			if (needsFullCommit(target, hf)) {
				// Same as Ghidra's decompiler rename: commit all parameters first so the
				// signature stays consistent.
				HighFunctionDBUtil.commitParamsToDatabase(hf, false, ReturnCommitOption.NO_COMMIT,
					f.getSignatureSource());
			}
			HighFunctionDBUtil.updateDBVariable(target, finalName, dt, source);
			return null;
		});
		Map<String, Object> out = Fmt.funcRef(f);
		out.put("variable", varName);
		out.put("new_name", finalName != null ? finalName : varName);
		if (dt != null) {
			out.put("type", dt.getDisplayName());
		}
		out.put("parameter", hs.isParameter());
		return ToolResult.json(out);
	}

	/** Port of Ghidra's AbstractDecompilerAction.checkFullCommit (protected there). */
	private static boolean needsFullCommit(HighSymbol hs, HighFunction hf) {
		if (hs != null && !hs.isParameter()) {
			return false;
		}
		Function function = hf.getFunction();
		Parameter[] params = function.getParameters();
		LocalSymbolMap map = hf.getLocalSymbolMap();
		int n = map.getNumParams();
		if (n != params.length) {
			return true;
		}
		for (int i = 0; i < n; i++) {
			HighSymbol param = map.getParamSymbol(i);
			if (param.getCategoryIndex() != i) {
				return true;
			}
			VariableStorage storage = param.getStorage();
			if (0 != storage.compareTo(params[i].getVariableStorage())) {
				return true;
			}
		}
		return false;
	}

	private static ToolResult setDataType(GhidraContext ctx, Program p, ToolArgs args) {
		Address a = Targets.resolveAddress(p, args.requireString("target"));
		DataType dt = Types.parse(p, args.requireString("type"));
		boolean force = args.bool("force", false);
		if (force) {
			ctx.policy().requireDestructive("set_data_type with force=true");
		}
		ClearDataMode mode =
			force ? ClearDataMode.CLEAR_ALL_CONFLICT_DATA : ClearDataMode.CLEAR_SINGLE_DATA;
		Data d = Writes.run(p, "set data type " + dt.getDisplayName() + " at " + Fmt.addr(a),
			() -> DataUtilities.createData(p, a, dt, -1, mode));
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("address", Fmt.addr(d.getAddress()));
		out.put("type", d.getDataType().getDisplayName());
		out.put("length", d.getLength());
		return ToolResult.json(out);
	}

	private static ToolResult defineTypes(Program p, String code) {
		Set<String> created = new LinkedHashSet<>();
		Writes.run(p, "define types", () -> {
			CParser parser = new CParser(p.getDataTypeManager(), true, null);
			try {
				parser.parse(code);
			}
			catch (Exception | Error e) {
				// The generated parser reports syntax errors as TokenMgrError too.
				throw new ToolException("C parse error: " + e.getMessage());
			}
			for (Map<String, DataType> m : List.of(parser.getComposites(), parser.getEnums(),
				parser.getTypes())) {
				for (DataType dt : m.values()) {
					DataType resolved = p.getDataTypeManager().getDataType(dt.getDataTypePath());
					created.add((resolved != null ? resolved : dt).getPathName());
				}
			}
			return null;
		});
		if (created.isEmpty()) {
			throw new ToolException("No type declarations found in c_code.");
		}
		return ToolResult.json(Map.of("types", created));
	}

	// -------------------------------------------------------------------------------------------

	@SuppressWarnings("unchecked")
	private static ToolResult batch(ToolRegistry registry, GhidraContext ctx, ToolArgs args,
			Map<String, ProgramEdit> edits) {
		Program p = ctx.program(args);
		Object raw = args.asMap().get("operations");
		if (!(raw instanceof List<?> ops) || ops.isEmpty()) {
			throw new ToolException("'operations' must be a non-empty array.");
		}
		List<BatchOperation> parsed = new ArrayList<>();
		for (Object o : ops) {
			if (!(o instanceof Map<?, ?> m) || !(m.get("tool") instanceof String tool)) {
				throw new ToolException("Each operation needs a 'tool' name and an 'args' object.");
			}
			ProgramEdit edit = edits.get(tool);
			if (edit == null) {
				throw new ToolException(
					"'" + tool + "' cannot be used in batch_annotate. Allowed: " +
						String.join(", ", edits.keySet()));
			}
			Map<String, Object> opArgs = m.get("args") instanceof Map<?, ?> am
					? new LinkedHashMap<>((Map<String, Object>) am)
					: Map.of();
			parsed.add(new BatchOperation(edit, new ToolArgs(opArgs)));
		}
		String label = args.string("description", "batch of " + parsed.size() + " edits");
		List<Object> results = new ArrayList<>();
		Writes.run(p, label, () -> {
			for (int i = 0; i < parsed.size(); i++) {
				BatchOperation op = parsed.get(i);
				ProgramEdit edit = op.edit();
				registry.policy().check(edit.name(), edit.hints());
				try {
					ToolResult r = edit.handler().apply(ctx, p, op.args());
					results.add(com.google.gson.JsonParser.parseString(r.text()));
				}
				catch (ToolException e) {
					throw new ToolException(
						"Operation " + i + " (" + edit.name() + ") failed, " +
							"so no edits were applied: " + e.getMessage());
				}
			}
			return null;
		});
		return ToolResult.json(Map.of("applied", parsed.size(), "results", results));
	}

	private static ToolResult undo(GhidraContext ctx, Program p, boolean versionTracking) {
		// Checking the undo name and undoing must not be split by another write, or the undo
		// would revert that write instead of the step that was checked.
		return Writes.exclusive(p, "Undo", () -> {
			if (!p.canUndo()) {
				throw new ToolException("Nothing to undo in " + p.getName() + ".");
			}
			String name = p.getUndoName();
			if (!Writes.isMcpUndoName(name)) {
				throw new ToolException("The last change ('" + name + "') was not made " +
					"through MCP, so it is not undone. Undo it in Ghidra if that is intended.");
			}
			p.undo();
			// An undo of markup also reverts the version tracking session it was applied with.
			if (versionTracking) {
				VtTools.sessions(ctx).restored(p);
			}
			Map<String, Object> out = new LinkedHashMap<>();
			out.put("undone", name);
			out.put("next_undo", p.canUndo() ? p.getUndoName() : null);
			return ToolResult.json(out);
		});
	}

	private static ToolResult save(Program p, ToolArgs args) {
		if (!p.isChanged()) {
			return ToolResult.json(Map.of("saved", false, "reason", "no unsaved changes"));
		}
		if (!p.getDomainFile().canSave()) {
			throw new ToolException(p.getDomainFile().getPathname() + " cannot be saved " +
				"(read-only, or not checked out from the shared repository).");
		}
		Writes.exclusive(p, "Save", () -> {
			p.save(args.string("description", "Saved by BangerMCP"), TaskMonitor.DUMMY);
			return null;
		});
		return ToolResult.json(Map.of("saved", true, "path", p.getDomainFile().getPathname()));
	}
}
