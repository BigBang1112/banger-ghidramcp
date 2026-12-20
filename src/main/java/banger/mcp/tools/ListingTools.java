package banger.mcp.tools;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;

import banger.mcp.ghidra.Fmt;
import banger.mcp.ghidra.GhidraContext;
import banger.mcp.ghidra.Targets;
import banger.mcp.ghidra.Writes;
import banger.mcp.server.Page;
import banger.mcp.server.Schema;
import banger.mcp.server.ToolArgs;
import banger.mcp.server.ToolDef;
import banger.mcp.server.ToolException;
import banger.mcp.server.ToolRegistry;
import banger.mcp.server.ToolResult;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.util.NamespaceUtils;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkManager;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.task.TaskMonitor;

/**
 * Edits to the listing itself: creating and deleting functions (a missed function start, a
 * bogus one) and bookmarks. Each edit is one "MCP: ..." undo step.
 */
public final class ListingTools {

	static final ProgramEdit CREATE_FUNCTION =
		new ProgramEdit("create_function", ToolDef.Hints.WRITE,
			(ctx, program, args) -> createFunction(program, args));
	static final ProgramEdit DELETE_FUNCTION =
		new ProgramEdit("delete_function", ToolDef.Hints.DESTRUCTIVE,
			(ctx, program, args) -> deleteFunction(program, args));
	static final ProgramEdit SET_BOOKMARK = new ProgramEdit("set_bookmark", ToolDef.Hints.WRITE,
		(ctx, program, args) -> setBookmark(program, args));
	static final ProgramEdit DELETE_BOOKMARK =
		new ProgramEdit("delete_bookmark", ToolDef.Hints.WRITE,
			(ctx, program, args) -> deleteBookmark(program, args));

	/** The bookmark types set_bookmark may create; analyzers own the others. */
	private static final Map<String, String> USER_TYPES = Map.of("note", BookmarkType.NOTE,
		"info", BookmarkType.INFO, "warning", BookmarkType.WARNING, "error", BookmarkType.ERROR);

	private ListingTools() {
	}

	public static void register(ToolRegistry registry, GhidraContext ctx) {
		registry.register(CREATE_FUNCTION.tool(ctx, "Create function",
			"Creates a function at an address, e.g. a function start that analysis missed. " +
				"Undefined bytes there are disassembled first. The body follows the code flow, " +
				"and if the address lies inside an existing function, the new function's code " +
				"is carved out of it (reported as split_from). Fails if a function already " +
				"starts there or the address holds data. Optional name, qualified with '::' to " +
				"place it in a namespace or class; set the prototype afterwards with " +
				"set_signature.",
			Schema.object()
					.program()
					.target("Entry point of the new function")
					.string("name",
						"Name for the function, optionally qualified ('ns::Class::name'). " +
							"Default: an existing label there, else FUN_<address>.")
					.build()));

		registry.register(DELETE_FUNCTION.tool(ctx, "Delete function",
			"Deletes a function: its signature, parameters, locals and stack frame are lost, " +
				"while the instructions, comments and references stay, and a non-default name " +
				"is kept as a label. Use it for a function analysis created by mistake. The " +
				"target must be the function's name or entry point, not an address inside it. " +
				"Destructive: needs 'Allow Destructive Operations'; undo reverts it.",
			Schema.object()
					.program()
					.target("The function: its name or entry point")
					.build()));

		registry.register(new ToolDef("list_bookmarks", "List bookmarks",
			"Lists bookmarks (Ghidra's notes on addresses: the user's own, and analysis " +
				"warnings and errors), in address order, with the function each is in. Filter " +
				"by type (Note, Info, Warning, Error, Analysis, or another type the program " +
				"has), category, a text in the comment or category, or one address. Also counts " +
				"bookmarks per type. Paged.",
			Schema.object()
					.program()
					.string("type", "Only this bookmark type, e.g. 'Note' or 'Error'.")
					.string("category", "Only this category (exact, case-insensitive).")
					.string("query", "Text to look for in the comment or category.")
					.string("target",
						"Only bookmarks at this address or symbol: a symbol name or an address " +
							"like '0x140001000'.")
					.paging(Page.DEFAULT_LIMIT)
					.build(),
			ToolDef.Hints.READ_ONLY, args -> listBookmarks(ctx.program(args), args)));

		registry.register(SET_BOOKMARK.tool(ctx, "Set bookmark",
			"Bookmarks an address, so the user finds it in Ghidra's Bookmarks window, e.g. to " +
				"flag something to review. A bookmark of the same type and category at the " +
				"address gets the new comment instead of a second bookmark.",
			Schema.object()
					.program()
					.target("Address or symbol to bookmark")
					.string("comment", "The bookmark text.")
					.choice("type", "Bookmark type (default note).", "note", "info", "warning",
						"error")
					.string("category", "Optional category, e.g. 'MCP review'. Default none.")
					.required("comment")
					.build()));

		registry.register(DELETE_BOOKMARK.tool(ctx, "Delete bookmark",
			"Deletes the bookmarks at an address, or only those of the given type and/or " +
				"category. Fails, listing what is there, if none match.",
			Schema.object()
					.program()
					.target("Address or symbol whose bookmarks to delete")
					.string("type", "Only bookmarks of this type, e.g. 'Note'.")
					.string("category", "Only bookmarks in this category.")
					.build()));
	}

	// -------------------------------------------------------------------------------------------
	// Functions

	private static ToolResult createFunction(Program p, ToolArgs args) {
		Address entry = Targets.resolveAddress(p, args.requireString("target"));
		FunctionManager fm = p.getFunctionManager();
		Function existing = fm.getFunctionAt(entry);
		if (existing != null) {
			throw new ToolException("A function already starts at " + Fmt.addr(entry) + ": " +
				existing.getName(true) + ". Rename it with rename, or delete it first with " +
				"delete_function.");
		}
		if (entry.isExternalAddress() || !p.getMemory().contains(entry)) {
			throw new ToolException(Fmt.addr(entry) + " is not in the program's memory.");
		}
		Data data = p.getListing().getDefinedDataContaining(entry);
		if (data != null) {
			throw new ToolException(Fmt.addr(entry) + " holds data (" +
				data.getDataType().getDisplayName() + " at " + Fmt.addr(data.getAddress()) +
				"), not code. Clear it in Ghidra first if it really is code.");
		}
		String name = args.string("name", null);
		Function container = fm.getFunctionContaining(entry);
		long containerBefore = container == null ? 0 : container.getBody().getNumAddresses();

		Map<String, Object> out = new LinkedHashMap<>();
		Function created =
			Writes.run(p,
				"create function at " + Fmt.addr(entry) + (name == null ? "" : " " + name),
				() -> {
					boolean disassembled = false;
					if (p.getListing().getInstructionAt(entry) == null) {
						DisassembleCommand dis = new DisassembleCommand(entry, null, true);
						dis.applyTo(p, TaskMonitor.DUMMY);
						if (p.getListing().getInstructionAt(entry) == null) {
							throw new ToolException("Could not disassemble at " +
								Fmt.addr(entry) + (dis.getStatusMsg() == null ? ""
										: ": " + dis.getStatusMsg()) +
								". Check that the address really is the start of code.");
						}
						disassembled = true;
					}
					CreateFunctionCmd cmd =
						new CreateFunctionCmd(null, entry, null, SourceType.USER_DEFINED, false,
							false);
					if (!cmd.applyTo(p, TaskMonitor.DUMMY) || fm.getFunctionAt(entry) == null) {
						throw new ToolException("Ghidra could not create a function at " +
							Fmt.addr(entry) + (cmd.getStatusMsg() == null ? ""
									: ": " + cmd.getStatusMsg()));
					}
					Function f = fm.getFunctionAt(entry);
					if (name != null && !name.isBlank()) {
						setName(p, f.getSymbol(), name.trim());
					}
					out.put("disassembled", disassembled);
					return f;
				});

		Map<String, Object> r = new LinkedHashMap<>();
		r.put("name", created.getName(true));
		r.put("address", Fmt.addr(created.getEntryPoint()));
		r.put("body", body(created.getBody()));
		r.put("thunk", created.isThunk() ? Fmt.qualified(created.getThunkedFunction(false))
				: null);
		r.putAll(out);
		Map<String, Object> split = null;
		if (container != null && !container.isDeleted()) {
			split = Fmt.funcRef(container);
			split.put("body_addresses_before", containerBefore);
			split.put("body_addresses_after", container.getBody().getNumAddresses());
		}
		r.put("split_from", split);
		r.put("next", "Look at it with decompile, then set its prototype with set_signature.");
		return ToolResult.json(r);
	}

	/** Renames {@code sym}, moving it into the namespace a qualified name gives. */
	private static void setName(Program p, Symbol sym, String qualified) throws Exception {
		Namespace ns = sym.getParentNamespace();
		String simple = qualified;
		int sep = qualified.lastIndexOf("::");
		if (sep > 0) {
			ns = NamespaceUtils.createNamespaceHierarchy(qualified.substring(0, sep), null, p,
				SourceType.USER_DEFINED);
			simple = qualified.substring(sep + 2);
		}
		sym.setNameAndNamespace(simple, ns, SourceType.USER_DEFINED);
	}

	private static Map<String, Object> body(AddressSetView body) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("start", Fmt.addr(body.getMinAddress()));
		m.put("end", Fmt.addr(body.getMaxAddress()));
		m.put("addresses", body.getNumAddresses());
		m.put("ranges", body.getNumAddressRanges());
		return m;
	}

	private static ToolResult deleteFunction(Program p, ToolArgs args) {
		String target = args.requireString("target");
		Targets.Located loc = Targets.locate(p, target);
		Function f = loc.function();
		if (f == null) {
			Function containing = p.getFunctionManager().getFunctionContaining(loc.address());
			throw new ToolException("No function starts at " + target +
				(containing == null ? "."
						: "; it is inside " + containing.getName(true) + " at " +
							Fmt.addr(containing.getEntryPoint()) +
							". Name that function or its entry point to delete it."));
		}
		if (f.isExternal()) {
			throw new ToolException(f.getName(true) + " is an external (imported) function, " +
				"not code in this program; it cannot be deleted here.");
		}
		String name = f.getName(true);
		Address entry = f.getEntryPoint();
		boolean namedByUser = f.getSymbol().getSource() != SourceType.DEFAULT;
		Map<String, Object> r = new LinkedHashMap<>();
		r.put("deleted", name);
		r.put("address", Fmt.addr(entry));
		r.put("body", body(f.getBody()));
		Writes.run(p, "delete function " + name, () -> {
			if (!p.getFunctionManager().removeFunction(entry)) {
				throw new ToolException("Ghidra did not delete " + name + ".");
			}
			return null;
		});
		Symbol label = p.getSymbolTable().getPrimarySymbol(entry);
		r.put("label_kept",
			namedByUser && label != null && !label.isDynamic() ? label.getName(true) : null);
		return ToolResult.json(r);
	}

	// -------------------------------------------------------------------------------------------
	// Bookmarks

	private static ToolResult listBookmarks(Program p, ToolArgs args) {
		BookmarkManager bm = p.getBookmarkManager();
		String type = canonicalType(bm, args.string("type", null));
		String category = args.string("category", null);
		String query = args.string("query", null);
		String q = query == null ? null : query.toLowerCase(Locale.ROOT);

		List<Bookmark> all = new ArrayList<>();
		if (args.has("target")) {
			Address a = Targets.resolveAddress(p, args.requireString("target"));
			all.addAll(List.of(type == null ? bm.getBookmarks(a) : bm.getBookmarks(a, type)));
		}
		else {
			Iterator<Bookmark> it =
				type == null ? bm.getBookmarksIterator() : bm.getBookmarksIterator(type);
			it.forEachRemaining(all::add);
		}
		List<Bookmark> hits = new ArrayList<>();
		for (Bookmark b : all) {
			if (category != null && !category.equalsIgnoreCase(b.getCategory())) {
				continue;
			}
			if (q != null && !b.getComment().toLowerCase(Locale.ROOT).contains(q) &&
				!b.getCategory().toLowerCase(Locale.ROOT).contains(q)) {
				continue;
			}
			hits.add(b);
		}
		hits.sort(Comparator.comparing(Bookmark::getAddress)
				.thenComparing(b -> b.getTypeString())
				.thenComparing(Bookmark::getCategory));

		Map<String, Object> counts = new TreeMap<>();
		for (BookmarkType t : bm.getBookmarkTypes()) {
			int n = bm.getBookmarkCount(t.getTypeString());
			if (n > 0) {
				counts.put(t.getTypeString(), n);
			}
		}
		Map<String, Object> extras = new LinkedHashMap<>();
		extras.put("counts_by_type", counts);
		FunctionManager fm = p.getFunctionManager();
		return ToolResult.json(Page.of("bookmarks", hits.size(), i -> {
			Bookmark b = hits.get(i);
			Map<String, Object> row = row(b);
			Function f = fm.getFunctionContaining(b.getAddress());
			row.put("function", f == null ? null : f.getName(true));
			return row;
		}, args, extras, Page.DEFAULT_LIMIT));
	}

	/**
	 * The program's spelling of a bookmark type given in any case, or null for none. Unknown
	 * types are refused with the list, since filtering by one would silently find nothing.
	 */
	private static String canonicalType(BookmarkManager bm, String type) {
		if (type == null || type.isBlank()) {
			return null;
		}
		List<String> names = new ArrayList<>();
		for (BookmarkType t : bm.getBookmarkTypes()) {
			if (t.getTypeString().equalsIgnoreCase(type.trim())) {
				return t.getTypeString();
			}
			names.add(t.getTypeString());
		}
		throw new ToolException("Unknown bookmark type '" + type + "'. This program has: " +
			String.join(", ", names) + ".");
	}

	private static Map<String, Object> row(Bookmark b) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("address", Fmt.addr(b.getAddress()));
		m.put("type", b.getTypeString());
		m.put("category", b.getCategory());
		m.put("comment", b.getComment());
		return m;
	}

	private static ToolResult setBookmark(Program p, ToolArgs args) {
		Address a = Targets.resolveAddress(p, args.requireString("target"));
		String typeArg = args.string("type", "note").toLowerCase(Locale.ROOT).trim();
		String type = USER_TYPES.get(typeArg);
		if (type == null) {
			throw new ToolException("Bookmark type must be note, info, warning or error, got '" +
				typeArg + "'.");
		}
		String category = args.string("category", "").trim();
		String comment = args.requireString("comment");
		BookmarkManager bm = p.getBookmarkManager();
		Bookmark old = bm.getBookmark(a, type, category);
		String oldComment = old == null ? null : old.getComment();
		Bookmark b = Writes.run(p, "bookmark " + Fmt.addr(a),
			() -> bm.setBookmark(a, type, category, comment));
		Map<String, Object> r = row(b);
		r.put("replaced_comment", oldComment);
		return ToolResult.json(r);
	}

	private static ToolResult deleteBookmark(Program p, ToolArgs args) {
		Address a = Targets.resolveAddress(p, args.requireString("target"));
		String type = args.string("type", null);
		String category = args.string("category", null);
		BookmarkManager bm = p.getBookmarkManager();
		Bookmark[] here = bm.getBookmarks(a);
		List<Bookmark> match = new ArrayList<>();
		for (Bookmark b : here) {
			if ((type == null || type.equalsIgnoreCase(b.getTypeString())) &&
				(category == null || category.equalsIgnoreCase(b.getCategory()))) {
				match.add(b);
			}
		}
		if (match.isEmpty()) {
			List<Map<String, Object>> rows = new ArrayList<>();
			for (Bookmark b : here) {
				rows.add(row(b));
			}
			throw new ToolException("No matching bookmark at " + Fmt.addr(a) + "." +
				(rows.isEmpty() ? " There are none there."
						: " Bookmarks there: " + new com.google.gson.Gson().toJson(rows)));
		}
		List<Map<String, Object>> deleted = new ArrayList<>();
		for (Bookmark b : match) {
			deleted.add(row(b));
		}
		Writes.run(p, "delete " + match.size() + " bookmark" + (match.size() == 1 ? "" : "s") +
			" at " + Fmt.addr(a), () -> {
				for (Bookmark b : match) {
					bm.removeBookmark(b);
				}
				return null;
			});
		return ToolResult.json(Map.of("deleted", deleted));
	}
}
