package banger.mcp.tools;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import banger.mcp.ghidra.Fmt;
import banger.mcp.ghidra.GhidraContext;
import banger.mcp.ghidra.Targets;
import banger.mcp.ghidra.UiContext;
import banger.mcp.server.Schema;
import banger.mcp.server.ToolDef;
import banger.mcp.server.ToolException;
import banger.mcp.server.ToolRegistry;
import banger.mcp.server.ToolResult;
import ghidra.app.decompiler.DecompilerLocation;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.util.ProgramLocation;
import ghidra.program.util.ProgramSelection;

/** What the user is looking at in Ghidra, and moving their view. */
public final class ContextTools {

	private static final int MAX_RANGES = 20;

	private ContextTools() {
	}

	public static void register(ToolRegistry registry, GhidraContext ctx) {
		registry.register(new ToolDef("current_location", "Current location",
			"Where the user is in Ghidra right now: program, address, function, the symbol and " +
				"code unit there, the decompiler token under the cursor, and the current selection. " +
				"Use it when the user says 'this function', 'here', or asks to decompile or " +
				"explain code without naming it.",
			Schema.empty(), ToolDef.Hints.READ_ONLY, args -> currentLocation(ctx)));

		registry.register(new ToolDef("goto", "Go to",
			"Moves the user's Ghidra view (listing and decompiler) to a function, symbol or address.",
			Schema.object().program().target("Where to go").build(),
			new ToolDef.Hints(true, false, true), args -> {
				Program p = ctx.program(args);
				Targets.Located loc = Targets.locate(p, args.requireString("target"));
				Address a = loc.function() != null ? loc.function().getEntryPoint() : loc.address();
				if (!a.isMemoryAddress()) {
					throw new ToolException(
						"'" + args.requireString("target") + "' has no memory address to go to.");
				}
				if (!ctx.env().goTo(p, a)) {
					throw new ToolException("No Ghidra window shows " + p.getName() +
						" (or the server runs headless). Open it in CodeBrowser first.");
				}
				return ToolResult.json(
					Map.of("program", p.getDomainFile().getPathname(), "address", Fmt.addr(a)));
			}));
	}

	private static ToolResult currentLocation(GhidraContext ctx) {
		UiContext ui = ctx.env().uiContext();
		if (ui == null) {
			throw new ToolException("No location is known: the server runs headless, or the user " +
				"has not clicked in a CodeBrowser with the BangerMCP plugin enabled yet.");
		}
		Program p = ui.program();
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("program", p.getDomainFile().getPathname());
		ProgramLocation loc = ui.location();
		if (loc != null && loc.getAddress() != null) {
			Address a = loc.getAddress();
			out.put("address", Fmt.addr(a));
			Function f = p.getFunctionManager().getFunctionContaining(a);
			if (f != null) {
				Map<String, Object> fn = Fmt.funcRef(f);
				fn.put("offset", a.subtract(f.getEntryPoint()));
				out.put("function", fn);
			}
			Symbol s = p.getSymbolTable().getPrimarySymbol(a);
			if (s != null) {
				out.put("symbol", s.getName(true));
			}
			CodeUnit cu = p.getListing().getCodeUnitContaining(a);
			if (cu != null) {
				out.put("code_unit", Fmt.clip(cu.toString(), 200));
			}
			if (loc instanceof DecompilerLocation dl) {
				Map<String, Object> dec = new LinkedHashMap<>();
				dec.put("token", dl.getTokenName());
				dec.put("line", dl.getLineNumber());
				out.put("decompiler", dec);
			}
		}
		ProgramSelection sel = ui.selection();
		if (sel != null && !sel.isEmpty()) {
			List<String> ranges = new ArrayList<>();
			for (AddressRange r : sel) {
				if (ranges.size() == MAX_RANGES) {
					ranges.add("...");
					break;
				}
				ranges.add(Fmt.addr(r.getMinAddress()) + "-" + Fmt.addr(r.getMaxAddress()));
			}
			Map<String, Object> s = new LinkedHashMap<>();
			s.put("bytes", sel.getNumAddresses());
			s.put("ranges", ranges);
			out.put("selection", s);
		}
		out.put("age_seconds", (System.currentTimeMillis() - ui.timestampMillis()) / 1000);
		return ToolResult.json(out);
	}
}
