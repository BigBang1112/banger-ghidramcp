package banger.mcp.it;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.time.Duration;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import banger.mcp.server.ToolResult;
import banger.mcp.vt.AcceptedCacheWarmup;
import banger.mcp.vt.VtSessions;
import ghidra.feature.vt.api.db.VTSessionDB;
import ghidra.feature.vt.api.main.VTAssociation;
import ghidra.feature.vt.api.main.VTAssociationStatus;
import ghidra.feature.vt.api.main.VTMarkupItem;
import ghidra.feature.vt.api.main.VTMarkupItemApplyActionType;
import ghidra.feature.vt.api.main.VTMarkupItemStatus;
import ghidra.feature.vt.api.markuptype.FunctionNameMarkupType;
import ghidra.feature.vt.api.markuptype.LabelMarkupType;
import ghidra.feature.vt.api.util.VersionTrackingApplyException;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

/**
 * A manual version tracking workflow over MCP, v1 -> v2 of the fixture: annotate the old build,
 * correlate, review, accept, and transfer the annotations to the new build. Steps build on each
 * other, so they run in order.
 */
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class VtToolsIT {

	private static GhidraFixture.Session s;
	private static String checksumMatch;
	private static String colorMatch;
	/** A label in v1 that the test places in v2 by giving its destination. */
	private static Address placedSource;

	@BeforeAll
	static void setUp() throws Exception {
		assumeTrue(GhidraFixture.fixtureAvailable(),
			"fixture not built: run test-fixtures/symbols/build-msvc.bat");
		s = GhidraFixture.get().versionPair();
	}

	private static JsonObject obj(String tool, Map<String, Object> args) {
		return s.json(tool, args).getAsJsonObject();
	}

	private static JsonObject findMatch(JsonArray rows, String sourceName) {
		for (JsonElement e : rows) {
			JsonObject o = e.getAsJsonObject();
			if (sourceName.equals(o.get("source").getAsString())) {
				return o;
			}
		}
		throw new AssertionError("no match for " + sourceName + " in " + rows);
	}

	@Test
	@Order(1)
	void annotateTheOldBuildAndCreateASession() {
		// The analyst's work in v1 that should carry over to v2.
		obj("rename", Map.of("program", "vt_v1.exe", "target", "fixture::pick_color", "new_name",
			"fixture::color_for_index"));
		obj("set_comment", Map.of("program", "vt_v1.exe", "target", "fixture::parse_packet",
			"comment", "Parses the BANG header (v1 notes)"));
		// A label and an EOL comment inside a function. Ghidra gives their markup items no
		// destination address; it has to be correlated within the matched function.
		Program v1 = s.program;
		Function pp = null;
		for (Function f : v1.getFunctionManager().getFunctions(true)) {
			if (f.getName().equals("parse_packet")) {
				pp = f;
			}
		}
		assertNotNull(pp, "parse_packet in v1");
		Address inner = v1.getListing().getInstructionAfter(pp.getEntryPoint()).getAddress();
		int tx = v1.startTransaction("test: inner label");
		try {
			v1.getSymbolTable()
					.createLabel(inner, "after_prologue", pp, SourceType.USER_DEFINED);
			v1.getListing().setComment(inner, CommentType.EOL, "v1 inner note");
			// One the caller places itself (vt_apply_markup 'destinations').
			placedSource = v1.getListing().getInstructionAfter(inner).getAddress();
			v1.getSymbolTable()
					.createLabel(placedSource, "placed_by_caller", pp, SourceType.USER_DEFINED);
		}
		catch (InvalidInputException e) {
			throw new AssertionError(e);
		}
		finally {
			v1.endTransaction(tx, true);
		}

		JsonObject info = obj("vt_create_session",
			Map.of("source", "vt_v1.exe", "destination", "vt_v2.exe", "name", "it_session"));
		assertEquals("/it_session", info.get("session").getAsString());
		assertEquals("/vt_v2.exe", info.get("destination").getAsString());
		assertTrue(obj("vt_list_sessions", Map.of()).toString().contains("/it_session"));
	}

	@Test
	@Order(2)
	void correlatorsRunAsJobs() {
		JsonObject byName = obj("vt_run_correlator",
			Map.of("session", "it_session", "correlator", "Exact Symbol Name Match"));
		assertEquals("done", byName.get("state").getAsString(), byName.toString());
		assertTrue(byName.getAsJsonObject("result").get("matches").getAsInt() > 50);

		// Substring names work when unique.
		JsonObject byBytes = obj("vt_run_correlator",
			Map.of("session", "it_session", "correlator", "function bytes"));
		assertEquals("Exact Function Bytes Match",
			byBytes.getAsJsonObject("result").get("correlator").getAsString());

		assertTrue(s.callRaw("vt_run_correlator", Map.of("correlator", "symbol name"))
				.text()
				.contains("Ambiguous"));
		JsonObject status = obj("job_status", Map.of("job_id", byName.get("job_id").getAsString()));
		assertEquals("done", status.get("state").getAsString());
	}

	@Test
	@Order(3)
	void matchesFindChangedAndRenamedFunctions() {
		JsonArray rows = obj("vt_matches",
			Map.of("type", "function", "query", "fixture", "unique", true, "limit", 200))
					.getAsJsonArray("matches");
		JsonObject checksum = findMatch(rows, "fixture::checksum");
		assertEquals("Exact Symbol Name Match", checksum.get("correlator").getAsString());
		checksumMatch = checksum.get("match").getAsString();

		// Renamed in v1 by the analyst, renamed in v2 by the developer: only the bytes match.
		JsonObject color = findMatch(rows, "fixture::color_for_index");
		assertEquals("fixture::choose_color", color.get("destination").getAsString());
		assertEquals("Exact Function Bytes Match", color.get("correlator").getAsString());
		colorMatch = color.get("match").getAsString();

		JsonObject filtered =
			obj("vt_matches", Map.of("correlator", "bytes", "min_similarity", "0.99"));
		assertTrue(filtered.get("total").getAsInt() >= 1);
	}

	@Test
	@Order(4)
	void detailShowsTheDecompilerDiff() {
		JsonObject changed = obj("vt_match_detail", Map.of("match", checksumMatch));
		assertFalse(changed.get("decompiled_identical").getAsBoolean());
		String diff = changed.get("diff").getAsString();
		assertTrue(diff.contains("@@") && diff.contains("\n+"), diff);

		JsonObject same = obj("vt_match_detail", Map.of("match", colorMatch));
		assertTrue(same.get("decompiled_identical").getAsBoolean(), same.toString());
		assertTrue(same.toString().contains("function_name"), "markup items listed: " + same);
	}

	@Test
	@Order(5)
	void acceptRejectAndClear() {
		JsonObject acc = obj("vt_set_status",
			Map.of("action", "accept", "matches", List.of(checksumMatch, colorMatch)));
		assertEquals(2, acc.get("accepted").getAsInt(), acc.toString());

		String other =
			obj("vt_matches", Map.of("type", "function", "status", "available", "limit", 1))
					.getAsJsonArray("matches")
					.get(0)
					.getAsJsonObject()
					.get("match")
					.getAsString();
		assertEquals(1,
			obj("vt_set_status", Map.of("action", "reject", "matches", List.of(other)))
					.get("rejected")
					.getAsInt());
		assertEquals(1,
			obj("vt_set_status", Map.of("action", "clear", "matches", List.of(other)))
					.get("cleared")
					.getAsInt());

		ToolResult bulk = s.callRaw("vt_set_status",
			Map.of("action", "clear", "filter", Map.of("status", "accepted")));
		assertTrue(bulk.isError() && bulk.text().contains("destructive"), bulk.text());

		JsonObject info = obj("vt_session_info", Map.of());
		assertEquals(2, info.get("accepted_functions").getAsInt(), info.toString());
	}

	@Test
	@Order(6)
	void markupCarriesTheAnnotationsOverAndUndoes() {
		JsonObject r = obj("vt_apply_markup",
			Map.of("matches", List.of(colorMatch), "markup", "function_name", "mode", "replace"));
		assertEquals(1, r.getAsJsonObject("applied").get("function_name").getAsInt(), r.toString());
		String dstAddr = colorMatch.split("->")[1];
		JsonObject dst = obj("get_function", Map.of("program", "vt_v2.exe", "target", dstAddr));
		assertEquals("fixture::color_for_index", dst.get("name").getAsString(), dst.toString());

		// The session is tied to the destination's undo history, so MCP undo reverts markup too.
		obj("undo", Map.of("program", "vt_v2.exe"));
		assertEquals("fixture::choose_color",
			obj("get_function",
				Map.of("program", "vt_v2.exe", "target", dst.get("address").getAsString()))
						.get("name")
						.getAsString());
		// The session forgets the undone markup too: not reported applied, and applied again.
		String name = "";
		for (JsonElement e : obj("vt_match_detail", Map.of("match", colorMatch))
				.getAsJsonArray("markup")) {
			if (e.getAsJsonObject().get("kind").getAsString().equals("function_name")) {
				name = e.getAsJsonObject().get("status").getAsString();
			}
		}
		assertFalse(name.startsWith("Applied"), "function_name after undo: " + name);
		JsonObject again = obj("vt_apply_markup",
			Map.of("matches", List.of(colorMatch), "markup", "function_name", "mode", "replace"));
		assertEquals(1, again.getAsJsonObject("applied").get("function_name").getAsInt(),
			again.toString());
		obj("undo", Map.of("program", "vt_v2.exe"));

		// Default mode keeps the developer's real name but adds the analyst's comments.
		obj("vt_set_status", Map.of("action", "accept", "filter",
			Map.of("query", "parse_packet", "type", "function", "correlator", "Exact Symbol")));
		JsonObject all = obj("vt_apply_markup", Map.of("markup", "function_name,comments"));
		assertTrue(all.getAsJsonObject("applied").has("plate_comment"), all.toString());
		// The EOL comment inside the function has its destination correlated (see below).
		assertTrue(all.getAsJsonObject("applied").has("eol_comment"), all.toString());
		JsonObject pp =
			obj("get_function", Map.of("program", "vt_v2.exe", "target", "fixture::parse_packet"));
		assertTrue(pp.get("plate_comment").getAsString().contains("v1 notes"), pp.toString());
		assertEquals("fixture::choose_color",
			obj("get_function", Map.of("program", "vt_v2.exe", "target", "fixture::choose_color"))
					.get("name")
					.getAsString());

		// A selection in slices: one slice holds everything here, so there is no next_first.
		int accepted = obj("vt_session_info", Map.of()).getAsJsonObject("associations")
				.get("accepted")
				.getAsInt();
		JsonObject sliced =
			obj("vt_apply_markup", Map.of("markup", "function_name", "first", 0));
		assertEquals(accepted, sliced.get("selection_total").getAsInt(), sliced.toString());
		assertEquals(accepted, sliced.get("matches").getAsInt(), sliced.toString());
		assertFalse(sliced.has("next_first"), sliced.toString());
		JsonObject past =
			obj("vt_apply_markup", Map.of("markup", "function_name", "first", accepted + 10));
		assertEquals(0, past.get("matches").getAsInt(), past.toString());
		assertTrue(s.callRaw("vt_apply_markup", Map.of("first", -1)).isError());

		// Before the fix, applying the inner label failed and Ghidra stored "Apply Failed" on
		// it, which it never applies again. Recreate that state: the tool must retry the item.
		VTSessionDB session = s.context.service(VtSessions.class, () -> new VtSessions(s.context))
				.resolve("it_session");
		int failed = 0;
		int tx = session.startTransaction("test: failed label");
		try {
			for (VTAssociation a : session.getAssociationManager().getAssociations()) {
				if (a.getStatus() != VTAssociationStatus.ACCEPTED) {
					continue;
				}
				for (VTMarkupItem item : a.getMarkupItems(TaskMonitor.DUMMY)) {
					if (item.getMarkupType() == LabelMarkupType.INSTANCE &&
						!item.getSourceAddress().equals(a.getSourceAddress())) {
						// Drop the destination the earlier apply correlated for it.
						item.setDefaultDestinationAddress(null, null);
						assertThrows(VersionTrackingApplyException.class,
							() -> item.apply(VTMarkupItemApplyActionType.ADD, null));
						assertEquals(VTMarkupItemStatus.FAILED_APPLY, item.getStatus());
						failed++;
					}
				}
			}
		}
		catch (CancelledException e) {
			throw new AssertionError(e);
		}
		finally {
			session.endTransaction(tx, true);
		}
		assertTrue(failed >= 1, "the inner label's markup item");

		// Labels and comments inside a function have their destination correlated, as in
		// Ghidra's version tracking window, instead of failing for want of an address. Where
		// the caller says where a label goes, that wins over the correlator.
		Program v2 = s.context.programs().resolve("vt_v2.exe");
		Function pp2 = null;
		for (Function f : v2.getFunctionManager().getFunctions(true)) {
			if (f.getName().equals("parse_packet")) {
				pp2 = f;
			}
		}
		assertNotNull(pp2, "parse_packet in v2");
		Address chosen = v2.getListing().getInstructionAfter(pp2.getEntryPoint()).getAddress();
		chosen = v2.getListing().getInstructionAfter(chosen).getAddress();
		chosen = v2.getListing().getInstructionAfter(chosen).getAddress();
		JsonObject inner = obj("vt_apply_markup", Map.of("markup", "labels,eol_comment",
			"destinations", Map.of("0x" + placedSource, "0x" + chosen)));
		JsonObject applied = inner.getAsJsonObject("applied");
		assertTrue(applied.has("labels"), inner.toString());
		assertEquals(0, inner.getAsJsonArray("problems").size(), inner.toString());
		// parse_packet changed in v2, and Ghidra's correlator cannot place the instruction
		// after the entry; it is found from the entry, instruction by instruction.
		Address afterEntry = v2.getListing().getInstructionAfter(pp2.getEntryPoint()).getAddress();
		assertEquals(List.of(afterEntry), labelAddresses(v2, "after_prologue"), inner.toString());
		assertEquals("v1 inner note", v2.getListing().getComment(CommentType.EOL, afterEntry));
		assertEquals(List.of(chosen), labelAddresses(v2, "placed_by_caller"), inner.toString());
	}

	private static List<Address> labelAddresses(Program p, String name) {
		List<Address> out = new java.util.ArrayList<>();
		var it = p.getSymbolTable().getSymbols(name);
		while (it.hasNext()) {
			out.add(it.next().getAddress());
		}
		return out;
	}

	@Test
	@Order(7)
	void manualMatchAfterARollbackDoesNotDeadlock() {
		VTSessionDB session = s.context.service(VtSessions.class, () -> new VtSessions(s.context))
				.resolve("it_session");
		// A rollback (a failed or dry-run MCP write, or one on the destination) invalidates
		// Ghidra's cache of accepted associations. With accepted matches present, creating
		// an association then reloaded the cache under the read lock and deadlocked.
		int tx = session.startTransaction("test: rolled back");
		session.endTransaction(tx, false);
		if (AcceptedCacheWarmup.applies()) {
			assertTrue(AcceptedCacheWarmup.isInvalid(session),
				"the rollback invalidates the cache");
		}

		String pair = unassociatedPair(session);
		JsonObject acc = assertTimeoutPreemptively(Duration.ofSeconds(60),
			() -> obj("vt_set_status", Map.of("action", "accept", "matches", List.of(pair))));
		assertEquals(1, acc.get("accepted").getAsInt(), acc.toString());
		JsonObject clr = assertTimeoutPreemptively(Duration.ofSeconds(60),
			() -> obj("vt_set_status", Map.of("action", "clear", "matches", List.of(pair))));
		assertEquals(1, clr.get("cleared").getAsInt(), clr.toString());
	}

	/** Two functions that no correlator paired and that are in no accepted match. */
	private static String unassociatedPair(VTSessionDB session) {
		Program v1 = session.getSourceProgram();
		Program v2 = session.getDestinationProgram();
		var mgr = session.getAssociationManager();
		for (Function sf : v1.getFunctionManager().getFunctions(true)) {
			if (sf.isThunk() || accepted(mgr.getRelatedAssociationsBySourceAddress(
				sf.getEntryPoint()))) {
				continue;
			}
			for (Function df : v2.getFunctionManager().getFunctions(true)) {
				if (df.isThunk() ||
					accepted(mgr.getRelatedAssociationsByDestinationAddress(df.getEntryPoint())) ||
					mgr.getAssociation(sf.getEntryPoint(), df.getEntryPoint()) != null) {
					continue;
				}
				return "0x" + sf.getEntryPoint() + "->0x" + df.getEntryPoint();
			}
		}
		throw new AssertionError("no unassociated function pair");
	}

	private static boolean accepted(java.util.Collection<VTAssociation> associations) {
		return associations.stream().anyMatch(a -> a.getStatus() == VTAssociationStatus.ACCEPTED);
	}

	@Test
	@Order(8)
	void saveAndReopen() {
		assertEquals("/it_session", obj("vt_save_session", Map.of()).get("saved").getAsString());
		JsonObject info = obj("vt_session_info", Map.of("session", "/it_session"));
		assertTrue(info.getAsJsonArray("match_sets").size() >= 2, info.toString());
	}

	/**
	 * A source function with a second label at its entry (as a PDB build has the mangled name),
	 * matched to a destination still named FUN_: the function gets the source's function name,
	 * not the label. Applied label-first, the label took the default name's place and the
	 * function name was then declined as not default.
	 */
	@Test
	@Order(10)
	void aLabelAtTheEntryDoesNotBecomeTheFunctionName() throws Exception {
		Program v1 = s.program;
		Program v2 = s.context.programs().resolve("vt_v2.exe");
		String[] pair = checksumMatch.split("->");
		Address src = v1.getAddressFactory().getAddress(pair[0]);
		Address dst = v2.getAddressFactory().getAddress(pair[1]);
		String mangled = "?checksum@fixture@@YAIPEBEI@Z";

		int t1 = v1.startTransaction("test: mangled label");
		try {
			v1.getSymbolTable().createLabel(src, mangled, SourceType.IMPORTED);
		}
		finally {
			v1.endTransaction(t1, true);
		}
		int t2 = v2.startTransaction("test: unnamed destination");
		try {
			Function f = v2.getFunctionManager().getFunctionAt(dst);
			var body = f.getBody();
			v2.getFunctionManager().removeFunction(dst);
			for (var sym : v2.getSymbolTable().getSymbols(dst)) {
				sym.delete();
			}
			v2.getFunctionManager().createFunction(null, dst, body, SourceType.DEFAULT);
		}
		finally {
			v2.endTransaction(t2, true);
		}
		assertTrue(v2.getFunctionManager().getFunctionAt(dst).getName().startsWith("FUN_"));

		try {
			JsonObject r = obj("vt_apply_markup", Map.of("matches", List.of(checksumMatch),
				"markup", "function_name,labels"));
			assertEquals(1, r.getAsJsonObject("applied").get("function_name").getAsInt(),
				r.toString());
			Function f = v2.getFunctionManager().getFunctionAt(dst);
			assertEquals("fixture::checksum", f.getName(true), r.toString());
			for (var sym : v2.getSymbolTable().getSymbols(dst)) {
				if (sym.getName().equals(mangled)) {
					assertFalse(sym.isPrimary(), "the mangled label stays secondary");
				}
			}
		}
		finally {
			obj("undo", Map.of("program", "vt_v2.exe"));
			v2.undo();
			v1.undo();
		}
		assertEquals("fixture::checksum",
			v2.getFunctionManager().getFunctionAt(dst).getName(true));
	}

	@Test
	@Order(9)
	void jobsAreListed() {
		assertTrue(obj("job_status", Map.of()).getAsJsonArray("jobs").size() >= 2);
		assertTrue(s.callRaw("job_status", Map.of("job_id", "job-999")).isError());
	}

	/**
	 * Ghidra applies a markup item once. When the source improves afterwards, only 'reapply'
	 * brings the improvement over: it takes back the earlier apply and applies the source's
	 * current value.
	 */
	@Test
	@Order(11)
	void reapplyBringsSourceImprovementsOver() throws Exception {
		Program v1 = s.program;
		Program v2 = s.context.programs().resolve("vt_v2.exe");
		String[] pair = colorMatch.split("->");
		Address src = v1.getAddressFactory().getAddress(pair[0]);
		Address dst = v2.getAddressFactory().getAddress(pair[1]);
		Map<String, Object> nameOnly =
			Map.of("matches", List.of(colorMatch), "markup", "function_name", "mode", "replace");

		JsonObject first = obj("vt_apply_markup", nameOnly);
		assertEquals(1, first.getAsJsonObject("applied").get("function_name").getAsInt(),
			first.toString());
		assertFalse(first.has("reapplied"), first.toString());
		assertEquals("fixture::color_for_index",
			v2.getFunctionManager().getFunctionAt(dst).getName(true));

		int t1 = v1.startTransaction("test: better source name");
		try {
			v1.getFunctionManager()
					.getFunctionAt(src)
					.setName("color_from_palette", SourceType.USER_DEFINED);
		}
		finally {
			v1.endTransaction(t1, true);
		}
		try {
			// Without reapply the item counts as applied and is skipped.
			JsonObject skipped = obj("vt_apply_markup", nameOnly);
			assertFalse(skipped.getAsJsonObject("applied").has("function_name"),
				skipped.toString());
			assertEquals("fixture::color_for_index",
				v2.getFunctionManager().getFunctionAt(dst).getName(true));

			// With it the source's current name replaces what version tracking put there, also
			// in a mode that otherwise keeps real names.
			JsonObject again = obj("vt_apply_markup", Map.of("matches", List.of(colorMatch),
				"markup", "function_name", "mode", "replace_default_only", "reapply", true));
			assertEquals(1, again.get("reapplied").getAsInt(), again.toString());
			assertEquals(1, again.getAsJsonObject("applied").get("function_name").getAsInt(),
				again.toString());
			assertEquals("fixture::color_from_palette",
				v2.getFunctionManager().getFunctionAt(dst).getName(true));

			// Unapplying still goes back to the destination's own name from before the first
			// apply, not to the name the first apply brought.
			VTSessionDB session =
				s.context.service(VtSessions.class, () -> new VtSessions(s.context))
						.resolve("it_session");
			int tx = session.startTransaction("test: unapply");
			try {
				for (VTAssociation a : session.getAssociationManager().getAssociations()) {
					if (a.getSourceAddress().equals(src) && a.getDestinationAddress().equals(dst)) {
						for (VTMarkupItem item : a.getMarkupItems(TaskMonitor.DUMMY)) {
							if (item.getMarkupType() == FunctionNameMarkupType.INSTANCE) {
								item.unapply();
							}
						}
					}
				}
			}
			finally {
				session.endTransaction(tx, true);
			}
			assertEquals("fixture::choose_color",
				v2.getFunctionManager().getFunctionAt(dst).getName(true));
		}
		finally {
			v1.undo();
		}
	}
}
